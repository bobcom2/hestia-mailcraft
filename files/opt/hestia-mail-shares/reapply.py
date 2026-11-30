#!/usr/bin/env python3
"""Hestia: keep the mail sharing additions in place across Hestia's own updates.

An update of the hestia package puts its own files back: the two panel files of the mail
account's page, and v-delete-mail-account. This puts the additions back into them, restores the
v-* commands of this feature when they are missing or changed, and applies the shares again for
a mail domain whose accounts changed (so that an account deleted with an unpatched
v-delete-mail-account doesn't leave its shares to a new account of the same name).

It is run after every package installation (apt hook), every few minutes (timer), and by hand:

    /opt/hestia-mail-shares/reapply.py            put back what is missing; quiet when all is well
    /opt/hestia-mail-shares/reapply.py --status   say how things stand, change nothing

It never leaves a file half changed: the panel's files are changed in a copy, checked with PHP,
and only then put in place. When a new Hestia has changed them so that the additions no longer
fit, they are left as Hestia has them (the panel works, without the sharing sections; the v-*
commands and MailCraft's Share Folder still work), and that is said in the log, once per version.
"""
import contextlib
import filecmp
import glob
import hashlib
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
STATE = '/var/lib/hestia-mail-shares'
LOG = '/var/log/hestia-mail-shares.log'
STATUS = '--status' in sys.argv

PANEL = ['web/edit/mail/index.php', 'web/templates/pages/edit_mail_acc.php',
         'web/add/mail/index.php', 'web/templates/pages/add_mail_acc.php',
         'web/edit/server/index.php', 'web/templates/pages/edit_server.php',
         'web/edit/user/index.php', 'web/templates/pages/edit_user.php', 'web/templates/pages/edit_mail.php']
# Each step of the panel's additions: the script that makes it, and text that is there once it is made
STEPS = [
    ('01-shared-with.py', 'web/edit/mail/index.php', 'v-list-mail-account-shares '),
    ('02-shared-folders.py', 'web/edit/mail/index.php', 'v-list-mail-account-folder-shares '),
    ('03-new-folder.py', 'web/edit/mail/index.php', 'v-add-mail-account-folder '),
    ('04-names.py', 'web/add/mail/index.php', 'v-change-mail-account-name '),
    ('05-from-name.py', 'web/edit/mail/index.php', 'v_from_name'),
    ('06-personal-accounts.py', 'web/edit/user/index.php', 'v-change-mailcraft-accounts '),
]
DELETE_HOOK = '''# Dropping what the account shared and was given (v-add-mail-account-share), so that a new
# account of the same name doesn't inherit it
if [ -x "$BIN/v-rebuild-mail-account-shares" ]; then
	$BIN/v-rebuild-mail-account-shares "$user" "$domain" > /dev/null 2>&1
fi

'''
DELETE_BEFORE = '# Logging\n$BIN/v-log-action "$user" "Info" "Mail" "Mail account removed'


def say(text):
    if STATUS:
        print(text)
        return
    line = time.strftime('%Y-%m-%d %H:%M:%S ') + text
    try:
        with open(LOG, 'a') as f:
            f.write(line + '\n')
    except OSError:
        pass
    if sys.stdout.isatty():
        print(text)


def read(path):
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def once(key, text):
    """Say something that stays true only the first time (a file this can't change)."""
    mark = os.path.join(STATE, 'said-' + hashlib.sha256(key.encode()).hexdigest()[:16])
    if STATUS or not os.path.exists(mark):
        say(text)
        if not STATUS:
            open(mark, 'w').close()


def commands():
    """The v-* commands of this feature, as kept here."""
    for source in sorted(glob.glob(os.path.join(HERE, 'bin', 'v-*'))):
        target = os.path.join(HESTIA, 'bin', os.path.basename(source))
        if os.path.exists(target) and filecmp.cmp(source, target, shallow=False):
            continue
        if STATUS:
            say(f'MISSING  {target}')
            continue
        shutil.copyfile(source, target + '.new')
        os.chmod(target + '.new', 0o755)
        os.replace(target + '.new', target)
        say(f'restored {target}')


def delete_hook():
    path = os.path.join(HESTIA, 'bin', 'v-delete-mail-account')
    try:
        text = read(path)
    except OSError:
        return
    if 'v-rebuild-mail-account-shares' in text:
        return
    if STATUS:
        say(f'MISSING  the shares hook in {path} (the timer covers for it)')
        return
    if text.count(DELETE_BEFORE) != 1:
        once('delete' + hashlib.sha256(text.encode()).hexdigest(),
             f'{path} has changed in this Hestia: the shares hook was not put back (the timer covers for it)')
        return
    mode = os.stat(path).st_mode
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text.replace(DELETE_BEFORE, DELETE_HOOK + DELETE_BEFORE))
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)
    say(f'put the shares hook back into {path}')


def panel():
    need = [script for script, where, marker in STEPS if marker not in read(os.path.join(HESTIA, where))]
    if not need:
        return
    if STATUS:
        say('MISSING  the sharing sections of the mail account page (' + ', '.join(need) + ')')
        return
    before = ''.join(hashlib.sha256(read(os.path.join(HESTIA, p)).encode()).hexdigest() for p in PANEL)
    work = tempfile.mkdtemp(prefix='hestia-mail-shares-')
    try:
        for p in PANEL:
            os.makedirs(os.path.dirname(os.path.join(work, p)), exist_ok=True)
            shutil.copyfile(os.path.join(HESTIA, p), os.path.join(work, p))
        argv = sys.argv
        try:
            with open(os.devnull, 'w') as quiet, contextlib.redirect_stdout(quiet):
                for script in need:
                    sys.argv = [script, os.path.join(work, 'web')]
                    runpy.run_path(os.path.join(HERE, 'panel', script), run_name='__main__')
        except (AssertionError, OSError, SystemExit) as e:
            once('panel' + before, 'the mail account page has changed in this Hestia: the sharing sections were not put back '
                 f'(the v-* commands and MailCraft still work). {type(e).__name__}: {str(e)[:200]}')
            return
        finally:
            sys.argv = argv
        php = os.path.join(HESTIA, 'php/bin/php')
        for p in PANEL:
            if os.path.exists(php):
                check = subprocess.run([php, '-l', os.path.join(work, p)], capture_output=True, text=True)
                if check.returncode != 0:
                    once('panel' + before, f'the sharing sections were not put back: {p} would not be valid PHP')
                    return
        for p in PANEL:
            target = os.path.join(HESTIA, p)
            stat = os.stat(target)
            shutil.copyfile(os.path.join(work, p), target + '.new')
            os.chmod(target + '.new', stat.st_mode)
            os.chown(target + '.new', stat.st_uid, stat.st_gid)
            os.replace(target + '.new', target)
        say('put the sharing sections back into the mail account page')
    finally:
        shutil.rmtree(work, ignore_errors=True)


def shares():
    """Apply the shares again where the accounts of a mail domain changed since they last were."""
    rebuild = os.path.join(HESTIA, 'bin', 'v-rebuild-mail-account-shares')
    for conf in glob.glob('/home/*/conf/mail/*/'):
        passwd = os.path.join(conf, 'passwd')
        if not os.path.exists(passwd):
            continue
        if not any(os.path.exists(os.path.join(conf, n)) and os.path.getsize(os.path.join(conf, n)) for n in ('shares', 'shared-folders')):
            continue
        parts = conf.rstrip('/').split('/')
        user, domain = parts[2], parts[-1]
        stamp = os.path.join(STATE, f'accounts-{user}-{domain}')
        changed = os.stat(passwd).st_mtime_ns
        try:
            if int(open(stamp).read()) == changed:
                continue
        except (OSError, ValueError):
            pass
        if STATUS:
            say(f'PENDING  the accounts of {domain} changed: its shares are to be applied again')
            continue
        done = subprocess.run([rebuild, user, domain], capture_output=True, text=True)
        if done.returncode == 0:
            with open(stamp, 'w') as f:
                f.write(str(changed))
        else:
            once(f'rebuild{user}{domain}{changed}', f'the shares of {domain} could not be applied again: {(done.stdout + done.stderr).strip()[:200]}')


def webmail():
    """MailCraft as a webmail client (v-add-sys-mailcraft), once it was added: its templates and
    its place among the webmail clients."""
    if not os.path.exists(os.path.join(STATE, 'webmail-client')):
        return
    work = tempfile.mkdtemp(prefix='hestia-mail-shares-')
    try:
        made = subprocess.run([os.path.join(HERE, 'make-templates.py'), work], capture_output=True, text=True)
        if made.returncode != 0:
            return
        live = os.path.join(HESTIA, 'data/templates/mail')
        wrong = [name for sub in ('nginx', 'apache2') for name in sorted(os.listdir(os.path.join(work, sub)))
                 if not (os.path.exists(os.path.join(live, sub, name)) and filecmp.cmp(os.path.join(work, sub, name), os.path.join(live, sub, name), shallow=False))]
    finally:
        shutil.rmtree(work, ignore_errors=True)
    listed = False
    try:
        for line in read(os.path.join(HESTIA, 'conf/hestia.conf')).splitlines():
            if line.startswith('WEBMAIL_SYSTEM='):
                listed = 'mailcraft' in line.split('=', 1)[1].strip("'\"").split(',')
    except OSError:
        return
    if not wrong and listed:
        return
    if STATUS:
        say('MISSING  MailCraft as a webmail client (' + (', '.join(wrong) if wrong else 'not in WEBMAIL_SYSTEM') + ')')
        return
    done = subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-sys-mailcraft')], capture_output=True, text=True)
    say('put MailCraft back among the webmail clients' if done.returncode == 0 else
        'MailCraft could not be put back among the webmail clients: ' + (done.stdout + done.stderr).strip()[:200])


def policy():
    """Who may have personal accounts in MailCraft, as the users, mail domains and mailboxes are
    now (v-rebuild-mailcraft-accounts; it writes nothing when nothing changed)."""
    rebuild = os.path.join(HESTIA, 'bin', 'v-rebuild-mailcraft-accounts')
    if STATUS or not os.path.exists(rebuild):
        return
    done = subprocess.run([rebuild], capture_output=True, text=True)
    if done.returncode != 0:
        once('policy' + done.stdout + done.stderr, 'who may have personal accounts could not be written: ' + (done.stdout + done.stderr).strip()[:200])



def directory():
    """The organisations' contact lists, as the accounts and their names are now (it writes
    nothing when nothing changed)."""
    rebuild = os.path.join(HESTIA, 'bin', 'v-rebuild-mail-directory')
    if STATUS or not os.path.exists(rebuild):
        return
    done = subprocess.run([rebuild], capture_output=True, text=True)
    if done.returncode != 0:
        once('directory' + done.stdout + done.stderr, 'the contact lists could not be written: ' + (done.stdout + done.stderr).strip()[:200])


def exim():
    """Exim's rules that mark internal mail (exim-internal.py), once they were added: an update
    of Hestia that writes its own Exim configuration takes them out."""
    tool = os.path.join(HERE, 'exim-internal.py')
    if not os.path.exists(os.path.join(STATE, 'exim-internal')) or not os.path.exists(tool):
        return
    state = subprocess.run([tool, '--status'], capture_output=True, text=True)
    if 'MISSING' not in state.stdout:
        return
    if STATUS:
        say('MISSING  the rules in Exim that mark internal mail')
        return
    done = subprocess.run([tool], capture_output=True, text=True)
    text = (done.stdout + done.stderr).strip()
    if done.returncode == 0:
        say('put the rules that mark internal mail back into Exim')
    else:
        once('exim' + text, 'the rules that mark internal mail could not be put back into Exim: ' + text[:300])


def main():
    if os.geteuid() != 0:
        sys.exit('run as root')
    os.makedirs(STATE, exist_ok=True)
    if not os.path.isdir(os.path.join(HESTIA, 'bin')):
        return
    for step in (commands, delete_hook, panel, webmail, exim, policy, shares, directory):
        try:
            step()
        except Exception as e:  # one part failing doesn't stop the others
            say(f'{step.__name__}: {type(e).__name__}: {str(e)[:300]}')
    if STATUS:
        say('checked.')


main()
