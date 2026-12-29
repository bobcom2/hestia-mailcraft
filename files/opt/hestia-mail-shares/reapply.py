#!/usr/bin/env python3
"""Hestia: keep the mail sharing additions in place across Hestia's own updates.

An update of the hestia package puts its own files back: the two panel files of the mail
account's page, and v-delete-mail-account. This puts the additions back into them, restores the
v-* commands of this feature and its own panel pages (CrowdSec, the web firewall) when they are
missing or changed, puts SECURITY back into the panel's menu, and applies the shares again for
a mail domain whose accounts changed (so that an account deleted with an unpatched
v-delete-mail-account doesn't leave its shares to a new account of the same name).

It is run after every package installation (apt hook), every few minutes (timer), and by hand:

    /opt/hestia-mail-shares/reapply.py            put back what is missing; quiet when all is well
    /opt/hestia-mail-shares/reapply.py --status   say how things stand, change nothing

It never leaves a file half changed: each step of the panel's additions (panel/*.py) is made on
its own, in a copy of the files it edits, checked with PHP, and only then put in place. When a
new Hestia has changed a file so that a step no longer fits, that step's files are left as Hestia
has them (the panel works, without that addition; the other steps, the v-* commands and
MailCraft's Share Folder still work), and that is said in the log, naming the step, once per version.
"""
import base64
import contextlib
import filecmp
import glob
import hashlib
import json
import os
import re
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
STATE = '/var/lib/hestia-mail-shares'
LOG = '/var/log/hestia-mail-shares.log'
STATUS = '--status' in sys.argv

MAIL_ACC = ['web/edit/mail/index.php', 'web/templates/pages/edit_mail_acc.php']
MAIL_ADD = ['web/add/mail/index.php', 'web/templates/pages/add_mail_acc.php']
# Each step of the panel's additions: the script that makes it, the file and text that is there
# once it is made, the files the script edits, what it puts back (for the log), and the step it
# is made on top of (it is not tried when that one could not be made). Each step is its own
# change: one that no longer fits this Hestia leaves the others in place.
STEPS = [
    ('01-shared-with.py', 'web/edit/mail/index.php', 'v-list-mail-account-shares ', MAIL_ACC,
     'the "Shared with" section of the mail account page', None),
    ('02-shared-folders.py', 'web/edit/mail/index.php', 'v-list-mail-account-folder-shares ', MAIL_ACC,
     'the shared folders section of the mail account page', '01-shared-with.py'),
    ('03-new-folder.py', 'web/edit/mail/index.php', 'v-add-mail-account-folder ', MAIL_ACC,
     'the new folder field of the mail account page', '02-shared-folders.py'),
    ('04-names.py', 'web/add/mail/index.php', 'v-change-mail-account-name ', MAIL_ACC + MAIL_ADD,
     'the name field of the mail account pages', '03-new-folder.py'),
    ('05-from-name.py', 'web/edit/mail/index.php', 'v_from_name', MAIL_ACC + MAIL_ADD,
     'the From name field of the mail account pages', '04-names.py'),
    ('06-personal-accounts.py', 'web/edit/user/index.php', 'v-change-mailcraft-accounts ',
     ['web/edit/server/index.php', 'web/templates/pages/edit_server.php',
      'web/edit/user/index.php', 'web/templates/pages/edit_user.php',
      'web/edit/mail/index.php', 'web/templates/pages/edit_mail.php', 'web/templates/pages/edit_mail_acc.php'],
     'the MailCraft personal accounts setting (server, user, mail domain and mailbox pages)', None),
    ('07-crowdsec-menu.py', 'web/templates/includes/panel.php', '/list/crowdsec/', ['web/templates/includes/panel.php'],
     'the SECURITY menu', None),
    ('08-login-2fa-email.py', 'web/login/index.php', 'hcp_twofa_methods',
     ['web/login/index.php', 'web/templates/pages/login/login_2.php'],
     'two-factor authentication by email on the login page', None),
    ('09-user-2fa-email.py', 'web/edit/user/index.php', 'v-change-user-2fa-email ',
     ['web/edit/user/index.php', 'web/templates/pages/edit_user.php'],
     'the two-factor authentication by email setting of the Edit User page', '08-login-2fa-email.py'),
    ('10-user-alerts.py', 'web/edit/user/index.php', 'v-change-user-alerts ',
     ['web/edit/user/index.php', 'web/templates/pages/edit_user.php'],
     'the Email alerts settings of the Edit User page', None),
    ('11-dns-cloudflare.py', 'web/templates/pages/list_dns_rec.php', 'cf_proxy',
     ['web/list/dns/index.php', 'web/templates/pages/list_dns_rec.php'],
     'the Cloudflare proxy switch of the DNS records page', None),
    ('12-dns-record-cloudflare.py', 'web/edit/dns/index.php', 'cf_rec_proxy',
     ['web/edit/dns/index.php', 'web/templates/pages/edit_dns_rec.php'],
     'the Cloudflare proxy choice of the Edit DNS Record page', None),
    ('13-dns-add-cloudflare.py', 'web/add/dns/index.php', 'cf_zone_info',
     ['web/add/dns/index.php', 'web/templates/pages/add_dns_rec.php'],
     'the Cloudflare proxy choice of the Add DNS Record page', None),
    ('14-dns-list-cloudflare.py', 'web/templates/pages/list_dns.php', 'cf_domains',
     ['web/list/dns/index.php', 'web/templates/pages/list_dns.php'],
     'the Cloudflare column of the DNS domains list', None),
    ('15-web-apps.py', 'web/templates/pages/list_web.php', '/list/apps/',
     ['web/templates/pages/list_web.php'],
     'the Apps button and app links of the web domains list', None),
    ('16-migrate-button.py', 'web/templates/pages/list_user.php', '/list/migrate/',
     ['web/templates/pages/list_user.php'],
     'the Migrate button of the users list', None),
    ('17-web-subdomain-dns.py', 'web/add/web/index.php', 'hcp_parent_zone',
     ['web/add/web/index.php'],
     'no zone of its own for a subdomain whose parent zone the user has (adding a web domain)', None),
    ('18-maintenance-button.py', 'web/templates/pages/list_services.php', '/list/maintenance/',
     ['web/templates/pages/list_services.php'],
     'the Maintenance button of the server page', None),
    ('19-maintenance-banner.py', 'web/templates/includes/panel.php', 'v-change-user-timezone',
     ['web/templates/includes/panel.php'],
     'the maintenance banner on every panel page', None),
    ('20-front-address.py', 'web/inc/helpers.php', 'HTTP_X_HESTIA_FRONT',
     ['web/inc/helpers.php'],
     "the visitor's address when the panel is reached through the security dashboard's own address", None),
    ('21-script-version.py', 'web/templates/includes/js.php', '$customScript->getMTime()',
     ['web/templates/includes/js.php'],
     'the change time in the address of the scripts in js/custom_scripts', None),
    ('22-csrf-dashboard.py', 'web/inc/prevent_csrf.php', 'hcp_csrf_trusted',
     ['web/inc/prevent_csrf.php'],
     "no CSRF error between the panel and the security dashboard's own address, or from a bookmark of either", None),
    ('23-login-resend-inside.py', 'web/templates/pages/login/login_2.php', 'form="twofa-resend"',
     ['web/templates/pages/login/login_2.php'],
     'the "Send a new code" button inside the login box', '08-login-2fa-email.py'),
    ('24-footprint.py', 'web/inc/main.php', 'hcp_footprint.php',
     ['web/inc/main.php', 'web/login/index.php'],
     'visitor footprints: the guest visitor id and its linking to the account at login', '08-login-2fa-email.py'),
    ('26-passkeys.py', 'web/login/index.php', 'hcp_passkeys',
     ['web/login/index.php', 'web/templates/pages/login/login_2.php'],
     'passkeys on the login page', '23-login-resend-inside.py'),
    ('27-device-check.py', 'web/inc/prevent_csrf.php', '"/device-check/index.php"',
     ['web/inc/prevent_csrf.php'],
     'the computer check as one of the panel\'s ways in (its script is fetched with no referrer)', '22-csrf-dashboard.py'),
    ('28-mdm.py', 'web/inc/main.php', 'hcp_mdm.php',
     ['web/inc/main.php', 'web/inc/prevent_csrf.php'],
     'the device gate: a lost, retired or failing device is refused at the panel', '27-device-check.py'),
    ('29-mdm-windows.py', 'web/inc/prevent_csrf.php', '"/mdm/windows.php"',
     ['web/inc/prevent_csrf.php'],
     "the page Windows' management client calls as one of the panel's ways in", '28-mdm.py'),
    ('30-mdm-app.py', 'web/inc/prevent_csrf.php', '"/mdm/app.php"',
     ['web/inc/prevent_csrf.php'],
     "the page the Hestia app for Android calls as one of the panel's ways in", '29-mdm-windows.py'),
    ('32-mdm-apple.py', 'web/inc/prevent_csrf.php', '"/mdm/apple.php"',
     ['web/inc/prevent_csrf.php'],
     "the page iPhones, iPads and Macs call for device management as one of the panel's ways in", '30-mdm-app.py'),
    ('33-mdm-accept.py', 'web/inc/prevent_csrf.php', '"/mdm/accept.php"',
     ['web/inc/prevent_csrf.php'],
     "the page where a person accepts a device checked out to them, as one of the panel's ways in", '32-mdm-apple.py'),
    ('34-trusted-device.py', 'web/login/index.php', 'hcp_td_check',
     ['web/login/index.php', 'web/templates/pages/login/login_2.php', 'web/templates/pages/login/login_1.php',
      'web/templates/pages/login/login_a.php'],
     'trusted devices: a browser trusted at sign-in skips the second factor while its sign-ins look as usual',
     '26-passkeys.py'),
    ('31-device-alerts.py', 'web/templates/pages/edit_user.php', '"DEVICES" => _(',
     ['web/templates/pages/edit_user.php'],
     'the Devices tick box of the Email alerts on the Edit User page', '10-user-alerts.py'),
    ('35-admin-sso.py', 'web/templates/pages/edit_mail_acc.php', 'hcp_can("mail_open")', MAIL_ACC,
     'the Open mailbox buttons for administrators on the mail account page (admin mailbox SSO)', '06-personal-accounts.py'),
    ('25-mail-from.py', 'web/inc/mail-wrapper.php', 'data["config"]["FROM_EMAIL"]',
     ['web/inc/mail-wrapper.php'],
     "the server's FROM_EMAIL as the sender of mail sent from the command line", None),
    ('37-mail-theme.py', 'web/inc/main.php', 'hcp_mail_theme_page(', ['web/inc/main.php'],
     "Hestia's own mail (backups, password resets, Let's Encrypt) in the server's one look", None),
    ('36-mail-ses-button.py', 'web/templates/pages/list_mail.php', '/list/ses/',
     ['web/templates/pages/list_mail.php'],
     'the Amazon SES button of the mail domains list', None),
    ('38-tunnel.py', 'web/inc/prevent_csrf.php', '"/tunnel/index.php"',
     ['web/inc/prevent_csrf.php'],
     "the page joined PCs' tunnel setup calls, as one of the panel's ways in", '27-device-check.py'),
    ('39-login-phrase.py', 'web/login/index.php', 'hcp_ph_remember',
     ['web/login/index.php', 'web/templates/pages/login/login_1.php'],
     'the security phrase on the password page', '34-trusted-device.py'),
    ('41-leaked-passwords.py', 'web/reset/index.php', 'v-check-sys-password', ['web/reset/index.php', 'web/reset/mail/index.php'],
     'why a new password was not taken', None),
    ('40-user-phrase.py', 'web/edit/user/index.php', 'v_phrase_own',
     ['web/edit/user/index.php', 'web/templates/pages/edit_user.php'],
     'the security phrase setting of the Edit User page', '09-user-2fa-email.py'),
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


def webfiles():
    """The panel's pages of this feature (web/ here mirrors Hestia's web/), when missing or changed."""
    root = os.path.join(HERE, 'web')
    for folder, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            source = os.path.join(folder, name)
            target = os.path.join(HESTIA, 'web', os.path.relpath(source, root))
            if os.path.exists(target) and filecmp.cmp(source, target, shallow=False):
                continue
            if STATUS:
                say(f'MISSING  {target}')
                continue
            where = os.path.dirname(target)
            if not os.path.isdir(where):
                os.makedirs(where, mode=0o755)
                os.chown(where, 0, 0)
            shutil.copyfile(source, target + '.new')
            os.chmod(target + '.new', 0o644)
            os.chown(target + '.new', 0, 0)
            os.replace(target + '.new', target)
            say(f'restored {target}')


ROLE_HOOK = """# Standard role mailboxes (postmaster@, webmaster@, abuse@)
if [ "${MAIL_ROLE_ACCOUNTS:-no}" = 'yes' ]; then
	$BIN/v-add-mail-domain-role-accounts "$user" "$domain" > /dev/null 2>&1
fi

"""
ROLE_BEFORE = '# Run extension trigger\nif [ -x "$HESTIA/data/extensions/add-mail-domain.sh" ]; then'

SETUP_HOOK = """# Mail apps set themselves up (v-manage-mail-setup): the names and SRV records the apps ask for
# are added now, not at the next hourly run. In the background: it looks names up in public DNS.
if [ "$MAIL_SETUP_NAMES" = 'yes' ] && [ -x "$BIN/v-manage-mail-setup" ]; then
	(nohup "$BIN/v-manage-mail-setup" apply "$domain" > /dev/null 2>&1 &)
fi

"""
SETUP_AFTER = 'log_event "$OK" "$ARGUMENTS"\n\n'


def setup_hook():
    """New mail domains get the names mail apps look for at once (v-manage-mail-setup)."""
    path = os.path.join(HESTIA, 'bin/v-add-mail-domain')
    try:
        text = read(path)
    except OSError:
        return
    if 'v-manage-mail-setup' in text:
        return
    if STATUS:
        say(f'MISSING  the mail apps hook in {path} (the hourly run covers for it)')
        return
    if text.count(SETUP_AFTER) != 1:
        once('setup' + hashlib.sha256(text.encode()).hexdigest(),
             f'{path} has changed in this Hestia: the mail apps hook was not put back (the hourly run covers for it)')
        return
    mode = os.stat(path).st_mode
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text.replace(SETUP_AFTER, SETUP_AFTER + SETUP_HOOK))
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)
    say(f'put the mail apps hook back into {path}')


# The HestiaCP files a step here edits are named by their path (bin/...): the fork's copies of
# those aren't published for the update manager (.github/scripts/hcp-installer-sync.py), which
# would take the step's edit for somebody's own change.
def role_hook():
    """New mail domains get their role mailboxes (v-add-mail-domain-role-accounts)."""
    path = os.path.join(HESTIA, 'bin/v-add-mail-domain')
    try:
        text = read(path)
    except OSError:
        return
    if 'v-add-mail-domain-role-accounts' in text:
        return
    if STATUS:
        say(f'MISSING  the role mailboxes hook in {path}')
        return
    if text.count(ROLE_BEFORE) != 1:
        once('role' + hashlib.sha256(text.encode()).hexdigest(),
             f'{path} has changed in this Hestia: the role mailboxes hook was not put back')
        return
    mode = os.stat(path).st_mode
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text.replace(ROLE_BEFORE, ROLE_HOOK + ROLE_BEFORE))
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)
    say(f'put the role mailboxes hook back into {path}')


# A new password that is on the list of leaked passwords, or is the one in use now, isn't taken
# (v-check-sys-password: the kit puts this back into the commands that set one; {name: (who, what follows)})
PW_NEW = """# Leaked passwords, and the one in use now, are not taken (v-check-sys-password)
if [ -n "$password" ] && [ -x "$BIN/v-check-sys-password" ]; then
	leaked=$(printf '%s\\n' "$password" | "$BIN/v-check-sys-password" new "WHO" 2> /dev/null)
	if [ $? -eq 2 ]; then
		check_result "$E_INVALID" "$leaked"
	fi
fi

"""
PW_NEW_BEFORE = '# Perform verification if read-only mode is enabled\n'
PW_SIGNIN = """# The owner is told when this password, which was right, is a leaked one (v-check-sys-password)
if [ -x "$BIN/v-check-sys-password" ]; then
	(printf '%s\\n' "$password" | nohup "$BIN/v-check-sys-password" signin "$user") > /dev/null 2>&1 &
fi

"""
PW_SIGNIN_BEFORE = 'if [ -n "$return_hash" ]; then\n\techo $hash\n'
PW_HOOKS = (
    ('bin/v-change-mail-account-password', PW_NEW.replace('WHO', '$account@$domain'), PW_NEW_BEFORE),
    ('bin/v-change-user-password', PW_NEW.replace('WHO', '$user'), PW_NEW_BEFORE),
    ('bin/v-add-mail-account', PW_NEW.replace(' "WHO"', ''), PW_NEW_BEFORE),
    ('bin/v-add-user', PW_NEW.replace(' "WHO"', ''), PW_NEW_BEFORE),
    ('bin/v-check-user-password', PW_SIGNIN, PW_SIGNIN_BEFORE),
)


def with_hook(text, hook, before):
    """TEXT with HOOK put in, None when the place for it is not there."""
    return text.replace(before, hook + before) if text.count(before) == 1 else None


def password_hooks():
    for name, hook, before in PW_HOOKS:
        path = os.path.join(HESTIA, name)
        try:
            text = read(path)
        except OSError:
            continue
        if 'v-check-sys-password' in text:
            continue
        if STATUS:
            say(f'MISSING  the leaked passwords hook in {path}')
            continue
        new = with_hook(text, hook, before)
        if new is None:
            once('leaked' + hashlib.sha256(text.encode()).hexdigest(),
                 f'{path} has changed in this Hestia: the leaked passwords hook was not put back')
            continue
        mode = os.stat(path).st_mode
        with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
            f.write(new)
        os.chmod(path + '.new', mode)
        os.replace(path + '.new', path)
        say(f'put the leaked passwords hook back into {path}')


def roundcube_driver():
    """Roundcube's password form says why a new password was not taken: the driver kept in the kit."""
    path = '/var/lib/roundcube/plugins/password/drivers/hestia.php'
    try:
        text = read(path)
    except OSError:
        return
    if 'error refused: ' in text or text.count(DRIVER_OLD) != 1:
        return
    if STATUS:
        say(f'MISSING  the reason for a refused password in {path}')
        return
    stat = os.stat(path)
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text.replace(DRIVER_OLD, DRIVER_NEW))
    os.chmod(path + '.new', stat.st_mode)
    os.chown(path + '.new', stat.st_uid, stat.st_gid)
    os.replace(path + '.new', path)
    say(f'put the reason for a refused password into {path}')


DRIVER_OLD = """			return PASSWORD_SUCCESS;
		} else {
"""
DRIVER_NEW = """			return PASSWORD_SUCCESS;
		} elseif (preg_match('/^error refused: ([^\\r\\n]+)/m', $result, $why)) {
			// not taken: a leaked password, or the one in use now
			return ["code" => PASSWORD_ERROR, "message" => $why[1]];
		} else {
"""


def delete_hook():
    path = os.path.join(HESTIA, 'bin/v-delete-mail-account')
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


def panel_step(script, files, what):
    """One step of the panel's additions, on its own: the script is run on a copy of the files it
    edits (as they are now, with the steps before it in place), the files it changed are checked
    with PHP and only then put in place. True when it was made."""
    before = script + ''.join(hashlib.sha256(read(os.path.join(HESTIA, p)).encode()).hexdigest() for p in files)

    def failed(which, why):
        names = ', '.join(p[len('web/'):] if p.endswith('/index.php') else os.path.basename(p) for p in which)
        once(before, f'{script}: {names} {"has" if len(which) == 1 else "have"} changed in this Hestia, '
             f'{what} was not put back. {why}'[:600])
        return False

    work = tempfile.mkdtemp(prefix='hestia-mail-shares-')
    try:
        for p in files:
            os.makedirs(os.path.dirname(os.path.join(work, p)), exist_ok=True)
            shutil.copyfile(os.path.join(HESTIA, p), os.path.join(work, p))
        argv = sys.argv
        try:
            with open(os.devnull, 'w') as quiet, contextlib.redirect_stdout(quiet):
                sys.argv = [script, os.path.join(work, 'web')]
                runpy.run_path(os.path.join(HERE, 'panel', script), run_name='__main__')
        except (Exception, SystemExit) as e:  # an anchor that is no longer there is an AssertionError
            if not (isinstance(e, SystemExit) and e.code in (None, 0)):
                named = [p for p in files if p in str(e)]  # the file whose anchor is gone
                return failed(named or files, f'{type(e).__name__}: {str(e).replace(work + os.sep, "")[:200]}')
        finally:
            sys.argv = argv
        changed = [p for p in files if not filecmp.cmp(os.path.join(work, p), os.path.join(HESTIA, p), shallow=False)]
        if not changed:
            return failed(files, 'The step changed nothing.')
        php = os.path.join(HESTIA, 'php/bin/php')
        if os.path.exists(php):
            for p in changed:
                check = subprocess.run([php, '-l', os.path.join(work, p)], capture_output=True, text=True)
                if check.returncode != 0:
                    return failed([p], 'It would not be valid PHP: ' + (check.stdout + check.stderr).replace(work, '').strip()[:200])
        for p in changed:
            target = os.path.join(HESTIA, p)
            stat = os.stat(target)
            shutil.copyfile(os.path.join(work, p), target + '.new')
            os.chmod(target + '.new', stat.st_mode)
            os.chown(target + '.new', stat.st_uid, stat.st_gid)
            os.replace(target + '.new', target)
        say(f'{script}: put {what} back')
        return True
    finally:
        shutil.rmtree(work, ignore_errors=True)


def panel():
    missing = set()  # the steps that are not in place (still missing, or could not be made now)
    for script, where, marker, files, what, after in STEPS:
        try:
            if marker in read(os.path.join(HESTIA, where)):
                continue
        except OSError as e:
            missing.add(script)
            once(script + 'missing' + where, f'{script}: {where} is not in this Hestia, {what} was not put back ({e.strerror})')
            continue
        if STATUS:
            say(f'MISSING  {what} ({script})')
            missing.add(script)
            continue
        try:
            if after in missing:
                made = False
                once(script + 'after' + ''.join(hashlib.sha256(read(os.path.join(HESTIA, p)).encode()).hexdigest() for p in files),
                     f'{script}: {what} was not put back, as {after} (which it is made on top of) could not be')
            else:
                made = panel_step(script, files, what)
        except Exception as e:  # one step failing doesn't stop the others
            made = False
            once(script + type(e).__name__ + str(e), f'{script}: {what} was not put back. {type(e).__name__}: {str(e)[:300]}')
        if not made:
            missing.add(script)
    twofa_email_guard()


def twofa_email_guard():
    """Codes by email are only asked for by the patched login page (08). When it is not in place
    (a Hestia update changed it so the step no longer fits) while users have them on, those users
    log in with their password alone: say so loudly, in the panel's notifications too."""
    login = os.path.join(HESTIA, 'web', 'login', 'index.php')
    try:
        if 'hcp_twofa_methods' in read(login):
            return
    except OSError:
        return
    users = sorted(os.path.basename(os.path.dirname(p)) for p in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'twofa-email'))
                   if read(p).strip() == 'yes')
    if not users:
        return
    text = ('two-factor authentication by email is NOT asked for at login (the login page of this '
            'Hestia could not be changed); these users log in with their password alone: ' + ', '.join(users))
    if STATUS:
        say('MISSING  ' + text)
        return
    mark = os.path.join(STATE, 'said-' + hashlib.sha256(('twofa-guard' + read(login)).encode()).hexdigest()[:16])
    if os.path.exists(mark):
        return
    say(text)
    admin = 'admin'
    try:
        for line in read(os.path.join(HESTIA, 'conf', 'hestia.conf')).splitlines():
            if line.startswith('ROOT_USER='):
                admin = line.split('=', 1)[1].strip("'\"") or admin
    except OSError:
        pass
    subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), admin,
                    'Two-factor authentication by email is not enforced', text[0].upper() + text[1:] + '.'],
                   capture_output=True)
    open(mark, 'w').close()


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


def firewall():
    """The web firewall of the users' domains in nginx (v-rebuild-web-firewall: its geo file and
    the domains' includes, which a rebuild of a domain's configuration may take out; it writes
    nothing and reloads nothing when nothing changed)."""
    rebuild = os.path.join(HESTIA, 'bin', 'v-rebuild-web-firewall')
    if STATUS or not os.path.exists(rebuild):
        return
    done = subprocess.run([rebuild], capture_output=True, text=True)
    if done.returncode != 0:
        once('firewall' + done.stdout + done.stderr, 'the web firewall could not be written: ' + (done.stdout + done.stderr).strip()[:200])


RESTIC_CRON = '40 05 * * * sudo /usr/local/hestia/bin/v-backup-users-restic'
ALERTS_CRON = '17 * * * * sudo /usr/local/hestia/bin/v-check-alerts'
CROWDSEC_CACHE_CRON = '* * * * * sudo /usr/local/hestia/bin/v-update-crowdsec-cache'
CROWDSEC_OWN_CRON = '17 * * * * sudo /usr/local/hestia/bin/v-update-crowdsec-own-allowlist quiet'
PATCH_CRON = '1-59/5 * * * * sudo /usr/local/hestia/bin/v-update-sys-patches quiet'
CROWDSEC_BLOCKLISTS_CRON = '23 */6 * * * sudo /usr/local/hestia/bin/v-update-crowdsec-blocklists'
TRAP_CATCHES_CRON = '41 * * * * sudo /usr/local/hestia/bin/v-update-trap-catches'
CLOUDFLARE_CRON = '*/5 * * * * sudo /usr/local/hestia/bin/v-update-cloudflare-zones'
SES_CRON = '3-59/10 * * * * sudo /usr/local/hestia/bin/v-update-ses-domains'
SSL_AUTO_CRON = '2-59/5 * * * * sudo /usr/local/hestia/bin/v-update-web-ssl-auto'
MAINTENANCE_CRON = '* * * * * sudo /usr/local/hestia/bin/v-check-sys-maintenance'
SECURITY_HISTORY_CRON = '*/5 * * * * sudo /usr/local/hestia/bin/v-update-security-history'
RESTORE_TEST_CRON = '30 07 * * * sudo /usr/local/hestia/bin/v-check-restore-test'
SERVER_BACKUP_CRON = '20 06 * * * sudo /usr/local/hestia/bin/v-backup-sys-server'
PUBLIC_IP_CRON = '1-59/5 * * * * sudo /usr/local/hestia/bin/v-update-sys-public-ip quiet'


def cloudflare():
    """The 5-minute copy of the DNS zones put on Cloudflare (v-update-cloudflare-zones; it does
    nothing until a Cloudflare token is set)."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-cloudflare-zones')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-cloudflare-zones' in now.stdout:
        return
    if STATUS:
        say('MISSING  the Cloudflare DNS copy (v-update-cloudflare-zones) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + CLOUDFLARE_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the Cloudflare DNS copy (v-update-cloudflare-zones) back into the crontab of hestiaweb')
    else:
        once('cloudflare' + done.stderr, 'the Cloudflare DNS copy could not be scheduled: ' + done.stderr.strip()[:200])


def ses():
    """The 10-minute Amazon SES run (v-update-ses-domains: verification, relays, automatic domains;
    it does nothing until an AWS key is connected)."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-ses-domains')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-ses-domains' in now.stdout:
        return
    if STATUS:
        say('MISSING  the Amazon SES check (v-update-ses-domains) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + SES_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the Amazon SES check (v-update-ses-domains) into the crontab of hestiaweb')
    else:
        once('ses' + done.stderr, 'the Amazon SES check could not be scheduled: ' + done.stderr.strip()[:200])


def public_ip():
    """The 5-minute check for a new public IP address from the provider (v-update-sys-public-ip)."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-sys-public-ip')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-sys-public-ip' in now.stdout:
        return
    if STATUS:
        say('MISSING  the public IP check (v-update-sys-public-ip) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + PUBLIC_IP_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the public IP check (v-update-sys-public-ip) back into the crontab of hestiaweb')
    else:
        once('public_ip' + done.stderr, 'the public IP check could not be scheduled: ' + done.stderr.strip()[:200])


# Web apps follow their web domain (v-add-web-app): deleted with it, stopped while it is suspended
WEB_HOOK = '''# Its web app (HestiaCP kit: v-add-web-app): {what}
if [ -x "$BIN/{cmd}" ] && [ -e "$HESTIA/data/users/$user/apps/$domain.conf" ]; then
	$BIN/{cmd} "$user" "$domain"{arg} > /dev/null 2>&1
fi

'''
WEB_HOOKS = [
    ('v-delete-web-domain', 'v-delete-web-app', '',
     '# Logging\n$BIN/v-log-action "$user" "Info" "Web" "Deleted web domain',
     "removed with the domain (its files went with it)"),
    ('v-suspend-web-domain', 'v-change-web-app-state', ' suspend',
     '# Logging\n$BIN/v-log-action "system" "Info" "Web" "Suspended web domain',
     "stopped while the domain is suspended"),
    ('v-unsuspend-web-domain', 'v-change-web-app-state', ' unsuspend',
     '# Logging\n$BIN/v-log-action "system" "Info" "Web" "Unsuspended web domain',
     "started again when it ran before the suspension"),
]


DNS_HOOK = '''# Its DNS records (HestiaCP kit: v-add-dns-on-web-domain): A/AAAA in the user's zone of the parent
# domain, when the domain is a subdomain of one
if [ -x "$BIN/v-add-dns-on-web-domain" ]; then
	$BIN/v-add-dns-on-web-domain "$user" "$domain" "$restart" > /dev/null 2>&1
fi

'''
DNS_BEFORE = '# Logging\n$BIN/v-log-action "$user" "Info" "Web" "Added new web domain'


def web_dns_hook():
    """The subdomain DNS records hook in v-add-web-domain (an update of HestiaCP puts its own
    command back without it)."""
    path = os.path.join(HESTIA, 'bin', 'v-add-web-domain')
    try:
        text = read(path)
    except OSError:
        return
    if 'HestiaCP kit: v-add-dns-on-web-domain' in text:
        return
    if STATUS:
        say(f'MISSING  the subdomain DNS hook in {path}')
        return
    if text.count(DNS_BEFORE) != 1:
        once('dnshook' + hashlib.sha256(text.encode()).hexdigest(),
             f'{path} has changed in this Hestia: the subdomain DNS hook was not put back (v-add-dns-on-web-domain USER DOMAIN still works by hand)')
        return
    mode = os.stat(path).st_mode
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text.replace(DNS_BEFORE, DNS_HOOK + DNS_BEFORE))
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)
    say(f'put the subdomain DNS hook into {path}')


def web_hooks():
    """The web apps' lines in HestiaCP's web domain commands (an update of HestiaCP puts its own
    commands back without them; the plural commands, used for a whole user, go through these)."""
    for name, cmd, arg, before, what in WEB_HOOKS:
        path = os.path.join(HESTIA, 'bin', name)
        try:
            text = read(path)
        except OSError:
            continue
        if 'HestiaCP kit: v-add-web-app' in text:
            continue
        if STATUS:
            say(f'MISSING  the web apps hook in {path}')
            continue
        if text.count(before) != 1:
            once('webhook' + name + hashlib.sha256(text.encode()).hexdigest(),
                 f'{path} has changed in this Hestia: the web apps hook was not put back (the timer still stops the apps of deleted domains)')
            continue
        hook = WEB_HOOK.replace('{what}', what).replace('{cmd}', cmd).replace('{arg}', arg)
        mode = os.stat(path).st_mode
        with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
            f.write(text.replace(before, hook + before))
        os.chmod(path + '.new', mode)
        os.replace(path + '.new', path)
        say(f'put the web apps hook into {path}')


def skel_page():
    """The placeholder page new web domains start with (public_html/index.html in HestiaCP's web
    skeleton): the kit's maintenance page, which reloads itself once the real site is there."""
    source = os.path.join(HERE, 'templates', 'skel', 'public_html', 'index.html')
    dest = os.path.join(HESTIA, 'data', 'templates', 'web', 'skel', 'public_html', 'index.html')
    if not os.path.exists(source) or not os.path.isdir(os.path.dirname(dest)):
        return
    if os.path.exists(dest) and filecmp.cmp(source, dest, shallow=False):
        return
    if STATUS:
        say(f'MISSING  {dest}')
        return
    shutil.copyfile(source, dest + '.new')
    os.chmod(dest + '.new', 0o644)
    os.replace(dest + '.new', dest)
    say(f'restored {dest}')


def app_templates():
    """The kit's nginx proxy templates (hestia-app of web apps, hestia-security of the security
    dashboard's own address), in HestiaCP's templates."""
    target = os.path.join(HESTIA, 'data', 'templates', 'web', 'nginx')
    if not os.path.isdir(target):
        return
    changed = False
    for name in ('hestia-app.tpl', 'hestia-app.stpl', 'hestia-security.tpl', 'hestia-security.stpl',
                 'hestia-devicecheck.tpl', 'hestia-devicecheck.stpl', 'hestia-signin.tpl', 'hestia-signin.stpl'):
        source = os.path.join(HERE, 'templates', 'nginx', name)
        dest = os.path.join(target, name)
        if not os.path.exists(source) or (os.path.exists(dest) and filecmp.cmp(source, dest, shallow=False)):
            continue
        if STATUS:
            say(f'MISSING  {dest}')
            continue
        shutil.copyfile(source, dest + '.new')
        os.chmod(dest + '.new', 0o644)
        os.replace(dest + '.new', dest)
        say(f'restored {dest}')
        changed = True
    if STATUS or not changed:
        return
    # The domains on the template: their nginx configuration written again from the new one
    rebuilt = []
    for conf in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'web.conf')):
        user = conf.split(os.sep)[-2]
        for line in read(conf).splitlines():
            if ("PROXY='hestia-app'" in line or "PROXY='hestia-security'" in line) and "DOMAIN='" in line:
                domain = line.split("DOMAIN='", 1)[1].split("'", 1)[0]
                if subprocess.run([os.path.join(HESTIA, 'bin', 'v-rebuild-web-domain'), user, domain, 'no'], capture_output=True).returncode == 0:
                    rebuilt.append(domain)
    if rebuilt:
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-restart-proxy')], capture_output=True)
        say('nginx template changed: rebuilt ' + ', '.join(rebuilt))


def apps():
    """Each web app's service, as its settings say (after a reinstall, or a HestiaCP restore); an app
    whose web domain or user is gone is stopped and its service removed (its files stay)."""
    tool = os.path.join(HESTIA, 'bin', 'v-change-web-app')
    lib = os.path.join(HERE, 'lib')
    if not os.path.exists(tool) or not glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'apps', '*.conf')):
        return
    sys.path.insert(0, lib)
    import hcp_apps as ap
    if not ap.firewall_ok():
        if STATUS:
            say("MISSING  the firewall rules of the web apps' ports (HESTIA-APPS)")
        else:
            ap.sync_firewall()
            say("put back the firewall rules of the web apps' ports (HESTIA-APPS)")
    for user, domain, app in list(ap.all_apps()):
        unit = os.path.join(ap.UNIT_DIR, ap.unit_name(user, domain) + '.service')
        try:
            gone = domain not in ap.web_domains(user)
        except Exception:  # noqa: BLE001 - a user being deleted
            gone = True
        # A web domain being deleted is gone from HestiaCP's list some seconds before its hook removes
        # the app: an app counts as left behind only when its domain has been gone for 2 minutes
        mark = os.path.join(STATE, f'app-gone-{user}-{domain}')
        if not gone:
            if os.path.exists(mark):
                os.unlink(mark)
        else:
            if STATUS:
                say(f'ORPHAN   the web app of {domain} ({user}): its domain is gone')
                continue
            if not os.path.exists(mark):
                open(mark, 'w').close()
                continue
            if time.time() - os.path.getmtime(mark) < 120:
                continue
            done = subprocess.run([os.path.join(HESTIA, 'bin', 'v-delete-web-app'), user, domain], capture_output=True, text=True)
            os.unlink(mark)
            if done.returncode == 0:
                say(f'the web app of {domain} ({user}) was removed: its web domain is gone')
            else:
                once('appgone' + user + domain, f'the web app of {domain} ({user}) could not be removed: {(done.stdout + done.stderr).strip()[:200]}')
            continue
        if not os.path.exists(unit):
            if STATUS:
                say(f'MISSING  the service of the web app of {domain} ({user})')
                continue
            try:
                ap.write_service(user, domain, app)
                say(f'put back the service of the web app of {domain} ({user})')
            except Exception as e:  # noqa: BLE001 - one app failing doesn't stop the others
                once('app' + user + domain + str(e), f'the web app of {domain} ({user}) could not be put back: {e}')
        # Its routing: the port include (the whole domain) or the paths' locations (ROUTE paths)
        wanted = ap.route_paths(user, domain) if app.get('ROUTE') == 'paths' else [ap.include_path(user, domain)]
        if not all(os.path.exists(p) for p in wanted):
            if STATUS:
                say(f'MISSING  the routing of the web app of {domain} ({user})')
                continue
            try:
                ap.write_routes(user, domain, app)
                ap.reload_proxy()
                say(f'put back the routing of the web app of {domain} ({user})')
            except Exception as e:  # noqa: BLE001
                once('route' + user + domain + str(e), f'the routing of the web app of {domain} ({user}) could not be put back: {e}')
            continue
        # Written by an older kit: the paths' locations and the service are made again from the
        # settings (the maintenance notice's JSON and uncompressed pages; HESTIA_MAINTENANCE_FILE)
        if app.get('ROUTE') == 'paths' and any(read(p) != ap.route_text(app) for p in wanted):
            if STATUS:
                say(f'OLD      the routing of the web app of {domain} ({user})')
                continue
            try:
                ap.write_routes(user, domain, app)
                ap.reload_proxy()
                say(f'brought the routing of the web app of {domain} ({user}) up to date')
            except Exception as e:  # noqa: BLE001
                once('route2' + user + domain + str(e), f'the routing of the web app of {domain} ({user}) could not be brought up to date: {e}')
        launcher = os.path.join(ap.LAUNCH_DIR, f'{user}-{domain}.sh')
        if os.path.exists(launcher) and 'HESTIA_MAINTENANCE_FILE' not in read(launcher):
            if STATUS:
                say(f'OLD      the service of the web app of {domain} ({user})')
                continue
            try:
                ap.write_service(user, domain, app)
                say(f'brought the service of the web app of {domain} ({user}) up to date (used from its next restart)')
            except Exception as e:  # noqa: BLE001
                once('app2' + user + domain + str(e), f'the service of the web app of {domain} ({user}) could not be brought up to date: {e}')


def app_notices():
    """The web apps' maintenance notice (v-update-web-app-notice --missing): apps never looked at
    get looked at once, and built pages that lost the notice script get it back."""
    tool = os.path.join(HESTIA, 'bin', 'v-update-web-app-notice')
    if STATUS or not os.path.exists(tool) or not glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'apps', '*.conf')):
        return
    done = subprocess.run([tool, '--missing'], capture_output=True, text=True, timeout=900)
    for line in done.stdout.splitlines():
        say('app notice: ' + ' '.join(line.split()))
    if done.returncode != 0:
        once('appnotice' + done.stdout[-200:], 'the web apps\' maintenance notices could not be set up: ' + (done.stdout + done.stderr).strip()[-200:])


def crowdsec_blocklists():
    """The 6-hourly refresh of the blocklists added in the panel (v-update-crowdsec-blocklists)."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-crowdsec-blocklists')) or not os.path.exists('/usr/bin/cscli'):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-crowdsec-blocklists' in now.stdout:
        return
    if STATUS:
        say('MISSING  the 6-hourly blocklist refresh (v-update-crowdsec-blocklists) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + CROWDSEC_BLOCKLISTS_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the 6-hourly blocklist refresh (v-update-crowdsec-blocklists) back into the crontab of hestiaweb')
    else:
        once('crowdsec-blocklists' + done.stderr, 'the blocklist refresh could not be scheduled: ' + done.stderr.strip()[:200])


TRAPSHARE_UNIT = '/etc/systemd/system/hestia-trapshare.service'
TRAPSHARE_UNIT_TEXT = f"""# HestiaCP kit (lib/hcp_trapshare.py): the trap catches collector on 127.0.0.1:8798, behind the
# security dashboard's nginx at /trap-catches/. Only on the server that publishes the shared list.
[Unit]
Description=HestiaCP kit: trap catches collector
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 -I -B {HERE}/lib/hcp_trapshare.py
DynamicUser=yes
StateDirectory=hestia-trapshare
StateDirectoryMode=0750
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
MemoryMax=200M

[Install]
WantedBy=multi-user.target
"""
TRAP_SEND_CRON = '%d * * * * sudo /usr/local/hestia/bin/v-send-trap-catches'


def _cron_has(line_part, line):
    """LINE in hestiaweb's crontab (once). True when it is there now."""
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0:
        return False
    if line_part in now.stdout:
        return True
    if STATUS:
        say('MISSING  %s in the crontab of hestiaweb' % line_part)
        return False
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + line + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put %s into the crontab of hestiaweb' % line_part)
        return True
    once(line_part + done.stderr, '%s could not be scheduled: %s' % (line_part, done.stderr.strip()[:200]))
    return False


def trap_catches():
    """The trap catches (lib/hcp_trapcatches.py). On the server that publishes the shared list:
    the collector the kit's servers send to, and the hourly writing of the list. On every other
    server: the hourly sending of its own catches (at a minute of its own, so the collector isn't
    asked by all at once), and the CrowdSec blocklist "hestia-trap-catches" taken from the
    published copy, or from the kit's copy until that answers (and moved once it does). One an
    administrator deleted is not added again."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-trap-catches')):
        return
    sys.path.insert(0, os.path.join(HERE, 'lib'))
    import hcp_trapcatches as dl
    if dl.publishing():
        if not (os.path.exists(TRAPSHARE_UNIT) and read(TRAPSHARE_UNIT) == TRAPSHARE_UNIT_TEXT):
            if STATUS:
                say('MISSING  the trap catches collector (' + TRAPSHARE_UNIT + ')')
            else:
                with open(TRAPSHARE_UNIT, 'w', encoding='utf-8') as f:
                    f.write(TRAPSHARE_UNIT_TEXT)
                subprocess.run(['systemctl', 'daemon-reload'])
                subprocess.run(['systemctl', 'enable', '--now', 'hestia-trapshare.service'], capture_output=True)
                subprocess.run(['systemctl', 'restart', 'hestia-trapshare.service'], capture_output=True)
                say('put the trap catches collector (hestia-trapshare.service) in place')
        elif subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-trapshare.service']).returncode != 0:
            if STATUS:
                say('MISSING  the trap catches collector running (hestia-trapshare.service)')
            else:
                subprocess.run(['systemctl', 'enable', '--now', 'hestia-trapshare.service'], capture_output=True)
                say('started the trap catches collector again')
        if _cron_has('v-update-trap-catches', TRAP_CATCHES_CRON) and not STATUS and not os.path.exists(dl.OUT):
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-update-trap-catches')], capture_output=True)
        return
    if os.path.exists(TRAPSHARE_UNIT) and not STATUS:
        subprocess.run(['systemctl', 'disable', '--now', 'hestia-trapshare.service'], capture_output=True)
        os.remove(TRAPSHARE_UNIT)
        subprocess.run(['systemctl', 'daemon-reload'])
        say('took the trap catches collector away (this server does not publish)')
    if dl.collector():
        minute = int(hashlib.sha256(socket.getfqdn().encode()).hexdigest(), 16) % 60
        _cron_has('v-send-trap-catches', TRAP_SEND_CRON % minute)
    add = os.path.join(HESTIA, 'bin', 'v-add-crowdsec-blocklist')
    url = dl.feed()
    if not url or not os.path.exists(add) or not os.path.exists('/usr/bin/cscli'):
        return
    entry = dl.status()
    c = dl.conf()
    copy = os.path.join(HERE, 'trap-catches.txt')
    if entry['LIST']:
        if entry['LIST'] == url:
            if c.get('ADDED') != 'yes' and not STATUS:
                c['ADDED'] = 'yes'
                dl.save_conf(c)
            return
        # from the kit's copy (or an old address): to the published address, once it answers
        try:
            import urllib.request
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'hestia-blocklist/1.0'}), timeout=30) as r:
                answers = r.status == 200 and bool(dl.addresses(r.read(4 * 1024 * 1024).decode('utf-8', 'replace')))
        except Exception:
            answers = False
        if not answers:
            return
        if STATUS:
            say('MISSING  the trap catches list taken from its address (it comes from %s now)' % entry['LIST'])
            return
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-delete-crowdsec-blocklist'), dl.LIST_NAME], capture_output=True)
        done = subprocess.run([add, dl.LIST_NAME, url, 'Trap catches of the kit (lib/hcp_trapcatches.py)'], capture_output=True, text=True)
        if done.returncode == 0:
            say('the trap catches list now comes from ' + url)
        elif os.path.exists(copy):
            subprocess.run([add, dl.LIST_NAME, copy, 'Trap catches of the kit (its copy, until %s answers)' % url], capture_output=True)
        return
    if c.get('ADDED') == 'yes':
        return  # an administrator deleted it
    if STATUS:
        say('MISSING  the trap catches list (CrowdSec blocklist %s from %s)' % (dl.LIST_NAME, url))
        return
    done = subprocess.run([add, dl.LIST_NAME, url, 'Trap catches of the kit (lib/hcp_trapcatches.py)'], capture_output=True, text=True)
    how = url
    if done.returncode != 0 and os.path.exists(copy):
        done = subprocess.run([add, dl.LIST_NAME, copy, 'Trap catches of the kit (its copy, until %s answers)' % url],
                              capture_output=True, text=True)
        how = "the kit's copy (until %s answers)" % url
    if done.returncode == 0:
        c['ADDED'] = 'yes'
        dl.save_conf(c)
        say('added the trap catches list, from ' + how)
    else:
        once('trapcatches-add' + done.stderr, 'the trap catches list could not be added: ' + (done.stdout + done.stderr).strip()[:200])


def crowdsec_cache():
    """The every-minute run of v-update-crowdsec-cache (CrowdSec's lists saved for the SECURITY
    page), where CrowdSec is installed."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-crowdsec-cache')) or not os.path.exists('/usr/bin/cscli'):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-crowdsec-cache' in now.stdout:
        return
    if STATUS:
        say('MISSING  the every-minute CrowdSec lists (v-update-crowdsec-cache) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + CROWDSEC_CACHE_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the every-minute CrowdSec lists (v-update-crowdsec-cache) back into the crontab of hestiaweb')
    else:
        once('crowdsec-cache' + done.stderr, 'the CrowdSec lists could not be scheduled: ' + done.stderr.strip()[:200])


def crowdsec_own():
    """The server's own addresses on the CrowdSec allowlist: put there now, and checked every hour
    by v-update-crowdsec-own-allowlist (a new public address from the provider)."""
    cmd = os.path.join(HESTIA, 'bin', 'v-update-crowdsec-own-allowlist')
    if not os.path.exists(cmd) or not os.path.exists('/usr/bin/cscli'):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode == 0 and 'v-update-crowdsec-own-allowlist' not in now.stdout:
        if STATUS:
            say("MISSING  the hourly check of the server's own addresses (v-update-crowdsec-own-allowlist) in the crontab of hestiaweb")
        else:
            text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
            done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + CROWDSEC_OWN_CRON + '\n', capture_output=True, text=True)
            if done.returncode == 0:
                say("put the hourly check of the server's own addresses (v-update-crowdsec-own-allowlist) into the crontab of hestiaweb")
            else:
                once('crowdsec-own' + done.stderr, "the check of the server's own addresses could not be scheduled: " + done.stderr.strip()[:200])
    if not STATUS:
        subprocess.run([cmd, 'quiet'], capture_output=True, text=True, timeout=180)


def fork_core():
    """Your fork's own HestiaCP files (put in from the fork, lib/hcp_kitupdate.py) back after a
    package run put the package's copies in their place."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lib'))
    try:
        import hcp_kitupdate as kit
    except ImportError:
        return
    back, wait = kit.restore_core(status=STATUS)
    if STATUS:
        for p in back:
            say('MISSING  the fork\'s copy of %s (a package run replaced it)' % p)
    elif back:
        say('put back %d of the fork\'s HestiaCP files a package run replaced' % len(back))
    if wait:
        once('fork-core-wait' + ','.join(wait), '%d of the fork\'s HestiaCP files wait for a fork commit on the HestiaCP version installed' % len(wait))


def patch_manager():
    """The update manager's 5-minute work (v-update-sys-patches): services started again after
    package runs, the nightly server run, app updates by ring."""
    cmd = os.path.join(HESTIA, 'bin', 'v-update-sys-patches')
    if not os.path.exists(cmd):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode == 0 and 'v-update-sys-patches' not in now.stdout:
        if STATUS:
            say("MISSING  the update manager's regular work (v-update-sys-patches) in the crontab of hestiaweb")
            return
        text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
        done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + PATCH_CRON + '\n', capture_output=True, text=True)
        if done.returncode == 0:
            say("put the update manager's regular work (v-update-sys-patches) into the crontab of hestiaweb")
        else:
            once('patch-cron' + done.stderr, "the update manager could not be scheduled: " + done.stderr.strip()[:200])


BOUNCER_DROPIN = '/etc/systemd/system/crowdsec-firewall-bouncer.service.d/hestia-mail-shares.conf'
BOUNCER_DROPIN_TEXT = '''# hestia-mail-shares: the sets a stop left behind cleared first (v-free-crowdsec-sets), or the
# bouncer can't make them again and never adds the rules that enforce its bans
[Service]
ExecStartPre=-/usr/local/hestia/bin/v-free-crowdsec-sets
'''


def crowdsec_bouncer():
    """The drop-in of CrowdSec's firewall bouncer that clears its old sets before it starts."""
    if not any(os.path.exists(d + '/crowdsec-firewall-bouncer.service') for d in ('/lib/systemd/system', '/etc/systemd/system')):
        return
    if os.path.exists(BOUNCER_DROPIN) and read(BOUNCER_DROPIN) == BOUNCER_DROPIN_TEXT:
        return
    if STATUS:
        say("MISSING  the drop-in of CrowdSec's firewall bouncer (" + BOUNCER_DROPIN + ')')
        return
    os.makedirs(os.path.dirname(BOUNCER_DROPIN), exist_ok=True)
    with open(BOUNCER_DROPIN, 'w', encoding='utf-8') as f:
        f.write(BOUNCER_DROPIN_TEXT)
    subprocess.run(['systemctl', 'daemon-reload'])
    say("put the drop-in of CrowdSec's firewall bouncer in place")


FIREWALL_DROPIN = '/etc/systemd/system/hestia-iptables.service.d/hestia-mail-shares.conf'
FIREWALL_DROPIN_TEXT = '''# hestia-mail-shares: the decoy's list of trusted addresses made (empty) before the saved firewall
# is loaded at boot; its rules name that list, and without it no rule at all is loaded. The decoy
# fills it again within minutes. After it, the rules of the web apps' ports are written again: the
# saved copy can be older than the newest app, whose visitors would then not reach it.
[Service]
ExecStartPre=-/sbin/ipset create -exist hcp-decoy-trusted hash:net
ExecStartPost=-/usr/local/hestia/bin/v-update-sys-app-firewall
'''


def firewall_boot():
    """The drop-in that lets the saved firewall load at boot when it names the decoy's list."""
    if not any(os.path.exists(d + '/hestia-iptables.service') for d in ('/lib/systemd/system', '/etc/systemd/system')):
        return
    if os.path.exists(FIREWALL_DROPIN) and read(FIREWALL_DROPIN) == FIREWALL_DROPIN_TEXT:
        return
    if STATUS:
        say('MISSING  the drop-in that lets the firewall load at boot (' + FIREWALL_DROPIN + ')')
        return
    os.makedirs(os.path.dirname(FIREWALL_DROPIN), exist_ok=True)
    with open(FIREWALL_DROPIN, 'w', encoding='utf-8') as f:
        f.write(FIREWALL_DROPIN_TEXT)
    subprocess.run(['systemctl', 'daemon-reload'])
    say('put the drop-in that lets the firewall load at boot in place')


FIREWALL_RESTORE = '/etc/systemd/system/hestia-iptables.service.d/without-crowdsec.conf'
FIREWALL_RESTORE_TEXT = "# Hestia saves the whole live firewall (iptables-save) to /etc/iptables.rules, CrowdSec's\n# rules included. Those use CrowdSec's ipsets, which don't exist yet at boot, so restoring the\n# whole file fails and no rule at all is loaded. Load it without CrowdSec's lines: the\n# crowdsec-firewall-bouncer service, started later, puts its own chain and rules back.\n# The kit's very large blocklists (hcpbl- sets) are the same: their sets are made again from\n# the saved copy by the kit's regular check (hestia-mail-shares.timer), which puts their rules\n# back into the HCP-BLOCKLISTS chain left in place here.\n[Service]\nExecStart=\nExecStart=/bin/sh -c 'grep -v -i -e crowdsec -e hcpbl- /etc/iptables.rules | /sbin/iptables-restore --wait=10'\n"


def firewall_restore():
    """The drop-in that loads the saved firewall at boot without CrowdSec's rules and the kit's
    blocklists (their ipsets don't exist yet then, and one missing set stops the whole file)."""
    if not any(os.path.exists(d + '/hestia-iptables.service') for d in ('/lib/systemd/system', '/etc/systemd/system')):
        return
    if os.path.exists(FIREWALL_RESTORE) and read(FIREWALL_RESTORE) == FIREWALL_RESTORE_TEXT:
        return
    if STATUS:
        say('MISSING  the drop-in that loads the firewall at boot without CrowdSec (' + FIREWALL_RESTORE + ')')
        return
    os.makedirs(os.path.dirname(FIREWALL_RESTORE), exist_ok=True)
    with open(FIREWALL_RESTORE, 'w', encoding='utf-8') as f:
        f.write(FIREWALL_RESTORE_TEXT)
    subprocess.run(['systemctl', 'daemon-reload'])
    say('put the drop-in that loads the firewall at boot without CrowdSec in place')


# CrowdSec reads Hestia's own logs: each file only once its parser is installed (a later run adds
# it, after v-change-crowdsec-collection), and one already there is left as it is
CROWDSEC_LOGS = (
    ('/etc/crowdsec/acquis.d/hestia-mail.yaml', ('dovecot-logs.yaml', 'exim-logs.yaml'), '# HestiaCP writes Dovecot and Exim logs to their own files, not to syslog. Labelled with\n# their program, CrowdSec parses these lines as they are (crowdsecurity/dovecot-logs and\n# exim-logs), and its dovecot and exim scenarios see failed mail logins.\n---\nfilenames:\n  - /var/log/dovecot.log\nlabels:\n  type: dovecot\n---\nfilenames:\n  - /var/log/exim4/mainlog\nlabels:\n  type: exim\n',
     "Dovecot's and Exim's logs (failed mail sign-ins)"),
    ('/etc/crowdsec/acquis.d/hestiacp.yaml', ('hestiacp-logs.yaml',), '---\nfilenames:\n - /var/log/hestia/auth.log\nlabels:\n  type: hestiacp\n',
     "the panel's sign-in log"),
    ('/etc/crowdsec/acquis.d/hestia-domains.yaml', ('apache2-logs.yaml',), '---\nfilenames:\n  - /var/log/apache2/domains/*.log\nlabels:\n  type: apache2\n',
     "the websites' Apache logs"),
)


def crowdsec_logs():
    """CrowdSec's reading of the logs Hestia writes to its own files rather than to syslog."""
    if not os.path.isdir('/etc/crowdsec/acquis.d'):
        return
    made = []
    for path, parsers, text, what in CROWDSEC_LOGS:
        if os.path.exists(path):
            continue
        if not any(os.path.exists('/etc/crowdsec/parsers/s01-parse/' + p) for p in parsers):
            continue
        if STATUS:
            say('MISSING  CrowdSec reading ' + what + ' (' + path + ')')
            continue
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path, 0o644)
        made.append(what)
    if made:
        if subprocess.run(['systemctl', 'reload', 'crowdsec'], capture_output=True).returncode != 0:
            subprocess.run(['systemctl', 'restart', 'crowdsec'], capture_output=True)
        say('CrowdSec now reads ' + ', '.join(made))


SUDO_PATH = '/etc/sudoers.d/hestia-path'
SUDO_PATH_TEXT = ('# hestia-mail-shares: lets "sudo v-..." find HestiaCP\'s commands\n'
                  'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin:/usr/local/hestia/bin"\n')


def sudo_path():
    """sudo's own command path with Hestia's bin in it (one already there is left as it is)."""
    if os.path.exists(SUDO_PATH) or not os.path.isdir('/etc/sudoers.d'):
        return
    if STATUS:
        say('MISSING  Hestia\'s commands on sudo\'s path (' + SUDO_PATH + ')')
        return
    new = SUDO_PATH + '.new'
    with open(new, 'w', encoding='utf-8') as f:
        f.write(SUDO_PATH_TEXT)
    os.chmod(new, 0o440)
    check = subprocess.run(['visudo', '-cf', new], capture_output=True, text=True)
    if check.returncode != 0:
        os.remove(new)
        once('sudopath' + check.stdout, "Hestia's commands could not go on sudo's path: " + (check.stdout + check.stderr).strip()[:200])
        return
    os.replace(new, SUDO_PATH)
    say("put Hestia's commands on sudo's path")


NETWAIT_TEXT = '''# hestia-mail-shares: start once the network has the server's address (the websites listen on
# it, and at boot it can come a moment after this would start), and try again if it still fails
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Restart=on-failure
RestartSec=5
'''


def web_netwait():
    """Apache and nginx wait for the server's address at boot, and are started again if they fail."""
    for name in ('apache2', 'nginx'):
        if not any(os.path.exists(d + '/%s.service' % name) for d in ('/lib/systemd/system', '/etc/systemd/system')):
            continue
        dropin = '/etc/systemd/system/%s.service.d/hestia-mail-shares-network.conf' % name
        if os.path.exists(dropin) and read(dropin) == NETWAIT_TEXT:
            continue
        if STATUS:
            say('MISSING  the drop-in that makes %s wait for the network (%s)' % (name, dropin))
            continue
        os.makedirs(os.path.dirname(dropin), exist_ok=True)
        with open(dropin, 'w', encoding='utf-8') as f:
            f.write(NETWAIT_TEXT)
        subprocess.run(['systemctl', 'daemon-reload'])
        say('made %s wait for the network at boot' % name)


def mdm():
    """Device management (v-list-mdm-devices): every device judged against the device policy once
    an hour, and the panel told whether there is anything for its gate to ask."""
    cmd = os.path.join(HESTIA, 'bin', 'v-check-mdm-compliance')
    if not os.path.exists(cmd):
        return
    stamp = os.path.join(STATE, 'mdm-checked')
    if STATUS or (os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 3600):
        return
    done = subprocess.run([cmd, 'quiet'], capture_output=True, text=True)
    if done.returncode != 0:
        once('mdm' + done.stdout[:100], 'the devices could not be checked against the device policy: ' + (done.stdout + done.stderr).strip()[:200])
    open(stamp, 'w').close()


def mdm_android():
    """Android phones under management (v-change-sys-mdm-android): what they reported is fetched
    from Google every ten minutes, once that is set up."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-mdm-android')
    if STATUS or not os.path.exists(cmd) or not os.path.exists(os.path.join(HESTIA, 'conf', 'mdm-android.json')):
        return
    try:
        with open('/var/lib/hestia-mdm/android.json') as f:
            if not json.load(f).get('enterprise'):
                return
    except (OSError, ValueError):
        return
    stamp = os.path.join(STATE, 'mdm-android-fetched')
    if os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 600:
        return
    open(stamp, 'w').close()
    try:
        done = subprocess.run([cmd, 'sync', 'quiet'], capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return
    if done.returncode != 0:
        once('mdm-android' + done.stdout[:100], 'the managed Android devices could not be fetched: ' + (done.stdout + done.stderr).strip()[:200])


def mdm_apple():
    """iPhones, iPads and Macs under management (v-change-sys-mdm-apple): asked to report again
    every few hours, once the push certificate is in."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-mdm-apple')
    if STATUS or not os.path.exists(cmd):
        return
    try:
        with open('/var/lib/hestia-mdm/apple/conf.json') as f:
            if json.load(f).get('ON') != 'yes':
                return
    except (OSError, ValueError):
        return
    stamp = os.path.join(STATE, 'mdm-apple-synced')
    if os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 1800:
        return
    open(stamp, 'w').close()
    try:
        done = subprocess.run([cmd, 'sync', 'quiet'], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return
    if done.returncode != 0:
        once('mdm-apple' + done.stdout[:100], 'the managed Apple devices could not be asked to report: ' + (done.stdout + done.stderr).strip()[:200])


def mdm_report():
    """The device report by email (v-check-mdm-report): asked every hour whether one is due, once
    an administrator switched it on."""
    cmd = os.path.join(HESTIA, 'bin', 'v-check-mdm-report')
    conf = '/var/lib/hestia-mdm/report.json'
    if STATUS or not os.path.exists(cmd) or not os.path.exists(conf):
        return
    try:
        with open(conf) as f:
            if json.load(f).get('EVERY') not in ('weekly', 'monthly'):
                return
    except (OSError, ValueError):
        return
    stamp = os.path.join(STATE, 'mdm-report-checked')
    if os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 3600:
        return
    open(stamp, 'w').close()
    try:
        done = subprocess.run([cmd], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return
    if done.returncode != 0:
        once('mdm-report' + done.stdout[:100], 'the device report could not be mailed: ' + (done.stdout + done.stderr).strip()[:200])


def live_updates():
    """Live updates (v-change-sys-live): when they are on, Centrifugo in its pinned version and
    running, its configuration as the kit writes it now, and its place in the panel's nginx there
    (an update of HestiaCP writes that file anew)."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-live')
    conf = os.path.join(HESTIA, 'conf', 'live.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    if os.path.join(HERE, 'lib') not in sys.path:
        sys.path.insert(0, os.path.join(HERE, 'lib'))
    import hcp_live
    running = subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-live.service']).returncode == 0
    # (with small buffers: a page that stays open holds two of them)
    routed = re.search(r'# hestia kit: live updates\n[^}]*proxy_buffer_size 4k;', read(os.path.join(HESTIA, 'nginx', 'conf', 'nginx.conf'))) is not None
    try:
        same = json.loads(read(hcp_live.CONFIG)) == hcp_live.config()
    except (OSError, ValueError):
        same = False
    current = hcp_live.installed() == hcp_live.VERSION
    # its watcher on held sign-ins, devices and bans: running, and started after the kit's code last changed
    watching = subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-live-watch.service']).returncode == 0
    if watching and not STATUS:
        since = subprocess.run(['systemctl', 'show', 'hestia-live-watch.service', '-p', 'ActiveEnterTimestampMonotonic', '--value'], capture_output=True, text=True).stdout.strip()
        try:
            up = time.clock_gettime(time.CLOCK_MONOTONIC) - int(since) / 1e6
            if time.time() - os.path.getmtime(hcp_live.__file__) < up:
                subprocess.run(['systemctl', 'restart', 'hestia-live-watch.service'])
                say('live updates: the watcher started again with the new code')
        except (ValueError, OSError):
            pass
    if running and routed and same and current and watching:
        return
    if STATUS:
        say('MISSING  live updates: ' + ('Centrifugo (hestia-live.service) is not running' if not running else "its place in the panel's nginx" if not routed
                                         else 'its watcher (hestia-live-watch.service) is not running' if not watching
                                         else 'its configuration is not the current one' if not same else 'Centrifugo is not the pinned version'))
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('live updates: Centrifugo, its configuration and panel route put right')
    else:
        once('live' + done.stdout[:100], 'live updates could not be put back: ' + (done.stdout + done.stderr).strip()[:200])


def mdm_remote():
    """Remote access to phones (v-change-sys-mdm-remote): when it is on, its relay running and its
    place in the panel's nginx there (an update of HestiaCP writes that file anew)."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-mdm-remote')
    conf = os.path.join(HESTIA, 'conf', 'mdm-remote.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    running = subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-mdm-remote.service']).returncode == 0
    routed = '# hestia kit: remote access to phones' in read(os.path.join(HESTIA, 'nginx', 'conf', 'nginx.conf'))
    if running and routed:
        return
    if STATUS:
        say('MISSING  remote access to phones: ' + ('the relay (hestia-mdm-remote.service) is not running' if not running
                                                     else "its place in the panel's nginx"))
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('remote access to phones: relay and panel route put back')
    else:
        once('mdm-remote' + done.stdout[:100], 'remote access to phones could not be put back: ' + (done.stdout + done.stderr).strip()[:200])


def security_roles():
    """The security dashboard's role permissions written again when a role gained one (the panel
    reads only what is written)."""
    sys.path.insert(0, os.path.join(HERE, 'lib'))
    import hcp_secroles
    if STATUS:
        conf = hcp_secroles.read()
        if conf and conf.get('DEFAULT_CAPS') != ','.join(hcp_secroles.caps_of_role(
                conf.get('DEFAULT') if conf.get('DEFAULT') in hcp_secroles.ROLE_KEYS else hcp_secroles.DEFAULT_ROLE)):
            say('MISSING  the security dashboard roles: their permissions are written again on the next run')
        return
    if hcp_secroles.refresh():
        once('secroles-refresh', "the security dashboard's role permissions are written again")


def mail_dns_auth():
    """SPF, DKIM and DMARC published for every mail domain whose DNS is here (v-update-mail-dns-auth)."""
    cmd = os.path.join(HESTIA, 'bin', 'v-update-mail-dns-auth')
    if not os.path.exists(cmd):
        return
    done = subprocess.run([cmd] + (['--check'] if STATUS else []), capture_output=True, text=True, timeout=600)
    for line in done.stdout.splitlines():
        if not line.startswith('DNS elsewhere'):
            say(line)


def alerts():
    """The hourly run of v-check-alerts (the users' email alerts) in Hestia's system crontab."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-check-alerts')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-check-alerts' in now.stdout:
        return
    if STATUS:
        say('MISSING  the hourly email alerts (v-check-alerts) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + ALERTS_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the hourly email alerts (v-check-alerts) back into the crontab of hestiaweb')
    else:
        once('alerts' + done.stderr, 'the hourly email alerts could not be scheduled: ' + done.stderr.strip()[:200])


def ssl_auto():
    """The 5-minute run of v-update-web-ssl-auto (a Let's Encrypt certificate for each web domain
    once its name resolves) in Hestia's system crontab."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-web-ssl-auto')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-web-ssl-auto' in now.stdout:
        return
    if STATUS:
        say("MISSING  the automatic Let's Encrypt certificates (v-update-web-ssl-auto) in the crontab of hestiaweb")
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + SSL_AUTO_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say("put the automatic Let's Encrypt certificates (v-update-web-ssl-auto) back into the crontab of hestiaweb")
    else:
        once('ssl_auto' + done.stderr, "the automatic Let's Encrypt certificates could not be scheduled: " + done.stderr.strip()[:200])


def maintenance():
    """The 1-minute run of v-check-sys-maintenance (maintenance notices: reminders, the planned
    restart, the all-done message) in Hestia's system crontab."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-check-sys-maintenance')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-check-sys-maintenance' in now.stdout:
        return
    if STATUS:
        say('MISSING  the maintenance notices (v-check-sys-maintenance) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + MAINTENANCE_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the maintenance notices (v-check-sys-maintenance) back into the crontab of hestiaweb')
    else:
        once('maintenance' + done.stderr, 'the maintenance notices could not be scheduled: ' + done.stderr.strip()[:200])



def security_history():
    """The 5-minute run of v-update-security-history (CrowdSec's alerts kept for
    v-list-security-patterns) in Hestia's system crontab."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-security-history')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-update-security-history' in now.stdout:
        return
    if STATUS:
        say('MISSING  the security history (v-update-security-history) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + SECURITY_HISTORY_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the security history (v-update-security-history) back into the crontab of hestiaweb')
    else:
        once('sechistory' + done.stderr, 'the security history could not be scheduled: ' + done.stderr.strip()[:200])


def restore_test():
    """The daily look at whether a restore test is due (v-check-restore-test), after the night's
    local (05:10) and offsite (05:40) backups, in Hestia's system crontab."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-check-restore-test')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-check-restore-test' in now.stdout:
        return
    if STATUS:
        say('MISSING  the restore tests (v-check-restore-test) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + RESTORE_TEST_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the restore tests (v-check-restore-test) into the crontab of hestiaweb')
    else:
        once('restoretest' + done.stderr, 'the restore tests could not be scheduled: ' + done.stderr.strip()[:200])


def server_backup():
    """The nightly server backup (v-backup-sys-server: what the account backups leave out), once a
    restic backup host is set: after the accounts' offsite backups (05:40), before the restore
    tests (07:30), in Hestia's system crontab."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-backup-sys-server')):
        return
    if not os.path.exists(os.path.join(HESTIA, 'conf', 'restic.conf')):
        return
    if "BACKUP_INCREMENTAL='yes'" not in read(os.path.join(HESTIA, 'conf', 'hestia.conf')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-backup-sys-server' in now.stdout:
        return
    if STATUS:
        say('MISSING  the nightly server backup (v-backup-sys-server) in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + SERVER_BACKUP_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the nightly server backup (v-backup-sys-server) into the crontab of hestiaweb')
    else:
        once('serverbackup' + done.stderr, 'the server backup could not be scheduled: ' + done.stderr.strip()[:200])


ROUNDCUBE_CONFS = ('/etc/roundcube/config.inc.php', '/var/lib/roundcube/config/config.inc.php')
ROUNDCUBE_LOGINS = '$config["log_logins"] = true; // hestia-mail-shares: the security event log (hcp_events) reads it\n'


def event_log():
    """Roundcube writes its sign-ins, with the visitor's own address, to userlogins.log (Dovecot
    only sees 127.0.0.1 from it): the security event log reads them. Put back when Roundcube's
    config is made again."""
    for conf in sorted({os.path.realpath(c) for c in ROUNDCUBE_CONFS if os.path.exists(c)}):
        try:
            text = read(conf)
        except OSError:
            continue
        if re.search(r"""^\s*\$config\[['"]log_logins['"]\]""", text, re.M) or text.rstrip().endswith('?>'):
            continue
        if STATUS:
            say("MISSING  Roundcube's sign-in log (log_logins in %s)" % conf)
            continue
        with open(conf, 'a', encoding='utf-8') as f:
            f.write(('' if text.endswith('\n') else '\n') + ROUNDCUBE_LOGINS)
        say("turned on Roundcube's sign-in log (%s)" % conf)


# a sign-in is in the security event log within seconds: a watcher on the sign-in logs starts the
# reading (v-update-security-events); the 5-minute job still reads whatever it missed
EVENTS_NOW_LOGS = (os.path.join(HESTIA, 'log', 'auth.log'), '/var/log/jmap-proxy/auth.log',
                   '/var/log/roundcube/userlogins.log', '/var/log/dovecot.log')
EVENTS_NOW_SERVICE = f"""# HestiaCP kit (hcp_events): read new sign-ins into the security event log now
[Unit]
Description=HestiaCP kit: new sign-ins into the security event log
# a sign-in log can be written many times a second: each write may start this
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-security-events quiet
# then a short pause, so a busy mail log reads at most every few seconds
ExecStartPost=/bin/sleep 5
Nice=10
"""


def _events_now_path():
    watch = ''.join('PathModified=%s\n' % p for p in EVENTS_NOW_LOGS if os.path.isdir(os.path.dirname(p)))
    return f"""# HestiaCP kit (hcp_events): a sign-in log was written, the security event log reads it at once
[Unit]
Description=HestiaCP kit: watch the sign-in logs for the security event log

[Path]
{watch}Unit=hestia-events-now.service

[Install]
WantedBy=paths.target
"""


def events_now():
    """The security event log takes a sign-in within seconds of it (hestia-events-now.path)."""
    if not os.path.exists(os.path.join(HESTIA, 'bin', 'v-update-security-events')):
        return
    changed = False
    for path, text in (('/etc/systemd/system/hestia-events-now.service', EVENTS_NOW_SERVICE),
                       ('/etc/systemd/system/hestia-events-now.path', _events_now_path())):
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    active = subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-events-now.path']).returncode == 0
    if STATUS:
        if not active:
            say('MISSING  sign-ins reach the event log only every 5 minutes (hestia-events-now.path is not active)')
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say("put the event log's watcher on the sign-in logs in place")
        if active:
            subprocess.run(['systemctl', 'restart', 'hestia-events-now.path'])
    if not active:
        done = subprocess.run(['systemctl', 'enable', '--now', 'hestia-events-now.path'], capture_output=True, text=True)
        if done.returncode == 0:
            say('started hestia-events-now.path')
        else:
            once('events-now' + done.stderr, 'hestia-events-now.path could not be started: ' + done.stderr.strip()[:200])


MFA_SOCKET = '/etc/systemd/system/hestia-mfa.socket'
MFA_SOCKET_TEXT = '''# hestia-mail-shares: webmail (the JMAP proxy) asks about mailbox authenticators here; the answer
# comes from v-ask-mailbox-security, as root. Only the proxy's group may write to the socket.
[Unit]
Description=Mailbox authenticator for webmail (socket)

[Socket]
ListenStream=/run/hestia-mfa.sock
SocketUser=root
SocketGroup=jmapproxy
SocketMode=0660
Accept=yes
MaxConnections=16

[Install]
WantedBy=sockets.target
'''
MFA_SERVICE = '/etc/systemd/system/hestia-mfa@.service'
MFA_SERVICE_TEXT = '''# hestia-mail-shares: one question about a mailbox's authenticator (see hestia-mfa.socket)
[Unit]
Description=Mailbox authenticator for webmail (one question)

[Service]
ExecStart=/usr/local/hestia/bin/v-ask-mailbox-security
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutSec=40
# A note handed to the mail server as the last act is delivered, not cut off when this ends
# (systemd would kill the delivery with the unit, and the note would wait for the queue run)
KillMode=process
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Environment=HESTIA=/usr/local/hestia
'''


def mfa_helper():
    """The socket webmail asks about mailbox authenticators at (hcp_mfa), where the JMAP proxy is."""
    try:
        import grp
        grp.getgrnam('jmapproxy')
    except (ImportError, KeyError):
        return
    changed = False
    for path, text in ((MFA_SOCKET, MFA_SOCKET_TEXT), (MFA_SERVICE, MFA_SERVICE_TEXT)):
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path, 0o644)
        changed = True
    if STATUS:
        if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-mfa.socket']).returncode != 0:
            say('MISSING  the mailbox authenticator socket (hestia-mfa.socket is not listening)')
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say('put the mailbox authenticator socket in place')
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-mfa.socket']).returncode != 0:
        done = subprocess.run(['systemctl', 'enable', '--now', 'hestia-mfa.socket'], capture_output=True, text=True)
        if done.returncode == 0:
            say('started the mailbox authenticator socket')
        else:
            once('mfa-socket' + done.stderr, 'the mailbox authenticator socket could not be started: ' + done.stderr.strip()[:200])


DIRECTORY_CONF = os.path.join(HESTIA, 'conf', 'directory.conf')
DIRECTORY_UNITS = {
    '/etc/systemd/system/hestia-directory-sync.service': f"""# HestiaCP kit (hcp_directory): the directory kept in step with Hestia's accounts and mailboxes.
# Started every minute by its timer and at once by its watcher on Hestia's command log; it does
# nothing unless the sync is on (v-change-directory-setting SYNC on) and a run is due.
[Unit]
Description=HestiaCP kit: the directory's sync
After=network-online.target
# Hestia's commands can come many a second: every one may start this
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-sync-directory timer
Nice=10
# 1: a change failed, 15: the directory did not answer (v-list-directory-status says which)
SuccessExitStatus=1 15
""",
    '/etc/systemd/system/hestia-directory-sync.timer': """# HestiaCP kit (hcp_directory): the directory's sync, every minute
[Unit]
Description=HestiaCP kit: the directory's sync, every minute

[Timer]
OnCalendar=*:*:20
AccuracySec=5s

[Install]
WantedBy=timers.target
""",
    '/etc/systemd/system/hestia-directory-sync.path': f"""# HestiaCP kit (hcp_directory): every Hestia command that changed something writes a line to
# Hestia's own log when it is done. Watching that file carries a new, suspended or deleted
# mailbox over to the directory within seconds, without a line added to Hestia's commands.
[Unit]
Description=HestiaCP kit: a Hestia command ran, the directory's sync looks at once

[Path]
PathModified={HESTIA}/log/system.log
Unit=hestia-directory-sync.service

[Install]
WantedBy=paths.target
""",
    '/etc/systemd/system/hestia-directory-backup.service': f"""# HestiaCP kit (hcp_directory): the directory's nightly backup (samba-tool domain backup
# offline in the domain controller's container), into /var/lib/hestia-directory/backup, where the
# server backup takes it.
[Unit]
Description=HestiaCP kit: the directory's nightly backup

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-backup-directory
Nice=10
""",
    '/etc/systemd/system/hestia-directory-backup.timer': """# HestiaCP kit (hcp_directory): the directory's backup, each night before the server backup (06:20)
[Unit]
Description=HestiaCP kit: the directory's nightly backup

[Timer]
OnCalendar=*-*-* 05:50:00
Persistent=true

[Install]
WantedBy=timers.target
""",
}


def directory_sync():
    """The directory's sync running by itself (hcp_directory), on a server where the directory was
    set up (directory.conf names the domain controller): its service, its timer and its watcher
    on Hestia's command log. Whether a run does anything is the SYNC setting's, read at each run."""
    try:
        if not re.search(r"^DC_ADDRESS='[0-9.]+'$", read(DIRECTORY_CONF), re.M):
            return
    except OSError:
        return
    changed = False
    for path, text in DIRECTORY_UNITS.items():
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    units = ('hestia-directory-sync.timer', 'hestia-directory-sync.path', 'hestia-directory-backup.timer')
    idle = [u for u in units if subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode != 0]
    if STATUS:
        for u in idle:
            say(f"MISSING  the directory's sync does not run by itself ({u} is not active)")
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say("put the directory sync's units in place")
    for u in idle:
        done = subprocess.run(['systemctl', 'enable', '--now', u], capture_output=True, text=True)
        if done.returncode == 0:
            say(f'started {u}')
        else:
            once('directory-sync' + u + done.stderr, f'{u} could not be started: ' + done.stderr.strip()[:200])


PASSWORD_UNITS = {
    '/etc/systemd/system/hestia-directory-passwords.service': f"""# HestiaCP kit (hcp_pwmove): mail passwords Dovecot handed on, set in the directory; the list
# of mailboxes whose mail checks the directory kept up to date. Nothing while PASSWORDS is off.
[Unit]
Description=HestiaCP kit: mail passwords moving into the directory

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-move-directory-passwords now
Nice=5
# 1: a password could not be set (the directory did not answer); it moves at the next sign-in
SuccessExitStatus=1
""",
    '/etc/systemd/system/hestia-directory-passwords.path': """# HestiaCP kit (hcp_pwmove): a password waits in the spool (only finished .mv files count)
[Unit]
Description=HestiaCP kit: a mail password waits to move into the directory

[Path]
PathExistsGlob=/run/hcp-pwmove/*.mv
Unit=hestia-directory-passwords.service

[Install]
WantedBy=paths.target
""",
    '/etc/systemd/system/hestia-directory-passwords.timer': """# HestiaCP kit (hcp_pwmove): every minute, a password changed in Hestia sends its mailbox back
# to Hestia's file (until its next sign-in moves the new one)
[Unit]
Description=HestiaCP kit: mail passwords and the directory, every minute

[Timer]
OnCalendar=*:*:40
AccuracySec=5s

[Install]
WantedBy=timers.target
""",
}


def directory_passwords():
    """Mail passwords moving into the directory (hcp_pwmove): Dovecot's two steps and the service
    that sets the passwords, as PASSWORDS in directory.conf says (off takes them all out). Dovecot's
    settings are checked with doveconf before Dovecot is reloaded, and put back if refused."""
    conf = _directory_conf()
    if not conf.get('DC_ADDRESS') or not os.path.isdir('/etc/dovecot'):
        return
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lib'))
    try:
        import hcp_pwmove as pm
    except ImportError:
        return
    mode = conf.get('PASSWORDS') or 'off'
    if mode not in ('off', 'copy', 'switch'):
        once('directory-passwords-mode', 'PASSWORDS in directory.conf is not off, copy or switch: Dovecot is left as it is')
        return
    want = pm.files(dict(conf, PASSWORDS=mode))
    if mode != 'off':
        lacking = [pkg for pkg, path in (('dovecot-auth-lua', '/usr/lib/dovecot/modules/auth/libauthdb_lua.so'),
                                         ('ldap-utils', '/usr/bin/ldapwhoami')) if not os.path.exists(path)]
        if lacking:
            if STATUS:
                say('MISSING  mail passwords into the directory need: ' + ' '.join(lacking))
            else:
                once('directory-passwords-pkg' + ','.join(lacking), 'PASSWORDS is %s but %s is not installed: '
                     'apt-get install %s (Dovecot is left as it is)' % (mode, ' and '.join(lacking), ' '.join(lacking)))
            return
    todo = [(path, want.get(path)) for path in pm.ALL
            if (read(path) if os.path.exists(path) else None) != want.get(path)]
    units = ('hestia-directory-passwords.path', 'hestia-directory-passwords.timer')
    stale_units = [path for path, text in PASSWORD_UNITS.items() if mode != 'off' and not (os.path.exists(path) and read(path) == text)]
    if STATUS:
        for path, text in todo:
            say(('MISSING  ' if text is not None else 'LEFT OVER  ') + path)
        for path in stale_units:
            say('MISSING  ' + path)
        return
    if todo:
        before = [(path, read(path) if os.path.exists(path) else None) for path, text in todo]
        for path, text in todo:
            if text is None:
                os.unlink(path)
                continue
            with open(path + '.new', 'w', encoding='utf-8') as f:
                f.write(text)
            os.chmod(path + '.new', 0o644)
            os.replace(path + '.new', path)
        if mode != 'off':
            subprocess.run(['systemd-tmpfiles', '--create', pm.TMPFILES], capture_output=True, timeout=60)
        try:
            good = subprocess.run(['doveconf', '-n'], capture_output=True, timeout=60).returncode == 0
        except (OSError, subprocess.SubprocessError):
            good = False
        if not good:
            for path, text in before:
                if text is None:
                    if os.path.exists(path):
                        os.unlink(path)
                else:
                    with open(path, 'w', encoding='utf-8') as f:
                        f.write(text)
            once('directory-passwords-conf', 'mail passwords into the directory: Dovecot did not accept the settings: they were taken back')
            return
        subprocess.run(['doveadm', 'reload'], capture_output=True, timeout=60)
        say('mail passwords into the directory: Dovecot set for %s' % mode)
    if mode == 'off':
        for u in units:
            if subprocess.run(['systemctl', 'is-enabled', '--quiet', u]).returncode == 0:
                subprocess.run(['systemctl', 'disable', '--now', u], capture_output=True)
                say('stopped ' + u)
        return
    for path in stale_units:
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(PASSWORD_UNITS[path])
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    if stale_units:
        subprocess.run(['systemctl', 'daemon-reload'])
    for u in units:
        if subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode != 0:
            done = subprocess.run(['systemctl', 'enable', '--now', u], capture_output=True, text=True)
            if done.returncode == 0:
                say('started ' + u)
            else:
                once('directory-passwords' + u, '%s could not be started: %s' % (u, done.stderr.strip()[:200]))


DIRECTORY_BIND = '/etc/bind/named.conf.hcp-directory'
DIRECTORY_INCLUDE = 'include "%s";  // HestiaCP kit: the directory (internal only)\n' % DIRECTORY_BIND


SITES_UNITS = {
    '/etc/systemd/system/hestia-sites.service': f"""# HestiaCP kit (hcp_sites): connected sites once a day: their TXT records looked up (a site
# paused after 7 days without one), invitations expired or ended, people who left taken off every
# site, the sign-in service brought in step, owners told
[Unit]
Description=HestiaCP kit: connected sites, daily
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-manage-sites daily
Nice=5
""",
    '/etc/systemd/system/hestia-sites.timer': """[Unit]
Description=HestiaCP kit: connected sites, daily

[Timer]
OnCalendar=*-*-* 04:17
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
""",
    '/etc/systemd/system/hestia-sites-deliver.service': f"""# HestiaCP kit (hcp_sites): webhook notices due, sent signed (HMAC-SHA256)
[Unit]
Description=HestiaCP kit: connected sites, webhooks

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-manage-sites deliver
Nice=5
""",
    '/etc/systemd/system/hestia-sites-deliver.timer': """[Unit]
Description=HestiaCP kit: connected sites, webhooks every 2 minutes

[Timer]
OnCalendar=*:0/2:20
AccuracySec=10s

[Install]
WantedBy=timers.target
""",
    '/etc/systemd/system/hestia-sites-api.service': f"""# HestiaCP kit (hcp_sites_api): the site API on 127.0.0.1:8797, behind the sign-in domain's nginx
[Unit]
Description=HestiaCP kit: connected sites API
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 -I -B {HERE}/lib/hcp_sites_api.py
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadOnlyPaths=/var/lib/hestia-directory
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
MemoryMax=200M

[Install]
WantedBy=multi-user.target
""",
}


def connected_sites():
    """Connected sites (hcp_sites): the daily run, webhook delivery and the site API, once the
    sign-in service has its public name (SIGNIN_DOMAIN, set by v-setup-signin site); until then
    (or when it is taken away) they are off."""
    conf = _directory_conf()
    on = bool(conf.get('SIGNIN_DOMAIN'))
    units = ('hestia-sites.timer', 'hestia-sites-deliver.timer', 'hestia-sites-api.service')
    stale = [path for path, text in SITES_UNITS.items() if on and not (os.path.exists(path) and read(path) == text)]
    if STATUS:
        for path in stale:
            say('MISSING  ' + path)
        return
    if not on:
        for u in units:
            if subprocess.run(['systemctl', 'is-enabled', '--quiet', u], capture_output=True).returncode == 0:
                subprocess.run(['systemctl', 'disable', '--now', u], capture_output=True)
                say('stopped ' + u)
        return
    for path in stale:
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(SITES_UNITS[path])
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    if stale:
        subprocess.run(['systemctl', 'daemon-reload'])
        if any(p.endswith('hestia-sites-api.service') for p in stale):
            subprocess.run(['systemctl', 'try-restart', 'hestia-sites-api.service'], capture_output=True)
    for u in units:
        if subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode != 0:
            done = subprocess.run(['systemctl', 'enable', '--now', u], capture_output=True, text=True)
            if done.returncode == 0:
                say('started ' + u)
            else:
                once('connected-sites' + u, '%s could not be started: %s' % (u, done.stderr.strip()[:200]))


MAILRULES_UNITS = {
    '/etc/systemd/system/hestia-mailrules.service': f"""# HestiaCP kit (hcp_mailrules): out-of-office replies started and ended, held mailboxes copied
[Unit]
Description=HestiaCP kit: mail rules

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-manage-mail-rules run
Nice=10
IOSchedulingClass=idle
""",
    '/etc/systemd/system/hestia-mailrules.timer': """[Unit]
Description=HestiaCP kit: mail rules every 5 minutes

[Timer]
OnCalendar=*:0/5:40
AccuracySec=30s

[Install]
WantedBy=timers.target
""",
    '/etc/systemd/system/hestia-mailrules-daily.service': f"""# HestiaCP kit (hcp_mailrules): retention, footers written again from the directory
[Unit]
Description=HestiaCP kit: mail rules, daily

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-manage-mail-rules daily
Nice=10
IOSchedulingClass=idle
""",
    '/etc/systemd/system/hestia-mailrules-daily.timer': """[Unit]
Description=HestiaCP kit: mail rules, daily

[Timer]
OnCalendar=*-*-* 03:47
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
""",
}


def mail_rules():
    """The organization's mail rules (hcp_mailrules), once an administrator turned them on
    (v-manage-mail-rules enable): Exim's footer filter and legal hold journal (exim-mailrules.py;
    an update of Hestia that writes its own Exim configuration takes them out) and the timers."""
    if not os.path.exists(os.path.join(STATE, 'mail-rules')):
        return
    tool = os.path.join(HERE, 'exim-mailrules.py')
    stale = [path for path, text in MAILRULES_UNITS.items() if not (os.path.exists(path) and read(path) == text)]
    state = subprocess.run([tool, '--status'], capture_output=True, text=True) if os.path.exists(tool) else None
    if STATUS:
        for path in stale:
            say('MISSING  ' + path)
        if state is not None and 'MISSING' in state.stdout:
            say('MISSING  the mail rules in Exim (footers, legal hold)')
        return
    if state is not None and 'MISSING' in state.stdout:
        done = subprocess.run([tool], capture_output=True, text=True)
        text = (done.stdout + done.stderr).strip()
        if done.returncode == 0:
            say('put the mail rules back into Exim')
        else:
            once('mailrules' + text, 'the mail rules could not be put back into Exim: ' + text[:300])
    for path in stale:
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(MAILRULES_UNITS[path])
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    if stale:
        subprocess.run(['systemctl', 'daemon-reload'])
    for u in ('hestia-mailrules.timer', 'hestia-mailrules-daily.timer'):
        if subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode != 0:
            done = subprocess.run(['systemctl', 'enable', '--now', u], capture_output=True, text=True)
            if done.returncode == 0:
                say('started ' + u)
            else:
                once('mail-rules' + u, '%s could not be started: %s' % (u, done.stderr.strip()[:200]))


CALENDARS_UNITS = {
    '/etc/systemd/system/hestia-calendars.service': f"""# HestiaCP kit (hcp_calendars, hcp_addressbook): Radicale's rights and each organization's address book
[Unit]
Description=HestiaCP kit: calendars and address books

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-manage-calendars apply
Nice=10
IOSchedulingClass=idle
""",
    '/etc/systemd/system/hestia-calendars.timer': """[Unit]
Description=HestiaCP kit: calendars and address books every 15 minutes

[Timer]
OnCalendar=*:7/15:20
AccuracySec=1min

[Install]
WantedBy=timers.target
""",
}


def calendars():
    """Calendars and address books (v-manage-calendars), once an administrator turned them on
    (v-manage-calendars enable): a timer brings Radicale's rights and the address books up to date
    with the directory."""
    if not os.path.exists(os.path.join(STATE, 'calendars')):
        return
    stale = [path for path, text in CALENDARS_UNITS.items() if not (os.path.exists(path) and read(path) == text)]
    if STATUS:
        for path in stale:
            say('MISSING  ' + path)
        return
    for path in stale:
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(CALENDARS_UNITS[path])
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    if stale:
        subprocess.run(['systemctl', 'daemon-reload'])
    u = 'hestia-calendars.timer'
    if subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode != 0:
        done = subprocess.run(['systemctl', 'enable', '--now', u], capture_output=True, text=True)
        if done.returncode == 0:
            say('started ' + u)
        else:
            once('calendars' + u, '%s could not be started: %s' % (u, done.stderr.strip()[:200]))


MAILSETUP_UNITS = {
    '/etc/systemd/system/hestia-mail-setup.service': f"""# HestiaCP kit (hcp_mailsetup): mail apps' automatic setup: DNS names, the webmail's names, certificates
[Unit]
Description=HestiaCP kit: mail apps' automatic setup
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-manage-mail-setup apply
Nice=10
IOSchedulingClass=idle
""",
    '/etc/systemd/system/hestia-mail-setup.timer': """[Unit]
Description=HestiaCP kit: mail apps' automatic setup every hour

[Timer]
OnCalendar=*:41:30
AccuracySec=1min
Persistent=true

[Install]
WantedBy=timers.target
""",
}


def mail_setup():
    """Mail apps that set themselves up (v-manage-mail-setup), once an administrator turned it on
    (v-manage-mail-setup enable): MAIL_SETUP_NAMES in hestia.conf, and a timer that keeps DNS, the
    webmail's names and the certificates up to date."""
    named = re.search(r"^MAIL_SETUP_NAMES='yes'$", read(os.path.join(HESTIA, 'conf/hestia.conf')), re.M)
    mark = os.path.join(STATE, 'mail-setup')
    if not os.path.exists(mark):
        # A new server: the fork's installer sets MAIL_SETUP_NAMES='yes', and that turns it on.
        # Turned off (v-manage-mail-setup disable sets 'no') or never set, it stays off.
        if not named:
            return
        if STATUS:
            say('MISSING  mail apps set themselves up (on by the installer\'s setting, not started yet)')
            return
        os.makedirs(STATE, exist_ok=True)
        with open(mark, 'w') as f:
            f.write('on\n')
        say('mail apps set themselves up: turned on (MAIL_SETUP_NAMES in hestia.conf)')
    stale = [path for path, text in MAILSETUP_UNITS.items() if not (os.path.exists(path) and read(path) == text)]
    if STATUS:
        for path in stale:
            say('MISSING  ' + path)
        if not named:
            say("MISSING  MAIL_SETUP_NAMES='yes' in hestia.conf")
        return
    if not named:
        done = subprocess.run([os.path.join(HESTIA, 'bin', 'v-change-sys-config-value'), 'MAIL_SETUP_NAMES', 'yes'], capture_output=True, text=True)
        if done.returncode == 0:
            say("put MAIL_SETUP_NAMES='yes' back into hestia.conf")
    for path in stale:
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(MAILSETUP_UNITS[path])
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    if stale:
        subprocess.run(['systemctl', 'daemon-reload'])
    u = 'hestia-mail-setup.timer'
    if subprocess.run(['systemctl', 'is-active', '--quiet', u]).returncode != 0:
        done = subprocess.run(['systemctl', 'enable', '--now', u], capture_output=True, text=True)
        if done.returncode == 0:
            say('started ' + u)
        else:
            once('mailsetup' + u, '%s could not be started: %s' % (u, done.stderr.strip()[:200]))



CRYPTO_UNITS = {
    '/etc/systemd/system/hestia-crypto-pq.service': f"""# HestiaCP kit (hcp_crypto): which encrypted ports agree to the post-quantum key exchange,
# and a word to the owner when that changes. It only tests; it changes nothing.
[Unit]
Description=HestiaCP kit: the daily post-quantum check
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-crypto
Nice=10
""",
    '/etc/systemd/system/hestia-crypto-pq.timer': """# HestiaCP kit (hcp_crypto): the post-quantum check, once a day
[Unit]
Description=HestiaCP kit: the daily post-quantum check

[Timer]
OnCalendar=*-*-* 04:53
RandomizedDelaySec=20m
Persistent=true

[Install]
WantedBy=timers.target
""",
}



SANDBOX_UNITS = {
    '/etc/systemd/system/hestia-sandbox-mail.service': f"""# HestiaCP kit (hcp_sandbox): mail delivered since the last look, examined. It only reads.
[Unit]
Description=HestiaCP kit: the malware sandbox's watch on incoming mail

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sandbox-mail
Nice=15
IOSchedulingClass=idle
MemoryMax=3G
TimeoutStartSec=900
LogLevelMax=warning
""",
    '/etc/systemd/system/hestia-sandbox-mail.timer': """# HestiaCP kit (hcp_sandbox): every two minutes (it does nothing while the watch is off)
[Unit]
Description=HestiaCP kit: the malware sandbox's watch on incoming mail, every two minutes

[Timer]
OnBootSec=4min
OnUnitInactiveSec=2min
AccuracySec=15s

[Install]
WantedBy=timers.target
""",
}

TRIAGE_UNITS = {
    '/etc/systemd/system/hestia-triage.service': f"""# HestiaCP kit (hcp_triage): new security alerts noted and, while it is on, read by the AI. It changes nothing.
[Unit]
Description=HestiaCP kit: AI triage of the security alerts

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-triage
Nice=15
IOSchedulingClass=idle
MemoryMax=1G
TimeoutStartSec=3600
LogLevelMax=warning
""",
    '/etc/systemd/system/hestia-triage.timer': """# HestiaCP kit (hcp_triage): every five minutes (it sends nothing while the triage is off)
[Unit]
Description=HestiaCP kit: AI triage of the security alerts, every five minutes

[Timer]
OnBootSec=6min
OnUnitInactiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
""",
}

CLOUD_UNITS = {
    '/etc/systemd/system/hestia-cloud.service': f"""# HestiaCP kit (hcp_cloud): containers, virtual machines and cloud accounts looked at; it reports and changes nothing
[Unit]
Description=HestiaCP kit: cloud and container check
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-cloud
Nice=10
MemoryMax=400M
TimeoutStartSec=900
LogLevelMax=warning
""",
    '/etc/systemd/system/hestia-cloud.timer': """# HestiaCP kit (hcp_cloud): every ten minutes (the containers each time, a cloud account once a day)
[Unit]
Description=HestiaCP kit: cloud and container check, every ten minutes

[Timer]
OnBootSec=6min
OnUnitInactiveSec=10min
AccuracySec=1min

[Install]
WantedBy=timers.target
""",
}

CONNECTORS_UNITS = {
    '/etc/systemd/system/hestia-connectors.service': f"""# HestiaCP kit (hcp_connect): new security events sent on to the connectors the owner made
[Unit]
Description=HestiaCP kit: security events sent on to connectors
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-connectors
Nice=10
MemoryMax=300M
TimeoutStartSec=600
LogLevelMax=warning
""",
    '/etc/systemd/system/hestia-connectors.timer': """# HestiaCP kit (hcp_connect): every minute (it sends nothing while there is no connector)
[Unit]
Description=HestiaCP kit: security events sent on to connectors, every minute

[Timer]
OnBootSec=3min
OnUnitInactiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
""",
}

CONNECTIONS_UNITS = {
    '/etc/systemd/system/hestia-connections.service': f"""# HestiaCP kit (hcp_uses): which websites are connected to which databases, noted. It only looks.
[Unit]
Description=HestiaCP kit: websites and their databases

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-connections
Nice=15
IOSchedulingClass=idle
MemoryMax=500M
TimeoutStartSec=900
LogLevelMax=warning
""",
    '/etc/systemd/system/hestia-connections.timer': """# HestiaCP kit (hcp_uses): every five minutes
[Unit]
Description=HestiaCP kit: websites and their databases, every five minutes

[Timer]
OnBootSec=3min
OnUnitInactiveSec=5min
AccuracySec=15s

[Install]
WantedBy=timers.target
""",
}


RISK_UNITS = {
    '/etc/systemd/system/hestia-risk.service': f"""# HestiaCP kit (hcp_risk): today's risk scores, written down to see how they change. It changes nothing else.
[Unit]
Description=HestiaCP kit: the daily risk score

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-risk
Nice=10
MemoryMax=1G
TimeoutStartSec=600
""",
    '/etc/systemd/system/hestia-risk.timer': """# HestiaCP kit (hcp_risk): once a day, after the nightly checks
[Unit]
Description=HestiaCP kit: the daily risk score

[Timer]
OnCalendar=*-*-* 06:10
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
""",
}


TRAIL_UNITS = {
    '/etc/systemd/system/hestia-trail.service': f"""# HestiaCP kit (hcp_trail): the security event log's finished days sealed and every seal
# checked, with a word to the owner about anything changed since. It changes no event.
[Unit]
Description=HestiaCP kit: seal and check the event log

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-events-trail
Nice=10
IOSchedulingClass=idle
""",
    '/etc/systemd/system/hestia-trail.timer': """# HestiaCP kit (hcp_trail): once a day, after the day ended and before the server backup
[Unit]
Description=HestiaCP kit: seal and check the event log

[Timer]
OnCalendar=*-*-* 03:23
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
""",
}


def risk():
    """The daily note of the risk scores (v-update-sys-risk) and its timer."""
    _always(RISK_UNITS, 'hestia-risk.timer', 'the risk scores are not written down by themselves', "the risk score's")


def sandbox_mail():
    """The malware sandbox's look at new mail (v-update-sandbox-mail) and its timer."""
    if os.path.exists(f'{HESTIA}/bin/v-update-sandbox-mail'):
        _always(SANDBOX_UNITS, 'hestia-sandbox-mail.timer', 'incoming mail is not examined by the sandbox', "the sandbox's mail watch")


def triage():
    """The AI triage's look at new alerts (v-update-triage) and its timer."""
    if os.path.exists(f'{HESTIA}/bin/v-update-triage'):
        _always(TRIAGE_UNITS, 'hestia-triage.timer', 'new security alerts are not read by the AI', "the AI triage's")


def cloud():
    """The cloud and container check (v-update-cloud) and its timer."""
    if os.path.exists(f'{HESTIA}/bin/v-update-cloud'):
        _always(CLOUD_UNITS, 'hestia-cloud.timer', 'containers and cloud accounts are not looked at', "the cloud and container check's")


def connectors():
    """The sending on of security events (v-update-connectors) and its timer."""
    if os.path.exists(f'{HESTIA}/bin/v-update-connectors'):
        _always(CONNECTORS_UNITS, 'hestia-connectors.timer', 'security events are not sent on to the connectors', "the connectors'")


def connections():
    """The look at which websites use which databases (v-update-sys-connections) and its timer."""
    _always(CONNECTIONS_UNITS, 'hestia-connections.timer', 'which websites use which databases is not noted', "the connections'")


def _always(units, unit, off, whose):
    """A job without a switch: its units, and its timer kept running."""
    changed = False
    for path, text in units.items():
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    idle = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode != 0
    if STATUS:
        if idle:
            say(f'MISSING  {off} ({unit} is not active)')
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say(f"put {whose} units in place")
    if idle:
        done = subprocess.run(['systemctl', 'enable', '--now', unit], capture_output=True, text=True)
        if done.returncode == 0:
            say('started ' + unit)
        else:
            once(unit + done.stderr, f'{unit} could not be started: ' + done.stderr.strip()[:200])


def trail():
    """The paper trail's daily seal and check (v-update-events-trail) and its timer."""
    changed = False
    for path, text in TRAIL_UNITS.items():
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    unit = 'hestia-trail.timer'
    idle = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode != 0
    if STATUS:
        if idle:
            say(f'MISSING  the event log is not sealed by itself ({unit} is not active)')
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say("put the event log seal's units in place")
    if idle:
        done = subprocess.run(['systemctl', 'enable', '--now', unit], capture_output=True, text=True)
        if done.returncode == 0:
            say('started ' + unit)
        else:
            once('trail' + done.stderr, f'{unit} could not be started: ' + done.stderr.strip()[:200])

LOOKALIKE_UNITS = {
    '/etc/systemd/system/hestia-lookalike.service': f"""# HestiaCP kit (hcp_lookalike): names registered by someone else that look like the server's
# own domains, found through DNS and the public certificate logs, and told to their owners.
[Unit]
Description=HestiaCP kit: look-alike domain watch
After=network-online.target named.service

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-lookalike-domains
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=30min
""",
    '/etc/systemd/system/hestia-lookalike.timer': """# HestiaCP kit (hcp_lookalike): once a day
[Unit]
Description=HestiaCP kit: look-alike domain watch

[Timer]
OnCalendar=*-*-* 05:41
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
""",
}


def lookalike():
    """The daily look-alike domain watch (v-update-lookalike-domains) and its timer."""
    changed = False
    for path, text in LOOKALIKE_UNITS.items():
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    unit = 'hestia-lookalike.timer'
    idle = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode != 0
    if STATUS:
        if idle:
            say(f'MISSING  look-alike domains are not watched ({unit} is not active)')
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say("put the look-alike watch's units in place")
    if idle:
        done = subprocess.run(['systemctl', 'enable', '--now', unit], capture_output=True, text=True)
        if done.returncode == 0:
            say('started ' + unit)
        else:
            once('lookalike' + done.stderr, f'{unit} could not be started: ' + done.stderr.strip()[:200])


OUTSIDE_UNITS = {
    '/etc/systemd/system/hestia-outside.service': f"""# HestiaCP kit (hcp_outside): this server looked at from the scan point
[Unit]
Description=HestiaCP outside view
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-outside-scan
Nice=10
TimeoutStartSec=5400
""",
    '/etc/systemd/system/hestia-outside.timer': """# HestiaCP kit (hcp_outside): every night, once a scan point is set (v-change-sys-outside-scan)
[Unit]
Description=HestiaCP outside view, every night

[Timer]
OnCalendar=*-*-* 03:40
RandomizedDelaySec=40min
Persistent=true

[Install]
WantedBy=timers.target
""",
}


VULNERABILITY_UNITS = {
    '/etc/systemd/system/hestia-vulnerabilities.service': f"""# HestiaCP kit (hcp_vuln): the software here held against the public lists of known holes
[Unit]
Description=HestiaCP vulnerability check
After=network-online.target

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-vulnerabilities
Nice=15
IOSchedulingClass=idle
MemoryHigh=1200M
MemoryMax=2G
TimeoutStartSec=5400
""",
    '/etc/systemd/system/hestia-vulnerabilities.timer': """# HestiaCP kit (hcp_vuln): every night, once turned on (v-change-sys-vulnerability-check)
[Unit]
Description=HestiaCP vulnerability check, every night

[Timer]
OnCalendar=*-*-* 05:10
RandomizedDelaySec=40min
Persistent=true

[Install]
WantedBy=timers.target
""",
    '/etc/systemd/system/hestia-vulnerability-attacks.service': f"""# HestiaCP kit (hcp_vulntries): attacks on known holes, looked for in the websites' logs
[Unit]
Description=HestiaCP attacks on known holes

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-vulnerability-attacks
Nice=15
IOSchedulingClass=idle
MemoryMax=1G
TimeoutStartSec=1800
""",
    '/etc/systemd/system/hestia-vulnerability-attacks.timer': """# HestiaCP kit (hcp_vulntries): on and off with the nightly check (v-change-sys-vulnerability-check)
[Unit]
Description=HestiaCP attacks on known holes, every five minutes

[Timer]
OnBootSec=4min
OnUnitInactiveSec=5min

[Install]
WantedBy=timers.target
""",
}


LOGS_UNITS = {
    '/etc/systemd/system/hestia-logs.service': f"""# HestiaCP kit (hcp_logs): what was added to the server's logs, read for searching them
[Unit]
Description=HestiaCP logs, collected for searching

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-logs
Nice=15
IOSchedulingClass=idle
MemoryMax=600M
TimeoutStartSec=300
# (a run a minute would fill the system log it reads)
LogLevelMax=warning
""",
    '/etc/systemd/system/hestia-logs.timer': """# HestiaCP kit (hcp_logs): every minute, once turned on (v-change-sys-logs)
[Unit]
Description=HestiaCP logs, collected every minute

[Timer]
OnBootSec=90
OnUnitInactiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
""",
}


WEBSITE_CHECK_UNITS = {
    '/etc/systemd/system/hestia-website-check.service': f"""# HestiaCP kit (hcp_webcheck): the websites here looked at for weak spots
[Unit]
Description=HestiaCP website check
After=network-online.target nginx.service

[Service]
Type=oneshot
ExecStart={HESTIA}/bin/v-update-sys-website-check
Nice=15
IOSchedulingClass=idle
MemoryMax=2G
OOMPolicy=continue
PrivateTmp=yes
TimeoutStartSec=5400
""",
    '/etc/systemd/system/hestia-website-check.timer': """# HestiaCP kit (hcp_webcheck): every week, once turned on (v-change-sys-website-check)
[Unit]
Description=HestiaCP website check, every week

[Timer]
OnCalendar=Sun *-*-* 02:20
RandomizedDelaySec=40min
Persistent=true

[Install]
WantedBy=timers.target
""",
}


def website_check():
    _nightly(WEBSITE_CHECK_UNITS, 'website-check.conf', 'hestia-website-check.timer', 'the websites are not looked at for weak spots')


def server_logs():
    _nightly(LOGS_UNITS, 'logs.conf', 'hestia-logs.timer', "the server's logs are not collected for searching")


def outside():
    _nightly(OUTSIDE_UNITS, 'outside.conf', 'hestia-outside.timer', 'this server is not looked at from outside')


def vulnerabilities():
    _nightly(VULNERABILITY_UNITS, 'vulnerabilities.conf', 'hestia-vulnerabilities.timer', 'the software here is not checked for known holes')
    _nightly({}, 'vulnerabilities.conf', 'hestia-vulnerability-attacks.timer', 'attacks on known holes are not looked for')


def _nightly(units, settings, timer, off):
    """A nightly job with an on/off command of its own: its units, and its timer started again where
    it is on and was lost."""
    changed = False
    for path, text in units.items():
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say('put %s in place' % timer)
    conf = os.path.join(HESTIA, 'conf', settings)
    if not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    if subprocess.run(['systemctl', 'is-active', '--quiet', timer]).returncode != 0:
        if STATUS:
            say('MISSING  %s (%s is not active)' % (off, timer))
            return
        subprocess.run(['systemctl', 'enable', '--now', timer], capture_output=True)
        say('started ' + timer)


def crypto_pq():
    """The daily post-quantum check of the crypto inventory (v-update-sys-crypto) and its timer."""
    changed = False
    for path, text in CRYPTO_UNITS.items():
        if os.path.exists(path) and read(path) == text:
            continue
        if STATUS:
            say('MISSING  ' + path)
            continue
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
        changed = True
    unit = 'hestia-crypto-pq.timer'
    idle = subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode != 0
    if STATUS:
        if idle:
            say(f'MISSING  the post-quantum check does not run by itself ({unit} is not active)')
        return
    if changed:
        subprocess.run(['systemctl', 'daemon-reload'])
        say("put the post-quantum check's units in place")
    if idle:
        done = subprocess.run(['systemctl', 'enable', '--now', unit], capture_output=True, text=True)
        if done.returncode == 0:
            say('started ' + unit)
        else:
            once('crypto-pq' + done.stderr, f'{unit} could not be started: ' + done.stderr.strip()[:200])

def vault():
    """The vault (lib/hcp_vault.py): its command in /usr/local/sbin, out of the panel's reach (never in
    Hestia's bin), and, once an administrator turned it on (v-manage-vault on), its start-up unit and
    the minute's sync."""
    source = os.path.join(HERE, 'sbin', 'v-manage-vault')
    target = '/usr/local/sbin/v-manage-vault'
    if os.path.exists(source) and not (os.path.exists(target) and filecmp.cmp(source, target, shallow=False)):
        if STATUS:
            say('MISSING  ' + target)
        else:
            shutil.copyfile(source, target + '.new')
            os.chmod(target + '.new', 0o750)
            os.replace(target + '.new', target)
            say('restored ' + target)
    stray = os.path.join(HESTIA, 'bin', 'v-manage-vault')
    if os.path.exists(stray) and not STATUS:
        os.unlink(stray)          # never where the panel can run it
        say('removed ' + stray)
    if not os.path.exists('/var/lib/hestia-vault/on'):
        return
    if os.path.join(HERE, 'lib') not in sys.path:
        sys.path.insert(0, os.path.join(HERE, 'lib'))
    import hcp_vault
    stale = hcp_vault.units(check=STATUS)
    for path in stale:
        say(('MISSING  ' if STATUS else 'restored ') + path)

def _directory_conf():
    conf = {}
    try:
        for m in re.finditer(r"^([A-Z_]+)='([^']*)'$", read(DIRECTORY_CONF), re.M):
            conf[m.group(1)] = m.group(2)
    except OSError:
        pass
    return conf


def directory_dns():
    """This server's BIND sends questions about the Windows domain (WINDOWS_NAME.MAIN_DOMAIN) to the
    domain controller, so this server and the LAN's PCs find it. A file of the kit's own, put back
    after Hestia updates; nothing about it is published (Cloudflare never sees it). The domain is
    not signed, so BIND is told not to expect a signature for it (validate-except)."""
    c = _directory_conf()
    if not (c.get('DC_ADDRESS') and c.get('MAIN_DOMAIN') and c.get('WINDOWS_NAME')) or not os.path.isdir('/etc/bind'):
        return
    zone = '%s.%s' % (c['WINDOWS_NAME'], c['MAIN_DOMAIN'])
    if not re.fullmatch(r'[a-z0-9.-]+', zone) or not re.fullmatch(r'[0-9.]+', c['DC_ADDRESS']):
        return
    try:
        named = read('/etc/bind/named.conf')
        options = read('/etc/bind/named.conf.options')
    except OSError:
        return
    if re.search(r'zone\s+"%s"' % re.escape(c['MAIN_DOMAIN']), named):
        # BIND answers for the main domain itself: it would answer for the Windows domain from that
        # zone and never ask the domain controller. A delegation in that zone would be published.
        once('directory-dns-zone', 'the Windows domain %s is not forwarded: this server holds the zone %s, '
             'which would answer instead (see the plan, "DNS on rkrm")' % (zone, c['MAIN_DOMAIN']))
        return
    text = ('// HestiaCP kit (hcp_directory): the Windows domain, answered by the domain controller.\n'
            '// Written by reapply; changes here are put back.\n'
            'zone "%s" {\n    type forward;\n    forward only;\n    forwarders { %s; };\n};\n' % (zone, c['DC_ADDRESS']))
    want_options = options
    if not re.search(r'validate-except\s*\{[^}]*"%s"' % re.escape(zone), options):
        if 'validate-except' in options:
            once('directory-dns-validate', 'named.conf.options has a validate-except of its own: add "%s" to it by hand' % zone)
        else:
            want_options = re.sub(r'(options\s*\{[^\n]*\n)', r'\1\tvalidate-except { "%s"; };  // HestiaCP kit: the directory\n' % zone, options, count=1)
    want_named = named if DIRECTORY_INCLUDE in named else named.rstrip('\n') + '\n' + DIRECTORY_INCLUDE
    current = read(DIRECTORY_BIND) if os.path.exists(DIRECTORY_BIND) else None
    if current == text and want_named == named and want_options == options:
        return
    if STATUS:
        say('MISSING  the DNS forward of %s to the domain controller' % zone)
        return
    old = {DIRECTORY_BIND: current, '/etc/bind/named.conf': named, '/etc/bind/named.conf.options': options}
    for path, value in ((DIRECTORY_BIND, text), ('/etc/bind/named.conf', want_named), ('/etc/bind/named.conf.options', want_options)):
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(value)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    check = subprocess.run(['named-checkconf'], capture_output=True, text=True)
    if check.returncode != 0:
        for path, value in old.items():           # BIND is never left with a setting it refuses
            if value is None:
                os.remove(path)
            else:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(value)
        once('directory-dns' + check.stdout, 'the DNS forward was refused by BIND and taken out again: ' + (check.stdout + check.stderr).strip()[:200])
        return
    subprocess.run(['rndc', 'reload'], capture_output=True)
    say('put the DNS forward of %s to %s in place' % (zone, c['DC_ADDRESS']))


OWN_UNIT = '/etc/systemd/system/hestia-mail-shares.service'
OWN_UNIT_LINES = ('# A note handed to the mail server as the last act is delivered, not cut off when this ends\n'
                  'KillMode=process\n')


def own_unit():
    """This run's own unit lets what the run started finish. Without that, systemd kills the mail
    server's delivery of a note sent as the run's last act, and the note waits for the next queue
    run. A unit that says how it is ended already (any KillMode) is left as it is."""
    try:
        text = read(OWN_UNIT)
    except OSError:
        return
    if re.search(r'^[ \t]*KillMode[ \t]*=', text, re.M):
        return
    section = re.search(r'^\[Service\][ \t]*\r?\n', text, re.M)
    if not section:
        return
    if STATUS:
        say('MISSING  KillMode=process in ' + OWN_UNIT)
        return
    tmp = OWN_UNIT + '.new'
    with open(tmp, 'w', encoding='utf-8', newline='') as f:
        f.write(text[:section.end()] + OWN_UNIT_LINES + text[section.end():])
    os.chmod(tmp, 0o644)
    os.replace(tmp, OWN_UNIT)
    subprocess.run(['systemctl', 'daemon-reload'])
    say("this run's unit now leaves a note's delivery to finish (KillMode=process)")


ROUNDCUBE_PLUGIN_DIRS = ('/var/lib/roundcube/plugins', '/usr/share/roundcube/plugins')
ROUNDCUBE_SECURITY = ('$config["plugins"][] = "hestia_security"; '
                      '// hestia-mail-shares: the mailbox authenticator (a code at a sign-in from a new address)\n')
ROUNDCUBE_SECURITY_PAGE = '$config["hestia_security_page"] = "%s"; // hestia-mail-shares: the Security page, next to MailCraft\n'
PROXY_UNITS = ('/etc/systemd/system/jmap-proxy.service.d/*.conf', '/etc/systemd/system/jmap-proxy.service')


def security_page():
    """Where the mailbox Security page is: on the host the mail proxy answers at (its BASEURL)."""
    for name in [f for pattern in PROXY_UNITS for f in sorted(glob.glob(pattern))]:
        try:
            m = re.search(r'BASEURL=https://([A-Za-z0-9.-]+)', read(name))
        except OSError:
            continue
        if m:
            return 'https://%s/security.html' % m.group(1)
    return ''


def roundcube_security():
    """Roundcube's part of the mailbox authenticator: the plugin (roundcube/hestia_security here)
    in Roundcube's plugins, and turned on in its config. Put back when either is made again."""
    source = os.path.join(HERE, 'roundcube', 'hestia_security')
    if not os.path.isdir(source) or not os.path.exists(MFA_SOCKET):
        return
    placed = False
    for plugins in sorted({os.path.realpath(d) for d in ROUNDCUBE_PLUGIN_DIRS if os.path.isdir(d)}):
        for folder, dirs, files in os.walk(source):
            dirs.sort()
            for name in sorted(files):
                src = os.path.join(folder, name)
                target = os.path.join(plugins, 'hestia_security', os.path.relpath(src, source))
                if os.path.exists(target) and filecmp.cmp(src, target, shallow=False):
                    continue
                if STATUS:
                    say(f'MISSING  {target}')
                    continue
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                shutil.copyfile(src, target + '.new')
                os.chmod(target + '.new', 0o644)
                os.replace(target + '.new', target)
                say(f'restored {target}')
        placed = placed or os.path.exists(os.path.join(plugins, 'hestia_security', 'hestia_security.php'))
    if not placed:
        return
    for conf in sorted({os.path.realpath(c) for c in ROUNDCUBE_CONFS if os.path.exists(c)}):
        try:
            text = read(conf)
        except OSError:
            continue
        if 'hestia_security' in text or text.rstrip().endswith('?>'):
            continue
        if STATUS:
            say("MISSING  Roundcube's authenticator plugin (hestia_security in %s)" % conf)
            continue
        page = security_page()
        with open(conf, 'a', encoding='utf-8') as f:
            f.write(('' if text.endswith('\n') else '\n') + ROUNDCUBE_SECURITY + (ROUNDCUBE_SECURITY_PAGE % page if page else ''))
        say("turned on Roundcube's authenticator plugin (%s)" % conf)


POLICY_SERVICE = '/etc/systemd/system/hestia-policy.service'
POLICY_SERVICE_TEXT = '''# hestia-mail-shares: Dovecot asks here about every mail app sign-in whose password was right
# (its auth policy); the holds (hcp_hold) answer through hestia-mfa.socket. This machine only.
[Unit]
Description=Mail app sign-in check for Dovecot (holds)
After=network.target hestia-mfa.socket

[Service]
User=jmapproxy
Group=jmapproxy
ExecStart=/usr/bin/python3 %s
Environment=POLICY_PORT=%d
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
'''
POLICY_PORT = 8793
POLICY_SECRET = '/etc/jmap-proxy/policy.secret'
POLICY_CONF = '/etc/dovecot/conf.d/99-zz-hestia-policy.conf'
POLICY_KEY_CONF = '/etc/dovecot/hestia-policy.conf.ext'
POLICY_CONF_TEXT = '''# hestia-mail-shares: holds. Every sign-in whose password was right is asked about at a service
# on this machine (hestia-policy.service): a mail app from a place the mailbox never used is
# refused until its owner approves it. Asked only after the password was checked; with no answer
# in 2 seconds the sign-in goes through as before. "word" is the SHA-1 of that password, looked up
# in this server's own list of leaked passwords (v-change-sys-password-list) and not kept.
# Turn the holds off with: v-change-sys-hold-setting MODE off (no need to remove this file).
# The secret Dovecot shows the service is in a file of its own, which only root and Dovecot read
# (anybody else's doveconf goes on without it). The nonce is no secret here: it only salts a
# hash of the password, and that hash is not among the attributes sent below.
auth_policy_server_url = http://127.0.0.1:%d/
auth_policy_hash_nonce = %s
!include_try %s
auth_policy_check_before_auth = no
auth_policy_check_after_auth = yes
auth_policy_report_after_auth = no
auth_policy_reject_on_fail = no
auth_policy_server_timeout_msecs = 2000
auth_policy_request_attributes = login=%%{requested_username} remote=%%{rip} protocol=%%s word=%%{sha1:password}
'''
# Dovecot 2.4: the same, in 2.4's words (the timeout is an http client setting, the attributes a
# list: emptied first, so none of 2.4's defaults, such as a hash of the password, is sent)
POLICY_CONF_TEXT_24 = '''# hestia-mail-shares: holds (Dovecot 2.4). Every sign-in whose password was right is asked about
# at a service on this machine (hestia-policy.service): a mail app from a place the mailbox never
# used is refused until its owner approves it. Asked only after the password was checked; with no
# answer in 2 seconds the sign-in goes through as before. "word" is the SHA-1 of that password,
# looked up in this server's own list of leaked passwords (v-change-sys-password-list), not kept.
# Turn the holds off with: v-change-sys-hold-setting MODE off (no need to remove this file).
# The secret Dovecot shows the service is in a file of its own, which only root and Dovecot read
# (anybody else's doveconf goes on without it). The nonce is no secret here: it only salts a
# hash of the password, and that hash is not among the attributes sent below.
auth_policy_server_url = http://127.0.0.1:%d/
auth_policy_hash_nonce = %s
!include_try %s
auth_policy_check_before_auth = no
auth_policy_check_after_auth = yes
auth_policy_report_after_auth = no
auth_policy_reject_on_fail = no
auth_policy {
  http_client_request_timeout = 2s
}
auth_policy_request_attributes =
auth_policy_request_attributes {
  login = %%{requested_username}
  remote = %%{remote_ip}
  protocol = %%{protocol}
  word = %%{password | sha1 | hexlify}
}
'''
POLICY_KEY_TEXT = '''# hestia-mail-shares: what Dovecot shows the mail app sign-in check (see conf.d/99-zz-hestia-policy.conf)
auth_policy_server_api_header = Authorization: Basic %s
'''


def _write_conf(path, text, mode, gid):
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chown(path + '.new', 0, gid)
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def dovecot_version():
    try:
        found = re.match(r'(\d+)\.(\d+)\.(\d+)', subprocess.run(['dovecot', '--version'], capture_output=True, text=True, timeout=30).stdout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return tuple(int(x) for x in found.groups()) if found else None


def dovecot24():
    """Dovecot 2.4 only (Ubuntu 26.04 and later): the shared mailboxes' settings (ACL plugin, the
    shared/ namespace, the list of shares) and, with the JMAP proxy, its all-mail views, from
    dovecot-2.4/ here. On 2.3 these were put in place by hand (see the README) and are not touched.
    Taken back if Dovecot does not accept them."""
    if not os.path.isdir('/etc/dovecot/conf.d'):
        return
    version = dovecot_version()
    if version is None or not (2, 4, 0) <= version < (2, 5, 0):
        return
    src = os.path.join(HERE, 'dovecot-2.4')
    files = [('00-shared-mailboxes-plugins.conf', '/etc/dovecot/conf.d/00-shared-mailboxes-plugins.conf'),
             ('99-shared-mailboxes.conf', '/etc/dovecot/conf.d/99-shared-mailboxes.conf')]
    if os.path.isdir('/etc/jmap-proxy'):
        # (the same names as the installer's 2.3 files, so one never stands beside the other)
        files += [('01-jmap-proxy-plugins.conf', '/etc/dovecot/conf.d/01-jmap-proxy-plugins.conf'),
                  ('99-jmap-proxy.conf', '/etc/dovecot/conf.d/99-jmap-proxy.conf'),
                  ('virtual-All', '/etc/dovecot/virtual/All/dovecot-virtual')]
    wanted = [(read(os.path.join(src, name)), path) for name, path in files if os.path.exists(os.path.join(src, name))]
    if len(wanted) != len(files):
        return
    todo = [(text, path) for text, path in wanted if not (os.path.exists(path) and read(path) == text)]
    if not todo:
        return
    if STATUS:
        for text, path in todo:
            say('MISSING  ' + path)
        return
    before = [(path, read(path) if os.path.exists(path) else None) for text, path in todo]
    for text, path in todo:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    if os.path.isdir('/etc/dovecot/virtual'):
        for root, dirs, names in os.walk('/etc/dovecot/virtual'):
            os.chmod(root, 0o755)
    try:
        good = subprocess.run(['doveconf', '-n'], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        good = False
    if not good:
        for path, text in before:
            if text is None:
                os.unlink(path)
            else:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(text)
        once('dovecot24-conf', 'shared mailboxes: Dovecot 2.4 did not accept the settings in dovecot-2.4/: they were taken back')
        return
    subprocess.run(['doveadm', 'reload'], capture_output=True, timeout=60)
    say('put the shared mailbox settings for Dovecot 2.4 in place')


def mail_policy():
    """The mail apps' door to the holds (hcp_hold): the service Dovecot asks (lib/hcp_policy.py),
    its secret, and Dovecot's settings that point at it. Where the authenticator's socket is."""
    if not os.path.exists(MFA_SOCKET) or not os.path.isdir('/etc/dovecot/conf.d') or not os.path.isdir('/etc/jmap-proxy'):
        return
    try:
        import grp
        proxy_gid = grp.getgrnam('jmapproxy').gr_gid
        dovecot_gid = grp.getgrnam('dovecot').gr_gid
    except (ImportError, KeyError):
        return
    version = dovecot_version()
    if version is None or not (2, 2, 27) <= version < (2, 5, 0):
        # (a later Dovecot may write its settings another way: not touched until this knows how)
        if version is not None and os.path.exists(POLICY_CONF) is False:
            once('mail-policy-version', 'holds: mail apps are not checked on this Dovecot (%s): only 2.2.27 to 2.4 is known' % '.'.join(map(str, version)))
        return
    conf_text = POLICY_CONF_TEXT_24 if version >= (2, 4, 0) else POLICY_CONF_TEXT
    unit = POLICY_SERVICE_TEXT % (os.path.join(HERE, 'lib', 'hcp_policy.py'), POLICY_PORT)
    have_secret = os.path.exists(POLICY_SECRET) and len(read(POLICY_SECRET).strip()) >= 32
    if STATUS:
        if not have_secret:
            say('MISSING  ' + POLICY_SECRET)
        if not os.path.exists(POLICY_SERVICE) or read(POLICY_SERVICE) != unit:
            say('MISSING  ' + POLICY_SERVICE)
        for path in (POLICY_CONF, POLICY_KEY_CONF):
            if not os.path.exists(path):
                say('MISSING  ' + path)
        if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-policy.service']).returncode != 0:
            say('MISSING  the mail app sign-in check (hestia-policy.service is not running)')
        return
    if not have_secret:
        fd = os.open(POLICY_SECRET + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, 'w') as f:
            f.write(base64.b64encode(os.urandom(36)).decode().replace('+', 'a').replace('/', 'b') + '\n')
        os.chown(POLICY_SECRET + '.new', 0, proxy_gid)
        os.chmod(POLICY_SECRET + '.new', 0o640)
        os.replace(POLICY_SECRET + '.new', POLICY_SECRET)
    key = read(POLICY_SECRET).strip()
    # the service first: Dovecot is only pointed at something that answers
    restart = False
    if not os.path.exists(POLICY_SERVICE) or read(POLICY_SERVICE) != unit:
        with open(POLICY_SERVICE, 'w', encoding='utf-8') as f:
            f.write(unit)
        os.chmod(POLICY_SERVICE, 0o644)
        subprocess.run(['systemctl', 'daemon-reload'])
        restart = True
        say('put the mail app sign-in check in place')
    code = os.path.join(HERE, 'lib', 'hcp_policy.py')
    mark = os.path.join(STATE, 'policy-code')
    now = hashlib.sha256((read(code) + key).encode()).hexdigest() if os.path.exists(code) else ''
    if not now:
        return
    if not os.path.exists(mark) or read(mark) != now:
        restart = True
    running = subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-policy.service']).returncode == 0
    if restart or not running:
        subprocess.run(['systemctl', 'enable', 'hestia-policy.service'], capture_output=True)
        done = subprocess.run(['systemctl', 'restart', 'hestia-policy.service'], capture_output=True, text=True)
        if done.returncode != 0:
            once('mail-policy-start' + done.stderr, 'the mail app sign-in check could not be started: ' + done.stderr.strip()[:200])
            return
        with open(mark, 'w', encoding='utf-8') as f:
            f.write(now)
        say('started the mail app sign-in check')
    files = ((POLICY_KEY_CONF, POLICY_KEY_TEXT % base64.b64encode(key.encode()).decode(), 0o640, dovecot_gid),
             (POLICY_CONF, conf_text % (POLICY_PORT, hashlib.sha256(('nonce' + key).encode()).hexdigest()[:32], POLICY_KEY_CONF), 0o644, 0))
    if all(os.path.exists(path) and read(path) == text for path, text, mode, gid in files):
        return
    before = [(path, read(path) if os.path.exists(path) else None, mode, gid) for path, text, mode, gid in files]
    for path, text, mode, gid in files:
        _write_conf(path, text, mode, gid)
    # Dovecot must still read its settings, as itself and as anybody else: else the files are taken back
    try:
        good = subprocess.run(['doveconf', '-n'], capture_output=True, timeout=60).returncode == 0 \
            and subprocess.run(['doveconf', '-n'], capture_output=True, timeout=60, user='nobody', group='nogroup').returncode == 0 \
            and 'Authorization: Basic' in subprocess.run(['doveconf', 'auth_policy_server_api_header'], capture_output=True, text=True, timeout=60).stdout
        # (asked by name: Dovecot 2.4.2's doveconf -n shows it inside auth_policy { } as server_api_header)
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        good = False
    if not good:
        for path, text, mode, gid in before:
            if text is None:
                os.unlink(path)
            else:
                _write_conf(path, text, mode, gid)
        once('mail-policy-conf', "holds: Dovecot did not accept the settings for the mail app check: they were taken back")
        return
    subprocess.run(['doveadm', 'reload'], capture_output=True, timeout=60)
    say('pointed Dovecot at the mail app sign-in check')


TACHYON_DATA = '/var/lib/tachyon/data/_data_/*'


def tachyon_security():
    """Tachyon's part of the mailbox authenticator and the holds: the plugin (tachyon/hestia-security
    here) among Tachyon's plugins, and in its list of enabled ones. Put back when either is made again."""
    source = os.path.join(HERE, 'tachyon', 'hestia-security')
    if not os.path.isdir(source) or not os.path.exists(MFA_SOCKET):
        return
    for data in sorted(d for d in glob.glob(TACHYON_DATA) if os.path.isdir(os.path.join(d, 'plugins'))):
        plugins = os.path.join(data, 'plugins')
        owner = os.stat(plugins)
        target_dir = os.path.join(plugins, 'hestia-security')
        for name in sorted(os.listdir(source)):
            src, target = os.path.join(source, name), os.path.join(target_dir, name)
            if not os.path.isfile(src) or (os.path.exists(target) and filecmp.cmp(src, target, shallow=False)):
                continue
            if STATUS:
                say(f'MISSING  {target}')
                continue
            if not os.path.isdir(target_dir):
                os.mkdir(target_dir, 0o700)
                os.chown(target_dir, owner.st_uid, owner.st_gid)
            shutil.copyfile(src, target + '.new')
            os.chown(target + '.new', owner.st_uid, owner.st_gid)
            os.chmod(target + '.new', 0o644)
            os.replace(target + '.new', target)
            say(f'restored {target}')
        conf = os.path.join(data, 'configs', 'application.ini')
        if not os.path.exists(os.path.join(target_dir, 'index.php')) or not os.path.exists(conf):
            continue
        text = read(conf)
        section = re.search(r'(?ms)^\[plugins\]\s*$(.*?)(?=^\[|\Z)', text)
        listed = re.search(r'(?m)^(enabled_list\s*=\s*")([^"\r\n]*)(")', section.group(1)) if section else None
        if not listed:
            once('tachyon-list' + conf, "holds: Tachyon's list of plugins was not found in %s: its sign-ins are not checked" % conf)
            continue
        names = [n.strip() for n in listed.group(2).split(',') if n.strip()]
        if 'hestia-security' in names:
            continue
        if STATUS:
            say("MISSING  Tachyon's security plugin (hestia-security in %s)" % conf)
            continue
        at = section.start(1) + listed.start(2)
        new = text[:at] + ','.join(names + ['hestia-security']) + text[at + len(listed.group(2)):]
        mode = os.stat(conf)
        with open(conf + '.new', 'w', encoding='utf-8', newline='') as f:
            f.write(new)
        os.chown(conf + '.new', mode.st_uid, mode.st_gid)
        os.chmod(conf + '.new', mode.st_mode & 0o777)
        os.replace(conf + '.new', conf)
        say("turned on Tachyon's security plugin (%s)" % conf)


TACHYON_DIR = '/var/lib/tachyon'
TACHYON_SHARE = '/usr/local/share/hestia-tachyon/templates/nginx'      # hestia-tachyon-guard puts these back
APACHE_NO_PHP = '/etc/apache2/conf.d/hestia-event.conf'
WWW_POOLS = '/etc/php/*/fpm/pool.d/www.conf'
HOMES = '/home'


def _same_owner(path, text):
    """TEXT into PATH, which keeps its owner and mode."""
    st = os.stat(path)
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text)
    os.chown(path + '.new', st.st_uid, st.st_gid)
    os.chmod(path + '.new', st.st_mode & 0o777)
    os.replace(path + '.new', path)


def tachyon_php():
    """PHP for the Tachyon webmail. Since Hestia 1.10.11 Apache runs none outside the websites:
    nginx serves webmail through the www pool. Tachyon's templates still passed it on to Apache
    (503 on every page), and that pool may not read Tachyon's folder. The template becomes
    Hestia's own for SnappyMail with Tachyon's folder in it, and the domains that use it are made
    again. Whatever nginx or PHP refuses is put back."""
    if not os.path.exists(os.path.join(TACHYON_DIR, 'index.php')):
        return
    for pool in [os.path.join(HESTIA, 'install/deb/php-fpm/www.conf')] + sorted(glob.glob(WWW_POOLS)):
        text = read(pool) if os.path.exists(pool) else ''
        held = re.search(r'(?m)^php_admin_value\[open_basedir\]\s*=\s*', text)
        if not held or TACHYON_DIR + '/' in text[held.end():].split('\n', 1)[0]:
            continue
        if STATUS:
            say("MISSING  Tachyon's folder in the www pool (%s)" % pool)
            continue
        _same_owner(pool, text[:held.end()] + TACHYON_DIR + '/:' + text[held.end():])
        version = re.match(r'/etc/php/([0-9.]+)/', pool)
        if version:
            done = subprocess.run(['php-fpm' + version.group(1), '-t'], capture_output=True, text=True, timeout=60)
            if done.returncode != 0:
                _same_owner(pool, text)
                once('tachyon-pool' + pool, "Tachyon: PHP %s did not take its folder in the www pool, put back: %s"
                     % (version.group(1), done.stderr.strip()[-200:]))
                continue
            subprocess.run(['systemctl', 'reload', 'php%s-fpm' % version.group(1)], capture_output=True, timeout=60)
        say("let the www pool into Tachyon's folder (%s)" % pool)
    if not os.path.exists(APACHE_NO_PHP) or 'hestia-php-disabled.sock' not in read(APACHE_NO_PHP):
        return                                # (an older Hestia: Apache still serves it)
    templates = os.path.join(HESTIA, 'data/templates/mail/nginx')
    for name in ('default_tachyon.tpl', 'default_tachyon.stpl'):
        model = os.path.join(templates, name.replace('tachyon', 'snappymail'))
        new = read(model).replace('snappymail', 'tachyon') if os.path.exists(model) else ''
        for target in (os.path.join(templates, name), os.path.join(HESTIA, 'install/deb/templates/mail/nginx', name),
                       os.path.join(TACHYON_SHARE, name)):
            if not os.path.exists(target) or 'www.sock' in read(target):
                continue
            if 'www.sock' not in new:
                once('tachyon-model', "Tachyon: no template of Hestia's to take over (%s): its webmail has no PHP" % model)
                return
            if STATUS:
                say('MISSING  PHP through nginx in %s' % target)
                continue
            _same_owner(target, new)
            say('Tachyon: nginx serves its PHP (%s)' % target)
    made = False
    for conf in sorted(glob.glob(os.path.join(HESTIA, 'data/users/*/mail.conf'))):
        user = os.path.basename(os.path.dirname(conf))
        for domain in re.findall(r"(?m)^DOMAIN='([^']+)'.*\bWEBMAIL='tachyon'", read(conf)):
            files = [p for p in (os.path.join(HOMES, user, 'conf/mail', domain, n) for n in ('nginx.conf', 'nginx.ssl.conf')) if os.path.exists(p)]
            before = {p: read(p) for p in files}
            if not any('proxy_pass' in t and 'www.sock' not in t for t in before.values()):
                continue
            if STATUS:
                say("MISSING  PHP in the Tachyon webmail of %s" % domain)
                continue
            done = subprocess.run([os.path.join(HESTIA, 'bin/v-add-mail-domain-webmail'), user, domain, 'tachyon', 'no', 'yes'],
                                  capture_output=True, text=True, timeout=120)
            if done.returncode != 0 or subprocess.run(['nginx', '-t'], capture_output=True, timeout=120).returncode != 0:
                for p, t in before.items():
                    _same_owner(p, t)
                once('tachyon-domain' + domain, "Tachyon: the webmail of %s could not be made again, put back: %s"
                     % (domain, (done.stdout + done.stderr).strip()[-200:]))
                continue
            made = True
            say('Tachyon: the webmail of %s has its PHP again' % domain)
    if made:
        subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True, timeout=120)


NGINX_CONNECTIONS = 16384    # per nginx worker (Hestia's own file says 1024)
NGINX_FILES = 65536          # open files per nginx worker: two per proxied connection
NGINX_CONF = '/etc/nginx/nginx.conf'


def nginx_capacity():
    """Room in nginx for many connections at once, for every site: worker_connections and
    worker_rlimit_nofile raised to the kit's values when they are lower (never lowered)."""
    try:
        with open(NGINX_CONF, encoding='utf-8') as f:
            old = f.read()
    except OSError:
        return

    def at_least(n):
        return lambda m: m.group(1) + str(max(int(m.group(2)), n)) + m.group(3)
    text = re.sub(r'(?m)^(\s*worker_connections\s+)(\d+)(\s*;)', at_least(NGINX_CONNECTIONS), old)
    if re.search(r'(?m)^\s*worker_rlimit_nofile\s+\d+\s*;', text):
        text = re.sub(r'(?m)^(\s*worker_rlimit_nofile\s+)(\d+)(\s*;)', at_least(NGINX_FILES), text)
    else:
        text = re.sub(r'(?m)^(worker_processes\s[^\n]*\n)',
                      lambda m: m.group(1) + 'worker_rlimit_nofile %d;\n' % NGINX_FILES, text, count=1)
    if text == old:
        return
    if STATUS:
        say('MISSING  room for many connections in nginx (worker_connections %d, worker_rlimit_nofile %d)' % (
            NGINX_CONNECTIONS, NGINX_FILES))
        return
    with open(NGINX_CONF + '.hcp-before', 'w', encoding='utf-8') as f:
        f.write(old)
    with open(NGINX_CONF, 'w', encoding='utf-8') as f:
        f.write(text)
    test = subprocess.run(['nginx', '-t'], capture_output=True, text=True)
    if test.returncode != 0:
        with open(NGINX_CONF, 'w', encoding='utf-8') as f:
            f.write(old)
        once('nginxcapacity' + test.stderr, 'nginx would not take the higher connection limits: ' + test.stderr.strip()[-200:])
        return
    subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True)
    say('raised nginx to %d connections and %d open files per worker' % (NGINX_CONNECTIONS, NGINX_FILES))


def panel_capacity():
    """Room in the panel's own nginx (port 2083) for many connections at once: Hestia's 128 raised
    to the kit's start value; the 5-minute run raises it further when the panel runs out."""
    if os.path.join(HERE, 'lib') not in sys.path:
        sys.path.insert(0, os.path.join(HERE, 'lib'))
    import hcp_security as sec
    try:
        with open(sec.PANEL_NGINX_CONF, encoding='utf-8') as f:
            m = re.search(r'(?m)^\s*worker_connections\s+(\d+)\s*;', f.read())
    except OSError:
        return
    if not m or int(m.group(1)) >= sec.PANEL_CONNECTIONS:
        return
    if STATUS:
        say("MISSING  room for many connections in the panel's nginx (worker_connections %d)" % sec.PANEL_CONNECTIONS)
        return
    if sec.panel_capacity():
        say("raised the panel's nginx to %d connections" % sec.PANEL_CONNECTIONS)
    else:
        once('panelcapacity', "the panel's nginx would not take a higher connection limit")


def app_autoscale():
    """The service that lets the web apps' workers and database pools follow the load
    (hestia-app-autoscale.service), written and running once an app asks for either; pgbouncer's
    files put right for the apps with a pool."""
    lib = os.path.join(HERE, 'lib')
    if not os.path.exists(os.path.join(lib, 'hcp_scale.py')) or not glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'apps', '*.conf')):
        return
    sys.path.insert(0, lib)
    import hcp_apps as ap
    import hcp_scale as sc
    apps_ = [a for _, _, a in ap.all_apps()]
    if not any(sc.scaling(a) or sc.pooled(a) for a in apps_):
        return
    if STATUS:
        if subprocess.run(['systemctl', 'is-active', '--quiet', sc.SERVICE]).returncode != 0:
            say('MISSING  the web apps\' autoscaler (%s) is not running' % sc.SERVICE)
        return
    try:
        if any(sc.pooled(a) for a in apps_):
            sc.pool_sync()
        done = sc.ensure_service()
        if done:
            say('%s the web apps\' autoscaler (%s)' % (done, sc.SERVICE))
    except Exception as e:  # noqa: BLE001 - reported, the other steps go on
        once('appautoscale' + str(e), 'the web apps\' autoscaler could not be set up: %s' % str(e)[:200])


def ssh_decoy():
    """The decoy SSH door (v-change-sys-ssh-decoy), started again when its settings say it is on
    and its service is gone or stopped: a server built again keeps the settings, not the service."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-ssh-decoy')
    if not os.path.exists(cmd) or not os.path.exists(os.path.join(HESTIA, 'conf', 'ssh-decoy.conf')):
        return
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-ssh-decoy.service']).returncode == 0:
        return
    if STATUS:
        say('MISSING  the decoy SSH door (hestia-ssh-decoy.service) is not running')
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('started the decoy SSH door (hestia-ssh-decoy.service) again')
    else:
        once('sshdecoy' + done.stdout, 'the decoy SSH door could not be started: ' + (done.stdout + done.stderr).strip()[:200])


def block_notice():
    """The block notice (v-change-sys-block-notice), given back when its settings say it is on and
    its service or its timer is gone: a server built again keeps the settings, not the units."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-block-notice')
    conf = os.path.join(HESTIA, 'conf', 'block-notice.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    if all(subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0
           for unit in ('hestia-block-notice.service', 'hestia-block-notice-rules.timer')):
        return
    if STATUS:
        say('MISSING  the block notice (hestia-block-notice.service and its timer) is not running')
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('started the block notice (hestia-block-notice.service) again')
    else:
        once('blocknotice' + done.stdout, 'the block notice could not be started: ' + (done.stdout + done.stderr).strip()[:200])


def web_decoy():
    """The decoy web paths (v-change-sys-web-decoy), given back when their settings say they are
    on and their watcher is gone: a server built again keeps the settings, not the units."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-web-decoy')
    conf = os.path.join(HESTIA, 'conf', 'web-decoy.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    try:
        import hcp_security as sec
        stale = [n for n, text in sec.WEB_UNITS.items()
                 if not os.path.exists('/etc/systemd/system/' + n) or read('/etc/systemd/system/' + n) != text]
    except Exception:  # noqa: BLE001 - the check below still runs
        sec, stale = None, []
    if stale and STATUS:
        say('MISSING  the newest units of the decoy web paths (' + ', '.join(stale) + ')')
    elif stale:
        sec.web_units(True)
        subprocess.run(['systemctl', 'reset-failed', 'hestia-web-decoy.service'])
        say('put the newest units of the decoy web paths in place (' + ', '.join(stale) + ')')
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-web-decoy.path']).returncode == 0:
        return
    if STATUS:
        say('MISSING  the watcher of the decoy web paths (hestia-web-decoy.path) is not running')
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('put the decoy web paths and their watcher (hestia-web-decoy.path) back')
    else:
        once('webdecoy' + done.stdout, 'the decoy web paths could not be put back: ' + (done.stdout + done.stderr).strip()[:200])


def tripwire():
    """The tripwire ports (v-change-sys-tripwire), started again when their settings say they are
    on and their service is gone or stopped."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-tripwire')
    conf = os.path.join(HESTIA, 'conf', 'tripwire.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-tripwire.service']).returncode == 0:
        return
    if STATUS:
        say('MISSING  the tripwire ports (hestia-tripwire.service) are not running')
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('started the tripwire ports (hestia-tripwire.service) again')
    else:
        once('tripwire' + done.stdout, 'the tripwire ports could not be started: ' + (done.stdout + done.stderr).strip()[:200])


def panel_decoy():
    """The decoy panel login (v-change-sys-panel-decoy), started again when its settings say it is
    on and its service is gone or stopped."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-panel-decoy')
    conf = os.path.join(HESTIA, 'conf', 'panel-decoy.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-panel-decoy.service']).returncode == 0:
        return
    if STATUS:
        say('MISSING  the decoy panel login (hestia-panel-decoy.service) is not running')
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say('started the decoy panel login (hestia-panel-decoy.service) again')
    else:
        once('paneldecoy' + done.stdout, 'the decoy panel login could not be started: ' + (done.stdout + done.stderr).strip()[:200])


def security_dashboard():
    """The security dashboard's own address (v-change-sys-security-dashboard): what nginx lets
    through to the panel, written again when its settings say it is on and the file is gone."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-security-dashboard')
    conf = os.path.join(HESTIA, 'conf', 'security-dashboard.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    nginx = os.path.join(HESTIA, 'conf', 'security-dashboard.nginx')
    # the panel has to take the visitor's address from that web server (panel step 20). When a
    # HestiaCP update took that away, every visitor would look like this server itself and no
    # password guesser could be banned: the address is closed until the step is back.
    try:
        patched = 'HTTP_X_HESTIA_FRONT' in read(os.path.join(HESTIA, 'web', 'inc', 'helpers.php'))
    except OSError:
        patched = False
    if not patched:
        if STATUS:
            say("MISSING  the security dashboard's own address: the panel does not take the visitor's address (panel step 20-front-address.py)")
        elif os.path.exists(nginx):
            os.remove(nginx)
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-restart-proxy')], capture_output=True)
            once('secdash-closed', "the security dashboard's own address is closed (every page \"not found\") until panel step 20-front-address.py can be applied again")
        return
    port = re.search(r"^BACKEND_PORT='(\d+)'", read(os.path.join(HESTIA, 'conf', 'hestia.conf')), re.M)
    want = 'proxy_pass https://127.0.0.1:%s;' % (port.group(1) if port else '8083')
    panel = os.path.join(HESTIA, 'data', 'security-dashboard.panel')
    # (the panel's copy also names the address, for its links to the dashboard)
    # (and it lets through every page the dashboard has now: the enroll page of the devices came later)
    # (and remote access to phones, a websocket, came later still)
    # (and devices' check-ins getting through a CrowdSec ban, later again)
    # (and the trap catches list the server may publish, later still)
    # (and what a website may read about itself with its site key, after that)
    # (and live updates, a websocket of their own, with small buffers)
    if (os.path.exists(nginx) and want in read(nginx) and '|mdm)/' in read(nginx) and '/mdm/remote/' in read(nginx)
            and '(app|windows|apple)[.]php' in read(nginx) and '/trap-catches.txt' in read(nginx) and 'location ^~ /trap-catches/' in read(nginx)
            and 'location = /api/site-security/' in read(nginx) and 'location = /api/events/' in read(nginx) and 'location = /mdm/remote/live' in read(nginx) and 'proxy_buffer_size 4k;' in read(nginx)
            and os.path.exists(panel) and "DOMAIN='" in read(panel)):
        # its certificate came (or went): the panel sends people there from then on (or stops)
        if os.path.join(HERE, 'lib') not in sys.path:
            sys.path.insert(0, os.path.join(HERE, 'lib'))
        import hcp_secdash
        if hcp_secdash.front_ssl_sync(change=not STATUS) and not STATUS:
            say("told the panel whether the security dashboard's own address has a certificate")
        return
    if STATUS:
        say("MISSING  the security dashboard's own address (conf/security-dashboard.nginx missing or on another panel port, data/security-dashboard.panel)")
        return
    done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
    if done.returncode == 0:
        say("put the security dashboard's own address back")
    else:
        once('secdash' + done.stdout, "the security dashboard's own address could not be put back: " + (done.stdout + done.stderr).strip()[:200])


def footprint():
    """Visitor footprints (v-change-sys-footprint): its local service for websites started again
    when the settings say it is on and it is gone or stopped, and, once a day, guests never linked
    to an account and not seen for KEEP_DAYS cleared away."""
    cmd = os.path.join(HESTIA, 'bin', 'v-change-sys-footprint')
    conf = os.path.join(HESTIA, 'conf', 'footprint.conf')
    if not os.path.exists(cmd) or not os.path.exists(conf) or "ON='yes'" not in read(conf):
        return
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'hestia-footprint.service']).returncode != 0:
        if STATUS:
            say('MISSING  the visitor footprints service (hestia-footprint.service) is not running')
            return
        done = subprocess.run([cmd, 'on'], capture_output=True, text=True)
        if done.returncode == 0:
            say('started the visitor footprints service (hestia-footprint.service) again')
        else:
            once('footprint' + done.stdout, 'visitor footprints could not be started: ' + (done.stdout + done.stderr).strip()[:200])
    # every website asks (v-add-web-footprint all): a website added since, or whose nginx part an
    # update of HestiaCP took away, is given it
    if "ALL_SITES='yes'" in read(conf):
        try:
            sys.path.insert(0, os.path.join(HERE, 'lib'))
            import hcp_footprint
            # (or that has the part of an earlier version of the kit)
            missing = [d for u, d, p in hcp_footprint.web_domains() if p not in hcp_footprint.SKIP_PROXY and not hcp_footprint.web_current(u, d)]
            if missing and STATUS:
                say('MISSING  the location request of visitor footprints on ' + ', '.join(missing))
            elif missing:
                added, refused, _ = hcp_footprint.web_add_all()
                if added:
                    say('websites that ask visitors for their location (footprints): added ' + ', '.join(added))
                if refused:
                    once('footprint-all' + ','.join(refused), 'nginx did not take the location request of visitor footprints on ' + ', '.join(refused))
        except Exception as e:
            once('footprint-all' + type(e).__name__, 'visitor footprints could not be given to every website: %s' % str(e)[:200])
    stamp = '/var/lib/hestia-footprint/purged'
    if STATUS or (os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 86400):
        return
    try:
        sys.path.insert(0, os.path.join(HERE, 'lib'))
        import hcp_footprint
        gone = hcp_footprint.purge()
        with open(stamp, 'w') as f:
            f.write(str(gone))
        if gone:
            say('visitor footprints: %d old guests cleared away' % gone)
    except Exception as e:
        once('footprint-purge' + type(e).__name__, 'visitor footprints could not clear old guests: %s' % str(e)[:200])


def panel_ssl():
    """The panel's own certificate from Let's Encrypt, for the host name and the security
    dashboard's own address (v-update-panel-ssl): looked at once a day, and asked for again when
    it lacks one of the names or ends within 30 days. Only once the server has a Cloudflare token."""
    if not os.path.exists(os.path.join(HESTIA, 'conf', 'cloudflare.conf')) or "TOKEN='" not in read(os.path.join(HESTIA, 'conf', 'cloudflare.conf')):
        return
    sys.path.insert(0, os.path.join(HERE, 'lib'))
    try:
        import hcp_panelssl
    except Exception as e:
        once('panel-ssl-import' + type(e).__name__, "the panel's certificate can't be looked at: %s" % str(e)[:200])
        return
    if STATUS:
        why = hcp_panelssl.due()
        if why:
            say("MISSING  the panel's certificate is due for renewal (%s): v-update-panel-ssl" % why)
        return
    stamp = '/var/lib/hestia-security/panel-ssl.checked'
    if os.path.exists(stamp) and time.time() - os.path.getmtime(stamp) < 86400:
        return
    os.makedirs(os.path.dirname(stamp), mode=0o700, exist_ok=True)
    with open(stamp, 'w') as f:
        f.write(str(int(time.time())))
    try:
        why, have = hcp_panelssl.renew()
        if why:
            say("gave the panel a new certificate (%s): %s, until %s" % (why, ', '.join(have['NAMES']), have['NOT_AFTER']))
    except Exception as e:
        once('panel-ssl' + str(e)[:60], "the panel's certificate could not be renewed: %s" % str(e)[:200])


def offsite():
    """The nightly run of the incremental (restic) backups, once a restic backup host is set
    (v-add-backup-host-restic): Hestia doesn't schedule it itself, and its updates may write the
    system crontab again. A run already scheduled at another time is left as it is."""
    if not os.path.exists(os.path.join(HESTIA, 'conf', 'restic.conf')):
        return
    if "BACKUP_INCREMENTAL='yes'" not in read(os.path.join(HESTIA, 'conf', 'hestia.conf')):
        return
    now = subprocess.run(['crontab', '-l', '-u', 'hestiaweb'], capture_output=True, text=True)
    if now.returncode != 0 or 'v-backup-users-restic' in now.stdout:
        return
    if STATUS:
        say('MISSING  the nightly offsite (restic) backup in the crontab of hestiaweb')
        return
    text = now.stdout if now.stdout.endswith('\n') else now.stdout + '\n'
    done = subprocess.run(['crontab', '-u', 'hestiaweb', '-'], input=text + RESTIC_CRON + '\n', capture_output=True, text=True)
    if done.returncode == 0:
        say('put the nightly offsite (restic) backup back into the crontab of hestiaweb')
    else:
        once('offsite' + done.stderr, 'the nightly offsite backup could not be scheduled: ' + done.stderr.strip()[:200])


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


# Hestia's hooks that run before a package script restarts the panel: hestia-php's (which fails
# the package run when that restart fails) and hestia's own (its upgrade restarts the panel too)
PORT_HOOKS = ('/etc/hestiacp/hooks/php/pre_install.sh', '/etc/hestiacp/hooks/pre_install.sh')
PORT_HOOK_MARK = '# hestia-mail-shares: the panel port hook'
PORT_HOOK_TEXT = r"""#!/bin/bash
# hestia-mail-shares: the panel port hook (reapply.py panel_port_hook; written again when changed)
#
# Runs in hestia-php's and hestia's package scripts before they restart the panel. A new hestia-nginx
# ships its nginx.conf with Hestia's default port 8083 and puts the panel's own port back only
# in its own script; when dpkg sets up hestia-php first, that restart finds 8083 (taken here by
# the decoy login) and fails, and with it the whole package run. This puts BACKEND_PORT back
# in nginx.conf first, the way v-change-sys-port does it, and never fails an update itself.
conf=/usr/local/hestia/nginx/conf/nginx.conf
port=$(sed -n "s/^BACKEND_PORT='\([0-9][0-9]*\)'.*/\1/p" /usr/local/hestia/conf/hestia.conf 2> /dev/null)
if [ -n "$port" ] && [ -f "$conf" ] \
	&& ! grep -qE "^[^#]*listen[^;]*[: 	]$port[^0-9;]*ssl;" "$conf"; then
	sed -i "s/\(listen[ \t]*.*[: \t]\)[0-9][0-9]*\([^0-9]*ssl\;$\)/\1$port\2/" "$conf"
fi
exit 0
"""


def panel_port_hook():
    """Hestia's pre_install hooks of hestia-php and hestia: the panel's own port back in
    nginx.conf before their package scripts restart the panel (see PORT_HOOK_TEXT). An
    administrator's own hook there is left as it is."""
    for hook in PORT_HOOKS:
        try:
            have = read(hook)
        except OSError:
            have = None
        if have == PORT_HOOK_TEXT:
            continue
        if have is not None and PORT_HOOK_MARK not in have:
            once('porthook-own' + hook, 'the panel port hook was not put in: %s is an administrator\'s own' % hook)
            continue
        if STATUS:
            say('MISSING  the panel port hook (%s): a Hestia update can fail where port 8083 is taken' % hook)
            continue
        os.makedirs(os.path.dirname(hook), mode=0o755, exist_ok=True)
        with open(hook + '.new', 'w', encoding='utf-8', newline='') as f:
            f.write(PORT_HOOK_TEXT)
        os.chmod(hook + '.new', 0o755)
        os.replace(hook + '.new', hook)
        say('put in the panel port hook (%s)' % hook)


def system_mail():
    """This host's own mail stays here (exim-system-mail.py): the routers for root@/noreply@ the
    server's name, and their aliases. Without them a refused alert's bounce goes round in a loop
    and freezes in the queue. Put back when an update of HestiaCP writes its own Exim template."""
    tool = os.path.join(HERE, 'exim-system-mail.py')
    if not os.path.exists(tool) or not os.path.exists('/etc/exim4/exim4.conf.template'):
        return
    state = subprocess.run([sys.executable, tool, '--status'], capture_output=True, text=True)
    if 'MISSING' not in state.stdout:
        return
    if STATUS:
        say('MISSING  this host\'s own mail (%s)' % state.stdout.strip()[len('MISSING '):])
        return
    done = subprocess.run([sys.executable, tool], capture_output=True, text=True)
    text = (done.stdout + done.stderr).strip()
    if done.returncode == 0:
        say('this host\'s own mail stays here again: ' + text.replace('\n', '; ')[:300])
    else:
        once('systemmail' + text, 'this host\'s own mail could not be kept here: ' + text[:300])


def spam_rules():
    """A SpamCop listing counts toward the spam score and doesn't reject alone, SpamAssassin's
    sender rules, and blocklists this server asks itself (exim-spam-rules.py). Put back when an
    update of HestiaCP writes its own Exim template."""
    tool = os.path.join(HERE, 'exim-spam-rules.py')
    if not os.path.exists(tool) or not os.path.exists('/etc/exim4/exim4.conf.template'):
        return
    done = subprocess.run([sys.executable, tool, '--status' if STATUS else '--quiet'], capture_output=True, text=True)
    text = done.stdout.strip()
    if STATUS:
        if text.startswith('MISSING'):
            say('MISSING  the spam rules (%s)' % text[len('MISSING '):])
    elif text:
        say('spam rules: ' + text.replace('\n', '; ')[:300])
    if done.returncode != 0:
        once('spamrules' + done.stderr, 'the spam rules: ' + done.stderr.strip()[:300])


def main():
    if os.geteuid() != 0:
        sys.exit('run as root')
    os.makedirs(STATE, exist_ok=True)
    if not os.path.isdir(os.path.join(HESTIA, 'bin')):
        return
    for step in (commands, fork_core, delete_hook, role_hook, setup_hook, password_hooks, webfiles, panel, webmail, exim, system_mail, spam_rules, panel_port_hook, policy, dovecot24, shares, directory, firewall, offsite, alerts, ssl_auto, maintenance, security_history, restore_test, server_backup, directory_sync, directory_dns, directory_passwords, connected_sites, mail_rules, calendars, mail_setup, vault, crypto_pq, trail, risk, connections, sandbox_mail, triage, connectors, cloud, lookalike, outside, vulnerabilities, website_check, server_logs, event_log, events_now, mfa_helper, own_unit, roundcube_security, roundcube_driver, mail_policy, tachyon_php, tachyon_security, ssh_decoy, block_notice, web_decoy, tripwire, panel_decoy, nginx_capacity, panel_capacity, app_autoscale, crowdsec_cache, crowdsec_own, patch_manager, crowdsec_bouncer, firewall_boot, firewall_restore, crowdsec_logs, sudo_path, web_netwait, crowdsec_blocklists, trap_catches, mail_dns_auth, cloudflare, ses, public_ip, app_templates, security_dashboard, security_roles, footprint, mdm, mdm_android, mdm_apple, mdm_report, mdm_remote, live_updates, panel_ssl, skel_page, apps, app_notices, web_hooks, web_dns_hook):
        try:
            step()
        except Exception as e:  # one part failing doesn't stop the others
            say(f'{step.__name__}: {type(e).__name__}: {str(e)[:300]}')
    if STATUS:
        say('checked.')


main()
