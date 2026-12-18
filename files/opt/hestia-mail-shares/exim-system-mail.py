#!/usr/bin/env python3
"""Hestia: keep this host's own mail on this host (root@, noreply@ ... of the server's name).

HestiaCP's Exim configuration has no router for the server's own name, so mail to
noreply@<hostname> goes out by DNS to the server itself, comes back, and goes round until Exim
calls it a mail loop and freezes it. That is how a refused alert's bounce piles up in the queue.
The fork's template (install/deb/exim/exim4.conf.4.95.template) has the routers that deliver it
here, Debian style: /etc/aliases first, then a local user's /var/mail/<user>, any other name
refused. A server installed from a HestiaCP package without them, or an update that wrote its own
template, gets them here, the same blocks as the fork's. /etc/aliases is given `root:` (the panel's
admin, ROOT_USER) and `noreply: root` when it has neither.

    exim-system-mail.py            add what is missing (nothing when it is all there)
    exim-system-mail.py --status   say whether it is there, change nothing

The configuration is checked by Exim itself before it is put in place and Exim reloaded; when the
check fails, the file is left as it was.
"""
import os
import re
import shutil
import subprocess
import sys
import time

TEMPLATE = '/etc/exim4/exim4.conf.template'
ALIASES = '/etc/aliases'
HESTIA_CONF = '/usr/local/hestia/conf/hestia.conf'

ROUTERS = '''# --- System mail for this host (root@, clamav@, postgres@ ...), Debian style.
# Runs before the SMTP relay routers so it never leaves the server.
system_aliases:
  driver = redirect
  domains = @
  allow_fail
  allow_defer
  data = ${lookup{$local_part}lsearch{/etc/aliases}}
  file_transport = address_file
  pipe_transport = address_pipe

system_localuser:
  driver = accept
  domains = @
  check_local_user
  transport = system_mail_spool

system_unknown:
  driver = redirect
  domains = @
  allow_fail
  data = :fail: Unknown local user
# --- end system mail

'''
TRANSPORT = '''# System mailboxes for this host: /var/mail/<user>
system_mail_spool:
  driver = appendfile
  file = /var/mail/$local_part
  delivery_date_add
  envelope_to_add
  return_path_add
  group = mail
  mode = 0660

'''
# (each block goes right after the line that opens its part, as in the fork's template)
ANCHORS = (('begin routers\n\n', ROUTERS, 'system_localuser'), ('begin transports\n\n', TRANSPORT, 'system_mail_spool'))


def root_user():
    try:
        m = re.search(r"^ROOT_USER='([^']+)'", open(HESTIA_CONF, encoding='utf-8').read(), re.M)
        return m.group(1) if m else 'admin'
    except OSError:
        return 'admin'


def has(text, name):
    return re.search(r'^%s:\s*$' % re.escape(name), text, re.M) is not None


def missing_aliases():
    try:
        text = open(ALIASES, encoding='utf-8').read()
    except OSError:
        text = ''
    names = {m.group(1).lower() for m in re.finditer(r'^([^#:\s]+)\s*:', text, re.M)}
    out = []
    if 'root' not in names:
        out.append('root: %s' % root_user())
    if 'noreply' not in names:
        out.append('noreply: root')
    return text, out


def main():
    if os.geteuid() != 0:
        sys.exit('run as root')
    try:
        text = open(TEMPLATE, encoding='utf-8').read()
    except OSError as e:
        sys.exit(f'{TEMPLATE}: {e}')
    blocks = [(a, b) for a, b, name in ANCHORS if not has(text, name)]
    alias_text, aliases = missing_aliases()
    if '--status' in sys.argv:
        gone = (['the routers for this host'] if blocks else []) + (['/etc/aliases: ' + ', '.join(aliases)] if aliases else [])
        print('MISSING ' + '; '.join(gone) if gone else 'this host keeps its own mail')
        return

    if aliases:
        with open(ALIASES, 'a', encoding='utf-8') as f:
            f.write(('' if not alias_text or alias_text.endswith('\n') else '\n')
                    + '# hestia-mail-shares: this host\'s own mail (exim-system-mail.py)\n' + '\n'.join(aliases) + '\n')
        subprocess.run(['newaliases'], capture_output=True)
        print('added to /etc/aliases:', ', '.join(aliases))
    if not blocks:
        return

    wanted = text
    for anchor, block in blocks:
        if wanted.count(anchor) != 1:
            sys.exit(f'{TEMPLATE} has no single "{anchor.strip()}": nothing was changed')
        at = wanted.index(anchor) + len(anchor)
        wanted = wanted[:at] + block + wanted[at:]
    backup = f'{TEMPLATE}.{time.strftime("%Y%m%d-%H%M%S")}.systemmail.bak'
    shutil.copy2(TEMPLATE, backup)
    stat = os.stat(TEMPLATE)
    with open(TEMPLATE + '.new', 'w', encoding='utf-8') as f:
        f.write(wanted)
    os.chmod(TEMPLATE + '.new', stat.st_mode)
    os.chown(TEMPLATE + '.new', stat.st_uid, stat.st_gid)
    os.replace(TEMPLATE + '.new', TEMPLATE)

    def check():
        made = subprocess.run(['update-exim4.conf'], capture_output=True, text=True)
        if made.returncode != 0:
            return made.stdout + made.stderr
        tried = subprocess.run(['exim4', '-bV'], capture_output=True, text=True)
        return '' if tried.returncode == 0 else tried.stdout + tried.stderr

    wrong = check()
    if wrong:
        shutil.copy2(backup, TEMPLATE)
        again = check()
        sys.exit('Exim refused the configuration, which was put back as it was'
                 + ('' if not again else ' (and it still complains: look at it now)') + ':\n' + wrong.strip()[-800:])
    subprocess.run(['systemctl', 'reload', 'exim4'], check=False)
    print('added the routers for this host\'s own mail (the file as it was:', backup + ')')


main()
