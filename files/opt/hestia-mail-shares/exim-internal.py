#!/usr/bin/env python3
"""Hestia: have Exim say which mail came from inside (for MailCraft's Internal tag).

A message is internal when a signed-in mailbox sent it under an address of its own mail domain.
Exim marks such a message `X-Hestia-Internal: yes` as it takes it in, and removes that header
from every message it takes in any other way (from the internet, or from a script on this
server), so that nobody can write it themselves. MailCraft shows Internal only with the mark.
The mark is for this server alone: the transports that hand mail to other servers take it off.

    exim-internal.py            add the rules to /etc/exim4/exim4.conf.template (nothing when there)
    exim-internal.py --status   say whether they are there, change nothing
    exim-internal.py --remove   take them out again

The configuration is checked by Exim itself before it is put in place and Exim reloaded; when the
check fails, the file is left as it was.
"""
import os
import shutil
import subprocess
import sys
import time

TEMPLATE = '/etc/exim4/exim4.conf.template'
BEGIN = '  # hestia-mail-shares: internal mail (exim-internal.py)'
END = '  # hestia-mail-shares: end'

# As a message comes in by SMTP: the mark it brought is removed; one a signed-in mailbox sends
# from an address of its own domain gets the server's
DATA = BEGIN + '''
  warn   remove_header  = X-Hestia-Internal
  warn   authenticated  = *
         condition      = ${if and{{!eq{${domain:$authenticated_id}}{}}{eqi{${domain:${address:$h_from:}}}{${domain:$authenticated_id}}}}}
         add_header     = X-Hestia-Internal: yes
''' + END + '\n\n'
# As a script on this server hands one in: never internal
NOT_SMTP = BEGIN + '''
  warn   remove_header  = X-Hestia-Internal
''' + END + '\n\n'

# As a message leaves for another server: the mark stays here (removed before DKIM signs it)
LEAVING = BEGIN + '''
  headers_remove = X-Hestia-Internal
''' + END + '\n'

ANCHORS = (('acl_check_data:\n', DATA), ('acl_not_smtp:\n', NOT_SMTP))
# the SMTP transports of HestiaCP's template; one a server doesn't have is left out
TRANSPORTS = tuple(('%s:\n  driver = smtp\n' % t, LEAVING) for t in ('smtp_relay_smtp', 'remote_smtp', 'remote_forwarded_smtp'))


def without(text):
    out = []
    skipping = False
    lines = text.split('\n')
    i = 0
    while i < len(lines):
        if lines[i] == BEGIN:
            skipping = True
        elif skipping and lines[i] == END:
            skipping = False
            if i + 1 < len(lines) and lines[i + 1] == '':
                i += 1
        elif not skipping:
            out.append(lines[i])
        i += 1
    return '\n'.join(out)


def main():
    if os.geteuid() != 0:
        sys.exit('run as root')
    try:
        text = open(TEMPLATE, encoding='utf-8').read()
    except OSError as e:
        sys.exit(f'{TEMPLATE}: {e}')
    base = without(text)
    transports = tuple(a for a in TRANSPORTS if base.count('\n' + a[0]) == 1)
    there = text.count(BEGIN) == len(ANCHORS) + len(transports)
    if '--status' in sys.argv:
        print('the rules are in place' if there else 'the rules are MISSING')
        return
    wanted = base
    if '--remove' not in sys.argv:
        for anchor, block in ANCHORS + transports:
            # (The ACL itself, a line of its own; not the option that names it)
            at = wanted.find('\n' + anchor)
            if at < 0 or wanted.count('\n' + anchor) != 1:
                sys.exit(f'{TEMPLATE} has no single "{anchor.strip()}": nothing was changed')
            at += 1 + len(anchor)
            wanted = wanted[:at] + block + wanted[at:]
    if wanted == text:
        return
    backup = f'{TEMPLATE}.{time.strftime("%Y%m%d-%H%M%S")}.internal.bak'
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
    print('removed the rules' if '--remove' in sys.argv else 'added the rules', '(the file as it was:', backup + ')')


main()
