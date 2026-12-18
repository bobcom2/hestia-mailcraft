#!/usr/bin/env python3
"""Hestia: the organization's mailbox rules in Exim (directory Phase 4, E6).

- Footers: mail leaving for another server, from a sender whose organization has a signature or
  disclaimer, goes through mail-footer.py (before DKIM signs it). Mail between mailboxes here
  gets no footer.
- Rooms and equipment: mail to their addresses goes to room-book.py (hcp_calendars), as the
  radicale user, which answers meeting invitations.
- Distribution groups (hcp_groups): mail to a group's address goes to its members; mail from
  someone it is not open to (by default: anyone not signed in with a mailbox of its organization)
  is refused while it is being sent.
- Legal hold: Exim's system filter keeps a copy of every message to or from a held mailbox, once
  per message, in the hold journal (/var/lib/hestia-legalhold/journal), where its people cannot
  reach it.

    exim-mailrules.py            add the rules (nothing when there)
    exim-mailrules.py --status   say whether they are there, change nothing
    exim-mailrules.py --remove   take them out again

Exim checks the configuration before it is used; when the check fails, the files are put back.
"""
import os
import pwd
import shutil
import subprocess
import sys
import time

TEMPLATE = '/etc/exim4/exim4.conf.template'
FILTER = '/etc/exim4/system.filter'
HERE = os.path.dirname(os.path.abspath(__file__))
JOURNAL = '/var/lib/hestia-legalhold/journal'
HOLD_LIST = '/etc/exim4/hcp-legalhold'
RESOURCES_LIST = '/etc/exim4/hcp-resources'
FOOTERS = '/etc/exim4/hcp-footers'
GROUPS_LIST = '/etc/exim4/hcp-groups'
SENDERS_LIST = '/etc/exim4/hcp-group-senders'
BEGIN = '  # hestia-mail-shares: mailbox rules (exim-mailrules.py)'
END = '  # hestia-mail-shares: end of mailbox rules'
FBEGIN = '# hestia-mail-shares: legal hold (exim-mailrules.py)'
FEND = '# hestia-mail-shares: end of legal hold'

MAIN = BEGIN + '''
system_filter_directory_transport = hcp_legalhold_journal
''' + END + '\n'

JOURNAL_TRANSPORT = BEGIN + '''
hcp_legalhold_journal:
  driver = appendfile
  maildir_format
  create_directory
  directory_mode = 0700
  mode = 0600

hcp_resource_pipe:
  driver = pipe
  command = %s/room-book.py $address_data
  user = radicale
  group = radicale
  temp_errors = 75
  return_fail_output = false
  log_output
''' % HERE + END + '\n\n'

# A room or equipment address (hcp_calendars) hands its mail to room-book.py; the address it is
# given comes from the list (Exim gives a program nothing a message brought). (No no_more: when the address
# is not in the list the router declines, and no_more would then end the routing of every other
# address of the server.)
RESOURCES = BEGIN + '''
hcp_resources:
  driver = accept
  domains = +local_domains
  address_data = ${lookup{${lc:$local_part@$domain}}lsearch{%s}{$value}fail}
  transport = hcp_resource_pipe

hcp_groups:
  driver = redirect
  domains = +local_domains
  data = ${lookup{${lc:$local_part@$domain}}lsearch{%s}{$value}fail}
  qualify_preserve_domain
''' % (RESOURCES_LIST, GROUPS_LIST) + END + '\n\n'

# Who may send to a group: the mailbox signed in, or (mail handed over on this server, by the
# webmail) its sender; a group in the senders list takes mail only from an address or @domain there
GROUP_SENDERS = BEGIN + '''
  warn    set acl_m_hcpwho = ${lc:$authenticated_id}
  warn    hosts         = +relay_from_hosts
          condition     = ${if def:authenticated_id{no}{yes}}
          set acl_m_hcpwho = ${lc:$sender_address}
  deny    message       = $local_part@$domain takes mail only from the people it is open to
          domains       = +local_domains
          condition     = ${lookup{${lc:$local_part@$domain}}lsearch{%s}{yes}{no}}
          !condition    = ${if and{{!eq{$acl_m_hcpwho}{}}{forany{<, ${lookup{${lc:$local_part@$domain}}lsearch{%s}}}{or{{eq{$item}{$acl_m_hcpwho}}{eq{$item}{@${domain:$acl_m_hcpwho}}}}}}}}
''' % (SENDERS_LIST, SENDERS_LIST) + END + '\n'

# Exim splits a transport filter into words at each space before it expands each word, so a word
# can't hold an ${if ...}. And it won't run a command with a word made from the message (the
# sender's address is "tainted"): it bounces the mail. So the word handed to mail-footer.py comes
# from a directory lookup, which Exim trusts: the footer file's own name when the sender has one,
# "none" when not (mail-footer.py then passes the message on as it is). A slash, which the lookup
# refuses, is made an underscore first.
FOOTER = BEGIN + '''
  transport_filter = %s/mail-footer.py ${lookup{${sg{${lc:$sender_address}}{/}{_}}.txt}dsearch,ret=key{%s}{$value}{none}}
''' % (HERE, FOOTERS) + END + '\n'

FILTER_BLOCK = FBEGIN + '''
if first_delivery and
   ("${lookup{${lc:$sender_address}}lsearch{%s}{yes}{no}}" is "yes" or
    foranyaddress "$recipients" ("${lookup{${lc:$thisaddress}}lsearch{%s}{yes}{no}}" is "yes"))
then
  unseen save %s/
endif
''' % (HOLD_LIST, HOLD_LIST, JOURNAL) + FEND + '\n'

# (where, what): after the line WHERE; the SMTP transports to other servers get the footer
ANCHORS = (('system_filter_user = Debian-exim\n', MAIN), ('begin transports\n', '\n' + JOURNAL_TRANSPORT),
           ('begin routers\n', '\n' + RESOURCES), ('  accept  hosts         = :\n', GROUP_SENDERS))
FOOTED = ('remote_smtp', 'smtp_relay_smtp')


def without(text, begin, end, blocks=()):
    """TEXT without the blocks this put in: the exact ones first, then any other lines from BEGIN
    to END (an older version's)."""
    for block in blocks:
        text = text.replace(block, '')
    out, skipping, framed, eat = [], False, False, False
    for line in text.split('\n'):
        if line.strip() == begin.strip():
            skipping, framed = True, bool(out) and out[-1] == ''
        elif skipping and line.strip() == end.strip():
            skipping, eat = False, framed
        elif not skipping:
            # (a block put in with an empty line on each side takes one of them with it)
            if eat and line == '' and out and out[-1] == '':
                out.pop()
            elif eat:
                pass
            else:
                out.append(line)
                continue
            eat = False
            if line != '':
                out.append(line)
    return '\n'.join(out)


def wanted_template(base):
    wanted = base
    for anchor, block in ANCHORS:
        if wanted.count('\n' + anchor) != 1:
            raise SystemExit(f'{TEMPLATE} has no single "{anchor.strip()}": nothing was changed')
        at = wanted.find('\n' + anchor) + 1 + len(anchor)
        wanted = wanted[:at] + block + wanted[at:]
    for t in FOOTED:
        head = '\n%s:\n  driver = smtp\n' % t
        if wanted.count(head) != 1:
            continue
        at = wanted.find(head) + len(head)
        wanted = wanted[:at] + FOOTER + wanted[at:]
    return wanted


def put(path, text, backup):
    stat = os.stat(path)
    shutil.copy2(path, backup)
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', stat.st_mode)
    os.chown(path + '.new', stat.st_uid, stat.st_gid)
    os.replace(path + '.new', path)


def check():
    made = subprocess.run(['update-exim4.conf'], capture_output=True, text=True)
    if made.returncode != 0:
        return made.stdout + made.stderr
    tried = subprocess.run(['exim4', '-bV'], capture_output=True, text=True)
    if tried.returncode != 0:
        return tried.stdout + tried.stderr
    tried = subprocess.run(['exim4', '-bF', FILTER], input='', capture_output=True, text=True)
    if 'Filter error' in tried.stdout + tried.stderr or 'error in' in tried.stdout + tried.stderr:
        return tried.stdout + tried.stderr
    return ''


def places():
    """The journal (written by Exim's system filter user) and the hold list."""
    exim = pwd.getpwnam('Debian-exim')
    os.makedirs(os.path.dirname(JOURNAL), mode=0o711, exist_ok=True)
    os.chmod(os.path.dirname(JOURNAL), 0o711)
    os.makedirs(JOURNAL, mode=0o700, exist_ok=True)
    os.chown(JOURNAL, exim.pw_uid, exim.pw_gid)
    os.chmod(JOURNAL, 0o700)
    for path in (HOLD_LIST, RESOURCES_LIST, GROUPS_LIST, SENDERS_LIST):
        if not os.path.exists(path):
            with open(path, 'w', encoding='utf-8'):
                pass
            os.chmod(path, 0o644)
    os.makedirs(FOOTERS, mode=0o755, exist_ok=True)


def main():
    if os.geteuid() != 0:
        sys.exit('run as root')
    text = open(TEMPLATE, encoding='utf-8').read()
    ftext = open(FILTER, encoding='utf-8').read()
    base = without(text, BEGIN, END, ('\n' + JOURNAL_TRANSPORT, '\n' + RESOURCES, MAIN, FOOTER, GROUP_SENDERS))
    fbase = without(ftext, FBEGIN, FEND, ('\n' + FILTER_BLOCK,))
    footed = sum(1 for t in FOOTED if ('\n%s:\n  driver = smtp\n' % t) in base)
    there = text.count(BEGIN) == len(ANCHORS) + footed and FBEGIN in ftext
    if '--status' in sys.argv:
        print('the rules are in place' if there else 'the rules are MISSING')
        return
    if '--remove' in sys.argv:
        wanted, fwanted = base, fbase
    else:
        wanted = wanted_template(base)
        fwanted = fbase + '\n' + FILTER_BLOCK
        places()
    if wanted == text and fwanted == ftext:
        return
    stamp = time.strftime('%Y%m%d-%H%M%S')
    backup, fbackup = f'{TEMPLATE}.{stamp}.mailrules.bak', f'{FILTER}.{stamp}.mailrules.bak'
    put(TEMPLATE, wanted, backup)
    put(FILTER, fwanted, fbackup)
    wrong = check()
    if wrong:
        shutil.copy2(backup, TEMPLATE)
        shutil.copy2(fbackup, FILTER)
        again = check()
        sys.exit('Exim refused the configuration, which was put back as it was'
                 + ('' if not again else ' (and it still complains: look at it now)') + ':\n' + wrong.strip()[-800:])
    subprocess.run(['systemctl', 'reload', 'exim4'], check=False)
    print('removed the rules' if '--remove' in sys.argv else 'added the rules', '(the files as they were:', backup, fbackup + ')')


if __name__ == '__main__':
    main()
