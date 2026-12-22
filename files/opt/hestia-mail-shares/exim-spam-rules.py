#!/usr/bin/env python3
"""Hestia: a blocklist hit is one sign of spam among others, and the lists can be asked.

SpamCop lists addresses that big providers share (Outlook's, Gmail's), so rejecting on it alone
bounces real mail. Here a message from an address SpamCop lists is taken in and scored, and
rejected only when it scores as spam (SPAM_SCORE) as well. SpamAssassin gets rules for who a
message says it is from and for canned scam text (none reaches the spam mark alone). Spamhaus,
whose lists are far more exact, goes on rejecting by itself.

Spamhaus and others refuse questions that come through a shared resolver (an answer in
127.255.255.0/24), and then block nothing. Their names, and only theirs, go to this server's own
BIND (a systemd-resolved delegate, systemd 258 or later), when BIND gets a real answer.
BIND is told not to ask over IPv6 while this server has no IPv6 route: those tries make it give up.

    exim-spam-rules.py            put in what is missing (nothing when it is all there)
    exim-spam-rules.py --quiet    the same, asking Spamhaus at most once an hour (reapply.py)
    exim-spam-rules.py --status   say whether it is there, change nothing
    exim-spam-rules.py --remove   take it out again and give SpamCop its line back

Where SpamAssassin is not on in Exim nothing could score the message: SpamCop stays as it was.
SpamCop's line is taken out of the list once; an administrator who adds it again keeps it.
Exim, BIND and SpamAssassin check their own configuration before it is used; when one refuses,
its file is put back as it was.
"""
import os
import re
import shutil
import subprocess
import sys
import time

TEMPLATE = '/etc/exim4/exim4.conf.template'
LISTS = '/etc/exim4/dnsbl.conf'
OWN_LISTS = '/usr/local/hestia/conf/dnsbl.conf'  # (what an update of Hestia puts back in LISTS)
RULES = '/etc/spamassassin/hestia-sender.cf'
BIND = '/etc/bind/named.conf.options'
DELEGATE = '/etc/systemd/dns-delegate.d/hestia-blocklists.dns-delegate'
STATE = '/var/lib/hestia-mail-shares'
DONE = os.path.join(STATE, 'spamcop-scored')
ASKED = os.path.join(STATE, 'blocklists-asked')

MARK = '# hestia-mail-shares: exim-spamcop'
END = '  ' + MARK + ' end\n\n'
LISTED = '  ' + MARK + ''', a listing alone does not reject
  warn    hosts         = !+whitelist
          dnslists      = bl.spamcop.net=127.0.0.2
          set acl_m_spamcop = yes
          log_message   = SpamCop lists $sender_host_address: left to the spam score
''' + END
SCORED = '  ' + MARK + ''', listed and the message scores as spam
  deny   message        = This message looks like spam ($spam_score points) and $sender_host_address is in a black list at bl.spamcop.net
         condition      = ${if eq{$acl_m_spamcop}{yes}}
         condition      = ${if !eq{$acl_m2}{}}
         condition      = ${if >{$acl_m2}{SPAM_SCORE}}
''' + END
# (each block goes right before this line of HestiaCP's template)
ANCHORS = ((re.compile(r'^  deny    message       = Rejected because ', re.M), LISTED),
           (re.compile(r'^  # Deny spam at high score if spam score', re.M), SCORED))

RULES_TEXT = r'''# hestia-mail-shares (exim-spam-rules.py): who a message says it is from, and how it is written.
# No rule here reaches the spam mark (5.0) alone.

# The name shows an e-mail address of another domain than the real one
header   __HCP_NAME_HAS_ADDR   From:name =~ /[\w.+-]+\@[\w-]+(?:\.[\w-]+)+/
header   __HCP_NAME_SAME_ADDR  From =~ /\@([\w-]+(?:\.[\w-]+)+)\b.*<[^>]*\@(?:[\w-]+\.)*\1>/i
meta     HCP_NAME_OTHER_ADDR   __HCP_NAME_HAS_ADDR && !__HCP_NAME_SAME_ADDR
describe HCP_NAME_OTHER_ADDR   Name shows a different e-mail address than the sender's
score    HCP_NAME_OTHER_ADDR   1.5

# The name is a well-known company, the address is a free mailbox
header   __HCP_BRAND_NAME      From:name =~ /\b(?:pay ?pal|microsoft|office ?365|apple (?:id|support)|amazon|netflix|docusign|intuit|quickbooks|geek squad|norton|mcafee|coinbase|usps|fedex|dhl|wells fargo|bank of america|chase bank)\b/i
header   __HCP_FREE_ADDR       From:addr =~ /\@(?:gmail|googlemail|hotmail|outlook|live|msn|yahoo|aol|icloud|gmx|proton|protonmail|mail)\.(?:com|net|me|de|co\.uk|es|fr)$/i
meta     HCP_BRAND_FREEMAIL    __HCP_BRAND_NAME && __HCP_FREE_ADDR
describe HCP_BRAND_FREEMAIL    Company name, but sent from a free mailbox
score    HCP_BRAND_FREEMAIL    3.0

# Canned scam wording: small, real mail can sound like this
body     __HCP_GREETING        /\b(?:dear|hello|attention) (?:valued |esteemed )?(?:customer|user|client|member|account holder|beneficiary|sir\/madam)\b/i
body     __HCP_PRESSURE        /\b(?:within (?:the next )?(?:12|24|48) hours|(?:account|mailbox|access) (?:will be|has been|is) (?:suspended|locked|limited|terminated|deactivated)|failure to (?:do so|comply|verify))\b/i
body     __HCP_ASKS            /\b(?:(?:verify|confirm|validate|update) your (?:account|identity|password|mailbox|billing|payment)|gift cards?|click (?:here|the link) (?:below )?to (?:verify|confirm|restore|unlock))\b/i
meta     HCP_CANNED_TEXT       (__HCP_GREETING + __HCP_PRESSURE + __HCP_ASKS) == 2
describe HCP_CANNED_TEXT       Reads like canned scam text (two signs)
score    HCP_CANNED_TEXT       0.5
meta     HCP_CANNED_TEXT_ALL   (__HCP_GREETING + __HCP_PRESSURE + __HCP_ASKS) == 3
describe HCP_CANNED_TEXT_ALL   Reads like canned scam text (three signs)
score    HCP_CANNED_TEXT_ALL   1.5

# "Your lookup was refused" says nothing about the message; without a score each counts 1 point
score    RCVD_IN_VALIDITY_RPBL_BLOCKED       0.001
score    RCVD_IN_VALIDITY_SAFE_BLOCKED       0.001
score    RCVD_IN_VALIDITY_CERTIFIED_BLOCKED  0.001
'''

BIND_TEXT = '''
// HestiaCP kit: no IPv6 route here, so do not ask name servers over IPv6
server ::/0 { bogus yes; };
'''
DELEGATE_TEXT = '''# HestiaCP kit: mail blocklists refuse lookups that come through shared resolvers
# (Spamhaus answers 127.255.255.254). Only these names go to this server's own BIND.
[Delegate]
DNS=127.0.0.1
Domains=~spamhaus.org ~uribl.com ~dnswl.org ~senderscore.com ~bondedsender.org ~habeas.com
DefaultRoute=no
'''
TEST = '2.0.0.127.zen.spamhaus.org'  # Spamhaus's own test entry: always listed


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 127, '', str(e))


def read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError:
        return None


def write(path, text, mode=0o644):
    """The file in one step, with the owner and rights it had."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    stat = os.stat(path) if os.path.exists(path) else None
    with open(path + '.new', 'w', encoding='utf-8', newline='') as f:
        f.write(text)
    os.chmod(path + '.new', stat.st_mode & 0o7777 if stat else mode)
    if stat:
        os.chown(path + '.new', stat.st_uid, stat.st_gid)
    os.replace(path + '.new', path)


def put_back(path, text):
    if text is None:
        if os.path.exists(path):
            os.remove(path)
    else:
        write(path, text)


# --- Exim and its lists

def without(text):
    return re.sub(r'^  %s,.*?^  %s end\n\n?' % (re.escape(MARK), re.escape(MARK)), '', text, flags=re.M | re.S)


def with_rules(text):
    text = without(text)
    for anchor, block in ANCHORS:
        found = list(anchor.finditer(text))
        if len(found) != 1:
            return None
        text = text[:found[0].start()] + block + text[found[0].start():]
    return text


def scoring(text):
    return re.search(r'^SPAMASSASSIN\s*=', text, re.M) is not None and re.search(r'^SPAM_SCORE\s*=', text, re.M) is not None


def is_spamcop(line):
    return re.match(r'\s*bl\.spamcop\.net\s*(=.*)?$', line) is not None


def exim_check():
    made = run('update-exim4.conf')
    if made.returncode != 0:
        return made.stdout + made.stderr
    tried = run('exim4', '-bV')
    return '' if tried.returncode == 0 else tried.stdout + tried.stderr


def exim(mode):
    """What Exim lacks (mode 'status'), or that put in / taken out. -> list of texts"""
    text = read(TEMPLATE)
    if text is None:
        return []
    lists, own = read(LISTS), read(OWN_LISTS)
    lines = (lists or '').splitlines()
    if mode == 'remove':
        want = without(text)
        want_lists = lists
        if os.path.exists(DONE) and not any(map(is_spamcop, lines)):
            want_lists = '\n'.join(['bl.spamcop.net=127.0.0.2'] + lines) + '\n'
    else:
        if not scoring(text):
            return []
        want = with_rules(text)
        if want is None:
            raise RuntimeError(TEMPLATE + ' has not the lines the rules go before: nothing was changed in Exim')
        want_lists = lists
        if lists is not None and not os.path.exists(DONE) and any(map(is_spamcop, lines)):
            want_lists = ''.join(l + '\n' for l in lines if not is_spamcop(l))
    if want == text and want_lists == lists:
        if mode == 'add' and not os.path.exists(DONE):
            open(DONE, 'w').close()
        if mode == 'remove' and os.path.exists(DONE):
            os.remove(DONE)
        return []
    if mode == 'status':
        return ['SpamCop left to the spam score in Exim']
    backup = ''
    if want != text:
        backup = f'{TEMPLATE}.{time.strftime("%Y%m%d-%H%M%S")}.spamrules.bak'
        shutil.copy2(TEMPLATE, backup)
        write(TEMPLATE, want)
    if want_lists != lists:
        write(LISTS, want_lists)
        write(OWN_LISTS, want_lists)
    wrong = exim_check()
    if wrong:
        write(TEMPLATE, text)
        put_back(LISTS, lists)
        put_back(OWN_LISTS, own)
        again = exim_check()
        raise RuntimeError('Exim refused the configuration, which was put back as it was'
                           + (' (and it still complains: look at it now)' if again else '') + ': ' + wrong.strip()[-600:])
    if mode == 'remove':
        if os.path.exists(DONE):
            os.remove(DONE)
    else:
        open(DONE, 'w').close()
    run('systemctl', 'reload-or-restart', 'exim4')
    return ['SpamCop rejects by itself again' if mode == 'remove' else 'SpamCop is left to the spam score in Exim'
            + (f' (the file as it was: {backup})' if backup else '')]


# --- SpamAssassin

def rules(mode):
    if not os.path.isdir(os.path.dirname(RULES)) or not shutil.which('spamassassin'):
        return []
    have = read(RULES)
    want = None if mode == 'remove' else RULES_TEXT
    if have == want:
        return []
    if mode == 'status':
        return ["SpamAssassin's sender rules"]
    put_back(RULES, want)
    tried = run('spamassassin', '--lint')
    if tried.returncode != 0:
        put_back(RULES, have)
        raise RuntimeError('SpamAssassin refused the rules, which were taken back: ' + (tried.stdout + tried.stderr).strip()[-400:])
    restart_spamd()
    return ["took SpamAssassin's sender rules out" if mode == 'remove' else "put SpamAssassin's sender rules in"]


def restart_spamd():
    for unit in ('spamd', 'spamassassin'):  # (the name depends on the release)
        if run('systemctl', 'is-active', '--quiet', unit).returncode == 0:
            run('systemctl', 'restart', unit)
            return


# --- The lists' names, asked by this server itself

def ask(server=None):
    """Spamhaus's answer for its test entry: 'yes', 'refused' (a shared resolver) or '' (none)"""
    for _ in range(3):
        out = run('dig', '+short', '+time=5', '+tries=1', *(['@' + server] if server else []), TEST).stdout.split()
        if '127.0.0.2' in out:
            return 'yes'
        if any(a.startswith('127.255.255.') for a in out):
            return 'refused'
    return ''


def ipv6_route():
    return bool(run('ip', '-6', 'route', 'show', 'default').stdout.strip())


def systemd_version():
    m = re.match(r'systemd (\d+)', run('systemctl', '--version').stdout)
    return int(m.group(1)) if m else 0


def bind(mode):
    have = read(BIND)
    if have is None or run('systemctl', 'is-active', '--quiet', 'named').returncode != 0:
        return []
    want = have.replace(BIND_TEXT, '')
    if mode != 'remove' and not ipv6_route():
        if BIND_TEXT not in have and re.search(r'^\s*server\s+::/0', have, re.M):
            return []  # (an administrator's own)
        want = have if BIND_TEXT in have else have + BIND_TEXT
    if want == have:
        return []
    if mode == 'status':
        return ["BIND's IPv6 setting"]
    write(BIND, want)
    tried = run('named-checkconf')
    if tried.returncode == 0:
        tried = run('rndc', 'reconfig')
    if tried.returncode != 0:
        write(BIND, have)
        run('rndc', 'reconfig')
        raise RuntimeError('BIND refused its configuration, which was put back: ' + (tried.stdout + tried.stderr).strip()[-400:])
    return ['BIND does not ask over IPv6 (no IPv6 route here)' if BIND_TEXT in want else 'BIND may ask over IPv6 again']


def delegate(mode):
    have = read(DELEGATE)
    if mode == 'remove':
        if have is None:
            return []
        os.remove(DELEGATE)
        run('systemctl', 'restart', 'systemd-resolved')
        return ["the blocklists' names go the usual way again"]
    if have == DELEGATE_TEXT:
        return []
    if have is None and '--quiet' in sys.argv:  # (from reapply.py, every 2 minutes: ask once an hour)
        try:
            if time.time() - os.stat(ASKED).st_mtime < 3600:
                return []
        except OSError:
            pass
        open(ASKED, 'w').close()
    if have is None and ask() != 'refused':
        return []  # (Spamhaus answers as it is, or the network is down: nothing to mend now)
    if systemd_version() < 258 or run('systemctl', 'is-active', '--quiet', 'systemd-resolved').returncode != 0 \
            or run('systemctl', 'is-active', '--quiet', 'named').returncode != 0:
        raise RuntimeError("Spamhaus refuses this server's lookups (they come through a shared resolver), so its list blocks "
                           'nothing; this system cannot send only those names to its own BIND: use a resolver of your own')
    if mode == 'status':
        return ["the blocklists' names asked by this server itself"]
    if ask('127.0.0.1') != 'yes':
        raise RuntimeError("Spamhaus refuses this server's lookups, and this server's own BIND got no answer either: left as it was")
    write(DELEGATE, DELEGATE_TEXT)
    run('systemctl', 'restart', 'systemd-resolved')
    time.sleep(1)
    if ask() != 'yes':
        put_back(DELEGATE, have)
        run('systemctl', 'restart', 'systemd-resolved')
        raise RuntimeError("the blocklists' names could not be sent to BIND: put back as it was")
    restart_spamd()  # (it stops asking a list that refused it)
    return ["the blocklists' names are asked by this server itself"]


def main():
    if os.geteuid() != 0:
        sys.exit('run as root')
    mode = 'status' if '--status' in sys.argv else 'remove' if '--remove' in sys.argv else 'add'
    if mode != 'status':
        os.makedirs(STATE, exist_ok=True)
    said, wrong = [], []
    for part in (rules, exim, bind, delegate):  # (the rules first: Exim's new rule relies on the score)
        try:
            said += part(mode)
        except (OSError, RuntimeError) as e:
            wrong.append(str(e))
    if mode == 'status':
        if said:
            print('MISSING ' + '; '.join(said))
        elif not wrong:
            print('the spam rules are in place')
    elif said:
        print('\n'.join(said))
    if wrong:
        sys.exit('\n'.join(wrong))


main()
