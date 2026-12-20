"""Look-alike domain watch (phishing defenses): names registered by someone else that look like
the server's own domains, such as skylinesolutions-llc.co or gotu1abs.com.

Once a day:
- every registrable domain the server has (web, mail and DNS domains of every account) is taken
  apart into its name and its ending (public suffix list), and typing slips of the name are made:
  a letter left out, doubled, swapped, a key next to it, letters that look alike (rn/m, 0/o, l/1,
  Cyrillic a/e/o/p/c), a hyphen added or taken out, a word such as "login" added, and the same
  name under other endings;
- each is looked up in DNS (its NS records): a name with NS records is registered;
- the public certificate logs (crt.sh) are searched for certificates whose names contain the
  domain's name (catches skylinesolutions-llc-secure.com);
- what was found is kept in /var/lib/hestia-lookalike/watch.db, with whether it takes mail (MX)
  and has a website (A/AAAA). The owner, and the account that has the domain, are told about new
  names, and about a known name that starts taking mail or gets a website, by email, panel notice
  and the security event log.

Nothing is sent to the look-alike names themselves, only DNS questions to the server's resolver
and one search per name to crt.sh. A name marked "mine" (owned elsewhere) or "ignored" is never
alerted about again.
"""
import concurrent.futures
import glob
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import urllib.parse
import urllib.request

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
STORE = '/var/lib/hestia-lookalike'
DB = os.path.join(STORE, 'watch.db')
PSL_FILES = ('/usr/share/publicsuffix/public_suffix_list.dat', '/usr/share/publicsuffix/effective_tld_names.dat')
CRT = 'https://crt.sh/?q=%s&output=json&exclude=expired'
WORKERS = 4
DIG_TIMEOUT = 3
MIN_CT_NAME = 5        # names shorter than this find too much in the certificate logs
STATES = ('new', 'seen', 'mine', 'ignored', 'gone')
ENDINGS = ('com', 'net', 'org', 'co', 'info', 'biz', 'us', 'io', 'app', 'online', 'site', 'xyz', 'shop', 'live')
WORDS = ('login', 'signin', 'secure', 'mail', 'webmail', 'support', 'account', 'verify', 'portal', 'billing')
KEYS = ('1234567890-', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm')
LOOKS = {'o': ['0'], '0': ['o'], 'l': ['1', 'i'], 'i': ['1', 'l'], '1': ['l', 'i'], 'e': ['3'], 's': ['5'],
         'm': ['rn', 'nn'], 'w': ['vv'], 'd': ['cl'], 'g': ['q'], 'q': ['g'], 'u': ['v'], 'v': ['u'], 'b': ['6'],
         'a': ['4']}
PAIRS = {'rn': 'm', 'vv': 'w', 'cl': 'd', 'nn': 'm'}
CYRILLIC = {'a': 'а', 'e': 'е', 'o': 'о', 'p': 'р', 'c': 'с', 'x': 'х', 'y': 'у',
            'i': 'і'}
HOW = {'omission': 'a letter left out', 'repetition': 'a letter doubled', 'transposition': 'two letters swapped',
       'replacement': 'a key next to a letter', 'insertion': 'an extra key next to a letter', 'homoglyph':
       'letters that look alike', 'idn': 'foreign letters that look alike', 'hyphen': 'a hyphen added',
       'unhyphen': 'a hyphen taken out', 'word': 'a word added', 'ending': 'another ending',
       'vowel': 'another vowel', 'certificate': 'a certificate with the name in it'}


class Fail(Exception):
    pass


# --- the public suffix list ---------------------------------------------------------------------

_PSL = None


def _psl():
    global _PSL
    if _PSL is None:
        rules, wild, exc = set(), set(), set()
        for path in PSL_FILES:
            try:
                with open(path, encoding='utf-8') as f:
                    for line in f:
                        line = line.strip().split()[0] if line.strip() else ''
                        if not line or line.startswith('//'):
                            continue
                        try:
                            line = line.encode('idna').decode('ascii') if not line.isascii() else line
                        except UnicodeError:
                            continue
                        if line.startswith('!'):
                            exc.add(line[1:].lower())
                        elif line.startswith('*.'):
                            wild.add(line[2:].lower())
                        else:
                            rules.add(line.lower())
                break
            except OSError:
                continue
        _PSL = (rules, wild, exc)
    return _PSL


def suffix_of(name):
    """The public suffix of NAME ('com.es' for chotos.com.es); the last label when no list."""
    rules, wild, exc = _psl()
    labels = name.lower().strip('.').split('.')
    for i in range(len(labels)):
        cand = '.'.join(labels[i:])
        if cand in exc:
            return '.'.join(labels[i + 1:])
        if i > 0 and '.'.join(labels[i:]) in wild:
            return '.'.join(labels[i - 1:])
        if cand in rules:
            return cand
    return labels[-1]


def split(name):
    """('chotos', 'com.es') for chotos.com.es or www.chotos.com.es; None for a bare suffix."""
    name = name.lower().strip('.')
    suf = suffix_of(name)
    rest = name[:-len(suf) - 1] if name.endswith('.' + suf) else ''
    if not rest:
        return None
    return rest.split('.')[-1], suf


def registrable(name):
    s = split(name)
    return '%s.%s' % s if s else ''


# --- the server's own domains ---------------------------------------------------------------------

def own_domains():
    """{registrable domain: [accounts]} from every account's web, mail and DNS domains (and aliases)."""
    out = {}
    for conf in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', '*.conf')):
        if os.path.basename(conf) not in ('web.conf', 'mail.conf', 'dns.conf'):
            continue
        user = os.path.basename(os.path.dirname(conf))
        try:
            with open(conf, encoding='utf-8', errors='replace') as f:
                text = f.read()
        except OSError:
            continue
        names = re.findall(r"^DOMAIN='([^']+)'", text, re.M)
        for aliases in re.findall(r"\bALIAS='([^']*)'", text):
            names += [a for a in aliases.split(',') if a]
        for n in names:
            reg = registrable(n)
            if reg and '.' in reg and not re.search(r'[^a-z0-9.-]', reg):
                users = out.setdefault(reg, [])
                if user not in users:
                    users.append(user)
    return out


# --- typing slips ---------------------------------------------------------------------------

def _near(c):
    out = []
    for row in KEYS:
        i = row.find(c)
        if i >= 0:
            out += [row[j] for j in (i - 1, i + 1) if 0 <= j < len(row)]
    return out


def _ok_label(s):
    return 0 < len(s) <= 63 and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', s) is not None and (s[2:4] != '--' or s.startswith('xn--'))


def slips(label):
    """{slip of LABEL: how} (the label itself not included)."""
    out = {}

    def put(s, how):
        if s != label and s not in out and _ok_label(s):
            out[s] = how

    n = len(label)
    for i in range(n):
        put(label[:i] + label[i + 1:], 'unhyphen' if label[i] == '-' else 'omission')
        put(label[:i] + label[i] + label[i:], 'repetition')
        if i < n - 1 and label[i] != label[i + 1]:
            put(label[:i] + label[i + 1] + label[i] + label[i + 2:], 'transposition')
        for k in _near(label[i]):
            put(label[:i] + k + label[i + 1:], 'replacement')
            put(label[:i] + k + label[i:], 'insertion')
            put(label[:i + 1] + k + label[i + 1:], 'insertion')
        for g in LOOKS.get(label[i], []):
            put(label[:i] + g + label[i + 1:], 'homoglyph')
        if label[i] in 'aeiou':
            for v in 'aeiou':
                put(label[:i] + v + label[i + 1:], 'vowel')
        if 0 < i < n and label[i - 1] != '-' and label[i] != '-':
            put(label[:i] + '-' + label[i:], 'hyphen')
    for pair, one in PAIRS.items():
        for m in re.finditer(re.escape(pair), label):
            put(label[:m.start()] + one + label[m.end():], 'homoglyph')
    if '-' in label:
        put(label.replace('-', ''), 'unhyphen')
        for m in re.finditer('-', label):
            put(label[:m.start()] + label[m.end():], 'unhyphen')
    for w in WORDS:
        put(label + '-' + w, 'word')
        put(w + '-' + label, 'word')
        put(label + w, 'word')
    # foreign letters: one at a time (a whole word swapped is rare and browsers show those as xn--)
    for i, c in enumerate(label):
        if c in CYRILLIC:
            u = label[:i] + CYRILLIC[c] + label[i + 1:]
            try:
                put(u.encode('idna').decode('ascii'), 'idn')
            except UnicodeError:
                pass
    return out


def candidates(domain, owned=()):
    """{look-alike registrable domain: how} for DOMAIN, without any domain in OWNED."""
    s = split(domain)
    if not s:
        return {}
    label, suf = s
    out = {}
    for slip, how in slips(label).items():
        out['%s.%s' % (slip, suf)] = how
    for end in ENDINGS + tuple(e for e in ('es', 'uk', 'co.uk', 'com.es', 'de', 'eu', 'ca', 'mx') if e != suf):
        if end != suf:
            out.setdefault('%s.%s' % (label, end), 'ending')
    if '.' in suf:  # chotos.com.es -> chotos.es too
        out.setdefault('%s.%s' % (label, suf.split('.')[-1]), 'ending')
    owned = set(owned) | {domain}
    return {k: v for k, v in out.items() if k not in owned}


# --- looking up ----------------------------------------------------------------------------

def _dig(name, rtype):
    """(status, [answers]) from the server's resolver; status NOERROR, NXDOMAIN, SERVFAIL or ''."""
    try:
        r = subprocess.run(['dig', '+time=%d' % DIG_TIMEOUT, '+tries=1', '+noall', '+comments', '+answer', name, rtype],
                           capture_output=True, text=True, timeout=DIG_TIMEOUT * 3)
    except (OSError, subprocess.TimeoutExpired):
        return '', []
    m = re.search(r'status: ([A-Z]+)', r.stdout)
    answers = []
    for line in r.stdout.splitlines():
        if line and not line.startswith(';'):
            parts = line.split()
            # only answers for the name itself (not a parent's, not one a CNAME led to)
            if len(parts) >= 5 and parts[3].upper() == rtype and parts[0].rstrip('.').lower() == name.lower():
                answers.append(' '.join(parts[4:]).rstrip('.').lower())
    return (m.group(1) if m else ''), answers


def look(name):
    """{'REGISTERED': yes|no|maybe, 'NS': [...], 'MX': [...], 'A': [...]}"""
    status, ns = _dig(name, 'NS')
    if status == '':
        status, ns = _dig(name, 'NS')
    out = {'REGISTERED': 'no', 'NS': ns[:4], 'MX': [], 'A': []}
    if status == '':
        out['REGISTERED'] = 'unknown'  # no answer: neither found nor gone
        return out
    if status == 'NXDOMAIN':
        return out
    if status == 'NOERROR' and not ns:
        # the name is there without NS of its own (a wildcard ending, or a zone that hides them)
        st2, soa = _dig(name, 'SOA')
        if not soa:
            return out
    # SERVFAIL: registered, but its name servers don't answer (often parked or just bought)
    out['REGISTERED'] = 'maybe' if status == 'SERVFAIL' else 'yes'
    out['MX'] = [m.split()[-1] for m in _dig(name, 'MX')[1]][:4]
    out['A'] = (_dig(name, 'A')[1] + _dig(name, 'AAAA')[1])[:4]
    return out


def certificates(label, timeout=90, tries=3):
    """{registrable domain: newest not-before} from crt.sh for names containing LABEL; None on failure.
    crt.sh is often busy: up to TRIES asks, waiting longer each time."""
    url = CRT % urllib.parse.quote('%' + label + '%')
    rows = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'hestia-lookalike-watch'})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                rows = json.loads(r.read(20_000_000).decode('utf-8', 'replace') or '[]')
            break
        except Exception:
            if i < tries - 1:
                time.sleep(15 * (i + 1))
    if rows is None:
        return None
    out = {}
    for row in rows if isinstance(rows, list) else []:
        for n in str(row.get('name_value', '')).lower().split('\n'):
            n = n.strip().lstrip('*.')
            if label not in n:
                continue
            reg = registrable(n)
            if reg:
                when = str(row.get('not_before', ''))[:10]
                if when > out.get(reg, ''):
                    out[reg] = when
    return out


# --- keeping --------------------------------------------------------------------------------

def connect(path=None):
    path = path or DB
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.execute('''CREATE TABLE IF NOT EXISTS found (
        name TEXT PRIMARY KEY, target TEXT NOT NULL, how TEXT NOT NULL, first INTEGER NOT NULL,
        last INTEGER NOT NULL, ns TEXT DEFAULT '', mx TEXT DEFAULT '', a TEXT DEFAULT '', cert TEXT DEFAULT '',
        registered TEXT DEFAULT 'yes', state TEXT DEFAULT 'new', marked_by TEXT DEFAULT '', marked INTEGER DEFAULT 0)''')
    db.execute('''CREATE TABLE IF NOT EXISTS runs (
        at INTEGER PRIMARY KEY, domains INTEGER, checked INTEGER, found INTEGER, new INTEGER, ct_failed TEXT, took INTEGER)''')
    db.commit()
    return db


def _row(db, name):
    r = db.execute('SELECT name, target, how, first, last, ns, mx, a, cert, registered, state FROM found WHERE name = ?',
                   (name,)).fetchone()
    return dict(zip(('name', 'target', 'how', 'first', 'last', 'ns', 'mx', 'a', 'cert', 'registered', 'state'), r)) if r else None


def check(now=None, db=None, domains=None, lookup=None, certs=None, tell=True):
    """The daily run. LOOKUP and CERTS replace the DNS and crt.sh look-ups in tests."""
    now = int(now or time.time())
    start = time.time()
    db = db or connect()
    domains = own_domains() if domains is None else domains
    lookup = lookup or look
    certs = certificates if certs is None else certs
    owned = set(domains)
    wanted = {}
    for d in sorted(domains):
        for name, how in candidates(d, owned).items():
            wanted.setdefault(name, (d, how))
    seen, unknown = {}, set()
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        for name, info in zip(wanted, pool.map(lookup, wanted)):
            if info['REGISTERED'] == 'unknown':
                unknown.add(name)
            elif info['REGISTERED'] != 'no':
                seen[name] = (wanted[name][0], wanted[name][1], info, '')
    # a busy resolver can answer wrongly now and then: every hit is asked again, one at a time,
    # and kept only if it is registered the second time too
    for name in list(seen):
        again = lookup(name)
        if again['REGISTERED'] == 'unknown':
            unknown.add(name)
            del seen[name]
        elif again['REGISTERED'] == 'no':
            del seen[name]
    ct_failed, asked = [], set()
    for d in sorted(domains):
        label = split(d)[0]
        for lab in sorted({label, label.replace('-', '')}):
            if len(lab) < MIN_CT_NAME or lab in asked:
                continue
            asked.add(lab)
            got = certs(lab)
            if got is None:
                ct_failed.append(lab)
                continue
            for reg, when in got.items():
                reg = registrable(reg) or reg
                if reg in owned:
                    continue
                if reg in seen:
                    t, h, info, _ = seen[reg]
                    seen[reg] = (t, h, info, when)
                elif reg not in unknown:
                    info = lookup(reg)
                    if info['REGISTERED'] == 'unknown':
                        unknown.add(reg)
                    else:
                        # a certificate was issued, so it was registered then, even if no NS now
                        seen[reg] = (d, 'certificate', info, when)
            if certs is certificates:
                time.sleep(5)
    alerts = []
    for name, (target, how, info, cert) in seen.items():
        old = _row(db, name)
        mx, a, ns = ' '.join(info['MX']), ' '.join(info['A']), ' '.join(info['NS'])
        if old is None:
            db.execute('INSERT INTO found (name, target, how, first, last, ns, mx, a, cert, registered) VALUES (?,?,?,?,?,?,?,?,?,?)',
                       (name, target, how, now, now, ns, mx, a, cert, info['REGISTERED']))
            alerts.append({'NAME': name, 'TARGET': target, 'WHAT': 'new', 'HOW': HOW.get(how, how), 'MX': mx, 'A': a, 'CERT': cert})
            continue
        quiet = old['state'] in ('mine', 'ignored')
        state = 'seen' if old['state'] == 'gone' else old['state']
        if not quiet:
            if mx and not old['mx']:
                alerts.append({'NAME': name, 'TARGET': target, 'WHAT': 'mail', 'HOW': HOW.get(old['how'], old['how']), 'MX': mx, 'A': a, 'CERT': cert})
            elif a and not old['a']:
                alerts.append({'NAME': name, 'TARGET': target, 'WHAT': 'web', 'HOW': HOW.get(old['how'], old['how']), 'MX': mx, 'A': a, 'CERT': cert})
            elif cert and cert > (old['cert'] or ''):
                alerts.append({'NAME': name, 'TARGET': target, 'WHAT': 'cert', 'HOW': HOW.get(old['how'], old['how']), 'MX': mx, 'A': a, 'CERT': cert})
            elif old['state'] == 'gone':
                alerts.append({'NAME': name, 'TARGET': target, 'WHAT': 'back', 'HOW': HOW.get(old['how'], old['how']), 'MX': mx, 'A': a, 'CERT': cert})
        db.execute('UPDATE found SET last = ?, ns = ?, mx = ?, a = ?, cert = MAX(cert, ?), registered = ?, state = ? WHERE name = ?',
                   (now, ns, mx, a, cert, info['REGISTERED'], state, name))
    # names not found this time: gone (let go, or the look-up failed; they come back as "back")
    for (name,) in db.execute("SELECT name FROM found WHERE last < ? AND state IN ('new', 'seen')", (now,)).fetchall():
        if name in wanted and name not in seen and name not in unknown:
            db.execute("UPDATE found SET state = 'gone' WHERE name = ?", (name,))
    first = db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 0
    db.execute('INSERT OR REPLACE INTO runs (at, domains, checked, found, new, ct_failed, took) VALUES (?,?,?,?,?,?,?)',
               (now, len(domains), len(wanted), len(seen), len([x for x in alerts if x['WHAT'] == 'new']),
                ','.join(sorted(ct_failed)), int(time.time() - start)))
    db.commit()
    if alerts and tell:
        _tell(alerts, domains, first, now)
    return {'DOMAINS': len(domains), 'CHECKED': len(wanted), 'FOUND': len(seen), 'ALERTS': alerts,
            'CT_FAILED': sorted(ct_failed), 'FIRST': first}


WHAT = {'new': 'registered', 'mail': 'now takes mail', 'web': 'now has a website', 'cert': 'got a new certificate',
        'back': 'is registered again'}


def _line(x):
    bits = [x['NAME'], 'looks like ' + x['TARGET'], '(' + x['HOW'] + ')', WHAT[x['WHAT']]]
    if x['MX']:
        bits.append('takes mail')
    if x['A']:
        bits.append('has a website')
    if x['CERT']:
        bits.append('certificate ' + x['CERT'])
    return ', '.join(bits[:2]) + ' ' + ' '.join(bits[2:3]) + ': ' + ', '.join(bits[3:])


def _contact(user):
    try:
        with open(os.path.join(HESTIA, 'data', 'users', user, 'user.conf'), encoding='utf-8') as f:
            m = re.search(r"^CONTACT='([^']+@[^']+)'", f.read(), re.M)
            return m.group(1) if m else ''
    except OSError:
        return ''


def _root_user():
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            return m.group(1) if m else ''
    except OSError:
        return ''


def _send(to, subject, body):
    """(Replaced in tests.)"""
    sender = 'noreply@' + socket.gethostname()
    try:
        import hcp_mailtheme as mt
        msg = mt.mime(sender, to, subject, body, sender_name='Security').as_bytes()
    except Exception:
        msg = ('From: Security <%s>\nTo: %s\nSubject: %s\nContent-Type: text/plain; charset=utf-8\n\n%s\n'
               % (sender, to, subject, body)).encode()
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender, to], input=msg, timeout=60, check=False)


def _notify(user, title, html):
    subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user, title, html], timeout=30, check=False,
                   capture_output=True)


def _tell(alerts, domains, first, now):
    host = socket.gethostname()
    root = _root_user()
    by_user = {}
    try:
        import sys
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import hcp_events as ev
        edb = ev.connect()
        for x in alerts:
            ev.add(edb, now, 'kit', 'lookalike', account=(domains.get(x['TARGET']) or [''])[0], actor='look-alike watch',
                   detail=_line(x)[:500], key='lookalike:%s:%s:%d' % (x['NAME'], x['WHAT'], now // 86400), merge=False)
        edb.commit()
        edb.close()
    except Exception:
        pass
    for x in alerts:
        for u in domains.get(x['TARGET'], []) or [root]:
            by_user.setdefault(u, []).append(x)
    tail = ('\n\nA look-alike name can be used to send mail that seems to come from you, or for a copy of your '
            'sign-in page. If one is yours, mark it "mine" on the Look-alike domains page; if it is harmless, '
            'mark it "ignored". To have one taken down, report it to the registrar shown by a whois look-up.')
    head = ('The first look-alike check on %s found these names registered by someone (many are old and '
            'harmless; later mails name only what changes):\n\n' if first else
            'The daily look-alike check on %s found:\n\n') % host
    everything = [_line(x) for x in alerts]
    owner = ''
    try:
        owner = _contact(root)
        if owner:
            _send(owner, 'Look-alike domains on %s: %d %s' % (host, len(alerts), 'found' if first else 'to look at'),
                  head + '\n'.join(everything[:80]) + ('\n...' if len(everything) > 80 else '') + tail)
    except Exception:
        pass
    try:
        _notify(root, 'Look-alike domains: %d' % len(alerts),
                '<p>%s</p>' % '<br>'.join(l.replace('&', '&amp;').replace('<', '&lt;') for l in everything[:10]))
    except Exception:
        pass
    for user, xs in by_user.items():
        if user == root:
            continue
        lines = [_line(x) for x in xs]
        try:
            to = _contact(user)
            if to and to != owner:
                _send(to, 'Names that look like your domains: %d' % len(xs), head + '\n'.join(lines[:80]) + tail)
            _notify(user, 'Names that look like your domains: %d' % len(xs),
                    '<p>%s</p>' % '<br>'.join(l.replace('&', '&amp;').replace('<', '&lt;') for l in lines[:10]))
        except Exception:
            pass


# --- reading and marking --------------------------------------------------------------------

def listing(user='', db=None, show_all=False):
    """{'LAST': run, 'ROWS': [...]} for USER's domains ('' = every domain)."""
    db = db or connect()
    domains = own_domains()
    mine = sorted(d for d, us in domains.items() if not user or user in us)
    rows = []
    if mine:
        q = ('SELECT name, target, how, first, last, ns, mx, a, cert, registered, state, marked_by, marked FROM found '
             'WHERE target IN (%s)' % ','.join('?' * len(mine)))
        if not show_all:
            q += " AND state != 'gone'"
        for r in db.execute(q + ' ORDER BY (mx != \'\') DESC, first DESC, name', mine).fetchall():
            d = dict(zip(('NAME', 'TARGET', 'HOW', 'FIRST', 'LAST', 'NS', 'MX', 'A', 'CERT', 'REGISTERED', 'STATE',
                          'MARKED_BY', 'MARKED'), r))
            d['HOW'] = HOW.get(d['HOW'], d['HOW'])
            try:
                d['SHOWN'] = d['NAME'].encode('ascii').decode('idna') if 'xn--' in d['NAME'] else d['NAME']
            except UnicodeError:
                d['SHOWN'] = d['NAME']
            d['OWNERS'] = domains.get(d['TARGET'], [])
            rows.append(d)
    last = db.execute('SELECT at, domains, checked, found, new, ct_failed, took FROM runs ORDER BY at DESC LIMIT 1').fetchone()
    return {'LAST': dict(zip(('AT', 'DOMAINS', 'CHECKED', 'FOUND', 'NEW', 'CT_FAILED', 'TOOK'), last)) if last else None,
            'WATCHED': mine, 'ROWS': rows}


def mark(name, state, by='', user='', db=None, now=None):
    """NAME marked new|seen|mine|ignored; USER: refused unless the name looks like one of USER's domains."""
    if state not in ('seen', 'mine', 'ignored', 'new'):
        raise Fail('the state is seen, mine, ignored or new')
    db = db or connect()
    row = _row(db, name.lower())
    if not row:
        raise Fail('no look-alike named %s' % name)
    if user and user not in own_domains().get(row['target'], []):
        raise PermissionError('%s does not look like one of your domains' % name)
    db.execute('UPDATE found SET state = ?, marked_by = ?, marked = ? WHERE name = ?',
               (state, by[:100], int(now or time.time()), row['name']))
    db.commit()
    return row['name']
