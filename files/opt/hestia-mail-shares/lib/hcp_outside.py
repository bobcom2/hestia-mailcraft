#!/usr/bin/python3
"""The outside view (BezearOps > Outside view): this server as the internet sees it.

A server that checks itself can't tell what gets through the router and the firewall, so the looking
is done from a small rented server, the scan point. Once a night this server signs in there over SSH
with a key of its own, hands over the script (hcp_outside_point) and the job, and reads back what was
seen. The scan point keeps nothing, and holds no key, address book or way into this server. What it
answers is taken as facts to check, never as something to run or trust.

Looked at: every TCP port of this server's own public address (all 65,535 once a week, the likely ones
every night), and every name of its web, mail and DNS domains, those in the public certificate logs,
and a few worth a guess (dev, old, vpn): where they lead, their website and certificate. No other
address has its ports looked at: a name that lives elsewhere gets the one visit a browser would make.

While it looks, the scan point is on CrowdSec's allowlist for two hours (so the traps and bans let it
be); at any other time it is a stranger like everybody else.

Kept in /var/lib/hestia-outside: the key, the scan point's own key, and outside.db (what was seen last,
and the findings with when each was first and last seen)."""
import base64
import glob
import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import urllib.parse
import urllib.request

import hcp_lookalike as la

HESTIA = la.HESTIA
CONF = os.path.join(HESTIA, 'conf', 'outside.conf')
HOME = '/var/lib/hestia-outside'
FULL_EVERY = 7 * 86400 - 3600
LOGS_EVERY = 3 * 86400
OVERDUE = 3 * 86400
MARK = 'the outside view is looking (taken off 2 hours after)'
NAME = re.compile(r'(?=.{4,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))+')
WORDS = ('admin', 'api', 'app', 'backup', 'beta', 'blog', 'cloud', 'cpanel', 'db', 'demo', 'dev', 'files', 'ftp', 'git', 'intranet',
         'jenkins', 'login', 'mysql', 'new', 'old', 'panel', 'phpmyadmin', 'portal', 'remote', 'shop', 'staging', 'stats', 'test',
         'vpn', 'www2')
# what an open door means where anybody can knock: (level, name, what to do)
RISKY = {2375: 'Docker', 2376: 'Docker', 445: 'Windows file sharing', 139: 'Windows file sharing', 135: 'Windows RPC', 1433: 'SQL Server', 3306: 'MySQL',
         5432: 'PostgreSQL', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB', 3389: 'Remote Desktop',
         5900: 'VNC', 23: 'Telnet', 2049: 'network file sharing (NFS)', 5984: 'CouchDB', 6443: 'Kubernetes', 8086: 'InfluxDB', 1521: 'Oracle'}
KNOWN = {21: 'FTP', 22: 'SSH', 25: 'Mail', 53: 'DNS', 80: 'Websites', 110: 'Mail (POP3)', 143: 'Mail (IMAP)', 443: 'Websites (HTTPS)',
         465: 'Sending mail', 587: 'Sending mail', 993: 'Mail (IMAP)', 995: 'Mail (POP3)', 2083: 'Control panel', 4190: 'Mail filters', 8083: 'Control panel'}
LIKELY = sorted(set(range(1, 1025)) | set(RISKY) | set(KNOWN) | {
    1080, 1194, 1723, 1883, 2022, 2082, 2086, 2087, 2095, 2096, 2181, 2222, 2223, 3000, 3001, 3128, 4000, 4444, 5000, 5001, 5060, 5601,
    5672, 5985, 5986, 7001, 7474, 7547, 8000, 8001, 8006, 8008, 8080, 8081, 8088, 8123, 8181, 8200, 8291, 8443, 8500, 8728, 8787, 8834,
    8888, 9000, 9001, 9090, 9091, 9100, 9443, 10000, 10250, 15672, 27018, 32400, 49152, 50000, 51820})
LEVELS = ('high', 'medium', 'low')


class Fail(Exception):
    pass


# --- settings ---------------------------------------------------------------------------------

def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^([A-Z]+)='([^'\n]*)'$", f.read(), re.M))
    except OSError:
        return {}


def save(c):
    with open(os.open(CONF + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in sorted(c.items())))
    os.replace(CONF + '.new', CONF)


def public_key():
    """This server's own key for the scan point (made the first time), as the line to put there."""
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    key = os.path.join(HOME, 'key')
    if not os.path.exists(key):
        r = subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'outside-view', '-f', key], capture_output=True, text=True)
        if r.returncode:
            raise Fail('the key could not be made: ' + r.stderr.strip()[:200])
    with open(key + '.pub', encoding='utf-8') as f:
        return 'restrict ' + f.read().strip()


def set_point(where):
    m = re.fullmatch(r'([a-z_][a-z0-9_-]{0,31})@([a-zA-Z0-9][a-zA-Z0-9.:-]{1,252}?)(?::(\d{1,5}))?', where)
    host = m and m[2]
    if m and ':' in host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            m = None
    if not m or m[3] and not 0 < int(m[3]) < 65536:
        raise Fail('give the scan point as USER@ADDRESS or USER@ADDRESS:PORT')
    if m[1] == 'root':
        raise Fail('not root: make an ordinary user there, it needs no rights')
    public_key()
    old = conf()
    try:
        os.unlink(os.path.join(HOME, 'known_hosts'))    # (a new scan point: its key is taken once, now)
    except OSError:
        pass
    c = {**old, 'USER': m[1], 'HOST': host, 'PORT': m[3] or '22', 'ON': 'yes'}
    said = over_ssh(c, b'print("ready", __import__("sys").version_info >= (3, 8))', b'', 40, first=True)
    if said.strip() != b'ready True':
        raise Fail('the scan point needs Python 3.8 or later')
    save(c)
    r = subprocess.run(['ssh-keygen', '-lf', os.path.join(HOME, 'known_hosts')], capture_output=True, text=True)
    return sorted({l.split()[1] for l in r.stdout.splitlines() if len(l.split()) > 1})


def over_ssh(c, script, line, limit, first=False):
    """SCRIPT run by Python on the scan point with LINE as its input. Returns what it printed."""
    # (the command holds nothing from outside: the script and the job go through standard input)
    cmd = ['ssh', '-T', '-F', '/dev/null', '-i', os.path.join(HOME, 'key'), '-p', c['PORT'], '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
           '-o', 'StrictHostKeyChecking=' + ('accept-new' if first else 'yes'), '-o', 'UserKnownHostsFile=' + os.path.join(HOME, 'known_hosts'),
           '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=20', '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=6',
           '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no', '-l', c['USER'], '--', c['HOST'],
           'python3 -I -c "import sys;b=sys.stdin.buffer;exec(b.read(int(b.readline())))"']
    try:
        r = subprocess.run(cmd, input=b'%d\n' % len(script) + script + line + b'\n', capture_output=True, timeout=limit)
    except subprocess.TimeoutExpired:
        raise Fail('the scan point took too long') from None
    except OSError as e:
        raise Fail('ssh: %s' % e.strerror) from None
    if r.returncode:
        why = [l for l in r.stderr.decode('utf-8', 'replace').splitlines() if l.strip() and not l.startswith('Warning: Permanently')]
        raise Fail('the scan point did not do it: ' + (re.sub(r'[^\x20-\x7e]', ' ', why[-1])[:200] if why else 'no reason given'))
    return r.stdout


# --- what is ours -----------------------------------------------------------------------------

def public_ip():
    """This server's public IPv4 address, '' when it is not known."""
    found = []
    try:
        with open('/var/lib/hestia-public-ip/state.json', encoding='utf-8') as f:
            s = json.load(f)
        found += [v for v in s.values() if isinstance(v, str)] if isinstance(s, dict) else []
    except (OSError, ValueError):
        pass
    for path in sorted(glob.glob(os.path.join(HESTIA, 'data', 'ips', '*'))):
        try:
            with open(path, encoding='utf-8') as f:
                found += re.findall(r"^NAT='([^']+)'", f.read(), re.M)
        except OSError:
            continue
        found.append(os.path.basename(path))
    for v in found:
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            continue
        if a.version == 4 and a.is_global:
            return str(a)
    return ''


def _good(n):
    n = str(n or '').strip().lower().rstrip('.')
    return n if NAME.fullmatch(n) else ''


def our_names():
    """{name: 'web' | 'mail' | 'dns'} of every account, and the registrable domains."""
    out = {}
    for user in glob.glob(os.path.join(HESTIA, 'data', 'users', '*')):
        def text(p):
            try:
                with open(os.path.join(user, p), encoding='utf-8', errors='replace') as f:
                    return f.read()
            except OSError:
                return ''
        for d in re.findall(r"^DOMAIN='([^']+)'", text('dns.conf'), re.M):
            for m in re.finditer(r"RECORD='([^']*)' TYPE='(A|AAAA|CNAME)'", text(os.path.join('dns', d + '.conf'))):
                n = d if m[1] in ('@', '') else m[1].rstrip('.') if m[1].endswith('.') else m[1] + '.' + d
                out.setdefault(n, 'dns')
        for d in re.findall(r"^DOMAIN='([^']+)'", text('mail.conf'), re.M):
            for w in ('mail.', 'webmail.'):
                out[w + d] = 'mail'
        web = text('web.conf')
        for d in re.findall(r"^DOMAIN='([^']+)'", web, re.M) + [a for s in re.findall(r"\bALIAS='([^']*)'", web) for a in s.split(',')]:
            out[d] = 'web'
    names = {_good(n): k for n, k in out.items() if _good(n)}
    host = _good(socket.getfqdn())
    if host:
        names.setdefault(host, 'web')
    return names, sorted(d for d in la.own_domains() if _good(d))


def logged_names(domains, ask=None):
    """Names under DOMAINS that have had a public certificate (crt.sh), and the domains not answered for."""
    out, failed = set(), []
    for d in domains:
        try:
            if ask:
                rows = ask(d)
            else:
                req = urllib.request.Request('https://crt.sh/?output=json&exclude=expired&q=' + urllib.parse.quote('%.' + d),
                                             headers={'User-Agent': 'hestia-outside-view'})
                with urllib.request.urlopen(req, timeout=60) as r:
                    rows = json.loads(r.read(20_000_000).decode('utf-8', 'replace') or '[]')
            for row in rows:
                for n in str(row.get('name_value', '')).split('\n'):
                    n = _good(n.replace('*.', ''))
                    if n and (n == d or n.endswith('.' + d)):
                        out.add(n)
        except Exception:
            failed.append(d)
    return out, failed


def local_ports():
    """{port: program} this server itself offers: it listens there, or passes it on."""
    import hcp_security as sec
    out = {}
    try:
        text = subprocess.run(['ss', '-ltnpH'], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        text = ''
    for line in text.splitlines():
        part = line.split()
        if len(part) < 4:
            continue
        addr, _, port = part[3].rpartition(':')
        if port.isdigit() and not addr.strip('[]').startswith('127.') and addr.strip('[]') != '::1':
            m = re.search(r'\(\("([^"]+)"', line)
            out[int(port)] = out.get(int(port)) or (m[1] if m else '')
    for table in ('nat',):
        for line in sec._iptables('-t', table, '-S')[1].splitlines():
            if ('-j DNAT' in line or '-j REDIRECT' in line) and 'hestia tripwire' not in line and sec.TRIP_CHAIN not in line:
                for p in re.findall(r'--dports? (\d+)(?=[ ,])', line):
                    out.setdefault(int(p), 'passed on')
    return out


def trap_ports():
    """{port: name} of this server's own traps that answer everybody."""
    import hcp_security as sec
    out = {}
    for name, read in (('SSH trap', sec.decoy_conf), ('Tripwire', sec.trip_conf)):
        try:
            c = read()
            # (the SSH trap has no ON: its settings are there only while it is on)
            if c.get('ON', 'yes') == 'yes' and str(c.get('PORT', '')).isdigit():
                out[int(c['PORT'])] = name
        except Exception:
            continue
    return out


# --- keeping ----------------------------------------------------------------------------------

def connect(path=None):
    path = path or os.path.join(HOME, 'outside.db')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS findings (
            key TEXT PRIMARY KEY, level TEXT, title TEXT, detail TEXT, fix TEXT, first INTEGER, last INTEGER,
            gone INTEGER DEFAULT 0, fine TEXT DEFAULT '', fine_at INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS kept (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS runs (at INTEGER PRIMARY KEY, whole INTEGER, took REAL, names INTEGER, ports INTEGER, error TEXT DEFAULT '');
    ''')
    return db


def kept(db, key, other=None):
    r = db.execute('SELECT value FROM kept WHERE key = ?', (key,)).fetchone()
    return json.loads(r[0]) if r else other


def keep(db, key, value):
    db.execute('INSERT OR REPLACE INTO kept VALUES (?, ?)', (key, json.dumps(value)))


# --- what the scan point said, taken apart and judged -----------------------------------------

def _s(v, most=200):
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', v)[:most] if isinstance(v, str) else ''


def _ip(v):
    try:
        return str(ipaddress.ip_address(v))
    except (ValueError, TypeError):
        return ''


def _web(x):
    if not isinstance(x, dict) or not isinstance(x.get('status'), int):
        return None
    return {'status': x['status'], 'to': _s(x.get('to'), 300), 'hsts': x.get('hsts') is True, 'server': _s(x.get('server'), 60),
            'title': _s(x.get('title'), 120), 'gone': _s(x.get('gone'), 80)}


def _der(text):
    """{'until', 'by', 'names'} of a certificate, {} when it can't be read."""
    try:
        from cryptography import x509
        c = x509.load_der_x509_certificate(base64.b64decode(text, validate=True))
        until = getattr(c, 'not_valid_after_utc', None)
        until = until.timestamp() if until else c.not_valid_after.timestamp() - time.timezone
        by = [a.value for a in c.issuer if a.oid == x509.NameOID.ORGANIZATION_NAME] or [a.value for a in c.issuer if a.oid == x509.NameOID.COMMON_NAME]
        try:
            names = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = []
        return {'until': int(until), 'by': _s(str(by[0]) if by else '', 80), 'names': [_s(n, 253) for n in names[:20]]}
    except Exception:
        return {}


def take(raw, job):
    """The scan point's answer, with only what was asked for and only of the right kind; Fail when it is no answer."""
    try:
        got = json.loads(raw)
        assert isinstance(got, dict) and isinstance(got['names'], list) and isinstance(got['ports'], list)
    except (ValueError, KeyError, AssertionError):
        raise Fail('the scan point answered with something else') from None
    guess = {w + '.' + d for d in job['domains'] for w in job['words']}
    allowed, want = set(job['names']) | guess, set(job['ports'])
    names, ports = {}, {}
    for x in got['names']:
        n = _good(x.get('name')) if isinstance(x, dict) else ''
        if n not in allowed or n in names:
            continue
        c = x.get('cert') if isinstance(x.get('cert'), dict) else {}
        names[n] = {'name': n, 'a': [i for i in map(_ip, x.get('a') or []) if i][:10], 'aaaa': [i for i in map(_ip, x.get('aaaa') or []) if i][:10],
                    'cname': _good(x.get('cname')), 'dead': _good(x.get('dead')), 'code': x.get('code') if isinstance(x.get('code'), int) else None,
                    'http': _web(x.get('http')), 'https': _web(x.get('https')), 'direct': _web(x.get('direct')), 'old': x.get('old') is True,
                    'trust': _s(c.get('trust')) if isinstance(c.get('trust'), str) else None, 'tls': _s(c.get('tls'), 12),
                    'cert': _der(c.get('der')) if isinstance(c.get('der'), str) else {}, 'guessed': n in guess and n not in job['names']}
    for x in got['ports']:
        p = x.get('port') if isinstance(x, dict) else None
        if isinstance(p, int) and p in want:
            ports[p] = {'port': p, 'said': _s(x.get('said'), 160), 'tls': x.get('tls') is True}
    missing = set(job['names']) - set(names)
    if missing:
        raise Fail('the scan point left out %d names' % len(missing))
    return names, ports


def judge(names, ports, ours, local, ip, now, traps=()):
    """What to act on: [(key, level, title, detail, fix)]."""
    out = []

    def add(key, level, title, detail, fix):
        out.append((key, level, title, detail, fix))
    for p, x in sorted(ports.items()):
        if p in traps:
            continue
        said = ' It says: "%s".' % x['said'] if x['said'] else ''
        if p not in local:
            add('port:%d' % p, 'high' if p in RISKY else 'medium', 'Port %d answers, but not from this server' % p,
                'Nothing on this server listens on port %d, so something else behind the same address answers: the router itself, or a device it passes the port on to.%s' % (p, said),
                "Look in the router's port forwarding and its remote management, and close the port if nobody needs it.")
        elif p in RISKY:
            add('port:%d' % p, 'high', '%s can be reached by anyone (port %d)' % (RISKY[p], p),
                '%s answers on port %d from the internet%s.%s' % (RISKY[p], p, ' (%s)' % local[p] if local[p] else '', said),
                'Close port %d in the firewall, or limit it to the addresses that need it.' % p)
        elif p not in KNOWN:
            add('port:%d' % p, 'low', 'Port %d is open to anyone' % p,
                '%s answers on port %d from the internet.%s' % (local[p] or 'A program', p, said),
                'If only this server or your own network uses it, close it in the firewall.')
        elif p == 21:
            add('port:21', 'low', 'FTP is open to anyone', 'FTP answers on port 21 from the internet. It is an old protocol, and guessed at all day.%s' % said,
                'Use SFTP, and close port 21 if nobody needs FTP.')
    for n, x in sorted(names.items()):
        here = bool(ip) and ip in x['a']
        web = ours.get(n) == 'web'
        if x['dead'] or x['https'] and x['https']['gone'] or x['http'] and x['http']['gone']:
            to = x['dead'] or x['cname'] or (x['a'] or [''])[0]
            add('claim:' + n, 'high', '%s points at something nobody holds' % n,
                'It leads to %s, which %s. Whoever claims that there gets a page under your name.' % (to, 'does not exist' if x['dead'] else 'says no site is there'),
                'Remove the DNS record of %s, or claim the place it points at.' % n)
            continue
        if not x['a']:
            if web and x['code'] in (0, 3) and not x['aaaa']:
                add('nodns:' + n, 'low', '%s leads nowhere' % n, 'This server has a website for it, but the internet finds no address for the name.',
                    'Add its DNS record, or remove the website if it is no longer used.')
            continue
        until = x['cert'].get('until')
        days = (until - now) / 86400 if until else None
        if x['https'] or x['trust'] is not None:
            # (a name that only came up in a log or by a guess, and lives elsewhere, is somebody else's to look after)
            level = 'high' if web else 'medium' if n in ours else 'low'
            if days is not None and days < 0:
                add('cert:' + n, level, 'The certificate of %s has expired' % n, 'It ended on %s. Browsers show a warning instead of the site.' % time.strftime('%Y-%m-%d', time.localtime(until)),
                    'Renew it. If it should renew by itself, look at why it did not.')
            elif x['trust']:
                add('cert:' + n, level if level == 'low' else 'medium', 'Browsers do not trust the certificate of %s' % n,
                    'The reason: %s.%s' % (x['trust'].rstrip('.'), ' It is made out to %s.' % ', '.join(x['cert']['names'][:4]) if x['cert'].get('names') else ''),
                    'Give %s a certificate of its own, or remove its DNS record if it is not used.' % n)
            elif days is not None and days < 14:
                add('cert:' + n, 'medium', 'The certificate of %s ends in %d %s' % (n, days, 'day' if int(days) == 1 else 'days'),
                    'It ends on %s. One that renews by itself would have done so by now.' % time.strftime('%Y-%m-%d', time.localtime(until)), 'Renew it, and look at why it did not renew by itself.')
        elif web and here:
            add('down:' + n, 'medium', '%s does not answer over HTTPS' % n, 'The name leads here, but port 443 gave no website when it was looked at.',
                'Open it from a phone off your own Wi-Fi. If it works there, this goes away with the next look.')
        if x['http'] and x['https'] and x['http']['status'] < 300 and web:
            add('plain:' + n, 'low', '%s can be used without encryption' % n, 'http://%s shows the site itself instead of sending visitors to https.' % n, 'Turn on the redirect to HTTPS for the website.')
        if x['old']:
            add('oldtls:' + n, 'low', '%s still takes TLS 1.0 or 1.1' % n, 'Those versions are broken and no current browser needs them.', 'Allow only TLS 1.2 and 1.3 in the web server.')
        d, h = x['direct'], x['https']
        if d and h and not here and d['status'] < 400 and (d['title'], d['status']) == (h['title'], h['status']):
            add('direct:' + n, 'low', '%s can be reached around Cloudflare' % n,
                "The site answers at this server's own address too, so an attacker who knows the address can skip Cloudflare.",
                'Let only Cloudflare reach the website, if it should always go through it. The blocklists here work either way.')
        if here and n not in ours:
            add('stray:' + n, 'low', '%s leads here, but nothing here is made for it' % n,
                'The name %s, and no website or mail domain on this server uses it.' % ('was found by guessing' if x['guessed'] else 'is in the public certificate logs or in DNS'),
                'If it is a leftover, remove its DNS record.')
    return out


def store(db, found, now, looked=None):
    """The findings as they are now. LOOKED: the ports asked about (one not asked about is not gone).
    Returns the new or worse ones that nobody called fine."""
    before = {r[0]: r for r in db.execute('SELECT key, level, gone, fine FROM findings')}
    tell = []
    for key, level, title, detail, fix in found:
        b = before.get(key)
        worse = b and LEVELS.index(level) < LEVELS.index(b[1])
        if not b or b[2] or worse:
            if not (b and b[3] and not worse):
                tell.append((level, title, detail, fix))
        if b:
            db.execute('UPDATE findings SET level = ?, title = ?, detail = ?, fix = ?, last = ?, first = CASE WHEN gone THEN ? ELSE first END, gone = 0, '
                       "fine = CASE WHEN ? THEN '' ELSE fine END WHERE key = ?", (level, title, detail, fix, now, now, 1 if worse else 0, key))
        else:
            db.execute('INSERT INTO findings (key, level, title, detail, fix, first, last) VALUES (?, ?, ?, ?, ?, ?, ?)', (key, level, title, detail, fix, now, now))
    keys = {f[0] for f in found}
    for key, b in before.items():
        if key in keys or b[2] or looked is not None and key.startswith('port:') and int(key[5:]) not in looked:
            continue
        db.execute('UPDATE findings SET gone = ? WHERE key = ?', (now, key))
    db.execute('DELETE FROM findings WHERE gone > 0 AND gone < ?', (now - 90 * 86400,))
    db.commit()
    return tell


# --- a run ------------------------------------------------------------------------------------

def _let_in(c):
    """The scan point's address passed over by the bans and traps, for two hours. Returns the seconds to wait."""
    import hcp_security as sec
    nets = set()
    for info in socket.getaddrinfo(c['HOST'], None, type=socket.SOCK_STREAM):
        a = ipaddress.ip_address(info[4][0])
        nets.add(ipaddress.ip_network(str(a)))
    for n in sorted(nets, key=str):
        sec.allow_network(n, 2 * 3600, MARK)
    try:
        if sec.decoy_conf() or sec.trip_conf().get('ON') == 'yes':
            sec._trusted_set(sec.trusted())     # (the traps' own list, which is otherwise renewed every few minutes)
    except Exception:
        pass
    return 15


def _alert(tell, first):
    host = socket.gethostname()
    tell = [t for t in tell if t[0] != 'low']
    if not tell:
        return
    lines = ['%s: %s\n%s\nWhat to do: %s' % ('Urgent' if l == 'high' else 'To look at', t, d, f) for l, t, d, f in sorted(tell, key=lambda x: LEVELS.index(x[0]))]
    root = la._root_user()
    to = la._contact(root)
    head = 'The first look at %s from outside found:' % host if first else 'The nightly look at %s from outside found something new:' % host
    if to:
        try:
            la._send(to, 'Seen from outside: %d to look at on %s' % (len(tell), host), head + '\n\n' + '\n\n'.join(lines[:30]) + '\n\nEverything is in BezearOps under Outside view.')
        except Exception:
            pass
    try:
        import html
        la._notify(root, 'Seen from outside: %d to look at' % len(tell), '<p>%s</p>' % '<br>'.join(html.escape(t[1]) for t in tell[:10]))
        import hcp_events as ev
        db, now = ev.connect(), int(time.time())
        for l, t, d, f in tell:
            ev.add(db, now, 'kit', 'outside', account=root, actor='outside view', detail=t[:500], merge=False)
        db.commit()
        db.close()
    except Exception:
        pass


def run(whole=False, now=None, ask=None, tell=True, let_in=_let_in, logs=None, say=lambda t: None):
    """One look from outside. ASK replaces the way over SSH in tests: (job) -> what the scan point printed."""
    now = int(now or time.time())
    c = conf()
    if not ask and c.get('ON') != 'yes':
        raise Fail('no scan point is set: v-change-sys-outside-scan point USER@ADDRESS')
    db = connect()
    try:
        ip = public_ip()
        ours, domains = our_names()
        log = kept(db, 'logs', {'at': 0, 'names': []})
        if now - log['at'] > LOGS_EVERY:
            say('asking the public certificate logs about %d domains' % len(domains))
            seen, failed = logged_names(domains, logs)
            old = [n for n in log['names'] if any(n == d or n.endswith('.' + d) for d in failed)]
            log = {'at': now if len(failed) < max(1, len(domains)) else 0, 'names': sorted(seen | set(old)), 'failed': failed}
            keep(db, 'logs', log)
            db.commit()
        local, traps = local_ports(), trap_ports()
        last = db.execute("SELECT MAX(at) FROM runs WHERE whole = 1 AND error = ''").fetchone()[0] or 0
        whole = whole or now - last >= FULL_EVERY
        had = kept(db, 'ports', [])
        ports = list(range(1, 65536)) if whole else sorted(set(LIKELY) | {p for p in local if p < 65536} | {x['port'] for x in had})
        job = {'ip': ip, 'ports': ports if ip else [], 'names': sorted((set(ours) | set(log['names']))), 'ours': sorted(n for n in ours if ours[n] == 'web'),
               'domains': domains, 'words': list(WORDS)}
        try:
            if ask:
                raw = ask(job)
            else:
                time.sleep(let_in(c))
                say('looking from %s: %d names, %d ports' % (c['HOST'], len(job['names']), len(job['ports'])))
                with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'hcp_outside_point.py'), 'rb') as f:
                    raw = over_ssh(c, f.read().replace(b'\r\n', b'\n'), json.dumps(job).encode(), 3000)
            names, seen = take(raw, job)
        except Fail as e:
            db.execute('INSERT OR REPLACE INTO runs VALUES (?, ?, 0, 0, 0, ?)', (now, int(whole), str(e)[:300]))
            db.commit()
            raise
        first = not db.execute("SELECT 1 FROM runs WHERE error = ''").fetchone()
        new = store(db, judge(names, seen, ours, local, ip, now, traps), now, set(job['ports']))
        rows = [{**x, 'by': local.get(p, ''), 'known': traps.get(p) or KNOWN.get(p) or RISKY.get(p) or '', 'trap': p in traps, 'here': p in local} for p, x in sorted(seen.items())]
        keep(db, 'ports', rows)
        keep(db, 'names', [{**x, 'kind': ours.get(n, ''), 'here': bool(ip) and ip in x['a']} for n, x in sorted(names.items())])
        keep(db, 'ip', ip)
        db.execute("INSERT OR REPLACE INTO runs VALUES (?, ?, ?, ?, ?, '')", (now, int(whole), round(time.time() - now, 1) if not ask else 0, len(names), len(seen)))
        db.execute('DELETE FROM runs WHERE at < ?', (now - 400 * 86400,))
        db.commit()
        if tell:
            _alert(new, first)
        return {'NAMES': len(names), 'PORTS': len(seen), 'NEW': len(new), 'WHOLE': whole}
    finally:
        db.close()


def _busy():
    r = subprocess.run(['systemctl', 'is-active', 'hestia-outside.service', 'hestia-outside-whole.service'], capture_output=True, text=True)
    return any(x in ('activating', 'active') for x in r.stdout.split())


def listing():
    c = conf()
    out = {'ON': c.get('ON', 'no'), 'POINT': '%s@%s' % (c['USER'], c['HOST']) + (':' + c['PORT'] if c.get('PORT', '22') != '22' else '') if c.get('HOST') else '',
           'KEY': '', 'IP': public_ip(), 'FINDINGS': [], 'PORTS': [], 'NAMES': [], 'LAST': None, 'WHOLE': 0, 'ERROR': '', 'OVERDUE': 'no', 'LOGS_FAILED': []}
    try:
        with open(os.path.join(HOME, 'key.pub'), encoding='utf-8') as f:
            out['KEY'] = 'restrict ' + f.read().strip()
    except OSError:
        pass
    out['BUSY'] = 'yes' if _busy() else 'no'
    if not os.path.exists(os.path.join(HOME, 'outside.db')):
        return out
    db = connect()
    try:
        cols = ('key', 'level', 'title', 'detail', 'fix', 'first', 'last', 'gone', 'fine', 'fine_at')
        rows = [dict(zip((x.upper() for x in cols), r)) for r in db.execute('SELECT %s FROM findings ORDER BY first DESC, key' % ', '.join(cols))]
        out['FINDINGS'] = sorted(rows, key=lambda r: LEVELS.index(r['LEVEL']))
        r = db.execute("SELECT at, names, ports, took FROM runs WHERE error = '' ORDER BY at DESC LIMIT 1").fetchone()
        out['LAST'] = dict(zip(('AT', 'NAMES', 'PORTS', 'TOOK'), r)) if r else None
        out['WHOLE'] = db.execute("SELECT MAX(at) FROM runs WHERE whole = 1 AND error = ''").fetchone()[0] or 0
        e = db.execute('SELECT error FROM runs ORDER BY at DESC LIMIT 1').fetchone()
        out['ERROR'] = e[0] if e else ''
        out['OVERDUE'] = 'yes' if c.get('ON') == 'yes' and r and time.time() - r[0] > OVERDUE else 'no'
        out['PORTS'], out['NAMES'] = kept(db, 'ports', []), kept(db, 'names', [])
        out['LOGS_FAILED'] = kept(db, 'logs', {}).get('failed', [])
        return out
    finally:
        db.close()


def mark(key, state, by=''):
    db = connect()
    try:
        done = db.execute('UPDATE findings SET fine = ?, fine_at = ? WHERE key = ?', ((by or 'root')[:60] if state == 'fine' else '', int(time.time()), key)).rowcount
        db.commit()
        if not done:
            raise Fail('no such finding')
    finally:
        db.close()
