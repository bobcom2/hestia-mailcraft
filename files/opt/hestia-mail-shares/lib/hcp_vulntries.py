"""Has anyone tried the known holes here? The websites' logs, read for requests that look like an attack
on one (hcp_vulnlists 'attacks'), and held against the software that really has it (hcp_vuln).

A log shows what was asked for and how it was answered, not what was sent inside a request or in its
headers, so three things are kept apart: a request that carries an attack or goes to the weak place
('attack'), one that only looks whether the software is there ('look'), and holes no log can show.
An answer counts as 'given' only when it is a success that is not the site's catch-all page.

Kept in /var/lib/hestia-vuln/tries.db, one row a day for each hole, website and address."""
import collections
import datetime
import glob
import gzip
import json
import os
import re
import sqlite3
import time

import hcp_vulnlists as lists

HOME = '/var/lib/hestia-vuln'
LOGS = ('/var/log/nginx/domains', '/var/log/apache2/domains')
KEEP = 90 * 86400
MOST = 3 << 30                  # the newest logs up to this size, when all are read
LINE = re.compile(r'^(\S+) \S+ .{0,200}?\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "?([A-Z]{3,9}) (.*?)(?: HTTP/[\d.]+)?"? "?(\d{3})"? (\d+|-)(?: |$)')
# ways of attacking that the list doesn't have: (hole, software, words of which one is in it, pieces)
MORE = (
    ('CVE-2026-140097', 'Vite', 'attack', re.compile(r'__vite-(?:browser|optional-peer-dep).{0,3000}?(?:`|import\.meta|glob\(|constructor)', re.S), '__vite-'),
    ('CVE-2026-140097', 'Vite', 'look', re.compile(r'/@vite/(?:client|env)|/@id/__vite'), '/@'),
)


def connect(path=None):
    path = path or os.path.join(HOME, 'tries.db')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=60)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS tries (cve TEXT, site TEXT, ip TEXT, day TEXT, kind TEXT, name TEXT, first INTEGER, last INTEGER,
            count INTEGER, given INTEGER, codes TEXT, sample TEXT, PRIMARY KEY (cve, site, ip, day, kind));
        CREATE TABLE IF NOT EXISTS files (inode TEXT PRIMARY KEY, at INTEGER, seen INTEGER);
        CREATE TABLE IF NOT EXISTS pages (site TEXT, size INTEGER, seen INTEGER, PRIMARY KEY (site, size));
        CREATE TABLE IF NOT EXISTS told (cve TEXT, site TEXT, at INTEGER, PRIMARY KEY (cve, site));
        CREATE TABLE IF NOT EXISTS about (k TEXT PRIMARY KEY, v TEXT);
    ''')
    return db


class Patterns:
    def __init__(self, ldb):
        self.by = {}
        for cve, name, method, word, parts, ends, kind in ldb.execute('SELECT cve, name, method, word, parts, ends, kind FROM attack'):
            self.by.setdefault(word, []).append((cve, name, method, json.loads(parts), ends, kind))

    def match(self, method, target):
        """{hole: (kind, name)} of one request. (Pieces are looked for one after another, without a regular
        expression: what an attacker writes can't make this slow.)"""
        text, out = lists.plain_target(target), {}
        for w in set(lists.WORD.findall(text)):
            for cve, name, how, parts, ends, kind in self.by.get(w, ()):
                if how != method and {how, method} != {'GET', 'HEAD'}:
                    continue
                at = 0
                for p in parts:
                    i = text.find(p, at)
                    if i < 0:
                        break
                    at = i + len(p)
                else:
                    if ends and text[at:at + 1] not in ('', '/', '?', '&', ' ', ';', '.') and parts[-1][-1:] not in '/=?&':
                        continue
                    # (more than the list's own request: an attack where that one only looks)
                    k = 'attack' if kind == 'attack' or lists.PAYLOAD.search(text) else 'look'
                    if out.get(cve, ('',))[0] != 'attack':
                        out[cve] = (k, name)
        for cve, name, kind, rx, word in MORE:
            if word in text and rx.search(text) and out.get(cve, ('',))[0] != 'attack':
                out[cve] = (kind, name)
        return out


def _own():
    """This server's own addresses."""
    import subprocess
    try:
        r = subprocess.run(['ip', '-j', 'address'], capture_output=True, text=True, timeout=10)
        out = {a['local'] for i in json.loads(r.stdout) for a in i.get('addr_info', [])}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        out = set()
    return out | {'127.0.0.1', '::1'}


def _files(everything):
    """[(website, path)], a website's nginx log before Apache's, the oldest first."""
    out, size = [], 0
    found = [p for d in LOGS for p in glob.glob(os.path.join(d, '*.log*')) if not p.endswith('.bytes') and '.error.log' not in p]
    for p in sorted(found, key=lambda p: -_time(p)):
        name, _, rest = os.path.basename(p).partition('.log')
        if rest not in ('', '.1') and not (everything and re.fullmatch(r'\.\d+(\.gz)?', rest)):
            continue
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        size += os.path.getsize(p) * (12 if p.endswith('.gz') else 1)
        if size > MOST:
            break
        out.append((re.sub(r'\.app$', '', name), p))
    return out[::-1]


def _time(p):
    try:
        return os.stat(p).st_mtime
    except OSError:
        return 0


def _lines(db, path, everything, now):
    with (gzip.open if path.endswith('.gz') else open)(path, 'rb') as f:
        st = os.stat(path)
        key, end = '%d:%d' % (st.st_dev, st.st_ino), 0
        if not everything and not path.endswith('.gz'):
            r = db.execute('SELECT at FROM files WHERE inode = ?', (key,)).fetchone()
            f.seek(r[0] if r and r[0] <= st.st_size else 0)
        try:
            while True:
                b = f.readline(64000)
                if not b:
                    break
                if b.endswith(b'\n'):
                    end = f.tell()
                    yield b.decode('utf-8', 'replace')
                elif len(b) < 64000:
                    break                   # (still being written: next time)
        except (OSError, EOFError):
            pass
        if not path.endswith('.gz'):
            if end:
                db.execute('INSERT OR REPLACE INTO files VALUES (?, ?, ?)', (key, end, now))
            else:
                db.execute('UPDATE files SET seen = ? WHERE inode = ?', (now, key))


def read(db, ldb, everything=False, now=None, have=()):
    """The logs' new lines (or all there are) looked through. HAVE: the holes of the software that is here;
    whether somebody only looks for a piece of software matters for those alone. Returns the number of lines."""
    now, pats, own = int(now or time.time()), Patterns(ldb), _own()
    rows, seen, sizes, oldest, lines, stamp = {}, {}, {}, {}, 0, {}
    for site, path in _files(everything):
        try:
            for line in _lines(db, path, everything, now):
                m = LINE.match(line)
                if not m:
                    continue
                lines += 1
                ip, when, method, target, code, size = m.groups()
                t = stamp.get(when)
                if t is None:
                    if len(stamp) > 5000:
                        stamp.clear()
                    try:
                        t = stamp[when] = int(datetime.datetime.strptime(when, '%d/%b/%Y:%H:%M:%S %z').timestamp())
                    except ValueError:
                        continue
                oldest[site] = min(oldest.get(site, t), t)
                size = int(size) if size.isdigit() else 0
                if code == '200' and size and method == 'GET':
                    p = target.split('?')[0]
                    s = sizes.setdefault((site, size), set())
                    if len(s) < 4:
                        s.add(p)
                        if p == '/':
                            s.update('123')
                if ip in own:
                    continue
                got = {c: k for c, k in pats.match(method, target).items() if k[0] == 'attack' or c in have}
                if len(got) > 1:        # (one request, one hole: one that is here, else the newest)
                    best = [c for c in got if c in have] or [max(got, key=lambda c: (got[c][0] == 'attack', [int(x) for x in c[4:].split('-')]))]
                    got = {c: got[c] for c in best}
                if not got:
                    continue
                # (one request can be in nginx's log and in Apache's)
                key = (site, ip, t // 3, target)
                if seen.setdefault(key, os.path.dirname(path)) != os.path.dirname(path):
                    continue
                day = time.strftime('%Y-%m-%d', time.localtime(t))
                for cve, (kind, name) in got.items():
                    r = rows.setdefault((cve, site, ip, day, kind), {'name': name, 'first': t, 'last': t, 'count': 0, 'ok': [], 'codes': collections.Counter(), 'sample': ''})
                    r['first'], r['last'], r['count'] = min(r['first'], t), max(r['last'], t), r['count'] + 1
                    r['codes'][code] += 1
                    if code[0] == '2' or code == '101':
                        r['ok'].append(0 if method == 'HEAD' else size or -1)
                    r['sample'] = r['sample'] or '%s %s' % (method, target[:600])
        except OSError:
            continue
    for (site, size), s in sizes.items():
        if len(s) >= 4:
            db.execute('INSERT OR REPLACE INTO pages VALUES (?, ?, ?)', (site, size, now))
    same = {}
    for site, size in db.execute('SELECT site, size FROM pages'):
        same.setdefault(site, {0}).add(size)
    if everything:          # (the days the logs cover whole are counted anew)
        for site, t in oldest.items():
            db.execute('DELETE FROM tries WHERE site = ? AND day > ?', (site, time.strftime('%Y-%m-%d', time.localtime(t))))
    for (cve, site, ip, day, kind), r in rows.items():
        given = sum(1 for s in r['ok'] if s not in same.get(site, {0}))
        old = db.execute('SELECT first, last, count, given, codes, sample FROM tries WHERE cve = ? AND site = ? AND ip = ? AND day = ? AND kind = ?', (cve, site, ip, day, kind)).fetchone()
        if old and everything:
            if old[2] >= r['count']:
                continue
        elif old:
            r['codes'].update(json.loads(old[4]))
            r['first'], r['last'], r['count'], given, r['sample'] = min(old[0], r['first']), max(old[1], r['last']), old[2] + r['count'], old[3] + given, old[5]
        db.execute('INSERT OR REPLACE INTO tries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                   (cve, site, ip, day, kind, r['name'], r['first'], r['last'], r['count'], given, json.dumps(r['codes']), r['sample']))
    db.execute('DELETE FROM tries WHERE last < ?', (now - KEEP,))
    db.execute('DELETE FROM pages WHERE seen < ?', (now - KEEP,))
    db.execute('DELETE FROM files WHERE seen < ?', (now - 40 * 86400,))
    since = min([*oldest.values(), int(_about(db, 'since') or now)])
    _set(db, 'since', max(since, now - KEEP))
    _set(db, 'at', now)
    db.commit()
    return lines


def _about(db, k):
    r = db.execute('SELECT v FROM about WHERE k = ?', (k,)).fetchone()
    return r[0] if r else ''


def _set(db, k, v):
    db.execute('INSERT OR REPLACE INTO about VALUES (?, ?)', (k, str(v)))


# --- held against what is here ----------------------------------------------------------------

def _part(f):
    return f['KEY'].split('|')[0]


def _at(f, site):
    """Whether a request to SITE can reach the software of finding F."""
    if _part(f) == 'server' or f['WHERE'] == 'phpMyAdmin':   # every website opens phpMyAdmin
        return True
    if _part(f) != 'sites' or f['WHERE'] == 'the control panel':
        return False
    return site.startswith('webmail.') if f['WHERE'] == 'webmail' else f['WHERE'] == site


def _open(found):
    """{hole: its findings} of the software that is here."""
    out = {}
    for f in found:
        if not f['GONE'] and _part(f) != 'devices':
            for h in f['HOLES']:
                out.setdefault(h['CVE'], []).append(f)
    return out


def _running(f, live):
    """False when it is known that nothing runs from where this software is."""
    import hcp_vuln as v
    k = f['KEY'].split('|')
    if k[0] != 'sites' or len(k) < 5 or not f.get('FOLDERS'):
        return True
    return any(v._runs(k[3], d, live) != 'no' for d in f['FOLDERS'])


def run(everything=False, tell=True, now=None, ldb=None, db=None, found=None, live=None):
    """What is new in the logs. All of them are read again when the patterns or the findings have changed:
    a hole can have been tried before anyone here knew of it."""
    import hashlib
    import hcp_vuln as v
    now = int(now or time.time())
    ldb, db = ldb or lists.connect(), db or connect()
    if not ldb.execute('SELECT 1 FROM attack').fetchone():
        return {'LINES': 0, 'NEW': 0}       # (the list comes with the nightly check)
    have = _open(v.listing()['FOUND'] if found is None else found)
    got = ldb.execute("SELECT mark FROM got WHERE name = 'attacks'").fetchone()
    mark = hashlib.sha256(json.dumps([got and got[0], sorted(have)]).encode()).hexdigest()
    everything = everything or _about(db, 'mark') != mark
    lines = read(db, ldb, everything, now, have)
    _set(db, 'mark', mark)
    new, asked = [], None
    for cve, site, name, given, ips, last in db.execute("SELECT cve, site, max(name), sum(given), count(DISTINCT ip), max(last) FROM tries WHERE kind = 'attack' AND given > 0 GROUP BY cve, site").fetchall():
        fs = [f for f in have.get(cve, ()) if _at(f, site) and not f['FINE']]
        t = db.execute('SELECT at FROM told WHERE cve = ? AND site = ?', (cve, site)).fetchone()
        if not fs or (t and (last <= t[0] or now - t[0] < 7 * 86400)):
            continue
        if asked is None:
            asked = live if live is not None else v.running()
        fs = [f for f in fs if _running(f, asked)]
        if not fs:
            continue
        r = db.execute("SELECT ip, sample FROM tries WHERE cve = ? AND site = ? AND kind = 'attack' AND given > 0 ORDER BY last DESC", (cve, site)).fetchone()
        new.append({'CVE': cve, 'SITE': site, 'NAME': fs[0]['NAME'], 'VERSION': fs[0]['VERSION'], 'FIX': fs[0]['FIX'], 'WHO': fs[0]['WHO'], 'GIVEN': given, 'IPS': ips, 'LAST': last, 'IP': r[0], 'SAMPLE': r[1]})
        db.execute('INSERT OR REPLACE INTO told VALUES (?, ?, ?)', (cve, site, now))
    db.commit()
    if tell and new:
        _alert(new)
    return {'LINES': lines, 'NEW': len(new)}


def _alert(new):
    import html
    import socket
    import hcp_lookalike as la
    host, root = socket.gethostname(), la._root_user()
    text = 'Somebody tried a known hole in software you have, and the website answered. That does not prove they got in, but look at it now.\n\n' + '\n\n'.join(
        '%s %s on %s: %s\nFrom %s, last at %s\n%s\nWhat to do: %s, then look for files and programs that you do not know.' % (
            n['NAME'], n['VERSION'], n['SITE'], n['CVE'], n['IP'] + (' and %d more' % (n['IPS'] - 1) if n['IPS'] > 1 else ''), time.strftime('%Y-%m-%d %H:%M', time.localtime(n['LAST'])),
            lists.short(n['SAMPLE'], 160), 'update it to %s or later' % n['FIX'] if n['FIX'] else 'turn it off until there is a fix') for n in new[:15])
    title = 'A known hole was attacked on %s' % (new[0]['SITE'] if len(new) == 1 else host)
    try:
        to = la._contact(root)
        if to:
            la._send(to, title, text + '\n\nEverything is in BezearOps under Vulnerabilities.')
    except Exception:
        pass
    try:
        la._notify(root, html.escape(title), '<p>%s</p>' % '<br>'.join(html.escape('%s, %s' % (n['NAME'], n['CVE'])) for n in new[:10]))
        import hcp_events as ev
        db = ev.connect()
        for n in new[:50]:
            ev.add(db, int(time.time()), 'kit', 'vulnerability-attack', ip=n['IP'], account=n['WHO'] or root, actor='vulnerability check', detail='%s %s on %s: %s, answered %d times' % (n['NAME'], n['VERSION'], n['SITE'], n['CVE'], n['GIVEN']), merge=False)
        db.commit()
        db.close()
    except Exception:
        pass


def _result(have, given, runs):
    return 'none' if not have else 'refused' if not given else 'given' if runs else 'idle'


def attach(r, db=None, ldb=None, one=None):
    """The tries added to what hcp_vuln.listing() gave. ONE: a finding's key, or 'attack|' and a hole, for its rows."""
    own = db is None
    if own and not os.path.exists(os.path.join(HOME, 'tries.db')):
        r['TRIES'] = {'AT': 0, 'SINCE': 0, 'LIST': []}
        return r
    db, ldb = db or connect(), ldb or lists.connect()
    known = {c for c, in ldb.execute('SELECT DISTINCT cve FROM attack')} | {m[0] for m in MORE}
    have = _open(r['FOUND'])
    rows = [dict(zip(('CVE', 'SITE', 'IP', 'KIND', 'NAME', 'FIRST', 'LAST', 'COUNT', 'GIVEN', 'CODES', 'SAMPLE'), x)) for x in db.execute(
        'SELECT cve, site, ip, kind, name, first, last, count, given, codes, sample FROM tries ORDER BY last DESC')]
    for f in r['FOUND']:
        if f['GONE']:
            continue
        cves = {h['CVE'] for h in f['HOLES']} if _part(f) != 'devices' and f['WHERE'] != 'the control panel' else set()
        mine = [x for x in rows if x['CVE'] in cves and _at(f, x['SITE'])]
        a = [x for x in mine if x['KIND'] == 'attack']
        f['TRIED'] = {'SEE': 'yes' if cves & known else 'no', 'COUNT': sum(x['COUNT'] for x in a), 'IPS': len({x['IP'] for x in a}), 'LOOKS': sum(x['COUNT'] for x in mine if x['KIND'] == 'look'),
                      'LAST': max((x['LAST'] for x in a), default=0), 'RESULT': _result(True, sum(x['GIVEN'] for x in a), f.get('RUNS') != 'no')}
        if one == f['KEY']:
            f['ROWS'] = _rows(mine)
    out = {}
    for x in rows:
        if x['KIND'] == 'attack':
            out.setdefault(x['CVE'], []).append(x)
    found = []
    for cve, xs in out.items():
        fs = [f for f in have.get(cve, ()) if any(_at(f, x['SITE']) for x in xs)]
        given = sum(x['GIVEN'] for x in xs if any(_at(f, x['SITE']) for f in fs)) if fs else 0
        found.append({'CVE': cve, 'NAME': xs[0]['NAME'], 'COUNT': sum(x['COUNT'] for x in xs), 'IPS': len({x['IP'] for x in xs}), 'SITES': sorted({x['SITE'] for x in xs}), 'LAST': xs[0]['LAST'], 'FIRST': min(x['FIRST'] for x in xs),
                      'HAVE': [f['KEY'] for f in fs][:5], 'RESULT': _result(fs, given, any(f.get('RUNS') != 'no' for f in fs)), 'ANSWERED': sum(x['GIVEN'] for x in xs)})
        if one == 'attack|' + cve:
            found[-1]['ROWS'] = _rows(xs)
    order = ('given', 'idle', 'refused', 'none')
    r['TRIES'] = {'AT': int(_about(db, 'at') or 0), 'SINCE': int(_about(db, 'since') or 0), 'LIST': sorted(found, key=lambda x: (order.index(x['RESULT']), -x['LAST']))[:300]}
    if own:
        db.close()
        ldb.close()
    return r


def _rows(xs):
    """One line for each address and website, the latest first."""
    out = {}
    for x in xs:
        o = out.setdefault((x['IP'], x['SITE'], x['KIND']), {'IP': x['IP'], 'SITE': x['SITE'], 'KIND': x['KIND'], 'FIRST': x['FIRST'], 'LAST': 0, 'COUNT': 0, 'GIVEN': 0, 'CODES': collections.Counter(), 'SAMPLE': lists.short(x['SAMPLE'], 300)})
        o['FIRST'], o['LAST'], o['COUNT'], o['GIVEN'] = min(o['FIRST'], x['FIRST']), max(o['LAST'], x['LAST']), o['COUNT'] + x['COUNT'], o['GIVEN'] + x['GIVEN']
        o['CODES'].update(json.loads(x['CODES']))
    return sorted(out.values(), key=lambda o: (o['KIND'] != 'attack', -o['GIVEN'], -o['LAST']))[:200]
