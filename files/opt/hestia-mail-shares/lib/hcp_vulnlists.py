"""The public lists of known holes, kept on this server for the vulnerability check (hcp_vuln).

Nothing about this server or its computers goes out: the lists are fetched whole (or what changed in
them), and looked through here. All are free and need no account:

  ubuntu  Canonical's list for this Ubuntu release: which packages have a hole, and what fixes it
  npm, PyPI, Packagist   OSV's lists of JavaScript, Python and PHP packages, malicious ones included
  nvd     the US government's list since FIRST_YEAR: programs by maker, name and version
  kev     CISA's list of the holes known to be attacked now
  epss    FIRST's estimate, renewed daily, of the chance that a hole is attacked in the next 30 days
  attacks what a request against a hole looks like, for the web logs (hcp_vulntries): from ProjectDiscovery's
          nuclei-templates (MIT license). Only read as text: nothing in them is ever run or sent

Kept in /var/lib/hestia-vuln/lists.db."""
import bz2
import concurrent.futures
import csv
import datetime
import gzip
import io
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HOME = '/var/lib/hestia-vuln'
AGENT = {'User-Agent': 'hestia-vulnerability-check'}
OSV = 'https://osv-vulnerabilities.storage.googleapis.com/'
NVD = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%s.json.gz'
KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
UBUNTU = 'https://security-metadata.canonical.com/oval/com.ubuntu.%s.cve.oval.xml.bz2'
ATTACKS = 'https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main'
ECOSYSTEMS = ('npm', 'PyPI', 'Packagist')
FIRST_YEAR = 2023
MOST = 700 * 1024 * 1024        # no list may be larger than this
ONE_BY_ONE = 800                # more changed entries than this, and the whole list is taken
WHOLE_AGAIN = 30 * 86400        # the whole list anyway after this long (entries that were taken away)


class Fail(Exception):
    pass


def codename():
    try:
        with open('/etc/os-release', encoding='utf-8') as f:
            m = re.search(r'^VERSION_CODENAME="?([a-z]+)', f.read(), re.M)
            return m[1] if m else ''
    except OSError:
        return ''


def connect(path=None):
    path = path or os.path.join(HOME, 'lists.db')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=60)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS ubuntu (bin TEXT, src TEXT, cve TEXT, fix TEXT, pro INTEGER, kernel INTEGER);
        CREATE INDEX IF NOT EXISTS ubuntu_bin ON ubuntu (bin);
        CREATE TABLE IF NOT EXISTS ubuntu_cve (cve TEXT PRIMARY KEY, priority TEXT, score REAL, about TEXT);
        CREATE TABLE IF NOT EXISTS osv (eco TEXT, name TEXT, id TEXT, data TEXT);
        CREATE INDEX IF NOT EXISTS osv_name ON osv (eco, name);
        CREATE INDEX IF NOT EXISTS osv_id ON osv (id);
        CREATE TABLE IF NOT EXISTS osv_about (id TEXT PRIMARY KEY, eco TEXT, cve TEXT, word TEXT, about TEXT);
        CREATE TABLE IF NOT EXISTS nvd (vendor TEXT, product TEXT, edition TEXT, runs TEXT, exact TEXT, low TEXT, low_in INTEGER,
            high TEXT, high_in INTEGER, cve TEXT);
        CREATE INDEX IF NOT EXISTS nvd_product ON nvd (product);
        CREATE INDEX IF NOT EXISTS nvd_cve ON nvd (cve);
        CREATE TABLE IF NOT EXISTS nvd_about (cve TEXT PRIMARY KEY, score REAL, about TEXT);
        CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, ransom INTEGER);
        CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, chance REAL);
        CREATE TABLE IF NOT EXISTS attack (cve TEXT, name TEXT, vendor TEXT, product TEXT, method TEXT, word TEXT, parts TEXT, ends INTEGER, kind TEXT);
        CREATE INDEX IF NOT EXISTS attack_cve ON attack (cve);
        CREATE TABLE IF NOT EXISTS got (name TEXT PRIMARY KEY, mark TEXT DEFAULT '', at INTEGER DEFAULT 0, whole INTEGER DEFAULT 0, error TEXT DEFAULT '');
    ''')
    return db


# --- fetching ---------------------------------------------------------------------------------

def fetch(url, mark='', piece=0):
    """(file, its mark), or (None, mark) when it has not changed since MARK. PIECE: only the first bytes."""
    h = dict(AGENT)
    if mark:
        h['If-None-Match'] = mark
    if piece:
        h['Range'] = 'bytes=0-%d' % (piece - 1)
    out = tempfile.TemporaryFile(dir=HOME)
    for turn in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                size, want = 0, int(r.headers.get('Content-Length') or 0)
                while True:
                    b = r.read(1 << 20)
                    if not b:
                        break
                    size += len(b)
                    if size > MOST:
                        raise Fail('larger than expected')
                    out.write(b)
                if want and size != want:
                    raise OSError('cut short')
                out.seek(0)
                return out, r.headers.get('ETag') or ''
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return None, mark
            why = 'the site answered %d' % e.code
        except (OSError, ValueError) as e:
            why = str(getattr(e, 'reason', e))[:120]
        out.seek(0)
        out.truncate()
        time.sleep(4 * (turn + 1))
    raise Fail(why)


def short(text, most=240):
    text = re.sub(r'\s+', ' ', re.sub(r'[\x00-\x1f\x7f]', ' ', str(text or ''))).strip()
    return text if len(text) <= most else text[:most - 1].rsplit(' ', 1)[0] + '…'


def each(f, key):
    """The objects of the list KEY in a JSON file, one at a time (the file may be far larger than memory allows)."""
    text, one, buf, at, inside = io.TextIOWrapper(f, encoding='utf-8'), json.JSONDecoder(), '', 0, False
    while True:
        more = text.read(1 << 20)
        buf, at = buf[at:] + more, 0
        if not inside:
            m = re.search(r'"%s"\s*:\s*\[' % key, buf)
            if not m:
                if not more:
                    raise Fail('the list has another form than expected')
                continue
            at, inside = m.end(), True
        while True:
            while at < len(buf) and buf[at] in ' \r\n\t,':
                at += 1
            if at < len(buf) and buf[at] == ']':
                return
            try:
                obj, end = one.raw_decode(buf, at)
            except ValueError:
                break
            yield obj
            at = end
        if not more:
            raise Fail('the list ends in the middle')


# --- each list --------------------------------------------------------------------------------

def take_ubuntu(db, f):
    import xml.etree.ElementTree as ET
    about, tests, objs, states, values, now = {}, {}, {}, {}, {}, []
    said = re.compile(r"^'?([a-z0-9][a-z0-9.+-]*)'? (?:source package|kernel) in ([a-z0-9/-]+)[, ].*?(?:has been fixed \(note: '([^']+)'\)|needs? fixing)")
    for _, e in ET.iterparse(bz2.BZ2File(f), events=('end',)):
        t = e.tag.rsplit('}', 1)[-1]
        if t == 'definition':
            if e.get('class') == 'vulnerability':
                cve = next((x for x in e.iter() if x.tag.endswith('}cve') or x.tag == 'cve'), None)
                desc = next((x.text for x in e.iter() if x.tag.endswith('description')), '')
                if cve is not None and cve.text:
                    about[cve.text] = (cve.get('priority', ''), float(cve.get('cvss_score') or 0), short(desc))
                    for c in e.iter():
                        m = said.match(c.get('comment', '')) if c.tag.endswith('criterion') else None
                        if m:
                            now.append((c.get('test_ref'), cve.text, m[1], m[3] or '', int(m[2].startswith('esm')), int('kernel in' in c.get('comment'))))
            e.clear()
        elif t == 'dpkginfo_test':
            tests[e.get('id')] = next((x.get('object_ref') for x in e if x.get('object_ref')), '')
            e.clear()
        elif t == 'dpkginfo_object':
            objs[e.get('id')] = next((x.get('var_ref') for x in e if x.get('var_ref')), '')
            e.clear()
        elif t == 'constant_variable':
            values[e.get('id')] = [x.text for x in e if x.text]
            e.clear()
        elif t in ('uname_test', 'uname_object', 'dpkginfo_state', 'uname_state', 'variable_test', 'variable_object', 'variable_state'):
            e.clear()
    rows = []
    for test, cve, src, fix, pro, kernel in now:
        if kernel:
            rows.append((src, src, cve, fix, pro, 1))
        else:
            rows += [(b, src, cve, fix, pro, 0) for b in values.get(objs.get(tests.get(test, ''), ''), [])]
    if len(rows) < 1000:
        raise Fail('the list has another form than expected')
    db.execute('DELETE FROM ubuntu')
    db.execute('DELETE FROM ubuntu_cve')
    db.executemany('INSERT INTO ubuntu VALUES (?, ?, ?, ?, ?, ?)', rows)
    db.executemany('INSERT OR REPLACE INTO ubuntu_cve VALUES (?, ?, ?, ?)', [(c, *a) for c, a in about.items()])


def plain(eco, name):
    name = str(name).strip()
    return re.sub(r'[-_.]+', '-', name.lower()) if eco == 'PyPI' else name.lower() if eco == 'Packagist' else name


def _osv_put(db, eco, x):
    i = str(x.get('id', ''))
    db.execute('DELETE FROM osv WHERE id = ? AND eco = ?', (i, eco))
    if not i or x.get('withdrawn'):
        db.execute('DELETE FROM osv_about WHERE id = ?', (i,))
        return
    word = ''
    for a in x.get('affected') or []:
        p = a.get('package') or {}
        if str(p.get('ecosystem', '')).split(':')[0] != eco or not p.get('name'):
            continue
        ranges = []
        for r in a.get('ranges') or []:
            if r.get('type') not in ('SEMVER', 'ECOSYSTEM'):
                continue
            low = None
            for e in r.get('events') or []:
                if 'introduced' in e:
                    low = str(e['introduced'])
                elif low is not None and ('fixed' in e or 'last_affected' in e):
                    ranges.append([low, str(e.get('fixed') or e.get('last_affected')), 1 if 'fixed' in e else 0])
                    low = None
            if low is not None:
                ranges.append([low, '', 0])
        # (a list of versions says more than "all since 0", which malicious packages often carry besides)
        vs = [str(v) for v in a.get('versions') or []]
        data = {'v': vs} if vs and (not ranges or i.startswith('MAL-')) else {'r': ranges}
        db.execute('INSERT INTO osv VALUES (?, ?, ?, ?)', (eco, plain(eco, p['name']), i, json.dumps(data, separators=(',', ':'))))
        word = word or str((a.get('database_specific') or {}).get('severity') or '')
    word = str((x.get('database_specific') or {}).get('severity') or word).lower()
    cve = next((a for a in [i] + (x.get('aliases') or []) if str(a).startswith('CVE-')), '')
    db.execute('INSERT OR REPLACE INTO osv_about VALUES (?, ?, ?, ?, ?)', (i, eco, cve, word, short(x.get('summary') or x.get('details'))))


def take_osv(db, eco, f):
    z = zipfile.ZipFile(f)
    names = [n for n in z.namelist() if n.endswith('.json')]
    if len(names) < 100:
        raise Fail('the list has another form than expected')
    db.execute('DELETE FROM osv WHERE eco = ?', (eco,))
    db.execute('DELETE FROM osv_about WHERE eco = ?', (eco,))
    newest = ''
    for n in names:
        if z.getinfo(n).file_size > 30_000_000:
            continue
        x = json.loads(z.read(n))
        newest = max(newest, str(x.get('modified', '')))
        _osv_put(db, eco, x)
    return newest


def _osv_changed(db, eco, mark):
    """The entries changed since MARK, taken one by one. Returns the new mark, None when there are too many."""
    f, _ = fetch(OSV + eco + '/modified_id.csv', piece=400_000)
    lines = f.read().decode('utf-8', 'replace').split('\n')[:-1]
    new = []
    for l in lines:
        when, _, i = l.strip().partition(',')
        if not when or when[:19] <= mark[:19]:
            break
        if re.fullmatch(r'[A-Za-z0-9-]{3,60}', i):
            new.append((when, i))
    else:
        return None
    if len(new) > ONE_BY_ONE:
        return None

    def one(i):
        g, _ = fetch(OSV + eco + '/' + i + '.json')
        with g:
            return json.loads(g.read())
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for x in pool.map(one, [i for _, i in new]):
            _osv_put(db, eco, x)
    return new[0][0] if new else mark


def _score(cve):
    best = 0
    for kind in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40', 'cvssMetricV2'):
        ms = (cve.get('metrics') or {}).get(kind) or []
        for m in sorted(ms, key=lambda m: m.get('type') != 'Primary'):
            best = float((m.get('cvssData') or {}).get('baseScore') or 0)
            if best:
                return best
    return best


def take_nvd(db, f):
    n = 0
    for x in each(gzip.GzipFile(fileobj=f), 'vulnerabilities'):
        c = x.get('cve') or {}
        i = c.get('id', '')
        n += 1
        db.execute('DELETE FROM nvd WHERE cve = ?', (i,))
        if c.get('vulnStatus') == 'Rejected' or any('disputed' in (t.get('tags') or []) for t in c.get('cveTags') or []):
            db.execute('DELETE FROM nvd_about WHERE cve = ?', (i,))
            continue
        rows = set()
        for conf in c.get('configurations') or []:
            for node in conf.get('nodes') or []:
                for m in node.get('cpeMatch') or []:
                    p = re.split(r'(?<!\\):', m.get('criteria', ''))
                    if not m.get('vulnerable') or node.get('negate') or len(p) < 13 or p[2] != 'a':
                        continue
                    p = [re.sub(r'\\(.)', r'\1', v) for v in p]
                    low, high = m.get('versionStartIncluding') or m.get('versionStartExcluding'), m.get('versionEndExcluding') or m.get('versionEndIncluding')
                    exact = '' if p[5] in ('*', '-') else p[5] + ('' if p[6] in ('*', '-') else '-' + p[6])
                    if not (exact or low or high):
                        continue    # (no version said: it could be any, and saying "yours" would be a guess)
                    rows.add((p[3], p[4], p[9], p[10], exact, low or '', int('versionStartIncluding' in m), high or '', int('versionEndIncluding' in m), i))
        db.executemany('INSERT INTO nvd VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', sorted(rows))
        about = next((d.get('value') for d in c.get('descriptions') or [] if d.get('lang') == 'en'), '')
        db.execute('INSERT OR REPLACE INTO nvd_about VALUES (?, ?, ?)', (i, _score(c), short(about)))
    return n


def take_kev(db, f):
    rows = [(v['cveID'], v.get('dateAdded', ''), int(v.get('knownRansomwareCampaignUse') == 'Known')) for v in json.loads(f.read())['vulnerabilities']]
    if len(rows) < 500:
        raise Fail('the list has another form than expected')
    db.execute('DELETE FROM kev')
    db.executemany('INSERT OR REPLACE INTO kev VALUES (?, ?, ?)', rows)


def take_epss(db, f):
    lines = (l for l in io.TextIOWrapper(gzip.GzipFile(fileobj=f), encoding='utf-8') if not l.startswith('#'))
    rows = [(r['cve'], float(r['epss'])) for r in csv.DictReader(lines)]
    if len(rows) < 10000:
        raise Fail('the list has another form than expected')
    db.execute('DELETE FROM epss')
    db.executemany('INSERT OR REPLACE INTO epss VALUES (?, ?)', rows)


# --- all of them ------------------------------------------------------------------------------

# --- what attacks look like ----------------------------------------------------------------------

ANY = '\x00'                    # stands for whatever the attacker puts there
# (signs of an attack in the request itself, not just a page being asked for)
PAYLOAD = re.compile(r"""\.\.[/\\]|/etc/passwd|win\.ini|['"`<>|\\]|\$[({]|\{\{|\(\)|;.*[=(]|\bunion\b.*\bselect\b|\bsleep\(|(?:php|file|gopher|expect|data)://?|jndi:|\bimport\.meta\b|%00|\x00[)}]""", re.I)
WORD = re.compile(r'[a-z0-9_@.\-]{4,}')


def plain_target(text):
    """A request's target as it is compared: decoded as often as an attacker may have encoded it, small letters."""
    text = re.sub(r'\\x([0-9A-Fa-f]{2})', lambda m: chr(int(m[1], 16)), text[:4000])
    for _ in range(3):
        new = urllib.parse.unquote_plus(text, errors='replace')
        if new == text:
            break
        text = new
    return re.sub(r'(?<!:)/{2,}', '/', text.lower())


def _requests(t):
    """[(method, target)] of one template."""
    out = []
    for h in t.get('http') or t.get('requests') or []:
        if not isinstance(h, dict):
            continue
        for p in h.get('path') or []:
            out.append((str(h.get('method') or 'GET').upper(), str(p)))
        for r in h.get('raw') or []:
            for line in str(r).splitlines():
                m = re.match(r'\s*([A-Z]{3,9})\s+(\S.*?)(?:\s+HTTP/[\d.]+)?\s*$', line)
                if m:
                    out.append((m[1], m[2]))
                    break
    return out


def _pattern(target):
    """A template's target as the pieces that have to follow each other in a request; None when it says nothing."""
    target = re.sub(r'^\{\{\s*(?:BaseURL|RootURL)\s*\}\}', '', target.strip())
    target = re.sub(r'^https?://\{\{\s*(?:Hostname|Host)[^}]*\}\}', '', target)
    if not target.startswith('/'):
        return None
    target = re.sub(r'\{\{.*?\}\}+|§[^§]*§', ANY, target)
    target = plain_target(target.split('#')[0])
    parts = [p for p in target.split(ANY) if p]
    if not parts or '{{' in target:
        return None
    return parts, not target.endswith(ANY), target


def take_attacks(db, f):
    import yaml
    load, rows, seen, count = getattr(yaml, 'CSafeLoader', yaml.SafeLoader), [], {}, 0
    with tarfile.open(fileobj=f, mode='r|gz') as tar:       # (read as it comes: nothing is unpacked to the disk)
        for m in tar:
            if not m.isfile() or m.size > 300000 or not re.search(r'/http/cves/\d{4}/[^/]+\.yaml$', m.name):
                continue
            try:
                t = yaml.load(tar.extractfile(m).read().decode('utf-8', 'replace'), Loader=load)
                info = t['info']
                about, meta = info.get('classification') or {}, info.get('metadata') or {}
                cve = about.get('cve-id') or t.get('id')
                cve = str(cve[0] if isinstance(cve, list) else cve).split(',')[0].strip().upper()
                if not re.fullmatch(r'CVE-\d{4}-\d{4,7}', cve):
                    continue
                who, what = str(meta.get('vendor') or ''), str(meta.get('product') or '')
                count += 1
                for method, target in _requests(t):
                    p = _pattern(target)
                    if p:
                        rows.append((cve, short(info.get('name'), 120), who, what, method, *p))
                        for w in set(WORD.findall(p[2])):
                            seen.setdefault(w, set()).add(what or cve)
            except (yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError, RecursionError):
                continue        # (one that can't be read is no reason to do without the others)
    if count < 1000:
        raise Fail('the list looks incomplete')
    same, out = {}, {}
    for r in rows:
        same.setdefault((r[4], r[7]), set()).add(r[3] or r[0])
    for cve, name, who, what, method, parts, ends, target in rows:
        # found by its rarest word; one that many products share (index.php, login) tells nothing
        words = [w for p in parts for w in WORD.findall(p)]
        word = min(words, key=lambda w: (len(seen[w]), -len(w)), default='')
        if not word or len(seen[word]) > 4 or len(same[(method, target)]) > 2:
            continue
        kind = 'attack' if PAYLOAD.search(target.replace(ANY, '')) or method not in ('GET', 'HEAD') else 'look'
        out[(cve, method, target)] = (cve, name, who, what, method, word, json.dumps(parts), int(ends), kind)
    db.execute('DELETE FROM attack')
    db.executemany('INSERT INTO attack VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', out.values())


def names():
    return ['ubuntu'] + list(ECOSYSTEMS) + ['nvd', 'kev', 'epss', 'attacks']


def _renew(db, name, mark, at, whole, now):
    """One list brought up to date. Returns (mark, time of the last whole one)."""
    if name == 'ubuntu':
        code = codename()
        if not code:
            raise Fail('this is not an Ubuntu release it knows')
        f, new = fetch(UBUNTU % code, mark)
        if f:
            take_ubuntu(db, f)
        return new, now if f else whole
    if name in ECOSYSTEMS:
        if mark and now - whole < WHOLE_AGAIN:
            new = _osv_changed(db, name, mark)
            if new:
                return new, whole
        f, _ = fetch(OSV + name + '/all.zip')
        return take_osv(db, name, f), now
    if name == 'nvd':
        def newest(y):
            """The list of the year that has just begun; there is none until its first hole is published."""
            try:
                f, _ = fetch(NVD % y)
            except Fail as e:
                if '404' in str(e):
                    return y - 1
                raise
            take_nvd(db, f)
            return y
        year = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).year
        # ("modified" holds the last eight days; the mark is the newest year taken)
        if mark == str(year) and now - at < 7 * 86400:
            f, _ = fetch(NVD % 'modified')
            take_nvd(db, f)
            return mark, whole
        if mark == str(year - 1) and now - at < 7 * 86400:
            got = newest(year)
            f, _ = fetch(NVD % 'modified')
            take_nvd(db, f)
            return str(got), whole
        for y in range(FIRST_YEAR, year):
            f, _ = fetch(NVD % y)
            take_nvd(db, f)
        got = newest(year)
        f, _ = fetch(NVD % 'modified')
        take_nvd(db, f)
        return str(got), now
    if name == 'attacks':
        f, new = fetch(ATTACKS, mark)
        if f:
            take_attacks(db, f)
        return new, now if f else whole
    f, new = fetch(KEV if name == 'kev' else EPSS, mark)
    if f:
        (take_kev if name == 'kev' else take_epss)(db, f)
    return new, now if f else whole


def refresh(db, now=None, say=lambda t: None, only=None):
    """Every list brought up to date. One that fails keeps what it had. Returns {name: why} of those."""
    now, bad = int(now or time.time()), {}
    for name in only or names():
        r = db.execute('SELECT mark, at, whole FROM got WHERE name = ?', (name,)).fetchone() or ('', 0, 0)
        began = time.time()
        try:
            mark, whole = _renew(db, name, *r, now)
            db.execute("INSERT OR REPLACE INTO got VALUES (?, ?, ?, ?, '')", (name, mark, now, whole))
            db.commit()
            say('%s: up to date (%d s)' % (name, time.time() - began))
        except Exception as e:      # (whatever a damaged file causes stays with that list)
            db.rollback()
            bad[name] = short(str(e) or type(e).__name__, 160)
            db.execute('INSERT OR REPLACE INTO got VALUES (?, ?, ?, ?, ?)', (name, *r, bad[name]))
            db.commit()
            say('%s: not renewed (%s)' % (name, bad[name]))
    return bad
