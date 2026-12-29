"""HestiaCP kit: the malware sandbox (v-check-sandbox-file, v-list-sandbox, v-change-sandbox).

A file that may be dangerous is examined here before anyone opens it. It is never run. What looks
at it:
- ClamAV, the server's own antivirus (through its running scanner);
- the examiner (hcp_sandbox_look): what the file really is against what its name says, programs
  (signed? packed? what can they do), macros in Office documents, scripts in PDFs, shortcuts, web
  pages that build a download or ask for a password, and everything inside archives, disc images
  and mail, a few levels deep; and YARA rules (the kit's own, and any put in
  /usr/local/hestia/data/sandbox/rules);
- outside lists, by the file's SHA-256 only: MalwareBazaar and VirusTotal, each when a key is set
  (v-change-sandbox key). The file itself leaves the server only when an administrator sends that
  one file to VirusTotal (v-change-sandbox send).

The examiner runs as a child that is shut in (bubblewrap): no network, the system's libraries read
only, a private /tmp, nobody's rights, limits on memory, time and writing. Without bubblewrap
nothing is examined.

The verdict is one of: dangerous, suspicious, or nothing found (which is not a promise that the
file is safe).

Incoming mail can be watched too (v-change-sandbox mail on): every two minutes the messages delivered
since the last look that carry an attachment are examined, attachments and all. It only watches:
mail is delivered as always, and nothing is moved or deleted. A message in which nothing is found
leaves no trace here; one that is suspicious or dangerous is kept and listed, and a dangerous one
is told to the server's owner by email.

The websites can be watched as well (v-change-sandbox web on): files that appear or change under a
site's public folder are examined when they are of a kind that matters there: anything put in an
uploads folder, programs, archives and documents anywhere, pictures with code inside, and PHP
scripts that look like a web shell. It reports; it never deletes or changes a site's file.

Each file is kept for 30 days in /var/lib/hestia-sandbox/samples (root only, by its
SHA-256), with its record in sandbox.db. A dangerous file is written to the security event log.
"""
import fcntl
import glob
import hashlib
import ipaddress
import json
import os
import re
import resource
import shutil
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import hcp_security as sec
from hcp_security import Fail

STATE = '/var/lib/hestia-sandbox'
SAMPLES = os.path.join(STATE, 'samples')
DB = os.path.join(STATE, 'sandbox.db')
LOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'hcp_sandbox_look.py')
RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'hcp_sandbox.yar')
MORE_RULES = os.path.join(sec.HESTIA, 'data', 'sandbox', 'rules')
KEYS = {'virustotal': os.path.join(sec.HESTIA, 'conf', 'virustotal.token'), 'malwarebazaar': os.path.join(sec.HESTIA, 'conf', 'malwarebazaar.token')}
KEY_NAMES = {'virustotal': 'VirusTotal', 'malwarebazaar': 'MalwareBazaar'}
CLAMD = '/run/clamav/clamd.ctl'
MAX_FILE = 100 * 1024 * 1024
MAX_CLAM = 25 * 1024 * 1024
MAX_VT = 32 * 1024 * 1024
KEEP_DAYS = 30
SECONDS = 150
DANGEROUS, SUSPICIOUS = 60, 25
AGENT = 'hestia-sandbox'
SOURCES = {'upload': 'uploaded', 'link': 'fetched from a link', 'mail': 'incoming mail', 'web': 'a website', 'pc': "found by a PC's antivirus", 'command': 'given on the server'}
WORDS = {'dangerous': 'Dangerous', 'suspicious': 'Suspicious', 'none': 'Nothing found'}


def connect():
    os.makedirs(SAMPLES, mode=0o700, exist_ok=True)
    os.chmod(STATE, 0o700)
    db = sqlite3.connect(DB, timeout=30)
    db.execute('''CREATE TABLE IF NOT EXISTS files (sha256 TEXT PRIMARY KEY, md5 TEXT DEFAULT '', size INTEGER DEFAULT 0, name TEXT DEFAULT '',
                  kind TEXT DEFAULT '', type TEXT DEFAULT '', source TEXT DEFAULT '', origin TEXT DEFAULT '', actor TEXT DEFAULT '',
                  first INTEGER DEFAULT 0, last INTEGER DEFAULT 0, times INTEGER DEFAULT 1, verdict TEXT DEFAULT '', score INTEGER DEFAULT 0,
                  clam TEXT DEFAULT '', result TEXT DEFAULT '{}', outside TEXT DEFAULT '{}', sent INTEGER DEFAULT 0, kept TEXT DEFAULT 'yes')''')
    db.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)')
    db.execute("CREATE TABLE IF NOT EXISTS pc_hashes (sha256 TEXT PRIMARY KEY, threat TEXT DEFAULT '', first INTEGER DEFAULT 0, asked INTEGER DEFAULT 0, said TEXT DEFAULT '{}')")
    db.execute('CREATE TABLE IF NOT EXISTS mail_seen (key TEXT PRIMARY KEY, at INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS web_seen (path TEXT PRIMARY KEY, stamp TEXT, at INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS web_days (day TEXT PRIMARY KEY, files INTEGER DEFAULT 0, examined INTEGER DEFAULT 0, found INTEGER DEFAULT 0)')
    db.execute('CREATE TABLE IF NOT EXISTS mail_days (day TEXT PRIMARY KEY, messages INTEGER DEFAULT 0, examined INTEGER DEFAULT 0, found INTEGER DEFAULT 0)')
    try:
        os.chmod(DB, 0o600)
    except OSError:
        pass
    return db


def _text(v, n=200):
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', str(v or '')).strip()[:n]


def _sha(v):
    v = str(v or '').lower()
    if not re.fullmatch(r'[0-9a-f]{64}', v):
        raise Fail(sec.E_INVALID, 'not a SHA-256')
    return v


# ------------------------------------------------------------------ the engines

def clam(path, size):
    """ClamAV's word on the file: (name of what it found or '', whether it looked)."""
    if size > MAX_CLAM:
        return '', False
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(120)
        s.connect(CLAMD)
        s.sendall(b'zINSTREAM\0')
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(64 * 1024)
                if not chunk:
                    break
                s.sendall(struct.pack('>I', len(chunk)) + chunk)
        s.sendall(struct.pack('>I', 0))
        said = b''
        while not said.endswith(b'\0') and len(said) < 4096:
            more = s.recv(4096)
            if not more:
                break
            said += more
        s.close()
    except OSError:
        return '', False
    said = said.rstrip(b'\0').decode('utf-8', 'replace')
    m = re.match(r'stream: (.+) FOUND$', said)
    return (m.group(1)[:120] if m else ''), said.endswith('OK') or bool(m)


NOBODY = 65534


def _limits(drop):
    def run():
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
        resource.setrlimit(resource.RLIMIT_CPU, (SECONDS - 30, SECONDS - 20))
        resource.setrlimit(resource.RLIMIT_FSIZE, (300 * 1024 * 1024, 300 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if drop:
            os.setgroups([])
            os.setgid(NOBODY)
            os.setuid(NOBODY)
    return run


def _box(path):
    """A folder with all the examiner needs and nothing else: the file, the examiner, the rules. It
    belongs to nobody, whom the examiner runs as."""
    box = tempfile.mkdtemp(prefix='hestia-look-')
    os.makedirs(os.path.join(box, 'rules'))
    shutil.copyfile(path, os.path.join(box, 'sample'))
    shutil.copyfile(LOOK, os.path.join(box, 'look.py'))
    if os.path.isfile(RULES):
        shutil.copyfile(RULES, os.path.join(box, 'rules', '00-kit.yar'))
    if os.path.isdir(MORE_RULES):
        for n, name in enumerate(sorted(os.listdir(MORE_RULES))[:200]):
            src = os.path.join(MORE_RULES, name)
            if name.endswith(('.yar', '.yara')) and os.path.isfile(src) and os.path.getsize(src) < 20 * 1024 * 1024:
                shutil.copyfile(src, os.path.join(box, 'rules', '%03d-%s' % (n + 1, re.sub(r'[^A-Za-z0-9._-]', '_', name))))
    for root, dirs, files in os.walk(box):
        os.chown(root, NOBODY, NOBODY)
        os.chmod(root, 0o700)
        for f in files:
            os.chown(os.path.join(root, f), NOBODY, NOBODY)
            os.chmod(os.path.join(root, f), 0o600)
    return box


def _look(path, name):
    """The examiner, shut in. Its answer, or Fail.

    It runs as nobody, in namespaces of its own: no network, of the server only /usr (read only,
    without /usr/local, where the panel is) and the folder made for it. Where the system does not let
    nobody make namespaces, root makes them and the examiner is nobody inside: it then still sees
    only those folders."""
    bwrap = shutil.which('bwrap')
    if not bwrap:
        raise Fail(sec.E_NOTEXIST, 'bubblewrap is not installed, so nothing is examined: apt install bubblewrap')
    box = _box(path)
    try:
        cmd = [bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--clearenv', '--setenv', 'PATH', '/usr/bin', '--setenv', 'LANG', 'C.UTF-8',
               '--ro-bind', '/usr', '/usr', '--tmpfs', '/usr/local', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/bin', '/bin',
               '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', box, '/in']
        if os.path.isdir('/usr/lib64'):
            cmd += ['--symlink', 'usr/lib64', '/lib64']
        if os.path.exists('/etc/ld.so.cache'):
            cmd += ['--ro-bind', '/etc/ld.so.cache', '/etc/ld.so.cache']
        run = ['--chdir', '/tmp', '--', '/usr/bin/python3', '-I', '/in/look.py', '/in/sample', name or 'file', '/in/rules']
        r = None
        for drop in (True, False):
            mine = cmd + ([] if drop else ['--uid', str(NOBODY), '--gid', str(NOBODY)]) + run
            try:
                r = subprocess.run(mine, capture_output=True, timeout=SECONDS, preexec_fn=_limits(drop), cwd='/')
            except subprocess.TimeoutExpired:
                return {'KIND': '', 'TYPE': '', 'FINDINGS': [{'CODE': 'too-long', 'SCORE': 15, 'TEXT': 'It could not be examined in %d seconds: a file made to wear a scanner out, or just a very large one.' % SECONDS, 'IN': ''}],
                        'FACTS': {}, 'LINKS': [], 'PARTS': []}
            except OSError as e:
                raise Fail(sec.E_INVALID, 'the examiner could not be started: %s' % e)
            # (bubblewrap's own complaint, not the examiner's: the system keeps nobody from making namespaces)
            if not (drop and r.returncode != 0 and not r.stdout and b'bwrap:' in r.stderr):
                break
        try:
            out = json.loads(r.stdout.decode('utf-8', 'replace'))
            if not isinstance(out, dict) or not isinstance(out.get('FINDINGS'), list):
                raise ValueError
            out.setdefault('FACTS', {})['SHUT_IN'] = 'as nobody' if drop else 'by root'
            return out
        except ValueError:
            why = _text(r.stderr.decode('utf-8', 'replace').strip().splitlines()[-1] if r.stderr.strip() else 'it said nothing', 200)
            if r.returncode in (-9, -24, 137) or 'MemoryError' in why:
                return {'KIND': '', 'TYPE': '', 'FINDINGS': [{'CODE': 'too-much', 'SCORE': 15, 'TEXT': 'It could not be examined to the end: it needs more memory or time than the sandbox gives.', 'IN': ''}],
                        'FACTS': {}, 'LINKS': [], 'PARTS': []}
            raise Fail(sec.E_INVALID, 'the examiner failed: %s' % why)
    finally:
        shutil.rmtree(box, ignore_errors=True)


# ------------------------------------------------------------------ outside lists (the hash only)

def _key(which):
    try:
        with open(KEYS[which], encoding='utf-8') as f:
            t = f.read().strip()
        return t if re.fullmatch(r'[A-Za-z0-9._-]{16,200}', t) else ''
    except OSError:
        return ''


def _call(url, headers, data=None, timeout=25, content=None):
    h = dict(headers, **{'User-Agent': AGENT, 'Accept': 'application/json'})
    if content:
        h['Content-Type'] = content
    req = urllib.request.Request(url, data=data, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read(4 * 1024 * 1024) or b'{}')
    except urllib.error.HTTPError as e:
        return e.code, {}
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, {'error': str(e)[:120]}


def ask_outside(sha):
    """What the outside lists say of this SHA-256: {NAME: {KNOWN, ...}} for each list that has a key."""
    out, now = {}, int(time.time())
    k = _key('malwarebazaar')
    if k:
        code, d = _call('https://mb-api.abuse.ch/api/v1/', {'Auth-Key': k}, urllib.parse.urlencode({'query': 'get_info', 'hash': sha}).encode(),
                        content='application/x-www-form-urlencoded')
        if code == 200 and d.get('query_status') == 'ok' and d.get('data'):
            row = d['data'][0]
            out['malwarebazaar'] = {'KNOWN': 'yes', 'NAME': _text(row.get('signature') or '', 80), 'TAGS': [_text(t, 30) for t in (row.get('tags') or [])[:8]],
                                    'FIRST': _text(row.get('first_seen'), 30), 'ASKED': now}
        elif code == 200 and d.get('query_status') in ('hash_not_found', 'no_results'):
            out['malwarebazaar'] = {'KNOWN': 'no', 'ASKED': now}
        else:
            out['malwarebazaar'] = {'KNOWN': '', 'ERROR': 'the key was refused' if code in (401, 403) else 'no answer (%s)' % (code or d.get('error', '')), 'ASKED': now}
    k = _key('virustotal')
    if k:
        code, d = _call('https://www.virustotal.com/api/v3/files/' + sha, {'x-apikey': k})
        a = ((d.get('data') or {}).get('attributes') or {}) if code == 200 else {}
        if code == 200 and a:
            st = a.get('last_analysis_stats') or {}
            label = ((a.get('popular_threat_classification') or {}).get('suggested_threat_label')) or ''
            out['virustotal'] = {'KNOWN': 'yes', 'BAD': int(st.get('malicious') or 0), 'ODD': int(st.get('suspicious') or 0),
                                 'ALL': sum(int(st.get(x) or 0) for x in ('malicious', 'suspicious', 'harmless', 'undetected')),
                                 'NAME': _text(label, 80), 'SCANNED': int(a.get('last_analysis_date') or 0), 'ASKED': now}
        elif code == 404:
            out['virustotal'] = {'KNOWN': 'no', 'ASKED': now}
        else:
            out['virustotal'] = {'KNOWN': '', 'ERROR': {401: 'the key was refused', 429: 'the key has used up its calls for now'}.get(code, 'no answer (%s)' % (code or d.get('error', ''))), 'ASKED': now}
    return out


def ask_outside_of(shas):
    """The lists' word on several files that belong together (a message's attachments): for each list,
    the answer that knows one of them, else the last answer."""
    out = {}
    for sha in shas:
        for which, said in ask_outside(sha).items():
            if (out.get(which) or {}).get('KNOWN') != 'yes':
                out[which] = said
    return out


# ------------------------------------------------------------------ the verdict

def judge(clam_name, looked, outside):
    """(verdict, score, reasons): reasons are the findings that count, the heaviest first."""
    reasons = []
    if clam_name:
        soft = re.match(r'(Heuristics\.|PUA\.|.*\.Phishing\.)', clam_name) is not None
        reasons.append({'CODE': 'clamav', 'SCORE': 40 if soft else 100, 'TEXT': 'ClamAV %s: %s.' % ('finds it suspicious' if soft else 'knows it as malware', clam_name), 'IN': ''})
    mb = outside.get('malwarebazaar') or {}
    if mb.get('KNOWN') == 'yes':
        reasons.append({'CODE': 'malwarebazaar', 'SCORE': 100, 'TEXT': 'MalwareBazaar has this exact file as malware%s.' % (' (%s)' % mb['NAME'] if mb.get('NAME') else ''), 'IN': ''})
    vt = outside.get('virustotal') or {}
    if vt.get('KNOWN') == 'yes' and vt.get('BAD', 0) + vt.get('ODD', 0):
        bad = vt.get('BAD', 0)
        reasons.append({'CODE': 'virustotal', 'SCORE': 100 if bad >= 5 else 45 if bad >= 2 else 20,
                        'TEXT': '%d of %d scanners at VirusTotal call this exact file malicious%s.' % (bad, vt.get('ALL', 0), ' (%s)' % vt['NAME'] if vt.get('NAME') else ''), 'IN': ''})
    best = {}
    for f in looked.get('FINDINGS') or []:
        if isinstance(f, dict) and isinstance(f.get('SCORE'), int):
            c = str(f.get('CODE'))
            if c not in best or f['SCORE'] > best[c]['SCORE']:
                best[c] = {'CODE': c[:80], 'SCORE': max(0, min(100, f['SCORE'])), 'TEXT': _text(f.get('TEXT'), 300), 'IN': _text(f.get('IN'), 200)}
    reasons += list(best.values())
    reasons.sort(key=lambda r: -r['SCORE'])
    score = min(100, sum(r['SCORE'] for r in reasons))
    return ('dangerous' if score >= DANGEROUS else 'suspicious' if score >= SUSPICIOUS else 'none'), score, reasons


def _event(kind, detail, key, actor=''):
    try:
        import hcp_events as ev
        edb = ev.connect()
        try:
            with edb:
                ev.add(edb, int(time.time()), 'kit', kind, actor=actor or 'the sandbox', detail=detail, key=key, merge=False)
        finally:
            edb.close()
    except Exception:
        pass


def _row(r, full=True):
    cols = ('SHA256', 'MD5', 'SIZE', 'NAME', 'KIND', 'TYPE', 'SOURCE', 'ORIGIN', 'ACTOR', 'FIRST', 'LAST', 'TIMES', 'VERDICT', 'SCORE', 'CLAM', 'RESULT', 'OUTSIDE', 'SENT', 'KEPT')
    d = dict(zip(cols, r))
    for k in ('RESULT', 'OUTSIDE'):
        try:
            d[k] = json.loads(d[k] or '{}')
        except ValueError:
            d[k] = {}
    d['SAYS'] = WORDS.get(d['VERDICT'], d['VERDICT'])
    d['FROM'] = SOURCES.get(d['SOURCE'], d['SOURCE'])
    d['REASONS'] = d['RESULT'].get('REASONS') or []
    if not full:
        d['WHY'] = d['REASONS'][0]['TEXT'] if d['REASONS'] else ''
        for k in ('RESULT', 'OUTSIDE', 'REASONS', 'MD5'):
            d.pop(k)
    return d


COLS = 'sha256, md5, size, name, kind, type, source, origin, actor, first, last, times, verdict, score, clam, result, outside, sent, kept'


def examine(path, name='', source='command', origin='', actor='', outside=True, label='', keep='always', extra=()):
    """Examines the file at PATH (it is copied; PATH is left alone). Its record.

    LABEL is what the record is called when NAME is not it (a message's subject). OUTSIDE 'found'
    asks the lists only when something was found here; KEEP 'found' leaves no file and no record
    when nothing was (the answer is then just {VERDICT: 'none'}). EXTRA: findings the caller adds
    from what it knows of where the file was (a script in an uploads folder)."""
    if source not in SOURCES:
        raise Fail(sec.E_ARGS, 'a source: ' + ', '.join(SOURCES))
    try:
        st = os.stat(path)
    except OSError:
        raise Fail(sec.E_NOTEXIST, 'no such file')
    if not os.path.isfile(path):
        raise Fail(sec.E_INVALID, 'not a file')
    if st.st_size == 0:
        raise Fail(sec.E_INVALID, 'the file is empty')
    if st.st_size > MAX_FILE:
        raise Fail(sec.E_INVALID, 'the file is larger than the sandbox takes (%d MB)' % (MAX_FILE // 1024 // 1024))
    name = _text(os.path.basename(str(name or path).replace('\\', '/')), 200) or 'file'
    db = connect()
    try:
        tmp = os.path.join(SAMPLES, '.new-' + uuid.uuid4().hex)
        sha, md5 = hashlib.sha256(), hashlib.md5()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with open(path, 'rb') as src, os.fdopen(fd, 'wb') as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    sha.update(chunk)
                    md5.update(chunk)
                    dst.write(chunk)
            sha = sha.hexdigest()
            kept = os.path.join(SAMPLES, sha)
            os.replace(tmp, kept)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        found, clam_looked = clam(kept, st.st_size)
        looked = _look(kept, name)
        looked['FINDINGS'] = list(looked.get('FINDINGS') or []) + [dict(f) for f in extra]
        old = db.execute('SELECT verdict FROM files WHERE sha256 = ?', (sha,)).fetchone()
        said = {}
        if outside == 'found':
            if judge(found, looked, {})[1] > 0:
                inside = [p['SHA256'] for p in (looked.get('PARTS') or []) if isinstance(p, dict) and p.get('ATTACHED') == 'yes'
                          and re.fullmatch(r'[0-9a-f]{64}', str(p.get('SHA256') or ''))][:4]
                said = ask_outside_of(inside) if inside else ask_outside(sha)
        elif outside:
            said = ask_outside(sha)
        verdict, score, reasons = judge(found, looked, said)
        if keep == 'found' and verdict == 'none':
            if not old:
                try:
                    os.remove(kept)
                except OSError:
                    pass
            return {'VERDICT': 'none', 'SCORE': score, 'SHA256': sha}
        now = int(time.time())
        result = {'REASONS': reasons, 'FACTS': looked.get('FACTS') or {}, 'LINKS': [_text(u, 300) for u in (looked.get('LINKS') or [])[:60]],
                  'PARTS': (looked.get('PARTS') or [])[:150], 'CLAM_LOOKED': 'yes' if clam_looked else 'no'}
        with db:
            db.execute('''INSERT INTO files (sha256, md5, size, name, kind, type, source, origin, actor, first, last, verdict, score, clam, result, outside)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(sha256) DO UPDATE SET name = excluded.name, source = excluded.source,
                          origin = excluded.origin, actor = excluded.actor, last = excluded.last, times = times + 1, verdict = excluded.verdict,
                          score = excluded.score, clam = excluded.clam, result = excluded.result, outside = excluded.outside, kept = 'yes',
                          kind = excluded.kind, type = excluded.type''',
                       (sha, md5.hexdigest(), st.st_size, _text(label, 200) or name, _text(looked.get('KIND'), 20), _text(looked.get('TYPE'), 80), source, _text(origin, 300),
                        _text(actor, 60), now, now, verdict, score, found, json.dumps(result), json.dumps(said)))
        if verdict == 'dangerous' and (not old or old[0] != 'dangerous'):
            _event('sandbox-danger', '%s (%s) is dangerous: %s' % (_text(label, 200) or name, SOURCES[source], reasons[0]['TEXT'] if reasons else ''), 'sandbox:' + sha, actor)
        row = _row(db.execute('SELECT %s FROM files WHERE sha256 = ?' % COLS, (sha,)).fetchone())
        row['NEW'] = 'yes' if not old or old[0] != verdict else 'no'
        return row
    finally:
        db.close()


# ------------------------------------------------------------------ a file from a link

def _public(host):
    """The addresses of HOST, all of them public: nothing on this server or its network is fetched."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise Fail(sec.E_INVALID, 'that name does not resolve')
    ips = {i[4][0] for i in infos}
    for ip in ips:
        a = ipaddress.ip_address(ip.split('%')[0])
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
            raise Fail(sec.E_FORBIDEN, 'that address is inside a private network: only files on the internet are fetched')
    return sorted(ips)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url, actor=''):
    """Fetches the file at URL (http or https, a public address, up to the sandbox's size) and examines it."""
    url = str(url or '').strip()
    opener = urllib.request.build_opener(_NoRedirect)
    tmp = None
    try:
        for hop in range(5):
            u = urllib.parse.urlsplit(url)
            if u.scheme not in ('http', 'https') or not u.hostname or u.username or len(url) > 2000:
                raise Fail(sec.E_INVALID, 'a link that starts with http:// or https://')
            _public(u.hostname)
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Accept': '*/*'})
            try:
                r = opener.open(req, timeout=40)
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308) and e.headers.get('Location'):
                    url = urllib.parse.urljoin(url, e.headers['Location'])
                    continue
                raise Fail(sec.E_CONNECT, 'the site answered %d' % e.code)
            except (urllib.error.URLError, OSError) as e:
                raise Fail(sec.E_CONNECT, 'the file could not be fetched: %s' % str(getattr(e, 'reason', e))[:120])
            break
        else:
            raise Fail(sec.E_CONNECT, 'the link leads on and on')
        os.makedirs(SAMPLES, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='.link-', dir=SAMPLES)
        size = 0
        with os.fdopen(fd, 'wb') as f:
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_FILE:
                    raise Fail(sec.E_INVALID, 'the file is larger than the sandbox takes (%d MB)' % (MAX_FILE // 1024 // 1024))
                f.write(chunk)
        name = ''
        m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', r.headers.get('Content-Disposition') or '', re.I)
        if m:
            name = urllib.parse.unquote(m.group(1))
        name = name or os.path.basename(urllib.parse.urlsplit(url).path) or 'download'
        return examine(tmp, name, 'link', url, actor)
    finally:
        if tmp and os.path.exists(tmp):
            os.remove(tmp)


# ------------------------------------------------------------------ the list, one file, and what is done with one

def one(sha):
    db = connect()
    try:
        r = db.execute('SELECT %s FROM files WHERE sha256 = ?' % COLS, (_sha(sha),)).fetchone()
        if not r:
            raise Fail(sec.E_NOTEXIST, 'no such file in the sandbox')
        d = _row(r)
        d['CAN_SEND'] = 'yes' if _key('virustotal') and d['KEPT'] == 'yes' and d['SIZE'] <= MAX_VT else 'no'
        return d
    finally:
        db.close()


def tidy(db):
    """Files older than the sandbox keeps them are deleted; their records stay a year."""
    now = int(time.time())
    for (sha,) in db.execute("SELECT sha256 FROM files WHERE kept = 'yes' AND last < ?", (now - KEEP_DAYS * 86400,)).fetchall():
        try:
            os.remove(os.path.join(SAMPLES, sha))
        except OSError:
            pass
        db.execute("UPDATE files SET kept = 'no' WHERE sha256 = ?", (sha,))
    db.execute('DELETE FROM files WHERE last < ?', (now - 365 * 86400,))
    db.execute('DELETE FROM mail_seen WHERE at < ?', (now - 14 * 86400,))
    db.execute('DELETE FROM pc_hashes WHERE first < ?', (now - 365 * 86400,))
    db.execute('DELETE FROM web_seen WHERE at < ?', (now - 30 * 86400,))
    db.execute('DELETE FROM web_days WHERE day < ?', (time.strftime('%Y-%m-%d', time.localtime(now - 400 * 86400)),))
    db.execute('DELETE FROM mail_days WHERE day < ?', (time.strftime('%Y-%m-%d', time.localtime(now - 400 * 86400)),))
    for name in os.listdir(SAMPLES):
        p = os.path.join(SAMPLES, name)
        if name.startswith('.') and os.path.getmtime(p) < now - 3600:
            os.remove(p)


def status():
    """How the sandbox stands: its engines, its keys, and the files it looked at lately."""
    db = connect()
    try:
        with db:
            tidy(db)
        try:
            import yara
            has_yara = 'yes'
        except Exception:
            has_yara = 'no'
        counts = dict(db.execute('SELECT verdict, COUNT(*) FROM files WHERE last > ? GROUP BY verdict', (int(time.time()) - 30 * 86400,)))
        rules = len([n for n in os.listdir(MORE_RULES) if n.endswith(('.yar', '.yara'))]) if os.path.isdir(MORE_RULES) else 0
        return {'ENGINES': {'BOX': 'yes' if shutil.which('bwrap') else 'no', 'CLAMAV': 'yes' if os.path.exists(CLAMD) else 'no', 'YARA': has_yara,
                            'PROGRAMS': 'yes' if _has('pefile') else 'no', 'OFFICE': 'yes' if _has('olefile') else 'no', 'ARCHIVES': 'yes' if shutil.which('7z') else 'no',
                            'OWN_RULES': rules},
                'KEYS': {k: 'yes' if _key(k) else 'no' for k in KEYS}, 'COUNTS': {v: counts.get(v, 0) for v in WORDS}, 'KEEP_DAYS': KEEP_DAYS,
                'MAX_MB': MAX_FILE // 1024 // 1024, 'RULES_DIR': MORE_RULES, 'MAIL': _mail_status(db), 'WEB': _web_status(db), 'PCS': _pc_list(db),
                'FILES': [_row(r, full=False) for r in db.execute('SELECT %s FROM files ORDER BY last DESC LIMIT 200' % COLS)]}
    finally:
        db.close()


def _has(module):
    try:
        __import__(module)
        return True
    except Exception:
        return False


def ask_again(sha, actor=''):
    """Asks the outside lists about a file again (they learn of new malware within hours)."""
    sha = _sha(sha)
    db = connect()
    try:
        r = db.execute('SELECT clam, result FROM files WHERE sha256 = ?', (sha,)).fetchone()
        if not r:
            raise Fail(sec.E_NOTEXIST, 'no such file in the sandbox')
        said = ask_outside(sha)
        if not said:
            raise Fail(sec.E_INVALID, 'no outside list has a key yet: v-change-sandbox key')
        result = json.loads(r[1] or '{}')
        looked = {'FINDINGS': [f for f in result.get('REASONS') or [] if f.get('CODE') not in ('clamav', 'malwarebazaar', 'virustotal')]}
        verdict, score, reasons = judge(r[0], looked, said)
        result['REASONS'] = reasons
        with db:
            db.execute('UPDATE files SET verdict = ?, score = ?, result = ?, outside = ? WHERE sha256 = ?', (verdict, score, json.dumps(result), json.dumps(said), sha))
    finally:
        db.close()
    return one(sha)


def send(sha, actor=''):
    """Sends this one file to VirusTotal for a full scan. From then on its paying customers can fetch it."""
    sha = _sha(sha)
    k = _key('virustotal')
    if not k:
        raise Fail(sec.E_INVALID, 'no VirusTotal key yet: v-change-sandbox key virustotal FILE')
    path = os.path.join(SAMPLES, sha)
    db = connect()
    try:
        r = db.execute('SELECT name, size, kept FROM files WHERE sha256 = ?', (sha,)).fetchone()
        if not r or r[2] != 'yes' or not os.path.isfile(path):
            raise Fail(sec.E_NOTEXIST, 'the sandbox no longer has that file')
        if r[1] > MAX_VT:
            raise Fail(sec.E_INVALID, 'VirusTotal takes files up to %d MB this way' % (MAX_VT // 1024 // 1024))
        mark = uuid.uuid4().hex
        with open(path, 'rb') as f:
            body = (('--%s\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\nContent-Type: application/octet-stream\r\n\r\n' % (mark, sha)).encode()
                    + f.read() + ('\r\n--%s--\r\n' % mark).encode())
        code, d = _call('https://www.virustotal.com/api/v3/files', {'x-apikey': k}, body, timeout=180, content='multipart/form-data; boundary=' + mark)
        if code != 200:
            raise Fail(sec.E_CONNECT, {401: 'VirusTotal refused the key', 429: 'the key has used up its calls for now: try again later'}.get(code, 'VirusTotal did not take it (%s)' % (code or d.get('error', ''))))
        with db:
            db.execute('UPDATE files SET sent = ? WHERE sha256 = ?', (int(time.time()), sha))
        _event('sandbox-sent', '%s was sent to VirusTotal by %s' % (r[0], actor or 'an administrator'), 'sandbox-sent:' + sha, actor)
        return {'ok': 'Sent. VirusTotal needs a few minutes to scan it: ask the lists again then.'}
    finally:
        db.close()


def delete(sha, actor=''):
    sha = _sha(sha)
    db = connect()
    try:
        with db:
            if not db.execute('DELETE FROM files WHERE sha256 = ?', (sha,)).rowcount:
                raise Fail(sec.E_NOTEXIST, 'no such file in the sandbox')
        try:
            os.remove(os.path.join(SAMPLES, sha))
        except OSError:
            pass
        return {'ok': 'The file and its record are deleted from the sandbox.'}
    finally:
        db.close()


def set_key(which, path):
    """The key of an outside list, read from the file PATH (then deleted), or "none". It is tried before it is kept."""
    if which not in KEYS:
        raise Fail(sec.E_ARGS, 'virustotal or malwarebazaar')
    if path == 'none':
        try:
            os.unlink(KEYS[which])
        except OSError:
            pass
        return {'ok': '%s is no longer asked.' % KEY_NAMES[which]}
    try:
        with open(path, encoding='utf-8') as f:
            t = f.read().strip()
    except OSError:
        raise Fail(sec.E_NOTEXIST, 'no file %s' % path)
    if not re.fullmatch(r'[A-Za-z0-9._-]{16,200}', t):
        raise Fail(sec.E_INVALID, 'that is not a %s key' % KEY_NAMES[which])
    old = KEYS[which] + '.old'
    had = os.path.lexists(KEYS[which])
    if had:
        os.replace(KEYS[which], old)
    fd = os.open(KEYS[which], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(t + '\n')
    # tried with a file every list knows of: the EICAR test file's SHA-256
    said = ask_outside('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f').get(which) or {}
    if said.get('KNOWN') == '':
        os.remove(KEYS[which])
        if had:
            os.replace(old, KEYS[which])
        raise Fail(sec.E_INVALID, '%s did not take the key: %s' % (KEY_NAMES[which], said.get('ERROR', 'no answer')))
    for p in (old, path):
        try:
            os.remove(p)
        except OSError:
            pass
    return {'ok': '%s is asked about every file from now on, by its SHA-256 only.' % KEY_NAMES[which]}


# ------------------------------------------------------------------ incoming mail, watched

MAILDIRS = '/home/*/mail/*/*'
MAIL_FOLDERS = ('', '.Spam', '.Junk')            # the inbox and where spam is filed
MAIL_MAX = 60 * 1024 * 1024
MAIL_BUDGET = 80                                  # seconds one look may take; the rest waits for the next
HAS_FILE = re.compile(rb'(?im)^content-disposition:\s*attachment|\b(?:file)?name\*?\d*\*?\s*=')


def _get(db, key, default=''):
    r = db.execute('SELECT value FROM settings WHERE key = ?', (key,)).fetchone()
    return r[0] if r else default


def _set(db, key, value):
    db.execute('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', (key, str(value)))


def _mail_status(db):
    since = time.strftime('%Y-%m-%d', time.localtime(time.time() - 30 * 86400))
    m, e, f = db.execute('SELECT COALESCE(SUM(messages), 0), COALESCE(SUM(examined), 0), COALESCE(SUM(found), 0) FROM mail_days WHERE day >= ?', (since,)).fetchone()
    return {'ON': 'yes' if _get(db, 'mail') == 'yes' else 'no', 'SINCE': int(_get(db, 'mail_since', '0') or 0), 'LAST': int(_get(db, 'mail_last', '0') or 0),
            'BY': _get(db, 'mail_by'), 'MESSAGES': m, 'EXAMINED': e, 'FOUND': f, 'BOXES': len(glob.glob(MAILDIRS + '/cur'))}


def set_mail(on, actor=''):
    """Switches the watch on incoming mail on or off. Switched on, it starts with the mail that arrives from now."""
    if on not in ('on', 'off'):
        raise Fail(sec.E_ARGS, 'on or off')
    db = connect()
    try:
        now = int(time.time())
        with db:
            was = _get(db, 'mail') == 'yes'
            _set(db, 'mail', 'yes' if on == 'on' else 'no')
            _set(db, 'mail_by', _text(actor, 60))
            if on == 'on' and not was:
                _set(db, 'mail_since', now)
                _set(db, 'mail_last', now)
        if was != (on == 'on'):
            _event('sandbox-mail', 'the sandbox %s incoming mail' % ('now watches' if on == 'on' else 'no longer watches'), 'sandbox-mail:%d' % now, actor)
        return {'ok': 'Incoming mail is watched from now on: messages with an attachment are examined after they are delivered. Nothing about delivery changes.'
                if on == 'on' else 'Incoming mail is no longer watched.'}
    finally:
        db.close()


def _headers(data):
    """(sender, subject) of a message, read from its header lines only."""
    import email.parser
    import email.policy
    import email.utils
    head = re.split(rb'\r?\n\r?\n', data[:256 * 1024], maxsplit=1)[0]
    try:
        h = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(head)
        sender = email.utils.parseaddr(str(h.get('From') or ''))[1] or str(h.get('From') or '')
        return _text(sender, 120), _text(h.get('Subject') or '', 150)
    except Exception:
        return '', ''


def _dashboard(sha):
    try:
        with open(os.path.join(sec.HESTIA, 'conf', 'security-dashboard.conf'), encoding='utf-8') as f:
            for line in f:
                m = re.match(r"^DOMAIN=['\"]?([a-z0-9.-]+)['\"]?\s*$", line.strip())
                if m:
                    return 'https://%s/#sandbox/%s' % (m.group(1), sha)
    except OSError:
        pass
    return ''


def _tell_mail(row, box, sender, subject):
    """Emails the server's owner that a dangerous message reached a mailbox. (Replaced in tests.)"""
    import hcp_vault as vault
    import hcp_mailtheme as mt
    title = 'Dangerous attachment in mail to %s' % box
    first = 'A message that was delivered to %s carries something dangerous.' % box
    facts = [('Mailbox', box), ('From', sender or 'not said'), ('Subject', subject or '(none)')]
    why = [r['TEXT'] + (' (in %s)' % r['IN'] if r['IN'] else '') for r in row['REASONS'][:4]]
    last = ('The sandbox only watches: the message is in the mailbox. Tell its owner not to open the attachment, and delete the message. '
            'The sender shown may be forged.')
    blocks = [mt.text(first), mt.facts(facts), mt.text('What was found:'), mt.facts([(str(i + 1), w) for i, w in enumerate(why)]), mt.text(last)]
    lines = [first] + ['%s: %s' % f for f in facts] + ['What was found:'] + ['  ' + w for w in why] + [last]
    url = _dashboard(row['SHA256'])
    if url:
        blocks.append(mt.button('See it in the dashboard', url))
        lines.append(url)
    sender_, to = 'noreply@' + socket.gethostname(), vault.owner_email()
    if not to:
        return
    msg = mt.mime(sender_, to, title, '\n\n'.join(lines), mt.page(title, blocks), sender_name='Security').as_bytes()
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender_, to], input=msg, timeout=60, check=False)


def _plain(data):
    """A stored message as it was sent: Dovecot can keep mail compressed (mail_compress). (bytes,
    whether it was compressed); None when it is compressed in a way that cannot be read here."""
    try:
        if data[:2] == b'\x1f\x8b':
            import zlib
            return zlib.decompressobj(31).decompress(data, MAIL_MAX), True
        if data[:3] == b'BZh':
            import bz2
            return bz2.BZ2Decompressor().decompress(data, MAIL_MAX), True
        if data[:4] == b'\x28\xb5\x2f\xfd':
            from compression import zstd
            return zstd.ZstdDecompressor().decompress(data, MAIL_MAX), True
        if data[:4] == b'\x04\x22\x4d\x18' or data[:8] == b'Dovecot-':
            return None, True
    except Exception:
        return None, True
    return data, False


def _new_mail(since):
    """The messages delivered after SINCE: [(delivered, path, key, mailbox)], the oldest first. A
    message's file is stamped with the time it was delivered, and keeps that when it is marked read."""
    found = []
    for box in glob.glob(MAILDIRS):
        parts = box.split('/')
        name = '%s@%s' % (parts[-1], parts[-2])
        for folder in MAIL_FOLDERS:
            for sub in ('new', 'cur'):
                d = os.path.join(box, folder, sub)
                try:
                    if os.stat(d).st_mtime < since:
                        continue
                    for e in os.scandir(d):
                        st = e.stat(follow_symlinks=False)
                        if st.st_mtime >= since and e.is_file(follow_symlinks=False):
                            found.append((st.st_mtime, e.path, e.name.split(':')[0], name))
                except OSError:
                    continue
    return sorted(found)


def mail_run():
    """One look at the mail delivered since the last one (hestia-sandbox-mail.timer). What it did."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    lock = open(os.path.join(STATE, 'mail.lock'), 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return {'ok': 'the last look is still at work'}
    db = connect()
    try:
        if _get(db, 'mail') != 'yes':
            return {'ok': 'the watch on incoming mail is off'}
        start = int(time.time())
        last = int(_get(db, 'mail_last', '0') or 0) or start
        done = {'messages': 0, 'examined': 0, 'found': 0}
        upto = start
        for delivered, path, key, box in _new_mail(max(last - 120, int(_get(db, 'mail_since', '0') or 0))):
            if time.time() - start > MAIL_BUDGET:
                upto = int(delivered)
                break
            if db.execute('SELECT 1 FROM mail_seen WHERE key = ?', (key,)).fetchone():
                continue
            with db:
                db.execute('INSERT OR IGNORE INTO mail_seen (key, at) VALUES (?, ?)', (key, start))
            done['messages'] += 1
            try:
                if os.path.getsize(path) > MAIL_MAX:
                    continue
                with open(path, 'rb') as f:
                    data = f.read()
            except OSError:
                continue                      # (moved or deleted meanwhile)
            data, packed = _plain(data)
            if data is None or not HAS_FILE.search(data):
                continue
            sender, subject = _headers(data)
            done['examined'] += 1
            opened = ''
            try:
                if packed:
                    fd, opened = tempfile.mkstemp(prefix='.mail-', dir=SAMPLES)
                    with os.fdopen(fd, 'wb') as f:
                        f.write(data)
                row = examine(opened or path, 'message.eml', 'mail', 'to %s, from %s' % (box, sender or 'an unnamed sender'), '', outside='found',
                              label=subject or '(no subject)', keep='found')
            except (Fail, OSError):
                continue
            finally:
                if opened and os.path.exists(opened):
                    os.remove(opened)
            if row['VERDICT'] == 'none':
                continue
            done['found'] += 1
            if row['VERDICT'] == 'dangerous' and row.get('NEW') == 'yes':
                try:
                    _tell_mail(row, box, sender, subject)
                except Exception:
                    pass
        day = time.strftime('%Y-%m-%d', time.localtime(start))
        with db:
            _set(db, 'mail_last', upto)
            db.execute('INSERT INTO mail_days (day, messages, examined, found) VALUES (?,?,?,?) ON CONFLICT(day) DO UPDATE SET '
                       'messages = messages + excluded.messages, examined = examined + excluded.examined, found = found + excluded.found',
                       (day, done['messages'], done['examined'], done['found']))
            tidy(db)
        return {'ok': '%(messages)d new, %(examined)d with an attachment examined, %(found)d to look at' % done, **done}
    finally:
        db.close()
        lock.close()


# ------------------------------------------------------------------ what PCs' antivirus found, by fingerprint

def note_pc(shas, threat=''):
    """The SHA-256 of files a PC's antivirus flagged (hcp_antivirus). The file itself stays on the PC:
    only its fingerprint is known here, and the outside lists are asked about it at the next look."""
    db = connect()
    try:
        with db:
            for sha in list(shas)[:20]:
                if re.fullmatch(r'[0-9a-f]{64}', str(sha)):
                    db.execute('INSERT OR IGNORE INTO pc_hashes (sha256, threat, first) VALUES (?, ?, ?)', (sha, _text(threat, 120), int(time.time())))
    finally:
        db.close()


def _pc_one(db, sha, threat, first, asked, said):
    try:
        said = json.loads(said or '{}')
    except ValueError:
        said = {}
    here = db.execute('SELECT verdict, name, source FROM files WHERE sha256 = ?', (sha,)).fetchone()
    return {'SHA256': sha, 'THREAT': threat, 'FIRST': first, 'ASKED': asked, 'OUTSIDE': said,
            'HERE': {'VERDICT': here[0], 'NAME': here[1], 'FROM': SOURCES.get(here[2], here[2])} if here else None}


def pc_said(shas):
    """{sha: what is known of it}: the outside lists' answers, and whether the same file passed through the sandbox."""
    db = connect()
    try:
        out = {}
        for sha in list(shas)[:400]:
            r = db.execute('SELECT sha256, threat, first, asked, said FROM pc_hashes WHERE sha256 = ?', (sha,)).fetchone()
            if r:
                out[sha] = _pc_one(db, *r)
        return out
    finally:
        db.close()


def _pc_list(db):
    return [_pc_one(db, *r) for r in db.execute('SELECT sha256, threat, first, asked, said FROM pc_hashes ORDER BY first DESC LIMIT 50')]


def pc_run(most=3):
    """Asks the outside lists about fingerprints not asked yet, and once a day for a week about those
    nobody knew (a new file is often unknown on its first day). A few each look, to stay inside a free key's allowance."""
    if not any(_key(k) for k in KEYS):
        return {'ok': 'no outside list has a key', 'asked': 0}
    db = connect()
    try:
        now = int(time.time())
        rows = db.execute('SELECT sha256, said, asked FROM pc_hashes WHERE asked = 0 OR (asked < ? AND first > ?) ORDER BY asked LIMIT 40', (now - 86400, now - 7 * 86400)).fetchall()
        n = 0
        for sha, said, asked in rows:
            try:
                known = any(v.get('KNOWN') == 'yes' for v in json.loads(said or '{}').values())
            except ValueError:
                known = False
            if asked and known:
                continue
            if n >= most:
                break
            answer = ask_outside(sha)
            n += 1
            with db:
                db.execute('UPDATE pc_hashes SET asked = ?, said = ? WHERE sha256 = ?', (now, json.dumps(answer), sha))
        return {'ok': '%d asked' % n, 'asked': n}
    finally:
        db.close()


# ------------------------------------------------------------------ the websites, watched

WEBROOTS = ('/home/*/web/*/public_html', '/home/*/web/*/public_shtml')
WEB_SKIP = ('node_modules', '.git', '.svn', 'cache', '.cache', '.well-known')
WEB_UPLOADS = ('uploads', 'upload', 'uploaded', 'userfiles', 'user_files', 'avatars')     # wherever they are
WEB_UPLOADS_TOP = ('files', 'tmp', 'temp', 'documents', 'images')                         # only at the top of a site
WEB_CODE = ('wp-includes', 'wp-admin', 'vendor', 'node_modules', 'plugins', 'themes', 'modules', 'core', 'libraries', 'apps', 'app', 'lib', 'src')   # a site's own code: never an uploads folder
WEB_PHP = ('php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phps', 'inc')
WEB_QUIET = ('jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'avif', 'mp3', 'mp4', 'webm', 'ogg', 'wav', 'mov', 'woff', 'woff2', 'ttf', 'otf', 'eot')
WEB_ALWAYS = ('exe', 'dll', 'scr', 'com', 'msi', 'lnk', 'hta', 'vbs', 'vbe', 'jse', 'wsf', 'ps1', 'bat', 'cmd', 'jar', 'apk', 'iso', 'img', 'vhd', 'zip', 'rar', '7z', 'gz', 'tgz', 'cab',
              'doc', 'docm', 'docx', 'xls', 'xlsm', 'xlsx', 'xlsb', 'ppt', 'pptm', 'pptx', 'rtf', 'pdf', 'chm', 'xll')
WEB_PAGES = ('html', 'htm', 'shtml', 'svg', '')
WEB_BUDGET = 60
WEB_READ = 2 * 1024 * 1024
PHP_HINT = re.compile(rb'(?i)\b(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*@?[^;()]{0,60}(?:base64_decode|gzinflate|gzuncompress|str_rot13|strrev|hex2bin|\$_(?:GET|POST|REQUEST|COOKIE|SERVER))'
                      rb'|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(|FilesMan|IndoXploit|AnonymousFox|move_uploaded_file\s*\(\s*\$_FILES')
IN_UPLOADS = {'CODE': 'web-script-in-uploads', 'SCORE': 40, 'IN': '',
              'TEXT': 'It is a PHP script in a folder meant for uploaded files: a site has no reason to keep code there, and it runs when someone opens its address.'}


def _web_status(db):
    since = time.strftime('%Y-%m-%d', time.localtime(time.time() - 30 * 86400))
    f, e, n = db.execute('SELECT COALESCE(SUM(files), 0), COALESCE(SUM(examined), 0), COALESCE(SUM(found), 0) FROM web_days WHERE day >= ?', (since,)).fetchone()
    return {'ON': 'yes' if _get(db, 'web') == 'yes' else 'no', 'SINCE': int(_get(db, 'web_since', '0') or 0), 'LAST': int(_get(db, 'web_last', '0') or 0),
            'FILES': f, 'EXAMINED': e, 'FOUND': n, 'SITES': sum(len(glob.glob(r)) for r in WEBROOTS[:1])}


def set_web(on, actor=''):
    """Switches the watch on the websites' files on or off. Switched on, it starts with what appears from now."""
    if on not in ('on', 'off'):
        raise Fail(sec.E_ARGS, 'on or off')
    db = connect()
    try:
        now = int(time.time())
        with db:
            was = _get(db, 'web') == 'yes'
            _set(db, 'web', 'yes' if on == 'on' else 'no')
            if on == 'on' and not was:
                _set(db, 'web_since', now)
                _set(db, 'web_last', now)
        if was != (on == 'on'):
            _event('sandbox-web', 'the sandbox %s the websites for new files' % ('now watches' if on == 'on' else 'no longer watches'), 'sandbox-web:%d' % now, actor)
        return {'ok': 'The websites are watched from now on: new files that matter are examined and reported. No file of a site is changed or deleted.'
                if on == 'on' else 'The websites are no longer watched.'}
    finally:
        db.close()


def _web_wants(rel, path, size):
    """Whether a new file of a site is worth examining, and what its place adds: (yes, findings).
    Decided from its name, its place and a plain search of its bytes: nothing is parsed here."""
    parts = rel.lower().split('/')
    ext = parts[-1].rsplit('.', 1)[1] if '.' in parts[-1] else ''
    folders = parts[:-1]
    uploads = False
    for i, p in enumerate(folders):
        if p in WEB_CODE:
            break
        # (Drupal keeps uploads in sites/NAME/files)
        if p in WEB_UPLOADS or (i == 0 and p in WEB_UPLOADS_TOP) or (i == 2 and p == 'files' and folders[0] == 'sites'):
            uploads = True
            break
    if ext in WEB_ALWAYS:
        return True, []
    head = b''
    if ext in WEB_PHP or ext in WEB_QUIET or (uploads and ext in WEB_PAGES) or '.php' in parts[-1]:
        try:
            with open(path, 'rb') as f:
                head = f.read(WEB_READ)
        except OSError:
            return False, []
    if ext in WEB_PHP or ('.php' in parts[-1] and b'<?' in head):
        if uploads and b'<?' in head and not (parts[-1] == 'index.php' and size < 200):
            return True, [IN_UPLOADS]              # (a tiny index.php there is the usual "nothing to see" stub)
        return bool(PHP_HINT.search(head)), []
    if ext in WEB_QUIET:
        return b'<?php' in head, []
    if uploads and ext in WEB_PAGES:
        return (b'<?php' in head or ext in ('html', 'htm', 'shtml', 'svg') or b'<script' in head.lower() or b'<form' in head.lower()), []
    return uploads and ext not in ('css', 'map', 'json', 'md', 'log', 'csv', 'po', 'mo', 'pot', 'scss', 'less', 'lock', 'yml', 'yaml'), []


def _new_web(since):
    """Files of the sites that appeared or changed after SINCE: [(changed, path, site, account, relative path, size)]."""
    found = []
    for pattern in WEBROOTS:
        for root in glob.glob(pattern):
            p = root.split('/')
            account, site = p[-4], p[-2]
            for d, dirs, files in os.walk(root):
                dirs[:] = [x for x in dirs if x.lower() not in WEB_SKIP]
                for name in files:
                    path = os.path.join(d, name)
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if st.st_ctime >= since and os.path.isfile(path) and not os.path.islink(path):
                        found.append((st.st_ctime, path, site, account, os.path.relpath(path, root), st.st_size))
    return sorted(found)


def _tell_web(row, site, account, rel):
    """Emails the server's owner that something dangerous appeared on a website. (Replaced in tests.)"""
    import hcp_vault as vault
    import hcp_mailtheme as mt
    title = 'Dangerous file on %s' % site
    first = 'A file that appeared on the website %s is dangerous.' % site
    facts = [('Website', site), ('Account', account), ('File', rel)]
    why = [r['TEXT'] + (' (in %s)' % r['IN'] if r['IN'] else '') for r in row['REASONS'][:4]]
    last = ('The sandbox only reports: the file is still on the site. If nobody you know put it there, the site may be broken into: '
            'remove the file, change the passwords of the site and its account, and update the site.')
    blocks = [mt.text(first), mt.facts(facts), mt.text('What was found:'), mt.facts([(str(i + 1), w) for i, w in enumerate(why)]), mt.text(last)]
    lines = [first] + ['%s: %s' % f for f in facts] + ['What was found:'] + ['  ' + w for w in why] + [last]
    url = _dashboard(row['SHA256'])
    if url:
        blocks.append(mt.button('See it in the dashboard', url))
        lines.append(url)
    sender, to = 'noreply@' + socket.gethostname(), vault.owner_email()
    if not to:
        return
    msg = mt.mime(sender, to, title, '\n\n'.join(lines), mt.page(title, blocks), sender_name='Security').as_bytes()
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender, to], input=msg, timeout=60, check=False)


def web_run():
    """One look at the files that appeared on the websites since the last one. What it did."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    lock = open(os.path.join(STATE, 'web.lock'), 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return {'ok': 'the last look is still at work'}
    db = connect()
    try:
        if _get(db, 'web') != 'yes':
            return {'ok': 'the watch on the websites is off'}
        start = int(time.time())
        last = int(_get(db, 'web_last', '0') or 0) or start
        done = {'files': 0, 'examined': 0, 'found': 0}
        upto = start
        # (two minutes back, for a file that was still being written; never back before the watch was switched on)
        for changed, path, site, account, rel, size in _new_web(max(last - 120, int(_get(db, 'web_since', '0') or 0))):
            if time.time() - start > WEB_BUDGET:
                upto = int(changed)
                break
            stamp = '%d:%d' % (int(changed), size)
            seen = db.execute('SELECT stamp FROM web_seen WHERE path = ?', (path,)).fetchone()
            if seen and seen[0] == stamp:
                continue
            with db:
                db.execute('INSERT INTO web_seen (path, stamp, at) VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE SET stamp = excluded.stamp, at = excluded.at', (path, stamp, start))
            done['files'] += 1
            if size == 0 or size > MAX_FILE:
                continue
            wants, extra = _web_wants(rel, path, size)
            if not wants:
                continue
            done['examined'] += 1
            try:
                row = examine(path, os.path.basename(path), 'web', '%s: /%s (account %s)' % (site, rel, account), '', outside='found', keep='found', extra=extra)
            except (Fail, OSError):
                continue
            if row['VERDICT'] == 'none':
                continue
            done['found'] += 1
            if row['VERDICT'] == 'dangerous' and row.get('NEW') == 'yes':
                try:
                    _tell_web(row, site, account, rel)
                except Exception:
                    pass
        day = time.strftime('%Y-%m-%d', time.localtime(start))
        with db:
            _set(db, 'web_last', upto)
            db.execute('INSERT INTO web_days (day, files, examined, found) VALUES (?,?,?,?) ON CONFLICT(day) DO UPDATE SET '
                       'files = files + excluded.files, examined = examined + excluded.examined, found = found + excluded.found',
                       (day, done['files'], done['examined'], done['found']))
        return {'ok': '%(files)d new or changed, %(examined)d examined, %(found)d to look at' % done, **done}
    finally:
        db.close()
        lock.close()
