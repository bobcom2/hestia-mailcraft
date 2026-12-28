"""The server's logs in one place, to search them (/var/lib/hestia-logs/logs.db).

The logs of the websites, the mail server, the panel, the system and the security programs lie in well over a
hundred files, each kept for its own time. Every minute (hestia-logs.timer) what was added to them is read,
from where it stopped the time before and across log rotation, and put into compressed blocks. There is no
index: a search unpacks the blocks of the chosen time and looks through them, which takes a second or so for
a day and keeps the disk and the memory free.

What looks like a password, a key or a token is blanked before a line is stored (blank()). That is done by
its form, so it is a help and no promise: a program that writes a secret in a way of its own is not noticed.
Not read at all: what the traps caught (whole passwords), the databases' logs (they hold people's data), and
the audit log (whole command lines).

A saved search can tell the administrator when a new line fits it: with its name and how many, never with
the lines themselves."""
import fcntl
import glob
import heapq
import json
import os
import re
import sqlite3
import stat
import time
import zlib
from functools import lru_cache

try:
    from compression import zstd
except ImportError:
    zstd = None

HESTIA = '/usr/local/hestia'
HOME = '/var/lib/hestia-logs'
CONF = os.path.join(HESTIA, 'conf', 'logs.conf')
BLOCK = 1024 * 1024         # a block, unpacked
STEP = 8 * 1024 * 1024      # of a file at once
LINE = 4000                 # of a line
RUN = 50                    # seconds a run may take; the rest comes the next time
LOOK = 8                    # seconds a search may take
MIN_FREE = 5 * 1024 ** 3    # below that nothing is added
KEEP, MOST = 30, 2048       # days, MB: unless set otherwise
TELL_GAP = 3600
MAX_SAVED = 30
LEVELS = ('', 'warning', 'error')

SOURCES = {     # name: (what the page calls it, files)
    'web': ('Websites', ('/var/log/nginx/domains/*.log', '/var/log/apache2/domains/*.log', '/var/log/nginx/error.log', '/var/log/apache2/error.log')),
    'mail': ('Mail', ('/var/log/exim4/mainlog', '/var/log/exim4/rejectlog', '/var/log/exim4/paniclog', '/var/log/dovecot.log', '/var/log/mail.log',
                      '/var/log/jmap-proxy/auth.log', '/var/log/roundcube/*.log')),
    'panel': ('Panel', tuple('/var/log/hestia/%s.log' % n for n in ('nginx-access', 'nginx-error', 'system', 'auth', 'error', 'backup', 'activity')) + ('/var/log/hestia-mail-shares.log',)),
    'signin': ('SSH and sudo', ('/var/log/auth.log',)),
    'security': ('Security', ('/var/log/crowdsec.log', '/var/log/crowdsec_api.log', '/var/log/fail2ban.log')),
    'system': ('System', ('/var/log/syslog', '/var/log/kern.log', '/var/log/dpkg.log')),
}
# never stored: the databases' lines in the system log, and what searching here writes itself (a saved search
# would find its own words)
SKIP = re.compile(r'\bpgbouncer\[|\bpostgres(?:ql)?\[|\bmysqld?\[|\bmariadbd?\[|v-(?:list|change)-sys-logs|[?&]view=logs\b|action=logs-')


class Fail(Exception):
    pass


# --- settings ---------------------------------------------------------------------------------

def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            c = dict(re.findall(r"^([A-Z]+)='([^'\n]*)'$", f.read(), re.M))
    except OSError:
        c = {}
    num = lambda k, d: int(c[k]) if c.get(k, '').isdigit() else d
    return {'ON': 'yes' if c.get('ON') == 'yes' else 'no', 'KEEP': num('KEEP', KEEP), 'MOST': num('MOST', MOST)}


def save_conf(**new):
    c = dict(conf(), **new)
    if not 1 <= int(c['KEEP']) <= 400 or not 100 <= int(c['MOST']) <= 100000:
        raise Fail('keep 1 to 400 days, in 100 to 100000 MB')
    with open(os.open(CONF + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in sorted(c.items())))
    os.replace(CONF + '.new', CONF)


def connect():
    path = os.path.join(HOME, 'logs.db')
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    new = not os.path.exists(path)
    db = sqlite3.connect(path, timeout=30)
    if new:
        os.chmod(path, 0o600)
        db.execute('PRAGMA auto_vacuum = INCREMENTAL')
        db.execute('VACUUM')
        db.execute('PRAGMA journal_mode = WAL')
    db.executescript('''
        CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY, path TEXT UNIQUE, source TEXT, label TEXT, inode INTEGER, offset INTEGER, ts INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS blocks (id INTEGER PRIMARY KEY, source TEXT, first INTEGER, last INTEGER, lines INTEGER, raw INTEGER, size INTEGER, full INTEGER DEFAULT 0, data BLOB);
        CREATE INDEX IF NOT EXISTS blocks_last ON blocks (last);
        CREATE INDEX IF NOT EXISTS blocks_open ON blocks (source, full);
        CREATE TABLE IF NOT EXISTS saved (id INTEGER PRIMARY KEY, name TEXT UNIQUE, query TEXT, tell INTEGER DEFAULT 0, made INTEGER, actor TEXT DEFAULT '',
            waiting INTEGER DEFAULT 0, told INTEGER DEFAULT 0, hit INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS marks (name TEXT PRIMARY KEY, value TEXT);
    ''')
    return db


# --- a line -----------------------------------------------------------------------------------

MONTHS = {m: i + 1 for i, m in enumerate('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split())}
R_ISO = re.compile(r'^(?:time=")?(\d{4})[-/](\d\d)[-/](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?')
R_WEB = re.compile(r'\[(\d\d)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})\]')
R_APACHE = re.compile(r'^\[\w{3} (\w{3}) +(\d+) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{4})\]')
R_OLD = re.compile(r'^(\w{3}) +(\d+) (\d\d):(\d\d):(\d\d) ')


@lru_cache(4096)
def _minute(y, mo, d, h, mi, zone):
    """Seconds since 1970 of a minute; ZONE '' is the server's own time."""
    if zone:
        import calendar
        off = 0 if zone == 'Z' else (1 if zone[0] == '+' else -1) * (int(zone[1:3]) * 3600 + int(zone[-2:]) * 60)
        return calendar.timegm((y, mo, d, h, mi, 0)) - off
    return int(time.mktime((y, mo, d, h, mi, 0, 0, 0, -1)))


def when(line, now):
    """The time a line says, 0 when it says none."""
    try:
        m = R_ISO.match(line)
        if m:
            return _minute(*map(int, m.groups()[:5]), m[7] or '') + int(m[6])
        m = R_WEB.search(line, 0, 400)
        if m:
            return _minute(int(m[3]), MONTHS[m[2]], int(m[1]), int(m[4]), int(m[5]), m[7]) + int(m[6])
        m = R_APACHE.match(line)
        if m:
            return _minute(int(m[6]), MONTHS[m[1]], int(m[2]), int(m[3]), int(m[4]), '') + int(m[5])
        m = R_OLD.match(line)
        if m:       # (no year: this one, or the last when that would be in the future)
            y = time.localtime(now).tm_year
            ts = _minute(y, MONTHS[m[1]], int(m[2]), int(m[3]), int(m[4]), '') + int(m[5])
            return ts if ts <= now + 86400 else _minute(y - 1, MONTHS[m[1]], int(m[2]), int(m[3]), int(m[4]), '') + int(m[5])
    except (KeyError, ValueError, OverflowError):
        pass
    return 0


R_STATUS = re.compile(r'\] "[^"]*" (\d{3}) ')
R_ERROR = re.compile(r'\b(?:error|fatal|panic|critical|crit|emerg|exception|traceback)\b', re.I)
R_WARN = re.compile(r'\b(?:warn|warning|fail|failed|failure|denied|refused|rejected|invalid)\b', re.I)


def level(line):
    m = R_STATUS.search(line)
    if m:
        return 2 if m[1] >= '500' else 1 if m[1] >= '400' else 0
    return 2 if R_ERROR.search(line) else 1 if R_WARN.search(line) else 0


GONE = '[hidden]'
SECRET = r'(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential)s?'
R_HINT = re.compile(r'pass|pwd|bearer|basic|secret|token|key|credential|auth|cookie|sess|sig|otp|code|eyJ|reset|verify|confirm|invite|magic|://[^/\s]*@', re.I)
BLANK = (
    # in an address: ?token=..., &code=...
    (re.compile(r'([?&;](?:[\w.-]*%s|(?:[\w-]*_)?(?:key|code|otp|sig|signature|auth|session|sessionid|sid|state|jwt|ticket|hash))=)[^&\s"\'<>;]+' % SECRET, re.I), r'\1' + GONE),
    # password=..., "token": "...", secret: ...
    (re.compile(r'(\b[\w-]*%s["\']?\s*(?:=|:)\s*)("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s,;&"\']+)' % SECRET, re.I), r'\1' + GONE),
    (re.compile(r'(\b(?:authorization|proxy-authorization|cookie|set-cookie)["\']?\s*[:=]\s*)[^"\'\r\n]+', re.I), r'\1' + GONE),
    (re.compile(r'\b(bearer|basic)\s+[A-Za-z0-9+/_.~=-]{12,}', re.I), r'\1 ' + GONE),
    (re.compile(r'\beyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?'), GONE),
    (re.compile(r'(://[^/\s:@]+:)[^/\s@]+@'), r'\1' + GONE + '@'),
    # /reset/<a long word>
    (re.compile(r'(/(?:reset|reset-password|verify|confirm|activate|invite|magic|token|unsubscribe)[\w-]*/)[\w.~=-]{12,}', re.I), r'\1' + GONE),
    # a command run with sudo whose name says it is about a secret: its name only
    (re.compile(r'(COMMAND=\S*(?:pass|secret|token|key|2fa|otp|mfa)\S*)\s.*', re.I), r'\1 ' + GONE),
    (re.compile(r'(\s(?:-p|--password|--token|--secret)[= ])\S+'), r'\1' + GONE),
)


def blank(line):
    """LINE without what looks like a secret."""
    if R_HINT.search(line):
        for rx, to in BLANK:
            line = rx.sub(to, line)
    return line


# --- reading ----------------------------------------------------------------------------------

def _files():
    for source, (_, pats) in SOURCES.items():
        for pat in pats:
            for path in sorted(glob.glob(pat)) if '*' in pat else [pat]:
                name = os.path.basename(path)
                yield path, source, re.sub(r'(\.error)?\.log$', '', name) if '/domains/' in path else name


def _stat(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st if stat.S_ISREG(st.st_mode) else None


def _piece(path, inode, offset):
    """The next lines of PATH, a file that is turned over to PATH.1: (lines, inode, offset, more to come)."""
    now, old = _stat(path), _stat(path + '.1')
    if inode is None:       # (the first time: a week or so of history from the last file)
        inode, offset = (old.st_ino, 0) if old else (now.st_ino, 0) if now else (None, 0)
    if now and now.st_ino == inode:
        at, size = path, now.st_size
        if size < offset:       # (emptied in place)
            offset = 0
    elif old and old.st_ino == inode:
        at, size = path + '.1', old.st_size
    elif now:
        at, inode, offset, size = path, now.st_ino, 0, now.st_size
    else:
        return [], inode, offset, False
    data = b''
    if size > offset:
        try:
            with open(at, 'rb') as f:
                f.seek(offset)
                data = f.read(STEP)
        except OSError:
            return [], inode, offset, False
    cut = data.rfind(b'\n') + 1
    if not cut and len(data) == STEP:      # (one endless line)
        cut = len(data)
    offset += cut
    more = size - offset > 0 and cut > 0
    if at != path and not more and now:     # (the old file is done: on with the new one)
        inode, offset, more = now.st_ino, 0, now.st_size > 0
    return data[:cut].decode('utf-8', 'replace').split('\n')[:-1] if cut else [], inode, offset, more


def _pack(b):
    return b'Z' + zstd.compress(b, 6) if zstd else b'D' + zlib.compress(b, 6)


def _unpack(b):
    b = bytes(b)
    if b[:1] == b'Z':
        if not zstd:
            raise Fail('this Python cannot read the stored blocks')
        return zstd.decompress(b[1:])
    return zlib.decompress(b[1:])


def _store(db, source, rows):
    """ROWS [(ts, level, file id, text)] into the source's open block, and new ones."""
    rows.sort(key=lambda r: r[0])
    open_ = db.execute('SELECT id, first, last, lines, data FROM blocks WHERE source = ? AND full = 0 ORDER BY id DESC LIMIT 1', (source,)).fetchone()
    bid, first, last, n, buf = (open_[0], open_[1], open_[2], open_[3], [_unpack(open_[4])]) if open_ else (None, None, 0, 0, [])
    size = sum(map(len, buf))
    def put(full):
        raw = b''.join(buf)
        z = _pack(raw)
        db.execute('INSERT OR REPLACE INTO blocks (id, source, first, last, lines, raw, size, full, data) VALUES (?,?,?,?,?,?,?,?,?)', (bid, source, first, last, n, len(raw), len(z), full, z))
    for ts, lv, fid, text in rows:
        b = ('%d %d %d %s\n' % (ts, lv, fid, text)).encode('utf-8', 'replace')
        # (a block of a short time is found faster: a new one also when the old is from before)
        if buf and (size + len(b) > BLOCK or ts - first > 86400 or first - ts > 86400):
            put(1)
            bid, first, last, n, buf, size = None, None, 0, 0, [], 0
        buf.append(b)
        size += len(b)
        n += 1
        first, last = ts if first is None else min(first, ts), max(last, ts)
    if buf:
        put(0)


def collect(now=None, say=lambda t: None, tell=None):
    """What was added to the logs since the last time. Returns the number of lines."""
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(os.path.join(HOME, 'lock'), 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0
        return _collect(int(now or time.time()), say, tell or _tell)


def _collect(now, say, tell):
    began, c, total = time.time(), conf(), 0
    db = connect()
    try:
        s = os.statvfs(HOME)
        if s.f_bavail * s.f_frsize < MIN_FREE:
            _mark(db, 'stopped', 'The disk has less than %d GB free, so nothing is added.' % (MIN_FREE // 1024 ** 3))
            _tidy(db, c, now)
            return 0
        watch = [(i, parse(json.loads(q))) for i, q in db.execute('SELECT id, query FROM saved WHERE tell = 1')]
        first, hits, behind = db.execute('SELECT 1 FROM blocks LIMIT 1').fetchone() is None, {}, False
        have = {r[0]: r[1:] for r in db.execute('SELECT path, id, inode, offset, ts FROM files')}
        waiting = {}
        def flush():
            for source, rows in waiting.items():
                if rows:
                    _store(db, source, rows)
            waiting.clear()
            db.commit()
        held = 0
        for path, source, label in _files():
            fid, inode, offset, ts = have.get(path, (None, None, 0, 0))
            if fid is None and not _stat(path):
                continue
            if fid is None:
                fid = db.execute('INSERT INTO files (path, source, label, inode, offset) VALUES (?,?,?,NULL,0)', (path, source, label)).lastrowid
            more = True
            while more:
                if time.time() - began > RUN:
                    behind = True
                    break
                lines, inode, offset, more = _piece(path, inode, offset)
                for line in lines:
                    line = line[:LINE].rstrip('\r').replace('\x00', '')
                    if not line.strip() or SKIP.search(line):
                        continue
                    ts = when(line, now) or ts or now
                    if ts > now + 86400:
                        ts = now
                    if ts < now - c['KEEP'] * 86400:
                        continue
                    line = blank(line)
                    lv = level(line)
                    waiting.setdefault(source, []).append((ts, lv, fid, line))
                    held += len(line) + 100
                    total += 1
                    if not first:       # (not about the history)
                        for i, q in watch:
                            if fits(q, source, label, lv, line.lower()):
                                hits[i] = hits.get(i, 0) + 1
                db.execute('UPDATE files SET inode = ?, offset = ?, ts = ? WHERE id = ?', (inode, offset, ts, fid))
                if held > 4 * STEP:     # (never more than that in memory)
                    flush()
                    held = 0
        flush()
        for i, n in hits.items():
            db.execute('UPDATE saved SET waiting = waiting + ?, hit = ? WHERE id = ?', (n, now, i))
        _mark(db, 'stopped', '')
        _mark(db, 'behind', 'yes' if behind else '')
        _mark(db, 'at', now)
        _tidy(db, c, now)
        db.commit()
        due = db.execute('SELECT id, name, waiting FROM saved WHERE tell = 1 AND waiting > 0 AND told <= ?', (now - TELL_GAP,)).fetchall()
        if due:
            db.executemany('UPDATE saved SET waiting = 0, told = ? WHERE id = ?', [(now, d[0]) for d in due])
            db.commit()
            tell([(name, n) for _, name, n in due])
        say('%d lines in %.1f s' % (total, time.time() - began))
        return total
    finally:
        db.close()


def _mark(db, name, value=None):
    if value is None:
        r = db.execute('SELECT value FROM marks WHERE name = ?', (name,)).fetchone()
        return r[0] if r else ''
    db.execute('INSERT OR REPLACE INTO marks VALUES (?, ?)', (name, str(value)))


def _tidy(db, c, now):
    """Out with what is older than it is kept, and with the oldest when it takes too much room."""
    db.execute('DELETE FROM blocks WHERE last < ?', (now - c['KEEP'] * 86400,))
    over = (db.execute('SELECT SUM(size) FROM blocks').fetchone()[0] or 0) - c['MOST'] * 1024 * 1024
    while over > 0:
        r = db.execute('SELECT id, size FROM blocks ORDER BY last LIMIT 1').fetchone()
        db.execute('DELETE FROM blocks WHERE id = ?', (r[0],))
        over -= r[1]
    db.commit()
    db.execute('PRAGMA incremental_vacuum').fetchall()


def tidy():
    """The settings changed: what is now too old or too much goes at once."""
    db = connect()
    try:
        _tidy(db, conf(), int(time.time()))
    finally:
        db.close()


def clear():
    """Everything collected goes; the log files stay, and are not read from their start again."""
    db = connect()
    try:
        db.execute('DELETE FROM blocks')
        db.commit()
        db.execute('PRAGMA incremental_vacuum').fetchall()
        db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchall()
    finally:
        db.close()


def _tell(found):
    import html
    import socket
    import hcp_lookalike as la
    root, host = la._root_user(), socket.gethostname()
    lines = ['%s: %d new line%s' % (name, n, '' if n == 1 else 's') for name, n in found]
    try:
        to = la._contact(root)
        if to:
            la._send(to, 'A saved log search found something on %s' % host, 'New lines fit what you asked to be told about:\n\n%s\n\nOpen BezearOps, Server logs, to read them.' % '\n'.join(lines))
    except Exception:
        pass
    try:
        la._notify(root, 'A saved log search found something', '<p>%s</p>' % '<br>'.join(html.escape(t) for t in lines))
    except Exception:
        pass


# --- searching --------------------------------------------------------------------------------

def words(text):
    """What to look for in TEXT: ([every one of these], [none of these]). "In quotes" is one, -word is not to be there."""
    yes, no = [], []
    for minus, quoted, plain in re.findall(r'(-?)(?:"([^"]+)"|([^\s"]+))', text):
        w = (quoted or plain).lower()
        if w and not (minus and not w.strip('-')):
            (no if minus else yes).append(w)
    return yes, no


def parse(q):
    """A question {words, source, file, level, from, to} checked, ready for fits()."""
    text = str(q.get('words') or '').strip()
    if len(text) > 300 or re.search(r'[\x00-\x1f]', text):
        raise Fail('at most 300 characters, on one line')
    source, file, lv = str(q.get('source') or ''), str(q.get('file') or ''), str(q.get('level') or '')
    if source and source not in SOURCES:
        raise Fail('no such kind of log')
    if lv not in LEVELS:
        raise Fail('the level is warning or error')
    if not re.fullmatch(r'[\w.@-]{0,253}', file):
        raise Fail('no such log')
    yes, no = words(text)
    return {'yes': yes, 'no': no, 'source': source, 'file': file.lower(), 'level': LEVELS.index(lv)}


def fits(q, source, label, lv, low):
    return (not q['source'] or q['source'] == source) and (not q['file'] or q['file'] == label.lower()) and lv >= q['level'] \
        and all(w in low for w in q['yes']) and not any(w in low for w in q['no'])


def search(q, start, end, limit=200, skip=0, db=None):
    """The newest lines that fit between START and END, and how many there were when. A search that takes
    too long stops, and says how far back it got (BACK)."""
    q, own, db, began = parse(q), db is None, db or connect(), time.time()
    limit, skip = max(1, min(int(limit), 1000)), max(0, min(int(skip), 5000))
    files = {i: (path, source, label) for i, path, source, label in db.execute('SELECT id, path, source, label FROM files')}
    ok = {i for i, (_, s, l) in files.items() if (not q['source'] or s == q['source']) and (not q['file'] or l.lower() == q['file'])}
    yes, no = [w.encode() for w in q['yes']], [w.encode() for w in q['no']]
    step = next(s for s in (60, 300, 900, 3600, 10800, 21600, 86400, 604800) if (end - start) / s <= 100 or s == 604800)
    bars, newest, total, read, back, seq = {}, [], 0, 0, 0, 0
    try:
        ids = db.execute('SELECT id, last FROM blocks WHERE last >= ? AND first <= ?' + (' AND source = ?' if q['source'] else '') + ' ORDER BY last DESC',
                         (start, end) + ((q['source'],) if q['source'] else ())).fetchall()
        for bid, last in ids:
            if time.time() - began > LOOK:
                back = min(last, end)
                break
            r = db.execute('SELECT data, raw FROM blocks WHERE id = ?', (bid,)).fetchone()
            if not r:       # (tidied away meanwhile)
                continue
            data = _unpack(r[0])
            read += r[1]
            low = data.lower()
            if any(w not in low for w in yes):
                continue
            rare = min(yes, key=low.count) if yes else b''
            at = 0
            while at < len(data):
                if rare:
                    hit = low.find(rare, at)
                    if hit < 0:
                        break
                    a = low.rfind(b'\n', 0, hit) + 1
                else:
                    a = at
                b = data.find(b'\n', max(a, at))
                at = b + 1
                t, lv, fid, _ = data[a:a + 40].split(b' ', 3)
                t = int(t)
                if not start <= t <= end or int(lv) < q['level'] or int(fid) not in ok:
                    continue
                if yes or no:
                    text = low[a + len(b'%d ' % t) + len(lv) + len(fid) + 2:b]
                    if any(w not in text for w in yes) or any(w in text for w in no):
                        continue
                total += 1
                k = t // step * step
                bars[k] = bars.get(k, 0) + 1
                seq += 1
                if len(newest) < limit + skip:
                    heapq.heappush(newest, (t, -seq, data[a:b]))
                elif t > newest[0][0]:
                    heapq.heapreplace(newest, (t, -seq, data[a:b]))
    finally:
        if own:
            db.close()
    out = []
    for t, _, b in sorted(newest, key=lambda r: (-r[0], r[1]))[skip:]:
        _, lv, fid, text = b.decode('utf-8', 'replace').split(' ', 3)
        path, source, label = files[int(fid)]
        out.append({'TS': t, 'LEVEL': LEVELS[int(lv)], 'SOURCE': source, 'LOG': label, 'PATH': path, 'TEXT': text})
    return {'LINES': out, 'TOTAL': total, 'BARS': [{'TS': k, 'N': n} for k, n in sorted(bars.items())], 'STEP': step, 'FROM': start, 'TO': end,
            'BACK': back, 'READ': read, 'TOOK': round(time.time() - began, 1), 'WORDS': q['yes']}


def status(db=None):
    own, db = db is None, db or connect()
    try:
        n = db.execute('SELECT SUM(lines), SUM(raw), SUM(size), MIN(first) FROM blocks').fetchone()
        logs = {}
        for source, label in db.execute('SELECT DISTINCT source, label FROM files ORDER BY label'):
            logs.setdefault(source, []).append(label)
        at = _mark(db, 'at')
        return dict(conf(), COUNT=n[0] or 0, RAW=n[1] or 0, SIZE=n[2] or 0, SINCE=n[3] or 0, AT=int(at or 0), STOPPED=_mark(db, 'stopped'), BEHIND=_mark(db, 'behind') or 'no',
                    SOURCES=[{'KEY': k, 'NAME': v[0], 'LOGS': logs.get(k, [])} for k, v in SOURCES.items()],
                    SAVED=[{'ID': i, 'NAME': name, 'QUERY': json.loads(q), 'TELL': 'yes' if t else 'no', 'HIT': hit} for i, name, q, t, hit in
                           db.execute('SELECT id, name, query, tell, hit FROM saved ORDER BY name COLLATE NOCASE')])
    finally:
        if own:
            db.close()


def keep_search(name, q, tell, actor=''):
    name = ' '.join(str(name).split())
    if not 1 <= len(name) <= 60 or re.search(r'[\x00-\x1f<>]', name):
        raise Fail('give it a name of at most 60 characters')
    p = parse(q)
    if tell and not (p['yes'] or p['level']):
        raise Fail('to be told, it needs a word to look for or a level')
    db = connect()
    try:
        if not db.execute('SELECT 1 FROM saved WHERE name = ?', (name,)).fetchone() and db.execute('SELECT COUNT(*) FROM saved').fetchone()[0] >= MAX_SAVED:
            raise Fail('there are %d saved searches already: delete one first' % MAX_SAVED)
        clean = {k: str(q[k]) for k in ('words', 'source', 'file', 'level') if q.get(k)}
        db.execute('INSERT INTO saved (name, query, tell, made, actor) VALUES (?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET query = excluded.query, tell = excluded.tell, waiting = 0',
                   (name, json.dumps(clean), 1 if tell else 0, int(time.time()), actor))
        db.commit()
    finally:
        db.close()


def drop_search(sid):
    db = connect()
    try:
        if not db.execute('DELETE FROM saved WHERE id = ?', (int(sid),)).rowcount:
            raise Fail('no such saved search')
        db.commit()
    finally:
        db.close()
