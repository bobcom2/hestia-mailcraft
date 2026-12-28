"""One security event log for the whole server (/var/lib/hestia-events/events.db): every sign-in
and failed sign-in, wherever it happened, with the visitor's own address, and what was done
about it. Kept 400 days.

Read from (each from where it stopped the time before, across log rotation):
  panel       Hestia's log/auth.log (failures) and each account's auth.log (sign-ins, browser)
  mailcraft   /var/log/jmap-proxy/auth.log: sign-ins (/login), failures, admin mailbox SSO
  roundcube   /var/log/roundcube/userlogins.log (log_logins, turned on by reapply.py)
  imap, pop3  /var/log/dovecot.log: mail apps (127.0.0.1 is the webmail, logged above instead)
  smtp        /var/log/exim4/mainlog: sending mail with a password, and failures
  action      Hestia's log/activity.log (what was done in the panel, BezearOps' actions too)
  response    automatic response's incidents (hcp_respond)
  device      device management's events (hcp_mdm)
  restore     restore tests (hcp_restoretest)
  directory   what the directory's sync did, and what was changed in it by hand (hcp_directory)

The same thing again (same source, kind, mailbox or account, and address) within 30 minutes
is one row with a count, so a phone checking mail every minute is one line, not 1,440 a day.
CrowdSec's alerts stay in the security history (hcp_security); list() can add them."""
import calendar
import glob
import json
import os
import re
import sqlite3
import time

import hcp_security as sec

HESTIA = sec.HESTIA
STATE = '/var/lib/hestia-events'
DB = os.path.join(STATE, 'events.db')
KEEP_DAYS = 400
SAME = 30 * 60  # repeats within this are one row

LOGS = {
    'panel': os.path.join(HESTIA, 'log', 'auth.log'),
    'action': os.path.join(HESTIA, 'log', 'activity.log'),
    'mailcraft': '/var/log/jmap-proxy/auth.log',
    'roundcube': '/var/log/roundcube/userlogins.log',
    'dovecot': '/var/log/dovecot.log',
    'exim': '/var/log/exim4/mainlog',
}
KINDS = ('signin', 'signin_failed', 'mailbox_open', 'action', 'response', 'device', 'restore', 'verify', 'mfa', 'hold', 'directory',
         'read',   # read: someone read another's events (the paper trail records it)
         'lookalike')  # lookalike: a name registered that looks like one of the server's domains
LOOPBACK = ('127.0.0.1', '::1', '-', '')


def connect():
    new = not os.path.exists(DB)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, last INTEGER NOT NULL, count INTEGER DEFAULT 1,
            source TEXT NOT NULL, kind TEXT NOT NULL, account TEXT DEFAULT '', mailbox TEXT DEFAULT '',
            actor TEXT DEFAULT '', ip TEXT DEFAULT '', country TEXT DEFAULT '', agent TEXT DEFAULT '',
            detail TEXT DEFAULT '', key TEXT UNIQUE);
        CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
        CREATE INDEX IF NOT EXISTS events_mailbox ON events (mailbox, ts);
        CREATE INDEX IF NOT EXISTS events_account ON events (account, ts);
        CREATE INDEX IF NOT EXISTS events_ip ON events (ip, ts);
        CREATE TABLE IF NOT EXISTS files (name TEXT PRIMARY KEY, inode INTEGER, offset INTEGER);
        CREATE TABLE IF NOT EXISTS marks (name TEXT PRIMARY KEY, value INTEGER);
        CREATE TABLE IF NOT EXISTS filters (user TEXT NOT NULL, name TEXT NOT NULL, query TEXT NOT NULL,
            made INTEGER NOT NULL, PRIMARY KEY (user, name));
    ''')
    # (what was unusual about a mailbox sign-in, as JSON: hcp_places; NULL until it was judged)
    if 'flags' not in {r[1] for r in db.execute('PRAGMA table_info(events)')}:
        db.execute('ALTER TABLE events ADD COLUMN flags TEXT')
    return db


# --- reading logs from where they stopped ---------------------------------------------------

def _new_lines(db, name, path):
    """The lines added to PATH since the last time (and the end of the rotated file, when it was
    rotated in between). The first time: the last rotated file (PATH.1) and the current one."""
    row = db.execute('SELECT inode, offset FROM files WHERE name = ?', (name,)).fetchone()
    try:
        st = os.stat(path)
    except OSError:
        return []
    out = []
    start = 0
    if row is None:
        out += _read(path + '.1', 0)[0]  # (a day or so of history to start with)
    elif row[0] == st.st_ino:
        start = row[1] if row[1] <= st.st_size else 0  # (smaller: truncated, read again)
    else:
        for old in (path + '.1',):  # rotated: finish the old one
            try:
                if os.stat(old).st_ino == row[0]:
                    out += _read(old, row[1])[0]
            except OSError:
                pass
    lines, end = _read(path, start)
    db.execute('INSERT OR REPLACE INTO files VALUES (?, ?, ?)', (name, st.st_ino, end))
    return out + lines


def _read(path, start):
    try:
        with open(path, 'rb') as f:
            f.seek(start)
            data = f.read(64 * 1024 * 1024)  # (64 MB a run at most; the rest the next time)
    except OSError:
        return [], start
    cut = data.rfind(b'\n') + 1  # only whole lines
    return data[:cut].decode('utf-8', 'replace').splitlines(), start + cut


# --- times ------------------------------------------------------------------------------------

def _local(text, fmt):
    try:
        return int(time.mktime(time.strptime(text, fmt)))
    except (ValueError, OverflowError):
        return 0


def _syslog_time(text, now=None):
    """'Dec 13 12:07:40' (no year): this year, or last year when that would be in the future."""
    now = now or time.time()
    year = time.localtime(now).tm_year
    ts = _local('%d %s' % (year, text), '%Y %b %d %H:%M:%S')
    if ts > now + 86400:
        ts = _local('%d %s' % (year - 1, text), '%Y %b %d %H:%M:%S')
    return ts


# --- who owns a mailbox -----------------------------------------------------------------------

_OWNERS = {}


def owners():
    """{mail domain: Hestia account}"""
    if not _OWNERS:
        for conf in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'mail.conf')):
            user = os.path.basename(os.path.dirname(conf))
            try:
                with open(conf, encoding='utf-8', errors='replace') as f:
                    for m in re.finditer(r"^DOMAIN='([^']+)'", f.read(), re.M):
                        _OWNERS[m.group(1).lower()] = user
            except OSError:
                pass
    return _OWNERS


def owner_of(mailbox):
    return owners().get(mailbox.rpartition('@')[2].lower(), '') if '@' in mailbox else ''


# --- adding ---------------------------------------------------------------------------------

_COUNTRY = {}


def _country(ip):
    if ip in LOOPBACK:
        return ''
    if ip not in _COUNTRY:
        try:
            _COUNTRY[ip] = sec.where(ip)[0] or ''
        except Exception:
            _COUNTRY[ip] = ''
    return _COUNTRY[ip]


def add(db, ts, source, kind, account='', mailbox='', actor='', ip='', agent='', detail='', key=None, merge=True):
    """One event. KEY: an event that can be read twice (files that are written over) is added
    once. MERGE: the same again within 30 minutes counts on the row before."""
    if not ts:
        return
    mailbox = (mailbox or '').lower()[:200]
    if mailbox and not account:
        account = owner_of(mailbox)
    if merge and key is None:
        row = db.execute('SELECT id FROM events WHERE source = ? AND kind = ? AND mailbox = ? AND account = ? AND ip = ? '
                         'AND last >= ? AND ts <= ? ORDER BY id DESC LIMIT 1',
                         (source, kind, mailbox, account or '', ip or '', ts - SAME, ts + SAME)).fetchone()
        if row:
            db.execute('UPDATE events SET count = count + 1, last = MAX(last, ?) WHERE id = ?', (ts, row[0]))
            return
    db.execute('INSERT OR IGNORE INTO events (ts, last, source, kind, account, mailbox, actor, ip, country, agent, detail, key) '
               'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
               (ts, ts, source, kind, account or '', mailbox, (actor or '')[:100], ip or '', _country(ip or ''),
                (agent or '')[:300], (detail or '')[:500], key))


# --- the sources ----------------------------------------------------------------------------

def _q(text):
    """A Python repr'd string from the proxy's log ('x' or "x")."""
    if len(text) >= 2 and text[0] in '\'"' and text[-1] == text[0]:
        return text[1:-1]
    return text


R_PANEL = re.compile(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (\S+) (\S+) (successfully logged in|failed to login)')
R_USER_AUTH = re.compile(r"(\w+)='([^']*)'")
R_JMAP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) JMAP (login ok|login failed|admin SSO opened): rip=(\S+) (.*)$")
R_JMAP_FIELD = re.compile(r"(\w+)=('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|\S+)")
R_RC = re.compile(r'^\[([^\]]+)\]: (?:<[^>]*> )?(Successful|Failed) login for (\S+?)(?: \(ID: \d+\))? from (\S+?)(?: in session|$)')
R_DOVE_OK = re.compile(r'^(\w{3} +\d+ \d\d:\d\d:\d\d) (imap|pop3|submission|managesieve)-login: Info: Login: user=<([^>]*)>.*?rip=([^,]+)')
R_DOVE_FAIL = re.compile(r'^(\w{3} +\d+ \d\d:\d\d:\d\d) (imap|pop3|submission|managesieve)-login: Info: (?:Disconnected|Aborted login|Login aborted)[^(]*\((?:auth failed|tried to use)[^)]*\)(?: \(\w+\))?: user=<([^>]*)>.*?rip=([^,]+)')
R_EXIM_FAIL = re.compile(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \S+ authenticator failed for .*?\[([0-9a-fA-F:.]+)\](?::\d+)?: 535 .*?\(set_id=([^)]*)\)')
R_EXIM_OK = re.compile(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \S+ <= .*? H=.*?\[([0-9a-fA-F:.]+)\](?::\d+)? .*?A=\w+:(\S+)')
R_ACTIVITY = re.compile(r"(\w+)='([^']*)'")


def read_panel(db):
    users = set(os.listdir(os.path.join(HESTIA, 'data', 'users'))) if os.path.isdir(os.path.join(HESTIA, 'data', 'users')) else set()
    for line in _new_lines(db, 'panel', LOGS['panel']):
        m = R_PANEL.match(line)
        if m and m.group(4) == 'failed to login':
            user = m.group(2)
            add(db, _local(m.group(1), '%Y-%m-%d %H:%M:%S'), 'panel', 'signin_failed',
                account=user if user in users else '', ip=m.group(3), detail='' if user in users else 'no such account: ' + user[:60])
    # sign-ins, from each account's own log (it has the browser and the session); written over
    # by Hestia, so each one is keyed by its session
    since = int(time.time()) - 3 * 86400
    for path in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'auth.log')):
        user = os.path.basename(os.path.dirname(path))
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                lines = f.readlines()[-300:]
        except OSError:
            continue
        for line in lines:
            f_ = dict(R_USER_AUTH.findall(line))
            if f_.get('ACTION') != 'login' or f_.get('STATUS') != 'success':
                continue
            ts = _local(f_.get('DATE', '') + ' ' + f_.get('TIME', ''), '%Y-%m-%d %H:%M:%S')
            if ts < since:
                continue
            add(db, ts, 'panel', 'signin', account=user, ip=f_.get('IP', ''), agent=f_.get('USER_AGENT', ''),
                key='panel:%s:%s:%d' % (user, f_.get('SESSION', ''), ts))


def read_mailcraft(db):
    for line in _new_lines(db, 'mailcraft', LOGS['mailcraft']):
        m = R_JMAP.match(line)
        if not m:
            continue
        ts = _local(m.group(1), '%Y-%m-%d %H:%M:%S')
        what, ip = m.group(2), m.group(3)
        f_ = {k: _q(v) for k, v in R_JMAP_FIELD.findall(m.group(4))}
        if what == 'login ok':
            add(db, ts, 'mailcraft', 'signin', mailbox=f_.get('user', ''), ip=ip, agent=f_.get('ua', ''), merge=False)
        elif what == 'login failed':
            user = f_.get('user', '')
            if user == 'admin SSO ticket':
                add(db, ts, 'mailcraft', 'signin_failed', ip=ip, detail='a used or expired admin mailbox link')
            else:
                add(db, ts, 'mailcraft', 'signin_failed', mailbox=user, ip=ip)
        else:
            add(db, ts, 'mailcraft', 'mailbox_open', mailbox=f_.get('mailbox', ''), actor=f_.get('admin', ''), ip=ip,
                detail='opened by an administrator, ' + ('full access' if f_.get('mode') == 'full' else 'read-only'), merge=False)


def read_roundcube(db):
    for line in _new_lines(db, 'roundcube', LOGS['roundcube']):
        m = R_RC.match(line)
        if not m:
            continue
        ts = 0
        for fmt in ('%d-%b-%Y %H:%M:%S %z', '%Y-%m-%d %H:%M:%S %z'):
            try:
                ts = calendar.timegm(time.strptime(m.group(1), fmt)) - _offset(m.group(1))
                break
            except ValueError:
                pass
        ok = m.group(2) == 'Successful'
        add(db, ts, 'roundcube', 'signin' if ok else 'signin_failed', mailbox=m.group(3), ip=m.group(4), merge=not ok)


def _offset(text):
    """The seconds of a '+0100'-style zone at the end of TEXT (strptime drops it in timegm)."""
    m = re.search(r'([+-])(\d\d):?(\d\d)$', text)
    if not m:
        return 0
    secs = int(m.group(2)) * 3600 + int(m.group(3)) * 60
    return secs if m.group(1) == '+' else -secs


def read_dovecot(db):
    now = time.time()
    for line in _new_lines(db, 'dovecot', LOGS['dovecot']):
        m = R_DOVE_OK.match(line)
        kind = 'signin'
        if not m:
            m = R_DOVE_FAIL.match(line)
            kind = 'signin_failed'
        if not m or m.group(4).strip() in LOOPBACK:
            continue  # (127.0.0.1: the webmail, logged with the real address by itself)
        add(db, _syslog_time(m.group(1), now), m.group(2) if m.group(2) in ('imap', 'pop3') else 'imap', kind,
            mailbox=m.group(3), ip=m.group(4).strip())


def read_exim(db):
    for line in _new_lines(db, 'exim', LOGS['exim']):
        m = R_EXIM_FAIL.match(line)
        if m:
            if m.group(2) not in LOOPBACK:
                add(db, _local(m.group(1), '%Y-%m-%d %H:%M:%S'), 'smtp', 'signin_failed', mailbox=m.group(3), ip=m.group(2))
            continue
        m = R_EXIM_OK.match(line)
        if m and m.group(2) not in LOOPBACK:
            add(db, _local(m.group(1), '%Y-%m-%d %H:%M:%S'), 'smtp', 'signin', mailbox=m.group(3), ip=m.group(2))


R_AUDIT = re.compile(r'^\[(\w+)\] ([A-Za-z0-9._-]+): (.*)$')


def read_activity(db):
    for line in _new_lines(db, 'action', LOGS['action']):
        f_ = dict(R_ACTIVITY.findall(line))
        if 'MESSAGE' not in f_:
            continue
        ts = _local(f_.get('DATE', '') + ' ' + f_.get('TIME', ''), '%Y-%m-%d %H:%M:%S')
        text, actor, cat = f_['MESSAGE'], '', f_.get('CATEGORY', '')
        m = R_AUDIT.match(text)
        if m:  # (hcp_audit: [permission] who: what)
            actor, text = m.group(2), m.group(3) + ' (' + m.group(1) + ')'
        ip = ''
        im = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', text)
        if im:
            ip = im.group(1)
        add(db, ts, 'panel', 'action', actor=actor, ip=ip, detail=(cat + ': ' if cat else '') + text,
            key='activity:%s:%d' % (f_.get('ID', ''), ts))


def _mark(db, name, value=None):
    if value is None:
        row = db.execute('SELECT value FROM marks WHERE name = ?', (name,)).fetchone()
        return row[0] if row else 0
    db.execute('INSERT OR REPLACE INTO marks VALUES (?, ?)', (name, value))


def _other(path):
    if not os.path.exists(path):
        return None
    other = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=10)
    return other


def read_internal(db):
    """What the kit itself decided: automatic response, devices, restore tests."""
    sources = (
        ('response', '/var/lib/hestia-respond/respond.db',
         "SELECT id, ts, user, ip, COALESCE(trigger, '') || ': ' || COALESCE(what, '') || ' (' || COALESCE(action, '') || ')', "
         "released_by FROM incidents WHERE id > ? ORDER BY id LIMIT 5000"),
        ('device', '/var/lib/hestia-mdm/mdm.db',
         "SELECT id, ts, user, '', COALESCE(name, device, '') || ': ' || COALESCE(kind, '') || COALESCE(' ' || text, ''), actor "
         "FROM events WHERE id > ? ORDER BY id LIMIT 5000"),
        ('restore', '/var/lib/hestia-restoretest/results.db',
         "SELECT id, ts, user, '', COALESCE(kind, '') || ' backup (' || COALESCE(source, '') || '): ' || COALESCE(result, ''), actor "
         "FROM runs WHERE id > ? ORDER BY id LIMIT 5000"),
    )
    for kind, path, sql in sources:
        try:
            other = _other(path)
            if other is None:
                continue
            try:
                rows = other.execute(sql, (_mark(db, kind),)).fetchall()
            finally:
                other.close()
        except sqlite3.Error:
            continue
        for rid, ts, user, ip, text, actor in rows:
            add(db, ts, 'kit', kind, account=user or '', ip=ip or '', actor=actor or '', detail=text or '', key='%s:%d' % (kind, rid))
            _mark(db, kind, rid)


READERS = (read_panel, read_mailcraft, read_roundcube, read_dovecot, read_exim, read_activity, read_internal)


def collect():
    """Reads everything new. Returns {reader: error} for what failed (the rest still counts).
    One run at a time (the 5-minute job and the watcher on the sign-in logs): a second one waits."""
    import fcntl
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(os.path.join(STATE, 'collect.lock'), 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _collect()


def _collect():
    db = connect()
    failed = {}
    before = db.execute('SELECT COALESCE(MAX(id), 0) FROM events').fetchone()[0]
    try:
        for reader in READERS:
            try:
                reader(db)
                db.commit()
            except Exception as e:  # one source that can't be read stops none of the others
                db.rollback()
                failed[reader.__name__[5:]] = '%s: %s' % (type(e).__name__, str(e)[:200])
        # each mailbox's usual places: the new sign-ins judged against them, then learned
        try:
            import hcp_places
            hcp_places.process(db)
        except Exception as e:
            db.rollback()
            failed['places'] = '%s: %s' % (type(e).__name__, str(e)[:200])
        if _mark(db, 'trimmed') < time.time() - 86400:
            # a mailbox under legal hold keeps its events past KEEP_DAYS (hcp_trail, hcp_mailrules)
            try:
                import hcp_trail
                held = hcp_trail.held_mailboxes()
            except Exception:
                held = []
            db.execute('DELETE FROM events WHERE last < ?' + (' AND mailbox NOT IN (%s)' % ','.join('?' * len(held)) if held else ''),
                       [int(time.time()) - KEEP_DAYS * 86400] + held)
            _mark(db, 'trimmed', int(time.time()))
            db.commit()
        newest = db.execute('SELECT COALESCE(MAX(id), 0) FROM events').fetchone()[0]
        added = newest - before
        accounts = [r[0] for r in db.execute("SELECT DISTINCT account FROM events WHERE id > ? AND account != ''", (before,))] if added else []
    finally:
        db.close()
    if added:
        # pages showing the log are told there is news (hcp_live; nothing when live updates are off)
        try:
            import hcp_live
            hcp_live.events_added(accounts, newest)
        except Exception:
            pass
    return {'added': added, 'failed': failed}


# --- reading the log --------------------------------------------------------------------------

def search(mailbox='', account='', ip='', kind='', source='', days=30, limit=500, before_id=0, accounts=None, unusual=False, text=''):
    """Events, the newest first (by when they happened). ACCOUNTS: only these accounts' events (a user's own view).
    TEXT: only events with it in the details, who did it, the client, the mailbox or the account."""
    if not os.path.exists(DB):
        return []
    db = connect()
    try:
        where, args = ['last >= ?'], [int(time.time()) - max(1, min(int(days), KEEP_DAYS)) * 86400]
        for col, val in (('mailbox', (mailbox or '').lower()), ('account', account), ('ip', ip), ('kind', kind), ('source', source)):
            if val:
                if col == 'mailbox' and val.startswith('@'):
                    where.append('mailbox LIKE ?')
                    args.append('%' + val)
                else:
                    where.append(col + ' = ?')
                    args.append(val)
        if accounts is not None:
            where.append('account IN (%s)' % ','.join('?' * len(accounts)) if accounts else '0')
            args += list(accounts)
        if before_id:  # (the page after that row: older, or as old with a smaller id)
            row = db.execute('SELECT ts FROM events WHERE id = ?', (int(before_id),)).fetchone()
            if row:
                where.append('(ts < ? OR (ts = ? AND id < ?))')
                args += [row[0], row[0], int(before_id)]
        if text:
            like = '%' + text.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            where.append("(detail LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR agent LIKE ? ESCAPE '\\' "
                         "OR mailbox LIKE ? ESCAPE '\\' OR account LIKE ? ESCAPE '\\')")
            args += [like] * 5
        if unusual:  # (sign-ins with something unusual about them, beyond still being learned)
            where.append("flags LIKE '{%' AND EXISTS (SELECT 1 FROM json_each(events.flags) WHERE key != 'learning')")
        rows = db.execute('SELECT id, ts, last, count, source, kind, account, mailbox, actor, ip, country, agent, detail, flags, key '
                          'FROM events WHERE ' + ' AND '.join(where) + ' ORDER BY ts DESC, id DESC LIMIT ?',
                          args + [max(1, min(int(limit), 5000))]).fetchall()
    finally:
        db.close()
    keys = ('ID', 'TS', 'LAST', 'COUNT', 'SOURCE', 'KIND', 'ACCOUNT', 'MAILBOX', 'ACTOR', 'IP', 'COUNTRY', 'AGENT', 'DETAIL', 'FLAGS', 'KEY')
    out = []
    for r in rows:
        e = dict(zip(keys, r))
        try:
            e['FLAGS'] = json.loads(e['FLAGS']) if e['FLAGS'] else {}
        except ValueError:
            e['FLAGS'] = {}
        out.append(e)
    return out


def by_account(days=30, accounts=None):
    """Each account's events in the last DAYS days: [{ACCOUNT, EVENTS, SIGNINS, FAILED, MAILBOXES, LAST}],
    the busiest first. ACCOUNTS: only these."""
    if not os.path.exists(DB):
        return []
    db = connect()
    try:
        where, args = ["last >= ? AND account != ''"], [int(time.time()) - max(1, min(int(days), KEEP_DAYS)) * 86400]
        if accounts is not None:
            where.append('account IN (%s)' % ','.join('?' * len(accounts)) if accounts else '0')
            args += list(accounts)
        rows = db.execute("SELECT account, SUM(count), SUM(CASE WHEN kind = 'signin' THEN count ELSE 0 END), "
                          "SUM(CASE WHEN kind = 'signin_failed' THEN count ELSE 0 END), COUNT(DISTINCT NULLIF(mailbox, '')), MAX(last) "
                          'FROM events WHERE ' + ' AND '.join(where) + ' GROUP BY account ORDER BY 2 DESC', args).fetchall()
    finally:
        db.close()
    return [dict(zip(('ACCOUNT', 'EVENTS', 'SIGNINS', 'FAILED', 'MAILBOXES', 'LAST'), r)) for r in rows]


# --- saved filters: each panel user's own, by name ----------------------------------------------

FILTER_KEYS = ('mailbox', 'account', 'ip', 'kind', 'source', 'days', 'unusual', 'text')
MAX_FILTERS = 30


def clean_filter(query):
    """A filter's query (as the event log page puts it in its address) with only what it knows, or ''."""
    from urllib.parse import parse_qsl, urlencode
    got = []
    for k, v in parse_qsl(query or '', keep_blank_values=False):
        v = re.sub(r'[\x00-\x1f<>]', '', v).strip()[:200]
        if k in FILTER_KEYS and v and k not in dict(got):
            got.append((k, v))
    return urlencode(got)


def filters(user):
    if not os.path.exists(DB):
        return []
    db = connect()
    try:
        return [{'NAME': n, 'QUERY': q, 'MADE': m} for n, q, m in
                db.execute('SELECT name, query, made FROM filters WHERE user = ? ORDER BY name COLLATE NOCASE', (user,))]
    finally:
        db.close()


def save_filter(user, name, query):
    """Saves (or replaces) one of USER's filters. Returns the query kept; ValueError when it can't be."""
    name = re.sub(r'[\x00-\x1f<>]', '', name or '').strip()[:60]
    query = clean_filter(query)
    if not name:
        raise ValueError('a filter needs a name')
    if not query:
        raise ValueError('the filter is empty: pick something to filter by first')
    db = connect()
    try:
        have = db.execute('SELECT COUNT(*) FROM filters WHERE user = ? AND name != ?', (user, name)).fetchone()[0]
        if have >= MAX_FILTERS:
            raise ValueError('%d filters is the most one person can keep' % MAX_FILTERS)
        db.execute('INSERT OR REPLACE INTO filters (user, name, query, made) VALUES (?, ?, ?, ?)', (user, name, query, int(time.time())))
        db.commit()
    finally:
        db.close()
    return query


def delete_filter(user, name):
    db = connect()
    try:
        n = db.execute('DELETE FROM filters WHERE user = ? AND name = ?', (user, name)).rowcount
        db.commit()
    finally:
        db.close()
    return n > 0


def summary(days=1):
    """How many of each kind and source in the last DAYS days, and which files are read."""
    out = {'DAYS': days, 'KINDS': {}, 'SOURCES': {}, 'FILES': {}}
    if not os.path.exists(DB):
        return out
    db = connect()
    try:
        since = int(time.time()) - days * 86400
        for kind, n in db.execute('SELECT kind, SUM(count) FROM events WHERE last >= ? GROUP BY kind', (since,)):
            out['KINDS'][kind] = n
        for src, n in db.execute('SELECT source, SUM(count) FROM events WHERE last >= ? GROUP BY source', (since,)):
            out['SOURCES'][src] = n
        out['TOTAL'] = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    finally:
        db.close()
    for name, path in LOGS.items():
        out['FILES'][name] = path if os.path.exists(path) else ''
    return out


if __name__ == '__main__':
    print(json.dumps(collect()))
