"""Restore tests (HestiaCP kit): a backup is only known to be good once it was restored. Every
EVERY days one account (the one tested longest ago) has its newest backups restored into a
scratch folder, never over the live account, and checked:

    local     the newest /backup/USER.*.tar: unpacked; the account's settings are in it; every
              website, mail domain and home folder archive unpacks; every database dump loads
              into a throwaway database (dropped after); file, message and table counts are
              compared with the live account
    offsite   the newest restic snapshot of the account (v-backup-user-restic): restored in full
              when it is at most OFFSITE_MAX_GB, otherwise a sample of up to SAMPLE files; every
              restored file must have the size the snapshot says
    server    the newest server backup (hcp_serverbackup: what the account backups leave out),
              with every test that names no account: its database dumps, SQLite files and lists
              are restored and opened, and a sample of its other files is compared

A missing archive or a part that does not unpack or load fails the test. A backup much smaller
than the live account (under half its files, messages or tables) is a warning: something may be
left out of the backups. The result is kept (status.json for the hourly alerts, results.db for the
dashboard); a failure is told to the administrator at once.

v-check-restore-test runs it (daily cron, does something only when a test is due);
v-change-sys-restore-test sets it; v-list-restore-tests shows the results.
$HESTIA/conf/restore-test.conf; /var/lib/hestia-restoretest (0700).
"""
import fcntl
import glob
import json
import os
import random
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_security as sec  # noqa: E402

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
CONF = os.path.join(HESTIA, 'conf', 'restore-test.conf')
STATE = '/var/lib/hestia-restoretest'
DB = os.path.join(STATE, 'results.db')
STATUS = os.path.join(STATE, 'status.json')
LOCK = os.path.join(STATE, 'lock')
DEFAULTS = {'ON': 'yes', 'EVERY': '7', 'OFFSITE': 'yes', 'DATABASES': 'yes', 'MAX_GB': '20', 'OFFSITE_MAX_GB': '2', 'SERVER': 'yes'}
SERVER = '_server'           # the server backup in the results: no account can have this name
NUMBERS = {'EVERY': (1, 90), 'MAX_GB': (1, 500), 'OFFSITE_MAX_GB': (0, 100)}
SAMPLE = 200                 # files restored from a snapshot too big to restore whole
LOW = 0.5                    # a backup with fewer than this share of the live files is a warning
MIN_LIVE = 50                # ... when the live account has at least this many
KEEP_DAYS = 400
E_ARGS, E_INVALID, E_NOTEXIST = sec.E_ARGS, sec.E_INVALID, sec.E_NOTEXIST
Fail = sec.Fail


# ------------------------------------------------------------------ settings

def _read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='([^'\n]*)'", f.read(), re.M))
    except OSError:
        return {}


def conf():
    c = dict(DEFAULTS)
    for k, v in _read(CONF).items():
        if k in ('ON', 'OFFSITE', 'DATABASES', 'SERVER') and v in ('yes', 'no'):
            c[k] = v
        elif k in NUMBERS and v.isdigit() and NUMBERS[k][0] <= int(v) <= NUMBERS[k][1]:
            c[k] = v
    return c


def change(key, value, actor=''):
    key, value = str(key or '').strip().upper(), str(value or '').strip().lower()
    c = conf()
    if key in ('ON', 'OFFSITE', 'DATABASES', 'SERVER'):
        if value not in ('yes', 'no'):
            raise Fail(E_INVALID, 'yes or no')
    elif key in NUMBERS:
        lo, hi = NUMBERS[key]
        if not value.isdigit() or not lo <= int(value) <= hi:
            raise Fail(E_INVALID, 'a number from %d to %d' % (lo, hi))
        value = str(int(value))
    else:
        raise Fail(E_INVALID, 'ON, EVERY, OFFSITE, DATABASES, SERVER, MAX_GB or OFFSITE_MAX_GB')
    c[key] = value
    tmp = CONF + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % (k, c[k]) for k in DEFAULTS))
    os.chmod(tmp, 0o640)
    os.replace(tmp, CONF)
    _log('system', 'Info', 'Restore tests: %s set to %s%s' % (key, value, ' by %s' % actor if actor else ''))
    return c


# ------------------------------------------------------------------ helpers

def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    db = sqlite3.connect(DB, timeout=30)
    os.chmod(DB, 0o600)
    db.execute('''CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user TEXT,
        kind TEXT, source TEXT, result TEXT, seconds INTEGER, checks TEXT, problems TEXT, warnings TEXT,
        backup_ts INTEGER DEFAULT 0, actor TEXT DEFAULT '')''')
    db.execute('CREATE INDEX IF NOT EXISTS runs_ts ON runs (ts)')
    return db


def _log(user, level, text):
    try:
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-log-action'), user or 'system', level, 'Backup', text[:250]],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _hconf():
    return _read(os.path.join(HESTIA, 'conf', 'hestia.conf'))


def _sh(cmd, timeout=3600, stdin=None, env=None):
    """(code, stdout, stderr) of a command; a pipeline when CMD is a string."""
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout,
                           stdin=stdin, env=env, errors='replace')
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, '', 'took too long'
    except OSError as e:
        return 127, '', str(e)


def _q(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def _count(path):
    n = 0
    for _, _, files in os.walk(path):
        n += len(files)
    return n


def _messages(path):
    """Mail messages under a folder: the files in Maildir cur/ and new/ folders."""
    n = 0
    for folder, _, files in os.walk(path):
        if os.path.basename(folder) in ('cur', 'new'):
            n += len(files)
    return n


def _unpack(archive, into):
    """A .tar.zst or .tar.gz unpacked into INTO: (ok, error)."""
    os.makedirs(into, exist_ok=True)
    if archive.endswith('.zst'):
        cmd = 'zstd -dc -- %s | tar -xf - -C %s' % (_q(archive), _q(into))
    elif archive.endswith('.gz'):
        cmd = 'tar -xzf %s -C %s' % (_q(archive), _q(into))
    else:
        cmd = 'tar -xf %s -C %s' % (_q(archive), _q(into))
    code, _, err = _sh(['bash', '-o', 'pipefail', '-c', cmd])
    return code == 0, err.strip()[-300:]


def _ratio_warn(what, got, live, warnings):
    if live >= MIN_LIVE and got < live * LOW:
        warnings.append('%s: the backup has %d, the live account %d (under half: is something left out of the backups?)' % (what, got, live))


def users():
    base = os.path.join(HESTIA, 'data', 'users')
    try:
        return sorted(u for u in os.listdir(base) if os.path.isfile(os.path.join(base, u, 'user.conf')))
    except OSError:
        return []


def newest_backup(user):
    folder = _hconf().get('BACKUP', '/backup')
    tars = glob.glob(os.path.join(folder, glob.escape(user) + '.????-??-??_??-??-??.tar'))
    return max(tars, key=os.path.getmtime) if tars else ''


def _offsite_ready(user):
    hc = _read(os.path.join(HESTIA, 'conf', 'restic.conf'))
    pw = os.path.join(HESTIA, 'data', 'users', user, 'restic.conf')
    if not hc.get('REPO') or not os.path.isfile(pw) or _hconf().get('BACKUP_INCREMENTAL') != 'yes':
        return None
    return hc['REPO'].rstrip('/') + '/' + user, pw


# ------------------------------------------------------------------ the local backup

def _mysql(args, sql=None, timeout=600):
    return _sh(['mariadb' if shutil.which('mariadb') else 'mysql', '--batch', '--skip-column-names'] + args +
               (['-e', sql] if sql else []), timeout)


def _mysql_tables(db):
    code, out, _ = _mysql([], "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '%s'" % db.replace("'", ''))
    return int(out.strip()) if code == 0 and out.strip().isdigit() else None


def _pg(args, timeout=600):
    return _sh(['runuser', '-u', 'postgres', '--'] + args, timeout)


def _pg_tables(db):
    code, out, _ = _pg(['psql', '-X', '-tA', '-d', db, '-c',
                        "SELECT COUNT(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"], 120)
    return int(out.strip()) if code == 0 and out.strip().isdigit() else None


def _load_db(dump, kind, live_name, checks, problems, warnings):
    """A database dump loaded into a throwaway database, its tables counted, the database dropped."""
    tmp = 'hrt_' + secrets.token_hex(5)
    cat = ('zstd -dc -- %s' if dump.endswith('.zst') else 'gzip -dc -- %s' if dump.endswith('.gz') else 'cat -- %s') % _q(dump)
    try:
        if kind == 'mysql':
            code, _, err = _mysql([], 'CREATE DATABASE `%s`' % tmp)
            if code != 0:
                problems.append('database %s: a scratch database could not be made: %s' % (live_name, err.strip()[-200:]))
                return
            client = 'mariadb' if shutil.which('mariadb') else 'mysql'
            code, _, err = _sh(['bash', '-o', 'pipefail', '-c', '%s | %s --batch %s' % (cat, client, tmp)], 3600)
            got = _mysql_tables(tmp)
            live = _mysql_tables(live_name)
        else:
            code, _, err = _pg(['createdb', tmp], 120)
            if code != 0:
                problems.append('database %s: a scratch database could not be made: %s' % (live_name, err.strip()[-200:]))
                return
            # the dump starts by dropping what it makes (pg_dump -c): those errors are expected
            code, _, err = _sh(['bash', '-o', 'pipefail', '-c', '%s | runuser -u postgres -- psql -X -q -d %s -v ON_ERROR_STOP=0' % (cat, tmp)], 3600)
            bad = [l for l in err.splitlines() if 'ERROR' in l and 'does not exist' not in l]
            err = '\n'.join(bad)
            code = code if code else (3 if bad else 0)
            got = _pg_tables(tmp)
            live = _pg_tables(live_name)
        if code != 0:
            problems.append('database %s (%s): the dump did not load: %s' % (live_name, kind, err.strip()[-300:] or 'code %d' % code))
            return
        if got is None:
            problems.append('database %s (%s): the restored tables could not be counted' % (live_name, kind))
            return
        checks.append('database %s (%s): loaded, %d tables' % (live_name, kind, got))
        if live is not None and live != got:
            (problems if got == 0 and live > 0 else warnings).append(
                'database %s: %d tables restored, the live database has %d' % (live_name, got, live))
    finally:
        if kind == 'mysql':
            _mysql([], 'DROP DATABASE IF EXISTS `%s`' % tmp)
        else:
            _pg(['dropdb', '--if-exists', tmp], 120)


def test_local(user, work, c):
    checks, problems, warnings = [], [], []
    tar = newest_backup(user)
    if not tar:
        return None
    born = int(os.path.getmtime(tar))
    size = os.path.getsize(tar)
    if size > int(c['MAX_GB']) * 2 ** 30:
        warnings.append('the backup is %.1f GB, over the %s GB the test restores: not tested' % (size / 2 ** 30, c['MAX_GB']))
        return {'source': os.path.basename(tar), 'backup_ts': born, 'checks': checks, 'problems': problems,
                'warnings': warnings, 'skipped': True}
    free = shutil.disk_usage(STATE).free
    if free < max(4 * size, 2 * 2 ** 30):
        warnings.append('not enough free disk to restore it (%.1f GB free, %.1f GB backup): not tested' % (free / 2 ** 30, size / 2 ** 30))
        return {'source': os.path.basename(tar), 'backup_ts': born, 'checks': checks, 'problems': problems,
                'warnings': warnings, 'skipped': True}
    root = os.path.join(work, 'local')
    ok, err = _unpack(tar, root)
    if not ok:
        problems.append('the archive %s does not unpack: %s' % (os.path.basename(tar), err))
        return {'source': os.path.basename(tar), 'backup_ts': born, 'checks': checks, 'problems': problems, 'warnings': warnings}
    checks.append('archive %s unpacked (%.1f MB, from %s)' % (os.path.basename(tar), size / 2 ** 20,
                                                              time.strftime('%Y-%m-%d %H:%M', time.localtime(born))))
    uc = _read(os.path.join(root, 'hestia', 'user.conf'))
    if not uc:
        problems.append("the account's settings (hestia/user.conf) are not in the backup")
    else:
        checks.append("the account's settings are there")
    home = os.path.join('/home', user)
    for kind, pattern in (('web', 'web/*/domain_data.tar.*'), ('mail', 'mail/*/accounts.tar.*'), ('home', 'user_dir/*.tar.*')):
        for arch in sorted(glob.glob(os.path.join(root, pattern))):
            name = os.path.basename(os.path.dirname(arch)) if kind != 'home' else re.sub(r'\.tar\.(zst|gz)$', '', os.path.basename(arch))
            into = os.path.join(work, 'parts', kind, name)
            ok, err = _unpack(arch, into)
            if not ok:
                problems.append('%s %s: does not unpack: %s' % ({'web': 'website', 'mail': 'mail domain', 'home': 'home folder'}[kind], name, err))
                shutil.rmtree(into, ignore_errors=True)
                continue
            if kind == 'web':
                got, live = _count(into), _count(os.path.join(home, 'web', name))
                checks.append('website %s: %d files' % (name, got))
                _ratio_warn('website %s files' % name, got, live, warnings)
            elif kind == 'mail':
                got, live = _messages(into), _messages(os.path.join(home, 'mail', name))
                checks.append('mail domain %s: %d messages' % (name, got))
                _ratio_warn('mail domain %s messages' % name, got, live, warnings)
            else:
                checks.append('home folder %s: %d files' % (name, _count(into)))
            shutil.rmtree(into, ignore_errors=True)   # room for the next part
    # a website or mail domain of the account that has no archive in the backup
    for kind, conf_name, word in (('web', 'web.conf', 'website'), ('mail', 'mail.conf', 'mail domain')):
        try:
            with open(os.path.join(HESTIA, 'data', 'users', user, conf_name), encoding='utf-8', errors='replace') as f:
                live_domains = re.findall(r"^DOMAIN='([^']+)'", f.read(), re.M)
        except OSError:
            live_domains = []
        for d in live_domains:
            if not os.path.isdir(os.path.join(root, kind, d)):
                warnings.append('%s %s is not in the backup (excluded, or added after it was made)' % (word, d))
    if c['DATABASES'] == 'yes':
        for dump in sorted(glob.glob(os.path.join(root, 'db', '*', '*.*.sql*'))):
            m = re.match(r'(.+)\.(mysql|pgsql)\.sql(\.zst|\.gz)?$', os.path.basename(dump))
            if not m:
                continue
            _load_db(dump, m.group(2), m.group(1), checks, problems, warnings)
    return {'source': os.path.basename(tar), 'backup_ts': born, 'checks': checks, 'problems': problems, 'warnings': warnings}


# ------------------------------------------------------------------ the offsite backup

def _restic(repo, pw, args, timeout=3 * 3600):
    env = dict(os.environ, RESTIC_READ_CONCURRENCY='2')
    return _sh(['restic', '--repo', repo, '--password-file', pw, '--no-lock'] + args, timeout, env=env)


def test_offsite(user, work, c):
    ready = _offsite_ready(user)
    if not ready:
        return None
    repo, pw = ready
    checks, problems, warnings = [], [], []
    code, out, err = _restic(repo, pw, ['snapshots', '--json', '--latest', '1'], 300)
    try:
        snaps = json.loads(out) if code == 0 else None
    except ValueError:
        snaps = None
    if not snaps:
        problems.append('the offsite backup could not be read%s' % (': ' + err.strip()[-300:] if err.strip() else ' (no snapshot)'))
        return {'source': repo.rsplit(':', 1)[-1], 'backup_ts': 0, 'checks': checks, 'problems': problems, 'warnings': warnings}
    snap = max(snaps, key=lambda s: s.get('time', ''))
    sid = snap.get('short_id') or snap.get('id', '')[:8]
    try:
        born = int(time.mktime(time.strptime(snap['time'][:19], '%Y-%m-%dT%H:%M:%S')))
    except (KeyError, ValueError):
        born = 0
    checks.append('snapshot %s from %s' % (sid, snap.get('time', '?')[:16].replace('T', ' ')))
    code, out, err = _restic(repo, pw, ['stats', sid, '--mode', 'restore-size', '--json'], 900)
    try:
        stats = json.loads(out) if code == 0 else {}
    except ValueError:
        stats = {}
    total = int(stats.get('total_size') or 0)
    into = os.path.join(work, 'offsite')
    os.makedirs(into, exist_ok=True)
    whole = total and total <= int(c['OFFSITE_MAX_GB']) * 2 ** 30 and shutil.disk_usage(STATE).free > 2 * total + 2 ** 30
    # the files of the snapshot, with their sizes (restic ls --json: one node per line)
    code, out, err = _restic(repo, pw, ['ls', sid, '--json'], 1800)
    nodes = []
    for line in out.splitlines() if code == 0 else ():
        try:
            n = json.loads(line)
        except ValueError:
            continue
        if n.get('type') == 'file' and isinstance(n.get('path'), str):
            nodes.append((n['path'], int(n.get('size') or 0)))
    if not nodes:
        problems.append('the files of snapshot %s could not be listed%s' % (sid, ': ' + err.strip()[-200:] if err.strip() else ''))
        return {'source': repo.rsplit(':', 1)[-1], 'backup_ts': born, 'checks': checks, 'problems': problems, 'warnings': warnings}
    if whole:
        want = nodes
        code, _, err = _restic(repo, pw, ['restore', sid, '--target', into])
    else:
        small = [n for n in nodes if n[1] <= 20 * 2 ** 20]
        want = random.sample(small, min(SAMPLE, len(small)))
        args = ['restore', sid, '--target', into]
        for path, _ in want:
            args += ['--include', path]
        code, _, err = _restic(repo, pw, args)
    if code != 0:
        problems.append('restoring snapshot %s failed: %s' % (sid, err.strip()[-300:] or 'code %d' % code))
    bad = []
    for path, size in want:
        real = os.path.join(into, path.lstrip('/'))
        try:
            if os.path.getsize(real) != size:
                bad.append(path)
        except OSError:
            bad.append(path)
    if bad:
        problems.append('%d of %d files did not come back whole from the offsite backup, e.g. %s' % (len(bad), len(want), bad[0]))
    checks.append('offsite: %s %d files (%s) restored and checked' % (
        'all' if whole else 'a sample of', len(want) - len(bad), '%.1f MB snapshot' % (total / 2 ** 20) if total else 'size unknown'))
    if not whole and total:
        checks.append('offsite: the snapshot is %.1f GB, over the %s GB restored whole, so a sample was taken' % (total / 2 ** 30, c['OFFSITE_MAX_GB']))
    return {'source': repo.rsplit(':', 1)[-1], 'backup_ts': born, 'checks': checks, 'problems': problems, 'warnings': warnings}


# ------------------------------------------------------------------ the server backup

def _server_backup():
    try:
        import hcp_serverbackup
        return hcp_serverbackup
    except ImportError:
        return None


def test_server(user, work, c):
    sb = _server_backup()
    return sb.verify(work) if sb else None


# ------------------------------------------------------------------ running

def _tell(user, title, html):
    try:
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user, title, html], capture_output=True, timeout=30)
        contact = _read(os.path.join(HESTIA, 'data', 'users', user, 'user.conf')).get('CONTACT', '')
        mailer = '/opt/hestia-mail-shares/alert-mail.php'
        if contact and os.path.exists(mailer):
            text = re.sub(r'<[^>]+>', '', html.replace('</p>', '\n\n').replace('</li>', '\n'))
            subprocess.run([os.path.join(HESTIA, 'php', 'bin', 'php'), mailer, contact, title],
                           input=json.dumps({'text': text, 'html': html}), capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _esc(s):
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _next_user(db):
    """The account tested longest ago (never tested first) that has a backup to test."""
    candidates = [u for u in users() if newest_backup(u) or _offsite_ready(u)]
    if not candidates:
        return ''
    last = dict(db.execute('SELECT user, MAX(ts) FROM runs GROUP BY user').fetchall())
    return min(candidates, key=lambda u: (last.get(u, 0), u))


def _server_ready(c):
    sb = _server_backup()
    return bool(c['SERVER'] == 'yes' and sb and sb.repo()[0] and os.path.exists(sb.KEY) and sb.conf()['ON'] == 'yes')


def _write_status(db):
    """status.json for the hourly alerts: each account's last result, and when a test last passed."""
    rows = db.execute('SELECT user, kind, result, ts, problems FROM runs WHERE id IN (SELECT MAX(id) FROM runs GROUP BY user, kind)').fetchall()
    out = {'USERS': {}, 'SERVER': None, 'LAST_PASS': 0, 'LAST_RUN': 0, 'EVERY': int(conf()['EVERY']), 'ON': conf()['ON']}
    for user, kind, result, ts, problems in rows:
        if user == SERVER:
            out['SERVER'] = {'RESULT': result, 'TS': ts, 'PROBLEMS': json.loads(problems or '[]')[:3]}
            continue
        out['USERS'].setdefault(user, {})[kind] = {'RESULT': result, 'TS': ts, 'PROBLEMS': json.loads(problems or '[]')[:3]}
    r = db.execute("SELECT MAX(ts) FROM runs WHERE result IN ('passed', 'warning') AND user != ?", (SERVER,)).fetchone()
    out['LAST_PASS'] = r[0] or 0
    r = db.execute('SELECT MAX(ts) FROM runs').fetchone()
    out['LAST_RUN'] = r[0] or 0
    with open(STATUS + '.new', 'w', encoding='utf-8') as f:
        json.dump(out, f)
    os.chmod(STATUS + '.new', 0o644)
    os.replace(STATUS + '.new', STATUS)
    os.chmod(STATE, 0o711)   # the alerts read status.json; the folder stays unlistable


def running():
    """Whether a restore test is running now (it holds the lock)."""
    if not os.path.exists(LOCK):
        return False
    try:
        with open(LOCK, 'a') as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f, fcntl.LOCK_UN)
        return False
    except OSError:
        return True


def due(db=None):
    db = db or connect()
    c = conf()
    if c['ON'] != 'yes':
        return False
    r = db.execute("SELECT MAX(ts) FROM runs WHERE actor = ''").fetchone()
    return not r[0] or time.time() - r[0] >= int(c['EVERY']) * 86400 - 3600


def run(user='', force=False, actor=''):
    """One restore test of USER (or the next account, and the server backup), when one is due or FORCE.
    USER "_server" tests the server backup alone. Returns the results."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    lock = open(LOCK, 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise Fail(E_INVALID, 'a restore test is running already')
    db = connect()
    c = conf()
    if not force and not due(db):
        return []
    if user == SERVER:
        todo = [(SERVER, 'server', test_server)]
    else:
        named = bool(user)
        if named and user not in users():
            raise Fail(E_NOTEXIST, "user %s doesn't exist" % user[:40])
        user = user or _next_user(db)
        todo = [(user, 'local', test_local)] + ([(user, 'offsite', test_offsite)] if c['OFFSITE'] == 'yes' else []) if user else []
        if not named and _server_ready(c):
            todo.append((SERVER, 'server', test_server))
        if not todo:
            return []
    out = []
    work = os.path.join(STATE, 'work-' + secrets.token_hex(4))
    os.makedirs(work, mode=0o700)
    try:
        for user, kind, test in todo:
            started = time.time()
            try:
                r = test(user, work, c)
            except Exception as e:  # a fault in the test is a failed test, never a silent one
                r = {'source': '', 'backup_ts': 0, 'checks': [], 'problems': ['the test itself failed: %s: %s' % (type(e).__name__, str(e)[:200])], 'warnings': []}
            shutil.rmtree(os.path.join(work, kind), ignore_errors=True)
            if r is None:
                continue
            result = 'failed' if r['problems'] else 'skipped' if r.get('skipped') else 'warning' if r['warnings'] else 'passed'
            secs = int(time.time() - started)
            with db:
                cur = db.execute('INSERT INTO runs (ts, user, kind, source, result, seconds, checks, problems, warnings, backup_ts, actor)'
                                 ' VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                                 (int(time.time()), user, kind, r['source'], result, secs, json.dumps(r['checks']),
                                  json.dumps(r['problems']), json.dumps(r['warnings']), r['backup_ts'], str(actor or '')[:40]))
            row = {'ID': cur.lastrowid, 'USER': user, 'KIND': kind, 'SOURCE': r['source'], 'RESULT': result, 'SECONDS': secs,
                   'CHECKS': r['checks'], 'PROBLEMS': r['problems'], 'WARNINGS': r['warnings']}
            out.append(row)
            _log('system' if user == SERVER else user, 'Warning' if result in ('failed', 'warning') else 'Info',
                 'Restore test of the %s backup %s: %s' % (kind, result, '; '.join(r['problems'] or r['warnings'])[:180]))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    bad = [r for r in out if r['RESULT'] == 'failed']
    if bad:
        root = _hconf().get('ROOT_USER') or 'admin'
        html = ''.join('<p>The restore test of the <b>%s</b> backup of <b>%s</b> failed:</p><ul>%s</ul>' % (
            _esc(r['KIND']), 'the server itself' if r['USER'] == SERVER else _esc(r['USER']),
            ''.join('<li>%s</li>' % _esc(p) for p in r['PROBLEMS'])) for r in bad)
        html += '<p>This backup may not restore when it is needed. See BezearOps → Restore tests.</p>'
        _tell(root, 'A backup failed its restore test', html)
    with db:
        db.execute('DELETE FROM runs WHERE ts < ?', (int(time.time()) - KEEP_DAYS * 86400,))
    _write_status(db)
    return out


def listing(limit=60):
    db = connect()
    rows = db.execute('SELECT id, ts, user, kind, source, result, seconds, checks, problems, warnings, backup_ts, actor'
                      ' FROM runs ORDER BY id DESC LIMIT ?', (int(limit),)).fetchall()
    runs = [{'ID': r[0], 'TS': r[1], 'USER': r[2], 'KIND': r[3], 'SOURCE': r[4], 'RESULT': r[5], 'SECONDS': r[6],
             'CHECKS': json.loads(r[7] or '[]'), 'PROBLEMS': json.loads(r[8] or '[]'), 'WARNINGS': json.loads(r[9] or '[]'),
             'BACKUP_TS': r[10], 'ACTOR': r[11]} for r in rows]
    last = dict(db.execute('SELECT user, MAX(ts) FROM runs GROUP BY user').fetchall())
    good = dict(db.execute("SELECT user, MAX(ts) FROM runs WHERE result IN ('passed', 'warning') GROUP BY user").fetchall())
    accounts = [{'USER': u, 'LAST': last.get(u, 0), 'LAST_GOOD': good.get(u, 0), 'LOCAL': os.path.basename(newest_backup(u)),
                 'OFFSITE': 'yes' if _offsite_ready(u) else 'no'} for u in users()]
    c = conf()
    lp = db.execute("SELECT MAX(ts) FROM runs WHERE result IN ('passed', 'warning') AND user != ?", (SERVER,)).fetchone()[0] or 0
    lr = db.execute("SELECT MAX(ts) FROM runs WHERE actor = ''").fetchone()[0] or 0
    sb = _server_backup()
    server = None
    if sb:
        server = sb.status()
        t = db.execute("SELECT result, ts FROM runs WHERE user = ? ORDER BY id DESC LIMIT 1", (SERVER,)).fetchone()
        g = db.execute("SELECT MAX(ts) FROM runs WHERE user = ? AND result IN ('passed', 'warning')", (SERVER,)).fetchone()[0] or 0
        server.update(TESTED=t[1] if t else 0, TEST_RESULT=t[0] if t else '', TEST_GOOD=g)
    return {'CONF': c, 'RUNS': runs, 'ACCOUNTS': accounts, 'LAST_PASS': lp, 'RUNNING': 'yes' if running() else 'no',
            'NEXT': (lr + int(c['EVERY']) * 86400) if lr else 0, 'NEXT_USER': _next_user(db), 'SERVER': server}
