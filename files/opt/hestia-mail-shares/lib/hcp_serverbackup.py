"""The server backup (HestiaCP kit): what the account backups leave out.

Hestia's backups, local and offsite, hold the accounts: their websites, mail, DNS zones and
databases. A server is more than its accounts. Without the rest it cannot be rebuilt as it was:

    settings    /etc, the panel's conf, ssl and data folders (packages, firewall, the accounts'
                own backup keys), root's home, the crontabs
    the kit     its records under /var/lib/hestia-* (devices, security history, footprints,
                authenticators, patch state) and its keys
    apps        /opt, /usr/local, /srv, the homes of people who are not panel accounts, the data
                of the webmails, the calendar server, Jellyfin, Samba
    databases   every MariaDB and PostgreSQL database that belongs to no account, PostgreSQL's
                roles, MongoDB, Redis
    containers  what each Docker container was started with, and the named volumes
    inventory   lists of what is installed and switched on, to build the same server again

Every night it is collected and sent to the same offsite place as the accounts' incremental
backups, as one more restic repository beside theirs (REPO/_server: no account can have that
name), encrypted with a key of its own. SQLite files are copied through SQLite, databases are
dumped, so what is stored is whole. Caches and things that can be made again are left out, and
the manifest in every backup says what was taken and what was not.

The key of this repository opens everything else, since the accounts' backup keys are in it. It
is on this server only: `v-list-sys-server-backups recovery` prints what has to be kept somewhere
else, and the backup keeps saying so until that was done (v-change-sys-server-backup key-saved yes).

Nothing here restores over the live server: restore() writes into a folder of its own.

v-backup-sys-server runs it (nightly cron); v-change-sys-server-backup sets it;
v-list-sys-server-backups shows it; v-restore-sys-server-backup brings one back into a folder.
$HESTIA/conf/server-backup.conf, server-backup.key (0600); /var/lib/hestia-serverbackup.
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
CONF = os.path.join(HESTIA, 'conf', 'server-backup.conf')
KEY = os.path.join(HESTIA, 'conf', 'server-backup.key')
MONGO = os.path.join(HESTIA, 'conf', 'server-backup-mongo.yaml')
STATE = '/var/lib/hestia-serverbackup'
STAGE = os.path.join(STATE, 'stage')
STATUS = os.path.join(STATE, 'status.json')
LOCK = os.path.join(STATE, 'lock')
REPO_NAME = '_server'        # an account's name cannot start with "_": no clash with the accounts' repositories
DEFAULTS = {'ON': 'yes', 'KEY_SAVED': 'no', 'EXTRA': '', 'SKIP': ''}
STALE_HOURS = 50             # a nightly backup older than this is told
SAMPLE = 200                 # files restored and compared when a backup is tested
E_ARGS, E_INVALID, E_NOTEXIST, E_CONNECT = sec.E_ARGS, sec.E_INVALID, sec.E_NOTEXIST, sec.E_CONNECT
Fail = sec.Fail

# What is taken when it is there: (path or pattern, what it is).
TAKE = (
    ('/etc', 'the settings of every service'),
    ('{HESTIA}/conf', "the panel's and the kit's settings and keys"),
    ('{HESTIA}/ssl', "the panel's certificate"),
    ('{HESTIA}/data', "the panel's records: packages, firewall, addresses, each account's settings and backup key"),
    ('/usr/local', 'programs installed by hand'),
    ('/opt', 'apps installed beside the panel'),
    ('/srv', 'data served from /srv'),
    ('/root', "the administrator's home"),
    ('/var/spool/cron', 'the crontabs'),
    ('/var/www', 'the default website'),
    ('/var/lib/hestia-*', "the kit's records"),
    ('/var/lib/jmap-proxy', "the mail proxy's records"),
    ('/var/lib/radicale', 'calendars and address books'),
    ('/var/lib/snappymail', "SnappyMail's settings and contacts"),
    ('/var/lib/roundcube', "Roundcube's settings"),
    ('/var/lib/tachyon', "Tachyon's data"),
    ('/var/lib/jellyfin', "Jellyfin's library and settings"),
    ('/var/lib/samba', "Samba's records and secrets"),
    ('/var/lib/sss/secrets', "the sign-in service's secrets"),
    ('/var/lib/sss/keytabs', "the sign-in service's keys"),
    ('/var/lib/redis', "Redis's data"),
    ('/var/lib/spamassassin', 'what the spam filter learned'),
    ('/var/lib/fail2ban', "fail2ban's bans"),
    ('/var/lib/crowdsec', "CrowdSec's records"),
    ('/var/lib/docker/volumes', "the containers' named volumes"),
)
# What is left out of it: caches, and what the system makes or downloads again.
LEAVE = (
    ('{HESTIA}/data/sessions', 'open panel sessions'),
    ('{HESTIA}/php', "the panel's own PHP (comes with its package)"),
    ('{HESTIA}/nginx', "the panel's own web server (comes with its package)"),
    ('/srv/jail', "the SFTP jail (the accounts' homes seen a second time)"),
    ('/var/lib/hestia-mdm-offline/drawn', 'map squares drawn for a day'),
    ('/var/lib/hestia-mdm-offline/*.pmtiles', 'the offline map (made again with v-add-mdm-offline-map)'),
    ('/var/lib/hestia-logs', 'the logs collected for searching (their files are kept by the system)'),
    ('/var/lib/hestia-restoretest/work-*', 'a restore test in progress'),
    ('{STATE}/work-*', 'a restore in progress'),
    ('/root/hst_backups', "the panel's own copies from its updates"),
    ('/var/lib/crowdsec/data/*.mmdb', 'address-to-country tables (downloaded again)'),
)
# ... and in every home that is taken (root's and those of people who are not panel accounts):
HOME_LEAVE = ('.cache', 'snap/*/common/.cache', 'snap/*/*/.cache', '.npm', '.yarn', '.pub-cache', '.gradle', '.cargo/registry',
              'go/pkg', '.bun/install/cache', '.cpanm/work', '.m2/repository', '.local/share/pnpm', '.local/share/Trash')
SYSTEM_SCHEMAS = ('information_schema', 'performance_schema', 'mysql', 'sys')
MONGO_DATA = '/var/lib/mongodb'
DB_FOLDERS = (MONGO_DATA, '/var/lib/postgresql', '/var/lib/mysql')   # their size is the room the dumps may need
SQLITE_UNDER = ('/var/lib/', '/opt/', '/srv/', '/opt', '/srv')   # where SQLite files are looked for


# ------------------------------------------------------------------ settings

def _read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='([^'\n]*)'", f.read(), re.M))
    except OSError:
        return {}


def conf():
    c = dict(DEFAULTS)
    c.update({k: v for k, v in _read(CONF).items() if k in DEFAULTS})
    if c['ON'] not in ('yes', 'no'):
        c['ON'] = 'yes'
    if c['KEY_SAVED'] not in ('yes', 'no'):
        c['KEY_SAVED'] = 'no'
    return c


def _paths(value):
    return [p for p in value.split(':') if p]


def _clean_path(path):
    path = str(path or '').strip()
    if not path.startswith('/') or re.search(r"[':\n\r\0*?\[\]]", path) or len(path) > 300:
        raise Fail(E_INVALID, "a path starts with / and has no quote, colon or wildcard in it")
    path = os.path.normpath(path)
    if path == '/':
        raise Fail(E_INVALID, 'not the whole disk: the accounts have their own backups')
    return path


def _save(c):
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    with open(CONF + '.new', 'w', encoding='utf-8') as f:
        for k in DEFAULTS:
            f.write("%s='%s'\n" % (k, c[k]))
    os.chmod(CONF + '.new', 0o640)
    os.replace(CONF + '.new', CONF)


def change(key, value, actor=''):
    """ON yes|no; KEY_SAVED yes|no; ADD, DROP a folder taken as well; SKIP, UNSKIP a folder left out."""
    key = str(key or '').upper().replace('-', '_')
    value = str(value or '').strip()
    c = conf()
    if key in ('ON', 'KEY_SAVED'):
        if value not in ('yes', 'no'):
            raise Fail(E_INVALID, 'yes or no')
        c[key] = value
        said = {'ON': 'the server backup is %s' % ('on' if value == 'yes' else 'off'),
                'KEY_SAVED': 'the recovery sheet of the server backup is marked as %s' % ('kept somewhere else' if value == 'yes' else 'not kept yet')}[key]
    elif key in ('ADD', 'DROP', 'SKIP', 'UNSKIP'):
        path = _clean_path(value)
        field = 'EXTRA' if key in ('ADD', 'DROP') else 'SKIP'
        have = _paths(c[field])
        if key in ('ADD', 'SKIP'):
            if key == 'ADD' and not os.path.exists(path):
                raise Fail(E_NOTEXIST, "%s doesn't exist" % path)
            if path in have:
                raise Fail(E_INVALID, 'it is on the list already')
            have.append(path)
        else:
            if path not in have:
                raise Fail(E_NOTEXIST, 'it is not on the list')
            have.remove(path)
        if len(':'.join(have)) > 4000:
            raise Fail(E_INVALID, 'the list is too long')
        c[field] = ':'.join(have)
        said = {'ADD': 'the server backup takes %s as well', 'DROP': 'the server backup no longer takes %s by request',
                'SKIP': 'the server backup leaves %s out', 'UNSKIP': 'the server backup no longer leaves %s out'}[key] % path
    else:
        raise Fail(E_ARGS, 'on, key-saved, add, drop, skip or unskip')
    _save(c)
    _log('Info', said[0].upper() + said[1:] + (' (by %s)' % actor[:40] if actor else '') + '.')
    return said


def mongo(source):
    """How the backup signs in to MongoDB, when it asks for a sign-in: SOURCE is a file only root reads
    that holds one mongodb:// address. "off" forgets it."""
    if source in ('off', 'no', ''):
        try:
            os.remove(MONGO)
        except OSError:
            pass
        return 'the MongoDB sign-in of the server backup is forgotten'
    try:
        st = os.stat(source)
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o077:
            raise Fail(E_INVALID, 'the file must belong to root and be readable by root only')
        with open(source, encoding='utf-8') as f:
            uri = f.read().strip()
    except OSError:
        raise Fail(E_NOTEXIST, 'the file could not be read')
    if not re.match(r'^mongodb(\+srv)?://[^\s\'"]{3,600}$', uri):
        raise Fail(E_INVALID, 'the file holds one address that starts with mongodb://')
    fd = os.open(MONGO + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write('uri: %s\n' % json.dumps(uri))
    os.replace(MONGO + '.new', MONGO)
    return 'the server backup signs in to MongoDB with it from now on'


# ------------------------------------------------------------------ helpers

def _log(level, text):
    try:
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-log-action'), 'system', level, 'Backup', text[:250]],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _env():
    env = dict(os.environ, GOMAXPROCS='2', RESTIC_READ_CONCURRENCY='2')
    if os.geteuid() == 0:
        env['HOME'] = '/root'   # under sudo HOME may be the caller's: rclone's settings and restic's cache are root's
    return env


def _sh(cmd, timeout=3600, stdout=None, env=None, input=None):
    """(code, stdout, stderr) of a command, never a shell."""
    try:
        r = subprocess.run(cmd, stdout=stdout if stdout is not None else subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, env=env, input=input, text=True, errors='replace', cwd='/')
        return r.returncode, r.stdout or '', r.stderr or ''
    except subprocess.TimeoutExpired:
        return 124, '', 'took too long'
    except OSError as e:
        return 127, '', str(e)


def _esc(s):
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _mb(n):
    return '%.1f GB' % (n / 2 ** 30) if n >= 2 ** 30 else '%.1f MB' % (n / 2 ** 20)


def _tell(title, html):
    """A notice in the panel and by email to the main administrator."""
    try:
        root = _read(os.path.join(HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), root, title, html], capture_output=True, timeout=30)
        contact = _read(os.path.join(HESTIA, 'data', 'users', root, 'user.conf')).get('CONTACT', '')
        mailer = '/opt/hestia-mail-shares/alert-mail.php'
        if contact and os.path.exists(mailer):
            text = re.sub(r'<[^>]+>', '', html.replace('</p>', '\n\n').replace('</li>', '\n'))
            subprocess.run([os.path.join(HESTIA, 'php', 'bin', 'php'), mailer, contact, title],
                           input=json.dumps({'text': text, 'html': html}), capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        pass


def repo():
    """(repository, why not) of the server backup: beside the accounts' repositories."""
    r = _read(os.path.join(HESTIA, 'conf', 'restic.conf')).get('REPO', '')
    if not r:
        return '', 'no offsite backup host is set (v-add-backup-host-restic)'
    if not shutil.which('restic'):
        return '', 'restic is not installed'
    return r.rstrip('/') + '/' + REPO_NAME, ''


def _restic(args, timeout=6 * 3600, stdout=None, lock=True):
    r, why = repo()
    if not r:
        return 2, '', why
    return _sh(['restic', '--repo', r, '--password-file', KEY] + ([] if lock else ['--no-lock']) + args, timeout, stdout, _env())


def _accounts():
    base = os.path.join(HESTIA, 'data', 'users')
    try:
        return sorted(u for u in os.listdir(base) if os.path.isfile(os.path.join(base, u, 'user.conf')))
    except OSError:
        return []


def _account_dbs():
    """The databases that belong to an account (they are in the accounts' backups): {'mysql': set, 'pgsql': set}."""
    out = {'mysql': set(), 'pgsql': set()}
    for f in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'db.conf')):
        try:
            with open(f, encoding='utf-8', errors='replace') as h:
                for line in h:
                    name = re.search(r"\bDB='([^']+)'", line)
                    kind = re.search(r"\bTYPE='([^']+)'", line)
                    if name:
                        out.setdefault(kind.group(1) if kind else 'mysql', set()).add(name.group(1))
        except OSError:
            pass
    return out


def _homes():
    """Homes under /home of people who are not panel accounts: nothing else backs them up."""
    accounts = set(_accounts())
    out = []
    try:
        for name in sorted(os.listdir('/home')):
            path = os.path.join('/home', name)
            if name not in accounts and name != 'lost+found' and os.path.isdir(path) and not os.path.islink(path):
                out.append(path)
    except OSError:
        pass
    return out


def _fill(pattern):
    return pattern.replace('{HESTIA}', HESTIA).replace('{STATE}', STATE)


def selection(c=None):
    """What a backup takes and leaves out now: {'TAKE': [(path, what)], 'LEAVE': [(pattern, why)]}."""
    c = c or conf()
    skip = _paths(c['SKIP'])
    take, seen = [], set()

    def add(path, what):
        path = os.path.normpath(path)
        if path in seen or path in skip or not os.path.exists(path):
            return
        seen.add(path)
        take.append((path, what))

    for pattern, what in TAKE:
        pattern = _fill(pattern)
        for path in (sorted(glob.glob(pattern)) if '*' in pattern else [pattern]):
            if os.path.normpath(path) != os.path.normpath(STATE):   # its own folder: only the collected part, added by run()
                add(path, what)
    for path in _homes():
        add(path, 'the home of somebody who is not a panel account')
    for path in _paths(c['EXTRA']):
        add(path, 'added by the administrator')
    leave = [(_fill(p), why) for p, why in LEAVE]
    for home in ['/root'] + _homes():
        leave += [(os.path.join(home, x), 'a cache') for x in HOME_LEAVE]
    leave += [(p, 'left out by the administrator') for p in skip]
    return {'TAKE': take, 'LEAVE': leave}


def _du(path, leave):
    """Bytes under PATH, without what is left out."""
    import fnmatch
    pats = [p for p, _ in leave]
    total = 0
    if os.path.isfile(path):
        try:
            return os.lstat(path).st_size
        except OSError:
            return 0
    for folder, dirs, files in os.walk(path, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not any(fnmatch.fnmatch(os.path.join(folder, d), p) for p in pats)
                   and not os.path.islink(os.path.join(folder, d))]
        for name in files:
            full = os.path.join(folder, name)
            if any(fnmatch.fnmatch(full, p) for p in pats):
                continue
            try:
                total += os.lstat(full).st_size
            except OSError:
                pass
    return total


# ------------------------------------------------------------------ collecting

class _Notes:
    def __init__(self):
        self.checks, self.warnings, self.problems, self.parts = [], [], [], []

    def part(self, kind, name, path, **more):
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        self.parts.append(dict(KIND=kind, NAME=name, FILE=os.path.relpath(path, STAGE), SIZE=size, **more))
        return size


def _is_sqlite(path):
    try:
        with open(path, 'rb') as f:
            return f.read(16) == b'SQLite format 3\0'
    except OSError:
        return False


def _collect_sqlite(take, notes):
    """Every SQLite file in what is taken from /var/lib, copied through SQLite: whole even while written.
    Returns the paths left out of the plain copy because their whole copy is in the collected part."""
    staged, n, size = [], 0, 0
    for path, _ in take:
        if not path.startswith(SQLITE_UNDER) or not os.path.isdir(path):
            continue
        for folder, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d)) and not d.startswith('work-')
                       and d not in ('node_modules', '.git', 'site-packages', '__pycache__')]
            for name in files:
                src = os.path.join(folder, name)
                if not name.endswith(('.db', '.sqlite', '.sqlite3')) or os.path.islink(src) or not _is_sqlite(src):
                    continue
                dst = os.path.join(STAGE, 'sqlite', src.lstrip('/'))
                os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
                try:
                    a = sqlite3.connect('file:%s?mode=ro' % src, uri=True, timeout=60)
                    b = sqlite3.connect(dst)
                    with b:
                        a.backup(b)
                    ok = b.execute('PRAGMA quick_check').fetchone()[0]
                    a.close()
                    b.close()
                    if ok != 'ok':
                        raise sqlite3.DatabaseError('the copy is damaged: %s' % str(ok)[:80])
                except sqlite3.Error as e:
                    notes.warnings.append('%s could not be copied through SQLite (%s): the file is taken as it lies' % (src, str(e)[:120]))
                    try:
                        os.remove(dst)
                    except OSError:
                        pass
                    continue
                os.chmod(dst, 0o600)
                size += notes.part('sqlite', src, dst, ORIGIN=src)
                staged.append(src)
                n += 1
    if n:
        notes.checks.append('%d SQLite files copied whole (%s)' % (n, _mb(size)))
    return staged


def _as(user, cmd):
    return ['runuser', '-u', user, '--'] + cmd if os.geteuid() == 0 else cmd


def _pg_clusters():
    """PostgreSQL's clusters: [(version, name, port, running, data folder)]; [] when it has no cluster tool."""
    if not shutil.which('pg_lsclusters'):
        return []
    code, out, _ = _sh(['pg_lsclusters', '--no-header'], 60)
    rows = []
    for line in out.splitlines() if code == 0 else ():
        f = line.split()
        if len(f) >= 6 and re.match(r'^[\w.-]+$', f[0]) and re.match(r'^[\w.-]+$', f[1]):
            rows.append((f[0], f[1], f[2], f[3].startswith('online'), f[5]))
    return rows


def _collect_postgres(notes):
    """Dumps what no account owns from every running cluster. Returns [(folder, what)]: the data folders
    of stopped clusters, which can only be taken as they lie."""
    if not shutil.which('pg_dump') or not shutil.which('psql'):
        return []
    clusters = _pg_clusters()
    lying = [(c[4], 'the stopped PostgreSQL cluster %s/%s, as it lies' % (c[0], c[1])) for c in clusters if not c[3] and os.path.isdir(c[4])]
    live = [c for c in clusters if c[3]] or ([] if clusters else [('', '', '5432', True, '')])
    mine = _account_dbs()['pgsql']
    done, size = 0, 0
    for ver, name, port, _, _ in live:
        env = dict(os.environ, PGCLUSTER='%s/%s' % (ver, name)) if ver else None
        label = '%s-%s' % (ver, name) if ver else 'main'
        code, out, err = _sh(_as('postgres', ['psql', '-At', '-c', 'SELECT datname FROM pg_database WHERE NOT datistemplate']), 120, env=env)
        if code != 0:
            if ver or _sh(['systemctl', 'is-active', '--quiet', 'postgresql'], 30)[0] == 0:
                notes.problems.append('PostgreSQL (%s) could not be asked for its databases: %s' % (label, err.strip()[-200:] or 'code %d' % code))
            continue
        into = os.path.join(STAGE, 'dumps', 'postgresql', label)
        os.makedirs(into, mode=0o700, exist_ok=True)
        # the accounts' databases are in the cluster the panel uses, the one on the usual port
        skip = mine if port == '5432' or len(live) == 1 else set()
        for db in [d for d in out.split() if d not in skip and re.match(r'^[\w.-]{1,63}$', d)]:
            target = os.path.join(into, db + '.dump')
            with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
                code, _, err = _sh(_as('postgres', ['pg_dump', '-Fc', db]), 3 * 3600, stdout=f, env=env)
            if code != 0:
                notes.problems.append('the PostgreSQL database %s (%s) could not be dumped: %s' % (db, label, err.strip()[-200:] or 'code %d' % code))
                os.remove(target)
                continue
            size += notes.part('postgresql', '%s/%s' % (label, db), target)
            done += 1
        target = os.path.join(into, 'globals.sql')
        with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
            code, _, err = _sh(_as('postgres', ['pg_dumpall', '--globals-only']), 600, stdout=f, env=env)
        if code == 0:
            notes.part('postgresql-roles', label, target)
        else:
            notes.problems.append("PostgreSQL's roles (%s) could not be dumped: %s" % (label, err.strip()[-200:] or 'code %d' % code))
            os.remove(target)
    if done:
        notes.checks.append('%d PostgreSQL databases that belong to no account dumped (%s), and the roles' % (done, _mb(size)))
    if lying:
        notes.checks.append('%d stopped PostgreSQL clusters taken as they lie' % len(lying))
    return lying


def _collect_mysql(notes):
    client = shutil.which('mariadb') or shutil.which('mysql')
    dump = shutil.which('mariadb-dump') or shutil.which('mysqldump')
    if not client or not dump:
        return
    code, out, err = _sh([client, '--batch', '--skip-column-names', '-e', 'SHOW DATABASES'], 120)
    if code != 0:
        if any(_sh(['systemctl', 'is-active', '--quiet', s], 30)[0] == 0 for s in ('mariadb', 'mysql')):
            notes.problems.append('MariaDB could not be asked for its databases: %s' % (err.strip()[-200:] or 'code %d' % code))
        return
    into = os.path.join(STAGE, 'dumps', 'mysql')
    os.makedirs(into, mode=0o700, exist_ok=True)
    mine = _account_dbs()['mysql']
    done, size = 0, 0
    for db in [d for d in out.split('\n') if d and d not in mine and d not in SYSTEM_SCHEMAS and re.match(r'^[\w.$-]{1,64}$', d)]:
        target = os.path.join(into, db + '.sql')
        with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
            code, _, err = _sh([dump, '--single-transaction', '--routines', '--triggers', '--events', '--databases', db], 3 * 3600, stdout=f)
        if code != 0:
            notes.problems.append('the MariaDB database %s could not be dumped: %s' % (db, err.strip()[-200:] or 'code %d' % code))
            continue
        size += notes.part('mysql', db, target)
        done += 1
    # who may sign in and to what, as statements: the accounts' database users are among them
    code, out, _ = _sh([client, '--batch', '--skip-column-names', '-e',
                        "SELECT CONCAT(QUOTE(user), '@', QUOTE(host)) FROM mysql.user WHERE user NOT IN ('mariadb.sys', 'mysql.sys', 'mysql.session', 'mysql.infoschema') ORDER BY 1"], 120)
    if code == 0:
        target = os.path.join(into, 'grants.sql')
        n = 0
        with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            for who in [w for w in out.split('\n') if re.match(r"^'(?:[^'\\]|\\.|'')*'@'(?:[^'\\]|\\.|'')*'$", w)]:
                code, grants, _ = _sh([client, '--batch', '--skip-column-names', '--raw', '-e', 'SHOW GRANTS FOR ' + who], 60)
                if code == 0 and grants.strip():
                    f.write('-- %s\n%s\n' % (who, ''.join(g + ';\n' for g in grants.strip().split('\n'))))
                    n += 1
        if n:
            notes.part('mysql-grants', '%d sign-ins' % n, target)
    if done:
        notes.checks.append('%d MariaDB databases that belong to no account dumped (%s)' % (done, _mb(size)))


def _collect_mongo(notes):
    """True when MongoDB's data folder has to be taken as it lies (no dump was possible)."""
    if not os.path.isdir(MONGO_DATA):
        return False
    running = any(_sh(['systemctl', 'is-active', '--quiet', s], 30)[0] == 0 for s in ('mongod', 'mongodb'))
    if not running:
        notes.checks.append("MongoDB is stopped: its data folder is taken as it lies")
        return True
    if not shutil.which('mongodump'):
        notes.warnings.append("mongodump is not installed: MongoDB's data folder is copied while it runs, which may not restore")
        return True
    into = os.path.join(STAGE, 'dumps', 'mongodb')
    os.makedirs(into, mode=0o700, exist_ok=True)
    target = os.path.join(into, 'dump.archive')
    cmd = ['mongodump', '--quiet', '--archive=' + target] + (['--config', MONGO] if os.path.exists(MONGO) else [])
    code, _, err = _sh(cmd, 3 * 3600)
    if code == 0 and os.path.exists(target) and os.path.getsize(target) > 0:
        os.chmod(target, 0o600)
        notes.checks.append('MongoDB dumped (%s)' % _mb(notes.part('mongodb', 'all databases', target)))
        return False
    try:
        os.remove(target)
    except OSError:
        pass
    if os.path.exists(MONGO):
        notes.problems.append('MongoDB could not be dumped: %s' % (re.sub(r'mongodb(\+srv)?://\S+', 'mongodb://…', err.strip())[-200:] or 'code %d' % code))
    else:
        notes.warnings.append("MongoDB asks for a sign-in and the backup has none: its data folder is copied while it runs, which may not "
                              "restore. Give the backup a sign-in with v-change-sys-server-backup mongo FILE")
    return True


def _collect_docker(notes):
    if not shutil.which('docker'):
        return
    code, out, _ = _sh(['docker', 'ps', '-aq'], 60)
    if code != 0:
        return
    into = os.path.join(STAGE, 'docker')
    os.makedirs(into, mode=0o700, exist_ok=True)
    ids = out.split()
    files = []
    for name, cmd in (('containers.json', ['docker', 'inspect'] + ids if ids else None),
                      ('images.txt', ['docker', 'images', '--digests', '--no-trunc']),
                      ('volumes.txt', ['docker', 'volume', 'ls']),
                      ('networks.txt', ['docker', 'network', 'ls'])):
        if not cmd:
            continue
        code, out, _ = _sh(cmd, 120)
        if code == 0:
            target = os.path.join(into, name)
            with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
                f.write(out)
            notes.part('docker', name, target)
            files.append(name)
            if name == 'containers.json':
                try:   # the compose files the containers were started from, wherever they lie
                    for c in json.loads(out):
                        for cf in (c.get('Config', {}).get('Labels', {}) or {}).get('com.docker.compose.project.config_files', '').split(','):
                            if cf and os.path.isfile(cf) and os.path.getsize(cf) < 2 ** 20:
                                dst = os.path.join(into, 'compose', cf.lstrip('/'))
                                os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
                                shutil.copyfile(cf, dst)
                except (ValueError, OSError):
                    pass
    if files:
        notes.checks.append('what the %d Docker containers were started with is written down (their images are downloaded again)' % len(ids))


INVENTORY = (
    ('system.txt', ['sh', '-c', 'cat /etc/os-release; echo; uname -a; echo; hostname -f; echo; date']),
    ('packages.txt', ['dpkg-query', '-W', '-f', '${Package}\t${Version}\t${Status}\n']),
    ('packages-chosen.txt', ['apt-mark', 'showmanual']),
    ('snaps.txt', ['snap', 'list']),
    ('services-on.txt', ['systemctl', 'list-unit-files', '--state=enabled', '--no-legend', '--no-pager']),
    ('timers.txt', ['systemctl', 'list-timers', '--all', '--no-legend', '--no-pager']),
    ('listening.txt', ['ss', '-H', '-tulnp']),
    ('firewall.txt', ['iptables-save']),
    ('firewall-ipv6.txt', ['ip6tables-save']),
    ('disks.txt', ['sh', '-c', 'lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT; echo; df -hT; echo; cat /etc/fstab']),
    ('network.txt', ['sh', '-c', 'ip -br addr; echo; ip route; echo; ip -6 route']),
    ('php.txt', ['sh', '-c', 'ls /etc/php 2>/dev/null; php -v 2>/dev/null | head -1']),
    ('panel-settings.json', ['{HESTIA}/bin/v-list-sys-config', 'json']),
    ('panel-accounts.json', ['{HESTIA}/bin/v-list-users', 'json']),
    ('panel-addresses.json', ['{HESTIA}/bin/v-list-sys-ips', 'json']),
)


def _collect_inventory(notes):
    into = os.path.join(STAGE, 'inventory')
    os.makedirs(into, mode=0o700, exist_ok=True)
    n = 0
    for name, cmd in INVENTORY:
        cmd = [_fill(x) for x in cmd]
        if not (shutil.which(cmd[0]) or os.path.exists(cmd[0])):
            continue
        code, out, _ = _sh(cmd, 120)
        if code == 0 and out.strip():
            target = os.path.join(into, name)
            with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
                f.write(out)
            notes.part('inventory', name, target)
            n += 1
    if n:
        notes.checks.append('%d lists of what is installed and switched on' % n)


def collect(c=None):
    """Fills the collected part (STATE/stage) and returns (take, leave, notes): what restic is then given."""
    c = c or conf()
    shutil.rmtree(STAGE, ignore_errors=True)
    os.makedirs(STAGE, mode=0o700)
    notes = _Notes()
    sel = selection(c)
    take, leave = list(sel['TAKE']), list(sel['LEAVE'])
    need = 2 ** 30
    for folder in DB_FOLDERS:
        if os.path.isdir(folder):
            need += _du(folder, [])
    free = shutil.disk_usage(STATE).free
    if free < need:
        notes.problems.append('too little room to collect the databases: %s free, about %s needed' % (_mb(free), _mb(need)))
    else:
        for src in _collect_sqlite(take, notes):
            leave += [(src, 'copied whole into the collected part'), (src + '-wal', 'with it'), (src + '-shm', 'with it'), (src + '-journal', 'with it')]
        take += [t for t in _collect_postgres(notes) if t[0] not in _paths(c['SKIP'])]
        _collect_mysql(notes)
        if _collect_mongo(notes) and MONGO_DATA not in _paths(c['SKIP']):
            take.append((MONGO_DATA, "MongoDB's data folder, as it lies"))
        _collect_docker(notes)
    _collect_inventory(notes)
    return take, leave, notes


# ------------------------------------------------------------------ the backup

def _ready():
    """The repository, made when this is the first backup. Raises Fail when it cannot be used."""
    r, why = repo()
    if not r:
        raise Fail(E_CONNECT, why)
    fresh = not os.path.exists(KEY)
    if fresh:
        fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(secrets.token_urlsafe(32) + '\n')
    code, _, err = _restic(['cat', 'config'], 600, lock=False)
    if code == 0:
        return r
    said = err.strip()[-300:] or 'code %d' % code
    if code == 10 or 'does not exist' in err or 'Is there a repository' in err:
        code, _, err = _restic(['init'], 900)
        if code == 0:
            _log('Info', 'The repository of the server backup was made.')
            return r
        said = err.strip()[-300:] or 'code %d' % code
    if fresh:
        os.remove(KEY)   # nothing was ever written with it
    if code == 12 or 'wrong password' in err:
        raise Fail(E_CONNECT, 'the backup host has server backups that the key on this server does not open: put the key from the '
                   'recovery sheet into %s (one line, readable by root only)' % KEY)
    raise Fail(E_CONNECT, 'the repository of the server backup could not be opened: %s' % said)


def _keep_args():
    hc = _read(os.path.join(HESTIA, 'conf', 'restic.conf'))
    args = []
    for key, flag in (('SNAPSHOTS', '--keep-last'), ('KEEP_DAILY', '--keep-daily'), ('KEEP_WEEKLY', '--keep-weekly'),
                      ('KEEP_MONTHLY', '--keep-monthly'), ('KEEP_YEARLY', '--keep-yearly')):
        v = hc.get(key, '')
        if re.match(r'^\d+$', v) and int(v) > 0:
            args += [flag, v]
    return args


def _write_status(**new):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    try:
        with open(STATUS, encoding='utf-8') as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    st.update(new)
    c = conf()
    st.update(ON=c['ON'], KEY_SAVED=c['KEY_SAVED'])
    with open(STATUS + '.new', 'w', encoding='utf-8') as f:
        json.dump(st, f)
    os.chmod(STATUS + '.new', 0o644)
    os.replace(STATUS + '.new', STATUS)
    os.chmod(STATE, 0o711)   # the alerts read status.json; the folder stays unlistable
    return st


def running():
    if not os.path.exists(LOCK):
        return False
    try:
        with open(LOCK, 'a') as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f, fcntl.LOCK_UN)
        return False
    except OSError:
        return True


def plan():
    """What a backup would take now and how large it is, without making one: nothing is dumped or sent."""
    sel = selection()
    rows = [{'PATH': p, 'WHAT': what, 'BYTES': _du(p, sel['LEAVE'])} for p, what in sel['TAKE']]
    dbs = _account_dbs()
    return {'TAKE': rows, 'LEAVE': [{'PATH': p, 'WHY': why} for p, why in sel['LEAVE'] if glob.glob(p)],
            'BYTES': sum(r['BYTES'] for r in rows), 'REPO': repo()[0].rsplit(':', 1)[-1], 'WHY_NOT': repo()[1],
            'ACCOUNT_DATABASES': len(dbs['mysql']) + len(dbs['pgsql']),
            'NOTE': 'The databases that belong to no account are dumped on top of this.'}


def run(force=False, actor=''):
    """One server backup. Returns its result; a failure is also told to the administrator."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    lock = open(LOCK, 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise Fail(E_INVALID, 'a server backup is running already')
    c = conf()
    if c['ON'] != 'yes' and not force:
        return {'RESULT': 'off'}
    started = time.time()
    snapshot, added, total, files = '', 0, 0, 0
    mask = os.umask(0o077)   # what is collected holds keys and dumps: for root's eyes only
    try:
        _ready()
        take, leave, notes = collect(c)
        manifest = {'VERSION': 1, 'TS': int(started), 'HOST': os.uname().nodename, 'TAKEN': [{'PATH': p, 'WHAT': w} for p, w in take],
                    'LEFT_OUT': [{'PATH': p, 'WHY': w} for p, w in leave], 'PARTS': notes.parts, 'WARNINGS': notes.warnings,
                    'PROBLEMS': notes.problems,
                    'RESTORE': 'restic restore SNAPSHOT --target FOLDER, then: SQLite files and dumps are under %s' % STAGE}
        with open(os.open(os.path.join(STAGE, 'manifest.json'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
            json.dump(manifest, f, indent=1)
        ex = os.path.join(STATE, 'exclude.txt')
        with open(ex, 'w', encoding='utf-8') as f:
            f.write('\n'.join(p for p, _ in leave) + '\n')
        log = os.path.join(STATE, 'last-run.json')
        with open(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as out:
            cmd = ['backup', '--tag', 'server', '--group-by', 'host,tags', '--exclude-file', ex, '--exclude-caches', '--limit-upload', '10240',
                   '--read-concurrency', '2', '--json', '--quiet', STAGE] + [p for p, _ in take]
            nice = ['ionice', '-c2', '-n7', 'nice', '-n', '19'] if shutil.which('ionice') and shutil.which('nice') else []
            r = repo()[0]
            code, _, err = _sh(nice + ['restic', '--repo', r, '--password-file', KEY] + cmd, 12 * 3600, out, _env())
        with open(log, encoding='utf-8', errors='replace') as f:
            for line in f:
                try:
                    m = json.loads(line)
                except ValueError:
                    continue
                if m.get('message_type') == 'summary':
                    snapshot = (m.get('snapshot_id') or '')[:8]
                    added, total = int(m.get('data_added') or 0), int(m.get('total_bytes_processed') or 0)
                    files = int(m.get('total_files_processed') or 0)
        if code in (0, 3) and not snapshot:   # the summary was not read: ask which snapshot it made
            c2, out2, _ = _restic(['snapshots', '--json', '--tag', 'server', '--latest', '1'], 300, lock=False)
            try:
                newest = max(json.loads(out2) if c2 == 0 else [], key=lambda x: x.get('time', ''), default=None)
            except ValueError:
                newest = None
            if newest and _snap_ts(newest.get('time', '')) >= started - 120:
                snapshot = newest.get('short_id') or newest.get('id', '')[:8]
        if code == 3 and snapshot:
            notes.warnings.append('some files could not be read and are missing from this backup: %s' % (err.strip().splitlines() or ['?'])[0][:200])
        elif code != 0 or not snapshot:
            notes.problems.append('sending the backup failed: %s' % (err.strip()[-300:] or 'code %d' % code))
        if snapshot:
            notes.checks.append('snapshot %s: %d files, %s, of which %s were new' % (snapshot, files, _mb(total), _mb(added)))
            keep = _keep_args()
            if keep:
                code, _, err = _restic(['forget', '--tag', 'server', '--group-by', 'host,tags'] + keep + ['--prune'], 6 * 3600)
                if code != 0:
                    notes.warnings.append('older backups could not be thinned out: %s' % (err.strip()[-200:] or 'code %d' % code))
        checks, warnings, problems = notes.checks, notes.warnings, notes.problems
    except Fail as e:
        checks, warnings, problems = [], [], [str(e)]
    except Exception as e:   # a fault here is a failed backup, never a silent one
        checks, warnings, problems = [], [], ['the backup itself failed: %s: %s' % (type(e).__name__, str(e)[:200])]
    finally:
        shutil.rmtree(STAGE, ignore_errors=True)
        os.umask(mask)
    result = 'failed' if problems else 'warning' if warnings else 'done'
    now = int(time.time())
    row = {'RESULT': result, 'TS': now, 'SECONDS': int(now - started), 'SNAPSHOT': snapshot, 'BYTES': total, 'NEW_BYTES': added,
           'FILES': files, 'CHECKS': checks, 'WARNINGS': warnings, 'PROBLEMS': problems, 'ACTOR': str(actor or '')[:40]}
    good = {'LAST_GOOD': now, 'LAST_GOOD_SNAPSHOT': snapshot} if snapshot and result != 'failed' else {}
    _write_status(LAST=row, **good)
    _log('Warning' if result != 'done' else 'Info', 'Server backup %s%s' % (
        {'done': 'made', 'warning': 'made, with warnings', 'failed': 'failed'}[result],
        ': ' + '; '.join(problems or warnings)[:180] if problems or warnings else ' (snapshot %s, %s)' % (snapshot, _mb(total))))
    if result == 'failed':
        _tell('The server backup failed', '<p>The nightly backup of what the account backups leave out (settings, keys, the kit\'s '
              'records, apps, databases that belong to no account) failed:</p><ul>%s</ul><p>Until it works again, a lost server could '
              'not be rebuilt as it is. Run <code>v-backup-sys-server now</code> to see it fail by hand.</p>' % ''.join('<li>%s</li>' % _esc(p) for p in problems))
    return row


# ------------------------------------------------------------------ looking, restoring, testing

def _snap_ts(when):
    """restic's time of a snapshot (2026-12-14T06:20:11.123-05:00, or ...Z) as seconds."""
    import calendar
    m = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)?$', str(when or '').strip())
    if not m:
        return 0
    t = time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')
    if not m.group(2):
        return int(time.mktime(t))
    off = 0 if m.group(2) == 'Z' else (1 if m.group(2)[0] == '+' else -1) * (int(m.group(2)[1:3]) * 3600 + int(m.group(2)[4:6]) * 60)
    return calendar.timegm(t) - off


def snapshots(limit=30):
    code, out, err = _restic(['snapshots', '--json', '--tag', 'server'], 600, lock=False)
    try:
        rows = json.loads(out) if code == 0 else None
    except ValueError:
        rows = None
    if rows is None:
        raise Fail(E_CONNECT, 'the server backups could not be listed: %s' % (err.strip()[-300:] or 'code %d' % code))
    rows.sort(key=lambda s: s.get('time', ''), reverse=True)
    return [{'ID': s.get('short_id') or s.get('id', '')[:8], 'TS': _snap_ts(s.get('time', '')), 'TIME': s.get('time', '')[:19].replace('T', ' '),
             'HOST': s.get('hostname', ''), 'PATHS': len(s.get('paths') or [])} for s in rows[:limit]]


def status():
    try:
        with open(STATUS, encoding='utf-8') as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    c = conf()
    r, why = repo()
    st.update(ON=c['ON'], KEY_SAVED=c['KEY_SAVED'], EXTRA=_paths(c['EXTRA']), SKIP=_paths(c['SKIP']), READY='yes' if r else 'no',
              WHY_NOT=why, REPO=r.rsplit(':', 1)[-1], STARTED='yes' if os.path.exists(KEY) else 'no', RUNNING='yes' if running() else 'no',
              MONGO_SIGN_IN='yes' if os.path.exists(MONGO) else 'no')
    st.setdefault('LAST', None)
    st.setdefault('LAST_GOOD', 0)
    return st


def recovery():
    """What has to be kept somewhere else to open the backups when this server is gone. It holds the key:
    for the administrator's own eyes, never for a log."""
    r, why = repo()
    if not r or not os.path.exists(KEY):
        raise Fail(E_NOTEXIST, why or 'no server backup was made yet')
    with open(KEY, encoding='utf-8') as f:
        key = f.read().strip()
    lines = ['RECOVERY SHEET of the server backup of %s, written %s' % (os.uname().nodename, time.strftime('%Y-%m-%d')), '',
             'Keep this somewhere that is not this server: a password manager, or paper in a safe place.',
             'Whoever has it and can reach the backup host can read every backup of this server.', '',
             'Repository:  %s' % r, 'Key:         %s' % key, '']
    if r.startswith('rclone:'):
        cfg = os.environ.get('RCLONE_CONFIG') or '/root/.config/rclone/rclone.conf'
        lines += ['The repository is reached through rclone. Keep a copy of its settings file as well:', '    %s' % cfg,
                  '(it holds the sign-in to the backup host; without it, the host\'s own sign-in is needed to set rclone up again).', '']
    if os.path.exists('/var/lib/hestia-vault/on') and os.path.exists('/var/lib/systemd/credential.secret'):
        import hcp_vault
        master = ('(left out: the panel never sees it. Write this sheet as root on the server itself.)' if hcp_vault.from_panel()
                  else hcp_vault.master_for_sheet())
        lines += ["The server's secrets (Cloudflare, Amazon SES, MDM and the kit's keys) are in the backup only locked, in",
                  '/etc/hestia-vault. The master key that opens them is not in any backup. It is:', '',
                  '    Vault master key:  %s' % master, '',
                  'To open them on a new server: put it back as the master key, then start the vault:',
                  "    echo 'KEY' | base64 -d > /var/lib/systemd/credential.secret; chmod 400 /var/lib/systemd/credential.secret",
                  '    v-manage-vault boot', '',
                  'A new master key (v-manage-vault rekey) makes this sheet old: write it again then.', '']
    lines += ['A passphrase of your own can open the backups as well; restic asks for it twice:',
              '    restic -r %s --password-file %s key add' % (r, KEY), '',
              'To bring the newest backup back on any computer with restic (and rclone, if used):',
              '    restic -r %s restore latest --tag server --target /restore' % r, '',
              "The accounts' own backups are beside it, one repository for each account. Their keys are inside this backup:",
              '    /restore%s/data/users/ACCOUNT/restic.conf' % HESTIA, '',
              'When this is stored, tell the server: v-change-sys-server-backup key-saved yes']
    return '\n'.join(lines)


RESTORE_UNDER = ('/var/tmp', '/tmp', '/mnt', '/media', STATE)   # where a restore may go: nothing here is backed up or live


def _safe_target(target):
    """A folder a restore may go into: new or empty, of its own, and nothing the server lives in."""
    target = os.path.normpath(str(target or ''))
    if not target.startswith('/') or target == '/' or re.search(r"['\n\r\0]", target):
        raise Fail(E_INVALID, 'the folder to restore into is a full path, and never /')
    real = os.path.realpath(target)
    live = [os.path.realpath(p) for p, _ in selection()['TAKE']] + _homes() + [os.path.join('/home', u) for u in _accounts()]
    for p in live + [os.path.realpath(STAGE)]:
        if real == p or real.startswith(p.rstrip('/') + '/'):
            raise Fail(E_INVALID, 'not into %s: a restore goes into a folder of its own, never over the live server' % p)
    if not any(real.startswith(os.path.realpath(u).rstrip('/') + '/') for u in RESTORE_UNDER):
        raise Fail(E_INVALID, 'a restore goes into a new folder under %s' % ', '.join(RESTORE_UNDER))
    if os.path.lexists(target) and (os.path.islink(target) or not os.path.isdir(target) or os.listdir(target)):
        raise Fail(E_INVALID, 'the folder to restore into must be new or empty')
    return target


def restore(snapshot, target, paths=()):
    """Brings a server backup (or the PATHS of it) back into TARGET, a folder of its own."""
    snapshot = str(snapshot or 'latest')
    if not re.match(r'^(latest|[0-9a-f]{8,64})$', snapshot):
        raise Fail(E_INVALID, 'a snapshot is "latest" or its id')
    target = _safe_target(target)
    if not os.path.exists(KEY):
        raise Fail(E_NOTEXIST, 'no server backup was made yet')
    args = ['restore', snapshot, '--target', target] + (['--tag', 'server'] if snapshot == 'latest' else [])
    for p in paths:
        args += ['--include', _clean_path(p)]
    os.makedirs(target, mode=0o700, exist_ok=True)
    code, _, err = _restic(args, 12 * 3600, lock=False)
    if code != 0:
        raise Fail(E_CONNECT, 'the restore failed: %s' % (err.strip()[-300:] or 'code %d' % code))
    _log('Info', 'Server backup %s restored into %s.' % (snapshot, target))
    return {'TARGET': target, 'SNAPSHOT': snapshot, 'COLLECTED': os.path.join(target, STAGE.lstrip('/'))}


def verify(work):
    """Restores the newest server backup's collected part and a sample of its files into WORK and checks
    them, for the restore tests: {'source', 'backup_ts', 'checks', 'problems', 'warnings'} or None when
    there is no server backup to test."""
    r, why = repo()
    if not r or not os.path.exists(KEY) or conf()['ON'] != 'yes':
        return None
    source = r.rsplit(':', 1)[-1]
    checks, problems, warnings = [], [], []
    out = {'source': source, 'backup_ts': 0, 'checks': checks, 'problems': problems, 'warnings': warnings}
    code, text, err = _restic(['snapshots', '--json', '--tag', 'server', '--latest', '1'], 300, lock=False)
    try:
        snaps = json.loads(text) if code == 0 else None
    except ValueError:
        snaps = None
    if not snaps:
        problems.append('the server backup could not be read%s' % (': ' + err.strip()[-300:] if err.strip() else ' (no snapshot)'))
        return out
    snap = max(snaps, key=lambda s: s.get('time', ''))
    sid = snap.get('short_id') or snap.get('id', '')[:8]
    born = _snap_ts(snap.get('time', ''))
    out['backup_ts'] = born
    checks.append('snapshot %s from %s' % (sid, snap.get('time', '?')[:16].replace('T', ' ')))
    if born and time.time() - born > STALE_HOURS * 3600:
        warnings.append('the newest server backup is %d days old' % ((time.time() - born) / 86400))
    code, text, err = _restic(['ls', sid, '--json'], 1800, lock=False)
    nodes = []
    for line in text.splitlines() if code == 0 else ():
        try:
            n = json.loads(line)
        except ValueError:
            continue
        if n.get('type') == 'file' and isinstance(n.get('path'), str):
            nodes.append((n['path'], int(n.get('size') or 0)))
    if not nodes:
        problems.append('the files of snapshot %s could not be listed%s' % (sid, ': ' + err.strip()[-200:] if err.strip() else ''))
        return out
    stage_prefix = STAGE.rstrip('/') + '/'
    collected = [n for n in nodes if n[0].startswith(stage_prefix)]
    others = [n for n in nodes if not n[0].startswith(stage_prefix) and n[1] <= 20 * 2 ** 20]
    sample = random.sample(others, min(SAMPLE, len(others)))
    # the directory's newest nightly backup is always restored and opened (hcp_directory)
    dirbak = sorted(n for n in nodes if n[0].startswith('/var/lib/hestia-directory/backup/') and n[0].endswith('.tar.bz2'))
    if dirbak and dirbak[-1] not in sample:
        sample.append(dirbak[-1])
    need = sum(s for _, s in collected) + sum(s for _, s in sample)
    if shutil.disk_usage(work).free < 2 * need + 2 ** 30:
        problems.append('too little room to restore the collected part (%s) for the test' % _mb(need))
        return out
    into = os.path.join(work, 'server')
    os.makedirs(into, mode=0o700, exist_ok=True)
    args = ['restore', sid, '--target', into, '--include', STAGE]
    for path, _ in sample:
        args += ['--include', path]
    code, _, err = _restic(args, 6 * 3600, lock=False)
    if code != 0:
        problems.append('restoring snapshot %s failed: %s' % (sid, err.strip()[-300:] or 'code %d' % code))
    bad = []
    for path, size in collected + sample:
        try:
            if os.path.getsize(os.path.join(into, path.lstrip('/'))) != size:
                bad.append(path)
        except OSError:
            bad.append(path)
    if bad:
        problems.append('%d of %d files did not come back whole from the server backup, e.g. %s' % (len(bad), len(collected) + len(sample), bad[0]))
    checks.append('%d collected files and a sample of %d others (of %d) restored and compared' % (len(collected), len(sample), len(nodes)))
    if dirbak:
        try:
            import hcp_directory
            why = hcp_directory.check_backup(os.path.join(into, dirbak[-1][0].lstrip('/')))
        except ImportError:
            why = None
        if why:
            problems.append('the directory backup %s: %s' % (os.path.basename(dirbak[-1][0]), why))
        elif why == '':
            checks.append('the directory backup %s opens and holds the directory' % os.path.basename(dirbak[-1][0]))
    base = os.path.join(into, STAGE.lstrip('/'))
    try:
        with open(os.path.join(base, 'manifest.json'), encoding='utf-8') as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        problems.append('the backup has no readable manifest: it does not say what is in it')
        return out
    for w in manifest.get('WARNINGS') or []:
        warnings.append('when it was made: ' + str(w)[:200])
    for p in manifest.get('PROBLEMS') or []:
        problems.append('when it was made: ' + str(p)[:200])
    counts = {}
    for part in manifest.get('PARTS') or []:
        kind, name = part.get('KIND', ''), part.get('NAME', '')
        path = os.path.join(base, str(part.get('FILE', '')))
        try:
            size = os.path.getsize(path)
        except OSError:
            problems.append('%s %s is named in the manifest and missing from the backup' % (kind, name))
            continue
        if size != part.get('SIZE'):
            problems.append('%s %s has another size than when it was made' % (kind, name))
            continue
        why = ''
        if kind == 'sqlite':
            try:
                db = sqlite3.connect('file:%s?mode=ro' % path, uri=True)
                ok = db.execute('PRAGMA integrity_check').fetchone()[0]
                db.close()
                why = '' if ok == 'ok' else str(ok)[:100]
            except sqlite3.Error as e:
                why = str(e)[:100]
        elif kind == 'postgresql' and shutil.which('pg_restore'):
            code, text, err = _sh(['pg_restore', '-l', path], 600)
            why = '' if code == 0 and text.strip() else (err.strip()[-100:] or 'not a readable dump')
        elif kind == 'mysql-grants':
            with open(path, encoding='utf-8', errors='replace') as f:
                why = '' if 'GRANT ' in f.read(20000) else 'no sign-in in it'
        elif kind in ('mysql', 'postgresql-roles'):
            with open(path, 'rb') as f:
                f.seek(max(0, size - 400))
                tail = f.read().decode('utf-8', 'replace')
            done = 'Dump completed' if kind == 'mysql' else 'database cluster dump complete'
            why = '' if done in tail else 'the dump stops before its end'
        elif kind == 'mongodb':
            with open(path, 'rb') as f:
                why = '' if f.read(4) == b'\x6d\xe2\x99\x81' else 'not a MongoDB archive'
        elif size == 0:
            why = 'empty'
        if why:
            problems.append('%s %s does not open: %s' % (kind, name, why))
        else:
            counts[kind] = counts.get(kind, 0) + 1
    names = {'sqlite': 'SQLite files open and are whole', 'postgresql': 'PostgreSQL dumps are readable', 'mysql': 'MariaDB dumps are complete',
             'postgresql-roles': "PostgreSQL's roles are there", 'mysql-grants': "list of MariaDB's sign-ins", 'mongodb': 'MongoDB archive is one', 'docker': 'container records', 'inventory': 'inventory lists'}
    for kind, n in sorted(counts.items()):
        checks.append('%d %s' % (n, names.get(kind, kind)))
    if conf()['KEY_SAVED'] != 'yes':
        warnings.append('the recovery sheet is not marked as kept somewhere else: without it nobody can open these backups once this '
                        'server is gone (v-list-sys-server-backups recovery)')
    return out
