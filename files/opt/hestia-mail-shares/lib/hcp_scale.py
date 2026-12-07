#!/usr/bin/python3
"""Web apps that follow the load (hestia-app-autoscale.service), and their database pools.

Workers: a Python app served by uvicorn or gunicorn runs several worker processes. Both add one
on SIGTTIN and stop the newest one gracefully on SIGTTOU. An app whose workers are all busy, on
a host that still has CPU to spare, gets one more; one that has been idle for a while gives one
back. The count is not kept: a restart starts with the app's WORKERS again.

Database pool: an app with POOL=yes reaches its PostgreSQL database through pgbouncer (port 6432,
transaction pooling), so that thousands of app connections share a few real ones. The pool grows
while clients wait for a connection and shrinks back after a quiet time, and never takes the
connections PostgreSQL needs for everything else.

This file is the service (run as root: it signals processes of the apps' users and writes
pgbouncer's files) and the library behind the app settings SCALE, WORKERS, WORKERS_MIN,
WORKERS_MAX, POOL, POOL_DB, POOL_SIZE and POOL_MAX (v-change-web-app).
"""
import json
import os
import re
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_apps as ap

STATE = '/var/lib/hestia-app-autoscale'
STATUS = STATE + '/status.json'
SERVICE = 'hestia-app-autoscale.service'
UNIT_PATH = '/etc/systemd/system/' + SERVICE
UNIT = '''# HestiaCP kit: the workers and the database pools of the web apps follow the load
# (settings per app: v-change-web-app USER DOMAIN SCALE=yes|no POOL=yes|no ...)
[Unit]
Description=HestiaCP web apps: workers and database pools follow the load
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_scale.py
Restart=always
RestartSec=5
SyslogIdentifier=hestia-app-autoscale

[Install]
WantedBy=multi-user.target
'''

INTERVAL = 5                 # seconds between looks
# workers
UP_CPU = 0.60                # cores per worker that count as busy
DOWN_CPU = 0.10              # cores per worker that count as idle
HOST_CPU_MAX = 85            # % of the host's CPU above which no worker is added
UP_SUSTAIN = 3               # busy looks in a row before one more
DOWN_SUSTAIN = 60            # idle looks in a row before one less (5 minutes)
UP_COOLDOWN = 30             # seconds after a change before another one up
DOWN_COOLDOWN = 120          # seconds after a change before another one down
MEM_PER_WORKER = 250         # MB that must be free under the app's memory limit for one more
# database pools
PGB_DIR = '/etc/pgbouncer'
PGB_INI = PGB_DIR + '/pgbouncer.ini'
PGB_USERS = PGB_DIR + '/userlist.txt'
PGB_PORT = 6432
PGB_SOCKETS = '/var/run/postgresql'
PGB_CLIENTS = 5000           # app connections pgbouncer takes in all
POOL_SIZE = 20               # an app's real connections when nothing else is said
POOL_MAX = 85                # and how far its pool may grow
POOL_RESERVE = 10            # extra ones lent for a moment when clients wait
POOL_STEP = 10
PG_SAFETY = 10               # PostgreSQL connections always left for everything else
POOL_UP_SUSTAIN = 2          # looks in a row with clients waiting
POOL_DOWN_SUSTAIN = 120      # quiet looks in a row (10 minutes)
POOL_HOST_CPU_MAX = 90       # % of the host's CPU above which more connections would not help
MARK = '; HestiaCP kit: written from the web apps with a database pool (v-change-web-app). Changes here are lost.'


def log(text):
    print(text, flush=True)


def _run(cmd, timeout=30, **kw):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, '', str(e)


# ------------------------------------------------------------------ what an app's settings mean

def cores():
    return os.cpu_count() or 1


def scalable(app):
    """Can this app's workers be added and taken away while it runs?"""
    return app.get('RUNTIME') == 'python' and bool(re.search(r'(^|[\s/])(uvicorn|gunicorn)(\s|$)', app.get('START', '')))


def scaling(app):
    return scalable(app) and app.get('SCALE', '') != 'no'


def _int(value, default):
    return int(value) if str(value or '').isdigit() else default


def workers(app):
    """(fewest, most, at the start)"""
    low = max(1, _int(app.get('WORKERS_MIN'), 2))
    high = max(low, _int(app.get('WORKERS_MAX'), max(2, 2 * cores())))
    return low, high, min(high, max(low, _int(app.get('WORKERS'), low)))


def pooled(app):
    return app.get('POOL') == 'yes' and bool(app.get('POOL_DB'))


def pool(app):
    """(size at rest, most)"""
    size = max(1, _int(app.get('POOL_SIZE'), POOL_SIZE))
    return size, max(size, _int(app.get('POOL_MAX'), POOL_MAX))


def check(app):
    """The scaling and pool settings of an app together, as v-change-web-app leaves them."""
    for key, low, high in (('WORKERS', 1, 64), ('WORKERS_MIN', 1, 64), ('WORKERS_MAX', 1, 64),
                           ('POOL_SIZE', 1, 1000), ('POOL_MAX', 1, 1000)):
        v = app.get(key, '')
        if v and (not v.isdigit() or not low <= int(v) <= high):
            raise ap.Fail(ap.E_INVALID, '%s is a number from %d to %d (empty: chosen for you)' % (key, low, high))
    for key in ('SCALE', 'POOL'):
        if app.get(key, '') not in ('', 'yes', 'no'):
            raise ap.Fail(ap.E_INVALID, '%s is yes or no' % key)
    if app.get('SCALE') == 'yes' and not scalable(app):
        raise ap.Fail(ap.E_INVALID, 'SCALE needs a Python app started with uvicorn or gunicorn: only those add and stop workers while running')
    if app.get('WORKERS_MIN') and app.get('WORKERS_MAX') and int(app['WORKERS_MIN']) > int(app['WORKERS_MAX']):
        raise ap.Fail(ap.E_INVALID, 'WORKERS_MIN is above WORKERS_MAX')
    if app.get('POOL_SIZE') and app.get('POOL_MAX') and int(app['POOL_SIZE']) > int(app['POOL_MAX']):
        raise ap.Fail(ap.E_INVALID, 'POOL_SIZE is above POOL_MAX')
    if app.get('POOL_DB') and not re.fullmatch(r'[A-Za-z0-9_]{1,63}', app['POOL_DB']):
        raise ap.Fail(ap.E_INVALID, 'POOL_DB is the name of a PostgreSQL database')
    if app.get('POOL') == 'yes':
        if not app.get('POOL_DB'):
            raise ap.Fail(ap.E_INVALID, 'POOL=yes needs POOL_DB, the PostgreSQL database of the app')
        if app['POOL_DB'] not in databases():
            raise ap.Fail(ap.E_NOTEXIST, 'PostgreSQL has no database %s' % app['POOL_DB'])


# ------------------------------------------------------------------ pgbouncer

def _as_postgres(cmd):
    """Run a command as the postgres user (not through sudo: this is asked every few seconds, and
    each sudo would leave lines in the login log)."""
    return _run(cmd, cwd='/', user='postgres', group='postgres', extra_groups=[],
                env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/var/lib/postgresql', 'LANG': 'C'})


def _psql(sql, port=None, user=None, db=None):
    cmd = ['psql', '-X', '-At', '-F', '|']
    if port:
        cmd += ['-h', PGB_SOCKETS, '-p', str(port), '-U', user, db]
    code, out, err = _as_postgres(cmd + ['-c', sql])
    return out if code == 0 else None


def databases():
    out = _psql('select datname from pg_database where not datistemplate')
    if out is None:
        raise ap.Fail(ap.E_CONNECT, 'PostgreSQL could not be asked (is it installed and running?)')
    return out.split()


def pools():
    """{database: (size at rest, most)} of the apps with a pool; several apps on one database share it."""
    out = {}
    for _, _, app in ap.all_apps():
        if pooled(app):
            size, most = pool(app)
            old = out.get(app['POOL_DB'], (0, 0))
            out[app['POOL_DB']] = (max(size, old[0]), max(most, old[1]))
    return out


def _sizes_now():
    """{database: pool_size} as pgbouncer's file has them."""
    try:
        with open(PGB_INI, encoding='utf-8') as f:
            return {m.group(1): int(m.group(2)) for m in re.finditer(r'(?m)^(\w+)\s*=\s*host=.*\bpool_size=(\d+)', f.read())}
    except OSError:
        return {}


def _ini(sizes):
    lines = [MARK, '[databases]']
    for db, size in sorted(sizes.items()):
        lines.append('%s = host=127.0.0.1 port=5432 dbname=%s pool_size=%d max_db_connections=%d' % (
            db, db, size, size + POOL_RESERVE + 5))
    lines += ['', '[pgbouncer]', 'listen_addr = 127.0.0.1', 'listen_port = %d' % PGB_PORT,
              'unix_socket_dir = %s' % PGB_SOCKETS, 'auth_type = scram-sha-256', 'auth_file = %s' % PGB_USERS,
              'admin_users = postgres', 'stats_users = postgres', 'pool_mode = transaction',
              'max_client_conn = %d' % PGB_CLIENTS, 'default_pool_size = %d' % POOL_SIZE, 'min_pool_size = 5',
              'reserve_pool_size = %d' % POOL_RESERVE, 'reserve_pool_timeout = 3', 'server_idle_timeout = 300',
              'ignore_startup_parameters = extra_float_digits,search_path',
              'logfile = /var/log/postgresql/pgbouncer.log', 'pidfile = /var/run/postgresql/pgbouncer.pid', '']
    return '\n'.join(lines)


def _put(path, text):
    """Write one of pgbouncer's files (its own user reads them). True when it changed."""
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    import pwd
    owner = pwd.getpwnam('postgres')
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chown(path + '.new', owner.pw_uid, owner.pw_gid)
    os.replace(path + '.new', path)
    return True


def _users():
    """pgbouncer's password list: PostgreSQL's own (hashed) passwords of the roles that log in, so
    an app logs in through the pool with the password it has. None: PostgreSQL could not be asked."""
    out = _psql("select rolname, rolpassword from pg_authid where rolcanlogin and not rolsuper"
                " and rolpassword like 'SCRAM-SHA-256$%' order by 1")
    if out is None:
        return None
    rows = [line.split('|', 1) for line in out.splitlines() if '|' in line]
    return ''.join('"%s" "%s"\n' % (name.replace('"', '""'), secret.replace('"', '""')) for name, secret in rows)


def pool_sync(sizes=None, install=True):
    """pgbouncer as the apps' settings say: installed when the first app asks for a pool, its
    files written, reloaded when they changed (no connection is dropped). Returns the sizes in
    use. With no pooled app left its files are left as they are (other things may use it)."""
    want = pools()
    if not want:
        return {}
    if not os.path.exists('/usr/sbin/pgbouncer'):
        if not install:
            return {}
        code, out, err = _run(['apt-get', 'install', '-y', '-q', 'pgbouncer'], 600,
                              env=dict(os.environ, DEBIAN_FRONTEND='noninteractive'))
        if code != 0 or not os.path.exists('/usr/sbin/pgbouncer'):
            raise ap.Fail(ap.E_CONNECT, 'pgbouncer could not be installed: %s' % (err or out).strip()[-200:])
    now = _sizes_now() if sizes is None else sizes
    sizes = {db: min(most, max(size, now.get(db, size))) for db, (size, most) in want.items()}
    os.makedirs(PGB_DIR, exist_ok=True)
    try:
        with open(PGB_INI, encoding='utf-8') as f:
            old = f.read()
        if old and not old.startswith(MARK) and not os.path.exists(PGB_INI + '.before-hestia'):
            with open(PGB_INI + '.before-hestia', 'w', encoding='utf-8') as f:
                f.write(old)  # a file made by hand: kept beside it
            os.chmod(PGB_INI + '.before-hestia', 0o600)
    except OSError:
        pass
    users = _users()
    changed = _put(PGB_INI, _ini(sizes))
    if users is not None:
        changed = _put(PGB_USERS, users) or changed
    if _run(['systemctl', 'is-active', '--quiet', 'pgbouncer'])[0] != 0:
        _run(['systemctl', 'enable', '--now', 'pgbouncer'])
    elif changed:
        _run(['systemctl', 'reload', 'pgbouncer'])
    return sizes


def _pool_stats():
    """{database: (clients waiting, connections in use)} or None."""
    # (with the header line: the columns differ between pgbouncer's versions)
    code, text, _ = _as_postgres(['psql', '-X', '-A', '-F', '|', '-h', PGB_SOCKETS, '-p', str(PGB_PORT),
                                  '-U', 'pgbouncer', 'pgbouncer', '-c', 'show pools'])
    lines = [l.split('|') for l in text.splitlines() if '|' in l]
    if code != 0 or not lines:
        return None
    col = {name: i for i, name in enumerate(lines[0])}
    if not {'database', 'cl_waiting', 'sv_active'} <= set(col):
        return None
    stats = {}
    for row in lines[1:]:
        try:
            old = stats.get(row[col['database']], (0, 0))
            stats[row[col['database']]] = (old[0] + int(row[col['cl_waiting']]), old[1] + int(row[col['sv_active']]))
        except (ValueError, IndexError):
            continue
    return stats


def _pg_room(db, most):
    """The largest pool this database may have now: PostgreSQL's connections, less the ones kept
    back, the ones other databases use, and a margin."""
    out = _psql("select current_setting('max_connections')::int - current_setting('superuser_reserved_connections')::int"
                " - (select count(*) from pg_stat_activity where backend_type = 'client backend'"
                " and coalesce(datname, '') <> '%s')" % db.replace("'", ''))
    try:
        return min(most, int(out.strip()) - PG_SAFETY - POOL_RESERVE)
    except (AttributeError, ValueError):
        return None


# ------------------------------------------------------------------ the service

def _host_cpu():
    with open('/proc/stat') as f:
        v = [int(x) for x in f.readline().split()[1:9]]
    return sum(v) - v[3], v[3]  # busy, idle


def _unit_numbers(unit):
    code, out, _ = _run(['systemctl', 'show', unit, '-p', 'ActiveState,MainPID,CPUUsageNSec,MemoryCurrent,MemoryMax'])
    s = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    num = lambda k: int(s[k]) if s.get(k, '').isdigit() else None
    return s.get('ActiveState') == 'active', num('MainPID') or 0, num('CPUUsageNSec'), num('MemoryCurrent'), num('MemoryMax')


def _workers_of(pid):
    """The worker processes of an app's main process."""
    code, out, _ = _run(['ps', '-o', 'pid=,args=', '--ppid', str(pid)])
    rows = [line.strip().split(None, 1) for line in out.splitlines() if line.strip()]
    try:
        with open('/proc/%d/cmdline' % pid, 'rb') as f:
            main = f.read().replace(b'\0', b' ').decode('utf-8', 'replace')
    except OSError:
        return []
    if 'gunicorn' in main:
        return [int(r[0]) for r in rows]
    # uvicorn: its workers, not the helper process beside them
    return [int(r[0]) for r in rows if len(r) > 1 and 'multiprocessing.spawn import spawn_main' in r[1]]


def _takes_signals(pid):
    """Does the main process handle SIGTTIN and SIGTTOU? One that doesn't would be stopped by them."""
    try:
        with open('/proc/%d/status' % pid) as f:
            caught = int(re.search(r'(?m)^SigCgt:\s*([0-9a-f]+)', f.read()).group(1), 16)
    except (OSError, AttributeError, ValueError):
        return False
    return all(caught >> (s - 1) & 1 for s in (signal.SIGTTIN, signal.SIGTTOU))


def _signal(pid, sig, dry):
    if not dry:
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def serve():
    dry = os.environ.get('DRY_RUN') == '1'
    os.makedirs(STATE, mode=0o755, exist_ok=True)
    log('hestia-app-autoscale starting%s' % (' (dry run: nothing is changed)' if dry else ''))
    apps, state, pool_state, tick, loaded = {}, {}, {}, 0, 0
    sizes = {}
    busy0, idle0 = _host_cpu()
    while True:
        time.sleep(INTERVAL)
        tick += 1
        now = time.time()
        if now - loaded >= 30:  # the apps and their settings, read again
            loaded = now
            try:
                apps = {ap.unit_name(u, d) + '.service': (d, a) for u, d, a in ap.all_apps() if scaling(a) or pooled(a)}
                if any(pooled(a) for _, a in apps.values()) and not dry:
                    sizes = pool_sync(install=False)
            except Exception as e:
                log('WARN: the apps could not be read: %s' % e)
        busy1, idle1 = _host_cpu()
        span = (busy1 - busy0) + (idle1 - idle0)
        host = round(100 * (busy1 - busy0) / span) if span > 0 else 0
        busy0, idle0 = busy1, idle1
        report = {}
        for unit, (domain, app) in apps.items():
            if not scaling(app):
                continue
            st = state.setdefault(unit, {'pid': 0, 'busy': 0, 'idle': 0, 'changed': 0, 'cpu': None, 'at': now})
            active, pid, cpu, mem, memmax = _unit_numbers(unit)
            if not active or not pid or cpu is None:
                st['pid'] = 0
                continue
            if pid != st['pid']:  # first look, or the app was restarted
                st.update(pid=pid, busy=0, idle=0, changed=now, cpu=cpu, at=now)
                log('%s: watching (main process %d)' % (domain, pid))
                continue
            used = (cpu - st['cpu']) / 1e9 / max(now - st['at'], 0.001)
            st.update(cpu=cpu, at=now)
            n = len(_workers_of(pid))
            report[domain] = {'WORKERS': n}
            if n == 0 or not _takes_signals(pid):
                continue  # one process, or a server that can't change its workers while running
            low, high, _ = workers(app)
            each = used / n
            if each >= UP_CPU and host < HOST_CPU_MAX:
                st['busy'], st['idle'] = st['busy'] + 1, 0
            elif each < DOWN_CPU:
                st['idle'], st['busy'] = st['idle'] + 1, 0
            else:
                st['busy'] = st['idle'] = 0
            since = now - st['changed']
            if n < low and since >= 10:
                log('%s: workers %d -> %d (fewer than its minimum %d)' % (domain, n, n + 1, low))
                _signal(pid, signal.SIGTTIN, dry)
                st.update(changed=now, busy=0, idle=0)
            elif n > high and since >= 10:
                log('%s: workers %d -> %d (more than its maximum %d)' % (domain, n, n - 1, high))
                _signal(pid, signal.SIGTTOU, dry)
                st.update(changed=now, busy=0, idle=0)
            elif st['busy'] >= UP_SUSTAIN and n < high and since >= UP_COOLDOWN:
                st['busy'] = 0
                if mem is not None and memmax is not None and (memmax - mem) // 1048576 < MEM_PER_WORKER:
                    log('%s: busy, but only %d MB left under its memory limit: no worker added' % (domain, (memmax - mem) // 1048576))
                else:
                    log('%s: workers %d -> %d (%.2f cores each, host %d%%)' % (domain, n, n + 1, each, host))
                    _signal(pid, signal.SIGTTIN, dry)
                    st['changed'] = now
            elif st['idle'] >= DOWN_SUSTAIN and n > low and since >= DOWN_COOLDOWN:
                log('%s: workers %d -> %d (idle: %.2f cores each)' % (domain, n, n - 1, each))
                _signal(pid, signal.SIGTTOU, dry)
                st.update(changed=now, idle=0)
        want = {}
        for domain, app in apps.values():
            if pooled(app):
                size, most = pool(app)
                old = want.get(app['POOL_DB'], (0, 0))
                want[app['POOL_DB']] = (max(size, old[0]), max(most, old[1]))
        stats = _pool_stats() if want else None
        if want and stats is None and tick % 12 == 0:
            log('WARN: pgbouncer could not be asked about its pools')
        for db, (size, most) in want.items() if stats is not None else ():
            waiting, in_use = stats.get(db, (0, 0))
            now_size = sizes.get(db, size)
            ps = pool_state.setdefault(db, {'up': 0, 'down': 0})
            if waiting > 0:
                ps['up'], ps['down'] = ps['up'] + 1, 0
            elif in_use < now_size // 2:
                ps['down'], ps['up'] = ps['down'] + 1, 0
            else:
                ps['up'] = ps['down'] = 0
            new = now_size
            if ps['up'] >= POOL_UP_SUSTAIN:
                ps['up'] = 0
                room = _pg_room(db, most)
                new = min(now_size + POOL_STEP, room if room is not None else now_size)
                if host >= POOL_HOST_CPU_MAX:
                    log('%s: %d clients wait, but the host is at %d%% CPU: more connections would not help' % (db, waiting, host))
                    new = now_size
                elif new <= now_size:
                    log('%s: %d clients wait, but its pool of %d is all PostgreSQL has room for' % (db, waiting, now_size))
                    new = now_size
            elif ps['down'] >= POOL_DOWN_SUSTAIN and now_size > size:
                ps['down'] = 0
                new = max(size, now_size - POOL_STEP)
            if new != now_size:
                log('%s: database pool %d -> %d' % (db, now_size, new))
                if not dry:
                    sizes = pool_sync(dict(sizes, **{db: new}), install=False)
            for domain, app in apps.values():
                if pooled(app) and app['POOL_DB'] == db:
                    report.setdefault(domain, {}).update(POOL=sizes.get(db, size), POOL_WAITING=waiting, POOL_IN_USE=in_use)
        if tick % 2 == 0:
            try:
                with open(STATUS + '.new', 'w', encoding='utf-8') as f:
                    json.dump({'TIME': int(now), 'HOST_CPU': host, 'APPS': report}, f)
                os.replace(STATUS + '.new', STATUS)
            except OSError:
                pass
        if tick % 60 == 0 and report:
            log('status: host %d%%; ' % host + '; '.join('%s %s' % (d, ' '.join('%s=%s' % kv for kv in sorted(r.items())))
                                                         for d, r in sorted(report.items())))


def live(domain):
    """What the service last saw of an app: {'WORKERS': n, 'POOL': size, ...} ('' when not known)."""
    try:
        with open(STATUS, encoding='utf-8') as f:
            data = json.load(f)
        if time.time() - int(data.get('TIME') or 0) > 60:
            return {}
        return {k: str(v) for k, v in (data.get('APPS') or {}).get(domain, {}).items()}
    except (OSError, ValueError, AttributeError):
        return {}


def ensure_service():
    """The service, written and running. Returns what was done, '' when nothing."""
    try:
        with open(UNIT_PATH, encoding='utf-8') as f:
            same = f.read() == UNIT
    except OSError:
        same = False
    if not same:
        with open(UNIT_PATH, 'w', encoding='utf-8') as f:
            f.write(UNIT)
        _run(['systemctl', 'daemon-reload'])
    running = _run(['systemctl', 'is-active', '--quiet', SERVICE])[0] == 0
    enabled = _run(['systemctl', 'is-enabled', '--quiet', SERVICE])[0] == 0
    if same and running and enabled:
        return ''
    _run(['systemctl', 'enable', SERVICE])
    _run(['systemctl', 'restart' if running else 'start', SERVICE])
    return 'started' if not running else 'updated'


if __name__ == '__main__':
    if os.geteuid() != 0:
        sys.exit('run as root')
    serve()
