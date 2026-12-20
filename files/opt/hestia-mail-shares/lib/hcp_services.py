"""The kit's long-running services, watched for the slow kinds of trouble: open files that only
ever grow (something opened and never closed), memory near the service's limit, and a service
that stopped and was started again by itself.

    rows()            what each running service holds now, with what is wrong (ISSUES)
    issues(rows)      the same as (key, text) pairs for the alerts (v-check-alerts)

Found the hard way: on Python 3.14 a dropped sqlite3 connection stays open until the garbage
collector runs, and two services kept thousands of them (hcp_footprint, hcp_mdm_remote). A
service that leaks looks healthy for hours; this is what notices it."""
import json
import os
import subprocess
import time

STATE = '/var/lib/hestia-alerts'
SEEN = os.path.join(STATE, 'services.json')
KIT_PATHS = ('/opt/hestia-mail-shares/', '/opt/jmap-proxy/')
FILES_MAX = 200         # open files of a service that runs the kit's own code (they hold a few dozen)
MEMORY_PCT = 80         # of the service's memory limit, when it has one
RESTART_HOURS = 24      # a restart by itself is told about this long


def _run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ''


def _units():
    """Running services that are the kit's: named hestia-*, the JMAP proxy, or run from the kit."""
    code, out = _run(['systemctl', 'list-units', '--type=service', '--state=running', '--no-legend', '--plain'])
    names = [l.split()[0] for l in out.splitlines() if l.split() and l.split()[0].endswith('.service')]
    if not names:
        return []
    code, out = _run(['systemctl', 'show'] + names + ['-p', 'Id', '-p', 'MainPID', '-p', 'NRestarts', '-p', 'ControlGroup',
                                                      '-p', 'ExecStart', '-p', 'ActiveEnterTimestampMonotonic'])
    found = []
    for part in out.split('\n\n'):
        u = dict(l.split('=', 1) for l in part.splitlines() if '=' in l)
        name = u.get('Id', '')
        kit = any(p in u.get('ExecStart', '') for p in KIT_PATHS)
        if name and (kit or name.startswith('hestia-') or name == 'jmap-proxy.service'):
            u['KIT'] = kit
            found.append(u)
    return sorted(found, key=lambda u: u['Id'])


def _int(path, default=0):
    try:
        with open(path) as f:
            v = f.read().strip()
        return default if v == 'max' else int(v)
    except (OSError, ValueError):
        return default


def _memory(cgroup):
    """(bytes the service's programs hold, in memory and in swap; its limit or 0). The file
    cache is left out: the kernel gives that back by itself."""
    base = '/sys/fs/cgroup' + cgroup
    anon = 0
    try:
        with open(base + '/memory.stat') as f:
            for line in f:
                if line.startswith('anon '):
                    anon = int(line.split()[1])
                    break
    except (OSError, ValueError):
        pass
    return anon + _int(base + '/memory.swap.current'), _int(base + '/memory.max')


def _seen():
    try:
        with open(SEEN, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def rows(track=False, now=None):
    """One row per service. track=True (the hourly alert check) also remembers each service's
    restart count, so a new restart is noticed; without it nothing is written."""
    now = int(time.time() if now is None else now)
    seen, out = _seen(), []
    keep = {}
    for u in _units():
        name = u['Id'][:-len('.service')]
        try:
            pid = int(u.get('MainPID') or 0)
        except ValueError:
            pid = 0
        if pid <= 0:
            continue
        try:
            files = len(os.listdir('/proc/%d/fd' % pid))
        except OSError:
            continue    # it stopped while we looked
        used, limit = _memory(u.get('ControlGroup') or '/nowhere')
        try:
            restarts = int(u.get('NRestarts') or 0)
            up = max(0, int(time.monotonic() - int(u.get('ActiveEnterTimestampMonotonic') or 0) / 1e6))
        except ValueError:
            restarts, up = 0, 0
        was = seen.get(name) if isinstance(seen.get(name), dict) else None
        at = int(was.get('at') or 0) if was else 0
        if was is None:
            at = 0                                  # first sight: its history is not news
        elif restarts > int(was.get('n') or 0):
            at = now
        keep[name] = {'n': restarts, 'at': at}
        row = {'UNIT': name, 'KIT': 'yes' if u['KIT'] else 'no', 'UP': up, 'FILES': files,
               'MEMORY': used, 'MEMORY_MAX': limit, 'RESTARTS': restarts, 'RESTARTED': at, 'ISSUES': []}
        if u['KIT'] and files > FILES_MAX:
            row['ISSUES'].append(('service-files:' + name,
                                  'The service %s holds %d open files and should hold a few dozen: it opens things and does not '
                                  'close them. Restart it for now (systemctl restart %s); if the number climbs again, it is a fault '
                                  'in the kit to report.' % (name, files, name)))
        if limit and used > limit * MEMORY_PCT / 100:
            row['ISSUES'].append(('service-memory:' + name,
                                  'The service %s uses %d MB of its %d MB memory limit (in memory and in swap). Past the limit it is '
                                  'stopped and started again. Restart it for now (systemctl restart %s); if it grows back, it leaks.'
                                  % (name, used // 1048576, limit // 1048576, name)))
        if restarts and at and now - at < RESTART_HOURS * 3600:
            row['ISSUES'].append(('service-restart:' + name,
                                  'The service %s stopped and was started again by itself (%d %s since it was last started by hand). '
                                  'See why: journalctl -u %s' % (name, restarts, 'time' if restarts == 1 else 'times', name)))
        out.append(row)
    if track and keep != seen:
        try:
            os.makedirs(STATE, mode=0o700, exist_ok=True)
            with open(SEEN + '.new', 'w', encoding='utf-8') as f:
                json.dump(keep, f)
            os.replace(SEEN + '.new', SEEN)
        except OSError:
            pass
    return out


def issues(found):
    return [tuple(i) for r in found for i in r['ISSUES']]
