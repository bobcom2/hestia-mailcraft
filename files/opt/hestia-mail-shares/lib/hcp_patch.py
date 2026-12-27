"""Updates and patches: the server's own packages, and the updates of the managed devices.

Devices are in one of two rings. "test" takes updates as soon as they come; "everyone" takes them
DELAY_DAYS later, unless the administrator holds them (at most HOLD_MAX_DAYS). How each kind of
device is held to that:
- Windows: Windows Update rules (how long quality and feature updates wait, a pause while held,
  active hours), given at the PC's next call; the PC also tells when it last looked for updates
  and which wait for a restart or failed.
- Android (phones the Hestia app owns): system updates installed at once (test) or at night
  (everyone); a hold postpones them (Android allows 30 days). Phones report their security patch
  date and a waiting system update.
- Programs on the PCs: held against Microsoft's public catalog, fetched here once a day
  (hcp_inventory, hcp_catalog). With PROGRAMS on, the PCs set up for it put the updates in by
  themselves, in the same rings (hcp_pcupdate).
- The Hestia app: a new version is given to test phones at once and to the others after the wait.
- The server: packages waiting are listed; security ones are put in at the nightly hour, the
  others once they have waited DELAY_DAYS, a jump to a new major version never by itself. After
  any package run (also Ubuntu's own automatic one) a service that was running and stopped is
  started again.
"""
import fcntl
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_security as sec  # noqa: E402

HESTIA = sec.HESTIA
STATE = '/var/lib/hestia-patch'
STATE_FILE = os.path.join(STATE, 'state.json')
JOB = os.path.join(STATE, 'job.json')
LOCK = os.path.join(STATE, 'run.lock')
LOG = '/var/log/hestia/patch.log'
HOLD_MAX_DAYS = 35
DEFAULTS = {'DELAY_DAYS': 7, 'FEATURE_DELAY_DAYS': 30, 'ACTIVE_START': '', 'ACTIVE_END': '',
            'WINDOWS': 'on', 'ANDROID': 'on', 'APPS': 'on', 'PROGRAMS': 'off', 'SERVER': 'ring', 'SERVER_HOUR': 4}
CHOICES = {'WINDOWS': ('on', 'off'), 'ANDROID': ('on', 'off'), 'APPS': ('on', 'off'), 'PROGRAMS': ('on', 'off'), 'SERVER': ('ring', 'off')}
NUMBERS = {'DELAY_DAYS': (0, 30), 'FEATURE_DELAY_DAYS': (0, 365), 'SERVER_HOUR': (0, 23)}
HOURS = ('ACTIVE_START', 'ACTIVE_END')
RINGS = ('test', 'everyone')
CONFIG = './Device/Vendor/MSFT/Policy/Config/'


class Fail(sec.Fail):
    pass


# ------------------------------------------------------------------ state

def _load():
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            s = json.load(f)
    except (OSError, ValueError):
        s = {}
    s.setdefault('settings', {})
    for k in ('seen', 'rings', 'app_orders', 'server', 'services'):
        s.setdefault(k, {})
    for k in ('runs', 'restarted'):
        s.setdefault(k, [])
    s.setdefault('hold', {'from': 0, 'until': 0})
    return s


def _save(s):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(STATE_FILE + '.new', 'w', encoding='utf-8') as f:
        json.dump(s, f)
    os.chmod(STATE_FILE + '.new', 0o600)
    os.replace(STATE_FILE + '.new', STATE_FILE)


def settings(s=None):
    s = s or _load()
    out = dict(DEFAULTS)
    out.update({k: v for k, v in s['settings'].items() if k in DEFAULTS})
    return out


def _held(s, now=None):
    now = now or time.time()
    return s['hold'].get('until', 0) > now


def ring_of(did, s=None):
    return (s or _load())['rings'].get(str(did), 'everyone')


def merged(gone, keep):
    """Two records of one device were made one (hcp_mdm_merge): it stays in the test ring if either was."""
    s = _load()
    if gone not in s['rings'] and gone not in s['app_orders']:
        return
    for k in ('rings', 'app_orders'):
        v = s[k].pop(gone, None)
        if v:
            s[k].setdefault(keep, v)
    _save(s)


def _due(first, s, ring='everyone', now=None):
    """When something first seen at FIRST may go to RING: None while held back."""
    now = now or time.time()
    if ring == 'test':
        return first
    if _held(s, now):
        return None
    return first + settings(s)['DELAY_DAYS'] * 86400


def _log(text):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write('%s %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), text))
    except OSError:
        pass


def _record(s, what, actor=''):
    s.setdefault('log', []).insert(0, {'AT': int(time.time()), 'WHAT': what, 'BY': actor})
    del s['log'][200:]


# ------------------------------------------------------------------ changes

def change(what, *args):
    s = _load()
    actor = ''
    if what == 'setting':
        if len(args) < 2:
            raise Fail(sec.E_ARGS, 'setting KEY VALUE')
        key, value = args[0].upper(), args[1].strip()
        actor = args[2] if len(args) > 2 else ''
        if key in CHOICES:
            if value not in CHOICES[key]:
                raise Fail(sec.E_INVALID, '%s is one of %s' % (key, ', '.join(CHOICES[key])))
        elif key in NUMBERS:
            lo, hi = NUMBERS[key]
            if not re.fullmatch(r'\d{1,3}', value) or not lo <= int(value) <= hi:
                raise Fail(sec.E_INVALID, '%s is a number from %d to %d' % (key, lo, hi))
            value = int(value)
        elif key in HOURS:
            if value != '' and (not re.fullmatch(r'\d{1,2}', value) or int(value) > 23):
                raise Fail(sec.E_INVALID, 'an hour from 0 to 23, or nothing')
            value = int(value) if value != '' else ''
        else:
            raise Fail(sec.E_INVALID, 'unknown setting')
        s['settings'][key] = value
        _record(s, '%s set to %s' % (key, value if value != '' else 'nothing'), actor)
        said = 'saved'
    elif what == 'ring':
        if len(args) < 2 or not re.fullmatch(r'[0-9a-f]{16}', args[0]) or args[1] not in RINGS:
            raise Fail(sec.E_INVALID, 'ring DEVICE test|everyone')
        actor = args[2] if len(args) > 2 else ''
        if args[1] == 'everyone':
            s['rings'].pop(args[0], None)
        else:
            s['rings'][args[0]] = 'test'
        _record(s, 'device %s moved to the %s ring' % (args[0], args[1]), actor)
        said = 'moved'
    elif what == 'hold':
        if not args or not re.fullmatch(r'\d{1,2}', args[0]) or not 1 <= int(args[0]) <= HOLD_MAX_DAYS:
            raise Fail(sec.E_INVALID, 'hold DAYS (1 to %d)' % HOLD_MAX_DAYS)
        actor = args[1] if len(args) > 1 else ''
        now = int(time.time())
        start = s['hold']['from'] if _held(s, now) else now
        # Windows lets a pause last 35 days from its start
        s['hold'] = {'from': start, 'until': min(now + int(args[0]) * 86400, start + HOLD_MAX_DAYS * 86400)}
        _record(s, 'updates held for everyone but the test ring until %s' % time.strftime('%Y-%m-%d', time.localtime(s['hold']['until'])), actor)
        said = 'held'
    elif what == 'release':
        actor = args[0] if args else ''
        s['hold'] = {'from': 0, 'until': 0}
        _record(s, 'the hold is over', actor)
        said = 'released'
    elif what in ('server-hold', 'server-unhold'):
        if not args or not re.fullmatch(r'[a-z0-9][a-z0-9.+\-]{0,80}', args[0]):
            raise Fail(sec.E_INVALID, 'a package name')
        actor = args[1] if len(args) > 1 else ''
        code, _, err = sec._run(['apt-mark', 'hold' if what == 'server-hold' else 'unhold', args[0]], 60)
        if code:
            raise Fail(sec.E_INVALID, err.strip()[:200] or 'apt-mark failed')
        _record(s, 'package %s %s' % (args[0], 'held' if what == 'server-hold' else 'no longer held'), actor)
        s['server'] = {}
        said = 'done'
    else:
        raise Fail(sec.E_INVALID, 'setting, ring, hold, release, server-hold or server-unhold')
    _save(s)
    return said


# ------------------------------------------------------------------ the server's packages

def _apt_busy():
    code, out, _ = sec._run(['pgrep', '-f', r'(^|/)(apt|apt-get|dpkg|unattended-upgrade)( |$)'], 10)
    return code == 0 and out.strip() != ''


def _major(a, b):
    def head(v):
        v = v.split(':', 1)[-1]
        m = re.match(r'(\d+)', v)
        return int(m.group(1)) if m else None
    return head(a) is not None and head(b) is not None and head(a) != head(b)


def simulate(names):
    """What putting NAMES in would do: (installed or upgraded, removed), without doing it."""
    if not names:
        return [], []
    code, out, _ = sec._run(['apt-get', '-s', '-o', 'Debug::NoLocking=true', 'install', '--only-upgrade'] + list(names), 180)
    if code:
        return [], ['(apt could not work it out)']
    return re.findall(r'^Inst (\S+)', out, re.M), re.findall(r'^Remv (\S+)', out, re.M)


def scan(s=None, save=True):
    """What waits to be put in, from the package lists apt keeps up to date by itself."""
    s = s or _load()
    code, out, err = sec._run(['apt', 'list', '--upgradable'], 120)
    pending = []
    held = set(sec._run(['apt-mark', 'showhold'], 30)[1].split())
    if code == 0:
        for m in re.finditer(r'^([a-z0-9][a-z0-9.+\-]*)/(\S+) (\S+) \S+ \[upgradable from: ([^\]]+)\]', out, re.M):
            name, suite, new, old = m.groups()
            pending.append({'NAME': name, 'FROM': old, 'TO': new, 'ORIGIN': suite[:80],
                            'SECURITY': 'yes' if '-security' in suite else 'no', 'MAJOR': 'yes' if _major(old, new) else 'no'})
    _, removes = simulate([p['NAME'] for p in pending if p['NAME'] not in held])
    now = int(time.time())
    seen = s['seen']
    keys = set()
    for p in pending:
        k = 'deb:%s=%s' % (p['NAME'], p['TO'])
        keys.add(k)
        seen.setdefault(k, now)
        p['SEEN'] = seen[k]
    for k in [k for k in seen if k.startswith('deb:') and k not in keys]:
        del seen[k]
    try:
        with open('/var/run/reboot-required.pkgs', encoding='utf-8') as f:
            why = sorted(set(f.read().split()))
    except OSError:
        why = []
    s['server'] = {'AT': now, 'OK': 'yes' if code == 0 else 'no', 'ERROR': '' if code == 0 else err.strip()[:300],
                   'PENDING': pending, 'REMOVES': removes, 'HELD': sorted(held),
                   'REBOOT': 'yes' if os.path.exists('/var/run/reboot-required') else 'no', 'REBOOT_FOR': why}
    if save:
        _save(s)
    return s['server']


def _history(n=12):
    runs = []
    try:
        with open('/var/log/apt/history.log', encoding='utf-8', errors='replace') as f:
            text = f.read()[-400000:]
    except OSError:
        return runs
    for block in text.split('\n\n'):
        start = re.search(r'^Start-Date: (.+)$', block, re.M)
        if not start:
            continue
        cmd = re.search(r'^Commandline: (.+)$', block, re.M)
        names = []
        for kind in ('Upgrade', 'Install', 'Remove', 'Purge'):
            m = re.search(r'^%s: (.+)$' % kind, block, re.M)
            if m:
                names += re.findall(r'(?:^|\), )([a-z0-9][a-z0-9.+\-]*)(?::[a-z0-9]+)? \(', m.group(1))
        count = len(names)
        runs.append({'START': start.group(1).strip(), 'COMMAND': (cmd.group(1) if cmd else '')[:120],
                     'AUTOMATIC': 'yes' if cmd and 'unattended-upgrade' in cmd.group(1) else 'no',
                     'COUNT': count, 'NAMES': names[:30], 'ERROR': 'yes' if re.search(r'^Error: ', block, re.M) else 'no'})
    return runs[-n:][::-1]


def _unattended():
    try:
        with open('/etc/apt/apt.conf.d/20auto-upgrades', encoding='utf-8') as f:
            return 'on' if re.search(r'Unattended-Upgrade\s+"1"', f.read()) else 'off'
    except OSError:
        return 'off'


def server_now(which, actor=''):
    """Starts a package run apart: WHICH is security, all, or package names joined by commas."""
    s = _load()
    srv = scan(s, save=False)
    held = set(srv['HELD'])
    names = [p['NAME'] for p in srv['PENDING'] if p['NAME'] not in held]
    if which == 'security':
        names = [p['NAME'] for p in srv['PENDING'] if p['SECURITY'] == 'yes' and p['NAME'] not in held]
    elif which != 'all':
        want = [n for n in which.split(',') if n]
        if not want or not all(re.fullmatch(r'[a-z0-9][a-z0-9.+\-]{0,80}', n) for n in want):
            raise Fail(sec.E_INVALID, 'security, all, or package names')
        names = [n for n in want if n in names]
    if not names:
        raise Fail(sec.E_INVALID, 'nothing to put in')
    if os.path.exists(JOB):
        raise Fail(sec.E_INVALID, 'a package run is under way already')
    _save(s)
    with open(JOB, 'w', encoding='utf-8') as f:
        json.dump({'NAMES': names, 'BY': actor, 'AT': int(time.time())}, f)
    subprocess.Popen([os.path.join(HESTIA, 'bin', 'v-change-sys-patches'), 'server-run'], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return len(names)


def _running_services():
    code, out, _ = sec._run(['systemctl', 'list-units', '--type=service', '--state=running', '--no-legend', '--plain'], 30)
    return sorted({line.split()[0] for line in out.splitlines() if line.strip()}) if code == 0 else []


def _enabled(name):
    return sec._run(['systemctl', 'is-enabled', name], 15)[1].strip() in ('enabled', 'enabled-runtime')


def _bring_back(s, before, why):
    """Every service of BEFORE that is enabled and stopped, started again. Returns what was done."""
    now_running = set(_running_services())
    done = []
    for name in before:
        if name in now_running or not _enabled(name):
            continue
        code, _, err = sec._run(['systemctl', 'restart', name], 120)
        time.sleep(3)
        ok = sec._run(['systemctl', 'is-active', name], 15)[1].strip() == 'active'
        done.append({'AT': int(time.time()), 'SERVICE': name, 'OK': 'yes' if ok else 'no', 'WHY': why})
        _log('%s was stopped after %s: started again%s' % (name, why, '' if ok else ' but it did not stay up'))
    if done:
        s['restarted'] = (done + s['restarted'])[:100]
        bad = [d['SERVICE'] for d in done if d['OK'] == 'no']
        _notify('Services started again after updates' if not bad else 'A service did not come back after updates',
                '<p>After %s, these services had stopped: %s.</p>%s' % (
                    why, ', '.join('<b>%s</b>' % d['SERVICE'] for d in done),
                    '<p>Still not running: <b>%s</b>. Look at it on the server (systemctl status).</p>' % ', '.join(bad) if bad
                    else '<p>All of them are running again.</p>'))
    return done


def _notify(title, html):
    root = 'admin'
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            root = m.group(1) if m else root
    except OSError:
        pass
    sec._run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), root, title, html], 30)


def server_run():
    """The package run itself (started apart by server_now or the nightly hour)."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(LOCK, 'w') as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 'busy'
        try:
            with open(JOB, encoding='utf-8') as f:
                job = json.load(f)
        except (OSError, ValueError):
            return 'no job'
        names = [n for n in job.get('NAMES', []) if re.fullmatch(r'[a-z0-9][a-z0-9.+\-]{0,80}', n)]
        before = _running_services()
        for _ in range(60):
            if not _apt_busy():
                break
            time.sleep(10)
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='a')
        started = int(time.time())
        _log('putting in %d packages: %s' % (len(names), ' '.join(names)))
        try:
            r = subprocess.run(['apt-get', '-y', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold',
                                'install', '--only-upgrade'] + names, capture_output=True, text=True, timeout=3600, env=env)
            code, out = r.returncode, (r.stdout + r.stderr)
        except subprocess.TimeoutExpired:
            code, out = 1, 'took longer than an hour'
        _log('apt-get ended with %d' % code)
        time.sleep(15)
        s = _load()
        back = _bring_back(s, before, 'the package run of %s' % time.strftime('%Y-%m-%d %H:%M', time.localtime(started)))
        s['runs'].insert(0, {'AT': started, 'END': int(time.time()), 'BY': job.get('BY', ''), 'NAMES': names[:200],
                             'OK': 'yes' if code == 0 else 'no', 'TAIL': out.strip()[-1500:], 'RESTARTED': [b['SERVICE'] for b in back]})
        del s['runs'][30:]
        if code:
            _notify('Server updates failed', '<p>The package run of %d packages ended with an error. The dashboard (Devices, Updates) shows the last lines.</p>' % len(names))
        scan(s, save=False)
        s['services'] = {'AT': int(time.time()), 'RUNNING': _running_services()}
        _save(s)
        try:
            os.remove(JOB)
        except OSError:
            pass
        return 'ok' if code == 0 else 'failed'


# ------------------------------------------------------------------ devices

def windows_rules(did):
    """The Windows Update rules for one PC, as hcp_mdm_windows gives rules: (key, label, uri,
    format, data, taken back)."""
    s = _load()
    st = settings(s)
    if st['WINDOWS'] != 'on':
        return []
    test = ring_of(did, s) == 'test'
    days = 0 if test else min(30, int(st['DELAY_DAYS']))
    feature = 0 if test else int(st['FEATURE_DELAY_DAYS'])
    out = [('upd_defer_quality', 'Monthly updates wait %d days' % days, CONFIG + 'Update/DeferQualityUpdatesPeriodInDays', 'int', str(days), True),
           ('upd_defer_feature', 'New Windows versions wait %d days' % feature, CONFIG + 'Update/DeferFeatureUpdatesPeriodInDays', 'int', str(feature), True)]
    if not test and _held(s):
        start = time.strftime('%Y-%m-%d', time.localtime(s['hold']['from']))
        out += [('upd_pause_quality', 'Updates held (from %s)' % start, CONFIG + 'Update/PauseQualityUpdatesStartTime', 'chr', start, True),
                ('upd_pause_feature', 'New Windows versions held (from %s)' % start, CONFIG + 'Update/PauseFeatureUpdatesStartTime', 'chr', start, True)]
    if st['ACTIVE_START'] != '' and st['ACTIVE_END'] != '':
        out += [('upd_active_start', 'In use from %s:00 (no restarts then)' % st['ACTIVE_START'], CONFIG + 'Update/ActiveHoursStart', 'int', str(st['ACTIVE_START']), True),
                ('upd_active_end', 'In use until %s:00' % st['ACTIVE_END'], CONFIG + 'Update/ActiveHoursEnd', 'int', str(st['ACTIVE_END']), True)]
    return out


# what a PC is asked about its updates, and the names they get here
WINDOWS_ASK = (('./Vendor/MSFT/Update/LastSuccessfulScanTime', 'wu_scan'),
               ('./Vendor/MSFT/Update/PendingRebootUpdates', 'wu_reboot'),
               ('./Vendor/MSFT/Update/FailedUpdates', 'wu_failed'),
               ('./Vendor/MSFT/Update/InstallableUpdates', 'wu_ready'))


def windows_seen(db, did, got):
    """What a PC answered about its updates, kept beside its record."""
    if not any(k in got for _, k in WINDOWS_ASK):
        return
    count = lambda v: len([x for x in str(v or '').split('/') if x.strip()])
    data = {'SCAN': str(got.get('wu_scan', ''))[:40], 'REBOOT': count(got.get('wu_reboot')),
            'FAILED': count(got.get('wu_failed')), 'READY': count(got.get('wu_ready')), 'AT': int(time.time())}
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS patch_status (device TEXT PRIMARY KEY, data TEXT)')
        db.execute('INSERT OR REPLACE INTO patch_status (device, data) VALUES (?, ?)', (did, json.dumps(data)))


def android_mode(did, mode):
    """The system update mode a phone the app owns is given: the ring's, unless this is off."""
    s = _load()
    if settings(s)['ANDROID'] != 'on':
        return mode
    if ring_of(did, s) == 'test':
        return 'auto'
    return 'postpone' if _held(s) else 'night'


def _apps(s):
    """The Hestia app: a new version is given to test phones at once, to the others after the wait."""
    if settings(s)['APPS'] != 'on':
        return []
    import hcp_mdm as mdm
    import hcp_mdm_app as app
    latest = app.app_version()
    if not latest:
        return []
    now = int(time.time())
    first = s['seen'].setdefault('app:' + latest, now)
    db = mdm.connect()
    done = []
    rows = db.execute("SELECT device_id, version FROM app_devices WHERE owner = 'yes'").fetchall()
    for did, have in rows:
        if not have or have == latest or s['app_orders'].get(did) == latest:
            continue
        due = _due(first, s, ring_of(did, s), now)
        if due is None or due > now:
            continue
        devs = mdm._rows(db, "WHERE id = ? AND state = 'active'", (did,))
        if not devs or devs[0].get('compromised') == 'yes':
            continue
        try:
            app.order(devs[0], 'update', 'the update manager')
            s['app_orders'][did] = latest
            done.append(did)
        except Exception as e:
            _log('could not order the app update on %s: %s' % (did, e))
    return done


def _server_auto(s, now):
    """At the nightly hour: security packages, and the others that have waited, put in."""
    st = settings(s)
    if st['SERVER'] != 'ring' or os.path.exists(JOB):
        return 0
    t = time.localtime(now)
    if t.tm_hour != int(st['SERVER_HOUR']) or s.get('auto_day') == time.strftime('%Y-%m-%d', t):
        return 0
    s['auto_day'] = time.strftime('%Y-%m-%d', t)
    srv = scan(s, save=False)
    held = set(srv['HELD'])
    names = []
    for p in srv['PENDING']:
        if p['NAME'] in held or p['MAJOR'] == 'yes':
            continue
        if p['SECURITY'] == 'yes':
            names.append(p['NAME'])
            continue
        due = _due(p['SEEN'], s, 'everyone', now)
        if due is not None and due <= now:
            names.append(p['NAME'])
    # a run that would take something off the server waits for a person
    if names and simulate(names)[1]:
        _log('the nightly run was skipped: putting in %s would remove %s' % (' '.join(names), ' '.join(simulate(names)[1])))
        names = [n for n in names if not simulate([n])[1]]
    if not names:
        return 0
    with open(JOB, 'w', encoding='utf-8') as f:
        json.dump({'NAMES': names, 'BY': 'the update manager (nightly)', 'AT': now}, f)
    _save(s)
    subprocess.Popen([os.path.join(HESTIA, 'bin', 'v-change-sys-patches'), 'server-run'], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return len(names)


def _watch(s, now):
    """After any package run (Ubuntu's automatic ones too): a service that was running and is now
    stopped is started again."""
    if _apt_busy() or os.path.exists(JOB):
        return []
    try:
        changed = max(os.path.getmtime('/var/log/dpkg.log'), os.path.getmtime('/var/log/apt/history.log'))
    except OSError:
        changed = 0
    prev = s['services']
    done = []
    if prev.get('AT') and changed > prev['AT'] and now - changed > 60:
        done = _bring_back(s, prev.get('RUNNING', []), 'the package run of %s' % time.strftime('%Y-%m-%d %H:%M', time.localtime(changed)))
    if not prev.get('AT') or changed <= prev['AT'] or now - changed > 60:
        s['services'] = {'AT': int(now), 'RUNNING': _running_services()}
    return done


def tick():
    """The 5-minute work: services after package runs, the nightly server run, app updates, and
    the list of the server's packages kept fresh (every 30 minutes)."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(LOCK + '.tick', 'w') as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {}
        s = _load()
        now = time.time()
        out = {'restarted': [d['SERVICE'] for d in _watch(s, now)]}
        if _held(s, now) is False and s['hold'].get('until'):
            s['hold'] = {'from': 0, 'until': 0}
        if now - s['server'].get('AT', 0) > 1800 and not _apt_busy():
            scan(s, save=False)
        out['server'] = _server_auto(s, now)
        out['app_updates'] = _apps(s)
        _save(s)
    # the control panel's own updates: the main HestiaCP and the kit's fork (every 6 hours)
    try:
        import hcp_kitupdate as kit
        if not kit.running():
            kit.check()
    except Exception as e:
        _log('looking for control panel updates failed: %s' % e)
    # which programs have a newer version out: Microsoft's catalog, about once a day
    try:
        import hcp_inventory as inventory
        inventory.refresh_catalog()
    except Exception as e:
        _log('fetching the package catalog failed: %s' % e)
    return out


# ------------------------------------------------------------------ the dashboard's view

def overview():
    s = _load()
    st = settings(s)
    now = time.time()
    srv = s['server'] or scan(s)
    held = set(srv.get('HELD', []))
    pending = []
    for p in srv.get('PENDING', []):
        p = dict(p)
        p['HELD'] = 'yes' if p['NAME'] in held else 'no'
        if p['HELD'] == 'yes' or p['MAJOR'] == 'yes' or st['SERVER'] != 'ring':
            p['DUE'] = 0
        elif p['SECURITY'] == 'yes':
            p['DUE'] = p.get('SEEN', 0)
        else:
            p['DUE'] = _due(p.get('SEEN', now), s, 'everyone', now) or 0
        pending.append(p)
    devices = []
    try:
        import hcp_mdm as mdm
        db = mdm.connect()
        db.execute('CREATE TABLE IF NOT EXISTS patch_status (device TEXT PRIMARY KEY, data TEXT)')
        wu = {d: json.loads(v) for d, v in db.execute('SELECT device, data FROM patch_status')}
        try:
            appv = {d: (v or '', o == 'yes', h) for d, v, o, h in db.execute('SELECT device_id, version, owner, health FROM app_devices')}
        except Exception:
            appv = {}
        posture = {}
        for d, item, value in db.execute("SELECT device, item, value FROM posture WHERE item IN ('patch', 'os_version', 'updates')"):
            posture.setdefault(d, {})[item] = value or ''
        for dev in mdm._rows(db, "WHERE state != 'retired'"):
            did = dev['id']
            row = {'ID': did, 'USER': dev['user'], 'NAME': dev['name'] or 'Device', 'NUMBER': mdm._number(db, did), 'COLOUR': mdm._colour(db, did),
                   'PLATFORM': dev['platform'] or '', 'KIND': dev['kind'] or '', 'STATE': dev['state'], 'OS': dev['os'] or '',
                   'LAST_SEEN': dev['last_seen'] or 0, 'RING': ring_of(did, s), 'PROVIDER': dev.get('provider') or ''}
            p = posture.get(did, {})
            if dev['platform'] == 'windows':
                row['WINDOWS'] = wu.get(did, {})
                row['UPDATES'] = p.get('updates', '')
            if dev['platform'] == 'android':
                row['PATCH'] = p.get('patch', '')
                if did in appv:
                    try:
                        h = json.loads(appv[did][2] or '{}')
                    except ValueError:
                        h = {}
                    row['SYSTEM_UPDATE'] = int(h.get('pending_update') or 0)
            if did in appv:
                row['APP'] = appv[did][0]
                row['APP_OWNER'] = 'yes' if appv[did][1] else 'no'
            devices.append(row)
    except Exception as e:
        _log('device list for the update view failed: %s' % e)
    latest = ''
    try:
        import hcp_mdm_app as app
        latest = app.app_version()
    except Exception:
        pass
    app_first = s['seen'].get('app:' + latest, 0) if latest else 0
    return {'SETTINGS': st, 'HOLD': {'ON': 'yes' if _held(s, now) else 'no', 'FROM': s['hold'].get('from', 0), 'UNTIL': s['hold'].get('until', 0),
                                     'MAX_DAYS': HOLD_MAX_DAYS},
            'SERVER': {'AT': srv.get('AT', 0), 'OK': srv.get('OK', 'no'), 'ERROR': srv.get('ERROR', ''), 'PENDING': pending,
                       'REMOVES': srv.get('REMOVES', []), 'HELD': sorted(held), 'REBOOT': srv.get('REBOOT', 'no'),
                       'REBOOT_FOR': srv.get('REBOOT_FOR', []), 'UNATTENDED': _unattended(), 'RUNNING': 'yes' if os.path.exists(JOB) else 'no',
                       'RUNS': s['runs'][:15], 'HISTORY': _history(), 'RESTARTED': s['restarted'][:30]},
            'APP': {'VERSION': latest, 'SEEN': app_first, 'EVERYONE_FROM': (_due(app_first, s, 'everyone', now) or 0) if app_first else 0},
            'DEVICES': devices, 'LOG': s.get('log', [])[:40], 'KIT': _kit(), 'KEYS': _keys(), 'PROGRAMS': _programs(), 'PCS': _pcs()}


def _programs():
    """How many programs the devices have, and how many have a newer version out (lib/hcp_inventory.py)."""
    try:
        import hcp_inventory as inventory
        return inventory.summary()
    except Exception as e:
        _log('the programs for the update view failed: %s' % e)
        return {}


def _pcs():
    """The PCs that take program updates, and what waits on each (lib/hcp_pcupdate.py)."""
    try:
        import hcp_pcupdate as pcs
        return pcs.overview()
    except Exception as e:
        _log('the program updates of the PCs for the update view failed: %s' % e)
        return {}


def _keys():
    """The crypto inventory's counts and the keys and certificates that need a look (lib/hcp_crypto.py)."""
    try:
        import hcp_crypto as crypto
        return crypto.summary()
    except Exception as e:
        return {'ERROR': '%s' % e}


def _kit():
    try:
        import hcp_kitupdate as kit
        return kit.overview()
    except Exception as e:
        return {'ERRORS': ['%s' % e]}
