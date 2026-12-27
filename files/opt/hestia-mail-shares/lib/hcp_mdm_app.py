"""HestiaCP kit: phones and tablets that report through our own Android app (android-app/).

The app enrolls with the same one-time code as the enroll page: {action: enroll, code, info}
gives back {ID, SECRET}, and the app keeps the secret in the Android Keystore. From then on it
checks in by itself every 12 hours with {action: check, id, secret, info}. What it reads is
stored as read on the device (evidence "reported"). The app can't lock, erase or manage the
phone, and it can't read the IMEI or serial number: Android keeps those from ordinary apps.

Each check-in also carries a statement from the phone's security chip (hcp_attest), signed over a
challenge this server gave out: it says whether the bootloader is locked and the system is the
maker's. That can't be hidden the way root can.

The table app_devices in mdm.db: one row per phone, with a hash of its secret, the challenge for
its next check-in, and a hash of the key its system was signed with."""
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import struct
import time
import zipfile

import hcp_mdm as mdm
import hcp_security as sec
import hcp_patch as patch
from hcp_mdm import Fail

EVERY_HOURS = 12
# a check-in can carry a day of network and security log, a megabyte or two
MAX_BODY = 4 * 1024 * 1024
# where su is put by the usual rooting tools
SU_PATHS = ('/system/bin/su', '/system/xbin/su', '/sbin/su', '/su/bin/su', '/data/local/xbin/su', '/data/local/bin/su',
            '/system/sd/xbin/su', '/system/bin/failsafe/su', '/data/local/su', '/system/app/Superuser.apk')


def connect():
    db = mdm.connect()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS app_devices (
            device_id TEXT PRIMARY KEY, user TEXT, cred TEXT, enrolled INTEGER, last_seen INTEGER DEFAULT 0,
            last_ip TEXT DEFAULT '', version TEXT DEFAULT '');
    ''')
    have = {r[1] for r in db.execute('PRAGMA table_info(app_devices)')}
    for col in ('challenge', 'prev_challenge', 'boot_key', 'remote_ready', 'remote_seen', 'owner', 'applied', 'health'):
        if col not in have:
            db.execute("ALTER TABLE app_devices ADD COLUMN %s TEXT DEFAULT ''" % col)
    # orders to a phone the app is the device owner of; kept after the phone is gone, as a record
    db.execute('''CREATE TABLE IF NOT EXISTS app_commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, what TEXT, actor TEXT DEFAULT '',
        made INTEGER, sent INTEGER DEFAULT 0, done INTEGER DEFAULT 0, ok TEXT DEFAULT '', said TEXT DEFAULT '')''')
    # the apps on a managed phone (only where the app is the device owner)
    db.execute('''CREATE TABLE IF NOT EXISTS apps (
        device TEXT, package TEXT, name TEXT DEFAULT '', version TEXT DEFAULT '', source TEXT DEFAULT '',
        system TEXT DEFAULT '', installed INTEGER DEFAULT 0, updated INTEGER DEFAULT 0, seen INTEGER DEFAULT 0,
        PRIMARY KEY (device, package))''')
    # what a managed phone logged, where the policy asks for it; kept LOG_DAYS
    db.execute('CREATE TABLE IF NOT EXISTS seclog (device TEXT, at INTEGER, tag TEXT, text TEXT)')
    db.execute('CREATE INDEX IF NOT EXISTS seclog_dev ON seclog (device, at)')
    db.execute('''CREATE TABLE IF NOT EXISTS netlog (device TEXT, day TEXT, package TEXT, host TEXT, count INTEGER,
        PRIMARY KEY (device, day, package, host))''')
    # live location: how often a phone reports where it is, and the places it reported (PLACE_DAYS)
    db.execute('CREATE TABLE IF NOT EXISTS track (device TEXT PRIMARY KEY, every INTEGER, actor TEXT, since INTEGER)')
    db.execute('''CREATE TABLE IF NOT EXISTS places (device TEXT, at INTEGER, lat REAL, lon REAL, acc INTEGER,
        PRIMARY KEY (device, at))''')
    # speed in m/s as the GPS measured it (NULL: not measured)
    have = {r[1] for r in db.execute('PRAGMA table_info(places)')}
    if 'spd' not in have:
        db.execute('ALTER TABLE places ADD COLUMN spd REAL')
    # its heading in degrees from north, as the GPS measured it (NULL: not measured)
    if 'brg' not in have:
        db.execute('ALTER TABLE places ADD COLUMN brg REAL')
    # the phone's own time of the fix in milliseconds, so a live view moves at the right pace
    if 'atms' not in have:
        db.execute('ALTER TABLE places ADD COLUMN atms INTEGER')
    # watching live: every WATCH_EVERY seconds while a page is open (ALIVE) and until UNTIL
    have = {r[1] for r in db.execute('PRAGMA table_info(track)')}
    for col, kind in (('watch_until', 'INTEGER DEFAULT 0'), ('watch_alive', 'INTEGER DEFAULT 0'), ('watch_by', "TEXT DEFAULT ''")):
        if col not in have:
            db.execute('ALTER TABLE track ADD COLUMN %s %s' % (col, kind))
    # what an order is about: the app to install (its SHA-256) or remove (its package)
    if 'arg' not in {r[1] for r in db.execute('PRAGMA table_info(app_commands)')}:
        db.execute("ALTER TABLE app_commands ADD COLUMN arg TEXT DEFAULT ''")
    # apps kept here to be put on managed phones (APK_DIR)
    db.execute('''CREATE TABLE IF NOT EXISTS apks (sha TEXT PRIMARY KEY, package TEXT, label TEXT, version TEXT,
        code INTEGER, size INTEGER, added INTEGER, actor TEXT)''')
    return db


LOG_DAYS = 30
# how often a phone may be asked to say where it is, in seconds (0: not at all)
TRACK_EVERY = (0, 15, 30, 60, 180, 300, 900, 86400, 172800)
# watching live: how often the phone says where it is, and how long it goes on after the last
# page watching it stops asking (a hidden browser tab asks less often). No other limit: it lasts
# as long as a page is open on it, like a connection.
WATCH_EVERY = 1
WATCH_GRACE = 90
WATCH_OPEN = 10 * 365 * 86400
PLACE_DAYS = 7
TRAIL_HOURS = 24


def every_words(n):
    """'30 seconds', '5 minutes', '24 hours'."""
    n = int(n)
    if n < 60:
        return '%d seconds' % n
    if n < 3600:
        return '1 minute' if n == 60 else '%d minutes' % (n // 60)
    return '%d hours' % (n // 3600)
SECLOG_TAGS = {'unlock': 'Unlocked', 'unlock_failed': 'Wrong PIN, pattern or password', 'locked': 'Locked',
               'adb': 'Connected over USB debugging (adb)', 'adb_command': 'Command run over adb',
               'adb_file': 'File copied over adb', 'boot': 'Started', 'safe_boot': 'Started in safe mode',
               'media': 'Memory card or USB storage connected', 'media_out': 'Memory card or USB storage removed',
               'cert_added': 'Certificate added', 'cert_removed': 'Certificate removed', 'app_start': 'Apps started',
               'wipe_failed': 'An erase failed', 'other': 'Other'}


SOURCES = {'com.android.vending': 'Play Store', 'com.google.android.packageinstaller': 'installed by hand',
           'com.android.packageinstaller': 'installed by hand', 'com.oplus.appdetail': 'installed by hand',
           'com.heytap.market': 'OnePlus store', 'com.oppo.market': 'OPPO store', 'com.sec.android.app.samsungapps': 'Galaxy Store',
           'com.huawei.appmarket': 'AppGallery', 'com.xiaomi.market': 'Xiaomi store', 'org.fdroid.fdroid': 'F-Droid',
           'com.aurora.store': 'Aurora Store', 'com.amazon.venezia': 'Amazon Appstore', 'app.hestiakit.devicecheck': 'the Hestia app',
           'com.android.shell': 'over USB (adb)'}
PKG_RE = r'[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+'


def _store_apps(db, dev, apps):
    """The phone's list of apps, kept; what came and went since the list before is written to its history."""
    now = int(time.time())
    new = {}
    for a in apps[:2000]:
        if not isinstance(a, dict) or not re.fullmatch(PKG_RE, str(a.get('p', ''))[:150]):
            continue
        src = mdm._text(a.get('s'), 150)
        new[a['p']] = (mdm._text(a.get('n'), 80), mdm._text(a.get('v'), 40),
                       SOURCES.get(src, src if re.fullmatch(PKG_RE, src or '') else ''),
                       'yes' if a.get('sys') is True else '', int(a.get('i') or 0) // 1000 if isinstance(a.get('i'), int) else 0,
                       int(a.get('u') or 0) // 1000 if isinstance(a.get('u'), int) else 0)
    old = {p: n for p, n in db.execute('SELECT package, name FROM apps WHERE device = ?', (dev['id'],))}
    with db:
        for p in set(old) - set(new):
            db.execute('DELETE FROM apps WHERE device = ? AND package = ?', (dev['id'], p))
        for p, (name, ver, src, system, inst, upd) in new.items():
            db.execute('INSERT OR REPLACE INTO apps VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', (dev['id'], p, name, ver, src, system, inst, upd, now))
        if old:
            came = [new[p][0] or p for p in sorted(set(new) - set(old)) if not new[p][3]]
            went = [old[p] or p for p in sorted(set(old) - set(new))]
            for word, names in (('installed', came), ('removed', went)):
                if names:
                    mdm._event(db, dev['user'], dev, 'changed', 'apps %s: %s%s' % (word, ', '.join(names[:10]),
                                                                                  ' and %d more' % (len(names) - 10) if len(names) > 10 else ''))


def _clean_health(h):
    """What a managed phone said about its battery, storage, network and SIM, checked."""
    t = lambda k, n=80: mdm._text(h.get(k), n)
    num = lambda k: h[k] if isinstance(h.get(k), int) and h[k] >= 0 else None
    out = {'battery': num('battery'), 'charging': h.get('charging') is True, 'battery_health': t('battery_health', 20),
           'storage_free_gb': num('storage_free_gb'), 'boot': (num('boot') or 0) // 1000, 'failed_unlocks': num('failed_unlocks'),
           'wifi': t('wifi', 64), 'ip': [mdm._text(x, 45) for x in (h.get('ip') or [])[:6] if isinstance(x, str)],
           'mac': t('mac', 20), 'carrier': t('carrier', 60), 'sim': t('sim', 60), 'phone': t('phone', 24),
           'pending_update': (num('pending_update') or 0) // 1000, 'location_on': h.get('location_on') is True,
           'certs': [{'name': mdm._text(c.get('name'), 160), 'sha': mdm._text(c.get('sha'), 64)}
                     for c in (h.get('certs') or [])[:20] if isinstance(c, dict)]}
    return out


def _store_health(db, dev, h):
    new = _clean_health(h)
    r = db.execute('SELECT health FROM app_devices WHERE device_id = ?', (dev['id'],)).fetchone()
    try:
        old = json.loads(r[0]) if r and r[0] else {}
    except ValueError:
        old = {}
    new['at'] = int(time.time())
    with db:
        db.execute('UPDATE app_devices SET health = ? WHERE device_id = ?', (json.dumps(new), dev['id']))
        if not old:
            return
        said = []
        if (old.get('carrier'), old.get('phone')) != (new['carrier'], new['phone']) and (new['carrier'] or new['phone']):
            said.append('its SIM changed: now %s%s' % (new['carrier'] or 'no carrier', ' ' + new['phone'] if new['phone'] else ''))
        came = {c['sha'] for c in new['certs']} - {c.get('sha') for c in old.get('certs') or []}
        for c in new['certs']:
            if c['sha'] in came:
                said.append('a certificate was added that lets someone read its encrypted traffic: %s' % c['name'])
        fails = new['failed_unlocks'] or 0
        if fails >= 3 and fails > (old.get('failed_unlocks') or 0):
            said.append('%d wrong PINs, patterns or passwords in a row' % fails)
        if new['pending_update'] and not old.get('pending_update'):
            said.append('a system update is waiting to be installed')
        for line in said:
            mdm._event(db, dev['user'], dev, 'changed', line)


def _store_logs(db, dev, sec_events, net):
    """The phone's security log and its summary of which apps reached which servers."""
    now = int(time.time())
    with db:
        for e in (sec_events if isinstance(sec_events, list) else [])[:3000]:
            if not isinstance(e, dict) or not isinstance(e.get('t'), int):
                continue
            tag = e.get('k') if e.get('k') in SECLOG_TAGS else 'other'
            db.execute('INSERT INTO seclog VALUES (?, ?, ?, ?)', (dev['id'], e['t'] // 1000, tag, mdm._text(e.get('x'), 200)))
        for n in (net if isinstance(net, list) else [])[:5000]:
            if not isinstance(n, dict) or not re.fullmatch(r'\d{4}-\d\d-\d\d', str(n.get('d', ''))):
                continue
            pkg = str(n.get('p', ''))[:150] if re.fullmatch(PKG_RE, str(n.get('p', ''))[:150]) else ''
            host = mdm._text(n.get('h'), 200)
            count = n.get('c') if isinstance(n.get('c'), int) and n['c'] > 0 else 1
            db.execute('INSERT INTO netlog VALUES (?, ?, ?, ?, ?) ON CONFLICT(device, day, package, host) '
                       'DO UPDATE SET count = count + excluded.count', (dev['id'], n['d'], pkg, host, count))
        db.execute('DELETE FROM seclog WHERE at < ?', (now - LOG_DAYS * 86400,))
        db.execute('DELETE FROM netlog WHERE day < ?', (time.strftime('%Y-%m-%d', time.gmtime(now - LOG_DAYS * 86400)),))


def extra(dev):
    """For the device page: battery, network, SIM, where it was last found, and how much is logged."""
    db = connect()
    r = db.execute('SELECT health, owner FROM app_devices WHERE device_id = ?', (dev['id'],)).fetchone()
    if not r or r[1] != 'yes':
        return {}
    try:
        health = json.loads(r[0]) if r[0] else {}
    except ValueError:
        health = {}
    out = {'HEALTH': health}
    loc = db.execute("SELECT done, said, actor FROM app_commands WHERE device_id = ? AND what = 'locate' AND ok = 'yes' "
                     'ORDER BY id DESC LIMIT 1', (dev['id'],)).fetchone()
    m = re.fullmatch(r'(-?\d+\.\d+),(-?\d+\.\d+),(\d+),(\d+)', loc[1] if loc else '')
    if m:
        out['LOCATED'] = {'LAT': float(m.group(1)), 'LON': float(m.group(2)), 'ACCURACY': int(m.group(3)),
                          'AT': int(m.group(4)) // 1000, 'ASKED': loc[0], 'BY': loc[2]}
    last = db.execute('SELECT at, lat, lon, acc FROM places WHERE device = ? ORDER BY at DESC LIMIT 1', (dev['id'],)).fetchone()
    if last and (not m or last[0] > out['LOCATED']['AT']):
        out['LOCATED'] = {'LAT': last[1], 'LON': last[2], 'ACCURACY': last[3], 'AT': last[0], 'LIVE': 'yes'}
    waiting = db.execute("SELECT 1 FROM app_commands WHERE device_id = ? AND what = 'locate' AND done = 0", (dev['id'],)).fetchone()
    out['LOCATING'] = 'yes' if waiting else 'no'
    t = db.execute('SELECT every, actor, since, watch_until, watch_by, watch_alive FROM track WHERE device = ?', (dev['id'],)).fetchone()
    out['TRACK'] = {'EVERY': t[0], 'BY': t[1], 'SINCE': t[2]} if t else {'EVERY': 0}
    if t and (t[3] or 0) > time.time() and (t[5] or 0) > time.time():
        out['TRACK'].update(WATCH_UNTIL=t[3], WATCH_BY=t[4])
    trail = db.execute('SELECT at, lat, lon, acc FROM places WHERE device = ? AND at > ? ORDER BY at',
                       (dev['id'], int(time.time()) - TRAIL_HOURS * 3600)).fetchall()
    # at most 400 points on the map: evenly thinned, the newest always kept
    step = max(1, -(-len(trail) // 400))
    trail = trail[::-1][::step][::-1]
    out['TRAIL'] = [{'AT': r[0], 'LAT': r[1], 'LON': r[2], 'ACCURACY': r[3]} for r in trail]
    # every place known in the last PLACE_DAYS, live or Find it, whether live location is on or not
    since = int(time.time()) - PLACE_DAYS * 86400
    measured = {}
    hist = []
    for r in db.execute('SELECT at, lat, lon, acc, spd FROM places WHERE device = ? AND at > ? ORDER BY at', (dev['id'], since)):
        hist.append((r[0], r[1], r[2], r[3], 'live'))
        if r[4] is not None:
            measured[r[0]] = r[4]
    for said, actor in db.execute("SELECT said, actor FROM app_commands WHERE device_id = ? AND what = 'locate' AND ok = 'yes' "
                                  'AND done > ?', (dev['id'], since)):
        f = re.fullmatch(r'(-?\d+\.\d+),(-?\d+\.\d+),(\d+),(\d+)', said or '')
        if f and int(f.group(4)) // 1000 > since:
            hist.append((int(f.group(4)) // 1000, float(f.group(1)), float(f.group(2)), int(f.group(3)), 'find:' + (actor or '')))
    hist.sort()
    step = max(1, -(-len(hist) // 1000))
    kept = set(range(len(hist) - 1, -1, -step))
    kept |= {i for i, h in enumerate(hist) if h[4] != 'live'}   # thinning never drops a Find it answer
    out['HISTORY'] = [{'AT': h[0], 'LAT': h[1], 'LON': h[2], 'ACCURACY': h[3], 'HOW': 'live' if h[4] == 'live' else 'find',
                       'BY': h[4][5:] if h[4] != 'live' else '', **_speed(hist, i, measured)}
                      for i, h in ((i, hist[i]) for i in sorted(kept))]
    out['HISTORY_ALL'] = len(hist)
    out['LOGS'] = {'SECURITY': db.execute('SELECT count(*) FROM seclog WHERE device = ?', (dev['id'],)).fetchone()[0],
                   'NETWORK': db.execute('SELECT count(*) FROM netlog WHERE device = ?', (dev['id'],)).fetchone()[0]}
    return out


def _metres(a, b):
    """Distance between two (lat, lon) points, in metres."""
    la1, la2 = math.radians(a[0]), math.radians(b[0])
    d = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin(math.radians(b[1] - a[1]) / 2) ** 2
    return 6371000 * 2 * math.asin(min(1, math.sqrt(d)))


def _speed(hist, i, measured):
    """How fast it went at place I: the GPS's own figure, else worked out from the place before it
    (only when the two are close in time and the move is larger than how unsure they both are)."""
    h = hist[i]
    if h[4] == 'live' and h[0] in measured:
        return {'SPEED': measured[h[0]], 'SPEED_HOW': 'gps'}
    if i == 0:
        return {}
    p = hist[i - 1]
    dt = h[0] - p[0]
    if not 5 <= dt <= 900:
        return {}
    m = _metres(p[1:3], h[1:3])
    if m <= (p[3] or 0) + (h[3] or 0):
        return {'SPEED': 0.0, 'SPEED_HOW': 'worked out'}
    return {'SPEED': round(m / dt, 1), 'SPEED_HOW': 'worked out'}


# apps kept here to be put on managed phones: readable by the panel's web server, which hands
# one to a phone only after this module said that phone was ordered to install it
APK_DIR = '/var/lib/hestia-mdm-apks'
APK_MAX = 256 * 1024 * 1024
PACKAGE = re.compile(r'[A-Za-z][\w]*(\.[A-Za-z][\w]*)+')


def _axml(data):
    """From a compiled AndroidManifest.xml: (package, versionName, versionCode, label or '')."""
    strings = []
    pos = 8
    found = {}
    while pos + 8 <= len(data):
        kind, head, size = struct.unpack_from('<HHI', data, pos)
        if size < 8:
            break
        if kind == 0x0001:   # the string pool
            count, _, flags, start = struct.unpack_from('<IIII', data, pos + 8)
            utf8 = flags & 0x100
            offs = struct.unpack_from('<%dI' % count, data, pos + head)
            for o in offs:
                at = pos + start + o
                if utf8:
                    n = data[at]
                    at += 2 if n & 0x80 else 1
                    n = data[at]
                    if n & 0x80:
                        n = ((n & 0x7f) << 8) | data[at + 1]
                        at += 2
                    else:
                        at += 1
                    strings.append(data[at:at + n].decode('utf-8', 'replace'))
                else:
                    n = struct.unpack_from('<H', data, at)[0]
                    at += 2
                    if n & 0x8000:
                        n = ((n & 0x7fff) << 16) | struct.unpack_from('<H', data, at)[0]
                        at += 2
                    strings.append(data[at:at + 2 * n].decode('utf-16-le', 'replace'))
        elif kind == 0x0102:   # a start tag
            name = strings[struct.unpack_from('<I', data, pos + 20)[0]]
            astart, asize, acount = struct.unpack_from('<HHH', data, pos + 24)
            if name in ('manifest', 'application'):
                for i in range(acount):
                    a = pos + 16 + astart + i * asize
                    _, an, raw, _, _, dtype, val = struct.unpack_from('<IIIHBBI', data, a)
                    key = name + ':' + strings[an]
                    if raw != 0xFFFFFFFF:
                        found[key] = strings[raw]
                    elif dtype == 0x03:
                        found[key] = strings[val]
                    elif dtype in (0x10, 0x11):
                        found[key] = val
            if name == 'application':
                break
        pos += size
    return (str(found.get('manifest:package', '')), str(found.get('manifest:versionName', '')),
            int(found['manifest:versionCode']) if isinstance(found.get('manifest:versionCode'), int) else 0,
            found.get('application:label') if isinstance(found.get('application:label'), str) else '')


def add_apk(path, actor='', label=''):
    """Keep an app (an .apk file) to put on managed phones. LABEL names it where the file doesn't."""
    try:
        size = os.path.getsize(path)
    except OSError:
        raise Fail(sec.E_NOTEXIST, 'no such file')
    if not 0 < size <= APK_MAX:
        raise Fail(sec.E_INVALID, 'an app is at most %d MB' % (APK_MAX >> 20))
    try:
        with zipfile.ZipFile(path) as z:
            package, version, code, named = _axml(z.read('AndroidManifest.xml'))
    except (zipfile.BadZipFile, KeyError, IndexError, struct.error, ValueError):
        raise Fail(sec.E_INVALID, 'that is not an Android app (.apk)')
    if not PACKAGE.fullmatch(package or ''):
        raise Fail(sec.E_INVALID, 'that app names no package')
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    sha = h.hexdigest()
    os.makedirs(APK_DIR, exist_ok=True)
    try:
        import grp
        web = grp.getgrnam('hestiaweb').gr_gid
    except (KeyError, ImportError):
        web = 0
    os.chown(APK_DIR, 0, web)
    os.chmod(APK_DIR, 0o750)
    dest = os.path.join(APK_DIR, sha + '.apk')
    tmp = dest + '.new'
    shutil.copyfile(path, tmp)
    os.chown(tmp, 0, web)
    os.chmod(tmp, 0o640)
    os.replace(tmp, dest)
    label = mdm._text(label, 80) or mdm._text(named, 80) or package
    db = connect()
    with db:
        db.execute('INSERT OR REPLACE INTO apks VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                   (sha, package, label, mdm._text(version, 40), code, size, int(time.time()), mdm._text(actor, 40)))
    return {'SHA': sha, 'PACKAGE': package, 'LABEL': label, 'VERSION': version, 'SIZE': size}


def list_apks():
    """The apps kept to put on phones, newest first, with the managed phones that have each."""
    db = connect()
    out = []
    for sha, package, label, version, code, size, added, actor in db.execute(
            'SELECT sha, package, label, version, code, size, added, actor FROM apks ORDER BY added DESC'):
        on = db.execute('SELECT a.device, a.version FROM apps a WHERE a.package = ?', (package,)).fetchall()
        out.append({'SHA': sha, 'PACKAGE': package, 'LABEL': label, 'VERSION': version, 'CODE': code, 'SIZE': size,
                    'ADDED': added, 'BY': actor, 'ON': [{'DEVICE': d, 'VERSION': v} for d, v in on]})
    return out


def delete_apk(sha):
    db = connect()
    if not db.execute('SELECT 1 FROM apks WHERE sha = ?', (str(sha),)).fetchone():
        raise Fail(sec.E_NOTEXIST, 'no such app')
    with db:
        db.execute('DELETE FROM apks WHERE sha = ?', (str(sha),))
    try:
        os.remove(os.path.join(APK_DIR, str(sha) + '.apk'))
    except OSError:
        pass
    return True


def install(dev, sha, actor=''):
    """Put a kept app on a phone the app is the device owner of; Android installs it without asking."""
    db = connect()
    r = db.execute('SELECT package, label, version FROM apks WHERE sha = ?', (str(sha),)).fetchone()
    if not r or not os.path.isfile(os.path.join(APK_DIR, str(sha) + '.apk')):
        raise Fail(sec.E_NOTEXIST, 'that app is not kept here: add it first')
    order(dev, 'install', actor, sha)
    return '%s %s' % (r[1], r[2])


def remove(dev, package, actor=''):
    """Take an app off a phone the app is the device owner of."""
    package = str(package or '')
    if not PACKAGE.fullmatch(package):
        raise Fail(sec.E_INVALID, 'name the app by its package, such as com.example.app')
    if package == 'app.hestiakit.devicecheck':
        raise Fail(sec.E_INVALID, 'the Hestia app is not removed this way: unmanage the phone instead')
    order(dev, 'remove', actor, package)
    return package


def _apk_for(did, secret, sha):
    """The file of an app this phone was ordered to install, for the web page to hand over."""
    db = connect()
    dev = authenticate(did, secret, db)
    sha = str(sha or '')
    if not re.fullmatch(r'[0-9a-f]{64}', sha) or not db.execute(
            "SELECT 1 FROM app_commands WHERE device_id = ? AND what = 'install' AND arg = ? AND made > ?",
            (dev['id'], sha, int(time.time()) - ORDER_DAYS * 86400)).fetchone():
        raise Fail(sec.E_INVALID, 'that app was not ordered for this phone')
    path = os.path.join(APK_DIR, sha + '.apk')
    if not os.path.isfile(path):
        raise Fail(sec.E_NOTEXIST, 'that app is no longer kept')
    return {'APK_FILE': path}


def _result(did, secret, oid, ok, said):
    """What Android finally made of an install or a removal (it answers after the order was reported)."""
    db = connect()
    dev = authenticate(did, secret, db)
    if not isinstance(oid, int):
        raise Fail(sec.E_INVALID, 'which order')
    row = db.execute("SELECT what, arg FROM app_commands WHERE id = ? AND device_id = ? AND what IN ('install', 'remove')",
                     (oid, dev['id'])).fetchone()
    if not row:
        return {'OK': 'yes'}
    ok = ok is True
    said = mdm._text(said, 160)
    name = row[1]
    if row[0] == 'install':
        a = db.execute('SELECT label, version FROM apks WHERE sha = ?', (row[1],)).fetchone()
        name = '%s %s' % a if a else 'the app'
    else:
        a = db.execute('SELECT name FROM apps WHERE device = ? AND package = ?', (dev['id'], row[1])).fetchone() or \
            db.execute('SELECT label FROM apks WHERE package = ? ORDER BY added DESC', (row[1],)).fetchone()
        name = '%s (%s)' % (a[0], row[1]) if a and a[0] and a[0] != row[1] else row[1]
    with db:
        db.execute('UPDATE app_commands SET ok = ?, said = ? WHERE id = ?', ('yes' if ok else 'no', said, oid))
        mdm._event(db, dev['user'], dev, 'changed', 'the Hestia app %s %s%s' % (
            ('installed' if row[0] == 'install' else 'removed') if ok else
            ('could not install' if row[0] == 'install' else 'could not remove'), name, '' if ok else ': ' + (said or 'refused')))
    return {'OK': 'yes'}


def list_logs(user, did):
    """A managed phone's security log (newest first) and which apps reached which servers, over LOG_DAYS."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    sec_rows = db.execute('SELECT at, tag, text FROM seclog WHERE device = ? ORDER BY at DESC LIMIT 1000', (dev['id'],)).fetchall()
    net = db.execute('SELECT package, host, sum(count), max(day) FROM netlog WHERE device = ? GROUP BY package, host '
                     'ORDER BY sum(count) DESC LIMIT 1000', (dev['id'],)).fetchall()
    names = dict(db.execute('SELECT package, name FROM apps WHERE device = ?', (dev['id'],)).fetchall())
    return {'DAYS': LOG_DAYS,
            'SECURITY': [{'AT': a, 'KIND': t, 'WHAT': SECLOG_TAGS.get(t, t), 'TEXT': x} for a, t, x in sec_rows],
            'NETWORK': [{'PACKAGE': p, 'APP': names.get(p, p) or 'the system', 'HOST': h, 'COUNT': c, 'LAST': d} for p, h, c, d in net]}


def list_apps(user, did):
    """The apps on a phone the Hestia app manages: {APPS, SEEN, MANAGED}."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    rows = db.execute('SELECT package, name, version, source, system, installed, updated, seen FROM apps WHERE device = ? '
                      'ORDER BY system, lower(name)', (dev['id'],)).fetchall()
    return {'MANAGED': 'yes' if is_owner(dev['id'], db) else 'no', 'SEEN': max([r[7] for r in rows] or [0]),
            'APPS': [dict(zip(('PACKAGE', 'NAME', 'VERSION', 'SOURCE', 'SYSTEM', 'INSTALLED', 'UPDATED'), r[:7])) for r in rows]}


ORDERS = ('lock', 'restart', 'wipe', 'update', 'locate', 'track', 'install', 'remove')
ORDER_WORDS = {'lock': 'lock its screen', 'restart': 'restart', 'wipe': 'erase', 'update': 'update the app', 'locate': 'find it',
               'track': 'share where it is', 'install': 'install an app', 'remove': 'remove an app'}
# an order not picked up in this long is dropped
ORDER_DAYS = 14
APK = os.path.join(mdm.HESTIA, 'web', 'mdm', 'app.apk')
_apk = {}


def app_sha():
    """The SHA-256 of the app the server hands out, or ''. Phones it is the device owner of
    update themselves to it."""
    try:
        st = os.stat(APK)
    except OSError:
        return ''
    if _apk.get('key') != (st.st_mtime, st.st_size):
        h = hashlib.sha256()
        with open(APK, 'rb') as f:
            for b in iter(lambda: f.read(1 << 20), b''):
                h.update(b)
        _apk.update(key=(st.st_mtime, st.st_size), sha=h.hexdigest())
    return _apk['sha']


def app_version():
    """The version name of the app the server hands out, from the note put beside it when it was
    put there (app.apk.version), or ''."""
    try:
        with open(APK + '.version', encoding='utf-8') as f:
            v = f.read().strip()
        return v if re.fullmatch(r'[0-9][0-9A-Za-z.\-]{0,19}', v) else ''
    except OSError:
        return ''


def is_owner(did, db=None):
    db = db or connect()
    r = db.execute('SELECT owner FROM app_devices WHERE device_id = ?', (str(did or ''),)).fetchone()
    return bool(r and r[0] == 'yes')


def order(dev, what, actor='', arg=''):
    """An order to a phone the app is the device owner of; carried out at once when the phone is
    connected for remote access, otherwise at its next check-in."""
    if what not in ORDERS:
        raise Fail(sec.E_INVALID, 'unknown order')
    db = connect()
    if not is_owner(dev['id'], db):
        raise Fail(sec.E_INVALID, 'the Hestia app is not this phone\'s device owner, so it can\'t %s it. '
                   'Make it the device owner (see Enroll a device) or mark it lost' % ORDER_WORDS[what])
    if dev['ownership'] == 'byod':
        raise Fail(sec.E_INVALID, 'a personal phone takes no orders')
    with db:
        db.execute('INSERT INTO app_commands (device_id, what, actor, made, arg) VALUES (?, ?, ?, ?, ?)',
                   (dev['id'], what, mdm._text(actor, 40), int(time.time()), str(arg or '')[:200]))
    return True


def track(dev, every, actor=''):
    """How often a phone the app is the device owner of says where it is (0: not at all). The phone
    hears of it at once when it is connected, otherwise at its next check-in."""
    try:
        every = int(every)
    except (TypeError, ValueError):
        every = -1
    if every not in TRACK_EVERY:
        raise Fail(sec.E_INVALID, 'pick how often: ' + ', '.join(every_words(n) for n in TRACK_EVERY if n))
    db = connect()
    if every and not is_owner(dev['id'], db):
        raise Fail(sec.E_INVALID, 'the Hestia app is not this phone\'s device owner, so it can\'t share where it is')
    if every and dev['ownership'] == 'byod':
        raise Fail(sec.E_INVALID, 'a personal phone is never followed')
    with db:
        if every:
            db.execute('INSERT INTO track (device, every, actor, since) VALUES (?, ?, ?, ?) ON CONFLICT(device) DO UPDATE SET '
                       'every = excluded.every, actor = excluded.actor, since = excluded.since',
                       (dev['id'], every, mdm._text(actor, 40), int(time.time())))
        else:
            db.execute('UPDATE track SET every = 0, actor = ?, since = ? WHERE device = ?', (mdm._text(actor, 40), int(time.time()), dev['id']))
        # an order, so that a connected phone is told now
        if is_owner(dev['id'], db):
            db.execute("DELETE FROM app_commands WHERE device_id = ? AND what = 'track' AND sent = 0", (dev['id'],))
            db.execute('INSERT INTO app_commands (device_id, what, actor, made) VALUES (?, ?, ?, ?)',
                       (dev['id'], 'track', mdm._text(actor, 40), int(time.time())))
    return every


def _track_every(db, did):
    """How often the phone says where it is now: every WATCH_EVERY seconds while it is watched."""
    r = db.execute('SELECT every, watch_until, watch_alive FROM track WHERE device = ?', (did,)).fetchone()
    if not r:
        return 0
    now = time.time()
    return WATCH_EVERY if (r[1] or 0) > now and (r[2] or 0) > now else r[0]


def watch(dev, on, actor=''):
    """Watch a phone live: it says where it is every WATCH_EVERY seconds for as long as a page keeps
    asking (live()). ON is 'on' (or any number but 0); 'off' or 0 stops it."""
    on = str(on or '').strip().lower()
    if on not in ('on', 'off', '0', 'yes', 'no') and not on.isdigit():
        raise Fail(sec.E_INVALID, 'watch live: on or off')
    minutes = 0 if on in ('off', '0', 'no') else 1
    db = connect()
    if not is_owner(dev['id'], db):
        raise Fail(sec.E_INVALID, 'the Hestia app is not this phone\'s device owner, so it can\'t share where it is')
    if dev['ownership'] == 'byod':
        raise Fail(sec.E_INVALID, 'a personal phone is never followed')
    now = int(time.time())
    with db:
        db.execute("INSERT INTO track (device, every, actor, since) VALUES (?, 0, '', ?) ON CONFLICT(device) DO NOTHING", (dev['id'], now))
        db.execute('UPDATE track SET watch_until = ?, watch_alive = ?, watch_by = ? WHERE device = ?',
                   (now + WATCH_OPEN if minutes else 0, now + WATCH_GRACE if minutes else 0, mdm._text(actor, 40), dev['id']))
        db.execute("DELETE FROM app_commands WHERE device_id = ? AND what = 'track' AND sent = 0", (dev['id'],))
        db.execute('INSERT INTO app_commands (device_id, what, actor, made) VALUES (?, ?, ?, ?)',
                   (dev['id'], 'track', mdm._text(actor, 40), now))
    return minutes


def live(user, did, since):
    """For a page watching a phone: the places since SINCE (newest last), and the watch kept going."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    now = int(time.time())
    try:
        since = max(now - 3600, int(since))
    except (TypeError, ValueError):
        since = now - 600
    with db:
        # a watch nobody asked about for WATCH_GRACE is over: only a new "Watch live" starts it again
        db.execute('UPDATE track SET watch_alive = ? WHERE device = ? AND watch_until > ? AND watch_alive > ?',
                   (now + WATCH_GRACE, dev['id'], now, now))
        db.execute('UPDATE track SET watch_until = 0, watch_alive = 0 WHERE device = ? AND watch_until > 0 AND watch_alive <= ?',
                   (dev['id'], now))
    t = db.execute('SELECT every, watch_until, watch_by FROM track WHERE device = ?', (dev['id'],)).fetchone()
    rows = db.execute('SELECT at, lat, lon, acc, spd, brg, atms FROM places WHERE device = ? AND at > ? ORDER BY at LIMIT 2000',
                      (dev['id'], since)).fetchall()
    seen = db.execute('SELECT last_seen FROM app_devices WHERE device_id = ?', (dev['id'],)).fetchone()
    return {'NOW': now, 'EVERY': t[0] if t else 0, 'WATCH_UNTIL': (t[1] or 0) if t and (t[1] or 0) > now else 0,
            'WATCH_BY': t[2] if t else '', 'SEEN': seen[0] if seen else 0,
            'PLACES': [{'AT': r[0], 'T': r[6] or r[0] * 1000, 'LAT': r[1], 'LON': r[2], 'ACCURACY': r[3],
                        **({'SPEED': r[4]} if r[4] is not None else {}), **({'HEADING': r[5]} if r[5] is not None else {})} for r in rows]}


def place(did, secret, places):
    """Where a followed phone was: [{t ms, lat, lon, acc, spd m/s if measured}], newest last. Kept PLACE_DAYS."""
    db = connect()
    dev = authenticate(did, secret, db)
    every = _track_every(db, dev['id'])
    if not every or dev['ownership'] == 'byod' or not is_owner(dev['id'], db):
        return {'OK': 'yes', 'TRACK_EVERY': 0}
    now = int(time.time())
    kept = 0
    with db:
        for p in (places if isinstance(places, list) else [])[-200:]:
            if not isinstance(p, dict) or not all(isinstance(p.get(k), (int, float)) for k in ('t', 'lat', 'lon')):
                continue
            at = int(p['t']) // 1000
            if not (-90 <= p['lat'] <= 90 and -180 <= p['lon'] <= 180) or not (now - PLACE_DAYS * 86400 < at <= now + 300):
                continue
            acc = int(p['acc']) if isinstance(p.get('acc'), (int, float)) and 0 <= p['acc'] < 1e6 else 0
            spd = round(float(p['spd']), 1) if isinstance(p.get('spd'), (int, float)) and 0 <= p['spd'] < 350 else None
            brg = round(float(p['brg'])) % 360 if isinstance(p.get('brg'), (int, float)) and 0 <= p['brg'] <= 360 else None
            db.execute('INSERT OR IGNORE INTO places (device, at, lat, lon, acc, spd, brg, atms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                       (dev['id'], min(at, now), round(float(p['lat']), 6), round(float(p['lon']), 6), acc, spd, brg,
                        min(int(p['t']), now * 1000 + 999)))
            kept += 1
        db.execute('DELETE FROM places WHERE at < ?', (now - PLACE_DAYS * 86400,))
        db.execute('UPDATE app_devices SET last_seen = ? WHERE device_id = ?', (now, dev['id']))
    return {'OK': 'yes', 'KEPT': kept, 'TRACK_EVERY': every}


def _orders(db, did):
    """The orders waiting for a phone, marked as handed over."""
    now = int(time.time())
    rows = db.execute('SELECT id, what, arg FROM app_commands WHERE device_id = ? AND sent = 0 AND made > ? ORDER BY id',
                      (did, now - ORDER_DAYS * 86400)).fetchall()
    with db:
        for i, _, _ in rows:
            db.execute('UPDATE app_commands SET sent = ? WHERE id = ?', (now, i))
    return [{'ID': i, 'DO': w, **({'ARG': a} if a else {})} for i, w, a in rows]


# the policy settings the app keeps a phone to, as it names them (the setting's name in lower case)
APP_KEYS = ('SCREEN_LOCK', 'IDLE_LOCK_MINUTES', 'NO_USB_DEBUG', 'NO_UNKNOWN_SOURCES', 'WIPE_AFTER_FAILS', 'UPDATE_MODE',
            'BLOCKED_APPS', 'KIOSK_APPS', 'NO_INSTALL_APPS', 'NO_UNINSTALL_APPS', 'NO_CAMERA', 'NO_MIC', 'NO_BLUETOOTH',
            'NO_USB_FILES', 'NO_SD_CARD', 'NO_WIFI_CHANGE', 'NO_TETHERING', 'NO_VPN_CHANGE', 'NO_AIRPLANE',
            'NO_ACCOUNT_CHANGE', 'NO_DATE_CHANGE', 'NO_SAFE_BOOT', 'NO_FACTORY_RESET', 'NO_SCREENSHOTS', 'NO_LOCK_CAMERA',
            'NO_LOCK_NOTIFICATIONS', 'SECURITY_LOG', 'NETWORK_LOG')


def _policy_for(db, dev):
    """What a phone the app owns is held to, in the app's words."""
    p = mdm._for(mdm.policy(db), dev)
    out = {k.lower(): p.get(k, '') for k in APP_KEYS}
    out['idle_lock_minutes'] = int(p.get('IDLE_LOCK_MINUTES') or 0)
    out['wipe_after_fails'] = int(p.get('WIPE_AFTER_FAILS') or 0)
    # the update rings decide when system updates go in, while the update manager looks after phones
    out['update_mode'] = patch.android_mode(dev['id'], out['update_mode'])
    return out


RULE_LABELS = {'keep_app': "The Hestia app can't be removed", 'screen_lock': 'A screen lock is required',
               'idle_lock': 'Locks itself when left alone', 'usb_debug': 'USB debugging blocked',
               'unknown_sources': 'Apps from outside the Play Store blocked', 'factory_reset': 'Reset from Settings blocked',
               'wipe_after_fails': 'Erased after too many wrong PINs', 'update_mode': 'System updates',
               'blocked_apps': 'Blocked apps hidden', 'kiosk': 'Kiosk mode', 'install_apps': 'Installing apps blocked',
               'uninstall_apps': 'Removing apps blocked', 'camera': 'Camera off', 'mic': 'Microphone off',
               'bluetooth': 'Bluetooth off', 'usb_files': 'USB file transfer off', 'sd_card': 'Memory cards blocked',
               'wifi_change': 'Wi-Fi settings locked', 'tethering': 'Hotspot and tethering off', 'vpn_change': 'VPN settings locked',
               'airplane': 'Airplane mode blocked', 'account_change': 'Accounts locked', 'date_change': 'Date and time locked',
               'safe_boot': 'Safe mode blocked', 'screenshots': 'Screenshots blocked (not during remote control)',
               'lock_screen': 'Lock-screen camera or notifications off', 'security_log': 'Security log on',
               'network_log': 'Network log on', 'clones': 'Cloned apps allowed'}
# which policy setting turns each of those on
RULE_ON = {'keep_app': lambda p: True, 'screen_lock': lambda p: p['screen_lock'] == 'yes',
           'idle_lock': lambda p: p['idle_lock_minutes'] > 0, 'usb_debug': lambda p: p['no_usb_debug'] == 'yes',
           'unknown_sources': lambda p: p['no_unknown_sources'] == 'yes', 'factory_reset': lambda p: p['no_factory_reset'] == 'yes',
           'wipe_after_fails': lambda p: p['wipe_after_fails'] > 0, 'update_mode': lambda p: bool(p['update_mode']),
           'blocked_apps': lambda p: bool(p['blocked_apps']), 'kiosk': lambda p: bool(p['kiosk_apps']),
           'install_apps': lambda p: p['no_install_apps'] == 'yes', 'uninstall_apps': lambda p: p['no_uninstall_apps'] == 'yes',
           'camera': lambda p: p['no_camera'] == 'yes', 'mic': lambda p: p['no_mic'] == 'yes',
           'bluetooth': lambda p: p['no_bluetooth'] == 'yes', 'usb_files': lambda p: p['no_usb_files'] == 'yes',
           'sd_card': lambda p: p['no_sd_card'] == 'yes', 'wifi_change': lambda p: p['no_wifi_change'] == 'yes',
           'tethering': lambda p: p['no_tethering'] == 'yes', 'vpn_change': lambda p: p['no_vpn_change'] == 'yes',
           'airplane': lambda p: p['no_airplane'] == 'yes', 'account_change': lambda p: p['no_account_change'] == 'yes',
           'date_change': lambda p: p['no_date_change'] == 'yes', 'safe_boot': lambda p: p['no_safe_boot'] == 'yes',
           'screenshots': lambda p: p['no_screenshots'] == 'yes',
           'lock_screen': lambda p: p['no_lock_camera'] == 'yes' or p['no_lock_notifications'] == 'yes',
           'security_log': lambda p: p['security_log'] == 'yes', 'network_log': lambda p: p['network_log'] == 'yes'}


def rules(dev):
    """What the app, as device owner, holds the phone to, and what came of each."""
    db = connect()
    r = db.execute('SELECT owner, applied FROM app_devices WHERE device_id = ?', (dev['id'],)).fetchone()
    if not r or r[0] != 'yes':
        return []
    try:
        applied = json.loads(r[1] or '{}')
    except ValueError:
        applied = {}
    pol = _policy_for(db, dev)
    on = {k: f(pol) for k, f in RULE_ON.items()}
    out = []
    when = applied.pop('_when', 0) if isinstance(applied, dict) else 0
    for k, label in RULE_LABELS.items():
        if not on.get(k):
            continue
        said = str(applied.get(k, '')) if isinstance(applied, dict) else ''
        extra = {'idle_lock': ' (%d minutes)' % pol['idle_lock_minutes'], 'wipe_after_fails': ' (%d)' % pol['wipe_after_fails'],
                 'update_mode': ': ' + {'auto': 'installed at once', 'night': 'installed at night', 'postpone': 'held back 30 days'}.get(pol['update_mode'], ''),
                 'blocked_apps': ' (%d)' % len(pol['blocked_apps'].split()), 'kiosk': ': ' + pol['kiosk_apps'].replace(' ', ', ')}.get(k, '')
        out.append({'LABEL': label + extra,
                    'STATE': 'waiting' if not said else 'kept' if said == 'ok' else 'refused',
                    'RESULT': '' if said in ('', 'ok') else mdm._text(said, 160), 'WHEN': when})
    for i, what, actor, made, sent, done, ok, said in db.execute(
            'SELECT id, what, actor, made, sent, done, ok, said FROM app_commands WHERE device_id = ? ORDER BY id DESC LIMIT 5',
            (dev['id'],)):
        out.append({'LABEL': 'Order: %s%s' % (ORDER_WORDS.get(what, what), ' (by %s)' % actor if actor else ''),
                    'STATE': 'kept' if ok == 'yes' else 'refused' if ok == 'no' else 'sent' if sent else 'waiting',
                    'RESULT': mdm._text(said, 160), 'WHEN': done or sent or made})
    return out


def done(did, secret, applied, results):
    """What a phone the app owns made of the policy and of its orders."""
    db = connect()
    dev = authenticate(did, secret, db)
    now = int(time.time())
    clean = {}
    if isinstance(applied, dict):
        for k, v in list(applied.items())[:60]:
            if k in RULE_LABELS:
                clean[k] = mdm._text(v, 160)
        clean['_when'] = now
    with db:
        db.execute('UPDATE app_devices SET applied = ? WHERE device_id = ?', (json.dumps(clean), dev['id']))
        for res in (results if isinstance(results, list) else [])[:20]:
            if not isinstance(res, dict) or not isinstance(res.get('id'), int):
                continue
            row = db.execute('SELECT what, done FROM app_commands WHERE id = ? AND device_id = ?', (res['id'], dev['id'])).fetchone()
            if not row or row[1]:
                continue
            ok = res.get('ok') is True
            said = mdm._text(res.get('said'), 160)
            db.execute('UPDATE app_commands SET done = ?, ok = ?, said = ? WHERE id = ?', (now, 'yes' if ok else 'no', said, res['id']))
            if row[0] == 'locate' and ok:
                # where it is stays on its page, not in the history
                m = re.fullmatch(r'-?[\d.]+,-?[\d.]+,(\d+),\d+', said)
                shown = 'found it, to within %s metres' % m.group(1) if m else 'answered: ' + said
            else:
                shown = '%s: %s' % ('carried out the order to ' + ORDER_WORDS.get(row[0], row[0]) if ok else
                                    'could not ' + ORDER_WORDS.get(row[0], row[0]), said or 'done')
            mdm._event(db, dev['user'], dev, 'changed', 'the Hestia app ' + shown)
    return {'OK': 'yes'}


def _chip(info, challenges):
    """The security chip's statement, checked: hcp_attest.verify's answer, or None if none was sent."""
    chain = info.get('attest')
    if chain is None:
        return None
    if not chain and info.get('attest_error'):
        return {'OK': False, 'WHY': 'the phone could not make one: %s' % mdm._text(info.get('attest_error'), 70)}
    attest = mdm._mod('hcp_attest')
    if not attest:
        return None
    best = None
    for ch in challenges:
        if ch:
            r = attest.verify(chain, ch.encode())
            if r['OK'] or best is None:
                best = r
            if r['OK']:
                break
    return best or {'OK': False, 'WHY': 'no challenge was given out'}


def _yes(v):
    return 'yes' if v is True or str(v).lower() in ('1', 'true', 'yes') else 'no'


def _flag(v):
    """yes, no, or '' when the app could not tell."""
    if v is None or v == '':
        return ''
    return _yes(v)


def _signs(info):
    """Signs of rooting the app found, in words."""
    out = []
    paths = info.get('su_paths') if isinstance(info.get('su_paths'), list) else []
    found = [p for p in paths if p in SU_PATHS]
    if found:
        out.append('su found at %s' % ', '.join(found[:3]))
    apps = info.get('root_apps') if isinstance(info.get('root_apps'), list) else []
    named = [mdm._text(a, 60) for a in apps if re.fullmatch(r'[a-z][a-z0-9_.]{2,80}', str(a))]
    if named:
        out.append('rooting app installed: %s' % ', '.join(named[:3]))
    test_keys = 'test-keys' in str(info.get('build_tags', ''))
    if test_keys:
        out.append('a build signed with test keys')
    return out, bool(found or named), test_keys


def _fill(db, dev, info, ip, chip=None, proven_before=False):
    """What the app read, on the device record."""
    now = int(time.time())
    byod = dev['ownership'] == 'byod'
    did = dev['id']
    det = dict(dev['details'])
    cols = {'platform': 'android', 'last_seen': now}
    if not byod and ip:
        cols['last_ip'] = mdm._text(ip, 64)
        mdm.vouch(dev, ip)  # it proved who it is: its network gets through CrowdSec's bans
    code = mdm._text(info.get('model_code'), 60)
    known = mdm._known('android', code)
    maker = mdm._text(info.get('maker'), 60).title() if info.get('maker') else ''
    if code and det.get('model', ['', ''])[1] != 'declared':
        cols['model'] = known['NAME'] or code
        det['model'] = ['', 'reported']
    if (known['MAKER'] or maker) and det.get('maker', ['', ''])[1] != 'declared':
        cols['maker'] = known['MAKER'] or maker
        det['maker'] = ['', 'reported']
    if code:
        cols['model_code'] = code
        det['model_code'] = [code, 'reported']
    if known['CODENAME']:
        det['codename'] = [known['CODENAME'], 'inferred']
    version = '.'.join(re.findall(r'\d+', mdm._text(info.get('os_version'), 20))[:3])
    if version:
        cols['os_version'] = version
        cols['os'] = 'Android %s' % version
    if not byod:
        mem = info.get('memory_mb')
        if isinstance(mem, int) and 0 < mem < 10 ** 7:
            det['memory'] = ['%d GB' % max(1, round(mem / 1024)), 'reported']
        disk = info.get('storage_gb')
        if isinstance(disk, int) and 0 < disk < 10 ** 6:
            det['storage'] = ['%d GB' % disk, 'reported']
        arch = mdm._text(info.get('abi'), 30)
        if arch:
            det['arch'] = [arch, 'reported']
    owner = info.get('owner') is True and not byod
    det['management'] = (['Managed by the Hestia app (device owner)', 'managed'] if owner
                         else ['Reports through the Hestia app (not managed)', 'reported'])
    if owner:
        # read by the app as the phone's device owner: the phone's own word, as for managed phones
        imeis = [mdm.imei_of(x) for x in (info.get('imei') or []) if isinstance(x, str)][:2]
        imeis = [x for x in imeis if x]
        if imeis:
            cols['imei'] = imeis[0]
            det['imei'] = ['', 'managed']
        if len(imeis) > 1:
            det['imei2'] = [imeis[1], 'managed']
        serial = mdm._text(info.get('serial'), 40)
        if serial and serial.lower() != 'unknown':
            cols['serial'] = serial
            det['serial'] = ['', 'managed']
    cols['details'] = det
    signs, strong, weak = _signs(info)
    clean = bool(chip and chip['OK'] and chip['LOCKED'] and chip['BOOT'] == 'verified')
    if chip and chip['OK']:
        det['bootloader'] = ['%s, system %s (says its %s)' % ('locked' if chip['LOCKED'] else 'unlocked', chip['BOOT'],
                                                            'security chip' if chip['LEVEL'] == 'chip' else chip['LEVEL']), 'attested']
    was = db.execute("SELECT value FROM posture WHERE device = ? AND item = 'rooted'", (did,)).fetchone()
    with db:
        mdm._set(db, did, **cols)

        def put(item, value, note='', keep=('managed',), evidence='reported'):
            if value != '':
                mdm._put(db, did, item, value, evidence, note, keep=keep)
        if version:
            put('os_version', version)
        patch = mdm._text(info.get('patch'), 10)
        said = chip['PATCH'] if chip and chip['OK'] else ''
        if said and patch.startswith(said):
            put('patch', patch, 'its security chip agrees', evidence='attested')
        elif said:
            put('patch', said + '-01', 'as its security chip says (the app said %s)' % (patch or 'nothing'), evidence='attested')
        elif re.fullmatch(r'\d{4}-\d\d-\d\d', patch):
            put('patch', patch)
        put('screen_lock', _flag(info.get('screen_lock')), 'PIN, pattern, password or biometrics')
        enc = str(info.get('encryption', ''))
        if enc in ('active', 'per_user'):
            put('encryption', 'yes')
        elif enc in ('default_key', 'inactive', 'unsupported'):
            put('encryption', 'no', 'encrypted without a screen lock to protect the key' if enc == 'default_key' else '')
        put('usb_debug', _flag(info.get('usb_debug')), 'developer options are on' if _flag(info.get('dev_options')) == 'yes' else '')
        if chip and chip['OK']:
            put('boot', 'yes' if clean else 'no', '' if clean else
                ('bootloader unlocked' if not chip['LOCKED'] else 'system %s' % chip['BOOT']), evidence='attested')
        if chip and chip['OK'] and not clean:
            why = 'its bootloader is unlocked' if not chip['LOCKED'] else 'its system is %s' % chip['BOOT']
            signs = [why + ', as its security chip says'] + signs
            put('rooted', 'yes', '; '.join(signs), evidence='attested')
        elif strong:
            put('rooted', 'yes', '; '.join(signs))
        elif weak:
            put('rooted', 'suspected', '; '.join(signs))
        elif clean:
            # the administrator's word stands over the chip's
            put('rooted', 'no', 'its security chip says the bootloader is locked and the system unchanged',
                keep=('managed', 'declared'), evidence='attested')
        elif chip or proven_before:
            signs = ["its security chip's statement could not be checked: %s" % ((chip or {}).get('WHY') or 'none was sent')]
            put('rooted', 'suspected', signs[0], keep=('managed', 'declared'))
        else:
            # the owner's or the administrator's word stands over "nothing found"
            put('rooted', 'no', 'no signs found by the app', keep=('managed', 'declared'))
        put('check_in', now)
        put('auto_check', 'yes', 'every %d hours, through the Hestia app' % EVERY_HOURS)
        now_is = db.execute("SELECT value FROM posture WHERE device = ? AND item = 'rooted'", (did,)).fetchone()
        if now_is and now_is[0] != 'no' and (not was or was[0] == 'no'):
            mdm._event(db, dev['user'], dev, 'rooted', 'the Hestia app found signs of rooting: ' + '; '.join(signs))


def _info(body):
    try:
        req = json.loads(body.decode('utf-8', 'replace') if isinstance(body, bytes) else body)
    except ValueError:
        raise Fail(sec.E_INVALID, 'not JSON')
    if not isinstance(req, dict) or not isinstance(req.get('info', {}), dict):
        raise Fail(sec.E_INVALID, 'not an object')
    return req, req.get('info') or {}


def enroll(code, info, ip=''):
    """The app on a phone enrolls with a code: {ID, USER, SECRET, EVERY_HOURS}."""
    c = mdm.code_info(code)
    if not c:
        raise Fail(sec.E_FORBIDEN, 'the code is wrong or has expired: make a new one in the security dashboard')
    if c['KIND'] == 'computer':
        raise Fail(sec.E_INVALID, 'this code is for a computer: make one for a phone or tablet')
    if str(info.get('platform', 'android')) != 'android':
        raise Fail(sec.E_INVALID, 'the Hestia app is for Android')
    name = mdm._text(info.get('name'), 60)
    chip = _chip(info, [re.sub(r'[^A-Z0-9]', '', str(code or '').upper())[:20]])
    r = mdm.enrol(code, {'platform': 'android', 'os_version': mdm._text(info.get('os_version'), 20),
                         'model_code': mdm._text(info.get('model_code'), 60), 'name': name, 'maker': ''}, ip, more=True)
    secret = secrets.token_urlsafe(32)
    challenge = secrets.token_hex(16)
    db = connect()
    now = int(time.time())
    with db:
        db.execute('INSERT OR REPLACE INTO app_devices (device_id, user, cred, enrolled, last_seen, last_ip, version, challenge, '
                   'prev_challenge, boot_key) VALUES (?,?,?,?,?,?,?,?,?,?)',
                   (r['ID'], r['USER'], hashlib.sha256(secret.encode()).hexdigest(), now, now, mdm._text(ip, 64),
                    mdm._text(info.get('app_version'), 20), challenge, '', chip['BOOT_KEY'] if chip and chip['OK'] else ''))
        mdm._set(db, r['ID'], provider='app', provider_id=r['ID'])
        dev = mdm._one(db, r['USER'], r['ID'])
        mdm._event(db, r['USER'], dev, 'changed', 'reports through the Hestia app')
    _fill(db, mdm._one(db, r['USER'], r['ID']), info, ip, chip)
    r['ID'] = mdm._settle(db, r['ID'])
    mdm.check_all(tell=False)
    return {'ID': r['ID'], 'USER': r['USER'], 'SECRET': secret, 'EVERY_HOURS': EVERY_HOURS, 'CHALLENGE': challenge,
            'CHIP': _chip_word(chip), 'REMOTE': _remote_for(mdm._one(db, r['USER'], r['ID']))}


def _chip_word(chip):
    if not chip:
        return 'none'
    if not chip['OK']:
        return 'unproven'
    return 'locked' if chip['LOCKED'] and chip['BOOT'] == 'verified' else 'unlocked'


def authenticate(did, secret, db=None):
    """The device record of a phone that proves itself with its secret, or Fail."""
    db = db or connect()
    did = str(did or '')
    r = db.execute('SELECT cred FROM app_devices WHERE device_id = ?', (did,)).fetchone() if re.fullmatch(r'[0-9a-f]{16}', did) else None
    if not r or not hmac.compare_digest(hashlib.sha256(str(secret or '').encode()).hexdigest(), r[0]):
        time.sleep(1)
        raise Fail(sec.E_FORBIDEN, 'this phone is not enrolled here (or was removed): enroll it again')
    rows = mdm._rows(db, 'WHERE id = ?', (did,))
    if not rows or rows[0]['state'] == 'retired' or rows[0]['provider'] != 'app':
        with db:
            db.execute('DELETE FROM app_devices WHERE device_id = ?', (did,))
        raise Fail(sec.E_FORBIDEN, 'this phone was retired or removed in the security dashboard: enroll it again')
    return rows[0]


def _sighted(did, ip):
    """A phone on the watch list checked in (hcp_mdm_watch); never in the check-in's way."""
    try:
        import hcp_mdm_watch
        hcp_mdm_watch.sighting(did, 'app', ip)
    except Exception:
        pass


def check(did, secret, info, ip=''):
    """A check-in from the app: {CHECKED, COMPLIANCE, FAILS}. A phone whose record was retired or
    deleted is told so, and the app forgets the server."""
    db = connect()
    did = str(did or '')
    if re.fullmatch(r'[0-9a-f]{16}', did):
        last = _last_orders(did, secret)
        if last:
            return last
    rows = [authenticate(did, secret, db)]
    _sighted(did, ip)
    r = db.execute('SELECT user, cred, challenge, prev_challenge, boot_key FROM app_devices WHERE device_id = ?', (did,)).fetchone()
    now = int(time.time())
    chip = _chip(info, [r[2], r[3]])
    challenge = secrets.token_hex(16)
    boot_key = r[4]
    with db:
        if chip and chip['OK']:
            if boot_key and chip['BOOT_KEY'] != boot_key:
                mdm._event(db, rows[0]['user'], rows[0], 'rooted', 'its system is now signed with a different key than before, '
                           'as its security chip says: it was reinstalled or replaced')
            boot_key = chip['BOOT_KEY']
        # the challenge before stays good once, in case this answer never reaches the phone
        db.execute('UPDATE app_devices SET last_seen = ?, last_ip = ?, version = ?, challenge = ?, prev_challenge = ?, boot_key = ? '
                   'WHERE device_id = ?', (now, mdm._text(ip, 64), mdm._text(info.get('app_version'), 20), challenge, r[2], boot_key, did))
    owner = info.get('owner') is True and rows[0]['ownership'] != 'byod'
    if owner and isinstance(info.get('apps'), list):
        _store_apps(db, rows[0], info['apps'])
    if owner and isinstance(info.get('health'), dict):
        _store_health(db, rows[0], info['health'])
    if owner:
        _store_logs(db, rows[0], info.get('seclog'), info.get('netlog'))
    elif not owner:
        # no longer managed (or personal): its list is not kept
        with db:
            db.execute('DELETE FROM apps WHERE device = ?', (did,))
    with db:
        if 'remote_ready' in info:
            db.execute('UPDATE app_devices SET remote_ready = ? WHERE device_id = ?', ('yes' if info['remote_ready'] is True else 'no', did))
        was = db.execute('SELECT owner FROM app_devices WHERE device_id = ?', (did,)).fetchone()[0]
        db.execute('UPDATE app_devices SET owner = ? WHERE device_id = ?', ('yes' if owner else '', did))
        if owner != (was == 'yes'):
            mdm._event(db, rows[0]['user'], rows[0], 'changed', 'the Hestia app is now the phone\'s device owner: it keeps the phone '
                       'to the policy and can lock, restart or erase it' if owner else 'the Hestia app is no longer the phone\'s device owner')
    _fill(db, rows[0], info, ip, chip, proven_before=bool(r[4]))
    did = mdm._settle(db, did)
    mdm.check_all(tell=False)
    dev = mdm._rows(db, 'WHERE id = ?', (did,))[0]
    word, fails, unknown, ends = mdm._judge(dev, mdm._posture(db, dev), mdm.policy(db), now)
    return {'CHECKED': now, 'STATE': dev['state'], 'COMPLIANCE': word, 'GRACE_ENDS': ends,
            'FAILS': [{'WHAT': f['WHAT'], 'FIX': f.get('FIX', '')} for f in fails], 'EVERY_HOURS': EVERY_HOURS,
            'CHALLENGE': challenge, 'CHIP': _chip_word(chip), 'CHIP_WHY': (chip or {}).get('WHY', ''), 'REMOTE': _remote_for(dev),
            # the app the server hands out, so that the app on the phone can offer it
            'APP_SHA': app_sha(), 'APP_VERSION': app_version(),
            **({'POLICY': _policy_for(db, dev), 'COMMANDS': _orders(db, did),
                'TRACK_EVERY': _track_every(db, did) if dev['ownership'] != 'byod' else 0} if owner else {})}


def _last_orders(did, secret):
    """A phone retired while an order to erase it was waiting still gets that order."""
    db = connect()
    r = db.execute('SELECT cred FROM app_devices WHERE device_id = ?', (did,)).fetchone()
    if not r or not hmac.compare_digest(hashlib.sha256(str(secret or '').encode()).hexdigest(), r[0]):
        return None
    if not db.execute("SELECT 1 FROM app_commands WHERE device_id = ? AND what = 'wipe' AND sent = 0", (did,)).fetchone():
        return None
    out = [o for o in _orders(db, did) if o['DO'] == 'wipe'][:1]
    return {'CHECKED': int(time.time()), 'COMPLIANCE': 'unknown', 'FAILS': [], 'REMOTE': 'no', 'COMMANDS': out}


def _remote_for(dev):
    """yes when the phone should keep its remote access link open."""
    rm = mdm._mod('hcp_mdm_remote')
    return 'yes' if rm and rm.on() and dev['ownership'] in rm.OWNERSHIPS and dev['state'] == 'active' else 'no'


def gone(did):
    """The phone's link to the app ends (it was retired, deleted or taken out)."""
    db = connect()
    with db:
        db.execute('DELETE FROM app_devices WHERE device_id = ?', (str(did or ''),))
        db.execute('DELETE FROM track WHERE device = ?', (str(did or ''),))
        db.execute('DELETE FROM places WHERE device = ?', (str(did or ''),))


def serve(body, ip=''):
    """One request from the app, as JSON in and out."""
    if len(body) > MAX_BODY:
        raise Fail(sec.E_INVALID, 'too long')
    req, info = _info(body)
    action = req.get('action')
    if action == 'enroll':
        return enroll(str(req.get('code', ''))[:20], info, ip)
    if action == 'check':
        return check(req.get('id'), req.get('secret'), info, ip)
    if action == 'done':
        return done(req.get('id'), req.get('secret'), req.get('applied'), req.get('results'))
    if action == 'place':
        return place(req.get('id'), req.get('secret'), req.get('places'))
    if action == 'apk':
        return _apk_for(req.get('id'), req.get('secret'), req.get('sha'))
    if action == 'result':
        return _result(req.get('id'), req.get('secret'), req.get('order'), req.get('ok'), req.get('said'))
    raise Fail(sec.E_INVALID, 'unknown action')


class Provider:
    """The app only reports: it can't reach into the phone."""
    name = 'app'

    def _no(self, *a):
        raise Fail(sec.E_INVALID, 'the Hestia app only reports: it can not lock, erase or change the phone. '
                   'Mark it lost to take its access away, or put it under Android management')
    push_policy = sync = _no

    def lock(self, dev):
        order(dev, 'lock')

    def wipe(self, dev):
        order(dev, 'wipe')

    def restart(self, dev):
        order(dev, 'restart')

    def update(self, dev):
        order(dev, 'update')

    def locate(self, dev, actor=''):
        order(dev, 'locate', actor)

    def track(self, dev, every, actor=''):
        return track(dev, every, actor)

    def watch(self, dev, minutes, actor=''):
        return watch(dev, minutes, actor)

    def install(self, dev, sha, actor=''):
        return install(dev, sha, actor)

    def remove(self, dev, package, actor=''):
        return remove(dev, package, actor)

    def unmanage(self, dev):
        gone(dev['id'])
        db = mdm.connect()
        with db:
            mdm._set(db, dev['id'], provider='', provider_id='')
            mdm._put(db, dev['id'], 'auto_check', 'no', 'reported', 'the Hestia app was told to stop')

    def rules(self, dev):
        return rules(dev)
