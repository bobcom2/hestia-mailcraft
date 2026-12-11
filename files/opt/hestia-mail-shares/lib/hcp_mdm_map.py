"""The street map under the devices (v-list-mdm-map-tile). The map's pictures come from
OpenStreetMap; this server fetches each one once and keeps it, so a browser looking at the map
asks nothing of any other site. Only the squares around a device that has a place are handed out.
When OpenStreetMap can't be reached, a square is drawn from the map kept on disk (hcp_mdm_offline)."""
import math
import os
import time
import urllib.request

import hcp_mdm as mdm

DIR = os.path.join(mdm.STATE, 'tiles')
SOURCE = 'https://tile.openstreetmap.org/%d/%d/%d.png'
AGENT = 'HestiaDeviceMap/1.0 (self-hosted device inventory; keeps every tile it fetches)'
MIN_ZOOM, MAX_ZOOM = 3, 18
AROUND = 4                   # squares each way around the devices that may be asked for
KEEP_DAYS = 30
DAY_MAX = 3000               # new squares fetched in a day, at most
PNG = b'\x89PNG\r\n\x1a\n'


def square(lat, lon, z):
    """The map square (x, y) a place falls in at zoom Z."""
    n = 2 ** z
    lat = max(-85.0511, min(85.0511, lat))
    x = int((lon + 180.0) / 360.0 * n)
    y = int((1.0 - math.asinh(math.tan(math.radians(lat))) / math.pi) / 2.0 * n)
    return max(0, min(n - 1, x)), max(0, min(n - 1, y))


def places(user=None):
    """Where the devices are, as far as that is known: [(lat, lon)]."""
    db = mdm.connect()
    rows = mdm._rows(db, "WHERE state != 'retired'" + (' AND user = ?' if user else ''), (mdm._user(user),) if user else ())
    out = []
    for dev in rows:
        w = mdm.where(dev)
        if w:
            out.append((w['LAT'], w['LON']))
    return out


def allowed(z, x, y, user=None):
    pts = places(user)
    if not pts:
        return False
    sq = [square(lat, lon, z) for lat, lon in pts]
    xs, ys = [s[0] for s in sq], [s[1] for s in sq]
    return min(xs) - AROUND <= x <= max(xs) + AROUND and min(ys) - AROUND <= y <= max(ys) + AROUND


def _count():
    """How many squares were fetched today, counted up by one."""
    path = os.path.join(DIR, 'fetched-' + time.strftime('%Y%m%d'))
    try:
        with open(path) as f:
            n = int(f.read().strip() or 0)
    except (OSError, ValueError):
        n = 0
        for old in os.listdir(DIR):
            if old.startswith('fetched-'):
                os.remove(os.path.join(DIR, old))
    with open(path, 'w') as f:
        f.write(str(n + 1))
    return n + 1


def tile(z, x, y, user=None):
    """One square of the map as PNG bytes."""
    try:
        z, x, y = int(z), int(x), int(y)
    except (TypeError, ValueError):
        raise mdm.Fail(mdm.sec.E_ARGS, 'usage: v-list-mdm-map-tile Z X Y [USER|all]')
    if not (MIN_ZOOM <= z <= MAX_ZOOM and 0 <= x < 2 ** z and 0 <= y < 2 ** z):
        raise mdm.Fail(mdm.sec.E_INVALID, 'no such map square')
    if not allowed(z, x, y, user):
        raise mdm.Fail(mdm.sec.E_FORBIDEN, 'that part of the map has no device in it')
    path = os.path.join(DIR, str(z), str(x), '%d.png' % y)
    try:
        if time.time() - os.path.getmtime(path) < KEEP_DAYS * 86400:
            with open(path, 'rb') as f:
                return f.read()
    except OSError:
        pass
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    old = None
    try:
        with open(path, 'rb') as f:
            old = f.read()
    except OSError:
        pass
    try:
        if _down():
            raise OSError('OpenStreetMap was not reachable a moment ago')
        if _count() > DAY_MAX:
            raise OSError('enough for today')
        req = urllib.request.Request(SOURCE % (z, x, y), headers={'User-Agent': AGENT})
        for again in (True, False):
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    data = r.read(2 * 1024 * 1024)
                break
            except OSError:
                # one more try: the first connection sometimes fails where only IPv4 has a route
                if not again:
                    raise
        if not data.startswith(PNG):
            raise OSError('not a picture')
    except Exception as e:
        if isinstance(e, OSError) and 'enough for today' not in str(e) and 'a moment ago' not in str(e):
            _down(True)
        if old:
            return old
        drawn = _offline(z, x, y)
        if drawn:
            try:
                os.makedirs(DIR, mode=0o700, exist_ok=True)
                with open(SERVED_FILE, 'w') as f:
                    f.write(str(int(time.time())))
            except OSError:
                pass
            return drawn
        raise mdm.Fail(mdm.sec.E_CONNECT, 'the map square could not be fetched: %s' % str(e)[:120])
    work = path + '.new'
    with open(os.open(work, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
        f.write(data)
    os.replace(work, path)
    return data


DOWN_FILE = os.path.join(DIR, 'down-until')
DOWN_FOR = 300                # after a failed fetch, squares come from the offline map this long


def _down(now_down=False):
    """Whether OpenStreetMap failed a moment ago (or note that it just did): squares then go
    straight to the offline map instead of each waiting for the connection to give up."""
    try:
        if now_down:
            os.makedirs(DIR, mode=0o700, exist_ok=True)
            with open(DOWN_FILE, 'w') as f:
                f.write(str(int(time.time()) + DOWN_FOR))
            return True
        with open(DOWN_FILE) as f:
            return int(f.read().strip() or 0) > time.time()
    except (OSError, ValueError):
        return False


SERVED_FILE = os.path.join(DIR, 'offline-served')
SERVED_FOR = 120              # the map counts as offline this long after an offline square went out


def state():
    """For the map's label: whether squares are coming from the offline map right now, and the
    date of that map."""
    now = time.time()
    try:
        with open(SERVED_FILE) as f:
            served = int(f.read().strip() or 0)
    except (OSError, ValueError):
        served = 0
    try:
        import hcp_mdm_offline as off
        made = int(os.path.getmtime(off.MAP)) if off.available() else 0
    except Exception:
        made = 0
    return {'OFFLINE': 'yes' if made and (_down() or now - served < SERVED_FOR) else 'no', 'MAP_MADE': made}


def _offline(z, x, y):
    try:
        import hcp_mdm_offline as off
        return off.render(z, x, y) if off.available() else None
    except Exception:
        return None


def clean():
    """Squares not fetched again for twice the keeping time are deleted."""
    gone = 0
    for root, _, files in os.walk(DIR):
        for name in files:
            p = os.path.join(root, name)
            try:
                if name.endswith('.png') and time.time() - os.path.getmtime(p) > 2 * KEEP_DAYS * 86400:
                    os.remove(p)
                    gone += 1
            except OSError:
                pass
    return gone
