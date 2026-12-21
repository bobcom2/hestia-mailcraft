"""US metro and micro areas (Core-Based Statistical Areas, CBSA) of attacking addresses.

The US Census Bureau draws the CBSAs (a city and the counties that commute into it, e.g.
"Dallas-Fort Worth-Arlington, TX"). Its cartographic boundary file is fetched once a year into
the security state folder and kept there as a small json of polygons; an address is placed with
the latitude and longitude CrowdSec's GeoLite2-City gives it. Only US addresses whose GeoIP
position is precise enough (a city, not "somewhere in the US") get one. When the GeoIP record also
has a ZIP code and HUD's ZIP crosswalk is here (hcp_zipmetro), the ZIP decides: the area holding
most of its homes, which is exact where a point near an area's edge is not.
Answers are kept in table `metro` of the security history, so each address is looked up once.
"""
import io
import json
import os
import struct
import time
import urllib.request
import zipfile

import hcp_security as sec

CBSA_JSON = os.path.join(sec.STATE, 'cbsa.json')
CBSA_STATE = os.path.join(sec.STATE, 'cbsa-state.json')
URL = 'https://www2.census.gov/geo/tiger/GENZ{year}/shp/cb_{year}_us_cbsa_500k.zip'
REFRESH = 180 * 86400      # look for a newer vintage this often
RETRY = 6 * 3600           # after a failed download
MAX_ACCURACY = 100         # km: a GeoIP position vaguer than this is not placed in a metro area
ZIP_MAJORITY = 0.5         # a ZIP decides when one part (an area, or outside all) holds this share
KEEP = 90 * 86400          # an address's answer is asked again after this long
KINDS = {'M1': 'Metro', 'M2': 'Micro'}

_AREAS = None


# ------------------------------------------------------------------ the Census file

def _dbf(raw):
    """The rows of a dBase table as dicts of strings."""
    count, head, size = struct.unpack('<IHH', raw[4:12])
    fields, at = [], 32
    while raw[at] != 0x0d:
        name = raw[at:at + 11].split(b'\0', 1)[0].decode('ascii')
        fields.append((name, raw[at + 16]))
        at += 32
    rows = []
    for i in range(count):
        rec, pos, row = raw[head + i * size:head + (i + 1) * size], 1, {}
        for name, length in fields:
            row[name] = rec[pos:pos + length].decode('utf-8', 'replace').strip()
            pos += length
        rows.append(row)
    return rows


def _shp(raw):
    """The polygons of a shapefile: per record, its bounding box and its rings of (lon, lat)."""
    out, at = [], 100
    while at + 8 <= len(raw):
        length = struct.unpack('>I', raw[at + 4:at + 8])[0] * 2
        rec = raw[at + 8:at + 8 + length]
        at += 8 + length
        kind = struct.unpack('<i', rec[:4])[0]
        if kind not in (5, 15, 25):
            out.append(None)
            continue
        box = struct.unpack('<4d', rec[4:36])
        parts, points = struct.unpack('<2i', rec[36:44])
        starts = list(struct.unpack('<%di' % parts, rec[44:44 + 4 * parts])) + [points]
        xy = struct.unpack('<%dd' % (2 * points), rec[44 + 4 * parts:44 + 4 * parts + 16 * points])
        rings = [[(round(xy[2 * j], 5), round(xy[2 * j + 1], 5)) for j in range(starts[k], starts[k + 1])]
                 for k in range(parts)]
        out.append((box, rings))
    return out


def parse(zipped):
    """The CBSAs of the Census zip: [{CODE, NAME, KIND, BOX, RINGS}]."""
    with zipfile.ZipFile(io.BytesIO(zipped)) as z:
        names = z.namelist()
        shp = z.read(next(n for n in names if n.endswith('.shp')))
        dbf = z.read(next(n for n in names if n.endswith('.dbf')))
    areas = []
    for row, shape in zip(_dbf(dbf), _shp(shp)):
        if not shape:
            continue
        areas.append({'CODE': row.get('CBSAFP') or row.get('GEOID') or '', 'NAME': row.get('NAME') or '',
                      'KIND': KINDS.get(row.get('LSAD') or '', row.get('LSAD') or ''),
                      'BOX': [round(v, 5) for v in shape[0]], 'RINGS': shape[1]})
    if len(areas) < 500:
        raise ValueError('only %d areas in the file' % len(areas))
    return areas


def _state():
    try:
        with open(CBSA_STATE, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(path, data, mode=0o644):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, separators=(',', ':'))
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def update(force=False):
    """Fetch the newest boundary file when there is none yet or it is old. Returns a line saying
    what happened, or '' when nothing was due."""
    st, now = _state(), int(time.time())
    have = os.path.exists(CBSA_JSON)
    if not force:
        if have and now - int(st.get('checked') or 0) < REFRESH:
            return ''
        if now - int(st.get('failed') or 0) < RETRY:
            return ''
    os.makedirs(sec.STATE, mode=0o700, exist_ok=True)
    this = time.gmtime(now).tm_year
    errors = []
    for year in range(this, this - 4, -1):
        if have and not force and year <= int(st.get('year') or 0):
            st['checked'] = now
            _save(CBSA_STATE, st)
            return ''
        try:
            req = urllib.request.Request(URL.format(year=year), headers={'User-Agent': 'HestiaCP-kit'})
            with urllib.request.urlopen(req, timeout=120) as r:
                zipped = r.read(60 * 1024 * 1024)
            areas = parse(zipped)
        except Exception as e:  # 404 for a vintage not out yet, a broken download
            errors.append('%d: %s' % (year, str(e)[:80]))
            continue
        _save(CBSA_JSON, {'YEAR': year, 'AREAS': areas})
        _save(CBSA_STATE, {'year': year, 'checked': now, 'areas': len(areas)})
        try:
            db = sec.connect()
            with db:
                _table(db)
                db.execute('DELETE FROM metro')   # the boundaries changed: place everyone again
        except Exception:
            pass
        global _AREAS
        _AREAS = None
        return 'CBSA boundaries %d: %d areas' % (year, len(areas))
    st['failed'] = now
    st['error'] = '; '.join(errors)[:400]
    _save(CBSA_STATE, st)
    return 'CBSA boundaries could not be fetched: %s' % st['error']


# ------------------------------------------------------------------ placing an address

def _areas():
    global _AREAS
    if _AREAS is None:
        try:
            with open(CBSA_JSON, encoding='utf-8') as f:
                _AREAS = json.load(f).get('AREAS') or []
        except (OSError, ValueError):
            _AREAS = []
    return _AREAS


def _inside(lon, lat, rings):
    """Even-odd over all rings, so holes (and islands in them) come out right."""
    hit = False
    for ring in rings:
        j = len(ring) - 1
        for i in range(len(ring)):
            xi, yi = ring[i]
            xj, yj = ring[j]
            if (yi > lat) != (yj > lat) and lon < (xj - xi) * (lat - yi) / (yj - yi) + xi:
                hit = not hit
            j = i
    return hit


def area_at(lat, lon):
    """The CBSA a point lies in: {CODE, NAME, KIND} or None."""
    for a in _areas():
        x0, y0, x1, y1 = a['BOX']
        if x0 <= lon <= x1 and y0 <= lat <= y1 and _inside(lon, lat, a['RINGS']):
            return {'CODE': a['CODE'], 'NAME': a['NAME'], 'KIND': a['KIND']}
    return None


def _point(ip):
    """(lat, lon) of a US address from GeoLite2-City when it is precise enough, else None."""
    w = _where(ip)
    return w[:2] if w else None


def _where(ip):
    """(lat, lon, zip) of a US address from GeoLite2-City when it is precise enough, else None;
    zip is '' when the record has none."""
    city = sec._geo('GeoLite2-City.mmdb')
    if not city:
        return None
    try:
        rec = city.get(ip) or {}
        if str((rec.get('country') or {}).get('iso_code') or '') != 'US':
            return None
        loc = rec.get('location') or {}
        acc = loc.get('accuracy_radius')
        if not isinstance(acc, int) or isinstance(acc, bool) or acc > MAX_ACCURACY:
            return None
        num = lambda v: struct.unpack('>d' if len(v) == 8 else '>f', v)[0] if isinstance(v, bytes) and len(v) in (4, 8) else v
        lat, lon = num(loc.get('latitude')), num(loc.get('longitude'))
        if isinstance(lat, bool) or isinstance(lon, bool) or not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
            return None
        zip_code = str((rec.get('postal') or {}).get('code') or '').strip()[:5]
        return float(lat), float(lon), zip_code if zip_code.isdigit() and len(zip_code) == 5 else ''
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, struct.error):
        return None


_CODES = [None, None]       # (the _areas list it was made from, {code: area})


def _by_code():
    areas = _areas()
    if _CODES[0] is not areas:
        _CODES[:] = [areas, {a['CODE']: a for a in areas}]
    return _CODES[1]


def place(ip):
    """The CBSA of an address: {CODE, NAME, KIND} or None. By its ZIP code when HUD's crosswalk
    gives one part of that ZIP a majority of its homes (None when that part is outside every
    area), else by its point."""
    w = _where(ip)
    if not w:
        return None
    lat, lon, zip_code = w
    if zip_code:
        try:
            import hcp_zipmetro
            hit = hcp_zipmetro.area_of(zip_code)
        except Exception:
            hit = None
        if hit and hit[1] >= ZIP_MAJORITY:
            if not hit[0]:
                return None        # most of the ZIP is outside every metro and micro area
            a = _by_code().get(hit[0])
            if a:                  # (a code the boundaries here don't have yet: use the point)
                return {'CODE': a['CODE'], 'NAME': a['NAME'], 'KIND': a['KIND']}
    return area_at(lat, lon)


def _table(db):
    db.execute('CREATE TABLE IF NOT EXISTS metro (ip TEXT PRIMARY KEY, code TEXT, name TEXT, kind TEXT, ts INTEGER)')


def lookup(ips, db=None):
    """{ip: {CODE, NAME, KIND}} for the addresses that lie in a CBSA (others are left out).
    Uses and fills table `metro`; an address is placed again after KEEP or new boundaries."""
    ips = [ip for ip in set(ips) if ip]
    if not ips:
        return {}
    db = db or sec.connect()
    out, now = {}, int(time.time())
    try:
        _table(db)
        known = {}
        for i in range(0, len(ips), 500):
            part = ips[i:i + 500]
            for ip, code, name, kind, ts in db.execute(
                    'SELECT ip, code, name, kind, ts FROM metro WHERE ip IN (%s)' % ','.join('?' * len(part)), part):
                known[ip] = (code, name, kind, ts)
    except Exception:
        known = {}
    fresh = []
    for ip in ips:
        k = known.get(ip)
        if k and now - (k[3] or 0) < KEEP:
            if k[0]:
                out[ip] = {'CODE': k[0], 'NAME': k[1], 'KIND': k[2]}
            continue
        if not _areas():
            continue   # no boundaries yet: ask again once there are
        a = place(ip)
        if a:
            out[ip] = a
        fresh.append((ip, a['CODE'] if a else '', a['NAME'] if a else '', a['KIND'] if a else '', now))
    if fresh:
        try:
            with db:
                db.executemany('INSERT OR REPLACE INTO metro (ip, code, name, kind, ts) VALUES (?,?,?,?,?)', fresh)
        except Exception:
            pass
    return out


def status():
    st = _state()
    out = {'YEAR': st.get('year') or 0, 'AREAS': st.get('areas') or 0, 'CHECKED': st.get('checked') or 0,
           'ERROR': st.get('error') or '' if not os.path.exists(CBSA_JSON) else ''}
    try:
        import hcp_zipmetro
        out['ZIP'] = hcp_zipmetro.status()
    except Exception:
        out['ZIP'] = {}
    return out


# ------------------------------------------------------------------ the map (BezearOps "US map")
#
# The Census Bureau's own national metro area map: Albers equal-area, the lower 48 with Alaska,
# Hawaii and Puerto Rico moved into the corner below (the layout of d3's geoAlbersUsaPr). Drawn
# once from the boundary files into a box of W x H and kept as svg paths in CBSA_MAP.

STATES_JSON = os.path.join(sec.STATE, 'cbsa-states.json')
CBSA_MAP = os.path.join(sec.STATE, 'cbsa-map.json')
STATES_URL = 'https://www2.census.gov/geo/tiger/GENZ{year}/shp/cb_{year}_us_state_20m.zip'
MAP_W, MAP_H = 960, 500
MAP_VERSION = 1
_K = 1070
TOLERANCE = 0.3            # px: corners closer than this to the line are dropped


def _conic(rotate, center, parallels, scale, translate):
    import math
    r = math.radians
    y0, y1 = r(parallels[0]), r(parallels[1])
    sy0 = math.sin(y0)
    n = (sy0 + math.sin(y1)) / 2
    c = 1 + sy0 * (2 * n - sy0)
    r0 = math.sqrt(c) / n

    def raw(lam, phi):
        rho = math.sqrt(max(0.0, c - 2 * n * math.sin(phi))) / n
        lam *= n
        return rho * math.sin(lam), r0 - rho * math.cos(lam)
    cx, cy = raw(r(center[0]), r(center[1]))
    dx, dy = translate[0] - cx * scale, translate[1] + cy * scale

    def project(lon, lat):
        lam = lon + rotate
        lam = (lam + 180) % 360 - 180
        x, y = raw(r(lam), r(lat))
        return dx + x * scale, dy - y * scale
    return project


_TX, _TY = MAP_W / 2, MAP_H / 2
PROJECT = {
    '': _conic(96, (-0.6, 38.7), (29.5, 45.5), _K, (_TX, _TY)),
    'AK': _conic(154, (-2, 58.5), (55, 65), 0.35 * _K, (_TX - 0.307 * _K, _TY + 0.201 * _K)),
    'HI': _conic(157, (-3, 19.9), (8, 18), _K, (_TX - 0.205 * _K, _TY + 0.212 * _K)),
    'PR': _conic(66, (0, 18), (8, 18), _K, (_TX + 0.350 * _K, _TY + 0.224 * _K)),
}
NOT_DRAWN = ('AS', 'GU', 'MP', 'VI', 'UM')


def _which(name_or_state):
    """The inset of an area: by the state(s) in a CBSA name ("Anchorage, AK"), or a state code."""
    st = name_or_state.rsplit(', ', 1)[-1].split('-')[0] if ', ' in name_or_state else name_or_state
    return st if st in ('AK', 'HI', 'PR') else ''


def _simplify(pts, tol):
    """Douglas-Peucker, without recursion."""
    if len(pts) < 4:
        return pts
    keep = [False] * len(pts)
    keep[0] = keep[-1] = True
    stack = [(0, len(pts) - 1)]
    t2 = tol * tol
    while stack:
        a, b = stack.pop()
        ax, ay = pts[a]
        bx, by = pts[b]
        dx, dy = bx - ax, by - ay
        dd = dx * dx + dy * dy
        best, at = -1.0, -1
        for i in range(a + 1, b):
            px, py = pts[i]
            if dd:
                t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / dd))
                qx, qy = ax + t * dx - px, ay + t * dy - py
            else:
                qx, qy = ax - px, ay - py
            d = qx * qx + qy * qy
            if d > best:
                best, at = d, i
        if best > t2:
            keep[at] = True
            stack += [(a, at), (at, b)]
    return [p for p, k in zip(pts, keep) if k]


def _path(rings, project, box=None):
    out = []
    for ring in rings:
        pts = [project(lon, lat) for lon, lat in ring]
        xs, ys = [p[0] for p in pts], [p[1] for p in pts]
        if max(xs) - min(xs) < 0.6 and max(ys) - min(ys) < 0.6:
            continue   # an islet smaller than a pixel
        if box is not None:
            box[0], box[1] = min(box[0], min(xs)), min(box[1], min(ys))
            box[2], box[3] = max(box[2], max(xs)), max(box[3], max(ys))
        pts = _simplify(pts, TOLERANCE)
        if len(pts) < 3:
            continue
        out.append('M' + 'L'.join('%.1f %.1f' % p for p in pts) + 'Z')
    return ''.join(out)


def _fetch_states(year):
    req = urllib.request.Request(STATES_URL.format(year=year), headers={'User-Agent': 'HestiaCP-kit'})
    with urllib.request.urlopen(req, timeout=120) as r:
        zipped = r.read(30 * 1024 * 1024)
    with zipfile.ZipFile(io.BytesIO(zipped)) as z:
        names = z.namelist()
        shp = z.read(next(n for n in names if n.endswith('.shp')))
        dbf = z.read(next(n for n in names if n.endswith('.dbf')))
    states = [{'CODE': row.get('STUSPS') or '', 'NAME': row.get('NAME') or '', 'RINGS': shape[1]}
              for row, shape in zip(_dbf(dbf), _shp(shp)) if shape]
    if len(states) < 50:
        raise ValueError('only %d states in the file' % len(states))
    return states


def build_map(force=False):
    """CBSA_MAP from the boundary files (fetching the states' outline the first time). Returns
    the map, or None when the CBSA boundaries are not there yet."""
    if not force and os.path.exists(CBSA_JSON):
        try:
            with open(CBSA_MAP, encoding='utf-8') as f:
                m = json.load(f)
            if m.get('YEAR') == int(_state().get('year') or -1) and m.get('VERSION') == MAP_VERSION:
                return m
        except (OSError, ValueError):
            pass
    try:
        with open(CBSA_JSON, encoding='utf-8') as f:
            src = json.load(f)
    except (OSError, ValueError):
        return None
    year = int(src.get('YEAR') or 0)
    try:
        with open(STATES_JSON, encoding='utf-8') as f:
            states = json.load(f)
        if states.get('YEAR') != year:
            raise ValueError('older')
        states = states['STATES']
    except (OSError, ValueError, KeyError):
        states = None
        for y in (year, year - 1, year - 2):
            try:
                states = _fetch_states(y)
                break
            except Exception:
                continue
        if states:
            _save(STATES_JSON, {'YEAR': year, 'STATES': states})
    areas = []
    for a in src.get('AREAS') or []:
        project = PROJECT[_which(a['NAME'])]
        box = [1e9, 1e9, -1e9, -1e9]
        d = _path(a['RINGS'], project, box)
        if not d:
            continue
        # where a label or an arc goes: the projected point of the area's middle, inside the box
        x0, y0, x1, y1 = a['BOX']
        cx, cy = project((x0 + x1) / 2, (y0 + y1) / 2)
        areas.append({'CODE': a['CODE'], 'NAME': a['NAME'], 'KIND': a['KIND'], 'D': d,
                      'X': round(min(max(cx, box[0]), box[2]), 1), 'Y': round(min(max(cy, box[1]), box[3]), 1)})
    nation, lines = [], []
    for s in states or []:
        if s['CODE'] in NOT_DRAWN:
            continue
        d = _path(s['RINGS'], PROJECT[_which(s['CODE'])])
        if d:
            nation.append({'CODE': s['CODE'], 'NAME': s['NAME'], 'D': d})
    m = {'VERSION': MAP_VERSION, 'YEAR': year, 'W': MAP_W, 'H': MAP_H, 'AREAS': areas, 'STATES': nation,
         # the frames the Census map draws around its insets
         'INSETS': [[round(v, 1) for v in r] for r in (
             (_TX - 0.455 * _K, _TY + 0.120 * _K, 0.215 * _K, 0.114 * _K),
             (_TX - 0.238 * _K, _TY + 0.166 * _K, 0.090 * _K, 0.068 * _K),
             (_TX + 0.320 * _K, _TY + 0.204 * _K, 0.060 * _K, 0.040 * _K))]}
    _save(CBSA_MAP, m)
    return m


def project_point(lat, lon, state=''):
    """A latitude and longitude in the map's box (lower 48 unless STATE is AK, HI or PR)."""
    x, y = PROJECT[_which(state)](lon, lat)
    return round(x, 1), round(y, 1)


# ------------------------------------------------------------------ the same areas for Google Maps

CBSA_GEO = os.path.join(sec.STATE, 'cbsa-geo.json')
GEO_VERSION = 2
GEO_TOLERANCE = 0.008      # degrees (about 800 m): corners closer than this to the line are dropped


def build_geo(force=False):
    """The metro and micro areas in latitude and longitude (rings simplified), for a map that does
    its own projection (Google Maps). Built once per Census vintage; None before the boundaries
    are fetched."""
    year = int(_state().get('year') or -1)
    if not force:
        try:
            with open(CBSA_GEO, encoding='utf-8') as f:
                g = json.load(f)
            if g.get('YEAR') == year and g.get('VERSION') == GEO_VERSION:
                return g
        except (OSError, ValueError):
            pass
    areas = _areas()
    if not areas:
        return None
    out = []
    for a in areas:
        rings = []
        for ring in a.get('RINGS') or []:
            r = _simplify(ring, GEO_TOLERANCE)
            if len(r) >= 4:
                rings.append([[round(x, 3), round(y, 3)] for x, y in r])
        if rings:
            b = a.get('BOX') or [0, 0, 0, 0]
            out.append({'CODE': a['CODE'], 'NAME': a['NAME'], 'KIND': a['KIND'], 'BOX': [round(v, 3) for v in b], 'RINGS': rings})
    g = {'YEAR': year, 'VERSION': GEO_VERSION, 'AREAS': out}
    _save(CBSA_GEO, g)
    return g
