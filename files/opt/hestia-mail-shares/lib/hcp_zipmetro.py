"""ZIP code -> US metro and micro areas, from HUD's USPS ZIP Code Crosswalk (the ZIP-CBSA file).

HUD counts, for every ZIP code, which share of its homes lies in each Census metro or micro area
(CBSA); the part outside every area has code 99999. When an address's GeoIP record carries a US
ZIP code, hcp_cbsa places it in the area holding most of that ZIP's homes: more exact than testing
the GeoIP point against the boundaries (the point is a ZIP's or a city's middle, and near an
area's edge it falls on the wrong side). Addresses with no ZIP, or a ZIP split with no area
holding half its homes, are still placed by the point.

HUD's API needs a free access token (huduser.gov: sign up, choose the USPS Crosswalk API, Create
New Token). It is kept in /usr/local/hestia/conf/hud.token, for root only; the vault locks it like
the kit's other *.token files. v-change-sys-hud-token sets it. Once a month the security history
asks HUD for one ZIP to learn its newest quarter and downloads the whole file only when that is
newer than the copy here (HUD publishes four a year).
"""
import gzip
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

import hcp_security as sec

TOKEN = os.path.join(sec.HESTIA, 'conf', 'hud.token')
ZIP_JSON = os.path.join(sec.STATE, 'zip-metro.json.gz')
ZIP_STATE = os.path.join(sec.STATE, 'zip-metro-state.json')
API = 'https://www.huduser.gov/hudapi/public/usps'
ZIP_CBSA = 3               # the API's crosswalk type for ZIP -> CBSA
PROBE = '22031'            # any ZIP: one row tells which quarter is the newest
CHECK = 30 * 86400         # ask HUD this often
RETRY = 6 * 3600           # after a failed check
MIN_SHARE = 0.005          # areas holding less of a ZIP's homes are dropped
MIN_ZIPS = 30000           # fewer is not the whole file
OUTSIDE = '99999'
AGENT = 'HestiaCP-kit'

_ZIPS = None
_ZIPS_MTIME = None


Fail = sec.Fail


# ------------------------------------------------------------------ the token

def _token():
    try:
        with open(TOKEN, encoding='utf-8') as f:
            t = f.read().strip()
        return t if _looks_like_token(t) else ''
    except OSError:
        return ''


def _looks_like_token(t):
    return bool(re.fullmatch(r'[A-Za-z0-9._~+/=-]{20,4096}', t or ''))


def set_token(path):
    """The token read from the file PATH (then deleted), or "none" to stop using one. A token is
    tried on HUD before it is kept."""
    if path == 'none':
        try:
            os.unlink(TOKEN)
        except OSError:
            pass
        return 'no HUD token: the ZIP file here is kept but no longer updated'
    try:
        with open(path, encoding='utf-8') as f:
            t = f.read().strip()
    except OSError:
        raise Fail(sec.E_NOTEXIST, 'no file %s' % path)
    if not _looks_like_token(t):
        raise Fail(sec.E_INVALID, 'that is not a HUD access token')
    try:
        year, quarter = _year_quarter(_get(PROBE, t))
    except RuntimeError as e:
        raise Fail(sec.E_INVALID, str(e))
    fd = os.open(TOKEN + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(t + '\n')
    os.replace(TOKEN + '.new', TOKEN)
    try:
        os.unlink(path)
    except OSError:
        pass
    _save_state(dict(_state(), failed=0, error=''))
    return 'HUD token saved; its newest ZIP file is Q%d %d' % (quarter, year)


# ------------------------------------------------------------------ HUD's API

def _get(query, token, timeout=60):
    """One call: {"year", "quarter", "results": [...]}. RuntimeError with a readable reason."""
    url = API + '?' + urllib.parse.urlencode({'type': ZIP_CBSA, 'query': query})
    req = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token,
                                               'Accept': 'application/json', 'User-Agent': AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read(300 * 1024 * 1024))
    except urllib.error.HTTPError as e:
        raise RuntimeError({401: 'HUD refused the token',
                            403: "the HUD account isn't signed up for the USPS Crosswalk API",
                            404: 'HUD has no data for that'}.get(e.code, 'HUD answered %d' % e.code)) from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise RuntimeError("couldn't reach HUD: %s" % str(e)[:120]) from None
    d = body.get('data') if isinstance(body, dict) else None
    if isinstance(d, list):
        d = d[0] if d else None
    if not isinstance(d, dict) or not isinstance(d.get('results'), list):
        raise RuntimeError("HUD's answer has no results")
    return d


def _year_quarter(d):
    try:
        year = int(str(d.get('year')).strip())
        quarter = int(re.sub(r'\D', '', str(d.get('quarter'))))
    except (TypeError, ValueError):
        raise RuntimeError("HUD's answer has no year or quarter") from None
    if not 1 <= quarter <= 4:
        raise RuntimeError("HUD's answer has quarter %r" % d.get('quarter'))
    return year, quarter


def build(rows, year, quarter):
    """{PERIOD, ZIPS: {zip: [[code or "", share], ...]}}: every area holding at least 0.5% of a
    ZIP's homes (all addresses for a ZIP with no homes), largest first; "" = outside every area."""
    parts = {}
    for r in rows:
        z = str(r.get('zip') or '').strip().zfill(5)
        code = str(r.get('geoid') or '').strip()
        if not re.fullmatch(r'\d{5}', z) or not re.fullmatch(r'\d{5}', code):
            continue
        try:
            res, tot = float(r.get('res_ratio') or 0), float(r.get('tot_ratio') or 0)
        except (TypeError, ValueError):
            continue
        parts.setdefault(z, []).append((code, res, tot))
    zips = {}
    for z, rs in parts.items():
        by_homes = sum(res for _, res, _ in rs) > 0
        shares = sorted(((c, round(res if by_homes else tot, 3)) for c, res, tot in rs
                         if (res if by_homes else tot) >= MIN_SHARE), key=lambda x: -x[1])
        zips[z] = [['' if c == OUTSIDE else c, s] for c, s in shares]
    if len(zips) < MIN_ZIPS:
        raise RuntimeError('only %d ZIPs: not the whole file' % len(zips))
    return {'PERIOD': '%d-Q%d' % (year, quarter), 'ZIPS': zips}


# ------------------------------------------------------------------ the copy here

def _state():
    try:
        with open(ZIP_STATE, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_state(st):
    os.makedirs(sec.STATE, mode=0o700, exist_ok=True)
    with open(ZIP_STATE + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(st, f, separators=(',', ':'))
    os.chmod(ZIP_STATE + '.tmp', 0o644)
    os.replace(ZIP_STATE + '.tmp', ZIP_STATE)


def _zips():
    """{zip: [[code, share], ...]}, read again when the file changes."""
    global _ZIPS, _ZIPS_MTIME
    try:
        mtime = os.path.getmtime(ZIP_JSON)
    except OSError:
        _ZIPS, _ZIPS_MTIME = {}, None
        return _ZIPS
    if _ZIPS is None or mtime != _ZIPS_MTIME:
        try:
            with gzip.open(ZIP_JSON, 'rt', encoding='utf-8') as f:
                _ZIPS = json.load(f).get('ZIPS') or {}
        except (OSError, ValueError, AttributeError):
            _ZIPS = {}
        _ZIPS_MTIME = mtime
    return _ZIPS


def area_of(zip_code):
    """(code, share) of the area holding most of a ZIP's homes; code "" when that is the part
    outside every area. None for a ZIP HUD doesn't list."""
    z = str(zip_code or '').strip()[:5]
    parts = _zips().get(z) if re.fullmatch(r'\d{5}', z) else None
    if not parts:
        return None
    code, share = parts[0]
    return code, share


def update(force=False):
    """Fetch HUD's newest quarter when it is newer than the copy here (or with FORCE). Returns a
    line saying what happened, or '' when nothing was due or there is no token."""
    token = _token()
    if not token:
        return ''
    st, now = _state(), int(time.time())
    have = st.get('period') if os.path.exists(ZIP_JSON) else ''
    if not force:
        if have and now - int(st.get('checked') or 0) < CHECK:
            return ''
        if now - int(st.get('failed') or 0) < RETRY:
            return ''
    try:
        year, quarter = _year_quarter(_get(PROBE, token))
        newest = '%d-Q%d' % (year, quarter)
        if have and newest <= have and not force:
            _save_state(dict(st, checked=now, failed=0, error=''))
            return ''
        d = _get('All', token, timeout=300)
        data = build(d['results'], *_year_quarter(d))
    except RuntimeError as e:
        _save_state(dict(st, failed=now, error=str(e)[:300]))
        return 'HUD ZIP file could not be fetched: %s' % e
    os.makedirs(sec.STATE, mode=0o700, exist_ok=True)
    raw = json.dumps(data, separators=(',', ':'), sort_keys=True).encode('utf-8')
    with gzip.GzipFile(ZIP_JSON + '.tmp', 'wb', mtime=0) as f:
        f.write(raw)
    os.chmod(ZIP_JSON + '.tmp', 0o644)
    os.replace(ZIP_JSON + '.tmp', ZIP_JSON)
    _save_state({'period': data['PERIOD'], 'zips': len(data['ZIPS']), 'checked': now, 'fetched': now,
                 'failed': 0, 'error': ''})
    try:
        db = sec.connect()
        with db:
            db.execute('CREATE TABLE IF NOT EXISTS metro (ip TEXT PRIMARY KEY, code TEXT, name TEXT, kind TEXT, ts INTEGER)')
            db.execute('DELETE FROM metro')   # new ZIP file: place everyone again
    except Exception:
        pass
    return 'HUD ZIP file %s: %d ZIPs' % (data['PERIOD'], len(data['ZIPS']))


def status():
    st = _state()
    return {'PERIOD': st.get('period') or '', 'ZIPS': st.get('zips') or 0, 'CHECKED': st.get('checked') or 0,
            'TOKEN': 'yes' if _token() else 'no', 'ERROR': st.get('error') or ''}
