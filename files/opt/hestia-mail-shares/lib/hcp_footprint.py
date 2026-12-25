"""Visitor footprints (v-change-sys-footprint): a layered, append-only record of who visits the
panel (and any website that asks for it), linked to the account once they sign in.

A visitor without a session is a `guest`: it gets a visitor id (UUIDv4) and a cookie `hcp_fp`
(HttpOnly, Secure, SameSite=Lax) that holds a cookie id signed by this server; the cookie id
points at the visitor id here. Layers, each adding to what is known:
  1. network  the address and what GeoLite2 (CrowdSec's copy) says of it: country, region, city,
              postcode, latitude/longitude, network (ASN); a hosting/VPN network; whether the
              address is in the security history; Cloudflare's country and TLS fingerprints
              (JA3/JA4) when Cloudflare sends them
  2. browser  the browser's fingerprint (hash of user agent, screen, languages, time zone,
              cores, memory, canvas and WebGL), its time zone and language, and the device
              (phone, tablet or computer, OS, model: client hints, an iPhone's screen, the chip)
  3. gps      coordinates the visitor agreed to share (navigator.geolocation), on pages that ask,
              with the address there (county address points, the US National Address Database or
              OpenStreetMap, Google Maps first when it has a key; a house only when the browser was sure;
              cached; GEOCODE=off stops it)
A visitor who comes back without the cookie is linked back to the same visitor id when the
browser's fingerprint, network (or city) and time zone match one seen in the last 90 days.
Risk notes on the visitor: time zone that doesn't fit the address's place, impossible travel,
hosting/VPN network, an address the security history knows.

On login the visitor is stitched to the account in one transaction: the visitor becomes the
account's (role of the account), the account's security profile gets the place, and a place,
network or travel the profile hasn't seen asks for a step up: a notification and an email to the
account (STEPUP=alert). The first login only sets the baseline.

The panel uses it through v-add-footprint-visit / -telemetry / -login (root, via sudo); websites
through the local service hestia-footprint.service (127.0.0.1:PORT) behind nginx
(v-add-web-footprint), with a token per website for the server-side calls.
"""
import base64
import bisect
import gc
import glob
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import hcp_security as sec

HESTIA = sec.HESTIA
STATE = '/var/lib/hestia-footprint'
DB = os.path.join(STATE, 'footprint.db')
SECRET = os.path.join(STATE, 'secret')
SITES = os.path.join(STATE, 'sites.json')
CONF = os.path.join(HESTIA, 'conf', 'footprint.conf')
PANEL_FLAG = os.path.join(HESTIA, 'data', 'footprint.panel')   # what the panel's PHP user may read
SERVICE = 'hestia-footprint.service'
UNIT_PATH = '/etc/systemd/system/' + SERVICE
JS_PATH = '/opt/hestia-mail-shares/web/js/custom_scripts/hcp-footprint.js'
COOKIE = 'hcp_fp'
COOKIE_DAYS = 400
DEFAULTS = {'ON': 'no', 'STEPUP': 'alert', 'GPC': 'honor', 'KEEP_DAYS': '180', 'PORT': '8792',
            'ALL_SITES': 'no', 'GEOCODE': 'on', 'PANEL_GPS': 'off', 'TRUST': 'on', 'TRUST_DAYS': '30',
            'TRUST_NEW_REGION': 'allow'}
# TRUST: trusted devices skip the second factor when the sign-in looks as usual (on or off);
# TRUST_DAYS: how long a device stays trusted; TRUST_NEW_REGION: allow or ask
# ALL_SITES: every website asks (v-add-web-footprint all); GEOCODE: on (address of GPS positions) or off;
# PANEL_GPS: require (the panel and the security dashboard open only once the browser shares its
# location, once per browser session) or off
RELINK_DAYS = 90             # a fingerprint seen this recently can bring a cookie-less visitor back
IP_EVERY = 3600              # a visitor's network layer is written again after this long (or a new address)
MAX_BODY = 16384
TRAVEL_KMH = 900             # faster than an airliner: impossible travel
TRAVEL_MIN_KM = 300
HOSTING = re.compile(r'amazon|aws|google|microsoft|azure|digitalocean|ovh|hetzner|linode|akamai|vultr|choopa|'
                     r'constant|m247|datacamp|leaseweb|contabo|oracle|alibaba|tencent|scaleway|hostinger|'
                     r'hosting|host|vpn|proxy|datacenter|data center|server|cloud|colo|nordvpn|mullvad|'
                     r'private internet|expressvpn|surfshark|cdn77|zenlayer|psychz|quadranet|tor\b', re.I)
UNIT = '''# HestiaCP kit (v-change-sys-footprint): visitor footprints for websites (v-add-web-footprint)
[Unit]
Description=HestiaCP visitor footprints (local service behind nginx)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_footprint.py serve
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/hestia-footprint /var/lib/hestia-security
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=256M

[Install]
WantedBy=multi-user.target
'''


class Fail(sec.Fail):
    pass


# ------------------------------------------------------------------ settings, secret, sites

def conf():
    c = dict(DEFAULTS)
    try:
        with open(CONF, encoding='utf-8') as f:
            for k, v in re.findall(r"^([A-Z_]+)='([^']*)'", f.read(), re.M):
                c[k] = v
    except OSError:
        pass
    return c


def write_conf(c):
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    tmp = CONF + '.new'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write('# v-change-sys-footprint\n' + ''.join("%s='%s'\n" % (k, c[k]) for k in DEFAULTS))
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONF)
    # the panel (PHP as hestiaweb, which cannot open conf/) only needs to know it is on
    if c['ON'] == 'yes':
        with open(PANEL_FLAG + '.new', 'w', encoding='utf-8') as f:
            f.write("ON='yes'\nGPC='%s'\nPANEL_GPS='%s'\nTRUST='%s'\nTRUST_DAYS='%s'\n"
                    % (c['GPC'], c.get('PANEL_GPS', 'off'), c.get('TRUST', 'on'), c.get('TRUST_DAYS', '30')))
        try:
            import grp
            os.chown(PANEL_FLAG + '.new', 0, grp.getgrnam('hestiaweb').gr_gid)
            os.chmod(PANEL_FLAG + '.new', 0o640)
        except (KeyError, OSError):
            os.chmod(PANEL_FLAG + '.new', 0o644)
        os.replace(PANEL_FLAG + '.new', PANEL_FLAG)
    else:
        try:
            os.remove(PANEL_FLAG)
        except OSError:
            pass


def _secret():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    try:
        with open(SECRET, 'rb') as f:
            key = f.read()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_bytes(32)
    with open(SECRET + '.new', 'wb') as f:
        f.write(key)
    os.chmod(SECRET + '.new', 0o600)
    os.replace(SECRET + '.new', SECRET)
    return key


def sign(cookie_id):
    mac = hmac.new(_secret(), cookie_id.encode(), hashlib.sha256).hexdigest()[:24]
    return '%s.%s' % (cookie_id, mac)


def unsign(value):
    """The cookie id of a cookie value this server made, else None."""
    m = re.fullmatch(r'([0-9a-f]{32})\.([0-9a-f]{24})', (value or '').strip())
    if not m:
        return None
    good = hmac.new(_secret(), m.group(1).encode(), hashlib.sha256).hexdigest()[:24]
    return m.group(1) if hmac.compare_digest(good, m.group(2)) else None


def sites():
    try:
        with open(SITES, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_sites(s):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(SITES + '.new', 'w', encoding='utf-8') as f:
        json.dump(s, f, indent=1)
    os.chmod(SITES + '.new', 0o600)
    os.replace(SITES + '.new', SITES)


def cookie_domain(site, host):
    """The name a website's cookie is set under. A browser keeps a cookie for one address, so a
    visitor of example.com came to shop.example.com without it. Where the account has more than
    one website under one name (example.com and shop.example.com, or shop. and blog. beside it),
    the cookie is set under that name, the shortest of them, and the browser brings it to all of
    them. HOST is the address the visitor used: a name that is not under it (an alias) keeps a
    cookie of its own, as does a website alone under its name. Returns the name, or ''. Websites
    under different names can't share one: no browser sends a cookie from one to the other."""
    s = sites()
    user = (s.get(site) or {}).get('USER')
    host = str(host or '').lower().split(':')[0]
    if not user or not re.fullmatch(r'[a-z0-9.-]{1,253}', host):
        return ''
    family = [d for d, e in s.items() if e.get('USER') == user and '.' in d]
    root = min((d for d in family if site == d or site.endswith('.' + d)), key=len, default='')
    if not root or not any(d != root and d.endswith('.' + root) for d in family):
        return ''
    return root if host == root or host.endswith('.' + root) else ''


def site_of_token(token):
    for domain, s in sites().items():
        if token and hmac.compare_digest(str(s.get('TOKEN') or ''), str(token)):
            return domain
    return None


# ------------------------------------------------------------------ the store

def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30, isolation_level=None)
    if new:
        os.chmod(DB, 0o600)
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript('''
    CREATE TABLE IF NOT EXISTS visitors (uuid TEXT PRIMARY KEY, created INTEGER, last_seen INTEGER, site TEXT,
        role TEXT DEFAULT 'guest', linked_user TEXT, merged_into TEXT, gpc INTEGER DEFAULT 0, risk TEXT DEFAULT '{}');
    CREATE TABLE IF NOT EXISTS cookies (cookie_id TEXT PRIMARY KEY, uuid TEXT, created INTEGER, last_seen INTEGER, site TEXT);
    CREATE INDEX IF NOT EXISTS cookies_uuid ON cookies (uuid);
    CREATE TABLE IF NOT EXISTS fingerprints (id INTEGER PRIMARY KEY, uuid TEXT, ts INTEGER, hash TEXT,
        client_hash TEXT, components TEXT);
    CREATE INDEX IF NOT EXISTS fp_hash ON fingerprints (hash);
    CREATE INDEX IF NOT EXISTS fp_uuid ON fingerprints (uuid);
    CREATE TABLE IF NOT EXISTS locations (id INTEGER PRIMARY KEY, uuid TEXT, ts INTEGER, tier TEXT, ip TEXT, data TEXT);
    CREATE INDEX IF NOT EXISTS loc_uuid ON locations (uuid, ts);
    CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, uuid TEXT, ts INTEGER, site TEXT, kind TEXT, ip TEXT,
        route TEXT, referrer TEXT, ua TEXT, ja3 TEXT, ja4 TEXT, data TEXT);
    CREATE INDEX IF NOT EXISTS ev_uuid ON events (uuid, ts);
    CREATE INDEX IF NOT EXISTS ev_ts ON events (ts);
    CREATE TABLE IF NOT EXISTS profiles (user TEXT PRIMARY KEY, created INTEGER, last_login INTEGER, logins INTEGER,
        last_place TEXT);
    CREATE TABLE IF NOT EXISTS profile_places (user TEXT, country TEXT, region TEXT, city TEXT, asn TEXT, as_org TEXT,
        tz TEXT, first INTEGER, last INTEGER, count INTEGER, PRIMARY KEY (user, country, region, city, asn));
    CREATE TABLE IF NOT EXISTS user_visitors (user TEXT, uuid TEXT, first INTEGER, last INTEGER, PRIMARY KEY (user, uuid));
    CREATE TABLE IF NOT EXISTS addresses (key TEXT PRIMARY KEY, ts INTEGER, data TEXT);
    CREATE TABLE IF NOT EXISTS profile_metros (user TEXT, code TEXT, name TEXT, first INTEGER, last INTEGER,
        count INTEGER, PRIMARY KEY (user, code));
    CREATE TABLE IF NOT EXISTS visitor_computers (uuid TEXT, user TEXT, computer TEXT, how TEXT, first INTEGER,
        last INTEGER, PRIMARY KEY (uuid, computer));
    CREATE INDEX IF NOT EXISTS vc_user ON visitor_computers (user, computer);
    ''')
    return db


def _root(db, vid):
    """A visitor merged into another: the one it was merged into."""
    for _ in range(8):
        r = db.execute('SELECT merged_into FROM visitors WHERE uuid = ?', (vid,)).fetchone()
        if not r or not r[0]:
            return vid
        vid = r[0]
    return vid


def _clip(v, n=300):
    return str(v or '')[:n]


# ------------------------------------------------------------------ layer 1: the network

def _num(v):
    return struct.unpack('>d' if len(v) == 8 else '>f', v)[0] if isinstance(v, bytes) and len(v) in (4, 8) else v


def ip_layer(ip, cf_country=''):
    """What is known of an address: place (GeoLite2), network, hosting/VPN, security history."""
    out = {'ip': ip}
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return out
    out['public'] = a.is_global
    try:
        city = sec._geo('GeoLite2-City.mmdb')
        rec = (city.get(ip) if city else None) or {}
        en = lambda d: str(((d or {}).get('names') or {}).get('en') or '')
        sub = (rec.get('subdivisions') or [{}])[0] or {}
        loc = rec.get('location') or {}
        lat, lon = _num(loc.get('latitude')), _num(loc.get('longitude'))
        out.update({'country': str((rec.get('country') or rec.get('registered_country') or {}).get('iso_code') or ''),
                    'region': en(sub), 'region_code': str(sub.get('iso_code') or ''), 'city': en(rec.get('city')),
                    'postal': str((rec.get('postal') or {}).get('code') or ''), 'tz': str(loc.get('time_zone') or '')})
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and not isinstance(lat, bool):
            out.update({'lat': round(float(lat), 4), 'lon': round(float(lon), 4)})
        if isinstance(loc.get('accuracy_radius'), int):
            out['accuracy_km'] = loc['accuracy_radius']
        asn = sec._geo('GeoLite2-ASN.mmdb')
        arec = (asn.get(ip) if asn else None) or {}
        if arec.get('autonomous_system_number'):
            out['asn'] = 'AS%d' % int(arec['autonomous_system_number'])
        out['as_org'] = str(arec.get('autonomous_system_organization') or '')
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, struct.error):
        pass
    if out.get('country') == 'US' and out.get('lat') is not None:
        try:
            import hcp_cbsa
            m = hcp_cbsa.lookup([ip]).get(ip)
            if m:
                out['metro'] = m['NAME']
        except Exception:
            pass
    if cf_country and re.fullmatch(r'[A-Z]{2}', cf_country):
        out['cf_country'] = cf_country
    out['hosting'] = bool(out.get('as_org') and HOSTING.search(out['as_org']))
    try:
        hdb = sec.connect()
        try:
            n = hdb.execute('SELECT COUNT(*) FROM alerts WHERE ip = ? AND ts >= ?', (ip, int(time.time()) - 90 * 86400)).fetchone()[0]
        finally:
            hdb.close()
        # the server's own addresses and the ones its people sign in from are never attackers,
        # even when CrowdSec once took them for one
        out['attacked'] = 0 if n and _trusted(ip) else n
    except Exception:
        out['attacked'] = 0
    return out


_TRUSTED = {'at': 0, 'nets': []}


def _trusted(ip):
    """Whether IP is one of the addresses the security history counts as ours (kept 10 minutes)."""
    if time.time() - _TRUSTED['at'] > 600:
        try:
            _TRUSTED['nets'] = [ipaddress.ip_network(str(n), strict=False) for n in sec.trusted()]
        except Exception:
            _TRUSTED['nets'] = []
        _TRUSTED['at'] = time.time()
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _TRUSTED['nets'])


# ------------------------------------------------------------------ risk

def _km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(min(1, math.sqrt(h)))


def _offset(tz, at=None):
    """A time zone's offset from UTC in minutes now, or None."""
    try:
        from zoneinfo import ZoneInfo
        from datetime import datetime, timezone
        return int(datetime.fromtimestamp(at or time.time(), timezone.utc).astimezone(ZoneInfo(tz)).utcoffset().total_seconds() // 60)
    except Exception:
        return None


def travel(prev, cur):
    """Impossible travel between two network layers {lat, lon, ts}: a note, or None."""
    if not prev or not cur or prev.get('lat') is None or cur.get('lat') is None:
        return None
    km = _km((prev['lat'], prev['lon']), (cur['lat'], cur['lon']))
    slack = (prev.get('accuracy_km') or 0) + (cur.get('accuracy_km') or 0)
    km = max(0, km - slack)
    hours = max(1 / 60, (cur['ts'] - prev['ts']) / 3600)
    if km >= TRAVEL_MIN_KM and km / hours > TRAVEL_KMH:
        return {'kind': 'impossible_travel', 'km': int(km), 'hours': round(hours, 2),
                'from': ', '.join(x for x in (prev.get('city'), prev.get('country')) if x),
                'to': ', '.join(x for x in (cur.get('city'), cur.get('country')) if x)}
    return None


def tz_mismatch(net, browser_tz, browser_offset=None):
    """The browser's time zone against the address's place (VPN, proxy, spoofing): a note, or None."""
    if not browser_tz or not net.get('tz'):
        return None
    a = _offset(browser_tz)
    b = _offset(net['tz'])
    if a is None and isinstance(browser_offset, int):
        a = browser_offset
    if a is None or b is None or abs(a - b) <= 60:
        return None
    return {'kind': 'tz_mismatch', 'browser_tz': browser_tz, 'ip_tz': net['tz'], 'minutes': a - b,
            'ip_place': ', '.join(x for x in (net.get('city'), net.get('country')) if x)}


def _note(db, vid, note):
    r = db.execute('SELECT risk FROM visitors WHERE uuid = ?', (vid,)).fetchone()
    try:
        risk = json.loads(r[0] or '{}') if r else {}
    except ValueError:
        risk = {}
    notes = risk.setdefault('notes', [])
    note = dict(note, ts=int(time.time()))
    key = (note['kind'], note.get('browser_tz'), note.get('to'), note.get('asn'))
    if not any((n['kind'], n.get('browser_tz'), n.get('to'), n.get('asn')) == key for n in notes[-20:]):
        notes.append(note)
    risk['notes'] = notes[-50:]
    risk['flags'] = sorted({n['kind'] for n in risk['notes']})
    db.execute('UPDATE visitors SET risk = ? WHERE uuid = ?', (json.dumps(risk), vid))


def _last_net(db, vid):
    r = db.execute("SELECT ts, ip, data FROM locations WHERE uuid = ? AND tier = 'ip' ORDER BY ts DESC LIMIT 1", (vid,)).fetchone()
    if not r:
        return None
    d = json.loads(r[2] or '{}')
    d['ts'], d['ip'] = r[0], r[1]
    return d


# ------------------------------------------------------------------ a visit (the guest middleware)

def _merge(db, src, dst, by, now=None):
    """Footprint SRC becomes part of DST (its master): everything it recorded moves over, and SRC
    stays only as a pointer (merged_into). Inside the caller's transaction."""
    now = now or int(time.time())
    src, dst = _root(db, src), _root(db, dst)
    if src == dst:
        return dst
    for table in ('cookies', 'fingerprints', 'locations', 'events'):
        db.execute('UPDATE %s SET uuid = ? WHERE uuid = ?' % table, (dst, src))
    for table, cols in (('user_visitors', 'user, uuid, first, last'), ('visitor_computers', 'uuid, user, computer, how, first, last')):
        db.execute('INSERT OR IGNORE INTO %s (%s) SELECT %s FROM %s WHERE uuid = ?' % (
            table, cols, cols.replace('uuid', '?'), table), (dst, src))
        db.execute('DELETE FROM %s WHERE uuid = ?' % table, (src,))
    a = db.execute('SELECT created, linked_user, role, gpc FROM visitors WHERE uuid = ?', (src,)).fetchone() or (now, None, 'guest', 0)
    b = db.execute('SELECT created, linked_user, role, gpc FROM visitors WHERE uuid = ?', (dst,)).fetchone() or (now, None, 'guest', 0)
    db.execute('UPDATE visitors SET created = ?, last_seen = max(last_seen, ?), linked_user = ?, role = ?, gpc = ? WHERE uuid = ?',
               (min(a[0] or now, b[0] or now), now, b[1] or a[1], b[2] if b[2] != 'guest' else a[2], 1 if (a[3] or b[3]) else 0, dst))
    db.execute('UPDATE visitors SET merged_into = ?, last_seen = ? WHERE uuid = ?', (dst, now, src))
    _note(db, dst, {'kind': 'relinked', 'to': src, 'by': by})
    return dst


def _master_of_cookies(db, cookie, now):
    """The cookies a browser sent (several when it has one per name: "a,b"): (cookie id to keep,
    master footprint, cookie value to set or ''). Their footprints are merged into the oldest."""
    sent = []
    for value in str(cookie or '').split(',')[:6]:
        cid = unsign(value)
        if cid and cid not in sent:
            sent.append(cid)
    found = []
    for cid in sent:
        r = db.execute('SELECT uuid FROM cookies WHERE cookie_id = ?', (cid,)).fetchone()
        if r:
            v = _root(db, r[0])
            c = db.execute('SELECT created FROM visitors WHERE uuid = ?', (v,)).fetchone()
            found.append((c[0] if c else now, v, cid))
    if not found:
        return (sent[0] if sent else None), None, ''
    found.sort()
    created, master, keep = found[0]
    for _, v, _ in found[1:]:
        if _root(db, v) != master:
            _merge(db, v, master, 'cookie', now)
    # the browser keeps the master's cookie: set it when it sent another one first, or more than one
    return keep, master, (sign(keep) if len(sent) > 1 or sent[0] != keep else '')


def _ua_kind(ua):
    """The system and browser family of a user agent, to tell two devices with one fingerprint apart."""
    ua = ua or ''
    os_ = next((n for n, r in (('android', 'Android'), ('ios', 'iPhone|iPad'), ('windows', 'Windows'), ('mac', 'Macintosh'),
                               ('linux', 'Linux|X11')) if re.search(r, ua)), '')
    app = next((n for n, r in (('electron', 'Electron|Claude'), ('edge', 'Edg/'), ('opera', 'OPR/'), ('firefox', 'Firefox/'),
                               ('chrome', 'Chrome/'), ('safari', 'Safari/')) if re.search(r, ua)), '')
    return os_ + '/' + app


def same_browser(db, vid, user, now=None):
    """After a login or a fingerprint: another footprint of USER that is this same browser (the
    same fingerprint, or the same user agent on the same registered computer) becomes one with it,
    in the oldest. Returns the master."""
    vid = _root(db, vid)
    mine = {h for (h,) in db.execute('SELECT DISTINCT hash FROM fingerprints WHERE uuid = ?', (vid,))}
    ua = db.execute("SELECT ua FROM events WHERE uuid = ? AND ua != '' ORDER BY ts DESC LIMIT 1", (vid,)).fetchone()
    ua = ua[0] if ua else ''
    pcs = {c for (c,) in db.execute('SELECT computer FROM visitor_computers WHERE uuid = ?', (vid,))}
    group = [vid]
    for (other,) in db.execute('SELECT uuid FROM user_visitors WHERE user = ? AND uuid != ?', (user, vid)).fetchall():
        other = _root(db, other)
        if other in group:
            continue
        theirs = {h for (h,) in db.execute('SELECT DISTINCT hash FROM fingerprints WHERE uuid = ?', (other,))}
        o_ua = db.execute("SELECT ua FROM events WHERE uuid = ? AND ua != '' ORDER BY ts DESC LIMIT 1", (other,)).fetchone()
        if mine & theirs and _ua_kind(ua) == _ua_kind(o_ua[0] if o_ua else ''):
            group.append(other)
            continue
        if ua and pcs:
            o_pcs = {c for (c,) in db.execute('SELECT computer FROM visitor_computers WHERE uuid = ?', (other,))}
            if o_ua and o_ua[0] == ua and pcs & o_pcs:
                group.append(other)
    if len(group) == 1:
        return vid
    group.sort(key=lambda v: (db.execute('SELECT created FROM visitors WHERE uuid = ?', (v,)).fetchone() or [now])[0])
    master = group[0]
    for v in group[1:]:
        _merge(db, v, master, 'same browser', now)
    return master


def merge_duplicates():
    """Every account's footprints that are one browser (same_browser), merged now. Returns how many."""
    db = connect()
    n = 0
    for (user,) in db.execute('SELECT DISTINCT user FROM user_visitors').fetchall():
        done = set()
        for (vid,) in db.execute('SELECT u.uuid FROM user_visitors u JOIN visitors v ON v.uuid = u.uuid '
                                 'WHERE u.user = ? ORDER BY v.created', (user,)).fetchall():
            vid = _root(db, vid)
            if vid in done:
                continue
            db.execute('BEGIN IMMEDIATE')
            try:
                before = db.execute('SELECT COUNT(*) FROM visitors WHERE merged_into IS NOT NULL').fetchone()[0]
                done.add(same_browser(db, vid, user))
                n += db.execute('SELECT COUNT(*) FROM visitors WHERE merged_into IS NOT NULL').fetchone()[0] - before
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise
    return n


def visit(site, ip, cookie='', route='', referrer='', ua='', lang='', cf_country='', ja3='', ja4='', gpc=False,
          host='', extra=None):
    """A request: the visitor it belongs to, made when there is none. HOST is the name the visitor
    used (the domain, www. or an alias). Returns {VISITOR, COOKIE (a new cookie value to set, or ''), ROLE}."""
    host = (host or '').lower().split(':')[0]
    host = host if re.fullmatch(r'[a-z0-9.-]{1,253}', host) else ''
    data = {'lang': _clip(lang, 120), 'gpc': bool(gpc)}
    if host:
        data['host'] = host
    data.update(extra or {})
    now = int(time.time())
    db = connect()
    db.execute('BEGIN IMMEDIATE')
    try:
        cid, vid, new_cookie = _master_of_cookies(db, cookie, now)
        if not vid:
            vid = str(uuid.uuid4())
            db.execute('INSERT INTO visitors (uuid, created, last_seen, site, gpc) VALUES (?,?,?,?,?)',
                       (vid, now, now, _clip(site, 120), 1 if gpc else 0))
            cid = cid or secrets.token_hex(16)
            db.execute('INSERT OR REPLACE INTO cookies (cookie_id, uuid, created, last_seen, site) VALUES (?,?,?,?,?)',
                       (cid, vid, now, now, _clip(site, 120)))
            new_cookie = sign(cid)
        else:
            db.execute('UPDATE visitors SET last_seen = ? WHERE uuid = ?', (now, vid))
            db.execute('UPDATE cookies SET last_seen = ? WHERE cookie_id = ?', (now, cid))
        role = (db.execute('SELECT role FROM visitors WHERE uuid = ?', (vid,)).fetchone() or ['guest'])[0]
        db.execute('INSERT INTO events (uuid, ts, site, kind, ip, route, referrer, ua, ja3, ja4, data) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                   (vid, now, _clip(site, 120), 'visit', _clip(ip, 64), _clip(route), _clip(referrer), _clip(ua),
                    _clip(ja3, 64), _clip(ja4, 64), json.dumps(data)))
        _network(db, vid, ip, cf_country, now)
        db.execute('COMMIT')
    except Exception:
        db.execute('ROLLBACK')
        raise
    return {'VISITOR': vid, 'COOKIE': new_cookie, 'ROLE': role}


def _network(db, vid, ip, cf_country, now):
    """The network layer, when the address is new for the visitor or the last one is old."""
    last = _last_net(db, vid)
    if last and last.get('ip') == ip and now - last['ts'] < IP_EVERY:
        return last
    net = ip_layer(ip, cf_country)
    m = metro_of(None, net)
    if m:
        net['metro_area'] = m
    db.execute("INSERT INTO locations (uuid, ts, tier, ip, data) VALUES (?,?,'ip',?,?)", (vid, now, _clip(ip, 64), json.dumps(net)))
    t = travel(last, dict(net, ts=now))
    if t:
        _note(db, vid, t)
    if net.get('hosting'):
        _note(db, vid, {'kind': 'hosting_network', 'asn': net.get('asn'), 'as_org': net.get('as_org')})
    if net.get('attacked'):
        _note(db, vid, {'kind': 'known_attacker', 'asn': net.get('asn'), 'ip': ip, 'alerts': net['attacked']})
    if net.get('cf_country') and net.get('country') and net['cf_country'] != net['country']:
        _note(db, vid, {'kind': 'country_disagrees', 'asn': net.get('asn'), 'geoip': net['country'], 'cloudflare': net['cf_country']})
    return dict(net, ts=now)


# ------------------------------------------------------------------ layers 2 and 3: the browser

COMPONENTS = ('ua', 'platform', 'screen', 'depth', 'dpr', 'languages', 'tz', 'cores', 'memory', 'touch',
              'canvas', 'webgl_vendor', 'webgl_renderer', 'webgl')


def fingerprint(components):
    """The fingerprint hash, made here from the parts the browser sent (so it is the same however
    the browser computes its own)."""
    canon = json.dumps({k: components.get(k) for k in COMPONENTS}, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canon.encode()).hexdigest()


def telemetry(site, cookie, ip, payload, ua='', cf_country='', gpc=False, host=''):
    """What the page's script sent: browser layer, fingerprint, optional GPS. A visitor without a
    cookie (or a cookie this server didn't make) is made first. On a website the script sends only
    after the visitor agreed (consent: yes). Returns {VISITOR, COOKIE, LINKED}."""
    if not isinstance(payload, dict):
        raise Fail(sec.E_INVALID, 'not an object')
    now = int(time.time())
    v = visit(site, ip, cookie, route=_clip(payload.get('route'), 300), referrer=_clip(payload.get('referrer'), 300),
              ua=ua, lang=_clip(payload.get('language'), 64), cf_country=cf_country, gpc=gpc, host=host,
              extra={'consent': 'yes'} if payload.get('consent') == 'yes' else None)
    vid = v['VISITOR']
    comp = payload.get('components') if isinstance(payload.get('components'), dict) else {}
    comp = {k: _clip(comp.get(k), 400) if not isinstance(comp.get(k), (int, float)) else comp.get(k) for k in COMPONENTS if k in comp}
    tz = _clip(payload.get('tz') or comp.get('tz'), 64)
    if tz and not re.fullmatch(r'[A-Za-z0-9_+\-/]{1,64}', tz):
        tz = ''
    offset = payload.get('tz_offset') if isinstance(payload.get('tz_offset'), int) else None
    db = connect()
    linked = ''
    db.execute('BEGIN IMMEDIATE')
    try:
        net = _last_net(db, vid) or {}
        browser = {'tz': tz, 'tz_offset': offset, 'language': _clip(payload.get('language'), 64),
                   'languages': _clip(payload.get('languages'), 200)}
        dev = payload.get('device') if isinstance(payload.get('device'), dict) else None
        if dev and not (gpc and conf().get('GPC') == 'honor'):
            browser['device'] = {k: _clip(dev.get(k), 64) for k in ('model', 'platform', 'platformVersion', 'architecture', 'bitness')}
            browser['device']['mobile'] = bool(dev.get('mobile'))
            browser['device']['formFactors'] = [_clip(x, 16) for x in (dev.get('formFactors') or [])[:4] if isinstance(x, str)]
        db.execute("INSERT INTO locations (uuid, ts, tier, ip, data) VALUES (?,?,'browser',?,?)", (vid, now, _clip(ip, 64), json.dumps(browser)))
        m = tz_mismatch(net, tz, offset)
        if m:
            _note(db, vid, m)
        honor = gpc and conf().get('GPC') == 'honor'
        if comp and not honor:
            fp = fingerprint(comp)
            have = db.execute('SELECT 1 FROM fingerprints WHERE uuid = ? AND hash = ?', (vid, fp)).fetchone()
            if not have:
                db.execute('INSERT INTO fingerprints (uuid, ts, hash, client_hash, components) VALUES (?,?,?,?,?)',
                           (vid, now, fp, _clip(payload.get('hash'), 128), json.dumps(comp)))
            linked = _relink(db, vid, fp, net, tz, now) or ''
            if linked:
                vid = linked
            owner = db.execute('SELECT linked_user FROM visitors WHERE uuid = ?', (vid,)).fetchone()
            if owner and owner[0]:
                master = same_browser(db, vid, owner[0], now)
                if master != vid:
                    vid, linked = master, master
        gps = payload.get('gps') if isinstance(payload.get('gps'), dict) else None
        if gps:
            try:
                lat, lng, acc = float(gps['lat']), float(gps['lng']), float(gps.get('accuracy_meters') or gps.get('accuracy') or 0)
                if -90 <= lat <= 90 and -180 <= lng <= 180 and 0 <= acc < 1e6:
                    g = {'lat': round(lat, 6), 'lng': round(lng, 6), 'accuracy_meters': round(acc, 1), 'verified': True}
                    m = metro_of(g)
                    if m:
                        g['metro_area'] = m
                    db.execute("INSERT INTO locations (uuid, ts, tier, ip, data) VALUES (?,?,'gps',?,?)", (vid, now, _clip(ip, 64), json.dumps(g)))
                    if net.get('lat') is not None:
                        km = _km((net['lat'], net['lon']), (lat, lng)) - (net.get('accuracy_km') or 0) - acc / 1000
                        if km > 500:
                            _note(db, vid, {'kind': 'gps_far_from_ip', 'km': int(km)})
            except (KeyError, TypeError, ValueError):
                pass
        db.execute('COMMIT')
    except Exception:
        db.execute('ROLLBACK')
        raise
    return {'VISITOR': vid, 'COOKIE': v['COOKIE'], 'LINKED': 'yes' if linked else 'no'}


def _relink(db, vid, fp, net, tz, now):
    """A visitor new today with a fingerprint an older visitor had (same network or city, same time
    zone, in the last RELINK_DAYS): this one merged into that one. Returns the older id or None."""
    me = db.execute('SELECT created, linked_user FROM visitors WHERE uuid = ?', (vid,)).fetchone()
    if not me or me[1] or now - me[0] > 86400:
        return None
    for (other,) in db.execute('SELECT DISTINCT uuid FROM fingerprints WHERE hash = ? AND uuid != ? AND ts >= ?',
                               (fp, vid, now - RELINK_DAYS * 86400)).fetchall():
        other = _root(db, other)
        if other == vid:
            continue
        theirs = _last_net(db, other) or {}
        same_net = net.get('asn') and theirs.get('asn') == net.get('asn')
        same_city = net.get('city') and theirs.get('city') == net.get('city') and theirs.get('country') == net.get('country')
        t = db.execute("SELECT data FROM locations WHERE uuid = ? AND tier = 'browser' ORDER BY ts DESC LIMIT 1", (other,)).fetchone()
        their_tz = json.loads(t[0]).get('tz') if t else ''
        if (same_net or same_city) and (not tz or not their_tz or tz == their_tz):
            for table in ('cookies', 'fingerprints', 'locations', 'events'):
                db.execute('UPDATE %s SET uuid = ? WHERE uuid = ?' % table, (other, vid))
            db.execute('UPDATE visitors SET merged_into = ?, last_seen = ? WHERE uuid = ?', (other, now, vid))
            db.execute('UPDATE visitors SET last_seen = ? WHERE uuid = ?', (now, other))
            _note(db, other, {'kind': 'relinked', 'to': vid, 'by': 'fingerprint+' + ('network' if same_net else 'city')})
            return other
    return None


# ------------------------------------------------------------------ trusted devices (sign-in)
# A browser where someone signed in with their second factor and ticked "Trust this device" gets
# a second cookie (hcp_td), and the page makes a signing key in the browser that can't be
# exported (Web Crypto, kept in the browser's own storage): only its public half comes here. At a
# later sign-in with the right password the browser signs a one-time challenge with it, so a
# cookie copied to another browser is no use on its own. The second factor is skipped only when
# the cookie and the signature are good and nothing in the pattern looks wrong: the same
# footprint, the same browser and system, the browser still looking the same, a country the
# account knows, no impossible travel, no VPN or hosting network, no address in the security
# history, no run of wrong passwords. A new address or network on its own asks for nothing more.
# The cookie goes to every address of the panel under one domain, but a browser keeps a key per
# address (its storage is per origin): a trusted device holds up to KEYS_MAX keys, one for each
# address it was trusted at, and trusting it again at another address adds that address's key.
KEYS_MAX = 4
# The cookie's secret is new after every sign-in that skipped the second factor. Someone who
# copied the whole browser (cookie and key) and signs in gets the next secret, and the real
# device then shows an old one, or the other way round: a secret that was already replaced and
# used past means two browsers hold this device. Its trust ends, the account's panel sessions
# end, and the account and the main administrator are told. The secret before the current one
# is still taken while the current one was never shown: the answer that carried it got lost.
OLD_MAX = 12
# A browser that can (Web Crypto's ML-DSA-65) makes a second, post-quantum key beside the first,
# and the server keeps it when its OpenSSL can check one (3.5 or newer). Such a device signs the
# challenge with both, and both must be good. A key is kept as "P-256 key" or as
# "P-256 key+ML-DSA key" (both SPKI, base64url).
PQ_SPKI = bytes.fromhex('308207b2300b0609608648016503040312038207a100')    # ML-DSA-65: then 1952 bytes of key
_PQ_CAN = None


def pq_can():
    """Whether this server's OpenSSL checks ML-DSA-65 signatures."""
    global _PQ_CAN
    if _PQ_CAN is None:
        try:
            done = subprocess.run(['openssl', 'list', '-signature-algorithms'], capture_output=True, text=True, timeout=15)
            _PQ_CAN = 'ML-DSA-65' in done.stdout
        except (OSError, subprocess.TimeoutExpired):
            _PQ_CAN = False
    return _PQ_CAN


def _pq_der(text):
    """The public half of a browser's post-quantum device key (ML-DSA-65, SPKI, base64url) as
    DER, else None."""
    if not re.fullmatch(r'[A-Za-z0-9_-]{2600,2700}', str(text or '')):
        return None
    try:
        raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except ValueError:
        return None
    return raw if len(raw) == len(PQ_SPKI) + 1952 and raw.startswith(PQ_SPKI) else None


def _pq_signed(pq, challenge, sig):
    """Whether SIG (base64url, 3309 bytes) signs CHALLENGE with the ML-DSA-65 key PQ."""
    import tempfile
    der = _pq_der(pq)
    if not der or not re.fullmatch(r'[A-Za-z0-9_-]{4400,4420}', sig or ''):
        return False
    try:
        raw = base64.urlsafe_b64decode(sig + '=' * (-len(sig) % 4))
    except ValueError:
        return False
    if len(raw) != 3309:
        return False
    with tempfile.TemporaryDirectory(prefix='hcp-pq.') as d:
        for name, data in (('pub.der', der), ('msg', ('hcp-trust:' + challenge).encode()), ('sig', raw)):
            with open(os.path.join(d, name), 'wb') as f:
                f.write(data)
        try:
            done = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', os.path.join(d, 'pub.der'),
                                   '-in', os.path.join(d, 'msg'), '-sigfile', os.path.join(d, 'sig')], capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return False
    return done.returncode == 0
STABLE = ('platform', 'screen', 'cores', 'memory', 'touch', 'webgl_vendor', 'webgl_renderer')
TRUST_COOKIE = re.compile(r'([0-9a-f]{16})\.([0-9a-f]{40})')


def _trust_table(db):
    db.execute('CREATE TABLE IF NOT EXISTS trusted (id TEXT PRIMARY KEY, user TEXT, uuid TEXT, secret TEXT, fp TEXT, '
               'created INTEGER, last_used INTEGER, expires INTEGER, ip TEXT, place TEXT, label TEXT, uses INTEGER DEFAULT 0)')
    db.execute('CREATE INDEX IF NOT EXISTS trusted_user ON trusted (user)')
    for col in ('pubkey TEXT', 'prev TEXT', 'shown INTEGER DEFAULT 1', 'old TEXT'):
        try:
            db.execute('ALTER TABLE trusted ADD COLUMN ' + col)
        except sqlite3.OperationalError:
            pass


def _copied(db, row, user, ip):
    """A trusted device shown with a secret that was replaced and used past: a copy of the
    browser is in use. Its trust and the account's panel sessions end; the account and the main
    administrator are told."""
    with db:
        db.execute('DELETE FROM trusted WHERE id = ?', (row[0],))
    ended = 0
    try:
        import hcp_respond
        ended = hcp_respond.end_panel(user=user)
        import hcp_secroles as roles
        net = ip_layer(ip)
        place = ', '.join(x for x in (net.get('city'), net.get('region'), net.get('country')) if x)
        text = ('<p>The trusted device <b>%s</b> of the account <b>%s</b> was used with a sign-in secret that had already been replaced '
                '(from %s%s). That happens when a copy of the browser, with its cookies and its key, is used somewhere else.</p>'
                '<p>The device is no longer trusted and %s of the account ended. Change the password of the account, and check the '
                'computer for malware before trusting it again.</p>'
                % (_clip(row[8] or 'a browser', 60).replace('<', ''), user, _clip(ip, 64).replace('<', ''),
                   (', ' + _clip(place, 120).replace('<', '')) if place else '',
                   'the open panel session' if ended == 1 else '%d open panel sessions' % ended))
        for who in sorted({u for u in (user, roles.root_user()) if u}):
            hcp_respond._tell(who, 'Security: a trusted device was copied', text)
    except Exception:
        pass


def _device_key(text):
    """The public half of a browser's device key (SPKI, base64url): a P-256 key, else None."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        raw = base64.urlsafe_b64decode(str(text or '') + '=' * (-len(str(text or '')) % 4))
        key = serialization.load_der_public_key(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != 'secp256r1':
        return None
    return key


def _signed(pubkey, challenge, sig, pqsig=''):
    """Whether SIG (raw r|s, base64url, as Web Crypto makes it) signs CHALLENGE with one of the
    keys in PUBKEY; when that key has a post-quantum one beside it and this server can check it,
    PQSIG must sign CHALLENGE with that one too."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    keys = [(k, pq) for k, pq in ((_device_key(p.partition('+')[0]), p.partition('+')[2]) for p in str(pubkey or '').split()) if k]     # (one per address of the panel)
    if not keys or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', challenge or '') or not re.fullmatch(r'[A-Za-z0-9_-]{80,100}', sig or ''):
        return False
    try:
        raw = base64.urlsafe_b64decode(sig + '=' * (-len(sig) % 4))
        if len(raw) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
    except ValueError:
        return False
    for key, pq in keys:
        try:
            key.verify(der, ('hcp-trust:' + challenge).encode(), ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            continue
        return not (pq and pq_can()) or _pq_signed(pq, challenge, pqsig)
    return False


def _visitors_of(db, cookie):
    out = []
    for value in str(cookie or '').split(',')[:6]:
        cid = unsign(value)
        r = db.execute('SELECT uuid FROM cookies WHERE cookie_id = ?', (cid,)).fetchone() if cid else None
        if r:
            out.append(_root(db, r[0]))
    return out


def _stable(db, vid):
    r = db.execute('SELECT components FROM fingerprints WHERE uuid = ? ORDER BY ts DESC LIMIT 1', (vid,)).fetchone()
    try:
        c = json.loads(r[0]) if r and r[0] else {}
    except ValueError:
        c = {}
    return {k: c.get(k) for k in STABLE if c.get(k) not in (None, '')}


def _label(ua):
    ua = ua or ''
    browser = next((n for k, n in (('Edg/', 'Edge'), ('OPR/', 'Opera'), ('Firefox/', 'Firefox'), ('Chrome/', 'Chrome'),
                                   ('Safari/', 'Safari')) if k in ua), 'Browser')
    system = next((n for k, n in (('Windows', 'Windows'), ('Android', 'Android'), ('iPhone', 'iPhone'), ('iPad', 'iPad'),
                                  ('Mac OS X', 'Mac'), ('Linux', 'Linux')) if k in ua), '')
    return '%s on %s' % (browser, system) if system else browser


def trust_add(user, cookie, ip, ua='', pubkey='', td='', pq=''):
    """A trusted device for USER: the browser of COOKIE holding the device key PUBKEY. Returns
    {ID, COOKIE, EXPIRES, LABEL}. TD: the trusted-device cookie the browser already has. When it
    is this account's, still good and of this same browser, the device stays the one it is and
    gets PUBKEY as one more key (KEPT: 'yes'): it was trusted at another address of the panel.
    PQ: the browser's post-quantum key, kept beside PUBKEY when this server can check one
    (QUANTUM_SAFE: 'yes')."""
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', user or ''):
        raise Fail(sec.E_INVALID, 'not a user name')
    c = conf()
    if c['ON'] != 'yes' or c.get('TRUST', 'on') != 'on':
        raise Fail(sec.E_INVALID, 'trusted devices are off')
    db = connect()
    _trust_table(db)
    vids = _visitors_of(db, cookie)
    if not vids:
        raise Fail(sec.E_INVALID, 'this browser has no footprint yet')
    if not _device_key(pubkey):
        raise Fail(sec.E_INVALID, "this browser didn't make a device key")
    now = int(time.time())
    days = max(1, min(365, int(c.get('TRUST_DAYS') or 30)))
    net = ip_layer(ip)
    place = ', '.join(x for x in (net.get('city'), net.get('region'), net.get('country')) if x)
    safe = 'yes' if _pq_der(pq) and pq_can() else 'no'
    entry = pubkey + ('+' + pq if safe == 'yes' else '')
    m = TRUST_COOKIE.fullmatch(str(td or '').strip())
    row = db.execute('SELECT user, uuid, secret, expires, label, pubkey FROM trusted WHERE id = ?', (m.group(1),)).fetchone() if m else None
    if (row and row[0] == user and hmac.compare_digest(row[2], hashlib.sha256(m.group(2).encode()).hexdigest()) and row[3] >= now
            and _root(db, row[1]) in vids and (not row[4] or row[4] == _clip(_label(ua), 60))):
        keys = [k for k in str(row[5] or '').split() if k.partition('+')[0] != pubkey][-(KEYS_MAX - 1):] + [entry]
        with db:
            db.execute('UPDATE trusted SET pubkey = ?, expires = ?, last_used = ?, ip = ?, place = ?, fp = ? WHERE id = ?',
                       (' '.join(keys), now + days * 86400, now, _clip(ip, 64), _clip(place, 120), json.dumps(_stable(db, _root(db, row[1]))), m.group(1)))
        return {'ID': m.group(1), 'COOKIE': td.strip(), 'EXPIRES': now + days * 86400, 'LABEL': _label(ua), 'DAYS': days, 'KEPT': 'yes',
                'QUANTUM_SAFE': safe}
    tid, secret = secrets.token_hex(8), secrets.token_hex(20)
    with db:
        db.execute('INSERT INTO trusted (id, user, uuid, secret, fp, created, last_used, expires, ip, place, label, pubkey) '
                   'VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', (tid, user, vids[0], hashlib.sha256(secret.encode()).hexdigest(),
                                                        json.dumps(_stable(db, vids[0])), now, now, now + days * 86400,
                                                        _clip(ip, 64), _clip(place, 120), _clip(_label(ua), 60), entry))
    return {'ID': tid, 'COOKIE': '%s.%s' % (tid, secret), 'EXPIRES': now + days * 86400, 'LABEL': _label(ua), 'DAYS': days,
            'QUANTUM_SAFE': safe}


def _failed_logins(user, since):
    n = 0
    try:
        with open(os.path.join(HESTIA, 'data', 'users', user, 'auth.log'), encoding='utf-8', errors='replace') as f:
            lines = f.readlines()[-200:]
    except OSError:
        return 0
    for line in lines:
        m = re.search(r"DATE='([\d-]+)' TIME='([\d:]+)'.*STATUS='failed'", line)
        if m:
            try:
                if time.mktime(time.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S')) >= since:
                    n += 1
            except ValueError:
                pass
    return n


def _pattern(db, c, user, ip, now):
    """What looks unusual about a sign-in of USER from IP, for a trusted device ([] when nothing)."""
    reasons = []
    net = ip_layer(ip)
    known = db.execute('SELECT country, region FROM profile_places WHERE user = ?', (user,)).fetchall()
    if net.get('country') and net['country'] not in {k[0] for k in known}:
        reasons.append('a country this account never signed in from: %s' % net['country'])
    elif c.get('TRUST_NEW_REGION') == 'ask' and net.get('region') and (net.get('country'), net['region']) not in {(k[0], k[1]) for k in known}:
        reasons.append('a region this account never signed in from: %s' % net['region'])
    prof = db.execute('SELECT last_place FROM profiles WHERE user = ?', (user,)).fetchone()
    try:
        last = json.loads(prof[0] or '{}') if prof else {}
    except ValueError:
        last = {}
    t = travel(last, dict(net, ts=now))
    if t:
        reasons.append('impossible travel: %d km in %.1f h' % (t['km'], t['hours']))
    if net.get('hosting'):
        reasons.append('a hosting or VPN network: %s' % (net.get('as_org') or net.get('asn')))
    if net.get('attacked'):
        reasons.append('an address in the security history')
    if _failed_logins(user, now - 3600) >= 3:
        reasons.append('wrong passwords for this account in the last hour')
    return reasons


def trust_check(user, cookie, td, ip, ua='', challenge='', sig='', dc_challenge='', pqsig=''):
    """Whether USER may skip the second factor on this browser. Returns {SKIP, REASONS, ID}; it
    says no whenever anything can't be checked. Two ways: the sign-in certificate of an enrolled
    device (DC_CHALLENGE proven at the device check, hcp_devcheck), or a browser trusted at an
    earlier sign-in (TD, its cookie, and SIG, the login page's CHALLENGE signed by its key)."""
    out = {'SKIP': 'no', 'REASONS': [], 'ID': ''}
    reasons = out['REASONS']
    c = conf()
    if c['ON'] != 'yes' or c.get('TRUST', 'on') != 'on':
        reasons.append('trusted devices are off')
        return out
    db = connect()
    now = int(time.time())
    # an enrolled device, by its certificate
    proof = None
    if dc_challenge:
        try:
            import hcp_devcheck as dc
            proof = dc.take(dc_challenge)
        except Exception:
            proof = None
    if proof:
        out['ID'] = 'device:' + proof['mdm']
        try:
            reasons.extend(dc.device_reasons(proof['mdm'], user))
        except Exception:
            reasons.append("the device record couldn't be read")
        if not reasons:
            reasons.extend(_pattern(db, c, user, ip, now))
            if not reasons:
                out['SKIP'] = 'yes'
                out['DEVICE'] = dc.device_name(proof['mdm'])
                return out
        # a browser trusted on its own may still do
        found = list(reasons)
        del reasons[:]
    else:
        found = []
    m = TRUST_COOKIE.fullmatch(str(td or '').strip())
    if not m:
        reasons.extend(found or ['this browser is not a trusted device'])
        return out
    _trust_table(db)
    row = db.execute('SELECT id, user, uuid, secret, fp, expires, last_used, pubkey, label, prev, shown, old FROM trusted WHERE id = ?', (m.group(1),)).fetchone()
    shown = hashlib.sha256(m.group(2).encode()).hexdigest()
    try:
        old = [x for x in json.loads(row[11] or '[]') if isinstance(x, str)] if row else []
    except ValueError:
        old = []
    current = bool(row) and hmac.compare_digest(row[3], shown)
    # (the one before, while the current one was never shown: the answer that carried it got lost)
    lost = bool(row) and not current and bool(row[9]) and hmac.compare_digest(row[9], shown) and not row[10]
    if row and row[1] == user and not current and not lost and (shown == row[9] or shown in old):
        _copied(db, row, user, ip)
        out['ID'], out['COPIED'] = row[0], 'yes'
        reasons.append('this device was signed in with from a copy of its browser: its trust has ended. Change your password')
        return out
    if current and not row[10]:
        with db:
            db.execute('UPDATE trusted SET shown = 1 WHERE id = ?', (row[0],))
    if not row or row[1] != user or not (current or lost):
        if not row:
            # one that was taken away from a lost or rooted device: seen again, when the device is watched
            try:
                import hcp_mdm_watch
                hcp_mdm_watch.by_trust(m.group(1), m.group(2), ip)
            except Exception:
                pass
        reasons.extend(found or ['this browser is not a trusted device of this account'])
        return out
    out['ID'] = row[0]
    if row[5] < now:
        reasons.append('the trust of this device has ended')
    # the key that never leaves the trusted browser: a copied cookie comes without it
    if not _signed(row[7], challenge, sig, pqsig):
        reasons.append("the browser couldn't prove it holds the trusted device's key")
    if ua and row[8] and _label(ua) != row[8]:
        reasons.append('a different browser or system (%s, trusted as %s)' % (_label(ua), row[8]))
    if _root(db, row[2]) not in _visitors_of(db, cookie):
        reasons.append("the browser's footprint doesn't match the trusted device")
    then, nowfp = json.loads(row[4] or '{}'), _stable(db, _root(db, row[2]))
    changed = [k for k in STABLE if k in then and k in nowfp and then[k] != nowfp[k]]
    if len(changed) >= 2:
        reasons.append('the browser looks different from when it was trusted (%s)' % ', '.join(changed))
    if not reasons:
        reasons.extend(_pattern(db, c, user, ip, now))
    if not reasons:
        out['SKIP'] = 'yes'
        # a new secret for the next sign-in (the login page sets COOKIE)
        secret = secrets.token_hex(20)
        gone = [x for x in ((row[3] if lost else row[9]),) if x]
        with db:
            db.execute('UPDATE trusted SET last_used = ?, uses = uses + 1, ip = ?, secret = ?, prev = ?, shown = 0, old = ? WHERE id = ?',
                       (now, _clip(ip, 64), hashlib.sha256(secret.encode()).hexdigest(), shown, json.dumps((old + gone)[-OLD_MAX:]), row[0]))
        out['COOKIE'], out['EXPIRES'] = '%s.%s' % (row[0], secret), row[5]
        return out
    for r in found:
        if r not in reasons:
            reasons.append(r)
    return out


def trust_list(user=None):
    db = connect()
    _trust_table(db)
    q, args = 'SELECT id, user, created, last_used, expires, ip, place, label, uses, pubkey FROM trusted', ()
    if user:
        q, args = q + ' WHERE user = ?', (user,)
    now = int(time.time())
    return [{'ID': r[0], 'USER': r[1], 'CREATED': r[2], 'LAST_USED': r[3], 'EXPIRES': r[4], 'IP': r[5], 'PLACE': r[6],
             'LABEL': r[7], 'USES': r[8], 'ACTIVE': 'yes' if r[4] > now else 'no',
             'QUANTUM_SAFE': 'yes' if '+' in str(r[9] or '') else 'no'}
            for r in db.execute(q + ' ORDER BY last_used DESC', args)]


def trust_delete(user, tid):
    """A trusted device of USER (or every one, TID 'all') no longer trusted. Returns how many."""
    db = connect()
    _trust_table(db)
    with db:
        if tid == 'all':
            return db.execute('DELETE FROM trusted WHERE user = ?', (user,)).rowcount
        return db.execute('DELETE FROM trusted WHERE user = ? AND id = ?', (user, tid)).rowcount


# ------------------------------------------------------------------ identity stitching (login)

def stitch(site, user, role, cookie, ip, ua=''):
    """A successful login: the visitor becomes the account's, in one transaction, and the account's
    security profile is checked and grown. Returns {VISITOR, COOKIE, STEPUP, REASONS, PLACE, FIRST}."""
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', user or ''):
        raise Fail(sec.E_INVALID, 'not a user name')
    role = role if re.fullmatch(r'[a-z]{1,20}', role or '') else 'user'
    now = int(time.time())
    v = visit(site, ip, cookie, route='login', ua=ua)
    vid = v['VISITOR']
    db = connect()
    db.execute('BEGIN IMMEDIATE')
    try:
        net = _network(db, vid, ip, '', now)
        db.execute('UPDATE visitors SET role = ?, linked_user = ?, last_seen = ? WHERE uuid = ?', (role, user, now, vid))
        db.execute('INSERT INTO user_visitors (user, uuid, first, last) VALUES (?,?,?,?) '
                   'ON CONFLICT(user, uuid) DO UPDATE SET last = excluded.last', (user, vid, now, now))
        vid = same_browser(db, vid, user, now)
        if site == 'panel':
            try:                              # (the block notice lets this browser past the blocklists)
                import hcp_known
                hcp_known.signed_in(db, user, {unsign(c) for c in str(cookie or '').split(',')[:6] + [v['COOKIE']]}, now)
            except Exception:  # noqa: BLE001 - nobody's sign-in fails by this
                pass
        prof = db.execute('SELECT logins, last_place FROM profiles WHERE user = ?', (user,)).fetchone()
        first = not prof or not prof[0]
        place = {k: net.get(k) or '' for k in ('country', 'region', 'city', 'asn', 'as_org', 'tz', 'metro')}
        place.update({'ip': ip, 'lat': net.get('lat'), 'lon': net.get('lon'), 'accuracy_km': net.get('accuracy_km'), 'ts': now})
        reasons = []
        area = net.get('metro_area') or metro_of(None, net) or {}
        sure = area.get('HOW') == 'ip'
        if sure:
            place['metro_area'] = area
        if not first:
            known = db.execute('SELECT country, region, asn FROM profile_places WHERE user = ?', (user,)).fetchall()
            if place['country'] and place['country'] not in {k[0] for k in known}:
                reasons.append('new country: %s' % place['country'])
            elif place['region'] and (place['country'], place['region']) not in {(k[0], k[1]) for k in known}:
                reasons.append('new region: %s, %s' % (place['region'], place['country']))
            if place['asn'] and place['asn'] not in {k[2] for k in known}:
                reasons.append('new network: %s %s' % (place['asn'], place['as_org']))
            # a metro area the account never signed in from (only once it has some: an account
            # from before the areas were kept starts with its next login's)
            metros = {r[0] for r in db.execute('SELECT code FROM profile_metros WHERE user = ?', (user,))}
            if sure and metros and area['CODE'] not in metros and not any(r.startswith('new country') for r in reasons):
                reasons.append('new metro area: %s' % area['NAME'])
            try:
                last = json.loads(prof[1] or '{}')
            except ValueError:
                last = {}
            t = travel(last, place)
            if t:
                reasons.append('impossible travel: %d km in %.1f h from %s' % (t['km'], t['hours'], t['from'] or 'the last login'))
        if net.get('hosting'):
            reasons.append('hosting or VPN network: %s' % (net.get('as_org') or net.get('asn')))
        if net.get('attacked'):
            reasons.append('address in the security history (%d alerts in 90 days)' % net['attacked'])
        risk = db.execute('SELECT risk FROM visitors WHERE uuid = ?', (vid,)).fetchone()
        flags = (json.loads(risk[0] or '{}').get('flags') or []) if risk else []
        if 'tz_mismatch' in flags:
            reasons.append("the browser's time zone doesn't fit the address's place")
        db.execute('INSERT INTO profile_places (user, country, region, city, asn, as_org, tz, first, last, count) '
                   'VALUES (?,?,?,?,?,?,?,?,?,1) ON CONFLICT(user, country, region, city, asn) '
                   'DO UPDATE SET last = excluded.last, count = count + 1',
                   (user, place['country'], place['region'], place['city'], place['asn'], place['as_org'], place['tz'], now, now))
        if sure:
            db.execute('INSERT INTO profile_metros (user, code, name, first, last, count) VALUES (?,?,?,?,?,1) '
                       'ON CONFLICT(user, code) DO UPDATE SET last = excluded.last, count = count + 1, name = excluded.name',
                       (user, area['CODE'], area['NAME'], now, now))
        db.execute('INSERT INTO profiles (user, created, last_login, logins, last_place) VALUES (?,?,?,1,?) '
                   'ON CONFLICT(user) DO UPDATE SET last_login = excluded.last_login, logins = logins + 1, last_place = excluded.last_place',
                   (user, now, now, json.dumps(place)))
        db.execute('INSERT INTO events (uuid, ts, site, kind, ip, route, referrer, ua, ja3, ja4, data) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                   (vid, now, _clip(site, 120), 'login', _clip(ip, 64), 'login', '', _clip(ua), '', '',
                    json.dumps({'user': user, 'role': role, 'reasons': reasons, 'first': first})))
        db.execute('COMMIT')
    except Exception:
        db.execute('ROLLBACK')
        raise
    return {'VISITOR': vid, 'COOKIE': v['COOKIE'], 'FIRST': 'yes' if first else 'no', 'STEPUP': 'yes' if reasons and not first else 'no',
            'REASONS': reasons, 'PLACE': place}


def tell(site, user, result, ip):
    """A login that asks for a step up: a notification in the panel's bell and an email to the
    account's contact address (STEPUP=alert). Only for panel accounts (the site 'panel')."""
    if result.get('STEPUP') != 'yes' or conf().get('STEPUP') != 'alert' or site != 'panel':
        return False
    p = result['PLACE']
    where = ', '.join(x for x in (p.get('city'), p.get('region'), p.get('country')) if x) or 'an unknown place'
    why = '; '.join(result['REASONS'])
    when = time.strftime('%Y-%m-%d %H:%M %Z', time.localtime())
    esc = lambda s: str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    html = ('<p>A sign-in to <b>%s</b> from <b>%s</b> (%s, %s) at %s did not fit what this account usually does: %s.</p>'
            '<p>If this was not you, change the password and turn on two-factor authentication.</p>'
            % (esc(user), esc(ip), esc(where), esc(p.get('as_org') or p.get('asn') or 'unknown network'), esc(when), esc(why)))
    sec._run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user, 'Sign-in from a new place', html], 30)
    contact = ''
    try:
        with open(os.path.join(HESTIA, 'data', 'users', user, 'user.conf'), encoding='utf-8') as f:
            m = re.search(r"^CONTACT='([^']*)'", f.read(), re.M)
            contact = m.group(1) if m else ''
    except OSError:
        pass
    if contact:
        text = re.sub(r'<[^>]+>', '', html.replace('</p>', '\n\n')).replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>')
        import subprocess
        subprocess.run([os.path.join(HESTIA, 'php', 'bin', 'php'), '/opt/hestia-mail-shares/alert-mail.php', contact,
                        'Sign-in to %s from a new place' % user], input=json.dumps({'text': text, 'html': html}),
                       capture_output=True, text=True, timeout=120)
    return True


# ------------------------------------------------------------------ the device

# Samsung model codes (SM-xxxx, without the region letter) to their names
SAMSUNG = {
    'G981': 'Galaxy S20', 'G986': 'Galaxy S20+', 'G988': 'Galaxy S20 Ultra', 'G780': 'Galaxy S20 FE', 'G781': 'Galaxy S20 FE 5G',
    'G991': 'Galaxy S21', 'G996': 'Galaxy S21+', 'G998': 'Galaxy S21 Ultra', 'G990': 'Galaxy S21 FE',
    'S901': 'Galaxy S22', 'S906': 'Galaxy S22+', 'S908': 'Galaxy S22 Ultra',
    'S911': 'Galaxy S23', 'S916': 'Galaxy S23+', 'S918': 'Galaxy S23 Ultra', 'S711': 'Galaxy S23 FE',
    'S921': 'Galaxy S24', 'S926': 'Galaxy S24+', 'S928': 'Galaxy S24 Ultra', 'S721': 'Galaxy S24 FE',
    'S931': 'Galaxy S25', 'S936': 'Galaxy S25+', 'S938': 'Galaxy S25 Ultra', 'S937': 'Galaxy S25 Edge', 'S731': 'Galaxy S25 FE',
    'N970': 'Galaxy Note10', 'N975': 'Galaxy Note10+', 'N976': 'Galaxy Note10+ 5G', 'N981': 'Galaxy Note20', 'N986': 'Galaxy Note20 Ultra',
    'F926': 'Galaxy Z Fold3', 'F711': 'Galaxy Z Flip3', 'F936': 'Galaxy Z Fold4', 'F721': 'Galaxy Z Flip4',
    'F946': 'Galaxy Z Fold5', 'F731': 'Galaxy Z Flip5', 'F956': 'Galaxy Z Fold6', 'F741': 'Galaxy Z Flip6',
    'F966': 'Galaxy Z Fold7', 'F766': 'Galaxy Z Flip7', 'F761': 'Galaxy Z Flip7 FE',
    'A025': 'Galaxy A02s', 'A035': 'Galaxy A03s', 'A037': 'Galaxy A03s', 'A135': 'Galaxy A13', 'A136': 'Galaxy A13 5G',
    'A145': 'Galaxy A14', 'A146': 'Galaxy A14 5G', 'A155': 'Galaxy A15', 'A156': 'Galaxy A15 5G', 'A165': 'Galaxy A16',
    'A166': 'Galaxy A16 5G', 'A215': 'Galaxy A21', 'A217': 'Galaxy A21s', 'A225': 'Galaxy A22', 'A226': 'Galaxy A22 5G',
    'A235': 'Galaxy A23', 'A236': 'Galaxy A23 5G', 'A245': 'Galaxy A24', 'A256': 'Galaxy A25 5G', 'A266': 'Galaxy A26 5G',
    'A325': 'Galaxy A32', 'A326': 'Galaxy A32 5G', 'A336': 'Galaxy A33 5G', 'A346': 'Galaxy A34 5G', 'A356': 'Galaxy A35 5G',
    'A366': 'Galaxy A36 5G', 'A515': 'Galaxy A51', 'A516': 'Galaxy A51 5G', 'A525': 'Galaxy A52', 'A526': 'Galaxy A52 5G',
    'A528': 'Galaxy A52s 5G', 'A536': 'Galaxy A53 5G', 'A546': 'Galaxy A54 5G', 'A556': 'Galaxy A55 5G', 'A566': 'Galaxy A56 5G',
    'A715': 'Galaxy A71', 'A716': 'Galaxy A71 5G', 'S134': 'Galaxy A03s', 'S135': 'Galaxy A13', 'S146': 'Galaxy A14 5G',
    'S156': 'Galaxy A15 5G', 'S166': 'Galaxy A16 5G', 'S236': 'Galaxy A23 5G', 'S237': 'Galaxy A23 5G', 'S356': 'Galaxy A35 5G',
}
# an iPhone's screen (CSS pixels, portrait, and pixel ratio): which models it can be
IPHONES = {
    (320, 568, 2): 'iPhone SE (1st gen) or 5s', (375, 667, 2): 'iPhone SE (2nd/3rd gen), 8, 7 or 6s',
    (414, 736, 3): 'iPhone 8 Plus, 7 Plus or 6s Plus', (375, 812, 3): 'iPhone 13 mini, 12 mini, 11 Pro, XS or X',
    (414, 896, 2): 'iPhone 11 or XR', (414, 896, 3): 'iPhone 11 Pro Max or XS Max',
    (390, 844, 3): 'iPhone 14, 13, 13 Pro, 12 or 12 Pro', (428, 926, 3): 'iPhone 14 Plus, 13 Pro Max or 12 Pro Max',
    (393, 852, 3): 'iPhone 16, 15, 15 Pro or 14 Pro', (430, 932, 3): 'iPhone 16 Plus, 15 Plus, 15 Pro Max or 14 Pro Max',
    (402, 874, 3): 'iPhone 17, 17 Pro or 16 Pro', (440, 956, 3): 'iPhone 17 Pro Max or 16 Pro Max', (420, 912, 3): 'iPhone Air',
}
# a phone's graphics chip says its chipset, and so the phones it can be (a hidden model's best guess;
# Samsung's US models use Snapdragon, most others Exynos)
ADRENO = {
    '540': ('Snapdragon 835', 'Galaxy S8 or S8+ (US), Pixel 2 or 2 XL, Galaxy Note8 (US)'),
    '630': ('Snapdragon 845', 'Galaxy S9 or S9+ (US), Pixel 3 or 3 XL, Galaxy Note9 (US), OnePlus 6 or 6T'),
    '640': ('Snapdragon 855 or 860', 'Galaxy S10, S10+ or S10e (US), Pixel 4 or 4 XL, Galaxy Note10 (US), OnePlus 7 or 7T'),
    '650': ('Snapdragon 865 or 870', 'Galaxy S20, S20+ or S20 Ultra (US), Galaxy S20 FE 5G, Galaxy Note20 (US), OnePlus 8 or 8 Pro'),
    '660': ('Snapdragon 888', 'Galaxy S21, S21+ or S21 Ultra (US), Galaxy Z Fold3 or Flip3, OnePlus 9 or 9 Pro, Xiaomi Mi 11'),
    '730': ('Snapdragon 8 Gen 1 or 8+ Gen 1', 'Galaxy S22, S22+ or S22 Ultra (US), Galaxy Z Fold4 or Flip4, OnePlus 10 Pro, motorola edge+ (2022)'),
    '740': ('Snapdragon 8 Gen 2', 'Galaxy S23, S23+ or S23 Ultra, Galaxy Z Fold5 or Flip5, OnePlus 11'),
    '750': ('Snapdragon 8 Gen 3', 'Galaxy S24, S24+ or S24 Ultra (US), Galaxy Z Fold6 or Flip6, OnePlus 12'),
    '830': ('Snapdragon 8 Elite', 'Galaxy S25, S25+, S25 Ultra or S25 Edge, Galaxy Z Fold7, OnePlus 13'),
    '618': ('Snapdragon 720G or 730', 'Pixel 4a, Galaxy A71, Galaxy A52 (4G)'),
    '620': ('Snapdragon 765G', 'Pixel 4a 5G, Pixel 5, LG Velvet'),
    '619': ('Snapdragon 480, 690 or 695', 'Galaxy A23 5G, OnePlus Nord N20, moto g 5G, budget 5G phones'),
    '642': ('Snapdragon 778G', 'Galaxy A52s 5G, Nothing Phone (1)'),
    '610': ('Snapdragon 460-685', 'budget phones (Galaxy A, moto g, Redmi)'),
}
OTHER_GPUS = (
    (r'Mali-G78', 'Google Tensor or Exynos 2100', 'Pixel 6 or 6 Pro, Galaxy S21 (outside the US)'),
    (r'Mali-G710', 'Google Tensor G2', 'Pixel 7, 7 Pro or 7a'),
    (r'Mali-G715', 'Google Tensor G3 or G4', 'Pixel 8 or 9 series'),
    (r'Xclipse 920', 'Exynos 2200', 'Galaxy S22 (outside the US)'),
    (r'Xclipse 940', 'Exynos 2400', 'Galaxy S24 or S24+ (outside the US), Galaxy S24 FE'),
    (r'Xclipse 950', 'Exynos 2500', 'Galaxy Z Flip7'),
    (r'PowerVR D-?Series DXT|PowerVR DXT', 'Google Tensor G5', 'Pixel 10 series'),
)


def _soc(renderer):
    """(chipset, phones it is in) from a phone's graphics chip, or ('', '')."""
    r = renderer or ''
    m = re.search(r'Adreno(?: \(TM\))? (\d+)', r)
    if m:
        return ADRENO.get(m.group(1), ('', ''))
    for pat, soc, phones in OTHER_GPUS:
        if re.search(pat, r):
            return soc, phones
    return '', ''


VENDORS = (('SM-', 'Samsung'), ('Pixel', 'Google'), ('moto', 'Motorola'), ('motorola', 'Motorola'), ('CPH', 'OPPO or OnePlus'),
           ('RMX', 'realme'), ('V2', 'vivo'), ('LM-', 'LG'), ('XT', 'Motorola'), ('Nokia', 'Nokia'), ('TCL', 'TCL'),
           ('Redmi', 'Xiaomi'), ('POCO', 'Xiaomi'), ('Mi ', 'Xiaomi'), ('ONEPLUS', 'OnePlus'), ('NE2', 'OnePlus'),
           ('KB2', 'OnePlus'), ('IN2', 'OnePlus'), ('HD1', 'OnePlus'), ('LE2', 'OnePlus'), ('GM19', 'OnePlus'), ('CPH2', 'OnePlus or OPPO'))
# OnePlus model codes (the start of them) to their names
ONEPLUS = {'GM190': 'OnePlus 7', 'GM191': 'OnePlus 7 Pro', 'HD190': 'OnePlus 7T', 'HD191': 'OnePlus 7T Pro',
           'IN201': 'OnePlus 8', 'IN202': 'OnePlus 8 Pro', 'KB200': 'OnePlus 8T', 'LE211': 'OnePlus 9', 'LE212': 'OnePlus 9 Pro',
           'NE221': 'OnePlus 10 Pro', 'CPH2413': 'OnePlus 10T', 'CPH2415': 'OnePlus 10T', 'CPH2417': 'OnePlus 10T',
           'CPH2447': 'OnePlus 11', 'CPH2449': 'OnePlus 11', 'CPH2451': 'OnePlus 11', 'CPH2573': 'OnePlus 12',
           'CPH2581': 'OnePlus 12', 'CPH2583': 'OnePlus 12', 'CPH2609': 'OnePlus 12R', 'CPH2611': 'OnePlus 12R',
           'CPH2653': 'OnePlus 13', 'CPH2655': 'OnePlus 13', 'CPH2645': 'OnePlus 13R', 'CPH2647': 'OnePlus 13R'}


def _chip(renderer):
    """What the WebGL renderer says of the graphics chip, short."""
    r = renderer or ''
    m = re.search(r'Apple (M\d+(?: (?:Pro|Max|Ultra))?)', r)
    if m:
        return 'Apple ' + m.group(1)
    soc = _soc(r)[0]
    for pat, fmt in ((r'Adreno \(TM\) (\d+)|Adreno (\d+)', 'Adreno %s (' + (soc or 'Snapdragon') + ')'), (r'(Mali-[\w-]+)', '%s'),
                     (r'(Immortalis-[\w-]+)', '%s'), (r'(PowerVR [\w ]+?)(?:,|\)|$)', '%s'), (r'(Xclipse \d+)', '%s (' + (soc or 'Exynos') + ')'),
                     (r'(NVIDIA GeForce [\w ]+?)(?: \(|,|/|$)', '%s'), (r'(AMD Radeon[\w ()]*?)(?: \(0x|,|/|$)', '%s'),
                     (r'(Intel\(R\) [\w ]+?Graphics(?: \d+)?)', '%s')):
        m = re.search(pat, r)
        if m:
            chip = fmt % next(g for g in m.groups() if g).strip().replace('(R)', '')
            return chip + (' (%s)' % soc if soc and '(' not in chip else '')
    return 'Apple GPU' if 'Apple GPU' in r else ''


def _win_version(v):
    try:
        major = int((v or '').split('.')[0])
    except ValueError:
        return ''
    return 'Windows 11' if major >= 13 else 'Windows 10' if major >= 1 else 'Windows 7 or 8'


def device_of(ua, comp=None, hints=None):
    """What the visitor's device is, from its user agent, the fingerprint's screen and graphics
    chip, and the browser's client hints: {TYPE, OS, VENDOR, MODEL, CODE, CHIP, LABEL, HOW}."""
    ua, comp, h = ua or '', comp or {}, hints or {}
    out = {'TYPE': '', 'OS': '', 'VENDOR': '', 'MODEL': '', 'CODE': '', 'CHIP': _chip(comp.get('webgl_renderer')), 'HOW': ''}
    if re.search(r'bot|spider|crawl|curl|wget|python|go-http|headless', ua, re.I):
        out.update(TYPE='bot', LABEL='Script or bot')
        return out
    touch = int(comp.get('touch') or 0) if str(comp.get('touch') or '0').isdigit() else 0
    plat = h.get('platform') or ''
    pv = h.get('platformVersion') or ''
    if 'iPhone' in ua or 'iPad' in ua or ('Macintosh' in ua and touch > 1):
        m = re.search(r'OS (\d+)[_.](\d+)', ua)
        ipad = 'iPad' in ua or 'Macintosh' in ua
        out.update(TYPE='tablet' if ipad else 'phone', VENDOR='Apple', OS=(('iPadOS ' if ipad else 'iOS ') + ('%s.%s' % m.groups() if m and 'iPhone' in ua else '')).strip())
        if ipad:
            out['MODEL'] = 'iPad'
        else:
            try:
                w, hh = [int(x) for x in str(comp.get('screen') or '').split('x')]
                key = (min(w, hh), max(w, hh), int(round(float(comp.get('dpr') or 0))))
                out['MODEL'] = IPHONES.get(key, 'iPhone')
                out['HOW'] = 'by screen size' if key in IPHONES else ''
            except ValueError:
                out['MODEL'] = 'iPhone'
    elif 'Android' in ua or plat == 'Android':
        code = (h.get('model') or '').strip()
        if not code:
            m = re.search(r'Android [\d.]+; ([^;)]+?)(?: Build/|\))', ua)
            code = m.group(1).strip() if m else ''
        if code in ('K', 'k'):
            code = ''           # the browser hides it (reduced user agent) and sent no hints
        tablet = 'Tablet' in (h.get('formFactors') or []) or ('Mobile' not in ua and not h.get('mobile'))
        ver = pv.split('.')[0] if pv else ''
        if not ver:
            m = re.search(r'Android (\d+)', ua)
            ver = m.group(1) if m and not re.search(r'Android 10; K\)', ua) else ''
        out.update(TYPE='tablet' if tablet else 'phone', OS=('Android ' + ver).strip(), CODE=code)
        if code:
            base = re.sub(r'^SM-([A-Z]\d{3}).*$', r'\1', code) if code.startswith('SM-') else ''
            out['VENDOR'] = next((v for pre, v in VENDORS if code.startswith(pre)), '')
            op = next((v for k, v in ONEPLUS.items() if code.upper().startswith(k)), '')
            if op:
                out['VENDOR'] = 'OnePlus'
            out['MODEL'] = SAMSUNG.get(base, '') or op or (code if not code.startswith('SM-') else '')
            if out['MODEL'] == code:
                out['CODE'] = ''
            out['HOW'] = 'the browser said' if h.get('model') else 'user agent'
        else:
            soc, phones = _soc(comp.get('webgl_renderer'))
            if phones and not tablet:
                out.update(MODEL='likely ' + phones, HOW='by graphics chip', SOC=soc)
    elif 'Windows' in ua or plat == 'Windows':
        out.update(TYPE='computer', OS=_win_version(pv) if pv else 'Windows 10 or 11', HOW='the browser said' if pv else '')
    elif 'Mac OS X' in ua or plat == 'macOS':
        ver = '.'.join(pv.split('.')[:2]) if pv else ''
        chip = out['CHIP']
        out.update(TYPE='computer', VENDOR='Apple', OS=('macOS ' + ver).strip(),
                   MODEL='Mac with ' + chip if chip.startswith('Apple M') else 'Mac (Intel)' if 'Intel' in chip else 'Mac')
    elif 'CrOS' in ua or plat == 'Chrome OS':
        out.update(TYPE='computer', OS='ChromeOS', MODEL='Chromebook')
    elif 'Linux' in ua or plat == 'Linux':
        out.update(TYPE='computer', OS='Linux')
    name = ' '.join(x for x in (out['VENDOR'] if out['VENDOR'] and not out['MODEL'].startswith(('iPhone', 'iPad', 'Mac', 'likely', out['VENDOR'])) else '', out['MODEL']) if x)
    if out['CODE']:
        name += ' (%s)' % out['CODE']
    if out['TYPE'] == 'phone' and not name:
        name = 'model hidden by the browser'
    kind = {'phone': 'Phone', 'tablet': 'Tablet', 'computer': 'Computer'}.get(out['TYPE'], 'Device')
    out['LABEL'] = ' · '.join(x for x in (kind, name, out['OS']) if x)
    return out


def _device(db, vid):
    """A visitor's device, from what it sent last."""
    ua = db.execute("SELECT ua FROM events WHERE uuid = ? AND ua != '' ORDER BY ts DESC LIMIT 1", (vid,)).fetchone()
    fp = db.execute('SELECT components FROM fingerprints WHERE uuid = ? ORDER BY ts DESC LIMIT 1', (vid,)).fetchone()
    br = db.execute("SELECT data FROM locations WHERE uuid = ? AND tier = 'browser' ORDER BY ts DESC LIMIT 1", (vid,)).fetchone()
    try:
        comp = json.loads(fp[0] or '{}') if fp else {}
        hints = (json.loads(br[0] or '{}') if br else {}).get('device') or {}
    except ValueError:
        comp, hints = {}, {}
    return device_of((ua[0] if ua else '') or comp.get('ua', ''), comp, hints)


# ------------------------------------------------------------------ reading it back, keeping it small

# the US metro or micro area (Census CBSA) of a place: every visitor in the United States gets one,
# from the GPS it shared when it did (exact), else from its address's GeoIP position: placed the
# way attackers are when GeoIP is sure to 100 km, else where the middle of its circle falls
# (marked rough: the real place can be a neighbouring area)
ROUGH_KM = 500


def _area_at(lat, lon):
    try:
        import hcp_cbsa
        return hcp_cbsa.area_at(float(lat), float(lon))
    except Exception:
        return None


def metro_of(gps=None, net=None):
    """{NAME, KIND, HOW: gps|ip|ip-rough} or None (outside the United States, or not placed)."""
    g = gps or {}
    if isinstance(g.get('lat'), (int, float)) and isinstance(g.get('lng', g.get('lon')), (int, float)):
        a = _area_at(g['lat'], g.get('lng', g.get('lon')))
        if a:
            return dict(a, HOW='gps')
    n = net or {}
    if n.get('country') and n.get('country') != 'US':
        return None
    if not isinstance(n.get('lat'), (int, float)) or not isinstance(n.get('lon', n.get('lng')), (int, float)):
        return None
    # GeoIP that only knows "the United States" puts it in the middle of the country (Kansas),
    # 1000 km either way: no area at all, rather than the wrong one
    if not isinstance(n.get('accuracy_km'), int) or n['accuracy_km'] > ROUGH_KM:
        return None
    a = _area_at(n['lat'], n.get('lon', n.get('lng')))
    if not a:
        return None
    sure = isinstance(n.get('accuracy_km'), int) and n['accuracy_km'] <= 100
    return dict(a, HOW='ip' if sure else 'ip-rough')


def store_metros(db=None):
    """The metro area put in the network and GPS layers recorded before it was kept there, and
    every account's sign-in areas from its logins so far. Returns how many layers got one."""
    db = db or connect()
    n = 0
    rows = db.execute("SELECT id, tier, data FROM locations WHERE tier IN ('ip', 'gps') AND data NOT LIKE '%metro_area%'").fetchall()
    with db:
        for i, tier, d in rows:
            try:
                d = json.loads(d or '{}')
            except ValueError:
                continue
            m = metro_of(d if tier == 'gps' else None, d if tier == 'ip' else None)
            if m:
                d['metro_area'] = m
                db.execute('UPDATE locations SET data = ? WHERE id = ?', (json.dumps(d), i))
                n += 1
    # every account's sign-in areas, rebuilt from its logins (each one's network layer at the time)
    logins = db.execute(
        "SELECT e.ts, json_extract(e.data, '$.user'), (SELECT l.data FROM locations l WHERE l.uuid = e.uuid "
        "AND l.tier = 'ip' AND l.ip = e.ip AND l.ts <= e.ts ORDER BY l.ts DESC LIMIT 1) "
        "FROM events e WHERE e.kind = 'login'").fetchall()
    with db:
        db.execute('DELETE FROM profile_metros')
        for ts, user, d in logins:
            try:
                m = (json.loads(d or '{}') or {}).get('metro_area') or {}
            except ValueError:
                continue
            if user and m.get('HOW') == 'ip':
                db.execute('INSERT INTO profile_metros (user, code, name, first, last, count) VALUES (?,?,?,?,?,1) '
                           'ON CONFLICT(user, code) DO UPDATE SET first = min(first, excluded.first), '
                           'last = max(last, excluded.last), count = count + 1', (user, m['CODE'], m['NAME'], ts, ts))
    return n


# ------------------------------------------------------------------ computers (the computer check)
# A computer registered with the computer check (hcp_device: its hardware addresses and serial)
# is linked to the visitors that are browsers on it: the one that made the registration code (when
# the code is for its own account), and the account's visitors seen from the same address with the
# same system when the computer registers or checks in.

OS_OF_PLATFORM = {'windows': re.compile(r'Windows'), 'macos': re.compile(r'Mac OS X(?!.*(iPhone|iPad))'),
                  'linux': re.compile(r'Linux(?!.*Android)|X11')}


def visitor_of_cookie(cookie):
    cid = unsign(cookie or '')
    if not cid:
        return ''
    db = connect()
    r = db.execute('SELECT uuid FROM cookies WHERE cookie_id = ?', (cid,)).fetchone()
    return _root(db, r[0]) if r else ''


def link_computer(user, cid, ip='', platform='', code_visitor='', days=3):
    """Links computer CID of USER to its browsers' footprints; returns the visitors linked."""
    db = connect()
    now = int(time.time())
    found = {}
    if code_visitor:
        v = _root(db, code_visitor)
        if db.execute('SELECT 1 FROM visitors WHERE uuid = ?', (v,)).fetchone():
            found[v] = 'made the registration code'
    os_re = OS_OF_PLATFORM.get(platform)
    if ip:
        for vid, ua in db.execute(
                "SELECT DISTINCT e.uuid, e.ua FROM events e JOIN user_visitors u ON u.uuid = e.uuid AND u.user = ? "
                "WHERE e.ip = ? AND e.ts >= ?", (user, ip, now - days * 86400)).fetchall():
            vid = _root(db, vid)
            if vid not in found and (not os_re or os_re.search(ua or '')):
                found[vid] = 'same address and system'
    with db:
        for vid, how in found.items():
            db.execute('INSERT INTO visitor_computers (uuid, user, computer, how, first, last) VALUES (?,?,?,?,?,?) '
                       'ON CONFLICT(uuid, computer) DO UPDATE SET last = excluded.last, how = CASE WHEN how = '
                       "'made the registration code' THEN how ELSE excluded.how END", (vid, user, cid, how, now, now))
    return sorted(found)


def unlink_computer(user, cid):
    db = connect()
    with db:
        db.execute('DELETE FROM visitor_computers WHERE user = ? AND computer = ?', (user, cid))


def _computers_file(user):
    try:
        with open(os.path.join(HESTIA, 'data', 'users', user, 'computers.json'), encoding='utf-8') as f:
            d = json.load(f)
        return {c['ID']: c for c in d if isinstance(c, dict) and c.get('ID')} if isinstance(d, list) else {}
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def computers_of(db, vid, user, brief=False):
    """The registered computers a visitor is a browser on, newest link first."""
    rows = db.execute('SELECT computer, user, how, first, last FROM visitor_computers WHERE uuid = ? ORDER BY last DESC',
                      (vid,)).fetchall()
    out, files = [], {}
    for cid, owner, how, first, last in rows:
        c = files.setdefault(owner, _computers_file(owner)).get(cid)
        if not c:
            continue   # removed from the account since
        if brief:
            out.append({'ID': cid, 'USER': owner, 'HOST': c.get('HOST', ''), 'SERIAL': c.get('SERIAL', ''), 'HOW': how})
        else:
            out.append({'ID': cid, 'USER': owner, 'HOW': how, 'FIRST': first, 'LAST': last,
                        **{k: c.get(k) for k in ('HOST', 'MAKER', 'MODEL', 'SERIAL', 'OS', 'ADAPTERS', 'LAST_CHECK', 'LAST_IP')}})
    return out


def visitors_of_computer(user, cid):
    db = connect()
    return [{'VISITOR': v, 'HOW': h, 'LAST': t} for v, h, t in db.execute(
        'SELECT uuid, how, last FROM visitor_computers WHERE user = ? AND computer = ? ORDER BY last DESC', (user, cid))]


def _relinks(db, vid, risk, f=None):
    """RISK with each "linked back" note told apart. A browser keeps one cookie per website, so on
    its first visit to another website of this server it has none to bring, and the fingerprint
    is what tells it is the same browser: such a note gets first: True and site (the website, or
    'panel'; '' for one the reader may not see). A note without them is a browser that had been
    to that website and came back without the cookie it was given there."""
    for n in risk.get('notes') or []:
        if n.get('kind') != 'relinked' or not str(n.get('by') or '').startswith('fingerprint'):
            continue
        was = db.execute('SELECT site, created FROM visitors WHERE uuid = ?', (n.get('to'),)).fetchone()
        if not was or not was[0]:
            continue
        if db.execute('SELECT 1 FROM cookies WHERE uuid = ? AND site = ? AND created < ?', (vid, was[0], was[1])).fetchone():
            continue
        n['first'] = True
        n['site'] = was[0] if f is None or was[0] in f['domains'] or (was[0] == 'panel' and f['names']) else ''
    return risk


def describe(db, vid, f=None):
    """One visitor in full; F (Scope.view): only what was recorded on a user's own websites."""
    vid = _root(db, vid)
    v = db.execute('SELECT uuid, created, last_seen, site, role, linked_user, gpc, risk FROM visitors WHERE uuid = ?', (vid,)).fetchone()
    if not v:
        return None
    if f is not None:
        shown = v[5] if v[5] in f['names'] else (f['me'] if f['me'] in f['names'] else None)
        v = (v[0], f['ts'][0] if f['ts'] else v[1], f['ts'][-1] if f['ts'] else v[2], v[3] if v[3] in f['domains'] else (f['domains'] or [''])[0],
             v[4] if shown else 'guest', shown, v[6], v[7])
    locs = [_on_maps(dict(json.loads(d or '{}'), tier=t, ts=ts)) for ts, t, d in
            db.execute('SELECT ts, tier, data FROM locations WHERE uuid = ? ORDER BY ts DESC LIMIT 400', (vid,)) if _near(f, ts)][:40]
    asked = 0
    for l in locs:
        if l.get('tier') == 'gps' and isinstance(l.get('lat'), (int, float)):
            a = street(db, l['lat'], l['lng'], l.get('accuracy_meters'), fetch=asked < 3)
            asked += a is None or bool(a.get('fresh'))
            a = sharper(db, v[5], l['lat'], l['lng'], l.get('accuracy_meters'), a)
            if a and a.get('address'):
                l['ADDRESS'] = a
    for l in locs:
        if l.get('tier') in ('gps', 'ip'):
            m = l.get('metro_area') or metro_of(l if l['tier'] == 'gps' else None, l if l['tier'] == 'ip' else None)
            if m:
                l['METRO'] = m
    best = next((l['METRO'] for l in locs if l.get('tier') == 'gps' and l.get('METRO')), None)         or next((l['METRO'] for l in locs if l.get('tier') == 'ip' and l.get('METRO')), None)
    return {'VISITOR': v[0], 'METRO': best or {}, 'COMPUTERS': computers_of(db, vid, v[5]) if f is None else [], 'CREATED': v[1], 'LAST_SEEN': v[2], 'SITE': v[3], 'ROLE': v[4], 'USER': v[5] or '',
            'GPC': 'yes' if v[6] else 'no', 'RISK': _relinks(db, vid, json.loads(v[7] or '{}'), f), 'DEVICE': _device(db, vid),
            'COOKIES': [r[0] for r in db.execute('SELECT cookie_id FROM cookies WHERE uuid = ?', (vid,))] if f is None else [],
            'FINGERPRINTS': [{'HASH': h, 'TS': ts} for h, ts in db.execute('SELECT hash, ts FROM fingerprints WHERE uuid = ? ORDER BY ts DESC', (vid,))],
            'LOCATIONS': locs,
            'EVENTS': [{'TS': ts, 'KIND': k, 'IP': ip, 'ROUTE': r, 'SITE': s, 'HOST': _host_of(d, s), 'CONSENT': 'yes' if '"consent": "yes"' in (d or '') else ''}
                       for ts, k, ip, r, s, d in
                       db.execute('SELECT ts, kind, ip, route, site, data FROM events WHERE uuid = ?' + (f or {}).get('sql', '') +
                                  ' ORDER BY ts DESC LIMIT 60', [vid] + list((f or {}).get('args') or []) if f else [vid])]}


# where a place falls on the dashboard's maps: the world map (Equal Earth) and, inside the United
# States, the US map (the Census Bureau's layout: lower 48, with Alaska, Hawaii, Puerto Rico inset)
US_BOXES = (('AK', 51.0, 72.0, -180.0, -129.0), ('HI', 18.5, 22.5, -161.0, -154.5),
            ('PR', 17.8, 18.6, -67.4, -65.2), ('', 24.4, 49.5, -125.0, -66.8))


def _us_part(lat, lon, country=''):
    if country and country != 'US':
        return None
    for part, s, n, w, e in US_BOXES:
        if s <= lat <= n and w <= lon <= e:
            return part
    return None


def _on_maps(loc):
    """A location layer with its map positions: WX, WY (world) and UX, UY (US, when it is there)."""
    lat = loc.get('lat')
    lon = loc.get('lng', loc.get('lon'))
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return loc
    try:
        import hcp_secdash
        loc['WX'], loc['WY'] = hcp_secdash._xy(lat, lon)
    except Exception:
        return loc
    part = _us_part(lat, lon, loc.get('country', '') if loc.get('tier') == 'ip' else '')
    if part is not None:
        try:
            import hcp_cbsa
            loc['UX'], loc['UY'] = hcp_cbsa.project_point(lat, lon, part)
        except Exception:
            pass
    return loc


def _host_of(data, site):
    """The name the visitor used for a request: recorded since websites ask, else its site."""
    try:
        return (json.loads(data or '{}').get('host') or site or '')
    except ValueError:
        return site or ''


def _hosts(db, vid):
    """The domains a visitor used, most used first."""
    n = {}
    for d, s in db.execute('SELECT data, site FROM events WHERE uuid = ?', (vid,)):
        h = _host_of(d, s)
        if h:
            n[h] = n.get(h, 0) + 1
    return [h for h, _ in sorted(n.items(), key=lambda x: -x[1])]


def find(key):
    """Visitors by visitor id, cookie value or id, address, or user name."""
    db = connect()
    ids = []
    cid = unsign(key) or (key if re.fullmatch(r'[0-9a-f]{32}', key or '') else None)
    if cid:
        ids += [r[0] for r in db.execute('SELECT uuid FROM cookies WHERE cookie_id = ?', (cid,))]
    if re.fullmatch(r'[0-9a-f-]{36}', key or ''):
        ids.append(key)
    if sec._network(key) is not None:
        ids += [r[0] for r in db.execute('SELECT DISTINCT uuid FROM events WHERE ip = ? ORDER BY ts DESC LIMIT 50', (key,))]
    ids += [r[0] for r in db.execute('SELECT uuid FROM user_visitors WHERE user = ? ORDER BY last DESC', (key,))]
    seen, out = set(), []
    for i in ids:
        d = describe(db, i)
        if d and d['VISITOR'] not in seen:
            seen.add(d['VISITOR'])
            out.append(d)
    return out


def profile(user):
    db = connect()
    p = db.execute('SELECT created, last_login, logins, last_place FROM profiles WHERE user = ?', (user,)).fetchone()
    places = [dict(zip(('COUNTRY', 'REGION', 'CITY', 'ASN', 'NETWORK', 'TZ', 'FIRST', 'LAST', 'COUNT'), r)) for r in db.execute(
        'SELECT country, region, city, asn, as_org, tz, first, last, count FROM profile_places WHERE user = ? ORDER BY last DESC', (user,))]
    visitors = [r[0] for r in db.execute('SELECT uuid FROM user_visitors WHERE user = ? ORDER BY last DESC', (user,))]
    logins = [dict(json.loads(d or '{}'), TS=ts, IP=ip) for ts, ip, d in db.execute(
        "SELECT e.ts, e.ip, e.data FROM events e JOIN user_visitors u ON u.uuid = e.uuid AND u.user = ? "
        "WHERE e.kind = 'login' ORDER BY e.ts DESC LIMIT 30", (user,))]
    metros = [dict(zip(('CODE', 'NAME', 'FIRST', 'LAST', 'COUNT'), r)) for r in db.execute(
        'SELECT code, name, first, last, count FROM profile_metros WHERE user = ? ORDER BY last DESC', (user,))]
    return {'USER': user, 'METROS': metros, 'CREATED': p[0] if p else 0, 'LAST_LOGIN': p[1] if p else 0, 'LOGINS': p[2] if p else 0,
            'LAST_PLACE': json.loads(p[3] or '{}') if p else {}, 'PLACES': places, 'VISITORS': visitors, 'RECENT': logins}


class Scope:
    """What a panel user (not an administrator) may see: the visitors of their own websites (only
    what was recorded there, at those times) and their own visitors (their sign-ins)."""
    NEAR = 5     # a location layer goes with a request recorded this many seconds from it

    def __init__(self, db, user):
        self.user = user
        self.domains = sorted(user_domains(user))
        # the browsers whose account is this user: all of them. A browser that signed in to this
        # user and is now another account's: only those sign-ins (signed_in)
        self.own = {u for (u,) in db.execute('SELECT uuid FROM visitors WHERE linked_user = ? AND merged_into IS NULL', (user,))}
        self.signed_in = {_root(db, u) for (u,) in db.execute('SELECT uuid FROM user_visitors WHERE user = ?', (user,))} - self.own
        self._q = ','.join('?' * len(self.domains))

    def sql(self, col='site'):
        """A condition on events: on these websites."""
        return ' AND %s IN (%s)' % (col, self._q) if self.domains else ' AND 0'

    def visitors(self, db, since):
        if not self.domains:
            return set()
        return {_root(db, u) for (u,) in db.execute(
            'SELECT DISTINCT uuid FROM events WHERE ts >= ?' + self.sql(), [since] + self.domains)} - self.own | self.signed_in

    def view(self, db, vid):
        """How VID is seen: None (all of it, the user's own), or {ts: the times of its requests on
        the user's websites, names: the website accounts it signed in to there}."""
        if vid in self.own:
            return None
        # its requests on the user's websites, and its sign-ins to the user's own account
        sql = " AND (site IN (%s) OR (site = 'panel' AND kind = 'login' AND data LIKE ?))" % (self._q or "''")
        args = self.domains + ['%%"user": %s,%%' % json.dumps(self.user)]
        ts, names = [], set()
        for t, k, d in db.execute('SELECT ts, kind, data FROM events WHERE uuid = ?' + sql, [vid] + args):
            ts.append(t)
            if k == 'login':
                try:
                    names.add(json.loads(d or '{}').get('user') or '')
                except ValueError:
                    pass
        return {'ts': sorted(ts), 'names': names - {''}, 'domains': self.domains, 'sql': sql, 'args': args, 'me': self.user}


def user_domains(user):
    """The web domains of panel user USER, with their aliases."""
    out = set()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', user or ''):
        return out
    try:
        text = open(os.path.join(HESTIA, 'data', 'users', user, 'web.conf'), encoding='utf-8').read()
    except OSError:
        return out
    for line in text.splitlines():
        pairs = dict(re.findall(r"(\w+)='([^']*)'", line))
        if pairs.get('DOMAIN'):
            out.add(pairs['DOMAIN'].lower())
            out.update(x.strip().lower() for x in pairs.get('ALIAS', '').split(',') if x.strip())
    return out


def _near(f, ts):
    """Whether a location layer at TS was recorded with one of the requests F lets through."""
    if f is None:
        return True
    i = bisect.bisect_left(f['ts'], ts - Scope.NEAR)
    return i < len(f['ts']) and f['ts'][i] <= ts + Scope.NEAR


def _layer(db, vid, tier, f=None):
    """The newest location layer of TIER that F lets through: (ts, ip, data) or None."""
    for r in db.execute('SELECT ts, ip, data FROM locations WHERE uuid = ? AND tier = ? ORDER BY ts DESC LIMIT 400', (vid, tier)):
        if _near(f, r[0]):
            return r
    return None


def _row(db, vid, created, last, site, role, user, gpc, risk, f=None):
    """One visitor of the Visitors view. F (Scope.view) limits it to what a website's owner may see."""
    ev = (f or {}).get('sql', '')
    ea = list((f or {}).get('domains') or [])
    eargs = list((f or {}).get('args') or [])
    if f is not None:
        shown = user if user in f['names'] else (f['me'] if f['me'] in f['names'] else '')
        role = role if shown else 'guest'
        user = shown
        created, last = (f['ts'][0], f['ts'][-1]) if f['ts'] else (created, last)
        site = site if site in ea else (ea[0] if ea else '')
    n_ = _layer(db, vid, 'ip', f)
    net = dict(json.loads(n_[2] or '{}'), ts=n_[0], ip=n_[1]) if n_ else {}
    b = _layer(db, vid, 'browser', f)
    browser = json.loads(b[2] or '{}') if b else {}
    gps = _layer(db, vid, 'gps', f)
    try:
        g = json.loads(gps[2] or '{}') if gps else {}
        here = street(db, g['lat'], g['lng'], g.get('accuracy_meters'), fetch=False) if g else None
        if g:
            here = sharper(db, user, g['lat'], g['lng'], g.get('accuracy_meters'), here)
    except (KeyError, TypeError, ValueError):
        g, here = {}, None
    metro = (g or {}).get('metro_area') or (net.get('metro_area') if not g else None) or metro_of(g, net) or {}
    n = lambda sql, extra='': db.execute(sql + extra, [vid] + (eargs if extra else [])).fetchone()[0]
    ua = db.execute("SELECT ua FROM events WHERE uuid = ? AND ua != ''" + ev + ' ORDER BY ts DESC LIMIT 1', [vid] + eargs).fetchone()
    try:
        r = json.loads(risk or '{}')
    except ValueError:
        r = {}
    hosts = _hosts(db, vid)
    if f is not None:
        hosts = [h for h in hosts if h in ea or (h == 'panel' and f['names'])]
        addresses = len({ip for t, ip in db.execute("SELECT ts, ip FROM locations WHERE uuid = ? AND tier = 'ip'", (vid,)) if _near(f, t)})
    else:
        addresses = n("SELECT COUNT(DISTINCT ip) FROM locations WHERE uuid = ? AND tier = 'ip'")
    return {'VISITOR': vid, 'CREATED': created, 'LAST_SEEN': last, 'SITE': site or '', 'ROLE': role or 'guest',
            'USER': user or '', 'GPC': 'yes' if gpc else 'no', 'FLAGS': r.get('flags') or [],
            'IP': net.get('ip', ''), 'COUNTRY': net.get('country', ''), 'REGION': net.get('region', ''),
            'CITY': net.get('city', ''), 'METRO': metro.get('NAME', ''), 'METRO_CODE': metro.get('CODE', ''),
            'METRO_KIND': metro.get('KIND', ''), 'METRO_HOW': metro.get('HOW', ''), 'ASN': net.get('asn', ''),
            'NETWORK': net.get('as_org', ''), 'HOSTING': 'yes' if net.get('hosting') else 'no',
            'TZ': browser.get('tz', ''), 'LANGUAGE': browser.get('language', ''), 'GPS': 'yes' if gps else 'no',
            'STREET': (here or {}).get('address', ''),
            'STREET_VIA': ((here or {}).get('via') or {}).get('device') or ('another device' if (here or {}).get('via') else ''),
            'UA': (ua[0] if ua else '')[:160], 'DEVICE': _device(db, vid),
            'COMPUTER': (computers_of(db, vid, user, brief=True) or [{}])[0] if f is None else {},
            'HOSTS': hosts,
            'REQUESTS': n('SELECT COUNT(*) FROM events WHERE uuid = ?', ev),
            'COOKIES': n('SELECT COUNT(*) FROM cookies WHERE uuid = ?'),
            'FINGERPRINTS': n('SELECT COUNT(DISTINCT hash) FROM fingerprints WHERE uuid = ?'),
            'ADDRESSES': addresses}


def recent(days=7, limit=300):
    """The visitors seen in the last DAYS days, newest first, each with its latest network and
    browser layers: for the security dashboard's Visitors view."""
    db = connect()
    since = int(time.time()) - int(days) * 86400
    return [_row(db, *v) for v in db.execute(
        'SELECT uuid, created, last_seen, site, role, linked_user, gpc, risk FROM visitors '
        'WHERE last_seen >= ? AND merged_into IS NULL ORDER BY last_seen DESC LIMIT ?', (since, int(limit))).fetchall()]


def _site_profiles(db, sc, since=0):
    """The accounts of a user's websites that signed in there (their logins on those websites only)."""
    if not sc.domains:
        return []
    by = {}
    for vid, ts, ip, d in db.execute("SELECT uuid, ts, ip, data FROM events WHERE kind = 'login' AND ts >= ?" + sc.sql() +
                                      ' ORDER BY ts', [since] + sc.domains):
        try:
            d = json.loads(d or '{}')
        except ValueError:
            continue
        name = d.get('user') or ''
        if not name:
            continue
        p = by.setdefault(name, {'USER': name, 'CREATED': ts, 'LOGINS': 0, 'STEPUPS': 0, 'places': set(), 'COUNTRIES': [],
                                 'visitors': set()})
        p['LOGINS'] += 1
        p['LAST_LOGIN'], p['LAST_IP'] = ts, ip or ''
        p['visitors'].add(_root(db, vid))
        if d.get('reasons') and not d.get('first'):
            p['STEPUPS'] += 1
        net = _layer(db, vid, 'ip', {'ts': [ts]})
        net = json.loads(net[2] or '{}') if net else {}
        p['places'].add((net.get('city'), net.get('region'), net.get('country')))
        if net.get('country') and net['country'] not in p['COUNTRIES']:
            p['COUNTRIES'].append(net['country'])
        p['LAST_PLACE'] = ', '.join(x for x in (net.get('city'), net.get('region'), net.get('country')) if x)
        p['LAST_NETWORK'] = net.get('as_org') or net.get('asn') or ''
    out = []
    for p in by.values():
        p['PLACES'], p['VISITORS'] = len(p.pop('places')), len(p.pop('visitors'))
        p['SITE'] = 'website'
        out.append(p)
    return sorted(out, key=lambda p: -p['LAST_LOGIN'])


def dashboard_for(user, days=7):
    """The Visitors view for panel user USER: their websites' visitors and their own."""
    db = connect()
    sc = Scope(db, user)
    since = int(time.time()) - int(days) * 86400
    rows = []
    for vid in sc.own | sc.visitors(db, since):
        v = db.execute('SELECT uuid, created, last_seen, site, role, linked_user, gpc, risk FROM visitors WHERE uuid = ?', (vid,)).fetchone()
        if not v:
            continue
        row = _row(db, *v, f=sc.view(db, vid))
        if row['LAST_SEEN'] >= since:
            rows.append(row)
    rows.sort(key=lambda r: -r['LAST_SEEN'])
    rows = rows[:300]
    flags = {}
    for r in rows:
        for x in r['FLAGS']:
            flags[x] = flags.get(x, 0) + 1
    logins = [d for (d,) in db.execute("SELECT data FROM events WHERE kind = 'login' AND ts >= ?" + sc.sql(), [since] + sc.domains)]
    logins += [d for (d,) in db.execute("SELECT e.data FROM events e JOIN user_visitors u ON u.uuid = e.uuid AND u.user = ? "
                                        "WHERE e.kind = 'login' AND e.site = 'panel' AND e.ts >= ?", (user, since))]
    mine = [p for p in profiles() if p['USER'] == user]
    c = conf()
    return {'ON': 'yes' if c.get('ON') == 'yes' else 'no', 'SCOPE': {'USER': user, 'DOMAINS': sc.domains},
            'SUMMARY': {'DAYS': days, 'VISITORS': len(rows), 'GUESTS': sum(r['ROLE'] == 'guest' for r in rows),
                        'LINKED': sum(r['ROLE'] != 'guest' for r in rows), 'RELINKED': 0, 'LOGINS': len(logins),
                        'STEPUPS': sum('"reasons": ["' in (d or '') for d in logins), 'FLAGS': flags,
                        'SITES': [d for d in sorted(sites()) if d in sc.domains],
                        'CONF': {k: c[k] for k in ('ON', 'GPC', 'PANEL_GPS', 'KEEP_DAYS') if k in c}},
            'VISITORS': rows, 'PROFILES': mine + [p for p in _site_profiles(db, sc) if p['USER'] != user]}


def us_visitors(user=None, days=7, blocked=()):
    """The visitors of the last DAYS days by US metro/micro area, in the shape of the security
    dashboard's US map: of USER's websites (Scope), or everybody's. BLOCKED: addresses shown as
    turned away."""
    rows = dashboard_for(user, days)['VISITORS'] if user else recent(days)
    now = int(time.time())
    blocked = set(blocked)
    areas, us, placed = {}, 0, 0
    for r in rows:
        if r['COUNTRY'] == 'US':
            us += 1
        if not r.get('METRO_CODE'):
            continue
        placed += 1
        g = areas.setdefault(r['METRO_CODE'], {'CODE': r['METRO_CODE'], 'NAME': r['METRO'], 'KIND': r['METRO_KIND'],
                                               'EVENTS': 0, 'VISITORS': 0, 'LAST': 0, 'RECENT': 0, 'ips': {}, 'nets': {},
                                               'GUESTS': 0, 'SIGNED_IN': 0, 'FLAGGED': 0})
        g['EVENTS'] += r['REQUESTS']
        g['VISITORS'] += 1
        g['GUESTS' if r['ROLE'] == 'guest' else 'SIGNED_IN'] += 1
        g['FLAGGED'] += 1 if r['FLAGS'] else 0
        g['LAST'] = max(g['LAST'], r['LAST_SEEN'])
        g['RECENT'] += 1 if r['LAST_SEEN'] >= now - 900 else 0
        if r['IP']:
            i = g['ips'].setdefault(r['IP'], {'IP': r['IP'], 'EVENTS': 0, 'NETWORK': r['NETWORK'], 'VISITORS': 0,
                                              'BANNED': 'yes' if r['IP'] in blocked else 'no', 'CITY': r['CITY'],
                                              'HOW': r['METRO_HOW'], 'FLAGS': []})
            i['EVENTS'] += r['REQUESTS']
            i['VISITORS'] += 1
            i['FLAGS'] = sorted(set(i['FLAGS']) | set(r['FLAGS']))
        if r['NETWORK']:
            g['nets'][r['NETWORK']] = g['nets'].get(r['NETWORK'], 0) + 1
    out = []
    for g in areas.values():
        ips, nets = g.pop('ips'), g.pop('nets')
        g.update({'ADDRESSES': len(ips), 'BANNED': sum(1 for i in ips.values() if i['BANNED'] == 'yes'),
                  'CROWDSEC': 0, 'CLOUDFLARE': 0, 'DECOYS': 0, 'AGO': now - g['LAST'],
                  'NETWORKS': [n for n, _ in sorted(nets.items(), key=lambda kv: -kv[1])[:3]],
                  'IPS': sorted(ips.values(), key=lambda i: -i['EVENTS'])[:15]})
        out.append(g)
    out.sort(key=lambda g: (-g['VISITORS'], g['NAME']))
    feed = [{'TS': r['LAST_SEEN'], 'IP': r['IP'], 'AREA': r['METRO'], 'CODE': r['METRO_CODE'], 'SITE': r['SITE'],
             'ROLE': r['ROLE'], 'USER': r['USER'], 'CITY': r['CITY'], 'FLAGS': r['FLAGS'],
             'BANNED': 'yes' if r['IP'] in blocked else 'no'}
            for r in sorted(rows, key=lambda r: -r['LAST_SEEN']) if r.get('METRO_CODE')][:40]
    return {'DAYS': int(days), 'NOW': now, 'EVENTS': sum(g['EVENTS'] for g in out), 'VISITORS': sum(g['VISITORS'] for g in out),
            'AREAS': out, 'DOTS': [], 'SERVER': {}, 'FEED': feed, 'US_ADDRESSES': us, 'US_PLACED': placed,
            'ALL': len(rows), 'RECENT': sum(g['RECENT'] for g in out)}


def find_for(user, key):
    """find(), for panel user USER: their own visitors in full (KEY is their name), else a visitor
    id, an address or a website account name, only as seen on their websites."""
    db = connect()
    sc = Scope(db, user)
    if key == user:
        return [describe(db, v, sc.view(db, v)) for v in [_root(db, u) for (u,) in db.execute(
            'SELECT uuid FROM user_visitors WHERE user = ? ORDER BY last DESC', (user,))]] if sc.signed_in else find(key)
    ids = []
    if re.fullmatch(r'[0-9a-f-]{36}', key or ''):
        ids.append(_root(db, key))
    elif sec._network(key) is not None:
        if sc.domains:
            ids += [_root(db, u) for (u,) in db.execute('SELECT DISTINCT uuid FROM events WHERE ip = ?' + sc.sql() +
                                                        ' ORDER BY ts DESC LIMIT 50', [key] + sc.domains)]
        ids += [u for (u,) in db.execute('SELECT DISTINCT uuid FROM events WHERE ip = ? ORDER BY ts DESC LIMIT 50', (key,))
                if _root(db, u) in sc.own | sc.signed_in]
    elif re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', key or '') and sc.domains:
        # a website account: the visitors that signed in to it on this user's websites
        for vid, d in db.execute("SELECT uuid, data FROM events WHERE kind = 'login'" + sc.sql(), sc.domains).fetchall():
            try:
                if json.loads(d or '{}').get('user') == key:
                    ids.append(_root(db, vid))
            except ValueError:
                pass
    out, seen = [], set()
    for vid in ids:
        vid = _root(db, vid)
        if vid in seen:
            continue
        seen.add(vid)
        f = sc.view(db, vid)
        if f is not None and not f['ts']:
            continue
        d = describe(db, vid, f)
        if d:
            out.append(d)
    return out


def profiles():
    """Every account's security profile in short: logins, places, browsers, the last login."""
    db = connect()
    out = []
    for user, created, last, logins, place in db.execute(
            'SELECT user, created, last_login, logins, last_place FROM profiles ORDER BY last_login DESC').fetchall():
        p = json.loads(place or '{}')
        steps = 0
        for (d,) in db.execute("SELECT e.data FROM events e JOIN user_visitors u ON u.uuid = e.uuid AND u.user = ? "
                               "WHERE e.kind = 'login'", (user,)):
            d = json.loads(d or '{}')
            if d.get('user') == user and d.get('reasons') and not d.get('first'):
                steps += 1
        out.append({'USER': user, 'CREATED': created, 'LAST_LOGIN': last, 'LOGINS': logins,
                    'PLACES': db.execute('SELECT COUNT(*) FROM profile_places WHERE user = ?', (user,)).fetchone()[0],
                    'COUNTRIES': [r[0] for r in db.execute("SELECT DISTINCT country FROM profile_places WHERE user = ? AND country != ''", (user,))],
                    'VISITORS': db.execute('SELECT COUNT(*) FROM user_visitors WHERE user = ?', (user,)).fetchone()[0],
                    'STEPUPS': steps, 'LAST_IP': p.get('ip', ''),
                    'LAST_PLACE': ', '.join(x for x in (p.get('city'), p.get('region'), p.get('country')) if x),
                    'LAST_NETWORK': p.get('as_org') or p.get('asn') or ''})
    return out


def dashboard(days=7):
    """The Visitors view in one answer."""
    on = conf().get('ON') == 'yes'
    return {'ON': 'yes' if on else 'no', 'SUMMARY': summary(days), 'VISITORS': recent(days), 'PROFILES': profiles()}


def purge():
    """Guests never linked to an account and not seen for KEEP_DAYS go, with all they left; events
    older than 400 days go for everyone. Returns how many visitors went."""
    keep = max(7, int(conf().get('KEEP_DAYS') or 180))
    now = int(time.time())
    db = connect()
    db.execute('BEGIN IMMEDIATE')
    try:
        old = [r[0] for r in db.execute('SELECT uuid FROM visitors WHERE linked_user IS NULL AND last_seen < ?', (now - keep * 86400,))]
        import hcp_browserblock
        kept = {_root(db, v) for v in hcp_browserblock.visitors()}        # somebody blocks them: they stay known
        old = [v for v in old if v not in kept]
        for i in range(0, len(old), 500):
            part = old[i:i + 500]
            q = ','.join('?' * len(part))
            for table in ('cookies', 'fingerprints', 'locations', 'events'):
                db.execute('DELETE FROM %s WHERE uuid IN (%s)' % (table, q), part)
            db.execute('DELETE FROM visitors WHERE uuid IN (%s) OR merged_into IN (%s)' % (q, q), part + part)
        db.execute('DELETE FROM events WHERE ts < ?', (now - 400 * 86400,))
        db.execute('COMMIT')
    except Exception:
        db.execute('ROLLBACK')
        raise
    return len(old)


def summary(days=7):
    db = connect()
    since = int(time.time()) - days * 86400
    one = lambda sql, a=(): db.execute(sql, a).fetchone()[0]
    flags = {}
    for (risk,) in db.execute('SELECT risk FROM visitors WHERE last_seen >= ? AND merged_into IS NULL', (since,)):
        for f in json.loads(risk or '{}').get('flags') or []:
            flags[f] = flags.get(f, 0) + 1
    return {'DAYS': days, 'VISITORS': one('SELECT COUNT(*) FROM visitors WHERE last_seen >= ? AND merged_into IS NULL', (since,)),
            'GUESTS': one("SELECT COUNT(*) FROM visitors WHERE last_seen >= ? AND merged_into IS NULL AND role = 'guest'", (since,)),
            'LINKED': one('SELECT COUNT(*) FROM visitors WHERE last_seen >= ? AND linked_user IS NOT NULL', (since,)),
            'RELINKED': one('SELECT COUNT(*) FROM visitors WHERE merged_into IS NOT NULL AND last_seen >= ?', (since,)),
            'LOGINS': one("SELECT COUNT(*) FROM events WHERE kind = 'login' AND ts >= ?", (since,)),
            'STEPUPS': one("SELECT COUNT(*) FROM events WHERE kind = 'login' AND ts >= ? AND data LIKE '%\"reasons\": [\"%'", (since,)),
            'FLAGS': flags, 'SITES': sorted(sites()), 'CONF': {k: v for k, v in conf().items()}}


# ------------------------------------------------------------------ street addresses of GPS positions
# A GPS position gets the addresses near it, from the best records that cover it: a county's own
# address points (the 911 addressing records), then the US National Address Database, then
# OpenStreetMap's Nominatim. Which one is shown as the visitor's address depends on how sure the
# browser was: within PRECISE_M a house, else only the street it was near (a PC without GPS guesses
# from Wi-Fi, often 100-300 m out, which is a dozen houses).

ADDRESS_SOURCES = [
    # name, ArcGIS layer with address points, box it covers (S, N, W, E), field names
    {'name': 'Pasco County, FL address points',
     'url': 'https://services6.arcgis.com/Mo4MddfRHpFwT7UF/ArcGIS/rest/services/PascoMapper_Addresses/FeatureServer/16',
     'box': (28.17, 28.49, -82.92, -82.05),
     'fields': {'number': 'ADDRESS_NUMBER', 'street': 'FULL_STREET_NAME', 'unit': 'UNIT_IDENTIFIER',
                'city': 'MAILING_CITY', 'postcode': 'ZIP_CODE5', 'region': 'STATE'}},
    {'name': 'US National Address Database',
     'url': 'https://services.arcgis.com/xOi1kZaI0eWDREZv/ArcGIS/rest/services/Address_Points_from_National_Address_Database_view/FeatureServer/0',
     'box': (17.5, 72.0, -180.0, -64.0),
     'fields': {'number': 'AddNo_Full', 'street': 'StNam_Full', 'unit': 'Unit',
                'city': 'Post_City', 'postcode': 'Zip_Code', 'region': 'State'}},
]
# more counties: a JSON list like the above in this file
ADDRESS_SOURCES_FILE = os.path.join(HESTIA, 'conf', 'footprint-addresses.json')
GEO_URL = 'https://nominatim.openstreetmap.org/reverse'
GEO_UA = 'hestia-footprint/1.0 (HestiaCP kit, self-hosted)'
GEO_LOCK = os.path.join(STATE, 'geocode.lock')
GEO_RETRY = 3600             # a lookup that failed is tried again after an hour
GEO_KEEP = 180 * 86400       # addresses are looked up again after half a year
PRECISE_M = 30               # a browser this sure (and an address point this close): the house
NEAR_M = 60                  # address points looked for this far around the position (at least)
# Google's Geocoding API, first when there is a key (v-change-sys-footprint-geocoder). Google lets
# its answers be kept 30 days, so they are asked again after that.
GOOGLE_KEY_FILE = os.path.join(HESTIA, 'conf', 'footprint-google.key')
GOOGLE_URL = 'https://maps.googleapis.com/maps/api/geocode/json'
GOOGLE_SOURCE = 'Google Maps'
GOOGLE_KEEP = 30 * 86400


def _google_key():
    try:
        with open(GOOGLE_KEY_FILE, encoding='utf-8') as f:
            k = f.read().strip()
        return k if re.fullmatch(r'[A-Za-z0-9_-]{20,100}', k) else ''
    except OSError:
        return ''


GOOGLE_LAST_FILE = GOOGLE_KEY_FILE + '.last'


def google_last():
    """Google's last answer: {time, status, message}, or {} when not asked since the key was set."""
    try:
        with open(GOOGLE_LAST_FILE, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _google_note(status, message=''):
    try:
        with open(GOOGLE_LAST_FILE + '.new', 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump({'time': int(time.time()), 'status': status, 'message': str(message)[:300]}, f)
        os.replace(GOOGLE_LAST_FILE + '.new', GOOGLE_LAST_FILE)
    except OSError:
        pass


def _google(lat, lng, key):
    """Google's addresses at a position, nearest first (street addresses and buildings only)."""
    q = urllib.parse.urlencode({'latlng': '%.6f,%.6f' % (lat, lng), 'key': key, 'language': 'en',
                                'result_type': 'street_address|premise|subpremise'})
    try:
        with urllib.request.urlopen(urllib.request.Request(GOOGLE_URL + '?' + q, headers={'User-Agent': GEO_UA}), timeout=10) as r:
            d = json.loads(r.read(1 << 20).decode('utf-8', 'replace'))
    except urllib.error.HTTPError as ex:
        _google_note('HTTP %s' % ex.code, ex.reason)
        raise
    except Exception as ex:
        _google_note('unreachable', type(ex).__name__)
        raise
    status = str(d.get('status') or 'no status')
    _google_note(status, d.get('error_message') or '')
    if status == 'ZERO_RESULTS':
        return []
    if status != 'OK':
        # the key refused, over the quota: the other sources answer, and the reason is kept
        raise ValueError('%s %s' % (status, str(d.get('error_message') or '')[:100]))
    out = []
    for res in d.get('results') or []:
        parts = {}
        for c in res.get('address_components') or []:
            for t in c.get('types') or []:
                parts.setdefault(t, c)
        get = lambda t, short=False: str((parts.get(t) or {}).get('short_name' if short else 'long_name') or '')
        loc = (res.get('geometry') or {}).get('location') or {}
        if not get('route') or not isinstance(loc.get('lat'), (int, float)):
            continue
        out.append({'number': get('street_number'), 'street': get('route'), 'unit': get('subpremise'),
                    'city': get('locality') or get('postal_town') or get('sublocality') or get('administrative_area_level_2'),
                    'region': get('administrative_area_level_1', True), 'postcode': get('postal_code'),
                    'country': get('country', True), 'lat': round(loc['lat'], 6), 'lng': round(loc['lng'], 6),
                    'distance_m': round(_m(lat, lng, loc['lat'], loc['lng']), 1),
                    'kind': (res.get('geometry') or {}).get('location_type', '')})
    out.sort(key=lambda c: c['distance_m'])
    return out[:8]


def _sources():
    try:
        with open(ADDRESS_SOURCES_FILE, encoding='utf-8') as f:
            extra = [s for s in json.load(f) if isinstance(s, dict) and s.get('url', '').startswith('https://')]
    except (OSError, ValueError):
        extra = []
    return extra + ADDRESS_SOURCES


def _geo_key(lat, lng):
    """About a metre: positions that close share one lookup."""
    return '%.5f,%.5f' % (float(lat), float(lng))


def _m(a, b, c, d):
    return _km((a, b), (c, d)) * 1000


def _title(s):
    s = str(s or '').strip()
    return s.title() if s.isupper() else s


def _arcgis(src, lat, lng, radius):
    """The address points of one ArcGIS layer within RADIUS metres, nearest first."""
    f = src['fields']
    q = urllib.parse.urlencode({'geometry': '%.6f,%.6f' % (lng, lat), 'geometryType': 'esriGeometryPoint', 'inSR': 4326,
                                'spatialRel': 'esriSpatialRelIntersects', 'distance': int(radius), 'units': 'esriSRUnit_Meter',
                                'outFields': ','.join(v for v in f.values() if v), 'returnGeometry': 'true', 'outSR': 4326,
                                'resultRecordCount': 200, 'f': 'json'})
    req = urllib.request.Request(src['url'] + '/query?' + q, headers={'User-Agent': GEO_UA})
    with urllib.request.urlopen(req, timeout=12) as r:
        d = json.loads(r.read(2 << 20).decode('utf-8', 'replace'))
    if d.get('error'):
        raise ValueError(str(d['error'].get('message') or d['error'])[:120])
    out = []
    for feat in d.get('features') or []:
        g, a = feat.get('geometry') or {}, feat.get('attributes') or {}
        if not isinstance(g.get('x'), (int, float)) or not a.get(f['street']):
            continue
        get = lambda k: str(a.get(f.get(k)) or '').strip() if f.get(k) else ''
        out.append({'number': get('number'), 'street': _title(get('street')), 'unit': get('unit'),
                    'city': _title(get('city')), 'region': get('region').upper(), 'postcode': get('postcode')[:5],
                    'country': 'US', 'lat': round(g['y'], 6), 'lng': round(g['x'], 6),
                    'distance_m': round(_m(lat, lng, g['y'], g['x']), 1)})
    out.sort(key=lambda c: c['distance_m'])
    seen, uniq = set(), []
    for c in out:
        k = (c['number'], c['street'], c['unit'])
        if k not in seen:
            seen.add(k)
            uniq.append(c)
    return uniq[:8]


def _nominatim(lat, lng):
    """OpenStreetMap's answer, at most one a second across every process (its usage policy)."""
    import fcntl
    q = urllib.parse.urlencode({'format': 'jsonv2', 'lat': '%.6f' % lat, 'lon': '%.6f' % lng, 'zoom': 18,
                                'addressdetails': 1, 'accept-language': 'en'})
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(GEO_LOCK, 'a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        wait = 1.1 - (time.time() - os.path.getmtime(GEO_LOCK))
        if wait > 0:
            time.sleep(wait)
        try:
            req = urllib.request.Request(GEO_URL + '?' + q, headers={'User-Agent': GEO_UA, 'Accept': 'application/json'})
            with urllib.request.urlopen(req, timeout=8) as r:
                d = json.loads(r.read(65536).decode('utf-8', 'replace'))
        finally:
            os.utime(GEO_LOCK)
    if not isinstance(d, dict) or d.get('error'):
        return []
    a = d.get('address') if isinstance(d.get('address'), dict) else {}
    pick = lambda *ks: next((str(a[k]) for k in ks if a.get(k)), '')
    try:
        dist = round(_m(lat, lng, float(d['lat']), float(d['lon'])), 1)
    except (KeyError, TypeError, ValueError):
        dist = None
    road = pick('road', 'pedestrian', 'footway', 'path', 'cycleway', 'residential')
    if not road:
        return []
    return [{'number': pick('house_number'), 'street': road, 'unit': '',
             'city': pick('city', 'town', 'village', 'hamlet', 'municipality', 'suburb', 'county'),
             'region': pick('state', 'province', 'region'), 'postcode': pick('postcode'),
             'country': pick('country_code').upper(), 'distance_m': dist}]


def _lookup(lat, lng, accuracy):
    """The addresses near a position from the first source that has any: {source, candidates}."""
    radius = max(NEAR_M, min(float(accuracy or 0), 250))
    errors = []
    key = _google_key()
    if key:
        try:
            c = _google(lat, lng, key)
            if c:
                return {'source': GOOGLE_SOURCE, 'candidates': c}
        except Exception as ex:
            errors.append('Google: %s' % (str(ex)[:120] if isinstance(ex, ValueError) else type(ex).__name__))
    for src in _sources():
        s, n, w, e = src.get('box') or (-90, 90, -180, 180)
        if not (s <= lat <= n and w <= lng <= e):
            continue
        try:
            c = _arcgis(src, lat, lng, radius)
        except Exception as ex:
            errors.append('%s: %s' % (src['name'], type(ex).__name__))
            continue
        if c:
            return {'source': src['name'], 'candidates': c}
    try:
        c = _nominatim(lat, lng)
    except Exception as ex:
        errors.append('OpenStreetMap: %s' % type(ex).__name__)
        c = []
    if c:
        return {'source': 'OpenStreetMap (Nominatim)', 'candidates': c}
    return {'error': '; '.join(errors) or 'no address near'}


def _line(c, with_number=True):
    first = ' '.join(x for x in ((c.get('number') if with_number else ''), c.get('street'),
                                 ('#' + c['unit']) if with_number and c.get('unit') else '') if x)
    return ', '.join(x for x in (first, c.get('city'), ' '.join(x for x in (c.get('region'), c.get('postcode')) if x),
                                 c.get('country')) if x)


def street(db, lat, lng, accuracy=None, fetch=True):
    """The address at a GPS position, from the cache or (fetch, GEOCODE on) looked up and kept.
    None when unknown; else {address, precision (house|street), source, distance_m, nearby, fresh}."""
    key = _geo_key(lat, lng)
    now = int(time.time())
    row = db.execute('SELECT ts, data FROM addresses WHERE key = ?', (key,)).fetchone()
    d = json.loads(row[1] or '{}') if row else None
    fresh = False
    keep = GOOGLE_KEEP if d and d.get('source') == GOOGLE_SOURCE else GEO_KEEP
    stale = d is None or (d.get('candidates') and now - row[0] > keep) or (d.get('error') and now - row[0] > GEO_RETRY) \
        or (not d.get('candidates') and not d.get('error'))
    if stale and fetch and conf().get('GEOCODE', 'on') != 'off':
        d = _lookup(float(lat), float(lng), accuracy)
        db.execute('INSERT INTO addresses (key, ts, data) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET ts = excluded.ts, data = excluded.data',
                   (key, now, json.dumps(d)))
        fresh = True
    if not d or not d.get('candidates'):
        return None
    cands = d['candidates']
    best = cands[0]
    acc = float(accuracy or 0)
    near = best.get('distance_m')
    house = acc and acc <= PRECISE_M and best.get('number') and (near is None or near <= PRECISE_M)
    out = {'source': d.get('source', ''), 'distance_m': near, 'fresh': fresh,
           'precision': 'house' if house else 'street',
           'address': _line(best) if house else 'Near ' + _line(best, with_number=False),
           'nearby': [_line(c) for c in cands[:5] if c.get('number')]}
    return out


def sharper(db, user, lat, lng, accuracy, address, days=30):
    """A rough GPS fix (a computer's Wi-Fi estimate) of USER: the address of the account's own
    precise fix (a phone's GPS) of the last DAYS days that falls inside its circle, when there is
    one, marked VIA; else ADDRESS as it is."""
    try:
        acc = float(accuracy or 0)
        here = (float(lat), float(lng))
    except (TypeError, ValueError):
        return address
    if not user or acc <= PRECISE_M or (address or {}).get('precision') == 'house':
        return address
    for uuid_, ts, d in db.execute(
            "SELECT l.uuid, l.ts, l.data FROM locations l JOIN visitors v ON v.uuid = l.uuid "
            "WHERE l.tier = 'gps' AND v.linked_user = ? AND l.ts >= ? ORDER BY l.ts DESC LIMIT 200",
            (user, int(time.time()) - days * 86400)).fetchall():
        try:
            g = json.loads(d or '{}')
            if float(g.get('accuracy_meters') or 1e9) > PRECISE_M or _km(here, (g['lat'], g['lng'])) * 1000 > acc:
                continue
        except (KeyError, TypeError, ValueError):
            continue
        a = street(db, g['lat'], g['lng'], g.get('accuracy_meters'), fetch=False)
        if a and a.get('precision') == 'house':
            dev = _device(db, _root(db, uuid_)) or {}
            return dict(a, via={'visitor': _root(db, uuid_), 'ts': ts, 'accuracy_m': round(float(g['accuracy_meters'])),
                                'device': dev.get('LABEL') or dev.get('TYPE') or '', 'rough': address.get('address') if address else ''})
    return address


def geocode_pending(limit=20, days=30):
    """Looks up the GPS positions of the last DAYS days that have no address yet. Returns how many."""
    if conf().get('GEOCODE', 'on') == 'off':
        return 0
    db = connect()
    try:
        return _geocode_pending(db, limit, days)
    finally:
        db.close()


def _geocode_pending(db, limit, days):
    done, seen = 0, set()
    google = bool(_google_key())
    for (d,) in db.execute("SELECT data FROM locations WHERE tier = 'gps' AND ts >= ? ORDER BY ts DESC",
                           (int(time.time()) - days * 86400,)).fetchall():
        try:
            g = json.loads(d or '{}')
            key = _geo_key(g['lat'], g['lng'])
        except (KeyError, TypeError, ValueError):
            continue
        if key in seen:
            continue
        seen.add(key)
        row = db.execute('SELECT ts, data FROM addresses WHERE key = ?', (key,)).fetchone()
        if row:
            # with a Google key: an address another source gave is asked of Google once (a failed
            # Google lookup waits the usual hour before it is tried again)
            try:
                had = json.loads(row[1] or '{}')
            except ValueError:
                had = {}
            if not google or had.get('source') == GOOGLE_SOURCE or (had.get('google_tried') or 0) > time.time() - GEO_RETRY:
                continue
            new = _lookup(float(g['lat']), float(g['lng']), g.get('accuracy_meters'))
            if new.get('source') == GOOGLE_SOURCE:
                db.execute('UPDATE addresses SET ts = ?, data = ? WHERE key = ?', (int(time.time()), json.dumps(new), key))
            else:
                db.execute('UPDATE addresses SET data = ? WHERE key = ?', (json.dumps(dict(had, google_tried=int(time.time()))), key))
            done += 1
            if done >= limit:
                break
            continue
        street(db, g['lat'], g['lng'], g.get('accuracy_meters'))
        done += 1
        if done >= limit:
            break
    return done


def _geocoder():
    """The service's background thread: new GPS positions get their address within a minute."""
    while True:
        try:
            geocode_pending()
        except Exception:
            pass
        _tidy()
        time.sleep(45)


def _tidy():
    """Frees the database connections the service's work left behind. Python frees a dropped
    sqlite3 connection only when its garbage collector next runs; a service this quiet almost
    never sets it off, so the connections (memory and two open files each) piled up until the
    service ran out of open files and of its memory limit. Run after each request and each
    pass of the background thread."""
    try:
        gc.collect()
    except Exception:
        pass


# ------------------------------------------------------------------ the local service for websites

def serve():
    """127.0.0.1:PORT, behind nginx (v-add-web-footprint):
      GET  /.well-known/hestia-footprint/fp.js     the page's script
      POST /.well-known/hestia-footprint/collect   what the script sends (sets the cookie)
      POST /footprint/visit | /footprint/stitch    for the website's own server, with its token
    nginx passes X-Real-IP and X-Footprint-Site; only requests from this machine are answered."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        server_version = 'hestia-footprint'
        sys_version = ''

        def log_message(self, *a):
            pass

        def _send(self, code, body=b'', kind='application/json', cookie='', domain=''):
            self.send_response(code)
            if body:
                self.send_header('Content-Type', kind)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            if cookie:
                if domain:
                    # the one this address kept for itself goes: the browser then sends only the shared one
                    self.send_header('Set-Cookie', '%s=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax' % COOKIE)
                self.send_header('Set-Cookie', '%s=%s; Max-Age=%d; Path=/; %sSecure; HttpOnly; SameSite=Lax' % (
                    COOKIE, cookie, COOKIE_DAYS * 86400, 'Domain=%s; ' % domain if domain else ''))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _cookie(self):
            return ','.join(re.findall(r'(?:^|;\s*)%s=([0-9a-f.]+)' % COOKIE, self.headers.get('Cookie') or '')[:6])

        def _site(self):
            site = (self.headers.get('X-Footprint-Site') or '').lower()
            return site if site in sites() else None

        def _body(self):
            n = int(self.headers.get('Content-Length') or 0)
            if n <= 0 or n > MAX_BODY:
                raise Fail(sec.E_INVALID, 'body size')
            return json.loads(self.rfile.read(n).decode('utf-8', 'replace'))

        def do_GET(self):
            try:
                return self._get()
            finally:
                _tidy()

        def do_POST(self):
            try:
                return self._post()
            finally:
                _tidy()

        def _get(self):
            if self.client_address[0] not in ('127.0.0.1', '::1'):
                return self._send(403)
            # the device check (hcp_devcheck): only from its own nginx, which knows the secret
            if self.path.split('?')[0] == '/devicecheck':
                try:
                    import hcp_devcheck as dc
                    from urllib.parse import parse_qs
                    if not dc.secret_ok(self.headers.get('X-Hcp-Dc-Key') or ''):
                        return self._send(403)
                    q = parse_qs(self.path.partition('?')[2])
                    dc.record((q.get('c') or [''])[0], self.headers.get('X-Hcp-Dc-Verify') or '',
                              self.headers.get('X-Hcp-Dc-Serial') or '', self.headers.get('X-Hcp-Dc-Fp') or '',
                              self.headers.get('X-Real-IP') or '')
                except Exception:
                    pass
                return self._send(204)
            if self.path.split('?')[0] == '/.well-known/hestia-footprint/fp.js' and self._site():
                try:
                    with open(JS_PATH, 'rb') as f:
                        head = 'window.HCP_FP_CONF=%s;\n' % json.dumps({'gpc': conf().get('GPC', 'honor')})
                        return self._send(200, head.encode() + f.read(), 'text/javascript; charset=utf-8')
                except OSError:
                    return self._send(404)
            return self._send(404)

        def _post(self):
            if self.client_address[0] not in ('127.0.0.1', '::1'):
                return self._send(403)
            path = self.path.split('?')[0]
            try:
                if path == '/.well-known/hestia-footprint/collect':
                    site = self._site()
                    if not site or not conf().get('ON') == 'yes':
                        return self._send(404)
                    ip = self.headers.get('X-Real-IP') or self.client_address[0]
                    sent, host = self._cookie(), self.headers.get('X-Footprint-Host') or ''
                    r = telemetry(site, sent, ip, self._body(), ua=self.headers.get('User-Agent') or '',
                                  cf_country=self.headers.get('CF-IPCountry') or '', gpc=self.headers.get('Sec-GPC') == '1',
                                  host=host)
                    domain = cookie_domain(site, host)
                    # a website that shares its cookie (cookie_domain) sets it again each time the
                    # script reports, once per browser session: the cookie a browser kept for
                    # this one address moves under the shared name
                    keep = r['COOKIE'] or (sent if domain and unsign(sent) else '')
                    return self._send(204, cookie=keep, domain=domain)
                if path in ('/footprint/visit', '/footprint/stitch'):
                    site = site_of_token(self.headers.get('X-Footprint-Token') or '')
                    if not site:
                        return self._send(401, b'{"error":"token"}')
                    b = self._body()
                    if path == '/footprint/visit':
                        r = visit(site, _clip(b.get('ip'), 64), _clip(b.get('cookie'), 400), _clip(b.get('route')), _clip(b.get('referrer')),
                                  _clip(b.get('ua')), _clip(b.get('lang'), 120), _clip(b.get('cf_country'), 2), _clip(b.get('ja3'), 64),
                                  _clip(b.get('ja4'), 64), bool(b.get('gpc')), host=_clip(b.get('host'), 253))
                    else:
                        r = stitch(site, _clip(b.get('user'), 64), _clip(b.get('role'), 20), _clip(b.get('cookie'), 400),
                                   _clip(b.get('ip'), 64), _clip(b.get('ua')))
                    return self._send(200, json.dumps(r).encode())
            except (Fail, ValueError, KeyError, TypeError) as e:
                return self._send(400, json.dumps({'error': str(e)[:200]}).encode())
            except Exception as e:
                return self._send(500, json.dumps({'error': type(e).__name__}).encode())
            return self._send(404)

    port = int(conf().get('PORT') or 8792)
    import threading
    threading.Thread(target=_geocoder, daemon=True).start()
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()


# ------------------------------------------------------------------ websites (nginx)

INCLUDE = 'hestia_footprint'
NGINX_TEXT = '''# v-add-web-footprint: visitor footprints (hcp_footprint) for this website
location ^~ /.well-known/hestia-footprint/ {
    access_log off;
    client_max_body_size 16k;
    proxy_pass http://127.0.0.1:%(port)s;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Footprint-Site "%(domain)s";
    proxy_set_header X-Footprint-Host $host;
    proxy_set_header CF-IPCountry $http_cf_ipcountry;
    proxy_set_header Sec-GPC $http_sec_gpc;
}
'''
# every page of the website loads the script (v-add-web-footprint all). nginx can only put it in
# a page that reaches it uncompressed, so the backend is asked for pages without compression; a
# proxy_set_header here takes the place of those nginx.conf gives every website, which are
# repeated (unless the website's own configuration already sets its own at this level).
INJECT_TEXT = '''# every page asks the visitor, for security purposes, to share their location (hcp-footprint.js)
%(headers)sproxy_set_header Accept-Encoding "";
sub_filter '</head>' '<script src="/.well-known/hestia-footprint/fp.js"$hcp_fp_nonce defer></script></head>';
sub_filter_once on;
# ($hcp_fp_nonce: the page's own one-time code, where its Content-Security-Policy asks for one)
# a website whose own header turns location off would keep the browser from asking: only that part
# of the header is changed (POLICY_FILE), the rest is sent as the website gave it
proxy_hide_header Permissions-Policy;
proxy_hide_header Feature-Policy;
fastcgi_hide_header Permissions-Policy;
fastcgi_hide_header Feature-Policy;
%(added)sadd_header Permissions-Policy $hcp_fp_permissions_policy always;
add_header Feature-Policy $hcp_fp_feature_policy always;
'''
POLICY_FILE = '/etc/nginx/conf.d/hestia-footprint-policy.conf'
POLICY_TEXT = r'''# v-add-web-footprint all: a website's own header may turn location off, and the browser then never
# asks the visitor. geolocation=() becomes geolocation=(self); everything else stays as it was.
map $upstream_http_permissions_policy $hcp_fp_permissions_policy {
    default $upstream_http_permissions_policy;
    "~*^(?<hcp_pp_a>.*\bgeolocation\s*=\s*)\(\s*\)(?<hcp_pp_b>.*)$" "${hcp_pp_a}(self)${hcp_pp_b}";
}
map $upstream_http_feature_policy $hcp_fp_feature_policy {
    default $upstream_http_feature_policy;
    "~*^(?<hcp_fe_a>.*\bgeolocation\s+)'none'(?<hcp_fe_b>.*)$" "${hcp_fe_a}'self'${hcp_fe_b}";
}
# a website whose Content-Security-Policy only runs scripts with the page's one-time code (Nextcloud):
# the script is given that code, and the policy stays as the website sent it
map $upstream_http_content_security_policy $hcp_fp_nonce {
    default "";
    "~*script-src[^;]*'nonce-(?<hcp_csp_n>[A-Za-z0-9+/_=-]+)'" ' nonce="$hcp_csp_n"';
}
'''
# websites that are not pages of their own: the security dashboard's address (the panel asks there)
SKIP_PROXY = ('hestia-security',)


def _web_conf_dir(user, domain):
    return os.path.join('/home', user, 'conf', 'web', domain)


def _http_headers(directive='proxy_set_header'):
    """The proxy_set_header (or add_header) lines nginx.conf gives every website."""
    try:
        text = open('/etc/nginx/nginx.conf', encoding='utf-8').read()
    except OSError:
        return []
    out, depth = [], 0
    for line in text.split('\n'):
        bare = line.split('#', 1)[0]
        m = re.match(r'\s*%s\s+(.+?);\s*$' % directive, bare)
        if m and depth == 1:
            out.append('%s %s;' % (directive, re.sub(r'\s+', ' ', m.group(1))))
        depth += bare.count('{') - bare.count('}')
    return out


def _server_sets_headers(conf_path, skip, directive='proxy_set_header'):
    """Whether the server block of a website's nginx file (with what it includes, but not SKIP)
    sets proxy_set_header (or add_header) itself, outside its locations."""
    def lines(path, seen):
        try:
            text = open(path, encoding='utf-8').read()
        except OSError:
            return
        for line in text.split('\n'):
            bare = line.split('#', 1)[0]
            inc = re.match(r'\s*include\s+(\S+?);', bare)
            if inc:
                for p in sorted(glob.glob(inc.group(1))):
                    if os.path.basename(p) != skip and p not in seen:
                        seen.add(p)
                        yield from lines(p, seen)
                continue
            yield bare
    depth = 0
    for bare in lines(conf_path, set()):
        if depth == 1 and re.match(r'\s*%s\s' % directive, bare):
            return True
        depth += bare.count('{') - bare.count('}')
    return False


def web_domains():
    """(user, domain, proxy template) of every website on the server."""
    out = []
    for path in sorted(glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'web.conf'))):
        user = path.split(os.sep)[-2]
        for line in open(path, encoding='utf-8'):
            d = re.search(r"DOMAIN='([^']+)'", line)
            if d:
                p = re.search(r"PROXY='([^']*)'", line)
                out.append((user, d.group(1), p.group(1) if p else ''))
    return out


def _web_texts(user, domain, inject):
    """{path: text} of the website's nginx part."""
    folder = _web_conf_dir(user, domain)
    base = NGINX_TEXT % {'port': int(conf().get('PORT') or 8792), 'domain': domain}
    out = {}
    for name, main in (('nginx.conf_' + INCLUDE, 'nginx.conf'), ('nginx.ssl.conf_' + INCLUDE, 'nginx.ssl.conf')):
        text = base
        if inject:
            # what nginx.conf gives every website is lost once a website sets one of its own
            lost = {d: '' if _server_sets_headers(os.path.join(folder, main), name, d) else ''.join(h + '\n' for h in _http_headers(d))
                    for d in ('proxy_set_header', 'add_header')}
            text += '\n' + INJECT_TEXT % {'headers': lost['proxy_set_header'], 'added': lost['add_header']}
        out[os.path.join(folder, name)] = text
    return out


def _read(path):
    try:
        return open(path, encoding='utf-8').read()
    except OSError:
        return None


def web_current(user, domain):
    """Whether the website asks its visitors with the nginx part of this version of the kit."""
    return sites().get(domain, {}).get('INJECT') == 'yes' and _read(POLICY_FILE) == POLICY_TEXT and \
        all(_read(p) == t for p, t in _web_texts(user, domain, True).items())


def web_add(user, domain, inject=False):
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', user) or not re.fullmatch(r'[a-z0-9.-]{1,253}', domain):
        raise Fail(sec.E_INVALID, 'user or domain')
    if not os.path.exists(os.path.join(HESTIA, 'data', 'users', user, 'web.conf')) or \
            "DOMAIN='%s'" % domain not in open(os.path.join(HESTIA, 'data', 'users', user, 'web.conf'), encoding='utf-8').read():
        raise Fail(sec.E_NOTEXIST, '%s is not a web domain of %s' % (domain, user))
    s = sites()
    entry = s.get(domain) or {'TOKEN': secrets.token_hex(24)}
    entry['USER'] = user
    if inject:
        entry['INJECT'] = 'yes'
    else:
        entry['OWN'] = 'yes'                   # given footprints on its own: kept without ALL_SITES
    s[domain] = entry
    save_sites(s)
    if entry.get('INJECT') == 'yes' and _read(POLICY_FILE) != POLICY_TEXT:
        with open(POLICY_FILE, 'w', encoding='utf-8') as f:
            f.write(POLICY_TEXT)
    for path, text in _web_texts(user, domain, entry.get('INJECT') == 'yes').items():
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
    return entry['TOKEN']


def web_delete(user, domain):
    s = sites()
    s.pop(domain, None)
    save_sites(s)
    for name in ('nginx.conf_' + INCLUDE, 'nginx.ssl.conf_' + INCLUDE):
        try:
            os.remove(os.path.join(_web_conf_dir(user, domain), name))
        except OSError:
            pass


def _nginx_ok():
    return subprocess.run(['nginx', '-t'], capture_output=True).returncode == 0


def web_add_all():
    """Every website asks its visitors (ALL_SITES), each one checked by nginx on its own: one
    nginx refuses is taken out again and named. Returns (added, refused, skipped)."""
    c = conf()
    if c.get('ON') != 'yes':
        raise Fail(sec.E_NOTEXIST, 'visitor footprints are off: v-change-sys-footprint on')
    c['ALL_SITES'] = 'yes'
    write_conf(c)
    added, refused, skipped = [], [], []
    have = sites()
    for user, domain, proxy in web_domains():
        if proxy in SKIP_PROXY:
            skipped.append(domain)
            continue
        if web_current(user, domain):
            continue
        was = have.get(domain)
        before = {p: _read(p) for p in _web_texts(user, domain, True)}
        web_add(user, domain, inject=True)
        if _nginx_ok():
            added.append(domain)
        else:
            if was and was.get('INJECT') == 'yes' and any(before.values()):
                for p, t in before.items():    # it asked already: back to the part it had
                    if t is None:
                        os.remove(p)
                    else:
                        with open(p, 'w', encoding='utf-8') as f:
                            f.write(t)
            elif was:
                s = sites()
                s[domain] = was
                save_sites(s)
                web_add(user, domain)          # back as it was, without the script in its pages
                if was.get('OWN') != 'yes':
                    s = sites()
                    s[domain].pop('OWN', None)
                    save_sites(s)
            else:
                web_delete(user, domain)
            refused.append(domain)
    if added:
        subprocess.run(['systemctl', 'reload', 'nginx'], check=False)
    return added, refused, skipped


def web_delete_all():
    """No website asks any more; websites given footprints one by one keep them, without the bar."""
    c = conf()
    c['ALL_SITES'] = 'no'
    write_conf(c)
    gone = []
    for domain, entry in list(sites().items()):
        if entry.get('INJECT') == 'yes':
            if entry.get('OWN') == 'yes':
                s = sites()
                s[domain].pop('INJECT', None)
                save_sites(s)
                web_add(entry.get('USER', ''), domain)
            else:
                web_delete(entry.get('USER', ''), domain)
            gone.append(domain)
    if gone and _nginx_ok():
        subprocess.run(['systemctl', 'reload', 'nginx'], check=False)
    return gone


if __name__ == '__main__':
    import sys
    if sys.argv[1:2] == ['serve']:
        serve()
    elif sys.argv[1:2] == ['geocode']:
        print(geocode_pending(int(sys.argv[2]) if len(sys.argv) > 2 else 50, 400))
    elif sys.argv[1:2] == ['metros']:
        print('%d layers given their metro area' % store_metros())
    elif sys.argv[1:2] == ['merge']:
        print('%d footprints merged into their master' % merge_duplicates())
