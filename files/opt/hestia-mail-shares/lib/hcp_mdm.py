"""Device management (v-list-mdm-devices and friends): one record for every phone, tablet and
computer that reaches the panel, a policy for each kind of ownership, and whether each device
keeps to it.

A device is enrolled with a one-time code from the security dashboard: a phone or tablet opens
the enroll page in its browser; a computer runs the computer check script (hcp_device). What is
known about a device is kept with how it is known:
  reported   the check script on the device read it
  proven     a passkey that asks for the screen lock was used on it
  inferred   it follows from other facts
  declared   its owner said so
A rule the policy asks for that can't be checked never counts as kept: the device is "unknown".

Ownership: own (the administrator's own), cope (the administrator's, carried by someone else),
byod (somebody's personal device: no serial number, no address and no adapters are kept).

There is no remote lock or erase here: marking a device lost or retiring it takes away its
access (its passkeys, its computer registration, its trusted browsers and sign-in certificate, the
account's open sessions; hcp_mdm_watch has the watch list and what a rooted device loses). A management
service that can lock and erase plugs in through Provider.

State: /var/lib/hestia-mdm/mdm.db (root only).
"""
import calendar
import json
import os
import re
import secrets
import sqlite3
import subprocess
import time

import csv
import hashlib
import io
import ipaddress
import urllib.request

import hcp_security as sec

HESTIA = sec.HESTIA
STATE = '/var/lib/hestia-mdm'
DB = os.path.join(STATE, 'mdm.db')
CODE_MINUTES = 10
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
MAX_DEVICES = 60             # for one account
OWNERSHIPS = ('own', 'cope', 'byod')
KINDS = ('phone', 'tablet', 'computer')
PLATFORMS = ('ios', 'ipados', 'android', 'windows', 'macos', 'linux', 'other')
STATES = ('active', 'lost', 'retired')
SWITCHES = ('SCREEN_LOCK', 'ENCRYPTION', 'FIREWALL', 'ANTIVIRUS', 'PASSKEY', 'ALLOW_ROOTED',
            'PLAY_PROTECT', 'NO_USB_DEBUG', 'NO_UNKNOWN_SOURCES',
            'SECURE_BOOT', 'TPM', 'AV_CURRENT', 'AUTO_UPDATE', 'CLOUD_PROTECTION', 'BLOCK_UNWANTED', 'SMARTSCREEN', 'NO_GUEST',
            # set by the Hestia app on the Android phones it manages (device owner); not judged
            'NO_INSTALL_APPS', 'NO_UNINSTALL_APPS', 'NO_CAMERA', 'NO_MIC', 'NO_BLUETOOTH', 'NO_USB_FILES', 'NO_SD_CARD',
            'NO_WIFI_CHANGE', 'NO_TETHERING', 'NO_VPN_CHANGE', 'NO_AIRPLANE', 'NO_ACCOUNT_CHANGE', 'NO_DATE_CHANGE',
            'NO_SAFE_BOOT', 'NO_FACTORY_RESET', 'NO_SCREENSHOTS', 'NO_LOCK_CAMERA', 'NO_LOCK_NOTIFICATIONS',
            'SECURITY_LOG', 'NETWORK_LOG',
            # set on the organization's Windows PCs and Macs (hcp_mdm_control); not judged
            'NO_USB_RUN', 'NO_USB_PHONES', 'FIREWALL_STEALTH')
# settings that are one of a few words ('' is no rule), and lists of apps
CHOICES = {'UPDATE_MODE': ('', 'auto', 'night', 'postpone'), 'FIREWALL_IN': ('', 'default', 'public', 'all'),
           'USB_STORAGE': ('', 'encrypted', 'readonly', 'approved', 'block')}
# macOS knows no networks of its own kind, and its "read only" keeps every ordinary drive out
CHOICES_OF = {('mac', 'FIREWALL_IN'): ('', 'all'), ('mac', 'USB_STORAGE'): ('', 'block')}
_PC_KEYS = ('FIREWALL_IN', 'USB_STORAGE', 'NO_USB_RUN', 'NO_USB_PHONES')
_MAC_KEYS = ('FIREWALL_IN', 'USB_STORAGE', 'FIREWALL_STEALTH', 'FIREWALL_BLOCK_APPS')
# never for a personal device, whatever anybody asks for
ORG_KEYS = tuple(dict.fromkeys(_PC_KEYS + _MAC_KEYS))
LISTS = ('BLOCKED_APPS', 'KIOSK_APPS', 'FIREWALL_BLOCK_APPS')
LIST_MAX = 50
PKG_RE = r'[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+'
BUNDLE_RE = r'[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9_-]+)+'       # (a Mac app's: com.example.my-app)
OWNERSHIP_WORDS = {'own': "the administrator's own device", 'cope': 'a device handed out by the administrator',
                   'byod': 'a personal device'}
LABELS = {'os_version': 'System version', 'screen_lock': 'Screen lock', 'idle_lock': 'Locks itself after',
          'encryption': 'Storage encrypted', 'firewall': 'Firewall', 'antivirus': 'Antivirus',
          'updates': 'Updates', 'secure_boot': 'Secure Boot', 'rooted': 'Rooted or jailbroken',
          'passkey': 'Passkey', 'patch': 'Security update', 'play_protect': 'Play Protect', 'usb_debug': 'USB debugging',
          'unknown_sources': 'Apps from outside the store', 'managed': 'Under management', 'check_in': 'Last check',
          'auto_check': 'Checks itself daily', 'signatures': 'Antivirus up to date', 'tpm': 'TPM 2.0 security chip',
          'boot': 'Bootloader locked, system unchanged', 'threat': 'Threat still on it'}
VALUES = {'screen_lock': ('yes', 'no'), 'encryption': ('yes', 'no', 'partial'), 'firewall': ('yes', 'no'),
          'antivirus': ('yes', 'no'), 'updates': ('auto', 'manual', 'off'), 'secure_boot': ('yes', 'no'),
          'rooted': ('no', 'yes', 'suspected'), 'passkey': ('yes', 'no'), 'play_protect': ('yes', 'no'),
          'usb_debug': ('yes', 'no'), 'unknown_sources': ('yes', 'no'), 'managed': ('yes', 'no'),
          'auto_check': ('yes', 'no'), 'signatures': ('yes', 'no'), 'tpm': ('yes', 'no'), 'boot': ('yes', 'no'),
          'threat': ('yes', 'no')}
AUTO_DAYS = 14               # a computer that checks itself daily is missed after this long
DEFAULT_POLICY = {
    'own': {'SCREEN_LOCK': 'yes', 'ENCRYPTION': 'yes', 'FIREWALL': 'yes', 'ANTIVIRUS': 'yes', 'PASSKEY': 'yes',
            'ALLOW_ROOTED': 'no', 'MAX_DAYS': 30, 'GRACE_DAYS': 7, 'ACTION': 'notify'},
    'cope': {'SCREEN_LOCK': 'yes', 'ENCRYPTION': 'yes', 'FIREWALL': 'yes', 'ANTIVIRUS': 'yes', 'PASSKEY': 'yes',
             'ALLOW_ROOTED': 'no', 'MAX_DAYS': 30, 'GRACE_DAYS': 7, 'ACTION': 'notify'},
    'byod': {'SCREEN_LOCK': 'yes', 'ENCRYPTION': 'yes', 'FIREWALL': 'no', 'ANTIVIRUS': 'no', 'PASSKEY': 'no',
             'ALLOW_ROOTED': 'no', 'MAX_DAYS': 60, 'GRACE_DAYS': 14, 'ACTION': 'notify'},
}
# the settings that are a number, and the most each may be
NUMBERS = {'MAX_DAYS': 3650, 'GRACE_DAYS': 90, 'MIN_PATCH_DAYS': 3650, 'IDLE_LOCK_MINUTES': 240, 'UPDATE_DEADLINE_DAYS': 30,
           'WIPE_AFTER_FAILS': 50}
for _p in DEFAULT_POLICY.values():
    for _k in SWITCHES:
        _p.setdefault(_k, 'no')
    for _k in NUMBERS:
        _p.setdefault(_k, 0)
    for _k in CHOICES:
        _p.setdefault(_k, '')
    for _k in LISTS:
        _p.setdefault(_k, '')
MIN_OS_KEYS = ('ios', 'ipados', 'android', 'windows', 'macos', 'linux')
# The policy is kept per kind of device, and within each per ownership.
GROUPS = ('apple', 'mac', 'android', 'windows', 'other')
GROUP_WORDS = {'apple': 'iPhone and iPad', 'mac': 'Mac', 'android': 'Android', 'windows': 'Windows', 'other': 'Linux and other'}
GROUP_OF = {'ios': 'apple', 'ipados': 'apple', 'macos': 'mac', 'android': 'android', 'windows': 'windows'}
MIN_OS_OF = {'apple': ('ios', 'ipados'), 'mac': ('macos',), 'android': ('android',), 'windows': ('windows',), 'other': ('linux',)}
_ANY = ('SCREEN_LOCK', 'ENCRYPTION', 'PASSKEY', 'MAX_DAYS', 'GRACE_DAYS', 'ACTION')
_COMPUTER = _ANY + ('FIREWALL', 'ANTIVIRUS', 'IDLE_LOCK_MINUTES')
# the rules each kind of device can be held to
KEYS_OF = {
    'apple': _ANY + ('ALLOW_ROOTED',),
    'android': _ANY + ('ALLOW_ROOTED', 'PLAY_PROTECT', 'NO_USB_DEBUG', 'NO_UNKNOWN_SOURCES', 'MIN_PATCH_DAYS',
                       'IDLE_LOCK_MINUTES', 'WIPE_AFTER_FAILS', 'UPDATE_MODE', 'BLOCKED_APPS', 'KIOSK_APPS',
                       'NO_INSTALL_APPS', 'NO_UNINSTALL_APPS', 'NO_CAMERA', 'NO_MIC', 'NO_BLUETOOTH', 'NO_USB_FILES',
                       'NO_SD_CARD', 'NO_WIFI_CHANGE', 'NO_TETHERING', 'NO_VPN_CHANGE', 'NO_AIRPLANE', 'NO_ACCOUNT_CHANGE',
                       'NO_DATE_CHANGE', 'NO_SAFE_BOOT', 'NO_FACTORY_RESET', 'NO_SCREENSHOTS', 'NO_LOCK_CAMERA',
                       'NO_LOCK_NOTIFICATIONS', 'SECURITY_LOG', 'NETWORK_LOG'),
    'mac': _COMPUTER + _MAC_KEYS,
    'other': _COMPUTER + ('ALLOW_ROOTED',),
    'windows': _COMPUTER + ('SECURE_BOOT', 'TPM', 'AV_CURRENT', 'AUTO_UPDATE', 'CLOUD_PROTECTION', 'BLOCK_UNWANTED', 'SMARTSCREEN',
                            'NO_GUEST', 'UPDATE_DEADLINE_DAYS') + _PC_KEYS,
}


def choices(group, key):
    return CHOICES_OF.get((group, key), CHOICES[key])


def package_list(v, key=''):
    """App package names as one line, each once, in order: 'com.a.b com.c.d'."""
    out, like = [], BUNDLE_RE if key == 'FIREWALL_BLOCK_APPS' else PKG_RE
    for w in re.split(r'[\s,;]+', str(v or '')):
        if re.fullmatch(like, w) and w not in out:
            out.append(w)
    return ' '.join(out[:LIST_MAX])


def group_of(dev):
    return GROUP_OF.get(dev['platform'], 'other')


def _for(pol, dev):
    """The part of the policy one device is held to."""
    return pol[group_of(dev)][dev['ownership'] if dev['ownership'] in OWNERSHIPS else 'byod']
USER_RE = r'[A-Za-z0-9][A-Za-z0-9._-]{0,30}'


class Fail(sec.Fail):
    pass


def _mod(name):
    """Another part of the kit, or None where it is not installed."""
    try:
        return __import__(name)
    except Exception:
        return None


def _text(v, n=120):
    return re.sub(r'[\x00-\x1f\x7f<>]+', ' ', str(v or '')).strip()[:n]


def _user(user):
    if not re.fullmatch(USER_RE, user or '') or not os.path.isfile(os.path.join(HESTIA, 'data', 'users', user, 'user.conf')):
        raise Fail(sec.E_NOTEXIST, "user %s doesn't exist" % _text(user, 40))
    return user


def _conf(path):
    try:
        with open(path, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='([^'\n]*)'", f.read(), re.M))
    except OSError:
        return {}


def all_users():
    base = os.path.join(HESTIA, 'data', 'users')
    try:
        return [u for u in sorted(os.listdir(base)) if os.path.isfile(os.path.join(base, u, 'user.conf'))]
    except OSError:
        return []


def admins():
    """The administrator accounts: never refused by the gate."""
    out = {_conf(os.path.join(HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'}
    for u in all_users():
        if _conf(os.path.join(HESTIA, 'data', 'users', u, 'user.conf')).get('ROLE') == 'admin':
            out.add(u)
    return out


def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY, user TEXT NOT NULL, name TEXT, kind TEXT, platform TEXT, maker TEXT, model TEXT,
            os TEXT, os_version TEXT, serial TEXT, ownership TEXT, state TEXT, enrolled INTEGER, last_seen INTEGER,
            last_ip TEXT, compliance TEXT, since INTEGER, fail_since INTEGER DEFAULT 0, root_allowed TEXT DEFAULT 'no',
            computer TEXT DEFAULT '', visitors TEXT DEFAULT '[]', passkeys TEXT DEFAULT '[]', note TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS devices_user ON devices (user);
        CREATE TABLE IF NOT EXISTS posture (
            device TEXT NOT NULL, item TEXT NOT NULL, value TEXT, evidence TEXT, seen INTEGER, note TEXT,
            PRIMARY KEY (device, item));
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user TEXT, device TEXT, name TEXT, kind TEXT, text TEXT, actor TEXT);
        CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
        CREATE TABLE IF NOT EXISTS codes (
            code TEXT PRIMARY KEY, user TEXT, ownership TEXT, kind TEXT, expires INTEGER, visitor TEXT, actor TEXT);
    ''')
    # columns that came later: the IMEI, the model's own number, and the hardware details
    have = [r[1] for r in db.execute('PRAGMA table_info(devices)')]
    for col in ('imei', 'model_code', 'details', 'provider', 'provider_id', 'compromised'):
        if col not in have:
            db.execute("ALTER TABLE devices ADD COLUMN %s TEXT DEFAULT ''" % col)
    # each device its own colour on the maps and lists: a number given once, in the order devices
    # were enrolled, never one another device has (a deleted device's number is given out again)
    if 'colour' not in have:
        db.execute('ALTER TABLE devices ADD COLUMN colour INTEGER')
    # and its own number, 1, 2, 3... in the order devices were enrolled; never given out twice,
    # not even after a device is deleted (the highest number given is kept in seq)
    if 'number' not in have:
        db.execute('ALTER TABLE devices ADD COLUMN number INTEGER')
    db.execute('CREATE TABLE IF NOT EXISTS seq (name TEXT PRIMARY KEY, value INTEGER)')
    unnumbered = db.execute('SELECT id FROM devices WHERE number IS NULL ORDER BY enrolled, id').fetchall()
    if unnumbered:
        r = db.execute("SELECT value FROM seq WHERE name = 'device'").fetchone()
        top = max(r[0] if r else 0, db.execute('SELECT COALESCE(MAX(number), 0) FROM devices').fetchone()[0])
        with db:
            for (did,) in unnumbered:
                top += 1
                db.execute('UPDATE devices SET number = ? WHERE id = ?', (top, did))
            db.execute("INSERT INTO seq (name, value) VALUES ('device', ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value", (top,))
    missing = db.execute('SELECT id FROM devices WHERE colour IS NULL ORDER BY enrolled, id').fetchall()
    if missing:
        used = {r[0] for r in db.execute('SELECT colour FROM devices WHERE colour IS NOT NULL')}
        n = 0
        with db:
            for (did,) in missing:
                while n in used:
                    n += 1
                db.execute('UPDATE devices SET colour = ? WHERE id = ?', (n, did))
                used.add(n)
    return db


def imei_of(text):
    """An IMEI as typed (spaces and dashes allowed): its 15 digits, or '' when it is not one."""
    d = re.sub(r'[\s./-]', '', str(text or ''))
    if not re.fullmatch(r'\d{15}', d):
        return ''
    # the last digit checks the others
    total = sum(int(c) if i % 2 == 0 else sum(divmod(int(c) * 2, 10)) for i, c in enumerate(d))
    return d if total % 10 == 0 else ''


COLS = ('id', 'user', 'name', 'kind', 'platform', 'maker', 'model', 'os', 'os_version', 'serial', 'ownership', 'state',
        'enrolled', 'last_seen', 'last_ip', 'compliance', 'since', 'fail_since', 'root_allowed', 'computer', 'visitors',
        'passkeys', 'note', 'imei', 'model_code', 'details', 'provider', 'provider_id', 'compromised')

# What is kept about the hardware, in the order it is shown. In a record, DETAILS is
# {item: [text, how it is known]}; the maker and the model have their text in columns of their own.
DETAILS = (('management', 'What is managed'), ('maker', 'Maker'), ('model', 'Model'), ('model_code', 'Model number'), ('codename', 'Code name'),
           ('form', 'Type'), ('sku', 'Product number'), ('cpu', 'Processor'), ('cores', 'Processor cores'),
           ('arch', 'Processor type'), ('memory', 'Memory'), ('storage', 'Storage'), ('screen', 'Screen'),
           ('gpu', 'Graphics'), ('board', 'Motherboard'), ('firmware', 'Firmware'), ('tpm', 'Security chip'), ('bootloader', 'Bootloader'),
           ('build', 'System build'), ('kernel', 'Kernel'), ('browser', 'Browser'))
BYOD_DETAILS = ('maker', 'model', 'model_code', 'codename')      # a personal device: what it is, not what is in it
COMPUTER_DETAILS = ('form', 'sku', 'cpu', 'cores', 'arch', 'memory', 'storage', 'screen', 'gpu', 'board', 'firmware', 'tpm')

# The start of an Android model number, and who makes it (used when the list of models has no word)
MAKERS = (
    (r'SM-|GT-|SCH-|SGH-|SPH-', 'Samsung'), (r'Pixel|Nexus', 'Google'),
    (r'LE2\d|KB2\d|IN2\d|NE2\d|GM19|HD19|DN2\d|EB2\d|AC2\d|BE2\d|DE2\d|MT2\d|ONEPLUS|OnePlus', 'OnePlus'),
    (r'XT\d{4}|moto|Moto', 'Motorola'), (r'RMX\d', 'realme'), (r'V\d{4}|vivo', 'vivo'),
    (r'M2\d{3}[A-Z]|2\d{3}[0-9A-Z]{4,}|Redmi|POCO|Mi |MI ', 'Xiaomi'), (r'ASUS_|ZS\d{3}', 'ASUS'),
    (r'LM-|LG-|LGM-', 'LG'), (r'TA-\d{4}|Nokia', 'Nokia'), (r'XQ-|SO-\d|SOG\d', 'Sony'), (r'A0\d\d$', 'Nothing'),
    (r'FP\d', 'Fairphone'), (r'KF[A-Z]{3,}', 'Amazon'), (r'Infinix', 'Infinix'), (r'TECNO', 'TECNO'),
    (r'HUAWEI', 'Huawei'), (r'Lenovo|TB-?\d', 'Lenovo'), (r'ZTE', 'ZTE'), (r'TCL', 'TCL'))


def maker_of(code):
    for pattern, maker in MAKERS:
        if re.match(pattern, code or ''):
            return maker
    return ''


# ------------------------------------------------------------------ the list of Android models

MODELS_DB = os.path.join(STATE, 'models.db')
MODELS_URL = 'https://storage.googleapis.com/play_public/supported_devices.csv'


def update_models(path=''):
    """Google's public list of Android devices (maker, selling name, code name, model number), from
    PATH or fetched from Google: kept so a model number can be given its name. Nothing is sent."""
    if path:
        with open(path, 'rb') as f:
            raw = f.read(60 << 20)
    else:
        try:
            with urllib.request.urlopen(urllib.request.Request(MODELS_URL, headers={'User-Agent': 'hestia-device-list'}), timeout=60) as r:
                raw = r.read(60 << 20)
        except (OSError, ValueError) as e:
            raise Fail(sec.E_CONNECT, 'the list could not be fetched: %s' % str(e)[:120])
    text = raw.decode('utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8-sig', 'replace')
    rows = []
    for r in csv.reader(io.StringIO(text)):
        if len(r) >= 4 and r[3].strip() and r[0] != 'Retail Branding':
            rows.append((r[3].strip().lower()[:80], _text(r[0], 60), _text(r[1], 80), _text(r[2], 60)))
    if len(rows) < 1000:
        raise Fail(sec.E_INVALID, 'that is not the list of Android devices')
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    tmp = MODELS_DB + '.new'
    if os.path.exists(tmp):
        os.unlink(tmp)
    db = sqlite3.connect(tmp)
    with db:
        db.execute('CREATE TABLE models (model TEXT, maker TEXT, name TEXT, codename TEXT)')
        db.executemany('INSERT INTO models VALUES (?,?,?,?)', rows)
        db.execute('CREATE INDEX models_model ON models (model)')
    db.close()
    os.chmod(tmp, 0o600)
    os.replace(tmp, MODELS_DB)
    named = name_models()
    return {'MODELS': len(rows), 'NAMED': named}


def model_of(code):
    """What the list says about a model number: {MAKER, NAME, CODENAME}, or {} when it has no word."""
    code = str(code or '').strip().lower()
    if not code or not os.path.exists(MODELS_DB):
        return {}
    try:
        db = sqlite3.connect('file:%s?mode=ro' % MODELS_DB, uri=True, timeout=5)
        rows = db.execute('SELECT maker, name, codename FROM models WHERE model = ?', (code,)).fetchall()
        db.close()
    except sqlite3.Error:
        return {}
    if not rows:
        return {}
    # one model number can stand in the list more than once: the name most of them give
    names = [r[1] for r in rows if r[1]]
    name = max(set(names), key=names.count) if names else ''
    maker = next((r[0] for r in rows if r[0]), '')
    return {'MAKER': maker.title() if maker.islower() else maker, 'NAME': name,
            'CODENAME': next((r[2] for r in rows if r[2] and (not name or r[1] == name)), '')}


def _known(platform, code):
    """Maker, selling name and code name for a model number, as far as they can be worked out."""
    if platform in ('ios', 'ipados'):
        return {'MAKER': 'Apple', 'NAME': '', 'CODENAME': ''}
    if platform != 'android' or not code:
        return {'MAKER': '', 'NAME': '', 'CODENAME': ''}
    m = model_of(code)
    return {'MAKER': m.get('MAKER') or maker_of(code), 'NAME': m.get('NAME', ''), 'CODENAME': m.get('CODENAME', '')}


def name_models(db=None):
    """Phones and tablets whose maker or model nobody typed in get them from their model number."""
    db = db or connect()
    done = 0
    for dev in _rows(db, "WHERE kind != 'computer' AND state != 'retired'"):
        det = dict(dev['details'])
        code = dev['model_code']
        cols = {}
        if not code and dev['platform'] == 'android' and dev['model'] and det.get('model', ['', ''])[1] != 'declared':
            # enrolled before the model number had a place of its own
            code = cols['model_code'] = dev['model']
        if code and 'model_code' not in det:
            det['model_code'] = [code, 'inferred']
        k = _known(dev['platform'], code)
        if k['MAKER'] and det.get('maker', ['', ''])[1] != 'declared' and dev['maker'] != k['MAKER']:
            cols['maker'] = k['MAKER']
        if k['NAME'] and det.get('model', ['', ''])[1] != 'declared' and dev['model'] != k['NAME']:
            cols['model'] = k['NAME']
        if k['CODENAME'] and 'codename' not in det:
            det['codename'] = [k['CODENAME'], 'inferred']
        for key in ('maker', 'model'):
            if (cols.get(key) or dev[key]) and key not in det:
                det[key] = ['', 'inferred']
        if det != dev['details']:
            cols['details'] = det
        if cols:
            with db:
                _set(db, dev['id'], **cols)
            done += 1
    return done


# ---- asset records: what the business knows about a device it owns ----
# Only devices the organization owns (own, cope) have one: a personal device is not an asset.
# Check-out and check-in, acceptance, depreciation, audits, repairs and labels follow Snipe-IT
# (github.com/grokability/snipe-it, kept as bobcom2/snipe-it): its behaviour, written anew here.
ASSET_STATUS = {'in_use': 'In use', 'in_stock': 'In stock', 'in_repair': 'In repair', 'loaned': 'On loan',
                'lost': 'Lost', 'retired': 'Retired', 'disposed': 'Disposed of'}
ASSET_TEXT = {'tag': 40, 'assigned_to': 80, 'department': 80, 'location': 120, 'vendor': 80, 'order_no': 60,
              'disposal': 120, 'notes': 1000}
ASSET_DATES = ('purchased', 'warranty_until', 'disposed_on')
ASSET_LABELS = {'status': 'status', 'tag': 'asset tag', 'assigned_to': 'assigned to', 'department': 'department',
                'location': 'location', 'vendor': 'vendor', 'order_no': 'order number', 'purchased': 'purchased',
                'cost': 'cost', 'warranty_until': 'warranty until', 'disposed_on': 'disposed of on',
                'disposal': 'how it was disposed of', 'notes': 'notes', 'dep_months': 'depreciated over',
                'dep_floor': 'value at the end', 'audit_due': 'next audit'}
# statuses a device cannot be handed out from
ASSET_NOT_OUT = ('in_repair', 'lost', 'retired', 'disposed')
REPAIR_KINDS = {'maintenance': 'Maintenance', 'repair': 'Repair', 'upgrade': 'Upgrade', 'safety_test': 'Electrical safety test',
                'calibration': 'Calibration', 'software_support': 'Software support', 'hardware_support': 'Hardware support'}
ASSET_SETTINGS = {'audit_months': 12, 'audit_warn_days': 30, 'accept_terms': ''}
ACCEPT_DAYS = 30
SIGNATURE_MAX = 90000


def _asset_table(db):
    db.execute('''CREATE TABLE IF NOT EXISTS assets (device TEXT PRIMARY KEY, status TEXT DEFAULT '', tag TEXT DEFAULT '',
        assigned_to TEXT DEFAULT '', department TEXT DEFAULT '', location TEXT DEFAULT '', vendor TEXT DEFAULT '',
        order_no TEXT DEFAULT '', purchased TEXT DEFAULT '', cost REAL, warranty_until TEXT DEFAULT '',
        disposed_on TEXT DEFAULT '', disposal TEXT DEFAULT '', notes TEXT DEFAULT '', updated INTEGER DEFAULT 0,
        updated_by TEXT DEFAULT '')''')
    have = {r[1] for r in db.execute('PRAGMA table_info(assets)')}
    for col, kind in (('dep_months', 'INTEGER'), ('dep_floor', 'REAL'), ('last_audit', 'INTEGER DEFAULT 0'),
                      ('audit_due', "TEXT DEFAULT ''"), ('out_since', 'INTEGER DEFAULT 0'), ('due_back', "TEXT DEFAULT ''")):
        if col not in have:
            db.execute('ALTER TABLE assets ADD COLUMN %s %s' % (col, kind))
    db.executescript('''
        CREATE TABLE IF NOT EXISTS asset_log (id INTEGER PRIMARY KEY, device TEXT, ts INTEGER, kind TEXT,
            person TEXT DEFAULT '', location TEXT DEFAULT '', due TEXT DEFAULT '', note TEXT DEFAULT '', actor TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS asset_log_device ON asset_log (device, ts);
        CREATE TABLE IF NOT EXISTS asset_accept (hash TEXT PRIMARY KEY, device TEXT, user TEXT, log_id INTEGER,
            person TEXT, made INTEGER, expires INTEGER, state TEXT DEFAULT 'pending', answered INTEGER DEFAULT 0,
            name TEXT DEFAULT '', signature TEXT DEFAULT '', ip TEXT DEFAULT '', terms TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS asset_accept_device ON asset_accept (device, made);
        CREATE TABLE IF NOT EXISTS asset_repairs (id INTEGER PRIMARY KEY, device TEXT, kind TEXT, title TEXT,
            vendor TEXT DEFAULT '', started TEXT DEFAULT '', finished TEXT DEFAULT '', cost REAL, notes TEXT DEFAULT '',
            actor TEXT DEFAULT '', made INTEGER);
        CREATE INDEX IF NOT EXISTS asset_repairs_device ON asset_repairs (device);
        CREATE TABLE IF NOT EXISTS asset_settings (key TEXT PRIMARY KEY, value TEXT);''')


def asset_settings(db=None):
    db = db or connect()
    _asset_table(db)
    out = dict(ASSET_SETTINGS)
    for k, v in db.execute('SELECT key, value FROM asset_settings'):
        if k in out:
            out[k] = int(v) if isinstance(ASSET_SETTINGS[k], int) and str(v).isdigit() else v
    return {k.upper(): v for k, v in out.items()}


def set_asset_settings(fields, actor=''):
    """Audit every AUDIT_MONTHS months, warn AUDIT_WARN_DAYS days ahead; ACCEPT_TERMS is what a
    person agrees to when accepting a device (empty: a plain receipt)."""
    if not isinstance(fields, dict) or not fields:
        raise Fail(sec.E_ARGS, 'nothing to change')
    db = connect()
    _asset_table(db)
    clean = {}
    for k, v in fields.items():
        v = '' if v is None else str(v).strip()
        if k == 'audit_months':
            if not v.isdigit() or not 1 <= int(v) <= 120:
                raise Fail(sec.E_INVALID, 'audit every 1 to 120 months')
            clean[k] = str(int(v))
        elif k == 'audit_warn_days':
            if not v.isdigit() or not 0 <= int(v) <= 365:
                raise Fail(sec.E_INVALID, 'warn 0 to 365 days ahead')
            clean[k] = str(int(v))
        elif k == 'accept_terms':
            clean[k] = re.sub(r'[\x00-\x09\x0b-\x1f\x7f]+', ' ', v.replace('\r', ''))[:4000]
        else:
            raise Fail(sec.E_INVALID, 'unknown setting: %s' % _text(k, 30))
    with db:
        for k, v in clean.items():
            db.execute('INSERT INTO asset_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', (k, v))
        _event(db, '', None, 'asset', 'asset settings: ' + ', '.join(sorted(clean)), actor)
    return {'DONE': 'asset settings saved', 'SETTINGS': asset_settings(db)}


def _date(v, label):
    v = '' if v is None else str(v).strip()
    if not v:
        return ''
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', v):
        raise Fail(sec.E_INVALID, '%s is a date like 2026-12-31' % label)
    try:
        time.strptime(v, '%Y-%m-%d')
    except ValueError:
        raise Fail(sec.E_INVALID, '%s is not a real date' % label)
    return v


def _amount(v, label):
    v = ('' if v is None else str(v)).strip().replace(',', '').replace('$', '')
    if v and not re.fullmatch(r'\d{1,9}(\.\d{1,2})?', v):
        raise Fail(sec.E_INVALID, '%s is an amount like 899.99' % label)
    return round(float(v), 2) if v else None


def _today():
    return time.strftime('%Y-%m-%d')


def _add_months(ymd, n):
    y, m, d = (int(x) for x in ymd.split('-'))
    m0 = m - 1 + n
    y, m = y + m0 // 12, m0 % 12 + 1
    return '%04d-%02d-%02d' % (y, m, min(d, calendar.monthrange(y, m)[1]))


def _months_between(a, b):
    """Whole months from date A to date B (Snipe-IT counts depreciation in whole months)."""
    ya, ma, da = (int(x) for x in a.split('-'))
    yb, mb, db_ = (int(x) for x in b.split('-'))
    return (yb - ya) * 12 + (mb - ma) - (1 if db_ < da else 0)


def _book_value(cost, purchased, months, floor, today=None):
    """Straight-line: from the cost down to the floor (or nothing) over MONTHS whole months."""
    if not isinstance(cost, (int, float)) or not purchased or not months:
        return '', ''
    floor = min(float(floor or 0), float(cost))
    gone = max(0, _months_between(purchased, today or _today()))
    value = floor if gone >= months else round(cost - (cost - floor) * gone / months, 2)
    return round(value, 2), _add_months(purchased, int(months))


def _asset(db, dev, settings=None):
    """The device's asset record, or None for a personal device. STATUS falls back to what the
    device's own state says when nobody has set one."""
    if dev['ownership'] == 'byod':
        return None
    _asset_table(db)
    cols = ['status', 'tag', 'assigned_to', 'department', 'location', 'vendor', 'order_no', 'purchased', 'cost',
            'warranty_until', 'disposed_on', 'disposal', 'notes', 'updated', 'updated_by', 'dep_months', 'dep_floor',
            'last_audit', 'audit_due', 'out_since', 'due_back']
    r = db.execute('SELECT %s FROM assets WHERE device = ?' % ', '.join(cols), (dev['id'],)).fetchone()
    a = dict(zip(cols, r)) if r else {c: None for c in cols}
    set_status = a['status'] or ''
    if not set_status:
        set_status = {'lost': 'lost', 'retired': 'retired'}.get(dev['state'], 'in_use')
    out = {k.upper(): (a[k] if a[k] is not None else '') for k in cols}
    out['STATUS'] = set_status
    out['STATUS_SET'] = 'yes' if a['status'] else 'no'
    out['COST'] = a['cost'] if isinstance(a['cost'], (int, float)) else ''
    out['DEP_FLOOR'] = a['dep_floor'] if isinstance(a['dep_floor'], (int, float)) else ''
    out['UPDATED'] = a['updated'] or 0
    out['LAST_AUDIT'] = a['last_audit'] or 0
    out['OUT_SINCE'] = a['out_since'] or 0
    out['VALUE'], out['DEP_END'] = _book_value(a['cost'], a['purchased'], a['dep_months'], a['dep_floor'])
    # audits: the date picked for the next one, else the last one and the interval
    s = settings or asset_settings(db)
    nxt = a['audit_due'] or ''
    if not nxt and a['last_audit']:
        nxt = _add_months(time.strftime('%Y-%m-%d', time.localtime(a['last_audit'])), s['AUDIT_MONTHS'])
    out['AUDIT_NEXT'] = nxt
    if set_status in ('retired', 'disposed', 'lost'):
        out['AUDIT_STATE'] = 'none'
    elif not nxt:
        out['AUDIT_STATE'] = 'never'
    else:
        left = (time.mktime(time.strptime(nxt, '%Y-%m-%d')) - time.mktime(time.strptime(_today(), '%Y-%m-%d'))) / 86400
        out['AUDIT_STATE'] = 'overdue' if left < 0 else 'soon' if left <= s['AUDIT_WARN_DAYS'] else 'ok'
    out['OVERDUE'] = 'yes' if a['out_since'] and a['due_back'] and a['due_back'] < _today() else 'no'
    # the acceptance asked for at the last check-out, while that check-out lasts
    out['ACCEPT'] = None
    if a['out_since']:
        x = db.execute('SELECT state, made, expires, answered, name, signature, person FROM asset_accept WHERE device = ? '
                       'AND made >= ? ORDER BY made DESC LIMIT 1', (dev['id'], a['out_since'])).fetchone()
        if x:
            st = x[0] if not (x[0] == 'pending' and x[2] < time.time()) else 'expired'
            out['ACCEPT'] = {'STATE': st, 'ASKED': x[1], 'ANSWERED': x[3], 'NAME': x[4], 'SIGNATURE': x[5], 'PERSON': x[6]}
    out['LOG'] = [dict(zip(('ID', 'TS', 'KIND', 'PERSON', 'LOCATION', 'DUE', 'NOTE', 'ACTOR'), row)) for row in db.execute(
        'SELECT id, ts, kind, person, location, due, note, actor FROM asset_log WHERE device = ? ORDER BY ts DESC, id DESC LIMIT 100', (dev['id'],))]
    out['REPAIRS'] = [{'ID': row[0], 'KIND': row[1], 'TITLE': row[2], 'VENDOR': row[3], 'STARTED': row[4], 'FINISHED': row[5],
                       'COST': row[6] if isinstance(row[6], (int, float)) else '', 'NOTES': row[7], 'ACTOR': row[8], 'MADE': row[9]}
                      for row in db.execute('SELECT id, kind, title, vendor, started, finished, cost, notes, actor, made FROM asset_repairs '
                                            'WHERE device = ? ORDER BY started DESC, id DESC', (dev['id'],))]
    return out


def _asset_dev(db, user, did):
    dev = _one(db, _user(user), did)
    if dev['ownership'] == 'byod':
        raise Fail(sec.E_INVALID, 'a personal device is not an asset of the organization')
    _asset_table(db)
    with db:
        db.execute('INSERT OR IGNORE INTO assets (device) VALUES (?)', (dev['id'],))
    return dev


def _asset_log(db, dev, kind, actor, person='', location='', due='', note=''):
    cur = db.execute('INSERT INTO asset_log (device, ts, kind, person, location, due, note, actor) VALUES (?,?,?,?,?,?,?,?)',
                     (dev['id'], int(time.time()), kind, person, location, due, note, _text(actor, 40)))
    return cur.lastrowid


def set_asset(user, did, fields, actor=''):
    """Changes the asset record of a device the organization owns. FIELDS: {name: value}; only the
    fields given change, "" empties one."""
    db = connect()
    dev = _one(db, _user(user), did)
    if dev['ownership'] == 'byod':
        raise Fail(sec.E_INVALID, 'a personal device is not an asset of the organization')
    if not isinstance(fields, dict) or not fields:
        raise Fail(sec.E_ARGS, 'nothing to change')
    clean = {}
    for k, v in fields.items():
        v = '' if v is None else str(v).strip()
        if k == 'status':
            if v and v not in ASSET_STATUS:
                raise Fail(sec.E_INVALID, 'status is one of: %s' % ', '.join(ASSET_STATUS))
            clean[k] = v
        elif k in ASSET_TEXT:
            clean[k] = _text(v, ASSET_TEXT[k]) if k != 'notes' else v.replace('\r', '')[:ASSET_TEXT[k]]
        elif k in ASSET_DATES or k == 'audit_due':
            clean[k] = _date(v, ASSET_LABELS[k])
        elif k == 'cost':
            clean[k] = _amount(v, 'cost')
        elif k == 'dep_floor':
            clean[k] = _amount(v, 'the value at the end')
        elif k == 'dep_months':
            if v and (not v.isdigit() or not 1 <= int(v) <= 600):
                raise Fail(sec.E_INVALID, 'depreciated over 1 to 600 months')
            clean[k] = int(v) if v else None
        else:
            raise Fail(sec.E_INVALID, 'unknown field: %s' % _text(k, 30))
    _asset_table(db)
    before = _asset(db, dev)

    def was(k):
        if k == 'status':
            return before['STATUS'] if before['STATUS_SET'] == 'yes' else ''
        v = before.get(k.upper(), '')
        return '' if v is None else v

    changed = [k for k, v in clean.items() if ('' if v is None else v) != was(k)]
    if not changed:
        return {'DONE': 'nothing changed', 'ASSET': before}
    with db:
        db.execute('INSERT OR IGNORE INTO assets (device) VALUES (?)', (dev['id'],))
        for k in changed:
            db.execute('UPDATE assets SET %s = ? WHERE device = ?' % k, (clean[k], dev['id']))
        db.execute('UPDATE assets SET updated = ?, updated_by = ? WHERE device = ?', (int(time.time()), _text(actor, 40), dev['id']))
        words = []
        for k in changed:
            v = clean[k]
            if k == 'status':
                v = ASSET_STATUS.get(v, 'worked out from its state')
            elif k == 'notes':
                v = 'changed' if v else 'removed'
            elif k in ('cost', 'dep_floor') and v is not None:
                v = '%.2f' % v
            elif k == 'dep_months' and v is not None:
                v = '%d months' % v
            words.append('%s %s' % (ASSET_LABELS[k], v if v not in ('', None) else 'cleared'))
        _event(db, dev['user'], dev, 'asset', 'asset record: ' + '; '.join(words), actor)
    return {'DONE': 'asset record saved', 'ASSET': _asset(db, dev)}


def _status_now(db, dev):
    r = db.execute('SELECT status FROM assets WHERE device = ?', (dev['id'],)).fetchone()
    return (r[0] if r and r[0] else {'lost': 'lost', 'retired': 'retired'}.get(dev['state'], 'in_use'))


def asset_checkout(user, did, fields, actor=''):
    """Hands the device to PERSON (required), optionally kept at LOCATION, back by DUE (a date: then
    it is on loan, else in use), with a NOTE. ACCEPT=yes asks the person to accept it: the answer
    carries a one-time LINK, shown once."""
    db = connect()
    dev = _asset_dev(db, user, did)
    f = fields if isinstance(fields, dict) else {}
    person = _text(f.get('person'), 80)
    if not person:
        raise Fail(sec.E_ARGS, 'say who it is handed to')
    location = _text(f.get('location'), 120)
    due = _date(f.get('due'), 'due back')
    if due and due < _today():
        raise Fail(sec.E_INVALID, 'due back is a day still to come')
    note = _text(f.get('note'), 300)
    r = db.execute('SELECT out_since, assigned_to FROM assets WHERE device = ?', (dev['id'],)).fetchone()
    if r and r[0]:
        raise Fail(sec.E_INVALID, 'it is checked out to %s: check it in first' % (r[1] or 'somebody'))
    st = _status_now(db, dev)
    if st in ASSET_NOT_OUT or dev['state'] == 'retired':
        raise Fail(sec.E_INVALID, 'it is %s: it cannot be handed out' % ASSET_STATUS.get(st, st).lower())
    now = int(time.time())
    link = ''
    with db:
        cols = {'assigned_to': person, 'status': 'loaned' if due else 'in_use', 'out_since': now, 'due_back': due,
                'updated': now, 'updated_by': _text(actor, 40)}
        if location:
            cols['location'] = location
        db.execute('UPDATE assets SET %s WHERE device = ?' % ', '.join(k + ' = ?' for k in cols), list(cols.values()) + [dev['id']])
        lid = _asset_log(db, dev, 'checkout', actor, person, location, due, note)
        if str(f.get('accept', '')).lower() in ('yes', '1', 'true', 'on'):
            link = secrets.token_urlsafe(32)
            db.execute('INSERT INTO asset_accept (hash, device, user, log_id, person, made, expires, terms) VALUES (?,?,?,?,?,?,?,?)',
                       (hashlib.sha256(link.encode()).hexdigest(), dev['id'], dev['user'], lid, person, now,
                        now + ACCEPT_DAYS * 86400, asset_settings(db)['ACCEPT_TERMS']))
        _event(db, dev['user'], dev, 'asset', 'checked out to %s%s%s%s' % (
            person, ' at ' + location if location else '', ', due back ' + due if due else '',
            '; acceptance asked' if link else ''), actor)
    return {'DONE': 'checked out to %s' % person, 'LINK': link, 'DAYS': ACCEPT_DAYS if link else 0, 'ASSET': _asset(db, dev)}


def asset_checkin(user, did, fields, actor=''):
    """Takes the device back: STATUS (in_stock by default), LOCATION where it now is, a NOTE."""
    db = connect()
    dev = _asset_dev(db, user, did)
    f = fields if isinstance(fields, dict) else {}
    st = str(f.get('status') or 'in_stock')
    if st not in ASSET_STATUS:
        raise Fail(sec.E_INVALID, 'status is one of: %s' % ', '.join(ASSET_STATUS))
    location = _text(f.get('location'), 120)
    note = _text(f.get('note'), 300)
    r = db.execute('SELECT out_since, assigned_to FROM assets WHERE device = ?', (dev['id'],)).fetchone()
    if not r or not r[0]:
        raise Fail(sec.E_INVALID, 'it is not checked out')
    now = int(time.time())
    with db:
        cols = {'assigned_to': '', 'status': st, 'out_since': 0, 'due_back': '', 'updated': now, 'updated_by': _text(actor, 40)}
        if location:
            cols['location'] = location
        db.execute('UPDATE assets SET %s WHERE device = ?' % ', '.join(k + ' = ?' for k in cols), list(cols.values()) + [dev['id']])
        db.execute("UPDATE asset_accept SET state = 'withdrawn' WHERE device = ? AND state = 'pending'", (dev['id'],))
        _asset_log(db, dev, 'checkin', actor, r[1] or '', location, '', note)
        _event(db, dev['user'], dev, 'asset', 'checked in from %s, now %s%s' % (
            r[1] or 'somebody', ASSET_STATUS[st].lower(), ' at ' + location if location else ''), actor)
    return {'DONE': 'checked in', 'ASSET': _asset(db, dev)}


def asset_audit(user, did, fields, actor=''):
    """Somebody saw the device: at LOCATION (kept as its location when given), with a NOTE. NEXT
    picks the date of the next audit; empty: after the usual interval."""
    db = connect()
    dev = _asset_dev(db, user, did)
    f = fields if isinstance(fields, dict) else {}
    location = _text(f.get('location'), 120)
    note = _text(f.get('note'), 300)
    nxt = _date(f.get('next'), 'next audit')
    if nxt and nxt <= _today():
        raise Fail(sec.E_INVALID, 'the next audit is a day still to come')
    now = int(time.time())
    with db:
        cols = {'last_audit': now, 'audit_due': nxt, 'updated': now, 'updated_by': _text(actor, 40)}
        if location:
            cols['location'] = location
        db.execute('UPDATE assets SET %s WHERE device = ?' % ', '.join(k + ' = ?' for k in cols), list(cols.values()) + [dev['id']])
        _asset_log(db, dev, 'audit', actor, '', location, nxt, note)
        _event(db, dev['user'], dev, 'asset', 'audited%s' % (' at ' + location if location else ''), actor)
    return {'DONE': 'audit recorded', 'ASSET': _asset(db, dev)}


def _repair_fields(f):
    kind = str(f.get('kind') or 'repair')
    if kind not in REPAIR_KINDS:
        raise Fail(sec.E_INVALID, 'kind is one of: %s' % ', '.join(REPAIR_KINDS))
    title = _text(f.get('title'), 120)
    if not title:
        raise Fail(sec.E_ARGS, 'say what is done')
    started = _date(f.get('started'), 'started') or _today()
    finished = _date(f.get('finished'), 'finished')
    if finished and finished < started:
        raise Fail(sec.E_INVALID, 'it cannot be finished before it started')
    return {'kind': kind, 'title': title, 'vendor': _text(f.get('vendor'), 80), 'started': started, 'finished': finished,
            'cost': _amount(f.get('cost'), 'cost'), 'notes': str(f.get('notes') or '').replace('\r', '')[:1000]}


def asset_repair(user, did, fields, actor='', rid=None, delete=False):
    """Adds a repair or maintenance record (RID None), changes one, or deletes one."""
    db = connect()
    dev = _asset_dev(db, user, did)
    f = fields if isinstance(fields, dict) else {}
    row = None
    if rid is not None:
        if not str(rid).isdigit():
            raise Fail(sec.E_INVALID, 'not a repair record')
        row = db.execute('SELECT title FROM asset_repairs WHERE id = ? AND device = ?', (int(rid), dev['id'])).fetchone()
        if not row:
            raise Fail(sec.E_NOTEXIST, 'no such repair record')
    c = None if delete else _repair_fields(f)
    with db:
        if delete:
            db.execute('DELETE FROM asset_repairs WHERE id = ?', (int(rid),))
            _event(db, dev['user'], dev, 'asset', 'repair record deleted: %s' % row[0], actor)
            done = 'repair record deleted'
        elif rid is None:
            db.execute('INSERT INTO asset_repairs (device, kind, title, vendor, started, finished, cost, notes, actor, made) '
                       'VALUES (?,?,?,?,?,?,?,?,?,?)', (dev['id'], c['kind'], c['title'], c['vendor'], c['started'], c['finished'],
                                                         c['cost'], c['notes'], _text(actor, 40), int(time.time())))
            _event(db, dev['user'], dev, 'asset', '%s: %s%s' % (REPAIR_KINDS[c['kind']].lower(), c['title'],
                                                                 ', finished' if c['finished'] else ''), actor)
            done = 'repair record added'
        else:
            db.execute('UPDATE asset_repairs SET kind = ?, title = ?, vendor = ?, started = ?, finished = ?, cost = ?, notes = ? WHERE id = ?',
                       (c['kind'], c['title'], c['vendor'], c['started'], c['finished'], c['cost'], c['notes'], int(rid)))
            _event(db, dev['user'], dev, 'asset', '%s changed: %s%s' % (REPAIR_KINDS[c['kind']].lower(), c['title'],
                                                                         ', finished ' + c['finished'] if c['finished'] else ''), actor)
            done = 'repair record saved'
    return {'DONE': done, 'ASSET': _asset(db, dev)}


def _accept_row(db, token):
    if not re.fullmatch(r'[A-Za-z0-9_-]{40,60}', token or ''):
        raise Fail(sec.E_NOTEXIST, 'this link is not known')
    _asset_table(db)
    r = db.execute('SELECT hash, device, user, person, made, expires, state, answered, name, terms FROM asset_accept WHERE hash = ?',
                   (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if not r:
        raise Fail(sec.E_NOTEXIST, 'this link is not known')
    return dict(zip(('hash', 'device', 'user', 'person', 'made', 'expires', 'state', 'answered', 'name', 'terms'), r))


def asset_acceptance(token):
    """What the person sees on the acceptance page: the device and the terms. No sign-in: the link
    is the proof."""
    db = connect()
    a = _accept_row(db, token)
    rows = _rows(db, 'WHERE id = ?', (a['device'],))
    if not rows:
        raise Fail(sec.E_NOTEXIST, 'this link is not known')
    dev = rows[0]
    tag = db.execute('SELECT tag FROM assets WHERE device = ?', (dev['id'],)).fetchone()
    state = a['state'] if not (a['state'] == 'pending' and a['expires'] < time.time()) else 'expired'
    return {'STATE': state, 'PERSON': a['person'], 'ASKED': a['made'], 'ANSWERED': a['answered'], 'NAME': a['name'],
            'TERMS': a['terms'], 'DEVICE': {'NAME': dev['name'] or dev['model'] or 'Device', 'NUMBER': _number(db, dev['id']),
                                           'MAKER': dev['maker'] or '', 'MODEL': dev['model'] or '', 'SERIAL': dev['serial'] or '',
                                           'TAG': (tag[0] if tag else '') or ''}}


def answer_acceptance(token, answer, name, signature='', ip=''):
    """ANSWER yes (NAME typed, SIGNATURE a PNG data URL drawn on the page, optional) or no."""
    if answer not in ('yes', 'no'):
        raise Fail(sec.E_ARGS, 'the answer is yes or no')
    name = _text(name, 80)
    if answer == 'yes' and len(name) < 2:
        raise Fail(sec.E_ARGS, 'type your name to accept')
    signature = signature or ''
    if signature and (len(signature) > SIGNATURE_MAX or not re.fullmatch(r'data:image/png;base64,[A-Za-z0-9+/]+=*', signature)):
        raise Fail(sec.E_INVALID, 'the signature could not be read')
    db = connect()
    a = _accept_row(db, token)
    if a['state'] != 'pending':
        raise Fail(sec.E_INVALID, 'this was answered already' if a['state'] in ('accepted', 'declined') else 'this link no longer works')
    if a['expires'] < time.time():
        raise Fail(sec.E_INVALID, 'this link has expired: ask for a new one')
    rows = _rows(db, 'WHERE id = ?', (a['device'],))
    if not rows:
        raise Fail(sec.E_NOTEXIST, 'this link is not known')
    dev = rows[0]
    state = 'accepted' if answer == 'yes' else 'declined'
    with db:
        db.execute('UPDATE asset_accept SET state = ?, answered = ?, name = ?, signature = ?, ip = ? WHERE hash = ?',
                   (state, int(time.time()), name, signature if answer == 'yes' else '', _text(ip, 45), a['hash']))
        _asset_log(db, dev, state, name or a['person'], a['person'], '', '', 'signed' if signature and answer == 'yes' else '')
        _event(db, dev['user'], dev, 'asset', '%s by %s%s' % (state, a['person'], ' (signed as %s)' % name if name and answer == 'yes' else ''),
               name or a['person'])
    return {'DONE': state}

def _number(db, did):
    r = db.execute('SELECT number FROM devices WHERE id = ?', (did,)).fetchone()
    return r[0] if r and r[0] is not None else 0


def _colour(db, did):
    r = db.execute('SELECT colour FROM devices WHERE id = ?', (did,)).fetchone()
    return r[0] if r and r[0] is not None else -1


def _rows(db, where='', args=()):
    out = []
    for r in db.execute('SELECT %s FROM devices %s ORDER BY user, enrolled' % (', '.join(COLS), where), args):
        d = dict(zip(COLS, r))
        for k in ('visitors', 'passkeys'):
            try:
                d[k] = [str(x) for x in json.loads(d[k] or '[]')]
            except ValueError:
                d[k] = []
        try:
            det = json.loads(d['details'] or '{}')
            d['details'] = {str(k): [str(v[0]), str(v[1])] for k, v in det.items() if isinstance(v, list) and len(v) == 2}
        except (ValueError, AttributeError):
            d['details'] = {}
        for k in ('model_code', 'provider', 'provider_id', 'imei'):
            d[k] = d[k] or ''
        out.append(d)
    return out


def _one(db, user, did):
    if not re.fullmatch(r'[0-9a-f]{16}', did or ''):
        raise Fail(sec.E_INVALID, 'not a device')
    rows = _rows(db, 'WHERE user = ? AND id = ?', (user, did))
    if not rows:
        merging = _mod('hcp_mdm_merge')
        now = _rows(db, 'WHERE user = ? AND id = ?', (user, merging.now_id(db, did))) if merging else []
        if now:
            raise Fail(sec.E_NOTEXIST, 'this record was made one with #%d: reload the page' % _number(db, now[0]['id']))
        raise Fail(sec.E_NOTEXIST, 'no such device')
    return rows[0]


def _set(db, did, **cols):
    for k in ('visitors', 'passkeys'):
        if k in cols:
            cols[k] = json.dumps(sorted(set(cols[k])))
    if isinstance(cols.get('details'), dict):
        cols['details'] = json.dumps(cols['details'], sort_keys=True)
    db.execute('UPDATE devices SET %s WHERE id = ?' % ', '.join(k + ' = ?' for k in cols), list(cols.values()) + [did])


def _event(db, user, dev, kind, text, actor=''):
    """What happened, kept for the Activity list and written to the account's log."""
    db.execute('INSERT INTO events (ts, user, device, name, kind, text, actor) VALUES (?,?,?,?,?,?,?)',
               (int(time.time()), user, (dev or {}).get('id', ''), (dev or {}).get('name', ''), kind, text[:300], _text(actor, 40)))
    if kind != 'viewed':
        try:
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-log-action'), user if user else 'system',
                            'Warning' if kind in ('lost', 'blocked', 'rooted', 'sighted') else 'Info', 'Security',
                            'Device %s: %s' % ((dev or {}).get('name') or '-', text[:200])], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _put(db, did, item, value, evidence, note='', keep=()):
    """One fact about a device. KEEP: kinds of evidence already there that this may not replace."""
    value = str(value)
    if item in VALUES and value not in VALUES[item]:
        return
    if keep:
        r = db.execute('SELECT evidence FROM posture WHERE device = ? AND item = ?', (did, item)).fetchone()
        if r and r[0] in keep:
            return
    db.execute('INSERT INTO posture (device, item, value, evidence, seen, note) VALUES (?,?,?,?,?,?) '
               'ON CONFLICT(device, item) DO UPDATE SET value = excluded.value, evidence = excluded.evidence, '
               'seen = excluded.seen, note = excluded.note', (did, item, value[:60], evidence, int(time.time()), _text(note, 80)))


def _posture(db, dev):
    """What is known about a device, with what follows from it."""
    p = {i: {'ITEM': i, 'LABEL': LABELS.get(i, i), 'VALUE': v, 'EVIDENCE': e, 'SEEN': s or 0, 'NOTE': n or ''}
         for i, v, e, s, n in db.execute('SELECT item, value, evidence, seen, note FROM posture WHERE device = ?', (dev['id'],))}

    def infer(item, value, note):
        if item not in p:
            p[item] = {'ITEM': item, 'LABEL': LABELS[item], 'VALUE': value, 'EVIDENCE': 'inferred', 'SEEN': int(time.time()), 'NOTE': note}
    if dev['passkeys']:
        infer('passkey', 'yes', '')
    locked = p.get('screen_lock', {}).get('VALUE') == 'yes'
    if dev['kind'] != 'computer' and locked:
        if dev['platform'] in ('ios', 'ipados'):
            infer('encryption', 'yes', 'always on once a passcode is set')
        elif dev['platform'] == 'android' and _ver(dev['os_version'])[:1] >= (10,):
            infer('encryption', 'yes', 'always on from Android 10 with a screen lock')
    return p


def _ver(text):
    return tuple(int(x) for x in re.findall(r'\d+', str(text or ''))[:5])


def _older(have, want):
    a, b = _ver(have), _ver(want)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


# ------------------------------------------------------------------ the policy

def policy(db=None):
    db = db or connect()
    saved = {}
    r = db.execute("SELECT value FROM settings WHERE key = 'policy'").fetchone()
    if r:
        try:
            saved = json.loads(r[0])
        except ValueError:
            saved = {}
    out = {}
    # a policy saved before it was split by kind of device holds for every kind
    whole = saved.get('V') != 2
    for g in GROUPS:
        src = saved if whole else saved.get(g)
        src = src if isinstance(src, dict) else {}
        out[g] = {}
        for o in OWNERSHIPS:
            p = dict(DEFAULT_POLICY[o], MIN_OS={k: '' for k in MIN_OS_OF[g]})
            s = src.get(o) if isinstance(src.get(o), dict) else {}
            for k in SWITCHES:
                if k not in KEYS_OF[g]:
                    p[k] = 'no'
                elif s.get(k) in ('yes', 'no'):
                    p[k] = s[k]
            for k, top in NUMBERS.items():
                if k not in KEYS_OF[g]:
                    p[k] = 0
                elif isinstance(s.get(k), int) and 0 <= s[k] <= top:
                    p[k] = s[k]
            for k in CHOICES:
                p[k] = s[k] if k in KEYS_OF[g] and s.get(k) in choices(g, k) else ''
            for k in LISTS:
                p[k] = package_list(s.get(k), k) if k in KEYS_OF[g] else ''
            if o == 'byod':
                p.update({k: 'no' if k in SWITCHES else '' for k in ORG_KEYS})
            if s.get('ACTION') in ('notify', 'block'):
                p['ACTION'] = s['ACTION']
            for k in MIN_OS_OF[g]:
                v = (s.get('MIN_OS') or {}).get(k, '')
                if isinstance(v, str) and re.fullmatch(r'\d{1,5}(\.\d{1,6}){0,3}', v):
                    p['MIN_OS'][k] = v
            out[g][o] = p
    out['REQUIRE_ENROLLED'] = 'yes' if saved.get('REQUIRE_ENROLLED') == 'yes' else 'no'
    return out


def _apply(pol, ownership, key, value):
    """One setting changed in POL (not saved); returns the change in words. OWNERSHIP is own, cope,
    byod or all, for every kind of device, or with the kind in front: windows:own, android:all."""
    value, key = str(value if value is not None else '').strip(), str(key or '')
    group, _, ownership = str(ownership or '').rpartition(':')
    groups = GROUPS if group in ('', 'all') else (group,)
    if key == 'REQUIRE_ENROLLED':
        if value not in ('yes', 'no'):
            raise Fail(sec.E_INVALID, 'yes or no')
        pol['REQUIRE_ENROLLED'] = value
        said = 'only enrolled devices may sign in: %s' % value
    else:
        which = OWNERSHIPS if ownership == 'all' else (ownership,)
        if not set(which) <= set(OWNERSHIPS) or not set(groups) <= set(GROUPS):
            raise Fail(sec.E_INVALID, 'own, cope, byod or all, with or without a kind of device in front (%s)' % ', '.join(GROUPS))
        m = re.fullmatch(r'MIN_OS\.(\w+)', key)
        if key in SWITCHES:
            if value not in ('yes', 'no'):
                raise Fail(sec.E_INVALID, 'yes or no')
        elif key in NUMBERS:
            if not re.fullmatch(r'\d{1,4}', value) or int(value) > NUMBERS[key]:
                raise Fail(sec.E_INVALID, 'a number (%d at most)' % NUMBERS[key])
            value = int(value)
        elif key == 'ACTION':
            if value not in ('notify', 'block'):
                raise Fail(sec.E_INVALID, 'notify or block')
        elif key in CHOICES:
            if value not in CHOICES[key]:
                raise Fail(sec.E_INVALID, ' or '.join(w for w in CHOICES[key] if w) + ', or nothing')
        elif key in LISTS:
            words = [w for w in re.split(r'[\s,;]+', value) if w]
            bad = [w for w in words if not re.fullmatch(BUNDLE_RE if key == 'FIREWALL_BLOCK_APPS' else PKG_RE, w)]
            if bad:
                raise Fail(sec.E_INVALID, 'not an app package name: %s (they look like com.example.app)' % _text(bad[0], 60))
            if len(words) > LIST_MAX:
                raise Fail(sec.E_INVALID, 'at most %d apps' % LIST_MAX)
            value = package_list(value, key)
        elif m and m.group(1) in MIN_OS_KEYS:
            if value and not re.fullmatch(r'\d{1,5}(\.\d{1,6}){0,3}', value):
                raise Fail(sec.E_INVALID, 'a version like 17.5, or nothing')
        else:
            raise Fail(sec.E_INVALID, 'no such setting')
        if key in ORG_KEYS:
            which = tuple(o for o in which if o != 'byod')
            if not which:
                raise Fail(sec.E_INVALID, "that rule is only for the organization's own devices, never for a personal one")
        # a rule goes to the kinds of device that have it
        groups = [g for g in groups if (m.group(1) in MIN_OS_OF[g] if m else key in KEYS_OF[g])]
        if groups and key in CHOICES:
            groups = [g for g in groups if value in choices(g, key)]
        if not groups:
            raise Fail(sec.E_INVALID, 'that kind of device has no such rule')
        for g in groups:
            for o in which:
                if m:
                    pol[g][o]['MIN_OS'][m.group(1)] = value
                else:
                    pol[g][o][key] = value
        said = '%s for %s, %s: %s' % (key, 'every kind of device' if len(groups) == len(GROUPS) else ', '.join(GROUP_WORDS[g] for g in groups),
                                      ownership, value if value != '' else 'none')
    return said


def set_policy(ownership, key, value, actor=''):
    db = connect()
    pol = policy(db)
    said = _apply(pol, ownership, key, value)
    with db:
        db.execute("INSERT INTO settings (key, value) VALUES ('policy', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   (json.dumps(dict(pol, V=2)),))
        _event(db, '', None, 'policy', 'policy changed, ' + said, actor)
    check_all(tell=False)
    return pol


def preview(changes):
    """Who would be refused at the panel if CHANGES ([ownership, key, value], ...) were saved:
    {NOW, LATER}, each a list of {ID, USER, NAME, WHY, ENDS}. Nothing is saved."""
    db = connect()
    was, pol = policy(db), policy(db)
    for c in changes:
        _apply(pol, c[0], c[1], c[2])
    bosses, now = admins(), int(time.time())
    out = {'NOW': [], 'LATER': [], 'REQUIRE_ENROLLED': pol['REQUIRE_ENROLLED']}

    def fate(dev, post, q):
        # 2 refused now, 1 refused once its days are over, 0 let in
        p = _for(q, dev)
        fails = evaluate(dev, post, q, now)[0] if p['ACTION'] == 'block' else []
        if not fails:
            return 0, [], 0
        ends = (dev['fail_since'] or now) + int(p['GRACE_DAYS']) * 86400
        return (2 if now >= ends else 1), fails, ends
    for dev in _rows(db, "WHERE state = 'active'"):
        if dev['user'] in bosses:
            continue
        post = _posture(db, dev)
        rank, fails, ends = fate(dev, post, pol)
        # only who the changes make worse off: a device refused already is not news
        if rank > fate(dev, post, was)[0]:
            out['NOW' if rank == 2 else 'LATER'].append({
                'ID': dev['id'], 'USER': dev['user'], 'NAME': dev['name'] or dev['model'] or 'Device',
                'WHY': [f['WHAT'] for f in fails], 'ENDS': ends})
    return out


def push_all(actor=''):
    """The policy handed to the management services that are set up, so that they hold the
    devices to it as well. A PC under Windows management reads it at its next call."""
    out = {}
    android = _mod('hcp_mdm_android')
    if android:
        try:
            if android.ready():
                android.push_policy()
                out['ANDROID'] = 'yes'
        except Exception as e:
            out['ANDROID'] = 'failed'
            db = connect()
            with db:
                _event(db, '', None, 'policy', 'the policy could not be given to Android management: %s' % _text(e, 160), actor)
    apple = _mod('hcp_mdm_apple')
    if apple:
        try:
            if apple.ready():
                apple.push_policy()
                out['APPLE'] = 'yes'
        except Exception as e:
            out['APPLE'] = 'failed'
            db = connect()
            with db:
                _event(db, '', None, 'policy', 'the policy could not be given to Apple management: %s' % _text(e, 160), actor)
    return out


def _fix(rule, dev):
    """How the person with the device puts a failed rule right."""
    plat, computer = dev['platform'], dev['kind'] == 'computer'
    return {
        'screen_lock': 'Set a password or PIN for signing in to it.' if computer else 'Set a PIN, pattern or fingerprint for its screen.',
        'encryption': {'windows': 'Turn on Device encryption or BitLocker: Settings, Privacy & security, Device encryption.',
                       'macos': 'Turn on FileVault: System Settings, Privacy & Security.',
                       'linux': 'Its disk has to be encrypted (LUKS). On most systems that is chosen when it is installed.'}.get(
                           plat, 'Set a screen lock: the device encrypts its storage with it.'),
        'firewall': {'windows': 'Turn the firewall on: Windows Security, Firewall & network protection.',
                     'macos': 'Turn the firewall on: System Settings, Network, Firewall.'}.get(plat, 'Turn its firewall on (ufw or firewalld).'),
        'antivirus': 'Turn on real-time protection: Windows Security, Virus & threat protection.' if plat == 'windows'
                     else 'Install an antivirus and keep it running.',
        'passkey': 'Sign in to the panel on it with a passkey.',
        'os_version': 'Install the system updates on it.',
        'patch': 'Install the system updates: Settings, System, Software update.',
        'play_protect': 'Turn on Play Protect: Play Store, your picture, Play Protect, the cog.',
        'usb_debug': 'Turn off USB debugging: Settings, System, Developer options.',
        'unknown_sources': 'Take away the permission to install unknown apps: Settings, Apps, Special app access.',
        'idle_lock': 'Make it lock itself sooner: its screen saver or lock screen settings.',
        'secure_boot': 'Turn Secure Boot on in its firmware (UEFI) settings.',
        'tpm': 'Turn the security chip (TPM, PTT or fTPM) on in its firmware (UEFI) settings.',
        'signatures': 'Update its antivirus: Windows Security, Virus & threat protection, Protection updates.',
        'threat': 'Open Windows Security, Virus & threat protection, and remove what it found. Then run a full scan.',
        'updates': 'Let Windows install its updates by itself: Settings, Windows Update.',
        'rooted': 'A rooted or jailbroken device is not allowed. Ask the administrator.',
        'check_in': 'Run the computer check on it again.' if computer else 'Sign in to the panel on it.',
    }.get(rule, '')


def evaluate(dev, post, pol, now=None):
    """Whether a device keeps to its policy: (fails, unknown), each a list of {RULE, WHAT, EVIDENCE}."""
    now = now or int(time.time())
    p = _for(pol, dev)
    fails, unknown = [], []
    computer = dev['kind'] == 'computer'

    def rule(switch, item, bad, missing, want='yes'):
        if p.get(switch) != 'yes':
            return
        got = post.get(item)
        if not got:
            unknown.append({'RULE': item, 'WHAT': missing})
        elif got['VALUE'] != want:
            fails.append({'RULE': item, 'WHAT': bad, 'EVIDENCE': got['EVIDENCE']})
    rule('SCREEN_LOCK', 'screen_lock', 'It has no screen lock.',
         'No word yet on its screen lock: run the check on it.' if computer else 'Its screen lock is not proven yet: sign in on it with a passkey.')
    rule('ENCRYPTION', 'encryption', 'Its storage is not encrypted.' if (post.get('encryption') or {}).get('VALUE') != 'partial'
         else 'Only part of its storage is encrypted.', 'No word yet on whether its storage is encrypted.')
    if computer:
        rule('FIREWALL', 'firewall', 'Its firewall is off.', 'No word yet on its firewall.')
        rule('ANTIVIRUS', 'antivirus', 'It has no antivirus running.', 'No word yet on its antivirus.')
        # what its antivirus found and could not deal with (hcp_antivirus): only a PC that tells of it has this
        found = post.get('threat')
        if p.get('ANTIVIRUS') == 'yes' and found and found['VALUE'] == 'yes':
            fails.append({'RULE': 'threat', 'WHAT': 'Its antivirus found a threat that is still there%s.' % (': ' + found['NOTE'] if found.get('NOTE') else ''),
                          'EVIDENCE': found['EVIDENCE']})
        limit = int(p.get('IDLE_LOCK_MINUTES') or 0)
        if limit:
            idle = str((post.get('idle_lock') or {}).get('VALUE', ''))
            if not idle.isdigit():
                unknown.append({'RULE': 'idle_lock', 'WHAT': 'No word yet on when it locks itself.'})
            elif int(idle) == 0 or int(idle) > limit:
                fails.append({'RULE': 'idle_lock', 'WHAT': ('It never locks itself' if int(idle) == 0 else 'It locks itself after %s minutes' % idle)
                              + '; the policy asks for %d minutes or sooner.' % limit, 'EVIDENCE': post['idle_lock']['EVIDENCE']})
    if dev['platform'] == 'windows':
        rule('SECURE_BOOT', 'secure_boot', 'Secure Boot is off.', 'No word yet on Secure Boot.')
        rule('AV_CURRENT', 'signatures', 'Its antivirus has not had its updates.',
             'No word on whether its antivirus is up to date: that needs the PC under Windows management.')
        rule('AUTO_UPDATE', 'updates', 'Windows updates do not install by themselves.', 'No word yet on how it takes its updates.', 'auto')
        rule('TPM', 'tpm', 'It has no TPM 2.0 security chip, or the chip is switched off.', 'No word yet on its security chip (TPM).')
    if dev['platform'] == 'android':
        # these are only known for a phone under management
        rule('PLAY_PROTECT', 'play_protect', 'Play Protect is off.', 'No word on Play Protect: that needs the phone under management.')
        rule('NO_USB_DEBUG', 'usb_debug', 'USB debugging is on.', 'No word on USB debugging: that needs the phone under management or the Hestia app.', 'no')
        rule('NO_UNKNOWN_SOURCES', 'unknown_sources', 'It may install apps from outside the store.',
             'No word on apps from outside the store: that needs the phone under management.', 'no')
        age = int(p.get('MIN_PATCH_DAYS') or 0)
        if age:
            got = post.get('patch')
            m = re.match(r'(\d{4})-(\d\d)-(\d\d)', str((got or {}).get('VALUE', '')))
            if not m:
                unknown.append({'RULE': 'patch', 'WHAT': 'The date of its last security update is not known.'})
            else:
                try:
                    days = (now - calendar.timegm((int(m.group(1)), int(m.group(2)), int(m.group(3)), 0, 0, 0))) // 86400
                except (ValueError, OverflowError):
                    days = 0
                if days > age:
                    fails.append({'RULE': 'patch', 'WHAT': 'Its last security update is %d days old (the policy allows %d).' % (days, age),
                                  'EVIDENCE': got['EVIDENCE']})
    if p.get('PASSKEY') == 'yes' and (post.get('passkey') or {}).get('VALUE') != 'yes':
        fails.append({'RULE': 'passkey', 'WHAT': 'No passkey has been used on it.', 'EVIDENCE': 'reported'})
    want = (p.get('MIN_OS') or {}).get(dev['platform'], '')
    if want:
        have = (post.get('os_version') or {}).get('VALUE', '')
        if not _ver(have):
            unknown.append({'RULE': 'os_version', 'WHAT': 'Its system version is not known.'})
        elif _older(have, want):
            fails.append({'RULE': 'os_version', 'WHAT': 'Its system is version %s; the policy asks for %s or newer.' % (have, want),
                          'EVIDENCE': post['os_version']['EVIDENCE']})
    if not computer:
        r = post.get('rooted')
        allowed = p.get('ALLOW_ROOTED') == 'yes' or dev['root_allowed'] == 'yes'
        if not r:
            if not allowed:
                unknown.append({'RULE': 'rooted', 'WHAT': 'Nobody has said whether it is rooted or jailbroken.'})
        elif r['VALUE'] == 'yes' and not allowed:
            fails.append({'RULE': 'rooted', 'WHAT': 'It is rooted or jailbroken, and the policy does not allow that.', 'EVIDENCE': r['EVIDENCE']})
        elif r['VALUE'] == 'suspected' and not allowed:
            unknown.append({'RULE': 'rooted', 'WHAT': 'It may be rooted or jailbroken: have a look. %s' % r['NOTE']})
    days = int(p.get('MAX_DAYS') or 0)
    if days and computer and (post.get('auto_check') or {}).get('VALUE') == 'yes':
        days = min(days, AUTO_DAYS)
    if days and dev['last_seen'] and now - dev['last_seen'] > days * 86400:
        fails.append({'RULE': 'check_in', 'WHAT': 'It has not been seen for %d days (the policy allows %d).'
                      % ((now - dev['last_seen']) // 86400, days), 'EVIDENCE': 'reported'})
    for f in fails:
        f['FIX'] = _fix(f['RULE'], dev)
    return fails, unknown


def _judge(dev, post, pol, now):
    """The compliance of a device now: (word, fails, unknown, when the grace ends)."""
    fails, unknown = evaluate(dev, post, pol, now)
    if dev['state'] != 'active':
        return dev['compliance'] or 'unknown', fails, unknown, 0
    if fails:
        since = dev['fail_since'] or now
        ends = since + int(_for(pol, dev)['GRACE_DAYS']) * 86400
        return ('grace' if now < ends else 'failing'), fails, unknown, ends
    return ('unknown' if unknown else 'ok'), fails, unknown, 0


def _blocked(dev, word, pol, bosses):
    if dev['user'] in bosses:
        return False
    if dev['state'] in ('lost', 'retired'):
        return True
    return word == 'failing' and _for(pol, dev)['ACTION'] == 'block'


def _sent_rules(dev):
    """The rules its management service gave the device, and what the device said to each."""
    if not dev['provider']:
        return []
    try:
        return getattr(provider(dev), 'rules', lambda d: [])(dev) or []
    except Exception:
        return []


def _public(db, dev, pol, bosses, now):
    post = _posture(db, dev)
    word, fails, unknown, ends = _judge(dev, post, pol, now)
    keys = {}
    pk = _mod('hcp_passkey')
    if pk and dev['passkeys']:
        try:
            keys = {k['ID']: k.get('NAME') or 'Passkey' for k in pk.public(dev['user'])['KEYS']}
        except Exception:
            keys = {}
    byod = dev['ownership'] == 'byod'
    order = list(LABELS)
    det = dev['details']
    first = 'reported' if dev['kind'] == 'computer' else 'inferred'
    texts = {'maker': dev['maker'] or '', 'model': dev['model'] or '', 'model_code': dev['model_code'] or ''}
    hardware = []
    for key, label in DETAILS:
        value = texts[key] if key in texts else det.get(key, ['', ''])[0]
        if value and value != (texts['model'] if key == 'model_code' else None) and (not byod or key in BYOD_DETAILS):
            hardware.append({'ITEM': key, 'LABEL': label, 'VALUE': value, 'EVIDENCE': det.get(key, ['', first])[1] or first})
    extra = _app_extra(dev)
    return {
        'MODEL_CODE': dev['model_code'] or '', 'HARDWARE': hardware, 'PROVIDER': dev['provider'], 'GROUP': group_of(dev),
        'REMOTE': _remote_state(dev), 'APP_OWNER': _app_owner(dev), 'APP_EXTRA': extra, 'WHERE': where(dev, extra),
        'IMEI_FROM': det.get('imei', ['', 'declared'])[1] if dev['imei'] else '',
        'ID': dev['id'], 'USER': dev['user'], 'NAME': dev['name'] or dev['model'] or 'Device', 'KIND': dev['kind'],
        'COLOUR': _colour(db, dev['id']), 'NUMBER': _number(db, dev['id']), 'ASSET': _asset(db, dev),
        'PLATFORM': dev['platform'], 'MAKER': dev['maker'] or '', 'MODEL': dev['model'] or '', 'OS': dev['os'] or '',
        'OS_VERSION': dev['os_version'] or '', 'SERIAL': '' if byod else dev['serial'] or '', 'OWNERSHIP': dev['ownership'],
        'STATE': dev['state'], 'ENROLLED': dev['enrolled'] or 0, 'LAST_SEEN': dev['last_seen'] or 0,
        'LAST_IP': '' if byod else dev['last_ip'] or '', 'COMPLIANCE': word, 'SINCE': dev['since'] or 0, 'GRACE_ENDS': ends,
        'BLOCKED': 'yes' if _blocked(dev, word, pol, bosses) else 'no',
        'ROOTED': (post.get('rooted') or {}).get('VALUE', 'unknown') if dev['kind'] != 'computer' else 'no',
        'ROOT_ALLOWED': dev['root_allowed'] or 'no',
        'POSTURE': sorted(post.values(), key=lambda x: order.index(x['ITEM']) if x['ITEM'] in order else 99),
        'FAILS': fails, 'UNKNOWN': unknown, 'RULES': _sent_rules(dev),
        'LINKS': {'COMPUTER': dev['computer'] or '', 'PASSKEYS': [{'ID': k, 'NAME': keys[k]} for k in dev['passkeys'] if k in keys],
                  'VISITORS': dev['visitors']},
        'IMEI': dev['imei'] or '', 'NOTE': dev['note'] or '', 'COMPROMISED': 'yes' if dev['compromised'] == 'yes' else 'no',
        'WATCH': _watch_state(db, dev)}


def _watch_state(db, dev):
    """The watch on a device ("Sign it out if it's used again") and the times it was seen again."""
    watch = _mod('hcp_mdm_watch')
    if watch:
        return watch.state(db, dev)
    return {'ON': 'no', 'SINCE': 0, 'ACTOR': '', 'WHY': '', 'SEEN': 0, 'LAST': 0, 'LAST_HOW': '', 'SIGHTINGS': []}


# ------------------------------------------------------------------ computers from the check script

def _platform(text, os_text=''):
    t = (str(text or '') + ' ' + str(os_text or '')).lower()
    for word, p in (('windows', 'windows'), ('darwin', 'macos'), ('mac', 'macos'), ('linux', 'linux')):
        if word in t:
            return p
    return 'other'


def _led_already(db, user, c):
    """The record of a computer that was under management before its check was first run: the one with
    its serial number, else the only one with its name."""
    rows = _rows(db, "WHERE user = ? AND kind = 'computer' AND state = 'active' AND computer = '' AND provider != ''", (user,))
    serial, host = _text(c.get('SERIAL'), 80).lower(), _text(c.get('HOST'), 60).lower()
    same = [d for d in rows if serial and (d['serial'] or '').lower() == serial]
    if not same:
        same = [d for d in rows if host and (d['name'] or '').lower() == host and not (serial and d['serial'])]
    return same[0] if len(same) == 1 else None


def sync(db=None):
    """Every registered computer has a device record, with what its last check reported."""
    db = db or connect()
    dv = _mod('hcp_device')
    if not dv:
        return
    bosses = admins()
    now = int(time.time())
    have = {(d['user'], d['computer']): d for d in _rows(db, "WHERE computer != ''")}
    merging = _mod('hcp_mdm_merge')
    seen, new = set(), []
    for u in all_users():
        try:
            computers = dv.public(u)['DEVICES']
        except Exception:
            continue
        for c in computers:
            cid = c.get('ID') or ''
            if not re.fullmatch(r'[0-9a-f]{16}', cid):
                continue
            seen.add((u, cid))
            if merging and (u, cid) not in have and merging.now_id(db, 'check:' + cid):
                continue        # registered again since: the later one speaks for the computer
            post = c.get('POSTURE') if isinstance(c.get('POSTURE'), dict) else {}
            dev = have.get((u, cid)) or _led_already(db, u, c)
            with db:
                if dev and dev['computer'] != cid:
                    _set(db, dev['id'], computer=cid)
                    dev = _one(db, u, dev['id'])
                    _event(db, u, dev, 'changed', 'the computer check runs on it too')
                if not dev:
                    did = secrets.token_hex(8)
                    db.execute('INSERT INTO devices (id, user, name, kind, ownership, state, enrolled, compliance, since, computer) '
                               "VALUES (?,?,?,'computer',?,'active',?,'unknown',?,?)",
                               (did, u, _text(c.get('HOST'), 80) or 'Computer', 'own' if u in bosses else 'byod',
                                int(c.get('CREATED') or now), now, cid))
                    dev = _one(db, u, did)
                    new.append(did)
                    _event(db, u, dev, 'enrolled', 'computer %s added to the devices' % dev['name'])
                if dev['state'] == 'retired':
                    continue
                byod = dev['ownership'] == 'byod'
                os_text = _text(c.get('OS'), 120)
                version = _text(post.get('os_version'), 30) or '.'.join(re.findall(r'\d+', os_text)[:4])
                # what the check read about the hardware; a maker or model somebody typed in stays
                det = {k: v for k, v in dev['details'].items() if v[1] in ('declared', 'managed') or k not in COMPUTER_DETAILS}
                told = c.get('HARDWARE') if isinstance(c.get('HARDWARE'), dict) else {}
                for k in COMPUTER_DETAILS:
                    if _text(told.get(k), 200) and not byod and det.get(k, ['', ''])[1] not in ('declared', 'managed'):
                        det[k] = [_text(told[k], 200), 'reported']
                typed = {k for k in ('maker', 'model') if det.get(k, ['', ''])[1] == 'declared'}
                # under device management, what that read of the PC stands
                led = bool(dev['provider'])
                _set(db, dev['id'], platform=_platform(c.get('PLATFORM'), os_text), details=det,
                     maker=dev['maker'] if 'maker' in typed or (led and dev['maker']) else _text(c.get('MAKER'), 80),
                     model=dev['model'] if 'model' in typed or (led and dev['model']) else _text(c.get('MODEL'), 120),
                     os=dev['os'] if led and dev['os'] else os_text, os_version=dev['os_version'] if led and dev['os_version'] else version,
                     serial='' if byod else (dev['serial'] if led and dev['serial'] else _text(c.get('SERIAL'), 80)),
                     last_ip='' if byod else (dev['last_ip'] if led and dev['last_ip'] else _text(c.get('LAST_IP'), 64)),
                     last_seen=max(int(dev['last_seen'] or 0), int(c.get('LAST_CHECK') or 0)),
                     visitors=dev['visitors'] + [v.get('VISITOR', '') for v in c.get('VISITORS') or [] if v.get('VISITOR')])
                # what device management read itself is not replaced by what the script read
                if version:
                    _put(db, dev['id'], 'os_version', version, 'reported', keep=('managed',))
                for item in ('screen_lock', 'encryption', 'firewall', 'antivirus', 'updates', 'secure_boot', 'signatures'):
                    if post.get(item) not in (None, ''):
                        _put(db, dev['id'], item, post[item], 'reported',
                             post.get('antivirus_name', '') if item == 'antivirus' else '', keep=('managed',))
                if str(post.get('idle_lock', '')).isdigit():
                    _put(db, dev['id'], 'idle_lock', int(post['idle_lock']), 'reported')
                elif c.get('LAST_CHECK'):
                    # a check that could not read it leaves no old answer standing
                    db.execute("DELETE FROM posture WHERE device = ? AND item = 'idle_lock' AND evidence = 'reported'", (dev['id'],))
                # the security chip is judged for a personal PC too, though its hardware is not listed
                if _text(told.get('tpm'), 200):
                    _put(db, dev['id'], 'tpm', 'yes' if 'TPM 2' in told['tpm'] else 'no', 'reported', keep=('managed',))
                if c.get('LAST_CHECK'):
                    _put(db, dev['id'], 'check_in', int(c['LAST_CHECK']), 'reported', keep=('managed',))
                if c.get('SCHEDULED') in ('yes', 'no'):
                    _put(db, dev['id'], 'auto_check', c['SCHEDULED'], 'reported')
    # a computer taken off the account keeps its record, without the link
    with db:
        for key, dev in have.items():
            if key not in seen and dev['state'] == 'active':
                _set(db, dev['id'], computer='')
    for did in new:
        _settle(db, did)        # into the record it had before, if it had one


# ------------------------------------------------------------------ lists, checks, alerts

def list_devices(user=None, viewer=''):
    db = connect()
    sync(db)
    pol, bosses, now = policy(db), admins(), int(time.time())
    users = [_user(user)] if user else all_users()
    counts = {k: 0 for k in ('ok', 'grace', 'failing', 'unknown', 'lost', 'retired')}
    out = []
    day = now - now % 86400
    for u in users:
        rows = _rows(db, 'WHERE user = ?', (u,))
        devices = [_public(db, d, pol, bosses, now) for d in rows]
        merging = _mod('hcp_mdm_merge')
        same = merging.of_account(db, rows) if merging else {}
        for d in devices:
            d['TWINS'] = same.get(d['ID'], [])
            d['WAS'] = merging.names_before(db, d['ID']) if merging else []
        for d in devices:
            counts[d['STATE'] if d['STATE'] != 'active' else d['COMPLIANCE']] += 1
            # somebody else looking at a personal device: its owner can see that
            if viewer and viewer != u and d['OWNERSHIP'] == 'byod' and not db.execute(
                    "SELECT 1 FROM events WHERE kind = 'viewed' AND device = ? AND actor = ? AND ts >= ?",
                    (d['ID'], viewer, day)).fetchone():
                with db:
                    _event(db, u, {'id': d['ID'], 'name': d['NAME']}, 'viewed', 'looked at by %s' % viewer, viewer)
        if devices or user:
            out.append({'USER': u, 'DEVICES': devices})
    return {'NOW': now, 'USERS': out, 'COUNTS': counts, 'ASSET_SETTINGS': asset_settings(db),
            'REPAIR_KINDS': REPAIR_KINDS}


FLAG = os.path.join(HESTIA, 'data', 'mdm.panel')


def _flag(db, pol=None):
    """Tells the panel whether its gate has anything to ask: a device enrolled, or only enrolled
    devices allowed."""
    pol = pol or policy(db)
    on = pol['REQUIRE_ENROLLED'] == 'yes' or db.execute('SELECT 1 FROM devices LIMIT 1').fetchone()
    text = "GATE='%s'\n" % ('yes' if on else 'no')
    try:
        with open(FLAG, encoding='utf-8') as f:
            if f.read() == text:
                return
    except OSError:
        pass
    try:
        with open(FLAG + '.new', 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(FLAG + '.new', 0o644)
        os.replace(FLAG + '.new', FLAG)
    except OSError:
        pass


def _tell(user, title, html, mail=True):
    """A notification in the panel's bell and, with MAIL, an email to the account's contact address."""
    try:
        sec._run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user, title, html], 30)
        contact = _conf(os.path.join(HESTIA, 'data', 'users', user, 'user.conf')).get('CONTACT', '')
        mailer = '/opt/hestia-mail-shares/alert-mail.php'
        if mail and contact and os.path.exists(mailer):
            text = re.sub(r'<[^>]+>', '', html.replace('</p>', '\n\n')).replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>')
            subprocess.run([os.path.join(HESTIA, 'php', 'bin', 'php'), mailer, contact, title],
                           input=json.dumps({'text': text, 'html': html}), capture_output=True, text=True, timeout=120)
    except Exception:
        pass


def _esc(s):
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def check_all(tell=True):
    """Every device judged again; what changed is noted, and told to its owner and the administrator."""
    db = connect()
    sync(db)
    name_models(db)
    pol, bosses, now = policy(db), admins(), int(time.time())
    root = _conf(os.path.join(HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
    changed = []
    watch = _mod('hcp_mdm_watch')
    for dev in _rows(db, "WHERE state = 'active'"):
        post = _posture(db, dev)
        if watch:
            try:
                if watch.rooted(db, dev, post, pol, root) == 'untrusted':
                    dev = _rows(db, 'WHERE id = ?', (dev['id'],))[0]
                    post = _posture(db, dev)
            except Exception:
                pass
        word, fails, unknown, ends = _judge(dev, post, pol, now)
        cols = {}
        if fails and not dev['fail_since']:
            cols['fail_since'] = now
        elif not fails and dev['fail_since']:
            cols['fail_since'] = 0
        if word != dev['compliance']:
            cols.update(compliance=word, since=now)
        if not cols:
            continue
        with db:
            _set(db, dev['id'], **cols)
            if 'compliance' in cols:
                why = ' '.join(f['WHAT'] for f in fails) or ' '.join(x['WHAT'] for x in unknown)
                said = {'ok': 'keeps to the policy now', 'unknown': 'could not be checked in full. ' + why,
                        'grace': 'does not keep to the policy. ' + why, 'failing': 'still does not keep to the policy. ' + why}[word]
                _event(db, dev['user'], dev, 'blocked' if _blocked(dev, word, pol, bosses) else 'compliance', said)
                changed.append((dev, word, why, ends))
    if tell:
        for dev, word, why, ends in changed:
            if word not in ('grace', 'failing'):
                continue
            block = _for(pol, dev)['ACTION'] == 'block'
            name = _esc(dev['name'] or dev['model'] or 'A device')
            if word == 'grace':
                then = ' After %s it will be refused at the panel.' % time.strftime('%Y-%m-%d', time.localtime(ends)) if block else ''
                html = '<p>The device <b>%s</b> of <b>%s</b> does not keep to the device policy: %s</p><p>Please put it right.%s</p>' % (
                    name, _esc(dev['user']), _esc(why), then)
            else:
                html = '<p>The device <b>%s</b> of <b>%s</b> still does not keep to the device policy: %s</p><p>%s</p>' % (
                    name, _esc(dev['user']), _esc(why), 'It is refused at the panel until this is put right.' if block and dev['user'] not in bosses
                    else 'Please put it right.')
            # the email comes with the hourly alerts (v-check-alerts, DEVICES), which repeats it and
            # says when it is over; without them it is sent from here
            hourly = os.path.exists(os.path.join(HESTIA, 'bin', 'v-check-alerts'))
            for who in {dev['user'], root}:
                _tell(who, 'A device needs attention', html, mail=not hourly)
    _flag(db, pol)
    return {'CHECKED': len(_rows(db, "WHERE state = 'active'")), 'CHANGED': len(changed)}


# ------------------------------------------------------------------ enrolling

def new_code(user, ownership, kind, actor='', cookie=''):
    _user(user)
    if ownership not in OWNERSHIPS or kind not in KINDS:
        raise Fail(sec.E_INVALID, 'ownership is own, cope or byod; kind is phone, tablet or computer')
    db = connect()
    if db.execute('SELECT COUNT(*) FROM devices WHERE user = ?', (user,)).fetchone()[0] >= MAX_DEVICES:
        raise Fail(sec.E_INVALID, 'an account holds at most %d devices' % MAX_DEVICES)
    now = int(time.time())
    visitor = ''
    fp = _mod('hcp_footprint')
    if cookie and fp:
        try:
            visitor = fp.visitor_of_cookie(cookie)
        except Exception:
            visitor = ''
    code = ''.join(secrets.choice(ALPHABET) for _ in range(10))
    if kind == 'computer':
        # the computer check script registers with the same code
        dv = _mod('hcp_device')
        if not dv:
            raise Fail(sec.E_NOTEXIST, 'the computer check is not installed')
        code = dv.new_code(user, cookie)['CODE']
    with db:
        db.execute('DELETE FROM codes WHERE expires < ?', (now,))
        db.execute('INSERT INTO codes (code, user, ownership, kind, expires, visitor, actor) VALUES (?,?,?,?,?,?,?)',
                   (code, user, ownership, kind, now + CODE_MINUTES * 60, visitor, _text(actor, 40)))
    out = {'CODE': code, 'USER': user, 'MINUTES': CODE_MINUTES, 'OWNERSHIP': ownership, 'KIND': kind}
    merging = _mod('hcp_mdm_merge')
    if merging:
        out['LIVE'] = merging.follow(db, code, user, kind, actor)     # the enroll page follows it with this
    app = _mod('hcp_mdm_app') if kind != 'computer' and ownership != 'byod' else None
    sha = app.app_sha() if app else ''
    if sha:
        # for the QR code that sets up a new phone wholly managed by the Hestia app
        import base64
        out['APP_SUM'] = base64.urlsafe_b64encode(bytes.fromhex(sha)).decode().rstrip('=')
    return out


def _code(db, code, take=False):
    code = re.sub(r'[^A-Z0-9]', '', str(code or '').upper())[:20]
    r = db.execute('SELECT code, user, ownership, kind, visitor, actor FROM codes WHERE code = ? AND expires > ?',
                   (code, int(time.time()))).fetchone()
    if r and take:
        with db:
            db.execute('DELETE FROM codes WHERE code = ?', (code,))
    if r:
        _step(db, code, 'opened')
    return dict(zip(('CODE', 'USER', 'OWNERSHIP', 'KIND', 'VISITOR', 'ACTOR'), r)) if r else {}


def _step(db, code, word, device='', ref=''):
    """The enroll page is told how far the enrollment with CODE is (hcp_mdm_merge)."""
    merging = _mod('hcp_mdm_merge')
    if merging:
        merging.step(db, code, word, device, ref)


def _settle(db, did):
    """A device has said what it is: into the record it had before, if it had one. Its ID now."""
    merging = _mod('hcp_mdm_merge')
    return merging.settle(db, did) if merging else did


def code_info(code):
    c = _code(connect(), code)
    return {k: c[k] for k in ('USER', 'OWNERSHIP', 'KIND')} if c else {}


def _signs(info):
    """Weak signs in what a browser says that a phone is rooted or jailbroken: a list of words."""
    signs = []
    h = info.get('hints') if isinstance(info.get('hints'), dict) else {}
    blob = ' '.join(_text(x, 300) for x in (info.get('ua'), h.get('model'), h.get('brands'), info.get('model'))).lower()
    for word in ('lineage', 'cyanogen', 'graphene', 'calyx', 'magisk', 'cydia', 'sileo', 'electra', 'unc0ver', 'checkra1n', '/e/os', 'aosp on'):
        if word in blob:
            signs.append('its browser mentions %s' % word.strip())
    return signs


def _browser_hardware(hw):
    """What a phone's browser says about its hardware, tidied: {item: [text, 'inferred']}."""
    out = {}
    if not isinstance(hw, dict):
        return out

    def num(key, top):
        try:
            n = float(hw.get(key))
        except (TypeError, ValueError):
            return 0
        return n if 0 < n <= top else 0
    put = lambda key, text: out.update({key: [text, 'inferred']}) if text else None
    put('browser', _text(hw.get('browser'), 60))
    arch = _text(hw.get('arch'), 20)
    bits = _text(hw.get('bits'), 4)
    put('arch', (arch + (' %s-bit' % bits if bits in ('32', '64') else '')).strip())
    mem = num('memory', 1024)
    # a browser rounds the memory down and never says more than 8
    put('memory', ('%g GB or more' if mem >= 8 else 'about %g GB') % mem if mem else '')
    cores = int(num('cores', 512))
    put('cores', str(cores) if cores else '')
    w, h, ratio = num('width', 20000), num('height', 20000), num('ratio', 10) or 1
    if w and h:
        put('screen', '%d x %d pixels' % (round(min(w, h) * ratio), round(max(w, h) * ratio)))
    put('gpu', _text(hw.get('gpu'), 100))
    return out


def enrol(code, info, ip='', cookie='', more=False):
    """A phone or tablet enrolls itself with a code, from its browser: {ID, USER}. MORE: there is
    more to come about it (the app reads its IMEI and serial number)."""
    if not isinstance(info, dict):
        raise Fail(sec.E_INVALID, 'not an object')
    db = connect()
    c = _code(db, code)
    if not c:
        raise Fail(sec.E_FORBIDEN, 'the code is wrong or has expired: make a new one in the security dashboard')
    if c['KIND'] == 'computer':
        raise Fail(sec.E_INVALID, 'this code is for a computer: run the computer check with it')
    user = c['USER']
    platform = _text(info.get('platform'), 12).lower()
    platform = platform if platform in PLATFORMS else 'other'
    version = '.'.join(re.findall(r'\d+', _text(info.get('os_version'), 30))[:4])
    byod = c['OWNERSHIP'] == 'byod'
    visitor = ''
    fp = _mod('hcp_footprint')
    if cookie and fp:
        try:
            visitor = fp.visitor_of_cookie(cookie)
        except Exception:
            visitor = ''
    now = int(time.time())
    did = secrets.token_hex(8)
    # what it is: typed in by its owner, else worked out from the model number its browser gives
    code_model = _text(info.get('model_code'), 60)
    known = _known(platform, code_model)
    det = {}
    typed = _text(info.get('model'), 80)
    if typed.lower() in ('iphone', 'ipad', code_model.lower()):
        typed = ''
    model = typed or known['NAME'] or code_model or {'ios': 'iPhone', 'ipados': 'iPad'}.get(platform, '')
    maker = _text(info.get('maker'), 60)
    if maker.lower() == known['MAKER'].lower():
        maker = ''
    det['maker'] = ['', 'declared' if maker else 'inferred']
    det['model'] = ['', 'declared' if typed else 'inferred']
    maker = maker or known['MAKER']
    if code_model:
        det['model_code'] = [code_model, 'inferred']
    if known['CODENAME']:
        det['codename'] = [known['CODENAME'], 'inferred']
    if not byod:
        det.update(_browser_hardware(info.get('hw')))
    name = _text(info.get('name'), 60) or model or ('Tablet' if c['KIND'] == 'tablet' else 'Phone')
    declared = info.get('rooted_declared')
    typed = _text(info.get('imei'), 30)
    imei = imei_of(typed)
    if typed and not imei:
        raise Fail(sec.E_INVALID, 'that is not an IMEI: it has 15 digits (dial *#06# to see it)')
    _code(db, code, take=True)
    with db:
        db.execute('INSERT INTO devices (id, user, name, kind, platform, maker, model, os, os_version, serial, ownership, state, '
                   "enrolled, last_seen, last_ip, compliance, since, visitors) VALUES (?,?,?,?,?,?,?,?,?,'',?,'active',?,?,?,'unknown',?,?)",
                   (did, user, name, c['KIND'], platform, maker, model, _text(info.get('os'), 80), version,
                    c['OWNERSHIP'], now, now, '' if byod else _text(ip, 64), now, json.dumps([visitor] if visitor else [])))
        _set(db, did, model_code=code_model, details=det)
        if imei:
            _set(db, did, imei=imei)
        dev = _one(db, user, did)
        if version:
            if info.get('os_version_from') == 'owner':
                _put(db, did, 'os_version', version, 'declared', 'typed in when it was enrolled')
            else:
                _put(db, did, 'os_version', version, 'inferred', 'what its browser says')
        signs = _signs(info)
        if declared == 'yes':
            _put(db, did, 'rooted', 'yes', 'declared')
        elif signs:
            _put(db, did, 'rooted', 'suspected', 'inferred', '; '.join(signs))
        elif declared == 'no':
            _put(db, did, 'rooted', 'no', 'declared')
        _event(db, user, dev, 'enrolled', '%s enrolled as %s' % (c['KIND'], OWNERSHIP_WORDS[c['OWNERSHIP']]), c['ACTOR'])
        if declared == 'yes' or signs:
            _event(db, user, dev, 'rooted', 'said to be rooted or jailbroken' if declared == 'yes' else 'may be rooted or jailbroken: ' + '; '.join(signs))
    _step(db, code, 'connected', did)
    if not more:
        did = _settle(db, did)
    check_all(tell=False)
    return {'ID': did, 'USER': user}


def enrol_computer(code, computer):
    """The computer the check script just registered with CODE gets the ownership the code was made for."""
    db = connect()
    c = _code(db, code, take=True)
    if not c or c['KIND'] != 'computer':
        return {}
    sync(db)
    rows = _rows(db, 'WHERE user = ? AND computer = ?', (c['USER'], computer))
    if not rows:
        return {}
    with db:
        _set(db, rows[0]['id'], ownership=c['OWNERSHIP'])
        if c['OWNERSHIP'] == 'byod':
            _set(db, rows[0]['id'], serial='', last_ip='', details={k: v for k, v in rows[0]['details'].items() if k in BYOD_DETAILS})
        _event(db, c['USER'], rows[0], 'changed', 'enrolled as %s' % OWNERSHIP_WORDS[c['OWNERSHIP']], c['ACTOR'])
    inventory = _mod('hcp_inventory')
    if inventory:
        inventory.tidy(db)
    _step(db, code, 'connected', rows[0]['id'])
    did = _settle(db, rows[0]['id'])
    check_all(tell=False)
    return {'ID': did, 'USER': c['USER']}


# ------------------------------------------------------------------ the gate

def _now(visitors):
    """Visitors as the footprints know them now (two that turned out to be one browser are merged)."""
    fp = _mod('hcp_footprint')
    try:
        fdb = fp.connect()
        return {fp._root(fdb, v) for v in visitors if v} | set(visitors)
    except Exception:
        return set(visitors)


def _of_visitor(db, user, visitor):
    """The device of USER this browser belongs to: a lost one first, a retired one last."""
    if not visitor:
        return None
    mine = _now([visitor])
    found = [d for d in _rows(db, 'WHERE user = ?', (user,)) if mine & _now(d['visitors'])]
    found.sort(key=lambda d: ('lost', 'active', 'retired').index(d['state']) if d['state'] in STATES else 3)
    return found[0] if found else None


def _same_address(a, b):
    try:
        return ipaddress.ip_address(str(a).strip()) == ipaddress.ip_address(str(b).strip())
    except ValueError:
        return False


def seen(db, dev, info, trusted=''):
    """An enrolled browser came by: when, and the passkey it signed in with."""
    now = int(time.time())
    cols = {'last_seen': now}
    ip = _text((info or {}).get('ip'), 64)
    with db:
        pk = _mod('hcp_passkey')
        if trusted == 'yes' and pk and ip:
            # the passkey this sign-in used: the one used a moment ago, from this browser's address
            keys = [k for k in pk.public(dev['user'])['KEYS']
                    if now - int(k.get('LAST_USED') or 0) < 120 and _same_address(k.get('LAST_IP'), ip)]
            if len(keys) == 1:
                cols['passkeys'] = dev['passkeys'] + [keys[0]['ID']]
                _put(db, dev['id'], 'passkey', 'yes', 'proven')
                if keys[0].get('UV') == 'yes':
                    _put(db, dev['id'], 'screen_lock', 'yes', 'proven', 'a passkey that asks for the screen lock was used on it',
                         keep=('reported', 'managed'))
        _set(db, dev['id'], **cols)


def _passkey_browser(db, user, visitor, info):
    """A browser the footprint does not know yet that has just signed in with a passkey (Safari on an
    iPhone or iPad drops its cookie in private browsing, and its fingerprint changes): it is the
    device's when USER has exactly one managed device, not personal, last at this address, whose
    system the browser names. The browser is then kept on that device; else None."""
    ip, ua = _text((info or {}).get('ip'), 64), _text((info or {}).get('ua'), 300)
    if not ip or not ua:
        return None
    apple = {}
    try:
        apple = dict(db.execute("SELECT udid, last_ip FROM apple_devices WHERE udid != ''").fetchall())
    except Exception:
        pass
    found = []
    for d in _rows(db, 'WHERE user = ?', (user,)):
        last = d['last_ip'] or (apple.get(d['provider_id'], '') if d['provider'] == 'apple' else '')
        if (d['provider'] and d['state'] == 'active' and d['ownership'] != 'byod' and _same_address(last, ip)
                and re.search(_UA_OF.get(d['platform'] or '', r'^$'), ua)):
            found.append(d)
    if len(found) != 1:
        return None
    dev = found[0]
    with db:
        _set(db, dev['id'], visitors=dev['visitors'] + [visitor])
        _event(db, user, dev, 'changed', 'a browser that signed in with a passkey from its address was linked to it', '')
    dev['visitors'] = dev['visitors'] + [visitor]
    return dev


def gate(user, visitor, info=None, trusted=''):
    """Whether this browser of USER may use the panel: {ALLOW, WHY, DEVICE, WARN}. A fault in here
    never keeps anybody out."""
    yes = {'ALLOW': 'yes', 'WHY': '', 'DEVICE': '', 'WARN': '', 'FAILS': []}
    try:
        if not re.fullmatch(USER_RE, user or ''):
            return yes
        db = connect()
        pol = policy(db)
        visitor = re.sub(r'[^0-9a-f-]', '', str(visitor or '').lower())[:40]
        dev = _of_visitor(db, user, visitor)
        if not dev and trusted == 'yes' and visitor:
            dev = _passkey_browser(db, user, visitor, info)
        watch = _mod('hcp_mdm_watch') if dev else None
        watched = bool(watch and watch.on(db, dev['id']))
        if watched:
            # "Sign it out if it's used again": the account's sessions from this address end (this one
            # too), and it is told. That holds for an administrator's device as well: the watch is
            # something an administrator put on, and takes off from another browser or the command line
            watch.sighting(dev['id'], 'browser', _text((info or {}).get('ip'), 64), db)
            return dict(yes, ALLOW='no', SIGNED_OUT='yes', DEVICE=dev['id'],
                        WHY='This device is on the watch list, so it is signed out whenever it is used. '
                            'An administrator can take it off the list, or mark it found, in the security dashboard.')
        if user in admins():
            # an administrator is never refused; the device is still noted as seen
            if dev and dev['state'] == 'active':
                seen(db, dev, info, trusted)
            return dict(yes, DEVICE=dev['id'] if dev else '')
        if not dev:
            if pol['REQUIRE_ENROLLED'] == 'yes':
                return dict(yes, ALLOW='no', WHY='Only enrolled devices may use this panel, and this one is not enrolled. '
                            'Ask the administrator for an enrollment code.')
            return yes
        if dev['state'] == 'lost':
            return dict(yes, ALLOW='no', DEVICE=dev['id'], WHY='This device was reported lost. If you have it back, ask the administrator to mark it found.')
        if dev['state'] == 'retired':
            return dict(yes, ALLOW='no', DEVICE=dev['id'], WHY='This device was retired. Ask the administrator to enroll it again.')
        seen(db, dev, info, trusted)
        dev = _one(db, user, dev['id'])
        word, fails, unknown, ends = _judge(dev, _posture(db, dev), pol, int(time.time()))
        why = ' '.join(f['WHAT'] for f in fails)
        if _blocked(dev, word, pol, ()):
            return dict(yes, ALLOW='no', DEVICE=dev['id'], WHY='This device does not keep to the device policy. ' + why,
                        FAILS=[{'WHAT': f['WHAT'], 'FIX': f.get('FIX', '')} for f in fails])
        warn = ''
        if word == 'grace':
            warn = 'This device does not keep to the device policy. %s' % why
        return dict(yes, DEVICE=dev['id'], WARN=warn)
    except Exception as e:
        try:
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-log-action'), 'system', 'Warning', 'Security',
                            'The device gate had a fault and let the sign-in through: %s' % type(e).__name__], capture_output=True, timeout=30)
        except Exception:
            pass
        return yes


# ------------------------------------------------------------------ changes

def _end_sessions(user):
    """The account's open panel sessions closed. Best effort."""
    base = os.path.join(HESTIA, 'data', 'sessions')
    mark = ('user|s:%d:"%s";' % (len(user), user)).encode()
    try:
        for name in os.listdir(base):
            path = os.path.join(base, name)
            if not name.startswith('sess_'):
                continue
            try:
                with open(path, 'rb') as f:
                    if mark in f.read(1 << 20):
                        os.remove(path)
            except OSError:
                continue
    except OSError:
        pass


# ---- a device's check-in vouches for the network it comes from ----
# An enrolled, active device that proves who it is (its key) frees the address it checks in from
# from CrowdSec's bans and puts it on the allowlist for 24 hours, so its owner can sign in from
# there even after CrowdSec banned the address. Not for a device marked compromised, lost or
# retired, nor a personal one (its address is not kept). At most every 10 minutes per network;
# the work is done apart, so the check-in doesn't wait for it.
VOUCHED = os.path.join(STATE, 'vouched.json')


def _device_net(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if not a.is_global:
        return None
    return ipaddress.ip_network('%s/%d' % (a, 64 if a.version == 6 else 32), strict=False)


def vouch(dev, ip):
    if dev.get('compromised') == 'yes' or dev.get('state') != 'active' or dev.get('ownership') == 'byod':
        return False
    net = _device_net(ip)
    if net is None:
        return False
    try:
        with open(VOUCHED, encoding='utf-8') as f:
            seen = json.load(f)
    except (OSError, ValueError):
        seen = {}
    now = int(time.time())
    seen = {k: v for k, v in seen.items() if now - int(v) < 86400}
    if now - int(seen.get(str(net), 0)) < 600:
        return False
    seen[str(net)] = now
    try:
        with open(VOUCHED + '.new', 'w', encoding='utf-8') as f:
            json.dump(seen, f)
        os.replace(VOUCHED + '.new', VOUCHED)
    except OSError:
        return False
    try:
        subprocess.Popen([os.path.join(HESTIA, 'bin', 'v-add-mdm-device-network'), str(ip).strip(), str(net)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        return False
    return True


def untrust(dev):
    """A compromised device's network off the allowlist (the address it last checked in from)."""
    net = _device_net(dev.get('last_ip') or '')
    if net is None:
        return
    value = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    try:
        code = subprocess.run(['cscli', 'allowlists', 'inspect', 'hestia', '-o', 'json'], capture_output=True, text=True, timeout=30)
        items = json.loads(code.stdout).get('items') or [] if code.returncode == 0 else []
    except (OSError, ValueError, subprocess.TimeoutExpired, AttributeError):
        return
    # only what device check-ins put there: never the server's own address or one added by hand
    if any(i.get('value') == value and 'enrolled device' in str(i.get('description', '')) for i in items):
        subprocess.run(['cscli', 'allowlists', 'remove', 'hestia', value], capture_output=True, timeout=30)
    try:
        with open(VOUCHED, encoding='utf-8') as f:
            seen = json.load(f)
        seen.pop(str(net), None)
        with open(VOUCHED, 'w', encoding='utf-8') as f:
            json.dump(seen, f)
    except (OSError, ValueError):
        pass


def revoke(db, dev):
    """Takes a device's access away: its passkeys, its computer registration, the open sessions,
    and what else made it a trusted device (its trusted browsers, its sign-in certificate:
    hcp_mdm_watch.untrust)."""
    done = []
    pk, dv = _mod('hcp_passkey'), _mod('hcp_device')
    watch = _mod('hcp_mdm_watch')
    if watch:
        try:
            done += watch.untrust(db, dev)
        except Exception:
            pass
    # a passkey that syncs between devices may be on another of the account's devices too: it stays
    shared = {k for d in _rows(db, "WHERE user = ? AND state = 'active' AND id != ?", (dev['user'], dev['id'])) for k in d['passkeys']}
    for key in dev['passkeys']:
        if key in shared:
            done.append('a passkey kept (another of the account\'s devices uses it too)')
            continue
        try:
            pk.delete(dev['user'], key)
            done.append('a passkey removed')
        except Exception:
            pass
    if dev['computer'] and dv:
        try:
            dv.delete(dev['user'], dev['computer'])
            done.append('its computer registration removed')
        except Exception:
            pass
    _end_sessions(dev['user'])
    done.append('open sessions of the account closed')
    with db:
        _set(db, dev['id'], passkeys=[], computer='')
    return done


class Provider:
    """A management service that can reach into a device. None is set up here."""
    name = 'none'

    def _no(self, *a):
        raise Fail(sec.E_INVALID, 'this needs a device management service, and none is set up: '
                   'what can be done from here is to mark the device lost or retire it')
    lock = wipe = restart = unmanage = push_policy = sync = _no

    def rules(self, dev):
        return []


def _app_owner(dev):
    """yes when the Hestia app is the phone's device owner (it can lock, restart and erase it)."""
    app = _mod('hcp_mdm_app') if dev['provider'] == 'app' else None
    try:
        return 'yes' if app and app.is_owner(dev['id']) else 'no'
    except Exception:
        return 'no'


def _app_extra(dev):
    """What the Hestia app, as device owner, reports beyond the policy: battery, network, SIM and
    the like, and where the phone was when it was last located."""
    app = _mod('hcp_mdm_app') if dev['provider'] == 'app' else None
    try:
        return app.extra(dev) if app else {}
    except Exception:
        return {}


def where(dev, extra=None):
    """Where a device was last placed, for the map: found by the Hestia app, or a position its
    browser shared with the panel, whichever is newer. Never for a personal device."""
    if dev['ownership'] == 'byod':
        return None
    best = None
    loc = (_app_extra(dev) if extra is None else extra).get('LOCATED')
    if loc:
        best = {'LAT': loc['LAT'], 'LON': loc['LON'], 'ACCURACY': loc['ACCURACY'], 'AT': loc['AT'], 'FROM': 'app',
                'LIVE': loc.get('LIVE', '')}
    fp = _mod('hcp_footprint') if dev['visitors'] else None
    if fp:
        try:
            fdb = fp.connect()
            for v in dev['visitors']:
                r = fp._layer(fdb, fp._root(fdb, v), 'gps')
                g = json.loads(r[2]) if r else {}
                if r and isinstance(g.get('lat'), (int, float)) and isinstance(g.get('lng'), (int, float)) and (
                        not best or r[0] > best['AT']):
                    best = {'LAT': float(g['lat']), 'LON': float(g['lng']), 'ACCURACY': int(g.get('accuracy_meters') or 0),
                            'AT': r[0], 'FROM': 'browser'}
        except Exception:
            pass
    return best


def address(user, did):
    """The approximate street address where a device was last placed (where()), looked up the
    way the visitor pages do it and kept: {ADDRESS, PRECISION house|street, SOURCE, AT}, or {}."""
    db = connect()
    dev = _one(db, _user(user), did)
    w = where(dev)
    fp = _mod('hcp_footprint') if w else None
    if not fp:
        return {}
    try:
        a = fp.street(fp.connect(), w['LAT'], w['LON'], w.get('ACCURACY'))
    except Exception:
        a = None
    if not a or not a.get('address'):
        return {'AT': w['AT']}
    return {'ADDRESS': a['address'], 'PRECISION': a.get('precision', 'street'), 'SOURCE': a.get('source', ''), 'AT': w['AT']}


def _remote_state(dev):
    """Whether a phone with the Hestia app, or a computer, can be reached for remote control."""
    rm = _mod('hcp_mdm_remote') if dev['provider'] == 'app' or dev['kind'] == 'computer' else None
    try:
        return rm.state(dev) if rm else {}
    except Exception:
        return {}


def provider(dev=None):
    """The management service a device is under."""
    if dev and dev.get('provider') == 'android':
        android = _mod('hcp_mdm_android')
        if android:
            return android.Provider()
    if dev and dev.get('provider') == 'windows':
        windows = _mod('hcp_mdm_windows')
        if windows:
            return windows.Provider()
    if dev and dev.get('provider') == 'apple':
        apple = _mod('hcp_mdm_apple')
        if apple:
            return apple.Provider()
    if dev and dev.get('provider') == 'app':
        app = _mod('hcp_mdm_app')
        if app:
            return app.Provider()
    return Provider()


def change(user, did, what, value='', actor=''):
    db = connect()
    dev = _one(db, _user(user), did)
    value = str(value or '').strip()
    if what in ('lock', 'wipe'):
        if dev['state'] == 'retired':
            raise Fail(sec.E_INVALID, 'the device is retired')
        getattr(provider(dev), what)(dev)
        if what == 'lock':
            said = 'locked through its management service'
        else:
            # erased: it is gone from management, so it is retired here as well
            with db:
                _set(db, did, state='retired', compliance='unknown')
            said = 'erased through its management service and retired: ' + ', '.join(revoke(db, dev))
        with db:
            _event(db, user, dev, 'retired' if what == 'wipe' else 'changed', said, actor)
        if what == 'wipe':
            check_all(tell=False)
        return {'ID': did, 'USER': user, 'DONE': said}
    if dev['state'] == 'retired' and what != 'note':
        raise Fail(sec.E_INVALID, 'the device is retired: enroll it again to use it')
    if what == 'locate':
        p = provider(dev)
        if not hasattr(p, 'locate'):
            raise Fail(sec.E_INVALID, 'its management service cannot find it')
        p.locate(dev, actor)
        said = 'asked where it is (located by %s)' % (_text(actor, 40) or 'the administrator')
        with db:
            _event(db, user, dev, 'changed', said, actor)
        return {'ID': did, 'USER': user, 'DONE': said}
    if what == 'track':
        p = provider(dev)
        if not hasattr(p, 'track'):
            raise Fail(sec.E_INVALID, 'its management service cannot share where it is')
        every = p.track(dev, value, actor)
        app = _mod('hcp_mdm_app')
        said = ('live location on: the phone says where it is every %s' % app.every_words(every) if every
                else 'live location off: the phone no longer says where it is by itself')
        with db:
            _event(db, user, dev, 'changed', said, actor)
        return {'ID': did, 'USER': user, 'DONE': said}
    if what == 'watch':
        p = provider(dev)
        if not hasattr(p, 'watch'):
            raise Fail(sec.E_INVALID, 'its management service cannot share where it is')
        minutes = p.watch(dev, value, actor)
        said = ('watched live: the phone says where it is every few seconds while a page is open on it' if minutes
                else 'stopped watching it live')
        with db:
            _event(db, user, dev, 'changed', said, actor)
        return {'ID': did, 'USER': user, 'DONE': said}
    if what in ('install', 'remove'):
        p = provider(dev)
        if not hasattr(p, what):
            raise Fail(sec.E_INVALID, 'its management service cannot put apps on it')
        name = getattr(p, what)(dev, value, actor)
        said = ('ordered to install %s' if what == 'install' else 'ordered to remove %s') % name
        with db:
            _event(db, user, dev, 'changed', said, actor)
        return {'ID': did, 'USER': user, 'DONE': said}
    if what in ('restart', 'unmanage'):
        p = provider(dev)
        if not hasattr(p, what):
            raise Fail(sec.E_INVALID, 'its management service cannot do that')
        getattr(p, what)(dev)
        said = ('a restart was ordered: it happens at its next call' if what == 'restart'
                else 'the Hestia app on it no longer reports' if dev['provider'] == 'app'
                else 'ordered out of management: it leaves at its next call')
        with db:
            _event(db, user, dev, 'changed', said, actor)
        return {'ID': did, 'USER': user, 'DONE': said}
    said = ''
    if what == 'name':
        if not _text(value, 60):
            raise Fail(sec.E_INVALID, 'a name, please')
        with db:
            _set(db, did, name=_text(value, 60))
        said = 'named %s' % _text(value, 60)
    elif what == 'imei':
        if dev['kind'] == 'computer':
            raise Fail(sec.E_INVALID, 'a computer has no IMEI')
        imei = imei_of(value)
        if value and not imei:
            raise Fail(sec.E_INVALID, 'that is not an IMEI: it has 15 digits (dial *#06# on the device to see it)')
        with db:
            _set(db, did, imei=imei)
        said = 'IMEI set' if imei else 'IMEI removed'
    elif what in ('maker', 'model'):
        # typed in by a person; emptied, it is worked out from the model number again
        det = dict(dev['details'])
        text = _text(value, 80)
        det[what] = ['', 'declared' if text else 'inferred']
        with db:
            _set(db, did, details=det, **{what: text or (dev['model_code'] if what == 'model' else '')})
        name_models(db)
        said = '%s set to %s' % (what, text) if text else '%s no longer typed in' % what
    elif what == 'note':
        with db:
            _set(db, did, note=_text(value, 300))
        said = 'note changed'
    elif what == 'ownership':
        if value not in OWNERSHIPS:
            raise Fail(sec.E_INVALID, 'own, cope or byod')
        with db:
            _set(db, did, ownership=value)
            if value == 'byod':
                _set(db, did, serial='', last_ip='', details={k: v for k, v in dev['details'].items() if k in BYOD_DETAILS})
        inventory = _mod('hcp_inventory')
        if inventory:
            inventory.tidy(db)      # what is installed on a personal device is not kept
        said = 'is now %s' % OWNERSHIP_WORDS[value]
    elif what == 'allow-root':
        if value not in ('yes', 'no'):
            raise Fail(sec.E_INVALID, 'yes or no')
        with db:
            _set(db, did, root_allowed=value)
        said = 'allowed although rooted or jailbroken' if value == 'yes' else 'no longer allowed if rooted or jailbroken'
    elif what == 'rooted':
        if value not in ('yes', 'no', 'suspected'):
            raise Fail(sec.E_INVALID, 'yes, no or suspected')
        with db:
            _put(db, did, 'rooted', value, 'declared', 'set by %s' % (_text(actor, 40) or 'the administrator'))
        said = 'rooted or jailbroken: %s' % value
    elif what == 'lost':
        # VALUE nowatch: without "Sign it out if it's used again" (it is on unless that is said)
        if value not in ('', 'watch', 'nowatch'):
            raise Fail(sec.E_INVALID, 'lost takes nothing, watch or nowatch')
        if dev['state'] == 'lost':
            raise Fail(sec.E_INVALID, 'it is marked lost already')
        with db:
            _set(db, did, state='lost')
        said = 'marked lost: ' + ', '.join(revoke(db, dev))
        watch = _mod('hcp_mdm_watch')
        if watch and value != 'nowatch':
            watch.watch_on(db, dev, actor, 'lost')
            said += '; on the watch list (signed out if it is used again)'
    elif what == 'signout':
        # "Sign it out if it's used again": the watch list, by hand
        watch = _mod('hcp_mdm_watch')
        if value not in ('yes', 'no') or not watch:
            raise Fail(sec.E_INVALID, 'yes or no')
        if value == 'yes':
            if watch.on(db, did):
                raise Fail(sec.E_INVALID, 'it is on the watch list already')
            watch.watch_on(db, dev, actor, {'lost': 'lost'}.get(dev['state'], 'compromised' if dev['compromised'] == 'yes' else 'hand'))
            said = 'put on the watch list: it is signed out if it is used again'
        else:
            if not watch.watch_off(db, did):
                raise Fail(sec.E_INVALID, 'it is not on the watch list')
            said = 'taken off the watch list'
    elif what == 'compromised':
        # the emergency switch: somebody else has the device or got into it. Its access is taken
        # away as for a lost one, and the network it checks in from is no longer trusted: its
        # check-ins stop freeing that address from CrowdSec's bans.
        if value not in ('yes', 'no'):
            raise Fail(sec.E_INVALID, 'yes or no')
        if value == 'yes':
            with db:
                _set(db, did, compromised='yes', **({'state': 'lost'} if dev['state'] == 'active' else {}))
            taken = revoke(db, dev) if dev['state'] == 'active' else []
            untrust(dev)
            said = 'marked compromised (emergency)' + (': ' + ', '.join(taken) if taken else '') + \
                '; the network it checks in from is no longer trusted'
        else:
            with db:
                _set(db, did, compromised='')
            said = 'no longer marked compromised' + (' (it stays marked lost until it is marked found)' if dev['state'] == 'lost' else '')
    elif what == 'found':
        if dev['state'] != 'lost':
            raise Fail(sec.E_INVALID, 'it is not marked lost')
        with db:
            _set(db, did, state='active', last_seen=int(time.time()))
        said = 'marked found (its passkeys, registration, trusted browser and sign-in certificate have to be added again)'
        watch = _mod('hcp_mdm_watch')
        if watch and watch.watch_off(db, did):
            said += '; taken off the watch list'
    elif what == 'retire':
        with db:
            _set(db, did, state='retired', compliance='unknown')
        said = 'retired: ' + ', '.join(revoke(db, dev))
    else:
        raise Fail(sec.E_INVALID, 'name, maker, model, note, imei, ownership, lost, found, signout, retire, allow-root, rooted, '
                   'lock, wipe, restart or unmanage')
    with db:
        _event(db, user, dev, {'lost': 'lost', 'found': 'found', 'retire': 'retired', 'allow-root': 'rooted', 'rooted': 'rooted',
                               'compromised': 'lost' if value == 'yes' else 'changed'}.get(what, 'changed'),
               said, actor)
    if what in ('lost', 'retire') or (what == 'compromised' and value == 'yes'):
        root = _conf(os.path.join(HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
        how = {'lost': 'marked lost', 'retire': 'retired', 'compromised': 'marked compromised (emergency)'}[what]
        html = '<p>The device <b>%s</b> of <b>%s</b> was %s. It can no longer use the panel.</p>' % (
            _esc(dev['name'] or 'Device'), _esc(user), how)
        if 'on the watch list' in said:
            html += ('<p>It is on the watch list: if it is used again, the account\'s panel sessions from that address are closed '
                     'and you are told.</p>')
        for who in {user, root}:
            _tell(who, 'A device was %s' % how, html)
    check_all(tell=False)
    return {'ID': did, 'USER': user, 'DONE': said}


def delete(user, did, actor=''):
    db = connect()
    dev = _one(db, _user(user), did)
    if dev['state'] != 'retired':
        raise Fail(sec.E_INVALID, 'retire the device first')
    with db:
        db.execute('DELETE FROM posture WHERE device = ?', (did,))
        db.execute('DELETE FROM devices WHERE id = ?', (did,))
        _event(db, user, dev, 'deleted', 'record deleted', actor)
    inventory = _mod('hcp_inventory')
    if inventory:
        inventory.tidy(db)
    watch = _mod('hcp_mdm_watch')
    if watch:
        watch.forget(db, did)
    merging = _mod('hcp_mdm_merge')
    if merging:
        merging.forget(db, did)
    control, windows = _mod('hcp_mdm_control'), _mod('hcp_mdm_windows')
    if control:
        control.forget(db, did)
    if windows:
        windows.forgotten(did)


def events(days=30, user=None):
    db = connect()
    days = max(1, min(400, int(days)))
    q, args = 'SELECT ts, user, device, name, kind, text, actor FROM events WHERE ts >= ?', [int(time.time()) - days * 86400]
    if user:
        q += " AND (user = ? OR (user = '' AND kind = 'policy'))"
        args.append(_user(user))
    return [dict(zip(('TS', 'USER', 'DEVICE', 'NAME', 'KIND', 'TEXT', 'ACTOR'), r))
            for r in db.execute(q + ' ORDER BY ts DESC, id DESC LIMIT 500', args)]


# the browser's system, as its user agent says it, for each device platform (an iPad's Safari says Macintosh)
_UA_OF = {'windows': r'Windows', 'macos': r'Mac OS X|Macintosh', 'ipados': r'iPad|Macintosh', 'ios': r'iPhone|iPod',
          'android': r'Android', 'linux': r'Linux|X11', 'chromeos': r'CrOS'}
_SIGNIN_KINDS = ('signin', 'signin_failed', 'verify', 'hold', 'mfa')


def devices_of_events(rows, owner_of=None):
    """Adds DEVICE ({ID, NAME, NUMBER, HOW: sure|probably}) to the security events (hcp_events.search)
    that came from an enrolled device: its own device events, panel changes made to it, and sign-ins
    from it. A sign-in is the device's for sure when its browser is one the device record knows (the
    footprint saw that browser at the same address within ten minutes); probably, when the account
    has one managed device whose last address is that one and whose system the browser names.
    OWNER_OF: a mailbox's account (hcp_events.owner_of), for mailbox sign-ins."""
    if not rows or not os.path.exists(DB):
        return rows
    db = sqlite3.connect(DB, timeout=10)
    try:
        devs = {}
        for r in db.execute("SELECT id, user, name, number, platform, provider, last_ip, visitors FROM devices WHERE state != 'retired'"):
            try:
                vis = json.loads(r[7] or '[]')
            except ValueError:
                vis = []
            devs[r[0]] = {'ID': r[0], 'USER': r[1], 'NAME': r[2] or 'device', 'NUMBER': r[3], 'PLATFORM': r[4] or '',
                          'MANAGED': bool(r[5]), 'IP': r[6] or '', 'VISITORS': set(vis)}
        if not devs:
            return rows
        of_visitor = {v: d for d in devs.values() for v in d['VISITORS']}
        tag = lambda d, how: {'ID': d['ID'], 'NAME': d['NAME'], 'NUMBER': d['NUMBER'], 'HOW': how}
        # device events carry the device's own event number (key device:N)
        nums = [int(e['KEY'][7:]) for e in rows if (e.get('KEY') or '').startswith('device:') and e['KEY'][7:].isdigit()]
        by_num = {}
        for i in range(0, len(nums), 500):
            part = nums[i:i + 500]
            by_num.update(db.execute('SELECT id, device FROM events WHERE id IN (%s)' % ','.join('?' * len(part)), part).fetchall())
    finally:
        db.close()
    # the browsers the footprint saw at the sign-ins' addresses, around their times
    seen = {}
    want = [e for e in rows if e.get('KIND') in _SIGNIN_KINDS and e.get('IP')]
    fp = _mod('hcp_footprint')
    if want and fp and of_visitor:
        try:
            fdb = fp.connect()
            lo, hi = min(e['TS'] for e in want) - 600, max(e['LAST'] or e['TS'] for e in want) + 600
            ips = {e['IP'] for e in want}
            roots = {}
            for uuid, ts, ip in fdb.execute('SELECT uuid, ts, ip FROM events WHERE ts BETWEEN ? AND ?', (lo, hi)):
                if ip in ips:
                    if uuid not in roots:
                        roots[uuid] = fp._root(fdb, uuid)
                    if roots[uuid] in of_visitor:
                        seen.setdefault(ip, []).append((ts, of_visitor[roots[uuid]]))
        except Exception:
            seen = {}
    for e in rows:
        d = None
        key = e.get('KEY') or ''
        if key.startswith('device:') and key[7:].isdigit() and by_num.get(int(key[7:])) in devs:
            d = tag(devs[by_num[int(key[7:])]], 'sure')
        elif e.get('KIND') == 'action':
            m = re.search(r'\bid=([0-9a-f]{16})\b', e.get('DETAIL') or '')
            if m and m.group(1) in devs:
                d = tag(devs[m.group(1)], 'sure')
        elif e.get('KIND') in _SIGNIN_KINDS and e.get('IP'):
            whose = {e.get('ACCOUNT') or '', (owner_of(e['MAILBOX']) or '') if e.get('MAILBOX') and owner_of else ''} - {''}
            near = [x for ts, x in seen.get(e['IP'], ()) if e['TS'] - 600 <= ts <= (e['LAST'] or e['TS']) + 600 and (not whose or x['USER'] in whose)]
            if near:
                d = tag(near[0], 'sure')
            else:
                ua = e.get('AGENT') or ''
                maybe = [x for x in devs.values() if x['MANAGED'] and x['IP'] == e['IP'] and x['USER'] in whose
                         and (not ua or re.search(_UA_OF.get(x['PLATFORM'], r'^$'), ua))]
                if len(maybe) == 1:
                    d = tag(maybe[0], 'probably')
        if d:
            e['DEVICE'] = d
    return rows
