"""The computer check (v-add-user-device): a small script the user runs on a computer, with their
consent, that reads what a browser can't, namely the hardware (MAC) addresses of its network
adapters, its serial number, maker, model and system, and registers the computer to their panel
account. It shows what it will send and asks before sending.

Registering takes a one-time code from the security dashboard (v-add-user-device-code, 10
minutes). The script then keeps a secret of its own on the computer; running it again sends a
fresh check with that secret, and a serial number or adapter that changed is noted.

Stored per account in data/users/USER/computers.json (root only):
  [{ID, SECRET (sha256 of it), HOST, MAKER, MODEL, SERIAL, OS, ADAPTERS [{NAME, MAC, KIND, PERMANENT}],
    CREATED, LAST_CHECK, LAST_IP, CHECKS, CHANGES [{TS, WHAT}]}]
Codes waiting: /var/lib/hestia-security/device-codes.json.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time

import hcp_security as sec

HESTIA = sec.HESTIA
CODES = '/var/lib/hestia-security/device-codes.json'
CODE_MINUTES = 10
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
MAX_DEVICES = 30


class Fail(sec.Fail):
    pass


def _user_dir(user):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,30}', user or ''):
        raise Fail(sec.E_INVALID, 'not a user name')
    d = os.path.join(HESTIA, 'data', 'users', user)
    if not os.path.isdir(d):
        raise Fail(sec.E_NOTEXIST, "user %s doesn't exist" % user)
    return d


def _write(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + '.new', 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=1)
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def load(user):
    try:
        with open(os.path.join(_user_dir(user), 'computers.json'), encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def save(user, devices):
    _write(os.path.join(_user_dir(user), 'computers.json'), devices)


def _fp():
    """The visitor footprints (hcp_footprint), or None where they are not installed."""
    try:
        import hcp_footprint
        return hcp_footprint
    except Exception:
        return None


def _link(user, did, ip, platform, visitor=''):
    """The computer linked to the footprints of its browsers; never in the way of the check."""
    fp = _fp()
    try:
        return fp.link_computer(user, did, ip, platform, visitor) if fp else []
    except Exception:
        return []


def public(user):
    fp = _fp()
    out = []
    for d in load(user):
        d = {k: v for k, v in d.items() if k != 'SECRET'}
        try:
            d['VISITORS'] = fp.visitors_of_computer(user, d['ID']) if fp else []
        except Exception:
            d['VISITORS'] = []
        out.append(d)
    return {'USER': user, 'DEVICES': out}


def users():
    base = os.path.join(HESTIA, 'data', 'users')
    return [public(u) for u in sorted(os.listdir(base)) if os.path.isfile(os.path.join(base, u, 'user.conf'))]


# ------------------------------------------------------------------ one-time codes

def _codes():
    try:
        with open(CODES, encoding='utf-8') as f:
            c = json.load(f)
    except (OSError, ValueError):
        c = {}
    now = time.time()
    return {k: v for k, v in c.items() if isinstance(v, dict) and v.get('EXPIRES', 0) > now}


def new_code(user, cookie=''):
    """A code for USER; COOKIE is the footprint cookie of the browser that asked for it, when that
    browser is USER's own: the computer it registers is then linked to that browser."""
    _user_dir(user)
    c = _codes()
    code = ''.join(secrets.choice(ALPHABET) for _ in range(10))
    visitor = ''
    if cookie and _fp():
        try:
            visitor = _fp().visitor_of_cookie(cookie)
        except Exception:
            visitor = ''
    c[code] = {'USER': user, 'EXPIRES': int(time.time()) + CODE_MINUTES * 60, 'VISITOR': visitor}
    _write(CODES, c)
    return {'CODE': code, 'USER': user, 'MINUTES': CODE_MINUTES}


def code_user(code):
    """The account a code that is still waiting is for, else ''."""
    code = re.sub(r'[^A-Z0-9]', '', str(code or '').upper())
    for k, v in _codes().items():
        if hmac.compare_digest(k, code):
            return v['USER']
    return ''


def _take_code(code):
    code = re.sub(r'[^A-Z0-9]', '', str(code or '').upper())
    c = _codes()
    for k in list(c):
        if hmac.compare_digest(k, code):
            entry = c.pop(k)
            _write(CODES, c)
            return entry
    _write(CODES, c)
    return {}


# ------------------------------------------------------------------ what the script sends

MAC = re.compile(r'^([0-9A-F]{2}[:-]){5}[0-9A-F]{2}$', re.I)


def _text(v, n=120):
    return re.sub(r'[\x00-\x1f\x7f<>]+', ' ', str(v or '')).strip()[:n]


def _mac(v):
    v = str(v or '').strip()
    if not MAC.match(v):
        return ''
    v = v.upper().replace('-', ':')
    return '' if v in ('00:00:00:00:00:00', 'FF:FF:FF:FF:FF:FF') else v


def clean(info):
    if not isinstance(info, dict):
        raise Fail(sec.E_INVALID, 'not an object')
    adapters = []
    for a in (info.get('adapters') or [])[:24]:
        if not isinstance(a, dict):
            continue
        mac = _mac(a.get('mac'))
        if not mac:
            continue
        perm = _mac(a.get('permanent'))
        adapters.append({'NAME': _text(a.get('name'), 80), 'MAC': perm or mac, 'CURRENT': mac if perm and perm != mac else '',
                         'KIND': _text(a.get('kind'), 40), 'PERMANENT': 'yes' if perm else 'no',
                         'RANDOM': 'yes' if int((perm or mac)[:2], 16) & 0x02 else 'no'})
    out = {'HOST': _text(info.get('host'), 80), 'MAKER': _text(info.get('maker'), 80), 'MODEL': _text(info.get('model'), 120),
           'SERIAL': _text(info.get('serial'), 80), 'OS': _text(info.get('os'), 120), 'PLATFORM': _text(info.get('platform'), 20),
           'ADAPTERS': adapters, 'AGENT': _text(info.get('agent'), 40)}
    # whether the computer checks in by itself every day (left as it was when the check does not say)
    if info.get('scheduled') in ('yes', 'no'):
        out['SCHEDULED'] = info['scheduled']
    # how the computer is protected, as its check read it (the device policy looks at this)
    words = {'encryption': ('yes', 'no', 'partial'), 'screen_lock': ('yes', 'no'), 'firewall': ('yes', 'no'),
             'antivirus': ('yes', 'no'), 'updates': ('auto', 'manual', 'off'), 'secure_boot': ('yes', 'no'),
             'signatures': ('yes', 'no')}
    told = info.get('posture') if isinstance(info.get('posture'), dict) else {}
    posture = {k: told[k] for k, ok in words.items() if told.get(k) in ok}
    if str(told.get('idle_lock', '')).isdigit() and int(told['idle_lock']) <= 1440:
        posture['idle_lock'] = int(told['idle_lock'])
    if re.fullmatch(r'[0-9.]{1,30}', str(told.get('os_version') or '')):
        posture['os_version'] = str(told['os_version'])
    if told.get('antivirus_name'):
        posture['antivirus_name'] = _text(told['antivirus_name'], 60)
    out['POSTURE'] = posture
    # what the computer is made of, as its check read it
    told = info.get('hardware') if isinstance(info.get('hardware'), dict) else {}
    out['HARDWARE'] = {k: _text(told[k], 200) for k in ('form', 'sku', 'cpu', 'cores', 'arch', 'memory', 'storage', 'screen',
                                                         'gpu', 'board', 'firmware', 'tpm') if _text(told.get(k), 200)}
    if out['SERIAL'].lower() in ('to be filled by o.e.m.', 'default string', 'system serial number', 'none', '0', '00000000'):
        out['SERIAL'] = ''
    if not out['ADAPTERS'] and not out['SERIAL']:
        raise Fail(sec.E_INVALID, 'nothing to identify the computer by')
    return out


def _changes(old, new):
    out = []
    if old.get('SERIAL') and new['SERIAL'] and old['SERIAL'] != new['SERIAL']:
        out.append('serial number %s became %s' % (old['SERIAL'], new['SERIAL']))
    before = {a['MAC'] for a in old.get('ADAPTERS') or []}
    after = {a['MAC'] for a in new['ADAPTERS']}
    for m in sorted(after - before):
        out.append('new adapter %s' % m)
    for m in sorted(before - after):
        out.append('adapter %s gone' % m)
    for k, what in (('MODEL', 'model'), ('HOST', 'name')):
        if old.get(k) and new[k] and old[k] != new[k]:
            out.append('%s %s became %s' % (what, old[k], new[k]))
    return out


def register(code, info, ip=''):
    """A new computer for the account the code is for: returns {ID, SECRET, USER}."""
    data = clean(info)
    entry = _take_code(code)
    user = entry.get('USER', '')
    if not user:
        raise Fail(sec.E_FORBIDEN, 'the code is wrong or has expired: make a new one in the security dashboard')
    devices = load(user)
    if len(devices) >= MAX_DEVICES:
        raise Fail(sec.E_INVALID, 'an account holds at most %d computers' % MAX_DEVICES)
    secret = secrets.token_urlsafe(32)
    now = int(time.time())
    dev = dict(data, ID=secrets.token_hex(8), SECRET=hashlib.sha256(secret.encode()).hexdigest(), CREATED=now,
               LAST_CHECK=now, LAST_IP=_text(ip, 64), CHECKS=1, CHANGES=[])
    # the same computer again (same serial, or an adapter it had): noted, kept apart
    same = [d for d in devices if (data['SERIAL'] and d.get('SERIAL') == data['SERIAL'])
            or ({a['MAC'] for a in data['ADAPTERS']} & {a['MAC'] for a in d.get('ADAPTERS') or []})]
    if same:
        dev['CHANGES'].append({'TS': now, 'WHAT': 'registered again (it was already registered as %s)' % (same[0].get('HOST') or same[0]['ID'])})
    devices.append(dev)
    save(user, devices)
    _link(user, dev['ID'], ip, data['PLATFORM'], entry.get('VISITOR', ''))
    return {'ID': dev['ID'], 'SECRET': secret, 'USER': user}


def adopt(user, info, ip=''):
    """A computer its agent vouches for (hcp_pcagent), registered without a code: returns its ID. The
    secret kept for it is nobody's, so only the agent's own proof checks it in."""
    data = clean(info)
    devices = load(user)
    if len(devices) >= MAX_DEVICES:
        raise Fail(sec.E_INVALID, 'an account holds at most %d computers' % MAX_DEVICES)
    now = int(time.time())
    dev = dict(data, ID=secrets.token_hex(8), SECRET=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(), CREATED=now,
               LAST_CHECK=now, LAST_IP=_text(ip, 64), CHECKS=0, CHANGES=[])
    devices.append(dev)
    save(user, devices)
    _link(user, dev['ID'], ip, data['PLATFORM'])
    return dev['ID']


def _watch(way, *args):
    """A device on the watch list that shows up again (hcp_mdm_watch); never in this check's way."""
    try:
        import hcp_mdm_watch
        getattr(hcp_mdm_watch, way)(*args)
    except Exception:
        pass


def check(user, did, secret, info, ip='', vouched=False):
    """A computer that is registered, checking in again: returns what changed. VOUCHED: its agent has
    proved who it is (hcp_pcagent), and the secret is not asked for."""
    data = clean(info)
    try:
        devices = load(user)
    except Fail:
        devices = []    # its account is gone (renamed or removed): the same answer as a removed computer
    dev = next((d for d in devices if d['ID'] == did), None)
    if not dev or not (vouched or hmac.compare_digest(dev['SECRET'], hashlib.sha256(str(secret or '').encode()).hexdigest())):
        if not dev:
            _watch('by_computer', user, did, secret, ip)    # a registration taken away from a watched device
        raise Fail(sec.E_FORBIDEN, 'this computer is not registered (or was removed): register it again')
    _watch('of_computer', user, did, ip)
    now = int(time.time())
    # a check that could not read the serial number (Linux without root) keeps the one on record
    if not data['SERIAL'] and dev.get('SERIAL') and data['ADAPTERS']:
        data['SERIAL'] = dev['SERIAL']
    changes = _changes(dev, data)
    dev.update(data, LAST_CHECK=now, LAST_IP=_text(ip, 64), CHECKS=int(dev.get('CHECKS') or 0) + 1)
    dev['CHANGES'] = ((dev.get('CHANGES') or []) + [{'TS': now, 'WHAT': w} for w in changes])[-40:]
    save(user, devices)
    _link(user, did, ip, data['PLATFORM'])
    return {'ID': did, 'USER': user, 'CHANGES': changes}


def delete(user, did):
    devices = load(user)
    keep = [d for d in devices if d['ID'] != did]
    if len(keep) == len(devices):
        raise Fail(sec.E_NOTEXIST, 'no such computer')
    save(user, keep)
    fp = _fp()
    try:
        if fp:
            fp.unlink_computer(user, did)
    except Exception:
        pass
