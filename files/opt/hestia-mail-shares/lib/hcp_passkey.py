"""Passkeys (WebAuthn) for panel accounts: each device a user signs in from can hold a passkey,
unlocked with its fingerprint, face or PIN, that the server checks at sign-in. A passkey is a key
pair made on the device; the server keeps only the public half, so it can't be copied from here.

Stored per account in data/users/USER/passkeys.json (root only):
  {"REQUIRE": "yes"|"no", "KEYS": [{ID, ALG, PEM, COUNT, NAME, DEVICE, CREATED, LAST_USED, LAST_IP,
                                     UV, BACKUP, AAGUID, TRANSPORTS}]}
REQUIRE yes: the account signs in only with a passkey (codes from an app or by email are refused).

The relying party is the panel's domain (PASSKEY_RP_ID in conf/passkeys.conf, else the host name
without its first label, so that the panel and the security dashboard share one passkey). Only
the panel's own addresses are accepted as origins: https://HOSTNAME:PORT, https://HOSTNAME and the
security dashboard's https://DOMAIN, plus PASSKEY_ORIGINS (comma separated).

The challenge is made and kept by the panel (its PHP session) and handed to the check here.
"""
import base64
import hashlib
import json
import os
import re
import socket
import struct
import time

import hcp_security as sec

HESTIA = sec.HESTIA
CONF = os.path.join(HESTIA, 'conf', 'passkeys.conf')
MAX_KEYS = 20
ALGS = {-7: 'ES256', -257: 'RS256', -8: 'EdDSA'}


class Fail(sec.Fail):
    pass


# ------------------------------------------------------------------ encoding

def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def unb64u(text):
    text = str(text or '')
    if not re.fullmatch(r'[A-Za-z0-9_-]*={0,2}', text):
        raise Fail(sec.E_INVALID, 'not base64url')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def cbor(data, pos=0):
    """One CBOR item from DATA at POS: (item, next position). What WebAuthn uses: integers, byte
    and text strings, arrays, maps, true/false/null. Definite lengths only."""
    if pos >= len(data):
        raise Fail(sec.E_INVALID, 'CBOR: short')
    first = data[pos]
    major, info = first >> 5, first & 31
    pos += 1
    if info < 24:
        val = info
    elif info in (24, 25, 26, 27):
        n = 1 << (info - 24)
        if pos + n > len(data):
            raise Fail(sec.E_INVALID, 'CBOR: short')
        val = int.from_bytes(data[pos:pos + n], 'big')
        pos += n
    else:
        raise Fail(sec.E_INVALID, 'CBOR: indefinite length')
    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major in (2, 3):
        if pos + val > len(data):
            raise Fail(sec.E_INVALID, 'CBOR: short')
        raw = data[pos:pos + val]
        return (raw if major == 2 else raw.decode('utf-8')), pos + val
    if major == 4:
        out = []
        for _ in range(val):
            item, pos = cbor(data, pos)
            out.append(item)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(val):
            k, pos = cbor(data, pos)
            v, pos = cbor(data, pos)
            out[k] = v
        return out, pos
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info), pos
    raise Fail(sec.E_INVALID, 'CBOR: unsupported type %d' % major)


# ------------------------------------------------------------------ settings

def _conf():
    c = {}
    try:
        with open(CONF, encoding='utf-8') as f:
            for k, v in re.findall(r"^([A-Z_]+)='([^']*)'", f.read(), re.M):
                c[k] = v
    except OSError:
        pass
    return c


def _hestia_conf(key):
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^%s='([^']*)'" % key, f.read(), re.M)
            return m.group(1) if m else ''
    except OSError:
        return ''


def _dashboard():
    try:
        with open(os.path.join(HESTIA, 'data', 'security-dashboard.panel'), encoding='utf-8') as f:
            m = re.search(r"^DOMAIN='([^']*)'", f.read(), re.M)
            return m.group(1) if m else ''
    except OSError:
        return ''


def hostname():
    return socket.getfqdn().lower().rstrip('.')


def rp_id():
    rp = _conf().get('PASSKEY_RP_ID', '').lower()
    if rp:
        return rp
    host = hostname()
    labels = host.split('.')
    return '.'.join(labels[1:]) if len(labels) >= 3 else host


def origins():
    host = hostname()
    port = _hestia_conf('BACKEND_PORT') or '8083'
    out = {'https://%s:%s' % (host, port), 'https://%s' % host}
    dash = _dashboard()
    if dash:
        out.add('https://%s' % dash.lower())
    for o in _conf().get('PASSKEY_ORIGINS', '').split(','):
        if o.strip().startswith('https://'):
            out.add(o.strip().rstrip('/').lower())
    rp = rp_id()
    # an origin outside the relying party's domain could never make a passkey for it
    return sorted(o for o in out if re.sub(r'^https://|:\d+$', '', o) == rp or re.sub(r'^https://|:\d+$', '', o).endswith('.' + rp))


# ------------------------------------------------------------------ the store

def _user_dir(user):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,30}', user or ''):
        raise Fail(sec.E_INVALID, 'not a user name')
    d = os.path.join(HESTIA, 'data', 'users', user)
    if not os.path.isdir(d):
        raise Fail(sec.E_NOTEXIST, "user %s doesn't exist" % user)
    return d


def load(user):
    try:
        with open(os.path.join(_user_dir(user), 'passkeys.json'), encoding='utf-8') as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault('REQUIRE', 'no')
    d.setdefault('KEYS', [])
    return d


def save(user, d):
    path = os.path.join(_user_dir(user), 'passkeys.json')
    with open(path + '.new', 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    os.chmod(path + '.new', 0o600)
    os.replace(path + '.new', path)


def public(user):
    """What may be shown: no public keys."""
    d = load(user)
    return {'USER': user, 'RP_ID': rp_id(), 'REQUIRE': d['REQUIRE'],
            'KEYS': [{k: key.get(k) for k in ('ID', 'NAME', 'DEVICE', 'CREATED', 'LAST_USED', 'LAST_IP', 'UV', 'BACKUP', 'ALG', 'TRANSPORTS')}
                     for key in d['KEYS']]}


def users():
    out = []
    base = os.path.join(HESTIA, 'data', 'users')
    for user in sorted(os.listdir(base)):
        if os.path.isfile(os.path.join(base, user, 'user.conf')):
            out.append(public(user))
    return out


# ------------------------------------------------------------------ checks

def _client_data(raw, kind, challenge):
    try:
        cd = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise Fail(sec.E_INVALID, 'client data is not JSON')
    if cd.get('type') != kind:
        raise Fail(sec.E_INVALID, 'wrong ceremony: %s' % cd.get('type'))
    if not challenge or cd.get('challenge') != challenge.rstrip('='):
        raise Fail(sec.E_INVALID, 'the challenge does not match')
    origin = str(cd.get('origin') or '').lower()
    if origin not in origins():
        raise Fail(sec.E_INVALID, 'origin %s is not this panel' % origin[:80])
    if cd.get('crossOrigin'):
        raise Fail(sec.E_INVALID, 'cross-origin')
    return cd


def _auth_data(raw, need_uv=False):
    if len(raw) < 37:
        raise Fail(sec.E_INVALID, 'authenticator data too short')
    if raw[:32] != hashlib.sha256(rp_id().encode()).digest():
        raise Fail(sec.E_INVALID, 'made for another site')
    flags = raw[32]
    if not flags & 0x01:
        raise Fail(sec.E_INVALID, 'the user was not present')
    if need_uv and not flags & 0x04:
        raise Fail(sec.E_INVALID, 'the user was not verified')
    count = struct.unpack('>I', raw[33:37])[0]
    return flags, count


def _pem(cose):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
    kty, alg = cose.get(1), cose.get(3)
    if alg == -7 and kty == 2 and cose.get(-1) == 1:
        x, y = cose.get(-2), cose.get(-3)
        if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
            raise Fail(sec.E_INVALID, 'bad EC key')
        key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, 'big'), int.from_bytes(y, 'big'), ec.SECP256R1()).public_key()
    elif alg == -257 and kty == 3:
        n, e = cose.get(-1), cose.get(-2)
        if not (isinstance(n, bytes) and isinstance(e, bytes)) or len(n) < 256:
            raise Fail(sec.E_INVALID, 'bad RSA key')
        key = rsa.RSAPublicNumbers(int.from_bytes(e, 'big'), int.from_bytes(n, 'big')).public_key()
    elif alg == -8 and kty == 1 and cose.get(-1) == 6:
        key = ed25519.Ed25519PublicKey.from_public_bytes(cose.get(-2))
    else:
        raise Fail(sec.E_INVALID, 'unsupported key (alg %s)' % alg)
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _verify(pem, alg, sig, signed):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    key = serialization.load_pem_public_key(pem.encode())
    try:
        if alg == -7:
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == -257:
            key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        elif alg == -8:
            key.verify(sig, signed)
        else:
            return False
    except InvalidSignature:
        return False
    return True


def _response(text):
    """The browser's answer, as sent by the page (JSON of base64url fields)."""
    try:
        r = json.loads(text)
    except ValueError:
        raise Fail(sec.E_INVALID, 'not JSON')
    if not isinstance(r, dict) or not isinstance(r.get('response'), dict):
        raise Fail(sec.E_INVALID, 'not a WebAuthn answer')
    return r


# ------------------------------------------------------------------ add, check, remove

def add(user, challenge, text, name='', device=''):
    """A new passkey from navigator.credentials.create(): returns its id."""
    r = _response(text)
    resp = r['response']
    cd_raw = unb64u(resp.get('clientDataJSON'))
    _client_data(cd_raw, 'webauthn.create', challenge)
    att, _ = cbor(unb64u(resp.get('attestationObject')))
    if not isinstance(att, dict) or not isinstance(att.get('authData'), bytes):
        raise Fail(sec.E_INVALID, 'bad attestation object')
    ad = att['authData']
    flags, count = _auth_data(ad, need_uv=True)
    if not flags & 0x40:
        raise Fail(sec.E_INVALID, 'no credential in the answer')
    if len(ad) < 55:
        raise Fail(sec.E_INVALID, 'authenticator data too short')
    aaguid = ad[37:53]
    n = struct.unpack('>H', ad[53:55])[0]
    cred = ad[55:55 + n]
    if len(cred) != n or not 16 <= n <= 1023:
        raise Fail(sec.E_INVALID, 'bad credential id')
    cose, _ = cbor(ad, 55 + n)
    if not isinstance(cose, dict):
        raise Fail(sec.E_INVALID, 'bad public key')
    pem = _pem(cose)
    cid = b64u(cred)
    if r.get('id') and r['id'] != cid:
        raise Fail(sec.E_INVALID, 'the id does not match')
    d = load(user)
    if any(k['ID'] == cid for k in d['KEYS']):
        raise Fail(sec.E_INVALID, 'this passkey is already added')
    if len(d['KEYS']) >= MAX_KEYS:
        raise Fail(sec.E_INVALID, 'an account holds at most %d passkeys' % MAX_KEYS)
    transports = [t for t in (resp.get('transports') or []) if isinstance(t, str) and re.fullmatch(r'[a-z-]{2,16}', t)][:6]
    clean = lambda s, n: re.sub(r'[\x00-\x1f\x7f<>]+', ' ', str(s or '')).strip()[:n]
    d['KEYS'].append({'ID': cid, 'ALG': cose.get(3), 'PEM': pem, 'COUNT': count, 'NAME': clean(name, 60) or 'Passkey',
                      'DEVICE': clean(device, 160), 'CREATED': int(time.time()), 'LAST_USED': 0, 'LAST_IP': '',
                      'UV': 'yes' if flags & 0x04 else 'no', 'BACKUP': 'yes' if flags & 0x10 else 'no',
                      'AAGUID': aaguid.hex(), 'TRANSPORTS': transports})
    save(user, d)
    return cid


def check(user, challenge, text, ip=''):
    """A sign-in answer from navigator.credentials.get(): the passkey's id when it is good."""
    r = _response(text)
    resp = r['response']
    cid = str(r.get('rawId') or r.get('id') or '')
    d = load(user)
    key = next((k for k in d['KEYS'] if k['ID'] == cid.rstrip('=')), None)
    if not key:
        raise Fail(sec.E_INVALID, 'not a passkey of %s' % user)
    cd_raw = unb64u(resp.get('clientDataJSON'))
    _client_data(cd_raw, 'webauthn.get', challenge)
    ad = unb64u(resp.get('authenticatorData'))
    flags, count = _auth_data(ad, need_uv=True)
    if resp.get('userHandle'):
        if unb64u(resp['userHandle']) != user_handle(user):
            raise Fail(sec.E_INVALID, 'the passkey belongs to another account')
    if not _verify(key['PEM'], key['ALG'], unb64u(resp.get('signature')), ad + hashlib.sha256(cd_raw).digest()):
        raise Fail(sec.E_INVALID, 'the signature is not right')
    # a counter that goes back means a copied key; synced passkeys (Apple, Google) always send 0
    if count and count <= int(key.get('COUNT') or 0):
        raise Fail(sec.E_INVALID, 'the passkey was copied (its counter went back)')
    key.update(COUNT=count, LAST_USED=int(time.time()), LAST_IP=str(ip or '')[:64])
    save(user, d)
    return cid


def delete(user, cid):
    d = load(user)
    keep = [k for k in d['KEYS'] if k['ID'] != cid]
    if len(keep) == len(d['KEYS']):
        raise Fail(sec.E_NOTEXIST, 'no such passkey')
    d['KEYS'] = keep
    if not keep:
        d['REQUIRE'] = 'no'      # never leave an account that needs a passkey without one
    save(user, d)


def rename(user, cid, name):
    d = load(user)
    for k in d['KEYS']:
        if k['ID'] == cid:
            k['NAME'] = re.sub(r'[\x00-\x1f\x7f<>]+', ' ', str(name or '')).strip()[:60] or k['NAME']
            save(user, d)
            return
    raise Fail(sec.E_NOTEXIST, 'no such passkey')


def require(user, on):
    d = load(user)
    if on and not d['KEYS']:
        raise Fail(sec.E_INVALID, 'add a passkey first: an account that needs one must have one')
    d['REQUIRE'] = 'yes' if on else 'no'
    save(user, d)


def user_handle(user):
    """The id the passkey keeps for its account: stable, and not the name itself."""
    return hashlib.sha256(('hestia-passkey:' + user).encode()).digest()[:16]


def options(user):
    """What the page needs for create() and get(), the challenge apart."""
    d = load(user)
    return {'RP_ID': rp_id(), 'USER_ID': b64u(user_handle(user)), 'USER': user,
            'IDS': [{'id': k['ID'], 'transports': k.get('TRANSPORTS') or []} for k in d['KEYS']],
            'REQUIRE': d['REQUIRE'], 'COUNT': len(d['KEYS'])}
