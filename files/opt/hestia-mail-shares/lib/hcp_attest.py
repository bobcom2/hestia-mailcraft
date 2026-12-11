"""HestiaCP kit: what a phone's security chip says about it (Android key attestation).

The Hestia app makes a throwaway key in the phone's security chip with a challenge from this
server; the chip signs a certificate for it that says whether the bootloader is locked and the
system is the one the maker signed. The chain of certificates must lead to one of Google's
roots (android-attestation-roots.pem, from https://android.googleapis.com/attestation/root)
and none of it may be on Google's list of revoked keys. Nothing has to be set up at Google.

verify(chain, challenge) gives {OK, WHY, LEVEL, LOCKED, BOOT, BOOT_KEY, PATCH, OS, PACKAGE}."""
import base64
import hashlib
import json
import os
import time
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

HERE = os.path.dirname(os.path.abspath(__file__))
ROOTS = os.path.join(HERE, 'android-attestation-roots.pem')
STATUS_URL = 'https://android.googleapis.com/attestation/status'
STATUS_CACHE = '/var/lib/hestia-mdm/attestation-status.json'
STATUS_HOURS = 24
OID = x509.ObjectIdentifier('1.3.6.1.4.1.11129.2.1.17')
LEVELS = {0: 'software', 1: 'chip', 2: 'separate chip'}
BOOT = {0: 'verified', 1: 'self-signed', 2: 'unverified', 3: 'failed'}
PACKAGE = 'app.hestiakit.devicecheck'


class Bad(Exception):
    pass


# ------------------------------------------------------------------ DER, as far as needed here

def _tlv(b, i):
    """(class, tag number, contents, next index) of the DER item at I."""
    if i >= len(b):
        raise Bad('cut short')
    first = b[i]
    i += 1
    cls, num = first >> 6, first & 0x1f
    if num == 0x1f:
        num = 0
        while True:
            if i >= len(b):
                raise Bad('cut short')
            c = b[i]
            i += 1
            num = (num << 7) | (c & 0x7f)
            if not c & 0x80:
                break
    if i >= len(b):
        raise Bad('cut short')
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7f
        if not 0 < k <= 4 or i + k > len(b):
            raise Bad('bad length')
        n = int.from_bytes(b[i:i + k], 'big')
        i += k
    if i + n > len(b):
        raise Bad('cut short')
    return cls, num, b[i:i + n], i + n


def _items(b):
    out, i = [], 0
    while i < len(b):
        cls, num, v, i = _tlv(b, i)
        out.append((cls, num, v))
    return out


def _int(v):
    return int.from_bytes(v, 'big', signed=True) if v else 0


def _tagged(b):
    """An AuthorizationList: {tag number: contents of the item inside}."""
    out = {}
    for cls, num, v in _items(b):
        if cls == 2:
            inner = _items(v)
            if inner:
                out[num] = inner[0]
    return out


# ------------------------------------------------------------------ the chain

def _roots():
    with open(ROOTS, 'rb') as f:
        data = f.read()
    keys = []
    for part in data.split(b'-----END CERTIFICATE-----'):
        if b'-----BEGIN CERTIFICATE-----' in part:
            c = x509.load_pem_x509_certificate(part + b'-----END CERTIFICATE-----\n')
            keys.append(_spki(c))
    return keys


def _spki(cert):
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _signed_by(cert, issuer):
    key = issuer.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        else:
            return False
    except Exception:
        return False
    return True


def _revoked():
    """Serial numbers (lowercase hex) Google has revoked, fetched at most once a day."""
    try:
        if time.time() - os.path.getmtime(STATUS_CACHE) < STATUS_HOURS * 3600:
            with open(STATUS_CACHE) as f:
                return set(json.load(f).get('entries', {}))
    except (OSError, ValueError):
        pass
    try:
        with urllib.request.urlopen(STATUS_URL, timeout=10) as r:
            data = json.loads(r.read(4 * 1024 * 1024))
        tmp = STATUS_CACHE + '.new'
        with open(tmp, 'w') as f:
            json.dump(data, f)
        os.replace(tmp, STATUS_CACHE)
        return set(data.get('entries', {}))
    except Exception:
        # Google's list can't be had: use the last one there is
        try:
            with open(STATUS_CACHE) as f:
                return set(json.load(f).get('entries', {}))
        except (OSError, ValueError):
            return set()


def verify(chain, challenge, revoked=None, roots=None):
    """CHAIN: the certificates as base64 DER, the phone's own first. CHALLENGE: bytes."""
    out = {'OK': False, 'WHY': '', 'LEVEL': '', 'LOCKED': None, 'BOOT': '', 'BOOT_KEY': '', 'PATCH': '', 'OS': '', 'PACKAGE': ''}
    try:
        if not isinstance(chain, list) or not 2 <= len(chain) <= 10:
            raise Bad('no certificate chain')
        certs = [x509.load_der_x509_certificate(base64.b64decode(str(c), validate=True)) for c in chain]
        for a, b in zip(certs, certs[1:]):
            if not _signed_by(a, b):
                raise Bad('the certificates do not sign each other')
        if _spki(certs[-1]) not in (roots if roots is not None else _roots()):
            raise Bad("the chain does not lead to Google's root")
        gone = revoked if revoked is not None else _revoked()
        for c in certs:
            if format(c.serial_number, 'x') in gone:
                raise Bad('a key in the chain was revoked by Google')
        try:
            ext = certs[0].extensions.get_extension_for_oid(OID).value.value
        except x509.ExtensionNotFound:
            raise Bad('no statement from the security chip')
        top = _items(ext)
        if len(top) != 1:
            raise Bad('unreadable statement')
        f = _items(top[0][2])
        if len(f) < 8:
            raise Bad('unreadable statement')
        level = _int(f[1][2])
        out['LEVEL'] = LEVELS.get(level, str(level))
        if level < 1:
            raise Bad('the key was made in software, not in a security chip')
        if f[4][2] != challenge:
            raise Bad('the statement is not for this check')
        soft, hard = _tagged(f[6][2]), _tagged(f[7][2])
        root = hard.get(704)
        if not root:
            raise Bad('the statement says nothing about how the phone started')
        r = _items(root[2])
        out['BOOT_KEY'] = hashlib.sha256(r[0][2]).hexdigest()
        out['LOCKED'] = r[1][2] not in (b'', b'\x00')
        out['BOOT'] = BOOT.get(_int(r[2][2]), 'unknown')
        if 706 in hard:
            p = str(_int(hard[706][2]))
            if len(p) >= 6:
                out['PATCH'] = '%s-%s' % (p[:4], p[4:6])
        if 705 in hard:
            v = _int(hard[705][2])
            out['OS'] = '%d.%d.%d' % (v // 10000, v // 100 % 100, v % 100) if v else ''
        app = soft.get(709) or hard.get(709)
        if app:
            # an OCTET STRING holding SEQUENCE { SET OF {name, version}, SET OF signing digests }
            parts = _items(_items(app[2])[0][2])
            names = [_items(p[2])[0][2] for p in _items(parts[0][2])] if parts else []
            out['PACKAGE'] = ','.join(n.decode('utf-8', 'replace') for n in names)
            if PACKAGE not in out['PACKAGE'].split(','):
                raise Bad('the statement was made for another app')
        out['OK'] = True
    except Bad as e:
        out['WHY'] = str(e)
    except (ValueError, TypeError, IndexError) as e:
        out['WHY'] = 'unreadable: %s' % str(e)[:60]
    return out
