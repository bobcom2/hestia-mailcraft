"""Apple device management (v-change-sys-mdm-apple, /mdm/apple.php): iPhones, iPads and Macs
enrolled with a profile from this server, through the management client Apple puts in them.

The device is woken through Apple's push service (it needs a push certificate for device
management, which only the administrator can get from Apple), then calls this server, which
answers with what to report or do. Every message the device sends is signed with a certificate
this server's own certificate authority gave it in the profile, so nothing else is needed at
the web server.

Getting the push certificate: `csr EMAIL` makes the push key and its request, plus a key and
certificate for the exchange with mdmcert.download; `send` asks mdmcert.download to sign the
request (they email the result, encrypted); `decrypt FILE` turns that file into the request to
upload at Apple's Push Certificates Portal; `cert FILE` takes the certificate Apple gives back."""
import base64
import datetime
import hashlib
import json
import os
import plistlib
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.request
import uuid

import hcp_mdm as mdm
from hcp_mdm import Fail

sec = mdm.sec
DIR = os.path.join(mdm.STATE, 'apple')
CONF = os.path.join(DIR, 'conf.json')
CA_KEY = os.path.join(DIR, 'ca.key')
CA_CRT = os.path.join(DIR, 'ca.crt')
PUSH_KEY = os.path.join(DIR, 'push.key')
PUSH_CSR = os.path.join(DIR, 'push.csr')
PUSH_CRT = os.path.join(DIR, 'push.crt')
PKI_KEY = os.path.join(DIR, 'exchange.key')
PKI_CRT = os.path.join(DIR, 'exchange.crt')
REQUEST = os.path.join(DIR, 'PushCertificateRequest')
LOG = os.path.join(DIR, 'session.log')
MDMCERT_URL = 'https://mdmcert.download/api/v1/signrequest'
# the key mdmcert.download gives every self-hosted server (published with MicroMDM's mdmctl)
MDMCERT_KEY = 'f847aea2ba06b41264d587b229e2712c89b1490a1208b7ff1aafab5bb40d47bc'
APNS = 'https://api.push.apple.com/3/device/%s'
PORTAL = 'https://identity.apple.com/pushcert/'
MAX_BODY = 8 * 1024 * 1024
PROFILE_ID = 'app.hestiakit.mdm'
REFRESH_HOURS = 8
APPS_HOURS = 24
ORDER_DAYS = 14
CERT_WARN_DAYS = 30
UID_OID = '0.9.2342.19200300.100.1.1'
QUERIES = ['DeviceName', 'OSVersion', 'BuildVersion', 'ModelName', 'Model', 'ProductName', 'SerialNumber', 'UDID',
           'IMEI', 'MEID', 'DeviceCapacity', 'AvailableDeviceCapacity', 'BatteryLevel', 'IsSupervised',
           'IsActivationLockEnabled', 'IsDeviceLocatorServiceEnabled', 'WiFiMAC', 'CurrentCarrierNetwork', 'IsCloudBackupEnabled']
TYPE_WORDS = {'DeviceLock': 'lock it', 'EraseDevice': 'erase it', 'RestartDevice': 'restart it',
              'RemoveProfile': 'take it out of management', 'InstallProfile': 'take a rule', 'DeviceInformation': 'report',
              'SecurityInfo': 'report its protection', 'InstalledApplicationList': 'report its apps'}


# ------------------------------------------------------------------ files and settings


def _not_after(cert):
    """A certificate's end as a Unix time (cryptography 42 and later: not_valid_after_utc)."""
    end = getattr(cert, 'not_valid_after_utc', None)
    return int((end or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)).timestamp())


def _write(path, data, mode=0o600):
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with open(path + '.new', 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def _note(**kw):
    c = conf()
    c.update(kw)
    _write(CONF, json.dumps(c, indent=1))
    return c


def _log(way, text):
    """The last messages, for when a device can't enroll (kept small)."""
    try:
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        if os.path.exists(LOG) and os.path.getsize(LOG) > 512 * 1024:
            os.replace(LOG, LOG + '.1')
        with open(os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'a', encoding='utf-8') as f:
            f.write('%s %s\n%s\n\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), way, str(text)[:4000]))
    except OSError:
        pass


def connect():
    db = mdm.connect()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS apple_devices (
            ref TEXT PRIMARY KEY, udid TEXT DEFAULT '', mdm TEXT DEFAULT '', user TEXT, ownership TEXT, kind TEXT,
            cert_fp TEXT UNIQUE, token TEXT DEFAULT '', push_magic TEXT DEFAULT '', unlock_token TEXT DEFAULT '',
            topic TEXT DEFAULT '', created INTEGER, enrolled INTEGER DEFAULT 0, last_seen INTEGER DEFAULT 0,
            last_ip TEXT DEFAULT '', info_at INTEGER DEFAULT 0, apps_at INTEGER DEFAULT 0, actor TEXT DEFAULT '',
            rule_hash TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS apple_commands (
            uuid TEXT PRIMARY KEY, ref TEXT, type TEXT, body TEXT, created INTEGER, sent INTEGER DEFAULT 0,
            done INTEGER DEFAULT 0, status TEXT DEFAULT '', result TEXT DEFAULT '', actor TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS apple_rules (ref TEXT, about TEXT, hash TEXT DEFAULT '', state TEXT DEFAULT '', why TEXT DEFAULT '',
            at INTEGER DEFAULT 0, PRIMARY KEY (ref, about));
    ''')
    for add in ("apple_devices ADD COLUMN account_hash TEXT DEFAULT ''", "apple_commands ADD COLUMN about TEXT DEFAULT ''"):
        try:
            db.execute('ALTER TABLE ' + add)
        except Exception:
            pass       # (there already)
    return db


ROW = ('ref', 'udid', 'mdm', 'user', 'ownership', 'kind', 'cert_fp', 'token', 'push_magic', 'unlock_token', 'topic',
       'created', 'enrolled', 'last_seen', 'last_ip', 'info_at', 'apps_at', 'actor', 'rule_hash')


def _row(db, where, args):
    r = db.execute('SELECT %s FROM apple_devices WHERE %s' % (', '.join(ROW), where), args).fetchone()
    return dict(zip(ROW, r)) if r else None


def _cert_info():
    """The push certificate: (topic, valid until) or ('', 0)."""
    from cryptography import x509
    try:
        with open(PUSH_CRT, 'rb') as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return '', 0
    uid = [a.value for a in cert.subject if a.oid.dotted_string == UID_OID]
    return (uid[0] if uid else ''), _not_after(cert)


def ready():
    c = conf()
    return c.get('ON') == 'yes' and bool(c.get('TOPIC')) and all(os.path.exists(p) for p in (PUSH_KEY, PUSH_CRT, CA_KEY, CA_CRT))


def status():
    c = conf()
    topic, until = _cert_info()
    db = connect()
    n = db.execute("SELECT COUNT(*), MAX(last_seen) FROM apple_devices WHERE enrolled > 0").fetchone()
    waiting = db.execute('SELECT COUNT(*) FROM apple_commands WHERE done = 0').fetchone()[0]
    renewing = c.get('RENEW') == 'yes' and (os.path.exists(PUSH_CSR) or os.path.exists(REQUEST))
    if topic and not renewing:
        step = 'done' if c.get('ON') == 'yes' else 'off'
    elif os.path.exists(REQUEST):
        step = 'apple'
    elif os.path.exists(PUSH_CSR):
        step = 'decrypt' if c.get('SENT') else 'send'
    else:
        step = 'request'
    now = int(time.time())
    return {'ON': 'yes' if ready() else 'no', 'STEP': step, 'EMAIL': c.get('EMAIL', ''), 'MADE': int(c.get('MADE') or 0),
            'SENT': int(c.get('SENT') or 0), 'TOPIC': topic, 'CERT_UNTIL': until,
            'DAYS_LEFT': (until - now) // 86400 if until else 0, 'DEVICES': n[0] or 0, 'LAST_SEEN': n[1] or 0,
            'WAITING': waiting, 'RULES': c.get('RULES') if c.get('RULES') == 'all' else 'off',
            'LAST_PUSH_ERROR': c.get('LAST_PUSH_ERROR', ''), 'LAST_PUSH_ERROR_AT': int(c.get('LAST_PUSH_ERROR_AT') or 0),
            'REQUEST': 'yes' if os.path.exists(REQUEST) else 'no', 'PORTAL': PORTAL, 'REFRESH_HOURS': REFRESH_HOURS}


# ------------------------------------------------------------------ the push certificate

def _openssl(args, data=None, env=None):
    r = subprocess.run(['openssl'] + args, input=data, capture_output=True, timeout=60, env=env)
    if r.returncode != 0:
        raise Fail(sec.E_INVALID, 'openssl: %s' % r.stderr.decode('utf-8', 'replace').strip().splitlines()[-1:])
    return r.stdout


def make_request(email, country='US', renew=False):
    """The push key (kept when renewing: Apple then keeps the same topic) and its request, and a
    fresh key and certificate for the exchange with mdmcert.download."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    email = str(email or '').strip()
    if not re.fullmatch(r'[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}', email):
        raise Fail(sec.E_INVALID, 'an email address, please: mdmcert.download sends the signed request there')
    country = str(country or 'US').strip().upper()
    if not re.fullmatch(r'[A-Z]{2}', country):
        raise Fail(sec.E_INVALID, 'a two-letter country code, such as US')
    if os.path.exists(PUSH_CRT) and not renew:
        raise Fail(sec.E_EXISTS if hasattr(sec, 'E_EXISTS') else sec.E_INVALID,
                   'there is a push certificate already: renew it (the same key, so the devices stay enrolled)')
    pem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    if renew and os.path.exists(PUSH_KEY):
        with open(PUSH_KEY, 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        _write(PUSH_KEY, pem(key))
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'mdm-push'), x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)])).sign(key, hashes.SHA256()))
    _write(PUSH_CSR, csr.public_bytes(serialization.Encoding.PEM))
    pki = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'mdmcert.download')])
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pki.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(pki, hashes.SHA256()))
    _write(PKI_KEY, pem(pki))
    _write(PKI_CRT, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    for old in (REQUEST,):
        if os.path.exists(old):
            os.remove(old)
    _note(EMAIL=email, COUNTRY=country, MADE=int(time.time()), SENT=0, RENEW='yes' if renew else '')
    return status()


def send_request():
    """Ask mdmcert.download to sign the request. They email the signed request to the address in
    it, encrypted for the exchange certificate made here."""
    c = conf()
    if not (os.path.exists(PUSH_CSR) and os.path.exists(PKI_CRT) and c.get('EMAIL')):
        raise Fail(sec.E_NOTEXIST, 'make the request first')
    with open(PUSH_CSR, 'rb') as f:
        csr = f.read()
    with open(PKI_CRT, 'rb') as f:
        crt = f.read()
    body = json.dumps({'csr': base64.b64encode(csr).decode(), 'email': c['EMAIL'], 'key': MDMCERT_KEY,
                       'encrypt': base64.b64encode(crt).decode()}).encode()
    req = urllib.request.Request(MDMCERT_URL, data=body, method='POST', headers={
        'Content-Type': 'application/json', 'User-Agent': 'HestiaCP device management'})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            said = r.read(4096).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        raise Fail(sec.E_CONNECT, 'mdmcert.download said no (%s): %s' % (e.code, e.read(300).decode('utf-8', 'replace')))
    except OSError as e:
        raise Fail(sec.E_CONNECT, 'mdmcert.download could not be reached: %s' % e)
    _note(SENT=int(time.time()))
    return {'SAID': said[:300], 'EMAIL': c['EMAIL']}


def decrypt(text):
    """The file mdmcert.download emailed (hex-encoded encrypted data) turned into the request to
    upload at Apple's portal."""
    if not (os.path.exists(PKI_KEY) and os.path.exists(PKI_CRT)):
        raise Fail(sec.E_NOTEXIST, 'make the request first: the file can only be opened with the key made with it')
    raw = text if isinstance(text, bytes) else str(text).encode()
    s = re.sub(rb'\s+', b'', raw)
    try:
        der = bytes.fromhex(s.decode()) if re.fullmatch(rb'[0-9a-fA-F]+', s) else base64.b64decode(s, validate=True)
    except ValueError:
        der = raw
    tmp = tempfile.mkdtemp(dir=DIR)
    try:
        src = os.path.join(tmp, 'in.der')
        with open(src, 'wb') as f:
            f.write(der)
        try:
            out = _openssl(['cms', '-decrypt', '-inform', 'DER', '-in', src, '-recip', PKI_CRT, '-inkey', PKI_KEY, '-binary'])
        except Fail:
            out = _openssl(['smime', '-decrypt', '-inform', 'DER', '-in', src, '-recip', PKI_CRT, '-inkey', PKI_KEY, '-binary'])
    except Fail:
        raise Fail(sec.E_INVALID, "that is not the file from mdmcert.download for this request (it can't be opened with this server's key)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not out or len(out) > 1024 * 1024:
        raise Fail(sec.E_INVALID, 'the file opened, but held nothing useful')
    _write(REQUEST, out)
    return {'BYTES': len(out)}


def request_file():
    try:
        with open(REQUEST, 'rb') as f:
            return f.read()
    except OSError:
        raise Fail(sec.E_NOTEXIST, 'there is no request to upload yet')


def install_cert(text, force=False):
    """The certificate Apple's portal gave for the push key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    raw = text if isinstance(text, bytes) else str(text).encode()
    try:
        cert = x509.load_pem_x509_certificate(raw) if b'BEGIN CERTIFICATE' in raw else x509.load_der_x509_certificate(raw)
    except ValueError:
        raise Fail(sec.E_INVALID, "that is not a certificate: choose the .pem file Apple's portal gave")
    try:
        with open(PUSH_KEY, 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
    except (OSError, ValueError):
        raise Fail(sec.E_NOTEXIST, 'there is no push key here: make the request on this server first')
    spki = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(cert.public_key()) != spki(key.public_key()):
        raise Fail(sec.E_INVALID, 'this certificate was made for another request, not the one made on this server')
    uid = [a.value for a in cert.subject if a.oid.dotted_string == UID_OID]
    topic = uid[0] if uid else ''
    if not topic.startswith('com.apple.mgmt.'):
        raise Fail(sec.E_INVALID, 'this is not a push certificate for device management')
    old, _ = _cert_info()
    db = connect()
    enrolled = db.execute('SELECT COUNT(*) FROM apple_devices WHERE enrolled > 0').fetchone()[0]
    if old and old != topic and enrolled and not force:
        raise Fail(sec.E_INVALID, 'this is a new certificate, not a renewal of the old one: every enrolled device would have '
                   'to enroll again. Renew the old one in the portal with the same Apple ID instead, or install it anyway.')
    _write(PUSH_CRT, cert.public_bytes(serialization.Encoding.PEM))
    _ca(make=True)
    until = _not_after(cert)
    _note(TOPIC=topic, ON='yes', SINCE=int(time.time()), CERT_UNTIL=until, RENEW='')
    for p in (REQUEST, PKI_KEY, PKI_CRT, PUSH_CSR):
        if os.path.exists(p):
            os.remove(p)
    with db:
        mdm._event(db, '', None, 'policy', 'Apple push certificate %s, valid until %s' % (
            'renewed' if old == topic else 'installed', time.strftime('%Y-%m-%d', time.gmtime(until))))
    return status()


def on():
    if not _cert_info()[0]:
        raise Fail(sec.E_NOTEXIST, 'install the push certificate first')
    _ca(make=True)
    _note(ON='yes')
    return status()


def off():
    """No new devices are enrolled and none is woken; the enrolled ones keep their profile."""
    _note(ON='no')
    return status()


def set_rules(to):
    if to not in ('off', 'all'):
        raise Fail(sec.E_INVALID, 'off or all')
    _note(RULES=to)
    push_policy()
    return status()


# ------------------------------------------------------------------ the devices' identities

def _ca(make=False):
    """The private certificate authority the devices' identities come from: (key, certificate)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    if not (os.path.exists(CA_KEY) and os.path.exists(CA_CRT)):
        if not make:
            raise Fail(sec.E_NOTEXIST, 'Apple management is not set up')
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'HestiaCP Apple device management')])
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=7300))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False, key_agreement=False,
                                             encipher_only=False, decipher_only=False), critical=True)
                .sign(key, hashes.SHA256()))
        _write(CA_KEY, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        _write(CA_CRT, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    with open(CA_KEY, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CRT, 'rb') as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return key, cert


def _identity(ref):
    """A key and certificate for one device, packed as PKCS#12 (in the old way every Apple system
    reads): (p12 bytes, its password, the certificate's fingerprint)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    ca_key, ca = _ca()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'HestiaCP device %s' % ref)]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    password = secrets.token_urlsafe(18)
    tmp = tempfile.mkdtemp(dir=DIR)
    try:
        kp, cp = os.path.join(tmp, 'k.pem'), os.path.join(tmp, 'c.pem')
        _write(kp, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        _write(cp, cert.public_bytes(serialization.Encoding.PEM))
        p12 = _openssl(['pkcs12', '-export', '-inkey', kp, '-in', cp, '-name', 'HestiaCP device identity',
                        '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'env:HCP_P12'],
                       env=dict(os.environ, HCP_P12=password))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return p12, password, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def profile(code, base):
    """The enrollment profile for one device, made for an enrollment code (used up by this)."""
    if not ready():
        raise Fail(sec.E_NOTEXIST, 'Apple management is not set up or is off')
    if not re.fullmatch(r'https://[a-z0-9.-]+(:\d{1,5})?', base or ''):
        raise Fail(sec.E_INVALID, 'the address of this server')
    db = connect()
    c = mdm._code(db, code, take=True)
    if not c:
        raise Fail(sec.E_NOTEXIST, 'that code is not known, or it ran out')
    ref = secrets.token_hex(8)
    p12, password, fp = _identity(ref)
    with db:
        db.execute('INSERT INTO apple_devices (ref, user, ownership, kind, cert_fp, created, actor) VALUES (?,?,?,?,?,?,?)',
                   (ref, c['USER'], c['OWNERSHIP'], c['KIND'], fp, int(time.time()), c.get('ACTOR', '')))
    mdm._step(db, c['CODE'], 'opened', ref=ref)
    id_uuid, mdm_uuid = str(uuid.uuid4()).upper(), str(uuid.uuid4()).upper()
    host = re.sub(r'^https://|:\d+$', '', base)
    url = base + '/mdm/apple.php?s='
    plist = {
        'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadIdentifier': PROFILE_ID, 'PayloadUUID': str(uuid.uuid4()).upper(),
        'PayloadDisplayName': 'Device management (%s)' % host, 'PayloadOrganization': host,
        'PayloadDescription': 'Lets %s see what this device is and how it is protected, and lock or erase it.' % host,
        'PayloadScope': 'System', 'PayloadRemovalDisallowed': False,
        'PayloadContent': [
            {'PayloadType': 'com.apple.security.pkcs12', 'PayloadVersion': 1, 'PayloadIdentifier': PROFILE_ID + '.identity',
             'PayloadUUID': id_uuid, 'PayloadDisplayName': 'Device identity', 'PayloadContent': p12, 'Password': password},
            {'PayloadType': 'com.apple.mdm', 'PayloadVersion': 1, 'PayloadIdentifier': PROFILE_ID + '.mdm', 'PayloadUUID': mdm_uuid,
             'PayloadDisplayName': 'Device management', 'IdentityCertificateUUID': id_uuid, 'Topic': conf()['TOPIC'],
             'ServerURL': url + 'server', 'CheckInURL': url + 'checkin', 'CheckOutWhenRemoved': True, 'SignMessage': True,
             'AccessRights': 8191, 'ServerCapabilities': []},
        ]}
    mdm._event(db, c['USER'], None, 'changed', 'an Apple enrollment profile was handed out for a %s' % c['KIND'], c.get('ACTOR', ''))
    db.commit()
    return plistlib.dumps(plist)


# ------------------------------------------------------------------ what the devices send

def _signer(sig_b64, body):
    """The fingerprint of the certificate that signed this message, when it is one this server's
    authority gave out."""
    try:
        sig = base64.b64decode(re.sub(r'\s+', '', sig_b64 or ''), validate=True)
    except ValueError:
        sig = b''
    if not sig:
        raise Fail(sec.E_FORBIDEN, 'the message is not signed')
    tmp = tempfile.mkdtemp(dir=DIR)
    try:
        s, b, who = os.path.join(tmp, 's.der'), os.path.join(tmp, 'b'), os.path.join(tmp, 'who.pem')
        _write(s, sig)
        _write(b, body)
        try:
            _openssl(['cms', '-verify', '-binary', '-inform', 'DER', '-in', s, '-content', b, '-CAfile', CA_CRT,
                      '-purpose', 'any', '-signer', who, '-out', os.devnull])
        except Fail:
            raise Fail(sec.E_FORBIDEN, 'the signature is not good')
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        with open(who, 'rb') as f:
            certs = x509.load_pem_x509_certificate(f.read())
        return hashlib.sha256(certs.public_bytes(serialization.Encoding.DER)).hexdigest()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _platform(product, model=''):
    p = str(product or '') + ' ' + str(model or '')
    if p.startswith('iPad'):
        return 'ipados', 'tablet'
    if p.startswith(('iPhone', 'iPod')):
        return 'ios', 'phone'
    if re.match(r'(Mac|iMac|MacBook|Macmini|MacPro|VirtualMac)', p):
        return 'macos', 'computer'
    return '', ''


OS_NAMES = {'ios': 'iOS', 'ipados': 'iPadOS', 'macos': 'macOS'}


def _record(db, row, msg):
    """The device record for a device that has just enrolled: the one with its serial number
    (a Mac the computer check found, say) or a new one."""
    user, now = row['user'], int(time.time())
    plat, kind = _platform(msg.get('ProductName'), msg.get('Model'))
    serial = mdm._text(msg.get('SerialNumber'), 80)
    found = None
    if serial and row['ownership'] != 'byod':
        rows = mdm._rows(db, "WHERE user = ? AND serial = ? AND state = 'active'", (user, serial))
        found = rows[0] if rows else None
    with db:
        if not found:
            did = secrets.token_hex(8)
            name = mdm._text(msg.get('DeviceName'), 60) or {'phone': 'iPhone', 'tablet': 'iPad', 'computer': 'Mac'}.get(kind or row['kind'], 'Apple device')
            db.execute('INSERT INTO devices (id, user, name, kind, platform, maker, ownership, state, enrolled, compliance, since) '
                       "VALUES (?,?,?,?,?,'Apple',?,'active',?,'unknown',?)",
                       (did, user, name, kind or row['kind'], plat or 'ios', row['ownership'], now, now))
            found = mdm._one(db, user, did)
        mdm._set(db, found['id'], provider='apple', provider_id=row['udid'], ownership=row['ownership'], last_seen=now, maker='Apple')
        mdm._put(db, found['id'], 'managed', 'yes', 'managed', 'Apple device management')
        db.execute('UPDATE apple_devices SET mdm = ? WHERE ref = ?', (found['id'], row['ref']))
        mdm._event(db, user, found, 'enrolled', 'put under Apple management as %s' % mdm.OWNERSHIP_WORDS.get(row['ownership'], row['ownership']),
                   row['actor'])
    return found


def _fill(db, row, q):
    """What DeviceInformation answered, on the device record as read by device management."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    if not devs or devs[0]['state'] == 'retired':
        return
    dev, now = devs[0], int(time.time())
    byod = dev['ownership'] == 'byod'
    det = dict(dev['details'])
    plat, kind = _platform(q.get('ProductName'), q.get('Model'))
    cols = {'last_seen': now, 'maker': 'Apple'}
    if plat:
        cols.update(platform=plat, kind=kind)

    def detail(key, value):
        if value not in (None, '') and det.get(key, ['', ''])[1] != 'declared':
            det[key] = [mdm._text(value, 200), 'managed']
    if q.get('ModelName') and det.get('model', ['', ''])[1] != 'declared':
        cols['model'] = mdm._text(q['ModelName'], 120)
    if q.get('ProductName'):
        cols['model_code'] = mdm._text(q['ProductName'], 60)
    if q.get('OSVersion'):
        cols['os_version'] = mdm._text(q['OSVersion'], 30)
        cols['os'] = '%s %s' % (OS_NAMES.get(plat or dev['platform'], 'Apple'), cols['os_version'])
    if not byod:
        if q.get('SerialNumber'):
            cols['serial'] = mdm._text(q['SerialNumber'], 80)
        imei = re.sub(r'\D', '', str(q.get('IMEI') or ''))
        if 14 <= len(imei) <= 16:
            cols['imei'] = imei
            det['imei'] = [imei, 'managed']
        detail('sku', q.get('Model'))
        detail('build', q.get('BuildVersion'))
        if isinstance(q.get('DeviceCapacity'), (int, float)) and q['DeviceCapacity'] > 0:
            free = q.get('AvailableDeviceCapacity')
            detail('storage', '%d GB%s' % (round(q['DeviceCapacity']), ', %d GB free' % round(free) if isinstance(free, (int, float)) else ''))
    det['management'] = ['Apple device management%s' % (' (supervised)' if q.get('IsSupervised') else ''), 'managed']
    cols['details'] = det
    if q.get('DeviceName') and (not dev['name'] or dev['name'] in ('iPhone', 'iPad', 'Mac', 'Apple device')):
        cols['name'] = mdm._text(q['DeviceName'], 60)
    with db:
        mdm._set(db, dev['id'], **cols)
        mdm._put(db, dev['id'], 'managed', 'yes', 'managed', 'Apple device management')
        mdm._put(db, dev['id'], 'check_in', now, 'managed')
        if cols.get('os_version'):
            mdm._put(db, dev['id'], 'os_version', cols['os_version'], 'managed')
        db.execute('UPDATE apple_devices SET info_at = ? WHERE ref = ?', (now, row['ref']))


def _security(db, row, s):
    """What SecurityInfo answered: passcode and data protection on an iPhone or iPad; FileVault,
    firewall, Secure Boot and System Integrity Protection on a Mac."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    if not devs or devs[0]['state'] == 'retired' or not isinstance(s, dict):
        return
    did = devs[0]['id']

    def put(item, value, note=''):
        mdm._put(db, did, item, value, 'managed', note)
    with db:
        if 'PasscodePresent' in s:
            put('screen_lock', 'yes' if s['PasscodePresent'] else 'no')
            caps = s.get('HardwareEncryptionCaps') or 0
            # data protection encrypts with the passcode: without one, files are not protected
            put('encryption', 'yes' if s['PasscodePresent'] and caps else 'no', 'data protection')
        if 'FDE_Enabled' in s:
            put('encryption', 'yes' if s['FDE_Enabled'] else 'no', 'FileVault')
        fw = s.get('FirewallSettings')
        if isinstance(fw, dict) and 'FirewallEnabled' in fw:
            put('firewall', 'yes' if fw['FirewallEnabled'] else 'no', 'blocks all incoming' if fw.get('BlockAllIncoming') else '')
        sb = s.get('SecureBoot')
        level = sb.get('SecureBootLevel') if isinstance(sb, dict) else None
        if level in ('full', 'medium', 'off'):
            put('secure_boot', 'no' if level == 'off' else 'yes', 'reduced security' if level == 'medium' else '')
        if 'SystemIntegrityProtectionEnabled' in s:
            put('boot', 'yes' if s['SystemIntegrityProtectionEnabled'] else 'no', 'System Integrity Protection')


def _apps(db, row, apps):
    """The apps on a device, kept with the Hestia app's lists (never for a personal device)."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    if not devs or devs[0]['ownership'] == 'byod' or not isinstance(apps, list):
        return
    app = mdm._mod('hcp_mdm_app')
    if app:
        app.connect()
    did, now = devs[0]['id'], int(time.time())
    new = {}
    for a in apps[:3000]:
        if isinstance(a, dict) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,149}', str(a.get('Identifier') or '')):
            new[a['Identifier']] = (mdm._text(a.get('Name'), 80), mdm._text(a.get('ShortVersion') or a.get('Version'), 40))
    with db:
        db.execute('DELETE FROM apps WHERE device = ?', (did,))
        for p, (name, ver) in new.items():
            db.execute('INSERT OR REPLACE INTO apps (device, package, name, version, source, system, installed, updated, seen) '
                       "VALUES (?, ?, ?, ?, '', ?, 0, 0, ?)", (did, p, name, ver, 'yes' if p.startswith('com.apple.') else '', now))
        db.execute('UPDATE apple_devices SET apps_at = ? WHERE ref = ?', (now, row['ref']))


def _gone(db, row, why, actor=''):
    """The device left management: its record stays, without the link."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],)) if row['mdm'] else []
    with db:
        for t in ('apple_devices', 'apple_commands', 'apple_rules'):
            db.execute('DELETE FROM %s WHERE ref = ?' % t, (row['ref'],))
        if devs and devs[0]['provider'] == 'apple':
            det = {k: v for k, v in devs[0]['details'].items() if v[1] != 'managed'}
            mdm._set(db, devs[0]['id'], provider='', provider_id='', details=det)
            db.execute("DELETE FROM posture WHERE device = ? AND evidence = 'managed'", (devs[0]['id'],))
            mdm._event(db, devs[0]['user'], devs[0], 'changed', why, actor)


def _queue(db, ref, kind, extra=None, actor='', about=''):
    """An order for one device; the same order still waiting is not given twice. ABOUT names the rule
    or account it belongs to: a newer order about the same takes the place of the one still waiting."""
    if about:
        with db:
            db.execute('DELETE FROM apple_commands WHERE ref = ? AND about = ? AND done = 0', (ref, about))
    elif kind not in ('DeviceLock', 'EraseDevice') and db.execute(
            "SELECT 1 FROM apple_commands WHERE ref = ? AND type = ? AND about = '' AND done = 0", (ref, kind)).fetchone():
        return None
    u = str(uuid.uuid4()).upper()
    with db:
        db.execute('INSERT INTO apple_commands (uuid, ref, type, body, created, actor, about) VALUES (?,?,?,?,?,?,?)',
                   (u, ref, kind, json.dumps(extra or {}, default=lambda b: {'__b64': base64.b64encode(b).decode()}),
                    int(time.time()), mdm._text(actor, 40), about))
    return u


def _first_orders(db, row):
    _queue(db, row['ref'], 'DeviceInformation', {'Queries': QUERIES})
    _queue(db, row['ref'], 'SecurityInfo')
    if row['ownership'] != 'byod':
        _queue(db, row['ref'], 'InstalledApplicationList', {'ManagedAppsOnly': False})


def push(row):
    """Wake one device through Apple's push service: it then calls this server."""
    c = conf()
    if not (row.get('token') and row.get('push_magic') and c.get('TOPIC')) or c.get('ON') != 'yes':
        return False
    try:
        r = subprocess.run(['curl', '-sS', '--http2', '--max-time', '20', '--cert', PUSH_CRT, '--key', PUSH_KEY,
                            '-H', 'apns-topic: ' + c['TOPIC'], '-H', 'apns-push-type: mdm', '-H', 'apns-priority: 10',
                            '-H', 'apns-expiration: %d' % (int(time.time()) + 86400),
                            '-d', json.dumps({'mdm': row['push_magic']}), '-o', '-', '-w', '\n%{http_code}', APNS % row['token']],
                           capture_output=True, text=True, timeout=30)
        said, code = (r.stdout.rsplit('\n', 1) + [''])[:2]
    except (OSError, subprocess.TimeoutExpired) as e:
        said, code = str(e), ''
    if code == '200':
        return True
    _note(LAST_PUSH_ERROR=('Apple said %s: %s' % (code, said.strip()) if code else 'Apple could not be reached: %s' % said.strip())[:300],
          LAST_PUSH_ERROR_AT=int(time.time()))
    return False


def checkin(body, sig, ip=''):
    """Authenticate, TokenUpdate and CheckOut: the device enrolling, saying how to wake it, or leaving."""
    if not ready():
        raise Fail(sec.E_NOTEXIST, 'Apple management is off')
    fp = _signer(sig, body)
    try:
        msg = plistlib.loads(body)
    except Exception:
        raise Fail(sec.E_INVALID, 'not a property list')
    _log('check-in', {k: v for k, v in msg.items() if k not in ('Token', 'PushMagic', 'UnlockToken', 'Data')})
    db = connect()
    row = _row(db, 'cert_fp = ?', (fp,))
    if not row:
        raise Fail(sec.E_FORBIDEN, 'this device is not enrolled here')
    kind = msg.get('MessageType')
    if msg.get('UserID') or msg.get('UserShortName'):
        return b''          # a Mac's user channel: not used
    udid = mdm._text(msg.get('UDID'), 80)
    if row['udid'] and udid and udid != row['udid']:
        raise Fail(sec.E_FORBIDEN, 'this identity belongs to another device')
    if row.get('mdm'):
        try:
            # a device on the watch list called in (hcp_mdm_watch)
            import hcp_mdm_watch
            hcp_mdm_watch.sighting(row['mdm'], 'apple', ip)
        except Exception:
            pass
    now = int(time.time())
    if kind == 'Authenticate':
        if msg.get('Topic') != conf().get('TOPIC'):
            raise Fail(sec.E_FORBIDEN, 'another push topic')
        with db:
            db.execute('UPDATE apple_devices SET udid = ?, last_seen = ?, last_ip = ? WHERE ref = ?', (udid, now, mdm._text(ip, 64), row['ref']))
        row = _row(db, 'ref = ?', (row['ref'],))
        if not row['mdm']:
            dev = _record(db, row, msg)
            merging = mdm._mod('hcp_mdm_merge')
            if merging:
                merging.step_ref(db, row['ref'], dev['id'])
        return b''
    if kind == 'TokenUpdate':
        token = msg.get('Token')
        first = not row['enrolled']
        with db:
            db.execute('UPDATE apple_devices SET token = ?, push_magic = ?, unlock_token = ?, enrolled = ?, last_seen = ? WHERE ref = ?',
                       (token.hex() if isinstance(token, bytes) else '', mdm._text(msg.get('PushMagic'), 100),
                        base64.b64encode(msg['UnlockToken']).decode() if isinstance(msg.get('UnlockToken'), bytes) else row['unlock_token'],
                        row['enrolled'] or now, now, row['ref']))
        row = _row(db, 'ref = ?', (row['ref'],))
        if first:
            _first_orders(db, row)
            push(row)
        return b''
    if kind == 'CheckOut':
        _gone(db, row, 'its Apple management profile was removed on it')
        return b''
    if kind == 'DeclarativeManagement':
        with db:
            db.execute('UPDATE apple_devices SET last_seen = ?, last_ip = ? WHERE ref = ?', (now, mdm._text(ip, 64), row['ref']))
        return _declarative(db, row, str(msg.get('Endpoint') or ''), msg.get('Data'))
    return b''


def _plain(v):
    """A command's stored arguments back into what a property list holds."""
    if isinstance(v, dict):
        if set(v) == {'__b64'}:
            return base64.b64decode(v['__b64'])
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    return v


def server(body, sig, ip=''):
    """The device's answer to the last order, and the next order."""
    if not os.path.exists(CA_CRT):
        raise Fail(sec.E_NOTEXIST, 'Apple management is not set up')
    fp = _signer(sig, body)
    try:
        msg = plistlib.loads(body)
    except Exception:
        raise Fail(sec.E_INVALID, 'not a property list')
    db = connect()
    row = _row(db, 'cert_fp = ?', (fp,))
    if not row:
        raise Fail(sec.E_FORBIDEN, 'this device is not enrolled here')
    if msg.get('UserID') or msg.get('UserShortName'):
        return b''
    if row.get('mdm'):
        try:
            # a device on the watch list called in (hcp_mdm_watch)
            import hcp_mdm_watch
            hcp_mdm_watch.sighting(row['mdm'], 'apple', ip)
        except Exception:
            pass
    now = int(time.time())
    status_word, cid = str(msg.get('Status') or ''), str(msg.get('CommandUUID') or '')
    _log('from the device', {k: (v if k not in ('InstalledApplicationList',) else '%d apps' % len(v)) for k, v in msg.items()})
    with db:
        db.execute('UPDATE apple_devices SET last_seen = ?, last_ip = ? WHERE ref = ?', (now, mdm._text(ip, 64), row['ref']))
    if cid:
        cmd = db.execute('SELECT type, actor, about FROM apple_commands WHERE uuid = ? AND ref = ?', (cid, row['ref'])).fetchone()
        if cmd:
            kind, actor, about = cmd
            if status_word == 'NotNow':
                # it can't now (locked, say): asked again at its next call, not straight back
                with db:
                    db.execute('UPDATE apple_commands SET sent = 0, status = ? WHERE uuid = ?', (status_word, cid))
                return b''
            else:
                err = msg.get('ErrorChain') or []
                said = '; '.join(mdm._text(e.get('LocalizedDescription') or e.get('USEnglishDescription'), 150)
                                 for e in err if isinstance(e, dict))[:300]
                with db:
                    db.execute('UPDATE apple_commands SET done = ?, status = ?, result = ? WHERE uuid = ?', (now, status_word, said, cid))
                if status_word == 'Acknowledged':
                    if kind == 'DeviceInformation':
                        _fill(db, row, msg.get('QueryResponses') or {})
                    elif kind == 'SecurityInfo':
                        _security(db, row, msg.get('SecurityInfo') or {})
                    elif kind == 'InstalledApplicationList':
                        _apps(db, row, msg.get('InstalledApplicationList') or [])
                    elif kind == 'RemoveProfile' and not about:
                        _gone(db, row, 'it left Apple management, as ordered', actor)
                        return b''
                if kind in ('DeviceLock', 'EraseDevice', 'RestartDevice', 'InstallProfile', 'RemoveProfile') and row['mdm']:
                    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
                    if devs:
                        with db:
                            mdm._event(db, devs[0]['user'], devs[0], 'changed', 'Apple management: it was told to %s, and %s' % (
                                ('take back: ' if kind == 'RemoveProfile' else 'take on: ') + ABOUT[about].lower() if about in ABOUT
                                else TYPE_WORDS.get(kind, kind), 'did' if status_word == 'Acknowledged' else 'said no: ' + (said or status_word)), actor)
                if kind == 'DeviceInformation' and status_word == 'Acknowledged' and row['mdm']:
                    mdm._settle(db, row['mdm'])
                    try:
                        # what it is to be held to, now that it said what it is: these go out in this same call
                        _give(db, _row(db, 'ref = ?', (row['ref'],)), mdm.policy(db), conf().get('RULES') == 'all')
                    except Exception as e:
                        _log('rules', {'failed': str(e)})
                if kind in ('DeviceInformation', 'SecurityInfo') and status_word == 'Acknowledged':
                    try:
                        mdm.check_all(tell=False)
                    except Exception:
                        pass
    nxt = db.execute('SELECT uuid, type, body FROM apple_commands WHERE ref = ? AND done = 0 AND (sent = 0 OR sent < ?) '
                     'ORDER BY created LIMIT 1', (row['ref'], now - 600)).fetchone()
    if not nxt:
        return b''
    with db:
        db.execute('UPDATE apple_commands SET sent = ? WHERE uuid = ?', (now, nxt[0]))
    command = dict(_plain(json.loads(nxt[2] or '{}')), RequestType=nxt[1])
    out = plistlib.dumps({'CommandUUID': nxt[0], 'Command': command})
    _log('to the device', {'CommandUUID': nxt[0], 'RequestType': nxt[1]})
    return out


# ------------------------------------------------------------------ keeping in touch and rules

def _passcode_profile(group, p):
    """A profile that asks for a passcode, and for the device to lock itself after a while."""
    minutes = int(p.get('IDLE_LOCK_MINUTES') or 0)
    payload = {'PayloadType': 'com.apple.mobiledevice.passwordpolicy', 'PayloadVersion': 1,
               'PayloadIdentifier': PROFILE_ID + '.passcode.rule', 'PayloadUUID': str(uuid.uuid5(uuid.NAMESPACE_DNS, PROFILE_ID + group)).upper(),
               'PayloadDisplayName': 'Passcode', 'forcePIN': True, 'allowSimple': True}
    if minutes:
        payload['maxInactivity'] = minutes if group == 'mac' else max(1, min(5, minutes))
    return {'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadIdentifier': PROFILE_ID + '.passcode',
            'PayloadUUID': str(uuid.uuid5(uuid.NAMESPACE_DNS, PROFILE_ID + 'passcode' + group)).upper(),
            'PayloadDisplayName': 'Passcode rule', 'PayloadContent': [payload]}


# the rules a device is given, by the name each order carries
ABOUT = {'passcode': 'Passcode required', 'firewall': 'Firewall', 'storage': 'USB drives and other external storage blocked'}
STORAGE_OS = 15              # the first macOS that can be told about external storage


def _hash(what):
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:16] if what else ''


def _profile_of(about, name, payloads):
    """A profile with one kind of rule in it. Its identifiers stay the same, so that a changed one
    takes the place of the one before."""
    uid = lambda s: str(uuid.uuid5(uuid.NAMESPACE_DNS, PROFILE_ID + s)).upper()
    return {'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadIdentifier': PROFILE_ID + '.' + about, 'PayloadUUID': uid(about),
            'PayloadDisplayName': name, 'PayloadScope': 'System',
            'PayloadContent': [dict({'PayloadVersion': 1, 'PayloadIdentifier': '%s.%s.rule' % (PROFILE_ID, about), 'PayloadUUID': uid(about + '.rule'),
                                     'PayloadDisplayName': name}, **x) for x in payloads]}


def _rule_of(db, ref, about):
    return db.execute('SELECT hash, state, why, at FROM apple_rules WHERE ref = ? AND about = ?', (ref, about)).fetchone() or ('', '', '', 0)


def _give(db, row, pol, on):
    """Everything one device is to be held to, put in order for it; whether there is anything new."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],)) if row and row['mdm'] else []
    if not devs or devs[0]['state'] == 'retired':
        return False
    dev, new, ref = devs[0], False, row['ref']
    p = mdm._for(pol, dev)
    held = on and dev['ownership'] in ('own', 'cope')

    def hold(about, prof, had):
        if _hash(prof) == had:
            return False
        if prof:
            _queue(db, ref, 'InstallProfile', {'Payload': plistlib.dumps(prof)}, about=about)
        else:
            _queue(db, ref, 'RemoveProfile', {'Identifier': PROFILE_ID + '.' + about}, about=about)
        return True

    def note(about, h, state='', why=''):
        with db:
            db.execute('INSERT OR REPLACE INTO apple_rules (ref, about, hash, state, why, at) VALUES (?,?,?,?,?,?)', (ref, about, h, state, why, int(time.time())))
    prof = _passcode_profile(mdm.group_of(dev), p) if held and p.get('SCREEN_LOCK') == 'yes' else None
    if hold('passcode', prof, row['rule_hash']):
        new = True
        with db:
            db.execute('UPDATE apple_devices SET rule_hash = ? WHERE ref = ?', (_hash(prof), ref))
    control = mdm._mod('hcp_mdm_control')
    if not control or dev['platform'] != 'macos':
        return new
    wall = control.mac_firewall(p) if held else {}
    prof = _profile_of('firewall', 'Firewall', [dict({'PayloadType': 'com.apple.security.firewall'}, **wall)]) if wall else None
    if hold('firewall', prof, _rule_of(db, ref, 'firewall')[0]):
        new = True
        note('firewall', _hash(prof))
    # external storage: not a profile but a "declaration", which the Mac fetches itself once told to
    want, had = _declarations(db, row, dev, p, held), _rule_of(db, ref, 'storage')
    h = _hash(want)
    major = re.match(r'\d+', str(dev['os_version'] or ''))
    if want and major and int(major.group()) < STORAGE_OS:
        if had[0] != 'old':
            note('storage', 'old', 'refused', 'it needs macOS %d or newer' % STORAGE_OS)
    elif h != (had[0] if had[0] != 'old' else ''):
        new = True
        note('storage', h)
        _queue(db, ref, 'DeclarativeManagement', {'Data': json.dumps({'SyncTokens': _tokens(want)}).encode()}, about='storage')
    elif had[0] == 'old':
        note('storage', '')
    return new


def _declarations(db, row, dev=None, p=None, held=None):
    """What a Mac is to hold itself to, as Apple's declarations: a configuration and what makes it count."""
    if dev is None:
        devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],)) if row['mdm'] else []
        if not devs or devs[0]['state'] == 'retired':
            return []
        dev = devs[0]
        p, held = mdm._for(mdm.policy(db), dev), conf().get('RULES') == 'all' and dev['ownership'] in ('own', 'cope')
    control = mdm._mod('hcp_mdm_control')
    if not control or not held or dev['platform'] != 'macos' or not control.mac_storage(db, dev, p):
        return []
    out = [{'Type': 'com.apple.configuration.diskmanagement.settings', 'Identifier': PROFILE_ID + '.storage',
            'Payload': {'Restrictions': {'ExternalStorage': 'Disallowed'}}},
           {'Type': 'com.apple.activation.simple', 'Identifier': PROFILE_ID + '.active', 'Payload': {'StandardConfigurations': [PROFILE_ID + '.storage']}}]
    return [dict(d, ServerToken=_hash(d)) for d in out]


def _tokens(want):
    return {'Timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'DeclarationsToken': _hash(want) or 'none'}


def _declarative(db, row, endpoint, data):
    """A Mac asks what it is to hold itself to, or says how that went."""
    want = _declarations(db, row)
    if endpoint == 'tokens':
        return json.dumps({'SyncTokens': _tokens(want)}).encode()
    if endpoint == 'declaration-items':
        items = {'Activations': [], 'Configurations': [], 'Assets': [], 'Management': []}
        for d in want:
            items['Activations' if '.activation.' in d['Type'] else 'Configurations'].append({'Identifier': d['Identifier'], 'ServerToken': d['ServerToken']})
        return json.dumps({'Declarations': items, 'DeclarationsToken': _tokens(want)['DeclarationsToken']}).encode()
    if endpoint == 'status':
        try:
            said = json.loads(data if isinstance(data, (bytes, str)) else b'{}')
            said = said['StatusItems']['management']['declarations']['configurations']
        except (ValueError, KeyError, TypeError):
            return b''
        for c in said if isinstance(said, list) else []:
            if isinstance(c, dict) and c.get('identifier') == PROFILE_ID + '.storage' and any(d['ServerToken'] == c.get('server-token') for d in want):
                why = '; '.join(mdm._text(r.get('description') or r.get('code'), 150) for r in c.get('reasons') or [] if isinstance(r, dict))[:300]
                state = 'kept' if c.get('valid') == 'valid' and c.get('active') else 'refused' if c.get('valid') == 'invalid' else ''
                with db:
                    db.execute("UPDATE apple_rules SET state = ?, why = ?, at = ? WHERE ref = ? AND about = 'storage'", (state, why, int(time.time()), row['ref']))
        return b''
    kind, _, name = endpoint.partition('/')[2].partition('/')
    for d in want:
        if kind == ('activation' if '.activation.' in d['Type'] else 'configuration') and name == d['Identifier']:
            return json.dumps(d).encode()
    raise Fail(sec.E_NOTEXIST, 'no such declaration')


def push_policy(*a):
    """The device policy as Apple rules, where the switch on the Apple management tab says so, for
    the organization's own and handed-out devices: a passcode, and on Macs the firewall and external
    storage. Personal devices get none."""
    if not ready():
        return None
    on = conf().get('RULES') == 'all'
    db = connect()
    pol = mdm.policy(db)
    for r in db.execute('SELECT ref FROM apple_devices WHERE enrolled > 0').fetchall():
        row = _row(db, 'ref = ?', (r[0],))
        if _give(db, row, pol, on):
            push(row)
    push_accounts()
    return None


MAILBOX = re.compile(r'[a-z0-9._%+-]{1,64}@(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')


def account_profile(mailbox, name=''):
    """A profile with MAILBOX's mail (IMAP and SMTP at mail.<domain>), calendar (CalDAV) and the
    organization's address book (CardDAV), both through webmail.<domain>/jmap/dav/, with no password
    in it: the person types theirs once on the device."""
    domain = mailbox.split('@')[1]
    ident = PROFILE_ID + '.account'
    stable = lambda part: str(uuid.uuid5(uuid.NAMESPACE_DNS, ident + part + mailbox)).upper()
    mail = {'PayloadType': 'com.apple.mail.managed', 'PayloadVersion': 1, 'PayloadIdentifier': ident + '.mail',
            'PayloadUUID': stable('mail'), 'PayloadDisplayName': mailbox,
            'EmailAccountDescription': mailbox, 'EmailAccountName': name or mailbox, 'EmailAccountType': 'EmailTypeIMAP',
            'EmailAddress': mailbox,
            'IncomingMailServerHostName': 'mail.' + domain, 'IncomingMailServerPortNumber': 993, 'IncomingMailServerUseSSL': True,
            'IncomingMailServerUsername': mailbox, 'IncomingMailServerAuthentication': 'EmailAuthPassword',
            'OutgoingMailServerHostName': 'mail.' + domain, 'OutgoingMailServerPortNumber': 587, 'OutgoingMailServerUseSSL': True,
            'OutgoingMailServerUsername': mailbox, 'OutgoingMailServerAuthentication': 'EmailAuthPassword',
            'OutgoingPasswordSameAsIncomingPassword': True, 'PreventMove': True, 'SMIMEEnabled': False}
    cal = {'PayloadType': 'com.apple.caldav.account', 'PayloadVersion': 1, 'PayloadIdentifier': ident + '.calendar',
           'PayloadUUID': stable('calendar'), 'PayloadDisplayName': 'Calendar',
           'CalDAVAccountDescription': mailbox, 'CalDAVHostName': 'webmail.' + domain, 'CalDAVPort': 443, 'CalDAVUseSSL': True,
           'CalDAVUsername': mailbox, 'CalDAVPrincipalURL': 'https://webmail.%s/jmap/dav/%s/' % (domain, mailbox)}
    book = {'PayloadType': 'com.apple.carddav.account', 'PayloadVersion': 1, 'PayloadIdentifier': ident + '.contacts',
            'PayloadUUID': stable('contacts'), 'PayloadDisplayName': 'Contacts',
            'CardDAVAccountDescription': domain + ' directory', 'CardDAVHostName': 'webmail.' + domain, 'CardDAVPort': 443,
            'CardDAVUseSSL': True, 'CardDAVUsername': mailbox,
            'CardDAVPrincipalURL': 'https://webmail.%s/jmap/dav/%s/' % (domain, mailbox)}
    return {'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadIdentifier': ident, 'PayloadUUID': stable('profile'),
            'PayloadDisplayName': 'Mail, calendar and contacts: ' + mailbox, 'PayloadRemovalDisallowed': False,
            'PayloadContent': [mail, cal, book]}


def assigned_mailbox(db, dev):
    """The mailbox of the person DEV is assigned to (Devices: Assigned to), when it is an address of
    one of the device's Hestia account's mail domains; '' otherwise."""
    try:
        row = db.execute('SELECT assigned_to FROM assets WHERE device = ?', (dev['id'],)).fetchone()
    except Exception:
        return ''
    who = (row[0] if row else '').strip().lower()
    if not MAILBOX.fullmatch(who):
        return ''
    try:
        import hcp_directory
        owner = hcp_directory.owners().get(who.split('@')[1])
    except Exception:
        owner = None
    return who if owner == dev['user'] else ''


def push_accounts():
    """Each enrolled Apple device gets the mail and calendar account of the person it is assigned to
    (and loses it when it is assigned to nobody, or someone else)."""
    if not ready():
        return None
    db = connect()
    for r in db.execute('SELECT ref FROM apple_devices WHERE enrolled > 0').fetchall():
        row = _row(db, 'ref = ?', (r[0],))
        devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],)) if row['mdm'] else []
        if not devs or devs[0]['state'] == 'retired':
            continue
        who = assigned_mailbox(db, devs[0])
        prof = account_profile(who) if who else None
        h = hashlib.sha256(json.dumps(prof, sort_keys=True).encode()).hexdigest()[:16] if prof else ''
        had = db.execute('SELECT account_hash FROM apple_devices WHERE ref = ?', (row['ref'],)).fetchone()[0] or ''
        if h == had:
            continue
        if prof:
            _queue(db, row['ref'], 'InstallProfile', {'Payload': plistlib.dumps(prof)}, about='account')
        elif had:
            _queue(db, row['ref'], 'RemoveProfile', {'Identifier': PROFILE_ID + '.account'}, about='account')
        with db:
            db.execute('UPDATE apple_devices SET account_hash = ? WHERE ref = ?', (h, row['ref']))
        push(row)
    return None


def rules(dev):
    """What the device was given and what it said to it. A rule it has let go of is not listed."""
    db = connect()
    row, out = _row(db, 'mdm = ? AND enrolled > 0', (dev['id'],)), []
    for about in ABOUT if row else ():
        c = db.execute('SELECT type, sent, done, status, result FROM apple_commands WHERE ref = ? AND about = ? ORDER BY created DESC, rowid DESC LIMIT 1',
                       (row['ref'], about)).fetchone()
        h, state, why, at = _rule_of(db, row['ref'], about)
        if about == 'storage':
            if state:
                out.append({'LABEL': ABOUT[about], 'STATE': state, 'RESULT': why, 'WHEN': at})
                continue
            if not c or (not h and c[2] and c[3] == 'Acknowledged'):
                continue
            # it took the order, but the rule only counts once it says so
            failed = c[2] and c[3] != 'Acknowledged'
            out.append({'LABEL': ABOUT[about], 'STATE': 'refused' if failed else 'waiting' if h else 'taking back', 'RESULT': c[4] or c[3], 'WHEN': c[2] or c[1]})
            continue
        if not c:
            continue
        kind, sent, done, status_word, result = c
        took = status_word == 'Acknowledged'
        if kind == 'RemoveProfile' and done and took:
            continue
        state = 'refused' if done and not took else 'kept' if done else 'waiting' if kind == 'InstallProfile' else 'taking back'
        out.append({'LABEL': ABOUT[about], 'STATE': state, 'RESULT': result or status_word, 'WHEN': done or sent})
    return out


def sync():
    """Every few hours each device is asked to report again (and once a day for its apps); old
    orders that never got through are dropped."""
    if not ready():
        return {'ASKED': 0}
    db = connect()
    now = int(time.time())
    with db:
        db.execute('DELETE FROM apple_commands WHERE done = 0 AND created < ?', (now - ORDER_DAYS * 86400,))
        db.execute('DELETE FROM apple_commands WHERE done > 0 AND done < ?', (now - 90 * 86400,))
        # an enrollment profile handed out but never used
        db.execute('DELETE FROM apple_devices WHERE enrolled = 0 AND created < ?', (now - 7 * 86400,))
    try:
        push_policy()        # (a device assigned to someone else since, or let use USB drives until now)
    except Exception:
        pass
    asked = 0
    for r in db.execute('SELECT ref FROM apple_devices WHERE enrolled > 0 AND token != ?', ('',)).fetchall():
        row = _row(db, 'ref = ?', (r[0],))
        if now - row['info_at'] < REFRESH_HOURS * 3600:
            continue
        _queue(db, row['ref'], 'DeviceInformation', {'Queries': QUERIES})
        _queue(db, row['ref'], 'SecurityInfo')
        if row['ownership'] != 'byod' and now - row['apps_at'] > APPS_HOURS * 3600:
            _queue(db, row['ref'], 'InstalledApplicationList', {'ManagedAppsOnly': False})
        if push(row):
            asked += 1
    return {'ASKED': asked}


# ------------------------------------------------------------------ what the dashboard can do

def _order(dev, kind, extra=None, actor=''):
    db = connect()
    row = _row(db, 'mdm = ? AND enrolled > 0', (dev['id'],))
    if not row:
        raise Fail(sec.E_NOTEXIST, 'this device is not under Apple management any more')
    _queue(db, row['ref'], kind, extra, actor)
    woke = push(row)
    return row, woke


class Provider:
    """A device is told within seconds when Apple's push service reaches it, else when it next
    comes online."""
    name = 'apple'

    def lock(self, dev):
        extra = {}
        if dev['platform'] == 'macos':
            extra['PIN'] = '%06d' % secrets.randbelow(10 ** 6)
        _order(dev, 'DeviceLock', extra)
        if extra:
            db = mdm.connect()
            with db:
                mdm._event(db, dev['user'], dev, 'changed', 'the Mac is locked with the code %s: type it on the Mac to unlock it' % extra['PIN'])

    def wipe(self, dev):
        extra = {}
        if dev['platform'] == 'macos':
            extra['PIN'] = '%06d' % secrets.randbelow(10 ** 6)
        _order(dev, 'EraseDevice', extra)
        if extra:
            db = mdm.connect()
            with db:
                mdm._event(db, dev['user'], dev, 'changed', 'the Mac is being erased; if it asks for a code, it is %s' % extra['PIN'])

    def restart(self, dev):
        _order(dev, 'RestartDevice')

    def unmanage(self, dev):
        _order(dev, 'RemoveProfile', {'Identifier': PROFILE_ID})

    def push_policy(self, *a):
        return push_policy()

    def rules(self, dev):
        return rules(dev)

    def sync(self, *a):
        return sync()


def serve(service, body, base, ip='', sig=''):
    if service == 'enroll':
        return profile(body.decode('utf-8', 'replace').strip() if isinstance(body, bytes) else body, base)
    if service == 'checkin':
        return checkin(body, sig, ip)
    if service == 'server':
        return server(body, sig, ip)
    raise Fail(sec.E_ARGS, 'enroll, checkin or server')
