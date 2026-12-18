"""The crypto inventory: every key and certificate on this server, with its algorithm, size and age.

It lists the websites' and mail's certificates, the panel's, the DKIM keys, the SSH host keys and
the keys allowed to sign in over SSH, the kit's own certificate authorities (MDM, device check,
directory), the tunnel's keys and the kit's stored secrets. Each one gets a state: good, warn (old,
or a certificate close to its end) or bad (weak, expired, or readable by every user).

It only reads. Nothing here prints or returns a key, a secret or a password: for a private key it
reads the algorithm and size, for a secret only its age and who can read the file. The patch
manager shows the result on the Updates tab.
"""
import base64
import glob
import os
import re
import subprocess
import time
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x25519

HESTIA = '/usr/local/hestia'

# where the keys are; a test points these somewhere else
ROOTS = {
    'users': os.path.join(HESTIA, 'data', 'users'),
    'panel': os.path.join(HESTIA, 'ssl'),
    'conf': os.path.join(HESTIA, 'conf'),
    'ssh': '/etc/ssh',
    'homes': '/home',
    'root': '/root',
    'mdm': '/var/lib/hestia-mdm',
    'wireguard': '/etc/wireguard',
    'swanctl': '/etc/swanctl',
    'other': '/',
}

MIN_RSA = 2048            # RSA and DSA keys below this are weak
MIN_EC = 256              # elliptic-curve keys below this are weak
WEAK_HASHES = ('md5', 'sha1')
CERT_WARN_DAYS = 14       # Let's Encrypt renews at 30 days left: 14 means renewing has failed
CA_WARN_DAYS = 90         # a certificate authority needs time to hand out new certificates
DKIM_WARN_DAYS = 730      # a DKIM key used for two years is due a new selector
PQ_OPENSSL = (3, 5)       # OpenSSL from 3.5 has the hybrid post-quantum key exchange (X25519MLKEM768)


def _age(path, now):
    try:
        return int((now - os.stat(path).st_mtime) // 86400)
    except OSError:
        return None


def _mode(path):
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


def _key_info(key):
    """(algorithm, bits) of a public or private key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return 'RSA', key.key_size
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return 'EC %s' % key.curve.name, key.curve.key_size
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return 'Ed25519', 256
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return 'Ed448', 456
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return 'X25519', 256
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return 'DSA', key.key_size
    return type(key).__name__, 0


def _weak_key(algorithm, bits):
    if algorithm == 'DSA':
        return 'DSA keys are no longer safe'
    if algorithm == 'RSA' and bits < MIN_RSA:
        return 'RSA %d is too short (%d or more)' % (bits, MIN_RSA)
    if algorithm.startswith('EC ') and bits < MIN_EC:
        return 'a %d-bit curve is too small' % bits
    return ''


def _item(kind, name, path, owner='', now=None):
    return {'KIND': kind, 'NAME': name, 'OWNER': owner, 'PATH': path, 'ALGORITHM': '', 'BITS': 0, 'SIGNATURE': '',
            'ISSUER': '', 'SELF_SIGNED': 'no', 'EXPIRES': 0, 'AGE_DAYS': _age(path, now or time.time()), 'STATE': 'good', 'WHY': []}


def _grade(it, why, bad=False):
    it['WHY'].append(why)
    if bad:
        it['STATE'] = 'bad'
    elif it['STATE'] == 'good':
        it['STATE'] = 'warn'


def _private_mode(it, path):
    """A private key or a secret that every user on the server can read."""
    m = _mode(path)
    if m is not None and m & 0o004:
        _grade(it, 'every user on the server can read it (mode %o)' % m, bad=True)


def _cert(kind, path, owner='', now=None, warn_days=CERT_WARN_DAYS, key_path=''):
    now = now or time.time()
    it = _item(kind, os.path.basename(path), path, owner, now)
    try:
        with open(path, 'rb') as f:
            data = f.read()
        with warnings.catch_warnings():
            # Hestia's own self-signed certificates can carry a serial number the rules don't allow
            warnings.simplefilter('ignore')
            c = x509.load_pem_x509_certificates(data)[0] if b'-----BEGIN' in data else x509.load_der_x509_certificate(data)
    except (OSError, ValueError) as e:
        it['STATE'] = 'bad'
        it['WHY'].append('it cannot be read as a certificate (%s)' % (e.__class__.__name__))
        return it
    try:
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        it['NAME'] = cn[0].value if cn else it['NAME']
        icn = c.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME) or c.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        it['ISSUER'] = icn[0].value if icn else ''
    except ValueError:
        pass
    it['SELF_SIGNED'] = 'yes' if c.issuer == c.subject else 'no'
    it['ALGORITHM'], it['BITS'] = _key_info(c.public_key())
    h = c.signature_hash_algorithm
    it['SIGNATURE'] = h.name if h else it['ALGORITHM']
    end = c.not_valid_after_utc.timestamp()
    it['EXPIRES'] = int(end)
    it['AGE_DAYS'] = int((now - c.not_valid_before_utc.timestamp()) // 86400)
    weak = _weak_key(it['ALGORITHM'], it['BITS'])
    if weak:
        _grade(it, weak, bad=True)
    if h is not None and h.name in WEAK_HASHES and it['SELF_SIGNED'] == 'no':
        _grade(it, 'signed with %s, which can be forged' % h.name.upper(), bad=True)
    left = (end - now) / 86400
    if left < 0:
        _grade(it, 'it ended %d days ago' % int(-left), bad=True)
    elif left <= warn_days:
        _grade(it, 'it ends in %d days' % int(left))
    if key_path and os.path.exists(key_path):
        _private_mode(it, key_path)
    return it


def _private(kind, path, name, owner='', now=None, warn_days=0):
    now = now or time.time()
    it = _item(kind, name, path, owner, now)
    try:
        with open(path, 'rb') as f:
            data = f.read()
        key = serialization.load_pem_private_key(data, password=None) if b'-----BEGIN' in data else None
        if key is None:
            raise ValueError('not PEM')
        it['ALGORITHM'], it['BITS'] = _key_info(key)
        del key, data
    except (OSError, ValueError, TypeError) as e:
        it['STATE'] = 'bad'
        it['WHY'].append('it cannot be read as a private key (%s)' % e.__class__.__name__)
        return it
    weak = _weak_key(it['ALGORITHM'], it['BITS'])
    if weak:
        _grade(it, weak, bad=True)
    if warn_days and it['AGE_DAYS'] is not None and it['AGE_DAYS'] > warn_days:
        _grade(it, 'made %d days ago: time for a new one' % it['AGE_DAYS'])
    _private_mode(it, path)
    return it


def _secret(path, name, now=None):
    """A stored secret: never opened, only its age and who can read it."""
    it = _item('secret', name, path, now=now)
    it['ALGORITHM'] = 'secret'
    _private_mode(it, path)
    return it


def _ssh_line(line):
    """(algorithm, bits, comment) of one line of an authorized_keys or .pub file, or None."""
    m = re.search(r'((?:ssh|ecdsa|sk)-[a-z0-9@.-]+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$', line.strip())
    if not m:
        return None
    kind, blob, comment = m.group(1), m.group(2), (m.group(3) or '').strip()
    if kind.startswith('sk-'):
        return ('FIDO ' + ('Ed25519' if 'ed25519' in kind else 'EC'), 256, comment)
    try:
        key = serialization.load_ssh_public_key(('%s %s' % (kind, blob)).encode())
        algorithm, bits = _key_info(key)
    except (ValueError, TypeError):
        if kind == 'ssh-dss':
            return ('DSA', 1024, comment)
        return (kind, 0, comment)
    return (algorithm, bits, comment)


def _ssh_keys(kind, path, owner, now):
    out = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    for n, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        got = _ssh_line(line)
        if not got:
            continue
        algorithm, bits, comment = got
        if comment.endswith('filemanager.ssh.key'):
            comment = 'File Manager key'      # Hestia's own, made again stronger the next time the File Manager opens
        it = _item(kind, comment[:60] or ('line %d' % n), path, owner, now)
        it['ALGORITHM'], it['BITS'] = algorithm, bits
        weak = _weak_key(algorithm, bits)
        if weak:
            _grade(it, weak, bad=True)
        out.append(it)
    return out


def openssl():
    """The server's OpenSSL version, and whether it offers the post-quantum key exchange."""
    try:
        text = subprocess.run(['openssl', 'version'], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        text = ''
    m = re.search(r'OpenSSL (\d+)\.(\d+)\.(\d+)', text)
    version = '.'.join(m.groups()) if m else ''
    pq = bool(m) and (int(m.group(1)), int(m.group(2))) >= PQ_OPENSSL
    return {'VERSION': version, 'POST_QUANTUM': 'yes' if pq else 'no'}


def scan(now=None, roots=None):
    now = now or time.time()
    r = dict(ROOTS, **(roots or {}))
    items = []
    # websites' and mail's certificates, as Hestia keeps them for each account
    for crt in sorted(glob.glob(os.path.join(r['users'], '*', 'ssl', '*.crt'))):
        user = os.path.basename(os.path.dirname(os.path.dirname(crt)))
        items.append(_cert('tls', crt, user, now, key_path=crt[:-4] + '.key'))
    panel = os.path.join(r['panel'], 'certificate.crt')
    if os.path.exists(panel):
        it = _cert('tls', panel, 'server', now, key_path=os.path.join(r['panel'], 'certificate.key'))
        it['NAME'] += ' (panel and mail)'
        items.append(it)
    # DKIM: the private key Hestia keeps for each mail domain
    for pem in sorted(glob.glob(os.path.join(r['users'], '*', 'mail', '*.pem'))):
        user = os.path.basename(os.path.dirname(os.path.dirname(pem)))
        items.append(_private('dkim', pem, os.path.basename(pem)[:-4], user, now, DKIM_WARN_DAYS))
    # SSH: the server's own host keys, and every key allowed to sign in
    for pub in sorted(glob.glob(os.path.join(r['ssh'], 'ssh_host_*_key.pub'))):
        for it in _ssh_keys('ssh-host', pub, 'server', now):
            it['NAME'] = os.path.basename(pub)[:-4]
            _private_mode(it, pub[:-4])
            items.append(it)
    for ak in [os.path.join(r['root'], '.ssh', 'authorized_keys')] + sorted(glob.glob(os.path.join(r['homes'], '*', '.ssh', 'authorized_keys'))):
        owner = 'root' if ak.startswith(r['root'] + os.sep) else os.path.basename(os.path.dirname(os.path.dirname(ak)))
        items.extend(_ssh_keys('ssh-login', ak, owner, now))
    # the kit's certificate authorities and the certificates it was given
    cas = [(os.path.join(r['conf'], 'directory-ca.pem'), 'directory'), (os.path.join(r['conf'], 'device-check-ca.crt'), 'device check'),
           (os.path.join(r['mdm'], 'apple', 'ca.crt'), 'Apple MDM'), (os.path.join(r['mdm'], 'windows', 'ca.crt'), 'Windows MDM')]
    for path, owner in cas:
        if os.path.exists(path):
            items.append(_cert('ca', path, owner, now, CA_WARN_DAYS, key_path=path.rsplit('.', 1)[0] + '.key'))
    for path, owner, days in ((os.path.join(r['mdm'], 'apple', 'push.crt'), 'Apple push', 30),
                              (os.path.join(r['mdm'], 'apple', 'exchange.crt'), 'Apple MDM', CERT_WARN_DAYS),
                              (os.path.join(r['swanctl'], 'x509', 'hcp-dc-server.crt'), 'tunnel (IKEv2)', CERT_WARN_DAYS)):
        if os.path.exists(path):
            key = path.rsplit('.', 1)[0] + '.key'
            if 'swanctl' in path:
                key = os.path.join(r['swanctl'], 'private', 'hcp-dc-server.key')
            items.append(_cert('tls', path, owner, now, days, key_path=key))
    # the tunnel's WireGuard end: its file holds the private key
    for conf in sorted(glob.glob(os.path.join(r['wireguard'], '*.conf'))):
        it = _item('tunnel', os.path.basename(conf)[:-5], conf, 'tunnel (WireGuard)', now)
        it['ALGORITHM'], it['BITS'] = 'X25519', 256
        it['AGE_DAYS'] = None      # the file is written again for each new PC, so its date isn't the key's
        _private_mode(it, conf)
        items.append(it)
    # the kit's stored secrets: only their age and who can read them
    secrets = [(os.path.join(r['conf'], n), n) for n in ('directory-sync.key', 'mfa.key', 'server-backup.key', 'signin-admin.key',
                                                         'signin-ldap.key', 'footprint-google.key')]
    secrets += [(os.path.join(r['other'], 'var', 'lib', 'hestia-footprint', 'secret'), 'footprint secret'),
                (os.path.join(r['other'], 'etc', 'jmap-proxy', 'policy.secret'), 'mail policy secret'),
                (os.path.join(r['other'], 'etc', 'radicale', 'hestia-secret'), 'calendars secret')]
    for path, name in secrets:
        if os.path.exists(path):
            items.append(_secret(path, name, now))
    # the vault (lib/hcp_vault.py): a secret kept there is a link to its open copy in memory
    vault_on = os.path.exists(os.path.join(r['other'], 'var', 'lib', 'hestia-vault', 'on'))
    in_scope = set()
    if vault_on:
        try:
            import hcp_vault
            in_scope = set(hcp_vault.wanted())
        except Exception:
            pass
    for it in items:
        locked = os.path.islink(it['PATH']) and os.readlink(it['PATH']).startswith('/run/hestia-vault/')
        it['VAULT'] = 'locked' if locked else 'no'
        if locked:
            it['WHY'].append('locked in the vault')
        elif vault_on and it['PATH'] in in_scope:
            _grade(it, 'the vault is on, but this is still a plain file')
    order = {'bad': 0, 'warn': 1, 'good': 2}
    items.sort(key=lambda i: (order[i['STATE']], i['KIND'], i['OWNER'], i['NAME']))
    count = {s: sum(i['STATE'] == s for i in items) for s in order}
    return {'AT': int(now), 'OPENSSL': openssl(), 'COUNT': count, 'ITEMS': items}


def summary(now=None):
    """What the patch manager shows: the counts, and the items that need a look."""
    s = scan(now)
    return {'AT': s['AT'], 'OPENSSL': s['OPENSSL'], 'COUNT': s['COUNT'], 'TOTAL': len(s['ITEMS']),
            'ITEMS': [i for i in s['ITEMS'] if i['STATE'] != 'good'][:100],
            'KINDS': {k: sum(i['KIND'] == k for i in s['ITEMS']) for k in sorted({i['KIND'] for i in s['ITEMS']})}}
