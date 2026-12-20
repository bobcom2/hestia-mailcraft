"""The crypto inventory: every key and certificate on this server, with its algorithm, size and age.

It lists the websites' and mail's certificates, the panel's, the DKIM keys, the SSH host keys and
the keys allowed to sign in over SSH, the kit's own certificate authorities (MDM, device check,
directory), the tunnel's keys and the kit's stored secrets. Each one gets a state: good, warn (old,
or a certificate close to its end) or bad (weak, expired, or readable by every user).

It only reads. Nothing here prints or returns a key, a secret or a password: for a private key it
reads the algorithm and size, for a secret only its age and who can read the file. The patch
manager shows the result on the Updates tab.

It also tests, once a day (v-update-sys-crypto), which of the server's encrypted ports agree to the
hybrid post-quantum key exchange, and tells the owner when that changes.
"""
import base64
import glob
import json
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



# ------------------------------------------------------------------ post-quantum connections

PQ_GROUP = 'X25519MLKEM768'
PQ_STATE = '/var/lib/hestia-crypto/post-quantum.json'
# Ports that speak plain text first and switch to TLS (STARTTLS), by the protocol openssl names
STARTTLS = {25: 'smtp', 587: 'smtp', 143: 'imap', 110: 'pop3', 4190: 'sieve', 389: 'ldap', 21: 'ftp'}
# What each port is, for people
SERVICES = {21: 'file transfer (FTP)', 25: 'mail from other servers (Exim)', 587: 'mail apps sending (Exim)', 465: 'mail apps sending (Exim)',
            143: 'mail apps reading (Dovecot)', 993: 'mail apps reading (Dovecot)', 110: 'mail apps, POP (Dovecot)',
            995: 'mail apps, POP (Dovecot)', 4190: 'mail filters (Dovecot)', 443: 'websites', 8443: 'websites (Apache)',
            2083: 'control panel', 8083: 'control panel', 636: 'directory (LDAPS)', 3269: 'directory, global catalog (LDAPS)',
            389: 'directory (LDAP)'}
PLAIN_PORTS = {22, 53, 80, 8080, 3306, 5432, 6379, 11211, 51821, 500, 4500}   # never TLS: not probed


def gnutls():
    """GnuTLS (Exim and Samba use it): its version and whether it has the ML-KEM groups."""
    import ctypes
    import ctypes.util
    out = {'VERSION': '', 'POST_QUANTUM': 'no'}
    name = ctypes.util.find_library('gnutls')
    if not name:
        return out
    try:
        lib = ctypes.CDLL(name)
        lib.gnutls_check_version.restype = ctypes.c_char_p
        out['VERSION'] = (lib.gnutls_check_version(None) or b'').decode()
        lib.gnutls_group_list.restype = ctypes.POINTER(ctypes.c_int)
        lib.gnutls_group_get_name.restype = ctypes.c_char_p
        ids = lib.gnutls_group_list()
        names, i = [], 0
        while ids and ids[i] and i < 200:
            names.append((lib.gnutls_group_get_name(ids[i]) or b'').decode())
            i += 1
        out['POST_QUANTUM'] = 'yes' if any('MLKEM' in n.upper().replace('-', '') for n in names) else 'no'
    except (OSError, AttributeError, ValueError):
        pass
    return out


def _listeners():
    """The TCP ports this server listens on for others (not only on itself): [(address, port, program)]."""
    try:
        text = subprocess.run(['ss', '-ltnpH'], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    seen, out = set(), []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr, _, port = parts[3].rpartition(':')
        addr = addr.strip('[]')
        if not port.isdigit() or addr.startswith('127.') or addr in ('::1',) or addr.startswith('%'):
            continue
        port = int(port)
        m = re.search(r'\(\("([^"]+)"', line)
        prog = m.group(1) if m else ''
        if port in PLAIN_PORTS or port in seen:
            continue
        seen.add(port)
        out.append(('127.0.0.1' if addr in ('0.0.0.0', '*', '::') else addr, port, prog))
    return out


def _handshake(host, port, groups, starttls='', name=''):
    """The group a TLS handshake offering only GROUPS settles on, '' when it fails."""
    cmd = ['openssl', 's_client', '-connect', '%s:%d' % (host, port), '-groups', groups]
    if name:
        cmd += ['-servername', name]
    if starttls:
        cmd += ['-starttls', starttls]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return ''
    text = r.stdout + r.stderr
    m = re.search(r'(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*<?([A-Za-z0-9_-]+)(?:,\s*([A-Za-z0-9_-]+))?', text)
    # a server that can't use any offered group still prints the line, with <NULL>, and an alert
    if not m or m.group(1) == 'NULL' or 'handshake failure' in text:
        return ''
    # "Peer Temp Key: ECDH, prime256v1, 256 bits": the curve is the group
    return m.group(2) if m.group(1) in ('ECDH', 'DH') and m.group(2) else m.group(1)


def pq_probe(now=None):
    """Tests each TLS port of this server (and of the directory's domain controller): does it
    agree to the hybrid post-quantum key exchange? A port that doesn't do TLS at all is left out."""
    now = now or time.time()
    name = os.uname().nodename
    targets = [(h, p, prog) for h, p, prog in _listeners()]
    try:
        import hcp_directory
        dc = hcp_directory.read_conf().get('DC_ADDRESS', '')
    except Exception:
        dc = ''
    if dc:
        targets += [(dc, 636, 'domain controller'), (dc, 3269, 'domain controller')]
    rows = []
    for host, port, prog in targets:
        st = STARTTLS.get(port, '')
        hybrid = _handshake(host, port, PQ_GROUP, st, name)
        if hybrid == PQ_GROUP:
            state, why = 'yes', ''
        else:
            classic = _handshake(host, port, 'X25519:P-256:P-384', st, name)
            if not classic:
                continue                   # not TLS, or not answering: nothing to say
            state, why = 'no', 'only the classic key exchange (%s)' % classic
        rows.append({'HOST': 'this server' if host == '127.0.0.1' else host, 'PORT': port, 'PROGRAM': prog,
                     'SERVICE': SERVICES.get(port, prog or 'port %d' % port), 'POST_QUANTUM': state, 'WHY': why})
    rows.sort(key=lambda r: (r['POST_QUANTUM'] == 'yes', r['HOST'] != 'this server', r['PORT']))
    return {'AT': int(now), 'OPENSSL': openssl(), 'GNUTLS': gnutls(), 'PORTS': rows,
            'COUNT': {'yes': sum(r['POST_QUANTUM'] == 'yes' for r in rows), 'no': sum(r['POST_QUANTUM'] == 'no' for r in rows)}}


def pq_last():
    """The last probe's result, as saved ({} before the first)."""
    try:
        with open(PQ_STATE, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def pq_changes(old, new):
    """What is worth telling the owner between two probes: ports that lost post-quantum, ports
    that gained it, and GnuTLS gaining ML-KEM (then Exim and Samba can be switched on)."""
    was = {(r['HOST'], r['PORT']): r['POST_QUANTUM'] for r in old.get('PORTS', [])}
    lost = [r for r in new['PORTS'] if r['POST_QUANTUM'] == 'no' and was.get((r['HOST'], r['PORT'])) == 'yes']
    gained = [r for r in new['PORTS'] if r['POST_QUANTUM'] == 'yes' and was.get((r['HOST'], r['PORT'])) == 'no']
    gnutls_now = old and old.get('GNUTLS', {}).get('POST_QUANTUM') == 'no' and new['GNUTLS']['POST_QUANTUM'] == 'yes'
    return {'LOST': lost, 'GAINED': gained, 'GNUTLS': bool(gnutls_now)}


def pq_check(now=None, tell=True):
    """The daily run: probe, save, and tell the owner (email and panel notice) what changed."""
    new = pq_probe(now)
    old = pq_last()
    ch = pq_changes(old, new)
    os.makedirs(os.path.dirname(PQ_STATE), mode=0o700, exist_ok=True)
    with open(PQ_STATE + '.new', 'w', encoding='utf-8') as f:
        json.dump(new, f)
    os.replace(PQ_STATE + '.new', PQ_STATE)
    lines = []
    for r in ch['LOST']:
        lines.append('Lost post-quantum: %s, port %d (%s): %s' % (r['HOST'], r['PORT'], r['SERVICE'], r['WHY']))
    for r in ch['GAINED']:
        lines.append('Now post-quantum: %s, port %d (%s)' % (r['HOST'], r['PORT'], r['SERVICE']))
    if ch['GNUTLS']:
        lines.append('GnuTLS %s now has ML-KEM. Exim and Samba use GnuTLS: their post-quantum key exchange can be '
                     'switched on now (Exim: add +GROUP-X25519-MLKEM768 to tls_require_ciphers).' % new['GNUTLS']['VERSION'])
    if lines and tell:
        host = os.uname().nodename
        body = ('The post-quantum check on %s found a change:\n\n%s\n\nOn the server: v-list-sys-crypto pq'
                % (host, '\n'.join(lines)))
        try:
            import hcp_vault
            hcp_vault._send(hcp_vault.owner_email(), 'Post-quantum connections on %s changed' % host, body)
        except Exception:
            pass
        try:
            import hcp_vault
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), hcp_vault._root_user(),
                            'Post-quantum connections changed', '<p>%s</p>' % '<br>'.join(l.replace('<', '&lt;') for l in lines)],
                           timeout=30, check=False)
        except Exception:
            pass
    return dict(new, CHANGES=ch, TOLD=lines)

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
    return {'AT': int(now), 'OPENSSL': openssl(), 'COUNT': count, 'ITEMS': items, 'CONNECTIONS': pq_last()}


def summary(now=None):
    """What the patch manager shows: the counts, and the items that need a look."""
    s = scan(now)
    return {'AT': s['AT'], 'OPENSSL': s['OPENSSL'], 'COUNT': s['COUNT'], 'TOTAL': len(s['ITEMS']), 'CONNECTIONS': s['CONNECTIONS'],
            'ITEMS': [i for i in s['ITEMS'] if i['STATE'] != 'good'][:100],
            'KINDS': {k: sum(i['KIND'] == k for i in s['ITEMS']) for k in sorted({i['KIND'] for i in s['ITEMS']})}}


def print_pq(p):
    """The post-quantum probe as text, for the commands."""
    if not p:
        print('Not tested yet: v-update-sys-crypto tests now.')
        return
    o, g = p.get('OPENSSL', {}), p.get('GNUTLS', {})
    print('Tested %s. OpenSSL %s: post-quantum %s. GnuTLS %s (Exim, Samba): post-quantum %s.'
          % (time.strftime('%Y-%m-%d %H:%M', time.localtime(p['AT'])), o.get('VERSION') or '?', o.get('POST_QUANTUM', '?'),
             g.get('VERSION') or 'not installed', g.get('POST_QUANTUM', '?')))
    print('%d of %d encrypted ports agree to the post-quantum key exchange (%s):'
          % (p['COUNT']['yes'], p['COUNT']['yes'] + p['COUNT']['no'], PQ_GROUP))
    for r in p['PORTS']:
        print('  %-3s %-14s %-5d %-36s %s' % (r['POST_QUANTUM'], r['HOST'][:14], r['PORT'], r['SERVICE'][:36], r['WHY']))
