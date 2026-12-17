"""The panel's own certificate (port 2083, and the default certificate of mail) from Let's Encrypt,
for the server's host name and the security dashboard's own address in one certificate.

HestiaCP's own client gives the panel the certificate of the web domain named like the host
(UPDATE_HOSTNAME_SSL), which can only hold that web domain and its aliases, and the security
dashboard has a web domain of its own. This asks Let's Encrypt for one certificate holding both
names, with the Let's Encrypt account HestiaCP already made for the administrator (its terms were
taken there), proving each name with a DNS record (dns-01) made through the server's Cloudflare
token, so neither website is touched. HestiaCP's v-change-sys-hestia-ssl puts it in place.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

import hcp_cloudflare as cf
import hcp_security as sec

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

Fail = sec.Fail
HESTIA = sec.HESTIA
DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory'
PANEL_CRT = os.path.join(HESTIA, 'ssl', 'certificate.crt')
STATE = '/var/lib/hestia-security/panel-ssl.json'
RENEW_DAYS = 30            # a new certificate when the one in place has fewer days left
WAIT_DNS = 20              # seconds for Cloudflare's name servers to answer with the new record
UA = 'hestia-panel-ssl/1'


def _b64(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _int64(n):
    return _b64(n.to_bytes((n.bit_length() + 7) // 8, 'big'))


def names():
    """The host name, then the security dashboard's own address when it is on."""
    # the name the server was given (hostname -f): getfqdn() goes by /etc/hosts, where a line such
    # as '127.0.0.1 localhost <hostname>' makes it answer 'localhost'
    host = socket.gethostname()
    if '.' not in host:
        host = socket.getfqdn()
    out = [host]
    conf = os.path.join(HESTIA, 'conf', 'security-dashboard.conf')
    try:
        text = open(conf, encoding='utf-8').read()
        if "ON='yes'" in text:
            m = re.search(r"^DOMAIN='([^']+)'", text, re.M)
            if m and m.group(1) not in out:
                out.append(m.group(1))
    except OSError:
        pass
    return out


def installed():
    """What the panel's certificate in place holds: names, issuer, days left."""
    try:
        c = x509.load_pem_x509_certificate(open(PANEL_CRT, 'rb').read())
    except (OSError, ValueError):
        return {'NAMES': [], 'ISSUER': '', 'DAYS_LEFT': -1, 'NOT_AFTER': ''}
    try:
        sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    cn = [a.value for a in c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    issuer = ', '.join(a.value for a in c.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)) or c.issuer.rfc4514_string()
    # cryptography 42 and later: not_valid_after_utc (the naive one warns, and goes away later)
    end = c.not_valid_after_utc.replace(tzinfo=None) if hasattr(c, 'not_valid_after_utc') else c.not_valid_after
    left = (end - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).total_seconds() / 86400
    return {'NAMES': sorted(set(sans or cn)), 'ISSUER': issuer, 'DAYS_LEFT': int(left),
            'NOT_AFTER': end.strftime('%Y-%m-%d %H:%M UTC')}


def due(want=None):
    """Why a new certificate is wanted, or '' when the one in place will do."""
    want = want or names()
    have = installed()
    missing = [n for n in want if n not in have['NAMES']]
    if missing:
        return 'it does not hold %s' % ', '.join(missing)
    if have['DAYS_LEFT'] < RENEW_DAYS:
        return 'it ends in %d days' % have['DAYS_LEFT'] if have['DAYS_LEFT'] >= 0 else 'it has ended'
    return ''


class Acme:
    def __init__(self, user=None):
        # the panel's admin: ROOT_USER in hestia.conf (named at install, not always 'admin')
        if user is None:
            try:
                m = re.search(r"^ROOT_USER='([^']+)'", open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8').read(), re.M)
            except OSError:
                m = None
            user = m.group(1) if m else 'admin'
        d = os.path.join(HESTIA, 'data', 'users', user, 'ssl')
        conf = dict(re.findall(r"^(\w+)='([^']*)'", open(os.path.join(d, 'le.conf'), encoding='utf-8').read(), re.M))
        if not conf.get('KID'):
            raise Fail(sec.E_NOTEXIST, "no Let's Encrypt account of %s yet: give any website of %s a Let's Encrypt certificate first" % (user, user))
        self.kid = conf['KID']
        self.key = serialization.load_pem_private_key(open(os.path.join(d, 'user.key'), 'rb').read(), None)
        pub = self.key.public_key().public_numbers()
        jwk = {'e': _int64(pub.e), 'kty': 'RSA', 'n': _int64(pub.n)}
        self.thumb = _b64(hashlib.sha256(json.dumps(jwk, sort_keys=True, separators=(',', ':')).encode()).digest())
        self.nonce = None
        self.dir = self._req(DIRECTORY)[0]

    def _req(self, url, body=None):
        r = urllib.request.Request(url, data=body, headers={'User-Agent': UA, **({'Content-Type': 'application/jose+json'} if body else {})})
        try:
            with urllib.request.urlopen(r, timeout=30) as a:
                text, head = a.read(), a.headers
        except urllib.error.HTTPError as e:
            text, head = e.read(), e.headers
            self.nonce = head.get('Replay-Nonce') or self.nonce
            try:
                err = json.loads(text)
            except ValueError:
                err = {'detail': text[:200].decode('utf-8', 'replace')}
            if err.get('type', '').endswith(':badNonce'):
                raise _BadNonce()
            raise Fail(sec.E_CONNECT, "Let's Encrypt: %s" % err.get('detail', e.code))
        self.nonce = head.get('Replay-Nonce') or self.nonce
        ctype = head.get('Content-Type', '')
        return (json.loads(text) if 'json' in ctype else text.decode()), head

    def post(self, url, payload):
        """A signed request; payload None is POST-as-GET."""
        for _ in range(3):
            if not self.nonce:
                self._req(self.dir['newNonce'])
            protected = _b64(json.dumps({'alg': 'RS256', 'kid': self.kid, 'nonce': self.nonce, 'url': url}))
            body = '' if payload is None else _b64(json.dumps(payload))
            sig = self.key.sign(('%s.%s' % (protected, body)).encode(), padding.PKCS1v15(), hashes.SHA256())
            self.nonce = None
            try:
                return self._req(url, json.dumps({'protected': protected, 'payload': body, 'signature': _b64(sig)}).encode())
            except _BadNonce:
                continue
        raise Fail(sec.E_CONNECT, "Let's Encrypt kept refusing the request (bad nonce)")

    def poll(self, url, until=('valid',), fail=('invalid',), wait=90):
        end = time.time() + wait
        while True:
            obj = self.post(url, None)[0]
            if obj.get('status') in until:
                return obj
            if obj.get('status') in fail or time.time() > end:
                return obj
            time.sleep(3)


class _BadNonce(Exception):
    pass


def _zone(token, name):
    parts = name.split('.')
    for i in range(len(parts) - 1):
        z = cf.api_all(token, '/zones', {'name': '.'.join(parts[i:])})
        if z:
            return z[0]['id']
    raise Fail(sec.E_NOTEXIST, 'no Cloudflare zone of %s is reachable with the server\'s Cloudflare token' % name)


def issue(want=None):
    """A certificate for WANT (the host name and the dashboard's address), put in place."""
    want = want or names()
    token = cf.token()[0]
    zones = {n: _zone(token, n) for n in want}
    acme = Acme()
    order, head = acme.post(acme.dir['newOrder'], {'identifiers': [{'type': 'dns', 'value': n} for n in want]})
    order_url = head.get('Location')
    records = []
    try:
        pending = []
        for url in order['authorizations']:
            authz = acme.post(url, None)[0]
            if authz.get('status') == 'valid':
                continue
            ch = next((c for c in authz['challenges'] if c['type'] == 'dns-01'), None)
            if not ch:
                raise Fail(sec.E_INVALID, "Let's Encrypt offered no DNS check for %s" % authz['identifier']['value'])
            name = authz['identifier']['value']
            value = _b64(hashlib.sha256(('%s.%s' % (ch['token'], acme.thumb)).encode()).digest())
            zid = zones[name]
            rec = cf.api(token, 'POST', '/zones/%s/dns_records' % zid,
                         body={'type': 'TXT', 'name': '_acme-challenge.' + name, 'content': value, 'ttl': 60,
                               'comment': 'Let\'s Encrypt check for the panel certificate (removed after)'})
            records.append((zid, rec['result']['id']))
            pending.append((url, ch['url'], name))
        if pending:
            time.sleep(WAIT_DNS)
        for url, ch_url, name in pending:
            acme.post(ch_url, {})
        for url, ch_url, name in pending:
            authz = acme.poll(url)
            if authz.get('status') != 'valid':
                why = next((c.get('error', {}).get('detail') for c in authz.get('challenges', []) if c.get('error')), '') or authz.get('status')
                raise Fail(sec.E_INVALID, "Let's Encrypt could not check %s: %s" % (name, why))
    finally:
        for zid, rid in records:
            try:
                cf.api(token, 'DELETE', '/zones/%s/dns_records/%s' % (zid, rid))
            except Exception:
                pass
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, want[0])]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in want]), critical=False)
           .sign(key, hashes.SHA256()))
    acme.post(order['finalize'], {'csr': _b64(csr.public_bytes(serialization.Encoding.DER))})
    order = acme.poll(order_url, until=('valid',), fail=('invalid',))
    if order.get('status') != 'valid':
        raise Fail(sec.E_INVALID, "Let's Encrypt did not finish the certificate (%s)" % order.get('status'))
    chain = acme.post(order['certificate'], None)[0]
    install(chain, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()).decode())
    have = installed()
    _remember({'TS': int(time.time()), 'RESULT': 'issued', 'NAMES': want, 'NOT_AFTER': have['NOT_AFTER']})
    return have


def install(chain, key):
    """Put the certificate (with its chain) and key in place with HestiaCP's own command, which
    restarts the panel and mail so they take it."""
    x509.load_pem_x509_certificate(chain.encode())
    with tempfile.TemporaryDirectory(prefix='panel-ssl.') as d:
        os.chmod(d, 0o700)
        for name, text in (('certificate.crt', chain), ('certificate.key', key)):
            with open(os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
                f.write(text)
        done = subprocess.run([os.path.join(HESTIA, 'bin', 'v-change-sys-hestia-ssl'), d], capture_output=True, text=True, timeout=180)
        if done.returncode != 0:
            raise Fail(sec.E_INVALID, 'v-change-sys-hestia-ssl: %s' % (done.stdout + done.stderr).strip()[:300])


def _remember(state):
    os.makedirs(os.path.dirname(STATE), mode=0o700, exist_ok=True)
    with open(STATE, 'w') as f:
        json.dump(state, f)


def renew(force=False):
    """A new certificate when the one in place lacks a name or ends within RENEW_DAYS days.
    Returns (what was done, the certificate in place)."""
    want = names()
    why = 'asked for' if force else due(want)
    if not why:
        return '', installed()
    try:
        return why, issue(want)
    except Exception as e:
        _remember({'TS': int(time.time()), 'RESULT': 'failed', 'WHY': why, 'ERROR': str(e)[:300]})
        raise
