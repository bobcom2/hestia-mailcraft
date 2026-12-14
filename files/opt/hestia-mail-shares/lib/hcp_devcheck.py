"""Device certificates at sign-in (v-change-sys-device-check): an enrolled device proves it is the
device by its sign-in certificate, which the device management put in its own certificate store
with a key that can't be exported (the PC's security chip when it has one).

Cloudflare ends the encrypted connection of the panel's addresses, so a browser's certificate never
reaches this server there. The check has an address of its own that points straight at this server
(DNS only): a web domain on the hestia-devicecheck template. Its nginx asks the browser for a
certificate from the device management's authority and, at /attest, passes what it found to the
footprint service with a secret only it knows. The login page asks that address once, with the
sign-in's one-time challenge; the login then looks the challenge up (take()).

What the sign-in certificates are, and which device each belongs to, is in the device management
(hcp_mdm_windows: signin_certs)."""
import os
import re
import secrets
import time

import hcp_security as sec

HESTIA = sec.HESTIA
CONF = os.path.join(HESTIA, 'conf', 'device-check.conf')
NGINX = os.path.join(HESTIA, 'conf', 'device-check.nginx')
CA = os.path.join(HESTIA, 'conf', 'device-check-ca.crt')
PANEL = os.path.join(HESTIA, 'data', 'device-check.panel')
TPL = 'hestia-devicecheck'
PROOF_SECONDS = 600

NGINX_TEXT = '''# Written by v-change-sys-device-check: the device check at sign-in. A browser is asked for a
# certificate from the device management's authority; nothing else is served here.
ssl_verify_client      optional;
ssl_client_certificate %(ca)s;
ssl_verify_depth       1;
# what goes wrong before a request reaches the check (a certificate refused, a handshake that ends)
error_log /var/log/nginx/device-check.error.log info;
add_header X-Robots-Tag "noindex, nofollow" always;
add_header Cache-Control "no-store" always;

if ($host != "%(domain)s") { return 404; }

location = /attest {
	access_log off;
	limit_except GET { deny all; }
	proxy_pass http://127.0.0.1:%(port)s/devicecheck$is_args$args;
	proxy_set_header X-Real-IP      $remote_addr;
	proxy_set_header X-Hcp-Dc-Key   "%(secret)s";
	proxy_set_header X-Hcp-Dc-Verify $ssl_client_verify;
	proxy_set_header X-Hcp-Dc-Serial $ssl_client_serial;
	proxy_set_header X-Hcp-Dc-Fp    $ssl_client_fingerprint;
}
location / { return 404; }
'''


def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='([^'\n]*)'$", f.read(), re.M))
    except OSError:
        return {}


def _write(path, text, mode=0o600):
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def secret_ok(value):
    s = conf().get('SECRET', '')
    return bool(s) and bool(value) and secrets.compare_digest(s, value)


def _authority():
    """The device management's authority certificate (public), copied where nginx reads it."""
    import hcp_mdm_windows as win
    if not os.path.exists(win.CA_CRT):
        raise sec.Fail(sec.E_NOTEXIST, 'Windows device management is not set up, so there is no authority for sign-in certificates')
    with open(win.CA_CRT, encoding='utf-8') as f:
        _write(CA, f.read(), 0o644)


def write_nginx(c=None):
    import hcp_footprint as fp
    c = c or conf()
    _authority()
    _write(NGINX, NGINX_TEXT % {'ca': CA, 'domain': c['DOMAIN'], 'port': int(fp.conf().get('PORT') or 8792),
                                'secret': c['SECRET']})


def on(domain):
    """The device check at DOMAIN: its web domain (the administrator's), template and nginx file."""
    import hcp_secdash as sd
    domain = (domain or '').strip().lower()
    if not re.fullmatch(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', domain):
        raise sec.Fail(sec.E_INVALID, 'give the whole address, such as device.example.com')
    for ext in ('.tpl', '.stpl'):
        if not os.path.exists(os.path.join(HESTIA, 'data', 'templates', 'web', 'nginx', TPL + ext)):
            raise sec.Fail(sec.E_NOTEXIST, 'the nginx template %s is not installed (run reapply.py)' % TPL)
    if domain == os.uname().nodename.lower() or domain == sd.front_conf().get('DOMAIN'):
        raise sec.Fail(sec.E_INVALID, '%s is already the panel or the dashboard: the check needs an address of its own' % domain)
    hv = lambda name, *args: sec._run([os.path.join(HESTIA, 'bin', name)] + list(args), 300)
    admin = sd._hestia('ROOT_USER') or 'admin'
    owner, proxy, main = sd._owner(domain)
    c = conf()
    if owner and (owner != admin or main != domain or proxy not in (TPL, '')):
        raise sec.Fail(sec.E_INVALID, '%s is already a website of this server (user %s): pick a name that is not in use' % (domain, owner))
    notes = ''
    if not owner:
        notes += sd._room(admin, hv)
        code, out, err = hv('v-add-web-domain', admin, domain)
        parent = sd._parent_owner(domain)
        made_by = admin
        if code != 0 and parent and parent != admin:
            # HestiaCP lets only the user who has the parent domain add a name under it: made there, moved
            code, out, err = hv('v-add-web-domain', parent, domain)
            made_by = parent
        if code != 0:
            raise sec.Fail(sec.E_INVALID, 'the web domain could not be made: ' + (out + err).strip()[:300])
        # no www. name: the certificate is for this one name only
        hv('v-delete-web-domain-alias', made_by, domain, 'www.' + domain, 'no')
        if made_by != admin:
            code, out, err = hv('v-change-domain-owner', domain, admin)
            if sd._owner(domain)[0] != admin:
                raise sec.Fail(sec.E_INVALID, 'the web domain was made for %s but could not be moved to %s: %s'
                               % (made_by, admin, (out + err).strip()[-200:]))
    c.update(ON='yes', DOMAIN=domain, SECRET=c.get('SECRET') or secrets.token_urlsafe(32))
    _write(CONF, ''.join("%s='%s'\n" % (k, c[k]) for k in ('ON', 'DOMAIN', 'SECRET')))
    write_nginx(c)
    code, out, err = hv('v-change-web-domain-proxy-tpl', admin, domain, TPL, '', 'yes')
    if code != 0:
        raise sec.Fail(sec.E_INVALID, 'the web domain could not be put on the %s template: %s' % (TPL, (out + err).strip()[:300]))
    _write(PANEL, "DOMAIN='%s'\n" % domain, 0o644)
    ssl = "SSL='yes'" in next((l for l in open(os.path.join(HESTIA, 'data', 'users', admin, 'web.conf'), encoding='utf-8')
                                if "DOMAIN='%s'" % domain in l), '')
    if not ssl:
        code, out, err = hv('v-add-letsencrypt-domain', admin, domain)
        ssl = code == 0
        if not ssl:
            notes += ' No certificate yet (%s): the address must point straight at this server (DNS only, not through Cloudflare\'s proxy).' % (
                (out + err).strip()[-160:] or 'no reason given')
    hv('v-restart-proxy')
    return 'The device check is at https://%s/attest.%s' % (domain, notes)


def off():
    c = conf()
    for path in (PANEL, NGINX):
        try:
            os.remove(path)
        except OSError:
            pass
    if c:
        c['ON'] = 'no'
        _write(CONF, ''.join("%s='%s'\n" % (k, c.get(k, '')) for k in ('ON', 'DOMAIN', 'SECRET')))
    sec._run([os.path.join(HESTIA, 'bin', 'v-restart-proxy')], 120)
    return 'The device check is off: sign-ins no longer look for a device certificate. Its web domain (%s) stays; delete it in the panel if you like.' % (
        c.get('DOMAIN') or 'none')


# ------------------------------------------------------------------ the proofs

def _db():
    import hcp_footprint as fp
    db = fp.connect()
    db.execute('CREATE TABLE IF NOT EXISTS device_proofs (challenge TEXT PRIMARY KEY, mdm TEXT, user TEXT, serial TEXT, '
               'ip TEXT, ts INTEGER, used INTEGER DEFAULT 0)')
    return db


def record(challenge, verify, serial, fingerprint, ip):
    """What nginx found on a request to /attest: a proof for CHALLENGE when the browser showed a
    sign-in certificate of an enrolled device. Returns the device id, or ''."""
    import sys
    import hcp_mdm_windows as win
    # one line in the service's journal per visit: what the browser showed (no challenge, no secret)
    print('device check from %s: certificate %s%s' % ((ip or '?')[:64], (verify or 'NONE')[:40],
                                                    ' serial %s' % serial[:40] if serial else ''), file=sys.stderr, flush=True)
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', challenge or '') or verify != 'SUCCESS':
        return ''
    try:
        # a watched device's certificate (revoked ones too): seen again
        import hcp_mdm_watch
        hcp_mdm_watch.by_cert(serial, fingerprint, ip)
    except Exception:
        pass
    found = win.signin_lookup(serial, fingerprint)
    if not found:
        print('device check: certificate not one in use', file=sys.stderr, flush=True)
        return ''
    now = int(time.time())
    db = _db()
    with db:
        db.execute('DELETE FROM device_proofs WHERE ts < ?', (now - 86400,))
        db.execute('INSERT OR IGNORE INTO device_proofs (challenge, mdm, user, serial, ip, ts) VALUES (?,?,?,?,?,?)',
                   (challenge, found['mdm'], found['user'], serial, (ip or '')[:64], now))
    return found['mdm']


def take(challenge):
    """The proof of CHALLENGE (used once, fresh): {mdm, user, serial, ip}, or None."""
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', challenge or ''):
        return None
    db = _db()
    with db:
        r = db.execute('SELECT mdm, user, serial, ip, ts, used FROM device_proofs WHERE challenge = ?', (challenge,)).fetchone()
        if not r or r[5] or r[4] < time.time() - PROOF_SECONDS:
            return None
        db.execute('UPDATE device_proofs SET used = 1 WHERE challenge = ?', (challenge,))
    return {'mdm': r[0], 'user': r[1], 'serial': r[2], 'ip': r[3]}


def device_reasons(mdm_id, user):
    """Why the enrolled device MDM_ID may not stand in for the second factor of USER ([] when it may)."""
    import hcp_mdm as mdm
    db = mdm.connect()
    r = db.execute('SELECT user, name, state, compliance, compromised FROM devices WHERE id = ?', (mdm_id,)).fetchone()
    if not r:
        return ['the device of this certificate is no longer enrolled']
    out = []
    if r[0] != user:
        out.append('the device certificate belongs to another account (%s)' % r[0])
    if r[2] != 'active':
        out.append('the device %s is marked %s' % (r[1] or mdm_id, r[2]))
    if r[4] == 'yes':
        out.append('the device %s is marked compromised' % (r[1] or mdm_id))
    if r[3] == 'failing':
        out.append('the device %s fails the device rules' % (r[1] or mdm_id))
    return out


def device_name(mdm_id):
    import hcp_mdm as mdm
    r = mdm.connect().execute('SELECT name FROM devices WHERE id = ?', (mdm_id,)).fetchone()
    return (r[0] if r and r[0] else mdm_id)
