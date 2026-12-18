"""The directory's sign-in service (Phase 2): Keycloak in a container of its own, signing people in
with their mailbox address and password, reading them from the domain controller.

  container   SIGNIN_CONTAINER (id): Ubuntu 26.04, Java 21 from Ubuntu, Keycloak KEYCLOAK_VERSION
              (checked against KEYCLOAK_SHA256 before it is unpacked) and PostgreSQL for Keycloak's
              own data, on a network of its own that only this server reaches. nginx on this server
              is its only door, at SIGNIN_NAME.MAIN_DOMAIN.
  realm       one, named after WINDOWS_NAME: people come from OU=Organizations on the domain
              controller (read with the account hcp-id, which may reset passwords there and do
              nothing else); one Keycloak organization per mail domain, as in the directory.
  admin       Keycloak's own administrator, hcp-admin, whose password is in signin-admin.key
              (0600, root; never printed). The kit speaks to Keycloak's admin interface with it.

Settings live in directory.conf beside the directory's (SIGNIN_*). Nothing here changes how mail
checks passwords: that is a later stage of its own.
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_directory as d

HESTIA = d.HESTIA
ADMIN_KEY = os.path.join(HESTIA, 'conf', 'signin-admin.key')
ID_KEY = os.path.join(HESTIA, 'conf', 'signin-ldap.key')      # hcp-id's password on the domain controller
KEYCLOAK_VERSION = '26.8.3'
# from the release's own page (GitHub's digest of keycloak-26.8.3.tar.gz, published 15 Dec 2026)
KEYCLOAK_SHA256 = '93c1f35fe34d210332c54f16ce7feb6e01b4da456baa5d6700d18125b98e2641'
KEYCLOAK_URL = 'https://github.com/keycloak/keycloak/releases/download/%s/keycloak-%s.tar.gz' % (KEYCLOAK_VERSION, KEYCLOAK_VERSION)
PORT = 8080
SITES_API_PORT = 8797      # hcp_sites_api, on 127.0.0.1
ADMIN_USER = 'hcp-admin'
LDAP_ACCOUNT = 'hcp-id'
PROVIDER = 'hcp-directory'              # the LDAP provider's name in the realm
RESET_PASSWORD = '00299570-246d-11d0-a768-00aa006e0529'   # the "Reset Password" right
USER_CLASS = 'bf967aba-0de6-11d0-a285-00aa003049e2'       # objects of class user


class Admin:
    """Keycloak's admin interface, as hcp-admin. BASE is http://ADDRESS:8080 (the private network)."""

    def __init__(self, base, password, user=ADMIN_USER, timeout=30):
        self.base, self.user, self.password, self.timeout = base.rstrip('/'), user, password, timeout
        self.token, self.until = None, 0

    def _login(self):
        body = urllib.parse.urlencode({'grant_type': 'password', 'client_id': 'admin-cli',
                                       'username': self.user, 'password': self.password}).encode()
        with urllib.request.urlopen(urllib.request.Request(self.base + '/realms/master/protocol/openid-connect/token', body),
                                    timeout=self.timeout) as r:
            got = json.load(r)
        self.token, self.until = got['access_token'], time.time() + int(got.get('expires_in', 60)) - 10

    def call(self, method, path, data=None, ok=(200, 201, 204)):
        if not self.token or time.time() > self.until:
            self._login()
        body = None if data is None else json.dumps(data).encode()
        req = urllib.request.Request(self.base + '/admin' + path, body, method=method,
                                     headers={'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw, status, where = r.read(), r.status, r.headers.get('Location', '')
        except urllib.error.HTTPError as e:
            if e.code in ok:
                return None
            raise d.Fail(15,
                         'Keycloak: %s %s answered %s %s' % (method, path, e.code, e.read()[:300].decode('utf-8', 'replace')))
        if status not in ok:
            raise d.Fail(15, 'Keycloak: %s %s answered %s' % (method, path, status))
        if where:
            return {'id': where.rstrip('/').rsplit('/', 1)[-1]}
        return json.loads(raw) if raw else None

    def get(self, path):
        return self.call('GET', path)

    def find(self, path, **query):
        return self.get(path + '?' + urllib.parse.urlencode(query)) or []


def realm_name(conf):
    return (conf.get('WINDOWS_NAME') or 'corp').lower()


def ensure_realm(kc, conf):
    """The realm with brute-force protection, organizations on, sign-in by email address."""
    name = realm_name(conf)
    want = {'realm': name, 'enabled': True, 'displayName': conf.get('SIGNIN_TITLE') or name,
            'loginWithEmailAllowed': True, 'duplicateEmailsAllowed': False, 'registrationAllowed': False,
            'resetPasswordAllowed': False, 'editUsernameAllowed': False, 'organizationsEnabled': True,
            'bruteForceProtected': True, 'permanentLockout': False, 'failureFactor': 10,
            'waitIncrementSeconds': 60, 'maxFailureWaitSeconds': 900, 'maxDeltaTimeSeconds': 43200,
            'eventsEnabled': True, 'eventsExpiration': 30 * 86400, 'adminEventsEnabled': True,
            'adminEventsDetailsEnabled': False, 'sslRequired': 'external',
            # the sign-in page in BezearOps' look, when the theme is in the container (put_theme)
            'loginTheme': THEME if conf.get('_THEME') != 'no' else ''}
    made = not any(r['realm'] == name for r in kc.get('/realms'))
    kc.call('POST' if made else 'PUT', '/realms' if made else '/realms/' + name, want)
    optional_names(kc, name)
    return name, made


def optional_names(kc, realm):
    """First and last name optional: many mailboxes have no name, and Keycloak would otherwise stop
    each of those people at a form asking for one before letting them through."""
    prof = kc.get('/realms/%s/users/profile' % realm) or {}
    changed = False
    for a in prof.get('attributes', []):
        if a.get('name') in ('firstName', 'lastName') and a.get('required'):
            a.pop('required')
            changed = True
    if changed:
        kc.call('PUT', '/realms/%s/users/profile' % realm, prof)
    return changed


def ldap_config(conf, ca_ready=True):
    base = d.base_dn(conf)
    host = conf.get('DC_HOST') or ''
    return {
        'enabled': ['true'], 'vendor': ['ad'], 'priority': ['0'],
        'connectionUrl': ['ldaps://%s' % host], 'useTruststoreSpi': ['always'] if ca_ready else ['never'],
        'bindDn': ['CN=%s,CN=Users,%s' % (LDAP_ACCOUNT, base)], 'authType': ['simple'],
        'usersDn': ['OU=Organizations,%s' % base], 'searchScope': ['2'],
        'usernameLDAPAttribute': ['userPrincipalName'], 'rdnLDAPAttribute': ['cn'], 'uuidLDAPAttribute': ['objectGUID'],
        'userObjectClasses': ['person, organizationalPerson, user'],
        # people the sync made only, and not those it turned off
        'customUserSearchFilter': ['(&(adminDescription=hcp-directory:person:*)'
                                   '(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'],
        # writable for passwords only: every attribute mapper is read-only (below)
        'editMode': ['WRITABLE'], 'syncRegistrations': ['false'], 'importEnabled': ['true'],
        'pagination': ['true'], 'connectionPooling': ['true'], 'trustEmail': ['true'],
        'validatePasswordPolicy': ['false'], 'allowKerberosAuthentication': ['false'],
        'fullSyncPeriod': ['86400'], 'changedSyncPeriod': ['300'], 'cachePolicy': ['DEFAULT'],
        # a person gone from the directory (or turned off there) is dropped from Keycloak at the next sync
        'removeInvalidUsersEnabled': ['true'],
    }


def ensure_ldap(kc, conf, bind_password):
    """The realm's people come from the directory. Returns the provider's id."""
    name = realm_name(conf)
    rid = kc.get('/realms/' + name)['id']
    cfg = ldap_config(conf)
    cfg['bindCredential'] = [bind_password]
    have = [c for c in kc.find('/realms/%s/components' % name, type='org.keycloak.storage.UserStorageProvider')
            if c.get('name') == PROVIDER]
    rep = {'name': PROVIDER, 'providerId': 'ldap', 'providerType': 'org.keycloak.storage.UserStorageProvider',
           'parentId': rid, 'config': cfg}
    if have:
        pid = have[0]['id']
        kc.call('PUT', '/realms/%s/components/%s' % (name, pid), dict(rep, id=pid))
    else:
        pid = kc.call('POST', '/realms/%s/components' % name, rep)['id']
    # every mapper Keycloak made for the provider reads only: only the password is ever written back.
    # The "MSAD account controls" mapper goes: it rewrites userAccountControl on a password change,
    # which hcp-id may not do (turning a person on or off is the sync's alone); people the sync
    # turned off are kept out by the search filter instead.
    for m in kc.find('/realms/%s/components' % name, parent=pid, type='org.keycloak.storage.ldap.mappers.LDAPStorageMapper'):
        if m.get('providerId') == 'msad-user-account-control-mapper':
            kc.call('DELETE', '/realms/%s/components/%s' % (name, m['id']), ok=(204, 404))
            continue
        c = m.get('config') or {}
        if 'read.only' in c and c['read.only'] != ['true']:
            c['read.only'] = ['true']
            kc.call('PUT', '/realms/%s/components/%s' % (name, m['id']), m)
    return pid


def sync_people(kc, conf, pid, full=False):
    name = realm_name(conf)
    action = 'triggerFullSync' if full else 'triggerChangedUsersSync'
    return kc.call('POST', '/realms/%s/user-storage/%s/sync?action=%s' % (name, pid, action)) or {}


def drop_gone(kc, conf):
    """People whose entry left the directory (removed, or turned off and so outside the search
    filter) are dropped from Keycloak: its cache is emptied, then everyone is looked up once, which
    makes Keycloak ask the directory about each (removeInvalidUsersEnabled). Returns how many went."""
    name = realm_name(conf)
    before = int(kc.get('/realms/%s/users/count' % name) or 0)
    kc.call('POST', '/realms/%s/clear-user-cache' % name)
    first = 0
    while True:
        page = kc.find('/realms/%s/users' % name, first=first, max=200, briefRepresentation='false')
        if not page:
            break
        first += len(page)
    return max(0, before - int(kc.get('/realms/%s/users/count' % name) or 0))


def ensure_organizations(kc, conf, domains):
    """One Keycloak organization per mail domain (DOMAINS: {domain: [mailbox address, ...]}), its
    members the people whose address is in it. Organizations the kit made for domains no longer
    there are left alone (the directory's grace decides); returns (made, members added)."""
    name = realm_name(conf)
    have = {o['alias']: o for o in kc.find('/realms/%s/organizations' % name, max=1000)}
    made = added = 0
    for dom, people in sorted(domains.items()):
        alias = dom.lower()
        if alias not in have:
            kc.call('POST', '/realms/%s/organizations' % name,
                    {'name': alias, 'alias': alias, 'enabled': True, 'domains': [{'name': alias, 'verified': True}],
                     'attributes': {'hcp-directory': ['org']}})
            have[alias] = kc.find('/realms/%s/organizations' % name, search=alias, exact='true')[0]
            made += 1
        oid = have[alias]['id']
        members = {m.get('username', '').lower() for m in kc.find('/realms/%s/organizations/%s/members' % (name, oid), max=10000)}
        for who in sorted(people):
            if who.lower() in members:
                continue
            u = kc.find('/realms/%s/users' % name, username=who.lower(), exact='true')
            if u:
                kc.call('POST', '/realms/%s/organizations/%s/members' % (name, oid), u[0]['id'], ok=(201, 204, 409))
                added += 1
    return made, added


def read_secret(path):
    with open(path, encoding='utf-8') as f:
        return f.read().strip()


# --- what the kit keeps in step --------------------------------------------------------------------

CARRIED_LABEL = 'Authenticator app (from mail)'
EVENT_KINDS = {'LOGIN': 'signin', 'LOGIN_ERROR': 'signin_failed', 'CODE_TO_TOKEN_ERROR': 'signin_failed',
               'UPDATE_PASSWORD': 'action', 'UPDATE_CREDENTIAL': 'action', 'UPDATE_TOTP': 'mfa',
               'REMOVE_TOTP': 'mfa', 'REMOVE_CREDENTIAL': 'mfa', 'LOGOUT': 'action'}


def everyone(kc, conf):
    """Every person in the realm: [{'id', 'username'}] (a page at a time)."""
    name = realm_name(conf)
    out, first = [], 0
    while True:
        page = kc.find('/realms/%s/users' % name, first=first, max=200, briefRepresentation='true')
        if not page:
            return out
        out += [{'id': u['id'], 'username': (u.get('username') or '').lower()} for u in page]
        first += len(page)


def people_by_domain(people):
    out = {}
    for p in people:
        if '@' in p['username']:
            out.setdefault(p['username'].split('@', 1)[1], []).append(p['username'])
    return out


def _table(db):
    db.execute('CREATE TABLE IF NOT EXISTS signin_carried (mailbox TEXT PRIMARY KEY, fp TEXT NOT NULL, credential TEXT NOT NULL, at INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS signin_marks (name TEXT PRIMARY KEY, value TEXT)')


def _psql(container, sql_file_text, inside):
    """SQL run by PostgreSQL's own user in the container, from a file (never on a command line)."""
    inside(container, 'umask 077; cat > /tmp/.q', input=sql_file_text)
    inside(container, 'chown postgres /tmp/.q; runuser -u postgres -- psql -q -d keycloak -v ON_ERROR_STOP=1 -f /tmp/.q; '
                      'r=$?; shred -u /tmp/.q; exit $r')


def carry_over(kc, conf, db, container, inside, secrets_of):
    """Authenticators people set up in step B, given to Keycloak as their own: one carried over
    when it is new or was set up again, taken away when it was removed in step B. SECRETS_OF():
    {mailbox: raw secret} of the authenticators that are on. Returns (given, taken)."""
    import base64
    import hashlib
    import json
    import uuid
    _table(db)
    name = realm_name(conf)
    have = secrets_of()
    users = {p['username']: p['id'] for p in everyone(kc, conf)}
    given = taken = 0
    for mailbox, (fp, cred) in {r[0]: (r[1], r[2]) for r in db.execute('SELECT mailbox, fp, credential FROM signin_carried')}.items():
        secret = have.get(mailbox)
        if secret is not None and hashlib.sha256(secret).hexdigest() == fp and mailbox in users:
            continue
        if mailbox in users:
            kc.call('DELETE', '/realms/%s/users/%s/credentials/%s' % (name, users[mailbox], cred), ok=(204, 404))
        db.execute('DELETE FROM signin_carried WHERE mailbox = ?', (mailbox,))
        taken += 1
    carried = {r[0] for r in db.execute('SELECT mailbox FROM signin_carried')}
    rows = []
    for mailbox, secret in sorted(have.items()):
        if mailbox in carried or mailbox not in users:
            continue
        # one the person set up in Keycloak themselves stays theirs: nothing is added beside it
        if any(c.get('type') == 'otp' for c in kc.get('/realms/%s/users/%s/credentials' % (name, users[mailbox])) or []):
            continue
        cid = str(uuid.uuid4())
        rows.append({'id': cid, 'uid': users[mailbox], 'now': int(time.time() * 1000), 'label': CARRIED_LABEL,
                     'secret': json.dumps({'value': base64.b32encode(secret).decode().rstrip('=')}),
                     'data': json.dumps({'subType': 'totp', 'digits': 6, 'counter': 0, 'period': 30,
                                         'algorithm': 'HmacSHA1', 'secretEncoding': 'BASE32'})})
        db.execute('INSERT OR REPLACE INTO signin_carried (mailbox, fp, credential, at) VALUES (?, ?, ?, ?)',
                   (mailbox, hashlib.sha256(secret).hexdigest(), cid, int(time.time())))
    if rows:
        sql = ''.join(
            "INSERT INTO credential (id, type, user_id, created_date, user_label, secret_data, credential_data, priority, version) "
            "VALUES ('%s', 'otp', '%s', %d, '%s', $s$%s$s$, $d$%s$d$, 20, 0);\n"
            % (r['id'], r['uid'], r['now'], r['label'], r['secret'], r['data']) for r in rows)
        _psql(container, sql, inside)
        kc.call('POST', '/realms/%s/clear-user-cache' % name)
        given = len(rows)
    db.commit()
    return given, taken


def events(kc, conf, db, add):
    """Keycloak's sign-in events since the last look, into the event log: ADD(ts, kind, mailbox, ip,
    agent, detail). Returns how many."""
    import datetime
    _table(db)
    name = realm_name(conf)
    row = db.execute("SELECT value FROM signin_marks WHERE name = 'events'").fetchone()
    since = int(row[0]) if row else int(time.time() * 1000) - 3600 * 1000
    day = datetime.datetime.fromtimestamp(since / 1000, datetime.timezone.utc).strftime('%Y-%m-%d')
    got, first, newest = 0, 0, since
    while True:
        page = kc.find('/realms/%s/events' % name, dateFrom=day, first=first, max=200, direction='asc')
        if not page:
            break
        first += len(page)
        for e in page:
            t = int(e.get('time') or 0)
            kind = EVENT_KINDS.get(e.get('type'))
            if t <= since or not kind:
                newest = max(newest, t)
                continue
            detail = e.get('details') or {}
            who = (detail.get('username') or '').lower()
            add(t // 1000, kind, who, e.get('ipAddress') or '', 'Sign-in service (%s)' % (e.get('clientId') or ''),
                '%s%s' % (e.get('type', '').lower().replace('_', ' '), (': ' + e['error'].replace('_', ' ')) if e.get('error') else ''))
            got += 1
            newest = max(newest, t)
        if len(page) < 200:
            break
    db.execute("INSERT OR REPLACE INTO signin_marks (name, value) VALUES ('events', ?)", (str(newest),))
    db.commit()
    return got


def end_sessions(kc, conf, mailbox):
    """Every Keycloak session of MAILBOX's person ended (a hold, "Not me", a suspension). True if
    there was such a person."""
    name = realm_name(conf)
    u = kc.find('/realms/%s/users' % name, username=mailbox.lower(), exact='true')
    if not u:
        return False
    kc.call('POST', '/realms/%s/users/%s/logout' % (name, u[0]['id']))
    return True


# --- its public address (v-setup-signin site) -------------------------------------------------------

NGINX_RULES = '/usr/local/hestia/conf/signin.nginx'
THEME = 'hestia'
THEME_SOURCE = '/opt/hestia-mail-shares/templates/keycloak/hestia'
TEMPLATE = 'hestia-signin'


def nginx_rules(conf, address, domain):
    """What nginx lets through to the sign-in service: the realm's own pages and Keycloak's shared
    files, nothing else (no administration console, no master realm, no health or metrics)."""
    import ipaddress
    ipaddress.ip_address(address)
    realm = realm_name(conf)
    up = 'http://%s:%d' % (address, PORT)
    proxy = ('\t\tproxy_pass %s;\n'
             '\t\tproxy_set_header Host $host;\n'
             '\t\tproxy_set_header X-Forwarded-For $remote_addr;\n'
             '\t\tproxy_set_header X-Forwarded-Proto https;\n'
             '\t\tproxy_set_header X-Forwarded-Host $host;\n'
             '\t\tproxy_set_header X-Forwarded-Port 443;\n'
             '\t\tproxy_buffer_size 128k;\n'
             '\t\tproxy_buffers 4 256k;\n'
             '\t\tproxy_busy_buffers_size 256k;\n'
             '\t\tproxy_read_timeout 60s;\n') % up
    return ('# HestiaCP kit (v-setup-signin site): the sign-in service, realm %(realm)s only\n'
            '\tif ($host != "%(domain)s") { return 404; }\n'
            '\tadd_header X-Robots-Tag "noindex, nofollow" always;\n'
            '\tlocation = / {\n\t\treturn 302 /realms/%(realm)s/account/;\n\t}\n'
            '\tlocation /realms/%(realm)s/ {\n%(proxy)s\t}\n'
            '\tlocation /resources/ {\n%(proxy)s\t}\n'
            '\tlocation /api/v1/ {\n\t\tproxy_pass http://127.0.0.1:%(api)d;\n\t\tproxy_set_header X-Real-IP $remote_addr;\n'
            '\t\tlimit_except GET { deny all; }\n\t}\n'
            '\tlocation / {\n\t\treturn 404;\n\t}\n') % {'realm': realm, 'proxy': proxy, 'domain': domain, 'api': SITES_API_PORT}
