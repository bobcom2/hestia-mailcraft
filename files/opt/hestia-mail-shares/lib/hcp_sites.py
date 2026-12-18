"""Connected sites (directory Phase 3): websites an organization lets its people sign in to with
their mail address through the sign-in service.

A site belongs to one organization (a mail domain, owned by its Hestia account). It has one or
more domains, each proven by a TXT record _bezearops-verify.DOMAIN holding the site's token,
looked up through public resolvers. Proven domains are checked again every day: one whose record
is gone is warned about at once and the site is paused after GRACE_DAYS. Only proven domains get
into the site's Keycloak client as places it may send people back to.

Who may go in, and the site's roles, are grants to a person (a mailbox) or a directory group;
the kit keeps them and writes them to Keycloak. A guest organization (shared sites) is let in by
an invitation its own admin accepts: only the people and groups that admin picks, with only the
roles the host offered.

The tables live in the directory's database (hcp_directory.connect). Nothing here prints or keeps
a client secret; webhook secrets are kept encrypted (hcp_sites key, 0600 root).
"""
import os
import re
import secrets
import subprocess
import time

GRACE_DAYS = 7
INVITE_DAYS = 14
TXT_PREFIX = '_bezearops-verify.'
TOKEN_PREFIX = 'bezearops-verify='
RESOLVERS = ('1.1.1.1', '9.9.9.9')
ACCESS = 'access'                      # the role every site has: who may sign in at all
ROLE = re.compile(r'[a-z][a-z0-9_-]{0,39}')
DOMAIN = re.compile(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
MAILBOX = re.compile(r'[a-z0-9._%+-]{1,64}@(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}')
NAME = re.compile(r'[^\x00-\x1f<>"\\]{1,80}')
HOOK = re.compile(r'https://[a-z0-9.-]+(:\d{2,5})?(/[A-Za-z0-9._~!$&\'()*+,;=:@%/-]*)?')


class Refused(Exception):
    """A request that cannot be done, in words for the person who asked."""


SCHEMA = '''
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY, org TEXT NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL,
    token TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'new', created INTEGER NOT NULL,
    paused_at INTEGER DEFAULT 0, protocol TEXT NOT NULL DEFAULT 'oidc', entity TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS site_domains (
    site INTEGER NOT NULL, domain TEXT NOT NULL, verified_at INTEGER DEFAULT 0,
    checked_at INTEGER DEFAULT 0, missing_since INTEGER DEFAULT 0, PRIMARY KEY (site, domain));
CREATE UNIQUE INDEX IF NOT EXISTS site_domain_once ON site_domains (domain);
CREATE TABLE IF NOT EXISTS site_roles (site INTEGER NOT NULL, role TEXT NOT NULL, PRIMARY KEY (site, role));
CREATE TABLE IF NOT EXISTS site_grants (
    site INTEGER NOT NULL, kind TEXT NOT NULL, who TEXT NOT NULL, role TEXT NOT NULL, guest_of INTEGER DEFAULT 0,
    PRIMARY KEY (site, kind, who, role));
CREATE TABLE IF NOT EXISTS site_hooks (site INTEGER PRIMARY KEY, url TEXT NOT NULL, secret BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS site_invites (
    id INTEGER PRIMARY KEY, site INTEGER NOT NULL, guest TEXT NOT NULL, roles TEXT NOT NULL,
    ends INTEGER DEFAULT 0, need_mfa INTEGER DEFAULT 0, message TEXT DEFAULT '',
    state TEXT NOT NULL DEFAULT 'waiting', sent INTEGER NOT NULL, answered INTEGER DEFAULT 0, by TEXT DEFAULT '',
    warned INTEGER DEFAULT 0);
'''


def ready(db):
    db.executescript(SCHEMA + HOOK_SCHEMA)
    if 'entity' not in [c[1] for c in db.execute('PRAGMA table_info(sites)')]:
        db.execute("ALTER TABLE sites ADD COLUMN entity TEXT DEFAULT ''")
    return db


def _now(now=None):
    return int(now if now is not None else time.time())


def _site(db, site):
    row = db.execute('SELECT id, org, owner, name, token, state, created, paused_at, protocol, entity FROM sites WHERE id = ?',
                     (site,)).fetchone()
    if not row or row[5] == 'deleted':
        raise Refused('there is no site %s' % site)
    return dict(zip(('id', 'org', 'owner', 'name', 'token', 'state', 'created', 'paused_at', 'protocol', 'entity'), row))


def client_id(site):
    return 'site-%d' % int(site)


def kc_client_id(db, site):
    """The client's name in the sign-in service: site-N, or for a SAML site its service
    provider's entity id (SAML has it so)."""
    s = _site(db, site)
    return s['entity'] if s['protocol'] == 'saml' and s['entity'] else client_id(site)


def use_saml(db, site, entity):
    """The site signs people in with SAML (Snipe-IT and the like): ENTITY is its service provider's
    entity id, an https address on one of its domains."""
    s = _site(db, site)
    entity = (entity or '').strip()
    host = re.fullmatch(r'https://([a-z0-9.-]+)(?::\d{2,5})?(/[^\s"<>]*)?', entity)
    if not host or host.group(1) not in domains(db, s['id']) or len(entity) > 300:
        raise Refused('the entity id is an https address on one of the site\'s domains')
    other = db.execute("SELECT id FROM sites WHERE entity = ? AND id != ? AND state != 'deleted'", (entity, s['id'])).fetchone()
    if other:
        raise Refused('another site already has that entity id')
    db.execute("UPDATE sites SET protocol = 'saml', entity = ? WHERE id = ?", (entity, s['id']))


def use_oidc(db, site):
    db.execute("UPDATE sites SET protocol = 'oidc', entity = '' WHERE id = ?", (_site(db, site)['id'],))


# --- sites and their domains ---------------------------------------------------------------------

def add(db, org, owner, name, domain, now=None):
    """A new site of ORG (a mail domain owned by Hestia account OWNER), at DOMAIN. Returns its id."""
    org, domain, name = (org or '').lower(), (domain or '').lower().rstrip('.'), (name or '').strip()
    if not DOMAIN.fullmatch(org):
        raise Refused('the organization is a mail domain, such as example.com')
    if not NAME.fullmatch(name):
        raise Refused('give the site a name of up to 80 characters')
    _check_domain(db, domain)
    cur = db.execute('INSERT INTO sites (org, owner, name, token, created) VALUES (?, ?, ?, ?, ?)',
                     (org, owner, name, secrets.token_urlsafe(24), _now(now)))
    site = cur.lastrowid
    db.execute('INSERT INTO site_domains (site, domain) VALUES (?, ?)', (site, domain))
    db.execute('INSERT INTO site_roles (site, role) VALUES (?, ?)', (site, ACCESS))
    return site


def _check_domain(db, domain):
    if not DOMAIN.fullmatch(domain or ''):
        raise Refused('give the whole domain the site answers at, such as shop.example.com')
    if db.execute('SELECT 1 FROM site_domains d JOIN sites s ON s.id = d.site WHERE d.domain = ? AND s.state != ?',
                  (domain, 'deleted')).fetchone():
        raise Refused('%s is already a domain of a site here' % domain)


def add_domain(db, site, domain):
    s = _site(db, site)
    domain = (domain or '').lower().rstrip('.')
    _check_domain(db, domain)
    db.execute('INSERT INTO site_domains (site, domain) VALUES (?, ?)', (s['id'], domain))


def remove_domain(db, site, domain):
    s = _site(db, site)
    if db.execute('SELECT COUNT(*) FROM site_domains WHERE site = ?', (s['id'],)).fetchone()[0] <= 1:
        raise Refused('a site keeps at least one domain: delete the site instead')
    db.execute('DELETE FROM site_domains WHERE site = ? AND domain = ?', (s['id'], domain.lower()))


def delete(db, site):
    s = _site(db, site)
    db.execute("UPDATE sites SET state = 'deleted' WHERE id = ?", (s['id'],))
    for table in ('site_domains', 'site_roles', 'site_grants', 'site_hooks'):
        db.execute('DELETE FROM %s WHERE site = ?' % table, (s['id'],))
    db.execute("UPDATE site_invites SET state = 'ended' WHERE site = ? AND state IN ('waiting', 'accepted')", (s['id'],))


def txt_record(db, site, domain):
    """The record to add: (name, value)."""
    s = _site(db, site)
    return TXT_PREFIX + domain.lower(), TOKEN_PREFIX + s['token']


def lookup_txt(name, resolvers=RESOLVERS):
    """{resolver: [TXT strings]} through each public resolver (dig; None when it did not answer)."""
    out = {}
    for r in resolvers:
        try:
            p = subprocess.run(['dig', '+short', '+time=3', '+tries=2', 'TXT', name, '@' + r],
                               capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            out[r] = None
            continue
        out[r] = None if p.returncode != 0 else [''.join(re.findall(r'"((?:[^"\\]|\\.)*)"', line))
                                                 for line in p.stdout.splitlines() if line.strip()]
    return out


def proven(answers, value):
    """True when every resolver that answered holds VALUE, and at least one answered."""
    got = [a for a in answers.values() if a is not None]
    return bool(got) and all(value in a for a in got)


def check(db, site=None, lookup=lookup_txt, now=None):
    """Every domain (of SITE, or of every site): looked up, verified or marked missing, and sites
    paused after GRACE_DAYS without a proven domain, or brought back when proven again.
    Returns [(site, domain, what)] with what in verified, still, missing, paused, back."""
    now = _now(now)
    rows = db.execute("SELECT d.site, d.domain, d.verified_at, d.missing_since, s.token, s.state FROM site_domains d "
                      "JOIN sites s ON s.id = d.site WHERE s.state != 'deleted'" + (' AND d.site = ?' if site else ''),
                      (site,) if site else ()).fetchall()
    out = []
    for sid, domain, verified_at, missing_since, token, state in rows:
        if proven(lookup(TXT_PREFIX + domain), TOKEN_PREFIX + token):
            db.execute('UPDATE site_domains SET verified_at = ?, checked_at = ?, missing_since = 0 WHERE site = ? AND domain = ?',
                       (verified_at or now, now, sid, domain))
            out.append((sid, domain, 'still' if verified_at and not missing_since else 'verified'))
        else:
            db.execute('UPDATE site_domains SET checked_at = ?, missing_since = ? WHERE site = ? AND domain = ?',
                       (now, missing_since or (now if verified_at else 0), sid, domain))
            if verified_at:
                out.append((sid, domain, 'missing'))
    for sid, state in db.execute("SELECT id, state FROM sites WHERE state != 'deleted'" + (' AND id = ?' if site else ''),
                                 (site,) if site else ()).fetchall():
        good = db.execute('SELECT COUNT(*) FROM site_domains WHERE site = ? AND verified_at > 0 AND missing_since = 0', (sid,)).fetchone()[0]
        oldest = db.execute('SELECT MIN(missing_since) FROM site_domains WHERE site = ? AND missing_since > 0', (sid,)).fetchone()[0]
        if good and state in ('new', 'paused'):
            db.execute("UPDATE sites SET state = 'verified', paused_at = 0 WHERE id = ?", (sid,))
            if state == 'paused':
                out.append((sid, '', 'back'))
        elif not good and state == 'verified' and oldest and now - oldest >= GRACE_DAYS * 86400:
            db.execute("UPDATE sites SET state = 'paused', paused_at = ? WHERE id = ?", (now, sid))
            out.append((sid, '', 'paused'))
    return out


def domains(db, site, proven_only=False):
    return [r[0] for r in db.execute('SELECT domain FROM site_domains WHERE site = ?' +
                                     (' AND verified_at > 0 AND missing_since = 0' if proven_only else '') + ' ORDER BY domain', (site,))]


def redirect_uris(db, site):
    """Where the site's client may send people back: https on its proven domains only."""
    return ['https://%s/*' % d for d in domains(db, site, proven_only=True)]


# --- roles and grants ----------------------------------------------------------------------------

def roles(db, site):
    return [r[0] for r in db.execute('SELECT role FROM site_roles WHERE site = ? ORDER BY role != ?, role', (site, ACCESS))]


def set_roles(db, site, wanted):
    """The site's roles (besides access). A role taken away is taken from everyone holding it."""
    s = _site(db, site)
    wanted = sorted({(r or '').strip().lower() for r in wanted} - {''})
    for r in wanted:
        if not ROLE.fullmatch(r):
            raise Refused('a role is a short word of letters, digits, - or _, such as editor')
    keep = set(wanted) | {ACCESS}
    for (r,) in db.execute('SELECT role FROM site_roles WHERE site = ?', (s['id'],)).fetchall():
        if r not in keep:
            db.execute('DELETE FROM site_roles WHERE site = ? AND role = ?', (s['id'], r))
            db.execute('DELETE FROM site_grants WHERE site = ? AND role = ?', (s['id'], r))
    for r in keep:
        db.execute('INSERT OR IGNORE INTO site_roles (site, role) VALUES (?, ?)', (s['id'], r))


def grant(db, site, kind, who, role=ACCESS, guest_of=0):
    """ROLE on the site for a person (kind person, WHO a mailbox) or a directory group (kind group).
    Anyone given a role may also go in. A host's own grants are for its own organization's people
    only; a guest's (GUEST_OF: the invitation) for the guest organization's, within what it offers."""
    s = _site(db, site)
    role = (role or ACCESS).lower()
    if role not in roles(db, s['id']):
        raise Refused('the site has no role %s' % role)
    if kind == 'person':
        who = (who or '').lower()
        if not MAILBOX.fullmatch(who):
            raise Refused('a person is given by their mail address')
        org = invite(db, guest_of)['guest'] if guest_of else s['org']
        if who.split('@', 1)[1] != org:
            raise Refused('%s is not in %s' % (who, org))
    elif kind == 'group':
        if not GROUP.fullmatch(who or ''):
            raise Refused('give the group by its name')
    else:
        raise Refused('a grant is to a person or a group')
    if guest_of:
        inv = invite(db, guest_of)
        if inv['state'] != 'accepted' or inv['site'] != s['id']:
            raise Refused('the invitation is not accepted')
        if role not in inv['roles']:
            raise Refused('the host has not offered the role %s' % role)
    rows = [(s['id'], kind, who, role, guest_of)]
    if role != ACCESS:
        rows.append((s['id'], kind, who, ACCESS, guest_of))
    db.executemany('INSERT OR IGNORE INTO site_grants (site, kind, who, role, guest_of) VALUES (?, ?, ?, ?, ?)', rows)


def revoke(db, site, kind, who, role=None):
    """ROLE taken from WHO; without ROLE (or with access) every role of WHO on the site."""
    s = _site(db, site)
    who = who.lower() if kind == 'person' else who
    if role in (None, ACCESS):
        db.execute('DELETE FROM site_grants WHERE site = ? AND kind = ? AND who = ?', (s['id'], kind, who))
    else:
        db.execute('DELETE FROM site_grants WHERE site = ? AND kind = ? AND who = ? AND role = ?', (s['id'], kind, who, role))


def grants(db, site):
    return [dict(zip(('kind', 'who', 'role', 'guest_of'), r)) for r in
            db.execute('SELECT kind, who, role, guest_of FROM site_grants WHERE site = ? ORDER BY kind, who, role', (site,))]


def roles_of(db, site, mailbox, groups_of=lambda m: ()):
    """The roles MAILBOX holds on the site, its own and its groups' (GROUPS_OF(mailbox): group
    names). Empty when the site is not verified: a paused site lets nobody in."""
    s = _site(db, site)
    if s['state'] != 'verified':
        return []
    mailbox = mailbox.lower()
    names = list(groups_of(mailbox))
    held = {r for (r,) in db.execute("SELECT role FROM site_grants WHERE site = ? AND kind = 'person' AND who = ?", (s['id'], mailbox))}
    if names:
        held |= {r for (r,) in db.execute("SELECT role FROM site_grants WHERE site = ? AND kind = 'group' AND who IN (%s)"
                                          % ','.join('?' * len(names)), [s['id']] + names)}
    return sorted(held, key=lambda r: (r != ACCESS, r))


# --- shared sites: invitations ------------------------------------------------------------------

def invite(db, inv_id):
    row = db.execute('SELECT id, site, guest, roles, ends, need_mfa, message, state, sent, answered, by FROM site_invites WHERE id = ?',
                     (inv_id,)).fetchone()
    if not row:
        raise Refused('there is no invitation %s' % inv_id)
    out = dict(zip(('id', 'site', 'guest', 'roles', 'ends', 'need_mfa', 'message', 'state', 'sent', 'answered', 'by'), row))
    out['roles'] = [r for r in out['roles'].split(',') if r]
    return out


def send_invite(db, site, guest, offered, ends=0, need_mfa=False, message='', now=None):
    """The host offers ORG GUEST the roles OFFERED (access always) on SITE. Returns its id."""
    s = _site(db, site)
    guest = (guest or '').lower()
    if not DOMAIN.fullmatch(guest) or guest == s['org']:
        raise Refused('invite another organization of this server, by its mail domain')
    if s['state'] != 'verified':
        raise Refused('only a verified site can be shared')
    have = roles(db, s['id'])
    offered = sorted(({(r or '').lower() for r in offered} | {ACCESS}), key=lambda r: (r != ACCESS, r))
    missing = [r for r in offered if r not in have]
    if missing:
        raise Refused('the site has no role %s' % missing[0])
    if len(message or '') > 500:
        raise Refused('the message is up to 500 characters')
    if db.execute("SELECT 1 FROM site_invites WHERE site = ? AND guest = ? AND state IN ('waiting', 'accepted')",
                  (s['id'], guest)).fetchone():
        raise Refused('%s already has an invitation to this site' % guest)
    return db.execute('INSERT INTO site_invites (site, guest, roles, ends, need_mfa, message, sent) VALUES (?, ?, ?, ?, ?, ?, ?)',
                      (s['id'], guest, ','.join(offered), int(ends or 0), 1 if need_mfa else 0, message or '', _now(now))).lastrowid


def answer_invite(db, inv_id, yes, by, now=None):
    inv = invite(db, inv_id)
    if inv['state'] != 'waiting':
        raise Refused('the invitation is %s' % inv['state'])
    db.execute('UPDATE site_invites SET state = ?, answered = ?, by = ? WHERE id = ?',
               ('accepted' if yes else 'declined', _now(now), by, inv_id))


def end_invite(db, inv_id, now=None):
    """Withdrawn (waiting), or ended by either side (accepted): every guest grant through it goes."""
    inv = invite(db, inv_id)
    if inv['state'] not in ('waiting', 'accepted'):
        raise Refused('the invitation is %s already' % inv['state'])
    db.execute("UPDATE site_invites SET state = ?, answered = ? WHERE id = ?",
               ('withdrawn' if inv['state'] == 'waiting' else 'ended', _now(now), inv_id))
    db.execute('DELETE FROM site_grants WHERE guest_of = ?', (inv_id,))


def set_offer(db, inv_id, offered):
    """The host changes the roles offered: a role no longer offered is taken from every guest holding it."""
    inv = invite(db, inv_id)
    have = roles(db, inv['site'])
    offered = sorted(({(r or '').lower() for r in offered} | {ACCESS}), key=lambda r: (r != ACCESS, r))
    if any(r not in have for r in offered):
        raise Refused('the site has no such role')
    db.execute('UPDATE site_invites SET roles = ? WHERE id = ?', (','.join(offered), inv_id))
    for r in inv['roles']:
        if r not in offered:
            db.execute('DELETE FROM site_grants WHERE guest_of = ? AND role = ?', (inv_id, r))


def expire_invites(db, now=None):
    """Waiting ones past INVITE_DAYS, accepted ones past their end date. Returns [(id, what)]:
    what in expired, ended, ends-soon (a week before the end, once)."""
    now = _now(now)
    out = []
    for inv_id, state, sent, ends, warned in db.execute("SELECT id, state, sent, ends, warned FROM site_invites WHERE state IN ('waiting', 'accepted')").fetchall():
        if state == 'waiting' and now - sent >= INVITE_DAYS * 86400:
            db.execute("UPDATE site_invites SET state = 'expired', answered = ? WHERE id = ?", (now, inv_id))
            out.append((inv_id, 'expired'))
        elif ends and now >= ends:
            end_invite(db, inv_id, now)
            out.append((inv_id, 'ended'))
        elif ends and ends - now <= 7 * 86400 and not warned:
            db.execute('UPDATE site_invites SET warned = 1 WHERE id = ?', (inv_id,))
            out.append((inv_id, 'ends-soon'))
    return out


def people_leaving(db, mailbox):
    """A person suspended or removed in their home organization: every grant to them goes, at home
    and as a guest. Returns the sites they lost."""
    mailbox = mailbox.lower()
    sites = sorted({r[0] for r in db.execute("SELECT site FROM site_grants WHERE kind = 'person' AND who = ?", (mailbox,))})
    db.execute("DELETE FROM site_grants WHERE kind = 'person' AND who = ?", (mailbox,))
    return sites


# --- what the sign-in service gets ----------------------------------------------------------------

def client_spec(db, site):
    """The site's Keycloak client (OpenID Connect, or SAML), from the kit's records. A site that is
    not verified is turned off there."""
    s = _site(db, site)
    uris = redirect_uris(db, s['id'])
    if s['protocol'] == 'saml':
        return {
            'clientId': s['entity'], 'name': s['name'], 'protocol': 'saml',
            'enabled': s['state'] == 'verified' and bool(uris), 'redirectUris': uris, 'frontchannelLogout': True,
            'attributes': {'saml.authnstatement': 'true', 'saml_name_id_format': 'email', 'saml_force_name_id_format': 'true',
                           'saml.server.signature': 'true', 'saml.server.signature.keyinfo.ext': 'false',
                           'saml.signature.algorithm': 'RSA_SHA256', 'saml.client.signature': 'false',
                           'saml.assertion.signature': 'true', 'saml.encrypt': 'false',
                           'post.logout.redirect.uris': '##'.join(uris), 'organization': s['org'], 'hcp_site': str(s['id'])},
            'fullScopeAllowed': False,
        }
    return {
        'clientId': client_id(s['id']), 'name': s['name'], 'protocol': 'openid-connect',
        'enabled': s['state'] == 'verified' and bool(uris), 'publicClient': False,
        'clientAuthenticatorType': 'client-secret', 'standardFlowEnabled': True,
        'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': True,
        'redirectUris': uris, 'webOrigins': ['+'], 'rootUrl': '', 'baseUrl': '',
        'attributes': {'pkce.code.challenge.method': 'S256', 'post.logout.redirect.uris': '##'.join(uris),
                       'frontchannel.logout.session.required': 'true', 'organization': s['org'], 'hcp_site': str(s['id'])},
        'fullScopeAllowed': False,
    }


# --- the directory's groups, for group grants ----------------------------------------------------

def directory_view(people, groups):
    """From hcp_directory.people(have) and groups(have): ({org: {group name: set(mailboxes)}},
    {mailbox: active | suspended}). Units count as groups, named 'Unit NAME'. Removed people are
    left out: to the sites they are gone."""
    by_org, states = {}, {}
    for g in groups:
        by_org.setdefault(g['ORGANIZATION'], {})[g['NAME']] = set(g['MEMBERS'])
    for p in people:
        if p['STATE'] == 'removed':
            continue
        states[p['EMAIL']] = 'active' if p['STATE'] == 'active' else 'suspended'
        if p.get('UNIT'):
            by_org.setdefault(p['ORGANIZATION'], {}).setdefault('Unit ' + p['UNIT'], set()).add(p['EMAIL'])
    return by_org, states


def wanted_roles(db, site, by_org, people_on=lambda org: None, mfa_ok=lambda m: True):
    """{mailbox: set(roles)} the site's grants come to: group grants opened into their people, host
    grants within the host organization, guest grants within an accepted invitation's guest
    organization (and each guest marked with the role guest). PEOPLE_ON(org): the set of its
    people who may sign in (None: no limit). MFA_OK(mailbox): whether they have an
    authenticator, for an invitation that asks for one."""
    s = _site(db, site)
    if s['state'] != 'verified':
        return {}
    out = {}
    accepted = {i: invite(db, i) for (i,) in db.execute("SELECT id FROM site_invites WHERE site = ? AND state = 'accepted'", (s['id'],))}
    for g in grants(db, s['id']):
        if g['guest_of']:
            if g['guest_of'] not in accepted:
                continue
            org = accepted[g['guest_of']]['guest']
        else:
            org = s['org']
        who = {g['who']} if g['kind'] == 'person' else set(by_org.get(org, {}).get(g['who'], ()))
        allowed = people_on(org)
        for m in who:
            if m.split('@', 1)[1] != org or (allowed is not None and m not in allowed):
                continue
            if g['guest_of'] and accepted[g['guest_of']]['need_mfa'] and not mfa_ok(m):
                continue
            out.setdefault(m, set()).add(g['role'])
            if g['guest_of']:
                out[m].add('guest')
    return out


# --- the sign-in service (Keycloak) -------------------------------------------------------------

def _flow_alias(site):
    return 'hcp-site-%d' % int(site)


def _executions(kc, realm, alias):
    return kc.get('/realms/%s/authentication/flows/%s/executions' % (realm, alias)) or []


def _require(kc, realm, alias, ex, level):
    ex = dict(ex, requirement=level)
    kc.call('PUT', '/realms/%s/authentication/flows/%s/executions' % (realm, alias), ex)


def ensure_flow(kc, realm, site, kc_client=None):
    """The site's sign-in flow: the realm's usual sign-in (an existing session, or password then
    the authenticator when the person has one), then: no access role on this site, turned away.
    The check runs after the existing-session path too. Returns the flow's id."""
    alias = _flow_alias(site)
    kc_client = kc_client or client_id(site)
    have = {f['alias']: f for f in kc.get('/realms/%s/authentication/flows' % realm) or []}
    if alias in have:
        # the role it checks follows the client's name (a site switched to SAML)
        for e in _executions(kc, realm, alias):
            if e.get('providerId') == 'conditional-user-role' and e.get('authenticationConfig'):
                cfg = kc.get('/realms/%s/authentication/config/%s' % (realm, e['authenticationConfig']))
                want = '%s.%s' % (kc_client, ACCESS)
                if cfg and cfg.get('config', {}).get('condUserRole') != want:
                    cfg['config']['condUserRole'] = want
                    kc.call('PUT', '/realms/%s/authentication/config/%s' % (realm, cfg['id']), cfg)
        return have[alias]['id']
    q = urllib_quote
    kc.call('POST', '/realms/%s/authentication/flows' % realm,
            {'alias': alias, 'providerId': 'basic-flow', 'topLevel': True, 'builtIn': False,
             'description': 'HestiaCP kit: sign-in to site %d, only with its access role' % site})

    def sub(parent, name, level):
        kc.call('POST', '/realms/%s/authentication/flows/%s/executions/flow' % (realm, q(parent)),
                {'alias': name, 'type': 'basic-flow', 'provider': 'registration-page-form', 'description': ''})
        ex = next(e for e in _executions(kc, realm, q(parent)) if e.get('displayName') == name)
        _require(kc, realm, q(parent), ex, level)

    def step(parent, provider, level):
        kc.call('POST', '/realms/%s/authentication/flows/%s/executions/execution' % (realm, q(parent)), {'provider': provider})
        ex = [e for e in _executions(kc, realm, q(parent)) if e.get('providerId') == provider][-1]
        _require(kc, realm, q(parent), ex, level)
        return ex['id']

    sub(alias, alias + ' sign-in', 'REQUIRED')
    step(alias + ' sign-in', 'auth-cookie', 'ALTERNATIVE')
    sub(alias + ' sign-in', alias + ' forms', 'ALTERNATIVE')
    step(alias + ' forms', 'auth-username-password-form', 'REQUIRED')
    sub(alias + ' forms', alias + ' authenticator', 'CONDITIONAL')
    step(alias + ' authenticator', 'conditional-user-configured', 'REQUIRED')
    step(alias + ' authenticator', 'auth-otp-form', 'REQUIRED')
    sub(alias, alias + ' access', 'CONDITIONAL')
    cond = step(alias + ' access', 'conditional-user-role', 'REQUIRED')
    kc.call('POST', '/realms/%s/authentication/executions/%s/config' % (realm, cond),
            {'alias': alias + '-no-access', 'config': {'condUserRole': '%s.%s' % (kc_client, ACCESS), 'negate': 'true'}})
    step(alias + ' access', 'deny-access-authenticator', 'REQUIRED')
    return next(f['id'] for f in kc.get('/realms/%s/authentication/flows' % realm) if f['alias'] == alias)


def urllib_quote(text):
    import urllib.parse
    return urllib.parse.quote(text, safe='')


def service(conf):
    """The sign-in service's admin interface, or None when it is not set up."""
    import hcp_security as sec
    import hcp_signin as s
    key = os.path.join(sec.HESTIA, 'conf', s.ADMIN_KEY)
    if not os.path.exists(key):
        return None
    return s.Admin('http://%s:%d' % (conf.get('SIGNIN_ADDRESS') or '127.0.0.1', s.PORT), s.read_secret(key))


def has_authenticator(kc, realm):
    """mailbox -> whether their sign-in has an authenticator app (cached for one run)."""
    seen = {}

    def ok(mailbox):
        if mailbox not in seen:
            found = kc.find('/realms/%s/users' % realm, username=mailbox, exact='true')
            seen[mailbox] = bool(found) and any(c.get('type') == 'otp' for c in
                                                kc.get('/realms/%s/users/%s/credentials' % (realm, found[0]['id'])) or [])
        return seen[mailbox]
    return ok


def ensure_client(kc, realm, db, site):
    """The site's client as the kit's records say, its roles, and its sign-in flow. Returns the
    client's internal id."""
    spec = client_spec(db, site)
    # a site switched between OpenID Connect and SAML: its client under the old name goes
    for c in kc.find('/realms/%s/clients' % realm, first=0, max=2000) or []:
        if c.get('clientId') != spec['clientId'] and (c.get('attributes') or {}).get('hcp_site') == str(site):
            kc.call('DELETE', '/realms/%s/clients/%s' % (realm, c['id']), ok=(204, 404))
    found = kc.find('/realms/%s/clients' % realm, clientId=spec['clientId'])
    if found:
        cid = found[0]['id']
        kc.call('PUT', '/realms/%s/clients/%s' % (realm, cid), dict(found[0], **spec))
    else:
        cid = kc.call('POST', '/realms/%s/clients' % realm, spec)['id']
    # the site's roles, guest for guests, and the claim that carries them (roles in the tokens)
    want = set(roles(db, site)) | {'guest'}
    have = {r['name'] for r in kc.get('/realms/%s/clients/%s/roles' % (realm, cid)) or []}
    for r in sorted(want - have):
        kc.call('POST', '/realms/%s/clients/%s/roles' % (realm, cid), {'name': r})
    for r in sorted(have - want):
        kc.call('DELETE', '/realms/%s/clients/%s/roles/%s' % (realm, cid, urllib_quote(r)), ok=(204, 404))
    mappers = {m['name'] for m in kc.get('/realms/%s/clients/%s/protocol-mappers/models' % (realm, cid)) or []}
    if spec['protocol'] == 'saml':
        for name, mapper, config in (
                ('site roles', 'saml-role-list-mapper', {'attribute.name': 'Role', 'attribute.nameformat': 'Basic', 'single': 'false'}),
                ('email', 'saml-user-property-mapper', {'user.attribute': 'email', 'attribute.name': 'email', 'attribute.nameformat': 'Basic'}),
                ('first name', 'saml-user-property-mapper', {'user.attribute': 'firstName', 'attribute.name': 'firstName', 'attribute.nameformat': 'Basic'}),
                ('last name', 'saml-user-property-mapper', {'user.attribute': 'lastName', 'attribute.name': 'lastName', 'attribute.nameformat': 'Basic'})):
            if name not in mappers:
                kc.call('POST', '/realms/%s/clients/%s/protocol-mappers/models' % (realm, cid),
                        {'name': name, 'protocol': 'saml', 'protocolMapper': mapper, 'config': config})
        mappers |= {'site roles', 'home organization'}
    if 'site roles' not in mappers:
        kc.call('POST', '/realms/%s/clients/%s/protocol-mappers/models' % (realm, cid), {
            'name': 'site roles', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-usermodel-client-role-mapper',
            'config': {'usermodel.clientRoleMapping.clientId': spec['clientId'], 'claim.name': 'roles', 'multivalued': 'true',
                       'jsonType.label': 'String', 'id.token.claim': 'true', 'access.token.claim': 'true',
                       'userinfo.token.claim': 'true', 'introspection.token.claim': 'true'}})
    if 'home organization' not in mappers:
        kc.call('POST', '/realms/%s/clients/%s/protocol-mappers/models' % (realm, cid), {
            'name': 'home organization', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-hardcoded-claim-mapper',
            'config': {'claim.name': 'site_organization', 'claim.value': _site(db, site)['org'], 'jsonType.label': 'String',
                       'id.token.claim': 'true', 'access.token.claim': 'true', 'userinfo.token.claim': 'true'}})
        kc.call('POST', '/realms/%s/clients/%s/protocol-mappers/models' % (realm, cid), {
            'name': 'mail domain', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-usermodel-attribute-mapper',
            'config': {'user.attribute': 'email', 'claim.name': 'email', 'jsonType.label': 'String',
                       'id.token.claim': 'true', 'access.token.claim': 'true', 'userinfo.token.claim': 'true'}})
    flow = ensure_flow(kc, realm, site, spec['clientId'])
    now = kc.get('/realms/%s/clients/%s' % (realm, cid))
    if (now.get('authenticationFlowBindingOverrides') or {}).get('browser') != flow:
        now['authenticationFlowBindingOverrides'] = {'browser': flow}
        kc.call('PUT', '/realms/%s/clients/%s' % (realm, cid), now)
    return cid


def apply_roles(kc, realm, cid, wanted):
    """The client roles people hold in Keycloak made what WANTED ({mailbox: set(roles)}) says:
    given where missing, taken where not wanted. Returns (given, taken, unknown people)."""
    roles_ = {r['name']: r for r in kc.get('/realms/%s/clients/%s/roles' % (realm, cid)) or []}
    holders = {}
    for name in roles_:
        first = 0
        while True:
            page = kc.find('/realms/%s/clients/%s/roles/%s/users' % (realm, cid, urllib_quote(name)), first=first, max=200)
            for u in page or []:
                holders.setdefault((u.get('username') or '').lower(), (u['id'], set()))[1].add(name)
            if not page or len(page) < 200:
                break
            first += 200
    given = taken = 0
    unknown = []
    for mailbox in sorted(set(wanted) | set(holders)):
        want = {r for r in wanted.get(mailbox, set()) if r in roles_}
        if mailbox in holders:
            uid, have = holders[mailbox]
        else:
            if not want:
                continue
            found = kc.find('/realms/%s/users' % realm, username=mailbox, exact='true')
            if not found:
                unknown.append(mailbox)
                continue
            uid, have = found[0]['id'], set()
        add, drop = sorted(want - have), sorted(have - want)
        path = '/realms/%s/users/%s/role-mappings/clients/%s' % (realm, uid, cid)
        if add:
            kc.call('POST', path, [{'id': roles_[r]['id'], 'name': r} for r in add])
            given += len(add)
        if drop:
            kc.call('DELETE', path, [{'id': roles_[r]['id'], 'name': r} for r in drop])
            taken += len(drop)
        if drop and ACCESS in drop:
            kc.call('POST', '/realms/%s/users/%s/logout' % (realm, uid))
    return given, taken, unknown


def remove_client(kc, realm, site, kc_client=None):
    for name in {client_id(site), kc_client or client_id(site)}:
        for c in kc.find('/realms/%s/clients' % realm, clientId=name) or []:
            kc.call('DELETE', '/realms/%s/clients/%s' % (realm, c['id']), ok=(204, 404))
    for f in kc.get('/realms/%s/authentication/flows' % realm) or []:
        if f['alias'] == _flow_alias(site):
            kc.call('DELETE', '/realms/%s/authentication/flows/%s' % (realm, f['id']), ok=(204, 404))


def forgive_refusals(kc, realm, window=43200, now=None):
    """Keycloak counts a site turning someone away (no access role) as a failed sign-in, toward
    the lock that guards passwords: someone who keeps opening a site they may not use would end up
    locked out of every site. A person whose failures in WINDOW are all such refusals (none a wrong
    password or a wrong code) has the count cleared. Returns the mailboxes cleared."""
    now = now or time.time()
    since = time.strftime('%Y-%m-%d', time.gmtime(now - window))
    refused, wrong = {}, set()
    first = 0
    while True:
        page = kc.find('/realms/%s/events' % realm, type='LOGIN_ERROR', dateFrom=since, first=first, max=500) or []
        for e in page:
            # (a refusal names the person only by the username typed or remembered, not by id)
            who = ((e.get('details') or {}).get('username') or '').lower()
            if e.get('time', 0) / 1000 < now - window or not (who or e.get('userId')):
                continue
            if e.get('error') == 'access_denied' and who:
                refused[who] = refused.get(who, 0) + 1
            else:
                wrong.add(who or e.get('userId'))
                if e.get('userId'):
                    wrong.add(e['userId'])
        if len(page) < 500:
            break
        first += 500
    out = []
    for who, n in refused.items():
        if who in wrong:
            continue
        found = kc.find('/realms/%s/users' % realm, username=who, exact='true')
        if not found or found[0]['id'] in wrong:
            continue
        uid = found[0]['id']
        bf = kc.get('/realms/%s/attack-detection/brute-force/users/%s' % (realm, uid)) or {}
        if 0 < int(bf.get('numFailures') or 0) <= n:
            kc.call('DELETE', '/realms/%s/attack-detection/brute-force/users/%s' % (realm, uid), ok=(204, 404))
            out.append(who)
    return sorted(out)


def new_secret(kc, realm, cid):
    """A new client secret (the old one stops working). Returned once, to be shown once."""
    return kc.call('POST', '/realms/%s/clients/%s/client-secret' % (realm, cid), ok=(200,))['value']


# --- webhooks: what a site is told ---------------------------------------------------------------

HOOK_EVENTS = ('person.suspended', 'person.back', 'person.left', 'roles.changed', 'access.ended', 'site.paused', 'site.back')
RETRY = (60, 300, 1800, 7200, 43200)   # waits between tries; after the last one the notice is dropped
HOOK_SCHEMA = '''
CREATE TABLE IF NOT EXISTS site_hook_queue (
    id INTEGER PRIMARY KEY, site INTEGER NOT NULL, body TEXT NOT NULL, tries INTEGER DEFAULT 0,
    next_at INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'waiting', last TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS site_people (mailbox TEXT PRIMARY KEY, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS site_members (site INTEGER NOT NULL, mailbox TEXT NOT NULL, roles TEXT NOT NULL,
    PRIMARY KEY (site, mailbox));
'''


def save_members(db, site, wanted):
    """WANTED ({mailbox: roles}, from wanted_roles) kept for the site API."""
    db.execute('DELETE FROM site_members WHERE site = ?', (site,))
    db.executemany('INSERT INTO site_members (site, mailbox, roles) VALUES (?, ?, ?)',
                   [(site, m, ','.join(sorted(r, key=lambda x: (x != ACCESS, x)))) for m, r in wanted.items() if ACCESS in r])


def members(db, site):
    _site(db, site)
    out = []
    for m, r in db.execute('SELECT mailbox, roles FROM site_members WHERE site = ? ORDER BY mailbox', (site,)):
        roles_ = [x for x in r.split(',') if x]
        out.append({'mailbox': m, 'roles': [x for x in roles_ if x != 'guest'], 'guest': 'guest' in roles_,
                    'organization': m.split('@', 1)[1]})
    return out


def ready_hooks(db):
    db.executescript(HOOK_SCHEMA)
    return db


def _seal(site, plain):
    import hcp_mfa
    return hcp_mfa._seal('site-hook:%d' % site, plain)


def _unseal(site, blob):
    import hcp_mfa
    return hcp_mfa._open('site-hook:%d' % site, blob)


def set_hook(db, site, url, seal=None):
    """The site's webhook address (https only). Returns its signing secret, to be shown once."""
    s = _site(db, site)
    if not HOOK.fullmatch(url or '') or len(url) > 500:
        raise Refused('the webhook address is an https:// address')
    secret = secrets.token_hex(32)
    db.execute('INSERT OR REPLACE INTO site_hooks (site, url, secret) VALUES (?, ?, ?)',
               (s['id'], url, (seal or _seal)(s['id'], secret.encode())))
    return secret


def drop_hook(db, site):
    db.execute('DELETE FROM site_hooks WHERE site = ?', (_site(db, site)['id'],))


def enqueue(db, site, event, now=None, **data):
    """A notice for SITE, when it has a webhook. DATA: mailbox, roles, ..."""
    import json
    if event not in HOOK_EVENTS:
        return False
    hooked = bool(db.execute('SELECT 1 FROM site_hooks WHERE site = ?', (site,)).fetchone())
    now = _now(now)
    body = json.dumps(dict(data, event=event, site=client_id(site), at=now, id=secrets.token_hex(8)), sort_keys=True)
    db.execute('INSERT INTO site_hook_queue (site, body, next_at, state) VALUES (?, ?, ?, ?)',
               (site, body, now, 'waiting' if hooked else 'kept'))
    return hooked


def signature(secret, ts, body):
    import hashlib
    import hmac
    return 't=%d,v1=%s' % (ts, hmac.new(secret.encode(), b'%d.' % ts + body.encode(), hashlib.sha256).hexdigest())


def public_address(host):
    """False for a name that leads to a private, loopback or link-local address (the webhook may
    not be turned against this server or its network)."""
    import ipaddress
    import socket
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return False
    return bool(infos)


def _post(url, headers, body):
    import urllib.request
    req = urllib.request.Request(url, body.encode(), headers=dict(headers, **{'Content-Type': 'application/json',
                                                                                'User-Agent': 'BezearOps-webhook/1'}))
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status


def deliver(db, now=None, post=_post, unseal=None, public=public_address):
    """Every notice due: sent signed, or tried again later. Returns (sent, failed, dropped)."""
    import urllib.parse
    now = _now(now)
    sent = failed = dropped = 0
    for qid, site, body, tries in db.execute("SELECT id, site, body, tries FROM site_hook_queue WHERE state = 'waiting' AND next_at <= ? "
                                             "ORDER BY id LIMIT 200", (now,)).fetchall():
        hook = db.execute('SELECT url, secret FROM site_hooks WHERE site = ?', (site,)).fetchone()
        if not hook:
            db.execute("UPDATE site_hook_queue SET state = 'dropped', last = 'no webhook' WHERE id = ?", (qid,))
            dropped += 1
            continue
        url, sealed = hook
        try:
            if not public(urllib.parse.urlparse(url).hostname or ''):
                raise OSError('the address is not public')
            secret = (unseal or _unseal)(site, sealed).decode()
            status = post(url, {'X-BezearOps-Signature': signature(secret, now, body)}, body)
            if not 200 <= status < 300:
                raise OSError('answered %s' % status)
            db.execute("UPDATE site_hook_queue SET state = 'sent', tries = ?, last = 'sent' WHERE id = ?", (tries + 1, qid))
            sent += 1
        except Exception as e:  # noqa: BLE001 (any failure of the site's end: tried again)
            if tries >= len(RETRY):
                db.execute("UPDATE site_hook_queue SET state = 'dropped', tries = ?, last = ? WHERE id = ?", (tries + 1, str(e)[:200], qid))
                dropped += 1
            else:
                db.execute('UPDATE site_hook_queue SET tries = ?, next_at = ?, last = ? WHERE id = ?',
                           (tries + 1, now + RETRY[tries], str(e)[:200], qid))
                failed += 1
    db.execute("DELETE FROM site_hook_queue WHERE state != 'waiting' AND next_at < ?", (now - 30 * 86400,))
    return sent, failed, dropped


def people_changes(db, people, now=None):
    """PEOPLE: {mailbox: 'active' | 'suspended'} of everyone in the directory now. Someone gone
    since the last look loses every site (and each site that had them is told); someone
    suspended or back is told to the sites they hold. Returns [(mailbox, what)]."""
    out = []
    before = dict(db.execute('SELECT mailbox, state FROM site_people').fetchall())
    holders = lambda m: sorted({r[0] for r in db.execute("SELECT site FROM site_grants WHERE kind = 'person' AND who = ?", (m,))})
    for m, was in before.items():
        if m not in people:
            for site in people_leaving(db, m):
                enqueue(db, site, 'person.left', now, mailbox=m)
            db.execute('DELETE FROM site_people WHERE mailbox = ?', (m,))
            out.append((m, 'left'))
    for m, state in people.items():
        was = before.get(m)
        if was != state:
            db.execute('INSERT OR REPLACE INTO site_people (mailbox, state) VALUES (?, ?)', (m, state))
            if was and state == 'suspended':
                for site in holders(m):
                    enqueue(db, site, 'person.suspended', now, mailbox=m)
                out.append((m, 'suspended'))
            elif was == 'suspended' and state == 'active':
                for site in holders(m):
                    enqueue(db, site, 'person.back', now, mailbox=m)
                out.append((m, 'back'))
    return out


# --- who is told ---------------------------------------------------------------------------------

def org_owner(org, owners):
    """The Hestia account owning mail domain ORG (OWNERS: hcp_directory.owners())."""
    return owners.get(org, '')


def tell(user, title, text, sender=None):
    """A notice on USER's panel bell and to their account's email."""
    import html as _h
    if not user:
        return
    if sender:
        return sender(user, title, text)
    import hcp_respond as rs
    rs._tell(user, title, '<p>%s</p>' % _h.escape(text))


def test_hooks():
    import json
    import sqlite3
    db = ready_hooks(ready(sqlite3.connect(':memory:')))
    sid = add(db, 'example.com', 'alice', 'Shop', 'shop.example.com', now=0)
    plain = {}
    seal = lambda site, p: (plain.__setitem__(site, p), b'x')[1]
    unseal = lambda site, b: plain[site]
    for bad in ('http://shop.example.com/hook', 'ftp://x', 'https://'):
        try:
            set_hook(db, sid, bad, seal=seal)
            raise AssertionError('accepted ' + bad)
        except Refused:
            pass
    assert enqueue(db, sid, 'site.back', now=1) is False
    assert db.execute("SELECT state FROM site_hook_queue").fetchone()[0] == 'kept'
    db.execute('DELETE FROM site_hook_queue')
    secret = set_hook(db, sid, 'https://shop.example.com/hook', seal=seal)
    assert len(secret) == 64
    grant(db, sid, 'person', 'ana@example.com')
    assert people_changes(db, {'ana@example.com': 'active'}, now=10) == []
    assert people_changes(db, {'ana@example.com': 'suspended'}, now=20) == [('ana@example.com', 'suspended')]
    assert people_changes(db, {'ana@example.com': 'active'}, now=30) == [('ana@example.com', 'back')]
    assert people_changes(db, {}, now=40) == [('ana@example.com', 'left')] and grants(db, sid) == []
    got = []
    post = lambda url, headers, body: (got.append((url, headers, body)), 200)[1]
    assert deliver(db, now=50, post=post, unseal=unseal, public=lambda h: True) == (3, 0, 0)
    events = [json.loads(b)['event'] for _, _, b in got]
    assert events == ['person.suspended', 'person.back', 'person.left'], events
    url, headers, body = got[0]
    assert headers['X-BezearOps-Signature'] == signature(secret, 50, body)
    # a failing site: tried again later, then dropped
    enqueue(db, sid, 'site.paused', now=60)
    boom = lambda *a: 500
    assert deliver(db, now=60, post=boom, unseal=unseal, public=lambda h: True) == (0, 1, 0)
    assert deliver(db, now=61, post=boom, unseal=unseal, public=lambda h: True) == (0, 0, 0)
    t = 60
    for wait in RETRY:
        t += wait
        deliver(db, now=t, post=boom, unseal=unseal, public=lambda h: True)
    assert db.execute("SELECT state FROM site_hook_queue WHERE body LIKE '%site.paused%'").fetchone()[0] == 'dropped'
    # never to a private address
    enqueue(db, sid, 'site.back', now=t)
    assert deliver(db, now=t, post=post, unseal=unseal, public=lambda h: False)[0] == 0
    assert not public_address('localhost')
    return 'hcp_sites hooks: all checks passed'


def test():
    """Checks without a server (connect(':memory:'))."""
    import sqlite3
    db = ready(sqlite3.connect(':memory:'))
    seen = {}
    lk = lambda name: {'1.1.1.1': seen.get(name, []), '9.9.9.9': seen.get(name, [])}
    sid = add(db, 'example.com', 'alice', 'Shop', 'shop.example.com', now=1000)
    name, value = txt_record(db, sid, 'shop.example.com')
    assert name == '_bezearops-verify.shop.example.com' and value.startswith(TOKEN_PREFIX)
    assert check(db, sid, lk, now=1000) == [] and _site(db, sid)['state'] == 'new'
    assert redirect_uris(db, sid) == [] and client_spec(db, sid)['enabled'] is False
    seen[name] = [value]
    assert check(db, sid, lk, now=2000) == [(sid, 'shop.example.com', 'verified')]
    assert _site(db, sid)['state'] == 'verified' and redirect_uris(db, sid) == ['https://shop.example.com/*']
    # one resolver disagreeing is not proof
    assert not proven({'a': [value], 'b': ['other']}, value) and not proven({'a': None, 'b': None}, value)
    assert proven({'a': [value], 'b': None}, value)
    # another site may not take the same domain
    try:
        add(db, 'example.org', 'bob', 'Copy', 'shop.example.com')
        raise AssertionError('domain taken twice')
    except Refused:
        pass
    # record gone: warned, paused after GRACE_DAYS, back when it returns
    seen[name] = []
    assert check(db, sid, lk, now=3000) == [(sid, 'shop.example.com', 'missing')]
    assert _site(db, sid)['state'] == 'verified'
    assert (sid, '', 'paused') in check(db, sid, lk, now=3000 + GRACE_DAYS * 86400)
    assert _site(db, sid)['state'] == 'paused' and client_spec(db, sid)['enabled'] is False
    seen[name] = [value]
    assert (sid, '', 'back') in check(db, sid, lk, now=3000 + GRACE_DAYS * 86400 + 10)
    # roles and grants
    set_roles(db, sid, ['editor', 'admin'])
    assert roles(db, sid) == ['access', 'admin', 'editor']
    grant(db, sid, 'person', 'ana@example.com', 'editor')
    grant(db, sid, 'group', 'Sales')
    for bad in (lambda: grant(db, sid, 'person', 'eve@example.org'), lambda: grant(db, sid, 'person', 'ana@example.com', 'owner'),
                lambda: set_roles(db, sid, ['Bad Role'])):
        try:
            bad()
            raise AssertionError('accepted')
        except Refused:
            pass
    assert roles_of(db, sid, 'ana@example.com') == ['access', 'editor']
    assert roles_of(db, sid, 'bo@example.com', lambda m: ['Sales']) == ['access']
    assert roles_of(db, sid, 'cy@example.com') == []
    set_roles(db, sid, ['admin'])
    assert roles_of(db, sid, 'ana@example.com') == ['access']
    # shared sites
    inv = send_invite(db, sid, 'partner.org', ['admin'], ends=10 ** 7, message='project', now=5000)
    try:
        grant(db, sid, 'person', 'pat@partner.org', guest_of=inv)
        raise AssertionError('guest before acceptance')
    except Refused:
        pass
    answer_invite(db, inv, True, 'boss@partner.org', now=6000)
    grant(db, sid, 'person', 'pat@partner.org', guest_of=inv)
    try:
        grant(db, sid, 'person', 'pat@partner.org', 'editor', guest_of=inv)
        raise AssertionError('role not offered')
    except Refused:
        pass
    grant(db, sid, 'person', 'pat@partner.org', 'admin', guest_of=inv)
    assert roles_of(db, sid, 'pat@partner.org') == ['access', 'admin']
    set_offer(db, inv, [])
    assert roles_of(db, sid, 'pat@partner.org') == ['access']
    assert expire_invites(db, now=10 ** 7 - 3 * 86400) == [(inv, 'ends-soon')]
    assert expire_invites(db, now=10 ** 7 - 2 * 86400) == []
    assert expire_invites(db, now=10 ** 7) == [(inv, 'ended')] and roles_of(db, sid, 'pat@partner.org') == []
    old = send_invite(db, sid, 'other.org', [], now=0)
    assert (old, 'expired') in expire_invites(db, now=INVITE_DAYS * 86400)
    # someone leaving loses every site
    assert people_leaving(db, 'ana@example.com') == [sid] and roles_of(db, sid, 'ana@example.com') == []
    # group grants opened into people, within the right organization; guests marked
    by_org = {'example.com': {'Sales': {'bo@example.com', 'eve@example.org'}}}
    grant(db, sid, 'group', 'Sales')
    w = wanted_roles(db, sid, by_org)
    assert w.get('bo@example.com') == {'access'} and 'eve@example.org' not in w, w
    assert wanted_roles(db, sid, by_org, lambda org: set()) == {}
    assert directory_view([{'EMAIL': 'a@x.org', 'STATE': 'disabled', 'ORGANIZATION': 'x.org', 'UNIT': 'Ops'},
                           {'EMAIL': 'b@x.org', 'STATE': 'removed', 'ORGANIZATION': 'x.org', 'UNIT': ''}],
                          [{'NAME': 'Sales', 'ORGANIZATION': 'x.org', 'MEMBERS': ['a@x.org']}]) == (
        {'x.org': {'Sales': {'a@x.org'}, 'Unit Ops': {'a@x.org'}}}, {'a@x.org': 'suspended'})
    spec = client_spec(db, sid)
    assert spec['clientId'] == 'site-%d' % sid and spec['enabled'] and spec['redirectUris'] == ['https://shop.example.com/*']
    assert spec['directAccessGrantsEnabled'] is False and spec['attributes']['pkce.code.challenge.method'] == 'S256'
    for bad in ('http://shop.example.com/saml', 'https://elsewhere.example.net/saml'):
        try:
            use_saml(db, sid, bad)
            raise AssertionError('accepted ' + bad)
        except Refused:
            pass
    use_saml(db, sid, 'https://shop.example.com/saml/metadata')
    spec = client_spec(db, sid)
    assert spec['protocol'] == 'saml' and spec['clientId'] == 'https://shop.example.com/saml/metadata'
    assert kc_client_id(db, sid) == spec['clientId'] and spec['attributes']['saml_name_id_format'] == 'email'
    use_oidc(db, sid)
    assert kc_client_id(db, sid) == client_id(sid)
    delete(db, sid)
    try:
        _site(db, sid)
        raise AssertionError('deleted site still there')
    except Refused:
        pass
    sid2 = add(db, 'example.org', 'bob', 'Again', 'shop.example.com')
    assert sid2 != sid
    return 'hcp_sites: all checks passed'


if __name__ == '__main__':
    print(test())
    print(test_hooks())
