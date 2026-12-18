"""The directory (HestiaCP kit, Phase 1 of the online directory): Hestia's accounts and mailboxes,
kept in step in a Samba Active Directory domain controller.

    organization    each mail domain: a folder (OU) under OU=Organizations, named after the
                    domain; the Hestia account that holds the domain is its owner (OWNER)
    person          each mailbox: a user, signed in to with its email address; a short Windows
                    name (at most 20 characters) is made from it once and never changes
    service entry   the role and system mailboxes (postmaster, webmaster, abuse, noreply,
                    clamav): a contact, not a person, in the organization's OU=Services
    groups          kept in step by the sync: everyone at each mail domain, each shared mailbox
                    with the people it is shared with, each alias with the mailboxes it goes to,
                    and the organization's three role groups (Organization admins, Help desk,
                    Auditors): the owner's contact mailbox, in its own domain's organization, is an
                    Organization admin by itself,
                    the rest are picked in BezearOps (v-change-directory-role); units, the
                    organization's own folders for its people (v-add-directory-unit), which are
                    also the OU of its certificate requests. Groups without the sync's mark (made
                    by hand or by BezearOps) are never touched.
                    A domain that moves to another Hestia account keeps its organization and people.
    removed         a mailbox that is gone: its person is disabled at once and moved to
                    OU=Removed, and deleted after GRACE_DAYS (30), so the paper trail can still
                    name them. Coming back within that time puts the same person back.

Nobody can sign in with a person made here: each gets a long random password that is never kept.
Passwords move over in Phase 2.

Every object the sync made carries its mark in adminDescription ("hcp-directory:KIND:KEY"), and
the sync only ever changes, moves or deletes objects with that mark.

plan() reads Hestia (what should be) and the directory (what is) and lists what to do; apply()
does it. v-sync-directory runs both (now) or only the first (plan). Every change is written to
the event log (source "directory").

When it runs by itself (v-sync-directory timer, SYNC on): a timer every minute, and a watcher on
Hestia's own command log, so that a change made by any Hestia command is carried over within
seconds, without a line added to Hestia's commands. A run that finds Hestia's files as they were
at the last run does nothing; every 15 minutes it looks at the directory anyway, which also puts
right what was changed there by hand and deletes the removed people whose time is up.

Settings: $HESTIA/conf/directory.conf (NAME=value, no secrets). The sync's own password:
$HESTIA/conf/directory-sync.key (0600, root). Names given out and removals:
/var/lib/hestia-directory/directory.db.
"""
import glob
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import string
import time

try:
    import hcp_security as sec
    HESTIA = sec.HESTIA
except ImportError:          # the tests run without the rest of the kit
    sec = None
    HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')

CONF = os.path.join(HESTIA, 'conf', 'directory.conf')
KEY = os.path.join(HESTIA, 'conf', 'directory-sync.key')
STATE = '/var/lib/hestia-directory'
DB = os.path.join(STATE, 'directory.db')
HOMEDIR = '/home'

GRACE_DAYS = 30
FULL_EVERY = 15 * 60         # a look at the directory at least this often, whatever Hestia did
RETRY_AFTER = 5 * 60         # after a run with failures, or a directory that did not answer
SERVICE_LOCALS = ('postmaster', 'webmaster', 'abuse', 'noreply', 'clamav')
MARK = 'hcp-directory'
SAM_MAX = 20
SAM_BAD = re.compile(r'[^a-z0-9._-]')
SAM_RESERVED = {'administrator', 'guest', 'krbtgt', 'hcp-sync', 'root', 'system', 'everyone'}
CN_MAX = 64                  # the directory's limit on a name (cn)
BRAKE_MIN = 5                # a run that would remove at least this many people,
BRAKE_SHARE = 0.25           # and more than this share of them, waits for "now force"
ROLE_GROUPS = (('org-admins', 'Organization admins'), ('helpdesk', 'Help desk'), ('auditors', 'Auditors'))

DEFAULTS = {
    'MAIN_DOMAIN': '',
    'SIGNIN_NAME': 'id',
    'WINDOWS_NAME': 'corp',
    'DC_ADDRESS': '',        # the domain controller's LAN address
    'DC_HOST': '',           # its name, as in its certificate (dc1.son.example.com)
    'DC_CA': os.path.join(HESTIA, 'conf', 'directory-ca.pem'),
    'SYNC': 'off',           # off | plan | on
    'GRACE_DAYS': str(GRACE_DAYS),
    'DC_CONTAINER': 'dc',    # the Incus container the domain controller runs in (its nightly backup)
    'LAN': '',               # the LAN the domain controller answers (10.10.10.0/27): its firewall
    # mail passwords moving into the directory (hcp_pwmove): off | copy (each password Dovecot
    # accepts is set in the directory too, mail still checks Hestia) | switch (and once a mailbox's
    # password has moved, mail checks the directory for it)
    'PASSWORDS': 'off',
    'SIGNIN_CONTAINER': 'id',  # the Incus container the sign-in service (Keycloak) runs in
    'SIGNIN_ADDRESS': '',      # its private address, where nginx and the kit reach it
    'SIGNIN_DOMAIN': '',       # its public name (v-setup-signin site DOMAIN): sites are given it
}

UAC_ENABLED = 512            # NORMAL_ACCOUNT
UAC_DISABLED = 514           # NORMAL_ACCOUNT | ACCOUNTDISABLE


class Fail(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


# --- settings ---------------------------------------------------------------------------------

def read_conf(path=CONF):
    conf = dict(DEFAULTS)
    try:
        with open(path, encoding='utf-8') as f:
            for line in f:
                m = re.match(r"\s*([A-Z_]+)\s*=\s*'?([^'\n]*)'?\s*$", line)
                if m:
                    conf[m.group(1)] = m.group(2).strip()
    except OSError:
        pass
    for k, check in CHECKS.items():      # a value edited by hand that is not valid counts as not set
        if k in conf and conf[k] != DEFAULTS.get(k) and not check(conf[k]):
            conf[k] = DEFAULTS.get(k, '')
    return conf


def grace_days(conf):
    v = conf.get('GRACE_DAYS', '')
    return int(v) if CHECKS['GRACE_DAYS'](v) else GRACE_DAYS


def _private_ip(v):
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def write_conf(conf, path=CONF):
    tmp = path + '.new'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write('# The directory (HestiaCP kit). Written by the kit; safe to keep anywhere: no secrets.\n')
        for k in sorted(conf):
            f.write("%s='%s'\n" % (k, conf[k]))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
CHECKS = {
    'MAIN_DOMAIN': lambda v: re.fullmatch(r'(?:%s\.)+[a-z]{2,63}' % LABEL, v),
    'SIGNIN_NAME': lambda v: re.fullmatch(LABEL, v),
    'WINDOWS_NAME': lambda v: re.fullmatch(LABEL, v) and len(v) <= 15,      # the short (NetBIOS) name's limit
    # the domain controller is on the LAN: a public address is refused
    'DC_ADDRESS': lambda v: v == '' or bool(re.fullmatch(r'\d{1,3}(?:\.\d{1,3}){3}', v)) and _private_ip(v),
    'DC_HOST': lambda v: v == '' or re.fullmatch(r'(?:%s\.)+[a-z]{2,63}' % LABEL, v),
    # the certificate the DC's own is checked against: only a root-owned file in Hestia's conf folder
    'DC_CA': lambda v: bool(re.fullmatch(re.escape(os.path.join(HESTIA, 'conf')) + r'/[A-Za-z0-9._-]+\.pem', v)) and '..' not in v,
    'SYNC': lambda v: v in ('off', 'plan', 'on'),
    'GRACE_DAYS': lambda v: v.isdigit() and 1 <= int(v) <= 3650,
    'DC_CONTAINER': lambda v: re.fullmatch(LABEL, v),
    'LAN': lambda v: v == '' or _private_net(v),
    'PASSWORDS': lambda v: v in ('off', 'copy', 'switch'),
    'SIGNIN_CONTAINER': lambda v: re.fullmatch(LABEL, v),
    'SIGNIN_ADDRESS': lambda v: v == '' or bool(re.fullmatch(r'\d{1,3}(?:\.\d{1,3}){3}', v)) and _private_ip(v),
    'SIGNIN_DOMAIN': lambda v: v == '' or bool(re.fullmatch(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', v)),
}


def _private_net(v):
    try:
        net = ipaddress.ip_network(v, strict=True)
    except ValueError:
        return False
    return net.version == 4 and net.prefixlen >= 8 and _private_ip(str(net.network_address))
HARD = ('WINDOWS_NAME', 'MAIN_DOMAIN')     # the Windows domain's name: not changed once the sync has run


def set_setting(key, value, db=None, path=CONF):
    """One setting, checked, written to directory.conf. Returns the value kept."""
    key = key.upper()
    value = value.strip() if key == 'DC_CA' else value.strip().lower()
    if key not in CHECKS:
        raise Fail(2, 'the setting is one of: ' + ', '.join(sorted(CHECKS)))
    if not CHECKS[key](value):
        raise Fail(2, '%s: not a valid value' % key)
    conf = read_conf(path)
    if conf.get(key) == value:
        return value
    if key in HARD and conf.get(key) and db is not None and db.execute('SELECT 1 FROM runs WHERE done > 0 LIMIT 1').fetchone():
        raise Fail(2, "%s names the Windows domain and the sync has already run: it is not changed here "
                      "(a new domain means every PC joined again)" % key)
    if key == 'DC_HOST' and value:
        if not conf.get('MAIN_DOMAIN'):
            raise Fail(2, 'set MAIN_DOMAIN first')
        if not value.endswith('.' + realm(conf)):
            raise Fail(2, 'DC_HOST is a name inside %s' % realm(conf))
    if key == 'SYNC' and value != 'off':
        missing = [k for k in ('MAIN_DOMAIN', 'DC_ADDRESS', 'DC_HOST') if not conf.get(k)]
        if missing:
            raise Fail(2, 'set first: ' + ', '.join(missing))
    conf[key] = value
    write_conf(conf, path)
    return value


def realm(conf):
    """son + example.com -> son.example.com"""
    if not conf.get('MAIN_DOMAIN'):
        raise Fail(2, 'MAIN_DOMAIN is not set in %s' % CONF)
    return '%s.%s' % (conf['WINDOWS_NAME'], conf['MAIN_DOMAIN'])


def base_dn(conf):
    return ','.join('DC=' + p for p in realm(conf).split('.'))


# --- what Hestia has ----------------------------------------------------------------------------

def _fields(line):
    return dict(re.findall(r"([A-Z_0-9]+)='([^']*)'", line))


def _lines(path, must=False):
    """The file's lines. A file that is not there reads as empty, unless MUST: then, as any file
    that is there but cannot be read, it stops the run (Hestia half read is never acted on)."""
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return [l for l in f.read().splitlines() if l.strip()]
    except FileNotFoundError:
        if must:
            raise Fail(2, "Hestia's file %s is not there: nothing is changed this run" % path)
        return []
    except OSError as e:
        raise Fail(2, "Hestia's file %s could not be read (%s): nothing is changed this run" % (path, e.strerror))


def _unidn(email):
    """Hestia writes a share's delegate with the domain in its ASCII form (xn--...): the
    domain as Hestia lists it, so that the two match."""
    local, _, domain = email.partition('@')
    if 'xn--' in domain:
        try:
            domain = domain.encode('ascii').decode('idna')
        except (UnicodeError, ValueError):
            pass
    return '%s@%s' % (local, domain) if _ else email


def read_hestia(hestia=HESTIA, homedir=HOMEDIR):
    """{account: {'suspended': bool, 'domains': {domain: {'suspended': bool, 'mailboxes':
    {local: {'suspended', 'aliases': [..], 'name', 'listed'}}, 'shares': [(owner, delegate)]}}}}

    Hestia that cannot be read (no accounts folder, a file there that cannot be opened, a mail
    domain without its file) raises Fail: an empty answer would read as "everyone is gone"."""
    out = {}
    users = os.path.join(hestia, 'data', 'users')
    try:
        names = sorted(os.listdir(users))
    except OSError as e:
        raise Fail(2, "Hestia's accounts (%s) could not be read (%s): nothing is changed this run" % (users, e.strerror))
    for account in names:
        udir = os.path.join(users, account)
        if not os.path.isfile(os.path.join(udir, 'user.conf')):
            continue
        u = {}
        for l in _lines(os.path.join(udir, 'user.conf'), must=True):
            u.update(_fields(l))
        org = {'suspended': u.get('SUSPENDED') == 'yes', 'domains': {}, 'contact': u.get('CONTACT', '').strip().lower()}
        for l in _lines(os.path.join(udir, 'mail.conf')):
            d = _fields(l)
            domain = d.get('DOMAIN', '').lower()
            if not domain:
                continue
            dom = {'suspended': d.get('SUSPENDED') == 'yes', 'mailboxes': {}, 'shares': []}
            for al in _lines(os.path.join(udir, 'mail', domain + '.conf'), must=True):
                a = _fields(al)
                local = a.get('ACCOUNT', '').lower()
                if not local:
                    continue
                dom['mailboxes'][local] = {
                    'suspended': a.get('SUSPENDED') == 'yes',
                    'aliases': sorted({x.strip().lower() for x in a.get('ALIAS', '').split(',') if x.strip()}),
                    'name': '', 'listed': True}
            cdir = os.path.join(homedir, account, 'conf', 'mail', domain)
            for nl in _lines(os.path.join(cdir, 'names')):
                parts = nl.split(':', 2)
                if len(parts) == 3 and parts[0].lower() in dom['mailboxes']:
                    mb = dom['mailboxes'][parts[0].lower()]
                    mb['name'] = parts[2].strip()
                    mb['listed'] = parts[1].split('+')[0] != 'no'
            for sl in _lines(os.path.join(cdir, 'shares')):
                parts = sl.split(':')
                if len(parts) >= 2 and parts[0].lower() in dom['mailboxes']:
                    dom['shares'].append((parts[0].lower(), _unidn(parts[1].lower())))
            org['domains'][domain] = dom
        out[account] = org
    return out


def by_domain(model):
    """Hestia's accounts (read_hestia()) as the directory's organizations: one per mail domain,
    {domain: {'owner': account, 'suspended': the account's, 'contact': the account's contact email
    when it is in this domain, else '', 'domains': {domain: ...}}}. Given organizations already
    (each with an 'owner'), returns them as they are."""
    if all('owner' in org for org in model.values()):
        return model
    out = {}
    for account, org in sorted(model.items()):
        contact = org.get('contact', '')
        for domain, dom in sorted(org['domains'].items()):
            out[domain] = {'owner': account, 'suspended': org['suspended'], 'domains': {domain: dom},
                           'contact': contact if contact.partition('@')[2] == domain else ''}
    return out


def fingerprint(hestia=HESTIA, homedir=HOMEDIR):
    """Changes whenever one of the files read_hestia() reads does."""
    users = os.path.join(hestia, 'data', 'users')
    paths = []
    for pattern in ((users, '*', 'user.conf'), (users, '*', 'mail.conf'), (users, '*', 'mail', '*.conf'),
                    (homedir, '*', 'conf', 'mail', '*', 'names'), (homedir, '*', 'conf', 'mail', '*', 'shares')):
        paths += glob.glob(os.path.join(*pattern))
    h = hashlib.sha256()
    for path in sorted(paths):
        try:
            st = os.stat(path)
        except OSError:
            continue
        h.update(('%s\0%d\0%d\n' % (path, st.st_mtime_ns, st.st_size)).encode())
    return h.hexdigest()


def due(db, fp, now=None):
    """Why a run by itself is due now, or '' when it is not."""
    now = int(now or time.time())
    last = db.execute("SELECT ts, failed FROM runs WHERE mode = 'now' ORDER BY id DESC LIMIT 1").fetchone()
    if last is None:
        return 'the first run'
    mark = db.execute("SELECT value FROM marks WHERE name = 'fingerprint'").fetchone()
    changed = mark is None or mark[0] != fp
    if last[1]:
        # after a failure: a change in Hestia (a suspension) still goes through within a minute
        if changed and now - last[0] >= 60:
            return 'Hestia changed'
        return 'the last run had failures' if now - last[0] >= RETRY_AFTER else ''
    if changed:
        return 'Hestia changed'
    return 'the regular look' if now - last[0] >= FULL_EVERY else ''


def record_failure(db, text, now=None):
    """A run that could not start (the directory did not answer): kept, so that the next try waits."""
    db.execute("INSERT INTO runs (ts, mode, done, failed, detail) VALUES (?, 'now', 0, 1, ?)",
               (int(now or time.time()), json.dumps([{'ACTION': 'connect', 'MARK': '', 'ERROR': text[:300]}])))
    db.execute('DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 2000)')
    db.commit()


# --- names that are given out once ----------------------------------------------------------------

def connect(path=DB):
    if path != ':memory:':
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    new = path == ':memory:' or not os.path.exists(path)
    db = sqlite3.connect(path, timeout=30)
    if new and path != ':memory:':
        os.chmod(path, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS names (key TEXT PRIMARY KEY, sam TEXT UNIQUE NOT NULL, since INTEGER);
        CREATE TABLE IF NOT EXISTS removed (key TEXT PRIMARY KEY, since INTEGER NOT NULL, account TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, ts INTEGER, mode TEXT, done INTEGER,
                                         failed INTEGER, detail TEXT);
        CREATE TABLE IF NOT EXISTS marks (name TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS role_picks (account TEXT NOT NULL, role TEXT NOT NULL, email TEXT NOT NULL,
                                               PRIMARY KEY (account, role, email));
        CREATE TABLE IF NOT EXISTS units (account TEXT NOT NULL, name TEXT NOT NULL, since INTEGER,
                                          PRIMARY KEY (account, name));
        CREATE TABLE IF NOT EXISTS unit_of (email TEXT PRIMARY KEY, account TEXT NOT NULL, unit TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS owners (org TEXT PRIMARY KEY, owner TEXT NOT NULL);
    ''')
    # removed.account: the Hestia account that owned the person's organization when they left
    try:                         # a database made before the column
        db.execute("ALTER TABLE removed ADD COLUMN account TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    return db


def _sam_base(text):
    s = SAM_BAD.sub('', text.lower().replace(' ', '.'))
    s = s.strip('.')
    return s or 'x'


def short_name(db, key, hint, now=None, taken=()):
    """The short Windows name (sAMAccountName) of KEY: given once, kept for good. HINT is the
    mailbox (alice@example.com) or the group's name. Made from the part before @; when that is
    taken, the domain's first label is added; then a number; then a few letters of a hash.
    TAKEN: the short names the directory holds outside the sync (Administrator, Guest, the
    built-in groups, accounts made by hand), never given; a name kept for KEY that turns out to be
    one of them was never usable (its person could not be made), so KEY gets another."""
    taken = {t.lower() for t in taken} | SAM_RESERVED
    row = db.execute('SELECT sam FROM names WHERE key = ?', (key,)).fetchone()
    if row and row[0].lower() not in taken:
        return row[0]
    if row:
        db.execute('DELETE FROM names WHERE key = ?', (key,))
    local, _, domain = hint.partition('@')
    base = _sam_base(local)[:SAM_MAX].rstrip('.') or 'x'
    tries = [base]
    if domain:
        tries.append(('%s.%s' % (base, _sam_base(domain.split('.')[0])))[:SAM_MAX].rstrip('.'))
    for i in range(2, 100):
        suffix = str(i)
        tries.append(base[:SAM_MAX - len(suffix)].rstrip('.') + suffix)
    for i in range(50):
        h = hashlib.sha256(('%s\0%d' % (key, i)).encode()).hexdigest()[:8]
        tries.append('%s.%s' % (base[:SAM_MAX - 9].rstrip('.'), h))
    for t in tries:
        if t in taken:
            continue
        if not db.execute('SELECT 1 FROM names WHERE sam = ?', (t,)).fetchone():
            db.execute('INSERT INTO names (key, sam, since) VALUES (?, ?, ?)', (key, t, int(now or time.time())))
            return t
    raise Fail(2, 'no short name left for %s' % hint)


def adopt(db, have, now=None):
    """The short names the directory already holds are the ones kept: when the record of names
    was lost, nobody is renamed."""
    for mark, e in have.items():
        sam = (e.get('attrs') or {}).get('sAMAccountName') or e.get('sam')
        if sam and mark.split(':', 1)[0] in ('person', 'group'):
            db.execute('INSERT OR IGNORE INTO names (key, sam, since) VALUES (?, ?, ?)', (mark, sam, int(now or time.time())))


# --- what the directory should hold -------------------------------------------------------------

def _ou_dn(*names):
    return ','.join('OU=' + _esc(n) for n in names)


def _cn(value):
    """A name as the directory takes it: at most 64 characters. A longer one keeps its start and
    ends in a few letters of its hash, so two long names never become one."""
    if len(value) <= CN_MAX:
        return value
    return '%s~%s' % (value[:CN_MAX - 9].rstrip(), hashlib.sha256(value.encode()).hexdigest()[:8])


def _esc(value):
    """An RDN value (RFC 4514)."""
    out = ''
    for i, ch in enumerate(value):
        if ch in ',+"\\<>;=' or (i == 0 and ch in '# ') or (i == len(value) - 1 and ch == ' '):
            out += '\\' + ch
        else:
            out += ch
    return out


def desired(model, db, base, now=None, taken=()):
    """{mark: entry}: everything the sync keeps, by its mark. An entry is a dict with 'kind'
    (ou, person, contact, group), 'dn', and its attributes. MODEL: read_hestia() or by_domain()."""
    model = by_domain(model)
    want = {}
    orgs_dn = 'OU=Organizations,' + base
    want['ou:Organizations'] = {'kind': 'ou', 'dn': orgs_dn}
    want['ou:Removed'] = {'kind': 'ou', 'dn': 'OU=Removed,' + base}
    for account, org in sorted(model.items()):
        org_dn = 'OU=%s,%s' % (_esc(account), orgs_dn)
        want['ou:org:' + account] = {'kind': 'ou', 'dn': org_dn, 'account': account, 'owner': org['owner']}
        services = []
        # (ACCOUNT here is the organization: the mail domain)
        # the role groups: the owner's contact mailbox is one of its Organization admins; the
        # rest are picked (role_picks). Only the organization's own people are members.
        mine = {'%s@%s' % (l, dn_) for dn_, dom_ in org['domains'].items() for l in dom_['mailboxes'] if l not in SERVICE_LOCALS}
        for gkey, gname in ROLE_GROUPS:
            key = 'group:%s:%s' % (account, gkey)
            picked = {r[0] for r in db.execute('SELECT email FROM role_picks WHERE account = ? AND role = ?', (account, gkey))}
            if gkey == 'org-admins' and org.get('contact'):
                picked.add(org['contact'])
            want[key] = {'kind': 'group', 'dn': 'CN=%s,%s' % (_esc(gname), org_dn), 'account': account,
                         'name': gname, 'sam': short_name(db, key, '%s-%s' % (account, gkey), now, taken),
                         'members': sorted(picked & mine)}
        # units: folders of the organization's own, each with the people put in it
        units = {}
        for (uname,) in db.execute('SELECT name FROM units WHERE account = ? ORDER BY name', (account,)):
            units[uname] = 'OU=%s,%s' % (_esc(uname), org_dn)
            want['ou:unit:%s:%s' % (account, uname)] = {'kind': 'ou', 'dn': units[uname], 'account': account}
        placed = {r[0]: units[r[1]] for r in db.execute('SELECT email, unit FROM unit_of WHERE account = ?', (account,))
                  if r[1] in units}
        for domain, dom in sorted(org['domains'].items()):
            everyone = []
            aliases = {}
            for local, mb in sorted(dom['mailboxes'].items()):
                email = '%s@%s' % (local, domain)
                off = org['suspended'] or dom['suspended'] or mb['suspended']
                if local in SERVICE_LOCALS:
                    services.append(email)
                    want['contact:' + email] = {
                        'kind': 'contact', 'dn': 'CN=%s,OU=Services,%s' % (_esc(_cn(email)), org_dn),
                        'account': account, 'mail': email,
                        'displayName': mb['name'] or email}
                    continue
                want['person:' + email] = {
                    'kind': 'person', 'dn': 'CN=%s,%s' % (_esc(_cn(email)), placed.get(email, org_dn)), 'account': account,
                    'mail': email, 'userPrincipalName': email,
                    'sam': short_name(db, 'person:' + email, email, now, taken),
                    'displayName': mb['name'] or email, 'disabled': off}
                everyone.append(email)
                for a in mb['aliases']:
                    aliases.setdefault('%s@%s' % (a, domain), []).append(email)
            gkey = 'group:%s:everyone:%s' % (account, domain)
            want[gkey] = {'kind': 'group', 'dn': 'CN=%s,%s' % (_esc(_cn('Everyone at ' + domain)), org_dn),
                          'account': account, 'name': 'Everyone at ' + domain,
                          'sam': short_name(db, gkey, 'all.' + domain, now, taken), 'members': everyone}
            for alias, to in sorted(aliases.items()):
                gkey = 'group:%s:alias:%s' % (account, alias)
                want[gkey] = {'kind': 'group', 'dn': 'CN=%s,%s' % (_esc(_cn('Alias ' + alias)), org_dn),
                              'account': account, 'name': 'Alias ' + alias, 'mail': alias,
                              'sam': short_name(db, gkey, alias, now, taken), 'members': sorted(to)}
            shared = {}
            for owner, delegate in dom['shares']:
                shared.setdefault(owner, set()).add(delegate)
            for owner, delegates in sorted(shared.items()):
                email = '%s@%s' % (owner, domain)
                gkey = 'group:%s:shared:%s' % (account, email)
                want[gkey] = {'kind': 'group', 'dn': 'CN=%s,%s' % (_esc(_cn('Shared ' + email)), org_dn),
                              'account': account, 'name': 'Shared ' + email,
                              'sam': short_name(db, gkey, 'shared.' + owner, now, taken),
                              'members': sorted(delegates)}
        if services:
            want['ou:services:' + account] = {'kind': 'ou', 'dn': 'OU=Services,' + org_dn, 'account': account}
    # members are people: what is not one (a role mailbox, a mailbox that is gone) is dropped
    for e in want.values():
        if e['kind'] == 'group' and e['members'] is not None:
            e['members'] = sorted(m for m in e['members'] if 'person:' + m in want)
    return want


# --- comparing ------------------------------------------------------------------------------------

def _person_attrs(e):
    return {'displayName': e['displayName'], 'mail': e['mail'], 'userPrincipalName': e['userPrincipalName'],
            'sAMAccountName': e['sam']}


def retire_moved(model, have, db, now=None):
    """Organizations are mail domains, and a domain that moves to another Hestia account (a live
    move: its people are there) keeps its organization, people and picks. Not carried over to a new
    owner, though, is what a domain left behind when it was deleted: a person waiting in
    OU=Removed whose organization now has another owner than when they left is retired (renamed in
    the record of names, disabled, taken out of every group, moved and deleted after the grace
    period) and a new person is made; and an organization whose folder was gone comes back under a
    new owner without the old role picks and units. A person found in another organization's
    folder than their domain's (the earlier one-per-account layout) is retired the same way.
    Records each organization's owner. Changes HAVE and DB."""
    model = by_domain(model)
    now = int(now or time.time())
    recorded = dict(db.execute('SELECT org, owner FROM owners').fetchall())
    for org, o in model.items():
        if 'ou:org:' + org not in have and recorded.get(org) not in (None, o['owner']):
            for table in ('role_picks', 'units', 'unit_of'):
                db.execute('DELETE FROM %s WHERE account = ?' % table, (org,))
    wanted = {}
    for org, o in model.items():
        for domain, dom in o['domains'].items():
            for local in dom['mailboxes']:
                if local not in SERVICE_LOCALS:
                    wanted['person:%s@%s' % (local, domain)] = org
    removed_dn = (have.get('ou:Removed') or {}).get('dn', '').lower()
    for mark in [m for m in have if m.startswith('person:')]:
        org = wanted.get(mark)
        if org is None:
            continue                                   # not wanted any more: the usual removal
        parent = have[mark]['dn'].split(',', 1)[1].lower()
        if parent == removed_dn:
            row = db.execute('SELECT account FROM removed WHERE key = ?', (mark,)).fetchone()
            if not row or not row[0] or row[0] == model[org]['owner']:
                continue                               # back with the same owner: the same person
        elif _org_of(have[mark]['dn']) == org:
            continue
        new = 'retired:%s:%d' % (mark[7:], now)
        db.execute('UPDATE names SET key = ? WHERE key = ?', (new, mark))
        db.execute('DELETE FROM removed WHERE key = ?', (mark,))
        have[new] = have.pop(mark)
        have[new]['retire_from'] = mark
    for org, o in model.items():
        db.execute('INSERT OR REPLACE INTO owners (org, owner) VALUES (?, ?)', (org, o['owner']))


def _rebase(dn, old, new):
    if dn.lower() == old.lower():
        return new
    if dn.lower().endswith(',' + old.lower()):
        return dn[:len(dn) - len(old)] + new
    return dn


def plan(want, have, db, now=None, grace_days=GRACE_DAYS, skip=()):
    """What to do, in order: a list of (action, mark, details). HAVE: {mark: entry} read from the
    directory (entries with the sync's mark only), with 'dn', and for people 'attrs', 'disabled',
    for groups 'members' (as emails), 'name'. SKIP: marks left alone this run (two objects carry
    the mark, or one sits outside the sync's two folders)."""
    now = int(now or time.time())
    want = {m: e for m, e in want.items() if m not in skip}
    have = {m: dict(e) for m, e in have.items() if m not in skip}
    acts = []
    # folders first, parents before children
    for mark, e in sorted(want.items(), key=lambda kv: kv[1]['dn'].count(',')):
        if e['kind'] == 'ou' and mark not in have:
            acts.append(('create_ou', mark, {'dn': e['dn']}))
    # an organization's folder renamed or moved by hand goes back, with what is in it
    for mark, e in sorted(want.items()):
        h = have.get(mark)
        if e['kind'] == 'ou' and mark.startswith('ou:org:') and h and h['dn'].lower() != e['dn'].lower():
            old = h['dn']
            acts.append(('move', mark, {'dn': old, 'to': e['dn']}))
            for x in have.values():
                x['dn'] = _rebase(x['dn'], old, e['dn'])
    # people who changed organization: the old one is retired first, before the new one is made
    for mark, h in sorted(have.items()):
        if mark.startswith('retired:') and h.get('retire_from'):
            email = mark.split(':')[1]
            to = 'CN=%s,%s' % (_esc(_cn('%s retired %s' % (email, mark.rsplit(':', 1)[1]))), want['ou:Removed']['dn'])
            acts.append(('retire', mark, {'dn': h['dn'], 'to': to}))
    for mark, e in sorted(want.items()):
        h = have.get(mark)
        if e['kind'] == 'person':
            if h is None:
                acts.append(('create_person', mark, {'dn': e['dn'], 'attrs': _person_attrs(e), 'disabled': e['disabled']}))
                if db.execute('SELECT 1 FROM removed WHERE key = ?', (mark,)).fetchone():
                    acts.append(('unmark_removed', mark, {}))      # a record that outlived its person
                continue
            if h['dn'].lower() != e['dn'].lower():
                acts.append(('move', mark, {'dn': h['dn'], 'to': e['dn']}))
            if db.execute('SELECT 1 FROM removed WHERE key = ?', (mark,)).fetchone():
                acts.append(('unmark_removed', mark, {}))
            changed = {k: v for k, v in _person_attrs(e).items() if (h.get('attrs') or {}).get(k) != v}
            if changed:
                acts.append(('update', mark, {'dn': e['dn'], 'attrs': changed}))
            if bool(h.get('disabled')) != bool(e['disabled']):
                acts.append(('disable' if e['disabled'] else 'enable', mark, {'dn': e['dn']}))
        elif e['kind'] == 'contact':
            if h is None:
                acts.append(('create_contact', mark, {'dn': e['dn'], 'attrs': {'mail': e['mail'], 'displayName': e['displayName']}}))
            else:
                if h['dn'].lower() != e['dn'].lower():
                    acts.append(('move', mark, {'dn': h['dn'], 'to': e['dn']}))
                changed = {k: e[k] for k in ('mail', 'displayName') if (h.get('attrs') or {}).get(k) != e[k]}
                if changed:
                    acts.append(('update', mark, {'dn': e['dn'], 'attrs': changed}))
    for mark, e in sorted(want.items()):
        if e['kind'] != 'group':
            continue
        h = have.get(mark)
        if h is None:
            acts.append(('create_group', mark, {'dn': e['dn'], 'sam': e['sam'], 'mail': e.get('mail', '')}))
        elif h['dn'].lower() != e['dn'].lower():
            acts.append(('move', mark, {'dn': h['dn'], 'to': e['dn']}))
        if e['members'] is not None and sorted((h or {}).get('members') or []) != e['members']:
            acts.append(('set_members', mark, {'dn': e['dn'], 'members': e['members']}))
    # what is no longer wanted
    org_of = {e['dn'].lower(): m[7:] for m, e in have.items() if m.startswith('ou:org:')}
    for mark, h in sorted(have.items()):
        if mark in want or h.get('retire_from'):
            continue
        kind = mark.split(':', 1)[0]
        if kind in ('person', 'retired'):
            since = db.execute('SELECT since FROM removed WHERE key = ?', (mark,)).fetchone()
            if since is None:
                to = 'CN=%s,%s' % (h['dn'].split(',', 1)[0][3:], want['ou:Removed']['dn'])
                org = org_of.get(h['dn'].split(',', 1)[1].lower(), '') or _org_of(h['dn'])
                owner = db.execute('SELECT owner FROM owners WHERE org = ?', (org,)).fetchone()
                acts.append(('remove', mark, {'dn': h['dn'], 'to': to, 'account': owner[0] if owner else org}))
            elif now - since[0] >= grace_days * 86400:
                acts.append(('delete', mark, {'dn': h['dn']}))
        elif kind in ('group', 'contact'):
            acts.append(('delete', mark, {'dn': h['dn']}))
        elif kind == 'ou':
            acts.append(('delete_if_empty', mark, {'dn': h['dn']}))
    # deleting folders last, children before parents
    tail = [a for a in acts if a[0] == 'delete_if_empty']
    acts = [a for a in acts if a[0] != 'delete_if_empty']
    acts += sorted(tail, key=lambda a: -a[2]['dn'].count(','))
    return acts


# --- doing ----------------------------------------------------------------------------------------

def _password():
    alphabet = string.ascii_letters + string.digits + '!#%+-.:=?@_'
    while True:
        p = ''.join(secrets.choice(alphabet) for _ in range(64))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p)
                and any(not c.isalnum() for c in p)):
            return p


TOP_FOLDERS = ('ou:Organizations', 'ou:Removed')


def apply(acts, backend, db, log=None, now=None, want=None):
    """Does ACTS through BACKEND. Returns (done, failed): a failure is recorded and the rest goes
    on, except that what depends on it is skipped: what is inside a folder that could not be made
    or moved, the later steps for an object whose earlier step failed (so a failed move never
    leaves the next change to land on another object at the wanted place), and people who could
    not be made, as members of a group."""
    now = int(now or time.time())
    done, failed = [], []
    bad_parents = []
    bad_marks = set()
    for act, mark, d in acts:
        dn = d.get('dn', '')
        if any(dn.lower().endswith(p) or d.get('to', '').lower().endswith(p) for p in bad_parents):
            failed.append((act, mark, 'its folder could not be made'))
            bad_marks.add(mark)
            continue
        if mark in bad_marks:
            failed.append((act, mark, 'an earlier step for it failed'))
            continue
        try:
            if act == 'create_ou':
                try:
                    backend.create_ou(dn, mark)
                except Exception:
                    # the two top folders made by the setup without the mark are taken over
                    if mark not in TOP_FOLDERS or not backend.mark_if_unmarked(dn, mark):
                        raise
            elif act == 'create_person':
                backend.create_person(dn, mark, d['attrs'], _password(), d['disabled'])
            elif act == 'create_contact':
                backend.create_contact(dn, mark, d['attrs'])
            elif act == 'create_group':
                backend.create_group(dn, mark, d['sam'], d.get('mail', ''))
            elif act == 'update':
                backend.update(dn, d['attrs'])
            elif act in ('disable', 'enable'):
                backend.set_disabled(dn, act == 'disable')
            elif act == 'move':
                backend.move(d['dn'], d['to'])
            elif act == 'set_members':
                members = [m for m in d['members'] if 'person:' + m not in bad_marks]
                dns = [want['person:' + m]['dn'] for m in members] if want else members
                backend.set_members(dn, dns)
            elif act == 'remove':
                backend.set_disabled(dn, True)
                if dn.lower() != d['to'].lower():
                    backend.move(dn, d['to'])
                db.execute('INSERT OR REPLACE INTO removed (key, since, account) VALUES (?, ?, ?)',
                           (mark, now, d.get('account', '')))
            elif act == 'retire':
                backend.set_disabled(dn, True)
                # the sign-in name is unique in the directory and goes to the new person: the retired
                # one keeps the address only in its name (CN "... retired TIME")
                backend.update(dn, {'userPrincipalName': '', 'mail': ''})
                backend.drop_memberships(dn)
                backend.set_mark(dn, mark)
                backend.move(dn, d['to'])
                db.execute('INSERT OR REPLACE INTO removed (key, since, account) VALUES (?, ?, ?)', (mark, now, ''))
            elif act == 'unmark_removed':
                db.execute('DELETE FROM removed WHERE key = ?', (mark,))
            elif act == 'delete':
                backend.delete(dn)
                db.execute('DELETE FROM removed WHERE key = ?', (mark,))
            elif act == 'delete_if_empty':
                if not backend.delete_if_empty(dn):
                    continue
            else:
                raise Fail(2, 'unknown action ' + act)
        except Exception as e:  # one object failing does not stop the others
            failed.append((act, mark, str(e)[:300]))
            bad_marks.add(mark)
            if act == 'create_ou':
                bad_parents.append(',' + dn.lower())
            elif act == 'move' and mark.startswith('ou:'):
                bad_parents.append(',' + d['to'].lower())
            continue
        done.append((act, mark))
        if log:
            try:                 # the change is made: a log that fails does not undo it
                log(act, mark, d)
            except Exception:
                pass
    db.commit()
    return done, failed


# --- the directory itself -------------------------------------------------------------------------

def collect(items, base):
    """{mark: entry} from [(mark, entry)] read from the directory, keeping only what the sync may
    touch: the two top folders and what is inside them. A mark found on two objects, or on an
    object elsewhere in the domain, is left alone and listed in the second value (conflicts)."""
    top = ['ou=organizations,' + base.lower(), 'ou=removed,' + base.lower()]
    have, seen, conflicts = {}, {}, set()
    for mark, e in items:
        dn = e['dn'].lower()
        if not any(dn == t or dn.endswith(',' + t) for t in top):
            conflicts.add(mark)
            continue
        if mark in seen:
            conflicts.add(mark)
        seen[mark] = e
    for mark, e in seen.items():
        if mark not in conflicts:
            have[mark] = e
    return have, sorted(conflicts)


class FakeBackend:
    """A directory in memory, for the tests: what the LDAP backend does, without Samba."""

    def __init__(self):
        self.objects = {}        # dn.lower() -> dict

    def _parent_exists(self, dn):
        parent = dn.split(',', 1)[1].lower()
        if parent.startswith('dc='):
            return True
        return parent in self.objects

    def _add(self, dn, obj):
        if dn.lower() in self.objects:
            raise Fail(4, 'already there: ' + dn)
        if not self._parent_exists(dn):
            raise Fail(3, 'no parent for ' + dn)
        obj['dn'] = dn
        self.objects[dn.lower()] = obj

    def create_ou(self, dn, mark):
        self._add(dn, {'kind': 'ou', 'mark': mark})

    def create_person(self, dn, mark, attrs, password, disabled):
        sams = {o.get('attrs', {}).get('sAMAccountName') for o in self.objects.values()}
        if attrs['sAMAccountName'] in sams:
            raise Fail(4, 'short name taken: ' + attrs['sAMAccountName'])
        # as Samba: a sign-in name (userPrincipalName) is held by one object only
        upns = {(o.get('attrs') or {}).get('userPrincipalName', '').lower() for o in self.objects.values()} - {''}
        if attrs.get('userPrincipalName', '').lower() in upns:
            raise Fail(4, 'userPrincipalName already in use: ' + attrs['userPrincipalName'])
        self._add(dn, {'kind': 'person', 'mark': mark, 'attrs': dict(attrs), 'disabled': disabled,
                       'has_password': bool(password)})

    def create_contact(self, dn, mark, attrs):
        self._add(dn, {'kind': 'contact', 'mark': mark, 'attrs': dict(attrs)})

    def create_group(self, dn, mark, sam, mail):
        if sam in {o.get('sam') for o in self.objects.values()}:
            raise Fail(4, 'short name taken: ' + sam)
        self._add(dn, {'kind': 'group', 'mark': mark, 'sam': sam, 'mail': mail, 'members': []})

    def update(self, dn, attrs):
        for k, v in attrs.items():
            if v in ('', None):
                self.objects[dn.lower()]['attrs'].pop(k, None)
            else:
                self.objects[dn.lower()]['attrs'][k] = v

    def find(self, mark):
        found = [o['dn'] for o in self.objects.values() if o.get('mark') == mark]
        return found[0] if len(found) == 1 else None

    def set_disabled(self, dn, disabled):
        self.objects[dn.lower()]['disabled'] = disabled

    def taken(self):
        out = set()
        for o in self.objects.values():
            if not o.get('mark'):
                sam = (o.get('attrs') or {}).get('sAMAccountName') or o.get('sam')
                if sam:
                    out.add(sam.lower())
        return out

    def mark_if_unmarked(self, dn, mark):
        o = self.objects.get(dn.lower())
        if o is None or o.get('mark') or o['kind'] != 'ou':
            return False
        o['mark'] = mark
        return True

    def set_mark(self, dn, mark):
        self.objects[dn.lower()]['mark'] = mark

    def get(self, dn):
        """One object's attributes, the photo's bytes included."""
        o = self.objects.get(dn.lower())
        return dict(o['attrs']) if o else {}

    def drop_memberships(self, dn):
        for o in self.objects.values():
            if o['kind'] == 'group':
                o['members'] = [m for m in o['members'] if m.lower() != dn.lower()]

    def move(self, dn, to):
        """As the directory does: what is inside a folder moves with it."""
        if to.lower() in self.objects and to.lower() != dn.lower():
            raise Fail(4, 'already there: ' + to)
        if not self._parent_exists(to):
            raise Fail(3, 'no parent for ' + to)
        moved = {}
        for k in [k for k in self.objects if k == dn.lower() or k.endswith(',' + dn.lower())]:
            obj = self.objects.pop(k)
            obj['dn'] = _rebase(obj['dn'], dn, to)
            moved[k] = obj['dn']
            self.objects[obj['dn'].lower()] = obj
        for o in self.objects.values():
            if o['kind'] == 'group':
                o['members'] = [moved.get(m.lower(), m) for m in o['members']]

    def set_members(self, dn, member_dns):
        self.objects[dn.lower()]['members'] = list(member_dns)

    def delete(self, dn):
        self.objects.pop(dn.lower())
        for o in self.objects.values():
            if o['kind'] == 'group':
                o['members'] = [m for m in o['members'] if m.lower() != dn.lower()]

    def delete_if_empty(self, dn):
        if any(k.endswith(',' + dn.lower()) for k in self.objects):
            return False
        self.objects.pop(dn.lower(), None)
        return True

    def read(self, base=None):
        """{mark: entry}, as plan() wants it. BASE: only the sync's two folders are read, and
        doubled marks are set aside in self.conflicts."""
        by_dn = {o['dn'].lower(): o for o in self.objects.values()}
        items = []
        for o in self.objects.values():
            if not o.get('mark'):
                continue
            e = {'dn': o['dn']}
            if o['kind'] in ('person', 'contact'):
                e['attrs'] = dict(o['attrs'])
                e['disabled'] = o.get('disabled', False)
            if o['kind'] == 'group':
                e['sam'] = o['sam']
                e['members'] = [by_dn[m.lower()]['attrs']['mail'] for m in o['members']
                                if m.lower() in by_dn and by_dn[m.lower()]['kind'] == 'person']
            items.append((o['mark'], e))
        if base is None:
            self.conflicts = []
            return dict(items)
        have, self.conflicts = collect(items, base)
        return have


def _many(value):
    return [] if value in (None, '') else list(value) if isinstance(value, (list, tuple)) else [value]


def _one(value):
    """Without the server's schema every value comes back as a list."""
    v = _many(value)
    v = v[0] if v else ''
    return v.decode('utf-8', 'replace') if isinstance(v, bytes) else str(v)


def _lenient_strict_x509():
    """Python 3.13 and later check certificates in strict mode by default, which turns down the one
    Samba makes for itself (it has no Authority Key Identifier). ldap3 builds its TLS context with
    ssl.create_default_context: the version ldap3 uses clears only that strict flag. The certificate
    is still checked against the DC's own CA file and name."""
    import ssl
    import ldap3.core.tls as lt
    strict = getattr(ssl, 'VERIFY_X509_STRICT', 0)
    if not strict or getattr(lt.create_default_context, 'hcp_lenient', False):
        return
    made = lt.create_default_context

    def create_default_context(*a, **k):
        ctx = made(*a, **k)
        ctx.verify_flags &= ~strict
        return ctx
    create_default_context.hcp_lenient = True
    lt.create_default_context = create_default_context


class LdapBackend:
    """Samba's domain controller over LDAPS, signed in as the sync's own account (hcp-sync), which
    may only change OU=Organizations and OU=Removed. Needs python3-ldap3."""

    def __init__(self, conf, password=None):
        import ldap3
        import ldap3.core.exceptions
        self.ldap3 = ldap3
        import ssl
        host = conf.get('DC_ADDRESS') or conf.get('DC_HOST') or realm(conf)
        user = 'hcp-sync@' + realm(conf)
        if password is None:
            with open(KEY, encoding='utf-8') as f:
                password = f.read().strip()
        _lenient_strict_x509()
        # the certificate is checked against the DC's name, whatever address it is reached at
        names = [n for n in (conf.get('DC_HOST'), conf.get('DC_ADDRESS')) if n]
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=conf.get('DC_CA') or DEFAULTS['DC_CA'],
                        valid_names=names or None)
        server = ldap3.Server(host, port=636, use_ssl=True, tls=tls, get_info=ldap3.NONE, connect_timeout=10)
        self.c = ldap3.Connection(server, user=user, password=password, auto_bind=True, raise_exceptions=True,
                                  receive_timeout=60)
        self.base = base_dn(conf)

    def close(self):
        try:
            self.c.unbind()
        except Exception:
            pass

    def _mark(self, mark):
        return '%s:%s' % (MARK, mark)

    def create_ou(self, dn, mark):
        self.c.add(dn, ['top', 'organizationalUnit'], {'adminDescription': self._mark(mark)})

    def create_person(self, dn, mark, attrs, password, disabled):
        a = dict(attrs)
        a['adminDescription'] = self._mark(mark)
        a['userAccountControl'] = UAC_DISABLED
        self.c.add(dn, ['top', 'person', 'organizationalPerson', 'user'], a)
        self.c.modify(dn, {'unicodePwd': [(self.ldap3.MODIFY_REPLACE, [('"%s"' % password).encode('utf-16-le')])]})
        if not disabled:
            self.set_disabled(dn, False)

    def create_contact(self, dn, mark, attrs):
        a = dict(attrs)
        a['adminDescription'] = self._mark(mark)
        self.c.add(dn, ['top', 'person', 'organizationalPerson', 'contact'], a)

    def create_group(self, dn, mark, sam, mail):
        a = {'sAMAccountName': sam, 'groupType': -2147483646}        # global security group
        if mark:                 # a group made by hand has no mark: the sync leaves it alone
            a['adminDescription'] = self._mark(mark)
        if mail:
            a['mail'] = mail
        self.c.add(dn, ['top', 'group'], a)

    def update(self, dn, attrs):
        put = {k: [(self.ldap3.MODIFY_REPLACE, [v])] for k, v in attrs.items() if v not in ('', None)}
        if put:
            self.c.modify(dn, put)
        # emptied: deleted (Samba refuses a replace with no value for some, userPrincipalName among
        # them); one that is not there is already as wanted
        for k in [k for k, v in attrs.items() if v in ('', None)]:
            try:
                self.c.modify(dn, {k: [(self.ldap3.MODIFY_DELETE, [])]})
            except self.ldap3.core.exceptions.LDAPNoSuchAttributeResult:
                pass

    def find(self, mark):
        flt = '(adminDescription=%s)' % self.ldap3.utils.conv.escape_filter_chars(self._mark(mark))
        self.c.search(self.base, flt, attributes=[], size_limit=2)
        rows = [r for r in self.c.response if r.get('type') == 'searchResEntry']
        if len(rows) != 1:
            return None
        have, _ = collect([(mark, {'dn': rows[0]['dn']})], self.base)
        return rows[0]['dn'] if have else None

    def taken(self):
        """The short names held by objects without the sync's mark (built-in and by hand)."""
        gen = self.c.extend.standard.paged_search(self.base, '(sAMAccountName=*)',
                                                  attributes=['sAMAccountName', 'adminDescription'],
                                                  paged_size=500, generator=True)
        out = set()
        for r in gen:
            if r.get('type') != 'searchResEntry':
                continue
            a = r['attributes']
            if not _one(a.get('adminDescription')).startswith(MARK + ':'):
                out.add(_one(a.get('sAMAccountName')).lower())
        return out

    def mark_if_unmarked(self, dn, mark):
        self.c.search(dn, '(objectClass=organizationalUnit)', search_scope=self.ldap3.BASE,
                      attributes=['adminDescription'])
        rows = [r for r in self.c.response if r.get('type') == 'searchResEntry']
        if len(rows) != 1 or _one(rows[0]['attributes'].get('adminDescription')):
            return False
        self.c.modify(dn, {'adminDescription': [(self.ldap3.MODIFY_REPLACE, [self._mark(mark)])]})
        return True

    def set_mark(self, dn, mark):
        self.c.modify(dn, {'adminDescription': [(self.ldap3.MODIFY_REPLACE, [self._mark(mark)])]})

    def get(self, dn):
        """One object's profile attributes, the photo's bytes included."""
        self.c.search(dn, '(objectClass=*)', search_scope=self.ldap3.BASE,
                      attributes=['displayName', 'title', 'department', 'telephoneNumber', 'manager', 'thumbnailPhoto'])
        rows = [r for r in self.c.response if r.get('type') == 'searchResEntry']
        if not rows:
            return {}
        out = {k: _one(rows[0]['attributes'].get(k)) for k in ('displayName', 'title', 'department', 'telephoneNumber', 'manager')}
        photo = (rows[0].get('raw_attributes') or {}).get('thumbnailPhoto')
        out['thumbnailPhoto'] = photo[0] if photo else b''
        return {k: v for k, v in out.items() if v}

    def drop_memberships(self, dn):
        esc = self.ldap3.utils.conv.escape_filter_chars(dn)
        self.c.search(self.base, '(&(objectClass=group)(member=%s))' % esc, attributes=[])
        for r in [r for r in self.c.response if r.get('type') == 'searchResEntry']:
            self.c.modify(r['dn'], {'member': [(self.ldap3.MODIFY_DELETE, [dn])]})

    def set_disabled(self, dn, disabled):
        self.c.modify(dn, {'userAccountControl': [(self.ldap3.MODIFY_REPLACE, [UAC_DISABLED if disabled else UAC_ENABLED])]})

    def move(self, dn, to):
        rdn, _, parent = to.partition(',')
        self.c.modify_dn(dn, rdn, new_superior=parent)

    def set_members(self, dn, member_dns):
        self.c.modify(dn, {'member': [(self.ldap3.MODIFY_REPLACE, list(member_dns))]})

    def delete(self, dn):
        self.c.delete(dn)

    def delete_if_empty(self, dn):
        self.c.search(dn, '(objectClass=*)', search_scope=self.ldap3.LEVEL, attributes=[], size_limit=1)
        if self.c.entries:
            return False
        self.c.delete(dn)
        return True

    def read(self, base=None):
        flt = '(adminDescription=%s:*)' % MARK
        attrs = ['adminDescription', 'objectClass', 'displayName', 'mail', 'userPrincipalName',
                 'sAMAccountName', 'userAccountControl', 'member', 'title', 'department', 'telephoneNumber',
                 'manager', 'thumbnailPhoto']
        gen = self.c.extend.standard.paged_search(self.base, flt, attributes=attrs, paged_size=500, generator=True)
        rows = [r for r in gen if r.get('type') == 'searchResEntry']
        mail_of = {r['dn'].lower(): _one(r['attributes'].get('mail')) for r in rows}
        items = []
        for r in rows:
            a = r['attributes']
            mark = _one(a.get('adminDescription'))[len(MARK) + 1:]
            classes = [str(c).lower() for c in _many(a.get('objectClass'))]
            e = {'dn': r['dn']}
            if 'user' in classes or 'contact' in classes:
                e['attrs'] = {k: _one(a.get(k)) for k in ('displayName', 'mail', 'userPrincipalName', 'sAMAccountName',
                                                           'title', 'department', 'telephoneNumber', 'manager')
                              if _one(a.get(k))}
                if _one(a.get('thumbnailPhoto')):
                    e['attrs']['thumbnailPhoto'] = True     # whether there is one; the page never gets the bytes
                e['disabled'] = bool(int(_one(a.get('userAccountControl')) or 0) & 2)
            if 'group' in classes:
                e['sam'] = _one(a.get('sAMAccountName'))
                e['members'] = [mail_of[m.lower()] for m in _many(a.get('member')) if mail_of.get(m.lower())]
            items.append((mark, e))
        have, self.conflicts = collect(items, self.base)
        return have


def open_backend(conf):
    """The sign-in to the directory. A missing package or sign-in is E_NOTEXIST (3); a directory
    that refuses the sync's password is E_INVALID (2); one that does not answer is E_CONNECT (15),
    which v-sync-directory records so that the next try waits."""
    try:
        with open(KEY, encoding='utf-8') as f:
            password = f.read().strip()
    except OSError:
        raise Fail(3, "the sync's sign-in is not made yet (%s)" % KEY)
    try:
        return LdapBackend(conf, password)
    except ImportError:
        raise Fail(3, 'python3-ldap3 is not installed')
    except Fail:
        raise
    except Exception as e:
        text = str(e)[:200] or type(e).__name__
        if 'invalidCredentials' in text or 'invalid credentials' in text.lower():
            raise Fail(2, "the directory refused the sync's sign-in (hcp-sync): %s" % text)
        raise Fail(15, 'the directory did not answer: %s' % text)


def note(detail, account='', mailbox='', actor=''):
    """What was done by hand, into the event log."""
    try:
        import hcp_events as ev
    except ImportError:
        return
    edb = ev.connect()
    ev.add(edb, int(time.time()), 'directory', 'directory', account=account, mailbox=mailbox, actor=actor or 'root',
           detail=detail, merge=False)
    edb.commit()
    edb.close()


# --- one run --------------------------------------------------------------------------------------

def _event_log():
    """A writer into the event log, or None when the kit's event log is not there (the tests)."""
    try:
        import hcp_events as ev
    except ImportError:
        return None
    edb = ev.connect()

    def log(act, mark, d):
        kind, _, key = mark.partition(':')
        mailbox = key if kind in ('person', 'contact') else ''
        account = key.split(':')[0] if kind == 'group' else key.split(':')[-1] if kind == 'ou' and ':' in key else ''
        ev.add(edb, int(time.time()), 'directory', 'directory', account=account, mailbox=mailbox, actor='sync',
               detail='%s %s' % (act, d.get('to') or d.get('dn', '')), merge=False)
        edb.commit()
    return log


def run(mode='plan', conf=None, backend=None, db=None, model=None, now=None, log=None, fp=None, force=False):
    """MODE plan: what would be done, nothing changed. now: done. LOG: a writer for each change
    (the event log when not given; False for none). FP: Hestia's fingerprint, taken before this
    run read Hestia, kept when the run is done. FORCE: a run that would remove many people goes
    ahead (the brake). Returns a dict for the commands and BezearOps."""
    conf = conf or read_conf()
    db = db or connect()
    if conf.get('SYNC') == 'off' or (mode == 'now' and conf.get('SYNC') != 'on'):
        raise Fail(2, 'the sync is %s: v-change-directory-setting SYNC %s first'
                   % (conf.get('SYNC'), 'on' if mode == 'now' else 'plan'))
    model = by_domain(model if model is not None else read_hestia())
    backend = backend or open_backend(conf)
    base = base_dn(conf)
    try:
        have = backend.read(base)
        taken = backend.taken()
    except Fail:
        raise
    except Exception as e:
        raise Fail(15, 'the directory did not answer: %s' % (str(e)[:200] or type(e).__name__))
    conflicts = list(getattr(backend, 'conflicts', []) or [])
    adopt(db, have, now)
    retire_moved(model, have, db, now)
    want = desired(model, db, base, now, taken)
    acts = plan(want, have, db, now, grace_days(conf), skip=set(conflicts))
    out = {'MODE': mode, 'REALM': realm(conf), 'PEOPLE': sum(1 for e in want.values() if e['kind'] == 'person'),
           'GROUPS': sum(1 for e in want.values() if e['kind'] == 'group'),
           'SERVICES': sum(1 for e in want.values() if e['kind'] == 'contact'),
           'ORGANIZATIONS': sum(1 for k in want if k.startswith('ou:org:')),
           'CONFLICTS': conflicts,
           'ACTIONS': [{'ACTION': a, 'MARK': m, 'DN': d.get('to') or d.get('dn', '')} for a, m, d in acts]}
    # the brake: Hestia read wrong (or a mass deletion) is not carried out without a person's word
    present = sum(1 for m, e in have.items() if m.startswith('person:') and ',ou=removed,' not in e['dn'].lower())
    leaving = sum(1 for a, m, d in acts if a in ('remove', 'retire'))
    out['REMOVING'] = leaving
    brake = (leaving >= BRAKE_MIN and leaving > BRAKE_SHARE * max(present, 1)) or (present >= 2 and leaving >= present)
    if mode == 'now' and not force and brake:
        db.rollback()
        raise Fail(2, 'this run would remove %d of %d people: nothing was changed. If that is right: '
                      'v-sync-directory now force' % (leaving, present))
    if mode == 'now':
        done, failed = apply(acts, backend, db, _event_log() if log is None else (log or None), now, want)
        failed += [('conflict', m, 'the mark is on two objects, or on one outside the sync\'s folders: left alone') for m in conflicts]
        out['DONE'] = len(done)
        out['FAILED'] = [{'ACTION': a, 'MARK': m, 'ERROR': err} for a, m, err in failed]
        db.execute('INSERT INTO runs (ts, mode, done, failed, detail) VALUES (?, ?, ?, ?, ?)',
                   (int(now or time.time()), mode, len(done), len(failed), json.dumps(out['FAILED'][:20])))
        db.execute('DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 2000)')
        if fp:
            db.execute("INSERT OR REPLACE INTO marks (name, value) VALUES ('fingerprint', ?)", (fp,))
        db.commit()
    else:
        db.rollback()            # a plan gives out no names
    return out


# --- reading it back, and what is done by hand ----------------------------------------------------

def _org_of(dn):
    m = re.search(r',OU=((?:[^,\\]|\\.)+),OU=Organizations,', dn, re.I)
    return re.sub(r'\\(.)', r'\1', m.group(1)) if m else ''


def _unit_of(dn):
    """The unit a person's DN puts them in (OU=unit,OU=account,OU=Organizations), or ''."""
    m = re.match(r'CN=(?:[^,\\]|\\.)+,OU=((?:[^,\\]|\\.)+),OU=(?:[^,\\]|\\.)+,OU=Organizations,', dn, re.I)
    return re.sub(r'\\(.)', r'\1', m.group(1)) if m else ''


def owners(db=None):
    """{organization: its Hestia account}, as the last run recorded it ({} before the first run;
    no database is made for asking)."""
    if db is None:
        if not os.path.exists(DB):
            return {}
        db = connect()
    return dict(db.execute('SELECT org, owner FROM owners').fetchall())


def scoped(rows, owner_of, which='', only=None):
    """ROWS (people() or groups()) with OWNER added; WHICH: an organization or a Hestia account;
    ONLY: just the organizations of these Hestia accounts."""
    out = []
    for r in rows:
        r = dict(r, OWNER=owner_of.get(r['ORGANIZATION'], ''))
        if which and which not in (r['ORGANIZATION'], r['OWNER']):
            continue
        if only is not None and r['OWNER'] not in only:
            continue
        out.append(r)
    return out


def people(have, account=''):
    """The people the sync keeps, for the commands: [{EMAIL, NAME, SHORT, ORGANIZATION, STATE, TITLE,
    DEPARTMENT, PHONE, MANAGER (an email address), PHOTO (yes/no)}]."""
    mail_of = {e['dn'].lower(): m[7:] for m, e in have.items() if m.startswith('person:')}
    out = []
    for mark, e in sorted(have.items()):
        if not mark.startswith('person:'):
            continue
        org = _org_of(e['dn'])
        if account and org != account:
            continue
        state = 'removed' if ',ou=removed,' in e['dn'].lower() else 'disabled' if e.get('disabled') else 'active'
        a = e.get('attrs') or {}
        out.append({'EMAIL': mark[7:], 'NAME': a.get('displayName', ''), 'SHORT': a.get('sAMAccountName', ''),
                    'ORGANIZATION': org, 'STATE': state, 'TITLE': a.get('title', ''), 'DEPARTMENT': a.get('department', ''),
                    'PHONE': a.get('telephoneNumber', ''), 'MANAGER': mail_of.get(str(a.get('manager', '')).lower(), ''),
                    'PHOTO': 'yes' if a.get('thumbnailPhoto') else 'no', 'UNIT': _unit_of(e['dn'])})
    return out


def groups(have, account=''):
    out = []
    for mark, e in sorted(have.items()):
        if not mark.startswith('group:'):
            continue
        org = _org_of(e['dn'])
        if account and org != account:
            continue
        kind = mark.split(':')[2]
        out.append({'NAME': re.sub(r'\\(.)', r'\1', e['dn'].split(',OU=')[0][3:]), 'ORGANIZATION': org,
                    'KIND': kind if kind in ('everyone', 'alias', 'shared') else 'role',
                    'SHORT': e.get('sam', ''), 'MEMBERS': sorted(e.get('members') or [])})
    return out


PROFILE = {'title': 'title', 'department': 'department', 'phone': 'telephoneNumber', 'manager': 'manager',
           'photo': 'thumbnailPhoto'}
PHOTO_MAX = 100 * 1024


def change_person(backend, email, field, value):
    """A profile field of a person: title, department, phone, manager (another person's email),
    photo (a JPEG file, at most 100 KB). An empty value clears it. The name is the mailbox's own
    (v-change-mail-account-name) and the sync's to keep."""
    email, field = email.lower(), field.lower()
    if field not in PROFILE:
        raise Fail(2, 'the field is one of: ' + ', '.join(sorted(PROFILE)))
    dn = backend.find('person:' + email)
    if not dn or ',ou=removed,' in dn.lower():
        raise Fail(3, 'no person %s in the directory' % email)
    if value and field == 'manager':
        manager = backend.find('person:' + value.lower())
        # a manager is someone in the same organization, still there
        if not manager or ',ou=removed,' in manager.lower() or _org_of(manager).lower() != _org_of(dn).lower():
            raise Fail(3, 'no person %s in this organization' % value)
        if manager.lower() == dn.lower():
            raise Fail(2, 'a person is not their own manager')
        value = manager
    elif value and field == 'photo':
        value = check_photo(value) if isinstance(value, bytes) else read_photo(value)
    elif value and field == 'phone':
        if not re.fullmatch(r'[0-9+() .x-]{3,32}', value):
            raise Fail(2, 'not a phone number')
    elif value:
        value = ' '.join(value.split())[:128]
    backend.update(dn, {PROFILE[field]: value})
    return dn


# --- role groups and units, kept by hand in BezearOps ----------------------------------------------
# Both live in the sync's own database and reach the directory with the next run (touch() makes
# it due). The role groups' members are the sync's to set from here: a member added to one in the
# directory by hand is taken out again.

ROLE_KEYS = tuple(k for k, _ in ROLE_GROUPS)
UNIT_RE = r"[A-Za-z0-9][A-Za-z0-9 ._&()-]{0,63}"
UNIT_RESERVED = ('services',)


def touch(db):
    """The next run of the timer is due (as if Hestia had changed)."""
    db.execute("DELETE FROM marks WHERE name = 'fingerprint'")
    db.commit()


def _own_person(model, account, email):
    """EMAIL is one of the people of organization ACCOUNT (a mailbox of its, not a role mailbox)."""
    local, _, domain = email.partition('@')
    dom = (by_domain(model).get(account) or {}).get('domains', {}).get(domain)
    if not dom or local not in dom['mailboxes'] or local in SERVICE_LOCALS:
        raise Fail(3, '%s is not a mailbox of %s' % (email, account))


def set_role(db, account, role, email, add=True, model=None):
    """EMAIL picked for (or taken out of) ACCOUNT's role group ROLE: org-admins, helpdesk, auditors."""
    account = account.strip().lower()           # (an organization is a mail domain)
    email = email.strip().lower()
    if role not in ROLE_KEYS:
        raise Fail(2, 'the role group is one of: ' + ', '.join(ROLE_KEYS))
    if add:
        _own_person(model if model is not None else read_hestia(), account, email)
        db.execute('INSERT OR IGNORE INTO role_picks (account, role, email) VALUES (?, ?, ?)', (account, role, email))
    else:
        db.execute('DELETE FROM role_picks WHERE account = ? AND role = ? AND email = ?', (account, role, email))
    touch(db)


def add_unit(db, account, name, model=None, now=None):
    account = account.strip().lower()           # (an organization is a mail domain)
    name = ' '.join(name.split())
    if not re.fullmatch(UNIT_RE, name) or name.lower() in UNIT_RESERVED:
        raise Fail(2, 'a unit name is letters, digits, spaces and . _ & ( ) -, at most 64, and not "Services"')
    if account not in by_domain(model if model is not None else read_hestia()):
        raise Fail(3, 'no organization %s (a mail domain)' % account)
    if db.execute('SELECT 1 FROM units WHERE account = ? AND lower(name) = ?', (account, name.lower())).fetchone():
        raise Fail(2, '%s already has a unit %s' % (account, name))
    db.execute('INSERT INTO units (account, name, since) VALUES (?, ?, ?)', (account, name, int(now or time.time())))
    touch(db)
    return name


def delete_unit(db, account, name):
    """The unit goes; its people go back to the organization's own folder."""
    account = account.strip().lower()           # (an organization is a mail domain)
    row = db.execute('SELECT name FROM units WHERE account = ? AND lower(name) = ?', (account, name.strip().lower())).fetchone()
    if not row:
        raise Fail(3, '%s has no unit %s' % (account, name))
    db.execute('DELETE FROM unit_of WHERE account = ? AND unit = ?', (account, row[0]))
    db.execute('DELETE FROM units WHERE account = ? AND name = ?', (account, row[0]))
    touch(db)


def set_unit(db, account, email, unit, model=None):
    """EMAIL put in ACCOUNT's unit UNIT; an empty UNIT takes them out (back to the organization)."""
    account = account.strip().lower()           # (an organization is a mail domain)
    email = email.strip().lower()
    if not unit:
        db.execute('DELETE FROM unit_of WHERE email = ?', (email,))
        touch(db)
        return ''
    row = db.execute('SELECT name FROM units WHERE account = ? AND lower(name) = ?', (account, unit.strip().lower())).fetchone()
    if not row:
        raise Fail(3, '%s has no unit %s' % (account, unit))
    _own_person(model if model is not None else read_hestia(), account, email)
    db.execute('INSERT OR REPLACE INTO unit_of (email, account, unit) VALUES (?, ?, ?)', (email, account, row[0]))
    touch(db)
    return row[0]


def roles_and_units(db, model, account=''):
    """For BezearOps and the certificate request: [{ORGANIZATION (the mail domain), OWNER (the
    Hestia account), CONTACT (the owner's contact mailbox when it is one of this organization's
    people, else ''), ROLES: {role: [picked emails]}, UNITS: [{NAME, PEOPLE}]}]. ACCOUNT: only the
    organizations of that Hestia account, or that one organization."""
    model = by_domain(model)
    out = []
    for acc, org in sorted(model.items()):
        if account and account not in (acc, org['owner']):
            continue
        contact = org.get('contact', '')
        try:
            _own_person(model, acc, contact)
        except Fail:
            contact = ''
        roles = {k: [r[0] for r in db.execute('SELECT email FROM role_picks WHERE account = ? AND role = ? ORDER BY email', (acc, k))]
                 for k in ROLE_KEYS}
        units = [{'NAME': n, 'PEOPLE': [r[0] for r in db.execute('SELECT email FROM unit_of WHERE account = ? AND unit = ? ORDER BY email', (acc, n))]}
                 for (n,) in db.execute('SELECT name FROM units WHERE account = ? ORDER BY name', (acc,))]
        out.append({'ORGANIZATION': acc, 'OWNER': org['owner'], 'CONTACT': contact, 'ROLES': roles, 'UNITS': units})
    return out


# --- a mailbox owner's own profile, from the Security page -----------------------------------------
# Owners change their work phone and their photo themselves; title, department and manager are
# set by an administrator (BezearOps). Nothing here while the sync is not on.

OWN_FIELDS = ('phone', 'photo')


def own_profile(mailbox, backend=None, conf=None):
    """What the Security page shows: {ON: yes|no, NAME, TITLE, DEPARTMENT, PHONE, MANAGER, PHOTO
    (base64 of the JPEG, or '')}. ON is no when the directory is not on or has no such person."""
    import base64
    conf = conf or read_conf()
    if conf.get('SYNC') != 'on':
        return {'ON': 'no'}
    backend = backend or open_backend(conf)
    dn = backend.find('person:' + mailbox.lower())
    if not dn or ',ou=removed,' in dn.lower():
        return {'ON': 'no'}
    a = backend.get(dn)
    manager = ''
    if a.get('manager'):
        m = backend.get(a['manager'])
        manager = m.get('displayName', '')
    photo = a.get('thumbnailPhoto') or b''
    return {'ON': 'yes', 'NAME': a.get('displayName', ''), 'TITLE': a.get('title', ''), 'DEPARTMENT': a.get('department', ''),
            'PHONE': a.get('telephoneNumber', ''), 'MANAGER': manager,
            'PHOTO': base64.b64encode(photo).decode() if isinstance(photo, bytes) and photo else ''}


def set_own(mailbox, field, value, backend=None, conf=None, ip=''):
    """The owner's own change: FIELD phone (text; empty clears) or photo (base64 of a JPEG of at
    most 100 KB; empty takes it off). Into the event log."""
    import base64
    import binascii
    if field not in OWN_FIELDS:
        raise Fail(2, 'only the phone and the photo are changed here')
    conf = conf or read_conf()
    if conf.get('SYNC') != 'on':
        raise Fail(2, 'the directory is not on')
    if field == 'photo' and value:
        if len(value) > 4 * PHOTO_MAX // 3 + 8:
            raise Fail(2, 'the photo is a JPEG file of at most 100 KB')
        try:
            value = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise Fail(2, 'the photo could not be read')
    change_person(backend or open_backend(conf), mailbox, field, value)
    note('%s %s by the owner%s' % (field, 'changed' if value else 'cleared', ' from ' + ip if ip else ''),
         mailbox=mailbox.lower(), actor=mailbox.lower())


PHOTO_FROM = ('/tmp/', '/var/tmp/', '/root/')


def read_photo(path):
    """A JPEG file of at most 100 KB, from a temporary folder or root's own: a whole JPEG (its
    start and its end), not a link."""
    real = os.path.realpath(path)
    if os.path.islink(path) or not real.startswith(PHOTO_FROM) or not os.path.isfile(real):
        raise Fail(2, 'the photo is read only from %s, and not through a link' % ', '.join(PHOTO_FROM))
    with open(real, 'rb') as f:
        return check_photo(f.read(PHOTO_MAX + 1))


def check_photo(data):
    """A whole JPEG (its start and its end) of at most 100 KB."""
    if len(data) > PHOTO_MAX or data[:3] != b'\xff\xd8\xff' or data.rstrip(b'\0')[-2:] != b'\xff\xd9':
        raise Fail(2, 'the photo is a JPEG file of at most 100 KB')
    return data


RESERVED_NAMES = tuple(n.lower() for _, n in ROLE_GROUPS)
RESERVED_STARTS = ('everyone at ', 'alias ', 'shared ')


def add_group(backend, db, conf, account, name, now=None):
    """A group made by hand in ACCOUNT's organization. It has no mark: the sync never touches it."""
    account = account.strip().lower()           # (an organization is a mail domain)
    name = ' '.join(name.split())
    low = name.lower()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._&'()-]{0,63}", name):
        raise Fail(2, 'a group name is 1 to 64 letters, digits, spaces and . _ & \' ( ) -')
    if low in RESERVED_NAMES or low.startswith(RESERVED_STARTS) or low == 'services':
        raise Fail(2, 'that name is one the sync uses')
    org = backend.find('ou:org:' + account)
    if not org:
        raise Fail(3, 'no organization %s in the directory' % account)
    dn = 'CN=%s,%s' % (_esc(name), org)
    key = 'hand:%s:%s' % (account, low)
    sam = short_name(db, key, '%s-%s' % (account, name), now)
    try:
        backend.create_group(dn, None, sam, '')
    except Exception:
        db.rollback()
        raise
    db.commit()
    return dn


def status(db=None, conf=None):
    conf = conf or read_conf()
    db = db or connect()
    last = db.execute('SELECT ts, mode, done, failed, detail FROM runs ORDER BY id DESC LIMIT 1').fetchone()
    last_fail = db.execute('SELECT ts, detail FROM runs WHERE failed > 0 ORDER BY id DESC LIMIT 1').fetchone()
    return {'SYNC': conf.get('SYNC'), 'REALM': '%s.%s' % (conf['WINDOWS_NAME'], conf['MAIN_DOMAIN']) if conf.get('MAIN_DOMAIN') else '',
            'DC_ADDRESS': conf.get('DC_ADDRESS', ''),
            'NAMES': db.execute('SELECT COUNT(*) FROM names').fetchone()[0],
            'REMOVED': db.execute('SELECT COUNT(*) FROM removed').fetchone()[0],
            'LAST_RUN': last[0] if last else 0, 'LAST_DONE': last[2] if last else 0,
            'LAST_FAILED': last[3] if last else 0,
            'LAST_ERRORS': _errors(last_fail[1]) if last_fail else [], 'LAST_ERROR_AT': last_fail[0] if last_fail else 0}


def _errors(text):
    try:
        v = json.loads(text)
        return v if isinstance(v, list) else []
    except ValueError:
        return [{'ACTION': '?', 'MARK': '', 'ERROR': 'the record of errors could not be read'}]


# --- the nightly backup of the directory ------------------------------------------------------------

BACKUPS = os.path.join(STATE, 'backup')     # under /var/lib/hestia-*: the server backup takes it
BACKUPS_KEPT = 7
IN_CONTAINER = '/var/backups/hcp-directory'


def _incus(args, timeout=1800):
    import subprocess
    p = subprocess.run(['incus'] + args, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def backup(conf=None):
    """samba-tool domain backup offline in the domain controller's container (a whole, consistent
    copy of the directory, its secrets included), brought over to BACKUPS; the newest 7 are kept.
    Returns the file's path."""
    conf = conf or read_conf()
    name = conf.get('DC_CONTAINER') or 'dc'
    code, _, err = _incus(['exec', name, '--', 'sh', '-c',
                           'mkdir -p %s && chmod 700 %s && find %s -name "*.tar.bz2" -delete && '
                           'samba-tool domain backup offline --targetdir=%s' % ((IN_CONTAINER,) * 4)], 3600)
    if code != 0:
        raise Fail(15, 'the backup in container %s failed: %s' % (name, err.strip()[-300:] or 'code %d' % code))
    code, out, err = _incus(['exec', name, '--', 'sh', '-c', 'ls -1 %s/*.tar.bz2' % IN_CONTAINER], 60)
    files = [l.strip() for l in out.splitlines() if l.strip().endswith('.tar.bz2')]
    if code != 0 or not files:
        raise Fail(15, 'the backup in container %s left no file' % name)
    os.makedirs(BACKUPS, mode=0o700, exist_ok=True)
    target = os.path.join(BACKUPS, os.path.basename(files[-1]))
    code, _, err = _incus(['file', 'pull', '%s%s' % (name, files[-1]), target], 1800)
    if code != 0:
        raise Fail(15, 'the backup could not be brought over: %s' % err.strip()[-300:])
    os.chmod(target, 0o600)
    why = check_backup(target)
    if why:
        raise Fail(2, 'the backup was made but does not look whole: %s' % why)
    for old in sorted(glob.glob(os.path.join(BACKUPS, '*.tar.bz2')))[:-BACKUPS_KEPT]:
        os.remove(old)
    _incus(['exec', name, '--', 'sh', '-c', 'find %s -name "*.tar.bz2" -delete' % IN_CONTAINER], 60)
    return target


def check_backup(path):
    """'' when PATH is a whole backup of the directory (it opens, and holds the directory's
    database and the note samba-tool writes into every backup), else what is wrong."""
    import tarfile
    try:
        with tarfile.open(path, 'r:bz2') as t:
            names = t.getnames()
    except (OSError, tarfile.TarError, EOFError) as e:
        return 'it does not open: %s' % str(e)[:150]
    need = ('private/sam.ldb', 'backup.txt')
    missing = [n for n in need if not any(x == n or x.endswith('/' + n) for x in names)]
    return 'it lacks %s' % ', '.join(missing) if missing else ''

