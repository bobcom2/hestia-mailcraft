"""HestiaCP's DNS zones copied to Cloudflare, with the websites proxied.

Hestia stays where the records are made and changed; this copies each linked zone's records to
the zone of the same name in a Cloudflare account, and keeps them in step (v-update-cloudflare-zones,
every 5 minutes). Records that point a website of this server at this server's address (the web
domain and its aliases) are proxied through Cloudflare; mail, FTP and every other record are
"DNS only", as they can't be proxied. The site goes through Cloudflare once the domain's
nameservers at its registrar are Cloudflare's (the zone then turns active).

Only records this made are changed or deleted (Cloudflare comment "hestia-sync"). A record that
was already in the Cloudflare zone is taken over when it is the same as Hestia's; one that
differs is left as it is and reported, and Hestia's isn't added beside it.

A Hestia DNS domain that is a subdomain of another one (android.example.com beside example.com)
has its records in the parent's Cloudflare zone: Cloudflare's plans below Enterprise take whole
domains only.

Each zone is in one Cloudflare account: the server's (the administrator's token, cloudflare.conf)
or its user's own (a token the user set, data/users/USER/cloudflare.conf). A user's token only
ever reaches that user's DNS domains; the zone's OWNER says whose token keeps it in step.

Used by v-change-sys-cloudflare, v-list-sys-cloudflare, v-change-user-cloudflare,
v-list-user-cloudflare, v-add-cloudflare-zone, v-delete-cloudflare-zone, v-list-cloudflare-zones
and v-update-cloudflare-zones.
"""
import fcntl
import glob
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

HESTIA = '/usr/local/hestia'


def root_user():
    """The panel's admin: ROOT_USER in hestia.conf (named at install, not always 'admin')."""
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            return m.group(1) if m else 'admin'
    except OSError:
        return 'admin'
CONF = HESTIA + '/conf/cloudflare.conf'
STATE_DIR = HESTIA + '/data/cloudflare'
STATE = STATE_DIR + '/zones.json'
API = 'https://api.cloudflare.com/client/v4'
TAG = 'hestia-sync'
FULL_SYNC = 6 * 3600  # compared with Cloudflare at least this often, changed or not

E_ARGS, E_INVALID, E_NOTEXIST, E_EXISTS, E_CONNECT, E_FORBIDEN = 1, 2, 3, 4, 15, 8
PAIR = re.compile(r"([A-Z0-9_]+)='([^']*)'")


class Fail(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# ------------------------------------------------------------------ settings and state

def conf_path(user=None):
    """The server's settings, or a user's own (their token: their own Cloudflare account)."""
    return CONF if not user or user == 'server' else '%s/data/users/%s/cloudflare.conf' % (HESTIA, user)


def read_conf(user=None):
    try:
        with open(conf_path(user), encoding='utf-8') as f:
            return dict(PAIR.findall(f.read()))
    except OSError:
        return {}


def write_conf(conf, user=None):
    path = conf_path(user)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    text = ''.join("%s='%s'\n" % (k, str(v).replace("'", '')) for k, v in sorted(conf.items()))
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(path + '.new', path)


def user_exists(user):
    return bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', user or '')) and os.path.isfile('%s/data/users/%s/user.conf' % (HESTIA, user))


def users_with_token():
    return sorted(p.split('/')[-2] for p in glob.glob(HESTIA + '/data/users/*/cloudflare.conf') if read_conf(p.split('/')[-2]).get('TOKEN'))


class State:
    """zones.json, locked while open: {zone: {ZONE_ID, NS, STATUS, SYNCED, ...}}."""

    def __enter__(self):
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        self.lock = open(STATE + '.lock', 'w')
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        try:
            with open(STATE, encoding='utf-8') as f:
                self.zones = json.load(f)
            if not isinstance(self.zones, dict):
                self.zones = {}
        except (OSError, ValueError):
            self.zones = {}
        return self

    def save(self):
        fd = os.open(STATE + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(self.zones, f, indent=2, sort_keys=True)
        os.replace(STATE + '.new', STATE)

    def __exit__(self, *exc):
        self.lock.close()


def read_zones():
    try:
        with open(STATE, encoding='utf-8') as f:
            zones = json.load(f)
        return zones if isinstance(zones, dict) else {}
    except (OSError, ValueError):
        return {}


# ------------------------------------------------------------------ Cloudflare's API

def api(token, method, path, body=None, params=None):
    url = API + path + ('?' + urllib.parse.urlencode(params) if params else '')
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
        'User-Agent': 'hestia-cloudflare-sync/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            answer = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            answer = json.load(e)
        except ValueError:
            raise Fail(E_CONNECT, 'Cloudflare answered HTTP %d' % e.code)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Fail(E_CONNECT, 'Cloudflare could not be reached: %s' % getattr(e, 'reason', e))
    if not answer.get('success'):
        errors = answer.get('errors') or [{}]
        raise CloudflareError(errors)
    return answer


class CloudflareError(Fail):
    def __init__(self, errors):
        self.codes = [e.get('code') for e in errors if isinstance(e, dict)]
        text = '; '.join('%s (%s)' % (e.get('message', 'error'), e.get('code')) for e in errors if isinstance(e, dict))
        super().__init__(E_CONNECT, 'Cloudflare: ' + (text or 'the request failed'))


def api_all(token, path, params=None):
    params = dict(params or {}, per_page=500, page=1)
    out = []
    while True:
        answer = api(token, 'GET', path, params=params)
        out += answer.get('result') or []
        info = answer.get('result_info') or {}
        if params['page'] >= int(info.get('total_pages') or 1):
            return out
        params['page'] += 1


def token(user=None):
    conf = read_conf(user)
    if not conf.get('TOKEN'):
        raise Fail(E_NOTEXIST, 'no Cloudflare API token is set (Cloudflare tab of the SECURITY page)')
    return conf['TOKEN'], conf


def entry_token(entry):
    """The token that keeps a zone in step: its owner's own, or the server's."""
    owner = entry.get('OWNER') or 'server'
    conf = read_conf(owner)
    if not conf.get('TOKEN'):
        raise Fail(E_NOTEXIST, 'the Cloudflare token of %s was removed: the zone is no longer kept in step' %
                   ('the server' if owner == 'server' else owner))
    return conf['TOKEN'], conf


def save_settings(user, argv):
    """Settings of the server (user None) or of a user: TOKEN_FILE|keep|none [AUTO] [ACCOUNT_ID]
    [NOPROXY] [AUTO_USERS (the server's only)]. The token is read from a file, which is deleted."""
    if not argv:
        raise Fail(E_ARGS, 'TOKEN_FILE|keep|none [AUTO] [ACCOUNT_ID] [NOPROXY]')
    conf = read_conf(user)
    source, auto = argv[0], (argv[1] if len(argv) > 1 else 'keep')
    if auto not in ('yes', 'no', 'keep', ''):
        raise Fail(E_INVALID, 'AUTO is yes or no')
    if source == 'none':
        write_conf({}, user)
        log_action('Cloudflare: API token %sremoved.' % ('of %s ' % user if user else ''))
        return ''
    if source != 'keep':
        try:
            with open(source, encoding='utf-8') as f:
                tok = f.read().strip()
        finally:
            try:
                os.unlink(source)
            except OSError:
                pass
        if not tok or len(tok) > 200 or not all(c.isalnum() or c in '-_' for c in tok):
            raise Fail(E_INVALID, 'that is not a Cloudflare API token')
        status = api(tok, 'GET', '/user/tokens/verify')['result'].get('status')
        if status != 'active':
            raise Fail(E_INVALID, 'Cloudflare says this token is %s' % status)
        # The accounts the token reaches: listed only for tokens with an account permission, so
        # also those of the zones it can see (a token with zone permissions alone sees those)
        accounts = {}
        try:
            for a in api_all(tok, '/accounts'):
                accounts[a['id']] = a.get('name', '')
        except Fail:
            pass
        for z in api(tok, 'GET', '/zones', params={'per_page': 50}).get('result') or []:
            a = z.get('account') or {}
            if a.get('id'):
                accounts.setdefault(a['id'], a.get('name', ''))
        wanted_id = (argv[2] if len(argv) > 2 and argv[2] else conf.get('ACCOUNT_ID', '')).strip().lower()
        if wanted_id:
            if not re.fullmatch(r'[a-f0-9]{32}', wanted_id):
                raise Fail(E_INVALID, 'an account ID is 32 letters and digits')
            pick = (wanted_id, accounts.get(wanted_id, ''))
        elif len(accounts) == 1:
            pick = list(accounts.items())[0]
        else:
            names = ', '.join('%s (%s)' % (n, i) for i, n in accounts.items())
            raise Fail(E_INVALID, ('the token reaches several Cloudflare accounts: %s. Enter the Account ID' % names) if names else
                       'Cloudflare doesn\'t say which account this token is for (it has no zones yet). Enter the Account ID: in the Cloudflare dashboard, the account\'s home page > Account ID (also in the address: dash.cloudflare.com/<account id>)')
        conf.update({'TOKEN': tok, 'ACCOUNT_ID': pick[0], 'ACCOUNT_NAME': pick[1] or pick[0][:8],
                     'VERIFIED': str(int(time.time()))})
    if auto == 'yes' and conf.get('AUTO') != 'yes':
        conf['AUTO'], conf['AUTO_SINCE'] = 'yes', str(int(time.time()))
    elif auto == 'no':
        conf['AUTO'] = 'no'
    if len(argv) > 3:
        names = [n.strip().lower().rstrip('.') for n in argv[3].replace(' ', ',').split(',') if n.strip() and n.strip() != '-']
        bad = [n for n in names if not re.fullmatch(r'(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}', n)]
        if bad:
            raise Fail(E_INVALID, 'not a domain name: %s' % ', '.join(bad))
        conf['NOPROXY'] = ','.join(sorted(set(names)))
    if len(argv) > 4 and not user:
        users = [u.strip() for u in argv[4].replace(' ', ',').split(',') if u.strip() and u.strip() != '-']
        unknown = [u for u in users if not user_exists(u)]
        if unknown:
            raise Fail(E_NOTEXIST, 'no such user: %s' % ', '.join(unknown))
        conf['AUTO_USERS'] = ','.join(sorted(set(users)))
    write_conf(conf, user)
    log_action('Cloudflare: settings %schanged (account %s, new domains automatically: %s).' %
               ('of %s ' % user if user else '', conf.get('ACCOUNT_NAME', ''), conf.get('AUTO', 'no')))
    return conf.get('ACCOUNT_NAME', '')


def settings_out(conf, user=None):
    out = {'TOKEN': 'yes' if conf.get('TOKEN') else 'no', 'ACCOUNT_ID': conf.get('ACCOUNT_ID', ''),
           'ACCOUNT_NAME': conf.get('ACCOUNT_NAME', ''), 'AUTO': conf.get('AUTO', 'no'),
           'AUTO_SINCE': conf.get('AUTO_SINCE', ''), 'VERIFIED': conf.get('VERIFIED', ''),
           'NOPROXY': conf.get('NOPROXY', '')}
    if not user:
        out['AUTO_USERS'] = ','.join(sorted(auto_users(conf)))
    return out


# ------------------------------------------------------------------ what Hestia has

def dns_domains():
    """Every DNS domain of Hestia: {domain: {USER, DATE, TIME, SUSPENDED, DNSSEC}}."""
    out = {}
    for path in glob.glob(HESTIA + '/data/users/*/dns.conf'):
        user = path.split('/')[-2]
        try:
            with open(path, encoding='utf-8') as f:
                for line in f:
                    rec = dict(PAIR.findall(line))
                    if rec.get('DOMAIN'):
                        rec['USER'] = user
                        out[rec['DOMAIN'].lower()] = rec
        except OSError:
            pass
    return out


def records_of(user, domain):
    path = '%s/data/users/%s/dns/%s.conf' % (HESTIA, user, domain)
    with open(path, encoding='utf-8') as f:
        return [dict(PAIR.findall(line)) for line in f if 'RECORD=' in line]


def no_proxy(owner=None):
    """Names kept DNS only though they are websites here (a game or other service on the same
    name, which Cloudflare's proxy wouldn't pass): NOPROXY of the server, and of the zone's owner."""
    names = read_conf().get('NOPROXY', '') + ',' + (read_conf(owner).get('NOPROXY', '') if owner and owner != 'server' else '')
    # the device check at sign-in (v-change-sys-device-check) needs the browser to reach this server itself
    try:
        with open(HESTIA + '/data/device-check.panel', encoding='utf-8') as f:
            names += ',' + ''.join(re.findall(r"^DOMAIN='([^'\n]*)'", f.read(), re.M))
    except OSError:
        pass
    return {n.strip().lower() for n in names.split(',') if n.strip()}


def web_names(owner=None):
    """Every web domain of this server and its aliases (but those kept DNS only): the names
    that may be proxied."""
    names = set()
    for path in glob.glob(HESTIA + '/data/users/*/web.conf'):
        try:
            with open(path, encoding='utf-8') as f:
                for line in f:
                    rec = dict(PAIR.findall(line))
                    if rec.get('SUSPENDED') == 'yes':
                        continue
                    for name in [rec.get('DOMAIN', '')] + rec.get('ALIAS', '').split(','):
                        if name.strip():
                            names.add(name.strip().lower())
        except OSError:
            pass
    return names - no_proxy(owner)


def server_ips():
    """This server's public addresses (its own, or the one in front of it: NAT)."""
    ips = set()
    for path in glob.glob(HESTIA + '/data/ips/*'):
        ip = os.path.basename(path)
        try:
            with open(path, encoding='utf-8') as f:
                nat = dict(PAIR.findall(f.read())).get('NAT', '')
        except OSError:
            nat = ''
        for a in (ip, nat):
            try:
                if a and ipaddress.ip_address(a).is_global:
                    ips.add(a)
            except ValueError:
                pass
    return ips


def zone_of(domain, domains):
    """The Cloudflare zone a Hestia DNS domain's records go in: its top-most parent that is a
    Hestia DNS domain of the same user (Cloudflare takes whole domains), or itself. Another
    user's subdomain never goes into someone's zone."""
    parts = domain.split('.')
    user = domains.get(domain, {}).get('USER')
    for i in range(len(parts) - 2, 0, -1):
        parent = '.'.join(parts[i:])
        if parent in domains and domains[parent].get('USER') == user:
            return parent
    return domain


def members(zone, domains):
    """The Hestia DNS domains whose records go in this zone."""
    return sorted(d for d in domains if zone_of(d, domains) == zone)


# ------------------------------------------------------------------ records, both sides

def _fq(value, origin):
    value = value.strip()
    if value == '@':
        return origin
    if value.endswith('.'):
        return value[:-1].lower()
    return ('%s.%s' % (value, origin)).lower()


def _txt(content):
    """A TXT value without its quotes, its strings joined (as resolvers see it)."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', content or '')
    return ''.join(parts) if parts else (content or '')


PROXY = STATE_DIR + '/proxy.json'


def read_proxy():
    """Proxy settings made by hand (the DNS records page): {domain: {"NAME TYPE": "yes"|"no"}}."""
    try:
        with open(PROXY, encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_proxy(data):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    fd = os.open(PROXY + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(PROXY + '.new', PROXY)


def proxy_state(domain, name, rtype, value, webnames, ips, overrides):
    """Whether a record is proxied: (proxied, mode, can). Only A, AAAA and CNAME can be, and an A or
    AAAA only to a public address. mode: "yes" or "no" set by hand, or "auto": a website of this
    server pointing at this server is proxied, the rest isn't."""
    if rtype not in ('A', 'AAAA', 'CNAME'):
        return False, '', False
    can = True
    if rtype != 'CNAME':
        try:
            can = ipaddress.ip_address(value.strip()).is_global
        except ValueError:
            can = False
    auto = name in webnames and (rtype == 'CNAME' or value.strip() in ips)
    mode = (overrides.get(domain) or {}).get('%s %s' % (name, rtype), 'auto')
    proxied = (mode == 'yes') if mode in ('yes', 'no') else auto
    return bool(proxied and can), mode, can


def wanted(zone, domains, webnames, ips):
    """The records Cloudflare's zone should have, from Hestia: (records, skipped)."""
    out, skipped, seen = [], [], set()
    overrides = read_proxy()
    for domain in members(zone, domains):
        info = domains[domain]
        if info.get('SUSPENDED') == 'yes':
            continue
        for r in records_of(info['USER'], domain):
            if r.get('SUSPENDED') == 'yes':
                continue
            rtype, value = r.get('TYPE', '').upper(), r.get('VALUE', '')
            name = domain if r.get('RECORD') in ('@', '') else ('%s.%s' % (r['RECORD'], domain)).lower()
            try:
                ttl = min(max(int(r.get('TTL') or 14400), 60), 86400)
            except ValueError:
                ttl = 14400
            rec = {'type': rtype, 'name': name, 'ttl': ttl, 'comment': TAG}
            try:
                if rtype == 'NS' and name == domain:
                    continue  # Cloudflare answers for the zone itself; a subdomain zone's would delegate it away
                if rtype in ('A', 'AAAA'):
                    rec['content'] = value.strip()
                    rec['proxied'] = proxy_state(domain, name, rtype, value, webnames, ips, overrides)[0]
                elif rtype == 'CNAME':
                    rec['content'] = _fq(value, domain)
                    rec['proxied'] = proxy_state(domain, name, rtype, value, webnames, ips, overrides)[0]
                elif rtype in ('MX', 'NS', 'PTR'):
                    rec['content'] = _fq(value, domain)
                    if rtype == 'MX':
                        rec['priority'] = int(r.get('PRIORITY') or 0)
                elif rtype == 'TXT':
                    rec['content'] = value
                elif rtype == 'SRV':
                    weight, port, target = value.split()
                    rec['data'] = {'priority': int(r.get('PRIORITY') or 0), 'weight': int(weight),
                                   'port': int(port), 'target': _fq(target, domain)}
                elif rtype == 'CAA':
                    m = re.fullmatch(r'\s*(\d+)\s+(\S+)\s+"?(.*?)"?\s*', value)
                    rec['data'] = {'flags': int(m.group(1)), 'tag': m.group(2), 'value': m.group(3)}
                else:
                    skipped.append('%s %s (type not copied)' % (rtype, name))
                    continue
            except (ValueError, AttributeError):
                skipped.append('%s %s (value not understood: %s)' % (rtype, name, value[:60]))
                continue
            if rec.get('proxied'):
                rec['ttl'] = 1  # automatic: Cloudflare's own while proxied
            if key(rec) in seen:
                continue  # the same record in a subdomain's zone and its parent's
            seen.add(key(rec))
            out.append(rec)
    return out, skipped


def key(rec):
    """What makes two records the same, on either side."""
    rtype, name = rec['type'].upper(), rec['name'].lower().rstrip('.')
    data = rec.get('data') or {}
    if rtype == 'SRV':
        if not data:
            weight, port, target = (rec.get('content') or '0 0 .').split()[-3:]
            data = {'weight': weight, 'port': port, 'target': target}
            data['priority'] = rec.get('priority', 0)
        value = '%s %s %s %s' % (data.get('priority', rec.get('priority', 0)), data.get('weight'), data.get('port'),
                                 str(data.get('target', '')).lower().rstrip('.'))
    elif rtype == 'CAA':
        if not data:
            m = re.fullmatch(r'\s*(\d+)\s+(\S+)\s+"?(.*?)"?\s*', rec.get('content') or '')
            data = {'flags': m.group(1), 'tag': m.group(2), 'value': m.group(3)} if m else {}
        value = '%s %s %s' % (data.get('flags'), str(data.get('tag', '')).lower(), data.get('value'))
    elif rtype == 'TXT':
        value = _txt(rec.get('content'))
    elif rtype == 'MX':
        value = '%s %s' % (rec.get('priority', 0), (rec.get('content') or '').lower().rstrip('.'))
    else:
        value = (rec.get('content') or '').lower().rstrip('.')
    return rtype, name, value


def _body(rec):
    return {k: v for k, v in rec.items() if k in ('type', 'name', 'content', 'data', 'priority', 'proxied', 'ttl', 'comment')}


# ------------------------------------------------------------------ the zone at Cloudflare

def find_or_create_zone(tok, conf, zone):
    found = api(tok, 'GET', '/zones', params={'name': zone}).get('result') or []
    if found:
        z = found[0]
        if conf.get('ACCOUNT_ID') and (z.get('account') or {}).get('id') != conf['ACCOUNT_ID']:
            raise Fail(E_EXISTS, '%s is in another Cloudflare account' % zone)
        return z, False
    if not conf.get('ACCOUNT_ID'):
        raise Fail(E_NOTEXIST, 'no Cloudflare account is known for this token')
    try:
        z = api(tok, 'POST', '/zones', body={'name': zone, 'account': {'id': conf['ACCOUNT_ID']},
                                             'type': 'full', 'jump_start': False})['result']
    except CloudflareError as e:
        if 1061 in e.codes:  # exists already (in an account this token can't see)
            raise Fail(E_EXISTS, '%s is already on Cloudflare in another account' % zone)
        raise
    return z, True


def fingerprint(zone, domains, webnames, ips):
    """Changes when what would be copied may have changed."""
    h = hashlib.sha256()
    for d in members(zone, domains):
        try:
            with open('%s/data/users/%s/dns/%s.conf' % (HESTIA, domains[d]['USER'], d), 'rb') as f:
                h.update(f.read())
        except OSError:
            h.update(b'missing ' + d.encode())
        h.update(domains[d].get('SUSPENDED', '').encode())
    h.update(','.join(sorted(n for n in webnames if n == zone or n.endswith('.' + zone))).encode())
    h.update(','.join(sorted(ips)).encode())
    overrides = read_proxy()
    h.update(json.dumps({d: overrides.get(d) for d in members(zone, domains)}, sort_keys=True).encode())
    return h.hexdigest()


def prune_proxy(zone, domains):
    """Drop proxy settings of records that are gone (a new record of the same name and type
    would take them on otherwise)."""
    overrides = read_proxy()
    changed = False
    for d in members(zone, domains):
        if d not in overrides:
            continue
        try:
            recs = records_of(domains[d]['USER'], d)
        except OSError:
            continue
        have = {'%s %s' % (d if r.get('RECORD') in ('@', '') else ('%s.%s' % (r['RECORD'], d)).lower(), r.get('TYPE', '').upper()) for r in recs}
        for k in [k for k in overrides[d] if k not in have]:
            del overrides[d][k]
            changed = True
        if not overrides[d]:
            del overrides[d]
            changed = True
    if changed:
        write_proxy(overrides)


def sync(tok, zone, entry, domains, webnames, ips):
    """Make Cloudflare's zone hold Hestia's records. Updates entry; says what it did."""
    prune_proxy(zone, domains)
    want, skipped = wanted(zone, domains, webnames, ips)
    have = api_all(tok, '/zones/%s/dns_records' % entry['ZONE_ID'])
    mine = [r for r in have if (r.get('comment') or '') == TAG]
    others = [r for r in have if (r.get('comment') or '') != TAG]
    mine_by = {}
    for r in mine:
        mine_by.setdefault(key(r), []).append(r)
    others_by = {}
    for r in others:
        others_by.setdefault(key(r), []).append(r)
    done = {'added': 0, 'changed': 0, 'removed': 0, 'adopted': 0}
    conflicts, kept = [], set()
    for rec in want:
        k = key(rec)
        if mine_by.get(k):
            cur = mine_by[k].pop(0)
            kept.add(cur['id'])
            if bool(cur.get('proxied')) != bool(rec.get('proxied')) or (not rec.get('proxied') and cur.get('ttl') != rec['ttl']):
                api(tok, 'PATCH', '/zones/%s/dns_records/%s' % (entry['ZONE_ID'], cur['id']), body=_body(rec))
                done['changed'] += 1
            continue
        if others_by.get(k):
            cur = others_by[k].pop(0)
            kept.add(cur['id'])
            api(tok, 'PATCH', '/zones/%s/dns_records/%s' % (entry['ZONE_ID'], cur['id']), body=_body(rec))
            done['adopted'] += 1
            continue
        # A record of Cloudflare's own at the same name that differs: left as it is
        clash = [r for r in others if r['name'].lower() == rec['name'] and r['id'] not in kept
                 and (r['type'] == rec['type'] or 'CNAME' in (r['type'], rec['type']))
                 and rec['type'] not in ('TXT', 'MX', 'SRV', 'CAA', 'NS')]
        if clash:
            conflicts.append('%s %s: Cloudflare has %s %s' % (rec['type'], rec['name'], clash[0]['type'], (clash[0].get('content') or '')[:60]))
            continue
        try:
            api(tok, 'POST', '/zones/%s/dns_records' % entry['ZONE_ID'], body=_body(rec))
            done['added'] += 1
        except CloudflareError as e:
            conflicts.append('%s %s: %s' % (rec['type'], rec['name'], str(e)[12:160]))
    for k, rest in mine_by.items():
        for cur in rest:
            if cur['id'] not in kept:
                api(tok, 'DELETE', '/zones/%s/dns_records/%s' % (entry['ZONE_ID'], cur['id']))
                done['removed'] += 1
    # A second SPF or DMARC record at a name makes both invalid: one of Cloudflare's own beside
    # Hestia's is taken out
    single = ('v=spf1', 'v=dmarc1')
    hestia_has = {(rec['name'], m) for rec in want if rec['type'] == 'TXT'
                  for m in single if _txt(rec.get('content')).lower().startswith(m)}
    for r in others:
        # A nameserver of the zone itself other than Cloudflare's: resolvers would also ask it, and
        # get Hestia's records without the ones kept only at Cloudflare
        if (r.get('type') == 'NS' and r['name'].lower() == zone
                and not (r.get('content') or '').lower().rstrip('.').endswith('.ns.cloudflare.com')):
            api(tok, 'DELETE', '/zones/%s/dns_records/%s' % (entry['ZONE_ID'], r['id']))
            done['removed'] += 1
            continue
        if r['id'] in kept or r.get('type') != 'TXT':
            continue
        text = _txt(r.get('content')).lower()
        if any((r['name'].lower(), m) in hestia_has and text.startswith(m) for m in single):
            api(tok, 'DELETE', '/zones/%s/dns_records/%s' % (entry['ZONE_ID'], r['id']))
            done['removed'] += 1
    entry.update({'SYNCED': int(time.time()), 'CONFLICTS': conflicts, 'SKIPPED': skipped,
                  'RECORDS': len(want), 'PROXIED': sum(1 for r in want if r.get('proxied')),
                  'ERROR': '', 'LAST': done})
    return done


# The planned maintenance notice (hcp_maintenance / hcp_appnotice): its JSON and script are never
# kept by Cloudflare, and visitors' browsers get the server's own Cache-Control for them (the zone's
# "Browser Cache TTL" would otherwise keep the script for hours). One Cache Rule per zone, added
# beside the zone's own rules, found again by its description.
CACHE_RULE_DESC = 'HestiaCP: planned maintenance notice, never cached (%s)' % TAG
CACHE_RULE = {
    'description': CACHE_RULE_DESC,
    'expression': 'starts_with(http.request.uri.path, "/.well-known/hestia-maintenance")',
    'action': 'set_cache_settings',
    'action_parameters': {'cache': False, 'browser_ttl': {'mode': 'respect_origin'}},
    'enabled': True,
}
CACHE_RULE_RETRY = 3600  # a rule that could not be set is tried again after this long


def cache_rule(tok, entry, force=False):
    """The zone's Cache Rule for the maintenance notice, set when it isn't (or differs). Sets
    entry['CACHE_RULE']: 'yes', or why it isn't there. Never raises: the DNS copy goes on."""
    now = time.time()
    state, at = entry.get('CACHE_RULE'), entry.get('CACHE_RULE_AT', 0)
    if not force and ((state == 'yes' and now - at < FULL_SYNC) or (state not in (None, 'yes') and now - at < CACHE_RULE_RETRY)):
        return
    entry['CACHE_RULE_AT'] = int(now)
    zid = entry['ZONE_ID']
    try:
        # the zone's cache rules, found in its list of rulesets (asked for directly, a zone without
        # any yet is answered "not authorized")
        sets = api(tok, 'GET', '/zones/%s/rulesets' % zid).get('result') or []
        found = next((r for r in sets if r.get('phase') == 'http_request_cache_settings' and r.get('kind') == 'zone'), None)
        if not found:
            api(tok, 'POST', '/zones/%s/rulesets' % zid, body={
                'name': 'default', 'kind': 'zone', 'phase': 'http_request_cache_settings', 'rules': [CACHE_RULE]})
            entry['CACHE_RULE'] = 'yes'
            return
        ruleset = api(tok, 'GET', '/zones/%s/rulesets/%s' % (zid, found['id']))['result']
        mine =[r for r in ruleset.get('rules') or [] if r.get('description') == CACHE_RULE_DESC]
        if mine:
            r = mine[0]
            if all(r.get(k) == CACHE_RULE[k] for k in ('expression', 'action', 'action_parameters', 'enabled')):
                entry['CACHE_RULE'] = 'yes'
                return
            api(tok, 'PATCH', '/zones/%s/rulesets/%s/rules/%s' % (entry['ZONE_ID'], ruleset['id'], r['id']), body=CACHE_RULE)
        else:
            # added after the zone's own rules (the last matching rule has the last word)
            api(tok, 'POST', '/zones/%s/rulesets/%s/rules' % (entry['ZONE_ID'], ruleset['id']), body=CACHE_RULE)
        entry['CACHE_RULE'] = 'yes'
    except CloudflareError as e:
        entry['CACHE_RULE'] = ('the API token may not change Cache Rules: give it the permission '
                               'Zone > Cache Rules > Edit' if 10000 in e.codes else str(e)[:200])
    except Fail as e:
        entry['CACHE_RULE'] = str(e)[:200]


def refresh_zone(tok, entry):
    """Cloudflare's status of the zone (pending until the registrar's nameservers are Cloudflare's)."""
    z = api(tok, 'GET', '/zones/%s' % entry['ZONE_ID'])['result']
    entry.update({'STATUS': z.get('status', ''), 'NS': z.get('name_servers') or [],
                  'CHECKED': int(time.time())})


def _dig(args):
    try:
        return subprocess.run(['dig', '+time=3', '+tries=1'] + args, capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def public_ns(zone):
    """The nameservers the zone is delegated to now, as its registry says (asked directly: a
    resolver may keep the old ones for up to 2 days after a change at the registrar), or as a
    public resolver says when the registry can't be asked."""
    parent = zone.split('.', 1)[1] if '.' in zone else ''
    for server in _dig(['+short', '@1.1.1.1', parent, 'NS']).split()[:2] if parent else []:
        out = _dig(['+norec', '+noall', '+authority', '+answer', '@' + server.rstrip('.'), zone, 'NS'])
        ns = sorted({f[4].rstrip('.').lower() for f in (l.split() for l in out.splitlines())
                     if len(f) >= 5 and f[3] == 'NS' and f[0].rstrip('.').lower() == zone})
        if ns:
            return ns
    return sorted(n.rstrip('.').lower() for n in _dig(['+short', '@1.1.1.1', zone, 'NS']).split() if n.strip())


def check_status(tok, zone, entry, domains, activate=False):
    """The zone's nameservers and its state at Cloudflare, now. With activate, a zone still pending
    whose nameservers are Cloudflare's already is checked again by Cloudflare at once (it does so by
    itself only every few hours)."""
    entry['PUBLIC_NS'] = public_ns(zone)
    refresh_zone(tok, entry)
    if activate and entry.get('STATUS') == 'pending' and delegation(zone, domains, entry['PUBLIC_NS'], entry.get('NS')) == 'cloudflare':
        try:
            api(tok, 'PUT', '/zones/%s/activation_check' % entry['ZONE_ID'])
            entry['ACTIVATION_CHECK'] = int(time.time())
            entry.pop('ACTIVATION_NOTE', None)
            time.sleep(3)
            refresh_zone(tok, entry)
        except CloudflareError as e:
            entry['ACTIVATION_NOTE'] = str(e)[12:200]


def hestia_ns(zone, domains):
    """The nameservers Hestia's zone names for itself (its NS records at the top)."""
    info = domains.get(zone)
    if not info:
        return []
    try:
        recs = records_of(info['USER'], zone)
    except OSError:
        return []
    return sorted({_fq(r.get('VALUE', ''), zone) for r in recs if r.get('TYPE') == 'NS' and r.get('RECORD') in ('@', '')})


def delegation(zone, domains, public=None, cf_ns=None):
    """Where the zone's nameservers point now: "here" (this server's, as Hestia's zone names
    them), "cloudflare" (the ones Cloudflare gave this zone, or any of Cloudflare's), "mixed"
    (Cloudflare's beside others: resolvers then ask either, and get different answers),
    "elsewhere" or "none". Only a domain's owner can point it here: a domain that isn't (someone else's,
    added on this server) is never put on Cloudflare by itself."""
    public = public_ns(zone) if public is None else public
    if not public:
        return 'none'
    ours = set(hestia_ns(zone, domains))
    if ours and set(public) <= ours:
        return 'here'
    is_cf = [n.endswith('.ns.cloudflare.com') or n in {x.lower() for x in (cf_ns or [])} for n in public]
    if all(is_cf):
        return 'cloudflare'
    if any(is_cf):
        return 'mixed'
    return 'elsewhere'


def auto_users(conf):
    return {u.strip() for u in conf.get('AUTO_USERS', root_user()).split(',') if u.strip()}


def drop_cache():
    for f in glob.glob('/var/cache/hestia-crowdsec/*.out'):
        try:
            os.unlink(f)
        except OSError:
            pass


def log_action(text):
    subprocess.run([HESTIA + '/bin/v-log-action', 'system', 'Info', 'DNS', text], capture_output=True)
