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

Used by v-change-sys-cloudflare, v-list-sys-cloudflare, v-add-cloudflare-zone,
v-delete-cloudflare-zone, v-list-cloudflare-zones and v-update-cloudflare-zones.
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

def read_conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            return dict(PAIR.findall(f.read()))
    except OSError:
        return {}


def write_conf(conf):
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    text = ''.join("%s='%s'\n" % (k, str(v).replace("'", '')) for k, v in sorted(conf.items()))
    fd = os.open(CONF + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(CONF + '.new', CONF)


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


def token():
    conf = read_conf()
    if not conf.get('TOKEN'):
        raise Fail(E_NOTEXIST, 'no Cloudflare API token is set (Cloudflare tab of the SECURITY page, or v-change-sys-cloudflare)')
    return conf['TOKEN'], conf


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


def no_proxy():
    """Names kept DNS only though they are websites here (a game or other service on the same
    name, which Cloudflare's proxy wouldn't pass): NOPROXY in cloudflare.conf."""
    return {n.strip().lower() for n in read_conf().get('NOPROXY', '').split(',') if n.strip()}


def web_names():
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
    return names - no_proxy()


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


def wanted(zone, domains, webnames, ips):
    """The records Cloudflare's zone should have, from Hestia: (records, skipped)."""
    out, skipped, seen = [], [], set()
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
                    rec['proxied'] = name in webnames and value.strip() in ips
                elif rtype == 'CNAME':
                    rec['content'] = _fq(value, domain)
                    rec['proxied'] = name in webnames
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
    return h.hexdigest()


def sync(tok, zone, entry, domains, webnames, ips):
    """Make Cloudflare's zone hold Hestia's records. Updates entry; says what it did."""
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
    entry.update({'SYNCED': int(time.time()), 'CONFLICTS': conflicts, 'SKIPPED': skipped,
                  'RECORDS': len(want), 'PROXIED': sum(1 for r in want if r.get('proxied')),
                  'ERROR': '', 'LAST': done})
    return done


def refresh_zone(tok, entry):
    """Cloudflare's status of the zone (pending until the registrar's nameservers are Cloudflare's)."""
    z = api(tok, 'GET', '/zones/%s' % entry['ZONE_ID'])['result']
    entry.update({'STATUS': z.get('status', ''), 'NS': z.get('name_servers') or [],
                  'CHECKED': int(time.time())})


def public_ns(zone):
    """The nameservers the world sees for the zone now."""
    try:
        out = subprocess.run(['dig', '+short', '+time=3', '+tries=1', '@1.1.1.1', zone, 'NS'],
                             capture_output=True, text=True, timeout=15).stdout
        return sorted(n.rstrip('.').lower() for n in out.split() if n.strip())
    except (OSError, subprocess.SubprocessError):
        return []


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
    return {u.strip() for u in conf.get('AUTO_USERS', 'admin').split(',') if u.strip()}


def drop_cache():
    for f in glob.glob('/var/cache/hestia-crowdsec/*.out'):
        try:
            os.unlink(f)
        except OSError:
            pass


def log_action(text):
    subprocess.run([HESTIA + '/bin/v-log-action', 'system', 'Info', 'DNS', text], capture_output=True)
