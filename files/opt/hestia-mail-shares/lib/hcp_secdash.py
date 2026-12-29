"""What the security dashboard shows (v-list-security-dashboard): the security history
(hcp_security: CrowdSec's alerts, Cloudflare's firewall events, the decoys) read as one stream of
events, and cut four ways: over time, by where it comes from, by address, by website.
It only reads.
"""
import collections
import json
import os
import re
import sqlite3
import time

import hcp_security as sec

# every source of events: (key, what the dashboard calls it)
KINDS = (('crowdsec', 'CrowdSec alert'), ('cloudflare', 'Stopped at Cloudflare'), ('ssh-decoy', 'Decoy SSH'),
         ('web-decoy', 'Decoy web path'), ('bait', 'Bait login used'), ('tripwire', 'Tripwire port'),
         ('panel-decoy', 'Decoy panel login'), ('mail-trap', 'Mail trap'))
DECOYS = ('ssh-decoy', 'web-decoy', 'bait', 'tripwire', 'panel-decoy', 'mail-trap')
BAN_TABLES = (('decoy_bans', sec.DECOY_BAN_REASON), ('web_bans', sec.WEB_REASON), ('repeat_bans', 'hestia/repeat-offender'))
REASONS = {sec.DECOY_BAN_REASON: 'Decoy SSH', sec.WEB_REASON: 'Decoy web path', 'hestia/repeat-offender': 'Repeat offender',
           sec.BAIT_REASON: 'Bait login used', sec.TRIP_REASON: 'Tripwire port', sec.PANEL_REASON: 'Decoy panel login',
           sec.MAIL_REASON: 'Mail trap', sec.CHANCE_REASON: 'Used up its one chance'}
FEED = 60
DEVICE_FEED = 25
# what an attack was after: (key, what the dashboard calls it, the MITRE ATT&CK technique it is an
# example of). Read from what it did: the first pattern that fits its rule, then its path.
AIMS = (('look', 'Looking around', 'Active Scanning, T1595'),
        ('holes', 'Known security holes', 'Exploit Public-Facing Application, T1190'),
        ('secrets', 'Hunting for secrets', 'Credentials In Files, T1552.001'),
        ('guess', 'Guessing passwords', 'Brute Force, T1110'),
        ('bait', 'Using bait logins', 'Valid Accounts, T1078'),
        ('spam', 'Mail to trap addresses', ''))
AIM_SIGNS = (
    ('holes', re.compile(r'cve[-_]?\d|backdoor|exploit|phpunit|eval-stdin|thinkphp|invokefunction|cgi-bin|boaform|\.\./|%2e%2e|'
                         r'traversal|sqli|xss|log4|jndi|shell|_ignition|struts|/actuator|hnap1', re.I)),
    ('secrets', re.compile(r'sensitive|\.env|\.git|\.aws|\.ssh|\.npmrc|\.ds_store|\.htpasswd|id_rsa|secret|credential|auth\.json|'
                           r'(config|settings|docker-compose)[\w.-]*\.(json|php|ya?ml|js|ini)|\.sql|\.bak|backup|dump|debug\.log|phpinfo|\.pem', re.I)),
    ('guess', re.compile(r'-bf\b|brute|login|signin|xmlrpc|user-enum', re.I)))
# seen again this long after its ban, an address came back; sooner, it was still on its way in
BACK_AFTER = 3600


def _db():
    db = sec.connect()
    db.row_factory = sqlite3.Row
    return db


def _all(db, sql, args=()):
    try:
        return db.execute(sql, args).fetchall()
    except sqlite3.OperationalError:  # a table of a decoy that was never turned on
        return []


def _list(text):
    try:
        v = json.loads(text or '[]')
        return [str(x) for x in v] if isinstance(v, list) else []
    except ValueError:
        return []


def events(db, since, ip=None, host=None, limit=0):
    """The history as one list of events, newest first: {TS, KIND, IP, SITE, WHAT, DETAIL, BANNED}."""
    out = []
    w = ' AND ip = ?' if ip else ''
    a = (since, ip) if ip else (since,)
    cap = ' ORDER BY ts DESC LIMIT %d' % limit if limit else ''
    for r in _all(db, 'SELECT * FROM alerts WHERE ts >= ?' + w + cap, a):
        sites = _list(r['sites'])
        if host and host not in sites:
            continue
        paths, users = _list(r['paths']), _list(r['users'])
        detail = ', '.join(paths[:4]) if paths else ('users: ' + ', '.join(users[:6]) if users else '')
        out.append({'TS': r['ts'], 'KIND': 'crowdsec', 'IP': r['ip'], 'SITE': sites[0] if sites else '',
                    'WHAT': '%s (%s)' % (sec._short(r['scenario']), r['service']), 'DETAIL': detail,
                    'BANNED': 'yes' if r['banned'] else 'no', 'EVENTS': r['events']})
    hw = ' AND host = ?' if host else ''
    ha = a + ((host,) if host else ())
    marks = ','.join('?' * len(sec.CF_STOPPED))
    for r in _all(db, 'SELECT * FROM cf_events WHERE ts >= ?' + w + hw + ' AND action IN (%s)' % marks + cap,
                  ha + tuple(sec.CF_STOPPED)):
        out.append({'TS': r['ts'], 'KIND': 'cloudflare', 'IP': r['ip'], 'SITE': r['host'] or '',
                    'WHAT': '%s: %s' % (r['action'], r['what'] or r['source']),
                    'DETAIL': '%s %s' % (r['method'] or '', (r['path'] or '')[:120]), 'BANNED': 'no', 'EVENTS': 1})
    if not host:
        for r in _all(db, 'SELECT * FROM decoy WHERE ts >= ?' + w + cap, a):
            out.append({'TS': r['ts'], 'KIND': 'ssh-decoy', 'IP': r['ip'], 'SITE': '', 'WHAT': 'password tried',
                        'DETAIL': '%s / %s' % (r['user'], r['password']), 'BANNED': 'yes' if r['banned'] == 1 else 'no', 'EVENTS': 1})
        for r in _all(db, 'SELECT * FROM tripwire WHERE ts >= ?' + w + cap, a):
            out.append({'TS': r['ts'], 'KIND': 'tripwire', 'IP': r['ip'], 'SITE': '',
                        'WHAT': 'port %s' % (('%d %s' % (r['port'], sec.TRIP_NAMES[r['port']])) if r['port'] in sec.TRIP_NAMES else r['port']),
                        'DETAIL': r['data'] or '', 'BANNED': 'yes', 'EVENTS': 1})
        for r in _all(db, 'SELECT * FROM panel_decoy WHERE ts >= ?' + w + cap, a):
            what = 'real password of %s' % r['user'] if r['real'] else ('password tried' if r['password'] else ('asked for ' + r['path'] if r['path'] else 'username typed'))
            out.append({'TS': r['ts'], 'KIND': 'panel-decoy', 'IP': r['ip'], 'SITE': '', 'WHAT': what,
                        'DETAIL': ('%s / %s' % (r['user'], r['password'])) if r['password'] else (r['user'] or ''),
                        'BANNED': 'yes' if r['password'] and not r['real'] else 'no', 'EVENTS': 1})
    for r in _all(db, 'SELECT * FROM web_decoy WHERE ts >= ?' + w + hw + cap, ha):
        out.append({'TS': r['ts'], 'KIND': 'web-decoy', 'IP': r['ip'], 'SITE': r['host'] or '',
                    'WHAT': 'bait file taken' if r['status'] == 200 else 'decoy path asked for',
                    'DETAIL': '%s %s' % (r['method'] or '', (r['path'] or '')[:120]), 'BANNED': 'yes', 'EVENTS': 1})
    for r in _all(db, 'SELECT * FROM bait_hits WHERE ts >= ?' + w + (' AND site = ?' if host else '') + cap, ha):
        out.append({'TS': r['ts'], 'KIND': 'bait', 'IP': r['ip'], 'SITE': r['site'] or '', 'WHAT': 'tried on %s' % r['service'],
                    'DETAIL': r['user'] or '', 'BANNED': 'yes', 'EVENTS': 1})
    for r in _all(db, 'SELECT * FROM mail_traps WHERE ts >= ?' + w + cap, a):
        site = (r['address'] or '').partition('@')[2]
        if host and site != host:
            continue
        out.append({'TS': r['ts'], 'KIND': 'mail-trap', 'IP': r['ip'], 'SITE': site,
                    'WHAT': 'mail for a trap address' if r['kind'] == 'mail' else 'login for a trap mailbox',
                    'DETAIL': r['address'] or '', 'BANNED': 'yes', 'EVENTS': 1})
    out.sort(key=lambda e: -e['TS'])
    return out[:limit] if limit else out


def _stamp(e):
    e = dict(e)
    e['TIME'] = time.strftime('%Y-%m-%d %H:%M', time.localtime(e['TS']))
    return e


def _place(db, ips):
    """{ip: (country, network)}: from the history where it has them, else from the address itself."""
    known = {}
    for r in _all(db, "SELECT ip, cn, as_name FROM alerts WHERE cn != '' GROUP BY ip"):
        known[r['ip']] = (r['cn'], r['as_name'] or '')
    for r in _all(db, "SELECT ip, cn, as_name FROM cf_events WHERE cn != '' GROUP BY ip"):
        known.setdefault(r['ip'], (r['cn'], r['as_name'] or ''))
    return {ip: known.get(ip) or sec.where(ip, db) for ip in ips}


def _standing():
    """The bans standing in CrowdSec now: {address: (reason, origin, until)}."""
    bans = sec.standing_bans()
    if bans is not None:
        return bans
    code, out, _ = sec._run(['cscli', 'decisions', 'list', '--limit', '0', '-o', 'json'], 60)
    bans = {}
    try:
        for alert in (json.loads(out) or []) if code == 0 else []:
            for d in alert.get('decisions') or []:
                if d.get('type') == 'ban':
                    bans[str(d.get('value'))] = (d.get('scenario') or '', d.get('origin') or '', d.get('duration') or '')
    except ValueError:
        pass
    return bans


def _aim(e):
    """What an event was after (a key of AIMS)."""
    kind = e['KIND']
    if kind == 'bait':
        return 'bait'
    if kind in ('ssh-decoy', 'panel-decoy'):
        return 'look' if e['WHAT'].startswith('asked for') else 'guess'
    if kind == 'tripwire':
        return 'look'
    if kind == 'mail-trap':
        return 'guess' if e['WHAT'].startswith('login') else 'spam'
    for text in (e['WHAT'], e['DETAIL']):
        for aim, sign in AIM_SIGNS:
            if sign.search(text or ''):
                return aim
    return 'secrets' if e['WHAT'] == 'bait file taken' else 'look'


def _outcome(es):
    """What became of the addresses behind ES (newest first): how many were banned, how many at the
    first thing they did, and how many were back an hour or more after their ban."""
    first, ban, back = {}, {}, set()
    for e in reversed(es):
        ip = e['IP']
        if ip in ban and e['TS'] >= ban[ip] + BACK_AFTER:
            back.add(ip)
        if e['BANNED'] == 'yes':
            ban.setdefault(ip, e['TS'])
        first.setdefault(ip, e['BANNED'])
    return {'BANNED': len(ban), 'AT_ONCE': sum(1 for ip in ban if first[ip] == 'yes'), 'BACK': len(back)}


def _known(db, until):
    """Every address the history has from before UNTIL."""
    ips = set()
    for table in ('alerts', 'decoy', 'web_decoy', 'bait_hits', 'tripwire', 'panel_decoy', 'mail_traps'):
        ips.update(r['ip'] for r in _all(db, 'SELECT DISTINCT ip FROM %s WHERE ts < ?' % table, (until,)))
    marks = ','.join('?' * len(sec.CF_STOPPED))
    ips.update(r['ip'] for r in _all(db, 'SELECT DISTINCT ip FROM cf_events WHERE ts < ? AND action IN (%s)' % marks,
                                     (until,) + tuple(sec.CF_STOPPED)))
    return ips


def switches():
    """The traps and whether each is on."""
    decoy = sec.decoy_conf()
    return [
        {'KEY': 'repeat', 'NAME': 'Repeat-offender bans', 'ON': 'yes' if sec.repeat_on() else 'no', 'NOTE': '3 times in 90 days: 30 days, then for good'},
        {'KEY': 'ssh', 'NAME': 'Decoy SSH', 'ON': 'yes' if decoy.get('PORT') else 'no', 'NOTE': 'port %s' % (decoy.get('PORT') or '2222')},
        {'KEY': 'web', 'NAME': 'Decoy web paths', 'ON': 'yes' if sec.web_conf().get('ON') == 'yes' else 'no', 'NOTE': 'in every website'},
        {'KEY': 'bait', 'NAME': 'Bait credentials', 'ON': 'yes' if sec.bait_conf().get('ON') == 'yes' else 'no', 'NOTE': 'needs the decoy web paths'},
        {'KEY': 'tripwire', 'NAME': 'Tripwire ports', 'ON': 'yes' if sec.trip_conf().get('ON') == 'yes' else 'no', 'NOTE': 'Telnet, remote desktop, databases'},
        {'KEY': 'panel', 'NAME': 'Decoy panel login', 'ON': 'yes' if sec.panel_conf().get('ON') == 'yes' else 'no', 'NOTE': 'port %s' % (sec.panel_conf().get('PORT') or '8083')},
        {'KEY': 'mail', 'NAME': 'Mail traps', 'ON': 'yes' if sec.mail_conf().get('ON') == 'yes' else 'no', 'NOTE': 'trap mailboxes and addresses'},
    ]


DEVICE_WORDS = {'enrolled': 'Device enrolled', 'compliance': 'Device and the policy', 'blocked': 'Device refused',
                'lost': 'Device lost', 'found': 'Device found', 'retired': 'Device retired', 'deleted': 'Device deleted',
                'erased': 'Device erased', 'policy': 'Device policy changed', 'rooted': 'Device rooted',
                'asset': 'Device asset record'}


def device_events(days, user=None):
    """What happened to enrolled devices, shaped like the history's events (KIND 'device').
    USER: that account's only. Who looked at a personal device is left to the Devices section."""
    try:
        import hcp_mdm as mdm
        rows = mdm.events(days, user or None)
    except Exception:
        return []
    out = []
    for r in rows:
        if r['KIND'] == 'viewed':
            continue
        name = r['NAME'] or ('Every device' if r['KIND'] == 'policy' else 'A device')
        out.append({'TS': r['TS'], 'KIND': 'device', 'IP': '', 'SITE': '', 'WHAT': DEVICE_WORDS.get(r['KIND'], 'Device'),
                    'DETAIL': r['TEXT'][:300], 'BANNED': 'no', 'DEVICE': r['DEVICE'] or '',
                    'NAME': name, 'USER': r['USER'] or '', 'ACTOR': r['ACTOR'] or '', 'COUNTRY': '', 'NETWORK': ''})
    return out


def overview(days=7, devices=None):
    """The first screen: how much, compared with the stretch before, what stands, what just happened.
    DEVICES: 'all' or an account, to put what happened to enrolled devices in the list as well."""
    days = max(1, int(days))
    now = int(time.time())
    since, before = now - days * 86400, now - 2 * days * 86400
    db = _db()
    both = events(db, before)
    cur = [e for e in both if e['TS'] >= since]
    old = [e for e in both if e['TS'] < since]
    first = (db.execute('SELECT MIN(ts) FROM alerts').fetchone()[0] or now)

    def count(es, start):
        c = collections.Counter(e['KIND'] for e in es)
        aims = collections.Counter(_aim(e) for e in es)
        ips = {e['IP'] for e in es}
        n = {'EVENTS': len(es), 'ADDRESSES': len(ips), 'CROWDSEC': c['crowdsec'], 'CLOUDFLARE': c['cloudflare'],
             'DECOYS': sum(c[k] for k in DECOYS), 'AIMS': {k: aims[k] for k, _, _ in AIMS}, **_outcome(es)}
        # new to this server: only said when there is as much history from before to know it by
        if first <= start - days * 86400 + 3600:
            n['NEW'] = len(ips - _known(db, start))
        return n
    standing = _standing()
    reasons = collections.Counter()
    for reason, origin, _ in standing.values():
        reasons[REASONS.get(reason) or ('Blocklists' if origin in ('lists', 'CAPI', 'cscli-import') else 'CrowdSec' if origin == 'crowdsec' else 'By hand' if origin == 'cscli' else origin)] += 1
    place = _place(db, {e['IP'] for e in cur[:FEED]})
    feed = []
    for e in cur[:FEED]:
        e = _stamp(e)
        e['COUNTRY'], e['NETWORK'] = place[e['IP']]
        feed.append(e)
    if devices:
        mine = [_stamp(e) for e in device_events(days, None if devices == 'all' else devices) if e['TS'] >= since]
        # on top of the attacks, not in place of them: a busy day of attacks would push them all out
        feed = sorted(feed + mine[:DEVICE_FEED], key=lambda e: -e['TS'])
    return {'DAYS': days, 'SINCE': since, 'HISTORY_FROM': first, 'COMPARABLE': 'yes' if first <= before + 3600 else 'no',
            'NOW': count(cur, since), 'BEFORE': count(old, before), 'AIMS': {k: [name, mitre] for k, name, mitre in AIMS}, 'BANS': len(standing), 'BAN_REASONS': dict(reasons.most_common()),
            'SWITCHES': switches(), 'FEED': feed, 'KINDS': dict(KINDS)}


def timeline(days=7):
    """Events per day (per hour for two days or less), by source, and the bans made."""
    days = max(1, int(days))
    now = int(time.time())
    since = now - days * 86400
    hourly = days <= 2
    step, fmt = (3600, '%Y-%m-%d %H:00') if hourly else (86400, '%Y-%m-%d')
    labels, t = [], since
    while t <= now:
        label = time.strftime(fmt, time.localtime(t))
        if not labels or labels[-1] != label:
            labels.append(label)
        t += step // 2
    index = {l: i for i, l in enumerate(labels)}
    series = {k: [0] * len(labels) for k, _ in KINDS}
    hours = {k: [0] * 24 for k in ('crowdsec', 'cloudflare', 'decoys')}
    clock = {k: [0] * 24 for k, _ in KINDS}
    week = [[0] * 24 for _ in range(7)]  # Monday first
    db = _db()
    for e in events(db, since):
        tm = time.localtime(e['TS'])
        i = index.get(time.strftime(fmt, tm))
        if i is not None:
            series[e['KIND']][i] += 1
        hours['decoys' if e['KIND'] in DECOYS else e['KIND']][tm.tm_hour] += 1
        clock[e['KIND']][tm.tm_hour] += 1
        week[tm.tm_wday][tm.tm_hour] += 1
    bans = [0] * len(labels)
    stamps = [r['ts'] for r in _all(db, 'SELECT ts FROM alerts WHERE banned = 1 AND ts >= ?', (since,))]
    for table, _ in BAN_TABLES:
        stamps += [r['ts'] for r in _all(db, 'SELECT ts FROM %s WHERE ts >= ?' % table, (since,))]
    stamps += [r['ts'] for r in _all(db, 'SELECT ts FROM kit_bans WHERE ts >= ?', (since,))]
    for ts in stamps:
        i = index.get(time.strftime(fmt, time.localtime(ts)))
        if i is not None:
            bans[i] += 1
    services = collections.Counter(r['service'] for r in _all(db, 'SELECT service FROM alerts WHERE ts >= ?', (since,)))
    return {'DAYS': days, 'BUCKET': 'hour' if hourly else 'day', 'LABELS': labels, 'SERIES': series, 'BANS': bans,
            'HOURS': hours, 'CLOCK': {k: v for k, v in clock.items() if any(v)}, 'WEEK': week, 'SERVICES': dict(services.most_common()), 'KINDS': dict(KINDS)}


def geo(days=7):
    """Where it comes from: by country and by network."""
    days = max(1, int(days))
    since = int(time.time()) - days * 86400
    db = _db()
    es = events(db, since)
    place = _place(db, {e['IP'] for e in es})
    standing = _standing()

    def table(key):
        groups = collections.defaultdict(lambda: {'EVENTS': 0, 'ips': set(), 'kinds': collections.Counter()})
        for e in es:
            name = place[e['IP']][key] or 'unknown'
            g = groups[name]
            g['EVENTS'] += 1
            g['ips'].add(e['IP'])
            g['kinds'][e['KIND']] += 1
        rows = []
        for name, g in groups.items():
            rows.append({'NAME': name, 'EVENTS': g['EVENTS'], 'ADDRESSES': len(g['ips']),
                         'BANNED': len([i for i in g['ips'] if i in standing]),
                         'CROWDSEC': g['kinds']['crowdsec'], 'CLOUDFLARE': g['kinds']['cloudflare'],
                         'DECOYS': sum(g['kinds'][k] for k in DECOYS), 'KINDS': _kinds(g['kinds'])})
        rows.sort(key=lambda r: (-r['EVENTS'], r['NAME']))
        return rows
    countries, networks = table(0), table(1)
    # US metro and micro areas (Census CBSA); addresses outside the US, or placed too vaguely, are left out
    metro = sec.metros(place, db)
    us = {ip for ip, p in place.items() if p[0] == 'US'}
    for ip in us | set(metro):
        a = metro.get(ip)
        place[ip] = place[ip] + ((('%s (%s)' % (a['NAME'], a['KIND'])) if a else ''),)
    es = [e for e in es if len(place[e['IP']]) > 2 and place[e['IP']][2]]
    metros = table(2) if es else []
    return {'DAYS': days, 'EVENTS': sum(c['EVENTS'] for c in countries), 'ADDRESSES': len(place), 'COUNTRIES': countries[:60],
            'COUNTRY_COUNT': len(countries), 'NETWORKS': networks[:60], 'NETWORK_COUNT': len(networks),
            'METROS': metros[:60], 'METRO_COUNT': len(metros), 'US_ADDRESSES': len(us), 'US_PLACED': len(us & set(metro))}


def address(ip):
    """Everything the history knows about one address."""
    net = sec._network(ip)
    if net is None or net.num_addresses != 1:
        raise sec.Fail(sec.E_INVALID, 'not an address: %s' % ip[:60])
    ip = str(net.network_address)
    db = _db()
    es = events(db, 0, ip=ip)
    cn, network = _place(db, {ip})[ip]
    metro = sec.metros([ip], db).get(ip) or {}
    rng = next((r['range'] for r in _all(db, "SELECT range FROM alerts WHERE ip = ? AND range != '' LIMIT 1", (ip,))), '')
    now_standing = _standing()
    standing = now_standing.get(ip)
    bans = []
    for table, reason in BAN_TABLES:
        for r in _all(db, 'SELECT ts, state FROM %s WHERE ip = ?' % table, (ip,)):
            bans.append((r['ts'], reason, r['state']))
    for r in _all(db, 'SELECT ts, reason, state FROM kit_bans WHERE ip = ?', (ip,)):
        bans.append((r['ts'], r['reason'], r['state']))
    state = {1: 'standing', 2: 'never made', 4: 'lifted', 0: 'ran out'}
    kinds = collections.Counter(e['KIND'] for e in es)
    ours = sec._ours(sec.trusted())(ip)
    # the blocklists that block it: the very large ones in the firewall, and the ranges the others
    # gave CrowdSec (CrowdSec keeps a range as one ban, so the address alone doesn't find it)
    lists = sec.bl_holding(ip)
    for value, (scenario, origin, _) in now_standing.items():
        if scenario.startswith('blocklist:'):
            r = sec._network(value)
            if r is not None and r.version == net.version and net.subnet_of(r):
                name = scenario.split(':', 1)[1].split('#', 1)[0]
                if name not in lists:
                    lists.append(name)
    chance = 'no'                             # on a blocklist, and still let into the websites
    try:
        import hcp_blocknotice as bn
        if (lists or (standing and standing[1] == 'cscli-import')) and not ours and bn.chance_set(net.version):
            own = [n for n in map(sec._network, sec.own_bans() or [ip]) if n is not None and n.version == net.version]
            chance = 'no' if any(net.subnet_of(n) for n in own) else 'yes'
    except Exception:  # noqa: BLE001
        pass
    return {'IP': ip, 'CHANCE': chance, 'COUNTRY': cn, 'NETWORK': network, 'RANGE': rng, 'METRO': metro, 'OURS': 'yes' if ours else 'no',
            'BANNED': 'yes' if standing else 'no',
            'BAN': {'REASON': REASONS.get(standing[0], standing[0]), 'ORIGIN': standing[1], 'LEFT': standing[2]} if standing else {},
            'BANS': [{'TIME': time.strftime('%Y-%m-%d %H:%M', time.localtime(ts)), 'REASON': REASONS.get(reason, reason),
                      'STATE': state.get(s, str(s))} for ts, reason, s in sorted(bans, reverse=True)],
            'EVENTS': len(es), 'FIRST': es[-1]['TS'] if es else 0, 'LAST': es[0]['TS'] if es else 0,
            'KINDS': {dict(KINDS)[k]: n for k, n in kinds.most_common()},
            'SITES': dict(collections.Counter(e['SITE'] for e in es if e['SITE']).most_common(12)),
            'LIST': [_stamp(e) for e in es[:400]], 'GEO': ip_geo(ip), 'LISTS': lists}


def _hostname(ip, wait=2.0):
    """The name the address gives itself (reverse DNS), or '' when it has none or takes too long."""
    import socket
    import threading
    found = []

    def ask():
        try:
            found.append(socket.gethostbyaddr(ip)[0])
        except (OSError, UnicodeError, ValueError):
            pass
    t = threading.Thread(target=ask, daemon=True)
    t.start()
    t.join(wait)
    name = found[0] if found else ''
    return name if re.fullmatch(r'[A-Za-z0-9._-]{1,253}', name) else ''


def ip_geo(ip):
    """What the GeoIP databases CrowdSec keeps (GeoLite2 City and ASN) say about an address, the
    way echoip (ifconfig.co) shows it: place, time zone, network and name. '' for what is not known."""
    import ipaddress
    import struct
    a = ipaddress.ip_address(ip)
    out = {'VERSION': a.version, 'DECIMAL': str(int(a)), 'CITY': '', 'REGION': '', 'REGION_CODE': '', 'POSTAL': '',
           'COUNTRY': '', 'COUNTRY_NAME': '', 'REGISTERED': '', 'CONTINENT': '', 'EU': 'no', 'TIME_ZONE': '',
           'ACCURACY': 0, 'ASN': '', 'ASN_ORG': '', 'HOSTNAME': '', 'PUBLIC': 'yes' if a.is_global else 'no'}
    en = lambda d: str(((d or {}).get('names') or {}).get('en') or '')
    num = lambda v: struct.unpack('>d' if len(v) == 8 else '>f', v)[0] if isinstance(v, bytes) and len(v) in (4, 8) else v
    try:
        city = sec._geo('GeoLite2-City.mmdb')
        rec = (city.get(ip) if city else None) or {}
        country = rec.get('country') or {}
        reg = rec.get('registered_country') or {}
        sub = (rec.get('subdivisions') or [{}])[0] or {}
        loc = rec.get('location') or {}
        out.update({'CITY': en(rec.get('city')), 'REGION': en(sub), 'REGION_CODE': str(sub.get('iso_code') or ''),
                    'POSTAL': str((rec.get('postal') or {}).get('code') or ''),
                    'COUNTRY': str(country.get('iso_code') or reg.get('iso_code') or ''),
                    'COUNTRY_NAME': en(country) or en(reg),
                    'REGISTERED': str(reg.get('iso_code') or '') if country.get('iso_code') and reg.get('iso_code') != country.get('iso_code') else '',
                    'CONTINENT': en(rec.get('continent')),
                    'EU': 'yes' if country.get('is_in_european_union') is True else 'no',
                    'TIME_ZONE': str(loc.get('time_zone') or ''),
                    'ACCURACY': int(loc.get('accuracy_radius') or 0) if isinstance(loc.get('accuracy_radius'), int) else 0})
        lat, lon = num(loc.get('latitude')), num(loc.get('longitude'))
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and not isinstance(lat, bool) \
                and -90 <= lat <= 90 and -180 <= lon <= 180:
            out.update({'LAT': round(float(lat), 4), 'LON': round(float(lon), 4)})
            out['X'], out['Y'] = _xy(float(lat), float(lon))
        asn = sec._geo('GeoLite2-ASN.mmdb')
        arec = (asn.get(ip) if asn else None) or {}
        if arec.get('autonomous_system_number'):
            out['ASN'] = 'AS%d' % int(arec['autonomous_system_number'])
        out['ASN_ORG'] = str(arec.get('autonomous_system_organization') or '')
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, struct.error):
        pass
    if a.is_global:
        out['HOSTNAME'] = _hostname(ip)
    return out


def sites():
    """The websites of this server, for the picker."""
    return sorted(d for d, _, _ in sec._web_sites())


def site(domain, days=7):
    """What was aimed at one website."""
    domain = (domain or '').lower().strip()
    if not re.fullmatch(r'[a-z0-9.-]{1,253}', domain):
        raise sec.Fail(sec.E_INVALID, 'not a domain: %s' % domain[:60])
    days = max(1, int(days))
    since = int(time.time()) - days * 86400
    db = _db()
    es = events(db, since, host=domain)
    place = _place(db, {e['IP'] for e in es})
    standing = _standing()
    by_ip = collections.defaultdict(list)
    for e in es:
        by_ip[e['IP']].append(e)
    paths = collections.Counter()
    for r in _all(db, 'SELECT paths, sites FROM alerts WHERE ts >= ?', (since,)):
        if domain in _list(r['sites']):
            paths.update(_list(r['paths']))
    for e in es:
        if e['KIND'] in ('web-decoy', 'cloudflare') and e['DETAIL']:
            paths[e['DETAIL'].split(' ', 1)[-1].split('?')[0]] += 1
    per_day = collections.Counter(time.strftime('%Y-%m-%d', time.localtime(e['TS'])) for e in es)
    for t in range(since, int(time.time()) + 1, 43200):  # the quiet days too
        per_day.setdefault(time.strftime('%Y-%m-%d', time.localtime(t)), 0)
    top = []
    for ip in sorted(by_ip, key=lambda i: -len(by_ip[i]))[:25]:
        rs = by_ip[ip]
        top.append({'IP': ip, 'COUNTRY': place[ip][0], 'NETWORK': place[ip][1], 'EVENTS': len(rs),
                    'BANNED': 'yes' if ip in standing else 'no',
                    'KINDS': [dict(KINDS)[k] for k, _ in collections.Counter(e['KIND'] for e in rs).most_common(3)]})
    kinds = collections.Counter(e['KIND'] for e in es)
    return {'DOMAIN': domain, 'DAYS': days, 'EVENTS': len(es), 'ADDRESSES': len(by_ip),
            'KINDS': {dict(KINDS)[k]: n for k, n in kinds.most_common()},
            'ATTACKS': dict(collections.Counter(e['WHAT'] for e in es).most_common(12)),
            'PATHS': dict(paths.most_common(25)), 'PER_DAY': dict(sorted(per_day.items())), 'TOP': top,
            'FEED': [dict(_stamp(e), COUNTRY=place[e['IP']][0]) for e in es[:FEED]]}


# ---- the threat map ----
MAP_POINTS = 300             # the places drawn; the rest are counted, not drawn


def _xy(lat, lon):
    """A latitude and longitude in the 1000 x 435 box of the panel's world map (Equal Earth, the
    same arithmetic as cs_world_xy in web/templates/includes/crowdsec_world.php)."""
    import math
    a1, a2, a3, a4 = 1.340264, -0.081106, 0.000893, 0.003796
    t = math.asin(math.sqrt(3) / 2 * math.sin(math.radians(max(-57.0, min(84.0, lat)))))
    t2 = t * t
    t6 = t2 * t2 * t2
    x = 2 * math.sqrt(3) * math.radians(lon) * math.cos(t) / (3 * (a1 + 3 * a2 * t2 + t6 * (7 * a3 + 9 * a4 * t2)))
    y = t * (a1 + a2 * t2 + t6 * (a3 + a4 * t2))
    return round((x + 2.7066299836960743) * 184.7315676733982, 1), round((1.3067131388872923 - y) * 184.7315676733982, 1)


def _spot(ip):
    """(lat, lon, city, country code) of an address from CrowdSec's GeoLite2-City, or None."""
    import struct
    city = sec._geo('GeoLite2-City.mmdb')
    if not city:
        return None
    try:
        rec = city.get(ip) or {}
        loc = rec.get('location') or {}
        # the reader of hcp_security leaves numbers with a point as their bytes (big-endian double or float)
        num = lambda v: struct.unpack('>d' if len(v) == 8 else '>f', v)[0] if isinstance(v, bytes) and len(v) in (4, 8) else v
        lat, lon = num(loc.get('latitude')), num(loc.get('longitude'))
        if isinstance(lat, bool) or isinstance(lon, bool) or not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
            return None
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return None
        name = str(((rec.get('city') or {}).get('names') or {}).get('en') or '')
        cn = str((rec.get('country') or rec.get('registered_country') or {}).get('iso_code') or '')
        return float(lat), float(lon), name, cn
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, struct.error):
        return None


def _server_spot():
    """Where this server is: its public address (a NAT address of Hestia's, else a public one of its own)."""
    import glob
    import ipaddress
    candidates = []
    for path in sorted(glob.glob(os.path.join(sec.HESTIA, 'data', 'ips', '*'))):
        try:
            with open(path, encoding='utf-8') as f:
                m = re.search(r"NAT='([^']+)'", f.read())
        except OSError:
            m = None
        candidates += [m.group(1)] if m else []
        candidates.append(os.path.basename(path))
    for ip in candidates:
        try:
            if not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        spot = _spot(ip)
        if spot:
            return spot
    return None


def world(days=7):
    """The threat map: every place attacks came from in the period (all sources of the history),
    placed in the box of the world map, and this server."""
    days = max(1, int(days))
    since = int(time.time()) - days * 86400
    db = _db()
    es = events(db, since)
    standing = _standing()
    spots, places, located = {}, {}, 0
    for e in es:
        ip = e['IP']
        if ip not in spots:
            spots[ip] = _spot(ip)
        spot = spots[ip]
        if not spot:
            continue
        located += 1
        key = (round(spot[0], 1), round(spot[1], 1))
        g = places.get(key)
        if g is None:
            g = places[key] = {'EVENTS': 0, 'ips': set(), 'kinds': collections.Counter(), 'cities': collections.Counter(),
                               'cn': collections.Counter(), 'LAST': 0}
        g['EVENTS'] += 1
        g['ips'].add(ip)
        g['kinds'][e['KIND']] += 1
        g['cities'][spot[2]] += 1
        g['cn'][spot[3]] += 1
        g['LAST'] = max(g['LAST'], e['TS'])
    points = []
    for (lat, lon), g in places.items():
        x, y = _xy(lat, lon)
        points.append({'X': x, 'Y': y, 'EVENTS': g['EVENTS'], 'ADDRESSES': len(g['ips']),
                       'BANNED': len([i for i in g['ips'] if i in standing]),
                       'CITY': g['cities'].most_common(1)[0][0], 'COUNTRY': g['cn'].most_common(1)[0][0],
                       'NETWORK': '', '_ips': g['ips'],
                       'CROWDSEC': g['kinds']['crowdsec'], 'CLOUDFLARE': g['kinds']['cloudflare'],
                       'DECOYS': sum(g['kinds'][k] for k in DECOYS), 'KINDS': _kinds(g['kinds']),
                       'LAST': time.strftime('%Y-%m-%d %H:%M', time.localtime(g['LAST']))})
    points.sort(key=lambda r: (-r['EVENTS'], r['X'], r['Y']))
    # the networks only of the places that are drawn: looking one up is the slow part
    top = points[:MAP_POINTS]
    nets = _place(db, {ip for p in top for ip in p['_ips']}) if top else {}
    for p in top:
        net = collections.Counter(nets[ip][1] for ip in p['_ips'] if nets.get(ip) and nets[ip][1]).most_common(1)
        p['NETWORK'] = net[0][0] if net else ''
    for p in points:
        del p['_ips']
    server = _server_spot()
    return {'DAYS': days, 'EVENTS': len(es), 'LOCATED': located, 'PLACES': len(points),
            'COUNTRIES': len({p['COUNTRY'] for p in points if p['COUNTRY']}),
            'SERVER': dict(zip(('X', 'Y'), _xy(server[0], server[1])), CITY=server[2], COUNTRY=server[3]) if server else {},
            'POINTS': top}


def usmap():
    """The shapes of the US map: metro and micro areas (Census CBSA) and the states, projected
    the way the Census Bureau's national map is (built once, hcp_cbsa)."""
    import hcp_cbsa
    m = hcp_cbsa.build_map()
    if not m:
        raise sec.Fail(sec.E_NOTEXIST, 'The Census metro area boundaries are not fetched yet: run v-update-security-history --cbsa')
    return m


def usgeo():
    """The metro and micro areas in latitude and longitude, for the Google map (hcp_cbsa)."""
    import hcp_cbsa
    g = hcp_cbsa.build_geo()
    if not g:
        raise sec.Fail(sec.E_NOTEXIST, 'The Census metro area boundaries are not fetched yet: run v-update-security-history --cbsa')
    return g


def us(days=7):
    """The live US map: for every metro/micro area attacks came from, how many, from how many
    addresses, the newest, what caught them; the addresses as dots; the newest events."""
    import hcp_cbsa
    days = max(1, int(days))
    now = int(time.time())
    since = now - days * 86400
    db = _db()
    es = events(db, since)
    place = _place(db, {e['IP'] for e in es})
    us_ips = {ip for ip, p in place.items() if p[0] == 'US'}
    metro = sec.metros(us_ips, db)
    standing = _standing()
    areas = {}
    dots = {}
    feed = []
    for e in es:
        ip = e['IP']
        a = metro.get(ip)
        if not a:
            continue
        g = areas.get(a['CODE'])
        if g is None:
            g = areas[a['CODE']] = {'CODE': a['CODE'], 'NAME': a['NAME'], 'KIND': a['KIND'], 'EVENTS': 0, 'ips': collections.Counter(),
                                    'kinds': collections.Counter(), 'nets': collections.Counter(), 'LAST': 0, 'RECENT': 0}
        g['EVENTS'] += 1
        g['ips'][ip] += 1
        g['kinds'][e['KIND']] += 1
        g['LAST'] = max(g['LAST'], e['TS'])
        if e['TS'] >= now - 900:
            g['RECENT'] += 1
        if place[ip][1]:
            g['nets'][place[ip][1]] += 1
        if len(feed) < 40:
            f = _stamp(e)
            f['AREA'], f['CODE'], f['NETWORK'] = a['NAME'], a['CODE'], place[ip][1]
            feed.append(f)
    for ip in {ip for g in areas.values() for ip in g['ips']}:
        p = hcp_cbsa._point(ip)
        if p:
            key = (round(p[0], 2), round(p[1], 2))
            d = dots.setdefault(key, {'ips': set(), 'code': metro[ip]['CODE'], 'name': metro[ip]['NAME']})
            d['ips'].add(ip)
    out_areas = []
    for g in areas.values():
        ips = g.pop('ips')
        kinds, nets = g.pop('kinds'), g.pop('nets')
        g.update({'ADDRESSES': len(ips), 'BANNED': len([i for i in ips if i in standing]),
                  'CROWDSEC': kinds['crowdsec'], 'CLOUDFLARE': kinds['cloudflare'],
                  'DECOYS': sum(kinds[k] for k in DECOYS), 'KINDS': _kinds(kinds),
                  'NETWORKS': [n for n, _ in nets.most_common(3)],
                  'IPS': [{'IP': i, 'EVENTS': n, 'BANNED': 'yes' if i in standing else 'no', 'NETWORK': place[i][1]}
                          for i, n in ips.most_common(15)],
                  'AGO': now - g['LAST']})
        out_areas.append(g)
    out_areas.sort(key=lambda g: (-g['EVENTS'], g['NAME']))
    out_dots = []
    for (lat, lon), d in dots.items():
        x, y = hcp_cbsa.project_point(lat, lon, d['name'])
        out_dots.append({'X': x, 'Y': y, 'LAT': lat, 'LON': lon, 'N': len(d['ips']), 'CODE': d['code']})
    server = _server_spot()
    srv = {}
    if server and server[3] == 'US':
        a = hcp_cbsa.area_at(server[0], server[1]) or {}
        x, y = hcp_cbsa.project_point(server[0], server[1], a.get('NAME', ''))
        srv = {'X': x, 'Y': y, 'LAT': round(server[0], 3), 'LON': round(server[1], 3), 'CITY': server[2], 'AREA': a.get('NAME', '')}
    return {'DAYS': days, 'NOW': now, 'EVENTS': sum(g['EVENTS'] for g in out_areas), 'AREAS': out_areas,
            'DOTS': out_dots[:1500], 'FEED': feed, 'SERVER': srv, 'US_ADDRESSES': len(us_ips), 'US_PLACED': len(metro),
            'US_EVENTS': len([e for e in es if e['IP'] in us_ips]), 'RECENT': sum(g['RECENT'] for g in out_areas)}


def _kinds(counts):
    """How many each source and each trap caught, those that caught nothing left out."""
    return {k: counts[k] for k, _ in KINDS if counts[k]}


# ---- the dashboard on an address of its own (v-change-sys-security-dashboard) ----
FRONT_CONF = os.path.join(sec.HESTIA, 'conf', 'security-dashboard.conf')
FRONT_NGINX = os.path.join(sec.HESTIA, 'conf', 'security-dashboard.nginx')
# what the panel reads (its PHP user cannot open conf/): the secret and the name
FRONT_PANEL = os.path.join(sec.HESTIA, 'data', 'security-dashboard.panel')
FRONT_TPL = 'hestia-security'
FRONT_NGINX_TEXT = '''# Written by v-change-sys-security-dashboard: what the dashboard's own address lets through to
# the panel. Its login, the dashboard and the files those two pages load; nothing else.
proxy_http_version 1.1;
proxy_set_header   Host            $host;
proxy_set_header   Connection      "";
proxy_set_header   X-Real-IP       $remote_addr;
proxy_set_header   X-Hestia-Front  "%(secret)s";
# the panel wants a page asked for from one of its own pages; a bookmark has none
proxy_set_header   Referer         "https://$host/";
proxy_read_timeout 120s;
add_header X-Robots-Tag "noindex, nofollow" always;

# only the address the administrator chose: any other web domain put on this template shows nothing
if ($host != "%(domain)s") { return 404; }

location = / { return 302 /list/security/; }
# the trap catches list this server publishes (v-change-trap-catches publish on), for the kit's
# other servers: attackers' addresses only, nothing of this server's own
# the kit's servers sending their trap catches (lib/hcp_trapshare.py, on the publishing server)
location ^~ /trap-catches/ {
	allow all;
	access_log off;
	client_max_body_size 300k;
	proxy_pass http://127.0.0.1:8798;
	proxy_set_header Host $host;
	proxy_set_header X-Real-IP $remote_addr;
	proxy_read_timeout 60s;
}
location = /trap-catches.txt {
	allow all;
	alias /var/lib/hestia-trapcatches/trap-catches.txt;
	default_type text/plain;
	charset utf-8;
	add_header Cache-Control "public, max-age=300" always;
	add_header X-Robots-Tag "noindex, nofollow" always;
}
# live updates (v-change-sys-live): a websocket, straight to Centrifugo
location = /mdm/remote/live {
	access_log off;
	proxy_pass http://127.0.0.1:8797/connection/websocket;
	proxy_set_header Host $host;
	proxy_set_header X-Real-IP $remote_addr;
	proxy_set_header Upgrade $http_upgrade;
	proxy_set_header Connection "Upgrade";
	proxy_read_timeout 120s;
	proxy_send_timeout 120s;
	proxy_buffering off;
	# two of these for every open page: the messages are small
	proxy_buffer_size 4k;
}
# remote access to phones (v-change-sys-mdm-remote): a websocket, straight to its relay
location ^~ /mdm/remote/ {
	access_log off;
	proxy_pass http://127.0.0.1:8796;
	proxy_set_header Host $host;
	proxy_set_header X-Real-IP $remote_addr;
	proxy_set_header Upgrade $http_upgrade;
	proxy_set_header Connection "Upgrade";
	proxy_read_timeout 600s;
	proxy_send_timeout 600s;
	proxy_buffering off;
}
# not in the web domain's log, which its owner can read: the session's token, the addresses looked up
location ~ ^/(logout/|list/security/data[.]php) { access_log off; proxy_pass https://127.0.0.1:%(port)s; }
# a website reading what the server saw against it (lib/hcp_sitekey.py): its site key is all it has
location = /api/site-security/ { proxy_pass https://127.0.0.1:%(port)s; }
# the owner's other systems reporting their events and reading the dashboard's data (lib/hcp_api.py): a key each
location = /api/events/ { client_max_body_size 80k; proxy_pass https://127.0.0.1:%(port)s; }
location = /api/data/ { proxy_pass https://127.0.0.1:%(port)s; }
# a device's check-in (the app, Windows, Apple) gets through a CrowdSec ban on its address: it
# proves who it is with its own key, and a check-in that does frees the address (hcp_mdm.vouch),
# unless the device is marked compromised. Without a valid key it is refused there as anywhere.
location ~ ^/mdm/(app|windows|apple)[.]php$ { allow all; proxy_pass https://127.0.0.1:%(port)s; }
location ~ ^/(login|list/security|footprint|device-check|mdm)/ { proxy_pass https://127.0.0.1:%(port)s; }
location ~ ^/(css|js|images|fonts|webfonts)/ { proxy_pass https://127.0.0.1:%(port)s; }
# where the panel sends somebody after the login
location ~ ^/list/(user|web|crowdsec)/ { return 302 /list/security/; }
location / { return 404; }
'''


def front_conf():
    try:
        with open(FRONT_CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        return {}


def _hestia(name):
    try:
        with open(os.path.join(sec.HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='([^'\n]*)'$", f.read(), re.M)).get(name, '')
    except OSError:
        return ''


def _owner(domain):
    """The user a web domain (or alias) of this server belongs to, and its proxy template."""
    import glob
    for conf in glob.glob(os.path.join(sec.HESTIA, 'data', 'users', '*', 'web.conf')):
        try:
            lines = open(conf, encoding='utf-8').read().splitlines()
        except OSError:
            continue
        for line in lines:
            pairs = dict(re.findall(r"(\w+)='([^']*)'", line))
            if domain == pairs.get('DOMAIN') or domain in pairs.get('ALIAS', '').split(','):
                return conf.split(os.sep)[-2], pairs.get('PROXY', ''), pairs.get('DOMAIN', '')
    return None, '', ''


def _room(user, hv):
    """Room for one more website of USER (the administrator): HestiaCP's own package for that
    account allows one, which the panel's own name has taken. The limit goes up by one, in the
    package too when nobody else is on it (so that it stays). The sentence to say so, or ''."""
    import glob
    try:
        pairs = dict(re.findall(r"^(\w+)='([^'\n]*)'", open(os.path.join(sec.HESTIA, 'data', 'users', user, 'user.conf'),
                                                           encoding='utf-8').read(), re.M))
    except OSError:
        return ''
    limit, used = pairs.get('WEB_DOMAINS', ''), pairs.get('U_WEB_DOMAINS', '0')
    if not limit.isdigit() or not used.isdigit() or int(used) < int(limit):
        return ''
    new = str(int(used) + 1)
    if hv('v-change-user-config-value', user, 'WEB_DOMAINS', new)[0] != 0:
        return ''
    package = pairs.get('PACKAGE', '')
    pkg = os.path.join(sec.HESTIA, 'data', 'packages', package + '.pkg')
    others = [c for c in glob.glob(os.path.join(sec.HESTIA, 'data', 'users', '*', 'user.conf'))
              if c.split(os.sep)[-2] != user and "PACKAGE='%s'" % package in open(c, encoding='utf-8', errors='replace').read()]
    if re.fullmatch(r'[\w.-]+', package) and os.path.isfile(pkg) and not others:
        text = open(pkg, encoding='utf-8').read()
        now = re.search(r"^WEB_DOMAINS='(\d+)'$", text, re.M)
        if now and int(now.group(1)) < int(new):
            with open(pkg + '.new', 'w', encoding='utf-8') as f:
                os.fchmod(f.fileno(), os.stat(pkg).st_mode & 0o777)
                f.write(text.replace(now.group(0), "WEB_DOMAINS='%s'" % new, 1))
            os.replace(pkg + '.new', pkg)
    return ' %s may now have %s websites (it was %s).' % (user, new, limit)


def _parent_owner(domain):
    """The user who has the domain DOMAIN is a subdomain of (its DNS zone, else its website), or ''.
    HestiaCP lets only that user add a website under it (ENFORCE_SUBDOMAIN_OWNERSHIP), and the DNS
    record of a new web domain goes into its owner's zone: the dashboard's web domain is made
    there when the administrator may not add it, and handed to the administrator afterwards."""
    import glob
    labels = domain.split('.')
    for i in range(1, len(labels) - 1):
        parent = '.'.join(labels[i:])
        for kind in ('dns.conf', 'web.conf'):
            for conf in sorted(glob.glob(os.path.join(sec.HESTIA, 'data', 'users', '*', kind))):
                try:
                    if "DOMAIN='%s'" % parent in open(conf, encoding='utf-8').read():
                        return conf.split(os.sep)[-2]
                except OSError:
                    pass
    return ''


def front_base():
    """The domain this server's own name is under (webserver.example.com: example.com), where a
    dashboard given by its name alone gets its address. A server named example.com: that."""
    import socket
    host = os.uname().nodename.lower().rstrip('.')
    if '.' not in host:
        host = socket.getfqdn().lower().rstrip('.')
    labels = host.split('.')
    return '.'.join(labels[1:]) if len(labels) > 2 else host if len(labels) == 2 else ''


def front_ssl(conf):
    """Whether the dashboard's own address has a certificate: without one it can't be opened."""
    user, _, main = _owner(conf.get('DOMAIN') or '-')
    if not user:
        return False
    with open(os.path.join(sec.HESTIA, 'data', 'users', user, 'web.conf'), encoding='utf-8') as f:
        return any(re.match(r"DOMAIN='%s'" % re.escape(main), l) and " SSL='yes'" in l for l in f)


def front_ssl_sync(change=True):
    """The panel told when that certificate came or went (reapply.py looks): until it is there the
    dashboard opens in the panel. True when it was told something new (or, not CHANGE, would be)."""
    conf = front_conf()
    try:
        with open(FRONT_PANEL, encoding='utf-8') as f:
            waits = "\nSSL='no'\n" in '\n' + f.read()
    except OSError:
        return False
    if conf.get('ON') != 'yes' or waits != front_ssl(conf):
        return False
    if change:
        front_write(conf)
    return True


def front_write(conf):
    """The settings, the copy of the secret and the name for the panel (its group may read that
    file, nobody else), and what nginx lets through."""
    import grp
    import secrets
    if not re.fullmatch(r'[0-9a-f]{32,}', conf.get('SECRET', '')):
        conf['SECRET'] = secrets.token_hex(24)
    with open(FRONT_CONF + '.new', 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(''.join("%s='%s'\n" % (k, conf[k]) for k in ('ON', 'DOMAIN', 'NAME', 'OWNER', 'SECRET') if k in conf))
    os.replace(FRONT_CONF + '.new', FRONT_CONF)
    with open(FRONT_PANEL + '.new', 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o640)
        try:
            os.fchown(f.fileno(), 0, grp.getgrnam('hestiaweb').gr_gid)
        except (KeyError, OSError):
            pass
        # off: the name stays, the secret and the address go (the panel then takes no address
        # from anyone, and its links to the dashboard stay in the panel)
        f.write(''.join("%s='%s'\n" % (k, conf[k]) for k in (('NAME', 'SECRET', 'DOMAIN') if conf.get('ON') == 'yes' else ('NAME',)) if k in conf))
        if conf.get('ON') == 'yes' and not front_ssl(conf):
            f.write("SSL='no'\n")            # the panel doesn't send anyone there yet
    os.replace(FRONT_PANEL + '.new', FRONT_PANEL)
    if conf.get('ON') == 'yes':
        # under a name no "security-dashboard.nginx*" of an older template takes in as well
        work = os.path.join(sec.HESTIA, 'conf', '.security-dashboard.tmp')
        with open(work, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(FRONT_NGINX_TEXT % {'secret': conf['SECRET'], 'port': _hestia('BACKEND_PORT') or '8083',
                                        'domain': conf['DOMAIN']})
        os.replace(work, FRONT_NGINX)
    elif os.path.exists(FRONT_NGINX):
        os.remove(FRONT_NGINX)


def front_change(state, domain='', name=''):
    """on DOMAIN: the dashboard at https://DOMAIN/ (a web domain of the administrator, made here
    when it is not there yet). off: that address answers "not found" again."""
    state, word = (state or '').lower(), (domain or '').strip().rstrip('.')
    domain = word.lower()
    conf = front_conf()
    hv = lambda name, *args: sec._run([os.path.join(sec.HESTIA, 'bin', name)] + list(args), 300)
    if state == 'off':
        conf['ON'] = 'no'
        front_write(conf)
        hv('v-restart-proxy')
        return 'The dashboard has no address of its own any more; it stays in the panel (Security > Dashboard).' + (
            ' The web domain %s is still there: v-delete-web-domain removes it.' % conf['DOMAIN'] if conf.get('DOMAIN') else '')
    if state != 'on':
        raise sec.Fail(sec.E_ARGS, 'usage: v-change-sys-security-dashboard on NAME|DOMAIN [NAME] | off')
    name = (name or '').strip()
    if word and '.' not in word:
        # a name alone: its address is that name under the domain of this server's own name
        base, label = front_base(), re.sub(r'[^a-z0-9]+', '-', domain).strip('-')[:40].strip('-')
        if not label:
            raise sec.Fail(sec.E_INVALID, 'the name needs a letter or a digit')
        if not base:
            raise sec.Fail(sec.E_INVALID, 'this server\'s name (%s) is not under a domain: give the whole address, such as %s.example.com'
                           % (os.uname().nodename, label))
        domain, name = label + '.' + base, name or word
    if name and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}', name):
        raise sec.Fail(sec.E_INVALID, 'NAME is up to 40 letters, digits, spaces, dots, dashes')
    domain = domain or conf.get('DOMAIN', '')
    if not re.fullmatch(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', domain):
        raise sec.Fail(sec.E_INVALID, 'give the dashboard a name (Watch: its address is then watch.%s) or a whole address'
                       % (front_base() or 'example.com'))
    if not os.path.exists(os.path.join(sec.HESTIA, 'web', 'list', 'security', 'index.php')):
        raise sec.Fail(sec.E_NOTEXIST, 'the dashboard is not installed in the panel (run reapply.py)')
    if "X_HESTIA_FRONT" not in open(os.path.join(sec.HESTIA, 'web', 'inc', 'helpers.php'), encoding='utf-8').read():
        raise sec.Fail(sec.E_NOTEXIST, 'the panel does not take the visitor\'s address from the web server yet (panel step 20-front-address.py: run reapply.py). '
                       'Without it a password guesser at the new address could not be banned.')
    for ext in ('.tpl', '.stpl'):
        if not os.path.exists(os.path.join(sec.HESTIA, 'data', 'templates', 'web', 'nginx', FRONT_TPL + ext)):
            raise sec.Fail(sec.E_NOTEXIST, 'the nginx template %s is not installed (run reapply.py)' % FRONT_TPL)
    if conf.get('ON') != 'yes' and (not os.path.exists('/usr/bin/cscli') or
                                    sec._run(['systemctl', '-q', 'is-active', 'crowdsec-firewall-bouncer'], 20)[0] != 0):
        raise sec.Fail(sec.E_NOTEXIST, 'CrowdSec with its firewall bouncer is not running: without it a password guesser at the new '
                       'address would be banned at the panel\'s own port only, not at this one (crowdsec.sh sets it up)')
    if domain == os.uname().nodename.lower():
        raise sec.Fail(sec.E_INVALID, '%s is the name of this server, where the panel itself answers: pick another' % domain)
    owner, proxy, main = _owner(domain)
    admin = _hestia('ROOT_USER') or 'admin'
    root = owner or admin
    # a website that is there already is taken only when it was the dashboard's before, of the same user
    ours = conf.get('DOMAIN') == domain and conf.get('OWNER', owner) == owner
    if owner and (main != domain or proxy not in (FRONT_TPL, '') and not ours):
        raise sec.Fail(sec.E_INVALID, '%s is already a website of this server (user %s): pick a name that is not in use' % (domain, owner))
    made, notes = False, ''
    if root != admin or not owner:
        notes += _room(admin, hv)
    if not owner:
        code, out, err = hv('v-add-web-domain', admin, domain)
        parent = _parent_owner(domain)
        if code != 0 and parent and parent != admin:
            # HestiaCP lets only the user who has the parent domain add a name under it: made there, moved below
            first = '%s: %s' % (admin, (out + err).strip()[:150])
            code, out, err = hv('v-add-web-domain', parent, domain)
            if code == 0:
                root = parent
            else:
                out, err = '%s / %s: %s' % (first, parent, (out + err).strip()[:150]), ''
        if code != 0:
            raise sec.Fail(sec.E_INVALID, 'the web domain could not be made: ' + (out + err).strip()[:400])
        made = True
    if root != admin:
        # the address the administrator signs in at belongs to the administrator: its website, its
        # certificate and its log are then out of any other account's reach
        code, out, err = hv('v-change-domain-owner', domain, admin)
        if _owner(domain)[0] == admin:
            notes += ' The web domain was moved from user %s to %s.' % (root, admin)
            root = admin
        else:
            notes += ' The web domain could not be moved to %s (%s).' % (admin, (out + err).strip()[-150:] or 'no reason given')
    # the address it had before goes back to an ordinary website (it would show "not found" only)
    old = conf.get('DOMAIN', '')
    if old and old != domain:
        o, p, m = _owner(old)
        if o and m == old and p == FRONT_TPL:
            hv('v-change-web-domain-proxy-tpl', o, old, 'default', '', 'no')
    conf.update(ON='yes', DOMAIN=domain, OWNER=root)
    if name:
        conf['NAME'] = name
    front_write(conf)
    code, out, err = hv('v-change-web-domain-proxy-tpl', root, domain, FRONT_TPL, '', 'yes')
    if code != 0:
        raise sec.Fail(sec.E_INVALID, 'the web domain could not be put on the %s template: %s' % (FRONT_TPL, (out + err).strip()[:300]))
    hv('v-restart-proxy')
    ssl = "SSL='yes'" in next((l for l in open(os.path.join(sec.HESTIA, 'data', 'users', root, 'web.conf'), encoding='utf-8')
                                if "DOMAIN='%s'" % domain in l), '')
    if not ssl:
        code, _, _ = hv('v-add-letsencrypt-domain', root, domain)
        ssl = code == 0
    front_ssl_sync()
    try:
        role = re.search(r"ROLE='(\w*)'", open(os.path.join(sec.HESTIA, 'data', 'users', root, 'user.conf'), encoding='utf-8').read())
        plain = root != admin and not (role and role.group(1) == 'admin')
    except OSError:
        plain = False
    return 'The dashboard is at https://%s/ (the panel\'s login, then the dashboard).%s%s The web domain belongs to user %s%s.%s' % (
        domain, ' The web domain was made for it.' if made else '', notes, root,
        ', who has the domain it is under and so can change this website and its certificate (fine when that account is yours; otherwise pick an address under a domain of your own)' if plain else '',
        '' if ssl else ' It has no certificate yet: the address has to point at this server first. '
        'It is tried again every 5 minutes (v-update-web-ssl-auto); until then the dashboard opens in the panel (Security > Dashboard).')
