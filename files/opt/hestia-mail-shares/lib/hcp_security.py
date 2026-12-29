"""Security history (HestiaCP kit): CrowdSec forgets its alerts after a week and judges each one
alone. This keeps every alert raised on this server in a small database, and reads patterns out
of it that no single alert shows:

    repeat      addresses that were caught again and again (a ban ran out, they came back)
    networks    ranges and providers with many attacking addresses
    campaigns   many addresses doing the same thing with the same tool (one botnet, one scan)
    targets     the usernames, paths and sites they go after
    cross       addresses attacking more than one service (SSH and the web, ...)
    rhythm      alerts per day, and the busiest hours

v-update-security-history fills it (cron, every 5 minutes); v-list-security-patterns reads it.
Nothing here bans anyone: it only reports.

/var/lib/hestia-security/history.db (0600), table alerts: one row per CrowdSec alert.
"""
import calendar
import collections
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import time

STATE = '/var/lib/hestia-security'
DB = os.path.join(STATE, 'history.db')
KEEP_DAYS = 400              # history older than this is dropped
BACKFILL = '168h'            # the first run takes what CrowdSec still has (it keeps 7 days)
E_ARGS, E_INVALID, E_NOTEXIST, E_CONNECT, E_FORBIDEN = 1, 2, 3, 15, 8

# what makes a pattern (v-list-security-patterns)
REPEAT_MIN = 3               # caught this many times: a repeat offender
NETWORK_MIN = 4              # this many attacking addresses in one range or provider
CAMPAIGN_MIN = 3             # this many addresses with the same fingerprint


class Fail(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, range TEXT, asn TEXT, as_name TEXT,
        cn TEXT, scenario TEXT, service TEXT, events INTEGER, banned INTEGER, ban_secs INTEGER,
        paths TEXT, agents TEXT, users TEXT, sites TEXT, source TEXT DEFAULT 'crowdsec')''')
    db.execute('CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts)')
    db.execute('CREATE INDEX IF NOT EXISTS alerts_ip ON alerts (ip)')
    return db


def _ts(text):
    m = re.match(r'(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)', text or '')
    if not m:
        return int(time.time())
    import calendar
    return calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))


def _secs(duration):
    """CrowdSec's '3h59m21s' as seconds."""
    total = 0
    for n, unit in re.findall(r'(\d+(?:\.\d+)?)(h|m|s)', duration or ''):
        total += float(n) * {'h': 3600, 'm': 60, 's': 1}[unit]
    return int(total)


def _top(counter, n):
    return json.dumps([k for k, _ in counter.most_common(n)])


def _site(path):
    """The website an access log belongs to (/var/log/apache2/domains/example.com.log)."""
    m = re.search(r'/domains/(.+?)(?:\.error)?\.log$', path or '')
    return m.group(1) if m else ''


def row_of(alert):
    """One alert of `cscli alerts list -o json` as a row, or None (not an attack by an address:
    a blocklist import, a ban made by hand)."""
    src = alert.get('source') or {}
    if alert.get('kind') != 'crowdsec' or (src.get('scope') or '').lower() != 'ip' or not src.get('ip'):
        return None
    paths, agents, users, sites, services = (collections.Counter() for _ in range(5))
    for event in alert.get('events') or []:
        meta = {m.get('key'): m.get('value') or '' for m in event.get('meta') or []}
        if meta.get('http_path'):
            paths[meta['http_path'][:200]] += 1
        if meta.get('http_user_agent'):
            agents[meta['http_user_agent'][:200]] += 1
        if meta.get('target_user'):
            users[meta['target_user'][:64]] += 1
        if _site(meta.get('datasource_path')):
            sites[_site(meta['datasource_path'])] += 1
        if meta.get('service'):
            services[meta['service']] += 1
    bans = [d for d in alert.get('decisions') or [] if d.get('type') == 'ban']
    scenario = alert.get('scenario') or ''
    service = services.most_common(1)[0][0] if services else (
        'ssh' if 'ssh' in scenario else 'http' if 'http' in scenario else 'mail' if re.search('exim|dovecot|postfix', scenario) else 'other')
    return (int(alert['id']), _ts(alert.get('start_at') or alert.get('created_at')), src['ip'], src.get('range') or '',
            str(src.get('as_number') or ''), src.get('as_name') or '', src.get('cn') or '', scenario, service,
            int(alert.get('events_count') or 0), 1 if bans else 0, _secs(bans[0].get('duration')) if bans else 0,
            _top(paths, 12), _top(agents, 3), _top(users, 12), _top(sites, 5))


def collect(full=False):
    """Copy CrowdSec's new alerts into the history. Returns how many were new."""
    db = connect()
    last = db.execute('SELECT MAX(ts) FROM alerts WHERE source = ?', ('crowdsec',)).fetchone()[0]
    if full or not last:
        since = BACKFILL
    else:
        # from a little before the newest one kept (alerts are written a moment after they start)
        since = '%dm' % min(7 * 24 * 60, max(30, int((time.time() - last) / 60) + 30))
    try:
        out = subprocess.run(['cscli', 'alerts', 'list', '--since', since, '-l', '0', '-o', 'json'],
                             capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(E_CONNECT, 'CrowdSec could not be asked: %s' % e)
    if out.returncode != 0:
        raise Fail(E_CONNECT, 'CrowdSec could not be asked: %s' % (out.stderr or out.stdout).strip()[:200])
    try:
        alerts = json.loads(out.stdout or '[]') or []
    except ValueError:
        raise Fail(E_CONNECT, 'CrowdSec did not answer with a list')
    rows = [r for r in (row_of(a) for a in alerts) if r]
    before = db.total_changes
    with db:
        db.executemany('INSERT OR IGNORE INTO alerts (id, ts, ip, range, asn, as_name, cn, scenario, service, events,'
                       ' banned, ban_secs, paths, agents, users, sites) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', rows)
        db.execute('DELETE FROM alerts WHERE ts < ?', (int(time.time()) - KEEP_DAYS * 86400,))
    return db.total_changes - before


# ------------------------------------------------------------------ the patterns

def metros(ips, db=None):
    """{ip: {CODE, NAME, KIND}}: the US metro/micro area (Census CBSA) of each address that has
    one (hcp_cbsa); {} when the boundaries are not there."""
    try:
        import hcp_cbsa
        return hcp_cbsa.lookup(list(ips), db)
    except Exception:
        return {}


def _short(scenario):
    return scenario.split('/', 1)[-1]


def _on_sites(row, sites):
    try:
        return bool(set(json.loads(row['sites'] or '{}')) & sites)
    except ValueError:
        return False


def patterns(days=7, sites=None):
    """What the alerts of the last DAYS days show together. With SITES (web domains), only the
    alerts against those websites, and none of the traps (they are the server's)."""
    db = connect()
    db.row_factory = sqlite3.Row
    since = int(time.time()) - int(days) * 86400
    rows = db.execute('SELECT * FROM alerts WHERE ts >= ? ORDER BY ts', (since,)).fetchall()
    scope = None if sites is None else {s.lower() for s in sites}
    if scope is not None:
        rows = [r for r in rows if _on_sites(r, scope)]
    first = db.execute('SELECT MIN(ts) FROM alerts').fetchone()[0] or 0
    by_ip = collections.defaultdict(list)
    for r in rows:
        by_ip[r['ip']].append(r)

    metro = metros(by_ip, db)

    def who(ip):
        r = by_ip[ip][-1]
        return {'IP': ip, 'COUNTRY': r['cn'], 'NETWORK': r['as_name'], 'RANGE': r['range'],
                'METRO': (metro.get(ip) or {}).get('NAME', '')}

    # addresses caught again and again
    repeat = []
    for ip, rs in by_ip.items():
        if len(rs) >= REPEAT_MIN:
            repeat.append(dict(who(ip), ALERTS=len(rs), EVENTS=sum(r['events'] for r in rs),
                               DAYS=len({time.strftime('%Y-%m-%d', time.gmtime(r['ts'])) for r in rs}),
                               FIRST=rs[0]['ts'], LAST=rs[-1]['ts'],
                               ATTACKS=[k for k, _ in collections.Counter(_short(r['scenario']) for r in rs).most_common(3)]))
    repeat.sort(key=lambda x: (-x['ALERTS'], -x['LAST']))

    # ranges and providers with many attacking addresses
    def grouped(key, label):
        groups = collections.defaultdict(set)
        for r in rows:
            if r[key]:
                groups[r[key]].add(r['ip'])
        out = []
        for name, ips in groups.items():
            if len(ips) >= NETWORK_MIN:
                rs = [r for ip in ips for r in by_ip[ip]]
                out.append({label: name, 'ADDRESSES': len(ips), 'ALERTS': len(rs),
                            'NETWORK': rs[-1]['as_name'], 'COUNTRY': collections.Counter(r['cn'] for r in rs).most_common(1)[0][0],
                            'ATTACKS': [k for k, _ in collections.Counter(_short(r['scenario']) for r in rs).most_common(3)]})
        return sorted(out, key=lambda x: -x['ADDRESSES'])
    ranges = grouped('range', 'RANGE')
    providers = grouped('as_name', 'PROVIDER')
    for p in providers:
        p.pop('NETWORK', None)

    # campaigns: many addresses with the same fingerprint (the same tool, the same list)
    prints = collections.defaultdict(lambda: {'ips': set(), 'alerts': 0, 'first': 0, 'last': 0})
    for r in rows:
        agents, users, paths = json.loads(r['agents'] or '[]'), json.loads(r['users'] or '[]'), json.loads(r['paths'] or '[]')
        if r['service'] == 'http' and agents:
            mark = ('web', _short(r['scenario']), agents[0])
        elif r['service'] == 'http' and paths:
            mark = ('web', _short(r['scenario']), 'paths: ' + ', '.join(sorted(paths)[:4]))
        elif users:
            mark = ('login', _short(r['scenario']), 'usernames: ' + ', '.join(sorted(users)[:6]))
        else:
            continue
        g = prints[mark]
        g['ips'].add(r['ip'])
        g['alerts'] += 1
        g['first'] = g['first'] or r['ts']
        g['last'] = r['ts']
    campaigns = [{'KIND': k[0], 'ATTACK': k[1], 'MARK': k[2], 'ADDRESSES': len(g['ips']), 'ALERTS': g['alerts'],
                  'FIRST': g['first'], 'LAST': g['last'],
                  'COUNTRIES': [c for c, _ in collections.Counter(by_ip[ip][-1]['cn'] for ip in g['ips']).most_common(4)]}
                 for k, g in prints.items() if len(g['ips']) >= CAMPAIGN_MIN]
    campaigns.sort(key=lambda x: -x['ADDRESSES'])

    # what they go after
    users, paths, sites = collections.Counter(), collections.Counter(), collections.Counter()
    for r in rows:
        users.update(json.loads(r['users'] or '[]'))
        paths.update(json.loads(r['paths'] or '[]'))
        sites.update(x for x in json.loads(r['sites'] or '[]') if scope is None or x in scope)

    # more than one service
    cross = []
    for ip, rs in by_ip.items():
        services = sorted({r['service'] for r in rs})
        if len(services) > 1:
            cross.append(dict(who(ip), SERVICES=services, ALERTS=len(rs)))
    cross.sort(key=lambda x: -x['ALERTS'])

    # US metro and micro areas (Census CBSA) the US addresses come from
    areas = collections.defaultdict(lambda: {'ips': set(), 'rows': []})
    for ip, a in metro.items():
        g = areas[(a['CODE'], a['NAME'], a['KIND'])]
        g['ips'].add(ip)
        g['rows'] += by_ip[ip]
    metro_rows = sorted(({'CODE': k[0], 'NAME': k[1], 'KIND': k[2], 'ADDRESSES': len(g['ips']), 'ALERTS': len(g['rows']),
                          'ATTACKS': [a for a, _ in collections.Counter(_short(r['scenario']) for r in g['rows']).most_common(3)]}
                         for k, g in areas.items()), key=lambda x: (-x['ADDRESSES'], -x['ALERTS'], x['NAME']))
    us = {ip for ip, rs in by_ip.items() if rs[-1]['cn'] == 'US'}

    per_day, per_hour = collections.Counter(), collections.Counter()
    for r in rows:
        local = time.localtime(r['ts'])
        per_day[time.strftime('%Y-%m-%d', local)] += 1
        per_hour[local.tm_hour] += 1
    return {
        'DAYS': int(days), 'SINCE': first, 'ALERTS': len(rows), 'ADDRESSES': len(by_ip),
        'BANNED': sum(1 for r in rows if r['banned']),
        'SERVICES': dict(collections.Counter(r['service'] for r in rows).most_common()),
        'ATTACKS': dict(collections.Counter(_short(r['scenario']) for r in rows).most_common(12)),
        'COUNTRIES': dict(collections.Counter(r['cn'] or '?' for r in rows).most_common(12)),
        'REPEAT': repeat[:50], 'RANGES': ranges[:30], 'PROVIDERS': providers[:30], 'CAMPAIGNS': campaigns[:30],
        'USERNAMES': dict(users.most_common(20)), 'PATHS': dict(paths.most_common(20)), 'SITES': dict(sites.most_common(20)),
        **({'ATTACKERS': sorted((dict(who(ip), ALERTS=len(rs), LAST=rs[-1]['ts'], BANNED='yes' if any(r['banned'] for r in rs) else 'no',
                                     SITES=sorted({x for r in rs for x in json.loads(r['sites'] or '[]')} & scope),
                                     ATTACKS=[k for k, _ in collections.Counter(_short(r['scenario']) for r in rs).most_common(3)])
                                for ip, rs in by_ip.items()), key=lambda x: (-x['ALERTS'], -x['LAST']))[:100]} if scope is not None else {}),
        **({} if scope is not None else {
            'DECOY': decoy_patterns(days), 'WEBDECOY': web_patterns(days), 'BAIT': bait_patterns(days), 'TRIPWIRE': trip_patterns(days),
            'PANELDECOY': panel_patterns(days), 'MAILTRAP': mail_patterns(days), 'AUTO': repeat_patterns(), 'CLOUDFLARE': cloudflare_patterns(days)}),
        'METROS': metro_rows[:30], 'METRO_COUNT': len(metro_rows), 'US_ADDRESSES': len(us),
        'US_PLACED': len(us & set(metro)),
        'CROSS': cross[:30], 'PER_DAY': dict(sorted(per_day.items())), 'PER_HOUR': {str(h): per_hour.get(h, 0) for h in range(24)},
    }


# ------------------------------------------------------------------ the decoy SSH door
#
# hcp_decoy.py (hestia-ssh-decoy.service) lets nobody in and writes down what is tried. Turned on
# with v-change-sys-ssh-decoy. The 5-minute run (decoy_run):
#   - takes the attempts into the history (table decoy: address, username, password, client);
#   - bans each new address through CrowdSec (BAN=yes): whoever tries a password there is hostile;
#   - keeps the door reachable for banned addresses too, and sends the SSH connections of banned
#     addresses to it (REDIRECT=yes): they are dropped anyway, this way what they type is kept.

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
DECOY_CONF = os.path.join(HESTIA, 'conf', 'ssh-decoy.conf')
DECOY_STATE = '/var/lib/hestia-ssh-decoy'
DECOY_UNIT = '/etc/systemd/system/hestia-ssh-decoy.service'
DECOY_SERVICE = 'hestia-ssh-decoy.service'
DECOY_COMMENT = 'SSH decoy'
DECOY_BAN = '87600h'         # for good (CrowdSec has no endless ban: ten years)
DECOY_RENEW = 6 * 86400      # CrowdSec forgets what is older than 7 days: a ban gone after this long is put back
DECOY_BAN_REASON = 'hestia/ssh-decoy'
DECOY_CHAIN = 'HCP_DECOY'
TRUSTED_SET = 'hcp-decoy-trusted'
TRUSTED_DAYS = 14            # a successful panel or SSH login this recent makes an address ours
DEVICE_HOURS = 24            # an enrolled device's check-in this recent makes its address ours
# Home and mobile addresses are handed to somebody else after a while, so these are kept only so
# long. A static address goes on the TRUSTED list (v-change-sys-ssh-decoy) or the allowlist: for good.
LIST_MIN = 3                 # this many addresses trying the same passwords in the same order: one list
UNIT = '''# HestiaCP kit (v-change-sys-ssh-decoy): a decoy SSH door. It lets nobody in and records what
# attackers try; an unprivileged throw-away user with nothing but its own state folder.
[Unit]
Description=HestiaCP decoy SSH (records attackers, lets nobody in)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_decoy.py %d /var/lib/hestia-ssh-decoy %s
DynamicUser=yes
StateDirectory=hestia-ssh-decoy
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET
CapabilityBoundingSet=
SystemCallFilter=@system-service
MemoryMax=256M
TasksMax=256

[Install]
WantedBy=multi-user.target
'''


def who_rows(out):
    """doveadm who -1 output as [(login, ip)]. The columns are found by the header line
    (Dovecot 2.3: username proto pid ip; 2.4 may name and add them differently)."""
    lines = [x for x in out.splitlines() if x.strip()]
    if not lines:
        return []
    head = [h.strip('()#').lower() for h in lines[0].split()]
    user_at = head.index('username') if 'username' in head else 0
    ip_at = next((i for i, h in enumerate(head) if h in ('ip', 'ips', 'remote_ip', 'rip')), 3)
    rows = []
    for line in lines[1:]:
        f = line.split()
        if len(f) > max(user_at, ip_at):
            rows.append((f[user_at], f[ip_at]))
    return rows


def _run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, '', str(e)


def decoy_conf():
    conf = {}
    try:
        with open(DECOY_CONF, encoding='utf-8') as f:
            conf = dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        pass
    return conf


def _firewall_rules(port):
    """The ids of Hestia's firewall rules that open the decoy's port."""
    code, out, _ = _run([os.path.join(HESTIA, 'bin', 'v-list-firewall'), 'json'])
    try:
        rules = json.loads(out) if code == 0 else {}
    except ValueError:
        rules = {}
    return [rid for rid, r in rules.items() if r.get('PORT') == str(port) and r.get('COMMENT') == DECOY_COMMENT]


def _real_banner():
    try:
        with socket_to(('127.0.0.1', 22)) as s:
            line = s.recv(120).decode('ascii', 'replace').strip()
        if re.fullmatch(r'SSH-2\.0-[\x21-\x7e]{1,80}', line):
            return line
    except OSError:
        pass
    return 'SSH-2.0-OpenSSH_8.9p1'


def socket_to(addr):
    import socket
    return socket.create_connection(addr, timeout=3)


def decoy_change(state, port=None, ban=None, redirect=None, trust=None):
    """Turn the decoy on or off (v-change-sys-ssh-decoy)."""
    old = decoy_conf()
    if state == 'off':
        _run(['systemctl', 'disable', '--now', DECOY_SERVICE])
        for path in (DECOY_UNIT, DECOY_CONF):
            if os.path.exists(path):
                os.remove(path)
        _run(['systemctl', 'daemon-reload'])
        if old.get('PORT', '').isdigit():
            for rid in _firewall_rules(old['PORT']):
                _run([os.path.join(HESTIA, 'bin', 'v-delete-firewall-rule'), rid])
            decoy_rules(None, int(old['PORT']))
        return
    if state != 'on':
        raise Fail(E_ARGS, 'STATE is on or off')
    port = str(port or old.get('PORT') or '2222')
    if not port.isdigit() or not 1024 <= int(port) <= 65535:
        raise Fail(E_INVALID, 'PORT is a number from 1024 to 65535')
    conf = {'PORT': port, 'BAN': ban or old.get('BAN') or 'yes', 'REDIRECT': redirect or old.get('REDIRECT') or 'yes',
            'TRUSTED': old.get('TRUSTED', '') if trust is None else ','.join(trust.replace(',', ' ').split())}
    for a in conf['TRUSTED'].split(','):
        if a and _network(a) is None:
            raise Fail(E_INVALID, 'TRUSTED: %s is not an address or a range' % a)
    for k in ('BAN', 'REDIRECT'):
        if conf[k] not in ('yes', 'no'):
            raise Fail(E_INVALID, '%s is yes or no' % k)
    if port != old.get('PORT'):
        code, out, _ = _run(['ss', '-ltnH', 'sport = :%s' % port])
        if out.strip():
            raise Fail(E_INVALID, 'port %s is in use on this server' % port)
        if old.get('PORT', '').isdigit():
            for rid in _firewall_rules(old['PORT']):
                _run([os.path.join(HESTIA, 'bin', 'v-delete-firewall-rule'), rid])
            decoy_rules(None, int(old['PORT']))
    unit = UNIT % (int(port), _real_banner())
    try:
        same = open(DECOY_UNIT, encoding='utf-8').read() == unit
    except OSError:
        same = False
    if not same:
        with open(DECOY_UNIT, 'w', encoding='utf-8') as f:
            f.write(unit)
        _run(['systemctl', 'daemon-reload'])
    code, _, err = _run(['systemctl', 'enable', DECOY_SERVICE])
    code, _, err = _run(['systemctl', 'restart' if not same else 'start', DECOY_SERVICE])
    if code != 0:
        raise Fail(E_CONNECT, 'the decoy did not start: %s' % err.strip()[:200])
    with open(DECOY_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
    os.replace(DECOY_CONF + '.new', DECOY_CONF)
    if not _firewall_rules(port):
        code, out, err = _run([os.path.join(HESTIA, 'bin', 'v-add-firewall-rule'), 'ACCEPT', '0.0.0.0/0', port, 'TCP', DECOY_COMMENT])
        if code != 0:
            raise Fail(E_CONNECT, 'the firewall port could not be opened: %s' % (out + err).strip()[:200])
    decoy_rules(conf, int(port))


def _network(text):
    import ipaddress
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


ACCEPTED = re.compile(r'(?:\w{3} +\d+ [\d:]+|\S+) \S+ sshd(?:-session)?\[\d+\]: Accepted \S+ for \S+ from (\S+) port \d+')
PANEL_LOGIN = re.compile(r"DATE='([\d-]+)' TIME='[^']*' IP='([^']+)' ACTION='login' STATUS='success'")


def _log_day(line):
    """The day (YYYY-MM-DD) a syslog line was written: an ISO stamp, or "Dec  6 13:59:00", whose
    year is this one unless that would be in the future."""
    m = re.match(r'(\d{4}-\d{2}-\d{2})T', line)
    if m:
        return m.group(1)
    try:
        t = time.strptime(time.strftime('%Y') + ' ' + ' '.join(line.split()[:2]), '%Y %b %d')
    except ValueError:
        return ''
    day = time.strftime('%Y-%m-%d', t)
    return day if day <= time.strftime('%Y-%m-%d', time.localtime(time.time() + 86400)) else str(t.tm_year - 1) + day[4:]


MDM_DB = '/var/lib/hestia-mdm/mdm.db'


def device_addresses(hours=DEVICE_HOURS):
    """Where the enrolled devices checked in from in the last HOURS: {network: last check-in}. A
    phone's IPv6 address changes within the /64 its carrier gives it, so that whole /64 counts."""
    found = {}
    if not os.path.exists(MDM_DB):
        return found
    try:
        db = sqlite3.connect('file:%s?mode=ro' % MDM_DB, uri=True, timeout=10)
        rows = db.execute("SELECT last_ip, last_seen FROM devices WHERE state != 'retired' AND last_ip != '' AND last_seen >= ?",
                          (int(time.time()) - hours * 3600,)).fetchall()
        db.close()
    except sqlite3.Error:
        return found
    for ip, seen in rows:
        n = _network(ip)
        if n is None or not n.is_global:
            continue
        if n.version == 6:
            n = ipaddress.ip_network('%s/64' % n.network_address, strict=False)
        found[n] = max(found.get(n, 0), int(seen or 0))
    return found


def trusted(devices=True):
    """The addresses that are ours, never banned by the decoy and never sent to it: the TRUSTED
    list, CrowdSec's allowlists, wherever somebody really logged in from (SSH or the panel, in the
    last TRUSTED_DAYS), and where the enrolled devices checked in from (last DEVICE_HOURS). A list
    of networks."""
    import glob
    import gzip
    found = set(decoy_conf().get('TRUSTED', '').split(','))
    since = time.strftime('%Y-%m-%d', time.localtime(time.time() - TRUSTED_DAYS * 86400))
    for path in glob.glob('/var/log/auth.log*'):
        try:
            with (gzip.open if path.endswith('.gz') else open)(path, 'rt', errors='replace') as f:
                for line in f:
                    if ': Accepted ' in line:
                        m = ACCEPTED.match(line)  # from the start of the line: a username cannot fake it
                        if m and _log_day(line) >= since:
                            found.add(m.group(1))
        except (OSError, EOFError):
            pass
    if devices:
        found.update(str(n) for n in device_addresses())
    for path in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'auth.log')):
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                for line in f:
                    m = PANEL_LOGIN.match(line)
                    if m and m.group(1) >= since:
                        found.add(m.group(2))
        except OSError:
            pass
    code, out, _ = _run(['cscli', 'allowlists', 'list', '-o', 'json'], 30)
    try:
        names = [a.get('name') for a in json.loads(out)] if code == 0 else []
    except (ValueError, AttributeError, TypeError):
        names = []
    for name in names:
        code, out, _ = _run(['cscli', 'allowlists', 'inspect', str(name), '-o', 'json'], 30)
        try:
            found.update(str(i.get('value', '')) for i in json.loads(out).get('items') or [])
        except (ValueError, AttributeError, TypeError):
            pass
    return sorted({n for n in map(_network, filter(None, found)) if n is not None}, key=str)


def _trusted_set(nets):
    """The trusted IPv4 addresses as an ipset, for the redirect to pass over."""
    _run(['ipset', 'create', '-exist', TRUSTED_SET, 'hash:net'])
    _run(['ipset', 'destroy', TRUSTED_SET + '-new'])
    lines = ['create %s-new hash:net' % TRUSTED_SET]
    lines += ['add %s-new %s' % (TRUSTED_SET, n) for n in nets if n.version == 4 and n.prefixlen > 0]
    try:
        subprocess.run(['ipset', 'restore'], input='\n'.join(lines) + '\n', text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass
    _run(['ipset', 'swap', TRUSTED_SET + '-new', TRUSTED_SET])
    _run(['ipset', 'destroy', TRUSTED_SET + '-new'])


def _iptables(*args):
    return _run(['iptables', '-w', '5'] + list(args))


def decoy_rules(conf, port, nets=None):
    """The firewall rules around the decoy, put right (they are lost when the firewall is built
    again): the door reachable for banned addresses too, and with REDIRECT the SSH connections of
    addresses CrowdSec has banned sent to it. conf None: all of it taken away."""
    accept = ['-p', 'tcp', '--dport', str(port), '-m', 'comment', '--comment', 'hestia ssh decoy', '-j', 'ACCEPT']
    jump = ['-p', 'tcp', '--dport', '22', '-j', DECOY_CHAIN]
    code, out, _ = _iptables('-S', 'INPUT')
    lines = [l for l in out.splitlines() if l.startswith('-A ')]
    mine = [l for l in lines if 'hestia ssh decoy' in l]
    want_accept = conf is not None
    if mine and (not want_accept or len(mine) > 1 or lines[0] != mine[0]):
        for _ in mine:
            _iptables('-D', 'INPUT', *accept)
        mine = []
    if want_accept and not mine:
        _iptables('-I', 'INPUT', '1', *accept)
    redirect = conf is not None and conf.get('REDIRECT') == 'yes'
    has_jump = _iptables('-t', 'nat', '-C', 'PREROUTING', *jump)[0] == 0
    if not redirect:
        if has_jump:
            _iptables('-t', 'nat', '-D', 'PREROUTING', *jump)
        if _iptables('-t', 'nat', '-S', DECOY_CHAIN)[0] == 0:
            _iptables('-t', 'nat', '-F', DECOY_CHAIN)
            _iptables('-t', 'nat', '-X', DECOY_CHAIN)
        _run(['ipset', 'destroy', TRUSTED_SET])
        return
    _trusted_set(trusted() if nets is None else nets)
    code, out, _ = _run(['ipset', 'list', '-n'])
    sets = sorted(s for s in out.split() if re.fullmatch(r'crowdsec-blacklists-\d+', s))
    want = ['-A %s -m set --match-set %s src -j RETURN' % (DECOY_CHAIN, TRUSTED_SET)]
    want += ['-A %s -p tcp -m set --match-set %s src -j REDIRECT --to-ports %d' % (DECOY_CHAIN, s, port) for s in sets]
    code, out, _ = _iptables('-t', 'nat', '-S', DECOY_CHAIN)
    if code != 0:
        _iptables('-t', 'nat', '-N', DECOY_CHAIN)
        out = ''
    if [l for l in out.splitlines() if l.startswith('-A ')] != want:
        _iptables('-t', 'nat', '-F', DECOY_CHAIN)
        _iptables('-t', 'nat', '-A', DECOY_CHAIN, '-m', 'set', '--match-set', TRUSTED_SET, 'src', '-j', 'RETURN')
        for s in sets:
            _iptables('-t', 'nat', '-A', DECOY_CHAIN, '-p', 'tcp', '-m', 'set', '--match-set', s, 'src',
                      '-j', 'REDIRECT', '--to-ports', str(port))
    if not has_jump:
        _iptables('-t', 'nat', '-I', 'PREROUTING', '1', *jump)


def _bannable(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


CROWDSEC_CONF = ('/etc/crowdsec/config.yaml', '/etc/crowdsec/config.yaml.local')


def _crowdsec_db():
    """The path of CrowdSec's own database when it is SQLite; '' when it is another or can't be told."""
    kind = path = ''
    for name in CROWDSEC_CONF:
        try:
            with open(name, encoding='utf-8') as f:
                part = re.search(r'^db_config:[ \t]*\n((?:[ \t]+.*\n|[ \t]*\n|#.*\n)*)', f.read() + '\n', re.M)
        except OSError:
            continue
        for key, value in re.findall(r'^[ \t]+(type|db_path):[ \t]*["\']?([^"\'\s#]+)', part.group(1) if part else '', re.M):
            if key == 'type':
                kind = value
            else:
                path = value
    return path if kind == 'sqlite' and os.path.isfile(path) else ''


def standing_bans():
    """The bans standing in CrowdSec now, as "cscli decisions list" gives them (without the
    community list): {address: (reason, origin, time left)}. Read from CrowdSec's database, only
    to read: cscli goes through every decision it ever took in, those of each refresh of the
    blocklists too, and takes a quarter of a minute where this takes a fraction of a second.
    None when it can't be read that way: ask cscli then."""
    path = _crowdsec_db()
    if not path:
        return None
    try:
        db = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=5)
        try:
            rows = db.execute("SELECT value, scenario, origin, CAST(strftime('%s', substr(until, 1, 19)) AS INTEGER) FROM decisions "
                              "WHERE until > strftime('%Y-%m-%d %H:%M:%S', 'now') AND type = 'ban' AND origin != 'CAPI' AND simulated = 0 "
                              "ORDER BY alert_decisions, id").fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return None
    now, out = time.time(), {}
    for value, scenario, origin, until in rows:           # banned twice: the newest, as cscli shows
        left = max(0, int((until or now) - now))
        out[str(value)] = (scenario or '', origin or '', '%dh%dm%ds' % (left // 3600, left // 60 % 60, left % 60))
    return out


def crowdsec_lists(since=168 * 3600, limit=3000):
    """(alerts, decisions) as "cscli alerts list --since --limit" and "cscli decisions list" give
    them, for v-update-crowdsec-cache: read from CrowdSec's database, only to read, or None when
    it can't be. Without what no page reads: an imported blocklist's alert keeps one of its
    decisions in the alerts (they are thousands, and only their origin is looked at), an event
    only its meta values, each set of them once, and the decisions come without the alerts that
    have none standing."""
    path = _crowdsec_db()
    if not path:
        return None
    utc = lambda c: "strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ', substr(%s, 1, 19) || substr(%s, -6))" % (c, c)
    try:
        db = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=5)
        try:
            db.execute('BEGIN')            # one moment for all of it
            now = time.time()
            standing, seen = {}, set()
            # banned twice: the newest alert's, as cscli shows
            for r in db.execute("SELECT alert_decisions, id, origin, scenario, scope, type, value, CAST(strftime('%s', substr(until, 1, 19)) AS INTEGER) "
                                "FROM decisions WHERE until > strftime('%Y-%m-%d %H:%M:%S', 'now') AND origin NOT IN ('CAPI', 'lists') "
                                "AND simulated = 0 ORDER BY alert_decisions DESC, id DESC"):
                if (r[5], r[6]) in seen or r[0] is None:
                    continue
                seen.add((r[5], r[6]))
                left = max(0, int((r[7] or now) - now))
                standing.setdefault(r[0], []).append({'duration': '%dh%dm%ds' % (left // 3600, left // 60 % 60, left % 60), 'id': r[1], 'origin': r[2],
                                                      'scenario': r[3], 'scope': r[4], 'simulated': False, 'type': r[5], 'value': r[6]})
            recent = [i for (i,) in db.execute(
                "SELECT id FROM alerts a WHERE strftime('%s', substr(started_at, 1, 19) || substr(started_at, -6)) + 0 >= ? AND NOT EXISTS "
                "(SELECT 1 FROM decisions d WHERE d.alert_decisions = a.id AND d.origin IN ('CAPI', 'lists')) AND COALESCE(kind, '') != 'capi' "
                "ORDER BY created_at DESC LIMIT ?", (now - since, limit))]
            db.execute('CREATE TEMP TABLE wanted (id INTEGER PRIMARY KEY)')
            db.executemany('INSERT OR IGNORE INTO wanted VALUES (?)', [(i,) for i in set(recent) | set(standing)])
            alerts = {}
            for r in db.execute('SELECT id, %s, scenario, message, events_count, %s, %s, kind, simulated, uuid, source_scope, source_value, source_ip, '
                                'source_range, source_as_number, source_as_name, source_country, source_latitude, source_longitude, remediation '
                                'FROM alerts WHERE id IN (SELECT id FROM wanted)' % (utc('created_at'), utc('started_at'), utc('stopped_at'))):
                source = {k: v for k, v in zip(('scope', 'value', 'ip', 'range', 'as_number', 'as_name', 'cn', 'latitude', 'longitude'), r[10:19])
                          if v not in (None, '') and not (k in ('latitude', 'longitude') and v == 0)}
                alerts[r[0]] = {'id': r[0], 'created_at': r[1], 'scenario': r[2], 'message': r[3] or '', 'events_count': r[4] or 0, 'start_at': r[5],
                                'stop_at': r[6], 'kind': r[7] or '', 'simulated': bool(r[8]), 'uuid': r[9] or '', 'source': source,
                                'remediation': bool(r[19]), 'events': [], 'decisions': []}
            metas = set()
            for i, text in db.execute('SELECT alert_events, serialized FROM events WHERE alert_events IN (SELECT id FROM wanted) ORDER BY id'):
                try:
                    meta = [m for m in json.loads(text) if isinstance(m, dict) and m.get('key') != 'timestamp']
                except (ValueError, TypeError):
                    continue
                key = (i, tuple(sorted((str(m.get('key')), str(m.get('value'))) for m in meta)))
                if key not in metas:
                    metas.add(key)
                    alerts[i]['events'].append({'meta': meta})
            for i, key, value in db.execute('SELECT alert_metas, key, value FROM meta WHERE alert_metas IN (SELECT id FROM wanted) ORDER BY id'):
                alerts[i].setdefault('meta', []).append({'key': key, 'value': value})
            took = {}
            for r in db.execute("SELECT alert_decisions, MAX(id), origin, scenario, scope, type, value FROM decisions "
                                "WHERE alert_decisions IN (SELECT id FROM wanted) GROUP BY alert_decisions, origin"):
                took.setdefault(r[0], []).append({'id': r[1], 'origin': r[2], 'scenario': r[3], 'scope': r[4], 'type': r[5], 'value': r[6]})
        finally:
            db.close()
    except sqlite3.Error:
        return None
    return ([dict(alerts[i], decisions=took.get(i, [])) for i in recent if i in alerts],
            [dict(alerts[i], decisions=standing[i]) for i in sorted(standing, reverse=True) if i in alerts])


def _active(reason):
    """The addresses our bans with this reason stand for in CrowdSec now (None: it could not be asked)."""
    code, out, _ = _run(['cscli', 'decisions', 'list', '--origin', 'cscli', '--limit', '0', '-o', 'json'], 60)
    if code != 0:
        return None
    try:
        alerts = json.loads(out) or []
        return {str(d.get('value')) for a in alerts for d in a.get('decisions') or []
                if d.get('scenario') == reason and d.get('type') == 'ban'}
    except (ValueError, AttributeError, TypeError):
        return None


def decoy_run(nets=None):
    """The 5-minute run for the decoy: its attempts into the history, the new addresses banned, the
    firewall rules put right. Returns (attempts, banned)."""
    conf = decoy_conf()
    if not conf.get('PORT', '').isdigit():
        return 0, 0
    nets = trusted() if nets is None else nets
    decoy_rules(conf, int(conf['PORT']), nets)

    def ours(ip):
        a = _network(ip)
        return a is not None and any(a.version == n.version and a.subnet_of(n) for n in nets)
    db = connect()
    db.execute('''CREATE TABLE IF NOT EXISTS decoy (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
        ip TEXT NOT NULL, user TEXT, password TEXT, client TEXT, banned INTEGER DEFAULT 0)''')
    db.execute('CREATE INDEX IF NOT EXISTS decoy_ts ON decoy (ts)')
    db.execute('CREATE INDEX IF NOT EXISTS decoy_ip ON decoy (ip)')
    log, taking = os.path.join(DECOY_STATE, 'attempts.log'), os.path.join(DECOY_STATE, 'attempts.taking')
    rows = []
    try:
        if not os.path.exists(taking) and os.path.exists(log):
            os.rename(log, taking)  # the decoy starts a new file with its next line
        if os.path.exists(taking):
            with open(taking, encoding='utf-8', errors='replace') as f:
                for line in f:
                    try:
                        a = json.loads(line)
                        ip = str(a['ip'])  # one of ours on the wrong port: what was typed may be a real password, not kept
                        rows.append((int(a['ts']), ip, str(a.get('user', ''))[:64],
                                     '' if ours(ip) else str(a.get('password', ''))[:128], str(a.get('client', ''))[:120]))
                    except (ValueError, KeyError, TypeError):
                        continue
    except OSError:
        pass
    banned = 0
    with db:
        db.executemany('INSERT INTO decoy (ts, ip, user, password, client) VALUES (?,?,?,?,?)', rows)
        db.execute('DELETE FROM decoy WHERE ts < ?', (int(time.time()) - KEEP_DAYS * 86400,))
    if os.path.exists(taking):
        os.remove(taking)
    if conf.get('BAN', 'yes') == 'yes':
        db.execute('CREATE TABLE IF NOT EXISTS decoy_bans (ip TEXT PRIMARY KEY, ts INTEGER NOT NULL, state INTEGER NOT NULL)')
        now = int(time.time())
        day = now - 86400
        fresh = [r[0] for r in db.execute('SELECT DISTINCT ip FROM decoy WHERE banned = 0 AND ts >= ? LIMIT 300', (day,))]
        for ip in fresh:
            ok = False
            if _bannable(ip) and not ours(ip):
                ok = _run(['cscli', 'decisions', 'add', '--ip', ip, '--duration', DECOY_BAN, '--type', 'ban',
                           '--reason', DECOY_BAN_REASON], 30)[0] == 0
                banned += 1 if ok else 0
            with db:  # 1: banned; 2: never to be (ours, a private address, or one CrowdSec would not take)
                db.execute('UPDATE decoy SET banned = ? WHERE ip = ? AND banned = 0', (1 if ok else 2, ip))
                if ok:
                    db.execute('INSERT OR REPLACE INTO decoy_bans VALUES (?, ?, 1)', (ip, now))
        # the bans are for good: one CrowdSec dropped with its old alerts is put back. One an
        # administrator lifted (gone while still young), or of an address now ours, stays lifted
        # until that address tries the decoy again.
        active = _active(DECOY_BAN_REASON)
        if active is not None:
            for ip, ts in db.execute('SELECT ip, ts FROM decoy_bans WHERE state = 1').fetchall():
                if ip in active:
                    continue
                with db:
                    if ours(ip) or now - ts < DECOY_RENEW:
                        db.execute('UPDATE decoy_bans SET state = 4 WHERE ip = ?', (ip,))
                    elif _run(['cscli', 'decisions', 'add', '--ip', ip, '--duration', DECOY_BAN, '--type', 'ban',
                               '--reason', DECOY_BAN_REASON], 30)[0] == 0:
                        db.execute('UPDATE decoy_bans SET ts = ? WHERE ip = ?', (now, ip))
    return len(rows), banned


def local_names():
    """Names an attacker aiming at this server would build guesses from: the panel's users, the
    first labels of its domains and of its hostname."""
    names = set()
    users = os.path.join(HESTIA, 'data', 'users')
    for user in os.listdir(users) if os.path.isdir(users) else []:
        names.add(user.lower())
        for conf in ('web.conf', 'mail.conf', 'dns.conf'):
            try:
                text = open(os.path.join(users, user, conf), encoding='utf-8').read()
            except OSError:
                continue
            for domain in re.findall(r"DOMAIN='([^']+)'", text):
                names.add(domain.lower().split('.')[0])
    try:
        import socket
        names.add(socket.gethostname().lower().split('.')[0])
    except OSError:
        pass
    names |= {n.rstrip('0123456789') for n in names}  # a name ending in digits: guesses are built from it without them too
    return {n for n in names if len(n) >= 5 and n not in ('admin', 'hestia', 'webserver', 'server')}


def decoy_patterns(days=7):
    """What was typed at the decoy in the last DAYS days."""
    conf = decoy_conf()
    db = connect()
    try:
        rows = db.execute('SELECT ts, ip, user, password, client FROM decoy WHERE ts >= ? ORDER BY id',
                          (int(time.time()) - int(days) * 86400,)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    by_ip = collections.defaultdict(list)
    for r in rows:
        by_ip[r[1]].append(r)
    # the same passwords in the same order from several addresses: one list, one campaign
    lists = collections.defaultdict(set)
    for ip, rs in by_ip.items():
        if len(rs) >= 4:
            lists[tuple((r[2], r[3]) for r in rs[:6])].add(ip)
    names = local_names()
    targeted = collections.Counter()
    for r in rows:
        low = (r[3] or '').lower()
        hit = next((n for n in names if n in low), None)
        if hit:
            targeted[(r[2], r[3])] += 1
    return {
        'ON': 'yes' if conf.get('PORT') else 'no', 'PORT': conf.get('PORT', ''), 'BAN': conf.get('BAN', ''),
        'REDIRECT': conf.get('REDIRECT', ''), 'ATTEMPTS': len(rows), 'ADDRESSES': len(by_ip),
        'PASSWORDS': dict(collections.Counter(r[3] for r in rows if r[3]).most_common(25)),
        'USERNAMES': dict(collections.Counter(r[2] for r in rows).most_common(20)),
        'PAIRS': [{'USER': k[0], 'PASSWORD': k[1], 'TIMES': v} for k, v in collections.Counter((r[2], r[3]) for r in rows if r[3]).most_common(20)],
        'CLIENTS': dict(collections.Counter(r[4] for r in rows).most_common(8)),
        'LISTS': sorted(({'ADDRESSES': len(ips), 'STARTS': ['%s / %s' % p for p in seq[:4]]} for seq, ips in lists.items()
                         if len(ips) >= LIST_MIN), key=lambda x: -x['ADDRESSES'])[:15],
        'TARGETED': [{'USER': k[0], 'PASSWORD': k[1], 'TIMES': v} for k, v in targeted.most_common(20)],
    }


# ------------------------------------------------------------------ repeat offenders, banned by themselves

REPEAT_CONF = os.path.join(HESTIA, 'conf', 'security-repeat.conf')
REPEAT_REASON = 'hestia/repeat-offender'
REPEAT_WINDOW = 90 * 86400   # looked at: the last 90 days
REPEAT_GAP = 4 * 3600        # CrowdSec's own ban: an alert this long after the last one is a coming back
REPEAT_TIMES = 3             # caught on this many separate occasions: a repeat offender
REPEAT_FIRST = 30 * 86400    # the first ban; one who comes back after it is banned for good


def repeat_on():
    try:
        with open(REPEAT_CONF, encoding='utf-8') as f:
            return "BAN='yes'" in f.read()
    except OSError:
        return False


def repeat_change(state):
    """Turn the bans for repeat offenders on or off (v-change-sys-repeat-bans). off leaves the bans
    already made as they are."""
    if state not in ('on', 'off'):
        raise Fail(E_ARGS, 'STATE is on or off')
    if state == 'on':
        with open(REPEAT_CONF, 'w', encoding='utf-8') as f:
            f.write("BAN='yes'\n")
    elif os.path.exists(REPEAT_CONF):
        os.remove(REPEAT_CONF)


def _occasions(times):
    n, last = 0, None
    for t in times:
        if last is None or t - last >= REPEAT_GAP:
            n += 1
        last = t
    return n


def _ban(ip, secs, reason):
    return _run(['cscli', 'decisions', 'add', '--ip', ip, '--duration', '%ds' % secs if secs else DECOY_BAN,
                 '--type', 'ban', '--reason', reason], 30)[0] == 0


def repeat_run(nets=None):
    """The 5-minute run for repeat offenders: an address CrowdSec caught on REPEAT_TIMES separate
    occasions is banned for 30 days, and for good when it is caught again after that. Our own
    addresses never are. Returns how many were banned."""
    if not repeat_on():
        return 0
    nets = trusted() if nets is None else nets

    def ours(ip):
        a = _network(ip)
        return a is not None and any(a.version == n.version and a.subnet_of(n) for n in nets)
    db = connect()
    db.execute('CREATE TABLE IF NOT EXISTS repeat_bans (ip TEXT PRIMARY KEY, ts INTEGER NOT NULL, added INTEGER NOT NULL,'
               ' until INTEGER NOT NULL, times INTEGER NOT NULL, state INTEGER NOT NULL)')
    now = int(time.time())
    seen = collections.defaultdict(list)
    # not the DNS alerts: a DNS question says itself who sent it, so the address may be a victim's
    for ip, ts in db.execute("SELECT ip, ts FROM alerts WHERE ts >= ? AND scenario NOT LIKE '%bind9%' ORDER BY ts",
                             (now - REPEAT_WINDOW,)):
        seen[ip].append(ts)
    prior = {r[0]: r for r in db.execute('SELECT ip, ts, times FROM repeat_bans')}
    banned = 0
    for ip, times in seen.items():
        if _occasions(times) < REPEAT_TIMES:
            continue
        before = prior.get(ip)
        if before and times[-1] <= before[1]:
            continue  # nothing new since it was banned
        if not _bannable(ip) or ours(ip):
            continue
        n = (before[2] if before else 0) + 1
        secs = REPEAT_FIRST if n == 1 else 0
        if _ban(ip, secs, REPEAT_REASON):
            banned += 1
            with db:  # until 0: for good
                db.execute('INSERT OR REPLACE INTO repeat_bans VALUES (?,?,?,?,?,1)', (ip, now, now, now + secs if secs else 0, n))
        if banned >= 200:
            break
    # a ban CrowdSec dropped with its old alerts is put back for the time it has left; one an
    # administrator lifted (gone while still young), or of an address now ours, stays lifted
    active = _active(REPEAT_REASON)
    if active is not None:
        for ip, added, until in db.execute('SELECT ip, added, until FROM repeat_bans WHERE state = 1').fetchall():
            if ip in active:
                continue
            with db:
                if until and until <= now:
                    db.execute('UPDATE repeat_bans SET state = 0 WHERE ip = ?', (ip,))
                elif ours(ip) or now - added < DECOY_RENEW:
                    db.execute('UPDATE repeat_bans SET state = 4 WHERE ip = ?', (ip,))
                elif _ban(ip, until - now if until else 0, REPEAT_REASON):
                    db.execute('UPDATE repeat_bans SET added = ? WHERE ip = ?', (now, ip))
    return banned


def repeat_patterns():
    """The bans for repeat offenders: on or off, and the ones standing (address: until, 0 for good)."""
    try:
        rows = connect().execute('SELECT ip, until FROM repeat_bans WHERE state = 1').fetchall()
    except sqlite3.OperationalError:
        rows = []
    return {'ON': 'yes' if repeat_on() else 'no', 'BANNED': {r[0]: r[1] for r in rows}}


# ------------------------------------------------------------------ what Cloudflare stopped

CF_STATUS = os.path.join(STATE, 'cloudflare.json')
CF_EVERY = 15 * 60           # Cloudflare is asked this often
CF_BACKFILL = 8 * 86400      # the first run takes this much (Cloudflare keeps about that)
CF_PAGE = 1000
CF_STOPPED = ('block', 'challenge', 'jschallenge', 'managed_challenge', 'connection_close', 'challenge_failed')
CF_QUERY = '''query($z: String!, $a: Time!, $b: Time!) { viewer { zones(filter: {zoneTag: $z}) {
 firewallEventsAdaptive(filter: {datetime_geq: $a, datetime_leq: $b}, limit: %d, orderBy: [datetime_ASC]) {
  action clientAsn clientASNDescription clientCountryName clientIP clientRequestHTTPHost clientRequestHTTPMethodName
  clientRequestPath datetime rayName ruleId source userAgent description edgeResponseStatus } } } }''' % CF_PAGE


def _cf_table(db):
    db.execute('''CREATE TABLE IF NOT EXISTS cf_events (ray TEXT NOT NULL, ts INTEGER NOT NULL, zone TEXT, host TEXT,
        ip TEXT NOT NULL, cn TEXT, asn TEXT, as_name TEXT, action TEXT NOT NULL, source TEXT NOT NULL, rule TEXT NOT NULL,
        what TEXT, method TEXT, path TEXT, agent TEXT, status INTEGER, UNIQUE (ray, source, action, rule))''')
    db.execute('CREATE INDEX IF NOT EXISTS cf_events_ts ON cf_events (ts)')
    db.execute('CREATE INDEX IF NOT EXISTS cf_events_ip ON cf_events (ip)')


def _cf_ask(token, zone_id, since, until):
    import urllib.error
    import urllib.request
    stamp = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
    body = json.dumps({'query': CF_QUERY, 'variables': {'z': zone_id, 'a': stamp(since), 'b': stamp(until)}}).encode()
    req = urllib.request.Request('https://api.cloudflare.com/client/v4/graphql', data=body, headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', 'User-Agent': 'hestia-cloudflare-sync/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            answer = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            answer = json.load(e)
        except ValueError:
            raise Fail(E_CONNECT, 'Cloudflare answered HTTP %d' % e.code)
    except (OSError, ValueError) as e:
        raise Fail(E_CONNECT, 'Cloudflare could not be reached: %s' % getattr(e, 'reason', e))
    if answer.get('errors'):
        raise Fail(E_CONNECT, '; '.join(str(e.get('message', 'error')) for e in answer['errors'] if isinstance(e, dict))[:200])
    zones = ((answer.get('data') or {}).get('viewer') or {}).get('zones') or []
    return (zones[0].get('firewallEventsAdaptive') or []) if zones else []


def cloudflare_collect(full=False):
    """Copy what Cloudflare's firewall did for the zones kept in step with it (v-update-cloudflare-zones)
    into the history, at most every 15 minutes. Returns how many events were new, or None when it
    was not its time or there is nothing to ask."""
    try:
        import hcp_cloudflare as cf
        zones = cf.read_zones()
    except Exception:
        return None
    zones = {z: e for z, e in zones.items() if isinstance(e, dict) and e.get('ZONE_ID')}
    if not zones:
        return None
    now = int(time.time())
    try:
        if not full and now - os.path.getmtime(CF_STATUS) < CF_EVERY:
            return None
    except OSError:
        pass
    db = connect()
    _cf_table(db)
    status, before = {}, db.total_changes
    for zone, entry in sorted(zones.items()):
        try:
            token = cf.entry_token(entry)[0]
            last = db.execute('SELECT MAX(ts) FROM cf_events WHERE zone = ?', (zone,)).fetchone()[0]
            since = now - CF_BACKFILL if full or not last else max(last - 120, now - CF_BACKFILL)
            for _ in range(40):
                events = _cf_ask(token, entry['ZONE_ID'], since, now)
                rows = [(str(e.get('rayName') or ''), _ts(e.get('datetime')), zone, str(e.get('clientRequestHTTPHost') or '')[:200],
                         str(e.get('clientIP') or ''), str(e.get('clientCountryName') or '')[:2], str(e.get('clientAsn') or ''),
                         str(e.get('clientASNDescription') or '')[:120], str(e.get('action') or ''), str(e.get('source') or ''),
                         str(e.get('ruleId') or ''), str(e.get('description') or '')[:200],
                         str(e.get('clientRequestHTTPMethodName') or '')[:12], str(e.get('clientRequestPath') or '')[:200],
                         str(e.get('userAgent') or '')[:200], int(e.get('edgeResponseStatus') or 0))
                        for e in events if e.get('clientIP') and e.get('rayName')]
                with db:
                    db.executemany('INSERT OR IGNORE INTO cf_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', rows)
                if len(events) < CF_PAGE:
                    break
                newest = max(r[1] for r in rows) if rows else now
                since = newest if newest > since else since + 1
            status[zone] = {'TIME': now, 'ERROR': ''}
        except Exception as e:  # one zone that can't be read doesn't stop the others
            status[zone] = {'TIME': now, 'ERROR': str(e)[:200]}
    with db:
        db.execute('DELETE FROM cf_events WHERE ts < ?', (now - KEEP_DAYS * 86400,))
    with open(CF_STATUS + '.new', 'w', encoding='utf-8') as f:
        json.dump(status, f, indent=1, sort_keys=True)
    os.chmod(CF_STATUS + '.new', 0o600)
    os.replace(CF_STATUS + '.new', CF_STATUS)
    return db.total_changes - before


def cloudflare_patterns(days=7):
    """What Cloudflare stopped before it reached the server in the last DAYS days, and which of
    those addresses the server caught as well."""
    db = connect()
    since = int(time.time()) - int(days) * 86400
    try:
        rows = db.execute('SELECT ip, cn, as_name, action, source, what, host, path, zone FROM cf_events WHERE ts >= ?',
                          (since,)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    try:
        with open(CF_STATUS, encoding='utf-8') as f:
            status = json.load(f)
    except (OSError, ValueError):
        status = {}
    stopped = [r for r in rows if r[3] in CF_STOPPED]
    by_ip = collections.defaultdict(list)
    for r in stopped:
        by_ip[r[0]].append(r)
    here = collections.defaultdict(lambda: [0, set()])
    for ip, service in db.execute('SELECT ip, service FROM alerts WHERE ts >= ?', (since,)):
        if ip in by_ip:
            here[ip][0] += 1
            here[ip][1].add(service)
    networks = collections.defaultdict(lambda: [set(), 0])
    for r in stopped:
        networks[r[2] or '?'][0].add(r[0])
        networks[r[2] or '?'][1] += 1

    def address(ip):
        rs = by_ip[ip]
        return {'IP': ip, 'COUNTRY': rs[0][1], 'NETWORK': rs[0][2], 'EVENTS': len(rs), 'SITES': len({r[6] for r in rs}),
                'RULES': [k for k, _ in collections.Counter(r[5] or r[4] for r in rs).most_common(3)],
                'ALERTS': here[ip][0] if ip in here else 0, 'SERVICES': sorted(here[ip][1]) if ip in here else []}
    top = lambda values, n: dict(collections.Counter(v for v in values if v).most_common(n))
    return {
        'ON': 'yes' if status or rows else 'no', 'EVENTS': len(rows), 'STOPPED': len(stopped), 'ADDRESSES': len(by_ip),
        'ACTIONS': top((r[3] for r in rows), 12), 'SOURCES': top((r[4] for r in rows), 12),
        'RULES': top((r[5] for r in stopped), 12), 'SITES': top((r[6] for r in stopped), 20),
        'PATHS': top((r[7] for r in stopped), 20), 'COUNTRIES': top((r[1] for r in stopped), 12),
        'PROVIDERS': [{'PROVIDER': k, 'ADDRESSES': len(v[0]), 'EVENTS': v[1]}
                      for k, v in sorted(networks.items(), key=lambda kv: (-len(kv[1][0]), -kv[1][1]))[:12]],
        'TOP': [address(ip) for ip in sorted(by_ip, key=lambda i: -len(by_ip[i]))[:25]],
        'BOTH': [address(ip) for ip in sorted(here, key=lambda i: -here[i][0])[:25]], 'BOTH_COUNT': len(here),
        'ZONES': len(status), 'ERRORS': {z: s.get('ERROR') for z, s in status.items() if isinstance(s, dict) and s.get('ERROR')},
        'UPDATED': max([int(s.get('TIME') or 0) for s in status.values() if isinstance(s, dict)] or [0]),
    }


# ------------------------------------------------------------------ where an address is from

GEO_DIR = '/var/lib/crowdsec/data'
_GEO = {}


class _Mmdb:
    """A reader for MaxMind's database files (CrowdSec keeps GeoLite2-City and GeoLite2-ASN), enough
    to look an address up: the system has no library for them."""
    MARK = b'\xab\xcd\xefMaxMind.com'

    def __init__(self, path):
        import mmap
        with open(path, 'rb') as f:
            self.b = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        at = self.b.rfind(self.MARK)
        if at < 0:
            raise ValueError('not a MaxMind database')
        self.shared = {}      # what pointers lead to (a country, a city's names): asked for again and again
        meta = self._value(at + len(self.MARK), at + len(self.MARK))[0]
        self.nodes, self.size, self.version = meta['node_count'], meta['record_size'], meta['ip_version']
        if self.size not in (24, 28, 32):
            raise ValueError('record size %s' % self.size)
        self.data = self.nodes * self.size // 4 + 16
        self.v4 = None        # where the IPv4 addresses begin: the same 96 steps for each of them

    def _next(self, node, bit):
        b, at = self.b, node * self.size // 4
        if self.size == 24:
            return int.from_bytes(b[at + 3 * bit:at + 3 * bit + 3], 'big')
        if self.size == 32:
            return int.from_bytes(b[at + 4 * bit:at + 4 * bit + 4], 'big')
        if bit:
            return ((b[at + 3] & 0x0f) << 24) | int.from_bytes(b[at + 4:at + 7], 'big')
        return ((b[at + 3] & 0xf0) << 20) | int.from_bytes(b[at:at + 3], 'big')

    def _value(self, at, base):
        b = self.b
        ctrl = b[at]
        at += 1
        kind = ctrl >> 5
        if kind == 1:  # a pointer to a value elsewhere
            n = (ctrl >> 3) & 3
            to = int.from_bytes(b[at:at + n + 1], 'big')
            to = (to if n == 3 else to | ((ctrl & 7) << (8 * (n + 1)))) + (0, 2048, 526336, 0)[n]
            try:
                return self.shared[base + to], at + n + 1
            except KeyError:
                pass
            value = self._value(base + to, base)[0]
            if len(self.shared) > 100000:        # a service that runs for weeks
                self.shared.clear()
            self.shared[base + to] = value
            return value, at + n + 1
        if kind == 0:
            kind = 7 + b[at]
            at += 1
        size = ctrl & 31
        if size >= 29:
            n = size - 28
            size = (29, 285, 65821)[n - 1] + int.from_bytes(b[at:at + n], 'big')
            at += n
        if kind == 7:
            out = {}
            for _ in range(size):
                k, at = self._value(at, base)
                out[k], at = self._value(at, base)
            return out, at
        if kind == 11:
            out = []
            for _ in range(size):
                v, at = self._value(at, base)
                out.append(v)
            return out, at
        if kind == 14:
            return bool(size), at
        raw = b[at:at + size]
        if kind == 2:
            return raw.decode('utf-8', 'replace'), at + size
        if kind in (5, 6, 9, 10):
            return int.from_bytes(raw, 'big'), at + size
        if kind == 8:
            return int.from_bytes(raw, 'big', signed=True), at + size
        return raw, at + size  # numbers with a point, bytes: not needed here

    def get(self, ip):
        import ipaddress
        a = ipaddress.ip_address(ip)
        bits = int(a)
        length = 32 if a.version == 4 else 128
        node = 0
        if a.version == 4 and self.version == 6:
            if self.v4 is None:
                for _ in range(96):
                    if node < self.nodes:
                        node = self._next(node, 0)
                self.v4 = node
            node = self.v4
            if node >= self.nodes:
                return None
        elif a.version == 6 and self.version == 4:
            return None
        for i in range(length - 1, -1, -1):
            node = self._next(node, (bits >> i) & 1)
            if node >= self.nodes:
                break
        if node <= self.nodes:
            return None
        return self._value(node - self.nodes + self.data - 16, self.data)[0]


def _geo(name):
    if name not in _GEO:
        try:
            _GEO[name] = _Mmdb(os.path.join(GEO_DIR, name))
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            _GEO[name] = None
    return _GEO[name]


def where(ip, db=None):
    """The country code and the network of an address: (cn, network), '' for what is not known.
    From the history when the address was seen before (DB: an open history connection to use,
    for a caller asking about many addresses), else from CrowdSec's GeoIP databases."""
    cn = net = ''
    own = db is None
    try:
        # a connection of its own is closed every time: Python 3.14 keeps a dropped
        # connection's files open until the garbage collector runs
        if own:
            db = connect()
        for sql in ('SELECT cn, as_name FROM alerts WHERE ip = ? ORDER BY ts DESC LIMIT 1',
                    'SELECT cn, as_name FROM cf_events WHERE ip = ? ORDER BY ts DESC LIMIT 1'):
            try:
                row = db.execute(sql, (ip,)).fetchone()
            except sqlite3.OperationalError:
                row = None
            if row:
                cn, net = cn or row[0] or '', net or row[1] or ''
            if cn and net:
                return cn, net
    except (OSError, sqlite3.Error):
        pass
    finally:
        if own and db is not None:
            try:
                db.close()
            except sqlite3.Error:
                pass
    try:
        if not cn and _geo('GeoLite2-City.mmdb'):
            rec = _geo('GeoLite2-City.mmdb').get(ip) or {}
            cn = str((rec.get('country') or rec.get('registered_country') or {}).get('iso_code') or '')
        if not net and _geo('GeoLite2-ASN.mmdb'):
            net = str((_geo('GeoLite2-ASN.mmdb').get(ip) or {}).get('autonomous_system_organization') or '')
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        pass
    return cn, net


# ------------------------------------------------------------------ decoy web paths

WEB_CONF = os.path.join(HESTIA, 'conf', 'web-decoy.conf')
WEB_HITS = '/var/log/nginx/hestia-decoy.hits'   # (not *.log: neither logrotate nor CrowdSec take it)
WEB_HTTP = '/etc/nginx/conf.d/hestia-web-decoy.conf'
WEB_INCLUDE = 'hestia_decoy'                    # nginx.conf_ / nginx.ssl.conf_ of each website
WEB_REASON = 'hestia/web-decoy'
WEB_PATH_UNIT = 'hestia-web-decoy.path'
WEB_SERVICE = 'hestia-web-decoy.service'
WEB_UNITS = {
    WEB_PATH_UNIT: '''# HestiaCP kit (v-change-sys-web-decoy): a request for a decoy path is acted on at once
[Unit]
Description=HestiaCP decoy web paths: watch for a hit

[Path]
PathModified=%s
Unit=%s

[Install]
WantedBy=multi-user.target
''' % (WEB_HITS, WEB_SERVICE),
    WEB_SERVICE: '''# HestiaCP kit (v-change-sys-web-decoy)
[Unit]
Description=HestiaCP decoy web paths: record the hits and ban who made them
# a scan hits many decoy paths in a row: never refuse a start for coming too often
StartLimitIntervalSec=0

[Service]
Type=oneshot
# wait a moment so the hits of one burst are handled in one run
ExecStartPre=/bin/sleep 2
ExecStart=%s/bin/v-update-web-decoy
''' % HESTIA,
}
# Files no website serves and no visitor asks for: whoever requests one is looking for a way in.
# A path a site really has (the file is there, or its nginx config names it) is left alone there.
WEB_PATHS = (
    # settings and keys
    '/.env', '/.env.bak', '/.env.local', '/.env.old', '/.env.prod', '/.env.production', '/.env.save', '/.env.dev',
    '/aws.env', '/blog.env', '/sendgrid.env', '/api/.env', '/app/.env', '/admin/.env', '/backend/.env',
    '/config/.env', '/laravel/.env', '/config/secrets.yml', '/.aws/credentials', '/.ssh/id_rsa', '/id_rsa',
    '/.npmrc', '/.htpasswd', '/config.php.bak', '/wp-config.php.bak', '/wp-config.php.old',
    '/wp-config.php.save', '/wp-config.php.backup', '/wp-config.php~', '/wp-config.bak', '/wp-config.txt',
    # what version control leaves behind
    '/.git/config', '/.git/HEAD', '/.svn/entries', '/.hg/hgrc', '/CVS/Root', '/_darcs/prefs/binaries', '/.DS_Store',
    # copies of the site or its database
    '/backup.sql', '/dump.sql', '/database.sql', '/db.sql', '/backup.zip', '/backup.tar.gz', '/www.zip',
    # pages that show the server's settings
    '/info.php', '/phpinfo.php', '/phpinfo', '/pi.php', '/i.php', '/php.php', '/pinfo.php', '/p.php',
    '/debug.php', '/admin/phpinfo.php', '/_profiler/phpinfo', '/server-status', '/server-info',
    # back doors left by earlier break-ins, tools left lying about
    '/shell.php', '/c99.php', '/wso.php', '/alfa.php', '/adminer.php', '/adminfuns.php', '/adminner.php',
    '/wp-content/plugins/hellopress/wp_filemanager.php',
)
# WordPress's own doors: a decoy only on a site that isn't WordPress
WEB_PATHS_WP = ('/wp-login.php', '/xmlrpc.php', '/wp-admin/install.php', '/wp-admin/setup-config.php',
                '/wp-includes/wlwmanifest.xml', '/blog/wp-login.php', '/wordpress/wp-login.php')
WEB_PATH = re.compile(r'/[A-Za-z0-9._~/+-]{1,200}')


def web_conf():
    try:
        with open(WEB_CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        return {}


def _web_sites():
    """(folder of the site's nginx files, its document root) of every web domain nginx serves."""
    try:
        conf = dict(re.findall(r"(\w+)='([^']*)'", open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8').read()))
    except OSError:
        conf = {}
    if 'nginx' not in (conf.get('PROXY_SYSTEM', ''), conf.get('WEB_SYSTEM', '')):
        return []
    home = conf.get('HOMEDIR') or '/home'
    users = os.path.join(HESTIA, 'data', 'users')
    sites = []
    for user in sorted(os.listdir(users)) if os.path.isdir(users) else []:
        try:
            text = open(os.path.join(users, user, 'web.conf'), encoding='utf-8').read()
        except OSError:
            continue
        for line in text.splitlines():
            row = dict(re.findall(r"(\w+)='([^']*)'", line))
            domain = row.get('DOMAIN', '').lower()
            folder = '%s/%s/conf/web/%s' % (home, user, domain)
            if re.fullmatch(r'[a-z0-9.-]+', domain) and os.path.isfile(folder + '/nginx.conf'):
                # a site may serve another site's folder (CUSTOM_DOCROOT), or name folders of its own
                roots = {'%s/%s/web/%s/public_html' % (home, user, domain), row.get('CUSTOM_DOCROOT', '')}
                for name in ('nginx.conf', 'nginx.ssl.conf'):
                    try:
                        with open(os.path.join(folder, name), encoding='utf-8', errors='replace') as f:
                            roots.update(re.findall(r'^\s*(?:root|alias)\s+([^\s;]+)\s*;', f.read(), re.M))
                    except OSError:
                        pass
                sites.append((domain, folder, sorted(r.rstrip('/') for r in roots if r.startswith('/') and len(r) > 1)))
    return sites


WEB_SERVED = re.compile(rb'"(?:GET|POST|HEAD) (/[^ ?"]*)[^"]*" 200 ')
WEB_WP_MARKS = ('/wp-login.php', '/xmlrpc.php', '/wp-admin/', '/wp-json/')


def _web_seen(domain, roots, extra, known):
    """What this site really answers, as far as that can be told: (it is WordPress, the decoy paths
    it served). Its files say so, and its own log does (it may sit behind a proxy or in a
    container, with no files to look at): a path that was answered with a page is no decoy there.
    What was seen once stays; the log is read again after a day (KNOWN: what is kept, changed here)."""
    was = known.get(domain) or {}
    wordpress, served = bool(was.get('wp')), set(was.get('served') or [])
    if time.time() - was.get('at', 0) >= 86400:
        decoys = set(WEB_PATHS) | set(WEB_PATHS_WP) | set(extra)
        for log in ('/var/log/apache2/domains/%s.log', '/var/log/nginx/domains/%s.log',
                    '/var/log/apache2/domains/%s.log.1', '/var/log/nginx/domains/%s.log.1'):
            try:
                with open(log % domain, 'rb') as f:
                    f.seek(max(0, os.fstat(f.fileno()).st_size - 64 * 1024 * 1024))
                    for line in f:
                        m = WEB_SERVED.search(line)
                        if m:
                            p = m.group(1).decode('utf-8', 'replace')
                            if p in decoys:
                                served.add(p)
                            if p.startswith(WEB_WP_MARKS):
                                wordpress = True
            except OSError:
                continue
        known[domain] = {'wp': wordpress, 'served': sorted(served), 'at': int(time.time())}
    if any(os.path.exists(os.path.join(r, f)) for r in roots for f in ('wp-login.php', 'wp-config.php', 'wp-includes')):
        wordpress = True
    return wordpress, served


def _web_files(folder):
    return [os.path.join(folder, 'nginx.conf_' + WEB_INCLUDE), os.path.join(folder, 'nginx.ssl.conf_' + WEB_INCLUDE)]


def _web_text(folder, roots, extra, wordpress, served=(), domain=None, bait=False):
    """The decoy locations of one site."""
    paths = list(WEB_PATHS) + list(extra)
    if not wordpress:
        paths += WEB_PATHS_WP
    # the site's own exact locations: nginx takes no second one for the same path
    own = set()
    import glob
    for path in glob.glob(folder + '/nginx*'):
        if os.path.isfile(path) and not path.endswith('_' + WEB_INCLUDE):
            try:
                with open(path, encoding='utf-8', errors='replace') as f:
                    own.update(m.strip('"\'') for m in re.findall(r'location\s*=\s*("[^"]+"|\'[^\']+\'|[^\s{]+)', f.read()))
            except OSError:
                pass
    lines = ['# HestiaCP kit (v-change-sys-web-decoy): decoy paths. Nothing here is a page of the site: a',
             '# request for one is recorded, and who made it is banned. Written again every 5 minutes.']
    for p in dict.fromkeys(paths):
        if p in own or p in served or any(os.path.lexists(r + p) for r in roots):
            continue
        if bait and _bait_kind(p):  # a file that looks real, with a login that exists nowhere
            lines.append('location = "%s" { access_log %s hcp_decoy; default_type text/plain; alias %s/%s/%s; }'
                         % (p, WEB_HITS, BAIT_DIR, domain, _bait_kind(p)))
            continue
        # (an answer with its own text: the site's error page would take the request, and its log line, away)
        lines.append('location = "%s" { access_log %s hcp_decoy; return 404 "Not found\\n"; }' % (p, WEB_HITS))
    return '\n'.join(lines) + '\n'


def web_sync(conf=None):
    """The decoy locations in every website, as the settings say (none when off). nginx is checked
    before it is reloaded; files it does not take are taken away again. Returns how many sites
    have them."""
    import glob
    conf = web_conf() if conf is None else conf
    on = conf.get('ON') == 'yes'
    extra = [p for p in conf.get('PATHS', '').split() if WEB_PATH.fullmatch(p)]
    skip = set(conf.get('SKIP', '').lower().replace(',', ' ').split())
    want = {}
    bait = bait_conf()
    bait = bait if on and bait.get('ON') == 'yes' and bait.get('PREFIX') and bait.get('SECRET') else None
    if on:
        seen = os.path.join(STATE, 'web-decoy.sites')
        try:
            with open(seen, encoding='utf-8') as f:
                known = json.load(f)
        except (OSError, ValueError):
            known = {}
        was = json.dumps(known, sort_keys=True)
        for domain, folder, roots in _web_sites():
            if domain not in skip:
                text = _web_text(folder, roots, extra, *_web_seen(domain, roots, extra, known), domain=domain, bait=bool(bait))
                for path in _web_files(folder):
                    want[path] = text
                if bait:
                    want.update(_bait_files(bait, domain))
        if json.dumps(known, sort_keys=True) != was:
            os.makedirs(STATE, mode=0o700, exist_ok=True)
            with open(seen + '.new', 'w', encoding='utf-8') as f:
                json.dump(known, f)
            os.replace(seen + '.new', seen)
    http = ("# HestiaCP kit (v-change-sys-web-decoy): how a request for a decoy path is written down\n"
            "log_format hcp_decoy '$time_iso8601\\t$remote_addr\\t$host\\t$request_method\\t$request_uri\\t$http_user_agent\\t$status';\n")
    if on:
        want[WEB_HTTP] = http
    before = {}
    have = set(glob.glob('/home/*/conf/web/*/nginx.conf_' + WEB_INCLUDE) + glob.glob('/home/*/conf/web/*/nginx.ssl.conf_' + WEB_INCLUDE))
    have.update(glob.glob(BAIT_DIR + '/*/*'))
    if os.path.exists(WEB_HTTP):
        have.add(WEB_HTTP)
    for path in have | set(want):
        try:
            with open(path, encoding='utf-8') as f:
                old = f.read()
        except OSError:
            old = None
        if old != want.get(path):
            before[path] = old
    sites = len([p for p in want if p.endswith('_' + WEB_INCLUDE)]) // 2
    if not before:
        return sites
    # the format first, the sites' files after; taken away in the other order
    for path in sorted(before, key=lambda p: (p != WEB_HTTP) == (p in want)):
        if path in want:
            if path.startswith(BAIT_DIR + '/'):
                os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
                os.chmod(BAIT_DIR, 0o755)
            with open(path + '.new', 'w', encoding='utf-8') as f:
                f.write(want[path])
            os.chmod(path + '.new', 0o644)
            os.replace(path + '.new', path)
        else:
            os.remove(path)
            if path.startswith(BAIT_DIR + '/'):
                try:
                    os.rmdir(os.path.dirname(path))
                except OSError:
                    pass
    code, out, err = _run(['nginx', '-t'])
    if code != 0:
        for path, old in before.items():
            if old is None:
                if os.path.exists(path):
                    os.remove(path)
            else:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(old)
        raise Fail(E_CONNECT, 'nginx did not take the decoy paths (put back as it was): %s' % (err or out).strip()[-300:])
    _run(['systemctl', 'reload', 'nginx'])
    return sites


def web_change(state, ban=None, paths=None, skip=None):
    """Turn the decoy web paths on or off (v-change-sys-web-decoy)."""
    old = web_conf()
    if state not in ('on', 'off'):
        raise Fail(E_ARGS, 'STATE is on or off')
    conf = {'ON': 'yes' if state == 'on' else 'no', 'BAN': ban or old.get('BAN') or 'yes',
            'PATHS': old.get('PATHS', '') if paths is None else ' '.join(paths.replace(',', ' ').split()),
            'SKIP': old.get('SKIP', '') if skip is None else ' '.join(skip.lower().replace(',', ' ').split())}
    if conf['BAN'] not in ('yes', 'no'):
        raise Fail(E_INVALID, 'BAN is yes or no')
    for p in conf['PATHS'].split():
        if not WEB_PATH.fullmatch(p):
            raise Fail(E_INVALID, 'PATHS: %s is not a path like /old-admin.php' % p)
    for d in conf['SKIP'].split():
        if not re.fullmatch(r'[a-z0-9.-]+', d):
            raise Fail(E_INVALID, 'SKIP: %s is not a domain' % d)
    web_sync(conf)
    with open(WEB_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
    os.replace(WEB_CONF + '.new', WEB_CONF)
    web_units(state == 'on')


def web_units(on):
    """The watcher that acts on a hit at once. Returns True when something was changed."""
    changed = False
    for name, text in WEB_UNITS.items():
        path = '/etc/systemd/system/' + name
        try:
            with open(path, encoding='utf-8') as f:
                same = f.read() == text
        except OSError:
            same = False
        if on and not same:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text)
            changed = True
        elif not on and os.path.exists(path):
            _run(['systemctl', 'disable', '--now', name])
            os.remove(path)
            changed = True
    if changed:
        _run(['systemctl', 'daemon-reload'])
    if on and (changed or _run(['systemctl', 'is-active', '--quiet', WEB_PATH_UNIT])[0] != 0):
        _run(['systemctl', 'enable', '--now', WEB_PATH_UNIT])
        changed = True
    return changed


def _web_proxies():
    """The ranges nginx takes the visitor's address from a header for (Cloudflare's). A request
    logged with one of those as its address was not read right: never one to ban."""
    import glob
    nets = []
    for path in glob.glob('/etc/nginx/conf.d/*.inc') + glob.glob('/etc/nginx/conf.d/*.conf') + ['/etc/nginx/nginx.conf']:
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                found = re.findall(r'^\s*set_real_ip_from\s+([0-9a-fA-F.:/]+)\s*;', f.read(), re.M)
        except OSError:
            continue
        nets += [n for n in map(_network, found) if n is not None]
    return nets


def web_run(nets=None):
    """Take the new hits on the decoy paths into the history and ban who made them (for good, as at
    the decoy SSH). Run at once on a hit (hestia-web-decoy.path) and every 5 minutes. Returns
    (hits, addresses banned)."""
    import fcntl
    conf = web_conf()
    if conf.get('ON') != 'yes':
        return 0, 0
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    lock = open(os.path.join(STATE, 'web-decoy.lock'), 'w')
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        pos_path = os.path.join(STATE, 'web-decoy.pos')
        try:
            with open(pos_path, encoding='utf-8') as f:
                inode, offset = (int(x) for x in f.read().split())
        except (OSError, ValueError):
            inode, offset = 0, 0
        lines = []
        try:
            with open(WEB_HITS, 'rb') as f:
                st = os.fstat(f.fileno())
                if st.st_ino != inode or st.st_size < offset:
                    offset = 0
                f.seek(offset)
                data = f.read(8 * 1024 * 1024)
                data = data[:data.rfind(b'\n') + 1]  # whole lines only
                offset += len(data)
                lines = data.decode('utf-8', 'replace').splitlines()
                if offset >= st.st_size and st.st_size > 5 * 1024 * 1024:
                    os.truncate(WEB_HITS, 0)  # nginx goes on writing at its new end
                    offset = 0
                with open(pos_path, 'w', encoding='utf-8') as p:
                    p.write('%d %d' % (st.st_ino, offset))
        except OSError:
            pass
        nets = trusted() if nets is None and lines else (nets or [])

        def ours(ip):
            a = _network(ip)
            return a is not None and any(a.version == n.version and a.subnet_of(n) for n in nets)
        db = connect()
        db.execute('''CREATE TABLE IF NOT EXISTS web_decoy (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
            ip TEXT NOT NULL, host TEXT, method TEXT, path TEXT, agent TEXT)''')
        db.execute('CREATE INDEX IF NOT EXISTS web_decoy_ts ON web_decoy (ts)')
        try:  # what was answered: 404, or 200 when a bait file was handed out
            db.execute('ALTER TABLE web_decoy ADD COLUMN status INTEGER')
        except sqlite3.OperationalError:
            pass
        db.execute('CREATE TABLE IF NOT EXISTS web_bans (ip TEXT PRIMARY KEY, ts INTEGER NOT NULL, state INTEGER NOT NULL)')
        rows = []
        for line in lines:
            part = line.split('\t')
            if len(part) in (6, 7) and _network(part[1]) is not None and not ours(part[1]):
                try:
                    import datetime
                    ts = int(datetime.datetime.fromisoformat(part[0]).timestamp())
                except ValueError:
                    ts = int(time.time())
                rows.append((ts, part[1], part[2][:200], part[3][:12], part[4][:300], part[5][:200],
                             int(part[6]) if len(part) == 7 and part[6].isdigit() else 404))
        now = int(time.time())
        with db:
            db.executemany('INSERT INTO web_decoy (ts, ip, host, method, path, agent, status) VALUES (?,?,?,?,?,?,?)', rows)
            db.execute('DELETE FROM web_decoy WHERE ts < ?', (now - KEEP_DAYS * 86400,))
        banned = 0
        if conf.get('BAN', 'yes') == 'yes':
            known = {r[0] for r in db.execute('SELECT ip FROM web_bans WHERE state = 1')}
            proxies = _web_proxies() if rows else []
            for ip in dict.fromkeys(r[1] for r in rows):
                a = _network(ip)
                if any(a.version == n.version and a.subnet_of(n) for n in proxies):
                    continue
                if ip not in known and _bannable(ip) and _ban(ip, 0, WEB_REASON):
                    banned += 1
                    with db:
                        db.execute('INSERT OR REPLACE INTO web_bans VALUES (?, ?, 1)', (ip, now))
            if not lines:  # the 5-minute run: a ban CrowdSec dropped with its old alerts is put back
                active = _active(WEB_REASON)
                nets = trusted() if nets == [] else nets
                for ip, ts in db.execute('SELECT ip, ts FROM web_bans WHERE state = 1').fetchall() if active is not None else ():
                    if ip in active:
                        continue
                    with db:
                        if ours(ip) or now - ts < DECOY_RENEW:
                            db.execute('UPDATE web_bans SET state = 4 WHERE ip = ?', (ip,))
                        elif _ban(ip, 0, WEB_REASON):
                            db.execute('UPDATE web_bans SET ts = ? WHERE ip = ?', (now, ip))
        return len(rows), banned
    finally:
        lock.close()


def web_patterns(days=7):
    """What was asked for on the decoy paths in the last DAYS days."""
    import glob
    conf = web_conf()
    try:
        rows = connect().execute('SELECT ip, host, path, agent FROM web_decoy WHERE ts >= ?',
                                 (int(time.time()) - int(days) * 86400,)).fetchall()
        rows = [(r[0], r[1], (r[2] or '').split('?')[0], r[3]) for r in rows]
    except sqlite3.OperationalError:
        rows = []
    by_ip = collections.defaultdict(list)
    for r in rows:
        by_ip[r[0]].append(r)
    top = lambda values, n: dict(collections.Counter(v for v in values if v).most_common(n))

    def address(ip):
        cn, net = where(ip)
        rs = by_ip[ip]
        return {'IP': ip, 'COUNTRY': cn, 'NETWORK': net, 'HITS': len(rs), 'SITES': len({r[1] for r in rs}),
                'PATHS': [k for k, _ in collections.Counter(r[2] for r in rs).most_common(4)]}
    return {'ON': 'yes' if conf.get('ON') == 'yes' else 'no', 'BAN': conf.get('BAN', ''),
            'WEBSITES': len(glob.glob('/home/*/conf/web/*/nginx.conf_' + WEB_INCLUDE)),
            'HITS': len(rows), 'ADDRESSES': len(by_ip), 'PATHS': top((r[2] for r in rows), 20),
            'SITES': top((r[1] for r in rows), 20), 'AGENTS': top((r[3] for r in rows), 8),
            'TOP': [address(ip) for ip in sorted(by_ip, key=lambda i: -len(by_ip[i]))[:15]]}


# ------------------------------------------------------------------ bans the kit makes for good
#
# One table for the decoys that follow (bait, tripwire ports, ...): who was banned for what, so
# that a ban is made once, put back when CrowdSec forgets it, and left alone once an admin lifted it.

def _kit_ban(db, ip, reason, now=None):
    """Ban this address for good for this reason, unless that was done already. True when it was banned now."""
    now = int(time.time()) if now is None else now
    db.execute('CREATE TABLE IF NOT EXISTS kit_bans (ip TEXT NOT NULL, reason TEXT NOT NULL, ts INTEGER NOT NULL,'
               ' state INTEGER NOT NULL, PRIMARY KEY (ip, reason))')
    if db.execute('SELECT 1 FROM kit_bans WHERE ip = ? AND reason = ? AND state = 1', (ip, reason)).fetchone():
        return False
    if not _bannable(ip) or not _ban(ip, 0, reason):
        return False
    with db:
        db.execute('INSERT OR REPLACE INTO kit_bans VALUES (?, ?, ?, 1)', (ip, reason, now))
    return True


def _kit_bans_keep(db, reason, ours):
    """The 5-minute look at the bans made for this reason: one CrowdSec dropped with its old alerts
    is put back; one that went missing sooner was lifted by an admin and stays lifted."""
    db.execute('CREATE TABLE IF NOT EXISTS kit_bans (ip TEXT NOT NULL, reason TEXT NOT NULL, ts INTEGER NOT NULL,'
               ' state INTEGER NOT NULL, PRIMARY KEY (ip, reason))')
    rows = db.execute('SELECT ip, ts FROM kit_bans WHERE reason = ? AND state = 1', (reason,)).fetchall()
    active = _active(reason) if rows else None
    now = int(time.time())
    for ip, ts in rows if active is not None else ():
        if ip in active:
            continue
        with db:
            if ours(ip) or now - ts < DECOY_RENEW:
                db.execute('UPDATE kit_bans SET state = 4 WHERE ip = ? AND reason = ?', (ip, reason))
            elif _ban(ip, 0, reason):
                db.execute('UPDATE kit_bans SET ts = ? WHERE ip = ? AND reason = ?', (now, ip, reason))


DEVICE_MARK = 'an enrolled device checked in from here (taken off 24 hours after)'


def allow_network(net, seconds, mark):
    """NET on the allowlist "hestia" for SECONDS from now with the comment MARK. An entry with the
    same comment that ends sooner is moved on; a lasting entry, or one that covers NET, is left as
    it is. Returns what was done, in words."""
    code, out, _ = _run(['cscli', 'allowlists', 'inspect', 'hestia', '-o', 'json'], 30)
    try:
        items = json.loads(out).get('items') or [] if code == 0 else []
    except (ValueError, AttributeError):
        items = []
    value = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    want = time.time() + seconds
    for i in items:
        n = _network(i.get('value', ''))
        if n is None or n.version != net.version or not net.subnet_of(n):
            continue
        try:
            ends = calendar.timegm(time.strptime(str(i.get('expiration', ''))[:19], '%Y-%m-%dT%H:%M:%S'))
        except ValueError:
            ends = 0
        if not ends or str(i.get('expiration', '')).startswith('0001') or n != net or i.get('description') != mark:
            return '%s is allowed already' % value
        if ends >= want - 600:
            return '%s is allowed already' % value
        _run(['cscli', 'allowlists', 'remove', 'hestia', value], 30)
        break
    code, _, err = _run(['cscli', 'allowlists', 'add', 'hestia', value, '-e', '%ds' % int(seconds), '-d', mark], 30)
    return ('%s allowed for %d hours' % (value, seconds // 3600)) if code == 0 else ('could not allow %s: %s' % (value, err.strip()[:200]))


SESSIONS = os.path.join(HESTIA, 'data', 'sessions')
SESSION_MARK = 'somebody is signed in to the panel from here (taken off 2 hours after)'
SESSION_HOURS = 2


def signed_in_addresses():
    """Where somebody is signed in to the panel from right now: the panel's open sessions with a
    user in them, used within its INACTIVE_SESSION_TIMEOUT (a session made by just opening the
    login page has no user and doesn't count). A phone's IPv6 address counts as its /64."""
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^INACTIVE_SESSION_TIMEOUT='(\d+)'", f.read(), re.M)
        minutes = int(m.group(1)) if m else 60
    except OSError:
        minutes = 60
    since = time.time() - max(5, minutes) * 60
    found = set()
    try:
        entries = list(os.scandir(SESSIONS))
    except OSError:
        return found
    for e in entries:
        try:
            if not e.name.startswith('sess_') or e.stat().st_mtime < since:
                continue
            with open(e.path, 'rb') as f:
                data = f.read(65536)
        except OSError:
            continue
        if not re.search(rb'(^|;)user\|s:[1-9]\d*:"', data):
            continue
        m = re.search(rb'(?:^|;)user_combined_ip\|s:\d+:"([0-9a-fA-F:.]{2,45})"', data)
        n = _network(m.group(1).decode()) if m else None
        if n is None or not n.is_global:
            continue
        if n.version == 6:
            n = ipaddress.ip_network('%s/64' % n.network_address, strict=False)
        found.add(n)
    return found


def session_allow_run():
    """Where somebody is signed in to the panel from, on CrowdSec's allowlist until SESSION_HOURS
    after the 5-minute run last saw the session: CrowdSec then never bans a signed-in person."""
    return [allow_network(n, SESSION_HOURS * 3600, SESSION_MARK) for n in sorted(signed_in_addresses(), key=str)]


def device_allow_run():
    """Where the enrolled devices check in from, on CrowdSec's allowlist "hestia" until DEVICE_HOURS
    after their last check-in from there: CrowdSec then doesn't ban a phone for the requests it
    makes. Each entry ends by itself; a new check-in moves its end on (at most every 30 minutes).
    Returns (added, taken off)."""
    code, out, _ = _run(['cscli', 'allowlists', 'inspect', 'hestia', '-o', 'json'], 30)
    if code != 0:
        return [], []
    try:
        items = json.loads(out).get('items') or []
    except (ValueError, AttributeError):
        return [], []
    now = time.time()
    mine, others = {}, []
    for i in items:
        n = _network(i.get('value', ''))
        if n is None:
            continue
        if i.get('description') == DEVICE_MARK:
            try:
                ends = calendar.timegm(time.strptime(str(i.get('expiration', ''))[:19], '%Y-%m-%dT%H:%M:%S'))
            except ValueError:
                ends = 0
            mine[n] = ends
        else:
            others.append(n)
    want = {n: seen + DEVICE_HOURS * 3600 for n, seen in device_addresses().items()
            if not any(n.version == o.version and n.subnet_of(o) for o in others)}
    added, gone = [], []
    for n, ends in want.items():
        if n in mine and mine[n] >= ends - 1800:
            continue
        value = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
        if n in mine:
            _run(['cscli', 'allowlists', 'remove', 'hestia', value], 30)
        if _run(['cscli', 'allowlists', 'add', 'hestia', value, '-e', '%ds' % max(60, int(ends - now)), '-d', DEVICE_MARK], 30)[0] == 0:
            added.append(value)
    for n in mine:
        if n not in want:
            value = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
            if _run(['cscli', 'allowlists', 'remove', 'hestia', value], 30)[0] == 0:
                gone.append(value)
    return added, gone


def ours_run(nets=None):
    """CrowdSec's own bans (its scenarios: a burst of "not found" answers, say) on an address that
    is ours, lifted. The kit's traps never ban ours, but CrowdSec's scenarios don't know the list:
    a person who logged in to the panel or SSH from there is not an attacker. Manual bans and the
    blocklists are left alone. Returns the addresses set free, each with the attack it was taken for."""
    nets = trusted() if nets is None else nets
    ours = _ours(nets)
    code, out, _ = _run(['cscli', 'decisions', 'list', '--origin', 'crowdsec', '-o', 'json', '--limit', '0'], 60)
    if code != 0:
        return []
    try:
        alerts = json.loads(out) or []
    except ValueError:
        return []
    freed = []
    for ip, why in sorted({(str(d.get('value')), str(d.get('scenario') or a.get('scenario') or ''))
                           for a in alerts for d in a.get('decisions') or []
                           if d.get('type') == 'ban' and d.get('origin') == 'crowdsec' and (d.get('scope') or 'Ip').lower() == 'ip'}):
        if ours(ip) and _run(['cscli', 'decisions', 'delete', '--ip', ip, '--origin', 'crowdsec'], 30)[0] == 0:
            freed.append((ip, why))
    return freed


def _ours(nets):
    def ours(ip):
        a = _network(ip)
        return a is not None and any(a.version == n.version and a.subnet_of(n) for n in nets)
    return ours


# ------------------------------------------------------------------ bait credentials
#
# With the bait on (v-change-sys-web-bait), the decoy paths that would hold passwords (/.env,
# /wp-config.php.bak, /.git/config) answer with a file that looks real and holds a made-up login:
# a username and password that exist nowhere, different for every website. Nobody can get in with
# them. But whoever tries them (SSH, mail, FTP, the panel) shows that the stolen file was used, by
# which address, and from which site it was taken: the 5-minute run finds the bait names in the
# login logs, records that and bans the address for good.

BAIT_CONF = os.path.join(HESTIA, 'conf', 'web-bait.conf')
BAIT_DIR = '/var/lib/hestia-web-decoy'
BAIT_USER = 'deploy_'
BAIT_REASON = 'hestia/bait-login'
BAIT_LOGS = (('/var/log/auth.log', 'SSH'), ('/var/log/secure', 'SSH'), ('/var/log/exim4/mainlog', 'mail (sending)'),
             ('/var/log/exim4/rejectlog', 'mail (sending)'), ('/var/log/dovecot.log', 'mail'), ('/var/log/mail.log', 'mail'),
             ('/var/log/vsftpd.log', 'FTP'), ('/var/log/proftpd/*.log', 'FTP'), ('/var/log/hestia/auth.log', 'the panel'),
             ('/var/log/hestia/nginx-error.log', 'the panel'))
BAIT_FILES = {
    'env': '''APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:%(key)s
APP_DEBUG=false
APP_URL=https://%(domain)s

LOG_CHANNEL=stack
LOG_LEVEL=error

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=%(user)s
DB_USERNAME=%(user)s
DB_PASSWORD=%(password)s

MAIL_MAILER=smtp
MAIL_HOST=mail.%(domain)s
MAIL_PORT=587
MAIL_USERNAME=%(user)s@%(domain)s
MAIL_PASSWORD=%(password)s
MAIL_ENCRYPTION=tls

DEPLOY_HOST=%(domain)s
DEPLOY_USER=%(user)s
DEPLOY_PASS=%(password)s
''',
    'php': '''<?php
define( 'DB_NAME', '%(user)s' );
define( 'DB_USER', '%(user)s' );
define( 'DB_PASSWORD', '%(password)s' );
define( 'DB_HOST', 'localhost' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'FS_METHOD', 'ssh2' );
define( 'FTP_HOST', '%(domain)s' );
define( 'FTP_USER', '%(user)s' );
define( 'FTP_PASS', '%(password)s' );

$table_prefix = 'wp_';
define( 'WP_DEBUG', false );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
''',
    'git': '''[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = ssh://%(user)s@%(domain)s/home/%(user)s/site.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[deploy]
	user = %(user)s
	password = %(password)s
''',
}


def bait_conf():
    try:
        with open(BAIT_CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        return {}


def _bait_kind(path):
    name = path.rsplit('/', 1)[-1]
    if name.startswith('.env') or name.endswith('.env'):
        return 'env'
    if name.startswith('wp-config') or name == 'config.php.bak':
        return 'php'
    return 'git' if path == '/.git/config' else None


def _bait_names(conf, domain):
    """The made-up login of one website: (username, password, key). The same every time."""
    import base64
    import hashlib
    import hmac
    d = hmac.new(conf.get('SECRET', '').encode(), domain.encode(), hashlib.sha256).digest()
    b = base64.b64encode(d + d[::-1], b'xQ').decode()
    return BAIT_USER + conf.get('PREFIX', '') + d.hex()[:3], b[:16], b[20:63] + '='


def _bait_files(conf, domain):
    user, password, key = _bait_names(conf, domain)
    return {'%s/%s/%s' % (BAIT_DIR, domain, kind): text % {'user': user, 'password': password, 'key': key, 'domain': domain}
            for kind, text in BAIT_FILES.items()}


def bait_change(state):
    """Turn the bait credentials on or off (v-change-sys-web-bait)."""
    import secrets
    if state not in ('on', 'off'):
        raise Fail(E_ARGS, 'STATE is on or off')
    if state == 'on' and web_conf().get('ON') != 'yes':
        raise Fail(E_INVALID, 'the bait sits in the decoy web paths: turn those on first (v-change-sys-web-decoy on)')
    old = bait_conf()
    conf = {'ON': 'yes' if state == 'on' else 'no',
            # (kept when turned off: a login stolen earlier is still known when it is tried)
            'PREFIX': old.get('PREFIX') or ''.join(secrets.choice('abcdefghjkmnpqrstuvwxyz23456789') for _ in range(5)),
            'SECRET': old.get('SECRET') or secrets.token_hex(24)}
    with open(BAIT_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
    os.chmod(BAIT_CONF + '.new', 0o600)
    os.replace(BAIT_CONF + '.new', BAIT_CONF)
    try:
        web_sync()
    except Fail:
        if state == 'on':
            with open(BAIT_CONF, 'w', encoding='utf-8') as f:
                f.write(''.join("%s='%s'\n" % kv for kv in dict(conf, ON='no').items()))
            web_sync()
        raise


BAIT_IP = re.compile(r'(?<![\w.:])((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![\w.:]|:\d)')


def bait_run(nets=None):
    """Look for the bait logins in the login logs: who tries one read a decoy file and is using
    what it found. Recorded, and banned for good. Returns how many new uses were found."""
    import glob
    conf = bait_conf()
    if not conf.get('PREFIX'):
        return 0
    token = BAIT_USER + conf['PREFIX']
    found = []
    for pattern, service in BAIT_LOGS:
        for path in glob.glob(pattern):
            code, out, _ = _run(['grep', '-aiF', '--', token, path], 60)
            found += [(service, line.strip()[:500], None) for line in (out or '').splitlines() if ' sudo' not in line]
    db = connect()
    db.execute('''CREATE TABLE IF NOT EXISTS bait_hits (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
        ip TEXT NOT NULL, service TEXT, site TEXT, user TEXT, line TEXT UNIQUE)''')
    try:
        found += [('the decoy SSH', 'decoy SSH attempt %d: %s' % (r[0], r[2]), r[1])
                  for r in db.execute('SELECT id, ip, user FROM decoy WHERE user LIKE ?', (token + '%',))]
    except sqlite3.OperationalError:
        pass
    if not found:
        _kit_bans_keep(db, BAIT_REASON, _ours(trusted() if nets is None else nets))
        return 0
    ours = _ours(trusted() if nets is None else nets)
    sites = {_bait_names(conf, d)[0]: d for d, _, _ in _web_sites()}
    now, new = int(time.time()), 0
    for service, line, ip in found:
        if db.execute('SELECT 1 FROM bait_hits WHERE line = ?', (line,)).fetchone():
            continue
        if ip is None:
            ip = next((c for c in BAIT_IP.findall(line) if _bannable(c)), None)
        if ip is None or ours(ip):
            continue
        m = re.search(re.escape(token) + r'[0-9a-f]{3}', line, re.I)
        user = m.group(0).lower() if m else token
        with db:
            db.execute('INSERT OR IGNORE INTO bait_hits (ts, ip, service, site, user, line) VALUES (?,?,?,?,?,?)',
                       (now, ip, service, sites.get(user, ''), user, line))
        new += 1
        if conf.get('ON') == 'yes':
            _kit_ban(db, ip, BAIT_REASON, now)
    with db:
        db.execute('DELETE FROM bait_hits WHERE ts < ?', (now - KEEP_DAYS * 86400,))
    _kit_bans_keep(db, BAIT_REASON, ours)
    return new


def bait_patterns(days=7):
    """The bait handed out and the bait used in the last DAYS days."""
    since = int(time.time()) - int(days) * 86400
    db = connect()
    try:
        reads = db.execute('SELECT ip, host, ts FROM web_decoy WHERE status = 200 AND ts >= ?', (since,)).fetchall()
    except sqlite3.OperationalError:
        reads = []
    try:
        uses = db.execute('SELECT ts, ip, service, site, user FROM bait_hits WHERE ts >= ? ORDER BY ts DESC', (since,)).fetchall()
    except sqlite3.OperationalError:
        uses = []
    rows = []
    for ts, ip, service, site, user in uses:
        cn, net = where(ip)
        try:  # who took that site's file before it was used (looked for in all of the history)
            readers = [r[0] for r in db.execute('SELECT DISTINCT ip FROM web_decoy WHERE status = 200 AND host = ? AND ts <= ?'
                                                ' ORDER BY ts DESC LIMIT 5', (site, ts))] if site else []
        except sqlite3.OperationalError:
            readers = []
        rows.append({'IP': ip, 'COUNTRY': cn, 'NETWORK': net, 'SERVICE': service, 'SITE': site, 'USER': user,
                     'TIME': time.strftime('%Y-%m-%d %H:%M', time.localtime(ts)), 'READERS': readers})
    conf = bait_conf()
    return {'ON': 'yes' if conf.get('ON') == 'yes' else 'no', 'READS': len(reads), 'READERS': len({r[0] for r in reads}),
            'SITES': dict(collections.Counter(r[1] for r in reads if r[1]).most_common(12)),
            'USES': len(uses), 'USERS': len({r[1] for r in uses}), 'USED': rows[:30]}


# ------------------------------------------------------------------ tripwire ports
#
# Ports this server offers to nobody outside (Telnet, remote desktop, databases, ...). With the
# tripwire on (v-change-sys-tripwire), the firewall sends connections for them to
# hestia-tripwire.service (hcp_tripwire.py), which serves nothing and notes who connected, to
# which port and with what. The 5-minute run takes the notes into the history, bans the addresses
# for good and puts the firewall rules right. A port that is really offered (the firewall lets it
# in, or it is passed on to a container) is never a tripwire; our own and private addresses are
# never sent there.

TRIP_CONF = os.path.join(HESTIA, 'conf', 'tripwire.conf')
TRIP_STATE = '/var/lib/hestia-tripwire'
TRIP_UNIT = '/etc/systemd/system/hestia-tripwire.service'
TRIP_SERVICE = 'hestia-tripwire.service'
TRIP_CHAIN = 'HCP_TRIPWIRE'
TRIP_REASON = 'hestia/tripwire-port'
TRIP_PORTS = '23,445,1433,2323,2375,3306,3389,5432,5555,5900,6379,9200,11211,27017'
TRIP_NAMES = {23: 'Telnet', 2323: 'Telnet', 445: 'Windows file sharing', 1433: 'SQL Server', 2375: 'Docker', 3306: 'MySQL',
              3389: 'Remote Desktop', 5432: 'PostgreSQL', 5555: 'Android debug', 5900: 'VNC', 6379: 'Redis',
              9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB', 139: 'Windows file sharing', 5060: 'SIP phones',
              8291: 'MikroTik', 7547: 'Router management', 1521: 'Oracle', 5984: 'CouchDB', 9000: 'Portainer / PHP'}
TRIP_PRIVATE = ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10')
TRIP_UNIT_TEXT = '''# HestiaCP kit (v-change-sys-tripwire): the tripwire ports. Serves nothing and notes who
# connects; an unprivileged throw-away user with nothing but its own state folder.
[Unit]
Description=HestiaCP tripwire ports (notes who connects to ports nobody is offered)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_tripwire.py %d /var/lib/hestia-tripwire
DynamicUser=yes
StateDirectory=hestia-tripwire
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
CapabilityBoundingSet=
SystemCallFilter=@system-service
MemoryMax=128M
TasksMax=64
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
'''


def trip_conf():
    try:
        with open(TRIP_CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        return {}


def _trip_ports(text):
    return sorted({int(p) for p in re.split(r'[,\s]+', text or '') if p.isdigit() and 1 <= int(p) <= 65535})


def _trip_offered(own):
    """The TCP ports this server really offers: let in by the firewall, or passed on (a container)."""
    offered = set()

    def take(spec):
        for part in spec.split(','):
            a, _, b = part.partition(':')
            if a.isdigit() and (b or a).isdigit() and int(b or a) - int(a) < 20000:
                offered.update(range(int(a), int(b or a) + 1))
    for table in ('filter', 'nat'):
        code, out, _ = _iptables('-t', table, '-S')
        for line in out.splitlines() if code == 0 else ():
            if 'hestia tripwire' in line or TRIP_CHAIN in line or ' -i lo ' in line or '-p udp' in line:
                continue
            if not (line.startswith('-A INPUT') and line.endswith('-j ACCEPT') or '-j DNAT' in line or '-j REDIRECT' in line):
                continue
            for spec in re.findall(r'--dports? (\S+)', line):
                take(spec)
    offered.discard(own)
    return offered


def trip_rules(conf, nets=None):
    """The firewall rules of the tripwire, put right (they are lost when the firewall is built
    again). conf None: all of it taken away. Returns the ports that are tripwires now."""
    port = int((conf or trip_conf()).get('PORT') or 2223)
    accept = ['-p', 'tcp', '--dport', str(port), '-m', 'comment', '--comment', 'hestia tripwire', '-j', 'ACCEPT']
    jump = ['-p', 'tcp', '-m', 'conntrack', '--ctstate', 'NEW', '-j', TRIP_CHAIN]
    has_accept = _iptables('-C', 'INPUT', *accept)[0] == 0
    has_jump = _iptables('-t', 'nat', '-C', 'PREROUTING', *jump)[0] == 0
    if conf is None or conf.get('ON') != 'yes':
        if has_jump:
            _iptables('-t', 'nat', '-D', 'PREROUTING', *jump)
        if _iptables('-t', 'nat', '-S', TRIP_CHAIN)[0] == 0:
            _iptables('-t', 'nat', '-F', TRIP_CHAIN)
            _iptables('-t', 'nat', '-X', TRIP_CHAIN)
        if has_accept:
            _iptables('-D', 'INPUT', *accept)
        return []
    ports = [p for p in _trip_ports(conf.get('PORTS')) if p not in _trip_offered(port) and p != port]
    _trusted_set(trusted() if nets is None else nets)
    want = ['-A %s -m set --match-set %s src -j RETURN' % (TRIP_CHAIN, TRUSTED_SET)]
    want += ['-A %s -s %s -j RETURN' % (TRIP_CHAIN, n) for n in TRIP_PRIVATE]
    groups = [ports[i:i + 15] for i in range(0, len(ports), 15)]
    want += ['-A %s -p tcp -m multiport --dports %s -j REDIRECT --to-ports %d' % (TRIP_CHAIN, ','.join(map(str, g)), port)
             for g in groups]
    code, out, _ = _iptables('-t', 'nat', '-S', TRIP_CHAIN)
    if code != 0:
        _iptables('-t', 'nat', '-N', TRIP_CHAIN)
        out = ''
    if [l for l in out.splitlines() if l.startswith('-A ')] != want:
        _iptables('-t', 'nat', '-F', TRIP_CHAIN)
        for line in want:
            _iptables('-t', 'nat', *line.split())
    if not has_accept:  # (after CrowdSec's own rules: an address banned already is not noted again)
        _iptables('-A', 'INPUT', *accept)
    if not has_jump:
        _iptables('-t', 'nat', '-A', 'PREROUTING', *jump)
    return ports


def trip_change(state, ports=None, ban=None, port=None):
    """Turn the tripwire ports on or off (v-change-sys-tripwire)."""
    old = trip_conf()
    if state not in ('on', 'off'):
        raise Fail(E_ARGS, 'STATE is on or off')
    conf = {'ON': 'yes' if state == 'on' else 'no', 'PORTS': ports or old.get('PORTS') or TRIP_PORTS,
            'BAN': ban or old.get('BAN') or 'yes', 'PORT': str(port or old.get('PORT') or '2223')}
    if not re.fullmatch(r'\d+(,\d+)*', conf['PORTS']) or not _trip_ports(conf['PORTS']) or len(_trip_ports(conf['PORTS'])) > 60:
        raise Fail(E_INVALID, 'PORTS is a list like 23,3389,6379 (60 at most)')
    if conf['BAN'] not in ('yes', 'no'):
        raise Fail(E_INVALID, 'BAN is yes or no')
    if not conf['PORT'].isdigit() or not 1024 <= int(conf['PORT']) <= 65535:
        raise Fail(E_INVALID, 'PORT is a number from 1024 to 65535')
    if state == 'off':
        trip_rules(None)
        _run(['systemctl', 'disable', '--now', TRIP_SERVICE])
        if os.path.exists(TRIP_UNIT):
            os.remove(TRIP_UNIT)
            _run(['systemctl', 'daemon-reload'])
    else:
        if old.get('PORT') and old['PORT'] != conf['PORT']:
            trip_rules(None)
        unit = TRIP_UNIT_TEXT % int(conf['PORT'])
        try:
            same = open(TRIP_UNIT, encoding='utf-8').read() == unit
        except OSError:
            same = False
        if not same:
            with open(TRIP_UNIT, 'w', encoding='utf-8') as f:
                f.write(unit)
            _run(['systemctl', 'daemon-reload'])
        _run(['systemctl', 'enable', TRIP_SERVICE])
        code, _, err = _run(['systemctl', 'start' if same else 'restart', TRIP_SERVICE])
        if code != 0:
            raise Fail(E_CONNECT, 'the tripwire service did not start: %s' % (err or '').strip()[-200:])
    with open(TRIP_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
    os.replace(TRIP_CONF + '.new', TRIP_CONF)
    return trip_rules(conf) if state == 'on' else []


def trip_run(nets=None):
    """The 5-minute run for the tripwire: its notes into the history, the addresses banned, the
    firewall rules put right. Returns (connections, banned)."""
    conf = trip_conf()
    if conf.get('ON') != 'yes':
        return 0, 0
    nets = trusted() if nets is None else nets
    trip_rules(conf, nets)
    ours = _ours(nets)
    db = connect()
    db.execute('''CREATE TABLE IF NOT EXISTS tripwire (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
        ip TEXT NOT NULL, port INTEGER, data TEXT)''')
    db.execute('CREATE INDEX IF NOT EXISTS tripwire_ts ON tripwire (ts)')
    log, taking = os.path.join(TRIP_STATE, 'hits.log'), os.path.join(TRIP_STATE, 'hits.taking')
    rows = []
    try:
        if not os.path.exists(taking) and os.path.exists(log):
            os.rename(log, taking)  # the service starts a new file with its next line
        if os.path.exists(taking):
            with open(taking, encoding='utf-8', errors='replace') as f:
                for line in f:
                    try:
                        a = json.loads(line)
                        ip = str(a['ip'])
                        if _bannable(ip) and not ours(ip):
                            rows.append((int(a['ts']), ip, int(a.get('port') or 0), str(a.get('data', ''))[:160]))
                    except (ValueError, KeyError, TypeError):
                        continue
    except OSError:
        pass
    now = int(time.time())
    with db:
        db.executemany('INSERT INTO tripwire (ts, ip, port, data) VALUES (?,?,?,?)', rows)
        db.execute('DELETE FROM tripwire WHERE ts < ?', (now - KEEP_DAYS * 86400,))
    if os.path.exists(taking):
        os.remove(taking)
    banned = 0
    if conf.get('BAN', 'yes') == 'yes':
        for ip in list(dict.fromkeys(r[1] for r in rows))[:2000]:
            banned += 1 if _kit_ban(db, ip, TRIP_REASON, now) else 0
        _kit_bans_keep(db, TRIP_REASON, ours)
    return len(rows), banned


def trip_patterns(days=7):
    """Who came to the tripwire ports in the last DAYS days."""
    conf = trip_conf()
    try:
        rows = connect().execute('SELECT ip, port, data FROM tripwire WHERE ts >= ?',
                                 (int(time.time()) - int(days) * 86400,)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    by_ip = collections.defaultdict(list)
    for r in rows:
        by_ip[r[0]].append(r)
    name = lambda p: '%d %s' % (p, TRIP_NAMES[p]) if p in TRIP_NAMES else str(p)

    def address(ip):
        cn, net = where(ip)
        rs = by_ip[ip]
        return {'IP': ip, 'COUNTRY': cn, 'NETWORK': net, 'HITS': len(rs),
                'PORTS': [name(k) for k, _ in collections.Counter(r[1] for r in rs).most_common(5)]}
    on = conf.get('ON') == 'yes'
    watched = [p for p in _trip_ports(conf.get('PORTS')) if p not in _trip_offered(int(conf.get('PORT') or 2223))] if on else []
    return {'ON': 'yes' if on else 'no', 'BAN': conf.get('BAN', ''), 'WATCHED': [name(p) for p in watched],
            'LEFT_OUT': [name(p) for p in _trip_ports(conf.get('PORTS')) if p not in watched] if on else [],
            'HITS': len(rows), 'ADDRESSES': len(by_ip),
            'PORTS': dict(collections.Counter(name(r[1]) for r in rows).most_common(20)),
            'SENT': dict(collections.Counter(r[2] for r in rows if r[2]).most_common(15)),
            'TOP': [address(ip) for ip in sorted(by_ip, key=lambda i: -len(by_ip[i]))[:15]]}


# ------------------------------------------------------------------ the decoy panel login
#
# hcp_fakepanel.py (hestia-panel-decoy.service) shows a login page like the panel's on the port
# attackers expect the panel on (8083, where Hestia puts it; the real one was moved) and logs
# nobody in. Turned on with v-change-sys-panel-decoy. The 5-minute run (panel_run) takes the
# usernames and passwords typed there into the history and bans the addresses. A password that is
# really the one of that user (somebody of ours at the wrong door) is not kept and not banned for.

PANEL_CONF = os.path.join(HESTIA, 'conf', 'panel-decoy.conf')
PANEL_STATE = '/var/lib/hestia-panel-decoy'
PANEL_UNIT = '/etc/systemd/system/hestia-panel-decoy.service'
PANEL_SERVICE = 'hestia-panel-decoy.service'
PANEL_REASON = 'hestia/panel-decoy'
PANEL_STATIC = {'logo.svg': 'web/images/logo.svg', 'favicon.png': 'web/images/favicon.png',
                'default.min.css': 'web/css/themes/default.min.css'}
PANEL_UNIT_TEXT = '''# HestiaCP kit (v-change-sys-panel-decoy): a decoy panel login. It logs nobody in and records
# what attackers try; an unprivileged throw-away user with nothing but its own state folder.
[Unit]
Description=HestiaCP decoy panel login (records attackers, logs nobody in)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_fakepanel.py %d /var/lib/hestia-panel-decoy
DynamicUser=yes
StateDirectory=hestia-panel-decoy
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
CapabilityBoundingSet=
SystemCallFilter=@system-service
MemoryMax=256M
TasksMax=128

[Install]
WantedBy=multi-user.target
'''


def panel_conf():
    try:
        with open(PANEL_CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        return {}


def _panel_real_port():
    try:
        with open(os.path.join(HESTIA, 'nginx', 'conf', 'nginx.conf'), encoding='utf-8', errors='replace') as f:
            m = re.search(r'^\s*listen\s+(?:[\d.]+:)?(\d+)', f.read(), re.M)
            return int(m.group(1)) if m else 0
    except OSError:
        return 0


PANEL_COMMENT = 'Panel decoy'


def _open_rules(port):
    """Hestia's firewall rules that let anyone reach this TCP port: (id, comment)."""
    code, out, _ = _run([os.path.join(HESTIA, 'bin', 'v-list-firewall'), 'json'])
    try:
        rules = json.loads(out) if code == 0 else {}
    except ValueError:
        rules = {}
    return [(rid, r.get('COMMENT', '')) for rid, r in rules.items()
            if r.get('ACTION') == 'ACCEPT' and r.get('PROTOCOL') == 'TCP' and r.get('PORT') == str(port)
            and r.get('IP') == '0.0.0.0/0' and r.get('SUSPENDED') != 'yes']


def panel_rules(conf):
    """The rule in Hestia's firewall that lets the decoy panel be reached (listed on the panel's
    Firewall page, kept when the firewall is built again). A rule already open on that port is used
    as it is; on off only the rule made here is taken away. conf None or off: taken away."""
    old = panel_conf()
    for port in {old.get('PORT'), (conf or {}).get('PORT')}:
        if not (port or '').isdigit():
            continue
        # the rule of earlier versions, made outside Hestia's firewall
        raw = ['-p', 'tcp', '--dport', port, '-m', 'comment', '--comment', 'hestia panel decoy', '-j', 'ACCEPT']
        while _iptables('-C', 'INPUT', *raw)[0] == 0:
            _iptables('-D', 'INPUT', *raw)
        want = conf is not None and conf.get('ON') == 'yes' and conf.get('PORT') == port
        rules = _open_rules(port)
        if want and not rules:
            code, out, err = _run([os.path.join(HESTIA, 'bin', 'v-add-firewall-rule'), 'ACCEPT', '0.0.0.0/0', port, 'TCP', PANEL_COMMENT])
            if code != 0:
                raise Fail(E_CONNECT, 'the firewall port could not be opened: %s' % (out + err).strip()[:200])
        elif not want:
            for rid, comment in rules:
                if comment == PANEL_COMMENT:
                    _run([os.path.join(HESTIA, 'bin', 'v-delete-firewall-rule'), rid])


def panel_change(state, port=None, ban=None):
    """Turn the decoy panel login on or off (v-change-sys-panel-decoy)."""
    old = panel_conf()
    if state not in ('on', 'off'):
        raise Fail(E_ARGS, 'STATE is on or off')
    conf = {'ON': 'yes' if state == 'on' else 'no', 'PORT': str(port or old.get('PORT') or '8083'),
            'BAN': ban or old.get('BAN') or 'yes'}
    if not conf['PORT'].isdigit() or not 1024 <= int(conf['PORT']) <= 65535:
        raise Fail(E_INVALID, 'PORT is a number from 1024 to 65535')
    if conf['BAN'] not in ('yes', 'no'):
        raise Fail(E_INVALID, 'BAN is yes or no')
    if state == 'off':
        panel_rules(None)
        _run(['systemctl', 'disable', '--now', PANEL_SERVICE])
        if os.path.exists(PANEL_UNIT):
            os.remove(PANEL_UNIT)
            _run(['systemctl', 'daemon-reload'])
    else:
        if int(conf['PORT']) == _panel_real_port():
            raise Fail(E_INVALID, 'port %s is where the real panel is: the decoy goes on the port the panel was moved '
                                  'away from (v-change-sys-port)' % conf['PORT'])
        unit = PANEL_UNIT_TEXT % int(conf['PORT'])
        try:
            same = open(PANEL_UNIT, encoding='utf-8').read() == unit
        except OSError:
            same = False
        running = _run(['systemctl', 'is-active', '--quiet', PANEL_SERVICE])[0] == 0
        if not (same and running):
            code, out, _ = _run(['ss', '-ltnH'])
            if not running or not same:
                taken = re.search(r':%s\s' % conf['PORT'], out or '') and not (running and old.get('PORT') == conf['PORT'])
                if taken:
                    raise Fail(E_INVALID, 'port %s is in use by something else on this server' % conf['PORT'])
            with open(PANEL_UNIT, 'w', encoding='utf-8') as f:
                f.write(unit)
            _run(['systemctl', 'daemon-reload'])
        _run(['systemctl', 'enable', PANEL_SERVICE])
        code, _, err = _run(['systemctl', 'start' if same else 'restart', PANEL_SERVICE])
        if code != 0:
            raise Fail(E_CONNECT, 'the decoy panel did not start: %s' % (err or '').strip()[-200:])
        # the look of the real login page (its logo and style: nothing secret)
        import shutil
        static = os.path.join(PANEL_STATE, 'static')
        for _ in range(20):
            if os.path.isdir(PANEL_STATE):
                break
            time.sleep(0.25)
        try:
            os.makedirs(static, mode=0o755, exist_ok=True)
            for name, source in PANEL_STATIC.items():
                if os.path.exists(os.path.join(HESTIA, source)):
                    shutil.copyfile(os.path.join(HESTIA, source), os.path.join(static, name))
                    os.chmod(os.path.join(static, name), 0o644)
        except OSError:
            pass
    panel_rules(conf)
    with open(PANEL_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
    os.replace(PANEL_CONF + '.new', PANEL_CONF)


def _real_password(user, password):
    """Is this really the password of this user of the server? (Somebody of ours at the wrong door.)"""
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}', user or '') or not password or '\n' in password:
        return False
    try:
        with open('/etc/shadow', encoding='utf-8', errors='replace') as f:
            stored = next((l.split(':')[1] for l in f if l.split(':')[0] == user), '')
    except (OSError, IndexError):
        return False
    if not stored.startswith('$'):
        return False
    try:
        out = subprocess.run(['perl', '-e', 'chomp($p=<STDIN>); chomp($h=<STDIN>); print((crypt($p,$h) eq $h) ? "1" : "0")'],
                             input='%s\n%s\n' % (password, stored), text=True, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.stdout.strip() == '1'


def panel_run(nets=None):
    """The 5-minute run for the decoy panel: what was typed into the history, the addresses banned,
    the firewall rule put right. Returns (attempts, banned)."""
    conf = panel_conf()
    if conf.get('ON') != 'yes':
        return 0, 0
    try:
        panel_rules(conf)
    except Fail:  # the firewall refused this time: what was typed is still recorded, tried again next run
        pass
    ours = _ours(trusted() if nets is None else nets)
    db = connect()
    db.execute('''CREATE TABLE IF NOT EXISTS panel_decoy (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
        ip TEXT NOT NULL, user TEXT, password TEXT, agent TEXT, path TEXT, real INTEGER DEFAULT 0)''')
    db.execute('CREATE INDEX IF NOT EXISTS panel_decoy_ts ON panel_decoy (ts)')
    log, taking = os.path.join(PANEL_STATE, 'attempts.log'), os.path.join(PANEL_STATE, 'attempts.taking')
    rows, hostile, spared = [], [], set()
    try:
        if not os.path.exists(taking) and os.path.exists(log):
            os.rename(log, taking)  # the decoy starts a new file with its next line
        if os.path.exists(taking):
            with open(taking, encoding='utf-8', errors='replace') as f:
                for line in f:
                    try:
                        a = json.loads(line)
                        ip, user, password = str(a['ip']), str(a.get('user', ''))[:64], str(a.get('password', ''))[:128]
                    except (ValueError, KeyError, TypeError):
                        continue
                    if not _bannable(ip) or ours(ip):
                        continue  # one of ours at the wrong door: nothing of it is kept
                    real = 1 if password and _real_password(user, password) else 0
                    if real:
                        password = ''  # a real password is never written down
                        spared.add(ip)
                    elif password:
                        hostile.append(ip)
                    rows.append((int(a.get('ts') or time.time()), ip, user, password, str(a.get('agent', ''))[:160],
                                 str(a.get('path', ''))[:160], real))
    except OSError:
        pass
    now = int(time.time())
    with db:
        db.executemany('INSERT INTO panel_decoy (ts, ip, user, password, agent, path, real) VALUES (?,?,?,?,?,?,?)', rows)
        db.execute('DELETE FROM panel_decoy WHERE ts < ?', (now - KEEP_DAYS * 86400,))
    if os.path.exists(taking):
        os.remove(taking)
    banned = 0
    if conf.get('BAN', 'yes') == 'yes':
        for ip in dict.fromkeys(hostile):
            if ip not in spared:
                banned += 1 if _kit_ban(db, ip, PANEL_REASON, now) else 0
        _kit_bans_keep(db, PANEL_REASON, ours)
    return len(rows), banned


def panel_patterns(days=7):
    """What was typed at the decoy panel login in the last DAYS days."""
    conf = panel_conf()
    try:
        rows = connect().execute('SELECT ts, ip, user, password, agent, path, real FROM panel_decoy WHERE ts >= ?',
                                 (int(time.time()) - int(days) * 86400,)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    top = lambda values, n: dict(collections.Counter(v for v in values if v).most_common(n))
    tried = [r for r in rows if r[3]]
    names = local_names()
    targeted = collections.Counter((r[2], r[3]) for r in tried
                                   if any(n in r[3].lower() for n in names if len(n) >= 4))
    real = []
    for ts, ip, user, _, _, _, _ in [r for r in rows if r[6]][-10:]:
        cn, net = where(ip)
        real.append({'USER': user, 'IP': ip, 'COUNTRY': cn, 'NETWORK': net, 'TIME': time.strftime('%Y-%m-%d %H:%M', time.localtime(ts))})
    return {'ON': 'yes' if conf.get('ON') == 'yes' else 'no', 'PORT': conf.get('PORT', ''), 'BAN': conf.get('BAN', ''),
            'ATTEMPTS': len(tried), 'ADDRESSES': len({r[1] for r in rows}),
            'USERNAMES': top((r[2] for r in rows), 25), 'PASSWORDS': top((r[3] for r in tried), 40),
            'PATHS': top((r[5].split('?')[0] for r in rows), 15), 'AGENTS': top((r[4] for r in rows), 8),
            'TARGETED': [{'USER': u, 'PASSWORD': p, 'TIMES': n} for (u, p), n in targeted.most_common(20)], 'REAL': real}


# ------------------------------------------------------------------ mail traps
#
# Two traps in the mail logs, with nothing new listening (v-change-sys-mail-traps):
#   - trap logins: a login attempt for a mailbox that does not exist and whose name nobody would
#     have (test@, guest@, backup@ ... of a mail domain of this server). Password guessers work
#     through such names; a customer never does. Banned on the first try.
#   - trap addresses: addresses nobody was ever given. One per domain to hide in a web page
#     (v-list-mail-traps), plus the made-up logins of the bait files. Mail for one of them comes
#     from somebody who harvested it: the sending server is noted, and banned unless it belongs
#     to one of the big mail providers (whose servers also carry everybody else's mail).

MAIL_CONF = os.path.join(HESTIA, 'conf', 'mail-traps.conf')
MAIL_REASON = 'hestia/mail-trap'
MAIL_NAMES = ('test testing tester test1 test123 user guest demo temp tmp root backup scanner scan fax oracle mysql '
              'postgres ftp www web null abc 123 qwerty support info admin contact')
MAIL_TRAP_USER = 'frontdesk.'
MAIL_LOGS = ('/var/log/dovecot.log', '/var/log/dovecot.log.1', '/var/log/exim4/mainlog', '/var/log/exim4/mainlog.1')
MAIL_TRUST_DAYS = 90
MAIL_LIFT_MAX = 2            # tries at a trap mailbox that was created later: this few, and the ban is lifted
# networks whose mail servers carry everybody's mail: never banned for what one of their users sent
MAIL_BIG = re.compile(r'google|microsoft|amazon|yahoo|oath|apple|proton|mailgun|sendgrid|twilio|mailchimp|rocket science|'
                      r'sparkpost|message systems|zoho|fastmail|gmx|1&1|ionos|mimecast|proofpoint|barracuda|cloudflare|'
                      r'salesforce|exacttarget|mailjet|sendinblue|brevo|postmark|wildbit|rackspace|godaddy|namecheap', re.I)
MAIL_LOGIN_OK = re.compile(r'Login: user=<[^>]*>.*?rip=([0-9a-fA-F.:]+)|\[([0-9a-fA-F.:]+)\](?::\d+)? .*A=dovecot_\w+:')
MAIL_LOGIN_BAD = re.compile(r'auth failed.*?user=<([^>]+)>.*?rip=([0-9a-fA-F.:]+)|'
                            r'authenticator failed .*\[([0-9a-fA-F.:]+)\](?::\d+)?: .*set_id=([^)\s]+)\)')
MAIL_REJECTED = re.compile(r'\[([0-9a-fA-F.:]+)\](?::\d+)? .*?(?:F=<([^>]*)> )?.*?rejected RCPT <([^>]+)>')


def mail_conf():
    try:
        with open(MAIL_CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='?([^'\n]*)'?$", f.read(), re.M))
    except OSError:
        return {}


def _mail_boxes():
    """{mail domain: the names taken there (mailboxes and their aliases)}"""
    import glob
    boxes = {}
    for path in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'mail', '*.conf')):
        names = set()
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                for line in f:
                    row = dict(re.findall(r"(\w+)='([^']*)'", line))
                    names.update(n.lower() for n in [row.get('ACCOUNT', '')] + row.get('ALIAS', '').split(',') if n)
        except OSError:
            continue
        boxes[os.path.basename(path)[:-5].lower()] = names
    return boxes


def _trap_secrets():
    """The made-up names need the bait's secret: made here when the bait was never turned on."""
    conf = bait_conf()
    if not (conf.get('PREFIX') and conf.get('SECRET')):
        import secrets
        conf = {'ON': conf.get('ON') or 'no',
                'PREFIX': ''.join(secrets.choice('abcdefghjkmnpqrstuvwxyz23456789') for _ in range(5)),
                'SECRET': secrets.token_hex(24)}
        with open(BAIT_CONF + '.new', 'w', encoding='utf-8') as f:
            f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
        os.chmod(BAIT_CONF + '.new', 0o600)
        os.replace(BAIT_CONF + '.new', BAIT_CONF)
    return conf


def mail_traps():
    """{mail domain: its trap address}: the address to hide in a page of that domain."""
    conf = bait_conf()
    if not (conf.get('PREFIX') and conf.get('SECRET')):
        return {}
    return {d: '%s%s@%s' % (MAIL_TRAP_USER, _bait_names(conf, d)[0][len(BAIT_USER):], d) for d in sorted(_mail_boxes())}


def mail_change(state, ban=None, names=None):
    """Turn the mail traps on or off (v-change-sys-mail-traps)."""
    old = mail_conf()
    if state not in ('on', 'off'):
        raise Fail(E_ARGS, 'STATE is on or off')
    conf = {'ON': 'yes' if state == 'on' else 'no', 'BAN': ban or old.get('BAN') or 'yes',
            'NAMES': ' '.join((old.get('NAMES') or MAIL_NAMES if names is None else names).lower().replace(',', ' ').split())}
    if conf['BAN'] not in ('yes', 'no'):
        raise Fail(E_INVALID, 'BAN is yes or no')
    for n in conf['NAMES'].split():
        if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', n):
            raise Fail(E_INVALID, 'NAMES: %s is not the name of a mailbox' % n)
    if state == 'on':
        _trap_secrets()
    with open(MAIL_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in conf.items()))
    os.replace(MAIL_CONF + '.new', MAIL_CONF)


def mail_run(nets=None):
    """The 5-minute run for the mail traps: the trap logins and the mail for trap addresses found
    in the mail logs, recorded, and their addresses banned. Returns (found, banned)."""
    conf = mail_conf()
    if conf.get('ON') != 'yes':
        return 0, 0
    ours = _ours(trusted() if nets is None else nets)
    names = set(conf.get('NAMES', '').split())
    boxes = _mail_boxes()
    bait = bait_conf()
    token = (BAIT_USER + bait['PREFIX']) if bait.get('PREFIX') else None
    traps = {a.split('@')[0] for a in mail_traps().values()}
    known_path = os.path.join(STATE, 'mail-known.json')
    try:
        with open(known_path, encoding='utf-8') as f:
            known = json.load(f)  # addresses a mailbox was really logged in to from: {ip: when}
    except (OSError, ValueError):
        known = {}
    now = int(time.time())
    found = []
    for path in MAIL_LOGS:
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                for line in f:
                    if 'Login: user=' in line or ' A=dovecot_' in line:
                        m = MAIL_LOGIN_OK.search(line)
                        if m:
                            known[m.group(1) or m.group(2)] = now
                    elif 'auth failed' in line or 'authenticator failed' in line:
                        m = MAIL_LOGIN_BAD.search(line)
                        if m:
                            address, ip = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), m.group(3))
                            local, _, domain = address.lower().partition('@')
                            if domain in boxes and local in names and local not in boxes[domain]:
                                found.append(('login', ip, address.lower(), '', line.strip()[:500]))
                    elif 'rejected RCPT' in line:
                        m = MAIL_REJECTED.search(line)
                        if m:
                            local = m.group(3).lower().partition('@')[0]
                            if local in traps or (token and local.startswith(token)):
                                found.append(('mail', m.group(1), m.group(3).lower(), (m.group(2) or '')[:120], line.strip()[:500]))
        except OSError:
            continue
    known = {ip: ts for ip, ts in known.items() if now - ts < MAIL_TRUST_DAYS * 86400}
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(known_path + '.new', 'w', encoding='utf-8') as f:
        json.dump(known, f)
    os.replace(known_path + '.new', known_path)
    db = connect()
    db.execute('''CREATE TABLE IF NOT EXISTS mail_traps (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
        ip TEXT NOT NULL, kind TEXT, address TEXT, sender TEXT, line TEXT UNIQUE)''')
    db.execute('CREATE INDEX IF NOT EXISTS mail_traps_ts ON mail_traps (ts)')
    new = banned = 0
    for kind, ip, address, sender, line in found:
        if not _bannable(ip) or ip in known or ours(ip):
            continue
        with db:
            done = db.execute('INSERT OR IGNORE INTO mail_traps (ts, ip, kind, address, sender, line) VALUES (?,?,?,?,?,?)',
                              (now, ip, kind, address, sender, line)).rowcount
        if not done:
            continue
        new += 1
        if conf.get('BAN', 'yes') == 'yes' and not MAIL_BIG.search(where(ip)[1] or ''):
            banned += 1 if _kit_ban(db, ip, MAIL_REASON, now) else 0
    # A trap mailbox that was created since is no trap any more, and whoever tried it only once or
    # twice was most likely its owner, a little early: that ban is lifted. Whoever kept guessing
    # stays banned.
    for (ip,) in db.execute('SELECT ip FROM kit_bans WHERE reason = ? AND state = 1', (MAIL_REASON,)).fetchall():
        tried = db.execute('SELECT kind, address FROM mail_traps WHERE ip = ?', (ip,)).fetchall()
        if not tried or len(tried) > MAIL_LIFT_MAX:
            continue
        if all(kind == 'login' and a.partition('@')[0] in boxes.get(a.partition('@')[2], ()) for kind, a in tried):
            if _run(['cscli', 'decisions', 'delete', '--ip', ip, '--scenario', MAIL_REASON], 30)[0] == 0:
                with db:
                    db.execute('UPDATE kit_bans SET state = 4 WHERE ip = ? AND reason = ?', (ip, MAIL_REASON))
    with db:
        db.execute('DELETE FROM mail_traps WHERE ts < ?', (now - KEEP_DAYS * 86400,))
    if conf.get('BAN', 'yes') == 'yes':
        _kit_bans_keep(db, MAIL_REASON, ours)
    return new, banned


def mail_patterns(days=7):
    """What the mail traps caught in the last DAYS days."""
    conf = mail_conf()
    try:
        rows = connect().execute('SELECT ip, kind, address, sender FROM mail_traps WHERE ts >= ?',
                                 (int(time.time()) - int(days) * 86400,)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    by_ip = collections.defaultdict(list)
    for r in rows:
        by_ip[r[0]].append(r)
    top = lambda values, n: dict(collections.Counter(v for v in values if v).most_common(n))

    def address(ip):
        cn, net = where(ip)
        rs = by_ip[ip]
        return {'IP': ip, 'COUNTRY': cn, 'NETWORK': net, 'HITS': len(rs), 'BIG': 'yes' if MAIL_BIG.search(net or '') else 'no',
                'KIND': 'mail' if any(r[1] == 'mail' for r in rs) else 'login',
                'ADDRESSES': [k for k, _ in collections.Counter(r[2] for r in rs).most_common(4)]}
    on = conf.get('ON') == 'yes'
    return {'ON': 'yes' if on else 'no', 'BAN': conf.get('BAN', ''), 'NAMES': conf.get('NAMES', '').split() if on else [],
            'TRAPS': mail_traps() if on else {},
            'LOGINS': len([r for r in rows if r[1] == 'login']), 'MAILS': len([r for r in rows if r[1] == 'mail']),
            'ADDRESSES': len(by_ip), 'TRIED': top((r[2] for r in rows if r[1] == 'login'), 25),
            'MAILED': top((r[2] for r in rows if r[1] == 'mail'), 15), 'SENDERS': top((r[3] for r in rows if r[1] == 'mail'), 15),
            'TOP': [address(ip) for ip in sorted(by_ip, key=lambda i: -len(by_ip[i]))[:15]]}


# ---- Very large blocklists ----
# A blocklist added with v-add-crowdsec-blocklist that holds more than BL_DIRECT_OVER addresses
# doesn't go through CrowdSec, which keeps every address as a ban of its own and whose firewall
# bouncer holds 131,072 per set: v-update-crowdsec-blocklists puts it straight into the firewall
# instead, as ipsets behind one chain. The addresses of ours (trusted()) are let through first.
# A copy of each such list is kept, so that its sets come back after a restart (bl_rules, run
# every 5 minutes by v-update-security-history).
BL_CONF = '/usr/local/hestia/data/crowdsec/blocklists.json'
BL_DIR = '/usr/local/hestia/data/crowdsec/lists'
BL_DIRECT_OVER = 50000
BL_CHAIN = 'HCP-BLOCKLISTS'
BL_TRUSTED = 'hcpbl-trusted-'


# Cloudflare's published ranges (cloudflare.com/ips), for when nginx's list of them isn't there
CLOUDFLARE_NETS = ('173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 '
                   '190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 '
                   '104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 '
                   '2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32')
CLOUDFLARE_INC = '/etc/nginx/conf.d/cloudflare.inc'


def cloudflare_nets():
    """Cloudflare's edge networks: from nginx's real-IP list (set_real_ip_from), else the built-in copy."""
    found = []
    try:
        with open(CLOUDFLARE_INC, encoding='utf-8') as f:
            found = [m.group(1) for m in re.finditer(r'^\s*set_real_ip_from\s+([0-9A-Fa-f:./]+)\s*;', f.read(), re.M)]
    except OSError:
        pass
    nets = [n for n in map(_network, found or CLOUDFLARE_NETS.split()) if n is not None]
    # a list that gives a single address or a private range is not Cloudflare's: keep the copy
    if len(nets) < 10 or any(n.is_private for n in nets):
        nets = [n for n in map(_network, CLOUDFLARE_NETS.split()) if n is not None]
    return nets


def bl_sets(name):
    """The ipsets of a list: {(4 or 6, 'ip' or 'net'): set name} (names fit ipset's 31 characters)."""
    import hashlib
    h = hashlib.sha1(name.encode()).hexdigest()[:8]
    return {(v, k): 'hcpbl-%s-%d%s' % (h, v, k[0]) for v in (4, 6) for k in ('ip', 'net')}


def _ipsets():
    code, out, _ = _run(['ipset', 'list', '-n'])
    return set(out.split()) if code == 0 else set()


def _bl_fill(set_name, kind, family, values):
    """Fills a set anew in one go: a new set is built beside it and swapped in."""
    import tempfile
    size = max(1024, len(values) + len(values) // 4)
    hashsize = 1024
    while hashsize * 8 < size:
        hashsize *= 2
    new = set_name + '-n'
    _run(['ipset', 'destroy', new])
    with tempfile.NamedTemporaryFile('w', suffix='.ipset', delete=False) as f:
        f.write('create %s hash:%s family %s hashsize %d maxelem %d\n' % (new, kind, family, hashsize, size))
        for v in values:
            f.write('add %s %s\n' % (new, v))
    try:
        code, _, err = _run(['ipset', 'restore', '-exist', '-file', f.name], 1800)
    finally:
        os.unlink(f.name)
    if code != 0:
        _run(['ipset', 'destroy', new])
        raise Fail(E_CONNECT, 'the firewall did not take the list: %s' % (err.strip().splitlines() or [''])[-1][:200])
    if set_name not in _ipsets():
        _run(['ipset', 'create', set_name, 'hash:' + kind, 'family', family])
    _run(['ipset', 'swap', new, set_name])
    _run(['ipset', 'destroy', new])


def bl_load(name, entries):
    """Puts a list's addresses and ranges in its sets, and keeps a copy for bl_rules."""
    groups = {k: [] for k in bl_sets(name)}
    for e in entries:
        groups[(6 if ':' in e else 4, 'net' if '/' in e else 'ip')].append(e)
    for key, set_name in bl_sets(name).items():
        _bl_fill(set_name, key[1], 'inet6' if key[0] == 6 else 'inet', groups[key])
    os.makedirs(BL_DIR, mode=0o700, exist_ok=True)
    tmp = os.path.join(BL_DIR, '.%s.addrs' % name)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        for e in entries:
            f.write(e + '\n')
    os.replace(tmp, os.path.join(BL_DIR, name + '.addrs'))


def bl_forget(name):
    """The copy kept of a list that no longer goes straight into the firewall (its sets go in bl_rules)."""
    try:
        os.unlink(os.path.join(BL_DIR, name + '.addrs'))
    except OSError:
        pass


def bl_direct():
    """The names of the lists that go straight into the firewall."""
    try:
        with open(BL_CONF, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    return sorted(n for n, e in (data if isinstance(data, dict) else {}).items()
                  if isinstance(e, dict) and e.get('MODE') == 'firewall')


def bl_ours(nets=None):
    """trusted(), as the blocklists pass over it: a device that checks in through a VPN or a hosting
    network doesn't open that network's address, which it shares with strangers."""
    nets = trusted() if nets is None else nets
    try:
        import hcp_footprint
        shared = [n for n in device_addresses() if n in nets and hcp_footprint.ip_layer(str(n.network_address)).get('hosting')]
    except Exception:  # noqa: BLE001 - not known: trusted as before
        shared = []
    if not shared:
        return nets
    without = trusted(devices=False)          # one of them may be ours for another reason too
    return [n for n in nets if n not in shared or n in without]


def crowdsec_wide():
    """[(network or address, origin)] of every ban standing in CrowdSec, the community list's too.
    Read from its database; [] when it can't be."""
    path = _crowdsec_db()
    if not path:
        return []
    now = time.time()
    exact, tens = (time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(t)) for t in (now, now - now % 600))
    try:
        db = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=5)
        try:
            # (the community's end in tens of minutes: nginx isn't reloaded for each)
            return db.execute("SELECT DISTINCT value, origin FROM decisions WHERE type = 'ban' AND simulated = 0 AND "
                              "((origin IN ('CAPI', 'lists') AND until > ?) OR until > ?) "
                              "ORDER BY value, origin", (tens, exact)).fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return []


def own_bans():
    """The addresses and networks this server banned itself (its traps, CrowdSec's own look at the
    logs, an administrator), standing now. None when that can't be told."""
    path = _crowdsec_db()
    if not path:
        return None
    try:
        db = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=5)
        try:
            return {r[0] for r in db.execute("SELECT DISTINCT value FROM decisions WHERE type = 'ban' AND simulated = 0 AND "
                                             "until > strftime('%Y-%m-%d %H:%M:%S', 'now') AND origin NOT IN ('CAPI', 'lists', 'cscli-import')")}
        finally:
            db.close()
    except sqlite3.Error:
        return None


# ---- one chance for addresses on a blocklist (hcp_blocknotice, v-change-sys-blocklist-chance) ----
CHANCE_REASON = 'hestia/last-chance'
CHANCE_HITS = '/var/log/nginx/hestia-chance.hits'     # (not *.log: neither logrotate nor CrowdSec take it)


def chance_run(ours=None):
    """Bans for good who used up the one chance: a listed address that asked a website for something
    only attackers want (nginx wrote it down and turned it away). Run at once on such a request
    (hestia-block-notice-chance.path) and every 5 minutes. Returns how many were banned."""
    import fcntl
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(os.path.join(STATE, 'chance.lock'), 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pos_path = os.path.join(STATE, 'chance.pos')
        try:
            with open(pos_path, encoding='utf-8') as f:
                inode, offset = (int(x) for x in f.read().split())
        except (OSError, ValueError):
            inode, offset = 0, 0
        try:
            with open(CHANCE_HITS, 'rb') as f:
                st = os.fstat(f.fileno())
                if st.st_ino != inode or st.st_size < offset:
                    offset = 0
                f.seek(offset)
                data = f.read(8 * 1024 * 1024)
            data = data[:data.rfind(b'\n') + 1]
            offset += len(data)
        except OSError:
            data, st = b'', None
        seen = dict.fromkeys(p[1] for p in (l.split('\t') for l in data.decode('utf-8', 'replace').splitlines()) if len(p) == 7)
        banned = 0
        db = connect()
        try:
            if seen or ours is not None:
                is_ours = _ours(trusted() if ours is None else ours)
            for ip in seen:
                if _network(ip) is not None and not is_ours(ip):
                    banned += _kit_ban(db, ip, CHANCE_REASON)
            if ours is not None:
                _kit_bans_keep(db, CHANCE_REASON, is_ours)
        finally:
            db.close()
        if st is not None:
            if offset >= st.st_size and st.st_size > 5 * 1024 * 1024:
                os.truncate(CHANCE_HITS, 0)
                offset = 0
            with open(pos_path, 'w', encoding='utf-8') as p:
                p.write('%d %d' % (st.st_ino, offset))
        return banned


def bl_rules(nets=None):
    """The firewall rules of the very large lists, put right: their sets (back from the copy kept,
    if a restart lost them), the addresses of ours let through, then a drop for each set."""
    names = bl_direct()
    nets = bl_ours(nets) if names else nets
    have = _ipsets()
    for name in names:
        if any(s not in have for s in bl_sets(name).values()):
            try:
                with open(os.path.join(BL_DIR, name + '.addrs'), encoding='utf-8') as f:
                    bl_load(name, [l.strip() for l in f if l.strip()])
            except (OSError, Fail):
                pass
    have = _ipsets()
    wanted = set()
    for version, tool in ((4, 'iptables'), (6, 'ip6tables')):
        family = 'inet6' if version == 6 else 'inet'
        drops = [s for name in names for k, s in sorted(bl_sets(name).items()) if k[0] == version and s in have]
        jump = ['-j', BL_CHAIN]
        has_jump = _run([tool, '-w', '5', '-C', 'INPUT'] + jump)[0] == 0
        if not drops:
            if has_jump:
                _run([tool, '-w', '5', '-D', 'INPUT'] + jump)
            if _run([tool, '-w', '5', '-S', BL_CHAIN])[0] == 0:
                _run([tool, '-w', '5', '-F', BL_CHAIN])
                _run([tool, '-w', '5', '-X', BL_CHAIN])
            _run(['ipset', 'destroy', BL_TRUSTED + str(version)])
            continue
        trusted_set = BL_TRUSTED + str(version)
        ours = [str(n) for n in (trusted() if nets is None else nets) if n.version == version]
        # Cloudflare's edges: a site behind Cloudflare is reached only from them, and a list that
        # holds one (an edge relays everybody, attackers too) cuts that edge's visitors off with a
        # 522. The visitor's own address is still checked: by CrowdSec, from the header Cloudflare
        # passes on.
        ours += [str(n) for n in cloudflare_nets() if n.version == version]
        _bl_fill(trusted_set, 'net', family, ours)
        wanted.add(trusted_set)
        wanted.update(drops)
        # Replies to connections this server opened itself go through first: a list that holds a
        # shared address (Google's front ends hold go.dev, for one) must not cut the server off from
        # it. Only new connections from a listed address are dropped. (Written as iptables -S
        # prints it, so the comparison below matches.)
        want = ['-A %s -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN' % BL_CHAIN]
        want += ['-A %s -m set --match-set %s src -j RETURN' % (BL_CHAIN, trusted_set)]
        try:
            import hcp_blocknotice
            own = hcp_blocknotice.chance_set(version)
        except Exception:  # noqa: BLE001 - no chance, then
            own = ''
        if own:                               # one chance: the websites are for nginx to judge
            want += ['-A %s -p tcp -m multiport --dports 80,443 -m set ! --match-set %s src -j RETURN' % (BL_CHAIN, own)]
        want += ['-A %s -m set --match-set %s src -j DROP' % (BL_CHAIN, s) for s in drops]
        code, out, _ = _run([tool, '-w', '5', '-S', BL_CHAIN])
        if code != 0:
            _run([tool, '-w', '5', '-N', BL_CHAIN])
            out = ''
        if [l for l in out.splitlines() if l.startswith('-A ')] != want:
            _run([tool, '-w', '5', '-F', BL_CHAIN])
            for line in want:
                _run([tool, '-w', '5'] + line.split())
        if not has_jump:
            _run([tool, '-w', '5', '-I', 'INPUT', '1'] + jump)
    # sets of lists taken away or sent back through CrowdSec
    for s in have:
        if s.startswith('hcpbl-') and s not in wanted and not s.startswith(BL_TRUSTED):
            _run(['ipset', 'destroy', s])


def bl_holding(ip):
    """The very large lists whose firewall sets hold this address."""
    have = _ipsets()
    return [name for name in bl_direct()
            if any(s in have and _run(['ipset', 'test', s, ip])[0] == 0 for s in bl_sets(name).values())]


def bl_counters():
    """What the very large lists' firewall rules dropped since those rules were last set (a
    firewall rebuild sets them again): {list name: [packets, bytes]}."""
    by_set = {s: name for name in bl_direct() for s in bl_sets(name).values()}
    out = {}
    for tool in ('iptables', 'ip6tables'):
        code, text, _ = _run([tool, '-w', '5', '-L', BL_CHAIN, '-v', '-x', '-n'])
        for line in text.splitlines() if code == 0 else []:
            m = re.match(r'\s*(\d+)\s+(\d+)\s+DROP\b.*match-set (\S+) src', line)
            if m and m.group(3) in by_set:
                c = out.setdefault(by_set[m.group(3)], [0, 0])
                c[0] += int(m.group(1))
                c[1] += int(m.group(2))
    return out


# CrowdSec's firewall bouncer can't make a set that is already there, and then never adds the rule
# that blocks it: its bans go unenforced. A stop leaves its sets behind when something else still
# uses them (the decoy's redirect does), so before it starts, that use is taken away and the sets
# left behind are destroyed (crowdsec_free, run by a drop-in of its service). The 5-minute run
# puts the redirect back.
BOUNCER = 'crowdsec-firewall-bouncer'


def crowdsec_free():
    jump = ['-p', 'tcp', '--dport', '22', '-j', DECOY_CHAIN]
    while _iptables('-t', 'nat', '-C', 'PREROUTING', *jump)[0] == 0:
        _iptables('-t', 'nat', '-D', 'PREROUTING', *jump)
    if _iptables('-t', 'nat', '-S', DECOY_CHAIN)[0] == 0:
        _iptables('-t', 'nat', '-F', DECOY_CHAIN)
    for s in sorted(_ipsets()):
        if re.fullmatch(r'crowdsec6?-blacklists-\d+', s):
            _run(['ipset', 'destroy', s])


def crowdsec_unenforced():
    """Whether the bouncer runs and has sets, but its chain has no rule using them (IPv4 or IPv6)."""
    if _run(['systemctl', 'is-active', '--quiet', BOUNCER])[0] != 0:
        return False
    have = _ipsets()
    for tool, prefix in (('iptables', 'crowdsec-blacklists-'), ('ip6tables', 'crowdsec6-blacklists-')):
        if any(s.startswith(prefix) for s in have):
            code, out, _ = _run([tool, '-w', '5', '-S', 'CROWDSEC_CHAIN'])
            if code == 0 and '--match-set ' + prefix not in out:
                return True
    return False


# ---- the panel's own web server: room for connections that grows with need ----
# Hestia ships the panel's nginx (port 2083, which the dashboard also runs through) with 128
# connections, which a page loading many pictures at once (the street map) runs out of. A
# connection slot costs almost nothing until used, so the limit is a ceiling: it starts at
# PANEL_CONNECTIONS and doubles, up to PANEL_CONNECTIONS_MAX, whenever the panel logs that it ran
# out. Never lowered. reapply.py puts the start value back after a Hestia update.
# Live updates (lib/hcp_live.py) hold a connection open for every page that is open, and one
# passed on takes two slots: the start value leaves room for some 4,000 pages, the ceiling for
# some 16,000. The worker's limit of open files is raised with it where it would be too low.
PANEL_NGINX_CONF = '/usr/local/hestia/nginx/conf/nginx.conf'
PANEL_NGINX = '/usr/local/hestia/nginx/sbin/hestia-nginx'
PANEL_NGINX_LOG = '/var/log/hestia/nginx-error.log'
PANEL_CONNECTIONS = 8192
PANEL_CONNECTIONS_MAX = 32768
PANEL_SEEN = '/usr/local/hestia/data/crowdsec/.panel-capacity-seen'


def panel_capacity(at_least=PANEL_CONNECTIONS):
    """The panel's worker_connections raised to AT_LEAST when lower, nginx tested and reloaded.
    Returns the new value, or 0 when nothing changed (or nginx refused it, then put back)."""
    try:
        with open(PANEL_NGINX_CONF, encoding='utf-8') as f:
            old = f.read()
    except OSError:
        return 0
    m = re.search(r'(?m)^(\s*worker_connections\s+)(\d+)(\s*;)', old)
    want = min(PANEL_CONNECTIONS_MAX, at_least)
    if not m or int(m.group(2)) >= want:
        return 0
    text = old[:m.start(2)] + str(want) + old[m.end(2):]
    # open files: a connection is one, a file it sends another
    files = re.search(r'(?m)^(\s*worker_rlimit_nofile\s+)(\d+)(\s*;)', text)
    if files and int(files.group(2)) < want * 2:
        text = text[:files.start(2)] + str(want * 2) + text[files.end(2):]
    elif not files:
        text = re.sub(r'(?m)^(\s*worker_processes\s+[^;]+;[^\n]*\n)', lambda x: x.group(1) + 'worker_rlimit_nofile %d;\n' % max(65535, want * 2), text, count=1)
    with open(PANEL_NGINX_CONF, 'w', encoding='utf-8') as f:
        f.write(text)
    if _run([PANEL_NGINX, '-t', '-c', PANEL_NGINX_CONF], 30)[0] != 0:
        with open(PANEL_NGINX_CONF, 'w', encoding='utf-8') as f:
            f.write(old)
        return 0
    _run([PANEL_NGINX, '-s', 'reload', '-c', PANEL_NGINX_CONF], 30)
    return want


def panel_grow():
    """The 5-minute check: when the panel logged that it ran out of connections since the last
    look, its limit doubles. Returns the new limit, or 0."""
    try:
        size = os.path.getsize(PANEL_NGINX_LOG)
    except OSError:
        return 0
    try:
        with open(PANEL_SEEN, encoding='utf-8') as f:
            seen = int(f.read().strip() or 0)
    except (OSError, ValueError):
        seen = size  # first look: only what comes from now on counts
    if seen > size:
        seen = 0  # the log was rotated
    short = False
    if size > seen:
        with open(PANEL_NGINX_LOG, 'rb') as f:
            f.seek(seen)
            short = b'worker_connections are not enough' in f.read(8 * 1024 * 1024)
    os.makedirs(os.path.dirname(PANEL_SEEN), exist_ok=True)
    with open(PANEL_SEEN, 'w', encoding='utf-8') as f:
        f.write(str(size))
    if not short:
        return 0
    try:
        with open(PANEL_NGINX_CONF, encoding='utf-8') as f:
            m = re.search(r'(?m)^\s*worker_connections\s+(\d+)\s*;', f.read())
    except OSError:
        return 0
    return panel_capacity(int(m.group(1)) * 2) if m else 0


def crowdsec_revive():
    """CrowdSec itself started again when it is meant to run (enabled) but doesn't, as a package
    upgrade can leave it: without it nothing new is banned and the panel's CrowdSec pages wait on
    it. Not while apt or dpkg is still at work, and at most every 15 minutes. True if it was."""
    if _run(['systemctl', 'is-enabled', 'crowdsec'], 15)[1].strip() != 'enabled':
        return False
    if _run(['systemctl', 'is-active', 'crowdsec'], 15)[1].strip() in ('active', 'activating', 'reloading'):
        return False
    if _run(['pgrep', '-x', 'apt|apt-get|dpkg|unattended-upgr'], 15)[0] == 0:
        return False
    stamp = '/usr/local/hestia/data/crowdsec/.crowdsec-revived'
    try:
        if time.time() - os.path.getmtime(stamp) < 900:
            return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(stamp), exist_ok=True)
    open(stamp, 'w').close()
    return _run(['systemctl', 'start', 'crowdsec'], 180)[0] == 0


def crowdsec_link():
    """The jump from INPUT to the bouncer's chain put back where it is missing (IPv4 or IPv6).
    Hestia empties INPUT and writes it again whenever a firewall rule changes (v-update-firewall),
    and the bouncer adds its jump only when it starts: its chain and sets stay, filled, but no
    connection passes through them. Put after the kit's blocklists when they are linked, at the
    top otherwise, as the bouncer does. Returns the tools it was put back for."""
    if _run(['systemctl', 'is-active', '--quiet', BOUNCER])[0] != 0:
        return []
    done = []
    for tool in ('iptables', 'ip6tables'):
        code, out, _ = _run([tool, '-w', '5', '-S', 'CROWDSEC_CHAIN'])
        if code != 0 or '--match-set crowdsec' not in out:
            continue                          # no chain, or an empty one: for crowdsec_mend
        code, out, _ = _run([tool, '-w', '5', '-S', 'INPUT'])
        if code != 0:
            continue
        lines = [l for l in out.splitlines() if l.startswith('-A INPUT')]
        if any(l.endswith('-j CROWDSEC_CHAIN') for l in lines):
            continue
        after = next((i for i, l in enumerate(lines) if l.endswith('-j ' + BL_CHAIN)), -1)
        if _run([tool, '-w', '5', '-I', 'INPUT', str(after + 2), '-j', 'CROWDSEC_CHAIN'])[0] == 0:
            done.append(tool)
    return done


def crowdsec_mend():
    """The bouncer started again when its bans go unenforced, at most once an hour. True if it was."""
    if not crowdsec_unenforced():
        return False
    stamp = '/usr/local/hestia/data/crowdsec/.bouncer-mended'
    try:
        if time.time() - os.path.getmtime(stamp) < 3600:
            return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(stamp), exist_ok=True)
    open(stamp, 'w').close()
    _run(['systemctl', 'restart', BOUNCER], 300)
    return True
