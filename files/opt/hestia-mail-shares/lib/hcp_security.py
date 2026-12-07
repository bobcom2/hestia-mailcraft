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
import collections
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

def _short(scenario):
    return scenario.split('/', 1)[-1]


def patterns(days=7):
    """What the alerts of the last DAYS days show together."""
    db = connect()
    db.row_factory = sqlite3.Row
    since = int(time.time()) - int(days) * 86400
    rows = db.execute('SELECT * FROM alerts WHERE ts >= ? ORDER BY ts', (since,)).fetchall()
    first = db.execute('SELECT MIN(ts) FROM alerts').fetchone()[0] or 0
    by_ip = collections.defaultdict(list)
    for r in rows:
        by_ip[r['ip']].append(r)

    def who(ip):
        r = by_ip[ip][-1]
        return {'IP': ip, 'COUNTRY': r['cn'], 'NETWORK': r['as_name'], 'RANGE': r['range']}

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
        sites.update(json.loads(r['sites'] or '[]'))

    # more than one service
    cross = []
    for ip, rs in by_ip.items():
        services = sorted({r['service'] for r in rs})
        if len(services) > 1:
            cross.append(dict(who(ip), SERVICES=services, ALERTS=len(rs)))
    cross.sort(key=lambda x: -x['ALERTS'])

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
        'DECOY': decoy_patterns(days), 'AUTO': repeat_patterns(), 'CLOUDFLARE': cloudflare_patterns(days),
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
TRUSTED_DAYS = 90            # a successful panel login this recent makes an address ours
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


ACCEPTED = re.compile(r'(?:\w{3} +\d+ [\d:]+|\S+) \S+ sshd\[\d+\]: Accepted \S+ for \S+ from (\S+) port \d+')
PANEL_LOGIN = re.compile(r"DATE='([\d-]+)' TIME='[^']*' IP='([^']+)' ACTION='login' STATUS='success'")


def trusted():
    """The addresses that are ours, never banned by the decoy and never sent to it: the TRUSTED
    list, CrowdSec's allowlists, and wherever somebody really logged in from (SSH as far as the
    log goes back, the panel in the last TRUSTED_DAYS). A list of networks."""
    import glob
    import gzip
    found = set(decoy_conf().get('TRUSTED', '').split(','))
    for path in glob.glob('/var/log/auth.log*'):
        try:
            with (gzip.open if path.endswith('.gz') else open)(path, 'rt', errors='replace') as f:
                for line in f:
                    if ': Accepted ' in line:
                        m = ACCEPTED.match(line)  # from the start of the line: a username cannot fake it
                        if m:
                            found.add(m.group(1))
        except (OSError, EOFError):
            pass
    since = time.strftime('%Y-%m-%d', time.localtime(time.time() - TRUSTED_DAYS * 86400))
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
        meta = self._value(at + len(self.MARK), at + len(self.MARK))[0]
        self.nodes, self.size, self.version = meta['node_count'], meta['record_size'], meta['ip_version']
        if self.size not in (24, 28, 32):
            raise ValueError('record size %s' % self.size)
        self.data = self.nodes * self.size // 4 + 16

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
            return self._value(base + to, base)[0], at + n + 1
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
            for _ in range(96):
                node = self._next(node, 0)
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


def where(ip):
    """The country code and the network of an address: (cn, network), '' for what is not known.
    From the history when the address was seen before, else from CrowdSec's GeoIP databases."""
    cn = net = ''
    try:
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
    try:
        if not cn and _geo('GeoLite2-City.mmdb'):
            rec = _geo('GeoLite2-City.mmdb').get(ip) or {}
            cn = str((rec.get('country') or rec.get('registered_country') or {}).get('iso_code') or '')
        if not net and _geo('GeoLite2-ASN.mmdb'):
            net = str((_geo('GeoLite2-ASN.mmdb').get(ip) or {}).get('autonomous_system_organization') or '')
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        pass
    return cn, net
