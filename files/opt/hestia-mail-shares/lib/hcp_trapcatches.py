"""Trap catches (HestiaCP kit): the addresses the kit's servers caught in their traps, shared by
all of them.

Nobody with a reason to be there touches a trap (the SSH decoy door, the decoy web paths, the
bait logins, the tripwire ports, the decoy panel login, the mail traps), so whoever did is an
attacker. A server's catches are the addresses one of its traps banned and still bans: trap bans
are for good, and one an administrator lifts leaves with it.

Three roles, all in this file:
- Every server with the kit sends its catches, once an hour, to the collector
  (v-send-trap-catches). It joins by itself the first time and gets its own key. Each report is
  its whole list as it stands, so a lifted ban leaves the shared list too.
- The collector (hcp_trapshare.py, on the publishing server, behind the security dashboard's
  address at /trap-catches/) keeps who reported what.
- The publishing server (v-change-trap-catches publish on) writes the list once an hour
  (v-update-trap-catches): its own catches, and every address AGREE servers of the kit reported,
  each in another network (/16 for IPv4, /32 for IPv6), each a member for MIN_AGE_DAYS and still
  reporting. A kit server's own address goes on it like any other when enough of the others
  caught it (a server that was taken over is a bot too). Never on it: addresses that aren't
  public, Cloudflare's, the big public DNS resolvers, and the publisher's own and trusted ones. It is served at
  /trap-catches.txt on the dashboard's address and pushed to a GitHub repository (when one is
  set) by a deploy key that can write only there.

Every server takes the list as its CrowdSec blocklist "hestia-trap-catches", from the GitHub copy
by default (refreshed every 6 hours by v-update-crowdsec-blocklists), or from the kit's own copy
(hestia-mail-shares/trap-catches.txt) until that answers.

Settings: /usr/local/hestia/conf/trap-catches.conf (0600)
    PUBLISH='yes|no'     this server is the publisher (and runs the collector)
    FEED='URL|off'       where the list is taken from ('' = DEFAULT_FEED)
    ADDED='yes'          the CrowdSec blocklist was added once (one an administrator deleted stays deleted)
    SHARE='off'          this server does not send its catches
    COLLECTOR='URL'      where catches are sent ('' = DEFAULT_COLLECTOR)
    SERVER_ID, SECRET    this server's membership at the collector
    GITHUB='git@github.com:OWNER/REPO.git'   where the publisher pushes the list
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import time

HESTIA = '/usr/local/hestia'
CONF = os.path.join(HESTIA, 'conf', 'trap-catches.conf')
STATE = '/var/lib/hestia-trapcatches'          # readable by nginx: it serves the list
OUT = os.path.join(STATE, 'trap-catches.txt')
HISTORY = '/var/lib/hestia-security/history.db'
SHARE_DB = '/var/lib/hestia-trapshare/share.db'  # the collector's (hcp_trapshare.py)
GIT_DIR = '/var/lib/hestia-trapcatches-git'
GIT_KEY = os.path.join(HESTIA, 'conf', 'trap-catches-github.key')
KIT_COPY = '/opt/hestia-mail-shares/trap-catches.txt'
DEFAULT_FEED = 'https://raw.githubusercontent.com/bobcom2/hestia-trap-catches/main/trap-catches.txt'
DEFAULT_COLLECTOR = 'https://bezearops.alexanderperlaza.com/trap-catches/'
LIST_NAME = 'hestia-trap-catches'
URL_PATH = '/trap-catches.txt'

AGREE = 3               # servers, each in another network, before another server's catch goes out
MIN_AGE_DAYS = 7        # a server counts once it has been a member this long
STALE_HOURS = 48        # and while it keeps reporting
MAX_PER_SERVER = 5000   # addresses in one report
# never blocked, whoever reports them: the big public DNS resolvers
NEVER = ('8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220 '
         '2001:4860:4860::8888 2001:4860:4860::8844 2606:4700:4700::1111 2606:4700:4700::1001 2620:fe::fe')

# the bans the traps make (lib/hcp_security.py): table, and for kit_bans the reason
SOURCES = (
    ('SSH decoy', 'decoy_bans', None),
    ('decoy web paths', 'web_bans', None),
    ('bait logins', 'kit_bans', 'hestia/bait-login'),
    ('tripwire ports', 'kit_bans', 'hestia/tripwire-port'),
    ('decoy panel login', 'kit_bans', 'hestia/panel-decoy'),
    ('mail traps', 'kit_bans', 'hestia/mail-trap'),
)


# --- settings ---------------------------------------------------------------------------------

def conf():
    out = {}
    try:
        with open(CONF, encoding='utf-8') as f:
            for line in f:
                m = re.match(r"^([A-Z_]+)='([^']*)'\s*$", line)
                if m:
                    out[m.group(1)] = m.group(2)
    except OSError:
        pass
    return out


def save_conf(values):
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    tmp = CONF + '.new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        for k in sorted(values):
            f.write("%s='%s'\n" % (k, values[k]))
    os.replace(tmp, CONF)


def feed():
    """Where the list is taken from: a URL, or '' when taking it is off."""
    f = conf().get('FEED', '')
    return '' if f == 'off' else (f or DEFAULT_FEED)


def publishing():
    return conf().get('PUBLISH') == 'yes'


def collector():
    c = conf()
    return '' if c.get('SHARE') == 'off' else (c.get('COLLECTOR') or DEFAULT_COLLECTOR)


# --- addresses --------------------------------------------------------------------------------

def _public(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    return a if a.is_global else None


def network_of(ip):
    """The network two reports must not share to count twice: /16 (IPv4), /32 (IPv6)."""
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network('%s/%d' % (a, 16 if a.version == 4 else 32), strict=False))


def _sorted(addrs):
    return sorted(addrs, key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))


def collect(db=None, ours=None):
    """{address: [trap, ...]} of the bans this server's traps hold now (state 1), public addresses
    only, none of the server's own (OURS(ip) -> True)."""
    if db is None:
        if not os.path.exists(HISTORY):
            return {}
        db = sqlite3.connect('file:%s?mode=ro' % HISTORY, uri=True, timeout=30)
    have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    found = {}
    for label, table, reason in SOURCES:
        if table not in have:
            continue
        if reason:
            rows = db.execute('SELECT ip FROM kit_bans WHERE reason = ? AND state = 1', (reason,))
        else:
            rows = db.execute('SELECT ip FROM %s WHERE state = 1' % table)
        for (ip,) in rows:
            a = _public(ip)
            if a is None or (ours and ours(str(a))):
                continue
            found.setdefault(str(a), []).append(label)
    return found


def _ours():
    import sys
    sys.path.insert(0, '/opt/hestia-mail-shares/lib')
    import hcp_security as sec
    return sec._ours(sec.trusted())


def _never_nets(extra=()):
    import sys
    sys.path.insert(0, '/opt/hestia-mail-shares/lib')
    try:
        import hcp_security as sec
        nets = list(sec.cloudflare_nets())
    except Exception:
        nets = []
    for n in NEVER.split() + list(extra):
        try:
            nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            pass
    return nets


def _in(nets, ip):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in nets)


# --- the collector's store (written by hcp_trapshare.py, read here) ---------------------------

def share_connect(path=SHARE_DB):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.execute('CREATE TABLE IF NOT EXISTS servers (id TEXT PRIMARY KEY, secret TEXT NOT NULL, host TEXT NOT NULL,'
               ' ip TEXT NOT NULL, net TEXT NOT NULL, joined INTEGER NOT NULL, last INTEGER NOT NULL DEFAULT 0,'
               ' count INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT \'on\')')
    db.execute('CREATE TABLE IF NOT EXISTS reports (ip TEXT NOT NULL, server TEXT NOT NULL, first INTEGER NOT NULL,'
               ' PRIMARY KEY (ip, server))')
    db.execute('CREATE INDEX IF NOT EXISTS reports_ip ON reports (ip)')
    return db


def agreed(db, now=None):
    """{address: [server networks]} reported by AGREE members in as many networks, each a member
    for MIN_AGE_DAYS, still reporting and not taken off by the administrator."""
    now = int(time.time() if now is None else now)
    rows = db.execute("SELECT r.ip, s.net FROM reports r JOIN servers s ON s.id = r.server "
                      "WHERE s.state = 'on' AND s.joined <= ? AND s.last >= ?",
                      (now - MIN_AGE_DAYS * 86400, now - STALE_HOURS * 3600)).fetchall()
    nets = {}
    for ip, net in rows:
        nets.setdefault(ip, set()).add(net)
    return {ip: sorted(n) for ip, n in nets.items() if len(n) >= AGREE}


# --- the publisher ----------------------------------------------------------------------------

def render(own, shared, host=None, now=None):
    host = host or socket.getfqdn()
    now = int(time.time() if now is None else now)
    counts = {}
    for labels in own.values():
        for label in labels:
            counts[label] = counts.get(label, 0) + 1
    keys = _sorted(set(own) | set(shared))
    head = ['# Trap catches of the HestiaCP kit, published by %s' % host,
            '# Made %s: %d addresses' % (time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(now)), len(keys)),
            "# Caught by the publisher's traps: %d (%s)." % (
                len(own), ', '.join('%s %d' % (label, counts[label]) for label, _t, _r in SOURCES if label in counts) or 'none'),
            '# Caught by %d or more of the kit\'s servers, each in another network: %d.' % (AGREE, len(shared)),
            '# Nobody with a reason to be there touches a trap. One address per line.']
    return '\n'.join(head + keys) + '\n'


def addresses(text):
    return [l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith('#')]


def publish(db=None, ours=None, out=None, host=None, now=None, share=None):
    """Write the list (only when the addresses changed). {'COUNT', 'OWN', 'SHARED', 'CHANGED', 'PATH'}"""
    out = out or OUT
    ours = _ours() if ours is None else ours
    own = collect(db, ours)
    shared = {}
    if share is None and os.path.exists(SHARE_DB):
        share = sqlite3.connect('file:%s?mode=ro' % SHARE_DB, uri=True, timeout=30)
    if share is not None:
        never = _never_nets()
        shared = {ip: n for ip, n in agreed(share, now).items()
                  if _public(ip) and not ours(ip) and not _in(never, ip) and ip not in own}
    own = {ip: v for ip, v in own.items() if not _in(_never_nets(), ip)}
    text = render(own, shared, host, now)
    try:
        with open(out, encoding='utf-8') as f:
            old = f.read()
    except OSError:
        old = ''
    changed = addresses(old) != addresses(text)
    if changed or not old:
        os.makedirs(os.path.dirname(out), mode=0o755, exist_ok=True)
        os.chmod(os.path.dirname(out), 0o755)
        tmp = out + '.new'
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, out)
    return {'COUNT': len(own) + len(shared), 'OWN': len(own), 'SHARED': len(shared), 'CHANGED': changed, 'PATH': out}


def _git(args, cwd=None):
    env = dict(os.environ, GIT_SSH_COMMAND='ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new '
                                           '-o UserKnownHostsFile=%s.known_hosts' % (GIT_KEY, GIT_KEY),
               GIT_TERMINAL_PROMPT='0')
    return subprocess.run(['git'] + args, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


def push_github(out=None):
    """The list into the GitHub repository set as GITHUB, committed only when its addresses
    changed. '' when pushed or nothing to push, else what went wrong."""
    out = out or OUT
    repo = conf().get('GITHUB', '')
    if not repo:
        return ''
    if not os.path.exists(GIT_KEY):
        return 'no deploy key (v-change-trap-catches github-key)'
    # read over HTTPS (the repository is public: no key needed), push over SSH with the deploy key
    m = re.fullmatch(r'git@github\.com:(.+)', repo)
    fetch = 'https://github.com/' + m.group(1) if m else repo
    if not os.path.isdir(os.path.join(GIT_DIR, '.git')):
        os.makedirs(GIT_DIR, mode=0o700, exist_ok=True)
        r = _git(['clone', '-q', '--depth', '20', fetch, GIT_DIR])
        if r.returncode != 0:
            return 'clone failed: ' + (r.stderr.strip().splitlines() or [''])[-1][:200]
    _git(['remote', 'set-url', 'origin', fetch], GIT_DIR)
    _git(['remote', 'set-url', '--push', 'origin', repo], GIT_DIR)
    r = _git(['pull', '--ff-only', '-q'], GIT_DIR)
    if r.returncode != 0:
        return 'pull failed: ' + (r.stderr.strip().splitlines() or [''])[-1][:200]
    target = os.path.join(GIT_DIR, 'trap-catches.txt')
    with open(out, encoding='utf-8') as f:
        text = f.read()
    try:
        with open(target, encoding='utf-8') as f:
            before = addresses(f.read())
    except OSError:
        before = []
    after = addresses(text)
    if before == after:
        return ''
    with open(target, 'w', encoding='utf-8') as f:
        f.write(text)
    added, gone = len(set(after) - set(before)), len(set(before) - set(after))
    _git(['add', 'trap-catches.txt'], GIT_DIR)
    r = _git(['-c', 'user.name=Trap catches bot', '-c', 'user.email=noreply@hestia-kit.invalid', 'commit', '-q',
              '-m', '%d addresses (+%d, -%d)' % (len(after), added, gone)], GIT_DIR)
    if r.returncode != 0:
        return 'commit failed: ' + (r.stderr.strip().splitlines() or [''])[-1][:200]
    r = _git(['push', '-q', 'origin', 'HEAD'], GIT_DIR)
    if r.returncode != 0:
        _git(['reset', '-q', '--hard', 'HEAD~1'], GIT_DIR)
        return 'push failed: ' + (r.stderr.strip().splitlines() or [''])[-1][:200]
    return ''


def take_own(changed, run=subprocess.run):
    """On the publisher: its own list as its CrowdSec blocklist too, from the file (so what the
    kit's servers agreed on is blocked here as well; its own catches are banned already). One an
    administrator deleted is not added again. What was done, in words."""
    add, change = os.path.join(HESTIA, 'bin', 'v-add-crowdsec-blocklist'), os.path.join(HESTIA, 'bin', 'v-change-crowdsec-blocklist')
    if not os.path.exists(add) or not os.path.exists('/usr/bin/cscli') or not os.path.exists(OUT):
        return 'no CrowdSec'
    c = conf()
    if status()['LIST']:
        if changed:
            run([change, LIST_NAME, OUT], capture_output=True)
            return 'refreshed'
        return 'unchanged'
    if c.get('ADDED') == 'yes':
        return 'deleted by an administrator'
    if run([add, LIST_NAME, OUT, 'Trap catches of the kit (this server publishes them)'], capture_output=True).returncode == 0:
        c['ADDED'] = 'yes'
        save_conf(c)
        return 'added'
    return 'could not be added'


# --- every server: sending its catches --------------------------------------------------------

def sign(secret, ts, body):
    return hmac.new(secret.encode(), ('%d\n' % ts).encode() + body, hashlib.sha256).hexdigest()


def _post(url, body, headers=None, timeout=60):
    import urllib.request
    req = urllib.request.Request(url, data=body, method='POST',
                                 headers=dict({'Content-Type': 'application/json', 'User-Agent': 'hestia-trap-catches/1.0'},
                                              **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if not r.geturl().startswith('https://'):
            raise ValueError('redirected away from https')
        return json.loads(r.read(64 * 1024).decode('utf-8') or '{}')


def send(ours=None, post=_post, now=None):
    """This server's catches to the collector (joining first when it isn't a member yet).
    {'SENT': n, 'JOINED': bool} or {'SKIPPED': why}."""
    url = collector()
    if not url:
        return {'SKIPPED': 'sharing is off'}
    if publishing():
        return {'SKIPPED': 'this server is the publisher'}
    c = conf()
    joined = False
    if not c.get('SERVER_ID') or not c.get('SECRET'):
        r = post(url.rstrip('/') + '/join', json.dumps({'host': socket.getfqdn()[:200]}).encode())
        if not re.fullmatch(r'[a-f0-9]{24}', str(r.get('id', ''))) or not re.fullmatch(r'[A-Za-z0-9_-]{32,64}', str(r.get('secret', ''))):
            raise ValueError('the collector did not let this server join: %s' % str(r.get('error', r))[:200])
        c['SERVER_ID'], c['SECRET'] = r['id'], r['secret']
        save_conf(c)
        joined = True
    own = collect(ours=_ours() if ours is None else ours)
    ts = int(time.time() if now is None else now)
    body = json.dumps({'ts': ts, 'addresses': _sorted(own)[:MAX_PER_SERVER]}).encode()
    try:
        r = post(url.rstrip('/') + '/report', body, {'X-Server': c['SERVER_ID'], 'X-Signature': sign(c['SECRET'], ts, body),
                                                     'X-Time': str(ts)})
    except Exception as e:
        # a membership the collector no longer knows (taken off, or its store lost): join again next time
        if getattr(e, 'code', 0) == 401:
            c.pop('SERVER_ID', None)
            c.pop('SECRET', None)
            save_conf(c)
        raise
    return {'SENT': int(r.get('count', 0)), 'JOINED': joined}


# --- what v-list-trap-catches shows ------------------------------------------------------------

def status():
    c = conf()
    out = {'PUBLISH': 'yes' if publishing() else 'no', 'FEED': feed() or 'off', 'COUNT': 0, 'MADE': 0,
           'AGREE': AGREE, 'MIN_AGE_DAYS': MIN_AGE_DAYS, 'STALE_HOURS': STALE_HOURS,
           'URL': '', 'LIST': '', 'LIST_COUNT': 0, 'LIST_ERROR': '', 'LIST_UPDATED': 0,
           'SHARE': 'no' if c.get('SHARE') == 'off' else 'yes', 'COLLECTOR': collector(),
           'MEMBER': 'yes' if c.get('SERVER_ID') else 'no', 'GITHUB': c.get('GITHUB', ''), 'ADDED': c.get('ADDED', '')}
    try:
        with open(OUT, encoding='utf-8') as f:
            out['COUNT'] = len(addresses(f.read()))
        out['MADE'] = int(os.path.getmtime(OUT))
        with open(OUT, encoding='utf-8') as f:
            top = f.read(2000)
        m = re.search(r"^# Caught by the publisher's traps: (\d+)", top, re.M)
        n = re.search(r"each in another network: (\d+)", top)
        if m and n:
            out['OWN'], out['SHARED'] = int(m.group(1)), int(n.group(1))
    except OSError:
        pass
    try:
        with open(os.path.join(HESTIA, 'data', 'security-dashboard.panel'), encoding='utf-8') as f:
            m = re.search(r"DOMAIN='([^']+)'", f.read())
        if m and publishing():
            out['URL'] = 'https://%s%s' % (m.group(1), URL_PATH)
    except OSError:
        pass
    try:
        with open(os.path.join(HESTIA, 'data', 'crowdsec', 'blocklists.json'), encoding='utf-8') as f:
            e = json.load(f).get(LIST_NAME)
        if e:
            out['LIST'] = e.get('URL') or 'kit copy'
            out['LIST_COUNT'] = int(e.get('IPS') or 0) + int(e.get('RANGES') or 0)
            out['LIST_ERROR'] = e.get('ERROR') or ''
            out['LIST_UPDATED'] = int(e.get('UPDATED') or 0)
    except (OSError, ValueError, AttributeError):
        pass
    if publishing() and os.path.exists(SHARE_DB):
        try:
            db = sqlite3.connect('file:%s?mode=ro' % SHARE_DB, uri=True, timeout=30)
            now = int(time.time())
            out['MEMBERS'] = db.execute("SELECT COUNT(*) FROM servers WHERE state = 'on'").fetchone()[0]
            out['MEMBERS_REPORTING'] = db.execute("SELECT COUNT(*) FROM servers WHERE state = 'on' AND last >= ?",
                                                  (now - STALE_HOURS * 3600,)).fetchone()[0]
            out['AGREED'] = len(agreed(db, now))
        except sqlite3.Error:
            pass
    return out
