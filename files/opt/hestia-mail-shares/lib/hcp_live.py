"""HestiaCP kit: live updates for the panel and the security dashboard (v-change-sys-live).

Centrifugo (https://github.com/centrifugal/centrifugo, one program) holds the browsers' websockets:
thousands of them cost little. It listens on 127.0.0.1:8797 only; the panel's nginx and the
dashboard's hand it /mdm/remote/live. Nothing else of it is reachable from outside.

  the kit         publishes "something new" to a channel over Centrifugo's local HTTP API (its key
                  is the kit's): hcp_events does when sign-ins were read into the event log
  a page          asks the panel for a token (v-add-live-token): signed, good for 15 minutes, naming
                  the signed-in user and the channels that user may hear. Centrifugo subscribes the
                  connection to exactly those; a browser cannot ask for another channel or publish
  what is sent    never the rows themselves: a channel's message says only that there is news (the
                  newest row's number). The page then asks the panel as it always does, so roles,
                  "only my own account" and the record of who read the log all hold as before

Channels, each as NAME:all (who may see every account's) and NAME:user.ACCOUNT (one account's):
events (Sign-ins and events), holds (Held sign-ins), mdm (Devices), bans (Bans; all only), graph
(the dashboard's "Right now" graph: the whole server's counts of this minute and the one before,
for who may see the whole server's history; all only).

The event log says so itself when it took rows. Held sign-ins, devices and bans are written from
many places (Dovecot's sign-in check, check-ins, CrowdSec itself), so a small watcher
(hestia-live-watch.service, "watch" below) looks at their data every two seconds, only to read,
and publishes when something changed.

The program is downloaded from the project's GitHub releases, a version and SHA-256 pinned here;
a file that does not match is not installed. Its two keys are conf/live-token.key and
conf/live-api.key (the vault locks conf/*.key); the service's launcher reads them as root, hands
them to Centrifugo in its environment and starts it as an unprivileged user."""
import base64
import hashlib
import hmac
import json
import os
import platform
import pwd
import re
import secrets
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time
import urllib.request

import hcp_security as sec
from hcp_security import Fail

HESTIA = sec.HESTIA
VERSION = '6.10.6'
SHA256 = {'amd64': 'c268d2a0afd5e9633aa48e460346c33b50d99a066d803bc79ba0eec8209fc26d',
          'arm64': '1baf2b427977602b11c0753525ee9506f6a0b1ac1b0a9d203fea769746ed5c0d'}
URL = 'https://github.com/centrifugal/centrifugo/releases/download/v%s/centrifugo_%s_linux_%s.tar.gz'
HOME = '/opt/hestia-live'
BINARY = os.path.join(HOME, 'centrifugo')
PORT = 8797
CONF = os.path.join(HESTIA, 'conf', 'live.conf')            # ON='yes'
CONFIG = os.path.join(HOME, 'config.json')                  # Centrifugo's own (no secret in it; its user reads it)
TOKEN_KEY = os.path.join(HESTIA, 'conf', 'live-token.key')
API_KEY = os.path.join(HESTIA, 'conf', 'live-api.key')
RUN_AS = 'nobody'
TOKEN_SECONDS = 15 * 60
PATH = '/mdm/remote/live'
MAX_SOCKETS = 20000
PER_USER = 24
NAMESPACES = ('events', 'holds', 'mdm', 'bans', 'graph')
ONLY_ALL = ('bans', 'graph')            # no per-account channel: the server's bans are one list
MDM_DB = '/var/lib/hestia-mdm/mdm.db'
HOLD_DB = '/var/lib/hestia-mfa/mfa.db'
EVENTS_DB = '/var/lib/hestia-events/events.db'
GRAPH_MINUTES = 60
WATCH_SECONDS = 2
BANS_SECONDS = 4
USER_RE = r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}'


def on():
    try:
        with open(CONF) as f:
            return "ON='yes'" in f.read()
    except OSError:
        return False


def _arch():
    return {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), '')


def installed():
    """The version of the program in place, or ''."""
    try:
        out = subprocess.run([BINARY, 'version'], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ''
    m = re.search(r'v(\d+\.\d+\.\d+)', out)
    return m.group(1) if m else ''


def install():
    """The pinned version, downloaded and checked; True when it was put in place."""
    if installed() == VERSION:
        return False
    arch = _arch()
    if arch not in SHA256:
        raise Fail(sec.E_INVALID, 'no build of Centrifugo is pinned for this kind of processor (%s)' % platform.machine())
    os.makedirs(HOME, mode=0o755, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=HOME) as tmp:
        tgz = os.path.join(tmp, 'c.tgz')
        req = urllib.request.Request(URL % (VERSION, VERSION, arch), headers={'User-Agent': 'curl/8'})
        h = hashlib.sha256()
        with urllib.request.urlopen(req, timeout=120) as r, open(tgz, 'wb') as f:
            while True:
                part = r.read(1 << 20)
                if not part:
                    break
                h.update(part)
                f.write(part)
                if f.tell() > 200 << 20:
                    raise Fail(sec.E_INVALID, 'the download is larger than it should be')
        if not hmac.compare_digest(h.hexdigest(), SHA256[arch]):
            raise Fail(sec.E_INVALID, 'the download does not match its pinned SHA-256: not installed')
        with tarfile.open(tgz) as t:
            member = t.getmember('centrifugo')
            if not member.isfile():
                raise Fail(sec.E_INVALID, 'the download has an unexpected shape')
            with t.extractfile(member) as src, open(os.path.join(tmp, 'centrifugo'), 'wb') as dst:
                dst.write(src.read())
        os.chmod(os.path.join(tmp, 'centrifugo'), 0o755)
        os.replace(os.path.join(tmp, 'centrifugo'), BINARY)
    if installed() != VERSION:
        raise Fail(sec.E_INVALID, 'the program does not start on this server')
    return True


def _key(path):
    """One of the two keys, made at first use (root only; the vault locks conf/*.key)."""
    try:
        with open(path) as f:
            k = f.read().strip()
        if len(k) >= 40:
            return k
    except OSError:
        pass
    k = secrets.token_urlsafe(48)
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(k + '\n')
    os.replace(path + '.new', path)
    return k


def origins():
    """The addresses a page may connect from: the panel's (its host name, on each port its nginx
    listens on) and the security dashboard's own."""
    hosts = {socket.getfqdn().lower(), socket.gethostname().lower()}
    try:
        with open(os.path.join(HESTIA, 'data', 'security-dashboard.panel')) as f:
            m = re.search(r"^DOMAIN='([a-z0-9.-]+)'$", f.read(), re.M)
        if m:
            hosts.add(m.group(1))
    except OSError:
        pass
    ports = set()
    try:
        with open(os.path.join(HESTIA, 'nginx', 'conf', 'nginx.conf')) as f:
            ports = set(re.findall(r'^\s*listen\s+(?:[0-9.]+:|\[[0-9a-f:]*\]:)?(\d{2,5})\b', f.read(), re.M))
    except OSError:
        pass
    out = set()
    for h in hosts:
        if re.fullmatch(r'[a-z0-9.-]+', h or '') and '.' in h:
            out.add('https://' + h)
            out.update('https://%s:%s' % (h, p) for p in ports if p != '443')
    return sorted(out)


def config():
    return {
        'http_server': {'address': '127.0.0.1', 'port': PORT},
        'log': {'level': 'info'},
        'client': {'allowed_origins': origins(), 'connection_limit': MAX_SOCKETS, 'user_connection_limit': PER_USER,
                   'connection_rate_limit': 200},
        # a channel is heard only through a token that names it: nothing is allowed to a client
        'channel': {'namespaces': [{'name': n} for n in NAMESPACES]},
        'websocket': {'message_size_limit': 4096},
        'admin': {'enabled': False},
        'health': {'enabled': True},
        'usage_stats': {'disabled': True},
    }


def write_config():
    """Centrifugo's configuration; True when it changed."""
    text = json.dumps(config(), indent=2) + '\n'
    os.makedirs(HOME, mode=0o755, exist_ok=True)
    try:
        with open(CONFIG) as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    with open(CONFIG + '.new', 'w') as f:
        f.write(text)
    os.chmod(CONFIG + '.new', 0o644)
    os.replace(CONFIG + '.new', CONFIG)
    return True


def serve():
    """The service's launcher: the keys read as root, then Centrifugo as an unprivileged user."""
    # the address is given here too: were the file ever missing or unreadable, Centrifugo would
    # otherwise start with its defaults, on every interface
    env = {'PATH': '/usr/bin:/bin', 'CENTRIFUGO_CLIENT_TOKEN_HMAC_SECRET_KEY': _key(TOKEN_KEY),
           'CENTRIFUGO_HTTP_API_KEY': _key(API_KEY), 'CENTRIFUGO_HTTP_SERVER_ADDRESS': '127.0.0.1',
           'CENTRIFUGO_HTTP_SERVER_PORT': str(PORT), 'CENTRIFUGO_USAGE_STATS_DISABLED': 'true'}
    who = pwd.getpwnam(RUN_AS)
    os.setgroups([])
    os.setgid(who.pw_gid)
    os.setuid(who.pw_uid)
    os.chdir('/')
    with open(CONFIG) as f:         # as that user: a file it cannot read stops the service here
        json.load(f)
    os.execve(BINARY, [BINARY, '-c', CONFIG], env)


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def channels(user, scopes):
    """SCOPES: {namespace: 'all' | 'own'}, as the panel worked them out from the user's role."""
    out = []
    for name in NAMESPACES:
        how = scopes.get(name)
        if how == 'all':
            out.append(name + ':all')
        if how in ('all', 'own') and name not in ONLY_ALL:
            out.append('%s:user.%s' % (name, user))
    return out


def token(user, scopes):
    """What a signed-in page connects with: {TOKEN, EXPIRES, CHANNELS, PATH}. SCOPES: what the
    user may hear news of (the caller, the panel, knows the role): {namespace: 'all' | 'own'}."""
    if not re.fullmatch(USER_RE, user or ''):
        raise Fail(sec.E_INVALID, 'not a user name')
    if not on():
        raise Fail(sec.E_NOTEXIST, 'live updates are off')
    now = int(time.time())
    chans = channels(user, scopes)
    if not chans:
        raise Fail(sec.E_FORBIDEN, 'nothing this user may hear news of')
    head = _b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}, separators=(',', ':')).encode())
    body = _b64(json.dumps({'sub': user, 'iat': now, 'exp': now + TOKEN_SECONDS, 'channels': chans}, separators=(',', ':')).encode())
    sig = hmac.new(_key(TOKEN_KEY).encode(), (head + '.' + body).encode(), hashlib.sha256).digest()
    return {'TOKEN': '%s.%s.%s' % (head, body, _b64(sig)), 'EXPIRES': now + TOKEN_SECONDS, 'CHANNELS': chans, 'PATH': PATH}


def _api(method, params, timeout=2):
    req = urllib.request.Request('http://127.0.0.1:%d/api/%s' % (PORT, method), data=json.dumps(params).encode(),
                                 headers={'Content-Type': 'application/json', 'X-API-Key': _key(API_KEY)})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read() or b'{}')
    if out.get('error'):
        raise Fail(sec.E_INVALID, 'Centrifugo: %s' % str(out['error'])[:200])
    return out.get('result') or {}


def publish(chans, data):
    """DATA to each channel; never raises (live updates are an extra: the page asks again anyway)."""
    chans = sorted({c for c in chans if c})
    if not chans or not on():
        return False
    try:
        for i in range(0, len(chans), 500):
            _api('broadcast', {'channels': chans[i:i + 500], 'data': data})
        return True
    except Exception:
        return False


def events_added(accounts, newest):
    """The event log took new rows: ACCOUNTS they belong to, NEWEST row's number."""
    return publish(['events:all'] + ['events:user.' + a for a in accounts if re.fullmatch(USER_RE, a or '')], {'id': int(newest)})


def info():
    """Centrifugo's own count: {CLIENTS, USERS, CHANNELS} or {} when it does not answer."""
    try:
        n = (_api('info', {}).get('nodes') or [{}])[0]
        return {'CLIENTS': int(n.get('num_clients') or 0), 'USERS': int(n.get('num_users') or 0), 'CHANNELS': int(n.get('num_channels') or 0)}
    except Exception:
        return {}


# --- the watcher: held sign-ins, devices, bans -----------------------------------------------------

def _ro(path):
    return sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=2)


def _owners():
    """{mail domain: account}, read again every ten minutes."""
    import glob
    now = time.time()
    if now - _owners.at > 600:
        found = {}
        for conf in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'mail.conf')):
            try:
                with open(conf, encoding='utf-8', errors='replace') as f:
                    for m in re.finditer(r"^DOMAIN='([^']+)'", f.read(), re.M):
                        found[m.group(1).lower()] = os.path.basename(os.path.dirname(conf))
            except OSError:
                pass
        _owners.map, _owners.at = found, now
    return _owners.map


_owners.map, _owners.at = {}, 0


def _holds_now():
    """What Held sign-ins shows, as one figure per mail domain: {domain: figure}. A hold made,
    tried again or answered, a mailbox locked or let out, a guessing ban made or lifted changes it."""
    dom = "lower(substr(mailbox, instr(mailbox, '@') + 1))"
    out = {}
    db = _ro(HOLD_DB)
    try:
        for sql in ("SELECT %s, COUNT(*), COALESCE(MAX(id), 0), COALESCE(SUM(attempts), 0), COALESCE(SUM(unicode(state) * (id %% 9973 + 1)), 0) FROM holds GROUP BY 1",
                    "SELECT %s, COUNT(*), COALESCE(SUM(since), 0), 0, 0 FROM locked GROUP BY 1",
                    "SELECT %s, COUNT(*), COALESCE(SUM(since), 0), COALESCE(SUM(tries), 0), 0 FROM staff_holds GROUP BY 1",
                    "SELECT %s, COUNT(*), COALESCE(SUM(until), 0), COALESCE(SUM(fails), 0), COALESCE(SUM(unicode(state)), 0) FROM guess_bans GROUP BY 1"):
            try:
                for r in db.execute(sql % dom):
                    out.setdefault(r[0] or '', []).append(tuple(r[1:]))
            except sqlite3.Error:
                pass          # (a table this server does not have yet)
    finally:
        db.close()
    return {d: tuple(v) for d, v in out.items()}


def _mdm_now(since):
    """(the newest device event's number, the accounts of those after SINCE)."""
    db = _ro(MDM_DB)
    try:
        top = db.execute('SELECT COALESCE(MAX(id), 0) FROM events').fetchone()[0]
        users = [r[0] for r in db.execute("SELECT DISTINCT user FROM events WHERE id > ? AND user != ''", (since,))] if since is not None and top > since else []
    finally:
        db.close()
    return top, users


def _bans_now():
    """The bans made on this server that stand now (not the blocklists'), as one figure."""
    path = sec._crowdsec_db()
    if not path:
        return None
    db = _ro(path)
    try:
        return db.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM decisions WHERE until > strftime('%Y-%m-%d %H:%M:%S', 'now') "
                          "AND type = 'ban' AND origin IN ('crowdsec', 'cscli') AND simulated = 0").fetchone()
    finally:
        db.close()


def graph_now(minutes=GRAPH_MINUTES, now=None):
    """The last MINUTES minutes, the running one last: {MINUTES: [each one's start], ATTACKS,
    SIGNINS, FAILED: [a count for each]}. Attacks: what CrowdSec and the kit's traps caught (their
    alerts, as they are made: the history takes them over only every five minutes). Sign-ins and
    wrong passwords: the event log's; a sign-in repeated within half an hour is one row there, so
    it counts where it began and once more where it was last seen."""
    now = int(now or time.time())
    first = now // 60 - minutes + 1
    out = {'NOW': now, 'MINUTES': [(first + i) * 60 for i in range(minutes)], 'ATTACKS': [0] * minutes, 'SIGNINS': [0] * minutes, 'FAILED': [0] * minutes}

    def add(key, minute, n=1):
        if 0 <= minute - first < minutes:
            out[key][minute - first] += n

    path = sec._crowdsec_db()
    if path:
        try:
            db = _ro(path)
            try:
                for m, n in db.execute("SELECT CAST(strftime('%s', substr(created_at, 1, 19)) AS INTEGER) / 60, COUNT(*) FROM alerts "
                                       "WHERE created_at > datetime('now', ?) AND simulated = 0 AND source_scope = 'Ip' "
                                       "AND scenario NOT LIKE 'update %' AND scenario NOT LIKE 'manual %' GROUP BY 1", ('-%d minutes' % (minutes + 1),)):
                    add('ATTACKS', m, n)
            finally:
                db.close()
        except sqlite3.Error:
            pass
    try:
        db = _ro(EVENTS_DB)
        try:
            for kind, ts, last, count in db.execute("SELECT kind, ts, last, count FROM events WHERE last >= ? AND kind IN ('signin', 'signin_failed')", (first * 60,)):
                key = 'SIGNINS' if kind == 'signin' else 'FAILED'
                add(key, ts // 60)
                if (count or 1) > 1 and (last or ts) // 60 != ts // 60:
                    add(key, last // 60)
        finally:
            db.close()
    except sqlite3.Error:
        pass
    return out


def watch_once(last):
    """One look: publishes what changed since LAST (the figures of the look before; filled here).
    Returns the channels told. The first look only takes the figures."""
    told, first = [], not last
    try:
        now = _holds_now()
        was = last.get('holds')
        if was is not None and now != was:
            owners = _owners()
            who = {owners.get(d, '') for d in set(now) | set(was) if now.get(d) != was.get(d)}
            told += ['holds:all'] + ['holds:user.' + u for u in sorted(who) if re.fullmatch(USER_RE, u or '')]
        last['holds'] = now
    except (sqlite3.Error, OSError):
        pass
    try:
        top, users = _mdm_now(last.get('mdm'))
        if last.get('mdm') is not None and top != last['mdm']:
            told += ['mdm:all'] + ['mdm:user.' + u for u in users if re.fullmatch(USER_RE, u or '')]
        last['mdm'] = top
    except (sqlite3.Error, OSError):
        pass
    if time.time() - last.get('bans_at', 0) >= BANS_SECONDS:
        try:
            now = _bans_now()
            if now is not None:
                if last.get('bans') is not None and now != last['bans']:
                    told.append('bans:all')
                last['bans'] = now
            last['bans_at'] = time.time()
        except (sqlite3.Error, OSError):
            pass
    if told and not first:
        publish(told, {'t': int(time.time())})
    # the graph: this minute's counts and the one before's (it may still take a late one), when they moved
    try:
        g = graph_now(2)
        tick = {'m': g['MINUTES'][1], 'a': g['ATTACKS'][1], 's': g['SIGNINS'][1], 'f': g['FAILED'][1],
                'pa': g['ATTACKS'][0], 'ps': g['SIGNINS'][0], 'pf': g['FAILED'][0]}
        if last.get('graph') is not None and tick != last['graph']:
            publish(['graph:all'], tick)
            told.append('graph:all')
        last['graph'] = tick
    except (sqlite3.Error, OSError):
        pass
    return told


def watch():
    """The watcher's service: a look every WATCH_SECONDS, for as long as live updates are on."""
    last = {}
    while True:
        started = time.time()
        if on():
            try:
                watch_once(last)
            except Exception:
                pass
        else:
            last.clear()
        time.sleep(max(0.5, WATCH_SECONDS - (time.time() - started)))


if __name__ == '__main__':
    import sys
    if sys.argv[1:] == ['serve']:
        serve()
    elif sys.argv[1:] == ['watch']:
        watch()
