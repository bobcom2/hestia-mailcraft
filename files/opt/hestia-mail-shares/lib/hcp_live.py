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

Channels: events:all (who may read every account's events), events:user.NAME (one account's).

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
NAMESPACES = ('events',)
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


def channels(user, everything):
    out = ['events:user.' + user]
    if everything:
        out.insert(0, 'events:all')
    return out


def token(user, everything=False):
    """What a signed-in page connects with: {TOKEN, EXPIRES, CHANNELS, PATH}. EVERYTHING: the user
    may read every account's events (the caller, the panel, knows the role)."""
    if not re.fullmatch(USER_RE, user or ''):
        raise Fail(sec.E_INVALID, 'not a user name')
    if not on():
        raise Fail(sec.E_NOTEXIST, 'live updates are off')
    now = int(time.time())
    chans = channels(user, everything)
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


if __name__ == '__main__':
    import sys
    if sys.argv[1:] == ['serve']:
        serve()
