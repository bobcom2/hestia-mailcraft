"""Web apps for HestiaCP: a Node.js, Python, Go, Rust or other program behind a web domain.

Each app belongs to one web domain of one user. It runs as that user, as its own systemd service
(hestia-app-USER-DOMAIN): started at boot, restarted when it stops, logging to the journal, with a
memory limit, and unable to write outside its own folder. It is given a free local port (PORT, with
HOST=127.0.0.1); the domain's nginx proxy template "hestia-app" sends its visitors there (SSL, Let's
Encrypt, WebSockets, and the domain's own nginx includes kept).

Runtimes: node (the system's Node.js, or a version installed under /opt/hestia-runtimes/node),
python (a .venv in the app's folder, made with the system's Python or another python3.X), go (the
system's Go, or a version installed under /opt/hestia-runtimes/go; the app is built into one program,
by default "go build -o server ." and started as ./server), rust (the system's Rust, or a version
installed under /opt/hestia-runtimes/rust; built by "cargo build --release" and started as
./target/release/NAME) and custom (any command). Deploying (in the background): pull or clone the Git
repository when one is set, install the dependencies (npm ci, yarn, pnpm, pip, go mod download, cargo
fetch, or a command), run the build command, restart.

Settings: /usr/local/hestia/data/users/USER/apps/DOMAIN.conf (and .env: the app's environment,
root-only, read by systemd). Used by the v-*-web-app commands.
"""
import fcntl
import glob
import json
import os
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import time

HESTIA = '/usr/local/hestia'


def root_user():
    """The panel's admin: ROOT_USER in hestia.conf (named at install, not always 'admin')."""
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            return m.group(1) if m else 'admin'
    except OSError:
        return 'admin'
RUNTIMES_DIR = '/opt/hestia-runtimes'
LAUNCH_DIR = '/etc/hestia-apps'
UNIT_DIR = '/etc/systemd/system'
PORTS = range(31000, 32000)
TEMPLATE = 'hestia-app'
PAIR = re.compile(r"([A-Z0-9_]+)='([^']*)'")

E_ARGS, E_INVALID, E_NOTEXIST, E_EXISTS, E_FORBIDEN, E_CONNECT = 1, 2, 3, 4, 8, 15


class Fail(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# ------------------------------------------------------------------ names and places

def check_user(user):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', user or '') or not os.path.isfile('%s/data/users/%s/user.conf' % (HESTIA, user)):
        raise Fail(E_NOTEXIST, 'no such user: %s' % user)


def web_domains(user):
    out = {}
    try:
        with open('%s/data/users/%s/web.conf' % (HESTIA, user), encoding='utf-8') as f:
            for line in f:
                rec = dict(PAIR.findall(line))
                if rec.get('DOMAIN'):
                    out[rec['DOMAIN'].lower()] = rec
    except OSError:
        pass
    return out


def check_domain(user, domain):
    check_user(user)
    domain = (domain or '').strip().lower().rstrip('.')
    info = web_domains(user).get(domain)
    if not info:
        raise Fail(E_NOTEXIST, '%s is not a web domain of %s' % (domain, user))
    return domain, info


def unit_name(user, domain):
    return 'hestia-app-%s-%s' % (user, domain)


def conf_dir(user):
    return '%s/data/users/%s/apps' % (HESTIA, user)


def conf_path(user, domain):
    return '%s/%s.conf' % (conf_dir(user), domain)


def env_path(user, domain):
    return '%s/%s.env' % (conf_dir(user), domain)


def deploy_log(user, domain):
    return '%s/%s.deploy.log' % (conf_dir(user), domain)


def maint_log(user, domain):
    """The output of the app's maintenance commands (MAINT_BEFORE, MAINT_AFTER), the last time."""
    return '%s/%s.maint.log' % (conf_dir(user), domain)


def home(user):
    return pwd.getpwnam(user).pw_dir


def include_path(user, domain):
    """The nginx include the template reads the app's port from."""
    return '%s/conf/web/%s/hestia-app.conf' % (home(user), domain)


def read_app(user, domain):
    try:
        with open(conf_path(user, domain), encoding='utf-8') as f:
            return dict(PAIR.findall(f.read()))
    except OSError:
        return None


def write_app(user, domain, app):
    os.makedirs(conf_dir(user), mode=0o700, exist_ok=True)
    text = ''.join("%s='%s'\n" % (k, str(v).replace("'", '')) for k, v in sorted(app.items()))
    fd = os.open(conf_path(user, domain) + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(conf_path(user, domain) + '.new', conf_path(user, domain))


def all_apps():
    for path in glob.glob('%s/data/users/*/apps/*.conf' % HESTIA):
        user = path.split('/')[-3]
        domain = os.path.basename(path)[:-5]
        app = read_app(user, domain)
        if app:
            yield user, domain, app


class Lock:
    def __init__(self, user, domain):
        os.makedirs(conf_dir(user), mode=0o700, exist_ok=True)
        self.path = '%s/%s.lock' % (conf_dir(user), domain)

    def __enter__(self):
        self.f = open(self.path, 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        self.f.close()


# ------------------------------------------------------------------ runtimes

def node_versions():
    """{'system': '25.2.0', '22': '22.x.y', ...}: the system's Node.js and those installed here."""
    out = {}
    if os.path.exists('/usr/bin/node'):
        out['system'] = _version(['/usr/bin/node', '--version'])
    for d in sorted(glob.glob(RUNTIMES_DIR + '/node/*/bin/node')):
        major = d.split('/')[-3]
        out[major] = _version([d, '--version'])
    return out


def python_versions():
    """{'system': '3.10.12', '3.11': '3.11.x', ...}: the Pythons here that can make a venv."""
    out = {}
    if os.path.exists('/usr/bin/python3'):
        out['system'] = _version(['/usr/bin/python3', '--version'])
    for p in sorted(glob.glob('/usr/bin/python3.[0-9]*')):
        name = os.path.basename(p)[len('python'):]
        if re.fullmatch(r'3\.\d+', name):
            ok = subprocess.run([p, '-c', 'import venv, ensurepip'], capture_output=True).returncode == 0
            if ok:
                out[name] = _version([p, '--version'])
    return out


def go_versions():
    """{'system': '1.22.2', '1.25': '1.25.4', ...}: the system's Go and those installed here."""
    out = {}
    if os.path.exists('/usr/bin/go'):
        out['system'] = _go_version('/usr/bin/go')
    for d in sorted(glob.glob(RUNTIMES_DIR + '/go/*/bin/go'), key=lambda p: [int(x) for x in re.findall(r'\d+', p.split('/')[-3])]):
        name = d.split('/')[-3]
        if re.fullmatch(r'1\.\d+', name):
            out[name] = _go_version(d)
    return out


def _go_version(go):
    """go1.25.4 from the toolchain's VERSION file (or "go version": go version go1.25.4 linux/amd64)."""
    try:
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(go))), 'VERSION'), encoding='utf-8') as f:
            first = f.readline().strip()
        if first.startswith('go'):
            return first[2:]
    except OSError:
        pass
    try:
        words = subprocess.run([go, 'version'], capture_output=True, text=True, timeout=10).stdout.split()
        return words[2][2:] if len(words) > 2 and words[2].startswith('go') else '?'
    except (OSError, subprocess.SubprocessError):
        return '?'


def rust_versions():
    """{'system': '1.93.1', '1.100': '1.100.1', ...}: the system's Rust and those installed here."""
    out = {}
    if os.path.exists('/usr/bin/cargo') and rust_version('/usr/bin/rustc'):
        out['system'] = rust_version('/usr/bin/rustc')
    for d in glob.glob(RUNTIMES_DIR + '/rust/*/bin/rustc'):
        name = d.split('/')[-3]
        if re.fullmatch(r'1\.\d+', name):
            out[name] = rust_version(d) or '?'
    # by number, oldest first: 1.99 is before 1.100
    return dict(sorted(out.items(), key=lambda kv: 0 if kv[0] == 'system' else int(kv[0].split('.')[1])))


def rust_version(rustc):
    """1.100.1, from "rustc 1.100.1 (hash date)"; '' when it doesn't run (such as rustup's stand-in
    for a rustc root has none of)."""
    try:
        m = re.match(r'rustc (\d+\.\d+\.\d+)', subprocess.run([rustc, '--version'], capture_output=True, text=True, timeout=10).stdout)
    except (OSError, subprocess.SubprocessError):
        return ''
    return m.group(1) if m else ''


def _version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip().split()[-1].lstrip('v')
    except (OSError, subprocess.SubprocessError, IndexError):
        return '?'


def runtime_bin(runtime, version):
    """The folder the runtime's programs are in, for PATH."""
    if runtime == 'node' and version not in ('', 'system'):
        path = '%s/node/%s/bin' % (RUNTIMES_DIR, version)
        if not os.path.isdir(path):
            raise Fail(E_NOTEXIST, 'Node.js %s is not installed here' % version)
        return path
    if runtime == 'go' and version not in ('', 'system'):
        path = '%s/go/%s/bin' % (RUNTIMES_DIR, version)
        if not re.fullmatch(r'1\.\d+', version) or not os.path.isdir(path):
            raise Fail(E_NOTEXIST, 'Go %s is not installed here' % version)
        return path
    if runtime == 'rust' and version not in ('', 'system'):
        path = '%s/rust/%s/bin' % (RUNTIMES_DIR, version)
        if not re.fullmatch(r'1\.\d+', version) or not os.path.isdir(path):
            raise Fail(E_NOTEXIST, 'Rust %s is not installed here' % version)
        return path
    return ''


def python_bin(version):
    if version in ('', 'system'):
        return '/usr/bin/python3'
    path = '/usr/bin/python%s' % version
    if not re.fullmatch(r'3\.\d+', version) or not os.path.exists(path):
        raise Fail(E_NOTEXIST, 'Python %s is not installed here' % version)
    return path


def check_version(runtime, version):
    if runtime == 'node':
        if version not in node_versions():
            raise Fail(E_NOTEXIST, 'Node.js %s is not installed here (installed: %s)' % (version, ', '.join(node_versions()) or 'none'))
    elif runtime == 'python':
        if version not in python_versions():
            raise Fail(E_NOTEXIST, 'Python %s is not installed here (installed: %s)' % (version, ', '.join(python_versions()) or 'none'))
    elif runtime == 'go':
        if version not in go_versions():
            raise Fail(E_NOTEXIST, 'Go %s is not installed here (installed: %s; v-add-sys-go)' % (version, ', '.join(go_versions()) or 'none'))
    elif runtime == 'rust':
        if version not in rust_versions():
            raise Fail(E_NOTEXIST, 'Rust %s is not installed here (installed: %s; v-add-sys-rust)' % (version, ', '.join(rust_versions()) or 'none'))


# ------------------------------------------------------------------ ports

def free_port():
    used = {int(a.get('PORT') or 0) for _, _, a in all_apps()}
    for port in PORTS:
        if port in used:
            continue
        with socket.socket() as s:
            try:
                s.bind(('127.0.0.1', port))
            except OSError:
                continue
        return port
    raise Fail(E_EXISTS, 'no free port left for apps (%d-%d)' % (PORTS[0], PORTS[-1]))


# ------------------------------------------------------------------ the service

def env_lines(app, user, domain):
    """What the app gets in its environment besides the user's own variables."""
    path = []
    if app['RUNTIME'] == 'python':
        path.append(os.path.join(app['ROOT'], '.venv', 'bin'))
    rb = runtime_bin(app['RUNTIME'], app.get('VERSION', 'system'))
    if rb:
        path.append(rb)
    path += ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin']
    env = {'PORT': app['PORT'], 'HOST': '127.0.0.1', 'NODE_ENV': 'production', 'PATH': ':'.join(path),
           'HOME': home(user), 'APP_DOMAIN': domain,
           # planned server maintenance, for the app to show or act on (v-add-sys-maintenance)
           'HESTIA_MAINTENANCE_FILE': MAINT_PUBLIC,
           # yarn and pnpm through corepack: fetched without asking (nobody is there to answer)
           'COREPACK_ENABLE_DOWNLOAD_PROMPT': '0'}
    if app['RUNTIME'] == 'python':
        env['VIRTUAL_ENV'] = os.path.join(app['ROOT'], '.venv')
        env['PYTHONUNBUFFERED'] = '1'
    if app['RUNTIME'] == 'rust':
        # Built in the app's own folder, also when it is one package of a workspace above it
        env['CARGO_TARGET_DIR'] = os.path.join(app['ROOT'], 'target')
    return env


def write_service(user, domain, app):
    """The launcher and the unit, from the app's settings."""
    os.makedirs(LAUNCH_DIR, mode=0o755, exist_ok=True)
    launcher = '%s/%s-%s.sh' % (LAUNCH_DIR, user, domain)
    env = env_lines(app, user, domain)
    script = '#!/bin/sh\n# %s (HestiaCP web app: v-change-web-app writes this)\n' % domain
    # PORT, HOST, PATH and the like are the app's; NODE_ENV and PYTHONUNBUFFERED are defaults the
    # user's own variables (the panel's, through systemd's EnvironmentFile) may change
    defaults = ('NODE_ENV', 'PYTHONUNBUFFERED')
    script += ''.join('export %s=%s\n' % (k, shlex.quote(v)) for k, v in env.items() if k not in defaults)
    script += ''.join(': "${%s:=%s}"; export %s\n' % (k, v, k) for k, v in env.items() if k in defaults)
    # The home folder is read-only for the app: caches (npm's, pip's, Next.js's...) go to its
    # private /tmp instead
    script += ': "${XDG_CACHE_HOME:=/tmp/.cache}"; : "${npm_config_cache:=/tmp/.npm}"; export XDG_CACHE_HOME npm_config_cache\n'
    import hcp_scale
    if hcp_scale.scaling(app):
        # several workers from the start (uvicorn and gunicorn read WEB_CONCURRENCY), for the
        # autoscaler to add to and take from; a worker being stopped gets 20 seconds to finish
        script += ': "${WEB_CONCURRENCY:=%d}"; : "${UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN:=20}"; ' \
                  'export WEB_CONCURRENCY UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN\n' % hcp_scale.workers(app)[2]
    if hcp_scale.pooled(app):
        script += 'export DB_POOL_HOST=127.0.0.1 DB_POOL_PORT=%d\n' % hcp_scale.PGB_PORT
    script += 'cd %s || exit 1\nexec %s\n' % (shlex.quote(app['ROOT']), app['START'])
    _write(launcher, script, 0o755)
    unit = '''[Unit]
Description=Web app of {domain} ({user}, {runtime})
After=network.target
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
Type=simple
User={user}
Group={user}
WorkingDirectory={root}
EnvironmentFile=-{envfile}
Environment=PORT={port} HOST=127.0.0.1
ExecStart={launcher}
Restart=always
RestartSec=3
KillMode=mixed
TimeoutStopSec=20
SyslogIdentifier=app-{domain}
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={root}
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryMax={memory}M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
'''.format(domain=domain, user=user, runtime=app['RUNTIME'], root=_unit_path(app['ROOT']),
           envfile=_unit_path(env_path(user, domain)), port=app['PORT'], launcher=_unit_path(launcher),
           memory=int(app.get('MEMORY') or 512))
    _write('%s/%s.service' % (UNIT_DIR, unit_name(user, domain)), unit, 0o644)
    systemctl('daemon-reload')


def _unit_path(path):
    if re.search(r'[\s"\'\\%$]', path):
        raise Fail(E_INVALID, 'the path %s has characters a service can\'t take (spaces, quotes, %%, $)' % path)
    return path


def _write(path, text, mode):
    # Some of these files are in a folder the user owns (conf/web/DOMAIN): never through a link
    # planted there, and the file itself replaced, not followed
    tmp = path + '.new'
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    os.fchmod(fd, mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(tmp, path)


def systemctl(*args, check=False):
    r = subprocess.run(['systemctl'] + list(args), capture_output=True, text=True, timeout=120)
    if check and r.returncode != 0:
        raise Fail(E_CONNECT, 'systemctl %s: %s' % (' '.join(args), (r.stderr or r.stdout).strip()[:200]))
    return r


def status(user, domain):
    r = systemctl('show', unit_name(user, domain), '-p', 'ActiveState,SubState,MainPID,ActiveEnterTimestamp,MemoryCurrent,NRestarts,UnitFileState,Result')
    s = dict(line.split('=', 1) for line in r.stdout.splitlines() if '=' in line)
    mem = s.get('MemoryCurrent', '')
    import hcp_scale
    now = hcp_scale.live(domain)
    return {'STATE': s.get('ActiveState', ''), 'SUB': s.get('SubState', ''), 'PID': s.get('MainPID', '0'),
            'SINCE': s.get('ActiveEnterTimestamp', ''), 'MEMORY_MB': str(int(mem) // 1048576) if mem.isdigit() else '',
            'RESTARTS': s.get('NRestarts', '0'), 'BOOT': 'yes' if s.get('UnitFileState') == 'enabled' else 'no',
            'RESULT': s.get('Result', ''),
            # what the autoscaler last saw (hestia-app-autoscale.service)
            'WORKERS_NOW': now.get('WORKERS', ''), 'POOL_NOW': now.get('POOL', ''),
            'POOL_IN_USE': now.get('POOL_IN_USE', ''), 'POOL_WAITING': now.get('POOL_WAITING', '')}


CHAIN = 'HESTIA-APPS'


def _port_rules():
    """What the chain has to say, in order: (port, user id, what)."""
    try:
        nginx = [pwd.getpwnam('www-data').pw_uid]
    except KeyError:
        nginx = []
    out = []
    for port, user in sorted((int(a.get('PORT') or 0), u) for u, _, a in all_apps() if (a.get('PORT') or '').isdigit()):
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            continue
        out += [(port, owner, 'ACCEPT') for owner in [0, uid] + nginx] + [(port, None, 'REJECT')]
    return out


def sync_firewall():
    """Each app's port answers only nginx (www-data: the domain's visitors), the app's own user
    and root: another user of the server can't reach someone's app past its domain. The rules are
    in the chain HESTIA-APPS (iptables and ip6tables, OUTPUT, loopback, the apps' port range),
    written again whole from the apps' settings."""
    rules = _port_rules()
    for tool in ('iptables', 'ip6tables'):
        if not shutil.which(tool):
            continue
        run = lambda *a: subprocess.run([tool, '-w'] + list(a), capture_output=True, text=True)
        if run('-n', '-L', CHAIN).returncode != 0:
            run('-N', CHAIN)
        jump = ['OUTPUT', '-o', 'lo', '-p', 'tcp', '--dport', '%d:%d' % (PORTS[0], PORTS[-1]), '-j', CHAIN]
        if run('-C', *jump).returncode != 0:
            run('-I', *jump)
        run('-F', CHAIN)
        for port, owner, what in rules:
            if what == 'ACCEPT':
                run('-A', CHAIN, '-p', 'tcp', '--dport', str(port), '-m', 'owner', '--uid-owner', str(owner), '-j', 'ACCEPT')
            else:
                run('-A', CHAIN, '-p', 'tcp', '--dport', str(port), '-j', 'REJECT', '--reject-with', 'tcp-reset')
        # A port of the range no app has: nobody's
        run('-A', CHAIN, '-p', 'tcp', '-m', 'owner', '!', '--uid-owner', '0', '-j', 'REJECT', '--reject-with', 'tcp-reset')


def firewall_ok():
    """Whether the chain is there, jumped to, and has the rules of every app and of no other, for IPv4
    and IPv6 (the regular repair checks it: a firewall loaded from an older copy misses the newest apps,
    and their visitors then get the domain's own site instead)."""
    want = _port_rules()
    for tool in ('iptables', 'ip6tables'):
        if not shutil.which(tool):
            continue
        run = lambda *a: subprocess.run([tool, '-w'] + list(a), capture_output=True, text=True)
        if run('-C', 'OUTPUT', '-o', 'lo', '-p', 'tcp', '--dport', '%d:%d' % (PORTS[0], PORTS[-1]), '-j', CHAIN).returncode != 0:
            return False
        have, last = [], False
        for line in run('-S', CHAIN).stdout.splitlines():
            if not line.startswith('-A '):
                continue
            port, owner = re.search(r'--dport (\d+)', line), re.search(r'--uid-owner (\d+)', line)
            last = not port and '! --uid-owner 0' in line and '-j REJECT' in line
            if port:
                have.append((int(port.group(1)), int(owner.group(1)) if owner else None, 'ACCEPT' if '-j ACCEPT' in line else 'REJECT'))
        if have != want or not last:
            return False
    return True


def listening(port):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(('127.0.0.1', int(port))) == 0


# ------------------------------------------------------------------ nginx

def write_include(user, domain, port):
    path = include_path(user, domain)
    text = '# HestiaCP web app (v-add-web-app): the local port the "hestia-app" template proxies to\nset $hestia_app_port %d;\n' % int(port)
    _write(path, text, 0o644)
    os.chown(path, 0, 0)


def proxy_template(user, domain, name):
    r = subprocess.run([HESTIA + '/bin/v-change-web-domain-proxy-tpl', user, domain, name, '', 'yes'], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise Fail(E_CONNECT, 'the proxy template %s could not be set: %s' % (name, (r.stdout + r.stderr).strip()[:200]))


# Routing: the whole domain to the app (ROUTE all: the hestia-app template), or only listed paths
# (ROUTE paths: the domain keeps its template and site; these nginx includes send the paths on)
ROUTE_FILES = ('nginx.conf_hestia-app', 'nginx.ssl.conf_hestia-app')
MAINT_PUBLIC = '/var/lib/hestia-maintenance/public.json'
MAINT_URL = '/.well-known/hestia-maintenance.json'
MAINT_JS = '/var/lib/hestia-maintenance/hestia-maintenance.js'
MAINT_JS_URL = '/.well-known/hestia-maintenance.js'


def check_paths(text):
    """PATHS: prefixes (/api/) and exact paths (=/sellers.json), separated by spaces, commas or
    new lines; at most 50. '/' alone is the whole domain (ROUTE all)."""
    entries = [e for e in re.split(r'[\s,]+', text or '') if e]
    if not entries:
        raise Fail(E_INVALID, 'list at least one path (like /api/)')
    if len(entries) > 50:
        raise Fail(E_INVALID, 'at most 50 paths')
    for e in entries:
        if not re.fullmatch(r'=?/[A-Za-z0-9._~@+/-]*', e) or '//' in e or '/../' in e + '/':
            raise Fail(E_INVALID, 'not a path: %s (a prefix like /api/, or =/exact/path)' % e)
        if e == '/':
            raise Fail(E_INVALID, '/ is the whole domain: route the whole domain to the app instead')
    return ' '.join(dict.fromkeys(entries))


def route_text(app):
    lines = ['# HestiaCP web app (v-change-web-app ROUTE=paths): these paths go to the app on port %s;' % app['PORT'],
             '# the rest of the domain is its own site. Written again from the app\'s settings.']
    for e in app['PATHS'].split():
        exact = e.startswith('=')
        lines += ['location %s %s {' % ('=' if exact else '^~', e[1:] if exact else e),
                  '\tproxy_pass         http://127.0.0.1:%d;' % int(app['PORT']),
                  '\tproxy_http_version 1.1;',
                  '\tproxy_set_header   Host              $host;',
                  '\tproxy_set_header   X-Real-IP         $remote_addr;',
                  '\tproxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;',
                  '\tproxy_set_header   X-Forwarded-Proto $scheme;',
                  '\tproxy_set_header   X-Forwarded-Host  $host;',
                  '\tproxy_set_header   Upgrade           $http_upgrade;',
                  '\tproxy_set_header   Connection        $http_connection;',
                  '\t# pages uncompressed from the app (nginx compresses them), so a maintenance notice can be added',
                  '\tproxy_set_header   Accept-Encoding   "";',
                  '\tproxy_read_timeout 3600s;',
                  '\tproxy_send_timeout 300s;',
                  '}']
    lines += maint_location()
    return '\n'.join(lines) + '\n'


def maint_location():
    """Planned server maintenance as JSON, for the app's pages to show it their own way."""
    return ['location = %s {' % MAINT_URL,
            '\talias %s;' % MAINT_PUBLIC,
            '\tdefault_type application/json;',
            '\topen_file_cache off;  # rewritten as a new file: never an older copy',
            '\tadd_header Cache-Control "no-store" always;',
            '\tadd_header Access-Control-Allow-Origin "*" always;',
            '}',
            'location = %s {' % MAINT_JS_URL,
            '\talias %s;' % MAINT_JS,
            '\tdefault_type application/javascript;',
            '\topen_file_cache off;',
            '\tadd_header Cache-Control "no-cache" always;',
            '}']


def route_paths(user, domain):
    return [os.path.join(home(user), 'conf', 'web', domain, f) for f in ROUTE_FILES]


def write_routes(user, domain, app):
    """The app's routing files, as its settings say; nginx checked, put back as it was on refusal."""
    paths_mode = app.get('ROUTE') == 'paths'
    keep = {}
    for p in route_paths(user, domain) + [include_path(user, domain)]:
        try:
            with open(p, encoding='utf-8') as f:
                keep[p] = f.read()
        except OSError:
            keep[p] = None
    if paths_mode:
        for p in route_paths(user, domain):
            _write(p, route_text(app), 0o644)
            os.chown(p, 0, 0, follow_symlinks=False)
        _remove(include_path(user, domain))
    else:
        write_include(user, domain, app['PORT'])
        for p in route_paths(user, domain):
            _remove(p)
    r = subprocess.run(['nginx', '-t'], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        for p, text in keep.items():
            if text is None:
                _remove(p)
            else:
                _write(p, text, 0o644)
        raise Fail(E_INVALID, 'nginx refused the routes, put back as they were: %s' % (r.stderr.strip().splitlines() or [''])[-1][:200])


def _remove(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def reload_proxy():
    subprocess.run([HESTIA + '/bin/v-restart-proxy', 'yes'], capture_output=True, timeout=120)


def apply_route(user, domain, app):
    """Routing, files and template, as the app's settings say (after it was made or changed)."""
    write_routes(user, domain, app)
    current = web_domains(user).get(domain, {}).get('PROXY', '')
    if app.get('ROUTE') == 'paths':
        if current == TEMPLATE:
            before = app.get('PROXY_BEFORE') or 'default'
            proxy_template(user, domain, before if before != TEMPLATE else 'default')
        else:
            reload_proxy()
    elif current != TEMPLATE:
        app['PROXY_BEFORE'] = current or 'default'
        proxy_template(user, domain, TEMPLATE)
    else:
        reload_proxy()


# ------------------------------------------------------------------ running as the user

def as_user(user, app, argv, log, timeout=1800):
    """Run argv as the user, in the app's folder, with the app's runtime first in PATH; output
    goes to the deploy log. True when it worked."""
    env = env_lines(app, user, '')
    env.pop('APP_DOMAIN', None)
    env['LANG'] = 'C.UTF-8'
    cmd = ['runuser', '-u', user, '--', 'env', '-i'] + ['%s=%s' % kv for kv in env.items()] + argv
    log.write('$ %s\n' % ' '.join(shlex.quote(a) for a in argv))
    log.flush()
    try:
        r = subprocess.run(cmd, cwd=app['ROOT'] if os.path.isdir(app['ROOT']) else home(user), stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        log.write('(stopped after %d minutes)\n' % (timeout // 60))
        return False
    if r.returncode != 0:
        log.write('(exit code %d)\n' % r.returncode)
    return r.returncode == 0


def _venv_version(root):
    """The Python version a folder's .venv was made with ('' when that can't be told)."""
    try:
        with open(os.path.join(root, '.venv', 'pyvenv.cfg'), encoding='utf-8', errors='replace') as f:
            for line in f:
                key, _, value = line.partition('=')
                if key.strip() in ('version', 'version_info'):
                    return value.strip()
    except OSError:
        pass
    return ''


def _minor(version):
    """'3.14.3' -> '3.14'; '' when not a version (then nothing is made again for it)."""
    m = re.match(r'(\d+\.\d+)', version or '')
    return m.group(1) if m else ''


def install_steps(app):
    """The commands that install the app's dependencies, as the user, from the folder's files."""
    root, runtime, how = app['ROOT'], app['RUNTIME'], app.get('INSTALL', 'auto')
    if how == 'none':
        return []
    if how not in ('', 'auto'):
        return [['/bin/sh', '-c', how]]
    has = lambda f: os.path.exists(os.path.join(root, f))
    if runtime == 'node':
        if not has('package.json'):
            return []
        if has('pnpm-lock.yaml'):
            return [['pnpm', 'install', '--frozen-lockfile']]
        if has('yarn.lock'):
            return [['yarn', 'install', '--frozen-lockfile']]
        if has('package-lock.json') or has('npm-shrinkwrap.json'):
            return [['npm', 'ci']]
        return [['npm', 'install']]
    if runtime == 'python':
        steps = []
        py = python_bin(app.get('VERSION', 'system'))
        if not has('.venv/bin/python'):
            # (also a venv whose Python is gone, such as 3.10 after a move to Ubuntu 26.04)
            steps.append([py, '-m', 'venv', '--clear', '.venv'] if has('.venv') else [py, '-m', 'venv', '.venv'])
        elif '' != _minor(_venv_version(root)) != _minor(_version([py, '--version'])) != '':
            # Made by another Python (the system's moved on): its packages are not found any more
            steps.append([py, '-m', 'venv', '--clear', '.venv'])
        steps.append(['.venv/bin/python', '-m', 'pip', 'install', '--upgrade', 'pip'])
        if has('requirements.txt'):
            steps.append(['.venv/bin/python', '-m', 'pip', 'install', '-r', 'requirements.txt'])
        elif has('pyproject.toml') or has('setup.py'):
            steps.append(['.venv/bin/python', '-m', 'pip', 'install', '.'])
        return steps
    if runtime == 'go':
        # The modules, fetched before the build (which is the BUILD command: go build -o server .)
        return [['go', 'mod', 'download']] if has('go.mod') else []
    if runtime == 'rust':
        # The crates, fetched before the build (which is the BUILD command: cargo build --release);
        # with a Cargo.lock, exactly those
        return [['cargo', 'fetch'] + (['--locked'] if has('Cargo.lock') else [])] if has('Cargo.toml') else []
    return []


RUST_START = './target/release/server'


def rust_start(app):
    """After a Rust build: whether the program START runs was built (cargo names it after the package).
    When START is still the default and the build made one program of another name, START becomes that
    one. Returns ('ok' | 'changed' | 'missing', the programs that are there)."""
    m = re.match(r'(?:\./)?target/release/([\w.-]+)(?=\s|$)', app.get('START', ''))
    if not m:
        return 'ok', []
    built = []
    try:
        with os.scandir(os.path.join(app['ROOT'], 'target', 'release')) as it:
            for e in it:
                if re.fullmatch(r'[\w-]+', e.name) and e.is_file(follow_symlinks=False) and e.stat(follow_symlinks=False).st_mode & 0o100:
                    built.append(e.name)
    except OSError:
        pass
    if m.group(1) in built:
        return 'ok', built
    if app['START'] == RUST_START and len(built) == 1:
        app['START'] = './target/release/' + built[0]
        return 'changed', built
    return 'missing', sorted(built)


def git_top(user, root):
    """The Git checkout the app's folder is in: the folder itself or a folder above it, never
    above the user's web/DOMAIN folder (nor out of the home). '' when there is none."""
    h = os.path.realpath(home(user))
    d = os.path.realpath(root)
    parts = os.path.relpath(d, h).split(os.sep) if (d + '/').startswith(h + '/') else []
    # stop at /home/USER/web/DOMAIN when the app is under it, else at the home itself
    floor = os.path.join(h, *parts[:2]) if parts[:1] == ['web'] and len(parts) >= 2 else h
    while (d + '/').startswith(floor + '/'):
        g = os.path.join(d, '.git')
        if os.path.isdir(g) and not os.path.islink(g):
            return d
        if d == floor:
            break
        d = os.path.dirname(d)
    return ''


def check_root(user, root):
    """The app's folder: inside the user's home, not through a link out of it."""
    h = home(user)
    root = os.path.normpath(root or '')
    if not root.startswith(h + '/') or '..' in root.split('/'):
        raise Fail(E_INVALID, 'the app\'s folder must be inside %s' % h)
    real = os.path.realpath(root) if os.path.exists(root) else os.path.realpath(os.path.dirname(root))
    if not (real + '/').startswith(os.path.realpath(h) + '/'):
        raise Fail(E_INVALID, 'the app\'s folder leads out of %s' % h)
    _unit_path(root)
    return root


SETTINGS = ('VERSION', 'ROOT', 'START', 'INSTALL', 'BUILD', 'MEMORY', 'GIT_URL', 'GIT_BRANCH', 'ROUTE', 'PATHS',
            'MAINT_NOTICE', 'MAINT_BEFORE', 'MAINT_AFTER',
            # heavy traffic (hcp_scale): workers that follow the load, a database pool
            'SCALE', 'WORKERS', 'WORKERS_MIN', 'WORKERS_MAX', 'POOL', 'POOL_DB', 'POOL_SIZE', 'POOL_MAX')
# The settings the running service is made from: changing one of these restarts the app
SERVICE_SETTINGS = ('VERSION', 'ROOT', 'START', 'MEMORY', 'SCALE', 'WORKERS', 'WORKERS_MIN', 'POOL')


def check_setting(user, key, value):
    """A setting as given (the panel's form or the command line), checked; returns it as kept."""
    value = (value or '').strip()
    if key == 'PATHS':
        # (a list: one path a line is fine here)
        if '\0' in value or len(value) > 4000:
            raise Fail(E_INVALID, 'PATHS: at most 4000 characters')
        return check_paths(value) if value else ''
    if '\n' in value or '\r' in value or '\0' in value or len(value) > 500:
        raise Fail(E_INVALID, '%s: one line, at most 500 characters' % key)
    if key == 'ROOT':
        return check_root(user, value)
    if key == 'START':
        if not value:
            raise Fail(E_INVALID, 'the start command is empty')
        return value
    if key == 'MEMORY':
        if not value.isdigit() or not 64 <= int(value) <= 16384:
            raise Fail(E_INVALID, 'MEMORY is in MB, from 64 to 16384')
        return value
    if key == 'GIT_URL':
        if value and not re.fullmatch(r'(https://[\w.@:/~+-]+|git@[\w.-]+:[\w./~+-]+|ssh://[\w.@:/~+-]+)', value):
            raise Fail(E_INVALID, 'the Git address is an https://, ssh:// or git@host:path one')
        return value
    if key == 'GIT_BRANCH':
        if value and not re.fullmatch(r'[\w./-]{1,100}', value):
            raise Fail(E_INVALID, 'not a branch name: %s' % value)
        return value
    if key == 'MAINT_NOTICE':
        value = value or 'auto'
        if value not in ('auto', 'bar', 'own', 'off'):
            raise Fail(E_INVALID, "MAINT_NOTICE is auto (chosen from the app's build), bar (HestiaCP's bar on the app's pages), own (the app shows it) or off")
        return value
    if key == 'ROUTE':
        if value not in ('all', 'paths'):
            raise Fail(E_INVALID, 'ROUTE is all (the whole domain) or paths (only the listed ones)')
        return value
    return value


def read_env(user, domain):
    try:
        with open(env_path(user, domain), encoding='utf-8') as f:
            return f.read()
    except OSError:
        return ''


def check_env(text):
    """The app's variables: KEY=value lines (comments and empty lines kept), as systemd reads them."""
    out = []
    for n, line in enumerate(text.replace('\r\n', '\n').split('\n'), 1):
        s = line.strip()
        if not s or s.startswith('#'):
            out.append(s)
            continue
        m = re.fullmatch(r'(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)', s)
        if not m:
            raise Fail(E_INVALID, 'line %d is not NAME=value' % n)
        if m.group(1) in ('PORT', 'HOST', 'PATH', 'HOME', 'VIRTUAL_ENV'):
            raise Fail(E_INVALID, '%s is set for the app and can\'t be changed (line %d)' % (m.group(1), n))
        out.append('%s=%s' % (m.group(1), m.group(2)))
    if len('\n'.join(out)) > 65536:
        raise Fail(E_INVALID, 'the variables are too long (64 KB at most)')
    return '\n'.join(out).strip() + '\n'


STARTERS = {
    # A small app that works as it is: a page and a JSON endpoint, listening where it must
    'node': {
        'start': 'npm start',
        'files': {
            'package.json': """{
  "name": "my-app",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "start": "node server.js"
  }
}
""",
            'server.js': """// Your app. It must listen on 127.0.0.1 and the port in $PORT (the panel sets both).
const http = require("http");

const port = process.env.PORT || 3000;
const host = process.env.HOST || "127.0.0.1";

http.createServer((req, res) => {
  if (req.url === "/api/hello") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify({ hello: "world", node: process.version }));
  }
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><title>It works</title>
<h1>Your Node.js app is running</h1>
<p>Node.js ${process.version}. Edit <code>server.js</code> (or connect a Git repository) and Deploy.</p>
<p>Try <a href="/api/hello">/api/hello</a>.</p>`);
}).listen(port, host, () => console.log(`listening on ${host}:${port}`));
""",
        },
    },
    'next': {
        'start': 'npm start',
        'build': 'npm run build',
        'memory': '1024',
        'env': 'NEXT_TELEMETRY_DISABLED=1\n',
        'files': {
            'package.json': """{
  "name": "my-next-app",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "dev": "next dev",
    "build": "next build",
    "start": "next start -H 127.0.0.1 -p ${PORT:-3000}"
  },
  "dependencies": {
    "next": "^16",
    "react": "^19",
    "react-dom": "^19"
  }
}
""",
            'next.config.mjs': """/** @type {import('next').NextConfig} */
const nextConfig = {};

export default nextConfig;
""",
            'app/layout.js': """export const metadata = { title: "It works" };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "system-ui, sans-serif", margin: "3rem" }}>{children}</body>
    </html>
  );
}
""",
            'app/page.js': """export default function Home() {
  return (
    <main>
      <h1>Your Next.js app is running</h1>
      <p>
        Edit <code>app/page.js</code> (or connect a Git repository) and Deploy: it installs, builds
        and restarts.
      </p>
      <p>
        Try <a href="/api/hello">/api/hello</a>.
      </p>
    </main>
  );
}
""",
            'app/api/hello/route.js': """export function GET() {
  return Response.json({ hello: "world", node: process.version });
}
""",
        },
    },
    'go': {
        'start': './server',
        'build': 'go build -o server .',
        'files': {
            'go.mod': 'module my-app\n\ngo 1.21\n',
            '.gitignore': '/server\n',
            'main.go': """// Your app. It must listen on 127.0.0.1 and the port in $PORT (the panel sets both).
// Deploy builds it (go build -o server .) and starts ./server.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	host := os.Getenv("HOST")
	if host == "" {
		host = "127.0.0.1"
	}

	http.HandleFunc("/api/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"hello": "world", "go": runtime.Version()})
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><title>It works</title>
<h1>Your Go app is running</h1>
<p>%s. Edit <code>main.go</code> (or connect a Git repository) and Deploy: it builds and restarts.</p>
<p>Try <a href="/api/hello">/api/hello</a>.</p>`, runtime.Version())
	})

	addr := host + ":" + port
	log.Printf("listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
""",
        },
    },
    'rust': {
        'start': './target/release/server',
        'build': 'cargo build --release',
        'files': {
            'Cargo.toml': """[package]
name = "server"
version = "0.1.0"
edition = "2021"

[dependencies]
axum = "0.8"
serde_json = "1"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread", "signal"] }
""",
            '.gitignore': '/target\n',
            'src/main.rs': """// Your app. It must listen on 127.0.0.1 and the port in $PORT (the panel sets both).
// Deploy builds it (cargo build --release) and starts ./target/release/server: "server" is the
// package's name in Cargo.toml.
use axum::{response::Html, routing::get, Json, Router};
use serde_json::{json, Value};
use std::env;
use tokio::signal::unix::{signal, SignalKind};

async fn home() -> Html<&'static str> {
    Html(
        r#"<!doctype html><title>It works</title>
<h1>Your Rust app is running</h1>
<p>Edit <code>src/main.rs</code> (or connect a Git repository) and Deploy: it builds and restarts.</p>
<p>Try <a href="/api/hello">/api/hello</a>.</p>"#,
    )
}

async fn hello() -> Json<Value> {
    Json(json!({ "hello": "world", "app": env!("CARGO_PKG_VERSION") }))
}

// A restart or a stop: the requests being answered are finished first
async fn stopped() {
    if let Ok(mut term) = signal(SignalKind::terminate()) {
        term.recv().await;
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = env::var("PORT").unwrap_or_else(|_| "8080".into());

    let app = Router::new()
        .route("/", get(home))
        .route("/api/hello", get(hello));

    let listener = tokio::net::TcpListener::bind(format!("{host}:{port}")).await?;
    println!("listening on {}", listener.local_addr()?);
    axum::serve(listener, app).with_graceful_shutdown(stopped()).await
}
""",
        },
    },
    'flask': {
        'start': 'gunicorn app:app --bind 127.0.0.1:$PORT --workers 2',
        'files': {
            'requirements.txt': 'flask>=3,<4\ngunicorn>=23,<24\n',
            'app.py': """# Your app. gunicorn (the start command) serves it on 127.0.0.1 and the port in $PORT.
import sys

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/")
def home():
    return (
        "<!doctype html><title>It works</title>"
        "<h1>Your Flask app is running</h1>"
        f"<p>Python {sys.version.split()[0]}. Edit <code>app.py</code> (or connect a Git repository) and Deploy.</p>"
        '<p>Try <a href="/api/hello">/api/hello</a>.</p>'
    )


@app.route("/api/hello")
def hello():
    return jsonify(hello="world", python=sys.version.split()[0])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
""",
        },
    },
}


def write_starter(user, domain, app, kind):
    """A starter app in the app's folder, only when it is empty; files the user owns. Written
    without following links (the folder is the user's)."""
    if kind not in STARTERS:
        raise Fail(E_INVALID, 'no starter %s (%s)' % (kind, ', '.join(STARTERS)))
    root = check_root(user, app['ROOT'])
    if not os.path.isdir(root) or os.path.islink(root):
        raise Fail(E_NOTEXIST, 'the app\'s folder %s is missing' % root)
    if os.listdir(root):
        raise Fail(E_EXISTS, 'the app\'s folder is not empty: the starter goes in an empty one only')
    pw = pwd.getpwnam(user)
    for name, text in STARTERS[kind]['files'].items():
        # Each folder on the way: made here (the folder was empty), never through a link
        dirfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in name.split('/')[:-1]:
                try:
                    os.mkdir(part, 0o755, dir_fd=dirfd)
                    os.chown(part, pw.pw_uid, pw.pw_gid, dir_fd=dirfd, follow_symlinks=False)
                except FileExistsError:
                    pass
                sub = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dirfd)
                os.close(dirfd)
                dirfd = sub
            leaf = name.split('/')[-1]
            fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dirfd)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(text)
            os.chown(leaf, pw.pw_uid, pw.pw_gid, dir_fd=dirfd, follow_symlinks=False)
        finally:
            os.close(dirfd)
    return STARTERS[kind]


def log_action(user, text):
    subprocess.run([HESTIA + '/bin/v-log-action', user, 'Info', 'Web', text], capture_output=True)
