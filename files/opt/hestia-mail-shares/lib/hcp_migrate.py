"""Moving a HestiaCP user to another HestiaCP server, with everything this kit adds.

HestiaCP's own backup and restore (v-backup-user, v-restore-user) carry a user's web domains, mail,
databases, DNS zones, cron jobs and home folder, but not what this kit keeps beside them: the shares
of mailboxes and folders, the names of the organisation's contact list, MailCraft's personal
accounts and their policy, the web apps, the web firewall, the email alerts, the login codes by
email and the Cloudflare zones. A migration carries both, from this server (the source) to another
one (the target) that has the kit too, over SSH as root with a key of its own.

The policy (MIGRATION.md says it at length):

  1. check   reads both servers and changes nothing. Every later stage checks again.
  2. copy    makes an ordinary backup of the user here, restores it there, and puts this kit's
             additions in place there. The user keeps working here; there, the cron jobs are
             suspended and the web apps stopped, and the Cloudflare zones are not handed over.
  3. sync    copies again what changed here since (web files, home folder, mail, databases, this
             kit's additions). As often as wanted, before finish.
  4. finish  the cut-over: here the user's web domains and cron jobs are suspended, everything is
             copied one last time, and there the cron jobs and web apps start and the Cloudflare
             zones are taken over. The DNS zones here are pointed at the target's addresses.
  5. sync    after finish, copies only the mail that still arrived here (old DNS answers).
  cancel     before finish: deletes the copy on the target, which this migration made (never a
             user it didn't make). The source was never changed.
  rollback   after finish: undoes the cut-over here (web domains, cron jobs, DNS records,
             Cloudflare) and suspends it there again. Mail delivered there since stays there.

The source user is never deleted: that is the administrator's own last step, once the move is
known to be good. A user is in at most one migration at a time. The target's host key is pinned
when the server is added (v-add-migration-host); a changed key stops every migration to it.

State: /usr/local/hestia/data/migration (hosts.json, the key, known_hosts; jobs/USER.json and
jobs/USER.log here; incoming/USER.json on the target, which says which source made its copy).
"""
import fcntl
import glob
import hashlib
import io
import ipaddress
import json
import os
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

HESTIA = '/usr/local/hestia'
BIN = HESTIA + '/bin'


def root_user():
    """The panel's admin: ROOT_USER in hestia.conf (named at install, not always 'admin')."""
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            return m.group(1) if m else 'admin'
    except OSError:
        return 'admin'
DIR = HESTIA + '/data/migration'
KEY = DIR + '/id_ed25519'
KNOWN = DIR + '/known_hosts'
HOSTS = DIR + '/hosts.json'
JOBS = DIR + '/jobs'
INCOMING = DIR + '/incoming'
KIT = '/opt/hestia-mail-shares'
SHARES_STATE = '/var/lib/hestia-mail-shares'
POLICY = SHARES_STATE + '/accounts-policy'
RELAY = '/var/lib/jmap-proxy/relay'
CF_DIR = HESTIA + '/data/cloudflare'

E_ARGS, E_INVALID, E_NOTEXIST, E_EXISTS, E_FORBIDEN, E_CONNECT, E_DISK = 1, 2, 3, 4, 8, 15, 19
PAIR = re.compile(r"([A-Z0-9_]+)='([^']*)'")
USER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')
HOST_RE = re.compile(r'(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?')

STAGES = ('checked', 'copying', 'copied', 'syncing', 'finishing', 'finished', 'rolling-back', 'cancelling', 'cancelled', 'failed')
# Files of a user's HestiaCP data folder that this kit adds (the backup carries none of them)
USER_FILES = ('twofa-email', 'alerts.conf', 'web-firewall.conf', 'cloudflare.conf')
# Files of a mail domain's conf folder that this kit adds (the backup carries them, the restore drops them)
MAIL_FILES = ('shares', 'shared-folders', 'names')
# What a zone's state keeps about the last copy to Cloudflare: dropped, so the target copies afresh
CF_VOLATILE = ('FINGERPRINT', 'SYNCED', 'CHECKED', 'CONFLICTS', 'SKIPPED', 'ACTIVATION_CHECK', 'ACTIVATION_NOTE')


class Fail(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def run_main(main):
    try:
        if os.geteuid() != 0:
            raise Fail(E_FORBIDEN, 'run as root')
        main(sys.argv[1:])
    except Fail as e:
        print('Error: %s' % e)
        sys.exit(e.code)


# ------------------------------------------------------------------ small things

def now():
    return int(time.time())


def read_text(path, default=''):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError:
        return default


def write_text(path, text, mode=0o600, uid=None, gid=None):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', mode)
    if uid is not None:
        os.chown(path + '.new', uid, gid if gid is not None else uid)
    os.replace(path + '.new', path)


def read_json(path, default=None):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def write_json(path, data, mode=0o600):
    write_text(path, json.dumps(data, indent=2, sort_keys=True) + '\n', mode)


def records(path, key):
    """A HestiaCP .conf of KEY='value' lines: {key value: {fields}}."""
    out = {}
    for line in read_text(path).splitlines():
        rec = dict(PAIR.findall(line))
        if rec.get(key):
            out[rec[key]] = rec
    return out


def conf(path):
    return dict(PAIR.findall(read_text(path)))


def hestia_conf():
    return conf(HESTIA + '/conf/hestia.conf')


def run(argv, input=None, timeout=None, check=True):
    p = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        name = os.path.basename(argv[0]) if argv else '?'
        raise Fail(E_CONNECT if name in ('ssh', 'rsync') else (p.returncode if 0 < p.returncode < 256 else 1),
                   '%s: %s' % (name, (p.stdout + p.stderr).strip()[-600:] or 'exit %d' % p.returncode))
    return p


def v(*args, check=True, timeout=None):
    """A HestiaCP command here."""
    return run([BIN + '/' + args[0]] + [str(a) for a in args[1:]], check=check, timeout=timeout)


def v_json(*args):
    p = v(*args, check=False)
    if p.returncode != 0:
        return {}
    try:
        return json.loads(p.stdout or '{}')
    except ValueError:
        return {}


def check_user(user):
    if not USER_RE.fullmatch(user or '') or not os.path.isfile('%s/data/users/%s/user.conf' % (HESTIA, user)):
        raise Fail(E_NOTEXIST, 'no such user: %s' % user)


def check_host(host):
    host = (host or '').strip().lower().rstrip('.')
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not HOST_RE.fullmatch(host):
        raise Fail(E_INVALID, 'not a host name or IP address: %s' % host)
    return host


def user_data(user):
    return '%s/data/users/%s' % (HESTIA, user)


def home(user):
    return pwd.getpwnam(user).pw_dir


def log_action(user, text, level='Info'):
    subprocess.run([BIN + '/v-log-action', user, level, 'System', text], capture_output=True)


def me():
    return socket.getfqdn() or socket.gethostname()


# ------------------------------------------------------------------ the target servers

def hosts():
    data = read_json(HOSTS)
    return data if isinstance(data, dict) else {}


def ensure_key():
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    os.chmod(DIR, 0o700)
    if not os.path.exists(KEY):
        run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'hestia-migration@' + me(), '-f', KEY])
    return read_text(KEY + '.pub').strip()


def fingerprints(lines):
    out = []
    for line in lines:
        p = run(['ssh-keygen', '-lf', '-'], input=line + '\n', check=False)
        if p.returncode == 0 and p.stdout.strip():
            parts = p.stdout.split()
            out.append('%s %s' % (parts[-1].strip('()'), parts[1]))
    return out


def known_name(host, port):
    return host if int(port) == 22 else '[%s]:%d' % (host, int(port))


def add_host(host, port=22):
    host = check_host(host)
    port = int(port or 22)
    if not 0 < port < 65536:
        raise Fail(E_INVALID, 'bad port')
    pub = ensure_key()
    p = run(['ssh-keyscan', '-T', '10', '-p', str(port), '-t', 'ed25519,ecdsa,rsa', host], check=False, timeout=40)
    lines = [l for l in p.stdout.splitlines() if l and not l.startswith('#')]
    if not lines:
        raise Fail(E_CONNECT, 'no SSH server answered at %s port %d' % (host, port))
    name = known_name(host, port)
    keep = [l for l in read_text(KNOWN).splitlines() if l and l.split(' ', 1)[0] != name]
    write_text(KNOWN, '\n'.join(keep + lines) + '\n', 0o600)
    data = hosts()
    data[host] = {'PORT': port, 'ADDED': now(), 'FINGERPRINTS': fingerprints(lines)}
    write_json(HOSTS, data)
    return pub, data[host]


def delete_host(host):
    host = check_host(host)
    data = hosts()
    if host not in data:
        raise Fail(E_NOTEXIST, 'no such migration server: %s' % host)
    busy = [j['USER'] for j in all_jobs() if j.get('HOST') == host and j.get('STAGE') in ('copying', 'syncing', 'finishing', 'rolling-back', 'cancelling')]
    if busy:
        raise Fail(E_EXISTS, 'a migration to %s is running (%s)' % (host, ', '.join(busy)))
    name = known_name(host, data[host].get('PORT', 22))
    keep = [l for l in read_text(KNOWN).splitlines() if l and l.split(' ', 1)[0] != name]
    write_text(KNOWN, '\n'.join(keep) + ('\n' if keep else ''), 0o600)
    del data[host]
    write_json(HOSTS, data)


class Remote:
    """A target server, reached as root with the migration key and its pinned host key."""

    def __init__(self, host):
        self.host = check_host(host)
        info = hosts().get(self.host)
        if not info:
            raise Fail(E_NOTEXIST, '%s is not a migration server here (v-add-migration-host)' % self.host)
        self.port = int(info.get('PORT', 22))
        self.opts = ['-i', KEY, '-p', str(self.port), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                     '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + KNOWN,
                     '-o', 'ConnectTimeout=20', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=6',
                     '-o', 'LogLevel=ERROR']

    def ssh(self, command, input=None, check=True, timeout=None):
        return run(['ssh'] + self.opts + ['root@' + self.host, command], input=input, check=check, timeout=timeout)

    def sh(self, *argv, check=True, timeout=None):
        return self.ssh(' '.join(shlex.quote(str(a)) for a in argv), check=check, timeout=timeout)

    def v(self, *args, check=True, timeout=None):
        return self.sh(BIN + '/' + args[0], *args[1:], check=check, timeout=timeout)

    def v_json(self, *args):
        p = self.v(*args, check=False, timeout=300)
        if p.returncode != 0:
            return {}
        try:
            return json.loads(p.stdout or '{}')
        except ValueError:
            return {}

    def read(self, path):
        p = self.sh('cat', path, check=False, timeout=60)
        return p.stdout if p.returncode == 0 else ''

    def read_json(self, path):
        try:
            data = json.loads(self.read(path) or '{}')
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def write(self, path, text, mode='600'):
        folder = os.path.dirname(path)
        self.ssh('umask 077 && mkdir -p %s && cat > %s.new && chmod %s %s.new && mv -f %s.new %s' % (
            (shlex.quote(folder),) + (shlex.quote(path),) + (mode,) + (shlex.quote(path),) * 3), input=text, timeout=60)

    def exists(self, path):
        return self.sh('test', '-e', path, check=False, timeout=60).returncode == 0

    def rsync(self, source, target, extra=(), timeout=None):
        e = 'ssh ' + ' '.join(shlex.quote(o) for o in self.opts)
        return run(['rsync', '-aH', '--partial', '-e', e] + list(extra) + [source, 'root@%s:%s' % (self.host, target)], timeout=timeout)


# ------------------------------------------------------------------ jobs

def job_path(user):
    return '%s/%s.json' % (JOBS, user)


def log_path(user):
    return '%s/%s.log' % (JOBS, user)


def read_job(user):
    job = read_json(job_path(user))
    return job if isinstance(job, dict) and job.get('USER') == user else None


def all_jobs():
    out = []
    for path in sorted(glob.glob(JOBS + '/*.json')):
        job = read_json(path)
        if isinstance(job, dict) and job.get('USER'):
            out.append(job)
    return out


def save_job(job):
    job['UPDATED'] = now()
    write_json(job_path(job['USER']), job)


class JobLock:
    """One run per user at a time (a second one is told so at once)."""

    def __init__(self, user):
        os.makedirs(JOBS, mode=0o700, exist_ok=True)
        self.f = open('%s/%s.lock' % (JOBS, user), 'w')

    def __enter__(self):
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Fail(E_EXISTS, 'a migration of this user is running now')
        return self

    def __exit__(self, *exc):
        self.f.close()


class Log:
    def __init__(self, user, job):
        self.user, self.job = user, job

    def __call__(self, text):
        line = time.strftime('%Y-%m-%d %H:%M:%S ') + text
        with open(log_path(self.user), 'a', encoding='utf-8') as f:
            f.write(line + '\n')
        os.chmod(log_path(self.user), 0o600)
        if sys.stdout.isatty():
            print(text, flush=True)

    def step(self, text):
        self.job['STEP'] = text
        save_job(self.job)
        self(text)


# ------------------------------------------------------------------ what the user has here

def local_objects(user):
    d = user_data(user)
    return {
        'web': records(d + '/web.conf', 'DOMAIN'),
        'mail': records(d + '/mail.conf', 'DOMAIN'),
        'dns': records(d + '/dns.conf', 'DOMAIN'),
        'db': records(d + '/db.conf', 'DB'),
        'cron': records(d + '/cron.conf', 'JOB'),
    }


def nat_of(ip):
    n = conf('%s/data/ips/%s' % (HESTIA, ip)).get('NAT', '')
    return n or ip


def user_cloudflare_zones(user, dns_domains):
    zones = read_json(CF_DIR + '/zones.json')
    if not isinstance(zones, dict):
        return {}
    return {z: e for z, e in zones.items() if z in dns_domains and isinstance(e, dict) and (e.get('OWNER') or 'server') in ('server', user)}


def addon_summary(user):
    """What of this kit the user has (shown by check; tells whether the target needs the kit)."""
    obj = local_objects(user)
    out = []
    h = home(user)
    for d in obj['mail']:
        for name in MAIL_FILES:
            if read_text('%s/conf/mail/%s/%s' % (h, d, name)).strip():
                out.append('%s of %s' % (name, d))
    for name in USER_FILES:
        if read_text('%s/%s' % (user_data(user), name)).strip():
            out.append(name)
    apps = sorted(os.path.basename(p)[:-5] for p in glob.glob(user_data(user) + '/apps/*.conf'))
    if apps:
        out.append('web apps: ' + ', '.join(apps))
    cf = user_cloudflare_zones(user, obj['dns'])
    if cf:
        out.append('Cloudflare zones: ' + ', '.join(sorted(cf)))
    if relay_files(user, obj['mail']):
        out.append('MailCraft personal accounts')
    if policy_lines(user, obj['mail']):
        out.append('MailCraft personal accounts policy')
    return out


def mail_addresses(user, mail_domains):
    out = []
    for d in mail_domains:
        for acc in records('%s/mail/%s.conf' % (user_data(user), d), 'ACCOUNT'):
            out.append('%s@%s' % (acc, d))
    return out


def relay_files(user, mail_domains):
    out = []
    for addr in mail_addresses(user, mail_domains):
        p = os.path.join(RELAY, hashlib.sha256(addr.lower().encode()).hexdigest() + '.json')
        if os.path.isfile(p):
            out.append(p)
    return out


def policy_lines(user, mail_domains):
    out = []
    for line in read_text(POLICY).splitlines():
        f = line.split()
        if len(f) != 3:
            continue
        if (f[0] == 'user' and f[1] == user) or (f[0] == 'domain' and f[1] in mail_domains) or \
           (f[0] == 'mailbox' and f[1].rpartition('@')[2] in mail_domains):
            out.append(line)
    return out


# ------------------------------------------------------------------ this kit's additions, as one file

def export_addons(user, path):
    """A tar of this kit's additions of USER (see the import below for where each goes)."""
    check_user(user)
    obj = local_objects(user)
    h = home(user)
    manifest = {'USER': user, 'SOURCE': me(), 'CREATED': now(), 'MAIL': sorted(obj['mail']), 'DNS': sorted(obj['dns']),
                'WEB': sorted(obj['web'])}
    buf = open(path + '.new', 'wb')
    os.chmod(path + '.new', 0o600)
    with tarfile.open(fileobj=buf, mode='w') as tar:
        def add_bytes(name, data, mode=0o600):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, now()
            tar.addfile(info, io.BytesIO(data))

        def add_file(name, source):
            with open(source, 'rb') as f:
                add_bytes(name, f.read(), os.stat(source).st_mode & 0o777)

        for d in obj['mail']:
            for name in MAIL_FILES:
                p = '%s/conf/mail/%s/%s' % (h, d, name)
                if os.path.isfile(p):
                    add_file('mail/%s/%s' % (d, name), p)
        for name in USER_FILES:
            p = '%s/%s' % (user_data(user), name)
            if os.path.isfile(p):
                add_file('user/' + name, p)
        for p in sorted(glob.glob(user_data(user) + '/apps/*.conf') + glob.glob(user_data(user) + '/apps/*.env')):
            add_file('apps/' + os.path.basename(p), p)
        for p in relay_files(user, obj['mail']):
            add_file('relay/' + os.path.basename(p), p)
        add_bytes('policy.txt', ('\n'.join(policy_lines(user, obj['mail'])) + '\n').encode())
        zones = user_cloudflare_zones(user, obj['dns'])
        proxy = read_json(CF_DIR + '/proxy.json')
        proxy = {d: o for d, o in (proxy.items() if isinstance(proxy, dict) else []) if
                 any(d == z or d.endswith('.' + z) for z in zones)}
        add_bytes('cloudflare.json', json.dumps({'zones': zones, 'proxy': proxy}, indent=2).encode())
        add_bytes('manifest.json', json.dumps(manifest, indent=2).encode())
    buf.close()
    os.replace(path + '.new', path)
    return manifest


def _members(tar):
    """The tar's regular files by name, refusing anything odd (it comes from another server), and
    their modes (without set-id bits)."""
    out, modes = {}, {}
    for m in tar.getmembers():
        if not m.isfile() or m.name.startswith('/') or '..' in m.name.split('/') or m.size > 64 * 1024 * 1024:
            raise Fail(E_INVALID, 'unexpected entry in the additions file: %s' % m.name)
        out[m.name] = tar.extractfile(m).read()
        modes[m.name] = (m.mode & 0o777) or 0o600
    return out, modes


def _kit_lib(name):
    sys.path.insert(0, KIT + '/lib')
    return __import__(name)


def _owner_like(path):
    st = os.stat(path)
    return st.st_uid, st.st_gid


def import_addons(user, path, action='copy', log=print):
    """On the target: put this kit's additions of USER in place (action copy, again on every sync);
    finish starts the web apps and takes the Cloudflare zones over; release undoes finish."""
    check_user(user)
    marker = read_json('%s/%s.json' % (INCOMING, user))
    if not marker:
        raise Fail(E_FORBIDEN, '%s was not made here by a migration (no %s/%s.json)' % (user, INCOMING, user))
    if action == 'release':
        return release_addons(user, marker, log)
    with tarfile.open(path) as tar:
        files, modes = _members(tar)
    manifest = json.loads(files.get('manifest.json', b'{}'))
    if manifest.get('USER') != user:
        raise Fail(E_INVALID, 'the additions file is of another user')
    obj = local_objects(user)
    h = home(user)
    uid = pwd.getpwnam(user).pw_uid

    # The mail domains' shares, shared folders and names, then the shares applied (Dovecot ACLs, proxy)
    for name, data in files.items():
        if not name.startswith('mail/'):
            continue
        _, domain, leaf = name.split('/', 2)
        if domain not in obj['mail'] or leaf not in MAIL_FILES:
            log('skipped %s: %s is not a mail domain of %s here' % (leaf, domain, user))
            continue
        folder = '%s/conf/mail/%s' % (h, domain)
        like = folder + '/aliases' if os.path.exists(folder + '/aliases') else folder
        o_uid, o_gid = _owner_like(like)
        write_text('%s/%s' % (folder, leaf), data.decode('utf-8'), modes[name], o_uid, o_gid)
    for domain in obj['mail']:
        if os.path.exists(BIN + '/v-rebuild-mail-account-shares'):
            v('v-rebuild-mail-account-shares', user, domain, check=False)

    # The user's own settings of this kit
    for name in USER_FILES:
        data = files.get('user/' + name)
        if data is not None:
            write_text('%s/%s' % (user_data(user), name), data.decode('utf-8'), 0o600 if name == 'cloudflare.conf' else modes['user/' + name])

    # MailCraft: personal accounts (sealed with the owner's password, which came with the mail) and policy
    if any(n.startswith('relay/') for n in files):
        os.makedirs(RELAY, mode=0o700, exist_ok=True)
        r_uid, r_gid = _owner_like(RELAY)
        for name, data in files.items():
            if name.startswith('relay/') and re.fullmatch(r'relay/[0-9a-f]{64}\.json', name):
                write_text(os.path.join(RELAY, name[6:]), data.decode('utf-8'), 0o600, r_uid, r_gid)
    lines = [l for l in files.get('policy.txt', b'').decode('utf-8').splitlines() if len(l.split()) == 3]
    if lines or os.path.exists(POLICY):
        keys = {l.rsplit(' ', 1)[0] for l in lines}
        keep = [l for l in read_text(POLICY).splitlines() if l.strip() and l.rsplit(' ', 1)[0] not in keys]
        os.makedirs(SHARES_STATE, exist_ok=True)
        write_text(POLICY, '\n'.join(keep + lines) + '\n', 0o644)
    for cmd in ('v-rebuild-mail-directory', 'v-rebuild-mailcraft-accounts', 'v-rebuild-web-firewall'):
        if os.path.exists(BIN + '/' + cmd):
            v(cmd, check=False)

    # Web apps: settings, environment, service and routing; started only at finish
    apps = sorted(n[5:-5] for n in files if n.startswith('apps/') and n.endswith('.conf'))
    if apps:
        ap = _kit_lib('hcp_apps')
        for domain in apps:
            if domain not in obj['web']:
                log('skipped the web app of %s: not a web domain of %s here' % (domain, user))
                continue
            app = dict(PAIR.findall(files['apps/%s.conf' % domain].decode('utf-8')))
            old = ap.read_app(user, domain) or {}
            port = old.get('PORT') or app.get('PORT')
            taken = {a.get('PORT') for u, d, a in ap.all_apps() if (u, d) != (user, domain)}
            if not port or port in taken or (not old and ap.listening(int(port))):
                port = str(ap.free_port())
            app['PORT'] = port
            ap.write_app(user, domain, app)
            env = files.get('apps/%s.env' % domain)
            if env is not None:
                write_text(ap.env_path(user, domain), env.decode('utf-8'), 0o600)
            elif not os.path.exists(ap.env_path(user, domain)):
                write_text(ap.env_path(user, domain), '', 0o600)
            try:
                ap.check_version(app.get('RUNTIME', 'custom'), app.get('VERSION', 'system'))
            except Exception as e:  # noqa: BLE001
                log('the web app of %s needs %s %s, which is not on this server: %s' % (domain, app.get('RUNTIME'), app.get('VERSION'), e))
            ap.write_service(user, domain, app)
            ap.apply_route(user, domain, app)
            ap.write_app(user, domain, app)
            if not marker.get('LIVE'):
                ap.systemctl('disable', '--now', ap.unit_name(user, domain))
        ap.sync_firewall()
        ap.reload_proxy()

    # Cloudflare: kept aside until finish (the source keeps the zones in step until then)
    write_json('%s/%s.cloudflare.json' % (INCOMING, user), json.loads(files.get('cloudflare.json', b'{}') or b'{}'))
    if marker.get('LIVE'):
        _take_cloudflare(user, log)

    if action == 'finish':
        marker['LIVE'] = now()
        write_json('%s/%s.json' % (INCOMING, user), marker)
        if apps:
            ap = _kit_lib('hcp_apps')
            for domain in apps:
                if ap.read_app(user, domain):
                    ap.systemctl('enable', '--now', ap.unit_name(user, domain))
        _take_cloudflare(user, log)
    return manifest


def _take_cloudflare(user, log):
    pending = read_json('%s/%s.cloudflare.json' % (INCOMING, user))
    zones = pending.get('zones') or {}
    if not zones:
        return
    cf = _kit_lib('hcp_cloudflare')
    server_token = bool(cf.read_conf(None).get('TOKEN'))
    took = []
    with cf.State() as st:
        for z, entry in zones.items():
            entry = {k: val for k, val in entry.items() if k not in CF_VOLATILE}
            if (entry.get('OWNER') or 'server') == 'server' and not server_token:
                log('Cloudflare zone %s is in the old server\'s own Cloudflare account and this server has no token: set one '
                    '(SECURITY > Cloudflare), then v-update-cloudflare-zones %s --force' % (z, z))
            st.zones[z] = entry
            took.append(z)
        st.save()
    proxy = pending.get('proxy') or {}
    if proxy:
        data = cf.read_proxy()
        data.update(proxy)
        cf.write_proxy(data)
    for z in took:
        p = v('v-update-cloudflare-zones', z, '--force', check=False, timeout=600)
        log('Cloudflare zone %s taken over%s' % (z, '' if p.returncode == 0 else ': ' + (p.stdout + p.stderr).strip()[:300]))


def release_addons(user, marker, log):
    """Rollback on the target: web apps stopped, Cloudflare zones let go, cron jobs suspended."""
    marker.pop('LIVE', None)
    write_json('%s/%s.json' % (INCOMING, user), marker)
    ap = _kit_lib('hcp_apps') if glob.glob(user_data(user) + '/apps/*.conf') else None
    if ap:
        for u, d, a in list(ap.all_apps()):
            if u == user:
                ap.systemctl('disable', '--now', ap.unit_name(user, d))
    pending = read_json('%s/%s.cloudflare.json' % (INCOMING, user))
    zones = pending.get('zones') or {}
    if zones:
        cf = _kit_lib('hcp_cloudflare')
        with cf.State() as st:
            for z in zones:
                st.zones.pop(z, None)
            st.save()
        log('Cloudflare zones let go: ' + ', '.join(sorted(zones)))
    return {}


# ------------------------------------------------------------------ check

def _ver(text):
    return tuple(int(x) for x in re.findall(r'\d+', text or '')[:3]) or (0,)


def _names(data):
    """Template names from a v-list-web-templates* json answer (a list, or a map)."""
    if isinstance(data, dict):
        return set(data)
    if isinstance(data, list):
        return {str(x) for x in data}
    return set()


def check(user, host, resuming=False):
    """[(level, text)], level ok | warn | fail. Changes nothing."""
    out = []

    def say(level, text):
        out.append((level, text))

    check_user(user)
    uconf = conf(user_data(user) + '/user.conf')
    obj = local_objects(user)
    hc = hestia_conf()
    if uconf.get('SUSPENDED') == 'yes':
        say('fail', '%s is suspended here: unsuspend the user first' % user)
    say('ok', '%s here: %d web, %d mail, %d DNS domains, %d databases, %d cron jobs, %s MB' % (
        user, len(obj['web']), len(obj['mail']), len(obj['dns']), len(obj['db']), len(obj['cron']), uconf.get('U_DISK', '?')))
    if 'local' not in (hc.get('BACKUP_SYSTEM') or '').split(','):
        say('fail', 'local backups are off here (BACKUP_SYSTEM): the migration is made from a local backup')
    else:
        say('ok', 'one ordinary backup of %s is made here (kept and rotated like the nightly ones, and sent to the '
                  'remote backup places set up here: %s)' % (user, hc.get('BACKUP_SYSTEM')))
    need_mb = int(re.sub(r'\D', '', uconf.get('U_DISK', '0')) or 0)
    backup_dir = hc.get('BACKUP') or '/backup'
    try:
        free_mb = shutil.disk_usage(backup_dir).free // (1024 * 1024)
        if free_mb < need_mb * 1.2 + 200:
            say('fail', 'not enough free space in %s here: %d MB free, about %d MB needed' % (backup_dir, free_mb, need_mb * 1.2 + 200))
    except OSError:
        say('warn', 'could not read the free space of %s' % backup_dir)
    for cmd in ('rsync', 'ssh', 'ssh-keygen'):
        if not shutil.which(cmd):
            say('fail', '%s is not installed here' % cmd)
    addons = addon_summary(user)

    job = read_job(user)
    if job and job.get('STAGE') not in ('cancelled', 'checked', 'failed') and job.get('HOST') != host and not resuming:
        say('fail', '%s is already being moved to %s (stage %s)' % (user, job.get('HOST'), job.get('STAGE')))

    try:
        r = Remote(host)
    except Fail as e:
        say('fail', str(e))
        return out
    p = r.ssh('true', check=False, timeout=60)
    if p.returncode != 0:
        msg = (p.stdout + p.stderr).strip()
        if 'Host key verification failed' in msg or 'REMOTE HOST IDENTIFICATION HAS CHANGED' in msg:
            say('fail', 'the SSH host key of %s is not the one pinned when it was added: stopped (if the server was '
                        'reinstalled, add it again and compare the fingerprints)' % host)
        else:
            say('fail', 'cannot sign in to %s as root with the migration key: %s. Add this server\'s key (v-list-migration-hosts) '
                        'to /root/.ssh/authorized_keys there' % (host, msg[-300:]))
        return out
    say('ok', 'signed in to %s as root' % host)
    rc = conf_from_text(r.read(HESTIA + '/conf/hestia.conf'))
    if not rc.get('VERSION'):
        say('fail', '%s is not a HestiaCP server' % host)
        return out
    if _ver(rc['VERSION'])[:2] < _ver(hc.get('VERSION'))[:2]:
        say('fail', 'HestiaCP there is older (%s) than here (%s): update it first' % (rc['VERSION'], hc.get('VERSION')))
    else:
        say('ok', 'HestiaCP %s there (%s here)' % (rc['VERSION'], hc.get('VERSION')))
    if not r.exists(BIN + '/v-import-migration-addons'):
        if addons:
            say('fail', 'this kit is not installed there, and %s uses it (%s): install it there first' % (user, '; '.join(addons)))
        else:
            say('fail', 'this kit is not installed there (v-import-migration-addons): install it there first')
    elif addons:
        say('ok', 'additions of this kit to carry: ' + '; '.join(addons))
    if r.sh('command', '-v', 'rsync', check=False).returncode != 0:
        say('fail', 'rsync is not installed there')

    exists = r.v('v-list-user', user, 'json', check=False).returncode == 0
    marker = r.read_json('%s/%s.json' % (INCOMING, user))
    ours = bool(marker) and marker.get('SOURCE') == me()
    if exists and not ours:
        say('fail', 'there is already a user %s there, which this migration did not make' % user)
    elif exists:
        say('ok' if resuming else 'warn', 'the copy of %s there was made by this migration (%s)' % (user, time.strftime('%Y-%m-%d %H:%M', time.localtime(marker.get('CREATED', 0)))))
    elif r.sh('getent', 'passwd', user, check=False).returncode == 0:
        say('fail', 'there is a system account %s there (not a HestiaCP user)' % user)

    for kind, key in (('web', 'WEB_SYSTEM'), ('mail', 'MAIL_SYSTEM'), ('dns', 'DNS_SYSTEM')):
        if obj[kind] and not rc.get(key):
            say('fail', '%s has %s domains and %s has no %s' % (user, kind, host, key))
    db_types = {d.get('TYPE') for d in obj['db'].values()}
    for t in sorted(db_types - set((rc.get('DB_SYSTEM') or '').split(',')) - {None, ''}):
        say('fail', '%s has %s databases and %s has no %s' % (user, t, host, t))
    if obj['web']:
        tpl = _names(r.v_json('v-list-web-templates', 'json'))
        prx = _names(r.v_json('v-list-web-templates-proxy', 'json')) if rc.get('PROXY_SYSTEM') else set()
        bck = _names(r.v_json('v-list-web-templates-backend', 'json')) if rc.get('WEB_BACKEND') else set()
        for d, w in sorted(obj['web'].items()):
            for field, have, what in (('TPL', tpl, 'web template'), ('PROXY', prx, 'proxy template'), ('BACKEND', bck, 'PHP (backend) template')):
                name = w.get(field)
                if name and have and name not in have:
                    say('warn', '%s uses the %s %s, which is not there' % (d, what, name))
    pkg = uconf.get('PACKAGE')
    if pkg and pkg not in _names(r.v_json('v-list-user-packages', 'json')):
        say('warn', 'the package %s is not there (the user keeps its limits)' % pkg)
    apps = glob.glob(user_data(user) + '/apps/*.conf')
    if apps and r.exists(BIN + '/v-list-sys-runtimes'):
        rt = r.v_json('v-list-sys-runtimes', 'json')
        for p in apps:
            a = conf(p)
            if a.get('VERSION', 'system') not in ('system', '') and a.get('RUNTIME') in ('node', 'python', 'go', 'rust'):
                have = set(rt.get(a['RUNTIME']) or {})
                if a['VERSION'] not in have:
                    say('warn', 'the web app of %s uses %s %s, which is not on %s (%s there)' % (
                        os.path.basename(p)[:-5], a['RUNTIME'], a['VERSION'], host,
                        {'node': 'v-add-sys-nodejs', 'go': 'v-add-sys-go', 'rust': 'v-add-sys-rust'}.get(a['RUNTIME'], 'its python3.X and python3.X-venv packages')))
    if any(mail.get('WEBMAIL') == 'mailcraft' for mail in obj['mail'].values()) and not r.exists(SHARES_STATE + '/webmail-client'):
        say('warn', 'MailCraft is not a webmail client there (v-add-sys-mailcraft there)')
    cf = user_cloudflare_zones(user, obj['dns'])
    if any((e.get('OWNER') or 'server') == 'server' for e in cf.values()):
        if 'TOKEN=' not in r.read(HESTIA + '/conf/cloudflare.conf'):
            say('warn', 'Cloudflare zones of %s are in this server\'s Cloudflare account and %s has no Cloudflare token: '
                        'set the same account there before finish' % (user, host))
    df = r.sh('df', '-Pk', '/home', rc.get('BACKUP') or '/backup', check=False).stdout.splitlines()[1:]
    for line in df:
        f = line.split()
        if len(f) >= 6:
            free = int(f[3]) // 1024
            if free < need_mb * 1.3 + 300:
                say('fail', 'not enough free space on %s there: %d MB free, about %d MB needed' % (f[5], free, need_mb * 1.3 + 300))
    if not any(level == 'fail' for level, _ in out):
        say('ok', 'ready to copy')
    return out


def conf_from_text(text):
    return dict(PAIR.findall(text or ''))


# ------------------------------------------------------------------ copying

def remote_backup_dir(r):
    return conf_from_text(r.read(HESTIA + '/conf/hestia.conf')).get('BACKUP') or '/backup'


def ip_map(user, r):
    """Each public (and local) address of the user's web domains here -> the same domain's there."""
    out = {}
    there = r.v_json('v-list-web-domains', user, 'json')
    ips = r.v_json('v-list-sys-ips', 'json')
    for d, w in local_objects(user)['web'].items():
        t = (there.get(d) or {}).get('IP')
        if not t or not w.get('IP'):
            continue
        t_pub = ((ips.get(t) or {}).get('NAT') or t)
        for s in {w['IP'], nat_of(w['IP'])}:
            if s != t_pub:
                out[s] = t_pub
    return out


def copy_addons(user, r, job, log, action='copy'):
    path = '%s/%s.addons.tar' % (JOBS, user)
    export_addons(user, path)
    r.rsync(path, '%s/%s.addons.tar' % (INCOMING, user))
    p = r.v('v-import-migration-addons', user, '%s/%s.addons.tar' % (INCOMING, user), action, check=False, timeout=1800)
    for line in (p.stdout + p.stderr).strip().splitlines():
        log('  there: ' + line)
    if p.returncode != 0:
        raise Fail(E_INVALID, 'the additions could not be put in place there')
    os.unlink(path)


def sync_files(user, r, log, mail_delete=True):
    obj = local_objects(user)
    h = home(user)
    for d in sorted(obj['web']):
        src = '%s/web/%s/' % (h, d)
        if os.path.isdir(src):
            log('  web files of %s' % d)
            r.rsync(src, src, ['--delete', '--exclude=/logs', '--exclude=/stats'])
    if os.path.isdir(h + '/mail/'):
        log('  mail')
        r.rsync(h + '/mail/', h + '/mail/', ['--delete'] if mail_delete else [])
    log('  home folder')
    r.rsync(h + '/', h + '/', ['--exclude=/web', '--exclude=/mail', '--exclude=/conf', '--exclude=/tmp', '--exclude=/.cache'])


def sync_databases(user, r, log):
    obj = local_objects(user)
    tmp = remote_backup_dir(r) + '/migration-' + user
    for db, rec in sorted(obj['db'].items()):
        log('  database %s (%s)' % (db, rec.get('TYPE')))
        out = v('v-dump-database', user, db, 'file', 'gzip', timeout=None).stdout.strip().splitlines()
        dump = out[-1] if out else ''
        if not dump.startswith('/') or not os.path.isfile(dump):
            raise Fail(E_NOTEXIST, 'the dump of %s was not made' % db)
        try:
            r.sh('mkdir', '-p', '-m', '700', tmp)
            r.rsync(dump, tmp + '/')
            there = '%s/%s' % (tmp, os.path.basename(dump))
            r.ssh('gunzip -f %s' % shlex.quote(there), timeout=None)
            r.v('v-import-database', user, db, there[:-3], timeout=None)
        finally:
            os.unlink(dump)
            r.sh('rm', '-rf', tmp, check=False)


def do_copy(user, host, job, log):
    r = Remote(host)
    hc = hestia_conf()
    log.step('making a backup of %s here' % user)
    v('v-backup-user', user, 'no', timeout=None)
    last = list(records(user_data(user) + '/backup.conf', 'BACKUP'))[-1:]
    backup = last[0] if last else ''
    path = os.path.join(hc.get('BACKUP') or '/backup', backup)
    if not backup or not os.path.isfile(path):
        raise Fail(E_NOTEXIST, 'the backup was not made (see %s/%s.log)' % (hc.get('BACKUP') or '/backup', user))
    job['BACKUP'] = backup
    log('  %s (%d MB)' % (backup, os.path.getsize(path) // (1024 * 1024)))

    marker = {'USER': user, 'SOURCE': me(), 'CREATED': now(), 'BACKUP': backup}
    old = r.read_json('%s/%s.json' % (INCOMING, user))
    if old.get('SOURCE') == me():
        marker['CREATED'] = old.get('CREATED', marker['CREATED'])
    r.write('%s/%s.json' % (INCOMING, user), json.dumps(marker, indent=2) + '\n')

    there_dir = remote_backup_dir(r)
    log.step('sending the backup to %s' % host)
    r.rsync(path, there_dir + '/')
    log.step('restoring %s there' % user)
    try:
        p = r.v('v-restore-user', user, backup, timeout=None, check=False)
        for line in (p.stdout + p.stderr).strip().splitlines()[-40:]:
            log('  there: ' + line)
        if p.returncode != 0:
            raise Fail(E_INVALID, 'the restore failed there (exit %d)' % p.returncode)
    finally:
        r.sh('rm', '-f', there_dir + '/' + backup, check=False)

    log.step('suspending the cron jobs there until finish')
    r.v('v-suspend-cron-jobs', user, 'yes', check=False)
    log.step("putting this kit's additions in place there")
    copy_addons(user, r, job, log)
    verify(user, r, log)
    job['IPS'] = ip_map(user, r)
    log('  addresses: ' + (', '.join('%s -> %s' % kv for kv in sorted(job['IPS'].items())) or 'the same'))


def verify(user, r, log):
    obj = local_objects(user)
    for kind, cmd in (('web', 'v-list-web-domains'), ('mail', 'v-list-mail-domains'), ('dns', 'v-list-dns-domains'), ('db', 'v-list-databases')):
        if not obj[kind]:
            continue
        there = set(r.v_json(cmd, user, 'json'))
        missing = sorted(set(obj[kind]) - there)
        if missing:
            raise Fail(E_NOTEXIST, '%s missing there after the restore: %s' % (kind, ', '.join(missing)))
    log('  checked: every web, mail and DNS domain and database is there')


# ------------------------------------------------------------------ finish, late mail, rollback, cancel

def point_dns(user, ips, log):
    """The user's DNS zones here: records at an address here pointed at the same one there."""
    changes = []
    if not ips:
        return changes
    for d in sorted(local_objects(user)['dns']):
        recs = v_json('v-list-dns-records', user, d, 'json')
        for rid, rec in recs.items():
            t, val = rec.get('TYPE'), rec.get('VALUE', '')
            new = val
            if t in ('A', 'AAAA') and val in ips:
                new = ips[val]
            elif t == 'TXT' and 'ip4:' in val:
                new = re.sub(r'ip4:([0-9.]+)', lambda m: 'ip4:' + ips.get(m.group(1), m.group(1)), val)
            if new == val:
                continue
            p = v('v-change-dns-record', user, d, rid, rec.get('RECORD', '@'), t, new, rec.get('PRIORITY', ''), 'no', rec.get('TTL', ''), check=False)
            if p.returncode == 0:
                changes.append({'DOMAIN': d, 'ID': rid, 'RECORD': rec.get('RECORD', '@'), 'TYPE': t, 'OLD': val, 'NEW': new,
                                'PRIORITY': rec.get('PRIORITY', ''), 'TTL': rec.get('TTL', '')})
                log('  %s %s %s: %s -> %s' % (d, rec.get('RECORD'), t, val, new))
            else:
                log('  %s %s %s could not be changed: %s' % (d, rec.get('RECORD'), t, (p.stdout + p.stderr).strip()[:200]))
    if changes:
        v('v-restart-dns', check=False)
    return changes


def do_finish(user, host, job, log, keep_dns=False):
    r = Remote(host)
    obj = local_objects(user)
    log.step('suspending the web domains and cron jobs of %s here' % user)
    job['SUSPENDED_WEB'] = [d for d, w in sorted(obj['web'].items()) if w.get('SUSPENDED') != 'yes']
    job['SUSPENDED_CRON'] = [j for j, c in sorted(obj['cron'].items()) if c.get('SUSPENDED') != 'yes']
    save_job(job)
    for d in job['SUSPENDED_WEB']:
        v('v-suspend-web-domain', user, d, 'no', check=False)
    v('v-restart-web', check=False)
    v('v-restart-proxy', check=False)
    for j in job['SUSPENDED_CRON']:
        v('v-suspend-cron-job', user, j, 'no', check=False)
    v('v-restart-cron', check=False)
    job['FINISH_STARTED'] = now()
    log.step('copying everything one last time')
    sync_files(user, r, log)
    sync_databases(user, r, log)
    log.step('starting %s there' % user)
    r.v('v-unsuspend-cron-jobs', user, 'yes', check=False)
    copy_addons(user, r, job, log, 'finish')
    cf = user_cloudflare_zones(user, obj['dns'])
    if cf:
        job['CLOUDFLARE'] = cf
        save_job(job)
        cfm = _kit_lib('hcp_cloudflare')
        with cfm.State() as st:
            for z in cf:
                st.zones.pop(z, None)
            st.save()
        log('  Cloudflare zones handed over: ' + ', '.join(sorted(cf)))
    if not keep_dns:
        log.step('pointing the DNS zones here at %s' % host)
        job['DNS_CHANGES'] = point_dns(user, job.get('IPS') or ip_map(user, r), log)
    job['FINISHED'] = now()


def late_mail(user, host, job, log):
    """After finish: mail that still arrived here, copied there (only messages it doesn't have)."""
    r = Remote(host)
    h = home(user)
    since = int(job.get('FINISH_STARTED') or job.get('FINISHED') or 0) - 120
    mine = {}
    for path in glob.glob(h + '/mail/*/*/*/*') + glob.glob(h + '/mail/*/*/.*/*/*'):
        rel = os.path.relpath(path, h + '/mail')
        parts = rel.split('/')
        if parts[-2] not in ('cur', 'new') or not os.path.isfile(path):
            continue
        try:
            if os.lstat(path).st_mtime < since:
                continue
        except OSError:
            continue
        mine[(parts[0], parts[1], parts[-1].split(':', 1)[0])] = rel
    if not mine:
        log('  no mail arrived here since finish')
        return 0
    p = r.ssh("cd %s && find . -type f \\( -path '*/cur/*' -o -path '*/new/*' \\) -printf '%%P\\n'" % shlex.quote(h + '/mail'), timeout=None)
    there = set()
    for rel in p.stdout.splitlines():
        parts = rel.split('/')
        if len(parts) >= 4:
            there.add((parts[0], parts[1], parts[-1].split(':', 1)[0]))
    # a message copied by an earlier run and deleted there since is not copied again
    before = set(job.get('LATE') or [])
    picked = {key: rel for key, rel in mine.items() if key not in there and '/'.join(key) not in before}
    todo = sorted(picked.values())
    if todo:
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write('\n'.join(todo) + '\n')
        try:
            r.rsync(h + '/mail/', h + '/mail/', ['--files-from=' + f.name])
        finally:
            os.unlink(f.name)
    job['LATE'] = sorted(before | {'/'.join(k) for k in picked})
    log('  %d message(s) that arrived here since finish copied there' % len(todo))
    return len(todo)


def do_rollback(user, host, job, log):
    r = Remote(host)
    log.step('suspending %s there again' % user)
    r.v('v-suspend-cron-jobs', user, 'yes', check=False)
    p = r.v('v-import-migration-addons', user, '-', 'release', check=False, timeout=600)
    for line in (p.stdout + p.stderr).strip().splitlines():
        log('  there: ' + line)
    log.step('putting %s back here' % user)
    for c in reversed(job.get('DNS_CHANGES') or []):
        v('v-change-dns-record', user, c['DOMAIN'], c['ID'], c['RECORD'], c['TYPE'], c['OLD'], c.get('PRIORITY', ''), 'no', c.get('TTL', ''), check=False)
        log('  %s %s %s back to %s' % (c['DOMAIN'], c['RECORD'], c['TYPE'], c['OLD']))
    if job.get('DNS_CHANGES'):
        v('v-restart-dns', check=False)
    if job.get('CLOUDFLARE'):
        cfm = _kit_lib('hcp_cloudflare')
        with cfm.State() as st:
            for z, e in job['CLOUDFLARE'].items():
                st.zones[z] = {k: val for k, val in e.items() if k not in CF_VOLATILE}
            st.save()
        for z in job['CLOUDFLARE']:
            v('v-update-cloudflare-zones', z, '--force', check=False, timeout=600)
        log('  Cloudflare zones taken back: ' + ', '.join(sorted(job['CLOUDFLARE'])))
    for d in job.get('SUSPENDED_WEB') or []:
        v('v-unsuspend-web-domain', user, d, 'no', check=False)
    v('v-restart-web', check=False)
    v('v-restart-proxy', check=False)
    for j in job.get('SUSPENDED_CRON') or []:
        v('v-unsuspend-cron-job', user, j, 'no', check=False)
    v('v-restart-cron', check=False)
    for k in ('DNS_CHANGES', 'CLOUDFLARE', 'SUSPENDED_WEB', 'SUSPENDED_CRON', 'FINISHED', 'FINISH_STARTED'):
        job.pop(k, None)
    log('  mail delivered to %s since finish stays there: it is not copied back' % host)


def do_cancel(user, host, job, log):
    r = Remote(host)
    marker = r.read_json('%s/%s.json' % (INCOMING, user))
    if marker and marker.get('SOURCE') != me():
        raise Fail(E_FORBIDEN, 'the user %s there was not made by a migration from here: left as it is' % user)
    if marker.get('LIVE'):
        raise Fail(E_FORBIDEN, '%s is live there (finish was run): use rollback, then cancel' % user)
    if marker and r.v('v-list-user', user, 'json', check=False).returncode == 0:
        log.step('deleting the copy of %s there' % user)
        r.v('v-delete-user', user, 'yes', timeout=None)
    r.sh('rm', '-f', '%s/%s.json' % (INCOMING, user), '%s/%s.cloudflare.json' % (INCOMING, user),
         '%s/%s.addons.tar' % (INCOMING, user), check=False)
    log('  %s here was not changed' % user)


# ------------------------------------------------------------------ the stages, as one entry point

def migrate(user, host, action, keep_dns=False):
    check_user(user)
    host = check_host(host)
    if action not in ('check', 'copy', 'sync', 'finish', 'rollback', 'cancel'):
        raise Fail(E_INVALID, 'ACTION is check, copy, sync, finish, rollback or cancel')
    with JobLock(user):
        job = read_job(user)
        if job and job.get('HOST') != host and job.get('STAGE') not in ('cancelled', 'checked', 'failed', None):
            raise Fail(E_EXISTS, '%s is being moved to %s (stage %s): cancel that first' % (user, job['HOST'], job['STAGE']))
        if not job or job.get('HOST') != host or job.get('STAGE') in ('cancelled',):
            job = {'USER': user, 'HOST': host, 'STAGE': 'new', 'CREATED': now(), 'HISTORY': []}
        log = Log(user, job)
        stage = job.get('STAGE', 'new')
        done = job.get('DONE') or []  # the stages reached: copy, finish

        allowed = {
            'check': True,
            'copy': 'finish' not in done,
            'sync': 'copy' in done,
            'finish': 'copy' in done and 'finish' not in done,
            'rollback': 'finish' in done,
            'cancel': 'finish' not in done,
        }
        if not allowed[action]:
            why = {'copy': 'finish was run: use rollback first', 'sync': 'copy was not run yet',
                   'finish': 'copy was not run yet' if 'copy' not in done else 'finish was run already',
                   'rollback': 'finish was not run', 'cancel': 'finish was run: use rollback first'}[action]
            raise Fail(E_INVALID, '%s: %s' % (action, why))

        if action != 'check' or stage == 'new':
            log('--- %s of %s to %s (from %s) ---' % (action, user, host, me()))
        report = check(user, host, resuming='copy' in done) if action in ('check', 'copy', 'sync', 'finish') else []
        job['CHECK'] = report
        job['CHECKED'] = now()
        for level, text in report:
            if action == 'check' or level != 'ok':
                log('  [%s] %s' % (level, text))
        fails = [t for l, t in report if l == 'fail']
        if action == 'check':
            if stage in ('new', 'failed', 'checked'):
                job['STAGE'] = 'checked'
            save_job(job)
            return report
        if fails:
            job['ERROR'] = fails[0]
            save_job(job)
            raise Fail(E_INVALID, 'check failed: ' + '; '.join(fails))

        busy = {'copy': 'copying', 'sync': 'syncing', 'finish': 'finishing', 'rollback': 'rolling-back', 'cancel': 'cancelling'}[action]
        job.update({'STAGE': busy, 'ERROR': '', 'STARTED': now()})
        save_job(job)
        try:
            if action == 'copy':
                do_copy(user, host, job, log)
                done = sorted(set(done) | {'copy'})
                after = 'copied'
            elif action == 'sync':
                r = Remote(host)
                if 'finish' in done:
                    log.step('copying the mail that still arrived here')
                    late_mail(user, host, job, log)
                    after = 'finished'
                else:
                    log.step('copying what changed here')
                    sync_files(user, r, log)
                    sync_databases(user, r, log)
                    copy_addons(user, r, job, log)
                    after = 'copied'
            elif action == 'finish':
                do_finish(user, host, job, log, keep_dns)
                done = sorted(set(done) | {'finish'})
                after = 'finished'
            elif action == 'rollback':
                do_rollback(user, host, job, log)
                done = [d for d in done if d != 'finish']
                after = 'copied'
            else:
                do_cancel(user, host, job, log)
                done = []
                after = 'cancelled'
        except Exception as e:  # noqa: BLE001 - the job says what went wrong, whatever it was
            # a failed first copy leaves nothing to build on; any other failure leaves the stage as it was
            job['STAGE'] = 'failed' if action == 'copy' and 'copy' not in done else stage
            job['ERROR'] = str(e)[:500]
            job['STEP'] = ''
            job['HISTORY'].append({'ACTION': action, 'AT': now(), 'RESULT': 'failed: ' + str(e)[:200]})
            save_job(job)
            log('FAILED: %s' % e)
            log_action(user, 'Migration to %s: %s failed: %s' % (host, action, str(e)[:200]), 'Error')
            if isinstance(e, Fail):
                raise
            raise Fail(E_INVALID, '%s: %s' % (type(e).__name__, e))
        job.update({'STAGE': after, 'DONE': done, 'STEP': '', 'ERROR': ''})
        job['HISTORY'].append({'ACTION': action, 'AT': now(), 'RESULT': 'done'})
        save_job(job)
        log('%s done: %s' % (action, NEXT[after]))
        log_action(user, 'Migration to %s: %s done.' % (host, action))
        return [('ok', NEXT[after])]


NEXT = {
    'copied': "test the copy there (point your own computer's hosts file at it); sync as often as wanted; finish to move",
    'finished': 'set the nameservers or records at the registrar if they are not this server; run sync again in a day '
                'for late mail; once all is well, delete the user here yourself',
    'cancelled': 'the copy there is gone; nothing here was changed',
}


def background(argv):
    """Run this command again, detached (the panel's buttons): returns at once."""
    log_dir = JOBS
    os.makedirs(log_dir, mode=0o700, exist_ok=True)
    with open(os.devnull, 'rb') as nul_in, open(os.devnull, 'wb') as nul_out:
        subprocess.Popen([sys.executable, os.path.abspath(sys.argv[0])] + argv, stdin=nul_in, stdout=nul_out,
                         stderr=nul_out, start_new_session=True, close_fds=True, cwd='/')
