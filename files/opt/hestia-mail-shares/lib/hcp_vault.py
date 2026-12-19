"""The vault: the kit's secrets, the Cloudflare tokens, the Amazon SES sign-ins and the MDM keys,
kept locked on disk with a master key apart from them.

Each locked secret is a credential of systemd's (systemd-creds, AES-256-GCM) in /etc/hestia-vault.
The master key is systemd's own (/var/lib/systemd/credential.secret, root only), which the server
backup leaves out; the recovery sheet carries it. The secret's old path becomes a link into
/run/hestia-vault, a ramfs (memory that is never written to disk or swap), filled when the server
starts and before any service. Whatever read the file reads it as before: Hestia's commands, Exim,
the kit, the services. The disk, and every backup made from now on, hold only the locked copies.

When Hestia or the kit writes a secret again (a plain file in its place, or new contents through
the link), the next sync locks it again; one runs every minute.

Undo: unlock (one secret, or all with a code emailed to the owner) writes them back as files.
"""
import base64
import fcntl
import functools
import glob
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import time

HESTIA = '/usr/local/hestia'
VAULT = '/etc/hestia-vault'                 # the locked copies and the index (no secret in it)
INDEX = os.path.join(VAULT, 'index.json')
RUN = '/run/hestia-vault'                   # the open copies: ramfs
MASTER = '/var/lib/systemd/credential.secret'
STATE = '/var/lib/hestia-vault'             # codes waiting, the audit checkpoint
PENDING = os.path.join(STATE, 'pending.json')
MAC_NAME = 'hcp-vault-mac'                  # a key of its own, locked too: tells when an open copy changed
CODE_MINUTES = 15
AUDIT_KEY = 'hcp-vault'
AUDIT_RULES = '/etc/audit/rules.d/hcp-vault.rules'
E_ARGS, E_INVALID, E_NOTEXIST, E_FORBIDEN, E_UPDATE = 1, 2, 3, 8, 9

# What goes in (globs). Not the websites' TLS keys nor the DKIM keys: Hestia writes those itself.
SECRETS = (
    (HESTIA + '/conf/*.key', 'the kit'),
    (HESTIA + '/conf/*.token', 'the kit'),
    (HESTIA + '/conf/cloudflare.conf', 'Cloudflare'),
    (HESTIA + '/data/users/*/cloudflare.conf', 'Cloudflare'),
    (HESTIA + '/conf/ses.conf', 'Amazon SES'),
    (HESTIA + '/data/users/*/ses.conf', 'Amazon SES'),
    ('/etc/exim4/smtp_relay.conf', 'Amazon SES'),
    ('/etc/exim4/domains/*/smtp_relay.conf', 'Amazon SES'),
    ('/var/lib/hestia-footprint/secret', 'the kit'),
    ('/etc/jmap-proxy/policy.secret', 'MailCraft'),
    ('/etc/dovecot/hestia-policy.conf.ext', 'MailCraft'),   # the same secret, for Dovecot
    ('/etc/radicale/hestia-secret', 'calendars'),
    ('/var/lib/hestia-mdm/apple/ca.key', 'MDM'),
    ('/var/lib/hestia-mdm/apple/push.key', 'MDM'),
    ('/var/lib/hestia-mdm/apple/exchange.key', 'MDM'),
    ('/var/lib/hestia-mdm/windows/ca.key', 'MDM'),
)
MAX_BYTES = 64 * 1024                       # a secret is small; anything larger is not one


class Fail(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


# --- one change at a time ------------------------------------------------------------------------

LOCK = '/run/lock/hestia-vault.lock'
_held = [0]


def _one_at_a_time(fn):
    """Every change to the vault holds one lock: the minute's sync and a person's command never
    write the index at the same time (one would lose the other's secrets)."""
    @functools.wraps(fn)
    def run(*a, **k):
        if _held[0]:
            return fn(*a, **k)
        os.makedirs(os.path.dirname(LOCK), exist_ok=True)
        with open(LOCK, 'w') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            _held[0] += 1
            try:
                return fn(*a, **k)
            finally:
                _held[0] -= 1
    return run


# --- systemd-creds -------------------------------------------------------------------------------

def _creds(args, data=None):
    """(Replaced in tests.)"""
    p = subprocess.run(['systemd-creds'] + args, input=data, capture_output=True, timeout=60)
    if p.returncode != 0:
        raise Fail(E_UPDATE, 'systemd-creds %s: %s' % (args[0], p.stderr.decode('utf-8', 'replace').strip()[-300:]))
    return p.stdout


def _encrypt(name, data):
    return _creds(['encrypt', '--with-key=host', '--name=' + name, '-', '-'], data)


def _decrypt(name, blob):
    return _creds(['decrypt', '--name=' + name, '-', '-'], blob)


def _master_ready():
    if not os.path.exists(MASTER):
        _creds(['setup'])


# --- files ---------------------------------------------------------------------------------------

def _write(path, data, mode=0o600, uid=0, gid=0):
    """PATH holding DATA, put in place at once (a file beside it, then renamed)."""
    tmp = '%s.%d.new' % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _load():
    try:
        with open(INDEX, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {'VERSION': 1, 'SECRETS': {}}


def _save(ix):
    os.makedirs(VAULT, mode=0o700, exist_ok=True)
    _write(INDEX, (json.dumps(ix, indent=1, sort_keys=True) + '\n').encode())


def name_of(path):
    """The credential's name for PATH: readable, and bound to it (systemd checks it when opening)."""
    clean = re.sub(r'[^A-Za-z0-9._-]+', '_', path.strip('/'))[-80:].strip('._-')
    return 'hcp-%s-%s' % (clean, hashlib.sha256(path.encode()).hexdigest()[:8])


def _cred(name):
    return os.path.join(VAULT, name + '.cred')


def _open_copy(name):
    return os.path.join(RUN, name)


def _owner(st):
    def nm(get, n):
        try:
            return get(n)[0]
        except KeyError:
            return str(n)
    return nm(pwd.getpwuid, st.st_uid), nm(grp.getgrgid, st.st_gid)


def _ids(user, group):
    def num(get, n):
        try:
            return get(n)[2]
        except KeyError:
            return int(n) if str(n).isdigit() else 0
    return num(pwd.getpwnam, user), num(grp.getgrnam, group)


def ramfs_ready():
    """/run/hestia-vault as a ramfs of its own (a tmpfs could be swapped to disk)."""
    os.makedirs(RUN, mode=0o711, exist_ok=True)
    mounted = False
    try:
        with open('/proc/self/mounts', encoding='utf-8') as f:
            mounted = any(l.split()[1] == RUN and l.split()[2] == 'ramfs' for l in f if len(l.split()) > 2)
    except OSError:
        pass
    if not mounted:
        r = subprocess.run(['mount', '-t', 'ramfs', '-o', 'mode=0711,nosuid,nodev,noexec', 'ramfs', RUN], capture_output=True, timeout=30)
        if r.returncode != 0:
            raise Fail(E_UPDATE, 'could not make %s: %s' % (RUN, r.stderr.decode('utf-8', 'replace').strip()))
    os.chmod(RUN, 0o711)


def _mac_key():
    """The key that tells when an open copy changed: open in /run, locked in the vault."""
    p = _open_copy(MAC_NAME)
    if os.path.exists(p):
        with open(p, 'rb') as f:
            return f.read()
    c = _cred(MAC_NAME)
    if os.path.exists(c):
        with open(c, 'rb') as f:
            key = _decrypt(MAC_NAME, f.read())
    else:
        key = secrets.token_bytes(32)
        _write(c, _encrypt(MAC_NAME, key))
    _write(p, key)
    return key


def _mac(data):
    return hmac.new(_mac_key(), data, hashlib.sha256).hexdigest()


# The groups, turned on one at a time: v-manage-vault on GROUP...
GROUPS = {'kit': ('the kit',), 'services': ('MailCraft', 'calendars'), 'ses': ('Amazon SES',),
          'cloudflare': ('Cloudflare',), 'mdm': ('MDM',)}


def groups_on():
    """The groups turned on (an empty list when the vault is off)."""
    try:
        with open(os.path.join(STATE, 'on'), encoding='utf-8') as f:
            words = f.read().split()
    except OSError:
        return []
    if words == ['on']:
        return sorted(GROUPS)          # turned on before there were groups: all of them
    return [w for w in words if w in GROUPS]


def wanted(groups=None):
    """Every path that should be in the vault now, with what it belongs to: of the groups turned on,
    or of GROUPS when named (None and the vault off: everything in scope, for the status)."""
    groups = groups_on() if groups is None else groups
    whats = {w for g in (groups or GROUPS) for w in GROUPS[g]}
    out = {}
    for pattern, what in SECRETS:
        if what not in whats:
            continue
        for p in sorted(glob.glob(pattern)):
            if p.endswith(('.new', '.bak', '.last')) or '.new' in os.path.basename(p) or re.search(r'\.\d+\.new$', p):
                continue
            out[p] = what
    return out


def _is_ours(path):
    return os.path.islink(path) and os.readlink(path).startswith(RUN + '/')


# --- lock, unlock, sync, boot --------------------------------------------------------------------

@_one_at_a_time
def lock(path, ix=None, what=''):
    """PATH (a plain file) into the vault: locked copy, open copy in /run, the link in its place."""
    own = ix is None
    ix = _load() if own else ix
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise Fail(E_INVALID, '%s is not a plain file' % path)
    if st.st_size > MAX_BYTES:
        raise Fail(E_INVALID, '%s is larger than a secret (%d bytes)' % (path, st.st_size))
    with open(path, 'rb') as f:
        data = f.read()
    name = name_of(path)
    _master_ready()
    ramfs_ready()
    blob = _encrypt(name, data)
    if _decrypt(name, blob) != data:
        raise Fail(E_UPDATE, 'the locked copy of %s did not open again: nothing changed' % path)
    os.makedirs(VAULT, mode=0o700, exist_ok=True)
    _write(_cred(name), blob)
    user, group = _owner(st)
    mode = stat.S_IMODE(st.st_mode)
    _write(_open_copy(name), data, mode, st.st_uid, st.st_gid)
    link = '%s.%d.link' % (path, os.getpid())
    os.symlink(_open_copy(name), link)
    os.replace(link, path)
    ix['SECRETS'][path] = {'NAME': name, 'USER': user, 'GROUP': group, 'MODE': '%o' % mode, 'MAC': _mac(data),
                           'WHAT': what or ix['SECRETS'].get(path, {}).get('WHAT', ''), 'LOCKED': int(time.time())}
    if own:
        _save(ix)
    return name


@_one_at_a_time
def unlock(path, ix=None):
    """PATH back as a plain file, as it was before the vault; its locked copy is removed."""
    own = ix is None
    ix = _load() if own else ix
    e = ix['SECRETS'].get(path)
    if not e:
        raise Fail(E_NOTEXIST, '%s is not in the vault' % path)
    data = _plain(path, e)
    uid, gid = _ids(e['USER'], e['GROUP'])
    tmp = '%s.%d.new' % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, int(e['MODE'], 8))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    for p in (_cred(e['NAME']), _open_copy(e['NAME'])):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    del ix['SECRETS'][path]
    if own:
        _save(ix)


def _plain(path, e):
    p = _open_copy(e['NAME'])
    if os.path.exists(p):
        with open(p, 'rb') as f:
            return f.read()
    with open(_cred(e['NAME']), 'rb') as f:
        return _decrypt(e['NAME'], f.read())


@_one_at_a_time
def boot():
    """At start-up, before any service: every locked secret opened into /run."""
    ramfs_ready()
    ix = _load()
    if not ix['SECRETS']:
        return {'OPENED': 0, 'FAILED': []}
    _mac_key()
    opened, failed = 0, []
    for path, e in sorted(ix['SECRETS'].items()):
        try:
            with open(_cred(e['NAME']), 'rb') as f:
                data = _decrypt(e['NAME'], f.read())
            uid, gid = _ids(e['USER'], e['GROUP'])
            _write(_open_copy(e['NAME']), data, int(e['MODE'], 8), uid, gid)
            if not os.path.lexists(path):
                os.symlink(_open_copy(e['NAME']), path)
            opened += 1
        except (OSError, Fail) as x:
            failed.append('%s: %s' % (path, x))
    return {'OPENED': opened, 'FAILED': failed}


@_one_at_a_time
def sync():
    """Brings the vault in line with the disk (every minute, and after boot):
    a plain file where a secret belongs is locked (new, or written again by Hestia or the kit);
    an open copy changed through its link is locked again; a secret whose path is gone is dropped."""
    ix = _load()
    if not os.path.exists(os.path.join(STATE, 'on')):
        return {'ON': 'no', 'LOCKED': [], 'RELOCKED': [], 'DROPPED': [], 'FAILED': []}
    done = {'ON': 'yes', 'LOCKED': [], 'RELOCKED': [], 'DROPPED': [], 'FAILED': []}
    want = wanted()
    for path, what in want.items():
        try:
            if _is_ours(path):
                e = ix['SECRETS'].get(path)
                if not e:
                    continue
                cp = _open_copy(e['NAME'])
                if not os.path.exists(cp):
                    boot()
                    continue
                with open(cp, 'rb') as f:
                    data = f.read()
                if not hmac.compare_digest(_mac(data), e.get('MAC', '')):
                    # written again through the link: lock the new contents
                    _write(_cred(e['NAME']), _encrypt(e['NAME'], data))
                    st = os.stat(cp)
                    e['USER'], e['GROUP'] = _owner(st)
                    e['MODE'] = '%o' % stat.S_IMODE(st.st_mode)
                    e['MAC'], e['LOCKED'] = _mac(data), int(time.time())
                    done['RELOCKED'].append(path)
            elif os.path.isfile(path) and not os.path.islink(path):
                again = path in ix['SECRETS']
                lock(path, ix, what)
                (done['RELOCKED'] if again else done['LOCKED']).append(path)
        except (OSError, Fail) as x:
            done['FAILED'].append('%s: %s' % (path, x))
    for path in list(ix['SECRETS']):
        if not os.path.lexists(path) or (os.path.islink(path) and not _is_ours(path)):
            e = ix['SECRETS'].pop(path)
            for p in (_cred(e['NAME']), _open_copy(e['NAME'])):
                try:
                    os.unlink(p)
                except FileNotFoundError:
                    pass
            done['DROPPED'].append(path)
    _save(ix)
    return done


SBIN = '/usr/local/sbin/v-manage-vault'
UNITS = {
    # before every service: the open copies in /run, so whatever reads a secret finds it
    '/etc/systemd/system/hestia-vault.service': """# HestiaCP kit (hcp_vault): the vault's secrets opened into /run/hestia-vault (memory only)
[Unit]
Description=HestiaCP kit: open the vault's secrets
DefaultDependencies=no
After=local-fs.target systemd-tmpfiles-setup.service
Before=sysinit.target shutdown.target
Conflicts=shutdown.target
ConditionPathExists=/var/lib/hestia-vault/on

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s boot

[Install]
WantedBy=sysinit.target
""" % SBIN,
    '/etc/systemd/system/hestia-vault-sync.service': """# HestiaCP kit (hcp_vault): a secret written again by Hestia or the kit is locked again
[Unit]
Description=HestiaCP kit: keep the vault in step
After=hestia-vault.service
ConditionPathExists=/var/lib/hestia-vault/on

[Service]
Type=oneshot
ExecStart=%s sync
ExecStartPost=-%s audit
Nice=10
""" % (SBIN, SBIN),
    '/etc/systemd/system/hestia-vault-sync.timer': """[Unit]
Description=HestiaCP kit: keep the vault in step every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
""",
}


def units(check=False):
    """The vault's units in place and on. With CHECK, only the list of what is missing."""
    stale = []
    for path, text in UNITS.items():
        try:
            with open(path, encoding='utf-8') as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:
            stale.append(path)
            if not check:
                _write(path, text.encode(), 0o644)
    if check:
        return stale
    if stale:
        subprocess.run(['systemctl', 'daemon-reload'], timeout=60, check=False)
    for u in ('hestia-vault.service', 'hestia-vault-sync.timer'):
        if subprocess.run(['systemctl', 'is-enabled', '--quiet', u], timeout=30).returncode != 0:
            subprocess.run(['systemctl', 'enable', u], capture_output=True, timeout=60, check=False)
    subprocess.run(['systemctl', 'start', 'hestia-vault-sync.timer'], capture_output=True, timeout=60, check=False)
    return stale


@_one_at_a_time
def turn_on(groups=None):
    """Locks every secret in scope and keeps the vault in step from now on. The units come first:
    a secret is never locked without the start-up unit that opens it again."""
    if not os.path.exists(SBIN):
        raise Fail(E_NOTEXIST, '%s is missing (the kit puts it there)' % SBIN)
    groups = sorted(set(groups_on()) | set(groups or GROUPS))
    bad = [g for g in groups if g not in GROUPS]
    if bad:
        raise Fail(E_INVALID, 'no such group: %s (the groups: %s)' % (', '.join(bad), ', '.join(sorted(GROUPS))))
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(os.path.join(STATE, 'on'), 'w') as f:
        f.write(' '.join(groups) + '\n')
    units()
    if subprocess.run(['systemctl', 'is-enabled', '--quiet', 'hestia-vault.service'], timeout=30).returncode != 0:
        os.unlink(os.path.join(STATE, 'on'))
        raise Fail(E_UPDATE, 'the start-up unit could not be turned on: nothing was locked')
    return sync()


@_one_at_a_time
def turn_off():
    """Every secret back as a plain file; the vault stops."""
    ix = _load()
    back, failed = [], []
    for path in sorted(ix['SECRETS']):
        try:
            unlock(path, ix)
            back.append(path)
        except (OSError, Fail) as x:
            failed.append('%s: %s' % (path, x))
    _save(ix)
    if failed:
        return {'UNLOCKED': back, 'FAILED': failed}   # still on: what failed stays locked and opened
    try:
        os.unlink(os.path.join(STATE, 'on'))
    except FileNotFoundError:
        pass
    for u in ('hestia-vault-sync.timer', 'hestia-vault.service'):
        subprocess.run(['systemctl', 'disable', u], capture_output=True, timeout=60, check=False)
    subprocess.run(['systemctl', 'stop', 'hestia-vault-sync.timer'], capture_output=True, timeout=60, check=False)
    return {'UNLOCKED': back, 'FAILED': failed}


@_one_at_a_time
def rekey():
    """A new master key, and every secret locked again under it. The old key is kept until all
    are, then removed."""
    ix = _load()
    plain = {p: _plain(p, e) for p, e in ix['SECRETS'].items()}
    mac = _mac_key()
    old = MASTER + '.old'
    shutil.copy2(MASTER, old)
    try:
        os.unlink(MASTER)
        _creds(['setup'])
        _write(_cred(MAC_NAME), _encrypt(MAC_NAME, mac))
        for path, data in plain.items():
            name = ix['SECRETS'][path]['NAME']
            blob = _encrypt(name, data)
            if _decrypt(name, blob) != data:
                raise Fail(E_UPDATE, 'the new locked copy of %s did not open again' % path)
            _write(_cred(name), blob)
    except Exception:
        os.replace(old, MASTER)          # the old key back: the old locked copies still open with it
        for path, data in plain.items():
            name = ix['SECRETS'][path]['NAME']
            _write(_cred(name), _encrypt(name, data))
        _write(_cred(MAC_NAME), _encrypt(MAC_NAME, mac))
        raise
    os.unlink(old)
    ix['REKEYED'] = int(time.time())
    _save(ix)
    return {'SECRETS': len(plain)}


def status():
    ix = _load()
    want = wanted([])
    rows = []
    for path in sorted(set(want) | set(ix['SECRETS'])):
        e = ix['SECRETS'].get(path)
        state = 'locked' if e and _is_ours(path) and os.path.exists(_cred(e['NAME'])) else 'plain' if os.path.isfile(path) and not os.path.islink(path) else 'broken'
        if e and state == 'locked' and not os.path.exists(_open_copy(e['NAME'])):
            state = 'closed'                 # locked, but not opened since start-up
        rows.append({'PATH': path, 'WHAT': want.get(path) or (e or {}).get('WHAT', ''), 'STATE': state, 'LOCKED': (e or {}).get('LOCKED', 0)})
    return {'ON': 'yes' if os.path.exists(os.path.join(STATE, 'on')) else 'no', 'GROUPS': groups_on(), 'MASTER': 'yes' if os.path.exists(MASTER) else 'no',
            'RAMFS': 'yes' if _ramfs_mounted() else 'no', 'REKEYED': ix.get('REKEYED', 0), 'SECRETS': rows,
            'AUDIT': 'yes' if os.path.exists(AUDIT_RULES) and shutil.which('auditctl') else 'no'}


def _ramfs_mounted():
    try:
        with open('/proc/self/mounts', encoding='utf-8') as f:
            return any(l.split()[1] == RUN and l.split()[2] == 'ramfs' for l in f if len(l.split()) > 2)
    except OSError:
        return False


def is_locked(path):
    """For the crypto inventory: whether PATH is a secret kept in the vault."""
    return _is_ours(path)


# --- the master key for the recovery sheet --------------------------------------------------------

def master_for_sheet():
    """The master key, for the recovery sheet only (the administrator's own eyes, never a log)."""
    with open(MASTER, 'rb') as f:
        return base64.b64encode(f.read()).decode()


# --- who may change it ---------------------------------------------------------------------------

def _ancestors(pid=None):
    """The programs that started this one, nearest first."""
    out, pid = [], pid or os.getppid()
    for _ in range(32):
        if pid <= 1:
            break
        try:
            with open('/proc/%d/stat' % pid, encoding='utf-8', errors='replace') as f:
                ppid = int(f.read().rsplit(')', 1)[1].split()[1])
            out.append(os.path.realpath('/proc/%d/exe' % pid))
        except (OSError, ValueError, IndexError):
            break
        pid = ppid
    return out


def from_panel(env=None, chain=None):
    """True when this was started through the control panel (its web user, or its PHP), not by a
    person with root on the server."""
    env = os.environ if env is None else env
    if env.get('SUDO_USER') == 'hestiaweb':
        return True
    chain = _ancestors() if chain is None else chain
    return any(p.startswith(HESTIA + '/php/') or p.startswith(HESTIA + '/nginx/') or '/php-fpm' in p for p in chain)


# --- the code emailed to the owner ---------------------------------------------------------------

def _root_user():
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            if m:
                return m.group(1)
    except OSError:
        pass
    raise Fail(E_NOTEXIST, 'the server has no ROOT_USER')


def owner_email():
    root = _root_user()
    try:
        with open(os.path.join(HESTIA, 'data', 'users', root, 'user.conf'), encoding='utf-8') as f:
            m = re.search(r"^CONTACT='([^']+@[^']+)'", f.read(), re.M)
            if m:
                return m.group(1)
    except OSError:
        pass
    raise Fail(E_NOTEXIST, 'the owner (%s) has no email address in the panel' % root)


def _send(to, subject, body):
    """(Replaced in tests.)"""
    import socket
    sender = 'noreply@' + socket.gethostname()
    try:
        import hcp_mailtheme as mt
        msg = mt.mime(sender, to, subject, body, sender_name='Server vault').as_bytes()
    except Exception:
        msg = ('From: Server vault <%s>\nTo: %s\nSubject: %s\nContent-Type: text/plain; charset=utf-8\n\n%s\n'
               % (sender, to, subject, body)).encode()
    # -odi: deliver before returning. Exim's usual background delivery is killed with the rest
    # of the minute's sync service when it ends, and the mail would wait for the next queue run
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender, to], input=msg, timeout=60, check=False)


ACTIONS = {'rekey': 'make a new master key for the vault and lock every secret again under it',
           'off': 'take every secret out of the vault and write it back as a plain file'}


def ask_code(action, who=''):
    """Emails a code to the owner for ACTION; the code is kept only as a hash, for 15 minutes."""
    if action not in ACTIONS:
        raise Fail(E_INVALID, 'no code is needed for %s' % action)
    code = '%06d' % secrets.randbelow(10 ** 6)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    pend = {'ACTION': action, 'HASH': hashlib.sha256(code.encode()).hexdigest(), 'UNTIL': int(time.time()) + CODE_MINUTES * 60,
            'WHO': who, 'TRIES': 0}
    _write(PENDING, json.dumps(pend).encode())
    to = owner_email()
    host = os.uname().nodename
    _send(to, 'Vault code for %s: %s' % (host, code),
          'Someone with root on %s (%s) asked to %s.\n\nThe code: %s\n\nIt works for %d minutes, once. If this '
          "wasn't you or someone you asked, don't pass the code on: the vault stays as it is without it, and "
          'whoever asked already has root on the server.' % (host, who or 'unknown', ACTIONS[action], code, CODE_MINUTES))
    return to


def check_code(action, code):
    try:
        with open(PENDING, encoding='utf-8') as f:
            pend = json.load(f)
    except (OSError, ValueError):
        raise Fail(E_FORBIDEN, 'no code was asked for; ask for one first')
    if pend.get('ACTION') != action or time.time() > pend.get('UNTIL', 0) or pend.get('TRIES', 0) >= 5:
        os.unlink(PENDING)
        raise Fail(E_FORBIDEN, 'that code is not for this, has ended, or was guessed at too often: ask for a new one')
    if not hmac.compare_digest(hashlib.sha256(str(code).strip().encode()).hexdigest(), pend['HASH']):
        pend['TRIES'] = pend.get('TRIES', 0) + 1
        _write(PENDING, json.dumps(pend).encode())
        raise Fail(E_FORBIDEN, 'wrong code')
    os.unlink(PENDING)


# --- auditd: who touched the master key or the vault ---------------------------------------------

RULES = '''# HestiaCP kit (hcp_vault): every read or change of the vault's master key, and every change in
# the vault, is recorded with the person behind it (auid); v-manage-vault audit reports them.
-w %s -p rwa -k %s
-w %s -p wa -k %s
''' % (MASTER, AUDIT_KEY, VAULT, AUDIT_KEY)


def audit_rules():
    """Writes the audit rules and loads them (auditd must be installed)."""
    if not shutil.which('auditctl'):
        raise Fail(E_NOTEXIST, 'auditd is not installed (apt install auditd)')
    os.makedirs(os.path.dirname(AUDIT_RULES), exist_ok=True)
    _write(AUDIT_RULES, RULES.encode(), 0o640)
    r = subprocess.run(['augenrules', '--load'], capture_output=True, text=True, timeout=60)
    return r.returncode == 0


def parse_audit(text):
    """The touches in ausearch -i output that a person made (auid set): one per event."""
    events, cur = [], {}
    for line in text.splitlines():
        if line.startswith('----'):
            if cur:
                events.append(cur)
            cur = {}
            continue
        for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', line):
            v = v.strip('"')
            if k in ('auid', 'uid', 'exe', 'comm', 'name', 'proctitle', 'syscall', 'success') and k not in cur:
                cur[k] = v
            if k == 'name' and VAULT in v or k == 'name' and v == MASTER:
                cur['name'] = v
        m = re.match(r'type=\w+ msg=audit\(([^)]+)\)', line)
        if m and 'when' not in cur:
            cur['when'] = m.group(1).rsplit(':', 1)[0]
    if cur:
        events.append(cur)
    out = []
    for e in events:
        if e.get('auid') in (None, 'unset', '4294967295', '-1'):
            continue                     # the system itself (start-up, the minute's sync)
        out.append({'WHEN': e.get('when', ''), 'WHO': e.get('auid', ''), 'AS': e.get('uid', ''), 'PROGRAM': e.get('exe', ''),
                    'COMMAND': (e.get('proctitle') or e.get('comm', ''))[:200], 'FILE': e.get('name', ''), 'OK': e.get('success', '')})
    return out


def audit_check():
    """The touches since the last check, reported to the owner (panel notice and email)."""
    if not shutil.which('ausearch'):
        return []
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    ckpt = os.path.join(STATE, 'audit.ckpt')
    # --input-logs: without it ausearch reads its events from stdin whenever stdin isn't a
    # terminal (a service's /dev/null), and finds nothing
    cmd = ['ausearch', '--input-logs', '-k', AUDIT_KEY, '-i', '--checkpoint', ckpt]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    if r.returncode in (10, 11, 12):
        # The checkpoint is no good (its event was rotated away, or the file is damaged): start
        # again from the last ten minutes rather than report the whole log again
        try:
            os.unlink(ckpt)
        except OSError:
            pass
        r = subprocess.run(cmd + ['--start', 'recent'], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    found = parse_audit(r.stdout)
    if found:
        host = os.uname().nodename
        lines = ['%s  %s (as %s)  %s  %s' % (f['WHEN'], f['WHO'], f['AS'], f['FILE'], f['COMMAND']) for f in found[:40]]
        body = ('The vault on %s was touched by a person:\n\n%s\n\nThe system itself (start-up, the minute\'s sync) is '
                'not listed. If you don\'t know about these, someone with root on the server is reading or changing '
                'the vault.' % (host, '\n'.join(lines)))
        try:
            _send(owner_email(), 'The vault on %s was touched (%d)' % (host, len(found)), body)
        except Fail:
            pass
        try:
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), _root_user(), 'The vault was touched',
                            '<p>%s</p>' % '<br>'.join(l.replace('<', '&lt;') for l in lines[:10])], timeout=30, check=False)
        except (OSError, Fail):
            pass
    return found
