"""One agent on each of the organization's Windows PCs.

The pieces a PC can have from here (the computer check, program updates with admin rights, remote
desktop, the tunnel to the domain controller) each used to be set up by hand, with a command of
their own, and none could be brought up to date without running that command again. The agent (device-check/hestia-agent.ps1) is set up once, runs as
Windows' system account, and from then on looks after the rest:

- it calls every half hour and says which version of itself and of each module it has;
- the answer names the modules this PC is to have (v-change-mdm-agent module) and the version of
  each that is current here; what the PC lacks it fetches, checks and sets up, what was switched
  off it takes away;
- it brings itself up to date the same way.

What it trusts: every file it takes is signed with this server's key (conf/agent-sign.key, RSA
3072, kept in the vault); the public half is in the agent from its setup. The signature is over
the server's address, the file's name, its version and its SHA-256, so a file can't be passed off
as another, for another server, or as newer than it is; the agent never goes back to a lower
version. It runs nothing else it is sent.

When a new version goes out: to a PC in the test ring as soon as it is here, to the others after
the update manager's wait (DELAY_DAYS), and to nobody while updates are held (hcp_patch). A PC's
first copy of something doesn't wait.

Two modules speak to this server as the agent, with its proof and no secret of their own: the
computer check (check, programs) and the tunnel (tunnel).

A personal PC is never taken on; one that becomes personal, is retired or is let go is told so
at its next call, and the agent takes its modules and itself away.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import time

import hcp_security as sec
import hcp_mdm as mdm
import hcp_inventory as inventory
import hcp_patch as patch

Fail = mdm.Fail
HESTIA = sec.HESTIA
FILES = '/opt/hestia-mail-shares/device-check'
KEY = os.path.join(HESTIA, 'conf', 'agent-sign.key')
CODE_MINUTES = 15
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
MAX_BODY = 64 * 1024
MAX_LISTS = inventory.MAX_BODY
EVERY_MINUTES = 30
LATE = 3 * 86400
STATEMENT = 'hestia-agent-v1\n%s\n%s\n%s\n%s\n'
AGENT = 'agent'
AGENT_FILE = 'hestia-agent.ps1'
# a module: its file, further files it is made of (signed with it, under its version), and whether a
# PC has it from the start. A change to any of its files needs a higher $Version in its script.
MODULES = {
    'check': {'FILE': 'hestia-computer-check.ps1', 'PARTS': [], 'DEFAULT': 'yes', 'TITLE': 'Computer check',
              'SAYS': 'Reads the PC once a day: what it is made of, how it is protected, and which programs, browser extensions and USB drives it has.'},
    'updates': {'FILE': 'hestia-updates.ps1', 'PARTS': [], 'DEFAULT': 'yes', 'TITLE': 'Program updates and admin rights',
                'SAYS': "Updates the PC's programs from Microsoft's public catalog, and gives admin rights for a short time when you approve it."},
    'desktop': {'FILE': 'hestia-desktop.ps1', 'PARTS': ['hestia-screen.cs'], 'DEFAULT': 'no', 'TITLE': 'Remote desktop',
                'SAYS': "Lets you open the PC's Remote Desktop, or share its screen, from the dashboard."},
    'tunnel': {'FILE': 'hestia-tunnel-setup.ps1', 'PARTS': [], 'DEFAULT': 'no', 'TITLE': 'Tunnel to the domain controller',
               'SAYS': 'Keeps an always-on WireGuard tunnel to the domain controller, from before anyone signs in. It installs WireGuard on the PC.'},
    'antivirus': {'FILE': 'hestia-antivirus.ps1', 'PARTS': [], 'DEFAULT': 'yes', 'TITLE': 'Antivirus',
                  'SAYS': 'Tells how the PC\'s antivirus stands, what it found and what it is told to skip, and starts a scan when you ask for one.'},
    'shell': {'FILE': 'hestia-shell.ps1', 'PARTS': ['hestia-shell.cs'], 'DEFAULT': 'no', 'TITLE': 'Command shell',
              'SAYS': "Lets you open Windows PowerShell on the PC from the dashboard, after a user name and password of the PC. Every session is kept, and shown on the PC's screen."},
}
TUNNEL = os.path.join(HESTIA, 'bin', 'v-manage-tunnel')


def connect():
    db = inventory.connect()
    for t in ('''agent_pcs (device TEXT PRIMARY KEY, secret TEXT, created INTEGER, seen INTEGER DEFAULT 0, ip TEXT DEFAULT '',
                 version TEXT DEFAULT '', has TEXT DEFAULT '{}', error TEXT DEFAULT '', leaving TEXT DEFAULT '')''',
              'agent_codes (code TEXT PRIMARY KEY, device TEXT, expires INTEGER, actor TEXT)',
              'agent_modules (device TEXT, name TEXT, wanted TEXT, PRIMARY KEY (device, name))',
              'agent_versions (name TEXT, version TEXT, first INTEGER, PRIMARY KEY (name, version))'):
        db.execute('CREATE TABLE IF NOT EXISTS ' + t)
    return db


def _hash(v):
    return hashlib.sha256(str(v or '').encode()).hexdigest()


def fits(dev):
    """Whether the agent belongs on it: a Windows PC of the organization's own, still in use."""
    return inventory.wanted(dev) and dev['platform'] == 'windows'


# ------------------------------------------------------------------ the key and the signed files

def _key():
    """The signing key, made at first use (root only; the vault locks conf/*.key)."""
    if not os.path.exists(KEY):
        fd = os.open(KEY + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        r = subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', KEY + '.new'],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail(sec.E_INVALID, 'the signing key could not be made: ' + r.stderr.strip()[-160:])
        os.replace(KEY + '.new', KEY)
    return KEY


def public():
    """The public half as the agent keeps it: the modulus, base64 (the exponent is 65537)."""
    r = subprocess.run(['openssl', 'rsa', '-in', _key(), '-noout', '-modulus'], capture_output=True, text=True, timeout=30)
    m = re.search(r'Modulus=([0-9A-Fa-f]+)', r.stdout)
    if r.returncode != 0 or not m:
        raise Fail(sec.E_INVALID, 'the signing key could not be read')
    return base64.b64encode(bytes.fromhex(m.group(1))).decode()


def _sign(text):
    r = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', _key()], input=text.encode('ascii'), capture_output=True, timeout=30)
    if r.returncode != 0 or not r.stdout:
        raise Fail(sec.E_INVALID, 'could not sign')
    return base64.b64encode(r.stdout).decode()


def servers():
    """The addresses a PC may know this server by: the panel's and the security dashboard's own."""
    import hcp_live as live
    return live.origins()


def _server(server):
    server = str(server or '').lower()
    if server not in servers():
        raise Fail(sec.E_INVALID, 'not an address of this server')
    return server


def _names():
    """Every file a PC may ask for: {name: (file, the module whose version it goes by)}."""
    out = {AGENT: (AGENT_FILE, AGENT)}
    for name, m in MODULES.items():
        out[name] = (m['FILE'], name)
        for part in m['PARTS']:
            out['%s:%s' % (name, part)] = (part, name)
    return out


def _read(file, server, code=''):
    with open(os.path.join(FILES, file), encoding='utf-8') as f:
        text = f.read()
    text = text.replace('__SERVER__', server).replace('__CODE__', code).replace('__USER__', '')
    if file == AGENT_FILE:
        text = text.replace('__KEY__', public())
    # as Windows keeps it; the scripts are plain ASCII
    return text.replace('\r\n', '\n').replace('\n', '\r\n').encode('ascii')


def version_of(name):
    """The version a module's (or the agent's) script says it is: a whole number."""
    file = _names()[_names()[name][1]][0]
    with open(os.path.join(FILES, file), encoding='utf-8') as f:
        m = re.search(r"(?m)^\$Version = '(\d{1,6})'", f.read())
    if not m:
        raise Fail(sec.E_INVALID, '%s names no version' % file)
    return m.group(1)


def package(name, server, data=True):
    """One file as a PC takes it: {NAME, FILE, VERSION, SHA256, SIG[, DATA]}."""
    names = _names()
    if name not in names:
        raise Fail(sec.E_NOTEXIST, 'no such file')
    server = _server(server)
    file = names[name][0]
    blob = _read(file, server)
    version, sha = version_of(name), hashlib.sha256(blob).hexdigest()
    out = {'NAME': name, 'FILE': file, 'VERSION': version, 'SHA256': sha, 'SIG': _sign(STATEMENT % (server, name, version, sha))}
    if data:
        out['DATA'] = base64.b64encode(blob).decode()
    return out


def script(code, server):
    """What the setup command runs: the agent with this server, its key and the code in it."""
    db = connect()
    try:
        _of_code(db, code)
    finally:
        db.close()
    return _read(AGENT_FILE, _server(server), re.sub(r'[^A-Z0-9]', '', str(code or '').upper())).decode('ascii')


# ------------------------------------------------------------------ setting it up

def new_code(user, did, actor=''):
    """A one-time code that sets the agent up on this one PC."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        if not fits(dev):
            raise Fail(sec.E_INVALID, 'only a Windows PC that belongs to the organization can have the agent')
        _key()
        code, now = ''.join(secrets.choice(ALPHABET) for _ in range(12)), int(time.time())
        with db:
            db.execute('DELETE FROM agent_codes WHERE expires < ? OR device = ?', (now, did))
            db.execute('INSERT INTO agent_codes (code, device, expires, actor) VALUES (?,?,?,?)',
                       (_hash(code), did, now + CODE_MINUTES * 60, mdm._text(actor, 40)))
        return {'CODE': code, 'MINUTES': CODE_MINUTES}
    finally:
        db.close()


def _of_code(db, code):
    code = re.sub(r'[^A-Z0-9]', '', str(code or '').upper())
    r = db.execute('SELECT device, actor FROM agent_codes WHERE code = ? AND expires >= ?', (_hash(code), int(time.time()))).fetchone()
    rows = mdm._rows(db, 'WHERE id = ?', (r[0],)) if r else []
    if not rows or not fits(rows[0]):
        raise Fail(sec.E_FORBIDEN, 'the code is wrong, was used already or has expired: make a new one in the security dashboard')
    return rows[0], r[1], _hash(code)


def setup(code, ip='', serial=''):
    """The agent's first call: the code gives the PC a secret of its own. A code made for another PC
    (by its serial number) is refused."""
    db = connect()
    try:
        dev, actor, key = _of_code(db, code)
        said, known = mdm._text(serial, 120), str(dev['serial'] or '').strip()
        if said and known and said.lower() != known.lower():
            raise Fail(sec.E_INVALID, 'this code was made for another computer (%s)' % (dev['name'] or 'no name'))
        secret, now = secrets.token_urlsafe(32), int(time.time())
        with db:
            if db.execute('DELETE FROM agent_codes WHERE code = ?', (key,)).rowcount != 1:
                raise Fail(sec.E_FORBIDEN, 'the code was used already')
            db.execute('INSERT OR REPLACE INTO agent_pcs (device, secret, created, ip) VALUES (?,?,?,?)', (dev['id'], _hash(secret), now, mdm._text(ip, 64)))
            # what the PC had before, set up by hand, stays switched on
            for name in MODULES:
                if _had(db, name, dev['id']):
                    db.execute('INSERT OR IGNORE INTO agent_modules (device, name, wanted) VALUES (?,?,?)', (dev['id'], name, 'yes'))
            mdm._event(db, dev['user'], dev, 'changed', 'the agent was set up on it', actor)
        return {'ID': dev['id'], 'SECRET': secret, 'NAME': dev['name'] or ''}
    finally:
        db.close()


def _had(db, name, did):
    """Whether the PC had this piece before, set up by hand."""
    try:
        if name == 'check':
            return bool(db.execute("SELECT 1 FROM devices WHERE id = ? AND computer != ''", (did,)).fetchone())
        if name == 'tunnel':
            return (_tunnel_peer(did) or {}).get('STATE') == 'active'
        table = {'updates': 'pc_agents', 'desktop': 'desk_agents'}[name]
        return db.execute('SELECT 1 FROM %s WHERE device = ?' % table, (did,)).fetchone() is not None
    except Exception:
        return False


# ------------------------------------------------------------------ the tunnel's own command

def _tunnel(*args):
    """v-manage-tunnel, which keeps the tunnel's PCs and this server's end of it."""
    r = subprocess.run([TUNNEL] + list(args) + ['json'], capture_output=True, text=True, timeout=90)
    if r.returncode != 0:
        raise Fail(sec.E_INVALID, re.sub(r'^Error:\s*', '', (r.stdout or r.stderr).strip())[-300:] or 'the tunnel could not be reached')
    try:
        return json.loads(r.stdout)
    except ValueError:
        raise Fail(sec.E_INVALID, 'the tunnel gave no answer')


def _tunnel_state():
    """{WIREGUARD, ENDPOINT, PCS}, or None when this server has no tunnel (no directory)."""
    try:
        return _tunnel('show') if os.path.exists(TUNNEL) else None
    except (Fail, OSError, subprocess.SubprocessError):
        return None


def _tunnel_peer(did, state=None):
    state = state or _tunnel_state() or {}
    return next((p for p in state.get('PCS') or [] if p.get('DEVICE') == did), None)


def _available(name, state=None):
    """Whether this server can give a PC the module: '' or why not."""
    if name != 'tunnel':
        return ''
    state = state or _tunnel_state()
    if not state or state.get('WIREGUARD') != 'on' or not state.get('ENDPOINT'):
        return "this server's end of the tunnel is not set up yet (Directory, Tunnel)"
    return ''


def _tunnel_name(dev):
    """The PC's Windows name, as the tunnel keeps names."""
    name = re.sub(r'[^A-Za-z0-9-]', '', str(dev['name'] or ''))[:15]
    return name or 'PC-' + dev['id'][:8]


def remove(user, did, actor=''):
    """Lets the PC go: the agent takes its modules and itself away at its next call."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        with db:
            if not db.execute("UPDATE agent_pcs SET leaving = 'yes' WHERE device = ?", (did,)).rowcount:
                raise Fail(sec.E_NOTEXIST, 'the agent is not set up on it')
            mdm._event(db, dev['user'], dev, 'changed', 'the agent is being taken off it', actor)
        return 'it takes itself off at its next call'
    finally:
        db.close()


def module(user, did, name, on, actor=''):
    """Switches one module on or off for this PC; the agent follows at its next call."""
    if name not in MODULES:
        raise Fail(sec.E_NOTEXIST, 'no such module: ' + ', '.join(sorted(MODULES)))
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        if not fits(dev):
            raise Fail(sec.E_INVALID, 'only a Windows PC that belongs to the organization can have the agent')
        why = _available(name) if on else ''
        if why:
            raise Fail(sec.E_INVALID, why)
        with db:
            db.execute('INSERT OR REPLACE INTO agent_modules (device, name, wanted) VALUES (?,?,?)', (did, name, 'yes' if on else 'no'))
            mdm._event(db, dev['user'], dev, 'changed', '%s switched %s for its agent' % (MODULES[name]['TITLE'].lower(), 'on' if on else 'off'), actor)
        more = ''
        if name == 'antivirus' and not on:
            # (nothing it found stays held against the PC)
            import hcp_antivirus as antivirus
            antivirus.connect().close()
            with db:
                antivirus.left(db, did)
        if name == 'tunnel' and not on and _tunnel_leave(did):
            more = '; its place in the tunnel is taken away now'
        return '%s is %s; the PC follows at its next call%s' % (MODULES[name]['TITLE'], 'on' if on else 'off', more)
    finally:
        db.close()


def _tunnel_leave(did):
    """The PC's place in the tunnel taken away, if it has one."""
    try:
        if _tunnel_peer(did):
            _tunnel('remove', did)
            return True
    except (Fail, OSError, subprocess.SubprocessError):
        pass
    return False


def _wanted(db, did):
    said = dict(db.execute('SELECT name, wanted FROM agent_modules WHERE device = ?', (did,)))
    return {name: said.get(name, m['DEFAULT']) == 'yes' for name, m in MODULES.items()}


# ------------------------------------------------------------------ the PC's calls

def _caller(db, did, secret):
    """The PC that calls: its record, or None when it is to take itself off."""
    r = db.execute('SELECT secret, leaving FROM agent_pcs WHERE device = ?', (did,)).fetchone() if re.fullmatch(r'[0-9a-f]{16}', str(did or '')) else None
    if not r or not hmac.compare_digest(r[0], _hash(secret)):
        raise Fail(sec.E_FORBIDEN, 'the agent is not set up on this computer (or was taken off): set it up again')
    rows = mdm._rows(db, 'WHERE id = ?', (did,))
    return rows[0] if rows and fits(rows[0]) and not r[1] else None


def _may_have(db, did, name, version, has):
    """Whether this PC may take VERSION of NAME now: its first copy at once, a newer one by its ring."""
    now = int(time.time())
    with db:
        db.execute('INSERT OR IGNORE INTO agent_versions (name, version, first) VALUES (?,?,?)', (name, version, now))
    if not has:
        return True
    first = db.execute('SELECT first FROM agent_versions WHERE name = ? AND version = ?', (name, version)).fetchone()[0]
    s = patch._load()
    due = patch._due(first, s, patch.ring_of(did, s), now)
    return due is not None and due <= now


def _number(v):
    return int(v) if re.fullmatch(r'\d{1,6}', str(v or '')) else 0


def _busy(did):
    """Whether somebody may be connected to the PC's desktop right now (a session opened within the
    longest one's length): its helper is not replaced then."""
    try:
        import hcp_mdm_remote as remote
        db = remote.connect()
        try:
            return db.execute('SELECT 1 FROM remote_sessions WHERE device = ? AND created > ?', (did, int(time.time()) - 3900)).fetchone() is not None
        finally:
            db.close()
    except Exception:
        return False


def hello(did, secret, data, ip='', server=''):
    """The agent's call. DATA: {version, modules: {name: version}, error, after}. Answers what the PC is
    to have: {AGENT: {...}, MODULES: [{NAME, ON, FILE, VERSION, SHA256, SIG, PARTS, CODE}], EVERY} or
    {GONE}. With after (its word on how a run went) nothing new is given."""
    db = connect()
    try:
        dev = _caller(db, did, secret)
        if not dev:
            with db:
                had = db.execute("SELECT 1 FROM agent_modules WHERE device = ? AND name = 'tunnel' AND wanted = 'yes'", (did,)).fetchone()
                for t in ('agent_pcs', 'agent_modules', 'agent_codes'):
                    db.execute('DELETE FROM %s WHERE device = ?' % t, (did,))
            if had:
                _tunnel_leave(did)      # (the agent takes the PC's end away with itself)
            return {'GONE': 'yes'}
        data = data if isinstance(data, dict) else {}
        said = data.get('modules') if isinstance(data.get('modules'), dict) else {}
        has = {n: str(_number(said.get(n))) for n in MODULES if _number(said.get(n))}
        errors = data.get('errors') if isinstance(data.get('errors'), dict) else {}
        err = {n: mdm._text(errors[n], 300) for n in list(MODULES) + [AGENT] if isinstance(errors.get(n), str) and errors[n].strip()}
        mine, now = str(_number(data.get('version')) or ''), int(time.time())
        with db:
            db.execute('UPDATE agent_pcs SET seen = ?, ip = ?, version = ?, has = ?, error = ? WHERE device = ?',
                       (now, mdm._text(ip, 64), mine, json.dumps(has), json.dumps(err), did))
        out = {'EVERY': EVERY_MINUTES, 'MODULES': []}
        if data.get('after') == 'yes':
            return out
        server = _server(server)
        if _number(version_of(AGENT)) > _number(mine) and _may_have(db, did, AGENT, version_of(AGENT), mine):
            out['AGENT'] = package(AGENT, server, data=False)
        wanted = _wanted(db, did)
        for name, m in MODULES.items():
            row = {'NAME': name, 'ON': 'yes' if wanted[name] else 'no'}
            current = version_of(name)
            if wanted[name] and _number(current) > _number(has.get(name)) and _may_have(db, did, name, current, has.get(name)) \
                    and not (name == 'desktop' and has.get(name) and _busy(did)) and not _available(name):
                row.update(package(name, server, data=False))
                row['PARTS'] = [package('%s:%s' % (name, p), server, data=False) for p in m['PARTS']]
                code = '' if has.get(name) else _module_code(name, dev)
                if code:
                    row['CODE'] = code
            out['MODULES'].append(row)
        return out
    finally:
        db.close()


def _module_code(name, dev):
    """A module's own one-time code, so that it can sign up as it does when set up by hand. The
    computer check, the tunnel, the antivirus and the command shell need none: they speak as the agent."""
    if name == 'updates':
        import hcp_pcupdate as pcs
        return pcs.new_code(dev['user'], dev['id'], 'the agent')['CODE']
    if name == 'desktop':
        import hcp_desk as desk
        return desk.new_code(dev['user'], dev['id'], 'the agent')['CODE']
    return ''


def _module_caller(db, did, secret, name):
    """The PC, for a module that speaks as the agent: only while that module is switched on for it."""
    dev = _caller(db, did, secret)
    if not dev or not _wanted(db, did)[name]:
        raise Fail(sec.E_FORBIDEN, '%s is not switched on for this computer' % MODULES[name]['TITLE'].lower())
    return dev


def check(did, secret, info, ip=''):
    """The computer check, from the agent's module: what the PC read about itself. A PC that never
    ran the check by hand is registered here, to its own device record."""
    dv = mdm._mod('hcp_device')
    if not dv:
        raise Fail(sec.E_NOTEXIST, 'this server has no computer check')
    db = connect()
    try:
        dev = _module_caller(db, did, secret, 'check')
        user, cid = dev['user'], dev['computer']
        info = dict(info if isinstance(info, dict) else {}, scheduled='yes')
        old = next((c for c in dv.load(user) if c['ID'] == cid), None) if cid else None
        if not old:
            cid = dv.adopt(user, info, ip)
            with db:
                mdm._set(db, did, computer=cid)
                mdm._event(db, user, dev, 'changed', 'the computer check runs on it too (its agent)')
        else:
            # when its screen locks is each person's own setting: with nobody signed in the PC can't
            # read it, and what the last check said stands
            now, was = info.get('posture') if isinstance(info.get('posture'), dict) else {}, old.get('POSTURE') or {}
            if 'idle_lock' not in now and 'idle_lock' in was:
                info['posture'] = dict(now, idle_lock=was['idle_lock'])
        r = dv.check(user, cid, None, info, ip, vouched=True)
        mdm.sync(db)
        return {'ok': 'checked', 'WANT': 'yes' if inventory.wanted(dev) else 'no', 'CHANGES': r['CHANGES']}
    finally:
        db.close()


def programs(did, secret, data):
    """The lists that go with the check: programs, Store apps, browser extensions, USB drives."""
    db = connect()
    try:
        dev = _module_caller(db, did, secret, 'check')
        if not inventory.wanted(dev):
            return {'WANT': 'no'}
        kept = inventory.keep(db, dev, 'reported', inventory.clean(data))
        control = mdm._mod('hcp_mdm_control')
        if control and isinstance(data.get('usb'), list):
            control.keep_usb(db, dev, data['usb'])
        return {'ok': 'programs', 'WANT': 'yes', 'KEPT': kept}
    finally:
        db.close()


def tunnel(did, secret, what, key='', proof=''):
    """The tunnel, from the agent's module. setup: the PC's WireGuard key (it made the pair itself)
    for its configuration and the secret it fetches it with from then on; a PC that had a place
    already sets its end up anew. conf: its configuration again, with that secret."""
    db = connect()
    try:
        dev = _module_caller(db, did, secret, 'tunnel')
    finally:
        db.close()
    if what == 'conf':
        if not re.fullmatch(r'[A-Za-z0-9_-]{20,100}', str(proof or '')):
            raise Fail(sec.E_FORBIDEN, 'this PC has no place in the tunnel (or was removed): set it up again')
        return _tunnel('pc-conf', did, proof)
    if what != 'setup':
        raise Fail(sec.E_ARGS, 'setup or conf')
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', str(key or '')):
        raise Fail(sec.E_INVALID, 'a WireGuard key is needed')
    state = _tunnel_state()
    why = _available('tunnel', state)
    if why:
        raise Fail(sec.E_INVALID, why)
    code = (_tunnel('code', did) if _tunnel_peer(did, state) else _tunnel('add', did, _tunnel_name(dev), 'wireguard'))['CODE']
    return _tunnel('pc-setup', code, key)


def file(did, secret, name, server=''):
    """One signed file, for a PC that is set up."""
    db = connect()
    try:
        if not _caller(db, did, secret):
            return {'GONE': 'yes'}
    finally:
        db.close()
    return package(name, server)


# ------------------------------------------------------------------ the dashboard's view

def of_device(user, did):
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        r = db.execute('SELECT created, seen, ip, version, has, error, leaving FROM agent_pcs WHERE device = ?', (did,)).fetchone()
        s = patch._load()
        out = {'FITS': 'yes' if fits(dev) else 'no', 'ON': 'yes' if r else 'no', 'RING': patch.ring_of(did, s),
               'DELAY_DAYS': patch.settings(s)['DELAY_DAYS'], 'EVERY': EVERY_MINUTES}
        try:
            out['CURRENT'] = version_of(AGENT)
        except (OSError, Fail):
            out['CURRENT'] = ''
        has, err = {}, {}
        if r:
            try:
                has, err = json.loads(r[4] or '{}'), json.loads(r[5] or '{}')
            except ValueError:
                pass
            out.update(CREATED=r[0], SEEN=r[1], IP=r[2], VERSION=r[3], LEAVING='yes' if r[6] else '', ERROR=err.get(AGENT, ''),
                       LATE='yes' if r[1] and time.time() - r[1] > LATE else 'no')
        wanted = _wanted(db, did)
        out['MODULES'] = [{'NAME': n, 'TITLE': m['TITLE'], 'SAYS': m['SAYS'], 'ON': 'yes' if wanted[n] else 'no', 'VERSION': has.get(n, ''),
                           'CURRENT': version_of(n), 'ERROR': err.get(n, ''), 'BY_HAND': 'yes' if not has.get(n) and _had(db, n, did) else 'no',
                           'UNAVAILABLE': _available(n)}
                          for n, m in MODULES.items()]
        return out
    finally:
        db.close()


def overview():
    """Every PC that has the agent: for the update manager's page."""
    db = connect()
    try:
        rows = {r[0]: r for r in db.execute('SELECT device, seen, version, has, error FROM agent_pcs')}
        s = patch._load()
        pcs = []
        for dev in mdm._rows(db, "WHERE state != 'retired'"):
            if dev['id'] not in rows or not fits(dev):
                continue
            r = rows[dev['id']]
            try:
                err = json.loads(r[4] or '{}')
            except ValueError:
                err = {}
            pcs.append({'ID': dev['id'], 'USER': dev['user'], 'NAME': dev['name'] or 'PC', 'SEEN': r[1], 'VERSION': r[2],
                        'RING': patch.ring_of(dev['id'], s), 'ERRORS': len(err), 'LATE': 'yes' if r[1] and time.time() - r[1] > LATE else 'no'})
        return {'CURRENT': version_of(AGENT), 'PCS': pcs}
    finally:
        db.close()
