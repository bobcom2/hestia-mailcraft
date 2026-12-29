#!/usr/bin/python3
"""Cloud and containers: what runs beside the server and what the server's cloud accounts allow.

Containers and virtual machines (Incus, libvirt, Docker when it is there): every one is listed
with what is risky in how it is set up, and a change is told: one made, gone, started, stopped,
or a new engine installed. The known holes of the packages inside a running container are found
by the vulnerability check (hcp_vuln), which asks this module for them.

It reports. Nothing in a container, a virtual machine or a cloud account is changed by a check;
the only changes are the fixes a person presses on the page, and only where a part offers one.

A finding has a level (high, medium, low), a plain title, what it means and what to do. One that
is told once stays quiet until it is gone and comes back. A person can mark one as fine."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time

import hcp_security as sec

Fail = sec.Fail
STATE = '/var/lib/hestia-cloud'
DB = os.path.join(STATE, 'cloud.db')
LEVELS = ('high', 'medium', 'low')
PART_NAMES = {'containers': 'Containers and virtual machines', 'cloudflare': 'Cloudflare', 'aws': 'Amazon Web Services', 'github': 'GitHub'}
EVERY = {'containers': 0, 'cloudflare': 86400, 'aws': 86400, 'github': 86400}      # seconds between a part's checks by the timer
ENGINES = (('incus', 'Incus'), ('lxc', 'LXD'), ('docker', 'Docker'), ('podman', 'Podman'), ('virsh', 'libvirt'), ('k3s', 'K3s'), ('kubectl', 'Kubernetes'), ('nerdctl', 'containerd'))
# host folders that hand a container the server itself
CORE_PATHS = ('/', '/etc', '/root', '/home', '/var', '/usr', '/boot', '/proc', '/sys', '/dev', '/var/run/docker.sock', '/run/docker.sock', '/usr/local/hestia', '/var/lib/incus', '/var/lib/docker')
GONE_KEEP = 60 * 86400


def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS findings (key TEXT PRIMARY KEY, part TEXT NOT NULL, level TEXT NOT NULL, data TEXT NOT NULL, first INTEGER NOT NULL,
                                             last INTEGER NOT NULL, gone INTEGER DEFAULT 0, fine TEXT DEFAULT '', told INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS things (key TEXT PRIMARY KEY, part TEXT NOT NULL, data TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS parts (part TEXT PRIMARY KEY, at INTEGER DEFAULT 0, error TEXT DEFAULT '', note TEXT DEFAULT '', runs INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
    ''')
    return db


def _get(db, key, default=''):
    r = db.execute('SELECT value FROM settings WHERE key = ?', (key,)).fetchone()
    return r[0] if r else default


def _set(db, key, value):
    db.execute('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', (key, str(value)))


def _text(v, most=300):
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', str(v if v is not None else ''))[:most].strip()


def _event(kind, detail, actor='', key=None):
    try:
        import hcp_events as ev
        db = ev.connect()
        try:
            ev.add(db, int(time.time()), 'kit', kind, actor=actor, detail=_text(detail, 500), key=key, merge=False)
            db.commit()
        finally:
            db.close()
    except Exception:
        pass


def _run(args, timeout=60):
    """A command's output, or None when it is not there or fails."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def finding(part, key, level, title, means, fix, fixable=''):
    return {'KEY': '%s|%s' % (part, key), 'PART': part, 'LEVEL': level, 'TITLE': _text(title, 200), 'MEANS': _text(means, 400), 'FIX': _text(fix, 400), 'FIXABLE': fixable}


# ------------------------------------------------------------------ containers and virtual machines

def engines(which=shutil.which):
    """The engines installed here: {command: name}."""
    return {cmd: name for cmd, name in ENGINES if which(cmd)}


def _yes(v):
    return str(v).lower() in ('true', '1', 'yes', 'on')


def _host_path(src):
    src = os.path.normpath(src or '')
    return src in CORE_PATHS or any(src.startswith(p + '/') for p in ('/etc', '/root', '/usr/local/hestia', '/var/lib/incus', '/var/lib/docker'))


def incus_things(instances, server=None, lan=()):
    """(things, findings) from `incus list --format json` (and `incus config show` as a dict). LAN: bridges of the server's own network."""
    things, found = [], []
    for i in instances or []:
        name, conf, devs = _text(i.get('name'), 80), i.get('expanded_config') or i.get('config') or {}, i.get('expanded_devices') or i.get('devices') or {}
        vm = i.get('type') == 'virtual-machine'
        key, label = 'incus/' + name, '%s %s' % ('Virtual machine' if vm else 'Container', name)
        state = (i.get('state') or {})
        addresses = sorted(a['address'] for n, v in (state.get('network') or {}).items() if n != 'lo' for a in v.get('addresses', []) if a.get('scope') == 'global')
        risky = []

        def add(what, level, title, means, fix):
            risky.append(what)
            found.append(finding('containers', '%s|%s' % (key, what), level, '%s: %s' % (label, title), means, fix))

        if _yes(conf.get('security.privileged')) and not vm:
            add('privileged', 'high', 'it runs privileged', 'Root inside this container is root on the server: whoever gets in there has the whole server.',
                'Turn it off unless the container cannot work without it: incus config set %s security.privileged=false, then restart the container.' % name)
        for k in ('raw.lxc', 'raw.apparmor', 'raw.seccomp', 'raw.qemu', 'raw.idmap'):
            if conf.get(k):
                add(k, 'medium', 'it has low-level rules of its own (%s)' % k, 'These lines replace part of what keeps the container apart from the server. They are easy to get wrong.',
                    'Read what the lines do and remove them if they are no longer needed: incus config unset %s %s.' % (name, k))
        if _yes(conf.get('security.nesting')) and not vm:
            add('nesting', 'low', 'it may run containers of its own', 'Nesting gives the container more of the server\'s kernel to talk to. Some systems need it to start at all.',
                'Leave it if the container needs it; else: incus config set %s security.nesting=false.' % name)
        for dn, d in sorted(devs.items()):
            t = d.get('type')
            if t == 'disk' and d.get('source') and not d.get('pool'):
                src, ro = d['source'], _yes(d.get('readonly'))
                core = _host_path(src)
                add('disk:' + dn, 'high' if core and not ro else 'medium' if core or not ro else 'low', 'a folder of the server is passed in (%s%s)' % (_text(src, 120), ', read-only' if ro else ''),
                    'The container %s %s on the server.%s' % ('reads' if ro else 'reads and changes', _text(src, 120), ' That folder holds the server itself.' if core else ''),
                    'Pass in only the folder it needs, read-only where it can be: incus config device set %s %s readonly=true, or remove it.' % (name, dn))
            elif t in ('unix-char', 'unix-block', 'usb', 'gpu', 'pci', 'unix-hotplug', 'tpm'):
                add('device:' + dn, 'medium', 'a device of the server is passed in (%s, %s)' % (dn, t), 'The container talks to this hardware directly, past what keeps it apart from the server.',
                    'Remove it if it is no longer needed: incus config device remove %s %s.' % (name, dn))
            elif t == 'proxy':
                listen = _text(d.get('listen'), 80)
                wide = not re.search(r':(127\.|\[?::1\]?|localhost)', listen) and listen.startswith(('tcp:', 'udp:'))
                add('proxy:' + dn, 'medium' if wide else 'low', 'a port of the server leads into it (%s)' % listen, 'What connects to that port on the server reaches the container%s.' % (', from any network' if wide else ''),
                    'Check that the firewall lets in only who should reach it, or remove it: incus config device remove %s %s.' % (name, dn))
            elif t == 'nic' and d.get('nictype') in ('bridged', 'macvlan', 'physical') and d.get('parent') in lan:
                add('lan:' + dn, 'low', 'it sits on your network with an address of its own', 'The server\'s firewall and bans do not stand in front of it: it is reached directly, like another computer.',
                    'Give it a firewall of its own, and let it offer only the services it is there for.')
        if not vm and not conf.get('limits.memory'):
            add('no-memory-limit', 'low', 'it has no memory limit', 'A program running wild inside can take the server\'s memory.', 'Set one: incus config set %s limits.memory=1GiB.' % name)
        things.append({'KEY': key, 'ENGINE': 'Incus', 'KIND': 'vm' if vm else 'container', 'NAME': name, 'STATE': 'running' if i.get('status') == 'Running' else 'stopped',
                       'OS': _text(conf.get('image.description') or conf.get('image.os'), 80), 'ADDRESSES': addresses[:6], 'AUTOSTART': 'yes' if _yes(conf.get('boot.autostart')) else 'no',
                       'CPU': _text(conf.get('limits.cpu'), 20), 'MEMORY': _text(conf.get('limits.memory'), 20), 'MADE': _text(i.get('created_at'), 10), 'RISKY': risky})
    addr = _text(((server or {}).get('config') or {}).get('core.https_address'), 80)
    if addr and not re.match(r'(127\.|\[?::1\]?|localhost)', addr):
        found.append(finding('containers', 'incus|https', 'medium', 'Incus can be managed over the network (%s)' % addr,
                             'Whoever holds a trusted certificate or token for this port manages every container, and through them the server.',
                             'If it is not managed from another machine, close it: incus config unset core.https_address. Else let the firewall admit only that machine.'))
    return things, found


def docker_things(inspect):
    """(things, findings) from `docker inspect` of every container (a list of dicts)."""
    things, found = [], []
    for c in inspect or []:
        name, host, conf = _text((c.get('Name') or '').lstrip('/'), 80), c.get('HostConfig') or {}, c.get('Config') or {}
        key, label, risky = 'docker/' + name, 'Container %s' % name, []

        def add(what, level, title, means, fix):
            risky.append(what)
            found.append(finding('containers', '%s|%s' % (key, what), level, '%s: %s' % (label, title), means, fix))

        if host.get('Privileged'):
            add('privileged', 'high', 'it runs privileged', 'Root inside this container is root on the server: whoever gets in there has the whole server.', 'Start it without --privileged; give it only the single capability or device it needs.')
        for mode, word in (('NetworkMode', 'network'), ('PidMode', 'list of programs'), ('IpcMode', 'shared memory')):
            if host.get(mode) == 'host':
                add('host-' + mode, 'medium', 'it shares the server\'s %s' % word, 'It is not kept apart from the server there: it sees and reaches what the server does.', 'Start it with a %s of its own unless it cannot work without the server\'s.' % word)
        for m in c.get('Mounts') or []:
            src = m.get('Source') or ''
            if m.get('Type') == 'bind' and src:
                ro, core = not m.get('RW', True), _host_path(src)
                sock = src.endswith('docker.sock')
                add('disk:' + src, 'high' if (core and not ro) or sock else 'medium' if core or not ro else 'low', 'a folder of the server is passed in (%s%s)' % (_text(src, 120), ', read-only' if ro else ''),
                    'With Docker\'s own socket the container can start any container, so it has the server.' if sock else 'The container %s %s on the server.' % ('reads' if ro else 'reads and changes', _text(src, 120)),
                    'Pass in only the folder it needs, read-only where it can be.')
        for cap in host.get('CapAdd') or []:
            if str(cap).upper().replace('CAP_', '') in ('SYS_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'NET_ADMIN', 'DAC_READ_SEARCH', 'ALL'):
                add('cap:' + str(cap), 'medium', 'it was given the right %s' % _text(cap, 30), 'With this right a program inside can do part of what only the server\'s root may.', 'Start it without that right unless it cannot work without it.')
        ports = sorted({'%s:%s' % (b.get('HostIp') or '0.0.0.0', b.get('HostPort')) for bs in (host.get('PortBindings') or {}).values() for b in bs or [] if b.get('HostPort')})
        wide = [p for p in ports if p.startswith(('0.0.0.0:', ':::', '[::]:'))]
        if wide:
            add('ports', 'low', 'ports of the server lead into it (%s)' % ', '.join(p.rsplit(':', 1)[1] for p in wide[:8]), 'Docker opens these ports past the server\'s firewall (ufw does not stand in front of them).',
                'Publish a port on 127.0.0.1 when only the server itself needs it, and put the web server in front of the rest.')
        if not (conf.get('User') or '').strip() and not host.get('UsernsMode'):
            add('root', 'low', 'its programs run as root', 'A hole in the program inside is then a hole with root\'s rights in the container.', 'Give the image a user of its own (USER in its Dockerfile, or --user).')
        st = c.get('State') or {}
        things.append({'KEY': key, 'ENGINE': 'Docker', 'KIND': 'container', 'NAME': name, 'STATE': 'running' if st.get('Running') else 'stopped', 'OS': _text(conf.get('Image'), 80),
                       'ADDRESSES': ports[:6], 'AUTOSTART': 'yes' if ((host.get('RestartPolicy') or {}).get('Name') or 'no') != 'no' else 'no', 'CPU': '', 'MEMORY': '%dMiB' % (host['Memory'] // 1048576) if host.get('Memory') else '',
                       'MADE': _text(c.get('Created'), 10), 'RISKY': risky})
    return things, found


def libvirt_things(domains):
    """(things, findings) from [(name, state, autostart, xml)] of `virsh`."""
    import xml.etree.ElementTree as ET
    things, found = [], []
    for name, state, auto, xml in domains or []:
        name, risky = _text(name, 80), []
        key = 'libvirt/' + name
        try:
            root = ET.fromstring(xml or '<domain/>')
        except ET.ParseError:
            root = ET.fromstring('<domain/>')
        for g in root.iter('graphics'):
            listen = g.get('listen') or next((l.get('address') for l in g.iter('listen') if l.get('address')), '')
            if listen and not listen.startswith(('127.', '::1', 'localhost')):
                risky.append('screen')
                found.append(finding('containers', key + '|screen', 'medium' if g.get('passwd') else 'high', 'Virtual machine %s: its screen can be opened over the network (%s on %s)' % (name, _text(g.get('type'), 10), _text(listen, 40)),
                                     'Whoever reaches that port sees and uses the machine\'s screen and keyboard%s.' % ('' if g.get('passwd') else ', without a password'),
                                     'Let it listen on 127.0.0.1 only (virsh edit %s, the graphics line) and reach it through SSH.' % name))
        mem = root.findtext('memory')
        things.append({'KEY': key, 'ENGINE': 'libvirt', 'KIND': 'vm', 'NAME': name, 'STATE': 'running' if state == 'running' else 'stopped', 'OS': '', 'ADDRESSES': [], 'AUTOSTART': 'yes' if auto else 'no',
                       'CPU': _text(root.findtext('vcpu'), 10), 'MEMORY': '%dMiB' % (int(mem) // 1024) if (mem or '').isdigit() else '', 'MADE': '', 'RISKY': risky})
    return things, found


def _lan_bridges():
    """Bridges that carry one of the server's own network cards: what hangs on them is on the owner's network."""
    out = set()
    try:
        for b in os.listdir('/sys/class/net'):
            brif = '/sys/class/net/%s/brif' % b
            if os.path.isdir(brif) and any(os.path.exists('/sys/class/net/%s/device' % p) for p in os.listdir(brif)):
                out.add(b)
    except OSError:
        pass
    return out


def read_containers():
    """What is really here: (things, findings, engines, note)."""
    have, things, found, notes = engines(), [], [], []
    if 'incus' in have or 'lxc' in have:
        cmd = 'incus' if 'incus' in have else 'lxc'
        raw = _run([cmd, 'list', '--all-projects', '--format', 'json'])
        if raw is None:
            notes.append('%s did not answer' % have[cmd])
        else:
            server = None
            conf = _run([cmd, 'config', 'show'])
            if conf:
                m = re.search(r'^\s*core\.https_address:\s*["\']?([^"\'\n]+)', conf, re.M)
                server = {'config': {'core.https_address': m.group(1).strip()}} if m else {}
            t, f = incus_things(json.loads(raw or '[]'), server, _lan_bridges())
            things, found = things + t, found + f
    if 'docker' in have:
        ids = (_run(['docker', 'ps', '-aq']) or '').split()
        raw = _run(['docker', 'inspect'] + ids[:300]) if ids else '[]'
        if raw is None:
            notes.append('Docker did not answer')
        else:
            t, f = docker_things(json.loads(raw or '[]'))
            things, found = things + t, found + f
    if 'virsh' in have:
        names = _run(['virsh', 'list', '--all', '--name'])
        if names is None:
            notes.append('libvirt did not answer')
        else:
            doms = []
            for n in [x.strip() for x in names.splitlines() if x.strip()][:200]:
                info = _run(['virsh', 'dominfo', n]) or ''
                doms.append((n, 'running' if re.search(r'^State:\s+running', info, re.M) else 'stopped', bool(re.search(r'^Autostart:\s+enable', info, re.M)), _run(['virsh', 'dumpxml', n]) or ''))
            t, f = libvirt_things(doms)
            things, found = things + t, found + f
    return things, found, have, '; '.join(notes)


def container_packages():
    """[(name, packages)] of the running Incus containers that keep their software with dpkg, for the vulnerability
    check: the same shape hcp_vuln.packages() gives for the server. Read with dpkg-query inside; nothing is changed."""
    out = []
    cmd = 'incus' if shutil.which('incus') else 'lxc' if shutil.which('lxc') else ''
    if not cmd:
        return out
    try:
        names = [i['name'] for i in json.loads(_run([cmd, 'list', '--format', 'json']) or '[]') if i.get('status') == 'Running' and i.get('type') != 'virtual-machine']
    except ValueError:
        return out
    for n in names[:40]:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,62}', n):
            continue
        osr = _run([cmd, 'exec', n, '--', 'cat', '/etc/os-release'], 30) or ''
        if not re.search(r'^ID=ubuntu$', osr, re.M):
            continue        # (the lists used for the server are Ubuntu's)
        raw = _run([cmd, 'exec', n, '--', 'dpkg-query', '-W', '-f', '${db:Status-Abbrev}\t${Package}\t${source:Package}\t${Version}\t${source:Version}\t${Maintainer}\n'], 60)
        if raw is None:
            continue
        pkgs = []
        for line in raw.splitlines()[:6000]:
            s, name, src, version, sver, by = (line.split('\t') + [''] * 6)[:6]
            if s[:2] != 'ii' or not re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,100}', name) or re.match(r'(\d+:)?\d*snap\d', version):
                continue
            own = ('ubuntu.com' in by or 'debian.org' in by) and not re.search(r'deb\.?sury|nodesource|pgdg|maria~', version)
            pkgs.append({'name': name, 'src': src or name, 'version': version[:80], 'sver': (sver or version)[:80], 'ubuntu': own, 'fixed': []})
        out.append((n, pkgs))
    return out


def _part_containers(db, now, first):
    things, found, have, note = read_containers()
    before = {r[0]: json.loads(r[1]) for r in db.execute("SELECT key, data FROM things WHERE part = 'containers'")}
    known = set(json.loads(_get(db, 'engines', '[]')))
    if not first:
        for cmd, name in have.items():
            if cmd not in known:
                _event('engine-new', '%s is now installed on the server: what it runs is listed under Cloud and containers.' % name)
        for t in things:
            b = before.get(t['KEY'])
            what = 'virtual machine' if t['KIND'] == 'vm' else 'container'
            if b is None:
                _event('container-new', 'A %s was made: %s (%s), %s%s.' % (what, t['NAME'], t['ENGINE'], t['STATE'], ', risky: ' + ', '.join(t['RISKY'][:5]) if t['RISKY'] else ''))
            elif b.get('STATE') != t['STATE']:
                _event('container-state', 'The %s %s (%s) %s.' % (what, t['NAME'], t['ENGINE'], 'was started' if t['STATE'] == 'running' else 'was stopped'))
        if not note:        # (an engine that did not answer has not lost its containers)
            for k, b in before.items():
                if k not in {t['KEY'] for t in things}:
                    _event('container-gone', 'The %s %s (%s) is gone.' % ('virtual machine' if b.get('KIND') == 'vm' else 'container', b.get('NAME'), b.get('ENGINE')))
    _set(db, 'engines', json.dumps(sorted(set(have) | (known if note else set()))))
    return things, found, note, bool(note)


PARTS = {'containers': _part_containers}


# ------------------------------------------------------------------ the check

def _store(db, part, things, found, now, first, keep_old):
    before = {r[0]: r for r in db.execute('SELECT key, level, gone, fine, told FROM findings WHERE part = ?', (part,))}
    tell = []
    for f in found:
        b = before.get(f['KEY'])
        back = bool(b and b[2])
        worse = bool(b and not b[2] and LEVELS.index(f['LEVEL']) < LEVELS.index(b[1]))
        fine = b[3] if b and not worse and not back else ''
        told = b[4] if b and not back and not worse else 0
        if not told and not fine and f['LEVEL'] != 'low' and not first:
            tell.append(f)
        told = told or (0 if f['LEVEL'] == 'low' else now)
        if b:
            db.execute('UPDATE findings SET level = ?, data = ?, last = ?, first = CASE WHEN gone THEN ? ELSE first END, gone = 0, fine = ?, told = ? WHERE key = ?',
                       (f['LEVEL'], json.dumps(f), now, now, fine, told, f['KEY']))
        else:
            db.execute('INSERT INTO findings (key, part, level, data, first, last, told) VALUES (?, ?, ?, ?, ?, ?, ?)', (f['KEY'], part, f['LEVEL'], json.dumps(f), now, now, told))
    if not keep_old:
        keys = {f['KEY'] for f in found}
        db.executemany('UPDATE findings SET gone = ? WHERE key = ?', [(now, k) for k, b in before.items() if k not in keys and not b[2]])
        have = {t['KEY'] for t in things}
        db.executemany('DELETE FROM things WHERE key = ?', [(r[0],) for r in db.execute('SELECT key FROM things WHERE part = ?', (part,)).fetchall() if r[0] not in have])
    for t in things:
        db.execute('INSERT INTO things (key, part, data, first, last) VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET data = excluded.data, last = excluded.last', (t['KEY'], part, json.dumps(t), now, now))
    db.execute('DELETE FROM findings WHERE gone > 0 AND gone < ?', (now - GONE_KEEP,))
    return tell


def run(parts=None, now=None, force=False, tell=True):
    """One look. PARTS: which (all that are due when None). Returns what it found in words."""
    now = int(now or time.time())
    db = connect()
    try:
        if _get(db, 'on', 'yes') != 'yes' and not force:
            return {'ok': 'off: nothing was looked at', 'NEW': 0}
        said, new = [], 0
        for part, fn in PARTS.items():
            if parts and part not in parts:
                continue
            row = db.execute('SELECT at, runs FROM parts WHERE part = ?', (part,)).fetchone() or (0, 0)
            if not force and not parts and row[0] and now - row[0] < EVERY.get(part, 86400):
                continue
            try:
                got = fn(db, now, not row[1])
            except Fail as e:
                db.execute('INSERT INTO parts (part, at, error) VALUES (?, ?, ?) ON CONFLICT(part) DO UPDATE SET at = excluded.at, error = excluded.error', (part, now, str(e)[:200]))
                db.commit()
                said.append('%s: %s' % (PART_NAMES[part], e))
                continue
            if got is None:     # (the part has nothing to look at here: no account is connected)
                db.execute('DELETE FROM parts WHERE part = ?', (part,))
                db.execute('UPDATE findings SET gone = ? WHERE part = ? AND gone = 0', (now, part))
                db.execute('DELETE FROM things WHERE part = ?', (part,))
                db.commit()
                continue
            things, found, note, partial = got
            news = _store(db, part, things, found, now, not row[1], partial)
            db.execute('INSERT INTO parts (part, at, error, note, runs) VALUES (?, ?, ?, ?, 1) ON CONFLICT(part) DO UPDATE SET at = excluded.at, error = \'\', note = excluded.note, runs = runs + 1', (part, now, '', note[:300]))
            db.commit()
            if tell:
                for f in news:
                    _event('cloud-urgent' if f['LEVEL'] == 'high' else 'cloud-finding', '%s. %s' % (f['TITLE'].rstrip('.'), f['MEANS']), key='cloud:%s:%d' % (f['KEY'], now))
            new += len(news)
            said.append('%s: %d listed, %d finding%s%s' % (PART_NAMES[part], len(things), len(found), '' if len(found) == 1 else 's', ', %d new' % len(news) if news else ''))
        return {'ok': '; '.join(said) or 'nothing was due', 'NEW': new}
    finally:
        db.close()


def listing():
    db = connect()
    try:
        now = int(time.time())
        found = []
        for key, part, level, data, first, last, gone, fine, told in db.execute('SELECT key, part, level, data, first, last, gone, fine, told FROM findings'):
            if gone and now - gone > 14 * 86400:
                continue
            found.append(dict(json.loads(data), FIRST=first, LAST=last, GONE=gone, FINE=fine))
        found.sort(key=lambda f: (bool(f['GONE']), bool(f['FINE']), LEVELS.index(f['LEVEL']), f['PART'], f['TITLE']))
        things = [dict(json.loads(d), PART=p, FIRST=f) for p, d, f in db.execute('SELECT part, data, first FROM things ORDER BY part, key')]
        parts = {p: {'AT': at, 'ERROR': err, 'NOTE': note} for p, at, err, note in db.execute('SELECT part, at, error, note FROM parts')}
        open_ = [f for f in found if not f['GONE'] and not f['FINE']]
        return {'ON': 'yes' if _get(db, 'on', 'yes') == 'yes' else 'no', 'FINDINGS': found, 'THINGS': things, 'PARTS': parts, 'PART_NAMES': PART_NAMES,
                'COUNT': {l: len([f for f in open_ if f['LEVEL'] == l]) for l in LEVELS}, 'ENGINES': [n for c, n in ENGINES if c in json.loads(_get(db, 'engines', '[]'))],
                'ACCOUNTS': accounts(db)}
    finally:
        db.close()


def accounts(db=None):
    """Which cloud accounts are connected, for the page (parts add theirs)."""
    return {}


def change(what, value='', actor=''):
    db = connect()
    try:
        if what in ('on', 'off'):
            _set(db, 'on', 'yes' if what == 'on' else 'no')
            out = {'ok': 'The cloud and container check is %s.' % ('on' if what == 'on' else 'off: nothing is looked at')}
            _event('action', 'Cloud and containers: the check was switched %s.' % what, actor)
        elif what in ('fine', 'again'):
            r = db.execute('SELECT data FROM findings WHERE key = ?', (value,)).fetchone()
            if not r:
                raise Fail(sec.E_NOTEXIST, 'no such finding')
            db.execute('UPDATE findings SET fine = ? WHERE key = ?', ((_text(actor, 60) or 'an administrator') if what == 'fine' else '', value))
            title = json.loads(r[0])['TITLE']
            out = {'ok': '"%s" is marked as fine: it no longer counts.' % title if what == 'fine' else '"%s" counts again.' % title}
            _event('action', 'Cloud and containers: "%s" was %s.' % (title, 'marked as fine' if what == 'fine' else 'put back'), actor)
        else:
            raise Fail(sec.E_ARGS, 'on | off | fine KEY | again KEY')
        db.commit()
        return out
    finally:
        db.close()
