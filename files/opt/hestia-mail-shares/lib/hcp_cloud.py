#!/usr/bin/python3
"""Cloud and containers: what runs beside the server and what the server's cloud accounts allow.

Containers and virtual machines (Incus, libvirt, Docker when it is there): every one is listed
with what is risky in how it is set up, and a change is told: one made, gone, started, stopped,
or a new engine installed. The known holes of the packages inside a running container are found
by the vulnerability check (hcp_vuln), which asks this module for them.

It reports. Nothing in a container, a virtual machine or a cloud account is changed by a check;
the only changes are the fixes a person presses on the page, and only three settings at Cloudflare offer one
(minimum TLS 1.2, Always Use HTTPS, and Full (strict) when every certificate was just seen to be valid).

Cloudflare: every domain the server's token (or an account's own) reaches, with how it is set: encryption to
the server, old TLS, http left open, DNSSEC, a paused domain, and an address that points to a name nobody holds.

Amazon (report only): root sign-in and root keys, users without a second step, old and unused access keys. It
needs a read-only key of its own (v-change-cloud aws-key FILE); the mail key may read nothing.
GitHub (report only): the account's second step, secrets GitHub found, serious Dependabot alerts, unprotected
main branches, deploy keys that write. It needs a read-only token (v-change-cloud github-token FILE).

A finding has a level (high, medium, low), a plain title, what it means and what to do. One that
is told once stays quiet until it is gone and comes back. A person can mark one as fine."""
import calendar
import glob
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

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


# ------------------------------------------------------------------ Cloudflare

# the fixes a person may press: a setting at Cloudflare that is safe to tighten and easy to put back
CF_FIXES = {'min-tls': ('min_tls_version', '1.2', 'Cloudflare now refuses TLS older than 1.2 for %s. To put it back: SSL/TLS > Edge Certificates > Minimum TLS Version.'),
            'always-https': ('always_use_https', 'on', 'Cloudflare now sends every http:// visitor of %s on to https://. To put it back: SSL/TLS > Edge Certificates > Always Use HTTPS.'),
            'ssl': ('ssl', 'strict', 'Cloudflare now checks this server\'s certificate for %s (Full (strict)). To put it back: SSL/TLS > Overview > Full.')}
CF_FIELD = {'min-tls': 'MIN_TLS', 'always-https': 'HTTPS', 'ssl': 'SSL'}
CF_NAMES_MOST = 40      # addresses of one domain whose certificate is looked at; with more, no button is offered
CF_LOOKUPS = 60     # names asked of DNS in one look


def _cf():
    import hcp_cloudflare as cf
    return cf


def _cf_tokens(cf):
    """[(owner, token, settings)]: the server's token, and each account's own."""
    out = []
    for owner in [None] + cf.users_with_token():
        conf = cf.read_conf(owner)
        if conf.get('TOKEN'):
            out.append((owner or 'server', conf['TOKEN'], conf))
    return out


def _origins(record, records):
    """The addresses a proxied record leads to, followed through the domain's own records only: [] when it leaves
    them (what answers there cannot be judged from here)."""
    names = {}
    for x in records or []:
        names.setdefault(str(x.get('name') or '').lower().rstrip('.'), []).append(x)
    cur = [record]
    for _ in range(6):
        if cur and all(x.get('type') in ('A', 'AAAA') for x in cur):
            return [str(x.get('content')) for x in cur]
        if len(cur) != 1 or cur[0].get('type') != 'CNAME':
            return []
        cur = [x for x in names.get(str(cur[0].get('content') or '').lower().rstrip('.'), []) if x.get('type') in ('A', 'AAAA', 'CNAME')]
    return []


def origin_cert(name, address, timeout=6):
    """'' when what answers at ADDRESS for NAME shows a certificate that Full (strict) takes: trusted, for that name,
    and not about to end. Else why not, in words. (A Cloudflare Origin CA certificate is not known here: no button.)"""
    try:
        with socket.create_connection((address, 443), timeout) as raw, ssl.create_default_context().wrap_socket(raw, server_hostname=name.replace('*', 'any')) as t:
            left = ssl.cert_time_to_seconds(t.getpeercert()['notAfter']) - time.time()
        return '' if left > 3 * 86400 else 'its certificate ends within three days'
    except ssl.SSLCertVerificationError as e:
        return 'its certificate is not valid (%s)' % _text(e.verify_message or 'not trusted', 80)
    except (OSError, ssl.SSLError, ValueError, KeyError):
        return 'nothing answered with a certificate on port 443'


def cert_checker():
    """origin_cert, asked at this machine's own address where the record names its public one (NAT), each once."""
    local, asked = {}, {}
    for path in glob.glob(sec.HESTIA + '/data/ips/*'):
        try:
            with open(path, encoding='utf-8') as f:
                nat = re.search(r"NAT='([^']*)'", f.read())
        except OSError:
            continue
        local[os.path.basename(path)] = os.path.basename(path)
        if nat and nat.group(1):
            local[nat.group(1)] = os.path.basename(path)

    def check(name, address):
        k = (name, local.get(address, address))
        if k not in asked:
            asked[k] = origin_cert(*k)
        return asked[k]
    return check


def cloudflare_zone(zone, settings, dnssec, records, zones=(), status=lambda name: '', cert=None):
    """(thing, findings) of one zone. SETTINGS: {id: value}; DNSSEC: Cloudflare's answer, None when it could not be
    read; ZONES: every zone name of the account; STATUS(name): what DNS answers for a name ('NXDOMAIN', ...);
    CERT(name, address): '' when the certificate shown there is valid, else why not (None: not looked at)."""
    name, s, found = _text(zone.get('name'), 120), settings or {}, []
    proxied = [r for r in records or [] if r.get('proxied')]

    def add(what, level, title, means, fix, fixable='', group=''):
        f = finding('cloudflare', '%s|%s' % (name, what), level, '%s: %s' % (name, title), means, fix, fixable)
        f.update(GROUP=group, WHERE=name)
        found.append(f)

    if zone.get('paused'):
        add('paused', 'medium', 'Cloudflare is paused', 'Visitors go straight to the server: Cloudflare filters nothing and hides nothing for this domain.',
            'Switch it back on at Cloudflare: Overview > Advanced Actions > Enable Cloudflare on Site.')
    ssl = s.get('ssl')
    if proxied:        # (these settings only touch what goes through Cloudflare)
        if ssl == 'off':
            add('ssl', 'high', 'encryption is off at Cloudflare', 'Visitors reach the websites of this domain without encryption: what they send can be read on the way.',
                'At Cloudflare: SSL/TLS > Overview, choose Full (strict).')
        elif ssl == 'flexible':
            add('ssl', 'high', 'Cloudflare talks to this server without encryption (Flexible)', 'The visitor sees a lock, but between Cloudflare and this server everything travels in the open.',
                'At Cloudflare: SSL/TLS > Overview, choose Full (strict). The websites here need a valid certificate first.')
        elif ssl == 'full':
            # strict is offered by button only when every address that goes through Cloudflare shows a valid certificate
            why = 'the certificates were not looked at' if not cert else 'it has more than %d addresses' % CF_NAMES_MOST if len(proxied) > CF_NAMES_MOST else ''
            for r in proxied if not why else []:
                at = _origins(r, records)
                bad = 'where it points is outside this domain\'s records' if not at else next((w for w in (cert(str(r.get('name')), a) for a in at) if w), '')
                if bad:
                    why = '%s: %s' % (_text(r.get('name'), 120), bad)
                    break
            add('ssl', 'medium', 'Cloudflare does not check this server\'s certificate (Full)', 'Somebody between Cloudflare and this server could pose as the server and not be noticed.',
                'Every address of this domain that goes through Cloudflare shows a valid certificate, so Full (strict) is safe: the button switches it, or at Cloudflare: SSL/TLS > Overview.' if not why else
                'Not ready for Full (strict) yet (%s). Give that address a valid certificate first, then at Cloudflare: SSL/TLS > Overview, choose Full (strict).' % why,
                '' if why else 'Switch %s to Full (strict) at Cloudflare? Every address of it that goes through Cloudflare shows a valid certificate right now.' % name,
                'Cloudflare does not check the server\'s certificate (Full)')
        if s.get('min_tls_version') in ('1.0', '1.1'):
            add('min-tls', 'medium', 'old TLS versions are accepted (from %s)' % s['min_tls_version'], 'TLS 1.0 and 1.1 are retired and have known weaknesses; every browser of the last ten years speaks 1.2.',
                'Set the minimum TLS version to 1.2 (the button does it), or at Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version.',
                'Set the minimum TLS version of %s to 1.2 at Cloudflare?' % name, 'Old TLS versions are accepted')
        if s.get('always_use_https') == 'off' and ssl != 'off':
            add('always-https', 'medium', 'Always Use HTTPS is off', 'A visitor who opens an http:// address is not sent on to https:// by Cloudflare, so that visit can be read or changed on the way unless the website itself sends them on.',
                'Turn on Always Use HTTPS (the button does it), or at Cloudflare: SSL/TLS > Edge Certificates > Always Use HTTPS.',
                'Turn on Always Use HTTPS for %s at Cloudflare?' % name, 'Always Use HTTPS is off')
        if s.get('development_mode') == 'on':
            add('development', 'low', 'development mode is on', 'Cloudflare\'s cache is passed by for now. It switches itself off after three hours.', 'Nothing, unless it stays on.')
        if s.get('security_level') == 'essentially_off':
            add('security-level', 'low', 'the security level is "essentially off"', 'Cloudflare challenges almost no visitor, however bad the address\'s name.', 'At Cloudflare: Security > Settings, choose Medium.')
    if dnssec is not None and dnssec.get('status') not in ('active', 'pending'):
        add('dnssec', 'low', 'DNSSEC is off', 'The domain\'s DNS answers are not signed, so a forged answer cannot be told from a real one.',
            'At Cloudflare: DNS > Settings > Enable DNSSEC, then enter the DS record it shows at the domain\'s registrar.', group='DNSSEC is off')
    for r in records or []:
        target = str(r.get('content') or '').rstrip('.').lower()
        if r.get('type') != 'CNAME' or not re.fullmatch(r'[a-z0-9_][a-z0-9_.-]{0,252}', target) or any(target == z or target.endswith('.' + z) for z in zones):
            continue
        if status(target) == 'NXDOMAIN':
            add('dangling:' + _text(r.get('name'), 120), 'medium', '%s points to a name that does not exist (%s)' % (_text(r.get('name'), 120), target),
                'Whoever registers or claims that name answers for this address of yours: a page, cookies and mail of the domain can be taken over.',
                'Remove the record if the service is no longer used, or point it at where the service is now.')
    return ({'KEY': 'cloudflare/' + name, 'NAME': name, 'STATE': 'paused' if zone.get('paused') else _text(zone.get('status'), 20) or 'unknown', 'PLAN': _text((zone.get('plan') or {}).get('name'), 40),
             'SSL': _text(ssl, 20), 'MIN_TLS': _text(s.get('min_tls_version'), 8), 'HTTPS': 'on' if s.get('always_use_https') == 'on' else 'off',
             'DNSSEC': 'unknown' if dnssec is None else 'on' if dnssec.get('status') == 'active' else 'pending' if dnssec.get('status') == 'pending' else 'off',
             'RECORDS': len(records or []), 'PROXIED': len(proxied), 'ZONE_ID': _text(zone.get('id'), 40)}, found)


def _part_cloudflare(db, now, first):
    cf = _cf()
    tokens = _cf_tokens(cf)
    if not tokens:
        return None
    notes, lists = [], []
    for owner, tok, conf in tokens:
        who = 'the server\'s token' if owner == 'server' else 'the token of %s' % owner
        try:
            lists.append((owner, tok, cf.api_all(tok, '/zones')))
        except cf.Fail as e:
            notes.append('%s: %s' % (who, e))
    if not lists:
        raise Fail(sec.E_CONNECT, notes[0])
    names = {z.get('name') for _, _, zs in lists for z in zs}
    asked, left = {}, [CF_LOOKUPS]

    def status(target):
        if target not in asked:
            if left[0] <= 0 or not shutil.which('dig'):
                return ''
            left[0] -= 1
            m = re.search(r'status: ([A-Z]+)', _run(['dig', '+noall', '+comments', '+time=3', '+tries=1', target, 'A'], 10) or '')
            asked[target] = m.group(1) if m else ''
        return asked[target]

    things, found, seen, failed, certs = [], [], set(), bool(notes), cert_checker()
    for owner, tok, zs in lists:
        for z in zs[:300]:
            if z.get('id') in seen or not re.fullmatch(r'[0-9a-f]{32}', str(z.get('id'))):
                continue
            seen.add(z['id'])
            try:
                settings = {x.get('id'): x.get('value') for x in cf.api(tok, 'GET', '/zones/%s/settings' % z['id']).get('result') or []}
                records = cf.api_all(tok, '/zones/%s/dns_records' % z['id'])
            except cf.Fail:
                failed = True
                notes.append('%s could not be read' % _text(z.get('name'), 80))
                continue
            try:
                dnssec = cf.api(tok, 'GET', '/zones/%s/dnssec' % z['id']).get('result') or {}
            except cf.Fail:
                dnssec = None
            t, f = cloudflare_zone(z, settings, dnssec, records, names, status, certs)
            t['OWNER'] = owner
            things.append(t)
            found += f
    # who may sign in to the account without a second step (only when the token may read the members)
    for owner, tok, conf in tokens:
        acct = conf.get('ACCOUNT_ID', '')
        if not re.fullmatch(r'[0-9a-f]{32}', acct):
            continue
        try:
            for m in cf.api_all(tok, '/accounts/%s/members' % acct):
                u = m.get('user') or {}
                if u.get('two_factor_authentication_enabled') is False and m.get('status') == 'accepted':
                    mail = str(u.get('email') or '')
                    shown = re.sub(r'^(..)[^@]*', r'\1…', mail) if '@' in mail else 'a member'
                    f = finding('cloudflare', 'account|2fa|%s' % _text(u.get('id') or mail, 40), 'high', 'Cloudflare account: %s signs in without a second step' % shown,
                                'With that password alone somebody changes where every domain of the account points.', 'Turn on two-step sign-in for that member at Cloudflare: My Profile > Authentication.')
                    f.update(GROUP='', WHERE='account')
                    found.append(f)
        except cf.Fail:
            notes.append('who signs in without a second step is not checked (the token may not read the account\'s members)')
    return things, found, '; '.join(dict.fromkeys(notes)), failed


def fix(key, actor=''):
    """A person pressed Fix on a finding that offers it: the one setting is changed at Cloudflare, and nothing else."""
    now = int(time.time())
    db = connect()
    try:
        r = db.execute('SELECT data, gone, part FROM findings WHERE key = ?', (key,)).fetchone()
        if not r or r[1]:
            raise Fail(sec.E_NOTEXIST, 'no such open finding')
        f = json.loads(r[0])
        zone, what = (key.split('|', 2) + ['', ''])[1:3]
        if r[2] != 'cloudflare' or not f.get('FIXABLE') or what not in CF_FIXES:
            raise Fail(sec.E_INVALID, 'this finding has no fix button: it is for a person to decide and change')
        t = db.execute('SELECT data FROM things WHERE key = ?', ('cloudflare/' + zone,)).fetchone()
        t = json.loads(t[0]) if t else {}
        if not re.fullmatch(r'[0-9a-f]{32}', t.get('ZONE_ID', '')):
            raise Fail(sec.E_NOTEXIST, 'the domain is no longer listed: look again first')
        cf = _cf()
        tok = cf.read_conf(None if t.get('OWNER', 'server') == 'server' else t['OWNER']).get('TOKEN')
        if not tok:
            raise Fail(sec.E_NOTEXIST, 'the Cloudflare token for this domain is no longer set')
        setting, value, said = CF_FIXES[what]
        try:
            if what == 'ssl':       # looked at again at the moment of pressing: yesterday's certificates do not count
                now_is = (cf.api(tok, 'GET', '/zones/%s/settings/ssl' % t['ZONE_ID']).get('result') or {}).get('value')
                if now_is != 'full':
                    raise Fail(sec.E_INVALID, 'the domain is no longer on Full at Cloudflare (it is on %s): look again first' % _text(now_is, 20))
                again = cloudflare_zone({'name': zone, 'id': t['ZONE_ID']}, {'ssl': 'full'}, None, cf.api_all(tok, '/zones/%s/dns_records' % t['ZONE_ID']), (), cert=cert_checker())[1]
                again = [x for x in again if x['KEY'] == key]
                if not again or not again[0]['FIXABLE']:
                    raise Fail(sec.E_INVALID, 'not switched. %s' % (again[0]['FIX'] if again else 'Nothing of this domain goes through Cloudflare any more.'))
            got = cf.api(tok, 'PATCH', '/zones/%s/settings/%s' % (t['ZONE_ID'], setting), {'value': value}).get('result') or {}
        except cf.CloudflareError as e:
            if set(e.codes) & {9109, 10000, 1015, 7003} or re.search(r'[Aa]uth|permission', str(e)):
                raise Fail(sec.E_FORBIDEN, 'Cloudflare refused: the token on this server may not change this setting. Give the token the permission "Zone Settings: Edit", or change it at Cloudflare yourself')
            raise Fail(sec.E_CONNECT, str(e))
        except cf.Fail as e:
            raise Fail(sec.E_CONNECT, str(e))
        if got.get('value') != value:
            raise Fail(sec.E_CONNECT, 'Cloudflare did not take the change')
        t[CF_FIELD[what]] = value
        db.execute('UPDATE things SET data = ? WHERE key = ?', (json.dumps(t), 'cloudflare/' + zone))
        db.execute('UPDATE findings SET gone = ? WHERE key = ?', (now, key))
        db.commit()
        _event('action', 'Cloud and containers: fixed at Cloudflare by button. %s' % (said % zone), actor)
        return {'ok': said % zone}
    finally:
        db.close()


# ------------------------------------------------------------------ Amazon Web Services (report only)

AWS_KEY = os.path.join(sec.HESTIA, 'conf', 'cloud-aws.token')
KEY_OLD, KEY_IDLE = 365 * 86400, 90 * 86400
AWS_USERS_MOST = 150
AWS_HOW = 'make a user at Amazon with the policy SecurityAudit (it reads and cannot change), put its access key and secret in a file, and run as root: v-change-cloud aws-key FILE'


def _aws_creds():
    """(key, own): the read-only key given for this check, else the key the server's mail goes out with."""
    try:
        with open(AWS_KEY, encoding='utf-8') as f:
            j = json.load(f)
        if j.get('KEY_ID') and j.get('SECRET'):
            return dict(j, REGION=j.get('REGION') or 'us-east-1'), True
    except (OSError, ValueError):
        pass
    try:
        import hcp_ses
        return hcp_ses.creds_of('server'), False
    except Exception:
        return None, False


def _when(text):
    try:
        return calendar.timegm(time.strptime(str(text)[:19].replace(' ', 'T'), '%Y-%m-%dT%H:%M:%S'))
    except (ValueError, TypeError):
        return 0


def aws_findings(arn, summary, users, policy, sending, now):
    """(things, findings). ARN: who the key is. SUMMARY: the account's numbers, None when not readable. USERS:
    [{NAME, CONSOLE, MFA, ADMIN (True/False/None = not readable), KEYS: [{ID, ACTIVE, MADE, USED}]}], None when not
    readable. POLICY: the password rules, False when there are none, None when not readable. SENDING: SES's word
    on the account ('' when not readable)."""
    things, found = [], []

    def add(key, level, title, means, fix, group='', where=''):
        f = finding('aws', key, level, title, means, fix)
        f.update(GROUP=group, WHERE=where)
        found.append(f)

    if arn.endswith(':root'):
        add('root-key', 'high', 'Amazon: the key on this server is the root key of the account', 'Whoever reads it from this server owns the whole Amazon account, bills included, and it cannot be limited.',
            'Make a user with only the rights it needs, give the server that key, and delete the root key at Amazon: Security credentials.')
    if summary is not None:
        if str(summary.get('AccountMFAEnabled')) == '0':
            add('root-mfa', 'high', 'Amazon: the root sign-in has no second step', 'The account\'s email and password alone open everything in it.',
                'Sign in as root at Amazon, then: Security credentials > Assign MFA device.')
        if str(summary.get('AccountAccessKeysPresent')) == '1':
            add('root-keys', 'high', 'Amazon: the root user has access keys', 'A root key can do everything and cannot be limited; if one leaks, the account is gone.',
                'Sign in as root at Amazon, then: Security credentials > Access keys, delete them. Use a user\'s key instead.')
    for u in users or []:
        name, keys = _text(u.get('NAME'), 64), [k for k in u.get('KEYS') or [] if k.get('ACTIVE')]
        if u.get('CONSOLE') and u.get('MFA') == 0:
            add('user|%s|mfa' % name, 'high', 'Amazon: the user %s signs in to the console without a second step' % name, 'The password alone opens what this user may do.',
                'At Amazon: IAM > Users > %s > Security credentials > Assign MFA device. Or remove the console password if nobody signs in with it.' % name)
        oldest = 0
        for k in keys:
            made, used = int(k.get('MADE') or 0), int(k.get('USED') or 0)
            age = (now - made) // 86400 if made else 0
            oldest = max(oldest, age)
            tail = _text(k.get('ID'), 30)[-4:]
            if made and now - made > KEY_OLD:
                add('user|%s|old|%s' % (name, tail), 'medium', 'Amazon: an access key of %s is %d days old (…%s)' % (name, age, tail), 'The longer a key lives, the more places it has been copied to and could leak from.',
                    'Make a new key, put it where the old one is used, then delete the old one: IAM > Users > %s > Security credentials.' % name, 'An access key is older than a year', name)
            idle = (now - (used or made)) // 86400 if (used or made) else 0
            if (used or made) and now - (used or made) > KEY_IDLE:
                add('user|%s|idle|%s' % (name, tail), 'medium', 'Amazon: an access key of %s %s but is still active (…%s)' % (name, 'was last used %d days ago' % idle if used else 'has never been used in %d days' % idle, tail),
                    'A key nobody uses is only a risk: if it leaks, nobody notices.', 'Switch it off or delete it: IAM > Users > %s > Security credentials.' % name, 'An unused access key is still active', name)
        if u.get('ADMIN') and keys:
            add('user|%s|admin-key' % name, 'medium', 'Amazon: %s has an access key with full rights (AdministratorAccess)' % name, 'A key on a disk that can do everything in the account.',
                'Give the user only the rights the key is used for, or use the key only from a person\'s own machine with a second step.')
        things.append({'KEY': 'aws/' + name, 'NAME': name, 'CONSOLE': 'unknown' if u.get('CONSOLE') is None else 'yes' if u.get('CONSOLE') else 'no', 'MFA': '' if u.get('MFA') is None else int(u['MFA']),
                       'KEYS': len(keys), 'OLDEST': oldest or '', 'ADMIN': 'unknown' if u.get('ADMIN') is None else 'yes' if u.get('ADMIN') else 'no'})
    if policy is False:
        add('password-policy', 'low', 'Amazon: the account has no password rules of its own', 'Users may choose short passwords (Amazon\'s minimum applies).', 'At Amazon: IAM > Account settings > Password policy.')
    if sending and sending not in ('HEALTHY',):
        add('ses-status', 'high', 'Amazon: mail sending is under review or paused (%s)' % _text(sending, 30), 'Amazon may stop the server\'s outgoing mail. It usually follows bounces or complaints.',
            'Read the notice at Amazon: SES > Account dashboard, and answer it.')
    return things, found


def _part_aws(db, now, first):
    creds, own = _aws_creds()
    if not creds:
        return None
    import hcp_ses as ses
    try:
        _, arn = ses.sts_identity(creds)
    except ses.Fail as e:
        raise Fail(sec.E_CONNECT, 'Amazon did not take the key: %s' % e)
    denied = set()

    def ask(action, **p):
        """The answer; None when the key may not read it; False when there is none."""
        try:
            return ses.iam(creds, action, **p)
        except ses.AwsError as e:
            if e.aws_code == 'NoSuchEntity':
                return False
            if e.denied:
                denied.add(action)
                return None
            raise Fail(sec.E_CONNECT, 'Amazon: %s' % e)
        except ses.Fail as e:
            raise Fail(sec.E_CONNECT, 'Amazon: %s' % e)

    r = ask('GetAccountSummary')
    summary = {e.findtext('key'): e.findtext('value') for e in r.iter('entry')} if r not in (None, False) else None
    r = ask('ListUsers', MaxItems=str(AWS_USERS_MOST))
    users = None
    if r not in (None, False):
        users = []
        for name in [m.findtext('UserName') for m in r.iter('member') if m.findtext('UserName')][:AWS_USERS_MOST]:
            u = {'NAME': name, 'KEYS': [], 'CONSOLE': None, 'MFA': None, 'ADMIN': None}
            k = ask('ListAccessKeys', UserName=name)
            for m in (k.iter('member') if k not in (None, False) else []):
                kid = m.findtext('AccessKeyId') or ''
                lu = ask('GetAccessKeyLastUsed', AccessKeyId=kid)
                u['KEYS'].append({'ID': kid, 'ACTIVE': m.findtext('Status') == 'Active', 'MADE': _when(m.findtext('CreateDate')),
                                  'USED': _when(lu.findtext('.//LastUsedDate')) if lu not in (None, False) else 0})
            m = ask('ListMFADevices', UserName=name)
            u['MFA'] = len(list(m.iter('member'))) if m not in (None, False) else None
            lp = ask('GetLoginProfile', UserName=name)
            u['CONSOLE'] = None if lp is None else lp is not False
            ap = ask('ListAttachedUserPolicies', UserName=name)
            u['ADMIN'] = any(x.findtext('PolicyName') == 'AdministratorAccess' for x in ap.iter('member')) if ap not in (None, False) else None
            users.append(u)
    pol = ask('GetAccountPasswordPolicy')
    try:
        sending = ses.account_status(creds).get('ENFORCEMENT', '')
    except ses.Fail:
        sending = ''
    things, found = aws_findings(arn, summary, users, pol if pol is False else (None if pol is None else {}), sending, now)
    note = ''
    if not own:
        note = 'only the mail key is here, and it may read nothing but its own name: users, keys and the root sign-in are not checked. To check them, ' + AWS_HOW
    elif denied:
        note = 'the key may not read: %s' % ', '.join(sorted(denied))
    return things, found, note, own and 'ListUsers' in denied


# ------------------------------------------------------------------ GitHub (report only)

GH_KEY = os.path.join(sec.HESTIA, 'conf', 'cloud-github.token')
GH_API = 'https://api.github.com'
GH_REPOS_MOST = 60
GH_WRITE = ('repo', 'admin:org', 'write:org', 'delete_repo', 'workflow', 'admin:repo_hook', 'write:repo_hook', 'admin:public_key', 'write:public_key', 'write:packages', 'delete:packages', 'admin:gpg_key', 'user', 'gist')
GH_HOW = ('make a fine-grained token at GitHub (Settings > Developer settings) with read-only rights on your repositories: Metadata, Administration, Dependabot alerts, Secret scanning alerts; '
          'put it in a file, and run as root: v-change-cloud github-token FILE')


def _gh_token():
    try:
        with open(GH_KEY, encoding='utf-8') as f:
            t = f.read().strip()
        return t if re.fullmatch(r'[A-Za-z0-9_]{20,300}', t) else ''
    except OSError:
        return ''


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):        # (the token is never carried to another address)
        return None


def _gh(token, path, params=None):
    """One read of GitHub's API: (status, answer, headers). Only GET is ever sent."""
    url = GH_API + path + ('?' + urllib.parse.urlencode(params) if params else '')
    req = urllib.request.Request(url, method='GET', headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
                                                               'User-Agent': 'hestia-cloud-check'})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=30) as r:
            raw, status, headers = r.read(4 << 20), r.status, r.headers
    except urllib.error.HTTPError as e:
        raw, status, headers = e.read(1 << 16), e.code, e.headers
    except (urllib.error.URLError, OSError) as e:
        raise Fail(sec.E_CONNECT, 'GitHub could not be reached: %s' % getattr(e, 'reason', e))
    try:
        return status, json.loads(raw.decode('utf-8', 'replace') or 'null'), headers
    except ValueError:
        return status, None, headers


def github_findings(user, scopes, expires, repos, now):
    """(things, findings). USER: GitHub's answer for the token's account. SCOPES: a classic token's rights (None for
    a fine-grained one). EXPIRES: when the token ends (0 = never, None = not told). REPOS: [{NAME, PRIVATE, FORK,
    ARCHIVED, PROTECTED, SCANNING, DEP_ON (True/False/None = not readable), SECRETS, ALERTS (a number, None = not
    readable), CRITICAL, WRITE_KEYS}]."""
    things, found = [], []

    def add(key, level, title, means, fix, group='', where=''):
        f = finding('github', key, level, title, means, fix)
        f.update(GROUP=group, WHERE=where)
        found.append(f)

    login = _text(user.get('login'), 40)
    if user.get('two_factor_authentication') is False:
        add('2fa', 'high', 'GitHub: the account %s signs in without a second step' % login, 'The password alone opens every repository, and through them what is deployed from them.',
            'At GitHub: Settings > Password and authentication > Enable two-factor authentication.')
    wide = [s for s in re.split(r'[,\s]+', scopes or '') if s in GH_WRITE]
    if wide:
        add('token-rights', 'medium', 'GitHub: the token given for this check can change things (%s)' % ', '.join(wide[:6]), 'This check only reads. A token on a server that can also write is a risk it does not need.',
            'Replace it with a read-only one: ' + GH_HOW)
    if expires and expires - now < 14 * 86400:
        add('token-ends', 'medium', 'GitHub: the token for this check ends on %s' % time.strftime('%Y-%m-%d', time.gmtime(expires)), 'After that day the GitHub part is no longer looked at.', 'Make a new one: ' + GH_HOW)
    elif expires == 0:
        add('token-forever', 'low', 'GitHub: the token for this check never ends', 'A token without an end stays usable for whoever finds it, for good.', 'Give the next one an end date (a year is fine).')
    for r in repos or []:
        name = _text(r.get('NAME'), 140)
        if not r.get('ARCHIVED'):
            if r.get('SECRETS'):
                add('repo|%s|secrets' % name, 'high', 'GitHub found %d secret%s in %s%s' % (r['SECRETS'], '' if r['SECRETS'] == 1 else 's', name, '' if r.get('PRIVATE') else ', a public repository'),
                    'A password, key or token is written in the repository%s.' % ('' if r.get('PRIVATE') else ', where anybody can read it'),
                    'Change that secret where it is used first (taking it out of the files does not un-leak it), then close the alert: the repository\'s Security tab > Secret scanning.')
            if r.get('ALERTS'):
                add('repo|%s|alerts' % name, 'medium', 'GitHub: %s has %d serious Dependabot alert%s open%s' % (name, r['ALERTS'], '' if r['ALERTS'] == 1 else 's', ' (%d critical)' % r['CRITICAL'] if r.get('CRITICAL') else ''),
                    'A library the code uses has a known serious hole.', 'Update the library: the repository\'s Security tab > Dependabot shows which version fixes it.', 'Serious Dependabot alerts are open', name)
            if not r.get('PRIVATE') and r.get('SCANNING') == 'disabled':
                add('repo|%s|scanning' % name, 'low', 'GitHub: secret scanning is off for %s, a public repository' % name, 'A password pushed by mistake would not be noticed. It is free for public repositories.',
                    'The repository\'s Settings > Advanced Security > Secret Protection.', 'Secret scanning is off', name)
            if not r.get('FORK') and r.get('PROTECTED') is False:
                add('repo|%s|branch' % name, 'low', 'GitHub: the main branch of %s is not protected' % name, 'Its history can be rewritten or deleted with one push.',
                    'The repository\'s Settings > Rules > Rulesets: block force pushes and deletions on the default branch.', 'The main branch is not protected', name)
            if not r.get('FORK') and r.get('DEP_ON') is False:
                add('repo|%s|dependabot' % name, 'low', 'GitHub: Dependabot alerts are off for %s' % name, 'Known holes in the libraries it uses are not told.', 'The repository\'s Settings > Advanced Security > Dependabot alerts.', 'Dependabot alerts are off', name)
            if r.get('WRITE_KEYS'):
                add('repo|%s|keys' % name, 'low', 'GitHub: %d deploy key%s of %s can write' % (r['WRITE_KEYS'], '' if r['WRITE_KEYS'] == 1 else 's', name), 'Whoever holds that key pushes to the repository. That is meant when a server publishes to it.',
                    'Leave it when a server must push; else make the key read-only: the repository\'s Settings > Deploy keys.')
        yn = lambda v: 'unknown' if v is None else 'yes' if v else 'no'
        things.append({'KEY': 'github/' + name, 'NAME': name, 'VISIBILITY': 'private' if r.get('PRIVATE') else 'public', 'FORK': yn(bool(r.get('FORK'))), 'ARCHIVED': yn(bool(r.get('ARCHIVED'))),
                       'PROTECTED': yn(r.get('PROTECTED')), 'SECRETS': '' if r.get('SECRETS') is None else int(r['SECRETS']), 'ALERTS': '' if r.get('ALERTS') is None else int(r['ALERTS'])})
    return things, found


def _part_github(db, now, first):
    tok = _gh_token()
    if not tok:
        return None
    st, user, h = _gh(tok, '/user')
    if st == 401:
        raise Fail(sec.E_CONNECT, 'GitHub did not take the token (it may have ended): make a new one')
    if st != 200 or not isinstance(user, dict):
        raise Fail(sec.E_CONNECT, 'GitHub answered %d' % st)
    scopes = h.get('X-OAuth-Scopes')
    ends = h.get('github-authentication-token-expiration')
    expires = (_when(ends) or None) if ends else (0 if scopes is not None else None)
    listed, denied, cut = [], set(), False
    for page in (1, 2, 3):
        st, got, _ = _gh(tok, '/user/repos', {'affiliation': 'owner', 'per_page': 100, 'sort': 'pushed', 'page': page})
        if st != 200 or not isinstance(got, list):
            if page == 1:
                raise Fail(sec.E_CONNECT, 'GitHub did not list the repositories (%d): the token needs read access to them' % st)
            break
        listed += got
        if len(got) < 100:
            break
    repos, looked = [], 0
    for r in listed:
        full = str(r.get('full_name') or '')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', full):
            continue
        d = {'NAME': full, 'PRIVATE': bool(r.get('private')), 'FORK': bool(r.get('fork')), 'ARCHIVED': bool(r.get('archived')), 'PROTECTED': None, 'SECRETS': None, 'ALERTS': None, 'CRITICAL': 0,
             'DEP_ON': None, 'WRITE_KEYS': None, 'SCANNING': ((r.get('security_and_analysis') or {}).get('secret_scanning') or {}).get('status')}
        if not d['ARCHIVED'] and looked < GH_REPOS_MOST and not cut:
            looked += 1
            st, b, hh = _gh(tok, '/repos/%s/branches/%s' % (full, urllib.parse.quote(str(r.get('default_branch') or 'main'), safe='')))
            if st == 403 and hh.get('X-RateLimit-Remaining') == '0':
                cut = True      # (GitHub's hourly limit: the rest is looked at next time)
            if st == 200 and isinstance(b, dict):
                d['PROTECTED'] = bool(b.get('protected'))
            elif st in (401, 403):
                denied.add('branch rules')
            st, b, _ = _gh(tok, '/repos/%s/secret-scanning/alerts' % full, {'state': 'open', 'per_page': 100})
            if st == 200 and isinstance(b, list):
                d['SECRETS'] = len(b)
            elif st == 404:
                d['SECRETS'] = None if d['SCANNING'] == 'enabled' else 0       # (off: nothing was looked for)
                d['SCANNING'] = d['SCANNING'] or 'disabled'
            elif st in (401, 403):
                denied.add('secret scanning alerts')
            st, b, _ = _gh(tok, '/repos/%s/dependabot/alerts' % full, {'state': 'open', 'severity': 'critical,high', 'per_page': 100})
            if st == 200 and isinstance(b, list):
                d['ALERTS'], d['DEP_ON'] = len(b), True
                d['CRITICAL'] = len([x for x in b if ((x.get('security_advisory') or {}).get('severity') or (x.get('security_vulnerability') or {}).get('severity')) == 'critical'])
            elif st == 403 and 'disabled' in str((b or {}).get('message', '')).lower():
                d['DEP_ON'] = False
            elif st in (401, 403):
                denied.add('Dependabot alerts')
            st, b, _ = _gh(tok, '/repos/%s/keys' % full, {'per_page': 100})
            if st == 200 and isinstance(b, list):
                d['WRITE_KEYS'] = len([k for k in b if k.get('read_only') is False])
            elif st in (401, 403, 404):
                denied.add('deploy keys')
        repos.append(d)
    things, found = github_findings(user, scopes, expires, repos, now)
    notes = []
    if denied:
        notes.append('the token may not read: %s' % ', '.join(sorted(denied)))
    if cut or len([r for r in repos if not r['ARCHIVED']]) > looked:
        notes.append('%d repositories were looked at closely (the most recently pushed); the rest are only listed' % looked)
    return things, found, '; '.join(notes), cut


def set_key(which, path, actor=''):
    """Give the check a read-only key for Amazon ('aws-key') or a token for GitHub ('github-token') from a file only
    root can have written, or take it away again ('delete'). The key is tried once (a read) before it is kept."""
    part, dest = ('aws', AWS_KEY) if which == 'aws-key' else ('github', GH_KEY)
    name = PART_NAMES[part]
    if path == 'delete':
        try:
            os.unlink(dest)
        except FileNotFoundError:
            raise Fail(sec.E_NOTEXIST, 'no key for %s is set' % name)
        _event('action', 'Cloud and containers: the key for %s was removed.' % name, actor)
        run([part], force=True, tell=False)
        return {'ok': 'The key for %s is removed; that account is no longer looked at%s.' % (name, ' with it (the mail key still tells its own name)' if part == 'aws' else '')}
    if not os.path.isabs(path) or not os.path.isfile(path) or os.path.getsize(path) > 4096:
        raise Fail(sec.E_ARGS, 'a file with the key: its full path')
    with open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()
    if part == 'aws':
        kid = re.search(r'(?<![A-Z0-9])(A[KS]IA[A-Z0-9]{16})(?![A-Z0-9])', text)
        secret = re.search(r'(?<![A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])', text.replace(kid.group(1), ' ') if kid else '')
        if not kid or not secret:
            raise Fail(sec.E_INVALID, 'the file needs the access key ID (AKIA…) and the secret access key')
        if kid.group(1).startswith('ASIA'):
            raise Fail(sec.E_INVALID, 'that is a temporary key (ASIA…): it ends within hours. Make an access key for a user')
        region = re.search(r'\b((?:us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-\d)\b', text)
        creds = {'KEY_ID': kid.group(1), 'SECRET': secret.group(1), 'REGION': region.group(1) if region else 'us-east-1'}
        import hcp_ses as ses
        try:
            _, arn = ses.sts_identity(creds)
        except ses.Fail as e:
            raise Fail(sec.E_CONNECT, 'Amazon did not take the key: %s' % e)
        if arn.endswith(':root'):
            raise Fail(sec.E_INVALID, 'that is the root key of the account: it can do everything and must not sit on a server. Instead, ' + AWS_HOW)
        data, who = json.dumps(creds), arn.split(':', 5)[-1]
    else:
        m = re.search(r'(?<![A-Za-z0-9_])((?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,280})(?![A-Za-z0-9_])', text)
        if not m:
            raise Fail(sec.E_INVALID, 'the file needs a GitHub token (github_pat_… or ghp_…)')
        st, user, _ = _gh(m.group(1), '/user')
        if st != 200 or not isinstance(user, dict):
            raise Fail(sec.E_CONNECT, 'GitHub did not take the token (%d)' % st)
        data, who = m.group(1), _text(user.get('login'), 40)
    fd = os.open(dest + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(data)
    os.replace(dest + '.new', dest)
    _event('action', 'Cloud and containers: a key for %s was set (%s).' % (name, who), actor)
    r = run([part], force=True, tell=False)
    return {'ok': '%s took the key (%s). %s. The file %s is no longer needed: delete it.' % (name, who, r['ok'], path)}


def counted():
    """The open high and medium findings as they count in the risk score and for the triage: one each, and one for
    the same finding on many domains (thirteen domains with the same setting are one thing to do, not thirteen)."""
    out, groups = [], {}
    for f in listing()['FINDINGS']:
        if f['GONE'] or f['FINE'] or f['LEVEL'] == 'low':
            continue
        if f.get('GROUP'):
            groups.setdefault((f['PART'], f['LEVEL'], f['GROUP']), []).append(f)
        else:
            out.append(f)
    for (part, level, title), fs in groups.items():
        if len(fs) == 1:
            out.append(fs[0])
            continue
        names = sorted(f.get('WHERE', '') for f in fs)
        out.append(dict(fs[0], KEY='%s|group|%s' % (part, re.sub(r'\W+', '-', title.lower())[:40]), FIRST=min(f['FIRST'] for f in fs),
                        TITLE='%s on %d %s at %s: %s%s' % (title, len(fs), {'cloudflare': 'domains', 'github': 'repositories', 'aws': 'users'}.get(part, 'places'), PART_NAMES.get(part, part), ', '.join(names[:3]), ' and %d more' % (len(names) - 3) if len(names) > 3 else '')))
    out.sort(key=lambda f: (LEVELS.index(f['LEVEL']), f['TITLE']))
    return out


PARTS = {'containers': _part_containers, 'cloudflare': _part_cloudflare, 'aws': _part_aws, 'github': _part_github}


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
            except Exception as e:      # (a part that cannot be looked at is told; the others still are)
                db.execute('INSERT INTO parts (part, at, error) VALUES (?, ?, ?) ON CONFLICT(part) DO UPDATE SET at = excluded.at, error = excluded.error', (part, now, (str(e) or type(e).__name__)[:200]))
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
    """Which cloud accounts are connected, for the page."""
    out = {}
    try:
        tokens = _cf_tokens(_cf())
        out['cloudflare'] = ({'CONNECTED': 'yes', 'NAME': _text(tokens[0][2].get('ACCOUNT_NAME'), 80) or 'connected'} if tokens else
                             {'CONNECTED': 'no', 'HOW': 'not connected (a Cloudflare token is set on the panel\'s Security page, Cloudflare tab)'})
    except Exception:
        pass
    creds, own = _aws_creds()
    out['aws'] = ({'CONNECTED': 'yes', 'NAME': 'with its read-only key' if own else 'with the mail key only'} if creds else {'CONNECTED': 'no', 'HOW': 'not connected. To connect it, ' + AWS_HOW})
    out['github'] = {'CONNECTED': 'yes', 'NAME': 'with its token'} if _gh_token() else {'CONNECTED': 'no', 'HOW': 'not connected. To connect it, ' + GH_HOW}
    return out


def change(what, value='', actor=''):
    if what == 'fix':
        return fix(value, actor)
    if what in ('aws-key', 'github-token'):
        return set_key(what, value, actor)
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
            raise Fail(sec.E_ARGS, 'on | off | fine KEY | again KEY | fix KEY | aws-key FILE|delete | github-token FILE|delete')
        db.commit()
        return out
    finally:
        db.close()
