#!/usr/bin/python3
"""HestiaCP kit: a block notice for addresses the server's firewall turns away.

An address CrowdSec, a blocklist or fail2ban has blocked gets no answer at all: a real person
behind it (addresses are shared and change hands) sees a website that never loads and can't
tell why, or whom to ask. With v-change-sys-block-notice on, the web connections (ports 80 and
443) of a blocked address are answered by a small page instead: that the address is blocked,
why in plain words, and a reference code to give when asking for it to be unblocked. Mail, SSH
and every other port stay as silent as before.

How it works:
  - rules() (every minute, hestia-block-notice-rules.timer) reads the firewall's own INPUT
    chain and keeps a chain of its own in the nat table (HCP_NOTICE) that follows it: where
    INPUT would drop a web connection, HCP_NOTICE sends it to a port of the notice service.
    Each kind of block has its own pair of ports (plain, TLS), so the service knows the reason
    from the port alone and asks nothing of CrowdSec or the firewall.
  - serve() (hestia-block-notice.service) answers every request on those ports with the notice
    and nothing else: no files, no proxying, no state. It starts as root to read the websites'
    certificates (the browser asked for https://the-website), then becomes "nobody" for good.
    An address gets a few answers a minute; past that it is dropped as before.
  - The reference code holds the kind of block and the address, so it needs no records:
    v-list-block-notice CODE tells the administrator whose it is and what blocks it now.

  - nginx turns some visitors away itself: CrowdSec's bans again, for visitors who come through
    Cloudflare (the firewall sees Cloudflare's address, not theirs), the addresses a user keeps
    from their websites (hcp_siteblock) and the per-domain web firewall. nginx_sync() gives every
    website a small part (nginx.conf_00_block_notice) that sends those to the notice service on
    a port only this machine reaches (PROXY_PORT). The blocks themselves stay as they were
    ("deny", "return 403"): where this part is missing or the service is down, they still hold.
  - The blocklists reach those visitors through the same part: the very large lists, networks,
    IPv6 and the community list, none of which are in nginx's deny file (_lists_text). They pass
    over the addresses the firewall passes over. This block is the part's own: it goes when the
    notice is turned off, for visitors through Cloudflare.

The page never names a rule, a list or a scenario: only the kind of block.
"""
import base64
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
CONF = os.path.join(HESTIA, 'conf', 'block-notice.conf')
CHAIN = 'HCP_NOTICE'
BAN_SET = 'hcp-notice-ban'           # + 4 or 6: the addresses fail2ban blocks from the web
COMMENT = 'hestia block notice'
BASE_PORT = 8910                     # 12 ports: for each kind, plain and TLS
CONTACT_NAMES = ('sentinel', 'abuse', 'postmaster')     # looked for on the main domain when no contact is set
PER_MINUTE = 12                      # answers an address gets a minute; past that it is dropped
SERVICE = 'hestia-block-notice.service'
TIMER = 'hestia-block-notice-rules.timer'
CERTS_SEEN = '/run/hestia-block-notice/certs'       # what the service read at its start (_certs_mark)
UNITS = {
    SERVICE: '''# HestiaCP kit (v-change-sys-block-notice): tells a blocked address that it is blocked, and why.
# Answers with one small page and nothing else. Starts as root to read the websites'
# certificates, then becomes "nobody" (hcp_blocknotice.serve).
[Unit]
Description=HestiaCP block notice (a page for addresses the firewall turns away)
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_blocknotice.py serve
Restart=always
RestartSec=5
# certificates are read at the start: the rules job starts it again when one changed
# (never by a time limit: that reads as a service that keeps stopping)
RuntimeDirectory=hestia-block-notice
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_DAC_READ_SEARCH
SystemCallFilter=@system-service
MemoryMax=192M
TasksMax=160

[Install]
WantedBy=multi-user.target
''',
    'hestia-block-notice-rules.service': '''# HestiaCP kit (v-change-sys-block-notice): keeps the firewall's part of the block notice right
[Unit]
Description=HestiaCP block notice: firewall rules

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_blocknotice.py rules
''',
    TIMER: '''# HestiaCP kit (v-change-sys-block-notice): the firewall is built again now and then, and bans come and go
[Unit]
Description=HestiaCP block notice: firewall rules, every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
''',
}

# The kinds of block, in the order of their ports. What the page says of each: plain words, no
# rule or list named.
KINDS = ('community', 'lists', 'detected', 'security', 'signin', 'other', 'site', 'browser', 'account')
FW_KINDS = KINDS[:6]                 # the ones the firewall tells apart, by port
PROXY_PORT = BASE_PORT + 2 * len(FW_KINDS)      # on 127.0.0.1: nginx passes the address and the kind
ORIGINS = {'CAPI': 'community', 'cscli-import': 'lists', 'lists': 'lists', 'crowdsec': 'detected', 'cscli': 'security'}
REASON = {
    'en': {
        'community': 'Your address is on a community list of addresses reported for attacks on other servers.',
        'lists': 'Your address is on a shared list of addresses caught attacking or probing servers.',
        'detected': 'This server saw activity from your address that looked like an attack or a scan.',
        'security': 'Your address touched something on this server that only an attack would, or an administrator blocked it.',
        'signin': 'Too many failed sign-ins or refused requests came from your address.',
        'other': "Your address is blocked by this server's security.",
        'site': 'The owner of this website has blocked your address.',
        'browser': 'The owner of this website has blocked this browser.',
        'account': 'This browser has been blocked from signing in to this account.',
    },
    'es': {
        'community': 'Su dirección está en una lista comunitaria de direcciones denunciadas por ataques a otros servidores.',
        'lists': 'Su dirección está en una lista compartida de direcciones sorprendidas atacando o sondeando servidores.',
        'detected': 'Este servidor vio actividad desde su dirección que parecía un ataque o un escaneo.',
        'security': 'Su dirección tocó algo en este servidor que solo un ataque tocaría, o un administrador la bloqueó.',
        'signin': 'Desde su dirección llegaron demasiados inicios de sesión fallidos o solicitudes rechazadas.',
        'other': 'Su dirección está bloqueada por la seguridad de este servidor.',
        'site': 'El propietario de este sitio web ha bloqueado su dirección.',
        'browser': 'El propietario de este sitio web ha bloqueado este navegador.',
        'account': 'Se ha bloqueado el inicio de sesión en esta cuenta desde este navegador.',
    },
}
TEXT = {
    'en': {'title': 'Access blocked', 'lead': 'This server is not accepting connections from your address.', 'address': 'Your address',
           'reason': 'Reason', 'shared': 'Addresses are shared and change hands, so this may have nothing to do with you.',
           'ask': 'To ask for it to be unblocked, contact %s and give this reference code:',
           'owner': 'the administrator of this website', 'code': 'Reference code', 'when': 'Time'},
    'es': {'title': 'Acceso bloqueado', 'lead': 'Este servidor no acepta conexiones desde su dirección.', 'address': 'Su dirección',
           'reason': 'Motivo', 'shared': 'Las direcciones se comparten y cambian de manos, así que esto puede no tener nada que ver con usted.',
           'ask': 'Para pedir que se desbloquee, póngase en contacto con %s e indique este código de referencia:',
           'owner': 'el administrador de este sitio web', 'code': 'Código de referencia', 'when': 'Hora'},
}

# what the page says instead, where the block isn't the whole server's or isn't on the address
_SHARED = {'en': 'If others use this device too, this may have nothing to do with you.',
           'es': 'Si otras personas usan este dispositivo, esto puede no tener nada que ver con usted.'}
TEXT_OF = {
    'en': {'site': {'lead': 'This website is not accepting visits from your address.'},
           'browser': {'lead': 'This website is not accepting visits from this browser.', 'shared': _SHARED['en']},
           'account': {'lead': 'You have been signed out.', 'shared': _SHARED['en']}},
    'es': {'site': {'lead': 'Este sitio web no acepta visitas desde su dirección.'},
           'browser': {'lead': 'Este sitio web no acepta visitas desde este navegador.', 'shared': _SHARED['es']},
           'account': {'lead': 'Se ha cerrado su sesión.', 'shared': _SHARED['es']}},
}


class Fail(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def conf():
    out = {'ON': 'no', 'CONTACT': '', 'CHANCE': 'no'}
    try:
        with open(CONF, encoding='utf-8') as f:
            out.update(dict(re.findall(r"^(\w+)='([^'\n]*)'$", f.read(), re.M)))
    except OSError:
        pass
    return out


def main_domain():
    """The server's main mail domain: SYSTEM_MAIL_DOMAIN, or its host name without the first label."""
    import socket
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^SYSTEM_MAIL_DOMAIN='([a-z0-9.-]+)'", f.read(), re.M)
        if m:
            return m.group(1)
    except OSError:
        pass
    name = socket.gethostname().lower()
    name = name if '.' in name else socket.getfqdn().lower()
    return name.partition('.')[2] if name.count('.') >= 2 else name


def contact():
    """Whom the notice says to contact: what was set, or else the first of sentinel@, abuse@ and
    postmaster@ that is a mailbox on the server's main domain. '' (the page then says "the
    administrator of this website") when there is none, or when it was set to none. Read as root."""
    import glob
    c = conf().get('CONTACT', '')
    if c:
        return '' if c == 'none' else c
    domain = main_domain()
    if not re.fullmatch(r'[a-z0-9.-]{1,253}', domain):
        return ''
    have = set()
    for path in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'mail', domain + '.conf')):
        try:
            with open(path, encoding='utf-8') as f:
                for line in f:
                    v = dict(re.findall(r"(\w+)='([^']*)'", line))
                    if v.get('SUSPENDED') != 'yes':
                        have.add(v.get('ACCOUNT'))
        except OSError:
            continue
    return next(('%s@%s' % (n, domain) for n in CONTACT_NAMES if n in have), '')


def write_conf(c):
    with open(CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % (k, str(c[k]).replace("'", '')) for k in sorted(c)))
    os.chmod(CONF + '.new', 0o644)
    os.replace(CONF + '.new', CONF)


def port_of(kind, tls):
    return BASE_PORT + 2 * KINDS.index(kind) + (1 if tls else 0)


# ------------------------------------------------------------------ the reference code

_B32 = 'ABCDEFGHJKMNPQRSTVWXYZ0123456789'    # no I, L, O or U: read aloud and typed without mix-ups


def _b32(data):
    n, bits = int.from_bytes(data, 'big'), len(data) * 8
    pad = -bits % 5
    n <<= pad
    return ''.join(_B32[(n >> s) & 31] for s in range(bits + pad - 5, -1, -5))


def code_of(kind, ip):
    """The reference code a notice shows: the kind of block, the address and a check letter, as
    BN3-XXXX-XXXX (longer for IPv6)."""
    body = str(KINDS.index(kind)) + _b32(ipaddress.ip_address(ip).packed)
    body += _B32[sum((i + 1) * _B32.index(c) for i, c in enumerate(body[1:])) % 32]
    return 'BN' + body[0] + '-' + '-'.join(body[i:i + 4] for i in range(1, len(body), 4))


def decode(code):
    """(kind, address) of a reference code, however it was typed; Fail when it is not one."""
    text = re.sub(r'[^A-Z0-9]', '', str(code or '').upper().replace('I', '1').replace('L', '1').replace('O', '0').replace('U', 'V'))
    m = re.fullmatch(r'BN([0-%d])([%s]{8}|[%s]{27})' % (len(KINDS) - 1, _B32, _B32), text)
    if not m:
        raise Fail(3, 'not a reference code of a block notice')
    body, check = m.group(2)[:-1], m.group(2)[-1]
    if _B32[sum((i + 1) * _B32.index(c) for i, c in enumerate(body)) % 32] != check:
        raise Fail(3, 'the reference code has a typing mistake in it')
    size = 4 if len(body) == 7 else 16
    n = 0
    for c in body:
        n = n << 5 | _B32.index(c)
    n >>= len(body) * 5 - size * 8
    return KINDS[int(m.group(1))], str(ipaddress.ip_address(n.to_bytes(size, 'big')))


# ------------------------------------------------------------------ the firewall's part

def _run(cmd, timeout=60, data=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=data)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, '', str(e)


def _web(rule):
    """Whether a rule of INPUT applies to a new TCP connection to port 80 or 443 from anywhere
    (or from the networks it names: those are returned). None: it does not; else (source, interface)."""
    words = rule.split()
    if '!' in words or '-d' in words or '--sport' in words or '--sports' in words:
        return None
    if '-p' in words and words[words.index('-p') + 1] != 'tcp':
        return None
    for flag in ('--dport', '--dports'):
        if flag in words:
            hit = False
            for part in words[words.index(flag) + 1].split(','):
                lo, _, hi = part.partition(':')
                hit = hit or any(int(lo) <= p <= int(hi or lo) for p in (80, 443))
            if not hit:
                return None
    if '--state' in words or '--ctstate' in words:
        return None
    return (words[words.index('-s') + 1] if '-s' in words else '', words[words.index('-i') + 1] if '-i' in words else '')


def plan(input_rules, chains, v6=False, own=''):
    """What HCP_NOTICE holds, from INPUT as iptables -S prints it and the chains it jumps to
    ({name: [rules]}): (rules of HCP_NOTICE without their "-A HCP_NOTICE ", addresses for the
    ban set). It follows INPUT in its order: a source INPUT lets in before a block is passed
    over, and a block becomes a redirect to the port of its kind. OWN: the set of whom this server
    banned itself, when the others on a blocklist have one chance (they go on to nginx)."""
    out, bans = [], []
    limit = ('-m hashlimit --hashlimit-upto %d/min --hashlimit-burst %d --hashlimit-mode srcip --hashlimit-name hcpnotice%s'
             % (PER_MINUTE, PER_MINUTE, '6' if v6 else '4'))

    def send(match, kind):
        for port, tls in ((80, False), (443, True)):
            out.append('-p tcp -m tcp --dport %d %s %s -j REDIRECT --to-ports %d' % (port, match, limit, port_of(kind, tls)))

    ban_sent = False
    for rule in input_rules:
        m = re.search(r' -j (\S+)', rule)
        hit = _web(rule) if m else None
        if hit is None:
            continue
        source, iface = hit
        target = m.group(1)
        if target == 'ACCEPT':
            if source or iface:
                out.append(' '.join(filter(None, ('-s ' + source if source else '', '-i ' + iface if iface else '', '-j RETURN'))))
            else:
                break                         # the web is open to everyone from here on: nothing below blocks it
            continue
        if source or iface or target in ('DROP', 'REJECT', 'RETURN', 'LOG'):
            continue
        skip = ''
        for line in chains.get(target) or []:
            s = re.search(r'-m set --match-set (\S+) src', line)
            j = re.search(r' -j (\S+)', line)
            if not j or ' ! ' in line or '--dport' in line or '-p ' in line:
                continue
            if s and j.group(1) == 'RETURN':
                skip += ' -m set ! --match-set %s src' % s.group(1)
            elif s and j.group(1) in ('DROP', 'REJECT'):
                origin = re.search(r'--comment "?CrowdSec: ([\w-]+)', line)
                kind = ORIGINS.get(origin.group(1), 'other') if origin else ('lists' if not target.upper().startswith('CROWDSEC') else 'other')
                only = ' -m set --match-set %s src' % own if own and kind in ('lists', 'community') else ''
                send('-m set --match-set %s src%s%s' % (s.group(1), skip, only), kind)
            elif j.group(1) in ('DROP', 'REJECT'):
                a = re.search(r'-s (\S+)', line)
                if a and not s:
                    bans.append(a.group(1))
        if bans and not ban_sent:
            # the ban set is one set: its redirect is given once, where the first chain with such bans stands
            send('-m set --match-set %s%d src' % (BAN_SET, 6 if v6 else 4), 'signin')
            ban_sent = True
    return out, sorted(set(bans))


def _first_block(lines):
    """The place in INPUT of the first rule that is not a plain ACCEPT (the first block)."""
    return next((i for i, l in enumerate(lines) if not l.endswith('-j ACCEPT')), len(lines))


def rules(on=None):
    """The firewall's part put right, for IPv4 and IPv6: HCP_NOTICE in the nat table, the jump to
    it, the ports of the notice service open to connections that were sent there (and to no
    others), the set of fail2ban's web bans. ON False (or the feature off, or its service not
    running): all of it taken away. Returns the number of redirects in place."""
    if on is None:
        on = conf().get('ON') == 'yes' and _run(['systemctl', 'is-active', '--quiet', SERVICE])[0] == 0
    count = 0
    ports = '%d:%d' % (BASE_PORT, BASE_PORT + 2 * len(FW_KINDS) - 1)
    for tool, v6 in (('iptables', False), ('ip6tables', True)):
        ipt = lambda *a, tool=tool: _run([tool, '-w', '5'] + list(a))
        if ipt('-t', 'nat', '-S', 'PREROUTING')[0] != 0:
            continue                          # no nat table for this family here
        code, out, _ = ipt('-S', 'INPUT')
        lines = [l for l in out.splitlines() if l.startswith('-A INPUT')]
        accept = ['-p', 'tcp', '-m', 'multiport', '--dports', ports, '-m', 'conntrack', '--ctstate', 'DNAT',
                  '-m', 'comment', '--comment', COMMENT, '-j', 'ACCEPT']
        jump = ['-p', 'tcp', '-m', 'multiport', '--dports', '80,443', '-j', CHAIN]
        state = '/run/hestia-block-notice.%s' % tool      # the rules as they were last put in
        mine = [i for i, l in enumerate(lines) if COMMENT in l]
        has_jump = ipt('-t', 'nat', '-C', 'PREROUTING', *jump)[0] == 0
        name = '%s%d' % (BAN_SET, 6 if v6 else 4)
        want, bans = [], []
        if on:
            chains = {}
            for l in lines:
                m = re.search(r' -j (\S+)', l)
                if m and m.group(1) not in chains and m.group(1) not in ('ACCEPT', 'DROP', 'REJECT', 'RETURN', 'LOG'):
                    c2, o2, _ = ipt('-S', m.group(1))
                    chains[m.group(1)] = [x for x in o2.splitlines() if x.startswith('-A ')] if c2 == 0 else []
            want, bans = plan([l for l in lines if COMMENT not in l], chains, v6, chance_set(6 if v6 else 4))
        if not want:
            if has_jump:
                ipt('-t', 'nat', '-D', 'PREROUTING', *jump)
            if ipt('-t', 'nat', '-S', CHAIN)[0] == 0:
                ipt('-t', 'nat', '-F', CHAIN)
                ipt('-t', 'nat', '-X', CHAIN)
            for _ in mine:
                ipt('-D', 'INPUT', *accept)
            _run(['ipset', 'destroy', name])
            if os.path.exists(state):
                os.remove(state)
            continue
        # fail2ban's web bans, as a set
        fam = 'inet6' if v6 else 'inet'
        _run(['ipset', 'create', '-exist', name, 'hash:net', 'family', fam])
        _run(['ipset', 'destroy', name + '-new'])
        _run(['ipset', 'restore'], data='\n'.join(['create %s-new hash:net family %s' % (name, fam)] +
                                                 ['add %s-new %s' % (name, b) for b in bans]) + '\n')
        _run(['ipset', 'swap', name + '-new', name])
        _run(['ipset', 'destroy', name + '-new'])
        # the service's ports, for connections that were sent there: before the first block
        if len(mine) != 1 or mine[0] > _first_block(lines):
            for _ in mine:
                ipt('-D', 'INPUT', *accept)
            ipt('-I', 'INPUT', '1', *accept)
        code, out, _ = ipt('-t', 'nat', '-S', CHAIN)
        if code != 0:
            ipt('-t', 'nat', '-N', CHAIN)
            out = ''
        # (the firewall prints a rule in its own words, so what was put in is kept beside it)
        try:
            was = open(state, encoding='utf-8').read()
        except OSError:
            was = ''
        if was != '\n'.join(want) or sum(l.startswith('-A ') for l in out.splitlines()) != len(want):
            ipt('-t', 'nat', '-F', CHAIN)
            for w in want:
                if ipt('-t', 'nat', '-A', CHAIN, *w.split())[0] != 0:
                    ipt('-t', 'nat', '-F', CHAIN)        # a rule the firewall refused: no notice, blocks as before
                    want = []
                    break
            with open(state, 'w', encoding='utf-8') as f:
                f.write('\n'.join(want))
        if want and not has_jump:
            ipt('-t', 'nat', '-A', 'PREROUTING', *jump)
        count += sum('REDIRECT' in w for w in want)
    return count


# ------------------------------------------------------------------ the page

def _esc(s):
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def page(kind, ip, lang='en', contact='', now=None):
    """The notice, as HTML."""
    t, lang = (TEXT['es'], 'es') if lang == 'es' else (TEXT['en'], 'en')
    t = dict(t, **TEXT_OF[lang].get(kind, {}))
    stamp = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(now or time.time()))
    who = _esc(contact) if contact else t['owner']
    if re.fullmatch(r'[^@\s<>"]+@[^@\s<>"]+\.[A-Za-z]{2,}', contact or ''):
        who = '<!--email_off--><a href="mailto:%s">%s</a><!--/email_off-->' % (_esc(contact), _esc(contact))  # (Cloudflare hides it otherwise)
    elif re.fullmatch(r'https://[^\s<>"]+', contact or ''):
        who = '<a href="%s" rel="noreferrer">%s</a>' % (_esc(contact), _esc(contact))
    code = code_of(kind, ip)
    return '''<!doctype html>
<html lang="%(lang)s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>%(title)s</title>
<style>
html { color-scheme: light dark; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 20px; box-sizing: border-box;
  font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif; background: #f3f4f7; color: #1d2433; }
main { box-sizing: border-box; width: min(560px, 100%%); padding: 28px 26px 24px; border-radius: 14px; background: #fff;
  border: 1px solid #d0d5dd; border-top: 5px solid #b42318; }
h1 { font-size: 22px; line-height: 1.3; margin: 0 0 8px; }
p { margin: 0 0 14px; }
dl { margin: 0 0 16px; padding: 14px 16px; border-radius: 10px; background: #f3f4f7; }
dt { font-size: 13px; font-weight: 600; color: #5b6475; }
dd { margin: 0 0 10px; overflow-wrap: anywhere; }
dd:last-child { margin-bottom: 0; }
.small { font-size: 14px; color: #5b6475; }
.code { margin: 0 0 14px; padding: 12px 14px; border-radius: 10px; border: 1px dashed #98a2b3; text-align: center;
  font: 600 20px/1.3 ui-monospace, "SFMono-Regular", Consolas, "Liberation Mono", monospace; letter-spacing: .04em;
  overflow-wrap: anywhere; user-select: all; }
a { color: #1f5fd6; }
@media (prefers-color-scheme: dark) {
  body { background: #12151b; color: #e7eaf0; }
  main { background: #1b1f27; border-color: #343b48; border-top-color: #f97066; }
  dl { background: #12151b; }
  dt, .small { color: #a3abba; }
  .code { border-color: #5b6475; }
  a { color: #8fb3ff; }
}
</style></head><body><main>
<h1>%(title)s</h1>
<p>%(lead)s</p>
<dl><dt>%(reason_label)s</dt><dd>%(reason)s</dd><dt>%(address_label)s</dt><dd>%(ip)s</dd><dt>%(when_label)s</dt><dd>%(stamp)s</dd></dl>
<p class="small">%(shared)s</p>
<p>%(ask)s</p>
<p class="code" aria-label="%(code_label)s">%(code)s</p>
</main></body></html>
''' % {'lang': lang, 'title': t['title'], 'lead': t['lead'], 'reason_label': t['reason'], 'reason': _esc(REASON[lang][kind]),
       'address_label': t['address'], 'ip': _esc(ip), 'when_label': t['when'], 'stamp': stamp, 'shared': t['shared'],
       'ask': t['ask'] % who, 'code_label': t['code'], 'code': code}


def answer(kind, ip, head, contact=''):
    """The bytes sent back for a request whose first lines are HEAD (bytes)."""
    text = head.decode('latin-1', 'replace')
    lang = re.search(r'^accept-language:\s*([a-z]{2})', text, re.I | re.M)
    body = page(kind, ip, 'es' if lang and lang.group(1).lower() == 'es' else 'en', contact).encode('utf-8')
    headers = ('HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n'
               'Cache-Control: no-store, no-transform\r\nX-Robots-Tag: noindex, nofollow\r\nX-Content-Type-Options: nosniff\r\n'
               "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\n"
               'Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n' % len(body)).encode('ascii')
    return headers + (b'' if text[:5].upper() == 'HEAD ' else body)


def passed_on(head):
    """(address, kind) that nginx passes on with a visitor it turned away; ValueError without them."""
    text = head.decode('latin-1', 'replace')
    ip = re.search(r'^x-real-ip:\s*([0-9A-Fa-f.:]{2,45})\s*$', text, re.I | re.M)
    kind = re.search(r'^x-notice-kind:\s*([a-z]{1,20})\s*$', text, re.I | re.M)
    kind = kind.group(1) if kind else ''
    return str(ipaddress.ip_address(ip.group(1) if ip else '')), kind if kind in KINDS else 'other'


# ------------------------------------------------------------------ nginx's part

BANS = '/etc/nginx/conf.d/crowdsec-bans.conf'                    # cs-nginx-ban-apply
WEB_FIREWALL = '/etc/nginx/conf.d/hestia-web-firewall.conf'      # v-rebuild-web-firewall
NGX_MAP = '/etc/nginx/conf.d/hestia-block-notice.conf'
NGX_NAME = '00_block_notice'         # first of a website's includes: before their own "return 403"
NGX_REFUSED = '/run/hestia-block-notice.nginx-refused'
# The blocklists for visitors who come through Cloudflare: the firewall sees only Cloudflare's
# address, nginx the visitor's own. The very large lists are kept as ranges, which nginx turns
# into a binary file once and reads in a moment from then on.
NGX_LISTS = '/etc/nginx/conf.d/hestia-block-lists.conf'
NGX_BIG = '/etc/nginx/hestia-lists'
NGX_KNOWN = '/etc/nginx/conf.d/hestia-known-browsers.conf'      # hcp_known
# The panel's own web server (port 2083), which knows neither the bans nor the lists for visitors
# through Cloudflare. Its nginx.conf gets two includes that may match nothing.
PANEL_DIR = os.path.join(HESTIA, 'nginx', 'conf')
PANEL_BIN = os.path.join(HESTIA, 'nginx', 'sbin', 'hestia-nginx')
PANEL_REFUSED = '/run/hestia-block-notice.panel-refused'
PANEL_SERVER = '''# HestiaCP kit (v-change-sys-block-notice): a visitor on a blocklist or banned is told so, and why
if ($hcp_listed) { rewrite ^ /hcp-block-notice/ last; }
location = /hcp-block-notice/ {
	internal;
	limit_req zone=hcp_notice burst=%(burst)d nodelay;
	limit_req_status 403;
	error_page 403 502 504 = @hcp_notice_plain;
	add_header X-Robots-Tag "noindex, nofollow" always;
	proxy_method GET;
	proxy_pass_request_body off;
	proxy_set_header Content-Length "";
	proxy_set_header Cookie "";
	proxy_set_header Authorization "";
	proxy_set_header Host $host;
	proxy_set_header X-Real-IP $hcp_visitor;
	proxy_set_header X-Notice-Kind $hcp_listed;
	proxy_connect_timeout 3s;
	proxy_read_timeout 8s;
	proxy_pass http://127.0.0.1:%(port)d;
}
location @hcp_notice_plain { return 403; }
'''
# One chance (v-change-sys-blocklist-chance): on the websites, an address that is only on a
# blocklist is let in until it asks for something nobody but an attacker wants. That request is
# turned away and the address banned for good (hcp_security.chance_run). Everywhere else (webmail,
# the administrator's own websites, the panel, SSH, mail) a listed address stays blocked, and one
# this server banned itself has no chance. The panel and webmail do open from a listed address to a
# browser that signed in there before (hcp_known). Whatever this rests on missing, it is blocked as before.
CHANCE_MARK = '# one chance: on'
CHANCE_OWN = 'hcp-notice-own'                 # + 4 or 6: whom this server banned itself
CHANCE_COMMENT = 'hestia one chance'
CHANCE_UNITS = {
    'hestia-block-notice-chance.path': '''# HestiaCP kit (v-change-sys-blocklist-chance): a chance used up is acted on at once
[Unit]
Description=HestiaCP blocklists: watch for a listed address that used up its chance

[Path]
PathModified=/var/log/nginx/hestia-chance.hits
Unit=hestia-block-notice-chance.service

[Install]
WantedBy=multi-user.target
''',
    'hestia-block-notice-chance.service': '''# HestiaCP kit (v-change-sys-blocklist-chance)
[Unit]
Description=HestiaCP blocklists: ban who used up the one chance
StartLimitIntervalSec=0

[Service]
Type=oneshot
# wait a moment so the requests of one burst are handled in one run
ExecStartPre=/bin/sleep 1
ExecStart=/usr/bin/python3 /opt/hestia-mail-shares/lib/hcp_blocknotice.py chance
'''}
BAD_PATHS = (
    r'/\.(env|git|svn|hg|aws|ssh|docker|kube|vscode|idea|npmrc|htpasswd|htaccess|DS_Store|bash_history|my\.cnf)([/._~-]|$)',
    r'/wp-config\.(php[^/]+|bak|old|txt|save|swp)', r'/wlwmanifest\.xml$', r'/wp-content/plugins/[^/]+/readme\.txt$',
    r'/(info|phpinfo|php_info|phpversion|php-info|adminer|eval-stdin|shell|wso|alfa|alfacgiapi|c99|r57|cmd|webshell)\.php$',
    r'/(phpmyadmin|pma|myadmin|phpunit|cgi-bin|_ignition|_profiler|actuator|boaform|GponForm|HNAP1|solr|telescope|server-status|jenkins|geoserver)(/|$)',
    r'/(manager/html|owa/auth|ecp/|autodiscover/autodiscover\.json|remote/login|dana-na/|vpn/\.\./|_all_dbs|containers/json|druid/index)',
    r'/(secrets?|credentials|docker-compose|appsettings|database|application)\.(json|ya?ml|ini|properties|env)$',
    r'/(id_rsa|id_ed25519|id_ecdsa|\.?htpasswd|sftp-config\.json|google-credentials\.json|composer\.(json|lock)|web\.config|wp-content/debug\.log)$', r'\.(sql|sql\.gz|sql\.zip|bak|swp|php~|php\.old|php\.save)$',
    r'/etc/(passwd|shadow)', r'\.\./\.\.')
BAD_ARGS = (
    r'(\.|%2e)(\.|%2e)(/|%2f)(\.|%2e)(\.|%2e)', r'etc(/|%2f)(passwd|shadow)', r'\$(\{|%7b)jndi', r'(\$|%24)(\{|%7b)jndi',
    r'union(\+|%20|/\*.*\*/)+(all(\+|%20)+)?select', r'php(:|%3a)(/|%2f)(/|%2f)(input|filter)', r'allow_url_include', r'auto_prepend_file',
    r'(<|%3c)script', r'base64_decode', r'(;|%3b|\||%7c|`|%60)(\+|%20)*(wget|curl|chmod|busybox|nc)(\+|%20)', r'invokefunction')
BAD_AGENTS = (
    r'sqlmap|nikto|nuclei|masscan|zgrab|wpscan|gobuster|dirbuster|feroxbuster|l9explore|l9tcpid|acunetix|nessus|openvas|fuzz faster',
    r'\$\{jndi', r'\(\)\s*\{\s*:')
OURS_SAVED = '/run/hestia-block-notice.ours'
SITE_TEXT = '''# HestiaCP kit (v-change-sys-block-notice): a visitor nginx blocks is told so, and why
set $hcp_nk "";
if ($hcp_listed) { set $hcp_nk $hcp_listed; }
%(own)sif ($hcp_notice) { set $hcp_nk $hcp_notice; }
if ($hcp_nk) { rewrite ^ /hcp-block-notice/ last; }
location = /hcp-block-notice/ {
    internal;
    allow all;
    auth_basic off;
    limit_req zone=hcp_notice burst=%(burst)d nodelay;
    limit_req_status 403;
    error_page 403 502 504 = @hcp_notice_plain;
    sub_filter "<hcp-nothing>" "";
    add_header X-Robots-Tag "noindex, nofollow" always;
    proxy_method GET;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Cookie "";
    proxy_set_header Authorization "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Notice-Kind $hcp_nk;
    proxy_cache off;
    proxy_intercept_errors off;
    proxy_connect_timeout 3s;
    proxy_read_timeout 8s;
    proxy_pass http://127.0.0.1:%(port)d;
}
location @hcp_notice_plain { return 403; }
'''


class _Lock:
    """One change of nginx's part at a time (the timer, CrowdSec's bans, a user's blocks)."""
    def __enter__(self):
        import fcntl
        self.f = open('/run/hestia-block-notice.lock', 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *_):
        self.f.close()


def _read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError:
        return None


def _put(path, text, mode=0o644):
    if text is None:
        if os.path.lexists(path):
            os.remove(path)
        return
    with open(os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def _user_var(user):
    import hashlib
    return 'hcp_nu_' + hashlib.sha1(user.encode()).hexdigest()[:12]


def _panel_users():
    root = os.path.join(HESTIA, 'data', 'users')
    return [u for u in (sorted(os.listdir(root)) if os.path.isdir(root) else [])
            if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', u) and os.path.isdir(os.path.join(root, u))]


def _ban_kinds():
    """{address: kind} of CrowdSec's decisions, asked of CrowdSec itself. Slow with thousands of
    bans (a quarter of a minute), so only when the notice is turned on."""
    code, out, _ = _run(['cscli', 'decisions', 'list', '--limit', '0', '-o', 'json'], 120)
    found = {}
    try:
        for a in (json.loads(out) or []) if code == 0 else []:
            for d in a.get('decisions') or []:
                kind = ORIGINS.get(d.get('origin'), 'other')
                if kind in ('detected', 'security') or d.get('value') not in found:     # what this server saw comes first
                    found[d.get('value')] = kind
    except (ValueError, AttributeError, TypeError):
        pass
    return found


def _map_text(kinds=None):
    """The map nginx reads: each address it denies and the kind of block, and per user the
    addresses they keep from their websites. KINDS: what is known of addresses new to it."""
    known = dict(re.findall(r'^\t([0-9.]+) ([a-z]+);$', (_read(NGX_MAP) or '').partition('geo $hcp_nu_')[0], re.M))
    known.update(kinds or {})
    out = ['# HestiaCP kit (v-change-sys-block-notice): whom nginx turns away, and the kind of block.',
           '# Written from crowdsec-bans.conf and the users\' own blocks whenever they change.',
           'limit_req_zone $binary_remote_addr zone=hcp_notice:2m rate=%dr/m;' % PER_MINUTE, 'geo $hcp_notice {', '\tdefault "";']
    seen = set()
    for ip in re.findall(r'^deny ([0-9.]+);$', _read(BANS) or '', re.M):
        if ip not in seen:
            seen.add(ip)
            kind = known.get(ip)
            out.append('\t%s %s;' % (ip, kind if kind in KINDS else 'other'))
    out.append('}')
    import hcp_siteblock
    for user in _panel_users():
        out += ['# ' + user, 'geo $%s {' % _user_var(user), '\tdefault "";']
        for k in sorted(hcp_siteblock._live(hcp_siteblock.read(user))):
            try:
                out.append('\t%s site;' % ipaddress.ip_network(k))
            except ValueError:
                pass
        out.append('}')
    return '\n'.join(out) + '\n'


def chance_on():
    c = conf()
    return c.get('ON') == 'yes' and c.get('CHANCE') == 'yes'


def chance_set(version):
    """The set of whom this server banned itself, when listed addresses have their chance and nginx
    has taken its part in it; '' otherwise: the firewall then blocks them as before."""
    if not chance_on() or CHANCE_MARK not in (_read(NGX_LISTS) or ''):
        return ''
    name = CHANCE_OWN + str(version)
    return name if _run(['ipset', 'list', '-t', name])[0] == 0 else ''


def _own_sets():
    """Those sets filled anew. False when CrowdSec's database can't be read."""
    import hcp_security as sec
    own = sec.own_bans()
    if own is None:
        return False
    for v, fam in ((4, 'inet'), (6, 'inet6')):
        name, nets = CHANCE_OWN + str(v), set()
        for value in own:
            try:
                n = ipaddress.ip_network(value, strict=False)
                if n.version == v and n.prefixlen:
                    nets.add(str(n))
            except ValueError:
                pass
        _run(['ipset', 'create', '-exist', name, 'hash:net', 'family', fam])
        _run(['ipset', 'destroy', name + '-new'])
        code = _run(['ipset', 'restore'], data='\n'.join(['create %s-new hash:net family %s maxelem 262144' % (name, fam)] +
                                                         ['add %s-new %s' % (name, n) for n in sorted(nets)]) + '\n')[0]
        if code == 0:
            code = _run(['ipset', 'swap', name + '-new', name])[0]
        _run(['ipset', 'destroy', name + '-new'])
        if code != 0:
            return False
    return True


def chance_rules():
    """The firewall's part of the one chance: connections of listed addresses to ports 80 and 443
    pass its blocklist rules and reach nginx, unless this server banned the address itself.
    Without the chance, or anything it needs, all of it is taken away."""
    import hcp_security as sec
    live = chance_on() and CHANCE_MARK in (_read(NGX_LISTS) or '') and _own_sets()
    for v, tool in ((4, 'iptables'), (6, 'ip6tables')):
        own = CHANCE_OWN + str(v)
        code, out, _ = _run([tool, '-w', '5', '-S', 'CROWDSEC_CHAIN'])
        lines = [l for l in out.splitlines() if l.startswith('-A ')] if code == 0 else []
        mine = [l for l in lines if CHANCE_COMMENT in l]
        sets = [m.group(1) for l in lines for m in [re.search(r'--match-set (\S+) src .*--comment "?CrowdSec: ([\w-]+)', l)]
                if m and ORIGINS.get(m.group(2)) in ('lists', 'community')] if live else []
        rule = lambda s, own=own: ['-p', 'tcp', '-m', 'multiport', '--dports', '80,443', '-m', 'set', '--match-set', s, 'src',
                                   '-m', 'set', '!', '--match-set', own, 'src', '-m', 'comment', '--comment', CHANCE_COMMENT, '-j', 'RETURN']
        have = [re.search(r'--match-set (\S+) src', l).group(1) for l in mine]
        if sorted(have) != sorted(sets) or lines[:len(mine)] != mine:
            for s in have:
                _run([tool, '-w', '5', '-D', 'CROWDSEC_CHAIN'] + rule(s))
            for s in sets:
                _run([tool, '-w', '5', '-I', 'CROWDSEC_CHAIN', '1'] + rule(s))
        code, out, _ = _run([tool, '-w', '5', '-S', sec.BL_CHAIN])
        if code == 0 and (own in out) != bool(live):
            if live:
                sec.bl_rules()
            else:                             # first the way in, whatever else goes wrong
                _run([tool, '-w', '5', '-D', sec.BL_CHAIN, '-p', 'tcp', '-m', 'multiport', '--dports', '80,443',
                      '-m', 'set', '!', '--match-set', own, 'src', '-j', 'RETURN'])
    return bool(live)


def listed_only(ips):
    """Those of IPS that are banned only because a blocklist holds them, when such addresses have
    their chance: nginx's deny file (cs-nginx-ban-apply) leaves them out."""
    if not chance_on() or CHANCE_MARK not in (_read(NGX_LISTS) or ''):
        return set()
    import hcp_security as sec
    own = sec.own_bans()
    if own is None:
        return set()
    listed = {v for v, o in sec.crowdsec_wide() if ORIGINS.get(o) in ('lists', 'community')}
    return {ip for ip in ips if ip in listed and ip not in own}


def _deny_file(back=False):
    """nginx's deny file put right after the chance was turned on, or (BACK) off: every address
    CrowdSec has banned in it again."""
    tool = '/usr/local/bin/cs-nginx-ban-apply'
    if not os.path.exists(tool):
        return
    if back:
        import fcntl
        import hcp_security as sec
        os.makedirs('/run/cs-nginx-ban', mode=0o700, exist_ok=True)
        with open('/run/cs-nginx-ban/queue.lock', 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with open('/run/cs-nginx-ban/queue', 'a', encoding='utf-8') as f:
                f.writelines('add %s %s\n' % (v, o) for v, o in sec.crowdsec_wide()
                             if o != 'CAPI' and re.fullmatch(r'[0-9.]+', v))
    _run([tool, '--sweep'], 180)


def chance_change(state):
    """v-change-sys-blocklist-chance: on or off."""
    c = conf()
    if state == 'on' and c.get('ON') != 'yes':
        raise Fail(4, 'the block notice is off (v-change-sys-block-notice on): the one chance is part of it')
    c['CHANCE'] = 'yes' if state == 'on' else 'no'
    write_conf(c)
    if state == 'on':
        for name, text in CHANCE_UNITS.items():
            _put('/etc/systemd/system/' + name, text)
        open('/var/log/nginx/hestia-chance.hits', 'a').close()
        _run(['systemctl', 'daemon-reload'])
        if nginx_sync(True) < 0:
            chance_change('off')
            raise Fail(4, 'nginx did not take it: listed addresses are blocked, as before')
        _run(['systemctl', 'enable', '--now', 'hestia-block-notice-chance.path'])
        _deny_file()
        if not chance_rules():
            chance_change('off')
            raise Fail(4, 'CrowdSec\'s own bans could not be read: listed addresses are blocked, as before')
        rules()
        panel_sync(True)
        return
    chance_rules()
    rules()
    nginx_sync(True)
    panel_sync(True)
    _deny_file(back=True)
    _run(['systemctl', 'disable', '--now', 'hestia-block-notice-chance.path'])
    # a run the watcher just started: its unit taken away under it would stay behind as "failed"
    _run(['systemctl', 'stop', 'hestia-block-notice-chance.service'])
    for name in CHANCE_UNITS:
        _put('/etc/systemd/system/' + name, None)
    _run(['systemctl', 'reset-failed'] + list(CHANCE_UNITS))
    _run(['systemctl', 'daemon-reload'])
    for v in (4, 6):
        _run(['ipset', 'destroy', CHANCE_OWN + str(v)])


def chance_used():
    """Run when a listed address used up its chance: banned, and everything told at once."""
    import hcp_security as sec
    n = sec.chance_run()
    if n:
        chance_rules()
        nginx_sync(True)
        panel_sync(True)
    return n


def _big_file():
    """The very large lists' IPv4 addresses as one file of ranges for nginx, made when a list
    changed; (its path or '', the lists' IPv6 entries)."""
    import hashlib
    import hcp_security as sec
    paths = [os.path.join(sec.BL_DIR, n + '.addrs') for n in sec.bl_direct()]
    paths = [p for p in paths if os.path.isfile(p)]
    if not paths:
        return '', []
    mark = hashlib.sha256(repr([(p, os.stat(p).st_size, os.stat(p).st_mtime_ns) for p in paths]).encode()).hexdigest()[:16]
    path, six = os.path.join(NGX_BIG, mark + '.conf'), os.path.join(NGX_BIG, mark + '.six')
    if not (os.path.exists(path) and os.path.exists(six)):
        os.makedirs(NGX_BIG, mode=0o700, exist_ok=True)
        spans, v6 = [], []
        for p in paths:
            with open(p, encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if ':' in line:
                        v6.append(line)
                    elif line:
                        ip, _, bits = line.partition('/')
                        a, b, c, d = ip.split('.')
                        first = int(a) << 24 | int(b) << 16 | int(c) << 8 | int(d)
                        spans.append(first << 32 | first + (1 << 32 - int(bits or 32)) - 1)
        spans.sort()
        tmp = '%s.%d' % (path, os.getpid())
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='ascii') as f:
            def put(a, b):
                f.write('%d.%d.%d.%d-%d.%d.%d.%d lists;\n' % (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255, b >> 24, b >> 16 & 255, b >> 8 & 255, b & 255))
            start = end = None
            for s in spans:
                a, b = s >> 32, s & 0xffffffff
                if end is not None and a <= end + 1:
                    end = max(end, b)
                    continue
                if end is not None:
                    put(start, end)
                start, end = a, b
            if end is not None:
                put(start, end)
        _put(six, '\n'.join(sorted(set(v6))) + '\n', 0o600)
        os.replace(tmp, path)
    return path if os.path.getsize(path) else '', (_read(six) or '').split()


def _ours():
    """The networks the blocklists pass over: what the firewall's rules for them use, or the same
    asked anew (at most every 5 minutes) when no list goes straight into the firewall."""
    import hcp_security as sec
    out = []
    for v in (4, 6):
        code, text, _ = _run(['ipset', 'save', sec.BL_TRUSTED + str(v)])
        out += re.findall(r'^add \S+ (\S+)', text, re.M) if code == 0 else []
    if not out:
        try:
            if time.time() - os.path.getmtime(OURS_SAVED) < 300:
                return (_read(OURS_SAVED) or '').split()
        except OSError:
            pass
        out = [str(n) for n in list(sec.bl_ours()) + list(sec.cloudflare_nets())]
        _put(OURS_SAVED, '\n'.join(out), 0o600)
    return out


def _lists_text():
    """nginx's part for the blocklists: whom they hold, whom they pass over, and what stays open."""
    import hcp_security as sec
    big, six = _big_file()
    held, denied = {}, set(re.findall(r'^deny ([0-9.]+);$', _read(BANS) or '', re.M))
    for value, kind in [(v, 'lists') for v in six] + [(v, ORIGINS.get(o, 'other')) for v, o in sec.crowdsec_wide()]:
        try:
            n = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if value in denied and kind not in ('lists', 'community'):
            continue                          # $hcp_notice has it: nginx isn't reloaded twice for a ban
        if n.prefixlen and (n not in held or kind in ('detected', 'security')):
            held[n] = kind
    # an address on a list, inside a network this server banned itself: the ban counts
    wide = [n for n, k in held.items() if k not in ('lists', 'community') and n.num_addresses > 1]
    for n in [n for n, k in held.items() if wide and k in ('lists', 'community')]:
        for w in wide:
            if n.version == w.version and n.subnet_of(w):
                held[n] = held[w]
    ours = {ipaddress.ip_network(n) for n in ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10')}
    for v in _ours():
        try:
            ours.add(ipaddress.ip_network(v, strict=False))
        except ValueError:
            pass
    order = lambda n: (n.version, int(n.network_address), n.prefixlen)
    out = ['# HestiaCP kit (v-change-sys-block-notice): the blocklists, for visitors who come through Cloudflare',
           'geo $hcp_list_big {', '\tranges;', '\tdefault "";'] + (['\tinclude %s;' % big] if big else []) + ['}']
    out += ['geo $hcp_list_wide {', '\tdefault "";'] + ['\t%s %s;' % (n, held[n]) for n in sorted(held, key=order)] + ['}']
    out += ['geo $hcp_list_ours {', '\tdefault "";'] + ['\t%s 1;' % n for n in sorted(ours, key=order)] + ['}']
    out += ['# certificates are renewed, and enrolled devices check in, from wherever they are',
            'map $uri $hcp_list_open {', '\tdefault "";', '\t"~^/\\.well-known/acme-challenge/" 1;', '\t"~^/mdm/(app|apple|windows)\\.php$" 1;',
            '\t"~^/mdm/remote/" 1;', '}',
            'map $hcp_list_wide $hcp_list_any {', '\tdefault $hcp_list_wide;', '\t"" $hcp_list_big;', '}',
            'map "$hcp_list_ours$hcp_list_open" $hcp_listed {', '\tdefault "";', '\t"" $hcp_list_any;', '}']
    if chance_on():
        out.append(CHANCE_MARK + ': what nobody but an attacker asks a website for')
        for name, source, bad in (('path', '$uri', BAD_PATHS), ('args', '$args', BAD_ARGS), ('agent', '$http_user_agent', BAD_AGENTS)):
            out += ['map %s $hcp_bad_%s {' % (source, name), '\tdefault "";'] + ['\t"~*%s" 1;' % b.replace('"', '\\"') for b in bad] + ['}']
        out += ['map "$hcp_bad_path$hcp_bad_args$hcp_bad_agent:$hcp_listed" $hcp_site_listed {', '\tdefault "";',
                '\t"~^1+:(?<hcp_kind_bad>[a-z]+)$" $hcp_kind_bad;', '\t"~^:(?<hcp_kind_own>detected|security|signin|other)$" $hcp_kind_own;', '}',
                'map "$hcp_site_listed" $hcp_chance_used {', '\tdefault 0;', '\tlists 1;', '\tcommunity 1;', '}',
                "log_format hcp_chance '$time_iso8601\\t$remote_addr\\t$host\\t$request_method\\t$request_uri\\t$http_user_agent\\t$status';"]
    return '\n'.join(out) + '\n'


def _known_text(panel=False, bans=''):
    """nginx's part for the browsers that signed in before: they pass the blocklists at webmail
    ($hcp_mail_listed) or, for the PANEL's own web server, at the panel ($hcp_panel_listed).
    Someone who signed in to the panel is known at webmail too, where the cookie gets there. The
    addresses in BANS (nginx's file) are banned here, on a list too or not: the panel's web server
    has no other part for them, and nobody passes there from one."""
    import hcp_known
    signed, mail = hcp_known.lists()
    out = ['# HestiaCP kit (v-change-sys-blocklist-chance): browsers that signed in before',
           'map $cookie_hcp_fp $hcp_known_sig {', '\tdefault "";', '\t"~^[0-9a-f]{32}\\.(?<hcp_sig>[0-9a-f]{24})$" $hcp_sig;', '}',
           'map $hcp_known_sig $hcp_known_panel {', '\tdefault "";'] + ['\t%s 1;' % m for m in signed] + ['}']
    if panel:
        out += ['geo $hcp_visitor $hcp_denied {', '\tdefault "";'] + ['\t%s 1;' % ip for ip, _ in _denied(bans)] + ['}']
    else:
        out += ['map $cookie_hcp_kb $hcp_known_mail {', '\tdefault "";'] + ['\t%s 1;' % t for t in mail] + ['}']
    out += ['map "$hcp_known_panel%s:$hcp_listed" $%s {' % ((':$hcp_denied', 'hcp_panel_listed') if panel else ('$hcp_known_mail', 'hcp_mail_listed')),
            '\tdefault $hcp_listed;', '\t"~^%s:(lists|community)$" "";' % ('1:' if panel else '1+'), '}']
    if not panel:                             # the security dashboard's own address: a sign-in to the panel counts, webmail's doesn't
        out += ['map "$hcp_known_panel:$hcp_listed" $hcp_dash_listed {', '\tdefault $hcp_listed;', '\t"~^1:(lists|community)$" "";', '}']
    return '\n'.join(out) + '\n'


def _denied(bans):
    return re.findall(r'^\t([0-9.]+) ([a-z]+);$', bans.partition('geo $hcp_notice {')[2].partition('\n}')[0], re.M)


def _panel_text(lists, bans):
    """The same for the panel's web server, from nginx's two files (LISTS, BANS): the address is
    taken from Cloudflare's header when the connection is from Cloudflare, and only then."""
    import hcp_security as sec
    denied = _denied(bans)
    held = set(re.findall(r'^\t([0-9.]+)/32 ', lists.partition('geo $hcp_list_wide {')[2].partition('\n}')[0], re.M))
    text = lists.replace('geo $hcp_list_', 'geo $hcp_visitor $hcp_list_')
    text = text.replace('geo $hcp_visitor $hcp_list_wide {\n\tdefault "";', 'geo $hcp_visitor $hcp_list_wide {\n\tdefault "";' +
                        ''.join('\n\t%s/32 %s;' % (ip, kind) for ip, kind in denied if ip not in held))
    head = ['geo $remote_addr $hcp_from_cloudflare {', '\tdefault 0;'] + ['\t%s 1;' % n for n in sec.cloudflare_nets()] + ['}']
    head += ['map "$hcp_from_cloudflare:$http_cf_connecting_ip" $hcp_visitor {', '\tdefault $remote_addr;',
             '\t"~^1:(?<hcp_told>[0-9A-Fa-f.:]+)$" $hcp_told;', '}',
             'limit_req_zone $hcp_visitor zone=hcp_notice:1m rate=%dr/m;' % PER_MINUTE]
    return text.replace('\n', '\n' + '\n'.join(head) + '\n', 1)


def panel_sync(on=True):
    """The panel's web server put right the same way, its nginx.conf too (a Hestia update brings a
    new one). Checked before it is reloaded; refused, everything is put back. Returns how many
    files changed, or -1."""
    import hashlib
    main = os.path.join(PANEL_DIR, 'nginx.conf')
    text = _read(main)
    if text is None or not os.path.exists(PANEL_BIN):
        return 0
    with _Lock():
        lists, bans = _read(NGX_LISTS), _read(NGX_MAP)
        want = {os.path.join(PANEL_DIR, 'hcp-lists.conf'): None, os.path.join(PANEL_DIR, 'hcp-lists-server.conf'): None}
        if on and lists and bans:
            want = {os.path.join(PANEL_DIR, 'hcp-lists.conf'): _panel_text(lists, bans),
                    os.path.join(PANEL_DIR, 'hcp-lists-server.conf'): PANEL_SERVER % {'burst': PER_MINUTE, 'port': PROXY_PORT}}
            if chance_on():
                want[os.path.join(PANEL_DIR, 'hcp-lists.conf')] += _known_text(True, bans)
                want[os.path.join(PANEL_DIR, 'hcp-lists-server.conf')] = \
                    want[os.path.join(PANEL_DIR, 'hcp-lists-server.conf')].replace('$hcp_listed', '$hcp_panel_listed')
            if 'hcp-lists[.]conf' not in text:
                new, n = re.subn(r'^(\t# Vhost\n)?(\tserver \{\n(?:.*\n)*?\t\tserver_name .*\n)',
                                 lambda m: '\tinclude %s/hcp-lists[.]conf; # hestia kit: blocklists\n\n%s%s\t\tinclude %s/hcp-lists-server[.]conf; # hestia kit: blocklists\n'
                                 % (PANEL_DIR, m.group(1) or '', m.group(2), PANEL_DIR), text, count=1, flags=re.M)
                if n:
                    want[main] = new
                else:
                    return -1
        before = {p: _read(p) for p in want}
        before = {p: t for p, t in before.items() if t != want[p]}
        if not before:
            return 0
        mark = hashlib.sha256(repr(sorted(want.items(), key=str)).encode()).hexdigest()
        if on and _read(PANEL_REFUSED) == mark:
            return -1
        mode = lambda p: 0o600 if p.endswith('hcp-lists.conf') else 0o644
        for p in before:
            _put(p, want[p], mode(p))
        code, out, err = _run([PANEL_BIN, '-t', '-c', main], 120)
        if code != 0:
            for p, t in before.items():
                _put(p, t, mode(p))
            _put(PANEL_REFUSED, mark)
            print('the panel\'s web server did not take the blocklists, everything was put back: %s' % (err or out).strip()[-300:], flush=True)
            return -1
        _put(PANEL_REFUSED, None)
        _run([PANEL_BIN, '-s', 'reload', '-c', main], 60)
        return len(before)


def _big_clean():
    """Takes away the files of ranges neither nginx nor the panel's web server reads any longer."""
    import glob
    used = [u + '.' for p in (NGX_LISTS, os.path.join(PANEL_DIR, 'hcp-lists.conf'))
            for u in re.findall(r'^\tinclude (\S+)\.conf;', _read(p) or '', re.M)]
    for p in glob.glob(os.path.join(NGX_BIG, '*')):
        if not p.startswith(tuple(used)) and time.time() - os.path.getmtime(p) > 60:
            os.unlink(p)


def nginx_on():
    return os.path.exists(NGX_MAP)


def write_map(kinds=None):
    """The map as the blocks are now, when nginx has this part. For whoever changes a block: they
    check nginx and reload it themselves. Must follow every lifted block, or the notice would
    keep answering for it."""
    if not nginx_on():
        return
    with _Lock():
        text = _map_text(kinds)
        if text != _read(NGX_MAP):
            _put(NGX_MAP, text)


def _root_user():
    m = re.search(r"^ROOT_USER='([^']+)'", _read(os.path.join(HESTIA, 'conf', 'hestia.conf')) or '', re.M)
    return m.group(1) if m else 'admin'


def _dashboard():
    """The security dashboard's own address (v-change-sys-security-dashboard), or ''."""
    m = re.search(r"^DOMAIN='([a-z0-9.-]+)'$", _read(os.path.join(HESTIA, 'data', 'security-dashboard.panel')) or '', re.M)
    return m.group(1) if m else ''


def _site_files():
    """{path of the part: its text} for every website whose nginx configuration takes parts in,
    and every mail domain's webmail (an owner's blocks are for their websites only)."""
    import glob
    import hashlib
    out = {}
    firewall, users = _read(WEB_FIREWALL) or '', set(_panel_users())
    import hcp_browserblock
    browsers = _read(hcp_browserblock.MAP) or ''
    chance, root, dashboard = chance_on(), _root_user(), _dashboard()
    for main in sorted(glob.glob('/home/*/conf/web/*/nginx.conf') + glob.glob('/home/*/conf/web/*/nginx.ssl.conf')):
        folder, name = os.path.split(main)
        user, domain = folder.split('/')[2], os.path.basename(folder)
        if user not in users or not re.search(r'^\s*include\s+\S*/%s_\*;' % re.escape(name), _read(main) or '', re.M):
            continue
        own = 'if ($%s) { set $hcp_nk site; }\n' % _user_var(user)
        var = 'hcp_wf_' + hashlib.sha1(domain.encode()).hexdigest()[:12]
        if re.search(r'^geo \$%s ' % var, firewall, re.M):
            own += 'if ($%s) { set $hcp_nk site; }\n' % var
        if 'map $hcp_browser $%s {' % hcp_browserblock.var_of(user) in browsers:
            own += 'if ($%s) { set $hcp_nk browser; }\n' % hcp_browserblock.var_of(user)
        text = SITE_TEXT % {'own': own, 'burst': PER_MINUTE, 'port': PROXY_PORT}
        if chance and user == root and domain == dashboard:
            text = text.replace('$hcp_listed', '$hcp_dash_listed')
        if chance and user != root:           # (the administrator's own websites give no chance)
            text = text.replace('if ($hcp_listed) { set $hcp_nk $hcp_listed; }', 'if ($hcp_site_listed) { set $hcp_nk $hcp_site_listed; }')
            text += 'access_log /var/log/nginx/hestia-chance.hits hcp_chance if=$hcp_chance_used;\n'
        out[os.path.join(folder, name + '_' + NGX_NAME)] = text
    for main in sorted(glob.glob('/home/*/conf/mail/*/nginx.conf') + glob.glob('/home/*/conf/mail/*/nginx.ssl.conf')):
        folder, name = os.path.split(main)
        if folder.split('/')[2] in users and re.search(r'^\s*include\s+\S*/%s_\*;' % re.escape(name), _read(main) or '', re.M):
            text = SITE_TEXT % {'own': '', 'burst': PER_MINUTE, 'port': PROXY_PORT}
            out[os.path.join(folder, name + '_' + NGX_NAME)] = text.replace('$hcp_listed', '$hcp_mail_listed') if chance else text
    return out


def nginx_sync(on=True, kinds=None):
    """nginx's part put right on every website (new ones get it), or taken away. nginx checks it
    before it is reloaded; refused, everything is put back. Returns how many files changed, or -1
    when nginx refused."""
    import glob
    import hashlib
    on = on and os.path.isdir('/etc/nginx/conf.d')
    with _Lock():
        want = dict(_site_files(), **{NGX_MAP: _map_text(kinds), NGX_LISTS: _lists_text()}) if on else {}
        if want and chance_on():
            want[NGX_KNOWN] = _known_text()
        have = set(glob.glob('/home/*/conf/web/*/nginx*.conf_' + NGX_NAME) + glob.glob('/home/*/conf/mail/*/nginx*.conf_' + NGX_NAME)) | {NGX_MAP, NGX_LISTS, NGX_KNOWN}
        before = {p: _read(p) for p in have | set(want)}
        before = {p: t for p, t in before.items() if t != want.get(p)}
        if not before:
            _big_clean()
            return 0
        mark = hashlib.sha256(json.dumps(want, sort_keys=True).encode()).hexdigest()
        if on and _read(NGX_REFUSED) == mark:
            return -1                         # the same as nginx refused a minute ago
        mode = lambda p: 0o600 if p in (NGX_LISTS, NGX_KNOWN) else 0o644      # (our own addresses; cookies)
        for p in before:
            _put(p, want.get(p), mode(p))
        code, out, err = _run(['nginx', '-t'], 120)
        if code != 0:
            for p, t in before.items():
                _put(p, t, mode(p))
            _put(NGX_REFUSED, mark)
            print('nginx did not take the block notice, everything was put back: %s' % (err or out).strip()[-300:], flush=True)
            return -1
        _put(NGX_REFUSED, None)
        _run(['systemctl', 'reload', 'nginx'], 120)
        return len(before)


# ------------------------------------------------------------------ the service

def web_certs():
    """{name: (certificate file, key file)} of every website with a certificate, by its domain
    and its aliases; '' is the server's own (for a name no website has)."""
    import glob
    out = {}
    for path in sorted(glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'web.conf'))):
        user = path.split(os.sep)[-2]
        try:
            lines = open(path, encoding='utf-8').read().splitlines()
        except OSError:
            continue
        for line in lines:
            f = dict(re.findall(r"(\w+)='([^']*)'", line))
            d = f.get('DOMAIN', '')
            if f.get('SSL') != 'yes' or not re.fullmatch(r'[a-z0-9.-]{1,253}', d):
                continue
            base = os.path.join('/home', user, 'conf', 'web', d, 'ssl', d)
            for name in [d] + [a.strip().lower() for a in f.get('ALIAS', '').split(',') if a.strip()]:
                out[name] = (base + '.pem', base + '.key')
    out[''] = (os.path.join(HESTIA, 'ssl', 'certificate.crt'), os.path.join(HESTIA, 'ssl', 'certificate.key'))
    return out


def _certs_mark():
    """A mark of the certificates as they are now: which names have one, and each file's time
    and size. It changes when a certificate is renewed, added or taken away."""
    import hashlib
    rows = []
    for name, files in sorted(web_certs().items()):
        row = [name]
        for path in files:
            try:
                st = os.stat(path)
                row += [path, st.st_mtime_ns, st.st_size]
            except OSError:
                row += [path, 0, 0]
        rows.append(row)
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def service_sync():
    """The rules job's look at the service itself (every minute). Its unit put right when the kit
    has a newer one, and the service started again when a certificate changed since it read
    them: it can't read them again itself, it gave root up. Returns what was done, '' for nothing."""
    changed = [n for n, text in UNITS.items() if _read('/etc/systemd/system/' + n) != text]
    for n in changed:
        _put('/etc/systemd/system/' + n, UNITS[n])
    if changed or _run(['systemctl', 'show', SERVICE, '-p', 'NeedDaemonReload', '--value'])[1].strip() == 'yes':
        _run(['systemctl', 'daemon-reload'])
    if _run(['systemctl', 'is-active', '--quiet', SERVICE])[0] != 0:
        return ''
    if SERVICE in changed:
        _run(['systemctl', 'restart', SERVICE])
        return 'its unit was put right, started again'
    seen = _read(CERTS_SEEN)
    if seen and seen.strip() != _certs_mark():
        _run(['systemctl', 'restart', SERVICE])
        return 'a certificate changed, started again'
    return ''


def _contexts():
    """({name: SSLContext}, the default one or None), read now (as root)."""
    import ssl
    made, by_file = {}, {}
    for name, (crt, key) in web_certs().items():
        if crt not in by_file:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(crt, key)
                ctx.set_alpn_protocols(['http/1.1'])
                by_file[crt] = ctx
            except (OSError, ssl.SSLError, ValueError):
                by_file[crt] = None
        if by_file[crt]:
            made[name] = by_file[crt]
    default = made.pop('', None) or next(iter(made.values()), None)
    return made, default


def serve():
    """The notice service: listens on the 12 ports (IPv4 and IPv6), answers each connection with
    the notice of its port's kind, and closes it."""
    import pwd
    import socket
    import threading
    mark = _certs_mark()                      # (before they are read: a change meanwhile is seen next minute)
    contexts, default = _contexts()
    try:
        _put(CERTS_SEEN, mark + '\n')
    except OSError:                           # no place for it: started again by hand after a renewal
        pass
    if default:
        def pick(sock, name, _ctx):
            name = (name or '').lower()
            sock.context = contexts.get(name) or contexts.get('*.' + name.partition('.')[2]) or default
        for ctx in list(contexts.values()) + [default]:
            ctx.sni_callback = pick
    listeners = []
    for kind in FW_KINDS:
        for tls in (False, True):
            if tls and not default:
                continue
            for family, host in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
                try:
                    s = socket.socket(family, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if family == socket.AF_INET6:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    s.bind((host, port_of(kind, tls)))
                    s.listen(64)
                    listeners.append((s, kind, tls))
                except OSError as e:
                    print('not listening on %s port %d: %s' % (host, port_of(kind, tls), e), flush=True)
    try:                                      # nginx's door: only from this machine
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', PROXY_PORT))
        s.listen(64)
        listeners.append((s, None, False))
    except OSError as e:
        print('not listening on 127.0.0.1 port %d: %s' % (PROXY_PORT, e), flush=True)
    if not listeners:
        raise SystemExit('no port to listen on')
    who_to_ask = contact()                    # (the settings are closed to "nobody")
    if os.geteuid() == 0:                     # the certificates are read: root is not needed again
        who = pwd.getpwnam('nobody')
        os.setgroups([])
        os.setgid(who.pw_gid)
        os.setuid(who.pw_uid)
    room = threading.BoundedSemaphore(96)     # connections answered at once; more are closed unanswered
    told, lock = {}, threading.Lock()

    def one(conn, addr, kind, tls):
        try:
            conn.settimeout(6)
            if tls:
                conn = default.wrap_socket(conn, server_side=True)
            head = b''
            while b'\r\n\r\n' not in head and len(head) < 4096:
                part = conn.recv(2048)
                if not part:
                    break
                head += part
            ip = addr[0]
            if kind is None:                  # from nginx: it says who, and which kind of block
                ip, kind = passed_on(head)
            conn.sendall(answer(kind, ip, head, who_to_ask))
            hour = int(time.time() // 3600)
            with lock:                        # the journal says once an hour who was told what
                if told.get(ip) != hour:
                    if len(told) > 5000:
                        told.clear()
                    told[ip] = hour
                    host = re.search(rb'^host:\s*([A-Za-z0-9.:\[\]-]{1,253})', head, re.I | re.M)
                    print('told %s (%s) on %s: %s' % (ip, kind, host.group(1).decode() if host else '?', code_of(kind, ip)), flush=True)
        except Exception:                     # whatever a blocked address sends: no answer, no noise
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            room.release()

    def listen(s, kind, tls):
        while True:
            try:
                conn, addr = s.accept()
            except OSError:
                time.sleep(0.2)
                continue
            if not room.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=one, args=(conn, addr, kind, tls), daemon=True).start()

    print('block notice: %d ports, %d certificates, contact %s' % (len(listeners), len(contexts), who_to_ask or '(none)'), flush=True)
    for s, kind, tls in listeners[1:]:
        threading.Thread(target=listen, args=(s, kind, tls), daemon=True).start()
    listen(*listeners[0])


# ------------------------------------------------------------------ for the administrator

def change(state, contact=None):
    """v-change-sys-block-notice: on or off, and whom the notice says to contact."""
    c = conf()
    if contact is not None:
        contact = contact.strip()
        if contact and not re.fullmatch(r'[^\x00-\x1f\'<>"]{1,120}', contact):
            raise Fail(3, 'the contact: an email address, an https:// address or a few words, at most 120 characters')
        c['CONTACT'] = contact
    c['ON'] = 'yes' if state == 'on' else 'no'
    write_conf(c)
    if c['ON'] == 'yes':
        for name, text in UNITS.items():
            with open('/etc/systemd/system/' + name, 'w', encoding='utf-8') as f:
                f.write(text)
        _run(['systemctl', 'daemon-reload'])
        _run(['systemctl', 'enable', SERVICE, TIMER])
        _run(['systemctl', 'restart', SERVICE])
        _run(['systemctl', 'start', TIMER])
        time.sleep(1.5)
        if _run(['systemctl', 'is-active', '--quiet', SERVICE])[0] != 0:
            rules(False)
            nginx_sync(False)
            raise Fail(4, 'the notice service did not start (journalctl -u %s): blocks are silent, as before' % SERVICE)
        nginx_sync(True, _ban_kinds())
        panel_sync(True)
        if c.get('CHANCE') == 'yes':
            chance_change('on')
        return rules(True)
    _run(['systemctl', 'disable', '--now', TIMER, SERVICE])
    if c.get('CHANCE') == 'yes':              # (nothing of it is left without the notice)
        chance_rules()
        _run(['systemctl', 'stop', 'hestia-block-notice-chance.path'])
    rules(False)
    panel_sync(False)
    nginx_sync(False)
    for name in UNITS:
        if os.path.exists('/etc/systemd/system/' + name):
            os.remove('/etc/systemd/system/' + name)
    _run(['systemctl', 'daemon-reload'])
    if c.get('CHANCE') == 'yes':
        _deny_file(back=True)
    return 0


def lookup(code):
    """What a reference code stands for, for the administrator: the address, the kind the notice
    gave, and what blocks the address now. Each block has LIFT, what unblock() takes to lift it
    ('' when it can't be lifted for this address alone), and LIST 'yes' when a shared list would
    put it back unless the address goes on the allowlist."""
    kind, ip = decode(code)
    address = ipaddress.ip_address(ip)
    out = {'CODE': code_of(kind, ip), 'IP': ip, 'KIND': kind, 'TOLD': REASON['en'][kind], 'BLOCKS': []}

    def block(by, origin, why, unblock_, lift='', ends='', listed=False):
        b = {'BY': by, 'ORIGIN': origin, 'WHY': why, 'ENDS_IN': ends, 'UNBLOCK': unblock_, 'LIFT': lift, 'LIST': 'yes' if listed else 'no'}
        if b not in out['BLOCKS']:
            out['BLOCKS'].append(b)

    c, text, _ = _run(['cscli', 'decisions', 'list', '--ip', ip, '-o', 'json'])
    try:
        for a in (json.loads(text) or []) if c == 0 else []:
            for d in a.get('decisions') or []:
                origin, value = d.get('origin', ''), d.get('value') or ip
                try:
                    one = ipaddress.ip_network(value, strict=False).num_addresses == 1
                except ValueError:
                    one = False
                listed = ORIGINS.get(origin) in ('community', 'lists')
                if one:
                    block('CrowdSec', origin, d.get('scenario', ''), 'v-delete-crowdsec-decision %s' % ip, 'address', d.get('duration', ''), listed)
                elif listed:
                    block('CrowdSec', origin, '%s (the network %s)' % (d.get('scenario', ''), value),
                          'only with the list itself, in Blocklists: the ban is on the whole network', '', d.get('duration', ''), True)
                else:
                    block('CrowdSec', origin, '%s (the network %s)' % (d.get('scenario', ''), value),
                          'v-delete-crowdsec-decision %s' % value, 'net:%s' % value, d.get('duration', ''))
    except (ValueError, AttributeError, TypeError):
        pass
    # the very large lists, straight in the firewall: an address let through first isn't blocked
    if _run(['ipset', 'test', 'hcpbl-trusted-%d' % address.version, ip])[0] != 0:
        try:
            import hcp_security as sec
            for name in sec.bl_holding(ip):
                block('blocklist', name, 'on a blocklist this server uses', 'v-add-crowdsec-allowlist %s' % ip, 'address', listed=True)
        except Exception:  # noqa: BLE001 - the rest of the answer still stands
            pass
    try:
        import hcp_siteblock
        for user, _ in hcp_siteblock.sec_users():
            for k in hcp_siteblock._live(hcp_siteblock.read(user)):
                n = ipaddress.ip_network(k, strict=False)
                if address in n:
                    block('the owner of a website', user, 'kept away from their websites' + ('' if n.num_addresses == 1 else ' (the network %s)' % k),
                          'v-delete-web-domains-block %s %s' % (user, k), 'site:' + user)
    except Exception:  # noqa: BLE001
        pass
    try:
        import hcp_browserblock
        for user, vid in hcp_browserblock.holding(ip):
            block('a browser block', user, 'a browser seen at this address: %s' % vid, 'v-delete-user-browser-block %s %s' % (user, vid),
                  'browser:%s:%s' % (user, vid))
    except Exception:  # noqa: BLE001
        pass
    for domain, body in re.findall(r'^# (\S+) \(\S+\)\ngeo \S+ \{\n(.*?)^\}', _read(WEB_FIREWALL) or '', re.M | re.S):
        best = None                           # the most specific rule wins
        for net, val in re.findall(r'^\t(\S+) ([01]);', body, re.M):
            try:
                n = ipaddress.ip_network(net, strict=False)
                if address in n and (best is None or n.prefixlen > best[0]):
                    best = (n.prefixlen, val)
            except ValueError:
                pass
        if best and best[1] == '1':
            block('the web firewall', domain, 'a rule of this website', 'in the web firewall of %s, in the panel' % domain)
    c, text, _ = _run(['ip6tables' if address.version == 6 else 'iptables', '-w', '5', '-S'])
    for line in text.splitlines() if c == 0 else []:
        m = re.fullmatch(r'-A (\S+) -s (\S+) .*-j (DROP|REJECT).*', line)
        try:
            n = ipaddress.ip_network(m.group(2), strict=False) if m else None
        except ValueError:
            continue
        if n is None or address not in n:
            continue
        if m.group(1).startswith(('fail2ban-', 'f2b-')) and n.num_addresses == 1:
            block('fail2ban', m.group(1), 'too many failed sign-ins or refused requests', 'fail2ban-client unban %s' % ip, 'address')
        else:
            block('a firewall rule', m.group(1), 'a rule for %s' % m.group(2), 'in the panel, under Firewall')
    return out


def unblock(code, what='address', allow=False):
    """Lift one of the blocks lookup() gives for CODE, by its LIFT. Returns what lookup() says
    then, with ALLOWED: whether the address went on the allowlist."""
    now = lookup(code)
    ip = now['IP']
    mine = [b for b in now['BLOCKS'] if b['LIFT'] and b['LIFT'] == what]
    if not mine:
        raise Fail(3, 'nothing to lift: that block is gone, or it cannot be lifted here')
    command = lambda *a: _run([os.path.join(HESTIA, 'bin', a[0])] + list(a[1:]), 180)

    def must(done):
        if done[0] != 0:
            raise Fail(4, (done[1] + done[2]).replace('Error:', '').strip()[-200:] or 'it could not be lifted')

    allowed = False
    if what == 'address':
        if allow or any(b['LIST'] == 'yes' for b in mine):
            done = command('v-add-crowdsec-allowlist', ip, 'unblocked by code %s' % now['CODE'])
            if 'already' not in (done[1] + done[2]).lower():
                must(done)
            allowed = True
        if any(b['BY'] == 'CrowdSec' for b in mine):
            # (the allowlist ends the bans CrowdSec has on the address: only what is left)
            if any(b['BY'] == 'CrowdSec' and b['LIFT'] == what for b in lookup(code)['BLOCKS']):
                must(command('v-delete-crowdsec-decision', ip))
            command('v-change-security-ban-lifted', ip)       # the traps don't put theirs back
        if any(b['LIST'] == 'yes' for b in mine):
            must(command('v-update-crowdsec-blocklists', '--firewall'))
        if any(b['BY'] == 'fail2ban' for b in mine):
            _run(['fail2ban-client', 'unban', ip])
            for b in lookup(code)['BLOCKS']:                  # one fail2ban no longer knows about
                if b['BY'] == 'fail2ban' and b['ORIGIN'].startswith('fail2ban-'):
                    command('v-delete-firewall-ban', ip, b['ORIGIN'][9:])
    elif what.startswith('net:'):
        must(command('v-delete-crowdsec-decision', what[4:]))
    elif what.startswith('site:'):
        for b in mine:
            must(command(*b['UNBLOCK'].split()))
    elif what.startswith('browser:'):
        must(command(*mine[0]['UNBLOCK'].split()))
    if conf().get('ON') == 'yes':
        try:
            rules()
            if os.path.exists(OURS_SAVED):
                os.remove(OURS_SAVED)
            nginx_sync(True)
            panel_sync(True)
        except Exception:  # noqa: BLE001 - the timer puts it right within a minute
            pass
    return dict(lookup(code), ALLOWED=allowed)


if __name__ == '__main__':
    if sys.argv[1:2] == ['serve']:
        serve()
    elif sys.argv[1:2] == ['chance']:
        print('one chance: %d used it up, banned' % chance_used())
    elif sys.argv[1:2] == ['rules']:
        try:                                  # Hestia wrote INPUT again: CrowdSec's chain linked again
            import hcp_security
            for tool in hcp_security.crowdsec_link():
                print("CrowdSec's chain linked to the firewall again (%s)" % tool)
        except Exception as e:
            print('CrowdSec link: %s' % e)
        chance_rules()
        print('block notice: %d redirects in place' % rules())
        try:
            import hcp_browserblock           # a blocked browser may have a new cookie by now
            hcp_browserblock.sync()
        except Exception as e:  # noqa: BLE001 - the notice's own part goes on
            print('browser blocks: %s' % e)
        if conf().get('ON') == 'yes':
            did = service_sync()
            if did:
                print('block notice: the service: %s' % did)
            n = nginx_sync(True)
            if n:
                print('block notice: nginx %s' % ('refused it' if n < 0 else 'reloaded, %d files changed' % n))
            n = panel_sync(True)
            if n:
                print('block notice: the panel\'s web server %s' % ('refused it' if n < 0 else 'reloaded, %d files changed' % n))
    else:
        raise SystemExit('usage: hcp_blocknotice.py serve|rules|chance')
