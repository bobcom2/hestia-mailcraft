"""HestiaCP kit: addresses a panel user keeps away from their own websites (and nobody else's).

A block turns the address away (403) on every web domain the user has, through an nginx file in
each site's own folder (nginx.conf_hcp_blocks and nginx.ssl.conf_hcp_blocks, which Hestia's
templates take in). The rest of the server is not touched: mail, SSH and other users' sites still
answer the address. A block may end by itself after some days.

The blocks of a user are kept in data/users/USER/site-blocks.json:
    {"1.2.3.4": {"ADDED": 1765000000, "UNTIL": 1765600000, "NOTE": "..."}, ...}   UNTIL 0: for good
"""
import glob
import ipaddress
import json
import os
import re
import time

import hcp_security as sec

INCLUDE = 'hcp_blocks'
NAME = 'site-blocks.json'
USER_RE = r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}'
MAX_BLOCKS = 500
MAX_DAYS = 3650


def _path(user):
    if not re.fullmatch(USER_RE, user or '') or not os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', user)):
        raise sec.Fail(sec.E_NOTEXIST, 'no such user: %s' % (user or '')[:64])
    return os.path.join(sec.HESTIA, 'data', 'users', user, NAME)


def read(user):
    try:
        with open(_path(user), encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(user, blocks):
    path = _path(user)
    if not blocks:
        if os.path.exists(path):
            os.remove(path)
        return
    with open(path + '.new', 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o640)
        json.dump(blocks, f, indent=1, sort_keys=True)
    os.replace(path + '.new', path)


def _live(blocks, now=None):
    now = now or time.time()
    return {ip: b for ip, b in blocks.items() if not b.get('UNTIL') or b['UNTIL'] > now}


def sites_of(user):
    """(domain, folder of its nginx files) of each web domain USER has that nginx serves."""
    return [(d, f) for d, f, _ in sec._web_sites() if f.split('/conf/web/')[0].endswith('/' + user)]


def _address(text):
    """The address or network TEXT as nginx writes it, or a Fail."""
    try:
        net = ipaddress.ip_network((text or '').strip(), strict=False)
    except ValueError:
        raise sec.Fail(sec.E_INVALID, 'not an address: %s' % (text or '')[:64])
    if net.num_addresses > (256 if net.version == 4 else 2 ** 64):
        raise sec.Fail(sec.E_INVALID, 'too wide: block at most a /24 (IPv4) or a /64 (IPv6)')
    if not net.is_global:
        raise sec.Fail(sec.E_INVALID, 'a private or reserved address cannot be blocked')
    ours = sec._ours(sec.trusted())
    if ours(str(net.network_address)) or ours(str(net.broadcast_address)):
        raise sec.Fail(sec.E_FORBIDEN, 'that address is one of ours (a known sign-in place or allowlisted): not blocked')
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _text(blocks):
    lines = ['# HestiaCP kit (v-add-web-domains-block): addresses this user keeps away from their websites']
    lines += ['deny %s;' % ip for ip in sorted(blocks)]
    return '\n'.join(lines) + '\n'


def _notice():
    """The block notice tells a blocked visitor so (hcp_blocknotice): its map follows the blocks."""
    try:
        import hcp_blocknotice
        hcp_blocknotice.write_map()
    except Exception:  # noqa: BLE001 - its own timer puts it right within a minute
        pass


def sync(users=None):
    """The block files of USERS (everybody when None) as their lists say; expired blocks dropped.
    nginx is checked before it is reloaded and put back as it was when it fails."""
    root = os.path.join(sec.HESTIA, 'data', 'users')
    if users is None:
        users = sorted(os.listdir(root)) if os.path.isdir(root) else []
    want, have = {}, set()
    for user in users:
        blocks = read(user)
        live = _live(blocks)
        if live != blocks:
            _save(user, live)
        for _, folder in sites_of(user):
            for name in ('nginx.conf_', 'nginx.ssl.conf_'):
                if live:
                    want[os.path.join(folder, name + INCLUDE)] = _text(live)
        have.update(glob.glob('/home/%s/conf/web/*/nginx.conf_%s' % (glob.escape(user), INCLUDE)))
        have.update(glob.glob('/home/%s/conf/web/*/nginx.ssl.conf_%s' % (glob.escape(user), INCLUDE)))
    before = {}
    for path in have | set(want):
        try:
            with open(path, encoding='utf-8') as f:
                old = f.read()
        except OSError:
            old = None
        if old != want.get(path):
            before[path] = old
    if not before:
        return 0
    for path in before:
        if path in want:
            with open(path + '.new', 'w', encoding='utf-8') as f:
                f.write(want[path])
            os.chmod(path + '.new', 0o644)
            os.replace(path + '.new', path)
        elif os.path.exists(path):
            os.remove(path)
    _notice()
    code, out, err = sec._run(['nginx', '-t'])
    if code != 0:
        for path, old in before.items():
            if old is None:
                if os.path.exists(path):
                    os.remove(path)
            else:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(old)
        _notice()
        raise sec.Fail(sec.E_CONNECT, 'nginx did not take the blocks (put back as it was): %s' % (err or out).strip()[-300:])
    sec._run(['systemctl', 'reload', 'nginx'])
    return len(before)


def add(user, ip, days=0, note=''):
    ip = _address(ip)
    days = int(days or 0)
    if days < 0 or days > MAX_DAYS:
        raise sec.Fail(sec.E_INVALID, 'days: 0 (for good) to %d' % MAX_DAYS)
    blocks = _live(read(user))
    if ip not in blocks and len(blocks) >= MAX_BLOCKS:
        raise sec.Fail(sec.E_INVALID, 'at most %d blocks' % MAX_BLOCKS)
    now = int(time.time())
    blocks[ip] = {'ADDED': now, 'UNTIL': now + days * 86400 if days else 0,
                  'NOTE': re.sub(r'[^\w .,:;/()@#+-]', '', note or '')[:120]}
    _save(user, blocks)
    sync([user])
    return ip


def delete(user, ip):
    blocks = read(user)
    key = (ip or '').strip()
    if key not in blocks:
        net = sec._network(key)
        key = next((k for k in blocks if net is not None and sec._network(k) == net), None)
    if key is None:
        raise sec.Fail(sec.E_NOTEXIST, 'not blocked: %s' % (ip or '')[:64])
    blocks.pop(key)
    _save(user, blocks)
    sync([user])
    return key


def listing(user):
    now = time.time()
    rows = []
    for ip, b in sorted(_live(read(user), now).items(), key=lambda kv: -kv[1].get('ADDED', 0)):
        rows.append({'IP': ip, 'ADDED': b.get('ADDED', 0), 'UNTIL': b.get('UNTIL', 0), 'NOTE': b.get('NOTE', '')})
    return {'USER': user, 'SITES': [d for d, _ in sites_of(user)], 'BLOCKS': rows}


def sec_users():
    """(user, its block file) of every panel user."""
    root = os.path.join(sec.HESTIA, 'data', 'users')
    return [(u, os.path.join(root, u, NAME)) for u in (sorted(os.listdir(root)) if os.path.isdir(root) else [])
            if re.fullmatch(USER_RE, u)]


def holding(ip):
    """The users whose websites turn IP away."""
    net = sec._network(ip)
    if net is None:
        return []
    out = []
    for user, _ in sec_users():
        for k in _live(read(user)):
            n = sec._network(k)
            if n is not None and n.version == net.version and net.subnet_of(n):
                out.append(user)
                break
    return out
