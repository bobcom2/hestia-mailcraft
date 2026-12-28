"""The tunnel joined PCs reach the domain controller through (directory Phase 4).

Two kinds, side by side, both ending on this server and reaching only the domain controller's
ports (never the internet, never the rest of the network):

- WireGuard, with a pre-shared key per PC on top of the normal key exchange (so recorded traffic
  stays protected even if that exchange is broken later), rotated every ROTATE_DAYS. A PC is set
  up once by an administrator (hestia-tunnel-setup.ps1): it gets its tunnel as a service that
  starts with Windows, and a task that fetches its configuration again when the key rotates.
- IKEv2, Windows' own VPN, handed out by MDM (the VPNv2 profile) and signed in with the PC's
  certificate from MDM. Up before sign-in on Windows Enterprise and Education (a device
  tunnel), after sign-in on Pro.

Addresses: WireGuard PCs from WG_NET, IKEv2 PCs from IKE_NET; the server is .1 of WG_NET.
"""
import base64
import hashlib
import ipaddress
import os
import re
import secrets
import time

WG_IF = 'wg-dc'
WG_CONF = '/etc/wireguard/%s.conf' % WG_IF
WG_PORT = 51821
WG_NET = '10.88.0.0/22'
IKE_NET = '10.88.4.0/22'
ROTATE_DAYS = 7
SETUP_HOURS = 72
# the domain controller's ports (TCP and UDP where both): DNS, Kerberos, RPC, LDAP, SMB, kpasswd,
# LDAPS, global catalog, NTP and RPC's high ports
DC_TCP = '53,88,135,389,445,464,636,3268,3269,49152-65535'
DC_UDP = '53,88,123,389,464'
DEVICE = re.compile(r'[A-Za-z0-9_.:-]{1,80}')
NAME = re.compile(r'[A-Za-z0-9-]{1,15}')


class Refused(Exception):
    """A request that cannot be done, in words for the person who asked."""


SCHEMA = '''
CREATE TABLE IF NOT EXISTS tunnel_peers (
    device TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'wireguard', address TEXT UNIQUE NOT NULL,
    public_key TEXT DEFAULT '', psk TEXT DEFAULT '', psk_at INTEGER DEFAULT 0, secret_hash TEXT DEFAULT '',
    setup_hash TEXT DEFAULT '', setup_until INTEGER DEFAULT 0, state TEXT NOT NULL DEFAULT 'waiting',
    added INTEGER NOT NULL, seen INTEGER DEFAULT 0, by TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS tunnel_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
'''


def ready(db):
    db.executescript(SCHEMA)
    return db


def setting(db, key, default=''):
    row = db.execute('SELECT value FROM tunnel_settings WHERE key = ?', (key,)).fetchone()
    return row[0] if row else default


def set_setting(db, key, value):
    db.execute('INSERT OR REPLACE INTO tunnel_settings (key, value) VALUES (?, ?)', (key, value))


# --- keys ---------------------------------------------------------------------------------------

def keypair():
    """(private, public) WireGuard keys, base64."""
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization
    k = x25519.X25519PrivateKey.generate()
    raw = serialization.Encoding.Raw
    priv = k.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()


def public_of(private):
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization
    k = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(private))
    raw = serialization.Encoding.Raw
    return base64.b64encode(k.public_key().public_bytes(raw, serialization.PublicFormat.Raw)).decode()


def new_psk():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def is_key(text):
    try:
        return len(base64.b64decode(text, validate=True)) == 32
    except Exception:
        return False


def _hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


# --- PCs ----------------------------------------------------------------------------------------

def _free_address(db, net):
    net = ipaddress.ip_network(net)
    used = {r[0] for r in db.execute('SELECT address FROM tunnel_peers')}
    for i, host in enumerate(net.hosts()):
        if i == 0 and net == ipaddress.ip_network(WG_NET):
            continue          # (.1 is the server's)
        if str(host) not in used:
            return str(host)
    raise Refused('the tunnel has no free address left')


def add_peer(db, device, name, kind='wireguard', by='', now=None):
    """A PC given a place in the tunnel. WireGuard: answers a one-time setup code (valid
    SETUP_HOURS) for hestia-tunnel-setup.ps1; IKEv2: nothing to hand over."""
    if not DEVICE.fullmatch(device or ''):
        raise Refused('a PC is given by its device number in Devices')
    if not NAME.fullmatch(name or ''):
        raise Refused("a PC's name is up to 15 letters, digits and dashes (its Windows name)")
    if kind not in ('wireguard', 'ikev2'):
        raise Refused('the tunnel is wireguard or ikev2')
    if db.execute('SELECT 1 FROM tunnel_peers WHERE device = ?', (device,)).fetchone():
        raise Refused('that PC has a tunnel already')
    now = int(now or time.time())
    address = _free_address(db, WG_NET if kind == 'wireguard' else IKE_NET)
    code = ''
    if kind == 'wireguard':
        code = '-'.join(secrets.token_hex(3).upper() for _ in range(4))
    db.execute('INSERT INTO tunnel_peers (device, name, kind, address, setup_hash, setup_until, state, added, by) '
               'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
               (device, name.upper(), kind, address, _hash(code) if code else '', now + SETUP_HOURS * 3600 if code else 0,
                'waiting' if code else 'active', now, by))
    return {'DEVICE': device, 'ADDRESS': address, 'CODE': code}


def again(db, device, now=None):
    """A new one-time setup code for a WireGuard PC that has its place already: one that never used
    its first code, or that sets its end up anew. The key it had stops working."""
    now = int(now or time.time())
    p = peer(db, device)
    if not p:
        raise Refused('that PC has no tunnel')
    if p['kind'] != 'wireguard':
        raise Refused('only a WireGuard PC is set up with a code')
    code = '-'.join(secrets.token_hex(3).upper() for _ in range(4))
    db.execute("UPDATE tunnel_peers SET setup_hash = ?, setup_until = ?, state = 'waiting', public_key = '', psk = '', secret_hash = '' "
               'WHERE device = ?', (_hash(code), now + SETUP_HOURS * 3600, device))
    return {'DEVICE': device, 'ADDRESS': p['address'], 'CODE': code}


def peer(db, device):
    cols = ('device', 'name', 'kind', 'address', 'public_key', 'psk', 'psk_at', 'secret_hash', 'setup_hash', 'setup_until',
            'state', 'added', 'seen', 'by')
    row = db.execute('SELECT %s FROM tunnel_peers WHERE device = ?' % ', '.join(cols), (device,)).fetchone()
    return dict(zip(cols, row)) if row else None


def peers(db):
    return [peer(db, d) for (d,) in db.execute('SELECT device FROM tunnel_peers ORDER BY name')]


def remove_peer(db, device):
    if not db.execute('DELETE FROM tunnel_peers WHERE device = ?', (device,)).rowcount:
        raise Refused('that PC has no tunnel')


def setup(db, code, public_key, now=None):
    """The PC's first call, with its one-time code and the public key it made itself (its private
    key never leaves it). Answers (device, secret): the secret it fetches its configuration with
    from then on."""
    now = int(now or time.time())
    if not is_key(public_key or ''):
        raise Refused('not a WireGuard key')
    row = db.execute("SELECT device FROM tunnel_peers WHERE setup_hash = ? AND setup_until > ? AND state = 'waiting'",
                     (_hash((code or '').strip().upper()), now)).fetchone()
    if not row:
        raise Refused('that setup code is wrong, used or too old')
    secret = secrets.token_urlsafe(32)
    db.execute("UPDATE tunnel_peers SET public_key = ?, psk = ?, psk_at = ?, secret_hash = ?, setup_hash = '', setup_until = 0, "
               "state = 'active', seen = ? WHERE device = ?", (public_key, new_psk(), now, _hash(secret), now, row[0]))
    return row[0], secret


def by_secret(db, device, secret):
    p = peer(db, device)
    if not p or p['state'] != 'active' or not p['secret_hash'] or not secrets.compare_digest(p['secret_hash'], _hash(secret or '')):
        return None
    return p


def rotate_if_due(db, device, now=None):
    """A new pre-shared key when the one in use is ROTATE_DAYS old. True when it changed (the
    server's interface must take it before the PC uses it)."""
    now = int(now or time.time())
    p = peer(db, device)
    if p and p['kind'] == 'wireguard' and p['state'] == 'active' and now - p['psk_at'] >= ROTATE_DAYS * 86400:
        db.execute('UPDATE tunnel_peers SET psk = ?, psk_at = ? WHERE device = ?', (new_psk(), now, device))
        return True
    return False


# --- configurations -----------------------------------------------------------------------------

def server_conf(db, private_key, port=WG_PORT):
    """/etc/wireguard/wg-dc.conf: this server's end, every active WireGuard PC a peer of its own
    address only."""
    net = ipaddress.ip_network(WG_NET)
    lines = ['# Written by v-manage-tunnel (hcp_tunnel); changes here are replaced.', '[Interface]',
             'Address = %s/%d' % (next(net.hosts()), net.prefixlen), 'ListenPort = %d' % port, 'PrivateKey = %s' % private_key, '']
    for p in peers(db):
        if p['kind'] != 'wireguard' or p['state'] != 'active' or not p['public_key']:
            continue
        lines += ['# %s (%s)' % (p['name'], p['device']), '[Peer]', 'PublicKey = %s' % p['public_key'],
                  'PresharedKey = %s' % p['psk'], 'AllowedIPs = %s/32' % p['address'], '']
    return '\n'.join(lines)


def client_conf(p, server_public, endpoint, dc_address, dns_domain, port=WG_PORT):
    """The PC's tunnel, without its private key (hestia-tunnel-setup.ps1 puts that in on the PC):
    only the domain controller goes through it, and its DNS answers for the domain."""
    return '\n'.join([
        '[Interface]', 'PrivateKey = __PRIVATE_KEY__', 'Address = %s/32' % p['address'], 'DNS = %s, %s' % (dc_address, dns_domain), '',
        '[Peer]', 'PublicKey = %s' % server_public, 'PresharedKey = %s' % p['psk'], 'AllowedIPs = %s/32' % dc_address,
        'Endpoint = %s:%d' % (endpoint, port), 'PersistentKeepalive = 25', ''])


def firewall_rules(dc_address, out_if):
    """nftables: from the tunnels, only the domain controller's ports, sent on as this server
    (so the controller needs no route back); nothing else, and nothing from the tunnels to here
    but the controller's DNS through it."""
    tcp = '{ %s }' % DC_TCP.replace('-', '-').replace(',', ', ')
    udp = '{ %s }' % DC_UDP.replace(',', ', ')
    return '''# Written by v-manage-tunnel (hcp_tunnel); changes here are replaced.
table inet hcp_tunnel {
\tchain forward {
\t\ttype filter hook forward priority filter - 5; policy accept;
\t\tiifname "%(wg)s" ip daddr %(dc)s tcp dport %(tcp)s accept
\t\tiifname "%(wg)s" ip daddr %(dc)s udp dport %(udp)s accept
\t\tiifname "%(wg)s" drop
\t\tip saddr { %(wgnet)s, %(ikenet)s } ip daddr != %(dc)s drop
\t\toifname "%(wg)s" ct state established,related accept
\t}
\tchain input {
\t\ttype filter hook input priority filter - 5; policy accept;
\t\tiifname "%(wg)s" ct state established,related accept
\t\tiifname "%(wg)s" drop
\t}
\tchain postrouting {
\t\ttype nat hook postrouting priority srcnat; policy accept;
\t\tip saddr { %(wgnet)s, %(ikenet)s } ip daddr %(dc)s oifname "%(out)s" masquerade
\t}
}
''' % {'wg': WG_IF, 'dc': dc_address, 'tcp': tcp, 'udp': udp, 'wgnet': WG_NET, 'ikenet': IKE_NET, 'out': out_if}


def swanctl_conf(server_name, ca_file, dc_address, dns_domain, pcs=()):
    """strongSwan (swanctl): IKEv2 for the PCs on the list, each known by the name on its
    certificate from this server's Windows MDM authority (PCS: (that name, its tunnel address)),
    each given its own address and reaching only the domain controller."""
    conns = ''.join(_swan_conn(i, cn, address, server_name, ca_file, dc_address) for i, (cn, address) in enumerate(pcs))
    return '''# Written by v-manage-tunnel (hcp_tunnel); changes here are replaced.
connections {
%(conns)s}
''' % {'conns': conns}


def _swan_conn(i, cn, address, server_name, ca_file, dc_address):
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,60}', cn):
        raise Refused('not a PC certificate name: %r' % cn)
    return '''    hcp-dc-%(i)d {
        version = 2
        proposals = aes256gcm16-prfsha384-ecp384, aes256-sha256-modp2048
        pools = hcp-dc-%(i)d
        send_cert = always
        unique = replace
        local {
            auth = pubkey
            certs = hcp-dc-server.crt
            id = %(name)s
        }
        remote {
            auth = pubkey
            cacerts = %(ca)s
            id = "CN=%(cn)s"
        }
        children {
            hcp-dc-%(i)d {
                local_ts = %(dc)s/32
                esp_proposals = aes256gcm16-ecp384, aes256-sha256-modp2048
                dpd_action = clear
            }
        }
    }
''' % {'i': i, 'cn': cn, 'name': server_name, 'ca': os.path.basename(ca_file), 'dc': dc_address}


def swanctl_pools(dc_address, pcs):
    """Each IKEv2 PC's address, a pool of one."""
    return 'pools {\n%s}\n' % ''.join('    hcp-dc-%d {\n        addrs = %s/32\n        dns = %s\n    }\n' % (i, address, dc_address)
                                        for i, (cn, address) in enumerate(pcs))


def vpnv2_profile(server_name, dc_address, dns_domain, device_tunnel):
    """Windows' VPN profile (VPNv2 CSP ProfileXML): IKEv2 with the PC's certificate, always on,
    only the domain controller through it. DEVICE_TUNNEL: up before sign-in (Enterprise and
    Education only)."""
    from xml.sax.saxutils import escape
    return ('<VPNProfile><AlwaysOn>true</AlwaysOn>%s<RememberCredentials>false</RememberCredentials>'
            '<DnsSuffix>%s</DnsSuffix><NativeProfile><Servers>%s</Servers><NativeProtocolType>IKEv2</NativeProtocolType>'
            '<Authentication><MachineMethod>Certificate</MachineMethod></Authentication><RoutingPolicyType>SplitTunnel</RoutingPolicyType>'
            '<DisableClassBasedDefaultRoute>true</DisableClassBasedDefaultRoute>'
            '<CryptographySuite><AuthenticationTransformConstants>GCMAES256</AuthenticationTransformConstants>'
            '<CipherTransformConstants>GCMAES256</CipherTransformConstants><EncryptionMethod>GCMAES256</EncryptionMethod>'
            '<IntegrityCheckMethod>SHA384</IntegrityCheckMethod><DHGroup>ECP384</DHGroup><PfsGroup>ECP384</PfsGroup>'
            '</CryptographySuite></NativeProfile>'
            '<Route><Address>%s</Address><PrefixSize>32</PrefixSize></Route>'
            '<DomainNameInformation><DomainName>.%s</DomainName><DnsServers>%s</DnsServers></DomainNameInformation>'
            '</VPNProfile>') % ('<DeviceTunnel>true</DeviceTunnel>' if device_tunnel else '', escape(dns_domain), escape(server_name),
                                dc_address, escape(dns_domain), dc_address)


def test():
    import sqlite3
    db = ready(sqlite3.connect(':memory:'))
    priv, pub = keypair()
    assert is_key(priv) and is_key(pub) and public_of(priv) == pub and not is_key('nope')
    a = add_peer(db, 'win-1', 'pc-sales1', by='root', now=1000)
    assert a['ADDRESS'] == '10.88.0.2' and len(a['CODE']) == 27, a
    b = add_peer(db, 'win-2', 'PC-SALES2', 'ikev2', now=1000)
    assert b['ADDRESS'] == '10.88.4.1' and b['CODE'] == '' and peer(db, 'win-2')['state'] == 'active'
    for bad in (('win-1', 'X'), ('w 3', 'X'), ('win-3', 'a-name-far-too-long'), ('win-3', 'X', 'pptp')):
        try:
            add_peer(db, *bad)
            raise AssertionError('accepted %r' % (bad,))
        except Refused:
            pass
    pc_priv, pc_pub = keypair()
    for bad in (('WRONG', pc_pub, 1001), (a['CODE'], 'not-a-key', 1001), (a['CODE'], pc_pub, 1000 + SETUP_HOURS * 3600 + 1)):
        try:
            setup(db, *bad)
            raise AssertionError('setup accepted %r' % (bad[0],))
        except Refused:
            pass
    dev, secret = setup(db, a['CODE'].lower(), pc_pub, now=1001)
    assert dev == 'win-1' and peer(db, 'win-1')['state'] == 'active'
    try:
        setup(db, a['CODE'], pc_pub, now=1002)
        raise AssertionError('code used twice')
    except Refused:
        pass
    assert by_secret(db, 'win-1', secret) and not by_secret(db, 'win-1', 'x') and not by_secret(db, 'win-2', secret)
    psk = peer(db, 'win-1')['psk']
    assert not rotate_if_due(db, 'win-1', now=1001 + 86400)
    assert rotate_if_due(db, 'win-1', now=1001 + ROTATE_DAYS * 86400) and peer(db, 'win-1')['psk'] != psk
    # set up anew: the old key and secret are gone until the new code is used
    n = again(db, 'win-1', now=2000)
    assert len(n['CODE']) == 27 and n['ADDRESS'] == '10.88.0.2' and peer(db, 'win-1')['state'] == 'waiting'
    assert not by_secret(db, 'win-1', secret) and 'AllowedIPs = 10.88.0.2/32' not in server_conf(db, priv)
    for bad in ('win-2', 'win-9'):
        try:
            again(db, bad)
            raise AssertionError('a new code for %s' % bad)
        except Refused:
            pass
    dev, secret = setup(db, n['CODE'], pc_pub, now=2001)
    assert dev == 'win-1' and by_secret(db, 'win-1', secret)
    conf = server_conf(db, priv)
    assert 'Address = 10.88.0.1/22' in conf and 'PublicKey = %s' % pc_pub in conf and 'AllowedIPs = 10.88.0.2/32' in conf
    assert 'PC-SALES2' not in conf             # (IKEv2 is strongSwan's)
    cc = client_conf(peer(db, 'win-1'), pub, 'vpn.example.com', '10.10.10.14', 'son.example.com')
    assert 'AllowedIPs = 10.10.10.14/32' in cc and '__PRIVATE_KEY__' in cc and pc_priv not in cc
    fw = firewall_rules('10.10.10.14', 'br0')
    assert 'iifname "wg-dc" drop' in fw and 'masquerade' in fw and '3268' in fw
    prof = vpnv2_profile('vpn.example.com', '10.10.10.14', 'son.example.com', True)
    import xml.dom.minidom
    xml.dom.minidom.parseString(prof)
    assert '<DeviceTunnel>true</DeviceTunnel>' in prof and '<Address>10.10.10.14</Address>' in prof
    assert '<DeviceTunnel>' not in vpnv2_profile('vpn.example.com', '10.10.10.14', 'son.example.com', False)
    sw = swanctl_conf('vpn.example.com', '/etc/swanctl/x509ca/hcp-mdm-ca.crt', '10.10.10.14', 'son.example.com',
                      [('ABC-123', '10.88.4.1'), ('DEF-456', '10.88.4.2')])
    assert 'local_ts = 10.10.10.14/32' in sw and 'cacerts = hcp-mdm-ca.crt' in sw and 'id = "CN=DEF-456"' in sw
    assert 'hcp-dc-1 {' in sw and sw.count('connections {') == 1
    assert 'addrs = 10.88.4.2/32' in swanctl_pools('10.10.10.14', [('A', '10.88.4.1'), ('B', '10.88.4.2')])
    try:
        swanctl_conf('vpn.example.com', 'ca.crt', '10.10.10.14', 'x', [('bad" id', '10.88.4.3')])
        raise AssertionError('a bad certificate name went in')
    except Refused:
        pass
    remove_peer(db, 'win-2')
    assert [p['device'] for p in peers(db)] == ['win-1']
    return 'hcp_tunnel: all checks passed'


if __name__ == '__main__':
    print(test())
