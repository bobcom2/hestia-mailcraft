#!/usr/bin/python3
"""Windows management. The device management client built into Windows 10 and 11 enrolls here
(three web services: discovery, policy, certificate), then calls in on a schedule: each call is
a short exchange of SyncML messages in which the server asks what the PC is and how it is
protected, and hands over any order waiting for it (restart, erase, leave management)."""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import hcp_security as sec
import hcp_mdm as mdm
import hcp_patch as patch
import hcp_inventory as inventory
import hcp_mdm_control as control

Fail = mdm.Fail
DIR = os.path.join(mdm.STATE, 'windows')
CONF = os.path.join(DIR, 'conf.json')
CA_KEY = os.path.join(DIR, 'ca.key')
CA_CRT = os.path.join(DIR, 'ca.crt')
LOG = os.path.join(DIR, 'session.log')
PROVIDER = 'HestiaCP'
MAX_BODY = 1024 * 1024
POLL_MINUTES = 480

NS_SOAP = 'http://www.w3.org/2003/05/soap-envelope'
NS_ADDR = 'http://www.w3.org/2005/08/addressing'
NS_UTIL = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd'
NS_SECEXT = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd'
ACT_DISCOVER = 'http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse'
ACT_POLICY = 'http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse'
ACT_ENROL = 'http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep'
TOKEN_TYPE = 'http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken'
DOC_TYPE = 'http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentProvisionDoc'

# What the PC is asked at each call: the node in its management tree, and what it is here
ASK = (
    ('./DevDetail/Ext/Microsoft/DeviceName', 'name'),
    ('./DevDetail/Ext/Microsoft/SMBIOSSerialNumber', 'serial'),
    ('./DevDetail/SwV', 'os_version'),
    ('./DevDetail/Ext/Microsoft/OSPlatform', 'os'),
    ('./DevDetail/Ext/Microsoft/ProcessorArchitecture', 'arch'),
    ('./DevDetail/Ext/Microsoft/TotalRAM', 'memory'),
    ('./DevDetail/Ext/Microsoft/TotalStorage', 'storage'),
    ('./DevDetail/FwV', 'firmware'),
    ('./Vendor/MSFT/DeviceStatus/Compliance/EncryptionCompliance', 'encryption'),
    ('./Vendor/MSFT/DeviceStatus/Antivirus/Status', 'antivirus'),
    ('./Vendor/MSFT/DeviceStatus/Antivirus/SignatureStatus', 'signatures'),
    ('./Vendor/MSFT/DeviceStatus/Firewall/Status', 'firewall'),
    ('./Vendor/MSFT/DeviceStatus/SecureBootState', 'secure_boot'),
    ('./Vendor/MSFT/DeviceStatus/TPM/SpecificationVersion', 'tpm'),
    ('./Vendor/MSFT/Defender/Health/RtpEnabled', 'realtime'),
) + patch.WINDOWS_ASK
# What the PC says of itself at the start of a call
TOLD = {'./DevInfo/Man': 'maker', './DevInfo/Mod': 'model'}
# The orders: how each is given
ORDERS = {
    'restart': ('./Device/Vendor/MSFT/Reboot/RebootNow', ''),
    'wipe': ('./Device/Vendor/MSFT/RemoteWipe/doWipe', ''),
    'unenrol': ('./Vendor/MSFT/DMClient/Unenroll', PROVIDER),
    # a sign-in certificate for the browsers (v-add-mdm-signin-cert): sent as several commands
    'signin-cert': ('', ''),
}
# where Windows keeps the sign-in certificate: the user's own store, which the browsers use
SIGNIN_NODE = './User/Vendor/MSFT/ClientCertificateInstall/PFXCertInstall/HestiaSignIn'
SIGNIN_DAYS = 365
JUNK = r'(|0+|default string|to be filled by o\.e\.m\.|system serial number|none|not specified)'
ORDER_BASE = 1000        # an order's number in a message is this plus its row
RULE_BASE = 1000000000   # and a rule's number is this plus its row
RULE_PART = 1500000000   # the fields of a firewall rule go together: this, plus 20 times its row, plus the field's place
CONFIG = './Device/Vendor/MSFT/Policy/Config/'
FIREWALL = './Vendor/MSFT/Firewall/MdmStore/%sProfile/EnableFirewall'


# ------------------------------------------------------------------ what is set up

def _write(path, data, mode=0o600):
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with open(path + '.new', 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def connect():
    db = mdm.connect()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS win_devices (
            device_id TEXT PRIMARY KEY, mdm TEXT, user TEXT, cred TEXT, name TEXT, enrolled INTEGER,
            last_seen INTEGER DEFAULT 0, last_ip TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS win_orders (
            id INTEGER PRIMARY KEY, device_id TEXT, what TEXT, created INTEGER, sent INTEGER DEFAULT 0,
            done INTEGER DEFAULT 0, result TEXT DEFAULT '', actor TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS signin_certs (
            serial TEXT PRIMARY KEY, fp TEXT, mdm TEXT, device_id TEXT, user TEXT, order_id INTEGER,
            issued INTEGER, expires INTEGER, state TEXT DEFAULT 'sent', result TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS win_rules (
            id INTEGER PRIMARY KEY, device_id TEXT, key TEXT, label TEXT, uri TEXT, data TEXT, sent INTEGER DEFAULT 0,
            done INTEGER DEFAULT 0, result TEXT DEFAULT '', gone INTEGER DEFAULT 0, UNIQUE (device_id, key));
    ''')
    have = {r[1] for r in db.execute('PRAGMA table_info(win_rules)')}
    for col in ("undo TEXT DEFAULT ''", 'held INTEGER DEFAULT 0', "why TEXT DEFAULT ''"):
        if col.split()[0] not in have:
            db.execute('ALTER TABLE win_rules ADD COLUMN ' + col)
    control.tables(db)
    return db


def ready():
    return conf().get('ON') == 'yes' and os.path.exists(CA_KEY) and os.path.exists(CA_CRT)


def _ca(make=False):
    """The private certificate authority the PCs' certificates come from: (key, certificate)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    if not (os.path.exists(CA_KEY) and os.path.exists(CA_CRT)):
        if not make:
            raise Fail(sec.E_NOTEXIST, 'Windows management is not set up')
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'HestiaCP device management')])
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=7300))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False, key_agreement=False,
                                             encipher_only=False, decipher_only=False), critical=True)
                .sign(key, hashes.SHA256()))
        _write(CA_KEY, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        _write(CA_CRT, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    with open(CA_KEY, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CRT, 'rb') as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return key, cert


def tunnel_server_cert(name):
    """A certificate for this server's IKEv2 end (strongSwan), from the same authority as the
    PCs' (so each trusts the other): (key, certificate, the authority's certificate), PEM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    ca_key, ca = _ca()
    key = ec.generate_private_key(ec.SECP384R1())
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            # Windows wants "server authentication" and "IP security IKE intermediate" on a VPN server's
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, x509.ObjectIdentifier('1.3.6.1.5.5.8.2.2')]),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return (key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
            cert.public_bytes(pem).decode(), ca.public_bytes(pem).decode())


def tunnel_rule(db, row):
    """The always-on VPN profile for a PC on the tunnel list as IKEv2 (hcp_tunnel), as a rule:
    a device tunnel (up before sign-in) on Enterprise and Education, after sign-in on others."""
    try:
        import hcp_tunnel as t
        t.ready(db)
        p = t.peer(db, row['mdm'])
        name = t.setting(db, 'ike_name')
        if not p or p['kind'] != 'ikev2' or p['state'] != 'active' or not name:
            return []
        import hcp_directory as d
        conf = d.read_conf()
        if not conf.get('DC_ADDRESS'):
            return []
        os_name = (db.execute('SELECT os FROM devices WHERE id = ?', (row['mdm'],)).fetchone() or [''])[0] or ''
        device = bool(re.search(r'Enterprise|Education', os_name))
        xml = t.vpnv2_profile(name, conf['DC_ADDRESS'], d.realm(conf), device)
        return [('tunnel', 'Always-on VPN to the domain controller%s' % (' (before sign-in)' if device else ''),
                 './Device/Vendor/MSFT/VPNv2/HestiaDC/ProfileXML', 'chr', xml, True)]
    except Exception:
        return []


def status():
    db = connect()
    c = conf()
    rows = db.execute('SELECT COUNT(*), MAX(last_seen) FROM win_devices').fetchone()
    waiting = db.execute('SELECT COUNT(*) FROM win_orders WHERE done = 0').fetchone()[0]
    scope, one = _scope(c)
    return {'ON': 'yes' if ready() else 'no', 'DEVICES': rows[0] or 0, 'LAST_SEEN': rows[1] or 0, 'WAITING': waiting,
            'POLL_MINUTES': POLL_MINUTES, 'SINCE': int(c.get('SINCE') or 0), 'RULES': scope, 'RULES_DEVICE': one, 'RULES_LOST': lost(db),
            'PCS': [{'ID': r[0], 'NAME': r[1] or 'PC', 'USER': r[2]} for r in db.execute('SELECT mdm, name, user FROM win_devices ORDER BY name')]}


def _scope(c=None):
    """Which PCs are given rules: ('off', ''), ('one', the device) or ('all', '')."""
    c = conf() if c is None else c
    scope = c.get('RULES') if c.get('RULES') in ('one', 'all') else 'off'
    one = str(c.get('RULES_DEVICE') or '')
    return (scope, one) if scope != 'one' or one else ('off', '')


def lost(db):
    """Whether the one PC that is to get the rules is not under management (any more): then none gets them."""
    scope, one = _scope()
    return 'yes' if scope == 'one' and not db.execute('SELECT 1 FROM win_devices WHERE mdm = ?', (one,)).fetchone() else 'no'


def moved(gone, keep):
    """Two records of a PC were made one: the rules it alone was given stay with it."""
    c = conf()
    if c.get('RULES_DEVICE') == gone:
        _write(CONF, json.dumps(dict(c, RULES_DEVICE=keep)))


def forgotten(did):
    """The record of the one PC that was given the rules is gone."""
    c = conf()
    if c.get('RULES_DEVICE') == did:
        _write(CONF, json.dumps(dict(c, RULES='off', RULES_DEVICE='')))


def set_rules(to):
    """TO is off, all, or the device (its id in the inventory) that alone gets the rules."""
    c = conf()
    if to in ('off', 'all'):
        c.update(RULES=to, RULES_DEVICE='')
    elif connect().execute('SELECT 1 FROM win_devices WHERE mdm = ?', (to,)).fetchone():
        c.update(RULES='one', RULES_DEVICE=to)
    else:
        raise Fail(sec.E_INVALID, 'off, all, or the id of a PC under Windows management')
    _write(CONF, json.dumps(c))
    return status()


def rules_wanted(p):
    """The device policy of one kind of ownership as Windows settings:
    (key, label, where, format, value, how it is taken back: True deleted, False left as it is,
    a value put in its place)."""
    out = []
    if p.get('FIREWALL') == 'yes' or p.get('FIREWALL_IN'):
        for profile, word in (('Domain', 'work'), ('Private', 'private'), ('Public', 'public')):
            # Windows takes no "undo" for these; on is also what it starts with
            out.append(('firewall_' + profile.lower(), 'Firewall on (%s networks)' % word, FIREWALL % profile, 'bool', 'true', False))
    if p.get('ANTIVIRUS') == 'yes':
        out.append(('antivirus', 'Defender real-time protection on', CONFIG + 'Defender/AllowRealtimeMonitoring', 'int', '1', True))
    if p.get('ENCRYPTION') == 'yes':
        out.append(('encryption', 'Asks its user to encrypt the disk (BitLocker)',
                    './Device/Vendor/MSFT/BitLocker/RequireDeviceEncryption', 'int', '1', True))
    idle = int(p.get('IDLE_LOCK_MINUTES') or 0)
    if idle:
        out.append(('idle_lock', 'Locks itself after %d idle minutes' % idle,
                    CONFIG + 'LocalPoliciesSecurityOptions/InteractiveLogon_MachineInactivityLimit', 'int', str(idle * 60), True))
    for switch, key, label, where, value in (
            ('CLOUD_PROTECTION', 'cloud', 'Defender cloud protection on', 'Defender/AllowCloudProtection', '1'),
            ('BLOCK_UNWANTED', 'unwanted', 'Defender blocks unwanted apps', 'Defender/PUAProtection', '1'),
            ('SMARTSCREEN', 'smartscreen', 'SmartScreen checks downloaded programs', 'SmartScreen/EnableSmartScreenInShell', '1'),
            # 2: download, install and restart by itself, outside the hours the PC is in use
            ('AUTO_UPDATE', 'auto_update', 'Updates install by themselves', 'Update/AllowAutoUpdate', '2'),
            ('NO_GUEST', 'guest', 'Guest account off', 'LocalPoliciesSecurityOptions/Accounts_EnableGuestAccountStatus', '0')):
        if p.get(switch) == 'yes':
            out.append((key, label, CONFIG + where, 'int', value, True))
    days = int(p.get('UPDATE_DEADLINE_DAYS') or 0)
    if days:
        out.append(('update_deadline', 'Updates installed within %d days' % days,
                    CONFIG + 'Update/ConfigureDeadlineForQualityUpdates', 'int', str(min(days, 30)), True))
    return out


def _set(n, uri, fmt, data):
    return ('<Replace><CmdID>%d</CmdID><Item><Target><LocURI>%s</LocURI></Target>'
            '<Meta><Format xmlns="syncml:metinf">%s</Format><Type xmlns="syncml:metinf">text/plain</Type></Meta>'
            '<Data>%s</Data></Item></Replace>' % (n, escape(uri), fmt, escape(data)))


def _together(rid, commands):
    """Windows takes a firewall rule only as one block, all of it or nothing: one block for each
    rule, so that one it will not have does not keep the others out."""
    return '<Atomic><CmdID>%d</CmdID>%s</Atomic>' % (RULE_BASE + rid, ''.join(commands))


def _rules(db, row, now):
    """The rules for one PC as commands for the opening of a call: each one wanted is set (again),
    each one no longer wanted is taken back."""
    scope, one = _scope()
    wanted = []
    if scope == 'all' or (scope == 'one' and one == row['mdm']):
        # a PC whose record is retired or gone is given nothing, and what it had is taken back
        own = mdm._rows(db, "WHERE id = ? AND state != 'retired'", (row['mdm'],))
        if own:
            p = mdm.policy(db)['windows'][own[0]['ownership'] if own[0]['ownership'] in mdm.OWNERSHIPS else 'byod']
            wanted = rules_wanted(p) + control.windows_rules(db, own[0], p)
    # the update rings (hcp_patch) apply whoever else gets rules, a retired PC aside
    if db.execute("SELECT 1 FROM devices WHERE id = ? AND state != 'retired'", (row['mdm'],)).fetchone():
        wanted = wanted + patch.windows_rules(row['mdm'])
        wanted = wanted + tunnel_rule(db, row)
    # a PC that is let go in this same call gives everything back first
    if db.execute("SELECT 1 FROM win_orders WHERE device_id = ? AND what = 'unenrol' AND done = 0", (row['device_id'],)).fetchone():
        wanted = []
    parts, keys = [], set()
    for key, label, uri, fmt, data, back in wanted:
        keys.add(key)
        undo = '' if back is True else '-' if not back else '=%s:%s' % (fmt, back)
        with db:
            db.execute('INSERT INTO win_rules (device_id, key, label, uri, data, sent, undo) VALUES (?,?,?,?,?,?,?) '
                       'ON CONFLICT(device_id, key) DO UPDATE SET label = excluded.label, uri = excluded.uri, '
                       'done = CASE WHEN data = excluded.data AND gone = 0 THEN done ELSE 0 END, '
                       'result = CASE WHEN data = excluded.data AND gone = 0 THEN result ELSE \'\' END, '
                       "data = excluded.data, sent = excluded.sent, undo = excluded.undo, why = '', gone = 0",
                       (row['device_id'], key, label, uri, data, now, undo))
        rid = db.execute('SELECT id FROM win_rules WHERE device_id = ? AND key = ?', (row['device_id'], key)).fetchone()[0]
        parts.append(_set(RULE_BASE + rid, uri, fmt, data) if fmt != 'rule' else _together(rid, [
            _set(RULE_PART + rid * 20 + i, '%s/%s' % (uri, leaf), kind, value) for i, (leaf, kind, value) in enumerate(json.loads(data))]))
    # by name, the last first: what keeps drives out (usb_only_3) goes before what lets some in (_2, _1)
    for rid, key, uri, undo in db.execute('SELECT id, key, uri, undo FROM win_rules WHERE device_id = ? ORDER BY key DESC', (row['device_id'],)).fetchall():
        if key in keys:
            continue
        # (a firewall switch from before it was noted how each is taken back)
        if undo == '-' or (not undo and re.match(r'\./Vendor/MSFT/Firewall/MdmStore/\w+Profile/', uri)):
            with db:
                db.execute('DELETE FROM win_rules WHERE id = ?', (rid,))
            continue
        with db:
            db.execute('UPDATE win_rules SET gone = 1, sent = ? WHERE id = ?', (now, rid))
        delete = '<Delete><CmdID>%d</CmdID><Item><Target><LocURI>%s</LocURI></Target></Item></Delete>'
        if undo:
            fmt, _, value = undo[1:].partition(':')
            parts.append(_set(RULE_BASE + rid, uri, fmt, value))
        elif '/FirewallRules/' in uri:
            parts.append(_together(rid, [delete % (RULE_PART + rid * 20, escape(uri))]))
        else:
            parts.append(delete % (RULE_BASE + rid, escape(uri)))
    return parts


def _answer(db, device_id, n, said, now):
    """What the PC said to the rule, or the part of a firewall rule, with this number."""
    with db:
        if n > RULE_PART:
            rid, place = divmod(n - RULE_PART, 20)
            r = db.execute('SELECT data, gone FROM win_rules WHERE id = ? AND device_id = ?', (rid, device_id)).fetchone()
            if r and r[1] and said == '404':
                db.execute('DELETE FROM win_rules WHERE id = ?', (rid,))        # it did not have it: nothing to take back
            elif r and not r[1] and not said.startswith('2') and said not in ('507', '516'):
                try:
                    db.execute('UPDATE win_rules SET why = ? WHERE id = ?', ('%s: %s' % (json.loads(r[0])[place][0], said), rid))
                except (ValueError, IndexError):
                    pass
            return
        rid, took = n - RULE_BASE, said.startswith('2')
        # a rule taken back is forgotten once the PC has let go of it. One it had and will not give up
        # is asked back again at every call: a block nobody sees any more would be the worst of all
        db.execute("DELETE FROM win_rules WHERE id = ? AND device_id = ? AND gone = 1 AND (? OR held = 0)", (rid, device_id, took or said == '404'))
        db.execute('UPDATE win_rules SET done = ?, result = ?, held = CASE WHEN ? AND gone = 0 THEN 1 ELSE held END WHERE id = ? AND device_id = ?',
                   (now, said, took, rid, device_id))


def _state(done, result, gone):
    return 'taking back' if gone else 'waiting' if not done else 'kept' if result.startswith('2') else 'refused'


def answers(db, did):
    """{key: state} of every rule a PC was given."""
    return {r[0]: _state(*r[1:]) for r in db.execute(
        'SELECT r.key, r.done, r.result, r.gone FROM win_rules r JOIN win_devices d ON d.device_id = r.device_id WHERE d.mdm = ?', (did,))}


def rules(dev):
    """What a PC was told to keep to, and what it answered."""
    db = connect()
    out = []
    for label, sent, done, result, gone, why in db.execute(
            'SELECT r.label, r.sent, r.done, r.result, r.gone, r.why FROM win_rules r JOIN win_devices d ON d.device_id = r.device_id '
            'WHERE d.mdm = ? ORDER BY r.id', (dev['id'],)):
        out.append({'LABEL': label, 'STATE': _state(done, result, gone), 'RESULT': why or result, 'WHEN': done or sent})
    return out


def on():
    _ca(make=True)
    c = conf()
    if c.get('ON') != 'yes':
        c.update(ON='yes', SINCE=int(time.time()))
        _write(CONF, json.dumps(c))
    return status()


def off():
    """No new PC can enroll and none is answered. The PCs keep their enrollment until taken out
    of management on the PC itself (Settings, Accounts, Access work or school)."""
    c = conf()
    c['ON'] = 'no'
    _write(CONF, json.dumps(c))
    return status()


# ------------------------------------------------------------------ reading what the PC sends

def _parse(body):
    if isinstance(body, bytes):
        if len(body) > MAX_BODY:
            raise Fail(sec.E_INVALID, 'too long')
        body = body.decode('utf-8', 'replace')
    if '<!DOCTYPE' in body or '<!ENTITY' in body:
        raise Fail(sec.E_INVALID, 'not that kind of XML')
    try:
        return ET.fromstring(body.lstrip('﻿').strip())
    except ET.ParseError:
        raise Fail(sec.E_INVALID, 'not XML')


def _name(el):
    return el.tag.rsplit('}', 1)[-1]


def _first(el, name):
    """The first element called NAME under EL, whatever its namespace."""
    for x in el.iter():
        if _name(x) == name:
            return x
    return None


def _kid(el, name):
    for x in list(el) if el is not None else []:
        if _name(x) == name:
            return x
    return None


def _say(el, name=None):
    x = _first(el, name) if name else el
    return (x.text or '').strip() if x is not None else ''


def _log(way, text):
    """The last exchanges, for looking at when a PC and the server do not get on. Secrets left out."""
    try:
        text = re.sub(r'(<Cred>.*?<Data>)[^<]*', r'\1(left out)', text, flags=re.S)
        text = re.sub(r'(Password[^>]*>)[^<]*', r'\1(left out)', text)
        text = re.sub(r'(AAUTHSECRET" value=")[^"]*', r'\1(left out)', text)
        old = ''
        try:
            with open(LOG, encoding='utf-8', errors='replace') as f:
                old = f.read()[-200000:]
        except OSError:
            pass
        # a list of programs is long, and kept elsewhere: only the beginning of it
        most = 12000 if 'AppInventory' in text or 'ModernAppManagement' in text else 60000
        if len(text) > most:
            text = '%s\n(%d characters more)' % (text[:most], len(text) - most)
        _write(LOG, old + '\n===== %s %s\n%s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), way, text))
    except Exception:
        pass


# ------------------------------------------------------------------ enrolling: the three services

def _envelope(action, relates, body, security=''):
    return ('<s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:u="%s"><s:Header><a:Action s:mustUnderstand="1">%s</a:Action>'
            '<ActivityId CorrelationId="%s" xmlns="http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics">%s</ActivityId>'
            '<a:RelatesTo>%s</a:RelatesTo>%s</s:Header>'
            '<s:Body xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">%s</s:Body></s:Envelope>'
            % (NS_SOAP, NS_ADDR, NS_UTIL, action, uuid.uuid4(), uuid.uuid4(), escape(relates), security, body))


def _fault(relates, text):
    return _envelope(ACT_ENROL, relates, '<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>s:Authorization</s:Value>'
                     '</s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-us">%s</s:Text></s:Reason></s:Fault>' % escape(text))


def _url(base, service):
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+(:\d{1,5})?', base or ''):
        raise Fail(sec.E_INVALID, 'not an address')
    return '%s/mdm/windows.php?s=%s' % (base, service)


def discovery(body, base):
    """Where the PC enrolls, and that it is to ask for a name and a code."""
    root = _parse(body)
    relates = _say(root, 'MessageID')
    if not ready():
        return _fault(relates, 'Device management is not set up on this server.')
    return _envelope(ACT_DISCOVER, relates,
                     '<DiscoverResponse xmlns="http://schemas.microsoft.com/windows/management/2012/01/enrollment"><DiscoverResult>'
                     '<AuthPolicy>OnPremise</AuthPolicy><EnrollmentVersion>4.0</EnrollmentVersion>'
                     '<EnrollmentPolicyServiceUrl>%s</EnrollmentPolicyServiceUrl><EnrollmentServiceUrl>%s</EnrollmentServiceUrl>'
                     '</DiscoverResult></DiscoverResponse>' % (escape(_url(base, 'policy')), escape(_url(base, 'enroll'))))


def _code_of(root, db, take=False):
    """The enrollment code the person typed where Windows asks for a password."""
    c = mdm._code(db, _say(root, 'Password'), take)
    return c if c and c.get('KIND') == 'computer' else {}


def policy(body):
    """What kind of certificate the PC is to ask for."""
    root = _parse(body)
    relates = _say(root, 'MessageID')
    if not ready():
        return _fault(relates, 'Device management is not set up on this server.')
    if not _code_of(root, connect()):
        time.sleep(2)
        return _fault(relates, 'That code is wrong or has expired: make a new one in the security dashboard.')
    nil = ' xsi:nil="true"/>'
    return _envelope(ACT_POLICY, relates,
                     '<GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"><response>'
                     '<policyID/><policyFriendlyName' + nil + '<nextUpdateHours' + nil + '<policiesNotChanged' + nil +
                     '<policies><policy><policyOIDReference>0</policyOIDReference><cAs' + nil + '<attributes>'
                     '<commonName>HestiaDeviceManagement</commonName><policySchema>3</policySchema>'
                     '<certificateValidity><validityPeriodSeconds>1209600</validityPeriodSeconds><renewalPeriodSeconds>172800</renewalPeriodSeconds></certificateValidity>'
                     '<permission><enroll>true</enroll><autoEnroll>false</autoEnroll></permission>'
                     '<privateKeyAttributes><minimalKeyLength>2048</minimalKeyLength><keySpec' + nil + '<keyUsageProperty' + nil +
                     '<permissions' + nil + '<algorithmOIDReference' + nil + '<cryptoProviders' + nil + '</privateKeyAttributes>'
                     '<revision><majorRevision>101</majorRevision><minorRevision>0</minorRevision></revision>'
                     '<supersededPolicies' + nil + '<privateKeyFlags' + nil + '<subjectNameFlags' + nil + '<enrollmentFlags' + nil +
                     '<generalFlags' + nil + '<hashAlgorithmOIDReference>0</hashAlgorithmOIDReference><rARequirements' + nil +
                     '<keyArchivalAttributes' + nil + '<extensions' + nil + '</attributes></policy></policies></response>'
                     '<cAs' + nil + '<oIDs><oID><value>2.16.840.1.101.3.4.2.1</value><group>1</group><oIDReferenceID>0</oIDReferenceID>'
                     '<defaultName>szOID_NIST_sha256</defaultName></oID></oIDs></GetPoliciesResponse>')


def _sign(request_der, subject):
    """A certificate for the PC from its request: (the certificate, the authority's), both DER."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    key, ca = _ca()
    try:
        req = x509.load_der_x509_csr(request_der)
        ok = req.is_signature_valid
    except Exception:
        ok = False
    if not ok:
        raise Fail(sec.E_INVALID, 'the certificate request is not in order')
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    # long-lived on purpose: the PC is known by the secret it was given, not by this certificate
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject[:60])]))
            .issuer_name(ca.subject).public_key(req.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER), ca.public_bytes(serialization.Encoding.DER)


def _provision(cert, ca, store, address, device_id, secret):
    """What Windows is to set up: the certificates, where to call, how to sign in, how often."""
    def print_of(der):
        return hashlib.sha1(der).hexdigest().upper()

    def parm(name, value=None, kind=''):
        return '<parm name="%s"%s%s/>' % (name, '' if value is None else ' value="%s"' % escape(str(value), {'"': '&quot;'}),
                                          ' datatype="%s"' % kind if kind else '')
    return ('<?xml version="1.0" encoding="UTF-8"?><wap-provisioningdoc version="1.1">'
            '<characteristic type="CertificateStore">'
            '<characteristic type="Root"><characteristic type="System"><characteristic type="%s">%s</characteristic></characteristic></characteristic>'
            '<characteristic type="My"><characteristic type="%s"><characteristic type="%s">%s</characteristic>'
            '<characteristic type="PrivateKeyContainer"/></characteristic></characteristic></characteristic>'
            % (print_of(ca), parm('EncodedCertificate', base64.b64encode(ca).decode()), store,
               print_of(cert), parm('EncodedCertificate', base64.b64encode(cert).decode()))
            + '<characteristic type="APPLICATION">' + parm('APPID', 'w7') + parm('PROVIDER-ID', PROVIDER)
            + parm('NAME', 'HestiaCP device management') + parm('ADDR', address) + parm('CONNRETRYFREQ', 6)
            + parm('INITIALBACKOFFTIME', 30000) + parm('MAXBACKOFFTIME', 120000) + parm('BACKCOMPATRETRYDISABLED')
            + parm('DEFAULTENCODING', 'application/vnd.syncml.dm+xml')
            + '<characteristic type="APPAUTH">' + parm('AAUTHLEVEL', 'CLIENT') + parm('AAUTHTYPE', 'DIGEST')
            + parm('AAUTHSECRET', secrets.token_urlsafe(18)) + parm('AAUTHDATA', base64.b64encode(secrets.token_bytes(12)).decode())
            + '</characteristic><characteristic type="APPAUTH">' + parm('AAUTHLEVEL', 'APPSRV') + parm('AAUTHTYPE', 'BASIC')
            + parm('AAUTHNAME', device_id) + parm('AAUTHSECRET', secret) + '</characteristic></characteristic>'
            + '<characteristic type="DMClient"><characteristic type="Provider"><characteristic type="%s"><characteristic type="Poll">' % PROVIDER
            + parm('NumberOfFirstRetries', 4, 'integer') + parm('IntervalForFirstSetOfRetries', 15, 'integer')
            + parm('NumberOfSecondRetries', 0, 'integer') + parm('IntervalForSecondSetOfRetries', 0, 'integer')
            + parm('NumberOfRemainingScheduledRetries', 0, 'integer')
            + parm('IntervalForRemainingScheduledRetries', POLL_MINUTES, 'integer') + parm('PollOnLogin', 'true', 'boolean')
            + '</characteristic></characteristic></characteristic></characteristic></wap-provisioningdoc>')


def _record(db, code, name, macs, device_id):
    """The device record of the PC that enrolls: the one it had when it enrolled before (Windows
    keeps its management ID), the one its computer check made, or a new one."""
    user, now = code['USER'], int(time.time())
    known = mdm._rows(db, "WHERE user = ? AND provider_id = ? AND platform = 'windows' AND state = 'active' AND ownership = ?",
                      (user, device_id, code['OWNERSHIP']))
    found = max(known, key=lambda r: r['last_seen'] or 0) if known else None
    dv = None if found else mdm._mod('hcp_device')
    if dv:
        mdm.sync(db)
        try:
            for c in dv.public(user)['DEVICES']:
                same_name = name and (c.get('HOST') or '').lower() == name.lower()
                same_card = macs & {a.get('MAC') for a in c.get('ADAPTERS') or []}
                if same_name or same_card:
                    rows = mdm._rows(db, "WHERE user = ? AND computer = ? AND state = 'active'", (user, c['ID']))
                    if rows:
                        found = rows[0]
                        break
        except Exception:
            found = None
    with db:
        if not found:
            did = secrets.token_hex(8)
            db.execute('INSERT INTO devices (id, user, name, kind, platform, ownership, state, enrolled, compliance, since) '
                       "VALUES (?,?,?,'computer','windows',?,'active',?,'unknown',?)",
                       (did, user, mdm._text(name, 60) or 'Windows PC', code['OWNERSHIP'], now, now))
            found = mdm._one(db, user, did)
        mdm._set(db, found['id'], provider='windows', provider_id=device_id, ownership=code['OWNERSHIP'], last_seen=now)
        mdm._put(db, found['id'], 'managed', 'yes', 'managed', 'Windows device management')
        mdm._event(db, user, found, 'enrolled', 'put under Windows management as %s' % mdm.OWNERSHIP_WORDS[code['OWNERSHIP']],
                   code.get('ACTOR', ''))
    return found


def enroll(body, base, ip=''):
    """The PC's certificate, and everything it needs to call in from now on."""
    root = _parse(body)
    relates = _say(root, 'MessageID')
    if not ready():
        return _fault(relates, 'Device management is not set up on this server.')
    db = connect()
    code = _code_of(root, db)
    token = _first(root, 'BinarySecurityToken')
    if not code or token is None:
        time.sleep(2)
        return _fault(relates, 'That code is wrong or has expired: make a new one in the security dashboard.')
    told = {}
    for item in root.iter():
        if _name(item) == 'ContextItem':
            told.setdefault(item.get('Name', ''), []).append(_say(item, 'Value'))
    device_id = re.sub(r'[^A-Za-z0-9-]', '', (told.get('DeviceID') or [''])[0])[:64] or str(uuid.uuid4()).upper()
    name = mdm._text((told.get('DeviceName') or [''])[0], 60)
    macs = {m.upper().replace('-', ':') for m in told.get('MAC') or [] if re.fullmatch(r'([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', m)}
    try:
        cert, ca = _sign(base64.b64decode(re.sub(r'\s+', '', token.text or '')), device_id)
    except (ValueError, Fail):
        return _fault(relates, 'The certificate request could not be read.')
    code = _code_of(root, db, take=True)
    if not code:
        return _fault(relates, 'That code was used already: make a new one in the security dashboard.')
    secret = secrets.token_urlsafe(32)
    store = 'System' if (told.get('EnrollmentType') or [''])[0] == 'Device' else 'User'
    doc = _provision(cert, ca, store, _url(base, 'manage'), device_id, secret)
    dev = _record(db, code, name, macs, device_id)
    mdm._step(db, code['CODE'], 'connected', dev['id'])
    with db:
        # a fresh start: nothing left over from an earlier enrollment, and one PC per record
        for (old,) in db.execute('SELECT device_id FROM win_devices WHERE mdm = ? AND device_id != ?', (dev['id'], device_id)).fetchall():
            db.execute('DELETE FROM win_rules WHERE device_id = ?', (old,))
            db.execute('DELETE FROM win_orders WHERE device_id = ?', (old,))
            db.execute('DELETE FROM win_devices WHERE device_id = ?', (old,))
        db.execute('DELETE FROM win_rules WHERE device_id = ?', (device_id,))
        db.execute('DELETE FROM win_orders WHERE device_id = ?', (device_id,))
        db.execute('INSERT OR REPLACE INTO win_devices (device_id, mdm, user, cred, name, enrolled, last_seen, last_ip) VALUES (?,?,?,?,?,?,?,?)',
                   (device_id, dev['id'], code['USER'], hashlib.sha256(secret.encode()).hexdigest(), name, int(time.time()), 0, mdm._text(ip, 64)))
    mdm.check_all(tell=False)
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    stamp = '%Y-%m-%dT%H:%M:%S.000Z'
    security = ('<o:Security s:mustUnderstand="1" xmlns:o="%s"><u:Timestamp u:Id="_0"><u:Created>%s</u:Created><u:Expires>%s</u:Expires>'
                '</u:Timestamp></o:Security>' % (NS_SECEXT, (now - datetime.timedelta(minutes=5)).strftime(stamp),
                                                 (now + datetime.timedelta(minutes=5)).strftime(stamp)))
    return _envelope(ACT_ENROL, relates,
                     '<RequestSecurityTokenResponseCollection xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512">'
                     '<RequestSecurityTokenResponse><TokenType>%s</TokenType>'
                     '<DispositionMessage xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment"/>'
                     '<RequestedSecurityToken><BinarySecurityToken ValueType="%s" EncodingType="%s#base64binary" xmlns="%s">%s</BinarySecurityToken>'
                     '</RequestedSecurityToken><RequestID xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">0</RequestID>'
                     '</RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>'
                     % (TOKEN_TYPE, DOC_TYPE, NS_SECEXT, NS_SECEXT, base64.b64encode(doc.encode()).decode()), security)


# ------------------------------------------------------------------ a call from an enrolled PC

def _message(session, msg, to, me, parts):
    return ('<?xml version="1.0" encoding="UTF-8"?><SyncML xmlns="SYNCML:SYNCML1.2"><SyncHdr><VerDTD>1.2</VerDTD><VerProto>DM/1.2</VerProto>'
            '<SessionID>%s</SessionID><MsgID>%s</MsgID><Target><LocURI>%s</LocURI></Target><Source><LocURI>%s</LocURI></Source></SyncHdr>'
            '<SyncBody>%s<Final/></SyncBody></SyncML>' % (escape(session), escape(msg), escape(to), escape(me), ''.join(parts)))


def _status(n, msg, ref, cmd, code, more=''):
    return '<Status><CmdID>%d</CmdID><MsgRef>%s</MsgRef><CmdRef>%s</CmdRef><Cmd>%s</Cmd>%s<Data>%s</Data></Status>' % (
        n, escape(msg), escape(ref), escape(cmd), more, code)


def _get(n, uri):
    return '<Get><CmdID>%d</CmdID><Item><Target><LocURI>%s</LocURI></Target></Item></Get>' % (n, escape(uri))


def _fill(db, row, got):
    """What the PC answered, put on its device record as read by device management."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    if not devs or devs[0]['state'] == 'retired':
        return
    dev, now = devs[0], int(time.time())
    byod = dev['ownership'] == 'byod'
    det = dict(dev['details'])
    cols = {'platform': 'windows', 'last_seen': now, 'last_ip': '' if byod else row['last_ip']}
    if not byod and row['last_ip']:
        mdm.vouch(dev, row['last_ip'])  # it proved who it is: its network gets through CrowdSec's bans

    def detail(key, value):
        if value and not byod and det.get(key, ['', ''])[1] != 'declared':
            det[key] = [mdm._text(value, 200), 'managed']
    for key in ('maker', 'model'):
        if got.get(key) and det.get(key, ['', ''])[1] != 'declared':
            cols[key] = mdm._text(got[key], 120)
    # a PC put together from parts has a placeholder where its serial number would be
    if got.get('serial') and not byod and not re.fullmatch(JUNK, got['serial'].strip(), re.I):
        cols['serial'] = mdm._text(got['serial'], 80)
    if got.get('os_version'):
        cols['os_version'] = mdm._text(got['os_version'], 30)
        # Windows 11 still calls itself Windows 10 here: its build number tells them apart
        name = got.get('os') or 'Windows'
        build = re.findall(r'\d+', got['os_version'])
        if len(build) > 2 and int(build[2]) >= 22000:
            name = name.replace('Windows 10', 'Windows 11')
        cols['os'] = mdm._text('%s %s' % (name, got['os_version']), 120)
    arch = {'0': 'x86', '5': 'ARM', '9': 'x64', '12': 'ARM64'}.get(got.get('arch', ''))
    detail('arch', arch)
    for key, unit in (('memory', 1024), ('storage', 1024)):
        if str(got.get(key, '')).isdigit() and int(got[key]) > 0:
            detail(key, '%d GB' % round(int(got[key]) / unit))
    detail('firmware', got.get('firmware'))
    if got.get('tpm'):
        detail('tpm', 'TPM %s' % got['tpm'].split(',')[0].strip() if re.match(r'\d', got['tpm']) else 'None found')
    det['management'] = ['Windows device management', 'managed']
    cols['details'] = det
    with db:
        mdm._set(db, dev['id'], **cols)

        def put(item, value, note=''):
            mdm._put(db, dev['id'], item, value, 'managed', note)
        put('managed', 'yes', 'Windows device management')
        put('check_in', now)
        if got.get('os_version'):
            put('os_version', cols['os_version'])
        if got.get('encryption', '').lower() in ('0', '1', 'true', 'false'):
            put('encryption', 'yes' if got['encryption'].lower() in ('1', 'true') else 'no', 'BitLocker')
        # 0 on and watching, 3 paused for a while; 1 off, 2 not watching everything
        for item in ('antivirus', 'firewall'):
            if got.get(item) in ('0', '3'):
                put(item, 'yes', 'its signatures are out of date' if item == 'antivirus' and got.get('signatures') == '0' else '')
            elif got.get(item) in ('1', '2'):
                put(item, 'no')
        if got.get('signatures') in ('0', '1') and got.get('antivirus') in ('0', '3'):
            put('signatures', 'yes' if got['signatures'] == '1' else 'no')
        if got.get('realtime') in ('false', 'False', '0') and got.get('antivirus') in ('0', '3'):
            put('antivirus', 'no', 'real-time protection is off')
        if got.get('tpm'):
            put('tpm', 'yes' if got['tpm'].strip().startswith('2') else 'no')
        if got.get('secure_boot') in ('0', '1'):
            put('secure_boot', 'yes' if got['secure_boot'] == '1' else 'no')
        if got.get('name') and not dev['name']:
            mdm._set(db, dev['id'], name=mdm._text(got['name'], 60))
    patch.windows_seen(db, dev['id'], got)


def _gone(db, row, why, actor=''):
    """The PC is out of management: its record stays, without the link."""
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    with db:
        db.execute('DELETE FROM win_devices WHERE device_id = ?', (row['device_id'],))
        db.execute('DELETE FROM win_orders WHERE device_id = ?', (row['device_id'],))
        db.execute('DELETE FROM win_rules WHERE device_id = ?', (row['device_id'],))
        if devs and devs[0]['provider'] == 'windows' and devs[0]['provider_id'] == row['device_id']:
            det = {k: v for k, v in devs[0]['details'].items() if v[1] != 'managed'}
            mdm._set(db, devs[0]['id'], provider='', provider_id='', details=det)
            # what management read is no longer kept up: the computer check may fill it in again
            db.execute("DELETE FROM posture WHERE device = ? AND evidence = 'managed'", (devs[0]['id'],))
            mdm._event(db, devs[0]['user'], devs[0], 'changed', why, actor)
    inventory.left_management(db, row['mdm'])


def manage(body, base, ip=''):
    """One message of a call: the PC's answers taken in, the next questions and orders given."""
    root = _parse(body)
    _log('from the PC', body.decode('utf-8', 'replace') if isinstance(body, bytes) else body)
    hdr = _kid(root, 'SyncHdr')
    sync_body = _kid(root, 'SyncBody')
    if hdr is None or sync_body is None:
        raise Fail(sec.E_INVALID, 'not a management message')
    session, msg = _say(_kid(hdr, 'SessionID')), _say(_kid(hdr, 'MsgID'))
    device_id = _say(_kid(hdr, 'Source'), 'LocURI')
    me = _say(_kid(hdr, 'Target'), 'LocURI') or _url(base, 'manage')
    refs = '<TargetRef>%s</TargetRef><SourceRef>%s</SourceRef>' % (escape(me), escape(device_id))

    def answer(parts):
        out = _message(session, msg, device_id, me, parts)
        _log('to the PC', out)
        return out
    db = connect()
    r = db.execute('SELECT device_id, mdm, user, cred, name, last_ip FROM win_devices WHERE device_id = ?', (device_id,)).fetchone()
    row = dict(zip(('device_id', 'mdm', 'user', 'cred', 'name', 'last_ip'), r)) if r else None
    if not row or not ready():
        return answer([_status(1, msg, '0', 'SyncHdr', 403, refs)])
    # the PC signs in with the secret it was given when it enrolled
    cred = _kid(hdr, 'Cred')
    ok = False
    if cred is not None and 'auth-basic' in _say(cred, 'Type'):
        try:
            name, _, secret = base64.b64decode(_say(_kid(cred, 'Data'))).decode('utf-8', 'replace').partition(':')
            ok = hmac.compare_digest(hashlib.sha256(secret.encode()).hexdigest(), row['cred'])
        except ValueError:
            ok = False
    if not ok:
        chal = ('<Chal><Meta><Format xmlns="syncml:metinf">b64</Format><Type xmlns="syncml:metinf">syncml:auth-basic</Type></Meta></Chal>')
        return answer([_status(1, msg, '0', 'SyncHdr', 407 if cred is None else 401, refs + chal)])
    row['last_ip'] = mdm._text(ip, 64)
    try:
        # a PC on the watch list called in (hcp_mdm_watch)
        import hcp_mdm_watch
        hcp_mdm_watch.sighting(row['mdm'], 'windows', ip)
    except Exception:
        pass
    now = int(time.time())
    parts = [_status(1, msg, '0', 'SyncHdr', 200, refs)]
    got, left, opening, found = {}, False, False, []
    for el in list(sync_body):
        kind = _name(el)
        ref = _say(_kid(el, 'CmdID'))
        if kind in ('Alert', 'Replace'):
            parts.append(_status(len(parts) + 1, msg, ref, kind, 200))
        # the PC opens a call with this; it says it again after it was asked to sign in
        if kind == 'Alert' and _say(_kid(el, 'Data')) in ('1200', '1201'):
            opening = True
        if kind == 'Alert' and _say(_kid(el, 'Data')) == '1226' and 'unenrollment' in ET.tostring(el, encoding='unicode').lower():
            left = True
        elif kind in ('Replace', 'Results'):
            for item in list(el):
                if _name(item) != 'Item':
                    continue
                uri = _say(_kid(item, 'Source'), 'LocURI')
                key = TOLD.get(uri) or dict(ASK).get(uri)
                if key:
                    got[key] = _say(_kid(item, 'Data'))
                elif inventory.is_ours(uri):
                    found.append((uri, _say(_kid(item, 'Data'))))
        elif kind == 'Status':
            done = _say(_kid(el, 'CmdRef'))
            said = _say(_kid(el, 'Data'))[:10]
            n = int(done) if re.fullmatch(r'[0-9]{1,15}', done) else 0
            if n > RULE_BASE:
                _answer(db, device_id, n, said, now)
            elif n > ORDER_BASE:
                with db:
                    db.execute('UPDATE win_orders SET done = ?, result = ? WHERE id = ? AND device_id = ?',
                               (now, said, n - ORDER_BASE, device_id))
                    # the sign-in certificate counts once the PC took it
                    db.execute("UPDATE signin_certs SET state = CASE WHEN ? LIKE '2%' THEN 'installed' ELSE 'failed' END, result = ? "
                               "WHERE order_id = ? AND device_id = ? AND state = 'sent'", (said, said, n - ORDER_BASE, device_id))
    with db:
        db.execute('UPDATE win_devices SET last_seen = ?, last_ip = ? WHERE device_id = ?', (now, row['last_ip'], device_id))
    if left:
        _gone(db, row, 'taken out of Windows management on the PC itself')
        return answer(parts)
    if got:
        _fill(db, row, got)
    # an order that was carried out and ends the PC's management
    for what, result in db.execute("SELECT what, result FROM win_orders WHERE device_id = ? AND done > 0 AND what IN ('unenrol', 'wipe')", (device_id,)).fetchall():
        if result.startswith('2'):
            _gone(db, row, 'taken out of Windows management' if what == 'unenrol' else 'erased through Windows management')
            return answer(parts)
    if opening:
        # the opening of a call: the rules, every question, and the orders that wait
        parts.extend(_rules(db, row, now))
        for uri, _ in ASK:
            parts.append(_get(len(parts) + 1, uri))
        # what is installed on it, about once a day (hcp_inventory)
        for uri in inventory.windows_open(db, row):
            parts.append(_get(len(parts) + 1, uri))
        for oid, what in db.execute('SELECT id, what FROM win_orders WHERE device_id = ? AND done = 0 ORDER BY id', (device_id,)).fetchall():
            if what == 'signin-cert':
                # a new one each time it is sent: one that was sent and not answered is never used
                parts.extend(_signin_parts(db, row, oid, now))
                with db:
                    db.execute('UPDATE win_orders SET sent = ? WHERE id = ?', (now, oid))
                continue
            uri, data = ORDERS[what]
            parts.append('<Exec><CmdID>%d</CmdID><Item><Target><LocURI>%s</LocURI></Target>'
                         '<Meta><Format xmlns="syncml:metinf">chr</Format><Type xmlns="syncml:metinf">text/plain</Type></Meta>'
                         '<Data>%s</Data></Item></Exec>' % (ORDER_BASE + oid, uri, escape(data)))
            with db:
                db.execute('UPDATE win_orders SET sent = ? WHERE id = ?', (now, oid))
    else:
        whole = _kid(sync_body, 'Final') is not None
        for uri in inventory.windows_next(db, row, found, whole):
            parts.append(_get(len(parts) + 1, uri))
        if not whole:
            # it has more to say than fits in one message: go on
            parts.append('<Alert><CmdID>%d</CmdID><Data>1222</Data></Alert>' % (len(parts) + 1))
        if got:
            # it has said what it is: into the record it had before, if it had one
            mdm._settle(db, row['mdm'])
            try:
                mdm.check_all(tell=False)
            except Exception:
                pass
    return answer(parts)


# ------------------------------------------------------------------ the sign-in certificate

def _signin_parts(db, row, oid, now):
    """A new sign-in certificate for the PC, as commands: the one before taken out, then the new
    one put in together (all or nothing). The key is made here, packed with a one-time password,
    and kept nowhere: the PC stores it in its security chip when it has one, not to be exported."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    ca_key, ca = _ca()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = (row['name'] or row['device_id'])[:40]
    stamp = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'HestiaCP sign-in: %s' % name),
                                     x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, row['mdm'][:60])]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(stamp - datetime.timedelta(days=1)).not_valid_after(stamp + datetime.timedelta(days=SIGNIN_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    password = secrets.token_urlsafe(24)
    blob = pkcs12.serialize_key_and_certificates(b'HestiaCP sign-in', key, cert, None,
                                                 serialization.BestAvailableEncryption(password.encode()))
    del key
    der = cert.public_bytes(serialization.Encoding.DER)
    serial = '%X' % cert.serial_number
    with db:
        db.execute("UPDATE signin_certs SET state = 'replaced' WHERE device_id = ? AND state IN ('sent', 'installed')", (row['device_id'],))
        db.execute('INSERT INTO signin_certs (serial, fp, mdm, device_id, user, order_id, issued, expires) VALUES (?,?,?,?,?,?,?,?)',
                   (serial, hashlib.sha1(der).hexdigest(), row['mdm'], row['device_id'], row['user'], oid, now,
                    now + SIGNIN_DAYS * 86400))

    def add(n, leaf, fmt=None, data=None):
        meta = '<Meta><Format xmlns="syncml:metinf">%s</Format></Meta>' % fmt if fmt else ''
        return ('<Add><CmdID>%d</CmdID><Item><Target><LocURI>%s</LocURI></Target>%s%s</Item></Add>'
                % (n, SIGNIN_NODE + leaf, meta, '' if data is None else '<Data>%s</Data>' % escape(str(data))))
    # the numbers of these commands stay under ORDER_BASE: only the group's answer counts
    return ['<Delete><CmdID>900</CmdID><Item><Target><LocURI>%s</LocURI></Target></Item></Delete>' % SIGNIN_NODE,
            '<Atomic><CmdID>%d</CmdID>' % (ORDER_BASE + oid)
            + add(901, '', 'node')
            + add(902, '/KeyLocation', 'int', 1)
            + add(903, '/ContainerName', 'chr', 'HestiaCP sign-in')
            + add(904, '/PFXKeyExportable', 'bool', 'false')
            + add(905, '/PFXCertPasswordEncryptionType', 'int', 0)
            + add(906, '/PFXCertPassword', 'chr', password)
            + add(907, '/PFXCertBlob', 'chr', base64.b64encode(blob).decode())
            + '</Atomic>']


def signin_lookup(serial, fingerprint):
    """The device of a sign-in certificate a browser showed (nginx: its serial in hex, its SHA-1):
    {mdm, user, device_id}, or None when it is not one in use."""
    serial = (serial or '').upper().lstrip('0')
    fingerprint = (fingerprint or '').lower().replace(':', '')
    if not re.fullmatch(r'[0-9A-F]{1,64}', serial) or not re.fullmatch(r'[0-9a-f]{40}', fingerprint):
        return None
    r = connect().execute("SELECT mdm, user, device_id, fp, expires FROM signin_certs WHERE serial = ? AND state = 'installed'",
                          (serial,)).fetchone()
    if not r or not hmac.compare_digest(r[3], fingerprint) or r[4] < time.time():
        return None
    return {'mdm': r[0], 'user': r[1], 'device_id': r[2]}


def signin_cert(dev, actor=''):
    """A sign-in certificate to be put on the PC at its next call."""
    _order(dev, 'signin-cert', actor)


def signin_certs(mdm_id=None):
    q = 'SELECT serial, mdm, user, issued, expires, state, result FROM signin_certs'
    args = ()
    if mdm_id:
        q, args = q + ' WHERE mdm = ?', (mdm_id,)
    return [dict(zip(('SERIAL', 'MDM', 'USER', 'ISSUED', 'EXPIRES', 'STATE', 'RESULT'), r))
            for r in connect().execute(q + ' ORDER BY issued DESC', args)]


def signin_revoke(mdm_id):
    """No sign-in certificate of the device counts any more."""
    db = connect()
    with db:
        return db.execute("UPDATE signin_certs SET state = 'revoked' WHERE mdm = ? AND state IN ('sent', 'installed')", (mdm_id,)).rowcount


# ------------------------------------------------------------------ what the dashboard can do

def _order(dev, what, actor=''):
    db = connect()
    r = db.execute('SELECT device_id FROM win_devices WHERE mdm = ?', (dev['id'],)).fetchone()
    if not r:
        raise Fail(sec.E_NOTEXIST, 'this PC is not under Windows management any more')
    with db:
        if not db.execute('SELECT 1 FROM win_orders WHERE device_id = ? AND what = ? AND done = 0', (r[0], what)).fetchone():
            db.execute('INSERT INTO win_orders (device_id, what, created, actor) VALUES (?,?,?,?)', (r[0], what, int(time.time()), mdm._text(actor, 40)))


class Provider:
    """A PC is told at its next call: every few hours, when someone signs in on it, or when Sync
    is pressed on it under Settings, Accounts, Access work or school."""
    name = 'windows'

    def lock(self, dev):
        raise Fail(sec.E_INVALID, 'Windows has no lock from afar for a PC: mark it lost to take its access away, or erase it')

    def wipe(self, dev):
        _order(dev, 'wipe')

    def restart(self, dev):
        _order(dev, 'restart')

    def unmanage(self, dev):
        _order(dev, 'unenrol')

    def push_policy(self, *a):
        return None         # a PC reads the policy at its next call

    def rules(self, dev):
        return rules(dev)

    def sync(self, *a):
        return None


def serve(service, body, base, ip=''):
    if service == 'discovery':
        return discovery(body, base)
    if service == 'policy':
        return policy(body)
    if service == 'enroll':
        return enroll(body, base, ip)
    if service == 'manage':
        return manage(body, base, ip)
    raise Fail(sec.E_ARGS, 'discovery, policy, enroll or manage')
