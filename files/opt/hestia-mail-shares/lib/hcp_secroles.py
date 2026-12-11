"""HestiaCP kit: who may open the security dashboard besides administrators, and what they see.

Administrators see and do everything. A panel user sees the dashboard only when users are let in
(v-change-sys-security-dashboard-users yes), and then what their role allows: a role is a named
set of permissions, or "custom" with the permissions picked one by one. A user without a role of
their own has the default role.

The settings are kept in data/security-dashboard.users, which the panel (group hestiaweb) reads:
    USERS='yes'                 users let in at all
    DEFAULT='manager'           the role of a user without one of their own
    ROLE_alice='analyst'        alice's own role
    CAPS_alice='sites,...'      what that role allows alice (written here; the panel reads only CAPS_)
    DEFAULT_CAPS='sites,...'    what the default role allows
"""
import grp
import os
import re

import hcp_security as sec

FILE = os.path.join(sec.HESTIA, 'data', 'security-dashboard.users')

# the permissions, in the order the Access page shows them
CAPS = [
    ('sites', 'Their websites: what was aimed at them'),
    ('visitors', "Their websites' visitors, and their own sign-ins"),
    ('devices', 'Their own passkeys and registered computers'),
    ('patterns_own', 'Attack patterns against their websites'),
    ('bans_own', 'Block and unblock addresses from their own websites'),
    ('cloudflare_own', 'Their domains on Cloudflare, to look at'),
    ('sites_all', "Every website's attacks"),
    ('history', "The server's attack history: overview, over time, where from, the maps, address lookup, patterns"),
    ('bans_view', 'Bans, allowlist, blocklists and status, to look at'),
    ('cloudflare', 'Cloudflare, to look at'),
    ('ban', 'Ban and lift addresses (for the whole server)'),
    ('allow', 'Add to and take off the allowlist (for the whole server)'),
    ('visitors_all', 'Every visitor of the server and the panel, in full (their GPS and devices too)'),
    ('mdm', 'Their own devices: the list, and whether they keep to the device policy'),
    ('mdm_all', "Every account's devices, to look at"),
    ('mdm_manage', 'The device policy, and to mark devices lost, retire and allow them'),
]
CAP_KEYS = [k for k, _ in CAPS]

ROLES = [
    ('none', 'No access', []),
    ('owner', 'Website owner', ['sites', 'devices', 'cloudflare_own', 'mdm']),
    ('manager', 'Site manager', ['sites', 'visitors', 'devices', 'patterns_own', 'bans_own', 'cloudflare_own', 'mdm']),
    ('analyst', 'Security analyst', ['sites', 'visitors', 'devices', 'patterns_own', 'bans_own', 'cloudflare_own', 'sites_all', 'history', 'bans_view', 'cloudflare', 'mdm', 'mdm_all']),
    ('responder', 'Responder', ['sites', 'visitors', 'devices', 'patterns_own', 'bans_own', 'cloudflare_own', 'sites_all', 'history', 'bans_view', 'cloudflare', 'ban', 'mdm', 'mdm_all']),
    ('custom', 'Custom', None),
]
ROLE_KEYS = [k for k, _, _ in ROLES]
DEFAULT_ROLE = 'manager'
USER_RE = r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}'


def read():
    try:
        with open(FILE, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w[\w.-]*)='([^'\n]*)'$", f.read(), re.M))
    except OSError:
        return {}


def _caps(text):
    want = {c.strip() for c in (text or '').split(',')}
    return [k for k in CAP_KEYS if k in want]


def caps_of_role(role, custom=''):
    for k, _, caps in ROLES:
        if k == role:
            return list(caps) if caps is not None else _caps(custom)
    return []


def write(conf):
    """CONF (as read()), with every CAPS_ line made again from the roles."""
    default = conf.get('DEFAULT') if conf.get('DEFAULT') in ROLE_KEYS and conf.get('DEFAULT') != 'custom' else DEFAULT_ROLE
    out = {'USERS': 'yes' if conf.get('USERS') == 'yes' else 'no', 'DEFAULT': default,
           'DEFAULT_CAPS': ','.join(caps_of_role(default))}
    for k in sorted(conf):
        if k.startswith('ROLE_') and re.fullmatch(USER_RE, k[5:]) and conf[k] in ROLE_KEYS:
            user = k[5:]
            out[k] = conf[k]
            if conf[k] == 'custom':
                out['CUSTOM_' + user] = ','.join(_caps(conf.get('CUSTOM_' + user, '')))
            out['CAPS_' + user] = ','.join(caps_of_role(conf[k], conf.get('CUSTOM_' + user, '')))
    with open(FILE + '.new', 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o640)
        try:
            os.fchown(f.fileno(), 0, grp.getgrnam('hestiaweb').gr_gid)
        except (KeyError, OSError):
            pass
        f.write(''.join("%s='%s'\n" % (k, v) for k, v in out.items()))
    os.replace(FILE + '.new', FILE)
    return out


def refresh():
    """The CAPS lines made again when the roles changed (a new permission in a role). Returns
    whether the file was written."""
    if not os.path.exists(FILE):
        return False
    conf = read()
    keep = {k: v for k, v in conf.items() if not k.startswith('CAPS_') and k != 'DEFAULT_CAPS'}
    want = dict(conf)
    default = keep.get('DEFAULT') if keep.get('DEFAULT') in ROLE_KEYS and keep.get('DEFAULT') != 'custom' else DEFAULT_ROLE
    want['DEFAULT_CAPS'] = ','.join(caps_of_role(default))
    for k in keep:
        if k.startswith('ROLE_') and keep[k] in ROLE_KEYS:
            want['CAPS_' + k[5:]] = ','.join(caps_of_role(keep[k], keep.get('CUSTOM_' + k[5:], '')))
    if all(conf.get(k) == v for k, v in want.items() if k.startswith('CAPS_') or k == 'DEFAULT_CAPS'):
        return False
    write(keep)
    return True


def panel_users():
    users = os.path.join(sec.HESTIA, 'data', 'users')
    out = []
    for u in sorted(os.listdir(users), key=str.lower) if os.path.isdir(users) else []:
        try:
            text = open(os.path.join(users, u, 'user.conf'), encoding='utf-8').read()
        except OSError:
            continue
        role = re.search(r"^ROLE='([^']*)'", text, re.M)
        out.append((u, role.group(1) if role else 'user'))
    return out


def listing():
    conf = read()
    default = conf.get('DEFAULT') or DEFAULT_ROLE
    users = []
    for u, panel_role in panel_users():
        own = conf.get('ROLE_' + u, '')
        role = own or default
        users.append({'USER': u, 'PANEL_ROLE': panel_role, 'ROLE': own or 'default',
                      'CAPS': CAP_KEYS if panel_role == 'admin' else caps_of_role(role, conf.get('CUSTOM_' + u, '')),
                      'CUSTOM': _caps(conf.get('CUSTOM_' + u, ''))})
    return {'USERS_ON': 'yes' if conf.get('USERS') == 'yes' else 'no', 'DEFAULT': default,
            'CAPS': [{'KEY': k, 'LABEL': l} for k, l in CAPS],
            'ROLES': [{'KEY': k, 'NAME': n, 'CAPS': c if c is not None else []} for k, n, c in ROLES],
            'ACCOUNTS': users}


def set_users(state, default=''):
    conf = read()
    conf['USERS'] = state
    if default:
        if default not in ROLE_KEYS or default == 'custom':
            raise sec.Fail(sec.E_INVALID, 'the default role is one of: %s' % ', '.join(k for k in ROLE_KEYS if k != 'custom'))
        conf['DEFAULT'] = default
    return write(conf)


def set_role(user, role, custom=''):
    if not re.fullmatch(USER_RE, user or '') or not os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', user)):
        raise sec.Fail(sec.E_NOTEXIST, 'no such user: %s' % (user or '')[:64])
    conf = read()
    if role == 'default':
        conf.pop('ROLE_' + user, None)
        conf.pop('CUSTOM_' + user, None)
    elif role in ROLE_KEYS:
        conf['ROLE_' + user] = role
        if role == 'custom':
            bad = [c for c in (custom or '').split(',') if c.strip() and c.strip() not in CAP_KEYS]
            if bad:
                raise sec.Fail(sec.E_INVALID, 'unknown permission: %s (one of %s)' % (bad[0][:40], ', '.join(CAP_KEYS)))
            conf['CUSTOM_' + user] = ','.join(_caps(custom))
        else:
            conf.pop('CUSTOM_' + user, None)
    else:
        raise sec.Fail(sec.E_INVALID, 'the role is one of: default, %s' % ', '.join(ROLE_KEYS))
    for k in [k for k in conf if k.startswith('CAPS_')]:
        conf.pop(k)
    return write(conf)
