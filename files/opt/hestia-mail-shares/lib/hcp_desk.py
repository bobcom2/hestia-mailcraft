"""Remote desktop to the organization's own computers (v-change-mdm-desktop, v-check-mdm-desktop).

Windows PCs and Macs bring their own way of being controlled from afar: Remote Desktop, and Screen
Sharing. A small helper is added (device-check/hestia-desktop.ps1, hestia-desktop.pl): it keeps one
connection open to this server, from wherever the computer is, and when an administrator opens a session
it joins that session to the computer's own port for it (3389 or 5900, on the computer itself, never
another one). It takes no other order and runs no command it is sent.

Remote Desktop locks the PC's own screen. So that someone can be helped while they go on working, a PC's
screen can be shared as well: for that a second small program is on it (hestia-screen.cs), which runs
only during such a session, under a bar that says so to the person at the PC and lets them end it.

Who gets in: the administrator gives their dashboard password to open a session, then a user name and
password of the computer itself, which go to the computer and are kept nowhere. This file keeps the
helpers' records; the sessions themselves pass through the relay (hcp_mdm_remote).

Only computers of the organization's own are taken on. One that becomes personal, is retired or is let
go is told so at its next word, and its helper takes itself off."""
import hashlib
import hmac
import re
import secrets
import time

import hcp_inventory as inventory
import hcp_mdm as mdm
import hcp_security as sec

Fail = mdm.Fail
CODE_MINUTES = 15
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
MAX_BODY = 64 * 1024
ONLINE_SECONDS = 150
# what speaks on each kind of computer
SPEAKS = {'windows': 'rdp', 'macos': 'vnc'}
# why a computer that is connected can't be controlled (its helper says which)
WHY = ('off', 'edition', 'policy', 'silent')
# where the screen can be shared while someone uses it (a Mac's own Screen Sharing always does that)
SHARES = ('windows',)
SMOOTH = 4        # the version of a PC's helper from which films on its screen play evenly, on a phone too (2: many small
                  # pictures; 3: as films, but a phone that can't keep up falls further and further behind)


def connect():
    db = inventory.connect()
    db.execute('''CREATE TABLE IF NOT EXISTS desk_agents (device TEXT PRIMARY KEY, secret TEXT, created INTEGER, seen INTEGER DEFAULT 0,
                  link TEXT DEFAULT '', ip TEXT DEFAULT '', version TEXT DEFAULT '', ready TEXT DEFAULT '', why TEXT DEFAULT '', leaving TEXT DEFAULT '',
                  share TEXT DEFAULT '')''')
    if 'share' not in [r[1] for r in db.execute('PRAGMA table_info(desk_agents)')]:
        db.execute("ALTER TABLE desk_agents ADD COLUMN share TEXT DEFAULT ''")
    db.execute('CREATE TABLE IF NOT EXISTS desk_codes (code TEXT PRIMARY KEY, device TEXT, expires INTEGER, actor TEXT)')
    return db


def _hash(v):
    return hashlib.sha256(str(v or '').encode()).hexdigest()


def fits(dev):
    """Whether it can be controlled from here at all: a PC or Mac of the organization's own, in use."""
    return inventory.wanted(dev) and dev['platform'] in SPEAKS


# ------------------------------------------------------------------ setting it up

def new_code(user, did, actor=''):
    """A one-time code that sets the helper up on this one computer."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        if not fits(dev):
            raise Fail(sec.E_INVALID, 'only a Windows PC or a Mac that belongs to the organization can be controlled from here')
        code, now = ''.join(secrets.choice(ALPHABET) for _ in range(12)), int(time.time())
        with db:
            db.execute('DELETE FROM desk_codes WHERE expires < ? OR device = ?', (now, did))
            db.execute('INSERT INTO desk_codes (code, device, expires, actor) VALUES (?,?,?,?)',
                       (_hash(code), did, now + CODE_MINUTES * 60, mdm._text(actor, 40)))
        return {'CODE': code, 'MINUTES': CODE_MINUTES, 'KIND': dev['platform']}
    finally:
        db.close()


def _of_code(db, code):
    code = re.sub(r'[^A-Z0-9]', '', str(code or '').upper())
    r = db.execute('SELECT device, actor FROM desk_codes WHERE code = ? AND expires >= ?', (_hash(code), int(time.time()))).fetchone()
    rows = mdm._rows(db, 'WHERE id = ?', (r[0],)) if r else []
    if not rows or not fits(rows[0]):
        raise Fail(sec.E_FORBIDEN, 'the code is wrong, was used already or has expired: make a new one in the security dashboard')
    return rows[0], r[1], _hash(code)


def lookup(code, kind=''):
    db = connect()
    try:
        dev = _of_code(db, code)[0]
        if kind and dev['platform'] != kind:
            raise Fail(sec.E_INVALID, 'that code is for another kind of computer')
        return {'NAME': dev['name'] or 'this computer'}
    finally:
        db.close()


def setup(code, kind='', serial='', ip=''):
    """The helper's first call: the code gives the computer a secret of its own. SERIAL is what the
    computer says its serial number is; a code made for another one is refused."""
    db = connect()
    try:
        dev, actor, key = _of_code(db, code)
        if dev['platform'] != kind:
            raise Fail(sec.E_INVALID, 'that code is for another kind of computer')
        said, known = mdm._text(serial, 120), str(dev['serial'] or '').strip()
        if said and known and said.lower() != known.lower():
            raise Fail(sec.E_INVALID, 'this code was made for another computer (%s)' % (dev['name'] or 'no name'))
        secret, now = secrets.token_urlsafe(32), int(time.time())
        with db:
            # used once, also when two come at the same moment
            if db.execute('DELETE FROM desk_codes WHERE code = ?', (key,)).rowcount != 1:
                raise Fail(sec.E_FORBIDEN, 'the code was used already')
            db.execute('INSERT OR REPLACE INTO desk_agents (device, secret, created, ip) VALUES (?,?,?,?)', (dev['id'], _hash(secret), now, mdm._text(ip, 64)))
            mdm._event(db, dev['user'], dev, 'changed', 'remote desktop set up on it', actor)
        return {'ID': dev['id'], 'SECRET': secret, 'NAME': dev['name'] or ''}
    finally:
        db.close()


def remove(user, did, actor=''):
    """Lets the computer go: its helper takes itself off at its next word, within a minute if it is on."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        with db:
            if not db.execute("UPDATE desk_agents SET leaving = 'yes' WHERE device = ?", (did,)).rowcount:
                raise Fail(sec.E_NOTEXIST, 'remote desktop is not set up on it')
            mdm._event(db, dev['user'], dev, 'changed', 'remote desktop is being taken off it', actor)
        return 'it takes itself off at its next word'
    finally:
        db.close()


# ------------------------------------------------------------------ what the relay asks

def _stays(db, did):
    """The computer's record while it may be controlled, or None: then its helper is to go."""
    r = db.execute('SELECT leaving FROM desk_agents WHERE device = ?', (did,)).fetchone()
    rows = mdm._rows(db, 'WHERE id = ?', (did,)) if r and not r[0] else []
    return rows[0] if rows and fits(rows[0]) else None


def hello(did, secret, version='', ready='', why='', ip='', share=''):
    """A helper that connects: its computer {ID, USER, NAME, SPEAKS}, or {GONE} when it is to take itself
    off. A wrong secret is a Fail: nothing is told to whoever it is."""
    db = connect()
    try:
        r = db.execute('SELECT secret FROM desk_agents WHERE device = ?', (did,)).fetchone() if re.fullmatch(r'[0-9a-f]{16}', str(did or '')) else None
        if not r or not hmac.compare_digest(r[0], _hash(secret)):
            raise Fail(sec.E_FORBIDEN, 'remote desktop is not set up on this computer (or was taken off): set it up again')
        dev = _stays(db, did)
        with db:
            if not dev:
                # told once: from here on it is unknown
                db.execute('DELETE FROM desk_agents WHERE device = ?', (did,))
                return {'GONE': 'yes'}
            db.execute('UPDATE desk_agents SET version = ?, ip = ? WHERE device = ?', (mdm._text(version, 20), mdm._text(ip, 64), did))
            _said(db, did, ready, why, share)
        return {'ID': did, 'USER': dev['user'], 'NAME': dev['name'] or '', 'SPEAKS': SPEAKS[dev['platform']]}
    finally:
        db.close()


def _said(db, did, ready, why, share=''):
    db.execute("UPDATE desk_agents SET link = 'yes', seen = ?, ready = ?, why = ?, share = ? WHERE device = ?",
               (int(time.time()), 'yes' if ready == 'yes' else 'no', why if why in WHY and ready != 'yes' else '',
                share if share in ('yes', 'no') else '', did))


def here(did, ready='', why='', share=''):
    """A connected helper's word that it is still there. False when it is to take itself off."""
    db = connect()
    try:
        with db:
            if not _stays(db, did):
                db.execute('DELETE FROM desk_agents WHERE device = ?', (did,))
                return False
            _said(db, did, ready, why, share)
        return True
    finally:
        db.close()


def allowed(did):
    """Whether a session with it may go on."""
    db = connect()
    try:
        return bool(_stays(db, did))
    finally:
        db.close()


def left(did=''):
    """The helper's connection ended (all of them, when the relay starts)."""
    db = connect()
    try:
        with db:
            db.execute("UPDATE desk_agents SET link = ''" + (' WHERE device = ?' if did else ''), (did,) if did else ())
    finally:
        db.close()


# ------------------------------------------------------------------ what the dashboard shows

def state(dev, on=True):
    """One computer: {ALLOWED, ON, SETUP, ONLINE, READY, WHY, SEEN, SINCE, LEAVING, SPEAKS}, and for a PC
    SHARE: whether its screen can be shared (yes, no, or old: its helper is from before that).
    NEWER: yes when it can, but films on it stutter or lag until it is set up again."""
    if not fits(dev):
        return {}
    db = connect()
    try:
        r = db.execute('SELECT created, seen, link, ready, why, leaving, share, version FROM desk_agents WHERE device = ?', (dev['id'],)).fetchone()
    finally:
        db.close()
    out = {'ALLOWED': 'yes', 'ON': 'yes' if on else 'no', 'SPEAKS': SPEAKS[dev['platform']], 'SETUP': 'yes' if r else 'no'}
    if r:
        out.update({'SINCE': r[0], 'SEEN': r[1], 'ONLINE': 'yes' if r[2] and time.time() - r[1] < ONLINE_SECONDS else 'no',
                    'READY': 'yes' if r[3] == 'yes' else 'no', 'WHY': r[4], 'LEAVING': r[5]})
        if dev['platform'] in SHARES:
            out['SHARE'] = r[6] or ('old' if r[7] else 'no')
            number = re.match(r'[0-9]{1,6}', r[7] or '')
            if r[6] == 'yes' and int(number.group() if number else 0) < SMOOTH:
                out['NEWER'] = 'yes'
    return out


SAYS = {'off': {'rdp': 'Remote Desktop is turned off on it', 'vnc': 'Screen Sharing is turned off on it'},
        'edition': {'rdp': 'its edition of Windows (Home) has no Remote Desktop to connect to'},
        'policy': {'rdp': 'a policy on it keeps Remote Desktop off'},
        'silent': {'rdp': 'Remote Desktop is on, but does not answer on it', 'vnc': 'Screen Sharing does not answer on it'}}


def may_open(dev, on=True, share=False):
    """Fails, in words for the administrator, when no session can be opened with it now: one of its own, or
    with SHARE one that shares the screen."""
    s = state(dev, on)
    if not s:
        raise Fail(sec.E_FORBIDEN, 'only a Windows PC or a Mac that belongs to the organization can be controlled from here')
    if s['ON'] != 'yes':
        raise Fail(sec.E_INVALID, 'remote access is off on this server (v-change-sys-mdm-remote on)')
    if s['SETUP'] != 'yes' or s.get('LEAVING'):
        raise Fail(sec.E_INVALID, 'remote desktop is not set up on it yet')
    if s['ONLINE'] != 'yes':
        raise Fail(sec.E_INVALID, 'it is not connected right now: it may be off, asleep or without a network')
    if share:
        if s.get('SHARE') != 'yes':
            raise Fail(sec.E_INVALID, 'its screen can not be shared yet: set it up again first' if s.get('SHARE') else 'only the screen of a Windows PC is shared this way')
    elif s['READY'] != 'yes':
        raise Fail(sec.E_INVALID, SAYS.get(s['WHY'], {}).get(s['SPEAKS']) or 'it can not be controlled right now')
    return s
