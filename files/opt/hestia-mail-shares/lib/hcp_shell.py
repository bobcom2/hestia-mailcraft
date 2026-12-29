"""HestiaCP kit: a command shell on a Windows PC of the organization, from the security dashboard
(v-add-mdm-remote-session ... shell, v-list-mdm-shell).

The shell is a module of the PC's agent (hcp_pcagent, off until it is switched on for a PC). Its
program on the PC (device-check/hestia-shell.cs) keeps one connection open to the relay
(hcp_mdm_remote). An administrator opens a session from the device page with their password; the
PC then asks for a user name and password of its own, has Windows check them, and only then starts
Windows PowerShell as that person. The server alone can run nothing on a PC.

Every session is kept here:
- its record (who opened it, from where, who it was signed in as on the PC, when it ended and why);
- its transcript, everything that was typed and everything the PC answered, in
  /var/lib/hestia-shell (root only). When the session ends the transcript's SHA-256 is written to
  the security event log, which the paper trail (hcp_trail) seals day by day: a transcript changed
  afterwards no longer fits its event;
- an email to the server's owner as it begins, and a bar on the PC's screen for as long as it lasts.
Passwords pass through the relay to the PC and are written nowhere.
"""
import hashlib
import os
import re
import time

import hcp_security as sec
import hcp_mdm as mdm
import hcp_pcagent as agent
from hcp_mdm import Fail

STATE = '/var/lib/hestia-shell'
ONLINE_SECONDS = 150
MAX_TRANSCRIPT = 8 * 1024 * 1024      # a session ends when it has said this much
SHOWN = 2 * 1024 * 1024               # how much of a transcript the dashboard shows
KEEP_DAYS = 400                       # as long as the event log keeps its events
NAME = 'shell'


def connect():
    db = agent.connect()
    db.execute('''CREATE TABLE IF NOT EXISTS shell_pcs (device TEXT PRIMARY KEY, link TEXT DEFAULT '', seen INTEGER DEFAULT 0,
                  version TEXT DEFAULT '', ip TEXT DEFAULT '')''')
    db.execute('''CREATE TABLE IF NOT EXISTS shell_sessions (id INTEGER PRIMARY KEY, device TEXT, user TEXT, name TEXT DEFAULT '',
                  actor TEXT DEFAULT '', ip TEXT DEFAULT '', started INTEGER, ended INTEGER DEFAULT 0, signed TEXT DEFAULT '',
                  admin TEXT DEFAULT '', notice TEXT DEFAULT '', why TEXT DEFAULT '', commands INTEGER DEFAULT 0,
                  bytes INTEGER DEFAULT 0, sha256 TEXT DEFAULT '')''')
    return db


def _file(sid):
    return os.path.join(STATE, '%d.log' % int(sid))


# ------------------------------------------------------------------ the PC's program

def hello(did, secret, version='', ip=''):
    """The PC's program connects: {ID}, or Fail when the shell is not switched on for it."""
    db = connect()
    try:
        dev = agent._module_caller(db, did, secret, NAME)
        if not dev:
            return {'GONE': 'yes'}
        with db:
            db.execute('INSERT OR REPLACE INTO shell_pcs (device, link, seen, version, ip) VALUES (?,?,?,?,?)',
                       (did, 'yes', int(time.time()), mdm._text(version, 10), mdm._text(ip, 60)))
        return {'ID': did}
    finally:
        db.close()


def _stays(db, did):
    """Whether the PC may still have a shell: it is the organization's, has the agent, and the module is on."""
    r = db.execute('SELECT leaving FROM agent_pcs WHERE device = ?', (did,)).fetchone()
    rows = mdm._rows(db, 'WHERE id = ?', (did,))
    return bool(r and not r[0] and rows and agent.fits(rows[0]) and agent._wanted(db, did)[NAME])


def here(did):
    """It is still there. False when the shell was switched off for it meanwhile."""
    db = connect()
    try:
        if not _stays(db, did):
            return False
        with db:
            db.execute("UPDATE shell_pcs SET seen = ?, link = 'yes' WHERE device = ?", (int(time.time()), did))
        return True
    finally:
        db.close()


def allowed(did):
    db = connect()
    try:
        return _stays(db, did)
    finally:
        db.close()


def left(did=''):
    """The program's connection ended (all of them, when the relay starts)."""
    db = connect()
    try:
        with db:
            db.execute("UPDATE shell_pcs SET link = ''" + (' WHERE device = ?' if did else ''), (did,) if did else ())
    finally:
        db.close()


# ------------------------------------------------------------------ what the dashboard asks

def _state(db, dev, on):
    did = dev['id']
    has = agent.fits(dev) and db.execute("SELECT 1 FROM agent_pcs WHERE device = ? AND leaving = ''", (did,)).fetchone() is not None
    wanted = has and agent._wanted(db, did)[NAME]
    r = db.execute('SELECT link, seen, version FROM shell_pcs WHERE device = ?', (did,)).fetchone()
    online = bool(wanted and r and r[0] == 'yes' and time.time() - int(r[1] or 0) < ONLINE_SECONDS)
    return {'FITS': 'yes' if agent.fits(dev) else 'no', 'ON': 'yes' if on else 'no', 'AGENT': 'yes' if has else 'no',
            'WANTED': 'yes' if wanted else 'no', 'ONLINE': 'yes' if online else 'no', 'SEEN': int(r[1] or 0) if r else 0,
            'VERSION': r[2] if r else ''}


def state(user, did, on=True):
    """How the shell stands for one PC, with its sessions (newest first)."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        out = _state(db, dev, on)
        out['SESSIONS'] = _sessions(db, did)
        return out
    finally:
        db.close()


def may_open(dev, on=True):
    db = connect()
    try:
        s = _state(db, dev, on)
    finally:
        db.close()
    if s['FITS'] != 'yes':
        raise Fail(sec.E_FORBIDEN, 'only a Windows PC that belongs to the organization can have a command shell')
    if s['ON'] != 'yes':
        raise Fail(sec.E_INVALID, 'remote access is off on this server (v-change-sys-mdm-remote on)')
    if s['AGENT'] != 'yes':
        raise Fail(sec.E_INVALID, 'the agent is not set up on this PC')
    if s['WANTED'] != 'yes':
        raise Fail(sec.E_INVALID, 'the command shell is not switched on for this PC (Devices, the PC, Agent)')
    if s['ONLINE'] != 'yes':
        raise Fail(sec.E_INVALID, 'the PC is not connected right now: it may be off, asleep or without a network'
                   if s['SEEN'] else 'the PC has not set its command shell up yet: its agent does that at its next call, within half an hour')
    return s


def _row(r):
    keys = ('ID', 'DEVICE', 'USER', 'NAME', 'ACTOR', 'IP', 'STARTED', 'ENDED', 'SIGNED', 'ADMIN', 'NOTICE', 'WHY', 'COMMANDS', 'BYTES', 'SHA256')
    return dict(zip(keys, r))


COLUMNS = 'id, device, user, name, actor, ip, started, ended, signed, admin, notice, why, commands, bytes, sha256'


def _sessions(db, did='', limit=50):
    rows = db.execute('SELECT %s FROM shell_sessions %s ORDER BY id DESC LIMIT ?' % (COLUMNS, 'WHERE device = ?' if did else ''),
                      ((did, limit) if did else (limit,))).fetchall()
    return [_row(r) for r in rows]


def sessions(user='', did='', limit=200):
    """Sessions of one PC, of one account's PCs, or of all (newest first)."""
    db = connect()
    try:
        if did:
            mdm._one(db, mdm._user(user), did)
            return _sessions(db, did, limit)
        rows = _sessions(db, '', limit)
        return [r for r in rows if not user or r['USER'] == user]
    finally:
        db.close()


def transcript(user, sid):
    """One session with what was typed and answered: {SESSION, TEXT, CUT, INTACT}. INTACT: the
    transcript still has the SHA-256 that was written to the event log when the session ended."""
    db = connect()
    try:
        r = db.execute('SELECT %s FROM shell_sessions WHERE id = ?' % COLUMNS, (int(sid) if str(sid).isdigit() else -1,)).fetchone()
        if not r:
            raise Fail(sec.E_NOTEXIST, 'no such session')
        s = _row(r)
        mdm._one(db, mdm._user(user), s['DEVICE'])
    finally:
        db.close()
    try:
        with open(_file(s['ID']), 'rb') as f:
            data = f.read()
    except OSError:
        return {'SESSION': s, 'TEXT': '', 'CUT': 'no', 'INTACT': 'gone'}
    intact = 'open' if not s['ENDED'] else 'yes' if hashlib.sha256(data).hexdigest() == s['SHA256'] else 'no'
    return {'SESSION': s, 'TEXT': data[:SHOWN].decode('utf-8', 'replace'), 'CUT': 'yes' if len(data) > SHOWN else 'no', 'INTACT': intact}


# ------------------------------------------------------------------ a session, as the relay keeps it

def _event(kind, user, actor, ip, detail, key):
    """Into the security event log, which the paper trail seals."""
    try:
        import hcp_events as ev
        edb = ev.connect()
        try:
            with edb:
                ev.add(edb, int(time.time()), 'kit', kind, account=user, actor=actor or 'an administrator', ip=ip, detail=detail, key=key, merge=False)
        finally:
            edb.close()
    except Exception:
        pass


def _tell(pc, actor, ip, signed, admin, notice):
    """Emails the server's owner that a shell was opened. (Replaced in tests.)"""
    import socket
    import subprocess
    import hcp_vault as vault
    import hcp_mailtheme as mt
    who = actor or 'An administrator'
    subject = 'Command shell opened on %s' % pc
    rights = 'an administrator of the PC' if admin == 'yes' else 'a standard user of the PC'
    seen = 'A bar on its screen says so and lets the person there end it.' if notice == 'yes' else 'Nobody is signed in at the PC, so nobody there sees a notice.'
    text = '%s opened a command shell on %s, signed in on it as %s (%s).\nFrom: %s\n%s\n\nEverything typed and answered is kept with the session: security dashboard, Devices, the PC, Command shell.\nIf this was not you, change your panel password and that PC account\'s password now.' % (
        who, pc, signed, rights, ip or 'unknown', seen)
    blocks = [mt.text('%s opened a command shell on %s.' % (who, pc)),
              mt.facts([('Who', who), ('From', ip or 'unknown'), ('Computer', pc), ('Signed in as', '%s (%s)' % (signed, rights))]),
              mt.text(seen),
              mt.text('Everything typed and answered is kept with the session: security dashboard, Devices, the PC, Command shell. '
                      "If this was not you, change your panel password and that PC account's password now.", muted=True)]
    sender, to = 'noreply@' + socket.gethostname(), vault.owner_email()
    msg = mt.mime(sender, to, subject, text, mt.page('Command shell opened', blocks), sender_name='Security').as_bytes()
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender, to], input=msg, timeout=60, check=False)


def begin(did, actor, ip, signed, admin, notice):
    """A session whose sign-in on the PC Windows took: its number. The record, the device's
    history, the event log and the owner's email."""
    signed, now = mdm._text(signed, 80) or 'someone', int(time.time())
    admin, notice = ('yes' if admin == 'yes' else 'no'), ('yes' if notice == 'yes' else 'no')
    db = connect()
    try:
        rows = mdm._rows(db, 'WHERE id = ?', (did,))
        if not rows:
            raise Fail(sec.E_NOTEXIST, 'no such device')
        dev = rows[0]
        with db:
            sid = db.execute('INSERT INTO shell_sessions (device, user, name, actor, ip, started, signed, admin, notice) VALUES (?,?,?,?,?,?,?,?,?)',
                             (did, dev['user'], dev['name'] or '', mdm._text(actor, 40), mdm._text(ip, 60), now, signed, admin, notice)).lastrowid
            mdm._event(db, dev['user'], dev, 'remote', 'command shell opened by %s, signed in on it as %s%s' % (
                actor or 'an administrator', signed, ' (administrator)' if admin == 'yes' else ''), actor)
            db.execute('DELETE FROM shell_sessions WHERE started < ? AND ended > 0', (now - KEEP_DAYS * 86400,))
    finally:
        db.close()
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    fd = os.open(_file(sid), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, ('# Command shell session %d on %s\n# opened by %s from %s at %s\n# signed in on the PC as %s%s; notice on its screen: %s\n\n' % (
        sid, dev['name'] or did, actor or 'an administrator', ip or 'unknown', time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now)),
        signed, ' (administrator)' if admin == 'yes' else '', 'yes' if notice == 'yes' else 'nobody was signed in')).encode())
    os.close(fd)
    pc = dev['name'] or 'a PC'
    _event('shell-open', dev['user'], actor, ip, 'Command shell opened on %s, signed in on it as %s%s (session %d)' % (
        pc, signed, ', an administrator' if admin == 'yes' else '', sid), 'shell-open-%d-%d' % (sid, now))
    try:
        _tell(pc, actor, ip, signed, admin, notice)
    except Exception:
        pass
    return sid


class Transcript:
    """What is typed and answered, written as it happens."""
    def __init__(self, sid):
        self.sid, self.size, self.commands = sid, 0, 0
        self.f = open(_file(sid), 'ab')
        self.size = self.f.tell()

    def _put(self, data):
        self.f.write(data)
        self.f.flush()
        self.size += len(data)

    def typed(self, text, at=''):
        self.commands += 1
        self._put(('\n[%s] PS %s> %s\n' % (time.strftime('%H:%M:%S'), at, text)).encode('utf-8', 'replace'))

    def answered(self, text):
        self._put(text.encode('utf-8', 'replace'))

    def note(self, text):
        self._put(('\n[%s] # %s\n' % (time.strftime('%H:%M:%S'), text)).encode('utf-8', 'replace'))

    def full(self):
        return self.size >= MAX_TRANSCRIPT

    def close(self):
        try:
            self.f.close()
        except OSError:
            pass


def end(sid, why, commands=0):
    """The session is over: its transcript's SHA-256 goes to the record and to the event log."""
    now = int(time.time())
    try:
        with open(_file(sid), 'rb') as f:
            data = f.read()
    except OSError:
        data = b''
    sha = hashlib.sha256(data).hexdigest()
    db = connect()
    try:
        r = db.execute('SELECT device, user, name, actor, ip, started FROM shell_sessions WHERE id = ? AND ended = 0', (sid,)).fetchone()
        if not r:
            return
        with db:
            db.execute('UPDATE shell_sessions SET ended = ?, why = ?, commands = ?, bytes = ?, sha256 = ? WHERE id = ?',
                       (now, mdm._text(why, 120), int(commands), len(data), sha, sid))
            rows = mdm._rows(db, 'WHERE id = ?', (r[0],))
            if rows:
                mdm._event(db, rows[0]['user'], rows[0], 'remote', 'command shell %s after %d min, %d command%s' % (
                    'closed' if why == 'closed' else 'stopped: ' + why, max(1, round((now - r[5]) / 60)), commands, '' if commands == 1 else 's'), r[3])
    finally:
        db.close()
    _event('shell-end', r[1], r[3], r[4], 'Command shell on %s ended (session %d): %d command%s, transcript %d bytes, SHA-256 %s' % (
        r[2] or 'a PC', sid, commands, '' if commands == 1 else 's', len(data), sha), 'shell-end-%d-%d' % (sid, r[5]))


def unfinished():
    """Sessions the relay was stopped in the middle of are closed when it starts."""
    db = connect()
    try:
        ids = [r[0] for r in db.execute('SELECT id FROM shell_sessions WHERE ended = 0')]
    finally:
        db.close()
    for sid in ids:
        end(sid, 'the relay was restarted')


def clean(text):
    """What a PC said, as it is kept and shown: no control characters but line ends and tabs."""
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', '', str(text or '').replace('\r\n', '\n'))
