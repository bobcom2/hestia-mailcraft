"""HestiaCP kit: remote control of an organization's phones through the Hestia app, and of its PCs
and Macs through their own Remote Desktop or Screen Sharing (v-change-sys-mdm-remote,
v-add-mdm-remote-session).

The relay is a small websocket service on 127.0.0.1:8796; the panel's nginx hands it
/mdm/remote/ (what an enrollment looks like as it happens goes the same way: /mdm/remote/enroll,
read only, with the ticket its code came with). A phone whose accessibility service "Hestia remote access" is on keeps one
connection open to /mdm/remote/phone, proven by the secret it was given when it enrolled. An
administrator opens a session from the device page: the panel asks for their password and makes
a one-time token good for two minutes; their browser opens /mdm/remote/view with it. The relay
tells the phone to start, passes its screen (H.264 video, or pictures when video can't be had)
to the browser and the browser's taps, swipes and keys to the phone.

Only phones enrolled as the organization's own (own or cope) are reachable: a personal phone is
refused whatever the app says. Every session is written to the device's history, and the phone
shows a red frame and a notification for as long as it lasts.

Computers (hcp_desk) go through here the same way, over four more addresses:
- /mdm/remote/computer: the helper on the computer keeps this one open, proven by its secret. All it is
  ever told is "open a way to your own Remote Desktop (or Screen Sharing) port", with a one-time word.
- /mdm/remote/pipe: that way, opened by the helper with the word. Bytes, both ways.
- /mdm/remote/desk: the administrator's page, with its one-time token. It asks for the way and is told
  how things stand; the session lasts as long as this one is open.
- /mdm/remote/screen: the screen itself, from the page's Remote Desktop or VNC client, with a one-time
  key. The computer asks for a user name and password of its own; they pass here and are kept nowhere.

A command shell on a Windows PC (hcp_shell, a module of the PC's agent) goes through here too:
- /mdm/remote/shell-pc: the shell's program on the PC keeps this one open, proven by the agent's secret
  while the module is switched on for that PC. All it is ever told is "a session is asked for", with a
  one-time word; it opens its way with that word over /mdm/remote/pipe, as above.
- /mdm/remote/shell: the administrator's page, with its one-time token. The user name and password of
  the PC typed there pass to the PC, which has Windows check them, and are kept nowhere. Only after
  that does the PC run what is typed; every line typed and everything answered is written to the
  session's transcript as it passes."""
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import struct
import sys
import time

import hcp_mdm as mdm
import hcp_mdm_app as app
import hcp_desk as desk
import hcp_desk_rdp as rdp
import hcp_shell as shell
import hcp_security as sec
from hcp_mdm import Fail

PORT = 8796
CONF = os.path.join(mdm.HESTIA, 'conf', 'mdm-remote.conf')
TOKEN_SECONDS = 120
SESSION_SECONDS = 3600
IDLE_SECONDS = 900
ONLINE_SECONDS = 150
OWNERSHIPS = ('own', 'cope')
GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
MAX_PHONE = 4 * 1024 * 1024
MAX_VIEW = 8 * 1024
MAX_SCREEN = 4 * 1024 * 1024
MAX_SHELL = 64 * 1024
MAX_TYPED = 6000        # one command, in characters
WAY_SECONDS = 25        # how long a computer may take to open the way, and a page to use it
DESK_TRIES = 6          # sign-ins in one session: fewer than what locks an account
KEYS = ('back', 'home', 'recents', 'notifications', 'lock', 'backspace', 'enter')


def on():
    try:
        with open(CONF) as f:
            return "ON='yes'" in f.read()
    except OSError:
        return False


def connect():
    db = app.connect()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS remote_sessions (
            token TEXT PRIMARY KEY, device TEXT, user TEXT, actor TEXT, created INTEGER, expires INTEGER,
            used INTEGER DEFAULT 0, mode TEXT DEFAULT '');
    ''')
    if 'mode' not in [r[1] for r in db.execute('PRAGMA table_info(remote_sessions)')]:
        db.execute("ALTER TABLE remote_sessions ADD COLUMN mode TEXT DEFAULT ''")
    return db


def state(dev):
    """Whether a device can be reached: {ALLOWED, ON, READY, ONLINE, SEEN}, and more for a computer."""
    if dev['kind'] == 'computer':
        return desk.state(dev, on())
    db = connect()
    try:
        r = db.execute('SELECT remote_ready, remote_seen FROM app_devices WHERE device_id = ?', (dev['id'],)).fetchone()
    finally:
        db.close()   # the service lives long: a connection left open stays open (see _take)
    seen = int(r[1] or 0) if r else 0
    return {'ALLOWED': 'yes' if dev['ownership'] in OWNERSHIPS else 'no', 'ON': 'yes' if on() else 'no',
            'READY': 'yes' if r and r[0] == 'yes' else 'no', 'ONLINE': 'yes' if time.time() - seen < ONLINE_SECONDS else 'no',
            'SEEN': seen}


def new_session(user, did, actor='', mode=''):
    """A one-time token for the browser of ACTOR to open a session with a phone or a computer. MODE share: the
    screen of a Windows PC, together with whoever is using it. MODE shell: a command shell on a Windows PC."""
    if mode not in ('', 'share', 'shell'):
        raise Fail(sec.E_ARGS, 'share, shell, or nothing')
    db = connect()
    try:
        return _new_session(db, user, did, actor, mode)
    finally:
        db.close()


def _new_session(db, user, did, actor, mode):
    dev = mdm._one(db, mdm._user(user), did)
    if mode == 'shell':
        shell.may_open(dev, on())
        return dict(_token(db, user, did, actor, mode), NAME=dev['name'] or 'Computer', MODE=mode)
    if dev['kind'] == 'computer':
        speaks = desk.may_open(dev, on(), mode == 'share')['SPEAKS']
        return dict(_token(db, user, did, actor, mode), NAME=dev['name'] or 'Computer', SPEAKS='vnc' if mode else speaks, MODE=mode)
    if mode:
        raise Fail(sec.E_INVALID, 'only the screen of a Windows PC is shared this way')
    if not on():
        raise Fail(sec.E_INVALID, 'remote access is off on this server (v-change-sys-mdm-remote on)')
    if dev['provider'] != 'app' or dev['state'] != 'active':
        raise Fail(sec.E_INVALID, 'only an active phone that reports through the Hestia app can be reached')
    if dev['ownership'] not in OWNERSHIPS:
        raise Fail(sec.E_FORBIDEN, "a personal phone can't be reached from afar")
    s = state(dev)
    if s['READY'] != 'yes':
        raise Fail(sec.E_INVALID, 'remote access is not turned on on the phone: in the Hestia app, under Remote access')
    if s['ONLINE'] != 'yes':
        raise Fail(sec.E_INVALID, 'the phone is not connected right now: it may be off, or without a network')
    return dict(_token(db, user, did, actor), NAME=dev['name'])


def _token(db, user, did, actor, mode=''):
    token = secrets.token_urlsafe(24)
    now = int(time.time())
    with db:
        db.execute('DELETE FROM remote_sessions WHERE expires < ?', (now - 86400,))
        db.execute('INSERT INTO remote_sessions (token, device, user, actor, created, expires, mode) VALUES (?,?,?,?,?,?,?)',
                   (hashlib.sha256(token.encode()).hexdigest(), did, user, mdm._text(actor, 40), now, now + TOKEN_SECONDS, mode))
    return {'TOKEN': token, 'EXPIRES': now + TOKEN_SECONDS, 'ID': did, 'USER': user}


def _take(token):
    """The session a token opens, once: {device, user, actor, mode} or None."""
    # Closed by hand, here and in every function the service calls: Python frees a dropped
    # sqlite3 connection only when its garbage collector next runs, which in a quiet service
    # can be days away, and each one holds memory and two open files until then.
    db = connect()
    try:
        h = hashlib.sha256(str(token or '').encode()).hexdigest()
        with db:
            c = db.execute('UPDATE remote_sessions SET used = 1 WHERE token = ? AND used = 0 AND expires > ?', (h, int(time.time())))
            if c.rowcount != 1:
                return None
        r = db.execute('SELECT device, user, actor, mode FROM remote_sessions WHERE token = ?', (h,)).fetchone()
        return {'device': r[0], 'user': r[1], 'actor': r[2], 'mode': r[3]} if r else None
    finally:
        db.close()


def _event(did, text, actor=''):
    try:
        db = mdm.connect()
        try:
            rows = mdm._rows(db, 'WHERE id = ?', (did,))
            if rows:
                with db:
                    mdm._event(db, rows[0]['user'], rows[0], 'remote', text, actor)
        finally:
            db.close()
    except Exception:
        pass


def _seen(did, ready=None):
    try:
        db = connect()
        try:
            with db:
                if ready is None:
                    db.execute('UPDATE app_devices SET remote_seen = ? WHERE device_id = ?', (int(time.time()), did))
                else:
                    db.execute('UPDATE app_devices SET remote_seen = ?, remote_ready = ? WHERE device_id = ?',
                               (int(time.time()), 'yes' if ready else 'no', did))
        finally:
            db.close()
    except Exception:
        pass


# ------------------------------------------------------------------ the websocket, as far as needed

class Closed(Exception):
    pass


class Socket:
    def __init__(self, reader, writer, limit):
        self.r, self.w, self.limit = reader, writer, limit
        self.lock = asyncio.Lock()
        self.closed = False

    async def recv(self):
        """The next text (str) or binary (bytes) message; pings answered on the way."""
        parts, kind = [], None
        while True:
            head = await self.r.readexactly(2)
            fin, op = head[0] & 0x80, head[0] & 0x0f
            masked, n = head[1] & 0x80, head[1] & 0x7f
            if n == 126:
                n = struct.unpack('>H', await self.r.readexactly(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', await self.r.readexactly(8))[0]
            if not masked:
                raise Closed('client frames must be masked')
            if n > self.limit or sum(map(len, parts)) + n > self.limit:
                raise Closed('too large')
            mask = await self.r.readexactly(4)
            data = await self.r.readexactly(n)
            if n:
                # one big XOR instead of a loop over every byte: video comes in fast
                data = (int.from_bytes(data, 'big') ^ int.from_bytes((mask * (n // 4 + 1))[:n], 'big')).to_bytes(n, 'big')
            if op == 0x8:
                raise Closed('closed')
            if op == 0x9:
                await self._send(0xA, data)
                if getattr(self, 'on_ping', None):
                    self.on_ping()
                continue
            if op == 0xA:
                continue
            if op in (0x1, 0x2):
                kind, parts = op, [data]
            elif op == 0x0 and kind:
                parts.append(data)
            else:
                raise Closed('bad frame')
            if fin:
                msg = b''.join(parts)
                return msg.decode('utf-8') if kind == 0x1 else msg

    async def _send(self, op, data):
        if self.closed:
            raise Closed('closed')
        n = len(data)
        head = bytes([0x80 | op]) + (bytes([n]) if n < 126 else b'\x7e' + struct.pack('>H', n) if n < 65536 else b'\x7f' + struct.pack('>Q', n))
        async with self.lock:
            self.w.write(head + data)
            await self.w.drain()

    async def text(self, obj):
        await self._send(0x1, json.dumps(obj).encode())

    async def binary(self, data):
        await self._send(0x2, data)

    async def ping(self):
        await self._send(0x9, b'')

    async def close(self):
        if not self.closed:
            try:
                await self._send(0x8, b'\x03\xe8')
            except Exception:
                pass
            self.closed = True
        try:
            self.w.close()
        except Exception:
            pass


async def _handshake(reader, writer):
    raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
    if len(raw) > 8192:
        raise Closed('too long')
    lines = raw.decode('latin-1').split('\r\n')
    method, path = (lines[0].split(' ') + ['', ''])[:2]
    head = {}
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            head[k.strip().lower()] = v.strip()
    key = head.get('sec-websocket-key', '')
    if method != 'GET' or head.get('upgrade', '').lower() != 'websocket' or not re.fullmatch(r'[A-Za-z0-9+/=]{16,40}', key):
        writer.write(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n')
        await writer.drain()
        raise Closed('not a websocket')
    accept = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
    writer.write(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  'Sec-WebSocket-Accept: %s\r\n\r\n' % accept).encode())
    await writer.drain()
    return path.split('?')[0], head


# ------------------------------------------------------------------ the relay

class Phone:
    def __init__(self, did, user, sock):
        self.did, self.user, self.sock = did, user, sock
        self.viewer = None
        self.session = ''


PHONES = {}


async def _phone(sock, ip):
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    if not isinstance(hello, dict) or hello.get('hello') != 'phone':
        raise Closed('no hello')
    try:
        dev = app.authenticate(hello.get('id'), hello.get('secret'))
    except Fail as e:
        await sock.text({'error': str(e), 'GONE': 'yes'})
        raise Closed('refused')
    if dev['ownership'] not in OWNERSHIPS or not on():
        await sock.text({'error': 'remote access is not for this phone', 'REMOTE': 'no'})
        raise Closed('not allowed')
    did = dev['id']
    old = PHONES.get(did)
    if old:
        await old.sock.close()
    phone = Phone(did, dev['user'], sock)
    PHONES[did] = phone
    _seen(did, bool(hello.get('ready', True)))
    last = [time.time()]

    def ping():
        if time.time() - last[0] > 50:
            last[0] = time.time()
            _seen(did)
    sock.on_ping = ping
    await sock.text({'ok': 'yes', 'PING': 30})
    try:
        while True:
            msg = await sock.recv()
            ping()
            if isinstance(msg, bytes):
                if phone.viewer:
                    try:
                        await phone.viewer.binary(msg)
                    except Exception:
                        pass
                continue
            m = json.loads(msg)
            if not isinstance(m, dict):
                continue
            if 'ready' in m:
                _seen(did, bool(m['ready']))
            if phone.viewer and m.get('session') == phone.session:
                await phone.viewer.text({k: m[k] for k in ('size', 'mode', 'note', 'ended') if k in m})
    finally:
        if PHONES.get(did) is phone:
            del PHONES[did]
        if phone.viewer:
            try:
                await phone.viewer.text({'ended': 'the phone went away'})
                await phone.viewer.close()
            except Exception:
                pass


def _input(m):
    """What a browser may send to a phone, checked."""
    if not isinstance(m, dict):
        return None
    kind = m.get('in')
    num = lambda v: isinstance(v, (int, float)) and 0 <= v <= 1
    if kind in ('tap', 'long') and num(m.get('x')) and num(m.get('y')):
        return {'in': kind, 'x': m['x'], 'y': m['y']}
    if kind == 'swipe' and all(num(m.get(k)) for k in ('x1', 'y1', 'x2', 'y2')):
        return {'in': 'swipe', 'x1': m['x1'], 'y1': m['y1'], 'x2': m['x2'], 'y2': m['y2'],
                'ms': max(50, min(3000, int(m.get('ms') or 300)))}
    if kind == 'key' and m.get('k') in KEYS:
        return {'in': 'key', 'k': m['k']}
    if kind == 'text' and isinstance(m.get('t'), str) and 0 < len(m['t']) <= 500:
        return {'in': 'text', 't': m['t']}
    if kind == 'want' and m.get('w') in ('key', 'shots', 'video'):
        return {'in': 'want', 'w': m['w']}
    if kind == 'end':
        return {'in': 'end'}
    return None


async def _view(sock, head):
    host = head.get('host', '')
    if head.get('origin', '') != 'https://' + host:
        await sock.text({'ended': 'refused: opened from another page'})
        raise Closed('origin')
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    s = _take(hello.get('token') if isinstance(hello, dict) else '')
    if not s:
        await sock.text({'ended': 'the link has expired: open the session again from the device page'})
        raise Closed('token')
    phone = PHONES.get(s['device'])
    if not phone:
        await sock.text({'ended': 'the phone is not connected right now'})
        raise Closed('offline')
    if phone.viewer:
        await sock.text({'ended': 'someone else has a session with this phone open'})
        raise Closed('busy')
    sid = secrets.token_hex(6)
    phone.viewer, phone.session = sock, sid
    started = time.time()
    _event(phone.did, 'remote session opened by %s' % (s['actor'] or 'an administrator'), s['actor'])
    await phone.sock.text({'start': sid, 'actor': s['actor'] or 'an administrator', 'max': 1280, 'fps': 30})
    await sock.text({'state': 'waiting', 'session': sid})
    why = 'closed'
    try:
        last = time.time()
        while True:
            left = min(SESSION_SECONDS - (time.time() - started), IDLE_SECONDS - (time.time() - last))
            if left <= 0:
                why = ('it reached %d minutes' % (SESSION_SECONDS // 60) if time.time() - started >= SESSION_SECONDS
                       else 'nothing was done for %d minutes' % (IDLE_SECONDS // 60))
                await sock.text({'ended': 'The session ended: ' + why + '.'})
                break
            try:
                msg = await asyncio.wait_for(sock.recv(), left)
            except asyncio.TimeoutError:
                continue
            if isinstance(msg, bytes):
                continue
            try:
                m = _input(json.loads(msg))
            except ValueError:
                m = None
            if m and m.get('in') == 'end':
                why = 'closed'
                break
            if m and PHONES.get(phone.did) is phone:
                last = time.time()
                m['session'] = sid
                await phone.sock.text(m)
    finally:
        if phone.session == sid:
            phone.viewer, phone.session = None, ''
            try:
                await phone.sock.text({'stop': sid})
            except Exception:
                pass
        _event(phone.did, 'remote session %s after %d min' % ('closed' if why == 'closed' else 'stopped: ' + why,
                                                                max(1, round((time.time() - started) / 60))), s['actor'])


# ------------------------------------------------------------------ computers

def _sha(word):
    return hashlib.sha256(str(word or '').encode()).hexdigest()


async def _aside(fn, *args):
    """What reads or writes the records runs beside the relay: a screen on its way doesn't wait for it."""
    return await asyncio.get_running_loop().run_in_executor(None, fn, *args)


class Way:
    """The bytes to and from a computer's own port or its shared screen, through its helper."""
    def __init__(self, sock):
        self.sock = sock
        self.stopped = False        # the person at the computer ended it
        self.done = asyncio.get_running_loop().create_future()

    async def read(self):
        while True:
            msg = await self.sock.recv()
            if isinstance(msg, str):
                self.stopped = '"stopped"' in msg
                raise Closed('the computer ended it')
            if msg:
                return msg

    async def write(self, data):
        for i in range(0, len(data), 65536):
            await self.sock.binary(data[i:i + 65536])

    async def close(self):
        if not self.done.done():
            self.done.set_result(None)
        await self.sock.close()


class Desk:
    """An administrator's session with a computer."""
    def __init__(self, did, speaks, sock):
        self.did, self.speaks, self.sock = did, speaks, sock
        self.way = None
        self.key = ''
        self.screen = None
        self.over = False
        self.halt = asyncio.get_running_loop().create_future()      # done when the person at the computer ends it

    async def drop(self):
        """Whatever carries the screen now ends."""
        way, screen, self.way, self.screen = self.way, self.screen, None, None
        SCREENS.pop(self.key, None)
        for one in (screen, way):
            if one:
                await one.close()


class Computer:
    def __init__(self, did, speaks, sock, share=False):
        self.did, self.speaks, self.sock, self.share = did, speaks, sock, share


COMPUTERS = {}      # device: its helper's connection
DESKS = {}          # device: the session open with it
WANTED = {}         # a way asked for: {hash of its word: (device, future)}
SCREENS = {}        # a way ready for a page: {hash of its key: (session, way)}


def _same_page(head):
    return bool(head.get('host')) and head.get('origin', '') == 'https://' + head['host']


async def _computer(sock, ip):
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    if not isinstance(hello, dict) or hello.get('hello') != 'computer':
        raise Closed('no hello')
    text = lambda m, k: m[k] if isinstance(m.get(k), str) else ''
    try:
        r = await _aside(desk.hello, text(hello, 'id'), text(hello, 'secret'), text(hello, 'version'), text(hello, 'ready'), text(hello, 'why'), ip, text(hello, 'share'))
    except Fail as e:
        await sock.text({'error': str(e)})
        raise Closed('refused')
    if r.get('GONE'):
        await sock.text({'gone': 'yes'})
        return
    did = r['ID']
    old, pc = COMPUTERS.get(did), Computer(did, r['SPEAKS'], sock, hello.get('share') == 'yes')
    COMPUTERS[did] = pc
    if old:
        await old.sock.close()
    await sock.text({'ok': 'yes', 'every': 40})
    try:
        while True:
            m = json.loads(await asyncio.wait_for(sock.recv(), 130))
            if not isinstance(m, dict):
                continue
            pc.share = m.get('share') == 'yes'
            if not await _aside(desk.here, did, text(m, 'ready'), text(m, 'why'), text(m, 'share')):
                await sock.text({'gone': 'yes'})
                return
            await sock.text({'here': 'yes'})
    finally:
        if COMPUTERS.get(did) is pc:
            del COMPUTERS[did]
            await _aside(desk.left, did)


async def _pipe(sock):
    """The way a helper opens, with the word it was given. It is held until the session is done with it."""
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    want = WANTED.pop(_sha(hello.get('pipe')), None) if isinstance(hello, dict) and hello.get('pipe') else None
    if not want or want[1].done():
        return
    if hello.get('failed'):
        want[1].set_result('nobody' if hello['failed'] == 'nobody' else 'silent')
        return
    way = Way(sock)
    want[1].set_result(way)
    await way.done


async def _reach(did, share=False, who=''):
    """Asks a computer for a way to its own port, or with SHARE to its screen, where it is told WHO is
    coming: a Way, or why not in words."""
    pc = COMPUTERS.get(did)
    if not pc:
        return None, 'It is not connected right now: it may be off, asleep or without a network.'
    word, answer = secrets.token_urlsafe(24), asyncio.get_running_loop().create_future()
    WANTED[_sha(word)] = (did, answer)
    try:
        await pc.sock.text({'open': word, 'what': 'share', 'who': who} if share else {'open': word})
        way = await asyncio.wait_for(answer, WAY_SECONDS)
    except (asyncio.TimeoutError, Closed, OSError):
        return None, 'The computer did not answer.'
    finally:
        WANTED.pop(_sha(word), None)
    if isinstance(way, Way):
        return way, ''
    if way == 'nobody':
        return None, 'Nobody is signed in on the PC right now, so there is no screen to share. Remote Desktop works without anyone there.'
    return None, ('Screen sharing' if share else 'Remote Desktop' if pc.speaks == 'rdp' else 'Screen Sharing') + ' does not answer on the computer.'


async def _unused(key):
    """A way no page came for is closed again."""
    await asyncio.sleep(WAY_SECONDS)
    left = SCREENS.pop(key, None)
    if left:
        await left[1].close()


async def _desk(sock, head):
    """The administrator's page: opens ways to the computer, one at a time, and says how it stands."""
    if not _same_page(head):
        await sock.text({'ended': 'Refused: opened from another page.'})
        raise Closed('origin')
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    s = await _aside(_take, hello.get('token') if isinstance(hello, dict) else '')
    if not s:
        await sock.text({'ended': 'The link has expired: open the session again from the device page.'})
        raise Closed('token')
    did, who, share = s['device'], s['actor'] or 'an administrator', s['mode'] == 'share'
    called = 'screen sharing' if share else 'remote desktop'
    pc = COMPUTERS.get(did)
    if not pc or (share and not pc.share):
        await sock.text({'ended': 'The computer is not connected right now.'})
        raise Closed('offline')
    if did in DESKS:
        await sock.text({'ended': 'Someone else has a session with this computer open.'})
        raise Closed('busy')
    me = DESKS[did] = Desk(did, 'vnc' if share else pc.speaks, sock)
    started = last = looked = time.time()
    tries, why, coming = 0, 'closed', None
    try:
        await _aside(_event, did, '%s opened by %s' % (called, who), s['actor'])
        await sock.text({'state': 'ready', 'speaks': me.speaks})
        coming = asyncio.ensure_future(sock.recv())
        while True:
            now = time.time()
            if now - started >= SESSION_SECONDS:
                why = 'it reached %d minutes' % (SESSION_SECONDS // 60)
            elif now - last >= IDLE_SECONDS:
                why = 'nothing was done for %d minutes' % (IDLE_SECONDS // 60)
            elif now - looked >= 30:
                looked = now
                if not on() or not await _aside(desk.allowed, did):
                    why = 'this computer may not be controlled from here any more'
            if me.halt.done():
                why = 'the person at the PC ended it'
            if why != 'closed':
                await sock.text({'ended': 'The session ended: ' + why + '.'})
                break
            # (one read at a time, never cut off: a message half read would be lost)
            await asyncio.wait({coming, me.halt}, timeout=max(0.05, min(15, SESSION_SECONDS - (now - started), IDLE_SECONDS - (now - last))),
                               return_when=asyncio.FIRST_COMPLETED)
            if not coming.done():
                continue
            msg = coming.result()
            coming = asyncio.ensure_future(sock.recv())
            m = json.loads(msg) if isinstance(msg, str) else None
            what = m.get('in') if isinstance(m, dict) else ''
            if what == 'end':
                break
            if what == 'busy':              # someone moves the mouse or types
                last = time.time()
            elif what == 'signed':          # the page says who it is signed in as
                last = time.time()
                await _aside(_event, did, '%s: signed in on it as %s' % (called, mdm._text(m.get('as'), 60) or 'someone'), s['actor'])
            elif what == 'open':
                last = time.time()
                tries += 1
                if tries > DESK_TRIES:
                    why = 'too many tries to sign in'
                    continue
                await me.drop()
                way, no = await _reach(did, share, s['actor'])
                if not way:
                    await sock.text({'no': no})
                    continue
                key = secrets.token_urlsafe(24)
                me.way, me.key = way, _sha(key)
                SCREENS[me.key] = (me, way)
                asyncio.ensure_future(_unused(me.key))
                await sock.text({'key': key})
    finally:
        me.over = True
        if coming:
            coming.cancel()
            await asyncio.gather(coming, return_exceptions=True)
        await me.drop()
        if DESKS.get(did) is me:
            del DESKS[did]
        await _aside(_event, did, '%s %s after %d min' % (called, 'closed' if why == 'closed' else 'stopped: ' + why,
                                                           max(1, round((time.time() - started) / 60))), s['actor'])


async def _screen(sock, head):
    """The screen, between the page's client and the computer."""
    if not _same_page(head):
        raise Closed('origin')
    first = await asyncio.wait_for(sock.recv(), 20)
    windows, x224 = isinstance(first, bytes), b''
    if windows:
        key, x224 = rdp.request(first)
    else:
        m = json.loads(first)
        key = m.get('key') if isinstance(m, dict) else ''
    me, way = SCREENS.pop(_sha(key), (None, None))
    if not me or me.over or me.way is not way or (me.speaks == 'rdp') != windows:
        if windows:
            await sock.binary(rdp.refusal(rdp.GENERAL))
        if way:
            await way.close()
        return
    me.screen = sock
    tasks = []
    try:
        far = way
        if windows:
            try:
                said, far = await rdp.begin(way, x224)
            except rdp.Refused as e:
                await sock.binary(rdp.refusal(e.code, e.x224))
                return
            await sock.binary(rdp.answer(said, far.chain(), '127.0.0.1:3389'))
        else:
            await sock.text({'ok': 'yes'})

        async def down():
            while True:
                data = await far.read()
                if not data:
                    return
                await sock.binary(data)

        async def up():
            while True:
                msg = await sock.recv()
                if isinstance(msg, bytes) and msg:
                    await far.write(msg)

        async def awake():
            # a still screen sends nothing, and what is between here and there ends a quiet connection
            while True:
                await asyncio.sleep(30)
                await sock.ping()
                await way.sock.ping()

        tasks = [asyncio.ensure_future(t()) for t in (down, up, awake)]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        if way.stopped and not me.halt.done():
            me.halt.set_result(None)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await way.close()
        if me.screen is sock:
            me.screen = me.way = None


# ------------------------------------------------------------------ a command shell on a PC

SHELL_PCS = {}      # device: the connection of its shell program
SHELLS = {}         # device: the session open with it


async def _shell_pc(sock, ip):
    """The shell's program on a PC: there, until the module is switched off for it."""
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    if not isinstance(hello, dict) or hello.get('hello') != 'shell':
        raise Closed('no hello')
    text = lambda m, k: m[k] if isinstance(m.get(k), str) else ''
    try:
        r = await _aside(shell.hello, text(hello, 'id'), text(hello, 'secret'), text(hello, 'version'), ip)
    except Fail as e:
        await sock.text({'error': str(e)})
        raise Closed('refused')
    if r.get('GONE'):
        await sock.text({'gone': 'yes'})
        return
    did = r['ID']
    old = SHELL_PCS.get(did)
    SHELL_PCS[did] = sock
    if old:
        await old.close()
    await sock.text({'ok': 'yes', 'every': 40})
    try:
        while True:
            await asyncio.wait_for(sock.recv(), 130)
            if not await _aside(shell.here, did):
                await sock.text({'gone': 'yes'})
                return
            await sock.text({'here': 'yes'})
    finally:
        if SHELL_PCS.get(did) is sock:
            del SHELL_PCS[did]
            await _aside(shell.left, did)


async def _shell_way(did, who):
    """Asks the PC's shell program for its way: a Way, or None."""
    pc = SHELL_PCS.get(did)
    if not pc:
        return None
    word, answer = secrets.token_urlsafe(24), asyncio.get_running_loop().create_future()
    WANTED[_sha(word)] = (did, answer)
    try:
        await pc.text({'open': word, 'who': who})
        way = await asyncio.wait_for(answer, WAY_SECONDS)
    except (asyncio.TimeoutError, Closed, OSError):
        return None
    finally:
        WANTED.pop(_sha(word), None)
    return way if isinstance(way, Way) else None


async def _shell(sock, head):
    """The administrator's page: the sign-in on the PC, then what is typed and what the PC answers."""
    if not _same_page(head):
        await sock.text({'ended': 'Refused: opened from another page.'})
        raise Closed('origin')
    hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
    s = await _aside(_take, hello.get('token') if isinstance(hello, dict) else '')
    if not s or s['mode'] != 'shell':
        await sock.text({'ended': 'The link has expired: open the session again from the device page.'})
        raise Closed('token')
    did, who, ip = s['device'], s['actor'], head.get('x-real-ip', '')
    if did not in SHELL_PCS:
        await sock.text({'ended': 'The PC is not connected right now.'})
        raise Closed('offline')
    if did in SHELLS:
        await sock.text({'ended': 'Someone else has a command shell open on this PC.'})
        raise Closed('busy')
    me = SHELLS[did] = object()
    text = lambda m, k: m[k] if isinstance(m.get(k), str) else ''
    started = last = looked = pinged = time.time()
    way, sid, log, why, tries, at, running = None, 0, None, 'closed', 0, '', False
    heard = asyncio.Queue()

    async def hear(src, name):
        try:
            while True:
                msg = await src.recv()
                if isinstance(msg, str):
                    await heard.put((name, msg))
        except Exception:
            pass
        await heard.put((name, None))

    tasks = [asyncio.ensure_future(hear(sock, 'page'))]
    try:
        await sock.text({'state': 'ready', 'tries': DESK_TRIES})
        while True:
            now = time.time()
            if now - started >= SESSION_SECONDS:
                why = 'it reached %d minutes' % (SESSION_SECONDS // 60)
            elif now - last >= IDLE_SECONDS:
                why = 'nothing was done for %d minutes' % (IDLE_SECONDS // 60)
            elif log and log.full():
                why = 'it said more than a transcript keeps'
            elif now - looked >= 30:
                looked = now
                if not on() or not await _aside(shell.allowed, did):
                    why = 'this PC may not have a command shell any more'
            if why != 'closed':
                await sock.text({'ended': 'The session ended: ' + why + '.'})
                break
            if now - pinged >= 30:
                pinged = now
                await sock.ping()
                if way:
                    await way.sock.ping()
            try:
                name, msg = await asyncio.wait_for(heard.get(), max(0.05, min(15, SESSION_SECONDS - (now - started), IDLE_SECONDS - (now - last))))
            except asyncio.TimeoutError:
                continue
            if msg is None:
                if name == 'pc':
                    why = 'the PC ended the connection'
                    continue
                break       # the page was closed
            try:
                m = json.loads(msg)
            except ValueError:
                continue
            if not isinstance(m, dict):
                continue
            if name == 'page':
                what = m.get('in')
                if what == 'end':
                    break
                last = time.time()
                if what == 'sign' and not sid:
                    tries += 1
                    if tries > DESK_TRIES:
                        why = 'too many tries to sign in'
                        continue
                    if not way:
                        way = await _shell_way(did, who)
                        if not way:
                            await sock.text({'no': 'The PC did not answer. Try again in a moment.'})
                            continue
                        tasks.append(asyncio.ensure_future(hear(way.sock, 'pc')))
                    # (to the PC, which has Windows check them; kept nowhere here)
                    await way.sock.text({'sign': 'yes', 'user': text(m, 'user')[:200], 'password': text(m, 'password')[:500]})
                elif what == 'run' and sid and not running:
                    typed = text(m, 'text')[:MAX_TYPED]
                    if not typed.strip():
                        continue
                    running = True
                    log.typed(typed, at)
                    await way.sock.text({'run': typed})
                elif what == 'stop' and sid:
                    log.note('stopped by the administrator: what was running is ended, and PowerShell starts anew')
                    await way.sock.text({'stop': 'yes'})
            elif not sid:
                if m.get('signed') == 'yes':
                    at = shell.clean(text(m, 'at'))[:300]
                    signed, admin, notice = shell.clean(text(m, 'as'))[:80], text(m, 'admin'), text(m, 'notice')
                    sid = await _aside(shell.begin, did, who, ip, signed, admin, notice)
                    log = shell.Transcript(sid)
                    await sock.text({'signed': 'yes', 'as': signed, 'admin': 'yes' if admin == 'yes' else 'no',
                                     'notice': 'yes' if notice == 'yes' else 'no', 'at': at, 'session': sid})
                elif m.get('signed') == 'no':
                    await _aside(_event, did, 'command shell: a sign-in on it was refused', who)
                    if text(m, 'why') == 'tries':
                        why = 'too many tries to sign in'
                    elif text(m, 'why') == 'shell':
                        why = 'PowerShell could not be started on the PC as that person'
                    else:
                        await sock.text({'signed': 'no', 'left': max(0, DESK_TRIES - tries)})
            elif isinstance(m.get('out'), str):
                said = shell.clean(m['out'])[:500000]
                log.answered(said)
                last = time.time()
                await sock.text({'out': said})
            elif m.get('done') == 'yes' or m.get('restarted') == 'yes':
                running, at = False, shell.clean(text(m, 'at'))[:300]
                await sock.text({'done' if m.get('done') == 'yes' else 'restarted': 'yes', 'at': at})
            elif m.get('ended'):
                why = 'the person at the PC ended it' if m['ended'] == 'stopped' else 'PowerShell ended'
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if way:
            await way.close()
        if log:
            log.close()
        if sid:
            await _aside(shell.end, sid, why, log.commands)
        if SHELLS.get(did) is me:
            del SHELLS[did]


FOLLOWERS = set()
MAX_FOLLOWERS = 40


async def _enroll(sock, head):
    """The enroll page follows one enrollment: told what changed, as it changes. It can only look."""
    import hcp_mdm_merge as merging
    if head.get('origin', '') != 'https://' + head.get('host', ''):
        raise Closed('origin')
    if len(FOLLOWERS) >= MAX_FOLLOWERS:
        await sock.text({'BUSY': 'yes'})        # (the page asks now and then instead)
        raise Closed('too many')
    FOLLOWERS.add(sock)
    away = None
    try:
        hello = json.loads(await asyncio.wait_for(sock.recv(), 20))
        ticket = str(hello.get('ticket') or '') if isinstance(hello, dict) else ''
        away = asyncio.ensure_future(sock.recv())       # done when the page is closed, or says anything
        last, told = None, 0
        while not away.done():
            now = await asyncio.get_running_loop().run_in_executor(None, merging.live, ticket)
            if not now:
                await sock.text({'STEP': 'unknown'})
                return
            what = {k: v for k, v in now.items() if k != 'LEFT'}
            if what != last or time.time() - told > 25:
                await sock.text(now)
                last, told = what, time.time()
            if now['STEP'] in ('done', 'expired'):
                return
            await asyncio.wait({away}, timeout=1)
    finally:
        FOLLOWERS.discard(sock)
        if away:
            away.cancel()
            try:
                await away
            except (Exception, asyncio.CancelledError):
                pass


async def _serve(reader, writer):
    sock = None
    try:
        path, head = await _handshake(reader, writer)
        ip = head.get('x-real-ip', '')
        if path == '/mdm/remote/phone':
            sock = Socket(reader, writer, MAX_PHONE)
            await _phone(sock, ip)
        elif path == '/mdm/remote/view':
            sock = Socket(reader, writer, MAX_VIEW)
            await _view(sock, head)
        elif path == '/mdm/remote/enroll':
            sock = Socket(reader, writer, MAX_VIEW)
            await _enroll(sock, head)
        elif path == '/mdm/remote/computer':
            sock = Socket(reader, writer, MAX_VIEW)
            await _computer(sock, ip)
        elif path == '/mdm/remote/pipe':
            sock = Socket(reader, writer, MAX_SCREEN)
            await _pipe(sock)
        elif path == '/mdm/remote/desk':
            sock = Socket(reader, writer, MAX_VIEW)
            await _desk(sock, head)
        elif path == '/mdm/remote/screen':
            sock = Socket(reader, writer, MAX_SCREEN)
            await _screen(sock, head)
        elif path == '/mdm/remote/shell-pc':
            sock = Socket(reader, writer, MAX_VIEW)
            await _shell_pc(sock, ip)
        elif path == '/mdm/remote/shell':
            sock = Socket(reader, writer, MAX_SHELL)
            await _shell(sock, head)
    except (Closed, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError, ConnectionError, ValueError, OSError):
        pass
    finally:
        if sock:
            await sock.close()
        else:
            try:
                writer.close()
            except Exception:
                pass


NUDGED = set()


def _waiting():
    """Orders waiting for phones connected here: {order id: device}."""
    if not PHONES:
        return {}
    db = app.connect()
    try:
        marks = ','.join('?' * len(PHONES))
        return dict(db.execute('SELECT id, device_id FROM app_commands WHERE sent = 0 AND device_id IN (%s)' % marks,
                               list(PHONES)).fetchall())
    finally:
        db.close()


async def _nudge():
    """A connected phone with an order waiting is told to check in now, not at its next turn."""
    while True:
        await asyncio.sleep(3)
        try:
            for oid, did in (await asyncio.get_running_loop().run_in_executor(None, _waiting)).items():
                phone = PHONES.get(did)
                if phone and oid not in NUDGED:
                    NUDGED.add(oid)
                    await phone.sock.text({'check': True})
        except Exception:
            pass


async def main():
    desk.left()         # no helper is connected to a relay that just started
    shell.left()
    shell.unfinished()
    server = await asyncio.start_server(_serve, '127.0.0.1', PORT, limit=65536)
    asyncio.ensure_future(_nudge())
    async with server:
        await server.serve_forever()


if __name__ == '__main__' and sys.argv[1:] == ['serve']:
    asyncio.run(main())
