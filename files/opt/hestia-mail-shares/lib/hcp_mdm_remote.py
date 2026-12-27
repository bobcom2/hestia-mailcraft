"""HestiaCP kit: remote control of an organization's phones through the Hestia app
(v-change-sys-mdm-remote, v-add-mdm-remote-session).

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
shows a red frame and a notification for as long as it lasts."""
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
            used INTEGER DEFAULT 0);
    ''')
    return db


def state(dev):
    """Whether a device can be reached: {ALLOWED, ON, READY, ONLINE, SEEN}."""
    db = connect()
    try:
        r = db.execute('SELECT remote_ready, remote_seen FROM app_devices WHERE device_id = ?', (dev['id'],)).fetchone()
    finally:
        db.close()   # the service lives long: a connection left open stays open (see _take)
    seen = int(r[1] or 0) if r else 0
    return {'ALLOWED': 'yes' if dev['ownership'] in OWNERSHIPS else 'no', 'ON': 'yes' if on() else 'no',
            'READY': 'yes' if r and r[0] == 'yes' else 'no', 'ONLINE': 'yes' if time.time() - seen < ONLINE_SECONDS else 'no',
            'SEEN': seen}


def new_session(user, did, actor=''):
    """A one-time token for the browser of ACTOR to open a session with a phone."""
    db = connect()
    try:
        return _new_session(db, user, did, actor)
    finally:
        db.close()


def _new_session(db, user, did, actor):
    dev = mdm._one(db, mdm._user(user), did)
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
    token = secrets.token_urlsafe(24)
    now = int(time.time())
    with db:
        db.execute('DELETE FROM remote_sessions WHERE expires < ?', (now - 86400,))
        db.execute('INSERT INTO remote_sessions (token, device, user, actor, created, expires) VALUES (?,?,?,?,?,?)',
                   (hashlib.sha256(token.encode()).hexdigest(), did, user, mdm._text(actor, 40), now, now + TOKEN_SECONDS))
    return {'TOKEN': token, 'EXPIRES': now + TOKEN_SECONDS, 'ID': did, 'USER': user, 'NAME': dev['name']}


def _take(token):
    """The session a token opens, once: {device, user, actor} or None."""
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
        r = db.execute('SELECT device, user, actor FROM remote_sessions WHERE token = ?', (h,)).fetchone()
        return {'device': r[0], 'user': r[1], 'actor': r[2]} if r else None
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
    server = await asyncio.start_server(_serve, '127.0.0.1', PORT, limit=16384)
    asyncio.ensure_future(_nudge())
    async with server:
        await server.serve_forever()


if __name__ == '__main__' and sys.argv[1:] == ['serve']:
    asyncio.run(main())
