#!/usr/bin/python3
"""The trap catches collector (HestiaCP kit, lib/hcp_trapcatches.py): where the kit's servers send
the addresses their traps caught. Runs on the publishing server only, as hestia-trapshare.service
(a throw-away user, its own state folder), on 127.0.0.1:PORT, behind the security dashboard's
nginx at /trap-catches/.

    POST /trap-catches/join     {"host": NAME}  ->  {"id", "secret"}
        Any server may join. At most JOIN_PER_NET members per /24 (IPv4) or /48 (IPv6) of the
        address it comes from, and JOIN_PER_DAY joins a day in all.
    POST /trap-catches/report   {"ts", "addresses": [...]}, headers X-Server, X-Time and
        X-Signature (HMAC-SHA256 of "TS\\n" + body with the member's secret)  ->  {"count"}
        The member's whole list as it stands: what it no longer reports is taken off.

Nothing here decides what goes out to everyone: v-update-trap-catches does (AGREE members in as
many networks, each a member long enough and still reporting).
"""
import hmac
import ipaddress
import json
import os
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_trapcatches as tc

PORT = 8798
JOIN_PER_NET = 3
JOIN_PER_DAY = 20
MAX_BODY = 256 * 1024
SKEW = 600                  # seconds a report's time may be off
REPORTS_PER_HOUR = 6        # from one member


def _net(ip, v4, v6):
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network('%s/%d' % (a, v4 if a.version == 4 else v6), strict=False))


def join(db, ip, host, now=None):
    now = int(time.time() if now is None else now)
    a = tc._public(ip)
    if a is None:
        return 403, {'error': 'joins come from a public address'}
    host = ''.join(c for c in str(host or '')[:200] if c.isprintable())
    block = _net(str(a), 24, 48)
    members = [r[0] for r in db.execute('SELECT ip FROM servers')]
    if sum(1 for m in members if _net(m, 24, 48) == block) >= JOIN_PER_NET:
        return 429, {'error': 'this network has %d members already' % JOIN_PER_NET}
    if db.execute('SELECT COUNT(*) FROM servers WHERE joined >= ?', (now - 86400,)).fetchone()[0] >= JOIN_PER_DAY:
        return 429, {'error': 'too many servers joined today, try tomorrow'}
    sid, secret = secrets.token_hex(12), secrets.token_urlsafe(32)
    with db:
        db.execute('INSERT INTO servers (id, secret, host, ip, net, joined) VALUES (?, ?, ?, ?, ?, ?)',
                   (sid, secret, host, str(a), tc.network_of(str(a)), now))
    return 200, {'id': sid, 'secret': secret}


_recent = {}


def report(db, ip, sid, ts, sig, body, now=None):
    now = int(time.time() if now is None else now)
    row = db.execute("SELECT secret, state FROM servers WHERE id = ?", (str(sid),)).fetchone()
    if not row:
        return 401, {'error': 'unknown server'}
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return 400, {'error': 'no time'}
    if abs(now - ts) > SKEW:
        return 400, {'error': 'the time is off by more than %d seconds' % SKEW}
    if not hmac.compare_digest(tc.sign(row[0], ts, body), str(sig or '')):
        return 401, {'error': 'bad signature'}
    if row[1] != 'on':
        return 403, {'error': 'this server was taken off the shared list'}
    seen = [t for t in _recent.get(sid, []) if t > now - 3600]
    if len(seen) >= REPORTS_PER_HOUR:
        return 429, {'error': 'too many reports this hour'}
    _recent[sid] = seen + [now]
    try:
        data = json.loads(body.decode('utf-8'))
        got = data.get('addresses')
        if int(data.get('ts')) != ts or not isinstance(got, list):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        return 400, {'error': 'not a report'}
    keep = []
    for x in got[:tc.MAX_PER_SERVER]:
        a = tc._public(x)
        if a is not None:
            keep.append(str(a))
    a = tc._public(ip)
    keep = set(keep) - {str(a)}  # nothing catches itself: a server's own address in its report doesn't count
    with db:
        old = {r[0] for r in db.execute('SELECT ip FROM reports WHERE server = ?', (sid,))}
        db.executemany('DELETE FROM reports WHERE ip = ? AND server = ?', [(x, sid) for x in old - keep])
        db.executemany('INSERT INTO reports (ip, server, first) VALUES (?, ?, ?)', [(x, sid, now) for x in keep - old])
        # where it reports from now (a server that moved is counted in its new network)
        db.execute('UPDATE servers SET last = ?, count = ?, ip = COALESCE(?, ip), net = COALESCE(?, net) WHERE id = ?',
                   (now, len(keep), str(a) if a else None, tc.network_of(str(a)) if a else None, sid))
    return 200, {'count': len(keep)}


class Handler(BaseHTTPRequestHandler):
    server_version = 'hestia-trapshare'
    sys_version = ''

    def log_message(self, *a):
        pass

    def _answer(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._answer(404, {'error': 'not here'})

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n <= 0 or n > MAX_BODY:
            return self._answer(413, {'error': 'too large'})
        body = self.rfile.read(n)
        ip = self.headers.get('X-Real-IP') or self.client_address[0]
        db = tc.share_connect()
        try:
            if self.path.rstrip('/') == '/trap-catches/join':
                try:
                    host = json.loads(body.decode('utf-8')).get('host', '')
                except (ValueError, AttributeError):
                    host = ''
                code, data = join(db, ip, host)
            elif self.path.rstrip('/') == '/trap-catches/report':
                code, data = report(db, ip, self.headers.get('X-Server'), self.headers.get('X-Time'),
                                    self.headers.get('X-Signature'), body)
            else:
                code, data = 404, {'error': 'not here'}
        finally:
            db.close()
        self._answer(code, data)


if __name__ == '__main__':
    tc.share_connect().close()
    ThreadingHTTPServer(('127.0.0.1', PORT), Handler).serve_forever()
