"""The site API (directory Phase 3): what a connected site may ask about itself, at
https://SIGN-IN DOMAIN/api/v1/ (nginx passes /api/ here, on 127.0.0.1 only).

A site signs in with its own client id and secret (HTTP Basic), which the sign-in service checks
(a client-credentials request); a good pair is remembered for five minutes by its hash only. Too
many wrong tries from one address are turned away for a while.

  GET /api/v1/site                  the site: name, organization, domains, roles, state
  GET /api/v1/members               who may sign in, with their roles (as of the last sync)
  GET /api/v1/events?after=N        what changed (the same notices webhooks carry), oldest first
"""
import base64
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8797
GOOD_FOR = 300
TRIES, TRIES_WINDOW = 10, 600
DB = '/var/lib/hestia-directory/directory.db'
CLIENT = re.compile(r'site-(\d{1,9})')

_good = {}
_bad = {}
_lock = threading.Lock()


def _db():
    return sqlite3.connect('file:%s?mode=ro' % DB, uri=True, timeout=10)


def _token_ok(base, realm, client, secret):
    form = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': client, 'client_secret': secret}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request('%s/realms/%s/protocol/openid-connect/token' % (base, realm), form),
                                    timeout=10) as r:
            return r.status == 200
    except (urllib.error.URLError, OSError):
        return False


def authorized(header, ip, check, now=None):
    """The site number a Basic header proves, or None. CHECK(client, secret) asks the sign-in service."""
    now = now or time.time()
    with _lock:
        tries = [t for t in _bad.get(ip, []) if now - t < TRIES_WINDOW]
        _bad[ip] = tries
        if len(tries) >= TRIES:
            return None
    client = secret = ''
    try:
        kind, value = (header or '').split(' ', 1)
        if kind.lower() == 'basic':
            client, secret = base64.b64decode(value.strip(), validate=True).decode().split(':', 1)
    except (ValueError, UnicodeDecodeError):
        pass
    m = CLIENT.fullmatch(client)
    if not m or not secret or len(secret) > 200:
        with _lock:
            _bad.setdefault(ip, []).append(now)
        return None
    key = hashlib.sha256(('%s:%s' % (client, secret)).encode()).hexdigest()
    with _lock:
        if _good.get(key, 0) > now:
            return int(m.group(1))
    if check(client, secret):
        with _lock:
            _good[key] = now + GOOD_FOR
        return int(m.group(1))
    with _lock:
        _bad.setdefault(ip, []).append(now)
    return None


def answer(db, site, path, query):
    """(status, body) for one request of SITE."""
    import hcp_sites as st
    try:
        s = st._site(db, site)
    except st.Refused:
        return 404, {'error': 'no such site'}
    if path == '/api/v1/site':
        return 200, {'id': st.client_id(site), 'name': s['name'], 'organization': s['org'], 'state': s['state'],
                     'domains': st.domains(db, site, proven_only=True), 'roles': st.roles(db, site)}
    if path == '/api/v1/members':
        return 200, {'members': st.members(db, site)}
    if path == '/api/v1/events':
        after = query.get('after', ['0'])[0]
        if not after.isdigit():
            return 400, {'error': 'after is a number'}
        rows = db.execute('SELECT id, body FROM site_hook_queue WHERE site = ? AND id > ? ORDER BY id LIMIT 200',
                          (site, int(after))).fetchall()
        return 200, {'events': [dict(json.loads(b), seq=i) for i, b in rows]}
    return 404, {'error': 'no such address'}


def serve(base, realm, port=PORT):
    check = lambda c, sec: _token_ok(base, realm, c, sec)

    class Handler(BaseHTTPRequestHandler):
        server_version = 'BezearOps-sites'
        sys_version = ''

        def log_message(self, *a):
            pass

        def _send(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(raw)))
            if status == 401:
                self.send_header('WWW-Authenticate', 'Basic realm="site"')
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            ip = self.headers.get('X-Real-IP') or self.client_address[0]
            site = authorized(self.headers.get('Authorization'), ip, check)
            if site is None:
                return self._send(401, {'error': 'sign in with the site\'s client id and secret'})
            u = urllib.parse.urlparse(self.path)
            db = _db()
            try:
                self._send(*answer(db, site, u.path.rstrip('/'), urllib.parse.parse_qs(u.query)))
            finally:
                db.close()

        def do_POST(self):
            self._send(405, {'error': 'read only'})

    ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()


def test():
    import hcp_sites as st
    db = st.ready_hooks(st.ready(sqlite3.connect(':memory:')))
    sid = st.add(db, 'example.com', 'alice', 'Shop', 'shop.example.com')
    db.execute("UPDATE sites SET state = 'verified'")
    db.execute('UPDATE site_domains SET verified_at = 1')
    st.save_members(db, sid, {'ana@example.com': {'access', 'editor'}})
    st.enqueue(db, sid, 'person.left', mailbox='bo@example.com')
    assert answer(db, sid, '/api/v1/site', {})[1]['domains'] == ['shop.example.com']
    assert answer(db, sid, '/api/v1/members', {})[1]['members'] == [{'mailbox': 'ana@example.com', 'roles': ['access', 'editor'],
                                                                     'guest': False, 'organization': 'example.com'}]
    ev = answer(db, sid, '/api/v1/events', {'after': ['0']})[1]['events']
    assert ev[0]['event'] == 'person.left' and ev[0]['seq'] == 1
    assert answer(db, sid, '/api/v1/events', {'after': ['1']})[1]['events'] == []
    assert answer(db, 99, '/api/v1/site', {})[0] == 404
    good = base64.b64encode(b'site-1:right').decode()
    calls = []
    check = lambda c, s: (calls.append(c), s == 'right')[1]
    assert authorized('Basic ' + good, '1.2.3.4', check, now=100) == 1
    assert authorized('Basic ' + good, '1.2.3.4', check, now=101) == 1 and len(calls) == 1
    bad = base64.b64encode(b'site-1:wrong').decode()
    for i in range(TRIES):
        assert authorized('Basic ' + bad, '5.6.7.8', check, now=200 + i) is None
    assert authorized('Basic ' + good, '5.6.7.8', check, now=220) is None
    assert authorized('Basic ' + good, '5.6.7.8', check, now=200 + TRIES_WINDOW + 20) == 1
    assert authorized(None, '9.9.9.9', check) is None and authorized('Bearer x', '9.9.9.9', check) is None
    assert authorized('Basic ' + base64.b64encode(b'admin-cli:x').decode(), '9.9.9.9', check) is None
    return 'hcp_sites_api: all checks passed'


if __name__ == '__main__':
    if sys.argv[1:] == ['test']:
        print(test())
    else:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import hcp_directory as d
        import hcp_signin as s
        conf = d.read_conf()
        serve('http://%s:%d' % (conf.get('SIGNIN_ADDRESS') or '127.0.0.1', s.PORT), s.realm_name(conf))
