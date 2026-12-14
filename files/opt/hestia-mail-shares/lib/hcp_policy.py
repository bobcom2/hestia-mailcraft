#!/usr/bin/python3
"""The mail apps' door to the holds (hcp_hold): Dovecot asks here about every sign-in whose
password was right (its "auth policy": IMAP and POP3, and through Dovecot's auth also Exim's
sending), and a sign-in the holds refuse fails like a wrong password.

A small web service on this machine only (127.0.0.1), run without root (hestia-policy.service).
It decides nothing itself: it asks the root helper that webmail asks too
(v-ask-mailbox-security, behind hestia-mfa.socket), and remembers the answer for a few minutes
so a mail app that signs in every minute costs one question. Dovecot sends a shared secret with
each question (the file POLICY_SECRET names), so nothing else on the machine can ask.

Nobody is locked out by this service failing: no answer from the helper in time, or anything
unexpected, lets the sign-in through, and so does Dovecot itself when it gets no answer here
(auth_policy_reject_on_fail = no). Nothing derived from a password is asked for or kept."""
import base64
import hmac
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SOCKET = os.getenv('MFA_SOCKET', '/run/hestia-mfa.sock')
SECRET_FILE = os.getenv('POLICY_SECRET', '/etc/jmap-proxy/policy.secret')
HOST = '127.0.0.1'
PORT = int(os.getenv('POLICY_PORT', '8793'))
PASS_FOR = 600      # a sign-in let by stays let by this long (seconds)
REFUSE_FOR = 20     # one that is held is not asked about again sooner
BUDGET = 1.5        # the helper's time to answer (Dovecot waits 2 seconds)
MOST = 20000
# Dovecot's service names, as the holds know them (anything else is not a mail app's sign-in)
PROTOCOLS = {'imap': 'imap', 'pop3': 'pop3', 'smtp': 'smtp', 'submission': 'smtp', 'sieve': 'imap', 'managesieve': 'imap'}

_known = {}         # (login, remote, protocol) -> (until, allowed)
_lock = threading.Lock()


def log(text):
    print(text, file=sys.stderr, flush=True)


def ask(question):
    """One question to the root helper: its answer's data, or None when there is none in time."""
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except (AttributeError, OSError):
        return None
    try:
        s.settimeout(BUDGET)
        s.connect(SOCKET)
        s.sendall((json.dumps(question) + '\n').encode())
        data = b''
        end = time.monotonic() + BUDGET
        while not data.endswith(b'\n') and len(data) < 65536 and time.monotonic() < end:
            part = s.recv(65536)
            if not part:
                break
            data += part
        out = json.loads(data)
        return out['data'] if isinstance(out, dict) and out.get('ok') and isinstance(out.get('data'), dict) else None
    except (OSError, ValueError, KeyError):
        return None
    finally:
        s.close()


def decide(login, remote, protocol):
    """Whether this sign-in (its password was right) is let through: (allowed, words)."""
    proto = PROTOCOLS.get(str(protocol or '').lower())
    login, remote = str(login or '').strip().lower()[:320], str(remote or '').strip()[:64]
    if not proto or '@' not in login or '*' in login or not remote:
        return True, 'not judged'
    try:
        if not ipaddress.ip_address(remote).is_global:
            return True, 'not judged'   # (webmail on this machine checks for itself; a private network)
    except ValueError:
        return True, 'not judged'
    key, now = (login, remote, proto), time.monotonic()
    with _lock:
        hit = _known.get(key)
        if hit and hit[0] > now:
            return hit[1], 'as before'
    out = ask({'op': 'app_check', 'mailbox': login, 'ip': remote, 'source': proto})
    if out is None:
        return True, 'no answer: let through'
    allowed = out.get('ALLOW') != 'no'
    with _lock:
        if len(_known) >= MOST:
            for k in [k for k, v in _known.items() if v[0] <= now] or list(_known)[:MOST // 10]:
                _known.pop(k, None)
        _known[key] = (now + (PASS_FOR if allowed else REFUSE_FOR), allowed)
    if not allowed:
        log('held: user=%r rip=%s service=%s (%s)' % (login, remote, proto, out.get('WHY') or ''))
    return allowed, str(out.get('WHY') or '')


def secret():
    try:
        with open(SECRET_FILE, encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return ''


class Handler(BaseHTTPRequestHandler):
    server_version = 'hestia-policy'
    protocol_version = 'HTTP/1.1'
    key = ''

    def log_message(self, *args):   # (no line per sign-in)
        pass

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.do_POST()

    def do_POST(self):
        try:
            size = int(self.headers.get('Content-Length') or 0)
            if size > 65536:
                self.close_connection = True
                return self.answer(413, {'status': 0, 'msg': 'too large'})
            raw = self.rfile.read(size) if size else b''
            want = 'Basic ' + base64.b64encode(self.key.encode()).decode()
            if not self.key or not hmac.compare_digest(self.headers.get('Authorization', ''), want):
                return self.answer(401, {'status': 0, 'msg': 'not asked by Dovecot'})
            command = (parse_qs(urlparse(self.path).query).get('command') or [''])[0]
            if command != 'allow':
                return self.answer(200, {'status': 0, 'msg': 'noted'})
            try:
                q = json.loads(raw or b'{}')
            except ValueError:
                q = {}
            if not isinstance(q, dict):
                q = {}
            allowed, why = decide(q.get('login'), q.get('remote'), q.get('protocol'))
            if allowed:
                return self.answer(200, {'status': 0, 'msg': 'accepted'})
            return self.answer(200, {'status': -1, 'msg': 'This sign-in is held: answer the notice sent to you, then try again.'})
        except Exception as e:   # (whatever goes wrong here, the sign-in is not refused for it)
            log('error: %s: %s' % (type(e).__name__, str(e)[:200]))
            try:
                self.answer(200, {'status': 0, 'msg': 'accepted'})
            except Exception:
                pass


def serve(host=HOST, port=PORT, key=None):
    Handler.key = secret() if key is None else key
    if not Handler.key:
        log('no secret in %s: every question is refused until there is one (and Dovecot lets every sign-in through)' % SECRET_FILE)
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


if __name__ == '__main__':
    serve().serve_forever()
