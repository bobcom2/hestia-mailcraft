#!/usr/bin/python3
"""The decoy panel login of the HestiaCP kit (hestia-panel-decoy.service, v-change-sys-panel-decoy).

A login page that looks like the panel's, on the port attackers expect the panel on. It logs
nobody in: every username and password typed is written down, and the answer is always "invalid
username or password". The 5-minute run of the security history takes the notes and bans the
addresses.

usage: hcp_fakepanel.py PORT STATE_DIR
"""
import html
import http.server
import json
import os
import secrets
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

MAX_CONNECTIONS = 80      # at once; more are closed at the door
MAX_PER_ADDRESS = 6       # at once from one address
TIMEOUT = 15              # seconds a connection may take
MAX_BODY = 4096
MAX_LOG = 20 * 1024 * 1024  # attempts.log is not written past this (the collector empties it)
STATIC = {'/images/logo.svg': ('logo.svg', 'image/svg+xml'), '/images/favicon.png': ('favicon.png', 'image/png'),
          '/css/themes/default.min.css': ('default.min.css', 'text/css')}

port, state = int(sys.argv[1]), sys.argv[2]
log_path = os.path.join(state, 'attempts.log')
log_lock = threading.Lock()
open_now = {}
open_lock = threading.Lock()

PAGE = '''<!doctype html>
<html class="no-js" lang="en">
<head>
<meta charset="utf-8">
<title>LOGIN - %(host)s - Hestia Control Panel</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="alternate icon" href="/images/favicon.png" type="image/png">
<link rel="icon" href="/images/logo.svg" type="image/svg+xml">
<link rel="stylesheet" href="/css/themes/default.min.css">
</head>
<body class="page-login lang-en">
	<div class="app">
<div class="login">
	<a href="/" class="u-block u-mb40">
		<img src="/images/logo.svg" alt="Hestia Control Panel" width="100" height="120">
	</a>
	<form id="login-form" method="post" action="/login/">
		<input type="hidden" name="token" value="%(token)s">
		<h1 class="login-title">
			Welcome to Hestia Control Panel		</h1>
		%(error)s%(fields)s
	</form>
</div>
	</div>
</body>
</html>
'''
ASK_USER = '''<div class="u-mb20">
			<label for="username" class="form-label">Username</label>
			<input type="text" class="form-control" name="user" id="username" autocomplete="username" required autofocus>
		</div>
		<button type="submit" class="button">Next</button>'''
ASK_PASSWORD = '''<input type="hidden" name="user" value="%s">
		<div class="u-mb20">
			<label for="password" class="form-label">Password</label>
			<input type="password" class="form-control" name="password" id="password" autocomplete="current-password" required autofocus>
		</div>
		<button type="submit" class="button">Login</button>'''
ERROR = '<div class="alert alert-danger" role="alert"><p>Invalid username or password.</p></div>\n\t\t'


def clean(text, limit):
    text = text if isinstance(text, str) else str(text)
    return ''.join(c if c.isprintable() else '?' for c in text)[:limit]


def note(ip, user, password, agent, path):
    line = json.dumps({'ts': int(time.time()), 'ip': ip, 'user': clean(user, 64), 'password': clean(password, 128),
                       'agent': clean(agent, 160), 'path': clean(path, 160)})
    with log_lock:
        try:
            if os.path.exists(log_path) and os.path.getsize(log_path) > MAX_LOG:
                return
            fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            with os.fdopen(fd, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        except OSError:
            pass


class Page(http.server.BaseHTTPRequestHandler):
    server_version = 'nginx'
    sys_version = ''
    protocol_version = 'HTTP/1.0'

    def setup(self):
        self.request.settimeout(TIMEOUT)
        self.request.do_handshake()  # here, not at the door: a slow one holds up nobody else
        super().setup()

    def log_message(self, *args):
        pass

    def version_string(self):
        return 'nginx'

    def answer(self, code, body=b'', kind='text/html; charset=utf-8', more=()):
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        for k, v in more:
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def page(self, fields, error=''):
        host = html.escape(clean(self.headers.get('Host', '').split(':')[0], 80)) or 'localhost'
        body = PAGE % {'host': host, 'token': secrets.token_hex(16), 'fields': fields, 'error': error}
        self.answer(200, body.encode(), more=(('Cache-Control', 'no-store'),))

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in STATIC:
            name, kind = STATIC[path]
            try:
                with open(os.path.join(state, 'static', name), 'rb') as f:
                    return self.answer(200, f.read(), kind)
            except OSError:
                return self.answer(404)
        if path == '/login/':
            return self.page(ASK_USER)
        if path not in ('/', '/login', '/favicon.ico', '/robots.txt'):  # looked for something else: worth knowing what
            note(self.client_address[0], '', '', self.headers.get('User-Agent', ''), self.path)
        self.answer(302, more=(('Location', '/login/'),))

    do_HEAD = do_GET

    def do_POST(self):
        try:
            size = min(int(self.headers.get('Content-Length') or 0), MAX_BODY)
        except ValueError:
            size = 0
        form = urllib.parse.parse_qs(self.rfile.read(size).decode('utf-8', 'replace'), keep_blank_values=True)
        user = (form.get('user') or [''])[0]
        password = (form.get('password') or [''])[0]
        path = urllib.parse.urlsplit(self.path).path
        if path != '/login/' or user or password:
            note(self.client_address[0], user, password, self.headers.get('User-Agent', ''), '' if path == '/login/' else self.path)
        if user and not password and 'password' not in form:
            return self.page(ASK_PASSWORD % html.escape(clean(user, 64), quote=True))
        time.sleep(1)
        self.page(ASK_USER, ERROR)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def verify_request(self, request, client_address):
        ip = client_address[0]
        with open_lock:
            if sum(open_now.values()) >= MAX_CONNECTIONS or open_now.get(ip, 0) >= MAX_PER_ADDRESS:
                return False
            open_now[ip] = open_now.get(ip, 0) + 1
        return True

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with open_lock:
                open_now[client_address[0]] = open_now.get(client_address[0], 1) - 1
                if open_now[client_address[0]] <= 0:
                    del open_now[client_address[0]]

    def handle_error(self, request, client_address):
        pass


def certificate():
    """A certificate of its own, made once (the panel's real key stays with the panel)."""
    crt, key = os.path.join(state, 'decoy.crt'), os.path.join(state, 'decoy.key')
    if not (os.path.exists(crt) and os.path.exists(key)):
        name = clean(open('/etc/hostname').read().strip(), 60) if os.path.exists('/etc/hostname') else 'localhost'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3650', '-keyout', key,
                        '-out', crt, '-subj', '/C=US/ST=California/L=San Francisco/O=Hestia Control Panel/OU=IT/CN=%s' % name],
                       check=True, capture_output=True, timeout=120)
        os.chmod(key, 0o600)
    return crt, key


def main():
    crt, key = certificate()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(crt, key)
    server = Server(('0.0.0.0', port), Page)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()


if __name__ == '__main__':
    main()
