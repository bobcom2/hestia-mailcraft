#!/usr/bin/python3
"""A real browser for the website check (hcp_webcheck): many websites are programs that build their pages
in the browser, so what the server hands out is an empty shell.

A website's code is a stranger's code, and here it runs on the server itself. So:

  * the browser is Chrome or Chromium with its own sandbox on, run by a user that owns nothing (USER) and
    with a profile that is thrown away;
  * it has one way out, the gate (Gate, one for each website): a proxy in this process that opens every
    connection itself. It passes GET, to that website and to the ones it may read from, and nothing else: no form, no other
    address, no port of this server, no WebSocket. Names are not looked up by the browser at all;
  * what passes goes through the same Visitor as the rest of the check: one request at a time to a website,
    with an end, and never a trap;
  * it is steered over a pipe, not over a port that others on this server could reach.

Pictures, films and fonts are answered with nothing: they show nothing of interest and cost the most."""
import http.server
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

USER = 'hestia-webview'
BROWSERS = ('/opt/google/chrome/chrome', '/usr/lib/chromium/chromium', '/usr/lib/chromium-browser/chromium-browser')     # (not a snap: that one can't run as another user)
ASSET = 12_000_000
PAGE = 3_000_000
IDLE = 6                  # seconds a page gets to become quiet
NOTHING = ('image', 'video', 'audio', 'font', 'track', 'manifest', 'object', 'embed')
NOT_WANTED = re.compile(r'(?i)\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp[34]|m4[av]|webm|ogg|wav|mov|avi|pdf|zip|gz)$')
HOP = {'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'upgrade', 'trailer', 'te', 'proxy-authenticate', 'proxy-connection', 'alt-svc', 'strict-transport-security', 'public-key-pins'}
PASS = ('Accept', 'Accept-Language', 'Cookie', 'Referer', 'Origin', 'Authorization', 'X-Requested-With')


class Broken(Exception):
    """The browser can't be used."""


class Stuck(Exception):
    """A page that never comes to rest. It holds up every other page of its window: go on in a new one."""


def find():
    return next((b for b in BROWSERS if os.access(b, os.X_OK)), '')


# --- the gate ---------------------------------------------------------------------------------

class Trip:
    """One website while its pages are open in the browser: who may be visited, and what was seen."""

    def __init__(self, visitors):
        self.visitors = visitors        # {name: Visitor}
        self.lock = threading.Lock()    # (one request at a time)
        self.kept, self.answers, self.refused, self.outside, self.over = {}, [], [], set(), ''


class Gate(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, tls, trip=None):
        self.tls, self.trip = tls, trip or Trip({})
        super().__init__(('127.0.0.1', 0), Pass)
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()

    def handle_error(self, request, client_address):
        pass

    def stop(self):
        self.shutdown()
        self.server_close()

    @staticmethod
    def paper(folder):
        cert, key = os.path.join(folder, 'gate.pem'), os.path.join(folder, 'gate.key')
        r = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '3', '-subj', '/CN=gate.invalid'],
                           capture_output=True, env=dict(os.environ, MSYS_NO_PATHCONV='1'))
        if r.returncode:
            raise Broken('no certificate for the gate')
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        os.remove(key)
        return tls


class Pass(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 60
    name, secure = '', False

    def log_message(self, *a):
        pass

    def _no(self, code=403):
        self.close_connection = True
        try:
            self.send_response_only(code)
            self.send_header('Content-Length', '0')
            self.send_header('Connection', 'close')
            self.end_headers()
        except OSError:
            pass

    def do_CONNECT(self):
        name, _, port = self.path.rpartition(':')
        name = name.lower()
        if self.name or port != '443' or name not in self.server.trip.visitors:
            self._outside(name)
            return self._no()
        self.send_response_only(200)
        self.end_headers()
        try:
            self.connection.settimeout(self.timeout)
            self.connection = self.server.tls.wrap_socket(self.connection, server_side=True)
        except (OSError, ValueError):
            self.close_connection = True
            return
        self.rfile, self.wfile = self.connection.makefile('rb', -1), self.connection.makefile('wb', 0)
        self.name, self.secure = name, True
        self.close_connection = False

    def _outside(self, name):
        if len(self.server.trip.outside) < 50:
            self.server.trip.outside.add(name[:100])

    def _any(self):
        path, name, secure, trip = self.path, self.name, self.secure, self.server.trip
        if not secure:
            u = urllib.parse.urlsplit(path)
            name = (u.hostname or '').lower()
            path = (u.path or '/') + ('?' + u.query if u.query else '')
            if u.scheme != 'http' or (u.port or 80) != 80:
                return self._no()
        if name not in trip.visitors:
            self._outside(name)
            return self._no()
        if self.command != 'GET' or self.headers.get('Upgrade') or self.headers.get('Content-Length', '0') != '0' or self.headers.get('Transfer-Encoding'):
            if self.command != 'OPTIONS' and len(trip.refused) < 200:
                trip.refused.append((self.command, name, path.split('?')[0][:200]))
            return self._no()
        kind = self.headers.get('Sec-Fetch-Dest', '')
        if kind in NOTHING or NOT_WANTED.search(path.split('?')[0]) or 'text/event-stream' in self.headers.get('Accept', ''):
            return self._give(204, [], b'')
        with trip.lock:
            a = trip.kept.get((secure, name, path))
            if not a:
                try:
                    a = trip.visitors[name].get(path, tls=secure, most=ASSET, **{k: self.headers[k] for k in PASS if self.headers.get(k)})
                except Exception as e:      # (Stop: enough for this website)
                    trip.over = str(e) or 'enough'
                    return self._no(503)
                if kind in ('script', 'style') or a.kind in ('text/css', 'text/javascript', 'application/javascript'):
                    trip.kept[(secure, name, path)] = a
                elif len(trip.answers) < 300:
                    trip.answers.append((name, a))
        self._give(a.status or 502, [(k, v) for k, v in a.headers if k.lower() not in HOP], a.body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _any

    def _give(self, code, headers, body):
        try:
            self.send_response_only(code)
            for k, v in headers:
                self.send_header(k, v)
            if code not in (204, 304):
                self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if code not in (204, 304):
                self.wfile.write(body)
        except (OSError, ValueError):
            self.close_connection = True


# --- the browser ------------------------------------------------------------------------------

START = """import fcntl, os, sys
r, w = (fcntl.fcntl(int(x), fcntl.F_DUPFD, 20) for x in sys.argv[1:3])
os.dup2(r, 3); os.dup2(w, 4)
os.closerange(5, 64)
os.execv(sys.argv[3], sys.argv[3:])"""

READ = """(() => { const n = document.getElementsByTagName('hcpx').length; return JSON.stringify({ url: location.href, mark: n, html: (document.documentElement ? document.documentElement.outerHTML : '').slice(0, %d) }) })()""" % PAGE


def _account():
    """The user the browser runs as: made when it is first needed, with no home, no shell, no group of others."""
    import pwd
    try:
        return pwd.getpwnam(USER)
    except KeyError:
        r = subprocess.run(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', USER], capture_output=True, text=True)
        if r.returncode:
            raise Broken('no user for the browser') from None
        return pwd.getpwnam(USER)


def _quiet(events, frame, loader):
    """True when the page has nothing more to fetch: the one asked for, or the one it went on to."""
    now = None
    for e in events:
        if e['method'] == 'Inspector.targetCrashed':
            return True
        p = e['params']
        if p.get('frameId') != frame:
            continue
        if p.get('name') == 'init' or p.get('loaderId') == loader and now is None:
            now, quiet = p.get('loaderId'), False
        if now and p.get('name') == 'networkIdle' and p.get('loaderId') == now:
            quiet = True
    return bool(now) and quiet and any(e['params'].get('loaderId') == loader for e in events)


class Browser:
    def __init__(self, path=''):
        self.path = path or find()
        if not self.path:
            raise Broken('there is no browser here')
        self.folder = tempfile.mkdtemp(prefix='hcp-webview-')
        self.process, self.gate = None, None
        self.lock, self.news = threading.Lock(), threading.Condition()
        self.count, self.said, self.events, self.dead = 0, {}, {}, False
        try:
            self.tls = Gate.paper(self.folder)
            self.gate = Gate(self.tls)      # (leads nowhere: for whatever the browser wants by itself)
            self._start()
            self.call('Browser.setDownloadBehavior', {'behavior': 'deny'})
        except BaseException:
            self.close()
            raise

    def _start(self):
        profile = os.path.join(self.folder, 'profile')
        os.mkdir(profile, 0o700)
        args = ['--headless=new', '--user-data-dir=' + profile, '--proxy-server=http://127.0.0.1:%d' % self.gate.server_port, '--proxy-bypass-list=<-loopback>',
                '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1', '--ignore-certificate-errors', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--disable-quic',
                '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-component-update', '--disable-domain-reliability', '--disable-sync', '--disable-extensions',
                '--disable-default-apps', '--disable-gpu', '--disable-dev-shm-usage', '--disable-breakpad', '--mute-audio', '--block-new-web-contents', '--deny-permission-prompts', '--password-store=basic',
                '--window-size=1280,1000', '--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable']
        r1, w1 = os.pipe()      # to the browser
        r2, w2 = os.pipe()      # from it
        quiet = {'stdin': subprocess.DEVNULL, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
        try:
            if os.name == 'nt':     # (tests on a PC)
                import msvcrt
                hs = [msvcrt.get_osfhandle(f) for f in (r1, w2)]
                for h in hs:
                    os.set_handle_inheritable(h, True)
                si = subprocess.STARTUPINFO(lpAttributeList={'handle_list': hs})
                self.process = subprocess.Popen([self.path, '--remote-debugging-pipe', '--remote-debugging-io-pipes=%d,%d' % tuple(hs)] + args + ['about:blank'], startupinfo=si, close_fds=True, **quiet)
            else:
                who = {}
                if os.geteuid() == 0:
                    u = _account()
                    os.chmod(self.folder, 0o711)
                    os.chown(profile, u.pw_uid, u.pw_gid)
                    who = {'user': u.pw_uid, 'group': u.pw_gid, 'extra_groups': []}
                self.process = subprocess.Popen([sys.executable, '-I', '-c', START, str(r1), str(w2), self.path, '--remote-debugging-pipe'] + args + ['about:blank'], pass_fds=(r1, w2), cwd='/',
                                                env={'PATH': '/usr/bin:/bin', 'HOME': profile, 'XDG_RUNTIME_DIR': profile, 'TMPDIR': profile, 'LANG': 'C.UTF-8'}, start_new_session=True, **who, **quiet)
        finally:
            os.close(r1)
            os.close(w2)
        self.to, self.back = w1, r2
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self):
        rest = b''
        while True:
            try:
                part = os.read(self.back, 1 << 20)
            except OSError:
                part = b''
            if not part:
                break
            *whole, rest = (rest + part).split(b'\0')
            for m in whole:
                try:
                    m = json.loads(m)
                except ValueError:
                    continue
                if m.get('method') == 'Page.javascriptDialogOpening':
                    try:
                        self._send('Page.handleJavaScriptDialog', {'accept': False}, m.get('sessionId'))
                    except Broken:
                        pass
                with self.news:
                    if 'id' in m:
                        self.said[m['id']] = m
                    elif m.get('method') in ('Page.lifecycleEvent', 'Inspector.targetCrashed'):
                        self.events.setdefault(m.get('sessionId'), []).append(m)
                    self.news.notify_all()
        with self.news:
            self.dead = True
            self.news.notify_all()

    def _send(self, method, params, session):
        with self.lock:
            self.count += 1
            n = self.count
            data = json.dumps({'id': n, 'method': method, 'params': params or {}, **({'sessionId': session} if session else {})}).encode() + b'\0'
            try:
                while data:
                    data = data[os.write(self.to, data):]
            except OSError:
                raise Broken('the browser is gone') from None
        return n

    def call(self, method, params=None, session=None, limit=15):
        n, end = self._send(method, params, session), time.monotonic() + limit
        with self.news:
            while n not in self.said:
                if self.dead or not self.news.wait(max(0, end - time.monotonic())) and time.monotonic() >= end:
                    raise Broken('the browser is gone' if self.dead else 'the browser did not answer')
            m = self.said.pop(n)
        if 'error' in m:
            raise ValueError(m['error'].get('message', '')[:200])
        return m.get('result', {})

    def begin(self, trip):
        """A window of its own for one website: nothing it keeps is seen by the next one."""
        gate = Gate(self.tls, trip)
        try:
            return self.call('Target.createBrowserContext', {'disposeOnDetach': True, 'proxyServer': 'http://127.0.0.1:%d' % gate.server_port, 'proxyBypassList': '<-loopback>'})['browserContextId'], gate
        except BaseException:
            gate.stop()
            raise

    def end(self, context):
        try:
            self.call('Target.disposeBrowserContext', {'browserContextId': context[0]}, limit=5)
        except (Broken, ValueError):
            pass
        finally:
            context[1].stop()

    def open(self, context, url):
        """{url, html, mark} once the page has become quiet, or None when it could not be opened."""
        s, target = None, self.call('Target.createTarget', {'url': 'about:blank', 'browserContextId': context[0]})['targetId']
        try:
            s = self.call('Target.attachToTarget', {'targetId': target, 'flatten': True})['sessionId']
            self.call('Page.enable', session=s)
            self.call('Network.enable', session=s)
            self.call('Network.setBypassServiceWorker', {'bypass': True}, s)
            self.call('Page.setLifecycleEventsEnabled', {'enabled': True}, s)
            r = self.call('Page.navigate', {'url': url}, s, 20)
            if r.get('errorText'):
                return None
            end, loader = time.monotonic() + IDLE, r.get('loaderId')
            with self.news:
                while not _quiet(self.events.get(s, []), r.get('frameId'), loader):
                    if self.dead or time.monotonic() >= end:
                        break
                    self.news.wait(max(0.01, end - time.monotonic()))
            time.sleep(0.25)
            frame = self.call('Page.getFrameTree', session=s, limit=4)['frameTree']['frame']['id']
            # (a world of its own: the page can't change what its outerHTML says there)
            world = self.call('Page.createIsolatedWorld', {'frameId': frame}, s, 4)['executionContextId']
            r = self.call('Runtime.evaluate', {'expression': READ, 'contextId': world, 'returnByValue': True}, s, 8)
            return json.loads(r['result']['value'])
        except (ValueError, KeyError):
            return None
        except Broken:
            if self.dead:
                raise
            if s:
                self._send('Page.crash', {}, s)
            raise Stuck('') from None
        finally:
            try:
                self.call('Target.closeTarget', {'targetId': target}, limit=3)
            except (Broken, ValueError):
                pass
            with self.news:
                self.events.clear() if len(self.events) > 200 else None

    def close(self):
        if self.process:
            try:
                self._send('Browser.close', {}, None)
                self.process.wait(4)
            except (Broken, subprocess.TimeoutExpired):
                pass
            try:
                os.killpg(self.process.pid, signal.SIGKILL) if os.name != 'nt' else self.process.kill()
            except OSError:
                pass
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                pass
            for f in ('to', 'back'):
                try:
                    os.close(getattr(self, f))
                except (OSError, AttributeError):
                    pass
            self.process = None
        if self.gate:
            self.gate.stop()
            self.gate = None
        for _ in range(5):
            shutil.rmtree(self.folder, ignore_errors=True)
            if not os.path.exists(self.folder):
                break
            time.sleep(0.4)
