#!/usr/bin/python3
"""The website check (BezearOps > Website check): this server's own websites, looked at for weak spots.

Once a week every website here is opened the way a visitor's browser would: its front page, the pages it
links to and the files behind them, at most PAGES of them, one at a time. Two depths, set per website:

    look   only opens pages. What is looked for: files that should not be public, pages without HTTPS,
           passwords sent in the clear, cookies and headers without their protection, error pages that
           tell too much, listed folders.
    try    also puts harmless marks into the search boxes and the parts of addresses a visitor can change,
           and looks whether they come back as code, reach the database or lead away from the site.

Never, at either depth: a form that sends something (POST), a link whose name says it changes something
(delete, log out, buy), a sign-in, a guess at a password, more than one request at a time to a website.
A website that answers slowly or with errors is left alone for that run.

Websites that build their pages in the browser are also opened in a real one (hcp_webview), where there is one
on this server: up to VIEWS pages, not signed in. Whatever such a page tries to send is refused on the way.

A file is called public only when the website hands out the very bytes that lie in its folder, or an answer
that can be nothing else. The traps' own paths (v-change-sys-web-decoy) are left out: they are meant to be
found. The visits come from this server itself, so nothing about the websites leaves it.

Kept in /var/lib/hestia-webcheck/found.db: the depth of each website, and the findings with when each was
first and last seen. Never what a public file holds."""
import concurrent.futures
import glob
import hashlib
import html
import html.parser
import http.client
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import stat
import threading
import time
import urllib.parse

import hcp_webview as view

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
CONF = os.path.join(HESTIA, 'conf', 'website-check.conf')
HOME = '/var/lib/hestia-webcheck'
LOCK = '/run/hestia-website-check.lock'
AGENT = 'BezearOps website check'
LEVELS = ('high', 'medium', 'low')
MODES = ('off', 'look', 'try')
PAGES = 60                # pages opened per website
VIEWS = 25                # pages opened in the browser per website
REQUESTS = {'look': 220, 'try': 520, 'view': 900}
SECONDS = {'look': 240, 'try': 480, 'view': 180}
PAUSE = 0.12              # between two requests to one website
BODY = 1_500_000
AT_ONCE = 4               # websites looked at side by side
WINDOWS = threading.Semaphore(2)     # ... and in the browser
OVERDUE = 9 * 86400
AWAY = 'hcp-check.invalid'  # (a name that can never exist)

# what can be found: level, name, what it means, what to do
CHECKS = {
    'secret-file': ('high', 'A file with passwords or keys is public', 'Anybody who knows or guesses the address can download it.',
                    'Move it out of the public folder, then change every password and key in it: it may have been downloaded already.'),
    'database-copy': ('high', 'A copy of a database is public', 'Anybody who guesses the address gets everything in it.',
                      'Move it out of the public folder. If it held accounts, their passwords have to be changed.'),
    'git': ('high', "The site's Git folder is public", 'The whole code and its history can be downloaded, with any password ever saved in it.',
            'Move the .git folder out of the public folder, and change every password that was ever in the code.'),
    'install-page': ('high', 'An installation page is open', 'Whoever opens it first can set the site up as their own.', 'Finish the installation, or remove the site.'),
    'debug-page': ('high', "A page for developers is public", "It shows the program's settings or its inner state, often with keys.", "Turn the program's debug mode off, or let only yourself reach this page."),
    'password-clear': ('high', 'A password is sent without encryption', 'Anybody between the visitor and the server can read it.', 'Let the form and its page use https:// only.'),
    'cors': ('high', 'Other websites can read what a signed-in visitor sees', 'The site tells browsers that any website may read its answers, with the visitor signed in.', 'Name the websites that may do this, instead of answering with whoever asks.'),
    'code-echo': ('high', 'Text from an address comes back as code', "With a prepared link, somebody could run their own script in a visitor's browser, as this site.", 'Escape what comes from the visitor before it is put on the page.'),
    'database-error': ('high', 'Text from an address reaches the database', 'A quotation mark in the address breaks the database question, a sign that it can be rewritten.', 'Use prepared statements instead of putting the text into the question.'),
    'file-read': ('high', 'An address can open files of the server', 'A path put into the address made the site hand out a file from outside its folder.', 'Allow only names from a fixed list, never a path from the visitor.'),
    'template': ('high', 'Text from an address is run as a template', 'The site worked out a sum that was put into the address, so it would run more than that.', 'Hand the text to the template as a value, never as part of the template.'),
    'secret-answer': ('high', 'The site hands out passwords or secrets', 'An answer to its own pages holds them, for anybody who asks and without a sign-in.', 'Leave these fields out of the answer, then change the passwords and keys in question.'),
    'archive': ('medium', 'A packed copy or backup is public', 'It may hold the code and settings of the site. If it is meant as a download, set this aside.', 'Move it out of the public folder.'),
    'log-file': ('medium', 'A log file is public', 'Logs tell how the server is built, and often hold names and addresses.', 'Move it out of the public folder.'),
    'server-info': ('medium', 'A page with the server\'s settings is public', 'It shows versions, folders and settings to anybody.', 'Delete it, or let only yourself reach it.'),
    'folder-list': ('medium', 'A folder shows its files', 'Anybody can see and download everything in it.', 'Turn the listing off for this folder.'),
    'no-https': ('medium', 'The site also works without encryption', 'A visit over http:// is answered instead of being sent to https://. If Cloudflare sends visitors on by itself, set this aside.', 'Turn on "Force HTTPS" for the website in the panel.'),
    'no-certificate': ('medium', 'The site has no HTTPS', 'What visitors read and send can be read and changed on the way.', "Turn on SSL with a Let's Encrypt certificate for the website in the panel."),
    'mixed': ('medium', 'A page loads code without encryption', 'Somebody on the way could change that code. Most browsers block it, so a part of the page may be missing.', 'Load it over https://.'),
    'password-address': ('medium', 'A password ends up in the address', 'The form puts it into the address, so it stays in the history and in logs.', 'Send the form with method="post".'),
    'cookie': ('medium', 'A sign-in cookie lacks its protection', 'Without Secure it can be sent unencrypted, and without HttpOnly a script on the page can read it.', 'Set Secure and HttpOnly where the program makes the cookie.'),
    'frame-login': ('medium', 'A page with a sign-in can be shown inside another website', 'Another website could lay its own buttons over it and make a visitor press them.', "Send the header Content-Security-Policy: frame-ancestors 'self'."),
    'error-detail': ('medium', 'An error page tells too much', "It shows the program's folders and code.", "Turn the program's debug mode off."),
    'redirect': ('medium', 'An address can send visitors to another website', 'A link that starts with your name can lead to a false page.', 'Send visitors on only to addresses of your own.'),
    'header-echo': ('medium', 'Text from an address gets into the answer\'s headers', 'With a prepared link, somebody could set cookies for this site.', 'Take line breaks out of what comes from the visitor.'),
    'sources': ('low', 'The readable source code of the scripts is public', 'Easier to study for everybody. Harmless when nothing secret is in it.', 'Build the site without source maps, or do not upload the .map files.'),
    'api-list': ('low', 'A list of everything the site\'s interface can do is public', 'Useful for developers, and for somebody looking for a way in.', 'Turn it off, or let only yourself reach it.'),
    'wp-names': ('low', 'WordPress tells its account names', 'Half of what is needed to sign in.', 'Turn off the list of users in a security plugin.'),
    'form-token': ('low', 'A form may accept entries sent from another website', 'No hidden one-time value was seen in it. The program may protect it in another way.', 'Put a one-time value into the form, and check it.'),
    'cookie-site': ('low', 'A sign-in cookie does not say who may send it', 'Browsers decide by themselves when SameSite is missing.', 'Set SameSite=Lax where the program makes the cookie.'),
    'outside-script': ('low', 'Code from another website runs on the pages', 'If that website is broken into, its code changes yours too.', 'Keep a copy on your own site, or add an integrity value.'),
    'hsts': ('low', 'Browsers are not told to always use HTTPS', 'The first visit can still go unencrypted.', 'Turn on "HSTS" for the website in the panel.'),
    'nosniff': ('low', 'Browsers may guess what a file is', 'An uploaded picture could be taken for a page.', 'Send the header X-Content-Type-Options: nosniff.'),
    'frame': ('low', 'The pages can be shown inside another website', 'Another website could show yours as its own.', "Send the header Content-Security-Policy: frame-ancestors 'self'."),
    'csp': ('low', 'Nothing limits which code may run', 'A content policy would stop most injected scripts.', 'Send a Content-Security-Policy header. Try it out first: a wrong one stops parts of the site.'),
    'version': ('low', 'The site tells which versions it runs', 'Makes it easier to pick a fitting attack.', 'Turn off the version in the server or the program.'),
}

RISKY_LINK = re.compile(r'(?i)(?:^|[^a-z])(log-?_?(?:out|off)|sign-?_?(?:out|off)|delete|del|remove|destroy|drop|erase|clear|purge|unsubscribe|subscribe|cancel|confirm|verify|activate|deactivate|approve|'
                        r'reject|accept|decline|buy|purchase|checkout|order|pay|donate|cart|add-to-[a-z-]+|add|create|new|edit|update|save|send|submit|vote|like|follow|reset|install|upgrade|cron|run|start|stop|'
                        r'restart|import|export|download|token|nonce|action|do|cmd|exec)(?![a-z])')
NOT_PAGES = re.compile(r'(?i)\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|css|js|mjs|map|json|xml|txt|woff2?|ttf|otf|eot|mp[34]|m4[av]|webm|ogg|wav|mov|avi|pdf|zip|gz|tgz|rar|7z|exe|msi|dmg|apk|iso|docx?|xlsx?|pptx?|csv|ics)$')
SESSION = re.compile(r'(?i)sess|(?:^|[^a-z])sid(?:$|[^a-z])|auth|token|jwt|login|remember|logged')
NOT_SESSION = re.compile(r'(?i)csrf|xsrf|consent|theme|lang')
TOKEN = re.compile(r'(?i)csrf|xsrf|token|nonce|authenticity|_wpnonce|__requestverification|form_?key|captcha|state')
TRACE = re.compile(r'Traceback \(most recent call last\)|<b>(?:Fatal error|Parse error|Warning|Notice|Deprecated)</b>:.{0,400}? in <b>/|\bat [\w.$<>]+ \(/[^)\n]+\.[jt]s:\d+:\d+\)|Whoops, looks like something went wrong|'
                   r'DJANGO_SETTINGS_MODULE|Werkzeug Debugger|<title>Action Controller: Exception|Stack trace:\s*(?:<br ?/?>)?\s*#0 /|in /home/[\w./-]+\.php(?: on line|:)\s*\d+', re.S)
SQL_ERROR = re.compile(r"(?i)you have an error in your sql syntax|warning: mysqli?_|unclosed quotation mark after|quoted string not properly terminated|pg_query\(\)|psql: error|PSQLException|unterminated quoted string at or near|"
                       r"syntax error at or near \"|SQLITE_ERROR|sqlite3\.OperationalError|near \"[^\"]{0,40}\": syntax error|SQLSTATE\[\w+\]|ORA-\d{5}|psycopg2?\.errors|MySqlException|unrecognized token: \"")
FILEISH = re.compile(r'(?i)^(?:file|filename|path|page|template|tpl|doc|document|include|inc|view|folder|dir|load|lang|locale|theme|src)$')
URLISH = re.compile(r'(?i)^(?:next|url|uri|to|goto|go|redirect|redirect_?ur[il]|redirect_?to|return|return_?ur[il]|return_?to|continue|dest|destination|back|callback|target|out|link)$')

# fields no answer to a stranger should hold (keys meant for the browser, like a map key, are not told)
SECRET_FIELD = re.compile(r'"((?:hashed_?|user_?|admin_?|db_?|smtp_?)?pass(?:word|wd)(?:_?hash)?|secret(?:_?key)?|client_?secret|private_?key|reset_?token|totp_?secret|mfa_?secret|ssn)"\s*:\s*"(?!\*+")([^"\s]{6,})"', re.I)

# asked for by name: path, what the answer has to look like, what it then is. For programs that answer by
# themselves and have no public folder to look into.
ASK = [
    ('/.git/HEAD', r'\Aref: refs/|\A[0-9a-f]{40}\s*\Z', 'git'),
    ('/.env', r'(?m)\A(?!\s*<)(?:.*\n)*?[A-Z][A-Z0-9_]{2,}\s*=\s*\S', 'secret-file'),
    ('/.env.local', r'(?m)\A(?!\s*<)(?:.*\n)*?[A-Z][A-Z0-9_]{2,}\s*=\s*\S', 'secret-file'),
    ('/.env.production', r'(?m)\A(?!\s*<)(?:.*\n)*?[A-Z][A-Z0-9_]{2,}\s*=\s*\S', 'secret-file'),
    ('/.htpasswd', r'\A[^\s:<]{1,60}:(?:\$|\{SHA\})', 'secret-file'),
    ('/.npmrc', r'_authToken\s*=', 'secret-file'),
    ('/.vscode/sftp.json', r'"password"\s*:', 'secret-file'),
    ('/docker-compose.yml', r'(?m)^services:\s*$', 'secret-file'),
    ('/wp-config.php.bak', r'DB_PASSWORD', 'secret-file'),
    ('/phpinfo.php', r'<title>(?:PHP [\d.]+ - )?phpinfo\(\)', 'server-info'),
    ('/info.php', r'<title>(?:PHP [\d.]+ - )?phpinfo\(\)', 'server-info'),
    ('/server-status', r'Apache Server Status for', 'server-info'),
    ('/metrics', r'(?m)^# (?:HELP|TYPE) \w+', 'server-info'),
    ('/actuator/env', r'"propertySources"', 'debug-page'),
    ('/debug/pprof/', r'Types of profiles available', 'debug-page'),
    ('/_profiler/', r'Symfony Profiler', 'debug-page'),
    ('/telescope/requests', r'<title>Telescope', 'debug-page'),
    ('/rails/info/routes', r'<title>Routes', 'debug-page'),
    ('/console', r'Werkzeug|EVALEX', 'debug-page'),
    ('/wp-content/debug.log', r'PHP (?:Warning|Notice|Fatal|Deprecated)', 'log-file'),
    ('/storage/logs/laravel.log', r'(?m)^\[\d{4}-\d\d-\d\d.{9,20}\] \w+\.[A-Z]+:', 'log-file'),
    ('/openapi.json', r'"openapi"\s*:\s*"3', 'api-list'),
    ('/swagger.json', r'"swagger"\s*:\s*"2', 'api-list'),
    ('/api/openapi.json', r'"openapi"\s*:\s*"3', 'api-list'),
    ('/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D', r'"__schema"\s*:\s*\{', 'api-list'),
    ('/wp-admin/install.php', r'name="weblog_title"', 'install-page'),
    ('/wp-admin/setup-config.php', r'setup-config\.php\?step=', 'install-page'),
    ('/installation/index.php', r'(?i)joomla.{0,200}install', 'install-page'),
    ('/wp-json/wp/v2/users', r'\A\s*\[\s*\{"id":\d+,"name":', 'wp-names'),
]


class Fail(Exception):
    pass


class Stop(Exception):
    """This website is left alone for the rest of the run."""


# --- the websites -----------------------------------------------------------------------------

def _pairs(line):
    return dict(re.findall(r"(\w+)='([^']*)'", line))


def _read(path, most=2_000_000):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read(most)
    except OSError:
        return ''


def websites():
    """[{SITE, USER, ADDR, SSL, ROOTS, CONFS}] of every website that is not suspended."""
    here = {}
    for p in glob.glob(os.path.join(HESTIA, 'data', 'ips', '*')):
        ip = os.path.basename(p)
        here[ip] = ip
        nat = _pairs(_read(p)).get('NAT')
        if nat:
            here[nat] = ip
    out = []
    for p in sorted(glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'web.conf'))):
        user = os.path.basename(os.path.dirname(p))
        home = '/home/%s' % user
        for line in _read(p).splitlines():
            r = _pairs(line)
            d = r.get('DOMAIN', '').lower()
            if not re.fullmatch(r'[a-z0-9.-]{3,253}', d) or r.get('SUSPENDED') == 'yes':
                continue
            confs = os.path.join(home, 'conf', 'web', d)
            roots = {r.get('CUSTOM_DOCROOT') or os.path.join(home, 'web', d, 'public_html')}
            out.append({'SITE': d, 'USER': user, 'ADDR': here.get(r.get('IP', ''), r.get('IP', '')), 'SSL': r.get('SSL') == 'yes',
                        'ROOTS': sorted(x.rstrip('/') for x in roots), 'CONFS': confs})
    return out


def decoys(confs):
    """The paths of this website that are traps: never asked for, never told as a find."""
    out = set()
    for p in glob.glob(os.path.join(confs, 'nginx*_hestia_decoy')):
        out |= set(re.findall(r'location = "([^"]+)"', _read(p)))
    return out


# --- visiting ---------------------------------------------------------------------------------

class Answer:
    def __init__(self, status, headers, body, path):
        self.status, self.headers, self.body, self.path = status, headers, body, path
        self.kind = (self.head('content-type') or '').split(';')[0].strip().lower()

    def head(self, name):
        return next((v for k, v in self.headers if k.lower() == name), '')

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self):
        return self.body.decode('utf-8', 'replace')

    @property
    def is_page(self):
        return self.kind in ('text/html', 'application/xhtml+xml')


class Visitor:
    """One website, one request at a time, straight to this server (not around over the internet)."""

    def __init__(self, site, addr, tls=True, mode='look', ports=(80, 443), pause=PAUSE, traps=()):
        self.site, self.addr, self.tls, self.ports, self.pause, self.traps = site, addr, tls, ports, pause, traps
        self.left, self.until, self.trouble, self.sent = REQUESTS[mode], time.monotonic() + SECONDS[mode], 0, 0
        self.context = ssl.create_default_context()
        self.context.check_hostname = False     # (behind Cloudflare the certificate here may be Cloudflare's own; the outside view checks certificates)
        self.context.verify_mode = ssl.CERT_NONE

    def get(self, path, tls=None, most=BODY, **headers):
        """GET, never followed on. PATH is taken as it is, escaped where it has to be."""
        tls = self.tls if tls is None else tls
        if self.left <= 0 or time.monotonic() > self.until:
            raise Stop('')
        path = urllib.parse.quote(path or '/', safe="/?&=%:;,+$@!~*'()[]#-._").split('#')[0]
        if urllib.parse.unquote(path.split('?')[0]) in self.traps:
            return Answer(404, [], b'', path)
        self.left -= 1
        self.sent += 1
        time.sleep(self.pause)
        port = self.ports[1 if tls else 0]
        c = http.client.HTTPConnection(self.addr, port, timeout=15)
        try:
            c.connect()
            if tls:
                c.sock = self.context.wrap_socket(c.sock, server_hostname=self.site)
            c.putrequest('GET', path, skip_host=True, skip_accept_encoding=True)
            for k, v in {'Host': self.site, 'User-Agent': AGENT, 'Accept': 'text/html,*/*;q=0.8', 'Connection': 'close', **{k.replace('_', '-'): v for k, v in headers.items()}}.items():
                c.putheader(k, v)
            c.endheaders()
            r = c.getresponse()
            body, end = b'', time.monotonic() + 20
            while len(body) < most and time.monotonic() < end:
                part = r.read(min(65536, most - len(body)))
                if not part:
                    break
                body += part
            a = Answer(r.status, r.getheaders(), body, path)
        except (OSError, http.client.HTTPException, ValueError) as e:
            self.trouble += 1
            if self.trouble >= 4:
                raise Stop('it did not answer (%s)' % (type(e).__name__)) from None
            return Answer(0, [], b'', path)
        finally:
            c.close()
        if a.status in (429, 502, 503, 504):
            self.trouble += 1
            if self.trouble >= 4:
                raise Stop('it answered with error %d, so it was left alone' % a.status)
        elif a.status < 500:
            self.trouble = 0
        return a


class Page(html.parser.HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.loads, self.base, self.form = [], [], [], '', None
        try:
            self.feed(text)
            self.close()
        except Exception:       # (a page can be broken in any way)
            pass

    def handle_starttag(self, tag, attrs):
        a = {k: v or '' for k, v in reversed(attrs)}
        if tag == 'base' and a.get('href') and not self.base:
            self.base = a['href']
        elif tag in ('a', 'area') and a.get('href'):
            self.links.append(a['href'])
        elif tag == 'form':
            self.form = {'METHOD': a.get('method', 'get').strip().lower() or 'get', 'ACTION': a.get('action', ''), 'INPUTS': []}
            self.forms.append(self.form)
        elif tag in ('input', 'select', 'textarea', 'button') and self.form is not None:
            self.form['INPUTS'].append((a.get('name', ''), a.get('type', tag if tag != 'input' else 'text').lower(), a.get('value', '')))
        elif tag == 'script' and a.get('src'):
            self.loads.append(('script', a['src'], bool(a.get('integrity'))))
        elif tag == 'link' and a.get('href') and 'stylesheet' in a.get('rel', '').lower():
            self.loads.append(('style', a['href'], bool(a.get('integrity'))))
        elif tag == 'iframe' and a.get('src'):
            self.loads.append(('frame', a['src'], True))

    def handle_endtag(self, tag):
        if tag == 'form':
            self.form = None


def cookie(line):
    first, *rest = [p.strip() for p in line.split(';')]
    flags = {p.split('=')[0].strip().lower(): p.split('=', 1)[1].strip().lower() if '=' in p else 'yes' for p in rest if p}
    return first.split('=')[0].strip(), first.partition('=')[2], flags


# --- the public folder ------------------------------------------------------------------------

EXAMPLE = re.compile(r'(?i)(?:example|sample|dist|template|tpl)')
SKIP_DIRS = {'node_modules', 'vendor', '.well-known', 'cache', '.cache', 'wp-includes', '3rdparty'}


def _kind_of(name, rel):
    n = name.lower()
    if EXAMPLE.search(n):
        return ''
    if n == '.env' or n.startswith('.env.') or n in ('.htpasswd', '.npmrc', '.pypirc', '.netrc', '.pgpass', '.my.cnf', 'id_rsa', 'id_ed25519', 'credentials.json', 'secrets.yml', 'secrets.json', 'sftp-config.json') or n.endswith(('.pem', '.key', '.p12', '.pfx', '.kdbx')):
        return 'secret-file'
    if re.search(r'\.(?:php|inc|ini|conf|cnf|yml|yaml|json|py|rb|js|config)(?:\.(?:bak|old|orig|save|swp|copy|\d+)|~|_bak|_old)$', n) or re.fullmatch(r'(?:wp-)?config(?:uration)?\.(?:txt|bak|old)', n):
        return 'secret-file'
    if re.search(r'\.(?:sql|dump|sqlite3?|db|mdb)(?:\.(?:gz|zip|bz2|xz))?$', n):
        return 'database-copy'
    if re.search(r'\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar)$', n) and rel.count('/') <= 1 and re.search(r'(?i)back-?up|bak|old|copy|www|site|html|web|src|source|code|private|admin|db|data|full|\d{4}', n):
        return 'archive'
    if re.search(r'(?:^|[._-])(?:error|debug|access|php_errors?|npm-debug|laravel)[^/]*\.log$|^error_log$', n):
        return 'log-file'
    return ''


def _holds(kind, head):
    """Whether what lies in the file is what its name says (HEAD: its beginning)."""
    if not head.strip():
        return ''
    if kind == 'secret-file':
        if re.search(rb'-----BEGIN [A-Z ]*PRIVATE KEY', head) or head[:4] in (b'\x03\xd9\xa2\x9a',):
            return kind
        if b'-----BEGIN CERTIFICATE' in head or b'-----BEGIN PUBLIC' in head:
            return ''
        return kind if re.search(rb'(?i)pass(?:word|wd)?|secret|key|token|auth|dsn|\$(?:2[aby]|apr1|6)\$|://[^/\s:]+:[^@\s]+@', head) else ''
    if kind == 'database-copy':
        if head[:2] in (b'\x1f\x8b', b'PK', b'BZ') or head[:6] == b'\xfd7zXZ\x00' or head[:15] == b'SQLite format 3' or head[:5] == b'PGDMP':
            return kind
        return kind if re.search(rb'(?i)insert\s+into|^COPY \S+ .*FROM stdin', head, re.M) else ''     # (a plan of empty tables is no copy)
    return kind


def folder_finds(roots, traps, most=60000):
    """[(path on the website, kind, file)] of what lies in the public folder and should not be handed out."""
    out, seen = [], 0
    for root in roots:
        if os.path.islink(root) or not os.path.isdir(root):
            continue
        for d, dirs, files in os.walk(root):
            rel = os.path.relpath(d, root).replace(os.sep, '/')
            rel = '' if rel == '.' else rel + '/'
            if '.git' in dirs and os.path.isfile(os.path.join(d, '.git', 'HEAD')):
                out.append(('/' + rel + '.git/HEAD', 'git', os.path.join(d, '.git', 'HEAD')))
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not (x.startswith('.') and x != '.vscode')) if rel.count('/') < 6 else []
            for f in sorted(files):
                seen += 1
                if seen > most:
                    return out
                kind = _kind_of(f, rel + f)
                php = not kind and f.lower().endswith('.php') and rel.count('/') <= 1
                if (not kind and not php) or '/' + rel + f in traps:
                    continue
                p = os.path.join(d, f)
                try:
                    with open(os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)), 'rb') as h:
                        if not stat.S_ISREG(os.fstat(h.fileno()).st_mode):
                            continue
                        head = h.read(300 if php else 200_000)
                except OSError:
                    continue
                if php:
                    if re.fullmatch(rb'\s*<\?(?:php)?\s*phpinfo\s*\([^)]*\)\s*;?\s*(?:\?>)?\s*', head):
                        out.append(('/' + rel + f, 'server-info', p))
                elif _holds(kind, head):
                    out.append(('/' + rel + f, kind, p))
                if len(out) >= 60:
                    return out
    return out


# --- one website ------------------------------------------------------------------------------

class Check:
    def __init__(self, visitor, mode='look', roots=(), certificate=True, browser=None, others=None):
        self.browser, self.others = browser, others or {}       # (OTHERS: {name: a new Visitor of another website here})
        self.views, self.refused, self.partial, self.opened, self.seen, self.shapes, self.shells = 0, 0, browser is not None, set(), {'/'}, {}, []
        self.v, self.mode, self.roots, self.certificate = visitor, mode, roots, certificate
        self.found = {}         # {check: {place: what was seen there}}
        self.pages, self.assets, self.inputs, self.sends, self.note = 0, [], {}, set(), ''
        self.logins, self.front, self.plain, self.scripted = set(), None, None, False
        self.mark = 'hcp' + secrets.token_hex(4)

    def add(self, check, place, seen=''):
        assert check in CHECKS
        places = self.found.setdefault(check, {})
        if place not in places and len(places) < 25:
            places[place[:300]] = re.sub(r'[\x00-\x1f\x7f]+', ' ', str(seen))[:200]

    # where an address on a page leads
    def _to(self, page, base, href):
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(urllib.parse.urljoin('%s://%s%s' % ('https' if self.v.tls else 'http', self.v.site, page), base or ''), href.strip()))
            return u if u.scheme in ('http', 'https') and u.hostname else None
        except ValueError:
            return None

    def _own(self, u):
        return u.hostname in (self.v.site, 'www.' + self.v.site)

    def run(self):
        try:
            self._start()
            self._crawl()
            self._files()
            self._ask()
            self._listed()
            self._render()
            if self.mode == 'try':
                self._try()
        except Stop as e:
            self.note = str(e) or ('' if self.pages else 'the time for it ran out')
        self._sum_up()
        return self

    def _start(self):
        a = self.v.get('/')
        self.front = a
        if a.status == 0:
            raise Stop('it did not answer')
        if self.v.tls:
            p = self.plain = self.v.get('/', tls=False)
            if p.status == 200:
                self.add('no-https', '/', 'http:// answered with a page')
        elif not self.certificate:
            self.add('no-certificate', '/')
        # a page that is not there: what does the website say then?
        self.nowhere = self.v.get('/%s-not-here' % self.mark)
        self._errors(self.nowhere)
        r = self.v.get('/', Origin='https://' + AWAY)
        if AWAY in r.head('access-control-allow-origin') and r.head('access-control-allow-credentials').lower() == 'true':
            self.add('cors', '/', 'Access-Control-Allow-Origin: https://' + AWAY)

    def _errors(self, a):
        m = TRACE.search(a.text) if a.kind.startswith('text/') or 'json' in a.kind else None
        if m:
            self.add('error-detail', a.path.replace(self.mark, 'any-page'), html.unescape(re.sub(r'<[^>]+>', '', m[0])))

    def _crawl(self):
        todo, seen = ['/'], self.seen
        for u in re.findall(r'<loc>\s*([^<\s]+)\s*</loc>', self.v.get('/sitemap.xml').text)[:PAGES]:
            u = self._to('/', '', html.unescape(u))
            if u and self._own(u):
                todo.append(u.path or '/')
        hops = {}
        while todo and self.pages < PAGES:
            path = todo.pop(0)
            a = self.front if path == '/' and self.pages == 0 and not hops else self.v.get(path)
            if a.status in (301, 302, 303, 307, 308):
                u = self._to(path, '', a.head('location'))
                if u and self._own(u) and hops.get(path, 0) < 3:
                    n = (u.path or '/') + ('?' + u.query if u.query else '')
                    if n not in seen and not RISKY_LINK.search(urllib.parse.unquote(n)):
                        seen.add(n)
                        hops[n] = hops.get(path, 0) + 1
                        todo.insert(0, n)
                self._cookies(a, path)
                continue
            self._cookies(a, path)
            self._errors(a)
            if not a.is_page or a.status >= 400:
                continue
            if self.pages and self.nowhere.status == 200 and a.body in (self.front.body, self.nowhere.body):
                self.shells.append(path)
                continue        # (a program that answers every address with the same page)
            self.pages += 1
            self.opened.add(path)
            self.scripted = self.scripted or '<script' in a.text.lower()      # (the front page may only send on to another)
            page = Page(a.text)
            self._page(path, a.text, page)
            todo += self._links(path, page)

    def _links(self, path, page):
        """The pages of this website a page leads to, that were not met before."""
        out = []
        for href in page.links:
            u = self._to(path, page.base, href)
            if not u or not self._own(u) or NOT_PAGES.search(u.path):
                continue
            n = (u.path or '/') + ('?' + u.query if u.query else '')
            self._inputs(u.path or '/', urllib.parse.parse_qsl(u.query, keep_blank_values=True))
            if n in self.seen or len(n) > 400 or RISKY_LINK.search(urllib.parse.unquote(n)):
                continue
            shape = re.sub(r'\d+', '#', u.path) + '?' + ','.join(sorted(k for k, _ in urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
            self.shapes[shape] = self.shapes.get(shape, 0) + 1
            if self.shapes[shape] > 4:
                continue
            self.seen.add(n)
            out.append(n)
        return out

    # --- in a real browser ---
    def _render(self):
        """The pages as the browser builds them: the front page, and those only the browser gets to see."""
        if not self.browser:
            return
        if not self.scripted:
            self.partial = False        # (nothing for a browser to do)
            return
        v = self.v
        def again(o):
            return Visitor(o.site, o.addr, o.tls, 'view', o.ports, min(o.pause, 0.04), o.traps)
        trip = view.Trip({v.site: again(v), **{n: again(o) for n, o in self.others.items() if n != v.site}})
        start, looks = '%s://%s' % ('https' if v.tls else 'http', v.site), set()
        with WINDOWS:
            context, stuck = None, 0
            try:
                context = self.browser.begin(trip)
                todo = ['/'] + self.shells
                while todo and self.views < VIEWS and not trip.over:
                    path = todo.pop(0)
                    try:
                        r = self.browser.open(context, start + path)
                    except view.Stuck:
                        stuck += 1
                        if stuck == 3:
                            break
                        self.browser.end(context)
                        context = None
                        context = self.browser.begin(trip)
                        continue
                    if not r:
                        continue
                    try:
                        u = urllib.parse.urlsplit(r['url'])
                    except ValueError:
                        continue
                    if u.hostname and not self._own(u):
                        continue
                    if u.path:
                        path = u.path + ('?' + u.query if u.query else '')     # (where it ended up)
                        self.seen.add(path)
                    self.views += 1
                    look = hashlib.sha256(re.sub(r'\d+', '#', r['html']).encode()).digest()
                    if look in looks:
                        continue        # (its "not found" page, or a sign-in in front of everything)
                    looks.add(look)
                    page = Page(r['html'])
                    self._page(path, r['html'], page)
                    if path not in self.opened:
                        self.opened.add(path)
                        self.pages += 1
                    todo += self._links(path, page)
                if self.mode == 'try':
                    self._try_view(context, start, trip)
                self.partial = bool(trip.over) or stuck == 3
            except (view.Broken, view.Stuck):
                self.partial = True
            finally:
                if context:
                    self.browser.end(context)
        self.refused = len(trip.refused)
        self._answers(trip)

    def _answers(self, trip):
        """What the pages fetched for themselves."""
        asked = set()
        for name, a in trip.answers:
            if name != self.v.site:
                continue        # (another website here is looked at on its own)
            path = a.path.split('?')[0]
            self._cookies(a, path)
            self._errors(a)
            if 'json' not in a.kind:
                continue
            m = SECRET_FIELD.search(a.text)
            if m and a.status == 200:
                self.add('secret-answer', path, 'the field "%s"' % m[1])      # (its name only)
            if path not in asked and len(asked) < 5:
                asked.add(path)
                r = self.v.get(a.path, Origin='https://' + AWAY)
                if AWAY in r.head('access-control-allow-origin') and r.head('access-control-allow-credentials').lower() == 'true':
                    self.add('cors', path, 'Access-Control-Allow-Origin: https://' + AWAY)

    def _try_view(self, context, start, trip):
        """A mark that is no code, but would stand on the page as an element of its own if code could."""
        for (path, names), pairs in list(self.inputs.items())[:15]:
            for name in names[:3]:
                if trip.over:
                    return
                r = self.browser.open(context, start + self._with(path, pairs, name, self.mark + '<hcpx>1</hcpx>'))
                if r and r['mark']:
                    self.add('code-echo', '%s?%s=' % (path, name), 'became part of the page')

    def _cookies(self, a, path):
        for line in a.all('set-cookie'):
            name, value, flags = cookie(line)
            if not value or not SESSION.search(name) or NOT_SESSION.search(name) or flags.get('max-age') == '0':
                continue
            missing = [w for w, k in (('Secure', 'secure'), ('HttpOnly', 'httponly')) if k not in flags and not (k == 'secure' and not self.v.tls)]
            if missing:
                self.add('cookie', name, 'without %s (set by %s)' % (' and '.join(missing), path))
            if 'samesite' not in flags:
                self.add('cookie-site', name, 'set by %s' % path)

    def _page(self, path, text, page):
        for kind, src, whole in page.loads:
            u = self._to(path, page.base, src)
            if not u:
                continue
            if u.scheme == 'http' and self.v.tls:
                self.add('mixed', path, u.geturl())
            if not self._own(u):
                if kind == 'script' and not whole:
                    self.add('outside-script', u.hostname, 'on %s' % path)
            elif kind == 'script' and u.path not in self.assets:
                self.assets.append(u.path)
        for f in page.forms:
            u = self._to(path, page.base, f['ACTION'] or path)
            secret = any(t == 'password' for _, t, _ in f['INPUTS'])
            if secret:
                self.logins.add(path)
                if not self.v.tls or (u and u.scheme == 'http'):
                    self.add('password-clear', path, u.geturl() if u else '')
                if f['METHOD'] == 'get' and f['ACTION']:
                    self.add('password-address', path)
            if f['METHOD'] == 'post':
                self.sends.add((u.path if u else '', tuple(n for n, _, _ in f['INPUTS'])))
                if f['ACTION'] and u and self._own(u) and not any(TOKEN.search(n) for n, _, _ in f['INPUTS']):
                    self.add('form-token', path, 'form to %s' % (u.path or '/'))
            elif f['METHOD'] == 'get' and u and self._own(u) and not secret:
                self._inputs(u.path or '/', [(n, v or 'a') for n, t, v in f['INPUTS'] if n and t not in ('submit', 'button', 'reset', 'file', 'image')])

    def _inputs(self, path, pairs):
        if pairs and len(self.inputs) < 80 and not RISKY_LINK.search(urllib.parse.unquote(path + '?' + '&'.join(k for k, _ in pairs))):
            self.inputs.setdefault((path, tuple(sorted({k for k, _ in pairs}))), pairs)

    def _files(self):
        for path, kind, file in folder_finds(self.roots, self.v.traps):
            a = self.v.get(urllib.parse.quote(path), most=65536)
            if a.status != 200:
                continue
            if kind == 'server-info':
                if re.search(r'<title>(?:PHP [\d.]+ - )?phpinfo\(\)', a.text):
                    self.add(kind, path)
                continue
            try:
                with open(file, 'rb') as f:
                    head = f.read(len(a.body))
            except OSError:
                continue
            if a.body and head == a.body:       # the very bytes: no page that only says "not found" in its own way
                self.add(kind, path, '%s bytes' % format(os.path.getsize(file), ','))

    def _ask(self):
        known = {p for places in self.found.values() for p in places}
        for path, like, kind in ASK:
            if path in known or path.split('?')[0] in self.v.traps:
                continue
            a = self.v.get(path, most=300_000)
            if a.status == 200 and a.body != self.nowhere.body and re.search(like, a.text):
                self.add(kind, path.split('?')[0])
        for path in self.assets[:6]:
            a = self.v.get(path + '.map', most=60_000)
            if a.status == 200 and not a.is_page and re.search(r'\A\s*\{.{0,300}?"(?:version|sources|mappings)"\s*:', a.text, re.S):
                self.add('sources', path + '.map')

    def _listed(self):
        dirs = []
        for p in self.assets + ['/uploads/x', '/files/x', '/backup/x', '/wp-content/uploads/x']:
            d = p.rsplit('/', 1)[0] + '/'
            if d != '/' and d not in dirs:
                dirs.append(d)
        for d in dirs[:8]:
            a = self.v.get(d, most=100_000)
            if a.status == 200 and re.search(r'<title>(?:Index of /|Directory listing for /|Listing directory /)', a.text):
                self.add('folder-list', d)

    # --- only for websites set to "try" ---
    def _with(self, path, pairs, name, value):
        done, out = False, []
        for k, v in pairs:
            if k == name and not done:
                v, done = value, True
            out.append((k, v))
        return path + '?' + urllib.parse.urlencode(out, quote_via=urllib.parse.quote)

    def _try(self):
        tried = 0
        for (path, names), pairs in list(self.inputs.items()):
            for name in names:
                if tried >= 40:
                    return
                tried += 1
                was = next(v for k, v in pairs if k == name)
                self._one(path, pairs, name, was)

    def _one(self, path, pairs, name, was):
        place = '%s?%s=' % (path, name)
        m = self.mark
        a = self.v.get(self._with(path, pairs, name, m + '<i>"\'{{7*191}}${7*191}'))
        if a.is_page and m + '<i>"' in a.text:
            self.add('code-echo', place, 'came back unchanged')
        if m in a.text and re.search(re.escape(m) + r'.{0,40}?1337', a.text, re.S):
            self.add('template', place, '7*191 came back as 1337')
        if SQL_ERROR.search(a.text) or a.status >= 500:
            # one quotation mark breaks it, two (a harmless pair) do not: only then it is the mark that got through
            one, two = self.v.get(self._with(path, pairs, name, was + "'")), self.v.get(self._with(path, pairs, name, was + "''"))
            e = SQL_ERROR.search(one.text)
            if e and not SQL_ERROR.search(two.text):
                self.add('database-error', place, e[0])
        self._errors(a)
        if URLISH.match(name) or re.match(r'(?:https?:)?//|/', was):
            for to in ('https://%s/' % AWAY, '//%s/' % AWAY):
                r = self.v.get(self._with(path, pairs, name, to))
                try:
                    host = urllib.parse.urlsplit(urllib.parse.urljoin('https://%s/' % self.v.site, r.head('location'))).hostname
                except ValueError:
                    host = ''
                if r.status in (301, 302, 303, 307, 308) and host == AWAY:
                    self.add('redirect', place, 'Location: ' + r.head('location'))
                    break
        if FILEISH.match(name) or re.search(r'\.\w{2,4}$', was):
            for to in ('../../../../../../../../etc/os-release', '/etc/os-release'):
                r = self.v.get(self._with(path, pairs, name, to))
                if re.search(r'(?m)^PRETTY_NAME=|\bPRETTY_NAME=(?:"|&quot;)', r.text):
                    self.add('file-read', place, 'gave out /etc/os-release')
                    break
        r = self.v.get(self._with(path, pairs, name, m + '\r\nX-Hcp-Check: ' + m))
        if r.head('x-hcp-check') == m:
            self.add('header-echo', place)

    def _sum_up(self):
        a = self.front
        if not a or not a.status or not a.is_page or a.status >= 400:
            return
        policy = ' '.join(a.all('content-security-policy')).lower()
        if self.v.tls and not a.head('strict-transport-security'):
            self.add('hsts', '/')
        if a.head('x-content-type-options').lower() != 'nosniff':
            self.add('nosniff', '/')
        if 'frame-ancestors' not in policy and not a.head('x-frame-options'):
            for p in sorted(self.logins)[:5]:
                self.add('frame-login', p)
            if not self.logins:
                self.add('frame', '/')
        if 'script-src' not in policy and 'default-src' not in policy:
            self.add('csp', '/')
        for h in ('server', 'x-powered-by', 'x-aspnet-version', 'x-generator'):
            if re.search(r'\d+\.\d', a.head(h)):
                self.add('version', h, a.head(h))


# --- keeping ----------------------------------------------------------------------------------

def conf_on():
    return "ON='yes'" in _read(CONF)


def set_on(on):
    with open(os.open(CONF + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
        f.write("ON='%s'\n" % ('yes' if on else 'no'))
    os.replace(CONF + '.new', CONF)


def connect(path=None):
    path = path or os.path.join(HOME, 'found.db')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS sites (site TEXT PRIMARY KEY, user TEXT, mode TEXT DEFAULT 'look', at INTEGER DEFAULT 0, took REAL DEFAULT 0, pages INTEGER DEFAULT 0,
            sent INTEGER DEFAULT 0, posts INTEGER DEFAULT 0, depth TEXT DEFAULT '', note TEXT DEFAULT '', views INTEGER DEFAULT 0, refused INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS found (site TEXT, id TEXT, places TEXT, first INTEGER, last INTEGER, gone INTEGER DEFAULT 0, fine TEXT DEFAULT '', fine_at INTEGER DEFAULT 0,
            fine_for TEXT DEFAULT '[]', told TEXT DEFAULT '[]', PRIMARY KEY (site, id));
        CREATE TABLE IF NOT EXISTS runs (at INTEGER PRIMARY KEY, took REAL, sites INTEGER, whole INTEGER);
    ''')
    if 'views' not in [r[1] for r in db.execute('PRAGMA table_info(sites)')]:       # (made before there was a browser)
        db.execute('ALTER TABLE sites ADD COLUMN views INTEGER DEFAULT 0')
        db.execute('ALTER TABLE sites ADD COLUMN refused INTEGER DEFAULT 0')
    return db


TRIED = ('code-echo', 'database-error', 'file-read', 'template', 'redirect', 'header-echo')


def store(db, s, c, now, took):
    """What was found on website S (a Check C). Returns what to tell: urgent, and not told before."""
    tell = []
    site = s['SITE']
    db.execute('UPDATE sites SET user = ?, at = ?, took = ?, pages = ?, sent = ?, posts = ?, depth = ?, note = ?, views = ?, refused = ? WHERE site = ?',
               (s['USER'], now, round(took, 1), c.pages, c.v.sent, len(c.sends), c.mode, c.note[:200], c.views, c.refused, site))
    before = {r[0]: r for r in db.execute('SELECT id, gone, fine, fine_for, told FROM found WHERE site = ?', (site,))}
    for k, places in c.found.items():
        b = before.get(k)
        # set aside for the places it had then: a new one brings it back
        fine = b[2] if b and b[2] and set(places) <= set(json.loads(b[3])) else ''
        told = set(json.loads(b[4])) if b else set()
        new = [p for p in places if p not in told]
        if CHECKS[k][0] == 'high' and new and not fine:
            tell.append({'SITE': site, 'USER': s['USER'], 'ID': k, 'PLACES': new})
        told = json.dumps(sorted(told | set(new))[-200:])
        data = json.dumps(places, separators=(',', ':'))
        if b:
            db.execute('UPDATE found SET places = ?, last = ?, first = CASE WHEN gone THEN ? ELSE first END, gone = 0, fine = ?, told = ? WHERE site = ? AND id = ?', (data, now, now, fine, told, site, k))
        else:
            db.execute('INSERT INTO found (site, id, places, first, last, told) VALUES (?, ?, ?, ?, ?, ?)', (site, k, data, now, now, told))
    if not c.note and not c.partial:      # (a website that was not looked at to the end keeps what it had)
        for k, b in before.items():
            if k not in c.found and not b[1] and (c.mode == 'try' or k not in TRIED):
                db.execute('UPDATE found SET gone = ?, told = ? WHERE site = ? AND id = ?', (now, '[]', site, k))
    db.execute('DELETE FROM found WHERE gone > 0 AND gone < ?', (now - 60 * 86400,))
    db.commit()
    return tell


def _alert(tell, first):
    import hcp_lookalike as la
    if not tell:
        return
    root, host = la._root_user(), socket.gethostname()
    title = 'Website check: %d urgent on %s' % (len(tell), host)
    text = '\n\n'.join('%s: %s\n%s\n%s\nWhat to do: %s' % (t['SITE'], CHECKS[t['ID']][1], '\n'.join(t['PLACES'][:5]), CHECKS[t['ID']][2], CHECKS[t['ID']][3]) for t in tell[:25])
    try:
        to = la._contact(root)
        if to:
            la._send(to, title, ('The first check found:' if first else 'New since the last check:') + '\n\n' + text + ('\n\n... and %d more' % (len(tell) - 25) if len(tell) > 25 else '')
                     + '\n\nEverything is in BezearOps under Website check.')
    except Exception:
        pass
    try:
        la._notify(root, 'Website check: %d urgent' % len(tell), '<p>%s</p>' % '<br>'.join(html.escape('%s: %s' % (t['SITE'], CHECKS[t['ID']][1])) for t in tell[:10]))
        import hcp_events as ev
        db, now = ev.connect(), int(time.time())
        for t in tell[:50]:
            ev.add(db, now, 'kit', 'website-check', account=t['USER'] or root, actor='website check', detail='%s: %s (%s)' % (t['SITE'], CHECKS[t['ID']][1], ', '.join(t['PLACES'][:3])), merge=False)
        db.commit()
        db.close()
    except Exception:
        pass


def sync(db, sites):
    """The table of websites as they are now; one that is gone takes its findings with it."""
    names = {s['SITE'] for s in sites}
    for s in sites:
        db.execute('INSERT INTO sites (site, user) VALUES (?, ?) ON CONFLICT (site) DO UPDATE SET user = excluded.user', (s['SITE'], s['USER']))
    for n in [r[0] for r in db.execute('SELECT site FROM sites') if r[0] not in names]:
        db.execute('DELETE FROM sites WHERE site = ?', (n,))
        db.execute('DELETE FROM found WHERE site = ?', (n,))
    db.commit()


def look(s, mode, browser=None, others=None, **how):
    began = time.time()
    v = visitor(s, mode, **how)
    return s, Check(v, mode, s['ROOTS'], s['SSL'], browser, others).run(), time.time() - began


def visitor(s, mode, **how):
    return Visitor(s['SITE'], s['ADDR'], s['SSL'], mode, traps=decoys(s['CONFS']) if s.get('CONFS') else (), **how)


class Gone:
    """In place of a browser that did not start."""

    def begin(self, trip):
        raise view.Broken('')


def partners(s, sites, modes, **how):
    """The other websites here that pages of S may read from: its interface often has a name of its own, like
    api.example.com for www.example.com. Of the same account only, and none that is left out."""
    base = s['SITE'].split('.')[-2:]
    return {o['SITE']: visitor(o, 'look', **how) for o in sites if o['SITE'] != s['SITE'] and o['USER'] == s['USER'] and o['SITE'].split('.')[-2:] == base and modes.get(o['SITE']) != 'off' and re.match(r'api|backend|data|cdn|static|assets', o['SITE'])}


def run(only=None, now=None, tell=True, say=lambda t: None, sites=None, db=None, browser=None, **how):
    now, began = int(now or time.time()), time.time()
    own, db, mine = db is None, db or connect(), None
    try:
        sites = websites() if sites is None else sites
        sync(db, sites)
        modes = dict(db.execute('SELECT site, mode FROM sites'))
        if only and only not in modes:
            raise Fail('no such website: %s' % only)
        todo = [s for s in sites if (s['SITE'] == only if only else modes[s['SITE']] != 'off')]
        first = not db.execute('SELECT 1 FROM runs').fetchone()
        news, count = [], 0
        if browser is None and own and view.find():
            try:
                browser = mine = view.Browser()
            except Exception as e:      # (then the check goes without, and what only the browser saw stays as it was)
                say('The browser could not be started (%s): %s' % (type(e).__name__, e))
                browser = Gone()
        with concurrent.futures.ThreadPoolExecutor(AT_ONCE) as pool:
            jobs = {pool.submit(look, s, modes[s['SITE']] if modes[s['SITE']] != 'off' else 'look', browser, partners(s, sites, modes, **how) if browser else None, **how): s for s in todo}
            for j in concurrent.futures.as_completed(jobs):
                s = jobs[j]
                try:
                    s, c, took = j.result()
                except Exception as e:      # one website never stops the others
                    db.execute('UPDATE sites SET at = ?, note = ? WHERE site = ?', (now, 'the check itself failed (%s)' % type(e).__name__, s['SITE']))
                    db.commit()
                    say('%s: failed (%s: %s)' % (s['SITE'], type(e).__name__, e))
                    continue
                news += store(db, s, c, now, took)
                count += len(c.found)
                say('%s: %d pages, %d findings%s' % (s['SITE'], c.pages, len(c.found), ', ' + c.note if c.note else ''))
        db.execute('INSERT OR REPLACE INTO runs VALUES (?, ?, ?, ?)', (now, round(time.time() - began, 1), len(todo), 0 if only else 1))
        db.execute('DELETE FROM runs WHERE at < ?', (now - 400 * 86400,))
        db.commit()
        if tell:
            _alert(sorted(news, key=lambda t: t['SITE']), first)
        return {'SITES': len(todo), 'FOUND': count, 'NEW': len(news)}
    finally:
        if mine:
            mine.close()
        if own:
            db.close()


def busy():
    import fcntl
    try:
        with open(LOCK, 'w') as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except OSError:
        return True


def listing(db=None, sites=None):
    out = {'ON': 'yes' if conf_on() else 'no', 'BUSY': 'no', 'LAST': None, 'OVERDUE': 'no', 'BROWSER': 'yes' if view.find() else 'no', 'SITES': [], 'FOUND': []}
    own, db = db is None, db or connect()
    try:
        if own:
            out['BUSY'] = 'yes' if busy() else 'no'
        sync(db, websites() if sites is None else sites)
        for r in db.execute('SELECT site, user, mode, at, pages, sent, posts, depth, note, views, refused FROM sites ORDER BY site'):
            out['SITES'].append(dict(zip(('SITE', 'USER', 'MODE', 'AT', 'PAGES', 'SENT', 'POSTS', 'DEPTH', 'NOTE', 'VIEWS', 'REFUSED'), r)))
        for site, k, places, first, last, gone, fine, fine_at in db.execute('SELECT site, id, places, first, last, gone, fine, fine_at FROM found'):
            if k in CHECKS:
                c = CHECKS[k]
                out['FOUND'].append({'KEY': site + '|' + k, 'SITE': site, 'ID': k, 'LEVEL': c[0], 'NAME': c[1], 'WHY': c[2], 'FIX': c[3], 'PLACES': json.loads(places), 'FIRST': first, 'LAST': last,
                                     'GONE': gone, 'FINE': fine, 'FINE_AT': fine_at})
        order = list(CHECKS)
        out['FOUND'].sort(key=lambda f: (LEVELS.index(f['LEVEL']), order.index(f['ID']), f['SITE']))
        r = db.execute('SELECT at, took, sites FROM runs WHERE whole ORDER BY at DESC LIMIT 1').fetchone()
        if r:
            out.update(LAST={'AT': r[0], 'TOOK': r[1], 'SITES': r[2]}, OVERDUE='yes' if out['ON'] == 'yes' and time.time() - r[0] > OVERDUE else 'no')
    finally:
        if own:
            db.close()
    return out


def mark(key, state, by='', db=None):
    own, db = db is None, db or connect()
    try:
        site, _, k = key.partition('|')
        n = db.execute('UPDATE found SET fine = ?, fine_at = ? WHERE site = ? AND id = ?', ((by or 'root')[:60] if state == 'fine' else '', int(time.time()), site, k)).rowcount
        db.execute("UPDATE found SET fine_for = (SELECT json_group_array(key) FROM json_each(found.places)) WHERE site = ? AND id = ?", (site, k))
        db.commit()
        if not n:
            raise Fail('no such finding')
    finally:
        if own:
            db.close()


def set_mode(site, mode, db=None, sites=None):
    if mode not in MODES:
        raise Fail('the depth is off, look or try')
    own, db = db is None, db or connect()
    try:
        sync(db, websites() if sites is None else sites)
        if not db.execute('UPDATE sites SET mode = ? WHERE site = ?', (mode, site)).rowcount:
            raise Fail('no such website: %s' % site)
        db.commit()
    finally:
        if own:
            db.close()
