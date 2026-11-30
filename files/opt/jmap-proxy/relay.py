"""Personal accounts: mailboxes on other mail servers (Gmail, Yahoo, another provider's IMAP),
relayed for who is signed in to MailCraft, which in a browser can reach no mail server itself.

- Whether a mailbox of this server may have them is its administrator's choice (Hestia's
  v-change-mailcraft-accounts writes POLICY_FILE): off unless it was turned on for the server,
  the mail domain or the mailbox.
- What a personal account is (its address, servers, user name and password) is kept in a file
  of its owner's, sealed with a key made from the owner's own password here: it is read only
  while they are signed in, and not at all once that password has changed.
- The account is served as a JMAP account of the plain kind (RFC 8621), from any IMAP server:
  an email is named by where it lies (mailbox, UIDVALIDITY, UID), lies in one mailbox, and is
  its own thread. Nothing here needs more of a server than IMAP4rev1; MOVE and UIDPLUS are used
  where a server has them.
- Only real mail servers are connected to: a name that resolves to public addresses, the ports
  of IMAP and of mail submission, always encrypted, the certificate checked.
"""
import asyncio
import email
import email.header
import email.policy
import hashlib
import hmac
import imaplib
import ipaddress
import json
import logging as log
import os
import re
import secrets
import socket
import ssl
import time
from datetime import datetime, timezone
from email.utils import getaddresses

import aiosmtplib

from jmap import errors
from jmap.account.storage import FileBlobMixin
from jmap.account.imap.imap_utf7 import imap_utf7_decode, imap_utf7_encode

POLICY_FILE = os.getenv('RELAY_POLICY_FILE', '/etc/jmap-proxy/relay-policy')
STORE = os.getenv('RELAY_DIR', '/var/lib/jmap-proxy/relay')
MOST_ACCOUNTS = 10
# What one request may take: the web server in front gives up at 100 s (Cloudflare: 524)
BUDGET = 45
WAIT = 40
CHUNK = 400
IMAP_PORTS = {993: 'tls', 143: 'starttls'}
SMTP_PORTS = {465: 'tls', 587: 'starttls'}
ADDRESS = re.compile(r'^[^\s@"<>:*!]+@[^\s@"<>:*!]+\.[^\s@"<>:*!]+$')
# (A long list of UIDs is one line, and MOVE is younger than this Python's imaplib)
imaplib._MAXLINE = max(imaplib._MAXLINE, 20000000)
imaplib.Commands.setdefault('MOVE', ('SELECTED',))
HOST = re.compile(r'^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')


class Refused(Exception):
    """Something of a personal account can't be done, with why, in words for its owner."""


# ---------------------------------------------------------------------------------------------
# Whether a mailbox may have personal accounts

def allowed(address):
    """The administrator's choice for `address`: what is said for the mailbox, else for its mail
    domain, else for the server; and no where nothing is said."""
    address = address.lower()
    domain = address.rpartition('@')[2]
    said = {}
    try:
        with open(POLICY_FILE) as f:
            for line in f:
                part = line.split()
                if len(part) == 2 and part[0] == 'server':
                    said['server'] = part[1]
                elif len(part) == 3 and part[0] == 'domain' and part[1].lower() == domain:
                    said['domain'] = part[2]
                elif len(part) == 3 and part[0] == 'mailbox' and part[1].lower() == address:
                    said['mailbox'] = part[2]
    except OSError:
        return False
    for level in ('mailbox', 'domain', 'server'):
        if said.get(level) in ('yes', 'no'):
            return said[level] == 'yes'
    return False


def stamp():
    """A value that changes when the policy or anybody's personal accounts do."""
    out = []
    for path in (POLICY_FILE, STORE):
        try:
            out.append(os.stat(path).st_mtime_ns)
        except OSError:
            out.append(0)
    return tuple(out)


# ---------------------------------------------------------------------------------------------
# The file of an owner's personal accounts, sealed with their password

def _keys(password, salt):
    key = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=64)
    return key[:32], key[32:]


def _stream(key, nonce, length):
    blocks = (hmac.new(key, nonce + i.to_bytes(8, 'big'), 'sha256').digest() for i in range((length + 31) // 32))
    return b''.join(blocks)[:length]


def seal(password, data):
    """`data` (bytes) as a JSON-ready dict only `password` opens: a key made from the password
    (scrypt), the bytes under a keystream of HMAC-SHA256 in counter mode, and an HMAC-SHA256
    over salt, nonce and what is written (nothing changed in the file goes unnoticed)."""
    salt, nonce = os.urandom(16), os.urandom(16)
    enc, mac = _keys(password, salt)
    body = bytes(a ^ b for a, b in zip(data, _stream(enc, nonce, len(data))))
    tag = hmac.new(mac, salt + nonce + body, 'sha256').digest()
    return {'v': 1, 'salt': salt.hex(), 'nonce': nonce.hex(), 'body': body.hex(), 'tag': tag.hex()}


def unseal(password, sealed):
    """What `seal` was given; None when it isn't this password's, or was changed."""
    try:
        salt, nonce = bytes.fromhex(sealed['salt']), bytes.fromhex(sealed['nonce'])
        body, tag = bytes.fromhex(sealed['body']), bytes.fromhex(sealed['tag'])
    except (KeyError, TypeError, ValueError):
        return None
    enc, mac = _keys(password, salt)
    if not hmac.compare_digest(tag, hmac.new(mac, salt + nonce + body, 'sha256').digest()):
        return None
    return bytes(a ^ b for a, b in zip(body, _stream(enc, nonce, len(body))))


def _path(address):
    return os.path.join(STORE, hashlib.sha256(address.lower().encode()).hexdigest() + '.json')


_opened = {}  # (address, a hash of the password, the file's time) -> its accounts


def load(address, password):
    """The personal accounts of `address`, each a dict (see `clean`). None where there are
    none, and where the file isn't opened by this password (it was changed since)."""
    path = _path(address)
    try:
        as_of = os.stat(path).st_mtime_ns
    except OSError:
        return []
    key = (address.lower(), hashlib.sha256(password.encode()).hexdigest(), as_of)
    if key not in _opened:
        try:
            with open(path) as f:
                data = unseal(password, json.load(f))
            accounts = json.loads(data) if data is not None else []
        except (OSError, ValueError):
            accounts = []
        if len(_opened) > 500:
            _opened.clear()
        _opened[key] = [a for a in accounts if isinstance(a, dict) and a.get('email')] if isinstance(accounts, list) else []
    return [dict(a) for a in _opened[key]]


def save(address, password, accounts):
    os.makedirs(STORE, mode=0o700, exist_ok=True)
    path = _path(address)
    if not accounts:
        try:
            os.remove(path)
        except OSError:
            pass
    else:
        fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(seal(password, json.dumps(accounts).encode()), f)
        os.replace(path + '.new', path)
    os.utime(STORE)


def public(account):
    """An account as its owner's page is told of it: never the password."""
    return {'email': account['email'], 'name': account.get('name', ''), 'user': account['user'],
            'imap': account['imap'], 'smtp': account['smtp']}


def clean(body):
    """A personal account from what a page sent: {"email", "password", "name"?, "user"?,
    "imap": {"host", "port"}, "smtp": {"host", "port"}}. Refused with why when it isn't one."""
    def text(value, most):
        return value.strip() if isinstance(value, str) and len(value) <= most and not re.search(r'[\x00-\x1f\x7f]', value) else None

    address = text(body.get('email'), 254)
    if not address or not ADDRESS.match(address) or not address.isascii():
        raise Refused("That isn't an email address")
    password = body.get('password')
    if not isinstance(password, str) or not password or len(password) > 1024 or re.search(r'[\x00-\x1f\x7f]', password):
        raise Refused('Type the password of the account')
    user = text(body.get('user') or address, 254)
    if not user:
        raise Refused("The user name isn't one")
    servers = {}
    for kind, ports, what in (('imap', IMAP_PORTS, 'incoming'), ('smtp', SMTP_PORTS, 'outgoing')):
        server = body.get(kind) if isinstance(body.get(kind), dict) else {}
        host = (text(server.get('host'), 253) or '').lower().rstrip('.')
        if not HOST.match(host) or re.fullmatch(r'[0-9.]+', host):
            raise Refused(f"The {what} server's name isn't one")
        try:
            port = int(server.get('port'))
        except (TypeError, ValueError):
            port = 0
        if port not in ports:
            raise Refused(f'The {what} server is reached on port ' + ' or '.join(str(p) for p in ports) + ' (encrypted)')
        servers[kind] = {'host': host, 'port': port}
    return {'email': address.lower(), 'name': text(body.get('name'), 120) or '', 'user': user, 'password': password,
            'imap': servers['imap'], 'smtp': servers['smtp']}


_tries = {}


def count_try(address):
    """A try at adding an account, of which an owner has a few to ten minutes."""
    now = time.monotonic()
    recent = [t for t in _tries.get(address, ()) if now - t < 600]
    if len(recent) >= 8:
        raise Refused('Too many tries. Wait a few minutes and try again.')
    recent.append(now)
    if len(_tries) > 5000:
        _tries.clear()
    _tries[address] = recent


# ---------------------------------------------------------------------------------------------
# Reaching a mail server

def vet(host, port):
    """The address `host` is connected to: public, every one it resolves to (nothing of this
    server's own network is reached through a name made for it)."""
    try:
        found = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except OSError:
        raise Refused(f"There is no server named {host}")
    if not found or not all(ipaddress.ip_address(a.split('%')[0]).is_global for a in found):
        raise Refused(f"{host} isn't a mail server on the internet")
    # (IPv4 first: more of the world's mail servers answer there)
    return sorted(found, key=lambda a: ':' in a)[0]


class _Imap(imaplib.IMAP4):
    """IMAP to the address that was vetted, encrypted, the certificate checked against the name."""

    def __init__(self, host, address, port, timeout=30):
        self._address = address
        self._context = ssl.create_default_context()
        super().__init__(host, port, timeout)
        if IMAP_PORTS[port] == 'starttls':
            self.starttls(self._context)

    def _create_socket(self, timeout):
        sock = socket.create_connection((self._address, self.port), timeout)
        if IMAP_PORTS[self.port] == 'tls':
            sock = self._context.wrap_socket(sock, server_hostname=self.host)
        return sock


def _said(error):
    """What a server answered, short, for a line shown to the owner."""
    text = error.args[0] if error.args else error
    if isinstance(text, bytes):
        text = text.decode('utf-8', 'replace')
    return re.sub(r'\s+', ' ', str(text))[:200]


def imap_open(conf):
    """A signed-in connection to the account's IMAP server (blocking)."""
    host, port = conf['imap']['host'], conf['imap']['port']
    address = vet(host, port)
    try:
        conn = _Imap(host, address, port)
    except ssl.SSLCertVerificationError:
        raise Refused(f"{host} didn't show a certificate that is its own")
    except (OSError, imaplib.IMAP4.error) as e:
        raise Refused(f"{host} couldn't be reached for incoming mail ({_said(e)})")
    try:
        conn.login(conf['user'], conf['password'])
    except UnicodeEncodeError:
        conn.shutdown()
        raise Refused("The server takes no such user name or password")
    except imaplib.IMAP4.abort as e:
        raise Refused(f"{host} ended the sign-in ({_said(e)})")
    except imaplib.IMAP4.error as e:
        conn.shutdown()
        raise Refused(f"{host} refused the sign-in: {_said(e)}")
    return conn


def _smtp(conf):
    host, port = conf['smtp']['host'], conf['smtp']['port']
    return dict(hostname=host, port=port, username=conf['user'], password=conf['password'],
                use_tls=SMTP_PORTS[port] == 'tls', start_tls=SMTP_PORTS[port] == 'starttls', timeout=60)


async def check(conf):
    """Sign in to both servers of an account that is being added, or refuse it with why."""
    conn = await asyncio.to_thread(imap_open, conf)
    await asyncio.to_thread(_close, conn)
    host, port = conf['smtp']['host'], conf['smtp']['port']
    await asyncio.to_thread(vet, host, port)
    options = _smtp(conf)
    client = aiosmtplib.SMTP(hostname=host, port=port, use_tls=options['use_tls'], start_tls=options['start_tls'], timeout=30)
    try:
        await client.connect()
        await client.login(conf['user'], conf['password'])
    except aiosmtplib.SMTPAuthenticationError as e:
        raise Refused(f"{host} refused the sign-in for sending: {_said(e)}")
    except Exception as e:
        raise Refused(f"{host} couldn't be reached for outgoing mail ({e.__class__.__name__}: {_said(e)})")
    finally:
        try:
            await client.quit()
        except Exception:
            client.close()


def _close(conn):
    try:
        conn.logout()
    except Exception:
        try:
            conn.shutdown()
        except Exception:
            pass


# ---------------------------------------------------------------------------------------------
# IMAP's answers

def quoted(name):
    return '"' + name.replace('\\', '\\\\').replace('"', '\\"') + '"'


_LISTED = re.compile(rb'^\((?P<flags>[^)]*)\) (?P<delim>NIL|"(?:\\.|[^"\\])*") (?P<name>.*)$', re.S)


def parse_list(data):
    """LIST's answers: [(flags lowercased, delimiter or None, name as the server has it)]."""
    out = []
    for item in data or ():
        if item is None:
            continue
        literal = None
        if isinstance(item, tuple):
            item, literal = item[0], item[1]
        match = _LISTED.match(item)
        if not match:
            continue
        delim = match['delim']
        delim = None if delim == b'NIL' else re.sub(rb'\\(.)', rb'\1', delim[1:-1]).decode('utf-8', 'replace')
        name = match['name']
        if literal is not None:
            name = literal
        elif name.startswith(b'"') and name.endswith(b'"') and len(name) >= 2:
            name = re.sub(rb'\\(.)', rb'\1', name[1:-1])
        out.append(({f.lower() for f in match['flags'].decode('ascii', 'replace').split()}, delim, name.decode('utf-8', 'replace')))
    return out


def parse_fetch(data):
    """FETCH's answers, by UID: {uid: {'text': what isn't a literal, 'literals': {name: bytes}}}."""
    found, current = {}, None

    def done():
        if current:
            uid = re.search(rb'\bUID (\d+)', current['text'])
            if uid:
                into = found.setdefault(int(uid[1]), {'text': b'', 'literals': {}})
                into['text'] += b' ' + current['text']
                into['literals'].update(current['literals'])

    for item in data or ():
        if item is None:
            continue
        text, literal = (item[0], item[1]) if isinstance(item, tuple) else (item, None)
        if re.match(rb'^\d+ \(', text):
            done()
            current = {'text': b'', 'literals': {}}
        if current is None:
            continue
        if literal is not None:
            named = re.search(rb'(BODY\[[^\]]*\](?:<\d+>)?|RFC822(?:\.\w+)?) \{\d+\}$', text)
            if named:
                current['literals'][re.sub(rb'<\d+>$', b'', named[1]).decode()] = literal
                text = text[:named.start()]
        current['text'] += text
    done()
    return found


FLAG_OF = {'$seen': '\\Seen', '$flagged': '\\Flagged', '$answered': '\\Answered', '$draft': '\\Draft', '$forwarded': '$Forwarded'}
KEYWORD_OF = {flag.lower(): keyword for keyword, flag in FLAG_OF.items()}
ROLE_OF_FLAG = {'\\sent': 'sent', '\\drafts': 'drafts', '\\trash': 'trash', '\\junk': 'junk', '\\archive': 'archive', '\\all': 'archive'}
ROLE_OF_NAME = {'sent': 'sent', 'sent items': 'sent', 'sent messages': 'sent', 'sent mail': 'sent', 'drafts': 'drafts', 'draft': 'drafts',
                'trash': 'trash', 'deleted items': 'trash', 'deleted messages': 'trash', 'junk': 'junk', 'spam': 'junk',
                'junk e-mail': 'junk', 'junk email': 'junk', 'bulk mail': 'junk', 'archive': 'archive', 'archives': 'archive'}
MONTHS = {m: i + 1 for i, m in enumerate('jan feb mar apr may jun jul aug sep oct nov dec'.split())}
RIGHTS = {name: True for name in ('mayReadItems', 'mayAddItems', 'mayRemoveItems', 'maySetSeen', 'maySetKeywords',
                                  'mayCreateChild', 'mayRename', 'mayDelete', 'maySubmit')}
EMAIL_ID = re.compile(r'^e([0-9a-f]{24})_(\d{1,10})_(\d{1,10})$')


def received(text):
    """INTERNALDATE ("17-Jul-1996 02:44:25 -0700") as JMAP's UTCDate."""
    match = re.match(r'\s*(\d{1,2})-(\w{3})-(\d{4}) (\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)', text)
    if not match or match[2].lower() not in MONTHS:
        return '1970-01-01T00:00:00Z'
    try:
        at = datetime(int(match[3]), MONTHS[match[2].lower()], int(match[1]), int(match[4]), int(match[5]), int(match[6]), tzinfo=timezone.utc)
        offset = (int(match[8]) * 3600 + int(match[9]) * 60) * (1 if match[7] == '+' else -1)
        return datetime.fromtimestamp(at.timestamp() - offset, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (ValueError, OverflowError, OSError):
        return '1970-01-01T00:00:00Z'


def raw_headers(head):
    """The header fields as they are written: [{"name", "value"}], the value from after the colon."""
    out = []
    for line in re.split(rb'\r?\n', head):
        if not line:
            break
        if line[:1] in b' \t' and out:
            out[-1]['value'] += '\r\n' + line.decode('utf-8', 'replace')
        elif b':' in line:
            name, _, value = line.partition(b':')
            out.append({'name': name.decode('ascii', 'replace').strip(), 'value': value.decode('utf-8', 'replace')})
    return out


def preview_of(head, start):
    """The first words of a message, from its header and the start of its body: best effort."""
    try:
        message = email.message_from_bytes(head + start, policy=email.policy.default)
        part = message.get_body(preferencelist=('plain', 'html'))
        if part is None:
            return ''
        text = part.get_content()
        if not isinstance(text, str):
            return ''
        if part.get_content_type() == 'text/html':
            text = re.sub(r'(?is)<(style|script|head)\b.*?(</\1>|$)', ' ', text)
            text = re.sub(r'(?s)<[^>]*(>|$)', ' ', text)
            text = re.sub(r'&nbsp;|&#160;', ' ', text)
        return re.sub(r'\s+', ' ', text).strip()[:255]
    except Exception:
        return ''


def addresses(message, field):
    values = message.get_all(field)
    if not values:
        return None
    return [{'name': name or None, 'email': address} for name, address in getaddresses([str(v) for v in values]) if address]


# ---------------------------------------------------------------------------------------------
# The account

class _Leaving:
    def __init__(self, account):
        self.account = account

    async def logout(self):
        await self.account.close()


class RelayAccount(FileBlobMixin):
    """A personal account of `owner` (a mailbox of this server), as a JMAP account."""
    is_personal = True
    rights = None
    sent_folder = None
    folder_rights = {}

    def __init__(self, owner, conf):
        self.conf = conf
        self.email = conf['email'].lower()
        self.name = conf.get('name') or self.email
        self.id = 'a' + hashlib.sha256(f'relay!{self.email}*{owner}'.lower().encode()).hexdigest()[:24]
        self.identity_id = 'i' + hashlib.sha256(self.email.encode()).hexdigest()[:24]
        self.capabilities = {
            'urn:ietf:params:jmap:mail': {
                'maxSizeMailboxName': 200, 'maxSizeAttachmentsPerEmail': 25000000, 'mayCreateTopLevelMailbox': True,
                'maxMailboxesPerEmail': 1, 'maxMailboxDepth': None, 'emailQuerySortOptions': ['receivedAt'],
            },
            'urn:ietf:params:jmap:submission': {'submissionExtensions': {}, 'maxDelayedSend': 0},
        }
        FileBlobMixin.__init__(self, None)
        self.imap = _Leaving(self)
        self.lock = asyncio.Lock()
        self.conn = None
        self.caps = set()
        self.selected = None  # (name, UIDVALIDITY)
        self.boxes = {}       # id -> {'imap', 'name', 'parent', 'role', 'delim'}
        self.counted = None   # (when, the mailboxes as Mailbox/get lists them)

    # -- the connection ---------------------------------------------------------------------

    async def ainit(self):
        await self.run(lambda: None)

    async def close(self):
        conn, self.conn = self.conn, None
        if conn is not None:
            await asyncio.to_thread(_close, conn)

    def _connect(self):
        self.conn = imap_open(self.conf)
        self.selected = None
        try:
            typ, data = self.conn.capability()
            self.caps = set(b' '.join(d for d in data if d).decode('ascii', 'replace').upper().split())
        except imaplib.IMAP4.error:
            self.caps = set()

    async def run(self, work, *args):
        """`work` with the connection, one at a time; once more on a new connection when the
        server had hung up on the old one."""
        # (Waited for by looking, not with a timeout on acquire(), which could leave it held)
        deadline = time.monotonic() + WAIT
        while self.lock.locked():
            if time.monotonic() > deadline:
                raise errors.serverUnavailable("The account's server is still busy with what was asked before")
            await asyncio.sleep(0.2)
        await self.lock.acquire()
        try:
            started = time.monotonic()
            for again in (False, True):
                if self.conn is None:
                    try:
                        await asyncio.to_thread(self._connect)
                    except Refused as e:
                        raise errors.serverUnavailable(str(e))
                try:
                    return await asyncio.to_thread(work, *args)
                except (imaplib.IMAP4.abort, OSError, EOFError) as e:
                    conn, self.conn = self.conn, None
                    if conn is not None:
                        await asyncio.to_thread(_close, conn)
                    if again:
                        raise errors.serverUnavailable(f"The account's server stopped answering ({_said(e)})")
                finally:
                    took = time.monotonic() - started
                    if took > 20:
                        log.warning(f'Relay: {getattr(work, "__name__", "work")} for a personal account took {took:.0f} s')
        finally:
            self.lock.release()

    def _select(self, name, fresh=False):
        """Open the mailbox `name`; its UIDVALIDITY."""
        if not fresh and self.selected and self.selected[0] == name:
            return self.selected[1]
        self.selected = None
        self.conn.untagged_responses.pop('UIDVALIDITY', None)
        typ, data = self.conn.select(quoted(name))
        if typ != 'OK':
            raise errors.notFound('The mailbox could not be opened')
        typ, data = self.conn.response('UIDVALIDITY')
        validity = int(data[0]) if data and data[0] and data[0].isdigit() else 0
        self.selected = (name, validity)
        return validity

    # -- mailboxes --------------------------------------------------------------------------

    def _list(self):
        typ, data = self.conn.list('""', '*')
        if typ != 'OK':
            raise errors.serverFail('The mailboxes could not be listed')
        listed = [(flags, delim, name) for flags, delim, name in parse_list(data)]
        special = any(flags & set(ROLE_OF_FLAG) for flags, _, _ in listed)
        names = {name for flags, _, name in listed}
        boxes, roles = {}, set()
        for flags, delim, name in listed:
            if flags & {'\\noselect', '\\nonexistent', '\\flagged', '\\important'}:
                continue
            role = 'inbox' if name.upper() == 'INBOX' else next((ROLE_OF_FLAG[f] for f in ROLE_OF_FLAG if f in flags), None)
            if role == 'archive' and '\\all' in flags and any('\\archive' in other for other, _, _ in listed):
                role = None
            parent, leaf = None, name
            if delim and delim in name:
                before, _, after = name.rpartition(delim)
                if before in names and not any(n == before and f & {'\\noselect', '\\nonexistent'} for f, _, n in listed):
                    parent, leaf = 'm' + hashlib.sha256(before.encode()).hexdigest()[:24], after
                elif any(n == before and f & {'\\noselect', '\\nonexistent'} for f, _, n in listed):
                    leaf = after  # ([Gmail]/Sent Mail: the folder it is in holds no mail itself)
            try:
                shown = imap_utf7_decode(leaf.encode())
            except Exception:
                shown = leaf
            if role is None and not special and parent is None:
                role = ROLE_OF_NAME.get(shown.lower())
            if role in roles:
                role = None
            if role:
                roles.add(role)
            id = 'm' + hashlib.sha256(name.encode()).hexdigest()[:24]
            boxes[id] = {'imap': name, 'name': 'Inbox' if role == 'inbox' else shown, 'parent': parent, 'role': role, 'delim': delim}
        self.boxes = boxes
        out = []
        for id, box in boxes.items():
            total = unread = 0
            try:
                typ, data = self.conn.status(quoted(box['imap']), '(MESSAGES UNSEEN)')
                text = b' '.join(d for d in data if isinstance(d, bytes))
                total = int((re.search(rb'MESSAGES (\d+)', text) or (0, 0))[1])
                unread = int((re.search(rb'UNSEEN (\d+)', text) or (0, 0))[1])
            except imaplib.IMAP4.abort:
                raise
            except imaplib.IMAP4.error:
                pass
            out.append({
                'id': id, 'name': box['name'], 'parentId': box['parent'], 'role': box['role'],
                'sortOrder': 1 if box['role'] == 'inbox' else 10,
                'totalEmails': total, 'unreadEmails': unread, 'totalThreads': total, 'unreadThreads': unread,
                'myRights': dict(RIGHTS), 'isSubscribed': True,
            })
        self.counted = (time.monotonic(), out)
        return out

    async def _mailboxes(self, fresh=False):
        if not fresh and self.counted and time.monotonic() - self.counted[0] < 10:
            return self.counted[1]
        return await self.run(self._list)

    async def _box(self, id):
        if id not in self.boxes:
            await self._mailboxes(fresh=bool(self.boxes))
        return self.boxes.get(id)

    async def mailbox_get(self, idmap, ids=None, properties=None, **kwargs):
        every = await self._mailboxes()
        by_id = {m['id']: m for m in every}
        want = set(properties) | {'id'} if properties else None
        asked = [idmap.get(i) for i in ids] if ids is not None else list(by_id)
        return {
            'accountId': self.id, 'state': self._state(every),
            'list': [{k: v for k, v in by_id[i].items() if want is None or k in want} for i in asked if i in by_id],
            'notFound': [i for i in asked if i not in by_id],
        }

    @staticmethod
    def _state(every):
        return hashlib.sha256(json.dumps(every, sort_keys=True).encode()).hexdigest()[:16]

    async def mailbox_query(self, **kwargs):
        every = await self._mailboxes()
        return {'accountId': self.id, 'queryState': self._state(every), 'canCalculateChanges': False, 'position': 0,
                'ids': [m['id'] for m in every], 'total': len(every)}

    async def mailbox_set(self, idmap, ifInState=None, create=None, update=None, destroy=None, **kwargs):
        every = await self._mailboxes(fresh=True)
        old = self._state(every)
        created, not_created, updated, not_updated, destroyed, not_destroyed = {}, {}, {}, {}, [], {}

        def imap_name(name, parent):
            if not isinstance(name, str) or not name.strip() or len(name) > 200 or re.search(r'[\x00-\x1f\x7f]', name):
                raise Refused('That is no name for a folder')
            leaf = imap_utf7_encode(name.strip()).decode()
            if parent is None:
                return leaf
            box = self.boxes.get(idmap.get(parent))
            if not box or not box['delim']:
                raise Refused('There is no such folder to put it in')
            if box['delim'] in leaf:
                raise Refused(f"A folder's name has no {box['delim']} in it here")
            return box['imap'] + box['delim'] + leaf

        def work(command, *names):
            typ, data = getattr(self.conn, command)(*[quoted(n) for n in names])
            if typ != 'OK':
                raise Refused(_said(Exception(data[0] if data else 'refused')))

        for cid, made in (create or {}).items():
            try:
                name = imap_name(made.get('name'), made.get('parentId'))
                await self.run(work, 'create', name)
                id = 'm' + hashlib.sha256(name.encode()).hexdigest()[:24]
                idmap.set(cid, id)
                created[cid] = {'id': id, 'totalEmails': 0, 'unreadEmails': 0, 'totalThreads': 0, 'unreadThreads': 0,
                                'myRights': dict(RIGHTS), 'isSubscribed': True, 'sortOrder': 10}
                await self._mailboxes(fresh=True)
            except (Refused, imaplib.IMAP4.error) as e:
                not_created[cid] = {'type': 'invalidProperties', 'description': _said(e)}
        for id, patch in (update or {}).items():
            box = self.boxes.get(idmap.get(id))
            if not box:
                not_updated[id] = {'type': 'notFound'}
                continue
            if box['role'] == 'inbox' or not ({'name', 'parentId'} & set(patch or ())):
                if {'name', 'parentId'} & set(patch or ()):
                    not_updated[id] = {'type': 'forbidden', 'description': "The Inbox isn't renamed or moved"}
                else:
                    updated[id] = None
                continue
            try:
                name = imap_name(patch.get('name', box['name']), patch.get('parentId', box['parent']))
                if name != box['imap']:
                    await self.run(work, 'rename', box['imap'], name)
                updated[id] = None
                await self._mailboxes(fresh=True)
            except (Refused, imaplib.IMAP4.error) as e:
                not_updated[id] = {'type': 'invalidProperties', 'description': _said(e)}
        for id in destroy or ():
            box = self.boxes.get(idmap.get(id))
            if not box:
                not_destroyed[id] = {'type': 'notFound'}
            elif box['role'] == 'inbox':
                not_destroyed[id] = {'type': 'forbidden', 'description': "The Inbox isn't removed"}
            else:
                try:
                    if self.selected and self.selected[0] == box['imap']:
                        await self.run(lambda: (self.conn.close(), setattr(self, 'selected', None)))
                    await self.run(work, 'delete', box['imap'])
                    destroyed.append(id)
                except (Refused, imaplib.IMAP4.error) as e:
                    not_destroyed[id] = {'type': 'mailboxHasEmail', 'description': _said(e)}
        every = await self._mailboxes(fresh=True)
        return {'accountId': self.id, 'oldState': old, 'newState': self._state(every), 'created': created, 'notCreated': not_created,
                'updated': updated, 'notUpdated': not_updated, 'destroyed': destroyed, 'notDestroyed': not_destroyed}

    async def mailbox_changes(self, **kwargs):
        raise errors.cannotCalculateChanges()

    async def mailbox_query_changes(self, **kwargs):
        raise errors.cannotCalculateChanges()

    # -- emails -----------------------------------------------------------------------------

    @staticmethod
    def _email_id(box_id, validity, uid):
        return f'e{box_id[1:]}_{validity}_{uid}'

    async def _where(self, id):
        """(the mailbox, UIDVALIDITY, UID) an email id names, or None."""
        match = EMAIL_ID.match(id) if isinstance(id, str) else None
        if not match:
            return None
        box = await self._box('m' + match[1])
        return (box, int(match[2]), int(match[3])) if box else None

    async def email_query(self, filter=None, sort=None, position=0, limit=None, calculateTotal=False, anchor=None, **kwargs):
        if anchor is not None:
            raise errors.anchorNotFound()
        if not isinstance(filter, dict) or not isinstance(filter.get('inMailbox'), str) \
                or any(v is not None for k, v in filter.items() if k != 'inMailbox'):
            raise errors.unsupportedFilter('Emails are listed by the mailbox they are in')
        ascending = False
        for by in sort or ():
            if by.get('property') != 'receivedAt':
                raise errors.unsupportedSort('Emails are listed by when they were received')
            ascending = bool(by.get('isAscending', True))
            break
        box_id = filter['inMailbox']
        box = await self._box(box_id)
        if not box:
            raise errors.invalidArguments('There is no such mailbox')

        def work():
            validity = self._select(box['imap'], fresh=True)
            typ, data = self.conn.uid('SEARCH', 'UNDELETED')
            if typ != 'OK':
                raise errors.serverFail('The mailbox could not be searched')
            return validity, sorted(int(n) for n in b' '.join(d for d in data if d).split() if n.isdigit())

        validity, uids = await self.run(work)
        if not ascending:
            uids.reverse()
        total = len(uids)
        position = int(position or 0)
        if position < 0:
            position = max(0, total + position)
        most = 500 if limit is None else max(0, min(int(limit), 500))
        out = {
            'accountId': self.id, 'canCalculateChanges': False, 'position': position,
            'queryState': hashlib.sha256(f'{validity} {uids[:1]} {uids[-1:]} {total}'.encode()).hexdigest()[:16],
            'ids': [self._email_id(box_id, validity, uid) for uid in uids[position:position + most]],
        }
        if calculateTotal:
            out['total'] = total
        if limit is None or int(limit) > most:
            out['limit'] = most
        return out

    async def email_queryChanges(self, **kwargs):
        raise errors.cannotCalculateChanges()

    async def email_changes(self, **kwargs):
        raise errors.cannotCalculateChanges()

    PARSED = {'subject', 'from', 'to', 'cc', 'bcc', 'sender', 'replyTo', 'messageId', 'inReplyTo', 'references', 'sentAt'}
    KNOWN = {'id', 'blobId', 'threadId', 'mailboxIds', 'keywords', 'size', 'receivedAt', 'headers', 'preview', 'hasAttachment'} | PARSED

    async def _fetch(self, ids, properties):
        """The emails of `ids` with `properties`, by id; an id that names none is left out."""
        need_head = bool(properties & (self.PARSED | {'headers', 'preview'}))
        items = ['UID', 'FLAGS', 'INTERNALDATE', 'RFC822.SIZE']
        if need_head:
            items.append('BODY.PEEK[HEADER]')
        if 'preview' in properties:
            items.append('BODY.PEEK[TEXT]<0.3072>')
        if 'hasAttachment' in properties:
            items.append('BODYSTRUCTURE')
        places = {}
        for id in ids:
            where = await self._where(id)
            if where:
                places.setdefault((where[0]['imap'], where[1]), {})[where[2]] = id
        found = {}
        for (name, validity), uids in places.items():
            def work():
                if self._select(name) != validity:
                    return {}
                got = {}
                numbers = sorted(uids)
                for at in range(0, len(numbers), 200):
                    typ, data = self.conn.uid('FETCH', ','.join(str(n) for n in numbers[at:at + 200]), '(' + ' '.join(items) + ')')
                    if typ == 'OK':
                        got.update(parse_fetch(data))
                return got

            for uid, one in (await self.run(work)).items():
                id = uids.get(uid)
                text = one['text']
                flags = re.search(rb'FLAGS \(([^)]*)\)', text)
                if id is None or flags is None:
                    continue
                flags = flags[1].decode('ascii', 'replace').split()
                if any(f.lower() == '\\deleted' for f in flags):
                    continue
                keywords = {}
                for flag in flags:
                    if flag.lower() in KEYWORD_OF:
                        keywords[KEYWORD_OF[flag.lower()]] = True
                    elif not flag.startswith('\\') and re.fullmatch(r'[A-Za-z0-9$_.-]+', flag):
                        keywords[flag.lower()] = True
                date = re.search(rb'INTERNALDATE "([^"]*)"', text)
                size = re.search(rb'RFC822\.SIZE (\d+)', text)
                tail = id[1:]
                msg = {
                    'id': id, 'blobId': 'w' + tail, 'threadId': 't' + tail, 'mailboxIds': {'m' + tail.split('_')[0]: True},
                    'keywords': keywords, 'size': int(size[1]) if size else 0,
                    'receivedAt': received(date[1].decode('ascii', 'replace')) if date else '1970-01-01T00:00:00Z',
                }
                head = one['literals'].get('BODY[HEADER]', b'')
                if 'headers' in properties:
                    msg['headers'] = raw_headers(head)
                if 'preview' in properties:
                    msg['preview'] = preview_of(head, one['literals'].get('BODY[TEXT]', b''))
                if 'hasAttachment' in properties:
                    msg['hasAttachment'] = bool(re.search(rb'\("attachment"', text, re.I))
                if properties & self.PARSED:
                    parsed = email.message_from_bytes(head, policy=email.policy.compat32)
                    for field, header in (('from', 'From'), ('to', 'To'), ('cc', 'Cc'), ('bcc', 'Bcc'), ('sender', 'Sender'), ('replyTo', 'Reply-To')):
                        msg[field] = addresses(parsed, header)
                    msg['subject'] = str(email.header.make_header(email.header.decode_header(parsed.get('Subject', '')))) if parsed.get('Subject') else None
                    for field, header in (('messageId', 'Message-ID'), ('inReplyTo', 'In-Reply-To'), ('references', 'References')):
                        msg[field] = re.findall(r'<([^<>\s]+)>', str(parsed.get(header, ''))) or None
                    msg['sentAt'] = None
                found[id] = msg
        return found

    async def email_get(self, idmap, ids=None, properties=None, **kwargs):
        if ids is None:
            raise errors.requestTooLarge('Emails are asked for by their ids')
        if len(ids) > 1000:
            raise errors.requestTooLarge()
        properties = set(properties) if properties else {'id', 'blobId', 'threadId', 'mailboxIds', 'keywords', 'size', 'receivedAt'}
        if not properties <= self.KNOWN:
            raise errors.invalidArguments('Unknown properties: ' + ', '.join(sorted(properties - self.KNOWN)))
        properties.add('id')
        asked = [idmap.get(i) for i in ids]
        found = await self._fetch(asked, properties)
        return {
            'accountId': self.id, 'state': '0',
            'list': [{k: v for k, v in found[i].items() if k in properties} for i in asked if i in found],
            'notFound': [i for i in asked if i not in found],
        }

    async def fill_emails(self, properties, ids):
        return await self._fetch(ids, set(properties))

    async def thread_get(self, idmap, ids=None, **kwargs):
        asked = [idmap.get(i) for i in ids or ()]
        good = [i for i in asked if isinstance(i, str) and EMAIL_ID.match('e' + i[1:]) and i.startswith('t')]
        return {'accountId': self.id, 'state': '0', 'list': [{'id': i, 'emailIds': ['e' + i[1:]]} for i in good],
                'notFound': [i for i in asked if i not in good]}

    async def thread_changes(self, **kwargs):
        raise errors.cannotCalculateChanges()

    async def searchsnippet_get(self, **kwargs):
        raise errors.unsupportedFilter()

    async def email_parse(self, **kwargs):
        raise errors.invalidArguments('Emails are not parsed here')

    # -- blobs ------------------------------------------------------------------------------

    async def download(self, blobId):
        where = await self._where('e' + blobId[1:]) if isinstance(blobId, str) and blobId.startswith('w') else None
        if not where:
            return await FileBlobMixin.download(self, blobId)
        box, validity, uid = where

        def work():
            if self._select(box['imap']) != validity:
                raise errors.notFound()
            typ, data = self.conn.uid('FETCH', str(uid), '(BODY.PEEK[])')
            got = parse_fetch(data).get(uid) if typ == 'OK' else None
            if not got or 'BODY[]' not in got['literals']:
                raise errors.notFound()
            return got['literals']['BODY[]']

        return await self.run(work)

    # -- changing emails --------------------------------------------------------------------

    @staticmethod
    def _ranges(uids):
        """UIDs as an IMAP set: 1:4,7,9:10."""
        out, run = [], None
        for uid in sorted(set(uids)):
            if run and uid == run[1] + 1:
                run[1] = uid
            else:
                if run:
                    out.append(str(run[0]) if run[0] == run[1] else f'{run[0]}:{run[1]}')
                run = [uid, uid]
        if run:
            out.append(str(run[0]) if run[0] == run[1] else f'{run[0]}:{run[1]}')
        return ','.join(out)

    @staticmethod
    def _expand(text):
        out = []
        for part in text.split(','):
            first, _, last = part.partition(':')
            if first.isdigit() and (not last or last.isdigit()):
                a, b = int(first), int(last or first)
                out.extend(range(min(a, b), max(a, b) + 1) if abs(b - a) < 100000 else [])
        return out

    def _copies(self):
        """What COPYUID said since it was last asked: {old UID: (UIDVALIDITY, new UID)}."""
        found = {}
        typ, data = self.conn.response('COPYUID')
        for item in data or ():
            if not item:
                continue
            part = item.decode('ascii', 'replace').split() if isinstance(item, bytes) else str(item).split()
            if len(part) == 3 and part[0].isdigit():
                old, new = self._expand(part[1]), self._expand(part[2])
                if len(old) == len(new):
                    found.update({o: (int(part[0]), n) for o, n in zip(old, new)})
        return found

    def _copied(self):
        """The UID an append was given, when the server says (UIDPLUS)."""
        typ, data = self.conn.response('APPENDUID')
        if data and data[0]:
            part = data[0].split()
            if len(part) >= 2 and part[0].isdigit() and part[-1].isdigit():
                return int(part[0]), int(part[-1])
        return None

    def _batch(self, name, validity, flags, moves, gone):
        """In the mailbox `name`: set flags ({uid: (add, take)}), move ({uid: target mailbox}) and
        destroy (`gone`, UIDs), a few commands for all. {uid: what came of it}: 'gone' (not
        there), 'done', (UIDVALIDITY, new UID) for a move the server told of, or an error text."""
        if self._select(name) != validity:
            return {uid: 'gone' for uid in set(flags) | set(moves) | set(gone)}
        asked = sorted(set(flags) | set(moves) | set(gone))
        there = set()
        for at in range(0, len(asked), CHUNK):
            typ, data = self.conn.uid('FETCH', self._ranges(asked[at:at + CHUNK]), '(UID)')
            if typ == 'OK':
                there |= set(parse_fetch(data))
        out = {uid: 'gone' for uid in asked if uid not in there}
        # The flags: each set of them on all the emails that get it
        groups = {}
        for uid, (add, take) in flags.items():
            if uid not in there:
                continue
            for keys, how in ((add, '+FLAGS.SILENT'), (take - add, '-FLAGS.SILENT')):
                names = tuple(FLAG_OF.get(k, k) for k in sorted(keys) if k in FLAG_OF or re.fullmatch(r'[a-z0-9$_.-]+', k))
                if names:
                    groups.setdefault((how, names), []).append(uid)
            out[uid] = 'done'
        for (how, names), uids in groups.items():
            for at in range(0, len(uids), CHUNK):
                try:
                    self.conn.uid('STORE', self._ranges(uids[at:at + CHUNK]), how, '(' + ' '.join(names) + ')')
                except imaplib.IMAP4.abort:
                    raise
                except imaplib.IMAP4.error:
                    pass
        # Moves, all those to one mailbox at once
        targets = {}
        for uid, target in moves.items():
            if uid in there:
                targets.setdefault(target, []).append(uid)
        for target, uids in targets.items():
            for at in range(0, len(uids), CHUNK):
                part = uids[at:at + CHUNK]
                self.conn.untagged_responses.pop('COPYUID', None)
                try:
                    if 'MOVE' in self.caps:
                        typ, data = self.conn.uid('MOVE', self._ranges(part), quoted(target))
                    else:
                        typ, data = self.conn.uid('COPY', self._ranges(part), quoted(target))
                    if typ != 'OK':
                        raise Refused(_said(Exception(data[0] if data else 'refused')))
                    given = self._copies()
                    if 'MOVE' not in self.caps:
                        self.conn.uid('STORE', self._ranges(part), '+FLAGS.SILENT', '(\\Deleted)')
                        self._expunge(part)
                except imaplib.IMAP4.abort:
                    raise
                except (Refused, imaplib.IMAP4.error) as e:
                    out.update({uid: _said(e) for uid in part})
                    continue
                out.update({uid: given.get(uid, 'done') for uid in part})
        # Destroyed: marked, and expunged once
        doomed = [uid for uid in gone if uid in there]
        for at in range(0, len(doomed), CHUNK):
            part = doomed[at:at + CHUNK]
            try:
                typ, data = self.conn.uid('STORE', self._ranges(part), '+FLAGS.SILENT', '(\\Deleted)')
                if typ != 'OK':
                    raise Refused(_said(Exception(data[0] if data else 'refused')))
                self._expunge(part)
                out.update({uid: 'done' for uid in part})
            except imaplib.IMAP4.abort:
                raise
            except (Refused, imaplib.IMAP4.error) as e:
                out.update({uid: _said(e) for uid in part})
        return out

    def _expunge(self, uids):
        if 'UIDPLUS' in self.caps:
            self.conn.uid('EXPUNGE', self._ranges(uids))
        else:
            self.conn.expunge()

    async def email_set(self, idmap, ifInState=None, create=None, update=None, destroy=None, **kwargs):
        started = time.monotonic()
        not_created = {cid: {'type': 'forbidden', 'description': 'Emails are made by importing them'} for cid in create or {}}
        updated, not_updated, destroyed, not_destroyed = {}, {}, [], {}
        # What is to be done, by the mailbox the emails are in
        plans = {}
        for asked, patch in (update or {}).items():
            id = idmap.get(asked)
            where = await self._where(id)
            if not where:
                not_updated[asked] = {'type': 'notFound'}
                continue
            box, validity, uid = where
            add, take, to = set(), set(), None
            try:
                for path, value in (patch or {}).items():
                    if path == 'keywords':
                        add |= {k.lower() for k, on in (value or {}).items() if on}
                        take |= set(FLAG_OF) - add
                    elif path.startswith('keywords/'):
                        (add if value else take).add(path.split('/', 1)[1].lower())
                    elif path == 'mailboxIds':
                        boxes = [idmap.get(k) for k, on in (value or {}).items() if on]
                        if len(boxes) != 1:
                            raise Refused('An email lies in one mailbox here')
                        to = boxes[0]
                    elif path.startswith('mailboxIds/'):
                        if value:
                            to = idmap.get(path.split('/', 1)[1])
                    else:
                        raise Refused('Only the marks and the mailbox of an email are changed')
                target = None
                if to is not None and to != 'm' + id[1:].split('_')[0]:
                    target = await self._box(to)
                    if not target:
                        raise Refused('There is no such mailbox')
            except Refused as e:
                not_updated[asked] = {'type': 'invalidProperties', 'description': str(e)}
                continue
            plan = plans.setdefault((box['imap'], validity), {'flags': {}, 'moves': {}, 'gone': [], 'asked': {}})
            plan['flags'][uid] = (add, take)
            if target is not None:
                plan['moves'][uid] = target['imap']
                plan['asked'][('u', uid)] = (asked, to)
            else:
                plan['asked'][('u', uid)] = (asked, None)
        for asked in destroy or ():
            where = await self._where(idmap.get(asked))
            if not where:
                not_destroyed[asked] = {'type': 'notFound'}
                continue
            box, validity, uid = where
            plan = plans.setdefault((box['imap'], validity), {'flags': {}, 'moves': {}, 'gone': [], 'asked': {}})
            plan['gone'].append(uid)
            plan['asked'][('d', uid)] = (asked, None)
        for (name, validity), plan in plans.items():
            # (What is left once the time is spent is not answered: MailCraft asks again)
            if time.monotonic() - started > BUDGET:
                log.warning(f'Relay: {sum(len(p["asked"]) for p in plans.values())} changes, some left for the next run')
                break
            try:
                came = await self.run(self._batch, name, validity, plan['flags'], plan['moves'], plan['gone'])
            except errors.serverUnavailable:
                if updated or destroyed:
                    break  # (what was done is said; the rest waits)
                raise
            for (kind, uid), (asked, to) in plan['asked'].items():
                what = came.get(uid, 'gone')
                if kind == 'd':
                    if what == 'done':
                        destroyed.append(asked)
                    elif what == 'gone':
                        not_destroyed[asked] = {'type': 'notFound'}
                    else:
                        not_destroyed[asked] = {'type': 'forbidden', 'description': what}
                elif what == 'gone':
                    not_updated[asked] = {'type': 'notFound'}
                elif isinstance(what, tuple):
                    updated[asked] = {'id': self._email_id(to, what[0], what[1]), 'mailboxIds': {to: True}}
                elif what == 'done':
                    updated[asked] = None
                else:
                    not_updated[asked] = {'type': 'forbidden', 'description': what}
            if plan['moves'] or plan['gone']:
                self.counted = None
        return {'accountId': self.id, 'oldState': '0', 'newState': '0', 'created': {}, 'notCreated': not_created,
                'updated': updated, 'notUpdated': not_updated, 'destroyed': destroyed, 'notDestroyed': not_destroyed}

    async def email_import(self, idmap, ifInState=None, emails=None, **kwargs):
        created, not_created = {}, {}
        for cid, one in (emails or {}).items():
            boxes = [idmap.get(k) for k, on in (one.get('mailboxIds') or {}).items() if on]
            box = await self._box(boxes[0]) if len(boxes) == 1 else None
            if not box:
                not_created[cid] = {'type': 'invalidProperties', 'description': 'An email is imported into one mailbox'}
                continue
            try:
                body = bytes(await FileBlobMixin.download(self, idmap.get(one.get('blobId'))))
            except Exception:
                not_created[cid] = {'type': 'blobNotFound'}
                continue
            flags = ' '.join(FLAG_OF[k.lower()] for k, on in (one.get('keywords') or {}).items() if on and k.lower() in FLAG_OF)
            at = time.time()
            try:
                at = datetime.strptime(one['receivedAt'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()
            except (KeyError, TypeError, ValueError):
                pass

            def work():
                self.conn.untagged_responses.pop('APPENDUID', None)
                typ, data = self.conn.append(quoted(box['imap']), '(' + flags + ')', imaplib.Time2Internaldate(at), body)
                if typ != 'OK':
                    raise Refused(_said(Exception(data[0] if data else 'refused')))
                given = self._copied()
                if given:
                    return given
                # A server that doesn't say: the newest of the mailbox is the one just added
                validity = self._select(box['imap'], fresh=True)
                typ, data = self.conn.uid('SEARCH', 'ALL')
                uids = [int(n) for n in b' '.join(d for d in data if d).split() if n.isdigit()]
                if not uids:
                    raise Refused('The server kept no copy')
                return validity, max(uids)

            try:
                validity, uid = await self.run(work)
            except (Refused, imaplib.IMAP4.error) as e:
                not_created[cid] = {'type': 'forbidden', 'description': _said(e)}
                continue
            id = self._email_id(boxes[0], validity, uid)
            idmap.set(cid, id)
            created[cid] = {'id': id, 'blobId': 'w' + id[1:], 'threadId': 't' + id[1:], 'size': len(body)}
            self.counted = None
        return {'accountId': self.id, 'oldState': '0', 'newState': '0', 'created': created, 'notCreated': not_created}

    # -- sending ----------------------------------------------------------------------------

    async def identity_get(self, idmap, ids=None, properties=None, **kwargs):
        identity = {'id': self.identity_id, 'name': self.conf.get('name') or '', 'email': self.email, 'replyTo': None, 'bcc': None,
                    'textSignature': '', 'htmlSignature': '', 'mayDelete': False}
        asked = [idmap.get(i) for i in ids] if ids is not None else [self.identity_id]
        want = set(properties) | {'id'} if properties else None
        return {'accountId': self.id, 'state': '1',
                'list': [{k: v for k, v in identity.items() if want is None or k in want} for i in asked if i == self.identity_id],
                'notFound': [i for i in asked if i != self.identity_id]}

    async def identity_changes(self, **kwargs):
        raise errors.cannotCalculateChanges()

    async def emailsubmission_set(self, idmap, ifInState=None, create=None, update=None, destroy=None,
                                  onSuccessUpdateEmail=None, onSuccessDestroyEmail=None, **kwargs):
        created, not_created, sent = {}, {}, {}
        for cid, submission in (create or {}).items():
            email_id = idmap.get(submission.get('emailId'))
            if idmap.get(submission.get('identityId')) != self.identity_id:
                not_created[cid] = {'type': 'invalidProperties', 'description': 'There is no such identity'}
                continue
            envelope = submission.get('envelope') or {}
            sender = ((envelope.get('mailFrom') or {}).get('email') or self.email).lower()
            recipients = [to.get('email') for to in envelope.get('rcptTo') or () if to.get('email')]
            if sender != self.email:
                not_created[cid] = {'type': 'forbiddenFrom', 'description': 'You can only send as ' + self.email}
                continue
            try:
                body = bytes(await self.download('w' + email_id[1:]))
            except Exception:
                not_created[cid] = {'type': 'invalidProperties', 'description': 'There is no such email to send'}
                continue
            if not recipients:
                head = email.message_from_bytes(body.split(b'\r\n\r\n', 1)[0], policy=email.policy.compat32)
                recipients = [a['email'] for field in ('To', 'Cc', 'Bcc') for a in addresses(head, field) or ()]
            recipients = sorted({r for r in recipients if isinstance(r, str) and ADDRESS.match(r)})
            if not recipients:
                not_created[cid] = {'type': 'noRecipients'}
                continue
            try:
                await asyncio.to_thread(vet, self.conf['smtp']['host'], self.conf['smtp']['port'])
                await aiosmtplib.send(body, sender=sender, recipients=recipients, **_smtp(self.conf))
            except Refused as e:
                not_created[cid] = {'type': 'serverFail', 'description': str(e)}
                continue
            except Exception as e:
                log.warning(f'Relay: sending as {self.email} failed: {e.__class__.__name__}')
                not_created[cid] = {'type': 'forbiddenToSend' if isinstance(e, aiosmtplib.SMTPException) else 'serverFail',
                                    'description': f'{self.conf["smtp"]["host"]}: {_said(e)}'}
                continue
            id = 'S' + secrets.token_hex(12)
            idmap.set(cid, id)
            created[cid] = {'id': id}
            sent[cid] = email_id
        result = {'accountId': self.id, 'oldState': '1', 'newState': '1', 'created': created, 'notCreated': not_created,
                  'updated': {}, 'destroyed': [], 'notDestroyed': {}}
        patches = {sent[cid]: (onSuccessUpdateEmail or {}).get(f'#{cid}') for cid in sent if (onSuccessUpdateEmail or {}).get(f'#{cid}')}
        gone = [sent[cid] for cid in sent if f'#{cid}' in (onSuccessDestroyEmail or ())]
        if patches or gone:
            after = await self.email_set(idmap, update=patches, destroy=gone)
            after['method_name'] = 'Email/set'
            return result, after
        return result

    async def emailsubmission_get(self, idmap, **kwargs):
        return {'accountId': self.id, 'state': '1', 'list': [], 'notFound': list(kwargs.get('ids') or ())}

    async def emailsubmission_changes(self, **kwargs):
        raise errors.cannotCalculateChanges()

    async def emailsubmission_query(self, **kwargs):
        return {'accountId': self.id, 'queryState': '1', 'canCalculateChanges': False, 'position': 0, 'ids': [], 'total': 0}
