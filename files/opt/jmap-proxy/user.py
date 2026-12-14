import asyncio
import binascii
import hashlib
import logging as log
import os
import time
from logging.handlers import WatchedFileHandler

from starlette.authentication import AuthenticationBackend, AuthenticationError, BaseUser, AuthCredentials

from jmap import errors
from jmap.account import UserAccount
from jmap.account.imap.account import LoginFailed
import mfa
import relay
import sso
from sso import sso_tokens

# "relay!<personal account>*<own address>": a personal account of <own address> (relay.py)
RELAY = 'relay!'


class NotNow(AuthenticationError):
    """Not a wrong password: the sign-in is good, and what it asks for can't be had (`status`)."""
    def __init__(self, text, status):
        super().__init__(text)
        self.status = status

# Wrong passwords, one line each, for fail2ban (filter.d/jmap-proxy.conf)
auth_log = log.getLogger('jmap.auth')
auth_log.setLevel(log.INFO)
try:
    _handler = WatchedFileHandler(os.getenv('AUTH_LOG', '/var/log/jmap-proxy/auth.log'))
    _handler.setFormatter(log.Formatter('%(asctime)s %(message)s', '%Y-%m-%d %H:%M:%S'))
    auth_log.addHandler(_handler)
except OSError as e:
    log.error(f'JMAP auth log not available, fail2ban sees no failed logins: {e}')


# Who may use whose mailbox, written by Hestia's v-rebuild-mail-account-shares. One share per line:
# who, whose mailbox, what they may do in it (read, manage or none), may they send as it (yes or no)
SHARES_FILE = os.getenv('SHARES_FILE', '/etc/jmap-proxy/shares')


def shares_changed():
    try:
        return os.stat(SHARES_FILE).st_mtime_ns
    except OSError:
        return 0


def shares_of(address):
    """The other mailboxes an address was given: {address: (level, may send, folders)}.
    The level is of the whole mailbox ('none' when only folders of it were given), and
    `folders` those given by themselves: {folder: level}."""
    found = {}
    try:
        with open(SHARES_FILE) as f:
            for line in f:
                part = line.rstrip('\r\n').split(None, 4)
                if len(part) < 4 or part[0].lower() != address.lower():
                    continue
                share = found.setdefault(part[1].lower(), ['none', False, {}])
                if len(part) == 5 and part[3] == 'folder':
                    if part[2] in ('read', 'manage'):
                        share[2][part[4]] = part[2]
                elif len(part) == 4 and part[2] in ('read', 'manage', 'none'):
                    share[0], share[1] = part[2], part[3] == 'yes'
    except OSError:
        pass
    return {owner: tuple(share) for owner, share in found.items()}


class Tokens:
    """Who is signed in with a token in place of their password: token -> [address, password,
    last used]. A token unused for IDLE seconds is gone; the oldest go when there are too many."""
    PREFIX = 'mct_'
    IDLE = 12 * 3600
    MOST = 2000

    def __init__(self):
        self.held = {}

    def issue(self, address, password):
        now = time.monotonic()
        for token in [t for t, (_, _, used) in self.held.items() if now - used > self.IDLE]:
            del self.held[token]
        while len(self.held) >= self.MOST:
            del self.held[min(self.held, key=lambda t: self.held[t][2])]
        token = self.PREFIX + binascii.hexlify(os.urandom(32)).decode()
        self.held[token] = [address.lower(), password, now]
        return token

    def password(self, address, token):
        """The password `token` stands for, when it is `address`'s and still good."""
        held = self.held.get(token)
        if not held or held[0] != address.lower():
            return None
        if time.monotonic() - held[2] > self.IDLE:
            del self.held[token]
            return None
        held[2] = time.monotonic()
        return held[1]

    def revoke(self, address, token):
        held = self.held.get(token)
        if held and held[0] == address.lower():
            del self.held[token]

    def revoke_all(self, address):
        """Every token of `address`: all its webmail sessions end (the owner said "not me")."""
        for token in [t for t, held in self.held.items() if held[0] == address.lower()]:
            del self.held[token]


tokens = Tokens()


class User(BaseUser):
    """
    User is person with credentials.
    User has one account per sign-in: their own mailbox, or, signing in as
    "<shared address>*<own address>" with their own password, a mailbox shared with them.
    """
    def __init__(self, username: str, password: str, loop=None, admin=None) -> None:
        self.username = username
        self.sso = None
        if admin:
            # The admin mailbox SSO (sso.py): `admin` is (mode, admin's name)
            mode, self.sso_admin = admin
            self.sso = mode
            self.shares, self.shares_as_of = {}, shares_changed()
            self.denied, self.relay_of, self.relay_as_of = False, None, relay.stamp()
            login, secret = sso.master(mode)
            account = UserAccount(f'{username}*{login}', secret, loop=loop, admin=(username, mode))
            self.accounts = {account.id: account}
            self.primary_account_id = account.id
            self.sessionState = '0'
            return
        owner, shared, login = username.rpartition('*')
        self.shares = shares_of(login)
        self.shares_as_of = shares_changed()
        self.denied = False
        self.relay_of = None
        self.relay_as_of = relay.stamp()
        if shared and owner.startswith(RELAY):
            # A personal account. Their own mailbox first: that is what checks the password
            self.relay_of = (owner[len(RELAY):].lower(), login, password)
            account = UserAccount(login, password, loop=loop)
        elif shared:
            level, may_send, folders = self.shares.get(owner.lower(), ('none', False, {}))
            if level in ('read', 'manage') or may_send or folders:
                account = UserAccount(login, password, shared=(owner.lower(), level, may_send, folders), loop=loop)
            else:
                # Not theirs to open. The password is still checked, so wrong ones count (fail2ban)
                self.denied = True
                account = UserAccount(login, password, loop=loop)
        else:
            account = UserAccount(username, password, loop=loop,
                                  send_as=[address for address, share in self.shares.items() if share[1]])
        self.accounts = {account.id: account}
        self.primary_account_id = account.id
        self.sessionState = '0'

    async def ainit(self):
        for account in self.accounts.values():
            try:
                await account.ainit()
            except AttributeError:
                continue
        if self.relay_of:
            address, login, password = self.relay_of
            await self.close()
            conf = None
            if relay.allowed(login):
                found = await asyncio.to_thread(relay.load, login, password)
                conf = next((a for a in found if a['email'] == address), None)
            if conf is None:
                self.denied = True
                return
            account = relay.RelayAccount(login, conf)
            self.accounts = {account.id: account}
            self.primary_account_id = account.id
            await account.ainit()

    def broken(self) -> bool:
        """Whether an IMAP connection of this sign-in is gone (closed by the server, or after a
        protocol error): it is signed in again then, instead of failing every request."""
        for account in self.accounts.values():
            imap = getattr(account, 'imap', None)
            if imap is None or not hasattr(imap, 'protocol'):
                continue  # no IMAP connection of its own (a personal account's relay)
            protocol = getattr(imap, 'protocol', None)
            transport = getattr(protocol, 'transport', None)
            if protocol is None or transport is None or transport.is_closing():
                return True
        return False

    async def close(self):
        for account in self.accounts.values():
            try:
                await account.imap.logout()
            except Exception:
                pass

    def get_account(self, accountId):
        try:
            return self.accounts[accountId]
        except KeyError:
            raise errors.accountNotFound()

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def display_name(self) -> str:
        return self.username


class BasicAuthBackend(AuthenticationBackend):
    def __init__(self):
        self.users = {}
    
    # where a sign-in that still owes a code is let through: the pages that take the code, and
    # signing out
    MFA_OPEN = ('/login', '/security', '/logout')

    async def authenticate(self, request):
        """The sign-in (signin), then the mailbox authenticator (mfa.py): a password that is
        right may still owe a code ("required"), or be held ("held": the holds). A token
        doesn't: it was given after the code. Calendars and contacts in an app can't show a
        page: there the holds decide as they do for a mail app."""
        await mfa.sweep()
        out = await self.signin(request)
        if out and not request.scope.get('by_token'):
            user, path = out[1], request.scope.get('path', '')
            ip = request.client.host if request.client else '-'
            # (the own address: what comes after "*" in a shared mailbox's or personal account's sign-in)
            own = user.username.rpartition('*')[2].lower()
            if path == '/dav' or path.startswith('/dav/'):
                if await mfa.app_needs(own, ip):
                    raise NotNow('{"mfa": "held"}', 403)
            elif path not in self.MFA_OPEN:
                why = await mfa.needs(own, ip, request.headers.get('User-Agent', '')[:200])
                if why:
                    raise NotNow('{"mfa": "%s"}' % why, 403)
        return out

    async def signin(self, request):
        if "Authorization" not in request.headers:
            return
        auth = request.headers["Authorization"]
        try:
            scheme, credentials = auth.split()
            if scheme.lower() != 'basic':
                return
            decoded = binascii.a2b_base64(credentials).decode("ascii")
        except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise AuthenticationError('Invalid basic auth credentials')

        shared_by = request.scope.get('shared_by')
        if shared_by and '*' not in decoded.partition(":")[0]:
            # /shared/<own address>/: the user name is the shared mailbox's address
            decoded = decoded.partition(":")[0] + '*' + shared_by + ':' + decoded.partition(":")[2]
        relay_by = request.scope.get('relay_by')
        if relay_by and '*' not in decoded.partition(":")[0]:
            # /relay/<own address>/: the user name is the personal account's address
            decoded = RELAY + decoded.partition(":")[0] + '*' + relay_by + ':' + decoded.partition(":")[2]
        elif decoded.startswith(RELAY):
            raise AuthenticationError('Invalid credentials')
        # A token in the password's place (see Tokens). One that is no longer good is no wrong
        # password: it isn't counted against the address it came from (fail2ban).
        name, _, secret = decoded.partition(":")
        if secret.startswith(sso.SsoTokens.PREFIX):
            # An admin mailbox SSO session: the token is all there is, no password behind it
            request.scope['by_token'] = True
            if shared_by or relay_by or '*' in name:
                raise AuthenticationError('Invalid credentials')
            held = sso_tokens.get(name, secret)
            if held is None:
                raise AuthenticationError('Sign in again')
            key = 'sso:' + hashlib.sha256(secret.encode()).hexdigest()
            cached = self.users.get(key)
            if cached and not cached[0].broken():
                return AuthCredentials(["authenticated"]), cached[0]
            if cached:
                self.users.pop(key, None)
                await cached[0].close()
            user = User(name.lower(), '', admin=held)
            user.secret = None
            try:
                await user.ainit()
            except Exception:
                await user.close()
                log.exception(f'admin mailbox SSO for {name[:200]!r} could not sign in')
                raise NotNow('The mailbox could not be opened', 503)
            if len(self.users) >= 200:
                _, (old, _) = self.users.popitem()
                await old.close()
            self.users[key] = (user, time.monotonic())
            return AuthCredentials(["authenticated"]), user
        if secret.startswith(Tokens.PREFIX):
            request.scope['by_token'] = True
            secret = tokens.password(name.rpartition('*')[2], secret)
            if secret is None:
                raise AuthenticationError('Sign in again')
            decoded = name + ':' + secret
        key = hashlib.sha256(decoded.encode()).hexdigest()
        cached = self.users.get(key)
        # (A change to the shares takes effect at once, not when the sign-in is next checked)
        if cached and time.monotonic() - cached[1] < 600 and cached[0].shares_as_of == shares_changed() \
                and (not cached[0].relay_of or cached[0].relay_as_of == relay.stamp()) and not cached[0].broken():
            return AuthCredentials(["authenticated"]), cached[0]
        if cached:
            self.users.pop(key, None)
            await cached[0].close()
        username, _, password = decoded.partition(":")
        if not username or not password:
            raise AuthenticationError('Invalid basic auth credentials')
        user = User(username, password)
        user.secret = password  # (what /login makes a token for)
        try:
            await user.ainit()
        except LoginFailed:
            await user.close()
            ip = request.client.host if request.client else '-'
            auth_log.warning(f'JMAP login failed: rip={ip} user={username[:200]!r}')
            raise AuthenticationError('Invalid credentials')
        except errors.serverUnavailable as e:
            # (A personal account whose own server is down or refuses it: nothing wrong here)
            await user.close()
            raise NotNow(str(e), 503)
        except Exception:
            await user.close()
            log.exception(f'JMAP login for {username[:200]!r} failed on the server side')
            raise
        if user.denied and user.relay_of:
            await user.close()
            raise NotNow('This account is not one of yours here', 403)
        if user.denied:
            await user.close()
            raise AuthenticationError('This mailbox is not shared with you')
        if len(self.users) >= 200:
            _, (old, _) = self.users.popitem()
            await old.close()
        self.users[key] = (user, time.monotonic())
        return AuthCredentials(["authenticated"]), user
