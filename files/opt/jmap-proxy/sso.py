"""Admin mailbox SSO (Hestia).

An admin opens someone's mailbox from the panel for troubleshooting. Hestia's
v-add-mail-account-sso leaves a one-time ticket here (TICKETS/<sha256 of it>, JSON:
address, mode, admin, reason, expires) and sends the admin to MailCraft with it. The page
trades the ticket at /jmap/sso for a session token (SsoTokens). The proxy then signs in to
Dovecot as "<address>*<master login>" with a secret only it knows (SECRETS), so nobody needs
or changes the mailbox's password:
  read  hestia-sso       Dovecot gives it lookup + read only (global ACL): nothing changes,
                         read marks included (this proxy keeps those on the admin's screen)
  full  hestia-sso-full  what the owner can do, sending as them included
Tickets live a minute and work once; a session ends after IDLE without use, at sign-out, or
when the proxy restarts.
"""
import binascii
import hashlib
import json
import os
import time

TICKETS = '/var/lib/jmap-proxy/sso-tickets'
SECRETS = '/etc/jmap-proxy/sso-master'
MASTER = {'read': 'hestia-sso', 'full': 'hestia-sso-full'}


def redeem(ticket):
    """The ticket's details, once: the file is gone after this whether it was good or not."""
    if not isinstance(ticket, str) or not 20 <= len(ticket) <= 200:
        return None
    path = os.path.join(TICKETS, hashlib.sha256(ticket.encode()).hexdigest())
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if not isinstance(data, dict) or data.get('mode') not in MASTER:
        return None
    if not isinstance(data.get('expires'), (int, float)) or data['expires'] < time.time():
        return None
    if not isinstance(data.get('address'), str) or '@' not in data['address'] or '*' in data['address']:
        return None
    return data


def master(mode):
    """(login, secret) of the master login for `mode`."""
    login = MASTER[mode]
    with open(SECRETS) as f:
        for line in f:
            name, _, secret = line.strip().partition(' ')
            if name == login and secret:
                return login, secret
    raise LookupError(f'No secret for {login} in {SECRETS}')


class SsoTokens:
    """Admin sessions: token -> [address, mode, admin, last used]."""
    PREFIX = 'mcs_'
    IDLE = 2 * 3600
    MOST = 200

    def __init__(self):
        self.held = {}

    def issue(self, address, mode, admin):
        now = time.monotonic()
        for token in [t for t, h in self.held.items() if now - h[3] > self.IDLE]:
            del self.held[token]
        while len(self.held) >= self.MOST:
            del self.held[min(self.held, key=lambda t: self.held[t][3])]
        token = self.PREFIX + binascii.hexlify(os.urandom(32)).decode()
        self.held[token] = [address.lower(), mode, admin, now]
        return token

    def get(self, address, token):
        """(mode, admin) of a session that is `address`'s and still good, else None."""
        held = self.held.get(token)
        if not held or held[0] != address.lower():
            return None
        if time.monotonic() - held[3] > self.IDLE:
            del self.held[token]
            return None
        held[3] = time.monotonic()
        return held[1], held[2]

    def revoke(self, address, token):
        held = self.held.get(token)
        if held and held[0] == address.lower():
            del self.held[token]


sso_tokens = SsoTokens()
