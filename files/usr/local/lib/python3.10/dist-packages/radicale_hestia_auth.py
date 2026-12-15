"""Radicale sign-in for Hestia's MailCraft calendars: only the JMAP proxy signs in, for the mailbox
it has checked the password (or MailCraft token) of. It proves that with a password made from a
secret only it and Radicale can read: HMAC-SHA256(secret, address). Radicale listens on 127.0.0.1
only, and nobody else on the server (a hosted site's PHP, say) can make that password.

Installed as /usr/local/lib/python3.X/dist-packages/radicale_hestia_auth.py (X: the server's Python,
3.10 on Ubuntu 22.04, 3.14 on 26.04), named in
/etc/radicale/config as [auth] type = radicale_hestia_auth. The secret: /etc/radicale/hestia-secret
(root:radicale 0440), the same as /etc/jmap-proxy/radicale-secret (root:jmapproxy 0440)."""
import hashlib
import hmac
import re

from radicale import auth

SECRET_FILE = '/etc/radicale/hestia-secret'
ADDRESS = re.compile(r'[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}')


def password_for(secret, address):
    return hmac.new(secret, address.encode(), hashlib.sha256).hexdigest()


class Auth(auth.BaseAuth):
    # Later Radicale versions (3.6 on Ubuntu 26.04) call _login() from a login() of their own that
    # adds caching and returns a pair; 3.0.6 (Ubuntu 22.04) has no _login() and calls login() directly
    def _login(self, login, password):
        address = (login or '').strip().lower()
        if not ADDRESS.fullmatch(address) or '..' in address:
            return ''
        try:
            with open(SECRET_FILE, 'rb') as f:
                secret = f.read().strip()
        except OSError:
            return ''
        if len(secret) < 32:
            return ''
        if hmac.compare_digest(password_for(secret, address), password or ''):
            return address
        return ''

    if not hasattr(auth.BaseAuth, '_login'):
        login = _login
