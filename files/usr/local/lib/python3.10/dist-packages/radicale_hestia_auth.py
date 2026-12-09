"""Radicale sign-in for Hestia's MailCraft calendars: only the JMAP proxy signs in, for the mailbox
it has checked the password (or MailCraft token) of. It proves that with a password made from a
secret only it and Radicale can read: HMAC-SHA256(secret, address). Radicale listens on 127.0.0.1
only, and nobody else on the server (a hosted site's PHP, say) can make that password.

Installed as /usr/local/lib/python3.10/dist-packages/radicale_hestia_auth.py, named in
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
    def login(self, login, password):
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
