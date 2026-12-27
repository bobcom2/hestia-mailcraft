#!/usr/bin/python3
"""Passwords held against the list of leaked ones (hcp_pwlist), for the panel's users and mailboxes.

  refuse(password, who)    why a new password isn't taken ('' = it is): it is in the list, or it is
                           the one in use now
  seen(who, sha1)          after a sign-in with the right password: its owner is told, once for each
                           password, when it is in the list. The sign-in itself is never touched.

WHO is a user of the panel or a mailbox (with an @). A server without the list, or whose list can't
be read, takes every password as before. Passwords and what is made from them are never kept: only
which password (a mark of its stored hash) its owner was told about."""
import ctypes
import ctypes.util
import hashlib
import hmac
import html
import re
import sys
import time

import hcp_pwlist as pw

LEAKED = 'this password is on the list of leaked passwords: choose another one'
SAME = 'this is the password in use now: choose a new one'
SHADOW = '/etc/shadow'
DOMAINS = '/etc/exim4/domains/%s/passwd'


def stored(who):
    """The stored hash of WHO's password, '' when there is none."""
    name, at, domain = who.rpartition('@')
    if at and not re.fullmatch(r'[a-z0-9.-]+', domain):
        return ''
    try:
        with open(DOMAINS % domain if at else SHADOW, encoding='utf-8', errors='replace') as f:
            for line in f:
                part = line.rstrip('\n').split(':')
                if part[0] == (name if at else who) and len(part) > 1:
                    return part[1]
    except OSError:
        pass
    return ''


def same(password, hashed):
    """Whether PASSWORD is the one HASHED was made from (what the system's crypt knows: bcrypt,
    yescrypt, sha-512, md5). False when that can't be told."""
    hashed = re.sub(r'^\{[A-Z0-9.-]+\}', '', hashed)
    if not hashed.startswith('$'):
        return False
    try:
        lib = ctypes.CDLL(ctypes.util.find_library('crypt') or 'libcrypt.so.1')
        lib.crypt.restype = ctypes.c_char_p
        lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        out = lib.crypt(password.encode('utf-8', 'surrogateescape'), hashed.encode())
    except (OSError, AttributeError, ValueError):
        return False
    return bool(out) and hmac.compare_digest(out, hashed.encode())


def refuse(password, who=''):
    who = who.lower() if '@' in who else who
    if who and same(password, stored(who)):
        return SAME
    try:
        return LEAKED if pw.conf() and pw.leaked(password) else ''
    except pw.Fail as e:
        print('leaked passwords: not checked: %s' % e, file=sys.stderr)
        return ''


def _first(who, mark):
    """Whether WHO is yet to be told about this password; from now on they are."""
    import hcp_mfa as mfa
    db = mfa.connect()
    try:
        db.execute('CREATE TABLE IF NOT EXISTS leaked_told (who TEXT PRIMARY KEY, mark TEXT, ts INTEGER)')
        done = db.execute('INSERT INTO leaked_told VALUES (?, ?, ?) ON CONFLICT (who) DO UPDATE SET mark = excluded.mark, '
                          'ts = excluded.ts WHERE mark != excluded.mark', (who, mark, int(time.time()))).rowcount
        db.commit()
        return done == 1
    finally:
        db.close()


def _forget(who):
    import hcp_mfa as mfa
    db = mfa.connect()
    try:
        db.execute('DELETE FROM leaked_told WHERE who = ?', (who,))
        db.commit()
    finally:
        db.close()


WORDS = ('The password of %s is on a public list of passwords that were stolen from other websites. It does not mean that '
         'anyone got into your account, but people who break in try the passwords of that list first.\n\n'
         'Choose a new one that you use nowhere else%s\n\nYou can keep signing in until then. If you use this password '
         'anywhere else, change it there too.')


def _tell(who):
    if '@' in who:
        import hcp_mfa as mfa
        db = mfa.connect()
        try:
            return bool(mfa._tell_owner(db, who, 'Your password is on a list of leaked passwords',
                                        WORDS % (who, ':\n' + mfa.page_url(who))))
        finally:
            db.close()
    import hcp_respond as rs
    text = WORDS % ('your account %s' % who, ': click your name at the top right of the panel.')
    rs._tell(who, 'Your password is on a list of leaked passwords',
             ''.join('<p>%s</p>' % html.escape(t) for t in text.split('\n\n')))
    return True


def seen(who, sha1):
    """Returns whether the owner was told now."""
    who = str(who).strip()
    who = who.lower() if '@' in who else who
    if not re.fullmatch(r'[0-9a-fA-F]{40}', str(sha1 or '')) or not pw.conf():
        return False
    try:
        if not pw.leaked_hash(sha1):
            return False
    except pw.Fail:
        return False
    now = stored(who)
    if not now or not _first(who, hashlib.sha256(now.encode()).hexdigest()):
        return False
    if not _tell(who):
        _forget(who)
        return False
    return True
