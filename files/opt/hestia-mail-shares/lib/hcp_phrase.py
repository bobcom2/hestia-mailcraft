"""Security phrases on the sign-in pages (phishing defenses): each person picks a short phrase that
the real panel and MailCraft show on their sign-in page after the name or email address is typed,
before the password. A copy of the page on another address can't show it.

The phrase shows only in a browser that has signed in to that account before: on a full sign-in
the server gives the browser a random cookie (hcp_ph) and keeps a hash of it with the account. A
page that asks for the phrase of an account from a browser it doesn't know gets the same answer
whatever the account ("new_browser"), so the phrase can't be fetched by typing someone's name, and
nobody learns which names exist.

Who: 'panel:USER' (a panel account) or 'mail:MAILBOX' (a mailbox, for MailCraft). Kept in
/var/lib/hestia-phrase/phrase.db, root's only.
"""
import base64
import hashlib
import os
import re
import secrets
import sqlite3
import time

STORE = '/var/lib/hestia-phrase'
DB = os.path.join(STORE, 'phrase.db')
MIN, MAX = 3, 60
KEEP_DAYS = 400          # a browser not seen for this long is forgotten
MOST_BROWSERS = 50       # per account; the oldest go first
WHO = re.compile(r'^(panel:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}|mail:[^\s@:]{1,64}@[A-Za-z0-9.-]{1,253})$')
TOKEN = re.compile(r'^[A-Za-z0-9_-]{40,64}$')


class Refused(Exception):
    pass


def connect(path=None):
    path = path or DB
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.execute('CREATE TABLE IF NOT EXISTS phrases (who TEXT PRIMARY KEY, phrase TEXT NOT NULL, made INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS browsers (hash TEXT NOT NULL, who TEXT NOT NULL, made INTEGER NOT NULL, '
               'last INTEGER NOT NULL, PRIMARY KEY (hash, who))')
    db.commit()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return db


def who_of(text):
    text = str(text or '').strip()
    if text.startswith('mail:'):
        text = text.lower()
    if not WHO.match(text):
        raise Refused('not an account')
    return text


def _hash(token):
    return hashlib.sha256(('hcp-phrase:' + token).encode()).hexdigest()


def clean(phrase):
    phrase = re.sub(r'\s+', ' ', str(phrase or '')).strip()
    if re.search(r'[\x00-\x1f\x7f<>]', phrase):
        raise Refused('the phrase may not hold < or >')
    if not MIN <= len(phrase) <= MAX:
        raise Refused('the phrase is %d to %d characters' % (MIN, MAX))
    return phrase


def set_phrase(who, phrase, db=None, now=None):
    db = db or connect()
    db.execute('INSERT OR REPLACE INTO phrases (who, phrase, made) VALUES (?, ?, ?)',
               (who_of(who), clean(phrase), int(now or time.time())))
    db.commit()


def clear(who, db=None):
    db = db or connect()
    db.execute('DELETE FROM phrases WHERE who = ?', (who_of(who),))
    db.commit()


def get(who, db=None):
    """The owner's own view: {'PHRASE': '' or the phrase, 'MADE': ts, 'BROWSERS': n}"""
    db = db or connect()
    who = who_of(who)
    r = db.execute('SELECT phrase, made FROM phrases WHERE who = ?', (who,)).fetchone()
    n = db.execute('SELECT COUNT(*) FROM browsers WHERE who = ? AND last >= ?',
                   (who, int(time.time()) - KEEP_DAYS * 86400)).fetchone()[0]
    return {'PHRASE': r[0] if r else '', 'MADE': r[1] if r else 0, 'BROWSERS': n}


def show(who, token, db=None, now=None):
    """What the sign-in page shows: {'STATE': 'shown', 'PHRASE': ...} in a browser that signed in
    to WHO before and WHO has a phrase; 'no_phrase' there when WHO has none; else 'new_browser'
    (the same for any name, real or not)."""
    now = int(now or time.time())
    unknown = {'STATE': 'new_browser', 'PHRASE': ''}
    try:
        who = who_of(who)
    except Refused:
        return unknown
    if not TOKEN.match(str(token or '')):
        return unknown
    db = db or connect()
    h = _hash(token)
    r = db.execute('SELECT last FROM browsers WHERE hash = ? AND who = ?', (h, who)).fetchone()
    if not r or r[0] < now - KEEP_DAYS * 86400:
        return unknown
    db.execute('UPDATE browsers SET last = ? WHERE hash = ? AND who = ?', (now, h, who))
    db.commit()
    p = db.execute('SELECT phrase FROM phrases WHERE who = ?', (who,)).fetchone()
    return {'STATE': 'shown', 'PHRASE': p[0]} if p else {'STATE': 'no_phrase', 'PHRASE': ''}


def remember(who, token='', db=None, now=None):
    """After a full sign-in: this browser is known for WHO from now on. TOKEN: the browser's
    cookie if it has one (kept), else a new one is made. Returns the token for the cookie."""
    now = int(now or time.time())
    who = who_of(who)
    db = db or connect()
    if not TOKEN.match(str(token or '')):
        token = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')
    db.execute('INSERT OR REPLACE INTO browsers (hash, who, made, last) VALUES (?, ?, COALESCE('
               '(SELECT made FROM browsers WHERE hash = ? AND who = ?), ?), ?)',
               (_hash(token), who, _hash(token), who, now, now))
    db.execute('DELETE FROM browsers WHERE who = ? AND hash NOT IN (SELECT hash FROM browsers WHERE who = ? '
               'ORDER BY last DESC LIMIT ?)', (who, who, MOST_BROWSERS))
    db.execute('DELETE FROM browsers WHERE last < ?', (now - KEEP_DAYS * 86400,))
    db.commit()
    return token


def forget(who, db=None):
    """Every browser forgotten for WHO: the phrase shows again only after a new sign-in."""
    db = db or connect()
    n = db.execute('DELETE FROM browsers WHERE who = ?', (who_of(who),)).rowcount
    db.commit()
    return n
