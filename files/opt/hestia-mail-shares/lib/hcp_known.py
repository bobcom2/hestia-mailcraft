"""HestiaCP kit: browsers that signed in here before (v-change-sys-blocklist-chance).

A blocklist holds an address, and addresses are shared: someone who has signed in before comes
back from a VPN another customer abused, and finds the panel and their webmail closed. The browser
tells them apart. One that signed in all the way (password, and the code when one was owed) gets to
the sign-in pages from an address that is only on a blocklist; what it still owes there (password,
code, holds) is asked as ever. It never passes an address this server banned itself.

  - panel: the cookie of its visitor footprint (hcp_fp), which this server signed. Kept here at a
    sign-in: signed_in(). Only a cookie the browser brought or was given then counts, not every
    cookie of the visitor: a fingerprint can bring a stranger's look-alike browser to the same one.
  - webmail: a random cookie of its own (hcp_kb), given after a sign-in: mail_note()

nginx looks the cookie up in what lists() returns (hcp_blocknotice): the signature of the panel's,
which can't be guessed, and webmail's as it is. Both are secrets: root reads them, and nginx.
"""
import contextlib
import json
import os
import re
import secrets
import time

import hcp_security as sec

KEEP = 180 * 86400       # a browser is forgotten this long after its last sign-in
MOST = 20                # browsers of one account or mailbox; the oldest go
TOKEN = r'[0-9a-f]{32}'


def _table(db):
    """The panel's table; the first time, the browsers that signed in before it was kept."""
    if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'signed_in'").fetchone():
        return
    db.execute('CREATE TABLE signed_in (cookie_id TEXT, user TEXT, last INTEGER, PRIMARY KEY (cookie_id, user))')
    db.execute("INSERT OR REPLACE INTO signed_in SELECT c.cookie_id, json_extract(e.data, '$.user'), MAX(e.ts) FROM events e "
               "JOIN cookies c ON c.uuid = e.uuid AND c.created <= e.ts AND c.last_seen >= e.ts "
               "WHERE e.kind = 'login' AND e.site = 'panel' AND json_extract(e.data, '$.user') IS NOT NULL GROUP BY 1, 2")


def signed_in(db, user, cookie_ids, now=None):
    """USER signed in to the panel with these cookies (in the caller's transaction)."""
    now = int(now or time.time())
    _table(db)
    for cid in cookie_ids:
        if cid:
            db.execute('INSERT OR REPLACE INTO signed_in VALUES (?, ?, ?)', (cid, user, now))
    db.execute('DELETE FROM signed_in WHERE last < ?', (now - KEEP,))
    db.execute('DELETE FROM signed_in WHERE user = ? AND cookie_id NOT IN (SELECT cookie_id FROM signed_in WHERE user = ? '
               'ORDER BY last DESC LIMIT ?)', (user, user, MOST))


def _active(user):
    try:
        with open(os.path.join(sec.HESTIA, 'data', 'users', user, 'user.conf'), encoding='utf-8') as f:
            return "SUSPENDED='yes'" not in f.read()
    except OSError:
        return False


def _panel():
    import hcp_browserblock
    import hcp_footprint as fp
    if not os.path.exists(fp.DB):
        return []
    try:
        with open(hcp_browserblock.PANEL, encoding='utf-8') as f:
            blocked = json.load(f)
    except FileNotFoundError:
        blocked = {}
    with contextlib.closing(fp.connect()) as db:
        _table(db)
        db.commit()
        rows = db.execute('SELECT cookie_id, user FROM signed_in WHERE last >= ?', (int(time.time()) - KEEP,)).fetchall()
    users = {u: _active(u) for _, u in rows if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', u)}
    return sorted({fp.sign(c).partition('.')[2] for c, u in rows if users.get(u) and c not in blocked.get(u, ())})


def mail_note(mailbox, token=''):
    """A sign-in to MAILBOX in webmail went all the way: its browser is known from now on. TOKEN:
    the cookie it brought, kept when it is one of ours. Returns the cookie's value."""
    import hcp_mfa as mfa
    now, mailbox = int(time.time()), mfa._box(mailbox)
    with contextlib.closing(mfa.connect()) as db:
        if not re.fullmatch(TOKEN, str(token or '')) or not db.execute('SELECT 1 FROM known_browsers WHERE token = ?', (token,)).fetchone():
            token = secrets.token_hex(16)
        db.execute('INSERT OR REPLACE INTO known_browsers VALUES (?, ?, ?)', (token, mailbox, now))
        db.execute('DELETE FROM known_browsers WHERE mailbox = ? AND token NOT IN (SELECT token FROM known_browsers WHERE mailbox = ? '
                   'ORDER BY last DESC LIMIT ?)', (mailbox, mailbox, MOST))
        db.commit()
    return token


def _mail():
    import hcp_mfa as mfa
    if not os.path.exists(mfa.DB):
        return []
    with contextlib.closing(mfa.connect()) as db:
        # sessions that were ended ("Not me", a new password) take what was known before with them
        if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ended'").fetchone():
            db.execute('DELETE FROM known_browsers WHERE last <= (SELECT ts FROM ended WHERE ended.mailbox = known_browsers.mailbox)')
        db.execute('DELETE FROM known_browsers WHERE last < ?', (int(time.time()) - KEEP,))
        db.commit()
        return sorted({t for (t,) in db.execute('SELECT token FROM known_browsers') if re.fullmatch(TOKEN, t)})


def lists():
    """(what the panel's cookies end on, webmail's cookies); one that can't be read is empty, and
    listed addresses then stay blocked there."""
    out = []
    for f in (_panel, _mail):
        try:
            out.append(f())
        except Exception as e:  # noqa: BLE001 - closed, not open
            print('known browsers: %s' % type(e).__name__, flush=True)
            out.append([])
    return tuple(out)
