"""A lost or rooted device is no longer a trusted device of its account, and can be watched for.

Untrust (untrust, called by hcp_mdm.revoke): when a device is marked lost or compromised, is
retired, or is found rooted without being allowed, what made it a trusted device goes with its
passkeys and its computer registration:
  its trusted browsers   "Trust this device" at the panel's sign-in (hcp_footprint: trusted), by
                         the browsers the device enrolled with; one that another active device of
                         the account uses too is kept
  its sign-in certificate  revoked for good (hcp_mdm_windows: signin_certs)

The watch list ("Sign it out if it's used again", v-change-mdm-device USER ID signout yes|no): a
device on it is recognized when it shows up again, by
  browser      its enrolled browser at the panel (hcp_mdm.gate)
  trusted      a trusted-device cookie that was taken away (hcp_footprint.trust_check)
  certificate  its sign-in certificate at the device check (hcp_devcheck.record)
  app, computer, windows, apple   its own check-ins, by the secret or identity it enrolled with
Each sighting closes the account's panel sessions from that address (all of them when the address
is not known), is kept (sightings; one line per way and address in ten minutes), goes to the
device's history and so to the event log, and is told to the account and the main administrator,
once an hour per device at most. A personal (byod) device's address is used, never kept or told.

Rooted (rooted, called by hcp_mdm.check_all): a phone or tablet whose rooting is sure ("yes") and
allowed neither by the policy nor for that device is untrusted once; "suspected" is told once and
nothing is removed. When it is allowed or no longer rooted the mark goes, so a later time counts
again. Nothing comes back by itself.

Kept in the device management's database (/var/lib/hestia-mdm/mdm.db): watch, sightings, gone
(what was taken away, so that it is recognized: the id and the hash of its secret, never a
secret), untrusted.
"""
import hashlib
import hmac
import os
import re
import socket
import time

import hcp_security as sec
import hcp_mdm as mdm

TELL_EVERY = 3600            # one alert per device in this long
LINE_FOR = 600               # one sighting line per way and address in this long
KEEP_SIGHTINGS = 400 * 86400
HOW = {'browser': 'its browser came to the panel',
       'trusted': 'a browser showed the trusted-device cookie that was taken away from it',
       'certificate': 'a browser showed its sign-in certificate',
       'app': 'the Hestia app on it checked in',
       'computer': 'its check script ran',
       'windows': 'it called in to Windows management',
       'apple': 'it called in to Apple management'}
WHY = {'lost': 'marked lost', 'compromised': 'marked compromised', 'rooted': 'rooted and not allowed', 'hand': 'put on the list by hand'}


def _tables(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'untrusted'").fetchone():
        return db
    db.executescript('''
        CREATE TABLE IF NOT EXISTS watch (
            device TEXT PRIMARY KEY, user TEXT, since INTEGER, actor TEXT, why TEXT, told INTEGER DEFAULT 0,
            seen INTEGER DEFAULT 0, last INTEGER DEFAULT 0, last_ip TEXT DEFAULT '', last_how TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS sightings (
            id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, last INTEGER, count INTEGER DEFAULT 1, device TEXT, user TEXT,
            how TEXT, ip TEXT, place TEXT, done TEXT);
        CREATE INDEX IF NOT EXISTS sightings_device ON sightings (device, ts);
        CREATE TABLE IF NOT EXISTS gone (
            kind TEXT NOT NULL, key TEXT NOT NULL, secret TEXT, device TEXT, user TEXT, label TEXT, ts INTEGER,
            PRIMARY KEY (kind, key));
        CREATE TABLE IF NOT EXISTS untrusted (device TEXT PRIMARY KEY, ts INTEGER, why TEXT);
    ''')
    return db


def connect():
    return _tables(mdm.connect())


# ------------------------------------------------------------------ untrust

def _trusted_browsers(db, dev):
    """(footprint module, its database, the trusted-device rows of this device, how many were kept
    because another active device of the account uses the same browser)."""
    fp = mdm._mod('hcp_footprint')
    if not fp or not dev['visitors']:
        return fp, None, [], 0
    fdb = fp.connect()
    fp._trust_table(fdb)
    mine = mdm._now(dev['visitors'])
    others = set()
    for d in mdm._rows(db, "WHERE user = ? AND state = 'active' AND id != ?", (dev['user'], dev['id'])):
        others |= mdm._now(d['visitors'])
    rows, kept = [], 0
    for r in fdb.execute('SELECT id, uuid, secret, label FROM trusted WHERE user = ?', (dev['user'],)).fetchall():
        now = {r[1], fp._root(fdb, r[1])}
        if not now & mine:
            continue
        if now & others:
            kept += 1
        else:
            rows.append(r)
    return fp, fdb, rows, kept


def untrust(db, dev):
    """What made DEV a trusted device, beyond its passkeys, is taken away. Returns what was done, in
    words. Called before the computer registration is removed, so that the computer is recognized
    should it check in again."""
    _tables(db)
    done = []
    now = int(time.time())
    # the computer's own secret (its hash), before the registration goes
    dv = mdm._mod('hcp_device')
    if dev.get('computer') and dv:
        try:
            for c in dv.load(dev['user']):
                if c.get('ID') == dev['computer'] and c.get('SECRET'):
                    with db:
                        db.execute('INSERT OR REPLACE INTO gone (kind, key, secret, device, user, label, ts) VALUES (?,?,?,?,?,?,?)',
                                   ('computer', dev['computer'], str(c['SECRET']), dev['id'], dev['user'], mdm._text(c.get('HOST'), 60), now))
        except Exception:
            pass
    try:
        fp, fdb, rows, kept = _trusted_browsers(db, dev)
        if rows:
            with db:
                for tid, _, secret, label in rows:
                    db.execute('INSERT OR REPLACE INTO gone (kind, key, secret, device, user, label, ts) VALUES (?,?,?,?,?,?,?)',
                               ('trust', tid, secret or '', dev['id'], dev['user'], mdm._text(label, 60), now))
            with fdb:
                for tid, _, _, _ in rows:
                    fdb.execute('DELETE FROM trusted WHERE user = ? AND id = ?', (dev['user'], tid))
            done.append('its trusted browser removed' if len(rows) == 1 else 'its %d trusted browsers removed' % len(rows))
        if kept:
            done.append('a trusted browser kept (another of the account\'s devices uses it too)')
    except Exception:
        done.append('its trusted browsers could not be looked up')
    win = mdm._mod('hcp_mdm_windows')
    if win:
        try:
            if win.signin_revoke(dev['id']):
                done.append('its sign-in certificate revoked')
        except Exception:
            pass
    return done


# ------------------------------------------------------------------ the watch list

def on(db, did):
    """Whether the device is on the watch list."""
    try:
        return bool(_tables(db).execute('SELECT 1 FROM watch WHERE device = ?', (did,)).fetchone())
    except Exception:
        return False


def watch_on(db, dev, actor='', why='hand'):
    _tables(db)
    with db:
        db.execute('INSERT OR IGNORE INTO watch (device, user, since, actor, why) VALUES (?,?,?,?,?)',
                   (dev['id'], dev['user'], int(time.time()), mdm._text(actor, 40), why if why in WHY else 'hand'))


def watch_off(db, did):
    _tables(db)
    with db:
        return db.execute('DELETE FROM watch WHERE device = ?', (did,)).rowcount


def forget(db, did):
    """A device deleted for good: nothing of it is kept."""
    _tables(db)
    with db:
        for table in ('watch', 'sightings', 'gone', 'untrusted'):
            db.execute('DELETE FROM %s WHERE device = ?' % table, (did,))


def state(db, dev):
    """The watch on DEV for the dashboard: {ON, SINCE, ACTOR, WHY, SEEN, LAST, LAST_HOW, SIGHTINGS}."""
    try:
        _tables(db)
        w = db.execute('SELECT since, actor, why, seen, last, last_how FROM watch WHERE device = ?', (dev['id'],)).fetchone()
        rows = db.execute('SELECT ts, last, count, how, ip, place, done FROM sightings WHERE device = ? ORDER BY ts DESC LIMIT 20',
                          (dev['id'],)).fetchall()
    except Exception:
        w, rows = None, []
    out = {'ON': 'yes' if w else 'no', 'SINCE': w[0] if w else 0, 'ACTOR': (w[1] or '') if w else '',
           'WHY': WHY.get(w[2], '') if w else '', 'SEEN': w[3] if w else 0, 'LAST': w[4] if w else 0,
           'LAST_HOW': HOW.get(w[5], '') if w else '',
           'SIGHTINGS': [{'TS': r[0], 'LAST': r[1] or r[0], 'COUNT': r[2] or 1, 'HOW': HOW.get(r[3], r[3]), 'IP': r[4] or '',
                          'PLACE': r[5] or '', 'DONE': r[6] or ''} for r in rows]}
    return out


# ------------------------------------------------------------------ a sighting

def end_sessions(user, ip=''):
    """The account's panel sessions opened from IP are closed; with no address, all of them.
    Returns how many."""
    base = os.path.join(mdm.HESTIA, 'data', 'sessions')
    mark = ('user|s:%d:"%s";' % (len(user), user)).encode()
    at = ('user_combined_ip|s:%d:"%s";' % (len(ip), ip)).encode() if ip else b''
    n = 0
    try:
        names = os.listdir(base)
    except OSError:
        return 0
    for name in names:
        if not name.startswith('sess_'):
            continue
        path = os.path.join(base, name)
        try:
            with open(path, 'rb') as f:
                data = f.read(1 << 20)
            if mark in data and (not at or at in data):
                os.remove(path)
                n += 1
        except OSError:
            continue
    return n


def _place(ip):
    fp = mdm._mod('hcp_footprint')
    try:
        net = fp.ip_layer(ip) if fp and ip else {}
    except Exception:
        net = {}
    return ', '.join(str(x) for x in (net.get('city'), net.get('region'), net.get('country')) if x)[:120]


def _dashboard():
    """Where the security dashboard is, for a link in a notice."""
    try:
        import hcp_secdash as dash
        c = dash.front_conf()
        if c.get('ON') == 'yes' and c.get('DOMAIN'):
            return 'https://%s/list/security/' % c['DOMAIN']
    except Exception:
        pass
    port = mdm._conf(os.path.join(mdm.HESTIA, 'conf', 'hestia.conf')).get('BACKEND_PORT', '8083')
    return 'https://%s:%s/list/security/' % (socket.getfqdn(), port)


def mailboxes_at(user, ip):
    """The mailboxes of USER with a mail app connected from IP now (doveadm who), or signed in to
    from IP in the last day (the event log): for the notice, nothing is done to them."""
    ev = mdm._mod('hcp_events')
    if not ev or not ip:
        return []
    found = set()
    try:
        code, out, _ = sec._run(['doveadm', 'who', '-1'], 30)
        for line in out.splitlines()[1:] if code == 0 else ():
            f = line.split()
            # (a login by somebody else into the mailbox, "box*master", is not the mailbox's own)
            if len(f) >= 4 and f[3] == ip and '@' in f[0] and '*' not in f[0]:
                found.add(f[0].lower())
    except Exception:
        pass
    try:
        for r in ev.search(account=user, ip=ip, kind='signin', days=1, limit=300):
            if '@' in str(r.get('MAILBOX') or ''):
                found.add(str(r['MAILBOX']).lower())
    except Exception:
        pass
    out = []
    for box in sorted(found):
        try:
            if re.fullmatch(r'[a-z0-9._+-]{1,64}@[a-z0-9.-]{1,190}', box) and ev.owner_of(box) == user:
                out.append(box)
        except Exception:
            pass
    return out[:20]


def sighting(did, how, ip='', db=None):
    """A watched device showed up again. Returns {DEVICE, CLOSED, TOLD}, or None when the device is
    not on the watch list. A fault in here never stops what called it."""
    try:
        db = _tables(db or mdm.connect())
        w = db.execute('SELECT user, told, since, why FROM watch WHERE device = ?', (did,)).fetchone()
        if not w or how not in HOW:
            return None
        rows = mdm._rows(db, 'WHERE id = ?', (did,))
        if not rows:
            return None
        dev = rows[0]
        user, now = dev['user'], int(time.time())
        ip = mdm._text(ip, 64)
        closed = end_sessions(user, ip)
        byod = dev['ownership'] == 'byod'
        kept_ip = '' if byod else ip
        place = '' if byod else _place(ip)
        where = (' from %s%s' % (kept_ip, ' (%s)' % place if place else '')) if kept_ip else ''
        done = ('%d panel session%s of the account%s closed' % (closed, '' if closed == 1 else 's', ' from that address' if ip else '')
                if closed else 'no panel session of the account was open' + (' from that address' if ip else ''))
        line = db.execute('SELECT id FROM sightings WHERE device = ? AND how = ? AND ip = ? AND last >= ?',
                          (did, how, kept_ip, now - LINE_FOR)).fetchone()
        with db:
            db.execute('DELETE FROM sightings WHERE ts < ?', (now - KEEP_SIGHTINGS,))
            if line:
                db.execute('UPDATE sightings SET last = ?, count = count + 1 WHERE id = ?', (now, line[0]))
                if closed:
                    db.execute('UPDATE sightings SET done = ? WHERE id = ?', (done, line[0]))
            else:
                db.execute('INSERT INTO sightings (ts, last, count, device, user, how, ip, place, done) VALUES (?,?,1,?,?,?,?,?,?)',
                           (now, now, did, user, how, kept_ip, place, done))
                mdm._event(db, user, dev, 'sighted', 'on the watch list and used again: %s%s; %s' % (HOW[how], where, done))
            db.execute('UPDATE watch SET seen = seen + 1, last = ?, last_ip = ?, last_how = ? WHERE device = ?', (now, kept_ip, how, did))
        told = False
        if now - int(w[1] or 0) >= TELL_EVERY:
            with db:
                db.execute('UPDATE watch SET told = ? WHERE device = ?', (now, did))
            root = mdm._conf(os.path.join(mdm.HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
            name = mdm._esc(dev['name'] or dev['model'] or 'Device')
            html = '<p>The device <b>%s</b> of <b>%s</b> is on the watch list (%s) and was used again: %s%s, on %s.</p><p>%s.</p>' % (
                name, mdm._esc(user), WHY.get(w[3], WHY['hand']), HOW[how], mdm._esc(where),
                time.strftime('%Y-%m-%d %H:%M', time.localtime(now)), done[0].upper() + done[1:])
            boxes = [] if byod else mailboxes_at(user, ip)
            base = _dashboard()
            if boxes:
                html += ('<p>Mailboxes of this account with a mail app connected from that address now, or signed in to from it in the '
                         'last day: %s. Nothing was done to them. '
                         'Each has its own panel, where its sessions can be ended or a new password asked for.</p>') % ', '.join(
                             '<a href="%s#mailbox/%s">%s</a>' % (mdm._esc(base), mdm._esc(b), mdm._esc(b)) for b in boxes)
            html += ('<p>The device\'s page in the <a href="%s#mdm">security dashboard</a> lists each time it was seen. '
                     'An administrator can stop watching it there, or mark it found. While it keeps showing up this is told once an hour at most.</p>') % mdm._esc(base)
            for who in {user, root}:
                mdm._tell(who, 'A watched device was used again', html)
            told = True
        return {'DEVICE': did, 'CLOSED': closed, 'TOLD': told}
    except Exception as e:
        try:
            sec._run([os.path.join(mdm.HESTIA, 'bin', 'v-log-action'), 'system', 'Warning', 'Security',
                      'The device watch had a fault: %s' % type(e).__name__], 30)
        except Exception:
            pass
        return None


def _hash(secret):
    return hashlib.sha256(str(secret or '').encode()).hexdigest()


def by_trust(tid, secret, ip=''):
    """A trusted-device cookie no account has any more: when it is one taken away from a watched
    device, that is a sighting."""
    try:
        if not re.fullmatch(r'[0-9a-f]{16}', tid or ''):
            return None
        db = connect()
        r = db.execute("SELECT secret, device FROM gone WHERE kind = 'trust' AND key = ?", (tid,)).fetchone()
        if not r or not r[0] or not hmac.compare_digest(r[0], _hash(secret)):
            return None
        return sighting(r[1], 'trusted', ip, db)
    except Exception:
        return None


def by_computer(user, cid, secret, ip=''):
    """A computer's check with a registration that was taken away, or of a watched device."""
    try:
        if not re.fullmatch(r'[0-9a-f]{16}', cid or ''):
            return None
        db = connect()
        r = db.execute("SELECT secret, device FROM gone WHERE kind = 'computer' AND key = ? AND user = ?", (cid, user)).fetchone()
        if r and r[0] and hmac.compare_digest(r[0], _hash(secret)):
            return sighting(r[1], 'computer', ip, db)
        return None
    except Exception:
        return None


def of_computer(user, cid, ip=''):
    """A registered computer that just proved itself: a sighting when its device is watched."""
    try:
        db = connect()
        r = db.execute('SELECT id FROM devices WHERE user = ? AND computer = ?', (user, cid)).fetchone()
        return sighting(r[0], 'computer', ip, db) if r else None
    except Exception:
        return None


def by_cert(serial, fingerprint, ip=''):
    """A sign-in certificate a browser showed, in use or revoked: a sighting when its device is watched."""
    try:
        win = mdm._mod('hcp_mdm_windows')
        serial = (serial or '').upper().lstrip('0')
        fingerprint = (fingerprint or '').lower().replace(':', '')
        if not win or not re.fullmatch(r'[0-9A-F]{1,64}', serial) or not re.fullmatch(r'[0-9a-f]{40}', fingerprint):
            return None
        r = win.connect().execute('SELECT mdm, fp FROM signin_certs WHERE serial = ?', (serial,)).fetchone()
        if not r or not hmac.compare_digest(r[1] or '', fingerprint):
            return None
        return sighting(r[0], 'certificate', ip)
    except Exception:
        return None


# ------------------------------------------------------------------ rooted and not allowed

def rooted(db, dev, post, pol, root=''):
    """One active device, at each judging: untrusted once when it is rooted for sure and not
    allowed; told once when that is only suspected. Returns 'untrusted', 'suspected' or ''."""
    _tables(db)
    did = dev['id']
    r = post.get('rooted') or {}
    p = mdm._for(pol, dev)
    allowed = p.get('ALLOW_ROOTED') == 'yes' or dev['root_allowed'] == 'yes'
    had = db.execute('SELECT why FROM untrusted WHERE device = ?', (did,)).fetchone()
    value = r.get('VALUE')
    if dev['kind'] == 'computer' or dev['state'] != 'active' or allowed or value not in ('yes', 'suspected'):
        if had:
            with db:
                db.execute('DELETE FROM untrusted WHERE device = ?', (did,))
        return ''
    if had and (had[0] == 'rooted' or value == 'suspected'):
        return ''
    now = int(time.time())
    name = mdm._esc(dev['name'] or dev['model'] or 'Device')
    root = root or mdm._conf(os.path.join(mdm.HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
    if value == 'suspected':
        with db:
            db.execute('INSERT OR REPLACE INTO untrusted (device, ts, why) VALUES (?,?,?)', (did, now, 'suspected'))
        html = ('<p>The device <b>%s</b> of <b>%s</b> may be rooted or jailbroken: %s</p><p>That is not sure, so nothing was taken '
                'away from it. Have a look, and say on its page whether it is.</p>') % (name, mdm._esc(dev['user']), mdm._esc(r.get('NOTE') or ''))
        for who in {dev['user'], root}:
            mdm._tell(who, 'A device may be rooted', html)
        return 'suspected'
    taken = mdm.revoke(db, dev)
    with db:
        db.execute('INSERT OR REPLACE INTO untrusted (device, ts, why) VALUES (?,?,?)', (did, now, 'rooted'))
        mdm._event(db, dev['user'], dev, 'rooted', 'rooted or jailbroken and not allowed: no longer a trusted device (%s)' % ', '.join(taken))
    html = ('<p>The device <b>%s</b> of <b>%s</b> is rooted or jailbroken, and the device policy does not allow that. It is no longer a '
            'trusted device of the account: %s.</p><p>It can still sign in with the password and the second factor. To let this one device '
            'be rooted, allow it on its page; what was taken away has to be added again by its owner.</p>') % (
                name, mdm._esc(dev['user']), mdm._esc(', '.join(taken)))
    for who in {dev['user'], root}:
        mdm._tell(who, 'A rooted device is no longer trusted', html)
    return 'untrusted'
