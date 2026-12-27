"""Program updates on the organization's Windows PCs.

A small program on the PC (device-check/hestia-updates.ps1) runs as Windows' system account. It tells
which of its programs have an update in Microsoft's public catalog, asks which of those may go in, and
puts them in with Microsoft's own module (Microsoft.WinGet.Client). What it can be told is only "update
this program to this version": the PC itself checks that it has the program and that the catalog offers
that version as an update. It can't be told to run a command or to install something new.

When an update may go in:
- PROGRAMS (hcp_patch) is on. A PC in the test ring takes a version as soon as it is seen here, the
  others once it has been known DELAY_DAYS and nothing is held. While a newer version still waits, the
  one before it goes in when that has waited long enough.
- Nobody is using the PC (it is locked, or nobody is signed in), and the program isn't one that is
  left alone (never).
- A person asking for it in the dashboard (order) goes before all of that, at the PC's next call.
The same version is tried three times at most, a day apart. A personal PC is never taken on; one that
becomes personal, is retired or is let go is told so at its next call, and its program removes itself.
"""
import hashlib
import hmac
import re
import secrets
import time

import hcp_security as sec
import hcp_mdm as mdm
import hcp_catalog as catalog
import hcp_inventory as inventory
import hcp_patch as patch

Fail = mdm.Fail
CODE_MINUTES = 15
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
MAX_BODY = 512 * 1024
MAX_PACKAGES = 400
MAX_OFFERS = 12         # how many of a program's newer versions are looked at
AT_ONCE = 5             # automatic updates given in one call
TRIES = 3
AGAIN = 20 * 3600       # after one that failed
LOST = 3 * 3600         # one that was given and never answered
KEEP_DAYS = 400
ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.+_\-]{0,127}$')
# what the program on the PC itself runs on
SELF = ('microsoft.powershell', 'microsoft.powershell.preview', 'microsoft.appinstaller')
BY_ITSELF = 'the update manager'


def connect():
    db = inventory.connect()
    tables(db)
    return db


def tables(db):
    for t in ('''pc_agents (device TEXT PRIMARY KEY, secret TEXT, created INTEGER, seen INTEGER DEFAULT 0, ip TEXT DEFAULT '',
                 version TEXT DEFAULT '', runs_on TEXT DEFAULT '', busy TEXT DEFAULT '', booted INTEGER DEFAULT 0, error TEXT DEFAULT '', leaving TEXT DEFAULT '')''',
              'pc_agent_codes (code TEXT PRIMARY KEY, device TEXT, expires INTEGER, actor TEXT)',
              '''pc_updates (device TEXT, package TEXT, name TEXT, have TEXT, newest TEXT, offers TEXT DEFAULT '', seen INTEGER,
                 PRIMARY KEY (device, package))''',
              'pc_versions (package TEXT, version TEXT, first INTEGER, PRIMARY KEY (package, version))',
              'pc_orders (device TEXT, package TEXT, created INTEGER, actor TEXT, PRIMARY KEY (device, package))',
              'pc_never (package TEXT PRIMARY KEY, since INTEGER, actor TEXT)',
              '''pc_runs (id INTEGER PRIMARY KEY, device TEXT, package TEXT, name TEXT, was TEXT, version TEXT, actor TEXT, sent INTEGER,
                 done INTEGER DEFAULT 0, ok TEXT DEFAULT '', status TEXT DEFAULT '', code TEXT DEFAULT '', reboot TEXT DEFAULT '', now TEXT DEFAULT '')'''):
        db.execute('CREATE TABLE IF NOT EXISTS ' + t)


def _hash(v):
    return hashlib.sha256(str(v or '').encode()).hexdigest()


def fits(dev):
    """Whether this program belongs on it: a Windows PC of the organization's own, still in use."""
    return inventory.wanted(dev) and dev['platform'] == 'windows'


# ------------------------------------------------------------------ setting it up

def new_code(user, did, actor=''):
    """A one-time code that sets the program up on this one PC."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    if not fits(dev):
        raise Fail(sec.E_INVALID, "only a Windows PC that belongs to the organization can take updates from here")
    code, now = ''.join(secrets.choice(ALPHABET) for _ in range(12)), int(time.time())
    with db:
        db.execute('DELETE FROM pc_agent_codes WHERE expires < ? OR device = ?', (now, did))
        db.execute('INSERT INTO pc_agent_codes (code, device, expires, actor) VALUES (?,?,?,?)',
                   (_hash(code), did, now + CODE_MINUTES * 60, mdm._text(actor, 40)))
    return {'CODE': code, 'MINUTES': CODE_MINUTES}


def _of_code(db, code):
    code = re.sub(r'[^A-Z0-9]', '', str(code or '').upper())
    r = db.execute('SELECT device, actor FROM pc_agent_codes WHERE code = ? AND expires >= ?', (_hash(code), int(time.time()))).fetchone()
    rows = mdm._rows(db, 'WHERE id = ?', (r[0],)) if r else []
    if not rows or not fits(rows[0]):
        raise Fail(sec.E_FORBIDEN, 'the code is wrong, was used already or has expired: make a new one in the security dashboard')
    return rows[0], r[1], _hash(code)


def lookup(code):
    dev = _of_code(connect(), code)[0]
    return {'NAME': dev['name'] or 'this computer'}


def setup(code, ip='', serial=''):
    """The program's first call: the code gives the PC a secret of its own. SERIAL is what the PC says
    its serial number is; a code made for another PC is refused."""
    db = connect()
    dev, actor, key = _of_code(db, code)
    said, known = mdm._text(serial, 120), str(dev['serial'] or '').strip()
    if said and known and said.lower() != known.lower():
        raise Fail(sec.E_INVALID, 'this code was made for another computer (%s)' % (dev['name'] or 'no name'))
    secret, now = secrets.token_urlsafe(32), int(time.time())
    with db:
        # used once, also when two come at the same moment
        if db.execute('DELETE FROM pc_agent_codes WHERE code = ?', (key,)).rowcount != 1:
            raise Fail(sec.E_FORBIDEN, 'the code was used already')
        db.execute('INSERT OR REPLACE INTO pc_agents (device, secret, created, ip) VALUES (?,?,?,?)', (dev['id'], _hash(secret), now, mdm._text(ip, 64)))
        db.execute('DELETE FROM pc_updates WHERE device = ?', (dev['id'],))
        mdm._event(db, dev['user'], dev, 'changed', 'program updates set up on it', actor)
    return {'ID': dev['id'], 'SECRET': secret, 'NAME': dev['name'] or ''}


def remove(user, did, actor=''):
    """Lets the PC go: its program takes itself away at its next call."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    with db:
        if not db.execute("UPDATE pc_agents SET leaving = 'yes' WHERE device = ?", (did,)).rowcount:
            raise Fail(sec.E_NOTEXIST, 'program updates are not set up on it')
        db.execute('DELETE FROM pc_orders WHERE device = ?', (did,))
        mdm._event(db, dev['user'], dev, 'changed', 'program updates are being taken off it', actor)
    return 'it takes itself off at its next call'


def _forget(db, did):
    with db:
        for t in ('pc_agents', 'pc_updates', 'pc_orders', 'pc_agent_codes'):
            db.execute('DELETE FROM %s WHERE device = ?' % t, (did,))


# ------------------------------------------------------------------ the PC's calls

def _caller(db, did, secret):
    """The PC that calls: (its record, or None when it is to take itself off)."""
    r = db.execute('SELECT secret, leaving FROM pc_agents WHERE device = ?', (did,)).fetchone() if re.fullmatch(r'[0-9a-f]{16}', did or '') else None
    if not r or not hmac.compare_digest(r[0], _hash(secret)):
        raise Fail(sec.E_FORBIDEN, 'program updates are not set up on this computer (or were taken off): set them up again')
    rows = mdm._rows(db, 'WHERE id = ?', (did,))
    return rows[0] if rows and fits(rows[0]) and not r[1] else None


def _said(v, n=60):
    return mdm._text(v, n)


def _clean(packages):
    out = {}
    for p in packages if isinstance(packages, list) else []:
        if not isinstance(p, dict) or not isinstance(p.get('id'), str) or not ID.match(p['id']) or len(out) >= MAX_PACKAGES:
            continue
        have = str(p.get('have') or '').strip()
        if have.startswith(('<', '>')):
            continue            # the catalog only guesses which version this is: often another program's (Python 3.10 as an old 3.14)
        have = _said(have)
        offers = [_said(v) for v in (p.get('offers') if isinstance(p.get('offers'), list) else [])[:60] if isinstance(v, str)]
        offers = [v for v in dict.fromkeys(offers) if v and catalog.older(have, v)][:MAX_OFFERS]
        if offers:
            out[p['id']] = {'ID': p['id'], 'NAME': _said(p.get('name'), 120) or p['id'], 'HAVE': have, 'OFFERS': offers}
    return out


def listing(did, secret, data, ip=''):
    """The PC's list of programs with an update, in place of the one before. Answers what may go in."""
    db = connect()
    dev = _caller(db, did, secret)
    if not dev:
        _forget(db, did)
        return {'GONE': 'yes', 'DO': []}
    data = data if isinstance(data, dict) else {}
    now = int(time.time())
    booted = data.get('booted') if isinstance(data.get('booted'), int) and 0 < data.get('booted') <= now + 86400 else 0
    busy = 'no' if data.get('busy') == 'no' else 'yes'
    error = _said(data.get('error'), 300)
    with db:
        db.execute('UPDATE pc_agents SET seen = ?, ip = ?, version = ?, runs_on = ?, busy = ?, booted = ?, error = ? WHERE device = ?',
                   (now, mdm._text(ip, 64), _said(data.get('version'), 20), _said(data.get('runs_on'), 60), busy, booted, error, did))
        # given, and not heard of again: the PC was turned off, or the installer never ended
        db.execute("UPDATE pc_runs SET done = ?, ok = 'no', status = 'no answer' WHERE device = ? AND done = 0 AND sent < ?", (now, did, now - LOST))
        db.execute('DELETE FROM pc_runs WHERE sent < ?', (now - KEEP_DAYS * 86400,))
        if error:
            return {'DO': []}       # it could not read its programs: the list from before stays
        got = _clean(data.get('packages'))
        db.execute('DELETE FROM pc_updates WHERE device = ?', (did,))
        for p in got.values():
            db.execute('INSERT INTO pc_updates (device, package, name, have, newest, offers, seen) VALUES (?,?,?,?,?,?,?)',
                       (did, p['ID'], p['NAME'], p['HAVE'], p['OFFERS'][0], '\n'.join(p['OFFERS']), now))
            db.executemany('INSERT OR IGNORE INTO pc_versions (package, version, first) VALUES (?,?,?)', [(p['ID'], v, now) for v in p['OFFERS']])
        # an order for something that has no update any more
        db.execute('DELETE FROM pc_orders WHERE device = ? AND package NOT IN (SELECT package FROM pc_updates WHERE device = ?)', (did, did))
        give = [p for p in _plan(db, dev, now) if p['STATE'] in ('ordered', 'ready')]
        orders = [p for p in give if p['STATE'] == 'ordered']
        give = orders + ([p for p in give if p['STATE'] == 'ready'][:AT_ONCE] if busy == 'no' else [])
        out = []
        for p in give:
            who = p['BY'] if p['STATE'] == 'ordered' else BY_ITSELF
            n = db.execute('INSERT INTO pc_runs (device, package, name, was, version, actor, sent) VALUES (?,?,?,?,?,?,?)',
                           (did, p['PACKAGE'], p['NAME'], p['HAVE'], p['VERSION'], who, now)).lastrowid
            db.execute('DELETE FROM pc_orders WHERE device = ? AND package = ?', (did, p['PACKAGE']))
            out.append({'RUN': n, 'ID': p['PACKAGE'], 'VERSION': p['VERSION'], 'WHEN': 'now' if p['STATE'] == 'ordered' else 'away'})
    return {'DO': out}


def result(did, secret, data):
    """How one update went."""
    db = connect()
    dev = _caller(db, did, secret)
    if not dev:
        return {'GONE': 'yes'}
    data = data if isinstance(data, dict) else {}
    run = data.get('run') if isinstance(data.get('run'), int) else 0
    r = db.execute('SELECT name, was, version, actor, package FROM pc_runs WHERE id = ? AND device = ? AND done = 0', (run, did)).fetchone()
    if not r:
        raise Fail(sec.E_NOTEXIST, 'no such update')
    name, was, version, actor, package = r
    status, have = _said(data.get('status'), 60) or 'unknown', _said(data.get('now'))
    now = int(time.time())
    if status == 'later':
        # someone came back to the PC before its turn: not a try
        with db:
            db.execute('DELETE FROM pc_runs WHERE id = ?', (run,))
        return {'KEPT': 'yes'}
    reboot = 'yes' if data.get('reboot') is True else ''
    ok = status.lower() == 'ok'
    if ok and not reboot and have and catalog.older(have, version):
        ok, status = False, 'said it was done, but the version is the same' if have == was else 'only got to %s' % have
    with db:
        db.execute('UPDATE pc_runs SET done = ?, ok = ?, status = ?, code = ?, reboot = ?, now = ? WHERE id = ?',
                   (now, 'yes' if ok else 'no', status, _said(data.get('code'), 40), reboot, have, run))
        if ok and not reboot:
            db.execute('DELETE FROM pc_updates WHERE device = ? AND package = ?', (did, package))
        mdm._event(db, dev['user'], dev, 'changed', '%s %s from %s to %s%s' % (
            name, 'updated' if ok else 'could not be updated', was or '?', version, ', after a restart' if ok and reboot else '' if ok else ': %s' % status), actor)
    return {'KEPT': 'yes'}


# ------------------------------------------------------------------ what may go in

def _plan(db, dev, now=None):
    """Every program of a PC that has an update, with its STATE: ordered, ready, waits (UNTIL), held,
    off, never, restart, failed, running or itself; VERSION is the one that is meant."""
    now = int(now or time.time())
    s = patch._load()
    on, ring, held = patch.settings(s)['PROGRAMS'] == 'on', patch.ring_of(dev['id'], s), patch._held(s, now)
    orders = dict((p, (a, c)) for p, a, c in db.execute('SELECT package, actor, created FROM pc_orders WHERE device = ?', (dev['id'],)))
    never = {r[0].lower() for r in db.execute('SELECT package FROM pc_never')}
    booted = (db.execute('SELECT booted FROM pc_agents WHERE device = ?', (dev['id'],)).fetchone() or [0])[0]
    out = []
    for package, name, have, newest, offers in db.execute(
            'SELECT package, name, have, newest, offers FROM pc_updates WHERE device = ? ORDER BY name COLLATE NOCASE', (dev['id'],)).fetchall():
        first = dict(db.execute('SELECT version, first FROM pc_versions WHERE package = ?', (package,)))
        p = {'PACKAGE': package, 'NAME': name, 'HAVE': have, 'NEWEST': newest, 'VERSION': newest, 'STATE': '', 'UNTIL': 0, 'BY': '', 'WHY': ''}
        out.append(p)
        runs = db.execute('SELECT version, sent, done, ok, status, reboot FROM pc_runs WHERE device = ? AND package = ? ORDER BY id DESC LIMIT 30',
                          (dev['id'], package)).fetchall()
        if package.lower() in SELF:
            p['STATE'] = 'itself'
        elif runs and not runs[0][2]:
            p.update(STATE='running', VERSION=runs[0][0])
        elif runs and runs[0][3] == 'yes' and runs[0][5] and (not booted or booted <= runs[0][2]):
            p.update(STATE='restart', VERSION=runs[0][0])
        elif package in orders:
            p.update(STATE='ordered', BY=orders[package][0])
        elif package.lower() in never:
            p['STATE'] = 'never'
        elif not on:
            p['STATE'] = 'off'
        else:
            ready, soonest = '', 0
            for v in offers.split('\n'):
                due = patch._due(first.get(v, now), s, ring, now)
                if due is not None and due <= now:
                    ready = v
                    break
                if due is not None:
                    soonest = min(soonest or due, due)
            if not ready:
                p.update(STATE='held' if held and ring != 'test' else 'waits', UNTIL=int(s['hold'].get('until', 0) if held and ring != 'test' else soonest))
                continue
            p['VERSION'] = ready
            bad = [r for r in runs if r[0] == ready and r[3] == 'no']
            if len(bad) >= TRIES:
                p.update(STATE='failed', WHY=bad[0][4])
            elif bad and now - bad[0][2] < AGAIN:
                p.update(STATE='waits', UNTIL=bad[0][2] + AGAIN, WHY=bad[0][4])
            else:
                p['STATE'] = 'ready'
    return out


# ------------------------------------------------------------------ the dashboard

def order(user, did, package, actor=''):
    """Asked for by a person: goes in at the PC's next call, whatever ring it is in."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    r = db.execute("SELECT 1 FROM pc_agents WHERE device = ? AND leaving = ''", (did,)).fetchone()
    if not r or not fits(dev):
        raise Fail(sec.E_NOTEXIST, 'program updates are not set up on it')
    plan = {p['PACKAGE']: p for p in _plan(db, dev)}
    some = [p for p in plan.values() if p['STATE'] not in ('itself', 'running', 'restart', 'never')] if package == 'all' else [plan[package]] if package in plan else []
    some = [p for p in some if p['STATE'] not in ('itself', 'running', 'restart')]
    if not some:
        raise Fail(sec.E_INVALID, 'nothing to update')
    with db:
        db.executemany('INSERT OR REPLACE INTO pc_orders (device, package, created, actor) VALUES (?,?,?,?)',
                       [(did, p['PACKAGE'], int(time.time()), mdm._text(actor, 40)) for p in some])
    return len(some)


def cancel(user, did, package):
    db = connect()
    mdm._one(db, mdm._user(user), did)
    with db:
        return db.execute('DELETE FROM pc_orders WHERE device = ? AND package = ?', (did, package)).rowcount


def never(package, on, actor=''):
    """A program that is left as it is on every PC, unless a person asks for its update."""
    if not ID.match(package or ''):
        raise Fail(sec.E_INVALID, 'not a package')
    db = connect()
    with db:
        db.execute('DELETE FROM pc_never WHERE package = ? COLLATE NOCASE', (package,))
        if on:
            db.execute('INSERT INTO pc_never (package, since, actor) VALUES (?,?,?)', (package, int(time.time()), mdm._text(actor, 40)))
    return 'left alone' if on else 'updated again'


def _runs(db, where, args, n):
    keys = ('DEVICE', 'PACKAGE', 'NAME', 'WAS', 'VERSION', 'BY', 'SENT', 'DONE', 'OK', 'STATUS', 'CODE', 'REBOOT', 'NOW')
    return [dict(zip(keys, r)) for r in db.execute(
        'SELECT device, package, name, was, version, actor, sent, done, ok, status, code, reboot, now FROM pc_runs %s ORDER BY id DESC LIMIT %d' % (where, n), args)]


def of_device(user, did):
    """What the dashboard shows of one PC."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    r = db.execute('SELECT created, seen, version, runs_on, busy, error, leaving FROM pc_agents WHERE device = ?', (did,)).fetchone()
    out = {'FITS': 'yes' if fits(dev) else 'no', 'ON': 'yes' if r else 'no', 'PROGRAMS': patch.settings()['PROGRAMS'], 'RING': patch.ring_of(did)}
    if r:
        out.update(zip(('SINCE', 'SEEN', 'VERSION', 'RUNS_ON', 'BUSY', 'ERROR', 'LEAVING'), r))
        out['UPDATES'] = _plan(db, dev)
        out['RUNS'] = _runs(db, 'WHERE device = ?', (did,), 30)
    return out


def overview():
    """Every PC with the program, for the Updates page."""
    db = connect()
    pcs = []
    for dev in mdm._rows(db, "WHERE state != 'retired'"):
        r = db.execute('SELECT seen, error, leaving FROM pc_agents WHERE device = ?', (dev['id'],)).fetchone()
        if not fits(dev):
            continue
        plan = _plan(db, dev) if r else []
        count = {}
        for p in plan:
            count[p['STATE']] = count.get(p['STATE'], 0) + 1
        pcs.append({'ID': dev['id'], 'ON': 'yes' if r else 'no', 'SEEN': r[0] if r else 0, 'ERROR': r[1] if r else '', 'LEAVING': r[2] if r else '', 'COUNT': count})
    return {'PCS': pcs, 'NEVER': [{'PACKAGE': p, 'SINCE': t, 'BY': a} for p, t, a in db.execute('SELECT package, since, actor FROM pc_never ORDER BY package')],
            'RUNS': _runs(db, '', (), 40)}
