"""Temporary admin rights on the organization's Windows PCs.

Somebody signed in to a PC asks for admin rights with the "Ask for admin rights" shortcut, says why and
for how long (15 minutes to 2 hours). The PC's own program (device-check/hestia-updates.ps1, the one
that puts in program updates, as Windows' system account) sends the request here. It waits until the
server's owner approves or refuses it in the dashboard (they are emailed); nothing is given without
them. Approved, the PC puts that one person in its Administrators group and takes them out again when
the time is up: the PC keeps the time itself, so it also happens when it can't reach the server, and
after a restart. The owner can end it sooner.

Only a Windows PC that belongs to the organization (never a personal one), only the person who asked
(the PC checks that the request file is theirs), and never somebody who was an administrator already.
A request nobody answers lapses after WAIT_MINUTES."""
import os
import re
import time

import hcp_security as sec
import hcp_mdm as mdm
import hcp_pcupdate as pcs

Fail = mdm.Fail
MINUTES = (15, 30, 60, 120)
DEFAULT = 15
WAIT_MINUTES = 30
PER_DAY = 10            # requests from one PC in a day
LATE = 10 * 60          # a removal not heard of this long after the end: shown
SID = re.compile(r'^S-1-(5-21(-\d{1,10}){3}-\d{1,10}|12-1(-\d{1,10}){4})$')   # people's accounts: local, domain, Entra ID
OPEN = ('waiting', 'approved', 'granted', 'ending')
SAY = {'waiting': 'waits for you', 'approved': 'approved, the PC puts it in', 'granted': 'has admin rights', 'ending': 'being taken back',
       'refused': 'refused', 'lapsed': 'nobody answered in time', 'cancelled': 'taken back before it began', 'ended': 'ended early',
       'expired': 'time was up', 'failed': 'the PC could not do it', 'gone': 'the PC no longer takes it'}


def connect():
    db = pcs.connect()
    db.execute('''CREATE TABLE IF NOT EXISTS pc_admin (id INTEGER PRIMARY KEY, device TEXT, sid TEXT, person TEXT, reason TEXT,
                  minutes INTEGER, asked INTEGER, state TEXT, decided INTEGER DEFAULT 0, actor TEXT DEFAULT '', note TEXT DEFAULT '',
                  started INTEGER DEFAULT 0, until INTEGER DEFAULT 0, stopped INTEGER DEFAULT 0)''')
    return db


def _sweep(db, now):
    with db:
        db.execute("UPDATE pc_admin SET state = 'lapsed', decided = ? WHERE state = 'waiting' AND asked < ?", (now, now - WAIT_MINUTES * 60))


def _dashboard():
    """The address of the dashboard's Admin rights page, for the email (only its DOMAIN line is read)."""
    try:
        with open(os.path.join(sec.HESTIA, 'conf', 'security-dashboard.conf'), encoding='utf-8') as f:
            for line in f:
                m = re.match(r"^DOMAIN=['\"]?([a-z0-9.-]+)['\"]?\s*$", line.strip())
                if m:
                    return 'https://%s/#mdm/admin' % m.group(1)
    except OSError:
        pass
    return ''


def _tell(dev, person, reason, minutes):
    """Emails the server's owner that someone waits. (Replaced in tests.)"""
    import socket
    import subprocess
    import hcp_vault as vault
    import hcp_mailtheme as mt
    url, pc = _dashboard(), dev['name'] or 'a PC'
    subject = 'Admin rights asked for on %s' % pc
    text = '%s asks for admin rights on %s for %d minutes.\nWhy: %s\n\nNothing is given until you approve it. It lapses after %d minutes without an answer.\n%s' % (
        person, pc, minutes, reason, WAIT_MINUTES, url)
    blocks = [mt.text('%s asks for admin rights on %s for %d minutes.' % (person, pc, minutes)),
              mt.facts([('Who', person), ('Computer', pc), ('Why', reason), ('For', '%d minutes' % minutes)])]
    if url:
        blocks.append(mt.button('Approve or refuse', url))
    blocks.append(mt.text('Nothing is given until you approve it. It lapses after %d minutes without an answer.' % WAIT_MINUTES, muted=True))
    sender, to = 'noreply@' + socket.gethostname(), vault.owner_email()
    msg = mt.mime(sender, to, subject, text, mt.page('Admin rights asked for', blocks), sender_name='Security').as_bytes()
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender, to], input=msg, timeout=60, check=False)


# ------------------------------------------------------------------ the PC's calls

def ask(did, secret, q):
    """A request from the PC: {sid, person, reason, minutes}."""
    db, now = connect(), int(time.time())
    dev = pcs._caller(db, did, secret)
    if dev is None:
        return {'GONE': 'yes'}
    sid, person = str(q.get('sid') or ''), mdm._text(q.get('person'), 80)
    reason = mdm._text(q.get('reason'), 300)
    try:
        minutes = int(q.get('minutes') or DEFAULT)
    except (TypeError, ValueError):
        minutes = 0
    if not SID.match(sid) or not person:
        raise Fail(sec.E_INVALID, 'not a person on this computer')
    if minutes not in MINUTES:
        raise Fail(sec.E_INVALID, 'for 15, 30, 60 or 120 minutes')
    if len(reason) < 4:
        raise Fail(sec.E_INVALID, 'say why admin rights are needed')
    if str(q.get('admin') or '') == 'yes':
        raise Fail(sec.E_INVALID, '%s is an administrator of this computer already' % person)
    _sweep(db, now)
    old = db.execute('SELECT id, state FROM pc_admin WHERE device = ? AND sid = ? AND state IN (%s)' % ','.join('?' * len(OPEN)), (did, sid) + OPEN).fetchone()
    if old:
        return {'ID': old[0], 'STATE': old[1], 'SAY': SAY[old[1]]}
    if db.execute('SELECT COUNT(*) FROM pc_admin WHERE device = ? AND asked > ?', (did, now - 86400)).fetchone()[0] >= PER_DAY:
        raise Fail(sec.E_INVALID, 'too many requests from this computer today')
    with db:
        rid = db.execute("INSERT INTO pc_admin (device, sid, person, reason, minutes, asked, state) VALUES (?,?,?,?,?,?, 'waiting')",
                         (did, sid, person, reason, minutes, now)).lastrowid
        mdm._event(db, dev['user'], dev, 'changed', '%s asked for admin rights for %d minutes: %s' % (person, minutes, reason))
    try:
        _tell(dev, person, reason, minutes)
    except Exception:
        pass        # (the dashboard still shows it)
    return {'ID': rid, 'STATE': 'waiting', 'SAY': SAY['waiting']}


def check(did, secret):
    """What the PC is to do: each open request, and what has become of it. A personal PC (or one let
    go) is told to take everything back."""
    db, now = connect(), int(time.time())
    dev = pcs._caller(db, did, secret)
    _sweep(db, now)
    rows = db.execute('SELECT id, sid, state, minutes, until FROM pc_admin WHERE device = ? AND (state IN (%s) OR decided > ?) ORDER BY id'
                      % ','.join('?' * len(OPEN)), (did,) + OPEN + (now - 3600,)).fetchall()
    if dev is None:
        with db:
            db.execute("UPDATE pc_admin SET state = 'gone', decided = ? WHERE device = ? AND state IN ('waiting', 'approved')", (now, did))
            db.execute("UPDATE pc_admin SET state = 'ending' WHERE device = ? AND state = 'granted'", (did,))
        return {'GONE': 'yes', 'ADMIN': [{'ID': r[0], 'SID': r[1], 'DO': 'remove'} for r in rows if r[2] in ('granted', 'ending')]}
    out = []
    for rid, sid, state, minutes, until in rows:
        do = {'approved': 'grant', 'ending': 'remove'}.get(state, 'wait' if state == 'waiting' else 'keep' if state == 'granted' else 'forget')
        out.append({'ID': rid, 'SID': sid, 'STATE': state, 'SAY': SAY[state], 'DO': do, 'MINUTES': minutes, 'UNTIL': until})
    return {'ADMIN': out}


def done(did, secret, q):
    """The PC did it: {request, what: granted|removed|failed, note}."""
    db, now = connect(), int(time.time())
    pcs._caller(db, did, secret)      # (a PC let go still says what it took back)
    try:
        rid = int(q.get('request') or 0)
    except (TypeError, ValueError):
        rid = 0
    r = db.execute('SELECT state, minutes, person, until FROM pc_admin WHERE id = ? AND device = ?', (rid, did)).fetchone()
    if not r:
        raise Fail(sec.E_NOTEXIST, 'no such request')
    what, note = q.get('what'), mdm._text(q.get('note'), 200)
    dev = (mdm._rows(db, 'WHERE id = ?', (did,)) or [{'id': did, 'user': '', 'name': ''}])[0]
    with db:
        if what == 'granted' and r[0] == 'approved':
            db.execute("UPDATE pc_admin SET state = 'granted', started = ?, until = ? WHERE id = ?", (now, now + r[1] * 60, rid))
            mdm._event(db, dev['user'], dev, 'changed', '%s has admin rights until %s' % (r[2], time.strftime('%H:%M', time.localtime(now + r[1] * 60))))
        elif what == 'removed' and r[0] in ('granted', 'ending', 'approved'):
            # (ending: taken back sooner; given: its time was up, by the PC's own clock)
            db.execute('UPDATE pc_admin SET state = ?, stopped = ? WHERE id = ?', ('ended' if r[0] == 'ending' else 'expired', now, rid))
            mdm._event(db, dev['user'], dev, 'changed', '%s no longer has admin rights' % r[2])
        elif what == 'failed':
            db.execute("UPDATE pc_admin SET state = 'failed', note = ?, stopped = ? WHERE id = ?", (note, now, rid))
            mdm._event(db, dev['user'], dev, 'changed', 'admin rights for %s: the PC could not do it (%s)' % (r[2], note))
        else:
            return {'ok': 'nothing to do', 'STATE': r[0]}
    return {'ok': 'noted'}


# ------------------------------------------------------------------ the dashboard

def decide(rid, yes, minutes, actor=''):
    """Approves (for MINUTES) or refuses a request that waits."""
    db, now = connect(), int(time.time())
    _sweep(db, now)
    r = db.execute('SELECT device, state, person, minutes FROM pc_admin WHERE id = ?', (int(rid),)).fetchone()
    if not r:
        raise Fail(sec.E_NOTEXIST, 'no such request')
    if r[1] != 'waiting':
        raise Fail(sec.E_INVALID, 'it is not waiting any more: %s' % SAY[r[1]])
    rows = mdm._rows(db, 'WHERE id = ?', (r[0],))
    dev = rows[0] if rows else None
    minutes = int(minutes or r[3])
    if yes and minutes not in MINUTES:
        raise Fail(sec.E_INVALID, 'for 15, 30, 60 or 120 minutes')
    if yes and (dev is None or not pcs.fits(dev)):
        raise Fail(sec.E_INVALID, 'only a Windows PC that belongs to the organization can be given this')
    with db:
        db.execute('UPDATE pc_admin SET state = ?, minutes = ?, decided = ?, actor = ? WHERE id = ?',
                   ('approved' if yes else 'refused', minutes if yes else r[3], now, mdm._text(actor, 40), int(rid)))
        if dev:
            mdm._event(db, dev['user'], dev, 'changed', ('admin rights for %s approved for %d minutes' % (r[2], minutes)) if yes else 'admin rights for %s refused' % r[2], actor)
    return 'approved' if yes else 'refused'


def end(rid, actor=''):
    """Takes it back sooner: one approved and not begun is cancelled, one given is taken back at the PC's next look."""
    db, now = connect(), int(time.time())
    r = db.execute('SELECT device, state, person FROM pc_admin WHERE id = ?', (int(rid),)).fetchone()
    if not r or r[1] not in ('approved', 'granted'):
        raise Fail(sec.E_NOTEXIST, 'nothing to end')
    rows = mdm._rows(db, 'WHERE id = ?', (r[0],))
    with db:
        if r[1] == 'approved':
            db.execute("UPDATE pc_admin SET state = 'cancelled', stopped = ?, actor = ? WHERE id = ?", (now, mdm._text(actor, 40), int(rid)))
        else:
            db.execute("UPDATE pc_admin SET state = 'ending', actor = ? WHERE id = ?", (mdm._text(actor, 40), int(rid)))
        if rows:
            mdm._event(db, rows[0]['user'], rows[0], 'changed', 'admin rights for %s taken back' % r[2], actor)
    return 'cancelled' if r[1] == 'approved' else 'ending'


def listing(now=None):
    db = connect()
    now = int(now or time.time())
    _sweep(db, now)
    devs = {d['id']: d for d in mdm._rows(db)}
    on = {r[0]: r[1] for r in db.execute('SELECT device, seen FROM pc_agents')}
    out = []
    for r in db.execute('SELECT id, device, sid, person, reason, minutes, asked, state, decided, actor, note, started, until, stopped FROM pc_admin ORDER BY id DESC LIMIT 300'):
        x = dict(zip(('ID', 'DEVICE', 'SID', 'PERSON', 'REASON', 'MINUTES', 'ASKED', 'STATE', 'DECIDED', 'ACTOR', 'NOTE', 'STARTED', 'UNTIL', 'STOPPED'), r))
        d = devs.get(x['DEVICE']) or {}
        x.update(NAME=d.get('name') or 'a PC that is gone', USER=d.get('user', ''), SAY=SAY[x['STATE']],
                 LATE='yes' if x['STATE'] in ('granted', 'ending') and now > (x['UNTIL'] or now) + LATE else '', LEFT=max(0, x['UNTIL'] - now) if x['STATE'] == 'granted' else 0)
        out.append(x)
    pcs_on = [dict(ID=i, NAME=(devs.get(i) or {}).get('name', ''), USER=(devs.get(i) or {}).get('user', ''), SEEN=s) for i, s in on.items() if i in devs and pcs.fits(devs[i])]
    return {'WAITING': [x for x in out if x['STATE'] == 'waiting'], 'ACTIVE': [x for x in out if x['STATE'] in ('approved', 'granted', 'ending')],
            'PAST': [x for x in out if x['STATE'] not in OPEN][:100], 'PCS': pcs_on, 'MINUTES': list(MINUTES), 'DEFAULT': DEFAULT, 'WAIT': WAIT_MINUTES}
