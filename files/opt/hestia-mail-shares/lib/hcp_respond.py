"""Automatic response (HestiaCP kit): when a sign-in, a device or an attacker looks risky, access is
taken away by itself instead of only being reported. v-check-response runs it (from the 5-minute
v-update-security-history); v-change-sys-response sets it; v-list-sys-response shows it.

Three things set it off (each with its own action):

    device    an enrolled device of an account is refused by the device policy (it fails a rule
              where the policy says block, past its grace days), or it is marked lost. Rooted or
              jailbroken phones count only where the device policy does not allow them: the
              policy's ALLOW_ROOTED switch (per kind of device and ownership) and the per-device
              exception both keep a rooted phone from setting this off.
    signin    a panel sign-in that worked, from an address the security history knows as an
              attacker, or after impossible travel from the account's sign-in before it.
    attacker  an address that was just caught attacking (a CrowdSec alert, a decoy, a trap)
              holds an open panel session or mail connection: only those sessions are ended.

Actions, from mild to strong:

    note      only told: the bell and email to the account and the administrator, and the log
    end       also ends the account's open panel sessions (or just that address's) and drops its
              mail connections (IMAP/POP); a mail app that has the password connects again
    hold      also suspends the account's mail accounts until an administrator releases the
              incident (v-change-sys-response release ID); only the ones that were not
              suspended already are suspended, and only those are let back in

Administrator accounts are never held: a device or sign-in of theirs is noted only, and an
attacker in their session has only that address's sessions ended. The response never bans an
address itself: the decoys and CrowdSec do that already.

$HESTIA/conf/response.conf (KEY='value'); incidents in /var/lib/hestia-respond/respond.db (0600).
"""
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_security as sec  # noqa: E402

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
CONF = os.path.join(HESTIA, 'conf', 'response.conf')
STATE = '/var/lib/hestia-respond'
DB = os.path.join(STATE, 'respond.db')
SESSIONS = os.path.join(HESTIA, 'data', 'sessions')
TRIGGERS = ('device', 'signin', 'attacker')
ACTIONS = ('off', 'note', 'end', 'hold')
DEFAULTS = {'ON': 'yes', 'DEVICE': 'end', 'SIGNIN': 'end', 'ATTACKER': 'end'}
TRIGGER_WORDS = {'device': 'A device is refused by the device policy, or marked lost',
                 'signin': 'A sign-in from an attacking address, or after impossible travel',
                 'attacker': 'An address caught attacking holds an open session'}
ACTION_WORDS = {'off': 'Do nothing', 'note': 'Tell only', 'end': 'End sessions',
                'hold': 'End sessions and hold mail'}
FIRST_LOOK = 900             # the first run looks this far back (seconds)
KEEP_DAYS = 400
E_ARGS, E_INVALID, E_NOTEXIST = sec.E_ARGS, sec.E_INVALID, sec.E_NOTEXIST
Fail = sec.Fail
USER_RE = r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}'


# ------------------------------------------------------------------ settings

def _read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return dict(re.findall(r"^(\w+)='([^'\n]*)'", f.read(), re.M))
    except OSError:
        return {}


def conf():
    c = dict(DEFAULTS)
    saved = _read(CONF)
    if saved.get('ON') in ('yes', 'no'):
        c['ON'] = saved['ON']
    for t in TRIGGERS:
        if saved.get(t.upper()) in ACTIONS:
            c[t.upper()] = saved[t.upper()]
    return c


def _write(c):
    tmp = CONF + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % (k, c[k]) for k in ('ON',) + tuple(t.upper() for t in TRIGGERS)))
    os.chmod(tmp, 0o640)
    os.replace(tmp, CONF)


def change(key, value, actor=''):
    """ON yes|no, or a trigger (device, signin, attacker) and its action (off, note, end, hold)."""
    key, value = str(key or '').strip().lower(), str(value or '').strip().lower()
    c = conf()
    if key in ('on', 'off') and not value:
        key, value = 'on', 'yes' if key == 'on' else 'no'
    if key == 'on':
        if value not in ('yes', 'no'):
            raise Fail(E_INVALID, 'yes or no')
        c['ON'] = value
        said = 'automatic response ' + ('on' if value == 'yes' else 'off')
    elif key in TRIGGERS:
        if value not in ACTIONS:
            raise Fail(E_INVALID, ', '.join(ACTIONS))
        c[key.upper()] = value
        said = 'automatic response: %s → %s' % (TRIGGER_WORDS[key].lower(), ACTION_WORDS[value].lower())
    else:
        raise Fail(E_INVALID, 'on, off, device, signin or attacker')
    _write(c)
    _log('system', 'Info', said + (' (by %s)' % actor if actor else ''))
    return c


# ------------------------------------------------------------------ rooted devices

def rooted():
    """Where rooted or jailbroken devices are allowed: {group: {own, cope, byod}} of 'yes'/'no',
    for the kinds of device that have the rule, and the devices with their own exception."""
    try:
        import hcp_mdm as mdm
        db = mdm.connect()
        pol = mdm.policy(db)
    except Exception:
        return None
    out = {'GROUPS': {}, 'EXCEPTIONS': []}
    for g in mdm.GROUPS:
        if 'ALLOW_ROOTED' in mdm.KEYS_OF[g]:
            out['GROUPS'][g] = {'NAME': mdm.GROUP_WORDS[g], **{o: pol[g][o]['ALLOW_ROOTED'] for o in mdm.OWNERSHIPS}}
    for d in mdm._rows(db, "WHERE state = 'active' AND root_allowed = 'yes'"):
        out['EXCEPTIONS'].append({'ID': d['id'], 'USER': d['user'], 'NAME': d['name'] or d['model'] or 'A device'})
    return out


def set_rooted(where, value, actor=''):
    """Rooted or jailbroken devices allowed (yes) or not (no). WHERE: all, a kind of device
    (apple, android, other), or kind:ownership (android:byod). Saved in the device policy."""
    import hcp_mdm as mdm
    if value not in ('yes', 'no'):
        raise Fail(E_INVALID, 'yes or no')
    where = str(where or 'all').strip().lower()
    group, _, own = where.partition(':')
    own = own or 'all'
    groups = [g for g in mdm.GROUPS if 'ALLOW_ROOTED' in mdm.KEYS_OF[g]] if group == 'all' else [group]
    if not set(groups) <= {g for g in mdm.GROUPS if 'ALLOW_ROOTED' in mdm.KEYS_OF[g]}:
        raise Fail(E_INVALID, 'all, apple, android or other, with :own, :cope or :byod if you like')
    if own not in ('all',) + mdm.OWNERSHIPS:
        raise Fail(E_INVALID, 'own, cope, byod or all')
    for g in groups:
        mdm.set_policy('%s:%s' % (g, own), 'ALLOW_ROOTED', value, actor or 'automatic response')
    return rooted()


# ------------------------------------------------------------------ state

def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, trigger TEXT, user TEXT, ip TEXT, what TEXT,
            action TEXT, done TEXT DEFAULT '[]', held TEXT DEFAULT '[]', state TEXT DEFAULT 'open',
            released INTEGER DEFAULT 0, released_by TEXT DEFAULT '', key TEXT UNIQUE);
        CREATE INDEX IF NOT EXISTS incidents_ts ON incidents (ts);
        CREATE TABLE IF NOT EXISTS marks (name TEXT PRIMARY KEY, value INTEGER);
    ''')
    return db


def _mark(db, name, value=None):
    if value is None:
        r = db.execute('SELECT value FROM marks WHERE name = ?', (name,)).fetchone()
        return r[0] if r else None
    with db:
        db.execute('INSERT OR REPLACE INTO marks VALUES (?, ?)', (name, int(value)))


def _log(user, level, text):
    try:
        subprocess.run([os.path.join(HESTIA, 'bin', 'v-log-action'), user or 'system', level, 'Security', text[:250]],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _hconf():
    return _read(os.path.join(HESTIA, 'conf', 'hestia.conf'))


def admins():
    out = {_hconf().get('ROOT_USER') or 'admin'}
    base = os.path.join(HESTIA, 'data', 'users')
    try:
        for u in os.listdir(base):
            if _read(os.path.join(base, u, 'user.conf')).get('ROLE') == 'admin':
                out.add(u)
    except OSError:
        pass
    return out


def _users():
    base = os.path.join(HESTIA, 'data', 'users')
    try:
        return sorted(u for u in os.listdir(base) if os.path.isfile(os.path.join(base, u, 'user.conf')))
    except OSError:
        return []


# ------------------------------------------------------------------ what can be taken away

def _sessions():
    """The panel's open sessions with a user in them: [(path, user, ip)]."""
    out = []
    try:
        entries = list(os.scandir(SESSIONS))
    except OSError:
        return out
    for e in entries:
        if not e.name.startswith('sess_'):
            continue
        try:
            with open(e.path, 'rb') as f:
                data = f.read(1 << 20)
        except OSError:
            continue
        m = re.search(rb'(?:^|;)user\|s:\d+:"([^"]{1,64})"', data)
        if not m:
            continue
        ip = re.search(rb'(?:^|;)user_combined_ip\|s:\d+:"([0-9a-fA-F:.]{2,45})"', data)
        out.append((e.path, m.group(1).decode('utf-8', 'replace'), ip.group(1).decode() if ip else ''))
    return out


def _same(ip, other):
    """The same address; for IPv6, the same /64 (a phone moves within it)."""
    try:
        a, b = ipaddress.ip_address(ip), ipaddress.ip_address(other)
    except ValueError:
        return False
    if a.version != b.version:
        return False
    if a.version == 6:
        return ipaddress.ip_network('%s/64' % a, strict=False) == ipaddress.ip_network('%s/64' % b, strict=False)
    return a == b


def end_panel(user=None, ip=None, session=None):
    """Ends open panel sessions: one (SESSION id), an account's, an address's, or an account's from
    an address. Returns how many."""
    n = 0
    for path, who, where in _sessions():
        if session and os.path.basename(path) != 'sess_' + session:
            continue
        if user and who != user:
            continue
        if ip and not _same(ip, where):
            continue
        try:
            os.remove(path)
            n += 1
        except OSError:
            pass
    return n


def _domains(user):
    code, out, _ = sec._run([os.path.join(HESTIA, 'bin', 'v-list-mail-domains'), user, 'json'], 60)
    try:
        return sorted(json.loads(out)) if code == 0 and out.strip() else []
    except ValueError:
        return []


def _accounts(user):
    """[(domain, account, suspended)] of USER's mail accounts."""
    out = []
    for d in _domains(user):
        code, text, _ = sec._run([os.path.join(HESTIA, 'bin', 'v-list-mail-accounts'), user, d, 'json'], 60)
        try:
            rows = json.loads(text) if code == 0 and text.strip() else {}
        except ValueError:
            rows = {}
        for acc, row in rows.items():
            out.append((d, acc, (row or {}).get('SUSPENDED') == 'yes'))
    return out


def mail_who():
    """Open mail connections: [(login, ip)] from doveadm who."""
    code, out, _ = sec._run(['doveadm', 'who', '-1'], 30)
    rows = []
    for line in out.splitlines()[1:] if code == 0 else ():
        f = line.split()
        if len(f) >= 4:
            rows.append((f[0], f[3]))
    return rows


def kick_mail(user=None, ip=None):
    """Drops open IMAP/POP connections: of USER's mail domains, or from IP. Returns how many."""
    masks = []
    if ip:
        masks = [ip]
    elif user:
        masks = ['*@' + d for d in _domains(user)]
    n = 0
    for m in masks:
        code, out, _ = sec._run(['doveadm', 'kick', m], 30)
        if code == 0:
            n += len([x for x in out.splitlines() if x.strip()])
    return n


def hold_mail(user):
    """USER's mail accounts that were not suspended already, suspended now: ['account@domain']."""
    held = []
    for d, acc, was in _accounts(user):
        if was:
            continue
        code, _, _ = sec._run([os.path.join(HESTIA, 'bin', 'v-suspend-mail-account'), user, d, acc], 120)
        if code == 0:
            held.append('%s@%s' % (acc, d))
    return held


def release(iid, actor=''):
    """An incident closed; the mail accounts it held let back in."""
    db = connect()
    r = db.execute('SELECT user, held, state FROM incidents WHERE id = ?', (int(iid),)).fetchone()
    if not r:
        raise Fail(E_NOTEXIST, 'no such incident')
    user, held, state = r[0], json.loads(r[1] or '[]'), r[2]
    if state == 'released':
        return []
    back = []
    for addr in held:
        acc, _, d = addr.partition('@')
        code, _, _ = sec._run([os.path.join(HESTIA, 'bin', 'v-unsuspend-mail-account'), user, d, acc], 120)
        if code == 0:
            back.append(addr)
    with db:
        db.execute("UPDATE incidents SET state = 'released', released = ?, released_by = ? WHERE id = ?",
                   (int(time.time()), str(actor or '')[:40], int(iid)))
    _log(user, 'Info', 'Automatic response %d released%s%s' % (
        int(iid), ' by %s' % actor if actor else '', ': mail back for ' + ', '.join(back) if back else ''))
    return back


def release_one(iid, mailbox, actor=''):
    """One mail account an incident held let back in; the others stay held. With none left the
    incident is released. Returns the accounts still held."""
    mailbox = str(mailbox or '').strip().lower()
    db = connect()
    r = db.execute('SELECT user, held, state, done FROM incidents WHERE id = ?', (int(iid),)).fetchone()
    if not r:
        raise Fail(E_NOTEXIST, 'no such incident')
    user, held, state, done = r[0], json.loads(r[1] or '[]'), r[2], json.loads(r[3] or '[]')
    if state == 'released' or mailbox not in held:
        raise Fail(E_NOTEXIST, 'that incident does not hold %s' % (mailbox[:80] or 'that mail account'))
    acc, _, d = mailbox.partition('@')
    code, _, err = sec._run([os.path.join(HESTIA, 'bin', 'v-unsuspend-mail-account'), user, d, acc], 120)
    if code != 0:
        raise Fail(E_INVALID, '%s could not be let back in%s' % (mailbox, ': ' + err.strip()[:120] if (err or '').strip() else ''))
    left = [a for a in held if a != mailbox]
    done.append('mail back for %s%s' % (mailbox, ' (by %s)' % actor if actor else ''))
    with db:
        if left:
            db.execute('UPDATE incidents SET held = ?, done = ? WHERE id = ?', (json.dumps(left), json.dumps(done), int(iid)))
        else:
            db.execute("UPDATE incidents SET held = '[]', done = ?, state = 'released', released = ?, released_by = ? WHERE id = ?",
                       (json.dumps(done), int(time.time()), str(actor or '')[:40], int(iid)))
    _log(user, 'Info', 'Automatic response %d: mail back for %s%s%s' % (
        int(iid), mailbox, ' by %s' % actor if actor else '', '' if left else '; nothing left held, released'))
    return left


def _ask_password(mailbox, ip):
    """An attacker's address in one mailbox's open session: that mailbox alone is signed out and
    asked for a new password (hcp_hold.staff_act). The words for the incident."""
    try:
        import hcp_hold as hold
        hold.staff_act(mailbox, 'password', reason='The address %s was caught attacking while signed in to this mailbox' % ip, auto=True)
        return '%s: signed out, and a new password asked' % mailbox
    except Exception as e:
        return '%s: no new password asked (%s)' % (mailbox, str(e)[:80] or type(e).__name__)


# ------------------------------------------------------------------ acting

def _esc(s):
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _tell(user, title, html):
    try:
        import hcp_mdm as mdm
        mdm._tell(user, title, html, mail=True)
    except Exception:
        try:
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user, title, html],
                           capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass


def act(db, trigger, user, what, ip='', key='', session='', dry=False, mailboxes=()):
    """One incident: the trigger's action carried out. KEY keeps the same thing from being acted on
    twice. MAILBOXES (the attacker trigger): the mailboxes that address was signed in to, each
    signed out and asked for a new password by itself. Returns the incident (dict) or None when
    it was acted on already or is off."""
    c = conf()
    action = c[trigger.upper()]
    if action == 'off':
        return None
    if key and db.execute('SELECT 1 FROM incidents WHERE key = ?', (key,)).fetchone():
        return None
    boss = user in admins() if user else False
    done, held = [], []
    if boss and trigger != 'attacker' and action in ('end', 'hold'):
        # an administrator is never locked out by this: told only
        action = 'note'
        done.append('an administrator account: told only')
    if boss and action == 'hold':
        action = 'end'
        done.append('an administrator account: mail not held')
    if not dry and action in ('end', 'hold'):
        if trigger == 'attacker' and ip:
            n = end_panel(ip=ip)
            m = kick_mail(ip=ip)
        elif trigger == 'signin' and session:
            n = end_panel(user=user, session=session) + end_panel(user=user, ip=ip)
            m = kick_mail(user=user)
        else:
            n = end_panel(user=user)
            m = kick_mail(user=user)
        done.append('%d panel session%s ended' % (n, '' if n == 1 else 's'))
        done.append('%d mail connection%s dropped' % (m, '' if m == 1 else 's'))
        if trigger == 'attacker' and ip:
            done += [_ask_password(box, ip) for box in mailboxes]
        if action == 'hold' and user and not boss:
            held = hold_mail(user)
            done.append(('mail held: ' + ', '.join(held)) if held else 'no mail account to hold')
    row = {'TS': int(time.time()), 'TRIGGER': trigger, 'USER': user or '', 'IP': ip or '', 'WHAT': what[:300],
           'ACTION': action, 'DONE': done, 'HELD': held}
    if dry:
        return row
    with db:
        cur = db.execute('INSERT INTO incidents (ts, trigger, user, ip, what, action, done, held, key) VALUES (?,?,?,?,?,?,?,?,?)',
                         (row['TS'], trigger, row['USER'], row['IP'], row['WHAT'], action, json.dumps(done), json.dumps(held),
                          key or None))
    row['ID'] = cur.lastrowid
    said = '%s. %s' % (what, '; '.join(done)) if done else what
    _log(user or 'system', 'Warning', 'Automatic response %d: %s' % (row['ID'], said))
    html = '<p>%s</p>' % _esc(what)
    if done:
        html += '<p>Done: %s.</p>' % _esc('; '.join(done))
    if held:
        html += '<p>The mail stays held until an administrator releases it (BezearOps → Response).</p>'
    root = _hconf().get('ROOT_USER') or 'admin'
    owners = set()
    if mailboxes and action in ('end', 'hold'):
        try:
            import hcp_events as ev
            owners = {ev.owner_of(box) for box in mailboxes}
        except Exception:
            pass
    for who in {u for u in {user, root} | owners if u}:
        _tell(who, 'Security: access was taken away' if action in ('end', 'hold') else 'Security: something to look at', html)
    return row


# ------------------------------------------------------------------ what sets it off

def _device_events(since):
    try:
        import hcp_mdm as mdm
        db = mdm.connect()
        return db.execute("SELECT id, ts, user, device, name, kind, text FROM events WHERE id > ? AND kind IN ('blocked', 'lost')"
                          ' ORDER BY id', (since,)).fetchall()
    except Exception:
        return []


def _logins(user, since):
    """Panel sign-ins of USER that worked: [(ts, ip, session)], oldest first, the last 200 lines."""
    out = []
    try:
        with open(os.path.join(HESTIA, 'data', 'users', user, 'auth.log'), encoding='utf-8', errors='replace') as f:
            lines = f.readlines()[-200:]
    except OSError:
        return out
    for line in lines:
        d = dict(re.findall(r"(\w+)='([^']*)'", line))
        if d.get('STATUS') != 'success':
            continue
        try:
            ts = int(time.mktime(time.strptime(d.get('DATE', '') + ' ' + d.get('TIME', ''), '%Y-%m-%d %H:%M:%S')))
        except ValueError:
            continue
        out.append((ts, d.get('IP', ''), re.sub(r'[^A-Za-z0-9,-]', '', d.get('SESSION', ''))[:128]))
    return out


def _signin_reasons(prev, cur):
    """Why a sign-in from CUR (ts, ip) after PREV looks like somebody else: [] when it doesn't."""
    import hcp_footprint as fp
    now = fp.ip_layer(cur[1])
    reasons = []
    # counted here, not from ip_layer: an address somebody signed in from counts as ours there,
    # which would hide exactly this. Only attacks from before the sign-in count.
    try:
        n = sec.connect().execute('SELECT COUNT(*) FROM alerts WHERE ip = ? AND ts >= ? AND ts < ?',
                                  (cur[1], cur[0] - 90 * 86400, cur[0])).fetchone()[0]
    except Exception:
        n = 0
    if n:
        reasons.append('the address %s attacked this server before (%d alert%s in 90 days)' % (cur[1], n, '' if n == 1 else 's'))
    if prev and prev[1] and prev[1] != cur[1]:
        before = fp.ip_layer(prev[1])
        t = fp.travel(dict(before, ts=prev[0]), dict(now, ts=cur[0]))
        if t:
            reasons.append('impossible travel: %d km from %s to %s in %.1f h' % (t['km'], t['from'] or '?', t['to'] or '?', t['hours']))
    return reasons


def _alerts(since):
    """Addresses caught attacking since SINCE: {ip: what}."""
    try:
        db = sec.connect()
        rows = db.execute('SELECT ip, scenario, source FROM alerts WHERE ts > ? ORDER BY ts', (since,)).fetchall()
    except Exception:
        return {}
    out = {}
    for ip, scenario, source in rows:
        out.setdefault(ip, '%s (%s)' % (scenario or 'an attack', source or 'crowdsec'))
    return out


def run(dry=False):
    """One look at what happened since the last one. Returns the incidents."""
    c = conf()
    db = connect()
    now = int(time.time())
    out = []
    if c['ON'] != 'yes':
        _mark(db, 'last', now)
        return out
    last = _mark(db, 'last')
    since = last if last else now - FIRST_LOOK
    # devices
    ev_last = _mark(db, 'device_event')
    events = _device_events(ev_last or 0)
    top = events[-1][0] if events else (ev_last or 0)
    if ev_last is None:
        # the first run takes only what is recent: older events were dealt with by hand
        events = [e for e in events if e[1] > now - FIRST_LOOK]
    for eid, ts, user, did, name, kind, text in events:
        what = 'The device %s of %s %s' % (name or did, user, 'was marked lost' if kind == 'lost' else 'is refused by the device policy: ' + (text or ''))
        r = act(db, 'device', user, what, key='device:%d' % eid, dry=dry)
        if r:
            out.append(r)
    if not dry:
        _mark(db, 'device_event', top)
    # sign-ins
    for user in _users():
        logins = _logins(user, since)
        for i, cur in enumerate(logins):
            if cur[0] <= since or not cur[1]:
                continue
            reasons = _signin_reasons(logins[i - 1] if i else None, cur)
            if reasons:
                r = act(db, 'signin', user, 'A sign-in to %s from %s: %s' % (user, cur[1], '; '.join(reasons)),
                        ip=cur[1], session=cur[2], key='signin:%s:%d:%s' % (user, cur[0], cur[1]), dry=dry)
                if r:
                    out.append(r)
    # attackers holding a session
    caught = _alerts(since)
    if caught:
        held = [(who, ip) for _, who, ip in _sessions()] + [(login, ip) for login, ip in mail_who()]
        for ip, what in caught.items():
            users = sorted({who for who, where in held if where and _same(ip, where)})
            if not users:
                continue
            owner = users[0] if '@' not in users[0] else ''
            r = act(db, 'attacker', owner, 'The address %s was caught attacking (%s) while signed in as %s' % (ip, what, ', '.join(users)),
                    ip=ip, key='attacker:%s:%d' % (ip, since), dry=dry, mailboxes=[u for u in users if '@' in u and '*' not in u])
            if r:
                out.append(r)
    if not dry:
        _mark(db, 'last', now)
        with db:
            db.execute("DELETE FROM incidents WHERE ts < ? AND state != 'open'", (now - KEEP_DAYS * 86400,))
    return out


def listing(limit=100):
    db = connect()
    rows = db.execute('SELECT id, ts, trigger, user, ip, what, action, done, held, state, released, released_by'
                      ' FROM incidents ORDER BY id DESC LIMIT ?', (int(limit),)).fetchall()
    inc = [{'ID': r[0], 'TS': r[1], 'TRIGGER': r[2], 'USER': r[3], 'IP': r[4], 'WHAT': r[5], 'ACTION': r[6],
            'DONE': json.loads(r[7] or '[]'), 'HELD': json.loads(r[8] or '[]'), 'STATE': r[9], 'RELEASED': r[10],
            'RELEASED_BY': r[11]} for r in rows]
    c = conf()
    return {'ON': c['ON'], 'RULES': [{'TRIGGER': t, 'NAME': TRIGGER_WORDS[t], 'ACTION': c[t.upper()]} for t in TRIGGERS],
            'ACTIONS': [{'ACTION': a, 'NAME': ACTION_WORDS[a]} for a in ACTIONS],
            'ROOTED': rooted(), 'INCIDENTS': inc, 'LAST': _mark(db, 'last') or 0}
