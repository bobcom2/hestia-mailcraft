"""HestiaCP kit: one device, one record (v-change-mdm-merge, v-list-mdm-enrollment).

A device that is enrolled again must not end up in the list twice. When one enrolls, it is compared
with the devices the same account already has:

  surely the same   the same management ID, serial number, IMEI or computer check, and the same
                    owner: the two records become one by themselves
  probably          the same browser, or the same name and model: the dashboard shows both and asks
                    (also when a sure match is owned differently, or both still report)
  never             another account, another kind or system, two different serial numbers or IMEIs,
                    or a record that is marked lost, compromised or watched: that is looked at first

The merged record keeps what people know the device by (its number, name, history, asset record,
notes, known browsers, days of grace) and takes what the device says of itself from the newer one.
The dashboard follows a link with the ID that went away to the record that stayed.

An enrollment can be followed as it happens: the code comes with a ticket that shows only that one
enrollment, over the websocket service (hcp_mdm_remote) or by asking again (v-list-mdm-enrollment)."""
import hashlib
import json
import re
import secrets
import time

import hcp_mdm as mdm
import hcp_security as sec
from hcp_mdm import Fail

FRESH = 86400            # how long after enrolling a device may still be merged by itself
FOLLOW = 45 * 60         # how long a ticket shows its enrollment
STEPS = ('waiting', 'opened', 'connected', 'done')
JUNK = r'(|0+|x+|default string|to be filled by o\.?e\.?m\.?|system serial number|chassis serial number|none|not (specified|applicable|available)|unknown|n/?a|1234567890?|123456789)'

# what happened stays, whichever record it was written for: (table, column)
HISTORY = (('events', 'device'), ('asset_log', 'device'), ('asset_accept', 'device'), ('asset_repairs', 'device'),
           ('sightings', 'device'), ('gone', 'device'), ('pc_runs', 'device'), ('places', 'device'), ('netlog', 'device'),
           ('seclog', 'device'), ('signin_certs', 'mdm'), ('watch', 'device'), ('untrusted', 'device'),
           # and so does what was set for that one PC (hcp_mdm_control)
           ('usb_seen', 'device'), ('usb_allow', 'device'), ('fw_rules', 'who'), ('usb_ok', 'who'))
# what is so now: the newer record's word counts, part by part: (table, column, what tells the parts apart)
NOW = (('posture', 'item'), ('programs', 'evidence'), ('program_state', 'evidence'), ('apps', ''), ('patch_status', ''), ('track', ''))
# belongs to the ID a program on the device calls in with: goes when that ID goes
CLIENT = (('app_devices', 'device_id'), ('app_commands', 'device_id'), ('pc_agents', 'device'), ('pc_agent_codes', 'device'),
          ('pc_updates', 'device'), ('pc_orders', 'device'), ('remote_sessions', 'device'), ('desk_agents', 'device'), ('desk_codes', 'device'))


def tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS merged (old TEXT PRIMARY KEY, new TEXT, ts INTEGER, actor TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS apart (a TEXT, b TEXT, ts INTEGER, actor TEXT, PRIMARY KEY (a, b))')
    db.execute('''CREATE TABLE IF NOT EXISTS enrollments (code TEXT PRIMARY KEY, ticket TEXT, user TEXT, actor TEXT, kind TEXT,
                  made INTEGER, expires INTEGER, step TEXT, device TEXT DEFAULT '', ref TEXT DEFAULT '', how TEXT DEFAULT '', twin TEXT DEFAULT '')''')
    return db


def connect():
    return tables(mdm.connect())


def _have(db):
    return {t for (t,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _hash(v):
    return hashlib.sha256(str(v or '').encode()).hexdigest()


def _row(db, did):
    rows = mdm._rows(db, 'WHERE id = ?', (did,))
    return rows[0] if rows else None


# ------------------------------------------------------------------ is it the same device?

def _serial(dev):
    s = str(dev['serial'] or '').strip().lower()
    return '' if re.fullmatch(JUNK, s) else s


def _differ(a, b):
    a, b = str(a or '').strip().lower(), str(b or '').strip().lower()
    return bool(a and b and a != b)


def _equal(a, b):
    a, b = str(a or '').strip().lower(), str(b or '').strip().lower()
    return bool(a) and a == b


def _told(dev, key):
    """The maker or model as the device says it: one somebody typed in says nothing here."""
    return '' if dev['details'].get(key, ['', ''])[1] == 'declared' else dev[key]


def _reported(db, did, have):
    """When something on the device last called in with this record."""
    last = [0]
    for t, col in (('win_devices', 'mdm'), ('apple_devices', 'mdm'), ('app_devices', 'device_id'), ('pc_agents', 'device'), ('desk_agents', 'device')):
        if t in have:
            r = db.execute('SELECT MAX(%s) FROM %s WHERE %s = ?' % ('seen' if t in ('pc_agents', 'desk_agents') else 'last_seen', t, col), (did,)).fetchone()
            last.append(int(r[0] or 0))
    return max(last)


def compare(db, a, b, have=None):
    """How much two records look like one device: None, or {WHY: [words], SURE: yes|no, BAR: words}."""
    if a['id'] == b['id'] or a['user'] != b['user'] or 'retired' in (a['state'], b['state']):
        return None
    if (a['kind'] == 'computer') != (b['kind'] == 'computer'):
        return None
    if a['platform'] != b['platform'] and not {a['platform'], b['platform']} & {'', None, 'other'}:
        return None
    sa, sb = _serial(a), _serial(b)
    if (sa and sb and sa != sb) or _differ(a['imei'], b['imei']):
        return None
    have = have or _have(db)
    old, new = sorted((a, b), key=lambda d: (d['enrolled'] or 0, d['id']))
    why, sure = [], False
    # the ID a management client keeps when it enrolls again (the app's is this record's own)
    if a['provider'] == b['provider'] and a['provider'] in ('windows', 'apple', 'android') and _equal(a['provider_id'], b['provider_id']):
        why.append('the same management ID')
        sure = True
    known = [w for w, same in (('the same serial number', sa and sa == sb), ('the same IMEI', _equal(a['imei'], b['imei'])),
                               ('the same computer check', _equal(a['computer'], b['computer']))) if same]
    if known:
        why += known
        # a number somebody made up can be on two devices: then the makers differ, or both go on reporting
        sure = sure or not (_differ(_told(a, 'maker'), _told(b, 'maker')) or _reported(db, old['id'], have) > (new['enrolled'] or 0) + 600)
    if set(a['visitors']) & set(b['visitors']) and not _differ(_told(a, 'model'), _told(b, 'model')):
        why.append('the same browser signed in on both')
    if a['kind'] == 'computer':
        if _equal(a['name'], b['name']) and _equal(_told(a, 'model'), _told(b, 'model')) and not _differ(_told(a, 'maker'), _told(b, 'maker')):
            why.append('the same name and model')
    elif _equal(a['model_code'], b['model_code']) and (old['last_seen'] or 0) < (new['enrolled'] or 0):
        why.append('the same model, and the older one went quiet when this one came')
    if not why:
        return None
    if db.execute('SELECT 1 FROM apart WHERE a = ? AND b = ?', tuple(sorted((a['id'], b['id'])))).fetchone():
        return None
    bar = ''
    for d in (a, b):
        if d['compromised'] == 'yes':
            bar = 'one of them is marked compromised: clear the emergency first'
        elif d['state'] == 'lost':
            bar = 'one of them is marked lost: mark it found first'
        elif 'watch' in have and db.execute('SELECT 1 FROM watch WHERE device = ?', (d['id'],)).fetchone():
            bar = 'one of them is on the watch list: stop watching it first'
        if bar:
            break
    return {'WHY': why, 'SURE': 'yes' if sure and a['ownership'] == b['ownership'] and not bar else 'no', 'BAR': bar}


def twins(db, dev, rows=None):
    """The other records of the same account that look like this device: [(record, compare's word)]."""
    have = _have(db)
    rows = mdm._rows(db, 'WHERE user = ?', (dev['user'],)) if rows is None else rows
    out = [(d, compare(db, dev, d, have)) for d in rows]
    return sorted([x for x in out if x[1]], key=lambda x: (x[1]['SURE'] != 'yes', -len(x[1]['WHY']), x[0]['enrolled'] or 0))


def card(db, dev):
    """What the dashboard shows of a record beside another one."""
    byod = dev['ownership'] == 'byod'
    return {'ID': dev['id'], 'USER': dev['user'], 'NUMBER': mdm._number(db, dev['id']), 'NAME': dev['name'] or dev['model'] or 'Device', 'KIND': dev['kind'],
            'PLATFORM': dev['platform'] or '', 'MAKER': dev['maker'] or '', 'MODEL': dev['model'] or '', 'OS': dev['os'] or '',
            'SERIAL': '' if byod else dev['serial'] or '', 'OWNERSHIP': dev['ownership'], 'STATE': dev['state'], 'PROVIDER': dev['provider'],
            'ENROLLED': dev['enrolled'] or 0, 'LAST_SEEN': dev['last_seen'] or 0}


def of_account(db, rows):
    """For the inventory: {ID: [the other record and why]} for one account's devices."""
    tables(db)
    out = {}
    for d in rows:
        found = [dict(card(db, t), **word) for t, word in twins(db, d, rows)]
        if found:
            out[d['id']] = found
    return out


def names_before(db, did):
    """The IDs of records that went into this one."""
    return [r[0] for r in tables(db).execute('SELECT old FROM merged WHERE new = ?', (did,))]


def now_id(db, did):
    """The record an ID that went away leads to, or ''."""
    r = tables(db).execute('SELECT new FROM merged WHERE old = ?', (did,)).fetchone()
    return r[0] if r else ''


def forget(db, did):
    """A device deleted for good: nothing of it is kept."""
    tables(db)
    with db:
        db.execute('DELETE FROM merged WHERE new = ?', (did,))
        db.execute('DELETE FROM apart WHERE ? IN (a, b)', (did,))
        db.execute('DELETE FROM enrollments WHERE device = ?', (did,))


# ------------------------------------------------------------------ two records into one

def _stays(db, old, new, have):
    """Which ID stays: the one something on the device calls in with, else the newer one, which the
    call that is going on may be about."""
    def client(did):
        return max([int(db.execute('SELECT MAX(%s) FROM %s WHERE %s = ?' % (seen, t, col), (did,)).fetchone()[0] or 0)
                    for t, col, seen in (('app_devices', 'device_id', 'last_seen'), ('pc_agents', 'device', 'seen'), ('desk_agents', 'device', 'seen')) if t in have] or [0])
    return old if client(old['id']) > client(new['id']) else new


def _merge(db, a, b, actor, words):
    have = _have(db)
    old, new = sorted((a, b), key=lambda d: (d['enrolled'] or 0, d['id']))
    keep = _stays(db, old, new, have)
    gone = old if keep is new else new
    k, g = keep['id'], gone['id']
    raw = {d['id']: db.execute('SELECT number, colour FROM devices WHERE id = ?', (d['id'],)).fetchone() for d in (old, new)}
    with db:
        for t, col in HISTORY:
            if t in have:
                db.execute('UPDATE OR IGNORE %s SET %s = ? WHERE %s = ?' % (t, col, col), (k, g))
                db.execute('DELETE FROM %s WHERE %s = ?' % (t, col), (g,))
        if 'programs' in have:
            # since when a program is on it: as far back as either knew
            db.execute('''UPDATE programs SET first = (SELECT MIN(p.first) FROM programs p WHERE p.device IN (?, ?) AND p.evidence = programs.evidence
                          AND p.kind = programs.kind AND p.ref = programs.ref AND p.place = programs.place) WHERE device = ?''', (k, g, new['id']))
        for t, part in NOW:
            if t not in have:
                continue
            same = ' AND %s IN (SELECT %s FROM %s WHERE device = ?)' % (part, part, t) if part else ' AND EXISTS (SELECT 1 FROM %s WHERE device = ?)' % t
            db.execute('DELETE FROM %s WHERE device = ?%s' % (t, same), (old['id'], new['id']))
            db.execute('UPDATE OR IGNORE %s SET device = ? WHERE device = ?' % t, (k, g))
            db.execute('DELETE FROM %s WHERE device = ?' % t, (g,))
        # the asset record is what people typed in: the older one's, with its gaps filled from the newer
        if 'assets' in have:
            cols = [c[1] for c in db.execute('PRAGMA table_info(assets)') if c[1] != 'device']
            got = {d['id']: db.execute('SELECT %s FROM assets WHERE device = ?' % ', '.join(cols), (d['id'],)).fetchone() for d in (old, new)}
            both = [x if x not in (None, '', 0) else y for x, y in zip(got[old['id']] or [None] * len(cols), got[new['id']] or [None] * len(cols))]
            db.execute('DELETE FROM assets WHERE device IN (?, ?)', (k, g))
            if any(got.values()):
                full = {c: v for c, v in zip(cols, both) if v is not None}
                db.execute('INSERT INTO assets (device%s) VALUES (?%s)' % (''.join(', ' + c for c in full), ', ?' * len(full)), [k, *full.values()])
        # one PC or Mac per record: an enrollment from before is over
        if 'win_devices' in have:
            if db.execute('SELECT 1 FROM win_devices WHERE mdm = ?', (new['id'],)).fetchone():
                for (dead,) in db.execute('SELECT device_id FROM win_devices WHERE mdm = ?', (old['id'],)).fetchall():
                    for t in ('win_rules', 'win_orders', 'win_devices'):
                        db.execute('DELETE FROM %s WHERE device_id = ?' % t, (dead,))
            db.execute('UPDATE win_devices SET mdm = ? WHERE mdm = ?', (k, g))
        if 'apple_devices' in have:
            if db.execute('SELECT 1 FROM apple_devices WHERE mdm = ?', (new['id'],)).fetchone():
                for (dead,) in db.execute('SELECT ref FROM apple_devices WHERE mdm = ?', (old['id'],)).fetchall():
                    for t in ('apple_commands', 'apple_rules', 'apple_devices'):
                        if t in have:
                            db.execute('DELETE FROM %s WHERE ref = ?' % t, (dead,))
            db.execute('UPDATE apple_devices SET mdm = ? WHERE mdm = ?', (k, g))
        for t, col in CLIENT:
            if t in have:
                db.execute('DELETE FROM %s WHERE %s = ?' % (t, col), (g,))
        led = new if new['provider'] else old
        det = dict(old['details'])
        det.update({key: v for key, v in new['details'].items() if v[0] or key not in det})
        det.update({key: v for key, v in old['details'].items() if v[1] == 'declared'})
        typed = lambda c: old['details'].get(c, ['', ''])[1] == 'declared' and old[c]
        cols = {c: new[c] or old[c] for c in ('platform', 'os', 'os_version', 'serial', 'imei', 'model_code', 'computer', 'last_ip', 'maker', 'model')}
        cols.update({c: old[c] for c in ('maker', 'model') if typed(c)})
        fails = [int(d['fail_since'] or 0) for d in (old, new) if d['fail_since']]
        notes = [n for n in (old['note'], new['note']) if n]
        cols.update(name=old['name'] or new['name'], kind=new['kind'], ownership=new['ownership'], state='active', enrolled=old['enrolled'],
                    last_seen=max(old['last_seen'] or 0, new['last_seen'] or 0), compliance=old['compliance'], since=old['since'],
                    # enrolling again does not start the days of grace anew
                    fail_since=min(fails) if fails else 0, root_allowed=old['root_allowed'], details=det,
                    visitors=old['visitors'] + new['visitors'], passkeys=old['passkeys'] + new['passkeys'],
                    note='; '.join(dict.fromkeys(notes))[:300], provider=led['provider'],
                    provider_id=k if led['provider'] == 'app' else led['provider_id'])
        if cols['ownership'] == 'byod':
            cols.update(serial='', last_ip='', details={key: v for key, v in det.items() if key in mdm.BYOD_DETAILS})
        db.execute('DELETE FROM devices WHERE id = ?', (g,))
        mdm._set(db, k, number=raw[old['id']][0], colour=raw[old['id']][1], **cols)
        now = int(time.time())
        db.execute('UPDATE merged SET new = ? WHERE new = ?', (k, g))
        db.execute('INSERT OR REPLACE INTO merged (old, new, ts, actor) VALUES (?,?,?,?)', (g, k, now, mdm._text(actor, 40)))
        # a computer check registered twice: the one from before makes no record again
        if old['computer'] and new['computer'] and old['computer'] != new['computer']:
            db.execute('INSERT OR REPLACE INTO merged (old, new, ts, actor) VALUES (?,?,?,?)', ('check:' + old['computer'], k, now, mdm._text(actor, 40)))
        db.execute('DELETE FROM apart WHERE ? IN (a, b)', (g,))
        db.execute('UPDATE enrollments SET device = ? WHERE device = ?', (k, g))
        mdm._event(db, keep['user'], _row(db, k), 'changed', 'was enrolled again, and its two records were made one (#%s into #%s): %s' % (
            raw[new['id']][0], raw[old['id']][0], ', '.join(words)), actor)
    for name, call in (('hcp_inventory', lambda m: m.tidy(db)), ('hcp_patch', lambda m: m.merged(g, k)), ('hcp_mdm_windows', lambda m: m.moved(g, k))):
        m = mdm._mod(name)
        if m:
            call(m)
    return k


def merge(user, did, other, actor=''):
    """Two records of one account into one, as a person asked: {ID, NUMBER, NAME}."""
    db = connect()
    a, b = mdm._one(db, mdm._user(user), did), mdm._one(db, user, other)
    if a['id'] == b['id']:
        raise Fail(sec.E_INVALID, 'that is one record already')
    word = compare(db, a, b)
    if not word:
        raise Fail(sec.E_INVALID, 'nothing says that these two are one device')
    if word['BAR']:
        raise Fail(sec.E_INVALID, word['BAR'])
    k = _merge(db, a, b, actor, word['WHY'])
    mdm.check_all(tell=False)
    return card(db, _row(db, k))


def separate(user, did, other, actor=''):
    """They are two devices: not asked about again."""
    db = connect()
    a, b = mdm._one(db, mdm._user(user), did), mdm._one(db, user, other)
    with db:
        db.execute('INSERT OR REPLACE INTO apart (a, b, ts, actor) VALUES (?,?,?,?)', (*sorted((a['id'], b['id'])), int(time.time()), mdm._text(actor, 40)))
    return {'DONE': 'yes'}


# ------------------------------------------------------------------ an enrollment as it happens

def follow(db, code, user, kind, actor=''):
    """A ticket that shows how the enrollment with CODE goes, and nothing else."""
    tables(db)
    now, ticket = int(time.time()), secrets.token_urlsafe(24)
    with db:
        db.execute('DELETE FROM enrollments WHERE made < ?', (now - FOLLOW - 86400,))
        db.execute('INSERT OR REPLACE INTO enrollments (code, ticket, user, actor, kind, made, expires, step) VALUES (?,?,?,?,?,?,?,?)',
                   (_hash(code), _hash(ticket), user, mdm._text(actor, 40), kind, now, now + mdm.CODE_MINUTES * 60, 'waiting'))
    return ticket


def step(db, code, word, device='', ref=''):
    """How far the enrollment with CODE is. It only goes forward."""
    try:
        tables(db)
        r = db.execute('SELECT step FROM enrollments WHERE code = ?', (_hash(code),)).fetchone()
        if not r or (STEPS.index(word) <= STEPS.index(r[0]) and not device and not ref):
            return
        with db:
            db.execute('UPDATE enrollments SET step = ?, device = CASE WHEN ? = \'\' THEN device ELSE ? END, ref = CASE WHEN ? = \'\' THEN ref ELSE ? END WHERE code = ?',
                       (max(word, r[0], key=STEPS.index), device, device, ref, ref, _hash(code)))
    except Exception:
        pass        # (only what is shown: never in the way of an enrollment)


def step_ref(db, ref, device):
    """The same, for a device that has its own reference by now (Apple management)."""
    try:
        tables(db)
        with db:
            db.execute("UPDATE enrollments SET step = 'connected', device = ? WHERE ref = ? AND ref != '' AND step != 'done'", (device, ref))
    except Exception:
        pass


def settle(db, did):
    """A device has said what it is: it joins the record it had before, or is asked about. Returns the
    ID its record has now. Never in the way of the call it is part of."""
    try:
        tables(db)
        dev, now = _row(db, did), int(time.time())
        if not dev or dev['state'] == 'retired':
            return did
        r = db.execute("SELECT code, made FROM enrollments WHERE device = ? AND step != 'done' ORDER BY made DESC", (did,)).fetchone()
        fresh = now - int(dev['enrolled'] or 0) < FRESH
        if not r and not fresh:
            return did
        found = twins(db, dev)
        sure = [(d, w) for d, w in found if w['SURE'] == 'yes']
        how, twin = 'new', ''
        if fresh and len(sure) == 1 and (sure[0][0]['enrolled'] or 0) <= (dev['enrolled'] or 0):
            did, how = _merge(db, sure[0][0], dev, '', sure[0][1]['WHY']), 'merged'
            twin = ', '.join(sure[0][1]['WHY'])
        elif r and int(dev['enrolled'] or 0) < int(r[1]):
            how = 'again'
        elif found:
            how = 'ask'
        if r:
            with db:
                db.execute("UPDATE enrollments SET step = 'done', device = ?, how = ?, twin = ? WHERE code = ?", (did, how, twin, r[0]))
    except Exception as e:
        import sys
        print('hcp_mdm_merge: %s' % e, file=sys.stderr)
    return did


def live(ticket):
    """What the enroll page shows: {STEP, LEFT, KIND, HOW, WHY, DEVICE, TWIN}, or None for no such ticket."""
    db = connect()
    try:
        now = int(time.time())
        r = db.execute('SELECT user, kind, expires, step, device, how, twin, ref FROM enrollments WHERE ticket = ? AND made > ?', (_hash(ticket), now - FOLLOW)).fetchone()
        if not r:
            return None
        user, kind, expires, word, did, how, why, ref = r
        dev = _row(db, did) if did else None
        if word in ('waiting', 'opened') and expires < now and not ref:
            word = 'expired'
        out = {'STEP': word, 'LEFT': max(0, expires - now), 'KIND': kind, 'USER': user, 'HOW': how, 'WHY': why, 'DEVICE': card(db, dev) if dev else None, 'TWIN': None}
        if how == 'ask' and dev:
            found = twins(db, dev)
            if found:
                out['TWIN'] = dict(card(db, found[0][0]), **found[0][1])
            else:
                out['HOW'] = 'again' if names_before(db, did) else 'new'
        return out
    finally:
        db.close()      # (the websocket service lives long)
