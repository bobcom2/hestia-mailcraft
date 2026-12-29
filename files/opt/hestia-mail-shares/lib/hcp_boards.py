#!/usr/bin/python3
"""Custom dashboards: pages an administrator puts together from a catalog of ready widgets.

Each administrator has their own pages, picks the widgets, their order and width (one, two or
three columns), and may mark a page as shared: the other administrators then see it, and can
copy it, but only its maker changes it. One page can be the start page: the dashboard opens on
it. A page holds no data of its own: each widget shows what the dashboard already knows, read
fresh when the page is opened."""
import json
import os
import re
import secrets
import sqlite3
import time

import hcp_security as sec

Fail = sec.Fail
STATE = '/var/lib/hestia-connect'
DB = os.path.join(STATE, 'boards.db')
BOARDS_MOST = 20          # pages an administrator may have
WIDGETS_MOST = 24         # widgets on a page
# kind: (title, what it shows, width it starts with, where its full page is)
CATALOG = {
    'risk': ('Risk score', 'The score now, its band and where it stood before.', 1, '#risk'),
    'fix': ('What to fix first', 'The five steps that lower the risk score most.', 2, '#risk'),
    'attack-now': ('Attacks this week', 'Attacks, attacking addresses and bans in seven days, against the seven before.', 1, '#overview'),
    'attacks': ('Attacks per day', 'Attacks and new bans per day, two weeks.', 2, '#time'),
    'bans': ('Standing bans', 'How many addresses are banned now, and why.', 1, '#bans'),
    'alerts': ('Latest alerts', 'The newest alerts of every kind.', 2, '#events'),
    'signins': ('Sign-ins per day', 'Sign-ins and wrong passwords per day, two weeks.', 2, '#events'),
    'events': ('Events by kind', 'What happened in seven days, counted by kind.', 1, '#events'),
    'devices': ('Devices', 'Enrolled devices by compliance.', 1, '#profile'),
    'vulnerabilities': ('Vulnerabilities', 'Known holes by urgency, and the most urgent programs.', 2, '#vulnerabilities'),
    'triage': ('AI triage', 'The alerts the AI ranks most urgent.', 2, '#triage'),
    'sandbox': ('Malware sandbox', 'Files found dangerous or suspicious, and the two watches.', 1, '#sandbox'),
    'connectors': ('Connectors', 'Where events are sent on, and whether each works.', 1, '#connectors'),
    'reported': ('From your other systems', 'The newest events reported through the events API.', 2, '#events'),
    'cloud': ('Cloud and containers', 'Containers and virtual machines, and the open findings.', 1, '#cloud'),
    'note': ('Note', 'A text of your own: a reminder, a contact, a link.', 1, ''),
}


def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS boards (id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, shared INTEGER DEFAULT 0,
                                           widgets TEXT NOT NULL, made INTEGER NOT NULL, changed INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS prefs (user TEXT PRIMARY KEY, start TEXT DEFAULT '');
    ''')
    return db


def _text(v, most):
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f]+', ' ', str(v if v is not None else ''))[:most].strip()


def _user(user):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}', user or '') or not os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', user)):
        raise Fail(sec.E_NOTEXIST, 'no such account')
    return user


def _widgets(raw):
    if not isinstance(raw, list) or len(raw) > WIDGETS_MOST:
        raise Fail(sec.E_INVALID, 'a page holds at most %d widgets' % WIDGETS_MOST)
    out = []
    for w in raw:
        if not isinstance(w, dict) or w.get('kind') not in CATALOG:
            raise Fail(sec.E_INVALID, 'there is no such widget')
        size = w.get('size')
        one = {'kind': w['kind'], 'size': size if size in (1, 2, 3) else CATALOG[w['kind']][2]}
        if w['kind'] == 'note':
            one['title'] = _text(w.get('title'), 80)
            one['text'] = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]+', ' ', str(w.get('text') or ''))[:1000].strip()
        out.append(one)
    return out


def _row(r, user):
    bid, owner, name, shared, widgets, made, changed = r
    return {'ID': bid, 'OWNER': owner, 'MINE': 'yes' if owner == user else 'no', 'NAME': name, 'SHARED': 'yes' if shared else 'no',
            'WIDGETS': json.loads(widgets), 'MADE': made, 'CHANGED': changed}


def _get(db, user, bid, own=False):
    r = db.execute('SELECT id, owner, name, shared, widgets, made, changed FROM boards WHERE id = ?', (str(bid),)).fetchone()
    if not r or (r[1] != user and (own or not r[3])):
        raise Fail(sec.E_NOTEXIST, 'no such page' if not own or not r else 'only its maker can change this page')
    return r


def _catalog():
    return [{'KIND': k, 'TITLE': t, 'ABOUT': a, 'SIZE': s, 'LINK': link} for k, (t, a, s, link) in CATALOG.items()]


def start_of(user):
    """The id of USER's start page, if it is still one they can see."""
    db = connect()
    try:
        r = db.execute('SELECT start FROM prefs WHERE user = ?', (user,)).fetchone()
        if r and r[0] and db.execute('SELECT 1 FROM boards WHERE id = ? AND (owner = ? OR shared = 1)', (r[0], user)).fetchone():
            return r[0]
        return ''
    finally:
        db.close()


def listing(user):
    user = _user(user)
    db = connect()
    try:
        rows = db.execute('SELECT id, owner, name, shared, widgets, made, changed FROM boards WHERE owner = ? OR shared = 1 ORDER BY name COLLATE NOCASE', (user,)).fetchall()
    finally:
        db.close()
    rows = [_row(r, user) for r in rows]
    for r in rows:
        r['COUNT'] = len(r.pop('WIDGETS'))
    return {'MINE': [r for r in rows if r['MINE'] == 'yes'], 'SHARED': [r for r in rows if r['MINE'] != 'yes'], 'START': start_of(user), 'CATALOG': _catalog(),
            'BOARDS_MOST': BOARDS_MOST, 'WIDGETS_MOST': WIDGETS_MOST}


def show(user, bid):
    """One page with what each of its widgets shows now."""
    user = _user(user)
    db = connect()
    try:
        board = _row(_get(db, user, bid), user)
    finally:
        db.close()
    return {'BOARD': board, 'START': start_of(user), 'CATALOG': _catalog(), 'DATA': data({w['kind'] for w in board['WIDGETS']}), 'WIDGETS_MOST': WIDGETS_MOST}


def save(user, bid, obj, now=None):
    """A new page (BID 'new') or a changed one. OBJ: name, shared, widgets."""
    user = _user(user)
    if not isinstance(obj, dict):
        raise Fail(sec.E_INVALID, 'the page must come as JSON')
    name = _text(obj.get('name'), 60)
    if not name:
        raise Fail(sec.E_ARGS, 'give the page a name')
    widgets, shared, now = _widgets(obj.get('widgets')), 1 if obj.get('shared') in (True, 1, 'yes') else 0, int(now or time.time())
    db = connect()
    try:
        if bid == 'new':
            if db.execute('SELECT COUNT(*) FROM boards WHERE owner = ?', (user,)).fetchone()[0] >= BOARDS_MOST:
                raise Fail(sec.E_INVALID, 'you have %d pages already: delete one first' % BOARDS_MOST)
            bid = secrets.token_hex(4)
            db.execute('INSERT INTO boards (id, owner, name, shared, widgets, made, changed) VALUES (?, ?, ?, ?, ?, ?, ?)', (bid, user, name, shared, json.dumps(widgets), now, now))
        else:
            _get(db, user, bid, own=True)
            db.execute('UPDATE boards SET name = ?, shared = ?, widgets = ?, changed = ? WHERE id = ?', (name, shared, json.dumps(widgets), now, str(bid)))
            if not shared:  # no longer shared: nobody else starts on it
                db.execute("UPDATE prefs SET start = '' WHERE start = ? AND user != ?", (str(bid), user))
        db.commit()
    finally:
        db.close()
    return {'ID': bid, 'ok': '"%s" is saved%s.' % (name, ': the other administrators see it too' if shared else '')}


def change(user, what, bid):
    """delete | start (BID or none) | copy."""
    user = _user(user)
    db = connect()
    try:
        if what == 'start' and bid in ('', 'none'):
            db.execute("INSERT INTO prefs (user, start) VALUES (?, '') ON CONFLICT(user) DO UPDATE SET start = ''", (user,))
            out = {'ok': 'The dashboard opens on the overview again.'}
        elif what == 'start':
            r = _get(db, user, bid)
            db.execute('INSERT INTO prefs (user, start) VALUES (?, ?) ON CONFLICT(user) DO UPDATE SET start = excluded.start', (user, r[0]))
            out = {'ok': 'The dashboard now opens on "%s".' % r[2]}
        elif what == 'delete':
            r = _get(db, user, bid, own=True)
            db.execute('DELETE FROM boards WHERE id = ?', (r[0],))
            db.execute("UPDATE prefs SET start = '' WHERE start = ?", (r[0],))
            out = {'ok': '"%s" is deleted.' % r[2]}
        elif what == 'copy':
            r = _get(db, user, bid)
            if db.execute('SELECT COUNT(*) FROM boards WHERE owner = ?', (user,)).fetchone()[0] >= BOARDS_MOST:
                raise Fail(sec.E_INVALID, 'you have %d pages already: delete one first' % BOARDS_MOST)
            new, now = secrets.token_hex(4), int(time.time())
            db.execute('INSERT INTO boards (id, owner, name, shared, widgets, made, changed) VALUES (?, ?, ?, 0, ?, ?, ?)', (new, user, (r[2] + ' (copy)')[:60], r[4], now, now))
            out = {'ID': new, 'ok': 'A copy of "%s" is among your pages.' % r[2]}
        else:
            raise Fail(sec.E_ARGS, 'save | delete | start | copy')
        db.commit()
        return out
    finally:
        db.close()


# ------------------------------------------------------------------ what the widgets show

def _days(n, now):
    day = now - now % 86400
    return [day - 86400 * i for i in range(n - 1, -1, -1)]


def _d_risk():
    import hcp_risk
    r = hcp_risk.listing()
    return {'TOTAL': r.get('TOTAL'), 'BAND': r.get('BAND'), 'WAS': r.get('WAS'),
            'STEPS': [{'LEVEL': s.get('LEVEL'), 'TEXT': s.get('TEXT'), 'FIX': s.get('FIX'), 'ON': (s.get('NODE') or {}).get('NAME'), 'TO': s.get('TO')} for s in r.get('STEPS', [])[:5]]}


def _d_overview():
    import hcp_secdash
    o = hcp_secdash.overview(7)
    pick = lambda d: {k: (d or {}).get(k, 0) for k in ('EVENTS', 'ADDRESSES', 'BANNED', 'NEW')}
    return {'NOW': pick(o.get('NOW')), 'BEFORE': pick(o.get('BEFORE')), 'COMPARABLE': o.get('COMPARABLE', 'no'), 'BANS': o.get('BANS', 0),
            'REASONS': sorted(({'NAME': k, 'COUNT': v} for k, v in (o.get('BAN_REASONS') or {}).items()), key=lambda x: -x['COUNT'])[:6]}


def _d_attacks():
    import hcp_secdash
    t = hcp_secdash.timeline(14)
    series = list((t.get('SERIES') or {}).values())
    return {'LABELS': t.get('LABELS', []), 'TOTALS': [sum(col) for col in zip(*series)] if series else [], 'BANS': t.get('BANS', [])}


def _d_events(now):
    import hcp_connect as con
    import hcp_events as ev
    out = {'ALERTS': [], 'REPORTED': [], 'KINDS': [], 'TOTAL': 0, 'DAYS': [], 'OK': [], 'FAILED': []}
    if not os.path.exists(ev.DB):
        return out
    db = ev.connect()
    try:
        rows = db.execute('SELECT id, ts, source, kind, account, mailbox, actor, ip, country, detail, flags FROM events WHERE ts >= ? ORDER BY id DESC LIMIT 3000', (now - 7 * 86400,)).fetchall()
        kinds = db.execute('SELECT kind, SUM(count) FROM events WHERE ts >= ? GROUP BY kind ORDER BY 2 DESC', (now - 7 * 86400,)).fetchall()
        days = _days(14, now)
        per = {d: [0, 0] for d in days}
        for ts, kind, n in db.execute("SELECT ts - ts % 86400, kind, SUM(count) FROM events WHERE ts >= ? AND kind IN ('signin', 'signin_failed') GROUP BY 1, 2", (days[0],)):
            if ts in per:
                per[ts][0 if kind == 'signin' else 1] += n
    finally:
        db.close()
    for r in rows:
        e = dict(zip(('id', 'ts', 'source', 'kind', 'account', 'mailbox', 'actor', 'ip', 'country', 'detail', 'flags'), r))
        one = {'TS': e['ts'], 'WHAT': con.WORDS.get(e['kind'], e['kind']), 'DETAIL': e['detail'], 'WHO': e['mailbox'] or e['account'], 'IP': e['ip'], 'URGENT': 'yes' if e['kind'] in con.URGENT else 'no'}
        if len(out['ALERTS']) < 8 and con._wanted('alerts', e['kind'], e['flags']):
            out['ALERTS'].append(one)
        if len(out['REPORTED']) < 8 and e['source'] == 'api':
            out['REPORTED'].append(dict(one, BY=e['actor']))
    out['KINDS'] = [{'NAME': con.WORDS.get(k, k), 'COUNT': n} for k, n in kinds[:7]]
    out['TOTAL'] = sum(n for _, n in kinds)
    out['DAYS'], out['OK'], out['FAILED'] = [time.strftime('%Y-%m-%d', time.gmtime(d)) for d in days], [per[d][0] for d in days], [per[d][1] for d in days]
    return out


def _d_devices():
    import hcp_mdm
    c = hcp_mdm.list_devices().get('COUNTS', {})
    return {'COUNTS': c, 'TOTAL': sum(v for k, v in c.items() if k != 'retired')}


def _d_vuln():
    import hcp_vuln
    found = hcp_vuln.listing().get('FOUND', [])
    levels = {}
    for f in found:
        levels[f.get('LEVEL') or 'unknown'] = levels.get(f.get('LEVEL') or 'unknown', 0) + 1
    return {'LEVELS': levels, 'TOTAL': len(found), 'TOP': [{k: f.get(k) for k in ('NAME', 'VERSION', 'WHERE', 'FIX')} for f in found if f.get('LEVEL') == 'now'][:5]}


def _d_triage():
    import hcp_triage
    t = hcp_triage.status()
    read = sorted((i for i in t.get('ITEMS', []) if i.get('AT')), key=lambda i: -(i.get('URGENCY') or 0))
    return {'ON': t.get('ON'), 'WAITING': len([i for i in t.get('ITEMS', []) if not i.get('AT')]),
            'ITEMS': [{k: i.get(k) for k in ('TITLE', 'SAYS', 'VERDICT', 'URGENCY', 'NEXT', 'LINK')} for i in read[:5]]}


def _d_sandbox():
    import hcp_sandbox
    s = hcp_sandbox.status()
    return {'COUNTS': s.get('COUNTS', {}), 'MAIL': (s.get('MAIL') or {}).get('ON', 'no'), 'WEB': (s.get('WEB') or {}).get('ON', 'no')}


def _d_cloud():
    import hcp_cloud
    c = hcp_cloud.listing()
    return {'COUNT': c['COUNT'], 'THINGS': len([t for t in c['THINGS'] if t.get('PART') == 'containers']), 'RUNNING': len([t for t in c['THINGS'] if t.get('STATE') == 'running']),
            'ZONES': len([t for t in c['THINGS'] if t.get('PART') == 'cloudflare']), 'TOP': [{'LEVEL': f['LEVEL'], 'TITLE': f['TITLE']} for f in hcp_cloud.counted()][:4]}


def _d_connectors():
    import hcp_connect
    return {'LIST': [{'NAME': c['NAME'], 'KIND_NAME': c['KIND_NAME'], 'STATE': 'off' if c['ON'] != 'yes' else 'failing' if c['ERROR'] else 'working' if c['LAST_OK'] else 'new'}
                     for c in hcp_connect.listing()['CONNECTORS']]}


def data(kinds, now=None):
    """What each widget kind in KINDS shows now; a part that cannot be read says so and the rest still shows."""
    now, out, made = int(now or time.time()), {}, {}

    def part(name, fn):
        if name not in made:
            try:
                made[name] = fn()
            except Exception:  # one widget must not take the page down
                made[name] = None
        return made[name]

    for k in kinds:
        if k in ('risk', 'fix'):
            r = part('risk', _d_risk)
            out[k] = r and ({'TOTAL': r['TOTAL'], 'BAND': r['BAND'], 'WAS': r['WAS']} if k == 'risk' else {'STEPS': r['STEPS']})
        elif k in ('attack-now', 'bans'):
            o = part('overview', _d_overview)
            out[k] = o and ({'NOW': o['NOW'], 'BEFORE': o['BEFORE'], 'COMPARABLE': o['COMPARABLE']} if k == 'attack-now' else {'BANS': o['BANS'], 'REASONS': o['REASONS']})
        elif k == 'attacks':
            out[k] = part('attacks', _d_attacks)
        elif k in ('alerts', 'reported', 'events', 'signins'):
            e = part('events', lambda: _d_events(now))
            out[k] = e and {'alerts': {'EVENTS': e['ALERTS']}, 'reported': {'EVENTS': e['REPORTED']}, 'events': {'KINDS': e['KINDS'], 'TOTAL': e['TOTAL']},
                            'signins': {'LABELS': e['DAYS'], 'OK': e['OK'], 'FAILED': e['FAILED']}}[k]
        elif k == 'devices':
            out[k] = part('devices', _d_devices)
        elif k == 'vulnerabilities':
            out[k] = part('vuln', _d_vuln)
        elif k == 'triage':
            out[k] = part('triage', _d_triage)
        elif k == 'sandbox':
            out[k] = part('sandbox', _d_sandbox)
        elif k == 'connectors':
            out[k] = part('connectors', _d_connectors)
        elif k == 'cloud':
            out[k] = part('cloud', _d_cloud)
        elif k == 'note':
            out[k] = {}
        if k in out and out[k] is None:
            out[k] = {'ERROR': 'yes'}
    return out
