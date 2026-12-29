#!/usr/bin/python3
"""Connectors in: two addresses on the panel for the owner's other systems, each with a key of
its own and nothing else (no session, no cookies).

POST /api/events/   with "Authorization: Bearer bze_…": a website, script or app reports its own
    security events. They are kept with the server's events (source "api"), so they show on
    Sign-ins and events, go on to the connectors, and the alerts among them are read by the AI
    triage. A key can only add events: it reads nothing.
GET  /api/data/?what=NAME  with "Authorization: Bearer bzr_…": a status screen or a spreadsheet
    reads what the dashboard knows, as JSON: risk, alerts, events, devices, vulnerabilities,
    triage. A key reads only the kinds it was made for, and changes nothing.

Root makes the keys (v-add-api-key); only their SHA-256 is kept and a key is told once. Too many
wrong keys from one address are turned away for a while."""
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time

import hcp_security as sec

Fail = sec.Fail
STATE = '/var/lib/hestia-connect'
FILE = os.path.join(STATE, 'api-keys.json')
PREFIX = {'send': 'bze_', 'read': 'bzr_'}
KEY = re.compile(r'bz[er]_[0-9a-f]{48}')
TRIES, TRIES_WINDOW = 10, 600
KEYS_MOST = 40
BODY_MOST = 64 * 1024          # bytes of one request
EVENTS_MOST = 50               # events in one request
HOUR_MOST = 600                # events a key may add in an hour
READS_MOST = 600               # reads a key may make in an hour
BACK = 7 * 86400               # how old a reported event may say it is
DAYS_MOST = 30
SEVERITY = {'info': 'reported', 'alert': 'reported-alert', 'urgent': 'reported-urgent'}
WHATS = {'risk': 'Risk score and what raises it', 'alerts': 'Alerts', 'events': 'Every event', 'devices': 'Devices and their compliance',
         'vulnerabilities': 'Vulnerabilities', 'triage': 'What the AI triage said'}
EMAIL = re.compile(r'[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}')
DEVICE_FIELDS = ('NAME', 'USER', 'KIND', 'PLATFORM', 'OS', 'OS_VERSION', 'MAKER', 'MODEL', 'OWNERSHIP', 'COMPLIANCE', 'STATE', 'ROOTED', 'COMPROMISED', 'BLOCKED', 'ENROLLED', 'LAST_SEEN')


class _Lock:
    def __enter__(self):
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        self.f = open(FILE + '.lock', 'a')
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *a):
        self.f.close()


def _load():
    try:
        with open(FILE, encoding='utf-8') as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault('keys', [])
    d.setdefault('bad', {})
    return d


def _save(d):
    fd = os.open(FILE + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    os.replace(FILE + '.new', FILE)


def _text(v, most=300):
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', str(v if v is not None else ''))[:most].strip()


def _note(detail, actor=''):
    try:
        import hcp_events as ev
        db = ev.connect()
        try:
            ev.add(db, int(time.time()), 'kit', 'connector', actor=actor, detail=detail, merge=False)
            db.commit()
        finally:
            db.close()
    except Exception:
        pass


# ------------------------------------------------------------------ keys

def add(kind, name, what='', by=''):
    """A new key, told once. KIND send (adds events) or read (reads WHAT: kinds of data, comma separated)."""
    if kind not in PREFIX:
        raise Fail(sec.E_ARGS, 'a kind: send (it reports events) or read (it reads data)')
    name = re.sub(r'[^\w .@-]', '', name or '')[:40].strip()
    if not name:
        raise Fail(sec.E_ARGS, 'give it a name: the system that will use it')
    whats = sorted({w.strip() for w in (what or '').split(',') if w.strip()})
    if kind == 'read' and (not whats or any(w not in WHATS for w in whats)):
        raise Fail(sec.E_ARGS, 'say what it may read: ' + ', '.join(WHATS))
    key = PREFIX[kind] + secrets.token_hex(24)
    with _Lock():
        d = _load()
        if len(d['keys']) >= KEYS_MOST:
            raise Fail(sec.E_INVALID, 'there are %d keys already: delete one first' % KEYS_MOST)
        if any(k['kind'] == kind and k['name'].lower() == name.lower() for k in d['keys']):
            raise Fail(sec.E_INVALID, 'a key with that name is there already')
        kid = secrets.token_hex(4)
        d['keys'].append({'id': kid, 'kind': kind, 'hash': hashlib.sha256(key.encode()).hexdigest(), 'name': name, 'what': whats if kind == 'read' else [],
                          'made': int(time.time()), 'by': _text(by, 60), 'used': 0, 'uses': 0, 'hour': [0, 0]})
        _save(d)
    said = 'A key for "%s" is made: it %s.' % (name, 'can report events' if kind == 'send' else 'can read ' + ', '.join(whats))
    _note('API key made: "%s", %s' % (name, 'reports events' if kind == 'send' else 'reads ' + ', '.join(whats)), by)
    return {'ID': kid, 'KEY': key, 'ok': said}


def delete(kid, by=''):
    with _Lock():
        d = _load()
        gone = [k for k in d['keys'] if k['id'] == kid]
        if not gone:
            raise Fail(sec.E_NOTEXIST, 'no such key')
        d['keys'] = [k for k in d['keys'] if k['id'] != kid]
        _save(d)
    _note('API key deleted: "%s"' % gone[0]['name'], by)
    return {'ok': 'The key for "%s" is deleted: it no longer works.' % gone[0]['name']}


def listing():
    return {'KEYS': [{'ID': k['id'], 'KIND': k['kind'], 'NAME': k['name'], 'WHAT': k.get('what', []), 'MADE': k.get('made', 0), 'BY': k.get('by', ''),
                      'LAST_USED': k.get('used', 0), 'USES': k.get('uses', 0)} for k in _load()['keys']],
            'WHATS': WHATS, 'EVENTS_MOST': EVENTS_MOST, 'HOUR_MOST': HOUR_MOST, 'DAYS_MOST': DAYS_MOST}


def _check(key, kind, ip, count=1, now=None):
    """(the key's record, None) or (None, (code, body)). Counts wrong tries per address and what a good key uses in an hour."""
    now = int(now or time.time())
    ip = re.sub(r'[^0-9a-fA-F:.]', '', ip or '')[:45] or 'unknown'
    with _Lock():
        d = _load()
        d['bad'] = {a: [t for t in ts if now - t < TRIES_WINDOW] for a, ts in d['bad'].items()}
        d['bad'] = {a: ts for a, ts in d['bad'].items() if ts}
        if len(d['bad'].get(ip, [])) >= TRIES:
            return None, (429, {'error': 'too many wrong keys; try later'})
        found = None
        if key and KEY.fullmatch(key) and key.startswith(PREFIX[kind]):
            h = hashlib.sha256(key.encode()).hexdigest()
            for k in d['keys']:
                if k['kind'] == kind and hmac.compare_digest(k['hash'], h):
                    found = k
        if found is None:
            d['bad'].setdefault(ip, []).append(now)
            _save(d)
            return None, (401, {'error': 'send the key: Authorization: Bearer %s…' % PREFIX[kind]})
        hour = now - now % 3600
        used = found.get('hour', [0, 0])
        used = used if used[0] == hour else [hour, 0]
        most = HOUR_MOST if kind == 'send' else READS_MOST
        if used[1] + count > most:
            return None, (429, {'error': 'this key has used its %d an hour; try later' % most})
        found['hour'] = [hour, used[1] + count]
        found['used'], found['uses'] = now, found.get('uses', 0) + count
        _save(d)
        return dict(found), None


# ------------------------------------------------------------------ events in

def _when(v, now):
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        ts = int(v)
    elif isinstance(v, str) and v:
        try:
            import datetime
            t = datetime.datetime.fromisoformat(v.strip().replace('Z', '+00:00'))
            ts = int((t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)).timestamp())
        except ValueError:
            return None
    else:
        return now
    return ts if now - BACK <= ts <= now + 300 else None


def _one(e, now):
    """A reported event made safe, or the reason it is not taken."""
    if not isinstance(e, dict):
        return None, 'not an object'
    title = _text(e.get('title'), 200)
    if not title:
        return None, 'no title'
    sev = e.get('severity', 'info')
    if sev not in SEVERITY:
        return None, 'severity must be info, alert or urgent'
    ts = _when(e.get('time'), now)
    if ts is None:
        return None, 'time must be within the last 7 days (seconds since 1970, or ISO 8601)'
    ip = _text(e.get('address'), 45)
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return None, 'address is not an IP address'
    mailbox = _text(e.get('mailbox'), 200).lower()
    if mailbox and not EMAIL.fullmatch(mailbox):
        return None, 'mailbox is not an email address'
    account = _text(e.get('account'), 32)
    if account and not (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}', account) and os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', account))):
        account = ''  # not an account of this server: the event is kept without one
    more = _text(e.get('detail'), 300)
    ident = _text(e.get('id'), 100)
    return {'ts': ts, 'kind': SEVERITY[sev], 'ip': ip, 'mailbox': mailbox, 'account': account, 'detail': (title + (': ' + more if more else ''))[:500], 'id': ident}, None


def report_events(key, ip, body, now=None):
    """(code, body) for POST /api/events/. BODY: the request's text, one event or {"events": [...]}."""
    now = int(now or time.time())
    if len(body.encode('utf-8', 'replace')) > BODY_MOST:
        return 413, {'error': 'a request holds at most %d KiB' % (BODY_MOST // 1024)}
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    events = data.get('events') if isinstance(data, dict) and 'events' in data else [data] if isinstance(data, dict) else None
    if not isinstance(events, list) or not events:
        k, err = _check(key, 'send', ip, 0, now)  # a wrong key is told first, and counted
        return err if err else (400, {'error': 'send one event as a JSON object, or {"events": [...]}: each with a title'})
    if len(events) > EVENTS_MOST:
        k, err = _check(key, 'send', ip, 0, now)
        return err if err else (400, {'error': 'at most %d events in one request' % EVENTS_MOST})
    good, skipped = [], []
    for i, e in enumerate(events):
        one, why = _one(e, now)
        if one:
            good.append(one)
        else:
            skipped.append({'index': i, 'why': why})
    k, err = _check(key, 'send', ip, len(good), now)
    if err:
        return err
    if not good:
        return 400, {'error': 'no event could be taken', 'skipped': skipped}
    import hcp_events as ev
    db = ev.connect()
    try:
        for e in good:
            ev.add(db, e['ts'], 'api', e['kind'], account=e['account'], mailbox=e['mailbox'], actor=k['name'], ip=e['ip'], detail=e['detail'],
                   key='api|%s|%s' % (k['id'], hashlib.sha1(e['id'].encode()).hexdigest()[:20]) if e['id'] else None, merge=False)
        db.commit()
    finally:
        db.close()
    return 200, dict({'taken': len(good)}, **({'skipped': skipped} if skipped else {}))


# ------------------------------------------------------------------ data out

def _events(days, alerts, after=0, limit=1000):
    import hcp_connect as con
    import hcp_events as ev
    if not os.path.exists(ev.DB):
        return []
    db = ev.connect()
    try:
        rows = db.execute('SELECT id, ts, source, kind, account, mailbox, actor, ip, country, detail, flags FROM events WHERE ts >= ? AND id > ? ORDER BY id DESC LIMIT 5000',
                          (int(time.time()) - days * 86400, after)).fetchall()
    finally:
        db.close()
    out = []
    for r in rows:
        e = dict(zip(('id', 'ts', 'source', 'kind', 'account', 'mailbox', 'actor', 'ip', 'country', 'detail', 'flags'), r))
        if alerts and not con._wanted('alerts', e['kind'], e['flags']):
            continue
        p = con._plain(e)
        p.pop('server', None)
        out.append(p)
        if len(out) >= limit:
            break
    return out


def _data(what, days, after):
    if what == 'risk':
        import hcp_risk
        r = hcp_risk.listing()
        return {'TOTAL': r.get('TOTAL'), 'BAND': r.get('BAND'), 'WAS': r.get('WAS'), 'COUNT': r.get('COUNT'), 'DAYS': r.get('DAYS', [])[-90:],
                'STEPS': [{'LEVEL': s.get('LEVEL'), 'TEXT': s.get('TEXT'), 'FIX': s.get('FIX'), 'ON': (s.get('NODE') or {}).get('NAME'), 'DROP': s.get('DROP')} for s in r.get('STEPS', [])[:20]],
                'THINGS': [{k: t.get(k) for k in ('KIND', 'NAME', 'SUB', 'SCORE', 'BAND', 'WHY')} for t in r.get('THINGS', [])[:100]]}
    if what in ('alerts', 'events'):
        return {'DAYS': days, 'EVENTS': _events(days, what == 'alerts', after, 500 if what == 'alerts' else 1000)}
    if what == 'devices':
        import hcp_mdm
        d = hcp_mdm.list_devices()
        return {'COUNTS': d.get('COUNTS', {}), 'DEVICES': [{k: x.get(k) for k in DEVICE_FIELDS} for u in d.get('USERS', []) for x in u.get('DEVICES', [])]}
    if what == 'vulnerabilities':
        import hcp_vuln
        v = hcp_vuln.listing()
        return {'COUNT': v.get('COUNT', {}), 'LAST': v.get('LAST', {}),
                'FOUND': [dict({k: f.get(k) for k in ('WHERE', 'WHO', 'KIND', 'NAME', 'VERSION', 'LEVEL', 'SURE', 'FIX', 'COUNT')},
                               HOLES=[{'CVE': h.get('CVE'), 'LEVEL': h.get('LEVEL'), 'SCORE': h.get('SCORE')} for h in (f.get('HOLES') or [])[:10]]) for f in v.get('FOUND', [])[:500]]}
    if what == 'triage':
        import hcp_triage
        t = hcp_triage.status()
        return {'ON': t.get('ON'), 'ITEMS': [{k: i.get(k) for k in ('KIND', 'TS', 'TITLE', 'VERDICT', 'URGENCY', 'REASON', 'NEXT', 'AT')} for i in t.get('ITEMS', []) if i.get('AT')][:300]}
    return None


def read_data(key, ip, what, days=7, after=0):
    """(code, body) for GET /api/data/?what=NAME[&days=N][&after=ID]."""
    k, err = _check(key, 'read', ip)
    if err:
        return err
    if what not in WHATS:
        return 400, {'error': 'what: ' + ', '.join(w for w in WHATS if w in k['what'])}
    if what not in k['what']:
        # not 403: the panel's web server swaps a 403's body for its own error page
        return 400, {'error': 'this key may not read %s' % what}
    try:
        days, after = max(1, min(DAYS_MOST, int(days))), max(0, int(after))
    except (TypeError, ValueError):
        days, after = 7, 0
    try:
        body = _data(what, days, after)
    except Exception:
        return 503, {'error': 'not available now'}
    return 200, dict({'WHAT': what, 'MADE': int(time.time())}, **body)
