"""Calendars for the organization (directory Phase 4, E4), kept by Radicale.

- Rooms and equipment: an address of the organization's own (boardroom@example.com) that
  answers meeting invitations itself. A meeting that fits is accepted and put on the room's
  calendar; one that clashes, is too long, too far ahead, or comes from outside the organization
  (unless the room takes those), is declined, with the reason. Cancelling frees it again.
- Shared calendars: a calendar of the organization's (Holidays, On call) that groups or people
  may read or change.
- Free/busy: people of one organization see when colleagues and rooms are busy, never what
  their meetings are.

Radicale's rights file is written from the tables here and the directory (rights_text). Rooms
reach Radicale signed in for themselves, like the JMAP proxy (radicale_hestia_auth).
"""
import datetime
import hashlib
import hmac
import os
import re
import time
import urllib.error
import urllib.request
import uuid

RADICALE = 'http://127.0.0.1:5232'
SECRET_FILE = '/etc/radicale/hestia-secret'
RIGHTS = '/etc/radicale/rights'
RESOURCES_LIST = '/etc/exim4/hcp-resources'
SETTINGS = '/etc/radicale/hcp-resources.json'     # what room-book.py (as radicale) reads
SHARED_OWNER = 'calendars'          # the shared calendars of example.com live under calendars@example.com
LOCAL = re.compile(r'[a-z0-9][a-z0-9._-]{0,62}')
DOMAIN = re.compile(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
MAILBOX = re.compile(r'[a-z0-9._%+-]{1,64}@(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
SLUG = re.compile(r'[a-z0-9][a-z0-9-]{0,40}')
MOST_OCCURRENCES = 200


class Refused(Exception):
    """A request that cannot be done, in words for the person who asked."""


SCHEMA = '''
CREATE TABLE IF NOT EXISTS cal_resources (
    address TEXT PRIMARY KEY, org TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'room',
    capacity INTEGER DEFAULT 0, ahead_days INTEGER DEFAULT 180, longest_hours INTEGER DEFAULT 8,
    outside INTEGER DEFAULT 0, state TEXT NOT NULL DEFAULT 'active', added INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cal_shared (
    id INTEGER PRIMARY KEY, org TEXT NOT NULL, slug TEXT NOT NULL, name TEXT NOT NULL, added INTEGER NOT NULL,
    UNIQUE (org, slug));
CREATE TABLE IF NOT EXISTS cal_grants (
    calendar INTEGER NOT NULL, kind TEXT NOT NULL, who TEXT NOT NULL, access TEXT NOT NULL,
    PRIMARY KEY (calendar, kind, who));
'''


def ready(db):
    db.executescript(SCHEMA)
    return db


# --- rooms and equipment ----------------------------------------------------------------------

def add_resource(db, address, name, kind='room', capacity=0, now=None):
    address = (address or '').lower()
    if not MAILBOX.fullmatch(address) or not LOCAL.fullmatch(address.split('@')[0]):
        raise Refused('a room or equipment is given an address of the organization, such as boardroom@example.com')
    if address.split('@')[0] == SHARED_OWNER:
        raise Refused('%s@ is kept for the shared calendars' % SHARED_OWNER)
    if kind not in ('room', 'equipment'):
        raise Refused('a resource is a room or equipment')
    name = (name or '').strip()
    if not name or len(name) > 80 or re.search(r'[\x00-\x1f]', name):
        raise Refused('give it a name, up to 80 characters')
    if not str(capacity).isdigit() or int(capacity) > 100000:
        raise Refused('capacity is a number of people')
    if db.execute('SELECT 1 FROM cal_resources WHERE address = ?', (address,)).fetchone():
        raise Refused('%s is already a room or equipment' % address)
    db.execute('INSERT INTO cal_resources (address, org, name, kind, capacity, added) VALUES (?, ?, ?, ?, ?, ?)',
               (address, address.split('@')[1], name, kind, int(capacity), int(now or time.time())))
    return address


RESOURCE_KEYS = {'name': None, 'capacity': (0, 100000), 'ahead_days': (1, 3650), 'longest_hours': (1, 720), 'outside': (0, 1),
                 'state': None}


def set_resource(db, address, key, value):
    if key not in RESOURCE_KEYS:
        raise Refused('the settings are %s' % ', '.join(RESOURCE_KEYS))
    if not resource(db, address):
        raise Refused('%s is not a room or equipment' % address)
    if key == 'name':
        value = (value or '').strip()
        if not value or len(value) > 80 or re.search(r'[\x00-\x1f]', value):
            raise Refused('give it a name, up to 80 characters')
    elif key == 'state':
        if value not in ('active', 'paused'):
            raise Refused('state is active or paused')
    else:
        lo, hi = RESOURCE_KEYS[key]
        if not str(value).isdigit() or not lo <= int(value) <= hi:
            raise Refused('%s is from %d to %d' % (key, lo, hi))
        value = int(value)
    db.execute('UPDATE cal_resources SET %s = ? WHERE address = ?' % key, (value, address.lower()))


def resource(db, address):
    cols = ('address', 'org', 'name', 'kind', 'capacity', 'ahead_days', 'longest_hours', 'outside', 'state', 'added')
    row = db.execute('SELECT %s FROM cal_resources WHERE address = ?' % ', '.join(cols), ((address or '').lower(),)).fetchone()
    return dict(zip(cols, row)) if row else None


def resources(db, org=None):
    q = 'SELECT address FROM cal_resources' + (' WHERE org = ?' if org else '') + ' ORDER BY org, kind, name'
    return [resource(db, a) for (a,) in db.execute(q, (org,) if org else ())]


def remove_resource(db, address):
    if not resource(db, address):
        raise Refused('%s is not a room or equipment' % address)
    db.execute('DELETE FROM cal_resources WHERE address = ?', (address.lower(),))


def write_settings(db, path=SETTINGS):
    """The rooms and equipment, for room-book.py (root:radicale 0640)."""
    import json
    body = json.dumps({r['address']: r for r in resources(db)}, indent=1, sort_keys=True) + '\n'
    return _put(path, body, 0o640, 'radicale')


def _put(path, body, mode, group=None):
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == body:
                return False
    except OSError:
        pass
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(body)
    os.chmod(path + '.new', mode)
    if group:
        try:
            import grp
            os.chown(path + '.new', 0, grp.getgrnam(group).gr_gid)
        except (KeyError, PermissionError):
            pass
    os.replace(path + '.new', path)
    return True


def write_resources_list(db, path=RESOURCES_LIST):
    body = ''.join('%s: %s\n' % (r['address'], r['address']) for r in resources(db))
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == body:
                return False
    except OSError:
        pass
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(body)
    os.chmod(path + '.new', 0o644)
    os.replace(path + '.new', path)
    return True


# --- deciding an invitation -------------------------------------------------------------------

def occurrences(vevent, until):
    """[(start, end)] as aware UTC datetimes of VEVENT (a vobject one), its repeats up to UNTIL
    and at most MOST_OCCURRENCES. All-day events count from midnight to midnight UTC."""
    def utc(v):
        if isinstance(v, datetime.datetime):
            return (v if v.tzinfo else v.replace(tzinfo=datetime.timezone.utc)).astimezone(datetime.timezone.utc)
        return datetime.datetime(v.year, v.month, v.day, tzinfo=datetime.timezone.utc)
    start = vevent.dtstart.value
    if hasattr(vevent, 'dtend'):
        end = vevent.dtend.value
    elif hasattr(vevent, 'duration'):
        end = start + vevent.duration.value
    else:
        end = start + (datetime.timedelta(days=1) if not isinstance(start, datetime.datetime) else datetime.timedelta(0))
    length = utc(end) - utc(start)
    out = []
    if hasattr(vevent, 'rrule'):
        for s in vevent.getrruleset(addRDate=True):
            s = utc(s)
            if s > until or len(out) >= MOST_OCCURRENCES:
                break
            out.append((s, s + length))
    else:
        out.append((utc(start), utc(start) + length))
    return out


def decide(res, organizer, spans, busy, now=None):
    """('accepted' | 'declined', reason) for a booking of RES by ORGANIZER at SPANS
    ([(start, end)], UTC) when BUSY ([(start, end)]) is taken already."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if res['state'] != 'active':
        return 'declined', '%s is not taking bookings now.' % res['name']
    if not res['outside'] and (organizer or '').lower().split('@')[-1] != res['org']:
        return 'declined', '%s takes bookings only from people of %s.' % (res['name'], res['org'])
    if not spans:
        return 'declined', 'The invitation has no time in it.'
    for s, e in spans:
        if e - s > datetime.timedelta(hours=res['longest_hours']):
            return 'declined', '%s can be booked for at most %d hours at a time.' % (res['name'], res['longest_hours'])
        if s > now + datetime.timedelta(days=res['ahead_days']):
            return 'declined', '%s can be booked at most %d days ahead.' % (res['name'], res['ahead_days'])
    if all(e <= now for s, e in spans):
        return 'declined', 'That time is over.'
    for s, e in spans:
        for bs, be in busy:
            if s < be and bs < e:
                return 'declined', '%s is already booked %s.' % (res['name'], _when(bs, be))
    return 'accepted', ''


def _when(s, e):
    return 'from %s to %s (UTC)' % (s.strftime('%Y-%m-%d %H:%M'), e.strftime('%H:%M' if s.date() == e.date() else '%Y-%m-%d %H:%M'))


def reply_ics(cal, vevent, address, name, answer, reason=''):
    """A METHOD:REPLY calendar answering VEVENT for the room."""
    import vobject
    out = vobject.iCalendar()
    out.add('prodid').value = '-//HestiaCP//BezearOps rooms//EN'
    out.add('method').value = 'REPLY'
    ev = out.add('vevent')
    for key in ('uid', 'dtstart', 'dtend', 'duration', 'sequence', 'organizer', 'recurrence_id', 'summary'):
        if hasattr(vevent, key):
            for line in vevent.contents.get(key.replace('_', '-'), []):
                ev.add(line)
    from dateutil import tz
    ev.add('dtstamp').value = datetime.datetime.now(tz.tzutc()).replace(microsecond=0)
    att = ev.add('attendee')
    att.value = 'mailto:' + address
    att.params['PARTSTAT'] = [answer.upper()]
    att.params['CN'] = [name]
    if reason:
        ev.add('comment').value = reason
    # (the room's time zones go with it, so the times read the same)
    for tz in cal.contents.get('vtimezone', []):
        out.add(tz)
    return out.serialize()


def booked_ics(cal, address, name):
    """The meeting as the room keeps it: the organizer's event, the room accepted, no METHOD."""
    import vobject
    out = vobject.iCalendar()
    out.add('prodid').value = '-//HestiaCP//BezearOps rooms//EN'
    for tz in cal.contents.get('vtimezone', []):
        out.add(tz)
    for ev in cal.contents.get('vevent', []):
        ev = ev.duplicate(ev)
        for att in ev.contents.get('attendee', []):
            if att.value.lower().replace('mailto:', '') == address:
                att.params['PARTSTAT'] = ['ACCEPTED']
                att.params.pop('RSVP', None)
        out.add(ev)
    return out.serialize()


def item_name(uid):
    return hashlib.sha256((uid or '').encode()).hexdigest() + '.ics'


# --- Radicale -----------------------------------------------------------------------------------

def _password(address, secret_file=SECRET_FILE):
    with open(secret_file, 'rb') as f:
        secret = f.read().strip()
    return hmac.new(secret, address.encode(), hashlib.sha256).hexdigest()


def dav(method, path, address, body=b'', headers=None, base=RADICALE, secret_file=SECRET_FILE):
    """(status, body) of METHOD on Radicale's PATH, signed in as ADDRESS."""
    import base64
    req = urllib.request.Request(base + path, data=body if body else None, method=method)
    token = base64.b64encode(('%s:%s' % (address, _password(address, secret_file))).encode()).decode()
    req.add_header('Authorization', 'Basic ' + token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def calendar_path(address, slug='calendar'):
    return '/%s/%s/' % (address, slug)


def ensure_calendar(address, slug='calendar', name='', **kw):
    status, _ = dav('PROPFIND', calendar_path(address, slug), address, headers={'Depth': '0'}, **kw)
    if status == 207:
        return False
    dav('PROPFIND', '/%s/' % address, address, headers={'Depth': '0'}, **kw)      # (makes the principal)
    body = ('<?xml version="1.0" encoding="utf-8"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            '<D:set><D:prop><D:displayname>%s</D:displayname><C:supported-calendar-component-set><C:comp name="VEVENT"/>'
            '</C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>' % _xml(name or slug)).encode()
    status, text = dav('MKCALENDAR', calendar_path(address, slug), address, body, {'Content-Type': 'application/xml'}, **kw)
    if status not in (201, 405):
        raise RuntimeError('Radicale would not make the calendar: %s %s' % (status, text[:200]))
    return True


def _xml(text):
    return (text or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def busy(address, start, end, skip_uid='', slug='calendar', **kw):
    """[(start, end)] (UTC) when ADDRESS's calendar is taken between START and END, from its events
    (repeats expanded), leaving out the meeting SKIP_UID (one being changed)."""
    import vobject
    fmt = '%Y%m%dT%H%M%SZ'
    body = ('<?xml version="1.0" encoding="utf-8"?><C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            '<D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            '<C:time-range start="%s" end="%s"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>'
            % (start.strftime(fmt), end.strftime(fmt))).encode()
    status, text = dav('REPORT', calendar_path(address, slug), address, body, {'Depth': '1', 'Content-Type': 'application/xml'}, **kw)
    if status != 207:
        raise RuntimeError('Radicale answered %s' % status)
    out = []
    for data in re.findall(r'<C:calendar-data[^>]*>(.*?)</C:calendar-data>', text.decode('utf-8', 'replace'), re.S | re.I):
        data = data.replace('&lt;', '<').replace('&gt;', '>').replace('&#13;', '\r').replace('&amp;', '&')
        for cal in vobject.readComponents(data):
            for ev in cal.contents.get('vevent', []):
                if skip_uid and getattr(ev, 'uid', None) and ev.uid.value == skip_uid:
                    continue
                if hasattr(ev, 'transp') and ev.transp.value.upper() == 'TRANSPARENT':
                    continue
                if hasattr(ev, 'status') and ev.status.value.upper() == 'CANCELLED':
                    continue
                for s, e in occurrences(ev, end):
                    if s < end and start < e:
                        out.append((s, e))
    return sorted(out)


# --- the rights Radicale keeps ----------------------------------------------------------------

def _re(text):
    return re.escape(text).replace('%', '%%').replace('{', '{{').replace('}', '}}')


def rights_text(db, people_by_org, group_members):
    """Radicale's rights file: everyone their own calendars; shared calendars by their grants;
    rooms readable by their organization (written by the room itself only); colleagues' free/busy.
    PEOPLE_BY_ORG: {org: [mailbox]}; GROUP_MEMBERS: {(org, group name): [mailbox]}."""
    sec = []

    def rule(name, user, collection, permissions):
        sec.append('[%s]\nuser: %s\ncollection: %s\npermissions: %s\n' % (name, user, collection, permissions))

    rule('root', '.+', '', 'R')
    # rooms write their own calendars (the booking agent signs in as the room); nobody else does
    for r in resources(db):
        rule('resource %s' % r['address'], _re(r['address']), '%s(/[^/]+)?' % _re(r['address']), 'RrWw')
    # shared calendars: per grant, then the organization's owner principal is never signed in to
    n = 0
    for cid, org, slug in db.execute('SELECT id, org, slug FROM cal_shared ORDER BY id').fetchall():
        path = '%s/%s' % (_re('%s@%s' % (SHARED_OWNER, org)), _re(slug))
        who = {}
        for kind, name, access in db.execute('SELECT kind, who, access FROM cal_grants WHERE calendar = ?', (cid,)):
            members = [name] if kind == 'person' else group_members.get((org, name), [])
            for m in members:
                if access == 'edit' or who.get(m) != 'edit':
                    who[m] = access
        for m, access in sorted(who.items()):
            n += 1
            rule('shared %d %d' % (cid, n), _re(m), path, 'rw' if access == 'edit' else 'r')
    # the organization's address book (hcp_addressbook), read by its own people
    import hcp_addressbook
    sec.extend(hcp_addressbook.rights(people_by_org))
    # one's own home and calendars
    rule('principal', '.+', '{user}', 'RW')
    rule('calendars', '.+', '{user}/[^/]+', 'rw')
    # people of an organization: rooms readable, colleagues' calendars free/busy only
    for org in sorted(people_by_org):
        rooms = [r['address'] for r in resources(db, org)]
        if rooms:
            rule('rooms of %s' % org, '[^@/]+@%s' % _re(org), '(%s)(/[^/]+)?' % '|'.join(_re(a) for a in rooms), 'r')
        rule('free/busy in %s' % org, '[^@/]+@%s' % _re(org), '[^@/]+@%s/[^/]+' % _re(org), 'i')
    return '# Written by v-manage-calendars (hcp_calendars.rights_text); changes here are replaced.\n\n' + '\n'.join(sec)


def write_rights(text, path=RIGHTS):
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', 0o640)
    try:
        import grp
        os.chown(path + '.new', 0, grp.getgrnam('radicale').gr_gid)
    except (KeyError, PermissionError):
        pass
    os.replace(path + '.new', path)
    return True


PROXY_LIST = '/etc/jmap-proxy/calendars.json'


def shared_map(db, people_by_org, group_members):
    """{mailbox: ['/owner/slug/', ...]}: the calendars the JMAP proxy shows each person besides
    their own (the rooms and equipment of their organization, the shared calendars granted to them)."""
    import hcp_addressbook
    out = {}
    for org, people in people_by_org.items():
        rooms = [calendar_path(r['address']) for r in resources(db, org) if r['state'] == 'active']
        for m in people:
            out[m] = list(rooms) + [hcp_addressbook.path(org)]
    for c in shared(db):
        for g in c['grants']:
            members = [g['who']] if g['kind'] == 'person' else group_members.get((c['org'], g['who']), [])
            for m in members:
                if m in people_by_org.get(c['org'], []) and c['path'] not in out.setdefault(m, []):
                    out[m].append(c['path'])
    return {m: sorted(v) for m, v in sorted(out.items())}


def write_proxy_list(mapping, path=PROXY_LIST):
    import json
    if not os.path.isdir(os.path.dirname(path)):
        return False
    return _put(path, json.dumps(mapping, indent=1, sort_keys=True) + '\n', 0o640, 'jmapproxy')


# --- shared calendars -------------------------------------------------------------------------

def add_shared(db, org, name, now=None):
    if not DOMAIN.fullmatch(org or ''):
        raise Refused('the organization is a mail domain')
    name = (name or '').strip()
    if not name or len(name) > 80 or re.search(r'[\x00-\x1f]', name):
        raise Refused('give it a name, up to 80 characters')
    slug = re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:40] or 'calendar'
    if slug == 'directory':
        slug = 'directory-calendar'        # (calendars@<org>/directory is the address book)
    if not SLUG.fullmatch(slug):
        slug = 'calendar-' + uuid.uuid4().hex[:8]
    base, i = slug, 2
    while db.execute('SELECT 1 FROM cal_shared WHERE org = ? AND slug = ?', (org, slug)).fetchone():
        slug = '%s-%d' % (base, i)
        i += 1
    return db.execute('INSERT INTO cal_shared (org, slug, name, added) VALUES (?, ?, ?, ?)',
                      (org, slug, name, int(now or time.time()))).lastrowid


def shared(db, org=None):
    q = 'SELECT id, org, slug, name FROM cal_shared' + (' WHERE org = ?' if org else '') + ' ORDER BY org, name'
    out = []
    for cid, o, slug, name in db.execute(q, (org,) if org else ()):
        grants = [{'kind': k, 'who': w, 'access': a} for k, w, a in
                  db.execute('SELECT kind, who, access FROM cal_grants WHERE calendar = ? ORDER BY kind, who', (cid,))]
        out.append({'id': cid, 'org': o, 'slug': slug, 'name': name, 'owner': '%s@%s' % (SHARED_OWNER, o),
                    'path': calendar_path('%s@%s' % (SHARED_OWNER, o), slug), 'grants': grants})
    return out


def grant(db, cid, kind, who, access):
    row = db.execute('SELECT org FROM cal_shared WHERE id = ?', (cid,)).fetchone()
    if not row:
        raise Refused('there is no shared calendar %s' % cid)
    if kind not in ('person', 'group') or access not in ('read', 'edit'):
        raise Refused('give person or group, then read or edit')
    who = (who or '').strip()
    if kind == 'person':
        who = who.lower()
        if not MAILBOX.fullmatch(who) or who.split('@')[1] != row[0]:
            raise Refused('a person of %s is given by their address' % row[0])
    elif not who or len(who) > 120:
        raise Refused('give the group by its name')
    db.execute('INSERT OR REPLACE INTO cal_grants (calendar, kind, who, access) VALUES (?, ?, ?, ?)', (cid, kind, who, access))


def revoke(db, cid, kind, who):
    if not db.execute('DELETE FROM cal_grants WHERE calendar = ? AND kind = ? AND who = ?',
                      (cid, kind, who.lower() if kind == 'person' else who)).rowcount:
        raise Refused('there was no such grant')


def remove_shared(db, cid):
    if not db.execute('DELETE FROM cal_shared WHERE id = ?', (cid,)).rowcount:
        raise Refused('there is no shared calendar %s' % cid)
    db.execute('DELETE FROM cal_grants WHERE calendar = ?', (cid,))


def test():
    import sqlite3
    import vobject
    db = ready(sqlite3.connect(':memory:'))
    for bad in (('nope', 'x'), ('calendars@example.com', 'x'), ('a@example.com', ''), ('a@example.com', 'x', 'car')):
        try:
            add_resource(db, *bad)
            raise AssertionError('accepted %r' % (bad,))
        except Refused:
            pass
    add_resource(db, 'Boardroom@Example.com', 'Boardroom', 'room', 12, now=1)
    add_resource(db, 'projector@example.com', 'Projector', 'equipment', now=1)
    set_resource(db, 'boardroom@example.com', 'longest_hours', '4')
    r = resource(db, 'boardroom@example.com')
    assert r['capacity'] == 12 and r['longest_hours'] == 4 and r['org'] == 'example.com'
    U = datetime.timezone.utc
    now = datetime.datetime(2027, 1, 4, 8, tzinfo=U)
    at = lambda d, h, m=0: datetime.datetime(2027, 1, d, h, m, tzinfo=U)
    busy_ = [(at(5, 10), at(5, 11))]
    assert decide(r, 'ana@example.com', [(at(5, 9), at(5, 10))], busy_, now) == ('accepted', '')
    assert decide(r, 'ana@example.com', [(at(5, 10, 30), at(5, 12))], busy_, now)[0] == 'declined'
    assert 'people of example.com' in decide(r, 'x@other.org', [(at(5, 9), at(5, 10))], [], now)[1]
    assert 'at most 4 hours' in decide(r, 'ana@example.com', [(at(5, 9), at(5, 14))], [], now)[1]
    assert 'days ahead' in decide(r, 'ana@example.com', [(at(5, 9) + datetime.timedelta(days=400), at(5, 10) + datetime.timedelta(days=400))], [], now)[1]
    assert decide(r, 'ana@example.com', [(at(1, 9), at(1, 10))], [], now)[1] == 'That time is over.'
    set_resource(db, 'boardroom@example.com', 'state', 'paused')
    assert decide(resource(db, 'boardroom@example.com'), 'ana@example.com', [(at(5, 9), at(5, 10))], [], now)[0] == 'declined'
    set_resource(db, 'boardroom@example.com', 'state', 'active')
    # a weekly meeting: its repeats are checked
    cal = vobject.readOne('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:w1@x\r\nDTSTART:20270105T100000Z\r\n'
                          'DTEND:20270105T103000Z\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nORGANIZER:mailto:ana@example.com\r\n'
                          'ATTENDEE;RSVP=TRUE:mailto:boardroom@example.com\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n')
    spans = occurrences(cal.vevent, at(31, 0))
    assert len(spans) == 3 and spans[2][0] == at(19, 10), spans
    assert decide(r, 'ana@example.com', spans, [(at(12, 10, 15), at(12, 10, 45))], now)[0] == 'declined'
    reply = reply_ics(cal, cal.vevent, 'boardroom@example.com', 'Boardroom', 'accepted')
    assert 'METHOD:REPLY' in reply and 'PARTSTAT=ACCEPTED' in reply and 'UID:w1@x' in reply, reply
    kept = booked_ics(cal, 'boardroom@example.com', 'Boardroom')
    assert 'METHOD' not in kept and 'PARTSTAT=ACCEPTED' in kept and 'RSVP' not in kept
    # shared calendars and rights
    cid = add_shared(db, 'example.com', 'On call')
    assert add_shared(db, 'example.com', 'On call') != cid and shared(db, 'example.com')[1]['slug'] == 'on-call-2'
    grant(db, cid, 'group', 'Support', 'read')
    grant(db, cid, 'person', 'Bo@Example.com', 'edit')
    try:
        grant(db, cid, 'person', 'x@other.org', 'read')
        raise AssertionError('a person of another organization')
    except Refused:
        pass
    text = rights_text(db, {'example.com': ['ana@example.com', 'bo@example.com']},
                       {('example.com', 'Support'): ['ana@example.com', 'bo@example.com']})
    import configparser
    rc = configparser.ConfigParser()
    rc.read_string(text)

    def perm(user, path):
        for s in rc.sections():
            m = re.fullmatch(rc.get(s, 'user').format(), user)
            if m and re.fullmatch(rc.get(s, 'collection').format(*(re.escape(x) for x in m.groups()), user=re.escape(user)), path):
                return rc.get(s, 'permissions')
        return ''
    assert perm('ana@example.com', 'ana@example.com/calendar') == 'rw'
    assert perm('ana@example.com', 'calendars@example.com/directory') == 'r'          # the address book: read
    assert perm('ana@example.com', 'calendars@example.com/directory/x.vcf') == 'r'
    assert perm('x@other.org', 'calendars@example.com/directory') == ''
    assert perm('calendars@example.com', 'calendars@example.com/directory') == 'RrWw'  # its keeper fills it
    assert perm('ana@example.com', 'calendars@example.com/on-call') == 'r'
    assert perm('bo@example.com', 'calendars@example.com/on-call') == 'rw'      # edit wins over the group's read
    assert perm('ana@example.com', 'boardroom@example.com/calendar') == 'r'
    assert perm('ana@example.com', 'bo@example.com/calendar') == 'i'
    assert perm('x@other.org', 'bo@example.com/calendar') == ''
    assert perm('x@other.org', 'boardroom@example.com/calendar') == ''
    assert perm('boardroom@example.com', 'boardroom@example.com/calendar') == 'rw'.replace('rw', 'RrWw')
    assert perm('ana@example.com', 'calendars@example.com/on-call-2') == 'i'     # no grant there: free/busy only
    revoke(db, cid, 'person', 'bo@example.com')
    m = shared_map(db, {'example.com': ['ana@example.com', 'bo@example.com']}, {('example.com', 'Support'): ['ana@example.com']})
    assert m['ana@example.com'] == ['/boardroom@example.com/calendar/', '/calendars@example.com/directory/',
                                    '/calendars@example.com/on-call/', '/projector@example.com/calendar/'], m
    assert '/calendars@example.com/on-call/' not in m['bo@example.com']           # (bo's grant was revoked)
    remove_shared(db, cid)
    remove_resource(db, 'projector@example.com')
    assert [x['address'] for x in resources(db)] == ['boardroom@example.com']
    return 'hcp_calendars: all checks passed'


if __name__ == '__main__':
    print(test())
