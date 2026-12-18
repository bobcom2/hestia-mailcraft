"""The address book of each organization (Exchange track E1): its people, its groups with an
address and its rooms and equipment, read from the directory, for mail apps to look names up in.

It is kept in two places, both read-only for the people of the organization only:
- Radicale, as the address book calendars@<org>/directory (CardDAV, vCard 4.0): phones,
  Thunderbird, Apple Contacts and eM Client find it beside their own (through the JMAP proxy's
  /jmap/dav, which lists it for the people of that organization);
- /etc/jmap-proxy/addressbook/<org>.json (JSContact cards, RFC 9553), which the JMAP proxy answers
  MailCraft's AddressBook/get and ContactCard/get, query and changes from.
"""
import hashlib
import json
import os
import re

import hcp_calendars as hc

SLUG = 'directory'               # calendars@<org>/directory
TITLE = 'Directory'
PROXY_DIR = '/etc/jmap-proxy/addressbook'
# the mailboxes and whether each is shown in the organization's contact list (v-rebuild-mail-directory)
CONTACT_LIST = '/etc/jmap-proxy/directory'
MAILBOX = hc.MAILBOX

SCHEMA = '''
CREATE TABLE IF NOT EXISTS ab_items (org TEXT NOT NULL, uid TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY (org, uid));
'''


def ready(db):
    db.executescript(SCHEMA)
    return db


def owner(org):
    return '%s@%s' % (hc.SHARED_OWNER, org)


def path(org):
    return '/%s/%s/' % (owner(org), SLUG)


def _uid(email, kind):
    return 'hcp-%s-%s' % (kind[0], hashlib.sha256(email.lower().encode()).hexdigest()[:24])


# --- what is in it --------------------------------------------------------------------------------

def hidden(path=CONTACT_LIST):
    """The mailboxes kept out of the organization's contact list (Add / Edit Mail Account: Show in
    the organization's contact list): out of the address book too."""
    out = set()
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                part = line.rstrip('\r\n').split('\t') + ['', '', '']
                if part[2] == 'no':
                    out.add(part[0].lower())
    except OSError:
        pass
    return out


def cards(people, groups, resources, hide=()):
    """{org: [card]} from the directory's people and groups (hcp_directory.people / groups) and the
    rooms and equipment (hcp_calendars.resources). A card: {uid, kind (person | group | room |
    equipment), name, email, title, department, phone, members ([email]), org}.
    Only active people, and not those in HIDE (kept out of the contact list); groups only when
    they have an address (an alias); nobody's photo."""
    out = {}
    active = {}
    for p in people:
        email = (p.get('EMAIL') or '').lower()
        if p.get('STATE') != 'active' or not MAILBOX.fullmatch(email) or email in hide:
            continue
        org = p['ORGANIZATION']
        active.setdefault(org, set()).add(email)
        out.setdefault(org, []).append({
            'uid': _uid(email, 'person'), 'kind': 'person', 'name': p.get('NAME') or email, 'email': email,
            'title': p.get('TITLE') or '', 'department': p.get('DEPARTMENT') or '', 'phone': p.get('PHONE') or '',
            'members': [], 'org': org})
    for g in groups:
        m = re.fullmatch(r'Alias (\S+@\S+)', g.get('NAME') or '')
        if g.get('KIND') == 'alias' and m and MAILBOX.fullmatch(m.group(1).lower()):
            email = m.group(1).lower()
            org = g['ORGANIZATION']
            out.setdefault(org, []).append({
                'uid': _uid(email, 'group'), 'kind': 'group', 'name': email, 'email': email, 'title': '', 'department': '',
                'phone': '', 'members': sorted(x.lower() for x in g.get('MEMBERS') or [] if x.lower() in active.get(org, ())),
                'org': org})
        elif g.get('EMAIL') and MAILBOX.fullmatch(g['EMAIL'].lower()):
            # (a distribution group, E2: a group with an address of its own)
            email = g['EMAIL'].lower()
            org = g['ORGANIZATION']
            out.setdefault(org, []).append({
                'uid': _uid(email, 'group'), 'kind': 'group', 'name': g['NAME'], 'email': email, 'title': '', 'department': '',
                'phone': '', 'members': sorted(x.lower() for x in g.get('MEMBERS') or [] if x.lower() in active.get(org, ())),
                'org': org})
    for r in resources:
        if r['state'] != 'active':
            continue
        out.setdefault(r['org'], []).append({
            'uid': _uid(r['address'], r['kind']), 'kind': r['kind'], 'name': r['name'] or r['address'], 'email': r['address'],
            'title': '', 'department': '', 'phone': '', 'members': [], 'org': r['org'],
            'capacity': r.get('capacity') or 0})
    for org in out:
        out[org].sort(key=lambda c: (c['name'].lower(), c['email']))
    return out


# --- vCard (CardDAV) -------------------------------------------------------------------------------

def _v(text):
    """A vCard text value, escaped (RFC 6350 3.4)."""
    return (text or '').replace('\\', '\\\\').replace('\n', '\\n').replace('\r', '').replace(',', '\\,').replace(';', '\\;')


def _fold(line):
    """Lines of at most 75 octets, continued with a space (RFC 6350 3.2)."""
    raw = line.encode('utf-8')
    if len(raw) <= 75:
        return line
    parts, cur = [], b''
    for ch in line:
        b = ch.encode('utf-8')
        if len(cur) + len(b) > (75 if not parts else 74):
            parts.append(cur.decode('utf-8'))
            cur = b''
        cur += b
    parts.append(cur.decode('utf-8'))
    return '\r\n '.join(parts)


KIND = {'person': 'individual', 'group': 'group', 'room': 'location', 'equipment': 'device'}


def vcard(c):
    lines = ['BEGIN:VCARD', 'VERSION:4.0', 'PRODID:-//HestiaCP//Directory//EN', 'UID:%s' % c['uid'], 'KIND:%s' % KIND[c['kind']],
             'FN:%s' % _v(c['name'])]
    if c['kind'] == 'person':
        parts = c['name'].split(' ')
        lines.append('N:%s;%s;;;' % (_v(parts[-1] if len(parts) > 1 else c['name']), _v(' '.join(parts[:-1]) if len(parts) > 1 else '')))
    lines.append('EMAIL;TYPE=work:%s' % c['email'])
    if c['title']:
        lines.append('TITLE:%s' % _v(c['title']))
    lines.append('ORG:%s%s' % (_v(c['org']), (';' + _v(c['department'])) if c['department'] else ''))
    if c['phone']:
        lines.append('TEL;VALUE=uri;TYPE=work:tel:%s' % re.sub(r'[^0-9+]', '', c['phone']))
    for m in c['members']:
        lines.append('MEMBER:mailto:%s' % m)
    if c.get('capacity'):
        lines.append('NOTE:%s' % _v('Seats %d' % c['capacity']))
    lines.append('END:VCARD')
    return '\r\n'.join(_fold(x) for x in lines) + '\r\n'


def item_name(uid):
    return hashlib.sha256(uid.encode()).hexdigest()[:32] + '.vcf'


# --- JSContact (JMAP, for MailCraft) ----------------------------------------------------------------

def jscontact(c):
    card = {'@type': 'Card', 'version': '1.0', 'id': c['uid'], 'uid': c['uid'], 'addressBookIds': {SLUG: True},
            'kind': KIND[c['kind']], 'name': {'full': c['name']}, 'emails': {'e1': {'address': c['email'], 'contexts': {'work': True}}},
            'organizations': {'o1': {'name': c['org']}}}
    if c['department']:
        card['organizations']['o1']['units'] = [{'name': c['department']}]
    if c['title']:
        card['titles'] = {'t1': {'name': c['title'], 'kind': 'title'}}
    if c['phone']:
        card['phones'] = {'p1': {'number': c['phone'], 'contexts': {'work': True}}}
    if c['members']:
        card['members'] = {'mailto:' + m: True for m in c['members']}
    return card


def write_proxy(by_org, folder=PROXY_DIR):
    """One file per organization; an organization with no one left loses its file. [changed org]"""
    if not os.path.isdir(os.path.dirname(folder)):
        return []
    os.makedirs(folder, exist_ok=True)
    os.chmod(folder, 0o750)
    try:
        import grp
        os.chown(folder, 0, grp.getgrnam('jmapproxy').gr_gid)
    except (KeyError, PermissionError):
        pass
    changed = []
    for org, cs in sorted(by_org.items()):
        body = json.dumps({'org': org, 'cards': [jscontact(c) for c in cs]}, sort_keys=True, separators=(',', ':'))
        state = hashlib.sha256(body.encode()).hexdigest()[:16]
        text = json.dumps({'org': org, 'state': state, 'cards': [jscontact(c) for c in cs]}, sort_keys=True, indent=0) + '\n'
        if hc._put(os.path.join(folder, org + '.json'), text, 0o640, 'jmapproxy'):
            changed.append(org)
    for name in os.listdir(folder):
        if name.endswith('.json') and name[:-5] not in by_org:
            os.unlink(os.path.join(folder, name))
            changed.append(name[:-5])
    return changed


# --- Radicale ---------------------------------------------------------------------------------------

def ensure_book(org, dav=None):
    dav = dav or hc.dav
    who = owner(org)
    status, _ = dav('PROPFIND', path(org), who, headers={'Depth': '0'})
    if status == 207:
        return False
    dav('PROPFIND', '/%s/' % who, who, headers={'Depth': '0'})      # (makes the principal)
    body = ('<?xml version="1.0" encoding="utf-8"?><D:mkcol xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">'
            '<D:set><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype>'
            '<D:displayname>%s</D:displayname></D:prop></D:set></D:mkcol>' % hc._xml(TITLE)).encode()
    status, text = dav('MKCOL', path(org), who, body, {'Content-Type': 'application/xml'})
    if status not in (201, 405):
        raise RuntimeError('Radicale would not make the address book of %s: %s %s' % (org, status, text[:200]))
    return True


def sync_radicale(db, org, cs, dav=None):
    """The address book of ORG made the same as CS: changed cards put, gone ones deleted.
    {PUT, DELETED, FAILED}."""
    dav = dav or hc.dav
    ensure_book(org, dav)
    who = owner(org)
    had = dict(db.execute('SELECT uid, hash FROM ab_items WHERE org = ?', (org,)).fetchall())
    want = {c['uid']: vcard(c) for c in cs}
    put = deleted = failed = 0
    for uid, text in sorted(want.items()):
        h = hashlib.sha256(text.encode()).hexdigest()[:16]
        if had.get(uid) == h:
            continue
        status, _ = dav('PUT', path(org) + item_name(uid), who, text.encode(), {'Content-Type': 'text/vcard; charset=utf-8'})
        if status in (200, 201, 204):
            db.execute('INSERT OR REPLACE INTO ab_items (org, uid, hash) VALUES (?, ?, ?)', (org, uid, h))
            put += 1
        else:
            failed += 1
    for uid in sorted(set(had) - set(want)):
        status, _ = dav('DELETE', path(org) + item_name(uid), who)
        if status in (200, 204, 404):
            db.execute('DELETE FROM ab_items WHERE org = ? AND uid = ?', (org, uid))
            deleted += 1
        else:
            failed += 1
    db.commit()
    return {'PUT': put, 'DELETED': deleted, 'FAILED': failed}


def rights(people_by_org):
    """Radicale rights for the address books: the people of an organization read its own; nobody
    writes it (the sync signs in as its owner, calendars@<org>, which nobody else can)."""
    out = []
    for org in sorted(people_by_org):
        book = '%s/%s(/[^/]+)?' % (hc._re(owner(org)), SLUG)
        # (first the owner, which makes and fills it: the rule after it would match it too)
        out.append('[address book of %s, kept by]\nuser: %s\ncollection: %s\npermissions: RrWw\n' % (org, hc._re(owner(org)), book))
        out.append('[address book of %s]\nuser: [^@/]+@%s\ncollection: %s\npermissions: r\n' % (org, hc._re(org), book))
    return out


def test():
    import sqlite3
    people = [
        {'EMAIL': 'Ana@example.com', 'NAME': 'Ana Ortiz', 'ORGANIZATION': 'example.com', 'STATE': 'active', 'TITLE': 'Sales, North',
         'DEPARTMENT': 'Sales; East', 'PHONE': '+1 (555) 010-2000'},
        {'EMAIL': 'bo@example.com', 'NAME': '', 'ORGANIZATION': 'example.com', 'STATE': 'active', 'TITLE': '', 'DEPARTMENT': '', 'PHONE': ''},
        {'EMAIL': 'gone@example.com', 'NAME': 'Gone', 'ORGANIZATION': 'example.com', 'STATE': 'removed'},
        {'EMAIL': 'cy@other.org', 'NAME': 'Cy', 'ORGANIZATION': 'other.org', 'STATE': 'active'},
    ]
    groups = [{'NAME': 'Alias sales@example.com', 'ORGANIZATION': 'example.com', 'KIND': 'alias',
               'MEMBERS': ['ana@example.com', 'gone@example.com', 'cy@other.org']},
              {'NAME': 'Everyone at example.com', 'ORGANIZATION': 'example.com', 'KIND': 'everyone', 'MEMBERS': ['ana@example.com']},
              {'NAME': 'Organization admins', 'ORGANIZATION': 'example.com', 'KIND': 'role', 'MEMBERS': []}]
    res = [{'address': 'boardroom@example.com', 'org': 'example.com', 'name': 'Boardroom', 'kind': 'room', 'capacity': 12, 'state': 'active'},
           {'address': 'van@example.com', 'org': 'example.com', 'name': 'Van', 'kind': 'equipment', 'capacity': 0, 'state': 'paused'}]
    assert [c['email'] for c in cards(people, groups, res, {'ana@example.com'})['example.com']] == \
        ['bo@example.com', 'boardroom@example.com', 'sales@example.com']
    assert [c for c in cards(people, groups, res, {'ana@example.com'})['example.com'] if c['kind'] == 'group'][0]['members'] == []
    by = cards(people, groups, res)
    ex = by['example.com']
    assert [c['email'] for c in ex] == ['ana@example.com', 'bo@example.com', 'boardroom@example.com', 'sales@example.com'], ex
    sales = [c for c in ex if c['kind'] == 'group'][0]
    assert sales['members'] == ['ana@example.com']            # removed and outside people left out
    assert [c['email'] for c in by['other.org']] == ['cy@other.org']
    v = vcard(ex[0])
    assert 'FN:Ana Ortiz\r\n' in v and 'N:Ortiz;Ana;;;' in v and 'TITLE:Sales\\, North' in v and 'ORG:example.com;Sales\\; East' in v
    assert 'TEL;VALUE=uri;TYPE=work:tel:+15550102000' in v and v.endswith('END:VCARD\r\n')
    assert 'KIND:group' in vcard(sales) and 'MEMBER:mailto:ana@example.com' in vcard(sales)
    room = [c for c in ex if c['kind'] == 'room'][0]
    assert 'KIND:location' in vcard(room) and 'NOTE:Seats 12' in vcard(room)
    long = vcard(dict(ex[0], title='x' * 200))
    assert all(len(line.encode()) <= 75 for line in long.split('\r\n')) and 'x' * 200 in long.replace('\r\n ', '')
    assert len(vcard(dict(ex[0], name='Zoë ' + 'é' * 60)).split('\r\n')[5].encode()) <= 75
    try:
        import vobject
        parsed = vobject.readOne(v)
        assert parsed.fn.value == 'Ana Ortiz' and parsed.title.value == 'Sales, North'
    except ImportError:
        pass
    j = jscontact(ex[0])
    assert j['kind'] == 'individual' and j['emails']['e1']['address'] == 'ana@example.com' and j['addressBookIds'] == {SLUG: True}
    assert j['organizations']['o1']['units'] == [{'name': 'Sales; East'}] and jscontact(sales)['members'] == {'mailto:ana@example.com': True}

    # Radicale, stood in for
    store, calls = {}, []

    def fake(method, p, who, body=b'', headers=None):
        calls.append((method, p, who))
        if method == 'PROPFIND':
            return (207 if p in store or p == path('example.com') and store.get('made') else 404), b''
        if method == 'MKCOL':
            store['made'] = True
            return 201, b''
        if method == 'PUT':
            store[p] = body
            return 201, b''
        if method == 'DELETE':
            return (204 if store.pop(p, None) is not None else 404), b''
        return 400, b''
    db = ready(sqlite3.connect(':memory:'))
    r1 = sync_radicale(db, 'example.com', ex, fake)
    assert r1 == {'PUT': 4, 'DELETED': 0, 'FAILED': 0} and ('MKCOL', path('example.com'), 'calendars@example.com') in calls
    assert sync_radicale(db, 'example.com', ex, fake) == {'PUT': 0, 'DELETED': 0, 'FAILED': 0}
    ex2 = [c for c in ex if c['kind'] != 'group'] + [dict(ex[0], uid=ex[0]['uid'], title='Head of sales')]
    ex2 = [c for c in ex2 if not (c['uid'] == ex[0]['uid'] and c['title'] != 'Head of sales')]
    r3 = sync_radicale(db, 'example.com', ex2, fake)
    assert r3 == {'PUT': 1, 'DELETED': 1, 'FAILED': 0}, r3
    assert all(w == 'calendars@example.com' for _, _, w in calls)
    rr = rights({'example.com': [], 'other.org': []})
    assert 'user: calendars@example\\.com\n' in rr[0] and 'permissions: RrWw' in rr[0]
    assert 'collection: calendars@example\\.com/directory(/[^/]+)?' in rr[1] and 'permissions: r\n' in rr[1]
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        open(os.path.join(t, 'dir'), 'w').write('ana@example.com\tAna\tno\tyes\nbo@example.com\t\tyes\tno\nodd line\n')
        assert hidden(os.path.join(t, 'dir')) == {'ana@example.com'} and hidden(os.path.join(t, 'none')) == set()
        os.makedirs(os.path.join(t, 'jmap-proxy'))
        f = os.path.join(t, 'jmap-proxy', 'addressbook')
        assert write_proxy(by, f) == ['example.com', 'other.org']
        assert write_proxy(by, f) == []
        data = json.load(open(os.path.join(f, 'example.com.json')))
        assert data['org'] == 'example.com' and len(data['cards']) == 4 and len(data['state']) == 16
        assert write_proxy({'example.com': by['example.com']}, f) == ['other.org']
        assert not os.path.exists(os.path.join(f, 'other.org.json'))
    return 'hcp_addressbook: all checks passed'


if __name__ == '__main__':
    print(test())
