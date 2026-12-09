"""The calendar of who is signed in, kept on this server (Radicale, CalDAV) for MailCraft.

POST /jmap/calendar with JSON:

    {"get": [name, ...],                                  # events to read whole
     "put": [{"name": n, "ics": text, "etag": e|null}],   # null: a new one; else only if still e
     "delete": [{"name": n, "etag": e}]}                  # only if still e

answers

    {"items": {name: etag, ...},          # every event the calendar has, after the changes
     "got": {name: ics, ...},
     "put": {name: {"status": s, "etag": e}, ...},
     "deleted": {name: status, ...}}

A name is 64 hex digits (MailCraft names an event by the SHA-256 of its UID). Deletions and
writes come first, then the listing, then the reads. 412 for a write or a deletion: the event was
changed (or made, or deleted) elsewhere meanwhile. Only one's own mailbox, never a shared or
personal (relay) one. The proxy signs in to Radicale for the mailbox (radicale_hestia_auth)."""
import hashlib
import logging as log
import hmac
import re
from urllib.parse import quote, unquote
from xml.etree import ElementTree

import aiohttp

RADICALE = 'http://127.0.0.1:5232'
SECRET_FILE = '/etc/jmap-proxy/radicale-secret'
NAME = re.compile(r'[0-9a-f]{64}')
MOST = 500
MOST_ICS = 1 << 20
MOST_BODY = 24 << 20
_session = None


def _secret():
    with open(SECRET_FILE, 'rb') as f:
        return f.read().strip()


def _auth(address):
    return aiohttp.BasicAuth(address, hmac.new(_secret(), address.encode(), hashlib.sha256).hexdigest())


def _http():
    global _session
    if _session is None or _session.closed:
        _session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30))
    return _session


class Trouble(Exception):
    pass


async def _call(method, path, address, data=None, headers=None):
    async with _http().request(method, RADICALE + path, data=data, headers=headers or {}, auth=_auth(address)) as r:
        body = await r.read()
        return r.status, r.headers.get('ETag', ''), body


def _home(address):
    return '/' + quote(address, safe='@') + '/calendar/'


MAKE = (b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop>'
        b'<D:displayname>Calendar</D:displayname>'
        b'<C:supported-calendar-component-set><C:comp name="VEVENT"/></C:supported-calendar-component-set>'
        b'</D:prop></D:set></C:mkcalendar>')


async def _make(address):
    status, _, _ = await _call('MKCALENDAR', _home(address), address, MAKE, {'Content-Type': 'application/xml'})
    if status not in (201, 405, 409):
        raise Trouble('the calendar could not be made (%d)' % status)


async def ensure(address):
    """The calendar is there (made the first time)."""
    status, _, _ = await _call('PROPFIND', _home(address), address, b'', {'Depth': '0'})
    if status == 404:
        await _make(address)


async def passed_on(method, path, address, data, headers):
    """A calendar app's request (dav.py), as Radicale answers it: status, headers, body."""
    async with _http().request(method, RADICALE + path, data=data, headers=headers, auth=_auth(address),
                               allow_redirects=False) as r:
        body = await r.read()
        return r.status, dict(r.headers), body


def _uid(ics):
    """The UID of the first event of an iCalendar text."""
    unfolded = re.sub(r'\r?\n[ \t]', '', ics)
    inside = False
    for line in unfolded.splitlines():
        upper = line.strip().upper()
        if upper == 'BEGIN:VEVENT':
            inside = True
        elif upper == 'END:VEVENT':
            return None
        elif inside and upper.split(';', 1)[0].split(':', 1)[0] == 'UID' and ':' in line:
            return line.split(':', 1)[1].strip() or None
    return None


async def _adopt(address, others, items):
    """Events a calendar app made (named its own way) get the name MailCraft gives them: the
    SHA-256 of their UID. The app sees its event move, and finds it at its new name."""
    home = _home(address)
    for name in others[:50]:
        status, _, text = await _call('GET', home + quote(name, safe='@'), address)
        if status != 200 or len(text) > MOST_ICS:
            continue
        uid = _uid(text.decode('utf-8', 'replace'))
        if not uid:
            continue
        target = hashlib.sha256(uid.encode()).hexdigest()
        if target in items:
            continue
        status, _, _ = await _call('MOVE', home + quote(name, safe='@'), address,
                                   headers={'Destination': RADICALE + home + target + '.ics', 'Overwrite': 'F'})
        if status in (201, 204):
            items[target] = ''
        else:
            log.warning('calendar: an event of %s could not be renamed (%d)', address, status)


async def _listing(address, adopt=False):
    """{name: etag} of the calendar, which is made when it isn't there yet."""
    home = _home(address)
    ask = b'<?xml version="1.0"?><propfind xmlns="DAV:"><prop><getetag/></prop></propfind>'
    for attempt in range(2):
        status, _, body = await _call('PROPFIND', home, address, ask, {'Depth': '1', 'Content-Type': 'application/xml'})
        if status == 404 and attempt == 0:
            await _make(address)
            continue
        if status != 207:
            raise Trouble('the calendar could not be listed (%d)' % status)
        break
    items, others = {}, []
    root = ElementTree.fromstring(body)
    for response in root.findall('{DAV:}response'):
        href = unquote(response.findtext('{DAV:}href') or '')
        if href.endswith('/'):
            continue
        name = href.rpartition('/')[2]
        if name.endswith('.ics') and NAME.fullmatch(name[:-4]):
            items[name[:-4]] = response.findtext('.//{DAV:}getetag') or ''
        elif name:
            others.append(name)
    if adopt and others:
        await _adopt(address, others, items)
        return await _listing(address)
    return items


async def handle(address, body):
    if not isinstance(body, dict):
        raise ValueError('not understood')
    gets = body.get('get') or []
    puts = body.get('put') or []
    deletes = body.get('delete') or []
    if not (isinstance(gets, list) and isinstance(puts, list) and isinstance(deletes, list)):
        raise ValueError('not understood')
    if len(gets) > MOST or len(puts) > MOST or len(deletes) > MOST:
        raise ValueError('too many at once')
    home = _home(address)
    out = {'put': {}, 'deleted': {}, 'got': {}}
    await _listing(address, adopt=True)  # (makes the calendar the first time; names what calendar apps made)
    for one in deletes:
        name, etag = (one or {}).get('name'), (one or {}).get('etag')
        if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(etag, str) or not etag:
            raise ValueError('not understood')
        status, _, _ = await _call('DELETE', home + name + '.ics', address, headers={'If-Match': etag})
        out['deleted'][name] = 200 if status in (200, 204) else status
    for one in puts:
        name, etag, ics = (one or {}).get('name'), (one or {}).get('etag'), (one or {}).get('ics')
        if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(ics, str) \
                or len(ics) > MOST_ICS or 'BEGIN:VCALENDAR' not in ics[:200] or (etag is not None and not isinstance(etag, str)):
            raise ValueError('not understood')
        condition = {'If-Match': etag} if etag else {'If-None-Match': '*'}
        status, new_etag, _ = await _call('PUT', home + name + '.ics', address, ics.encode(),
                                          {'Content-Type': 'text/calendar; charset=utf-8', **condition})
        out['put'][name] = {'status': 200 if status in (200, 201, 204) else status, 'etag': new_etag}
    out['items'] = await _listing(address)
    for name in gets:
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError('not understood')
        if name not in out['items']:
            continue
        status, etag, text = await _call('GET', home + name + '.ics', address)
        if status == 200 and len(text) <= MOST_ICS:
            out['got'][name] = text.decode('utf-8', 'replace')
            if etag:
                out['items'][name] = etag
    return out
