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


async def _listing(address):
    """{name: etag} of the calendar, which is made when it isn't there yet."""
    home = _home(address)
    ask = b'<?xml version="1.0"?><propfind xmlns="DAV:"><prop><getetag/></prop></propfind>'
    for attempt in range(2):
        status, _, body = await _call('PROPFIND', home, address, ask, {'Depth': '1', 'Content-Type': 'application/xml'})
        if status == 404 and attempt == 0:
            status, _, _ = await _call('MKCALENDAR', home, address)
            if status not in (201, 405):
                raise Trouble('the calendar could not be made (%d)' % status)
            continue
        if status != 207:
            raise Trouble('the calendar could not be listed (%d)' % status)
        break
    items = {}
    root = ElementTree.fromstring(body)
    for response in root.findall('{DAV:}response'):
        href = unquote(response.findtext('{DAV:}href') or '')
        name = href.rstrip('/').rpartition('/')[2]
        if not name.endswith('.ics') or not NAME.fullmatch(name[:-4]):
            continue
        etag = response.findtext('.//{DAV:}getetag') or ''
        items[name[:-4]] = etag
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
    await _listing(address)  # (makes the calendar the first time)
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
