"""The calendar of who is signed in, for the calendar app of a phone or computer (CalDAV).

https://webmail.<domain>/jmap/dav/ (and /.well-known/caldav, which nginx sends here), signed in
with the mailbox's address and password, as for MailCraft: the same sign-in check, the same
log of wrong passwords (fail2ban) and the same limits. What is asked is passed on to Radicale
(calendar_store.py) for that mailbox, with the proxy's own sign-in there.

Only the one calendar MailCraft keeps (/<address>/calendar/) is reachable: no other calendar or
address book is made, and the calendar itself can't be deleted or moved, only the events in it.
"""
import logging as log
import re
from urllib.parse import quote, unquote

from starlette.responses import Response

import calendar_store

PREFIX = '/jmap/dav'
METHODS = ['OPTIONS', 'GET', 'HEAD', 'PUT', 'DELETE', 'PROPFIND', 'PROPPATCH', 'REPORT',
           'MKCALENDAR', 'MKCOL', 'MOVE', 'COPY', 'POST', 'LOCK', 'UNLOCK', 'ACL']
READ = {'OPTIONS', 'GET', 'HEAD', 'PROPFIND', 'REPORT'}
MOST_BODY = 2 << 20
PASS_ON = ('depth', 'content-type', 'if-match', 'if-none-match', 'prefer', 'brief', 'accept')
GIVE_BACK = ('content-type', 'etag', 'dav', 'allow', 'last-modified', 'location')
ITEM = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._@+=~-]{0,199}')


def _refused(text, status=403):
    return Response(text, status, media_type='text/plain', headers={'Cache-Control': 'no-store'})


async def dav(request):
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="Calendar"'})
    username = request.user.username
    if '*' in username or request.scope.get('shared_by') or request.scope.get('relay_by'):
        return _refused('Sign in to your own mailbox')
    address = username.lower()
    method = request.method.upper()
    # The path after /dav, decoded, in its parts
    path = request.scope.get('path') or '/'
    path = path[len('/dav'):] if path.startswith('/dav') else path
    path = unquote(path or '/')
    segments = [s for s in path.split('/') if s]
    if '\\' in path or '\x00' in path or any(s in ('.', '..') for s in segments):
        return _refused('Not understood', 400)
    if not segments:
        # Only the start, where a calendar app looks for who is signed in and where their calendars are
        if method not in READ:
            return _refused('Only the events of the calendar can be changed', 403)
        path = '/'
    else:
        if segments[0].lower() != address:
            return _refused('Not yours', 404 if method in READ else 403)
        parts = segments[1:]
        if not parts:
            where = 'home'
        elif parts == ['calendar']:
            where = 'calendar'
        elif len(parts) == 2 and parts[0] == 'calendar' and ITEM.fullmatch(parts[1]) and not path.endswith('/'):
            where = 'event'
        else:
            return _refused('Only the calendar is kept here', 404 if method in READ else 403)
        allowed = READ | ({'PUT', 'DELETE'} if where == 'event' else set()) | ({'PROPPATCH'} if where == 'calendar' else set())
        if method not in allowed:
            return _refused('Only the events of the calendar can be changed', 403)
        path = '/' + '/'.join(quote(p, safe='@') for p in [address] + parts) + ('' if where == 'event' else '/')
    if int(request.headers.get('content-length') or 0) > MOST_BODY:
        return _refused('Too large', 413)
    body = await request.body()
    if len(body) > MOST_BODY:
        return _refused('Too large', 413)
    if method in READ and not path.endswith('.ics'):
        try:
            await calendar_store.ensure(address)  # (made the first time it is asked for)
        except Exception as e:
            log.warning('dav: the calendar could not be made for %s: %s', address, e)
    headers = {k: v for k, v in request.headers.items() if k.lower() in PASS_ON}
    headers['X-Script-Name'] = PREFIX
    try:
        status, answer, text = await calendar_store.passed_on(method, path, address, body or None, headers)
    except Exception:
        log.exception('dav: the calendar server failed')
        return _refused('The calendar server could not be reached', 502)
    out = {k: v for k, v in answer.items() if k.lower() in GIVE_BACK}
    out['Cache-Control'] = 'no-store'
    return Response(text if method != 'HEAD' else b'', status, headers=out)
