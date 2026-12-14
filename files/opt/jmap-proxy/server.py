import asyncio
import json
import logging as log
import os
import re
from urllib.parse import quote, urlparse

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from jmap.api import api, CAPABILITIES, JSONResponse
from jmap.account.imap.imap_utf7 import imap_utf7_decode
import binascii

from user import BasicAuthBackend, tokens, auth_log
import sso
import mfa
import relay
import pictures
import calendar_store
import dav

BASEURL = os.getenv('BASEURL', 'http://127.0.0.1:8888')


class SharedBy:
    """/shared/<own address>/...: the mailbox the sign-in names is opened by <own address>,
    with their password. The same as signing in as "<mailbox>*<own address>"."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            match = re.match(r'/shared/([^/*:\s]+@[^/*:\s]+)(/.*)$', scope['path'])
            if match:
                scope = dict(scope, path=match.group(2), raw_path=match.group(2).encode(), shared_by=match.group(1))
            # /relay/<own address>/...: a personal account of <own address> (relay.py), the same way
            match = re.match(r'/relay/([^/*:\s]+@[^/*:\s]+)(/.*)$', scope['path'])
            if match:
                scope = dict(scope, path=match.group(2), raw_path=match.group(2).encode(), relay_by=match.group(1))
        await self.app(scope, receive, send)


async def event_stream(request, types, closeafter, ping):
    while True:
        if await request.is_disconnected():
            break
        if ping:
            yield 'event: ping\ndata: {"interval":%d}\n\n' % ping
        await asyncio.sleep(ping or 10)


async def event(request):
    try:
        types = request.query_params['types'].split(',')
    except KeyError:
        types = ['*']
        # return Response('types param required', status_code=400)
    try:
        closeafter = request.query_params['closeafter']
    except KeyError:
        closeafter = ''
        # return Response('closeafter param required', status_code=400)
    try:
        ping = int(request.query_params['ping'])
    except (KeyError, ValueError):
        ping = 5
        # return Response('ping param required', status_code=400)

    return StreamingResponse(
        event_stream(request, types, closeafter, ping),
        200,
        media_type='text/event-stream',
    )

async def upload(request):
    user = request['user']
    try:
        accountId = request.path_params['accountId']
        account = user.accounts[accountId]
    except KeyError:
        return Response('No access to this accountId', 403)
    res = await account.upload(request.stream(), request.headers.get('content-type', 'application/octet-stream'))
    return JSONResponse(res)


async def download(request):
    user = request['user']
    try:
        accountId = request.path_params['accountId']
        account = user.accounts[accountId]
    except KeyError:
        return Response('No access to this accountId', 403)
    blobId = request.path_params['blobId']
    try:
        body = bytes(await account.download(blobId))
    except Exception:
        return Response('Blob not found', 404)
    name = request.path_params['name']
    headers = {
        'content-disposition': 'attachment; name=' + name
    }
    if 'type' in request.query_params:
        headers['content-type'] = request.query_params['type']
    return Response(body, 200, headers=headers)


def public_base(request):
    """Where this proxy is reached, for the URLs a session names: at the host the request came to
    (nginx passes it on), over https, under the path BASEURL has. BASEURL itself for a request
    that names no host that reads as one (a test on the server itself)."""
    host = request.headers.get('host', '').lower()
    if re.fullmatch(r'(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+', host) \
            and not re.fullmatch(r'[0-9.]+', host):
        return 'https://' + host + urlparse(BASEURL).path.rstrip('/')
    return BASEURL


async def well_known_jmap(request):
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    base = public_base(request)
    if request.scope.get('shared_by'):
        base += '/shared/' + quote(request.scope['shared_by'], safe='@')
    if request.scope.get('relay_by'):
        base += '/relay/' + quote(request.scope['relay_by'], safe='@')
    res = {
        # Vacation responses are not backed by anything on this server: don't advertise them
        "capabilities": {name: module.capability
                         for name, module in CAPABILITIES.items()
                         if name != 'urn:ietf:params:jmap:vacationresponse'},
        "username": request.user.username,
        "accounts": {
            account.id: {
                "name": account.name,
                "isPersonal": account.is_personal,
                "isArchiveUser": False,
                "accountCapabilities": account.capabilities,
                "isReadOnly": (account.rights not in (None, 'manage') and not account.sent_folder
                               and 'manage' not in account.folder_rights.values())
            } for account in request.user.accounts.values()
        },
        "primaryAccounts": {
            "urn:ietf:params:jmap:mail": request.user.primary_account_id,
            "urn:ietf:params:jmap:submission": request.user.primary_account_id,
        },
        "state": "0",
        "apiUrl": base + "/api/",
        "downloadUrl": base + "/download/{accountId}/{blobId}/{name}?type={type}",
        "uploadUrl": base + "/upload/{accountId}/",
        "eventSourceUrl": base + "/event/"#?types={types}&closeafter={closeafter}&ping={ping}",
    }
    return JSONResponse(res)


async def shares(request):
    """The mailboxes shared with who signs in, for MailCraft's sign-in page to open them."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    login = request.user.username.rpartition('*')[2].lower()
    return JSONResponse({
        'shared': [{'address': address, 'access': level, 'send': may_send, 'folders': sorted(folders)}
                   for address, (level, may_send, folders) in sorted(request.user.shares.items())],
        # The name mail goes out under, of one's own mailbox and of those one may send as
        'fromNames': from_names_of([login] + [address for address, share in request.user.shares.items() if share[1]]),
    })


SHARE_SOCKET = os.getenv('SHARE_SOCKET', '/run/jmap-share.sock')


async def ask_hestia(ask):
    """One request to the jmap-folder-share helper (it runs Hestia's commands; this proxy can't)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(SHARE_SOCKET), 5)
        writer.write((json.dumps(ask) + '\n').encode())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), 150)
        writer.close()
        return json.loads(line)
    except Exception:
        log.exception('The folder sharing helper did not answer')
        return {'ok': False, 'error': 'folders cannot be shared from here on this server'}


async def folder_shares(request):
    """Who a folder of one's own mailbox is shared with (GET ?mailbox=<its id>), and sharing it
    (POST {"mailbox", "address", "access": "read" | "manage" | "none"}): for MailCraft's Share Folder."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})

    def refused(text, status=400):
        return JSONResponse({'error': text}, status_code=status)

    if '*' in request.user.username or request.scope.get('shared_by') or getattr(request.user, 'sso', None):
        return refused("Only a mailbox's owner shares its folders", 403)
    account = request.user.accounts[request.user.primary_account_id]
    owner = request.user.username.lower()
    body = {}
    if request.method == 'POST':
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return refused('not understood')
    id = body.get('mailbox') if request.method == 'POST' else request.query_params.get('mailbox')
    await account.sync_mailboxes({'id', 'imapname'})
    mailbox = account.mailboxes.get(id) if isinstance(id, str) else None
    if not mailbox or mailbox['deleted']:
        return refused('The server has no such folder yet. Press Send/Receive and try again.', 404)
    if mailbox['role'] == 'inbox':
        return refused("The Inbox isn't shared by itself. The whole mailbox is shared in Hestia.")
    folder = imap_utf7_decode(mailbox['imapname'].encode())

    if request.method == 'POST':
        address, access = str(body.get('address', '')).strip().lower(), body.get('access')
        if '@' not in address:
            address += '@' + owner.split('@')[1]
        if address == owner:
            return refused('That is your own mailbox')
        done = await ask_hestia({'owner': owner, 'action': 'set', 'folder': folder, 'delegate': address, 'access': access})
        if not done.get('ok'):
            return refused(str(done.get('error') or 'it could not be done'))
    listed = await ask_hestia({'owner': owner, 'action': 'list'})
    if not listed.get('ok'):
        return refused(str(listed.get('error') or 'it could not be read'), 502)
    return JSONResponse({
        'folder': folder,
        'shares': [{'address': s['address'], 'access': s['access']} for s in listed.get('shares', []) if s.get('folder') == folder],
    })


async def picture(request):
    """A picture on the web, for MailCraft in the browser to show (GET ?url=<its address>)."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    try:
        body, kind = await pictures.fetch(request.query_params.get('url', ''))
    except pictures.Refused as e:
        return JSONResponse({'error': str(e)}, status_code=422)
    # (Bytes for MailCraft to decode, never a page: the browser is told not to make anything else of them)
    return Response(body, media_type='application/octet-stream', headers={
        'X-Picture-Type': kind, 'X-Content-Type-Options': 'nosniff', 'Content-Disposition': 'attachment',
        'Cache-Control': 'private, max-age=86400', 'Content-Security-Policy': "default-src 'none'; sandbox",
    })


# The mailboxes of every mail domain, written by Hestia's v-rebuild-mail-directory, tabs
# between: an address, the name of whose it is (may be empty), whether it is listed (yes or no),
# whether mail from it goes out under the name (yes or no)
DIRECTORY_FILE = os.getenv('DIRECTORY_FILE', '/etc/jmap-proxy/directory')
_directory = {'as_of': None, 'by_domain': {}, 'from_names': {}}


def directory_of(domain):
    """Who is listed in a mail domain, and a number that changes when the list does."""
    try:
        as_of = os.stat(DIRECTORY_FILE).st_mtime_ns
    except OSError:
        return [], 0
    if _directory['as_of'] != as_of:
        by_domain, from_names = {}, {}
        try:
            with open(DIRECTORY_FILE, encoding='utf-8', errors='replace') as f:
                for line in f:
                    part = line.rstrip('\r\n').split('\t') + ['', '', '']
                    address, name = part[0].lower(), part[1].strip()
                    if address.count('@') != 1:
                        continue
                    if part[2] != 'no':
                        by_domain.setdefault(address.split('@')[1], []).append({'name': name, 'email': address})
                    if part[3] == 'yes' and name:
                        from_names[address] = name
        except OSError:
            return [], 0
        _directory['as_of'], _directory['by_domain'], _directory['from_names'] = as_of, by_domain, from_names
    return _directory['by_domain'].get(domain, []), as_of // 1000000000 % 4000000000


def from_names_of(addresses):
    """The names mail goes out under, of those of `addresses` that have one."""
    directory_of('')
    return {address: _directory['from_names'][address] for address in addresses if address in _directory['from_names']}


async def directory(request):
    """The contact list of the organisation of who is signed in: the mailboxes of their mail domain."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    login = request.user.username.rpartition('*')[2].lower()
    domain = login.rpartition('@')[2]
    people, version = directory_of(domain)
    return JSONResponse({'domain': domain, 'version': version, 'people': people})



async def calendar(request):
    """The calendar of who is signed in, kept on this server (calendar_store.py)."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    if '*' in request.user.username or request.scope.get('shared_by') or request.scope.get('relay_by'):
        return JSONResponse({'error': 'Sign in to your own mailbox'}, status_code=403)
    if int(request.headers.get('content-length') or 0) > calendar_store.MOST_BODY:
        return JSONResponse({'error': 'too large'}, status_code=413)
    try:
        body = await request.json()
        if getattr(request.user, 'sso', None) == 'read' and isinstance(body, dict) and (body.get('put') or body.get('delete')):
            return JSONResponse({'error': 'Opened read-only'}, status_code=403)
        out = await calendar_store.handle(request.user.username.lower(), body)
    except ValueError as e:
        return JSONResponse({'error': str(e) or 'not understood'}, status_code=400)
    except calendar_store.Trouble as e:
        log.warning('calendar: %s', e)
        return JSONResponse({'error': str(e)}, status_code=502)
    except Exception:
        log.exception('calendar: the calendar server failed')
        return JSONResponse({'error': 'the calendar server could not be reached'}, status_code=502)
    return JSONResponse(out, headers={'Cache-Control': 'no-store'})

async def relay_accounts(request):
    """The personal accounts of who is signed in (relay.py): whether they may have any and which
    they have (GET), one added or changed (POST, the account as relay.clean takes it) or removed
    (POST {"remove": its address}). Never a password in an answer."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    if '*' in request.user.username or request.scope.get('shared_by') or request.scope.get('relay_by') \
            or getattr(request.user, 'sso', None):
        return JSONResponse({'error': 'Sign in to your own mailbox'}, status_code=403)
    owner, password = request.user.username.lower(), request.user.secret
    may = relay.allowed(owner)

    def answer(accounts, status=200, error=None):
        out = {'allowed': may, 'accounts': [relay.public(a) for a in accounts] if may else []}
        if error:
            out['error'] = error
        return JSONResponse(out, status_code=status, headers={'Cache-Control': 'no-store'})

    accounts = await asyncio.to_thread(relay.load, owner, password) if may else []
    if request.method != 'POST':
        return answer(accounts)
    if not may:
        return answer([], 403, "Personal accounts are turned off for this mailbox by its administrator")
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return answer(accounts, 400, 'not understood')
    if isinstance(body.get('remove'), str):
        accounts = [a for a in accounts if a['email'] != body['remove'].strip().lower()]
    else:
        try:
            conf = relay.clean(body)
            if conf['email'] not in [a['email'] for a in accounts] and len(accounts) >= relay.MOST_ACCOUNTS:
                raise relay.Refused(f'No more than {relay.MOST_ACCOUNTS} personal accounts')
            relay.count_try(owner)
            await relay.check(conf)
        except relay.Refused as e:
            return answer(accounts, 422, str(e))
        accounts = [a for a in accounts if a['email'] != conf['email']] + [conf]
    await asyncio.to_thread(relay.save, owner, password, accounts)
    return answer(accounts)


async def login(request):
    """A token to use in the password's place from now on (see user.Tokens). For one's own
    mailbox, signed in to with its password or with a token that is still good."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    if '*' in request.user.username or request.scope.get('shared_by') or getattr(request.user, 'sso', None):
        return JSONResponse({'error': 'Sign in to your own mailbox'}, status_code=403)
    # a sign-in with the password: the security event log (hcp_events) reads it, with the
    # visitor's own address (Dovecot only ever sees 127.0.0.1 from here)
    ip = request.client.host if request.client else '-'
    agent = request.headers.get('User-Agent', '')[:200]
    # (the mailbox authenticator: no token while the sign-in still owes a code)
    why = '' if request.scope.get('by_token') else await mfa.needs(request.user.username.lower(), ip, agent)
    if why:
        return mfa.owed(why)
    auth_log.info(f'JMAP login ok: rip={ip} user={request.user.username[:200]!r} ua={agent!r}')
    return JSONResponse({'token': tokens.issue(request.user.username, request.user.secret)},
                        headers={'Cache-Control': 'no-store'})


async def logout(request):
    """Signing out: the token sent with the request is good for nothing any more."""
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    try:
        scheme, credentials = request.headers.get('Authorization', '').split()
        sent = binascii.a2b_base64(credentials).decode('ascii').partition(':')[2]
    except (ValueError, UnicodeDecodeError, binascii.Error):
        sent = ''
    tokens.revoke(request.user.username.rpartition('*')[2], sent)
    sso.sso_tokens.revoke(request.user.username, sent)
    return JSONResponse({'ok': True})


async def sso_open(request):
    """Admin mailbox SSO: a one-time ticket from Hestia (v-add-mail-account-sso) traded for a
    session token for that mailbox (sso.py). The ticket is the sign-in: no Authorization."""
    try:
        body = await request.json()
    except ValueError:
        body = None
    data = sso.redeem(body.get('ticket') if isinstance(body, dict) else None)
    ip = request.client.host if request.client else '-'
    if not data:
        # (counted like a wrong password: fail2ban)
        auth_log.warning(f"JMAP login failed: rip={ip} user='admin SSO ticket'")
        return JSONResponse({'error': 'This link was already used or has expired. Open the mailbox again from the panel.'},
                            status_code=403, headers={'Cache-Control': 'no-store'})
    address, mode, admin = data['address'].lower(), data['mode'], str(data.get('admin') or 'admin')
    token = sso.sso_tokens.issue(address, mode, admin)
    auth_log.info(f'JMAP admin SSO opened: rip={ip} admin={admin!r} mailbox={address!r} mode={mode}')
    return JSONResponse({'email': address, 'token': token, 'mode': mode, 'admin': admin,
                         'idle': sso.SsoTokens.IDLE}, headers={'Cache-Control': 'no-store'})


routes = [
    Route('/shares', shares),
    Route('/login', login, methods=["POST"]),
    Route('/relay', relay_accounts, methods=["GET", "POST"]),
    Route('/logout', logout, methods=["POST"]),
    Route('/sso', sso_open, methods=["POST"]),
    Route('/security', mfa.endpoint, methods=["POST"]),
    Route('/directory', directory),
    Route('/calendar', calendar, methods=["POST"]),
    Route('/dav', dav.dav, methods=dav.METHODS),
    Route('/dav/{rest:path}', dav.dav, methods=dav.METHODS),
    Route('/picture', picture),
    Route('/folder-shares', folder_shares, methods=["GET", "POST"]),
    Route('/api/', api, methods=["POST", "GET"]),
    Route('/event/', event),
    Route('/upload/{accountId}/', upload, methods=["POST"]),
    Route('/download/{accountId}/{blobId}/{name}', download),
    Route('/.well-known/jmap', well_known_jmap),
    Route('/session', well_known_jmap),
]

middleware = [
    Middleware(SharedBy),
    Middleware(CORSMiddleware, allow_origins=[o for o in os.getenv('CORS_ORIGINS', '').split(',') if o], allow_headers=['authorization', 'content-type', 'accept'], allow_methods=['GET', 'POST', 'OPTIONS'], expose_headers=['Retry-After']),
    Middleware(AuthenticationMiddleware, backend=BasicAuthBackend(),
               on_error=lambda conn, exc: Response(str(exc), getattr(exc, 'status', 401),
                                                   headers={'WWW-Authenticate': 'Basic realm="JMAP"'} if getattr(exc, 'status', 401) == 401 else {})),
]

app = Starlette(
    debug=False,
    routes=routes,
    middleware=middleware,
)
