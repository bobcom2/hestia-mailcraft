"""The mailbox authenticator, on the proxy's side (Hestia's kit: hcp_mfa).

A sign-in with the right password may still owe a code: from a new address (unless the browser
is a trusted device of the mailbox), a new country, a VPN. Or it is held (hcp_hold): from an
unusual place, with nothing on file to ask the owner with. Whether it does, and every change to
what protects a mailbox, is decided by a helper that runs as root (v-ask-mailbox-security,
behind hestia-mfa.socket); this proxy only asks it, and keeps in mind for a few minutes who was
let by. A server without the helper lets everybody by, as before.

  needs(mailbox, ip, agent)   '' | 'required' (this sign-in still owes a code) | 'held'
  app_needs(mailbox, ip)      whether a calendar or contacts app's sign-in is held
  sweep()                     the sessions the holds ended ("Not me", a new password), ended here
  endpoint                    /security: what the sign-in page and the Security page ask
"""
import asyncio
import json
import logging as log
import os
import time

from starlette.responses import JSONResponse, Response

SOCKET = os.getenv('MFA_SOCKET', '/run/hestia-mfa.sock')
PASS_FOR = 600      # a sign-in let by stays let by this long (seconds)
ASK_FOR = 20        # one that owes a code is not asked about again sooner
DOWN_FOR = 60       # no helper: not tried again sooner
MOST = 5000

SWEEP_EVERY = 60    # how often the helper is asked whose sessions were ended

_passed = {}        # (mailbox, ip) -> until (monotonic)
_asked = {}         # (mailbox, ip) -> (until, 'required' | 'held')
_app = {}           # (mailbox, ip) -> (until, held): calendar and contacts apps
_ended = {}         # mailbox -> when its sessions were ended (time.time())
_swept = [0.0, 0]   # when the helper was last asked (monotonic), and up to when it has answered

# what a sign-in that still owes a code may ask
OPEN = ('gate', 'prove', 'send_code')
OPS = OPEN + ('status', 'begin', 'confirm', 'remove', 'unlock', 'set_email', 'confirm_email', 'set_phone',
              'set_questions', 'trust_delete', 'reset_cancel', 'not_me',
              'holds', 'hold_answer', 'network_delete', 'set_password', 'signins', 'alive',
              'profile', 'set_profile', 'phrase_remember', 'phrase_get', 'phrase_set', 'phrase_forget')
FIELDS = ('code', 'method', 'trust', 'remember', 'purpose', 'email', 'phone', 'items', 'id',
          'answer', 'token', 'days', 'network', 'password', 'kind', 'photo', 'phrase')
SOURCES = ('roundcube', 'tachyon')
PHRASE_COOKIE = 'hcp_ph'
PHRASE_DAYS = 400
KNOWN_COOKIE = 'hcp_kb'   # a browser that signed in before (the helper's hcp_known): past the blocklists
PHRASE_ASKS = 30    # questions for a phrase from one address in a minute, at most
_phrase_asks = {}   # ip -> (minute, count)


async def ask(question):
    """One question to the helper: its answer ({'ok': ..}), or None when there is no helper."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(SOCKET), 5)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write((json.dumps(question) + '\n').encode())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), 30)
        out = json.loads(line)
        return out if isinstance(out, dict) else None
    except Exception:
        log.exception('The authenticator helper did not answer')
        return None
    finally:
        writer.close()


def _room(held):
    if len(held) >= MOST:
        now = time.monotonic()
        for key in [k for k, until in held.items() if until <= now] or list(held)[:MOST // 10]:
            held.pop(key, None)


def passed(mailbox, ip):
    return _passed.get((mailbox, ip), 0) > time.monotonic()


def mark(mailbox, ip):
    _room(_passed)
    _passed[(mailbox, ip)] = time.monotonic() + PASS_FOR
    _asked.pop((mailbox, ip), None)


def forget(mailbox):
    """Nobody is let by for MAILBOX on what was decided before."""
    for held in (_passed, _asked, _app):
        for key in [k for k in held if k[0] == mailbox]:
            held.pop(key, None)


def end(mailbox, when=None):
    """Every session of MAILBOX ends here: its tokens, and what was decided for it before.
    (Roundcube asks "alive" and ends its own.)"""
    from user import tokens
    _room(_ended)
    _ended[mailbox] = max(_ended.get(mailbox, 0), when or time.time())
    forget(mailbox)
    tokens.revoke_all(mailbox)


async def sweep():
    """The sessions the helper says were ended since it was last asked (an administrator's
    "Not me" in the dashboard, a password changed there), ended here. Asked once a minute."""
    now = time.monotonic()
    if now - _swept[0] < SWEEP_EVERY:
        return
    first = _swept[0] == 0.0
    _swept[0] = now
    asked = int(time.time())
    out = await ask({'op': 'ended', 'since': asked - 12 * 3600 if first else _swept[1] - 5})
    if not out or not out.get('ok') or not isinstance(out.get('data'), dict):
        return
    _swept[1] = asked
    done = out['data'].get('ENDED')
    for mailbox, when in (done.items() if isinstance(done, dict) else ()):
        # (the helper counts in whole seconds: an ending in the very second of one known here is
        # another one, e.g. a mailbox held right after its password was changed)
        if isinstance(when, (int, float)) and int(when) >= int(_ended.get(str(mailbox), 0)):
            end(str(mailbox), when)


async def needs(mailbox, ip, agent='', source='mailcraft'):
    """Whether a sign-in to MAILBOX from IP, its password right, may go on: '' (yes),
    'required' (it still owes a code), 'held' (the holds refuse it)."""
    key, now = (mailbox, ip), time.monotonic()
    if _passed.get(key, 0) > now:
        return ''
    asked = _asked.get(key)
    if asked and asked[0] > now:
        return asked[1]
    out = await ask({'op': 'gate', 'mailbox': mailbox, 'ip': ip, 'agent': agent, 'source': source})
    if not out or not out.get('ok') or not isinstance(out.get('data'), dict):
        # no helper on this server, or it failed: nobody is locked out by that
        _room(_passed)
        _passed[key] = now + DOWN_FOR
        return ''
    why = 'held' if out['data'].get('HELD') == 'yes' else 'required' if out['data'].get('ASK') == 'yes' else ''
    if why:
        _room(_asked)
        _asked[key] = (now + ASK_FOR, why)
        return why
    mark(mailbox, ip)
    return ''


async def app_needs(mailbox, ip, source='dav'):
    """Whether a calendar or contacts app's sign-in to MAILBOX from IP, its password right, is
    held (it can't show a page: the holds decide as for a mail app)."""
    key, now = (mailbox, ip), time.monotonic()
    known = _app.get(key)
    if known and known[0] > now:
        return known[1]
    out = await ask({'op': 'app_check', 'mailbox': mailbox, 'ip': ip, 'source': source})
    if not out or not out.get('ok') or not isinstance(out.get('data'), dict):
        _room(_app)
        _app[key] = (now + DOWN_FOR, False)
        return False
    held = out['data'].get('ALLOW') == 'no'
    _room(_app)
    _app[key] = (now + (ASK_FOR if held else PASS_FOR), held)
    return held


def owed(why='required'):
    """The answer to a sign-in that owes a code, or is held (the sign-in page then asks /security)."""
    return JSONResponse({'mfa': why or 'required'}, status_code=403, headers={'Cache-Control': 'no-store'})


async def endpoint(request):
    """/security (POST {"op": ...}): the sign-in page's questions (gate, prove, send_code) and
    the Security page's. For one's own mailbox only; never for a shared one, a personal account
    or an administrator's look into a mailbox."""
    from user import auth_log
    # (a photo for the directory is the one large question: 100 KB as base64)
    size = int(request.headers.get('content-length') or 0)
    if size > 150000:
        return JSONResponse({'error': 'too large'}, status_code=413)
    try:
        body = await request.json()
    except ValueError:
        body = None
    op = body.get('op') if isinstance(body, dict) else None
    if op == 'phrase':
        # the sign-in page, before the password: the security phrase, for a browser that signed in
        # to the mailbox before (its cookie); the same answer for any other browser and any name
        return await phrase(request, body)
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    if '*' in request.user.username or request.scope.get('shared_by') or request.scope.get('relay_by') \
            or getattr(request.user, 'sso', None):
        return JSONResponse({'error': 'Sign in to your own mailbox'}, status_code=403)
    if op not in OPS:
        return JSONResponse({'error': 'not understood'}, status_code=400)
    if size > 16384 and not (op == 'set_profile' and body.get('kind') == 'photo'):
        return JSONResponse({'error': 'too large'}, status_code=413)
    mailbox = request.user.username.lower()
    ip = request.client.host if request.client else '-'
    agent = request.headers.get('User-Agent', '')[:200]
    source = request.headers.get('X-Hcp-Source')
    source = source if source in SOURCES else 'mailcraft'
    opened = op in OPEN and not (op == 'send_code' and body.get('purpose') == 'unlock')
    if op == 'alive':
        # (another webmail on this server, Roundcube, asks whether its session was ended; told
        # whatever this sign-in owes: it is only a time, and only for the right password)
        return JSONResponse({'ENDED': int(_ended.get(mailbox, 0))}, headers={'Cache-Control': 'no-store'})
    if not opened and not request.scope.get('by_token'):
        why = await needs(mailbox, ip, agent, source)
        if why:
            return owed(why)
    if op == 'set_password' and request.scope.get('by_token'):
        # (a session left open on a shared computer changes nobody's password)
        return JSONResponse({'error': 'type your current password to change it'}, status_code=403,
                            headers={'Cache-Control': 'no-store'})
    question = {'op': op, 'mailbox': mailbox, 'ip': ip, 'agent': agent, 'source': source}
    question.update({k: body[k] for k in FIELDS if k in body})
    if op.startswith('phrase_'):
        # (the browser's own cookie, never one sent in the question)
        question['token'] = request.cookies.get(PHRASE_COOKIE, '')[:100]
    if op in ('gate', 'prove', 'phrase_remember'):
        # (another webmail on this server passes its visitor's cookie on, and sets it itself)
        question['known'] = str((request.cookies if source == 'mailcraft' else body).get(
            KNOWN_COOKIE if source == 'mailcraft' else 'known') or '')[:64]
    out = await ask(question)
    if out is None:
        return JSONResponse({'error': 'Security settings are not available on this server.'}, status_code=503)
    if not out.get('ok'):
        return JSONResponse({'error': str(out.get('error') or 'That could not be done.')}, status_code=422,
                            headers={'Cache-Control': 'no-store'})
    data = out.get('data') if isinstance(out.get('data'), dict) else {}
    known = str(data.pop('KNOWN', '') or '') if source == 'mailcraft' else ''
    if op == 'gate' and data.get('ASK') != 'yes' and data.get('HELD') != 'yes':
        mark(mailbox, ip)
    if op == 'prove':
        if data.get('OK') == 'yes':
            mark(mailbox, ip)
        elif data.get('HELD') != 'yes':
            # (counted like a wrong password: fail2ban)
            auth_log.warning(f'JMAP code refused: rip={ip} user={mailbox[:200]!r}')
    if op in ('confirm', 'confirm_email'):
        # protection began or changed: what was passed before counts no more, but for this address
        forget(mailbox)
        mark(mailbox, ip)
    if op == 'not_me' or (op in ('hold_answer', 'set_password') and data.get('ENDED') == 'yes'):
        # every webmail session of the mailbox ends, this one too
        end(mailbox)
    if op == 'phrase_remember':
        r = JSONResponse({'DONE': 'yes'}, headers={'Cache-Control': 'no-store'})
        if data.get('TOKEN'):
            r.set_cookie(PHRASE_COOKIE, str(data['TOKEN']), max_age=PHRASE_DAYS * 86400, path='/',
                         secure=True, httponly=True, samesite='lax')
    else:
        r = JSONResponse(data, headers={'Cache-Control': 'no-store'})
    if known:
        r.set_cookie(KNOWN_COOKIE, known, max_age=PHRASE_DAYS * 86400, path='/', secure=True, httponly=True, samesite='lax')
    return r


async def phrase(request, body):
    unknown = JSONResponse({'STATE': 'new_browser', 'PHRASE': ''}, headers={'Cache-Control': 'no-store'})
    email = str(body.get('email') or '').strip().lower()[:254]
    token = request.cookies.get(PHRASE_COOKIE, '')[:100]
    if not token or '@' not in email or any(c.isspace() for c in email):
        return unknown
    ip = request.client.host if request.client else '-'
    minute = int(time.time() // 60)
    was = _phrase_asks.get(ip)
    count = was[1] + 1 if was and was[0] == minute else 1
    if len(_phrase_asks) > MOST:
        _phrase_asks.clear()
    _phrase_asks[ip] = (minute, count)
    if count > PHRASE_ASKS:
        return JSONResponse({'error': 'too many questions'}, status_code=429, headers={'Cache-Control': 'no-store'})
    out = await ask({'op': 'phrase_show', 'mailbox': email, 'token': token, 'ip': ip})
    data = out.get('data') if out and out.get('ok') and isinstance(out.get('data'), dict) else None
    if not data or data.get('STATE') not in ('shown', 'no_phrase'):
        return unknown
    return JSONResponse({'STATE': data['STATE'], 'PHRASE': str(data.get('PHRASE') or '')},
                        headers={'Cache-Control': 'no-store'})
