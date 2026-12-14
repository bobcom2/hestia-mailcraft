"""The mailbox authenticator, on the proxy's side (Hestia's kit: hcp_mfa).

A sign-in with the right password may still owe a code: from a new address (unless the browser
is a trusted device of the mailbox), a new country, a VPN. Whether it does, and every change to
what protects a mailbox, is decided by a helper that runs as root (v-ask-mailbox-security,
behind hestia-mfa.socket); this proxy only asks it, and keeps in mind for a few minutes who was
let by. A server without the helper lets everybody by, as before.

  needs(mailbox, ip, agent)   whether this sign-in still owes a code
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

_passed = {}        # (mailbox, ip) -> until (monotonic)
_asked = {}

# what a sign-in that still owes a code may ask
OPEN = ('gate', 'prove', 'send_code')
OPS = OPEN + ('status', 'begin', 'confirm', 'remove', 'unlock', 'set_email', 'confirm_email', 'set_phone',
              'set_questions', 'trust_delete', 'reset_cancel', 'not_me')
FIELDS = ('code', 'method', 'trust', 'remember', 'purpose', 'email', 'phone', 'items', 'id')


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
    for held in (_passed, _asked):
        for key in [k for k in held if k[0] == mailbox]:
            held.pop(key, None)


async def needs(mailbox, ip, agent='', source='mailcraft'):
    """Whether a sign-in to MAILBOX from IP, its password right, still owes a code."""
    key, now = (mailbox, ip), time.monotonic()
    if _passed.get(key, 0) > now:
        return False
    if _asked.get(key, 0) > now:
        return True
    out = await ask({'op': 'gate', 'mailbox': mailbox, 'ip': ip, 'agent': agent, 'source': source})
    if not out or not out.get('ok') or not isinstance(out.get('data'), dict):
        # no helper on this server, or it failed: nobody is locked out by that
        _room(_passed)
        _passed[key] = now + DOWN_FOR
        return False
    if out['data'].get('ASK') == 'yes':
        _room(_asked)
        _asked[key] = now + ASK_FOR
        return True
    mark(mailbox, ip)
    return False


def owed():
    """The answer to a sign-in that owes a code (the sign-in page then asks /security)."""
    return JSONResponse({'mfa': 'required'}, status_code=403, headers={'Cache-Control': 'no-store'})


async def endpoint(request):
    """/security (POST {"op": ...}): the sign-in page's questions (gate, prove, send_code) and
    the Security page's. For one's own mailbox only; never for a shared one, a personal account
    or an administrator's look into a mailbox."""
    from user import auth_log, tokens
    if not request.user.is_authenticated:
        return Response('Authentication required', 401, headers={'WWW-Authenticate': 'Basic realm="JMAP"'})
    if '*' in request.user.username or request.scope.get('shared_by') or request.scope.get('relay_by') \
            or getattr(request.user, 'sso', None):
        return JSONResponse({'error': 'Sign in to your own mailbox'}, status_code=403)
    if int(request.headers.get('content-length') or 0) > 16384:
        return JSONResponse({'error': 'too large'}, status_code=413)
    try:
        body = await request.json()
    except ValueError:
        body = None
    op = body.get('op') if isinstance(body, dict) else None
    if op not in OPS:
        return JSONResponse({'error': 'not understood'}, status_code=400)
    mailbox = request.user.username.lower()
    ip = request.client.host if request.client else '-'
    agent = request.headers.get('User-Agent', '')[:200]
    source = 'roundcube' if request.headers.get('X-Hcp-Source') == 'roundcube' else 'mailcraft'
    opened = op in OPEN and not (op == 'send_code' and body.get('purpose') == 'unlock')
    if not opened and not request.scope.get('by_token') and await needs(mailbox, ip, agent, source):
        return owed()
    question = {'op': op, 'mailbox': mailbox, 'ip': ip, 'agent': agent, 'source': source}
    question.update({k: body[k] for k in FIELDS if k in body})
    out = await ask(question)
    if out is None:
        return JSONResponse({'error': 'Security settings are not available on this server.'}, status_code=503)
    if not out.get('ok'):
        return JSONResponse({'error': str(out.get('error') or 'That could not be done.')}, status_code=422,
                            headers={'Cache-Control': 'no-store'})
    data = out.get('data') if isinstance(out.get('data'), dict) else {}
    if op == 'gate' and data.get('ASK') != 'yes':
        mark(mailbox, ip)
    if op == 'prove':
        if data.get('OK') == 'yes':
            mark(mailbox, ip)
        else:
            # (counted like a wrong password: fail2ban)
            auth_log.warning(f'JMAP code refused: rip={ip} user={mailbox[:200]!r}')
    if op in ('confirm', 'confirm_email'):
        # protection began or changed: what was passed before counts no more, but for this address
        forget(mailbox)
        mark(mailbox, ip)
    if op == 'not_me':
        # every webmail session of the mailbox ends, this one too
        forget(mailbox)
        tokens.revoke_all(mailbox)
    return JSONResponse(data, headers={'Cache-Control': 'no-store'})
