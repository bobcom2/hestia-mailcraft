#!/usr/bin/python3
"""Connectors out: the server's security events sent on to where the owner reads them, besides
email. A webhook (signed JSON, one request an event), chat (Slack, Microsoft Teams, Discord,
Telegram), phone push (ntfy, Pushover) and a log collector (syslog over TLS, TCP or UDP, as JSON
or CEF).

Each connector says how much it gets: only what is urgent, every alert, or every event. It gets
the events that happen after it was made, in order; one that cannot be delivered is tried again
with growing pauses for three days, then skipped. Addresses and keys are kept for root only
(conf/connect-N.token) and never shown again. Nothing is sent until a connector is made."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import hcp_security as sec

Fail = sec.Fail
STATE = '/var/lib/hestia-connect'
DB = os.path.join(STATE, 'connect.db')
CONF = os.path.join(sec.HESTIA, 'conf')
MOST = 30                 # connectors
RUN_MOST = 200            # events a connector gets in one look
GIVE_UP = 3 * 86400       # an event older than this is no longer tried
DIGEST = 5                # more than this many at once go to chat and phones as one message
KINDS = {'webhook': 'Webhook', 'slack': 'Slack', 'teams': 'Microsoft Teams', 'discord': 'Discord', 'telegram': 'Telegram',
         'ntfy': 'ntfy', 'pushover': 'Pushover', 'syslog': 'Log collector (syslog)'}
CHAT = ('slack', 'teams', 'discord', 'telegram', 'ntfy', 'pushover')
WHATS = {'urgent': 'Only what is urgent', 'alerts': 'Every alert', 'all': 'Every event'}
# (sandbox-mail and sandbox-web only say that a watch was switched: what a watch finds is sandbox-danger)
URGENT = ('av-threat', 'sandbox-danger', 'vulnerability', 'triage-urgent', 'reported-urgent', 'cloud-urgent')
ALERTS = URGENT + ('hold', 'response', 'lookalike', 'outside', 'website-check', 'vulnerability-attack', 'av-exclusion', 'reported-alert', 'cloud-finding', 'container-new', 'container-gone', 'engine-new')
WORDS = {'signin': 'Unusual sign-in', 'signin_failed': 'Failed sign-in', 'hold': 'Sign-in guard', 'response': 'Automatic response', 'lookalike': 'Look-alike domain',
         'av-threat': 'Antivirus find', 'sandbox-danger': 'Dangerous file', 'sandbox-mail': 'Sandbox: mail watch', 'sandbox-web': 'Sandbox: website watch', 'sandbox-sent': 'File sent to VirusTotal',
         'av-exclusion': 'Antivirus told to skip something', 'av-handled': 'Antivirus find dealt with',
         'vulnerability': 'Vulnerability', 'triage-urgent': 'AI triage: act today', 'device': 'Device', 'action': 'Change on the server', 'mailbox_open': 'Mailbox opened by staff',
         'mfa': 'Second step', 'restore': 'Restore test', 'verify': 'Verification', 'directory': 'Directory', 'read': 'Events read', 'triage': 'AI triage', 'connector': 'Connector', 'test': 'Test', 'outside': 'Seen from outside', 'website-check': 'Weak spot on a website',
         'vulnerability-attack': 'Attack on a known hole', 'reported': 'Reported by another system', 'reported-alert': 'Alert from another system',
         'reported-urgent': 'Urgent alert from another system', 'cloud-urgent': 'Cloud or container: serious finding',
         'cloud-finding': 'Cloud or container finding', 'container-new': 'New container', 'container-gone': 'Container gone', 'container-state': 'Container started or stopped',
         'engine-new': 'New container engine'}
# what each kind needs: (field, what it is, pattern)
FIELDS = {
    'webhook': (('url', 'address', r'https?://\S{4,1900}'),),
    'slack': (('url', 'webhook address', r'https://hooks\.slack(-gov)?\.com/\S{10,400}'),),
    'teams': (('url', 'workflow address', r'https://\S{10,1900}'),),
    'discord': (('url', 'webhook address', r'https://(ptb\.|canary\.)?discord(app)?\.com/api/webhooks/\S{10,400}'),),
    'telegram': (('token', 'bot token', r'\d{5,15}:[A-Za-z0-9_-]{30,60}'), ('chat', 'chat id', r'-?\d{3,20}|@[A-Za-z0-9_]{4,40}')),
    'ntfy': (('url', 'topic address', r'https?://\S{4,400}'), ('token', 'access token (optional)', r'|tk_[A-Za-z0-9]{10,80}')),
    'pushover': (('token', 'application token', r'[A-Za-z0-9]{30}'), ('user', 'user key', r'[A-Za-z0-9]{30}')),
    'syslog': (('host', 'host', r'[A-Za-z0-9.:-]{1,253}'), ('port', 'port', r'\d{1,5}'), ('proto', 'tls, tcp or udp', r'tls|tcp|udp'), ('form', 'json or cef', r'json|cef')),
}


def connect():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    new = not os.path.exists(DB)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS connectors (
            id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, what TEXT NOT NULL, hint TEXT DEFAULT '', active INTEGER DEFAULT 1,
            made INTEGER NOT NULL, by TEXT DEFAULT '', mark INTEGER DEFAULT 0, sent INTEGER DEFAULT 0, skipped INTEGER DEFAULT 0,
            last_at INTEGER DEFAULT 0, last_ok INTEGER DEFAULT 0, last_error TEXT DEFAULT '', fails INTEGER DEFAULT 0, next_try INTEGER DEFAULT 0);
    ''')
    return db


def _text(v, most=300):
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', str(v if v is not None else ''))[:most].strip()


def _secret_path(cid):
    return os.path.join(CONF, 'connect-%d.token' % cid)


def _secret(cid):
    try:
        with open(_secret_path(cid), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _event(detail, actor=''):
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


def _server():
    return socket.gethostname()


# ------------------------------------------------------------------ sending

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _inside(host):
    try:
        ip = ipaddress.ip_address(socket.getaddrinfo(host, None)[0][4][0])
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except (OSError, ValueError):
        return False


def _post(url, body, headers, timeout=12):
    """One request, redirects not followed; raises Fail with what the other side said."""
    u = urllib.parse.urlsplit(url)
    if u.scheme == 'http' and not _inside(u.hostname or ''):
        raise Fail(sec.E_INVALID, 'an address on the internet must start with https://')
    req = urllib.request.Request(url, data=body, headers=dict({'User-Agent': 'BezearOps-connector/1'}, **headers), method='POST')
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            r.read(2000)
            return r.status
    except urllib.error.HTTPError as e:
        said = ''
        try:
            said = _text(e.read(300).decode('utf-8', 'replace'), 120)
        except Exception:
            pass
        raise Fail(sec.E_CONNECT, 'it answered %d%s' % (e.code, ': ' + said if said else ''))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Fail(sec.E_CONNECT, 'it could not be reached: %s' % _text(getattr(e, 'reason', e), 120))


def _line(e):
    """An event as one readable line."""
    who = e['mailbox'] or e['account']
    parts = [e['detail'] or WORDS.get(e['kind'], e['kind'])]
    if who and who not in parts[0]:
        parts.append(who)
    if e['ip'] and e['ip'] not in parts[0]:
        parts.append('from %s%s' % (e['ip'], ' (%s)' % e['country'] if e['country'] else ''))
    return '%s: %s' % (WORDS.get(e['kind'], e['kind']), ', '.join(parts))


def _plain(e):
    return {'id': e['id'], 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(e['ts'])), 'kind': e['kind'], 'what': WORDS.get(e['kind'], e['kind']), 'source': e['source'],
            'account': e['account'], 'mailbox': e['mailbox'], 'actor': e['actor'], 'address': e['ip'], 'country': e['country'], 'detail': e['detail'],
            'urgent': e['kind'] in URGENT, 'server': _server()}


def _chat(kind, s, title, text, urgent):
    if kind == 'slack':
        _post(s['url'], json.dumps({'text': '*%s*\n%s' % (title, text)}).encode(), {'Content-Type': 'application/json'})
    elif kind == 'discord':
        _post(s['url'], json.dumps({'content': ('**%s**\n%s' % (title, text))[:1900], 'allowed_mentions': {'parse': []}}).encode(), {'Content-Type': 'application/json'})
    elif kind == 'teams':
        card = {'type': 'AdaptiveCard', '$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'version': '1.4',
                'body': [{'type': 'TextBlock', 'text': title, 'weight': 'Bolder', 'wrap': True, 'color': 'Attention' if urgent else 'Default'},
                         {'type': 'TextBlock', 'text': text.replace('\n', '\n\n'), 'wrap': True}]}
        _post(s['url'], json.dumps({'type': 'message', 'attachments': [{'contentType': 'application/vnd.microsoft.card.adaptive', 'contentUrl': None, 'content': card}]}).encode(),
              {'Content-Type': 'application/json'})
    elif kind == 'telegram':
        _post('https://api.telegram.org/bot%s/sendMessage' % s['token'], json.dumps({'chat_id': s['chat'], 'text': ('%s\n%s' % (title, text))[:4000], 'disable_web_page_preview': True}).encode(),
              {'Content-Type': 'application/json'})
    elif kind == 'ntfy':
        h = {'Title': title.encode('ascii', 'replace').decode(), 'Priority': 'high' if urgent else 'default', 'Tags': 'rotating_light' if urgent else 'shield'}
        if s.get('token'):
            h['Authorization'] = 'Bearer ' + s['token']
        _post(s['url'], text[:3800].encode(), h)
    elif kind == 'pushover':
        _post('https://api.pushover.net/1/messages.json', urllib.parse.urlencode({'token': s['token'], 'user': s['user'], 'title': title[:240], 'message': text[:1000],
                                                                              'priority': 1 if urgent else 0}).encode(), {'Content-Type': 'application/x-www-form-urlencoded'})


def _cef(v):
    return str(v).replace('\\', '\\\\').replace('=', '\\=').replace('\n', ' ')


def _syslog_lines(events, form):
    host = _server()
    for e in events:
        if form == 'cef':
            ext = ' '.join('%s=%s' % (k, _cef(v)) for k, v in (('rt', e['ts'] * 1000), ('src', e['ip']), ('suser', e['mailbox'] or e['account']), ('duser', e['actor']),
                                                           ('cs1Label', 'source'), ('cs1', e['source']), ('msg', e['detail'])) if v not in ('', None))
            msg = 'CEF:0|BezearOps|HestiaCP kit|1|%s|%s|%d|%s' % (e['kind'].replace('|', '/'), WORDS.get(e['kind'], e['kind']).replace('|', '/'), 8 if e['kind'] in URGENT else 5 if e['kind'] in ALERTS else 2, ext)
        else:
            msg = json.dumps(_plain(e), ensure_ascii=False)
        pri = 8 * 13 + (2 if e['kind'] in URGENT else 4 if e['kind'] in ALERTS else 6)  # log audit; critical, warning or informational
        yield ('<%d>1 %s %s bezearops - %s - %s' % (pri, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(e['ts'])), host, re.sub(r'[^A-Za-z0-9_-]', '-', e['kind'])[:32], msg)).encode('utf-8')


def _syslog(s, events):
    lines = list(_syslog_lines(events, s.get('form', 'json')))
    host, port, proto = s['host'], int(s['port']), s.get('proto', 'tls')
    try:
        if proto == 'udp':
            fam = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
            with socket.socket(fam[0], socket.SOCK_DGRAM) as sk:
                for ln in lines:
                    sk.sendto(ln[:60000], fam[4])
            return
        with socket.create_connection((host, port), timeout=12) as raw:
            sk = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if proto == 'tls' else raw
            try:
                for ln in lines:
                    # RFC 5425 counts the octets over TLS; plain TCP collectors read lines
                    sk.sendall(b'%d %s' % (len(ln), ln) if proto == 'tls' else ln.replace(b'\n', b' ') + b'\n')
            finally:
                if sk is not raw:
                    sk.close()
    except (OSError, ssl.SSLError) as e:
        raise Fail(sec.E_CONNECT, 'the collector could not be reached: %s' % _text(e, 120))


def _deliver(kind, s, events):
    """EVENTS (oldest first) to one connector; returns how many were delivered before it failed, and the failure."""
    if kind == 'syslog':
        _syslog(s, events)
        return len(events)
    if kind == 'webhook':
        done = 0
        for e in events:
            body = json.dumps(_plain(e), ensure_ascii=False).encode('utf-8')
            stamp = str(int(time.time()))
            sig = hmac.new(s['secret'].encode(), stamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
            try:
                _post(s['url'], body, {'Content-Type': 'application/json', 'X-BezearOps-Event': e['kind'], 'X-BezearOps-Time': stamp, 'X-BezearOps-Signature': 'sha256=' + sig})
            except Fail as err:
                if not done:
                    raise
                return done, str(err)
            done += 1
        return done
    urgent = any(e['kind'] in URGENT for e in events)
    if len(events) > DIGEST:
        first = sorted(events, key=lambda e: e['kind'] not in URGENT)[:DIGEST]
        _chat(kind, s, '%s: %d security events' % (_server(), len(events)), '\n'.join(_line(e) for e in first) + '\nand %d more, in the dashboard.' % (len(events) - DIGEST), urgent)
        return len(events)
    done = 0
    for e in events:
        try:
            _chat(kind, s, '%s: %s' % (_server(), WORDS.get(e['kind'], e['kind'])), _line(e)[len(WORDS.get(e['kind'], e['kind'])) + 2:] or _line(e), e['kind'] in URGENT)
        except Fail as err:
            if not done:
                raise
            return done, str(err)
        done += 1
    return done


def _wanted(what, kind, flags):
    if what == 'all':
        return True
    if kind in (URGENT if what == 'urgent' else ALERTS):
        return True
    return what == 'alerts' and kind == 'signin' and flags not in (None, '', '{}', 'null')


def _events_after(mark, limit):
    import hcp_events as ev
    if not os.path.exists(ev.DB):
        return []
    db = ev.connect()
    try:
        rows = db.execute('SELECT id, ts, source, kind, account, mailbox, actor, ip, country, detail, flags FROM events WHERE id > ? ORDER BY id LIMIT ?', (mark, limit)).fetchall()
    finally:
        db.close()
    return [dict(zip(('id', 'ts', 'source', 'kind', 'account', 'mailbox', 'actor', 'ip', 'country', 'detail', 'flags'), r)) for r in rows]


def _newest():
    import hcp_events as ev
    if not os.path.exists(ev.DB):
        return 0
    db = ev.connect()
    try:
        return db.execute('SELECT COALESCE(MAX(id), 0) FROM events').fetchone()[0]
    finally:
        db.close()


def run(now=None):
    """The look every minute: each connector gets the events since its last one."""
    now = now or int(time.time())
    db = connect()
    sent = failed = 0
    try:
        for cid, kind, what, mark, fails, next_try in db.execute('SELECT id, kind, what, mark, fails, next_try FROM connectors WHERE active = 1').fetchall():
            if next_try > now:
                continue
            events = _events_after(mark, RUN_MOST)
            if not events:
                continue
            want = [e for e in events if _wanted(what, e['kind'], e['flags'])]
            old = [e for e in want if e['ts'] < now - GIVE_UP]
            want = [e for e in want if e['ts'] >= now - GIVE_UP]
            if not want:
                db.execute('UPDATE connectors SET mark = ?, skipped = skipped + ? WHERE id = ?', (events[-1]['id'], len(old), cid))
                db.commit()
                continue
            s, err = _secret(cid), ''
            try:
                got = _deliver(kind, s, want) if s else 0
                if not s:
                    err = 'its address or key is no longer on the server'
                if isinstance(got, tuple):
                    got, err = got
            except Fail as e:
                got, err = 0, str(e)
            except Exception as e:  # a connector must not stop the others
                got, err = 0, 'it failed: %s' % _text(e, 120)
            # the mark moves to the last delivered event, or past everything when all of it went
            new_mark = events[-1]['id'] if got >= len(want) else (want[got]['id'] - 1 if got < len(want) else mark)
            sent += got
            if err:
                failed += 1
                fails += 1
                db.execute('UPDATE connectors SET mark = ?, sent = sent + ?, skipped = skipped + ?, last_at = ?, last_error = ?, fails = ?, next_try = ? WHERE id = ?',
                           (max(mark, new_mark), got, len(old), now, err[:200], fails, now + min(3600, 60 * 2 ** min(fails, 6)), cid))
            else:
                db.execute("UPDATE connectors SET mark = ?, sent = sent + ?, skipped = skipped + ?, last_at = ?, last_ok = ?, last_error = '', fails = 0, next_try = 0 WHERE id = ?",
                           (new_mark, got, len(old), now, now, cid))
            db.commit()
        return {'ok': '%d sent%s' % (sent, ', %d connector%s could not be reached' % (failed, '' if failed == 1 else 's') if failed else ''), 'SENT': sent, 'FAILED': failed}
    finally:
        db.close()


# ------------------------------------------------------------------ what the page and the commands use

def _hint(kind, f):
    if 'url' in f:
        u = urllib.parse.urlsplit(f['url'])
        return (u.hostname or '') + ('/…' if u.path.strip('/') else '')
    if kind == 'telegram':
        return 'chat %s' % f['chat']
    if kind == 'syslog':
        return '%s:%s over %s, as %s' % (f['host'], f['port'], f['proto'].upper(), f['form'].upper())
    return 'key ending in %s' % f['user'][-4:] if kind == 'pushover' else ''


def listing():
    db = connect()
    try:
        rows = db.execute('SELECT id, kind, name, what, hint, active, made, by, sent, skipped, last_at, last_ok, last_error, fails, next_try FROM connectors ORDER BY id').fetchall()
    finally:
        db.close()
    return {'CONNECTORS': [{'ID': i, 'KIND': k, 'KIND_NAME': KINDS.get(k, k), 'NAME': n, 'WHAT': w, 'WHAT_NAME': WHATS.get(w, w), 'HINT': h, 'ON': 'yes' if a else 'no', 'MADE': m,
                            'BY': by, 'SENT': s, 'SKIPPED': sk, 'LAST': la, 'LAST_OK': lo, 'ERROR': le, 'FAILS': f, 'NEXT_TRY': nt}
                           for i, k, n, w, h, a, m, by, s, sk, la, lo, le, f, nt in rows],
            'KINDS': KINDS, 'WHATS': WHATS, 'FIELDS': {k: [{'KEY': f, 'LABEL': label, 'OPTIONAL': 'yes' if rx.startswith('|') else 'no'} for f, label, rx in v] for k, v in FIELDS.items()},
            'MOST': MOST, 'GIVE_UP_DAYS': GIVE_UP // 86400}


def add(kind, name, what, fields, by=''):
    """A new connector. FIELDS: what the kind needs (FIELDS). It gets the events from now on."""
    if kind not in KINDS:
        raise Fail(sec.E_ARGS, 'a kind: ' + ', '.join(KINDS))
    if what not in WHATS:
        raise Fail(sec.E_ARGS, 'what it gets: urgent, alerts or all')
    name = _text(name, 60)
    if not name:
        raise Fail(sec.E_ARGS, 'give it a name')
    f = {}
    for key, label, rx in FIELDS[kind]:
        v = str((fields or {}).get(key) or '').strip()
        if not v and kind == 'syslog' and key in ('proto', 'form'):
            v = {'proto': 'tls', 'form': 'json'}[key]
        if not re.fullmatch(rx, v):
            raise Fail(sec.E_INVALID, 'that is not a %s' % label.replace(' (optional)', ''))
        f[key] = v
    if kind == 'syslog' and not 0 < int(f['port']) < 65536:
        raise Fail(sec.E_INVALID, 'that is not a port')
    if 'url' in f:
        u = urllib.parse.urlsplit(f['url'])
        if not u.hostname or u.username or u.password:
            raise Fail(sec.E_INVALID, 'that is not an address this can send to')
        if u.scheme == 'http' and not _inside(u.hostname):
            raise Fail(sec.E_INVALID, 'an address on the internet must start with https://')
    out = {}
    if kind == 'webhook':
        f['secret'] = out['SECRET'] = 'whs_' + secrets.token_hex(24)
    db = connect()
    try:
        if db.execute('SELECT COUNT(*) FROM connectors').fetchone()[0] >= MOST:
            raise Fail(sec.E_INVALID, 'there are %d connectors already: delete one first' % MOST)
        cid = db.execute('INSERT INTO connectors (kind, name, what, hint, made, by, mark) VALUES (?, ?, ?, ?, ?, ?, ?)',
                         (kind, name, what, _hint(kind, f), int(time.time()), _text(by, 60), _newest())).lastrowid
        fd = os.open(_secret_path(cid), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as fh:
            json.dump(f, fh)
        db.commit()
    finally:
        db.close()
    _event('Connector made: %s "%s" (%s), gets %s' % (KINDS[kind], name, _hint(kind, f), WHATS[what].lower()), by)
    db = connect()
    try:  # its own making is not news to it
        db.execute('UPDATE connectors SET mark = ? WHERE id = ?', (_newest(), cid))
        db.commit()
    finally:
        db.close()
    return dict(out, ID=cid, ok='%s "%s" is made. It gets %s from now on. Send a test to see that it arrives.' % (KINDS[kind], name, WHATS[what].lower()))


def _row(db, cid):
    r = db.execute('SELECT id, kind, name, what FROM connectors WHERE id = ?', (int(cid) if str(cid).isdigit() else -1,)).fetchone()
    if not r:
        raise Fail(sec.E_NOTEXIST, 'no such connector')
    return r


def test(cid, by=''):
    db = connect()
    try:
        cid, kind, name, what = _row(db, cid)
        e = {'id': 0, 'ts': int(time.time()), 'source': 'kit', 'kind': 'test', 'account': '', 'mailbox': '', 'actor': by, 'ip': '', 'country': '',
             'detail': 'A test from the security dashboard%s. Nothing happened.' % (' by ' + by if by else ''), 'flags': None}
        s = _secret(cid)
        if not s:
            raise Fail(sec.E_NOTEXIST, 'its address or key is no longer on the server: delete it and make it again')
        now = int(time.time())
        try:
            _deliver(kind, s, [e])
        except Fail as err:
            db.execute('UPDATE connectors SET last_at = ?, last_error = ? WHERE id = ?', (now, str(err)[:200], cid))
            db.commit()
            raise Fail(err.code, 'The test did not arrive: %s' % err)
        db.execute("UPDATE connectors SET last_at = ?, last_ok = ?, last_error = '', fails = 0, next_try = 0 WHERE id = ?", (now, now, cid))
        db.commit()
        return {'ok': 'The test was sent to %s "%s"%s.' % (KINDS[kind], name, ' (UDP gives no answer: look for it at the collector)' if kind == 'syslog' and s.get('proto') == 'udp' else '')}
    finally:
        db.close()


def change(cid, what, value='', by=''):
    db = connect()
    try:
        cid, kind, name, _ = _row(db, cid)
        if what in ('on', 'off'):
            # switched back on, it starts with what happens from now: nothing old is sent late
            db.execute('UPDATE connectors SET active = ?, fails = 0, next_try = 0, mark = CASE WHEN ? = 1 THEN ? ELSE mark END WHERE id = ?', (1 if what == 'on' else 0, 1 if what == 'on' else 0, _newest(), cid))
            said = '%s "%s" is %s.' % (KINDS[kind], name, 'on' if what == 'on' else 'off: nothing is sent to it')
        elif what == 'what' and value in WHATS:
            db.execute('UPDATE connectors SET what = ? WHERE id = ?', (value, cid))
            said = '%s "%s" gets %s.' % (KINDS[kind], name, WHATS[value].lower())
        elif what == 'delete':
            db.execute('DELETE FROM connectors WHERE id = ?', (cid,))
            try:
                os.remove(_secret_path(cid))
            except OSError:
                pass
            said = '%s "%s" is deleted, with its address or key.' % (KINDS[kind], name)
        else:
            raise Fail(sec.E_ARGS, 'on | off | what urgent|alerts|all | test | delete')
        db.commit()
    finally:
        db.close()
    _event('Connector: %s' % said, by)
    return {'ok': said}
