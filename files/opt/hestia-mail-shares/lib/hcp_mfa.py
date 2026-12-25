"""The mailbox authenticator: a second proof for a mailbox's owner, and the ways to reach them
that are not the mailbox itself.

  authenticator   6-digit codes from an app (TOTP, RFC 6238: SHA-1, 30 seconds), the secret kept
                  encrypted (AES-256-GCM) under a master key only root reads
  recovery        a personal email (confirmed with a code), a phone number for the help desk's
                  call back, and security questions (kept as slow hashes; never proof alone)
  the gate        whether a webmail sign-in must show a code first: a new address (unless the
                  browser is a trusted device), a new country, impossible travel, a hosting or
                  VPN network, an address in the security history (always)
  trusted devices a signing key that never leaves the browser; a copied cookie is not enough
  resets          asked for by staff with a reason; they wait (24 hours) so the owner, told on
                  every channel, can stop one asked for by somebody else; the wait can be
                  lifted after an identity check, by a second person where the organization
                  keeps that rule

What is stored names its algorithm (ALG columns), so one can be changed without the others.
Everything that happens is written to the security event log (hcp_events)."""
import base64
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import subprocess
import time

import hcp_security as sec
import hcp_events as ev

STATE = '/var/lib/hestia-mfa'
DB = os.path.join(STATE, 'mfa.db')
KEY_FILE = os.path.join(sec.HESTIA, 'conf', 'mfa.key')

SECRET_ALG = 'AES-256-GCM'
TOTP_ALG = 'TOTP-SHA1-6-30'
ANSWER_ALG = 'scrypt-16384-8-1'
STEP = 30
WRONG_MOST = 5            # wrong codes in a row
PAUSE = 15 * 60           # ...pause the mailbox's codes this long
CODE_LIFE = 10 * 60       # an emailed code
CODE_TRIES = 5
CHALLENGE_LIFE = 5 * 60
UNLOCK = 10 * 60          # the Security page stays open for changes this long after a code
TRUST_DAYS = 30
APPROVE_IP_DAYS = 90
RESET_DELAY_HOURS = 24
INVITE_MOST = 5           # emailed codes an hour, per mailbox

STRONG = ('new_country', 'travel', 'hosting', 'attacked')
CHECKS = ('callback', 'email', 'questions+callback', 'questions+email')
MAILBOX_RE = r'[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}'
EMAIL_RE = r'[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){1,6}'
PHONE_RE = r'\+?[0-9][0-9 ().-]{5,24}'


class Refused(Exception):
    """What was asked can't be done, in words for who asked."""


def connect():
    new = not os.path.exists(DB)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    db = sqlite3.connect(DB, timeout=30)
    if new:
        os.chmod(DB, 0o600)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS mfa (
            mailbox TEXT PRIMARY KEY, secret BLOB, alg TEXT, totp TEXT, state TEXT DEFAULT 'pending',
            created INTEGER, confirmed INTEGER DEFAULT 0, last_step INTEGER DEFAULT 0,
            fails INTEGER DEFAULT 0, paused_until INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS recovery (
            mailbox TEXT PRIMARY KEY, email TEXT DEFAULT '', email_since INTEGER DEFAULT 0, pending TEXT DEFAULT '',
            phone TEXT DEFAULT '', questions TEXT DEFAULT '[]');
        CREATE TABLE IF NOT EXISTS codes (
            mailbox TEXT NOT NULL, purpose TEXT NOT NULL, hash TEXT, exp INTEGER, tries INTEGER DEFAULT 0,
            PRIMARY KEY (mailbox, purpose));
        CREATE TABLE IF NOT EXISTS sent (mailbox TEXT, ts INTEGER);
        CREATE TABLE IF NOT EXISTS trust (
            id TEXT PRIMARY KEY, mailbox TEXT NOT NULL, pubkey TEXT, label TEXT, created INTEGER, last INTEGER,
            ip TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, mailbox TEXT, ip TEXT, exp INTEGER);
        CREATE TABLE IF NOT EXISTS approved (
            mailbox TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, until INTEGER,
            PRIMARY KEY (mailbox, kind, value));
        CREATE TABLE IF NOT EXISTS unlocked (mailbox TEXT NOT NULL, ip TEXT NOT NULL, until INTEGER, PRIMARY KEY (mailbox, ip));
        CREATE TABLE IF NOT EXISTS resets (
            id INTEGER PRIMARY KEY, mailbox TEXT NOT NULL, by TEXT, reason TEXT, requested INTEGER, due INTEGER,
            state TEXT DEFAULT 'waiting', done INTEGER DEFAULT 0, lifted_by TEXT DEFAULT '', lifted_check TEXT DEFAULT '',
            lifted_reason TEXT DEFAULT '', ended_by TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS known_browsers (token TEXT, mailbox TEXT, last INTEGER, PRIMARY KEY (token, mailbox));
        CREATE TABLE IF NOT EXISTS settings (scope TEXT NOT NULL, key TEXT NOT NULL, value TEXT, PRIMARY KEY (scope, key));
    ''')
    return db


def _box(mailbox):
    mailbox = (mailbox or '').strip().lower()
    if not re.fullmatch(MAILBOX_RE, mailbox):
        raise Refused('not a mailbox: %s' % mailbox[:80])
    return mailbox


def _now():
    return int(time.time())


# --- the event log ----------------------------------------------------------------------------

def _event(kind, mailbox, detail, actor='', ip='', agent='', source=''):
    """One line in the security event log (kind verify: a sign-in asked to prove itself; mfa: a
    change to what protects a mailbox). The log never stops what was asked."""
    try:
        db = ev.connect()
        try:
            ip = ip if ip not in ev.LOOPBACK else ''
            ev.add(db, _now(), source or ('mailcraft' if ip and not actor else 'kit'), kind, mailbox=mailbox, actor=actor, ip=ip,
                   agent=agent, detail=detail, merge=False)
            db.commit()
        finally:
            db.close()
    except Exception:
        pass


# --- the master key and the secrets -----------------------------------------------------------

def _key():
    """The master key (32 bytes, root only), made the first time it is needed. Made whole under
    another name and then given its own, so that two first uses at once end with one key. Keep
    it with the server's backups: without it no stored secret can be read."""
    for _ in range(3):
        try:
            with open(KEY_FILE, 'rb') as f:
                key = f.read()
            if len(key) != 32:
                raise Refused('the master key file is damaged: %s' % KEY_FILE)
            return key
        except FileNotFoundError:
            pass
        tmp = '%s.%d.new' % (KEY_FILE, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(secrets.token_bytes(32))
        try:
            os.link(tmp, KEY_FILE)
        except FileExistsError:
            pass
        finally:
            os.unlink(tmp)
    raise Refused('the master key could not be made: %s' % KEY_FILE)


def _seal(mailbox, plain):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    return b'\x01' + nonce + AESGCM(_key()).encrypt(nonce, plain, mailbox.encode())


def _open(mailbox, blob):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    blob = bytes(blob or b'')
    if len(blob) < 30 or blob[:1] != b'\x01':
        raise Refused('the stored secret cannot be read')
    try:
        return AESGCM(_key()).decrypt(blob[1:13], blob[13:], mailbox.encode())
    except Exception:
        raise Refused('the stored secret cannot be read')


# --- the codes --------------------------------------------------------------------------------

def totp(secret, step):
    mac = hmac.new(secret, struct.pack('>Q', step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return '%06d' % ((struct.unpack('>I', mac[at:at + 4])[0] & 0x7fffffff) % 1000000)


def _digits(code):
    code = re.sub(r'[\s-]', '', str(code or ''))
    return code if re.fullmatch(r'\d{6}', code) else ''


def _check_totp(db, mailbox, code, want='on'):
    """Whether CODE is the authenticator's now (a step either side, for a clock that is off).
    A code works once; WRONG_MOST wrong ones in a row pause the codes for PAUSE."""
    row = db.execute('SELECT secret, state, last_step, fails, paused_until FROM mfa WHERE mailbox = ?', (mailbox,)).fetchone()
    if not row or row[1] != want:
        raise Refused('this mailbox has no authenticator' if want == 'on' else 'start the setup again')
    now = _now()
    if row[4] > now:
        raise Refused('too many wrong codes: try again in %d minutes' % max(1, (row[4] - now + 59) // 60))
    code = _digits(code)
    secret = _open(mailbox, row[0])
    at = now // STEP
    hit = next((s for s in (at, at - 1, at + 1) if code and s > row[2] and hmac.compare_digest(totp(secret, s), code)), None)
    if hit is None:
        fails = row[3] + 1
        paused = now + PAUSE if fails >= WRONG_MOST else 0
        db.execute('UPDATE mfa SET fails = ?, paused_until = ? WHERE mailbox = ?', (0 if paused else fails, paused, mailbox))
        db.commit()
        return False, bool(paused)
    db.execute('UPDATE mfa SET last_step = ?, fails = 0, paused_until = 0 WHERE mailbox = ?', (hit, mailbox))
    db.commit()
    return True, False


def _code_hash(mailbox, purpose, code):
    return hmac.new(_key(), ('%s|%s|%s' % (mailbox, purpose, code)).encode(), hashlib.sha256).hexdigest()


def _new_code(db, mailbox, purpose):
    now = _now()
    db.execute('DELETE FROM sent WHERE ts < ?', (now - 3600,))
    if db.execute('SELECT COUNT(*) FROM sent WHERE mailbox = ?', (mailbox,)).fetchone()[0] >= INVITE_MOST:
        raise Refused('too many codes were sent: wait an hour')
    code = '%06d' % secrets.randbelow(1000000)
    db.execute('INSERT OR REPLACE INTO codes VALUES (?, ?, ?, ?, 0)', (mailbox, purpose, _code_hash(mailbox, purpose, code), now + CODE_LIFE))
    db.execute('INSERT INTO sent VALUES (?, ?)', (mailbox, now))
    db.commit()
    return code


def _check_code(db, mailbox, purpose, code):
    row = db.execute('SELECT hash, exp, tries FROM codes WHERE mailbox = ? AND purpose = ?', (mailbox, purpose)).fetchone()
    code = _digits(code)
    if not row or row[1] < _now() or row[2] >= CODE_TRIES:
        return False
    if not code or not hmac.compare_digest(row[0], _code_hash(mailbox, purpose, code)):
        db.execute('UPDATE codes SET tries = tries + 1 WHERE mailbox = ? AND purpose = ?', (mailbox, purpose))
        db.commit()
        return False
    db.execute('DELETE FROM codes WHERE mailbox = ? AND purpose = ?', (mailbox, purpose))
    db.commit()
    return True


# --- mail to the owner ------------------------------------------------------------------------

def _send(to, sender, subject, body, phrase=''):
    """(Replaced in tests.)"""
    import hcp_mailtheme as mt  # the text part as it is, the HTML part in the server's one look
    msg = mt.mime(sender, to, subject, body, sender_name='Mail security', phrase=phrase)
    subprocess.run(['/usr/sbin/sendmail', '-f', sender, to], input=msg.as_bytes(), timeout=30, check=False)


def _mail(to, mailbox, subject, body):
    try:
        import hcp_mailtheme as mt  # the owner's security phrase on top, when set
        phrase = mt.phrase_of('mail:' + mailbox)
        if phrase:
            _send(to, 'postmaster@' + mailbox.rpartition('@')[2], subject, body, phrase=phrase)
        else:
            _send(to, 'postmaster@' + mailbox.rpartition('@')[2], subject, body)
        return True
    except Exception:
        return False


PROXY_UNITS = ('/etc/systemd/system/jmap-proxy.service.d/*.conf', '/etc/systemd/system/jmap-proxy.service')


def page_url(mailbox=''):
    """Where the Security page is: next to MailCraft, on the host the mail proxy answers at (its
    BASEURL), unless the setting page_host names another."""
    host = get_setting('sys', 'page_host') or ''
    if not host:
        for name in [f for pattern in PROXY_UNITS for f in sorted(glob.glob(pattern))]:
            try:
                with open(name, encoding='utf-8') as f:
                    m = re.search(r'BASEURL=https://([^/\s"]+)', f.read())
            except OSError:
                continue
            if m:
                host = m.group(1)
                break
    if not host and mailbox:
        host = 'webmail.' + mailbox.rpartition('@')[2]
    return 'https://%s/security.html' % host


def _tell_owner(db, mailbox, subject, body, also_mailbox=True):
    """The owner told on every channel there is: the personal email, and the mailbox itself."""
    row = db.execute('SELECT email FROM recovery WHERE mailbox = ?', (mailbox,)).fetchone()
    told = []
    if row and row[0]:
        if _mail(row[0], mailbox, subject, body):
            told.append('personal email')
    if also_mailbox and _mail(mailbox, mailbox, subject, body):
        told.append('mailbox')
    return told


# --- settings ---------------------------------------------------------------------------------

def get_setting(scope, key, db=None):
    own = db is None
    db = db or connect()
    try:
        row = db.execute('SELECT value FROM settings WHERE scope = ? AND key = ?', (scope, key)).fetchone()
        return row[0] if row else None
    finally:
        if own:
            db.close()


def _set(db, scope, key, value):
    db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?, ?)', (scope, key, value))
    db.commit()


def reset_delay(db=None):
    v = get_setting('sys', 'reset_delay_hours', db)
    return int(v) if v and v.isdigit() else RESET_DELAY_HOURS


def two_person(account, db=None):
    """Whether lifting a reset's wait needs a second person in ACCOUNT's organization."""
    if get_setting('sys', 'two_person_lock', db) == 'on':
        return True
    own = get_setting('org:' + account, 'two_person', db) if account else None
    return (own or get_setting('sys', 'two_person', db) or 'on') == 'on'


def org_settings(account):
    db = connect()
    try:
        return {'ACCOUNT': account, 'TWO_PERSON': 'on' if two_person(account, db) else 'off',
                'LOCKED': 'yes' if get_setting('sys', 'two_person_lock', db) == 'on' else 'no',
                'RESET_DELAY_HOURS': reset_delay(db)}
    finally:
        db.close()


def set_org(account, key, value, actor=''):
    """An organization's (Hestia account's) own rule. two_person: on | off."""
    if key != 'two_person' or value not in ('on', 'off'):
        raise Refused('the setting is: two_person on|off')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', account or '') or not os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', account)):
        raise Refused('no such account: %s' % (account or '')[:64])
    if actor and actor != account:
        import hcp_secroles as roles
        if not (roles.is_admin(actor) and 'access' in roles.caps_of(actor)):
            raise Refused("an organization's own rule is changed by its own account, or by an administrator who gives roles")
    db = connect()
    try:
        if value == 'off' and get_setting('sys', 'two_person_lock', db) == 'on':
            raise Refused('the two-person rule is locked on for every organization')
        _set(db, 'org:' + account, key, value)
    finally:
        db.close()
    _event('mfa', '', 'Two-person rule for lifting reset waits turned %s for %s' % (value, account), actor=actor)
    return value


def set_sys(key, value, actor=''):
    ok = {'two_person': ('on', 'off'), 'two_person_lock': ('on', 'off'), 'reset_delay_hours': None, 'page_host': None}
    if key not in ok or (ok[key] and value not in ok[key]):
        raise Refused('the setting is one of: two_person on|off, two_person_lock on|off, reset_delay_hours N, page_host NAME')
    if key == 'reset_delay_hours' and not (value.isdigit() and 0 <= int(value) <= 168):
        raise Refused('reset_delay_hours is 0 to 168')
    if key == 'page_host' and not re.fullmatch(r'[A-Za-z0-9.-]{0,190}', value):
        raise Refused('not a host name')
    if actor:
        import hcp_secroles as roles
        if actor != roles.root_user():
            raise Refused('only the main administrator changes the rules for every organization')
    db = connect()
    try:
        _set(db, 'sys', key, value)
    finally:
        db.close()
    _event('mfa', '', 'Authenticator setting %s set to %s' % (key, value or '(default)'), actor=actor)


# --- setting the authenticator up -------------------------------------------------------------

def _mask_email(e):
    if not e:
        return ''
    name, _, dom = e.partition('@')
    return (name[:1] + '***' + (name[-1:] if len(name) > 2 else '')) + '@' + dom


def _mask_phone(p):
    d = re.sub(r'\D', '', p or '')
    return ('***' + d[-3:]) if d else ''


def status(mailbox, db=None, full=False):
    """What MAILBOX has set up. FULL (for the owner's own page): the recovery details unmasked."""
    mailbox = _box(mailbox)
    own = db is None
    db = db or connect()
    try:
        m = db.execute('SELECT state, confirmed, paused_until FROM mfa WHERE mailbox = ?', (mailbox,)).fetchone()
        r = db.execute('SELECT email, email_since, pending, phone, questions FROM recovery WHERE mailbox = ?', (mailbox,)).fetchone()
        now = _now()
        qs = json.loads(r[4] or '[]') if r else []
        waiting = db.execute("SELECT id, by, reason, requested, due FROM resets WHERE mailbox = ? AND state = 'waiting' ORDER BY id",
                             (mailbox,)).fetchall()
        return {
            'MAILBOX': mailbox,
            'AUTHENTICATOR': 'on' if m and m[0] == 'on' else 'off',
            'SINCE': m[1] if m and m[0] == 'on' else 0,
            'PAUSED_UNTIL': m[2] if m and m[2] > now else 0,
            'EMAIL': (r[0] if full else _mask_email(r[0])) if r else '',
            'EMAIL_PENDING': (r[2] if full else _mask_email(r[2])) if r else '',
            'PHONE': (r[3] if full else _mask_phone(r[3])) if r else '',
            'QUESTIONS': [q.get('q', '') for q in qs],
            'TRUSTED': db.execute('SELECT COUNT(*) FROM trust WHERE mailbox = ? AND expires > ?', (mailbox, now)).fetchone()[0],
            'RESETS': [{'ID': i, 'BY': by, 'REASON': reason, 'REQUESTED': req, 'DUE': due} for i, by, reason, req, due in waiting],
        }
    finally:
        if own:
            db.close()


def begin(mailbox, issuer='Mail', ip='', agent=''):
    """A new secret for MAILBOX, not in use until confirm(). Returns it for the QR code."""
    mailbox = _box(mailbox)
    db = connect()
    try:
        row = db.execute('SELECT state FROM mfa WHERE mailbox = ?', (mailbox,)).fetchone()
        if row and row[0] == 'on':
            raise Refused('this mailbox already has an authenticator: remove it first')
        _need_unlocked(db, mailbox, ip)
        secret = secrets.token_bytes(20)
        db.execute('INSERT OR REPLACE INTO mfa (mailbox, secret, alg, totp, state, created) VALUES (?, ?, ?, ?, ?, ?)',
                   (mailbox, _seal(mailbox, secret), SECRET_ALG, TOTP_ALG, 'pending', _now()))
        db.commit()
    finally:
        db.close()
    b32 = base64.b32encode(secret).decode().rstrip('=')
    issuer = re.sub(r'[^A-Za-z0-9 ._-]', '', issuer)[:40] or 'Mail'
    from urllib.parse import quote
    return {'SECRET': b32, 'URI': 'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30'
            % (quote(issuer), quote(mailbox), b32, quote(issuer))}


def confirm(mailbox, code, ip='', agent=''):
    """The setup finished with a first code from the app."""
    mailbox = _box(mailbox)
    db = connect()
    try:
        ok, paused = _check_totp(db, mailbox, code, want='pending')
        if not ok:
            raise Refused('too many wrong codes: wait 15 minutes' if paused else "that code isn't right: check the app and the clock")
        db.execute("UPDATE mfa SET state = 'on', confirmed = ? WHERE mailbox = ?", (_now(), mailbox))
        _approve(db, mailbox, ip)
        _unlock(db, mailbox, ip)
        db.commit()
        _tell_owner(db, mailbox, 'An authenticator app was set up for %s' % mailbox,
                    'An authenticator app was just set up for your mailbox %s.\n\nIf this was you, nothing more is needed.\n'
                    'If it was not, contact your administrator at once: someone has your password.' % mailbox)
    finally:
        db.close()
    _event('mfa', mailbox, 'Authenticator set up', ip=ip, agent=agent)
    return True


def remove(mailbox, ip='', agent=''):
    """The owner's own authenticator taken off (the Security page, unlocked with a code)."""
    mailbox = _box(mailbox)
    db = connect()
    try:
        _need_unlocked(db, mailbox, ip)
        db.execute('DELETE FROM mfa WHERE mailbox = ?', (mailbox,))
        db.commit()
        _tell_owner(db, mailbox, 'The authenticator app was removed from %s' % mailbox,
                    'The authenticator app was just removed from your mailbox %s.\n\nIf this was not you, contact your administrator at once.' % mailbox)
    finally:
        db.close()
    _event('mfa', mailbox, 'Authenticator removed by the owner', ip=ip, agent=agent)


# --- the Security page: unlocked for changes --------------------------------------------------

def _unlock(db, mailbox, ip):
    db.execute('INSERT OR REPLACE INTO unlocked VALUES (?, ?, ?)', (mailbox, ip or '-', _now() + UNLOCK))


def _has_app(db, mailbox):
    return bool(db.execute("SELECT 1 FROM mfa WHERE mailbox = ? AND state = 'on'", (mailbox,)).fetchone())


def _has_email(db, mailbox):
    return bool(db.execute("SELECT 1 FROM recovery WHERE mailbox = ? AND email != ''", (mailbox,)).fetchone())


def _need_unlocked(db, mailbox, ip):
    """A change to what protects the mailbox needs a fresh code, once anything protects it."""
    app = _has_app(db, mailbox)
    if not app and not _has_email(db, mailbox):
        return
    row = db.execute('SELECT until FROM unlocked WHERE mailbox = ? AND ip = ?', (mailbox, ip or '-')).fetchone()
    if not row or row[0] < _now():
        raise Refused('enter a code first: from your authenticator app' if app else 'enter a code first: the one sent to your personal email')


def unlock(mailbox, code, ip='', agent='', method='totp'):
    """The Security page opened for changes for UNLOCK seconds: with the app's code, or (METHOD
    email) the one send_code(..., 'unlock') sent to the personal email."""
    mailbox = _box(mailbox)
    db = connect()
    try:
        if method == 'email':
            ok, paused = _check_code(db, mailbox, 'unlock', code), False
        else:
            ok, paused = _check_totp(db, mailbox, code)
        if not ok:
            _event('verify', mailbox, 'Code refused on the Security page' + (' (codes paused 15 minutes)' if paused else ''), ip=ip, agent=agent)
            raise Refused('too many wrong codes: wait 15 minutes' if paused else "that code isn't right")
        _unlock(db, mailbox, ip)
        db.commit()
    finally:
        db.close()
    return UNLOCK


# --- recovery contacts ------------------------------------------------------------------------

def _recovery_row(db, mailbox):
    db.execute('INSERT OR IGNORE INTO recovery (mailbox) VALUES (?)', (mailbox,))


def set_email(mailbox, email, ip='', agent=''):
    """A personal email, in use once the code sent to it comes back (confirm_email)."""
    mailbox, email = _box(mailbox), (email or '').strip().lower()
    db = connect()
    try:
        _need_unlocked(db, mailbox, ip)
        _recovery_row(db, mailbox)
        if not email:
            db.execute("UPDATE recovery SET email = '', email_since = 0, pending = '' WHERE mailbox = ?", (mailbox,))
            db.commit()
            _event('mfa', mailbox, 'Personal email removed', ip=ip, agent=agent)
            return 'removed'
        if not re.fullmatch(EMAIL_RE, email):
            raise Refused('not an email address')
        if email.rpartition('@')[2] in ev.owners():
            raise Refused('use an address with another provider: this one is on the same server')
        code = _new_code(db, mailbox, 'recovery')
        db.execute('UPDATE recovery SET pending = ? WHERE mailbox = ?', (email, mailbox))
        db.commit()
        _mail(email, mailbox, 'Your code: %s' % code,
              'Someone is adding this address as the personal email for the mailbox %s. The code:\n\n    %s\n\n'
              'It works for 10 minutes. If this was not you, ignore this message.' % (mailbox, code))
    finally:
        db.close()
    return 'sent'


def confirm_email(mailbox, code, ip='', agent=''):
    mailbox = _box(mailbox)
    db = connect()
    try:
        row = db.execute('SELECT pending, email FROM recovery WHERE mailbox = ?', (mailbox,)).fetchone()
        if not row or not row[0] or not _check_code(db, mailbox, 'recovery', code):
            raise Refused("that code isn't right, or it has expired")
        if row[1] and row[1] != row[0]:
            _mail(row[1], mailbox, 'The personal email of %s was changed' % mailbox,
                  'This address is no longer the personal email of the mailbox %s.\nIf this was not you, contact your administrator at once.' % mailbox)
        db.execute("UPDATE recovery SET email = pending, email_since = ?, pending = '' WHERE mailbox = ?", (_now(), mailbox))
        _approve(db, mailbox, ip)
        db.commit()
    finally:
        db.close()
    _event('mfa', mailbox, 'Personal email confirmed: %s' % _mask_email(row[0]), ip=ip, agent=agent)
    return True


def set_phone(mailbox, phone, ip='', agent=''):
    mailbox, phone = _box(mailbox), (phone or '').strip()
    if phone and not re.fullmatch(PHONE_RE, phone):
        raise Refused('not a phone number')
    db = connect()
    try:
        _need_unlocked(db, mailbox, ip)
        _recovery_row(db, mailbox)
        db.execute('UPDATE recovery SET phone = ? WHERE mailbox = ?', (phone, mailbox))
        db.commit()
    finally:
        db.close()
    _event('mfa', mailbox, 'Phone number %s' % ('set: ' + _mask_phone(phone) if phone else 'removed'), ip=ip, agent=agent)


def admin_set_recovery(mailbox, what, value, actor=''):
    """A contact put on file from root's shell (never from the dashboard: who can set the
    contact could then pass the identity check). WHAT: phone | email. The owner is told."""
    mailbox, value = _box(mailbox), (value or '').strip()
    if what not in ('phone', 'email'):
        raise Refused('phone or email')
    if value and not re.fullmatch(PHONE_RE if what == 'phone' else EMAIL_RE, value):
        raise Refused('not %s' % ('a phone number' if what == 'phone' else 'an email address'))
    if what == 'email':
        value = value.lower()
        if value.rpartition('@')[2] in ev.owners():
            raise Refused('use an address with another provider: this one is on the same server')
    db = connect()
    try:
        _recovery_row(db, mailbox)
        if what == 'phone':
            db.execute('UPDATE recovery SET phone = ? WHERE mailbox = ?', (value, mailbox))
        else:
            db.execute("UPDATE recovery SET email = ?, email_since = ?, pending = '' WHERE mailbox = ?", (value, _now() if value else 0, mailbox))
        db.commit()
        _mail(mailbox, mailbox, 'A contact was changed on your mailbox',
              'An administrator %s the %s on file for your mailbox %s.\n\nIf you did not ask for this, contact your administrator.'
              % ('set' if value else 'removed', 'phone number' if what == 'phone' else 'personal email', mailbox))
    finally:
        db.close()
    _event('mfa', mailbox, '%s %s by an administrator' % ('Phone number' if what == 'phone' else 'Personal email', 'set' if value else 'removed'),
           actor=actor or 'root')


def _answer(text):
    return re.sub(r'\s+', ' ', str(text or '').strip().lower())


def _answer_hash(salt, text):
    return hashlib.scrypt(_answer(text).encode(), salt=salt, n=16384, r=8, p=1, dklen=32).hex()


def set_questions(mailbox, items, ip='', agent=''):
    """ITEMS: [(question, answer)], two to five; or none to remove them. Kept as slow hashes."""
    mailbox = _box(mailbox)
    items = [(re.sub(r'\s+', ' ', str(q or '').strip())[:120], a) for q, a in (items or [])]
    if items and not 2 <= len(items) <= 5:
        raise Refused('two to five questions')
    for q, a in items:
        if len(q) < 5 or len(_answer(a)) < 3:
            raise Refused('each question needs at least 5 letters and each answer at least 3')
    out = []
    for q, a in items:
        salt = secrets.token_bytes(16)
        out.append({'q': q, 'salt': salt.hex(), 'hash': _answer_hash(salt, a), 'alg': ANSWER_ALG})
    db = connect()
    try:
        _need_unlocked(db, mailbox, ip)
        _recovery_row(db, mailbox)
        db.execute('UPDATE recovery SET questions = ? WHERE mailbox = ?', (json.dumps(out), mailbox))
        db.commit()
    finally:
        db.close()
    _event('mfa', mailbox, 'Security questions %s' % ('set (%d)' % len(out) if out else 'removed'), ip=ip, agent=agent)


def _check_answers(db, mailbox, answers):
    row = db.execute('SELECT questions FROM recovery WHERE mailbox = ?', (mailbox,)).fetchone()
    qs = json.loads(row[0] or '[]') if row else []
    answers = list(answers or [])
    if len(qs) < 2 or len(answers) != len(qs):
        return False
    good = [hmac.compare_digest(q['hash'], _answer_hash(bytes.fromhex(q['salt']), a)) for q, a in zip(qs, answers)]
    return all(good)


# --- trusted devices and approved addresses ---------------------------------------------------

def _label(agent):
    import hcp_places as pl
    return pl.client('mailcraft', agent)


def _pubkey(text):
    """The browser's public key (P-256, raw uncompressed point, base64url) when it is one."""
    from cryptography.hazmat.primitives.asymmetric import ec
    if not re.fullmatch(r'[A-Za-z0-9_-]{86,88}', text or ''):
        return None
    try:
        raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except Exception:
        return None


def _signed(pubkey, challenge, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    key = _pubkey(pubkey)
    if not key or not re.fullmatch(r'[A-Za-z0-9_-]{80,100}', sig or ''):
        return False
    try:
        raw = base64.urlsafe_b64decode(sig + '=' * (-len(sig) % 4))
        if len(raw) != 64:
            return False
        key.verify(encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')),
                   ('hcp-mfa:' + challenge).encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def _challenge(db, mailbox, ip):
    now = _now()
    db.execute('DELETE FROM challenges WHERE exp < ?', (now,))
    cid = secrets.token_urlsafe(24)
    db.execute('INSERT INTO challenges VALUES (?, ?, ?, ?)', (cid, mailbox, ip or '', now + CHALLENGE_LIFE))
    return cid


def _take_challenge(db, mailbox, ip, cid):
    row = db.execute('SELECT mailbox, ip, exp FROM challenges WHERE id = ?', (str(cid or ''),)).fetchone()
    db.execute('DELETE FROM challenges WHERE id = ?', (str(cid or ''),))
    return bool(row) and row[0] == mailbox and row[1] == (ip or '') and row[2] >= _now()


def _trusted(db, mailbox, ip, agent, trust):
    """The trusted device this browser proves to be (its id), or '' with why not."""
    if not isinstance(trust, dict):
        return '', 'this browser is not a trusted device'
    row = db.execute('SELECT id, pubkey, label, expires FROM trust WHERE id = ? AND mailbox = ?', (str(trust.get('id') or ''), mailbox)).fetchone()
    if not row:
        return '', 'this browser is not a trusted device of this mailbox'
    if row[3] < _now():
        return '', 'the trust of this device has ended'
    if not _take_challenge(db, mailbox, ip, trust.get('challenge')):
        return '', 'the sign-in page was open too long: try again'
    if not _signed(row[1], str(trust.get('challenge') or ''), str(trust.get('sig') or '')):
        return '', "the browser couldn't prove it holds the trusted device's key"
    if agent and row[2] and _label(agent) != row[2]:
        return '', 'a different browser or system than was trusted'
    db.execute('UPDATE trust SET last = ?, ip = ? WHERE id = ?', (_now(), (ip or '')[:64], row[0]))
    return row[0], ''


def _remember(db, mailbox, ip, agent, pubkey):
    if not _pubkey(pubkey):
        return ''
    now = _now()
    db.execute('DELETE FROM trust WHERE mailbox = ? AND (expires < ? OR pubkey = ?)', (mailbox, now, pubkey))
    # (the newest twenty: a mailbox signed in to from many browsers)
    for (old,) in db.execute('SELECT id FROM trust WHERE mailbox = ? ORDER BY last DESC LIMIT -1 OFFSET 19', (mailbox,)).fetchall():
        db.execute('DELETE FROM trust WHERE id = ?', (old,))
    tid = secrets.token_hex(8)
    db.execute('INSERT INTO trust VALUES (?, ?, ?, ?, ?, ?, ?, ?)', (tid, mailbox, pubkey, _label(agent), now, now, (ip or '')[:64], now + TRUST_DAYS * 86400))
    return tid


def trust_list(mailbox):
    mailbox = _box(mailbox)
    db = connect()
    try:
        return [{'ID': i, 'LABEL': label, 'CREATED': created, 'LAST': last, 'IP': ip, 'EXPIRES': exp}
                for i, label, created, last, ip, exp in db.execute(
                    'SELECT id, label, created, last, ip, expires FROM trust WHERE mailbox = ? AND expires > ? ORDER BY last DESC', (mailbox, _now()))]
    finally:
        db.close()


def trust_delete(mailbox, tid='', actor='', ip='', agent=''):
    """One trusted device forgotten, or all of MAILBOX's (TID empty)."""
    mailbox = _box(mailbox)
    db = connect()
    try:
        n = (db.execute('DELETE FROM trust WHERE mailbox = ? AND id = ?', (mailbox, tid)) if tid
             else db.execute('DELETE FROM trust WHERE mailbox = ?', (mailbox,))).rowcount
        db.commit()
    finally:
        db.close()
    if n:
        _event('mfa', mailbox, '%d trusted device(s) removed' % n, actor=actor, ip=ip, agent=agent)
    return n


def _approve(db, mailbox, ip):
    """IP known for MAILBOX from now on. (Only the address itself: a browser whose address keeps
    changing, a phone on mobile data, is what trusted devices are for. Mail apps, which can't
    hold a device key, get their own approvals per network with the holds.)"""
    if not ip or ip in ev.LOOPBACK:
        return
    db.execute('INSERT OR REPLACE INTO approved VALUES (?, ?, ?, ?)', (mailbox, 'ip', ip, _now() + APPROVE_IP_DAYS * 86400))


def _known_address(db, mailbox, ip, since):
    """Whether IP is an address MAILBOX signed in from before it was protected (SINCE), or one
    approved since with a code."""
    if db.execute("SELECT 1 FROM approved WHERE mailbox = ? AND kind = 'ip' AND value = ? AND until > ?", (mailbox, ip, _now())).fetchone():
        return True
    try:
        edb = ev.connect()
        try:
            return bool(edb.execute("SELECT 1 FROM events WHERE mailbox = ? AND kind = 'signin' AND ip = ? AND ts < ? LIMIT 1",
                                    (mailbox, ip, since)).fetchone())
        finally:
            edb.close()
    except Exception:
        return False


# --- the gate ---------------------------------------------------------------------------------

WORDS = {
    'new_address': 'a new address',
    'new_country': 'a new country',
    'travel': 'travel faster than is possible',
    'hosting': 'a hosting or VPN network',
    'attacked': 'an address seen attacking this server',
}


def _judge(mailbox, ip, agent, source):
    import hcp_places as pl
    db = pl.connect()
    try:
        return pl.judge(db, mailbox, ip, agent, _now(), source)[0]
    finally:
        db.close()


def gate(mailbox, ip, agent='', source='mailcraft'):
    """Whether a webmail sign-in to MAILBOX (its password was right) must prove itself first.
    {ASK: yes|no, REASONS: [...], STRONG: yes|no, METHODS: [...], CHALLENGE}. A mailbox with
    neither an authenticator nor a personal email can't be asked: it is let in (UNPROTECTED)."""
    mailbox = _box(mailbox)
    db = connect()
    try:
        m = db.execute("SELECT confirmed, paused_until FROM mfa WHERE mailbox = ? AND state = 'on'", (mailbox,)).fetchone()
        r = db.execute("SELECT email, email_since FROM recovery WHERE mailbox = ? AND email != ''", (mailbox,)).fetchone()
        methods = (['totp'] if m else []) + (['email'] if r else [])
        out = {'ASK': 'no', 'REASONS': [], 'STRONG': 'no', 'METHODS': methods, 'CHALLENGE': '', 'EMAIL': _mask_email(r[0]) if r else ''}
        if not methods:
            out['UNPROTECTED'] = 'yes'
            return out
        if not ip or ip in ev.LOOPBACK:
            return out
        since = min([x for x in ((m[0] if m else 0), (r[1] if r else 0)) if x] or [_now()])
        try:
            flags = _judge(mailbox, ip, agent, source)
        except Exception:
            flags = None
        reasons = []
        if flags is None:
            # what is usual can't be told: only a known address is let by
            if not _known_address(db, mailbox, ip, since):
                reasons.append('new_address')
        else:
            learning = 'learning' in flags
            reasons = [k for k in STRONG if k in flags and (k == 'attacked' or not learning)]
            if not _known_address(db, mailbox, ip, since):
                reasons.insert(0, 'new_address')
        if reasons:
            out['ASK'] = 'yes'
            out['REASONS'] = reasons
            out['STRONG'] = 'yes' if any(k in STRONG for k in reasons) else 'no'
            out['CHALLENGE'] = _challenge(db, mailbox, ip)
        else:
            # a known address stays known while it is used
            _approve(db, mailbox, ip)
        db.commit()
        return out
    finally:
        db.close()


def send_code(mailbox, purpose='signin', ip='', agent=''):
    """A code to the personal email: to sign in (an owner without the app at hand, or without
    one), or (PURPOSE unlock) to open the Security page for changes."""
    mailbox = _box(mailbox)
    if purpose not in ('signin', 'unlock'):
        raise Refused('no such code')
    db = connect()
    try:
        row = db.execute("SELECT email FROM recovery WHERE mailbox = ? AND email != ''", (mailbox,)).fetchone()
        if not row:
            raise Refused('this mailbox has no personal email')
        code = _new_code(db, mailbox, purpose)
        if purpose == 'signin':
            _mail(row[0], mailbox, 'Your sign-in code: %s' % code,
                  'A sign-in to your mailbox %s needs this code:\n\n    %s\n\nIt works for 10 minutes.\n\n'
                  'If you are not signing in, someone has your password: change it, and tell your administrator.' % (mailbox, code))
        else:
            _mail(row[0], mailbox, 'Your code: %s' % code,
                  'A change to the security settings of your mailbox %s needs this code:\n\n    %s\n\nIt works for 10 minutes.\n\n'
                  'If you are not changing them, someone is signed in to your mailbox: change its password, and tell your administrator.'
                  % (mailbox, code))
    finally:
        db.close()
    _event('verify', mailbox, 'Code sent to the personal email (%s)' % ('to sign in' if purpose == 'signin' else 'to change security settings'),
           ip=ip, agent=agent)
    return _mask_email(row[0])


def prove(mailbox, ip, agent='', source='mailcraft', code='', method='totp', trust=None, remember=''):
    """A gated sign-in proving itself: with a trusted device (TRUST: {id, challenge, sig}; only
    when nothing strong is wrong), or with a CODE (the app's, or METHOD email: the one sent).
    REMEMBER: the browser's public key, to trust it from now on. {OK, ERROR, TRUST, PAUSED}."""
    mailbox = _box(mailbox)
    g = gate(mailbox, ip, agent, source)
    if g['ASK'] != 'yes':
        return {'OK': 'yes', 'TRUST': ''}
    why = ', '.join(WORDS.get(k, k) for k in g['REASONS'])
    db = connect()
    try:
        if trust is not None and not code:
            if g['STRONG'] == 'yes':
                return {'OK': 'no', 'ERROR': 'A code is needed this time (%s).' % why}
            tid, no = _trusted(db, mailbox, ip, agent, trust)
            db.commit()
            if not tid:
                return {'OK': 'no', 'ERROR': no}
            _approve(db, mailbox, ip)
            db.commit()
            _event('verify', mailbox, 'Trusted device, no code asked (%s)' % why, ip=ip, agent=agent, source=source)
            return {'OK': 'yes', 'TRUST': tid}
        paused = False
        if method == 'email':
            ok = 'email' in g['METHODS'] and _check_code(db, mailbox, 'signin', code)
        else:
            if 'totp' not in g['METHODS']:
                return {'OK': 'no', 'ERROR': 'This mailbox has no authenticator app: use the emailed code.'}
            try:
                ok, paused = _check_totp(db, mailbox, code)
            except Refused as e:
                return {'OK': 'no', 'ERROR': str(e), 'PAUSED': 'yes'}
        if not ok:
            _event('verify', mailbox, 'Code refused at sign-in (%s)%s' % (why, ' (codes paused 15 minutes)' if paused else ''), ip=ip, agent=agent, source=source)
            return {'OK': 'no', 'ERROR': 'Too many wrong codes: wait 15 minutes.' if paused else "That code isn't right.", 'PAUSED': 'yes' if paused else 'no'}
        _approve(db, mailbox, ip)
        tid = _remember(db, mailbox, ip, agent, remember) if remember else ''
        db.commit()
    finally:
        db.close()
    _event('verify', mailbox, 'Code accepted at sign-in (%s)%s' % (why, ', device trusted' if tid else ''), ip=ip, agent=agent, source=source)
    return {'OK': 'yes', 'TRUST': tid}


def not_me(mailbox, ip='', agent=''):
    """The owner says a sign-in or a reset was not theirs: every trusted device and approved
    address is forgotten, and waiting resets are stopped. (hcp_hold does the rest for a held
    sign-in: the ban, the sessions, the password.)"""
    mailbox = _box(mailbox)
    db = connect()
    try:
        db.execute('DELETE FROM trust WHERE mailbox = ?', (mailbox,))
        db.execute('DELETE FROM approved WHERE mailbox = ?', (mailbox,))
        db.execute('DELETE FROM known_browsers WHERE mailbox = ?', (mailbox,))
        n = db.execute("UPDATE resets SET state = 'cancelled', ended_by = 'owner', done = ? WHERE mailbox = ? AND state = 'waiting'",
                       (_now(), mailbox)).rowcount
        db.commit()
    finally:
        db.close()
    _event('verify', mailbox, 'Not me: trusted devices and approved addresses forgotten%s' % (', %d reset(s) stopped' % n if n else ''), ip=ip, agent=agent)


# --- resets -----------------------------------------------------------------------------------

def _may(actor, cap, mailbox):
    """ACTOR (from the dashboard) needs CAP, and unless an administrator only acts on mailboxes
    of their own account. Without ACTOR (root's own shell) anything goes."""
    if not actor:
        return
    import hcp_secroles as roles
    if cap not in roles.caps_of(actor):
        raise Refused('your role does not allow this')
    if not roles.is_admin(actor) and ev.owner_of(mailbox) != actor:
        raise Refused('this mailbox belongs to another account')


def _when(ts):
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(ts))


def reset_request(mailbox, actor='', reason='', now=False):
    """MAILBOX's authenticator to be reset, after the wait. NOW (no wait): the main
    administrator's, or root's own shell."""
    mailbox = _box(mailbox)
    reason = re.sub(r'\s+', ' ', (reason or '').strip())[:300]
    if len(reason) < 5:
        raise Refused('a reason is needed (what the owner asked, and how they asked)')
    _may(actor, 'mfa_reset', mailbox)
    if now and actor:
        import hcp_secroles as roles
        if actor != roles.root_user():
            raise Refused('only the main administrator resets without the wait')
    db = connect()
    try:
        if not _has_app(db, mailbox):
            raise Refused('this mailbox has no authenticator to reset')
        if db.execute("SELECT 1 FROM resets WHERE mailbox = ? AND state = 'waiting'", (mailbox,)).fetchone():
            raise Refused('a reset of this mailbox is already waiting')
        t = _now()
        due = t if now else t + reset_delay(db) * 3600
        rid = db.execute('INSERT INTO resets (mailbox, by, reason, requested, due) VALUES (?, ?, ?, ?, ?)',
                         (mailbox, actor or 'root', reason, t, due)).lastrowid
        db.commit()
        if not now:
            _tell_owner(db, mailbox, 'A reset of your authenticator app was asked for',
                        'A reset of the authenticator app of your mailbox %s was asked for (by %s).\n\n'
                        'Reason given: %s\n\nIt takes effect on %s.\n\n'
                        'If you asked for this, nothing more is needed: afterwards, set the app up again at\n  %s\n\n'
                        'If you did NOT ask for this, stop it: sign in at that page and choose "This was not me",\n'
                        'or contact your administrator.' % (mailbox, actor or 'an administrator', reason, _when(due), page_url(mailbox)))
    finally:
        db.close()
    _event('mfa', mailbox, 'Authenticator reset asked for%s: %s' % (' (no wait)' if now else ', due %s' % _when(due), reason), actor=actor)
    if now:
        run_due()
    return rid


def _do_reset(db, rid, mailbox):
    db.execute('DELETE FROM mfa WHERE mailbox = ?', (mailbox,))
    db.execute('DELETE FROM unlocked WHERE mailbox = ?', (mailbox,))
    db.execute("UPDATE resets SET state = 'done', done = ? WHERE id = ?", (_now(), rid))
    db.commit()
    # (the way back in goes to the personal email, never to the mailbox itself)
    row = db.execute("SELECT email FROM recovery WHERE mailbox = ? AND email != ''", (mailbox,)).fetchone()
    if row:
        _mail(row[0], mailbox, 'Your authenticator app was reset',
              'The authenticator app of your mailbox %s was reset.\n\nSet it up again with your new phone at\n  %s\n\n'
              'If you did not ask for this, contact your administrator at once.' % (mailbox, page_url(mailbox)))
    _mail(mailbox, mailbox, 'Your authenticator app was reset',
          'The authenticator app of this mailbox was reset. If you did not ask for this, contact your administrator at once.')
    _event('mfa', mailbox, 'Authenticator reset done (reset %d)' % rid)


def run_due():
    """The resets whose wait is over, done. Returns how many. (Every few minutes, by cron.)"""
    db = connect()
    try:
        rows = db.execute("SELECT id, mailbox FROM resets WHERE state = 'waiting' AND due <= ?", (_now(),)).fetchall()
        for rid, mailbox in rows:
            _do_reset(db, rid, mailbox)
        db.execute('DELETE FROM codes WHERE exp < ?', (_now() - 86400,))
        db.execute('DELETE FROM unlocked WHERE until < ?', (_now(),))
        db.execute('DELETE FROM approved WHERE until < ?', (_now(),))
        db.commit()
        forget_gone(db)
        return len(rows)
    finally:
        db.close()


GONE_AFTER = 3600
GONE = '#gone'   # (settings scope: when a mailbox was first seen missing; no account has this name)


def forget_gone(db):
    """What is kept for a mailbox that was deleted, removed once it has been gone for an hour: a
    mailbox made again under the same name starts clean, and one whose settings file is missing
    for a moment (a rebuild, a restore) keeps its protection. Returns how many were removed."""
    have = {m.lower() for m, _ in mailboxes()}
    if not have:
        return 0
    known = set()
    for table in ('mfa', 'recovery', 'trust', 'approved', 'known_browsers'):
        known.update(r[0] for r in db.execute('SELECT DISTINCT mailbox FROM %s' % table))
    known.update(r[0] for r in db.execute("SELECT DISTINCT mailbox FROM resets WHERE state = 'waiting'"))
    for table in ('networks', 'holds', 'locked', 'blocked'):  # (the holds: hcp_hold, where it is in use)
        try:
            known.update(r[0] for r in db.execute('SELECT DISTINCT mailbox FROM %s' % table))
        except sqlite3.OperationalError:
            pass
    missing = {}
    for key, value in db.execute('SELECT key, value FROM settings WHERE scope = ?', (GONE,)).fetchall():
        if key in have or key not in known:
            db.execute('DELETE FROM settings WHERE scope = ? AND key = ?', (GONE, key))
        else:
            missing[key] = int(value or 0)
    now, removed = _now(), []
    for mailbox in sorted(known - have):
        if mailbox not in missing:
            db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?, ?)', (GONE, mailbox, str(now)))
        elif now - missing[mailbox] >= GONE_AFTER:
            for table in ('mfa', 'recovery', 'trust', 'approved', 'unlocked', 'codes', 'sent', 'challenges', 'known_browsers'):
                db.execute('DELETE FROM %s WHERE mailbox = ?' % table, (mailbox,))
            db.execute("UPDATE resets SET state = 'cancelled', ended_by = 'the kit: mailbox deleted', done = ? "
                       "WHERE mailbox = ? AND state = 'waiting'", (now, mailbox))
            db.execute('DELETE FROM settings WHERE scope = ? AND key = ?', (GONE, mailbox))
            try:
                import hcp_hold
                hcp_hold.forget(db, mailbox)
            except Exception:
                pass
            removed.append(mailbox)
    db.commit()
    for mailbox in removed:
        _event('mfa', mailbox, 'Authenticator and contacts removed: the mailbox no longer exists')
    return len(removed)


def reset_cancel(rid, actor='', owner=''):
    """A waiting reset stopped: by the owner (OWNER: their mailbox, from the Security page) or
    by staff who may reset."""
    db = connect()
    try:
        row = db.execute("SELECT mailbox FROM resets WHERE id = ? AND state = 'waiting'", (int(rid),)).fetchone()
        if not row or (owner and row[0] != _box(owner)):
            raise Refused('no such waiting reset')
        if not owner:
            _may(actor, 'mfa_reset', row[0])
        db.execute("UPDATE resets SET state = 'cancelled', ended_by = ?, done = ? WHERE id = ?", ('owner' if owner else (actor or 'root'), _now(), int(rid)))
        db.commit()
    finally:
        db.close()
    _event('mfa', row[0], 'Authenticator reset %d stopped by %s' % (int(rid), 'the owner' if owner else (actor or 'root')), actor=actor)
    return row[0]


def identity_code(mailbox, actor=''):
    """A code to the owner's personal email, for them to read back to the help desk."""
    mailbox = _box(mailbox)
    _may(actor, 'mfa_lift', mailbox)
    db = connect()
    try:
        row = db.execute("SELECT email FROM recovery WHERE mailbox = ? AND email != ''", (mailbox,)).fetchone()
        if not row:
            raise Refused('this mailbox has no personal email: call back the phone number on file')
        code = _new_code(db, mailbox, 'identity')
        _mail(row[0], mailbox, 'Your code for the help desk: %s' % code,
              'The help desk is checking that it is talking to the owner of the mailbox %s.\n\nRead them this code:\n\n    %s\n\n'
              'It works for 10 minutes. If you are not talking to the help desk right now, give it to nobody.' % (mailbox, code))
    finally:
        db.close()
    _event('mfa', mailbox, 'Identity code sent to the personal email', actor=actor)
    return _mask_email(row[0])


def lift(rid, actor='', check='', reason='', code='', answers=None):
    """A waiting reset done now, after an identity check. CHECK: callback (the phone number on
    file was called back), email (CODE: the one from identity_code), or questions+ either (ANSWERS
    too). Where the organization keeps the two-person rule, not by who asked for the reset; the
    main administrator is the exception."""
    reason = re.sub(r'\s+', ' ', (reason or '').strip())[:300]
    if check not in CHECKS:
        raise Refused('the identity check is one of: %s' % ', '.join(CHECKS))
    if len(reason) < 5:
        raise Refused('a reason is needed')
    db = connect()
    try:
        row = db.execute("SELECT mailbox, by FROM resets WHERE id = ? AND state = 'waiting'", (int(rid),)).fetchone()
        if not row:
            raise Refused('no such waiting reset')
        mailbox, by = row
        _may(actor, 'mfa_lift', mailbox)
        if actor:
            import hcp_secroles as roles
            if actor == by and actor != roles.root_user() and two_person(ev.owner_of(mailbox), db):
                raise Refused('a second person lifts the wait here: not who asked for the reset')
        rec = db.execute('SELECT phone FROM recovery WHERE mailbox = ?', (mailbox,)).fetchone()
        if 'callback' in check and not (rec and rec[0]):
            raise Refused('this mailbox has no phone number on file to call back')
        if 'email' in check and not _check_code(db, mailbox, 'identity', code):
            raise Refused("the owner's code isn't right, or it has expired")
        if 'questions' in check and not _check_answers(db, mailbox, answers):
            raise Refused("the answers to the security questions aren't right")
        db.execute('UPDATE resets SET due = ?, lifted_by = ?, lifted_check = ?, lifted_reason = ? WHERE id = ?',
                   (_now(), actor or 'root', check, reason, int(rid)))
        db.commit()
        _tell_owner(db, mailbox, 'The wait on your authenticator reset was lifted',
                    'The wait on the reset of the authenticator app of %s was lifted (by %s), after an identity check (%s).\n\n'
                    'If you are not in contact with the help desk right now, contact your administrator at once.'
                    % (mailbox, actor or 'an administrator', check), also_mailbox=False)
    finally:
        db.close()
    _event('mfa', mailbox, 'Reset wait lifted (reset %d; asked by %s; check: %s): %s' % (int(rid), by, check, reason), actor=actor)
    run_due()
    return mailbox


# --- for the dashboard ------------------------------------------------------------------------

def mailboxes(accounts=None):
    """[(mailbox, account)] of the server's mailboxes (ACCOUNTS: only theirs)."""
    out = []
    users = os.path.join(sec.HESTIA, 'data', 'users')
    for user in sorted(os.listdir(users)) if os.path.isdir(users) else []:
        if accounts is not None and user not in accounts:
            continue
        mail = os.path.join(users, user, 'mail')
        for name in sorted(os.listdir(mail)) if os.path.isdir(mail) else []:
            if not name.endswith('.conf') or name.endswith('.pkey.conf'):
                continue
            try:
                with open(os.path.join(mail, name), encoding='utf-8', errors='replace') as f:
                    for m in re.finditer(r"^ACCOUNT='([^']+)'", f.read(), re.M):
                        out.append(('%s@%s' % (m.group(1), name[:-5]), user))
            except OSError:
                pass
    return out


def last_signins():
    """{mailbox: when it last signed in} from the usual places (hcp_places); {} when there are none."""
    try:
        edb = ev.connect()
        try:
            return {m: ts for m, ts in edb.execute('SELECT mailbox, ts FROM last_place')}
        finally:
            edb.close()
    except Exception:
        return {}


def listing(accounts=None):
    seen = last_signins()
    db = connect()
    try:
        boxes = []
        for mailbox, account in mailboxes(accounts):
            try:
                s = status(mailbox, db)
            except Refused:
                continue
            s['ACCOUNT'] = account
            s['LAST_SIGNIN'] = int(seen.get(mailbox.lower()) or 0)    # (0: nobody signs in to it, as far as is known)
            boxes.append(s)
        want = None if accounts is None else set(accounts)
        resets = []
        for rid, mailbox, by, reason, req, due, state, done, lby, lcheck, lreason, ended in db.execute(
                'SELECT id, mailbox, by, reason, requested, due, state, done, lifted_by, lifted_check, lifted_reason, ended_by '
                'FROM resets ORDER BY id DESC LIMIT 200'):
            account = ev.owner_of(mailbox)
            if want is not None and account not in want:
                continue
            rec = db.execute('SELECT email, phone, questions FROM recovery WHERE mailbox = ?', (mailbox,)).fetchone()
            resets.append({'ID': rid, 'MAILBOX': mailbox, 'ACCOUNT': account, 'BY': by, 'REASON': reason, 'REQUESTED': req, 'DUE': due,
                           'STATE': state, 'DONE': done, 'LIFTED_BY': lby, 'LIFTED_CHECK': lcheck, 'LIFTED_REASON': lreason, 'ENDED_BY': ended,
                           'TWO_PERSON': 'on' if two_person(account, db) else 'off',
                           'HAS_EMAIL': 'yes' if rec and rec[0] else 'no', 'HAS_PHONE': 'yes' if rec and rec[1] else 'no',
                           'QUESTIONS': [q.get('q', '') for q in json.loads(rec[2] or '[]')] if rec else []})
        orgs = sorted({a for _, a in mailboxes(accounts)})
        return {'MAILBOXES': boxes, 'RESETS': resets, 'CHECKS': list(CHECKS), 'RESET_DELAY_HOURS': reset_delay(db),
                'ORGS': [{'ACCOUNT': a, 'TWO_PERSON': 'on' if two_person(a, db) else 'off'} for a in orgs],
                'LOCKED': 'yes' if get_setting('sys', 'two_person_lock', db) == 'on' else 'no'}
    finally:
        db.close()
