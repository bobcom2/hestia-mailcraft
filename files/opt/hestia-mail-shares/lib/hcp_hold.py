"""Holds: a sign-in to a mailbox that has the right password but comes from the wrong place is
stopped, and the owner is asked "This was me" or "Not me" somewhere other than that mailbox.

  a held sign-in   one network refused on one mailbox (a mail app from a network the mailbox
                   never used); everything else on the mailbox keeps working
  a mailbox hold   a sign-in from a new country, after impossible travel, from a hosting or VPN
                   network, or from an address in the security history: every sign-in that is
                   not from one of the mailbox's usual places is refused until the owner or an
                   administrator answers. Mail keeps arriving; nothing is deleted.
  the notice       to the personal email (never only to the mailbox), with both answers as
                   links to the Security page; a mailbox with nothing on file: its
                   organization's administrator is told instead, and answers in BezearOps
  This was me      the network is approved (a new country: for a trip, or for good), the hold ends
  Not me           the address is banned, the network blocked for the mailbox, every session
                   ended, and only usual places sign in until the password is changed
  guessing         10 failures from 5 or more addresses in 24 hours on one mailbox: those
                   addresses are banned for 7 days (not the ones on networks the mailbox uses:
                   that is an app of the owner's with an old password)

Three modes, for the server and per organization: off, watch (everything is decided and
recorded, nothing is refused and nobody is told), on. Mail apps ask through Dovecot's auth
policy (hcp_policy), webmail through the gate (hcp_mfa). What is usual comes from the usual
places (hcp_places); the data lives with the authenticator's (hcp_mfa.DB)."""
import glob
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time

import hcp_security as sec
import hcp_events as ev
import hcp_mfa as mfa

Refused = mfa.Refused

MODES = ('off', 'watch', 'on')
MODE_DEFAULT = 'watch'
# setting: (default, least, most)
TIMES = {
    'hold_wait_minutes': (10, 1, 120),     # a code page at a strong signal, unanswered: then the mailbox is held
    'hold_link_hours': (24, 1, 168),       # the life of the notice's links
    'hold_network_days': (90, 7, 365),     # a network stays approved this long after its last use
    'hold_trip_days': (7, 1, 30),          # "This was me" in a new country, for this trip
    'hold_lapse_days': (7, 1, 60),         # a held sign-in nobody answered
    'hold_ban_days': (7, 1, 90),           # the ban for guessing, and for "Not me"
    'guess_fails': (10, 3, 1000),
    'guess_addresses': (5, 2, 1000),
    'guess_hours': (24, 1, 168),
}
APPS = ('imap', 'pop3', 'smtp', 'dav')
APP_WORDS = {'imap': 'a mail app (IMAP)', 'pop3': 'a mail app (POP3)', 'smtp': 'a mail app (sending)', 'dav': 'a calendar or contacts app',
             'mailcraft': 'webmail', 'roundcube': 'webmail (Roundcube)', 'tachyon': 'webmail (Tachyon)'}
WORDS = dict(mfa.WORDS, new_network='a network this mailbox never used')
CHECKS = mfa.CHECKS + ('in_person',)
NOTICE_GAP = 86400            # one notice per mailbox and network a day
GUESS_REASON = 'hestia: password guessing spread over many addresses'
NOT_ME_REASON = 'hestia: the mailbox owner said "Not me"'
WATCH_KEEP = 60 * 86400
# one mailbox acted on by staff ("Act on a mailbox"): what, and the words the logs use
ACTS = ('end', 'hold', 'password', 'release', 'unask')
ACT_WORDS = {'end': 'Sessions ended', 'hold': 'Mailbox held', 'password': 'New password asked', 'release': 'Hold released',
             'unask': 'Request for a new password taken back'}
AUTO = 'the automatic response'
STAFF_HELD = ('This mailbox is held by its administrator: nobody can sign in to it until they release it. '
              'Mail sent to it keeps arriving. Ask your administrator.')
ASKED_WHY = ('The administrator asked for a new password for this mailbox. Until it is changed, only the places it usually '
             'signs in from can sign in.')
TACHYON_STORAGE = '/var/lib/tachyon/data/_data_/*/storage'
POLICY_URL = 'http://127.0.0.1:%s/?command=forget' % os.getenv('POLICY_PORT', '8793')
POLICY_SECRET = os.getenv('POLICY_SECRET', '/etc/jmap-proxy/policy.secret')
KEEP = 400 * 86400


def connect():
    db = mfa.connect()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS networks (
            mailbox TEXT NOT NULL, network TEXT NOT NULL, label TEXT DEFAULT '', first INTEGER, last INTEGER,
            how TEXT DEFAULT 'seen', actor TEXT DEFAULT '', until INTEGER, PRIMARY KEY (mailbox, network));
        CREATE TABLE IF NOT EXISTS holds (
            id INTEGER PRIMARY KEY, mailbox TEXT NOT NULL, level TEXT NOT NULL, network TEXT DEFAULT '', netlabel TEXT DEFAULT '',
            ip TEXT DEFAULT '', country TEXT DEFAULT '', place TEXT DEFAULT '', source TEXT DEFAULT '', agent TEXT DEFAULT '',
            reasons TEXT DEFAULT '[]', created INTEGER, last INTEGER, attempts INTEGER DEFAULT 1, state TEXT DEFAULT 'open',
            ended INTEGER DEFAULT 0, ended_by TEXT DEFAULT '', ended_check TEXT DEFAULT '', reason TEXT DEFAULT '',
            notified INTEGER DEFAULT 0, reminded INTEGER DEFAULT 0, told TEXT DEFAULT '[]');
        CREATE INDEX IF NOT EXISTS holds_mailbox ON holds (mailbox, state);
        CREATE TABLE IF NOT EXISTS hold_links (hash TEXT PRIMARY KEY, hold INTEGER, mailbox TEXT, exp INTEGER, used INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS blocked (
            mailbox TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, until INTEGER DEFAULT 0, hold INTEGER DEFAULT 0,
            PRIMARY KEY (mailbox, kind, value));
        CREATE TABLE IF NOT EXISTS locked (mailbox TEXT PRIMARY KEY, since INTEGER, hold INTEGER DEFAULT 0, mark TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS pending_web (
            mailbox TEXT NOT NULL, ip TEXT NOT NULL, ts INTEGER, source TEXT, agent TEXT, reasons TEXT, PRIMARY KEY (mailbox, ip));
        CREATE TABLE IF NOT EXISTS ended (mailbox TEXT PRIMARY KEY, ts INTEGER);
        CREATE TABLE IF NOT EXISTS guess_bans (
            ip TEXT NOT NULL, mailbox TEXT NOT NULL, ts INTEGER, until INTEGER, fails INTEGER DEFAULT 0, state TEXT DEFAULT 'banned',
            lifted_by TEXT DEFAULT '', PRIMARY KEY (ip, mailbox));
        CREATE TABLE IF NOT EXISTS told (mailbox TEXT NOT NULL, what TEXT NOT NULL, ts INTEGER, PRIMARY KEY (mailbox, what));
        CREATE TABLE IF NOT EXISTS staff_holds (
            mailbox TEXT PRIMARY KEY, since INTEGER, actor TEXT DEFAULT '', reason TEXT DEFAULT '', tries INTEGER DEFAULT 0, last INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS staff_acts (
            id INTEGER PRIMARY KEY, ts INTEGER, mailbox TEXT NOT NULL, what TEXT, actor TEXT DEFAULT '', reason TEXT DEFAULT '', done TEXT DEFAULT '[]');
        CREATE INDEX IF NOT EXISTS staff_acts_mailbox ON staff_acts (mailbox, ts);
    ''')
    return db


def _now():
    return int(time.time())


def _when(ts):
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(ts))


def _event(mailbox, detail, actor='', ip='', agent='', source=''):
    mfa._event('hold', mailbox, detail, actor=actor, ip=ip, agent=agent, source=source or 'kit')


# --- settings ---------------------------------------------------------------------------------

def _num(key, db):
    least, most = TIMES[key][1:]
    v = mfa.get_setting('sys', key, db)
    return max(least, min(most, int(v))) if v and v.isdigit() else TIMES[key][0]


def sys_mode(db=None):
    v = mfa.get_setting('sys', 'hold_mode', db)
    return v if v in MODES else MODE_DEFAULT


def mode(mailbox='', db=None):
    """off | watch | on for MAILBOX: its organization's own mode, else the server's. The server's
    "off" is the one switch that turns it off for everybody."""
    server = sys_mode(db)
    if server == 'off':
        return 'off'
    account = ev.owner_of(mailbox) if mailbox else ''
    own = mfa.get_setting('org:' + account, 'hold_mode', db) if account else None
    return own if own in MODES else server


def set_sys(key, value, actor=''):
    """The server's rule: hold_mode off|watch|on, or one of the times (TIMES)."""
    value = str(value).strip().lower()
    if key == 'hold_mode':
        if value not in MODES:
            raise Refused('the mode is one of: off, watch, on')
    elif key in TIMES:
        if not (value.isdigit() and TIMES[key][1] <= int(value) <= TIMES[key][2]):
            raise Refused('%s is %d to %d' % (key, TIMES[key][1], TIMES[key][2]))
    else:
        raise Refused('the setting is one of: hold_mode off|watch|on, %s' % ', '.join(sorted(TIMES)))
    if actor:
        import hcp_secroles as roles
        if actor != roles.root_user():
            raise Refused('only the main administrator changes the rules for every organization')
    db = connect()
    try:
        before = sys_mode(db)
        mfa._set(db, 'sys', key, value)
    finally:
        db.close()
    if key == 'hold_mode' and value == 'on' and before != 'on':
        seed()
    _event('', 'Holds: %s set to %s' % (key, value), actor=actor)
    return value


def set_org(account, value, actor=''):
    """An organization's own mode: off | watch | on, or default (the server's)."""
    value = str(value).strip().lower()
    if value not in MODES + ('default',):
        raise Refused('the mode is one of: off, watch, on, default')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', account or '') or not os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', account)):
        raise Refused('no such account: %s' % (account or '')[:64])
    if actor and actor != account:
        import hcp_secroles as roles
        if not (roles.is_admin(actor) and 'hold_release' in roles.caps_of(actor)):
            raise Refused("an organization's own mode is changed by its own account, or by an administrator who releases holds")
    db = connect()
    try:
        if value == 'default':
            db.execute("DELETE FROM settings WHERE scope = ? AND key = 'hold_mode'", ('org:' + account,))
            db.commit()
        else:
            mfa._set(db, 'org:' + account, 'hold_mode', value)
    finally:
        db.close()
    if value == 'on':
        seed()
    _event('', 'Holds turned %s for %s' % (value, account), actor=actor)
    return value


# --- what a sign-in is ------------------------------------------------------------------------

_ALLOWED = None


def _ours(ip):
    """An address nothing is held for: the server itself (webmail connects from there, and
    checks for itself), a private network, the administrator's own allow list."""
    global _ALLOWED
    try:
        a = ipaddress.ip_address((ip or '').strip())
    except ValueError:
        return True
    if not a.is_global:
        return True
    if _ALLOWED is None:
        nets = []
        try:
            for text in sec.decoy_conf().get('TRUSTED', '').split(','):
                n = sec._network(text) if text.strip() else None
                if n is not None:
                    nets.append(n)
        except Exception:
            pass
        _ALLOWED = nets
    return any(a.version == n.version and a in n for n in _ALLOWED)


def _net(ip):
    import hcp_places as pl
    return pl.where(ip)


def _network(net, ip):
    """(key, label) of the network an address is on: its provider and country (what a phone on
    mobile data keeps while its address changes), or the address itself when that isn't known."""
    asn, country = net.get('asn') or '', net.get('country') or ''
    if not asn:
        return 'ip:' + ip, ip
    return '%s:%s' % (asn, country or '??'), '%s%s' % (net.get('as_org') or asn, ', ' + country if country else '')


def _place(net):
    return ', '.join(x for x in (net.get('city'), net.get('region'), net.get('country')) if x) or 'an unknown place'


def _judge(mailbox, ip, agent, source):
    """What is unusual about the sign-in ({flag: words}), or None when that can't be told."""
    try:
        import hcp_places as pl
        db = pl.connect()
        try:
            return pl.judge(db, mailbox, ip, agent, _now(), source if source != 'dav' else 'imap')[0]
        finally:
            db.close()
    except Exception:
        return None


def _strong(flags, known):
    """The flags that hold a mailbox. A hosting network or a jump the owner already approved the
    network of is no news; an address seen attacking always is."""
    learning = 'learning' in flags
    out = [k for k in mfa.STRONG if k in flags and (k == 'attacked' or not learning)]
    if known:
        out = [k for k in out if k not in ('hosting', 'travel')]
    return out


def _contact(db, mailbox):
    return mfa._has_app(db, mailbox) or mfa._has_email(db, mailbox)


def _approved(db, mailbox, network):
    return bool(db.execute('SELECT 1 FROM networks WHERE mailbox = ? AND network = ? AND until > ?', (mailbox, network, _now())).fetchone())


def _approve_net(db, mailbox, network, label, how, actor='', until=0):
    now = _now()
    until = until or now + _num('hold_network_days', db) * 86400
    db.execute('INSERT INTO networks (mailbox, network, label, first, last, how, actor, until) VALUES (?, ?, ?, ?, ?, ?, ?, ?) '
               'ON CONFLICT (mailbox, network) DO UPDATE SET label = excluded.label, last = excluded.last, how = excluded.how, '
               'actor = excluded.actor, until = excluded.until', (mailbox, network, label[:120], now, now, how, actor[:64], until))


def _touch(db, mailbox, network):
    """A network in use stays approved (but one approved for a trip ends with it)."""
    now = _now()
    db.execute("UPDATE networks SET last = ?, until = CASE WHEN how = 'trip' THEN until ELSE MAX(until, ?) END WHERE mailbox = ? AND network = ?",
               (now, now + _num('hold_network_days', db) * 86400, mailbox, network))


def _is_blocked(db, mailbox, ip, network):
    now = _now()
    return bool(db.execute("SELECT 1 FROM blocked WHERE mailbox = ? AND ((kind = 'ip' AND value = ?) OR (kind = 'network' AND value = ?)) "
                           'AND (until = 0 OR until > ?)', (mailbox, ip, network, now)).fetchone())


def _mailbox_hold(db, mailbox):
    return db.execute("SELECT id FROM holds WHERE mailbox = ? AND level = 'mailbox' AND state = 'open' ORDER BY id LIMIT 1", (mailbox,)).fetchone()


def _locked(db, mailbox):
    return bool(db.execute('SELECT 1 FROM locked WHERE mailbox = ?', (mailbox,)).fetchone())


def _staff_hold(db, mailbox):
    """(since, by, reason) when staff hold MAILBOX: nobody signs in, from anywhere, in any mode."""
    return db.execute('SELECT since, actor, reason FROM staff_holds WHERE mailbox = ?', (mailbox,)).fetchone()


def _asked(db, mailbox):
    """Staff asked MAILBOX for a new password (locked, by no hold): that holds in any mode. A
    lock "Not me" set (by a hold) is the holds' own, and only theirs while they are on."""
    return bool(db.execute('SELECT 1 FROM locked WHERE mailbox = ? AND hold = 0', (mailbox,)).fetchone())


def _tried(db, mailbox):
    db.execute('UPDATE staff_holds SET tries = tries + 1, last = ? WHERE mailbox = ?', (_now(), mailbox))
    db.commit()


def _usual_app(db, mailbox, ip, agent, source):
    """Whether a mail app at IP is at one of MAILBOX's usual places (as check() tells it; yes
    when that can't be told)."""
    flags = _judge(mailbox, ip, agent, source)
    if flags is None:
        return True
    network = _network(_net(ip), ip)[0]
    known = _approved(db, mailbox, network) or not ({'new_network', 'new_country', 'learning'} & set(flags))
    return known and not _strong(flags, known)


def _usual_web(db, mailbox, ip, agent, source):
    """The same for a webmail sign-in (as web() tells it)."""
    flags = _judge(mailbox, ip, agent, source)
    if flags is None:
        return True
    network = _network(_net(ip), ip)[0]
    return not _strong(flags, False) and (not ({'new_network', 'new_country'} & set(flags)) or _approved(db, mailbox, network))


# --- holding ----------------------------------------------------------------------------------

def _record(db, state, level, mailbox, ip, net, source, agent, reasons):
    """A hold row: a new one, or one more try on the one that stands. Returns (id, new)."""
    network, label = _network(net, ip)
    now = _now()
    if state == 'open' and level == 'mailbox':
        row = db.execute("SELECT id FROM holds WHERE mailbox = ? AND level = 'mailbox' AND state = 'open' ORDER BY id LIMIT 1", (mailbox,)).fetchone()
    elif state == 'open':
        row = db.execute("SELECT id FROM holds WHERE mailbox = ? AND level = ? AND network = ? AND state = 'open'", (mailbox, level, network)).fetchone()
    else:  # (watched, noted: one a day per network)
        row = db.execute('SELECT id FROM holds WHERE mailbox = ? AND level = ? AND network = ? AND state = ? AND created > ?',
                         (mailbox, level, network, state, now - 86400)).fetchone()
    if row:
        db.execute('UPDATE holds SET attempts = attempts + 1, last = ? WHERE id = ?', (now, row[0]))
        return row[0], False
    cur = db.execute('INSERT INTO holds (mailbox, level, network, netlabel, ip, country, place, source, agent, reasons, created, last, state) '
                     'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                     (mailbox, level, network, label[:120], ip, net.get('country') or '', _place(net)[:120], source, (agent or '')[:200],
                      json.dumps(reasons), now, now, state))
    return cur.lastrowid, True


def _why(reasons):
    return ', '.join(WORDS.get(k, k) for k in reasons) or 'an unusual place'


def _hold(db, level, mailbox, ip, net, source, agent, reasons, watch):
    """The sign-in held (or, when only watching, noted as one that would have been)."""
    hid, new = _record(db, 'watched' if watch else 'open', level, mailbox, ip, net, source, agent, reasons)
    db.commit()
    if new:
        words = '%s from %s (%s): %s' % (APP_WORDS.get(source, source), _place(net), _network(net, ip)[1], _why(reasons))
        if watch:
            _event(mailbox, 'Watching only: would have held %s' % ('the mailbox' if level == 'mailbox' else 'this sign-in') + ', ' + words,
                   ip=ip, agent=agent, source=source)
        else:
            _event(mailbox, ('Mailbox held: ' if level == 'mailbox' else 'Sign-in held: ') + words, ip=ip, agent=agent, source=source)
    if not watch:
        _notify(db, hid)
    return hid


def check(mailbox, ip, source='imap', agent=''):
    """A mail or calendar app's sign-in to MAILBOX, its password right: {ALLOW: yes|no, WHY,
    HOLD}. Apps can't show a page: a sign-in that is refused looks like a wrong password to
    them, and goes through on the next try once it was approved."""
    out = {'ALLOW': 'yes', 'WHY': '', 'HOLD': 0}
    try:
        mailbox = mfa._box(mailbox)
    except Refused:
        return out        # (not a mailbox's own sign-in: the administrator's look into one)
    source = source if source in APPS else 'imap'
    db = connect()
    try:
        if _staff_hold(db, mailbox):
            _tried(db, mailbox)
            return {'ALLOW': 'no', 'WHY': 'held by the administrator', 'HOLD': 0}
        if _ours(ip):
            return out
        m = mode(mailbox, db)
        if m != 'on' and _asked(db, mailbox) and not _usual_app(db, mailbox, ip, agent, source):
            return {'ALLOW': 'no', 'WHY': 'password to be changed', 'HOLD': 0}
        if m == 'off':
            return out
        watch = m == 'watch'
        net = _net(ip)
        network, label = _network(net, ip)
        flags = _judge(mailbox, ip, agent, source)
        if flags is None:
            return out    # what is usual can't be told: nobody is held by that
        # usual: a network approved for the mailbox's apps, or one of its usual places (hcp_places)
        usual = 'new_network' not in flags and 'new_country' not in flags and 'learning' not in flags
        known = _approved(db, mailbox, network) or usual
        strong = _strong(flags, known)

        def refuse(why, hid=0):
            db.commit()
            return {'ALLOW': 'no', 'WHY': why, 'HOLD': hid}
        if not watch and _is_blocked(db, mailbox, ip, network):
            return refuse('blocked')
        if known and not strong:
            if _approved(db, mailbox, network):
                _touch(db, mailbox, network)
            else:
                _approve_net(db, mailbox, network, label, 'seen')
            db.commit()
            return out
        if not watch:
            held = _mailbox_hold(db, mailbox)
            if held or _locked(db, mailbox):
                # only the usual places while the mailbox is held, or its password is to be changed
                if held:
                    db.execute('UPDATE holds SET attempts = attempts + 1, last = ? WHERE id = ?', (_now(), held[0]))
                return refuse('mailbox held' if held else 'password to be changed', held[0] if held else 0)
        if strong:
            hid = _hold(db, 'mailbox', mailbox, ip, net, source, agent, strong, watch)
            return out if watch else refuse('mailbox held', hid)
        if 'learning' in flags:
            _approve_net(db, mailbox, network, label, 'seen')
            db.commit()
            return out
        # a network the mailbox never used, in a country it knows
        if watch:
            _hold(db, 'signin', mailbox, ip, net, source, agent, ['new_network'], True)
            _approve_net(db, mailbox, network, label, 'seen')
            db.commit()
            return out
        if not _contact(db, mailbox):
            # nobody to ask: let in, and shown to the owner in webmail and to the administrator
            hid, new = _record(db, 'noted', 'signin', mailbox, ip, net, source, agent, ['new_network'])
            _approve_net(db, mailbox, network, label, 'noted')
            db.commit()
            if new:
                _event(mailbox, 'New network, let in and noted (nothing on file to ask the owner with): %s from %s (%s)'
                       % (APP_WORDS.get(source, source), _place(net), label), ip=ip, agent=agent, source=source)
            return out
        hid = _hold(db, 'signin', mailbox, ip, net, source, agent, ['new_network'], False)
        return refuse('sign-in held', hid)
    finally:
        db.close()


def web(mailbox, ip, agent, source, gate):
    """What the holds add to the gate's answer for a webmail sign-in (GATE: hcp_mfa.gate's):
    {HELD: yes|no, HELD_WHY}. A mailbox that can prove itself (an authenticator, a personal
    email) is never refused here: the code page is its hold, and when no code comes within the
    wait, the mailbox is held and the owner told. One with nothing on file is refused."""
    out = {'HELD': 'no', 'HELD_WHY': ''}
    try:
        mailbox = mfa._box(mailbox)
    except Refused:
        return out
    db = connect()
    try:
        if _staff_hold(db, mailbox):
            _tried(db, mailbox)
            return {'HELD': 'yes', 'HELD_BY': 'staff', 'HELD_WHY': STAFF_HELD}
        asked = _asked(db, mailbox)
        if asked or _locked(db, mailbox):
            out['LOCKED'] = 'yes'      # (webmail then opens on "Change your password")
        if _ours(ip):
            return out
        m = mode(mailbox, db)
        if m != 'on' and asked and not gate.get('METHODS') and not _usual_web(db, mailbox, ip, agent, source):
            return {'HELD': 'yes', 'HELD_BY': 'password', 'HELD_WHY': ASKED_WHY}
        if m == 'off':
            return out
        watch = m == 'watch'
        if gate.get('METHODS'):
            if gate.get('ASK') == 'yes' and gate.get('STRONG') == 'yes':
                reasons = [k for k in gate.get('REASONS') or [] if k in mfa.STRONG]
                db.execute('INSERT OR IGNORE INTO pending_web VALUES (?, ?, ?, ?, ?, ?)',
                           (mailbox, ip, _now(), source, (agent or '')[:200], json.dumps(reasons)))
                db.commit()
            return out
        flags = _judge(mailbox, ip, agent, source)
        if flags is None:
            return out
        net = _net(ip)
        network, label = _network(net, ip)
        strong = _strong(flags, False)
        admin = 'Your administrator has been told and can release it.'
        if watch:
            if strong:
                _hold(db, 'mailbox', mailbox, ip, net, source, agent, strong, True)
            return out
        if _is_blocked(db, mailbox, ip, network):
            return {'HELD': 'yes', 'HELD_WHY': 'Sign-ins from this network are blocked for this mailbox. Ask your administrator.'}
        usual = not strong and (('new_network' not in flags and 'new_country' not in flags) or _approved(db, mailbox, network))
        held = _mailbox_hold(db, mailbox)
        if (held or _locked(db, mailbox)) and not usual:
            if not held:
                return {'HELD': 'yes', 'HELD_BY': 'password', 'HELD_WHY': ASKED_WHY if asked else (
                    "A sign-in to this mailbox was reported as not its owner's. Until its password is changed, "
                    'only the places it usually signs in from can sign in.')}
            db.execute('UPDATE holds SET attempts = attempts + 1, last = ? WHERE id = ?', (_now(), held[0]))
            db.commit()
            return {'HELD': 'yes', 'HELD_WHY': 'This mailbox is held after an unusual sign-in: only its usual places can sign in. ' + admin}
        if strong:
            _hold(db, 'mailbox', mailbox, ip, net, source, agent, strong, False)
            return {'HELD': 'yes', 'HELD_WHY': 'This sign-in is held: it comes from %s. %s' % (_why(strong), admin)}
        if 'new_network' in flags and 'learning' not in flags:
            hid, new = _record(db, 'noted', 'signin', mailbox, ip, net, source, agent, ['new_network'])
            db.commit()
            if new:
                _event(mailbox, 'New network, let in and noted (nothing on file to ask the owner with): webmail from %s (%s)'
                       % (_place(net), label), ip=ip, agent=agent, source=source)
        return out
    finally:
        db.close()


def proved(mailbox, ip, agent=''):
    """A webmail sign-in from IP gave a right code: it is the owner. Nothing waits for that
    address any more, and a hold that address set off is answered "This was me"."""
    try:
        mailbox = mfa._box(mailbox)
    except Refused:
        return
    db = connect()
    try:
        db.execute('DELETE FROM pending_web WHERE mailbox = ? AND ip = ?', (mailbox, ip))
        rows = db.execute("SELECT * FROM holds WHERE mailbox = ? AND ip = ? AND state = 'open'", (mailbox, ip)).fetchall()
        cols = [c[1] for c in db.execute('PRAGMA table_info(holds)')]
        db.commit()
        for row in rows:
            _approve(db, dict(zip(cols, row)), 'owner', None, 'a code given in webmail from that address', ip=ip, agent=agent)
    finally:
        db.close()


# --- the notice -------------------------------------------------------------------------------

def _send_html(to, sender, subject, text, page):
    """(Replaced in tests.)"""
    from email.message import EmailMessage
    import subprocess
    msg = EmailMessage()
    msg['From'] = 'Mail security <%s>' % sender
    msg['To'] = to
    msg['Subject'] = subject
    msg['Auto-Submitted'] = 'auto-generated'
    msg.set_content(text)
    msg.add_alternative(page, subtype='html')
    subprocess.run(['/usr/sbin/sendmail', '-f', sender, to], input=msg.as_bytes(), timeout=30, check=False)


def _tell_account(user, title, page):
    """The panel's bell and the account's email. (Replaced in tests.)"""
    import hcp_respond as rs
    rs._tell(user, title, page)


def _link(db, hid, mailbox):
    token = secrets.token_urlsafe(32)
    db.execute('INSERT INTO hold_links VALUES (?, ?, ?, ?, 0)',
               (hashlib.sha256(token.encode()).hexdigest(), hid, mailbox, _now() + _num('hold_link_hours', db) * 3600))
    return token


def _token_ok(db, hid, mailbox, token):
    if not token or not isinstance(token, str) or len(token) > 200:
        return False
    row = db.execute('SELECT 1 FROM hold_links WHERE hash = ? AND hold = ? AND mailbox = ? AND exp > ? AND used = 0',
                     (hashlib.sha256(token.encode()).hexdigest(), hid, mailbox, _now())).fetchone()
    return bool(row)


def _row(db, hid):
    cols = [c[1] for c in db.execute('PRAGMA table_info(holds)')]
    row = db.execute('SELECT * FROM holds WHERE id = ?', (int(hid),)).fetchone()
    return dict(zip(cols, row)) if row else None


BUTTON = ('display:inline-block;padding:11px 20px;margin:4px 8px 4px 0;border-radius:6px;font:600 15px system-ui,sans-serif;'
          'text-decoration:none;')


def _notify(db, hid, reminder=False):
    """The owner asked about hold HID at their personal email, with both answers; with no
    personal email, the organization's administrator told instead. Never the mailbox alone, and
    one notice per mailbox and network a day."""
    h = _row(db, hid)
    if not h or h['state'] != 'open':
        return []
    now = _now()
    if not reminder:
        last = db.execute('SELECT MAX(notified) FROM holds WHERE mailbox = ? AND network = ?', (h['mailbox'], h['network'])).fetchone()[0] or 0
        if now - last < NOTICE_GAP:
            return []
    mailbox = h['mailbox']
    reasons = json.loads(h['reasons'] or '[]')
    what = 'Your mailbox %s is held' % mailbox if h['level'] == 'mailbox' else 'A sign-in to your mailbox %s was held' % mailbox
    facts = [('When', _when(h['created'])), ('Where', h['place']), ('Network', h['netlabel']), ('Address', h['ip']),
             ('With', APP_WORDS.get(h['source'], h['source'])), ('Why', _why(reasons))]
    told = []
    row = db.execute("SELECT email FROM recovery WHERE mailbox = ? AND email != ''", (mailbox,)).fetchone()
    if row:
        token = _link(db, hid, mailbox)
        base = '%s#hold=%d.%s' % (mfa.page_url(mailbox), hid, token)
        me, no = base + '&answer=me', base + '&answer=no'
        hours = _num('hold_link_hours', db)
        rest = ('Until you answer, only the places this mailbox usually signs in from can open it. Mail keeps arriving.'
                if h['level'] == 'mailbox' else 'Everything else on the mailbox keeps working.')
        text = ('%s%s.\n\n%s\n\n%s\n\nThis was me:\n  %s\n\nNot me:\n  %s\n\n'
                'The links work once, for %d hours, and ask you to sign in. If the app asks for your password again, '
                "don't change it: answer here and the app connects by itself.\n\nIf it was not you, someone has your password."
                % (what, ' (a reminder)' if reminder else '', '\n'.join('  %-8s %s' % (k + ':', v) for k, v in facts), rest, me, no, hours))
        e = html.escape
        page = ('<div style="font:15px/1.5 system-ui,sans-serif;color:#1c2430;max-width:560px">'
                '<p style="font-size:17px;font-weight:600;margin:0 0 12px">%s%s.</p>'
                '<table style="border-collapse:collapse;margin:0 0 14px">%s</table><p>%s</p>'
                '<p><a href="%s" style="%sbackground:#1f6f43;color:#fff">This was me</a>'
                '<a href="%s" style="%sbackground:#b3261e;color:#fff">Not me</a></p>'
                '<p style="color:#5b6573;font-size:13px">The buttons work once, for %d hours, and ask you to sign in. '
                "If the app asks for your password again, don't change it: answer here and the app connects by itself. "
                'If it was not you, someone has your password.</p></div>'
                % (e(what), ' (a reminder)' if reminder else '',
                   ''.join('<tr><td style="padding:2px 14px 2px 0;color:#5b6573">%s</td><td style="padding:2px 0">%s</td></tr>' % (e(k), e(v))
                           for k, v in facts),
                   e(rest), e(me), BUTTON, e(no), BUTTON, hours))
        try:
            _send_html(row[0], 'postmaster@' + mailbox.rpartition('@')[2], what, text, page)
            told.append('personal email')
        except Exception:
            pass
    if not told:
        # nobody to ask but the organization's administrator
        import hcp_secroles as roles
        e = html.escape
        page = ('<p>%s, and it has no authenticator or personal email to ask its owner with.</p><p>%s</p>'
                '<p>Approve or block it in BezearOps → Held sign-ins.</p>'
                % (e(what.replace('Your mailbox', 'The mailbox').replace('to your mailbox', 'to the mailbox')),
                   '<br>'.join('%s: %s' % (e(k), e(v)) for k, v in facts)))
        for who in sorted({u for u in (ev.owner_of(mailbox), roles.root_user()) if u}):
            try:
                _tell_account(who, 'Security: a mailbox sign-in is held', page)
                told.append('administrator (%s)' % who)
            except Exception:
                pass
    db.execute('UPDATE holds SET notified = ?, reminded = CASE WHEN ? THEN ? ELSE reminded END, told = ? WHERE id = ?',
               (now, 1 if reminder else 0, now, json.dumps(told), hid))
    db.commit()
    _event(mailbox, '%s sent for hold %d: %s' % ('Reminder' if reminder else 'Notice', hid, ', '.join(told) or 'nobody could be told'))
    return told


# --- the answers ------------------------------------------------------------------------------

def _policy_forget(mailbox):
    """The mail apps' door (hcp_policy) remembers for ten minutes whom it let by: told to forget
    MAILBOX, so what was just decided holds from its next sign-in on. (Replaced in tests.)"""
    import base64
    import urllib.request
    try:
        with open(POLICY_SECRET, encoding='utf-8') as f:
            key = f.read().strip()
        if not key:
            return False
        req = urllib.request.Request(POLICY_URL, data=json.dumps({'login': mailbox}).encode(), method='POST', headers={
            'Authorization': 'Basic ' + base64.b64encode(key.encode()).decode(), 'Content-Type': 'application/json'})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


def _tachyon_end(mailbox, storage=None):
    """Tachyon keeps each session (and each "remember me") as a file in the mailbox's folder:
    removed, the session is over at its next request. Returns how many."""
    name, _, domain = mailbox.rpartition('@')
    if not name or not domain or name in ('.', '..') or domain in ('.', '..') or any(c in mailbox for c in '/\\\0'):
        return 0
    n = 0
    for root in glob.glob(storage or TACHYON_STORAGE):
        for sub in ('.sessions', '.sign_me'):
            folder = os.path.join(root, domain, name, sub)
            try:
                names = os.listdir(folder)
            except OSError:
                continue
            for f in names:
                path = os.path.join(folder, f)
                try:
                    if os.path.isfile(path) and not os.path.islink(path):
                        os.unlink(path)
                        n += 1
                except OSError:
                    pass
    return n


def _end_sessions(db, mailbox):
    """Every webmail session of MAILBOX ends (the proxy asks what ended: op ended; Tachyon's are
    removed), the mail apps' door forgets whom it let by, and its mail apps' connections are
    dropped (in that order: an app that reconnects at once is asked about again)."""
    db.execute('INSERT OR REPLACE INTO ended VALUES (?, ?)', (mailbox, _now()))
    db.commit()
    for step in (lambda: _policy_forget(mailbox), lambda: _tachyon_end(mailbox), lambda: sec._run(['doveadm', 'kick', mailbox], 30)):
        try:
            step()
        except Exception:
            pass


def _pw_mark(mailbox):
    """A mark of MAILBOX's password as it stands (to see when it was changed), '' when unknown."""
    name, _, domain = mailbox.rpartition('@')
    try:
        with open('/etc/exim4/domains/%s/passwd' % domain, encoding='utf-8', errors='replace') as f:
            for line in f:
                if line.startswith(name + ':'):
                    return hashlib.sha256(line.split(':')[1].encode()).hexdigest()
    except (OSError, IndexError):
        pass
    return ''


def _approve(db, h, by, days, reason, check='', ip='', agent=''):
    """"This was me" for hold H: its network approved; a new country allowed for DAYS (None: the
    trip's default, 0: for good); the hold, and the others the same network set off, ended."""
    import hcp_places as pl
    mailbox, now = h['mailbox'], _now()
    reasons = json.loads(h['reasons'] or '[]')
    until, how = 0, 'owner' if by == 'owner' else 'staff'
    if 'new_country' in reasons and h['country']:
        days = _num('hold_trip_days', db) if days is None else max(0, min(int(days), TIMES['hold_trip_days'][2]))
        until = now + days * 86400 if days else 0
        try:
            pl.allow(mailbox, 'country', h['country'], actor=by, until=until)
        except ValueError:
            pass
        how = 'trip' if until else how
    if h['network']:
        _approve_net(db, mailbox, h['network'], h['netlabel'], how, actor=by, until=until)
    db.execute("UPDATE holds SET state = 'approved', ended = ?, ended_by = ?, ended_check = ?, reason = ? "
               "WHERE mailbox = ? AND state IN ('open', 'noted') AND (id = ? OR network = ?)",
               (now, by, check, reason[:300], mailbox, h['id'], h['network']))
    db.execute('UPDATE hold_links SET used = 1 WHERE hold = ?', (h['id'],))
    db.execute('DELETE FROM pending_web WHERE mailbox = ? AND ip = ?', (mailbox, h['ip']))
    db.commit()
    _event(mailbox, 'This was me (hold %d, by %s): %s approved%s%s' % (
        h['id'], by, h['netlabel'] or h['ip'],
        ', %s allowed %s' % (h['country'], 'until ' + _when(until) if until else 'for good') if 'new_country' in reasons and h['country'] else '',
        ': ' + reason if reason else ''), actor='' if by == 'owner' else by, ip=ip, agent=agent)


def _block(db, h, by, reason, ip='', agent=''):
    """"Not me" for hold H: the address banned, its network blocked for the mailbox (unless the
    mailbox uses that network itself), trusted devices and approved addresses forgotten, every
    session ended, and only usual places let in until the password is changed."""
    mailbox, now = h['mailbox'], _now()
    days = _num('hold_ban_days', db)
    done = []
    own = db.execute("SELECT how FROM networks WHERE mailbox = ? AND network = ?", (mailbox, h['network'])).fetchone()
    same = bool(h['ip']) and h['ip'] == (ip or '').strip()
    if same:
        # (whoever answers is at that very address: blocking it, or its network, would shut them
        # out of changing the password. It stays a place the mailbox may sign in from.)
        done.append('%s is the address this answer came from: not blocked' % h['ip'])
        _approve_net(db, mailbox, h['network'], h['netlabel'], 'noted')
    elif h['ip']:
        db.execute("INSERT OR REPLACE INTO blocked VALUES (?, 'ip', ?, ?, ?)", (mailbox, h['ip'], now + days * 86400, h['id']))
        # banned for the whole server only when nobody here uses that network: not this mailbox,
        # and no other one (an office or a provider whose other customers would be cut off with it)
        shared = (own and own[0] != 'noted') or db.execute(
            "SELECT 1 FROM networks WHERE network = ? AND mailbox != ? AND how != 'noted' AND until > ? LIMIT 1", (h['network'], mailbox, now)).fetchone()
        try:
            if shared:
                done.append('%s blocked for this mailbox for %d days (its network is used by mailboxes here: not banned for the server)' % (h['ip'], days))
            elif sec._bannable(h['ip']) and not _ours(h['ip']) and sec._ban(h['ip'], days * 86400, NOT_ME_REASON):
                done.append('%s banned for %d days' % (h['ip'], days))
        except Exception:
            pass
    if h['network'] and not same and (not own or own[0] == 'noted'):
        db.execute('DELETE FROM networks WHERE mailbox = ? AND network = ?', (mailbox, h['network']))
        db.execute("INSERT OR REPLACE INTO blocked VALUES (?, 'network', ?, 0, ?)", (mailbox, h['network'], h['id']))
        done.append('%s blocked for this mailbox' % (h['netlabel'] or h['network']))
    db.execute("UPDATE holds SET state = 'blocked', ended = ?, ended_by = ?, reason = ? WHERE id = ?", (now, by, reason[:300], h['id']))
    db.execute('UPDATE hold_links SET used = 1 WHERE hold = ?', (h['id'],))
    db.execute('DELETE FROM pending_web WHERE mailbox = ?', (mailbox,))
    db.execute('INSERT OR IGNORE INTO locked VALUES (?, ?, ?, ?)', (mailbox, now, h['id'], _pw_mark(mailbox)))
    db.commit()
    mfa.not_me(mailbox, ip, agent)
    _end_sessions(db, mailbox)
    done += ['every session ended', 'only usual places sign in until the password is changed']
    what = 'Not me (hold %d, by %s): %s' % (h['id'], by, '; '.join(done)) + (': ' + reason if reason else '')
    _event(mailbox, what, actor='' if by == 'owner' else by, ip=ip, agent=agent)
    body = ('A sign-in to your mailbox %s was answered "Not me"%s.\n\n  When:    %s\n  Where:   %s\n  Network: %s\n\n'
            'Whoever it was has your password. Change it now on the Security page:\n  %s\n\n'
            'Until it is changed, only the places this mailbox usually signs in from can open it.'
            % (mailbox, '' if by == 'owner' else ' by your administrator', _when(h['created']), h['place'], h['netlabel'], mfa.page_url(mailbox)))
    mfa._tell_owner(db, mailbox, 'Change the password of %s' % mailbox, body)
    # the organization's administrator, and the automatic response's list
    try:
        import hcp_respond as rs
        account = ev.owner_of(mailbox)
        rdb = rs.connect()
        try:
            with rdb:
                rdb.execute('INSERT INTO incidents (ts, trigger, user, ip, what, action, done, held, key) VALUES (?,?,?,?,?,?,?,?,?)',
                            (now, 'signin', account, h['ip'], ('Mailbox %s: a sign-in from %s (%s) was answered "Not me" by %s'
                                                               % (mailbox, h['place'], h['netlabel'], by))[:300],
                             'end', json.dumps(done), '[]', 'hold-%d' % h['id']))
        finally:
            rdb.close()
        import hcp_secroles as roles
        page = '<p>%s</p><p>Done: %s.</p>' % (html.escape('Mailbox %s: a sign-in from %s (%s) was answered "Not me" by %s.'
                                                          % (mailbox, h['place'], h['netlabel'], by)), html.escape('; '.join(done)))
        for who in sorted({u for u in (account, roles.root_user()) if u}):
            _tell_account(who, 'Security: a mailbox owner said "Not me"', page)
    except Exception:
        pass
    return done


def owner_answer(mailbox, hid, what, ip='', agent='', token='', days=None):
    """The owner's answer to hold HID, from the Security page: WHAT me | no. "This was me" needs
    more than the password, which whoever was held has too: a fresh code from the authenticator
    app, or with no app the link sent to the personal email (TOKEN) or a code sent there. A
    mailbox with nothing on file can only say "Not me": its administrator approves."""
    mailbox = mfa._box(mailbox)
    if what not in ('me', 'no'):
        raise Refused('the answer is: me, or no')
    db = connect()
    try:
        h = _row(db, hid) if str(hid).isdigit() else None
        if not h or h['mailbox'] != mailbox or h['state'] not in ('open', 'noted'):
            raise Refused('that sign-in is not waiting for an answer any more')
        if what == 'no':
            return {'DONE': _block(db, h, 'owner', '', ip, agent), 'ENDED': 'yes'}
        if h['state'] == 'noted':
            db.execute("UPDATE holds SET state = 'approved', ended = ?, ended_by = 'owner' WHERE id = ?", (_now(), h['id']))
            if h['network']:
                _approve_net(db, mailbox, h['network'], h['netlabel'], 'owner')   # (no longer only "noted": the owner said so)
            db.commit()
            _event(mailbox, 'This was me (hold %d, by owner): %s kept' % (h['id'], h['netlabel']), ip=ip, agent=agent)
            return {'DONE': [], 'ENDED': 'no'}
        if mfa._has_app(db, mailbox):
            mfa._need_unlocked(db, mailbox, ip)
        elif mfa._has_email(db, mailbox):
            if not _token_ok(db, h['id'], mailbox, token):
                mfa._need_unlocked(db, mailbox, ip)
        else:
            raise Refused('with no authenticator app and no personal email on file, your administrator approves this')
        _approve(db, h, 'owner', days, '', ip=ip, agent=agent)
        return {'DONE': [], 'ENDED': 'no'}
    finally:
        db.close()


def staff_answer(hid, what, actor='', reason='', check=''):
    """An administrator's (or the help desk's) answer to hold HID: approve | block | release.
    approve: "This was me", after checking who is asking (CHECK: how); block: "Not me";
    release: the hold ended with nothing approved. ACTOR needs "Release held sign-ins"."""
    reason = (reason or '').strip()
    if what not in ('approve', 'block', 'release'):
        raise Refused('the action is one of: approve, block, release')
    if len(reason) < 3:
        raise Refused('a reason is needed')
    db = connect()
    try:
        h = _row(db, hid) if str(hid).isdigit() else None
        if not h or h['state'] not in ('open', 'noted'):
            raise Refused('that sign-in is not waiting for an answer any more')
        mfa._may(actor, 'hold_release', h['mailbox'])
        by = actor or 'root'
        if what == 'approve':
            if check not in CHECKS:
                raise Refused('say how you checked who is asking: %s' % ', '.join(CHECKS))
            _approve(db, h, by, None, reason, check)
            mfa._tell_owner(db, h['mailbox'], 'A held sign-in to %s was approved' % h['mailbox'],
                            'The sign-in to your mailbox %s from %s (%s) on %s was approved by %s.\n\nIf you did not ask for that, '
                            'tell your administrator and change your password:\n  %s'
                            % (h['mailbox'], h['place'], h['netlabel'], _when(h['created']), by, mfa.page_url(h['mailbox'])))
        elif what == 'block':
            _block(db, h, by, reason)
        else:
            db.execute("UPDATE holds SET state = 'released', ended = ?, ended_by = ?, reason = ? WHERE id = ?", (_now(), by, reason[:300], h['id']))
            db.commit()
            _event(h['mailbox'], 'Hold %d released by %s, nothing approved: %s' % (h['id'], by, reason), actor=actor)
        return h['mailbox']
    finally:
        db.close()


def unlock(mailbox, actor='', reason=''):
    """MAILBOX no longer kept to its usual places (after "Not me"): its password was changed
    some other way. ACTOR needs "Release held sign-ins"."""
    mailbox = mfa._box(mailbox)
    if len((reason or '').strip()) < 3:
        raise Refused('a reason is needed')
    mfa._may(actor, 'hold_release', mailbox)
    db = connect()
    try:
        if not _locked(db, mailbox):
            raise Refused('that mailbox is not waiting for a new password')
        _unlock(db, mailbox, 'by %s: %s' % (actor or 'root', reason.strip()), actor)
    finally:
        db.close()


def _unlock(db, mailbox, how, actor=''):
    db.execute('DELETE FROM locked WHERE mailbox = ?', (mailbox,))
    db.execute("DELETE FROM blocked WHERE mailbox = ? AND kind = 'network'", (mailbox,))
    db.commit()
    _event(mailbox, 'Sign-ins from new places are possible again (%s)' % how, actor=actor)


# --- one mailbox, acted on by staff ------------------------------------------------------------

OWNER_NOTE = {
    'end': ('Your mailbox %(box)s was signed out everywhere',
            'Your administrator signed your mailbox %(box)s out everywhere on %(when)s: every webmail session and mail app.\n\n'
            'Your password is the same: sign in again with it.\n\nIf you do not know why, ask your administrator.'),
    'hold': ('Your mailbox %(box)s is held',
             'Your administrator has held your mailbox %(box)s since %(when)s: nobody can sign in to it, from anywhere, until they '
             'release it.\n\nMail sent to you keeps arriving and will be there when it is released.\n\nAsk your administrator.'),
    'password': ('Set a new password for %(box)s',
                 'Your administrator asks you to set a new password for your mailbox %(box)s (%(when)s).\n\nChange it on the '
                 'Security page:\n  %(page)s\n\nEvery webmail session and mail app was signed out. Until the password is changed, '
                 'only the places this mailbox usually signs in from can open it.'),
    'release': ('Your mailbox %(box)s is no longer held',
                'Your administrator released your mailbox %(box)s on %(when)s: you can sign in again, with the same password.'),
    'unask': ('No new password needed for %(box)s',
              'Your administrator took back the request for a new password for your mailbox %(box)s (%(when)s): it can sign in '
              'from new places again.'),
}


def _exists(mailbox, account):
    """Whether MAILBOX is one of ACCOUNT's mailboxes (its domain being theirs is not enough)."""
    return bool(account) and mailbox in {box.lower() for box, _ in mfa.mailboxes([account])}


def staff_act(mailbox, what, actor='', reason='', auto=False):
    """MAILBOX alone acted on: end (its sessions), hold (nobody signs in to it until release),
    password (a new one asked: only its usual places until then), release (the hold), unask (the
    request for a password). ACTOR needs "Act on a mailbox", and unless an administrator only
    acts on their own account's; AUTO: the automatic response's own. Whatever the holds' mode
    is. The owner is told at the personal email, the account and the main administrator too.
    Returns {MAILBOX, DONE, TOLD}."""
    mailbox = mfa._box(mailbox)
    if what not in ACTS:
        raise Refused('pick one of: %s' % ', '.join(ACTS))
    reason = re.sub(r'\s+', ' ', (reason or '').strip())[:300]
    if len(reason) < 5:
        raise Refused('say why, in a few words: it is recorded with your name')
    if not auto:
        mfa._may(actor, 'mailbox_act', mailbox)
    account = ev.owner_of(mailbox)
    if not _exists(mailbox, account):
        raise Refused('this mailbox is not known here')
    by = AUTO if auto else (actor or 'root')
    db = connect()
    try:
        now = _now()
        held, asked = _staff_hold(db, mailbox), _asked(db, mailbox)
        if what == 'end':
            _end_sessions(db, mailbox)
            done = ['every session ended']
        elif what == 'hold':
            if held:
                raise Refused('that mailbox is held already (by %s, since %s)' % (held[1] or 'root', _when(held[0])))
            db.execute('INSERT INTO staff_holds (mailbox, since, actor, reason) VALUES (?, ?, ?, ?)', (mailbox, now, by, reason))
            db.commit()
            _end_sessions(db, mailbox)
            done = ['held: nobody signs in until it is released', 'every session ended']
        elif what == 'password':
            if asked:
                raise Refused('that mailbox is asked for a new password already')
            db.execute('INSERT OR REPLACE INTO locked VALUES (?, ?, 0, ?)', (mailbox, now, _pw_mark(mailbox)))
            db.commit()
            _end_sessions(db, mailbox)
            done = ['a new password asked: only its usual places sign in until it is changed', 'every session ended']
        elif what == 'release':
            if not held:
                raise Refused('that mailbox is not held')
            db.execute('DELETE FROM staff_holds WHERE mailbox = ?', (mailbox,))
            db.commit()
            done = ['the hold released: it can sign in again']
        else:
            if not asked:
                raise Refused('that mailbox was not asked for a new password')
            _unlock(db, mailbox, 'the request was taken back by %s' % by, '' if auto else actor)
            done = ['the request for a new password taken back']
        db.execute('INSERT INTO staff_acts (ts, mailbox, what, actor, reason, done) VALUES (?, ?, ?, ?, ?, ?)',
                   (now, mailbox, what, by, reason, json.dumps(done)))
        db.commit()
        if what in ('release', 'unask'):
            _policy_forget(mailbox)     # (a mail app refused a moment ago is not kept out by what was remembered)
        _event(mailbox, '%s (by %s): %s' % (ACT_WORDS[what], by, reason), actor='' if auto else actor)
        # the owner: at the personal email (a note in the mailbox alone tells nobody who can't open it)
        told = []
        try:
            subject, body = OWNER_NOTE[what]
            words = {'box': mailbox, 'when': _when(now), 'page': mfa.page_url(mailbox)}
            got = mfa._tell_owner(db, mailbox, subject % words, body % words, also_mailbox=what != 'hold')
            if 'personal email' in got:
                told.append("the owner's personal email")
            elif got:
                told.append('a note in the mailbox (no personal email on file)')
        except Exception:
            pass
        if not auto:
            try:
                import hcp_secroles as roles
                page = '<p>%s</p><p>Done: %s.</p><p>Why: %s</p>' % (
                    html.escape('Mailbox %s: %s by %s.' % (mailbox, ACT_WORDS[what].lower(), by)), html.escape('; '.join(done)), html.escape(reason))
                for who in sorted({u for u in (account, roles.root_user()) if u and u != actor}):
                    _tell_account(who, 'Security: a mailbox was acted on', page)
                    told.append(who)
            except Exception:
                pass
        return {'MAILBOX': mailbox, 'ACCOUNT': account, 'DONE': done, 'TOLD': told}
    finally:
        db.close()


def _connected(mailbox):
    """How many mail app connections MAILBOX has open now (None when that can't be told)."""
    try:
        code, out, _ = sec._run(['doveadm', 'who', '-1', mailbox], 15)
        if code != 0:
            return None
        return len([x for x in out.splitlines()[1:] if x.strip()])
    except Exception:
        return None


def state(mailbox, accounts=None):
    """For BezearOps' mailbox panel and v-list-mailbox-state: what staff did to MAILBOX and how
    it stands. ACCOUNTS: only a mailbox of one of these accounts."""
    mailbox = mfa._box(mailbox)
    account = ev.owner_of(mailbox)
    if not _exists(mailbox, account) or (accounts is not None and account not in set(accounts)):
        raise Refused('this mailbox is not known here')
    db = connect()
    try:
        held = db.execute('SELECT since, actor, reason, tries, last FROM staff_holds WHERE mailbox = ?', (mailbox,)).fetchone()
        lock = db.execute('SELECT since, hold FROM locked WHERE mailbox = ?', (mailbox,)).fetchone()
        acts = [{'ID': i, 'TS': ts, 'WHAT': what, 'WORDS': ACT_WORDS.get(what, what), 'BY': by, 'REASON': reason, 'DONE': json.loads(done or '[]')}
                for i, ts, what, by, reason, done in db.execute(
                    'SELECT id, ts, what, actor, reason, done FROM staff_acts WHERE mailbox = ? ORDER BY id DESC LIMIT 50', (mailbox,))]
        waiting = db.execute("SELECT COUNT(*) FROM holds WHERE mailbox = ? AND state = 'open'", (mailbox,)).fetchone()[0]
        return {'MAILBOX': mailbox, 'ACCOUNT': account, 'MODE': mode(mailbox, db),
                'HELD': 'yes' if held else 'no', 'HELD_SINCE': held[0] if held else 0, 'HELD_BY': held[1] if held else '',
                'HELD_REASON': held[2] if held else '', 'HELD_TRIES': held[3] if held else 0, 'HELD_LAST': held[4] if held else 0,
                'ASKED': 'yes' if lock and not lock[1] else 'no', 'LOCKED': 'yes' if lock else 'no', 'LOCKED_SINCE': lock[0] if lock else 0,
                'EMAIL': 'yes' if mfa._has_email(db, mailbox) else 'no', 'APP': 'yes' if mfa._has_app(db, mailbox) else 'no',
                'WAITING': waiting, 'CONNECTED': _connected(mailbox), 'ACTS': acts}
    finally:
        db.close()


# --- the password -----------------------------------------------------------------------------

def _change_password(account, domain, name, path):
    """(Replaced in tests.)"""
    return sec._run([os.path.join(sec.HESTIA, 'bin', 'v-change-mail-account-password'), account, domain, name, path], 60)


def set_password(mailbox, new, ip='', agent='', token='', hid=0):
    """The owner's new password, from the Security page. Needs a fresh code once anything
    protects the mailbox (or the notice's link, with no authenticator app). Every session ends."""
    mailbox = mfa._box(mailbox)
    if not isinstance(new, str) or not 10 <= len(new) <= 128:
        raise Refused('the password is 10 to 128 characters long')
    if any(ord(c) < 32 or ord(c) == 127 for c in new) or new != new.strip():
        raise Refused("the password can't start or end with a space, or hold line breaks")
    if not (re.search(r'[A-Za-z]', new) and re.search(r'[^A-Za-z]', new)):
        raise Refused('the password needs letters and at least one digit or sign')
    name, _, domain = mailbox.rpartition('@')
    if new.lower() in (mailbox, name.lower()):
        raise Refused("the password can't be the address")
    account = ev.owner_of(mailbox)
    if not account:
        raise Refused('this mailbox is not known here')
    db = connect()
    try:
        if not (not mfa._has_app(db, mailbox) and _token_ok(db, int(hid or 0), mailbox, token)):
            mfa._need_unlocked(db, mailbox, ip)
        # (Hestia reads a password only from a temp file named as its own are: /tmp/hst.<letters and digits>)
        path = os.path.join('/tmp' if os.path.isdir('/tmp') else tempfile.gettempdir(), 'hst.' + secrets.token_hex(12))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.write(new + '\n')
            os.chmod(path, 0o600)
            code, out, err = _change_password(account, domain, name, path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        if code != 0:
            raise Refused('the password could not be changed%s' % (': ' + (err or out).strip()[:120] if (err or out).strip() else ''))
        was = _locked(db, mailbox)
        if was:
            _unlock(db, mailbox, 'the owner changed the password')
        _end_sessions(db, mailbox)
        mfa._event('mfa', mailbox, 'Password changed by the owner on the Security page', ip=ip, agent=agent)
        mfa._tell_owner(db, mailbox, 'The password of %s was changed' % mailbox,
                        'The password of your mailbox %s was changed on the Security page, on %s.\n\nEvery webmail session and mail app '
                        'was signed out: sign in again with the new password.\n\nIf you did not change it, tell your administrator now.'
                        % (mailbox, _when(_now())))
        return {'DONE': True, 'ENDED': 'yes'}
    finally:
        db.close()


def ended(since=0):
    """The mailboxes whose sessions were ended at or after SINCE: {mailbox: when}. (The proxy
    asks every minute, and ends the sessions it holds.)"""
    db = connect()
    try:
        return {m: ts for m, ts in db.execute('SELECT mailbox, ts FROM ended WHERE ts >= ?', (int(since or 0),))}
    finally:
        db.close()


# --- what the owner sees ----------------------------------------------------------------------

def _public(h):
    return {'ID': h['id'], 'MAILBOX': h['mailbox'], 'LEVEL': h['level'], 'NETWORK': h['network'], 'NETLABEL': h['netlabel'], 'IP': h['ip'],
            'COUNTRY': h['country'], 'PLACE': h['place'], 'SOURCE': h['source'], 'CLIENT': APP_WORDS.get(h['source'], h['source']),
            'REASONS': json.loads(h['reasons'] or '[]'), 'WHY': _why(json.loads(h['reasons'] or '[]')), 'CREATED': h['created'],
            'LAST': h['last'], 'ATTEMPTS': h['attempts'], 'STATE': h['state'], 'ENDED': h['ended'], 'ENDED_BY': h['ended_by'],
            'CHECK': h['ended_check'], 'REASON': h['reason'], 'TOLD': json.loads(h['told'] or '[]')}


def mine(mailbox, token='', hid=0):
    """For the owner's Security page: the sign-ins waiting for an answer, the networks approved
    for mail apps, and whether a new password is waited for. HOW says what "This was me" needs:
    code (a fresh code first), link (the notice's link is enough), admin (the administrator)."""
    mailbox = mfa._box(mailbox)
    db = connect()
    try:
        cols = [c[1] for c in db.execute('PRAGMA table_info(holds)')]
        rows = [dict(zip(cols, r)) for r in db.execute(
            "SELECT * FROM holds WHERE mailbox = ? AND (state = 'open' OR (state = 'noted' AND created > ?)) ORDER BY id DESC LIMIT 50",
            (mailbox, _now() - 14 * 86400))]
        app, email = mfa._has_app(db, mailbox), mfa._has_email(db, mailbox)
        linked = bool(hid) and _token_ok(db, int(hid), mailbox, token)
        nets = [{'NETWORK': n, 'LABEL': label, 'FIRST': first, 'LAST': last, 'HOW': how, 'UNTIL': until}
                for n, label, first, last, how, until in db.execute(
                    'SELECT network, label, first, last, how, until FROM networks WHERE mailbox = ? AND until > ? ORDER BY last DESC', (mailbox, _now()))]
        return {'MODE': mode(mailbox, db), 'HOLDS': [_public(h) for h in rows], 'NETWORKS': nets,
                'LOCKED': 'yes' if _locked(db, mailbox) else 'no', 'LOCKED_BY': 'staff' if _asked(db, mailbox) else 'owner',
                'HOW': 'code' if app else ('link' if linked else 'code') if email else 'admin',
                'LINKED': 'yes' if linked else 'no', 'TRIP_DAYS': _num('hold_trip_days', db), 'TRIP_MOST': TIMES['hold_trip_days'][2]}
    finally:
        db.close()


def network_delete(mailbox, network, ip='', agent='', actor='', staff=False):
    """A network no longer approved for MAILBOX's mail apps (the next sign-in from it is news).
    The owner: needs a fresh code once anything protects the mailbox. ACTOR: "Release held sign-ins"."""
    mailbox = mfa._box(mailbox)
    db = connect()
    try:
        if actor:
            mfa._may(actor, 'hold_release', mailbox)
        elif not staff:   # (STAFF: root's own shell)
            mfa._need_unlocked(db, mailbox, ip)
        row = db.execute('SELECT label FROM networks WHERE mailbox = ? AND network = ?', (mailbox, str(network))).fetchone()
        if not row:
            raise Refused('that network is not approved for this mailbox')
        db.execute('DELETE FROM networks WHERE mailbox = ? AND network = ?', (mailbox, str(network)))
        db.commit()
    finally:
        db.close()
    # (nor a usual place any more: else the next sign-in from it would approve it again)
    asn = str(network).partition(':')[0]
    if re.fullmatch(r'AS\d{1,10}', asn):
        try:
            import hcp_places as pl
            pl.forget(mailbox, 'network', asn)
            # a country (or region) usual only for a trip, with no approved network left there
            cc = str(network).partition(':')[2].upper()
            left = [n for n in networks(mailbox) if n['NETWORK'].partition(':')[2].upper() == cc]
            if re.fullmatch(r'[A-Z]{2}', cc) and not left:
                places = pl.listing(mailbox)['PLACES']
                for kind in ('country', 'region'):
                    for place in places.get(kind, []):
                        if place.get('UNTIL') and (place['VALUE'] == cc or place['VALUE'].startswith(cc + ':')):
                            pl.forget(mailbox, kind, place['VALUE'])
        except Exception:
            pass
    _event(mailbox, 'Network no longer approved for mail apps: %s' % row[0], actor=actor, ip=ip, agent=agent)
    return True


FLAG_WORDS = {'new_country': 'new country', 'new_region': 'new region', 'new_network': 'new network', 'new_client': 'new kind of app',
              'travel': 'impossible travel', 'hosting': 'hosting or VPN network', 'attacked': 'address seen attacking'}


def signins(mailbox, days=30, kind='', limit=200):
    """The owner's own log: what happened on MAILBOX in the last DAYS days. KIND: signin |
    signin_failed | verify | hold | mfa | mailbox_open, or '' for all."""
    mailbox = mfa._box(mailbox)
    days = max(1, min(int(days or 30), 400))
    if kind and kind not in ev.KINDS:
        raise Refused('no such kind of event')
    rows = ev.search(mailbox=mailbox, kind=kind, days=days, limit=max(1, min(int(limit or 200), 500)))
    out = []
    for e in rows:
        net = _net(e['IP']) if e['IP'] and e['IP'] not in ev.LOOPBACK else {}
        out.append({'TS': e['TS'], 'LAST': e['LAST'], 'COUNT': e['COUNT'], 'KIND': e['KIND'], 'SOURCE': e['SOURCE'],
                    'CLIENT': APP_WORDS.get(e['SOURCE'], '' if e['SOURCE'] in ('kit', 'panel') else e['SOURCE']), 'IP': e['IP'], 'PLACE': _place(net) if net else '',
                    'DETAIL': e['DETAIL'], 'BY': e['ACTOR'],
                    'UNUSUAL': [FLAG_WORDS[k] for k in e['FLAGS'] if k in FLAG_WORDS]})
    return {'EVENTS': out, 'DAYS': days}


# --- the administrator's lists ----------------------------------------------------------------

def listing(accounts=None, state='', mailbox=''):
    """For BezearOps and v-list-mailbox-holds: the holds (newest first), the mailboxes waiting
    for a new password, the guessing bans, the modes and the times."""
    db = connect()
    try:
        want = None if accounts is None else set(accounts)
        cols = [c[1] for c in db.execute('PRAGMA table_info(holds)')]
        holds = []
        for r in db.execute('SELECT * FROM holds ORDER BY id DESC LIMIT 2000'):
            h = dict(zip(cols, r))
            account = ev.owner_of(h['mailbox'])
            if (want is not None and account not in want) or (state and h['state'] != state) or (mailbox and h['mailbox'] != mailbox.lower()):
                continue
            p = _public(h)
            p['ACCOUNT'] = account
            p['CONTACT'] = 'yes' if _contact(db, h['mailbox']) else 'no'
            holds.append(p)
            if len(holds) >= 500:
                break
        staff = [{'MAILBOX': m, 'ACCOUNT': ev.owner_of(m), 'SINCE': since, 'BY': by, 'REASON': why, 'TRIES': tries, 'LAST': last}
                 for m, since, by, why, tries, last in db.execute(
                     'SELECT mailbox, since, actor, reason, tries, last FROM staff_holds ORDER BY since DESC')
                 if want is None or ev.owner_of(m) in want]
        locked = [{'MAILBOX': m, 'ACCOUNT': ev.owner_of(m), 'SINCE': since, 'HOLD': hid, 'BY': 'owner' if hid else 'staff'}
                  for m, since, hid in db.execute('SELECT mailbox, since, hold FROM locked ORDER BY since DESC')
                  if want is None or ev.owner_of(m) in want]
        bans = [{'IP': ip, 'MAILBOX': m, 'ACCOUNT': ev.owner_of(m), 'TS': ts, 'UNTIL': until, 'FAILS': fails, 'STATE': st, 'LIFTED_BY': lb}
                for ip, m, ts, until, fails, st, lb in db.execute(
                    'SELECT ip, mailbox, ts, until, fails, state, lifted_by FROM guess_bans ORDER BY ts DESC LIMIT 1000')
                if want is None or ev.owner_of(m) in want or (not ev.owner_of(m) and want is None)]
        orgs = sorted({a for _, a in mfa.mailboxes(accounts)})
        return {'HOLDS': holds, 'LOCKED': locked, 'STAFF_HOLDS': staff, 'BANS': bans, 'MODE': sys_mode(db),
                'ORGS': [{'ACCOUNT': a, 'OWN': mfa.get_setting('org:' + a, 'hold_mode', db) or '',
                          'MODE': 'off' if sys_mode(db) == 'off' else (mfa.get_setting('org:' + a, 'hold_mode', db) or sys_mode(db))} for a in orgs],
                'TIMES': {k: _num(k, db) for k in TIMES}, 'LIMITS': {k: list(v) for k, v in TIMES.items()}, 'CHECKS': list(CHECKS)}
    finally:
        db.close()


def networks(mailbox):
    return mine(mailbox)['NETWORKS']


# --- the periodic run -------------------------------------------------------------------------

def seed(days=35):
    """Every mailbox's approved networks filled from the mail apps' sign-ins that worked in the
    event log (before holds are turned on, so nobody's own app is held). Returns how many."""
    n = 0
    try:
        edb = ev.connect()
        try:
            rows = edb.execute("SELECT DISTINCT mailbox, ip FROM events WHERE kind = 'signin' AND source IN ('imap', 'pop3', 'smtp') "
                               "AND mailbox != '' AND ip != '' AND ts > ? AND (flags IS NULL OR flags NOT LIKE '%attacked%')",
                               (_now() - days * 86400,)).fetchall()
        finally:
            edb.close()
    except Exception:
        return 0
    db = connect()
    try:
        for mailbox, ip in rows:
            if _ours(ip) or not re.fullmatch(mfa.MAILBOX_RE, mailbox):
                continue
            network, label = _network(_net(ip), ip)
            if not db.execute('SELECT 1 FROM networks WHERE mailbox = ? AND network = ?', (mailbox, network)).fetchone():
                _approve_net(db, mailbox, network, label, 'seeded')
                n += 1
        db.commit()
    finally:
        db.close()
    return n


def _told_today(db, mailbox, what):
    row = db.execute('SELECT ts FROM told WHERE mailbox = ? AND what = ?', (mailbox, what)).fetchone()
    if row and _now() - row[0] < 86400:
        return True
    db.execute('INSERT OR REPLACE INTO told VALUES (?, ?, ?)', (mailbox, what, _now()))
    return False


def guess_run(db=None, trusted=None):
    """Spread-out guessing: a mailbox with GUESS_FAILS failed sign-ins from GUESS_ADDRESSES or
    more addresses in GUESS_HOURS has those addresses banned (watching only: listed as ones
    that would be). Failures from the server's own addresses, the allow list and the networks
    the mailbox itself uses don't count: those are the owner's own app with an old password,
    and the owner is told so. Returns how many addresses were banned (or would be)."""
    own = db is None
    db = db or connect()
    try:
        server = sys_mode(db)
        if server == 'off':
            return 0
        now = _now()
        days = _num('hold_ban_days', db)
        fails, addresses, hours = _num('guess_fails', db), _num('guess_addresses', db), _num('guess_hours', db)
        try:
            edb = ev.connect()
            try:
                rows = edb.execute("SELECT mailbox, ip, SUM(count) FROM events WHERE kind = 'signin_failed' AND mailbox != '' AND ip != '' "
                                   'AND last > ? GROUP BY mailbox, ip', (now - hours * 3600,)).fetchall()
                import hcp_places as pl
                pl.connect(edb)
                usual = {}
                for mailbox in {r[0] for r in rows}:
                    usual[mailbox] = set(pl.known(edb, mailbox, now)[0]['network'])
            finally:
                edb.close()
        except Exception:
            return 0
        by_box = {}
        for mailbox, ip, count in rows:
            if re.fullmatch(mfa.MAILBOX_RE, mailbox) and not _ours(ip):
                by_box.setdefault(mailbox, {})[ip] = count or 1
        # (most runs end here: no mailbox has that many failures)
        by_box = {m: ips for m, ips in by_box.items() if sum(ips.values()) >= fails}
        if not by_box:
            return 0
        # the addresses administrators sign in from are nobody's guessing (read from the logs:
        # only now, when there is something to decide)
        if trusted is None:
            try:
                trusted = sec.trusted()
            except Exception:
                trusted = []

        def ours(ip):
            a = sec._network(ip)
            return a is not None and any(a.version == n.version and a.subnet_of(n) for n in trusted)
        by_box = {m: {ip: c for ip, c in ips.items() if not ours(ip)} for m, ips in by_box.items()}
        exists = {m for m, _ in mfa.mailboxes()}
        banned = 0
        for mailbox, ips in sorted(by_box.items()):
            mine_, theirs = {}, {}
            for ip, count in ips.items():
                net = _net(ip)
                network = _network(net, ip)[0]
                if (net.get('asn') in usual.get(mailbox, ())) or _approved(db, mailbox, network):
                    mine_[ip] = count
                else:
                    theirs[ip] = count
            if sum(mine_.values()) >= fails and mailbox in exists and not _told_today(db, mailbox, 'old password'):
                db.commit()
                mfa._tell_owner(db, mailbox, 'An app has an old password for %s' % mailbox,
                                'A mail app on a network you use failed to sign in to your mailbox %s %d times in the last %d hours.\n\n'
                                'Most likely a phone or computer still has an old password saved: update it there.\n\n'
                                'If no app of yours is doing this, tell your administrator.' % (mailbox, sum(mine_.values()), hours))
                _event(mailbox, 'An app on a network the mailbox uses has a wrong password (%d failures in %d hours): the owner was told, nothing banned'
                       % (sum(mine_.values()), hours))
            if sum(theirs.values()) < fails or len(theirs) < addresses:
                continue
            org = mode(mailbox, db) if mailbox in exists else server
            watch = org != 'on'
            new = []
            for ip, count in sorted(theirs.items()):
                row = db.execute('SELECT state, until FROM guess_bans WHERE ip = ? AND mailbox = ?', (ip, mailbox)).fetchone()
                if row and row[1] > now and (row[0] in ('banned', 'lifted') or (row[0] == 'would' and watch)):
                    continue  # banned already, or lifted by hand: left alone until it runs out
                state = 'would'
                if not watch:
                    try:
                        if not (sec._bannable(ip) and sec._ban(ip, days * 86400, GUESS_REASON)):
                            continue
                    except Exception:
                        continue
                    state = 'banned'
                db.execute("INSERT OR REPLACE INTO guess_bans VALUES (?, ?, ?, ?, ?, ?, '')", (ip, mailbox, now, now + days * 86400, count, state))
                new.append(ip)
            db.commit()
            if not new:
                continue
            banned += len(new)
            _event(mailbox, '%s %d address%s for guessing this mailbox\'s password: %d failures from %d addresses in %d hours'
                   % ('Watching only: would have banned' if watch else 'Banned for %d days:' % days, len(new), '' if len(new) == 1 else 'es',
                      sum(theirs.values()), len(theirs), hours))
            if not watch and mailbox in exists and not _told_today(db, mailbox, 'guessing'):
                db.commit()
                mfa._tell_owner(db, mailbox, 'Password guessing on %s was stopped' % mailbox,
                                'Somebody tried to guess the password of your mailbox %s: %d failed sign-ins from %d addresses in the last '
                                '%d hours. Those addresses are banned for %d days.\n\nNone of them got in, and you have nothing to do. '
                                'A long password that you use nowhere else keeps it that way.'
                                % (mailbox, sum(theirs.values()), len(theirs), hours, days))
        return banned
    finally:
        if own:
            db.close()


def guess_lift(ip, actor=''):
    """A guessing ban lifted by hand (it is not put back until it would have run out)."""
    net = sec._network(ip or '')
    if net is None or net.num_addresses != 1:
        raise Refused('not an address')
    ip = str(net.network_address)
    if actor:
        import hcp_secroles as roles
        if 'hold_release' not in roles.caps_of(actor):
            raise Refused('your role does not allow this')
    db = connect()
    try:
        if not db.execute("SELECT 1 FROM guess_bans WHERE ip = ? AND state IN ('banned', 'would')", (ip,)).fetchone():
            raise Refused('no guessing ban for that address')
        try:
            sec._run(['cscli', 'decisions', 'delete', '--ip', ip], 30)
        except Exception:
            pass
        db.execute("UPDATE guess_bans SET state = 'lifted', lifted_by = ? WHERE ip = ?", (actor or 'root', ip))
        db.commit()
    finally:
        db.close()
    _event('', 'Guessing ban of %s lifted' % ip, actor=actor)
    return ip


def forget(db, mailbox):
    """Everything kept about a mailbox that is gone."""
    for table in ('networks', 'holds', 'hold_links', 'blocked', 'locked', 'pending_web', 'ended', 'told', 'staff_holds', 'staff_acts'):
        try:
            db.execute('DELETE FROM %s WHERE mailbox = ?' % table, (mailbox,))
        except Exception:
            pass


def run_due():
    """Every few minutes: a code page nobody answered becomes a hold; reminders; held sign-ins
    nobody answered lapse; a mailbox whose password was changed is let out; guessing. Returns
    {HELD, REMINDED, LAPSED, UNLOCKED, BANNED}."""
    out = {'HELD': 0, 'REMINDED': 0, 'LAPSED': 0, 'UNLOCKED': 0, 'BANNED': 0}
    db = connect()
    try:
        now = _now()
        # a new password asked ("Not me", or by staff): out again once the password is another one
        for mailbox, mark in db.execute('SELECT mailbox, mark FROM locked').fetchall():
            cur = _pw_mark(mailbox)
            if mark and cur and cur != mark:
                _unlock(db, mailbox, 'the password was changed')
                out['UNLOCKED'] += 1
        db.execute('DELETE FROM staff_acts WHERE ts < ?', (now - KEEP,))
        if sys_mode(db) == 'off':
            db.execute('DELETE FROM pending_web')
            db.commit()
            return out
        # a code page at a strong signal, and no code came
        wait = _num('hold_wait_minutes', db) * 60
        for mailbox, ip, ts, source, agent, reasons in db.execute('SELECT * FROM pending_web WHERE ts <= ?', (now - wait,)).fetchall():
            db.execute('DELETE FROM pending_web WHERE mailbox = ? AND ip = ?', (mailbox, ip))
            db.commit()
            m = mode(mailbox, db)
            if m == 'off':
                continue
            try:
                why = json.loads(reasons or '[]') or ['new_address']
            except ValueError:
                why = ['new_address']
            _hold(db, 'mailbox', mailbox, ip, _net(ip), source or 'mailcraft', agent, why, m == 'watch')
            out['HELD'] += 1
        # one reminder, a day after the notice
        for (hid,) in db.execute("SELECT id FROM holds WHERE state = 'open' AND level = 'mailbox' AND reminded = 0 AND notified > 0 "
                                 'AND notified <= ?', (now - 86400,)).fetchall():
            if _notify(db, hid, reminder=True):
                out['REMINDED'] += 1
            else:
                db.execute('UPDATE holds SET reminded = ? WHERE id = ?', (now, hid))
        lapse = _num('hold_lapse_days', db) * 86400
        for hid, mailbox, label in db.execute("SELECT id, mailbox, netlabel FROM holds WHERE state = 'open' AND level = 'signin' AND created <= ?",
                                              (now - lapse,)).fetchall():
            db.execute("UPDATE holds SET state = 'lapsed', ended = ?, ended_by = 'the kit' WHERE id = ?", (now, hid))
            _event(mailbox, 'Held sign-in %d lapsed, nobody answered: %s stays unapproved' % (hid, label))
            out['LAPSED'] += 1
        db.execute('DELETE FROM blocked WHERE until > 0 AND until < ?', (now,))
        db.execute('DELETE FROM networks WHERE until < ?', (now,))
        db.execute('DELETE FROM hold_links WHERE exp < ?', (now,))
        db.execute('DELETE FROM ended WHERE ts < ?', (now - 2 * 86400,))
        db.execute('DELETE FROM told WHERE ts < ?', (now - 2 * 86400,))
        db.execute("DELETE FROM holds WHERE (state = 'watched' AND created < ?) OR (state != 'open' AND created < ?)", (now - WATCH_KEEP, now - KEEP))
        db.execute('DELETE FROM guess_bans WHERE until < ?', (now - 30 * 86400,))
        db.commit()
        out['BANNED'] = guess_run(db)
        return out
    finally:
        db.close()
