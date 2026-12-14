"""Each mailbox's usual places, learned from its own sign-ins in the security event log
(hcp_events): the countries, regions, networks and kinds of client it signs in from. A new
sign-in is judged against them before it is learned, and what is unusual about it is kept on
the event (its FLAGS), for the event log, the timeline and automatic response:

  new_country   a country this mailbox never signed in from
  new_region    a region (state, province) it never signed in from, in a known country
  new_network   a network (ASN) it never signed in from
  new_client    a kind of client it never used (Chrome on Windows, a mail app over IMAP...)
  travel        impossible travel from its sign-in before (faster than an airliner)
  hosting       a hosting or VPN network
  attacked      an address in the security history
  learning      the mailbox is still being learned: fewer than LEARN_SIGNINS sign-ins, or the
                first less than LEARN_DAYS days ago. Nothing about it is held against it yet.

A place can also be allowed by hand (an owner travelling: "This was me", or an administrator
ahead of a trip), for good or until a date (a trip: after it, the place is news again even when
the mailbox signed in from there during it), and forgotten. Kept in the event log's database."""
import json
import re
import time

import hcp_events as ev

LEARN_SIGNINS = 5
LEARN_DAYS = 3
KINDS = ('country', 'region', 'network', 'client')
WEB = ('mailcraft', 'roundcube', 'tachyon', 'panel')


def connect(db=None):
    db = db or ev.connect()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS places (
            mailbox TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, label TEXT DEFAULT '',
            first INTEGER, last INTEGER, count INTEGER DEFAULT 0, how TEXT DEFAULT 'seen', actor TEXT DEFAULT '',
            until INTEGER DEFAULT 0, PRIMARY KEY (mailbox, kind, value));
        CREATE TABLE IF NOT EXISTS last_place (
            mailbox TEXT PRIMARY KEY, ts INTEGER, ip TEXT, data TEXT);
    ''')
    # (UNTIL: an allowed place's end, 0 for good; added after the first version)
    if 'until' not in {r[1] for r in db.execute('PRAGMA table_info(places)')}:
        db.execute('ALTER TABLE places ADD COLUMN until INTEGER DEFAULT 0')
    return db


# --- what a sign-in is --------------------------------------------------------------------------

def client(source, agent):
    """The kind of client: 'Chrome on Windows' for a browser, 'Mail app (IMAP)' for a mail app."""
    if source not in WEB:
        return {'imap': 'Mail app (IMAP)', 'pop3': 'Mail app (POP3)', 'smtp': 'Mail app (sending)'}.get(source, source)
    a = agent or ''
    if not a:
        return 'Unknown browser'
    browser = ('Edge' if 'Edg/' in a else 'Opera' if 'OPR/' in a else 'Samsung Internet' if 'SamsungBrowser' in a
               else 'Firefox' if 'Firefox/' in a else 'Chrome' if ('Chrome/' in a or 'CriOS' in a) else 'Safari' if 'Safari/' in a
               else 'MailCraft app' if 'MailCraft' in a else 'Other browser')
    system = ('Android' if 'Android' in a else 'iOS' if re.search(r'iPhone|iPad|iPod', a) else 'Windows' if 'Windows' in a
              else 'macOS' if 'Mac OS X' in a or 'Macintosh' in a else 'ChromeOS' if 'CrOS' in a else 'Linux' if 'Linux' in a
              else 'another system')
    return '%s on %s' % (browser, system)


_NET = {}


def where(ip):
    """The address's place and network (hcp_footprint.ip_layer), kept for the run."""
    if ip not in _NET:
        try:
            import hcp_footprint as fp
            _NET[ip] = fp.ip_layer(ip)
        except Exception:
            _NET[ip] = {'ip': ip}
    return _NET[ip]


def _values(net, source, agent):
    out = {}
    if net.get('country'):
        out['country'] = (net['country'], net['country'])
        if net.get('region'):
            out['region'] = ('%s:%s' % (net['country'], net.get('region_code') or net['region']), '%s, %s' % (net['region'], net['country']))
    if net.get('asn'):
        out['network'] = (net['asn'], net.get('as_org') or net['asn'])
    c = client(source, agent)
    out['client'] = (c, c)
    return out


# --- judging and learning ---------------------------------------------------------------------

def known(db, mailbox, at=None):
    """{kind: {value: row}} of MAILBOX's places, and its sign-ins: (count, first). AT: only the
    places usual at that time (not an allowance that had ended); None: all, ended ones marked."""
    out = {k: {} for k in KINDS}
    for kind, value, label, first, last, count, how, actor, until in db.execute(
            'SELECT kind, value, label, first, last, count, how, actor, until FROM places WHERE mailbox = ?', (mailbox,)):
        ended = bool(until) and until <= (at if at is not None else time.time())
        if kind in out and not (ended and at is not None):
            out[kind][value] = {'LABEL': label, 'FIRST': first, 'LAST': last, 'COUNT': count, 'HOW': how, 'ACTOR': actor,
                                'UNTIL': until or 0, 'ENDED': 'yes' if ended else 'no'}
    seen = db.execute("SELECT COALESCE(SUM(count), 0), MIN(first) FROM places WHERE mailbox = ? AND kind = 'client'", (mailbox,)).fetchone()
    return out, (seen[0] or 0, seen[1] or 0)


def judge(db, mailbox, ip, agent, ts, source):
    """What is unusual about a sign-in, against what MAILBOX has done before ({} when nothing)."""
    net = where(ip)
    places, (signins, first) = known(db, mailbox, ts)
    vals = _values(net, source, agent)
    flags = {}
    for kind in KINDS:
        if kind in vals and vals[kind][0] not in places[kind]:
            flags['new_' + kind] = vals[kind][1]
    # a region is only news in a country the mailbox knows (a new country says it already)
    if 'new_country' in flags:
        flags.pop('new_region', None)
    row = db.execute('SELECT ts, ip, data FROM last_place WHERE mailbox = ?', (mailbox,)).fetchone()
    if row:
        try:
            import hcp_footprint as fp
            t = fp.travel(dict(json.loads(row[2] or '{}'), ts=row[0]), dict(net, ts=ts))
        except Exception:
            t = None
        if t and row[1] != ip:
            flags['travel'] = '%d km in %s h, from %s to %s' % (t['km'], t['hours'], t['from'] or '?', t['to'] or '?')
    if net.get('hosting'):
        flags['hosting'] = net.get('as_org') or net.get('asn') or 'yes'
    if net.get('attacked'):
        flags['attacked'] = net['attacked']
    if signins < LEARN_SIGNINS or not first or ts - first < LEARN_DAYS * 86400:
        flags['learning'] = '%d sign-ins so far' % signins
    return flags, net, vals


def learn(db, mailbox, ip, ts, net, vals, how='seen', actor=''):
    # A sign-in made under a temporary allowance (a trip): what is new about it (the region, the
    # hotel's network) is usual only until the allowance ends, like the country itself
    trip = 0
    for kind in ('country', 'region', 'network'):
        if kind in vals:
            row = db.execute('SELECT until FROM places WHERE mailbox = ? AND kind = ? AND value = ? AND until > ?',
                             (mailbox, kind, vals[kind][0], ts)).fetchone()
            trip = max(trip, row[0] if row else 0)
    for kind, (value, label) in vals.items():
        db.execute('INSERT INTO places (mailbox, kind, value, label, first, last, count, how, actor, until) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?) '
                   'ON CONFLICT (mailbox, kind, value) DO UPDATE SET last = MAX(last, excluded.last), count = count + 1, label = excluded.label',
                   (mailbox, kind, value, label, ts, ts, how, actor, trip if kind != 'client' else 0))
    keep = {k: net.get(k) for k in ('lat', 'lon', 'accuracy_km', 'city', 'country', 'region') if net.get(k) is not None}
    db.execute('INSERT INTO last_place VALUES (?, ?, ?, ?) ON CONFLICT (mailbox) DO UPDATE SET ts = excluded.ts, ip = excluded.ip, '
               'data = excluded.data WHERE excluded.ts >= last_place.ts', (mailbox, ts, ip, json.dumps(keep)))


def process(db=None):
    """Judges, then learns, every mailbox sign-in in the event log not judged yet (oldest first).
    Returns how many."""
    own = db is None
    db = connect(db)
    try:
        rows = db.execute("SELECT id, ts, mailbox, ip, agent, source FROM events WHERE kind = 'signin' AND mailbox != '' "
                          "AND flags IS NULL ORDER BY ts, id LIMIT 5000").fetchall()
        for rid, ts, mailbox, ip, agent, source in rows:
            if not ip or ip in ev.LOOPBACK:
                db.execute("UPDATE events SET flags = '{}' WHERE id = ?", (rid,))
                continue
            flags, net, vals = judge(db, mailbox, ip, agent, ts, source)
            db.execute('UPDATE events SET flags = ? WHERE id = ?', (json.dumps(flags), rid))
            learn(db, mailbox, ip, ts, net, vals)
        db.commit()
        return len(rows)
    finally:
        if own:
            db.close()


# --- by hand ------------------------------------------------------------------------------------

def allow(mailbox, kind, value, actor='', until=0):
    """A place allowed by hand: a country (US), a region (US:FL), a network (AS7922). Allowed
    places are usual from now on, as if the mailbox had signed in from there: for good, or until
    UNTIL (a time). A place the mailbox already uses for good is left so (never made temporary)."""
    mailbox = mailbox.lower()
    if kind not in ('country', 'region', 'network'):
        raise ValueError('the kind is one of: country, region, network')
    value = value.strip().upper()
    ok = {'country': r'[A-Z]{2}', 'region': r'[A-Z]{2}:[A-Z0-9 -]{1,40}', 'network': r'AS\d{1,10}'}[kind]
    if not re.fullmatch(ok, value):
        raise ValueError('not a %s: %s' % (kind, value[:40]))
    now = int(time.time())
    until = int(until or 0)
    if until and until <= now:
        raise ValueError('the end is in the past')
    db = connect()
    try:
        # (a usual place stays usual for good; an allowance is made longer, shorter or for good)
        db.execute("INSERT INTO places (mailbox, kind, value, label, first, last, count, how, actor, until) VALUES (?, ?, ?, ?, ?, ?, 0, 'allowed', ?, ?) "
                   "ON CONFLICT (mailbox, kind, value) DO UPDATE SET how = 'allowed', actor = excluded.actor, until = excluded.until "
                   "WHERE places.how = 'allowed' OR places.until > 0",
                   (mailbox, kind, value, value, now, now, actor[:64], until))
        db.commit()
    finally:
        db.close()


def forget(mailbox, kind, value):
    """A place no longer usual (a sign-in from there is news again). True when it was known."""
    db = connect()
    try:
        n = db.execute('DELETE FROM places WHERE mailbox = ? AND kind = ? AND value = ?', (mailbox.lower(), kind, value)).rowcount
        db.commit()
    finally:
        db.close()
    return n > 0


def listing(mailbox):
    db = connect()
    try:
        places, (signins, first) = known(db, mailbox.lower())
        row = db.execute('SELECT ts, ip, data FROM last_place WHERE mailbox = ?', (mailbox.lower(),)).fetchone()
    finally:
        db.close()
    last = dict(json.loads(row[2] or '{}'), TS=row[0], IP=row[1]) if row else None
    learning = signins < LEARN_SIGNINS or not first or time.time() - first < LEARN_DAYS * 86400
    return {'MAILBOX': mailbox.lower(), 'SIGNINS': signins, 'FIRST': first, 'LEARNING': 'yes' if learning else 'no',
            'LAST': last, 'LEARN_SIGNINS': LEARN_SIGNINS, 'LEARN_DAYS': LEARN_DAYS,
            'PLACES': {k: sorted(({'VALUE': v, **r} for v, r in places[k].items()), key=lambda x: -(x['LAST'] or 0)) for k in KINDS}}
