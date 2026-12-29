"""How the things this server knows hang together: accounts, mailboxes, devices, visitors, websites, addresses.

Nothing is kept here. Every other part of the kit has its own store (who signed in, the devices, their
programs, the holes known in them, the weak spots of the websites); this reads them when asked and joins what
belongs together. So it is as new as they are, and can't disagree with them.

A thing is {ID: 'kind:name', KIND, NAME, SUB, LEVEL ('', low, medium, high), WHY [sentences], TO (its page)}.
A link is (from, to, REL, last seen, how often, note). REL says what is known, not what is guessed; READS has
it in words from both sides.

Two questions are answered from the links in OPENS, which run from what opens to what is opened:
  reach   what somebody could get at who got into this
  into    what would have to be got into first to get at this
They tell what is possible by the way things are set up, not that somebody did it.

Personal devices (byod) are here with their name, and nothing about where they are or what is on them."""
import glob
import json
import os
import re
import sqlite3
import time
from collections import deque

HESTIA = '/usr/local/hestia'
HOMES = '/home'
STORES = {'events': '/var/lib/hestia-events/events.db', 'devices': '/var/lib/hestia-mdm/mdm.db', 'holds': '/var/lib/hestia-mfa/mfa.db',
          'directory': '/var/lib/hestia-directory/directory.db', 'visitors': '/var/lib/hestia-footprint/footprint.db'}
LEVELS = ('high', 'medium', 'low', '')
KINDS = ('server', 'account', 'mailbox', 'device', 'website', 'database', 'program', 'visitor', 'address', 'group', 'site')
MOST = 40           # addresses told for one account or mailbox: the newest
VISITORS = 1000     # the newest visitors that never signed in; those that did are always there
SERVER = 'server:this'
SECOND = 'its second step (app or passkey) is still asked'

READS = {           # (from A to B, from B to A)
    'mailbox': ('has the mailbox', 'belongs to'),
    'website': ('has the website', 'belongs to'),
    'database': ('has the database', 'belongs to'),
    'uses': ('uses the database', 'is used by the website'),
    'admin': ('administers', 'is administered by'),
    'device': ('uses the device', 'is used by'),
    'given': ('was given the device', 'was given to'),
    'reset': ('gets the new-password mails of', 'sends its new-password mails to'),
    'reads': ('can read', 'can be read by'),
    'manages': ('can manage', 'can be managed by'),
    'sends': ('can send as', 'can be sent from by'),
    'forwards': ('forwards its mail to', 'gets the mail of'),
    'opened': ('opened as an administrator', 'was opened by the administrator'),
    'from': ('signed in from', 'was used to sign in to'),
    'guess': ('tried wrong passwords at', 'was tried with wrong passwords from'),
    'seen': ('was last online from', 'is where this was last online'),
    'runs': ('has a program with known holes', 'is on'),
    'browser': ('signed in with the browser', 'was used to sign in by'),
    'on': ('has the browser', 'is a browser on'),
    'visited': ('visited', 'was visited by'),
    'came': ('came from', 'is where this visitor came from:'),
    'member': ('is in the group', 'has the member'),
    'signs': ('can sign in to', 'can be entered by'),
}


class Graph:
    def __init__(self):
        self.nodes, self.links, self.missing, self.weight, self.reasons = {}, {}, [], {}, {}

    def add(self, kind, key, name='', sub='', to=''):
        i = '%s:%s' % (kind, key)
        n = self.nodes.setdefault(i, {'ID': i, 'KIND': kind, 'NAME': name or key, 'SUB': sub, 'LEVEL': '', 'WHY': [], 'TO': to})
        return n

    def why(self, i, level, text, fix='', to='', counts=True):
        """Something about I that somebody should know. FIX: what to do about it, TO: the page where. COUNTS: no
        when it is a safeguard at work and not a problem (hcp_risk leaves it out)."""
        n = self.nodes.get(i)
        if n and text not in n['WHY']:
            if counts:
                self.reasons.setdefault(i, []).append({'LEVEL': level, 'TEXT': text, 'FIX': fix, 'TO': to})
            at = self.weight.setdefault(i, [])      # (the most urgent reason first)
            k = sum(1 for x in at if x <= LEVELS.index(level))
            at.insert(k, LEVELS.index(level))
            n['WHY'].insert(k, text)
            if LEVELS.index(level) < LEVELS.index(n['LEVEL']):
                n['LEVEL'] = level

    def link(self, a, b, rel, last=0, count=0, note=''):
        assert rel in READS
        if a not in self.nodes or b not in self.nodes or a == b:
            return
        was = self.links.get((a, b, rel))
        self.links[(a, b, rel)] = (max(last or 0, was[0]), (count or 0) + was[1], note or was[2]) if was else (last or 0, count or 0, note)


# --- reading ----------------------------------------------------------------------------------

def _rows(path):
    """Hestia's files: a line of KEY='value' for each thing."""
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return [dict(re.findall(r"([A-Z0-9_]+)='([^']*)'", line)) for line in f if '=' in line]
    except OSError:
        return []


def _conf(path):
    out = {}
    for r in _rows(path):
        out.update(r)
    return out


def _read(name):
    path = STORES[name]
    if not path or not os.path.exists(path):
        return None
    db = sqlite3.connect('file:%s?mode=ro' % path.replace('?', '%3f'), uri=True, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def _has(db, table):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone())


def _ascii(address):
    """An address as the logs have it: lower case, the domain as it is looked up."""
    local, _, domain = address.strip().lower().rpartition('@')
    try:
        domain = domain.encode('idna').decode() if not domain.isascii() else domain
    except UnicodeError:
        pass
    return '%s@%s' % (local, domain) if local else domain


# --- the parts --------------------------------------------------------------------------------

def _accounts(g, days, now):
    root = _conf(os.path.join(HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
    g.add('server', 'this', 'This server', to='#status')
    resets = []
    for path in sorted(glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'user.conf'))):
        base = os.path.dirname(path)
        user, c = os.path.basename(base), _conf(path)
        boss = user == root or c.get('ROLE') == 'admin'
        n = g.add('account', user, sub='administrator' if boss else '', to='#visitors/' + user)
        i = n['ID']
        if c.get('SUSPENDED') == 'yes':
            n['SUB'] += (', ' if n['SUB'] else '') + 'suspended'
        if boss:
            g.link(i, SERVER, 'admin')
        try:
            with open(os.path.join(base, 'twofa-email'), encoding='utf-8') as f:
                by_mail = f.read().strip() == 'yes'
        except OSError:
            by_mail = False
        try:
            with open(os.path.join(base, 'passkeys.json'), encoding='utf-8') as f:
                must = json.load(f).get('REQUIRE') == 'yes'
        except (OSError, ValueError, AttributeError):
            must = False
        if boss and not c.get('TWOFA') and not by_mail and not must and c.get('LOGIN_DISABLED') != 'yes' and c.get('SUSPENDED') != 'yes':
            g.why(i, 'high', 'An administrator that signs in with only a password.', 'Add a passkey or an authenticator app to the account, in the panel.', n['TO'])
        if '@' in c.get('CONTACT', ''):
            # (a code by mail goes to the same mailbox: only an app or a passkey keeps somebody with the mail out)
            resets.append((_ascii(c['CONTACT']), i, 'reset', SECOND if c.get('TWOFA') or must else ''))
        for r in _rows(os.path.join(base, 'web.conf')):
            if r.get('DOMAIN'):
                d = r['DOMAIN'].lower()
                g.add('website', d, sub=user + (', suspended' if r.get('SUSPENDED') == 'yes' else ''), to='#sites')
                g.link(i, 'website:' + d, 'website')
        for r in _rows(os.path.join(base, 'db.conf')):
            if r.get('DB'):
                g.add('database', r['DB'], sub='%s, %s' % (r.get('TYPE') or 'database', user))
                g.link(i, 'database:' + r['DB'], 'database')
        forwards, shares = [], []
        for r in _rows(os.path.join(base, 'mail.conf')):
            domain = r.get('DOMAIN', '').lower()
            if not re.fullmatch(r'[^/\s]{3,253}', domain):
                continue
            for m in _rows(os.path.join(base, 'mail', domain + '.conf')):
                if not m.get('ACCOUNT'):
                    continue
                box = _ascii('%s@%s' % (m['ACCOUNT'], domain))
                g.add('mailbox', box, sub=user + (', suspended' if m.get('SUSPENDED') == 'yes' else ''), to='#mailbox/' + box)
                g.link(i, 'mailbox:' + box, 'mailbox')
                forwards += [(box, _ascii(x)) for x in re.split(r'[,\s]+', m.get('FWD', '')) if '@' in x]
            try:
                with open(os.path.join(HOMES, user, 'conf', 'mail', domain, 'shares'), encoding='utf-8') as f:
                    shares += [(domain, line.strip().split(':')) for line in f if line.count(':') >= 3]
            except OSError:
                pass
        for box, to in forwards:
            if 'mailbox:' + to in g.nodes or glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'mail', glob.escape(to.rpartition('@')[2]) + '.conf')):
                resets.append((box, 'mailbox:' + to, 'forwards'))
            else:
                g.why('mailbox:' + box, 'low', 'Forwards its mail out of this server, to %s.' % to, 'Check that its owner set this up, or stop forwarding.', '#mailbox/' + box)
        for domain, (local, to, level, send, *_) in shares:
            a, b = 'mailbox:' + _ascii(to), 'mailbox:' + _ascii('%s@%s' % (local, domain))
            if level in ('manage', 'read'):
                resets.append((a, b, 'manages' if level == 'manage' else 'reads'))
            if send == 'yes':
                resets.append((a, b, 'sends'))
    # (once every mailbox is there)
    for r in resets:
        if r[2] == 'reset':
            g.link('mailbox:' + r[0], r[1], 'reset', note=r[3])
        else:
            g.link(r[0] if r[0].startswith('mailbox:') else 'mailbox:' + r[0], r[1], r[2])


def _devices(g, days, now):
    db = _read('devices')
    if not db:
        return
    try:
        given = {r['device']: r['assigned_to'] for r in db.execute('SELECT device, assigned_to FROM assets')} if _has(db, 'assets') else {}
        for d in db.execute("SELECT * FROM devices WHERE state != 'retired'"):
            if 'account:' + d['user'] not in g.nodes:
                continue        # (left by an account that is gone)
            personal = d['ownership'] == 'byod'
            what = ' '.join(x for x in (d['maker'], d['model']) if x) or {'phone': 'phone', 'tablet': 'tablet'}.get(d['kind'], 'computer')
            i = g.add('device', d['id'], d['name'] or what, ('personal, ' if personal else '') + (what if d['name'] else d['platform'] or ''), '#mdm/d/' + d['id'])['ID']
            g.link('account:' + d['user'], i, 'device', d['last_seen'])
            who = _ascii(given.get(d['id']) or '')
            if '@' in who and not personal:
                g.link('mailbox:' + who, i, 'given')
            if d['state'] == 'lost':
                g.why(i, 'high', 'It is marked as lost.', 'Wipe it and set new passwords for whoever used it, or mark it as found.', '#mdm/d/' + d['id'])
            if d['compromised'] == 'yes':
                g.why(i, 'high', 'It is marked as compromised.', 'Reset the device before it is used again.', '#mdm/d/' + d['id'])
            if d['compliance'] in ('failing', 'grace'):
                g.why(i, 'medium', 'It does not keep to the device policy.', 'Open the device to see what is missing.', '#mdm/d/' + d['id'])
            if d['last_ip'] and not personal:
                _address(g, d['last_ip'])
                g.link(i, 'address:' + d['last_ip'], 'seen', d['last_seen'])
    finally:
        db.close()


def _address(g, ip):
    return g.add('address', ip, to='#address/' + ip)


def _signins(g, days, now):
    db = _read('events')
    if not db:
        return
    since = now - days * 86400
    try:
        good, bad, opened = {}, {}, {}
        for r in db.execute("SELECT kind, account, mailbox, actor, ip, country, MAX(last) AS last, SUM(count) AS n FROM events WHERE last >= ? AND kind IN "
                            "('signin', 'signin_failed', 'mailbox_open') GROUP BY kind, account, mailbox, actor, ip", (since,)):
            who = 'mailbox:' + _ascii(r['mailbox']) if r['mailbox'] and 'mailbox:' + _ascii(r['mailbox']) in g.nodes else 'account:' + (r['account'] or '')
            if r['kind'] == 'mailbox_open':
                if 'account:' + (r['actor'] or '') in g.nodes:
                    g.link('account:' + r['actor'], 'mailbox:' + _ascii(r['mailbox']), 'opened', r['last'], r['n'])
                continue
            if who not in g.nodes or r['ip'] in ('', '-', '127.0.0.1', '::1'):
                continue
            (good if r['kind'] == 'signin' else bad).setdefault(who, []).append((r['last'], r['ip'], r['n'], r['country'] or ''))
        for who, rows in good.items():
            rows.sort(reverse=True)
            for last, ip, n, country in rows[:MOST]:
                a = _address(g, ip)
                a['SUB'] = a['SUB'] or country
                g.link(who, a['ID'], 'from', last, n)
            if len({r[1] for r in rows}) > MOST:
                g.why(who, 'low', 'Signed in from %d addresses; the newest %d are shown.' % (len({r[1] for r in rows}), MOST), counts=False)
        # wrong passwords: told as a number, and as an address only where it says something: somebody who also got
        # in from there, or one that tried several
        tried = {}
        for who, rows in bad.items():
            for r in rows:
                tried.setdefault(r[1], set()).add(who)
        for who, rows in bad.items():
            for last, ip, n, country in rows:
                if 'address:' + ip in g.nodes or len(tried[ip]) > 1:
                    a = _address(g, ip)
                    a['SUB'] = a['SUB'] or country
                    g.link(a['ID'], who, 'guess', last, n)
            others = len({r[1] for r in rows})
            if others >= 10:
                g.why(who, 'low', 'Wrong passwords from %d addresses in the last %d days.' % (others, days), 'Make sure the password is long and used nowhere else.', counts=False)
    finally:
        db.close()


def _visitors(g, days, now):
    """The browsers that came to the panel and to the websites with visitor footprints."""
    db = _read('visitors')
    if not db:
        return
    import hcp_footprint as fp
    since = now - days * 86400
    try:
        users, on, personal = {}, {}, set()
        for r in db.execute('SELECT user, uuid, last FROM user_visitors'):
            if 'account:' + r['user'] in g.nodes:
                users.setdefault(r['uuid'], []).append((r['user'], r['last']))
        computers = {}
        for r in db.execute('SELECT uuid, user, computer, last FROM visitor_computers'):
            computers.setdefault((r['user'], r['computer']), []).append(r['uuid'])
        mdm = _read('devices')
        if mdm:
            try:
                for d in mdm.execute("SELECT id, user, computer, visitors, ownership FROM devices WHERE state != 'retired'"):
                    try:
                        mine = {str(x) for x in json.loads(d['visitors'] or '[]')}
                    except (ValueError, TypeError):
                        mine = set()
                    for v in mine | set(computers.get((d['user'], d['computer']), []) if d['computer'] else []):
                        on.setdefault(v, set()).add('device:' + d['id'])
                        if d['ownership'] == 'byod':
                            personal.add(v)
            finally:
                mdm.close()
        rows = db.execute('SELECT uuid, last_seen, risk FROM visitors WHERE merged_into IS NULL AND last_seen >= ? ORDER BY last_seen DESC', (since,)).fetchall()
        rows = [r for r in rows if r['uuid'] in users] + [r for r in rows if r['uuid'] not in users][:VISITORS]
        shown = {r['uuid'] for r in rows}
        agent, visits = {}, {}
        for r in db.execute('SELECT uuid, ts, site, ua, data FROM events WHERE ts >= ? ORDER BY ts', (since,)):
            if r['uuid'] in shown:
                agent[r['uuid']] = r['ua'] or agent.get(r['uuid'], '')
                host = fp._host_of(r['data'], r['site']).lower()
                to = SERVER if host == 'panel' else next((w for w in ('website:' + host, 'website:' + re.sub(r'^www\.', '', host)) if w in g.nodes), '')
                if to:
                    was = visits.get((r['uuid'], to), (0, 0))
                    visits[(r['uuid'], to)] = (r['ts'], was[1] + 1)
        for r in rows:
            v, ua = r['uuid'], agent.get(r['uuid'], '')
            who = users.get(v, [])
            bot = re.search(r'bot|spider|crawl|curl|wget|python|go-http|headless', ua, re.I)
            i = g.add('visitor', v, '%s, %s' % ('A program' if bot else fp._label(ua), v[:8]), 'signed in as ' + ', '.join(u for u, _ in who) if who else 'guest', '#visitors/' + v)['ID']
            for u, last in who:
                g.link('account:' + u, i, 'browser', last)
            for d in on.get(v, ()):
                g.link(d, i, 'on', r['last_seen'])
            try:
                flags = json.loads(r['risk'] or '{}').get('flags') or []
            except (ValueError, AttributeError):
                flags = []
            for flag, text in (('known_attacker', 'It came from an address that attacked before.'), ('impossible_travel', 'It was in two places too far apart for the time between.')):
                if flag in flags:
                    g.why(i, 'medium' if who else 'low', text)
        for (v, to), (last, n) in visits.items():
            g.link('visitor:' + v, to, 'visited', last, n)
        for r in db.execute("SELECT uuid, ip, MAX(ts) AS last, COUNT(*) AS n FROM locations WHERE tier = 'ip' AND ts >= ? AND ip != '' GROUP BY uuid, ip", (since,)):
            if r['uuid'] in shown and r['uuid'] not in personal and r['ip'] not in ('127.0.0.1', '::1'):
                _address(g, r['ip'])
                g.link('visitor:' + r['uuid'], 'address:' + r['ip'], 'came', r['last'], r['n'])
    finally:
        db.close()


def _bans(g, days, now):
    import hcp_outside
    import hcp_security as sec
    own = hcp_outside.public_ip()
    if own and 'address:' + own in g.nodes:
        g.nodes['address:' + own]['SUB'] = 'the network this server is in'
    bans = sec.standing_bans()
    if bans is None:
        raise RuntimeError('the bans could not be read')
    used = {b for (a, b, rel) in g.links if rel == 'from'}
    for i, n in g.nodes.items():
        if n['KIND'] == 'address' and n['NAME'] in bans:
            g.why(i, 'high' if i in used else 'low', 'It is banned now' + (', and somebody signed in from it.' if i in used else '.'))


def _holds(g, days, now):
    db = _read('holds')
    if not db:
        return
    try:
        if _has(db, 'locked'):
            for (box,) in db.execute('SELECT mailbox FROM locked'):
                g.why('mailbox:' + _ascii(box), 'high', 'It is held now, because of a sign-in that did not fit.', 'Ask its owner about the sign-in, then set a new password or let it go.', '#mailbox/' + _ascii(box))
        if _has(db, 'staff_holds'):
            for (box,) in db.execute('SELECT mailbox FROM staff_holds'):
                g.why('mailbox:' + _ascii(box), 'medium', 'It is held by its administrator.', counts=False)
    finally:
        db.close()


def _holes(g, days, now):
    import hcp_vuln
    level = {'now': 'high', 'high': 'medium', 'medium': 'low', 'low': ''}
    names = {}
    for f in hcp_vuln.listing()['FOUND']:
        if f['GONE'] or f['FINE'] or f['LEVEL'] == 'low':
            continue
        if f['PART'] in ('server', 'containers'):     # (a container's holes are the server's: it carries them)
            at = SERVER
        elif f['PART'] == 'devices':
            at = 'device:' + f['KEY'].split('|')[1]
        else:
            at = 'website:' + str(f['WHERE']).lower()
        if at not in g.nodes:
            continue
        names.setdefault((at, f['LEVEL']), []).append((f['NAME'], bool(f.get('FIXABLE', 1))))
        # each device's programs, and elsewhere what is urgent: the rest is told as a number
        if f['PART'] == 'devices' or f['LEVEL'] == 'now':
            p = '%s|%s' % (f['NAME'].lower(), f['VERSION'])
            n = g.add('program', p, f['NAME'], f['VERSION'], '#vulnerabilities/' + f['KEY'])
            g.why(n['ID'], level[f['LEVEL']], '%d known hole%s%s.' % (f['COUNT'], '' if f['COUNT'] == 1 else 's', ', repaired in version ' + f['FIX'] if f['FIX'] else ''))
            g.link(at, n['ID'], 'runs', note='maybe: matched by its name only' if f.get('SURE') == 'maybe' else '')
    for (at, l), found in sorted(names.items(), key=lambda x: ('now', 'high', 'medium').index(x[0][1])):
        word = {'now': 'urgent', 'high': 'serious', 'medium': 'moderate'}[l]
        xs = [n for n, fixable in found]
        if not any(fixable for n, fixable in found):     # (nothing to install yet: say so, not "install")
            g.why(at, level[l], '%d program%s with %s known holes: %s. No repaired version is out yet.' % (len(xs), '' if len(xs) == 1 else 's', word, ', '.join(xs[:3]) + (' and others' if len(xs) > 3 else '')),
                  'Nothing to install yet: the vulnerability check will show when there is. Meanwhile keep these programs away from what comes in from outside.', '#vulnerabilities')
            continue
        g.why(at, level[l], '%d program%s with %s known holes: %s.' % (len(xs), '' if len(xs) == 1 else 's', word, ', '.join(xs[:3]) + (' and others' if len(xs) > 3 else '')), 'Install the repaired version of each.' if l != 'medium' else 'Bring them up to date with the next updates.', '#vulnerabilities')


def _weak(g, days, now):
    import hcp_webcheck
    for f in hcp_webcheck.listing()['FOUND']:
        if not f['GONE'] and not f['FINE'] and f['LEVEL'] != 'low':
            i = 'website:' + f['SITE']
            g.why(i, f['LEVEL'], f['NAME'] + '.', re.split(r'(?<=[.]) ', str(f.get('FIX') or ''))[0], '#websitecheck/' + f['SITE'])
            if i in g.nodes:
                g.nodes[i]['TO'] = '#websitecheck/' + f['SITE']


def _tried(g, days, now):
    """An attack on a hole that is really here, answered as if it worked."""
    import hcp_vuln
    import hcp_vulntries
    for f in hcp_vulntries.attach(hcp_vuln.listing())['FOUND']:
        if not f['GONE'] and not f['FINE'] and (f.get('TRIED') or {}).get('RESULT') == 'given':
            g.why(SERVER if f['PART'] == 'server' else 'website:' + str(f['WHERE']).lower(), 'high', 'An attack on a known hole in %s was answered as if it worked.' % f['NAME'],
                  'Look at what was asked for, then install the repaired version.', '#vulnerabilities/' + f['KEY'])


def _leaked(g, days, now):
    """Passwords found on the list of leaked ones at a sign-in, and still the same."""
    import hashlib
    import hcp_pwcheck
    db = _read('holds')
    if not db:
        return
    try:
        for who, mark in db.execute('SELECT who, mark FROM leaked_told').fetchall() if _has(db, 'leaked_told') else ():
            i = 'mailbox:' + _ascii(who) if '@' in who else 'account:' + who
            if i in g.nodes and hashlib.sha256((hcp_pwcheck.stored(who) or '').encode()).hexdigest() == mark:
                g.why(i, 'high', 'Its password is on the list of leaked passwords.', 'Set a new password that is used nowhere else.', g.nodes[i]['TO'])
    finally:
        db.close()


def _seen_outside(g, days, now):
    import hcp_outside
    for f in hcp_outside.listing()['FINDINGS']:
        if f['GONE'] or f['FINE'] or f['LEVEL'] == 'low':
            continue
        kind, _, name = f['KEY'].partition(':')
        at = next((w for w in ('website:' + name, 'website:' + re.sub(r'^www[.]', '', name)) if w in g.nodes), SERVER) if kind != 'port' else SERVER
        g.why(at, f['LEVEL'], 'Seen from outside: %s.' % f['TITLE'].rstrip('.'), re.split(r'(?<=[.]) ', str(f['FIX'] or ''))[0], '#outside')


def _cloud(g, days, now):
    import hcp_cloud
    for f in hcp_cloud.listing()['FINDINGS']:
        if f['GONE'] or f['FINE'] or f['LEVEL'] == 'low':
            continue
        g.why(SERVER, f['LEVEL'], f['TITLE'].rstrip('.') + '.', f['FIX'], '#cloud')


def _updates(g, days, now):
    """What the last look for updates found (nothing is looked for here)."""
    import hcp_patch
    s = hcp_patch._load().get('server') or {}
    held = set(s.get('HELD', []))
    late = [p for p in s.get('PENDING', []) if p.get('SECURITY') == 'yes' and p.get('NAME') not in held and now - (p.get('SEEN') or now) > 3 * 86400]
    if late:
        g.why(SERVER, 'medium', '%d security update%s waiting for more than three days.' % (len(late), ' has been' if len(late) == 1 else 's have been'), 'Install the updates.', '#mdm/updates')
    if s.get('REBOOT') == 'yes':
        g.why(SERVER, 'low', 'It needs a restart before some updates take effect.', 'Restart it at a quiet time.', '#mdm/updates')


def _uses(g, days, now):
    """Which websites use which databases (hcp_uses: named in their files, or seen connected)."""
    import hcp_uses
    k = hcp_uses.known()
    for base, kind in k['OTHERS']:
        _unlisted(g, base, kind)
    for site, base, first, last in k['SEEN']:
        _unlisted(g, base)
        g.link('website:' + site, 'database:' + base, 'uses', last)
    files = {}
    for site, base, name in k['NAMED']:
        files.setdefault((site, base), []).append(name)
    for (site, base), names in files.items():
        g.link('website:' + site, 'database:' + base, 'uses', note='named in ' + ', '.join(names))


def _unlisted(g, base, kind=''):
    """A database that is on the server and not in the panel's list."""
    import hcp_uses
    if 'database:' + base not in g.nodes:
        if base in hcp_uses.SHARED:
            g.add('database', base, hcp_uses.SHARED[base], 'one for the whole server')
        else:
            g.add('database', base, sub=(kind + ', ' if kind else '') + ('belongs to a program of the server' if base in hcp_uses.TOOLS else "not in the panel's list"))


def _live(g):
    """What is connected right now, as rows whose things are in the graph. Not a part of what is linked."""
    import hcp_uses
    rows, missing = hcp_uses.live(named=[(a[8:], b[9:]) for (a, b, rel), v in g.links.items() if rel == 'uses' and v[2]])
    g.missing += [m + ' (not answering)' for m in missing]
    for r in rows:
        if r['AT'].startswith('database:'):
            _unlisted(g, r['AT'][9:])
    return rows


def _read_at():
    import hcp_uses
    k = hcp_uses.known()
    return {'AT': k['AT'], 'SINCE': k['SINCE']}


def _groups(g, days, now):
    db = _read('directory')
    if not db:
        return
    try:
        if _has(db, 'mail_groups') and _has(db, 'mail_group_members'):
            for r in db.execute('SELECT address, name FROM mail_groups'):
                g.add('group', _ascii(r['address']), r['name'], r['address'], '#mailrules')
            for r in db.execute('SELECT address, member FROM mail_group_members'):
                g.link('mailbox:' + _ascii(r['member']), 'group:' + _ascii(r['address']), 'member')
        if _has(db, 'sites') and _has(db, 'site_members'):
            for r in db.execute('SELECT id, name, org, state FROM sites'):
                g.add('site', str(r['id']), r['name'], r['org'], '#connected')
            for r in db.execute('SELECT site, mailbox, roles FROM site_members'):
                g.link('mailbox:' + _ascii(r['mailbox']), 'site:%s' % r['site'], 'signs', note=str(r['roles'] or '').strip('[]').replace('"', '')[:80])
    finally:
        db.close()


PARTS = (('accounts, mailboxes and websites', _accounts), ('devices', _devices), ('sign-ins', _signins), ('visitors', _visitors), ('bans', _bans), ('held mailboxes', _holds),
         ('known holes', _holes), ('attacks on known holes', _tried), ('the website check', _weak), ('leaked passwords', _leaked), ('the outside view', _seen_outside), ('cloud and containers', _cloud), ('updates', _updates), ('which websites use which databases', _uses), ('groups and connected sites', _groups))


def build(days=30, now=None):
    g, now = Graph(), int(now or time.time())
    for name, part in PARTS:
        try:
            part(g, days, now)
        except Exception as e:      # (one store that can't be read: the rest is still true, and it is told what is missing)
            g.missing.append('%s (%s)' % (name, type(e).__name__))
    return g


# --- what opens what --------------------------------------------------------------------------

OPENS = {       # rel: (from A to B?, in words)
    'admin': (True, 'administers it'),
    'mailbox': (True, 'can set a new password for it'),
    'website': (True, 'can change its files'),
    'database': (True, 'can open it'),
    'uses': (True, 'uses it, so it has the way in'),
    'device': (False, 'is signed in there, or may be'),
    'browser': (False, 'is signed in there, or may be'),
    'on': (True, 'has what is saved in it'),
    'reset': (True, 'gets the mail that sets a new password'),
    'reads': (True, 'can read it'),
    'manages': (True, 'can read and change it'),
    'forwards': (False, 'gets its mail'),
    'signs': (True, 'can sign in to it'),
}


def _opens(g, rels=False):
    """(ahead, back): {a: [(b, how)]} of what opens what, and the same the other way. RELS: (b, how, rel)."""
    ahead, back = {}, {}
    def say(a, b, text, rel):
        ahead.setdefault(a, []).append((b, text, rel) if rels else (b, text))
        back.setdefault(b, []).append((a, text, rel) if rels else (a, text))
    of = {}
    for (a, b, rel), (_, _, note) in g.links.items():
        if rel in ('website', 'database'):
            of.setdefault(a, []).append(b)
        if rel in OPENS and note != SECOND:
            forth, text = OPENS[rel]
            say(*((a, b) if forth else (b, a)), text, rel)
    # a website's program runs as its account: broken into, it gets at the account's other files and databases
    for things in of.values():
        for a in things:
            if a.startswith('website:'):
                for b in things:
                    if a != b:
                        say(a, b, 'runs as the same account', 'same')
    return ahead, back


def _walk(start, ways, most=400, stop=()):
    seen, todo, out = {start}, deque([(start, 0)]), []
    while todo and len(out) < most:
        i, step = todo.popleft()
        if i in stop and i != start:
            continue
        for j, text in ways.get(i, ()):
            if j not in seen:
                seen.add(j)
                out.append((j, i, text, step + 1))
                todo.append((j, step + 1))
    return out


def brief(n, links=None):
    out = {k: n[k] for k in ('ID', 'KIND', 'NAME', 'SUB', 'LEVEL')}
    if links is not None:
        out.update(LINKS=links, WHY=n['WHY'][:1])
    return out


def _now(g, rows, i=None):
    """The live rows about I (or that I is the other end of), with what is at the other end."""
    out = []
    for r in rows if rows is not None else ():
        kind, name = r['WHO']
        who = '%s:%s' % (kind, name) if kind != 'program' else ''
        if r['AT'] not in g.nodes or i not in (r['AT'], who, 'address:' + r['FROM']):
            continue
        at = 'address:' + r['FROM']
        out.append({'THING': brief(g.nodes[r['AT']]), 'WITH': brief(g.nodes[who]) if who in g.nodes else None, 'PROGRAM': name if kind == 'program' else '' if who in g.nodes else name,
                    'USER': r['USER'], 'FROM': r['FROM'], 'KNOWN': 'yes' if at in g.nodes else 'no', 'STATE': r['STATE'], 'N': r['N'], 'FOR': r['FOR']})
    return out


def _safely(g):
    try:
        return _live(g)
    except Exception as e:
        g.missing.append('what is connected now (%s)' % type(e).__name__)
        return []


def now_only(i):
    """Just what is connected to I now, for looking again every few seconds."""
    g = Graph()
    for part in (_accounts, _uses):
        part(g, 1, int(time.time()))
    rows = _safely(g)
    if i.startswith('address:'):
        g.add('address', i[8:])
    return {'LIVE': _now(g, rows, i), 'MISSING': g.missing, 'AT': int(time.time())}


def listing(days=30, now=None, g=None, live=None):
    g = g or build(days, now)
    live = _safely(g) if live is None else live
    open_ = {}
    for r in live:
        for i in {r['AT'], '%s:%s' % tuple(r['WHO'])}:
            open_[i] = open_.get(i, 0) + r['N']
    count = {}
    for a, b, _ in g.links:
        count[a] = count.get(a, 0) + 1
        count[b] = count.get(b, 0) + 1
    nodes = [dict(brief(n, count.get(i, 0)), NOW=open_.get(i, 0)) for i, n in g.nodes.items()]
    nodes.sort(key=lambda n: (LEVELS.index(n['LEVEL']), KINDS.index(n['KIND']), -n['LINKS'], n['NAME'].lower()))
    return {'NODES': nodes, 'LINKS': len(g.links), 'DAYS': days, 'MISSING': g.missing}


def one(i, days=30, now=None, g=None, live=None):
    """One thing with everything around it; None when it isn't there."""
    g = g or build(days, now)
    live = _safely(g) if live is None else live
    n = g.nodes.get(i)
    if not n:
        return None
    links = []
    for (a, b, rel), (last, count, note) in g.links.items():
        if i in (a, b):
            links.append({'REL': rel, 'OUT': 'yes' if a == i else 'no', 'TEXT': READS[rel][0 if a == i else 1], 'LAST': last, 'COUNT': count, 'NOTE': note, 'NODE': brief(g.nodes[b if a == i else a])})
    links.sort(key=lambda l: (KINDS.index(l['NODE']['KIND']), LEVELS.index(l['NODE']['LEVEL']), -l['LAST'], l['NODE']['NAME'].lower()))
    ahead, back = _opens(g)
    all_ = 'yes' if i == SERVER else ''
    reach = [] if i == SERVER else _walk(i, ahead)
    if any(r[0] == SERVER for r in reach):
        # (whoever has the server has everything on it: said once, not listed)
        all_, reach = 'yes', [r for r in reach if r[3] <= next(x[3] for x in reach if x[0] == SERVER)]
    into = _walk(i, back)
    known = {r[0] for r in into} | {i}
    if n['KIND'] in ('account', 'mailbox', 'website', 'database'):
        # whoever administers the server, too
        for r in [(SERVER, i, 'holds it', 1)] + _walk(SERVER, back):
            if r[0] not in known:
                known.add(r[0])
                into.append(r if r[0] == SERVER else (r[0], r[1], r[2], r[3] + 1))
    into.sort(key=lambda r: r[3])
    tell = lambda rows: [{'NODE': brief(g.nodes[j]), 'BY': text, 'VIA': g.nodes[via]['NAME'], 'STEP': step} for j, via, text, step in rows]
    return {'NODE': n, 'LINKS': links, 'REACH': tell(reach), 'ALL': all_, 'INTO': tell(into), 'DAYS': days, 'MISSING': g.missing, 'LIVE': _now(g, live, i), 'READ': _read_at() if n['KIND'] == 'database' else None}
