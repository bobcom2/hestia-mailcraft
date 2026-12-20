"""The paper trail's seal: the security event log (hcp_events) made tamper-evident, day by day.

Once a day is over (and a margin for logs read late), it is sealed: each of its events gets a
hash of the parts that never change (when, where from, what, who, the details; not the count,
the last time or the flags, which are updated later on purpose), the day gets a digest of those
hashes and of the day before's digest, and the digest is signed with SLH-DSA (a signature built
only from hashes). The seals are kept in /var/lib/hestia-events/seals, which the server backup
takes offsite: a copy from a backup shows whether a seal itself was written again later.

Checking (verify) finds an event changed, an event gone (unless its day is past the 400 days the
log keeps), an event added to a sealed day, a seal that no longer fits the chain, and a signature
that doesn't match. The daily run seals, checks, and tells the owner when the check finds
something new. Mailboxes under legal hold (hcp_mailrules) are kept past the 400 days.

It only reads the log; nothing here changes an event.
"""
import base64
import glob
import hashlib
import json
import os
import subprocess
import tempfile
import time

import hcp_events as ev

HESTIA = ev.HESTIA
SEALS = os.path.join(ev.STATE, 'seals')
CHAIN = os.path.join(SEALS, 'chain.txt')
VERIFIED = os.path.join(SEALS, 'verified.json')
KEY = os.path.join(HESTIA, 'conf', 'trail-sign.key')   # in the vault's kit group when the vault is on
PUB = os.path.join(SEALS, 'trail-sign.pub')
ALG = 'sha256'
SIG_ALG = 'SLH-DSA-SHA2-128s'
MARGIN = 3 * 3600          # a day is sealed this long after it ends: logs are read every 5 minutes
GENESIS = '0' * 64
COLUMNS = 'id, ts, source, kind, account, mailbox, actor, ip, country, agent, detail, key'
HOLD_LIST = '/etc/exim4/hcp-legalhold'


class Fail(Exception):
    pass


# ------------------------------------------------------------------ hashing

def row_hash(row):
    """The hash of an event's parts that never change (ROW: the COLUMNS, in order)."""
    text = json.dumps(list(row), separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def rows_hash(pairs):
    h = hashlib.sha256()
    for rid, rh in pairs:
        h.update(('%d:%s\n' % (rid, rh)).encode())
    return h.hexdigest()


def digest(day, prev, rows_h):
    return hashlib.sha256(('%s\n%s\n%s\n%s' % (ALG, day, prev, rows_h)).encode()).hexdigest()


def day_bounds(day):
    """The first and last second of DAY (YYYY-MM-DD, the server's local time)."""
    t = time.strptime(day, '%Y-%m-%d')
    start = int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1)))
    end = int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday + 1, 0, 0, 0, 0, 0, -1)))
    return start, end


def day_of(ts):
    return time.strftime('%Y-%m-%d', time.localtime(ts))


def next_day(day):
    return day_of(day_bounds(day)[1] + 60)


# ------------------------------------------------------------------ signing (SLH-DSA, OpenSSL 3.5+)

def _openssl(args, data=None):
    return subprocess.run(['openssl'] + args, input=data, capture_output=True, timeout=120)


def can_sign():
    r = _openssl(['list', '-signature-algorithms'])
    return r.returncode == 0 and SIG_ALG.upper().encode() in r.stdout.upper()


def ensure_key():
    """The signing key (made once) and its public half beside the seals. '' when OpenSSL can't."""
    if not can_sign():
        return ''
    os.makedirs(SEALS, mode=0o700, exist_ok=True)
    if not os.path.exists(KEY):
        tmp = KEY + '.new'
        old = os.umask(0o077)
        try:
            r = _openssl(['genpkey', '-algorithm', SIG_ALG, '-out', tmp])
        finally:
            os.umask(old)
        if r.returncode != 0:
            raise Fail('could not make the signing key: %s' % r.stderr.decode(errors='replace')[:200])
        os.chmod(tmp, 0o600)
        os.replace(tmp, KEY)
    r = _openssl(['pkey', '-in', KEY, '-pubout'])
    if r.returncode != 0:
        raise Fail('could not read the signing key: %s' % r.stderr.decode(errors='replace')[:200])
    if not os.path.exists(PUB) or open(PUB, 'rb').read() != r.stdout:
        with open(PUB + '.new', 'wb') as f:
            f.write(r.stdout)
        os.replace(PUB + '.new', PUB)
    return SIG_ALG


def _with_file(data, fn):
    fd, path = tempfile.mkstemp(dir=SEALS, prefix='.sig-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        return fn(path)
    finally:
        os.unlink(path)


def sign(text):
    def go(path):
        r = _openssl(['pkeyutl', '-sign', '-inkey', KEY, '-rawin', '-in', path])
        if r.returncode != 0:
            raise Fail('signing failed: %s' % r.stderr.decode(errors='replace')[:200])
        return base64.b64encode(r.stdout).decode()
    return _with_file(text.encode(), go)


def check_signature(text, sig, pub=PUB):
    if not os.path.exists(pub):
        return False
    def go(msg):
        def go2(sigpath):
            r = _openssl(['pkeyutl', '-verify', '-pubin', '-inkey', pub, '-rawin', '-in', msg, '-sigfile', sigpath])
            return r.returncode == 0
        return _with_file(base64.b64decode(sig), go2)
    return _with_file(text.encode(), go)


# ------------------------------------------------------------------ the seals

def seal_path(day):
    return os.path.join(SEALS, day + '.json')


def seals():
    """The sealed days, oldest first."""
    return sorted(os.path.basename(p)[:-5] for p in glob.glob(os.path.join(SEALS, '????-??-??.json')))


def load(day):
    with open(seal_path(day), encoding='utf-8') as f:
        return json.load(f)


def _rows(db, day):
    start, end = day_bounds(day)
    return db.execute('SELECT %s FROM events WHERE ts >= ? AND ts < ? ORDER BY id' % COLUMNS, (start, end)).fetchall()


def seal(now=None, db=None):
    """Seals every day that ended (with the margin) and isn't sealed yet. Returns the days sealed."""
    now = int(now or time.time())
    own = db is None
    db = db or ev.connect()
    try:
        os.makedirs(SEALS, mode=0o700, exist_ok=True)
        sig_alg = ensure_key()
        done = seals()
        if done:
            day, prev = next_day(done[-1]), load(done[-1])['DIGEST']
        else:
            first = db.execute('SELECT MIN(ts) FROM events').fetchone()[0]
            if first is None:
                return []
            day, prev = day_of(first), GENESIS
        out = []
        while day_bounds(day)[1] + MARGIN <= now:
            pairs = [(r[0], row_hash(r)) for r in _rows(db, day)]
            rh = rows_hash(pairs)
            d = digest(day, prev, rh)
            rec = {'DAY': day, 'ALG': ALG, 'COUNT': len(pairs), 'ROWS': [[i, h] for i, h in pairs], 'ROWS_HASH': rh,
                   'PREV': prev, 'DIGEST': d, 'AT': now, 'SIG_ALG': sig_alg, 'SIG': sign('%s %s' % (day, d)) if sig_alg else ''}
            with open(seal_path(day) + '.new', 'w', encoding='utf-8') as f:
                json.dump(rec, f, separators=(',', ':'))
            os.replace(seal_path(day) + '.new', seal_path(day))
            with open(CHAIN, 'a', encoding='utf-8') as f:
                f.write('%s %s %d\n' % (day, d, len(pairs)))
            out.append(day)
            prev, day = d, next_day(day)
        return out
    finally:
        if own:
            db.close()


def verify(days=None, now=None, db=None, against=None):
    """Checks the seals against the log and against each other: [{'DAY', 'WHAT', 'DETAIL'}], [] when
    all is well. AGAINST: a chain.txt from a backup, compared line by line with the seals."""
    now = int(now or time.time())
    own = db is None
    db = db or ev.connect()
    problems = []
    try:
        all_days = seals()
        prev = GENESIS
        for n, day in enumerate(all_days):
            try:
                rec = load(day)
            except (OSError, ValueError):
                problems.append({'DAY': day, 'WHAT': 'unreadable', 'DETAIL': 'the seal file cannot be read'})
                prev = None
                continue
            if prev is not None and rec.get('PREV') != prev and not (n == 0 and rec.get('PREV') == GENESIS):
                problems.append({'DAY': day, 'WHAT': 'chain', 'DETAIL': "the seal doesn't follow the day before's"})
            pairs = [(int(i), h) for i, h in rec.get('ROWS', [])]
            if rows_hash(pairs) != rec.get('ROWS_HASH') or digest(day, rec.get('PREV', ''), rec.get('ROWS_HASH', '')) != rec.get('DIGEST'):
                problems.append({'DAY': day, 'WHAT': 'seal', 'DETAIL': 'the seal was written again after it was made'})
            if rec.get('SIG') and not check_signature('%s %s' % (day, rec.get('DIGEST')), rec['SIG']):
                problems.append({'DAY': day, 'WHAT': 'signature', 'DETAIL': "the signature doesn't match the seal"})
            prev = rec.get('DIGEST')
            if days and day not in days:
                continue
            start, end = day_bounds(day)
            have = {r[0]: r for r in _rows(db, day)}
            trimmed_ok = start < now - ev.KEEP_DAYS * 86400
            changed = [i for i, h in pairs if i in have and row_hash(have[i]) != h]
            gone = [i for i, h in pairs if i not in have]
            added = sorted(set(have) - {i for i, _ in pairs})
            if changed:
                problems.append({'DAY': day, 'WHAT': 'changed', 'DETAIL': '%d event(s) changed after the seal (ids %s)' % (len(changed), _ids(changed))})
            if gone and not trimmed_ok:
                problems.append({'DAY': day, 'WHAT': 'gone', 'DETAIL': '%d event(s) gone (ids %s)' % (len(gone), _ids(gone))})
            if added:
                problems.append({'DAY': day, 'WHAT': 'added', 'DETAIL': '%d event(s) added to the day after it was sealed (ids %s)' % (len(added), _ids(added))})
        if against:
            mine = {}
            if os.path.exists(CHAIN):
                for line in open(CHAIN, encoding='utf-8'):
                    p = line.split()
                    if len(p) >= 2:
                        mine[p[0]] = p[1]
            for line in open(against, encoding='utf-8'):
                p = line.split()
                if len(p) >= 2 and p[0] in mine and mine[p[0]] != p[1]:
                    problems.append({'DAY': p[0], 'WHAT': 'backup', 'DETAIL': "the seal doesn't match the copy in the backup"})
                elif len(p) >= 2 and p[0] not in mine:
                    problems.append({'DAY': p[0], 'WHAT': 'backup', 'DETAIL': 'the seal in the backup is missing here'})
        return problems
    finally:
        if own:
            db.close()


def _ids(ids):
    return ', '.join(str(i) for i in ids[:10]) + (' and more' if len(ids) > 10 else '')


def held_mailboxes():
    """The mailboxes under legal hold (hcp_mailrules writes the list for Exim)."""
    try:
        with open(HOLD_LIST, encoding='utf-8') as f:
            return [l.strip().lower() for l in f if l.strip() and not l.startswith('#')]
    except OSError:
        return []


def status():
    days = seals()
    last = {}
    try:
        with open(VERIFIED, encoding='utf-8') as f:
            last = json.load(f)
    except (OSError, ValueError):
        pass
    return {'SEALED': len(days), 'FIRST': days[0] if days else '', 'LAST': days[-1] if days else '',
            'SIGNED': 'yes' if os.path.exists(PUB) else 'no', 'SIG_ALG': SIG_ALG if os.path.exists(PUB) else '',
            'CHECKED': last.get('AT', 0), 'PROBLEMS': last.get('PROBLEMS', []), 'HELD': held_mailboxes()}


def daily(now=None, tell=True):
    """The daily run: seal, check everything, tell the owner about problems not told before."""
    now = int(now or time.time())
    sealed = seal(now)
    problems = verify(now=now)
    old = {}
    try:
        with open(VERIFIED, encoding='utf-8') as f:
            old = json.load(f)
    except (OSError, ValueError):
        pass
    known = {(p['DAY'], p['WHAT'], p['DETAIL']) for p in old.get('PROBLEMS', [])}
    new = [p for p in problems if (p['DAY'], p['WHAT'], p['DETAIL']) not in known]
    with open(VERIFIED + '.new', 'w', encoding='utf-8') as f:
        json.dump({'AT': now, 'PROBLEMS': problems}, f)
    os.replace(VERIFIED + '.new', VERIFIED)
    if new and tell:
        host = os.uname().nodename
        lines = ['%s  %s' % (p['DAY'], p['DETAIL']) for p in new[:40]]
        body = ('The check of the security event log on %s found something that changed after it was sealed:\n\n%s\n\n'
                "If nobody you know did this, someone with root on the server edited the log. The seals are also in the "
                'offsite backup. On the server: v-check-events-trail' % (host, '\n'.join(lines)))
        try:
            import hcp_vault
            hcp_vault._send(hcp_vault.owner_email(), 'The event log on %s was changed (%d)' % (host, len(new)), body)
            subprocess.run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), hcp_vault._root_user(),
                            'The event log was changed', '<p>%s</p>' % '<br>'.join(l.replace('<', '&lt;') for l in lines[:10])],
                           timeout=30, check=False)
        except Exception:
            pass
    return {'SEALED': sealed, 'PROBLEMS': problems, 'NEW': new}
