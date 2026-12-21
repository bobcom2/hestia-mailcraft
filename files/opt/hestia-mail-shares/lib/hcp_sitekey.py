"""Site keys: what this server saw against a website, for the website's own admin pages.

A website (its back end) asks https://PANEL/api/site-security/?days=N with
"Authorization: Bearer KEY" and gets what BezearOps knows about the attacks on its own web
domains: totals, the kinds of attack, countries, the addresses, the paths tried, per day. Nothing
about other websites, mail or the server's traps.

Root makes a key for one or more web domains (v-add-site-security-key); only its SHA-256 is
kept. Too many wrong keys from one address are turned away for a while.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time

FILE = '/var/lib/hestia-mail-shares/site-keys.json'
PREFIX = 'bzs_'
KEY = re.compile(r'bzs_[0-9a-f]{48}')
DOMAIN = re.compile(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}')
TRIES, TRIES_WINDOW = 10, 600
DAYS_MAX = 90
TOP = 50


class Refused(Exception):
    pass


def _load(path=None):
    try:
        with open(path or FILE, encoding='utf-8') as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault('keys', [])
    d.setdefault('bad', {})
    return d


def _save(d, path=None):
    path = path or FILE
    tmp = path + '.new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, path)


def _hash(key):
    return hashlib.sha256(key.encode()).hexdigest()


def web_domains():
    """Every web domain this server holds (with its aliases)."""
    import subprocess
    out = set()
    try:
        users = json.loads(subprocess.run(['/usr/local/hestia/bin/v-list-users', 'json'], capture_output=True, text=True,
                                          timeout=60).stdout or '{}')
        for u in users:
            web = json.loads(subprocess.run(['/usr/local/hestia/bin/v-list-web-domains', u, 'json'], capture_output=True,
                                            text=True, timeout=60).stdout or '{}')
            for d, row in web.items():
                out.add(d.lower())
                out.update(a.strip().lower() for a in (row.get('ALIAS') or '').split(',') if a.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return out


def add(domains, label='', path=None, held=None, now=None):
    """A new key for DOMAINS (web domains of this server). The key itself is given once."""
    names = sorted({d.strip().lower() for d in domains if d.strip()})
    if not names or any(not DOMAIN.fullmatch(d) for d in names):
        raise Refused('give one or more web domains')
    held = web_domains() if held is None else held
    missing = [d for d in names if d not in held]
    if missing:
        raise Refused('not a web domain of this server: ' + ', '.join(missing))
    label = re.sub(r'[^\w .@-]', '', label or '')[:60]
    key = PREFIX + secrets.token_hex(24)
    d = _load(path)
    kid = secrets.token_hex(4)
    d['keys'].append({'id': kid, 'hash': _hash(key), 'domains': names, 'label': label,
                      'made': int(now or time.time()), 'used': 0, 'uses': 0})
    _save(d, path)
    return {'ID': kid, 'KEY': key, 'DOMAINS': names, 'LABEL': label}


def delete(kid, path=None):
    d = _load(path)
    keep = [k for k in d['keys'] if k['id'] != kid]
    if len(keep) == len(d['keys']):
        raise Refused('no such key')
    d['keys'] = keep
    _save(d, path)


def listing(path=None):
    return [{'ID': k['id'], 'DOMAINS': k['domains'], 'LABEL': k.get('label', ''), 'MADE': k.get('made', 0),
             'LAST_USED': k.get('used', 0), 'USES': k.get('uses', 0)} for k in _load(path)['keys']]


def check(key, ip, path=None, now=None):
    """The key's record, or None. Counts wrong tries per address and the uses of a good key."""
    now = int(now or time.time())
    d = _load(path)
    ip = re.sub(r'[^0-9a-fA-F:.]', '', ip or '')[:45] or 'unknown'
    tries = [t for t in d['bad'].get(ip, []) if now - t < TRIES_WINDOW]
    d['bad'] = {a: [t for t in ts if now - t < TRIES_WINDOW] for a, ts in d['bad'].items()}
    d['bad'] = {a: ts for a, ts in d['bad'].items() if ts}
    if len(tries) >= TRIES:
        return None
    found = None
    if key and KEY.fullmatch(key):
        h = _hash(key)
        for k in d['keys']:
            if hmac.compare_digest(k['hash'], h):
                found = k
    if found is None:
        d['bad'].setdefault(ip, []).append(now)
        _save(d, path)
        return None
    found['used'], found['uses'] = now, found.get('uses', 0) + 1
    _save(d, path)
    return found


def _top(d, n=TOP):
    return [{'NAME': k, 'COUNT': v} for k, v in sorted(d.items(), key=lambda x: (-x[1], x[0]))[:n]]


def shape(p, domains):
    """What a website is told, out of hcp_security.patterns() for its domains."""
    return {
        'DOMAINS': list(domains), 'DAYS': p['DAYS'], 'SINCE': p['SINCE'], 'MADE': int(time.time()),
        'ALERTS': p['ALERTS'], 'ADDRESSES': p['ADDRESSES'], 'BANNED': p['BANNED'],
        'ATTACKS': _top(p['ATTACKS']), 'COUNTRIES': _top(p['COUNTRIES']), 'PATHS': _top(p['PATHS']),
        'SITES': _top(p['SITES']), 'PER_DAY': p['PER_DAY'], 'PER_HOUR': p['PER_HOUR'],
        'ATTACKERS': [{k: a.get(k) for k in ('IP', 'COUNTRY', 'NETWORK', 'RANGE', 'METRO', 'ALERTS', 'LAST', 'BANNED', 'ATTACKS')}
                      for a in p['ATTACKERS'][:TOP]],
        'REPEAT': [{k: a.get(k) for k in ('IP', 'COUNTRY', 'NETWORK', 'ALERTS', 'DAYS', 'FIRST', 'LAST', 'ATTACKS')}
                   for a in p['REPEAT'][:TOP]],
        'PROVIDERS': p['PROVIDERS'][:20], 'CAMPAIGNS': p['CAMPAIGNS'][:20], 'METROS': p['METROS'][:20],
    }


def report(key, ip, days=7, path=None, patterns=None):
    """(code, body): 200 with the report, 401 for a wrong key, 429 for too many wrong tries."""
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 7
    days = max(1, min(DAYS_MAX, days))
    k = check(key, ip, path)
    if k is None:
        d = _load(path)
        many = len(d['bad'].get(re.sub(r'[^0-9a-fA-F:.]', '', ip or '')[:45] or 'unknown', [])) >= TRIES
        return (429, {'error': 'too many wrong keys; try later'}) if many else (401, {'error': 'send the site key'})
    if patterns is None:
        import hcp_security
        patterns = hcp_security.patterns
    return 200, shape(patterns(days, sites=k['domains']), k['domains'])


def test():
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        f = os.path.join(t, 'k.json')
        held = {'a.example', 'b.example'}
        for bad in ([], ['x'], ['c.example'], ['a.example', 'nope.example']):
            try:
                add(bad, path=f, held=held)
                raise AssertionError(bad)
            except Refused:
                pass
        k = add(['A.example', 'b.example'], 'Site <b>', path=f, held=held)
        assert KEY.fullmatch(k['KEY']) and k['DOMAINS'] == ['a.example', 'b.example'] and k['LABEL'] == 'Site b'
        assert k['KEY'] not in open(f).read() and oct(os.stat(f).st_mode & 0o777) in ('0o600', '0o666')
        seen = {}

        def fake(days, sites=None):
            seen['days'], seen['sites'] = days, sites
            return {'DAYS': days, 'SINCE': 1, 'ALERTS': 2, 'ADDRESSES': 1, 'BANNED': 1, 'ATTACKS': {'x': 2}, 'COUNTRIES': {'US': 2},
                    'PATHS': {'/a': 1}, 'SITES': {'a.example': 2}, 'PER_DAY': {}, 'PER_HOUR': {}, 'REPEAT': [], 'PROVIDERS': [],
                    'CAMPAIGNS': [], 'METROS': [], 'USERNAMES': {'secret': 1},
                    'ATTACKERS': [{'IP': '1.2.3.4', 'COUNTRY': 'US', 'ALERTS': 2, 'SITES': ['a.example', 'other.example']}]}
        code, body = report(k['KEY'], '9.9.9.9', '500', path=f, patterns=fake)
        assert code == 200 and seen == {'days': 90, 'sites': ['a.example', 'b.example']}
        assert body['ATTACKS'] == [{'NAME': 'x', 'COUNT': 2}] and 'USERNAMES' not in body and 'SITES' not in body['ATTACKERS'][0]
        assert listing(f)[0]['USES'] == 1 and listing(f)[0]['LAST_USED'] > 0
        assert report('', '9.9.9.9', 7, path=f, patterns=fake)[0] == 401
        assert report('bzs_' + '0' * 48, '9.9.9.9', 7, path=f, patterns=fake)[0] == 401
        for _ in range(TRIES):
            report('nope', '8.8.8.8', 7, path=f, patterns=fake)
        assert report(k['KEY'], '8.8.8.8', 7, path=f, patterns=fake)[0] == 429      # even the right key, from there
        assert report(k['KEY'], '9.9.9.9', 7, path=f, patterns=fake)[0] == 200
        assert check(k['KEY'], '8.8.8.8', path=f, now=time.time() + TRIES_WINDOW + 1)
        delete(k['ID'], path=f)
        assert report(k['KEY'], '7.7.7.7', 7, path=f, patterns=fake)[0] == 401 and listing(f) == []
        try:
            delete('nope', path=f)
            raise AssertionError
        except Refused:
            pass
    print('hcp_sitekey: ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['test']:
        test()
