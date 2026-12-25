"""HestiaCP kit: browsers a panel user keeps away: from their own websites, from signing in to
their own account in the panel, or both.

An address block (hcp_siteblock) stops everyone behind that address and misses a person who moves
to another network. This one stops one browser, wherever it connects from: the visitor the
footprints know (hcp_footprint), by every cookie that visitor has. A browser that clears its
cookies gets a new one, but its fingerprint brings it back to the same visitor on the same network
or city (hcp_footprint._relink), and the block follows within a minute (the block notice's timer).
It is not proof against someone who changes browser or device: that is another visitor.

  - websites: nginx reads the cookie (MAP) and each website of the user refuses it
    (nginx.conf_hcp_browsers); with the block notice on, the visitor is told so
  - signing in: the panel's PHP reads PANEL (web/inc/hcp_footprint.php) on every page: the
    session of a blocked browser ends, whatever password it has

The blocks of a user are kept in data/users/USER/browser-blocks.json:
    {visitor: {"SITES": true, "SIGNIN": true, "ADDED": 1765000000, "UNTIL": 0, "NOTE": "..."}}
"""
import contextlib
import glob
import hashlib
import json
import os
import re
import time

import hcp_footprint as fp
import hcp_security as sec
import hcp_siteblock as sb

INCLUDE = 'hcp_browsers'
NAME = 'browser-blocks.json'
MAP = '/etc/nginx/conf.d/hestia-browser-blocks.conf'
PANEL = os.path.join(sec.HESTIA, 'data', 'browser-blocks.panel')
LOCK = '/run/hestia-browser-blocks.lock'
MAX_BLOCKS = 200
WHERE = {'sites': (True, False), 'signin': (False, True), 'both': (True, True)}
ID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'


def var_of(user):
    return 'hcp_nb_' + hashlib.sha1(user.encode()).hexdigest()[:12]


def _path(user):
    return os.path.join(os.path.dirname(sb._path(user)), NAME)


def read(user):
    try:
        with open(_path(user), encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(user, blocks):
    path = _path(user)
    if not blocks:
        if os.path.exists(path):
            os.remove(path)
        return
    with open(path + '.new', 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o640)
        json.dump(blocks, f, indent=1, sort_keys=True)
    os.replace(path + '.new', path)


def _users():
    return [u for u, _ in sb.sec_users() if os.path.isdir(os.path.join(sec.HESTIA, 'data', 'users', u))]


def _text(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError:
        return None


def _put(path, text):
    if text is None:
        if os.path.exists(path):
            os.remove(path)
        return
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', 0o644)
    if path == PANEL:
        import grp
        try:
            os.chown(path + '.new', 0, grp.getgrnam('hestiaweb').gr_gid)
            os.chmod(path + '.new', 0o640)
        except (KeyError, OSError):
            pass
    os.replace(path + '.new', path)


class _Lock:
    def __enter__(self):
        import fcntl
        self.f = open(LOCK, 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *_):
        self.f.close()


def sync():
    """nginx's part and the panel's list as the blocks are now, with every cookie the blocked
    browsers have by now; blocks whose time is up go. nginx checks it before it is reloaded, and
    everything is put back when it refuses. Returns how many files changed."""
    with _Lock():
        blocks = {}
        for user in _users():
            all_ = read(user)
            live = sb._live(all_)
            if live != all_:
                _save(user, live)
            if live:
                blocks[user] = live
        if not blocks and not os.path.exists(MAP) and not os.path.exists(PANEL):
            return 0
        cookies, panel = {}, {}
        if blocks:
            with contextlib.closing(fp.connect()) as db:
                for user, live in blocks.items():
                    for vid, b in live.items():
                        root = fp._root(db, vid)
                        ids = sorted(c for (c,) in db.execute('SELECT cookie_id FROM cookies WHERE uuid = ?', (root,))
                                     if re.fullmatch(r'[0-9a-f]{32}', c))
                        if b.get('SITES'):
                            cookies.setdefault(user, set()).update(ids)
                        if b.get('SIGNIN'):
                            panel.setdefault(user, set()).update([vid, root] + ids)
        want = {PANEL: json.dumps({u: sorted(v) for u, v in sorted(panel.items())}, indent=1) + '\n' if panel else None}
        if os.path.isdir(os.path.dirname(MAP)):
            # every user has a map, empty or not: the block notice's part of their websites names it
            out = ['# HestiaCP kit (v-add-user-browser-block): browsers each user keeps from their websites,',
                   '# by the cookie of their visitor footprint.',
                   'map $cookie_hcp_fp $hcp_browser {', '\tdefault "";', '\t"~^(?<hcp_browser_id>[0-9a-f]{32})\\." $hcp_browser_id;', '}']
            for user in _users():
                out += ['# ' + user, 'map $hcp_browser $%s {' % var_of(user), '\tdefault "";']
                out += ['\t%s browser;' % c for c in sorted(cookies.get(user, ()))] + ['}']
            want[MAP] = '\n'.join(out) + '\n'
            for user in cookies:
                for _, folder in sb.sites_of(user):
                    for name in ('nginx.conf_', 'nginx.ssl.conf_'):
                        want[os.path.join(folder, name + INCLUDE)] = (
                            '# HestiaCP kit (v-add-user-browser-block): browsers this user keeps from their websites\n'
                            'if ($%s) { return 403; }\n' % var_of(user))
        have = set(glob.glob('/home/*/conf/web/*/nginx*.conf_' + INCLUDE)) | set(want)
        before = {p: _text(p) for p in have}
        before = {p: t for p, t in before.items() if t != want.get(p)}
        for p in before:
            _put(p, want.get(p))
        if set(before) - {PANEL}:
            code, out, err = sec._run(['nginx', '-t'])
            if code != 0:
                for p, t in before.items():
                    _put(p, t)
                raise sec.Fail(sec.E_CONNECT, 'nginx did not take the browser blocks (put back as it was): %s' % (err or out).strip()[-300:])
            sec._run(['systemctl', 'reload', 'nginx'])
    if before:
        try:
            import hcp_blocknotice as bn          # the notice names the map once it is there
            if bn.nginx_on():
                bn.nginx_sync(True)
        except Exception as e:  # noqa: BLE001 - refused without the notice's page until its timer runs
            print('the block notice was not told: %s' % type(e).__name__)
    return len(before)


def _visitor(db, vid):
    vid = (vid or '').strip().lower()
    if not re.fullmatch(ID, vid):
        raise sec.Fail(sec.E_INVALID, 'not a visitor id: %s' % vid[:64])
    root = fp._root(db, vid)
    if not db.execute('SELECT 1 FROM visitors WHERE uuid = ?', (root,)).fetchone():
        raise sec.Fail(sec.E_NOTEXIST, 'no such visitor: %s' % vid)
    return root


def add(user, vid, where='both', days=0, note='', own=''):
    """OWN: the visitor (or its cookie) of whoever asks, which is never blocked: nobody locks
    themselves out by a wrong click."""
    blocks = sb._live(read(user))
    sb._path(user)
    if where not in WHERE:
        raise sec.Fail(sec.E_INVALID, 'where: sites, signin or both')
    days = int(days or 0)
    if days < 0 or days > sb.MAX_DAYS:
        raise sec.Fail(sec.E_INVALID, 'days: 0 (for good) to %d' % sb.MAX_DAYS)
    with contextlib.closing(fp.connect()) as db:
        root = _visitor(db, vid)
        for mine in str(own or '').split(','):
            if mine and root == (fp._root(db, mine) if re.fullmatch(ID, mine) else fp.visitor_of_cookie(mine)):
                raise sec.Fail(sec.E_FORBIDEN, 'that is the browser you are using now: not blocked')
        for k in [k for k in blocks if fp._root(db, k) == root]:
            blocks.pop(k)
    if len(blocks) >= MAX_BLOCKS:
        raise sec.Fail(sec.E_INVALID, 'at most %d browsers' % MAX_BLOCKS)
    now = int(time.time())
    before = read(user)
    sites, signin = WHERE[where]
    blocks[root] = {'SITES': sites, 'SIGNIN': signin, 'ADDED': now, 'UNTIL': now + days * 86400 if days else 0,
                    'NOTE': re.sub(r'[^\w .,:;/()@#+-]', '', note or '')[:120]}
    _save(user, blocks)
    try:
        sync()
    except sec.Fail:
        _save(user, before)
        raise
    return root


def delete(user, vid):
    blocks = read(user)
    with contextlib.closing(fp.connect()) as db:
        root = fp._root(db, (vid or '').strip().lower())
        gone = [k for k in blocks if fp._root(db, k) == root]
    if not gone:
        raise sec.Fail(sec.E_NOTEXIST, 'not blocked: %s' % (vid or '')[:64])
    for k in gone:
        blocks.pop(k)
    _save(user, blocks)
    sync()
    return root


def listing(user='all'):
    """{USERS: {user: its websites}, BLOCKS: [...]} of USER, or of everyone."""
    users = _users() if user == 'all' else [user]
    rows = []
    with contextlib.closing(fp.connect()) as db:
        for u in users:
            for vid, b in sb._live(read(u)).items():
                root = fp._root(db, vid)
                last = db.execute("SELECT ip, ua, ts FROM events WHERE uuid = ? AND ua != '' ORDER BY ts DESC LIMIT 1", (root,)).fetchone()
                rows.append({'USER': u, 'VISITOR': root, 'SITES': bool(b.get('SITES')), 'SIGNIN': bool(b.get('SIGNIN')),
                             'ADDED': b.get('ADDED', 0), 'UNTIL': b.get('UNTIL', 0), 'NOTE': b.get('NOTE', ''),
                             'LABEL': fp._label(last[1]) if last else '', 'IP': last[0] if last else '', 'LAST_SEEN': last[2] if last else 0})
    rows.sort(key=lambda r: -r['ADDED'])
    return {'USERS': {u: [d for d, _ in sb.sites_of(u)] for u in users}, 'BLOCKS': rows}


def visitors():
    """Every visitor somebody blocks: the footprints keep them (hcp_footprint.purge)."""
    return {v for u in _users() for v in sb._live(read(u))}


def holding(ip):
    """[(user, visitor)] of the blocked browsers that were seen at IP, for the reference code."""
    out = []
    with contextlib.closing(fp.connect()) as db:
        for u in _users():
            for vid in sb._live(read(u)):
                root = fp._root(db, vid)
                if db.execute('SELECT 1 FROM events WHERE uuid = ? AND ip = ? LIMIT 1', (root, ip)).fetchone():
                    out.append((u, root))
    return out
