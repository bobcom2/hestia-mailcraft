"""Who uses which database, and who is connected right now (for hcp_graph's Connections).

Three things tell that a website uses a database, and they are kept apart:
  named      a file of the website names the database. Every text file of the sites is read for the names once a
             day; what is kept is which file it was, never what else is in it. It works the same for every
             language and framework.
  now        a connection is open, and the program at the other end belongs to the website (by the folder it runs
             in, or its PHP pool)
  seen       such a connection was open at one of the looks every five minutes
A PHP page is connected for some thousandths of a second, so its connections are seldom caught: that nothing is
open now doesn't mean that a database is unused, a name in the settings doesn't mean that it is.

Also connected now: mailboxes (Dovecot), command line sessions (SSH), and what the websites' own programs are
connected to elsewhere. No query, no message and no password is read."""
import glob
import os
import re
import sqlite3
import stat
import subprocess
import time

HESTIA = '/usr/local/hestia'
HOMES = '/home'
HOME = '/var/lib/hestia-graph'
KEEP = 400 * 86400
DAILY = 20 * 3600
MOST_FILES = 60000      # of one website
MOST_SIZE = 512 << 10
SERVERS = {3306: 'mysql', 5432: 'pgsql', 6432: 'pgbouncer', 6379: 'redis', 27017: 'mongodb'}
SHARED = {'redis': 'Redis', 'mongodb': 'MongoDB'}       # one for all, without databases of the panel's
OWN = {'mysql', 'sys', 'information_schema', 'performance_schema', 'postgres', '#mysql50#lost+found'}    # the servers' own
TOOLS = {'phpmyadmin', 'roundcube', 'snappymail', 'rainloop', 'tachyon'}
LEAVE = {'node_modules', 'vendor', '.git', '.svn', '.hg', 'venv', '.venv', '__pycache__', 'logs', 'stats', 'cache', '.cache', '.next', 'tmp', 'uploads', 'site-packages', '.npm', '.cargo', 'target'}
TEXT = re.compile(r'(?i)(^\.env.*|\.(php\d?|phtml|inc|js|mjs|cjs|ts|py|rb|go|rs|java|cs|pl|lua|ex|exs|json|ya?ml|ini|conf|cfg|config|xml|toml|properties|env))$')
COPY = re.compile(r'(?i)(example|sample|template|[.]dist\b|[.](bak|old|orig|save|swp)\b|backup|~$|package-lock|composer[.]lock|[.]min[.]js$)')
SETTINGS = re.compile(r'(?i)(^\.env|config|settings|database|local\.xml|env\.php|parameters|connect)')


# --- websites and their programs --------------------------------------------------------------

def sites():
    """{folder: website}"""
    return {p.rstrip('/' + os.sep): os.path.basename(p.rstrip('/' + os.sep)).lower() for p in glob.glob(os.path.join(HOMES, '*', 'web', '*', ''))}


def _link(pid, what):
    try:
        return os.readlink('/proc/%s/%s' % (pid, what))
    except OSError:
        return ''


def _words(pid):
    try:
        with open('/proc/%s/cmdline' % pid, 'rb') as f:
            return f.read(4000).replace(b'\0', b' ').decode('utf-8', 'replace').strip()
    except OSError:
        return ''


def _under(path, roots):
    m = re.match(r'(?:/srv/jail/[^/]+)?(%s/[^/]+/web/[^/]+)(?:/|$)' % re.escape(HOMES), path)
    return roots.get(m[1], '') if m else ''


def owner(pid, roots):
    """The website a program belongs to, '' when none."""
    for what in ('cwd', 'exe'):
        s = _under(_link(pid, what), roots)
        if s:
            return s
    line = _words(pid)
    m = re.match(r'php-fpm: pool (\S+)', line)
    if m:
        return m[1].lower() if m[1].lower() in roots.values() else ''
    return next((s for s in (_under(w, roots) for w in line.split()) if s), '')


# --- what is named in the files ---------------------------------------------------------------

def _names_in(path, rxs):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        return set()
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_size > MOST_SIZE:
            return set()
        with os.fdopen(os.dup(fd), 'rb') as f:
            text = f.read(MOST_SIZE)
            return {m.decode() for rx in rxs for m in rx.findall(text)}
    except OSError:
        return set()
    finally:
        os.close(fd)


def scan(names, roots=None, envs=None, others=()):
    """[(website, database, file)]: which of NAMES are named in the websites' files, up to three files each.
    OTHERS: databases the panel didn't make. Their names can be everyday words, so for them it must read like a
    setting (DB_NAME=x, 'database' => 'x', postgresql://.../x)."""
    if not names and not others:
        return []
    listed = lambda xs: b'|'.join(re.escape(n.encode()) for n in sorted(xs, key=len, reverse=True)) or b'(?!)'
    rxs = [re.compile(rb'(?i:(?:db|database|dbname|pg)[a-z_]*["\']?\s*(?:=>|[:=,(])\s*["\']?|(?:postgres(?:ql)?|mysql|mariadb|mongodb)(?:\+\w+)?://[^\s"\'/]+/)(' + listed(others) + rb')(?![A-Za-z0-9_-])'),
           re.compile(rb'(?<![A-Za-z0-9_])(' + listed(names) + rb')(?![A-Za-z0-9_])')]
    out = {}
    for root, site in (sites() if roots is None else roots).items():
        n = 0
        for at, folders, files in os.walk(root):
            folders[:] = [d for d in folders if d.lower() not in LEAVE]
            for f in files:
                if not TEXT.search(f) or COPY.search(f):
                    continue
                n += 1
                for db in _names_in(os.path.join(at, f), rxs):
                    out.setdefault((site, db), []).append(os.path.relpath(os.path.join(at, f), root).replace(os.sep, '/'))
            if n > MOST_FILES:
                break
    # (the settings the panel keeps for an app site are not in its folder)
    for path in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'apps', '*.env')) if envs is None else envs:
        for db in _names_in(path, rxs):
            out.setdefault((os.path.basename(path)[:-4].lower(), db), []).insert(0, "the app's settings in the panel")
    return [(s, d, f) for (s, d), fs in out.items() for f in sorted(fs, key=lambda f: (not f.startswith('the app'), not SETTINGS.search(os.path.basename(f)), f.count('/'), f))[:3]]


# --- what is open now -------------------------------------------------------------------------

def _run(cmd, **k):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=15, **k)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def _postgres(cmd):
    try:
        return _run(cmd, cwd='/', user='postgres', group='postgres', extra_groups=[], env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/var/lib/postgresql', 'LANG': 'C'})
    except (ValueError, LookupError, PermissionError):
        return None


def ask():
    """What the system and its servers say, as text: everything live() needs."""
    has = lambda p: os.path.exists(p)
    pg = ['psql', '-X', '-A', '-F', '\t']
    return {'tcp': _run(['ss', '-Htnp', 'state', 'established']), 'unix': _run(['ss', '-Hxp']),
            'mysql': _run(['mariadb' if has('/usr/bin/mariadb') else 'mysql', '-N', '-B', '-e', "SELECT USER, HOST, DB, COMMAND, TIME FROM information_schema.processlist WHERE DB IS NOT NULL AND DB != 'information_schema'"]) if has('/usr/bin/mariadb') or has('/usr/bin/mysql') else '',
            'pgsql': _postgres(pg + ['-t', '-c', "SELECT datname, usename, coalesce(host(client_addr), ''), coalesce(client_port, 0), state, extract(epoch FROM now() - backend_start)::int FROM pg_stat_activity WHERE datname IS NOT NULL AND backend_type = 'client backend' AND pid != pg_backend_pid()"]) if has('/usr/bin/psql') else '',
            'pool': _postgres(pg + ['-h', '/var/run/postgresql', '-p', '6432', '-U', 'pgbouncer', 'pgbouncer', '-c', 'show clients']) if has('/usr/sbin/pgbouncer') else '',
            'mail': _run(['doveadm', '-f', 'tab', 'who']) if has('/usr/bin/doveadm') else ''}


def _host(a):
    h, _, p = a.rpartition(':')
    h = h.strip('[]').partition('%')[0]
    return (h[7:] if h.startswith('::ffff:') else h), int(p) if p.isdigit() else 0


def _near(h):
    return h in ('', '::1', 'localhost') or h.startswith('127.')


def _pids(text):
    return re.findall(r'\("([^"]*)",pid=(\d+)', text)


def live(said=None, roots=None, own=None, named=(), words=None):
    """(rows, missing). A row: AT the thing it is about (database:x, mailbox:x, server:this or website:x), WHO
    ('website', name) or ('program', name) or ('account', name), USER, FROM (an address, when from elsewhere),
    STATE (busy, idle or ''), N connections, FOR seconds of the oldest (0: not known)."""
    said, roots, own, words = said or ask(), sites() if roots is None else roots, own or owner, words or _words
    missing = [n for k, n in (('tcp', 'the open connections'), ('mysql', 'MariaDB'), ('pgsql', 'PostgreSQL'), ('pool', 'the PostgreSQL pool'), ('mail', 'Dovecot')) if said.get(k) is None]
    rows, at, sockets, whose = {}, {}, [], {}

    def program(users):
        """Who holds a socket: the website of any of its programs, else the program's name."""
        found = _pids(users)
        for name, pid in found:
            if pid not in whose:
                whose[pid] = own(pid, roots)
            if whose[pid]:
                return 'website', whose[pid]
        return 'program', found[0][0] if found else ''

    def put(thing, who, user='', where='', state='', age=0, n=1):
        k = (thing, who, user, where, state)
        was = rows.get(k, (0, 0))
        rows[k] = (was[0] + n, max(was[1], age))

    for line in (said.get('tcp') or '').splitlines():
        p = line.split(None, 4)
        if len(p) < 4:
            continue
        (h1, p1), (h2, p2), users = _host(p[2]), _host(p[3]), p[4] if len(p) > 4 else ''
        if p2 in SERVERS and _near(h2):
            at[(SERVERS[p2], p1)] = program(users)
            if SERVERS[p2] in SHARED:
                put('database:' + SERVERS[p2], at[(SERVERS[p2], p1)])
        elif p1 in SERVERS and SERVERS[p1] in SHARED and not _near(h2):
            put('database:' + SERVERS[p1], ('program', ''), '', h2)
        elif 'sshd' in users:
            who = next((m[1] for m in (re.match(r'sshd(?:-session)?: ([^\s@\[]+)(?:@| \[priv\])', words(pid)) for _, pid in _pids(users)) if m), '')
            if who and who not in ('unknown', 'root [priv]'):
                put('server:this', ('account', who), '', h2, 'SSH')
        elif p1 >= 32768 and not _near(h2) and h1 != h2:
            who = program(users)
            if who[0] == 'website':
                put('website:' + who[1], ('program', ''), '', '%s, port %d' % (h2, p2), 'out')
    ends, clients = {}, []
    for line in (said.get('unix') or '').splitlines():
        m = re.search(r'\s(\S+) (\d+)\s+(\S+) (\d+)\s*(users:.*)?$', line)
        if m:
            ends[m[2]] = m[5] or ''
            kind = 'mysql' if re.search(r'mysqld?\.sock$|/mysql.*\.sock$', m[1]) else 'pgsql' if m[1].endswith('.s.PGSQL.5432') else 'pgbouncer' if m[1].endswith('.s.PGSQL.6432') else 'redis' if re.search(r'redis[^/]*\.sock$', m[1]) else ''
            if kind and m[4] != '0':
                clients.append((kind, m[4]))
    local = {}
    for kind, peer in clients:
        who = program(ends.get(peer, ''))
        if kind == 'redis':
            put('database:redis', who)
        elif who[1]:
            local.setdefault(kind, []).append(who)

    def by_socket(kind, db):
        """A connection over the server's own socket: whose it is, where only one website fits."""
        here = {w[1] for w in local.get(kind, ()) if w[0] == 'website'}
        fits = {s for s, d in named if d == db} & here or (here if len(here) == 1 and len(set(local.get(kind, ()))) == 1 else set())
        return ('website', next(iter(fits))) if len(fits) == 1 else ('program', '')

    for line in (said.get('mysql') or '').splitlines():
        p = line.split('\t')
        if len(p) == 5:
            h, port = _host(p[1]) if ':' in p[1] else (p[1], 0)
            put('database:' + p[2], at.get(('mysql', port), ('program', '')) if port and _near(h) else by_socket('mysql', p[2]) if _near(h) else ('program', ''), p[0], '' if _near(h) else h, 'idle' if p[3] == 'Sleep' else 'busy')
    for line in (said.get('pgsql') or '').splitlines():
        p = line.split('\t')
        if len(p) == 6:
            port = int(p[3]) if p[3].lstrip('-').isdigit() else 0
            who = at.get(('pgsql', port), ('program', '')) if port > 0 and _near(p[2]) else by_socket('pgsql', p[0]) if _near(p[2]) else ('program', '')
            if who != ('program', 'pgbouncer'):     # (told from its own list, with who is behind it)
                put('database:' + p[0], who, p[1], '' if _near(p[2]) else p[2], 'idle' if p[4] == 'idle' else 'busy', int(p[5] or 0))
    head = None
    for line in (said.get('pool') or '').splitlines():
        p = line.split('\t')
        if head is None:
            head = {n: i for i, n in enumerate(p)}
        elif len(p) == len(head) and p[head['database']] != 'pgbouncer':
            port, h = p[head['port']], p[head['addr']]
            who = at.get(('pgbouncer', int(port) if port.isdigit() else 0), ('program', '')) if _near(h) else by_socket('pgbouncer', p[head['database']]) if h == 'unix' else ('program', '')
            put('database:' + p[head['database']], who, p[head['user']], '' if _near(h) or h == 'unix' else h, 'idle' if p[head['state']] == 'idle' else 'busy')
    head = None
    for line in (said.get('mail') or '').splitlines():
        p = line.split('\t')
        if head is None:
            head = {n: i for i, n in enumerate(p)}
            head.setdefault('service', head.get('proto', -1))
        elif len(p) >= 3 and '@' in p[0]:
            ips = {i for i in re.findall(r'[0-9a-fA-F:.]{3,45}', p[head['(ips)']] if '(ips)' in head else '') if not _near(i)}
            for ip in sorted(ips) or ['']:
                put('mailbox:' + p[0].lower(), ('program', 'webmail or an app on this server' if not ip else ''), '', ip, p[head['service']].upper(), n=int(p[1]) if p[1].isdigit() and len(ips) < 2 else 1)
    out = [{'AT': k[0], 'WHO': list(k[1]), 'USER': k[2], 'FROM': k[3], 'STATE': k[4], 'N': v[0], 'FOR': v[1]} for k, v in rows.items()]
    out.sort(key=lambda r: (r['AT'], -r['N'], r['WHO'], r['FROM']))
    return out, missing


# --- what is kept -----------------------------------------------------------------------------

def connect():
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        db = sqlite3.connect(os.path.join(HOME, 'uses.db'), timeout=30)
        db.executescript('''CREATE TABLE IF NOT EXISTS named (site TEXT, base TEXT, file TEXT);
            CREATE TABLE IF NOT EXISTS seen (site TEXT, base TEXT, first INTEGER, last INTEGER, times INTEGER, PRIMARY KEY (site, base));
            CREATE TABLE IF NOT EXISTS others (base TEXT PRIMARY KEY, kind TEXT);
            CREATE TABLE IF NOT EXISTS about (k TEXT PRIMARY KEY, v INTEGER);''')
        return db
    finally:
        os.umask(old)


def known():
    """{'NAMED': [(website, database, file)], 'SEEN': [(website, database, first, last)], 'AT': files last read, 'SINCE': first look}"""
    if not os.path.exists(os.path.join(HOME, 'uses.db')):
        return {'NAMED': [], 'SEEN': [], 'OTHERS': [], 'AT': 0, 'SINCE': 0}
    db = connect()
    try:
        about = dict(db.execute('SELECT k, v FROM about'))
        return {'NAMED': db.execute('SELECT site, base, file FROM named').fetchall(), 'OTHERS': db.execute('SELECT base, kind FROM others').fetchall(), 'SEEN': db.execute('SELECT site, base, first, last FROM seen').fetchall(), 'AT': about.get('at', 0), 'SINCE': about.get('since', 0)}
    finally:
        db.close()


def bases():
    out = set()
    for path in glob.glob(os.path.join(HESTIA, 'data', 'users', '*', 'db.conf')):
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                out |= set(re.findall(r"(?:^|\s)DB='([A-Za-z0-9_.-]+)'", f.read()))
        except OSError:
            pass
    return out


def others(listed):
    """{database: kind} of those the servers have and the panel doesn't list."""
    out = {}
    if os.path.exists('/usr/bin/mariadb') or os.path.exists('/usr/bin/mysql'):
        for n in (_run(['mariadb' if os.path.exists('/usr/bin/mariadb') else 'mysql', '-N', '-B', '-e', 'SHOW DATABASES']) or '').splitlines():
            out[n] = 'mysql'
    if os.path.exists('/usr/bin/psql'):
        for n in (_postgres(['psql', '-X', '-A', '-t', '-c', 'SELECT datname FROM pg_database WHERE NOT datistemplate']) or '').splitlines():
            out[n] = 'pgsql'
    return {n: k for n, k in out.items() if n and n not in OWN and n not in listed}


def look(whole=False, now=None, said=None, roots=None, own=None, more=None):
    """One look at what is open, and once a day (or WHOLE) at what the files name."""
    now = int(now or time.time())
    db = connect()
    try:
        about = dict(db.execute('SELECT k, v FROM about'))
        if whole or now - about.get('at', 0) > DAILY:
            listed = bases()
            more = others(listed) if more is None else more
            found = scan(listed, roots, others=set(more) - TOOLS)
            db.execute('DELETE FROM others')
            db.executemany('INSERT INTO others VALUES (?, ?)', more.items())
            db.execute('DELETE FROM named')
            db.executemany('INSERT INTO named VALUES (?, ?, ?)', found)
            db.execute("INSERT OR REPLACE INTO about VALUES ('at', ?)", (now,))
            db.commit()
        rows, _ = live(said, roots, own, [(s, b) for s, b in db.execute('SELECT DISTINCT site, base FROM named')])
        for s, b in {(r['WHO'][1], r['AT'][9:]) for r in rows if r['WHO'][0] == 'website' and r['AT'].startswith('database:')}:
            db.execute('INSERT INTO seen VALUES (?, ?, ?, ?, 1) ON CONFLICT (site, base) DO UPDATE SET last = excluded.last, times = times + 1', (s, b, now, now))
        db.execute("INSERT OR IGNORE INTO about VALUES ('since', ?)", (now,))
        db.execute('DELETE FROM seen WHERE last < ?', (now - KEEP,))
        db.commit()
    finally:
        db.close()
