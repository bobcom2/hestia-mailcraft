#!/usr/bin/python3
"""Vulnerabilities (BezearOps > Vulnerabilities): which software here has a known hole.

What is looked at, each against the list that knows it best (hcp_vulnlists, all kept here):
  server   Ubuntu's own packages against Canonical's list, which knows what Ubuntu fixed without a new
           version number; packages from their makers (MariaDB, PHP, PostgreSQL, Node.js, Chrome..) and
           the panel's own nginx and PHP by version. The kernel is judged by the one that is running.
  sites    what is really installed in the websites: node_modules, Python's dist-info, Composer's
           installed.json (lock files are not read: they also name what was never put in), and
           WordPress, Nextcloud and their add-ons.
  devices  the programs on the organization's computers (hcp_inventory).

How sure a match is: "yes", or "maybe" where a program was only matched by its name.

How urgent: now     attacked at this moment somewhere (CISA's list), or a package made to do harm
            high    likely to be attacked within 30 days (EPSS 10 % or more), or judged critical
            medium  judged serious
            low     the rest
It reports; it changes no software."""
import json
import os
import re
import socket
import sqlite3
import stat
import subprocess
import time

import hcp_vulnlists as lists

HESTIA = '/usr/local/hestia'
HOME = lists.HOME
CONF = os.path.join(HESTIA, 'conf', 'vulnerabilities.conf')
LEVELS = ('now', 'high', 'medium', 'low')
LIKELY = 0.1
OVERDUE = 3 * 86400
Fail = lists.Fail


# --- versions ---------------------------------------------------------------------------------

def _deb_part(a, b):
    def order(c):
        return -1 if c == '~' else 0 if not c or c.isdigit() else ord(c) if c.isalpha() else ord(c) + 256
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x, y = order(a[i] if i < len(a) else ''), order(b[j] if j < len(b) else '')
            if x != y:
                return -1 if x < y else 1
            i, j = i + (i < len(a)), j + (j < len(b))
        x = y = ''
        while i < len(a) and a[i].isdigit():
            x, i = x + a[i], i + 1
        while j < len(b) and b[j].isdigit():
            y, j = y + b[j], j + 1
        if int(x or 0) != int(y or 0):
            return -1 if int(x or 0) < int(y or 0) else 1
    return 0


def deb_older(a, b):
    """Whether package version A comes before B, the way dpkg tells."""
    def split(v):
        e, _, rest = v.rpartition(':') if ':' in v else ('0', '', v)
        up, _, rev = rest.rpartition('-') if '-' in rest else (rest, '', '')
        return int(e) if e.isdigit() else 0, up, rev
    (ea, ua, ra), (eb, ub, rb) = split(a), split(b)
    return ea < eb if ea != eb else (_deb_part(ua, ub) or _deb_part(ra, rb)) < 0


AFTER = ('post', 'p', 'pl', 'patch', 'sp', 'rev', 'r', 'hotfix', 'update', 'u', 'build')
BEFORE = ('dev', 'a', 'alpha', 'b', 'beta', 'm', 'c', 'pre', 'preview', 'rc')


def vkey(v):
    """A version as something that can be compared; None when it has no order (a branch, a word)."""
    v = str(v or '').strip().lower()
    if len(v) > 100:
        return None
    m = re.match(r'(?:v|=|version )*\s*(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$', v)
    if not m:
        return None
    nums = [int(x) for x in m[2].split('.')]
    while len(nums) > 1 and not nums[-1]:
        nums.pop()
    rest, tail, sign = m[3].split('+')[0], [], 0
    for w in re.findall(r'[a-z]+|\d+', rest):
        if not sign:
            sign = 1 if w.isdigit() or w in AFTER or (len(w) == 1 and rest[0] == w and w not in ('a', 'b', 'c', 'm')) else -1
        tail.append((1, 0, int(w)) if w.isdigit() else (0, BEFORE.index(w) if w in BEFORE else 5, 0))
    return (int(m[1] or 0), tuple(nums), sign, tuple(tail))


def _in(v, low, low_in, high, high_in):
    k = vkey(v)
    a, b = vkey(low) if low and low != '0' else None, vkey(high) if high else None
    if k is None or (low and low != '0' and a is None) or (high and b is None):
        return False
    return (a is None or a < k or (low_in and a == k)) and (b is None or k < b or (high_in and k == b))


def upstream(v):
    """The maker's version inside a package's: '1:12.3.4+maria~ubu2604' is 12.3.4."""
    return re.split(r'[-+~]', v.split(':', 1)[-1])[0]


# --- what is here: the server -----------------------------------------------------------------

# packages that come from their makers: (package, name shown, [(vendor, product)] in the US list)
MAKERS = [
    (r'nginx|hestia-nginx', 'nginx', [('f5', 'nginx'), ('nginx', 'nginx'), ('f5', 'nginx_open_source')]),
    (r'mariadb-server', 'MariaDB', [('mariadb', 'mariadb')]),
    (r'mysql(-community)?-server', 'MySQL', [('oracle', 'mysql'), ('oracle', 'mysql_server')]),
    (r'postgresql-\d+', 'PostgreSQL', [('postgresql', 'postgresql')]),
    (r'php\d\.\d-common|hestia-php', 'PHP', [('php', 'php')]),
    (r'apache2', 'Apache', [('apache', 'http_server')]),
    (r'nodejs', 'Node.js', [('nodejs', 'node.js')]),
    (r'google-chrome-stable', 'Google Chrome', [('google', 'chrome')]),
    (r'chromium', 'Chromium', [('google', 'chrome')]),
    (r'docker-ce', 'Docker', [('docker', 'docker'), ('mobyproject', 'moby')]),
    (r'containerd\.io', 'containerd', [('linuxfoundation', 'containerd')]),
    (r'redis-server|redis', 'Redis', [('redis', 'redis')]),
    (r'mongodb-org-server', 'MongoDB', [('mongodb', 'mongodb')]),
    (r'elasticsearch', 'Elasticsearch', [('elastic', 'elasticsearch')]),
    (r'grafana', 'Grafana', [('grafana', 'grafana')]),
    (r'crowdsec', 'CrowdSec', [('crowdsec', 'crowdsec')]),
    (r'hestia', 'HestiaCP', [('hestiacp', 'control_panel'), ('hestiacp', 'hestiacp')]),
]


DOC = '/usr/share/doc'


def built_here(name, after='', doc=None):
    """The holes a package built on this server names as closed in its changelog: in the entries newer than
    AFTER, the newest version an archive offers. No list can know of those."""
    import gzip
    import zlib
    out = set()
    for f in ('changelog.Debian.gz', 'changelog.gz'):
        try:
            with gzip.open(os.path.join(doc or DOC, name, f), 'rt', encoding='utf-8', errors='replace') as h:
                text = h.read(2_000_000)
        except (OSError, EOFError, zlib.error):
            continue
        on = False
        for line in text.splitlines():
            head = re.match(r'\S+ \(([^)\s]+)\) ', line)
            if head:
                on = not after or deb_older(after, head[1])
                if not on:
                    break       # (the newest entry stands first)
            elif on and not re.search(r'revert|not affected|not fixed|unfixed|incomplete', line, re.I):
                out.update(re.findall(r'CVE-\d{4}-\d{4,}', line))
        break
    return out


def packages():
    """[{'name', 'src', 'version', 'ubuntu', 'fixed'}] of the installed packages. UBUNTU: whether it is Ubuntu's own
    build. FIXED: the holes a build made here closes by itself."""
    out = []
    r = subprocess.run(['dpkg-query', '-W', '-f', '${db:Status-Abbrev}\t${Package}\t${source:Package}\t${Version}\t${source:Version}\t${Maintainer}\n'],
                       capture_output=True, text=True, timeout=60)
    origin, base = {}, {}
    try:
        import apt
        for p in apt.Cache():
            if p.installed:
                origin[p.shortname] = {o.origin for o in p.installed.origins if o.origin}
                if not origin[p.shortname]:     # (no archive offers this very version: built here, or an older one)
                    base[p.shortname] = _newest([v.version for v in p.versions if any(o.origin for o in v.origins)], deb_older)
    except Exception:
        pass
    for line in r.stdout.splitlines():
        s, name, src, version, sver, by = (line.split('\t') + [''] * 6)[:6]
        # (a package that only sends you to the snap has no program in it; snaps renew themselves)
        if s[:2] != 'ii' or re.match(r'(\d+:)?\d*snap\d', version):
            continue
        o = origin.get(name) or set()
        # (one no longer offered has no origin left: then its maintainer and version tell)
        own = 'Ubuntu' in o or any(x.startswith('UbuntuESM') for x in o) or (not o and ('ubuntu.com' in by or 'debian.org' in by) and not re.search(r'deb\.?sury|nodesource|pgdg|maria~', version))
        fixed = sorted(built_here(name, base[name])) if own and name in base and not deb_older(version, base[name]) else []
        out.append({'name': name, 'src': src or name, 'version': version, 'sver': sver or version, 'ubuntu': own, 'fixed': fixed})
    return out


# --- what is here: the websites ---------------------------------------------------------------

def _read(path, most=4_000_000):
    """A website's file: never followed elsewhere, never waited for, never larger than expected."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        return ''
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size > most:
            return ''
        return f.read(most).decode('utf-8', 'replace')


def _word(v, most=120):
    return re.sub(r'[^\x21-\x7e]+', ' ', v).strip()[:most] if isinstance(v, str) else ''


def _json(path):
    try:
        x = json.loads(_read(path, 30_000_000) or '{}')
        return x
    except (ValueError, RecursionError):
        return {}


def walk(top, found, deep=0):
    """What is installed under the folder TOP: FOUND gets (list, name, version, folder)."""
    todo = [(top, 0)]
    while todo:
        d, n = todo.pop()
        try:
            here = {e.name: e for e in os.scandir(d)}
        except OSError:
            continue
        base = os.path.basename(d)
        if base == 'node_modules' or (os.path.basename(os.path.dirname(d)) == 'node_modules' and base.startswith('@')):
            for name, e in here.items():
                if name[0] == '.' or not e.is_dir(follow_symlinks=False):
                    continue
                if base == 'node_modules' and name[0] == '@':
                    todo.append((e.path, n))
                    continue
                x = _json(os.path.join(e.path, 'package.json'))
                if isinstance(x, dict) and _word(x.get('name')) and _word(x.get('version')):
                    found.append(('npm', _word(x['name']), _word(x['version']), top if deep else d))
                if os.path.isdir(os.path.join(e.path, 'node_modules')):
                    todo.append((os.path.join(e.path, 'node_modules'), n))
            continue
        if base == 'composer' and 'installed.json' in here:
            x = _json(here['installed.json'].path)
            for p in (x.get('packages') or [] if isinstance(x, dict) else x if isinstance(x, list) else []):
                if isinstance(p, dict) and _word(p.get('name')) and _word(p.get('version')):
                    found.append(('Packagist', _word(p['name']), _word(p['version']), os.path.dirname(d)))
        if 'version.php' in here:
            t = _read(here['version.php'].path, 100_000)
            m, k = re.search(r"\$wp_version\s*=\s*'([^']+)'", t), re.search(r"\$OC_VersionString\s*=\s*'([^']+)'", t)
            if m:
                found.append(('app', 'WordPress', _word(m[1]), os.path.dirname(d)))
            if k:
                found.append(('app', 'Nextcloud', _word(k[1]), d))
        if base == 'plugins' and os.path.basename(os.path.dirname(d)) == 'wp-content':
            for name, e in here.items():
                if e.is_dir(follow_symlinks=False):
                    try:
                        files = [f.path for f in os.scandir(e.path) if f.name.endswith('.php')][:20]
                    except OSError:
                        files = []
                    for f in files:
                        t = _read(f, 1_000_000)[:8192]
                        v = re.search(r'^[ \t/*#@]*Version:\s*([\w.+-]+)', t, re.M | re.I)
                        if v and re.search(r'^[ \t/*#@]*Plugin Name:', t, re.M | re.I):
                            found.append(('wpplugin', _word(name), _word(v[1]), e.path))
                            break
        if base == 'appinfo' and 'info.xml' in here:
            t = _read(here['info.xml'].path, 300_000)
            i, v = re.search(r'<id>\s*([\w-]+)\s*</id>', t), re.search(r'<version>\s*([\w.+-]+)\s*</version>', t)
            if i and v:
                found.append(('ncapp', i[1], v[1], os.path.dirname(d)))
        for name, e in here.items():
            if not e.is_dir(follow_symlinks=False):
                continue
            if name.endswith(('.dist-info', '.egg-info')):
                t = _read(os.path.join(e.path, 'METADATA' if name.endswith('.dist-info') else 'PKG-INFO'), 2_000_000)[:20000]
                i, v = re.search(r'^Name:\s*(\S+)', t, re.M), re.search(r'^Version:\s*(\S+)', t, re.M)
                if i and v:
                    found.append(('PyPI', _word(i[1]), _word(v[1]), d))
            elif n < 12 and name not in ('.git', '.cache', '__pycache__', 'proc', 'sys'):
                todo.append((e.path, n + 1))


def sites():
    """[(where, account, [(list, name, version, folder)])]: every website, and the panel's own and shared places."""
    out = []
    home = '/home'
    for user in sorted(os.listdir(home)) if os.path.isdir(home) else []:
        web = os.path.join(home, user, 'web')
        if not os.path.isfile(os.path.join(HESTIA, 'data', 'users', user, 'user.conf')) or os.path.islink(web) or not os.path.isdir(web):
            continue
        for site in sorted(os.listdir(web)):
            top = os.path.join(web, site)
            if os.path.isdir(top) and not os.path.islink(top):
                found = []
                walk(top, found)
                out.append((site, user, found))
    for where, tops in (('the control panel', [HESTIA + '/web']), ('phpMyAdmin', ['/usr/share/phpmyadmin']), ('webmail', ['/var/lib/roundcube', '/opt/jmap-proxy', '/opt/mailcraft-web']),
                        ('programs for every account', ['/usr/lib/node_modules', '/usr/local/lib', '/opt/hestia-runtimes'])):
        found = []
        for t in tops:
            if os.path.isdir(t):
                walk(t, found)
        r = re.search(r"define\(\s*'RCMAIL_VERSION',\s*'([\d.]+)'", _read('/var/lib/roundcube/program/include/iniset.php')) if where == 'webmail' else None
        if r:
            found.append(('app', 'Roundcube', r[1], '/var/lib/roundcube'))
        out.append((where, '', found))
    return out


APPS = {'WordPress': [('wordpress', 'wordpress')], 'Nextcloud': [('nextcloud', 'nextcloud_server')], 'Roundcube': [('roundcube', 'webmail'), ('roundcube', 'roundcube_webmail')]}
NCAPP = {'spreed': 'talk', 'groupfolders': 'group_folders', 'twofactor_webauthn': 'two-factor_webauthn', 'richdocuments': 'richdocuments'}
KIND = {'npm': 'JavaScript package', 'PyPI': 'Python package', 'Packagist': 'PHP package', 'app': 'web app', 'wpplugin': 'WordPress plugin', 'ncapp': 'Nextcloud app'}

# Windows and Mac programs known for certain: the start of their name (without its version): (vendor, product)
PROGRAMS = [
    (r'7-zip', [('7-zip', '7-zip')]), (r'google chrome', [('google', 'chrome')]), (r'mozilla firefox|firefox', [('mozilla', 'firefox')]),
    (r'mozilla thunderbird|thunderbird', [('mozilla', 'thunderbird')]), (r'microsoft edge(?! (webview|update))', [('microsoft', 'edge_chromium'), ('microsoft', 'edge')]),
    (r'vlc media player|vlc', [('videolan', 'vlc_media_player')]), (r'winrar', [('rarlab', 'winrar')]), (r'putty', [('putty', 'putty')]),
    (r'winscp', [('winscp', 'winscp')]), (r'filezilla(?! server)', [('filezilla-project', 'filezilla_client')]), (r'notepad\+\+', [('notepad-plus-plus', 'notepad\\+\\+'), ('notepad-plus-plus', 'notepad++')]),
    (r'git$|git for windows', [('git-scm', 'git'), ('gitforwindows', 'git')]), (r'python( 3[\d.]*)?$', [('python', 'python')]), (r'node\.?js', [('nodejs', 'node.js')]),
    (r'zoom( workplace| meetings)?$', [('zoom', 'workplace_desktop'), ('zoom', 'workplace'), ('zoom', 'zoom'), ('zoom', 'meetings')]),
    (r'microsoft visual studio code|visual studio code', [('microsoft', 'visual_studio_code')]), (r'docker desktop', [('docker', 'docker_desktop'), ('docker', 'desktop')]),
    (r'adobe acrobat reader|adobe reader', [('adobe', 'acrobat_reader_dc'), ('adobe', 'acrobat_reader')]), (r'adobe acrobat(?! reader)', [('adobe', 'acrobat_dc'), ('adobe', 'acrobat')]),
    (r'libreoffice', [('libreoffice', 'libreoffice')]), (r'openvpn', [('openvpn', 'openvpn')]), (r'wireshark', [('wireshark', 'wireshark')]), (r'virtualbox|oracle virtualbox', [('oracle', 'vm_virtualbox')]),
    (r'vmware workstation', [('vmware', 'workstation')]), (r'teamviewer', [('teamviewer', 'teamviewer'), ('teamviewer', 'full_client')]), (r'anydesk', [('anydesk', 'anydesk')]),
    (r'gimp', [('gimp', 'gimp')]), (r'obs studio', [('obsproject', 'obs_studio')]), (r'keepass( password safe)?', [('keepass', 'keepass')]), (r'curl', [('haxx', 'curl')]),
    (r'powershell 7|powershell$', [('microsoft', 'powershell')]), (r'steam$', [('valvesoftware', 'steam_client')]), (r'telegram', [('telegram', 'telegram_desktop')]), (r'signal$', [('signal', 'signal-desktop')]),
]


# --- matching ---------------------------------------------------------------------------------

class Match:
    """The lists opened for looking up. Every answer is {cve id: {'fix', 'pro', 'evil', 'id'}}."""

    def __init__(self, db):
        self.db = db

    def ubuntu(self, name, version, src='', running=''):
        """RUNNING: the version of the running kernel's package, when this is the kernel."""
        out = {}
        for cve, fix, pro in self.db.execute('SELECT cve, fix, pro FROM ubuntu WHERE bin = ? AND kernel = ?', (src if running else name, 1 if running else 0)):
            if fix and not deb_older(running or version, fix):
                continue
            old = out.get(cve)
            if not old or (fix and not old['fix']):
                out[cve] = {'fix': fix, 'pro': pro, 'id': cve}
        return out

    def osv(self, eco, name, version):
        out = {}
        for i, data in self.db.execute('SELECT id, data FROM osv WHERE eco = ? AND name = ?', (eco, lists.plain(eco, name))).fetchall():
            d, fix = json.loads(data), None
            if 'v' in d:
                k = vkey(version)
                fix = '' if version in d['v'] or (k and any(vkey(v) == k for v in d['v'])) else None
            for low, high, is_fix in d.get('r', ()):
                if _in(version, low, True, high, not is_fix):
                    fix = high if is_fix else ''
                    break
            if fix is None:
                continue
            a = self.db.execute('SELECT cve FROM osv_about WHERE id = ?', (i,)).fetchone()
            key = (a and a[0]) or i
            if key not in out or (fix and not out[key]['fix']):
                out[key] = {'fix': fix, 'pro': 0, 'id': i, 'evil': i.startswith('MAL-')}
        # (the same hole can stand twice, under Python's own number and GitHub's, and only one of them names the CVE)
        return out

    def nvd(self, products, version, runs=('', '*', '-'), wanted=None):
        out = {}
        for vendor, product in products:
            for ed, on, exact, low, low_in, high, high_in, cve in self.db.execute(
                    'SELECT edition, runs, exact, low, low_in, high, high_in, cve FROM nvd WHERE product = ? AND (? = \'\' OR vendor = ?)', (product, vendor, vendor)):
                if on not in runs or ed == 'enterprise':
                    continue
                if exact and not (low or high):
                    if vkey(exact) is None or vkey(exact) != vkey(version):
                        continue
                elif not _in(version, low, low_in, high, high_in):
                    continue
                fix = high if high and not high_in else ''
                if cve not in out or (fix and not out[cve]['fix']):
                    out[cve] = {'fix': fix, 'pro': 0, 'id': cve}
        return out

    def program(self, name, version, publisher, system):
        """(holes, how sure) of a program on a computer."""
        import hcp_catalog as cat
        plain = re.sub(r'\s*\((?:x64|x86|64-bit|32-bit|user|[^)]*edition[^)]*)\)', '', name, flags=re.I).strip().lower()
        bare = re.sub(r'\s+v?\d+(\.\d+)+\S*.*$', '', plain)
        runs = ('', '*', '-') + (('windows',) if system == 'windows' else ('macos', 'mac_os_x', 'mac_os') if system == 'macos' else ())
        for pat, products in PROGRAMS:
            if re.match(pat, bare):
                if products[0][1] == 'python':      # (Windows shows 3.12.4 as 3.12.4150.0)
                    x = version.split('.')
                    version = '.'.join(x[:2] + [str(int(x[2]) // 1000)]) if len(x) > 2 and x[2].isdigit() and int(x[2]) >= 150 else version
                return self.nvd(products, version, runs), 'yes'
        # by name: the product is called exactly that, and its maker is in the publisher's name
        maker, word = cat.plain_publisher(publisher), cat.plain_name(name)
        if len(word) < 4 or len(maker) < 3:
            return {}, 'maybe'
        hits = [(v, p) for v, p in self.db.execute('SELECT DISTINCT vendor, product FROM nvd WHERE product = ?', (re.sub(r'\s+', '_', bare),))
                if re.sub(r'[^a-z0-9]', '', v)[:20] in maker or maker in re.sub(r'[^a-z0-9]', '', v)]
        return (self.nvd(hits, version, runs) if hits else {}), 'maybe'

    def facts(self, cve, hole, how):
        """What is known about one hole, for the page: how bad, how likely, attacked now."""
        i = hole['id']
        kev = self.db.execute('SELECT added, ransom FROM kev WHERE cve = ?', (cve,)).fetchone()
        chance = (self.db.execute('SELECT chance FROM epss WHERE cve = ?', (cve,)).fetchone() or (0,))[0]
        score, about, word = 0, '', ''
        if how == 'ubuntu':
            r = self.db.execute('SELECT priority, score, about FROM ubuntu_cve WHERE cve = ?', (cve,)).fetchone()
            word, score, about = r or ('', 0, '')
        elif how == 'osv':
            r = self.db.execute('SELECT word, about FROM osv_about WHERE id = ?', (i,)).fetchone()
            word, about = r or ('', '')
        n = self.db.execute('SELECT score, about FROM nvd_about WHERE cve = ?', (cve,)).fetchone()
        if n:
            score, about = score or n[0] or 0, about or n[1]
        if hole.get('evil') or kev:
            level = 'now'
        elif chance >= LIKELY:
            level = 'high'
        elif word:      # (Ubuntu's own judgement knows how the package is built and used, GitHub's how the library is)
            level = {'critical': 'high', 'high': 'high' if how == 'ubuntu' else 'medium', 'medium': 'medium' if how == 'ubuntu' else 'low'}.get(word, 'low')
        else:
            level = 'high' if score >= 9 else 'medium' if score >= 7 else 'low'
        return {'CVE': cve, 'LEVEL': level, 'SCORE': score or 0, 'WORD': word, 'CHANCE': round(chance, 4), 'NOW': (kev or ('',))[0],
                'RANSOM': bool(kev and kev[1]), 'EVIL': bool(hole.get('evil')), 'FIX': hole['fix'], 'PRO': bool(hole['pro']), 'ABOUT': about}


def _newest(fixes, older):
    best = ''
    for f in fixes:
        if f and (not best or older(best, f)):
            best = f
    return best


def _older(a, b):
    x, y = vkey(a), vkey(b)
    return x is not None and y is not None and x < y


def group(m, part, where, who, kind, name, version, holes, how, sure='yes', note='', folder='', key=None, fix_with=''):
    """One line of the page: a piece of software in one place with everything known against it; None when nothing is."""
    if not holes:
        return None
    facts = sorted((m.facts(c, h, how) for c, h in holes.items()), key=lambda f: (LEVELS.index(f['LEVEL']), not f['FIX'], -f['CHANCE'], -f['SCORE'], f['CVE']))
    can = [f for f in facts if f['FIX']]
    level = (can or facts)[0]['LEVEL']      # what can be fixed says how urgent it is; what can't comes along
    if any(f['LEVEL'] == 'now' for f in facts):
        level = 'now'
    fix = _newest([f['FIX'] for f in can], deb_older if how == 'ubuntu' else _older)
    if can and all(f['PRO'] for f in can):
        fix_with = 'pro'
    return {'KEY': key or '%s|%s|%s' % (part, where, name), 'PART': part, 'WHERE': where, 'WHO': who, 'KIND': kind, 'NAME': name, 'VERSION': version, 'LEVEL': level,
            'SURE': sure, 'FIX': fix, 'FIXABLE': len(can), 'COUNT': len(facts), 'NOTE': note, 'WITH': fix_with, 'FOLDER': folder, 'HOLES': facts[:60]}


# --- the check --------------------------------------------------------------------------------

def check_server(m, pkgs, running='', restart=''):
    """RUNNING: `uname -r`. Returns (rows, packages from elsewhere that no list knows)."""
    rows, unknown, by_src, here, closed = [], [], {}, {}, {}
    for p in pkgs:      # (a build made here that closes holes by itself: all parts of the same build count)
        if p.get('fixed'):
            here.setdefault((p['src'], p.get('sver') or p['version']), set()).update(p['fixed'])
    kernel = next((p for p in pkgs if p['name'] in ('linux-image-' + running, 'linux-image-unsigned-' + running)), None) if running else None
    for p in pkgs:
        if p['ubuntu']:
            if re.match(r'linux-(image|modules|headers|tools|buildinfo|main|hwe|generic|perf|cloud|libc-dev|source|doc)', p['name']) and p['src'].startswith('linux') and p['src'] != 'linux-firmware':
                continue        # (the kernel is judged once, below, by the running one)
            # (Canonical's list speaks of the source's version; a part of it can carry another: libldb2 of Samba)
            holes = m.ubuntu(p['name'], p.get('sver') or p['version'])
            mine = here.get((p['src'], p.get('sver') or p['version']))
            if mine:
                closed.setdefault(p['src'], set()).update(c for c in holes if c in mine)
                holes = {c: h for c, h in holes.items() if c not in mine}
            if holes:
                g = by_src.setdefault(p['src'], [p.get('sver') or p['version'], {}, []])
                g[1].update(holes)
                g[2].append(p['name'])
            continue
        hit = next((x for x in MAKERS if re.fullmatch(x[0], p['name'])), None)
        if hit:
            title = hit[1] + {'hestia-nginx': ' (the panel\'s own)', 'hestia-php': ' (the panel\'s own)'}.get(p['name'], '')
            if p['name'].startswith('php'):
                title += ' ' + re.search(r'\d\.\d', p['name'])[0]
            rows.append(group(m, 'server', 'this server', '', 'from its maker', title, upstream(p['version']), m.nvd(hit[2], upstream(p['version']), ('', '*', '-', 'linux')), 'nvd', fix_with='apt'))
        elif not re.match(r'php|lib|mariadb|postgresql|apache2|hestia', p['name']):
            unknown.append(p['name'])
    for src, (version, holes, names) in by_src.items():
        g = group(m, 'server', 'this server', '', 'Ubuntu package', src, version, holes, 'ubuntu', fix_with='apt')
        g['PACKAGES'] = sorted(names)[:40]
        if closed.get(src):
            g['CLOSED'] = sorted(closed[src])[:40]
        rows.append(g)
    if kernel:
        src = re.sub(r'^linux-(signed|unsigned|restricted)(-|$)', r'linux\2', kernel['src'])
        holes = m.ubuntu('', kernel['version'], src, kernel['version'])
        holes.update({c: h for c, h in m.ubuntu(kernel['name'], kernel['version']).items() if c not in holes})
        newest = _newest([p['version'] for p in pkgs if re.match(r'linux-image-(unsigned-)?\d', p['name'])], deb_older)
        g = group(m, 'server', 'this server', '', 'the running kernel', 'Linux', kernel['version'], holes, 'ubuntu', fix_with='apt')
        if g:
            # (Ubuntu puts many kernel fixes in one version: that one is what counts)
            if g['FIX'] and not deb_older(newest, g['FIX']):
                g['WITH'] = 'restart'
            rows.append(g)
    return [r for r in rows if r], sorted(unknown)


def running():
    """The folders programs run from right now: where each process stands and what it was started with."""
    out = set()
    for pid in os.listdir('/proc') if os.path.isdir('/proc') else []:
        if not pid.isdigit():
            continue
        try:
            out.add(os.readlink('/proc/%s/cwd' % pid) + '/')
            with open('/proc/%s/cmdline' % pid, 'rb') as f:
                out |= {a for a in f.read(20000).decode('utf-8', 'replace').split('\0') if a.startswith('/')}
        except OSError:
            continue
    return out


def _runs(eco, folder, live):
    """'yes' or 'no': whether a program runs from the folder this package was put in for; '' when that can't be told (PHP)."""
    if live is None or eco not in ('npm', 'PyPI'):
        return ''
    top = folder.split('/node_modules')[0] if eco == 'npm' else re.split(r'/lib(?:64)?/python', folder)[0]
    if top.count('/') < 3:
        return ''
    return 'yes' if any(x.startswith(top + '/') for x in live) else 'no'


def check_sites(m, found, live=None):
    """LIVE: running(), or None when it isn't known."""
    rows, seen = [], 0
    for where, who, items in found:
        have = {}
        for eco, name, version, folder in items:
            have.setdefault((eco, name), {}).setdefault(version, []).append(folder)
        seen += len(have)
        for (eco, name), vs in have.items():
            holes, bad, sure, each_fix = {}, {}, 'yes', {}
            for v, folders in vs.items():
                if eco in lists.ECOSYSTEMS:
                    h = m.osv(eco, name, v)
                elif eco == 'app':
                    h = m.nvd(APPS[name], v)
                elif eco == 'ncapp':
                    h = m.nvd([('nextcloud', NCAPP.get(name, name))], v, ('', '*', '-', 'nextcloud'))
                else:
                    h, sure = m.nvd([('', name.replace('-', '_')), ('', name)] if '-' in name else [('', name)], v, ('wordpress',)), 'maybe'
                if h:
                    bad[v] = folders
                    each_fix[v] = _newest([x['fix'] for x in h.values()], _older)
                    for c, x in h.items():
                        # two versions with the same hole: the newer fix is the one that helps both
                        if c not in holes or _older(holes[c]['fix'], x['fix']):
                            holes[c] = x
            folders = sorted({f for fs in bad.values() for f in fs})
            told = [_runs(eco, f, live) for f in folders]
            order = sorted(bad, key=lambda v: vkey(v) or (0,))
            g = group(m, 'sites', where, who, KIND[eco], name, ', '.join(order[:6]), holes, 'osv' if eco in lists.ECOSYSTEMS else 'nvd', sure,
                              folder=folders[0] if folders else '', key='sites|%s|%s|%s|%s' % (who, where, eco, name), fix_with={'npm': 'npm', 'PyPI': 'pip', 'Packagist': 'composer'}.get(eco, 'app'))
            if g:
                g['FOLDERS'] = folders[:12]
                g['RUNS'] = 'yes' if 'yes' in told else 'no' if told and all(t == 'no' for t in told) else ''
                # (each version is mended in its own line: 1.x by a newer 1.x)
                g['FIX'] = ', '.join(dict.fromkeys(each_fix[v] for v in order if each_fix[v]))
            rows.append(g)
    return [r for r in rows if r], seen


def check_devices(m, programs, names):
    """PROGRAMS: hcp_inventory.everywhere()['PROGRAMS']; NAMES: {device: (its name, its account)}."""
    rows, seen = [], 0
    for p in programs:
        if p['KIND'] not in ('program', 'store'):
            continue
        for on in p['ON']:
            v = (on['VERSIONS'] or [''])[0]
            if not v:
                continue
            seen += 1
            holes, sure = m.program(p['NAME'], v, p['PUBLISHER'], p['PLATFORM'])
            dev, who = names.get(on['ID'], ('a computer', ''))
            g = group(m, 'devices', dev, who, 'program' if p['KIND'] == 'program' else 'Store app', p['NAME'], v, holes, 'nvd', sure,
                              key='devices|%s|%s' % (on['ID'], p['NAME']), fix_with='pc')
            if g:
                g['LATEST'] = p.get('LATEST') or ''
            rows.append(g)
    return [r for r in rows if r], seen


# --- keeping ----------------------------------------------------------------------------------

def _conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^([A-Z_]+)='([^']*)'$", f.read(), re.M))
    except OSError:
        return {}


def _set(key, value):
    c = dict(_conf(), **{key: value})
    with open(os.open(CONF + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in c.items()))
    os.replace(CONF + '.new', CONF)


def conf_on():
    return _conf().get('ON') == 'yes'


def set_on(on):
    _set('ON', 'yes' if on else 'no')


def set_pro_only(ignore):
    """Whether the findings only Ubuntu Pro can fix are left out while the server has none."""
    _set('PRO_ONLY', 'ignore' if ignore else 'show')


def pro_attached():
    """'yes' or 'no': whether this server has Ubuntu Pro; '' when that can't be told."""
    try:
        r = subprocess.run(['pro', 'api', 'u.pro.status.is_attached.v1'], capture_output=True, text=True, timeout=30)
        return 'yes' if json.loads(r.stdout)['data']['attributes']['is_attached'] else 'no'
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return ''


def connect(path=None):
    path = path or os.path.join(HOME, 'found.db')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS found (key TEXT PRIMARY KEY, part TEXT, level TEXT, data TEXT, first INTEGER, last INTEGER,
            gone INTEGER DEFAULT 0, fine TEXT DEFAULT '', fine_at INTEGER DEFAULT 0, told TEXT DEFAULT '[]');
        CREATE TABLE IF NOT EXISTS runs (at INTEGER PRIMARY KEY, took REAL, data TEXT);
        CREATE TABLE IF NOT EXISTS ignored (key TEXT PRIMARY KEY, name TEXT, place TEXT, by TEXT, at INTEGER);
    ''')
    return db


def store(db, rows, now, parts):
    """The state after a check of PARTS. Returns what to tell: rows with a hole that is urgent, can be
    acted on and was not told before."""
    before = {r[0]: r for r in db.execute('SELECT key, part, level, gone, fine, told FROM found')}
    tell = []
    for r in rows:
        b = before.get(r['KEY'])
        worse = bool(b and not b[3] and LEVELS.index(r['LEVEL']) < LEVELS.index(b[2]))
        fine = b[4] if b and not worse else ''
        told = set(json.loads(b[5])) if b else set()
        new = [h['CVE'] for h in r['HOLES'] if h['CVE'] not in told and (h['LEVEL'] == 'now' or (h['LEVEL'] == 'high' and h['FIX'] and not h['PRO']))]
        if new and not fine and r['SURE'] == 'yes':
            tell.append(dict(r, NEW=new))
        told = sorted((told | set(new)))
        data = json.dumps(r, separators=(',', ':'))
        if b:
            db.execute('UPDATE found SET level = ?, data = ?, last = ?, first = CASE WHEN gone THEN ? ELSE first END, gone = 0, fine = ?, told = ? WHERE key = ?',
                       (r['LEVEL'], data, now, now, fine, json.dumps(told), r['KEY']))
        else:
            db.execute('INSERT INTO found (key, part, level, data, first, last, told) VALUES (?, ?, ?, ?, ?, ?, ?)', (r['KEY'], r['PART'], r['LEVEL'], data, now, now, json.dumps(told)))
    keys = {r['KEY'] for r in rows}
    db.executemany('UPDATE found SET gone = ? WHERE key = ?', [(now, k) for k, b in before.items() if k not in keys and not b[3] and b[1] in parts])
    db.execute('DELETE FROM found WHERE gone > 0 AND gone < ?', (now - 60 * 86400,))
    return tell


WAYS = {'apt': 'install the waiting update', 'restart': 'restart the server: the fixed kernel is installed, the old one still runs', 'npm': 'npm update in its folder', 'pip': 'pip install --upgrade in its environment',
        'composer': 'composer update in its folder', 'app': 'update it in the app', 'pro': 'only with Ubuntu Pro, which is free for five computers', 'pc': 'update it on the computer'}


def _alert(tell, first):
    import html
    import hcp_lookalike as la
    if not tell:
        return
    host, root = socket.gethostname(), la._root_user()
    tell = sorted(tell, key=lambda r: LEVELS.index(r['LEVEL']))
    lines = []
    for r in tell[:25]:
        h = next(x for x in r['HOLES'] if x['CVE'] in r['NEW'])
        why = 'made to do harm' if h['EVIL'] else 'attacked now' if h['NOW'] else 'likely to be attacked' if h['CHANCE'] >= LIKELY else 'critical'
        lines.append('%s %s, %s%s: %s (%s%s)\n%s\nWhat to do: %s' % (r['NAME'], r['VERSION'], r['WHERE'], ' (nothing runs it right now)' if r.get('RUNS') == 'no' else '', why, r['NEW'][0], ' and %d more' % (len(r['NEW']) - 1) if len(r['NEW']) > 1 else '', h['ABOUT'],
                     'remove it, and change every password and key it could reach' if h['EVIL'] else 'no fix is out yet: turn it off if you can do without it' if not r['FIX']
                     else WAYS[r['WITH']] if r['WITH'] == 'restart' else 'update to %s or later (%s)' % (r['FIX'], WAYS[r['WITH']])))
    title = 'Vulnerabilities: %d urgent on %s' % (len(tell), host)
    to = la._contact(root)
    try:
        if to:
            la._send(to, title, ('The first check found:' if first else 'New since the last check:') + '\n\n' + '\n\n'.join(lines) + ('\n\n... and %d more' % (len(tell) - 25) if len(tell) > 25 else '')
                     + '\n\nEverything is in BezearOps under Vulnerabilities.')
    except Exception:
        pass
    try:
        la._notify(root, 'Vulnerabilities: %d urgent' % len(tell), '<p>%s</p>' % '<br>'.join(html.escape('%s %s, %s' % (r['NAME'], r['VERSION'], r['WHERE'])) for r in tell[:10]))
        import hcp_events as ev
        db, now = ev.connect(), int(time.time())
        for r in tell[:50]:
            ev.add(db, now, 'kit', 'vulnerability', account=r['WHO'] or root, actor='vulnerability check', detail='%s %s, %s: %s' % (r['NAME'], r['VERSION'], r['WHERE'], ', '.join(r['NEW'][:5])), merge=False)
        db.commit()
        db.close()
    except Exception:
        pass


def _devices():
    import hcp_inventory as inv
    import hcp_mdm as mdm
    db = inv.connect()
    try:
        names = {d['id']: (str(d.get('name') or d.get('model') or 'a computer'), d['user']) for d in mdm._rows(db, "WHERE state != 'retired'")}
    finally:
        db.close()
    return inv.everywhere()['PROGRAMS'], names


def run(now=None, renew=True, tell=True, say=lambda t: None, ldb=None, db=None, server=None, found=None, devices=None, containers=None):
    """One check. SERVER, FOUND and DEVICES replace what is really here in tests."""
    now, began = int(now or time.time()), time.time()
    own_l, own_d = ldb is None, db is None
    ldb, db = ldb or lists.connect(), db or connect()
    try:
        bad = lists.refresh(ldb, now, say) if renew else {}
        have = {r[0]: r[1] for r in ldb.execute('SELECT name, at FROM got WHERE at > 0')}
        if not have:
            raise Fail('none of the lists could be fetched')
        m, rows, parts, count, unknown, wrong = Match(ldb), [], [], {}, [], {}
        if 'ubuntu' in have or 'nvd' in have:
            try:
                pkgs, kernel = server or (packages(), os.uname().release)
                r, unknown = check_server(m, pkgs, kernel)
                rows += r
                parts.append('server')
                count['server'] = len(pkgs)
                say('the server: %d packages' % len(pkgs))
            except (OSError, subprocess.SubprocessError) as e:
                wrong['server'] = str(e)[:160]
            try:        # the same lists judge the packages inside the running containers (hcp_cloud reads them; nothing is changed there)
                import hcp_cloud
                boxes = containers if containers is not None else (hcp_cloud.container_packages() if server is None else [])
                n = 0
                for box, cpkgs in boxes:
                    r, _ = check_server(m, cpkgs)
                    for g in r:
                        g.update(PART='containers', WHERE='container ' + box, KEY='containers|%s|%s' % (box, g['KEY'].split('|', 2)[2]))
                    rows += r
                    n += len(cpkgs)
                parts.append('containers')
                if boxes:
                    count['containers'] = n
                    say('the containers: %d packages in %d' % (n, len(boxes)))
            except Exception as e:      # (no engine, or one that does not answer: the rest is still checked)
                wrong['containers'] = type(e).__name__
        if all(e in have for e in lists.ECOSYSTEMS):
            r, count['sites'] = check_sites(m, found if found is not None else sites(), running() if found is None else None)
            rows += r
            parts.append('sites')
            say('the websites: %d pieces of software' % count['sites'])
        if 'nvd' in have:
            try:
                r, count['devices'] = check_devices(m, *(devices or _devices()))
                rows += r
                parts.append('devices')
                say('the computers: %d programs' % count['devices'])
            except Exception as e:      # (a server without device management has none to look at)
                wrong['devices'] = type(e).__name__
        first = not db.execute('SELECT 1 FROM runs').fetchone()
        skip = {r[0] for r in db.execute('SELECT key FROM ignored')}      # (a person took these out of the checks)
        rows = [r for r in rows if r['KEY'] not in skip]
        new = store(db, rows, now, parts)
        db.execute('INSERT OR REPLACE INTO runs VALUES (?, ?, ?)', (now, round(time.time() - began, 1), json.dumps({'COUNT': count, 'UNKNOWN': unknown, 'BAD': bad, 'WRONG': wrong, 'PRO': pro_attached() if server is None else ''})))
        db.execute('DELETE FROM runs WHERE at < ?', (now - 400 * 86400,))
        db.commit()
        if tell:
            _alert(new, first)
        return {'FOUND': len(rows), 'NEW': len(new), 'BAD': bad}
    finally:
        if own_l:
            ldb.close()
        if own_d:
            db.close()


def _busy():
    r = subprocess.run(['systemctl', 'is-active', 'hestia-vulnerabilities.service'], capture_output=True, text=True)
    return r.stdout.strip() in ('activating', 'active')


def listing(db=None, ldb=None):
    out = {'ON': 'yes' if conf_on() else 'no', 'BUSY': 'yes' if _busy() else 'no', 'LAST': None, 'OVERDUE': 'no', 'FOUND': [], 'IGNORED': [], 'LISTS': [], 'COUNT': {}, 'UNKNOWN': [], 'WRONG': {},
           'PRO': {'ATTACHED': '', 'IGNORE': 'yes' if _conf().get('PRO_ONLY') == 'ignore' else 'no', 'ONLY': 0, 'HIDDEN': 0}}
    if db is None and not os.path.exists(os.path.join(HOME, 'found.db')):
        return out
    own, db = db is None, db or connect()
    try:
        for data, first, gone, fine, fine_at in db.execute('SELECT data, first, gone, fine, fine_at FROM found'):
            out['FOUND'].append(dict(json.loads(data), FIRST=first, GONE=gone, FINE=fine, FINE_AT=fine_at))
        out['FOUND'].sort(key=lambda r: (LEVELS.index(r['LEVEL']), not r['FIX'], r['PART'], r['WHERE'], r['NAME'].lower()))
        out['IGNORED'] = [{'KEY': k, 'NAME': n, 'WHERE': p, 'BY': b, 'AT': a} for k, n, p, b, a in db.execute('SELECT key, name, place, by, at FROM ignored ORDER BY name COLLATE NOCASE, place')]
        r = db.execute('SELECT at, took, data FROM runs ORDER BY at DESC LIMIT 1').fetchone()
        if r:
            d = json.loads(r[2])
            # what only Ubuntu Pro can fix: counted, and left out when asked while the server has none (never one attacked now)
            pro, only = out['PRO'], lambda x: x['PART'] == 'server' and x.get('WITH') == 'pro' and not x['GONE']
            pro.update(ATTACHED=d.get('PRO', ''), ONLY=sum(1 for x in out['FOUND'] if only(x)))
            if pro['IGNORE'] == 'yes' and pro['ATTACHED'] == 'no':
                keep = [x for x in out['FOUND'] if not only(x) or x['LEVEL'] == 'now']
                pro['HIDDEN'], out['FOUND'] = len(out['FOUND']) - len(keep), keep
            out.update(LAST={'AT': r[0], 'TOOK': r[1]}, COUNT=d['COUNT'], UNKNOWN=d['UNKNOWN'], WRONG=d['WRONG'], OVERDUE='yes' if out['ON'] == 'yes' and time.time() - r[0] > OVERDUE else 'no')
    finally:
        if own:
            db.close()
    if ldb is not None or os.path.exists(os.path.join(HOME, 'lists.db')):
        l = ldb or lists.connect()
        out['LISTS'] = [{'NAME': n, 'AT': a, 'ERROR': e} for n, a, e in l.execute('SELECT name, at, error FROM got')]
        if ldb is None:
            l.close()
    return out


def mark(key, state, by='', db=None):
    """fine / open: set aside or put back. ignore: this software in this place is left out of every check from
    now on, whatever is found against it later. check: it is looked at again from the next check on."""
    own, db = db is None, db or connect()
    try:
        if state in ('ignore', 'check'):
            if state == 'ignore':
                r = db.execute('SELECT data FROM found WHERE key = ?', (key,)).fetchone()
                if not r:
                    raise Fail('no such finding')
                d = json.loads(r[0])
                db.execute('INSERT OR REPLACE INTO ignored VALUES (?, ?, ?, ?, ?)', (key, d['NAME'], d['WHERE'], (by or 'root')[:60], int(time.time())))
                db.execute('DELETE FROM found WHERE key = ?', (key,))
            elif not db.execute('DELETE FROM ignored WHERE key = ?', (key,)).rowcount:
                raise Fail('it is not ignored')
            db.commit()
            return
        n = db.execute('UPDATE found SET fine = ?, fine_at = ? WHERE key = ?', ((by or 'root')[:60] if state == 'fine' else '', int(time.time()), key)).rowcount
        db.commit()
        if not n:
            raise Fail('no such finding')
    finally:
        if own:
            db.close()
