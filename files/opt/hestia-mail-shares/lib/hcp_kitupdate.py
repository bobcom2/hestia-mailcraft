"""Updates of the control panel itself (v-change-sys-patches kit-...): HestiaCP, and this kit.

Two sources are read, never written to:
- the main HestiaCP project: its latest release against the version installed (HestiaCP itself
  comes from its apt repository; the server's package list puts it in);
- the fork the kit is published from (REPO, BRANCH, the kit at PATH in it): its newest commit
  against what runs here, file by file. When REPO is the HestiaCP fork itself, its own HestiaCP
  files come with it: every file under bin/, func/ and web/ that differs from the HestiaCP package
  installed (dpkg's checksums), except the pages the kit's steps edit (the kit puts those right).
  FORK and FORK_BRANCH: how far that fork is behind the main HestiaCP.

A newer commit is shown and announced; it goes in only when someone asks (install()): the
commit must be on the branch, what it replaces is saved first, the new files are put in place
and reapply.py run, and when its check doesn't end well everything saved goes back. Files
changed here and not in the fork are not replaced unless that is asked for too.

The fork's HestiaCP files go in only while the fork is on the HestiaCP version installed. After
a package run puts the package's copy back (an apt update), restore_core() puts the fork's
back, unless HestiaCP's version changed: then they wait for a fork commit on that version.

The repositories are set on the server (conf/kit-update.conf), not in the code.
"""
import ast
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_security as sec  # noqa: E402

KIT = '/opt/hestia-mail-shares'
HESTIA = '/usr/local/hestia'
CONF = os.path.join(sec.HESTIA, 'conf', 'kit-update.conf')
STATE = '/var/lib/hestia-patch'
CACHE = os.path.join(STATE, 'kit.json')
STAMP = os.path.join(STATE, 'kit-installed.json')
SAVED = os.path.join(STATE, 'kit-saved')
CORE_HOME = os.path.join(STATE, 'core')
LOCK = os.path.join(STATE, 'kit.lock')
PKG_SUMS = '/var/lib/dpkg/info/hestia.md5sums'
UPSTREAM = 'hestiacp/hestiacp'
CHECK_EVERY = 6 * 3600
# between those, one lookup of the kit branch's newest commit (with the cache's ETag, so it costs
# nothing when nothing moved): a commit pushed after the last check is offered within this time,
# not hours later (on 2026-12-28 a six-hour-old "newest" was put in and took the server back)
HEAD_EVERY = 15 * 60
KEEP_SAVED = 3
SKIP = re.compile(r'(^|/)(__pycache__|\.git)(/|$)|\.pyc$')
CORE_TOP = ('bin/', 'func/', 'web/')
CORE_SKIP = re.compile(r'^web/inc/vendor/|(^|/)(__pycache__|\.git)(/|$)|\.pyc$')
CENTRIFUGO = 'centrifugal/centrifugo'
AGENT = 'hestia-kit-update'
# in the fork's kit folder but not in the kit here: the Android app's source, and system files
KIT_LEAVE = re.compile(r'^android-app/')
SYSTEM_FILES = {'99hestia-mail-shares': '/etc/apt/apt.conf.d/99hestia-mail-shares',
                'hestia-mail-shares.service': '/etc/systemd/system/hestia-mail-shares.service',
                'hestia-mail-shares.timer': '/etc/systemd/system/hestia-mail-shares.timer'}


class Fail(sec.Fail):
    pass


# Where the kit and this fork of HestiaCP come from when nothing was set with kit-source: the
# fork's one branch, for Ubuntu 22.04 and 26.04 alike. A source set by hand is used as it is
# (none of these fill its gaps).
DEFAULT_SOURCE = {'REPO': 'bobcom2/hestia-mailcraft', 'BRANCH': 'main', 'PATH': 'files/opt/hestia-mail-shares',
                  'FORK': 'bobcom2/hestiacp', 'FORK_BRANCH': 'mailcraft-sharing'}


def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            c = dict(re.findall(r"^(\w+)='([^'\n]*)'$", f.read(), re.M))
    except OSError:
        c = {}
    if not c.get('REPO'):
        c = dict(DEFAULT_SOURCE, DEFAULT='yes')
    c.setdefault('BRANCH', 'main')
    c.setdefault('PATH', '')
    c.setdefault('FORK_BRANCH', 'main')
    return c


def ubuntu_version():
    """(26, 4) on Ubuntu 26.04; None when not Ubuntu or not readable."""
    try:
        with open('/etc/os-release', encoding='utf-8') as f:
            text = f.read()
    except OSError:
        return None
    if not re.search(r'^ID=ubuntu$', text, re.M):
        return None
    m = re.search(r'^VERSION_ID="?(\d+)\.(\d+)', text, re.M)
    return (int(m.group(1)), int(m.group(2))) if m else None


def wrong_branch(c):
    """Why the kit's branch doesn't fit, or ''. One branch serves Ubuntu 22.04 and 26.04 alike
    (bobcom2/hestiacp mailcraft-sharing, bobcom2/hestia-mailcraft main): the 26.04 branches were
    merged into them on 2026-12-18 and are no longer updated."""
    if '26.04' in (c.get('BRANCH') or ''):
        return ('the kit comes from %s, a 26.04 branch that is no longer updated: mailcraft-sharing and main '
                'serve Ubuntu 22.04 and 26.04 alike; set it with v-change-sys-patches kit-source' % c.get('BRANCH'))
    return ''


def set_source(repo, branch='main', path='', fork='', fork_branch='main'):
    ok = lambda r: re.fullmatch(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}', r or '')
    word = lambda b: re.fullmatch(r'[A-Za-z0-9._/-]{1,100}', b or '') and '..' not in b
    if not ok(repo) or not word(branch) or (path and not word(path)) or (fork and (not ok(fork) or not word(fork_branch))):
        raise Fail(sec.E_INVALID, 'REPO is owner/name; BRANCH, PATH and FORK_BRANCH are plain names')
    with open(CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(''.join("%s='%s'\n" % kv for kv in (('REPO', repo), ('BRANCH', branch), ('PATH', path.strip('/')),
                                                     ('FORK', fork), ('FORK_BRANCH', fork_branch if fork else ''))))
    os.chmod(CONF + '.new', 0o600)
    os.replace(CONF + '.new', CONF)
    old = _load(CACHE)
    _save(CACHE, {'RUNS': old.get('RUNS', [])})
    return check(force=True)


def _load(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(path, data):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(path + '.new', 'w', encoding='utf-8') as f:
        json.dump(data, f)
    os.chmod(path + '.new', 0o600)
    os.replace(path + '.new', path)


HTTP_CACHE = os.path.join(STATE, 'kit-http.json')
TOKEN = os.path.join(sec.HESTIA, 'conf', 'kit-update.token')


def _token():
    """A GitHub token of the administrator's (read-only), when one was given: 5000 lookups an
    hour instead of 60. Kept for root only."""
    try:
        with open(TOKEN, encoding='utf-8') as f:
            t = f.read().strip()
        return t if re.fullmatch(r'[A-Za-z0-9_]{20,255}', t) else ''
    except OSError:
        return ''


def _headers():
    h = {'User-Agent': AGENT, 'Accept': 'application/vnd.github+json'}
    t = _token()
    if t:
        h['Authorization'] = 'Bearer ' + t
    return h


def set_token(path):
    """The token read from the file PATH (then deleted), or "none" to stop using one."""
    if path == 'none':
        try:
            os.unlink(TOKEN)
        except OSError:
            pass
        _save(HTTP_CACHE, {})
        return 'no token: 60 lookups an hour'
    try:
        with open(path, encoding='utf-8') as f:
            t = f.read().strip()
    except OSError:
        raise Fail(sec.E_NOTEXIST, 'no file %s' % path)
    if not re.fullmatch(r'[A-Za-z0-9_]{20,255}', t):
        raise Fail(sec.E_INVALID, 'that is not a GitHub token')
    req = urllib.request.Request('https://api.github.com/rate_limit', headers={'User-Agent': AGENT, 'Authorization': 'Bearer ' + t})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            limit = json.loads(r.read().decode())['rate']['limit']
    except urllib.error.HTTPError as e:
        raise Fail(sec.E_INVALID, 'GitHub refused the token (%s)' % e.code)
    fd = os.open(TOKEN + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(t + '\n')
    os.replace(TOKEN + '.new', TOKEN)
    try:
        os.unlink(path)
    except OSError:
        pass
    _save(HTTP_CACHE, {})
    return 'token saved: %d lookups an hour' % limit


class Limited(Exception):
    """GitHub's hourly limit for this address is used up."""


def _get(url, raw=False, timeout=30):
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(64 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        _limited(e)
        raise
    return data if raw else json.loads(data.decode('utf-8'))


def _limited(e):
    if e.code in (403, 429) and (e.headers.get('X-RateLimit-Remaining') == '0' or 'rate limit' in str(e.reason).lower()):
        reset = e.headers.get('X-RateLimit-Reset') or ''
        raise Limited(time.strftime('%H:%M', time.localtime(int(reset))) if reset.isdigit() else '')


def _api(path):
    """A GitHub API answer. An answer unchanged since last time (ETag) doesn't count against
    GitHub's hourly limit of 60 for a server that isn't signed in."""
    url = 'https://api.github.com/' + path
    cache = _load(HTTP_CACHE)
    hit = cache.get(url)
    headers = _headers()
    if hit:
        headers['If-None-Match'] = hit['ETAG']
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
            body = r.read(16 * 1024 * 1024).decode('utf-8')
            etag = r.headers.get('ETag')
    except urllib.error.HTTPError as e:
        if e.code == 304 and hit:
            return json.loads(hit['BODY'])
        _limited(e)
        raise
    if etag and len(body) < 2 * 1024 * 1024:
        cache[url] = {'ETAG': etag, 'BODY': body, 'AT': int(time.time())}
        # the 200 most recent are enough
        for k in sorted(cache, key=lambda k: cache[k].get('AT', 0))[:-200]:
            del cache[k]
        _save(HTTP_CACHE, cache)
    return json.loads(body)


# ------------------------------------------------------------------ the files

def _digest(data):
    # the same file whatever its line endings (the fork keeps LF; a copy made on Windows may not)
    return hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest()


def _md5(data):
    # dpkg's checksums are of the file as it is
    return hashlib.md5(data).hexdigest()


def _md5_file(path):
    try:
        with open(path, 'rb') as f:
            return _md5(f.read())
    except OSError:
        return None


def manifest_here():
    out = {}
    for root, dirs, files in os.walk(KIT):
        dirs[:] = [d for d in dirs if d not in ('__pycache__', '.git')]
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, KIT).replace(os.sep, '/')
            if SKIP.search(rel) or not os.path.isfile(full):
                continue
            with open(full, 'rb') as f:
                out[rel] = _digest(f.read())
    return out


def _tree(repo, sha, path):
    """The commit's files: (kit {relative path: (digest, mode, bytes)}, HestiaCP files under bin/,
    func/ and web/ {path: (md5, mode, bytes)}, the HestiaCP version the commit is on)."""
    blob = _get('https://codeload.github.com/%s/tar.gz/%s' % (repo, sha), raw=True, timeout=180)
    kit, core, version = {}, {}, ''
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split('/', 1)
            if len(parts) < 2:
                continue
            rel = parts[1]
            if not rel or '..' in rel.split('/') or rel.startswith('/'):
                continue
            if rel == 'src/deb/hestia/control':
                found = re.search(rb'^Version:\s*(\S+)', t.extractfile(m).read(), re.M)
                version = found.group(1).decode() if found else ''
                continue
            if path and rel.startswith(path + '/'):
                sub = rel[len(path) + 1:]
                if sub in SYSTEM_FILES:
                    data = t.extractfile(m).read()
                    core[SYSTEM_FILES[sub]] = (_md5(data), m.mode & ~0o111, data)
                elif sub and not SKIP.search(sub) and not KIT_LEAVE.search(sub):
                    data = t.extractfile(m).read()
                    kit[sub] = (_digest(data), m.mode, data)
            elif path and rel.startswith(CORE_TOP) and not CORE_SKIP.search(rel):
                data = t.extractfile(m).read()
                core[rel] = (_md5(data), m.mode, data)
            elif not path and not SKIP.search(rel) and not KIT_LEAVE.search(rel):
                data = t.extractfile(m).read()
                kit[rel] = (_digest(data), m.mode, data)
    if 'reapply.py' not in kit:
        raise Fail(sec.E_INVALID, 'commit %s has no kit at %s (reapply.py is missing)' % (sha[:12], path or 'its top'))
    return kit, core, version


def _compare(here, there):
    changed = sorted(p for p in here if p in there and here[p] != there[p])
    return {'CHANGED': changed, 'ONLY_HERE': sorted(p for p in here if p not in there),
            'ONLY_THERE': sorted(p for p in there if p not in here)}


def local_changes():
    """Files of the kit changed here since it was last put in from the fork (None: it never was)."""
    st = _load(STAMP)
    if not st.get('MANIFEST'):
        return None
    d = _compare(manifest_here(), st['MANIFEST'])
    return d['CHANGED'] + d['ONLY_HERE'] + d['ONLY_THERE']


# ------------------------------------------------------------------ HestiaCP's own files

def _official():
    """{path under /usr/local/hestia: md5} of the HestiaCP package installed."""
    out = {}
    try:
        with open(PKG_SUMS, encoding='utf-8', errors='replace') as f:
            for line in f:
                h, _, p = line.strip().partition('  ')
                if p.startswith('usr/local/hestia/'):
                    out[p[len('usr/local/hestia/'):]] = h
    except OSError:
        pass
    return out


def _kit_targets(kit_dir=KIT):
    """The HestiaCP files the kit's steps edit (reapply.py's STEPS): the kit keeps those."""
    try:
        with open(os.path.join(kit_dir, 'reapply.py'), encoding='utf-8') as f:
            tree = ast.parse(f.read())
    except (OSError, SyntaxError):
        return set()
    out = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == 'STEPS' for t in node.targets):
            for elt in getattr(node.value, 'elts', []):
                if isinstance(elt, ast.Tuple) and len(elt.elts) > 1 and isinstance(elt.elts[1], ast.Constant):
                    out.add(elt.elts[1].value)
    return out


def _hestia_installed():
    code, out, _ = sec._run(['dpkg-query', '-W', '-f=${Version}', 'hestia'], 20)
    return out.strip().split('-')[0] if code == 0 else ''


def _core_own(core, official, targets):
    """The fork's own HestiaCP files: those that differ from the package, the kit's pages aside."""
    return {p: v for p, v in core.items() if v[0] != official.get(p) and p not in targets}


def core_state(fork_md5, fork_version):
    """How the server's copies stand against the fork's own HestiaCP files {path: md5}."""
    official = _official()
    st = _load(STAMP)
    mine = st.get('CORE') or {}
    installed = _hestia_installed()
    out = {'COUNT': len(fork_md5), 'FORK_VERSION': fork_version, 'INSTALLED': installed,
           'HELD': '' if not fork_md5 or fork_version == installed else
           'your fork is on HestiaCP %s and this server on %s: its HestiaCP files wait for a fork commit on %s'
           % (fork_version or '?', installed or '?', installed or '?')}
    differ, local = [], []
    for p, h in sorted(fork_md5.items()):
        cur = _md5_file(_where(p))
        if cur == h:
            continue
        differ.append(p)
        # changed here: neither the fork's, nor the package's, nor what was put in last
        if cur is not None and cur not in (official.get(p), mine.get(p)):
            local.append(p)
    out['DIFF'] = differ[:80]
    out['DIFF_COUNT'] = len(differ)
    out['LOCAL'] = local[:80]
    return out


def _check_syntax(rel, data, work):
    """A PHP, shell or Python file that would not run is refused before anything is replaced."""
    tmp = os.path.join(work, 'syntax', rel.replace('/', '_'))
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    with open(tmp, 'wb') as f:
        f.write(data)
    head = data[:80]
    if rel.endswith('.php'):
        # Hestia's own PHP runs the panel's files (the system's may be another version, or none)
        php = os.path.join(HESTIA, 'php', 'bin', 'php')
        cmd = [php if os.path.exists(php) else 'php', '-l', tmp]
    elif rel.endswith('.sh') or head.startswith(b'#!/bin/bash') or head.startswith(b'#!/bin/sh') or head.startswith(b'#!/usr/bin/env bash'):
        cmd = ['bash', '-n', tmp]
    elif rel.endswith('.py') or head.startswith(b'#!/usr/bin/python') or head.startswith(b'#!/usr/bin/env python'):
        cmd = [sys.executable, '-c', 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")', tmp]
    else:
        return
    code, out, err = sec._run(cmd, 60)
    if code:
        raise Fail(sec.E_INVALID, '%s would not run: %s' % (rel, (err or out).strip()[-200:]))


def _where(rel):
    return rel if rel.startswith('/') else os.path.join(HESTIA, rel)


def _put(path, data, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + '.kitnew', 'wb') as f:
        f.write(data)
    os.chmod(path + '.kitnew', mode)
    os.replace(path + '.kitnew', path)


def restore_core(status=False):
    """After a package run put the package's copies back: the fork's own HestiaCP files again,
    while HestiaCP's version is the one they were put in for. Returns (put back, waiting)."""
    st = _load(STAMP)
    mine = st.get('CORE') or {}
    if not mine:
        return [], []
    official = _official()
    same_version = _hestia_installed() == st.get('HESTIA')
    back, wait = [], []
    for p, h in sorted(mine.items()):
        full = _where(p)
        cur = _md5_file(full)
        if cur == h:
            continue
        # only what the package wrote (or took away): a change made here by hand stays
        if cur is not None and cur != official.get(p):
            continue
        if not same_version:
            wait.append(p)
            continue
        src = os.path.join(CORE_HOME, p.lstrip('/'))
        if status or not os.path.isfile(src):
            back.append(p)
            continue
        with open(src, 'rb') as f:
            data = f.read()
        _put(full, data, os.stat(src).st_mode & 0o777)
        back.append(p)
    if not status and (back or wait) and (back, wait) != (st.get('LAST_BACK'), st.get('LAST_WAIT')):
        st['LAST_BACK'], st['LAST_WAIT'] = back, wait
        _save(STAMP, st)
        try:
            import hcp_patch as patch
            if back:
                patch._log('a package run replaced %d of the fork\'s HestiaCP files: put back (%s)' % (len(back), ', '.join(back[:8])))
            if wait:
                patch._notify('HestiaCP was updated: your fork\'s files wait',
                              '<p>HestiaCP is now %s. %d files of your fork (%s) were put back to the package\'s copies; '
                              'they go in again with a fork commit on %s (Devices, Updates, Control panel).</p>'
                              % (_hestia_installed(), len(wait), ', '.join(wait[:8]), _hestia_installed()))
        except Exception:
            pass
    return back, wait


# ------------------------------------------------------------------ looking

def _head_moved(c, old):
    """Whether the kit branch has a newer commit than the cached check offers (looked up at most
    every HEAD_EVERY; a failed lookup changes nothing)."""
    if not c.get('REPO') or not old.get('KIT', {}).get('LATEST'):
        return False
    now = int(time.time())
    if now - old.get('HEAD_AT', 0) < HEAD_EVERY:
        return False
    old['HEAD_AT'] = now
    _save(CACHE, old)
    try:
        sha = _api('repos/%s/commits/%s' % (c['REPO'], c['BRANCH']))['sha']
    except Exception:
        return False
    return sha != old['KIT']['LATEST']


def check(force=False):
    """What the sources hold now (every CHECK_EVERY, or at once with FORCE); news is announced."""
    c = conf()
    old = _load(CACHE)
    if not force and time.time() - old.get('AT', 0) < CHECK_EVERY:
        if not _head_moved(c, old):
            return old
    out = {'AT': int(time.time()), 'ERRORS': [], 'RUNS': old.get('RUNS', []),
           'SOURCE': dict({k: c.get(k, '') for k in ('REPO', 'BRANCH', 'PATH', 'FORK', 'FORK_BRANCH')}, DEFAULT=c.get('DEFAULT', 'no'))}
    # the main HestiaCP
    out['HESTIA'] = {'INSTALLED': _hestia_installed()}
    try:
        r = _api('repos/%s/releases/latest' % UPSTREAM)
        out['HESTIA'].update(LATEST=str(r.get('tag_name') or '').lstrip('v'), DATE=r.get('published_at') or '',
                             URL=r.get('html_url') or '')
    except Limited as e:
        out['LIMITED'] = str(e) or '?'
        out['HESTIA'] = dict(old.get('HESTIA') or {}, INSTALLED=out['HESTIA']['INSTALLED'])
    except Exception as e:
        out['ERRORS'].append('HestiaCP releases: %s' % str(e)[:120])
    # Centrifugo, which live updates run on (lib/hcp_live.py). The kit names one version and its
    # checksum, so a newer release is only told here: it comes in with a kit that names it.
    try:
        import hcp_live as live
        have = live.installed() or ''
        if have or live.on():
            out['LIVE'] = {'INSTALLED': have, 'PINNED': live.VERSION, 'ON': 'yes' if live.on() else 'no'}
            try:
                r = _api('repos/%s/releases/latest' % CENTRIFUGO)
                latest = str(r.get('tag_name') or '').lstrip('v')
                out['LIVE'].update(LATEST=latest, DATE=r.get('published_at') or '', URL=r.get('html_url') or '',
                                   NEWER='yes' if _newer(latest, live.VERSION) else 'no')
            except Limited as e:
                out['LIMITED'] = str(e) or '?'
                out['LIVE'] = dict(old.get('LIVE') or {}, **out['LIVE'])
            except Exception as e:
                out['ERRORS'].append('Centrifugo releases: %s' % str(e)[:120])
    except Exception as e:
        out['ERRORS'].append('live updates: %s' % str(e)[:120])
    # the HestiaCP fork against the main HestiaCP
    if c.get('FORK'):
        try:
            owner = c['FORK'].split('/')[0]
            r = _api('repos/%s/compare/main...%s:%s' % (UPSTREAM, owner, c['FORK_BRANCH']))
            out['FORK'] = {'BEHIND': r.get('behind_by', 0), 'AHEAD': r.get('ahead_by', 0),
                           'NEW_UPSTREAM': [{'SHA': x['sha'][:12], 'TEXT': x['commit']['message'].splitlines()[0][:140]}
                                            for x in _api('repos/%s/commits?sha=main&per_page=8' % UPSTREAM)][:8] if r.get('behind_by') else []}
            # against HestiaCP's release branch, what servers install: main is the next release, still in work
            rel = _api('repos/%s/compare/release...%s:%s' % (UPSTREAM, owner, c['FORK_BRANCH']))
            out['FORK']['RELEASE_BEHIND'] = rel.get('behind_by', 0)
            out['FORK']['RELEASE_AHEAD'] = rel.get('ahead_by', 0)
        except Limited as e:
            out['LIMITED'] = str(e) or '?'
            if old.get('FORK'):
                out['FORK'] = old['FORK']
        except Exception as e:
            out['ERRORS'].append('the fork of HestiaCP: %s' % str(e)[:120])
    # the kit, and the fork's own HestiaCP files
    if c.get('REPO'):
        try:
            r = _api('repos/%s/commits/%s' % (c['REPO'], c['BRANCH']))
            sha = r['sha']
            kit = {'LATEST': sha, 'DATE': r['commit']['committer']['date'], 'TEXT': r['commit']['message'].splitlines()[0][:160]}
            st = _load(STAMP)
            kit['INSTALLED'] = st.get('COMMIT', '')
            kit['INSTALLED_AT'] = st.get('AT', 0)
            okit = old.get('KIT', {})
            if not force and okit.get('LATEST') == sha and okit.get('FILES') and 'CORE_FILES' in okit:
                files, core_md5, version = okit['FILES'], okit['CORE_FILES'], okit.get('CORE_VERSION', '')
            else:
                there, core, version = _tree(c['REPO'], sha, c['PATH'])
                files = {p: v[0] for p, v in there.items()}
                core_md5 = {p: v[0] for p, v in _core_own(core, _official(), _kit_targets()).items()}
            kit['FILES'], kit['CORE_FILES'], kit['CORE_VERSION'] = files, core_md5, version
            d = _compare(manifest_here(), files)
            kit['DIFF'] = {k: v[:60] for k, v in d.items()}
            kit['DIFF']['COUNT'] = sum(len(v) for v in d.values())
            kit['CORE'] = core_state(core_md5, version)
            kit['SAME'] = 'yes' if kit['DIFF']['COUNT'] == 0 and (kit['CORE']['DIFF_COUNT'] == 0 or kit['CORE']['HELD']) else 'no'
            # The kit here is file for file this commit (copied by hand, or put in from an earlier
            # commit and brought up to it by hand): this commit is what is here. Not with HestiaCP
            # files of the fork's own, whose record comes only from putting a commit in.
            if kit['SAME'] == 'yes' and kit['INSTALLED'] != sha and not kit['CORE']['COUNT'] and not st.get('CORE'):
                st.update({'COMMIT': sha, 'REPO': c['REPO'], 'AT': int(time.time()), 'MANIFEST': manifest_here(),
                           'BY': 'the kit check: the files here were already this commit', 'MATCHED': 'yes'})
                _save(STAMP, st)
                kit['INSTALLED'], kit['INSTALLED_AT'] = sha, st['AT']
            kit['INSTALLED_MATCHED'] = 'yes' if st.get('MATCHED') and st.get('COMMIT') == kit['INSTALLED'] else 'no'
            news = []
            if kit['INSTALLED'] and kit['INSTALLED'] != sha:
                try:
                    cmp = _api('repos/%s/compare/%s...%s' % (c['REPO'], kit['INSTALLED'], sha))
                    news = [{'SHA': x['sha'][:12], 'TEXT': x['commit']['message'].splitlines()[0][:160],
                             'DATE': x['commit']['committer']['date']} for x in cmp.get('commits', [])][-20:][::-1]
                    kit['NEW'] = cmp.get('ahead_by', len(news))
                except Exception:
                    pass  # what is here came from another repository
            kit['NEWS'] = news
            local = local_changes()
            kit['LOCAL'] = local[:60] if local is not None else None
            out['KIT'] = kit
        except Fail as e:
            out['ERRORS'].append(str(e))
        except Limited as e:
            out['LIMITED'] = str(e) or '?'
            if old.get('KIT'):
                out['KIT'] = old['KIT']
                out['KIT_AT'] = old.get('KIT_AT') or old.get('AT', 0)
        except Exception as e:
            out['ERRORS'].append('the kit: %s' % str(e)[:160])
        if wrong_branch(c):
            out['ERRORS'].append('the kit: ' + wrong_branch(c))
    if 'LIMITED' not in out:
        out['KIT_AT'] = out['AT']
    _save(CACHE, out)
    _announce(old, out)
    return out


def _newer(a, b):
    """True when version A is past version B (numbers between dots; anything else: not)."""
    try:
        return tuple(int(x) for x in a.split('.')) > tuple(int(x) for x in b.split('.'))
    except ValueError:
        return False


def _announce(old, new):
    try:
        import hcp_patch as patch
    except Exception:
        return
    h, o = new.get('HESTIA', {}), old.get('HESTIA', {})
    if h.get('LATEST') and h.get('INSTALLED') and h['LATEST'] != h['INSTALLED'] and h['LATEST'] != o.get('LATEST'):
        patch._notify('HestiaCP %s is out' % h['LATEST'],
                      '<p>This server has %s. HestiaCP comes from its apt repository: the update shows under Devices, Updates, '
                      'once the repository has it. The kit is put back by itself after it; your fork\'s HestiaCP files wait '
                      'for a fork commit on the new version.</p>' % h['INSTALLED'])
    v, ov = new.get('LIVE') or {}, old.get('LIVE') or {}
    if v.get('NEWER') == 'yes' and v.get('LATEST') != ov.get('LATEST'):
        patch._notify('Centrifugo %s is out' % v['LATEST'],
                      '<p>Live updates on this server run on Centrifugo %s. The kit names the version it downloads, with its '
                      'checksum, so the new one comes in with a kit update that names it: nothing to do on the server. '
                      'What changed: <a href="%s">%s</a>. It shows under Devices, Updates, Control panel.</p>'
                      % (v.get('INSTALLED') or v.get('PINNED') or '?', v.get('URL', '').replace('"', ''), v.get('URL', '').replace('<', '&lt;')))
    k, ok_ = new.get('KIT', {}), old.get('KIT', {})
    if k.get('LATEST') and k['LATEST'] != ok_.get('LATEST') and ok_.get('LATEST') and k.get('SAME') != 'yes':
        patch._notify('A newer version of your fork is out',
                      '<p>%s: %s. Look under Devices, Updates, Control panel, where it can be put in.</p>'
                      % (k['LATEST'][:12], (k.get('TEXT') or '').replace('<', '&lt;')))


# ------------------------------------------------------------------ putting a commit in

def precheck(sha, replace_local=False, older=False):
    """Refuses at once what install() would refuse, so the dashboard can say why before it starts.
    A commit older than the branch's newest is refused unless OLDER: putting one in takes back
    everything after it (the page offers only its newest, which may be out of date)."""
    c = conf()
    if not c.get('REPO'):
        raise Fail(sec.E_NOTEXIST, 'no fork is set (v-change-sys-patches kit-source)')
    if not re.fullmatch(r'[0-9a-f]{40}', sha or ''):
        raise Fail(sec.E_INVALID, 'a whole commit id (40 characters)')
    if wrong_branch(c):
        raise Fail(sec.E_INVALID, wrong_branch(c))
    # only a commit on the branch: GitHub serves any commit of any fork under every repository's name
    try:
        cmp = _api('repos/%s/compare/%s...%s' % (c['REPO'], sha, c['BRANCH']))
    except Limited as e:
        raise Fail(sec.E_INVALID, "GitHub's hourly limit for this server is used up; try again after %s" % (str(e) or 'an hour'))
    except Exception:
        cmp = {}
    if cmp.get('status') not in ('ahead', 'identical'):
        raise Fail(sec.E_INVALID, 'commit %s is not on %s of %s' % (sha[:12], c['BRANCH'], c['REPO']))
    if cmp.get('status') == 'ahead' and not older:
        newest = (cmp.get('commits') or [{}])[-1].get('sha', '')
        try:
            check(force=True)  # the page offered an old commit as the newest: let it show the real one
        except Exception:
            pass
        n = cmp.get('ahead_by', 0)
        raise Fail(sec.E_INVALID, 'commit %s is %d commit%s older than the newest on %s (%s): putting it in would take back '
                   'what came after it. The list was out of date and is fresh now: put in the newest. To go back on '
                   'purpose: v-change-sys-patches kit-install %s keep|replace ACTOR older'
                   % (sha[:12], n, '' if n == 1 else 's', c['BRANCH'], newest[:12] or 'see the page', sha))
    if not replace_local:
        tick = 'tick "replace what is different here" to put the fork\'s in their place'
        local = local_changes()
        cached = check().get('KIT', {})
        if local and cached.get('LATEST') == sha and cached.get('FILES'):
            # changed here, but already what the commit has: nothing to lose
            here = manifest_here()
            local = [p for p in local if here.get(p) != cached['FILES'].get(p)]
        if local is None:
            d = check().get('KIT', {}).get('DIFF', {})
            if d.get('COUNT'):
                raise Fail(sec.E_INVALID, 'the kit here was not put in from the fork and differs from it in %d files: %s'
                           % (d['COUNT'], tick))
        elif local:
            raise Fail(sec.E_INVALID, '%d files of the kit were changed here since it came from the fork (%s): %s'
                       % (len(local), ', '.join(local[:5]) + (' …' if len(local) > 5 else ''), tick))
        core_local = check().get('KIT', {}).get('CORE', {}).get('LOCAL') or []
        if core_local:
            raise Fail(sec.E_INVALID, '%d HestiaCP files were changed here and differ from the fork (%s): %s'
                       % (len(core_local), ', '.join(core_local[:5]) + (' …' if len(core_local) > 5 else ''), tick))
    if running():
        raise Fail(sec.E_INVALID, 'an update from the fork is running already')
    return c


def running():
    import fcntl
    try:
        with open(LOCK, 'a') as lk:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lk, fcntl.LOCK_UN)
        return False
    except OSError:
        return True


def start(sha, replace_local=False, actor='', older=False):
    """precheck(), then install() in the background (reapply.py can take minutes)."""
    precheck(sha, replace_local, older)
    me = os.path.join(sec.HESTIA, 'bin', 'v-change-sys-patches')
    subprocess.Popen([me, 'kit-install-run', sha, 'replace' if replace_local else 'keep', actor or 'unknown'] + (['older'] if older else []),
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)
    return 'commit %s is going in; this page shows when it is over' % sha[:12]


def install(sha, replace_local=False, actor='', older=False):
    """The kit and the fork's own HestiaCP files at commit SHA put in place, with reapply.py;
    what was here before comes back when that fails. Returns what happened."""
    import fcntl
    c = precheck(sha, replace_local, older)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(LOCK, 'w') as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Fail(sec.E_INVALID, 'an update from the fork is running already')
        there, core, version = _tree(c['REPO'], sha, c['PATH'])
        installed = _hestia_installed()
        work = tempfile.mkdtemp(prefix='kit-', dir=STATE)
        stamp = time.strftime('%Y%m%d-%H%M%S')
        os.makedirs(SAVED, mode=0o700, exist_ok=True)
        saved = os.path.join(SAVED, stamp)
        core_saved = saved + '.hestia'
        put, made = [], []
        done = False
        reload_units = False
        try:
            # the new kit, ready beside the one in use
            new = os.path.join(work, 'kit')
            for rel, (_, mode, data) in there.items():
                full = os.path.join(new, rel)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, 'wb') as f:
                    f.write(data)
                os.chmod(full, 0o755 if mode & 0o111 else 0o644)
            for rel in there:
                if rel.endswith('.py'):
                    code, _, err = sec._run([sys.executable, '-m', 'py_compile', os.path.join(new, rel)], 60)
                    if code:
                        raise Fail(sec.E_INVALID, 'commit %s: %s does not compile: %s' % (sha[:12], rel, err.strip()[-200:]))
            for root, dirs, _ in os.walk(new):
                for d in [d for d in dirs if d == '__pycache__']:
                    shutil.rmtree(os.path.join(root, d), ignore_errors=True)
            # the fork's own HestiaCP files, while it is on the version installed
            own = _core_own(core, _official(), _kit_targets(new)) if core and version == installed else {}
            for rel, (_, _, data) in own.items():
                _check_syntax(rel, data, work)
            for rel, (h, mode, data) in sorted(own.items()):
                full = _where(rel)
                if _md5_file(full) == h:
                    continue
                if os.path.exists(full):
                    keep = os.path.join(core_saved, rel.lstrip('/'))
                    os.makedirs(os.path.dirname(keep), exist_ok=True)
                    shutil.copy2(full, keep)
                    use = os.stat(full).st_mode & 0o777
                    put.append(rel)
                else:
                    use = 0o755 if (mode & 0o111 or rel.startswith('bin/')) else 0o644
                    made.append(rel)
                if rel.endswith(('.service', '.timer')):
                    reload_units = True
                _put(full, data, use)
            if reload_units:
                sec._run(['systemctl', 'daemon-reload'], 60)
            os.rename(KIT, saved)
            os.rename(new, KIT)
            ok, said = _reapply()
            if not ok:
                os.rename(KIT, os.path.join(work, 'failed'))
                os.rename(saved, KIT)
                _core_back(core_saved, put, made)
                _reapply()
                _log_run(sha, 'failed', actor, said)
                raise Fail(sec.E_INVALID, 'commit %s did not apply (%s): what was here before is back' % (sha[:12], said))
            done = True
            # the fork's HestiaCP files as put in, to put back after a package run
            shutil.rmtree(CORE_HOME, ignore_errors=True)
            for rel in own:
                src = _where(rel)
                dst = os.path.join(CORE_HOME, rel.lstrip('/'))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
            _save(STAMP, {'COMMIT': sha, 'REPO': c['REPO'], 'AT': int(time.time()), 'BY': actor, 'MANIFEST': manifest_here(),
                          'SAVED': saved, 'HESTIA': installed, 'CORE': {p: _md5_file(_where(p)) for p in own},
                          'CORE_PUT': put, 'CORE_MADE': made})
            for old in sorted({n.split('.')[0] for n in os.listdir(SAVED)})[:-KEEP_SAVED]:
                shutil.rmtree(os.path.join(SAVED, old), ignore_errors=True)
                shutil.rmtree(os.path.join(SAVED, old + '.hestia'), ignore_errors=True)
        except Exception:
            # stopped part way (not a failed check, which put everything back already)
            if not done:
                if os.path.isdir(saved):
                    if os.path.isdir(KIT):
                        os.rename(KIT, os.path.join(work, 'stopped'))
                    os.rename(saved, KIT)
                if put or made:
                    _core_back(core_saved, put, made)
                    _reapply()
            raise
        finally:
            shutil.rmtree(work, ignore_errors=True)
        # still under the lock: the page takes the end of it for the end of the update
        said = 'checked; %d HestiaCP files from the fork (%d replaced, %d new)' % (len(own), len(put), len(made)) if own else said
        _log_run(sha, 'done', actor, said)
        check(force=True)
    return 'Commit %s is in place (what was here before is kept in %s).' % (sha[:12], saved)


def _core_back(core_saved, put, made):
    for rel in put:
        src = os.path.join(core_saved, rel.lstrip('/'))
        if os.path.isfile(src):
            _put(_where(rel), open(src, 'rb').read(), os.stat(src).st_mode & 0o777)
    for rel in made:
        try:
            os.unlink(_where(rel))
        except OSError:
            pass
    if any(r.endswith(('.service', '.timer')) for r in put + made):
        sec._run(['systemctl', 'daemon-reload'], 60)
    del put[:], made[:]


def _reapply():
    p = subprocess.run([sys.executable, os.path.join(KIT, 'reapply.py')], capture_output=True, text=True, timeout=1200, cwd=KIT)
    st = subprocess.run([sys.executable, os.path.join(KIT, 'reapply.py'), '--status'], capture_output=True, text=True, timeout=600, cwd=KIT)
    last = (st.stdout.strip().splitlines() or [''])[-1]
    missing = [l.strip() for l in st.stdout.splitlines() if l.strip().startswith('MISSING')]
    ok = p.returncode == 0 and last == 'checked.'
    return ok, ('checked' if ok else (missing[0][:200] if missing else (p.stderr or p.stdout).strip()[-200:] or 'no reason given'))


def _log_run(sha, result, actor, said):
    s = _load(CACHE)
    s.setdefault('RUNS', []).insert(0, {'AT': int(time.time()), 'COMMIT': sha, 'RESULT': result, 'BY': actor, 'SAID': said[:200]})
    del s['RUNS'][20:]
    _save(CACHE, s)


def overview():
    s = _load(CACHE)
    k = s.get('KIT')
    if k:
        k = dict(k)
        k.pop('FILES', None)
        k['CORE_FILES'] = sorted(k.get('CORE_FILES') or {})[:200]
        s['KIT'] = k
    s['CONFIGURED'] = 'yes' if conf().get('REPO') else 'no'
    s['SIGNED_IN'] = 'yes' if _token() else 'no'
    s['RUNNING'] = 'yes' if running() else 'no'
    return s
