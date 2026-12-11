"""Updates of the control panel itself (v-change-sys-kit-update): HestiaCP, and this kit.

Two sources are read, never written to:
- the main HestiaCP project: its latest release against the version installed (HestiaCP itself
  comes from its apt repository; the server's package list puts it in);
- the fork the kit is published from (REPO, BRANCH, the kit at PATH in it): its newest commit
  against what runs here, file by file. When the kit's HestiaCP fork is set too (FORK, FORK_BRANCH),
  how far it is behind the main HestiaCP.

A newer kit commit is shown and announced; it goes in only when someone asks (install()): the
commit must be on the branch, the kit is saved first, the new one is put in place and reapply.py
run, and when its check doesn't end well the saved kit goes back. Files changed here and not in
the fork are not replaced unless that is asked for too.

The repositories are set on the server (conf/kit-update.conf), not in the code.
"""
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
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_security as sec  # noqa: E402

KIT = '/opt/hestia-mail-shares'
CONF = os.path.join(sec.HESTIA, 'conf', 'kit-update.conf')
STATE = '/var/lib/hestia-patch'
CACHE = os.path.join(STATE, 'kit.json')
STAMP = os.path.join(STATE, 'kit-installed.json')
SAVED = os.path.join(STATE, 'kit-saved')
LOCK = os.path.join(STATE, 'kit.lock')
UPSTREAM = 'hestiacp/hestiacp'
CHECK_EVERY = 6 * 3600
KEEP_SAVED = 3
SKIP = re.compile(r'(^|/)(__pycache__|\.git)(/|$)|\.pyc$')
AGENT = 'hestia-kit-update'


class Fail(sec.Fail):
    pass


def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            c = dict(re.findall(r"^(\w+)='([^'\n]*)'$", f.read(), re.M))
    except OSError:
        c = {}
    c.setdefault('BRANCH', 'main')
    c.setdefault('PATH', '')
    c.setdefault('FORK_BRANCH', 'main')
    return c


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
    _save(CACHE, {})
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


def _get(url, raw=False, timeout=30):
    req = urllib.request.Request(url, headers={'User-Agent': AGENT, 'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(64 * 1024 * 1024)
    return data if raw else json.loads(data.decode('utf-8'))


def _api(path):
    return _get('https://api.github.com/' + path)


# ------------------------------------------------------------------ the files

def _digest(data):
    # the same file whatever its line endings (the fork keeps LF; a copy made on Windows may not)
    return hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest()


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
    """The kit's files at commit SHA: {relative path: (digest, mode, bytes)}."""
    blob = _get('https://codeload.github.com/%s/tar.gz/%s' % (repo, sha), raw=True, timeout=120)
    out = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split('/', 1)
            if len(parts) < 2:
                continue
            rel = parts[1]
            if path:
                if not rel.startswith(path + '/'):
                    continue
                rel = rel[len(path) + 1:]
            if not rel or SKIP.search(rel) or '..' in rel.split('/') or rel.startswith('/'):
                continue
            data = t.extractfile(m).read()
            out[rel] = (_digest(data), m.mode, data)
    if 'reapply.py' not in out:
        raise Fail(sec.E_INVALID, 'commit %s has no kit at %s (reapply.py is missing)' % (sha[:12], path or 'its top'))
    return out


def _compare(here, there):
    changed = sorted(p for p in here if p in there and here[p] != there[p])
    return {'CHANGED': changed, 'ONLY_HERE': sorted(p for p in here if p not in there),
            'ONLY_THERE': sorted(p for p in there if p not in here)}


def local_changes():
    """Files changed here since the kit was last put in from the fork (None: it never was)."""
    st = _load(STAMP)
    if not st.get('MANIFEST'):
        return None
    d = _compare(manifest_here(), st['MANIFEST'])
    return d['CHANGED'] + d['ONLY_HERE'] + d['ONLY_THERE']


# ------------------------------------------------------------------ looking

def _hestia_installed():
    code, out, _ = sec._run(['dpkg-query', '-W', '-f=${Version}', 'hestia'], 20)
    return out.strip().split('-')[0] if code == 0 else ''


def check(force=False):
    """What the sources hold now (every CHECK_EVERY, or at once with FORCE); news is announced."""
    c = conf()
    old = _load(CACHE)
    if not force and time.time() - old.get('AT', 0) < CHECK_EVERY:
        return old
    out = {'AT': int(time.time()), 'ERRORS': [], 'RUNS': old.get('RUNS', []), 'SOURCE': {k: c.get(k, '') for k in ('REPO', 'BRANCH', 'PATH', 'FORK', 'FORK_BRANCH')}}
    # the main HestiaCP
    out['HESTIA'] = {'INSTALLED': _hestia_installed()}
    try:
        r = _api('repos/%s/releases/latest' % UPSTREAM)
        out['HESTIA'].update(LATEST=str(r.get('tag_name') or '').lstrip('v'), DATE=r.get('published_at') or '',
                             URL=r.get('html_url') or '')
    except Exception as e:
        out['ERRORS'].append('HestiaCP releases: %s' % str(e)[:120])
    # the kit's HestiaCP fork against the main HestiaCP
    if c.get('FORK'):
        try:
            owner = c['FORK'].split('/')[0]
            r = _api('repos/%s/compare/main...%s:%s' % (UPSTREAM, owner, c['FORK_BRANCH']))
            out['FORK'] = {'BEHIND': r.get('behind_by', 0), 'AHEAD': r.get('ahead_by', 0),
                           'NEW_UPSTREAM': [{'SHA': x['sha'][:12], 'TEXT': x['commit']['message'].splitlines()[0][:140]}
                                            for x in _api('repos/%s/commits?sha=main&per_page=8' % UPSTREAM)][:8] if r.get('behind_by') else []}
        except Exception as e:
            out['ERRORS'].append('the fork of HestiaCP: %s' % str(e)[:120])
    # the kit
    if c.get('REPO'):
        try:
            r = _api('repos/%s/commits/%s' % (c['REPO'], c['BRANCH']))
            sha = r['sha']
            kit = {'LATEST': sha, 'DATE': r['commit']['committer']['date'], 'TEXT': r['commit']['message'].splitlines()[0][:160]}
            st = _load(STAMP)
            kit['INSTALLED'] = st.get('COMMIT', '')
            kit['INSTALLED_AT'] = st.get('AT', 0)
            if old.get('KIT', {}).get('LATEST') == sha and old['KIT'].get('DIFF') is not None and not force:
                there = None
                kit['DIFF'] = old['KIT']['DIFF']
            else:
                there = _tree(c['REPO'], sha, c['PATH'])
                d = _compare(manifest_here(), {p: v[0] for p, v in there.items()})
                kit['DIFF'] = {k: v[:60] for k, v in d.items()}
                kit['DIFF']['COUNT'] = sum(len(v) for v in d.values())
            kit['SAME'] = 'yes' if kit['DIFF']['COUNT'] == 0 else 'no'
            news = []
            if kit['INSTALLED'] and kit['INSTALLED'] != sha:
                cmp = _api('repos/%s/compare/%s...%s' % (c['REPO'], kit['INSTALLED'], sha))
                news = [{'SHA': x['sha'][:12], 'TEXT': x['commit']['message'].splitlines()[0][:160],
                         'DATE': x['commit']['committer']['date']} for x in cmp.get('commits', [])][-20:][::-1]
                kit['NEW'] = cmp.get('ahead_by', len(news))
            kit['NEWS'] = news
            local = local_changes()
            kit['LOCAL'] = local[:60] if local is not None else None
            out['KIT'] = kit
        except Fail as e:
            out['ERRORS'].append(str(e))
        except Exception as e:
            out['ERRORS'].append('the kit: %s' % str(e)[:160])
    _save(CACHE, out)
    _announce(old, out)
    return out


def _announce(old, new):
    try:
        import hcp_patch as patch
    except Exception:
        return
    h, o = new.get('HESTIA', {}), old.get('HESTIA', {})
    if h.get('LATEST') and h.get('INSTALLED') and h['LATEST'] != h['INSTALLED'] and h['LATEST'] != o.get('LATEST'):
        patch._notify('HestiaCP %s is out' % h['LATEST'],
                      '<p>This server has %s. HestiaCP comes from its apt repository: the update shows under Devices, Updates, '
                      'once the repository has it. Check that the kit still applies after it (reapply.py runs by itself).</p>'
                      % h['INSTALLED'])
    k, ok_ = new.get('KIT', {}), old.get('KIT', {})
    if k.get('LATEST') and k['LATEST'] != ok_.get('LATEST') and ok_.get('LATEST') and k.get('SAME') != 'yes':
        patch._notify('A newer kit is in the fork',
                      '<p>%s: %s. Look under Devices, Updates, Control panel, where it can be put in.</p>'
                      % (k['LATEST'][:12], (k.get('TEXT') or '').replace('<', '&lt;')))


# ------------------------------------------------------------------ putting a commit in

def precheck(sha, replace_local=False):
    """Refuses at once what install() would refuse, so the dashboard can say why before it starts."""
    c = conf()
    if not c.get('REPO'):
        raise Fail(sec.E_NOTEXIST, 'no fork is set for the kit (v-change-sys-kit-update source)')
    if not re.fullmatch(r'[0-9a-f]{40}', sha or ''):
        raise Fail(sec.E_INVALID, 'a whole commit id (40 characters)')
    # only a commit on the branch: GitHub serves any commit of any fork under every repository's name
    try:
        cmp = _api('repos/%s/compare/%s...%s' % (c['REPO'], sha, c['BRANCH']))
    except Exception:
        cmp = {}
    if cmp.get('status') not in ('ahead', 'identical'):
        raise Fail(sec.E_INVALID, 'commit %s is not on %s of %s' % (sha[:12], c['BRANCH'], c['REPO']))
    local = local_changes()
    if not replace_local:
        if local is None:
            d = check().get('KIT', {}).get('DIFF', {})
            if d.get('COUNT'):
                raise Fail(sec.E_INVALID, 'the kit here was not put in from the fork and differs from it in %d files: '
                                          'tick "replace what is different here" to put the fork\'s in their place' % d['COUNT'])
        elif local:
            raise Fail(sec.E_INVALID, '%d files of the kit were changed here since it came from the fork (%s): '
                                      'tick "replace what is different here" to put the fork\'s in their place'
                       % (len(local), ', '.join(local[:5]) + (' …' if len(local) > 5 else '')))
    if running():
        raise Fail(sec.E_INVALID, 'a kit update is running already')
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


def start(sha, replace_local=False, actor=''):
    """precheck(), then install() in the background (reapply.py can take minutes)."""
    precheck(sha, replace_local)
    me = os.path.join(sec.HESTIA, 'bin', 'v-change-sys-patches')
    subprocess.Popen([me, 'kit-install-run', sha, 'replace' if replace_local else 'keep', actor or 'unknown'],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)
    return 'the kit of %s is going in; this page shows when it is over' % sha[:12]


def install(sha, replace_local=False, actor=''):
    """The kit at commit SHA of the fork's branch put in place, with reapply.py; the kit before
    comes back when that fails. Returns what happened."""
    import fcntl
    c = precheck(sha, replace_local)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(LOCK, 'w') as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Fail(sec.E_INVALID, 'a kit update is running already')
        there = _tree(c['REPO'], sha, c['PATH'])
        work = tempfile.mkdtemp(prefix='kit-', dir=STATE)
        try:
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
            shutil.rmtree(os.path.join(new, '__pycache__'), ignore_errors=True)
            for root, dirs, _ in os.walk(new):
                for d in [d for d in dirs if d == '__pycache__']:
                    shutil.rmtree(os.path.join(root, d), ignore_errors=True)
            stamp = time.strftime('%Y%m%d-%H%M%S')
            os.makedirs(SAVED, mode=0o700, exist_ok=True)
            saved = os.path.join(SAVED, stamp)
            os.rename(KIT, saved)
            os.rename(new, KIT)
            ok, said = _reapply()
            if not ok:
                os.rename(KIT, os.path.join(work, 'failed'))
                os.rename(saved, KIT)
                _reapply()
                _log_run(sha, 'failed', actor, said)
                raise Fail(sec.E_INVALID, 'the kit of %s did not apply (%s): the kit before is back' % (sha[:12], said))
            _save(STAMP, {'COMMIT': sha, 'AT': int(time.time()), 'BY': actor, 'MANIFEST': manifest_here(), 'SAVED': saved})
            for old in sorted(os.listdir(SAVED))[:-KEEP_SAVED]:
                shutil.rmtree(os.path.join(SAVED, old), ignore_errors=True)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    _log_run(sha, 'done', actor, said)
    check(force=True)
    return 'The kit of %s is in place (the one before is kept in %s).' % (sha[:12], saved)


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
    s['CONFIGURED'] = 'yes' if conf().get('REPO') else 'no'
    s['RUNNING'] = 'yes' if running() else 'no'
    return s
