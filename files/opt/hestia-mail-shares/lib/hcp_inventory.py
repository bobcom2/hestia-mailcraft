"""What is installed on the computers: programs, Store apps and browser extensions, each with its
version. Only for computers that belong to the organization (own and handed out): a personal
one's are not asked for, not taken and not kept.

Two ways it is read, kept apart because each sees something the other does not:

  managed   a PC under Windows management answers for itself, about once a day, when it calls in
            (hcp_mdm_windows). First the names in its two lists are asked for, then what each is:
            only what Microsoft documents (Win32AppInventory, EnterpriseModernAppManagement).
  reported  the computer check (hcp_device) sends its list after its check, when the server says it
            wants one. It also sees what was installed for one person only, and the extensions of
            the browsers.

Windows programs and Store apps are held against Microsoft's public catalog (hcp_catalog), which says
whether a newer version is out.

In mdm.db: programs (one row a program), program_state (when each way last answered) and
win_programs (a PC's answers while a call is under way).
"""
import hmac
import hashlib
import json
import re
import time
from urllib.parse import unquote

import hcp_security as sec
import hcp_mdm as mdm
import hcp_catalog as catalog

Fail = mdm.Fail
KINDS = ('program', 'store', 'extension')
MAX_ITEMS = 5000
MAX_BODY = 1536 * 1024
# a PC under management is asked again after this long (it calls in every eight hours)
ASK_HOURS = 20
# how many questions one message to a PC holds: their numbers have to stay under ORDER_BASE there
BATCH = 150

WIN32 = './Vendor/MSFT/Win32AppInventory/Win32InstalledProgram'
LEAVES = ('Name', 'Version', 'Publisher', 'RegKey')
# the whole branch in one question, as the management protocol has it. Not in Microsoft's page about
# this list; asked when a PC names its programs and then answers "not found" about each (Windows 11
# 10.0.26300 does)
WHOLE = '?list=StructData'
STORE = './Device/Vendor/MSFT/EnterpriseModernAppManagement/AppManagement/'
STORES = (STORE + 'AppStore', STORE + 'nonStore')
# parts other Store apps are built on, which nobody installs by hand
FRAMEWORK = re.compile(r'^(Microsoft\.(VCLibs|NET\.Native|UI\.Xaml|WindowsAppRuntime|WinAppRuntime|DirectXRuntime|Services\.Store\.Engagement|'
                       r'Advertising\.Xaml|WinJS)|MicrosoftCorporationII\.WinAppRuntime)', re.I)
ACCESS = ('all', 'some', 'none')


def connect():
    db = mdm.connect()
    tables(db)
    return db


def tables(db):
    db.execute('''CREATE TABLE IF NOT EXISTS programs (
        device TEXT, evidence TEXT, kind TEXT, ref TEXT, place TEXT DEFAULT '', name TEXT, version TEXT DEFAULT '',
        publisher TEXT DEFAULT '', access TEXT DEFAULT '', system TEXT DEFAULT '', installed TEXT DEFAULT '',
        first INTEGER DEFAULT 0, seen INTEGER DEFAULT 0, PRIMARY KEY (device, evidence, kind, ref, place))''')
    db.execute('''CREATE TABLE IF NOT EXISTS program_state (
        device TEXT, evidence TEXT, asked INTEGER DEFAULT 0, reported INTEGER DEFAULT 0, note TEXT DEFAULT '',
        PRIMARY KEY (device, evidence))''')
    db.execute('CREATE TABLE IF NOT EXISTS win_programs (device_id TEXT PRIMARY KEY, started INTEGER, job TEXT)')


def wanted(dev):
    """Whether this computer's list is anybody's business: the organization's own, still in use."""
    return dev['kind'] == 'computer' and dev['ownership'] in ('own', 'cope') and dev['state'] != 'retired'


def tidy(db):
    """Nothing stays of a device that is a personal one now, or whose record is gone."""
    tables(db)
    gone = "device NOT IN (SELECT id FROM devices WHERE ownership != 'byod')"
    with db:
        db.execute('DELETE FROM programs WHERE ' + gone)
        db.execute('DELETE FROM program_state WHERE ' + gone)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'apps'").fetchone():
            db.execute('DELETE FROM apps WHERE ' + gone)
    control = mdm._mod('hcp_mdm_control')
    if control:
        control.tidy(db)


def left_management(db, did):
    """A PC taken out of management: what that read is not kept up any more."""
    tables(db)
    with db:
        db.execute("DELETE FROM programs WHERE device = ? AND evidence = 'managed'", (did,))
        db.execute("DELETE FROM program_state WHERE device = ? AND evidence = 'managed'", (did,))


# ------------------------------------------------------------------ keeping a list

def _version(v):
    return tuple(int(x) for x in re.findall(r'\d{1,12}', str(v or ''))[:6])


def _newer(a, b):
    """Whether version A is newer than B (1.10 after 1.9; 2 and 2.0 are the same)."""
    a, b = _version(a), _version(b)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))


def keep(db, dev, evidence, items):
    """The list a computer gave, in place of the one before; what came and went goes to its history.
    ITEMS: (kind, ref, place, name, version, publisher, access, system, installed)."""
    tables(db)
    if not wanted(dev):
        tidy(db)
        return 0
    now, new = int(time.time()), {}
    for i in items:
        key = i[:3]
        # the same extension in two profiles of a browser, or a program listed twice: the newer one
        if key not in new or _newer(i[4], new[key][4]):
            new[key] = i
        if len(new) >= MAX_ITEMS:
            break
    old = {(k, r, p): (n, v, s, f) for k, r, p, n, v, s, f in
           db.execute('SELECT kind, ref, place, name, version, system, first FROM programs WHERE device = ? AND evidence = ?', (dev['id'], evidence))}
    had = db.execute('SELECT reported FROM program_state WHERE device = ? AND evidence = ?', (dev['id'], evidence)).fetchone()
    with db:
        db.execute('DELETE FROM programs WHERE device = ? AND evidence = ?', (dev['id'], evidence))
        db.executemany('INSERT INTO programs (device, evidence, kind, ref, place, name, version, publisher, access, system, installed, first, seen) '
                       'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       [(dev['id'], evidence) + i + (old[k][3] if k in old else now, now) for k, i in new.items()])
        db.execute("INSERT INTO program_state (device, evidence, asked, reported, note) VALUES (?,?,?,?,'') ON CONFLICT(device, evidence) "
                   "DO UPDATE SET reported = excluded.reported, note = ''", (dev['id'], evidence, now, now))
        if had and had[0]:
            # an installer often leaves its old entry and makes a new one: a name on both sides only changed version
            names = lambda rows, kinds: {_family(n, v) for (k, n, v, s) in rows if (k == 'extension') == kinds and not s}
            was = [(k[0],) + v[:3] for k, v in old.items()]
            now_ = [(k[0], i[3], i[4], i[7]) for k, i in new.items()]
            for kinds, word in ((False, 'programs'), (True, 'browser extensions')):
                a, b = names(was, kinds), names(now_, kinds)
                for what, some in (('installed' if not kinds else 'added', b - a), ('removed', a - b)):
                    if some:
                        some = sorted(some, key=str.lower)
                        mdm._event(db, dev['user'], dev, 'changed', '%s %s: %s%s' % (
                            word, what, ', '.join(x[:60] for x in some[:6]), ' and %d more' % (len(some) - 6) if len(some) > 6 else ''))
    return len(new)


def _family(name, version=''):
    """A program's name without its version and its kind of processor: what two computers have in common."""
    n = str(name or '')
    if version and len(version) > 2:
        n = n.replace(version, ' ')
    n = re.sub(r'\((?:x64|x86|64-?bit|32-?bit|arm64|x64 [a-z]{2}(?:-[a-z]{2})?|[a-z]{2}-[a-z]{2})\)|\b(?:x64|x86|64-bit|32-bit|amd64|arm64)\b', ' ', n, flags=re.I)
    n = re.sub(r'\b(?:version|v)?\s*\d+(?:\.\d+){2,}\b', ' ', n, flags=re.I)
    n = re.sub(r'\(\s*\)', ' ', n)
    n = re.sub(r'\s+', ' ', n).strip(' -_,')
    return n or str(name or '').strip()


# ------------------------------------------------------------------ from the computer check

def _fuller(name, version):
    """The version a program really has when Windows was told a shorter one and the name carries the whole:
    Python's install manager registers "Python 3.14.11" with the version "3.14-64"."""
    short = re.match(r'\d+(?:\.\d+)*', version)
    if short:
        for whole in re.findall(r'\d+(?:\.\d+){2,}', name):
            if whole.startswith(short[0] + '.') and not version.startswith(whole):
                return whole
    return version


def clean(data):
    """What a check sent, checked: a list of rows for keep()."""
    if not isinstance(data, dict):
        raise Fail(sec.E_INVALID, 'not an object')
    t, out = mdm._text, []
    for a in (data.get('programs') if isinstance(data.get('programs'), list) else [])[:MAX_ITEMS]:
        if not isinstance(a, dict) or not t(a.get('n')):
            continue
        name, version = t(a.get('n'), 120), t(a.get('v'), 60)
        version = _fuller(name, version)
        day = str(a.get('i') or '')
        out.append(('store' if a.get('k') == 'store' else 'program', t(a.get('r'), 160) or name, '', name, version, t(a.get('p'), 100), '',
                    'yes' if a.get('s') in (True, 1, 'yes') else '', '%s-%s-%s' % (day[:4], day[4:6], day[6:]) if re.fullmatch(r'(19|20)\d{6}', day) else ''))
    for a in (data.get('extensions') if isinstance(data.get('extensions'), list) else [])[:MAX_ITEMS]:
        if not isinstance(a, dict) or not t(a.get('r')) or not t(a.get('b')):
            continue
        out.append(('extension', t(a.get('r'), 160), t(a.get('b'), 40), t(a.get('n'), 120) or t(a.get('r'), 120), t(a.get('v'), 60), '',
                    a.get('a') if a.get('a') in ACCESS else '', '', ''))
    return out


def from_check(user, cid, secret, data=None):
    """The computer check of a registered computer. Without DATA: whether its list is wanted."""
    dv = mdm._mod('hcp_device')
    dev = next((d for d in dv.load(user) if d['ID'] == cid), None) if dv else None
    if not dev or not hmac.compare_digest(dev['SECRET'], hashlib.sha256(str(secret or '').encode()).hexdigest()):
        raise Fail(sec.E_FORBIDEN, 'this computer is not registered (or was removed): register it again')
    db = connect()
    find = lambda: mdm._rows(db, "WHERE user = ? AND computer = ?", (user, cid))
    rows = find()
    if not rows:
        mdm.sync(db)
        rows = find()
    if not rows or not wanted(rows[0]):
        return {'WANT': 'no'}
    if data is None:
        return {'WANT': 'yes'}
    kept = keep(db, rows[0], 'reported', clean(data))
    # the USB drives it has seen; a check from before that was asked for sends none
    control = mdm._mod('hcp_mdm_control')
    if control and isinstance(data.get('usb'), list):
        control.keep_usb(db, rows[0], data['usb'])
    return {'WANT': 'yes', 'KEPT': kept}


# ------------------------------------------------------------------ from Windows management

def is_ours(uri):
    """Whether a node a PC answered about is one of the lists here."""
    u = str(uri or '').lower()
    return u.startswith(WIN32.lower()) or u.startswith(STORE.lower())


def _load_job(db, device_id):
    r = db.execute('SELECT job FROM win_programs WHERE device_id = ?', (device_id,)).fetchone()
    try:
        return json.loads(r[0]) if r else None
    except ValueError:
        return None


def _save_job(db, device_id, job):
    with db:
        if job is None:
            db.execute('DELETE FROM win_programs WHERE device_id = ?', (device_id,))
        else:
            db.execute('INSERT OR REPLACE INTO win_programs (device_id, started, job) VALUES (?, ?, ?)', (device_id, int(time.time()), json.dumps(job)))


def windows_open(db, row):
    """The PC opened a call: the first questions, when its list is due; else none."""
    tables(db)
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    # what a call before this one left unfinished is begun anew
    _save_job(db, row['device_id'], None)
    if not devs or not wanted(devs[0]):
        return []
    r = db.execute("SELECT reported FROM program_state WHERE device = ? AND evidence = 'managed'", (row['mdm'],)).fetchone()
    if r and time.time() - (r[0] or 0) < ASK_HOURS * 3600:
        return []
    with db:
        db.execute("INSERT INTO program_state (device, evidence, asked) VALUES (?, 'managed', ?) ON CONFLICT(device, evidence) "
                   'DO UPDATE SET asked = excluded.asked', (row['mdm'], int(time.time())))
    _save_job(db, row['device_id'], {'step': 'names', 'todo': [], 'programs': {}, 'store': {}})
    return [WIN32] + list(STORES)


def windows_next(db, row, found, whole=True):
    """What the PC answered (FOUND: node, answer) put with the rest: the next questions, or none when
    the list is complete. Not WHOLE: more of the same answer follows, so nothing new is asked."""
    job = _load_job(db, row['device_id'])
    if not job:
        return []
    kids = lambda text: [k for k in str(text or '').split('/') if k.strip()]
    for uri, text in found:
        uri = uri.partition('?')[0]
        low = uri.lower()
        if low == WIN32.lower():
            job['answered'] = True
            if not job.get('whole'):
                job['todo'] += [['p', k] for k in kids(text)[:MAX_ITEMS]]
                job['named'] = job.get('named', 0) + len(kids(text))
        elif low.startswith(WIN32.lower() + '/'):
            # by the name as the PC writes it now: it may encode one character more or less than before
            child, _, leaf = uri[len(WIN32) + 1:].rpartition('/')
            if child and '/' not in child and leaf in LEAVES:
                job['programs'].setdefault(unquote(child).lower(), {})[leaf.lower()] = mdm._text(text, 160)
        else:
            for n, top in enumerate(STORES):
                if low == top.lower():
                    job['todo'] += [['s', k, n] for k in kids(text)[:MAX_ITEMS]]
                    job['answered'] = True
                elif low.startswith(top.lower() + '/') and '/' not in uri[len(top) + 1:]:
                    job['store'][unquote(uri[len(top) + 1:])] = [unquote(k) for k in kids(text)]
    if not whole:
        _save_job(db, row['device_id'], job)
        return []
    ask = []
    if job.get('asked') and not job['programs'] and not job.get('whole'):
        # it named them and says "not found" about each one: the other way of asking
        job['whole'] = True
        job['todo'] = [t for t in job['todo'] if t[0] != 'p']
        ask.append(WIN32 + WHOLE)
    while job['todo'] and len(ask) <= BATCH - len(LEAVES):
        t = job['todo'].pop(0)
        if t[0] == 'p':
            job['asked'] = True
        ask += ['%s/%s/%s' % (WIN32, t[1], leaf) for leaf in LEAVES] if t[0] == 'p' else ['%s/%s' % (STORES[t[2]], t[1])]
    if ask:
        _save_job(db, row['device_id'], job)
        return ask
    _save_job(db, row['device_id'], None)
    devs = mdm._rows(db, 'WHERE id = ?', (row['mdm'],))
    items = []
    for ref, p in job['programs'].items():
        if p.get('name'):
            # its entry in Windows' list of programs, which the catalog knows it by; else the PC's own number for it
            entry = p.get('regkey', '').rstrip('\\').rpartition('\\')[2]
            items.append(('program', mdm._text(entry or ref, 160), '', p['name'][:120], p.get('version', '')[:60], p.get('publisher', '')[:100], '', '', ''))
    for family, fulls in job['store'].items():
        got = _package(family, fulls)
        if got:
            items.append(got)
    if devs and items:
        keep(db, devs[0], 'managed', items)
        if job.get('named') and not job['programs']:
            with db:
                db.execute("UPDATE program_state SET note = ? WHERE device = ? AND evidence = 'managed'",
                           ('Windows gave its Store apps, but not the names of its %d programs' % job['named'], row['mdm']))
    elif devs:
        # an edition without these lists, or a call that broke off: the list before stands
        with db:
            db.execute("UPDATE program_state SET note = ? WHERE device = ? AND evidence = 'managed'",
                       ('The PC gave no list' if not job.get('answered') else 'The PC gave an empty list', row['mdm']))
    return []


def _package(family, fulls):
    """A Store app from its family name and full names (Name_Version_Processor_Resource_Publisher)."""
    name = mdm._text(family.rpartition('_')[0] or family, 120)
    best = ''
    for f in fulls:
        p = f.split('_')
        # one with a resource name holds only a language or a picture size
        if len(p) >= 5 and p[3] in ('', '~', 'neutral') and re.fullmatch(r'[0-9.]{1,40}', p[1]) and (not best or _newer(p[1], best)):
            best = p[1]
    if not name:
        return None
    return ('store', mdm._text(family, 160), '', name, best, '', '', 'yes' if FRAMEWORK.match(name) else '', '')


# ------------------------------------------------------------------ the lists, for the dashboard

ROW = ('EVIDENCE', 'KIND', 'REF', 'PLACE', 'NAME', 'VERSION', 'PUBLISHER', 'ACCESS', 'SYSTEM', 'INSTALLED', 'FIRST', 'SEEN')


def _of(db, did):
    """One computer's programs, each once: where management and the check both list one, management's."""
    rows = [dict(zip(ROW, r)) for r in db.execute(
        'SELECT evidence, kind, ref, place, name, version, publisher, access, system, installed, first, seen FROM programs WHERE device = ? '
        'ORDER BY evidence, lower(name), version', (did,))]
    led = {(r['KIND'], r['NAME'].lower()): r for r in rows if r['EVIDENCE'] == 'managed'}
    out, have = [], set()
    for r in rows:
        key = (r['KIND'], r['NAME'].lower())
        if r['EVIDENCE'] != 'managed' and key in led:
            # what only the check knows about it: who made it, when it came, whether it is part of Windows
            for k in ('PUBLISHER', 'INSTALLED', 'SYSTEM'):
                led[key][k] = led[key][k] or r[k]
            continue
        if key + (r['VERSION'], r['PLACE']) in have:
            continue
        have.add(key + (r['VERSION'], r['PLACE']))
        out.append(r)
    # a Mac under Apple's management keeps its list with the phones' (hcp_mdm_apple)
    if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'apps'").fetchone():
        for p, n, v, s, seen in db.execute('SELECT package, name, version, system, seen FROM apps WHERE device = ?', (did,)):
            out.append(dict(zip(ROW, ('managed', 'program', p, '', n or p, v, '', '', s, '', 0, seen))))
    return sorted(out, key=lambda r: (r['NAME'].lower(), r['VERSION']))


def _catalog():
    """The catalog opened, or None while there is none."""
    try:
        return catalog.Catalog() if catalog.state()['AT'] else None
    except Exception:
        return None


def _against(rows, cat):
    """One PC's programs held against the catalog: PACKAGE and LATEST for those it knows, and OUT:
    yes when a newer version is out, no, or '' when that is not known."""
    top = {}
    for r in rows:
        r.update(PACKAGE='', LATEST='', OUT='')
        got = cat.look(r['KIND'], r['REF'], r['NAME'], r['VERSION'], r['PUBLISHER']) if cat and r['KIND'] in ('program', 'store') else None
        if got:
            r.update(PACKAGE=got['ID'], LATEST=got['NEWEST'], OUT=got['OLDER'])
            if got['ID'] not in top or _newer(r['VERSION'], top[got['ID']]['VERSION']):
                top[got['ID']] = r
    for r in rows:
        # an old one left beside the newest is not something an update would change
        if r['OUT'] == 'yes' and top[r['PACKAGE']]['OUT'] == 'no':
            r['OUT'] = 'no'
    return rows


def refresh_catalog(force=False):
    """The regular fetch (v-update-sys-patches): only where some computer has given a list."""
    if not force and not connect().execute('SELECT 1 FROM program_state WHERE reported > 0 LIMIT 1').fetchone():
        return {}
    return catalog.refresh(force)


def of_device(user, did):
    """The programs, Store apps and browser extensions on one computer."""
    db = connect()
    dev = mdm._one(db, mdm._user(user), did)
    if dev['ownership'] == 'byod' or dev['kind'] != 'computer':
        return {'COMPUTER': 'yes', 'WANTED': 'no', 'LISTS': [], 'APPS': [], 'SEEN': 0}
    cat = _catalog() if dev['platform'] == 'windows' else None
    apps = _against(_of(db, did), cat)
    if cat:
        cat.close()
    lists = [{'EVIDENCE': e, 'ASKED': a or 0, 'REPORTED': r or 0, 'NOTE': n or ''} for e, a, r, n in
             db.execute('SELECT evidence, asked, reported, note FROM program_state WHERE device = ? ORDER BY evidence', (did,))]
    return {'COMPUTER': 'yes', 'WANTED': 'yes' if wanted(dev) else 'no', 'LISTS': lists, 'APPS': apps, 'CATALOG': catalog.state(),
            'SEEN': max([l['REPORTED'] for l in lists] + [a['SEEN'] for a in apps] + [0])}


def everywhere(user=None):
    """Every program on the organization's devices, once, with who has it and in which version. The
    phones' apps are in it too (those that somebody installed). BEHIND counts the devices on which it
    is older than on another device here, OUT those for which a newer version (LATEST) is out, as far
    as the catalog knows the program."""
    db = connect()
    tidy(db)
    # as the Devices page: a record left by an account that is gone is not listed
    users = [mdm._user(user)] if user else mdm.all_users()
    devs = [d for d in mdm._rows(db, "WHERE state != 'retired' AND ownership != 'byod'") if d['user'] in users]
    phones = bool(db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'apps'").fetchone())
    fam, seen, cat = {}, {}, _catalog()
    for dev in devs:
        if dev['kind'] == 'computer':
            rows = _against(_of(db, dev['id']), cat if dev['platform'] == 'windows' else None)
        elif phones:
            rows = [dict(zip(ROW, ('managed', 'app', p, '', n or p, v, '', '', '', '', 0, at))) for p, n, v, at in
                    db.execute("SELECT package, name, version, seen FROM apps WHERE device = ? AND system = ''", (dev['id'],))]
        else:
            rows = []
        if rows:
            seen[dev['id']] = max(r['SEEN'] for r in rows)
        for r in rows:
            # an app or extension is known by its own name for itself, a program only by what it is called
            what = r['REF'].lower() if r['KIND'] in ('app', 'extension', 'store') else _family(r['NAME'], r['VERSION']).lower()
            f = fam.setdefault((r['KIND'], dev['platform'] or '', what, r['PLACE']), {
                'KIND': r['KIND'], 'PLATFORM': dev['platform'] or '', 'PLACE': r['PLACE'], 'REF': r['REF'] if r['KIND'] != 'program' else '',
                'NAME': _family(r['NAME'], r['VERSION']) if r['KIND'] == 'program' else r['NAME'], 'PUBLISHER': '', 'ACCESS': '', 'SYSTEM': 'yes', 'ON': {},
                'PACKAGE': '', 'LATEST': '', 'OUT': set()})
            f['PUBLISHER'] = f['PUBLISHER'] or r['PUBLISHER']
            if r['ACCESS'] and (not f['ACCESS'] or ACCESS.index(r['ACCESS']) < ACCESS.index(f['ACCESS'])):
                f['ACCESS'] = r['ACCESS']
            if not r['SYSTEM']:
                f['SYSTEM'] = ''
            f['ON'].setdefault(dev['id'], []).append(r['VERSION'])
            if r.get('LATEST') and (not f['LATEST'] or (r['OUT'] == 'yes' and not f['OUT'])):
                f['PACKAGE'], f['LATEST'] = r['PACKAGE'], r['LATEST']
            if r.get('OUT') == 'yes':
                f['OUT'].add(dev['id'])
    if cat:
        cat.close()
    out = []
    for f in fam.values():
        # side by side, a program's newest version on a device is the one that counts
        best = {}
        for did, vs in f['ON'].items():
            top = ''
            for v in vs:
                if v and (not top or _newer(v, top)):
                    top = v
            best[did] = top
        newest = ''
        for v in best.values():
            if v and (not newest or _newer(v, newest)):
                newest = v
        behind = [did for did, v in best.items() if v and _newer(newest, v)]
        f['ON'] = [{'ID': did, 'VERSIONS': sorted(set(vs), key=_version, reverse=True), 'BEHIND': 'yes' if did in behind else 'no',
                    'OUT': 'yes' if did in f['OUT'] else 'no'} for did, vs in f['ON'].items()]
        out.append(dict(f, NEWEST=newest, BEHIND=len(behind), OUT=len(f['OUT'])))
    out.sort(key=lambda f: (f['NAME'].lower(), f['KIND'], f['PLACE']))
    return {'PROGRAMS': out, 'CATALOG': catalog.state(), 'COMPUTERS': sum(1 for d in devs if d['kind'] == 'computer'),
            'DEVICES': [{'ID': d['id'], 'SEEN': seen.get(d['id'], 0)} for d in devs if d['kind'] == 'computer' or d['id'] in seen]}


def summary():
    """For the Updates page: how many programs have a newer version out, and on which devices; and how
    many are older on one device than on another."""
    all_, on = everywhere(), {}
    for p in all_['PROGRAMS']:
        for o in p['ON']:
            if o['OUT'] == 'yes' and not p['SYSTEM']:
                on[o['ID']] = on.get(o['ID'], 0) + 1
    return {'PROGRAMS': sum(1 for p in all_['PROGRAMS'] if not p['SYSTEM']), 'BEHIND': sum(1 for p in all_['PROGRAMS'] if p['BEHIND'] and not p['SYSTEM']),
            'LISTED': sum(1 for d in all_['DEVICES'] if d['SEEN']), 'OUT': sum(1 for p in all_['PROGRAMS'] if p['OUT'] and not p['SYSTEM']),
            'ON': on, 'CATALOG': all_['CATALOG']}
