"""Which Windows programs have a newer version out: Microsoft's public package catalog (the one
winget uses) matched with the lists of hcp_inventory.

The whole catalog is fetched, about once a day, and looked through here: nothing about what is
installed on any computer leaves this server. It is one signed package (source2.msix, a zip) with a
SQLite file in it: every package's newest version, and what its installers call themselves in
Windows' list of programs (the entry's own name, the Store family, the program's and maker's names).

A program is matched by, in this order:
  code   its entry in Windows' list of programs, or its Store family
  name   its name and its maker, both written the plain way the catalog writes them
More than one package left, and it is not matched: better no answer than a wrong one.
"""
import json
import os
import re
import sqlite3
import sys
import time
import unicodedata
import urllib.error
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcp_mdm as mdm  # noqa: E402

DIR = os.path.join(mdm.STATE, 'catalog')
INDEX = os.path.join(DIR, 'index.db')
STATE_FILE = os.path.join(DIR, 'state.json')
SOURCE = 'https://cdn.winget.microsoft.com/cache/source2.msix'
INSIDE = 'Public/index.db'
EVERY_HOURS = 20
RETRY_HOURS = 2
MAX_PACKAGE = 80 * 1024 * 1024
MAX_INDEX = 400 * 1024 * 1024


# ------------------------------------------------------------------ the catalog itself

def _load():
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            s = json.load(f)
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(s):
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with open(STATE_FILE + '.new', 'w', encoding='utf-8') as f:
        json.dump(s, f)
    os.replace(STATE_FILE + '.new', STATE_FILE)


def _good(path):
    """How many packages a catalog holds; 0 when it is not one this can read."""
    try:
        db = sqlite3.connect('file:%s?mode=ro' % path.replace('\\', '/'), uri=True)
        try:
            if dict(db.execute('SELECT name, value FROM metadata')).get('majorVersion') != '2':
                return 0
            db.execute('SELECT id, name, latest_version, arp_max_version FROM packages LIMIT 1').fetchone()
            for table, col in (('productcodes2', 'productcode'), ('pfns2', 'pfn'), ('norm_names2', 'norm_name'), ('norm_publishers2', 'norm_publisher')):
                db.execute('SELECT %s, package FROM %s LIMIT 1' % (col, table)).fetchone()
            return db.execute('SELECT COUNT(*) FROM packages').fetchone()[0]
        finally:
            db.close()
    except sqlite3.Error:
        return 0


def refresh(force=False):
    """The catalog fetched when it is due. The one that is here stays until a good new one is."""
    s, now = _load(), int(time.time())
    if not force and now - s.get('TRIED', 0) < (EVERY_HOURS if s.get('ERROR', '') == '' else RETRY_HOURS) * 3600:
        return s
    s['TRIED'] = now
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    package, fresh = os.path.join(DIR, 'source.new'), INDEX + '.new'
    try:
        ask = urllib.request.Request(SOURCE, headers={'User-Agent': 'package-catalog-reader'})
        if s.get('ETAG') and os.path.exists(INDEX):
            ask.add_header('If-None-Match', s['ETAG'])
        try:
            with urllib.request.urlopen(ask, timeout=60) as r, open(package, 'wb') as f:
                size, tag = 0, r.headers.get('ETag', '')
                while True:
                    part = r.read(1024 * 256)
                    if not part:
                        break
                    size += len(part)
                    if size > MAX_PACKAGE:
                        raise ValueError('the catalog is larger than expected')
                    f.write(part)
        except urllib.error.HTTPError as e:
            if e.code != 304:
                raise
            s.update(AT=now, ERROR='')
            _save(s)
            return s
        with zipfile.ZipFile(package) as z:
            if z.getinfo(INSIDE).file_size > MAX_INDEX:
                raise ValueError('the catalog is larger than expected')
            with z.open(INSIDE) as a, open(fresh, 'wb') as b:
                while True:
                    part = a.read(1024 * 1024)
                    if not part:
                        break
                    b.write(part)
        n = _good(fresh)
        if n < 1000:
            raise ValueError('the catalog has a form this does not know')
        os.chmod(fresh, 0o600)
        os.replace(fresh, INDEX)
        s.update(AT=now, ERROR='', PACKAGES=n, ETAG=tag[:200])
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        s['ERROR'] = str(e)[:200] or type(e).__name__
    finally:
        for p in (package, fresh):
            try:
                os.unlink(p)
            except OSError:
                pass
    _save(s)
    return s


def state():
    s = _load()
    return {'AT': s.get('AT', 0) if os.path.exists(INDEX) else 0, 'PACKAGES': s.get('PACKAGES', 0), 'ERROR': s.get('ERROR', '')}


# ------------------------------------------------------------------ names the plain way

ARCH = r'(?:x64|x86|x86-64|x86_64|amd64|arm64|64-?bit|32-?bit|64 bit|32 bit)'
LEGAL = ('incorporated', 'inc', 'llc', 'ltd', 'limited', 'corporation', 'corp', 'company', 'co', 'gmbh', 'ag', 'sa', 'sas', 'sarl', 'srl', 'spa', 'bv',
         'nv', 'ab', 'as', 'aps', 'oy', 'kg', 'ohg', 'ug', 'ev', 'pty', 'plc', 'lp', 'llp', 'pte', 'pvt', 'sl', 'sro', 'spzoo', 'kk', 'holdings', 'holding')


def _plain(text):
    return ''.join(c for c in unicodedata.normalize('NFKC', str(text or '')).lower() if c.isalnum())


def plain_name(name):
    """'7-Zip 19.00 (x64)' is '7zip': without version, processor, language and signs."""
    n = unicodedata.normalize('NFKC', str(name or ''))
    n = re.sub(r'\((?:tm|r|c)\)', ' ', n, flags=re.I)
    n = re.sub(r'[(\[]\s*(?:%s|[a-z]{2,3}-[a-z]{2,4}|user|machine|%s[ ,]+[a-z]{2}(?:-[a-z]{2})?)\s*[)\]]' % (ARCH, ARCH), ' ', n, flags=re.I)
    n = re.sub(r'(?<![a-z0-9])%s(?![a-z0-9])' % ARCH, ' ', n, flags=re.I)
    n = re.sub(r'(?<![a-z0-9.])(?:version|ver\.?|v)?\s*\d+(?:[._]\d+)+[a-z0-9.\-+]*', ' ', n, flags=re.I)
    n = re.sub(r'(?<![a-z0-9])v\d+(?![a-z0-9.])', ' ', n, flags=re.I)
    return _plain(n)


def plain_publisher(name):
    """'Black Tree Gaming Ltd.' is 'blacktreegaming'."""
    n = unicodedata.normalize('NFKC', str(name or ''))
    n = re.sub(r'\([^)]*\)', ' ', n)
    words = [_plain(w) for w in re.split(r'[\s,]+', n.replace('S.A.', 'SA').replace('B.V.', 'BV').replace('s.r.o.', 'sro'))]
    words = [w for w in words if w]
    while len(words) > 1 and words[-1] in LEGAL:
        words.pop()
    return ''.join(words)


# ------------------------------------------------------------------ a version against another

def parts(v):
    """A version as numbers: '7.2.5 (51704)' and '7.2.5.51704' are the same; None when it has none."""
    found = re.findall(r'\d{1,15}', str(v or ''))
    return tuple(int(x) for x in found[:6]) or None


def older(have, newest):
    """Whether HAVE is older than NEWEST; None when that can't be told."""
    a, b = parts(have), parts(newest)
    if not a or not b:
        return None
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


# ------------------------------------------------------------------ the match

class Catalog:
    """The catalog opened for looking things up; close() when done."""

    def __init__(self, path=None):
        self.db = sqlite3.connect('file:%s?mode=ro' % (path or INDEX).replace('\\', '/'), uri=True)

    def close(self):
        self.db.close()

    def _ids(self, table, col, value):
        return {r[0] for r in self.db.execute('SELECT package FROM %s WHERE %s = ?' % (table, col), (value,))} if value else set()

    def _package(self, row):
        r = self.db.execute('SELECT id, name, latest_version, arp_max_version FROM packages WHERE rowid = ?', (row,)).fetchone()
        return {'ID': r[0], 'NAME': r[1], 'NEWEST': r[2], 'SHOWN': r[3] or ''} if r else None

    def find(self, kind, ref, name, publisher):
        """The one package this program is, with HOW it was matched, or None."""
        ref = str(ref or '').strip().lower()
        if kind == 'store':
            got = self._ids('pfns2', 'pfn', ref)
            return dict(self._package(got.pop()), HOW='code') if len(got) == 1 else None
        if kind != 'program':
            return None
        plain, maker = plain_name(name), plain_publisher(publisher)
        named = self._ids('norm_names2', 'norm_name', plain)
        made = self._ids('norm_publishers2', 'norm_publisher', maker)
        coded = self._ids('productcodes2', 'productcode', ref)
        for got, how in ((coded, 'code'), (coded & named, 'code'), (coded & named & made, 'code'), (named & made, 'name')):
            if len(got) == 1:
                return dict(self._package(got.pop()), HOW=how)
        return None

    def look(self, kind, ref, name, version, publisher):
        """{ID, NEWEST, HOW, OLDER: yes, no or '' when it can't be told}, or None when it is not known.
        NEWEST is written the way Windows shows it on the PC, where the catalog says how that is."""
        p = self.find(kind, ref, name, publisher)
        if not p:
            return None
        newest = p['SHOWN'] or p['NEWEST']
        o = older(version, newest)
        return {'ID': p['ID'], 'NEWEST': newest, 'HOW': p['HOW'], 'OLDER': '' if o is None else 'yes' if o else 'no'}
