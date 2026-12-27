#!/usr/bin/python3
"""The list of leaked passwords (Have I Been Pwned's Pwned Passwords), kept whole on this server, so a
password can be checked without a word of it leaving (v-change-sys-password-list, v-update-sys-password-list).

The public list comes in 1,048,576 slices, one for each first five characters of a password's SHA-1.
Here 256 slices make a file (000.pw to FFF.pw): how many entries each slice has, each slice's version
mark (its ETag), then the entries, sorted, 8 bytes each: with the slice that is 84 bits of the hash, so
a password that is not in the list is as good as never taken for one that is. About 17 GB.

An update asks for every slice with the mark it has here: an unchanged one is answered without data.
Files are replaced whole, so a check during an update, or after one that was cut off, reads a good list.
"""
import bisect
import concurrent.futures
import hashlib
import http.client
import json
import os
import random
import re
import shutil
import ssl
import struct
import threading
import time
import zlib

CONF = '/usr/local/hestia/conf/password-list.conf'
HOST = 'api.pwnedpasswords.com'
FILES = 4096               # of 256 slices each
AT_ONCE = 16               # connections
NEED = 25 * 10 ** 9        # free bytes before a first download
MAGIC = b'HPW1'
HEAD = struct.Struct('>4s256I256Q')
SAMPLE = 64                # slices asked first, to see whether anything changed
REST = 7 * 86400           # a whole update at most this often
LATEST = 35 * 86400        # and at least this often
LINE = re.compile(rb'[0-9A-F]{35}:[0-9]+')


class Fail(Exception):
    pass


def conf():
    try:
        with open(CONF, encoding='utf-8') as f:
            return dict(re.findall(r"^([A-Z]+)='([^'\n]*)'$", f.read(), re.M))
    except FileNotFoundError:
        return {}


def folder(c=None):
    """The list's folder; Fail when its drive is not there (or the system's own disk would fill up)."""
    c = conf() if c is None else c
    d = c.get('DIR')
    if not d:
        raise Fail('the list is not set up: v-change-sys-password-list on FOLDER')
    if c.get('MOUNT') and not os.path.ismount(c['MOUNT']):
        raise Fail('the drive %s is not there' % c['MOUNT'])
    if os.path.islink(d) or not os.path.isdir(d) or os.stat(d).st_uid != os.geteuid():
        raise Fail('%s is not a folder of root' % d)
    return d


def state(d):
    try:
        with open(os.path.join(d, 'state.json'), encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def put(path, data, mode=0o600):
    with open(path + '.new', 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def keep(d, s):
    put(os.path.join(d, 'state.json'), json.dumps(s).encode())


def name(d, n):
    return os.path.join(d, '%03X.pw' % n)


def read(d, n):
    """[(mark, entries)] of a file's 256 slices, or None when it is missing or damaged."""
    try:
        with open(name(d, n), 'rb') as f:
            b = f.read()
    except FileNotFoundError:
        return None
    if len(b) < HEAD.size:
        return None
    h = HEAD.unpack_from(b)
    counts, marks = h[1:257], h[257:]
    if h[0] != MAGIC or len(b) != HEAD.size + 8 * sum(counts):
        return None
    out, at = [], HEAD.size
    for c, m in zip(counts, marks):
        out.append((m, b[at:at + 8 * c]))
        at += 8 * c
    return out


def pack(body):
    """A slice's text as sorted 8-byte entries. Anything that is not such a list is refused."""
    lines = body.split()
    if len(lines) < 100 or not all(map(LINE.fullmatch, lines)):
        raise Fail('the answer is not a slice of the list')
    e = sorted(bytes.fromhex(x[:16].decode()) for x in lines)
    return b''.join(e)


def mark(etag):
    m = re.fullmatch(r'(?:W/)?"0x([0-9A-Fa-f]{1,16})"', etag or '')
    return int(m[1], 16) if m else 0


_here = threading.local()


def ask(slice_, known=0, tries=6):
    """(mark, entries) of a slice, or None when it is still the known one."""
    h = {'User-Agent': 'HestiaCP-password-list', 'Accept-Encoding': 'gzip'}
    if known:
        h['If-None-Match'] = 'W/"0x%X"' % known
    for t in range(tries):
        try:
            c = getattr(_here, 'c', None)
            if c is None:
                c = _here.c = connect()
            c.request('GET', '/range/%05X' % slice_, headers=h)
            r = c.getresponse()
            body = r.read()
            if r.status == 304 and known:
                return None
            if r.status == 200:
                if r.getheader('Content-Encoding') == 'gzip':
                    body = zlib.decompress(body, 31)
                return mark(r.getheader('ETag')), pack(body)
            wait = r.getheader('Retry-After') or ''
            why = 'answer %d' % r.status
        except (OSError, http.client.HTTPException, zlib.error, Fail) as e:
            wait, why = '', str(e) or type(e).__name__
            if getattr(_here, 'c', None):
                _here.c.close()
            _here.c = None
        if t < tries - 1:
            time.sleep(min(120, int(wait)) if wait.isdigit() else PAUSE * 2 ** t)
    raise Fail('slice %05X: %s' % (slice_, why))


PAUSE = 1


def connect():
    return http.client.HTTPSConnection(HOST, timeout=30, context=ssl.create_default_context())


def one_file(d, n):
    """Bring one file up to date: (slices changed, entries in it)."""
    old = read(d, n) or [(0, b'')] * 256
    new, changed = [], 0
    for i, (m, e) in enumerate(old):
        got = ask(n * 256 + i, m)
        if got:
            changed += got[1] != e
        new.append(got or (m, e))
    if new != old:
        put(name(d, n), HEAD.pack(MAGIC, *[len(e) // 8 for _, e in new], *[m for m, _ in new]) + b''.join(e for _, e in new))
    else:
        os.utime(name(d, n))
    return changed, sum(len(e) for _, e in new) // 8


def anything_new(d):
    """Whether some slices, picked at random, have changed since they were taken."""
    for s in random.sample(range(FILES * 256), min(SAMPLE, FILES * 256)):
        f = read(d, s // 256)
        if not f or not f[s % 256][0] or ask(s, f[s % 256][0]):
            return True
    return False


def update(now=False, say=lambda t: None):
    """Take what changed. A cut-off run goes on where it stopped. Returns the state."""
    d = folder()
    s = state(d)
    left = [n for n in range(FILES) if not os.path.exists(name(d, n))]
    if not s.get('RUNNING') and s.get('DONE') and not left and not now:
        age = time.time() - s['STARTED']
        if age < REST or (age < LATEST and not anything_new(d)):
            s['ASKED'] = int(time.time())
            keep(d, s)
            say('Nothing to do: the list is %d days old.' % (age // 86400))
            return s
    if shutil.disk_usage(d).free < NEED * len(left) / FILES + 10 ** 9 * (FILES == 4096):
        raise Fail('not enough room in %s' % d)
    if not s.get('RUNNING'):
        s.update(RUNNING=time.time(), CHANGED=0)
        keep(d, s)
    todo = [n for n in range(FILES) if not os.path.exists(name(d, n)) or os.stat(name(d, n)).st_mtime < s['RUNNING']]
    say('%d of %d files to go.' % (len(todo), FILES))
    last, bad = time.time(), None
    with concurrent.futures.ThreadPoolExecutor(AT_ONCE) as pool:
        jobs = {pool.submit(one_file, d, n): n for n in todo}
        for i, j in enumerate(concurrent.futures.as_completed(jobs), 1):
            try:
                s['CHANGED'] += j.result()[0]
            except concurrent.futures.CancelledError:
                continue
            except Exception as e:  # noqa: BLE001 - one is enough: the rest is taken at the next run
                bad = bad or e
                for k in jobs:
                    k.cancel()
            if time.time() - last > 60:
                last = time.time()
                keep(d, s)
                say('%d of %d files' % (FILES - len(todo) + i, FILES))
    if bad:
        keep(d, s)
        raise bad if isinstance(bad, Fail) else Fail(str(bad) or type(bad).__name__)
    entries = 0
    for n in range(FILES):
        f = read(d, n)
        if f is None:
            os.path.exists(name(d, n)) and os.unlink(name(d, n))
            raise Fail('file %03X was damaged: it is taken again at the next run' % n)
        entries += sum(len(e) for _, e in f) // 8
    s = {'STARTED': int(s['RUNNING']), 'DONE': int(time.time()), 'ASKED': int(time.time()), 'CHANGED': s['CHANGED'], 'ENTRIES': entries}
    keep(d, s)
    say('Done: %s passwords, %s slices were new.' % (format(entries, ','), format(s['CHANGED'], ',')))
    return s


def leaked(password, d=None):
    """True when the password is in the list, False when it is not. Fail when that can't be told."""
    return leaked_hash(hashlib.sha1(password.encode('utf-8', 'surrogateescape')).hexdigest(), d)  # the list's own kind of hash


def leaked_hash(sha1, d=None):
    h = bytes.fromhex(sha1)
    n, i, want = h[0] << 4 | h[1] >> 4, (h[1] & 15) << 4 | h[2] >> 4, bytes.fromhex(h.hex()[5:21])
    try:
        with open(name(d or folder(), n), 'rb') as f:
            head = HEAD.unpack(f.read(HEAD.size))
            if head[0] != MAGIC:
                raise Fail('a file of the list is damaged')
            f.seek(HEAD.size + 8 * sum(head[1:1 + i]))
            b = f.read(8 * head[1 + i])
    except (OSError, struct.error) as e:
        raise Fail('the list could not be read: %s' % e) from None
    if len(b) != 8 * head[1 + i]:
        raise Fail('a file of the list is damaged')
    r = range(len(b) // 8)
    at = bisect.bisect_left(r, want, key=lambda k: b[8 * k:8 * k + 8])
    return b[8 * at:8 * at + 8] == want
