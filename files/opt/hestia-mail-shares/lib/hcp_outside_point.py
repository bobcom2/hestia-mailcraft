"""The outside view, the half that runs on the scan point (a small rented server): hcp_outside sends
this file over SSH and gives it a job; it looks at the names and the one address in it and prints
what it saw as JSON. It needs only Python 3.8 or later, keeps nothing and knows nothing about the
server that asks. Only ordinary connections: no password is tried and no weakness is used."""
import asyncio
import base64
import concurrent.futures
import http.client
import json
import os
import re
import socket
import ssl
import struct
import sys
import time

RESOLVERS = ('1.1.1.1', '8.8.8.8', '9.9.9.9')
AT_ONCE = 400
WAIT = 1.5
AGENT = 'Mozilla/5.0 (compatible; hestia-outside-view)'
TYPES = {'A': 1, 'NS': 2, 'CNAME': 5, 'AAAA': 28}


# --- DNS, asked of public resolvers -----------------------------------------------------------

def _name(data, at):
    out, end, hops = [], None, 0
    while True:
        n = data[at]
        if n >= 192:
            end = end or at + 2
            at = (n & 63) << 8 | data[at + 1]
            hops += 1
            if hops > 30:
                raise ValueError('loop')
            continue
        if not n:
            return '.'.join(out).lower(), end or at + 1
        out.append(data[at + 1:at + 1 + n].decode('ascii', 'replace'))
        at += 1 + n


def dns(name, kind, servers=None):
    """{'code': 0 | 3 (no such name) | .. | None (no answer), 'got': [(type, value)]}"""
    ident = os.urandom(2)
    try:
        q = b''.join(bytes([len(x)]) + x.encode('ascii') for x in name.split('.')) + b'\0'
    except (UnicodeError, ValueError):
        return {'code': None, 'got': []}
    ask = ident + b'\1\0\0\1\0\0\0\0\0\0' + q + struct.pack('>HH', TYPES[kind], 1)
    for server in (servers or RESOLVERS):
        host, port = server if isinstance(server, tuple) else (server, 53)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(3)
            s.connect((host, port))
            s.send(ask)
            data = s.recv(4096)
            if data[:2] != ident:
                continue
            code, count = data[3] & 15, struct.unpack('>H', data[6:8])[0]
            if code not in (0, 3):
                continue
            at, got = 12 + len(q) + 4, []
            for _ in range(count):
                _n, at = _name(data, at)
                t, _c, _ttl, size = struct.unpack('>HHIH', data[at:at + 10])
                at += 10
                if t == 1 and size == 4:
                    got.append(('A', socket.inet_ntoa(data[at:at + 4])))
                elif t == 28 and size == 16:
                    got.append(('AAAA', socket.inet_ntop(socket.AF_INET6, data[at:at + 16])))
                elif t == 5:
                    got.append(('CNAME', _name(data, at)[0]))
                at += size
            return {'code': code, 'got': got}
        except (OSError, IndexError, struct.error, ValueError):
            continue
        finally:
            s.close()
    return {'code': None, 'got': []}


def resolve(name):
    a, six = dns(name, 'A'), dns(name, 'AAAA')
    got = a['got'] + six['got']
    return {'code': a['code'], 'a': sorted({v for t, v in got if t == 'A'}), 'aaaa': sorted({v for t, v in got if t == 'AAAA'}),
            'cname': next((v for t, v in got if t == 'CNAME'), ''), 'chain': [v for t, v in a['got'] if t == 'CNAME'][-1:]}


# --- ports ------------------------------------------------------------------------------------

async def _open(ip, port, gate, wait):
    async with gate:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), wait)
        except (OSError, asyncio.TimeoutError):
            return None
        said = b''
        try:
            said = await asyncio.wait_for(r.read(200), 2)
        except (OSError, asyncio.TimeoutError):
            pass
        w.close()
        return port, said


async def _ports(ip, ports):
    gate = asyncio.Semaphore(AT_ONCE)
    found = [x for x in await asyncio.gather(*[_open(ip, p, gate, WAIT) for p in ports]) if x]
    # a lost packet looks like a closed port: the likely ones are asked a second time, with patience
    have = {p for p, _ in found}
    again = [p for p in ports if p not in have and p < 1024 or p in (8080, 8443, 3306, 5432, 6379, 27017)]
    again = [p for p in again if p not in have]
    found += [x for x in await asyncio.gather(*[_open(ip, p, gate, WAIT * 2) for p in again]) if x]
    return sorted(found)


def clean(b, most=160):
    return re.sub(r'[^\x20-\x7e]+', ' ', b.decode('latin-1')).strip()[:most]


def ports(ip, want):
    out = []
    for port, said in asyncio.run(_ports(ip, want)):
        x = {'port': port, 'said': clean(said), 'tls': False}
        if not said:
            try:
                c = ssl.create_default_context()
                c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
                with socket.create_connection((ip, port), 5) as s, c.wrap_socket(s) as t:
                    x['tls'] = bool(t.version())
            except (OSError, ValueError):
                pass
        out.append(x)
    return out


# --- a website --------------------------------------------------------------------------------

def _web(name, ip, port, tls):
    s = socket.create_connection((ip, port), 8)
    try:
        if tls:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s, server_hostname=name)
        h = http.client.HTTPConnection(name, port, timeout=8)
        h.sock = s
        h.request('GET', '/', headers={'Host': name, 'User-Agent': AGENT, 'Connection': 'close'})
        r = h.getresponse()
        body = r.read(60000)
        m = re.search(rb'<title[^>]*>(.*?)</title', body, re.I | re.S)
        return {'status': r.status, 'to': (r.getheader('Location') or '')[:300], 'hsts': bool(r.getheader('Strict-Transport-Security')),
                'server': clean((r.getheader('Server') or '').encode('latin-1', 'replace'), 60),
                'title': re.sub(r'\s+', ' ', m[1].decode('utf-8', 'replace')).strip()[:120] if m else '',
                'gone': next((w for w in GONE if w.encode() in body), '')}
    finally:
        s.close()


# what the big hosts say where nobody has claimed the name that points at them
GONE = ("There isn't a GitHub Pages site here", 'NoSuchBucket', 'No such app', 'The specified bucket does not exist',
        'Fastly error: unknown domain', 'Sorry, this shop is currently unavailable', "The thing you were looking for is no longer here",
        'DEPLOYMENT_NOT_FOUND', 'Domain isn&#39;t configured', 'project not found')


def _cert(name, ip):
    """Whether a browser would trust it ('' = yes, else why not), and the certificate itself."""
    out = {'trust': None, 'der': ''}
    try:
        with socket.create_connection((ip, 443), 8) as s, ssl.create_default_context().wrap_socket(s, server_hostname=name) as t:
            out.update(trust='', der=base64.b64encode(t.getpeercert(True)).decode(), tls=t.version())
            return out
    except ssl.SSLCertVerificationError as e:
        out['trust'] = (e.verify_message or 'not trusted')[:200]
    except (OSError, ValueError) as e:
        out['error'] = type(e).__name__
        return out
    try:
        c = ssl.create_default_context()
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((ip, 443), 8) as s, c.wrap_socket(s, server_hostname=name) as t:
            out.update(der=base64.b64encode(t.getpeercert(True)).decode(), tls=t.version())
    except (OSError, ValueError):
        pass
    return out


def _old_tls(name, ip):
    """Whether TLS 1.0 or 1.1 is still taken; None when this machine can't ask that any more."""
    try:
        import warnings
        warnings.simplefilter('ignore')
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        c.set_ciphers('ALL:@SECLEVEL=0')
        c.minimum_version, c.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
    except (ValueError, ssl.SSLError, AttributeError):
        return None
    try:
        with socket.create_connection((ip, 443), 8) as s, c.wrap_socket(s, server_hostname=name) as t:
            return t.version() in ('TLSv1', 'TLSv1.1')
    except ssl.SSLError as e:
        return None if 'NO_PROTOCOLS' in str(e) or 'no protocols' in str(e) else False
    except (OSError, ValueError):
        return False


def look(name, job):
    out = resolve(name)
    out['name'] = name
    if out['cname'] and not out['a'] and not out['aaaa']:
        end = (out['chain'] or [out['cname']])[0]
        out['dead'] = dns(end, 'A')['code'] == 3 and end
    if not out['a']:
        return out
    ip = out['a'][0]
    out['cert'] = _cert(name, ip)
    for key, port, tls in (('http', 80, False), ('https', 443, True)):
        try:
            out[key] = _web(name, ip, port, tls)
        except (OSError, http.client.HTTPException, ValueError):
            out[key] = None
    if out['https'] and ip == job.get('ip'):
        out['old'] = _old_tls(name, ip)
    if job.get('ip') and ip != job['ip'] and name in job.get('ours', ()):
        try:    # the site is behind something (Cloudflare): does the server also answer for it by itself?
            out['direct'] = _web(name, job['ip'], 443, True)
        except (OSError, http.client.HTTPException, ValueError):
            out['direct'] = None
    return out


def main(job):
    began = time.time()
    out = {'at': int(began), 'python': sys.version.split()[0], 'names': [], 'ports': [], 'guessed': []}
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        # names worth a guess, where the domain doesn't answer to every name
        wild = dict(zip(job.get('domains', []), pool.map(lambda d: bool(resolve('x%s.%s' % (os.urandom(6).hex(), d))['a']), job.get('domains', []))))
        known = set(job.get('names', []))
        tries = [w + '.' + d for d in job.get('domains', []) if not wild[d] for w in job.get('words', []) if w + '.' + d not in known]
        hits = [n for n, r in zip(tries, pool.map(lambda n: dns(n, 'A'), tries)) if r['got']]
        out['guessed'] = hits
        out['wild'] = sorted(d for d in wild if wild[d])
        out['names'] = list(pool.map(lambda n: look(n, job), sorted(known) + hits))
    if job.get('ip'):
        out['ports'] = ports(job['ip'], job.get('ports') or [])
        out['asked'] = len(job.get('ports') or [])
    out['took'] = round(time.time() - began, 1)
    return out


if __name__ == '__main__':
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(4096, hard) if hard > 0 else 4096, hard))
        AT_ONCE = min(AT_ONCE, max(50, resource.getrlimit(resource.RLIMIT_NOFILE)[0] - 100))
    except (ImportError, ValueError, OSError):
        pass
    print(json.dumps(main(json.loads(sys.stdin.buffer.readline()))))
