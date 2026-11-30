"""Pictures on the web, fetched for MailCraft in the browser.

The address is a message's own choice, so where it leads is checked before going there, at every
step: only http and https, on their usual ports, to an address of the public internet (never this
server, its network or a reserved range: the name is looked up here, checked, and the connection
made to the address that was checked). Redirects are followed by hand, each checked the same way.
What comes back must say it is an image and is taken up to a size, within a time; no cookies are
sent or kept, and nothing of who asked goes with the request."""
import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver

MAX_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 5
MAX_URL = 4096
PATIENCE = 20
HEADERS = {
    'User-Agent': 'Mozilla/5.0 (compatible; MailCraft)',
    'Accept': 'image/png, image/jpeg, image/gif, image/webp, image/*;q=0.5',
    'Accept-Encoding': 'identity',
}


class Refused(Exception):
    pass


def public(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


class PublicOnly(AbstractResolver):
    """Names resolved here, and only to addresses of the public internet."""

    async def resolve(self, host, port=0, family=socket.AF_INET):
        loop = asyncio.get_running_loop()
        try:
            found = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM, family=socket.AF_UNSPEC)
        except OSError:
            raise OSError('no such host')
        hosts = [{'hostname': host, 'host': info[4][0], 'port': port, 'family': info[0], 'proto': 0, 'flags': socket.AI_NUMERICHOST}
                 for info in found if public(info[4][0])]
        if not hosts:
            raise OSError('not an address of the public internet')
        return hosts[:4]

    async def close(self):
        pass


def checked(url):
    if len(url) > MAX_URL:
        raise Refused('the address is too long')
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
        raise Refused('not an address of a picture on the web')
    try:
        port = parts.port
    except ValueError:
        raise Refused('not an address of a picture on the web')
    if port not in (None, 80, 443):
        raise Refused('pictures are fetched on the usual ports only')
    host = parts.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if '.' not in host or host.endswith(('.local', '.localhost', '.internal', '.lan', '.home.arpa')):
            raise Refused('not an address of the public internet')
    else:
        # (An address written as numbers skips the look-up: checked here)
        if not public(host):
            raise Refused('not an address of the public internet')
    return url


async def fetch(url):
    """The bytes of the picture at `url` and what kind of image it says it is."""
    connector = aiohttp.TCPConnector(resolver=PublicOnly(), use_dns_cache=False, limit=4, force_close=True)
    timeout = aiohttp.ClientTimeout(total=PATIENCE, connect=8, sock_read=10)
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, cookie_jar=aiohttp.DummyCookieJar(),
                                         headers=HEADERS, trust_env=False, auto_decompress=False) as session:
            for _ in range(MAX_REDIRECTS + 1):
                checked(url)
                async with session.get(url, allow_redirects=False, max_line_size=8190, max_field_size=8190) as res:
                    if res.status in (301, 302, 303, 307, 308):
                        to = res.headers.get('Location')
                        if not to:
                            raise Refused('the picture could not be found')
                        url = urljoin(url, to)
                        continue
                    if res.status != 200:
                        raise Refused(f'its server answered {res.status}')
                    kind = res.headers.get('Content-Type', '').split(';')[0].strip().lower()
                    if not kind.startswith('image/') or kind == 'image/svg+xml':
                        raise Refused('what is there is not a picture')
                    if res.content_length is not None and res.content_length > MAX_BYTES:
                        raise Refused('the picture is too large')
                    body = bytearray()
                    async for chunk in res.content.iter_chunked(65536):
                        body += chunk
                        if len(body) > MAX_BYTES:
                            raise Refused('the picture is too large')
                    if not body:
                        raise Refused('the picture is empty')
                    return bytes(body), kind
            raise Refused('the picture is passed on too many times')
    except Refused:
        raise
    except asyncio.TimeoutError:
        raise Refused('its server took too long')
    except (aiohttp.ClientError, OSError, ValueError) as e:
        text = str(e)
        raise Refused(text if 'public internet' in text else 'its server could not be reached')
