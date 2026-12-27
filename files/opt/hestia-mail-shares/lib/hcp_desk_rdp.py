"""Remote desktop to a Windows PC: the first words of a session (used by the relay, hcp_mdm_remote).

The browser runs a complete Remote Desktop client (IronRDP). A browser can't open the encrypted
connection such a client begins with, so the relay does that one step for it, the way the client's
makers laid down (RDCleanPath): the browser sends its opening request, the relay passes it on, does
the TLS handshake with the PC and answers with what the PC said and the PC's certificate. From then on
the relay carries bytes. The user name and password are checked between the browser and the PC itself
(CredSSP), bound to that certificate: the relay carries that exchange, and never sees the password."""
import asyncio
import ssl

VERSION = 3390
GENERAL, NEGOTIATION, UNREACHABLE, TLS_FAILED = 1, 2, 103, 105
MAX_X224 = 2048


# ------------------------------------------------------------------ DER, as far as needed

def _tlv(tag, body):
    n = len(body)
    size = bytes([n]) if n < 128 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, 'big'))
    return bytes([tag]) + size + body


def _int(v):
    return _tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, 'big'))


def _walk(data):
    """The pieces of DATA: [(tag, body)]. ValueError when it isn't well made."""
    out, i = [], 0
    while i < len(data):
        if i + 2 > len(data):
            raise ValueError('cut short')
        tag, n, i = data[i], data[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7f
            if not 1 <= k <= 4 or i + k > len(data):
                raise ValueError('bad length')
            n, i = int.from_bytes(data[i:i + k], 'big'), i + k
        if i + n > len(data):
            raise ValueError('cut short')
        out.append((tag, data[i:i + n]))
        i += n
    return out


def request(data):
    """The browser's opening message: (its key, the client's connection request)."""
    top = _walk(data)
    if len(top) != 1 or top[0][0] != 0x30:
        raise ValueError('not a request')
    got = {}
    for tag, body in _walk(top[0][1]):
        inner = _walk(body)
        if len(inner) != 1:
            raise ValueError('not a request')
        got[tag] = inner[0]
    if got.get(0xA0, (0, b''))[0] != 0x02 or int.from_bytes(got[0xA0][1], 'big') != VERSION:
        raise ValueError('another version')
    key, x224 = got.get(0xA3), got.get(0xA6)
    # (a text sent ahead of the request, 0xA5, is for virtual machines behind one address: not here)
    if not key or key[0] != 0x0C or not x224 or x224[0] != 0x04 or 0xA5 in got:
        raise ValueError('not a request')
    if not 7 <= len(x224[1]) <= MAX_X224 or x224[1][0] != 3 or int.from_bytes(x224[1][2:4], 'big') != len(x224[1]):
        raise ValueError('not a connection request')
    return key[1].decode('utf-8', 'replace'), x224[1]


def answer(x224, chain, address):
    return _tlv(0x30, _tlv(0xA0, _int(VERSION)) + _tlv(0xA6, _tlv(0x04, x224))
                + _tlv(0xA7, _tlv(0x30, b''.join(_tlv(0x04, c) for c in chain))) + _tlv(0xA9, _tlv(0x0C, address.encode())))


def refusal(code, x224=b''):
    return _tlv(0x30, _tlv(0xA0, _int(VERSION)) + _tlv(0xA1, _tlv(0x30, _tlv(0xA0, _int(code)))) + (_tlv(0xA6, _tlv(0x04, x224)) if x224 else b''))


# ------------------------------------------------------------------ the PC's side

class Refused(Exception):
    """The PC (or the way to it) ends it here: CODE and, when it answered, what it said."""
    def __init__(self, code, x224=b''):
        super().__init__(code)
        self.code, self.x224 = code, x224


class Tls:
    """TLS with the PC over PIPE, which has read() -> bytes and write(bytes)."""

    def __init__(self, pipe, rest=b''):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Not checked here, and it could not be: every PC makes its own certificate. It goes to the
        # browser, and the sign-in there (CredSSP) only succeeds with the PC that holds its key.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.pipe, self.come, self.go = pipe, ssl.MemoryBIO(), ssl.MemoryBIO()
        if rest:
            self.come.write(rest)
        self.tls = ctx.wrap_bio(self.come, self.go)

    async def _flush(self):
        # (nothing waits between taking the bytes and handing them over: their order holds)
        data = self.go.read()
        if data:
            await self.pipe.write(data)

    async def handshake(self):
        while True:
            try:
                self.tls.do_handshake()
                await self._flush()
                return
            except ssl.SSLWantReadError:
                await self._flush()
                self.come.write(await self.pipe.read())

    def chain(self):
        try:
            whole = self.tls.get_unverified_chain()      # Python 3.13 and later
        except AttributeError:
            whole = None
        return [bytes(c) for c in whole or [self.tls.getpeercert(True)]]

    async def read(self):
        while True:
            try:
                data = self.tls.read(65536)
                # what else is there already goes along, up to a fair size
                while data and self.tls.pending() and len(data) < 262144:
                    data += self.tls.read(65536)
                return data
            except ssl.SSLWantReadError:
                await self._flush()
                self.come.write(await self.pipe.read())

    async def write(self, data):
        self.tls.write(data)
        await self._flush()


async def begin(pipe, x224, seconds=20):
    """Opens a session with the PC at the other end of PIPE: (its answer, a Tls)."""
    async def go():
        await pipe.write(x224)
        got = b''
        while len(got) < 4 or len(got) < int.from_bytes(got[2:4], 'big'):
            got += await pipe.read()
            if got[0] != 3 or len(got) > 65536 or (len(got) >= 4 and not 7 <= int.from_bytes(got[2:4], 'big') <= MAX_X224):
                raise Refused(NEGOTIATION)
        n = int.from_bytes(got[2:4], 'big')
        said, rest = got[:n], got[n:]
        # a connection confirm (0xD0) that chose TLS, with or without a sign-in before the desktop
        if n < 19 or said[5] & 0xF0 != 0xD0 or said[11] != 2 or not int.from_bytes(said[15:19], 'little') & 0x0B:
            raise Refused(NEGOTIATION, said)
        tls = Tls(pipe, rest)
        try:
            await tls.handshake()
        except ssl.SSLError:
            raise Refused(TLS_FAILED)
        return said, tls
    try:
        return await asyncio.wait_for(go(), seconds)
    except asyncio.TimeoutError:
        raise Refused(UNREACHABLE)
