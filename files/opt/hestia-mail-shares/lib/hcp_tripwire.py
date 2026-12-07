#!/usr/bin/python3
"""The tripwire ports of the HestiaCP kit (hestia-tripwire.service, v-change-sys-tripwire).

The firewall sends connections for ports this server offers to nobody (Telnet, remote desktop,
databases, ...) here. Nothing is served: who connects is written down, with the port that was
asked for and the first thing that was sent, and the connection is closed. The 5-minute run of
the security history takes the notes and bans the addresses. A connection is only noted once it
is really open, so a forged sender address gets nobody banned.

usage: hcp_tripwire.py PORT STATE_DIR
"""
import asyncio
import json
import os
import socket
import struct
import sys
import time

MAX_CONNECTIONS = 300     # at once; more are closed at the door
MAX_PER_ADDRESS = 6       # at once from one address
WAIT = 6                  # seconds to wait for what the other side sends
MAX_LOG = 20 * 1024 * 1024  # hits.log is not written past this (the collector empties it)
SO_ORIGINAL_DST = 80
TELNET = (23, 2323)

port, state = int(sys.argv[1]), sys.argv[2]
log_path = os.path.join(state, 'hits.log')
open_now = {}


def clean(data, limit):
    text = data.decode('latin-1', 'replace') if isinstance(data, (bytes, bytearray)) else str(data)
    return ''.join(c if c.isprintable() and ord(c) < 127 else '.' for c in text)[:limit].strip('. ')


def note(ip, asked, data):
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) > MAX_LOG:
            return
        fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'ts': int(time.time()), 'ip': ip, 'port': asked, 'data': data}) + '\n')
    except OSError:
        pass


def asked_port(sock):
    """The port the connection was made to, before the firewall sent it here."""
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        return struct.unpack('!2xH12x', raw)[0]
    except (OSError, struct.error):
        return sock.getsockname()[1]


async def read(reader, limit=200):
    try:
        return await asyncio.wait_for(reader.read(limit), WAIT)
    except (asyncio.TimeoutError, OSError):
        return b''


async def serve(reader, writer):
    sock = writer.get_extra_info('socket')
    ip = (writer.get_extra_info('peername') or ('?',))[0]
    count = open_now.get(ip, 0)
    try:
        if sum(open_now.values()) >= MAX_CONNECTIONS or count >= MAX_PER_ADDRESS:
            return
        open_now[ip] = count + 1
        asked = asked_port(sock)
        if asked in TELNET:  # a login prompt: what is typed is the list the attacker works from
            writer.write(b'\r\nlogin: ')
            await writer.drain()
            user = await read(reader, 80)
            writer.write(b'Password: ')
            await writer.drain()
            password = await read(reader, 80)
            data = '%s / %s' % (clean(user.lstrip(b'\xff\xfb\xfc\xfd\xfe\x01\x03\x18\x1f'), 64), clean(password, 64))
            data = '' if data == ' / ' else data
        else:
            data = clean(await read(reader), 160)
        note(ip, asked, data)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        if open_now.get(ip, 0) > count:
            open_now[ip] -= 1
            if not open_now[ip]:
                del open_now[ip]
        try:
            writer.close()
        except OSError:
            pass


async def main():
    server = await asyncio.start_server(serve, '0.0.0.0', port, reuse_address=True, backlog=128)
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
