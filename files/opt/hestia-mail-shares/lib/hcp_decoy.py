#!/usr/bin/python3
"""A decoy SSH door (HestiaCP kit, v-change-sys-ssh-decoy). It looks like the server's SSH, lets
nobody in, ever, and writes down what is tried on it: the address, the username, the password and
the client's software. No real user connects here, so everything written is an attacker's.

Run by hestia-ssh-decoy.service as an unprivileged, throw-away user with nothing but its own state
folder (host key, attempts.log). v-update-security-history takes the attempts into the security
history and bans the addresses. Usage: hcp_decoy.py PORT STATE_DIR [BANNER]
"""
import json
import os
import socket
import sys
import threading
import time

import paramiko

MAX_CONNECTIONS = 60      # at once; more are closed at the door
MAX_PER_ADDRESS = 4       # at once from one address
MAX_TRIES = 8             # passwords per connection, then it is closed
TIMEOUT = 40              # seconds a connection may take
MAX_LOG = 50 * 1024 * 1024  # attempts.log is not written past this (the collector empties it)

port, state = int(sys.argv[1]), sys.argv[2]
banner = sys.argv[3] if len(sys.argv) > 3 else 'SSH-2.0-OpenSSH_8.9p1'
log_path = os.path.join(state, 'attempts.log')
log_lock = threading.Lock()
open_now = {}
open_lock = threading.Lock()


def clean(text, limit):
    text = text if isinstance(text, str) else str(text)
    return ''.join(c if c.isprintable() else '?' for c in text)[:limit]


def note(ip, user, password, client):
    line = json.dumps({'ts': int(time.time()), 'ip': ip, 'user': clean(user, 64), 'password': clean(password, 128),
                       'client': clean(client, 120)})
    with log_lock:
        try:
            if os.path.exists(log_path) and os.path.getsize(log_path) > MAX_LOG:
                return
            fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            with os.fdopen(fd, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        except OSError:
            pass


class Door(paramiko.ServerInterface):
    def __init__(self, ip, transport):
        self.ip, self.transport, self.tries = ip, transport, 0

    def get_allowed_auths(self, username):
        return 'password'

    def check_auth_none(self, username):
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.tries += 1
        note(self.ip, username, password, self.transport.remote_version or '')
        time.sleep(1.5)  # as slow as a real refusal
        if self.tries >= MAX_TRIES:
            threading.Timer(0.5, self.transport.close).start()
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def serve(client, ip, key):
    transport = None
    try:
        client.settimeout(TIMEOUT)
        transport = paramiko.Transport(client)
        transport.local_version = banner
        transport.add_server_key(key)
        end = time.time() + TIMEOUT
        # with an event it returns at once; without one it waits for the handshake with no limit, and
        # visitors that go quiet in the middle of it would hold their places here for good
        transport.start_server(event=threading.Event(), server=Door(ip, transport))
        while transport.is_active() and time.time() < end:
            time.sleep(0.5)
    except Exception:  # noqa: BLE001 - scanners hang up mid-way all the time
        pass
    finally:
        try:
            if transport:
                transport.close()
            client.close()
        except Exception:  # noqa: BLE001
            pass
        with open_lock:
            open_now[ip] = open_now.get(ip, 1) - 1
            if open_now[ip] <= 0:
                open_now.pop(ip, None)


def host_key():
    path = os.path.join(state, 'host_rsa_key')
    if not os.path.exists(path):
        key = paramiko.RSAKey.generate(3072)
        key.write_private_key_file(path)
        os.chmod(path, 0o600)
    return paramiko.RSAKey(filename=path)


def main():
    paramiko.util.get_logger('paramiko').setLevel(100)  # its own complaints about scanners: not wanted
    key = host_key()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', port))
    sock.listen(64)
    while True:
        try:
            client, addr = sock.accept()
        except OSError:
            time.sleep(0.2)
            continue
        ip = addr[0]
        with open_lock:
            if sum(open_now.values()) >= MAX_CONNECTIONS or open_now.get(ip, 0) >= MAX_PER_ADDRESS:
                client.close()
                continue
            open_now[ip] = open_now.get(ip, 0) + 1
        threading.Thread(target=serve, args=(client, ip, key), daemon=True).start()


if __name__ == '__main__':
    main()
