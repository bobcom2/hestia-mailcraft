#!/usr/bin/env python3
"""Exim's transport filter for organization footers (signature and disclaimer).

    mail-footer.py SENDER.txt  < message  > message with the footer
    mail-footer.py none        < message  > the message as it is

Exim runs it for every message to another server (exim-mailrules.py), with the name of the
sender's footer file, or "none" when the sender has no footer: then the message comes back as it
came in, without loading anything else. Whatever happens, the message comes out: with the footer,
or as it came in.
"""
import os
import sys


def main():
    raw = sys.stdin.buffer.read()
    out = raw
    name = sys.argv[1] if len(sys.argv) > 1 else ''
    if not name.endswith('.txt') or '/' in name:
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        return
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lib'))
        import hcp_mailrules
        out = hcp_mailrules.add_footer(raw, name[:-4])
    except Exception:  # noqa: BLE001 (mail is never lost to a footer)
        out = raw
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()


main()
