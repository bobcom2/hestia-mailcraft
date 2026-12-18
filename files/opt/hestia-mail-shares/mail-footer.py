#!/usr/bin/env python3
"""Exim's transport filter for organization footers (signature and disclaimer).

    mail-footer.py SENDER  < message  > message with the footer

Exim runs it only for a sender with a footer (exim-mailrules.py). Whatever happens, the message
comes out: with the footer, or as it came in.
"""
import os
import sys


def main():
    raw = sys.stdin.buffer.read()
    out = raw
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lib'))
        import hcp_mailrules
        out = hcp_mailrules.add_footer(raw, sys.argv[1] if len(sys.argv) > 1 else '')
    except Exception:  # noqa: BLE001 (mail is never lost to a footer)
        out = raw
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()


main()
