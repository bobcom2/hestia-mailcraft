#!/usr/bin/env python3
"""A room or equipment answering its mail (directory Phase 4, E4).

    room-book.py ADDRESS  < message

Exim hands it every message to a room or equipment address (exim-mailrules.py), as the radicale
user. A meeting invitation is accepted when it fits (and put on the room's calendar) or declined
with the reason; a cancellation frees the time. The answer goes back to the organizer by mail.
Anything else is dropped. Radicale not answering: Exim tries again later (exit 75).
"""
import datetime
import email
import email.policy
import json
import os
import subprocess
import sys
import syslog

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lib'))
import hcp_calendars as hc  # noqa: E402

SETTINGS = '/etc/radicale/hcp-resources.json'
TEMPFAIL = 75


def say(text):
    syslog.syslog(syslog.LOG_INFO, text)


def calendar_part(msg):
    for part in msg.walk():
        if part.get_content_type() == 'text/calendar':
            data = part.get_payload(decode=True)
            if data:
                return data.decode(part.get_content_charset() or 'utf-8', 'replace')
    return None


def send(address, name, to, subject, text, ics):
    from email.message import EmailMessage
    m = EmailMessage()
    m['From'] = '%s <%s>' % (name, address)
    m['To'] = to
    m['Subject'] = subject
    m['Auto-Submitted'] = 'auto-replied'
    m.set_content(text)
    m.add_alternative(ics, subtype='calendar', params={'method': 'REPLY'})
    p = subprocess.run(['/usr/sbin/sendmail', '-i', '-f', address, to], input=m.as_bytes(), capture_output=True, timeout=60)
    if p.returncode != 0:
        say('%s: the answer to %s could not be sent: %s' % (address, to, p.stderr.decode('utf-8', 'replace')[:200]))


def main():
    address = (sys.argv[1] if len(sys.argv) > 1 else '').lower()
    syslog.openlog('room-book', 0, syslog.LOG_MAIL)
    raw = sys.stdin.buffer.read(4 << 20)
    try:
        with open(SETTINGS, encoding='utf-8') as f:
            res = json.load(f).get(address)
    except (OSError, ValueError):
        res = None
    if not res:
        say('%s: not a room or equipment here; dropped' % address)
        return 0
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    if (msg.get('Auto-Submitted', 'no').lower() not in ('no', '')) or msg.get('X-Loop') == address:
        return 0
    text = calendar_part(msg)
    if not text:
        say('%s: a message with no meeting in it; dropped' % address)
        return 0
    import vobject
    try:
        cal = vobject.readOne(text)
    except Exception as e:  # noqa: BLE001
        say('%s: an invitation that cannot be read: %s' % (address, e))
        return 0
    method = (cal.method.value if hasattr(cal, 'method') else '').upper()
    events = cal.contents.get('vevent', [])
    if method not in ('REQUEST', 'CANCEL') or not events:
        return 0
    master = next((e for e in events if not hasattr(e, 'recurrence_id')), events[0])
    uid = master.uid.value if hasattr(master, 'uid') else ''
    organizer = master.organizer.value.lower().replace('mailto:', '') if hasattr(master, 'organizer') else ''
    if not uid or not hc.MAILBOX.fullmatch(organizer or ''):
        say('%s: an invitation with no meeting ID or organizer; dropped' % address)
        return 0
    summary = master.summary.value if hasattr(master, 'summary') else '(no subject)'
    name = res['name']
    try:
        if method == 'CANCEL':
            path = hc.calendar_path(address) + hc.item_name(uid)
            status, body = hc.dav('GET', path, address)
            if status == 200:
                kept = vobject.readOne(body.decode('utf-8', 'replace'))
                was = kept.vevent.organizer.value.lower().replace('mailto:', '') if hasattr(kept.vevent, 'organizer') else ''
                if was == organizer:
                    hc.dav('DELETE', path, address)
                    say('%s: %s (%s) cancelled by %s' % (address, summary, uid, organizer))
            return 0
        now = datetime.datetime.now(datetime.timezone.utc)
        until = now + datetime.timedelta(days=int(res['ahead_days']) + 1)
        spans = [s for e in events for s in hc.occurrences(e, until)]
        hc.ensure_calendar(address, name=name)
        taken = hc.busy(address, min(s for s, _ in spans) if spans else now, max(e for _, e in spans) if spans else now, skip_uid=uid) if spans else []
        answer, reason = hc.decide(res, organizer, spans, taken, now)
        if answer == 'accepted':
            status, body = hc.dav('PUT', hc.calendar_path(address) + hc.item_name(uid), address,
                                  hc.booked_ics(cal, address, name).encode(), {'Content-Type': 'text/calendar; charset=utf-8'})
            if status not in (200, 201, 204):
                raise RuntimeError('Radicale would not keep the booking: %s' % status)
        else:
            # a meeting that moved to a time that doesn't fit is no longer booked
            hc.dav('DELETE', hc.calendar_path(address) + hc.item_name(uid), address)
    except (OSError, RuntimeError) as e:
        say('%s: Radicale: %s; Exim tries again later' % (address, e))
        return TEMPFAIL
    say('%s: %s (%s) from %s %s%s' % (address, summary, uid, organizer, answer, ': ' + reason if reason else ''))
    word = {'accepted': 'Accepted', 'declined': 'Declined'}[answer]
    send(address, name, organizer, '%s: %s' % (word, summary),
         '%s has %s this meeting.%s\n' % (name, answer, ('\n\n' + reason) if reason else ''),
         hc.reply_ics(cal, master, address, name, answer, reason))
    return 0


sys.exit(main())
