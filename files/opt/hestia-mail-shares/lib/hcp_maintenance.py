"""Maintenance notices (HestiaCP kit): tell the server's users about a planned restart or a short
piece of work, by email, in the panel's notifications and in a banner on every panel page, then
tell them when it is over.

A notice goes scheduled -> in-progress -> done (or cancelled). v-check-sys-maintenance (cron,
every minute) moves it along and sends what is due:

    announcement   when it is added (or as soon as the next check runs)
    reminder       an hour before the start, when the announcement went out well before that
    restart        at the start, when the notice restarts the server (shutdown -r +1)
    all done       when the server is back from that restart, or at the end of the planned
                   time, or when an administrator presses Finish
    cancelled      when it is cancelled after it was announced

A restart is only made close to its time: if the check comes more than LATE_MINUTES after the
start (the server was off, cron stopped), it is not made, and the notice says why.
"""
import fcntl
import html
import json
import os
import re
import socket
import subprocess
import sys
import time

HESTIA = os.environ.get('HESTIA', '/usr/local/hestia')
STATE = '/var/lib/hestia-maintenance'
NOTICES = os.path.join(STATE, 'notices.json')
BANNER = os.path.join(STATE, 'banner.json')  # what every panel page shows (public fields only)
MAILER = '/opt/hestia-mail-shares/alert-mail.php'
BOOT_ID = '/proc/sys/kernel/random/boot_id'

KINDS = {'reboot': 'Server restart', 'update': 'Server update', 'maintenance': 'Maintenance'}
REMIND_BEFORE = 60 * 60      # the reminder goes an hour before the start ...
REMIND_IF_AHEAD = 2 * 3600   # ... when the announcement went at least two hours before it
LATE_MINUTES = 30            # a restart missed by more than this is not made
NO_RESTART_AFTER = 20 * 60   # a restart asked for that didn't happen within this is reported
BANNER_AHEAD = 14 * 86400    # the banner shows notices starting within two weeks
KEEP_DONE = 90 * 86400       # finished notices are kept this long, then dropped

E_ARGS, E_INVALID, E_NOTEXIST, E_FORBIDEN = 1, 2, 3, 8
HOST = socket.getfqdn()


class Fail(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def run_main(main):
    try:
        if os.geteuid() != 0:
            raise Fail(E_FORBIDEN, 'run as root')
        main(sys.argv[1:])
    except Fail as e:
        print('Error: %s' % e)
        sys.exit(e.code)


# ------------------------------------------------------------------ the notices file

class Locked:
    """The notices, read under a lock and written back when changed."""

    def __enter__(self):
        os.makedirs(STATE, mode=0o755, exist_ok=True)
        os.chmod(STATE, 0o755)
        self.lock = open(os.path.join(STATE, '.lock'), 'w')
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        self.notices = load()
        self.before = json.dumps(self.notices, sort_keys=True)
        return self

    def __exit__(self, *exc):
        try:
            if exc[0] is None and json.dumps(self.notices, sort_keys=True) != self.before:
                save(self.notices)
            write_banner(self.notices)
        finally:
            self.lock.close()


def load():
    try:
        with open(NOTICES, encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def write_json(path, data, mode):
    tmp = path + '.new'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save(notices):
    write_json(NOTICES, notices, 0o600)


def write_banner(notices, now=None):
    """The notices the panel shows on every page: those running, and those starting soon."""
    now = now or time.time()
    show = []
    for n in notices:
        if n['STATUS'] == 'in-progress' or (n['STATUS'] == 'scheduled' and n['START'] - now <= BANNER_AHEAD):
            show.append({k: n[k] for k in ('ID', 'KIND', 'TITLE', 'MESSAGE', 'START', 'MINUTES', 'REBOOT', 'STATUS')})
    show.sort(key=lambda n: n['START'])
    old = None
    try:
        with open(BANNER, encoding='utf-8') as f:
            old = json.load(f)
    except (OSError, ValueError):
        pass
    if old != show:
        write_json(BANNER, show, 0o644)


def find(notices, nid):
    for n in notices:
        if str(n['ID']) == str(nid):
            return n
    raise Fail(E_NOTEXIST, 'no maintenance notice %s' % nid)


# ------------------------------------------------------------------ small things

def run(cmd, timeout=60, stdin=None):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin)
        return done.returncode, done.stdout, done.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 255, '', str(e)


def boot_id():
    try:
        with open(BOOT_ID) as f:
            return f.read().strip()
    except OSError:
        return ''


def parse_start(text, now=None):
    """'now', 'YYYY-MM-DD HH:MM' or 'YYYY-MM-DDTHH:MM' (the server's time) or a Unix time."""
    now = now or time.time()
    text = (text or '').strip()
    if text in ('', 'now'):
        return int(now)
    if re.fullmatch(r'\d{9,11}', text):
        return int(text)
    m = re.fullmatch(r'(\d{4})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})(?::\d{2})?', text)
    if not m:
        raise Fail(E_INVALID, "START is 'now' or YYYY-MM-DD HH:MM")
    y, mo, d, h, mi = (int(x) for x in m.groups())
    try:
        return int(time.mktime((y, mo, d, h, mi, 0, 0, 0, -1)))
    except (OverflowError, ValueError):
        raise Fail(E_INVALID, 'not a date: %s' % text)


def when(t):
    return time.strftime('%A %-d %B %Y at %H:%M %Z', time.localtime(t))


def span(minutes):
    minutes = int(minutes)
    if minutes < 60:
        return '%d minutes' % minutes
    h, m = divmod(minutes, 60)
    return ('%d hour%s' % (h, '' if h == 1 else 's')) + (' %d minutes' % m if m else '')


def panel_url():
    port = '8083'
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^BACKEND_PORT='(\d+)'", f.read(), re.M)
            port = m.group(1) if m else port
    except OSError:
        pass
    return 'https://%s:%s/' % (HOST, port)


# ------------------------------------------------------------------ who is told

def users():
    """Each user with a contact address: {user: contact}; suspended users are left out."""
    code, out, _ = run([os.path.join(HESTIA, 'bin', 'v-list-users'), 'json'], 30)
    try:
        data = json.loads(out) if code == 0 else {}
    except ValueError:
        data = {}
    found = {}
    for user, u in data.items():
        contact = (u.get('CONTACT') or '').strip()
        if u.get('SUSPENDED') == 'yes' or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', contact):
            continue
        found[user] = contact
    return found


def esc(text):
    return html.escape(str(text), quote=True)


def html_email(title, tone, lead, rows, message):
    """The email as an email-safe HTML page (tables and inline styles), in the alerts' design."""
    font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    head = {'plan': '#0f172a', 'now': '#b45309', 'done': '#16a34a', 'off': '#475569'}[tone]
    out = [f'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light"><title>{esc(title)}</title></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:{font};color:#0f172a">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e2e8f0">
<tr><td style="background:{head};padding:22px 28px">
<div style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#e2e8f0">{esc(HOST)}</div>
<div style="font-size:22px;font-weight:600;color:#ffffff;margin-top:4px">{esc(title)}</div>
</td></tr>
<tr><td style="padding:20px 28px 6px;font-size:15px;line-height:1.55;color:#334155">{esc(lead)}</td></tr>''']
    if rows:
        out.append('<tr><td style="padding:8px 28px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                   'style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">')
        for label, value in rows:
            out.append(f'<tr><td style="padding:10px 16px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;'
                       f'color:#64748b;width:120px;vertical-align:top">{esc(label)}</td>'
                       f'<td style="padding:10px 16px;font-size:14px;color:#0f172a;line-height:1.45">{esc(value)}</td></tr>')
        out.append('</table></td></tr>')
    if message:
        out.append(f'<tr><td style="padding:14px 28px 4px;font-size:14px;line-height:1.6;color:#334155">'
                   f'{esc(message).replace(chr(10), "<br>")}</td></tr>')
    out.append(f'''<tr><td style="padding:22px 28px 8px">
<a href="{esc(panel_url())}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:10px 18px;border-radius:8px">Open the control panel</a>
</td></tr>
<tr><td style="padding:14px 28px 24px;font-size:12px;line-height:1.5;color:#94a3b8;border-top:1px solid #f1f5f9">
You get this because you have an account on {esc(HOST)}. Notices about planned work go to every account holder.</td></tr>
</table></td></tr></table></body></html>''')
    return ''.join(out)


def compose(n, what):
    """Subject, text and HTML of one message about notice n ('announce', 'remind', 'done', 'cancel')."""
    kind = KINDS.get(n['KIND'], 'Maintenance')
    effect = ('Websites, mail and the control panel will be unavailable for a few minutes while the server restarts.'
              if n['REBOOT'] == 'yes' else
              'Websites and mail should keep working; some services may pause briefly.')
    rows = [('What', n['TITLE']), ('Starts', when(n['START'])), ('Expected to take', span(n['MINUTES'])), ('Effect', effect)]
    started = n['START'] <= time.time() + 60
    if what == 'announce' and started:
        subject = '%s: %s now' % (HOST, kind.lower())
        title, tone = '%s starting now' % kind, 'now'
        lead = 'Work on %s is starting now and should take about %s.' % (HOST, span(n['MINUTES']))
    elif what == 'announce':
        subject = '%s: %s planned for %s' % (HOST, kind.lower(), time.strftime('%-d %b %H:%M %Z', time.localtime(n['START'])))
        title, tone = '%s planned' % kind, 'plan'
        lead = 'There is planned work on %s. You don\'t need to do anything; this is just so you know.' % HOST
    elif what == 'remind':
        subject = '%s: %s in one hour' % (HOST, kind.lower())
        title, tone = '%s in one hour' % kind, 'now'
        lead = 'A reminder: the planned work on %s starts in about an hour.' % HOST
    elif what == 'done':
        subject = '%s: maintenance complete' % HOST
        title, tone = 'All done', 'done'
        lead = ('%s is back up and running. Thank you for your patience.' % HOST
                if n['REBOOT'] == 'yes' else 'The work on %s is finished. Thank you for your patience.' % HOST)
        rows = [('What', n['TITLE']), ('Finished', when(n.get('DONE_AT') or time.time()))]
    else:  # cancel
        subject = '%s: planned maintenance cancelled' % HOST
        title, tone = 'Maintenance cancelled', 'off'
        lead = 'The work planned on %s for %s will not happen.' % (HOST, when(n['START']))
        rows = [('What', n['TITLE'])]
    message = n.get('MESSAGE', '') if what in ('announce', 'remind') else ''
    text = [lead, '']
    text += ['%s: %s' % r for r in rows]
    if message:
        text += ['', message]
    text += ['', panel_url()]
    return subject, '\n'.join(text) + '\n', html_email(title, tone, lead, rows, message)


def bell_html(n, what):
    """The panel notification (the bell): a short HTML text."""
    if what == 'done':
        return '<p>%s is finished. Thank you for your patience.</p>' % esc(n['TITLE'])
    if what == 'cancel':
        return '<p>The work planned for %s will not happen.</p>' % esc(when(n['START']))
    p = '<p><b>%s</b> &middot; %s, about %s.</p>' % (esc(n['TITLE']), esc(when(n['START'])), esc(span(n['MINUTES'])))
    if n['REBOOT'] == 'yes':
        p += '<p>The server restarts: websites, mail and the panel are unavailable for a few minutes.</p>'
    if n.get('MESSAGE'):
        p += '<p>%s</p>' % esc(n['MESSAGE']).replace('\n', '<br>')
    return p


def tell(n, what, dry=False, log=print):
    """Email every user and put a notification in their bell, as the notice asks.
    True when every email that should go went (a failed one is tried at the next check)."""
    subject, text, page = compose(n, what)
    sent = n.setdefault('SENT_TO', {}).setdefault(what, [])
    ok = True
    people = users()
    if n.get('BELL') == 'yes' and what not in ('remind',) and not dry:
        topic = {'announce': KINDS.get(n['KIND'], 'Maintenance') + (' now' if n['START'] <= time.time() + 60 else ' planned'),
                 'done': 'Maintenance complete', 'cancel': 'Maintenance cancelled'}[what]
        for user in sorted(set(people) | {'admin'}):
            if 'bell:' + user in sent:
                continue
            code, _, _ = run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user, topic, bell_html(n, what)], 30)
            if code == 0:
                sent.append('bell:' + user)
    if n.get('EMAIL') != 'yes':
        return ok
    for contact in sorted(set(people.values()), key=str.lower):
        if contact.lower() in sent:
            continue
        if dry:
            log('===== to %s: %s\n%s' % (contact, subject, text))
            continue
        code, out, err = run([os.path.join(HESTIA, 'php', 'bin', 'php'), MAILER, contact, subject], 120,
                             json.dumps({'text': text, 'html': page}))
        if code == 0:
            sent.append(contact.lower())
        else:
            ok = False
            log('%s: %s could not be sent: %s' % (contact, what, (err or out).strip()[:200]))
    return ok


# ------------------------------------------------------------------ the steps

def add(kind, start, minutes, title, message='', reboot='no', email='yes', bell='yes'):
    if kind not in KINDS:
        raise Fail(E_INVALID, 'KIND is reboot, update or maintenance')
    try:
        minutes = int(minutes)
    except ValueError:
        raise Fail(E_INVALID, 'MINUTES is a number')
    if not 1 <= minutes <= 7 * 24 * 60:
        raise Fail(E_INVALID, 'MINUTES is between 1 and 10080')
    title = ' '.join((title or '').split())[:120]
    if not title:
        raise Fail(E_INVALID, 'a TITLE is needed')
    message = (message or '').replace('\r\n', '\n').strip()[:2000]
    for name, v in (('REBOOT', reboot), ('EMAIL', email), ('BELL', bell)):
        if v not in ('yes', 'no'):
            raise Fail(E_INVALID, '%s is yes or no' % name)
    now = time.time()
    at = parse_start(start, now)
    if at < now - 300:
        raise Fail(E_INVALID, 'the start is in the past')
    if kind == 'reboot':
        reboot = 'yes'
    with Locked() as s:
        if reboot == 'yes' and any(n['REBOOT'] == 'yes' and n['STATUS'] in ('scheduled', 'in-progress') for n in s.notices):
            raise Fail(E_INVALID, 'a restart is already planned: cancel it first')
        nid = max([int(n['ID']) for n in s.notices] + [0]) + 1
        s.notices.append({
            'ID': nid, 'KIND': kind, 'TITLE': title, 'MESSAGE': message, 'START': at, 'MINUTES': minutes,
            'REBOOT': reboot, 'EMAIL': email, 'BELL': bell, 'STATUS': 'scheduled', 'CREATED': int(now),
            'SENT': {}, 'SENT_TO': {}, 'ERROR': '',
        })
    return nid


def change(nid, action):
    with Locked() as s:
        n = find(s.notices, nid)
        if n['STATUS'] in ('done', 'cancelled'):
            raise Fail(E_INVALID, 'notice %s is already %s' % (nid, n['STATUS']))
        if action == 'cancel':
            if n['STATUS'] == 'in-progress' and n.get('REBOOT_AT'):
                run(['/sbin/shutdown', '-c'], 15)
            n['STATUS'] = 'cancelled'
            n['DONE_AT'] = int(time.time())
        elif action == 'finish':
            n['STATUS'] = 'done'
            n['DONE_AT'] = int(time.time())
        else:
            raise Fail(E_INVALID, 'ACTION is finish or cancel')


def delete(nid):
    with Locked() as s:
        n = find(s.notices, nid)
        if n['STATUS'] in ('scheduled', 'in-progress'):
            raise Fail(E_INVALID, 'notice %s is %s: finish or cancel it first' % (nid, n['STATUS']))
        s.notices.remove(n)


def check(dry=False, log=print):
    """One run of the cron job: move each notice along and send what is due."""
    now = time.time()
    with Locked() as s:
        for n in s.notices:
            sent = n.setdefault('SENT', {})
            st = n['STATUS']
            if st == 'cancelled':
                if sent.get('announce') and not sent.get('cancel') and tell(n, 'cancel', dry, log):
                    sent['cancel'] = int(now)
                continue
            if st == 'done':
                if not sent.get('done') and (sent.get('announce') or n['START'] <= now) and tell(n, 'done', dry, log):
                    sent['done'] = int(now)
                continue
            # scheduled or in progress: the announcement first
            if not sent.get('announce'):
                if tell(n, 'announce', dry, log):
                    sent['announce'] = int(now)
            ahead = n['START'] - sent.get('announce', now)
            if (st == 'scheduled' and not sent.get('remind') and ahead >= REMIND_IF_AHEAD
                    and 0 < n['START'] - now <= REMIND_BEFORE):
                if tell(n, 'remind', dry, log):
                    sent['remind'] = int(now)
            if st == 'scheduled' and n['START'] <= now:
                n['STATUS'] = st = 'in-progress'
            if st != 'in-progress':
                continue
            if n['REBOOT'] == 'yes':
                if not n.get('REBOOT_AT'):
                    if now - n['START'] > LATE_MINUTES * 60:
                        n['ERROR'] = 'The restart was not made: the check came %d minutes after the start.' % ((now - n['START']) // 60)
                        n['REBOOT_AT'] = -1
                        continue
                    if dry:
                        log('would restart the server now (shutdown -r +1)')
                        continue
                    n['BOOT_ID'] = boot_id()
                    n['REBOOT_AT'] = int(now)
                    save(s.notices)  # the restart may come before this run ends
                    code, out, err = run(['/sbin/shutdown', '-r', '+1', 'Planned maintenance: ' + n['TITLE']], 30)
                    if code != 0:
                        n['ERROR'] = 'The restart could not be started: ' + (err or out).strip()[:200]
                    continue
                if n['REBOOT_AT'] > 0 and n.get('BOOT_ID') and boot_id() != n['BOOT_ID']:
                    n['STATUS'] = 'done'
                    n['DONE_AT'] = int(now)
                    n['ERROR'] = ''
                elif n['REBOOT_AT'] > 0 and now - n['REBOOT_AT'] > NO_RESTART_AFTER and not n.get('ERROR'):
                    n['ERROR'] = 'The server has not restarted. Restart it yourself, or press Finish.'
            elif now >= n['START'] + int(n['MINUTES']) * 60:
                n['STATUS'] = 'done'
                n['DONE_AT'] = int(now)
            if n['STATUS'] == 'done' and not sent.get('done') and tell(n, 'done', dry, log):
                sent['done'] = int(now)
        # old finished notices go
        s.notices[:] = [n for n in s.notices
                        if n['STATUS'] in ('scheduled', 'in-progress') or now - n.get('DONE_AT', now) < KEEP_DONE]
        if dry:
            s.before = json.dumps(s.notices, sort_keys=True)  # change nothing


def kick():
    """Run the check now, in the background (so that the panel doesn't wait for the emails)."""
    try:
        subprocess.Popen([os.path.join(HESTIA, 'bin', 'v-check-sys-maintenance')],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except OSError:
        pass
