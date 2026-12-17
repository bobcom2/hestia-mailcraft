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

Web apps (v-add-web-app) take part too: five minutes before the start, each running app's
MAINT_BEFORE command is run (as its user), and the running apps are written down. Once the work
is over (two minutes after the server is back from a restart), any of those apps that is not
running is started, each one's MAINT_AFTER command is run, and the "all done" message says which
apps did not come back (to their users, and all of them to the administrator). Apps read the
notice from PUBLIC (their $HESTIA_MAINTENANCE_FILE, and /.well-known/hestia-maintenance.json on
their domain); MAINT_NOTICE own or off keeps the websites' bar off their domain.
"""
import fcntl
import glob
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
SITES_CONF = '/etc/nginx/conf.d/hestia-maintenance-banner.conf'  # the notice on the websites
SITES_SKIP = os.path.join(HESTIA, 'conf', 'maintenance-sites-skip')  # domains that never show it
SITES_AHEAD = 24 * 3600      # websites show a notice from a day before its start
SITES_GRACE = 2 * 3600       # and a page keeps showing it this long past the planned end, at most
SHOW_DONE = 30 * 60          # a finished or cancelled notice stays listed for visitors this long (pages
                             # that showed it say it is over)
SITES_INCLUDE = 'hestia_maintenance'  # nginx.conf_ / nginx.ssl.conf_ of each website: the JSON for open pages
PUBLIC = os.path.join(STATE, 'public.json')  # the notices for apps and their visitors (no titles)
PUBLIC_JS = os.path.join(STATE, 'hestia-maintenance.js')  # the bar, for apps' pages to load
APPS_LIB = '/opt/hestia-mail-shares/lib'
BEFORE_LEAD = 5 * 60         # the apps' MAINT_BEFORE commands run this long before the start
APPS_SETTLE = 2 * 60         # after a restart, the apps are looked at this long after the server is back
HOOK_TIMEOUT = 3 * 60        # a MAINT_BEFORE or MAINT_AFTER command is stopped after this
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
            write_public(self.notices)
            write_sites(self.notices)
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


def apps_lib():
    """The web apps' library (hcp_apps), or None where web apps aren't installed."""
    try:
        if APPS_LIB not in sys.path:
            sys.path.insert(0, APPS_LIB)
        import hcp_apps
        return hcp_apps
    except Exception:  # noqa: BLE001 - no apps here
        return None


def public_notices(notices):
    """The notices as visitors may see them: when and what, no titles or messages."""
    out = []
    for n in sorted(notices, key=lambda n: n['START']):
        end = n['START'] + int(n['MINUTES']) * 60
        out.append({'id': n['ID'], 'status': n.get('STATUS', 'scheduled'), 'start': n['START'], 'end': end,
                    'minutes': int(n['MINUTES']), 'restart': n.get('REBOOT') == 'yes',
                    'show_from': n['START'] - SITES_AHEAD, 'until': end + SITES_GRACE})
    return out


def recently_over(notices, now=None):
    """The notices visitors were shown that finished or were cancelled less than SHOW_DONE ago."""
    now = now or time.time()
    return [n for n in notices if n.get('SITES') == 'yes' and n['STATUS'] in ('done', 'cancelled')
            and now - n.get('DONE_AT', 0) < SHOW_DONE and n['START'] - n.get('DONE_AT', 0) <= SITES_AHEAD]


def finished_notices(notices, now=None):
    """Those, as visitors may see them: the bar on a page that showed one says it is over."""
    return [{'id': n['ID'], 'status': n['STATUS'], 'done_at': n.get('DONE_AT', 0),
             'until': n.get('DONE_AT', 0) + SHOW_DONE} for n in sorted(recently_over(notices, now), key=lambda n: n['START'])]


def write_public(notices, now=None):
    """The notices shown to visitors, for apps that show them their own way: no title or message,
    only when and what (the same as the websites' bar). Always there, empty when nothing is planned."""
    out = public_notices([n for n in notices if n.get('SITES') == 'yes' and n['STATUS'] in ('scheduled', 'in-progress')])
    data = {'server': HOST, 'notices': out, 'finished': finished_notices(notices, now)}
    # the script apps load (/.well-known/hestia-maintenance.js), kept in step with this kit
    try:
        js = appnotice().app_script()
        try:
            with open(PUBLIC_JS, encoding='utf-8') as f:
                same = f.read() == js
        except OSError:
            same = False
        if not same:
            tmp = PUBLIC_JS + '.new'
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write(js)
            os.chmod(tmp, 0o644)
            os.replace(tmp, PUBLIC_JS)
    except Exception as e:  # noqa: BLE001 - the JSON still goes out
        print('the apps\' notice script could not be written: %s' % e, file=sys.stderr)
    try:
        with open(PUBLIC, encoding='utf-8') as f:
            if json.load(f) == data:
                return
    except (OSError, ValueError):
        pass
    write_json(PUBLIC, data, 0o644)


def own_notice_hosts():
    """The domains (and aliases) of web apps that don't get nginx's bar: those that show the notice
    themselves (or not at all), and those whose page carries the script (hcp_appnotice)."""
    ap = apps_lib()
    hosts = []
    if not ap:
        return hosts
    try:
        for user, domain, app in ap.all_apps():
            if appnotice().effective(app) != 'bar':
                info = ap.web_domains(user).get(domain, {})
                hosts += [domain] + [a for a in re.split(r'[,\s]+', info.get('ALIAS', '')) if a]
    except Exception:  # noqa: BLE001
        pass
    return hosts


def site_script(shown, over=(), now=None):
    """The script put before </body> of the websites' pages: a small bar for the visitors, drawn
    only until the planned end (a page kept in a cache shows nothing later), without the notice's
    own title and message (those are written for the account holders). Drawn with the CSSOM, so a
    site's Content Security Policy at worst stops it, never breaks the page. Only the tag of the
    script (with its version) goes into the page: the script itself is too long for an nginx
    string, and the site serves it (SITES_INCLUDE, or the app's own locations); it reads the
    notices from the JSON straight away."""
    return appnotice().TAG


def appnotice():
    if APPS_LIB not in sys.path:
        sys.path.insert(0, APPS_LIB)
    import hcp_appnotice
    return hcp_appnotice


def nginx_quote(text):
    """A single-quoted nginx string with no variables in it ($ is written as a JavaScript escape)."""
    text = text.replace('\\', '\\\\').replace("'", "\\'").replace('$', '\\u0024')
    return "'" + text + "'"


def site_domains(skip):
    """The websites' nginx folders that get the notices' JSON (SITES_INCLUDE): every web domain
    nginx serves, but those with a web app (theirs comes with the app) and those left out."""
    conf = {}
    try:
        conf = dict(re.findall(r"(\w+)='([^']*)'", open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8').read()))
    except OSError:
        pass
    if 'nginx' not in (conf.get('PROXY_SYSTEM', ''), conf.get('WEB_SYSTEM', '')):
        return []
    home = conf.get('HOMEDIR') or '/home'
    apps = set()
    ap = apps_lib()
    if ap:
        try:
            apps = {(u, d) for u, d, _ in ap.all_apps()}
        except Exception:  # noqa: BLE001
            pass
    folders = []
    users = os.path.join(HESTIA, 'data', 'users')
    for user in sorted(os.listdir(users)) if os.path.isdir(users) else []:
        try:
            text = open(os.path.join(users, user, 'web.conf'), encoding='utf-8').read()
        except OSError:
            continue
        for line in text.splitlines():
            domain = dict(re.findall(r"(\w+)='([^']*)'", line)).get('DOMAIN', '').lower()
            if not re.fullmatch(r'[a-z0-9.-]+', domain) or domain in skip or (user, domain) in apps:
                continue
            folder = '%s/%s/conf/web/%s' % (home, user, domain)
            if os.path.isfile(folder + '/nginx.conf'):
                folders.append(folder)
    return folders


def site_includes(folders):
    """The JSON's location in exactly these websites' folders (none: taken away everywhere).
    Returns the files written or removed (to be put back if nginx doesn't take them)."""
    text = ('# HestiaCP kit: planned maintenance for this site\'s open pages (v-check-sys-maintenance);\n'
            '# written while a notice shows on the websites, removed after.\n'
            # open_file_cache off: the files are rewritten as new ones, and nginx would serve the
            # older copy for up to a minute
            'location = %s {\n\talias %s;\n\tdefault_type application/json;\n\topen_file_cache off;\n'
            '\tadd_header Cache-Control "no-store" always;\n}\n'
            'location = %s {\n\talias %s;\n\tdefault_type application/javascript;\n\topen_file_cache off;\n'
            '\tadd_header Cache-Control "no-cache" always;\n}\n') % (appnotice().JSON_URL, PUBLIC,
                                                                 appnotice().SCRIPT_URL, PUBLIC_JS)
    want = {os.path.join(f, n + SITES_INCLUDE) for f in folders for n in ('nginx.conf_', 'nginx.ssl.conf_')}
    conf = {}
    try:
        conf = dict(re.findall(r"(\w+)='([^']*)'", open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8').read()))
    except OSError:
        pass
    home = conf.get('HOMEDIR') or '/home'
    have = set(glob.glob('%s/*/conf/web/*/nginx.conf_%s' % (home, SITES_INCLUDE))
               + glob.glob('%s/*/conf/web/*/nginx.ssl.conf_%s' % (home, SITES_INCLUDE)))
    changed = []
    for path in sorted(have - want):
        os.remove(path)
        changed.append((path, None))
    for path in sorted(want):
        try:
            with open(path, encoding='utf-8') as f:
                if f.read() == text:
                    continue
        except OSError:
            pass
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
        changed.append((path, text))
    return changed


def write_sites(notices, now=None):
    """Show the notices on the websites (nginx puts the bar before </body> of each HTML page)
    while one with SITES=yes runs or starts within a day, and for SHOW_DONE after it is over (so
    that open pages, which read the JSON again, say so); take it all away after. nginx is checked
    before it is reloaded, and a config it doesn't accept is taken away again."""
    now = now or time.time()
    shown = sorted((n for n in notices if n.get('SITES') == 'yes' and (
        n['STATUS'] == 'in-progress' or (n['STATUS'] == 'scheduled' and n['START'] - now <= SITES_AHEAD))),
        key=lambda n: n['START'])
    over = recently_over(notices, now)
    old = None
    try:
        with open(SITES_CONF, encoding='utf-8') as f:
            old = f.read()
    except OSError:
        pass
    if not shown and not over:
        changed = site_includes([])
        if old is not None:
            os.remove(SITES_CONF)
        if old is not None or changed:
            run(['systemctl', 'reload', 'nginx'], 60)
        return
    skip = []
    try:
        with open(SITES_SKIP, encoding='utf-8') as f:
            skip = [d.strip().lower() for d in f if re.fullmatch(r'[a-z0-9.-]+', d.strip().lower())]
    except OSError:
        pass
    left_out = list(skip)
    skip = [d for d in dict.fromkeys(skip + [h.lower() for h in own_notice_hosts()])
            if re.fullmatch(r'[a-z0-9.-]+', d)]
    lines = ['# HestiaCP kit: the maintenance notice on the websites (v-check-sys-maintenance).',
             '# Written while a notice is planned or running (and a little after), removed after. Leave',
             '# a domain out in ' + SITES_SKIP + ' (one per line).',
             'map $host $hcp_mt_banner {',
             # once over, only pages already open (reading the JSON) say so: new pages get nothing
             '\tdefault ' + (nginx_quote(site_script(shown, over, now)) if shown else "''") + ';']
    hosts = list(dict.fromkeys(skip + ['www.' + d for d in skip if not d.startswith('www.')]))
    for d in hosts:
        lines += ['\t%s \'\';' % d]
    lines += ['}',
              "sub_filter '</body>' '$hcp_mt_banner</body>';",
              'sub_filter_once on;',
              '# so that the sites behind Apache send their pages uncompressed to nginx (which compresses them)',
              'proxy_set_header Accept-Encoding "";', '']
    text = '\n'.join(lines)
    try:
        changed = site_includes(site_domains(set(left_out)))
    except OSError as e:
        print('the websites\' notice JSON could not be set up: %s' % e, file=sys.stderr)
        changed = []
    if text == old and not changed:
        return
    with open(SITES_CONF + '.new', 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(SITES_CONF + '.new', 0o644)
    os.replace(SITES_CONF + '.new', SITES_CONF)
    code, out, err = run(['nginx', '-t'], 60)
    if code != 0:
        if old is not None:
            with open(SITES_CONF, 'w', encoding='utf-8') as f:
                f.write(old)
        else:
            os.remove(SITES_CONF)
        site_includes([])
        run(['nginx', '-t'], 60)
        print('the website notice was not put in place: nginx -t: %s' % (err or out).strip()[-300:], file=sys.stderr)
        return
    run(['systemctl', 'reload', 'nginx'], 60)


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


READER_TZ = [None]  # the time zone of who is being told now (None: the server's)


def user_tz(user):
    """The time zone of the user's own device, as the panel last saw it (v-change-user-timezone)."""
    try:
        from zoneinfo import ZoneInfo
        with open(os.path.join(HESTIA, 'data', 'users', user, 'timezone'), encoding='utf-8') as f:
            return ZoneInfo(f.read().strip())
    except Exception:  # noqa: BLE001 - none saved, or not a zone
        return None


def when(t, fmt='%A %-d %B %Y at %H:%M %Z'):
    tz = READER_TZ[0]
    if tz is not None:
        import datetime
        return datetime.datetime.fromtimestamp(t, tz).strftime(fmt)
    return time.strftime(fmt, time.localtime(t))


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
    # the header's colour and its small line (tinted from it, readable on it: 6:1 and more)
    head, small = {'plan': ('#0f172a', '#cbd5e1'), 'now': ('#92400e', '#fef3c7'),
                   'done': ('#166534', '#dcfce7'), 'off': ('#475569', '#e2e8f0')}[tone]
    # mail apps that follow a dark setting get these in place of the inline (light) colours
    dark = ('@media (prefers-color-scheme: dark){'
            '.m-page{background:#0b1120!important}.m-card{background:#1e293b!important;border-color:#334155!important}'
            '.m-text{color:#cbd5e1!important}.m-facts{background:#0f172a!important;border-color:#334155!important}'
            '.m-label{color:#94a3b8!important}.m-value{color:#f1f5f9!important}'
            '.m-foot{color:#94a3b8!important;border-top-color:#334155!important}}')
    out = [f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>{esc(title)}</title>
<style>{dark}</style></head>
<body class="m-page" style="margin:0;padding:0;background:#f1f5f9;font-family:{font};color:#0f172a">
<table class="m-page" role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9"><tr><td align="center" style="padding:24px 12px">
<table class="m-card" role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e2e8f0">
<tr><td style="background:{head};padding:22px 28px">
<div style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:{small}">{esc(HOST)}</div>
<h1 style="margin:4px 0 0;font-size:22px;line-height:1.25;font-weight:600;color:#ffffff">{esc(title)}</h1>
</td></tr>
<tr><td class="m-text" style="padding:20px 28px 6px;font-size:15px;line-height:1.55;color:#334155">{esc(lead)}</td></tr>''']
    if rows:
        out.append('<tr><td style="padding:8px 28px"><table class="m-facts" role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                   'style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">')
        for label, value in rows:
            out.append(f'<tr><td class="m-label" style="padding:10px 16px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;'
                       f'color:#64748b;width:120px;vertical-align:top">{esc(label)}</td>'
                       f'<td class="m-value" style="padding:10px 16px;font-size:14px;color:#0f172a;line-height:1.45">{esc(value)}</td></tr>')
        out.append('</table></td></tr>')
    if message:
        out.append(f'<tr><td class="m-text" style="padding:14px 28px 4px;font-size:14px;line-height:1.6;color:#334155">'
                   f'{esc(message).replace(chr(10), "<br>")}</td></tr>')
    out.append(f'''<tr><td style="padding:22px 28px 8px">
<a href="{esc(panel_url())}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;line-height:16px;font-weight:600;padding:14px 20px;border-radius:8px">Open the control panel</a>
</td></tr>
<tr><td class="m-foot" style="padding:14px 28px 24px;font-size:12px;line-height:1.5;color:#64748b;border-top:1px solid #f1f5f9">
You get this because you have an account on {esc(HOST)}. Notices about planned work go to every account holder.</td></tr>
</table></td></tr></table></body></html>''')
    return ''.join(out)


def compose(n, what, down=()):
    """Subject, text and HTML of one message about notice n ('announce', 'remind', 'done', 'cancel');
    down: for 'done', the apps of this reader that did not come back."""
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
        subject = '%s: %s planned for %s' % (HOST, kind.lower(), when(n['START'], '%-d %b %H:%M %Z'))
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
        if down:
            subject = '%s: maintenance complete, %d app%s not running' % (HOST, len(down), '' if len(down) == 1 else 's')
            title, tone = 'Done, but apps are down', 'now'
            lead += (' These web apps did not start again after the work, and were tried once more: '
                     'look at their log on the Apps page.')
            rows.append(('Not running', ', '.join(down)))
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


def bell_html(n, what, down=()):
    """The panel notification (the bell): a short HTML text."""
    if what == 'done':
        p = '<p>%s is finished. Thank you for your patience.</p>' % esc(n['TITLE'])
        if down:
            p += '<p><b>Not running again:</b> %s. <a href="/list/apps/">Apps</a></p>' % esc(', '.join(down))
        return p
    if what == 'cancel':
        return '<p>The work planned for %s will not happen.</p>' % esc(when(n['START']))
    p = '<p><b>%s</b> &middot; %s, about %s.</p>' % (esc(n['TITLE']), esc(when(n['START'])), esc(span(n['MINUTES'])))
    if n['REBOOT'] == 'yes':
        p += '<p>The server restarts: websites, mail and the panel are unavailable for a few minutes.</p>'
    if n.get('MESSAGE'):
        p += '<p>%s</p>' % esc(n['MESSAGE']).replace('\n', '<br>')
    return p


def root_user():
    try:
        with open(os.path.join(HESTIA, 'conf', 'hestia.conf'), encoding='utf-8') as f:
            m = re.search(r"^ROOT_USER='([^']+)'", f.read(), re.M)
            return m.group(1) if m else 'admin'
    except OSError:
        return 'admin'


def down_for(n, users_of_reader):
    """The apps that didn't come back that a reader is told about: their own; all of them for the
    administrator."""
    down = n.get('APPS_DOWN') or []
    if root_user() in users_of_reader:
        return down
    return [k for k in down if k.split('/', 1)[0] in users_of_reader]


def tell(n, what, dry=False, log=print):
    """Email every user and put a notification in their bell, as the notice asks.
    True when every email that should go went (a failed one is tried at the next check)."""
    sent = n.setdefault('SENT_TO', {}).setdefault(what, [])
    ok = True
    people = users()
    if n.get('BELL') == 'yes' and what not in ('remind',) and not dry:
        topic = {'announce': KINDS.get(n['KIND'], 'Maintenance') + (' now' if n['START'] <= time.time() + 60 else ' planned'),
                 'done': 'Maintenance complete', 'cancel': 'Maintenance cancelled'}[what]
        for user in sorted(set(people) | {root_user()}):
            if 'bell:' + user in sent:
                continue
            down = [k.split('/', 1)[1] for k in down_for(n, {user})] if what == 'done' else ()
            READER_TZ[0] = user_tz(user)
            code, _, _ = run([os.path.join(HESTIA, 'bin', 'v-add-user-notification'), user,
                              topic + (' (apps down)' if down else ''), bell_html(n, what, down)], 30)
            if code == 0:
                sent.append('bell:' + user)
    READER_TZ[0] = None
    if n.get('EMAIL') != 'yes':
        return ok
    for contact in sorted(set(people.values()), key=str.lower):
        if contact.lower() in sent:
            continue
        readers = {u for u, c in people.items() if c.lower() == contact.lower()}
        down = [k.split('/', 1)[1] for k in down_for(n, readers)] if what == 'done' else ()
        READER_TZ[0] = next((z for z in (user_tz(u) for u in sorted(readers)) if z is not None), None)
        subject, text, page = compose(n, what, down)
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
    READER_TZ[0] = None
    return ok


# ------------------------------------------------------------------ web apps

def app_hook(ap, user, domain, app, phase, n):
    """Run the app's MAINT_BEFORE or MAINT_AFTER command as its user; True when it worked."""
    cmd = app.get('MAINT_' + phase.upper(), '').strip()
    if not cmd:
        return None
    with open(ap.maint_log(user, domain), 'a' if phase == 'after' else 'w', encoding='utf-8') as log:
        os.chmod(ap.maint_log(user, domain), 0o600)
        log.write('%s  %s (planned maintenance: %s)\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), phase, n['TITLE']))
        log.flush()
        env = ['env', 'HESTIA_MAINTENANCE_PHASE=' + phase, 'HESTIA_MAINTENANCE_RESTART=' + n['REBOOT'],
               'HESTIA_MAINTENANCE_START=%d' % n['START'], 'HESTIA_MAINTENANCE_MINUTES=%d' % int(n['MINUTES']),
               'HESTIA_MAINTENANCE_FILE=' + PUBLIC, 'APP_DOMAIN=' + domain]
        try:
            ok = ap.as_user(user, app, env + ['/bin/sh', '-c', cmd], log, timeout=HOOK_TIMEOUT)
        except Exception as e:  # noqa: BLE001 - one app failing doesn't stop the others
            log.write('(could not run: %s)\n' % e)
            ok = False
        log.write('(%s)\n\n' % ('done' if ok else 'failed'))
    return ok


def run_hooks(ap, keys, phase, n):
    """The apps' commands of one phase, side by side; {user/domain: ok|failed} for those that have one."""
    from concurrent.futures import ThreadPoolExecutor
    jobs = []
    for key in keys:
        user, domain = key.split('/', 1)
        app = ap.read_app(user, domain)
        if app and app.get('MAINT_' + phase.upper(), '').strip():
            jobs.append((key, user, domain, app))
    if not jobs:
        return {}
    with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
        futures = {key: pool.submit(app_hook, ap, user, domain, app, phase, n) for key, user, domain, app in jobs}
    return {key: 'ok' if f.result() else 'failed' for key, f in futures.items()}


def apps_before(n, dry, log):
    """Five minutes before: the running apps written down, and their MAINT_BEFORE commands run."""
    ap = apps_lib()
    if not ap:
        n['APPS'] = []
        return
    running = []
    for user, domain, app in ap.all_apps():
        try:
            if ap.status(user, domain)['STATE'] in ('active', 'activating', 'reloading'):
                running.append('%s/%s' % (user, domain))
        except Exception:  # noqa: BLE001
            pass
    if dry:
        log('would note the running apps (%s) and run their before commands' % ', '.join(running))
        return
    n['APPS'] = running
    n['HOOKS_BEFORE'] = run_hooks(ap, running, 'before', n)


def apps_after(n):
    """Once it is over: the apps that ran before and aren't running are started (once), then each
    one's MAINT_AFTER command is run. APPS_DOWN: those still not running."""
    ap = apps_lib()
    keys = [k for k in n.get('APPS') or [] if ap and ap.read_app(*k.split('/', 1))]
    def up(key):
        try:
            return ap.status(*key.split('/', 1))['STATE'] in ('active', 'reloading')
        except Exception:  # noqa: BLE001
            return False
    late = [k for k in keys if not up(k)]
    for k in late:
        ap.systemctl('start', ap.unit_name(*k.split('/', 1)))
    if late:
        for _ in range(10):  # up to 20 seconds for them to come up
            time.sleep(2)
            if all(up(k) for k in late):
                break
    n['APPS_DOWN'] = [k for k in keys if not up(k)]
    n['HOOKS_AFTER'] = run_hooks(ap, [k for k in keys if k not in n['APPS_DOWN']], 'after', n) if ap else {}
    n['APPS_CHECKED'] = int(time.time())


def wrap_up(n, now, dry, log):
    """A notice that is over: the apps looked at (when they were written down before), then the
    "all done" message."""
    sent = n['SENT']
    if sent.get('done') or not (sent.get('announce') or n['START'] <= now):
        return
    if n.get('APPS') is not None and not n.get('APPS_CHECKED'):
        if 'APPS_CHECK_FROM' not in n:
            n['APPS_CHECK_FROM'] = int(now + (APPS_SETTLE if n['REBOOT'] == 'yes' and n.get('REBOOT_AT', 0) > 0 else 0))
        if now < n['APPS_CHECK_FROM']:
            return
        if dry:
            log('would check the apps (%s) and run their after commands' % ', '.join(n['APPS']))
            return
        apps_after(n)
    if tell(n, 'done', dry, log):
        sent['done'] = int(now)


# ------------------------------------------------------------------ the steps

def add(kind, start, minutes, title, message='', reboot='no', email='yes', bell='yes', sites='yes'):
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
    for name, v in (('REBOOT', reboot), ('EMAIL', email), ('BELL', bell), ('SITES', sites)):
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
            'REBOOT': reboot, 'EMAIL': email, 'BELL': bell, 'SITES': sites, 'CREATED': int(now),
            # one that starts now is under way at once (the check, run straight after, tells everyone)
            'STATUS': 'in-progress' if at <= now else 'scheduled',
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
                wrap_up(n, now, dry, log)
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
            # the apps: written down, their before commands run (before a restart below)
            if not sent.get('before') and n['START'] - now <= BEFORE_LEAD:
                apps_before(n, dry, log)
                sent['before'] = int(now)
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
            if n['STATUS'] == 'done':
                wrap_up(n, now, dry, log)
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
