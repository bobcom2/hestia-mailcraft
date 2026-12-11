"""The device report (v-list-mdm-report, v-check-mdm-report): how many devices there are and of
what kind, which keep to the policy and which don't and why, what is not known about them, what
happened in the period, and which ones nobody is watching. Mailed to the administrators once a
week or month when that is switched on (to the main administrator)."""
import collections
import html
import json
import os
import socket
import subprocess
import time

import hcp_mdm as mdm

CONF = os.path.join(mdm.STATE, 'report.json')
EVERY = {'off': 0, 'weekly': 7, 'monthly': 30}
STALE_DAYS = 7               # an active device not seen for this long is listed
MAILER = '/opt/hestia-mail-shares/alert-mail.php'
WORDS = {'ok': 'Keep to the policy', 'grace': 'Need attention', 'failing': 'Fail the policy',
         'unknown': 'Not checked in full', 'lost': 'Lost'}
OWN_WORDS = {'own': "Administrator's own", 'cope': 'Handed out', 'byod': 'Personal'}
EVENT_WORDS = {'enrolled': 'Enrolled', 'retired': 'Retired', 'deleted': 'Deleted', 'lost': 'Marked lost',
               'found': 'Found again', 'blocked': 'Refused at the panel', 'compliance': 'Policy verdict changed',
               'policy': 'Policy changes', 'rooted': 'Rooting found or allowed', 'erased': 'Erased', 'wipe': 'Erased',
               'changed': 'Details changed or orders given', 'remote': 'Remote sessions'}


def _brief(x):
    return {'ID': x['ID'], 'USER': x['USER'], 'NAME': x['NAME'], 'KIND': x['KIND'], 'PLATFORM': x['PLATFORM'],
            'OWNERSHIP': x['OWNERSHIP'], 'COMPLIANCE': x['COMPLIANCE'], 'LAST_SEEN': x['LAST_SEEN']}


def build(days=30, user=None):
    """The report over the last DAYS days: everybody's devices, or USER's."""
    days = max(1, min(400, int(days)))
    now = int(time.time())
    d = mdm.list_devices(user or None)
    every = [x for u in d['USERS'] for x in u['DEVICES']]
    live = [x for x in every if x['STATE'] != 'retired']
    active = [x for x in live if x['STATE'] == 'active']

    fails, unknown = collections.OrderedDict(), collections.OrderedDict()
    for x in active:
        for f in x['FAILS']:
            g = fails.setdefault(f['WHAT'] if f['RULE'] in ('check_in', 'os_version', 'patch', 'idle_lock') else f['RULE'],
                                 {'RULE': f['RULE'], 'WHAT': f['WHAT'], 'FIX': f.get('FIX', ''), 'DEVICES': []})
            g['DEVICES'].append(_brief(x))
        for f in x['UNKNOWN']:
            g = unknown.setdefault(f['RULE'], {'RULE': f['RULE'], 'WHAT': f['WHAT'], 'DEVICES': []})
            g['DEVICES'].append(_brief(x))
    # rules with a number in them read differently per device: grouped by the rule, worded generally
    merged = collections.OrderedDict()
    general = {'check_in': 'Not seen for longer than the policy allows.', 'os_version': 'System older than the policy asks for.',
               'patch': 'Security update older than the policy allows.', 'idle_lock': 'Locks itself later than the policy asks.'}
    for g in fails.values():
        key = g['RULE']
        m = merged.setdefault(key, {'RULE': key, 'WHAT': general.get(key, g['WHAT']), 'FIX': g['FIX'], 'DEVICES': []})
        m['DEVICES'] += g['DEVICES']

    evidence = collections.Counter()
    for x in active:
        for p in x['POSTURE']:
            evidence[p['EVIDENCE']] += 1

    events = [e for e in mdm.events(days, user or None) if e['KIND'] != 'viewed']
    happened = collections.Counter(e['KIND'] for e in events)
    stale = [dict(_brief(x), DAYS=(now - x['LAST_SEEN']) // 86400) for x in active
             if x['LAST_SEEN'] and now - x['LAST_SEEN'] > STALE_DAYS * 86400]
    unwatched = [_brief(x) for x in active if x['KIND'] == 'computer' and not x['PROVIDER']
                 and not any(p['ITEM'] == 'auto_check' and p['VALUE'] == 'yes' for p in x['POSTURE'])]
    rooted = [dict(_brief(x), ROOTED=x['ROOTED'], ALLOWED=x['ROOT_ALLOWED']) for x in active if x['ROOTED'] in ('yes', 'suspected')]

    state = collections.Counter(x['STATE'] if x['STATE'] != 'active' else x['COMPLIANCE'] for x in live)
    return {
        'MADE': now, 'DAYS': days, 'USER': user or '', 'HOST': socket.getfqdn(),
        'TOTAL': len(live), 'RETIRED': len(every) - len(live), 'BLOCKED': sum(1 for x in active if x['BLOCKED'] == 'yes'),
        'BY_STATE': [{'KEY': k, 'LABEL': WORDS[k], 'COUNT': state[k]} for k in WORDS if state[k]],
        'BY_GROUP': [{'KEY': k, 'LABEL': mdm.GROUP_WORDS[k], 'COUNT': n}
                     for k, n in collections.Counter(x['GROUP'] for x in live).most_common()],
        'BY_OWNERSHIP': [{'KEY': k, 'LABEL': OWN_WORDS.get(k, k), 'COUNT': n}
                         for k, n in collections.Counter(x['OWNERSHIP'] for x in live).most_common()],
        'BY_KIND': [{'KEY': k, 'COUNT': n} for k, n in collections.Counter(x['KIND'] for x in live).most_common()],
        'MANAGED': sum(1 for x in active if x['PROVIDER']),
        'FAILS': sorted(merged.values(), key=lambda g: -len(g['DEVICES'])),
        'UNKNOWN': sorted(unknown.values(), key=lambda g: -len(g['DEVICES'])),
        'EVIDENCE': dict(evidence.most_common()),
        'HAPPENED': [{'KIND': k, 'LABEL': EVENT_WORDS.get(k, k.capitalize()), 'COUNT': n} for k, n in happened.most_common()],
        'ENROLLED': [{'TS': e['TS'], 'USER': e['USER'], 'DEVICE': e['DEVICE'], 'NAME': e['NAME'], 'TEXT': e['TEXT']}
                     for e in events if e['KIND'] in ('enrolled', 'retired', 'deleted', 'lost', 'found', 'erased')][:60],
        'STALE': sorted(stale, key=lambda x: -x['DAYS']), 'STALE_DAYS': STALE_DAYS,
        'UNWATCHED': unwatched, 'ROOTED': rooted,
    }


# ------------------------------------------------------------------ the mailed copy

def schedule():
    try:
        with open(CONF) as f:
            c = json.load(f)
    except (OSError, ValueError):
        c = {}
    every = c.get('EVERY') if c.get('EVERY') in EVERY else 'off'
    last = int(c.get('LAST') or 0)
    return {'EVERY': every, 'LAST': last, 'NEXT': last + EVERY[every] * 86400 if every != 'off' else 0,
            'BY': str(c.get('BY') or ''), 'TO': [u for u, _, _ in recipients()],
            'TO_OWN': [u for u, _, scope in recipients() if scope != 'all']}


def set_schedule(every, actor=''):
    if every not in EVERY:
        raise mdm.Fail(mdm.sec.E_INVALID, 'how often is off, weekly or monthly')
    c = schedule()
    # switched on: the first one goes out one period from now, not at once
    last = c['LAST'] if c['EVERY'] != 'off' and every != 'off' else int(time.time())
    os.makedirs(mdm.STATE, mode=0o700, exist_ok=True)
    with open(CONF + '.new', 'w') as f:
        json.dump({'EVERY': every, 'LAST': last, 'BY': mdm._text(actor, 40)}, f)
    os.replace(CONF + '.new', CONF)
    with mdm.connect() as db:
        mdm._event(db, '', None, 'policy', 'device report by email: %s' % every, actor)
    return schedule()


def recipients():
    """Who the report is mailed to, at each account's contact address: [(user, address, scope)].
    The main administrator gets everybody's devices (scope 'all'); every other administrator
    gets a report of its own devices only (scope: that account)."""
    root = mdm._conf(os.path.join(mdm.HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
    out = []
    base = os.path.join(mdm.HESTIA, 'data', 'users')
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    for u in [root] + [n for n in names if n != root]:
        c = mdm._conf(os.path.join(base, u, 'user.conf'))
        if u != root and c.get('ROLE') != 'admin':
            continue
        if c.get('SUSPENDED') != 'yes' and '@' in c.get('CONTACT', ''):
            out.append((u, c['CONTACT'], 'all' if u == root else u))
    return out


def _e(s):
    return html.escape(str(s), quote=True)


def _day(ts):
    return time.strftime('%Y-%m-%d', time.localtime(ts)) if ts else ''


def text_of(r):
    lines = ['Device report for %s, the last %d days (made %s).' % (r['HOST'], r['DAYS'], time.strftime('%Y-%m-%d %H:%M', time.localtime(r['MADE']))), '',
             '%d devices: %s.' % (r['TOTAL'], ', '.join('%d %s' % (s['COUNT'], s['LABEL'].lower()) for s in r['BY_STATE']) or 'none'),
             '%d under management, %d refused at the panel.' % (r['MANAGED'], r['BLOCKED']), '']
    if r['FAILS']:
        lines.append('What fails:')
        lines += ['- %s: %s' % (g['WHAT'].rstrip('.'), ', '.join(x['NAME'] for x in g['DEVICES'])) for g in r['FAILS']]
        lines.append('')
    if r['STALE']:
        lines.append('Not seen for over %d days:' % r['STALE_DAYS'])
        lines += ['- %s (%s): %d days' % (x['NAME'], x['USER'], x['DAYS']) for x in r['STALE']]
        lines.append('')
    if r['UNWATCHED']:
        lines.append('Computers checked by hand only:')
        lines += ['- %s (%s)' % (x['NAME'], x['USER']) for x in r['UNWATCHED']]
        lines.append('')
    if r['HAPPENED']:
        lines.append('In the period: ' + ', '.join('%s %d' % (h['LABEL'].lower(), h['COUNT']) for h in r['HAPPENED']) + '.')
    return '\n'.join(lines)


def html_of(r, url):
    """The report as an email-safe page, in the look of the email alerts."""
    font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    out = ['''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light"><title>Device report</title></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:%s;color:#0f172a">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="background:#f1f5f9"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e2e8f0">
<tr><td style="background:#0f172a;padding:22px 28px">
<div style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#cbd5e1">%s</div>
<h1 style="margin:4px 0 0;font-size:22px;line-height:1.25;font-weight:600;color:#ffffff">Device report, the last %d days</h1>
</td></tr>''' % (font, _e(r['HOST']), r['DAYS'])]
    tiles = [(r['TOTAL'], 'devices')] + [(s['COUNT'], s['LABEL'].lower()) for s in r['BY_STATE'] if s['KEY'] != 'ok'][:2] + [(r['MANAGED'], 'under management')]
    out.append('<tr><td style="padding:20px 28px 4px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>' + ''.join(
        '<td style="padding:0 6px 0 0" valign="top"><div style="font-size:26px;font-weight:700;color:#0f172a">%d</div>'
        '<div style="font-size:12px;color:#64748b">%s</div></td>' % (n, _e(t)) for n, t in tiles) + '</tr></table></td></tr>')

    def head(t):
        out.append('<tr><td style="padding:18px 28px 6px;font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:#64748b">%s</td></tr>' % _e(t))

    def card(edge, tint, title, rest):
        out.append('''<tr><td style="padding:4px 28px"><table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="background:%s;border-left:4px solid %s;border-radius:8px">
<tr><td style="padding:12px 16px"><div style="font-size:15px;font-weight:600;color:#0f172a;line-height:1.4">%s</div>%s</td></tr></table></td></tr>''' % (
            tint, edge, _e(title), '<div style="font-size:14px;color:#475569;margin-top:4px;line-height:1.5">%s</div>' % _e(rest) if rest else ''))
    if r['FAILS']:
        head('What fails')
        for g in r['FAILS']:
            card('#dc2626', '#fef2f2', '%s (%d)' % (g['WHAT'], len(g['DEVICES'])), ', '.join('%s (%s)' % (x['NAME'], x['USER']) for x in g['DEVICES']))
    if r['STALE']:
        head('Not seen for over %d days' % r['STALE_DAYS'])
        for x in r['STALE']:
            card('#d97706', '#fffbeb', '%s (%s)' % (x['NAME'], x['USER']), 'Last seen %s, %d days ago.' % (_day(x['LAST_SEEN']), x['DAYS']))
    if r['UNWATCHED']:
        head('Computers checked by hand only')
        card('#d97706', '#fffbeb', ', '.join('%s (%s)' % (x['NAME'], x['USER']) for x in r['UNWATCHED']),
             'They report only when somebody runs the computer check. Run it again and answer yes to "check in by itself every day".')
    if r['HAPPENED']:
        head('In the period')
        card('#2563eb', '#eff6ff', ', '.join('%s: %d' % (h['LABEL'], h['COUNT']) for h in r['HAPPENED']), '')
    if not (r['FAILS'] or r['STALE'] or r['UNWATCHED']):
        card('#16a34a', '#f0fdf4', 'Nothing needs doing.', 'Every device keeps to the policy or is being checked.')
    out.append('''<tr><td style="padding:22px 28px 8px">
<a href="%s" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;line-height:16px;font-weight:600;padding:14px 20px;border-radius:8px">Open the report</a></td></tr>
<tr><td style="padding:12px 28px 24px;font-size:12px;color:#64748b;line-height:1.5">Sent to the main administrator. How often, or whether at all, is set on the Report tab of Devices in the security dashboard.</td></tr>
</table></td></tr></table></body></html>''' % _e(url))
    return ''.join(out)


def _url():
    try:
        import hcp_secdash as dash
        c = dash.front_conf()
        if c.get('ON') == 'yes' and c.get('DOMAIN'):
            return 'https://%s/list/security/#mdm/report' % c['DOMAIN']
    except Exception:
        pass
    port = mdm._conf(os.path.join(mdm.HESTIA, 'conf', 'hestia.conf')).get('BACKEND_PORT', '8083')
    return 'https://%s:%s/list/security/#mdm/report' % (socket.getfqdn(), port)


def send(now=False, dry=False):
    """Mail the report to the administrators when it is due (NOW: whatever the schedule says).
    Returns who it went to."""
    c = schedule()
    if not now and (c['EVERY'] == 'off' or time.time() < c['NEXT']):
        return []
    days = EVERY[c['EVERY']] or 30
    sent = []
    for user, to, scope in recipients():
        r = build(days, None if scope == 'all' else scope)
        # an administrator with no devices of its own is not sent an empty report
        if scope != 'all' and not r['TOTAL']:
            continue
        bad = sum(s['COUNT'] for s in r['BY_STATE'] if s['KEY'] in ('grace', 'failing'))
        subject = '%s: %sdevice report, %d devices%s' % (r['HOST'], '' if scope == 'all' else 'your ', r['TOTAL'],
                                                         ', %d need attention' % bad if bad else '')
        body = {'text': text_of(r), 'html': html_of(r, _url())}
        if dry:
            print('===== to %s <%s>: %s\n%s\n' % (user, to, subject, body['text']))
            sent.append(user)
            continue
        try:
            done = subprocess.run([os.path.join(mdm.HESTIA, 'php', 'bin', 'php'), MAILER, to, subject],
                                  input=json.dumps(body), capture_output=True, text=True, timeout=120)
            if done.returncode == 0:
                sent.append(user)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if sent and not dry and c['EVERY'] != 'off' and not now:
        with open(CONF + '.new', 'w') as f:
            json.dump({'EVERY': c['EVERY'], 'LAST': int(time.time()), 'BY': c['BY']}, f)
        os.replace(CONF + '.new', CONF)
    return sent
