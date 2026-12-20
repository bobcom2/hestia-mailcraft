#!/usr/bin/python3
"""The one look of every mail this server sends: the kit's (login codes, alerts, maintenance,
holds, reports) and Hestia's own (backups, password resets, Let's Encrypt), through
alert-mail.php and the panel's send_email.

A white card with one coloured stripe on top, neutral greys and fills, no background around it.
Dark mode follows the reader's setting. Measured in new Outlook for Windows (2026-12-17):
- it honors @media (prefers-color-scheme: dark), but by the Windows setting, not Outlook's own;
- in its dark mode it recolors the mail itself: white becomes its own background, dark colours
  are lightened to a muddy grey (only #000000 is kept), text is lightened, tinted fills go muddy;
- it never honors [data-ogsb] / [data-ogsc] rules, and renames classes (m-card -> x_m-card).
So the dark rules match the class attribute as written ([class~="m-card"]): Outlook skips them
and darkens the light design itself, while Apple Mail, iOS, Android and Thunderbird take them.
The light design is made to darken well there: white and neutral greys, no dark band, fills
rather than light borders, no tinted fills (side bars instead), secondary text #52525b.

Use:
    import hcp_mailtheme as mt
    html = mt.page('Title', [mt.text('...'), mt.facts([('When', '...')]), mt.button('Open', url)])
    html = mt.from_text(subject, text)      # a plain text mail in the same look
    html = mt.wrap(subject, fragment)       # an HTML fragment in the card

The owner's security phrase (hcp_phrase), when they set one, tops the mail: a fake one can't
know it. Pass phrase=mt.phrase_of('panel:USER' or 'mail:MAILBOX') to page, from_text, wrap,
finish or mime; nothing is shown when there is none.

From the shell, JSON on stdin ({"subject", "text", "html"?, "who"?}), the finished parts on stdout:
    hcp_mailtheme.py json   -> {"text": ..., "html": ...}
    hcp_mailtheme.py mime FROM TO SUBJECT [NAME] [who=panel:USER|mail:MAILBOX]
                            (plain text on stdin) -> a whole message for sendmail
"""
import html as _html
import json
import re
import socket
import sys

FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
MONO = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace'

# The stripe, side bars and buttons by tone
TONES = {
    'info': '#2563eb',
    'ok': '#16a34a',
    'warn': '#f59e0b',
    'danger': '#dc2626',
    'muted': '#71717a',
}
# Text that goes with a side bar, light and dark (#92400e and the like turn orange in Outlook's dark)
TONE_TEXT = {
    'info': ('#1d4ed8', '#93c5fd'),
    'ok': ('#15803d', '#86efac'),
    'warn': ('#92400e', '#fcd34d'),
    'danger': ('#b91c1c', '#fca5a5'),
    'muted': ('#52525b', '#a1a1aa'),
}

DARK = ('[class~="m-card"]{background-color:#1c1c1f!important;border-color:#2e2e33!important}'
        '[class~="m-fill"]{background-color:#27272a!important;border-color:#3f3f46!important}'
        '[class~="m-rule"]{background-color:#2e2e33!important}'
        '[class~="m-h1"]{color:#fafafa!important}'
        '[class~="m-host"]{color:#a1a1aa!important}'
        '[class~="m-text"]{color:#d4d4d8!important}'
        '[class~="m-strong"]{color:#fafafa!important}'
        '[class~="m-code"]{color:#fafafa!important}'
        '[class~="m-label"]{color:#a1a1aa!important}'
        '[class~="m-value"]{color:#f4f4f5!important}'
        '[class~="m-foot"]{color:#a1a1aa!important}'
        '[class~="m-link"]{color:#93c5fd!important}'
        + ''.join('[class~="m-t-%s"]{color:%s!important}' % (k, v[1]) for k, v in TONE_TEXT.items()))


class Raw(str):
    """HTML that is put in as it is (not escaped)."""


def esc(value):
    if isinstance(value, Raw):
        return str(value)
    return _html.escape(str(value), quote=True)


def host():
    """This server's name. gethostname() first: getfqdn() goes through /etc/hosts, and answers
    'localhost' where 127.0.0.1 also carries the server's name."""
    try:
        name = socket.gethostname()
        if '.' in name:
            return name
        fq = socket.getfqdn()
        return fq if fq not in ('localhost', 'localhost.localdomain') else name
    except OSError:
        return ''


def _row(inner, pad='0 32px 8px'):
    return Raw('<tr><td style="padding:%s">%s</td></tr>' % (pad, inner))


# --- blocks -------------------------------------------------------------------------------------

def text(content, size=15, pad='6px 32px 10px', center=False, muted=False):
    """A paragraph. CONTENT is plain text (newlines kept) or Raw HTML."""
    body = esc(content) if isinstance(content, Raw) else esc(content).replace('\n', '<br>')
    color, cls = ('#52525b', 'm-foot') if muted else ('#3f3f46', 'm-text')
    return Raw('<tr><td class="%s"%s style="padding:%s;font-size:%dpx;line-height:1.55;color:%s">%s</td></tr>'
               % (cls, ' align="center"' if center else '', pad, size, color, body))


def heading(label):
    """A small upper-case heading over a group of items."""
    return Raw('<tr><td class="m-label" style="padding:18px 32px 6px;font-size:12px;font-weight:600;text-transform:uppercase;'
               'letter-spacing:.06em;color:#52525b">%s</td></tr>' % esc(label))


def code(value, note=''):
    """A one-time code, large, in a box (one word, so a double click takes all of it)."""
    out = ('<tr><td align="center" style="padding:12px 32px 6px"><div class="m-fill m-code" style="display:inline-block;'
           'padding:16px 26px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:12px;font-family:%s;'
           'font-size:36px;line-height:40px;font-weight:700;letter-spacing:.32em;color:#18181b">%s</div></td></tr>' % (MONO, esc(value)))
    if note:
        out += text(note, size=13, pad='6px 32px 18px', center=True, muted=True)
    return Raw(out)


def facts(rows, label_width=110):
    """Label / value rows on a grey fill. Values are plain text or Raw HTML."""
    rows = [(k, v) for k, v in rows if v not in (None, '')]
    if not rows:
        return Raw('')
    cells = ''.join('<tr><td class="m-label" style="padding:9px 16px;font-size:12px;font-weight:600;text-transform:uppercase;'
                    'letter-spacing:.06em;color:#52525b;width:%dpx;vertical-align:top">%s</td>'
                    '<td class="m-value" style="padding:9px 16px;font-size:14px;color:#18181b;line-height:1.45">%s</td></tr>'
                    % (label_width, esc(k), esc(v) if isinstance(v, Raw) else esc(v).replace('\n', '<br>')) for k, v in rows)
    return _row('<table class="m-fill" role="presentation" width="100%%" cellpadding="0" cellspacing="0" '
                'style="background-color:#f4f4f5;border-radius:10px">%s</table>' % cells, '4px 32px 10px')


def tiles(items):
    """Big numbers in a row: [(number, label)]."""
    cells = ''.join('<td style="padding:0 12px 0 0" valign="top"><div class="m-strong" style="font-size:26px;font-weight:700;'
                    'color:#18181b">%s</div><div class="m-foot" style="font-size:12px;color:#52525b">%s</div></td>'
                    % (esc(n), esc(t)) for n, t in items)
    return _row('<table role="presentation" cellpadding="0" cellspacing="0"><tr>%s</tr></table>' % cells, '10px 32px 6px')


def _bar(tone, inner):
    return _row('<table role="presentation" width="100%%" cellpadding="0" cellspacing="0"><tr>'
                '<td style="width:4px;background-color:%s;font-size:1px;border-radius:2px">&nbsp;</td>'
                '<td style="padding:4px 0 4px 14px">%s</td></tr></table>' % (TONES.get(tone, TONES['info']), inner), '6px 32px 6px')


def notice(tone, content, title=''):
    """A side-bar notice (no fill: tinted fills turn muddy in Outlook's dark mode). TONE: info, ok,
    warn, danger, muted. CONTENT plain text or Raw HTML; TITLE in bold before it."""
    light = TONE_TEXT.get(tone, TONE_TEXT['info'])[0]
    body = esc(content) if isinstance(content, Raw) else esc(content).replace('\n', '<br>')
    head = '<b>%s</b> ' % esc(title) if title else ''
    return _bar(tone, '<div class="m-t-%s" style="font-size:14px;line-height:1.5;color:%s">%s%s</div>' % (tone, light, head, body))


def item(tone, title, rest='', label='', badge=''):
    """One finding (alerts, reports): a side bar, an optional small label, a bold line, more text."""
    light = TONE_TEXT.get(tone, TONE_TEXT['info'])[0]
    top = ''
    if label or badge:
        pill = ('<span style="display:inline-block;background-color:#2563eb;color:#ffffff;font-size:11px;font-weight:600;'
                'padding:2px 7px;border-radius:999px;margin-left:6px;vertical-align:1px">%s</span>' % esc(badge)) if badge else ''
        top = ('<div class="m-t-%s" style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:%s">%s%s</div>'
               % (tone, light, esc(label), pill))
    more = ('<div class="m-text" style="font-size:14px;color:#3f3f46;margin-top:3px;line-height:1.5">%s</div>' % esc(rest)) if rest else ''
    return _bar(tone, '%s<div class="m-strong" style="font-size:15px;font-weight:600;color:#18181b;margin-top:%s;line-height:1.4">%s</div>%s'
                % (top, '3px' if top else '0', esc(title), more))


def button(label, url, tone='info'):
    return buttons([(label, url, tone)])


def buttons(items):
    """Buttons in a row: [(label, url, tone)]. Saturated colours: Outlook's dark mode keeps them."""
    links = ''.join('<a href="%s" style="display:inline-block;background-color:%s;color:#ffffff;text-decoration:none;font-size:14px;'
                    'line-height:16px;font-weight:600;padding:13px 20px;border-radius:8px;margin:0 8px 8px 0">%s</a>'
                    % (esc(u), {'ok': '#15803d', 'danger': '#b91c1c'}.get(t, '#2563eb'), esc(l)) for l, u, t in items)
    return _row(links, '16px 32px 4px')


def rule():
    return _row('<div class="m-rule" style="height:1px;line-height:1px;font-size:1px;background-color:#e4e4e7">&nbsp;</div>', '16px 32px 0')


def html(fragment, pad='6px 32px 10px'):
    """An HTML fragment as it is, in the card's text colour."""
    return Raw('<tr><td class="m-text" style="padding:%s;font-size:15px;line-height:1.55;color:#3f3f46">%s</td></tr>' % (pad, fragment))


# --- the page -----------------------------------------------------------------------------------

# --- the owner's security phrase ----------------------------------------------------------------

PHRASE_LABEL = 'Your security phrase'


def phrase_of(who):
    """WHO's security phrase ('panel:USER' or 'mail:MAILBOX'), or '' (none set, no store, not root)."""
    try:
        sys.path.insert(0, '/opt/hestia-mail-shares/lib')
        import hcp_phrase
        return hcp_phrase.get(who).get('PHRASE') or ''
    except Exception:
        return ''


def phrase_text(phrase, body):
    """The text part with the phrase on top."""
    return ('%s: %s\n\n%s' % (PHRASE_LABEL, phrase, body)) if phrase else body


def _phrase_row(phrase):
    return ('<tr><td style="padding:12px 32px 4px"><div class="m-fill" style="padding:9px 12px;background-color:#f4f4f5;'
            'border:1px solid #e4e4e7;border-radius:8px;font-size:13px;line-height:1.45">'
            '<span class="m-label" style="color:#52525b">%s:</span> <b class="m-strong" style="color:#18181b;overflow-wrap:anywhere">%s</b>'
            '<div class="m-foot" style="margin-top:2px;font-size:12px;color:#52525b">A mail from this server always shows it here. '
            'Without it, or with another one, don&rsquo;t click or answer.</div></div></td></tr>'
            % (esc(PHRASE_LABEL), esc(phrase)))


def page(title, blocks=(), tone='info', preheader='', foot='', server=None, lang='en', phrase=''):
    """The whole mail. BLOCKS from the functions above; FOOT plain text or Raw under a rule;
    PHRASE the owner's security phrase, shown under the title."""
    server = host() if server is None else server
    if phrase:
        blocks = [Raw(_phrase_row(phrase))] + list(blocks)
    stripe = TONES.get(tone, TONES['info'])
    pre = ('<div style="display:none;max-height:0;overflow:hidden;opacity:0">%s</div>' % esc(preheader)) if preheader else ''
    tail = ''
    if foot:
        tail = rule() + Raw('<tr><td class="m-foot" style="padding:14px 32px 26px;font-size:12px;line-height:1.5;color:#52525b">%s</td></tr>'
                            % (esc(foot) if isinstance(foot, Raw) else esc(foot).replace('\n', '<br>')))
    else:
        tail = Raw('<tr><td style="padding:0 0 16px;font-size:1px;line-height:1px">&nbsp;</td></tr>')
    return ('<!doctype html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>%s</title>'
            '<style>@media (prefers-color-scheme: dark){%s}</style></head>'
            '<body style="margin:0;padding:0;font-family:%s;color:#18181b">%s'
            '<table role="presentation" width="100%%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">'
            '<table class="m-card" role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="max-width:560px;'
            'background-color:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #e4e4e7">'
            '<tr><td style="height:4px;line-height:4px;font-size:1px;background-color:%s">&nbsp;</td></tr>'
            '<tr><td style="padding:26px 32px 4px">%s'
            '<h1 class="m-h1" style="margin:6px 0 0;font-size:24px;line-height:1.25;font-weight:700;color:#18181b">%s</h1></td></tr>'
            '%s%s</table></td></tr></table></body></html>'
            % (esc(lang), esc(title), DARK, FONT, pre, stripe,
               ('<div class="m-host" style="font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:#52525b">%s</div>'
                % esc(server)) if server else '',
               esc(title), ''.join(blocks), tail))


# --- mail that comes as text or as a fragment ---------------------------------------------------

URL = re.compile(r'https?://[^\s<>"\']+[^\s<>"\'.,;:!?)\]]')


def _title_of(subject, server):
    """'host: 3 problems need attention' -> '3 problems need attention'."""
    s = re.sub(r'\s+', ' ', subject or '').strip()
    for prefix in (server, server.split('.')[0] if server else ''):
        if prefix and s.lower().startswith(prefix.lower() + ':'):
            s = s[len(prefix) + 1:].strip()
    s = re.sub(r'^\[[^\]]{1,40}\]\s*', '', s) if not s.startswith('[Test]') else s
    return (s[:1].upper() + s[1:]) if s else 'Message'


def _tone_of(subject, body):
    t = (subject or '').lower()
    if re.search(r'\b(fail|failed|failure|error|down|not running|could not|refused|blocked|attack)\b', t):
        return 'danger'
    if re.search(r'\b(warning|expire|expiring|attention|held|hold|reset|changed|opened)\b', t):
        return 'warn'
    if re.search(r'\b(success|succeeded|complete|completed|done|finished|ok)\b', t):
        return 'ok'
    return 'info'


def _linkify(escaped):
    return URL.sub(lambda m: '<a class="m-link" href="%s" style="color:#2563eb;word-break:break-all">%s</a>' % (m.group(0), m.group(0)), escaped)


def from_text(subject, body, server=None, foot='', phrase=''):
    """A plain text mail in the look: paragraphs, '- ' lists, a lone 4-10 digit line as a code
    box, a lone link as a button, 'Label: value' runs as facts, other links made clickable."""
    server = host() if server is None else server
    body = (body or '').replace('\r\n', '\n').strip('\n')
    sig = re.split(r'\n--[ ]?\n', body, maxsplit=1)  # a "-- " signature goes in the foot
    if len(sig) == 2:
        body, foot = sig[0], foot or sig[1].strip()
    blocks = []
    for para in re.split(r'\n\s*\n', body):
        lines = [l.rstrip() for l in para.split('\n') if l.strip()]
        if not lines:
            continue
        if len(lines) == 1 and re.fullmatch(r'\s*\d{4,10}\s*', lines[0]):
            blocks.append(code(lines[0].strip()))
            continue
        if len(lines) == 1 and URL.fullmatch(lines[0].strip()):
            u = lines[0].strip()
            blocks.append(button('Open the link', u))
            blocks.append(text(Raw('<span style="font-size:12px">%s</span>' % _linkify(esc(u))), size=12, pad='0 32px 8px', muted=True))
            continue
        pairs = [re.match(r'^\s*([A-Za-z][\w ./()-]{0,24}):\s+(\S.*)$', l) for l in lines]
        if len(lines) >= 2 and all(pairs):
            blocks.append(facts([(m.group(1), Raw(_linkify(esc(m.group(2))))) for m in pairs]))
            continue
        if all(re.match(r'^\s*[-*•]\s+', l) for l in lines[1:]) and len(lines) >= 2 and not re.match(r'^\s*[-*•]\s+', lines[0]):
            head, items = lines[0], lines[1:]
        elif all(re.match(r'^\s*[-*•]\s+', l) for l in lines):
            head, items = '', lines
        else:
            head, items = None, None
        if items:
            if head:
                blocks.append(text(Raw(_linkify(esc(head))), pad='6px 32px 2px'))
            lis = ''.join('<li style="margin:0 0 4px">%s</li>' % _linkify(esc(re.sub(r'^\s*[-*•]\s+', '', l))) for l in items)
            blocks.append(html('<ul style="margin:0;padding:0 0 0 20px">%s</ul>' % lis, pad='2px 32px 10px'))
            continue
        blocks.append(text(Raw('<br>'.join(_linkify(esc(l)) for l in lines))))
    title = _title_of(subject, server)
    return page(title, blocks, tone=_tone_of(subject, body), preheader=re.sub(r'\s+', ' ', body)[:140], foot=foot, server=server,
                phrase=phrase)


def wrap(subject, fragment, server=None, foot='', phrase=''):
    """An HTML fragment (a sender's own <p>s and tables) inside the card."""
    server = host() if server is None else server
    plain = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', fragment or '')).strip()
    return page(_title_of(subject, server), [html(fragment)], tone=_tone_of(subject, plain),
                preheader=_html.unescape(plain)[:140], foot=foot, server=server, phrase=phrase)


def is_page(content):
    return bool(re.search(r'<html[\s>]', content or '', re.I))


def finish(subject, text_part, html_part=None, server=None, phrase=''):
    """What a mailer sends: (text, html), the html in the look whatever came in. A whole page
    that came in is sent as it is (its sender put the phrase in, or chose not to)."""
    if html_part and is_page(html_part):
        return text_part, html_part
    if html_part:
        return phrase_text(phrase, text_part), wrap(subject, html_part, server, phrase=phrase)
    return phrase_text(phrase, text_part), from_text(subject, text_part, server, phrase=phrase)


def mime(sender, to, subject, body, html_part=None, sender_name=None, phrase=''):
    """A whole message (text and HTML) for sendmail."""
    from email.message import EmailMessage
    from email.utils import formataddr
    t, h = finish(subject, body, html_part, phrase=phrase)
    msg = EmailMessage()
    msg['From'] = formataddr((sender_name, sender)) if sender_name else sender
    msg['To'] = to
    msg['Subject'] = subject
    msg['Auto-Submitted'] = 'auto-generated'
    msg.set_content(t)
    msg.add_alternative(h, subtype='html')
    return msg


if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) > 1 else 'json'
    data = sys.stdin.read()
    if mode == 'json':
        d = json.loads(data)
        t, h = finish(d.get('subject', ''), d.get('text', ''), d.get('html'),
                      phrase=phrase_of(d['who']) if d.get('who') else '')
        sys.stdout.write(json.dumps({'text': t, 'html': h}))
    elif mode == 'mime' and len(sys.argv) >= 5:
        rest = sys.argv[5:]
        who = [a[4:] for a in rest if a.startswith('who=')]
        rest = [a for a in rest if not a.startswith('who=')]
        name = rest[0] if rest else None
        sys.stdout.buffer.write(mime(sys.argv[2], sys.argv[3], sys.argv[4], data, sender_name=name,
                                     phrase=phrase_of(who[0]) if who else '').as_bytes())
    else:
        sys.stderr.write('usage: hcp_mailtheme.py json | mime FROM TO SUBJECT [NAME] [who=WHO]\n')
        sys.exit(2)
