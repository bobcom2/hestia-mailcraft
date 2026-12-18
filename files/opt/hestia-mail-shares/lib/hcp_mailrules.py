"""Mailbox rules for the organization (directory Phase 4, E6): set by an organization's admin for
its people.

- Out-of-office: a reply for a mailbox, between two dates (Hestia's own autoreply is turned on and
  off at those times).
- Signatures and disclaimers: a footer added to mail leaving the server, made per sender from the
  organization's template and the person's directory profile (name, title, department, phone).
  The footer filter (bin/hcp-mail-footer) never touches signed or encrypted mail, adds a footer
  once, and gives the message back unchanged if anything goes wrong.
- Retention: mail older than N days taken out, every day (off unless set; never under 30 days;
  never for anyone under legal hold).
- Legal hold: a copy of everything in the mailbox when the hold starts, kept up to date, and every
  message to or from the person while held, where the person cannot reach or delete it.

The tables live in the directory's database (hcp_directory.connect).
"""
import email
import email.charset
import email.policy
import hashlib
import html as _html
import os
import re
import shutil
import time

FOOTERS = '/etc/exim4/hcp-footers'
HOLD_LIST = '/etc/exim4/hcp-legalhold'
HOLD_STORE = '/var/lib/hestia-legalhold'
MIN_RETENTION = 30
MAILBOX = re.compile(r'[a-z0-9._%+-]{1,64}@(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
DOMAIN = re.compile(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
FIELDS = ('name', 'title', 'department', 'phone', 'email', 'organization')
KEYS = {'signature': 4000, 'disclaimer': 4000, 'retention_days': 6, 'retention_folders': 10}


class Refused(Exception):
    """A request that cannot be done, in words for the person who asked."""


SCHEMA = '''
CREATE TABLE IF NOT EXISTS mail_rules (org TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (org, key));
CREATE TABLE IF NOT EXISTS mail_away (
    mailbox TEXT PRIMARY KEY, message TEXT NOT NULL, starts INTEGER DEFAULT 0, ends INTEGER DEFAULT 0,
    set_by TEXT DEFAULT '', state TEXT NOT NULL DEFAULT 'waiting', own TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS legal_holds (
    id INTEGER PRIMARY KEY, mailbox TEXT NOT NULL, matter TEXT NOT NULL, started INTEGER NOT NULL, by TEXT NOT NULL,
    released INTEGER DEFAULT 0, released_by TEXT DEFAULT '', last_copy INTEGER DEFAULT 0, files INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS mail_rules_runs (what TEXT PRIMARY KEY, at INTEGER NOT NULL);
'''


def ready(db):
    db.executescript(SCHEMA)
    return db


def _now(now=None):
    return int(now if now is not None else time.time())


# --- the organization's settings --------------------------------------------------------------

def settings(db, org):
    out = {'signature': '', 'disclaimer': '', 'retention_days': '0', 'retention_folders': 'all'}
    out.update(dict(db.execute('SELECT key, value FROM mail_rules WHERE org = ?', (org,)).fetchall()))
    return out


def set_setting(db, org, key, value):
    if not DOMAIN.fullmatch(org or ''):
        raise Refused('the organization is a mail domain')
    if key not in KEYS:
        raise Refused('the settings are %s' % ', '.join(KEYS))
    value = (value or '').replace('\r\n', '\n')
    if len(value) > KEYS[key]:
        raise Refused('%s is up to %d characters' % (key, KEYS[key]))
    if key == 'retention_days':
        if not value.isdigit() or (int(value) and int(value) < MIN_RETENTION) or int(value) > 36500:
            raise Refused('retention is 0 (off) or %d days and more' % MIN_RETENTION)
        value = str(int(value))
    if key == 'retention_folders' and value not in ('all', 'trash', 'trash+junk'):
        raise Refused('retention_folders is all, trash or trash+junk')
    if key in ('signature', 'disclaimer'):
        if re.search(r'[\x00-\x08\x0b-\x1f\x7f]', value):
            raise Refused('the text has characters it cannot have')
        unknown = set(re.findall(r'\{([a-z_]+)\}', value)) - set(FIELDS)
        if unknown:
            raise Refused('a signature can use %s; not {%s}' % (', '.join('{%s}' % f for f in FIELDS), sorted(unknown)[0]))
    db.execute('INSERT OR REPLACE INTO mail_rules (org, key, value) VALUES (?, ?, ?)', (org, key, value))


# --- footers ------------------------------------------------------------------------------------

def footer_for(conf, person):
    """(text, html) for one sender: the signature filled with PERSON's profile, then the
    disclaimer. Empty when the organization has neither. A field the person lacks leaves its line
    out when the line holds nothing else."""
    lines = []
    for line in (conf.get('signature') or '').split('\n'):
        used = re.findall(r'\{([a-z_]+)\}', line)
        if used and not any((person.get(f) or '').strip() for f in used):
            continue
        lines.append(re.sub(r'\{([a-z_]+)\}', lambda m: (person.get(m.group(1)) or '').strip(), line))
    sig = '\n'.join(lines).strip()
    disc = (conf.get('disclaimer') or '').strip()
    text = '\n\n'.join(p for p in (sig, disc) if p)
    if not text:
        return '', ''
    plain = '\n\n-- \n' + text + '\n'
    sig_h = '<br>'.join(_html.escape(line, quote=False) for line in sig.split('\n')) if sig else ''
    disc_h = '<br>'.join(_html.escape(line, quote=False) for line in disc.split('\n')) if disc else ''
    rich = ('<div class="hcp-footer" style="margin-top:16px;font-size:13px;line-height:1.4">' +
            ('<div>%s</div>' % sig_h if sig_h else '') +
            ('<div style="margin-top:10px;color:#6b7280;font-size:11px">%s</div>' % disc_h if disc_h else '') + '</div>')
    return plain, rich


def write_footers(db, people, base=FOOTERS):
    """One footer pair per sender of an organization with a signature or disclaimer
    (PEOPLE: [{EMAIL, NAME, TITLE, DEPARTMENT, PHONE, ORGANIZATION, STATE}]); stale ones removed.
    Returns how many senders have a footer."""
    os.makedirs(base, mode=0o755, exist_ok=True)
    want = {}
    confs = {}
    for p in people:
        if p.get('STATE') == 'removed':
            continue
        org = p['ORGANIZATION']
        if org not in confs:
            confs[org] = settings(db, org)
        text, rich = footer_for(confs[org], {'name': p.get('NAME') if p.get('NAME') != p['EMAIL'] else '', 'title': p.get('TITLE'),
                                             'department': p.get('DEPARTMENT'), 'phone': p.get('PHONE'),
                                             'email': p['EMAIL'], 'organization': org})
        if text:
            want[p['EMAIL'].lower() + '.txt'] = text
            want[p['EMAIL'].lower() + '.html'] = rich
    for name in os.listdir(base):
        if name not in want and (name.endswith('.txt') or name.endswith('.html')):
            os.unlink(os.path.join(base, name))
    for name, body in want.items():
        path = os.path.join(base, name)
        try:
            with open(path, encoding='utf-8') as f:
                if f.read() == body:
                    continue
        except OSError:
            pass
        with open(path + '.new', 'w', encoding='utf-8') as f:
            f.write(body)
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)
    return len(want) // 2


SKIP_TYPES = ('multipart/signed', 'multipart/encrypted', 'application/pkcs7-mime', 'application/x-pkcs7-mime',
              'multipart/report')


def add_footer(raw, sender, base=FOOTERS):
    """RAW (bytes) with SENDER's footer added to its first text and HTML parts. Anything unusual,
    or no footer: RAW back unchanged."""
    try:
        sender = (sender or '').lower()
        if not MAILBOX.fullmatch(sender):
            return raw
        try:
            with open(os.path.join(base, sender + '.txt'), encoding='utf-8') as f:
                text = f.read()
            with open(os.path.join(base, sender + '.html'), encoding='utf-8') as f:
                rich = f.read()
        except OSError:
            return raw
        msg = email.message_from_bytes(raw, policy=email.policy.compat32)
        if not msg.get('From') or msg.defects or msg.get('X-HCP-Footer') or msg.get_content_type() in SKIP_TYPES or \
                (msg.get('Auto-Submitted', 'no').lower() not in ('no', '')):
            return raw
        done = {'plain': False, 'html': False}
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in SKIP_TYPES:
                return raw
            if part.is_multipart() or ctype not in ('text/plain', 'text/html'):
                continue
            if (part.get('Content-Disposition') or '').lower().startswith('attachment'):
                continue
            kind = 'plain' if ctype == 'text/plain' else 'html'
            if done[kind]:
                continue
            charset = part.get_content_charset() or 'us-ascii'
            body = part.get_payload(decode=True)
            if body is None:
                continue
            try:
                body = body.decode(charset)
            except (LookupError, UnicodeDecodeError):
                return raw
            if kind == 'plain':
                body = body.rstrip('\n') + '\n' + text
            else:
                m = re.search(r'</body\s*>', body, re.I)
                body = body[:m.start()] + rich + body[m.start():] if m else body + rich
            del part['Content-Transfer-Encoding']
            out = charset
            try:
                body.encode(out)
            except (LookupError, UnicodeEncodeError):
                out = 'utf-8'
            cs = email.charset.Charset(out)
            if cs.body_encoding == email.charset.BASE64:
                cs.body_encoding = email.charset.QP      # (stays readable as text)
            part.set_payload(body, charset=cs)
            done[kind] = True
        if not any(done.values()):
            return raw
        msg['X-HCP-Footer'] = 'yes'
        return msg.as_bytes()
    except Exception:  # noqa: BLE001 (mail is never lost to a footer)
        return raw


# --- out-of-office ------------------------------------------------------------------------------

def set_away(db, mailbox, message, starts=0, ends=0, by='', now=None):
    mailbox = (mailbox or '').lower()
    if not MAILBOX.fullmatch(mailbox):
        raise Refused('a mailbox is given by its address')
    message = (message or '').replace('\r\n', '\n').strip()
    if not message or len(message) > 4000:
        raise Refused('give the reply, up to 4000 characters')
    if ends and starts and ends <= starts:
        raise Refused('it ends after it starts')
    if ends and ends <= _now(now):
        raise Refused('the end is in the past')
    db.execute('INSERT OR REPLACE INTO mail_away (mailbox, message, starts, ends, set_by, state) VALUES (?, ?, ?, ?, ?, ?)',
               (mailbox, message, int(starts or 0), int(ends or 0), by, 'waiting'))


def own_reply(db, mailbox):
    row = db.execute('SELECT own FROM mail_away WHERE mailbox = ?', (mailbox,)).fetchone()
    return row[0] if row else ''


def aways(db):
    cols = ('mailbox', 'message', 'starts', 'ends', 'set_by', 'state')
    return [dict(zip(cols, r)) for r in db.execute('SELECT %s FROM mail_away ORDER BY mailbox' % ', '.join(cols))]


def clear_away(db, mailbox):
    db.execute("UPDATE mail_away SET state = 'ending' WHERE mailbox = ? AND state IN ('waiting', 'on')", ((mailbox or '').lower(),))


def away_due(db, now=None):
    """[(mailbox, 'on' | 'off', message)]: replies to turn on now (started) and off (ended, or
    cleared). The caller does it and then calls away_done."""
    now = _now(now)
    out = []
    for mailbox, message, starts, ends, state in db.execute('SELECT mailbox, message, starts, ends, state FROM mail_away').fetchall():
        if state == 'waiting' and starts <= now and not (ends and ends <= now):
            out.append((mailbox, 'on', message))
        elif state == 'on' and ends and ends <= now:
            out.append((mailbox, 'off', ''))
        elif state == 'ending':
            out.append((mailbox, 'off', ''))
        elif state == 'waiting' and ends and ends <= now:
            out.append((mailbox, 'drop', ''))
    return out


def away_done(db, mailbox, what, own=''):
    """WHAT done. OWN: the reply the person had set themself before (put back at the end)."""
    if what == 'on':
        db.execute("UPDATE mail_away SET state = 'on', own = ? WHERE mailbox = ?", (own or '', mailbox))
    else:
        db.execute('DELETE FROM mail_away WHERE mailbox = ?', (mailbox,))


# --- legal hold ---------------------------------------------------------------------------------

def held(db):
    return sorted(r[0] for r in db.execute('SELECT DISTINCT mailbox FROM legal_holds WHERE released = 0'))


def place_hold(db, mailbox, matter, by, now=None):
    mailbox = (mailbox or '').lower()
    if not MAILBOX.fullmatch(mailbox):
        raise Refused('a mailbox is given by its address')
    matter = (matter or '').strip()
    if not matter or len(matter) > 200 or re.search(r'[\x00-\x1f]', matter):
        raise Refused('name the matter the hold is for, up to 200 characters')
    if db.execute('SELECT 1 FROM legal_holds WHERE mailbox = ? AND matter = ? AND released = 0', (mailbox, matter)).fetchone():
        raise Refused('%s is already held for that matter' % mailbox)
    return db.execute('INSERT INTO legal_holds (mailbox, matter, started, by) VALUES (?, ?, ?, ?)',
                      (mailbox, matter, _now(now), by)).lastrowid


def release_hold(db, hold_id, by, now=None):
    row = db.execute('SELECT mailbox, released FROM legal_holds WHERE id = ?', (hold_id,)).fetchone()
    if not row:
        raise Refused('there is no hold %s' % hold_id)
    if row[1]:
        raise Refused('that hold was released already')
    db.execute('UPDATE legal_holds SET released = ?, released_by = ? WHERE id = ?', (_now(now), by, hold_id))
    return row[0]


def holds(db, mailbox=None):
    cols = ('id', 'mailbox', 'matter', 'started', 'by', 'released', 'released_by', 'last_copy', 'files')
    q = 'SELECT %s FROM legal_holds' % ', '.join(cols) + (' WHERE mailbox = ?' if mailbox else '') + ' ORDER BY id DESC'
    return [dict(zip(cols, r)) for r in db.execute(q, (mailbox.lower(),) if mailbox else ())]


def write_hold_list(db, path=HOLD_LIST):
    """The addresses Exim keeps a copy of mail for (one per line; read by its routers)."""
    body = ''.join('%s\n' % m for m in held(db))
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == body:
                return False
    except OSError:
        pass
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(body)
    os.chmod(path + '.new', 0o644)
    os.replace(path + '.new', path)
    return True


def _key(name):
    """A Maildir file's lasting name: what is before its flags."""
    return name.split(':2,', 1)[0].split(',S=', 1)[0]


def copy_held(maildir, store):
    """Every message file in MAILDIR (all folders) that STORE does not have yet, copied in (by
    its lasting name, so a message read, moved or flagged is not copied twice). Returns how many
    were copied. STORE is root's only."""
    os.makedirs(store, mode=0o700, exist_ok=True)
    have = set()
    index = os.path.join(store, '.index')
    try:
        with open(index, encoding='utf-8') as f:
            have = set(f.read().split())
    except OSError:
        pass
    new = []
    for root, dirs, files in os.walk(maildir):
        if os.path.basename(root) not in ('cur', 'new'):
            continue
        folder = os.path.relpath(os.path.dirname(root), maildir)
        for name in files:
            k = _key(name)
            if k in have:
                continue
            dest_dir = os.path.join(store, 'mail', folder.replace(os.sep, '_') if folder != '.' else 'INBOX')
            os.makedirs(dest_dir, mode=0o700, exist_ok=True)
            try:
                shutil.copy2(os.path.join(root, name), os.path.join(dest_dir, k))
            except FileNotFoundError:
                continue       # moved or deleted while looking: the next round finds it again, or it is gone
            have.add(k)
            new.append(k)
    if new:
        with open(index, 'a', encoding='utf-8') as f:
            f.write(''.join(k + '\n' for k in new))
    return len(new)


def store_of(mailbox, base=HOLD_STORE):
    return os.path.join(base, hashlib.sha256(mailbox.encode()).hexdigest()[:16] + '-' + re.sub(r'[^a-z0-9.@_-]', '_', mailbox))


# --- retention ---------------------------------------------------------------------------------

def retention_targets(db, people_by_org):
    """[(mailbox, days, folders)]: who retention applies to today. Held people never."""
    hold = set(held(db))
    out = []
    for org, people in sorted(people_by_org.items()):
        conf = settings(db, org)
        days = int(conf['retention_days'] or 0)
        if not days:
            continue
        for m in sorted(people):
            if m not in hold:
                out.append((m, days, conf['retention_folders']))
    return out


def retention_query(days, folders):
    """doveadm's search query for what retention takes out."""
    where = {'all': ['mailbox', '*'], 'trash': ['mailbox', 'Trash'], 'trash+junk': ['(', 'mailbox', 'Trash', 'OR', 'mailbox', 'Junk', ')']}[folders]
    return where + ['savedbefore', '%dd' % days]


def ran(db, what, now=None):
    db.execute('INSERT OR REPLACE INTO mail_rules_runs (what, at) VALUES (?, ?)', (what, _now(now)))


def last_run(db, what):
    row = db.execute('SELECT at FROM mail_rules_runs WHERE what = ?', (what,)).fetchone()
    return row[0] if row else 0


def test():
    import sqlite3
    import tempfile
    db = ready(sqlite3.connect(':memory:'))
    # settings
    for bad in (('example.com', 'retention_days', '7'), ('example.com', 'retention_days', 'x'),
                ('example.com', 'signature', '{name} {salary}'), ('example.com', 'colour', 'red'), ('nope', 'signature', 'x')):
        try:
            set_setting(db, *bad)
            raise AssertionError('accepted %r' % (bad,))
        except Refused:
            pass
    set_setting(db, 'example.com', 'signature', '{name}\n{title}, {department}\nPhone {phone}\n{email}')
    set_setting(db, 'example.com', 'disclaimer', 'This message is confidential.')
    set_setting(db, 'example.com', 'retention_days', '365')
    text, rich = footer_for(settings(db, 'example.com'), {'name': 'Ana <Ortiz>', 'title': 'Manager', 'department': '', 'phone': '',
                                                          'email': 'ana@example.com'})
    assert 'Ana <Ortiz>' in text and 'Manager, ' in text and 'Phone' not in text and 'confidential' in text, text
    assert '&lt;Ortiz&gt;' in rich and '<script' not in rich
    tmp = tempfile.mkdtemp()
    n = write_footers(db, [{'EMAIL': 'ana@example.com', 'NAME': 'Ana', 'TITLE': '', 'ORGANIZATION': 'example.com', 'STATE': 'active'},
                           {'EMAIL': 'cy@example.org', 'NAME': '', 'ORGANIZATION': 'example.org', 'STATE': 'active'}], base=tmp)
    assert n == 1 and sorted(os.listdir(tmp)) == ['ana@example.com.html', 'ana@example.com.txt']
    plain = b'From: ana@example.com\r\nTo: x@y.org\r\nSubject: hi\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nHello there.\r\n'
    out = add_footer(plain, 'ana@example.com', base=tmp)
    assert b'X-HCP-Footer: yes' in out and b'confidential' in out and b'Hello there.' in out, out
    assert add_footer(out, 'ana@example.com', base=tmp) == out             # once
    assert add_footer(plain, 'cy@example.org', base=tmp) == plain           # no footer for them
    signed = b'From: ana@example.com\r\nContent-Type: multipart/signed; protocol="application/pkcs7-signature"; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n'
    assert add_footer(signed, 'ana@example.com', base=tmp) == signed
    auto = plain.replace(b'Subject: hi', b'Subject: hi\r\nAuto-Submitted: auto-replied')
    assert add_footer(auto, 'ana@example.com', base=tmp) == auto
    alt = (b'From: ana@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary="z"\r\n\r\n--z\r\n'
           b'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9\r\n--z\r\n'
           b'Content-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Caf\xc3\xa9</p></body></html>\r\n--z--\r\n')
    out = add_footer(alt, 'ana@example.com', base=tmp)
    m = email.message_from_bytes(out, policy=email.policy.compat32)
    parts = [p for p in m.walk() if not p.is_multipart()]
    p0 = parts[0].get_payload(decode=True).decode('utf-8')
    p1 = parts[1].get_payload(decode=True).decode('utf-8')
    assert p0.startswith('Café') and 'confidential' in p0, p0
    assert p1.index('hcp-footer') < p1.index('</body>') and 'Café' in p1, p1
    with_att = (b'From: ana@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="q"\r\n\r\n--q\r\n'
                b'Content-Type: text/plain\r\nContent-Disposition: attachment; filename="a.txt"\r\n\r\nfile\r\n--q--\r\n')
    assert add_footer(with_att, 'ana@example.com', base=tmp) == with_att  # only an attachment: nothing to sign
    assert add_footer(b'\xff\xfe garbage', 'ana@example.com', base=tmp) == b'\xff\xfe garbage'
    assert add_footer(b'not mail at all\n', 'ana@example.com', base=tmp) == b'not mail at all\n'
    shutil.rmtree(tmp)
    # out-of-office
    set_away(db, 'ana@example.com', 'Away until Monday.', starts=100, ends=200, by='alice', now=50)
    assert away_due(db, now=60) == []
    assert away_due(db, now=100) == [('ana@example.com', 'on', 'Away until Monday.')]
    away_done(db, 'ana@example.com', 'on', own='My own reply')
    assert own_reply(db, 'ana@example.com') == 'My own reply'
    assert away_due(db, now=150) == [] and away_due(db, now=200) == [('ana@example.com', 'off', '')]
    away_done(db, 'ana@example.com', 'off')
    set_away(db, 'bo@example.com', 'Out.', by='alice', now=0)
    assert away_due(db, now=1)[0][1] == 'on'
    away_done(db, 'bo@example.com', 'on')
    clear_away(db, 'bo@example.com')
    assert away_due(db, now=2) == [('bo@example.com', 'off', '')]
    for bad in (lambda: set_away(db, 'x', 'm'), lambda: set_away(db, 'a@b.org', ''), lambda: set_away(db, 'a@b.org', 'm', 10, 5, now=0)):
        try:
            bad()
            raise AssertionError('accepted')
        except Refused:
            pass
    # legal hold and retention
    h = place_hold(db, 'Ana@Example.com', 'Case 2026-14', 'root', now=10)
    assert held(db) == ['ana@example.com']
    try:
        place_hold(db, 'ana@example.com', 'Case 2026-14', 'root')
        raise AssertionError('held twice for one matter')
    except Refused:
        pass
    targets = retention_targets(db, {'example.com': ['ana@example.com', 'bo@example.com'], 'example.org': ['cy@example.org']})
    assert targets == [('bo@example.com', 365, 'all')], targets
    assert retention_query(30, 'trash+junk') == ['(', 'mailbox', 'Trash', 'OR', 'mailbox', 'Junk', ')', 'savedbefore', '30d']
    tmp = tempfile.mkdtemp()
    md, store = os.path.join(tmp, 'md'), os.path.join(tmp, 'store')
    for d in ('cur', 'new', '.Sent/cur'):
        os.makedirs(os.path.join(md, d))
    open(os.path.join(md, 'new', '111.M1.host,S=10'), 'w').write('one')
    open(os.path.join(md, '.Sent/cur', '222.M2.host,S=10:2,S'), 'w').write('two')
    assert copy_held(md, store) == 2
    os.rename(os.path.join(md, 'new', '111.M1.host,S=10'), os.path.join(md, 'cur', '111.M1.host,S=10:2,S'))
    assert copy_held(md, store) == 0                                            # read: not copied again
    os.unlink(os.path.join(md, 'cur', '111.M1.host,S=10:2,S'))                  # deleted by the person
    assert open(os.path.join(store, 'mail', 'INBOX', '111.M1.host')).read() == 'one'
    write_hold_list(db, os.path.join(tmp, 'list'))
    assert open(os.path.join(tmp, 'list')).read() == 'ana@example.com\n'
    assert release_hold(db, h, 'root') == 'ana@example.com' and held(db) == []
    shutil.rmtree(tmp)
    return 'hcp_mailrules: all checks passed'


if __name__ == '__main__':
    print(test())
