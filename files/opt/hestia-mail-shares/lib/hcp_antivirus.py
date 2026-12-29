"""HestiaCP kit: antivirus on the organization's computers, and on this server
(v-list-mdm-antivirus, v-change-mdm-antivirus).

On a Windows PC it is a module of the agent (hcp_pcagent, device-check/hestia-antivirus.ps1). Every
quarter of an hour, and the moment Microsoft Defender finds something, the PC tells:
- which antivirus products it has, which of them runs, and whether it is up to date (any product);
- how Microsoft Defender stands: its definitions, its last scans, tamper protection;
- what Defender found: each detection, with what was done about it;
- what Defender is told to skip (its exclusions).
Kept here: the PC's last word, every detection, every exclusion with when it first appeared, and the
scans asked for from the dashboard, which the PC starts at its next call.

What follows from it:
- a threat that is still there (found and not dealt with, or one that could not be removed) is a
  fact about the device ('threat'), which the device policy fails it for: the automatic response
  applies as for any other failed check;
- each new threat and each exclusion added later is emailed to the server's owner and written to
  the security event log;
- whether the antivirus is up to date ('signatures') is known without Windows management.

A Mac tells of Gatekeeper and XProtect in its computer check. This server's own ClamAV, which reads
the mail, is read here too (server()).
"""
import glob
import gzip
import json
import os
import re
import subprocess
import time

import hcp_security as sec
import hcp_mdm as mdm
import hcp_pcagent as agent
from hcp_mdm import Fail

NAME = 'antivirus'
EVERY_MINUTES = 15
LATE = 3 * 86400              # a PC not heard of for this long
OLD_DAYS = 7                  # definitions older than this are out of date
NEW_DAYS = 2                  # a detection older than this at first sight is not emailed
KEEP_DAYS = 400
MAX_THREATS = 200             # of one report
MAX_EXCLUSIONS = 500
JOBS = {'quick': 'a quick scan', 'full': 'a full scan', 'update': 'new definitions'}
ASKED = {'quick': 'A quick scan is', 'full': 'A full scan is', 'update': 'New definitions are'}
JOB_WAIT = 3 * 86400          # a scan nobody fetched lapses
JOB_RUNS = {'quick': 4 * 3600, 'full': 36 * 3600, 'update': 3600}
SEVERITY = {0: 'unknown', 1: 'low', 2: 'moderate', 4: 'high', 5: 'severe'}
CATEGORY = {1: 'adware', 2: 'spyware', 3: 'password stealer', 4: 'Trojan downloader', 5: 'worm', 6: 'backdoor',
            7: 'remote access Trojan', 8: 'Trojan', 9: 'email flooder', 10: 'keylogger', 11: 'dialer', 12: 'monitoring software',
            13: 'browser modifier', 19: 'joke program', 21: 'software bundler', 23: 'settings modifier', 24: 'toolbar',
            25: 'remote control software', 27: 'unwanted program', 30: 'exploit', 32: 'malware creation tool', 34: 'tool',
            36: 'denial-of-service Trojan', 37: 'Trojan dropper', 38: 'mass-mailing Trojan', 39: 'monitoring Trojan',
            40: 'Trojan proxy', 42: 'virus', 46: 'suspicious behavior', 47: 'vulnerability', 48: 'policy', 50: 'ransomware',
            51: 'blocked by a rule'}
# what Defender says became of a detection
STATUS = {0: 'unknown', 1: 'found, not dealt with', 2: 'cleaned', 3: 'quarantined', 4: 'removed', 5: 'allowed', 6: 'blocked',
          102: 'could not be cleaned', 103: 'could not be quarantined', 104: 'could not be removed', 105: 'could not be allowed',
          106: 'given up', 107: 'could not be blocked'}
OPEN = (1, 102, 103, 104, 107)
KINDS = {'path': 'folder or file', 'process': 'program', 'extension': 'file type', 'ip': 'address'}
CLAM_LOGS = '/var/log/exim4/rejectlog*'
CLAM_DATA = '/var/lib/clamav'


def connect():
    db = agent.connect()
    for t in ("av_pcs (device TEXT PRIMARY KEY, seen INTEGER DEFAULT 0, data TEXT DEFAULT '{}', listed INTEGER DEFAULT 0)",
              '''av_threats (device TEXT, det TEXT, threat TEXT DEFAULT '', name TEXT DEFAULT '', severity INTEGER DEFAULT 0,
                 category INTEGER DEFAULT 0, first INTEGER DEFAULT 0, seen INTEGER DEFAULT 0, status INTEGER DEFAULT 0,
                 files TEXT DEFAULT '[]', who TEXT DEFAULT '', program TEXT DEFAULT '', ran TEXT DEFAULT '', open TEXT DEFAULT 'no',
                 closed INTEGER DEFAULT 0, why TEXT DEFAULT '', PRIMARY KEY (device, det))''',
              '''av_exclusions (device TEXT, kind TEXT, value TEXT, first INTEGER DEFAULT 0, gone INTEGER DEFAULT 0,
                 early TEXT DEFAULT 'no', PRIMARY KEY (device, kind, value))''',
              '''av_jobs (id INTEGER PRIMARY KEY, device TEXT, what TEXT, actor TEXT DEFAULT '', asked INTEGER DEFAULT 0,
                 given INTEGER DEFAULT 0, ended INTEGER DEFAULT 0, state TEXT DEFAULT 'waiting', said TEXT DEFAULT '')'''):
        db.execute('CREATE TABLE IF NOT EXISTS ' + t)
    if 'hashes' not in [r[1] for r in db.execute('PRAGMA table_info(av_threats)')]:
        db.execute("ALTER TABLE av_threats ADD COLUMN hashes TEXT DEFAULT '[]'")
    return db


def _int(v, top=2 ** 40):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return 0
    return n if 0 <= n <= top else 0


def _yes(v):
    return 'yes' if v in (True, 'yes', 'True', 'true', 1, '1') else 'no' if v in (False, 'no', 'False', 'false', 0, '0') else ''


# ------------------------------------------------------------------ what a PC tells

def clean(data):
    """A PC's report, with nothing in it but what is kept."""
    data = data if isinstance(data, dict) else {}
    out = {'PRODUCTS': [], 'DEFENDER': None, 'THREATS': None, 'EXCLUSIONS': None, 'JOBS': []}
    for p in (data.get('products') if isinstance(data.get('products'), list) else [])[:8]:
        if isinstance(p, dict) and mdm._text(p.get('name'), 80):
            out['PRODUCTS'].append({'NAME': mdm._text(p['name'], 80), 'ON': _yes(p.get('on')) or 'no', 'CURRENT': _yes(p.get('current'))})
    d = data.get('defender')
    if isinstance(d, dict):
        out['DEFENDER'] = dict(
            {k.upper(): _yes(d.get(k)) for k in ('on', 'realtime', 'behavior', 'tamper', 'reboot', 'cloud', 'unwanted', 'network', 'folders', 'stale')},
            MODE=mdm._text(d.get('mode'), 40), SIGNATURES=mdm._text(d.get('signatures'), 40), ENGINE=mdm._text(d.get('engine'), 40),
            PRODUCT=mdm._text(d.get('product'), 40), UPDATED=_int(d.get('updated')), QUICK=_int(d.get('quick')), FULL=_int(d.get('full')))
    if isinstance(data.get('threats'), list):
        out['THREATS'] = []
        for t in data['threats'][:MAX_THREATS]:
            if not isinstance(t, dict) or not re.fullmatch(r'[0-9A-Za-z{}-]{1,64}', str(t.get('id') or '')):
                continue
            files = [mdm._text(f, 400) for f in (t.get('files') if isinstance(t.get('files'), list) else [])[:12] if mdm._text(f, 400)]
            prints = [{'PATH': mdm._text(h.get('path'), 400), 'SHA256': str(h.get('sha256')).lower(), 'SIZE': _int(h.get('size'))}
                      for h in (t.get('hashes') if isinstance(t.get('hashes'), list) else [])[:8]
                      if isinstance(h, dict) and re.fullmatch(r'[0-9A-Fa-f]{64}', str(h.get('sha256') or ''))]
            out['THREATS'].append({'HASHES': prints, 'DET': str(t['id']), 'THREAT': mdm._text(t.get('threat'), 24), 'NAME': mdm._text(t.get('name'), 120),
                                   'SEVERITY': _int(t.get('severity'), 9), 'CATEGORY': _int(t.get('category'), 99),
                                   'FIRST': _int(t.get('first')), 'STATUS': _int(t.get('status'), 999), 'FILES': files,
                                   'WHO': mdm._text(t.get('who'), 80), 'PROGRAM': mdm._text(t.get('program'), 200),
                                   'RAN': _yes(t.get('ran')), 'ACTIVE': _yes(t.get('active'))})
    e = data.get('exclusions')
    if isinstance(e, dict):
        out['EXCLUSIONS'] = []
        for kind in KINDS:
            for v in (e.get(kind) if isinstance(e.get(kind), list) else [])[:MAX_EXCLUSIONS]:
                if mdm._text(v, 400):
                    out['EXCLUSIONS'].append((kind, mdm._text(v, 400)))
        out['EXCLUSIONS'] = sorted(set(out['EXCLUSIONS']))[:MAX_EXCLUSIONS]
    for j in (data.get('jobs') if isinstance(data.get('jobs'), list) else [])[:20]:
        if isinstance(j, dict) and _int(j.get('id')) and j.get('state') in ('started', 'failed', 'done'):
            out['JOBS'].append({'ID': _int(j['id']), 'STATE': j['state'], 'SAID': mdm._text(j.get('said'), 200)})
    return out


def _is_open(t):
    return t['STATUS'] in OPEN or (t['ACTIVE'] == 'yes' and t['STATUS'] not in (5,))


def _standing(d):
    """What a PC's report says of its antivirus as a whole: (runs, its name, up to date)."""
    on = [p for p in d['PRODUCTS'] if p['ON'] == 'yes']
    f = d['DEFENDER']
    if on:
        cur = on[0]['CURRENT']
        if f and f['ON'] == 'yes' and 'defender' in on[0]['NAME'].lower():
            cur = _current(f)
        return 'yes', on[0]['NAME'], cur
    if f and f['ON'] == 'yes' and f['REALTIME'] == 'yes':
        return 'yes', 'Microsoft Defender Antivirus', _current(f)
    return ('no', '', '') if (d['PRODUCTS'] or f) else ('', '', '')


def _current(f):
    if not f['UPDATED']:
        return 'no' if f['STALE'] == 'yes' else ''
    return 'no' if f['STALE'] == 'yes' or time.time() - f['UPDATED'] > OLD_DAYS * 86400 else 'yes'


def report(did, secret, data, ip=''):
    """The PC's call. Answers {ok, JOBS: [{ID, WHAT}], EVERY}: what it is to start now."""
    db = connect()
    try:
        dev = agent._module_caller(db, did, secret, NAME)
        d, now, user = clean(data), int(time.time()), dev['user']
        pc = dev['name'] or 'a PC'
        row = db.execute('SELECT listed FROM av_pcs WHERE device = ?', (did,)).fetchone()
        first_word, listed = row is None, bool(row and row[0])
        news = {'threats': [], 'added': []}
        with db:
            db.execute('INSERT INTO av_pcs (device, seen, data) VALUES (?,?,?) ON CONFLICT(device) DO UPDATE SET seen = excluded.seen, data = excluded.data',
                       (did, now, json.dumps({'PRODUCTS': d['PRODUCTS'], 'DEFENDER': d['DEFENDER'], 'IP': mdm._text(ip, 64),
                                              'THREATS': 'yes' if d['THREATS'] is not None else 'no',
                                              'EXCLUSIONS': 'yes' if d['EXCLUSIONS'] is not None else 'no'})))
            # --- what was found
            if d['THREATS'] is not None:
                told = set()
                for t in d['THREATS']:
                    told.add(t['DET'])
                    is_open = 'yes' if _is_open(t) else 'no'
                    old = db.execute('SELECT status, open, why FROM av_threats WHERE device = ? AND det = ?', (did, t['DET'])).fetchone()
                    if old and old[2] == 'handled':
                        # (an administrator said it is dealt with: it stays closed unless Defender says something new)
                        is_open = 'no' if old[0] == t['STATUS'] else is_open
                    # (a file's fingerprint is kept once it was taken: later the file is gone)
                    db.execute('''INSERT INTO av_threats (device, det, threat, name, severity, category, first, seen, status, files, who, program, ran, open, hashes)
                                  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device, det) DO UPDATE SET name = excluded.name,
                                  severity = excluded.severity, category = excluded.category, seen = excluded.seen, status = excluded.status,
                                  files = excluded.files, ran = excluded.ran, open = excluded.open,
                                  hashes = CASE WHEN excluded.hashes != '[]' THEN excluded.hashes ELSE hashes END''',
                               (did, t['DET'], t['THREAT'], t['NAME'] or 'a threat', t['SEVERITY'], t['CATEGORY'], t['FIRST'] or now, now,
                                t['STATUS'], json.dumps(t['FILES']), t['WHO'], t['PROGRAM'], t['RAN'], is_open, json.dumps(t['HASHES'])))
                    if t['HASHES']:
                        _to_sandbox(t)
                    if not old:
                        mdm._event(db, user, dev, 'changed', 'its antivirus found %s (%s)' % (t['NAME'] or 'a threat', STATUS.get(t['STATUS'], 'unknown')))
                        if now - (t['FIRST'] or now) <= NEW_DAYS * 86400:
                            news['threats'].append(t)
                    elif old[1] == 'yes' and is_open == 'no':
                        db.execute("UPDATE av_threats SET closed = ?, why = 'dealt with' WHERE device = ? AND det = ?", (now, did, t['DET']))
                        mdm._event(db, user, dev, 'changed', '%s is dealt with (%s)' % (t['NAME'] or 'a threat', STATUS.get(t['STATUS'], 'unknown')))
                    elif old[1] == 'no' and is_open == 'yes':
                        db.execute("UPDATE av_threats SET closed = 0, why = '' WHERE device = ? AND det = ?", (did, t['DET']))
                # one that Defender no longer lists can no longer be open
                for det, name in db.execute("SELECT det, name FROM av_threats WHERE device = ? AND open = 'yes'", (did,)).fetchall():
                    if det not in told:
                        db.execute("UPDATE av_threats SET open = 'no', closed = ?, why = 'no longer listed by Defender' WHERE device = ? AND det = ?", (now, did, det))
                        mdm._event(db, user, dev, 'changed', '%s is no longer listed by its antivirus' % name)
                db.execute('DELETE FROM av_threats WHERE device = ? AND seen < ?', (did, now - KEEP_DAYS * 86400))
            # --- what it is told to skip (what is there at the first list is where it starts)
            if d['EXCLUSIONS'] is not None:
                have = {(k, v): gone for k, v, gone in db.execute('SELECT kind, value, gone FROM av_exclusions WHERE device = ?', (did,))}
                for k, v in d['EXCLUSIONS']:
                    if (k, v) not in have:
                        db.execute('INSERT INTO av_exclusions (device, kind, value, first, early) VALUES (?,?,?,?,?)', (did, k, v, now, 'no' if listed else 'yes'))
                    elif have[(k, v)]:
                        db.execute('UPDATE av_exclusions SET gone = 0, first = ? WHERE device = ? AND kind = ? AND value = ?', (now, did, k, v))
                    else:
                        continue
                    if listed:
                        news['added'].append((k, v))
                        mdm._event(db, user, dev, 'changed', 'its antivirus is told to skip %s (%s)' % (v, KINDS[k]))
                for (k, v), gone in have.items():
                    if not gone and (k, v) not in d['EXCLUSIONS']:
                        db.execute('UPDATE av_exclusions SET gone = ? WHERE device = ? AND kind = ? AND value = ?', (now, did, k, v))
                        mdm._event(db, user, dev, 'changed', 'its antivirus no longer skips %s' % v)
                db.execute('UPDATE av_pcs SET listed = 1 WHERE device = ?', (did,))
            # --- the scans asked for
            for j in d['JOBS']:
                state = {'started': 'started', 'failed': 'failed', 'done': 'done'}[j['STATE']]
                db.execute("UPDATE av_jobs SET state = ?, said = ?, ended = ? WHERE id = ? AND device = ? AND state IN ('given', 'started')",
                           (state, j['SAID'], now if state != 'started' else 0, j['ID'], did))
            _settle_jobs(db, did, d['DEFENDER'], now)
            give = [{'ID': i, 'WHAT': w} for i, w in db.execute("SELECT id, what FROM av_jobs WHERE device = ? AND state = 'waiting' ORDER BY id", (did,))]
            for g in give:
                db.execute("UPDATE av_jobs SET state = 'given', given = ? WHERE id = ?", (now, g['ID']))
            _facts(db, dev, d)
        if first_word:
            with db:
                mdm._event(db, user, dev, 'changed', 'its antivirus is read by its agent')
    finally:
        db.close()
    for t in news['threats']:
        _event('av-threat', user, pc, '%s on %s: %s' % (t['NAME'] or 'A threat', pc, STATUS.get(t['STATUS'], 'unknown')), 'av-threat:%s:%s' % (did, t['DET']))
    for k, v in news['added']:
        _event('av-exclusion', user, pc, 'The antivirus on %s is told to skip %s' % (pc, v), 'av-exclusion:%s:%s:%s' % (did, k, v))
    if news['threats'] or news['added']:
        try:
            _tell(dev, news['threats'], news['added'])
        except Exception:
            pass
    return {'ok': 'kept', 'JOBS': give, 'EVERY': EVERY_MINUTES}


def _settle_jobs(db, did, f, now):
    """A scan is over when Defender's own word says so; one nobody took, or that never ended, lapses."""
    for i, what, given, state in db.execute("SELECT id, what, given, state FROM av_jobs WHERE device = ? AND state IN ('given', 'started')", (did,)).fetchall():
        ended = (f or {}).get({'quick': 'QUICK', 'full': 'FULL', 'update': 'UPDATED'}[what], 0)
        if state == 'started' and ended and ended >= given - 120:
            db.execute("UPDATE av_jobs SET state = 'done', ended = ? WHERE id = ?", (ended, i))
        elif now - given > JOB_RUNS[what]:
            db.execute("UPDATE av_jobs SET state = 'failed', ended = ?, said = ? WHERE id = ?",
                       (now, 'the PC did not say that it ended' if state == 'started' else 'the PC did not say that it began', i))
    db.execute("UPDATE av_jobs SET state = 'lapsed', ended = ? WHERE device = ? AND state = 'waiting' AND asked < ?", (now, did, now - JOB_WAIT))
    db.execute('DELETE FROM av_jobs WHERE device = ? AND asked < ?', (did, now - KEEP_DAYS * 86400))


def _facts(db, dev, d=None):
    """The facts about the device that follow (for its policy). True when one of them changed."""
    did = dev['id']
    before = dict(db.execute("SELECT item, value || '|' || COALESCE(note, '') FROM posture WHERE device = ? AND item IN ('antivirus', 'signatures', 'threat')", (did,)))
    if d is not None:
        runs, name, cur = _standing(d)
        if runs:
            mdm._put(db, did, 'antivirus', runs, 'reported', name, keep=('managed',))
        if cur:
            mdm._put(db, did, 'signatures', cur, 'reported', keep=('managed',))
    names = [r[0] for r in db.execute("SELECT name FROM av_threats WHERE device = ? AND open = 'yes' ORDER BY first DESC", (did,))]
    if names or 'threat' in before or db.execute('SELECT 1 FROM av_pcs WHERE device = ?', (did,)).fetchone():
        mdm._put(db, did, 'threat', 'yes' if names else 'no', 'reported', ', '.join(names)[:80])
    after = dict(db.execute("SELECT item, value || '|' || COALESCE(note, '') FROM posture WHERE device = ? AND item IN ('antivirus', 'signatures', 'threat')", (did,)))
    return before != after


# ------------------------------------------------------------------ told to the owner

def _event(kind, user, pc, detail, key):
    """Into the security event log, which the paper trail seals."""
    try:
        import hcp_events as ev
        edb = ev.connect()
        try:
            with edb:
                ev.add(edb, int(time.time()), 'kit', kind, account=user, actor=pc, detail=detail, key=key, merge=False)
        finally:
            edb.close()
    except Exception:
        pass


def _dashboard(did=''):
    try:
        with open(os.path.join(sec.HESTIA, 'conf', 'security-dashboard.conf'), encoding='utf-8') as f:
            for line in f:
                m = re.match(r"^DOMAIN=['\"]?([a-z0-9.-]+)['\"]?\s*$", line.strip())
                if m:
                    return 'https://%s/#mdm/%s' % (m.group(1), 'd/%s/antivirus' % did if did else 'antivirus')
    except OSError:
        pass
    return ''


def _tell(dev, threats, added):
    """Emails the server's owner what was found, or what the antivirus is newly told to skip. (Replaced in tests.)"""
    import socket
    import hcp_vault as vault
    import hcp_mailtheme as mt
    pc, url = dev['name'] or 'a PC', _dashboard(dev['id'])
    lines, blocks = [], []
    if threats:
        worst = any(_is_open(t) for t in threats)
        subject = ('Threat still on %s' if worst else 'Threat found on %s') % pc
        blocks.append(mt.text('The antivirus on %s found %s.' % (pc, 'a threat' if len(threats) == 1 else '%d threats' % len(threats))))
        for t in threats[:10]:
            what = '%s (%s, %s)' % (t['NAME'] or 'a threat', CATEGORY.get(t['CATEGORY'], 'malware'), SEVERITY.get(t['SEVERITY'], 'unknown'))
            where = t['FILES'][0][:200] if t['FILES'] else 'not said'
            ex = explain(t['NAME'])
            means = ' '.join(x for x in (ex['SAYS'], ex['ABOUT'], ex['HOW'], ex['IF_RAN'] if t.get('RAN') == 'yes' else '') if x)
            lines.append('%s\n  What became of it: %s\n  Where: %s%s' % (what, STATUS.get(t['STATUS'], 'unknown'), where, '\n  What that is: ' + means if means else ''))
            blocks.append(mt.facts([('Threat', what)] + ([('What that is', means)] if means else []) + [('What became of it', STATUS.get(t['STATUS'], 'unknown')), ('Where', where)]
                                   + ([('Account', t['WHO'])] if t['WHO'] else [])))
        last = ('It is still there. The device fails its check until it is dealt with: open Windows Security on the PC, or start a full scan from the dashboard.'
                if worst else 'It was dealt with: nothing is asked of you.')
        blocks.append(mt.text(last))
        lines.append(last)
    if added:
        subject = subject if threats else 'Antivirus on %s told to skip something' % pc
        say = 'The antivirus on %s is newly told to skip:' % pc
        blocks.append(mt.text(say))
        blocks.append(mt.facts([(KINDS[k].capitalize(), v) for k, v in added[:20]]))
        hint = 'Malware often adds itself to this list. If nobody you know added it, take it off in Windows Security (Virus & threat protection, Manage settings, Exclusions) and run a full scan.'
        blocks.append(mt.text(hint, muted=True))
        lines += [say] + ['  %s: %s' % (KINDS[k], v) for k, v in added[:20]] + [hint]
    if url:
        blocks.append(mt.button('See it in the dashboard', url))
        lines.append(url)
    sender, to = 'noreply@' + socket.gethostname(), vault.owner_email()
    msg = mt.mime(sender, to, subject, '\n\n'.join(lines), mt.page(subject, blocks), sender_name='Security').as_bytes()
    subprocess.run(['/usr/sbin/sendmail', '-odi', '-f', sender, to], input=msg, timeout=60, check=False)


# ------------------------------------------------------------------ from the dashboard

def _to_sandbox(t):
    """The fingerprints of what a PC's antivirus found, handed to the malware sandbox: it asks the
    outside lists about them at its next look. (Nothing happens where the sandbox is not installed.)"""
    try:
        import hcp_sandbox as box
        box.note_pc([h['SHA256'] for h in t['HASHES']], t['NAME'])
    except Exception:
        pass


def _lookups(threats):
    """Adds to each fingerprint what the sandbox knows of it (LOOKUP)."""
    shas = [h['SHA256'] for t in threats for h in t['HASHES']]
    if not shas:
        return threats
    try:
        import hcp_sandbox as box
        said = box.pc_said(shas)
    except Exception:
        said = {}
    for t in threats:
        for h in t['HASHES']:
            h['LOOKUP'] = said.get(h['SHA256']) or {}
    return threats


# How Microsoft names what Defender finds: Type:Platform/Family.Variant!Suffix
TYPES = {
    'trojan': ('Trojan', 'a program that passes itself off as something harmless and does something else once it runs', 'high'),
    'trojandownloader': ('Downloader', 'a small program whose job is to fetch and start other malware', 'high'),
    'trojandropper': ('Dropper', 'a program that carries other malware inside it and installs it', 'high'),
    'trojanspy': ('Spy', 'a program that watches what is typed or shown and sends it away', 'high'),
    'pws': ('Password stealer', 'a program that takes saved passwords, cookies and wallets and sends them away', 'high'),
    'backdoor': ('Backdoor', 'a program that lets someone else control the PC from afar', 'high'),
    'ransom': ('Ransomware', 'a program that encrypts files and asks money for them', 'high'),
    'worm': ('Worm', 'malware that copies itself to other computers, drives or shares', 'high'),
    'virus': ('Virus', 'malware that writes itself into other files', 'high'),
    'exploit': ('Exploit', 'a file made to break into a program through a flaw in it', 'high'),
    'behavior': ('Behavior', 'not a file but something a program did that looked like an attack', 'high'),
    'virtool': ('Malware tool', 'a part used to build or hide malware', 'high'),
    'hacktool': ('Hacking tool', 'a tool made to break protections (license cracks, password dumpers); such tools are often also bundled with malware', 'medium'),
    'trojanclicker': ('Clicker', 'a program that opens pages or clicks ads in the background', 'medium'),
    'trojanproxy': ('Proxy', "a program that routes other people's traffic through the PC", 'medium'),
    'spammer': ('Spammer', 'a program that sends spam from the PC', 'medium'),
    'ddos': ('Attack tool', 'a program that uses the PC to flood other servers', 'medium'),
    'monitoringtool': ('Monitoring tool', 'a program that records what the user does; legitimate when the organization installed it, spyware when not', 'medium'),
    'remoteaccess': ('Remote access tool', 'a program for controlling the PC from afar; legitimate when you installed it, a backdoor when not', 'medium'),
    'spyware': ('Spyware', 'a program that collects what the user does without asking', 'medium'),
    'rogue': ('Fake security program', 'a program that claims to find problems to make the user pay', 'medium'),
    'misleading': ('Misleading program', 'a program that makes false claims about the PC to sell something', 'low'),
    'browsermodifier': ('Browser changer', 'a program that changes the home page, search or adds extensions without asking', 'low'),
    'settingsmodifier': ('Settings changer', 'a program that changes Windows settings without asking', 'low'),
    'adware': ('Adware', 'a program that shows ads', 'low'),
    'softwarebundler': ('Bundler', 'an installer that brings other, unasked programs along', 'low'),
    'pua': ('Unwanted program', 'not malware, but a program most people do not want (ads, bundled extras, coin miners)', 'low'),
    'puabundler': ('Unwanted bundler', 'an installer that brings unwanted programs along', 'low'),
    'puadlmanager': ('Unwanted downloader', 'a download manager that brings unwanted programs along', 'low'),
    'program': ('Unwanted program', 'a program most people do not want', 'low'),
    'app': ('Unwanted program', 'a program most people do not want', 'low'),
    'joke': ('Joke program', 'a prank: annoying, not harmful', 'low'),
    'phish': ('Phishing page', 'a page made to trick someone into giving a password', 'high'),
}
PLATFORMS = {'win32': 'a Windows program', 'win64': 'a Windows program', 'msil': 'a Windows program (.NET)', 'js': 'a JavaScript file', 'vbs': 'a VBScript file',
             'powershell': 'a PowerShell script', 'bat': 'a batch file', 'html': 'a web page', 'script': 'a script', 'o97m': 'an Office document with macros',
             'w97m': 'a Word document with macros', 'x97m': 'an Excel workbook with macros', 'xf': 'an Excel formula', 'pdf': 'a PDF', 'java': 'a Java program',
             'python': 'a Python script', 'autoit': 'an AutoIt script', 'androidos': 'an Android app', 'linux': 'a Linux program', 'macos': 'a Mac program',
             'macos_x': 'a Mac program', 'dos': 'an old DOS program', 'lnk': 'a Windows shortcut', 'php': 'a PHP script', 'perl': 'a Perl script', 'swf': 'a Flash file',
             'inf': 'an autorun file', 'wm': 'a Word macro', 'nsis': 'an installer', 'unix': 'a Unix program'}
HOWS = [('dha', 'Microsoft tracks this as part of targeted attacks by a known group: take it seriously even if it was removed.', 'high'),
        ('mtb', 'It was recognized by a model trained on how malware behaves, not by an exact match: a false alarm is possible but not likely.', ''),
        ('ml', 'It was recognized by machine learning, not by an exact match: a false alarm is possible.', ''),
        ('msr', "It was named by Microsoft's researchers.", ''),
        ('rfn', 'It is a generic name: the file looks like this family without matching one known sample.', ''),
        ('gen', 'It is a generic name: the file looks like this family without matching one known sample.', ''),
        ('cl', "It was recognized by Microsoft's cloud check.", ''),
        ('rootkit', 'It hides itself deep in Windows: removing it may need an offline scan.', 'high')]
FAMILIES = {
    'clickfix': 'ClickFix is a trick, not a file someone downloaded: a web page ("verify you are human", "fix this error") talks the user into pasting a command into Windows themselves. Ask whoever used the PC what they pasted.',
    'wacatac': 'Wacatac is the name Defender gives to many unrelated trojans it recognizes by machine learning.',
    'keygen': 'Keygen means a license-key generator for pirated software.',
    'eicar_test_file': 'This is the harmless test file every antivirus recognizes: someone tried whether the antivirus works.',
    'mimikatz': 'Mimikatz reads Windows passwords out of memory. Attackers use it after they are in: if nobody tested with it on purpose, treat the PC as broken into.',
    'cobaltstrike': 'Cobalt Strike is a remote-control kit used by attackers who are already inside. Treat the PC as broken into.',
    'meterpreter': 'Meterpreter is a remote-control kit used by attackers and testers. If nobody tested on purpose, treat the PC as broken into.',
    'emotet': 'Emotet arrives by mail, steals mail and passwords and brings other malware.',
    'qakbot': 'Qakbot steals banking data and often comes before ransomware.',
    'agenttesla': 'Agent Tesla records keystrokes and takes saved passwords.',
    'formbook': 'FormBook takes what is typed into forms and saved passwords.',
    'lummastealer': 'Lumma takes saved passwords, cookies and crypto wallets.',
    'lumma': 'Lumma takes saved passwords, cookies and crypto wallets.',
    'redline': 'RedLine takes saved passwords, cookies and crypto wallets.',
    'vidar': 'Vidar takes saved passwords, cookies and crypto wallets.',
    'coinminer': 'It uses the PC to mine cryptocurrency for someone else: slow and hot, but it steals nothing by itself.',
    'autokms': 'AutoKMS activates Windows or Office without a license.',
    'presenoker': 'Presenoker is the name for unwanted programs, often torrent clients.',
}
STEAL = ('pws', 'trojanspy', 'backdoor', 'spyware', 'remoteaccess', 'monitoringtool')


def explain(name):
    """A Defender threat name in plain words: {KIND, MEANS, WHAT, FAMILY, ABOUT, HOW, LEVEL, IF_RAN, SAYS}."""
    name = str(name or '')
    m = re.match(r'^([A-Za-z]+):([A-Za-z0-9_]+)/([^.!]+)(?:\.([^!]*))?((?:![A-Za-z0-9]+)*)$', name.strip())
    if not m:
        return {'KIND': '', 'MEANS': '', 'WHAT': '', 'FAMILY': '', 'ABOUT': '', 'HOW': '', 'LEVEL': '', 'IF_RAN': '', 'SAYS': ''}
    kind, platform, family, variant, marks = m.groups()
    title, means, level = TYPES.get(kind.lower(), (kind, 'a kind of threat this page has no words for', 'medium'))
    what = PLATFORMS.get(platform.lower(), '')
    about = FAMILIES.get(family.lower(), '')
    how = ''
    for mark, text, lvl in HOWS:
        if mark in [x.lower() for x in marks.split('!') if x]:
            how, level = text, lvl or level
            break
    if family.lower() == 'eicar_test_file':
        level = 'low'
    if kind.lower() in STEAL or family.lower() in ('mimikatz', 'cobaltstrike', 'meterpreter', 'emotet', 'qakbot', 'agenttesla', 'formbook', 'lummastealer', 'lumma', 'redline', 'vidar'):
        if_ran = 'It ran: from another device, change the passwords that were used or saved on this PC, and sign its accounts out everywhere.'
    elif kind.lower() == 'ransom':
        if_ran = 'It ran: take the PC off the network now and check its files and the shares it reaches.'
    elif level == 'high':
        if_ran = 'It ran: treat what was on the PC as seen by someone else, and run a full scan.'
    else:
        if_ran = ''
    says = '%s: %s%s.' % (title, means, ', in the form of %s' % what if what else '')
    if kind.lower() not in TYPES or family.lower() == 'eicar_test_file':
        says = ''                 # (no words for that kind; and the test file is no virus)
    return {'KIND': title, 'MEANS': means, 'WHAT': what, 'FAMILY': family, 'ABOUT': about, 'HOW': how, 'LEVEL': level, 'IF_RAN': if_ran, 'SAYS': says}


def _threat(r):
    det, name, sev, cat, first, seen, status, files, who, program, ran, is_open, closed, why, hashes = r
    try:
        files = json.loads(files or '[]')
    except ValueError:
        files = []
    try:
        hashes = [h for h in json.loads(hashes or '[]') if isinstance(h, dict) and h.get('SHA256')]
    except ValueError:
        hashes = []
    return {'EXPLAIN': explain(name), 'HASHES': hashes, 'DET': det, 'NAME': name, 'SEVERITY': SEVERITY.get(sev, 'unknown'), 'CATEGORY': CATEGORY.get(cat, 'malware'), 'FIRST': first,
            'SEEN': seen, 'STATUS': STATUS.get(status, 'unknown'), 'FILES': files, 'WHO': who, 'PROGRAM': program, 'RAN': ran,
            'OPEN': is_open, 'CLOSED': closed, 'WHY': why}


THREAT_COLS = 'det, name, severity, category, first, seen, status, files, who, program, ran, open, closed, why, hashes'


def _pc(db, dev, wanted=None):
    """One PC's antivirus, as it last told."""
    did = dev['id']
    on = (wanted if wanted is not None else agent._wanted(db, did))[NAME]
    has = db.execute('SELECT 1 FROM agent_pcs WHERE device = ?', (did,)).fetchone() is not None
    r = db.execute('SELECT seen, data FROM av_pcs WHERE device = ?', (did,)).fetchone()
    out = {'ID': did, 'USER': dev['user'], 'NAME': dev['name'] or 'PC', 'AGENT': 'yes' if has else 'no', 'WANTED': 'yes' if on else 'no',
           'SEEN': r[0] if r else 0, 'LATE': 'yes' if r and time.time() - r[0] > LATE else 'no', 'PRODUCTS': [], 'DEFENDER': None,
           'RUNS': '', 'PRODUCT': '', 'CURRENT': '', 'READS_THREATS': 'no', 'READS_EXCLUSIONS': 'no'}
    if r:
        try:
            d = json.loads(r[1] or '{}')
        except ValueError:
            d = {}
        out['PRODUCTS'], out['DEFENDER'] = d.get('PRODUCTS') or [], d.get('DEFENDER')
        out['READS_THREATS'], out['READS_EXCLUSIONS'] = d.get('THREATS', 'no'), d.get('EXCLUSIONS', 'no')
        out['RUNS'], out['PRODUCT'], out['CURRENT'] = _standing({'PRODUCTS': out['PRODUCTS'], 'DEFENDER': out['DEFENDER']})
    out['OPEN'] = db.execute("SELECT COUNT(*) FROM av_threats WHERE device = ? AND open = 'yes'", (did,)).fetchone()[0]
    out['FOUND'] = db.execute('SELECT COUNT(*) FROM av_threats WHERE device = ? AND first > ?', (did, int(time.time()) - 30 * 86400)).fetchone()[0]
    out['SKIPS'] = db.execute('SELECT COUNT(*) FROM av_exclusions WHERE device = ? AND gone = 0', (did,)).fetchone()[0]
    return out


def of_device(user, did):
    """One PC: how its antivirus stands, what it found, what it skips, and the scans asked for."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        out = _pc(db, dev)
        out['FITS'] = 'yes' if agent.fits(dev) else 'no'
        out['THREATS'] = _lookups([_threat(r) for r in db.execute('SELECT %s FROM av_threats WHERE device = ? ORDER BY first DESC LIMIT 200' % THREAT_COLS, (did,))])
        out['EXCLUSIONS'] = [{'KIND': k, 'WHAT': KINDS.get(k, k), 'VALUE': v, 'FIRST': f, 'GONE': g, 'EARLY': e}
                             for k, v, f, g, e in db.execute('SELECT kind, value, first, gone, early FROM av_exclusions WHERE device = ? ORDER BY gone != 0, first DESC LIMIT 500', (did,))]
        out['JOBS'] = [{'ID': i, 'WHAT': w, 'SAYS': JOBS.get(w, w), 'ACTOR': a, 'ASKED': asked, 'ENDED': ended, 'STATE': st, 'SAID': said}
                       for i, w, a, asked, ended, st, said in db.execute('SELECT id, what, actor, asked, ended, state, said FROM av_jobs WHERE device = ? ORDER BY id DESC LIMIT 20', (did,))]
        out['EVERY'] = EVERY_MINUTES
        return out
    finally:
        db.close()


def overview(user=''):
    """Every computer of the organization: its antivirus, what was found lately, what is skipped; and this server's own."""
    db = connect()
    try:
        where, args = ("WHERE state != 'retired' AND user = ?", (mdm._user(user),)) if user else ("WHERE state != 'retired'", ())
        pcs, others, names = [], [], {}
        for dev in mdm._rows(db, where, args):
            names[dev['id']] = (dev['name'] or 'PC', dev['user'])
            if agent.fits(dev):
                pcs.append(_pc(db, dev))
            elif dev['kind'] == 'computer' and dev['ownership'] != 'byod':
                # a Mac or a Linux computer: what its computer check read
                p = dict(db.execute("SELECT item, value || '|' || COALESCE(note, '') FROM posture WHERE device = ? AND item IN ('antivirus', 'signatures')", (dev['id'],)))
                runs, _, name = (p.get('antivirus') or '|').partition('|')
                others.append({'ID': dev['id'], 'USER': dev['user'], 'NAME': dev['name'] or 'Computer', 'PLATFORM': dev['platform'],
                               'RUNS': runs, 'PRODUCT': name, 'CURRENT': (p.get('signatures') or '|').partition('|')[0]})
        ids = list(names)
        marks = ','.join('?' * len(ids)) or "''"
        since = int(time.time()) - 90 * 86400
        threats = []
        for r in db.execute('SELECT device, %s FROM av_threats WHERE device IN (%s) AND (first > ? OR open = \'yes\') ORDER BY open = \'yes\' DESC, first DESC LIMIT 300'
                            % (THREAT_COLS, marks), ids + [since]):
            threats.append(dict(_threat(r[1:]), ID=r[0], PC=names[r[0]][0], USER=names[r[0]][1]))
        _lookups(threats)
        skips = [{'ID': d, 'PC': names[d][0], 'USER': names[d][1], 'KIND': k, 'WHAT': KINDS.get(k, k), 'VALUE': v, 'FIRST': f, 'EARLY': e}
                 for d, k, v, f, e in db.execute("SELECT device, kind, value, first, early FROM av_exclusions WHERE device IN (%s) AND gone = 0 ORDER BY early = 'yes', first DESC LIMIT 500" % marks, ids)]
        out = {'PCS': pcs, 'OTHERS': others, 'THREATS': threats, 'EXCLUSIONS': skips, 'OLD_DAYS': OLD_DAYS, 'EVERY': EVERY_MINUTES}
    finally:
        db.close()
    if not user:
        out['SERVER'] = server()
    return out


def scan(user, did, what, actor=''):
    """Asks the PC for a quick scan, a full scan or new definitions: it starts at its next call."""
    if what not in JOBS:
        raise Fail(sec.E_ARGS, 'quick, full or update')
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        if not agent.fits(dev):
            raise Fail(sec.E_INVALID, "this is for a Windows PC of the organization's own")
        if not db.execute('SELECT 1 FROM agent_pcs WHERE device = ?', (did,)).fetchone():
            raise Fail(sec.E_INVALID, 'the agent is not set up on this PC (Devices, the PC, Agent)')
        if not agent._wanted(db, did)[NAME]:
            raise Fail(sec.E_INVALID, 'antivirus is not switched on for this PC (Devices, the PC, Agent)')
        r = db.execute('SELECT data FROM av_pcs WHERE device = ?', (did,)).fetchone()
        if not r:
            raise Fail(sec.E_INVALID, 'the PC has not told of its antivirus yet: it does at its next call')
        f = (json.loads(r[0] or '{}') or {}).get('DEFENDER')
        if not f or f.get('ON') != 'yes':
            raise Fail(sec.E_INVALID, 'Microsoft Defender is not the antivirus that runs on this PC: a scan can only be asked of Defender')
        if db.execute("SELECT 1 FROM av_jobs WHERE device = ? AND what = ? AND state IN ('waiting', 'given', 'started')", (did, what)).fetchone():
            raise Fail(sec.E_INVALID, '%s asked for already' % ASKED[what])
        with db:
            cur = db.execute('INSERT INTO av_jobs (device, what, actor, asked) VALUES (?,?,?,?)', (did, what, mdm._text(actor, 40), int(time.time())))
            mdm._event(db, dev['user'], dev, 'changed', 'its antivirus was asked for %s' % JOBS[what], actor)
        return {'ok': '%s asked for: the PC starts it at its next call, within %d minutes.' % (ASKED[what], EVERY_MINUTES), 'JOB': cur.lastrowid}
    finally:
        db.close()


def handled(user, did, det, actor=''):
    """An administrator says a threat that still shows as there is dealt with."""
    db = connect()
    try:
        dev = mdm._one(db, mdm._user(user), did)
        r = db.execute("SELECT name FROM av_threats WHERE device = ? AND det = ? AND open = 'yes'", (did, str(det))).fetchone()
        if not r:
            raise Fail(sec.E_NOTEXIST, 'no such threat still open')
        with db:
            db.execute("UPDATE av_threats SET open = 'no', closed = ?, why = 'handled' WHERE device = ? AND det = ?", (int(time.time()), did, str(det)))
            mdm._event(db, dev['user'], dev, 'changed', '%s was marked as dealt with' % r[0], actor)
            _facts(db, dev)
    finally:
        db.close()
    _event('av-handled', dev['user'], dev['name'] or 'a PC', '%s on %s was marked as dealt with by %s' % (r[0], dev['name'] or 'a PC', actor or 'an administrator'),
           'av-handled:%s:%s' % (did, det))
    return {'ok': 'Marked as dealt with.'}


def left(db, did):
    """The module was switched off for a PC, or the PC is gone: nothing of it stays open."""
    db.execute("UPDATE av_threats SET open = 'no', closed = ?, why = 'no longer watched' WHERE device = ? AND open = 'yes'", (int(time.time()), did))
    db.execute("UPDATE av_jobs SET state = 'lapsed' WHERE device = ? AND state IN ('waiting', 'given', 'started')", (did,))
    db.execute("DELETE FROM posture WHERE device = ? AND item = 'threat'", (did,))
    db.execute('DELETE FROM av_pcs WHERE device = ?', (did,))


# ------------------------------------------------------------------ this server's own (ClamAV, which reads the mail)

def _run(*cmd):
    try:
        r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=20)
        return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ''


def _caught(days=30, most=200):
    """Mail refused for what it carried, from Exim's reject log."""
    out, since = [], time.time() - days * 86400
    files = sorted(glob.glob(CLAM_LOGS), key=lambda p: os.path.getmtime(p), reverse=True)
    for path in files[:12]:
        try:
            if os.path.getmtime(path) < since:
                break
            with (gzip.open(path, 'rt', encoding='utf-8', errors='replace') if path.endswith('.gz') else open(path, encoding='utf-8', errors='replace')) as f:
                for line in f:
                    m = re.search(r'contains a virus \(([^)]{1,120})\)', line)
                    if not m:
                        continue
                    try:
                        ts = int(time.mktime(time.strptime(line[:19], '%Y-%m-%d %H:%M:%S')))
                    except ValueError:
                        continue
                    if ts < since:
                        continue
                    frm = re.search(r' F=<([^>]{0,200})>', line)
                    ip = re.search(r' \[([0-9a-fA-F.:]{3,45})\]', line)
                    out.append({'TIME': ts, 'NAME': m.group(1), 'FROM': frm.group(1) if frm else '', 'IP': ip.group(1) if ip else ''})
        except OSError:
            continue
    out.sort(key=lambda c: c['TIME'], reverse=True)
    return out[:most], len(out)


def server():
    """This server's ClamAV: whether it runs, how old its definitions are, whether it reads the mail, what it caught."""
    if not os.path.isdir(CLAM_DATA):
        return {'INSTALLED': 'no'}
    newest = 0
    for name in ('daily.cld', 'daily.cvd'):
        try:
            newest = max(newest, int(os.path.getmtime(os.path.join(CLAM_DATA, name))))
        except OSError:
            pass
    said = _run('clamdscan', '--version') or _run('clamscan', '--version')
    m = re.match(r'ClamAV ([0-9.]+)/(\d+)/(.+)$', said)
    built = 0
    if m:
        try:
            built = int(time.mktime(time.strptime(m.group(3).strip(), '%a %b %d %H:%M:%S %Y')))
        except ValueError:
            built = 0
    mail = 'no'
    try:
        with open('/etc/exim4/exim4.conf.template', encoding='utf-8', errors='replace') as f:
            mail = 'yes' if re.search(r'^\s*CLAMD\s*=\s*yes', f.read(), re.M) else 'no'
    except OSError:
        mail = ''
    made = built or newest
    caught, count = _caught()
    return {'INSTALLED': 'yes', 'VERSION': m.group(1) if m else '', 'DEFINITIONS': m.group(2) if m else '', 'MADE': made, 'FETCHED': newest,
            'AGE_DAYS': int((time.time() - made) // 86400) if made else -1, 'OLD': 'yes' if made and time.time() - made > OLD_DAYS * 86400 else 'no',
            'DAEMON': 'yes' if _run('systemctl', 'is-active', 'clamav-daemon') == 'active' else 'no',
            'UPDATER': 'yes' if _run('systemctl', 'is-active', 'clamav-freshclam') == 'active' else 'no',
            'UPDATER_ENABLED': 'yes' if _run('systemctl', 'is-enabled', 'clamav-freshclam') == 'enabled' else 'no',
            'MAIL': mail, 'CAUGHT': caught, 'CAUGHT_COUNT': count, 'DAYS': 30}
