"""Mail apps that set themselves up (v-manage-mail-setup).

Someone types an address and a password into Thunderbird, eM Client, Outlook or an Apple device,
and the app finds the servers by itself. The answers come from the JMAP proxy (mailsetup.py) on
every name of a mail domain's webmail; this keeps the names the apps ask at in place. Those two
names answer the settings files only: no sign-in page, no /setup/ page, nothing else of the webmail.

  DNS            autoconfig.<domain> and autodiscover.<domain> where mail.<domain> is (the same A,
                 AAAA or CNAME records), unless the domain has a certificate that is not Let's
                 Encrypt's (it would not name them); and SRV records: _autodiscover._tcp (Outlook),
                 _imaps._tcp and _submission._tcp (RFC 6186). In zones Hestia holds, and in a
                 Cloudflare zone the server's token may edit when Hestia holds none (not one the
                 kit's Cloudflare sync keeps: that one follows Hestia's zone). Only names that
                 have no record of their own. Added when the mail domain or its DNS zone is added
                 (the fork's v-add-mail-domain and v-add-dns-domain), and every hour.
  webmail        MAIL_SETUP_NAMES='yes' in hestia.conf: the webmail's server block also answers on
                 the two names (the fork's add_webmail_config), where its template lets through
                 the settings files only (make-templates.py). A configuration written before the
                 template did that is rebuilt.
  certificate    the mail domain's Let's Encrypt certificate also names those of the two that public
                 DNS sends where mail.<domain> goes (the fork's v-add-letsencrypt-domain); asked for
                 again at most once a day while one is missing from it

Only mail domains whose webmail is MailCraft (CLIENT): its template is the one that answers the
apps. Others (Roundcube, a client of their own) are left as they are, their DNS zones untouched.

What it added to DNS (here and at Cloudflare) is kept in STATE_FILE: disable takes away only
those records.
"""
import glob
import json
import os
import re
import subprocess
import time

HESTIA = '/usr/local/hestia'
HOME = '/home'
MARK = '/var/lib/hestia-mail-shares/mail-setup'
STATE_FILE = '/var/lib/hestia-mail-shares/mail-setup.json'
NAMES = ('autoconfig', 'autodiscover')
CLIENT = 'mailcraft'
GATE = '$setup_only'         # in the webmail's nginx template: the two names answer the settings files only
# name, weight port (target: mail.<domain>), as Hestia keeps SRV values (the priority apart: 0)
SRV = (('_autodiscover._tcp', '0 443'), ('_imaps._tcp', '1 993'), ('_submission._tcp', '1 587'))
RETRY = 86400
CF_EVERY = 6 * 3600          # a domain's Cloudflare zone is looked at this often (at once when it is named)
RESOLVER = '1.1.1.1'
ADDRESS = re.compile(r'[0-9a-fA-F.:]+')


def kv(line):
    return dict(re.findall(r"(\w+)='([^']*)'", line))


def rows(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return [kv(l) for l in f if l.strip()]
    except OSError:
        return []


def hestia_conf():
    try:
        with open(HESTIA + '/conf/hestia.conf', encoding='utf-8', errors='replace') as f:
            return dict(re.findall(r"^([A-Z_]+)='([^']*)'", f.read(), re.M))
    except OSError:
        return {}


def run(args, timeout=120):
    done = subprocess.run([HESTIA + '/bin/' + args[0]] + [str(a) for a in args[1:]], capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise RuntimeError((done.stdout + done.stderr).strip()[:300] or 'exit code %d' % done.returncode)
    return done.stdout


def load_state():
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(st):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE + '.new', 'w', encoding='utf-8') as f:
        json.dump(st, f, indent=1, sort_keys=True)
    os.chmod(STATE_FILE + '.new', 0o600)
    os.replace(STATE_FILE + '.new', STATE_FILE)


def zones():
    """{zone: owner} of the DNS zones Hestia holds."""
    out = {}
    for path in glob.glob(HESTIA + '/data/users/*/dns.conf'):
        owner = os.path.basename(os.path.dirname(path))
        for z in rows(path):
            if z.get('DOMAIN') and z.get('SUSPENDED') != 'yes':
                out[z['DOMAIN'].lower()] = owner
    return out


def mail_domains():
    out = []
    for path in sorted(glob.glob(HESTIA + '/data/users/*/mail.conf')):
        user = os.path.basename(os.path.dirname(path))
        for d in rows(path):
            domain = (d.get('DOMAIN') or '').lower()
            if domain and d.get('SUSPENDED') != 'yes' and d.get('WEBMAIL') == CLIENT:
                out.append({'user': user, 'domain': domain, 'webmail': d.get('WEBMAIL', ''),
                            'ssl': d.get('SSL') == 'yes', 'le': d.get('LETSENCRYPT') == 'yes'})
    return out


def zone_of(domain, held):
    return max((z for z in held if domain == z or domain.endswith('.' + z)), key=len, default=None)


def _sub(domain, zone):
    return domain[:-len(zone) - 1] if domain != zone else ''


def _name(base, sub):
    return '.'.join(x for x in (base, sub) if x) or '@'


def wanted(domain, zone, recs, le):
    """The records DOMAIN's zone should get: [(record, type, value, priority)]."""
    sub = _sub(domain, zone)
    taken = {r.get('RECORD') for r in recs}
    out = []
    if le:
        mail = [r for r in recs if r.get('RECORD') == _name('mail', sub) and r.get('TYPE') in ('A', 'AAAA', 'CNAME')]
        for n in NAMES:
            if _name(n, sub) in taken:
                continue
            for r in mail:
                out.append((_name(n, sub), r['TYPE'], r.get('VALUE', ''), ''))
    target = 'mail.%s.' % domain
    for n, wp in SRV:
        rec = _name(n, sub)
        if not any(r.get('RECORD') == rec and r.get('TYPE') == 'SRV' for r in recs):
            out.append((rec, 'SRV', '%s %s' % (wp, target), '0'))
    return out


def names_ok(m):
    """Whether autoconfig. and autodiscover. are added for a mail domain: its webmail answers on
    them, and its certificate is Let's Encrypt's or there is none yet (the first one asked for
    then names them). A certificate from elsewhere would not: the apps would be warned."""
    return bool(m['webmail']) and (m['le'] or not m['ssl'])


def lookup_srv(name):
    """Whether public DNS has an SRV record at NAME (None when it could not be asked)."""
    try:
        done = subprocess.run(['dig', '+short', '+time=3', '+tries=1', 'SRV', name, '@' + RESOLVER],
                              capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return bool(done.stdout.strip())


def by_hand(domain, look=None, look_srv=None):
    """What to add at a DNS host Hestia doesn't hold: all of it, or with LOOK and LOOK_SRV only
    what public DNS doesn't have yet."""
    out = ['%s.%s. CNAME mail.%s.' % (n, domain, domain) for n in NAMES
           if not (look and look('%s.%s' % (n, domain)))]
    return out + ['%s.%s. SRV 0 %s mail.%s.' % (n, domain, wp, domain) for n, wp in SRV
                  if not (look_srv and look_srv('%s.%s' % (n, domain)))]


def _cloudflare_zone(cf, tok, domain):
    """The Cloudflare zone DOMAIN is in when the server's token may edit its records and the
    kit's sync doesn't keep it, else None."""
    linked = set(cf.read_zones())
    labels = domain.split('.')
    for i in range(len(labels) - 1):
        name = '.'.join(labels[i:])
        if name in linked:
            return None
        found = cf.api(tok, 'GET', '/zones', params={'name': name}).get('result') or []
        if found:
            z = found[0]
            return z if '#dns_records:edit' in (z.get('permissions') or []) else None
    return None


def cloudflare_add(m, st, now, force, log, cf=None):
    """A mail domain whose DNS Hestia doesn't hold: when it is in a Cloudflare zone the server's
    token may edit, the records are added there (DNS only, never proxied). Nothing that is there
    is changed or taken away, and a name with a record of its own is left alone. Returns how
    many were added; what was added is kept in ST for disable."""
    domain = m['domain']
    if not force and now - float((st.get('cf_checked') or {}).get(domain) or 0) < CF_EVERY:
        return 0
    try:
        if cf is None:
            import hcp_cloudflare as cf
        tok, _conf = cf.token()
    except Exception:
        return 0            # no Cloudflare token on this server
    st.setdefault('cf_checked', {})[domain] = now
    try:
        zone = _cloudflare_zone(cf, tok, domain)
        if not zone:
            return 0
        have = cf.api_all(tok, '/zones/%s/dns_records' % zone['id'])
    except Exception as e:
        log('%s: Cloudflare could not be asked: %s' % (domain, str(e)[:200]))
        return 0
    names = {str(r.get('name') or '').lower() for r in have}
    srv = {str(r.get('name') or '').lower() for r in have if r.get('type') == 'SRV'}
    target = 'mail.' + domain
    if target not in names:
        return 0            # mail.<domain> is not in that zone: its mail is not set up there
    note = 'Mail apps set themselves up (HestiaCP kit, v-manage-mail-setup)'
    todo = []
    if names_ok(m):
        todo += [{'type': 'CNAME', 'name': '%s.%s' % (n, domain), 'content': target, 'proxied': False, 'ttl': 1, 'comment': note}
                 for n in NAMES if '%s.%s' % (n, domain) not in names]
    for n, wp in SRV:
        if '%s.%s' % (n, domain) not in srv:
            weight, port = wp.split()
            todo.append({'type': 'SRV', 'name': '%s.%s' % (n, domain), 'ttl': 1, 'comment': note,
                         'data': {'priority': 0, 'weight': int(weight), 'port': int(port), 'target': target}})
    added = 0
    for rec in todo:
        try:
            r = cf.api(tok, 'POST', '/zones/%s/dns_records' % zone['id'], body=rec).get('result') or {}
        except Exception as e:
            log('%s: %s %s could not be added at Cloudflare: %s' % (domain, rec['name'], rec['type'], str(e)[:200]))
            continue
        kept = st.setdefault('cloudflare', {}).setdefault(zone['name'], {'id': zone['id'], 'records': []})
        kept['records'].append([r.get('id') or '', rec['name'], rec['type']])
        added += 1
        log('%s: %s %s added at Cloudflare (zone %s)' % (domain, rec['name'], rec['type'], zone['name']))
    return added


def cloudflare_remove(st, log, cf=None):
    """Takes away the records cloudflare_add made (those still of the same name and type)."""
    kept = st.get('cloudflare') or {}
    if not kept:
        return 0
    try:
        if cf is None:
            import hcp_cloudflare as cf
        tok, _conf = cf.token()
    except Exception:
        return 0
    removed = 0
    for zname, z in sorted(kept.items()):
        for rid, name, rtype in z.get('records') or []:
            try:
                cur = cf.api(tok, 'GET', '/zones/%s/dns_records/%s' % (z['id'], rid)).get('result') or {}
                if str(cur.get('name') or '').lower() == name and cur.get('type') == rtype:
                    cf.api(tok, 'DELETE', '/zones/%s/dns_records/%s' % (z['id'], rid))
                    removed += 1
            except Exception as e:
                log('%s: %s %s could not be taken away at Cloudflare: %s' % (zname, name, rtype, str(e)[:200]))
    st['cloudflare'] = {}
    return removed


def lookup(name):
    """The addresses public DNS gives NAME (A and AAAA, after any CNAME)."""
    found = set()
    for t in ('A', 'AAAA'):
        try:
            done = subprocess.run(['dig', '+short', '+time=3', '+tries=1', t, name, '@' + RESOLVER],
                                  capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        found |= {x.strip() for x in done.stdout.splitlines() if ADDRESS.fullmatch(x.strip() or '-') and any(c in x for c in '.:')}
    return found


def pointing(domain, look=lookup):
    """Those of autoconfig. and autodiscover.DOMAIN that public DNS sends where mail.DOMAIN goes."""
    mail = look('mail.' + domain)
    if not mail:
        return []
    return ['%s.%s' % (n, domain) for n in NAMES if look('%s.%s' % (n, domain)) == mail]


def cert_names(user, domain):
    crt = '%s/%s/conf/mail/%s/ssl/%s.crt' % (HOME, user, domain, domain)
    try:
        done = subprocess.run(['openssl', 'x509', '-noout', '-ext', 'subjectAltName', '-in', crt],
                              capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {x.lower() for x in re.findall(r'DNS:([^,\s]+)', done.stdout)}


def served(user, domain):
    """Whether the webmail's configuration answers on the two names."""
    for path in glob.glob('%s/%s/conf/mail/%s/*.conf' % (HOME, user, domain)):
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                if 'autoconfig.' + domain in f.read():
                    return True
        except OSError:
            pass
    return False


def _has(path, text):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return text in f.read()
    except OSError:
        return False


def wide_open(user, domain):
    """Whether the two names still open all of the webmail (the sign-in page with it): an nginx
    configuration written before the template kept them to the settings files. Only once the
    template does: a rebuild from an older one would change nothing."""
    if not any(_has(p, GATE) for p in glob.glob(HESTIA + '/data/templates/mail/nginx/*%s.*tpl' % CLIENT)):
        return False
    return any(_has(p, 'autoconfig.' + domain) and not _has(p, GATE)
               for p in glob.glob('%s/%s/conf/mail/%s/nginx*.conf' % (HOME, user, domain)))


def _record_id(owner, zone, rec, rtype, value):
    best = ''
    for r in rows('%s/data/users/%s/dns/%s.conf' % (HESTIA, owner, zone)):
        if r.get('RECORD') == rec and r.get('TYPE') == rtype and r.get('VALUE', '').rstrip('.') == value.rstrip('.'):
            if r.get('ID', '').isdigit() and (not best or int(r['ID']) > int(best)):
                best = r['ID']
    return best


def is_on():
    return os.path.exists(MARK)


def status(look=lookup, now=None, look_srv=lookup_srv):
    on = is_on() and hestia_conf().get('MAIL_SETUP_NAMES') == 'yes'
    held = zones()
    st = load_state()
    out = []
    for m in mail_domains():
        domain = m['domain']
        row = {'DOMAIN': domain, 'USER': m['user'], 'WEBMAIL': 'yes' if m['webmail'] else 'no',
               'LETSENCRYPT': 'yes' if m['le'] else 'no'}
        zone = zone_of(domain, held)
        if zone is None:
            row['DNS'] = 'elsewhere'
            row['ADD_BY_HAND'] = by_hand(domain, look, look_srv)    # what public DNS doesn't have yet
            at = [z for z, k in (st.get('cloudflare') or {}).items() if any(n == domain or n.endswith('.' + domain) for _i, n, _t in k.get('records') or [])]
            if at:
                row['CLOUDFLARE'] = at[0]
        else:
            row['DNS'] = 'here'
            row['MISSING'] = ['%s %s' % (r[0], r[1]) for r in wanted(domain, zone, rows('%s/data/users/%s/dns/%s.conf' % (HESTIA, held[zone], zone)), names_ok(m))]
        if m['webmail']:
            row['SERVED'] = 'yes' if served(m['user'], domain) else 'no'
        if m['le'] and m['webmail']:
            names = cert_names(m['user'], domain)
            row['CERTIFICATE'] = ' '.join(n for n in ('%s.%s' % (x, domain) for x in NAMES) if n in names) or 'neither name'
        tried = (st.get('tried') or {}).get(domain)
        if tried:
            row['LAST_REQUEST'] = time.strftime('%Y-%m-%d %H:%M', time.localtime(tried))
        out.append(row)
    return {'ON': 'yes' if on else 'no', 'DOMAINS': out}


def _reload_web(conf):
    for cmd, key in (('v-restart-proxy', 'PROXY_SYSTEM'), ('v-restart-web', 'WEB_SYSTEM')):
        if conf.get(key):
            try:
                run([cmd])
            except (RuntimeError, OSError, subprocess.TimeoutExpired):
                pass


def _rebuild_webmail(m):
    run(['v-rebuild-mail-domain', m['user'], m['domain'], 'no'], timeout=300)


def apply(only='', log=print, look=lookup, now=None):
    """Bring DNS, the webmail's names and the certificates in line (a no-op while it is off)."""
    if not is_on():
        return {'ON': 'no'}
    now = now or time.time()
    conf = hestia_conf()
    if conf.get('MAIL_SETUP_NAMES') != 'yes':
        run(['v-change-sys-config-value', 'MAIL_SETUP_NAMES', 'yes'])
        conf['MAIL_SETUP_NAMES'] = 'yes'
        log('MAIL_SETUP_NAMES set in hestia.conf')
    held = zones()
    st = load_state()
    st.setdefault('added', {})
    st.setdefault('tried', {})
    added = rebuilt = asked = 0
    reload_needed = False
    for m in mail_domains():
        domain = m['domain']
        if only and domain != only:
            continue
        zone = zone_of(domain, held)
        if zone is not None:
            owner = held[zone]
            recs = rows('%s/data/users/%s/dns/%s.conf' % (HESTIA, owner, zone))
            todo = wanted(domain, zone, recs, names_ok(m))
            for i, (rec, rtype, value, prio) in enumerate(todo):
                last = i == len(todo) - 1
                try:
                    run(['v-add-dns-record', owner, zone, rec, rtype, value, prio, '', 'yes' if last else 'no'])
                except RuntimeError as e:
                    log('%s: %s %s could not be added: %s' % (domain, rec, rtype, e))
                    continue
                rid = _record_id(owner, zone, rec, rtype, value)
                if rid:
                    st['added'].setdefault(owner + '/' + zone, []).append([rid, rec, rtype])
                added += 1
                log('%s: %s %s added' % (domain, rec, rtype))
        else:
            added += cloudflare_add(m, st, now, bool(only), log)
        if m['webmail'] and (not served(m['user'], domain) or wide_open(m['user'], domain)):
            try:
                _rebuild_webmail(m)
                rebuilt += 1
                reload_needed = True
                log('%s: autoconfig. and autodiscover. answer the mail apps\' settings files, and nothing else' % domain)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                log('%s: the webmail could not be rebuilt: %s' % (domain, e))
        if m['le'] and m['ssl'] and m['webmail']:
            here = pointing(domain, look)
            missing = [n for n in here if n not in cert_names(m['user'], domain)]
            if missing and now - float(st['tried'].get(domain) or 0) >= RETRY:
                st['tried'][domain] = now
                save_state(st)
                try:
                    run(['v-add-letsencrypt-domain', m['user'], domain, '', 'yes'], timeout=600)
                    asked += 1
                    log('%s: certificate asked for again, now with %s' % (domain, ', '.join(missing)))
                except (RuntimeError, subprocess.TimeoutExpired) as e:
                    log('%s: the certificate could not be renewed (tried again in a day): %s' % (domain, str(e)[:200]))
    if reload_needed:
        _reload_web(conf)
    save_state(st)
    return {'ON': 'yes', 'RECORDS_ADDED': added, 'WEBMAIL_REBUILT': rebuilt, 'CERTIFICATES_ASKED': asked}


def enable(log=print):
    os.makedirs(os.path.dirname(MARK), exist_ok=True)
    with open(MARK, 'w') as f:
        f.write('on\n')
    return apply(log=log)


def disable(log=print):
    """Off: the names out of the webmail, the records it added taken away. Certificates keep the
    names until they are renewed."""
    # the setting first, the mark after: a new server turns it on from MAIL_SETUP_NAMES='yes'
    # without the mark (reapply.py), and must not see that in between
    conf = hestia_conf()
    if conf.get('MAIL_SETUP_NAMES') != 'no':
        run(['v-change-sys-config-value', 'MAIL_SETUP_NAMES', 'no'])
    if os.path.exists(MARK):
        os.remove(MARK)
    st = load_state()
    removed = rebuilt = 0
    for key, recs in sorted((st.get('added') or {}).items()):
        owner, zone = key.split('/', 1)
        now = {r.get('ID'): r for r in rows('%s/data/users/%s/dns/%s.conf' % (HESTIA, owner, zone))}
        ids = [rid for rid, rec, rtype in recs if rid in now and now[rid].get('RECORD') == rec and now[rid].get('TYPE') == rtype]
        for i, rid in enumerate(ids):
            try:
                run(['v-delete-dns-record', owner, zone, rid, 'yes' if i == len(ids) - 1 else 'no'])
                removed += 1
            except RuntimeError as e:
                log('%s: record %s could not be taken away: %s' % (zone, rid, e))
    st['added'] = {}
    removed += cloudflare_remove(st, log)
    save_state(st)
    reload_needed = False
    for m in mail_domains():
        if m['webmail'] and served(m['user'], m['domain']):
            try:
                _rebuild_webmail(m)
                rebuilt += 1
                reload_needed = True
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                log('%s: the webmail could not be rebuilt: %s' % (m['domain'], e))
    if reload_needed:
        _reload_web(conf)
    return {'ON': 'no', 'RECORDS_REMOVED': removed, 'WEBMAIL_REBUILT': rebuilt}


def test():
    import tempfile
    global HESTIA, HOME, MARK, STATE_FILE
    t = tempfile.mkdtemp()
    HESTIA, HOME = t + '/hestia', t + '/home'
    MARK, STATE_FILE = t + '/state/mail-setup', t + '/state/mail-setup.json'
    os.makedirs(HESTIA + '/data/users/alice/dns')
    os.makedirs(HESTIA + '/conf')
    with open(HESTIA + '/data/users/alice/dns.conf', 'w') as f:
        f.write("DOMAIN='example.com' SUSPENDED='no'\n")
    with open(HESTIA + '/data/users/alice/mail.conf', 'w') as f:
        f.write("DOMAIN='example.com' WEBMAIL='mailcraft' SSL='yes' LETSENCRYPT='yes' SUSPENDED='no'\n"
                "DOMAIN='sub.example.com' WEBMAIL='mailcraft' SSL='no' LETSENCRYPT='no' SUSPENDED='no'\n"
                "DOMAIN='other.org' WEBMAIL='mailcraft' SUSPENDED='no'\n"
                "DOMAIN='customer.net' WEBMAIL='roundcube' SSL='yes' LETSENCRYPT='yes' SUSPENDED='no'\n")
    with open(HESTIA + '/data/users/alice/dns/example.com.conf', 'w') as f:
        f.write("ID='1' RECORD='mail' TYPE='A' VALUE='203.0.113.5'\n"
                "ID='2' RECORD='autodiscover' TYPE='CNAME' VALUE='elsewhere.net.'\n"
                "ID='3' RECORD='_imaps._tcp' TYPE='SRV' PRIORITY='0' VALUE='1 993 mail.example.com.'\n"
                "ID='4' RECORD='mail.sub' TYPE='A' VALUE='203.0.113.5'\n")
    held = zones()
    assert zone_of('sub.example.com', held) == 'example.com' and zone_of('other.org', held) is None
    recs = rows(HESTIA + '/data/users/alice/dns/example.com.conf')
    w = wanted('example.com', 'example.com', recs, True)
    assert ('autoconfig', 'A', '203.0.113.5', '') in w, w
    assert not any(r[0] == 'autodiscover' for r in w), 'a name with a record of its own is left alone'
    assert not any(r[0] == '_imaps._tcp' for r in w)
    assert ('_submission._tcp', 'SRV', '1 587 mail.example.com.', '0') in w
    assert ('_autodiscover._tcp', 'SRV', '0 443 mail.example.com.', '0') in w
    ws = wanted('sub.example.com', 'example.com', recs, False)
    assert not any(r[1] in ('A', 'CNAME') for r in ws), 'no names without a Let\'s Encrypt certificate'
    assert ('_imaps._tcp.sub', 'SRV', '1 993 mail.sub.example.com.', '0') in ws
    assert 'autoconfig.other.org. CNAME mail.other.org.' in by_hand('other.org')
    addr = {'mail.example.com': {'203.0.113.5'}, 'autoconfig.example.com': {'203.0.113.5'},
            'autodiscover.example.com': {'198.51.100.7'}}
    assert pointing('example.com', lambda n: addr.get(n, set())) == ['autoconfig.example.com']
    assert pointing('nothing.test', lambda n: set()) == []
    assert _record_id('alice', 'example.com', '_imaps._tcp', 'SRV', '1 993 mail.example.com') == '3'
    assert apply(log=lambda *_: None) == {'ON': 'no'}
    s = status(look=lambda n: set(), look_srv=lambda n: False)
    assert s['ON'] == 'no' and {r['DOMAIN']: r['DNS'] for r in s['DOMAINS']} == {'example.com': 'here', 'sub.example.com': 'here', 'other.org': 'elsewhere'}
    assert 'autoconfig A' in s['DOMAINS'][0]['MISSING']
    assert 'customer.net' not in [m['domain'] for m in mail_domains()], 'other webmail clients are left alone'
    md = {m['domain']: m for m in mail_domains()}
    assert names_ok(md['example.com']) and names_ok(md['sub.example.com']), 'Let\'s Encrypt, or no certificate yet'
    assert not names_ok(dict(md['example.com'], le=False)), 'a certificate from elsewhere would not name them'
    conf = HOME + '/alice/conf/mail/example.com'
    os.makedirs(conf)
    os.makedirs(HESTIA + '/data/templates/mail/nginx')
    with open(conf + '/nginx.ssl.conf', 'w') as f:
        f.write('server_name webmail.example.com mail.example.com autoconfig.example.com autodiscover.example.com;\n')
    with open(conf + '/apache2.conf', 'w') as f:
        f.write('ServerAlias mail.example.com autoconfig.example.com\n')
    assert served('alice', 'example.com') and not wide_open('alice', 'example.com'), 'an older template: a rebuild would change nothing'
    with open(HESTIA + '/data/templates/mail/nginx/default_mailcraft.stpl', 'w') as f:
        f.write('set $setup_only "";\n')
    assert wide_open('alice', 'example.com'), 'written before the template kept the two names to the settings files'
    with open(conf + '/nginx.ssl.conf', 'a') as f:
        f.write('set $setup_only "";\n')
    assert not wide_open('alice', 'example.com'), 'Apache\'s configuration is never asked: not looked at'
    assert not wide_open('alice', 'sub.example.com')
    assert by_hand('other.org', lambda n: {'x'} if n.startswith('autoconfig') else set(), lambda n: n.startswith('_imaps')) == [
        'autodiscover.other.org. CNAME mail.other.org.', '_autodiscover._tcp.other.org. SRV 0 0 443 mail.other.org.',
        '_submission._tcp.other.org. SRV 0 1 587 mail.other.org.'], 'only what public DNS lacks'

    class Cf:      # a Cloudflare with one zone the token may edit, one it may only read, one the sync keeps
        def __init__(self):
            self.zones = {'other.org': ['#dns_records:edit'], 'readonly.net': ['#dns_records:read'], 'linked.io': ['#dns_records:edit']}
            self.recs = {'other.org': [{'id': 'r1', 'type': 'A', 'name': 'mail.other.org'}, {'id': 'r2', 'type': 'TXT', 'name': 'autodiscover.other.org'},
                                       {'id': 'r3', 'type': 'SRV', 'name': '_imaps._tcp.other.org'}, {'id': 'r4', 'type': 'A', 'name': 'mail.shop.other.org'}],
                         'readonly.net': [{'id': 'r5', 'type': 'A', 'name': 'mail.readonly.net'}], 'linked.io': [{'id': 'r6', 'type': 'A', 'name': 'mail.linked.io'}]}
            self.calls = []
        def token(self):
            return 'tok', {}
        def read_zones(self):
            return {'linked.io': {}}
        def api(self, tok, method, path, body=None, params=None):
            self.calls.append((method, path))
            if path == '/zones':
                n = params['name']
                return {'result': [{'id': n, 'name': n, 'permissions': self.zones[n]}] if n in self.zones else []}
            z = path.split('/')[2]
            if method == 'POST':
                rec = dict(body, id='n%d' % len(self.calls))
                self.recs[z].append(rec)
                return {'result': rec}
            rid = path.split('/')[-1]
            cur = [r for r in self.recs[z] if r['id'] == rid]
            if method == 'DELETE':
                self.recs[z] = [r for r in self.recs[z] if r['id'] != rid]
            return {'result': cur[0] if cur else {}}
        def api_all(self, tok, path, params=None):
            return list(self.recs[path.split('/')[2]])
    cfake, st, said = Cf(), {}, []
    mk = lambda d, **k: dict({'user': 'alice', 'domain': d, 'webmail': 'mailcraft', 'ssl': False, 'le': False}, **k)
    assert cloudflare_add(mk('other.org'), st, 100000, False, said.append, cfake) == 3, said
    made = sorted((r['type'], r['name']) for r in cfake.recs['other.org'] if r['id'].startswith('n'))
    assert made == [('CNAME', 'autoconfig.other.org'), ('SRV', '_autodiscover._tcp.other.org'), ('SRV', '_submission._tcp.other.org')], made
    assert all(r.get('proxied') is False for r in cfake.recs['other.org'] if r['type'] == 'CNAME'), 'never proxied'
    assert [r for r in cfake.recs['other.org'] if r['type'] == 'SRV' and r['id'].startswith('n')][0]['data'] == {'priority': 0, 'weight': 0, 'port': 443, 'target': 'mail.other.org'}
    n = len(cfake.calls)
    assert cloudflare_add(mk('other.org'), st, 101000, False, said.append, cfake) == 0 and len(cfake.calls) == n, 'not asked again within CF_EVERY'
    assert cloudflare_add(mk('other.org'), st, 101000, True, said.append, cfake) == 0, 'asked when named, and nothing is added twice'
    assert cloudflare_add(mk('shop.other.org', ssl=True), st, 100000, False, said.append, cfake) == 3, 'a subdomain in its parent zone; no names beside a certificate from elsewhere'
    assert not any(r['name'].startswith('auto') and 'shop' in r['name'] for r in cfake.recs['other.org'])
    assert cloudflare_add(mk('readonly.net'), st, 100000, False, said.append, cfake) == 0, 'a zone the token may only read'
    assert cloudflare_add(mk('linked.io'), st, 100000, False, said.append, cfake) == 0, 'a zone the sync keeps'
    assert cloudflare_add(mk('nowhere.test'), st, 100000, False, said.append, cfake) == 0
    assert cloudflare_add(mk('gone.other.org'), st, 100000, False, said.append, cfake) == 0, 'no mail. name there'
    assert not any(m == 'POST' and ('readonly' in p or 'linked' in p) for m, p in cfake.calls)
    cfake.recs['other.org'] = [dict(r, type='A') if r['name'] == 'autoconfig.other.org' else r for r in cfake.recs['other.org']]
    assert cloudflare_remove(st, said.append, cfake) == 5 and st['cloudflare'] == {}, 'its own records, not one changed since'
    left = sorted(r['name'] for r in cfake.recs['other.org'])
    assert left == ['_imaps._tcp.other.org', 'autoconfig.other.org', 'autodiscover.other.org', 'mail.other.org', 'mail.shop.other.org'], left
    print('hcp_mailsetup test passed')


if __name__ == '__main__':
    test()
