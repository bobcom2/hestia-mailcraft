"""Android phones and tablets under management, through Google's Android Management API.

With this set up, a phone enrolls with a token from the dashboard and Google's own agent on it
(Android Device Policy) reports what the phone is and how it is protected: nobody types it in.
The policy sent to the phones only asks them to report; it restricts nothing.

What the administrator provides: a Google Cloud project with the Android Management API on, and
the key file of a service account with the role "Android Management User", put at
conf/mdm-android.json (root only). Then v-change-sys-mdm-android signup, and the sign-up page it
gives, ties the project to an "enterprise" that the phones join.

State: /var/lib/hestia-mdm/android.json (the enterprise), android.token (a short-lived access
token), and the table "managed" in mdm.db (enrollment tokens handed out and who they are for).
"""
import base64
import calendar
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

import hcp_mdm as mdm

sec = mdm.sec
Fail = mdm.Fail

KEY = os.path.join(mdm.HESTIA, 'conf', 'mdm-android.json')
API = 'https://androidmanagement.googleapis.com/v1'
TOKEN_URI = 'https://oauth2.googleapis.com/token'
SCOPE = 'https://www.googleapis.com/auth/androidmanagement'
ENROL_LINK = 'https://enterprise.google.com/android/enroll?et='
TOKEN_MINUTES = 60
MODES = ('profile', 'full')


# ------------------------------------------------------------------ state

def _path(name):
    return os.path.join(mdm.STATE, name)


def conf():
    try:
        with open(_path('android.json')) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(c, name='android.json'):
    os.makedirs(mdm.STATE, mode=0o700, exist_ok=True)
    tmp = _path(name + '.new')
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
        json.dump(c, f)
    os.replace(tmp, _path(name))


def _note(**changes):
    c = conf()
    c.update(changes)
    _save(c)


def _key():
    """The service account's key file, as the administrator put it there."""
    try:
        if os.stat(KEY).st_mode & 0o077:
            raise Fail(sec.E_FORBIDEN, 'the key file can be read by others: chmod 600 %s' % KEY)
        with open(KEY) as f:
            k = json.load(f)
    except (OSError, ValueError):
        raise Fail(sec.E_NOTEXIST, 'no key file yet: put the service account key at %s (root only)' % KEY)
    if not isinstance(k, dict) or not all(isinstance(k.get(x), str) and k[x] for x in ('client_email', 'private_key', 'project_id')):
        raise Fail(sec.E_INVALID, 'that is not the key file of a service account')
    return k


def _table(db):
    db.execute('CREATE TABLE IF NOT EXISTS managed (ref TEXT PRIMARY KEY, user TEXT, ownership TEXT, kind TEXT, '
               'mode TEXT, created INTEGER, actor TEXT, token TEXT)')


# ------------------------------------------------------------------ talking to Google

def _http(method, url, headers, data=None):
    """One request: (status, text). Replaced in tests."""
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(8 << 20).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read(1 << 20).decode('utf-8', 'replace')
    except (OSError, ValueError) as e:
        raise Fail(sec.E_CONNECT, 'Google could not be reached: %s' % str(e)[:120])


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def _sign(pem, signed):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    try:
        key = serialization.load_pem_private_key(pem.encode(), None)
        return key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError, AttributeError):
        raise Fail(sec.E_INVALID, 'the key in the key file could not be used')


def _access():
    """An access token for the service account, kept until shortly before it runs out."""
    now = int(time.time())
    try:
        with open(_path('android.token')) as f:
            t = json.load(f)
        if t.get('exp', 0) - 120 > now and t.get('token'):
            return t['token']
    except (OSError, ValueError):
        pass
    k = _key()
    head = _b64(json.dumps({'alg': 'RS256', 'typ': 'JWT'}).encode())
    claims = _b64(json.dumps({'iss': k['client_email'], 'scope': SCOPE, 'aud': TOKEN_URI, 'iat': now, 'exp': now + 3600}).encode())
    signed = ('%s.%s' % (head, claims)).encode()
    grant = urllib.parse.urlencode({'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
                                    'assertion': signed.decode() + '.' + _b64(_sign(k['private_key'], signed))}).encode()
    code, text = _http('POST', TOKEN_URI, {'Content-Type': 'application/x-www-form-urlencoded'}, grant)
    try:
        r = json.loads(text)
    except ValueError:
        r = {}
    if code != 200 or not r.get('access_token'):
        raise Fail(sec.E_FORBIDEN, 'Google did not accept the key file: %s' % str(r.get('error_description') or r.get('error') or code)[:160])
    _save({'token': r['access_token'], 'exp': now + int(r.get('expires_in') or 3600)}, 'android.token')
    return r['access_token']


def _call(method, path, query=None, body=None):
    url = '%s/%s' % (API, path)
    if query:
        url += '?' + urllib.parse.urlencode(query)
    headers = {'Authorization': 'Bearer ' + _access(), 'Accept': 'application/json'}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    code, text = _http(method, url, headers, data)
    try:
        r = json.loads(text) if text.strip() else {}
    except ValueError:
        r = {}
    if code >= 400 or not isinstance(r, dict):
        said = ''
        if isinstance(r, dict) and isinstance(r.get('error'), dict):
            said = str(r['error'].get('message') or r['error'].get('status') or '')
        said = mdm._text(said or 'answer %s' % code, 240)
        _note(last_error=said, last_error_at=int(time.time()))
        raise Fail(sec.E_NOTEXIST if code == 404 else sec.E_CONNECT, 'Google said: %s' % said)
    return r


def _enterprise():
    name = conf().get('enterprise') or ''
    if not re.fullmatch(r'enterprises/[A-Za-z0-9_-]{1,80}', name):
        raise Fail(sec.E_NOTEXIST, 'Android management is not set up yet: v-change-sys-mdm-android signup')
    return name


def ready():
    return bool(re.fullmatch(r'enterprises/[A-Za-z0-9_-]{1,80}', conf().get('enterprise') or '')) and os.path.exists(KEY)


# ------------------------------------------------------------------ setting up

def status():
    c = conf()
    out = {'KEY': 'no', 'PROJECT': '', 'ACCOUNT': '', 'ENTERPRISE': c.get('enterprise') or '', 'SIGNUP': 'pending' if c.get('signup') else '',
           'LAST_SYNC': int(c.get('last_sync') or 0), 'LAST_ERROR': c.get('last_error') or '', 'LAST_ERROR_AT': int(c.get('last_error_at') or 0),
           'KEY_FILE': KEY, 'MANAGED': 0, 'WAITING': 0}
    try:
        k = _key()
        out.update(KEY='yes', PROJECT=k['project_id'], ACCOUNT=k['client_email'])
    except Fail as e:
        out['KEY_ERROR'] = str(e) if os.path.exists(KEY) else ''
    try:
        db = mdm.connect()
        _table(db)
        out['MANAGED'] = db.execute("SELECT COUNT(*) FROM devices WHERE provider = 'android' AND state != 'retired'").fetchone()[0]
        out['WAITING'] = db.execute('SELECT COUNT(*) FROM managed WHERE created > ?', (int(time.time()) - TOKEN_MINUTES * 60,)).fetchone()[0]
    except Exception:
        pass
    return out


def signup(callback):
    """The first half of setting up: a Google page where the administrator signs up. Google sends
    them back to CALLBACK with a token, and finish() does the rest."""
    k = _key()
    if conf().get('enterprise'):
        raise Fail(sec.E_INVALID, 'Android management is set up already (%s)' % conf()['enterprise'])
    if not re.fullmatch(r'https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?/[A-Za-z0-9._~/?=&-]{0,200}', callback or ''):
        raise Fail(sec.E_INVALID, 'the address to come back to has to start with https://')
    r = _call('POST', 'signupUrls', {'projectId': k['project_id'], 'callbackUrl': callback})
    if not r.get('url') or not r.get('name'):
        raise Fail(sec.E_CONNECT, 'Google gave no sign-up page')
    _note(signup=r['name'], signup_at=int(time.time()), signup_tries=0, last_error='')
    return {'URL': r['url']}


def finish(token):
    """The second half: the token Google sent the administrator back with makes the enterprise."""
    c = conf()
    if c.get('enterprise'):
        return {'ENTERPRISE': c['enterprise'], 'DONE': 'already'}
    if not c.get('signup') or time.time() - int(c.get('signup_at') or 0) > 86400 or int(c.get('signup_tries') or 0) >= 5:
        raise Fail(sec.E_FORBIDEN, 'no sign-up is waiting: start again in the security dashboard (Devices, Android management)')
    _note(signup_tries=int(c.get('signup_tries') or 0) + 1)
    if not re.fullmatch(r'[A-Za-z0-9._~-]{8,600}', token or ''):
        raise Fail(sec.E_INVALID, 'that is not a token from the sign-up page')
    k = _key()
    r = _call('POST', 'enterprises', {'projectId': k['project_id'], 'signupUrlName': c['signup'], 'enterpriseToken': token}, {})
    if not re.fullmatch(r'enterprises/[A-Za-z0-9_-]{1,80}', r.get('name') or ''):
        raise Fail(sec.E_CONNECT, 'Google made no enterprise')
    c = conf()
    for key in ('signup', 'signup_at', 'signup_tries'):
        c.pop(key, None)
    c.update(enterprise=r['name'], since=int(time.time()), last_error='')
    _save(c)
    push_policy()
    return {'ENTERPRISE': r['name'], 'DONE': 'yes'}


def enterprises():
    """The enterprises the project has already (to take one up again after a reinstall)."""
    k = _key()
    r = _call('GET', 'enterprises', {'projectId': k['project_id'], 'pageSize': 100})
    return [{'NAME': e.get('name', ''), 'TITLE': e.get('enterpriseDisplayName', '')} for e in r.get('enterprises') or []]


def use(name):
    if not any(e['NAME'] == name for e in enterprises()):
        raise Fail(sec.E_NOTEXIST, 'the project has no such enterprise')
    c = conf()
    for key in ('signup', 'signup_at', 'signup_tries'):
        c.pop(key, None)
    c.update(enterprise=name, since=int(time.time()), last_error='')
    _save(c)
    push_policy()
    return {'ENTERPRISE': name, 'DONE': 'yes'}


def off():
    """Forgets the enterprise here. The phones stay enrolled at Google until they are erased or
    remove their work profile; their records here are kept."""
    c = conf()
    _save({k: v for k, v in c.items() if k not in ('enterprise', 'signup', 'signup_at', 'signup_tries')})
    try:
        os.unlink(_path('android.token'))
    except OSError:
        pass
    return {'DONE': 'yes'}


def _policy(ownership, p=None):
    """What the phones of one kind of ownership are asked: to report, and to keep to the device
    policy P where that is a plain restriction. A personal phone is not asked for its network
    details (IMEI, Wi-Fi address) or its screens. A screen lock, encryption and the oldest system
    are judged at the panel from the reports and not asked of Google: it would lock the phone
    out and in the end erase it over them, and nothing here erases a phone."""
    personal = ownership == 'byod'
    p = p or {}
    out = {'statusReportingSettings': {'softwareInfoEnabled': True, 'deviceSettingsEnabled': True, 'memoryInfoEnabled': True,
                                       'networkInfoEnabled': not personal, 'displayInfoEnabled': not personal}}
    # Google forbids these unless told otherwise; the switch says so in plain words
    hard = {}
    if p.get('NO_UNKNOWN_SOURCES') == 'yes':
        hard['untrustedAppsPolicy'] = 'DISALLOW_INSTALL'
    if p.get('NO_USB_DEBUG') == 'yes':
        hard['developerSettings'] = 'DEVELOPER_SETTINGS_DISABLED'
    if p.get('PLAY_PROTECT') == 'yes':
        hard['googlePlayProtectVerifyApps'] = 'VERIFY_APPS_ENFORCED'
    if hard:
        out['advancedSecurityOverrides'] = hard
    return out


def push_policy():
    ent = _enterprise()
    pol = mdm.policy()
    for own in mdm.OWNERSHIPS:
        _call('PATCH', '%s/policies/hestia-%s' % (ent, own), None, _policy(own, pol['android'][own]))
    return {'DONE': 'yes'}


# ------------------------------------------------------------------ enrolling

def new_token(user, ownership, kind, mode='profile', actor=''):
    """A token a phone enrolls with: {LINK, QR, MODE, MINUTES}. MODE profile: a work profile on a
    phone that is in use, opened with LINK. MODE full: the whole phone is managed; it has to be
    new or reset, and scans QR at its first screen."""
    mdm._user(user)
    if ownership not in mdm.OWNERSHIPS or kind not in ('phone', 'tablet'):
        raise Fail(sec.E_INVALID, 'ownership is own, cope or byod; kind is phone or tablet')
    if mode not in MODES:
        raise Fail(sec.E_INVALID, 'mode is profile or full')
    if ownership == 'byod' and mode == 'full':
        raise Fail(sec.E_INVALID, 'a personal phone gets a work profile: managing all of it would mean erasing it')
    ent = _enterprise()
    db = mdm.connect()
    _table(db)
    if db.execute('SELECT COUNT(*) FROM devices WHERE user = ?', (user,)).fetchone()[0] >= mdm.MAX_DEVICES:
        raise Fail(sec.E_INVALID, 'an account holds at most %d devices' % mdm.MAX_DEVICES)
    ref = secrets.token_hex(8)
    r = _call('POST', ent + '/enrollmentTokens', None, {
        'policyName': '%s/policies/hestia-%s' % (ent, ownership), 'additionalData': ref, 'duration': '%ds' % (TOKEN_MINUTES * 60),
        'oneTimeOnly': True, 'allowPersonalUsage': 'PERSONAL_USAGE_ALLOWED' if mode == 'profile' else 'PERSONAL_USAGE_DISALLOWED'})
    if not r.get('value'):
        raise Fail(sec.E_CONNECT, 'Google gave no token')
    now = int(time.time())
    with db:
        db.execute('DELETE FROM managed WHERE created < ?', (now - 7 * 86400,))
        db.execute('INSERT INTO managed (ref, user, ownership, kind, mode, created, actor, token) VALUES (?,?,?,?,?,?,?,?)',
                   (ref, user, ownership, kind, mode, now, mdm._text(actor, 40), mdm._text(r.get('name'), 200)))
    link = ENROL_LINK + urllib.parse.quote(r['value'], safe='')
    return {'USER': user, 'OWNERSHIP': ownership, 'KIND': kind, 'MODE': mode, 'MINUTES': TOKEN_MINUTES,
            'LINK': link if mode == 'profile' else '', 'QR': link if mode == 'profile' else str(r.get('qrCode') or '')}


# ------------------------------------------------------------------ what the phones report

def _when(text):
    m = re.match(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)', str(text or ''))
    try:
        return calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')) if m else 0
    except ValueError:
        return 0


def _size(text, unit):
    try:
        n = int(text)
    except (TypeError, ValueError):
        return ''
    return '%d GB' % round(n / unit) if n > 0 else ''


def _fill(db, dev, g):
    """One phone's report from Google, written into its record."""
    hw = g.get('hardwareInfo') if isinstance(g.get('hardwareInfo'), dict) else {}
    sw = g.get('softwareInfo') if isinstance(g.get('softwareInfo'), dict) else {}
    mem = g.get('memoryInfo') if isinstance(g.get('memoryInfo'), dict) else {}
    net = g.get('networkInfo') if isinstance(g.get('networkInfo'), dict) else {}
    st = g.get('deviceSettings') if isinstance(g.get('deviceSettings'), dict) else {}
    sp = g.get('securityPosture') if isinstance(g.get('securityPosture'), dict) else {}
    personal = dev['ownership'] == 'byod'
    did = dev['id']
    code = mdm._text(hw.get('model'), 60)
    known = mdm._known('android', code)
    maker = mdm._text(hw.get('manufacturer') or hw.get('brand'), 60)
    maker = known['MAKER'] or (maker.title() if maker.islower() else maker)

    old = dev['details']
    typed = {k for k, v in old.items() if v[1] == 'declared'}
    det = {k: v for k, v in old.items() if v[1] == 'declared'}

    def put(key, text, n=200):
        text = mdm._text(text, n)
        if text and key not in typed and (not personal or key in mdm.BYOD_DETAILS + ('management',)):
            det[key] = [text, 'managed']
    put('management', {'DEVICE_OWNER': 'The whole device', 'PROFILE_OWNER': 'A work profile on it'}.get(g.get('managementMode'), ''))
    put('model_code', code)
    put('codename', known['CODENAME'])
    put('memory', _size(mem.get('totalRam'), 2 ** 30))
    put('storage', _size(mem.get('totalInternalStorage'), 10 ** 9))
    screens = [d for d in g.get('displays') or [] if isinstance(d, dict) and d.get('width') and d.get('height')]
    if screens:
        put('screen', '%d x %d pixels' % (min(screens[0]['width'], screens[0]['height']), max(screens[0]['width'], screens[0]['height'])))
    put('board', hw.get('hardware'))
    put('firmware', '; '.join(x for x in ('bootloader %s' % mdm._text(sw.get('bootloaderVersion'), 60) if sw.get('bootloaderVersion') else '',
                                          'baseband %s' % mdm._text(hw.get('deviceBasebandVersion'), 80) if hw.get('deviceBasebandVersion') else '') if x))
    put('build', sw.get('androidBuildNumber'))
    put('kernel', sw.get('deviceKernelVersion'))
    for key in ('maker', 'model'):
        if key not in typed:
            det[key] = ['', 'managed']

    version = '.'.join(re.findall(r'\d+', mdm._text(sw.get('androidVersion'), 30))[:4])
    cols = {'platform': 'android', 'os': 'Android', 'details': det, 'model_code': code or dev['model_code'],
            'last_seen': max(int(dev['last_seen'] or 0), _when(g.get('lastStatusReportTime')), _when(g.get('enrollmentTime')))}
    if version:
        cols['os_version'] = version
    if 'maker' not in typed and maker:
        cols['maker'] = maker
    if 'model' not in typed and (known['NAME'] or code):
        cols['model'] = known['NAME'] or code
    if not dev['name'] or dev['name'] in ('Phone', 'Tablet', 'Device'):
        cols['name'] = cols.get('model') or dev['model'] or dev['name'] or 'Phone'
    # a personal phone gives a made-up number in place of its serial number: that is not kept as one
    serial = mdm._text(hw.get('serialNumber'), 80)
    cols['serial'] = '' if personal or serial == hw.get('enterpriseSpecificId') else serial
    imei = mdm.imei_of(net.get('imei'))
    if imei and not personal:
        cols['imei'] = imei
        det['imei'] = ['', 'managed']
    mdm._set(db, did, **cols)

    said = lambda item, value, note='': mdm._put(db, did, item, value, 'managed', note)
    said('managed', 'yes', 'by Android, since %s' % time.strftime('%Y-%m-%d', time.gmtime(_when(g.get('enrollmentTime')) or time.time())))
    if version:
        said('os_version', version)
    if re.fullmatch(r'\d{4}-\d\d-\d\d', str(sw.get('securityPatchLevel') or '')):
        said('patch', sw['securityPatchLevel'])
    # a report came in: a switch that is not in it is off (Google leaves out what is false)
    if g.get('lastStatusReportTime') and sw:
        said('screen_lock', 'yes' if st.get('isDeviceSecure') else 'no')
        status = st.get('encryptionStatus') or ''
        said('encryption', 'yes' if st.get('isEncrypted') or status.startswith('ACTIVE') else 'no')
        said('usb_debug', 'yes' if st.get('adbEnabled') else 'no')
        said('unknown_sources', 'yes' if st.get('unknownSourcesEnabled') else 'no')
        said('play_protect', 'yes' if st.get('verifyAppsEnabled') else 'no')
        said('check_in', _when(g['lastStatusReportTime']))
    posture = sp.get('devicePosture')
    risks = [str(d.get('securityRisk')) for d in sp.get('postureDetails') or [] if isinstance(d, dict) and d.get('securityRisk')]
    words = {'UNKNOWN_OS': 'its system is not one Google knows', 'COMPROMISED_OS': 'its system was tampered with',
             'HARDWARE_BACKED_EVALUATION_FAILED': 'its hardware check did not pass'}
    note = '; '.join(words.get(r, r.lower()) for r in risks)[:80]
    if posture == 'SECURE':
        said('rooted', 'no', "Google's check of the device")
    elif posture == 'POTENTIALLY_COMPROMISED':
        said('rooted', 'yes', note or "Google's check of the device")
    elif posture == 'AT_RISK':
        said('rooted', 'suspected', note or "Google's check of the device")


def sync():
    """Every phone at Google has its record here, with what it last reported."""
    ent = _enterprise()
    found, page = [], ''
    for _ in range(50):
        r = _call('GET', ent + '/devices', {'pageSize': 100, 'pageToken': page} if page else {'pageSize': 100})
        found += [g for g in r.get('devices') or [] if isinstance(g, dict) and str(g.get('name', '')).startswith(ent + '/devices/')]
        page = r.get('nextPageToken') or ''
        if not page:
            break
    db = mdm.connect()
    _table(db)
    now = int(time.time())
    have = {d['provider_id']: d for d in mdm._rows(db, "WHERE provider = 'android'")}
    root = mdm._conf(os.path.join(mdm.HESTIA, 'conf', 'hestia.conf')).get('ROOT_USER') or 'admin'
    new = gone = 0
    seen, came = set(), []
    for g in found:
        if g.get('state') in ('PROVISIONING', 'DELETED'):
            continue
        seen.add(g['name'])
        dev = have.get(g['name'])
        with db:
            if not dev:
                # whose it is: the token it enrolled with says
                ref = re.sub(r'[^0-9a-f]', '', str(g.get('enrollmentTokenData') or ''))[:16]
                row = db.execute('SELECT user, ownership, kind, actor FROM managed WHERE ref = ?', (ref,)).fetchone() if ref else None
                user, ownership, kind, actor = row or (root, 'own' if g.get('ownership') == 'COMPANY_OWNED' else 'byod', 'phone', '')
                if user not in mdm.all_users():
                    user = root
                did = secrets.token_hex(8)
                db.execute('INSERT INTO devices (id, user, name, kind, platform, ownership, state, enrolled, compliance, since, provider, provider_id) '
                           "VALUES (?,?,'',?,'android',?,'active',?,'unknown',?,'android',?)",
                           (did, user, kind, ownership, _when(g.get('enrollmentTime')) or now, now, g['name']))
                db.execute('DELETE FROM managed WHERE ref = ?', (ref,))
                dev = mdm._one(db, user, did)
                _fill(db, dev, g)
                dev = mdm._one(db, user, did)
                mdm._event(db, user, dev, 'enrolled', '%s enrolled through Android management as %s%s' % (
                    kind, mdm.OWNERSHIP_WORDS[ownership], '' if row else ' (with a token that was not made here)'), actor)
                new += 1
                came.append(did)
            elif dev['state'] != 'retired':
                _fill(db, dev, g)
    # a phone that is no longer at Google: its work profile was removed, or it was erased
    with db:
        for name, dev in have.items():
            if name in seen or dev['state'] == 'retired':
                continue
            was = db.execute("SELECT value FROM posture WHERE device = ? AND item = 'managed'", (dev['id'],)).fetchone()
            if not was or was[0] != 'no':
                mdm._put(db, dev['id'], 'managed', 'no', 'managed', 'it left Android management')
                mdm._event(db, dev['user'], dev, 'changed', 'is no longer under Android management')
                gone += 1
    for did in came:
        mdm._settle(db, did)        # into the record it had before, if it had one
    _note(last_sync=now, last_error='', devices=len(seen))
    mdm.check_all(tell=True)
    return {'DEVICES': len(seen), 'NEW': new, 'GONE': gone}


# ------------------------------------------------------------------ reaching into a phone

class Provider:
    name = 'android'

    def _name(self, dev):
        ent = _enterprise()
        if not str(dev.get('provider_id') or '').startswith(ent + '/devices/'):
            raise Fail(sec.E_INVALID, 'this device is not under Android management')
        return dev['provider_id']

    def lock(self, dev):
        """Locks the screen now (of a work profile: the work side)."""
        _call('POST', self._name(dev) + ':issueCommand', None, {'type': 'LOCK'})
        return 'locked'

    def wipe(self, dev):
        """Erases it: a wholly managed phone is reset to new, a work profile is removed. Google
        tells the phone the next time it is online."""
        try:
            _call('DELETE', self._name(dev), {'wipeReasonMessage': 'Removed by the administrator.'})
        except Fail as e:
            if e.code != sec.E_NOTEXIST:
                raise
        return 'erased'

    def sync(self, dev=None):
        return sync()

    def push_policy(self, dev=None):
        return push_policy()
