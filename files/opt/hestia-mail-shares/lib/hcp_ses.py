"""Amazon SES sending for HestiaCP mail domains: the server's AWS account, or a user's own.

Like the Cloudflare DNS copy (hcp_cloudflare): the administrator connects the server's AWS account
(conf/ses.conf), and any user may connect their own (data/users/USER/ses.conf, root only). A mail
domain is then put on Amazon SES in one of the two accounts:

  1. its SES domain identity is made (Easy DKIM, RSA 2048), or the parent mail domain's is used
  2. the 3 DKIM CNAMEs, and the MX + SPF of the custom MAIL FROM bounce.<domain>, go into the
     domain's Hestia DNS zone (and from there to Cloudflare, when the zone is copied there); with
     the DNS hosted elsewhere they are listed for the user to add by hand
  3. once SES has seen the records (DKIM verified) and the AWS account may send to anyone (out of
     the SES sandbox), a send-only IAM user ses-smtp-<domain> is made, its key turned into an SES
     SMTP password, and the domain's Hestia SMTP relay set to it. A key without IAM rights is
     used for SMTP itself instead (its SMTP password can only send mail).

Until then the domain keeps sending directly, so nothing bounces at SES. v-update-ses-domains
(every 10 minutes) takes each domain on as far as it can go. A user's key only ever reaches that
user's own mail domains and DNS zones.

State: data/ses/domains.json, {domain: {USER, ACCOUNT ('server' or the user), IDENTITY, STAGE, ...}}.
AWS is reached with its plain HTTPS API (Signature Version 4), no SDK or CLI.
"""
import base64
import datetime
import fcntl
import glob
import hashlib
import hmac
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

HESTIA = '/usr/local/hestia'
BIN = HESTIA + '/bin'
CONF = HESTIA + '/conf/ses.conf'
STATE_DIR = HESTIA + '/data/ses'
STATE = STATE_DIR + '/domains.json'
MAIL_FROM_LABEL = 'bounce'
IAM_PATH = '/ses-smtp/'
IAM_PREFIX = 'ses-smtp-'
SMTP_PORT = '587'
RECHECK = 6 * 3600       # a domain already sending through SES is looked at again this often
WAIT_RECHECK = 10 * 60   # one still waiting, at most this often (the cron runs every 10 minutes)
REGIONS = ['us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'ca-central-1', 'sa-east-1',
           'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-central-2', 'eu-north-1',
           'eu-south-1', 'il-central-1', 'me-south-1', 'me-central-1', 'af-south-1', 'ap-south-1',
           'ap-southeast-1', 'ap-southeast-2', 'ap-southeast-3', 'ap-northeast-1', 'ap-northeast-2',
           'ap-northeast-3', 'us-gov-west-1', 'us-gov-east-1']

E_ARGS, E_INVALID, E_NOTEXIST, E_EXISTS, E_FORBIDEN, E_CONNECT = 1, 2, 3, 4, 8, 15
PAIR = re.compile(r"([A-Z0-9_]+)='([^']*)'")
DOMAIN_RE = re.compile(r'([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}')
USER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')


class Fail(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class AwsError(Fail):
    def __init__(self, status, code, message):
        super().__init__(E_CONNECT, '%s: %s' % (code or 'HTTP %d' % status, message or 'no details'))
        self.status, self.aws_code = status, code or ''

    @property
    def denied(self):
        # Refused for lack of rights (not for a bad key or signature)
        return 'AccessDenied' in self.aws_code or 'NotAuthorized' in self.aws_code or (
            self.status == 403 and self.aws_code not in ('InvalidClientTokenId', 'UnrecognizedClientException',
                                                         'SignatureDoesNotMatch', 'ExpiredToken', 'IncompleteSignature'))


# ------------------------------------------------------------------ settings and state

def conf_path(user=None):
    return CONF if not user or user == 'server' else '%s/data/users/%s/ses.conf' % (HESTIA, user)


def read_conf(user=None):
    try:
        with open(conf_path(user), encoding='utf-8') as f:
            return dict(PAIR.findall(f.read()))
    except OSError:
        return {}


def write_conf(conf, user=None):
    path = conf_path(user)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    text = ''.join("%s='%s'\n" % (k, str(v).replace("'", '')) for k, v in sorted(conf.items()))
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(path + '.new', path)


def user_exists(user):
    return bool(USER_RE.fullmatch(user or '')) and os.path.isfile('%s/data/users/%s/user.conf' % (HESTIA, user))


def users():
    return sorted(p.split('/')[-2] for p in glob.glob(HESTIA + '/data/users/*/user.conf'))


def users_with_key():
    return [u for u in users() if read_conf(u).get('KEY_ID')]


def auto_users(conf):
    return [u for u in conf.get('AUTO_USERS', '').split(',') if u]


class State:
    """domains.json, locked while open."""

    def __enter__(self):
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        self.lock = open(STATE + '.lock', 'w')
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        self.domains = read_state()
        return self

    def save(self):
        fd = os.open(STATE + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(self.domains, f, indent=2, sort_keys=True)
        os.replace(STATE + '.new', STATE)

    def __exit__(self, *exc):
        self.lock.close()


def read_state():
    try:
        with open(STATE, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def log_action(text, user=None):
    subprocess.run([BIN + '/v-log-action', user or 'system', 'Info', 'Mail', text], capture_output=True)


# ------------------------------------------------------------------ AWS (Signature Version 4)

def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def _q(s):
    return urllib.parse.quote(str(s), safe='-_.~')


def aws(creds, service, region, method, host, path='/', params=None, body=b'', content_type=None):
    """One signed request; returns (status, headers, body bytes). Raises AwsError for 4xx/5xx."""
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime('%Y%m%dT%H%M%SZ'), now.strftime('%Y%m%d')
    query = '&'.join('%s=%s' % (_q(k), _q(v)) for k, v in sorted((params or {}).items()))
    path = '/'.join(_q(urllib.parse.unquote(p)) for p in path.split('/'))
    headers = {'host': host, 'x-amz-date': amz}
    if content_type:
        headers['content-type'] = content_type
    signed = ';'.join(sorted(headers))
    canon = '\n'.join([method, path, query, ''.join('%s:%s\n' % (k, headers[k]) for k in sorted(headers)),
                       signed, hashlib.sha256(body).hexdigest()])
    scope = '%s/%s/%s/aws4_request' % (day, region, service)
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(('AWS4' + creds['SECRET']).encode(), day), region), service), 'aws4_request')
    headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s' % (
        creds['KEY_ID'], scope, signed, hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest())
    headers['user-agent'] = 'hestia-ses/1.0'
    req = urllib.request.Request('https://%s%s%s' % (host, path, '?' + query if query else ''),
                                 data=body if method in ('POST', 'PUT') else None, method=method,
                                 headers={k: v for k, v in headers.items() if k != 'host'})
    last = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
            code, message = _aws_error(raw, e.headers)
            if e.code in (429, 500, 502, 503, 504) or code in ('Throttling', 'TooManyRequestsException'):
                last = AwsError(e.code, code, message)
                time.sleep(1 + attempt * 2)
                continue
            raise AwsError(e.code, code, message)
        except (urllib.error.URLError, OSError) as e:
            # The local BIND is also this server's resolver; it can miss a lookup right after a reload
            last = Fail(E_CONNECT, 'could not reach %s: %s' % (host, getattr(e, 'reason', e)))
            time.sleep(1 + attempt * 2)
    raise last


def _aws_error(raw, headers):
    text = raw.decode('utf-8', 'replace')
    try:
        j = json.loads(text)
        code = (headers.get('x-amzn-ErrorType') or j.get('__type') or j.get('code') or '').split(':')[0].split('#')[-1]
        return code, j.get('message') or j.get('Message') or ''
    except ValueError:
        pass
    try:
        root = ET.fromstring(text)
        code = next((e.text for e in root.iter() if e.tag.endswith('Code')), '')
        msg = next((e.text for e in root.iter() if e.tag.endswith('Message')), '')
        return code, msg
    except ET.ParseError:
        return '', text[:200]


def _xml(raw):
    root = ET.fromstring(raw)
    for e in root.iter():
        e.tag = e.tag.split('}')[-1]
    return root


def query_api(creds, service, region, host, action, version, params=None):
    body = dict(params or {}, Action=action, Version=version)
    data = '&'.join('%s=%s' % (_q(k), _q(v)) for k, v in sorted(body.items())).encode()
    _, _, raw = aws(creds, service, region, 'POST', host, '/', body=data,
                    content_type='application/x-www-form-urlencoded; charset=utf-8')
    return _xml(raw)


def iam(creds, action, **params):
    return query_api(creds, 'iam', 'us-gov-west-1' if creds['REGION'].startswith('us-gov-') else 'us-east-1',
                     'iam.us-gov.amazonaws.com' if creds['REGION'].startswith('us-gov-') else 'iam.amazonaws.com',
                     action, '2010-05-08', params)


def sts_identity(creds):
    r = query_api(creds, 'sts', creds['REGION'], 'sts.%s.amazonaws.com' % creds['REGION'],
                  'GetCallerIdentity', '2011-06-15')
    return r.findtext('.//Account') or '', r.findtext('.//Arn') or ''


def ses(creds, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else b''
    _, _, raw = aws(creds, 'ses', creds['REGION'], method, 'email.%s.amazonaws.com' % creds['REGION'],
                    '/v2/email' + path, body=data, content_type='application/json' if body is not None else None)
    return json.loads(raw) if raw.strip() else {}


def smtp_host(region):
    return 'email-smtp.%s.amazonaws.com' % region


def smtp_password(secret, region):
    """AWS's documented derivation of an SES SMTP password from an IAM secret access key."""
    sig = _hmac(('AWS4' + secret).encode(), '11111111')
    for part in (region, 'ses', 'aws4_request', 'SendRawEmail'):
        sig = _hmac(sig, part)
    return base64.b64encode(bytes([0x04]) + sig).decode()


# ------------------------------------------------------------------ accounts

def creds_of(account):
    """The key of an account: 'server' or a user name. None when that account isn't connected."""
    conf = read_conf(None if account == 'server' else account)
    if not conf.get('KEY_ID') or not conf.get('SECRET'):
        return None
    conf.setdefault('REGION', 'us-east-1')
    return conf


def account_status(creds):
    """What SES says of the account: production access, sending enabled, the daily quota."""
    a = ses(creds, 'GET', '/account')
    quota = a.get('SendQuota') or {}
    return {
        'PRODUCTION': 'yes' if a.get('ProductionAccessEnabled') else 'no',
        'SENDING': 'yes' if a.get('SendingEnabled', True) else 'no',
        'QUOTA': str(int(quota.get('Max24HourSend') or 0)),
        'RATE': str(int(quota.get('MaxSendRate') or 0)),
        'SENT_24H': str(int(quota.get('SentLast24Hours') or 0)),
        'REVIEW': ((a.get('Details') or {}).get('ReviewDetails') or {}).get('Status', ''),
        'ENFORCEMENT': a.get('EnforcementStatus', ''),
    }


def save_settings(user, argv):
    """KEY_FILE|keep|none [REGION] [AUTO] [AUTO_USERS (the server's only)]. KEY_FILE holds the
    access key ID and the secret access key (two lines, or one with a space); it is deleted."""
    if not argv:
        raise Fail(E_ARGS, 'KEY_FILE|keep|none [REGION] [AUTO]')
    conf = read_conf(user)
    source = argv[0]
    region = (argv[1] if len(argv) > 1 and argv[1] not in ('', 'keep') else conf.get('REGION', 'us-east-1')).strip().lower()
    auto = argv[2] if len(argv) > 2 else 'keep'
    if source == 'none':
        write_conf({}, user)
        log_action('Amazon SES: AWS key %sremoved.' % ('of %s ' % user if user else ''), user)
        return 'removed'
    if region not in REGIONS:
        raise Fail(E_INVALID, 'not an Amazon SES region: %s' % region)
    if auto not in ('yes', 'no', 'keep', ''):
        raise Fail(E_INVALID, 'AUTO is yes or no')
    if source != 'keep':
        try:
            with open(source, encoding='utf-8') as f:
                parts = f.read().split()
        finally:
            try:
                os.unlink(source)
            except OSError:
                pass
        if len(parts) != 2 or not re.fullmatch(r'(AKIA|ASIA)[A-Z0-9]{12,124}', parts[0]) or not re.fullmatch(r'[A-Za-z0-9/+=]{30,128}', parts[1]):
            raise Fail(E_INVALID, 'that is not an AWS access key ID and secret access key')
        if parts[0].startswith('ASIA'):
            raise Fail(E_INVALID, 'that is a temporary key (ASIA...); use the access key of an IAM user (AKIA...)')
        conf.update({'KEY_ID': parts[0], 'SECRET': parts[1]})
    elif not conf.get('KEY_ID'):
        raise Fail(E_INVALID, 'no AWS key is saved yet')
    conf['REGION'] = region
    try:
        account, arn = sts_identity(conf)
    except AwsError as e:
        raise Fail(E_INVALID, 'AWS refused the key (%s)' % e)
    try:
        status = account_status(conf)
    except AwsError as e:
        raise Fail(E_INVALID, 'the key cannot read Amazon SES in %s (%s). It needs the SES permissions shown on the page' % (region, e))
    conf.update({'ACCOUNT': account, 'ARN': arn, 'VERIFIED': str(int(time.time()))})
    conf.update(status)
    if auto == 'yes':
        conf['AUTO'] = 'yes'
    elif auto == 'no':
        conf['AUTO'] = 'no'
    if not user and len(argv) > 3:
        names = [n for n in argv[3].split(',') if n and n != '-']
        bad = [n for n in names if not user_exists(n)]
        if bad:
            raise Fail(E_NOTEXIST, 'no such user: %s' % ', '.join(bad))
        conf['AUTO_USERS'] = ','.join(names)
    write_conf(conf, user)
    log_action('Amazon SES: AWS account %s (%s) connected%s.' % (account, region, ' for %s' % user if user else ' for the server'), user)
    return 'saved'


def settings_out(conf, user=None):
    out = {'KEY': 'yes' if conf.get('KEY_ID') else 'no'}
    for k in ('REGION', 'ACCOUNT', 'ARN', 'AUTO', 'PRODUCTION', 'SENDING', 'QUOTA', 'RATE', 'SENT_24H',
              'REVIEW', 'ENFORCEMENT', 'VERIFIED', 'CHECKED', 'IAM', 'ERROR'):
        out[k] = conf.get(k, '')
    out['KEY_ID'] = (conf.get('KEY_ID', '')[:8] + '…') if conf.get('KEY_ID') else ''
    out['SMTP_HOST'] = smtp_host(conf['REGION']) if conf.get('REGION') else ''
    if not user:
        out['AUTO_USERS'] = conf.get('AUTO_USERS', '')
        out['USERS_WITH_KEY'] = ','.join(users_with_key())
        out['SYSTEM_RELAY'] = system_relay_state()
    return out


def refresh_account(account):
    """Production access and quota, again (the cron, at most hourly; or "check now")."""
    creds = creds_of(account)
    if not creds:
        return None
    user = None if account == 'server' else account
    conf = read_conf(user)
    try:
        conf.update(account_status(creds))
        conf['ERROR'] = ''
    except Fail as e:
        conf['ERROR'] = str(e)[:300]
    conf['CHECKED'] = str(int(time.time()))
    write_conf(conf, user)
    return conf


# ------------------------------------------------------------------ Hestia lookups

def hestia_json(*args):
    r = subprocess.run([BIN + '/' + args[0]] + list(args[1:]) + ['json'], capture_output=True, text=True)
    if r.returncode != 0:
        return {}
    try:
        out = json.loads(r.stdout or '{}')
        return out if isinstance(out, dict) else {}
    except ValueError:
        return {}


def mail_domains(user=None):
    """{domain: {USER, SUSPENDED, ...}} of one user, or everyone's."""
    out = {}
    for u in ([user] if user else users()):
        for d, v in hestia_json('v-list-mail-domains', u).items():
            if isinstance(v, dict):
                out[d.lower()] = dict(v, USER=u)
    return out


def dns_zones(only_user=None):
    out = {}
    for u in ([only_user] if only_user else users()):
        for d in hestia_json('v-list-dns-domains', u):
            out[d.lower()] = u
    return out


def zone_for(fqdn, zones):
    n = fqdn
    while '.' in n:
        if n in zones:
            return n
        n = n.split('.', 1)[1]
    return None


def relay_of(domain):
    """The domain's Hestia SMTP relay: {host, port, user} (no password), or {}."""
    path = '/etc/exim4/domains/%s/smtp_relay.conf' % domain
    try:
        with open(path, encoding='utf-8') as f:
            kv = dict(line.rstrip('\n').split(':', 1) for line in f if ':' in line)
    except OSError:
        return {}
    return {'host': kv.get('host', ''), 'port': kv.get('port', ''), 'user': kv.get('user', '')}


def is_ses_host(host):
    return bool(re.fullmatch(r'email-smtp(-fips)?\.[a-z0-9-]+\.amazonaws\.com', host or ''))


def system_relay_state():
    try:
        with open('/etc/exim4/smtp_relay.conf', encoding='utf-8') as f:
            host = next((l.split(':', 1)[1].strip() for l in f if l.startswith('host:')), '')
    except OSError:
        return 'off'
    return 'ses' if is_ses_host(host) else ('other' if host else 'off')


# ------------------------------------------------------------------ a domain, step by step

def identity_for(domain, entry, domains):
    """The domain itself, or its closest parent that is a mail domain in the same AWS account."""
    p = domain
    while p.count('.') >= 2:
        p = p.split('.', 1)[1]
        other = domains.get(p)
        if other and other.get('ACCOUNT') == entry.get('ACCOUNT') and other.get('USER') == entry.get('USER'):
            return p
    return domain


def wanted_records(identity, info, region):
    out = []
    for t in (info.get('DkimAttributes') or {}).get('Tokens') or []:
        out.append({'NAME': '%s._domainkey.%s' % (t, identity), 'TYPE': 'CNAME', 'VALUE': '%s.dkim.amazonses.com.' % t, 'PRIORITY': ''})
    mf = '%s.%s' % (MAIL_FROM_LABEL, identity)
    out.append({'NAME': mf, 'TYPE': 'MX', 'VALUE': 'feedback-smtp.%s.amazonses.com.' % region, 'PRIORITY': '10'})
    out.append({'NAME': mf, 'TYPE': 'TXT', 'VALUE': 'v=spf1 include:amazonses.com ~all', 'PRIORITY': ''})
    return out


def _same(a, b):
    return a.strip().strip('"').rstrip('.').lower() == b.strip().strip('"').rstrip('.').lower()


def put_records(entry, records, zones):
    """Each record into the Hestia zone it belongs to, unless there; returns (changed owners, notes)."""
    changed, notes = set(), []
    done = {(r['NAME'], r['TYPE']): r for r in entry.get('RECORDS') or []}
    out = []
    for rec in records:
        zone = zone_for(rec['NAME'], zones)
        r = dict(rec, WHERE='manual')
        old = done.get((rec['NAME'], rec['TYPE']))
        if old and _same(old.get('VALUE', ''), rec['VALUE']) and old.get('WHERE') == 'hestia':
            r.update({k: old[k] for k in ('WHERE', 'ZONE', 'OWNER', 'ID', 'ADDED') if k in old})
        if zone:
            owner = zones[zone]
            sub = rec['NAME'][:-len(zone) - 1] if rec['NAME'] != zone else '@'
            have = hestia_json('v-list-dns-records', owner, zone)
            same_name = [(i, v) for i, v in have.items() if isinstance(v, dict) and v.get('RECORD') == sub and v.get('TYPE') == rec['TYPE']]
            match = [(i, v) for i, v in same_name if _same(v.get('VALUE', ''), rec['VALUE'])]
            if rec['TYPE'] == 'TXT' and not match:
                match = [(i, v) for i, v in same_name if 'v=spf1' in v.get('VALUE', '') and 'amazonses.com' in v.get('VALUE', '')]
            r.update({'WHERE': 'hestia', 'ZONE': zone, 'OWNER': owner})
            if match:
                r['ID'] = match[0][0]
                r.setdefault('ADDED', 'no')
            elif same_name and rec['TYPE'] in ('CNAME', 'TXT'):
                r['WHERE'] = 'conflict'
                notes.append('%s already has a %s record that differs (%s); change it to %s' % (
                    rec['NAME'], rec['TYPE'], same_name[0][1].get('VALUE', ''), rec['VALUE']))
            else:
                res = subprocess.run([BIN + '/v-add-dns-record', owner, zone, sub, rec['TYPE'], rec['VALUE'],
                                      rec['PRIORITY'], '', 'no'], capture_output=True, text=True)
                if res.returncode != 0:
                    r['WHERE'] = 'manual'
                    notes.append('could not add %s %s to the zone %s: %s' % (rec['TYPE'], rec['NAME'], zone, (res.stdout or res.stderr).strip()[:150]))
                else:
                    changed.add(owner)
                    new = hestia_json('v-list-dns-records', owner, zone)
                    ids = [i for i, v in new.items() if isinstance(v, dict) and v.get('RECORD') == sub and v.get('TYPE') == rec['TYPE'] and _same(v.get('VALUE', ''), rec['VALUE'])]
                    r.update({'ID': ids[0] if ids else '', 'ADDED': 'yes'})
        out.append(r)
    entry['RECORDS'] = out
    return changed, notes


def restart_dns(owners):
    if owners:
        subprocess.run([BIN + '/v-restart-dns'], capture_output=True)


def iam_name(domain):
    return IAM_PREFIX + domain.replace('.', '-')[:64 - len(IAM_PREFIX)]


def smtp_credentials(creds, entry, domain, identity):
    """A send-only IAM user's SMTP login, or the connected key's own (no IAM rights)."""
    name = iam_name(domain)
    arn = 'arn:%s:ses:%s:%s:identity/%s' % ('aws-us-gov' if creds['REGION'].startswith('us-gov-') else 'aws',
                                            creds['REGION'], creds.get('ACCOUNT', '*'), identity)
    policy = json.dumps({'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['ses:SendRawEmail', 'ses:SendEmail'], 'Resource': arn}]})
    try:
        make_iam_user(creds, name, tag=True)
        iam(creds, 'PutUserPolicy', UserName=name, PolicyName='ses-send-only', PolicyDocument=policy)
        # Keys left on the user by an earlier attempt that never reached Hestia
        for m in iam(creds, 'ListAccessKeys', UserName=name).iter('AccessKeyId'):
            if m.text and m.text != entry.get('KEY_ID'):
                iam(creds, 'DeleteAccessKey', UserName=name, AccessKeyId=m.text)
        r = iam(creds, 'CreateAccessKey', UserName=name)
        kid, secret = r.findtext('.//AccessKeyId'), r.findtext('.//SecretAccessKey')
        entry.update({'IAM_USER': name, 'SMTP_FROM': 'iam'})
        # A new IAM key takes a few seconds to reach SES's SMTP servers
        return kid, smtp_password(secret, creds['REGION'])
    except AwsError as e:
        if not e.denied:
            raise
        entry['IAM_NOTE'] = str(e)[:200]
    entry.update({'IAM_USER': '', 'SMTP_FROM': 'key'})
    return creds['KEY_ID'], smtp_password(creds['SECRET'], creds['REGION'])


def make_iam_user(creds, name, tag=False):
    """Create the IAM user under /ses-smtp/, or keep the one there. Not looked up first: before a
    user exists IAM checks a lookup against user/NAME without the path, which a policy limited to
    user/ses-smtp/* rightly refuses."""
    extra = {'Tags.member.1.Key': 'purpose', 'Tags.member.1.Value': 'hestia-ses-smtp'} if tag else {}
    try:
        iam(creds, 'CreateUser', UserName=name, Path=IAM_PATH, **extra)
    except AwsError as e:
        if 'EntityAlreadyExists' not in e.aws_code:
            raise


def upgrade(creds, entry, domain, identity, region):
    """A domain that logs in with the connected key itself (IAM refused when it was set up, often
    because a new key's rights hadn't reached IAM yet) gets its own send-only IAM user once IAM
    allows it."""
    try:
        kid, password = smtp_credentials(creds, entry, domain, identity)
    except Fail as e:
        entry['IAM_NOTE'] = str(e)[:200]
        return
    if entry.get('SMTP_FROM') != 'iam':
        return
    time.sleep(15)  # a new IAM key takes a few seconds to reach SES's SMTP servers
    res = subprocess.run([BIN + '/v-add-mail-domain-smtp-relay', entry['USER'], domain, smtp_host(region), kid, password, SMTP_PORT],
                         capture_output=True, text=True)
    if res.returncode != 0:
        entry['IAM_NOTE'] = 'Hestia refused the relay: ' + (res.stdout or res.stderr).strip()[:150]
        return
    entry['KEY_ID'] = kid
    entry.pop('IAM_NOTE', None)
    log_action('Amazon SES: %s now logs in with its own send-only IAM user %s.' % (domain, entry['IAM_USER']),
               None if entry['ACCOUNT'] == 'server' else entry['USER'])


def drop_iam_user(creds, name):
    try:
        for m in iam(creds, 'ListAccessKeys', UserName=name).iter('AccessKeyId'):
            iam(creds, 'DeleteAccessKey', UserName=name, AccessKeyId=m.text)
        for m in iam(creds, 'ListUserPolicies', UserName=name).iter('member'):
            iam(creds, 'DeleteUserPolicy', UserName=name, PolicyName=m.text)
        iam(creds, 'DeleteUser', UserName=name)
    except AwsError as e:
        # A user that isn't there (or no longer is): looked up without its path, so maybe "denied"
        if e.status != 404 and 'NoSuchEntity' not in e.aws_code and not e.denied:
            raise


def step(domain, entry, domains, zones):
    """Take one domain on as far as it can go now. Changes entry; returns the DNS owners touched."""
    entry['CHECKED'] = int(time.time())
    creds = creds_of(entry['ACCOUNT'])
    if not creds:
        # A relay set earlier keeps sending; it just can't be checked or changed from here
        entry.update({'STAGE': 'on' if is_ses_host(relay_of(domain).get('host')) else 'no-key', 'ERROR': ''})
        return set()
    region = creds['REGION']
    entry['REGION'] = region
    relay = relay_of(domain)
    if relay.get('host') and not (is_ses_host(relay['host']) and entry.get('KEY_ID') and relay.get('user') == entry.get('KEY_ID')) \
            and not (entry.get('ADOPTED') == 'yes' and relay['host'] == smtp_host(region)):
        entry.update({'STAGE': 'other-relay', 'OTHER_RELAY': relay['host'], 'ERROR': ''})
        return set()
    identity = identity_for(domain, entry, domains)
    entry['IDENTITY'] = identity
    try:
        try:
            info = ses(creds, 'GET', '/identities/' + identity)
        except AwsError as e:
            if e.status != 404:
                raise
            ses(creds, 'POST', '/identities', {'EmailIdentity': identity,
                                               'DkimSigningAttributes': {'NextSigningKeyLength': 'RSA_2048_BIT'}})
            entry['CREATED_IDENTITY'] = 'yes'
            log_action('Amazon SES: identity %s made for %s.' % (identity, domain), None if entry['ACCOUNT'] == 'server' else entry['USER'])
            info = ses(creds, 'GET', '/identities/' + identity)
        mf = '%s.%s' % (MAIL_FROM_LABEL, identity)
        if (info.get('MailFromAttributes') or {}).get('MailFromDomain') != mf:
            ses(creds, 'PUT', '/identities/%s/mail-from' % identity, {'MailFromDomain': mf, 'BehaviorOnMxFailure': 'USE_DEFAULT_VALUE'})
            info = ses(creds, 'GET', '/identities/' + identity)
        changed, notes = put_records(entry, wanted_records(identity, info, region), zones)
        dkim = (info.get('DkimAttributes') or {}).get('Status', 'PENDING')
        entry.update({
            'DKIM': dkim,
            'VERIFIED': 'yes' if info.get('VerifiedForSendingStatus') else 'no',
            'MAIL_FROM': (info.get('MailFromAttributes') or {}).get('MailFromDomainStatus', 'PENDING'),
            'NOTES': notes,
            'ERROR': '',
        })
        conf = read_conf(None if entry['ACCOUNT'] == 'server' else entry['ACCOUNT'])
        production = conf.get('PRODUCTION') == 'yes'
        if relay.get('host'):
            entry['STAGE'] = 'on' if dkim == 'SUCCESS' else 'on-dkim-' + dkim.lower()
            if entry.get('SMTP_FROM') == 'key' and relay.get('user') == entry.get('KEY_ID'):
                upgrade(creds, entry, domain, identity, region)
            return changed
        if dkim in ('FAILED', 'TEMPORARY_FAILURE'):
            entry['STAGE'] = 'dkim-failed'
        elif dkim != 'SUCCESS' or entry['VERIFIED'] != 'yes':
            entry['STAGE'] = 'records' if any(r['WHERE'] != 'hestia' for r in entry['RECORDS']) else 'verifying'
        elif not production:
            entry['STAGE'] = 'sandbox'
        else:
            kid, password = smtp_credentials(creds, entry, domain, identity)
            res = subprocess.run([BIN + '/v-add-mail-domain-smtp-relay', entry['USER'], domain, smtp_host(region), kid, password, SMTP_PORT],
                                 capture_output=True, text=True)
            del password
            if res.returncode != 0:
                raise Fail(E_INVALID, 'Hestia refused the relay: ' + (res.stdout or res.stderr).strip()[:200])
            entry.update({'STAGE': 'on', 'KEY_ID': kid, 'ON_SINCE': int(time.time()), 'ADOPTED': 'no'})
            log_action('Amazon SES: %s now sends through %s (%s account).' % (
                domain, smtp_host(region), 'the server\'s' if entry['ACCOUNT'] == 'server' else 'its own'),
                None if entry['ACCOUNT'] == 'server' else entry['USER'])
        return changed
    except Fail as e:
        entry.update({'ERROR': str(e)[:300], 'STAGE': entry.get('STAGE') or 'error'})
        return set()


def link(domain, user, account):
    domain = domain.lower().rstrip('.')
    if not DOMAIN_RE.fullmatch(domain):
        raise Fail(E_INVALID, 'invalid domain')
    if not user_exists(user):
        raise Fail(E_NOTEXIST, 'no such user: %s' % user)
    if domain not in mail_domains(user):
        raise Fail(E_NOTEXIST, '%s is not a mail domain of %s' % (domain, user))
    account = 'server' if account == 'server' else user
    if not creds_of(account):
        raise Fail(E_NOTEXIST, 'no AWS key is connected for %s' % ('the server' if account == 'server' else user))
    relay = relay_of(domain)
    if relay.get('host') and not is_ses_host(relay['host']):
        raise Fail(E_EXISTS, '%s already sends through %s; remove that SMTP relay first (Edit Mail Domain)' % (domain, relay['host']))
    with State() as st:
        old = st.domains.get(domain)
        if old and old.get('ACCOUNT') != account and old.get('STAGE', '').startswith('on'):
            raise Fail(E_EXISTS, '%s already sends through Amazon SES in %s; stop that first' % (
                domain, 'the server\'s account' if old.get('ACCOUNT') == 'server' else 'its own account'))
        entry = old if old and old.get('ACCOUNT') == account else {}
        entry.update({'USER': user, 'ACCOUNT': account, 'WANT': 'yes', 'LINKED': entry.get('LINKED') or int(time.time())})
        if relay.get('host') and not entry.get('KEY_ID'):
            entry['ADOPTED'] = 'yes'
        st.domains[domain] = entry
        zones = dns_zones() if account == 'server' else dns_zones(user)
        changed = step(domain, entry, st.domains, zones)
        st.save()
    restart_dns(changed)
    return entry


def unlink(domain, keep_identity=False, entry=None):
    """Stop sending through SES: the relay, the IAM user, the records and identity this made."""
    with State() as st:
        entry = st.domains.get(domain)
        if not entry:
            raise Fail(E_NOTEXIST, '%s is not on Amazon SES here' % domain)
        creds = creds_of(entry['ACCOUNT'])
        relay = relay_of(domain)
        if relay.get('host') and is_ses_host(relay['host']) and (relay.get('user') == entry.get('KEY_ID') or entry.get('ADOPTED') == 'yes'):
            subprocess.run([BIN + '/v-delete-mail-domain-smtp-relay', entry['USER'], domain], capture_output=True)
        notes = []
        if creds:
            name = entry.get('IAM_USER') or (iam_name(domain) if entry.get('ADOPTED') == 'yes' else '')
            if name:
                try:
                    drop_iam_user(creds, name)
                except Fail as e:
                    notes.append('IAM user %s: %s' % (name, e))
            ident = entry.get('IDENTITY', domain)
            shared = [d for d, e in st.domains.items() if d != domain and e.get('IDENTITY') == ident and e.get('ACCOUNT') == entry['ACCOUNT']]
            if entry.get('CREATED_IDENTITY') == 'yes' and not keep_identity and not shared:
                try:
                    ses(creds, 'DELETE', '/identities/' + ident)
                except AwsError as e:
                    if e.status != 404:
                        notes.append('identity %s: %s' % (ident, e))
                owners = set()
                for r in entry.get('RECORDS') or []:
                    if r.get('ADDED') == 'yes' and r.get('ID'):
                        res = subprocess.run([BIN + '/v-delete-dns-record', r['OWNER'], r['ZONE'], str(r['ID']), 'no'], capture_output=True)
                        if res.returncode == 0:
                            owners.add(r['OWNER'])
                restart_dns(owners)
        del st.domains[domain]
        st.save()
    log_action('Amazon SES: %s no longer sends through SES.' % domain, None if entry['ACCOUNT'] == 'server' else entry['USER'])
    return notes


def adopt(st, mails):
    """Relays to SES set before this (configure-ses-domains.sh, or by hand): shown as the server's."""
    for d, v in mails.items():
        if d in st.domains:
            continue
        relay = relay_of(d)
        if is_ses_host(relay.get('host')):
            region = relay['host'].split('.')[1]
            account = 'server'
            st.domains[d] = {'USER': v['USER'], 'ACCOUNT': account, 'WANT': 'yes', 'ADOPTED': 'yes', 'STAGE': 'on',
                             'REGION': region, 'LINKED': int(time.time()), 'CHECKED': 0,
                             'IAM_USER': iam_name(d) if relay.get('user', '').startswith('AKIA') else ''}


def update(only=None, force=False):
    """The cron's run: new domains of automatic accounts, then each domain as far as it can go."""
    mails = mail_domains()
    server = read_conf()
    with State() as st:
        adopt(st, mails)
        # Automatic: a user's own account takes their new mail domains; the server's those of AUTO_USERS
        for d, v in mails.items():
            if d in st.domains or v.get('SUSPENDED') == 'yes' or relay_of(d).get('host'):
                continue
            u = v['USER']
            own = read_conf(u)
            if own.get('KEY_ID') and own.get('AUTO') == 'yes':
                account = u
            elif server.get('KEY_ID') and server.get('AUTO') == 'yes' and u in auto_users(server):
                account = 'server'
            else:
                continue
            st.domains[d] = {'USER': u, 'ACCOUNT': account, 'WANT': 'yes', 'LINKED': int(time.time()), 'AUTO': 'yes'}
        st.save()
        gone = [d for d in st.domains if d not in mails and (not only or d == only)]
    # Mail domains removed from Hestia: what was made for them goes too
    for d in gone:
        try:
            unlink(d)
        except Fail:
            pass
    refreshed, owners, now = set(), set(), time.time()
    with State() as st:
        zones_all = None
        for d, e in sorted(st.domains.items()):
            if (only and d != only) or d not in mails:
                continue
            e['USER'] = mails[d]['USER']
            on = e.get('STAGE') == 'on'
            due = now - int(e.get('CHECKED') or 0) >= (RECHECK if on else WAIT_RECHECK - 30)
            if not (force or due):
                continue
            if e['ACCOUNT'] not in refreshed and creds_of(e['ACCOUNT']):
                c = read_conf(None if e['ACCOUNT'] == 'server' else e['ACCOUNT'])
                if force or now - int(c.get('CHECKED') or 0) >= 3600:
                    refresh_account(e['ACCOUNT'])
                refreshed.add(e['ACCOUNT'])
            if zones_all is None:
                zones_all = dns_zones()
            zones = zones_all if e['ACCOUNT'] == 'server' else {z: o for z, o in zones_all.items() if o == e['USER']}
            owners |= step(d, e, st.domains, zones)
        st.save()
    restart_dns(owners)


def domains_out(user=None):
    """Every mail domain (of one user, or all) with its SES state, for the panel."""
    mails = mail_domains(user)
    state = read_state()
    out = {}
    for d in sorted(mails):
        e = dict(state.get(d) or {})
        e.pop('KEY_ID', None)
        e['USER'] = mails[d]['USER']
        e['SUSPENDED'] = mails[d].get('SUSPENDED', 'no')
        e['LINKED'] = 'yes' if d in state else 'no'
        relay = relay_of(d)
        e['RELAY_HOST'] = relay.get('host', '')
        e.setdefault('STAGE', 'off' if d not in state else '')
        out[d] = e
    return out


def system_relay(on):
    """Website and system mail (the server-wide Exim relay) through the server's account."""
    creds = creds_of('server')
    if on:
        if not creds:
            raise Fail(E_NOTEXIST, 'connect the server\'s AWS account first')
        if read_conf().get('PRODUCTION') != 'yes':
            raise Fail(E_INVALID, 'the server\'s AWS account is still in the SES sandbox: mail to most addresses would bounce')
        if system_relay_state() == 'other':
            raise Fail(E_EXISTS, 'the server already has another SMTP relay; remove it first (Server settings > Mail)')
        policy = json.dumps({'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': ['ses:SendRawEmail', 'ses:SendEmail'], 'Resource': '*'}]})
        name = IAM_PREFIX + 'system'
        try:
            make_iam_user(creds, name)
            iam(creds, 'PutUserPolicy', UserName=name, PolicyName='ses-send-only', PolicyDocument=policy)
            for m in iam(creds, 'ListAccessKeys', UserName=name).iter('AccessKeyId'):
                iam(creds, 'DeleteAccessKey', UserName=name, AccessKeyId=m.text)
            r = iam(creds, 'CreateAccessKey', UserName=name)
            kid, password = r.findtext('.//AccessKeyId'), smtp_password(r.findtext('.//SecretAccessKey'), creds['REGION'])
        except AwsError as e:
            if not e.denied:
                raise
            kid, password = creds['KEY_ID'], smtp_password(creds['SECRET'], creds['REGION'])
        res = subprocess.run([BIN + '/v-add-sys-smtp-relay', smtp_host(creds['REGION']), kid, password, SMTP_PORT], capture_output=True, text=True)
        if res.returncode != 0:
            raise Fail(E_INVALID, 'Hestia refused the relay: ' + (res.stdout or res.stderr).strip()[:200])
        log_action('Amazon SES: website and system mail now go through %s.' % smtp_host(creds['REGION']))
        return 'on'
    if system_relay_state() == 'ses':
        subprocess.run([BIN + '/v-delete-sys-smtp-relay'], capture_output=True)
        if creds:
            try:
                drop_iam_user(creds, IAM_PREFIX + 'system')
            except Fail:
                pass
        log_action('Amazon SES: website and system mail are sent directly again.')
    return 'off'
