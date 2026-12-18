"""Mail passwords moving into the directory (Phase 2), without anyone being asked to reset.

Hestia keeps each mailbox's password as a one-way hash, which the directory cannot use. So a
password moves the next time its owner signs in to mail:

  copy     After Dovecot has accepted a password from Hestia's file, a second step (Lua,
           COPY_LUA, run only for a sign-in already accepted) writes it into SPOOL, a folder in
           memory only root and Dovecot reach. process() (root) takes it at once, checks it
           against Hestia's hash itself, sets it on the person in the directory and records the
           move: the mailbox and a fingerprint of Hestia's hash at the time, never the password.
  switch   As copy, and a mailbox whose password has moved is listed in SWITCHED. For those,
           a first step (GATE_LUA, before Hestia's file) asks the domain controller: it signs in
           as the person (ldapwhoami over LDAPS, no account of the kit's involved). Right: let in.
           Wrong: refused. The domain controller not answering: Hestia's file decides.

A password changed in Hestia (the panel, MailCraft) changes Hestia's hash: reconcile() sees the
fingerprint differ, the move is forgotten and the mailbox goes back to Hestia's file until its
next sign-in moves the new password. PASSWORDS=off takes every step out of Dovecot (reapply).
"""
import binascii
import hashlib
import os
import re
import time

import hcp_directory as d

SPOOL = '/run/hcp-pwmove'
SWITCHED = '/etc/dovecot/hcp-directory-switched'
GATE_LUA = '/etc/dovecot/hcp-directory-gate.lua'
COPY_LUA = '/etc/dovecot/hcp-directory-copy.lua'
GATE_CONF = '/etc/dovecot/conf.d/09-hcp-directory.conf'
COPY_CONF = '/etc/dovecot/conf.d/98-hcp-directory.conf'
TMPFILES = '/etc/tmpfiles.d/hcp-pwmove.conf'
HESTIA_MAIL = '/etc/exim4/domains'
ADDRESS = re.compile(r'[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}')
MARK_PERSON = d.MARK + ':person:'


def _table(db):
    db.execute('CREATE TABLE IF NOT EXISTS moved (mailbox TEXT PRIMARY KEY, fp TEXT NOT NULL, at INTEGER NOT NULL)')


def hestia_hash(mailbox, root=HESTIA_MAIL):
    """The mailbox's hash in Hestia's password file ('' when there is none)."""
    local, _, domain = mailbox.partition('@')
    try:
        with open(os.path.join(root, domain, 'passwd'), encoding='utf-8') as f:
            for line in f:
                parts = line.rstrip('\n').split(':')
                if len(parts) > 1 and parts[0].lower() == local:
                    return re.sub(r'^\{[A-Z0-9-]+\}', '', parts[1])
    except OSError:
        pass
    return ''


def fingerprint(h):
    return hashlib.sha256(h.encode()).hexdigest() if h else ''


def hestia_takes(password, h):
    """Hestia's own hash takes PASSWORD (bcrypt: Hestia writes BLF-CRYPT)."""
    if not h.startswith(('$2y$', '$2b$', '$2a$')):
        return False
    import bcrypt
    try:
        return bcrypt.checkpw(password.encode('utf-8'), h.encode())
    except ValueError:
        return False


def _read(path):
    """One spool file: hex(mailbox), hex(password). Removed before anything else is done."""
    try:
        with open(path, encoding='ascii') as f:
            lines = f.read().split('\n')
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    try:
        return binascii.unhexlify(lines[0]).decode('utf-8').lower(), binascii.unhexlify(lines[1]).decode('utf-8')
    except (IndexError, ValueError, UnicodeDecodeError):
        return None, None


def person_dn(backend, mailbox):
    """The person the sync made for MAILBOX (None if there is none)."""
    from ldap3.utils.conv import escape_filter_chars
    backend.c.search('OU=Organizations,' + backend.base,
                     '(&(objectClass=user)(userPrincipalName=%s)(adminDescription=%s*))' % (escape_filter_chars(mailbox), MARK_PERSON),
                     attributes=['userAccountControl'])
    return backend.c.entries[0].entry_dn if backend.c.entries else None


def process(db, conf, backend_factory, spool=SPOOL, root=HESTIA_MAIL, now=None):
    """Every password waiting in SPOOL. Returns {'moved', 'already', 'refused', 'unknown', 'failed'}."""
    _table(db)
    got = {'moved': 0, 'already': 0, 'refused': 0, 'unknown': 0, 'failed': 0}
    try:
        every = os.listdir(spool)
    except OSError:
        return got
    names = sorted(n for n in every if n.endswith('.mv'))
    # a check or a write that never finished (Dovecot stopped half way) is not left lying in memory
    for n in every:
        if not n.endswith('.mv'):
            try:
                if os.stat(os.path.join(spool, n)).st_mtime < time.time() - 120:
                    os.remove(os.path.join(spool, n))
            except OSError:
                pass
    backend = None
    try:
        for name in names:
            mailbox, password = _read(os.path.join(spool, name))
            if conf.get('PASSWORDS', 'off') == 'off' or not mailbox or not ADDRESS.fullmatch(mailbox):
                got['refused'] += 1
                continue
            h = hestia_hash(mailbox, root)
            if not hestia_takes(password, h):
                # not what Hestia has: nothing comes into the directory but what Hestia already took
                got['refused'] += 1
                continue
            fp = fingerprint(h)
            row = db.execute('SELECT fp FROM moved WHERE mailbox = ?', (mailbox,)).fetchone()
            if row and row[0] == fp:
                got['already'] += 1
                continue
            try:
                if backend is None:
                    backend = backend_factory()
                dn = person_dn(backend, mailbox)
                if not dn:
                    got['unknown'] += 1
                    continue
                backend.c.modify(dn, {'unicodePwd': [(backend.ldap3.MODIFY_REPLACE, [('"%s"' % password).encode('utf-16-le')])]})
            except Exception as e:
                got['failed'] += 1
                d.note('a password could not be moved into the directory (%s)' % type(e).__name__, mailbox=mailbox)
                continue
            db.execute('INSERT OR REPLACE INTO moved (mailbox, fp, at) VALUES (?, ?, ?)', (mailbox, fp, int(now or time.time())))
            db.commit()
            got['moved'] += 1
            d.note('password moved into the directory', mailbox=mailbox)
    finally:
        password = None
        if backend is not None:
            backend.close()
    return got


def reconcile(db, conf, root=HESTIA_MAIL, switched=SWITCHED):
    """Moves whose Hestia hash changed since (a password changed in Hestia) are forgotten; the list
    of switched mailboxes is written. Returns (forgotten, switched)."""
    _table(db)
    forgotten = 0
    for mailbox, fp in db.execute('SELECT mailbox, fp FROM moved').fetchall():
        if fingerprint(hestia_hash(mailbox, root)) != fp:
            db.execute('DELETE FROM moved WHERE mailbox = ?', (mailbox,))
            forgotten += 1
            d.note('password changed in Hestia: mail checks Hestia again until the next sign-in', mailbox=mailbox)
    db.commit()
    names = [r[0] for r in db.execute('SELECT mailbox FROM moved ORDER BY mailbox')] if conf.get('PASSWORDS') == 'switch' else []
    write_list(switched, names)
    return forgotten, len(names)


def write_list(path, names):
    text = ''.join(n + '\n' for n in names)
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == text:
                return False
    except OSError:
        if not os.path.isdir(os.path.dirname(path)):
            return False
    with open(path + '.new', 'w', encoding='utf-8') as f:
        f.write(text)
    try:
        import grp
        os.chown(path + '.new', 0, grp.getgrnam('dovecot').gr_gid)
    except (KeyError, PermissionError, ImportError):
        pass
    os.chmod(path + '.new', 0o640)
    os.replace(path + '.new', path)
    return True


def moved(db):
    _table(db)
    return {r[0]: r[1] for r in db.execute('SELECT mailbox, at FROM moved')}


# --- Dovecot's steps ----------------------------------------------------------------------------

_LUA_COMMON = r'''-- HestiaCP kit (hcp_pwmove): written by reapply, do not edit here.
local SPOOL = "/run/hcp-pwmove/"
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local function valid(user)
  return user ~= nil and #user <= 254 and user:match("^[a-z0-9._%+-]+@[a-z0-9.-]+$") ~= nil
end
local function master(req)
  -- an administrator opening the mailbox with their own (master) password
  local m = req.master_user
  return m ~= nil and m ~= ""
end
local function token()
  local f = io.open("/dev/urandom", "rb")
  local b = f:read(12)
  f:close()
  return hex(b)
end
-- (Dovecot 2.4: the second value is nil or a table of extra fields)
function auth_passdb_lookup(req)
  -- (a lookup without a password, as for a master sign-in: this step has nothing to say)
  return dovecot.auth.PASSDB_RESULT_USER_UNKNOWN, nil
end
'''

GATE_TAIL = r'''
-- Before Hestia's file: a mailbox whose password has moved is checked by the domain controller.
local SWITCHED = "/etc/dovecot/hcp-directory-switched"
local DC = "ldaps://%(dc)s"
local CA = "%(ca)s"
local function switched(user)
  local f = io.open(SWITCHED, "r")
  if not f then return false end
  for line in f:lines() do
    if line == user then f:close() return true end
  end
  f:close()
  return false
end
-- (Dovecot runs this without a PATH: every program by its full path)
function auth_passdb_lookup(req)
  -- a lookup without a password (a master sign-in): Hestia's file answers it
  return dovecot.auth.PASSDB_RESULT_NEXT, nil
end
function auth_password_verify(req, pass)
  local user = string.lower(req.user or "")
  if master(req) or not valid(user) or not switched(user) then
    return dovecot.auth.PASSDB_RESULT_NEXT, nil
  end
  local name = SPOOL .. ".chk-" .. token()
  local f = io.open(name, "w")
  if not f then return dovecot.auth.PASSDB_RESULT_NEXT, nil end
  f:write(pass)
  f:close()
  local p = io.popen(string.format("LDAPTLS_CACERT=%%s LDAPTLS_REQCERT=demand /usr/bin/timeout 8 /usr/bin/ldapwhoami -x -H %%s -D %%s -y %%s >/dev/null 2>&1; echo $?", CA, DC, user, name), "r")
  local out = p:read("*l") or ""
  p:close()
  os.remove(name)
  if out == "0" then return dovecot.auth.PASSDB_RESULT_OK, nil end
  if out == "49" then return dovecot.auth.PASSDB_RESULT_PASSWORD_MISMATCH, nil end
  -- the domain controller did not answer: Hestia's file decides
  return dovecot.auth.PASSDB_RESULT_NEXT, nil
end
'''

COPY = _LUA_COMMON + r'''
-- After Hestia's file accepted the password (this step is skipped otherwise): it goes to the
-- spool, where root checks it against Hestia's hash again and sets it in the directory.
function auth_password_verify(req, pass)
  local user = string.lower(req.user or "")
  if valid(user) and not master(req) then
    local name = SPOOL .. token()
    local f = io.open(name .. ".tmp", "w")
    if f then
      f:write(hex(user) .. "\n" .. hex(pass) .. "\n")
      f:close()
      os.rename(name .. ".tmp", name .. ".mv")
    end
  end
  return dovecot.auth.PASSDB_RESULT_OK, nil
end
'''

GATE_BLOCK = '''# HestiaCP kit (hcp_pwmove): before Hestia's file, a mailbox whose password moved into the
# directory is checked there. Written by reapply while PASSWORDS=switch.
passdb hcp-directory-gate {
  driver = lua
  lua_file = %s
  result_success = return-ok
  result_failure = return-fail
  result_internalfail = continue
}
''' % GATE_LUA

COPY_BLOCK = '''# HestiaCP kit (hcp_pwmove): after Hestia's file accepted a password, it is handed on to be set
# in the directory too. Skipped for any sign-in not already accepted. Written by reapply while
# PASSWORDS is copy or switch.
# Hestia's own step (auth-passwdfile.conf.ext) ends the sign-in when it accepts a password; here it
# goes on to the step below instead (the same block name adds to Hestia's, its file is not touched).
passdb passwd-file {
  result_success = continue-ok
}

passdb hcp-directory-copy {
  driver = lua
  lua_file = %s
  skip = unauthenticated
  result_success = return-ok
  result_failure = return-ok
  result_internalfail = return-ok
}
''' % COPY_LUA


def files(conf):
    """{path: text} Dovecot needs for PASSWORDS (none when off)."""
    mode = conf.get('PASSWORDS', 'off')
    if mode == 'off':
        return {}
    out = {TMPFILES: '# HestiaCP kit (hcp_pwmove): passwords on their way into the directory, in memory only\n'
                     'd %s 0730 root dovecot -\n' % SPOOL,
           COPY_LUA: COPY, COPY_CONF: COPY_BLOCK}
    if mode == 'switch':
        out[GATE_LUA] = _LUA_COMMON + GATE_TAIL % {'dc': conf.get('DC_HOST') or '', 'ca': conf.get('DC_CA') or d.DEFAULTS['DC_CA']}
        out[GATE_CONF] = GATE_BLOCK
    return out


ALL = (TMPFILES, COPY_LUA, COPY_CONF, GATE_LUA, GATE_CONF)
