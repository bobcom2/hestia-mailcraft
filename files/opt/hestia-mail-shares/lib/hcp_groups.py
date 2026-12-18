"""Distribution groups (directory, Exchange track E2): an address of the organization that hands
its mail on to its members, like an Exchange distribution list.

- A group is LOCAL@ORGANIZATION (ORGANIZATION: a mail domain), with a name and members: addresses
  of the same organization (mailboxes, aliases, other groups; a group never ends up inside itself).
- Who may send to it (senders):
    organization  (the default) people signed in with a mailbox of the organization; mail from
                  outside, or from someone not signed in, is refused
    members       only its members (and the members of groups inside it), signed in
    anyone        anyone, from anywhere
- Exim reads two files this writes: /etc/exim4/hcp-groups (who gets the mail) and
  /etc/exim4/hcp-group-senders (who may send, for the groups that are not open to anyone).
  exim-mailrules.py puts the router and the check into Exim's configuration.
- Each group is in its organization's address book (hcp_addressbook), with its members.
"""
import os
import re
import time

GROUPS_LIST = '/etc/exim4/hcp-groups'
SENDERS_LIST = '/etc/exim4/hcp-group-senders'
LOCAL = re.compile(r'[a-z0-9][a-z0-9._-]{0,62}')
DOMAIN = re.compile(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
ADDRESS = re.compile(r'[a-z0-9._%+-]{1,64}@(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
SENDERS = ('organization', 'members', 'anyone')
KEPT = ('calendars', 'postmaster', 'abuse', 'mailer-daemon')     # addresses a group may not take
MOST_MEMBERS = 2000

SCHEMA = '''
CREATE TABLE IF NOT EXISTS mail_groups (
    address TEXT PRIMARY KEY, org TEXT NOT NULL, name TEXT NOT NULL,
    senders TEXT NOT NULL DEFAULT 'organization', added INTEGER NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mail_group_members (
    address TEXT NOT NULL, member TEXT NOT NULL, PRIMARY KEY (address, member));
'''


class Refused(Exception):
    """A request that cannot be done, in words for the person who asked."""


def ready(db):
    db.executescript(SCHEMA)
    return db


def _name(name):
    name = (name or '').strip()
    if not name or len(name) > 80 or re.search(r'[\x00-\x1f\x7f]', name):
        raise Refused('give the group a name, up to 80 characters')
    return name


def group(db, address):
    row = db.execute('SELECT address, org, name, senders, added, by FROM mail_groups WHERE address = ?',
                     ((address or '').lower(),)).fetchone()
    if not row:
        return None
    g = dict(zip(('address', 'org', 'name', 'senders', 'added', 'by'), row))
    g['members'] = [m for (m,) in db.execute('SELECT member FROM mail_group_members WHERE address = ? ORDER BY member',
                                              (g['address'],))]
    return g


def groups(db, org=None):
    rows = db.execute('SELECT address FROM mail_groups' + (' WHERE org = ?' if org else '') + ' ORDER BY address',
                      (org,) if org else ()).fetchall()
    return [group(db, a) for (a,) in rows]


def add(db, address, name, senders='organization', by='', now=None):
    address = (address or '').lower()
    local, _, org = address.partition('@')
    if not ADDRESS.fullmatch(address) or not LOCAL.fullmatch(local) or not DOMAIN.fullmatch(org):
        raise Refused('a group is given an address of the organization, such as sales@example.com')
    if local in KEPT:
        raise Refused('%s@ is kept for the server' % local)
    if senders not in SENDERS:
        raise Refused('who may send to it: ' + ', '.join(SENDERS))
    if group(db, address):
        raise Refused('%s is already a group' % address)
    db.execute('INSERT INTO mail_groups (address, org, name, senders, added, by) VALUES (?, ?, ?, ?, ?, ?)',
               (address, org, _name(name), senders, int(now or time.time()), by))
    return address


def change(db, address, key, value):
    g = group(db, address)
    if not g:
        raise Refused('%s is not a group' % address)
    if key == 'name':
        db.execute('UPDATE mail_groups SET name = ? WHERE address = ?', (_name(value), g['address']))
    elif key == 'senders':
        if value not in SENDERS:
            raise Refused('who may send to it: ' + ', '.join(SENDERS))
        db.execute('UPDATE mail_groups SET senders = ? WHERE address = ?', (value, g['address']))
    else:
        raise Refused('one may change: name, senders')


def remove(db, address):
    address = (address or '').lower()
    db.execute('DELETE FROM mail_group_members WHERE address = ? OR member = ?', (address, address))
    db.execute('DELETE FROM mail_groups WHERE address = ?', (address,))


def _inside(db, address):
    """Every group reached from ADDRESS through its members (ADDRESS included)."""
    seen, todo = set(), [address]
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        todo += [m for (m,) in db.execute('SELECT m.member FROM mail_group_members m JOIN mail_groups g '
                                          'ON g.address = m.member WHERE m.address = ?', (a,))]
    return seen


def add_member(db, address, member):
    g = group(db, address)
    if not g:
        raise Refused('%s is not a group' % address)
    member = (member or '').lower()
    if not ADDRESS.fullmatch(member) or member.rpartition('@')[2] != g['org']:
        raise Refused('a member is an address of %s' % g['org'])
    if member in g['members']:
        return False
    if len(g['members']) >= MOST_MEMBERS:
        raise Refused('a group has at most %d members' % MOST_MEMBERS)
    # (a group inside this one must not have this one inside it)
    if group(db, member) and g['address'] in _inside(db, member):
        raise Refused('%s has %s inside it already' % (member, g['address']))
    db.execute('INSERT INTO mail_group_members (address, member) VALUES (?, ?)', (g['address'], member))
    return True


def remove_member(db, address, member):
    g = group(db, address)
    if not g:
        raise Refused('%s is not a group' % address)
    return db.execute('DELETE FROM mail_group_members WHERE address = ? AND member = ?',
                      (g['address'], (member or '').lower())).rowcount > 0


def everyone_in(db, address):
    """The addresses mail to ADDRESS ends up at: its members, and those of the groups inside it."""
    out = set()
    for a in _inside(db, address):
        for (m,) in db.execute('SELECT member FROM mail_group_members WHERE address = ?', (a,)):
            if not group(db, m):
                out.add(m)
    return sorted(out)


def exim_lists(db):
    """(the text of GROUPS_LIST, the text of SENDERS_LIST). A group with no members is left out:
    its mail goes on as if it were not there (no such address)."""
    gl, sl = [], []
    for g in groups(db):
        if g['members']:
            gl.append('%s: %s\n' % (g['address'], ', '.join(g['members'])))
        if g['senders'] == 'organization':
            sl.append('%s: @%s\n' % (g['address'], g['org']))
        elif g['senders'] == 'members':
            sl.append('%s: %s\n' % (g['address'], ', '.join(everyone_in(db, g['address'])) or 'nobody'))
    return ''.join(gl), ''.join(sl)


def _write(path, body):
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


def write_exim(db, groups_path=GROUPS_LIST, senders_path=SENDERS_LIST):
    gl, sl = exim_lists(db)
    # (who may send first: a new group is never open for a moment)
    a = _write(senders_path, sl)
    b = _write(groups_path, gl)
    return a or b


def for_address_book(db=None):
    """The groups, as the directory gives its groups (hcp_directory.groups), with their address."""
    if db is None:
        import hcp_directory as d
        db = d.connect()
    ready(db)
    return [{'NAME': g['name'], 'ORGANIZATION': g['org'], 'KIND': 'distribution', 'EMAIL': g['address'],
             'MEMBERS': everyone_in(db, g['address'])} for g in groups(db)]


def test():
    import sqlite3
    import tempfile
    db = ready(sqlite3.connect(':memory:'))
    for bad in ('Sales@', 'x@y', 'postmaster@example.com', '-a@example.com'):
        try:
            add(db, bad, 'x')
            raise AssertionError('took ' + bad)
        except Refused:
            pass
    assert add(db, 'Sales@Example.com', 'Sales') == 'sales@example.com'
    try:
        add(db, 'sales@example.com', 'Again')
        raise AssertionError('took it twice')
    except Refused:
        pass
    assert group(db, 'sales@example.com')['senders'] == 'organization'
    assert add_member(db, 'sales@example.com', 'Ana@example.com') and not add_member(db, 'sales@example.com', 'ana@example.com')
    for bad in ('x@other.org', 'nope'):
        try:
            add_member(db, 'sales@example.com', bad)
            raise AssertionError('member ' + bad)
        except Refused:
            pass
    add(db, 'all@example.com', 'Everyone', 'members')
    add_member(db, 'all@example.com', 'sales@example.com')
    add_member(db, 'all@example.com', 'bo@example.com')
    try:
        add_member(db, 'sales@example.com', 'all@example.com')
        raise AssertionError('a loop')
    except Refused:
        pass
    assert everyone_in(db, 'all@example.com') == ['ana@example.com', 'bo@example.com']
    add(db, 'empty@example.com', 'Nobody yet', 'anyone')
    gl, sl = exim_lists(db)
    assert gl == 'all@example.com: bo@example.com, sales@example.com\nsales@example.com: ana@example.com\n', gl
    assert sl == 'all@example.com: ana@example.com, bo@example.com\nsales@example.com: @example.com\n', sl
    change(db, 'sales@example.com', 'senders', 'anyone')
    change(db, 'sales@example.com', 'name', 'Sales team')
    for k, v in (('senders', 'some'), ('owner', 'x')):
        try:
            change(db, 'sales@example.com', k, v)
            raise AssertionError('changed ' + k)
        except Refused:
            pass
    assert 'sales@example.com' not in exim_lists(db)[1]
    book = {g['EMAIL']: g for g in for_address_book(db)}
    assert book['all@example.com']['MEMBERS'] == ['ana@example.com', 'bo@example.com'] and book['sales@example.com']['NAME'] == 'Sales team'
    with tempfile.TemporaryDirectory() as t:
        g, s = os.path.join(t, 'g'), os.path.join(t, 's')
        assert write_exim(db, g, s) and not write_exim(db, g, s)
        assert open(g).read() == exim_lists(db)[0]
    remove_member(db, 'all@example.com', 'bo@example.com')
    remove(db, 'sales@example.com')
    assert everyone_in(db, 'all@example.com') == [] and group(db, 'sales@example.com') is None
    assert exim_lists(db)[1] == 'all@example.com: nobody\n'
    return 'hcp_groups: all checks passed'


if __name__ == '__main__':
    print(test())
