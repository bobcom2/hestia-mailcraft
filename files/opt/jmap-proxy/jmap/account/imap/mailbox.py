from jmap.account.imap.imap_utf7 import imap_utf7_decode, imap_utf7_encode

KNOWN_SPECIALS = set('\\HasChildren \\HasNoChildren \\NoSelect \\NoInferiors \\UnMarked \\Subscribed'.lower().split())

# special use or name magic
ROLE_MAP = {
  'inbox': 'inbox',

  'drafts': 'drafts',
  'draft': 'drafts',
  'draft messages': 'drafts',

  'bulk': 'junk',
  'bulk mail': 'junk',
  'junk': 'junk',
  'junk mail': 'junk',
  'spam': 'junk',
  'spam mail': 'junk',
  'spam messages': 'junk',

  'archive': 'archive',
  'sent': 'sent',
  'sent items': 'sent',
  'sent messages': 'sent',

  'deleted messages': 'trash',
  'trash': 'trash',

  '\\inbox': 'inbox',
  '\\trash': 'trash',
  '\\sent': 'sent',
  '\\junk': 'junk',
  '\\spam': 'junk',
  '\\archive': 'archive',
  '\\drafts': 'drafts',
  '\\all': 'all',
}


class ImapMailbox(dict):
    __slots__ = ('db',)

    def __missing__(self, key):
        return getattr(self, key)()

    def relative(self):
        """The mailbox's name within its account. A shared mailbox's folders are
        shared/<address>/<folder> on the server, and its Inbox is shared/<address>."""
        root = getattr(self.db, 'shared_root', None)
        imapname = self['imapname']
        if root:
            if imapname == root:
                return 'INBOX'
            if imapname.startswith(root + self['sep']):
                return imapname[len(root) + 1:]
        return imapname

    def name(self):
        relative = self.relative()
        try:
            parentname, name = relative.rsplit(self['sep'], maxsplit=1)
        except ValueError:
            name = relative
        self['name'] = imap_utf7_decode(name.encode())
        return self['name']

    def parentId(self):
        root = getattr(self.db, 'shared_root', None)
        try:
            parentname, name = self.relative().rsplit(self['sep'], maxsplit=1)
            if root:
                parentname = root if parentname == 'INBOX' else root + self['sep'] + parentname
            self['parentId'] = self.db.byimapname[parentname]['id']
        except (ValueError, KeyError):
            # (KeyError: a folder shared by itself, in a folder that wasn't)
            self['parentId'] = None
        return self['parentId']
        
    def role(self):
        # IMAP SPECIAL-USE flag first (RFC 6154), then a well-known folder name.
        # (The 2021 code took the first non-structural flag of an unordered set.)
        special = {'\\sent': 'sent', '\\drafts': 'drafts', '\\junk': 'junk', '\\trash': 'trash',
                   '\\archive': 'archive', '\\all': 'all', '\\flagged': 'flagged', '\\important': 'important'}
        roles = sorted(special[f.lower()] for f in self['flags'] if f.lower() in special)
        self['role'] = roles[0] if roles else ROLE_MAP.get(self.relative().lower(), None)
        own_sent = getattr(self.db, 'sent_folder', None)
        if own_sent:
            # A shared mailbox one sends from without managing it: what is sent is filed in
            # a folder of one's own, not in its Sent
            if self.relative() == own_sent:
                self['role'] = 'sent'
            elif self['role'] == 'sent':
                self['role'] = None
        return self['role']

    def sortOrder(self):
        return 2 if self['role'] else (1 if self['role'] == 'inbox' else 3)

    def isSubscribed(self):
        return '\\subscribed' in self['flags']

    def totalEmails(self):
        return 0

    def unreadEmails(self):
        return 0

    def totalThreads(self):
        return self['totalEmails']

    def unreadThreads(self):
        return self['unreadEmails']

    def myRights(self):
        can_select = '\\noselect' not in self['flags']
        # A shared mailbox given to read only (the server refuses the rest anyway)
        level_of = getattr(self.db, 'level_of', None)
        write = ((level_of(self.relative()) if level_of else None) in (None, 'manage')
                 or self.relative() == getattr(self.db, 'sent_folder', None))
        # Folders are made, renamed and removed by who manages the whole mailbox
        arrange = write and getattr(self.db, 'rights', None) in (None, 'manage')
        self['myRights'] = {
            'mayReadItems': can_select,
            'mayAddItems': can_select and write,
            'mayRemoveItems': can_select and write,
            'maySetSeen': can_select and write,
            'maySetKeywords': can_select and write,
            'mayCreateChild': arrange,
            'mayRename': False if self['role'] or not arrange else True,
            'mayDelete': False if self['role'] or not arrange else True,
            'maySubmit': can_select and bool(getattr(self.db, 'identities', None)),
        }
        return self['myRights']

    def imapname(self):
        encname = imap_utf7_encode(self['name']).decode()
        if self['parentId']:
            parent = self.db.mailboxes[self['parentId']]
            self['imapname'] = parent['imapname'] + parent['sep'] + encname
        else:
            root = getattr(self.db, 'shared_root', None)
            self['imapname'] = root + '/' + encname if root else encname
        return self['imapname']

    def created(self):
        return self['uidvalidity']

    def updated(self):
        return self['uidvalidity'] * self['uidnext']

    def deleted(self):
        return None

