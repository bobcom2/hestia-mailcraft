import hashlib

from jmap import errors
from .personal import PersonalAccount
from .imap import ImapAccount
from .smtp import SmtpAccountMixin
from .storage import FileBlobMixin
from .imap.imap_utf7 import imap_utf7_encode


class UserAccount(ImapAccount, FileBlobMixin, SmtpAccountMixin, PersonalAccount):
    sent_folder = None
    folder_rights = {}  # of a shared mailbox: its folders given by themselves, {name: 'read' or 'manage'}

    def __init__(self,
                 username, password,
                 imap_host='127.0.0.1', imap_port=143,
                 storage_path=None,
                 smtp_host='127.0.0.1', smtp_port=587,
                 loop=None,
                 shared=None, send_as=(),
                 ):
        """`shared` is (address, 'read', 'manage' or 'none', may send, {folder: 'read' or 'manage'})
        to open another account's mailbox, or the folders of it that were given by themselves,
        with this sign-in; `send_as` are the other addresses this account may send from."""
        ImapAccount.__init__(self, username, password, imap_host, imap_port, loop)
        email = username
        if shared:
            owner, level, may_send, folders = shared
            self.folder_rights = {imap_utf7_encode(name).decode(): of for name, of in folders.items()}
            self.id = 'a' + hashlib.sha256(f'{owner}*{username}'.lower().encode()).hexdigest()[:24]
            self.name = owner
            self.shared_root = 'shared/' + owner
            self.imapname_all = 'virtual/shared/' + owner
            self.rights = level
            self.is_personal = False
            if may_send and level != 'manage':
                # The folder of one's own in the shared mailbox that the copies of what one sends
                # are filed in (made by Hestia's v-rebuild-mail-account-shares, with the rights)
                self.sent_folder = 'Sent by ' + username.split('@')[0].replace('.', '_')
            email = owner
        FileBlobMixin.__init__(self, storage_path)
        SmtpAccountMixin.__init__(self, username, password, smtp_host, smtp_port, email=email)
        if shared and not may_send:
            self.capabilities.pop('urn:ietf:params:jmap:submission', None)
            self.identities = {}
        for address in send_as:
            id = 'i' + hashlib.sha256(address.lower().encode()).hexdigest()[:24]
            self.identities[id] = {
                'id': id, 'name': address, 'email': address,
                'replyTo': [{'name': address, 'email': address}],
                'bcc': None, 'textSignature': "", 'htmlSignature': "", 'mayDelete': False,
            }

    async def ainit(self):
        await ImapAccount.ainit(self)

    def refuse_unless_managing(self):
        # (Dovecot refuses too, but some of it silently: a flag that isn't kept)
        if self.rights not in (None, 'manage'):
            raise errors.forbidden('This shared mailbox was not given to you to change')

    def level_of(self, relative):
        """What one may do in a folder (named within the account): None in one's own mailbox,
        else 'manage', 'read' or 'none'. What was given for the folder, or for the nearest
        folder it is in, comes before what was given for the whole mailbox."""
        level, best = self.rights, -1
        for folder, of in self.folder_rights.items():
            if (relative == folder or relative.startswith(folder + '/')) and len(folder) > best:
                level, best = of, len(folder)
        return level

    def restricted(self):
        """Is there anything in this account one may not change?"""
        return self.rights is not None and (self.rights != 'manage' or 'read' in self.folder_rights.values())

    def managed_ids(self):
        return {m['id'] for m in self.mailboxes.values() if not m['deleted'] and self.level_of(m.relative()) == 'manage'}

    def refuse(self):
        raise errors.forbidden('This was not given to you to change')

    def own_sent_id(self):
        """The folder one's sent mail is filed in, of a shared mailbox one may send from but not manage."""
        if not self.sent_folder:
            return None
        mailbox = self.byimapname.get(self.shared_root + '/' + self.sent_folder)
        return mailbox['id'] if mailbox and not mailbox['deleted'] else None

    async def email_set(self, idmap, ifInState=None, create=None, update=None, destroy=None):
        if self.restricted():
            # Mail is changed, added and removed in the folders one manages. In one's own sent
            # folder, only what sending needs: the marks of what one sent, and taking back a copy
            managed, sent = self.managed_ids(), self.own_sent_id()
            for email in (create or {}).values():
                boxes = [idmap.get(id) for id in (email.get('mailboxIds') or ())]
                if not boxes or any(box not in managed for box in boxes):
                    self.refuse()
            ids = [idmap.get(id) for id in list(update or ()) + list(destroy or ())]
            await self.fill_emails(['mailboxIds'], ids)
            marks_only = set()
            for id in ids:
                msg = self.emails.get(id)
                boxes = list(msg['mailboxIds']) if msg else []
                if boxes and sent is not None and boxes == [sent]:
                    marks_only.add(id)
                elif not boxes or any(box not in managed for box in boxes):
                    self.refuse()
            for id, patch in (update or {}).items():
                for path, value in (patch or {}).items():
                    if path.startswith('keywords'):
                        continue
                    if path == 'mailboxIds':
                        boxes = list(value or ())
                    elif path.startswith('mailboxIds/'):
                        boxes = [path.split('/', 1)[1]] if value else []
                    else:
                        self.refuse()
                    if idmap.get(id) in marks_only or any(idmap.get(box) not in managed for box in boxes):
                        self.refuse()
        return await ImapAccount.email_set(self, idmap, ifInState=ifInState, create=create, update=update, destroy=destroy)

    async def email_import(self, idmap, ifInState=None, emails=()):
        if self.restricted():
            managed, sent = self.managed_ids(), self.own_sent_id()
            for email in (emails or {}).values():
                boxes = [idmap.get(id) for id in (email.get('mailboxIds') or ())]
                if not boxes or (any(box not in managed for box in boxes) and (sent is None or boxes != [sent])):
                    self.refuse()
        return await ImapAccount.email_import(self, idmap, ifInState=ifInState, emails=emails)

    async def mailbox_set(self, idmap, **kwargs):
        self.refuse_unless_managing()
        return await ImapAccount.mailbox_set(self, idmap, **kwargs)

    async def upload(self, stream, type=None):
        # Overrides ImapAccount.upload
        return await FileBlobMixin.upload(self, stream, type)

    async def download(self, blobId: str):
        try:
            return await FileBlobMixin.download(self, blobId)
        except Exception:
            return await ImapAccount.download(self, blobId)
