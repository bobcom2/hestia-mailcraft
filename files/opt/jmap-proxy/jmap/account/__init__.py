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
                 admin=None,
                 ):
        """`shared` is (address, 'read', 'manage' or 'none', may send, {folder: 'read' or 'manage'})
        to open another account's mailbox, or the folders of it that were given by themselves,
        with this sign-in; `send_as` are the other addresses this account may send from.
        `admin` is (address, 'read' or 'full'): the admin mailbox SSO (sso.py) opening another
        account's own mailbox, signed in to Dovecot with a master login as `username`."""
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
        if admin:
            # (admin mailbox SSO) the mailbox is the owner's own; read-only unless opened in full
            owner, mode = admin
            self.id = 'a' + hashlib.sha256(f'admin*{owner}'.lower().encode()).hexdigest()[:24]
            self.name = owner
            self.rights = 'read' if mode == 'read' else None
            email = owner
        FileBlobMixin.__init__(self, storage_path)
        SmtpAccountMixin.__init__(self, username, password, smtp_host, smtp_port, email=email)
        if (shared and not may_send) or (admin and admin[1] == 'read'):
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
        if not self.restricted():
            return await ImapAccount.email_set(self, idmap, ifInState=ifInState, create=create, update=update, destroy=destroy)
        # Mail is changed, added and removed in the folders one manages. In one's own sent folder,
        # only what sending needs: the marks of what one sent, and taking back a copy. What one may
        # not do is refused email by email (the client puts it back), never the whole call: a
        # refused call is asked again at every Send/Receive. Marks (read, flagged, answered) on mail
        # one may only read are kept by the client alone: answered as done, the server untouched.
        managed, sent = self.managed_ids(), self.own_sent_id()
        no = errors.forbidden('This was not given to you to change').to_dict()
        create, update, destroy = dict(create or {}), dict(update or {}), list(destroy or ())
        notCreated, notUpdated, notDestroyed, kept_here = {}, {}, {}, {}
        for key, email in list(create.items()):
            boxes = [idmap.get(id) for id in (email.get('mailboxIds') or ())]
            if not boxes or any(box not in managed for box in boxes):
                notCreated[key] = no
                del create[key]
        await self.fill_emails(['mailboxIds'], [idmap.get(id) for id in list(update) + destroy])

        def boxes_of(id):
            msg = self.emails.get(idmap.get(id))
            return list(msg['mailboxIds']) if msg else []

        for id, patch in list(update.items()):
            boxes = boxes_of(id)
            if not boxes:
                continue  # (not found: the base answers that)
            own_sent = sent is not None and boxes == [sent]
            marks_only = all(path.startswith('keywords') for path in (patch or {}))
            if own_sent or all(box in managed for box in boxes):
                moved_to, other = [], False
                for path, value in (patch or {}).items():
                    if path == 'mailboxIds':
                        moved_to += list(value or ())
                    elif path.startswith('mailboxIds/'):
                        if value:
                            moved_to.append(path.split('/', 1)[1])
                    elif not path.startswith('keywords'):
                        other = True
                if other or (own_sent and not marks_only) or any(idmap.get(box) not in managed for box in moved_to):
                    notUpdated[id] = no
                    del update[id]
            elif marks_only:
                kept_here[id] = None
                del update[id]
            else:
                notUpdated[id] = no
                del update[id]
        for id in list(destroy):
            boxes = boxes_of(id)
            if boxes and not (sent is not None and boxes == [sent]) and any(box not in managed for box in boxes):
                notDestroyed[id] = no
                destroy.remove(id)
        out = await ImapAccount.email_set(self, idmap, ifInState=ifInState, create=create, update=update, destroy=destroy)
        for name, extra in (('notCreated', notCreated), ('updated', kept_here),
                            ('notUpdated', notUpdated), ('notDestroyed', notDestroyed)):
            if extra:
                out[name] = {**(out.get(name) or {}), **extra}
        return out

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
