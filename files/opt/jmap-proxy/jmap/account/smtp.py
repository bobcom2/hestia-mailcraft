import hashlib
import aiosmtplib as aiosmtplib

from jmap import errors


class SmtpAccountMixin:
    """
    Implements email submission and identities
    """
    def __init__(self, username, password=None, smtp_host='localhost', smtp_port=25, email=None):
        self.smtp_user = username
        self.smtp_pass = password
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.email = email or username
        # A valid JMAP Id for the one identity (RFC 8620 §1.2)
        self.identity_id = 'i' + hashlib.sha256(self.email.lower().encode()).hexdigest()[:24]
        self.capabilities["urn:ietf:params:jmap:submission"] = {
            "submissionExtensions": {},  # String[String[]] (RFC 8621 §1.3.2)
            "maxDelayedSend": 44236800  # 512 days
        }

        self.identities = {
            self.identity_id: {
                'id': self.identity_id,
                'name': self.name or self.smtp_user,
                'email': self.email,
                'replyTo': [{
                    'name': self.name or self.smtp_user,
                    'email': self.email
                }],
                'bcc': None,
                'textSignature': "",
                'htmlSignature': "",
                'mayDelete': False,
            }
        }

    async def identity_get(self, idmap, ids=None, properties=None, **kwargs):
        lst = []
        notFound = []
        if ids is None:
            ids = ids or self.identities.keys()

        for id in ids:
            try:
                lst.append(self.identities[idmap.get(id)])
            except KeyError:
                notFound.append(id)

        return {
            'accountId': self.id,
            'state': '1',
            'list': lst,
            'notFound': notFound,
        }

    async def indentity_set(self, idmap, ifInState=None, create=None, update=None, destroy=None):
        # TODO
        raise NotImplemented()

    async def identity_changes(self, sinceState, maxChanges=None):
        raise errors.cannotCalculateChanges()

    async def emailsubmission_set(self, idmap, ifInState=None,
                                  create=None, update=None, destroy=None,
                                  onSuccessUpdateEmail=None,
                                  onSuccessDestroyEmail=None):
        oldState = await self.emailsubmission_state()
        if ifInState and ifInState != oldState:
            raise errors.stateMismatch({"newState": oldState})

        # CREATE
        created = {}
        notCreated = {}
        if create:
            for submission in create.values():
                # "#c1": an email created earlier in this request
                submission['emailId'] = idmap.get(submission.get('emailId'))
                submission['identityId'] = idmap.get(submission.get('identityId'))
            emailIds = [e['emailId'] for e in create.values()]
            await self.fill_emails(['blobId', 'sender', 'from', 'to', 'cc', 'bcc'], emailIds)
        else:
            create = {}
        for cid, submission in create.items():
            identity = self.identities.get(submission['identityId'], None)
            if identity is None:
                raise errors.notFound(f"Identity {submission['identityId']} not found")
            email = self.emails.get(submission['emailId'], None)
            if not email:
                raise errors.notFound(f"EmailId {submission['emailId']} not found")
            envelope = submission.get('envelope', None)
            if envelope:
                sender = envelope['mailFrom']['email']
                recipients = [to['email'] for to in envelope['rcptTo']]
            else:
                # TODO: If multiple addresses are present in one of these header fields,
                #       or there is more than one Sender/From header field, the server
                #       SHOULD reject the EmailSubmission as invalid; otherwise,
                #       it MUST take the first address in the last Sender/From header field.
                sender = (email['sender'] or email['from'])[0]['email']
                recipients = set(to['email'] for to in email['to'] or ())
                recipients.update(to['email'] for to in email['cc'] or ())
                recipients.update(to['email'] for to in email['bcc'] or ())

            # The envelope and the message's own From/Sender must be addresses this account may
            # send from: its own, and the shared mailboxes it was given Send for
            allowed = {i['email'].lower() for i in self.identities.values()}
            shown = [a.get('email') or '' for a in (email['sender'] or email['from'] or ())]
            if not shown or sender.lower() not in allowed or any(a.lower() not in allowed for a in shown):
                notCreated[cid] = {'type': 'forbiddenFrom',
                                   'description': 'You can only send as ' + ', '.join(sorted(allowed))}
                continue
            recipients = [r for r in recipients if r]
            if not recipients:
                notCreated[cid] = {'type': 'noRecipients'}
                continue
            body = await self.download(email['blobId'])
            try:
              await aiosmtplib.send(
                bytes(body),
                sender=sender,
                recipients=list(recipients),
                hostname=self.smtp_host,
                port=self.smtp_port,
                username=self.smtp_user,
                password=self.smtp_pass,
                start_tls=True,
                validate_certs=False,  # loopback connection to this server's Exim
              )
            except Exception as e:
                __import__('logging').exception('EmailSubmission: SMTP send failed')
                notCreated[cid] = {'type': 'serverFail', 'description': e.__class__.__name__}
                continue
            id = 'S' + __import__('secrets').token_hex(12)
            idmap.set(cid, id)
            created[cid] = {'id': id}

        updated = []
        destroyed = []
        notDestroyed = []

        result = {
            "accountId": self.id,
            "oldState": oldState,
            "newState": await self.emailsubmission_state(),
            "created": created,
            "notCreated": notCreated,
            "destroyed": destroyed,
            "notDestroyed": notDestroyed,
        }

        if onSuccessUpdateEmail or onSuccessDestroyEmail:
            successfull = set(created.keys())
            successfull.update(updated, destroyed)

            updateEmail = {}
            for id in successfull:
                patch = (onSuccessUpdateEmail or {}).get(f"#{id}", None)
                if patch:
                    updateEmail[create[id]['emailId']] = patch
            destroyEmail = [create[id]['emailId'] for id in successfull if f"#{id}" in (onSuccessDestroyEmail or [])]

            if updateEmail or destroyEmail:
                update_result = await self.email_set(
                    idmap,
                    update=updateEmail,
                    destroy=destroyEmail,
                )
                update_result['method_name'] = 'Email/set'
                return result, update_result
        return result

    async def emailsubmission_state(self):
        return "1"
