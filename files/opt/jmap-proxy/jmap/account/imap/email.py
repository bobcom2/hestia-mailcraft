import email
from email.policy import default
import re

from .aioimaplib import unquoted
from jmap.parse import asAddresses, asDate, asMessageIds, asText, bodystructure, htmltotext, make, parseStructure, \
    htmlpreview

KEYWORD2FLAG = {
    '$answered':'\\Answered',
    '$flagged': '\\Flagged',
    '$draft':   '\\Draft',
    '$seen':    '\\Seen',
}
FLAG2KEYWORD = {flag.lower(): kw for kw, flag in KEYWORD2FLAG.items()}

def guid_from_id(id):
    """The Dovecot GUID inside a blobId ('G...') or threadId ('T...'); ValueError if none."""
    if not id or id[0] not in 'GT':
        raise ValueError(id)
    return bytes.fromhex(id[1:]).decode()


def keyword2flag(kw):
    return KEYWORD2FLAG.get(kw, None) or kw.encode()


header_re = re.compile(r'^([\w-]+)\s*:\s*(.+?)\r\n(?=[\w\r])',
                       re.I | re.M | re.DOTALL | re.ASCII)


class ImapEmail(dict):
    __slots__ = ()

    def __missing__(self, key):
        try:
            return getattr(self, key)()
        except TypeError:
            raise KeyError(key)
        except AttributeError:
            raise KeyError(key)

    def get_header(self, name: str):
        "Return raw value from last header instance, name needs to be lowercase."
        return self['LASTHEADERS'].get(name, None)

    def EML(self):
        self['EML'] = email.message_from_bytes(self['BODY[]'], policy=default)
        return self['EML']

    def LASTHEADERS(self):
        # make headers dict with only last instance of each header
        # as required by JMAP spec for single header get
        self['LASTHEADERS'] = {name.lower(): raw
                for name, raw in header_re.findall(self['DECODEDHEADERS'])}
        return self['LASTHEADERS']

    def DECODEDHEADERS(self):
        try:
            # Headers are meant to be ASCII; mail that puts raw 8-bit text in them is read as
            # UTF-8 when it is, else as Latin-1, rather than failing the whole request
            raw = bytes(self['BODY[HEADER]'])
            try:
                self['DECODEDHEADERS'] = raw.decode()
            except UnicodeDecodeError:
                self['DECODEDHEADERS'] = raw.decode('latin-1')
            # free memory but keep in dict to avoid fetching it again
            self['BODY[HEADER]'] = None
            return self['DECODEDHEADERS']
        except KeyError:
            match = re.search(rb'\r\n\r\n', self['BODY[]'])
            if match:
                self['DECODEDHEADERS'] = str(memoryview(self['BODY[]'])[:match.end()])
                return self['DECODEDHEADERS']

    def blobId(self):
        # Dovecot's maildir GUID holds '.', ',' and '=': hex keeps the Id valid (RFC 8620 §1.2)
        return 'G' + self['X-GUID'].encode().hex()
        # TODO: OBJECTID extension: return self['EMAILID'][0]

    def threadId(self):
        return 'T' + self['X-GUID'].encode().hex()
        # TODO: OBJECTID extension: self['THREADID'][0]

    def hasAttachment(self):
        # Dovecot with mail_attachment_detection_options = add-flags-on-save
        return '$HasAttachment' in self['FLAGS']

    def headers(self):
        return [{'name': name, 'value': value}
                for name, value in header_re.findall(self['DECODEDHEADERS'])]

    def inReplyTo(self):
        return asMessageIds(self.get_header('in-reply-to'))

    def keywords(self):
        # IMAP system flags with no JMAP keyword (\Recent, \Deleted) are left out: a keyword may not
        # hold a backslash, and keywords are case-insensitive, sent lowercase (RFC 8621 §4.1.1).
        self['keywords'] = {FLAG2KEYWORD.get(f.lower(), f.lower()): True for f in self['FLAGS']
                            if f.lower() in FLAG2KEYWORD or not f.startswith(chr(92))}
        return self['keywords']

    def messageId(self):
        return asMessageIds(self.get_header('message-id'))

    def mailboxIds(self):
        # needs to by set by instanciator
        raise KeyError('mailboxIds')
        # return [self.db.byimapname[self['X-MAILBOX']]['id']]

    def preview(self):
        try:
            # ("FUZZY", text), the text alone, or NIL; the text quoted or as a literal (bytes)
            preview = self['PREVIEW']
            if isinstance(preview, (list, tuple)):
                preview = preview[-1] if preview else None
            if isinstance(preview, (bytes, bytearray)):
                return bytes(preview).decode(errors='replace')
            if isinstance(preview, str) and preview.upper() != 'NIL':
                return unquoted(preview) if preview[:1] == '"' else preview
        except (KeyError, IndexError):
            pass
        try:
            return self.preview_of_body()
        except Exception:
            return ''  # a message is still listed when no preview can be made of it

    def preview_of_body(self):
        for part in self['bodyValues'].values():
            if part['type'] == 'text/plain':
                return part['value'].strip()[:256]
        for part in self['bodyValues'].values():
            if part['type'] == 'text/html':
                return htmlpreview(part['value'], 256)
        return None

    def receivedAt(self):
        return asDate(unquoted(self['INTERNALDATE']))

    def references(self):
        return asMessageIds(self.get_header('references'))

    def replyTo(self):
        return asAddresses(self.get_header('reply-to'))

    def sentAt(self):
        return asDate(self.get_header('date'))

    def size(self):
        try:
            return int(self['RFC822.SIZE'])
        except KeyError:
            return len(self['BODY[]'])

    def subject(self):
        return asText(self.get_header('subject')) or ''

    def _bodystructure(self):
        self['bodyValues'], self['bodyStructure'] \
            = bodystructure(self['blobId'], self['EML'])

    def bodyStructure(self):
        self._bodystructure()
        return self['bodyStructure']

    def bodyValues(self):
        self._bodystructure()
        return self['bodyValues']

    def _parseStructure(self):
        self['textBody'], self['htmlBody'], self['attachments'] \
            = parseStructure([self['bodyStructure']], 'mixed', False)

    def textBody(self):
        self._parseStructure()
        return self['textBody']

    def htmlBody(self):
        self._parseStructure()
        return self['htmlBody']

    def attachments(self):
        self._parseStructure()
        return self['attachments']

    def deleted(self):
        # True is set by instantiator
        return False

    def created(self):
        "Get state when this message was created"
        return EmailState(*parse_email_id(self['id']), 1 << 64)

    def updated(self):
        "Get state when this message was udpated"
        return EmailState(*parse_email_id(self['id'][1]), self['MODSEQ'])

    # Used when creating message
    def FLAGS(self):
        if 'keywords' in self:
            return [keyword2flag(kw) for kw in self['keywords']]
        return ()

    def make_body(self, blobs):
        return make(self, blobs)

# Define address getters
def address_getter(field):
    def get(self):
        self[field] = asAddresses(self.get_header(field))
        return self[field]
    return get

# "from" is python reserved keyword, others are similar
for prop in ('from', 'to', 'cc', 'bcc', 'sender'):
    setattr(ImapEmail, prop, address_getter(prop))


class EmailState:
    __slots__ = ('uidvalidity', 'uid', 'modseq')

    @classmethod
    def from_string(cls, state):
        uidvalidity, uid, modseq = state.split(',')
        return cls(int(uidvalidity), int(uid), int(modseq))

    def __init__(self, uidvalidity, uid, modseq):
        self.uidvalidity = uidvalidity
        self.uid = uid
        self.modseq = modseq

    def __gt__(self, other):
        if isinstance(other, str):
            other = EmailState.from_string(other)
        return (self.uidvalidity, self.uid, self.modseq) > \
               (other.uidvalidity, other.uid, other.modseq)

    def __le__(self, other):
        if isinstance(other, str):
            other = EmailState.from_string(other)
        return (self.uidvalidity, self.uid, self.modseq) <= \
               (other.uidvalidity, other.uid, other.modseq)

    def __str__(self):
        return f"{self.uidvalidity},{self.uid},{self.modseq}"


def parse_email_id(self, id):
    uidvalidity, uid = id.split('-')


# def format_email_id(mailboxid, uidvalidity, uid):
#     "creates message id from components"
#     return f'{mailboxid}_{uidvalidity}_{uid}'
# def parse_email_id(messageid):
#     "parses given messageid to components"
#     mailboxid, uidvalidity, uid = messageid.split('_')
#     return mailboxid, int(uidvalidity), int(uid)

# def format_email_id(mailboxid, uidvalidity, uid):
#     return b2a_base64(
#         bytes.fromhex(mailboxid) +
#         uidvalidity.to_bytes(4, 'big') + 
#         uid.to_bytes(4, 'big'),
#         newline=False
#     ).replace(b'+', b'-').replace(b'/', b'_').decode()
# def parse_email_id(messageid):
#     b = a2b_base64(messageid.encode().replace(b'-', b'+').replace(b'_', b'/'))
#     return b[:16].hex(), \
#            int.from_bytes(b[16:20], 'big'), \
#            int.from_bytes(b[20:24], 'big')


# ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz-_.~"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+_.~"
def base_encode(n: int, b: int = 64, a=ALPHABET):
    if not n:
        return a[0]
    s = ''
    dm = divmod  # Access to locals is faster.
    while n:
        n, r = dm(n, b)
        s = a[r] + s
    return s

ALPHABET_DICT = {c: v for v, c in enumerate(ALPHABET)}
def base_decode(s: str, b: int = 64, d=ALPHABET_DICT):
    n = 0
    for c in s:
        n = n * b + d[c]
    return n
