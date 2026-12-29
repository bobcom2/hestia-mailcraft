"""HestiaCP kit: the part of the malware sandbox that takes a file apart (hcp_sandbox runs it).

It never runs the file. It is itself run as a child that can do no harm should a hostile file get
the better of one of the parsers: no network, nothing of the server but system libraries (read
only), a private /tmp, and limits on memory, time and what it may write (hcp_sandbox._look).

Usage: hcp_sandbox_look.py FILE NAME [RULES_DIR ...]   -> one JSON object on stdout:
  {KIND, TYPE, FINDINGS: [{CODE, SCORE, TEXT, IN}], FACTS: {...}, LINKS: [...], PARTS: [...]}
A finding's SCORE says how much it counts toward the verdict; IN names the part of an archive, mail
or document it was found in.
"""
import base64
import binascii
import email
import email.policy
import hashlib
import io
import json
import math
import os
import re
import struct
import subprocess
import sys
import zipfile
import zlib

MAX_DEPTH = 3
MAX_PARTS = 150
MAX_PART = 60 * 1024 * 1024
MAX_TOTAL = 250 * 1024 * 1024
TEXT_LOOK = 3 * 1024 * 1024

RUNS = {'exe', 'dll', 'scr', 'com', 'pif', 'cpl', 'msi', 'msp', 'lnk', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'ps1', 'psm1', 'bat', 'cmd',
        'jar', 'reg', 'chm', 'sct', 'url', 'iso', 'img', 'vhd', 'vhdx', 'appx', 'msix', 'apk', 'xll', 'ocx', 'sys', 'application', 'gadget'}
HARMLESS = {'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'gif', 'csv', 'rtf', 'odt', 'zip', 'mp3', 'mp4', 'html', 'htm'}


class Look:
    def __init__(self, rules=()):
        self.findings, self.links, self.parts, self.facts = [], [], [], {}
        self.total, self.rules = 0, None
        try:
            import yara
            files = {}
            for d in rules or []:
                for name in (sorted(os.listdir(d)) if os.path.isdir(d) else []):
                    if name.endswith(('.yar', '.yara')):
                        files['r%d' % len(files)] = os.path.join(d, name)
            if files:
                self.rules = yara.compile(filepaths=files)
        except Exception as e:
            self.facts['YARA'] = 'not used: %s' % str(e)[:120]

    def add(self, code, score, text, where=''):
        if len(self.findings) < 200:
            self.findings.append({'CODE': code, 'SCORE': score, 'TEXT': text[:300], 'IN': where[:200]})

    def link(self, url):
        url = url.strip().rstrip('.,;)>\'"')[:300]
        if url and url not in self.links and len(self.links) < 60:
            self.links.append(url)


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data[:1024 * 1024]:
        counts[b] += 1
    n = min(len(data), 1024 * 1024)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def kind_of(data, name=''):
    """What the file really is, from its first bytes: (kind, words)."""
    h = data[:8]
    if h[:2] == b'MZ':
        return 'pe', 'a Windows program'
    if h[:4] == b'\x7fELF':
        return 'elf', 'a Linux program'
    if h[:4] in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe'):
        return 'macho', 'a Mac program'
    if h[:4] == b'%PDF' or b'%PDF-' in data[:1024]:
        return 'pdf', 'a PDF document'
    if h[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        return 'ole', 'an Office document (old format) or installer'
    if h[:4] == b'PK\x03\x04' or h[:4] == b'PK\x05\x06':
        return 'zip', 'a ZIP archive'
    if h[:6] == b'7z\xbc\xaf\x27\x1c':
        return '7z', 'a 7-Zip archive'
    if h[:4] == b'Rar!':
        return 'rar', 'a RAR archive'
    if h[:2] == b'\x1f\x8b':
        return 'gz', 'a gzip archive'
    if h[:5] == b'{\\rtf':
        return 'rtf', 'an RTF document'
    if h[:4] == b'L\x00\x00\x00' and data[4:20] == b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F':
        return 'lnk', 'a Windows shortcut'
    if len(data) > 0x8006 and data[0x8001:0x8006] == b'CD001':
        return 'iso', 'a disc image'
    if h[:8] == b'conectix' or data[-512:-504] == b'conectix' or h[:8] == b'vhdxfile':
        return 'vhd', 'a virtual disk'
    if h[:4] == b'MSCF':
        return 'cab', 'a Windows cabinet archive'
    if h[:4] == b'ITSF':
        return 'chm', 'a Windows help file'
    if h[:3] == b'\xff\xd8\xff':
        return 'image', 'a JPEG picture'
    if h[:8] == b'\x89PNG\r\n\x1a\n':
        return 'image', 'a PNG picture'
    if h[:4] in (b'GIF8',):
        return 'image', 'a GIF picture'
    head = data[:4096]
    low = head.lower()
    if re.search(rb'^(from|received|return-path|delivered-to|mime-version|x-[a-z-]+|subject|date):', low, re.M) and re.search(rb'^(from|subject|date):', low, re.M):
        return 'mail', 'an email message'
    if b'<html' in low or b'<!doctype html' in low or b'<script' in low or b'<svg' in low:
        return 'html', 'a web page'
    try:
        text = head.decode('utf-8')
    except UnicodeDecodeError:
        if head[:2] in (b'\xff\xfe', b'\xfe\xff'):
            return 'text', 'text'
        return 'data', 'data of no known kind'
    if text.startswith('#!'):
        return 'script', 'a script'
    return 'text', 'text'


def ext_of(name):
    m = re.search(r'\.([A-Za-z0-9]{1,12})$', name.strip().rstrip('. '))
    return m.group(1).lower() if m else ''


# ------------------------------------------------------------------ text and scripts

def _rx(*parts):
    # (kept in pieces: these are things to look for, not things this file does)
    return re.compile(''.join(parts), re.I | re.S)


TEXT_SIGNS = [
    ('ps-encoded', 35, 'starts PowerShell with a hidden, encoded command', _rx(r'power', r'shell(\.exe)?["\']?\s[^\n]{0,200}-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}')),
    ('ps-hidden', 20, 'starts PowerShell with its window hidden', _rx(r'power', r'shell[^\n]{0,200}-w(indowstyle)?\s+h(idden)?\b')),
    ('ps-download', 35, 'downloads something with PowerShell and runs it', _rx(r'(down', r'loadstring|down', r'loadfile|invoke-web', r'request|\biwr\b|\birm\b|start-bits', r'transfer)[^\n]{0,300}(\bi', r'ex\b|invoke-ex', r'pression|start-process|\.exe)')),
    ('ps-iex', 15, 'runs text as a command (Invoke-Expression)', _rx(r'(\bi', r'ex\b\s*\(|invoke-ex', r'pression)')),
    ('wscript', 30, 'starts programs through the Windows script host', _rx(r'(wscript\.sh', r'ell|shell\.appli', r'cation)[^;]{0,400}\.(run|exec|shellexecute)\b')),
    ('activex', 20, 'creates a program object to reach the system', _rx(r'(activexobject|createobject)\s*\(\s*["\'](wscript\.sh', r'ell|scripting\.filesystemobject|msxml2\.xmlhttp|adodb\.stream|shell\.appli', r'cation)')),
    ('lolbin', 30, 'uses a Windows tool that malware uses to fetch or run code', _rx(r'\b(ms', r'hta(\.exe)?\s+(https?:|vbscript:|javascript:)|cert', r'util(\.exe)?\s[^\n]{0,80}-(urlcache|decode)|regs', r'vr32(\.exe)?\s[^\n]{0,80}/i:\s*http|bits', r'admin\s[^\n]{0,80}/transfer|rund', r'll32(\.exe)?\s[^\n]{0,80}(javascript:|,\s*#\d))')),
    ('eval-decode', 20, 'unpacks hidden code and runs it', _rx(r'eval\s*\(\s*(unescape|atob|string\.fromcharcode|decodeuricomponent)\s*\(')),
    ('defender-off', 40, 'switches antivirus protection off or adds an exclusion', _rx(r'(set-mp', r'preference[^\n]{0,120}-disable|add-mp', r'preference[^\n]{0,120}-exclusion|disable', r'antispyware)')),
    ('persist', 20, 'makes itself start with Windows', _rx(r'(currentversion\\\\?run\b|schtasks(\.exe)?\s[^\n]{0,80}/create|\\\\startup\\\\)')),
    ('shadow', 45, 'deletes backup copies, as ransomware does', _rx(r'(vssadmin[^\n]{0,60}delete\s+shadows|wmic[^\n]{0,60}shadowcopy[^\n]{0,40}delete|bcdedit[^\n]{0,80}recoveryenabled\s+no)')),
]
HTML_SIGNS = [
    ('smuggle', 40, 'builds a file inside the page and hands it to the browser to save (HTML smuggling)', _rx(r'(new\s+blob\s*\(|createobjecturl\s*\()[\s\S]{0,4000}(mssaveoropenblob|\.download\s*=|\.click\s*\(\s*\))')),
    ('pass-form', 30, 'asks for a password and sends it to another site', _rx(r'<form[^>]{0,300}action\s*=\s*["\']?https?://[^>]*>[\s\S]{0,6000}type\s*=\s*["\']?password')),
    ('redirect', 10, 'sends the browser on to another address at once', _rx(r'(<meta[^>]{0,80}http-equiv\s*=\s*["\']?refresh[^>]{0,200}url\s*=|(window\.)?location(\.href)?\s*=\s*["\']https?://|location\.replace\s*\(\s*["\']https?://)')),
    ('obfuscated', 15, 'hides its script (long encoded text unpacked at run time)', _rx(r'(atob|unescape|fromcharcode)\s*\([\s\S]{0,200}["\'][A-Za-z0-9+/=%]{600,}')),
]
PHP_SIGNS = [
    ('php-packed', 50, 'unpacks hidden code and runs it, as web shells do', _rx(r'\b(ev', r'al|ass', r'ert|create_function)\s*\(\s*@?\s*(base64_', r'decode|gzin', r'flate|gzun', r'compress|str_', r'rot13|strrev|hex2bin|urldecode)\s*\(')),
    ('php-run-input', 60, 'runs whatever a visitor sends it as a command', _rx(r'\b(sys', r'tem|ex', r'ec|shell_', r'exec|pass', r'thru|po', r'pen|proc_', r'open|ev', r'al|ass', r'ert)\s*\(\s*@?[^;()]{0,60}\$_(GET|POST|REQUEST|COOKIE|SERVER\s*\[\s*.HTTP_)')),
    ('php-call-input', 45, 'calls a function whose name a visitor sends', _rx(r'\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|\$\w+\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*;[^;]{0,200}\$\w+\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)')),
    ('php-shell', 60, 'carries the marks of a known web shell', _rx(r'(c99', r'shell|r57', r'shell|b37', r'4k|Files', r'Man|Indo', r'Xploit|p0w', r'ny|wee', r'vely|Anonymous', r'Fox|ALFA\s?TE', r'aM|WSO\s+[0-9]\.[0-9]|Mini\s?Sh', r'ell|web', r'shell\s*by)')),
    ('php-mailer', 30, 'sends mail to addresses a visitor gives it', _rx(r'\bmail\s*\(\s*\$_(POST|GET|REQUEST)')),
    ('php-writes-files', 25, 'writes files a visitor sends to wherever it is told', _rx(r'(file_put_', r'contents|fwrite|move_uploaded_', r'file)\s*\(\s*[^;]{0,80}\$_(GET|POST|REQUEST|COOKIE)\s*\[')),
]
PICTURES = (b'\xff\xd8\xff', b'\x89PNG', b'GIF8', b'BM', b'RIFF', b'II*\x00', b'MM\x00*')


def look_php(L, data, where):
    s = data[:TEXT_LOOK].decode('utf-8', 'replace')
    for code, score, words, rx in PHP_SIGNS:
        if rx.search(s):
            L.add(code, score, 'It %s.' % words, where)
    if data.startswith(PICTURES):
        L.add('php-in-picture', 70, 'It looks like a picture but has PHP code inside: a way to slip a script past an upload form.', where)
    # (one very long line of code is how packed shells look; real code has line breaks)
    longest = max((len(x) for x in s.split('\n')), default=0)
    if longest > 20000 and len(s) < 3 * longest:
        L.add('php-one-line', 20, 'Almost all of its code is on one very long line, as packed or hidden code is.', where)
    for u in URL.findall(s)[:20]:
        L.link(u)


URL = re.compile(r'https?://[^\s"\'<>\\)\]]{4,300}', re.I)


def look_text(L, data, where, kind, name):
    text = data[:TEXT_LOOK]
    if text[:2] in (b'\xff\xfe', b'\xfe\xff') or (len(text) > 8 and text[1:8:2] == b'\x00\x00\x00\x00'):
        try:
            text = text.decode('utf-16', 'replace').encode('utf-8', 'replace')
        except Exception:
            pass
    s = text.decode('utf-8', 'replace')
    for code, score, words, rx in TEXT_SIGNS + (HTML_SIGNS if kind == 'html' else []):
        if rx.search(s):
            L.add(code, score, 'It %s.' % words, where)
    for u in URL.findall(s)[:80]:
        L.link(u)
    # a long run of encoded text in a script is where the real payload usually sits
    if kind in ('script', 'text') and ext_of(name) in RUNS and re.search(r'[A-Za-z0-9+/]{2000,}={0,2}', s):
        L.add('blob', 15, 'It carries a long block of encoded data.', where)
    if kind == 'html' and re.search(r'<svg[\s\S]{0,5000}<script', s, re.I) and ext_of(name) == 'svg':
        L.add('svg-script', 30, 'It is a picture file (SVG) with a script inside.', where)


# ------------------------------------------------------------------ Windows programs

def look_pe(L, data, where):
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as e:
        L.add('pe-broken', 15, 'It is a Windows program that cannot be read properly (%s).' % str(e)[:80], where)
        return
    facts = {}
    try:
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        signed = bool(sec.VirtualAddress and sec.Size)
    except Exception:
        signed = False
    facts['SIGNED'] = 'yes' if signed else 'no'
    try:
        facts['BUILT'] = int(pe.FILE_HEADER.TimeDateStamp)
        facts['DLL'] = 'yes' if pe.is_dll() else 'no'
    except Exception:
        pass
    if not signed:
        L.add('pe-unsigned', 15, 'The program is not signed by its maker.', where)
    names, packed = [], False
    for s in pe.sections[:40]:
        n = s.Name.rstrip(b'\x00').decode('latin-1')
        names.append(n)
        try:
            e = entropy(s.get_data()[:1024 * 1024])
        except Exception:
            e = 0
        if e > 7.3 and s.SizeOfRawData > 4096:
            packed = True
    if any(n.upper().startswith(('UPX', '.ASPACK', '.THEMIDA', '.VMP', '.MPRESS', '.PETITE', '.ENIGMA')) for n in names):
        L.add('pe-packer', 20, 'The program is packed with a tool that hides its code (%s).' % ', '.join(names[:4]), where)
    elif packed:
        L.add('pe-packed', 10, 'Part of the program is compressed or encrypted.', where)
    try:
        pe.parse_data_directories(directories=[1])
        imports = set()
        for d in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])[:200]:
            for i in d.imports[:2000]:
                if i.name:
                    imports.add(i.name.decode('latin-1'))
        inject = {'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'NtUnmapViewOfSection', 'QueueUserAPC', 'SetThreadContext'} & imports
        if len(inject) >= 2:
            L.add('pe-inject', 25, 'The program can write its code into other running programs (%s).' % ', '.join(sorted(inject)), where)
        if {'SetWindowsHookExA', 'SetWindowsHookExW'} & imports and {'GetAsyncKeyState', 'GetKeyState'} & imports:
            L.add('pe-keys', 20, 'The program can read what is typed on the keyboard.', where)
        if imports and len(imports) < 6 and not pe.is_dll():
            L.add('pe-few-imports', 10, 'The program names almost nothing it uses: its real code is unpacked when it runs.', where)
    except Exception:
        pass
    if not where:
        L.facts['PROGRAM'] = facts


# ------------------------------------------------------------------ Office documents

def vba_decompress(data):
    """MS-OVBA 2.4.1: a compressed container, as VBA keeps its source."""
    if not data or data[0] != 1:
        return b''
    out, pos = bytearray(), 1
    while pos + 2 <= len(data) and len(out) < 4 * 1024 * 1024:
        head = struct.unpack_from('<H', data, pos)[0]
        size, packed = (head & 0x0fff) + 3, head & 0x8000
        end = min(pos + size, len(data))
        pos += 2
        if not packed:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        start = len(out)
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags & (1 << bit):
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 2 > end:
                    pos = end
                    break
                token = struct.unpack_from('<H', data, pos)[0]
                pos += 2
                done = len(out) - start
                bits = max(4, (done - 1).bit_length()) if done > 0 else 4
                bits = min(bits, 12)
                length = (token & (0xffff >> bits)) + 3
                offset = (token >> (16 - bits)) + 1
                for _ in range(length):
                    if offset > len(out):
                        break
                    out.append(out[-offset])
        pos = end
    return bytes(out)


VBA_SIGNS = [
    ('macro-auto', 25, 'runs by itself when the document is opened', re.compile(r'\b(auto_?open|document_open|workbook_open|auto_?close|autoexec|document_close|auto_exec)\b', re.I)),
    ('macro-shell', 30, 'starts other programs', _rx(r'(\bshell\s*\(|wscript\.sh', r'ell|shell\.appli', r'cation|shellexecute|\.run\s|createobject|getobject\s*\()')),
    ('macro-download', 30, 'fetches something from the internet', _rx(r'(urldownloadtofile|msxml2\.|winhttp|xmlhttp|power', r'shell|adodb\.stream|https?://)')),
    ('macro-hide', 15, 'hides what it does (builds its commands from pieces)', re.compile(r'(chr[w$]?\s*\(\s*\d+\s*\)\s*[&+]\s*){6,}|strreverse\s*\(|\bxor\b', re.I)),
]


def look_ole(L, data, where):
    try:
        import olefile
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception as e:
        L.add('ole-broken', 10, 'It claims to be an Office document but cannot be read (%s).' % str(e)[:80], where)
        return
    try:
        streams = ['/'.join(s) for s in ole.listdir(streams=True, storages=False)][:2000]
        low = [s.lower() for s in streams]
        if any(s == 'encryptedpackage' for s in low):
            L.add('doc-locked', 20, 'The document is locked with a password: what is inside cannot be examined.', where)
        if any(s.endswith('\x05summaryinformation') for s in low) and any('!_stringdata' in s or s.startswith('\u4840') for s in low):
            L.add('msi', 30, 'It is a Windows installer package.', where)
        code = b''
        for s in streams:
            parts = s.lower().split('/')
            if 'vba' in parts[:-1] and parts[-1] not in ('dir', '_vba_project', 'project') and not parts[-1].startswith('__srp_'):
                try:
                    raw = ole.openstream(s.split('/')).read(8 * 1024 * 1024)
                except Exception:
                    continue
                # the source follows the compiled part: it starts where a container begins (0x01, then a chunk head)
                for m in re.finditer(rb'\x01[\x00-\xff]\xb0', raw):
                    src = vba_decompress(raw[m.start():])
                    if b'Attribute VB_' in src[:400] or b'Sub ' in src or b'Function ' in src:
                        code += src + b'\n'
                        break
        macros = any('vba' in s.split('/')[:-1] for s in low) or any(s.endswith('macros/project') for s in low)
        if macros:
            L.add('macro', 20, 'The document has macros (programs inside it).', where)
            text = code.decode('latin-1', 'replace')
            for c, score, words, rx in VBA_SIGNS:
                if rx.search(text):
                    L.add(c, score, 'A macro %s.' % words, where)
            for u in URL.findall(text)[:20]:
                L.link(u)
        if any(s.endswith('\x01ole10native') or 'objectpool' in s for s in low):
            L.add('doc-embedded', 15, 'Another file is embedded in the document.', where)
        whole = data[:TEXT_LOOK]
        if re.search(rb'D\x00D\x00E\x00A\x00U\x00T\x00O|DDEAUTO|\x13\s*DDE\b', whole):
            L.add('dde', 35, 'The document asks Word or Excel to start a program (DDE).', where)
    finally:
        ole.close()


def look_ooxml(L, z, where):
    names = z.namelist()[:5000]
    low = [n.lower() for n in names]
    for n in names:
        if n.lower().endswith(('vbaproject.bin', 'vbadata.bin')) and z.getinfo(n).file_size < 30 * 1024 * 1024:
            look_ole(L, z.read(n), where)
    for n in names:
        if n.lower().endswith('.rels') and z.getinfo(n).file_size < 1024 * 1024:
            rels = z.read(n).decode('utf-8', 'replace')
            for m in re.finditer(r'<Relationship\b[^>]*TargetMode\s*=\s*"External"[^>]*>', rels, re.I):
                tag = m.group(0)
                t = re.search(r'Target\s*=\s*"([^"]+)"', tag)
                target = t.group(1) if t else ''
                if re.search(r'/(attachedTemplate|oleObject|frame|subDocument)"', tag, re.I) and re.match(r'(https?|file|\\\\)', target, re.I):
                    L.add('template', 40, 'The document loads its template or an object from another place when opened (%s).' % target[:120], where)
                elif target.lower().startswith(('http', 'mhtml:', 'ms-msdt:', 'file:', '\\\\')):
                    L.link(target)
                    if target.lower().startswith(('mhtml:', 'ms-msdt:')) or '!' in target[-3:]:
                        L.add('remote-object', 45, 'The document reaches for code on another server when opened (%s).' % target[:120], where)
    if any(n.startswith(('word/embeddings/', 'xl/embeddings/', 'ppt/embeddings/')) and not n.endswith(('.xlsx', '.docx', '.pptx', '.emf', '.png')) for n in low):
        L.add('doc-embedded', 15, 'Another file is embedded in the document.', where)
    if any(n.startswith('xl/macrosheets/') for n in low):
        L.add('xlm', 30, 'The workbook has old-style Excel 4 macro sheets, which malware still uses.', where)


def look_rtf(L, data, where):
    low = data[:TEXT_LOOK].lower()
    if b'\\objdata' in low or b'\\objemb' in low or b'\\objupdate' in low:
        L.add('rtf-object', 35, 'The RTF document carries an embedded object, a common way to deliver an exploit.', where)
    if b'equation.3' in low or re.search(rb'4571756174696f6e2e33', low):
        L.add('rtf-equation', 45, 'The RTF document uses the old Equation Editor, which known attacks target.', where)


# ------------------------------------------------------------------ PDF

def look_pdf(L, data, where):
    body = data[:20 * 1024 * 1024]
    # names can be written with #xx escapes to hide them
    flat = re.sub(rb'#([0-9a-fA-F]{2})', lambda m: bytes([int(m.group(1), 16)]), body)
    count = lambda key: len(re.findall(rb'/' + key + rb'\b', flat))
    js, opens, launch, embedded = count(rb'(JavaScript|JS)'), count(rb'(OpenAction|AA)'), count(rb'Launch'), count(rb'EmbeddedFile')
    if launch:
        L.add('pdf-launch', 45, 'The PDF asks the reader to start a program.', where)
    if js and opens:
        L.add('pdf-js-open', 35, 'The PDF runs a script by itself when it is opened.', where)
    elif js:
        L.add('pdf-js', 15, 'The PDF has a script inside.', where)
    if embedded:
        L.add('pdf-embedded', 15, 'Another file is embedded in the PDF.', where)
    if count(rb'Encrypt') and not js:
        L.add('pdf-locked', 5, 'The PDF is encrypted: part of it cannot be examined.', where)
    if count(rb'(XFA|RichMedia|GoToE)'):
        L.add('pdf-odd', 10, 'The PDF uses features that readers rarely need and attacks often do.', where)
    for m in re.finditer(rb'/URI\s*\(([^)]{4,300})\)', flat):
        L.link(m.group(1).decode('latin-1', 'replace'))
    pages = count(rb'Type\s*/Page')
    if pages <= 1 and len(L.links) and len(re.findall(rb'/URI\b', flat)) >= 1 and len(body) < 300 * 1024:
        L.facts.setdefault('PDF', 'one page with a link: often a lure to a sign-in page')


# ------------------------------------------------------------------ shortcuts

def look_lnk(L, data, where):
    text = data.decode('latin-1', 'replace') + data.decode('utf-16-le', 'replace')
    m = _rx(r'(cmd(\.exe)?|power', r'shell(\.exe)?|ms', r'hta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|rund', r'll32(\.exe)?|regs', r'vr32(\.exe)?|cert', r'util|bits', r'admin|conhost)').search(text)
    if m:
        L.add('lnk-run', 50, 'The shortcut starts a command-line program (%s), not a document.' % m.group(1)[:30], where)
    else:
        L.add('lnk', 20, 'It is a Windows shortcut: opening it starts whatever it points to.', where)
    for u in URL.findall(text)[:10]:
        L.link(u)


# ------------------------------------------------------------------ archives, disc images, mail

def seven_list(path):
    try:
        r = subprocess.run(['7z', 'l', '-slt', '-ba', '-p', '--', path], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None, False
    out = r.stdout.decode('utf-8', 'replace')
    locked = 'Encrypted = +' in out or b'password' in r.stderr.lower()
    items = []
    for blockk in out.split('\n\n'):
        d = dict(line.split(' = ', 1) for line in blockk.splitlines() if ' = ' in line)
        if d.get('Path') and d.get('Folder', '-') != '+' and 'D' not in d.get('Attributes', ''):
            try:
                size = int(d.get('Size') or 0)
            except ValueError:
                size = 0
            items.append((d['Path'], size, d.get('Encrypted') == '+'))
    return items, locked


def seven_read(path, member, size):
    if size > MAX_PART:
        return None
    try:
        r = subprocess.run(['7z', 'e', '-so', '-p', '--', path, member], capture_output=True, timeout=120)
        return r.stdout[:MAX_PART] if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def look_archive(L, data, path, where, depth, kind, name):
    tmp = None
    if path is None:
        tmp = '/tmp/part-%d-%d' % (depth, len(L.parts))
        with open(tmp, 'wb') as f:
            f.write(data)
        path = tmp
    try:
        members, locked, reader = [], False, None
        if kind == 'zip':
            try:
                z = zipfile.ZipFile(path)
                infos = z.infolist()[:5000]
                locked = any(i.flag_bits & 1 for i in infos)
                if any(i.filename == '[Content_Types].xml' for i in infos):
                    if not where:
                        L.facts.update(KIND='office', TYPE='an Office document')
                    look_ooxml(L, z, where)
                    if not any(i.filename.lower().endswith(('.bin', '.exe', '.dll', '.js', '.vbs')) for i in infos):
                        return
                members = [(i.filename, i.file_size, bool(i.flag_bits & 1)) for i in infos if not i.is_dir()]
                packed = sum(i.compress_size for i in infos) or 1
                if sum(i.file_size for i in infos) / packed > 200 and sum(i.file_size for i in infos) > 100 * 1024 * 1024:
                    L.add('bomb', 30, 'The archive unpacks to far more than its size (a decompression bomb).', where)

                def reader(m, size, z=z):
                    if size > MAX_PART:
                        return None
                    try:
                        with z.open(m) as f:
                            return f.read(MAX_PART)
                    except Exception:
                        return None
            except zipfile.BadZipFile:
                members = None
        if kind != 'zip' or members is None:
            members, locked = seven_list(path)
            if members is None:
                L.add('archive-unread', 5, 'The archive could not be opened to look inside.', where)
                return
            reader = lambda m, size: seven_read(path, m, size)
        if kind in ('iso', 'vhd'):
            L.add('disc-image', 30, 'It is a disc image: Windows opens it like a folder, and files inside skip the "from the internet" warning.', where)
        if locked:
            L.add('archive-locked', 25, 'The archive is locked with a password: what is inside cannot be examined. Senders of malware do this to get past scanners.', where)
        for m, size, enc in members[:MAX_PARTS]:
            inner = (where + ' > ' if where else '') + m
            e = ext_of(m)
            part = {'NAME': inner[:200], 'SIZE': size}
            L.parts.append(part)
            # (a .js among many files is a website's or a program's own; alone in an archive it is a Windows script)
            if e in RUNS and e not in ('iso', 'img', 'vhd', 'vhdx') and not (e == 'js' and len(members) > 5):
                L.add('archive-program', 30 if len(members) <= 3 else 15, 'The archive holds something that runs when opened (%s).' % m[-80:], where)
            if enc or depth >= MAX_DEPTH or L.total > MAX_TOTAL:
                continue
            blob = reader(m, size)
            if blob is None:
                continue
            L.total += len(blob)
            part['SHA256'] = hashlib.sha256(blob).hexdigest()
            look(L, blob, m, inner, depth + 1, many=len(members) > 5)
        if len(members) > MAX_PARTS:
            L.facts['PARTS_SKIPPED'] = len(members) - MAX_PARTS
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def look_mail(L, data, where, depth):
    try:
        msg = email.message_from_bytes(data[:MAX_PART], policy=email.policy.default)
    except Exception:
        return
    n = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename() or ''
        ctype = part.get_content_type()
        try:
            blob = part.get_payload(decode=True) or b''
        except Exception:
            blob = b''
        if not name and ctype in ('text/plain', 'text/html'):
            for u in URL.findall(blob[:TEXT_LOOK].decode('utf-8', 'replace'))[:40]:
                L.link(u)
            if ctype == 'text/html':
                look_text(L, blob, (where + ' > ' if where else '') + 'the message itself', 'html', 'body.html')
            continue
        n += 1
        if n > 40 or depth >= MAX_DEPTH:
            break
        inner = (where + ' > ' if where else '') + (name or 'an attachment without a name')
        L.parts.append({'NAME': inner[:200], 'SIZE': len(blob), 'SHA256': hashlib.sha256(blob).hexdigest(), 'ATTACHED': 'yes'})
        L.total += len(blob)
        look(L, blob, name or 'attachment', inner, depth + 1)


# ------------------------------------------------------------------ one file, whatever it is

def look(L, data, name, where='', depth=0, path=None, many=False):
    kind, words = kind_of(data, name)
    ext = ext_of(name)
    if not where:
        L.facts.update(KIND=kind, TYPE=words, EXT=ext, ENTROPY=round(entropy(data), 2))
    # what it is called against what it is
    stem = re.sub(r'\.[A-Za-z0-9]{1,12}$', '', name.strip().rstrip('. '))
    if ext in RUNS and ext_of(stem) in HARMLESS:
        L.add('double-ext', 45, 'Its name ends in two extensions (%s): it is made to look like a document but runs when opened.' % name[-60:], where)
    if re.search(r'[\u202a-\u202e\u2066-\u2069]', name):
        L.add('name-trick', 50, 'Its name has hidden characters that reverse how it is shown, to disguise what it is.', where)
    if re.search(r'\s{6,}\.[A-Za-z0-9]{2,5}$', name):
        L.add('name-spaces', 35, 'Its name has a long gap before the real extension, to push it out of sight.', where)
    if kind in ('pe', 'elf', 'macho') and ext not in RUNS | {'', 'bin', 'so', 'mui', 'node', 'pyd', 'efi', 'ax', 'drv', 'tmp', 'dat'}:
        L.add('disguised', 60, 'It is %s, but its name says .%s.' % (words, ext), where)
    elif kind in ('pe',) and where:
        L.add('program', 20, 'It is a Windows program.', where)
    elif kind == 'pe' and not where:
        L.add('program', 10, 'It is a Windows program: it does whatever it was written to do when opened.', where)
    if kind in ('html',) and ext in ('pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png'):
        L.add('disguised', 40, 'It is a web page, but its name says .%s.' % ext, where)
    if ext in ('js', 'jse', 'vbs', 'vbe', 'wsf', 'hta', 'ps1', 'bat', 'cmd', 'scr', 'jar', 'reg', 'sct', 'url') and kind in ('text', 'script', 'html', 'data', 'zip') and not (ext == 'js' and many):
        L.add('script-file', 25, 'It is a script (.%s): Windows runs it when it is opened.' % ext, where)
    if kind == 'chm':
        L.add('chm', 30, 'It is a Windows help file, which can run programs when opened.', where)

    if kind == 'pe':
        look_pe(L, data, where)
    elif kind == 'ole':
        look_ole(L, data, where)
    elif kind == 'rtf':
        look_rtf(L, data, where)
    elif kind == 'pdf':
        look_pdf(L, data, where)
    elif kind == 'lnk':
        look_lnk(L, data, where)
    elif kind in ('zip', '7z', 'rar', 'gz', 'cab', 'iso', 'vhd'):
        look_archive(L, data, path if depth == 0 else None, where, depth, kind, name)
    elif kind == 'mail':
        look_mail(L, data, where, depth)
    if b'<?php' in data[:TEXT_LOOK] or (ext in ('php', 'phtml', 'phar', 'php5', 'php7', 'pht') and b'<?' in data[:TEXT_LOOK]):
        if not where:
            L.facts.update(KIND='php', TYPE='a PHP script' if not data.startswith(PICTURES) else L.facts.get('TYPE', ''))
        look_php(L, data, where)
    if kind in ('text', 'script', 'html') or (kind == 'data' and ext in RUNS):
        look_text(L, data, where, kind, name)
    if L.rules is not None and len(data) <= MAX_PART:
        try:
            for m in L.rules.match(data=data, timeout=30)[:20]:
                meta = m.meta or {}
                try:
                    score = max(0, min(100, int(meta.get('score', 30))))
                except (TypeError, ValueError):
                    score = 30
                L.add('yara:' + m.rule[:60], score, 'It matches the rule %s%s.' % (m.rule[:60], ': ' + str(meta.get('description'))[:160] if meta.get('description') else ''), where)
        except Exception:
            pass


def main():
    path, name = sys.argv[1], sys.argv[2]
    L = Look(sys.argv[3:])
    with open(path, 'rb') as f:
        data = f.read(MAX_PART + 1)
    if len(data) > MAX_PART:
        L.facts['CUT'] = 'yes'
        data = data[:MAX_PART]
    L.total = len(data)
    try:
        look(L, data, name, path=path)
    except MemoryError:
        L.add('too-much', 10, 'It could not be examined to the end: it needs more memory than the sandbox gives.')
    except RecursionError:
        L.add('too-deep', 10, 'It could not be examined to the end: it is nested too deep.')
    json.dump({'KIND': L.facts.get('KIND', ''), 'TYPE': L.facts.get('TYPE', ''), 'FINDINGS': L.findings, 'FACTS': L.facts,
               'LINKS': L.links, 'PARTS': L.parts[:MAX_PARTS]}, sys.stdout)


if __name__ == '__main__':
    main()
