"""Hestia panel: the computer check (web/device-check, v-add-user-device) as one of the panel's
ways in. Its script is fetched with irm or curl, which send no referrer, and Hestia takes such a
request for a forged one ("Potential CSRF use detected") unless the page is on its list of entry
pages. The page signs nobody in and changes nothing on a GET: it hands out the script, filled in
with a one-time code that must already be waiting. Run with the web/ directory."""
import sys

WEB = sys.argv[1]
path = WEB + '/inc/prevent_csrf.php'
s = open(path, encoding='utf-8', newline='').read()
nl = '\r\n' if '\r\n' in s else '\n'
a = '					"/list/security/index.php",' + nl
assert s.count(a) == 1, (path, s.count(a))
if '"/device-check/index.php"' not in s:
    s = s.replace(a, a + '					"/device-check/index.php",' + nl)
open(path, 'w', encoding='utf-8', newline='').write(s)
print('patched')
