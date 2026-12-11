"""Hestia panel: the page the Hestia app for Android calls (web/mdm/app.php, v-check-mdm-app).
The app sends no referrer, so the page joins the panel's list of entry pages. Run with the web/
directory."""
import sys

WEB = sys.argv[1]
path = WEB + '/inc/prevent_csrf.php'
s = open(path, encoding='utf-8', newline='').read()
nl = '\r\n' if '\r\n' in s else '\n'
a = '\t\t\t\t\t"/mdm/blocked.php",' + nl
if '"/mdm/app.php"' not in s:
    assert s.count(a) == 1, (path, a[:70], s.count(a))
    open(path, 'w', encoding='utf-8', newline='').write(s.replace(a, a + '\t\t\t\t\t"/mdm/app.php",' + nl))
print('patched')
