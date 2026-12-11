"""Hestia panel: the page iPhones, iPads and Macs call for device management
(v-change-sys-mdm-apple, web/mdm/apple.php). The enrollment link is opened from a QR code with
no referrer, so the page joins the panel's list of entry pages. Run with the web/ directory."""
import sys

WEB = sys.argv[1]
path = WEB + '/inc/prevent_csrf.php'
s = open(path, encoding='utf-8', newline='').read()
nl = '\r\n' if '\r\n' in s else '\n'
a = '\t\t\t\t\t"/mdm/blocked.php",' + nl
if '"/mdm/apple.php"' not in s:
    assert s.count(a) == 1, (path, a[:70], s.count(a))
    open(path, 'w', encoding='utf-8', newline='').write(s.replace(a, a + '\t\t\t\t\t"/mdm/apple.php",' + nl))
print('patched')
