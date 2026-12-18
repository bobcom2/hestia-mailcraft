"""Hestia panel: the page joined PCs' tunnel setup script and daily task call (v-manage-tunnel,
web/tunnel/index.php). The script sends no referrer, so the page joins the panel's list of entry
pages. Run with the web/ directory."""
import sys

WEB = sys.argv[1]
path = WEB + '/inc/prevent_csrf.php'
s = open(path, encoding='utf-8', newline='').read()
nl = '\r\n' if '\r\n' in s else '\n'
a = '\t\t\t\t\t"/device-check/index.php",' + nl
if '"/tunnel/index.php"' not in s:
    assert s.count(a) == 1, (path, a[:70], s.count(a))
    open(path, 'w', encoding='utf-8', newline='').write(s.replace(a, a + '\t\t\t\t\t"/tunnel/index.php",' + nl))
print('patched')
