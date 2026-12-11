"""Hestia panel: the device gate (v-check-mdm-gate). inc/main.php includes inc/hcp_mdm.php, which
asks, for a signed-in account that is not an administrator, whether this browser's device may use
the panel: a device marked lost or retired, or one that fails the device policy where the policy
says block, gets a page that says why. It does nothing while no device is enrolled and lets
everybody through when the question can't be asked. The enroll page (web/mdm) is opened from a
link or a QR code, with no referrer, so it joins the panel's list of entry pages. Run with the
web/ directory."""
import sys

WEB = sys.argv[1]


def edit(path, pairs):
    s = open(path, encoding='utf-8', newline='').read()
    nl = '\r\n' if '\r\n' in s else '\n'
    for a, b in pairs:
        a, b = a.replace('\n', nl), b.replace('\n', nl)
        assert s.count(a) == 1, (path, a[:70], s.count(a))
        s = s.replace(a, b)
    open(path, 'w', encoding='utf-8', newline='').write(s)


FOOTPRINT = '''	require_once dirname(__FILE__) . "/hcp_footprint.php";
}
'''
GATE = FOOTPRINT + '''// Device gate (v-check-mdm-gate): a lost, retired or failing device is refused
if (is_file(dirname(__FILE__) . "/hcp_mdm.php")) {
	require_once dirname(__FILE__) . "/hcp_mdm.php";
}
'''
CHECK = '''					"/device-check/index.php",
'''
ENROL = CHECK + '''					"/mdm/index.php",
					"/mdm/blocked.php",
'''

if 'hcp_mdm.php' not in open(WEB + '/inc/main.php', encoding='utf-8').read():
    edit(WEB + '/inc/main.php', [(FOOTPRINT, GATE)])
if '"/mdm/index.php"' not in open(WEB + '/inc/prevent_csrf.php', encoding='utf-8').read():
    edit(WEB + '/inc/prevent_csrf.php', [(CHECK, ENROL)])
print('patched')
