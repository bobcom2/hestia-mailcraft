"""Hestia panel: visitor footprints (v-change-sys-footprint). inc/main.php includes
inc/hcp_footprint.php (a guest gets a visitor id and the cookie hcp_fp), and a successful login
stitches that visitor to the account before the session is handed over. Both do nothing while
the feature is off and never stop the panel when the footprint can't be written. Run with the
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


HELPERS = '''require_once dirname(__FILE__) . "/helpers.php";
'''
MIDDLEWARE = HELPERS + '''// Visitor footprints (v-change-sys-footprint): a guest gets a visitor id and its cookie
if (is_file(dirname(__FILE__) . "/hcp_footprint.php")) {
	require_once dirname(__FILE__) . "/hcp_footprint.php";
}
'''

ROLE = '''				$_SESSION["userContext"] = $data[$user]["ROLE"];
'''
STITCH = ROLE + '''
				// Visitor footprints: this browser's visitor becomes the account's (v-add-footprint-login)
				if (function_exists("hcp_fp_stitch")) {
					hcp_fp_stitch($v_user, $data[$user]["ROLE"], $ip);
				}
'''

edit(WEB + '/inc/main.php', [(HELPERS, MIDDLEWARE)])
edit(WEB + '/login/index.php', [(ROLE, STITCH)])
print('patched')
