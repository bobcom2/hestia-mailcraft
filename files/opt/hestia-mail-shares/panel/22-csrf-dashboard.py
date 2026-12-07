"""Hestia panel: no "Potential CSRF use detected" between the panel and the security dashboard's
own address (v-change-sys-security-dashboard). Hestia takes a page asked for without a referrer
from its own name for a forged request, unless the page is one of its ways in. A link from the
dashboard to the panel (and back) comes from the other name, and a bookmark from none. The
dashboard's address (data/security-dashboard.panel) is taken as the panel's own, and the SECURITY
page and the dashboard become ways in, like the other lists. Run with the web/ directory."""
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


HELPER = '''// The security dashboard's own address (v-change-sys-security-dashboard): the panel too
function hcp_csrf_trusted($host) {
	return is_string($host) &&
		$host !== "" &&
		preg_match(
			"/^DOMAIN='([a-z0-9.-]{1,253})'/m",
			(string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel"),
			$m,
		) &&
		strtolower($host) === $m[1];
}

function checkStrictness($level) {'''

edit(WEB + '/inc/prevent_csrf.php', [
    ('function checkStrictness($level) {', HELPER),
    ('''				$origin_host = parse_url($_SERVER["HTTP_ORIGIN"], PHP_URL_HOST);
				if (
					strcmp($origin_host, gethostname()) === 0 &&''',
     '''				$origin_host = parse_url($_SERVER["HTTP_ORIGIN"], PHP_URL_HOST);
				if (hcp_csrf_trusted($origin_host)) {
					return checkStrictness(2);
				}
				if (
					strcmp($origin_host, gethostname()) === 0 &&'''),
    ('''					"/reset/index.php",
				])''',
     '''					"/reset/index.php",
					"/list/crowdsec/index.php",
					"/list/security/index.php",
				])'''),
    ('''				$referrer_host = parse_url($_SERVER["HTTP_REFERER"], PHP_URL_HOST);
				if (
					strcmp($referrer_host, gethostname()) === 0 &&''',
     '''				$referrer_host = parse_url($_SERVER["HTTP_REFERER"], PHP_URL_HOST);
				if (hcp_csrf_trusted($referrer_host)) {
					return checkStrictness(2);
				}
				if (
					strcmp($referrer_host, gethostname()) === 0 &&'''),
])
print('patched')
