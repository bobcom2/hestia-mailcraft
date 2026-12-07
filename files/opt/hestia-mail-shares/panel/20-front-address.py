"""Hestia panel: the visitor's address when the panel is reached through the security dashboard's
own address (v-change-sys-security-dashboard). The web server asks the panel from 127.0.0.1, so
without this every login there would count as coming from the server itself: no ban for a
password guesser, no allowed-addresses check, no session tied to an address. The web server
passes the visitor's address on with a secret only it and the panel can read
(data/security-dashboard.panel); a request without that secret is taken as before. Run with the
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


AFTER = '''	// Handling IPv4-mapped IPv6 address
'''

FRONT = '''	// The security dashboard's own address (v-change-sys-security-dashboard): the web server
	// asks from this machine, passes the visitor's address on and proves it is the one asking
	if (
		in_array($ip, ["127.0.0.1", "::1"], true) &&
		!empty($_SERVER["HTTP_X_HESTIA_FRONT"]) &&
		!empty($_SERVER["HTTP_X_REAL_IP"]) &&
		filter_var($_SERVER["HTTP_X_REAL_IP"], FILTER_VALIDATE_IP) &&
		preg_match(
			"/^SECRET='([0-9a-f]{32,})'/m",
			(string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel"),
			$hcp_front_secret,
		) &&
		hash_equals($hcp_front_secret[1], (string) $_SERVER["HTTP_X_HESTIA_FRONT"])
	) {
		$ip = $_SERVER["HTTP_X_REAL_IP"];
	}

'''

edit(WEB + '/inc/helpers.php', [
    (AFTER, FRONT + AFTER),
])
print('patched')
