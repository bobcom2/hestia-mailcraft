"""Hestia panel: adding a web domain that is a subdomain of one of the user's DNS zones, with "DNS
Support" ticked, no longer makes a zone of its own for it (a zone nobody asks: the registrar points at
the parent's). Its A/AAAA records go into the parent zone instead: v-add-web-domain does that
(HestiaCP kit hook, v-add-dns-on-web-domain), ticked or not. Run with the web/ directory."""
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


ADD_DNS = '''	// Add DNS domain
	if ($_POST["v_dns"] == "on" && empty($_SESSION["error_msg"])) {
'''

PARENT = '''	// A subdomain of one of the user's DNS zones: its records went into that zone (HestiaCP kit:
	// v-add-dns-on-web-domain, run by v-add-web-domain), not into a zone of its own
	if ($_POST["v_dns"] == "on" && empty($_SESSION["error_msg"])) {
		exec(HESTIA_CMD . "v-list-dns-domains " . $user . " json", $hcp_parent_out, $hcp_parent_rv);
		$hcp_parent_zones = $hcp_parent_rv === 0 ? json_decode(implode("", $hcp_parent_out), true) : [];
		foreach (array_keys(is_array($hcp_parent_zones) ? $hcp_parent_zones : []) as $hcp_parent_zone) {
			if (str_ends_with($v_domain, "." . strtolower((string) $hcp_parent_zone))) {
				$_POST["v_dns"] = "parent";
				break;
			}
		}
		unset($hcp_parent_out, $hcp_parent_zones);
	}

'''

edit(WEB + '/add/web/index.php', [
    (ADD_DNS, PARENT + ADD_DNS),
])
print('patched')
