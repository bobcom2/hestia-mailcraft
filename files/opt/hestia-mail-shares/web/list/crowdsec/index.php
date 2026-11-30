<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

$TAB = "CROWDSEC";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Run a Hestia command and decode its json output (null on failure)
function cs_exec_json($cmd, &$return_var = null) {
	$output = [];
	exec(HESTIA_CMD . $cmd, $output, $return_var);
	if ($return_var != 0) {
		return null;
	}
	$data = json_decode(implode("", $output), true);
	return is_array($data) ? $data : null;
}

// Is an address inside an IPv4/IPv6 CIDR range?
function cs_ip_in_range($ip, $range) {
	if (strpos($range, "/") === false) {
		return false;
	}
	[$net, $bits] = explode("/", $range, 2);
	$ip_bin = @inet_pton($ip);
	$net_bin = @inet_pton($net);
	if ($ip_bin === false || $net_bin === false || strlen($ip_bin) !== strlen($net_bin)) {
		return false;
	}
	if (!ctype_digit($bits)) {
		return false;
	}
	$bits = (int) $bits;
	if ($bits > strlen($ip_bin) * 8) {
		return false;
	}
	$bytes = intdiv($bits, 8);
	if (substr($ip_bin, 0, $bytes) !== substr($net_bin, 0, $bytes)) {
		return false;
	}
	$rest = $bits % 8;
	if ($rest === 0) {
		return true;
	}
	$mask = (0xff << (8 - $rest)) & 0xff;
	return (ord($ip_bin[$bytes]) & $mask) === (ord($net_bin[$bytes]) & $mask);
}

// View: server-wide (administrator, not impersonating) or the user's own domains
$cs_admin_view = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]);
$cs_installed = file_exists("/usr/bin/cscli");

if ($cs_admin_view) {
	$cs_sections = [
		"bans" => _("Bans"),
		"alerts" => _("Alerts"),
		"allowlist" => _("Allowlist"),
		"status" => _("Status"),
		"firewall" => _("Web Firewall"),
	];
	$cs_default_section = "bans";
} else {
	$cs_sections = [
		"alerts" => _("Alerts"),
		"bans" => _("Bans"),
		"firewall" => _("Web Firewall"),
	];
	$cs_default_section = "alerts";
}
$cs_section = $_GET["section"] ?? "";
if (!is_string($cs_section) || !array_key_exists($cs_section, $cs_sections)) {
	$cs_section = $cs_default_section;
}

$decisions = [];
$alerts = [];
$allowlist = [];
$status = [];
$wf_rules = [];
$wf_domains = [];
$cs_error = "";

// Visitor's own IP, computed server-side only
$cs_my_ip = get_real_user_ip();
// Exact-IP ban by CrowdSec itself (the visitor may lift it)
$cs_my_ip_banned = false;
// Exact-IP ban set by an administrator (cscli/console): only the administrator can lift it
$cs_my_ip_admin_ban = false;
$cs_my_ip_range = "";

if ($cs_installed) {
	// Cheap per-IP lookup on every page load (never the full decisions list)
	if (!empty($cs_my_ip) && filter_var($cs_my_ip, FILTER_VALIDATE_IP)) {
		$my_decisions = cs_exec_json("v-list-crowdsec-ip " . quoteshellarg($cs_my_ip) . " json", $rv);
		if ($my_decisions === null) {
			$my_decisions = [];
		}
		foreach ($my_decisions as $d) {
			if (!is_array($d) || ($d["TYPE"] ?? "ban") !== "ban") {
				continue;
			}
			$value = (string) ($d["IP"] ?? "");
			$origin = (string) ($d["ORIGIN"] ?? "");
			if ($value === $cs_my_ip || $value === "") {
				if ($origin === "crowdsec") {
					$cs_my_ip_banned = true;
				} else {
					$cs_my_ip_admin_ban = true;
				}
			} elseif ($cs_my_ip_range === "" && cs_ip_in_range($cs_my_ip, $value)) {
				$cs_my_ip_range = $value;
			}
		}
	}

	if ($cs_section === "bans") {
		if ($cs_admin_view) {
			$decisions = cs_exec_json("v-list-crowdsec-decisions '' json", $rv);
		} else {
			$decisions = cs_exec_json("v-list-crowdsec-decisions " . $user . " json", $rv);
		}
		if ($decisions === null) {
			$decisions = [];
			$cs_error = _("Could not read CrowdSec decisions.");
		}
	}

	if ($cs_section === "alerts") {
		if ($cs_admin_view) {
			$alerts = cs_exec_json("v-list-crowdsec-alerts '' json", $rv);
		} else {
			$alerts = cs_exec_json("v-list-crowdsec-alerts " . $user . " json", $rv);
		}
		if ($alerts === null) {
			$alerts = [];
			$cs_error = _("Could not read CrowdSec alerts.");
		}
	}

	if ($cs_section === "allowlist" && $cs_admin_view) {
		$allowlist = cs_exec_json("v-list-crowdsec-allowlist json", $rv);
		if ($allowlist === null) {
			$allowlist = [];
			$cs_error = _("Could not read the CrowdSec allowlist.");
		}
		// Normalise: accept a list of objects or a map keyed by value
		$normalised = [];
		foreach ($allowlist as $k => $item) {
			if (is_array($item)) {
				$value = $item["VALUE"] ?? ($item["IP"] ?? (is_string($k) ? $k : ""));
				$normalised[] = [
					"VALUE" => (string) $value,
					"DESCRIPTION" => (string) ($item["DESCRIPTION"] ?? ($item["COMMENT"] ?? "")),
					"CREATED" => (string) ($item["CREATED"] ?? ($item["CREATED_AT"] ?? "")),
					"EXPIRATION" => (string) ($item["EXPIRATION"] ?? ($item["EXPIRES"] ?? "")),
				];
			} elseif (is_string($item)) {
				$normalised[] = ["VALUE" => $item, "DESCRIPTION" => "", "CREATED" => "", "EXPIRATION" => ""];
			}
		}
		$allowlist = array_values(array_filter($normalised, fn($i) => $i["VALUE"] !== ""));
	}

	if ($cs_section === "status" && $cs_admin_view) {
		$status = cs_exec_json("v-list-crowdsec-status json", $rv);
		if ($status === null) {
			$status = [];
			$cs_error = _("Could not read the CrowdSec status.");
		}
	}
}

// Web firewall works without CrowdSec (plain nginx rules)
if ($cs_section === "firewall") {
	$domains_data = cs_exec_json("v-list-web-domains " . $user . " json", $rv);
	if (is_array($domains_data)) {
		$wf_domains = array_keys($domains_data);
		sort($wf_domains);
	}
	$wf_rules = cs_exec_json("v-list-web-firewall " . $user . " '' json", $rv);
	if ($wf_rules === null) {
		$wf_rules = cs_exec_json("v-list-web-firewall " . $user . " json", $rv);
	}
	if ($wf_rules === null) {
		$wf_rules = [];
		$cs_error = _("Could not read the web firewall rules.");
	}
}

// Web firewall rules grouped by domain (block list first)
$wf_by_domain = [];
foreach ($wf_rules as $id => $rule) {
	if (!is_array($rule) || empty($rule["DOMAIN"])) {
		continue;
	}
	$rule["ID"] = (string) $id;
	$wf_by_domain[$rule["DOMAIN"]][] = $rule;
}
ksort($wf_by_domain);
foreach ($wf_by_domain as $d => $rules) {
	usort($rules, function ($a, $b) {
		$order = ["block" => 0, "allow" => 1];
		$x = $order[$a["ACTION"] ?? ""] ?? 2;
		$y = $order[$b["ACTION"] ?? ""] ?? 2;
		return $x === $y ? (int) $a["ID"] <=> (int) $b["ID"] : $x <=> $y;
	});
	$wf_by_domain[$d] = $rules;
}

$cs_durations = [
	"1h" => _("1 hour"),
	"4h" => _("4 hours"),
	"24h" => _("24 hours"),
	"7d" => _("7 days"),
	"30d" => _("30 days"),
];

// Render page
render_page($user, $TAB, "list_crowdsec");

// Back uri
$_SESSION["back"] = $_SERVER["REQUEST_URI"];
