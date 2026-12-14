<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

$TAB = "CROWDSEC";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Results of the commands run for this request: command => [decoded json or null, exit code]
$CS_RAN = [];

// Run a Hestia command and decode its json output (null on failure).
// Each command runs at most once per request.
function cs_exec_json($cmd, &$return_var = null) {
	global $CS_RAN;
	if (isset($CS_RAN[$cmd])) {
		[$data, $return_var] = $CS_RAN[$cmd];
		return $data;
	}
	$output = [];
	exec(HESTIA_CMD . $cmd, $output, $return_var);
	$data = null;
	if ($return_var == 0) {
		$data = json_decode(implode("", $output), true);
		$data = is_array($data) ? $data : null;
	}
	$CS_RAN[$cmd] = [$data, $return_var];
	return $data;
}

// Run the commands this page is about to need all at once (each takes up to a second; one
// after the other they added up to several seconds). Their results wait in $CS_RAN.
function cs_prefetch($cmds) {
	global $CS_RAN;
	$running = [];
	foreach (array_unique($cmds) as $cmd) {
		if (isset($CS_RAN[$cmd])) {
			continue;
		}
		$pipes = [];
		$proc = proc_open(HESTIA_CMD . $cmd, [0 => ["file", "/dev/null", "r"], 1 => ["pipe", "w"], 2 => ["file", "/dev/null", "w"]], $pipes);
		if (is_resource($proc)) {
			$running[$cmd] = [$proc, $pipes[1]];
		}
	}
	// Each pipe is read to its end in turn; the others keep running meanwhile
	foreach ($running as $cmd => [$proc, $out]) {
		$text = stream_get_contents($out);
		fclose($out);
		$code = proc_close($proc);
		$data = null;
		if ($code === 0) {
			$data = json_decode((string) $text, true);
			$data = is_array($data) ? $data : null;
		}
		$CS_RAN[$cmd] = [$data, $code];
	}
}

// Scalar to string (arrays and objects become "")
function cs_str($value) {
	if (is_bool($value)) {
		return $value ? "yes" : "no";
	}
	return is_scalar($value) ? (string) $value : "";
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

// Was the alert's IP banned? (the command says yes/no; accept other truthy forms too)
function cs_is_banned_flag($value) {
	return $value === true || $value === "yes" || $value === "true" || $value === 1 || $value === "1";
}

// Allowlist: accept a list of objects or a map keyed by value
function cs_normalise_allowlist($allowlist) {
	$normalised = [];
	foreach ((array) $allowlist as $k => $item) {
		if (is_array($item)) {
			$value = $item["VALUE"] ?? ($item["IP"] ?? (is_string($k) ? $k : ""));
			$normalised[] = [
				"VALUE" => cs_str($value),
				"DESCRIPTION" => cs_str($item["DESCRIPTION"] ?? ($item["COMMENT"] ?? "")),
				"CREATED" => cs_str($item["CREATED"] ?? ($item["CREATED_AT"] ?? "")),
				"EXPIRATION" => cs_str($item["EXPIRATION"] ?? ($item["EXPIRES"] ?? "")),
			];
		} elseif (is_string($item)) {
			$normalised[] = ["VALUE" => $item, "DESCRIPTION" => "", "CREATED" => "", "EXPIRATION" => ""];
		}
	}
	return array_values(array_filter($normalised, fn($i) => $i["VALUE"] !== ""));
}

// Web firewall rules of a user (null on failure)
function cs_wf_rules($user) {
	$rules = cs_exec_json("v-list-web-firewall " . $user . " '' json");
	if ($rules === null) {
		$rules = cs_exec_json("v-list-web-firewall " . $user . " json");
	}
	return $rules;
}

// Lower-case domain or alias => the web domain it belongs to
function cs_domain_map($domains_data) {
	$map = [];
	foreach ((array) $domains_data as $domain => $info) {
		$domain = (string) $domain;
		$map[strtolower($domain)] = $domain;
		if (is_array($info) && !empty($info["ALIAS"]) && is_string($info["ALIAS"])) {
			foreach (explode(",", $info["ALIAS"]) as $alias) {
				$alias = strtolower(trim($alias));
				if ($alias !== "" && !isset($map[$alias])) {
					$map[$alias] = $domain;
				}
			}
		}
	}
	return $map;
}

// Alerts raised in the last 24 hours
function cs_count_alerts_24h($alerts) {
	$since = time() - 86400;
	$n = 0;
	foreach ((array) $alerts as $a) {
		if (!is_array($a)) {
			continue;
		}
		$t = strtotime(cs_str($a["TIME"] ?? ""));
		if ($t !== false && $t >= $since) {
			++$n;
		}
	}
	return $n;
}

// Summary numbers for the cards, per-domain counts and the latest alerts
function cs_gather_summary($admin_view, $installed, $user) {
	$scope = $admin_view ? "''" : $user;
	$s = [
		"time" => time(),
		"bans" => null,
		"alerts" => null,
		"alerts_24h" => null,
		"alerts_capped" => false,
		"allowlist" => null,
		"health" => $installed ? "unknown" : "missing",
		"rules_block" => null,
		"rules_allow" => null,
		"domains" => null,
		"domain_alerts" => [],
		"domain_bans" => [],
		"recent" => [],
	];

	// The viewed user's web domains (also scopes the per-domain counts)
	$domains_data = cs_exec_json("v-list-web-domains " . $user . " json");
	$map = [];
	if (is_array($domains_data)) {
		$s["domains"] = count($domains_data);
		$map = cs_domain_map($domains_data);
	}

	if ($installed) {
		$alerts = cs_exec_json("v-list-crowdsec-alerts " . $scope . " json");
		if (is_array($alerts)) {
			$rows = array_values(array_filter($alerts, "is_array"));
			$s["alerts"] = count($rows);
			// The command lists at most 300 alerts
			$s["alerts_capped"] = count($rows) >= 300;
			$s["alerts_24h"] = cs_count_alerts_24h($rows);
			foreach ($rows as $a) {
				$d = strtolower(cs_str($a["DOMAIN"] ?? ""));
				if ($d !== "" && isset($map[$d])) {
					$main = $map[$d];
					$s["domain_alerts"][$main] = ($s["domain_alerts"][$main] ?? 0) + 1;
				}
			}
			foreach (array_slice($rows, 0, 5) as $a) {
				$s["recent"][] = [
					"TIME" => cs_str($a["TIME"] ?? ""),
					"IP" => cs_str($a["IP"] ?? ""),
					"COUNTRY" => cs_str($a["COUNTRY"] ?? ""),
					"AS" => cs_str($a["AS"] ?? ""),
					"SCENARIO" => cs_str($a["SCENARIO"] ?? ""),
					"DOMAIN" => cs_str($a["DOMAIN"] ?? ""),
					"BANNED" => cs_is_banned_flag($a["BANNED"] ?? false),
				];
			}
		}

		$decisions = cs_exec_json("v-list-crowdsec-decisions " . $scope . " json");
		if (is_array($decisions)) {
			$rows = array_values(array_filter($decisions, "is_array"));
			$s["bans"] = count($rows);
			foreach ($rows as $d) {
				$mains = [];
				foreach ((array) ($d["DOMAINS"] ?? []) as $dom) {
					$dom = strtolower(cs_str($dom));
					if ($dom !== "" && isset($map[$dom])) {
						$mains[$map[$dom]] = true;
					}
				}
				foreach (array_keys($mains) as $main) {
					$s["domain_bans"][$main] = ($s["domain_bans"][$main] ?? 0) + 1;
				}
			}
		}

		if ($admin_view) {
			$allowlist = cs_exec_json("v-list-crowdsec-allowlist json");
			if (is_array($allowlist)) {
				$s["allowlist"] = count(cs_normalise_allowlist($allowlist));
			}
			$status = cs_exec_json("v-list-crowdsec-status json");
			if (is_array($status)) {
				$ok = ($status["CROWDSEC"] ?? "") === "active";
				foreach ((array) ($status["BOUNCERS"] ?? []) as $b) {
					if (!is_array($b) || !isset($b["SERVICE_ACTIVE"]) || $b["SERVICE_ACTIVE"] === "") {
						continue;
					}
					if (!in_array($b["SERVICE_ACTIVE"], ["active", "yes", true], true)) {
						$ok = false;
					}
				}
				$s["health"] = $ok ? "ok" : "problem";
			}
		}
	}

	if (!$admin_view) {
		$rules = cs_wf_rules($user);
		if (is_array($rules)) {
			$s["rules_block"] = 0;
			$s["rules_allow"] = 0;
			foreach ($rules as $r) {
				if (!is_array($r) || empty($r["DOMAIN"])) {
					continue;
				}
				if (($r["ACTION"] ?? "") === "block") {
					++$s["rules_block"];
				} elseif (($r["ACTION"] ?? "") === "allow") {
					++$s["rules_allow"];
				}
			}
		}
	}

	return $s;
}

// View: server-wide (administrator, not impersonating) or the user's own domains
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$cs_admin_view = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]) && hcp_can("server_security");
$cs_installed = file_exists("/usr/bin/cscli");
$cs_view_user = !empty($_SESSION["look"]) ? (string) $_SESSION["look"] : (string) $_SESSION["user"];

// "firewall" keeps its name: the web firewall handlers send the user back to it
if ($cs_admin_view) {
	$cs_sections = [
		"overview" => _("Overview"),
		"bans" => _("Bans"),
		"alerts" => _("Alerts"),
		"patterns" => _("Patterns"),
		"allowlist" => _("Allowlist"),
		"blocklists" => _("Blocklists"),
		"cloudflare" => _("Cloudflare"),
		"status" => _("Status"),
		"firewall" => _("My Domains"),
	];
} else {
	$cs_sections = [
		"overview" => _("Overview"),
		"alerts" => _("Alerts"),
		"bans" => _("Bans"),
		"firewall" => _("My Domains"),
		"cloudflare" => _("Cloudflare"),
	];
}
// Patterns: the kit's security history (v-update-security-history), when it is installed
$cs_has_patterns = file_exists("/usr/local/hestia/bin/v-list-security-patterns");
if (!$cs_has_patterns) {
	unset($cs_sections["patterns"]);
}
$cs_days = (int) ($_GET["days"] ?? 7);
$cs_days = in_array($cs_days, [7, 30, 90], true) ? $cs_days : 7;
$cs_patterns = null;
// With the dashboard of its own (/list/security/) installed, this tab is the short version for
// administrators: no Alerts tab (the page stays, for the links to it) and Patterns as a summary.
$cs_dash = $cs_admin_view && file_exists($_SERVER["DOCUMENT_ROOT"] . "/list/security/index.php");
$cs_full = !$cs_dash || ($_GET["full"] ?? "") === "1";
$cs_quiet_tabs = $cs_dash ? ["alerts"] : [];
$cs_default_section = "overview";
$cs_section = $_GET["section"] ?? "";
if (!is_string($cs_section) || !array_key_exists($cs_section, $cs_sections)) {
	$cs_section = $cs_default_section;
}

// Initial text of the table filters (e.g. a domain picked on "My Domains")
$cs_query = $_GET["q"] ?? "";
$cs_query = is_string($cs_query) ? substr(trim($cs_query), 0, 100) : "";

$decisions = [];
$alerts = [];
$allowlist = [];
$status = [];
$wf_rules = [];
$wf_domains = [];
$cs_error = "";
$cs_collections = [];
$cs_map = null;
$cs_blocklists = [];
$cf_settings = [];
$cf_zones = [];
$cf_users = [];

// Visitor's own IP, computed server-side only
$cs_my_ip = get_real_user_ip();
// Exact-IP ban by CrowdSec itself (the visitor may lift it)
$cs_my_ip_banned = false;
// Exact-IP ban set by an administrator (cscli/console): only the administrator can lift it
$cs_my_ip_admin_ban = false;
$cs_my_ip_range = "";
$cs_my_ip_valid = !empty($cs_my_ip) && filter_var($cs_my_ip, FILTER_VALIDATE_IP);

// The summary cards are cached per viewed user and view (further down)
$cs_cache_key = ($cs_admin_view ? "admin:" : "user:") . $cs_view_user;

// Start every command this request will use at once (same command strings as below)
$cs_pre_scope = $cs_admin_view ? "''" : $user;
$cs_pre_cached = empty($_SESSION["ok_msg"]) && is_array($_SESSION["cs_summary"][$cs_cache_key] ?? null)
	&& time() - (int) ($_SESSION["cs_summary"][$cs_cache_key]["time"] ?? 0) < 60;
$cs_pre = ["v-list-web-domains " . $user . " json"];
if ($cs_installed && $cs_my_ip_valid) {
	$cs_pre[] = "v-list-crowdsec-ip " . quoteshellarg($cs_my_ip) . " json";
}
if (!$cs_pre_cached) {
	if ($cs_installed) {
		$cs_pre[] = "v-list-crowdsec-alerts " . $cs_pre_scope . " json";
		$cs_pre[] = "v-list-crowdsec-decisions " . $cs_pre_scope . " json";
		if ($cs_admin_view) {
			$cs_pre[] = "v-list-crowdsec-allowlist json";
			$cs_pre[] = "v-list-crowdsec-status json";
		}
	}
	if (!$cs_admin_view) {
		$cs_pre[] = "v-list-web-firewall " . $user . " '' json";
	}
}
if ($cs_installed) {
	$cs_pre_tab = [
		"bans" => ["v-list-crowdsec-decisions " . $cs_pre_scope . " json"],
		"alerts" => ["v-list-crowdsec-alerts " . $cs_pre_scope . " json"],
		"allowlist" => $cs_admin_view ? ["v-list-crowdsec-allowlist json"] : [],
		"status" => $cs_admin_view ? ["v-list-crowdsec-status json", "v-list-crowdsec-collections json", "v-list-crowdsec-map json"] : [],
		"overview" => $cs_admin_view ? ["v-list-crowdsec-map json"] : [],
		"blocklists" => $cs_admin_view ? ["v-list-crowdsec-blocklists json"] : [],
	];
	$cs_pre = array_merge($cs_pre, $cs_pre_tab[$cs_section] ?? []);
}
if ($cs_section === "firewall") {
	$cs_pre[] = "v-list-web-firewall " . $user . " '' json";
}
if ($cs_section === "patterns" && $cs_admin_view) {
	$cs_pre[] = "v-list-security-patterns " . $cs_days . " json";
}
if ($cs_section === "cloudflare") {
	if ($cs_admin_view) {
		$cs_pre[] = "v-list-sys-cloudflare json";
		$cs_pre[] = "v-list-cloudflare-zones '' json";
		$cs_pre[] = "v-list-users json";
	} else {
		$cs_pre[] = "v-list-user-cloudflare " . quoteshellarg($cs_view_user) . " json";
		$cs_pre[] = "v-list-cloudflare-zones " . quoteshellarg($cs_view_user) . " json";
	}
}
cs_prefetch($cs_pre);

if ($cs_installed) {
	// Cheap per-IP lookup on every page load (never the full decisions list)
	if ($cs_my_ip_valid) {
		$my_decisions = cs_exec_json("v-list-crowdsec-ip " . quoteshellarg($cs_my_ip) . " json", $rv);
		if ($my_decisions === null) {
			$my_decisions = [];
		}
		foreach ($my_decisions as $d) {
			if (!is_array($d) || ($d["TYPE"] ?? "ban") !== "ban") {
				continue;
			}
			$value = cs_str($d["IP"] ?? "");
			$origin = cs_str($d["ORIGIN"] ?? "");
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
}
// Patterns in the security history: its own store, read without CrowdSec
if ($cs_section === "patterns" && $cs_admin_view) {
	$cs_patterns = cs_exec_json("v-list-security-patterns " . $cs_days . " json");
}
// Cloudflare (Hestia's DNS zones copied there): doesn't need CrowdSec
if ($cs_section === "cloudflare") {
	if ($cs_admin_view) {
		$cf_settings = cs_exec_json("v-list-sys-cloudflare json") ?? [];
		$cf_users = array_keys(array_filter((array) (cs_exec_json("v-list-users json") ?? []), "is_array"));
		$cf_zones = cs_exec_json("v-list-cloudflare-zones '' json");
	} else {
		$cf_settings = cs_exec_json("v-list-user-cloudflare " . quoteshellarg($cs_view_user) . " json") ?? [];
		$cf_zones = cs_exec_json("v-list-cloudflare-zones " . quoteshellarg($cs_view_user) . " json");
	}
	if ($cf_zones === null) {
		$cf_zones = [];
		$cs_error = _("Could not read the Cloudflare zones.");
	}
}
$cs_my_ip_problem = $cs_my_ip_banned || $cs_my_ip_admin_ban || $cs_my_ip_range !== "";

// Summary cards: cached for 60 seconds per viewed user and view, dropped after a change
if (!isset($_SESSION["cs_summary"]) || !is_array($_SESSION["cs_summary"])) {
	$_SESSION["cs_summary"] = [];
}
foreach ($_SESSION["cs_summary"] as $cs_k => $cs_v) {
	if (!is_array($cs_v) || time() - (int) ($cs_v["time"] ?? 0) >= 60) {
		unset($_SESSION["cs_summary"][$cs_k]);
	}
}
if (!empty($_SESSION["ok_msg"])) {
	unset($_SESSION["cs_summary"][$cs_cache_key]);
}
if (isset($_SESSION["cs_summary"][$cs_cache_key])) {
	$cs_summary = $_SESSION["cs_summary"][$cs_cache_key];
} else {
	$cs_summary = cs_gather_summary($cs_admin_view, $cs_installed, $user);
	$_SESSION["cs_summary"][$cs_cache_key] = $cs_summary;
}

if ($cs_installed) {
	$cs_scope = $cs_admin_view ? "''" : $user;

	if ($cs_section === "bans") {
		$decisions = cs_exec_json("v-list-crowdsec-decisions " . $cs_scope . " json");
		if ($decisions === null) {
			$decisions = [];
			$cs_error = _("Could not read CrowdSec decisions.");
		} else {
			$cs_summary["bans"] = count(array_filter($decisions, "is_array"));
		}
	}

	if ($cs_section === "alerts") {
		$alerts = cs_exec_json("v-list-crowdsec-alerts " . $cs_scope . " json");
		if ($alerts === null) {
			$alerts = [];
			$cs_error = _("Could not read CrowdSec alerts.");
		} else {
			$cs_summary["alerts"] = count(array_filter($alerts, "is_array"));
			$cs_summary["alerts_capped"] = $cs_summary["alerts"] >= 300;
			$cs_summary["alerts_24h"] = cs_count_alerts_24h($alerts);
		}
	}

	if ($cs_section === "allowlist" && $cs_admin_view) {
		$allowlist = cs_exec_json("v-list-crowdsec-allowlist json");
		if ($allowlist === null) {
			$allowlist = [];
			$cs_error = _("Could not read the CrowdSec allowlist.");
		} else {
			$allowlist = cs_normalise_allowlist($allowlist);
			$cs_summary["allowlist"] = count($allowlist);
		}
	}

	if ($cs_section === "blocklists" && $cs_admin_view) {
		$cs_blocklists = cs_exec_json("v-list-crowdsec-blocklists json");
		if ($cs_blocklists === null) {
			$cs_blocklists = [];
			$cs_error = _("Could not read the blocklists.");
		}
	}
	// Threat map (Overview and Status): where the alerts of the last 7 days came from
	if (($cs_section === "status" || $cs_section === "overview") && $cs_admin_view) {
		$cs_map = cs_exec_json("v-list-crowdsec-map json");
		require_once $_SERVER["DOCUMENT_ROOT"] . "/templates/includes/crowdsec_world.php";
	}
	if ($cs_section === "status" && $cs_admin_view) {
		$status = cs_exec_json("v-list-crowdsec-status json");
		if ($status === null) {
			$status = [];
			$cs_error = _("Could not read the CrowdSec status.");
		}
		// Every collection of the hub, enabled ones first
		$cs_collections = cs_exec_json("v-list-crowdsec-collections json") ?? [];
	}
}

// Web firewall works without CrowdSec (plain nginx rules): one card per web domain
$wf_cards = [];
if ($cs_section === "firewall") {
	$domains_data = cs_exec_json("v-list-web-domains " . $user . " json");
	if (is_array($domains_data)) {
		$wf_domains = array_map("strval", array_keys($domains_data));
	}
	$wf_rules = cs_wf_rules($user);
	$wf_rules_ok = $wf_rules !== null;
	if (!$wf_rules_ok) {
		$wf_rules = [];
		$cs_error = _("Could not read the web firewall rules.");
	}

	foreach ($wf_domains as $wf_d) {
		$wf_cards[$wf_d] = [
			"domain" => $wf_d,
			"alerts" => (int) ($cs_summary["domain_alerts"][$wf_d] ?? 0),
			"bans" => (int) ($cs_summary["domain_bans"][$wf_d] ?? 0),
			"block" => [],
			"allow" => [],
		];
	}
	$wf_block_total = 0;
	$wf_allow_total = 0;
	foreach ($wf_rules as $id => $rule) {
		if (!is_array($rule) || empty($rule["DOMAIN"]) || !isset($wf_cards[cs_str($rule["DOMAIN"])])) {
			continue;
		}
		$rule["ID"] = (string) $id;
		$list = ($rule["ACTION"] ?? "") === "block" ? "block" : (($rule["ACTION"] ?? "") === "allow" ? "allow" : "");
		if ($list === "") {
			continue;
		}
		$wf_cards[cs_str($rule["DOMAIN"])][$list][] = $rule;
		if ($list === "block") {
			++$wf_block_total;
		} else {
			++$wf_allow_total;
		}
	}
	foreach ($wf_cards as $wf_d => $card) {
		foreach (["block", "allow"] as $list) {
			usort($card[$list], fn($a, $b) => (int) $a["ID"] <=> (int) $b["ID"]);
		}
		$wf_cards[$wf_d] = $card;
	}
	// Domains with activity first, then by rule count, then by name
	uasort($wf_cards, function ($a, $b) {
		$x = $a["alerts"] + $a["bans"];
		$y = $b["alerts"] + $b["bans"];
		if ($x !== $y) {
			return $y <=> $x;
		}
		$rx = count($a["block"]) + count($a["allow"]);
		$ry = count($b["block"]) + count($b["allow"]);
		if ($rx !== $ry) {
			return $ry <=> $rx;
		}
		return strcmp($a["domain"], $b["domain"]);
	});
	if (!$cs_admin_view && $wf_rules_ok) {
		$cs_summary["rules_block"] = $wf_block_total;
		$cs_summary["rules_allow"] = $wf_allow_total;
	}
	if (is_array($domains_data)) {
		$cs_summary["domains"] = count($wf_domains);
	}
}

// Alias => its web domain, so filtering a table by a domain (as the "My Domains" links do)
// also finds the rows of its aliases, which the domain counts include
$cs_alias_map = [];
if ($cs_installed && ($cs_section === "alerts" || $cs_section === "bans")) {
	$cs_alias_data = cs_exec_json("v-list-web-domains " . $user . " json");
	if (is_array($cs_alias_data)) {
		$cs_alias_map = cs_domain_map($cs_alias_data);
	}
}

// Summary cards (each links to its tab)
$cs_num = function ($n) {
	return $n === null ? "-" : (string) (int) $n;
};
$cs_cards = [];
if ($cs_admin_view) {
	$cs_cards[] = [
		"section" => "bans",
		"icon" => "fa-ban",
		"label" => _("Active bans"),
		"value" => $cs_installed ? $cs_num($cs_summary["bans"]) : "-",
		"note" => _("Local CrowdSec decisions"),
		"state" => "",
	];
	$cs_cards[] = [
		"section" => "alerts",
		"icon" => "fa-triangle-exclamation",
		"label" => _("Alerts (24 hours)"),
		// The list holds at most 300 alerts: if all of them are from the last 24 hours there may be more
		"value" => $cs_installed
			? $cs_num($cs_summary["alerts_24h"]) .
				(!empty($cs_summary["alerts_capped"]) && $cs_summary["alerts_24h"] !== null && (int) $cs_summary["alerts_24h"] >= (int) $cs_summary["alerts"] ? "+" : "")
			: "-",
		"note" => $cs_summary["alerts"] === null ? "" : sprintf(_("%s in 7 days"), $cs_summary["alerts"] . (!empty($cs_summary["alerts_capped"]) ? "+" : "")),
		"state" => "",
	];
	$cs_cards[] = [
		"section" => "allowlist",
		"icon" => "fa-circle-check",
		"label" => _("Allowlist entries"),
		"value" => $cs_installed ? $cs_num($cs_summary["allowlist"]) : "-",
		"note" => _("Never banned"),
		"state" => "",
	];
	$cs_health_labels = [
		"ok" => _("OK"),
		"problem" => _("Problem"),
		"unknown" => _("Unknown"),
		"missing" => _("Not installed"),
	];
	$cs_health = (string) ($cs_summary["health"] ?? "unknown");
	$cs_cards[] = [
		"section" => "status",
		"icon" => "fa-heart-pulse",
		"label" => _("CrowdSec health"),
		"value" => $cs_health_labels[$cs_health] ?? _("Unknown"),
		"note" => $cs_health === "ok" ? _("Service and bouncers running") : ($cs_health === "problem" ? _("Check the status tab") : ""),
		"state" => $cs_health === "ok" ? "good" : "bad",
	];
} else {
	$cs_cards[] = [
		"section" => "alerts",
		"icon" => "fa-triangle-exclamation",
		"label" => _("Alerts (7 days)"),
		"value" => $cs_installed ? $cs_num($cs_summary["alerts"]) . (!empty($cs_summary["alerts_capped"]) ? "+" : "") : "-",
		"note" => _("On your domains"),
		"state" => "",
	];
	$cs_cards[] = [
		"section" => "bans",
		"icon" => "fa-ban",
		"label" => _("Active bans"),
		"value" => $cs_installed ? $cs_num($cs_summary["bans"]) : "-",
		"note" => _("On your domains"),
		"state" => "",
	];
	$cs_rules_total = $cs_summary["rules_block"] === null ? null : (int) $cs_summary["rules_block"] + (int) $cs_summary["rules_allow"];
	$cs_cards[] = [
		"section" => "firewall",
		"icon" => "fa-shield-halved",
		"label" => _("Firewall rules"),
		"value" => $cs_num($cs_rules_total),
		"note" => $cs_rules_total === null ? "" : sprintf(_("%d block, %d allow"), (int) $cs_summary["rules_block"], (int) $cs_summary["rules_allow"]),
		"state" => "",
	];
	$cs_cards[] = [
		"section" => "firewall",
		"icon" => "fa-earth-americas",
		"label" => _("Web domains"),
		"value" => $cs_num($cs_summary["domains"]),
		"note" => "",
		"state" => "",
	];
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
