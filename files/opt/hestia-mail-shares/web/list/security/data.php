<?php
// The security dashboard's data (GET: one view as json, from v-list-security-dashboard or the
// CrowdSec and Cloudflare lists) and its actions (POST, with the session's token: ban, lift,
// allow, unallow, switch a trap). Administrators only.
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Content-Type: application/json; charset=utf-8");
header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

function sd_out($data, $code = 200) {
	http_response_code($code);
	echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
	exit();
}

if (($_SESSION["userContext"] ?? "") !== "admin" || !empty($_SESSION["look"])) {
	sd_out(["error" => "Sign in as an administrator."], 403);
}

function sd_run($cmd, &$code = null) {
	$output = [];
	exec(HESTIA_CMD . $cmd . " 2>&1", $output, $code);
	return implode("\n", $output);
}

function sd_address($value) {
	$value = trim((string) $value);
	return filter_var($value, FILTER_VALIDATE_IP) ? $value : "";
}

// an address or a range of them (203.0.113.0/24, 2001:db8::/48)
function sd_range($value) {
	$value = trim((string) $value);
	if (sd_address($value) !== "") {
		return $value;
	}
	if (!preg_match("#^([0-9a-fA-F:.]+)/(\d{1,3})$#", $value, $m) || !filter_var($m[1], FILTER_VALIDATE_IP)) {
		return "";
	}
	return (int) $m[2] <= (str_contains($m[1], ":") ? 128 : 32) ? $value : "";
}

// a command's json, or the error it gave
function sd_json($cmd) {
	$text = sd_run($cmd, $code);
	$data = $code === 0 ? json_decode($text, true) : null;
	if (!is_array($data)) {
		sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $code === 0 ? "" : $text)) ?: "That could not be read."], 500);
	}
	return $data;
}

if (($_SERVER["REQUEST_METHOD"] ?? "") === "POST") {
	if (!verify_csrf($_POST, true)) {
		sd_out(["error" => "This page is out of date. Reload it and try again."], 400);
	}
	$action = (string) ($_POST["action"] ?? "");
	// the allowlist also takes ranges
	$ip = in_array($action, ["allow", "unallow"], true) ? sd_range($_POST["ip"] ?? "") : sd_address($_POST["ip"] ?? "");
	if (in_array($action, ["ban", "lift", "allow", "unallow"], true) && $ip === "") {
		sd_out(["error" => in_array($action, ["allow", "unallow"], true) ? "That is not an address or a range, such as 203.0.113.9 or 203.0.113.0/24." : "That is not an address."], 400);
	}
	if ($action === "ban") {
		$durations = ["24h" => "24h", "7d" => "7d", "30d" => "30d", "for good" => "87600h"];
		$for = (string) ($_POST["for"] ?? "");
		if (!isset($durations[$for])) {
			sd_out(["error" => "Pick how long the ban should last."], 400);
		}
		$text = sd_run("v-add-crowdsec-decision " . quoteshellarg($ip) . " " . quoteshellarg($durations[$for]) . " " . quoteshellarg("by hand (dashboard)"), $code);
		$done = $ip . " is banned (" . $for . ").";
	} elseif ($action === "lift") {
		$text = sd_run("v-delete-crowdsec-decision " . quoteshellarg($ip), $code);
		if ($code === 0) {
			// so that the traps do not put a ban of theirs back
			sd_run("v-change-security-ban-lifted " . quoteshellarg($ip), $ignored);
		}
		$done = "The ban of " . $ip . " is lifted.";
	} elseif ($action === "allow") {
		$note = trim(preg_replace("/[^\pL\pN .,:()@_-]+/u", " ", (string) ($_POST["note"] ?? "")));
		$text = sd_run("v-add-crowdsec-allowlist " . quoteshellarg($ip) . " " . quoteshellarg(mb_substr($note, 0, 60) ?: "from the dashboard"), $code);
		$done = $ip . " is on the allowlist: it will not be banned.";
	} elseif ($action === "unallow") {
		$text = sd_run("v-delete-crowdsec-allowlist " . quoteshellarg($ip), $code);
		$done = $ip . " is off the allowlist.";
	} elseif ($action === "switch") {
		$commands = [
			"repeat" => "v-change-sys-repeat-bans",
			"ssh" => "v-change-sys-ssh-decoy",
			"web" => "v-change-sys-web-decoy",
			"bait" => "v-change-sys-web-bait",
			"tripwire" => "v-change-sys-tripwire",
			"panel" => "v-change-sys-panel-decoy",
			"mail" => "v-change-sys-mail-traps",
		];
		$key = (string) ($_POST["key"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		if (!isset($commands[$key]) || !in_array($to, ["on", "off"], true)) {
			sd_out(["error" => "Unknown switch."], 400);
		}
		$text = sd_run($commands[$key] . " " . $to, $code);
		$done = "Turned " . $to . ".";
	} else {
		sd_out(["error" => "Unknown action."], 400);
	}
	if ($code !== 0) {
		sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work (code " . $code . ")."], 422);
	}
	sd_out(["ok" => $done]);
}

$view = (string) ($_GET["view"] ?? "");
$arg = trim((string) ($_GET["arg"] ?? ""));
$days = (int) ($_GET["days"] ?? 7);
$days = max(1, min(400, $days));
if ($view === "land") {
	// the outline of the world the threat map is drawn on (the panel's own map uses the same)
	$sd_world = $_SERVER["DOCUMENT_ROOT"] . "/templates/includes/crowdsec_world.php";
	if (!is_file($sd_world)) {
		sd_out(["error" => "The world map is not installed."], 404);
	}
	include_once $sd_world;
	header("Cache-Control: private, max-age=86400");
	sd_out(["W" => CS_WORLD_W, "H" => CS_WORLD_H, "LAND" => CS_WORLD_LAND]);
}
// what the panel's Security tab shows, as json
if ($view === "patterns") {
	sd_out(sd_json("v-list-security-patterns " . $days . " json"));
}
if ($view === "bans") {
	sd_out(sd_json("v-list-crowdsec-decisions '' json"));
}
if ($view === "allowlist") {
	$list = [];
	foreach (sd_json("v-list-crowdsec-allowlist json") as $k => $item) {
		$item = is_array($item) ? $item : ["VALUE" => $item];
		$value = (string) ($item["VALUE"] ?? ($item["IP"] ?? (is_string($k) ? $k : "")));
		if ($value !== "") {
			$list[] = [
				"VALUE" => $value,
				"NOTE" => (string) ($item["DESCRIPTION"] ?? ($item["COMMENT"] ?? "")),
				"ADDED" => (string) ($item["CREATED"] ?? ($item["CREATED_AT"] ?? "")),
				"ENDS" => (string) ($item["EXPIRATION"] ?? ($item["EXPIRES"] ?? "")),
			];
		}
	}
	sd_out($list);
}
if ($view === "blocklists") {
	sd_out(sd_json("v-list-crowdsec-blocklists json"));
}
if ($view === "status") {
	sd_out(["STATUS" => sd_json("v-list-crowdsec-status json"), "COLLECTIONS" => sd_json("v-list-crowdsec-collections json")]);
}
if ($view === "cloudflare") {
	$cf = sd_json("v-list-sys-cloudflare json");
	unset($cf["ACCOUNT_ID"]);
	sd_out(["SETTINGS" => $cf, "ZONES" => sd_json("v-list-cloudflare-zones '' json")]);
}
if (in_array($view, ["overview", "timeline", "geo", "world"], true)) {
	$cmd = $view . " " . $days;
} elseif ($view === "address") {
	if (sd_address($arg) === "") {
		sd_out(["error" => "That is not an address. An address looks like 203.0.113.9."], 400);
	}
	$cmd = "address " . quoteshellarg(sd_address($arg));
} elseif ($view === "sites") {
	$cmd = "sites";
} elseif ($view === "site") {
	if (!preg_match('/^[a-z0-9.-]{1,253}$/', strtolower($arg))) {
		sd_out(["error" => "That is not a website of this server."], 400);
	}
	$cmd = "site " . quoteshellarg(strtolower($arg)) . " " . $days;
} else {
	sd_out(["error" => "Unknown view."], 400);
}
$text = sd_run("v-list-security-dashboard " . $cmd, $code);
if ($code !== 0) {
	sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The security history could not be read."], 500);
}
echo $text;
