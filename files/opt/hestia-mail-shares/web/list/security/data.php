<?php
// The security dashboard's data (GET: one view as json, from v-list-security-dashboard or the
// CrowdSec and Cloudflare lists) and its actions (POST, with the session's token: ban, lift,
// allow, unallow, switch a trap, upload, replace or delete a blocklist). Administrators; and when
// v-change-sys-security-dashboard-users is on, users, for their own websites, visitors and devices.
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

$sd_admin = ($_SESSION["userContext"] ?? "") === "admin" && empty($_SESSION["look"]);
// a user (users allowed): what is theirs only
$sd_user = !$sd_admin && empty($_SESSION["look"]) && !empty($_SESSION["user"]) &&
	str_contains((string) @file_get_contents("/usr/local/hestia/data/security-dashboard.users"), "USERS='yes'")
	? (string) $_SESSION["user"]
	: "";
if (!$sd_admin && $sd_user === "") {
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

// the user's own web domains (main names, as the security history names them)
function sd_domains($user) {
	static $list = null;
	if ($list === null) {
		$list = array_map("strtolower", array_keys(sd_json("v-list-web-domains " . quoteshellarg($user) . " json")));
	}
	return $list;
}

// An uploaded blocklist, moved to a folder of its own under the name it was uploaded with (the
// name the lists show); "" if that fails. hcp_bl_done() removes it again.
function hcp_bl_take($upload) {
	$dir = sys_get_temp_dir() . "/hcp-bl-" . bin2hex(random_bytes(8));
	if (!@mkdir($dir, 0700)) {
		return "";
	}
	$name = preg_replace('/[^A-Za-z0-9._ -]+/', "_", basename((string) ($upload["name"] ?? "")));
	$name = substr(trim((string) $name, ". "), 0, 100) ?: "list.txt";
	$path = $dir . "/" . $name;
	if (!move_uploaded_file((string) $upload["tmp_name"], $path)) {
		@rmdir($dir);
		return "";
	}
	return $path;
}
function hcp_bl_done($path) {
	if ($path !== "") {
		@unlink($path);
		@rmdir(dirname($path));
	}
}

if (($_SERVER["REQUEST_METHOD"] ?? "") === "POST") {
	if (!verify_csrf($_POST, true)) {
		sd_out(["error" => "This page is out of date. Reload it and try again."], 400);
	}
	$action = (string) ($_POST["action"] ?? "");
	if ($sd_user !== "") {
		$who_asked = $action === "passkey-add" ? $sd_user : (string) ($_POST["user"] ?? "");
		if (!in_array($action, ["passkey-add", "passkey-delete", "passkey-require", "passkey-name", "device-code", "device-delete"], true)) {
			sd_out(["error" => "Only an administrator can do that."], 422);
		}
		if ($who_asked !== $sd_user) {
			sd_out(["error" => "You can change only your own devices."], 422);
		}
	}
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
	} elseif (in_array($action, ["list-upload", "list-replace", "list-delete"], true)) {
		$name = strtolower(trim((string) ($_POST["name"] ?? "")));
		if (!preg_match('/^[a-z0-9][a-z0-9-]{1,39}$/', $name)) {
			sd_out(["error" => "The name is 2 to 40 lowercase letters, digits and dashes, such as my-list."], 400);
		}
		if ($action === "list-delete") {
			$text = sd_run("v-delete-crowdsec-blocklist " . quoteshellarg($name), $code);
			$done = "The blocklist " . $name . " is deleted and its addresses are unblocked.";
		} else {
			$file = $_FILES["file"] ?? null;
			$error = is_array($file) ? (int) ($file["error"] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
			if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
				sd_out(["error" => "The file is larger than the panel takes (" . ini_get("upload_max_filesize") . "). Copy it to the server and add it there: v-add-crowdsec-blocklist " . $name . " /path/to/the/file"], 413);
			}
			if ($error === UPLOAD_ERR_NO_FILE) {
				sd_out(["error" => "Pick the file to upload."], 400);
			}
			if ($error !== UPLOAD_ERR_OK || !is_uploaded_file((string) $file["tmp_name"])) {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			$path = hcp_bl_take($file);
			if ($path === "") {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			if ($action === "list-upload") {
				$note = trim(preg_replace("/[\x00-\x1f\x7f]+/", " ", (string) ($_POST["note"] ?? "")));
				$text = sd_run("v-add-crowdsec-blocklist " . quoteshellarg($name) . " " . quoteshellarg($path) . " " . quoteshellarg(mb_substr($note, 0, 100)), $code);
				$done = "The blocklist " . $name . " is added and its addresses are blocked.";
			} else {
				$text = sd_run("v-change-crowdsec-blocklist " . quoteshellarg($name) . " " . quoteshellarg($path), $code);
				$done = "The file of " . $name . " is replaced.";
			}
			hcp_bl_done($path);
		}
	} elseif (in_array($action, ["passkey-add", "passkey-delete", "passkey-require", "passkey-name"], true)) {
		// passkeys (v-add-user-passkey and the others): an account's sign-in keys on its devices
		$who = $action === "passkey-add" ? (string) $_SESSION["user"] : (string) ($_POST["user"] ?? "");
		$id = (string) ($_POST["id"] ?? "");
		if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who)) {
			sd_out(["error" => "Unknown account."], 400);
		}
		if (in_array($action, ["passkey-delete", "passkey-name"], true) && !preg_match('/^[A-Za-z0-9_-]{16,1400}$/', $id)) {
			sd_out(["error" => "Unknown passkey."], 400);
		}
		if ($action === "passkey-add") {
			$challenge = (string) ($_SESSION["passkey_add_challenge"] ?? "");
			unset($_SESSION["passkey_add_challenge"]);
			$answer = (string) ($_POST["response"] ?? "");
			if ($challenge === "" || $answer === "" || strlen($answer) > 48000) {
				sd_out(["error" => "The page is out of date. Reload it and try again."], 400);
			}
			// the account's password again: a session left open can't add a key of its own
			$fp = tmpfile();
			fwrite($fp, (string) ($_POST["password"] ?? "") . "
");
			$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : "";
			sd_run("v-check-user-password " . quoteshellarg($who) . " " . quoteshellarg(stream_get_meta_data($fp)["uri"]) . " " . quoteshellarg($ip), $ok);
			fclose($fp);
			if ($ok !== 0) {
				sleep(2);
				sd_out(["error" => "That is not the password of " . $who . "."], 403);
			}
			// what footprints know of this device: its type, model and system
			$device = "";
			if (function_exists("hcp_fp_cookie") && hcp_fp_cookie() !== "") {
				$fpdata = json_decode(sd_run("v-list-footprint " . quoteshellarg(hcp_fp_cookie()) . " json", $fpcode), true);
				$device = $fpcode === 0 && is_array($fpdata) ? (string) ($fpdata[0]["DEVICE"]["LABEL"] ?? "") : "";
			}
			$name = trim(preg_replace("/[ -<>]+/", " ", (string) ($_POST["name"] ?? "")));
			$text = sd_run("v-add-user-passkey " . quoteshellarg($who) . " " . quoteshellarg($challenge) . " " . quoteshellarg(base64_encode($answer)) . " " . quoteshellarg(mb_substr($name, 0, 60)) . " " . quoteshellarg(mb_substr($device, 0, 160)), $code);
			$done = "The passkey on this device is added to " . $who . ".";
		} elseif ($action === "passkey-delete") {
			$text = sd_run("v-delete-user-passkey " . quoteshellarg($who) . " " . quoteshellarg($id), $code);
			$done = "The passkey is removed: that device can no longer sign in with it.";
		} elseif ($action === "passkey-name") {
			$name = trim(preg_replace("/[ -<>]+/", " ", (string) ($_POST["name"] ?? "")));
			$text = sd_run("v-change-user-passkey " . quoteshellarg($who) . " name " . quoteshellarg($id) . " " . quoteshellarg(mb_substr($name, 0, 60)), $code);
			$done = "Renamed.";
		} else {
			$to = ($_POST["to"] ?? "") === "require" ? "require" : "offer";
			$text = sd_run("v-change-user-passkey " . quoteshellarg($who) . " " . $to, $code);
			$done = $to === "require" ? $who . " now signs in only with a passkey." : $who . " can sign in with a passkey or a code.";
		}
	} elseif (in_array($action, ["device-code", "device-delete"], true)) {
		// the computer check (v-add-user-device-code, v-delete-user-device): a one-time code to
		// register a computer to an account, or a registered computer removed
		$who = (string) ($_POST["user"] ?? "");
		if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who)) {
			sd_out(["error" => "Unknown account."], 400);
		}
		if ($action === "device-code") {
			// the browser asking, when the computer is for its own account: the computer gets linked to it
			$cookie = $who === (string) $_SESSION["user"] && function_exists("hcp_fp_cookie") ? (string) hcp_fp_cookie() : "";
			$data = sd_json("v-add-user-device-code " . quoteshellarg($who) . " json " . quoteshellarg($cookie));
			sd_out(["ok" => "A code for " . $who . " is ready.", "CODE" => $data]);
		}
		$id = (string) ($_POST["id"] ?? "");
		if (!preg_match('/^[0-9a-f]{16}$/', $id)) {
			sd_out(["error" => "Unknown computer."], 400);
		}
		$text = sd_run("v-delete-user-device " . quoteshellarg($who) . " " . quoteshellarg($id), $code);
		$done = "The computer is removed: it can no longer check in.";
	} elseif ($action === "users-access") {
		$to = (string) ($_POST["to"] ?? "");
		if (!in_array($to, ["yes", "no"], true)) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-sys-security-dashboard-users " . $to, $code);
		$done = $to === "yes" ? "Users can open the dashboard for their own websites." : "Only administrators can open the dashboard.";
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
if ($sd_user !== "" && !in_array($view, ["land", "me", "passkeys", "computers", "visitors", "visitor", "sites", "site"], true)) {
	sd_out(["error" => "This part is for administrators."], 422);
}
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
// passkeys (v-list-user-passkeys): every account's, and what this browser needs to add one
if ($view === "passkeys") {
	if (!is_file("/usr/local/hestia/bin/v-list-user-passkeys")) {
		sd_out(["error" => "Passkeys are not installed."], 404);
	}
	$me = (string) $_SESSION["user"];
	$all = $sd_user !== ""
		? array_values(array_filter(sd_json("v-list-user-passkeys all json"), fn($u) => ($u["USER"] ?? "") === $sd_user))
		: sd_json("v-list-user-passkeys all json");
	$mine = sd_json("v-list-user-passkeys " . quoteshellarg($me) . " options");
	$_SESSION["passkey_add_challenge"] = rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");
	sd_out(["USERS" => $all, "ME" => $me, "ADD" => [
		"challenge" => $_SESSION["passkey_add_challenge"], "rp" => $mine["RP_ID"], "userId" => $mine["USER_ID"],
		"user" => $me, "ids" => $mine["IDS"],
	]]);
}
// computers registered with the computer check (v-list-user-devices), every account's
if ($view === "computers") {
	if (!is_file("/usr/local/hestia/bin/v-list-user-devices")) {
		sd_out(["error" => "The computer check is not installed."], 404);
	}
	$all = sd_json("v-list-user-devices all json");
	if ($sd_user !== "") {
		$all = array_values(array_filter($all, fn($u) => ($u["USER"] ?? "") === $sd_user));
	}
	sd_out(["USERS" => $all, "ME" => (string) $_SESSION["user"]]);
}
// the address this page is being looked at from
if ($view === "me") {
	$me = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
	sd_out(["IP" => sd_address($me)]);
}
// what the panel's Security tab shows, as json
if ($view === "patterns") {
	sd_out(sd_json("v-list-security-patterns " . $days . " json"));
}
// visitor footprints (v-change-sys-footprint): the Visitors view, and one visitor or account
if ($view === "visitors") {
	if (!is_file("/usr/local/hestia/bin/v-list-footprint")) {
		sd_out(["ON" => "missing"]);
	}
	sd_out(sd_json("v-list-footprint dashboard " . $days . " json" . ($sd_user !== "" ? " " . quoteshellarg("for:" . $sd_user) : "")));
}
if ($view === "visitor") {
	$key = $arg;
	$is_id = (bool) preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $key);
	$is_user = !$is_id && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $key) && !filter_var($key, FILTER_VALIDATE_IP) &&
		!in_array($key, ["summary", "recent", "profiles", "dashboard"], true);
	if (!$is_id && !$is_user && sd_address($key) === "") {
		sd_out(["error" => "Look up a visitor id, an address or an account name."], 400);
	}
	$found = sd_json("v-list-footprint " . quoteshellarg($key) . " json" . ($sd_user !== "" ? " " . quoteshellarg("for:" . $sd_user) : ""));
	sd_out([
		"KEY" => $key,
		"KIND" => $is_id ? "visitor" : ($is_user ? "user" : "address"),
		"VISITORS" => $found,
		"PROFILE" => $is_user && ($sd_user === "" || $key === $sd_user) ? sd_json("v-list-user-security-profile " . quoteshellarg($key) . " json") : null,
	]);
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
	sd_out(["STATUS" => sd_json("v-list-crowdsec-status json"), "COLLECTIONS" => sd_json("v-list-crowdsec-collections json"),
		"USERS" => str_contains((string) @file_get_contents("/usr/local/hestia/data/security-dashboard.users"), "USERS='yes'") ? "yes" : "no"]);
}
if ($view === "cloudflare") {
	$cf = sd_json("v-list-sys-cloudflare json");
	unset($cf["ACCOUNT_ID"]);
	sd_out(["SETTINGS" => $cf, "ZONES" => sd_json("v-list-cloudflare-zones '' json")]);
}
if ($view === "usmap") {
	// the shapes of the US metro area map: the same until the Census boundaries change
	header("Cache-Control: private, max-age=86400");
	sd_out(sd_json("v-list-security-dashboard usmap"));
}
if (in_array($view, ["overview", "timeline", "geo", "world", "us"], true)) {
	$cmd = $view . " " . $days;
} elseif ($view === "address") {
	if (sd_address($arg) === "") {
		sd_out(["error" => "That is not an address. An address looks like 203.0.113.9."], 400);
	}
	$cmd = "address " . quoteshellarg(sd_address($arg));
} elseif ($view === "sites") {
	if ($sd_user !== "") {
		$mine = sd_domains($sd_user);
		sd_out(array_values(array_filter(sd_json("v-list-security-dashboard sites"), fn($d) => in_array(strtolower((string) $d), $mine, true))));
	}
	$cmd = "sites";
} elseif ($view === "site") {
	if (!preg_match('/^[a-z0-9.-]{1,253}$/', strtolower($arg))) {
		sd_out(["error" => "That is not a website of this server."], 400);
	}
	if ($sd_user !== "" && !in_array(strtolower($arg), sd_domains($sd_user), true)) {
		sd_out(["error" => "That is not one of your websites."], 422);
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
