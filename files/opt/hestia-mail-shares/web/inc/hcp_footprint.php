<?php
// HestiaCP kit: visitor footprints (v-change-sys-footprint), the panel's side. Included by
// inc/main.php (panel step 24). Off unless data/footprint.panel says ON='yes'. Everything here
// fails open: when the footprint can't be written, the panel works as before.
//
// - a request without a signed-in user is a guest: it gets a visitor id and the cookie hcp_fp
//   (v-add-footprint-visit, once per session or every 10 minutes, or when the cookie changes)
// - a successful login stitches that visitor to the account (v-add-footprint-login), which may
//   tell the account about a sign-in from a new place

use function Hestiacp\quoteshellarg\quoteshellarg;

function hcp_fp_on() {
	static $on = null;
	if ($on === null) {
		$text = @file_get_contents("/usr/local/hestia/data/footprint.panel");
		$on = is_string($text) && str_contains($text, "ON='yes'");
	}
	return $on;
}

// PANEL_GPS='require': the panel opens only once the browser shares its location
function hcp_fp_require_gps() {
	$text = @file_get_contents("/usr/local/hestia/data/footprint.panel");
	return hcp_fp_on() && is_string($text) && str_contains($text, "PANEL_GPS='require'");
}

function hcp_fp_cookie() {
	$value = (string) ($_COOKIE["hcp_fp"] ?? "");
	return preg_match('/^[0-9a-f]{32}\.[0-9a-f]{24}$/', $value) ? $value : "";
}

function hcp_fp_set_cookie($value) {
	if (!is_string($value) || !preg_match('/^[0-9a-f]{32}\.[0-9a-f]{24}$/', $value) || headers_sent()) {
		return;
	}
	setcookie("hcp_fp", $value, [
		"expires" => time() + 400 * 86400,
		"path" => "/",
		"secure" => true,
		"httponly" => true,
		"samesite" => "Lax",
	]);
	$_COOKIE["hcp_fp"] = $value;
}

// One of the kit's footprint commands; its JSON answer, or null
function hcp_fp_call($command, $args) {
	$line = "/usr/bin/timeout 5 " . HESTIA_CMD . $command;
	foreach ($args as $a) {
		$line .= " " . quoteshellarg(substr(str_replace("\0", "", (string) $a), 0, 30000));
	}
	$output = [];
	@exec($line . " 2>/dev/null", $output, $code);
	$data = $code === 0 ? json_decode(implode("", $output), true) : null;
	return is_array($data) ? $data : null;
}

function hcp_fp_headers() {
	return [
		"ua" => substr((string) ($_SERVER["HTTP_USER_AGENT"] ?? ""), 0, 300),
		"lang" => substr((string) ($_SERVER["HTTP_ACCEPT_LANGUAGE"] ?? ""), 0, 120),
		"cf" => substr((string) ($_SERVER["HTTP_CF_IPCOUNTRY"] ?? ""), 0, 2),
		"ja3" => substr((string) ($_SERVER["HTTP_CF_JA3_HASH"] ?? ($_SERVER["HTTP_X_JA3"] ?? "")), 0, 64),
		"ja4" => substr((string) ($_SERVER["HTTP_CF_JA4"] ?? ($_SERVER["HTTP_X_JA4"] ?? "")), 0, 64),
		"gpc" => ($_SERVER["HTTP_SEC_GPC"] ?? "") === "1" ? "yes" : "no",
	];
}

function hcp_fp_middleware() {
	if (PHP_SAPI === "cli" || !hcp_fp_on() || !empty($_SESSION["user"])) {
		return;
	}
	$_SESSION["hcp_role"] = "guest";
	$cookie = hcp_fp_cookie();
	if (
		!empty($_SESSION["hcp_fp_visitor"]) &&
		$cookie !== "" &&
		($_SESSION["hcp_fp_cookie"] ?? "") === $cookie &&
		time() - (int) ($_SESSION["hcp_fp_at"] ?? 0) < 600
	) {
		return;
	}
	$h = hcp_fp_headers();
	$r = hcp_fp_call("v-add-footprint-visit", [
		"panel",
		get_real_user_ip(),
		$cookie,
		substr((string) parse_url((string) ($_SERVER["REQUEST_URI"] ?? ""), PHP_URL_PATH), 0, 300),
		substr((string) ($_SERVER["HTTP_REFERER"] ?? ""), 0, 300),
		$h["ua"],
		$h["lang"],
		$h["cf"],
		$h["ja3"],
		$h["ja4"],
		$h["gpc"],
		strtolower(preg_replace("/:\d+$/", "", (string) ($_SERVER["HTTP_HOST"] ?? ""))),
	]);
	if ($r && !empty($r["VISITOR"])) {
		hcp_fp_set_cookie($r["COOKIE"] ?? "");
		$_SESSION["hcp_fp_visitor"] = (string) $r["VISITOR"];
		$_SESSION["hcp_fp_cookie"] = hcp_fp_cookie();
		$_SESSION["hcp_fp_at"] = time();
	}
}

// After the password (and second factor) were accepted, before the session is handed over
function hcp_fp_stitch($user, $role, $ip) {
	if (!hcp_fp_on()) {
		return;
	}
	$h = hcp_fp_headers();
	$r = hcp_fp_call("v-add-footprint-login", ["panel", $user, $role, hcp_fp_cookie(), $ip, $h["ua"]]);
	$_SESSION["hcp_role"] = $role;
	if ($r && !empty($r["VISITOR"])) {
		hcp_fp_set_cookie($r["COOKIE"] ?? "");
		$_SESSION["hcp_fp_visitor"] = (string) $r["VISITOR"];
		$_SESSION["hcp_fp_stepup"] = ($r["STEPUP"] ?? "no") === "yes";
	}
}

hcp_fp_middleware();
