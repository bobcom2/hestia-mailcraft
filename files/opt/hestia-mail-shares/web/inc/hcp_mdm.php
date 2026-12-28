<?php
// HestiaCP kit: the device gate (v-check-mdm-gate), the panel's side. Included by inc/main.php
// (panel step 28). For a signed-in account it asks, once a minute at most, whether this browser's
// device may use the panel (an administrator always may). A device marked lost or retired, or one
// that fails the device policy where the policy says block, gets /mdm/blocked.php. A device on the
// watch list is signed out and told why (hcp_mdm_watch). Off while
// data/mdm.panel doesn't say GATE='yes' (no device enrolled). Everything here fails open.

use function Hestiacp\quoteshellarg\quoteshellarg;

// Answered with 401, not 403: the panel's web server replaces a 403 with its own "Page Not Found"
// page (error_page 403, fastcgi_intercept_errors), and the reason would never be read.
function hcp_mdm_signed_out($path, $why) {
	$_SESSION = [];
	@session_destroy();
	$wants_data = str_ends_with($path, "/data.php") ||
		strtolower((string) ($_SERVER["HTTP_X_REQUESTED_WITH"] ?? "")) === "xmlhttprequest" ||
		str_contains((string) ($_SERVER["HTTP_ACCEPT"] ?? ""), "application/json");
	header("Cache-Control: no-store");
	if ($wants_data) {
		http_response_code(401);
		header("Content-Type: application/json");
		echo json_encode(["error" => "This device was signed out. " . $why]);
		exit();
	}
	http_response_code(401);
	header("X-Robots-Tag: noindex, nofollow");
	header("Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
	$why = htmlspecialchars($why, ENT_QUOTES, "UTF-8");
	echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' .
		'<title>This device was signed out</title><link rel="stylesheet" href="/mdm/enrol.css?v=3"></head><body><main class="card">' .
		'<h1>This device was signed out</h1><p class="why">' . ($why !== "" ? $why : "This device is on the watch list.") . '</p>' .
		'<p>The account and the administrator were told that it was used.</p>' .
		'<p class="row"><a class="btn quiet" href="/login/">Sign-in page</a></p></main></body></html>';
	exit();
}

function hcp_mdm_gate() {
	if (
		PHP_SAPI === "cli" ||
		empty($_SESSION["user"]) ||
		!empty($_SESSION["look"])
	) {
		return;
	}
	$path = (string) parse_url((string) ($_SERVER["REQUEST_URI"] ?? ""), PHP_URL_PATH);
	if (preg_match('#^/(login|logout|mdm|device-check|footprint)(/|$)#', $path)) {
		return;
	}
	$flag = @file_get_contents("/usr/local/hestia/data/mdm.panel");
	if (!is_string($flag) || !str_contains($flag, "GATE='yes'") || !is_file("/usr/local/hestia/bin/v-check-mdm-gate")) {
		return;
	}
	$had = $_SESSION["hcp_mdm"] ?? null;
	if (!is_array($had) || time() - (int) ($had["at"] ?? 0) >= 60) {
		// the passkey of this sign-in is told once, on the first question of the session
		$trusted = is_array($had) ? "" : (string) ($_SESSION["hcp_trusted"] ?? "");
		$line = "/usr/bin/timeout 5 " . HESTIA_CMD . "v-check-mdm-gate " .
			quoteshellarg((string) $_SESSION["user"]) . " " .
			quoteshellarg(substr((string) ($_SESSION["hcp_fp_visitor"] ?? ""), 0, 64)) . " " .
			quoteshellarg(base64_encode((string) json_encode(["ip" => function_exists("get_real_user_ip") ? (string) get_real_user_ip() : "", "ua" => substr((string) ($_SERVER["HTTP_USER_AGENT"] ?? ""), 0, 300)]))) . " " .
			quoteshellarg(in_array($trusted, ["yes", "no"], true) ? $trusted : "");
		$output = [];
		@exec($line . " 2>/dev/null", $output, $code);
		$r = $code === 0 ? json_decode(implode("", $output), true) : null;
		if (is_array($r) && ($r["SIGNED_OUT"] ?? "") === "yes") {
			// a device on the watch list ("Sign it out if it's used again"): the account's sessions from
			// this address were ended, this one too. It is told why, once; an administrator as well
			hcp_mdm_signed_out($path, substr((string) ($r["WHY"] ?? ""), 0, 600));
		}
		$had = [
			"at" => time(),
			"allow" => !is_array($r) || ($r["ALLOW"] ?? "yes") !== "no",
			"why" => is_array($r) ? substr((string) ($r["WHY"] ?? ""), 0, 600) : "",
			"warn" => is_array($r) ? substr((string) ($r["WARN"] ?? ""), 0, 600) : "",
			"fails" => [],
		];
		// each rule the device fails, with how to put it right (shown on the refusal page)
		foreach (is_array($r) && is_array($r["FAILS"] ?? null) ? array_slice($r["FAILS"], 0, 12) : [] as $f) {
			if (is_array($f)) {
				$had["fails"][] = [substr((string) ($f["WHAT"] ?? ""), 0, 300), substr((string) ($f["FIX"] ?? ""), 0, 300)];
			}
		}
		$_SESSION["hcp_mdm"] = $had;
	}
	// an administrator is never refused (their device is still noted as seen)
	if ($had["allow"] || ($_SESSION["userContext"] ?? "") === "admin") {
		return;
	}
	$wants_data = str_ends_with($path, "/data.php") ||
		strtolower((string) ($_SERVER["HTTP_X_REQUESTED_WITH"] ?? "")) === "xmlhttprequest" ||
		str_contains((string) ($_SERVER["HTTP_ACCEPT"] ?? ""), "application/json");
	if ($wants_data) {
		http_response_code(403);
		header("Content-Type: application/json");
		echo json_encode(["error" => "This device may not use the panel. " . $had["why"]]);
		exit();
	}
	header("Location: /mdm/blocked.php");
	exit();
}

hcp_mdm_gate();
