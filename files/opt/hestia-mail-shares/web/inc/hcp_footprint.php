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

// Every hcp_fp the browser sent (it has one per name it was set under), comma-separated; the
// footprint keeps them on one visitor, the oldest
function hcp_fp_cookie() {
	preg_match_all('/(?:^|;)\s*hcp_fp=([0-9a-f]{32}\.[0-9a-f]{24})(?=;|$)/', (string) ($_SERVER["HTTP_COOKIE"] ?? ""), $m);
	$values = array_slice(array_values(array_unique($m[1])), 0, 6);
	if (!$values) {
		$value = (string) ($_COOKIE["hcp_fp"] ?? "");
		return preg_match('/^[0-9a-f]{32}\.[0-9a-f]{24}$/', $value) ? $value : "";
	}
	return implode(",", $values);
}

// The name the cookie is set under: the parent the panel and the security dashboard share
// (webserver.example.com and ops.example.com: example.com), so both are one visitor; else this host
function hcp_fp_cookie_domain() {
	$host = strtolower(explode(":", (string) ($_SERVER["HTTP_HOST"] ?? ""))[0]);
	$text = (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel");
	if (!preg_match("/^DOMAIN='([a-z0-9.-]+)'$/m", $text, $d) || !preg_match('/^[a-z0-9.-]+$/', $host)) {
		return "";
	}
	// the parent of the dashboard's name and the panel's (the server's host name)
	$a = array_reverse(explode(".", strtolower((string) gethostname())));
	$b = array_reverse(explode(".", $d[1]));
	$same = [];
	for ($i = 0; $i < min(count($a), count($b)) && $a[$i] === $b[$i]; $i++) {
		$same[] = $a[$i];
	}
	// two labels at least, and not a two-letter second level like co.uk
	if (count($same) < 2 || (count($same) === 2 && strlen($same[1]) <= 3 && strlen($same[0]) === 2)) {
		return "";
	}
	$parent = implode(".", array_reverse($same));
	return $host === $parent || str_ends_with($host, "." . $parent) ? $parent : "";
}

function hcp_fp_set_cookie($value) {
	if (!is_string($value) || !preg_match('/^[0-9a-f]{32}\.[0-9a-f]{24}$/', $value) || headers_sent()) {
		return;
	}
	$options = [
		"expires" => time() + 400 * 86400,
		"path" => "/",
		"secure" => true,
		"httponly" => true,
		"samesite" => "Lax",
	];
	$domain = hcp_fp_cookie_domain();
	if ($domain !== "") {
		$options["domain"] = $domain;
	}
	setcookie("hcp_fp", $value, $options);
	$_COOKIE["hcp_fp"] = $value;
	$_SERVER["HTTP_COOKIE"] = "hcp_fp=" . $value;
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
	// managed devices talking to the server are not visitors: their check-ins stay in Devices. The
	// Apple profile's download is a browser on the device, though: counted, so the device record
	// knows that browser (a passkey sign-in from it then counts for the device)
	$fp_path = (string) parse_url((string) ($_SERVER["REQUEST_URI"] ?? ""), PHP_URL_PATH);
	$fp_apple_dl = $fp_path === "/mdm/apple.php" && ($_SERVER["REQUEST_METHOD"] ?? "") === "GET" && ($_GET["s"] ?? "") === "enroll";
	if (!$fp_apple_dl && preg_match('#^/mdm/(app|apple|windows)\.php$|^/mdm/remote/#', $fp_path)) {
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

// Trusted devices (v-add-footprint-trust): a browser where someone signed in with their second
// factor and ticked "Trust this device" keeps the cookie hcp_td, and a later sign-in on it skips
// the second factor while the sign-in looks as usual (v-check-footprint-trust)
function hcp_td_offer() {
	$text = (string) @file_get_contents("/usr/local/hestia/data/footprint.panel");
	return hcp_fp_on() && !str_contains($text, "TRUST='off'");
}

function hcp_td_days() {
	$text = (string) @file_get_contents("/usr/local/hestia/data/footprint.panel");
	return preg_match("/^TRUST_DAYS='(\d{1,3})'$/m", $text, $m) ? max(1, (int) $m[1]) : 30;
}

function hcp_td_cookie() {
	$value = (string) ($_COOKIE["hcp_td"] ?? "");
	return preg_match('/^[0-9a-f]{16}\.[0-9a-f]{40}$/', $value) ? $value : "";
}

// Whether USER may skip the second factor on this browser; it says no whenever it can't tell.
// When the browser is a trusted device but something looks different, the reasons are kept for
// the two-factor page.
function hcp_td_check($user, $ip) {
	unset($_SESSION["hcp_td_why"]);
	// the login page's one-time challenges: one signed by the browser's key (js/hcp-trust.js), one
	// proven at the device check by an enrolled device's certificate
	$challenge = (string) ($_SESSION["hcp_td_challenge"] ?? "");
	$dc = (string) ($_SESSION["hcp_dc_challenge"] ?? "");
	unset($_SESSION["hcp_td_challenge"], $_SESSION["hcp_dc_challenge"]);
	if (!hcp_td_offer() || (hcp_td_cookie() === "" && $dc === "")) {
		return false;
	}
	$sig = (string) ($_POST["hcp_td_sig"] ?? "");
	// (a browser with a post-quantum device key signs with that one too)
	$pqsig = (string) ($_POST["hcp_td_pqsig"] ?? "");
	$pqsig = preg_match('/^[A-Za-z0-9_-]{4400,4420}$/', $pqsig) ? $pqsig : "";
	$h = hcp_fp_headers();
	$r = hcp_fp_call("v-check-footprint-trust", [$user, hcp_fp_cookie(), hcp_td_cookie(), $ip, $h["ua"], $challenge, $sig, $dc, $pqsig]);
	if (!$r) {
		return false;
	}
	if (($r["SKIP"] ?? "no") === "yes") {
		// the trusted device's secret is new after every sign-in: a copy of the browser shows up
		// as an old one
		if (preg_match('/^[0-9a-f]{16}\.[0-9a-f]{40}$/', (string) ($r["COOKIE"] ?? ""))) {
			hcp_td_set((string) $r["COOKIE"], (int) ($r["EXPIRES"] ?? 0));
		}
		return true;
	}
	if (($r["COPIED"] ?? "") === "yes") {
		hcp_td_set("", 1);
	}
	if (!empty($r["ID"]) && !empty($r["REASONS"]) && is_array($r["REASONS"])) {
		$_SESSION["hcp_td_why"] = array_slice(array_map(fn($x) => substr((string) $x, 0, 160), $r["REASONS"]), 0, 6);
	}
	return false;
}

// The trusted-device cookie, for every address of the panel under the cookie domain
function hcp_td_set($value, $expires) {
	if (headers_sent()) {
		return;
	}
	$options = [
		"expires" => $expires > 0 ? $expires : time() + 30 * 86400,
		"path" => "/",
		"secure" => true,
		"httponly" => true,
		"samesite" => "Lax",
	];
	$domain = hcp_fp_cookie_domain();
	if ($domain !== "") {
		$options["domain"] = $domain;
	}
	setcookie("hcp_td", $value, $options);
}

// A new one-time challenge for the login page's device key (js/hcp-trust.js signs it)
function hcp_td_challenge() {
	if (!hcp_td_offer() || hcp_td_cookie() === "") {
		return "";
	}
	$_SESSION["hcp_td_challenge"] = rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");
	return $_SESSION["hcp_td_challenge"];
}

// The device check (v-change-sys-device-check): its address with a new one-time challenge, which
// the login page has the browser ask (js/hcp-trust.js); '' when there is none
function hcp_dc_url() {
	$text = (string) @file_get_contents("/usr/local/hestia/data/device-check.panel");
	if (!hcp_td_offer() || !preg_match("/^DOMAIN='([a-z0-9.-]+)'$/m", $text, $m)) {
		return "";
	}
	$_SESSION["hcp_dc_challenge"] = rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");
	return "https://" . $m[1] . "/attest?c=" . $_SESSION["hcp_dc_challenge"];
}

// After a sign-in with the second factor where "Trust this device" was ticked
function hcp_td_add($user, $ip) {
	$pub = (string) ($_POST["hcp_td_pub"] ?? "");
	if (!hcp_td_offer() || hcp_fp_cookie() === "" || headers_sent() || !preg_match('/^[A-Za-z0-9_-]{80,200}$/', $pub)) {
		return;
	}
	$h = hcp_fp_headers();
	// (the cookie it has: a device trusted at another address of the panel stays that device and
	// gets this address's key, where a new one would end the trust at the other address)
	// (and the browser's post-quantum key, when it can make one)
	$pq = (string) ($_POST["hcp_td_pqpub"] ?? "");
	$pq = preg_match('/^[A-Za-z0-9_-]{2600,2700}$/', $pq) ? $pq : "";
	// (why a browser sent none: one line in the panel's PHP log)
	$note = preg_replace('/[^A-Za-z0-9 :_-]/', "", substr((string) ($_POST["hcp_td_pqnote"] ?? ""), 0, 60));
	if ($pq === "" && $note !== "") {
		error_log("hcp trusted device: no post-quantum key from this browser (" . $note . ")");
	}
	$r = hcp_fp_call("v-add-footprint-trust", [$user, hcp_fp_cookie(), $ip, $h["ua"], $pub, hcp_td_cookie(), $pq]);
	if (!$r || !preg_match('/^[0-9a-f]{16}\.[0-9a-f]{40}$/', (string) ($r["COOKIE"] ?? ""))) {
		return;
	}
	hcp_td_set((string) $r["COOKIE"], (int) ($r["EXPIRES"] ?? 0));
}

// Browsers an account doesn't let sign in (v-add-user-browser-block): on every page, so a session
// such a browser already has ends too. Known by the visitor of the sign-in or any of its cookies.
function hcp_fp_browser_gate() {
	if (PHP_SAPI === "cli" || empty($_SESSION["user"])) {
		return;
	}
	$text = @file_get_contents("/usr/local/hestia/data/browser-blocks.panel");
	$blocked = is_string($text) ? json_decode($text, true)[(string) $_SESSION["user"]] ?? [] : [];
	if (!is_array($blocked) || !$blocked) {
		return;
	}
	$mine = [(string) ($_SESSION["hcp_fp_visitor"] ?? "")];
	foreach (explode(",", hcp_fp_cookie()) as $value) {
		$mine[] = substr($value, 0, 32);
	}
	if (!array_intersect(array_filter($mine), $blocked)) {
		return;
	}
	$args = [(string) $_SESSION["user"], (string) ($_SESSION["token"] ?? "")];
	@exec(HESTIA_CMD . "v-log-user-logout " . quoteshellarg($args[0]) . " " . quoteshellarg($args[1]) . " 2>/dev/null");
	$lang = str_starts_with(strtolower((string) ($_SERVER["HTTP_ACCEPT_LANGUAGE"] ?? "")), "es") ? "es" : "en";
	$r = hcp_fp_call("v-list-user-browser-blocks", ["--page", get_real_user_ip(), $lang]);
	$_SESSION = [];
	session_destroy();
	http_response_code(403);
	header("Cache-Control: no-store");
	header("Content-Type: text/html; charset=utf-8");
	echo (string) ($r["HTML"] ?? "This browser has been blocked from signing in to this account.");
	exit();
}

hcp_fp_browser_gate();
hcp_fp_middleware();
