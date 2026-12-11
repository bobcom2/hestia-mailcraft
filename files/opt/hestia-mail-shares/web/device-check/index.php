<?php
// HestiaCP kit: the computer check (v-add-user-device). GET ?script=windows|unix[&code=CODE]
// serves the check script with this server (and a waiting one-time code) filled in; the script
// POSTs here, as JSON, {action: register, code, info} or {action: check, user, id, secret, info}.
// No sign-in: a code from the security dashboard, or a registered computer's secret, is the proof.
use function Hestiacp\quoteshellarg\quoteshellarg;

define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

// (the panel's nginx shows a page of its own for a 403, 404 or 5xx: a refusal here is a 422)
function dc_out($data, $code = 200) {
	http_response_code($code);
	header("Content-Type: application/json; charset=utf-8");
	echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
	exit();
}

// a kit command: [its output, its exit code]
function dc_run($cmd) {
	$output = [];
	exec("/usr/bin/timeout 15 " . HESTIA_CMD . $cmd . " 2>&1", $output, $code);
	return [implode("\n", $output), $code];
}

function dc_error($text) {
	return trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work.";
}

$host = strtolower(preg_replace("/:\d+$/", "", (string) ($_SERVER["HTTP_HOST"] ?? "")));
if (!preg_match('/^[a-z0-9.-]+$/', $host)) {
	http_response_code(400);
	exit();
}
$hp = (string) ($_SERVER["HTTP_HOST"] ?? "");
$server = "https://" . (preg_match('/:\d+$/', $hp) ? strtolower($hp) : $host);
$dir = "/opt/hestia-mail-shares/device-check/";

if (($_SERVER["REQUEST_METHOD"] ?? "") === "GET") {
	$kind = (string) ($_GET["script"] ?? "");
	$file = ["windows" => "hestia-computer-check.ps1", "unix" => "hestia-computer-check.sh"][$kind] ?? "";
	if ($file === "" || !is_file($dir . $file)) {
		http_response_code(404);
		header("Content-Type: text/plain; charset=utf-8");
		echo "Get the computer check from the security dashboard: Devices, Register a computer.\n";
		exit();
	}
	$code = strtoupper(preg_replace("/[^A-Za-z0-9]/", "", (string) ($_GET["code"] ?? "")));
	$user = "";
	if ($code !== "") {
		[$text, $rc] = dc_run("v-add-user-device-code lookup " . quoteshellarg(substr($code, 0, 20)));
		$user = $rc === 0 ? (string) (json_decode($text, true)["USER"] ?? "") : "";
		if ($user === "") {
			// a script that only says so: what curl | sh and irm | iex then show
			sleep(1);
			$why = "That code is wrong, was used already or has expired (codes last 10 minutes): make a new one in the security dashboard.";
			header("Content-Type: text/plain; charset=utf-8");
			echo $kind === "windows" ? "Write-Host '" . $why . "' -ForegroundColor Yellow\r\n" : "echo '" . $why . "'; exit 1\n";
			exit();
		}
	}
	$script = strtr(file_get_contents($dir . $file), [
		"__SERVER__" => $server,
		"__CODE__" => $code,
		"__USER__" => preg_replace("/[^A-Za-z0-9._-]/", "", $user),
	]);
	if ($kind === "windows") {
		// no byte order mark: irm | iex would take it for the first word of the script (the
		// script is plain ASCII, so a saved copy reads the same in any encoding)
		header("Content-Type: text/plain; charset=utf-8");
		header('Content-Disposition: inline; filename="hestia-computer-check.ps1"');
		echo str_replace("\n", "\r\n", str_replace("\r\n", "\n", $script));
	} else {
		header("Content-Type: text/plain; charset=utf-8");
		header('Content-Disposition: inline; filename="hestia-computer-check.sh"');
		echo $script;
	}
	exit();
}

if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	http_response_code(405);
	exit();
}
// the script, not a web page: a browser's request from another site is refused
$origin = (string) ($_SERVER["HTTP_ORIGIN"] ?? "");
if ($origin !== "" && strtolower((string) parse_url($origin, PHP_URL_HOST)) !== $host) {
	dc_out(["error" => "Not from a web page."], 422);
}
$body = (string) file_get_contents("php://input", false, null, 0, 32769);
$req = strlen($body) <= 32768 ? json_decode($body, true) : null;
if (!is_array($req) || !is_array($req["info"] ?? null)) {
	dc_out(["error" => "Send the computer check's JSON."], 400);
}
$info = base64_encode(json_encode($req["info"], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
$action = (string) ($req["action"] ?? "");

if ($action === "register") {
	$code = strtoupper(preg_replace("/[^A-Za-z0-9]/", "", (string) ($req["code"] ?? "")));
	if ($code === "") {
		dc_out(["error" => "A code from the security dashboard is needed."], 400);
	}
	[$text, $rc] = dc_run("v-add-user-device " . quoteshellarg(substr($code, 0, 20)) . " " . quoteshellarg($info) . " " . quoteshellarg($ip));
} elseif ($action === "check") {
	$user = (string) ($req["user"] ?? "");
	$id = (string) ($req["id"] ?? "");
	$secret = (string) ($req["secret"] ?? "");
	if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $user) || !preg_match('/^[0-9a-f]{16}$/', $id) || !preg_match('/^[A-Za-z0-9_-]{20,100}$/', $secret)) {
		dc_out(["error" => "This computer is not registered (or was removed): register it again."], 422);
	}
	[$text, $rc] = dc_run("v-check-user-device " . quoteshellarg($user) . " " . quoteshellarg($id) . " " . quoteshellarg($secret) . " " . quoteshellarg($info) . " " . quoteshellarg($ip));
} else {
	dc_out(["error" => "Unknown action."], 400);
}
$r = $rc === 0 ? json_decode($text, true) : null;
if (!is_array($r)) {
	sleep(2);
	dc_out(["error" => dc_error($text)], 422);
}
// a code made under Devices, Enroll a device: the computer's device record gets the ownership
// the code was made for (v-add-mdm-device-computer); never in the way of the registration
if ($action === "register" && is_file("/usr/local/hestia/bin/v-add-mdm-device-computer") && preg_match('/^[0-9a-f]{16}$/', (string) ($r["ID"] ?? ""))) {
	dc_run("v-add-mdm-device-computer " . quoteshellarg(substr($code, 0, 20)) . " " . quoteshellarg((string) $r["ID"]));
}
dc_out(["ok" => $action === "register" ? "registered" : "checked"] + $r);
