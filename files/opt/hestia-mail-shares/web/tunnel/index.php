<?php
// HestiaCP kit: the tunnel to the domain controller (v-manage-tunnel). GET ?script=windows[&code=CODE]
// serves hestia-tunnel-setup.ps1 with this server (and a setup code) filled in; the script POSTs
// here, as JSON, {action: setup, code, public_key} or {action: conf, device, secret}.
// No sign-in: a one-time code from an administrator, or a PC's secret, is the proof.
use function Hestiacp\quoteshellarg\quoteshellarg;

define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

function tn_out($data, $code = 200) {
	http_response_code($code);
	header("Content-Type: application/json; charset=utf-8");
	echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
	exit();
}

function tn_run($cmd) {
	$output = [];
	exec("/usr/bin/timeout 30 " . HESTIA_CMD . $cmd . " json 2>&1", $output, $code);
	return [implode("\n", $output), $code];
}

$host = strtolower(preg_replace("/:\d+$/", "", (string) ($_SERVER["HTTP_HOST"] ?? "")));
if (!preg_match('/^[a-z0-9.-]+$/', $host)) {
	http_response_code(400);
	exit();
}
$hp = (string) ($_SERVER["HTTP_HOST"] ?? "");
$server = "https://" . (preg_match('/:\d+$/', $hp) ? strtolower($hp) : $host);

if (($_SERVER["REQUEST_METHOD"] ?? "") === "GET") {
	if ((string) ($_GET["script"] ?? "") !== "windows") {
		http_response_code(404);
		exit();
	}
	$code = strtoupper(preg_replace("/[^A-Fa-f0-9-]/", "", (string) ($_GET["code"] ?? "")));
	$text = (string) @file_get_contents("/opt/hestia-mail-shares/device-check/hestia-tunnel-setup.ps1");
	header("Content-Type: text/plain; charset=utf-8");
	header('Content-Disposition: inline; filename="hestia-tunnel-setup.ps1"');
	echo str_replace(["__SERVER__", "__CODE__"], [$server, substr($code, 0, 27)], $text);
	exit();
}
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	http_response_code(405);
	exit();
}
$origin = (string) ($_SERVER["HTTP_ORIGIN"] ?? "");
if ($origin !== "" && strtolower((string) parse_url($origin, PHP_URL_HOST)) !== $host) {
	tn_out(["error" => "Not from a web page."], 422);
}
$body = (string) file_get_contents("php://input", false, null, 0, 4097);
$req = strlen($body) <= 4096 ? json_decode($body, true) : null;
if (!is_array($req)) {
	tn_out(["error" => "Send the setup script's JSON."], 400);
}
$action = (string) ($req["action"] ?? "");
if ($action === "setup") {
	$code = strtoupper(preg_replace("/[^A-Fa-f0-9-]/", "", (string) ($req["code"] ?? "")));
	$key = (string) ($req["public_key"] ?? "");
	if ($code === "" || !preg_match('/^[A-Za-z0-9+\/]{43}=$/', $key)) {
		tn_out(["error" => "A setup code and a WireGuard key are needed."], 400);
	}
	[$text, $rc] = tn_run("v-manage-tunnel pc-setup " . quoteshellarg(substr($code, 0, 27)) . " " . quoteshellarg($key));
} elseif ($action === "conf") {
	$device = (string) ($req["device"] ?? "");
	$secret = (string) ($req["secret"] ?? "");
	if (!preg_match('/^[A-Za-z0-9_.:-]{1,80}$/', $device) || !preg_match('/^[A-Za-z0-9_-]{20,100}$/', $secret)) {
		tn_out(["error" => "This PC has no place in the tunnel (or was removed): set it up again."], 422);
	}
	[$text, $rc] = tn_run("v-manage-tunnel pc-conf " . quoteshellarg($device) . " " . quoteshellarg($secret));
} else {
	tn_out(["error" => "Unknown action."], 400);
}
$r = $rc === 0 ? json_decode($text, true) : null;
if (!is_array($r)) {
	sleep(2);
	tn_out(["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work."], 422);
}
tn_out($r);
