<?php
// HestiaCP kit: Windows device management (v-change-sys-mdm-windows). The management client in
// Windows talks to this page: ?s=discovery, policy and enroll while a PC enrolls (the proof is an
// enrollment code from the security dashboard), ?s=manage each time an enrolled PC calls in (the
// proof is the secret it was given when it enrolled). No sign-in to the panel.
define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

$service = (string) ($_GET["s"] ?? "discovery");
if (!in_array($service, ["discovery", "policy", "enroll", "manage"], true) || !is_file("/usr/local/hestia/bin/v-check-mdm-windows")) {
	http_response_code(404);
	exit();
}
$method = (string) ($_SERVER["REQUEST_METHOD"] ?? "");
if ($method === "GET") {
	// Windows first looks whether the address answers at all
	header("Content-Type: text/html");
	header("Content-Length: 0");
	exit();
}
if ($method !== "POST") {
	http_response_code(405);
	exit();
}
$hp = strtolower((string) ($_SERVER["HTTP_HOST"] ?? ""));
if (!preg_match('/^[a-z0-9.-]+(:\d{1,5})?$/', $hp)) {
	http_response_code(400);
	exit();
}
$body = (string) file_get_contents("php://input", false, null, 0, 1048577);
if ($body === "" || strlen($body) > 1048576) {
	http_response_code(400);
	exit();
}
$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
$cmd = "/usr/bin/timeout 60 " . HESTIA_CMD . "v-check-mdm-windows " . escapeshellarg($service) . " " . escapeshellarg("https://" . $hp) . " " . escapeshellarg($ip);
$proc = proc_open($cmd, [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes);
if (!is_resource($proc)) {
	http_response_code(500);
	exit();
}
fwrite($pipes[0], $body);
fclose($pipes[0]);
$out = (string) stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
$code = proc_close($proc);
if ($code !== 0 || $out === "") {
	// (the panel's nginx shows a page of its own for a 403, 404 or 5xx: a refusal here is a 400)
	http_response_code(400);
	exit();
}
// one message, never in pieces: Windows does not take a chunked answer
header("Content-Type: " . ($service === "manage" ? "application/vnd.syncml.dm+xml" : "application/soap+xml; charset=utf-8"));
header("Content-Length: " . strlen($out));
echo $out;
