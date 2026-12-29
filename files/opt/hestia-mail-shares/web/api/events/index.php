<?php
// Security events another system of the owner reports (lib/hcp_api.py).
// POST /api/events/ with one event as JSON, or {"events": [...]}, with "Authorization: Bearer KEY"; the key was made by v-add-api-key.
// No session, no cookies: the key is all there is.
use function Hestiacp\quoteshellarg\quoteshellarg;

require_once $_SERVER["DOCUMENT_ROOT"] . "/inc/vendor/autoload.php";
require_once $_SERVER["DOCUMENT_ROOT"] . "/inc/helpers.php";

header("Content-Type: application/json");
header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

function hcp_api_answer($code, $body) {
	http_response_code($code);
	if ($code === 401) {
		header('WWW-Authenticate: Bearer realm="events"');
	}
	echo json_encode($body);
	exit();
}

if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	header("Allow: POST");
	hcp_api_answer(405, ["error" => "send a POST"]);
}
$auth = (string) ($_SERVER["HTTP_AUTHORIZATION"] ?? ($_SERVER["REDIRECT_HTTP_AUTHORIZATION"] ?? ""));
if (!preg_match('/^Bearer (bze_[0-9a-f]{48})$/', $auth, $m)) {
	// a made-up key still counts as a wrong try
	$m = [1 => "none"];
}
$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
if (!filter_var($ip, FILTER_VALIDATE_IP)) {
	$ip = "unknown";
}
$body = (string) file_get_contents("php://input", false, null, 0, 70000);
if (strlen($body) >= 70000) {
	hcp_api_answer(413, ["error" => "a request holds at most 64 KiB"]);
}
$proc = proc_open(
	"/usr/bin/sudo /usr/local/hestia/bin/v-add-api-event " . quoteshellarg($ip),
	[0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]],
	$pipes,
);
if (!is_resource($proc)) {
	hcp_api_answer(503, ["error" => "not available"]);
}
fwrite($pipes[0], $m[1] . "\n" . $body);
fclose($pipes[0]);
$out = stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
$exit = proc_close($proc);
$got = $exit === 0 ? json_decode((string) $out, true) : null;
if (!is_array($got) || !isset($got["CODE"], $got["BODY"])) {
	hcp_api_answer(503, ["error" => "not available"]);
}
hcp_api_answer((int) $got["CODE"], $got["BODY"]);
