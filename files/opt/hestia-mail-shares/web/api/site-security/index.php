<?php
// What this server saw against a website, for the website itself (lib/hcp_sitekey.py).
// GET /api/site-security/?days=N with "Authorization: Bearer KEY"; the key was made by
// v-add-site-security-key. No session, no cookies: the key is all there is.
use function Hestiacp\quoteshellarg\quoteshellarg;

require_once $_SERVER["DOCUMENT_ROOT"] . "/inc/vendor/autoload.php";
require_once $_SERVER["DOCUMENT_ROOT"] . "/inc/helpers.php";

header("Content-Type: application/json");
header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

function hcp_site_answer($code, $body) {
	http_response_code($code);
	if ($code === 401) {
		header('WWW-Authenticate: Bearer realm="site-security"');
	}
	echo json_encode($body);
	exit();
}

if (($_SERVER["REQUEST_METHOD"] ?? "") !== "GET") {
	hcp_site_answer(405, ["error" => "read only"]);
}
$auth = (string) ($_SERVER["HTTP_AUTHORIZATION"] ?? ($_SERVER["REDIRECT_HTTP_AUTHORIZATION"] ?? ""));
if (!preg_match('/^Bearer (bzs_[0-9a-f]{48})$/', $auth, $m)) {
	// a made-up key still counts as a wrong try
	$m = [1 => "none"];
}
$days = max(1, min(90, (int) ($_GET["days"] ?? 7)));
$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
if (!filter_var($ip, FILTER_VALIDATE_IP)) {
	$ip = "unknown";
}

$proc = proc_open(
	"/usr/bin/sudo /usr/local/hestia/bin/v-list-site-security " . quoteshellarg($ip) . " " . $days,
	[0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]],
	$pipes,
);
if (!is_resource($proc)) {
	hcp_site_answer(503, ["error" => "not available"]);
}
fwrite($pipes[0], $m[1] . "\n");
fclose($pipes[0]);
$out = stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
$exit = proc_close($proc);
$got = $exit === 0 ? json_decode((string) $out, true) : null;
if (!is_array($got) || !isset($got["CODE"], $got["BODY"])) {
	hcp_site_answer(503, ["error" => "not available"]);
}
hcp_site_answer((int) $got["CODE"], $got["BODY"]);
