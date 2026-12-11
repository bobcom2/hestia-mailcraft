<?php
// HestiaCP kit: the Hestia app for Android (v-check-mdm-app) enrolls a phone here with a code
// from the security dashboard, and checks in with the secret it was given then. JSON in and
// out. No sign-in to the panel. GET serves the app itself (app.apk beside this page).
define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

$method = (string) ($_SERVER["REQUEST_METHOD"] ?? "");
if ($method === "GET") {
	$apk = __DIR__ . "/app.apk";
	if (!is_file($apk)) {
		http_response_code(404);
		exit();
	}
	header("Content-Type: application/vnd.android.package-archive");
	header('Content-Disposition: attachment; filename="hestia-device-check.apk"');
	header("Content-Length: " . filesize($apk));
	readfile($apk);
	exit();
}

// (the panel's nginx shows a page of its own for a 403, 404 or 5xx: a refusal here is a 422)
function ap_out($data, $code = 200) {
	http_response_code($code);
	header("Content-Type: application/json; charset=utf-8");
	echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
	exit();
}

if ($method !== "POST" || !is_file("/usr/local/hestia/bin/v-check-mdm-app")) {
	ap_out(["error" => "Not here."], 422);
}
// (a managed phone sends its apps and a day or more of its logs: a megabyte or two)
$body = (string) file_get_contents("php://input", false, null, 0, 4194305);
if ($body === "" || strlen($body) > 4194304) {
	ap_out(["error" => "That can't be read."], 422);
}
$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
$cmd = "/usr/bin/timeout 30 " . HESTIA_CMD . "v-check-mdm-app " . escapeshellarg($ip);
$proc = proc_open($cmd, [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes);
if (!is_resource($proc)) {
	ap_out(["error" => "The server could not answer."], 422);
}
fwrite($pipes[0], $body);
fclose($pipes[0]);
$out = (string) stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
$code = proc_close($proc);
$r = $code === 0 ? json_decode($out, true) : null;
if (!is_array($r)) {
	sleep(1);
	ap_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", $out)) ?: "That did not work.", "GONE" => $code === 8 && strpos($body, '"check"') !== false ? "yes" : "no"], 422);
}
// an app the phone was ordered to install: the file itself, once the server said yes
if (isset($r["APK_FILE"])) {
	$path = realpath((string) $r["APK_FILE"]);
	if ($path === false || strpos($path, "/var/lib/hestia-mdm-apks/") !== 0 || !is_readable($path)) {
		ap_out(["error" => "That app can't be read."], 422);
	}
	header("Content-Type: application/vnd.android.package-archive");
	header("Content-Length: " . filesize($path));
	readfile($path);
	exit();
}
ap_out(["ok" => "yes"] + $r);
