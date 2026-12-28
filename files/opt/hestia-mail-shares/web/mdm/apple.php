<?php
// HestiaCP kit: Apple device management (v-change-sys-mdm-apple). ?s=enroll&code=CODE hands out
// the enrollment profile for one device (the proof is an enrollment code from the security
// dashboard); ?s=checkin and ?s=server are what the management client on an iPhone, iPad or Mac
// calls (the proof is the signature on each message, made with the identity in the profile).
// No sign-in to the panel.
define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

$service = (string) ($_GET["s"] ?? "");
if (!in_array($service, ["enroll", "checkin", "server"], true) || !is_file("/usr/local/hestia/bin/v-check-mdm-apple")) {
	http_response_code(404);
	exit();
}
$hp = strtolower((string) ($_SERVER["HTTP_HOST"] ?? ""));
if (!preg_match('/^[a-z0-9.-]+(:\d{1,5})?$/', $hp)) {
	http_response_code(400);
	exit();
}
$method = (string) ($_SERVER["REQUEST_METHOD"] ?? "");
$sig = "";
if ($service === "enroll") {
	if ($method !== "GET") {
		http_response_code(405);
		exit();
	}
	$body = preg_replace("/[^A-Za-z0-9-]/", "", (string) ($_GET["code"] ?? ""));
	if ($body === "" || strlen($body) > 40) {
		http_response_code(400);
		exit();
	}
} else {
	if ($method !== "PUT" && $method !== "POST") {
		http_response_code(405);
		exit();
	}
	// base64 on one line: it goes to v-check-mdm-apple as the first line of its input (sudo drops
	// environment variables, so it can't go that way)
	$sig = (string) preg_replace('/\s+/', "", (string) ($_SERVER["HTTP_MDM_SIGNATURE"] ?? ""));
	$body = (string) file_get_contents("php://input", false, null, 0, 8388609);
	if ($body === "" || strlen($body) > 8388608 || $sig === "" || strlen($sig) > 16384) {
		http_response_code(400);
		exit();
	}
}

$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
$cmd = "/usr/bin/timeout 60 " . HESTIA_CMD . "v-check-mdm-apple " . escapeshellarg($service) . " " . escapeshellarg("https://" . $hp) . " " . escapeshellarg($ip);
$proc = proc_open($cmd, [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes, null, ["PATH" => "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]);
if (!is_resource($proc)) {
	http_response_code(500);
	exit();
}
// enroll: the code, then the browser that downloads the profile (the footprint's visitor), so the
// device record knows it; the others: the signature, then the message
$visitor = preg_replace("/[^0-9a-f-]/", "", strtolower((string) ($_SESSION["hcp_fp_visitor"] ?? "")));
fwrite($pipes[0], $service === "enroll" ? $body . "\n" . substr($visitor, 0, 40) : $sig . "\n" . $body);
fclose($pipes[0]);
$out = (string) stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
$code = proc_close($proc);
if ($code !== 0) {
	if ($service === "enroll") {
		header("Content-Type: text/html; charset=utf-8");
		http_response_code(400);
		echo "<!doctype html><meta name=viewport content='width=device-width'><title>Enrollment</title><p style='font:16px system-ui;margin:2em'>This enrollment code is not known, or it ran out. Ask for a new one.</p>";
		exit();
	}
	// the device tries again later; nginx shows its own page for a 403 or 5xx
	http_response_code(400);
	exit();
}
if ($service === "enroll") {
	header("Content-Type: application/x-apple-aspen-config");
	header('Content-Disposition: attachment; filename="enroll.mobileconfig"');
} elseif ($out !== "") {
	// (a Mac asking for its declarations gets JSON, everything else is a property list)
	header("Content-Type: " . ($out[0] === "{" ? "application/json" : "application/xml; charset=utf-8"));
}
header("Content-Length: " . strlen($out));
echo $out;
