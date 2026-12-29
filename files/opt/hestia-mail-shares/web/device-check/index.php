<?php
// HestiaCP kit: the computer check (v-add-user-device). GET ?script=windows|unix[&code=CODE]
// serves the check script with this server (and a waiting one-time code) filled in; the script
// POSTs here, as JSON, {action: register, code, info} or {action: check, user, id, secret, info}.
// The answer's WANT says whether the server wants the computer's list of programs too (only for one
// that belongs to the organization): {action: programs, user, id, secret, programs, extensions, usb}.
// ?script=updates[&code=CODE] is the program that updates a PC's programs (v-change-mdm-updates code);
// it POSTs {action: updates-setup|updates-list|updates-done, ...} (v-check-mdm-updates).
// ?script=desktop|desktop-mac[&code=CODE] is the helper that lets a PC or Mac be controlled from the
// dashboard (v-change-mdm-desktop code); it POSTs {action: desktop-setup, ...} once (v-check-mdm-desktop).
// ?script=desktop-screen is the source of the program that shares a PC's screen; the helper builds it.
// ?script=agent&code=CODE is the agent for a Windows PC (v-change-mdm-agent code), which sets the
// other pieces up and keeps them and itself up to date with files this server signs; it POSTs
// {action: agent-setup|agent-hello|agent-file, ...} (v-check-mdm-agent). Its computer check and tunnel
// modules speak as the agent: {action: agent-check|agent-programs|agent-antivirus|agent-tunnel-setup|agent-tunnel-conf, ...}.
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

// the same, with something on its standard input (too long for an argument)
function dc_feed($cmd, $input) {
	$proc = proc_open("/usr/bin/timeout 60 " . HESTIA_CMD . $cmd . " 2>&1", [0 => ["pipe", "r"], 1 => ["pipe", "w"]], $pipes);
	if (!is_resource($proc)) {
		return ["", 1];
	}
	fwrite($pipes[0], $input);
	fclose($pipes[0]);
	$text = (string) stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	return [trim($text), proc_close($proc)];
}

// whether a registered computer's list of programs is wanted: yes or no
function dc_want($user, $id, $secret) {
	if (!is_file("/usr/local/hestia/bin/v-add-mdm-device-programs")) {
		return "no";
	}
	[$text, $rc] = dc_run("v-add-mdm-device-programs " . quoteshellarg($user) . " " . quoteshellarg($id) . " " . quoteshellarg($secret) . " ask");
	return $rc === 0 && (json_decode($text, true)["WANT"] ?? "") === "yes" ? "yes" : "no";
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
	if ($kind === "agent" && is_file("/usr/local/hestia/bin/v-check-mdm-agent")) {
		// made whole by the kit (its key and this server's address in it), for a code that is good
		$code = strtoupper(preg_replace("/[^A-Za-z0-9]/", "", (string) ($_GET["code"] ?? "")));
		[$text, $rc] = dc_feed("v-check-mdm-agent", (string) json_encode(["action" => "script", "code" => substr($code, 0, 20), "server" => $server]));
		$r = $rc === 0 ? json_decode($text, true) : null;
		header("Content-Type: text/plain; charset=utf-8");
		if (!is_array($r) || !is_string($r["SCRIPT"] ?? null)) {
			sleep(1);
			echo "Write-Host 'That code is wrong, was used already or has expired (codes last 15 minutes): make a new one in the security dashboard.' -ForegroundColor Yellow\r\n";
			exit();
		}
		header('Content-Disposition: inline; filename="hestia-agent.ps1"');
		echo $r["SCRIPT"];
		exit();
	}
	$file = ["windows" => "hestia-computer-check.ps1", "unix" => "hestia-computer-check.sh", "updates" => "hestia-updates.ps1",
		"desktop" => "hestia-desktop.ps1", "desktop-mac" => "hestia-desktop.pl", "desktop-screen" => "hestia-screen.cs"][$kind] ?? "";
	if ($file === "" || !is_file($dir . $file)) {
		http_response_code(404);
		header("Content-Type: text/plain; charset=utf-8");
		echo "Get the computer check from the security dashboard: Devices, Register a computer.\n";
		exit();
	}
	$code = strtoupper(preg_replace("/[^A-Za-z0-9]/", "", (string) ($_GET["code"] ?? "")));
	$user = "";
	if ($code !== "" && $kind === "updates") {
		[$text, $rc] = dc_feed("v-check-mdm-updates", (string) json_encode(["action" => "lookup", "code" => substr($code, 0, 20)]));
		if ($rc !== 0) {
			sleep(1);
			header("Content-Type: text/plain; charset=utf-8");
			echo "Write-Host 'That code is wrong, was used already or has expired (codes last 15 minutes): make a new one in the security dashboard.' -ForegroundColor Yellow\r\n";
			exit();
		}
	} elseif ($code !== "" && ($kind === "desktop" || $kind === "desktop-mac")) {
		$mac = $kind === "desktop-mac";
		[$text, $rc] = dc_feed("v-check-mdm-desktop", (string) json_encode(["action" => "lookup", "code" => substr($code, 0, 20), "kind" => $mac ? "macos" : "windows"]));
		if ($rc !== 0) {
			sleep(1);
			$why = "That code is wrong, was used already or has expired (codes last 15 minutes): make a new one in the security dashboard.";
			header("Content-Type: text/plain; charset=utf-8");
			echo $mac ? "print '" . $why . "', qq(\n); exit 1;\n" : "Write-Host '" . $why . "' -ForegroundColor Yellow\r\n";
			exit();
		}
	} elseif ($code !== "" && $kind !== "desktop-screen") {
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
	if ($kind !== "unix" && $kind !== "desktop-mac") {
		// no byte order mark: irm | iex would take it for the first word of the script (the
		// script is plain ASCII, so a saved copy reads the same in any encoding)
		header("Content-Type: text/plain; charset=utf-8");
		header('Content-Disposition: inline; filename="' . $file . '"');
		echo str_replace("\n", "\r\n", str_replace("\r\n", "\n", $script));
	} else {
		header("Content-Type: text/plain; charset=utf-8");
		header('Content-Disposition: inline; filename="' . $file . '"');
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
$most = 1536 * 1024;
$body = (string) file_get_contents("php://input", false, null, 0, $most + 1);
$req = strlen($body) <= $most ? json_decode($body, true) : null;
if (is_array($req) && ($req["action"] ?? "") === "programs") {
	// what is installed on the computer (v-add-mdm-device-programs), after its check
	$user = (string) ($req["user"] ?? "");
	$id = (string) ($req["id"] ?? "");
	$secret = (string) ($req["secret"] ?? "");
	if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $user) || !preg_match('/^[0-9a-f]{16}$/', $id) || !preg_match('/^[A-Za-z0-9_-]{20,100}$/', $secret) || !is_file("/usr/local/hestia/bin/v-add-mdm-device-programs")) {
		dc_out(["error" => "This computer is not registered (or was removed): register it again."], 422);
	}
	$list = json_encode(["programs" => $req["programs"] ?? [], "extensions" => $req["extensions"] ?? []] + (is_array($req["usb"] ?? null) ? ["usb" => $req["usb"]] : []), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
	[$text, $rc] = dc_feed("v-add-mdm-device-programs " . quoteshellarg($user) . " " . quoteshellarg($id) . " " . quoteshellarg($secret), (string) $list);
	$r = $rc === 0 ? json_decode($text, true) : null;
	if (!is_array($r)) {
		sleep(2);
		dc_out(["error" => dc_error($text)], 422);
	}
	dc_out(["ok" => "programs"] + $r);
}
$feeds = ["updates-setup" => "v-check-mdm-updates", "updates-list" => "v-check-mdm-updates", "updates-done" => "v-check-mdm-updates", "admin-ask" => "v-check-mdm-updates", "admin-check" => "v-check-mdm-updates", "admin-done" => "v-check-mdm-updates", "desktop-setup" => "v-check-mdm-desktop",
	"agent-setup" => "v-check-mdm-agent", "agent-hello" => "v-check-mdm-agent", "agent-file" => "v-check-mdm-agent",
	"agent-check" => "v-check-mdm-agent", "agent-programs" => "v-check-mdm-agent", "agent-tunnel-setup" => "v-check-mdm-agent", "agent-tunnel-conf" => "v-check-mdm-agent", "agent-antivirus" => "v-check-mdm-agent"];
$feed = is_array($req) && is_string($req["action"] ?? null) ? $feeds[$req["action"]] ?? "" : "";
if ($feed !== "" && is_file("/usr/local/hestia/bin/" . $feed)) {
	// the program that updates a PC's programs, or a computer being set up for remote desktop
	// (the address the PC came by: what its agent's files are signed for)
	$req["server"] = $server;
	$req["ip"] = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
	[$text, $rc] = dc_feed($feed, (string) json_encode($req, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
	$r = $rc === 0 ? json_decode($text, true) : null;
	if (!is_array($r)) {
		sleep(2);
		dc_out(["error" => dc_error($text)], 422);
	}
	dc_out($r);
}
if (strlen($body) > 32768 || !is_array($req) || !is_array($req["info"] ?? null)) {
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
$want = $action === "register" ? dc_want((string) ($r["USER"] ?? ""), (string) ($r["ID"] ?? ""), (string) ($r["SECRET"] ?? "")) : dc_want($user, $id, $secret);
dc_out(["ok" => $action === "register" ? "registered" : "checked", "WANT" => $want] + $r);
