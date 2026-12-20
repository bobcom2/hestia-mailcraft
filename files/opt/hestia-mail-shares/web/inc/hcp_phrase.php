<?php
// HestiaCP kit: the security phrase on the panel's password page (v-manage-login-phrase, panel
// step 39). The phrase shows only in a browser that signed in to the account before: a full
// sign-in gives the browser the cookie hcp_ph, and the server keeps only its hash. A browser it
// doesn't know gets the same answer for any name. Fails open: without the command the page is as
// before.

// v-manage-login-phrase with the browser's cookie on standard input (never on the command line);
// its JSON answer, or null
function hcp_ph_call($who, $what, $token) {
	$line = "/usr/bin/timeout 5 " . HESTIA_CMD . "v-manage-login-phrase " . escapeshellarg($who) . " " . $what . " token=- json";
	$pipes = [];
	$p = @proc_open($line, [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["file", "/dev/null", "a"]], $pipes);
	if (!is_resource($p)) {
		return null;
	}
	fwrite($pipes[0], preg_replace('/[^A-Za-z0-9_-]/', "", (string) $token) . "\n");
	fclose($pipes[0]);
	$out = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	$code = proc_close($p);
	$data = $code === 0 ? json_decode((string) $out, true) : null;
	return is_array($data) ? $data : null;
}

// What the password page shows for USER: ["STATE" => shown|no_phrase|new_browser, "PHRASE" => ...]
function hcp_ph_show($user) {
	$token = (string) ($_COOKIE["hcp_ph"] ?? "");
	if ($user === "" || $token === "") {
		return ["STATE" => "new_browser", "PHRASE" => ""];
	}
	try {
		$r = hcp_ph_call("panel:" . $user, "show", $token);
	} catch (Throwable $e) {
		$r = null;
	}
	return is_array($r) && isset($r["STATE"]) ? $r : ["STATE" => "new_browser", "PHRASE" => ""];
}

// After a full sign-in: this browser shows USER's phrase from now on
function hcp_ph_remember($user) {
	if (PHP_SAPI === "cli" || $user === "") {
		return;
	}
	try {
		$r = hcp_ph_call("panel:" . $user, "remember", (string) ($_COOKIE["hcp_ph"] ?? ""));
	} catch (Throwable $e) {
		// (a sign-in never fails over the phrase)
		$r = null;
	}
	if (!is_array($r) || empty($r["TOKEN"])) {
		return;
	}
	setcookie("hcp_ph", (string) $r["TOKEN"], [
		"expires" => time() + 400 * 86400,
		"path" => "/",
		"secure" => true,
		"httponly" => true,
		"samesite" => "Lax",
	]);
}
