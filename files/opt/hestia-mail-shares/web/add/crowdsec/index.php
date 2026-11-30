<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Administrators only
if ($_SESSION["userContext"] !== "admin") {
	header("Location: /list/crowdsec/");
	exit();
}

// POST only
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	header("Location: /list/crowdsec/");
	exit();
}

// Check token
verify_csrf($_POST);

$action = $_POST["action"] ?? "";
$section = "bans";

if ($action === "ban") {
	$durations = ["1h", "4h", "24h", "7d", "30d"];
	$v_ip = trim((string) ($_POST["v_ip"] ?? ""));
	$v_duration = (string) ($_POST["v_duration"] ?? "");
	$v_reason = trim((string) ($_POST["v_reason"] ?? ""));
	if ($v_ip === "") {
		$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), _("IP Address"));
	} elseif (!in_array($v_duration, $durations, true)) {
		$_SESSION["error_msg"] = _("Invalid duration.");
	} else {
		exec(
			HESTIA_CMD .
				"v-add-crowdsec-decision " .
				quoteshellarg($v_ip) .
				" " .
				quoteshellarg($v_duration) .
				" " .
				quoteshellarg($v_reason),
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("%s has been banned."), $v_ip);
		}
	}
} elseif ($action === "allowlist") {
	$section = "allowlist";
	$v_value = trim((string) ($_POST["v_value"] ?? ""));
	$v_description = trim((string) ($_POST["v_description"] ?? ""));
	if ($v_value === "") {
		$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), _("IP Address"));
	} else {
		exec(
			HESTIA_CMD .
				"v-add-crowdsec-allowlist " .
				quoteshellarg($v_value) .
				" " .
				quoteshellarg($v_description),
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("%s has been added to the allowlist."), $v_value);
		}
	}
} else {
	$_SESSION["error_msg"] = _("Unknown action.");
}

header("Location: /list/crowdsec/?" . http_build_query(["section" => $section]));
exit();
