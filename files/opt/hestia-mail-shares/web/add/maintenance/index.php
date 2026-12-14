<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Times in the time zone of this person's device (the browser's, kept in the hcp_tz cookie by the
// panel's banner script, or sent with the form), else the server's
$mt_tz = (string) ($_POST["v_tz"] ?? ($_COOKIE["hcp_tz"] ?? ""));
if (!in_array($mt_tz, timezone_identifiers_list(), true)) {
	$mt_tz = trim((string) @file_get_contents("/etc/timezone"));
}
if (in_array($mt_tz, timezone_identifiers_list(), true)) {
	date_default_timezone_set($mt_tz);
}

// The Maintenance page's forms (administrators only)
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST" || $_SESSION["userContext"] !== "admin" || !empty($_SESSION["look"]) || !hcp_can("maintenance")) {
	header("Location: /list/maintenance/");
	exit();
}
verify_csrf($_POST);

function mt_run($cmd, $ok) {
	exec(HESTIA_CMD . $cmd, $output, $return_var);
	check_return_code($return_var, $output);
	if (empty($_SESSION["error_msg"]) && $ok !== "") {
		$_SESSION["ok_msg"] = $ok;
	}
}

$action = (string) ($_POST["action"] ?? "");
$id = (string) ($_POST["id"] ?? "");

if ($action === "add") {
	$kind = (string) ($_POST["v_kind"] ?? "");
	$when = (string) ($_POST["v_when"] ?? "now");
	$start = $when === "later" ? str_replace("T", " ", (string) ($_POST["v_start"] ?? "")) : "now";
	$minutes = (string) (int) ($_POST["v_minutes"] ?? 15);
	$title = trim((string) ($_POST["v_title"] ?? ""));
	$message = trim((string) ($_POST["v_message"] ?? ""));
	$reboot = $kind === "reboot" || !empty($_POST["v_reboot"]) ? "yes" : "no";
	$email = !empty($_POST["v_email"]) ? "yes" : "no";
	$bell = !empty($_POST["v_bell"]) ? "yes" : "no";
	$sites = !empty($_POST["v_sites"]) ? "yes" : "no";
	if (!in_array($kind, ["reboot", "update", "maintenance"], true)) {
		$_SESSION["error_msg"] = _("Choose what kind of work it is.");
	} elseif ($title === "") {
		$_SESSION["error_msg"] = _("Give the notice a title.");
	} elseif ($when === "later" && !preg_match('/^\d{4}-\d{2}-\d{2} \d{1,2}:\d{2}$/', $start)) {
		$_SESSION["error_msg"] = _("Choose when it starts.");
	} elseif ($when === "later" && (($mt_at = strtotime($start)) === false || $mt_at < time() - 300)) {
		$_SESSION["error_msg"] = _("That start time has already passed.");
	} else {
		if ($when === "later") {
			$start = (string) $mt_at; // a Unix time: no doubt about the time zone
		}
		mt_run(
			"v-add-sys-maintenance " . quoteshellarg($kind) . " " . quoteshellarg($start) . " " . quoteshellarg($minutes) . " " .
				quoteshellarg($title) . " " . quoteshellarg($message) . " " . $reboot . " " . $email . " " . $bell . " " . $sites,
			$reboot === "yes" && $start === "now"
				? _("Notice sent. The server restarts in about two minutes.")
				: _("Notice added. Users are being told now."),
		);
	}
	// A refused notice is shown again as it was written, not as an empty form
	if (!empty($_SESSION["error_msg"])) {
		$_SESSION["mt_form"] = ["kind" => $kind, "when" => $when, "start" => (string) ($_POST["v_start"] ?? ""), "minutes" => $minutes,
			"title" => $title, "message" => $message, "reboot" => $reboot, "email" => $email, "bell" => $bell, "sites" => $sites];
	}
} elseif (in_array($action, ["finish", "cancel", "delete"], true) && preg_match('/^\d+$/', $id)) {
	if ($action === "delete") {
		mt_run("v-delete-sys-maintenance " . quoteshellarg($id), _("Notice removed."));
	} else {
		mt_run("v-change-sys-maintenance " . quoteshellarg($id) . " " . $action,
			$action === "finish" ? _("Marked as done. Users get the all-done message.") : _("Cancelled."));
	}
}

header("Location: /list/maintenance/");
exit();
