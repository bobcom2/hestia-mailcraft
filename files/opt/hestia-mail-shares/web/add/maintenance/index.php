<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// The Maintenance page's forms (administrators only)
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST" || $_SESSION["userContext"] !== "admin" || !empty($_SESSION["look"])) {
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
	if (!in_array($kind, ["reboot", "update", "maintenance"], true)) {
		$_SESSION["error_msg"] = _("Choose what kind of work it is.");
	} elseif ($title === "") {
		$_SESSION["error_msg"] = _("Give the notice a title.");
	} elseif ($when === "later" && !preg_match('/^\d{4}-\d{2}-\d{2} \d{1,2}:\d{2}$/', $start)) {
		$_SESSION["error_msg"] = _("Choose when it starts.");
	} else {
		mt_run(
			"v-add-sys-maintenance " . quoteshellarg($kind) . " " . quoteshellarg($start) . " " . quoteshellarg($minutes) . " " .
				quoteshellarg($title) . " " . quoteshellarg($message) . " " . $reboot . " " . $email . " " . $bell,
			$reboot === "yes" && $start === "now"
				? _("Notice sent. The server restarts in about two minutes.")
				: _("Notice added. Users are being told now."),
		);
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
