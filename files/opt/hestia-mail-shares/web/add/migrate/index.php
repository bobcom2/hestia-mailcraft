<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// The Migrate page's forms (administrators only). Long stages run in the background.
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST" || $_SESSION["userContext"] !== "admin" || !empty($_SESSION["look"]) || !hcp_can("migrate")) {
	header("Location: /list/migrate/");
	exit();
}
verify_csrf($_POST);

$action = (string) ($_POST["action"] ?? "");
$v_user = trim((string) ($_POST["v_user"] ?? ""));
$v_host = strtolower(trim((string) ($_POST["v_host"] ?? "")));
$back = "/list/migrate/" . ($v_user !== "" ? "?" . http_build_query(["user" => $v_user]) : "");

function mg_run($cmd, $ok) {
	exec(HESTIA_CMD . $cmd, $output, $return_var);
	check_return_code($return_var, $output);
	if (empty($_SESSION["error_msg"]) && $ok !== "") {
		$_SESSION["ok_msg"] = $ok;
	}
	return $output;
}

$host_ok = (bool) preg_match('/^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/', $v_host) || filter_var($v_host, FILTER_VALIDATE_IP);
$user_ok = (bool) preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/', $v_user);

if (in_array($action, ["add_host", "delete_host", "check", "copy", "sync", "finish", "rollback", "cancel"], true) && !$host_ok) {
	$_SESSION["error_msg"] = _("Invalid server name.");
} elseif ($action === "add_host") {
	$port = (int) ($_POST["v_port"] ?? 22);
	mg_run("v-add-migration-host " . quoteshellarg($v_host) . " " . quoteshellarg((string) ($port > 0 ? $port : 22)),
		_("Server added. Compare its fingerprints below with the server's own, then add this server's key to it."));
	$back = "/list/migrate/";
} elseif ($action === "delete_host") {
	mg_run("v-delete-migration-host " . quoteshellarg($v_host), _("Server removed."));
	$back = "/list/migrate/";
} elseif (!$user_ok) {
	$_SESSION["error_msg"] = _("Invalid user.");
} elseif ($action === "check") {
	// Runs in the foreground (reads both servers, changes nothing); its report is in the migration's state
	exec(HESTIA_CMD . "v-migrate-user " . quoteshellarg($v_user) . " " . quoteshellarg($v_host) . " check", $output, $return_var);
	if ($return_var !== 0 && $return_var !== 2) {
		check_return_code($return_var, $output);
	}
} elseif (in_array($action, ["copy", "sync", "finish", "rollback", "cancel"], true)) {
	$flags = $action === "finish" && !empty($_POST["v_keep_dns"]) ? " --keep-dns" : "";
	mg_run("v-migrate-user " . quoteshellarg($v_user) . " " . quoteshellarg($v_host) . " " . $action . $flags . " --background",
		_("Started. This page shows how it goes."));
}

header("Location: " . $back);
exit();
