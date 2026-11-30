<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Check token
verify_csrf($_GET);

$id = $_GET["id"] ?? "";
if (!is_string($id) || !preg_match('/^[0-9]+$/', $id)) {
	$_SESSION["error_msg"] = _("Invalid rule.");
} else {
	exec(HESTIA_CMD . "v-delete-web-firewall-rule " . $user . " " . quoteshellarg($id), $output, $return_var);
	check_return_code($return_var, $output);
	unset($output);
	if (empty($_SESSION["error_msg"])) {
		$_SESSION["ok_msg"] = _("Rule has been deleted.");
	}
}

header("Location: /list/crowdsec/?" . http_build_query(["section" => "firewall"]));
exit();
