<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// One-click links use GET, the "Unblock my IP" button uses POST
$request = ($_SERVER["REQUEST_METHOD"] ?? "") === "POST" ? $_POST : $_GET;

// Check token
verify_csrf($request);

include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$is_admin = $_SESSION["userContext"] === "admin" && hcp_can("server_security");
$section = "";

if (!empty($request["self"])) {
	// Any user: lift the decisions for exactly the visitor's own IP (never taken from the request)
	$my_ip = get_real_user_ip();
	$allowed_sections = ["bans", "alerts", "allowlist", "status", "firewall"];
	if (isset($request["section"]) && in_array($request["section"], $allowed_sections, true)) {
		$section = $request["section"];
	}
	if (empty($my_ip) || !filter_var($my_ip, FILTER_VALIDATE_IP)) {
		$_SESSION["error_msg"] = _("Could not determine your IP address.");
	} else {
		exec(HESTIA_CMD . "v-delete-crowdsec-decision " . quoteshellarg($my_ip) . " self", $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("Your IP address %s has been unblocked."), $my_ip);
		}
	}
} elseif (isset($request["ip"]) && is_string($request["ip"]) && $request["ip"] !== "") {
	// Administrators: unban an IP or range
	$section = "bans";
	if (!$is_admin) {
		$_SESSION["error_msg"] = _("Only administrators can do this.");
	} else {
		exec(HESTIA_CMD . "v-delete-crowdsec-decision " . quoteshellarg($request["ip"]), $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("%s has been unbanned."), $request["ip"]);
		}
	}
} elseif (isset($request["allow"]) && is_string($request["allow"]) && $request["allow"] !== "") {
	// Administrators: remove an allowlist entry
	$section = "allowlist";
	if (!$is_admin) {
		$_SESSION["error_msg"] = _("Only administrators can do this.");
	} else {
		exec(HESTIA_CMD . "v-delete-crowdsec-allowlist " . quoteshellarg($request["allow"]), $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("%s has been removed from the allowlist."), $request["allow"]);
		}
	}
}

if ($section === "") {
	header("Location: /list/crowdsec/");
} else {
	header("Location: /list/crowdsec/?" . http_build_query(["section" => $section]));
}
exit();
