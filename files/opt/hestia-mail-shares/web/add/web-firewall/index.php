<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

$back = "/list/crowdsec/?" . http_build_query(["section" => "firewall"]);

// POST only
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	header("Location: " . $back);
	exit();
}

// Check token
verify_csrf($_POST);

$v_domain = trim((string) ($_POST["v_domain"] ?? ""));
$v_action = (string) ($_POST["v_action"] ?? "");
$v_ip = trim((string) ($_POST["v_ip"] ?? ""));
$v_comment = trim((string) ($_POST["v_comment"] ?? ""));

// Domain must be one of the user's web domains (the command checks this again)
exec(HESTIA_CMD . "v-list-web-domains " . $user . " json", $output, $return_var);
$domains = json_decode(implode("", $output), true);
unset($output);
if (!is_array($domains)) {
	$domains = [];
}

if ($v_domain === "" || !array_key_exists($v_domain, $domains)) {
	$_SESSION["error_msg"] = _("Unknown domain.");
} elseif (!in_array($v_action, ["block", "allow"], true)) {
	$_SESSION["error_msg"] = _("Invalid action.");
} elseif ($v_ip === "") {
	$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), _("IP Address"));
} else {
	exec(
		HESTIA_CMD .
			"v-add-web-firewall-rule " .
			$user .
			" " .
			quoteshellarg($v_domain) .
			" " .
			quoteshellarg($v_action) .
			" " .
			quoteshellarg($v_ip) .
			" " .
			quoteshellarg($v_comment),
		$output,
		$return_var,
	);
	check_return_code($return_var, $output);
	unset($output);
	if (empty($_SESSION["error_msg"])) {
		$_SESSION["ok_msg"] = _("Rule has been created successfully.");
	}
}

header("Location: " . $back);
exit();
