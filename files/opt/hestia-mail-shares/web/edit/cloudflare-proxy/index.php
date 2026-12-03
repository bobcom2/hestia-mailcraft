<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// The cloud switch of the DNS records page: proxy a record through Cloudflare, or not. The command
// checks that the domain is the user's own, and copies the zone to Cloudflare at once.
verify_csrf($_GET);

$v_domain = is_string($_GET["domain"] ?? null) ? strtolower(trim($_GET["domain"])) : "";
$v_record = is_string($_GET["record_id"] ?? null) ? $_GET["record_id"] : "";
$v_mode = is_string($_GET["mode"] ?? null) ? $_GET["mode"] : "";

if (!preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/', $v_domain) || !preg_match('/^\d{1,9}$/', $v_record) || !in_array($v_mode, ["yes", "no", "auto"], true)) {
	$_SESSION["error_msg"] = _("Invalid request.");
	header("Location: /list/dns/");
	exit();
}

exec(HESTIA_CMD . "v-change-cloudflare-proxy " . $user . " " . quoteshellarg($v_domain) . " " . quoteshellarg($v_record) . " " . $v_mode, $output, $return_var);
check_return_code($return_var, $output);
if (empty($_SESSION["error_msg"])) {
	$_SESSION["ok_msg"] = trim(implode("", $output)) === "proxied" ? _("The record is proxied through Cloudflare now.") : _("The record is DNS only now (not through Cloudflare's proxy).");
}
unset($output);

header("Location: /list/dns/?" . http_build_query(["domain" => $v_domain]));
exit();
