<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Admin mailbox SSO: an administrator opens a mailbox in MailCraft for troubleshooting
// (v-add-mail-account-sso), read-only, or with full access for a reason given. The command
// emails the owner and logs it; this page sends the admin on to the one-time link.
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
// who may: the role's "open any mailbox" (and "full access" for full); the main administrator always
if (!hcp_can("mail_open")) {
	header("Location: /list/user/");
	exit();
}
verify_csrf($_POST);

$v_owner = is_string($_POST["user"] ?? null) ? trim($_POST["user"]) : "";
$v_domain = is_string($_POST["domain"] ?? null) ? strtolower(trim($_POST["domain"])) : "";
$v_account = is_string($_POST["account"] ?? null) ? strtolower(trim($_POST["account"])) : "";
$v_mode = ($_POST["mode"] ?? "") === "full" ? "full" : "read";
$v_reason = is_string($_POST["reason"] ?? null) ? trim(preg_replace('/[\x00-\x1f\x7f]+/', " ", $_POST["reason"])) : "";
$back = "/edit/mail/?" . http_build_query(["user" => $v_owner, "domain" => $v_domain, "account" => $v_account, "token" => $_SESSION["token"]]);

if (
	!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/', $v_owner) ||
	!preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/', $v_domain) ||
	!preg_match('/^[a-z0-9._+-]{1,64}$/', $v_account)
) {
	$_SESSION["error_msg"] = _("Invalid request.");
	header("Location: /list/mail/");
	exit();
}
if ($v_mode === "full" && !hcp_can("mail_open_full")) {
	$_SESSION["error_msg"] = _("Your role lets you open mailboxes read-only only.");
	header("Location: " . $back);
	exit();
}
if ($v_mode === "full" && $v_reason === "") {
	$_SESSION["error_msg"] = _("Give a reason to open the mailbox with full access.");
	header("Location: " . $back);
	exit();
}

exec(
	HESTIA_CMD . "v-add-mail-account-sso " . quoteshellarg($v_owner) . " " . quoteshellarg($v_domain) . " " .
		quoteshellarg($v_account) . " " . quoteshellarg($_SESSION["user"]) . " " . $v_mode .
		($v_reason !== "" ? " " . quoteshellarg(mb_substr($v_reason, 0, 300)) : ""),
	$output,
	$return_var,
);
$link = trim($output[0] ?? "");
if ($return_var == 0 && preg_match('#^https://[a-z0-9.-]+/\?sso=[A-Za-z0-9_-]{20,200}$#', $link)) {
	header("Cache-Control: no-store");
	header("Referrer-Policy: no-referrer");
	header("Location: " . $link);
	exit();
}
check_return_code($return_var, $output);
if (empty($_SESSION["error_msg"])) {
	$_SESSION["error_msg"] = _("The mailbox could not be opened.");
}
header("Location: " . $back);
exit();
