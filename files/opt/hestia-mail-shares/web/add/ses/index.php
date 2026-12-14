<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// The Amazon SES page's forms. Administrators (not acting as a user) for the server's account and
// anyone's domains; everyone else for their own account and their own mail domains only.
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST" || !file_exists("/usr/local/hestia/bin/v-list-ses-domains")) {
	header("Location: /list/ses/");
	exit();
}
verify_csrf($_POST);

include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$ses_admin = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]) && hcp_can("mail_relay");
$ses_can_server = $_SESSION["userContext"] === "admin" && hcp_can("mail_relay");
$ses_user = (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : $_SESSION["user"]);

function ses_run($cmd, $ok) {
	exec(HESTIA_CMD . $cmd, $output, $return_var);
	check_return_code($return_var, $output);
	if (empty($_SESSION["error_msg"]) && $ok !== "") {
		$_SESSION["ok_msg"] = $ok;
	}
	return $output;
}

$action = (string) ($_POST["action"] ?? "");
$v_domain = strtolower(trim((string) ($_POST["v_domain"] ?? "")));
$v_user = (string) ($_POST["v_user"] ?? "");
// Whose domain: an administrator names the user, anyone else acts on their own
$who = $ses_admin && preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/', $v_user) ? $v_user : $ses_user;

if ($action === "settings") {
	$v_region = (string) ($_POST["v_region"] ?? "");
	$v_auto = ($_POST["v_auto"] ?? "") === "yes" ? "yes" : "no";
	$v_key_id = trim((string) ($_POST["v_key_id"] ?? ""));
	$v_secret = trim((string) ($_POST["v_secret"] ?? ""));
	$v_auto_users = array_values(array_filter(array_map("strval", (array) ($_POST["v_auto_users"] ?? [])), fn($u) => preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/', $u)));
	$v_auto_users = empty($v_auto_users) ? "-" : implode(",", array_slice($v_auto_users, 0, 200));
	$v_source = "keep";
	if (($_POST["v_remove"] ?? "") === "yes") {
		$v_source = "none";
	} elseif ($v_key_id !== "" || $v_secret !== "") {
		if ($v_key_id === "" || $v_secret === "") {
			$_SESSION["error_msg"] = _("Enter both the access key ID and the secret access key.");
		} else {
			// Through a file: the secret is never in the list of processes
			$v_source = tempnam("/tmp", "hses");
			chmod($v_source, 0600);
			file_put_contents($v_source, $v_key_id . "\n" . $v_secret . "\n");
		}
	}
	if (empty($_SESSION["error_msg"])) {
		$cmd = $ses_admin
			? "v-change-sys-ses " . quoteshellarg($v_source) . ($v_source === "none" ? "" : " " . quoteshellarg($v_region) . " " . $v_auto . " " . quoteshellarg($v_auto_users))
			: "v-change-user-ses " . quoteshellarg($ses_user) . " " . quoteshellarg($v_source) . ($v_source === "none" ? "" : " " . quoteshellarg($v_region) . " " . $v_auto);
		ses_run($cmd, $v_source === "none" ? _("The AWS key has been removed. Domains already sending through Amazon SES keep doing so.") : _("The Amazon SES settings have been saved."));
	}
	if ($v_source !== "none" && $v_source !== "keep" && file_exists($v_source)) {
		@unlink($v_source);
	}
} elseif (in_array($action, ["link", "unlink", "check"], true)) {
	if (!preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/', $v_domain)) {
		$_SESSION["error_msg"] = _("Invalid domain.");
	} else {
		// The domain must be the user's, and a domain on the server's account is the administrator's to change
		exec(HESTIA_CMD . "v-list-ses-domains " . quoteshellarg($who) . " json", $out, $rv);
		$doms = $rv === 0 ? json_decode(implode("", $out), true) ?? [] : [];
		$dom = $doms[$v_domain] ?? null;
		$v_account = ($_POST["v_account"] ?? "") === "server" ? "server" : "own";
		if (!is_array($dom)) {
			$_SESSION["error_msg"] = sprintf(_("%s is not one of the mail domains here."), $v_domain);
		} elseif ($action === "link" && $v_account === "server" && !$ses_can_server) {
			$_SESSION["error_msg"] = _("Only an administrator can use the server's Amazon SES account.");
		} elseif ($action === "unlink" && ($dom["ACCOUNT"] ?? "") === "server" && !$ses_can_server) {
			$_SESSION["error_msg"] = _("Your administrator set this domain to send through the server's Amazon SES account; ask them to change it.");
		} elseif ($action === "link") {
			$o = ses_run("v-add-ses-domain " . quoteshellarg($who) . " " . quoteshellarg($v_domain) . " " . $v_account, "");
			if (empty($_SESSION["error_msg"])) {
				$stage = trim((string) ($o[0] ?? ""));
				$_SESSION["ok_msg"] = $stage === "on"
					? sprintf(_("%s now sends through Amazon SES."), $v_domain)
					: sprintf(_("%s is set up at Amazon SES. It keeps sending directly until SES has verified it; this page shows how far it got."), $v_domain);
			}
		} elseif ($action === "unlink") {
			ses_run("v-delete-ses-domain " . quoteshellarg($who) . " " . quoteshellarg($v_domain), sprintf(_("%s sends directly again."), $v_domain));
		} else {
			ses_run("v-update-ses-domains " . quoteshellarg($v_domain) . " --force", sprintf(_("%s has been checked."), $v_domain));
		}
	}
} elseif ($action === "system_relay" && $ses_admin) {
	$on = ($_POST["v_state"] ?? "") === "on";
	ses_run("v-change-sys-ses-relay " . ($on ? "on" : "off"), $on ? _("Website and system mail now go through Amazon SES.") : _("Website and system mail are sent directly again."));
} else {
	$_SESSION["error_msg"] = _("Unknown action.");
}

header("Location: /list/ses/");
exit();
