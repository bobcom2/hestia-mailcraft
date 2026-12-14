<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
$TAB = "MAIL";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Amazon SES (HestiaCP kit, hcp_ses): the server's account for administrators, a user's own for
// everyone (an administrator acting as a user sees that user's)
if (!file_exists("/usr/local/hestia/bin/v-list-ses-domains")) {
	header("Location: /list/mail/");
	exit();
}
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$ses_admin = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]) && hcp_can("mail_relay");
$ses_can_server = $_SESSION["userContext"] === "admin" && hcp_can("mail_relay");
$ses_user = (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : $_SESSION["user"]);

function ses_json($cmd) {
	exec(HESTIA_CMD . $cmd, $out, $rv);
	return $rv === 0 ? json_decode(implode("", $out), true) : null;
}

if ($ses_admin) {
	$ses_settings = ses_json("v-list-sys-ses json") ?? [];
	$ses_domains = ses_json("v-list-ses-domains '' json");
	$ses_users = array_keys(array_filter((array) (ses_json("v-list-users json") ?? []), "is_array"));
	$ses_own_users = array_filter(explode(",", (string) ($ses_settings["USERS_WITH_KEY"] ?? "")));
} else {
	$ses_settings = ses_json("v-list-user-ses " . quoteshellarg($ses_user) . " json") ?? [];
	$ses_domains = ses_json("v-list-ses-domains " . quoteshellarg($ses_user) . " json");
	$ses_users = [];
	$ses_own_users = ($ses_settings["KEY"] ?? "") === "yes" ? [$ses_user] : [];
}
if ($ses_domains === null) {
	$ses_domains = [];
	$_SESSION["error_msg"] = $_SESSION["error_msg"] ?? _("Could not read the mail domains.");
}
// For an administrator acting as a user: may the server's account be offered too?
$ses_server_key = $ses_admin ? ($ses_settings["KEY"] ?? "") === "yes" : ($ses_settings["SERVER_KEY"] ?? "") === "yes";

render_page($user, $TAB, "list_ses");

// Flush session messages
unset($_SESSION["error_msg"]);
unset($_SESSION["ok_msg"]);
