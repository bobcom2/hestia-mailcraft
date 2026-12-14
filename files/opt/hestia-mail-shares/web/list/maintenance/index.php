<?php
ob_start();
$TAB = "SERVER";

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

// Maintenance notices (HestiaCP kit, v-add-sys-maintenance): administrators only
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
if ($_SESSION["userContext"] !== "admin" || !empty($_SESSION["look"]) || !hcp_can("maintenance")) {
	header("Location: /list/user/");
	exit();
}

exec(HESTIA_CMD . "v-list-sys-maintenance json", $mt_out, $mt_rv);
$mt_notices = $mt_rv === 0 ? json_decode(implode("", $mt_out), true) ?? [] : [];
$mt_active = array_values(array_filter($mt_notices, fn($n) => in_array($n["STATUS"], ["scheduled", "in-progress"], true)));
$mt_past = array_values(array_filter($mt_notices, fn($n) => !in_array($n["STATUS"], ["scheduled", "in-progress"], true)));
usort($mt_active, fn($a, $b) => $a["START"] <=> $b["START"]);

// The page's own request to follow progress: it must not use up what the next full page is to show
$mt_follow = isset($_SERVER["HTTP_X_FOLLOW"]);
// What a refused notice held (kept by /add/maintenance/), shown once in the form
$mt_form = isset($_SESSION["mt_form"]) && is_array($_SESSION["mt_form"]) ? $_SESSION["mt_form"] : [];
if (!$mt_follow) {
	unset($_SESSION["mt_form"]);
}

render_page($user, $TAB, "list_maintenance");

// Flush session messages, unless the page only follows its own progress: that request shows none
if (!$mt_follow) {
	unset($_SESSION["error_msg"]);
	unset($_SESSION["ok_msg"]);
}
