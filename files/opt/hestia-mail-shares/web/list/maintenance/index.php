<?php
ob_start();
$TAB = "SERVER";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Maintenance notices (HestiaCP kit, v-add-sys-maintenance): administrators only
if ($_SESSION["userContext"] !== "admin" || !empty($_SESSION["look"])) {
	header("Location: /list/user/");
	exit();
}

exec(HESTIA_CMD . "v-list-sys-maintenance json", $mt_out, $mt_rv);
$mt_notices = $mt_rv === 0 ? json_decode(implode("", $mt_out), true) ?? [] : [];
$mt_active = array_values(array_filter($mt_notices, fn($n) => in_array($n["STATUS"], ["scheduled", "in-progress"], true)));
$mt_past = array_values(array_filter($mt_notices, fn($n) => !in_array($n["STATUS"], ["scheduled", "in-progress"], true)));
usort($mt_active, fn($a, $b) => $a["START"] <=> $b["START"]);

render_page($user, $TAB, "list_maintenance");

// Flush session messages
unset($_SESSION["error_msg"]);
unset($_SESSION["ok_msg"]);
