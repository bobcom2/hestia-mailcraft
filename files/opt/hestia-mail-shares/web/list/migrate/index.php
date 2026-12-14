<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
$TAB = "USER";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Moving users to another HestiaCP server (v-migrate-user): administrators only
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
if ($_SESSION["userContext"] !== "admin" || !empty($_SESSION["look"]) || !hcp_can("migrate")) {
	header("Location: /list/user/");
	exit();
}

function mg_json($cmd) {
	exec(HESTIA_CMD . $cmd, $out, $rv);
	return $rv === 0 ? json_decode(implode("", $out), true) : null;
}

$mg_hosts = mg_json("v-list-migration-hosts json") ?? ["KEY" => "", "HOSTS" => []];
$mg_jobs = mg_json("v-list-migrations json") ?? [];
$mg_users = array_keys(mg_json("v-list-users json") ?? []);
sort($mg_users);

$mg_user = isset($_GET["user"]) && is_string($_GET["user"]) && in_array($_GET["user"], $mg_users, true) ? $_GET["user"] : "";
$mg_log = "";
if ($mg_user !== "" && isset($mg_jobs[$mg_user])) {
	exec(HESTIA_CMD . "v-list-migration-log " . quoteshellarg($mg_user) . " 300", $mg_lines, $mg_rv);
	$mg_log = implode("\n", $mg_lines);
}
$mg_running = false;
foreach ($mg_jobs as $mg_j) {
	if (in_array($mg_j["STAGE"] ?? "", ["copying", "syncing", "finishing", "rolling-back", "cancelling"], true)) {
		$mg_running = true;
	}
}

// The page's own request to follow progress: it must not use up what the next full page is to show
$mg_follow = isset($_SERVER["HTTP_X_FOLLOW"]);

render_page($user, $TAB, "list_migrate");

// Flush session messages, unless the page only follows its own progress: that request shows none
if (!$mg_follow) {
	unset($_SESSION["error_msg"]);
	unset($_SESSION["ok_msg"]);
}
