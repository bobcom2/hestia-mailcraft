<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
$TAB = "WEB";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Web apps (Node.js, Python, other) of the user's web domains: v-*-web-app commands
$ap_admin = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]);
$ap_user = (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : $_SESSION["user"]);

function ap_json($cmd) {
	exec(HESTIA_CMD . $cmd, $out, $rv);
	return $rv === 0 ? json_decode(implode("", $out), true) : null;
}

$ap_runtimes = ap_json("v-list-sys-runtimes json") ?? ["node" => [], "python" => [], "go" => []];
$ap_webs = ap_json("v-list-web-domains " . quoteshellarg($ap_user) . " json") ?? [];
ksort($ap_webs);
$ap_list = [];
foreach ((array) (ap_json("v-list-web-apps " . quoteshellarg($ap_user) . " json") ?? []) as $ap_row) {
	if (is_array($ap_row) && isset($ap_row["DOMAIN"])) {
		$ap_list[$ap_row["DOMAIN"]] = $ap_row;
	}
}

$ap_domain = isset($_GET["domain"]) && is_string($_GET["domain"]) ? strtolower(trim($_GET["domain"])) : "";
if ($ap_domain !== "" && !isset($ap_webs[$ap_domain])) {
	$_SESSION["error_msg"] = _("Unknown web domain.");
	header("Location: /list/apps/");
	exit();
}
$ap_app = null;
$ap_log = "";
if ($ap_domain !== "" && isset($ap_list[$ap_domain])) {
	$ap_one = ap_json("v-list-web-app " . quoteshellarg($ap_user) . " " . quoteshellarg($ap_domain) . " json");
	$ap_app = is_array($ap_one) ? ($ap_one[$ap_domain] ?? null) : null;
	exec(HESTIA_CMD . "v-list-web-app-log " . quoteshellarg($ap_user) . " " . quoteshellarg($ap_domain) . " 200", $ap_lines, $ap_rv);
	$ap_log = implode("\n", $ap_lines);
}

render_page($user, $TAB, "list_apps");

// Flush session messages
unset($_SESSION["error_msg"]);
unset($_SESSION["ok_msg"]);
