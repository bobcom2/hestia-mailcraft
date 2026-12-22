<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
$TAB = "WEB";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Web apps (Node.js, Python, other) of the user's web domains: v-*-web-app commands
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$ap_admin = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]) && hcp_can("apps");
$ap_user = (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : $_SESSION["user"]);

function ap_json($cmd) {
	exec(HESTIA_CMD . $cmd, $out, $rv);
	return $rv === 0 ? json_decode(implode("", $out), true) : null;
}

$ap_runtimes = ap_json("v-list-sys-runtimes json") ?? ["node" => [], "python" => [], "go" => [], "rust" => []];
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
// The page's own request to follow progress: it must not use up what the next full page is to show
$ap_follow = isset($_SERVER["HTTP_X_FOLLOW"]);
// What a refused form held (kept by /add/apps/), shown once in place of the stored values
$ap_kept = [];
if (!$ap_follow && isset($_SESSION["ap_form"])) {
	if (is_array($_SESSION["ap_form"]) && ($_SESSION["ap_form"]["domain"] ?? "") === $ap_domain) {
		$ap_kept = $_SESSION["ap_form"];
	}
	unset($_SESSION["ap_form"]);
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

// Flush session messages, unless the page only follows its own progress: that request shows none
if (!$ap_follow) {
	unset($_SESSION["error_msg"]);
	unset($_SESSION["ok_msg"]);
}
