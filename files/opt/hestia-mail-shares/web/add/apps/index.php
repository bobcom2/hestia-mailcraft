<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// The Apps page's forms. Every command checks that the domain is the user's own web domain.
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	header("Location: /list/apps/");
	exit();
}
verify_csrf($_POST);

include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$ap_admin = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]) && hcp_can("apps");
$ap_user = quoteshellarg((string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : $_SESSION["user"]));
$action = (string) ($_POST["action"] ?? "");
$v_domain = strtolower(trim((string) ($_POST["v_domain"] ?? "")));
$back = "/list/apps/" . ($v_domain !== "" ? "?" . http_build_query(["domain" => $v_domain]) : "");

function ap_run($cmd, $ok) {
	exec(HESTIA_CMD . $cmd, $output, $return_var);
	check_return_code($return_var, $output);
	if (empty($_SESSION["error_msg"]) && $ok !== "") {
		$_SESSION["ok_msg"] = $ok;
	}
	return $output;
}

// When a command refuses a form, the page shows what was typed again instead of the stored values
function ap_keep($domain, $what) {
	if (!empty($_SESSION["error_msg"])) {
		$_SESSION["ap_form"] = ["domain" => $domain] + $what;
	}
}

$domain_ok = (bool) preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/', $v_domain);
$q = $domain_ok ? quoteshellarg($v_domain) : "";

if (in_array($action, ["create", "settings", "env", "state", "deploy", "delete"], true) && !$domain_ok) {
	$_SESSION["error_msg"] = _("Invalid domain.");
} elseif ($action === "create") {
	$runtime = (string) ($_POST["v_runtime"] ?? "");
	ap_run("v-add-web-app " . $ap_user . " " . $q . " " . quoteshellarg($runtime) . " " .
		quoteshellarg((string) ($_POST["v_version"] ?? "system")) . " " . quoteshellarg(trim((string) ($_POST["v_root"] ?? ""))) . " " .
		quoteshellarg(trim((string) ($_POST["v_start"] ?? ""))),
		sprintf(_("The app of %s has been made. Put its files in its folder (or set its Git repository), then Deploy."), $v_domain));
	ap_keep($v_domain, ["set" => ["RUNTIME" => $runtime, "VERSION" => (string) ($_POST["v_version"] ?? ""),
		"ROOT" => trim((string) ($_POST["v_root"] ?? "")), "START" => trim((string) ($_POST["v_start"] ?? ""))]]);
} elseif ($action === "settings") {
	$kv = [];
	$set = [];
	foreach (["VERSION", "ROOT", "START", "INSTALL", "BUILD", "MEMORY", "GIT_URL", "GIT_BRANCH", "ROUTE", "PATHS", "MAINT_NOTICE", "MAINT_BEFORE", "MAINT_AFTER",
		"SCALE", "WORKERS", "WORKERS_MIN", "WORKERS_MAX", "POOL", "POOL_DB", "POOL_SIZE", "POOL_MAX"] as $k) {
		if (isset($_POST["v_" . strtolower($k)])) {
			$val = trim((string) $_POST["v_" . strtolower($k)]);
			if ($k === "INSTALL" && $val === "custom") {
				$val = trim((string) ($_POST["v_install_cmd"] ?? ""));
			}
			$kv[] = quoteshellarg($k . "=" . $val);
			$set[$k] = $val;
		}
	}
	ap_run("v-change-web-app " . $ap_user . " " . $q . " " . implode(" ", $kv), _("The app's settings have been saved."));
	ap_keep($v_domain, ["set" => $set]);
} elseif ($action === "env") {
	$tmp = tempnam("/tmp", "happ");
	chmod($tmp, 0600);
	file_put_contents($tmp, (string) ($_POST["v_env"] ?? ""));
	ap_run("v-change-web-app-env " . $ap_user . " " . $q . " " . quoteshellarg($tmp), _("The app's variables have been saved."));
	ap_keep($v_domain, ["env" => (string) ($_POST["v_env"] ?? "")]);
	if (file_exists($tmp)) {
		@unlink($tmp);
	}
} elseif ($action === "state") {
	$state = (string) ($_POST["v_state"] ?? "");
	if (!in_array($state, ["start", "stop", "restart"], true)) {
		$_SESSION["error_msg"] = _("Invalid request.");
	} else {
		$out = ap_run("v-change-web-app-state " . $ap_user . " " . $q . " " . $state, "");
		if (empty($_SESSION["error_msg"])) {
			$now = trim(implode("", $out));
			if ($state !== "stop" && $now !== "active") {
				$_SESSION["error_msg"] = sprintf(_("The app didn't stay up (%s): its log, below, says why."), $now);
			} else {
				$_SESSION["ok_msg"] = $state === "stop" ? _("The app has been stopped.") : _("The app is running.");
			}
		}
	}
} elseif ($action === "deploy") {
	ap_run("v-deploy-web-app " . $ap_user . " " . $q, _("Deploying: pull, install, build and restart. This page follows it."));
} elseif ($action === "delete") {
	ap_run("v-delete-web-app " . $ap_user . " " . $q, sprintf(_("The app of %s has been removed; its files are kept."), $v_domain));
	$back = "/list/apps/";
} elseif ($action === "node_add" || $action === "node_delete") {
	$major = (string) ($_POST["v_major"] ?? "");
	if (!$ap_admin) {
		$_SESSION["error_msg"] = _("Only administrators can do this.");
	} elseif (!preg_match('/^\d{2}$/', $major)) {
		$_SESSION["error_msg"] = _("Invalid version.");
	} elseif ($action === "node_add") {
		$out = ap_run("v-add-sys-nodejs " . $major, "");
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("Node.js %s has been installed (%s)."), $major, trim(implode("", $out)));
		}
	} else {
		ap_run("v-delete-sys-nodejs " . $major, sprintf(_("Node.js %s has been removed."), $major));
	}
	$back = "/list/apps/";
} elseif ($action === "go_add" || $action === "go_delete") {
	$ver = (string) ($_POST["v_major"] ?? "");
	if (!$ap_admin) {
		$_SESSION["error_msg"] = _("Only administrators can do this.");
	} elseif (!preg_match('/^1\.\d{1,3}$/', $ver)) {
		$_SESSION["error_msg"] = _("Invalid version.");
	} elseif ($action === "go_add") {
		$out = ap_run("v-add-sys-go " . $ver, "");
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("Go %s has been installed (%s)."), $ver, trim(implode("", $out)));
		}
	} else {
		ap_run("v-delete-sys-go " . $ver, sprintf(_("Go %s has been removed."), $ver));
	}
	$back = "/list/apps/";
} elseif ($action === "rust_add" || $action === "rust_delete") {
	$ver = (string) ($_POST["v_major"] ?? "");
	if (!$ap_admin) {
		$_SESSION["error_msg"] = _("Only administrators can do this.");
	} elseif (!preg_match($action === "rust_add" ? '/^(stable|1\.\d{1,3})$/D' : '/^1\.\d{1,3}$/D', $ver)) {
		$_SESSION["error_msg"] = _("Invalid version.");
	} elseif ($action === "rust_add") {
		$out = ap_run("v-add-sys-rust " . $ver, "");
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("Rust %s has been installed."), trim(implode("", $out)));
		}
	} else {
		ap_run("v-delete-sys-rust " . $ver, sprintf(_("Rust %s has been removed."), $ver));
	}
	$back = "/list/apps/";
} else {
	$_SESSION["error_msg"] = _("Unknown action.");
}

header("Location: " . $back);
exit();
