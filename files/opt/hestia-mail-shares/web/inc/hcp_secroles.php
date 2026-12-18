<?php
// HestiaCP kit: what the signed-in account may see and do in the kit's parts of the panel and in
// the security dashboard (v-change-sys-security-dashboard-users, v-change-user-security-role).
// The main administrator: everything. Another administrator: their role (Administrator,
// everything, until given another). A user: their role while users are let in, never the
// permissions that need an administrator account (SD_ADMIN_ONLY).

const SD_CAPS = ["sites", "visitors", "devices", "patterns_own", "bans_own", "cloudflare_own", "sites_all", "history", "bans_view", "cloudflare", "ban", "allow", "visitors_all", "mdm", "mdm_all", "mdm_manage", "connected", "mailrules",
	"traps", "response", "restore", "mail_open", "mail_open_full", "mfa_reset", "mfa_lift", "hold_release", "mailbox_act", "maintenance", "mail_relay", "server_security", "apps", "migrate", "access"];
const SD_ADMIN_ONLY = ["maintenance", "mail_relay", "server_security", "apps", "migrate"];

function sd_roles_file() {
	static $text = null;
	if ($text === null) {
		$text = (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.users");
	}
	return $text;
}

// [has every permission, the permissions]; no permissions: no dashboard. LOOK: an administrator
// looking at a user's panel has nothing (the dashboard's rule); hcp_can() asks without it.
function sd_access($look = true) {
	$user = (string) ($_SESSION["user"] ?? "");
	if (($look && !empty($_SESSION["look"])) || $user === "") {
		return [false, []];
	}
	$text = sd_roles_file();
	$own = preg_match("/^CAPS_" . preg_quote($user, "/") . "='([^'\n]*)'$/m", $text, $m) ? $m[1] : null;
	if (($_SESSION["userContext"] ?? "") === "admin") {
		$root = preg_match("/^ROOT_USER='([^'\n]+)'$/m", $text, $r) ? $r[1] : (string) ($_SESSION["ROOT_USER"] ?? "admin");
		if ($user === $root || $own === null) {
			return [true, SD_CAPS];
		}
		$caps = array_values(array_intersect(SD_CAPS, explode(",", $own)));
		return [count($caps) === count(SD_CAPS), $caps];
	}
	if (!preg_match("/^USERS='yes'$/m", $text)) {
		return [false, []];
	}
	if ($own !== null) {
		$caps = $own;
	} elseif (preg_match("/^DEFAULT_CAPS='([^'\n]*)'$/m", $text, $m)) {
		$caps = $m[1];
	} else {
		$caps = "sites,visitors,devices"; // from before roles: a site manager
	}
	return [false, array_values(array_diff(array_intersect(SD_CAPS, explode(",", $caps)), SD_ADMIN_ONLY))];
}

// whether the signed-in account may do CAP
function hcp_can($cap) {
	static $caps = null;
	if ($caps === null) {
		$caps = sd_access(false)[1];
	}
	return in_array($cap, $caps, true);
}

// a page that needs CAP: refused (403, a short page) without it
function hcp_need($cap) {
	if (!hcp_can($cap)) {
		http_response_code(403);
		header("Content-Type: text/html; charset=utf-8");
		echo "<!doctype html><meta charset=utf-8><title>Not allowed</title><p style=\"font:16px system-ui;margin:3em\">Your role doesn't include this. The main administrator can change it (Security dashboard, Access).</p>";
		exit();
	}
}

// what was done with a permission, in the system log under the account that did it
function hcp_audit($cap, $what) {
	$user = preg_replace("/[^A-Za-z0-9._-]/", "", (string) ($_SESSION["user"] ?? "?"));
	$text = "[" . $cap . "] " . $user . ": " . preg_replace("/[\x00-\x1f']+/", " ", mb_substr((string) $what, 0, 200));
	exec(HESTIA_CMD . "v-log-action system Info Security " . escapeshellarg($text) . " > /dev/null 2>&1");
}
