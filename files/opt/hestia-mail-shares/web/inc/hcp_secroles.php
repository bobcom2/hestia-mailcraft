<?php
// HestiaCP kit: what the signed-in account may see and do in the security dashboard
// (v-change-sys-security-dashboard-users, v-change-user-security-role). Administrators: all.

const SD_CAPS = ["sites", "visitors", "devices", "patterns_own", "bans_own", "cloudflare_own", "sites_all", "history", "bans_view", "cloudflare", "ban", "allow", "visitors_all", "mdm", "mdm_all", "mdm_manage"];

// [is an administrator, the permissions]; no permissions: no dashboard
function sd_access() {
	if (($_SESSION["userContext"] ?? "") === "admin" && empty($_SESSION["look"])) {
		return [true, SD_CAPS];
	}
	$user = (string) ($_SESSION["user"] ?? "");
	if (!empty($_SESSION["look"]) || $user === "") {
		return [false, []];
	}
	$text = (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.users");
	if (!preg_match("/^USERS='yes'$/m", $text)) {
		return [false, []];
	}
	if (preg_match("/^CAPS_" . preg_quote($user, "/") . "='([^'\n]*)'$/m", $text, $m)) {
		$caps = $m[1];
	} elseif (preg_match("/^DEFAULT_CAPS='([^'\n]*)'$/m", $text, $m)) {
		$caps = $m[1];
	} else {
		$caps = "sites,visitors,devices"; // from before roles: a site manager
	}
	return [false, array_values(array_intersect(SD_CAPS, explode(",", $caps)))];
}
