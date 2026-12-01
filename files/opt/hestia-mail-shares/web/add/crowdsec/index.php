<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Administrators only
if ($_SESSION["userContext"] !== "admin") {
	header("Location: /list/crowdsec/");
	exit();
}

// POST only
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST") {
	header("Location: /list/crowdsec/");
	exit();
}

// Check token
verify_csrf($_POST);

$action = $_POST["action"] ?? "";
$section = "bans";

if ($action === "ban") {
	$durations = ["1h", "4h", "24h", "7d", "30d"];
	$v_ip = trim((string) ($_POST["v_ip"] ?? ""));
	$v_duration = (string) ($_POST["v_duration"] ?? "");
	$v_reason = trim((string) ($_POST["v_reason"] ?? ""));
	if ($v_ip === "") {
		$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), _("IP Address"));
	} elseif (!in_array($v_duration, $durations, true)) {
		$_SESSION["error_msg"] = _("Invalid duration.");
	} else {
		exec(
			HESTIA_CMD .
				"v-add-crowdsec-decision " .
				quoteshellarg($v_ip) .
				" " .
				quoteshellarg($v_duration) .
				" " .
				quoteshellarg($v_reason),
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("%s has been banned."), $v_ip);
		}
	}
} elseif ($action === "allowlist") {
	$section = "allowlist";
	$v_value = trim((string) ($_POST["v_value"] ?? ""));
	$v_description = trim((string) ($_POST["v_description"] ?? ""));
	if ($v_value === "") {
		$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), _("IP Address"));
	} else {
		exec(
			HESTIA_CMD .
				"v-add-crowdsec-allowlist " .
				quoteshellarg($v_value) .
				" " .
				quoteshellarg($v_description),
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("%s has been added to the allowlist."), $v_value);
		}
	}
} elseif ($action === "collection") {
	// Enable (install) or disable (remove) a CrowdSec hub collection
	$section = "status";
	$v_state = ($_POST["v_state"] ?? "") === "yes" ? "yes" : "no";
	// One (v_collection) or several ticked (v_collections[])
	$v_names = (array) ($_POST["v_collections"] ?? []);
	if (isset($_POST["v_collection"])) {
		$v_names[] = $_POST["v_collection"];
	}
	$v_names = array_values(array_unique(array_filter(array_map(fn($n) => trim((string) $n), $v_names),
		fn($n) => preg_match('#^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$#i', $n))));
	if (empty($v_names)) {
		$_SESSION["error_msg"] = _("Pick a collection.");
	} elseif (count($v_names) > 30) {
		$_SESSION["error_msg"] = _("Pick at most 30 collections at a time.");
	} else {
		$done = [];
		$failed = [];
		foreach ($v_names as $v_name) {
			// One reload at the end, not one per collection (each reload logs in to the Central API)
			exec(HESTIA_CMD . "v-change-crowdsec-collection " . quoteshellarg($v_name) . " " . $v_state . " no", $output, $return_var);
			if ($return_var === 0) {
				$done[] = $v_name;
			} else {
				$failed[] = $v_name . ": " . trim(preg_replace("/^Error: /", "", implode(" ", $output)));
			}
			unset($output);
		}
		if (!empty($done)) {
			exec(HESTIA_CMD . "v-restart-service crowdsec", $output, $return_var);
			unset($output);
			$_SESSION["ok_msg"] = sprintf($v_state === "yes" ? _("Enabled: %s.") : _("Disabled: %s."), implode(", ", $done));
		}
		if (!empty($failed)) {
			$_SESSION["error_msg"] = implode("; ", $failed);
		}
	}
} elseif ($action === "blocklist" || $action === "blocklist_delete") {
	// Add or delete a blocklist (an https URL of IPs and ranges) CrowdSec bans
	$section = "blocklists";
	$v_name = strtolower(trim((string) ($_POST["v_name"] ?? "")));
	if (!preg_match('/^[a-z0-9][a-z0-9-]{1,39}$/', $v_name)) {
		$_SESSION["error_msg"] = _("Name: 2-40 lowercase letters, digits and dashes.");
	} elseif ($action === "blocklist_delete") {
		exec(HESTIA_CMD . "v-delete-crowdsec-blocklist " . quoteshellarg($v_name), $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("Blocklist %s has been deleted."), $v_name);
		}
	} else {
		$v_url = trim((string) ($_POST["v_url"] ?? ""));
		$v_description = trim((string) ($_POST["v_description"] ?? ""));
		exec(
			HESTIA_CMD . "v-add-crowdsec-blocklist " . quoteshellarg($v_name) . " " . quoteshellarg($v_url) . " " . quoteshellarg($v_description),
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = sprintf(_("Blocklist %s has been added."), $v_name);
		}
	}
} else {
	$_SESSION["error_msg"] = _("Unknown action.");
}

header("Location: /list/crowdsec/?" . http_build_query(["section" => $section]));
exit();
