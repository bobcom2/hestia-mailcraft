<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Administrators (not acting as a user) for everything here, but Cloudflare: every user has their
// own settings and zones (their own Cloudflare account), and only those
include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
$cf_server = $_SESSION["userContext"] === "admin" && empty($_SESSION["look"]) && hcp_can("server_security");
$cf_user = (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : $_SESSION["user"]);
$cf_actions = ["cloudflare_settings", "cloudflare_link", "cloudflare_unlink", "cloudflare_sync", "cloudflare_check"];
if (($_SESSION["userContext"] !== "admin" || !hcp_can("server_security")) && !in_array($_POST["action"] ?? "", $cf_actions, true)) {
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

// An uploaded blocklist, moved to a folder of its own under the name it was uploaded with (the
// name the lists show); "" if that fails. hcp_bl_done() removes it again.
function hcp_bl_take($upload) {
	$dir = sys_get_temp_dir() . "/hcp-bl-" . bin2hex(random_bytes(8));
	if (!@mkdir($dir, 0700)) {
		return "";
	}
	$name = preg_replace('/[^A-Za-z0-9._ -]+/', "_", basename((string) ($upload["name"] ?? "")));
	$name = substr(trim((string) $name, ". "), 0, 100) ?: "list.txt";
	$path = $dir . "/" . $name;
	if (!move_uploaded_file((string) $upload["tmp_name"], $path)) {
		@rmdir($dir);
		return "";
	}
	return $path;
}
function hcp_bl_done($path) {
	if ($path !== "") {
		@unlink($path);
		@rmdir(dirname($path));
	}
}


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
} elseif ($action === "blocklist" || $action === "blocklist_delete" || $action === "blocklist_replace") {
	// Add or delete a blocklist (an https URL, or an uploaded file, of IPs and ranges) CrowdSec
	// bans, or replace the file of an uploaded one
	$section = "blocklists";
	$v_name = strtolower(trim((string) ($_POST["v_name"] ?? "")));
	$v_upload = $_FILES["v_file"] ?? null;
	$v_upload_path = "";
	if (is_array($v_upload) && ($v_upload["error"] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
		$v_upload_error = (int) $v_upload["error"];
		if ($v_upload_error === UPLOAD_ERR_INI_SIZE || $v_upload_error === UPLOAD_ERR_FORM_SIZE) {
			$_SESSION["error_msg"] = sprintf(
				_("The file is larger than the panel takes (%s). Copy it to the server and add it there: v-add-crowdsec-blocklist NAME /path/to/the/file"),
				ini_get("upload_max_filesize"),
			);
		} elseif ($v_upload_error !== UPLOAD_ERR_OK || !is_uploaded_file((string) $v_upload["tmp_name"])) {
			$_SESSION["error_msg"] = _("The file did not arrive. Try again.");
		} else {
			$v_upload_path = hcp_bl_take($v_upload);
			if ($v_upload_path === "") {
				$_SESSION["error_msg"] = _("The file did not arrive. Try again.");
			}
		}
	}
	if (!empty($_SESSION["error_msg"])) {
		// (said above)
	} elseif (!preg_match('/^[a-z0-9][a-z0-9-]{1,39}$/', $v_name)) {
		$_SESSION["error_msg"] = _("Name: 2-40 lowercase letters, digits and dashes.");
	} elseif ($action === "blocklist_replace") {
		if ($v_upload_path === "") {
			$_SESSION["error_msg"] = _("Pick the file to upload.");
		} else {
			exec(HESTIA_CMD . "v-change-crowdsec-blocklist " . quoteshellarg($v_name) . " " . quoteshellarg($v_upload_path), $output, $return_var);
			check_return_code($return_var, $output);
			unset($output);
			if (empty($_SESSION["error_msg"])) {
				$_SESSION["ok_msg"] = sprintf(_("The file of blocklist %s has been replaced."), $v_name);
			}
		}
	} elseif ($action === "blocklist" && ($_POST["v_source"] ?? "") === "file") {
		if ($v_upload_path === "") {
			$_SESSION["error_msg"] = _("Pick the file to upload.");
		} else {
			$v_description = trim((string) ($_POST["v_description"] ?? ""));
			exec(
				HESTIA_CMD . "v-add-crowdsec-blocklist " . quoteshellarg($v_name) . " " . quoteshellarg($v_upload_path) . " " . quoteshellarg($v_description),
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			if (empty($_SESSION["error_msg"])) {
				$_SESSION["ok_msg"] = sprintf(_("Blocklist %s has been added."), $v_name);
			}
		}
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
		// a web address only: files come through the upload
		$v_url = str_starts_with(strtolower($v_url), "https://") ? $v_url : "-";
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
	hcp_bl_done($v_upload_path);
} elseif ($action === "cloudflare_settings") {
	// The Cloudflare API token (through a file: never in the list of processes) and automatic mode
	$section = "cloudflare";
	$v_auto = ($_POST["v_auto"] ?? "") === "yes" ? "yes" : "no";
	$v_token = trim((string) ($_POST["v_token"] ?? ""));
	$v_account = trim((string) ($_POST["v_account"] ?? ""));
	$v_noproxy = trim((string) ($_POST["v_noproxy"] ?? ""));
	$v_noproxy = $v_noproxy === "" ? "-" : substr($v_noproxy, 0, 1000);
	$v_auto_users = array_values(array_filter(array_map("strval", (array) ($_POST["v_auto_users"] ?? [])), fn($u) => preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/', $u)));
	$v_auto_users = empty($v_auto_users) ? "-" : implode(",", array_slice($v_auto_users, 0, 200));
	if (($_POST["v_remove"] ?? "") === "yes") {
		$v_source = "none";
	} elseif ($v_token !== "") {
		$v_source = tempnam("/tmp", "hcf");
		chmod($v_source, 0600);
		file_put_contents($v_source, $v_token);
	} else {
		$v_source = "keep";
	}
	if ($v_account !== "" && !preg_match('/^[a-f0-9]{32}$/', $v_account)) {
		$_SESSION["error_msg"] = _("The account ID is 32 letters and digits (Cloudflare dashboard, the account's overview).");
	} else {
		$cf_settings_cmd = $cf_server
			? "v-change-sys-cloudflare " . quoteshellarg($v_source) . " " . $v_auto . " " . quoteshellarg($v_account) . ($v_source === "none" ? "" : " " . quoteshellarg($v_noproxy) . " " . quoteshellarg($v_auto_users))
			: "v-change-user-cloudflare " . quoteshellarg($cf_user) . " " . quoteshellarg($v_source) . " " . $v_auto . " " . quoteshellarg($v_account) . ($v_source === "none" ? "" : " " . quoteshellarg($v_noproxy));
		exec(HESTIA_CMD . $cf_settings_cmd, $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = $v_source === "none" ? _("The Cloudflare token has been removed.") : _("The Cloudflare settings have been saved.");
		}
	}
	if ($v_source !== "none" && $v_source !== "keep" && file_exists($v_source)) {
		@unlink($v_source);
	}
} elseif ($action === "cloudflare_check") {
	// Where the nameservers point and the state at Cloudflare, now (one zone, or all of one's own)
	$section = "cloudflare";
	$v_zone = strtolower(trim((string) ($_POST["v_zone"] ?? "")));
	if ($v_zone !== "" && !preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/', $v_zone)) {
		$_SESSION["error_msg"] = _("Invalid domain.");
	} else {
		exec(HESTIA_CMD . "v-update-cloudflare-zones " . ($v_zone !== "" ? quoteshellarg($v_zone) . " " : "") . "--check" . ($cf_server ? "" : " " . quoteshellarg("--user=" . $cf_user)), $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = $v_zone !== "" ? sprintf(_("%s has been checked."), $v_zone) : _("The zones have been checked.");
		}
	}
} elseif (in_array($action, ["cloudflare_link", "cloudflare_unlink", "cloudflare_sync"], true)) {
	$section = "cloudflare";
	$v_zone = strtolower(trim((string) ($_POST["v_zone"] ?? "")));
	if (!preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/', $v_zone)) {
		$_SESSION["error_msg"] = _("Invalid domain.");
	} else {
		// A user acts on their own zones, in their own Cloudflare account, only
		$cf_cmd = [
			"cloudflare_link" => "v-add-cloudflare-zone " . quoteshellarg($v_zone) . ($cf_server ? "" : " " . quoteshellarg($cf_user)),
			"cloudflare_unlink" => "v-delete-cloudflare-zone " . quoteshellarg($v_zone) . ($cf_server ? "" : " " . quoteshellarg($cf_user)),
			"cloudflare_sync" => "v-update-cloudflare-zones " . quoteshellarg($v_zone) . " --force" . ($cf_server ? "" : " " . quoteshellarg("--user=" . $cf_user)),
		][$action];
		exec(HESTIA_CMD . $cf_cmd, $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (empty($_SESSION["error_msg"])) {
			$_SESSION["ok_msg"] = [
				"cloudflare_link" => sprintf(_("%s is on Cloudflare: set its nameservers at the registrar (below)."), $v_zone),
				"cloudflare_unlink" => sprintf(_("%s is no longer copied to Cloudflare (the zone stays there)."), $v_zone),
				"cloudflare_sync" => sprintf(_("%s has been copied to Cloudflare again."), $v_zone),
			][$action];
		}
	}
} else {
	$_SESSION["error_msg"] = _("Unknown action.");
}

header("Location: /list/crowdsec/?" . http_build_query(["section" => $section]));
exit();
