<?php
// The security dashboard's data (GET: one view as json, from v-list-security-dashboard or the
// CrowdSec and Cloudflare lists) and its actions (POST, with the session's token: ban, lift,
// allow, unallow, switch a trap, upload, replace or delete a blocklist). Administrators; and when
// v-change-sys-security-dashboard-users is on, users, as far as their role allows (inc/hcp_secroles.php).
use function Hestiacp\quoteshellarg\quoteshellarg;

ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Content-Type: application/json; charset=utf-8");
header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");

function sd_out($data, $code = 200) {
	// the panel's web server puts a page of its own in place of these answers (error_page), and the
	// reason in $data would be lost
	http_response_code(in_array($code, [403, 404, 410], true) || $code >= 500 ? 400 : $code);
	echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
	exit();
}

include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
[$sd_admin, $sd_caps] = sd_access();
// a user (users let in, with a role that lets them see something): as far as the role allows
$sd_user = !$sd_admin && $sd_caps ? (string) $_SESSION["user"] : "";
$sd_can = fn($cap) => $sd_admin || in_array($cap, $sd_caps, true);
if (!$sd_admin && $sd_user === "") {
	sd_out(["error" => "Your role doesn't include the security dashboard."], 403);
}
// a short pass for the map's squares (tile.php), so each square skips the panel's full start
if ($sd_can("mdm") || $sd_can("mdm_all")) {
	$whose_map = $sd_user === "" || $sd_can("mdm_all") ? "all" : (string) $_SESSION["user"];
	$map_pass = $_SESSION["HCP_MAP"] ?? null;
	if (!is_array($map_pass) || ($map_pass["whose"] ?? "") !== $whose_map || ($map_pass["until"] ?? 0) < time() + 300) {
		$_SESSION["HCP_MAP"] = ["whose" => $whose_map, "until" => time() + 900];
	}
}

function sd_run($cmd, &$code = null) {
	$output = [];
	exec(HESTIA_CMD . $cmd . " 2>&1", $output, $code);
	return implode("\n", $output);
}

function sd_run_in($cmd, $input, &$code = null) {
	$p = proc_open(HESTIA_CMD . $cmd . " 2>&1", [0 => ["pipe", "r"], 1 => ["pipe", "w"]], $pipes);
	if (!is_resource($p)) {
		$code = 1;
		return "";
	}
	fwrite($pipes[0], $input . "\n");
	fclose($pipes[0]);
	$text = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	$code = proc_close($p);
	return trim((string) $text);
}

function sd_address($value) {
	$value = trim((string) $value);
	return filter_var($value, FILTER_VALIDATE_IP) ? $value : "";
}

// an address or a range of them (203.0.113.0/24, 2001:db8::/48)
function sd_range($value) {
	$value = trim((string) $value);
	if (sd_address($value) !== "") {
		return $value;
	}
	if (!preg_match("#^([0-9a-fA-F:.]+)/(\d{1,3})$#", $value, $m) || !filter_var($m[1], FILTER_VALIDATE_IP)) {
		return "";
	}
	return (int) $m[2] <= (str_contains($m[1], ":") ? 128 : 32) ? $value : "";
}

// a command's json, or the error it gave
function sd_json($cmd) {
	$text = sd_run($cmd, $code);
	$data = $code === 0 ? json_decode($text, true) : null;
	if (!is_array($data)) {
		sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $code === 0 ? "" : $text)) ?: "That could not be read."], 500);
	}
	return $data;
}

// the user's own web domains (main names, as the security history names them)
function sd_domains($user) {
	static $list = null;
	if ($list === null) {
		$list = array_map("strtolower", array_keys(sd_json("v-list-web-domains " . quoteshellarg($user) . " json")));
	}
	return $list;
}

// the user's own DNS domains
function sd_dns_domains($user) {
	static $list = null;
	if ($list === null) {
		$text = sd_run("v-list-dns-domains " . quoteshellarg($user) . " json", $code);
		$data = $code === 0 ? json_decode($text, true) : null;
		$list = is_array($data) ? array_map("strtolower", array_keys($data)) : [];
	}
	return $list;
}

// whether domain D is ZONE or under it
function sd_under($d, $zone) {
	return $d === $zone || str_ends_with($d, "." . $zone);
}

// the Cloudflare zones that hold a user's websites or DNS domains, whoever linked them; only what
// concerns that user (their own domains in it, not other accounts')
function sd_user_zones($user) {
	$web = sd_domains($user);
	$dns = sd_dns_domains($user);
	$out = [];
	foreach (sd_json("v-list-cloudflare-zones '' json") as $zone => $z) {
		$zone = strtolower((string) $zone);
		$users = array_filter(explode(",", (string) ($z["USER"] ?? "")));
		$mine = array_values(array_filter((array) ($z["DOMAINS"] ?? []), fn($d) => in_array(strtolower($d), $dns, true)));
		$sites = array_values(array_filter($web, fn($d) => sd_under($d, $zone)));
		$owner = (string) ($z["OWNER"] ?? "");
		if (!$mine && !$sites && $owner !== $user) {
			continue;
		}
		$out[] = [
			"ZONE" => $zone, "LINKED" => $z["LINKED"] ?? "no", "STATUS" => $z["STATUS"] ?? "",
			"BY" => $owner === $user ? "you" : ($owner === "" ? "" : (in_array($owner, ["server", "admin", (string) ($_SESSION["ROOT_USER"] ?? "admin")], true) ? "the administrator" : "another account")),
			"DNS" => $mine, "SITES" => $sites, "SHARED" => count($users) > 1 || ($users && !in_array($user, $users, true)) ? "yes" : "no",
			"RECORDS" => (int) ($z["RECORDS"] ?? 0), "PROXIED" => (int) ($z["PROXIED"] ?? 0), "SYNCED" => (int) ($z["SYNCED"] ?? 0),
			"NS" => $z["NS"] ?? [], "NOW_NS" => $z["NOW_NS"] ?? [], "POINTS" => $z["POINTS"] ?? "",
			"PROBLEM" => ($z["ERROR"] ?? "") !== "" ? "The last sync did not work. An administrator can see why." : "",
		];
	}
	return $out;
}

// the user whose site blocks an action or view is about: the user themself, or for an
// administrator the account they name
function sd_block_owner($sd_user, $named) {
	$who = $sd_user !== "" ? $sd_user : (string) $named;
	if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $who)) {
		sd_out(["error" => "Pick the account whose websites this is for."], 400);
	}
	return $who;
}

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

if (($_SERVER["REQUEST_METHOD"] ?? "") === "POST") {
	if (!verify_csrf($_POST, true)) {
		sd_out(["error" => "This page is out of date. Reload it and try again."], 400);
	}
	$action = (string) ($_POST["action"] ?? "");
	// a saved filter of the event log (v-manage-events-filters): anyone who sees the log keeps their own
	if ($action === "events-filter") {
		if ($sd_user !== "" && !$sd_can("history") && !$sd_can("sites")) {
			sd_out(["error" => "Your role doesn't include the event log."], 422);
		}
		$what = (string) ($_POST["what"] ?? "");
		$name = trim(preg_replace("/[\\x00-\\x1f<>]+/", " ", (string) ($_POST["name"] ?? "")));
		if (!in_array($what, ["add", "delete"], true) || $name === "" || strlen($name) > 60) {
			sd_out(["error" => "Give the filter a name of up to 60 characters."], 400);
		}
		$cmd = "v-manage-events-filters " . quoteshellarg((string) $_SESSION["user"]) . " " . $what . " " . quoteshellarg($name);
		if ($what === "add") {
			$cmd .= " " . quoteshellarg(substr((string) ($_POST["query"] ?? ""), 0, 1000));
		}
		$text = sd_run($cmd . " json", $code);
		if ($code !== 0) {
			sd_out(["error" => trim(preg_replace("/^Error:\\s*/", "", $text)) ?: "The filter could not be kept."], 400);
		}
		sd_out(["ok" => $what === "add" ? "Saved as \"" . $name . "\"." : "Deleted \"" . $name . "\"."]);
	}
	// a look-alike domain marked mine, ignored, seen or new: administrators, and users whose role
	// has the websites (only names that look like their own domains, unless every website)
	if ($action === "vulnerability-mark" || $action === "vulnerability-check" || $action === "vulnerability-pro") {
		// a finding set aside or put back, or a check now (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if ($action === "vulnerability-check") {
			sd_run("v-change-sys-vulnerability-check now", $code);
			sd_out($code === 0 ? ["ok" => "Checking now. This takes a few minutes."] : ["error" => "The check could not be started."], $code === 0 ? 200 : 400);
		}
		if ($action === "vulnerability-pro") {
			// what only Ubuntu Pro can fix: left out while the server has none, or listed again
			$show = ($_POST["state"] ?? "") === "show";
			sd_run("v-change-sys-vulnerability-check " . ($show ? "pro-show" : "pro-ignore"), $code);
			sd_out($code === 0 ? ["ok" => $show ? "They are listed again." : "Left out for as long as this server has no Ubuntu Pro."] : ["error" => "It could not be saved."], $code === 0 ? 200 : 400);
		}
		$key = (string) ($_POST["key"] ?? "");
		$state = (string) ($_POST["state"] ?? "");
		if (!preg_match('/^(server|sites|devices)\|[^\x00-\x1f]{1,500}$/', $key) || !in_array($state, ["fine", "open", "ignore", "check"], true)) {
			sd_out(["error" => "Pick a finding."], 400);
		}
		sd_run("v-change-sys-vulnerability " . quoteshellarg($key) . " " . $state . " by=" . quoteshellarg((string) $_SESSION["user"]), $code);
		sd_out($code === 0 ? ["ok" => $state === "fine" ? "Set aside. You'll hear if it becomes more urgent." : ($state === "ignore" ? "Ignored. The checks leave it out from now on." : ($state === "check" ? "It is checked again from the next check on." : "Back on the list."))] : ["error" => "It could not be saved."], $code === 0 ? 200 : 400);
	}
	if ($action === "website-check-mark" || $action === "website-check-depth" || $action === "website-check-now") {
		// the website check: a finding set aside or put back, how deep a website is looked at, or a check now (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		$site = strtolower((string) ($_POST["site"] ?? ""));
		if ($site !== "" && !preg_match('/^[a-z0-9][a-z0-9.-]{2,252}$/D', $site)) {
			sd_out(["error" => "Pick a website."], 400);
		}
		if ($action === "website-check-now") {
			sd_run("v-change-sys-website-check now" . ($site !== "" ? " " . quoteshellarg($site) : ""), $code);
			sd_out($code === 0 ? ["ok" => "Checking now. This takes a few minutes."] : ["error" => "It could not be started. Maybe a check is still running."], $code === 0 ? 200 : 400);
		}
		if ($action === "website-check-depth") {
			$mode = (string) ($_POST["mode"] ?? "");
			if ($site === "" || !in_array($mode, ["off", "look", "try"], true)) {
				sd_out(["error" => "Pick a website and how deep to look."], 400);
			}
			sd_run("v-change-sys-website-check site " . quoteshellarg($site) . " " . $mode, $code);
			sd_out($code === 0 ? ["ok" => "Saved. It counts from the next check."] : ["error" => "It could not be saved."], $code === 0 ? 200 : 400);
		}
		$key = (string) ($_POST["key"] ?? "");
		$state = (string) ($_POST["state"] ?? "");
		if (!preg_match('/^[a-z0-9.-]{3,253}\|[a-z-]{2,40}$/D', $key) || !in_array($state, ["fine", "open"], true)) {
			sd_out(["error" => "Pick a finding."], 400);
		}
		sd_run("v-change-sys-website-check finding " . quoteshellarg($key) . " " . $state . " by=" . quoteshellarg((string) $_SESSION["user"]), $code);
		sd_out($code === 0 ? ["ok" => $state === "fine" ? "Set aside. It comes back if it turns up in another place." : "Back on the list."] : ["error" => "It could not be saved."], $code === 0 ? 200 : 400);
	}
	if (in_array($action, ["logs-on", "logs-off", "logs-keep", "logs-clear", "logs-save", "logs-delete"], true)) {
		// the search of the server's logs: on or off, how long they are kept, saved searches (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		$done = ["logs-on" => "Collecting. The first lines are here in a minute or two.", "logs-off" => "Off. What was collected stays until you delete it.", "logs-keep" => "Saved.",
			"logs-clear" => "Deleted. The log files themselves are still there.", "logs-save" => "Saved.", "logs-delete" => "Deleted."];
		$cmd = ["logs-on" => "on", "logs-off" => "off", "logs-clear" => "clear"][$action] ?? "";
		if ($action === "logs-keep") {
			$days = (string) ($_POST["days"] ?? "");
			$most = (string) ($_POST["most"] ?? "");
			if (!preg_match('/^\d{1,3}$/D', $days) || !preg_match('/^\d{3,6}$/D', $most)) {
				sd_out(["error" => "Keep 1 to 400 days, in 100 to 100000 MB."], 400);
			}
			$cmd = "keep " . (int) $days . " " . (int) $most;
		} elseif ($action === "logs-delete") {
			$id = (string) ($_POST["id"] ?? "");
			if (!preg_match('/^\d{1,9}$/D', $id)) {
				sd_out(["error" => "Pick a saved search."], 400);
			}
			$cmd = "delete " . $id;
		} elseif ($action === "logs-save") {
			$name = trim((string) ($_POST["name"] ?? ""));
			if ($name === "" || mb_strlen($name) > 60 || preg_match('/[\x00-\x1f<>]/', $name)) {
				sd_out(["error" => "Give it a name of at most 60 characters."], 400);
			}
			$cmd = "save " . quoteshellarg($name) . (($_POST["tell"] ?? "") === "yes" ? " tell" : " quiet") . " by=" . quoteshellarg((string) $_SESSION["user"]);
			foreach (["find" => '/^[^\x00-\x1f]{1,300}$/Du', "source" => '/^[a-z]{1,12}$/D', "file" => '/^[\w.@-]{1,253}$/D', "level" => '/^(warning|error)$/D'] as $k => $re) {
				$v = trim((string) ($_POST[$k] ?? ""));
				if ($v !== "") {
					if (!preg_match($re, $v)) {
						sd_out(["error" => "That search can't be saved."], 400);
					}
					$cmd .= " " . quoteshellarg($k . "=" . $v);
				}
			}
		}
		$text = sd_run("v-change-sys-logs " . $cmd, $code);
		sd_out($code === 0 ? ["ok" => $done[$action]] : ["error" => ucfirst(trim(preg_replace('/^Error:\s*/', "", $text))) ?: "It could not be saved."], $code === 0 ? 200 : 400);
	}
	if (str_starts_with($action, "cloud-")) {
		// the cloud and container check (v-change-cloud, v-update-cloud): on or off, a finding marked, a fix pressed, a look now (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if (!is_file("/usr/local/hestia/bin/v-change-cloud")) {
			sd_out(["error" => "The cloud and container check is not installed."], 404);
		}
		$by = quoteshellarg((string) $_SESSION["user"]);
		$what = (string) substr($action, 6);
		$key = (string) ($_POST["key"] ?? "");
		if ($what === "now") {
			$part = (string) ($_POST["part"] ?? "all");
			if (!in_array($part, ["all", "containers", "cloudflare", "aws", "github"], true)) {
				sd_out(["error" => "Pick a part."], 400);
			}
			$text = sd_run("v-update-cloud " . $part . " json", $code);
		} elseif (in_array($what, ["on", "off"], true)) {
			$text = sd_run("v-change-cloud " . $what . " " . $by . " json", $code);
		} elseif (in_array($what, ["fine", "again", "fix"], true) && $key !== "" && strlen($key) <= 400 && !preg_match('/[\x00-\x1f]/', $key)) {
			$text = sd_run("v-change-cloud " . $what . " " . quoteshellarg($key) . " " . $by . " json", $code);
		} else {
			sd_out(["error" => "Pick a finding."], 400);
		}
		$data = $code === 0 ? json_decode($text, true) : null;
		if (!is_array($data)) {
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		sd_out(["ok" => ucfirst((string) ($data["ok"] ?? "Done."))]);
	}
	if (str_starts_with($action, "board-")) {
		// custom dashboards (v-change-security-board): an administrator's own pages (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if (!is_file("/usr/local/hestia/bin/v-change-security-board")) {
			sd_out(["error" => "Custom dashboards are not installed."], 404);
		}
		$me = quoteshellarg((string) $_SESSION["user"]);
		$what = (string) substr($action, 6);
		$id = (string) ($_POST["id"] ?? "");
		if (!in_array($what, ["save", "delete", "start", "copy"], true) || !preg_match('/^([0-9a-f]{8}|new|none)$/', $id) || ($id === "new" && $what !== "save") || ($id === "none" && $what !== "start")) {
			sd_out(["error" => "Pick a page."], 400);
		}
		if ($what === "save") {
			$board = (string) ($_POST["board"] ?? "");
			if ($board === "" || strlen($board) > 40000) {
				sd_out(["error" => "The page is too large."], 400);
			}
			$text = sd_run_in("v-change-security-board " . $me . " save " . $id . " json", $board, $code);
		} else {
			$text = sd_run("v-change-security-board " . $me . " " . $what . " " . $id . " json", $code);
		}
		$data = $code === 0 ? json_decode($text, true) : null;
		if (!is_array($data)) {
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		sd_out(["ok" => (string) ($data["ok"] ?? "Done."), "ID" => (string) ($data["ID"] ?? "")]);
	}
	if ($action === "apikey-add" || $action === "apikey-delete") {
		// connectors in (v-add-api-key, v-delete-api-key): keys for the owner's other systems (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if (!is_file("/usr/local/hestia/bin/v-add-api-key")) {
			sd_out(["error" => "The API is not installed."], 404);
		}
		$by = quoteshellarg((string) $_SESSION["user"]);
		if ($action === "apikey-add") {
			$kind = (string) ($_POST["kind"] ?? "");
			$name = trim((string) ($_POST["name"] ?? ""));
			$what = (string) ($_POST["what"] ?? "");
			if (!in_array($kind, ["send", "read"], true) || $name === "" || strlen($name) > 60 || !preg_match('/^[a-z,]{0,80}$/', $what)) {
				sd_out(["error" => "Say what the key is for and give it a name."], 400);
			}
			$text = sd_run("v-add-api-key " . $kind . " " . quoteshellarg($name) . " " . quoteshellarg($what) . " " . $by . " json", $code);
		} else {
			$id = (string) ($_POST["id"] ?? "");
			if (!preg_match('/^[0-9a-f]{8}$/', $id)) {
				sd_out(["error" => "Pick a key."], 400);
			}
			$text = sd_run("v-delete-api-key " . $id . " " . $by . " json", $code);
		}
		$data = $code === 0 ? json_decode($text, true) : null;
		if (!is_array($data)) {
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		sd_out(["ok" => (string) ($data["ok"] ?? "Done."), "SECRET" => (string) ($data["KEY"] ?? "")]);
	}
	if (str_starts_with($action, "connector-")) {
		// connectors out (v-add-connector, v-change-connector): made, tested, switched, deleted (administrators only).
		// An address or key goes to the command on its standard input, never on its command line.
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if (!is_file("/usr/local/hestia/bin/v-add-connector")) {
			sd_out(["error" => "Connectors are not installed."], 404);
		}
		$by = quoteshellarg((string) $_SESSION["user"]);
		$what = (string) substr($action, 10);
		if ($what === "add") {
			$kind = (string) ($_POST["kind"] ?? "");
			$much = (string) ($_POST["what"] ?? "");
			$name = trim((string) ($_POST["name"] ?? ""));
			if (!preg_match('/^[a-z]{4,10}$/', $kind) || !in_array($much, ["urgent", "alerts", "all"], true) || $name === "" || strlen($name) > 60) {
				sd_out(["error" => "Pick a kind, give it a name and say how much it gets."], 400);
			}
			$fields = [];
			foreach (["url", "token", "chat", "user", "host", "port", "proto", "form"] as $k) {
				$v = trim((string) ($_POST[$k] ?? ""));
				if ($v !== "" && strlen($v) <= 2000) {
					$fields[$k] = $v;
				}
			}
			$text = sd_run_in("v-add-connector " . $kind . " " . quoteshellarg($name) . " " . $much . " " . $by . " json", (string) json_encode($fields), $code);
		} else {
			$id = (string) ($_POST["id"] ?? "");
			$to = (string) ($_POST["to"] ?? "");
			if (!preg_match('/^\d{1,6}$/', $id) || !in_array($what, ["on", "off", "test", "delete", "what"], true) || ($what === "what" && !in_array($to, ["urgent", "alerts", "all"], true))) {
				sd_out(["error" => "Pick a connector."], 400);
			}
			$text = sd_run("v-change-connector " . $id . " " . $what . ($what === "what" ? " " . $to : "") . " " . $by . " json", $code);
		}
		$data = $code === 0 ? json_decode($text, true) : null;
		if (!is_array($data)) {
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		sd_out(["ok" => (string) ($data["ok"] ?? "Done."), "SECRET" => (string) ($data["SECRET"] ?? "")]);
	}
	if (str_starts_with($action, "triage-")) {
		// the AI triage (v-change-triage): on or off, the morning note, an alert read again (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if (!is_file("/usr/local/hestia/bin/v-change-triage")) {
			sd_out(["error" => "The AI triage is not installed."], 404);
		}
		$by = quoteshellarg((string) $_SESSION["user"]);
		$what = (string) substr($action, 7);
		$to = (string) ($_POST["to"] ?? "");
		if ($what === "switch" && in_array($to, ["on", "off"], true)) {
			$cmd = "v-change-triage " . $to . " " . $by;
		} elseif ($what === "summary" && in_array($to, ["on", "off"], true)) {
			$cmd = "v-change-triage summary " . $to . " " . $by;
		} elseif ($what === "again" && ($to === "failed" || preg_match('/^[a-z]+\|[A-Za-z0-9|._ :@\/-]{1,300}$/', $to))) {
			$cmd = "v-change-triage again " . quoteshellarg($to) . " " . $by;
		} else {
			sd_out(["error" => "That cannot be changed here."], 400);
		}
		$text = sd_run($cmd . " json", $code);
		$data = $code === 0 ? json_decode($text, true) : null;
		if (!is_array($data)) {
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		sd_out(["ok" => (string) ($data["ok"] ?? "Done.")]);
	}
	if (str_starts_with($action, "sandbox-")) {
		// the malware sandbox (v-check-sandbox-file, v-change-sandbox): a file or a link examined, the
		// outside lists asked again, one file sent to VirusTotal, a file deleted (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if (!is_file("/usr/local/hestia/bin/v-check-sandbox-file")) {
			sd_out(["error" => "The malware sandbox is not installed."], 404);
		}
		$by = quoteshellarg((string) $_SESSION["user"]);
		$what = (string) substr($action, 8);
		$path = "";
		if ($what === "upload") {
			$file = $_FILES["file"] ?? null;
			$error = is_array($file) ? (int) ($file["error"] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
			if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
				sd_out(["error" => "The file is larger than the panel takes (" . ini_get("upload_max_filesize") . "). Copy it to the server and examine it there: v-check-sandbox-file /path/to/the/file"], 413);
			}
			if ($error === UPLOAD_ERR_NO_FILE) {
				sd_out(["error" => "Pick the file to examine."], 400);
			}
			if ($error !== UPLOAD_ERR_OK || !is_uploaded_file((string) $file["tmp_name"])) {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			// (the name is only a label: the file is handled under a name of the server's own)
			$name = trim((string) preg_replace('/[\x00-\x1f\x7f\/\\\\]+/u', "_", (string) ($file["name"] ?? "")));
			$name = mb_substr($name, 0, 200) ?: "file";
			$dir = sys_get_temp_dir() . "/hcp-box-" . bin2hex(random_bytes(8));
			$path = $dir . "/sample";
			if (!@mkdir($dir, 0700) || !move_uploaded_file((string) $file["tmp_name"], $path)) {
				@rmdir($dir);
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			$cmd = "v-check-sandbox-file " . quoteshellarg($path) . " " . quoteshellarg($name) . " " . $by . " upload";
		} elseif ($what === "link") {
			$url = trim((string) ($_POST["url"] ?? ""));
			if (!preg_match('~^https?://[^\s"\'<>]{4,1990}$~i', $url)) {
				sd_out(["error" => "A link that starts with http:// or https://"], 400);
			}
			$cmd = "v-check-sandbox-file " . quoteshellarg($url) . " '' " . $by;
		} elseif ($what === "mail" || $what === "web") {
			// the watch on incoming mail, or on the websites' files, on or off
			$to = (string) ($_POST["to"] ?? "");
			if (!in_array($to, ["on", "off"], true)) {
				sd_out(["error" => "On or off."], 400);
			}
			$cmd = "v-change-sandbox " . $what . " " . $to . " " . $by;
		} else {
			$sha = strtolower((string) ($_POST["sha"] ?? ""));
			if (!preg_match('/^[0-9a-f]{64}$/', $sha) || !in_array($what, ["again", "send", "delete"], true)) {
				sd_out(["error" => "Pick a file."], 400);
			}
			$cmd = "v-change-sandbox " . $what . " " . $sha . " " . $by;
		}
		@set_time_limit(400);
		$text = sd_run($cmd . " json", $code);
		if ($path !== "") {
			@unlink($path);
			@rmdir(dirname($path));
		}
		$data = $code === 0 ? json_decode($text, true) : null;
		if (!is_array($data)) {
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		sd_out($what === "upload" || $what === "link"
			? ["ok" => "Examined: " . strtolower((string) ($data["SAYS"] ?? "")) . ".", "SHA256" => (string) ($data["SHA256"] ?? "")]
			: ["ok" => (string) ($data["ok"] ?? "Done.")]);
	}
	if ($action === "outside-mark" || $action === "outside-look") {
		// the outside view: a finding set aside or put back, or a look now (administrators only)
		if ($sd_user !== "") {
			sd_out(["error" => "Only administrators can do this."], 422);
		}
		if ($action === "outside-look") {
			sd_run("v-start-outside-scan" . (($_POST["whole"] ?? "") === "yes" ? " whole" : ""), $code);
			sd_out($code === 0 ? ["ok" => "Looking now. This takes a few minutes."] : ["error" => "The look could not be started."], $code === 0 ? 200 : 400);
		}
		$key = (string) ($_POST["key"] ?? "");
		$state = (string) ($_POST["state"] ?? "");
		if (!preg_match('/^[a-z]{2,10}:[a-z0-9._-]{1,253}$/', $key) || !in_array($state, ["fine", "open"], true)) {
			sd_out(["error" => "Pick a finding."], 400);
		}
		sd_run("v-change-outside-finding " . quoteshellarg($key) . " " . $state . " by=" . quoteshellarg((string) $_SESSION["user"]), $code);
		sd_out($code === 0 ? ["ok" => $state === "fine" ? "Set aside. You'll hear if it gets worse." : "Back on the list."] : ["error" => "It could not be saved."], $code === 0 ? 200 : 400);
	}
	if ($action === "lookalike-mark") {
		if ($sd_user !== "" && !$sd_can("sites") && !$sd_can("sites_all")) {
			sd_out(["error" => "Your role doesn't include the websites."], 422);
		}
		$name = strtolower((string) ($_POST["name"] ?? ""));
		$state = (string) ($_POST["state"] ?? "");
		if (!preg_match('/^[a-z0-9.-]{3,253}$/', $name) || !in_array($state, ["mine", "ignored", "seen", "new"], true)) {
			sd_out(["error" => "Pick a name and what it is."], 400);
		}
		$cmd = "v-change-lookalike-domain " . quoteshellarg($name) . " " . $state . " by=" . quoteshellarg((string) $_SESSION["user"]);
		if ($sd_user !== "" && !$sd_can("sites_all")) {
			$cmd .= " user=" . quoteshellarg($sd_user);
		}
		$text = sd_run($cmd, $code);
		if ($code !== 0) {
			sd_out(["error" => trim(preg_replace("/^Error:\\s*/", "", $text)) ?: "It could not be marked."], 400);
		}
		hcp_audit($sd_admin ? "admin" : "sites", "BezearOps look-alike " . $name . " marked " . $state);
		$said = ["mine" => "Marked as yours: no more alerts about it.", "ignored" => "Ignored: no more alerts about it.",
			"seen" => "Marked as looked at. You'll still hear if it starts taking mail or gets a website.", "new" => "Marked as new again."];
		sd_out(["ok" => $said[$state]]);
	}
	if ($sd_user !== "") {
		$need = [
			"ban" => "ban", "lift" => "ban", "allow" => "allow", "unallow" => "allow",
			"passkey-add" => "devices", "passkey-delete" => "devices", "passkey-require" => "devices", "passkey-name" => "devices",
			"device-code" => "devices", "device-delete" => "devices", "trust-delete" => "devices",
			"site-block" => "bans_own", "site-unblock" => "bans_own",
			"browser-block" => "bans_own", "browser-unblock" => "bans_own",
			"mdm-code" => "mdm", "mdm-name" => "mdm", "mdm-lost" => "mdm", "mdm-imei" => "mdm", "mdm-maker" => "mdm", "mdm-model" => "mdm",
			"mdm-note" => "mdm_manage", "mdm-ownership" => "mdm_manage", "mdm-rooted" => "mdm_manage", "mdm-allow-root" => "mdm_manage",
			"mdm-found" => "mdm_manage", "mdm-retire" => "mdm_manage", "mdm-delete" => "mdm_manage", "mdm-asset" => "mdm_manage", "mdm-compromised" => "mdm_manage", "mdm-policy" => "mdm_manage",
			"mdm-checkout" => "mdm_manage", "mdm-checkin" => "mdm_manage", "mdm-audit" => "mdm_manage", "mdm-repair-add" => "mdm_manage",
			"mdm-repair-change" => "mdm_manage", "mdm-repair-delete" => "mdm_manage", "mdm-asset-settings" => "mdm_manage",
			"mdm-lock" => "mdm_manage", "mdm-wipe" => "mdm_manage", "mdm-android-token" => "mdm",
			"mdm-enrollment" => "mdm", "mdm-merge" => "mdm", "mdm-separate" => "mdm",
			"mdm-android-signup" => "mdm_manage", "mdm-android-sync" => "mdm_manage",
			"mdm-restart" => "mdm_manage", "mdm-unmanage" => "mdm_manage", "mdm-remote" => "mdm_manage", "mdm-desktop" => "mdm_manage", "mdm-desktop-code" => "mdm_manage", "mdm-desktop-remove" => "mdm_manage", "mdm-shell" => "mdm_manage", "mdm-shell-session" => "mdm_manage", "mdm-antivirus" => "mdm_manage", "mdm-antivirus-scan" => "mdm_manage", "mdm-antivirus-handled" => "mdm_manage", "mdm-apps" => "mdm", "mdm-updates" => "mdm_manage", "mdm-updates-code" => "mdm_manage", "mdm-agent" => "mdm_manage", "mdm-agent-code" => "mdm_manage", "mdm-agent-module" => "mdm_manage", "mdm-agent-remove" => "mdm_manage", "mdm-updates-order" => "mdm_manage", "mdm-updates-cancel" => "mdm_manage",
			"mdm-admin-approve" => "mdm_manage", "mdm-admin-refuse" => "mdm_manage", "mdm-admin-end" => "mdm_manage", "mdm-updates-never" => "mdm_manage", "mdm-updates-allow" => "mdm_manage", "mdm-updates-remove" => "mdm_manage", "mdm-locate" => "mdm_manage", "mdm-track" => "mdm_manage", "mdm-logs" => "mdm_manage",
			"mdm-watch" => "mdm_manage", "mdm-watch-stop" => "mdm_manage", "mdm-signout" => "mdm_manage", "mdm-live" => "mdm_manage",
			"mdm-install" => "mdm_manage", "mdm-remove" => "mdm_manage", "mdm-apk-add" => "mdm_manage", "mdm-apk-delete" => "mdm_manage",
			"mdm-windows-on" => "mdm_manage", "mdm-windows-off" => "mdm_manage", "mdm-windows-rules" => "mdm_manage",
			"mdm-fw-add" => "mdm_manage", "mdm-fw-change" => "mdm_manage", "mdm-fw-on" => "mdm_manage", "mdm-fw-off" => "mdm_manage", "mdm-fw-delete" => "mdm_manage", "mdm-usb" => "mdm_manage", "mdm-drive-add" => "mdm_manage", "mdm-drive-delete" => "mdm_manage",
			"mdm-apple-request" => "mdm_manage",
			"mdm-apple-file" => "mdm_manage", "mdm-apple-cert" => "mdm_manage", "mdm-apple-on" => "mdm_manage",
			"mdm-apple-off" => "mdm_manage", "mdm-apple-rules" => "mdm_manage", "mdm-apple-sync" => "mdm_manage",
			"mdm-policy-preview" => "mdm_manage", "mdm-report-schedule" => "mdm_manage", "mdm-report-send" => "mdm_manage",
			"patch-setting" => "mdm_manage", "patch-ring" => "mdm_manage", "patch-hold" => "mdm_manage", "patch-release" => "mdm_manage",
			"patch-scan" => "mdm_manage", "patch-server-now" => "mdm_manage", "patch-server-hold" => "mdm_manage", "patch-server-unhold" => "mdm_manage", "patch-kit-check" => "mdm_manage", "patch-kit-install" => "mdm_manage",
			// once administrators only; now as their role allows
			"switch" => "traps", "trapcatch" => "traps", "response-set" => "response", "response-rooted" => "response", "response-release" => "response",
			"restore-set" => "restore", "restore-run" => "restore", "server-backup-run" => "restore", "server-backup-set" => "restore", "role-set" => "access", "users-access" => "access", "place-set" => "response",
			"mfa-reset" => "mfa_reset", "mfa-reset-stop" => "mfa_reset", "mfa-trust-forget" => "mfa_reset",
			"mfa-identity-code" => "mfa_lift", "mfa-lift" => "mfa_lift", "mfa-rule" => "mfa_lift", "mfa-lock" => "access",
			"hold-answer" => "hold_release", "hold-unlock" => "hold_release", "hold-ban-lift" => "hold_release",
			"hold-mode" => "hold_release", "hold-time" => "hold_release",
			"mailbox-act" => "mailbox_act", "response-release-one" => "response", "site" => "connected", "mailrule" => "mailrules", "calendar" => "mailrules", "mailgroup" => "mailrules",
		][$action] ?? "";
		if ($need === "" || !$sd_can($need)) {
			sd_out(["error" => "Your role doesn't let you do that. An administrator can change it."], 422);
		}
		$who_asked = $action === "passkey-add" ? $sd_user : (string) ($_POST["user"] ?? "");
		if ($need === "devices" && $who_asked !== $sd_user) {
			sd_out(["error" => "You can change only your own devices."], 422);
		}
		if ($need === "mdm" && (string) ($_POST["user"] ?? "") !== $sd_user && !$sd_can("mdm_manage")) {
			sd_out(["error" => "You can change only your own devices."], 422);
		}
	}
	// the allowlist also takes ranges
	$ip = in_array($action, ["allow", "unallow"], true) ? sd_range($_POST["ip"] ?? "") : sd_address($_POST["ip"] ?? "");
	if (in_array($action, ["ban", "lift", "allow", "unallow"], true) && $ip === "") {
		sd_out(["error" => in_array($action, ["allow", "unallow"], true) ? "That is not an address or a range, such as 203.0.113.9 or 203.0.113.0/24." : "That is not an address."], 400);
	}
	if ($action === "ban") {
		$durations = ["24h" => "24h", "7d" => "7d", "30d" => "30d", "for good" => "87600h"];
		$for = (string) ($_POST["for"] ?? "");
		if (!isset($durations[$for])) {
			sd_out(["error" => "Pick how long the ban should last."], 400);
		}
		$text = sd_run("v-add-crowdsec-decision " . quoteshellarg($ip) . " " . quoteshellarg($durations[$for]) . " " . quoteshellarg("by hand (dashboard)"), $code);
		$done = $ip . " is banned (" . $for . ").";
	} elseif ($action === "lift") {
		$text = sd_run("v-delete-crowdsec-decision " . quoteshellarg($ip), $code);
		if ($code === 0) {
			// so that the traps do not put a ban of theirs back
			sd_run("v-change-security-ban-lifted " . quoteshellarg($ip), $ignored);
		}
		$done = "The ban of " . $ip . " is lifted.";
	} elseif ($action === "site-block" || $action === "site-unblock") {
		// an address kept away from one account's websites only (v-add-web-domains-block)
		$who = sd_block_owner($sd_user, $_POST["user"] ?? "");
		$net = sd_range($_POST["ip"] ?? "");
		if ($net === "") {
			sd_out(["error" => "That is not an address, such as 203.0.113.9 (or a range up to /24)."], 400);
		}
		if ($action === "site-block") {
			$for = ["7d" => "7", "30d" => "30", "90d" => "90", "for good" => "0"][(string) ($_POST["for"] ?? "")] ?? null;
			if ($for === null) {
				sd_out(["error" => "Pick how long the block should last."], 400);
			}
			$note = trim(preg_replace("/[^\pL\pN .,:()@_-]+/u", " ", (string) ($_POST["note"] ?? "")));
			$text = sd_run("v-add-web-domains-block " . quoteshellarg($who) . " " . quoteshellarg($net) . " " . $for . " " . quoteshellarg(mb_substr($note, 0, 60) ?: "from the dashboard"), $code);
			$done = $net . " is turned away from " . ($sd_user !== "" ? "your websites" : "the websites of " . $who) . ($for === "0" ? "." : " for " . $for . " days.");
		} else {
			$text = sd_run("v-delete-web-domains-block " . quoteshellarg($who) . " " . quoteshellarg($net), $code);
			$done = $net . " may visit " . ($sd_user !== "" ? "your websites" : "the websites of " . $who) . " again.";
		}
	} elseif ($action === "code-unblock") {
		// a blocked person's reference code: what it says is lifted (administrators only)
		$what = (string) ($_POST["key"] ?? "");
		if (!preg_match('/^(address|net:[0-9A-Fa-f.:\/]{2,50}|site:[A-Za-z0-9._-]{1,64}|browser:[A-Za-z0-9._-]{1,64}:[0-9a-f-]{36})$/', $what)) {
			sd_out(["error" => "Pick a block to lift."], 400);
		}
		$text = sd_run("v-delete-block-notice-block " . quoteshellarg(substr((string) ($_POST["value"] ?? ""), 0, 60)) . " " . quoteshellarg($what) .
			(($_POST["to"] ?? "") === "allow" ? " allow" : "") . " json", $code);
		$r_ = $code === 0 ? json_decode($text, true) : null;
		if (is_array($r_)) {
			$done = ($what === "address" ? $r_["IP"] . " is unblocked" . ($r_["ALLOWED"] ? " and on the allowlist." : ".") : "The block is lifted.") .
				($r_["BLOCKS"] ? " Something else still blocks it: see below." : "");
		} else {
			$done = "Done.";
		}
	} elseif ($action === "browser-block" || $action === "browser-unblock") {
		// one browser kept from an account's websites, its sign-in or both (v-add-user-browser-block)
		$who = sd_block_owner($sd_user, $_POST["user"] ?? "");
		$vid = strtolower((string) ($_POST["visitor"] ?? ""));
		if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $vid)) {
			sd_out(["error" => "That is not a visitor id."], 400);
		}
		if ($action === "browser-block") {
			// a user blocks only browsers they can see: of their own websites and sign-ins
			if ($sd_user !== "" && !sd_json("v-list-footprint " . quoteshellarg($vid) . " json " . quoteshellarg("for:" . $sd_user))) {
				sd_out(["error" => "No such visitor on your websites."], 404);
			}
			$for = ["7d" => "7", "30d" => "30", "90d" => "90", "for good" => "0"][(string) ($_POST["for"] ?? "")] ?? null;
			$where = (string) ($_POST["where"] ?? "");
			if ($for === null || !in_array($where, ["sites", "signin", "both"], true)) {
				sd_out(["error" => "Pick what the browser is kept from, and for how long."], 400);
			}
			$note = trim(preg_replace("/[^\pL\pN .,:()@_-]+/u", " ", (string) ($_POST["note"] ?? "")));
			$own = (string) ($_SESSION["hcp_fp_visitor"] ?? "") . "," . (function_exists("hcp_fp_cookie") ? hcp_fp_cookie() : "");
			$text = sd_run("v-add-user-browser-block " . quoteshellarg($who) . " " . quoteshellarg($vid) . " " . $where . " " . $for . " " .
				quoteshellarg(mb_substr($note, 0, 60) ?: "from the dashboard") . " " . quoteshellarg(trim($own, ",")), $code);
			$from = ["sites" => "the websites of " . $who, "signin" => "signing in to " . $who, "both" => "the websites of " . $who . " and signing in to it"][$where];
			$done = "This browser is kept from " . $from . ($for === "0" ? "." : " for " . $for . " days.");
		} else {
			$text = sd_run("v-delete-user-browser-block " . quoteshellarg($who) . " " . quoteshellarg($vid), $code);
			$done = "This browser is no longer blocked for " . $who . ".";
		}
	} elseif ($action === "allow") {
		$note = trim(preg_replace("/[^\pL\pN .,:()@_-]+/u", " ", (string) ($_POST["note"] ?? "")));
		$text = sd_run("v-add-crowdsec-allowlist " . quoteshellarg($ip) . " " . quoteshellarg(mb_substr($note, 0, 60) ?: "from the dashboard"), $code);
		$done = $ip . " is on the allowlist: it will not be banned.";
	} elseif ($action === "unallow") {
		$text = sd_run("v-delete-crowdsec-allowlist " . quoteshellarg($ip), $code);
		$done = $ip . " is off the allowlist.";
	} elseif (in_array($action, ["list-upload", "list-replace", "list-delete"], true)) {
		$name = strtolower(trim((string) ($_POST["name"] ?? "")));
		if (!preg_match('/^[a-z0-9][a-z0-9-]{1,39}$/', $name)) {
			sd_out(["error" => "The name is 2 to 40 lowercase letters, digits and dashes, such as my-list."], 400);
		}
		if ($action === "list-delete") {
			$text = sd_run("v-delete-crowdsec-blocklist " . quoteshellarg($name), $code);
			$done = "The blocklist " . $name . " is deleted and its addresses are unblocked.";
		} else {
			$file = $_FILES["file"] ?? null;
			$error = is_array($file) ? (int) ($file["error"] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
			if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
				sd_out(["error" => "The file is larger than the panel takes (" . ini_get("upload_max_filesize") . "). Copy it to the server and add it there: v-add-crowdsec-blocklist " . $name . " /path/to/the/file"], 413);
			}
			if ($error === UPLOAD_ERR_NO_FILE) {
				sd_out(["error" => "Pick the file to upload."], 400);
			}
			if ($error !== UPLOAD_ERR_OK || !is_uploaded_file((string) $file["tmp_name"])) {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			$path = hcp_bl_take($file);
			if ($path === "") {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			if ($action === "list-upload") {
				$note = trim(preg_replace("/[\x00-\x1f\x7f]+/", " ", (string) ($_POST["note"] ?? "")));
				$text = sd_run("v-add-crowdsec-blocklist " . quoteshellarg($name) . " " . quoteshellarg($path) . " " . quoteshellarg(mb_substr($note, 0, 100)), $code);
				$done = "The blocklist " . $name . " is added and its addresses are blocked.";
			} else {
				$text = sd_run("v-change-crowdsec-blocklist " . quoteshellarg($name) . " " . quoteshellarg($path), $code);
				$done = "The file of " . $name . " is replaced.";
			}
			hcp_bl_done($path);
		}
	} elseif (in_array($action, ["passkey-add", "passkey-delete", "passkey-require", "passkey-name"], true)) {
		// passkeys (v-add-user-passkey and the others): an account's sign-in keys on its devices
		$who = $action === "passkey-add" ? (string) $_SESSION["user"] : (string) ($_POST["user"] ?? "");
		$id = (string) ($_POST["id"] ?? "");
		if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who)) {
			sd_out(["error" => "Unknown account."], 400);
		}
		if (in_array($action, ["passkey-delete", "passkey-name"], true) && !preg_match('/^[A-Za-z0-9_-]{16,1400}$/', $id)) {
			sd_out(["error" => "Unknown passkey."], 400);
		}
		if ($action === "passkey-add") {
			$challenge = (string) ($_SESSION["passkey_add_challenge"] ?? "");
			unset($_SESSION["passkey_add_challenge"]);
			$answer = (string) ($_POST["response"] ?? "");
			if ($challenge === "" || $answer === "" || strlen($answer) > 48000) {
				sd_out(["error" => "The page is out of date. Reload it and try again."], 400);
			}
			// the account's password again: a session left open can't add a key of its own
			$fp = tmpfile();
			fwrite($fp, (string) ($_POST["password"] ?? "") . "
");
			$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : "";
			sd_run("v-check-user-password " . quoteshellarg($who) . " " . quoteshellarg(stream_get_meta_data($fp)["uri"]) . " " . quoteshellarg($ip), $ok);
			fclose($fp);
			if ($ok !== 0) {
				sleep(2);
				sd_out(["error" => "That is not the password of " . $who . "."], 403);
			}
			// what footprints know of this device: its type, model and system
			$device = "";
			if (function_exists("hcp_fp_cookie") && hcp_fp_cookie() !== "") {
				$fpdata = json_decode(sd_run("v-list-footprint " . quoteshellarg(hcp_fp_cookie()) . " json", $fpcode), true);
				$device = $fpcode === 0 && is_array($fpdata) ? (string) ($fpdata[0]["DEVICE"]["LABEL"] ?? "") : "";
			}
			$name = trim(preg_replace("/[ -<>]+/", " ", (string) ($_POST["name"] ?? "")));
			$text = sd_run("v-add-user-passkey " . quoteshellarg($who) . " " . quoteshellarg($challenge) . " " . quoteshellarg(base64_encode($answer)) . " " . quoteshellarg(mb_substr($name, 0, 60)) . " " . quoteshellarg(mb_substr($device, 0, 160)), $code);
			$done = "The passkey on this device is added to " . $who . ".";
		} elseif ($action === "passkey-delete") {
			$text = sd_run("v-delete-user-passkey " . quoteshellarg($who) . " " . quoteshellarg($id), $code);
			$done = "The passkey is removed: that device can no longer sign in with it.";
		} elseif ($action === "passkey-name") {
			$name = trim(preg_replace("/[ -<>]+/", " ", (string) ($_POST["name"] ?? "")));
			$text = sd_run("v-change-user-passkey " . quoteshellarg($who) . " name " . quoteshellarg($id) . " " . quoteshellarg(mb_substr($name, 0, 60)), $code);
			$done = "Renamed.";
		} else {
			$to = ($_POST["to"] ?? "") === "require" ? "require" : "offer";
			$text = sd_run("v-change-user-passkey " . quoteshellarg($who) . " " . $to, $code);
			$done = $to === "require" ? $who . " now signs in only with a passkey." : $who . " can sign in with a passkey or a code.";
		}
	} elseif ($action === "trust-delete") {
		// a trusted device (v-delete-footprint-trust): its next sign-in asks for the second factor again
		$who = (string) ($_POST["user"] ?? "");
		$id = (string) ($_POST["id"] ?? "");
		if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who) || !preg_match('/^([0-9a-f]{16}|all)$/', $id)) {
			sd_out(["error" => "Unknown trusted device."], 400);
		}
		$text = sd_run("v-delete-footprint-trust " . quoteshellarg($who) . " " . quoteshellarg($id), $code);
		$done = $id === "all" ? "Every trusted browser of " . $who . " asks for a code again." : "That browser asks for a code again at its next sign-in.";
	} elseif (in_array($action, ["device-code", "device-delete"], true)) {
		// the computer check (v-add-user-device-code, v-delete-user-device): a one-time code to
		// register a computer to an account, or a registered computer removed
		$who = (string) ($_POST["user"] ?? "");
		if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who)) {
			sd_out(["error" => "Unknown account."], 400);
		}
		if ($action === "device-code") {
			// the browser asking, when the computer is for its own account: the computer gets linked to it
			$cookie = $who === (string) $_SESSION["user"] && function_exists("hcp_fp_cookie") ? (string) hcp_fp_cookie() : "";
			$data = sd_json("v-add-user-device-code " . quoteshellarg($who) . " json " . quoteshellarg($cookie));
			sd_out(["ok" => "A code for " . $who . " is ready.", "CODE" => $data]);
		}
		$id = (string) ($_POST["id"] ?? "");
		if (!preg_match('/^[0-9a-f]{16}$/', $id)) {
			sd_out(["error" => "Unknown computer."], 400);
		}
		$text = sd_run("v-delete-user-device " . quoteshellarg($who) . " " . quoteshellarg($id), $code);
		$done = "The computer is removed: it can no longer check in.";
	} elseif (str_starts_with($action, "patch-")) {
		// the update manager (v-change-sys-patches): settings, rings, the hold, the server's packages
		if (!is_file("/usr/local/hestia/bin/v-change-sys-patches")) {
			sd_out(["error" => "The update manager is not installed."], 404);
		}
		$actor = (string) $_SESSION["user"];
		$value = trim(preg_replace("/[\\x00-\\x1f<>]+/", " ", (string) ($_POST["value"] ?? "")));
		// the password again for what puts packages in or changes when updates go to every device
		if (in_array($action, ["patch-setting", "patch-hold", "patch-release", "patch-server-now", "patch-kit-install"], true)) {
			$fp = tmpfile();
			fwrite($fp, (string) ($_POST["password"] ?? "") . "\n");
			$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : "";
			sd_run("v-check-user-password " . quoteshellarg($actor) . " " . quoteshellarg(stream_get_meta_data($fp)["uri"]) . " " . quoteshellarg($ip), $ok);
			fclose($fp);
			if ($ok !== 0) {
				sleep(2);
				sd_out(["error" => "That is not the password of " . $actor . "."], 403);
			}
		}
		$pkg = '/^[a-z0-9][a-z0-9.+\-]{0,80}$/';
		if ($action === "patch-setting") {
			$key = (string) ($_POST["key"] ?? "");
			if (!preg_match('/^[A-Z_]{3,24}$/', $key) || !preg_match('/^[a-z0-9]{0,6}$/', $value)) {
				sd_out(["error" => "Unknown setting."], 400);
			}
			$text = sd_run("v-change-sys-patches setting " . quoteshellarg($key) . " " . quoteshellarg($value) . " " . quoteshellarg($actor), $code);
			$done = "Saved. Devices take it at their next check-in.";
		} elseif ($action === "patch-ring") {
			$id = (string) ($_POST["id"] ?? "");
			if (!preg_match('/^[0-9a-f]{16}$/', $id) || !in_array($value, ["test", "everyone"], true)) {
				sd_out(["error" => "Pick a device and a ring."], 400);
			}
			$text = sd_run("v-change-sys-patches ring " . quoteshellarg($id) . " " . quoteshellarg($value) . " " . quoteshellarg($actor), $code);
			$done = $value === "test" ? "The device is in the test ring: it takes updates first." : "The device takes updates with everyone.";
		} elseif ($action === "patch-hold") {
			if (!preg_match('/^[0-9]{1,2}$/', $value)) {
				sd_out(["error" => "Pick how many days."], 400);
			}
			$text = sd_run("v-change-sys-patches hold " . quoteshellarg($value) . " " . quoteshellarg($actor), $code);
			$done = "Updates are held for everyone but the test ring.";
		} elseif ($action === "patch-release") {
			$text = sd_run("v-change-sys-patches release " . quoteshellarg($actor), $code);
			$done = "The hold is over: updates go on.";
		} elseif ($action === "patch-scan") {
			$text = sd_run("v-change-sys-patches server-scan", $code);
			$done = "The server's packages are looked at again.";
		} elseif ($action === "patch-kit-check") {
			$text = sd_run("v-change-sys-patches kit-check", $code);
			$done = "Looked again at HestiaCP and the fork.";
		} elseif ($action === "patch-kit-install") {
			$replace = ($_POST["replace"] ?? "") === "yes" ? "replace" : "keep";
			if (!preg_match('/^[0-9a-f]{40}$/', $value)) {
				sd_out(["error" => "Pick a commit."], 400);
			}
			$text = sd_run("v-change-sys-patches kit-install " . quoteshellarg($value) . " " . $replace . " " . quoteshellarg($actor), $code);
			$done = "The kit is going in. This page shows when it is over; if its check fails, the kit before comes back.";
		} elseif ($action === "patch-server-now") {
			$names = array_filter(explode(",", $value));
			if (!in_array($value, ["security", "all"], true) && (!$names || count($names) > 200 || array_filter($names, fn($n) => !preg_match($pkg, $n)))) {
				sd_out(["error" => "Pick what to put in."], 400);
			}
			$text = sd_run("v-change-sys-patches server-now " . quoteshellarg($value) . " " . quoteshellarg($actor), $code);
			$done = "The packages are going in. This page shows when it is over; services that stop are started again.";
		} else {
			if (!preg_match($pkg, $value)) {
				sd_out(["error" => "That is not a package name."], 400);
			}
			$text = sd_run("v-change-sys-patches " . ($action === "patch-server-hold" ? "server-hold " : "server-unhold ") . quoteshellarg($value) . " " . quoteshellarg($actor), $code);
			$done = $action === "patch-server-hold" ? $value . " is held: it stays as it is, Ubuntu's automatic updates included." : $value . " is no longer held.";
		}
	} elseif (str_starts_with($action, "mdm-")) {
		// devices (v-change-mdm-device and the others): enrollment codes, names, lost and retired,
		// and the device policy
		$actor = (string) $_SESSION["user"];
		$manage = $sd_user === "" || $sd_can("mdm_manage");
		$who = (string) ($_POST["user"] ?? "");
		$id = (string) ($_POST["id"] ?? "");
		$value = trim(preg_replace("/[\\x00-\\x1f<>]+/", " ", (string) ($_POST["value"] ?? "")));
		$no_account = ["mdm-admin-approve", "mdm-admin-refuse", "mdm-admin-end", "mdm-policy", "mdm-policy-preview", "mdm-android-signup", "mdm-android-sync", "mdm-windows-on", "mdm-windows-off", "mdm-windows-rules", "mdm-report-schedule", "mdm-report-send",
			"mdm-apple-request", "mdm-apple-file", "mdm-apple-cert", "mdm-apple-on", "mdm-apple-off", "mdm-apple-rules", "mdm-apple-sync",
			"mdm-apk-add", "mdm-apk-delete", "mdm-asset-settings", "mdm-fw-add", "mdm-fw-change", "mdm-fw-on", "mdm-fw-off", "mdm-fw-delete", "mdm-drive-add", "mdm-drive-delete"];
		if (!in_array($action, $no_account, true) && !preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who)) {
			sd_out(["error" => "Unknown account."], 400);
		}
		if (!in_array($action, ["mdm-code", "mdm-android-token", "mdm-enrollment", ...$no_account], true) && !preg_match('/^[0-9a-f]{16}$/', $id)) {
			sd_out(["error" => "Unknown device."], 400);
		}
		// the password again for what opens access or changes the rules: a session left open can't
		if (in_array($action, ["mdm-admin-approve", "mdm-policy", "mdm-found", "mdm-compromised", "mdm-retire", "mdm-allow-root", "mdm-wipe", "mdm-android-signup", "mdm-windows-on", "mdm-windows-off", "mdm-windows-rules", "mdm-remote", "mdm-locate", "mdm-track", "mdm-logs",
			"mdm-watch", "mdm-install", "mdm-remove", "mdm-signout", "mdm-updates-code", "mdm-desktop-code", "mdm-agent-code", "mdm-agent-module",
			"mdm-fw-add", "mdm-fw-change", "mdm-fw-on", "mdm-fw-off", "mdm-fw-delete", "mdm-usb", "mdm-drive-add", "mdm-drive-delete",
			"mdm-apple-request", "mdm-apple-cert", "mdm-apple-on", "mdm-apple-off", "mdm-apple-rules"], true)) {
			$fp = tmpfile();
			fwrite($fp, (string) ($_POST["password"] ?? "") . "\n");
			$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : "";
			sd_run("v-check-user-password " . quoteshellarg($actor) . " " . quoteshellarg(stream_get_meta_data($fp)["uri"]) . " " . quoteshellarg($ip), $ok);
			fclose($fp);
			if ($ok !== 0) {
				sleep(2);
				sd_out(["error" => "That is not the password of " . $actor . "."], 403);
			}
		}
		// temporary admin rights on a PC (v-change-mdm-admin): approve (the password again: it gives admin
		// rights), refuse, or end sooner
		if (in_array($action, ["mdm-admin-approve", "mdm-admin-refuse", "mdm-admin-end"], true)) {
			if (!is_file("/usr/local/hestia/bin/v-change-mdm-admin")) {
				sd_out(["error" => "Admin rights are not installed."], 404);
			}
			$rid = (string) ($_POST["request"] ?? "");
			if (!preg_match('/^\d{1,9}$/', $rid)) {
				sd_out(["error" => "Unknown request."], 400);
			}
			if ($action === "mdm-admin-approve" && !in_array($value, ["15", "30", "60", "120"], true)) {
				sd_out(["error" => "Pick for how long."], 400);
			}
			$cmd = ["mdm-admin-approve" => "approve " . quoteshellarg($rid) . " " . quoteshellarg($value), "mdm-admin-refuse" => "refuse " . quoteshellarg($rid), "mdm-admin-end" => "end " . quoteshellarg($rid)][$action];
			$text = sd_run("v-change-mdm-admin " . $cmd . " " . quoteshellarg($actor) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			sd_out(["ok" => ["mdm-admin-approve" => "Approved. The PC gives it within a minute and takes it back when the time is up.", "mdm-admin-refuse" => "Refused. They are told on the PC.", "mdm-admin-end" => "Ended. The PC takes it back within a minute."][$action], "ADMIN" => $data]);
		}
		// the device report by email (v-check-mdm-report): how often, or one now
		if ($action === "mdm-report-schedule" || $action === "mdm-report-send") {
			if (!is_file("/usr/local/hestia/bin/v-check-mdm-report")) {
				sd_out(["error" => "The device report is not installed."], 404);
			}
			if ($action === "mdm-report-schedule" && !in_array($value, ["off", "weekly", "monthly"], true)) {
				sd_out(["error" => "How often is off, weekly or monthly."], 400);
			}
			$text = sd_run("v-check-mdm-report " . ($action === "mdm-report-send" ? "now" : quoteshellarg($value) . " " . quoteshellarg($actor)), $code);
			if ($code !== 0) {
				sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work."], 422);
			}
			sd_out(["ok" => $action === "mdm-report-send" ? "The report was " . trim($text) . "." : ($value === "off" ? "The report is no longer mailed." : "The report will be mailed " . $value . ".")]);
		}
		// watching a phone live: the places since the last look, and the watch kept going
		if ($action === "mdm-live") {
			session_write_close();
			$text = sd_run("v-list-mdm-device-places " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . max(0, (int) ($_POST["since"] ?? 0)) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => "", "LIVE" => $data]);
			}
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		// an app kept to put on managed phones (v-add-mdm-apk), and taking one away
		if ($action === "mdm-apk-add" || $action === "mdm-apk-delete") {
			if (!is_file("/usr/local/hestia/bin/v-add-mdm-apk")) {
				sd_out(["error" => "Putting apps on phones is not installed."], 404);
			}
			if ($action === "mdm-apk-delete") {
				if (!preg_match('/^[0-9a-f]{64}$/', $value)) {
					sd_out(["error" => "Unknown app."], 400);
				}
				$text = sd_run("v-delete-mdm-apk " . quoteshellarg($value), $code);
				if ($code !== 0) {
					sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
				}
				sd_out(["ok" => "The app is no longer kept here. Phones that have it keep it."]);
			}
			$file = $_FILES["file"] ?? null;
			$error = is_array($file) ? (int) ($file["error"] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
			if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
				sd_out(["error" => "The file is larger than the panel takes (" . ini_get("upload_max_filesize") . "). Copy it to the server and add it there: v-add-mdm-apk /path/to/the/app.apk"], 413);
			}
			if ($error === UPLOAD_ERR_NO_FILE) {
				sd_out(["error" => "Pick the app's .apk file."], 400);
			}
			if ($error !== UPLOAD_ERR_OK || !is_uploaded_file((string) $file["tmp_name"])) {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			$path = hcp_bl_take($file);
			if ($path === "") {
				sd_out(["error" => "The file did not arrive. Try again."], 400);
			}
			$text = sd_run("v-add-mdm-apk " . quoteshellarg($path) . " " . quoteshellarg($actor) . " " . quoteshellarg(mb_substr($value, 0, 80)) . " json", $code);
			hcp_bl_done($path);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			sd_out(["ok" => $data["LABEL"] . " " . $data["VERSION"] . " is kept. Install it on a phone from its Apps tab.", "APK" => $data]);
		}
		// what a managed phone logged: its security log and the servers its apps reached (v-list-mdm-device-logs)
		if ($action === "mdm-logs") {
			if (!is_file("/usr/local/hestia/bin/v-list-mdm-device-logs")) {
				sd_out(["error" => "The logs are not installed."], 404);
			}
			$text = sd_run("v-list-mdm-device-logs " . quoteshellarg($who) . " " . quoteshellarg($id) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => "", "LOGS" => $data]);
			}
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		// the apps on a managed phone, or the programs on a computer (v-list-mdm-device-apps)
		if ($action === "mdm-apps") {
			if (!is_file("/usr/local/hestia/bin/v-list-mdm-device-apps")) {
				sd_out(["error" => "The list of apps is not installed."], 404);
			}
			$text = sd_run("v-list-mdm-device-apps " . quoteshellarg($who) . " " . quoteshellarg($id) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => "", "APPS" => $data]);
			}
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		// program updates on a Windows PC (v-list-mdm-updates, v-change-mdm-updates): what waits on it, a
		// one-time code that sets it up, and what a person asks for
		if (str_starts_with($action, "mdm-updates")) {
			if (!is_file("/usr/local/hestia/bin/v-change-mdm-updates")) {
				sd_out(["error" => "Program updates are not installed."], 404);
			}
			$what = substr($action, 12);
			$pc = quoteshellarg($who) . " " . quoteshellarg($id);
			if (in_array($what, ["order", "cancel", "never", "allow"], true) && !preg_match('/^[A-Za-z0-9][A-Za-z0-9.+_\-]{0,127}$/', $value)) {
				sd_out(["error" => "Unknown program."], 400);
			}
			$cmd = [
				"" => "v-list-mdm-updates " . $pc,
				"code" => "v-change-mdm-updates code " . $pc . " " . quoteshellarg($actor),
				"order" => "v-change-mdm-updates order " . $pc . " " . quoteshellarg($value) . " " . quoteshellarg($actor),
				"cancel" => "v-change-mdm-updates cancel " . $pc . " " . quoteshellarg($value),
				"never" => "v-change-mdm-updates never " . quoteshellarg($value) . " " . quoteshellarg($actor),
				"allow" => "v-change-mdm-updates allow " . quoteshellarg($value) . " " . quoteshellarg($actor),
				"remove" => "v-change-mdm-updates remove " . $pc . " " . quoteshellarg($actor),
			][$what] ?? "";
			$text = $cmd === "" ? "" : sd_run($cmd . " json", $code);
			$data = $cmd !== "" && $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			$done = [
				"" => "",
				"code" => "The command for this PC is ready.",
				"order" => "Asked for: it goes in at the PC's next call, within the hour.",
				"cancel" => "Taken back.",
				"never" => "Left as it is, on every PC.",
				"allow" => "Updated again, on every PC.",
				"remove" => "The PC takes the updater off itself at its next call, within the hour.",
			][$what];
			sd_out(["ok" => $done, "UPDATES" => $data]);
		}
		// a PC's antivirus (v-list-mdm-antivirus, v-change-mdm-antivirus): how it stands, a scan asked of
		// it, and a threat marked as dealt with
		if (str_starts_with($action, "mdm-antivirus")) {
			if (!is_file("/usr/local/hestia/bin/v-change-mdm-antivirus")) {
				sd_out(["error" => "Antivirus management is not installed."], 404);
			}
			$what = (string) substr($action, 14);
			$pc = quoteshellarg($who) . " " . quoteshellarg($id);
			if (($what === "scan" && !in_array($value, ["quick", "full", "update"], true)) || ($what === "handled" && !preg_match('/^[0-9A-Za-z{}-]{1,64}$/', $value))) {
				sd_out(["error" => "That is not something to ask for."], 400);
			}
			$cmd = [
				"" => "v-list-mdm-antivirus " . $pc,
				"scan" => "v-change-mdm-antivirus scan " . $pc . " " . quoteshellarg($value) . " " . quoteshellarg($actor),
				"handled" => "v-change-mdm-antivirus handled " . $pc . " " . quoteshellarg($value) . " " . quoteshellarg($actor),
			][$what] ?? "";
			$text = $cmd === "" ? "" : sd_run($cmd . " json", $code);
			$data = $cmd !== "" && $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			sd_out($what === "" ? ["ok" => "", "ANTIVIRUS" => $data] : ["ok" => (string) ($data["ok"] ?? "Done.")]);
		}
		// the agent on a Windows PC (v-list-mdm-agent, v-change-mdm-agent): how it stands, a one-time code
		// that sets it up, its modules switched on and off, and taking it off
		if (str_starts_with($action, "mdm-agent")) {
			if (!is_file("/usr/local/hestia/bin/v-change-mdm-agent")) {
				sd_out(["error" => "The agent is not installed."], 404);
			}
			$what = substr($action, 10);
			$pc = quoteshellarg($who) . " " . quoteshellarg($id);
			$part = explode(":", $value) + ["", ""];
			if ($what === "module" && (!preg_match('/^[a-z]{2,20}$/', $part[0]) || !in_array($part[1], ["on", "off"], true))) {
				sd_out(["error" => "Unknown module."], 400);
			}
			$cmd = [
				"" => "v-list-mdm-agent " . $pc,
				"code" => "v-change-mdm-agent code " . $pc . " " . quoteshellarg($actor),
				"module" => "v-change-mdm-agent module " . $pc . " " . quoteshellarg($part[0]) . " " . quoteshellarg($part[1]) . " " . quoteshellarg($actor),
				"remove" => "v-change-mdm-agent remove " . $pc . " " . quoteshellarg($actor),
			][$what] ?? "";
			$text = $cmd === "" ? "" : sd_run($cmd . " json", $code);
			$data = $cmd !== "" && $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			$done = [
				"" => "",
				"code" => "The command for this PC is ready.",
				"module" => "Switched " . $part[1] . ". The PC follows at its next call, within half an hour.",
				"remove" => "The PC takes the agent and its modules off itself at its next call, within half an hour.",
			][$what];
			sd_out(["ok" => $done, "AGENT" => $data]);
		}
		// remote desktop on a PC or Mac (v-change-mdm-desktop): how it stands, a one-time code that sets
		// it up, and taking it off
		if (str_starts_with($action, "mdm-desktop")) {
			if (!is_file("/usr/local/hestia/bin/v-change-mdm-desktop")) {
				sd_out(["error" => "Remote desktop is not installed."], 404);
			}
			$what = ["mdm-desktop" => "status", "mdm-desktop-code" => "code", "mdm-desktop-remove" => "remove"][$action] ?? "";
			$text = $what === "" ? "" : sd_run("v-change-mdm-desktop " . $what . " " . quoteshellarg($who) . " " . quoteshellarg($id) . ($what === "status" ? "" : " " . quoteshellarg($actor)) . " json", $code);
			$data = $what !== "" && $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			sd_out(["ok" => ["status" => "", "code" => "The command for this computer is ready.", "remove" => "The computer takes the helper off itself, within a minute if it is on."][$what], "DESKTOP" => $data]);
		}
		// a command shell on a PC (v-list-mdm-shell): how it stands, with the sessions there were, and one
		// session with everything that was typed and answered in it
		if ($action === "mdm-shell" || $action === "mdm-shell-session") {
			if (!is_file("/usr/local/hestia/bin/v-list-mdm-shell")) {
				sd_out(["error" => "The command shell is not installed."], 404);
			}
			$n = (string) ($_POST["session"] ?? "");
			if ($action === "mdm-shell-session" && !preg_match('/^\d{1,9}$/', $n)) {
				sd_out(["error" => "Unknown session."], 400);
			}
			$text = sd_run("v-list-mdm-shell " . quoteshellarg($who) . " " . ($action === "mdm-shell" ? quoteshellarg($id) : "session " . quoteshellarg($n)) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data) || ($action === "mdm-shell-session" && ($data["SESSION"]["DEVICE"] ?? "") !== $id)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", is_array($data) ? "No such session." : (string) $text)) ?: "That did not work.")], 422);
			}
			sd_out(["ok" => "", "SHELL" => $data]);
		}
		// remote control of a phone or a computer (v-add-mdm-remote-session): a one-time token for this browser.
		// mode=share is a PC's screen, together with whoever is using it; mode=shell a command shell on a PC
		if ($action === "mdm-remote") {
			if (!is_file("/usr/local/hestia/bin/v-add-mdm-remote-session")) {
				sd_out(["error" => "Remote access is not installed."], 404);
			}
			$text = sd_run("v-add-mdm-remote-session " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($actor) . (in_array($_POST["mode"] ?? "", ["share", "shell"], true) ? " " . $_POST["mode"] : "") . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => isset($data["SPEAKS"]) || ($data["MODE"] ?? "") === "shell" ? "Opening the session." : "Connecting to the phone.", "REMOTE" => $data]);
			}
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		if ($action === "mdm-code") {
			$own = (string) ($_POST["ownership"] ?? "byod");
			$kind = (string) ($_POST["kind"] ?? "");
			if (!in_array($own, ["own", "cope", "byod"], true) || !in_array($kind, ["phone", "tablet", "computer"], true)) {
				sd_out(["error" => "Pick what the device is and whose it is."], 400);
			}
			if (!$manage && ($own !== "byod" || $who !== $actor)) {
				sd_out(["error" => "You can enroll your own personal devices. An administrator enrolls the others."], 422);
			}
			// the browser asking, when the device is for its own account: a computer gets linked to it
			$cookie = $who === $actor && function_exists("hcp_fp_cookie") ? (string) hcp_fp_cookie() : "";
			$data = sd_json("v-add-mdm-device-code " . quoteshellarg($who) . " " . quoteshellarg($own) . " " . quoteshellarg($kind) . " " . quoteshellarg($actor) . " " . quoteshellarg($cookie) . " json");
			sd_out(["ok" => "A code for " . $who . " is ready.", "CODE" => $data]);
		}
		// how an enrollment goes, for a page that can't follow it over the websocket (v-list-mdm-enrollment)
		if ($action === "mdm-enrollment") {
			if (!preg_match('/^[A-Za-z0-9_-]{20,60}$/', $value)) {
				sd_out(["error" => "Unknown enrollment."], 400);
			}
			$text = sd_run("v-list-mdm-enrollment " . quoteshellarg($value) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			sd_out(["ENROLLMENT" => is_array($data) && ($data["USER"] ?? "") === $who ? $data : ["STEP" => "unknown"]]);
		}
		// two records of one device made one, or left as two devices (v-change-mdm-merge)
		if ($action === "mdm-merge" || $action === "mdm-separate") {
			$other = (string) ($_POST["other"] ?? "");
			if (!preg_match('/^[0-9a-f]{16}$/', $other)) {
				sd_out(["error" => "Unknown device."], 400);
			}
			if (!$manage) {
				// their own personal devices; one that belongs to the administrator is the administrator's to merge
				$mine = [];
				foreach ((array) (sd_json("v-list-mdm-devices " . quoteshellarg($who) . " json")["USERS"] ?? []) as $u) {
					foreach ((array) ($u["DEVICES"] ?? []) as $x) {
						$mine[(string) ($x["ID"] ?? "")] = (string) ($x["OWNERSHIP"] ?? "");
					}
				}
				if (($mine[$id] ?? "") !== "byod" || ($mine[$other] ?? "") !== "byod") {
					sd_out(["error" => "One of them belongs to the administrator, who can merge them."], 403);
				}
			}
			$text = sd_run("v-change-mdm-merge " . ($action === "mdm-merge" ? "merge " : "separate ") . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($other) . " " . quoteshellarg($actor) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (!is_array($data)) {
				sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
			}
			sd_out($action === "mdm-merge" ? ["ok" => "It is one record now: #" . (int) ($data["NUMBER"] ?? 0) . ".", "DEVICE" => $data] : ["ok" => "They stay two devices."]);
		}
		// a firewall rule for the organization's Windows PCs (v-change-mdm-firewall), a USB drive that is
		// approved on them (v-change-mdm-usb-drive), or any USB drive on one computer for a while (v-change-mdm-usb)
		if (in_array($action, ["mdm-fw-add", "mdm-fw-change", "mdm-fw-on", "mdm-fw-off", "mdm-fw-delete", "mdm-usb", "mdm-drive-add", "mdm-drive-delete"], true)) {
			if (!is_file("/usr/local/hestia/bin/v-change-mdm-firewall")) {
				sd_out(["error" => "The firewall and USB settings are not installed."], 404);
			}
			$what = substr($action, 7);
			if ($action === "mdm-usb") {
				if (!preg_match('/^\d{1,3}$/', $value)) {
					sd_out(["error" => "Pick for how long."], 400);
				}
				$cmd = "v-change-mdm-usb " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($value);
				$said = $value === "0" ? "Ended: USB drives go back to what the policy says once the computer has heard of it." : "Allowed. A PC hears of it at its next call, a Mac straight away.";
			} elseif ($action === "mdm-drive-delete") {
				$rule = (string) ($_POST["rule"] ?? "");
				if (!preg_match('/^\d{1,9}$/', $rule)) {
					sd_out(["error" => "Unknown drive."], 400);
				}
				$cmd = "v-change-mdm-usb-drive delete " . quoteshellarg($rule);
				$said = "It is off the list. Each PC hears of it at its next call.";
			} elseif ($action === "mdm-drive-add") {
				$fields = json_decode((string) ($_POST["fields"] ?? ""), true);
				if (!is_array($fields) || strlen((string) $_POST["fields"]) > 2000) {
					sd_out(["error" => "That drive can't be read."], 400);
				}
				$cmd = "v-change-mdm-usb-drive add " . quoteshellarg((string) json_encode($fields, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
				$said = "The drive is approved. Each PC hears of it at its next call; plug the drive in again after that.";
			} else {
				$rule = (string) ($_POST["rule"] ?? "");
				$fields = json_decode((string) ($_POST["fields"] ?? ""), true);
				if ($what !== "add" && !preg_match('/^\d{1,9}$/', $rule)) {
					sd_out(["error" => "Unknown rule."], 400);
				}
				if (in_array($what, ["add", "change"], true) && (!is_array($fields) || strlen((string) $_POST["fields"]) > 8000)) {
					sd_out(["error" => "That rule can't be read."], 400);
				}
				$cmd = "v-change-mdm-firewall " . $what . ($what !== "add" ? " " . quoteshellarg($rule) : "") . (is_array($fields) ? " " . quoteshellarg((string) json_encode($fields, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)) : "");
				$said = ["add" => "The rule is made.", "change" => "The rule is saved.", "on" => "The rule is on.", "off" => "The rule is off.", "delete" => "The rule is deleted."][$what] . " Each PC hears of it at its next call.";
			}
			$text = sd_run($cmd . " " . quoteshellarg($actor) . " json", $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => $said, "CONTROL" => $data]);
			}
			sd_out(["error" => ucfirst(trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work.")], 422);
		}
		// Windows PCs under management (v-change-sys-mdm-windows): letting PCs enroll, or not
		if (str_starts_with($action, "mdm-windows-")) {
			if (!is_file("/usr/local/hestia/bin/v-change-sys-mdm-windows")) {
				sd_out(["error" => "Windows management is not installed."], 404);
			}
			if ($action === "mdm-windows-rules") {
				// which PCs are held to the policy: none, one picked PC, or all
				$to = (string) ($_POST["to"] ?? "");
				if (!in_array($to, ["off", "all"], true) && !preg_match('/^[0-9a-f]{16}$/', $to)) {
					sd_out(["error" => "Pick who gets the rules."], 400);
				}
				$text = sd_run("v-change-sys-mdm-windows rules " . quoteshellarg($to) . " json", $code);
				$said = $to === "off" ? "No PC is given rules now. Each takes back what it can at its next call." : ($to === "all" ? "Every managed PC gets the rules at its next call." : "That PC gets the rules at its next call.");
			} else {
				$to = $action === "mdm-windows-on" ? "on" : "off";
				$text = sd_run("v-change-sys-mdm-windows " . $to . " json", $code);
				$said = $to === "on" ? "Windows PCs can enroll now." : "Windows management is off.";
			}
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => $said, "WINDOWS" => $data]);
			}
			sd_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work."], 422);
		}
		// iPhones, iPads and Macs under management (v-change-sys-mdm-apple): getting the push
		// certificate step by step, letting devices enroll, and the passcode rule
		if (str_starts_with($action, "mdm-apple-")) {
			if (!is_file("/usr/local/hestia/bin/v-change-sys-mdm-apple")) {
				sd_out(["error" => "Apple management is not installed."], 404);
			}
			$step = substr($action, 10);
			$file = null;
			if ($step === "request") {
				$email = trim((string) ($_POST["email"] ?? ""));
				$country = strtoupper(trim((string) ($_POST["country"] ?? "US")));
				if (!filter_var($email, FILTER_VALIDATE_EMAIL) || !preg_match('/^[A-Z]{2}$/', $country)) {
					sd_out(["error" => "An email address and a two-letter country code, please."], 400);
				}
				$cmd = "request " . quoteshellarg($email) . " " . quoteshellarg($country) . (($_POST["renew"] ?? "") === "yes" ? " renew" : "");
				$said = "The request is made. Next: download it and have it signed at mdmcert.download.";
			} elseif ($step === "cert") {
				$text = (string) ($_POST["file"] ?? "");
				if ($text === "" || strlen($text) > 4194304) {
					sd_out(["error" => "Choose the file first."], 400);
				}
				$file = tmpfile();
				fwrite($file, !str_contains($text, "BEGIN") ? (string) base64_decode($text) : $text);
				$cmd = "cert " . quoteshellarg(stream_get_meta_data($file)["uri"]) . (($_POST["force"] ?? "") === "yes" ? " force" : "");
				$said = "The push certificate is in. iPhones, iPads and Macs can enroll now.";
			} elseif ($step === "file") {
				$text = sd_run("v-change-sys-mdm-apple upload-file", $code);
				if ($code !== 0) {
					sd_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", $text)) ?: "There is no request yet."], 422);
				}
				sd_out(["FILE" => base64_encode($text)]);
			} elseif ($step === "rules") {
				$to = (string) ($_POST["to"] ?? "");
				if (!in_array($to, ["off", "all"], true)) {
					sd_out(["error" => "Off or all."], 400);
				}
				$cmd = "rules " . $to;
				$said = $to === "all" ? "The organization's own and handed-out Apple devices are asked for a passcode now." : "The passcode rule is taken back.";
			} elseif (in_array($step, ["on", "off", "sync"], true)) {
				$cmd = $step === "sync" ? "sync now" : $step;
				$said = ["on" => "iPhones, iPads and Macs can enroll now.", "off" => "Apple management is off.",
					"sync" => "Every enrolled Apple device was asked to report again."][$step];
			} else {
				sd_out(["error" => "Unknown step."], 400);
			}
			$text = sd_run("v-change-sys-mdm-apple " . $cmd . " json", $code);
			if ($file) {
				fclose($file);
			}
			if ($code === 0) {
				$data = sd_run("v-change-sys-mdm-apple status json", $c2);
				sd_out(["ok" => $said, "APPLE" => json_decode($data, true) ?: []]);
			}
			sd_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work."], 422);
		}
		// Android phones under management (v-change-sys-mdm-android): setting it up, fetching what
		// the phones reported, and the token a phone enrolls with
		if (str_starts_with($action, "mdm-android-")) {
			if (!is_file("/usr/local/hestia/bin/v-change-sys-mdm-android")) {
				sd_out(["error" => "Android management is not installed."], 404);
			}
			if ($action === "mdm-android-signup") {
				$host = strtolower((string) ($_SERVER["HTTP_HOST"] ?? ""));
				if (!preg_match('/^[a-z0-9.-]+(:\d{1,5})?$/', $host)) {
					sd_out(["error" => "This address can't be used to come back to."], 400);
				}
				$line = "v-change-sys-mdm-android signup " . quoteshellarg("https://" . $host . "/mdm/?android=back") . " json";
				$said = "The sign-up page is ready.";
			} elseif ($action === "mdm-android-sync") {
				$line = "v-change-sys-mdm-android sync json";
				$said = "Fetched what the devices reported.";
			} else {
				$own = (string) ($_POST["ownership"] ?? "byod");
				$kind = (string) ($_POST["kind"] ?? "");
				$mode = (string) ($_POST["mode"] ?? "profile");
				if (!in_array($own, ["own", "cope", "byod"], true) || !in_array($kind, ["phone", "tablet"], true) || !in_array($mode, ["profile", "full"], true)) {
					sd_out(["error" => "Pick what the device is and whose it is."], 400);
				}
				if (!$manage && ($own !== "byod" || $who !== $actor || $mode !== "profile")) {
					sd_out(["error" => "You can enroll your own personal devices. An administrator enrolls the others."], 422);
				}
				$line = "v-change-sys-mdm-android token " . quoteshellarg($who) . " " . quoteshellarg($own) . " " . quoteshellarg($kind) . " " . quoteshellarg($mode) . " " . quoteshellarg($actor) . " json";
				$said = "A token for " . $who . " is ready.";
			}
			$text = sd_run($line, $code);
			$data = $code === 0 ? json_decode($text, true) : null;
			if (is_array($data)) {
				sd_out(["ok" => $said, "ANDROID" => $data]);
			}
			sd_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work."], 422);
		}
		if ($action === "mdm-policy" || $action === "mdm-policy-preview") {
			$changes = json_decode((string) ($_POST["changes"] ?? ""), true);
			if (!is_array($changes) || !$changes || count($changes) > 60) {
				sd_out(["error" => "Nothing to change."], 400);
			}
			foreach ($changes as $c) {
				if (
					!is_array($c) || count($c) !== 3 ||
					!is_string($c[0]) || !preg_match('/^((apple|mac|android|windows|other|all):)?(own|cope|byod|all)$/', $c[0]) ||
					!is_string($c[1]) || !preg_match('/^[A-Z_]{3,20}(\.[a-z]{3,8})?$/', $c[1]) ||
					!is_string($c[2]) || !preg_match('/^[A-Za-z0-9.]{0,24}$/', $c[2])
				) {
					sd_out(["error" => "That setting can't be read."], 400);
				}
			}
			if ($action === "mdm-policy-preview") {
				// who would be refused with these changes; nothing is saved
				$text = sd_run("v-change-mdm-policy preview " . quoteshellarg((string) json_encode($changes)) . " json", $code);
				$data = $code === 0 ? json_decode($text, true) : null;
				if (!is_array($data)) {
					sd_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work."], 422);
				}
				// a role that sees only its own devices is not shown other people's
				if ($sd_user !== "" && !$sd_can("mdm_all")) {
					foreach (["NOW", "LATER"] as $k) {
						$data[$k] = array_values(array_filter($data[$k] ?? [], fn($r) => ($r["USER"] ?? "") === $sd_user));
					}
				}
				sd_out(["ok" => "", "PREVIEW" => $data]);
			}
			// every change is tried first, so that a bad one does not leave half a policy saved
			$text = sd_run("v-change-mdm-policy preview " . quoteshellarg((string) json_encode($changes)) . " json", $code);
			if ($code !== 0) {
				sd_out(["error" => trim((string) preg_replace('/^Error:\s*/', "", (string) $text)) ?: "That did not work."], 422);
			}
			foreach ($changes as $c) {
				$text = sd_run("v-change-mdm-policy " . quoteshellarg($c[0]) . " " . quoteshellarg($c[1]) . " " . quoteshellarg($c[2]) . " " . quoteshellarg($actor), $code);
				if ($code !== 0) {
					break;
				}
			}
			if ($code === 0) {
				// the management services hold the devices to the same rules; a fault there is noted, not fatal
				sd_run("v-change-mdm-policy push " . quoteshellarg($actor), $pushed);
			}
			$done = $code === 0 && ($pushed ?? 0) !== 0
				? "The device policy is saved, but it could not be given to Android management: see Activity."
				: "The device policy is saved.";
		} elseif ($action === "mdm-asset") {
			// the asset record: a JSON object of fields, checked again by the command
			$fields = json_decode((string) ($_POST["fields"] ?? ""), true);
			if (!is_array($fields) || !$fields || count($fields) > 20) {
				sd_out(["error" => "Nothing to save."], 400);
			}
			foreach ($fields as $k => $v) {
				if (!is_string($k) || !preg_match('/^[a-z_]{2,20}$/', $k) || !(is_string($v) || is_numeric($v) || $v === null)) {
					sd_out(["error" => "That is not an asset field."], 400);
				}
				$fields[$k] = mb_substr(preg_replace("/[\\x00-\\x09\\x0b-\\x1f<>]+/", " ", (string) $v), 0, 1000);
			}
			$text = sd_run("v-change-mdm-asset " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg(json_encode($fields)) . " " . quoteshellarg($actor), $code);
			$done = "The asset record is saved.";
		} elseif (in_array($action, ["mdm-checkout", "mdm-checkin", "mdm-audit", "mdm-repair-add", "mdm-repair-change", "mdm-repair-delete", "mdm-asset-settings"], true)) {
			// check-out, check-in, audits, repairs and the asset settings: a JSON object of fields,
			// checked again by the command
			$fields = $action === "mdm-repair-delete" ? [] : json_decode((string) ($_POST["fields"] ?? "{}"), true);
			if (!is_array($fields) || count($fields) > 20) {
				sd_out(["error" => "Nothing to save."], 400);
			}
			foreach ($fields as $k => $v) {
				if (!is_string($k) || !preg_match('/^[a-z_]{2,20}$/', $k) || !(is_string($v) || is_numeric($v) || is_bool($v) || $v === null)) {
					sd_out(["error" => "That is not a field it has."], 400);
				}
				$long = $k === "notes" || $k === "accept_terms";
				$fields[$k] = mb_substr(preg_replace($long ? "/[\\x00-\\x09\\x0b-\\x1f<>]+/" : "/[\\x00-\\x1f<>]+/", " ", is_bool($v) ? ($v ? "yes" : "") : (string) $v), 0, $k === "accept_terms" ? 4000 : 1000);
			}
			$rid = (string) ($_POST["repair"] ?? "");
			if (str_starts_with($action, "mdm-repair-") && $action !== "mdm-repair-add" && !preg_match('/^\d{1,9}$/', $rid)) {
				sd_out(["error" => "Unknown repair record."], 400);
			}
			$json = quoteshellarg(json_encode($fields ?: new stdClass()));
			$cmd = [
				"mdm-checkout" => "v-add-mdm-asset-checkout " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . $json,
				"mdm-checkin" => "v-add-mdm-asset-checkin " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . $json,
				"mdm-audit" => "v-add-mdm-asset-audit " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . $json,
				"mdm-repair-add" => "v-add-mdm-asset-repair " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . $json,
				"mdm-repair-change" => "v-change-mdm-asset-repair " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($rid) . " " . $json,
				"mdm-repair-delete" => "v-delete-mdm-asset-repair " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($rid),
				"mdm-asset-settings" => "v-change-mdm-asset-settings " . $json,
			][$action];
			$text = sd_run($cmd . " " . quoteshellarg($actor) . " json", $code);
			$r = $code === 0 ? json_decode($text, true) : null;
			if ($code === 0 && is_array($r)) {
				$said = [
					"mdm-checkout" => "Checked out.", "mdm-checkin" => "Checked in.", "mdm-audit" => "The audit is recorded.",
					"mdm-repair-add" => "The record is added.", "mdm-repair-change" => "The record is saved.", "mdm-repair-delete" => "The record is deleted.",
					"mdm-asset-settings" => "The asset settings are saved.",
				][$action];
				// the acceptance link is shown once: only its fingerprint is kept
				$out = ["ok" => $said];
				if (!empty($r["LINK"]) && preg_match('/^[A-Za-z0-9_-]{40,60}$/', (string) $r["LINK"])) {
					$out["LINK"] = (string) $r["LINK"];
					$out["DAYS"] = (int) ($r["DAYS"] ?? 30);
				}
				sd_out($out);
			}
			$done = "";
		} elseif ($action === "mdm-delete") {
			$text = sd_run("v-delete-mdm-device " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($actor), $code);
			$done = "The record is deleted.";
		} else {
			$what = [
				"mdm-name" => "name", "mdm-maker" => "maker", "mdm-model" => "model", "mdm-note" => "note", "mdm-imei" => "imei", "mdm-ownership" => "ownership", "mdm-rooted" => "rooted",
				"mdm-allow-root" => "allow-root", "mdm-lost" => "lost", "mdm-found" => "found", "mdm-retire" => "retire",
				"mdm-lock" => "lock", "mdm-wipe" => "wipe", "mdm-compromised" => "compromised", "mdm-restart" => "restart", "mdm-unmanage" => "unmanage", "mdm-locate" => "locate", "mdm-track" => "track",
				"mdm-watch" => "watch", "mdm-watch-stop" => "watch", "mdm-install" => "install", "mdm-remove" => "remove", "mdm-signout" => "signout",
			][$action] ?? "";
			if ($action === "mdm-watch-stop") {
				$value = "0";
			}
			if ($what === "") {
				sd_out(["error" => "Unknown action."], 400);
			}
			$text = sd_run("v-change-mdm-device " . quoteshellarg($who) . " " . quoteshellarg($id) . " " . quoteshellarg($what) . " " . quoteshellarg(mb_substr($value, 0, 300)) . " " . quoteshellarg($actor), $code);
			$done = [
				"name" => "Renamed.", "note" => "The note is saved.", "imei" => $value === "" ? "The IMEI is removed." : "The IMEI is saved.", "ownership" => "Changed.", "rooted" => "Set.",
				"allow-root" => $value === "yes" ? "This device is allowed although rooted." : "This device is no longer allowed if rooted.",
				"lost" => "Marked lost: its access is taken away." . ($value === "nowatch" ? "" : " It is on the watch list: if it is used again it is signed out and you are told."),
				"found" => "Marked found, and off the watch list. Its passkeys, trusted browser and sign-in certificate have to be added again.",
				"signout" => $value === "yes" ? "It is on the watch list: if it is used again it is signed out and you are told." : "Stopped watching it.",
				"retire" => "Retired: its access is taken away and its record kept.",
				"maker" => "Saved.", "model" => "Saved.", "lock" => "Its screen is locked.",
				"compromised" => $value === "yes" ? "Marked compromised: its access is taken away and its network is no longer trusted." : "The emergency is cleared.",
				"locate" => "Asked where it is. The answer shows on this page within a minute when the phone is online; reload it.",
				"track" => $value === "0" ? "Live location is off." : "Live location is on. The first place shows here within a minute when the phone is online.",
				"wipe" => "Erased: the device is told the next time it is online. It is retired here.",
				"restart" => "It restarts at its next call.", "unmanage" => "It leaves management at its next call.",
				"watch" => $value === "0" ? "Stopped watching it live." : "Watching it live for as long as this page is open: the first place shows within a few seconds when the phone is online.",
				"install" => "The phone is told to install it. It shows under Apps once the phone reports, within a minute when it is online.",
				"remove" => "The phone is told to remove it.",
			][$what];
		}
	} elseif ($action === "place-set") {
		// a mailbox's usual place, allowed or forgotten (v-change-mailbox-place)
		$box = strtolower((string) ($_POST["mailbox"] ?? ""));
		$what = (string) ($_POST["what"] ?? "");
		$kind = (string) ($_POST["kind"] ?? "");
		$value = trim((string) ($_POST["value"] ?? ""));
		$days = (string) ($_POST["days"] ?? "");
		if (!preg_match('/^(\d{1,3})?$/', $days) || !preg_match('/^[a-z0-9._%+-]+@[a-z0-9.-]+$/', $box) || !in_array($what, ["allow", "forget"], true)
			|| !in_array($kind, ["country", "region", "network", "client"], true) || !preg_match('/^[A-Za-z0-9:() ._-]{1,60}$/', $value)) {
			sd_out(["error" => "Unknown place."], 400);
		}
		$text = sd_run("v-change-mailbox-place " . quoteshellarg($box) . " " . $what . " " . quoteshellarg($kind) . " " . quoteshellarg($value) . " " . quoteshellarg((string) $_SESSION["user"]) . ($what === "allow" && $days !== "" ? " days=" . (int) $days : ""), $code);
		$done = $what === "allow" ? strtoupper($value) . " is a usual place of " . $box . ($days !== "" ? " for " . (int) $days . " days." : " now.") : "Forgotten: a sign-in from there is news again.";
	} elseif (str_starts_with($action, "mfa-")) {
		// mailbox authenticators (hcp_mfa): the commands check the permission and whose mailbox it is again
		$me = quoteshellarg("actor=" . (string) $_SESSION["user"]);
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		$id = (string) ($_POST["id"] ?? "");
		$reason = trim(preg_replace('/\s+/', " ", (string) ($_POST["reason"] ?? "")));
		$box_ok = (bool) preg_match('/^[a-z0-9._%+-]+@[a-z0-9.-]+$/', $box);
		$id_ok = (bool) preg_match('/^\d{1,9}$/', $id);
		if ($action === "mfa-reset") {
			if (!$box_ok || mb_strlen($reason) < 5 || mb_strlen($reason) > 300) {
				sd_out(["error" => "Say why: what the owner asked, and how they asked (at least a few words)."], 400);
			}
			$text = sd_run("v-reset-mailbox-mfa " . quoteshellarg($box) . " " . quoteshellarg($reason) . " " . $me, $code);
			$done = "The reset of " . $box . " waits now. The owner was told, and can stop it.";
		} elseif ($action === "mfa-reset-stop") {
			if (!$id_ok) {
				sd_out(["error" => "Unknown reset."], 400);
			}
			$text = sd_run("v-delete-mailbox-mfa-reset " . $id . " " . $me, $code);
			$done = "The reset was stopped.";
		} elseif ($action === "mfa-trust-forget") {
			if (!$box_ok) {
				sd_out(["error" => "Unknown mailbox."], 400);
			}
			$text = sd_run("v-delete-mailbox-trusted-device " . quoteshellarg($box) . " " . $me, $code);
			$done = "Its trusted devices are forgotten: the next sign-in from a new address asks for a code.";
		} elseif ($action === "mfa-identity-code") {
			if (!$box_ok) {
				sd_out(["error" => "Unknown mailbox."], 400);
			}
			$text = sd_run("v-send-mailbox-identity-code " . quoteshellarg($box) . " " . $me, $code);
			$done = trim($text) . ". Ask the owner to read the code back to you; it works for 10 minutes.";
		} elseif ($action === "mfa-lift") {
			$check = (string) ($_POST["check"] ?? "");
			$owner_code = preg_replace('/[\s-]/', "", (string) ($_POST["code"] ?? ""));
			$answers = json_decode((string) ($_POST["answers"] ?? "[]"), true);
			$answers = is_array($answers) ? array_values(array_map(fn($a) => is_scalar($a) ? mb_substr((string) $a, 0, 200) : "", $answers)) : [];
			if (!$id_ok || !in_array($check, ["callback", "email", "questions+callback", "questions+email"], true) || !preg_match('/^(\d{6})?$/', $owner_code) || count($answers) > 5) {
				sd_out(["error" => "Pick how you checked who is asking, and type the code as 6 digits."], 400);
			}
			if (mb_strlen($reason) < 5 || mb_strlen($reason) > 300) {
				sd_out(["error" => "Say why the wait is lifted (at least a few words)."], 400);
			}
			$text = sd_run_in("v-lift-mailbox-mfa-wait " . $id . " " . quoteshellarg($check) . " " . quoteshellarg($reason) . " " . $me
				. ($owner_code !== "" ? " code=" . $owner_code : "") . " stdin", json_encode(["answers" => $answers]), $code);
			$done = "The wait was lifted and the authenticator is reset. The owner was told.";
		} elseif ($action === "mfa-rule") {
			$who = (string) ($_POST["user"] ?? "");
			$to = (string) ($_POST["to"] ?? "");
			if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $who) || $who === "system" || !in_array($to, ["on", "off"], true)) {
				sd_out(["error" => "Unknown setting."], 400);
			}
			$text = sd_run("v-change-org-mfa-setting " . quoteshellarg($who) . " two_person " . $to . " " . $me, $code);
			$done = $to === "on" ? "A second person lifts reset waits for " . $who . " now." : "Whoever asked for a reset can lift its wait for " . $who . " now.";
		} elseif ($action === "mfa-lock") {
			$to = (string) ($_POST["to"] ?? "");
			if (!in_array($to, ["on", "off"], true)) {
				sd_out(["error" => "Unknown setting."], 400);
			}
			$text = sd_run("v-change-org-mfa-setting system two_person_lock " . $to . " " . $me, $code);
			$done = $to === "on" ? "The two-person rule is on for every organization, and none can turn it off." : "Each organization chooses again.";
		} else {
			sd_out(["error" => "Unknown action."], 400);
		}
	} elseif ($action === "mailbox-act") {
		// one mailbox acted on (v-change-mailbox-state): the command checks the permission and whose
		// mailbox it is again
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		$what = (string) ($_POST["what"] ?? "");
		$reason = trim(preg_replace('/\s+/', " ", (string) ($_POST["reason"] ?? "")));
		if (!preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box) || !in_array($what, ["end", "hold", "password", "release", "unask"], true)) {
			sd_out(["error" => "Pick a mailbox and what to do."], 400);
		}
		if (mb_strlen($reason) < 5 || mb_strlen($reason) > 300) {
			sd_out(["error" => "Say why (at least a few words): it is recorded with your name."], 400);
		}
		$text = sd_run("v-change-mailbox-state " . quoteshellarg($box) . " " . $what . " " . quoteshellarg($reason)
			. " " . quoteshellarg("actor=" . (string) $_SESSION["user"]), $code);
		$done = ["end" => $box . " was signed out everywhere. Its password is the same.",
			"hold" => $box . " is held: nobody signs in to it until you release it. Mail sent to it keeps arriving.",
			"password" => $box . " was signed out and is asked for a new password.",
			"release" => $box . " is released: it can sign in again.",
			"unask" => $box . " is no longer asked for a new password."][$what];
	} elseif (str_starts_with($action, "hold-")) {
		// held sign-ins (hcp_hold): the commands check the permission and whose mailbox it is again
		$me = quoteshellarg("actor=" . (string) $_SESSION["user"]);
		$reason = trim(preg_replace('/\s+/', " ", (string) ($_POST["reason"] ?? "")));
		$reason_ok = mb_strlen($reason) >= 5 && mb_strlen($reason) <= 300;
		if ($action === "hold-answer") {
			$id = (string) ($_POST["id"] ?? "");
			$what = (string) ($_POST["what"] ?? "");
			$check = (string) ($_POST["check"] ?? "");
			if (!preg_match('/^\d{1,9}$/', $id) || !in_array($what, ["approve", "block", "release"], true)
				|| ($what === "approve" && !in_array($check, ["callback", "email", "questions+callback", "questions+email", "in_person"], true))) {
				sd_out(["error" => "Pick what to do, and for an approval how you checked that it is the owner."], 400);
			}
			if (!$reason_ok) {
				sd_out(["error" => "Say why (at least a few words): it is recorded with your name."], 400);
			}
			$text = sd_run("v-change-mailbox-hold " . $id . " " . $what . " " . quoteshellarg($reason)
				. ($what === "approve" ? " " . quoteshellarg("check=" . $check) : "") . " " . $me, $code);
			$done = ["approve" => "Approved: the sign-in gets in on its next try. The owner was told.",
				"block" => "Blocked: that address is banned, the mailbox was signed out everywhere and its owner is asked for a new password.",
				"release" => "Released: the hold is over, and nothing was approved."][$what];
		} elseif ($action === "hold-unlock") {
			$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
			if (!preg_match('/^[a-z0-9._%+-]+@[a-z0-9.-]+$/', $box)) {
				sd_out(["error" => "Unknown mailbox."], 400);
			}
			if (!$reason_ok) {
				sd_out(["error" => "Say why (at least a few words): it is recorded with your name."], 400);
			}
			$text = sd_run("v-change-mailbox-hold " . quoteshellarg($box) . " unlock " . quoteshellarg($reason) . " " . $me, $code);
			$done = $box . " can sign in from new places again without a new password.";
		} elseif ($action === "hold-ban-lift") {
			$ip = (string) ($_POST["ip"] ?? "");
			if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
				sd_out(["error" => "Unknown address."], 400);
			}
			$text = sd_run("v-delete-guessing-ban " . quoteshellarg($ip) . " " . $me, $code);
			$done = "The ban of " . $ip . " was lifted.";
		} elseif ($action === "hold-mode") {
			$who = (string) ($_POST["user"] ?? "");
			$to = (string) ($_POST["to"] ?? "");
			if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $who) || !in_array($to, $who === "system" ? ["off", "watch", "on"] : ["off", "watch", "on", "default"], true)) {
				sd_out(["error" => "Unknown setting."], 400);
			}
			$text = $who === "system" ? sd_run("v-change-sys-hold-setting MODE " . $to . " " . $me, $code)
				: sd_run("v-change-org-hold-setting " . quoteshellarg($who) . " MODE " . $to . " " . $me, $code);
			$words = ["off" => "off", "watch" => "watching only: nothing is held, what would have been is listed", "on" => "on", "default" => "as the server's"];
			$done = "Holds for " . ($who === "system" ? "the server" : $who) . " are " . $words[$to] . ".";
		} elseif ($action === "hold-time") {
			$key = (string) ($_POST["key"] ?? "");
			$value = (string) ($_POST["value"] ?? "");
			if (!preg_match('/^(hold|guess)_[a-z_]{3,30}$/', $key) || $key === "hold_mode" || !preg_match('/^\d{1,6}$/', $value)) {
				sd_out(["error" => "Type a whole number."], 400);
			}
			$text = sd_run("v-change-sys-hold-setting " . quoteshellarg($key) . " " . $value . " " . $me, $code);
			$done = "Saved.";
		} else {
			sd_out(["error" => "Unknown action."], 400);
		}
	} elseif ($action === "users-access") {
		$to = (string) ($_POST["to"] ?? "");
		$default = (string) ($_POST["default"] ?? "");
		if (!in_array($to, ["yes", "no"], true) || !preg_match('/^[a-z]{0,20}$/', $default)) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-sys-security-dashboard-users " . $to . ($default !== "" ? " " . quoteshellarg($default) : ""), $code);
		$done = $to === "yes" ? "Users can open the dashboard, as their role allows." : "Only administrators can open the dashboard.";
	} elseif ($action === "role-set") {
		$who = (string) ($_POST["user"] ?? "");
		$role = (string) ($_POST["role"] ?? "");
		$caps = (string) ($_POST["caps"] ?? "");
		if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $who) || !preg_match('/^[a-z]{1,20}$/', $role) || !preg_match('/^[a-z_,]{0,200}$/', $caps)) {
			sd_out(["error" => "Unknown role."], 400);
		}
		$text = sd_run("v-change-user-security-role " . quoteshellarg($who) . " " . quoteshellarg($role) . ($role === "custom" ? " " . quoteshellarg($caps) : "") . " --by " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = "The role of " . $who . " is changed.";
	} elseif ($action === "switch") {
		$commands = [
			"repeat" => "v-change-sys-repeat-bans",
			"ssh" => "v-change-sys-ssh-decoy",
			"web" => "v-change-sys-web-decoy",
			"bait" => "v-change-sys-web-bait",
			"tripwire" => "v-change-sys-tripwire",
			"panel" => "v-change-sys-panel-decoy",
			"mail" => "v-change-sys-mail-traps",
		];
		$key = (string) ($_POST["key"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		if (!isset($commands[$key]) || !in_array($to, ["on", "off"], true)) {
			sd_out(["error" => "Unknown switch."], 400);
		}
		$text = sd_run($commands[$key] . " " . $to, $code);
		$done = "Turned " . $to . ".";
	} elseif ($action === "trapcatch") {
		// trap catches (v-change-trap-catches): this server sends its catches or not; on the
		// publisher, a member server's reports count or not
		$key = (string) ($_POST["key"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		$id = (string) ($_POST["id"] ?? "");
		if (!in_array($to, ["on", "off"], true) || !($key === "share" || ($key === "server" && preg_match('/^[0-9a-f]{24}$/', $id)))) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-trap-catches " . ($key === "share" ? "share " : "server " . quoteshellarg($id) . " ") . $to, $code);
		$done = $key === "share" ? ($to === "on" ? "This server sends its catches." : "This server no longer sends its catches.")
			: ($to === "on" ? "Its reports count again." : "Its reports no longer count.");
	} elseif ($action === "response-set") {
		// the automatic response (v-change-sys-response): on/off, or what a trigger does
		$key = (string) ($_POST["key"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		if (!($key === "on" && in_array($to, ["yes", "no"], true)) && !(in_array($key, ["device", "signin", "attacker"], true) && in_array($to, ["off", "note", "end", "hold"], true))) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-sys-response " . quoteshellarg($key) . " " . quoteshellarg($to) . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = $key === "on" ? ($to === "yes" ? "The automatic response is on." : "The automatic response is off.") : "Saved.";
	} elseif ($action === "response-rooted") {
		// rooted or jailbroken devices allowed, in the device policy
		$where = (string) ($_POST["where"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		if (!preg_match('/^(all|apple|android|other)(:(own|cope|byod|all))?$/', $where) || !in_array($to, ["yes", "no"], true)) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-sys-response rooted " . quoteshellarg($where) . " " . $to . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = $to === "yes" ? "Rooted or jailbroken devices are allowed there." : "Rooted or jailbroken devices are refused there (as the device policy's action says).";
	} elseif ($action === "restore-set") {
		// the restore tests (v-change-sys-restore-test)
		$key = (string) ($_POST["key"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		if (!in_array($key, ["ON", "EVERY", "OFFSITE", "DATABASES", "SERVER", "MAX_GB", "OFFSITE_MAX_GB"], true) || !preg_match('/^(yes|no|\d{1,3})$/', $to)) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-sys-restore-test " . $key . " " . $to . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = "Saved.";
	} elseif ($action === "restore-run") {
		// one restore test now, in the background
		$who = (string) ($_POST["user"] ?? "");
		if ($who !== "" && $who !== "_server" && !preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $who)) {
			sd_out(["error" => "Unknown account."], 400);
		}
		$text = sd_run("v-check-restore-test start " . quoteshellarg($who) . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = "The restore test started. It takes a few minutes; this page shows the result when it is done.";
	} elseif ($action === "server-backup-run") {
		// one server backup now, in the background (v-backup-sys-server)
		$text = sd_run("v-backup-sys-server start " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = "The server backup started. The first one takes a while; this page shows the result when it is done.";
	} elseif ($action === "server-backup-set") {
		// the server backup on or off, and whether its recovery sheet is kept somewhere else; the key itself is never shown here
		$key = (string) ($_POST["key"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		if (!in_array($key, ["on", "key-saved"], true) || !in_array($to, ["yes", "no"], true)) {
			sd_out(["error" => "Unknown setting."], 400);
		}
		$text = sd_run("v-change-sys-server-backup " . $key . " " . $to . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = "Saved.";
	} elseif ($action === "directory-set") {
		// the directory's settings (v-change-directory-setting); administrators only
		$key = (string) ($_POST["key"] ?? "");
		$to = trim((string) ($_POST["to"] ?? ""));
		$ok = ["SYNC" => '/^(off|plan|on)$/', "GRACE_DAYS" => '/^\d{1,3}$/', "MAIN_DOMAIN" => '/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', "WINDOWS_NAME" => '/^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$/'];
		if (!isset($ok[$key]) || !preg_match($ok[$key], $to) || strlen($to) > 253) {
			sd_out(["error" => "Unknown setting, or not a value it takes."], 400);
		}
		$text = sd_run("v-change-directory-setting " . $key . " " . quoteshellarg($to) . " " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$done = "Saved.";
	} elseif ($action === "directory-sync") {
		// one run of the sync now; "force" goes past the brake, after the plan was read
		$force = ($_POST["to"] ?? "") === "force" ? " force" : "";
		$text = sd_run("v-sync-directory now" . $force . " json", $code);
		$r = $code === 0 ? json_decode($text, true) : null;
		if (is_array($r)) {
			$done = $r["DONE"] . " change(s) made.";
		} elseif ($code === 1 && is_array($r = json_decode(substr($text, (int) strpos($text, "{")), true))) {
			// the run went through, with failures: shown on the page from the status
			$code = 0;
			$done = $r["DONE"] . " change(s) made, " . count($r["FAILED"]) . " failed. The failures are listed on this page.";
		}
	} elseif ($action === "tunnel") {
		// the tunnel to the domain controller (v-manage-tunnel); administrators only, like the rest of the directory
		$what = (string) ($_POST["what"] ?? "");
		$device = (string) ($_POST["device"] ?? "");
		if (!preg_match('/^[A-Za-z0-9_.:-]{1,80}$/', $device)) {
			sd_out(["error" => "Pick a PC."], 400);
		}
		if ($what === "add") {
			$name = strtoupper(trim((string) ($_POST["name"] ?? "")));
			$kind = (string) ($_POST["kind"] ?? "");
			if (!preg_match('/^[A-Z0-9-]{1,15}$/', $name) || !in_array($kind, ["wireguard", "ikev2"], true)) {
				sd_out(["error" => "A PC's Windows name is up to 15 letters, digits and dashes; the tunnel is WireGuard or IKEv2."], 400);
			}
			$text = sd_run("v-manage-tunnel add " . quoteshellarg($device) . " " . quoteshellarg($name) . " " . $kind . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
			$r_ = $code === 0 ? json_decode($text, true) : null;
			if (is_array($r_)) {
				sd_out(["ok" => $name . " has a place in the tunnel (" . $r_["ADDRESS"] . ").", "result" => $r_]);
			}
		} elseif ($what === "remove") {
			$text = sd_run("v-manage-tunnel remove " . quoteshellarg($device) . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
			$done = "Its place in the tunnel is taken away.";
		} else {
			sd_out(["error" => "Unknown action."], 400);
		}
	} elseif ($action === "directory-backup") {
		$text = sd_run("v-backup-directory start", $code);
		$done = "The backup started. It takes a minute or two; this page shows it when it is done.";
	} elseif ($action === "directory-person") {
		// a profile field: title, department, phone, manager (an email address in the same organization)
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		$what = (string) ($_POST["what"] ?? "");
		$value = trim((string) ($_POST["value"] ?? ""));
		if (!preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box) || !in_array($what, ["title", "department", "phone", "manager"], true) || mb_strlen($value) > 128 || preg_match('/[\x00-\x1f]/', $value)) {
			sd_out(["error" => "Unknown person or field, or a value that is too long."], 400);
		}
		$text = sd_run("v-change-directory-person " . quoteshellarg($box) . " " . $what . " " . quoteshellarg($value) . " " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$done = $value === "" ? "Cleared." : "Saved.";
	} elseif ($action === "directory-role") {
		// a mailbox picked for an organization's role group, or taken out (v-change-directory-role);
		// an organization is a mail domain ("user" names it)
		$acc = (string) ($_POST["user"] ?? "");
		$role = (string) ($_POST["role"] ?? "");
		$to = (string) ($_POST["to"] ?? "");
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		if (!preg_match('/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/', $acc) || !in_array($role, ["org-admins", "helpdesk", "auditors"], true) || !in_array($to, ["add", "remove"], true) || !preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box)) {
			sd_out(["error" => "Unknown organization, role group or person."], 400);
		}
		$text = sd_run("v-change-directory-role " . quoteshellarg($acc) . " " . $role . " " . $to . " " . quoteshellarg($box) . " " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$done = $to === "add" ? "Added. The directory follows within a minute." : "Taken out. The directory follows within a minute.";
	} elseif ($action === "directory-unit") {
		// an organization's units (OU): add, delete, or put a person in one (empty: out of any)
		$acc = (string) ($_POST["user"] ?? "");
		$what = (string) ($_POST["what"] ?? "");
		$name = trim((string) ($_POST["value"] ?? ""));
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		if (!preg_match('/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/', $acc) || !in_array($what, ["add", "delete", "put"], true)
			|| ($name !== "" && !preg_match('/^[A-Za-z0-9][A-Za-z0-9 ._&()-]{0,63}$/', $name)) || ($what !== "put" && $name === "")
			|| ($what === "put" && !preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box))) {
			sd_out(["error" => "A unit name is letters, digits, spaces and . _ & ( ) -, at most 64."], 400);
		}
		$actor = " " . quoteshellarg("actor=" . $_SESSION["user"]);
		if ($what === "add") {
			$text = sd_run("v-add-directory-unit " . quoteshellarg($acc) . " " . quoteshellarg($name) . $actor, $code);
			$done = "The unit " . $name . " is added.";
		} elseif ($what === "delete") {
			$text = sd_run("v-delete-directory-unit " . quoteshellarg($acc) . " " . quoteshellarg($name) . $actor, $code);
			$done = "The unit " . $name . " is deleted; its people go back to the organization.";
		} else {
			$text = sd_run("v-change-directory-unit " . quoteshellarg($acc) . " " . quoteshellarg($box) . ($name !== "" ? " " . quoteshellarg($name) : "") . $actor, $code);
			$done = $name !== "" ? "Moved to " . $name . "." : "Taken out of the unit.";
		}
	} elseif ($action === "directory-photo") {
		// a person's photo: a JPEG of at most 100 KB, sent to the command as base64 (no file is left behind)
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		if (!preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box)) {
			sd_out(["error" => "Unknown person."], 400);
		}
		$up = $_FILES["photo"] ?? null;
		if ($up === null) {
			$text = sd_run("v-change-directory-person " . quoteshellarg($box) . " photo '' " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
			$done = "The photo is taken off.";
		} else {
			if (!is_array($up) || ($up["error"] ?? 1) !== UPLOAD_ERR_OK || (int) $up["size"] > 100 * 1024 || !is_uploaded_file((string) $up["tmp_name"])) {
				sd_out(["error" => "The photo is a JPEG file of at most 100 KB."], 400);
			}
			$data = (string) file_get_contents((string) $up["tmp_name"]);
			@unlink((string) $up["tmp_name"]);
			$text = sd_run_in("v-change-directory-person " . quoteshellarg($box) . " photo - " . quoteshellarg("actor=" . $_SESSION["user"]), base64_encode($data), $code);
			$done = "The photo is saved.";
		}
	} elseif ($action === "response-release") {
		$id = (string) ($_POST["id"] ?? "");
		if (!preg_match('/^\d{1,9}$/', $id)) {
			sd_out(["error" => "Unknown incident."], 400);
		}
		$text = sd_run("v-change-sys-response release " . $id . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = trim($text) ?: "Released.";
	} elseif ($action === "response-release-one") {
		// one of the mail accounts an incident holds, let back in; the others stay held
		$id = (string) ($_POST["id"] ?? "");
		$box = strtolower(trim((string) ($_POST["mailbox"] ?? "")));
		if (!preg_match('/^\d{1,9}$/', $id) || !preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box)) {
			sd_out(["error" => "Unknown incident or mail account."], 400);
		}
		$text = sd_run("v-change-sys-response release-one " . $id . " " . quoteshellarg($box) . " " . quoteshellarg((string) $_SESSION["user"]), $code);
		$done = trim($text) ?: "Released.";
	} elseif ($action === "site") {
		// connected sites (v-manage-sites): the command checks that the organization is the actor's
		$what = (string) ($_POST["what"] ?? "");
		$args = [];
		$takes = ["add" => 3, "domain" => 3, "add-record" => 2, "check" => 1, "roles" => 2, "grant" => 5, "revoke" => 4, "hook" => 2, "secret" => 1, "delete" => 1,
			"invite" => 6, "answer" => 2, "offer" => 2, "end" => 1, "connect" => 2, "saml" => 2];
		if (!isset($takes[$what])) {
			sd_out(["error" => "Unknown action."], 400);
		}
		for ($i_ = 0; $i_ < $takes[$what]; $i_++) {
			$v_ = trim((string) ($_POST["a" . $i_] ?? ""));
			if ($v_ === "") {
				continue;
			}
			if (mb_strlen($v_) > 500 || preg_match('/[\x00-\x1f]/', $v_) || str_starts_with($v_, "actor=")) {
				sd_out(["error" => "A value is too long or has characters it can't have."], 400);
			}
			$args[] = quoteshellarg($v_);
		}
		$text = sd_run("v-manage-sites " . $what . " " . implode(" ", $args) . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$r_ = $code === 0 ? json_decode($text, true) : null;
		if ($code === 0 && in_array($what, ["secret", "hook", "add"], true) && is_array($r_)) {
			// a secret is shown once, on this page only, and kept out of the logs
			hcp_audit("connected", "BezearOps site " . $what . " (id=" . mb_substr((string) ($_POST["a0"] ?? ""), 0, 60) . ")");
			sd_out(["ok" => $what === "add" ? "The site was added. Prove its domain with the record below." : ($what === "hook" && empty($r_["SECRET"]) ? "The webhook is off." : "Saved. Copy the secret now: it is not shown again."), "result" => $r_]);
		}
		$done = ["domain" => "Saved.", "add-record" => "The record was added to this server's DNS. It is checked again in a few minutes.", "check" => "Checked.",
			"roles" => "Saved.", "grant" => "Given. The sign-in service follows at once.", "revoke" => "Taken away. Their next sign-in is refused.",
			"delete" => "The site was deleted.", "invite" => "Sent. Their administrator is told.", "answer" => "Answered.",
			"offer" => "Saved.", "end" => "Ended.", "connect" => "Connected.", "saml" => "Saved."][$what];
		if ($code === 0 && $what === "connect" && is_array($r_) && !empty($r_["NOTE"])) {
			$done = (string) $r_["NOTE"];
		}
	} elseif ($action === "calendar") {
		// rooms, equipment and shared calendars (v-manage-calendars): the command checks the organization is the actor's
		$what = (string) ($_POST["what"] ?? "");
		$args = [];
		$takes = ["room" => 4, "equipment" => 3, "set" => 3, "remove" => 1, "shared" => 2, "grant" => 4, "revoke" => 3, "unshare" => 1];
		if (!isset($takes[$what])) {
			sd_out(["error" => "Unknown action."], 400);
		}
		for ($i_ = 0; $i_ < $takes[$what]; $i_++) {
			$v_ = trim((string) ($_POST["a" . $i_] ?? ""));
			if ($v_ === "") {
				continue;
			}
			if (mb_strlen($v_) > 200 || preg_match('/[\x00-\x1f]/', $v_) || str_starts_with($v_, "actor=")) {
				sd_out(["error" => "A value is too long or has characters it can't have."], 400);
			}
			$args[] = quoteshellarg($v_);
		}
		$text = sd_run("v-manage-calendars " . $what . " " . implode(" ", $args) . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$done = ["room" => "Added. It answers invitations sent to its address.", "equipment" => "Added. It answers invitations sent to its address.",
			"set" => "Saved.", "remove" => "Removed.", "shared" => "Added.", "grant" => "Given.", "revoke" => "Taken away.", "unshare" => "Removed."][$what];
	} elseif ($action === "mailgroup") {
		// distribution groups (v-manage-mail-groups): the command checks the organization is the actor's
		$what = (string) ($_POST["what"] ?? "");
		$args = [];
		$takes = ["add" => 3, "set" => 3, "member" => 2, "unmember" => 2, "remove" => 1];
		if (!isset($takes[$what])) {
			sd_out(["error" => "Unknown action."], 400);
		}
		for ($i_ = 0; $i_ < $takes[$what]; $i_++) {
			$v_ = trim((string) ($_POST["a" . $i_] ?? ""));
			if ($v_ === "") {
				continue;
			}
			if (mb_strlen($v_) > 200 || preg_match('/[\x00-\x1f]/', $v_) || str_starts_with($v_, "actor=")) {
				sd_out(["error" => "A value is too long or has characters it can't have."], 400);
			}
			$args[] = quoteshellarg($v_);
		}
		$text = sd_run("v-manage-mail-groups " . $what . " " . implode(" ", $args) . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$done = ["add" => "Added.", "set" => "Saved.", "member" => "Added.", "unmember" => "Taken out.", "remove" => "Removed."][$what];
	} elseif ($action === "mailrule") {
		// mail rules (v-manage-mail-rules): the command checks the organization is the actor's, and holds are administrators'
		$what = (string) ($_POST["what"] ?? "");
		$args = [];
		$takes = ["set" => 3, "preview" => 2, "away" => 4, "away-off" => 1, "hold" => 2, "release" => 1, "export" => 1];
		if (!isset($takes[$what])) {
			sd_out(["error" => "Unknown action."], 400);
		}
		for ($i_ = 0; $i_ < $takes[$what]; $i_++) {
			$v_ = (string) ($_POST["a" . $i_] ?? "");
			$v_ = $what === "set" && $i_ === 2 ? str_replace(["\r\n", "\r", "\n"], "\\n", $v_) : trim($v_);
			if ($v_ === "") {
				continue;
			}
			if (mb_strlen($v_) > 4200 || preg_match('/[\x00-\x1f]/', $v_) || str_starts_with($v_, "actor=")) {
				sd_out(["error" => "A value is too long or has characters it can't have."], 400);
			}
			$args[] = quoteshellarg($v_);
		}
		$text = sd_run("v-manage-mail-rules " . $what . " " . implode(" ", $args) . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
		$r_ = $code === 0 ? json_decode($text, true) : null;
		if ($code === 0 && in_array($what, ["preview", "export"], true) && is_array($r_)) {
			sd_out(["ok" => $what === "export" ? "Exported." : "", "result" => $r_]);
		}
		$done = ["set" => "Saved.", "away" => "Saved.", "away-off" => "The reply is off.", "hold" => "The mailbox is on hold. Everything in it now is kept.",
			"release" => "Released. What was kept stays."][$what] ?? "Done.";
	} else {
		sd_out(["error" => "Unknown action."], 400);
	}
	if ($code !== 0) {
		sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work (code " . $code . ")."], 422);
	}
	// who did what, in the system log (the role permission it needed, or "admin")
	$said = [];
	foreach (["user", "mailbox", "ip", "key", "to", "role", "id", "where", "what", "kind", "value", "days", "check", "reason"] as $k_) {
		if (isset($_POST[$k_]) && is_string($_POST[$k_]) && $_POST[$k_] !== "") {
			$said[] = $k_ . "=" . mb_substr($_POST[$k_], 0, 60);
		}
	}
	hcp_audit($need ?? ($sd_admin ? "admin" : "?"), "BezearOps " . $action . ($said ? " (" . implode(", ", $said) . ")" : ""));
	sd_out(["ok" => $done]);
}

$view = (string) ($_GET["view"] ?? "");
$arg = trim((string) ($_GET["arg"] ?? ""));
$days = (int) ($_GET["days"] ?? 7);
$days = max(1, min(400, $days));
// what each view needs; a view not here is for administrators
$sd_view_needs = [
	"land" => [], "me" => [], "profile" => [], "passkeys" => ["devices"], "computers" => ["devices"], "trusted" => ["devices"],
	"mydomains" => ["cloudflare_own", "sites", "sites_all"], "siteblocks" => ["bans_own"],
	"visitormap" => ["visitors", "visitors_all"],
	"visitors" => ["visitors", "visitors_all"], "visitor" => ["visitors", "visitors_all"],
	"sites" => ["sites", "sites_all"], "site" => ["sites", "sites_all"],
	"overview" => ["history"], "timeline" => ["history"], "geo" => ["history"], "world" => ["history"], "us" => ["history"],
	"usmap" => ["history", "visitors", "visitors_all"], "usgeo" => ["history", "visitors", "visitors_all"], "address" => ["history"], "patterns" => ["history", "patterns_own"],
	"bans" => ["bans_view"], "allowlist" => ["bans_view"], "blocklists" => ["bans_view"], "status" => ["bans_view"],
	"cloudflare" => ["cloudflare"],
	"mdm" => ["mdm", "mdm_all"], "mdmaddress" => ["mdm", "mdm_all"], "mdmmapstate" => ["mdm", "mdm_all"], "mdmevents" => ["mdm", "mdm_all"], "mdmtile" => ["mdm", "mdm_all"], "mdmreport" => ["mdm", "mdm_all"], "mdmsoftware" => ["mdm", "mdm_all"],
	"patches" => ["mdm_manage"], "pcadmin" => ["mdm_manage"], "mdmantivirus" => ["mdm_manage"], "mdmcontrol" => ["mdm_manage"],
	"response" => ["response"], "restore" => ["restore"], "roles" => ["access"],
	"events" => ["history", "sites"], "live" => [], "now" => ["history"], "mfa" => ["mfa_reset", "mfa_lift"], "holds" => ["hold_release"], "mailbox" => ["mailbox_act"],
	"connected" => ["connected"], "connectedsite" => ["connected"], "mailrules" => ["mailrules"],
	"lookalikes" => ["sites", "sites_all"], "trapcatches" => ["traps"],
];
if ($sd_user !== "" && (!isset($sd_view_needs[$view]) || ($sd_view_needs[$view] && !array_filter($sd_view_needs[$view], $sd_can)))) {
	sd_out(["error" => "Your role doesn't include this part. An administrator can change it."], 422);
}
// the visitors a user sees: their own websites', unless their role says every visitor
$sd_scope = $sd_user !== "" && !$sd_can("visitors_all") ? " " . quoteshellarg("for:" . $sd_user) : "";
if ($view === "codes") {
	// what a reference code of the block notice stands for (administrators only: not in $sd_view_needs)
	$out = ["NOTICE" => sd_json("v-list-block-notice json")];
	if ($arg !== "") {
		$text = sd_run("v-list-block-notice " . quoteshellarg(substr($arg, 0, 60)) . " json", $code);
		$found = $code === 0 ? json_decode($text, true) : null;
		$out += is_array($found) ? ["FOUND" => $found] : ["WRONG" => ucfirst(trim(preg_replace('/^Error:\s*/', "", $text)))];
	}
	sd_out($out);
}
if ($view === "codespreview") {
	// the block notice's page for a kind of block and a language (administrators only, as above)
	if (!preg_match('/^([a-z]{2,12})\/([a-z]{2})$/', $arg, $m_)) {
		sd_out(["error" => "Pick a reason and a language."], 400);
	}
	sd_out(sd_json("v-list-block-notice preview " . quoteshellarg($m_[1]) . " " . quoteshellarg($m_[2]) . " json"));
}
// the shared list of addresses the traps caught (v-list-trap-catches), and on the server that
// publishes it, the kit's servers that send their catches
if ($view === "trapcatches") {
	$out = sd_json("v-list-trap-catches json");
	$out["SERVERS"] = $out["PUBLISH"] === "yes" ? sd_json("v-list-trap-catches-servers json") : [];
	sd_out($out);
}
// software with a known hole (v-update-sys-vulnerabilities; administrators only: not in $sd_view_needs)
if ($view === "vulnerabilities") {
	if (preg_match('/^((server|sites|devices)\|[^\x00-\x1f]{1,500}|attack\|CVE-\d{4}-\d{4,7})$/D', $arg)) {
		sd_out(sd_json("v-list-sys-vulnerabilities json " . quoteshellarg($arg)));
	}
	sd_out(sd_json("v-list-sys-vulnerabilities json"));
}
// the server's logs, searched (v-list-sys-logs; administrators only: not in $sd_view_needs)
if ($view === "logs") {
	parse_str((string) ($_GET["arg"] ?? ""), $q);
	$cmd = "v-list-sys-logs json viewer=" . quoteshellarg((string) $_SESSION["user"]);
	foreach (["find" => '/^[^\x00-\x1f]{1,300}$/Du', "source" => '/^[a-z]{1,12}$/D', "file" => '/^[\w.@-]{1,253}$/D', "level" => '/^(warning|error)$/D',
		"hours" => '/^\d{1,4}$/D', "from" => '/^\d{1,11}$/D', "to" => '/^\d{1,11}$/D', "skip" => '/^\d{1,4}$/D'] as $k => $re) {
		$v = is_string($q[$k] ?? "") ? trim($q[$k] ?? "") : "";
		if ($v === "") {
			continue;
		}
		if (!preg_match($re, $v)) {
			sd_out(["error" => $k === "find" ? "Search for at most 300 characters." : "That search doesn't look right."], 400);
		}
		$cmd .= " " . quoteshellarg($k . "=" . $v);
	}
	sd_out(sd_json($cmd));
}
// the likeliest ways in (v-list-sys-paths; administrators only: not in $sd_view_needs)
if ($view === "paths") {
	if ($arg === "") {
		sd_out(sd_json("v-list-sys-paths json"));
	}
	if (!preg_match('/^(server|account|database):[^\x00-\x1f]{1,400}$/D', $arg)) {
		sd_out(["error" => "Pick something from the list."], 400);
	}
	$found = sd_json("v-list-sys-paths json " . quoteshellarg($arg));
	sd_out(isset($found["TARGET"]) ? $found : ["TARGET" => null]);
}
// what needs attention first (v-list-sys-risk; administrators only: not in $sd_view_needs)
if ($view === "risk") {
	if ($arg === "") {
		sd_out(sd_json("v-list-sys-risk json"));
	}
	if (!preg_match('/^(server|account|mailbox|device|website):[^\x00-\x1f]{1,400}$/D', $arg)) {
		sd_out(["error" => "Pick something from the list."], 400);
	}
	$found = sd_json("v-list-sys-risk json " . quoteshellarg($arg));
	sd_out(isset($found["NODE"]) ? $found : ["NODE" => null]);
}
// what is connected to one thing right now (asked again every few seconds while its page is open)
if ($view === "graphnow") {
	if (!preg_match('/^(server|account|mailbox|website|database|address):[^\x00-\x1f]{1,400}$/D', $arg)) {
		sd_out(["error" => "Pick something from the list."], 400);
	}
	sd_out(sd_json("v-list-sys-graph " . quoteshellarg($arg) . " now"));
}
// how everything the server knows hangs together (v-list-sys-graph; administrators only: not in $sd_view_needs)
if ($view === "graph") {
	if ($arg === "") {
		sd_out(sd_json("v-list-sys-graph json"));
	}
	if (!preg_match('/^(server|account|mailbox|device|website|database|program|visitor|address|group|site):[^\x00-\x1f]{1,400}$/D', $arg)) {
		sd_out(["error" => "Pick something from the list."], 400);
	}
	$found = sd_json("v-list-sys-graph json " . quoteshellarg($arg));
	sd_out(isset($found["NODE"]) ? $found : ["NODE" => null]);
}
// weak spots of the websites here (v-update-sys-website-check; administrators only: not in $sd_view_needs)
if ($view === "websitecheck") {
	sd_out(sd_json("v-list-sys-website-check json"));
}
// this server as the internet sees it (v-update-outside-scan; administrators only: not in $sd_view_needs)
// the malware sandbox: how it stands and the files it examined, or one file (administrators only:
// not in $sd_view_needs)
if ($view === "cloud") {
	// containers, virtual machines and cloud accounts with what the check found (administrators only: not in $sd_view_needs)
	if (!is_file("/usr/local/hestia/bin/v-list-cloud")) {
		sd_out(["error" => "The cloud and container check is not installed."], 404);
	}
	sd_out(sd_json("v-list-cloud json"));
}
if ($view === "boards" || $view === "board-start") {
	// custom dashboards: an administrator's own pages and those shared with them (administrators only: not in $sd_view_needs)
	if (!is_file("/usr/local/hestia/bin/v-list-security-boards")) {
		sd_out($view === "board-start" ? ["START" => ""] : ["error" => "Custom dashboards are not installed."], $view === "board-start" ? 200 : 404);
	}
	sd_out(sd_json("v-list-security-boards " . quoteshellarg((string) $_SESSION["user"]) . ($view === "board-start" ? " start" : (preg_match('/^[0-9a-f]{8}$/', $arg) ? " " . $arg : "")) . " json"));
}
if ($view === "connectors") {
	// connectors out: where events are sent on, without their addresses or keys (administrators only: not in $sd_view_needs)
	if (!is_file("/usr/local/hestia/bin/v-list-connectors")) {
		sd_out(["error" => "Connectors are not installed."], 404);
	}
	sd_out(sd_json("v-list-connectors json"));
}
if ($view === "triage") {
	// the AI triage: the alerts with what the AI said of each, or what was sent (administrators only: not in $sd_view_needs)
	if (!is_file("/usr/local/hestia/bin/v-list-triage")) {
		sd_out(["error" => "The AI triage is not installed."], 404);
	}
	sd_out(sd_json("v-list-triage" . ($arg === "sent" ? " sent" : "") . " json"));
}
if ($view === "sandbox") {
	if (!is_file("/usr/local/hestia/bin/v-list-sandbox")) {
		sd_out(["error" => "The malware sandbox is not installed."], 404);
	}
	sd_out(sd_json("v-list-sandbox" . (preg_match('/^[0-9a-f]{64}$/', $arg) ? " " . $arg : "") . " json"));
}
if ($view === "outside") {
	sd_out(sd_json("v-list-outside-scan json"));
}
// names registered by others that look like the server's domains (v-update-lookalike-domains)
if ($view === "lookalikes") {
	$who = $sd_user !== "" && !$sd_can("sites_all") ? " " . quoteshellarg($sd_user) : "";
	$out = sd_json("v-list-lookalike-domains" . $who . ($arg === "all" ? " all" : "") . " json");
	$out["ALL"] = $who === "" ? "yes" : "no";
	sd_out($out);
}
if ($view === "restore") {
	if (!$sd_can("restore")) {
		sd_out(["error" => "This part is for administrators."], 422);
	}
	sd_out(sd_json("v-list-restore-tests json"));
}
if ($view === "directory") {
	// administrators only (not in $sd_view_needs): the directory's state, its people and groups
	$out = ["STATUS" => sd_json("v-list-directory-status json"), "PEOPLE" => [], "GROUPS" => [], "ERROR" => "", "ORGS" => []];
	// the tunnel joined PCs reach the domain controller through, and the Windows PCs in Devices that could join it
	$got_ = json_decode(sd_run("v-manage-tunnel show json", $code), true);
	$out["TUNNEL"] = $code === 0 && is_array($got_) ? $got_ : null;
	$got_ = json_decode(sd_run("v-list-mdm-devices all json", $code), true);
	$out["PCS"] = [];
	foreach ($code === 0 && is_array($got_["USERS"] ?? null) ? $got_["USERS"] : [] as $u_) {
		foreach (is_array($u_["DEVICES"] ?? null) ? $u_["DEVICES"] : [] as $d_) {
			if (is_array($d_) && ($d_["PLATFORM"] ?? "") === "windows" && ($d_["STATE"] ?? "") !== "retired") {
				$out["PCS"][] = ["ID" => (string) ($d_["ID"] ?? ""), "NAME" => (string) ($d_["NAME"] ?? ""), "USER" => (string) ($u_["USER"] ?? ""), "OS" => (string) ($d_["OS"] ?? "")];
			}
		}
	}
	// the role group picks and units are the sync's own records: there before the domain controller is
	$orgs_ = json_decode(sd_run("v-list-directory-organizations json", $code), true);
	$out["ORGS"] = $code === 0 && is_array($orgs_) ? $orgs_ : [];
	// the sign-in service (Keycloak) and mail passwords moving into the directory: not there on every server
	foreach (["SIGNIN" => "v-sync-signin status json", "PASSWORDS" => "v-move-directory-passwords status json", "MOVED" => "v-move-directory-passwords list json"] as $k_ => $cmd_) {
		$got_ = json_decode(sd_run($cmd_, $code), true);
		$out[$k_] = $code === 0 && is_array($got_) ? $got_ : null;
	}
	if (($out["STATUS"]["SYNC"] ?? "off") !== "off" && ($out["STATUS"]["DC_ADDRESS"] ?? "") !== "") {
		foreach (["PEOPLE" => "v-list-directory-people json", "GROUPS" => "v-list-directory-groups json"] as $k_ => $cmd_) {
			$text = sd_run($cmd_, $code);
			$rows = $code === 0 ? json_decode($text, true) : null;
			if (is_array($rows)) {
				$out[$k_] = $rows;
			} else {
				$out["ERROR"] = trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The directory could not be read.";
			}
		}
	}
	sd_out($out);
}
if ($view === "connected") {
	// connected sites: the actor's (every one for an administrator), the invitations sent and received
	$me_ = quoteshellarg("actor=" . $_SESSION["user"]);
	$out = ["SITES" => [], "INVITATIONS" => [], "ORGS" => [], "ISSUER" => "", "ERROR" => ""];
	foreach (["SITES" => "list", "INVITATIONS" => "invitations", "ORGS" => "orgs"] as $k_ => $w_) {
		$text = sd_run("v-manage-sites " . $w_ . " json " . $me_, $code);
		$got_ = $code === 0 ? json_decode($text, true) : null;
		if (is_array($got_)) {
			$out[$k_] = $got_;
		} else {
			$out["ERROR"] = trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The sites could not be read.";
		}
	}
	sd_out($out);
}
if ($view === "mailrules") {
	// mail rules: the organizations the actor may set them for, and one organization's
	$me_ = quoteshellarg("actor=" . $_SESSION["user"]);
	$text = sd_run("v-manage-mail-rules orgs json " . $me_, $code);
	$orgs_ = $code === 0 ? json_decode($text, true) : null;
	$out = ["ORGS" => is_array($orgs_) ? $orgs_ : [], "ORG" => null, "ERROR" => is_array($orgs_) ? "" : (trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The mail rules could not be read.")];
	$org_ = $arg !== "" && in_array($arg, $out["ORGS"], true) ? $arg : ($out["ORGS"][0] ?? "");
	if ($org_ !== "") {
		$text = sd_run("v-manage-mail-rules show " . quoteshellarg($org_) . " json " . $me_, $code);
		$r_ = $code === 0 ? json_decode($text, true) : null;
		if (is_array($r_)) {
			$out["ORG"] = $r_;
			$text = sd_run("v-manage-calendars show " . quoteshellarg($org_) . " json " . $me_, $code);
			$c_ = $code === 0 ? json_decode($text, true) : null;
			$out["CALENDARS"] = is_array($c_) ? $c_ : null;
			$text = sd_run("v-manage-mail-groups list " . quoteshellarg($org_) . " json " . $me_, $code);
			$g_ = $code === 0 ? json_decode($text, true) : null;
			$out["GROUPS"] = is_array($g_) ? $g_ : null;
		} else {
			$out["ERROR"] = trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The mail rules could not be read.";
		}
	}
	sd_out($out);
}
if ($view === "connectedsite") {
	if (!preg_match('/^\d{1,9}$/', $arg)) {
		sd_out(["error" => "Unknown site."], 400);
	}
	$text = sd_run("v-manage-sites show " . $arg . " json " . quoteshellarg("actor=" . $_SESSION["user"]), $code);
	$r = $code === 0 ? json_decode($text, true) : null;
	sd_out(is_array($r) ? $r : ["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The site could not be read."], is_array($r) ? 200 : 422);
}
if ($view === "directoryplan") {
	// what a run of the sync would do; nothing is changed
	$text = sd_run("v-sync-directory plan json", $code);
	$r = $code === 0 ? json_decode($text, true) : null;
	sd_out(is_array($r) ? $r : ["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The plan could not be made."], is_array($r) ? 200 : 422);
}
if ($view === "response") {
	if (!$sd_can("response")) {
		sd_out(["error" => "This part is for administrators."], 422);
	}
	sd_out(sd_json("v-list-sys-response json"));
}
if ($view === "holds") {
	// held sign-ins (v-list-mailbox-holds): an administrator account every organization's, any
	// other only its own
	if (!$sd_can("hold_release")) {
		sd_out(["error" => "Your role doesn't include held sign-ins."], 422);
	}
	$me = (string) $_SESSION["user"];
	$every = ($_SESSION["userContext"] ?? "") === "admin";
	$d = sd_json("v-list-mailbox-holds " . ($every ? "" : quoteshellarg("only=" . $me) . " ") . "json");
	$root = preg_match("/^ROOT_USER='([^'\n]+)'$/m", sd_roles_file(), $r_) ? $r_[1] : (string) ($_SESSION["ROOT_USER"] ?? "admin");
	sd_out($d + ["ME" => $me, "ROOT" => $me === $root ? "yes" : "no", "EVERY" => $every ? "yes" : "no"]);
}
if ($view === "mailbox") {
	// one mailbox, for the panel that acts on it (v-list-mailbox-state): an administrator account
	// any organization's, any other only its own
	if (!$sd_can("mailbox_act")) {
		sd_out(["error" => "Your role doesn't include acting on a mailbox."], 422);
	}
	$box = strtolower($arg);
	if (!preg_match('/^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}$/', $box)) {
		sd_out(["error" => "That is not a mailbox."], 422);
	}
	$every = ($_SESSION["userContext"] ?? "") === "admin";
	$text = sd_run("v-list-mailbox-state " . quoteshellarg($box) . " " . ($every ? "" : quoteshellarg("only=" . (string) $_SESSION["user"]) . " ") . "json", $code);
	$d = $code === 0 ? json_decode($text, true) : null;
	if (!is_array($d)) {
		sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $code === 0 ? "" : $text)) ?: "That mailbox could not be read."], 422);
	}
	sd_out($d);
}
if ($view === "mfa") {
	// mailbox authenticators (v-list-mailbox-mfa): an administrator account every organization's,
	// any other only its own. Secrets and answers are never in it; contacts only in part.
	if (!$sd_can("mfa_reset") && !$sd_can("mfa_lift")) {
		sd_out(["error" => "Your role doesn't include authenticators."], 422);
	}
	$me = (string) $_SESSION["user"];
	$every = ($_SESSION["userContext"] ?? "") === "admin";
	$d = sd_json("v-list-mailbox-mfa " . ($every ? "" : quoteshellarg("only=" . $me) . " ") . "json");
	$root = preg_match("/^ROOT_USER='([^'\n]+)'$/m", sd_roles_file(), $r_) ? $r_[1] : (string) ($_SESSION["ROOT_USER"] ?? "admin");
	sd_out($d + ["ME" => $me, "ROOT" => $me === $root ? "yes" : "no", "EVERY" => $every ? "yes" : "no",
		"CAN_RESET" => $sd_can("mfa_reset") ? "yes" : "no", "CAN_LIFT" => $sd_can("mfa_lift") ? "yes" : "no",
		"CAN_RULES" => $every && $sd_can("access") ? "yes" : "no"]);
}
if ($view === "live") {
	// live updates (v-change-sys-live): the token this page connects with. It names the signed-in
	// user and what they may hear news of, by the same rules the views below go by: every account's
	// or their own. The news is only that there is some; the rows still come from those views
	$parts = [];
	if ($sd_can("history") || $sd_can("sites")) {
		$parts[] = "events=" . ($sd_can("history") ? "all" : "own");
	}
	if ($sd_can("hold_release")) {
		$parts[] = "holds=" . (($_SESSION["userContext"] ?? "") === "admin" ? "all" : "own");
	}
	if ($sd_user === "" || $sd_can("mdm") || $sd_can("mdm_all")) {
		$parts[] = "mdm=" . ($sd_user === "" || $sd_can("mdm_all") ? "all" : "own");
	}
	if ($sd_can("bans_view")) {
		$parts[] = "bans=all";
	}
	if ($sd_can("history")) {
		$parts[] = "graph=all";
	}
	$t = $parts && is_file("/usr/local/hestia/bin/v-add-live-token")
		? sd_json("v-add-live-token " . quoteshellarg((string) $_SESSION["user"]) . " " . implode(" ", $parts) . " json") : null;
	sd_out(is_array($t) && !empty($t["TOKEN"]) ? $t : ["OFF" => "yes"]);
}
if ($view === "now") {
	// the "Right now" graph (v-list-security-now): the whole server's counts of the last hour
	if (!$sd_can("history")) {
		sd_out(["error" => "Your role doesn't include the server's history."], 422);
	}
	$d = is_file("/usr/local/hestia/bin/v-list-security-now") ? sd_json("v-list-security-now json") : null;
	sd_out(is_array($d) && !empty($d["MINUTES"]) ? $d : ["OFF" => "yes"]);
}
if ($view === "events") {
	// the security event log (v-list-security-events): everything with "history"; a user (or an
	// administrator whose role has only their own websites) sees only their own account's
	if (!$sd_can("history") && !$sd_can("sites")) {
		sd_out(["error" => "Your role doesn't include the event log."], 422);
	}
	parse_str((string) ($_GET["arg"] ?? ""), $q);
	$args = [];
	$checks = ["mailbox" => '/^[A-Za-z0-9._%+*-]*@[A-Za-z0-9.-]+$/', "ip" => '/^[0-9a-fA-F:.]{2,45}$/', "kind" => '/^[a-z_]{1,20}$/',
		"source" => '/^[a-z0-9]{1,12}$/', "days" => '/^\d{1,3}$/', "before" => '/^\d{1,12}$/', "account" => '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/'];
	foreach ($checks as $k => $re) {
		$v = trim((string) ($q[$k] ?? ""));
		if ($v === "") {
			continue;
		}
		if (!preg_match($re, $v)) {
			sd_out(["error" => "That " . $k . " doesn't look right."], 400);
		}
		$args[] = quoteshellarg($k . "=" . $v);
	}
	// words to look for; and a larger list for an export (CSV or a printed report)
	$text = trim((string) ($q["text"] ?? ""));
	if ($text !== "") {
		if (strlen($text) > 100 || preg_match("/[\\x00-\\x1f]/", $text)) {
			sd_out(["error" => "Search for at most 100 characters."], 400);
		}
		$args[] = quoteshellarg("text=" . $text);
	}
	$limit = ($q["export"] ?? "") === "1" ? 5000 : 300;
	$all = $sd_can("history");
	if (!$all) {
		$args[] = quoteshellarg("only=" . $sd_user);
	}
	if (($q["unusual"] ?? "") === "1") {
		$args[] = "unusual";
	}
	// the reader, so reading events that aren't only their own is recorded (the paper trail)
	$args[] = quoteshellarg("viewer=" . (string) $_SESSION["user"]);
	$list = sd_json("v-list-security-events " . implode(" ", $args) . " limit=" . $limit . " json");
	// one mailbox: its usual places too (for a user, only a mailbox of their own mail domains)
	$places = null;
	$box = strtolower(trim((string) ($q["mailbox"] ?? "")));
	if (preg_match('/^[a-z0-9._%+-]+@([a-z0-9.-]+)$/', $box, $bm)) {
		$mine = $all;
		if (!$mine) {
			sd_run("v-list-mail-domain " . quoteshellarg($sd_user) . " " . quoteshellarg($bm[1]) . " json", $code);
			$mine = $code === 0;
		}
		if ($mine) {
			$places = sd_json("v-list-mailbox-places " . quoteshellarg($box) . " json");
		}
	}
	// with no account or mailbox picked: each account's events in the period (the way into one account's trail)
	$accounts = null;
	if (($q["export"] ?? "") !== "1" && trim((string) ($q["account"] ?? "")) === "" && $box === "") {
		$days = preg_match('/^\d{1,3}$/', (string) ($q["days"] ?? "")) ? (int) $q["days"] : 7;
		$accounts = sd_json("v-list-security-events accounts days=" . $days . ($all ? "" : " " . quoteshellarg("only=" . $sd_user)) . " json");
	}
	sd_out(["EVENTS" => is_array($list) ? $list : [], "ALL" => $all ? "yes" : "no", "ME" => (string) $_SESSION["user"],
		"PLACES" => is_array($places) ? $places : null, "CAN_CHANGE" => $sd_can("response") ? "yes" : "no",
		"LIMIT" => $limit, "ACCOUNTS" => is_array($accounts) ? $accounts : null,
		"FILTERS" => sd_json("v-manage-events-filters " . quoteshellarg((string) $_SESSION["user"]) . " list json") ?: [],
		"TRAIL" => sd_json("v-check-events-trail status json"), "HOST" => gethostname()]);
}
if ($view === "roles") {
	if (!$sd_can("access")) {
		sd_out(["error" => "Your role doesn't include giving roles."], 422);
	}
	$roles = sd_json("v-list-security-dashboard-users json");
	if (is_array($roles)) {
		$roles["ME"] = (string) $_SESSION["user"];
		$roles["MY_CAPS"] = $sd_caps;
	}
	sd_out($roles);
}
if ($view === "land") {
	// the outline of the world the threat map is drawn on (the panel's own map uses the same)
	$sd_world = $_SERVER["DOCUMENT_ROOT"] . "/templates/includes/crowdsec_world.php";
	if (!is_file($sd_world)) {
		sd_out(["error" => "The world map is not installed."], 404);
	}
	include_once $sd_world;
	header("Cache-Control: private, max-age=86400");
	sd_out(["W" => CS_WORLD_W, "H" => CS_WORLD_H, "LAND" => CS_WORLD_LAND]);
}
// passkeys (v-list-user-passkeys): every account's, and what this browser needs to add one
if ($view === "passkeys") {
	if (!is_file("/usr/local/hestia/bin/v-list-user-passkeys")) {
		sd_out(["error" => "Passkeys are not installed."], 404);
	}
	$me = (string) $_SESSION["user"];
	$all = $sd_user !== ""
		? array_values(array_filter(sd_json("v-list-user-passkeys all json"), fn($u) => ($u["USER"] ?? "") === $sd_user))
		: sd_json("v-list-user-passkeys all json");
	$mine = sd_json("v-list-user-passkeys " . quoteshellarg($me) . " options");
	$_SESSION["passkey_add_challenge"] = rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");
	sd_out(["USERS" => $all, "ME" => $me, "ADD" => [
		"challenge" => $_SESSION["passkey_add_challenge"], "rp" => $mine["RP_ID"], "userId" => $mine["USER_ID"],
		"user" => $me, "ids" => $mine["IDS"],
	]]);
}
// the device report (v-list-mdm-report): everybody's devices, or the viewer's own
if ($view === "mdmreport") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-report")) {
		sd_out(["error" => "The device report is not installed."], 404);
	}
	$span = in_array((int) $arg, [7, 30, 90, 365], true) ? (int) $arg : 30;
	$whose = $sd_user === "" || $sd_can("mdm_all") ? "all" : quoteshellarg((string) $_SESSION["user"]);
	sd_out(sd_json("v-list-mdm-report " . $span . " " . $whose . " json"));
}
// whether the device map is drawn from the offline copy right now (v-list-mdm-map-tile state)
if ($view === "mdmmapstate") {
	session_write_close();
	sd_out(sd_json("v-list-mdm-map-tile state"));
}
// the approximate street address where a device was last placed (v-list-mdm-device-address)
if ($view === "mdmaddress") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-device-address")) {
		sd_out(["error" => "Addresses are not installed."], 404);
	}
	[$who, $id] = array_pad(explode(":", $arg, 2), 2, "");
	if (!preg_match('/^[[:alnum:]][-.\w]{0,30}$/', $who) || !preg_match('/^[0-9a-f]{16}$/', $id)) {
		sd_out(["error" => "Unknown device."], 400);
	}
	if ($sd_user !== "" && !$sd_can("mdm_all") && $who !== (string) $_SESSION["user"]) {
		sd_out(["error" => "Your role doesn't include this part. An administrator can change it."], 422);
	}
	session_write_close();
	sd_out(sd_json("v-list-mdm-device-address " . quoteshellarg($who) . " " . quoteshellarg($id) . " json"));
}
// one square of the street map under the devices (v-list-mdm-map-tile): a picture, not json
if ($view === "mdmtile") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-map-tile")) {
		sd_out(["error" => "The map is not installed."], 404);
	}
	$whose = $sd_user === "" || $sd_can("mdm_all") ? "all" : quoteshellarg((string) $_SESSION["user"]);
	// nothing is written to the session here: let it go, so the squares of a map load side by side
	session_write_close();
	$text = sd_run("v-list-mdm-map-tile " . max(0, (int) ($_GET["z"] ?? 0)) . " " . max(0, (int) ($_GET["x"] ?? 0)) . " " . max(0, (int) ($_GET["y"] ?? 0)) . " " . $whose, $code);
	$png = $code === 0 ? base64_decode(trim($text), true) : false;
	if ($png === false || $png === "") {
		// a blank square, not an error: a map asks for many squares at once, and a burst of
		// "not found" answers looks like somebody scanning the server, so CrowdSec bans the viewer
		header("Content-Type: image/png");
		header("Cache-Control: no-store");
		header("X-Map-Square: missing");
		echo base64_decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=");
		exit();
	}
	header("Content-Type: image/png");
	header("Cache-Control: private, max-age=2592000, immutable");
	header_remove("Pragma");
	header_remove("Expires");
	echo $png;
	exit();
}
// devices (v-list-mdm-devices): the inventory with the device policy, and what happened to devices
if ($view === "mdm" || $view === "mdmevents") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-devices")) {
		sd_out(["error" => "Device management is not installed."], 404);
	}
	$me = (string) $_SESSION["user"];
	$every = $sd_user === "" || $sd_can("mdm_all");
	if ($view === "mdmevents") {
		sd_out(["EVENTS" => sd_json("v-list-mdm-events 90 " . ($every ? "all" : quoteshellarg($me)) . " json")]);
	}
	$manage = $sd_user === "" || $sd_can("mdm_manage");
	$accounts = [$me];
	if ($manage && is_file("/usr/local/hestia/bin/v-list-user-devices")) {
		$accounts = array_values(array_filter(array_map(fn($u) => (string) ($u["USER"] ?? ""), sd_json("v-list-user-devices all json"))));
	}
	$android = is_file("/usr/local/hestia/bin/v-change-sys-mdm-android") ? sd_json("v-change-sys-mdm-android status json") : [];
	$android = is_array($android) ? $android : [];
	$windows = is_file("/usr/local/hestia/bin/v-change-sys-mdm-windows") ? sd_json("v-change-sys-mdm-windows status json") : [];
	$windows = is_array($windows) ? $windows : [];
	$apple = is_file("/usr/local/hestia/bin/v-change-sys-mdm-apple") ? sd_json("v-change-sys-mdm-apple status json") : [];
	$apple = is_array($apple) ? $apple : [];
	sd_out([
		"APPLE" => $manage ? $apple : ["ON" => (string) ($apple["ON"] ?? "no")],
		"ANDROID" => $manage ? $android : ["ENTERPRISE" => empty($android["ENTERPRISE"]) ? "" : "yes"],
		"WINDOWS" => $manage ? $windows : ["ON" => (string) ($windows["ON"] ?? "no")],
		"DEVICES" => sd_json("v-list-mdm-devices " . ($every ? "all" : quoteshellarg($me)) . " json " . quoteshellarg("for:" . $me)),
		"APKS" => $manage && is_file("/usr/local/hestia/bin/v-list-mdm-apks") ? sd_json("v-list-mdm-apks json") : [],
		"POLICY" => sd_json("v-list-mdm-policy json"),
		"CAN" => ["all" => $every, "manage" => $manage],
		"ME" => $me, "ADMIN" => $sd_user === "", "ACCOUNTS" => $accounts,
	]);
}
// every program on the organization's devices, once each (v-list-mdm-software)
if ($view === "mdmsoftware") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-software")) {
		sd_out(["error" => "The list of programs is not installed."], 404);
	}
	sd_out(sd_json("v-list-mdm-software " . ($sd_user === "" || $sd_can("mdm_all") ? "all" : quoteshellarg((string) $_SESSION["user"])) . " json"));
}
// the update manager (v-list-sys-patches): the server's packages, the rings and each device's updates
if ($view === "patches") {
	if (!is_file("/usr/local/hestia/bin/v-list-sys-patches")) {
		sd_out(["error" => "The update manager is not installed."], 404);
	}
	sd_out(sd_json("v-list-sys-patches json"));
}
// temporary admin rights on the organization's PCs (v-list-mdm-admin)
if ($view === "pcadmin") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-admin")) {
		sd_out(["error" => "Admin rights are not installed."], 404);
	}
	sd_out(sd_json("v-list-mdm-admin json"));
}
// the antivirus of the organization's computers, and this server's own (v-list-mdm-antivirus)
if ($view === "mdmantivirus") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-antivirus")) {
		sd_out(["error" => "Antivirus management is not installed."], 404);
	}
	sd_out(sd_json("v-list-mdm-antivirus json"));
}
// the firewall rules and the USB drives of the organization's Windows PCs (v-list-mdm-control)
if ($view === "mdmcontrol") {
	if (!is_file("/usr/local/hestia/bin/v-list-mdm-control")) {
		sd_out(["error" => "The firewall and USB settings are not installed."], 404);
	}
	sd_out(sd_json("v-list-mdm-control json"));
}
// computers registered with the computer check (v-list-user-devices), every account's
// trusted devices (v-list-footprint-trust): browsers that skip the second factor while their sign-ins look as usual
if ($view === "trusted") {
	if (!is_file("/usr/local/hestia/bin/v-list-footprint-trust")) {
		sd_out(["error" => "Trusted devices are not installed."], 404);
	}
	$rows = sd_json("v-list-footprint-trust " . ($sd_user !== "" ? quoteshellarg($sd_user) : "all") . " json");
	$here = function_exists("hcp_td_cookie") ? substr((string) hcp_td_cookie(), 0, 16) : "";
	sd_out(["ROWS" => $rows, "HERE" => $here, "ME" => (string) $_SESSION["user"]]);
}
if ($view === "computers") {
	if (!is_file("/usr/local/hestia/bin/v-list-user-devices")) {
		sd_out(["error" => "The computer check is not installed."], 404);
	}
	$all = sd_json("v-list-user-devices all json");
	if ($sd_user !== "") {
		$all = array_values(array_filter($all, fn($u) => ($u["USER"] ?? "") === $sd_user));
	}
	sd_out(["USERS" => $all, "ME" => (string) $_SESSION["user"]]);
}
// the address this page is being looked at from
if ($view === "me") {
	$me = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
	sd_out(["IP" => sd_address($me)]);
}
// what the panel's Security tab shows, as json; a user without the server's history: the attacks
// on their own websites
if ($view === "patterns") {
	$only = $sd_user !== "" && !$sd_can("history") ? " " . quoteshellarg("--sites=" . implode(",", sd_domains($sd_user))) : "";
	sd_out(sd_json("v-list-security-patterns " . $days . " json" . $only));
}
// the account itself: who, the role and what it allows, its websites and their Cloudflare zones
if ($view === "profile") {
	$me = (string) $_SESSION["user"];
	$roles = sd_json("v-list-security-dashboard-users json");
	$account = array_values(array_filter($roles["ACCOUNTS"] ?? [], fn($a) => ($a["USER"] ?? "") === $me))[0] ?? [];
	$role = ($account["ROLE"] ?? "default") === "default" ? (string) ($roles["DEFAULT"] ?? "") : (string) $account["ROLE"];
	$names = array_column($roles["ROLES"] ?? [], "NAME", "KEY");
	$labels = array_column($roles["CAPS"] ?? [], "LABEL", "KEY");
	$web = sd_domains($me);
	$blocks = $sd_can("bans_own") ? sd_json("v-list-web-domains-blocks " . quoteshellarg($me) . " json") : null;
	sd_out([
		"USER" => $me, "ADMIN" => $sd_admin ? "yes" : "no",
		"ROLE" => $role === "main" ? "Main administrator" : ($names[$role] ?? $role), "DEFAULT" => ($account["ROLE"] ?? "default") === "default" ? "yes" : "no",
		"CAN" => array_values(array_map(fn($c) => $labels[$c] ?? $c, $sd_caps)),
		"SITES" => $web, "DNS" => sd_dns_domains($me),
		"ZONES" => $sd_can("cloudflare_own") || $sd_admin ? sd_user_zones($me) : null,
		"BLOCKS" => $blocks === null ? null : count($blocks["BLOCKS"] ?? []),
	]);
}
// the user's domains: their websites, DNS domains and the Cloudflare zones that hold them
if ($view === "mydomains") {
	$me = $sd_user !== "" ? $sd_user : (string) $_SESSION["user"];
	$sites = sd_domains($me);
	$attacks = [];
	if ($sd_can("sites") || $sd_can("sites_all")) {
		$text = sd_run("v-list-security-dashboard sites", $code);
		$known = $code === 0 ? json_decode($text, true) : null;
		$attacks = is_array($known) ? array_values(array_intersect($sites, array_map("strtolower", $known))) : [];
	}
	sd_out(["USER" => $me, "SITES" => $sites, "DNS" => sd_dns_domains($me), "WATCHED" => $attacks,
		"ZONES" => $sd_can("cloudflare_own") || $sd_can("cloudflare") ? sd_user_zones($me) : null]);
}
// addresses kept away from a user's websites, and who has been attacking those websites
if ($view === "siteblocks") {
	$who = sd_block_owner($sd_user, $arg !== "" ? $arg : (string) $_SESSION["user"]);
	$list = sd_json("v-list-web-domains-blocks " . quoteshellarg($who) . " json");
	$domains = $sd_user !== "" ? sd_domains($who) : $list["SITES"];
	$seen = $domains ? sd_json("v-list-security-patterns " . $days . " json " . quoteshellarg("--sites=" . implode(",", $domains))) : [];
	// the server's own bans on those attackers, to look at
	$attackers = $seen["ATTACKERS"] ?? [];
	$ips = array_flip(array_column($attackers, "IP"));
	$bans = [];
	foreach (sd_json("v-list-crowdsec-decisions '' json") as $d) {
		$v = (string) ($d["VALUE"] ?? ($d["IP"] ?? ""));
		if ($v !== "" && isset($ips[$v])) {
			$bans[$v] = (string) ($d["EXPIRATION"] ?? ($d["DURATION"] ?? ""));
		}
	}
	$browsers = is_file("/usr/local/hestia/bin/v-list-user-browser-blocks") ? sd_json("v-list-user-browser-blocks " . quoteshellarg($who) . " json")["BLOCKS"] ?? [] : [];
	sd_out(["USER" => $who, "BROWSERS" => $browsers, "SITES" => $list["SITES"], "BLOCKS" => $list["BLOCKS"], "ATTACKERS" => $attackers, "BANNED" => $bans]);
}
// the visitors of the user's websites (or everybody's) on the US metro map
if ($view === "visitormap") {
	if (!is_file("/usr/local/hestia/bin/v-list-footprint")) {
		sd_out(["error" => "Visitor footprints are not installed."], 404);
	}
	sd_out(sd_json("v-list-footprint usmap " . $days . " json" . $sd_scope));
}
// visitor footprints (v-change-sys-footprint): the Visitors view, and one visitor or account
if ($view === "visitors") {
	if (!is_file("/usr/local/hestia/bin/v-list-footprint")) {
		sd_out(["ON" => "missing"]);
	}
	sd_out(sd_json("v-list-footprint dashboard " . $days . " json" . $sd_scope));
}
if ($view === "visitor") {
	$key = $arg;
	$is_id = (bool) preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $key);
	$is_user = !$is_id && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $key) && !filter_var($key, FILTER_VALIDATE_IP) &&
		!in_array($key, ["summary", "recent", "profiles", "dashboard"], true);
	if (!$is_id && !$is_user && sd_address($key) === "") {
		sd_out(["error" => "Look up a visitor id, an address or an account name."], 400);
	}
	$found = sd_json("v-list-footprint " . quoteshellarg($key) . " json" . $sd_scope);
	sd_out([
		"KEY" => $key,
		"KIND" => $is_id ? "visitor" : ($is_user ? "user" : "address"),
		"VISITORS" => $found,
		// who blocks which browser: an administrator sees every account's, a user their own
		"BROWSERS" => $sd_can("bans_own") && is_file("/usr/local/hestia/bin/v-list-user-browser-blocks")
			? sd_json("v-list-user-browser-blocks " . quoteshellarg($sd_user !== "" ? $sd_user : "all") . " json") : null,
		"HERE" => (string) ($_SESSION["hcp_fp_visitor"] ?? ""),
		"PROFILE" => $is_user && ($sd_scope === "" || $key === $sd_user) ? sd_json("v-list-user-security-profile " . quoteshellarg($key) . " json") : null,
	]);
}
if ($view === "bans") {
	sd_out(sd_json("v-list-crowdsec-decisions '' json"));
}
if ($view === "allowlist") {
	$list = [];
	foreach (sd_json("v-list-crowdsec-allowlist json") as $k => $item) {
		$item = is_array($item) ? $item : ["VALUE" => $item];
		$value = (string) ($item["VALUE"] ?? ($item["IP"] ?? (is_string($k) ? $k : "")));
		if ($value !== "") {
			$list[] = [
				"VALUE" => $value,
				"NOTE" => (string) ($item["DESCRIPTION"] ?? ($item["COMMENT"] ?? "")),
				"ADDED" => (string) ($item["CREATED"] ?? ($item["CREATED_AT"] ?? "")),
				"ENDS" => (string) ($item["EXPIRATION"] ?? ($item["EXPIRES"] ?? "")),
			];
		}
	}
	sd_out($list);
}
if ($view === "blocklists") {
	sd_out(sd_json("v-list-crowdsec-blocklists json"));
}
if ($view === "status") {
	sd_out(["STATUS" => sd_json("v-list-crowdsec-status json"), "COLLECTIONS" => sd_json("v-list-crowdsec-collections json"),
		"KIT" => sd_json("v-list-sys-kit-services json"),
		"USERS" => str_contains((string) @file_get_contents("/usr/local/hestia/data/security-dashboard.users"), "USERS='yes'") ? "yes" : "no"]);
}
if ($view === "cloudflare") {
	$cf = sd_json("v-list-sys-cloudflare json");
	unset($cf["ACCOUNT_ID"]);
	sd_out(["SETTINGS" => $cf, "ZONES" => sd_json("v-list-cloudflare-zones '' json")]);
}
if ($view === "usgeo") {
	// the same areas in latitude and longitude, for Google Maps
	header("Cache-Control: private, max-age=86400");
	sd_out(sd_json("v-list-security-dashboard usgeo"));
}
if ($view === "usmap") {
	// the shapes of the US metro area map: the same until the Census boundaries change
	header("Cache-Control: private, max-age=86400");
	sd_out(sd_json("v-list-security-dashboard usmap"));
}
if (in_array($view, ["overview", "timeline", "geo", "world", "us"], true)) {
	$cmd = $view . " " . $days;
	// what happened to enrolled devices joins the overview's list: everybody's, or the viewer's own
	if ($view === "overview" && ($sd_user === "" || $sd_can("mdm") || $sd_can("mdm_all"))) {
		$cmd .= " " . quoteshellarg("devices:" . ($sd_user === "" || $sd_can("mdm_all") ? "all" : $sd_user));
	}
} elseif ($view === "address") {
	if (sd_address($arg) === "") {
		sd_out(["error" => "That is not an address. An address looks like 203.0.113.9."], 400);
	}
	$cmd = "address " . quoteshellarg(sd_address($arg));
} elseif ($view === "sites") {
	if ($sd_user !== "" && !$sd_can("sites_all")) {
		$mine = sd_domains($sd_user);
		sd_out(array_values(array_filter(sd_json("v-list-security-dashboard sites"), fn($d) => in_array(strtolower((string) $d), $mine, true))));
	}
	$cmd = "sites";
} elseif ($view === "site") {
	if (!preg_match('/^[a-z0-9.-]{1,253}$/', strtolower($arg))) {
		sd_out(["error" => "That is not a website of this server."], 400);
	}
	if ($sd_user !== "" && !$sd_can("sites_all") && !in_array(strtolower($arg), sd_domains($sd_user), true)) {
		sd_out(["error" => "That is not one of your websites."], 422);
	}
	$cmd = "site " . quoteshellarg(strtolower($arg)) . " " . $days;
} else {
	sd_out(["error" => "Unknown view."], 400);
}
$text = sd_run("v-list-security-dashboard " . $cmd, $code);
if ($code !== 0) {
	sd_out(["error" => trim(preg_replace('/^Error:\s*/', "", $text)) ?: "The security history could not be read."], 500);
}
echo $text;
