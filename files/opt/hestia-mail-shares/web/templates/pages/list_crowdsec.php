<?php
// The dark theme needs lighter status and secondary text colours than the light ones
// (the built-in dark theme, or a custom one whose name ends in -dark)
$cs_theme = (string) (!empty($_SESSION["userTheme"]) ? $_SESSION["userTheme"] : $_SESSION["THEME"] ?? "");
$cs_dark = $cs_theme === "dark" || substr($cs_theme, -5) === "-dark";
?>
<style>
	/* Security page: summary cards, collapsible forms, table filters and domain cards */
	/* Text colours readable on the page and on cards (the panel's icon and alert colours are too pale for text) */
	:root { --cs-dim: #6a6a6a; --cs-bad: #c02b2c; --cs-good: #1b7a2b; --cs-warn: #8a5a00; }
	<?php if ($cs_dark) { ?>
	:root { --cs-dim: #b4b4b4; --cs-bad: #ff9d9d; --cs-good: #37cf39; --cs-warn: #ffc043; }
	<?php } ?>
	.cs-cards { padding-left: 20px; padding-right: 20px; }
	.cs-stat { display: block; text-decoration: none; transition: border-color 0.15s; }
	.cs-stat:hover, .cs-stat:focus-visible { border-color: var(--color-text-link); }
	.cs-stat.is-active { border-color: var(--color-text-link-hover); }
	.cs-stat .card-content { text-align: left; padding: 14px 16px; }
	.cs-stat-label { font-size: 0.8rem; font-weight: 600; text-transform: uppercase; }
	.cs-stat-value { font-size: 1.7rem; font-weight: 700; line-height: 1.3; margin-top: 4px; }
	.cs-stat-value.is-bad { color: var(--cs-bad); }
	.cs-stat-value.is-good { color: var(--cs-good); }
	.cs-stat-note { font-size: 0.75rem; color: var(--cs-dim); min-height: 1.2em; }
	.cs-block { padding-left: 20px; padding-right: 20px; }
	.cs-details > summary { list-style: none; }
	.cs-details > summary::-webkit-details-marker { display: none; }
	.cs-details[open] > summary { margin-bottom: 12px; }
	.cs-details[open] { margin-bottom: 10px; }
	/* The fold-out forms (ban, allowlist, rules) as a framed panel */
	.cs-details > form { padding: 16px; border: 1px solid rgb(128 128 128 / 30%); border-radius: 6px; }
	.cs-form-row { display: grid; gap: 12px 14px; }
	.cs-form-row > div { min-width: 0; }
	.cs-form-row .form-control, .cs-form-row .form-select { width: 100%; box-sizing: border-box; }
	/* The submit button, as tall as the panel's inputs beside it (16px text at 1.5 lines, 8px padding, 1px border) */
	.cs-form-row .button[type="submit"] { width: 100%; height: calc(16px * 1.5 + 18px); padding-top: 0; padding-bottom: 0; justify-content: center; box-sizing: border-box; }
	.cs-filter { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
	.cs-filter[hidden] { display: none; }
	.cs-filter .form-control { max-width: 320px; }
	.cs-domains { display: grid; gap: 20px; }
	.cs-domain { margin-bottom: 0; }
	.cs-domain .card-content { text-align: left; padding: 16px; }
	.cs-domain-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
	.cs-domain-name { font-size: 1rem; font-weight: 600; word-break: break-all; }
	.cs-pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.cs-pill { display: inline-block; padding: 1px 10px; border-radius: 10px; border: 1px solid rgb(128 128 128 / 40%); font-size: 0.75rem; font-weight: 600; text-decoration: none; }
	.cs-pill.is-bad { color: var(--cs-bad); border-color: currentcolor; }
	.cs-lists { display: grid; gap: 15px; margin-bottom: 12px; }
	.cs-list-title { font-size: 0.8rem; font-weight: 600; text-transform: uppercase; margin-bottom: 6px; }
	.cs-rule { display: flex; align-items: center; gap: 8px; padding: 6px 0; border-top: 1px solid rgb(128 128 128 / 25%); font-size: 0.85rem; }
	.cs-rule-main { flex: 1; min-width: 0; word-break: break-all; }
	.cs-rule-meta { display: block; font-size: 0.75rem; color: var(--cs-dim); }
	/* Delete a rule: a full-size touch target that leaves the row as tall as it was */
	.cs-rule-del { display: inline-flex; align-items: center; justify-content: center; flex: none; min-width: 44px; min-height: 44px; margin: -6px -12px -6px 0; }
	.cs-empty { font-size: 0.85rem; color: var(--cs-dim); }
	/* Alerts: one two-line row per alert */
	.cs-alerts { display: grid; gap: 8px; }
	.cs-alert { display: grid; grid-template-columns: 40px minmax(0, 1fr); gap: 4px 14px; align-items: center; padding: 12px 16px; border: 1px solid rgb(128 128 128 / 25%); border-radius: 6px; }
	.cs-alert:hover { border-color: rgb(128 128 128 / 50%); }
	.cs-alert-title { grid-column: 2; grid-row: 1; display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 10px; min-width: 0; }
	.cs-alert-meta { grid-column: 2; grid-row: 2; }
	.cs-alert-side { grid-column: 2; grid-row: 3; }
	.cs-alert-icon { grid-column: 1; grid-row: 1 / span 2; width: 40px; height: 40px; border-radius: 50%; display: flex; align-items: center; justify-content: center; background: rgb(128 128 128 / 15%); font-size: 1rem; }
	.cs-alert-name { font-weight: 600; }
	.cs-alert-scenario { font-size: 0.75rem; color: var(--cs-dim); overflow-wrap: anywhere; }
	.cs-alert-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 16px; font-size: 0.8rem; min-width: 0; }
	/* An item longer than the row wraps inside it (a long sentence, an IPv6 address) */
	.cs-alert-meta > span { display: inline-flex; align-items: center; gap: 6px; min-width: 0; overflow-wrap: anywhere; }
	.cs-alert-meta > .is-warn { color: var(--cs-warn); }
	.cs-alert-meta > .is-bad { color: var(--cs-bad); }
	.cs-alert-ip { font-weight: 700; font-size: 0.85rem; }
	.cs-alert-as { color: var(--cs-dim); max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	.cs-alert-side { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
	.cs-status { display: inline-block; padding: 1px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; border: 1px solid rgb(128 128 128 / 40%); white-space: nowrap; }
	.cs-status.is-banned { color: var(--cs-bad); border-color: currentcolor; }
	.cs-status.is-open { color: var(--cs-dim); }
	.cs-status.is-ok { color: var(--cs-good); border-color: currentcolor; }
	.cs-alert .button { padding: 2px 10px; min-width: 0; min-height: 0; font-size: 0.75rem; }
	.cs-left { font-variant-numeric: tabular-nums; white-space: nowrap; }
	.cs-catalog-grid { display: grid; gap: 10px; grid-template-columns: repeat(auto-fill, minmax(min(260px, 100%), 1fr)); max-height: 520px; overflow-y: auto; padding: 2px; }
	.cs-coll { position: relative; display: flex; gap: 10px; align-items: flex-start; padding: 10px 12px; border: 1px solid rgb(128 128 128 / 30%); border-radius: 6px; cursor: pointer; margin: 0; }
	.cs-coll[hidden] { display: none; }
	.cs-coll:hover { border-color: rgb(128 128 128 / 60%); }
	.cs-coll:has(input:checked) { border-color: var(--color-text-link); }
	/* Hestia draws checkboxes absolutely positioned (for .form-check): keep them inside the card, so they scroll with it */
	.cs-coll input.form-check-input { position: static; margin: 3px 0 0 0; flex: none; }
	.cs-coll-body { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
	.cs-coll-name { font-weight: 600; overflow-wrap: anywhere; }
	.cs-coll-desc { font-size: 0.8rem; color: var(--cs-dim); }
	.cs-coll-why { font-size: 0.75rem; font-weight: 600; }
	.cs-catalog-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-top: 12px; padding-top: 12px; border-top: 1px solid rgb(128 128 128 / 25%); font-size: 0.85rem; }
	.cs-left.is-expired { color: var(--cs-dim); }
	.cs-chips { display: flex; flex-wrap: wrap; gap: 6px; }
	.cs-chip { padding: 3px 12px; border-radius: 14px; border: 1px solid rgb(128 128 128 / 40%); background: transparent; color: inherit; font: inherit; font-size: 0.8rem; cursor: pointer; }
	.cs-chip.is-active { border-color: var(--color-text-link); color: var(--color-text-link); font-weight: 600; }
	.cs-chip-count { color: var(--cs-dim); margin-left: 4px; }
	.cs-chip.is-active .cs-chip-count { color: inherit; }
	@media (min-width: 768px) {
		.cs-form-row { grid-template-columns: 2fr 1fr 2fr auto; align-items: end; }
		.cs-form-row .button[type="submit"] { width: auto; min-width: 110px; }
		.cs-form-row.cs-form-row-2 { grid-template-columns: 2fr 3fr auto; }
		.cs-lists { grid-template-columns: 1fr 1fr; }
		.cs-alert { grid-template-columns: 40px minmax(0, 1fr) auto; }
		.cs-alert-side { grid-column: 3; grid-row: 1 / span 2; justify-content: flex-end; }
	}
	@media (min-width: 1024px) {
		.cs-cards, .cs-block { padding-left: 0; padding-right: 0; }
	}
	/* Threat map (Status): a dark screen in either theme, an arc from each source to this server */
	.cs-map { position: relative; overflow: hidden; border-radius: 8px; border: 1px solid #143640; background: radial-gradient(ellipse at 50% 40%, #0b1c23 0%, #060e12 75%); color: #cfe6ec; font-size: 0.8rem; }
	.cs-map .k-ssh { --k: #ff4d6d; }
	.cs-map .k-web { --k: #ffb020; }
	.cs-map .k-mail { --k: #3fbcff; }
	.cs-map .k-other { --k: #b58cff; }
	.cs-map-svg { display: block; width: 100%; height: auto; }
	.cs-map-gridline { stroke: #12303a; stroke-width: 0.5; }
	.cs-map-land { fill: #0c1e25; stroke: #2a8696; stroke-width: 0.55; stroke-linejoin: round; }
	.cs-map-trail { fill: none; stroke: var(--k); stroke-width: 0.5; opacity: 0.13; }
	.cs-map-shot { fill: none; stroke: var(--k); stroke-width: 1.3; stroke-linecap: round; filter: drop-shadow(0 0 2px var(--k)); }
	.cs-map-hit { fill: none; stroke: var(--k); stroke-width: 0.15; transform-box: fill-box; transform-origin: center; }
	.cs-map-dot { fill: var(--k); fill-opacity: 0.7; stroke: var(--k); stroke-width: 0.6; cursor: pointer; outline: none; }
	.cs-map-dot:hover, .cs-map-dot:focus, .cs-map-dot.is-on { fill-opacity: 1; stroke: #fff; stroke-width: 1.2; }
	.cs-map-dot:focus-visible { stroke-width: 2; outline: 2px solid #5ee7ff; outline-offset: 2px; }
	.cs-map[data-range="24h"] .cs-map-trail:not(.is-24h), .cs-map[data-range="24h"] .cs-map-dot:not(.is-24h) { display: none; }
	.cs-map-server-dot { fill: #e9fbff; }
	/* The ring stands still until the script starts the motion (it does not for reduced motion, or when paused) */
	.cs-map-server-ring { fill: none; stroke: #5ee7ff; stroke-width: 1; transform-box: fill-box; transform-origin: center; opacity: 0.5; transform: scale(2); }
	.cs-map.is-playing .cs-map-server-ring { animation: cs-map-ring 2.4s ease-out infinite; }
	@keyframes cs-map-ring { from { transform: scale(0.6); opacity: 0.9; } to { transform: scale(3.2); opacity: 0; } }
	.cs-map-legend { position: absolute; left: 14px; top: 14px; padding: 10px 12px; border: 1px solid #17404b; border-radius: 6px; background: rgb(6 14 18 / 78%); min-width: 150px; }
	.cs-map-legend-title { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: #5ee7ff; margin-bottom: 6px; }
	.cs-map-legend-row { display: flex; align-items: center; gap: 8px; line-height: 1.9; }
	.cs-map-legend-n { margin-left: auto; padding-left: 14px; font-variant-numeric: tabular-nums; color: #8fb4bd; }
	.cs-map-legend-server { border-top: 1px solid #17404b; margin-top: 4px; padding-top: 4px; }
	.cs-map-swatch { width: 9px; height: 9px; border-radius: 50%; background: var(--k); box-shadow: 0 0 6px var(--k); flex: none; }
	.cs-map-swatch.is-server { background: #e9fbff; box-shadow: 0 0 0 2px #0b1c23, 0 0 0 3px #5ee7ff; }
	.cs-map-top { position: absolute; right: 14px; top: 14px; display: flex; flex-direction: column; align-items: flex-end; gap: 8px; }
	.cs-map-controls { display: flex; gap: 8px; }
	.cs-map-pause { border: 1px solid #2a8696; border-radius: 6px; background: rgb(6 14 18 / 78%); color: #8fb4bd; font: inherit; font-size: 0.75rem; padding: 4px 10px; min-width: 32px; cursor: pointer; }
	.cs-map-pause[hidden] { display: none; }
	.cs-map-pause:hover { color: #e9fbff; }
	.cs-map-pause:focus-visible { outline: 2px solid #5ee7ff; outline-offset: 2px; }
	.cs-map-range { display: inline-flex; border: 1px solid #2a8696; border-radius: 6px; overflow: hidden; background: rgb(6 14 18 / 78%); }
	.cs-map-range button { border: 0; background: transparent; color: #8fb4bd; font: inherit; font-size: 0.75rem; padding: 4px 12px; cursor: pointer; }
	.cs-map-range button.is-active { background: #12353f; color: #e9fbff; font-weight: 600; }
	.cs-map-range button:focus-visible { outline: 2px solid #5ee7ff; outline-offset: -2px; }
	.cs-map-total { text-align: right; padding: 6px 10px; border-radius: 6px; background: rgb(6 14 18 / 78%); color: #8fb4bd; }
	.cs-map-total-n { display: block; font-size: 1.6rem; font-weight: 700; line-height: 1.1; color: #e9fbff; font-variant-numeric: tabular-nums; }
	.cs-map-tip { position: absolute; z-index: 2; max-width: 260px; padding: 9px 11px; border: 1px solid #1f5361; border-radius: 6px; background: rgb(5 12 16 / 94%); color: #cfe6ec; pointer-events: none; box-shadow: 0 6px 20px rgb(0 0 0 / 45%); }
	.cs-map-tip[hidden] { display: none; }
	.cs-map-tip b { display: block; color: #fff; font-size: 0.85rem; margin-bottom: 2px; }
	.cs-map-tip span { display: block; line-height: 1.5; }
	.cs-map-tip .cs-map-tip-kind { color: var(--k); font-weight: 600; }
	.cs-map-tip .is-dim { color: #8fb4bd; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
	@media (max-width: 767px) {
		.cs-map { display: flex; flex-direction: column; }
		.cs-map-legend, .cs-map-top { position: static; margin: 0 10px 10px; }
		.cs-map-top { order: -1; flex-direction: row; flex-wrap: wrap; justify-content: space-between; align-items: center; margin-top: 10px; }
		.cs-map-total { padding: 0; background: none; }
		.cs-map-total-n { font-size: 1.2rem; }
		.cs-map-legend { display: grid; grid-template-columns: 1fr 1fr; column-gap: 16px; }
		.cs-map-legend-title { grid-column: 1 / -1; }
		.cs-map-legend-server { grid-column: 1 / -1; }
	}
</style>
<?php
// Alerts: what kind of service was attacked (for the icon and the filter chips)
function cs_alert_group($a) {
	$text = strtolower(cs_str($a["SERVICE"] ?? "") . " " . cs_str($a["SCENARIO"] ?? ""));
	if (preg_match("/ssh/", $text)) {
		return "ssh";
	}
	if (preg_match("/postfix|dovecot|exim|smtp|imap|pop3|mail|jmap|sasl/", $text)) {
		return "mail";
	}
	if (preg_match("/http|nginx|apache|web|wordpress|wp-|cve|php|crawl|probing|xss|sqli|traversal|user-agent/", $text)) {
		return "web";
	}
	return "other";
}

function cs_alert_icon($group) {
	return [
		"ssh" => "fa-terminal icon-orange",
		"mail" => "fa-envelope icon-blue",
		"web" => "fa-globe icon-purple",
		"other" => "fa-shield-halved icon-dim",
	][$group] ?? "fa-shield-halved icon-dim";
}

// A CrowdSec scenario ("crowdsecurity/ssh-time-based-bf_user-enum") said plainly
// Where the dashboard opens: its own address when it has one (v-change-sys-security-dashboard),
// else (or while that has no certificate) its page in the panel
function cs_dashboard_url() {
	$panel = (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel");
	return !preg_match("/^SSL='no'$/m", $panel) && preg_match("/^DOMAIN='([a-z0-9.-]{1,253})'/m", $panel, $m) ? "https://" . $m[1] . "/" : "/list/security/";
}

function cs_alert_label($scenario) {
	$s = strtolower(preg_replace("#^[^/]*/#", "", cs_str($scenario)));
	if (preg_match("/(cve-\d{4}-\d+)/", $s, $m)) {
		return sprintf(_("Exploit attempt (%s)"), strtoupper($m[1]));
	}
	$known = [
		"user-enum" => _("SSH user enumeration"),
		"ssh-slow-bf" => _("SSH slow brute force"),
		"ssh-time-based-bf" => _("SSH brute force"),
		"ssh-bf" => _("SSH brute force"),
		"ssh-cve" => _("SSH exploit attempt"),
		"http-probing" => _("Web probing"),
		"http-crawl-non_statics" => _("Aggressive crawling"),
		"http-bad-user-agent" => _("Bad web client"),
		"http-sensitive-files" => _("Sensitive file scan"),
		"http-path-traversal" => _("Path traversal attempt"),
		"http-sqli" => _("SQL injection attempt"),
		"http-xss" => _("Cross-site scripting attempt"),
		"http-backdoors" => _("Backdoor scan"),
		"http-admin-interface" => _("Admin page probing"),
		"http-wordpress" => _("WordPress scan"),
		"wordpress" => _("WordPress scan"),
		"http-generic-bf" => _("Web login brute force"),
		"http-open-proxy" => _("Open proxy probing"),
		"http-technology-probing" => _("Technology fingerprinting"),
		"http-dos" => _("Web flood"),
		"http-bf" => _("Web login brute force"),
		"http-cve" => _("Exploit attempt"),
		"postfix-spam" => _("Mail spam attempt"),
		"postfix" => _("Mail login brute force"),
		"dovecot" => _("Mail login brute force"),
		"exim" => _("Mail login brute force"),
		"smb-bf" => _("SMB brute force"),
		"mysql-bf" => _("MySQL brute force"),
		"ftp-bf" => _("FTP brute force"),
		"vsftpd" => _("FTP brute force"),
		"hestia" => _("Control panel brute force"),
		"jmap" => _("Webmail login brute force"),
		"port-scan" => _("Port scan"),
	];
	foreach ($known as $needle => $label) {
		if (str_contains($s, $needle)) {
			return $label;
		}
	}
	$plain = trim(preg_replace(["/[-_]+/", "/^http /"], [" ", "web "], $s));
	return $plain === "" ? _("Unknown") : ucfirst($plain);
}

// Time left of a ban: "6d 23h 59m", "3h 44m 8s", "14m 12s" (the page counts it down)
function cs_time_left($s) {
	if ($s <= 0) {
		return _("Expired");
	}
	$d = intdiv($s, 86400);
	$h = intdiv($s % 86400, 3600);
	$m = intdiv($s % 3600, 60);
	$sec = $s % 60;
	if ($d > 0) {
		return sprintf("%dd %dh %dm", $d, $h, $m);
	}
	if ($h > 0) {
		return sprintf("%dh %dm %ds", $h, $m, $sec);
	}
	return $m > 0 ? sprintf("%dm %ds", $m, $sec) : sprintf("%ds", $sec);
}

// "12 min ago", the full local time and the same for a datetime attribute, from CrowdSec's UTC time
function cs_alert_time($time) {
	$t = strtotime(cs_str($time));
	if (!$t) {
		return [cs_str($time), cs_str($time), ""];
	}
	$d = max(0, time() - $t);
	if ($d < 60) {
		$ago = _("just now");
	} elseif ($d < 3600) {
		$ago = sprintf(_("%d min ago"), intdiv($d, 60));
	} elseif ($d < 86400) {
		$ago = sprintf(ngettext("%d hour ago", "%d hours ago", intdiv($d, 3600)), intdiv($d, 3600));
	} else {
		$ago = sprintf(ngettext("%d day ago", "%d days ago", intdiv($d, 86400)), intdiv($d, 86400));
	}
	return [$ago, date("Y-m-d H:i:s T", $t), date("c", $t)];
}

// One alert: what happened, from where, when, and whether it was banned
// ($filter: the text the search box of the Alerts tab looks in)
function cs_alert_row($a, $ban_action, $filter = null) {
	$group = cs_alert_group($a);
	$scenario = cs_str($a["SCENARIO"] ?? "");
	[$ago, $when, $when_iso] = cs_alert_time($a["TIME"] ?? "");
	$ip = cs_str($a["IP"] ?? "");
	$country = cs_str($a["COUNTRY"] ?? "");
	$as = cs_str($a["AS"] ?? "");
	$domain = cs_str($a["DOMAIN"] ?? "");
	$events = cs_str($a["EVENTS"] ?? "");
	$banned = cs_is_banned_flag($a["BANNED"] ?? false);
	?>
	<div class="cs-alert" data-group="<?= tohtml($group) ?>"<?php if ($filter !== null) { ?> data-filter="<?= tohtml($filter) ?>"<?php } ?>>
		<div class="cs-alert-icon" aria-hidden="true"><i class="fas <?= tohtml(cs_alert_icon($group)) ?>"></i></div>
		<div class="cs-alert-title">
			<span class="cs-alert-name"><?= tohtml(cs_alert_label($scenario)) ?></span>
			<span class="cs-alert-scenario"><?= tohtml($scenario) ?></span>
		</div>
		<div class="cs-alert-meta">
			<span class="cs-alert-ip"><?= tohtml($ip) ?></span>
			<?php if ($country !== "") { ?>
				<span title="<?= tohtml(_("Country")) ?>"><i class="fas fa-location-dot icon-dim"></i><?= tohtml($country) ?></span>
			<?php } ?>
			<?php if ($as !== "") { ?>
				<span class="cs-alert-as" title="<?= tohtml($as) ?>"><i class="fas fa-network-wired icon-dim"></i><?= tohtml($as) ?></span>
			<?php } ?>
			<?php if ($domain !== "") { ?>
				<span title="<?= tohtml(_("Domain")) ?>"><i class="fas fa-earth-americas icon-dim"></i><?= tohtml($domain) ?></span>
			<?php } ?>
			<?php // The exact time is in the tooltip; screen readers get it as text ?>
			<span title="<?= tohtml($when) ?>"><i class="fas fa-clock icon-dim"></i><time<?php if ($when_iso !== "") { ?> datetime="<?= tohtml($when_iso) ?>"<?php } ?>><?= tohtml($ago) ?></time><?php if ($when !== $ago) { ?><span class="u-hidden-visually">(<?= tohtml($when) ?>)</span><?php } ?></span>
		</div>
		<div class="cs-alert-side">
			<?php if ($events !== "") { ?>
				<span class="units-table-badge" title="<?= tohtml(_("Events")) ?>"><?= tohtml($events) ?></span>
			<?php } ?>
			<?php if ($banned) { ?>
				<span class="cs-status is-banned"><i class="fas fa-ban"></i> <?= tohtml(_("Banned")) ?></span>
			<?php } else { ?>
				<span class="cs-status is-open"><?= tohtml(_("Not banned")) ?></span>
				<?php if ($ban_action && $ip !== "") { ?>
					<a class="button button-secondary" href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => "bans", "ban" => $ip, "reason" => $scenario])) ?>" title="<?= tohtml(sprintf(_("Ban %s"), $ip)) ?>"><i class="fas fa-ban icon-red"></i><?= tohtml(_("Ban")) ?></a>
				<?php } ?>
			<?php } ?>
		</div>
	</div>
	<?php
}
?>

<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<?php if ($cs_admin_view) { ?>
				<a class="button button-secondary button-back js-button-back" href="/list/server/">
					<i class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
				</a>
			<?php } else { ?>
				<a class="button button-secondary button-back js-button-back" href="/list/web/">
					<i class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
				</a>
			<?php } ?>
		</div>
		<nav class="toolbar-right" aria-label="<?= tohtml(_("Security")) ?>">
			<?php foreach ($cs_sections as $cs_key => $cs_label) { ?>
				<?php if (in_array($cs_key, $cs_quiet_tabs ?? [], true) && $cs_section !== $cs_key) { continue; } ?>
				<a class="toolbar-link<?= $cs_section === $cs_key ? " selected" : "" ?>"<?= $cs_section === $cs_key ? ' aria-current="page"' : "" ?> href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => $cs_key])) ?>"><?= tohtml($cs_label) ?></a>
			<?php } ?>
			<?php if (!empty($cs_dash) || (empty($cs_admin_view) && is_file($_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php") &&
				(include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php") && sd_access()[1])) { ?>
				<a class="toolbar-link" href="<?= tohtml(cs_dashboard_url()) ?>" target="_blank" rel="noopener"><i class="fas fa-up-right-from-square icon-blue" aria-hidden="true"></i> <?= tohtml(_("Dashboard")) ?></a>
			<?php } ?>
		</nav>
	</div>
</div>
<!-- End toolbar -->

<div class="container">

	<h1 class="u-text-center u-hide-desktop u-mt20 u-pr30 u-mb20 u-pl30"><?= tohtml(_("Security")) ?></h1>

	<?php if (!empty($_SESSION["ok_msg"])) { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-success"><?= tohtml($_SESSION["ok_msg"]) ?></p>
		</div>
	<?php } ?>

	<?php if (!$cs_installed && $cs_section !== "firewall") { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-warning"><?= tohtml(_("CrowdSec is not installed on this server.")) ?></p>
		</div>
	<?php } ?>

	<?php if ($cs_error !== "") { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-danger"><?= tohtml($cs_error) ?></p>
		</div>
	<?php } ?>

	<?php if ($cs_my_ip_banned) { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-warning u-mb10">
				<i class="fas fa-triangle-exclamation"></i>
				<?= tohtml(sprintf(_("Your current IP address %s is banned by CrowdSec. Websites on this server may be unreachable from it."), $cs_my_ip)) ?>
			</p>
			<form method="post" action="/delete/crowdsec/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="self" value="1">
				<input type="hidden" name="section" value="<?= tohtml($cs_section) ?>">
				<button type="submit" class="button">
					<i class="fas fa-unlock icon-green"></i><?= tohtml(_("Unblock my IP")) ?>
				</button>
			</form>
			<?php if ($cs_my_ip_admin_ban || $cs_my_ip_range !== "") { ?>
				<p class="inline-alert inline-alert-info u-mt10">
					<?= tohtml(_("This address is also covered by a ban set by an administrator. Please contact the administrator to lift that ban.")) ?>
				</p>
			<?php } ?>
		</div>
	<?php } elseif ($cs_my_ip_admin_ban) { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-warning">
				<i class="fas fa-triangle-exclamation"></i>
				<?= tohtml(sprintf(_("Your current IP address %s has been banned by an administrator. Please contact the administrator."), $cs_my_ip)) ?>
			</p>
		</div>
	<?php } elseif ($cs_my_ip_range !== "") { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-warning">
				<i class="fas fa-triangle-exclamation"></i>
				<?= tohtml(sprintf(_("Your current IP address %s is inside the banned range %s. Please contact the administrator."), $cs_my_ip, $cs_my_ip_range)) ?>
			</p>
		</div>
	<?php } ?>

	<!-- Begin summary cards -->
	<div class="cards cs-cards u-mt20">
		<?php foreach ($cs_cards as $cs_card) { ?>
			<a class="card cs-stat<?= $cs_section === $cs_card["section"] ? " is-active" : "" ?>" href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => $cs_card["section"]])) ?>">
				<div class="card-content">
					<div class="cs-stat-label"><i class="fas <?= tohtml($cs_card["icon"]) ?> u-mr5"></i><?= tohtml($cs_card["label"]) ?></div>
					<div class="cs-stat-value<?= $cs_card["state"] === "bad" ? " is-bad" : ($cs_card["state"] === "good" ? " is-good" : "") ?>"><?= tohtml($cs_card["value"]) ?></div>
					<div class="cs-stat-note"><?= tohtml($cs_card["note"]) ?></div>
				</div>
			</a>
		<?php } ?>
	</div>
	<!-- End summary cards -->

	<?php if ($cs_section === "overview") { ?>
		<!-- Begin overview -->
		<?php if ($cs_installed && !$cs_my_ip_problem) { ?>
			<div class="form-container form-container-wide u-mt20">
				<?php if ($cs_my_ip_valid) { ?>
					<p class="inline-alert inline-alert-success">
						<i class="fas fa-circle-check"></i>
						<?= tohtml(sprintf(_("Your current IP address %s is not banned."), $cs_my_ip)) ?>
					</p>
				<?php } else { ?>
					<p class="inline-alert inline-alert-info"><?= tohtml(_("Could not determine your IP address.")) ?></p>
				<?php } ?>
			</div>
		<?php } ?>

		<?php if ($cs_installed && $cs_admin_view) { ?>
			<?php include $_SERVER["DOCUMENT_ROOT"] . "/templates/includes/crowdsec_map.php"; ?>
		<?php } ?>

		<?php if ($cs_installed) { ?>
			<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml($cs_admin_view ? _("Latest Alerts") : _("Latest Alerts on Your Domains")) ?></h2>
			<?php if (empty($cs_summary["recent"])) { ?>
				<div class="units-table-footer">
					<p><?= tohtml(_("No alerts in the last 7 days.")) ?></p>
				</div>
			<?php } else { ?>
				<div class="cs-alerts cs-block">
					<?php foreach ($cs_summary["recent"] as $a) {
						if (is_array($a)) {
							cs_alert_row($a, $cs_admin_view);
						}
					} ?>
				</div>
				<div class="units-table-footer">
					<p><a href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => "alerts"])) ?>"><?= tohtml(_("View all alerts")) ?></a></p>
				</div>
			<?php } ?>
		<?php } ?>
		<!-- End overview -->
	<?php } ?>

	<?php if ($cs_section === "bans" && $cs_installed) { ?>
		<!-- Begin bans -->
		<?php if ($cs_admin_view) { ?>
			<?php
			$cs_ban_ip = filter_var($_GET["ban"] ?? "", FILTER_VALIDATE_IP) ?: "";
			// The alert's scenario, from its Ban button (what v-add-crowdsec-decision accepts)
			$cs_ban_reason = $cs_ban_ip !== "" && is_string($_GET["reason"] ?? null) ? trim($_GET["reason"]) : "";
			if (strlen($cs_ban_reason) > 100 || preg_match("/[[:cntrl:]]/", $cs_ban_reason) || str_starts_with($cs_ban_reason, "-")) {
				$cs_ban_reason = "";
			}
			?>
			<details class="cs-details cs-block u-mt20" <?= $cs_ban_ip !== "" ? "open" : "" ?>>
				<summary class="button"><i class="fas fa-ban icon-red"></i><?= tohtml(_("Ban IP")) ?></summary>
				<form method="post" action="/add/crowdsec/">
					<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
					<input type="hidden" name="action" value="ban">
					<div class="cs-form-row">
						<div>
							<label for="v_ban_ip" class="form-label">
								<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
							</label>
							<input type="text" class="form-control" name="v_ip" id="v_ban_ip" maxlength="64" value="<?= tohtml($cs_ban_ip) ?>" required <?= $cs_ban_ip !== "" ? "autofocus" : "" ?>>
						</div>
						<div>
							<label for="v_ban_duration" class="form-label"><?= tohtml(_("Duration")) ?></label>
							<select class="form-select" name="v_duration" id="v_ban_duration">
								<?php foreach ($cs_durations as $cs_dkey => $cs_dlabel) { ?>
									<option value="<?= tohtml($cs_dkey) ?>"<?= $cs_dkey === "24h" ? " selected" : "" ?>><?= tohtml($cs_dlabel) ?></option>
								<?php } ?>
							</select>
						</div>
						<div>
							<label for="v_ban_reason" class="form-label">
								<?= tohtml(_("Reason")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span>
							</label>
							<input type="text" class="form-control" name="v_reason" id="v_ban_reason" maxlength="100" value="<?= tohtml($cs_ban_reason) ?>">
						</div>
						<div>
							<button type="submit" class="button">
								<i class="fas fa-ban icon-red"></i><?= tohtml(_("Ban")) ?>
							</button>
						</div>
					</div>
				</form>
			</details>
		<?php } ?>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml($cs_admin_view ? _("Active Bans") : _("Active Bans on Your Domains")) ?></h2>
		<div class="cs-filter cs-block u-mb10 js-cs-filter-wrap" hidden>
			<input type="search" class="form-control js-cs-filter" data-target="cs-bans-table" data-status="cs-bans-status" data-format="<?= tohtml(_("Showing %s of %s")) ?>" value="<?= tohtml($cs_query) ?>" aria-label="<?= tohtml(_("Filter")) ?>" placeholder="<?= tohtml(_("Filter by IP, reason, country...")) ?>">
			<span class="u-text-small" id="cs-bans-status" aria-live="polite"></span>
		</div>
		<div class="units-table" id="cs-bans-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("IP Address")) ?></div>
				<div class="units-table-cell"></div>
				<div class="units-table-cell"><?= tohtml(_("Reason")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Origin")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Country")) ?></div>
				<div class="units-table-cell"><?= tohtml(_("AS")) ?></div>
				<?php if (!$cs_admin_view) { ?>
					<div class="units-table-cell"><?= tohtml(_("Domains")) ?></div>
				<?php } ?>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Time Left")) ?></div>
			</div>
			<?php $cs_count = 0; foreach ($decisions as $d) {
				if (!is_array($d)) { continue; }
				++$cs_count;
				$cs_ip = cs_str($d["IP"] ?? "");
				$cs_dom_list = array_map("cs_str", (array) ($d["DOMAINS"] ?? []));
				$cs_doms = implode(", ", $cs_dom_list);
				// Also match the web domain an alias belongs to
				$cs_dom_mains = [];
				foreach ($cs_dom_list as $cs_dom_one) {
					$cs_dom_mains[] = $cs_alias_map[strtolower($cs_dom_one)] ?? "";
				}
				$cs_filter = strtolower(implode(" ", [
					$cs_ip, cs_str($d["REASON"] ?? ""), cs_str($d["ORIGIN"] ?? ""), cs_str($d["COUNTRY"] ?? ""),
					cs_str($d["AS"] ?? ""), $cs_admin_view ? "" : $cs_doms . " " . implode(" ", $cs_dom_mains),
				]));
			?>
				<div class="units-table-row" data-filter="<?= tohtml($cs_filter) ?>">
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
						<?= tohtml($cs_ip) ?>
					</div>
					<div class="units-table-cell">
						<?php if ($cs_admin_view && $cs_ip !== "") { ?>
							<ul class="units-table-row-actions">
								<li class="units-table-row-action shortcut-delete" data-key-action="js">
									<a
										class="units-table-row-action-link data-controls js-confirm-action"
										href="/delete/crowdsec/?<?= tohtml(http_build_query(["ip" => $cs_ip, "token" => $_SESSION["token"]])) ?>"
										title="<?= tohtml(_("Unban")) ?>"
										data-confirm-title="<?= tohtml(_("Unban")) ?>"
										data-confirm-message="<?= tohtml(sprintf(_("Are you sure you want to unban %s?"), $cs_ip)) ?>"
									>
										<i class="fas fa-unlock icon-green"></i>
										<span class="u-hide-desktop"><?= tohtml(_("Unban")) ?></span>
									</a>
								</li>
							</ul>
						<?php } ?>
					</div>
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Reason")) ?>:</span>
						<?= tohtml(cs_str($d["REASON"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Origin")) ?>:</span>
						<?= tohtml(cs_str($d["ORIGIN"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Country")) ?>:</span>
						<?= tohtml(cs_str($d["COUNTRY"] ?? "")) ?>
					</div>
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("AS")) ?>:</span>
						<?= tohtml(cs_str($d["AS"] ?? "")) ?>
					</div>
					<?php if (!$cs_admin_view) { ?>
						<div class="units-table-cell">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Domains")) ?>:</span>
							<?= tohtml($cs_doms) ?>
						</div>
					<?php } ?>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Time Left")) ?>:</span>
						<?php $cs_exp = (int) cs_str($d["EXPIRES"] ?? ""); ?>
						<?php // When the ban ends is in the tooltip; screen readers get it as text ?>
						<?php if ($cs_exp - time() > 365 * 86400) { ?>
							<?php $cs_until = sprintf(_("Until %s"), date("Y-m-d", $cs_exp)); ?>
							<span class="cs-left" title="<?= tohtml($cs_until) ?>"><?= tohtml(_("Permanent")) ?></span>
							<span class="u-hidden-visually">(<?= tohtml($cs_until) ?>)</span>
						<?php } elseif ($cs_exp > 0) { ?>
							<?php $cs_until = sprintf(_("Until %s"), date("Y-m-d H:i T", $cs_exp)); ?>
							<span class="cs-left js-cs-left" data-expires="<?= $cs_exp ?>" title="<?= tohtml($cs_until) ?>"><?= tohtml(cs_time_left($cs_exp - time())) ?></span>
							<span class="u-hidden-visually">(<?= tohtml($cs_until) ?>)</span>
						<?php } else { ?>
							<?= tohtml(cs_str($d["DURATION"] ?? "")) ?>
						<?php } ?>
					</div>
				</div>
			<?php } ?>
		</div>
		<div class="units-table-footer">
			<p><?php printf(ngettext("%d ban", "%d bans", $cs_count), $cs_count); ?></p>
		</div>
		<!-- End bans -->
	<?php } ?>

	<?php if ($cs_section === "alerts" && $cs_installed) { ?>
		<!-- Begin alerts -->
		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml($cs_admin_view ? _("Recent Alerts (last 7 days)") : _("Alerts on Your Domains (last 7 days)")) ?></h2>
		<?php
		$cs_rows = array_values(array_filter($alerts, "is_array"));
		$cs_groups = ["ssh" => 0, "web" => 0, "mail" => 0, "other" => 0];
		foreach ($cs_rows as $a) {
			++$cs_groups[cs_alert_group($a)];
		}
		$cs_group_names = ["ssh" => _("SSH"), "web" => _("Web"), "mail" => _("Mail"), "other" => _("Other")];
		$cs_count = count($cs_rows);
		?>
		<div class="cs-filter cs-block u-mb10 js-cs-filter-wrap" hidden>
			<input type="search" class="form-control js-cs-filter" data-target="cs-alerts-table" data-rows=".cs-alert" data-status="cs-alerts-status" data-format="<?= tohtml(_("Showing %s of %s")) ?>" value="<?= tohtml($cs_query) ?>" aria-label="<?= tohtml(_("Filter")) ?>" placeholder="<?= tohtml(_("IP, country, attack, domain...")) ?>">
			<div class="cs-chips" role="group" aria-label="<?= tohtml(_("Service")) ?>">
				<button type="button" class="cs-chip js-cs-chip is-active" data-group="" aria-pressed="true"><?= tohtml(_("All")) ?><span class="cs-chip-count"><?= $cs_count ?></span></button>
				<?php foreach ($cs_groups as $g => $n) {
					if ($n === 0) { continue; } ?>
					<button type="button" class="cs-chip js-cs-chip" data-group="<?= tohtml($g) ?>" aria-pressed="false"><i class="fas <?= tohtml(cs_alert_icon($g)) ?>"></i> <?= tohtml($cs_group_names[$g]) ?><span class="cs-chip-count"><?= $n ?></span></button>
				<?php } ?>
			</div>
			<span class="u-text-small" id="cs-alerts-status" aria-live="polite"></span>
		</div>
		<?php if ($cs_count === 0) { ?>
			<div class="units-table-footer"><p><?= tohtml(_("No alerts in the last 7 days.")) ?></p></div>
		<?php } ?>
		<div class="cs-alerts cs-block" id="cs-alerts-table">
			<?php foreach ($cs_rows as $a) {
				$cs_filter = strtolower(implode(" ", array_map("cs_str", [
					$a["TIME"] ?? "", $a["IP"] ?? "", $a["COUNTRY"] ?? "", $a["AS"] ?? "",
					$a["SCENARIO"] ?? "", cs_alert_label($a["SCENARIO"] ?? ""), $a["SERVICE"] ?? "", $a["DOMAIN"] ?? "",
					// Also match the web domain an alias belongs to
					$cs_alias_map[strtolower(cs_str($a["DOMAIN"] ?? ""))] ?? "",
				])));
				cs_alert_row($a, $cs_admin_view, $cs_filter);
			} ?>
		</div>
		<div class="units-table-footer">
			<p><?php printf(ngettext("%d alert", "%d alerts", $cs_count), $cs_count); ?></p>
		</div>
		<!-- End alerts -->
	<?php } ?>

	<?php if ($cs_section === "patterns" && $cs_admin_view) { ?>
		<!-- Begin patterns -->
		<style>
			.cs-pat-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
			.cs-pat-title { font-size: 1rem; font-weight: 600; margin: 26px 0 4px; }
			.cs-pat-why { font-size: 0.85rem; color: var(--cs-dim); margin-bottom: 10px; }
			.cs-pat-cols { display: grid; gap: 20px; }
			.cs-pat-tags { display: flex; flex-wrap: wrap; gap: 6px; }
			.cs-pat-tag { display: inline-block; padding: 2px 10px; border-radius: 10px; border: 1px solid rgb(128 128 128 / 40%); font-size: 0.8rem; overflow-wrap: anywhere; }
			.cs-pat-tag b { font-variant-numeric: tabular-nums; color: var(--cs-dim); font-weight: 600; margin-left: 4px; }
			.cs-pat-tag.is-ours { color: var(--cs-bad); border-color: currentcolor; }
			.cs-pat-tag.is-ours b { color: inherit; }
			.cs-pat-more { margin-top: 8px; }
			.cs-pat-more > summary { cursor: pointer; font-size: 0.85rem; color: var(--cs-dim); margin-bottom: 8px; }
			@media (min-width: 900px) { .cs-pat-cols { grid-template-columns: 1fr 1fr 1fr; } }
		</style>
		<?php
			$cs_p = is_array($cs_patterns) ? $cs_patterns : [];
			$cs_p_rows = fn($key) => array_values(array_filter((array) ($cs_p[$key] ?? []), "is_array"));
			$cs_p_n = fn($n) => number_format((int) $n);
			$cs_p_tz = in_array($_COOKIE["hcp_tz"] ?? "", timezone_identifiers_list(), true) ? new DateTimeZone($_COOKIE["hcp_tz"]) : null;
			$cs_p_day = function ($t) use ($cs_p_tz) {
				$d = new DateTime("@" . (int) $t);
				$d->setTimezone($cs_p_tz ?? new DateTimeZone(date_default_timezone_get()));
				return $d->format("j M");
			};
			$cs_p_attacks = fn($list) => implode(", ", array_slice(array_unique(array_map(fn($s) => cs_alert_label(cs_str($s)), (array) $list)), 0, 4));
			// One list of rows: the first $show as they are, the rest folded away
			$cs_p_list = function ($rows, $show, $row) {
				if (!$rows) {
					echo '<p class="cs-empty">' . tohtml(_("Nothing in this period.")) . "</p>";
					return;
				}
				echo '<div class="cs-alerts">';
				array_map($row, array_slice($rows, 0, $show));
				echo "</div>";
				if (count($rows) > $show) {
					echo '<details class="cs-pat-more"><summary>' . tohtml(sprintf(_("Show %d more"), count($rows) - $show)) . '</summary><div class="cs-alerts">';
					array_map($row, array_slice($rows, $show));
					echo "</div></details>";
				}
			};
			$cs_p_row = function ($icon, $name, $small, $meta, $side) {
				?>
				<div class="cs-alert">
					<div class="cs-alert-icon" aria-hidden="true"><i class="fas <?= tohtml($icon) ?>"></i></div>
					<div class="cs-alert-title"><span class="cs-alert-name"><?= tohtml($name) ?></span><span class="cs-alert-scenario"><?= tohtml($small) ?></span></div>
					<div class="cs-alert-meta"><span><?= tohtml($meta) ?></span></div>
					<div class="cs-alert-side"><?= $side ?></div>
				</div>
				<?php
			};
			$cs_p_tags = function ($map, $ours = []) {
				if (!$map) {
					echo '<p class="cs-empty">' . tohtml(_("Nothing in this period.")) . "</p>";
					return;
				}
				echo '<div class="cs-pat-tags">';
				foreach ((array) $map as $k => $n) {
					echo '<span class="cs-pat-tag' . (in_array((string) $k, $ours, true) ? " is-ours" : "") . '">' . tohtml((string) $k) . "<b>" . (int) $n . "</b></span>";
				}
				echo "</div>";
			};
			$cs_p_decoy = is_array($cs_p["DECOY"] ?? null) ? $cs_p["DECOY"] : [];
			$cs_p_since = (int) ($cs_p["SINCE"] ?? 0);
		?>
		<div class="cs-block u-mt20">
			<div class="cs-pat-head">
				<h2><?= tohtml(_("What the attacks show together")) ?></h2>
				<div class="cs-chips" role="group" aria-label="<?= tohtml(_("Period")) ?>">
					<?php foreach ([7, 30, 90] as $d) { ?>
						<a class="cs-chip<?= $cs_days === $d ? " is-active" : "" ?>"<?= $cs_days === $d ? ' aria-current="true"' : "" ?> href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => "patterns", "days" => $d])) ?>"><?= tohtml(sprintf(_("%d days"), $d)) ?></a>
					<?php } ?>
				</div>
			</div>
			<?php if (!$cs_p) { ?>
				<p class="cs-empty u-mt10"><?= tohtml(_("The security history could not be read. It is collected every 5 minutes (v-update-security-history).")) ?></p>
			<?php } else { ?>
			<p class="cs-pat-why">
				<?= tohtml(sprintf(_("%s alerts from %s addresses in the last %d days, %s of them banned."), $cs_p_n($cs_p["ALERTS"] ?? 0), $cs_p_n($cs_p["ADDRESSES"] ?? 0), $cs_days, $cs_p_n($cs_p["BANNED"] ?? 0))) ?>
				<?php if ($cs_p_since > time() - $cs_days * 86400 + 86400) { ?>
					<?= tohtml(sprintf(_("The history starts on %s: longer periods fill up as time passes."), $cs_p_day($cs_p_since))) ?>
				<?php } ?>
			</p>

			<?php if (empty($cs_full)) { ?>
				<?php
					$cs_p_of = function ($key, $field) use ($cs_p) {
						$v = (is_array($cs_p[$key] ?? null) ? $cs_p[$key] : [])[$field] ?? 0;
						return is_array($v) ? count($v) : (int) $v;
					};
					$cs_p_first = fn($map) => (string) (array_key_first((array) $map) ?? "");
					$cs_p_net = $cs_p_rows("PROVIDERS")[0] ?? [];
					$cs_p_short = [
						_("Repeat offenders banned") => $cs_p_of("AUTO", "BANNED"),
						_("Campaigns") => count($cs_p_rows("CAMPAIGNS")),
						_("Stopped at Cloudflare") => $cs_p_of("CLOUDFLARE", "STOPPED"),
					];
					$cs_p_traps = [
						_("Decoy SSH") => $cs_p_of("DECOY", "ATTEMPTS"),
						_("Decoy web paths") => $cs_p_of("WEBDECOY", "HITS"),
						_("Bait credentials") => $cs_p_of("BAIT", "USES"),
						_("Tripwire ports") => $cs_p_of("TRIPWIRE", "HITS"),
						_("Decoy panel login") => $cs_p_of("PANELDECOY", "ATTEMPTS"),
						_("Mail traps") => $cs_p_of("MAILTRAP", "LOGINS") + $cs_p_of("MAILTRAP", "MAILS"),
					];
				?>
				<h3 class="cs-pat-title"><?= tohtml(_("In short")) ?></h3>
				<?php $cs_p_tags($cs_p_short); ?>
				<p class="cs-pat-why u-mt10">
					<?php if ($cs_p_net) { ?>
						<?= tohtml(sprintf(_("Busiest network: %s (%s alerts)."), cs_str($cs_p_net["PROVIDER"] ?? ""), $cs_p_n($cs_p_net["ALERTS"] ?? 0))) ?>
					<?php } ?>
					<?php if ($cs_p_first($cs_p["SITES"] ?? [])) { ?>
						<?= tohtml(sprintf(_("Most attacked website: %s."), $cs_p_first($cs_p["SITES"]))) ?>
					<?php } ?>
					<?php if ($cs_p_first($cs_p["ATTACKS"] ?? [])) { ?>
						<?= tohtml(sprintf(_("Most common attack: %s."), cs_alert_label($cs_p_first($cs_p["ATTACKS"])))) ?>
					<?php } ?>
				</p>
				<h3 class="cs-pat-title"><?= tohtml(_("Caught by the traps")) ?></h3>
				<?php $cs_p_tags($cs_p_traps); ?>
				<p class="u-mt20">
					<a class="button" href="<?= tohtml(cs_dashboard_url()) ?>" target="_blank" rel="noopener"><i class="fas fa-up-right-from-square" aria-hidden="true"></i> <?= tohtml(_("Open the full dashboard")) ?></a>
					<a class="button button-secondary" href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => "patterns", "days" => $cs_days, "full" => 1])) ?>"><?= tohtml(_("Show all the detail here")) ?></a>
				</p>
			<?php } else { ?>

			<h3 class="cs-pat-title"><?= tohtml(_("Repeat offenders")) ?></h3>
			<?php
				$cs_p_auto = is_array($cs_p["AUTO"] ?? null) ? $cs_p["AUTO"] : [];
				$cs_p_auto_bans = (array) ($cs_p_auto["BANNED"] ?? []);
			?>
			<p class="cs-pat-why">
				<?= tohtml(_("Addresses caught 3 times or more. Each ban ran out and they came back.")) ?>
				<?php if (($cs_p_auto["ON"] ?? "") === "yes") { ?>
					<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(_("Banned automatically")) ?></span>
					<?= tohtml(sprintf(_("One caught on 3 separate occasions is banned for 30 days, and for good if it is caught again after that. %d are banned this way now. Your own addresses never are."), count($cs_p_auto_bans))) ?>
				<?php } else { ?>
					<?= tohtml(_("A longer ban stops that (v-change-sys-repeat-bans on does it automatically).")) ?>
				<?php } ?>
			</p>
			<?php $cs_p_list($cs_p_rows("REPEAT"), 8, function ($r) use ($cs_p_row, $cs_p_attacks, $cs_p_day, $cs_p_auto_bans) {
				$ip = cs_str($r["IP"] ?? "");
				if (isset($cs_p_auto_bans[$ip])) {
					$side = '<span class="cs-status is-banned"><i class="fas fa-ban"></i> ' . tohtml((int) $cs_p_auto_bans[$ip] > 0 ? sprintf(_("Banned until %s"), $cs_p_day($cs_p_auto_bans[$ip])) : _("Banned for good")) . "</span>";
				} else {
					$side = filter_var($ip, FILTER_VALIDATE_IP) ? '<a class="button button-secondary" href="/list/crowdsec/?' . tohtml(http_build_query(["section" => "bans", "ban" => $ip, "reason" => "repeat offender"])) . '"><i class="fas fa-ban icon-red"></i> ' . tohtml(_("Ban")) . "</a>" : "";
				}
				$cs_p_row("fa-rotate-right icon-red", $ip, cs_str($r["COUNTRY"] ?? "") . " · " . cs_str($r["NETWORK"] ?? ""),
					(int) ($r["DAYS"] ?? 0) > 1
						? sprintf(_("Caught %d times on %d days (%s to %s): %s"), (int) ($r["ALERTS"] ?? 0), (int) ($r["DAYS"] ?? 0), $cs_p_day($r["FIRST"] ?? 0), $cs_p_day($r["LAST"] ?? 0), $cs_p_attacks($r["ATTACKS"] ?? []))
						: sprintf(_("Caught %d times on %s: %s"), (int) ($r["ALERTS"] ?? 0), $cs_p_day($r["FIRST"] ?? 0), $cs_p_attacks($r["ATTACKS"] ?? [])),
					$side);
			}); ?>

			<h3 class="cs-pat-title"><?= tohtml(_("Campaigns")) ?></h3>
			<p class="cs-pat-why"><?= tohtml(_("Several addresses using the same tool or the same list of usernames: one attacker behind many addresses.")) ?></p>
			<?php $cs_p_list($cs_p_rows("CAMPAIGNS"), 6, function ($r) use ($cs_p_row, $cs_p_day) {
				$cs_p_row(($r["KIND"] ?? "") === "login" ? "fa-key icon-orange" : "fa-robot icon-orange",
					sprintf(_("%d addresses"), (int) ($r["ADDRESSES"] ?? 0)), cs_alert_label(cs_str($r["ATTACK"] ?? "")),
					cs_str($r["MARK"] ?? ""),
					'<span class="cs-left">' . tohtml(sprintf(_("%d alerts, %s to %s"), (int) ($r["ALERTS"] ?? 0), $cs_p_day($r["FIRST"] ?? 0), $cs_p_day($r["LAST"] ?? 0))) . "</span>");
			}); ?>

			<h3 class="cs-pat-title"><?= tohtml(_("Networks")) ?></h3>
			<p class="cs-pat-why"><?= tohtml(_("Ranges and providers with 4 or more attacking addresses. Blocking a whole range also blocks its honest users, so nothing here is blocked automatically.")) ?></p>
			<?php $cs_p_list($cs_p_rows("RANGES"), 5, function ($r) use ($cs_p_row, $cs_p_attacks) {
				$cs_p_row("fa-network-wired icon-blue", cs_str($r["RANGE"] ?? ""), cs_str($r["COUNTRY"] ?? "") . " · " . cs_str($r["NETWORK"] ?? ""),
					$cs_p_attacks($r["ATTACKS"] ?? []),
					'<span class="cs-left">' . tohtml(sprintf(_("%d addresses, %d alerts"), (int) ($r["ADDRESSES"] ?? 0), (int) ($r["ALERTS"] ?? 0))) . "</span>");
			}); ?>
			<div class="u-mt10"></div>
			<?php $cs_p_list($cs_p_rows("PROVIDERS"), 5, function ($r) use ($cs_p_row, $cs_p_attacks) {
				$cs_p_row("fa-building icon-blue", cs_str($r["PROVIDER"] ?? ""), cs_str($r["COUNTRY"] ?? ""),
					$cs_p_attacks($r["ATTACKS"] ?? []),
					'<span class="cs-left">' . tohtml(sprintf(_("%d addresses, %d alerts"), (int) ($r["ADDRESSES"] ?? 0), (int) ($r["ALERTS"] ?? 0))) . "</span>");
			}); ?>

			<?php if ($cs_p_rows("CROSS")) { ?>
				<h3 class="cs-pat-title"><?= tohtml(_("Attacking more than one service")) ?></h3>
				<p class="cs-pat-why"><?= tohtml(_("The same address going after, say, SSH and the websites: aimed at this server, not a passing scan.")) ?></p>
				<?php $cs_p_list($cs_p_rows("CROSS"), 6, function ($r) use ($cs_p_row) {
					$cs_p_row("fa-crosshairs icon-red", cs_str($r["IP"] ?? ""), cs_str($r["COUNTRY"] ?? "") . " · " . cs_str($r["NETWORK"] ?? ""),
						implode(" + ", array_map("cs_str", (array) ($r["SERVICES"] ?? []))),
						'<span class="cs-left">' . tohtml(sprintf(_("%d alerts"), (int) ($r["ALERTS"] ?? 0))) . "</span>");
				}); ?>
			<?php } ?>

			<h3 class="cs-pat-title"><?= tohtml(_("What they go after")) ?></h3>
			<p class="cs-pat-why"><?= tohtml(_("The number is how many alerts it appeared in.")) ?></p>
			<div class="cs-pat-cols">
				<div>
					<div class="cs-list-title"><?= tohtml(_("Usernames tried")) ?></div>
					<?php $cs_p_tags($cs_p["USERNAMES"] ?? []); ?>
				</div>
				<div>
					<div class="cs-list-title"><?= tohtml(_("Paths probed")) ?></div>
					<?php $cs_p_tags($cs_p["PATHS"] ?? []); ?>
				</div>
				<div>
					<div class="cs-list-title"><?= tohtml(_("Sites probed")) ?></div>
					<?php $cs_p_tags($cs_p["SITES"] ?? []); ?>
				</div>
			</div>

			<?php
				$cs_p_cf = is_array($cs_p["CLOUDFLARE"] ?? null) ? $cs_p["CLOUDFLARE"] : [];
				$cs_p_cf_rows = fn($key) => array_values(array_filter((array) ($cs_p_cf[$key] ?? []), "is_array"));
				$cs_p_cf_names = [
					"firewallManaged" => _("Managed rules (WAF)"), "firewallCustom" => _("Your custom rules"), "botFight" => _("Bot Fight Mode"),
					"botManagement" => _("Bot management"), "bic" => _("Browser Integrity Check"), "linkMaze" => _("AI Labyrinth"),
					"securitylevel" => _("Security level"), "ratelimit" => _("Rate limiting"), "firewallrules" => _("Firewall rules"),
					"l7ddos" => _("DDoS protection"), "hot" => _("Hotlink protection"), "ip" => _("IP access rules"), "country" => _("Country rules"),
					"asn" => _("Network rules"), "uaBlock" => _("User agent blocking"), "zoneLockdown" => _("Zone lockdown"), "validation" => _("Request validation"),
					"block" => _("Blocked"), "managed_challenge" => _("Challenged"), "challenge" => _("Challenged (captcha)"), "jschallenge" => _("Challenged (JavaScript)"),
					"link_maze_injected" => _("Sent into the AI Labyrinth"), "link_maze_visited" => _("Followed the AI Labyrinth"), "log" => _("Logged only"),
					"skip" => _("Let through by a rule"), "allow" => _("Allowed"), "challenge_solved" => _("Challenge solved"), "challenge_failed" => _("Challenge failed"),
				];
				$cs_p_cf_named = function ($map) use ($cs_p_cf_names) {
					$out = [];
					foreach ((array) $map as $k => $n) {
						$out[$cs_p_cf_names[$k] ?? $k] = $n;
					}
					return $out;
				};
			?>
			<?php if (($cs_p_cf["ON"] ?? "") === "yes") { ?>
				<h3 class="cs-pat-title"><?= tohtml(_("Stopped at Cloudflare")) ?></h3>
				<p class="cs-pat-why">
					<?= tohtml(sprintf(_("Requests Cloudflare blocked or challenged before they reached this server: %s from %s addresses, across %d zones."), $cs_p_n($cs_p_cf["STOPPED"] ?? 0), $cs_p_n($cs_p_cf["ADDRESSES"] ?? 0), (int) ($cs_p_cf["ZONES"] ?? 0))) ?>
					<?= tohtml(_("Read from Cloudflare every 15 minutes; it keeps about 8 days itself, the history keeps them longer.")) ?>
				</p>
				<?php foreach ((array) ($cs_p_cf["ERRORS"] ?? []) as $cs_p_cf_zone => $cs_p_cf_error) { ?>
					<p class="cs-pat-why"><span class="cs-status is-banned"><i class="fas fa-triangle-exclamation"></i> <?= tohtml($cs_p_cf_zone) ?></span> <?= tohtml(sprintf(_("could not be read: %s"), cs_str($cs_p_cf_error))) ?></p>
				<?php } ?>

				<?php if ($cs_p_cf_rows("BOTH")) { ?>
					<div class="cs-list-title"><?= tohtml(sprintf(_("Caught by Cloudflare and by this server too (%d addresses)"), (int) ($cs_p_cf["BOTH_COUNT"] ?? 0))) ?></div>
					<p class="cs-pat-why"><?= tohtml(_("Cloudflare stopped some of what these sent, and the rest still set off an alert here: they got part of the way through, or went around Cloudflare.")) ?></p>
					<?php $cs_p_list($cs_p_cf_rows("BOTH"), 5, function ($r) use ($cs_p_row, $cs_p_cf_names) {
						$cs_p_row("fa-crosshairs icon-red", cs_str($r["IP"] ?? ""), cs_str($r["COUNTRY"] ?? "") . " · " . cs_str($r["NETWORK"] ?? ""),
							sprintf(_("Cloudflare: %s. Here: %s"), implode(", ", array_map(fn($x) => $cs_p_cf_names[cs_str($x)] ?? cs_str($x), (array) ($r["RULES"] ?? []))), implode(", ", array_map("cs_str", (array) ($r["SERVICES"] ?? [])))),
							'<span class="cs-left">' . tohtml(sprintf(_("%d stopped there, %d alerts here"), (int) ($r["EVENTS"] ?? 0), (int) ($r["ALERTS"] ?? 0))) . "</span>");
					}); ?>
					<div class="u-mt20"></div>
				<?php } ?>

				<div class="cs-list-title"><?= tohtml(_("Most stopped addresses")) ?></div>
				<?php $cs_p_list($cs_p_cf_rows("TOP"), 5, function ($r) use ($cs_p_row, $cs_p_cf_names) {
					$cs_p_row("fa-cloud icon-orange", cs_str($r["IP"] ?? ""), cs_str($r["COUNTRY"] ?? "") . " · " . cs_str($r["NETWORK"] ?? ""),
						implode(", ", array_map(fn($x) => $cs_p_cf_names[cs_str($x)] ?? cs_str($x), (array) ($r["RULES"] ?? []))),
						'<span class="cs-left">' . tohtml(sprintf(_("%d requests, %d sites"), (int) ($r["EVENTS"] ?? 0), (int) ($r["SITES"] ?? 0))) . "</span>");
				}); ?>

				<div class="cs-pat-cols u-mt20">
					<div>
						<div class="cs-list-title"><?= tohtml(_("What Cloudflare did")) ?></div>
						<?php $cs_p_tags($cs_p_cf_named($cs_p_cf["ACTIONS"] ?? [])); ?>
						<div class="cs-list-title u-mt20"><?= tohtml(_("Which protection")) ?></div>
						<?php $cs_p_tags($cs_p_cf_named($cs_p_cf["SOURCES"] ?? [])); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Attacks recognised")) ?></div>
						<?php $cs_p_tags($cs_p_cf["RULES"] ?? []); ?>
						<div class="cs-list-title u-mt20"><?= tohtml(_("Sites aimed at")) ?></div>
						<?php $cs_p_tags($cs_p_cf["SITES"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Paths asked for")) ?></div>
						<?php $cs_p_tags($cs_p_cf["PATHS"] ?? []); ?>
					</div>
				</div>
			<?php } ?>

			<h3 class="cs-pat-title"><?= tohtml(_("Decoy SSH")) ?></h3>
			<?php if (($cs_p_decoy["ON"] ?? "") !== "yes" && empty($cs_p_decoy["ATTEMPTS"])) { ?>
				<p class="cs-pat-why"><?= tohtml(_("Off. The decoy is a fake SSH door that lets nobody in and records the passwords attackers type (v-change-sys-ssh-decoy on).")) ?></p>
			<?php } else { ?>
				<p class="cs-pat-why">
					<?php if (($cs_p_decoy["ON"] ?? "") === "yes") { ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(sprintf(_("On, port %s"), cs_str($cs_p_decoy["PORT"] ?? ""))) ?></span>
					<?php } else { ?>
						<span class="cs-status is-open"><?= tohtml(_("Off")) ?></span>
					<?php } ?>
					<?= tohtml(sprintf(_("A fake SSH door that lets nobody in. %s passwords tried from %s addresses."), $cs_p_n($cs_p_decoy["ATTEMPTS"] ?? 0), $cs_p_n($cs_p_decoy["ADDRESSES"] ?? 0))) ?>
					<?= tohtml(($cs_p_decoy["BAN"] ?? "") === "yes" ? _("Whoever tries one is banned for good.") : _("Nobody is banned for it.")) ?>
					<?= tohtml(($cs_p_decoy["REDIRECT"] ?? "") === "yes" ? _("Banned addresses that keep trying the real SSH end up here too.") : "") ?>
					<?= tohtml(_("Your own addresses are never banned by it.")) ?>
				</p>
				<?php
					$cs_p_targeted = array_values(array_filter((array) ($cs_p_decoy["TARGETED"] ?? []), "is_array"));
					$cs_p_ours = array_map(fn($r) => cs_str($r["PASSWORD"] ?? ""), $cs_p_targeted);
				?>
				<?php if ($cs_p_targeted) { ?>
					<div class="cs-alert u-mb10">
						<div class="cs-alert-icon" aria-hidden="true"><i class="fas fa-crosshairs icon-red"></i></div>
						<div class="cs-alert-title"><span class="cs-alert-name"><?= tohtml(_("Guesses built from your own names")) ?></span></div>
						<div class="cs-alert-meta"><span><?= tohtml(_("These contain a user, domain or host name of this server: the attacker looked it up first. Never use a password of this shape.")) ?>
							<?= tohtml(implode(", ", array_map(fn($r) => cs_str($r["USER"] ?? "") . " / " . cs_str($r["PASSWORD"] ?? ""), array_slice($cs_p_targeted, 0, 12)))) ?></span></div>
					</div>
				<?php } ?>
				<div class="cs-pat-cols">
					<div>
						<div class="cs-list-title"><?= tohtml(_("Passwords tried")) ?></div>
						<?php $cs_p_tags($cs_p_decoy["PASSWORDS"] ?? [], $cs_p_ours); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Usernames tried")) ?></div>
						<?php $cs_p_tags($cs_p_decoy["USERNAMES"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Attack tools")) ?></div>
						<?php $cs_p_tags($cs_p_decoy["CLIENTS"] ?? []); ?>
					</div>
				</div>
				<?php $cs_p_lists = array_values(array_filter((array) ($cs_p_decoy["LISTS"] ?? []), "is_array")); ?>
				<?php if ($cs_p_lists) { ?>
					<div class="cs-list-title u-mt20"><?= tohtml(_("The same password list from several addresses")) ?></div>
					<?php $cs_p_list($cs_p_lists, 5, function ($r) use ($cs_p_row) {
						$cs_p_row("fa-list-ol icon-orange", sprintf(_("%d addresses"), (int) ($r["ADDRESSES"] ?? 0)), "",
							sprintf(_("It starts: %s"), implode(", ", array_map("cs_str", (array) ($r["STARTS"] ?? [])))), "");
					}); ?>
				<?php } ?>
			<?php } ?>

			<?php $cs_p_web = is_array($cs_p["WEBDECOY"] ?? null) ? $cs_p["WEBDECOY"] : []; ?>
			<h3 class="cs-pat-title"><?= tohtml(_("Decoy web paths")) ?></h3>
			<?php if (($cs_p_web["ON"] ?? "") !== "yes" && empty($cs_p_web["HITS"])) { ?>
				<p class="cs-pat-why"><?= tohtml(_("Off. Decoy paths are files no website has and no visitor asks for (/.env, /.git/config, /phpinfo.php). A request for one gives the attacker away on the first try (v-change-sys-web-decoy on).")) ?></p>
			<?php } else { ?>
				<p class="cs-pat-why">
					<?php if (($cs_p_web["ON"] ?? "") === "yes") { ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(sprintf(_("On, %s websites"), $cs_p_n($cs_p_web["WEBSITES"] ?? 0))) ?></span>
					<?php } else { ?>
						<span class="cs-status is-open"><?= tohtml(_("Off")) ?></span>
					<?php } ?>
					<?= tohtml(sprintf(_("Files no website has and no visitor asks for. %s requests from %s addresses."), $cs_p_n($cs_p_web["HITS"] ?? 0), $cs_p_n($cs_p_web["ADDRESSES"] ?? 0))) ?>
					<?= tohtml(($cs_p_web["BAN"] ?? "") === "yes" ? _("Whoever asks for one is banned for good on the first request.") : _("Nobody is banned for it.")) ?>
					<?= tohtml(_("Your own addresses are never banned by it.")) ?>
				</p>
				<div class="cs-pat-cols">
					<div>
						<div class="cs-list-title"><?= tohtml(_("Paths asked for")) ?></div>
						<?php $cs_p_tags($cs_p_web["PATHS"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Websites probed")) ?></div>
						<?php $cs_p_tags($cs_p_web["SITES"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Attack tools")) ?></div>
						<?php $cs_p_tags($cs_p_web["AGENTS"] ?? []); ?>
					</div>
				</div>
				<?php $cs_p_web_top = array_values(array_filter((array) ($cs_p_web["TOP"] ?? []), "is_array")); ?>
				<?php if ($cs_p_web_top) { ?>
					<div class="cs-list-title u-mt20"><?= tohtml(_("Who asked")) ?></div>
					<?php $cs_p_list($cs_p_web_top, 5, function ($r) use ($cs_p_row) {
						$cs_p_row("fa-file-circle-question icon-orange", cs_str($r["IP"] ?? ""), trim(cs_str($r["COUNTRY"] ?? "") . " " . cs_str($r["NETWORK"] ?? "")),
							sprintf(_("%d requests on %d websites: %s"), (int) ($r["HITS"] ?? 0), (int) ($r["SITES"] ?? 0), implode(", ", array_map("cs_str", (array) ($r["PATHS"] ?? [])))), "");
					}); ?>
				<?php } ?>
			<?php } ?>

			<?php $cs_p_bait = is_array($cs_p["BAIT"] ?? null) ? $cs_p["BAIT"] : []; ?>
			<h3 class="cs-pat-title"><?= tohtml(_("Bait credentials")) ?></h3>
			<?php if (($cs_p_bait["ON"] ?? "") !== "yes" && empty($cs_p_bait["USES"])) { ?>
				<p class="cs-pat-why"><?= tohtml(_("Off. With the bait on, decoy files such as /.env hold a made-up login that works nowhere. Whoever tries it later shows that the stolen file was used, and from where (v-change-sys-web-bait on).")) ?></p>
			<?php } else { ?>
				<p class="cs-pat-why">
					<?php if (($cs_p_bait["ON"] ?? "") === "yes") { ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(_("On")) ?></span>
					<?php } else { ?>
						<span class="cs-status is-open"><?= tohtml(_("Off")) ?></span>
					<?php } ?>
					<?= tohtml(sprintf(_("Decoy files hold a made-up login, different for every website, that works nowhere. Handed out %s times to %s addresses; tried %s times from %s addresses."), $cs_p_n($cs_p_bait["READS"] ?? 0), $cs_p_n($cs_p_bait["READERS"] ?? 0), $cs_p_n($cs_p_bait["USES"] ?? 0), $cs_p_n($cs_p_bait["USERS"] ?? 0))) ?>
					<?= tohtml(_("Whoever tries one is banned for good.")) ?>
				</p>
				<?php $cs_p_bait_used = array_values(array_filter((array) ($cs_p_bait["USED"] ?? []), "is_array")); ?>
				<div class="cs-pat-cols">
					<div>
						<div class="cs-list-title"><?= tohtml(_("Websites the bait was taken from")) ?></div>
						<?php $cs_p_tags($cs_p_bait["SITES"] ?? []); ?>
					</div>
				</div>
				<div class="cs-list-title u-mt20"><?= tohtml(_("Stolen logins that were tried")) ?></div>
				<?php $cs_p_list($cs_p_bait_used, 5, function ($r) use ($cs_p_row) {
					$cs_p_readers = array_map("cs_str", (array) ($r["READERS"] ?? []));
					$cs_p_row("fa-fish icon-red", cs_str($r["IP"] ?? ""), trim(cs_str($r["COUNTRY"] ?? "") . " " . cs_str($r["NETWORK"] ?? "")),
						sprintf(_("%s: tried %s on %s. Taken from %s%s"), cs_str($r["TIME"] ?? ""), cs_str($r["USER"] ?? ""), cs_str($r["SERVICE"] ?? ""),
							cs_str($r["SITE"] ?? "") ?: "?", $cs_p_readers ? sprintf(_(", read there by %s"), implode(", ", $cs_p_readers)) : ""), "");
				}); ?>
			<?php } ?>

			<?php $cs_p_trip = is_array($cs_p["TRIPWIRE"] ?? null) ? $cs_p["TRIPWIRE"] : []; ?>
			<h3 class="cs-pat-title"><?= tohtml(_("Tripwire ports")) ?></h3>
			<?php if (($cs_p_trip["ON"] ?? "") !== "yes" && empty($cs_p_trip["HITS"])) { ?>
				<p class="cs-pat-why"><?= tohtml(_("Off. Tripwires sit on ports this server offers to nobody (Telnet, remote desktop, databases). Nothing legitimate connects there, so whoever does is scanning for a way in (v-change-sys-tripwire on).")) ?></p>
			<?php } else { ?>
				<p class="cs-pat-why">
					<?php if (($cs_p_trip["ON"] ?? "") === "yes") { ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(sprintf(_("On, %d ports"), count((array) ($cs_p_trip["WATCHED"] ?? [])))) ?></span>
					<?php } else { ?>
						<span class="cs-status is-open"><?= tohtml(_("Off")) ?></span>
					<?php } ?>
					<?= tohtml(sprintf(_("Ports this server offers to nobody. %s connections from %s addresses."), $cs_p_n($cs_p_trip["HITS"] ?? 0), $cs_p_n($cs_p_trip["ADDRESSES"] ?? 0))) ?>
					<?= tohtml(($cs_p_trip["BAN"] ?? "") === "yes" ? _("Whoever connects is banned for good.") : _("Nobody is banned for it.")) ?>
					<?= tohtml(_("Your own and private addresses are never sent there.")) ?>
				</p>
				<p class="cs-pat-why">
					<?= tohtml(sprintf(_("Watched: %s."), implode(", ", array_map("cs_str", (array) ($cs_p_trip["WATCHED"] ?? []))))) ?>
					<?php if (!empty($cs_p_trip["LEFT_OUT"])) { ?>
						<?= tohtml(sprintf(_("Left out because this server really offers them: %s."), implode(", ", array_map("cs_str", (array) $cs_p_trip["LEFT_OUT"])))) ?>
					<?php } ?>
				</p>
				<div class="cs-pat-cols">
					<div>
						<div class="cs-list-title"><?= tohtml(_("Ports tried")) ?></div>
						<?php $cs_p_tags($cs_p_trip["PORTS"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("What was sent")) ?></div>
						<?php $cs_p_tags($cs_p_trip["SENT"] ?? []); ?>
					</div>
				</div>
				<?php $cs_p_trip_top = array_values(array_filter((array) ($cs_p_trip["TOP"] ?? []), "is_array")); ?>
				<?php if ($cs_p_trip_top) { ?>
					<div class="cs-list-title u-mt20"><?= tohtml(_("Who connected")) ?></div>
					<?php $cs_p_list($cs_p_trip_top, 5, function ($r) use ($cs_p_row) {
						$cs_p_row("fa-bell icon-orange", cs_str($r["IP"] ?? ""), trim(cs_str($r["COUNTRY"] ?? "") . " " . cs_str($r["NETWORK"] ?? "")),
							sprintf(_("%d connections: %s"), (int) ($r["HITS"] ?? 0), implode(", ", array_map("cs_str", (array) ($r["PORTS"] ?? [])))), "");
					}); ?>
				<?php } ?>
			<?php } ?>

			<?php $cs_p_fake = is_array($cs_p["PANELDECOY"] ?? null) ? $cs_p["PANELDECOY"] : []; ?>
			<h3 class="cs-pat-title"><?= tohtml(_("Decoy panel login")) ?></h3>
			<?php if (($cs_p_fake["ON"] ?? "") !== "yes" && empty($cs_p_fake["ATTEMPTS"])) { ?>
				<p class="cs-pat-why"><?= tohtml(_("Off. The decoy is a login page that looks like this panel's, on the port attackers expect the panel on. It logs nobody in and records what they type (v-change-sys-panel-decoy on).")) ?></p>
			<?php } else { ?>
				<p class="cs-pat-why">
					<?php if (($cs_p_fake["ON"] ?? "") === "yes") { ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(sprintf(_("On, port %s"), cs_str($cs_p_fake["PORT"] ?? ""))) ?></span>
					<?php } else { ?>
						<span class="cs-status is-open"><?= tohtml(_("Off")) ?></span>
					<?php } ?>
					<?= tohtml(sprintf(_("A login page like this panel's that logs nobody in. %s passwords tried from %s addresses."), $cs_p_n($cs_p_fake["ATTEMPTS"] ?? 0), $cs_p_n($cs_p_fake["ADDRESSES"] ?? 0))) ?>
					<?= tohtml(($cs_p_fake["BAN"] ?? "") === "yes" ? _("Whoever tries one is banned for good.") : _("Nobody is banned for it.")) ?>
					<?= tohtml(_("Your own addresses are never banned by it.")) ?>
				</p>
				<?php foreach (array_filter((array) ($cs_p_fake["REAL"] ?? []), "is_array") as $cs_p_real) { ?>
					<div class="cs-alert u-mb10">
						<div class="cs-alert-icon" aria-hidden="true"><i class="fas fa-triangle-exclamation icon-red"></i></div>
						<div class="cs-alert-title"><span class="cs-alert-name"><?= tohtml(sprintf(_("The real password of %s was typed at the decoy"), cs_str($cs_p_real["USER"] ?? ""))) ?></span></div>
						<div class="cs-alert-meta"><span><?= tohtml(sprintf(_("%s, from %s (%s). It was not kept and the address was not banned. If that was not them, a stranger knows the password: change it."), cs_str($cs_p_real["TIME"] ?? ""), cs_str($cs_p_real["IP"] ?? ""), trim(cs_str($cs_p_real["COUNTRY"] ?? "") . " " . cs_str($cs_p_real["NETWORK"] ?? "")))) ?></span></div>
					</div>
				<?php } ?>
				<?php
					$cs_p_fake_aimed = array_values(array_filter((array) ($cs_p_fake["TARGETED"] ?? []), "is_array"));
					$cs_p_fake_ours = array_map(fn($r) => cs_str($r["PASSWORD"] ?? ""), $cs_p_fake_aimed);
				?>
				<div class="cs-pat-cols">
					<div>
						<div class="cs-list-title"><?= tohtml(_("Passwords tried")) ?></div>
						<?php $cs_p_tags($cs_p_fake["PASSWORDS"] ?? [], $cs_p_fake_ours); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Usernames tried")) ?></div>
						<?php $cs_p_tags($cs_p_fake["USERNAMES"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Other things asked for")) ?></div>
						<?php $cs_p_tags($cs_p_fake["PATHS"] ?? []); ?>
					</div>
				</div>
			<?php } ?>

			<?php $cs_p_mail = is_array($cs_p["MAILTRAP"] ?? null) ? $cs_p["MAILTRAP"] : []; ?>
			<h3 class="cs-pat-title"><?= tohtml(_("Mail traps")) ?></h3>
			<?php if (($cs_p_mail["ON"] ?? "") !== "yes" && empty($cs_p_mail["LOGINS"]) && empty($cs_p_mail["MAILS"])) { ?>
				<p class="cs-pat-why"><?= tohtml(_("Off. Mail traps catch login attempts for mailboxes nobody would have (test@, guest@, backup@) and mail sent to addresses nobody was ever given (v-change-sys-mail-traps on).")) ?></p>
			<?php } else { ?>
				<p class="cs-pat-why">
					<?php if (($cs_p_mail["ON"] ?? "") === "yes") { ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(_("On")) ?></span>
					<?php } else { ?>
						<span class="cs-status is-open"><?= tohtml(_("Off")) ?></span>
					<?php } ?>
					<?= tohtml(sprintf(_("%s login attempts for mailboxes nobody would have, %s mails for addresses nobody was given, from %s addresses."), $cs_p_n($cs_p_mail["LOGINS"] ?? 0), $cs_p_n($cs_p_mail["MAILS"] ?? 0), $cs_p_n($cs_p_mail["ADDRESSES"] ?? 0))) ?>
					<?= tohtml(($cs_p_mail["BAN"] ?? "") === "yes" ? _("They are banned for good on the first try; the big mail providers' servers are only recorded.") : _("Nobody is banned for it.")) ?>
					<?= tohtml(_("Addresses a mailbox was really logged in to from are never banned by it.")) ?>
				</p>
				<?php if (!empty($cs_p_mail["NAMES"])) { ?>
					<p class="cs-pat-why"><?= tohtml(sprintf(_("Trap mailbox names (where no such mailbox exists): %s."), implode(", ", array_map("cs_str", (array) $cs_p_mail["NAMES"])))) ?></p>
				<?php } ?>
				<div class="cs-pat-cols">
					<div>
						<div class="cs-list-title"><?= tohtml(_("Mailboxes tried")) ?></div>
						<?php $cs_p_tags($cs_p_mail["TRIED"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Trap addresses written to")) ?></div>
						<?php $cs_p_tags($cs_p_mail["MAILED"] ?? []); ?>
					</div>
					<div>
						<div class="cs-list-title"><?= tohtml(_("Senders")) ?></div>
						<?php $cs_p_tags($cs_p_mail["SENDERS"] ?? []); ?>
					</div>
				</div>
				<?php $cs_p_mail_top = array_values(array_filter((array) ($cs_p_mail["TOP"] ?? []), "is_array")); ?>
				<?php if ($cs_p_mail_top) { ?>
					<div class="cs-list-title u-mt20"><?= tohtml(_("Who was caught")) ?></div>
					<?php $cs_p_list($cs_p_mail_top, 5, function ($r) use ($cs_p_row) {
						$cs_p_row("fa-envelope icon-orange", cs_str($r["IP"] ?? ""), trim(cs_str($r["COUNTRY"] ?? "") . " " . cs_str($r["NETWORK"] ?? "")),
							sprintf((($r["KIND"] ?? "") === "mail") ? _("%d mails for: %s") : _("%d login attempts for: %s"), (int) ($r["HITS"] ?? 0), implode(", ", array_map("cs_str", (array) ($r["ADDRESSES"] ?? []))))
							. ((($r["BIG"] ?? "") === "yes") ? " " . _("(big mail provider: recorded, not banned)") : ""), "");
					}); ?>
				<?php } ?>
				<?php $cs_p_mail_traps = (array) ($cs_p_mail["TRAPS"] ?? []); ?>
				<?php if ($cs_p_mail_traps) { ?>
					<details class="cs-pat-more">
						<summary><?= tohtml(sprintf(_("Trap addresses to hide in your web pages (%d)"), count($cs_p_mail_traps))) ?></summary>
						<p class="cs-pat-why"><?= tohtml(_("Paste the line of a domain into a page of its website, anywhere before </body>. Visitors never see it; programs that collect addresses do. Whoever writes to it harvested it.")) ?></p>
						<?php foreach ($cs_p_mail_traps as $cs_p_d => $cs_p_a) { ?>
							<div class="cs-list-title"><?= tohtml(cs_str($cs_p_d)) ?></div>
							<pre style="white-space:pre-wrap;word-break:break-all;margin:0 0 10px"><?= tohtml('<a href="mailto:' . cs_str($cs_p_a) . '" style="display:none" tabindex="-1" aria-hidden="true">' . cs_str($cs_p_a) . "</a>") ?></pre>
						<?php } ?>
					</details>
				<?php } ?>
			<?php } ?>
			<?php } ?>
			<?php } ?>
		</div>
		<!-- End patterns -->
	<?php } ?>

	<?php if ($cs_section === "allowlist" && $cs_admin_view && $cs_installed) { ?>
		<!-- Begin allowlist -->
		<details class="cs-details cs-block u-mt20">
			<summary class="button"><i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add to Allowlist")) ?></summary>
			<form method="post" action="/add/crowdsec/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="allowlist">
				<div class="cs-form-row cs-form-row-2">
					<div>
						<label for="v_allow_value" class="form-label">
							<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_value" id="v_allow_value" maxlength="64" required>
					</div>
					<div>
						<label for="v_allow_description" class="form-label">
							<?= tohtml(_("Description")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_description" id="v_allow_description" maxlength="100">
					</div>
					<div>
						<button type="submit" class="button">
							<i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add")) ?>
						</button>
					</div>
				</div>
			</form>
		</details>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Server Allowlist")) ?></h2>
		<div class="cs-filter cs-block u-mb10 js-cs-filter-wrap" hidden>
			<input type="search" class="form-control js-cs-filter" data-target="cs-allow-table" data-status="cs-allow-status" data-format="<?= tohtml(_("Showing %s of %s")) ?>" value="<?= tohtml($cs_query) ?>" aria-label="<?= tohtml(_("Filter")) ?>" placeholder="<?= tohtml(_("Filter by IP or description...")) ?>">
			<span class="u-text-small" id="cs-allow-status" aria-live="polite"></span>
		</div>
		<div class="units-table" id="cs-allow-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("IP Address")) ?></div>
				<div class="units-table-cell"></div>
				<div class="units-table-cell"><?= tohtml(_("Description")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Created")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Expires")) ?></div>
			</div>
			<?php $cs_count = 0; foreach ($allowlist as $al) { ++$cs_count; ?>
				<div class="units-table-row" data-filter="<?= tohtml(strtolower($al["VALUE"] . " " . $al["DESCRIPTION"])) ?>">
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
						<?= tohtml($al["VALUE"]) ?>
					</div>
					<div class="units-table-cell">
						<ul class="units-table-row-actions">
							<li class="units-table-row-action shortcut-delete" data-key-action="js">
								<a
									class="units-table-row-action-link data-controls js-confirm-action"
									href="/delete/crowdsec/?<?= tohtml(http_build_query(["allow" => $al["VALUE"], "token" => $_SESSION["token"]])) ?>"
									title="<?= tohtml(_("Delete")) ?>"
									data-confirm-title="<?= tohtml(_("Delete")) ?>"
									data-confirm-message="<?= tohtml(sprintf(_("Are you sure you want to remove %s from the allowlist?"), $al["VALUE"])) ?>"
								>
									<i class="fas fa-trash icon-red"></i>
									<span class="u-hide-desktop"><?= tohtml(_("Delete")) ?></span>
								</a>
							</li>
						</ul>
					</div>
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Description")) ?>:</span>
						<?= tohtml($al["DESCRIPTION"]) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Created")) ?>:</span>
						<?= tohtml($al["CREATED"]) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Expires")) ?>:</span>
						<?= tohtml($al["EXPIRATION"] !== "" ? $al["EXPIRATION"] : _("Never")) ?>
					</div>
				</div>
			<?php } ?>
		</div>
		<div class="units-table-footer">
			<p><?php printf(ngettext("%d entry", "%d entries", $cs_count), $cs_count); ?></p>
		</div>
		<!-- End allowlist -->
	<?php } ?>

	<?php if ($cs_section === "blocklists" && $cs_admin_view && $cs_installed) { ?>
		<!-- Begin blocklists -->
		<?php
			$cs_bl_lists = array_values(array_filter((array) ($cs_blocklists["LISTS"] ?? []), "is_array"));
			$cs_bl_capi = cs_str($cs_blocklists["CAPI_STATUS"] ?? "");
			$cs_bl_ok = $cs_bl_capi === "ok";
			$cs_bl_kinds = (array) ($cs_blocklists["CAPI_KINDS"] ?? []);
			$cs_bl_n = fn($n) => number_format((int) $n);
		?>
		<div class="cs-block u-mt20">
			<div class="cs-alert">
				<div class="cs-alert-icon" aria-hidden="true"><i class="fas fa-shield-halved <?= $cs_bl_ok ? "icon-green" : "icon-red" ?>"></i></div>
				<div class="cs-alert-title">
					<span class="cs-alert-name"><?= tohtml(sprintf(_("%s addresses blocked before they reach the server"), $cs_bl_n($cs_blocklists["BLOCKED"] ?? 0))) ?></span>
				</div>
				<div class="cs-alert-meta">
					<span>
						<?php if ($cs_bl_ok) { ?>
							<?= tohtml(_("CrowdSec's Central API is reachable: the community blocklist is kept up to date.")) ?>
						<?php } else { ?>
							<?= tohtml(sprintf(_("CrowdSec can't reach its Central API (%s): the lists aren't refreshed, and what they hold ages out."), $cs_bl_capi !== "" ? $cs_bl_capi : _("unknown"))) ?>
						<?php } ?>
					</span>
				</div>
				<div class="cs-alert-side">
					<span class="cs-status <?= $cs_bl_ok ? "is-ok" : "is-banned" ?>"><i class="fas <?= $cs_bl_ok ? "fa-circle-check" : "fa-triangle-exclamation" ?>"></i> <?= tohtml($cs_bl_ok ? _("Updating") : _("Not updating")) ?></span>
				</div>
			</div>
		</div>

		<?php
			$cs_bl_have = array_map(fn($b) => cs_str($b["URL"] ?? ""), $cs_bl_lists);
			$cs_bl_presets = [
				["spamhaus-drop", "https://www.spamhaus.org/drop/drop.txt", "Spamhaus DROP (hijacked networks, IPv4)"],
				["spamhaus-dropv6", "https://www.spamhaus.org/drop/dropv6.txt", "Spamhaus DROP (IPv6)"],
				["firehol-level1", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "FireHOL level 1 (attacks, malware, hijacked)"],
				["et-compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "Emerging Threats compromised hosts"],
				["blocklist-de", "https://lists.blocklist.de/lists/all.txt", "blocklist.de (reported attackers, last 48h)"],
			];
		?>
		<details class="cs-details cs-block u-mt20">
			<summary class="button"><i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add Blocklist")) ?></summary>
			<p class="cs-empty"><?= tohtml(_("A list at an https address, one IP or CIDR range per line. It is downloaded now and every 6 hours; private ranges and this server's own addresses are never blocked. A list of more than 50,000 addresses is blocked straight in the firewall rather than through CrowdSec. Pick a known list or enter your own:")) ?></p>
			<div class="cs-chips u-mb10">
				<?php foreach ($cs_bl_presets as [$pn, $pu, $pd]) { if (in_array($pu, $cs_bl_have, true)) { continue; } ?>
					<button type="button" class="cs-chip js-cs-bl-preset" data-name="<?= tohtml($pn) ?>" data-url="<?= tohtml($pu) ?>" data-desc="<?= tohtml($pd) ?>"><?= tohtml($pd) ?></button>
				<?php } ?>
			</div>
			<form method="post" action="/add/crowdsec/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="blocklist">
				<div class="cs-form-row cs-form-row-2">
					<div>
						<label for="v_bl_name" class="form-label"><?= tohtml(_("Name")) ?></label>
						<input type="text" class="form-control" name="v_name" id="v_bl_name" maxlength="40" pattern="[a-z0-9][a-z0-9\-]{1,39}" required>
					</div>
					<div>
						<label for="v_bl_url" class="form-label"><?= tohtml(_("URL")) ?></label>
						<input type="url" class="form-control" name="v_url" id="v_bl_url" maxlength="500" pattern="https://.*" placeholder="https://" required>
					</div>
					<div>
						<label for="v_bl_desc" class="form-label"><?= tohtml(_("Description")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span></label>
						<input type="text" class="form-control" name="v_description" id="v_bl_desc" maxlength="100">
					</div>
					<div>
						<button type="submit" class="button"><i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add")) ?></button>
					</div>
				</div>
			</form>
			<p class="cs-empty u-mt20"><?= tohtml(sprintf(_("Or upload a list of your own: the same kind of plain list, as a file (up to %s here; a larger one can be copied to the server and added with v-add-crowdsec-blocklist NAME /path/to/the/file). It is kept on the server and read again every 6 hours, so its addresses stay blocked until you delete it or upload a new version."), ini_get("upload_max_filesize"))) ?></p>
			<form method="post" action="/add/crowdsec/" enctype="multipart/form-data">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="blocklist">
				<input type="hidden" name="v_source" value="file">
				<div class="cs-form-row cs-form-row-2">
					<div>
						<label for="v_bl_fname" class="form-label"><?= tohtml(_("Name")) ?></label>
						<input type="text" class="form-control" name="v_name" id="v_bl_fname" maxlength="40" pattern="[a-z0-9][a-z0-9\-]{1,39}" required>
					</div>
					<div>
						<label for="v_bl_file" class="form-label"><?= tohtml(_("File")) ?></label>
						<input type="file" class="form-control" name="v_file" id="v_bl_file" accept=".txt,.list,.netset,.ipset,.csv,text/plain" required>
					</div>
					<div>
						<label for="v_bl_fdesc" class="form-label"><?= tohtml(_("Description")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span></label>
						<input type="text" class="form-control" name="v_description" id="v_bl_fdesc" maxlength="100">
					</div>
					<div>
						<button type="submit" class="button"><i class="fas fa-upload icon-green"></i><?= tohtml(_("Upload")) ?></button>
					</div>
				</div>
			</form>
			<script>
				document.querySelectorAll(".js-cs-bl-preset").forEach(function (b) {
					b.addEventListener("click", function () {
						document.getElementById("v_bl_name").value = b.dataset.name;
						document.getElementById("v_bl_url").value = b.dataset.url;
						document.getElementById("v_bl_desc").value = b.dataset.desc;
					});
				});
			</script>
		</details>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Blocklists")) ?></h2>
		<div class="cs-alerts cs-block">
				<?php foreach ($cs_bl_lists as $bl) {
					$cs_bl_kind = cs_str($bl["KIND"] ?? "");
					if ($cs_bl_kind === "local") { continue; }
					if ($cs_bl_kind === "custom") {
						$cs_bl_err = cs_str($bl["ERROR"] ?? "");
						$cs_bl_name = cs_str($bl["NAME"] ?? "");
				?>
					<div class="cs-alert">
						<?php $cs_bl_file = cs_str($bl["SOURCE"] ?? "") === "file"; ?>
						<div class="cs-alert-icon" aria-hidden="true"><i class="fas <?= $cs_bl_file ? "fa-file-lines" : "fa-link" ?> <?= $cs_bl_err === "" ? "icon-green" : "icon-red" ?>"></i></div>
						<div class="cs-alert-title">
							<span class="cs-alert-name"><?= tohtml(cs_str($bl["LABEL"] ?? "")) ?></span>
							<span class="cs-alert-scenario"><?= tohtml($cs_bl_name) ?></span>
						</div>
						<div class="cs-alert-meta">
							<?php if ($cs_bl_file) { ?>
								<span style="word-break:break-all"><i class="fas fa-upload icon-dim"></i><?= tohtml(sprintf(_("Uploaded: %s"), cs_str($bl["SHOWN"] ?? "") ?: _("a file"))) ?></span>
							<?php } else { ?>
								<span style="word-break:break-all"><i class="fas fa-globe icon-dim"></i><?= tohtml(cs_str($bl["URL"] ?? "")) ?></span>
							<?php } ?>
							<span><i class="fas fa-network-wired icon-dim"></i><?= tohtml(sprintf(_("%s IPs, %s ranges"), $cs_bl_n($bl["IPS"] ?? 0), $cs_bl_n($bl["RANGES"] ?? 0))) ?></span>
							<?php if ((int) ($bl["UPDATED"] ?? 0) > 0) { ?><span><i class="fas fa-clock-rotate-left icon-dim"></i><?= tohtml(sprintf(_("Refreshed %s"), date("Y-m-d H:i", (int) $bl["UPDATED"]))) ?></span><?php } ?>
							<?php if (cs_str($bl["MODE"] ?? "") === "firewall") { ?><span><i class="fas fa-shield-halved icon-dim"></i><?= tohtml(_("Too large for CrowdSec: blocked straight in the firewall")) ?></span><?php } ?>
							<?php if ($cs_bl_err !== "") { ?><span class="is-bad"><i class="fas fa-triangle-exclamation"></i><?= tohtml(sprintf(_("Last refresh failed: %s"), $cs_bl_err)) ?></span><?php } ?>
						</div>
						<div class="cs-alert-side">
							<span class="units-table-badge" title="<?= tohtml(_("Addresses blocked now")) ?>"><?= $cs_bl_n($bl["TOTAL"] ?? 0) ?></span>
							<span class="cs-status"><?= tohtml($cs_bl_file ? _("Uploaded") : _("Added")) ?></span>
							<?php if ($cs_bl_file) { ?>
								<form method="post" action="/add/crowdsec/" enctype="multipart/form-data" class="cs-bl-replace">
									<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
									<input type="hidden" name="action" value="blocklist_replace">
									<input type="hidden" name="v_name" value="<?= tohtml($cs_bl_name) ?>">
									<label class="button button-secondary">
										<i class="fas fa-file-arrow-up icon-blue"></i><?= tohtml(_("Replace file")) ?>
										<input type="file" name="v_file" class="u-hidden" accept=".txt,.list,.netset,.ipset,.csv,text/plain" onchange="this.form.submit()" aria-label="<?= tohtml(sprintf(_("Upload a new file for blocklist %s"), $cs_bl_name)) ?>">
									</label>
								</form>
							<?php } ?>
							<form method="post" action="/add/crowdsec/" onsubmit="return confirm(this.dataset.confirm)" data-confirm="<?= tohtml(sprintf(_("Delete blocklist %s? Its addresses are unblocked."), $cs_bl_name)) ?>">
								<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
								<input type="hidden" name="action" value="blocklist_delete">
								<input type="hidden" name="v_name" value="<?= tohtml($cs_bl_name) ?>">
								<button type="submit" class="button button-secondary"><i class="fas fa-trash icon-red"></i><?= tohtml(_("Delete")) ?></button>
							</form>
						</div>
					</div>
				<?php continue; } ?>
				<div class="cs-alert">
					<div class="cs-alert-icon" aria-hidden="true"><i class="fas <?= $cs_bl_kind === "community" ? "fa-users icon-blue" : "fa-list-ul icon-purple" ?>"></i></div>
					<div class="cs-alert-title">
						<span class="cs-alert-name"><?= tohtml(cs_str($bl["LABEL"] ?? "")) ?></span>
						<span class="cs-alert-scenario"><?= tohtml(cs_str($bl["NAME"] ?? "")) ?></span>
					</div>
					<div class="cs-alert-meta">
						<?php if (cs_str($bl["DESCRIPTION"] ?? "") !== "") { ?><span><?= tohtml(cs_str($bl["DESCRIPTION"])) ?></span><?php } ?>
						<span><i class="fas fa-network-wired icon-dim"></i>IPv4 <?= $cs_bl_n($bl["IPV4"] ?? 0) ?> &middot; IPv6 <?= $cs_bl_n($bl["IPV6"] ?? 0) ?></span>
					</div>
					<div class="cs-alert-side">
						<span class="units-table-badge" title="<?= tohtml(_("Addresses blocked now")) ?>"><?= $cs_bl_n($bl["TOTAL"] ?? 0) ?></span>
						<span class="cs-status"><?= tohtml($cs_bl_kind === "community" ? _("Community") : _("Curated list")) ?></span>
					</div>
				</div>
			<?php } ?>
			<?php if (empty($cs_bl_lists)) { ?>
				<p class="cs-empty"><?= tohtml(_("No blocklist is applied by the firewall bouncer.")) ?></p>
			<?php } ?>
		</div>

		<?php if (!empty($cs_bl_kinds)) { ?>
			<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Community blocklist by attack")) ?></h2>
			<div class="cs-block cs-chips">
				<?php foreach ($cs_bl_kinds as $cs_k => $cs_v) { ?>
					<span class="cs-chip" style="cursor:default"><?= tohtml(ucfirst(str_replace([":", "_", "-"], [": ", " ", " "], (string) $cs_k))) ?><span class="cs-chip-count"><?= $cs_bl_n($cs_v) ?></span></span>
				<?php } ?>
			</div>
		<?php } ?>

		<p class="cs-block cs-empty u-mt20">
			<?= tohtml(sprintf(_("Also blocked: %s addresses banned on this server itself (see Bans). CrowdSec's own lists can also be subscribed to after enrolling this server in the CrowdSec Console."), $cs_bl_n($cs_blocklists["LOCAL"] ?? 0))) ?>
		</p>
		<!-- End blocklists -->
	<?php } ?>

	<?php if ($cs_section === "status" && $cs_admin_view && $cs_installed) { ?>
		<!-- Begin status -->
		<?php
			$cs_active = ($status["CROWDSEC"] ?? "") === "active";
			$cs_enrolled = ($status["ENROLLED"] ?? "") === "yes";
		?>
		<div class="form-container form-container-wide u-mt20">
			<h2 class="u-mb20"><?= tohtml(_("CrowdSec Status")) ?></h2>
			<p class="u-mb10">
				<i class="fas <?= $cs_active ? "fa-circle-check icon-green" : "fa-circle-xmark icon-red" ?> u-mr5"></i>
				<span class="u-text-bold"><?= tohtml(_("CrowdSec service")) ?>:</span>
				<?= tohtml(isset($status["CROWDSEC"]) ? cs_str($status["CROWDSEC"]) : _("unknown")) ?>
			</p>
			<?php $cs_capi = cs_str($status["CAPI"] ?? "unknown"); ?>
			<p class="u-mb10">
				<i class="fas <?= $cs_capi === "ok" ? "fa-circle-check icon-green" : ($cs_capi === "unknown" ? "fa-circle-minus icon-dim" : "fa-circle-xmark icon-red") ?> u-mr5"></i>
				<span class="u-text-bold"><?= tohtml(_("Central API (community blocklist)")) ?>:</span>
				<?= tohtml($cs_capi === "ok" ? _("connected") : $cs_capi) ?>
			</p>
		</div>

		<?php include $_SERVER["DOCUMENT_ROOT"] . "/templates/includes/crowdsec_map.php"; ?>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Bouncers")) ?></h2>
		<div class="cs-alerts cs-block">
			<?php foreach ((array) ($status["BOUNCERS"] ?? []) as $b) {
				if (!is_array($b)) { continue; }
				$cs_b_name = cs_str($b["NAME"] ?? "");
				// "cs-firewall-bouncer-1793253628" -> "Firewall bouncer"
				$cs_b_label = ucfirst(trim(str_replace("-", " ", preg_replace(["/^cs-/", "/-[0-9]+$/"], "", strtolower($cs_b_name)))));
				$cs_b_version = cs_str($b["VERSION"] ?? "");
				$cs_b_short = preg_match("/^v?[0-9]+(\.[0-9]+)+/", $cs_b_version, $cs_m) ? (str_starts_with($cs_m[0], "v") ? $cs_m[0] : "v" . $cs_m[0]) : $cs_b_version;
				[$cs_b_ago, $cs_b_when] = cs_alert_time($b["LAST_PULL"] ?? "");
				$cs_b_has = isset($b["SERVICE_ACTIVE"]) && $b["SERVICE_ACTIVE"] !== "";
				$cs_b_active = $cs_b_has && in_array($b["SERVICE_ACTIVE"], ["active", "yes", true], true);
			?>
				<div class="cs-alert">
					<div class="cs-alert-icon" aria-hidden="true"><i class="fas fa-shield-halved <?= $cs_b_active || !$cs_b_has ? "icon-green" : "icon-red" ?>"></i></div>
					<div class="cs-alert-title">
						<span class="cs-alert-name"><?= tohtml($cs_b_label !== "" ? $cs_b_label : $cs_b_name) ?></span>
						<span class="cs-alert-scenario"><?= tohtml($cs_b_name) ?></span>
					</div>
					<div class="cs-alert-meta">
						<?php if ($cs_b_version !== "") { ?>
							<span title="<?= tohtml($cs_b_version) ?>"><i class="fas fa-code-branch icon-dim"></i><?= tohtml($cs_b_short) ?></span>
						<?php } ?>
						<?php if (cs_str($b["LAST_PULL"] ?? "") !== "") { ?>
							<span title="<?= tohtml($cs_b_when) ?>"><i class="fas fa-rotate icon-dim"></i><?= tohtml(sprintf(_("Last pull %s"), $cs_b_ago)) ?><?php if ($cs_b_when !== $cs_b_ago) { ?><span class="u-hidden-visually">(<?= tohtml($cs_b_when) ?>)</span><?php } ?></span>
						<?php } ?>
					</div>
					<div class="cs-alert-side">
						<?php if ($cs_b_has) { ?>
							<span class="cs-status <?= $cs_b_active ? "is-ok" : "is-banned" ?>"><i class="fas <?= $cs_b_active ? "fa-circle-check" : "fa-circle-xmark" ?>"></i> <?= tohtml($cs_b_active ? _("Running") : _("Stopped")) ?></span>
						<?php } ?>
					</div>
				</div>
			<?php } ?>
		</div>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Alerts per Domain (last 7 days)")) ?></h2>
		<div class="units-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("Domain")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Alerts")) ?></div>
			</div>
			<?php
				$cs_domain_counts = (array) ($status["DOMAINS"] ?? []);
				arsort($cs_domain_counts);
				foreach ($cs_domain_counts as $cs_dom => $cs_n) {
			?>
				<div class="units-table-row">
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("Domain")) ?>:</span>
						<?= tohtml((string) $cs_dom) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Alerts")) ?>:</span>
						<span class="units-table-badge"><?= tohtml(cs_str($cs_n)) ?></span>
					</div>
				</div>
			<?php } ?>
		</div>

		<?php
		$cs_on = array_values(array_filter($cs_collections, fn($c) => is_array($c) && ($c["ENABLED"] ?? "") === "yes"));
		$cs_off = array_values(array_filter($cs_collections, fn($c) => is_array($c) && ($c["ENABLED"] ?? "") !== "yes"));
		?>
		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(sprintf(_("Collections (%d enabled)"), count($cs_on))) ?></h2>
		<?php
		// The hub's collections by kind (name and description)
		$cs_cats = [
			"suggested" => _("Suggested for this server"),
			"waf" => _("App security (WAF)"),
			"web" => _("Web servers"),
			"apps" => _("Web apps & CMS"),
			"mail" => _("Mail"),
			"system" => _("SSH, FTP & system"),
			"db" => _("Databases"),
			"network" => _("DNS & network"),
			"other" => _("Other"),
		];
		$cs_cat_of = function ($c) {
			$name = strtolower(cs_str($c["NAME"] ?? ""));
			$text = strtolower(cs_str($c["DESCRIPTION"] ?? ""));
			$rules = [
				"waf" => "/appsec|modsecurity|\bcrs\b|virtual-patching|\bwaf\b/",
				"mail" => "/exim|postfix|dovecot|smtp|imap|\bmail|spam|sendmail|roundcube|zimbra|mailu|stalwart/",
				"db" => "/mysql|mariadb|pgsql|postgres|mongo|redis|elastic|mssql|couchdb|influx|cassandra/",
				"web" => "/nginx|apache|caddy|traefik|haproxy|\biis\b|litespeed|lighttpd|http-cve|base-http|http-dos|tomcat|envoy/",
				"system" => "/sshd|\bssh|linux|\bpam\b|sudo|auditd|iptables|nftables|ufw|firewall|windows|rdp|\bsmb|samba|vsftpd|proftpd|pure-ftpd|ftp|freebsd|kernel/",
				"network" => "/bind9|\bdns|unbound|pihole|adguard|mikrotik|pfsense|opnsense|unifi|fortinet|cisco|paloalto|sophos|vpn|wireguard|openvpn|asterisk|freeswitch|\bsip\b/",
				"apps" => "/wordpress|nextcloud|joomla|drupal|magento|prestashop|ghost|gitea|gitlab|grafana|jellyfin|emby|plex|home-?assistant|vaultwarden|bitwarden|odoo|mediawiki|phpbb|phpmyadmin|teamspeak|minecraft|synapse|matrix|mastodon|immich|paperless|authelia|authentik|keycloak|portainer|proxmox|cpanel|plesk|hestia|webmin|zabbix|meshcentral|sonarr|radarr|overseerr|baikal/",
			];
			// The name decides first, then the description
			foreach ([$name, $text] as $where) {
				foreach ($rules as $cat => $re) {
					if (preg_match($re, $where)) {
						return $cat;
					}
				}
			}
			return "other";
		};
		$cs_cat_count = array_fill_keys(array_keys($cs_cats), 0);
		foreach ($cs_off as $i => $c) {
			$cs_off[$i]["CAT"] = $cs_cat_of($c);
			++$cs_cat_count[$cs_off[$i]["CAT"]];
			if (cs_str($c["SUGGESTED"] ?? "") !== "") {
				++$cs_cat_count["suggested"];
			}
		}
		$cs_start = $cs_cat_count["suggested"] > 0 ? "suggested" : "";
		?>
		<details class="cs-details cs-block u-mt10" id="cs-coll-add">
			<summary class="button"><i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add Collections")) ?></summary>
			<form method="post" action="/add/crowdsec/" class="cs-catalog">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="collection">
				<input type="hidden" name="v_state" value="yes">
				<div class="cs-filter u-mb10">
					<input type="search" class="form-control js-cs-cat-q" placeholder="<?= tohtml(sprintf(_("Search %d collections..."), count($cs_off))) ?>" aria-label="<?= tohtml(_("Search collections")) ?>">
				</div>
				<div class="cs-chips u-mb10" role="group" aria-label="<?= tohtml(_("Category")) ?>">
					<button type="button" class="cs-chip js-cs-cat<?= $cs_start === "" ? " is-active" : "" ?>" data-cat="" aria-pressed="<?= $cs_start === "" ? "true" : "false" ?>"><?= tohtml(_("All")) ?><span class="cs-chip-count"><?= count($cs_off) ?></span></button>
					<?php foreach ($cs_cats as $k => $label) { if ($cs_cat_count[$k] === 0) { continue; } ?>
						<button type="button" class="cs-chip js-cs-cat<?= $cs_start === $k ? " is-active" : "" ?>" data-cat="<?= $k ?>" aria-pressed="<?= $cs_start === $k ? "true" : "false" ?>"><?php if ($k === "suggested") { ?><i class="fas fa-star icon-orange"></i> <?php } ?><?= tohtml($label) ?><span class="cs-chip-count"><?= $cs_cat_count[$k] ?></span></button>
					<?php } ?>
				</div>
				<div class="cs-catalog-grid">
					<?php foreach ($cs_off as $c) {
						$cs_cn = cs_str($c["NAME"]);
						[$cs_author, $cs_short] = array_pad(explode("/", $cs_cn, 2), 2, "");
						$cs_sug = cs_str($c["SUGGESTED"] ?? "");
						$cs_cid = "cs-c-" . md5($cs_cn);
					?>
						<label class="cs-coll" for="<?= $cs_cid ?>" data-cat="<?= tohtml($c["CAT"]) ?>" data-suggested="<?= $cs_sug !== "" ? "1" : "" ?>" data-filter="<?= tohtml(strtolower($cs_cn . " " . cs_str($c["DESCRIPTION"] ?? ""))) ?>">
							<input type="checkbox" class="form-check-input js-cs-pick" name="v_collections[]" value="<?= tohtml($cs_cn) ?>" id="<?= $cs_cid ?>">
							<span class="cs-coll-body">
								<span class="cs-coll-name"><?= tohtml($cs_short) ?> <span class="cs-alert-scenario"><?= tohtml($cs_author) ?></span></span>
								<span class="cs-coll-desc"><?= tohtml(cs_str($c["DESCRIPTION"] ?? "")) ?></span>
								<?php if ($cs_sug !== "") { ?><span class="cs-coll-why"><i class="fas fa-star icon-orange"></i> <?= tohtml($cs_sug) ?></span><?php } ?>
							</span>
						</label>
					<?php } ?>
				</div>
				<p class="cs-empty js-cs-cat-none" hidden><?= tohtml(_("No collection matches.")) ?></p>
				<div class="cs-catalog-bar">
					<span class="js-cs-cat-status" aria-live="polite" data-selected="<?= tohtml(_("%d selected")) ?>"><?= tohtml(_("Tick the collections to enable.")) ?></span>
					<button type="submit" class="button js-cs-cat-submit" disabled><i class="fas fa-circle-plus icon-green"></i><span class="js-cs-cat-label"><?= tohtml(_("Enable selected")) ?></span></button>
				</div>
			</form>
		</details>
		<script>
			// Collections catalog: category chips, search, and the count of ticked ones
			(function () {
				var form = document.querySelector(".cs-catalog");
				if (!form) { return; }
				var q = form.querySelector(".js-cs-cat-q");
				var chips = Array.prototype.slice.call(form.querySelectorAll(".js-cs-cat"));
				var cards = Array.prototype.slice.call(form.querySelectorAll(".cs-coll"));
				var none = form.querySelector(".js-cs-cat-none");
				var status = form.querySelector(".js-cs-cat-status");
				var submit = form.querySelector(".js-cs-cat-submit");
				var label = form.querySelector(".js-cs-cat-label");
				var base = label.textContent;
				var idle = status.textContent;
				var active = chips.filter(function (c) { return c.classList.contains("is-active"); })[0];
				var cat = active ? active.dataset.cat : "";
				function apply() {
					var text = q.value.toLowerCase().trim();
					var shown = 0;
					cards.forEach(function (card) {
						var inCat = cat === "" || (cat === "suggested" ? card.dataset.suggested === "1" : card.dataset.cat === cat);
						// A search looks in every category; ticked ones stay visible
						var ok = (text !== "" ? card.dataset.filter.indexOf(text) !== -1 : inCat) || card.querySelector("input").checked;
						card.hidden = !ok;
						if (ok) { shown++; }
					});
					none.hidden = shown !== 0;
				}
				function count() {
					var n = form.querySelectorAll(".js-cs-pick:checked").length;
					submit.disabled = n === 0;
					label.textContent = n ? base + " (" + n + ")" : base;
					status.textContent = n ? status.dataset.selected.replace("%d", n) : idle;
				}
				chips.forEach(function (chip) {
					chip.addEventListener("click", function () {
						cat = chip.dataset.cat || "";
						chips.forEach(function (c) {
							c.classList.toggle("is-active", c === chip);
							c.setAttribute("aria-pressed", c === chip ? "true" : "false");
						});
						q.value = "";
						apply();
					});
				});
				q.addEventListener("input", apply);
				q.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); e.stopPropagation(); } });
				form.addEventListener("change", count);
				apply();
				count();
			})();
		</script>
		<div class="cs-alerts cs-block u-mt10">
			<?php if (empty($cs_on)) { ?>
				<p class="cs-empty"><?= tohtml(_("No collection is enabled: CrowdSec detects nothing.")) ?></p>
			<?php } ?>
			<?php foreach ($cs_on as $c) { $cs_cn = cs_str($c["NAME"]); ?>
				<div class="cs-alert">
					<div class="cs-alert-icon" aria-hidden="true"><i class="fas fa-layer-group icon-blue"></i></div>
					<div class="cs-alert-title">
						<span class="cs-alert-name"><?= tohtml($cs_cn) ?></span>
						<?php if (cs_str($c["VERSION"] ?? "") !== "") { ?><span class="cs-alert-scenario">v<?= tohtml(cs_str($c["VERSION"])) ?></span><?php } ?>
					</div>
					<div class="cs-alert-meta"><span><?= tohtml(cs_str($c["DESCRIPTION"] ?? "")) ?></span></div>
					<div class="cs-alert-side">
						<?php if (($c["UPDATE"] ?? "") === "yes") { ?><span class="cs-status" title="<?= tohtml(_("A newer version is in the hub")) ?>"><?= tohtml(_("Update available")) ?></span><?php } ?>
						<span class="cs-status is-ok"><i class="fas fa-circle-check"></i> <?= tohtml(_("Enabled")) ?></span>
						<form method="post" action="/add/crowdsec/" onsubmit="return confirm(this.dataset.confirm)" data-confirm="<?= tohtml(sprintf(_("Disable %s? CrowdSec stops detecting what it covers."), $cs_cn)) ?>">
							<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
							<input type="hidden" name="action" value="collection">
							<input type="hidden" name="v_state" value="no">
							<input type="hidden" name="v_collection" value="<?= tohtml($cs_cn) ?>">
							<button type="submit" class="button button-secondary"><i class="fas fa-power-off icon-red"></i><?= tohtml(_("Disable")) ?></button>
						</form>
					</div>
				</div>
			<?php } ?>
		</div>
		<!-- End status -->
	<?php } ?>

	<?php if ($cs_section === "cloudflare") { ?>
		<!-- Begin cloudflare -->
		<?php
			$cf_has_token = cs_str($cf_settings["TOKEN"] ?? "") === "yes";
			$cf_server_auto = cs_str($cf_settings["SERVER_AUTO"] ?? "") === "yes";
			$cf_auto = cs_str($cf_settings["AUTO"] ?? "") === "yes";
			$cf_list = array_filter((array) $cf_zones, "is_array");
			$cf_counts = ["active" => 0, "pending" => 0, "off" => 0];
			foreach ($cf_list as $cf_z) {
				$cf_k = cs_str($cf_z["LINKED"] ?? "") !== "yes" ? "off" : (cs_str($cf_z["STATUS"] ?? "") === "active" ? "active" : "pending");
				$cf_counts[$cf_k]++;
			}
			$cf_post = function ($action, $zone, $label, $icon, $confirm = "") {
				$c = $confirm !== "" ? ' onsubmit="return confirm(this.dataset.confirm)" data-confirm="' . tohtml($confirm) . '"' : "";
				return '<form method="post" action="/add/crowdsec/"' . $c . '>'
					. '<input type="hidden" name="token" value="' . tohtml($_SESSION["token"]) . '">'
					. '<input type="hidden" name="action" value="' . tohtml($action) . '">'
					. '<input type="hidden" name="v_zone" value="' . tohtml($zone) . '">'
					. '<button type="submit" class="button button-secondary"><i class="fas ' . $icon . '"></i>' . tohtml($label) . '</button></form>';
			};
		?>
		<div class="cs-block u-mt20">
			<div class="cs-alert">
				<div class="cs-alert-icon" aria-hidden="true"><i class="fas fa-cloud <?= $cf_has_token ? "icon-orange" : "icon-dim" ?>"></i></div>
				<div class="cs-alert-title">
					<span class="cs-alert-name"><?= tohtml($cf_has_token
						? sprintf($cs_admin_view ? _("Server's Cloudflare account: %s") : _("Your Cloudflare account: %s"), cs_str($cf_settings["ACCOUNT_NAME"] ?? ""))
						: ($cs_admin_view ? _("The server's Cloudflare account isn't connected") : _("Your Cloudflare account isn't connected"))) ?></span>
				</div>
				<div class="cs-alert-meta">
					<?php if (!$cs_admin_view) { ?>
						<span><?= tohtml($cf_server_auto && !$cf_has_token
							? _("Your administrator puts your new DNS domains on the server's Cloudflare account. Connect your own account to have them in yours instead.")
							: _("Connect your own Cloudflare account to put your DNS domains in it; your token only ever reaches your own domains.")) ?></span>
					<?php } ?>
					<span><?= tohtml(_("DNS zones are copied to Cloudflare and kept in step every 5 minutes. Websites on this server are proxied through Cloudflare (DDoS protection, its address hidden); mail and other records are DNS only. A domain goes through Cloudflare once its nameservers at the registrar are the two Cloudflare gives it.")) ?></span>
					<?php if ($cf_has_token) { ?>
						<span><i class="fas fa-circle-check icon-green"></i><?= tohtml(sprintf(_("%d through Cloudflare"), $cf_counts["active"])) ?></span>
						<span><i class="fas fa-hourglass-half icon-orange"></i><?= tohtml(sprintf(_("%d waiting for nameservers"), $cf_counts["pending"])) ?></span>
						<span><i class="fas fa-circle icon-dim"></i><?= tohtml(sprintf(_("%d not on Cloudflare"), $cf_counts["off"])) ?></span>
					<?php } ?>
				</div>
				<div class="cs-alert-side">
					<?php if ($cf_has_token) { ?>
						<span class="cs-status <?= $cf_auto ? "is-ok" : "" ?>"><i class="fas <?= $cf_auto ? "fa-bolt" : "fa-hand" ?>"></i> <?= tohtml($cf_auto ? _("New domains: automatic") : _("New domains: by hand")) ?></span>
					<?php } else { ?>
						<span class="cs-status is-banned"><i class="fas fa-plug-circle-xmark"></i> <?= tohtml(_("Not connected")) ?></span>
					<?php } ?>
				</div>
			</div>
		</div>

		<details class="cs-details cs-block u-mt20"<?= $cf_has_token ? "" : " open" ?>>
			<summary class="button"><i class="fas fa-key icon-orange"></i><?= tohtml($cf_has_token ? _("Cloudflare settings") : ($cs_admin_view ? _("Connect Cloudflare") : _("Connect your Cloudflare account"))) ?></summary>
			<p class="cs-empty" style="white-space:normal"><?= tohtml(_("Make an API token in Cloudflare: My Profile > API Tokens > Create Token > Custom token. Permissions: Zone > Zone > Edit, and Zone > DNS > Edit. Zone Resources: Include > All zones from an account > your account. The token is kept on this server for root only, and never shown again.")) ?></p>
			<form method="post" action="/add/crowdsec/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="cloudflare_settings">
				<div class="cs-form-row cs-form-row-2">
					<div>
						<label for="v_cf_token" class="form-label"><?= tohtml(_("API token")) ?><?php if ($cf_has_token) { ?> <span class="optional">(<?= tohtml(_("empty: keep the one saved")) ?>)</span><?php } ?></label>
						<input type="password" class="form-control" name="v_token" id="v_cf_token" maxlength="200" autocomplete="off"<?= $cf_has_token ? "" : " required" ?>>
					</div>
					<div>
						<label for="v_cf_account" class="form-label"><?= tohtml(_("Account ID")) ?> <span class="optional">(<?= tohtml(_("only when the token reaches several accounts")) ?>)</span></label>
						<input type="text" class="form-control" name="v_account" id="v_cf_account" maxlength="32" value="<?= tohtml(cs_str($cf_settings["ACCOUNT_ID"] ?? "")) ?>">
					</div>
					<div>
						<button type="submit" class="button"><i class="fas fa-floppy-disk icon-green"></i><?= tohtml(_("Save")) ?></button>
					</div>
				</div>
				<div class="u-mt10">
					<label for="v_cf_noproxy" class="form-label"><?= tohtml(_("Keep DNS only")) ?> <span class="optional">(<?= tohtml(_("websites here whose name also serves something else, a game server say: comma separated")) ?>)</span></label>
					<input type="text" class="form-control" name="v_noproxy" id="v_cf_noproxy" maxlength="1000" value="<?= tohtml(str_replace(",", ", ", cs_str($cf_settings["NOPROXY"] ?? ""))) ?>" placeholder="mc.example.com">
				</div>
				<label class="u-mt10" style="display:flex;gap:8px;align-items:flex-start;cursor:pointer">
					<input type="checkbox" class="form-check-input" style="position:static;margin:3px 0 0" name="v_auto" value="yes"<?= $cf_auto || !$cf_has_token ? " checked" : "" ?>>
					<span><?= tohtml(!$cs_admin_view ? _("Put my DNS domains added from now on on Cloudflare by themselves, once their nameservers are this server's.") : _("Put DNS domains added from now on on Cloudflare by themselves, for the users ticked below (users who connect their own Cloudflare account are left to it). A domain goes once its nameservers are this server's, which only its owner can set: a domain someone adds here without owning it never reaches your Cloudflare account. Domains that are here already are put there one by one, below.")) ?></span>
				</label>
				<?php if ($cs_admin_view) { $cf_auto_users = array_filter(explode(",", cs_str($cf_settings["AUTO_USERS"] ?? ($_SESSION["ROOT_USER"] ?? "admin")))); $cf_own = array_filter(explode(",", cs_str($cf_settings["USERS_WITH_TOKEN"] ?? ""))); ?>
				<div class="u-mt10 cs-chips" style="flex-wrap:wrap">
					<span class="form-label" style="margin:0 6px 0 0"><?= tohtml(_("Users:")) ?></span>
					<?php foreach ($cf_users as $cf_u) { $cf_u = (string) $cf_u; ?>
						<label class="cs-chip" style="cursor:pointer;gap:6px">
							<input type="checkbox" class="form-check-input" style="position:static;margin:0" name="v_auto_users[]" value="<?= tohtml($cf_u) ?>"<?= in_array($cf_u, $cf_auto_users, true) ? " checked" : "" ?>>
							<?= tohtml($cf_u) ?><?= in_array($cf_u, $cf_own, true) ? " " . tohtml(_("(own account)")) : "" ?>
						</label>
					<?php } ?>
				</div>
				<?php } ?>
			</form>
			<?php if ($cf_has_token) { ?>
				<form method="post" action="/add/crowdsec/" class="u-mt10" onsubmit="return confirm(this.dataset.confirm)" data-confirm="<?= tohtml(_("Remove the Cloudflare token? Zones stop being kept in step; they stay at Cloudflare as they are.")) ?>">
					<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
					<input type="hidden" name="action" value="cloudflare_settings">
					<input type="hidden" name="v_remove" value="yes">
					<button type="submit" class="button button-secondary"><i class="fas fa-trash icon-red"></i><?= tohtml(_("Remove token")) ?></button>
				</form>
			<?php } ?>
		</details>

		<div class="u-mt20 u-mb10 u-pl30" style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
			<h2 style="margin:0"><?= tohtml(_("DNS zones")) ?></h2>
			<?php if ($cf_has_token || !empty(array_filter($cf_list, fn($z) => cs_str($z["LINKED"] ?? "") === "yes"))) { ?>
				<?= $cf_post("cloudflare_check", "", _("Update all"), "fa-arrows-rotate icon-blue") ?>
			<?php } ?>
		</div>
		<div class="cs-alerts cs-block">
			<?php foreach ($cf_list as $cf_zone => $z) {
				$cf_linked = cs_str($z["LINKED"] ?? "") === "yes";
				$cf_status = cs_str($z["STATUS"] ?? "");
				$cf_err = cs_str($z["ERROR"] ?? "");
				$cf_ns = array_map("cs_str", (array) ($z["NS"] ?? []));
				$cf_pub = array_map("cs_str", (array) ($z["PUBLIC_NS"] ?? []));
				$cf_doms = array_map("cs_str", (array) ($z["DOMAINS"] ?? []));
				$cf_conf = array_map("cs_str", (array) ($z["CONFLICTS"] ?? []));
				$cf_points = cs_str($z["POINTS"] ?? "");
				$cf_now_ns = array_map("cs_str", (array) ($z["NOW_NS"] ?? []));
				$cf_points_text = [
					"here" => _("Nameservers: this server"),
					"cloudflare" => _("Nameservers: Cloudflare"),
					"mixed" => sprintf(_("Nameservers: Cloudflare's, and also %s: remove that at the registrar, or visitors get either answer"), implode(", ", array_filter($cf_now_ns, fn($n) => !str_ends_with($n, ".ns.cloudflare.com")))),
					"elsewhere" => sprintf(_("Nameservers elsewhere (%s): maybe not hosted here"), implode(", ", array_slice($cf_now_ns, 0, 2))),
					"none" => _("No nameservers answer for it"),
				][$cf_points] ?? "";
				$cf_owner = cs_str($z["OWNER"] ?? "");
				$cf_mine = $cs_admin_view ? true : $cf_owner === $cs_view_user;
				$cf_owner_text = !$cf_linked ? "" : ($cf_owner === "server" || $cf_owner === ""
					? ($cs_admin_view ? _("In the server's Cloudflare account") : _("In the server's Cloudflare account (your administrator's)"))
					: ($cs_admin_view ? sprintf(_("In %s's own Cloudflare account"), $cf_owner) : _("In your Cloudflare account")));
				$cf_icon = !$cf_linked ? "fa-cloud icon-dim" : ($cf_err !== "" ? "fa-triangle-exclamation icon-red" : ($cf_status === "active" ? "fa-cloud icon-green" : "fa-cloud icon-orange"));
			?>
				<div class="cs-alert">
					<div class="cs-alert-icon" aria-hidden="true"><i class="fas <?= $cf_icon ?>"></i></div>
					<div class="cs-alert-title">
						<span class="cs-alert-name"><?= tohtml((string) $cf_zone) ?></span>
						<span class="cs-alert-scenario"><?= tohtml(cs_str($z["USER"] ?? "")) ?><?= count($cf_doms) > 1 ? " · " . tohtml(sprintf(_("with %s"), implode(", ", array_diff($cf_doms, [(string) $cf_zone])))) : "" ?></span>
					</div>
					<div class="cs-alert-meta">
						<?php if ($cf_points_text !== "") { ?>
							<span<?= in_array($cf_points, ["elsewhere", "none", "mixed"], true) ? ' class="is-warn"' : "" ?>><i class="fas fa-server icon-dim"></i><?= tohtml($cf_points_text) ?></span>
						<?php } ?>
						<?php if ($cf_owner_text !== "") { ?><span><i class="fas fa-user icon-dim"></i><?= tohtml($cf_owner_text) ?></span><?php } ?>
						<?php if ($cf_linked) { ?>
							<?php if ($cf_status !== "active" && !empty($cf_ns)) { ?>
								<span><i class="fas fa-arrow-right icon-orange"></i><?= tohtml(_("Set at the registrar:")) ?> <strong><?= tohtml(implode(", ", $cf_ns)) ?></strong></span>
								<span><i class="fas fa-globe icon-dim"></i><?= tohtml(_("Now:")) ?> <?= tohtml(implode(", ", $cf_pub) ?: "?") ?></span>
							<?php } ?>
							<span><i class="fas fa-list icon-dim"></i><?= tohtml(sprintf(_("%d records, %d proxied"), (int) ($z["RECORDS"] ?? 0), (int) ($z["PROXIED"] ?? 0))) ?></span>
							<?php $cf_rule = cs_str($z["CACHE_RULE"] ?? ""); ?>
							<?php if ($cf_rule === "yes") { ?>
								<span title="<?= tohtml(_("A Cloudflare Cache Rule keeps /.well-known/hestia-maintenance.* out of Cloudflare's cache and visitors' browsers, so the maintenance bar on this zone's sites changes at once.")) ?>"><i class="fas fa-bolt icon-green"></i><?= tohtml(_("Cache rule: maintenance notice never cached")) ?></span>
							<?php } elseif ($cf_rule !== "") { ?>
								<span class="is-warn"><i class="fas fa-bolt"></i><?= tohtml(sprintf(_("Cache rule not set: %s"), $cf_rule)) ?></span>
							<?php } elseif ($cf_status === "active") { ?>
								<span><i class="fas fa-bolt icon-dim"></i><?= tohtml(_("Cache rule: set on the next copy")) ?></span>
							<?php } ?>
							<?php if (cs_str($z["ACTIVATION_NOTE"] ?? "") !== "") { ?><span class="is-warn"><i class="fas fa-circle-info"></i><?= tohtml(sprintf(_("Cloudflare's check: %s"), cs_str($z["ACTIVATION_NOTE"]))) ?></span><?php } ?>
							<?php if ((int) ($z["SYNCED"] ?? 0) > 0) { ?><span><i class="fas fa-rotate icon-dim"></i><?= tohtml(sprintf(_("Copied %s"), date("Y-m-d H:i", (int) $z["SYNCED"]))) ?></span><?php } ?>
							<?php if ($cf_err !== "") { ?><span class="is-bad"><i class="fas fa-triangle-exclamation"></i><?= tohtml($cf_err) ?></span><?php } ?>
							<?php foreach (array_slice($cf_conf, 0, 5) as $c) { ?><span class="is-warn"><i class="fas fa-code-compare"></i><?= tohtml(sprintf(_("Kept Cloudflare's: %s"), $c)) ?></span><?php } ?>
						<?php } ?>
					</div>
					<div class="cs-alert-side">
						<?php if (!$cf_linked) { ?>
							<span class="cs-status"><?= tohtml(_("Not on Cloudflare")) ?></span>
							<?php if ($cf_has_token && cs_str($z["IN_HESTIA"] ?? "") === "yes") { ?>
								<?= $cf_post("cloudflare_link", (string) $cf_zone, _("Put on Cloudflare"), "fa-cloud-arrow-up icon-orange", (in_array($cf_points, ["here", "cloudflare", "mixed"], true) ? "" : sprintf(_("%s doesn't point at this server: it may be someone else's domain. "), (string) $cf_zone)) . sprintf(_("Copy %s to your Cloudflare account? Nothing changes for visitors until its nameservers at the registrar are Cloudflare's (records already in a zone there that differ are kept)."), (string) $cf_zone)) ?>
							<?php } ?>
						<?php } else { ?>
							<span class="cs-status <?= $cf_status === "active" ? "is-ok" : "" ?>"><i class="fas <?= $cf_status === "active" ? "fa-circle-check" : "fa-hourglass-half" ?>"></i> <?= tohtml($cf_status === "active" ? _("Through Cloudflare") : _("Waiting for nameservers")) ?></span>
							<?php if ($cf_mine) { ?>
							<?= $cf_post("cloudflare_check", (string) $cf_zone, _("Update status"), "fa-arrows-rotate icon-blue") ?>
							<?= $cf_post("cloudflare_sync", (string) $cf_zone, _("Copy now"), "fa-rotate icon-blue") ?>
							<?= $cf_post("cloudflare_unlink", (string) $cf_zone, _("Stop"), "fa-link-slash icon-red", sprintf(_("Stop copying %s to Cloudflare? The zone stays there as it is now."), (string) $cf_zone)) ?>
							<?php } ?>
						<?php } ?>
					</div>
				</div>
			<?php } ?>
			<?php if (empty($cf_list)) { ?>
				<p class="cs-empty"><?= tohtml(_("This server has no DNS domains.")) ?></p>
			<?php } ?>
		</div>
		<!-- End cloudflare -->
	<?php } ?>

	<?php if ($cs_section === "firewall") { ?>
		<!-- Begin my domains (web firewall) -->
		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("My Domains")) ?></h2>
		<p class="cs-block u-mb20 u-text-small">
			<?= tohtml(_("Block or allow IP addresses and ranges for one of your websites. Allow entries are exceptions inside your own block ranges; they do not lift server-wide CrowdSec bans.")) ?>
		</p>

		<?php if (empty($wf_cards)) { ?>
			<div class="form-container form-container-wide">
				<p class="inline-alert inline-alert-warning"><?= tohtml(_("You have no web domains.")) ?></p>
			</div>
		<?php } else { ?>
			<div class="cs-domains cs-block">
				<?php $wf_i = 0; foreach ($wf_cards as $wf_card) { ++$wf_i; ?>
					<?php
						$wf_d = $wf_card["domain"];
						$wf_lists = [
							"block" => [_("Block list"), "fa-circle-minus icon-red"],
							"allow" => [_("Allow list"), "fa-circle-check icon-green"],
						];
					?>
					<section class="card cs-domain" aria-labelledby="cs-domain-<?= $wf_i ?>">
						<div class="card-content">
							<div class="cs-domain-head">
								<h3 class="cs-domain-name" id="cs-domain-<?= $wf_i ?>">
									<i class="fas fa-earth-americas icon-blue u-mr5"></i><?= tohtml($wf_d) ?>
								</h3>
								<?php if ($cs_installed) { ?>
									<div class="cs-pills">
										<a class="cs-pill<?= $wf_card["alerts"] > 0 ? " is-bad" : "" ?>" href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => "alerts", "q" => $wf_d])) ?>">
											<?= tohtml(sprintf(ngettext("%d alert (7 days)", "%d alerts (7 days)", $wf_card["alerts"]), $wf_card["alerts"])) ?>
										</a>
										<a class="cs-pill<?= $wf_card["bans"] > 0 ? " is-bad" : "" ?>" href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => "bans", "q" => $cs_admin_view ? "" : $wf_d])) ?>">
											<?= tohtml(sprintf(ngettext("%d ban", "%d bans", $wf_card["bans"]), $wf_card["bans"])) ?>
										</a>
									</div>
								<?php } ?>
							</div>

							<?php if (empty($wf_card["block"]) && empty($wf_card["allow"])) { ?>
								<p class="cs-empty u-mb10"><?= tohtml(_("No rules")) ?></p>
							<?php } else { ?>
								<div class="cs-lists">
									<?php foreach ($wf_lists as $wf_list => $wf_meta) { ?>
										<div>
											<div class="cs-list-title"><i class="fas <?= tohtml($wf_meta[1]) ?> u-mr5"></i><?= tohtml($wf_meta[0]) ?></div>
											<?php if (empty($wf_card[$wf_list])) { ?>
												<p class="cs-empty"><?= tohtml(_("None")) ?></p>
											<?php } ?>
											<?php foreach ($wf_card[$wf_list] as $wf_r) { ?>
												<?php
													$wf_ip = cs_str($wf_r["IP"] ?? "");
													$wf_comment = cs_str($wf_r["COMMENT"] ?? "");
													$wf_date = trim(cs_str($wf_r["DATE"] ?? "") . " " . cs_str($wf_r["TIME"] ?? ""));
												?>
												<div class="cs-rule">
													<div class="cs-rule-main">
														<span class="u-text-bold"><?= tohtml($wf_ip) ?></span>
														<span class="cs-rule-meta"><?= tohtml(trim($wf_comment . ($wf_comment !== "" && $wf_date !== "" ? " - " : "") . $wf_date)) ?></span>
													</div>
													<a
														class="js-confirm-action cs-rule-del"
														href="/delete/web-firewall/?<?= tohtml(http_build_query(["id" => $wf_r["ID"], "token" => $_SESSION["token"]])) ?>"
														title="<?= tohtml(_("Delete")) ?>"
														aria-label="<?= tohtml(sprintf(_("Delete the rule for %s"), $wf_ip)) ?>"
														data-confirm-title="<?= tohtml(_("Delete")) ?>"
														data-confirm-message="<?= tohtml(sprintf(_("Are you sure you want to delete the rule for %s?"), $wf_ip)) ?>"
													>
														<i class="fas fa-trash icon-red"></i>
													</a>
												</div>
											<?php } ?>
										</div>
									<?php } ?>
								</div>
							<?php } ?>

							<details class="cs-details">
								<summary class="button button-secondary"><i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add Rule")) ?></summary>
								<form method="post" action="/add/web-firewall/">
									<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
									<input type="hidden" name="v_domain" value="<?= tohtml($wf_d) ?>">
									<div class="cs-form-row">
										<div>
											<label for="v_wf_ip_<?= $wf_i ?>" class="form-label">
												<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
											</label>
											<input type="text" class="form-control" name="v_ip" id="v_wf_ip_<?= $wf_i ?>" maxlength="64" required>
										</div>
										<div>
											<label for="v_wf_action_<?= $wf_i ?>" class="form-label"><?= tohtml(_("Action")) ?></label>
											<select class="form-select" name="v_action" id="v_wf_action_<?= $wf_i ?>">
												<option value="block"><?= tohtml(_("Block")) ?></option>
												<option value="allow"><?= tohtml(_("Allow")) ?></option>
											</select>
										</div>
										<div>
											<label for="v_wf_comment_<?= $wf_i ?>" class="form-label">
												<?= tohtml(_("Comment")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span>
											</label>
											<input type="text" class="form-control" name="v_comment" id="v_wf_comment_<?= $wf_i ?>" maxlength="100">
										</div>
										<div>
											<button type="submit" class="button">
												<i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add")) ?>
											</button>
										</div>
									</div>
								</form>
							</details>
						</div>
					</section>
				<?php } ?>
			</div>
		<?php } ?>
		<!-- End my domains -->
	<?php } ?>

</div>

<script>
	// Bans: count the time left down every second (the server's clock gives the start)
	(function () {
		var cells = document.querySelectorAll(".js-cs-left");
		if (!cells.length) {
			return;
		}
		var expired = <?= json_encode(_("Expired")) ?>;
		// Offset between this browser's clock and the server's
		var skew = <?= time() ?> * 1000 - Date.now();
		function fmt(s) {
			if (s <= 0) {
				return expired;
			}
			var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
			if (d > 0) {
				return d + "d " + h + "h " + m + "m";
			}
			if (h > 0) {
				return h + "h " + m + "m " + x + "s";
			}
			return m > 0 ? m + "m " + x + "s" : x + "s";
		}
		function tick() {
			var now = Math.floor((Date.now() + skew) / 1000);
			cells.forEach(function (cell) {
				var left = parseInt(cell.dataset.expires, 10) - now;
				var text = fmt(left);
				if (cell.textContent !== text) {
					cell.textContent = text;
				}
				cell.classList.toggle("is-expired", left <= 0);
			});
		}
		tick();
		setInterval(tick, 1000);
	})();

	// Table filters: show the search box and hide rows that do not match (no JS: all rows show)
	(function () {
		document.querySelectorAll(".js-cs-filter").forEach(function (input) {
			var table = document.getElementById(input.dataset.target || "");
			if (!table) {
				return;
			}
			var status = document.getElementById(input.dataset.status || "");
			var format = input.dataset.format || "";
			var rows = Array.prototype.slice.call(table.querySelectorAll(input.dataset.rows || ".units-table-row"));
			var wrap = input.closest(".js-cs-filter-wrap");
			if (wrap) {
				wrap.hidden = false;
			}
			var group = "";
			var chips = wrap ? Array.prototype.slice.call(wrap.querySelectorAll(".js-cs-chip")) : [];
			chips.forEach(function (chip) {
				chip.addEventListener("click", function () {
					group = chip.dataset.group || "";
					chips.forEach(function (c) {
						var on = c === chip;
						c.classList.toggle("is-active", on);
						c.setAttribute("aria-pressed", on ? "true" : "false");
					});
					apply();
				});
			});
			function apply() {
				var q = input.value.toLowerCase().trim();
				var shown = 0;
				rows.forEach(function (row) {
					var text = row.dataset.filter || row.textContent.toLowerCase();
					var match = (q === "" || text.indexOf(q) !== -1) && (group === "" || row.dataset.group === group);
					row.style.display = match ? "" : "none";
					if (match) {
						shown++;
					}
				});
				if (status) {
					status.textContent = q === "" && group === "" ? "" : format.replace("%s", String(shown)).replace("%s", String(rows.length));
				}
			}
			input.addEventListener("input", apply);
			apply();
		});
	})();
</script>

<script>
	// Threat map: arcs fly from the places attacks came from to this server, as often as each
	// place attacked (in the period picked); a dot shows its details when pointed at, tapped or
	// reached with the keyboard
	(function () {
		var map = document.querySelector(".js-cs-map");
		if (!map) {
			return;
		}
		var svg = map.querySelector(".cs-map-svg");
		var fly = map.querySelector(".cs-map-fly");
		var tip = map.querySelector(".cs-map-tip");
		var pause = map.querySelector(".js-cs-map-pause");
		var dots = Array.prototype.slice.call(map.querySelectorAll(".cs-map-dot"));
		var NS = "http://www.w3.org/2000/svg";
		var range = "7d";
		var seen = true;
		var flying = 0;
		var canFly = typeof fly.animate === "function";
		// Nothing moves for those who ask their system for less motion, until they press play
		var playing = !(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
		// The animations in flight, so that they can be stopped
		var trips = [];

		function weight(d) {
			return Number(range === "24h" ? d.dataset.n24 : d.dataset.n) || 0;
		}

		// One random place, more often the more it attacked
		function pick() {
			var total = 0;
			var pool = dots.filter(function (d) { return d.dataset.arc && weight(d) > 0; });
			pool.forEach(function (d) { total += weight(d); });
			var at = Math.random() * total;
			for (var i = 0; i < pool.length; i++) {
				at -= weight(pool[i]);
				if (at <= 0) {
					return pool[i];
				}
			}
			return null;
		}

		function landed(trip) {
			var i = trips.indexOf(trip);
			if (i !== -1) {
				trips.splice(i, 1);
			}
		}

		function shoot() {
			var dot = pick();
			if (!dot || flying > 24) {
				return;
			}
			var kind = (dot.getAttribute("class").match(/k-(\w+)/) || [])[1] || "other";
			var path = document.createElementNS(NS, "path");
			path.setAttribute("d", dot.dataset.arc);
			path.setAttribute("class", "cs-map-shot k-" + kind);
			fly.appendChild(path);
			var length = path.getTotalLength();
			var head = Math.min(60, length * 0.35);
			path.style.strokeDasharray = head + " " + (length + head);
			flying++;
			var time = 900 + length * 2.2;
			var trip = path.animate([{ strokeDashoffset: head }, { strokeDashoffset: -length }], { duration: time, easing: "cubic-bezier(.3,.1,.4,1)" });
			trips.push(trip);
			trip.onfinish = function () {
				landed(trip);
				path.remove();
				flying--;
				var end = path.getPointAtLength(length);
				var hit = document.createElementNS(NS, "circle");
				hit.setAttribute("cx", end.x);
				hit.setAttribute("cy", end.y);
				hit.setAttribute("r", 1);
				hit.setAttribute("class", "cs-map-hit k-" + kind);
				fly.appendChild(hit);
				var ring = hit.animate([{ transform: "scale(1)", opacity: 0.9 }, { transform: "scale(11)", opacity: 0 }], { duration: 700, easing: "ease-out" });
				trips.push(ring);
				ring.onfinish = function () {
					landed(ring);
					hit.remove();
				};
			};
			dot.animate([{ fillOpacity: 1 }, { fillOpacity: 0.7 }], { duration: 600 });
		}

		// Take what is in flight off the map; a cancelled animation does not finish, so none
		// of them counts down or draws a ring afterwards
		function clear() {
			trips.forEach(function (trip) { trip.cancel(); });
			trips = [];
			fly.textContent = "";
			flying = 0;
		}

		// About three a second, and only while playing, on screen and with the page open:
		// the loop stops otherwise
		var last = 0;
		var loop = 0;
		function frame(now) {
			loop = requestAnimationFrame(frame);
			if (now - last > 320) {
				last = now;
				shoot();
			}
		}
		function run() {
			var want = canFly && playing && seen && !document.hidden;
			if (want && !loop) {
				loop = requestAnimationFrame(frame);
			} else if (!want && loop) {
				cancelAnimationFrame(loop);
				loop = 0;
			}
		}
		if ("IntersectionObserver" in window) {
			new IntersectionObserver(function (entries) {
				seen = entries[0].isIntersecting;
				run();
			}).observe(map);
		}
		document.addEventListener("visibilitychange", run);

		// Pause and play (the ring around this server follows the same switch, in the styles)
		function play(yes) {
			playing = yes;
			map.classList.toggle("is-playing", yes);
			if (pause) {
				var label = yes ? pause.dataset.pause : pause.dataset.play;
				pause.setAttribute("aria-label", label);
				pause.title = label;
				pause.firstElementChild.className = "fas " + (yes ? "fa-pause" : "fa-play");
			}
			if (!yes) {
				clear();
			}
			run();
		}
		if (pause) {
			pause.hidden = false;
			pause.addEventListener("click", function () { play(!playing); });
		}
		play(playing);

		// Details of a place: the lines of its tooltip, which are also its name for screen readers
		function shown(dot) {
			return range !== "24h" || dot.classList.contains("is-24h");
		}
		function lines(dot) {
			var t = JSON.parse(dot.dataset.tip || "{}");
			var n = range === "24h" ? t.n24 : t.n;
			var out = [
				[t.place, "b"],
				[t.kind + " · " + t.attack, "cs-map-tip-kind"],
				[<?= json_encode(_("%n attacks from %a addresses")) ?>.replace("%n", n.toLocaleString()).replace("%a", t.ips) +
					(t.banned ? " · " + <?= json_encode(_("%b banned now")) ?>.replace("%b", t.banned) : ""), ""],
			];
			if (t.as) {
				out.push([t.as, "is-dim"]);
			}
			if (t.last) {
				out.push([<?= json_encode(_("Last %s")) ?>.replace("%s", t.last), "is-dim"]);
			}
			return out;
		}

		// Tab reaches one dot; the arrow keys go from there to the others (most attacks first)
		var stop = null;
		function reach(dot) {
			if (stop) {
				stop.setAttribute("tabindex", "-1");
			}
			stop = dot;
			if (stop) {
				stop.setAttribute("tabindex", "0");
			}
		}
		reach(dots[0] || null);

		// 24 hours / 7 days
		map.querySelectorAll(".js-cs-map-range").forEach(function (button) {
			button.addEventListener("click", function () {
				range = button.dataset.range;
				map.dataset.range = range;
				map.querySelectorAll(".js-cs-map-range").forEach(function (b) {
					b.classList.toggle("is-active", b === button);
					b.setAttribute("aria-pressed", b === button ? "true" : "false");
				});
				map.querySelectorAll(".cs-map-legend-n, .js-cs-map-total").forEach(function (el) {
					el.textContent = Number(range === "24h" ? el.dataset.n24 : el.dataset.n).toLocaleString();
				});
				var sub = map.querySelector(".js-cs-map-sub");
				sub.textContent = range === "24h" ? sub.dataset.n24 : sub.dataset.n;
				// What screen readers are told follows the period too
				var title = svg.querySelector("title");
				title.textContent = title.getAttribute(range === "24h" ? "data-n24" : "data-n");
				dots.forEach(function (dot) {
					dot.setAttribute("aria-label", lines(dot).map(function (l) { return l[0]; }).join(", "));
				});
				// Also when the last period showed no dot at all, so Tab finds one again
				if (!stop || !shown(stop)) {
					reach(dots.filter(shown)[0] || null);
				}
				clear();
				hide();
			});
		});

		var on = null;
		function line(text, cls) {
			var el = document.createElement(cls === "b" ? "b" : "span");
			if (cls && cls !== "b") {
				el.className = cls;
			}
			el.textContent = text;
			tip.appendChild(el);
		}
		function show(dot) {
			if (on) {
				on.classList.remove("is-on");
			}
			on = dot;
			dot.classList.add("is-on");
			tip.textContent = "";
			tip.className = "cs-map-tip k-" + ((dot.getAttribute("class").match(/k-(\w+)/) || [])[1] || "other");
			lines(dot).forEach(function (l) { line(l[0], l[1]); });
			tip.hidden = false;
			var box = map.getBoundingClientRect();
			var at = dot.getBoundingClientRect();
			var x = at.left + at.width / 2 - box.left;
			var y = at.top - box.top;
			var left = Math.max(8, Math.min(x + 12, box.width - tip.offsetWidth - 8));
			var top = y - tip.offsetHeight - 8 < 8 ? y + at.height + 8 : y - tip.offsetHeight - 8;
			tip.style.left = left + "px";
			tip.style.top = top + "px";
		}
		function hide() {
			tip.hidden = true;
			if (on) {
				on.classList.remove("is-on");
				on = null;
			}
		}

		// A finger is wider than most dots: a tap takes the closest dot within reach of it
		function nearest(x, y, reachPx) {
			var best = null;
			var gap = reachPx;
			dots.filter(shown).forEach(function (dot) {
				var at = dot.getBoundingClientRect();
				var away = Math.sqrt(Math.pow(at.left + at.width / 2 - x, 2) + Math.pow(at.top + at.height / 2 - y, 2)) - at.width / 2;
				if (away < gap) {
					gap = away;
					best = dot;
				}
			});
			return best;
		}

		// Mouse: pointing at a dot shows it. Touch and pen: a tap shows it, a second tap hides it
		var mouse = true;
		var before = null;
		svg.addEventListener("pointerdown", function (e) {
			mouse = e.pointerType === "mouse";
			before = on;
		});
		svg.addEventListener("click", function (e) {
			var dot = e.target.closest ? e.target.closest(".cs-map-dot") : null;
			if (!dot && !mouse) {
				dot = nearest(e.clientX, e.clientY, 22);
			}
			if (!dot || (!mouse && dot === before)) {
				hide();
			} else {
				show(dot);
			}
		});
		dots.forEach(function (dot) {
			dot.addEventListener("pointerenter", function (e) { if (e.pointerType === "mouse") { show(dot); } });
			dot.addEventListener("pointerleave", function (e) { if (e.pointerType === "mouse") { hide(); } });
			// Keyboard: the dot in focus shows its details
			dot.addEventListener("focus", function () {
				reach(dot);
				show(dot);
			});
			dot.addEventListener("blur", hide);
			dot.addEventListener("keydown", function (e) {
				var list = dots.filter(shown);
				var i = list.indexOf(dot);
				var to = null;
				if (e.key === "ArrowRight" || e.key === "ArrowDown") {
					to = list[i + 1];
				} else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
					to = list[i - 1];
				} else if (e.key === "Home") {
					to = list[0];
				} else if (e.key === "End") {
					to = list[list.length - 1];
				} else if (e.key === "Enter" || e.key === " ") {
					e.preventDefault();
					on === dot ? hide() : show(dot);
				} else if (e.key === "Escape") {
					hide();
				}
				if (to) {
					e.preventDefault();
					to.focus();
				}
			});
		});
	})();
</script>
