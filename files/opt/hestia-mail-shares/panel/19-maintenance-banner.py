"""Hestia panel: a banner at the top of every page while a maintenance notice is planned or in
progress (v-add-sys-maintenance writes /var/lib/hestia-maintenance/banner.json). Run with the
web/ directory."""
import sys

WEB = sys.argv[1]


def edit(path, pairs):
    s = open(path, encoding='utf-8', newline='').read()
    nl = '\r\n' if '\r\n' in s else '\n'
    for a, b in pairs:
        a, b = a.replace('\n', nl), b.replace('\n', nl)
        assert s.count(a) == 1, (path, a[:70], s.count(a))
        s = s.replace(a, b)
    open(path, 'w', encoding='utf-8', newline='').write(s)


MAIN = '''</header>

<main class="app-content">
'''

OLD_BANNER = '''</header>

<main class="app-content">
<?php
	// Maintenance notices (HestiaCP kit: v-add-sys-maintenance), on every page while planned or running
	$hcp_mt = @json_decode((string) @file_get_contents("/var/lib/hestia-maintenance/banner.json"), true);
	if (is_array($hcp_mt) && $hcp_mt) { ?>
	<style>
		.hcp-mt { display: grid; gap: 1px; }
		.hcp-mt-row { display: flex; gap: 12px; align-items: flex-start; padding: 10px 20px; font-size: 0.88rem; line-height: 1.45; background: rgb(44 123 229 / 13%); border-bottom: 1px solid rgb(44 123 229 / 30%); }
		.hcp-mt-row.is-now { background: rgb(230 160 20 / 18%); border-bottom-color: rgb(230 160 20 / 40%); }
		.hcp-mt-row i { margin-top: 3px; color: #2c7be5; }
		.hcp-mt-row.is-now i { color: #d48a00; }
		.hcp-mt-row b { font-weight: 600; }
		.hcp-mt-msg { opacity: 0.85; white-space: pre-wrap; }
		.hcp-mt-row a { color: inherit; text-decoration: underline; margin-left: 4px; }
	</style>
	<div class="hcp-mt" role="status">
		<?php foreach ($hcp_mt as $hcp_n) {
			$hcp_now = $hcp_n["STATUS"] === "in-progress";
			$hcp_kind = ["reboot" => _("Server restart"), "update" => _("Server update")][$hcp_n["KIND"]] ?? _("Maintenance");
			$hcp_min = (int) $hcp_n["MINUTES"];
			$hcp_len = $hcp_min < 60 ? sprintf(_("about %d minutes"), $hcp_min) : sprintf(_("about %s hours"), round($hcp_min / 60, 1)); ?>
			<div class="hcp-mt-row <?= $hcp_now ? "is-now" : "" ?>">
				<i class="fas <?= $hcp_now ? "fa-screwdriver-wrench" : ($hcp_n["REBOOT"] === "yes" ? "fa-power-off" : "fa-calendar-day") ?>"></i>
				<div>
					<b><?= tohtml($hcp_now ? sprintf(_("%s in progress"), $hcp_kind) : sprintf(_("%s planned"), $hcp_kind)) ?>:</b>
					<?= tohtml($hcp_n["TITLE"]) ?> &middot;
					<?= tohtml($hcp_now ? sprintf(_("started %s, %s"), date("H:i", (int) $hcp_n["START"]), $hcp_len) : date("D j M, H:i T", (int) $hcp_n["START"]) . ", " . $hcp_len) ?>.
					<?php if ($hcp_n["REBOOT"] === "yes") { ?><?= tohtml(_("The server restarts; websites, mail and this panel are unavailable for a few minutes.")) ?><?php } ?>
					<?php if (($hcp_n["MESSAGE"] ?? "") !== "") { ?><div class="hcp-mt-msg"><?= tohtml($hcp_n["MESSAGE"]) ?></div><?php } ?>
					<?php if (($_SESSION["userContext"] ?? "") === "admin" && empty($_SESSION["look"])) { ?><a href="/list/maintenance/"><?= tohtml(_("Manage")) ?></a><?php } ?>
				</div>
			</div>
		<?php } ?>
	</div>
<?php } ?>
'''

OLD_BANNER_2 = '''</header>

<main class="app-content">
<?php
	// Maintenance notices (HestiaCP kit: v-add-sys-maintenance), on every page while planned or running
	$hcp_mt = @json_decode((string) @file_get_contents("/var/lib/hestia-maintenance/banner.json"), true);
	if (is_array($hcp_mt) && $hcp_mt) {
		// times in the server's own time zone, as on the Maintenance page and in the emails
		$hcp_tz = @timezone_open(trim((string) @file_get_contents("/etc/timezone")) ?: "UTC") ?: timezone_open("UTC");
		$hcp_date = fn($f, $t) => (new DateTime("@" . (int) $t))->setTimezone($hcp_tz)->format($f); ?>
	<style>
		.hcp-mt { display: grid; gap: 1px; }
		.hcp-mt-row { display: flex; gap: 12px; align-items: flex-start; padding: 10px 20px; font-size: 0.88rem; line-height: 1.45; background: rgb(44 123 229 / 13%); border-bottom: 1px solid rgb(44 123 229 / 30%); }
		.hcp-mt-row.is-now { background: rgb(230 160 20 / 18%); border-bottom-color: rgb(230 160 20 / 40%); }
		.hcp-mt-row i { margin-top: 3px; color: #2c7be5; }
		.hcp-mt-row.is-now i { color: #d48a00; }
		.hcp-mt-row b { font-weight: 600; }
		.hcp-mt-msg { opacity: 0.85; white-space: pre-wrap; }
		.hcp-mt-row a { color: inherit; text-decoration: underline; margin-left: 4px; }
	</style>
	<div class="hcp-mt" role="status">
		<?php foreach ($hcp_mt as $hcp_n) {
			$hcp_now = $hcp_n["STATUS"] === "in-progress";
			$hcp_kind = ["reboot" => _("Server restart"), "update" => _("Server update")][$hcp_n["KIND"]] ?? _("Maintenance");
			$hcp_min = (int) $hcp_n["MINUTES"];
			$hcp_len = $hcp_min < 60 ? sprintf(_("about %d minutes"), $hcp_min) : sprintf(_("about %s hours"), round($hcp_min / 60, 1)); ?>
			<div class="hcp-mt-row <?= $hcp_now ? "is-now" : "" ?>">
				<i class="fas <?= $hcp_now ? "fa-screwdriver-wrench" : ($hcp_n["REBOOT"] === "yes" ? "fa-power-off" : "fa-calendar-day") ?>"></i>
				<div>
					<b><?= tohtml($hcp_now ? sprintf(_("%s in progress"), $hcp_kind) : sprintf(_("%s planned"), $hcp_kind)) ?>:</b>
					<?= tohtml($hcp_n["TITLE"]) ?> &middot;
					<?= tohtml($hcp_now ? sprintf(_("started %s, %s"), $hcp_date("H:i", $hcp_n["START"]), $hcp_len) : $hcp_date("D j M, H:i T", $hcp_n["START"]) . ", " . $hcp_len) ?>.
					<?php if ($hcp_n["REBOOT"] === "yes") { ?><?= tohtml(_("The server restarts; websites, mail and this panel are unavailable for a few minutes.")) ?><?php } ?>
					<?php if (($hcp_n["MESSAGE"] ?? "") !== "") { ?><div class="hcp-mt-msg"><?= tohtml($hcp_n["MESSAGE"]) ?></div><?php } ?>
					<?php if (($_SESSION["userContext"] ?? "") === "admin" && empty($_SESSION["look"])) { ?><a href="/list/maintenance/"><?= tohtml(_("Manage")) ?></a><?php } ?>
				</div>
			</div>
		<?php } ?>
	</div>
<?php } ?>
'''

BANNER = '''</header>

<main class="app-content">
<script>
	// HestiaCP kit: this device's time zone, for the times of planned maintenance (here and in emails)
	try { (function (z) { if (z && document.cookie.indexOf("hcp_tz=" + encodeURIComponent(z)) < 0) { document.cookie = "hcp_tz=" + encodeURIComponent(z) + "; path=/; max-age=31536000; SameSite=Lax; Secure"; } })(Intl.DateTimeFormat().resolvedOptions().timeZone); } catch (e) {}
</script>
<?php
	$hcp_utz = (string) ($_COOKIE["hcp_tz"] ?? "");
	if (!in_array($hcp_utz, timezone_identifiers_list(), true)) {
		$hcp_utz = "";
	}
	if ($hcp_utz !== "" && empty($_SESSION["look"]) && !empty($_SESSION["user"]) && ($_SESSION["hcp_tz"] ?? "") !== $hcp_utz) {
		exec(HESTIA_CMD . "v-change-user-timezone " . \\Hestiacp\\quoteshellarg\\quoteshellarg($_SESSION["user"]) . " " . \\Hestiacp\\quoteshellarg\\quoteshellarg($hcp_utz), $hcp_out, $hcp_rc);
		if ($hcp_rc === 0) {
			$_SESSION["hcp_tz"] = $hcp_utz;
		}
	}
	// Maintenance notices (HestiaCP kit: v-add-sys-maintenance), on every page while planned or running
	$hcp_mt = @json_decode((string) @file_get_contents("/var/lib/hestia-maintenance/banner.json"), true);
	if (is_array($hcp_mt) && $hcp_mt) {
		// times in the server's own time zone, as on the Maintenance page and in the emails
		$hcp_tz = @timezone_open($hcp_utz ?: (trim((string) @file_get_contents("/etc/timezone")) ?: "UTC")) ?: timezone_open("UTC");
		$hcp_date = fn($f, $t) => (new DateTime("@" . (int) $t))->setTimezone($hcp_tz)->format($f); ?>
	<style>
		.hcp-mt { display: grid; gap: 1px; }
		.hcp-mt-row { display: flex; gap: 12px; align-items: flex-start; padding: 10px 20px; font-size: 0.88rem; line-height: 1.45; background: rgb(44 123 229 / 13%); border-bottom: 1px solid rgb(44 123 229 / 30%); }
		.hcp-mt-row.is-now { background: rgb(230 160 20 / 18%); border-bottom-color: rgb(230 160 20 / 40%); }
		.hcp-mt-row i { margin-top: 3px; color: #2c7be5; }
		.hcp-mt-row.is-now i { color: #d48a00; }
		.hcp-mt-row b { font-weight: 600; }
		.hcp-mt-msg { opacity: 0.85; white-space: pre-wrap; }
		.hcp-mt-row a { color: inherit; text-decoration: underline; margin-left: 4px; }
	</style>
	<div class="hcp-mt" role="status">
		<?php foreach ($hcp_mt as $hcp_n) {
			$hcp_now = $hcp_n["STATUS"] === "in-progress";
			$hcp_kind = ["reboot" => _("Server restart"), "update" => _("Server update")][$hcp_n["KIND"]] ?? _("Maintenance");
			$hcp_min = (int) $hcp_n["MINUTES"];
			$hcp_len = $hcp_min < 60 ? sprintf(_("about %d minutes"), $hcp_min) : sprintf(_("about %s hours"), round($hcp_min / 60, 1)); ?>
			<div class="hcp-mt-row <?= $hcp_now ? "is-now" : "" ?>">
				<i class="fas <?= $hcp_now ? "fa-screwdriver-wrench" : ($hcp_n["REBOOT"] === "yes" ? "fa-power-off" : "fa-calendar-day") ?>"></i>
				<div>
					<b><?= tohtml($hcp_now ? sprintf(_("%s in progress"), $hcp_kind) : sprintf(_("%s planned"), $hcp_kind)) ?>:</b>
					<?= tohtml($hcp_n["TITLE"]) ?> &middot;
					<?= tohtml($hcp_now ? sprintf(_("started %s, %s"), $hcp_date("H:i", $hcp_n["START"]), $hcp_len) : $hcp_date("D j M, H:i T", $hcp_n["START"]) . ", " . $hcp_len) ?>.
					<?php if ($hcp_n["REBOOT"] === "yes") { ?><?= tohtml(_("The server restarts; websites, mail and this panel are unavailable for a few minutes.")) ?><?php } ?>
					<?php if (($hcp_n["MESSAGE"] ?? "") !== "") { ?><div class="hcp-mt-msg"><?= tohtml($hcp_n["MESSAGE"]) ?></div><?php } ?>
					<?php if (($_SESSION["userContext"] ?? "") === "admin" && empty($_SESSION["look"])) { ?><a href="/list/maintenance/"><?= tohtml(_("Manage")) ?></a><?php } ?>
				</div>
			</div>
		<?php } ?>
	</div>
<?php } ?>
'''

# a panel.php with the first version of the banner gets the new one in its place
_panel = open(WEB + '/templates/includes/panel.php', encoding='utf-8', newline='').read().replace('\r\n', '\n')
edit(WEB + '/templates/includes/panel.php', [
    (next((b for b in (OLD_BANNER_2, OLD_BANNER) if b in _panel), MAIN), BANNER),
])
print('patched')
