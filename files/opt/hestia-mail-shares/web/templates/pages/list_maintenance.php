<style>
	/* Maintenance notices page (HestiaCP kit) */
	.mt-wrap { padding: 20px; display: grid; gap: 18px; }
	.mt-card { padding: 16px 18px; border: 1px solid rgb(128 128 128 / 28%); border-radius: 8px; background: var(--units-table-row-background, transparent); }
	.mt-card h2 { margin: 0 0 12px; font-size: 1.05rem; }
	.mt-hint { font-size: 0.82rem; opacity: 0.75; margin: 4px 0 0; }
	.mt-grid { display: grid; gap: 14px 18px; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }
	.mt-grid label, .mt-field { display: grid; gap: 4px; font-size: 0.85rem; align-content: start; }
	.mt-full { grid-column: 1 / -1; }
	.mt-checks { display: flex; flex-wrap: wrap; gap: 8px 22px; }
	.mt-checks label { display: flex; align-items: center; gap: 8px; font-size: 0.88rem; }
	.mt-seg { display: flex; gap: 6px; flex-wrap: wrap; }
	.mt-seg label { display: flex; align-items: center; gap: 6px; padding: 6px 12px; border: 1px solid rgb(128 128 128 / 35%); border-radius: 6px; cursor: pointer; font-size: 0.88rem; }
	.mt-seg input { margin: 0; }
	.mt-seg label:has(input:checked) { border-color: var(--color-primary, #2c54ac); box-shadow: inset 0 0 0 1px var(--color-primary, #2c54ac); }
	.mt-list { display: grid; gap: 10px; }
	.mt-item { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: flex-start; justify-content: space-between; padding: 12px 14px; border: 1px solid rgb(128 128 128 / 22%); border-radius: 8px; }
	.mt-item h3 { margin: 0 0 4px; font-size: 0.98rem; }
	.mt-meta { font-size: 0.82rem; opacity: 0.8; display: flex; flex-wrap: wrap; gap: 4px 14px; }
	.mt-msg { font-size: 0.85rem; margin-top: 6px; white-space: pre-wrap; opacity: 0.9; }
	.mt-err { font-size: 0.82rem; margin-top: 6px; color: var(--alert-danger-color, #d33); }
	.mt-actions { display: flex; gap: 8px; flex-wrap: wrap; }
	.mt-actions form { margin: 0; }
	.mt-badge { display: inline-block; padding: 1px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; border: 1px solid currentcolor; white-space: nowrap; margin-left: 6px; vertical-align: 1px; }
	.mt-badge.is-scheduled { color: #2c7be5; }
	.mt-badge.is-in-progress { color: #c99a2e; }
	.mt-badge.is-done { color: var(--icon-color-green, #2f9e44); }
	.mt-badge.is-cancelled { color: #888; }
	.mt-empty { font-size: 0.88rem; opacity: 0.7; margin: 0; }
</style>
<?php
	$mt_kinds = ["reboot" => _("Server restart"), "update" => _("Server update"), "maintenance" => _("Maintenance")];
	$mt_status = ["scheduled" => _("Planned"), "in-progress" => _("In progress"), "done" => _("Done"), "cancelled" => _("Cancelled")];
	$mt_post = function ($action, $id, $label, $icon, $confirm = "", $class = "button button-secondary") {
		$c = $confirm !== "" ? ' onsubmit="return confirm(this.dataset.confirm)" data-confirm="' . tohtml($confirm) . '"' : "";
		return '<form method="post" action="/add/maintenance/"' . $c . '><input type="hidden" name="token" value="' . tohtml($_SESSION["token"]) . '">'
			. '<input type="hidden" name="action" value="' . tohtml($action) . '"><input type="hidden" name="id" value="' . tohtml($id) . '">'
			. '<button type="submit" class="' . $class . '"><i class="fas ' . $icon . '"></i>' . tohtml($label) . '</button></form>';
	};
	$mt_span = function ($m) {
		$m = (int) $m;
		return $m < 60 ? sprintf(_("%d min"), $m) : sprintf(_("%d h"), intdiv($m, 60)) . ($m % 60 ? " " . sprintf(_("%d min"), $m % 60) : "");
	};
	$mt_sent = function ($n) {
		$names = ["announce" => _("announced"), "remind" => _("reminded"), "done" => _("all-done sent"), "cancel" => _("cancel sent")];
		$out = [];
		foreach ($n["SENT"] ?? [] as $k => $t) {
			if (isset($names[$k])) {
				$out[] = $names[$k] . " " . date("H:i", (int) $t);
			}
		}
		return implode(", ", $out);
	};
	$mt_item = function ($n) use ($mt_kinds, $mt_status, $mt_post, $mt_span, $mt_sent) {
		$st = $n["STATUS"];
		$h = '<div class="mt-item"><div><h3>' . tohtml($n["TITLE"]) . '<span class="mt-badge is-' . tohtml($st) . '">' . tohtml($mt_status[$st] ?? $st) . '</span></h3>';
		$h .= '<div class="mt-meta"><span><i class="fas fa-tag"></i> ' . tohtml($mt_kinds[$n["KIND"]] ?? $n["KIND"]) . '</span>'
			. '<span><i class="fas fa-clock"></i> ' . tohtml(date("D j M Y, H:i", (int) $n["START"])) . ' · ' . tohtml($mt_span($n["MINUTES"])) . '</span>';
		if ($n["REBOOT"] === "yes") {
			$h .= '<span><i class="fas fa-power-off"></i> ' . tohtml(_("Restarts the server")) . '</span>';
		}
		$tell = array_filter([$n["EMAIL"] === "yes" ? _("email") : "", $n["BELL"] === "yes" ? _("panel notification") : "", ($n["SITES"] ?? "no") === "yes" ? _("websites") : ""]);
		$h .= '<span><i class="fas fa-bullhorn"></i> ' . tohtml($tell ? implode(" + ", $tell) . " + " . _("banner") : _("banner only")) . '</span>';
		if ($mt_sent($n) !== "") {
			$h .= '<span><i class="fas fa-paper-plane"></i> ' . tohtml($mt_sent($n)) . '</span>';
		}
		$h .= '</div>';
		if (($n["MESSAGE"] ?? "") !== "") {
			$h .= '<div class="mt-msg">' . tohtml($n["MESSAGE"]) . '</div>';
		}
		$apps = $n["APPS"] ?? null;
		if (is_array($apps)) {
			$down = $n["APPS_DOWN"] ?? [];
			$hooks = count($n["HOOKS_BEFORE"] ?? []) + count($n["HOOKS_AFTER"] ?? []);
			$failed = array_values(array_unique(array_merge(
				array_keys(array_filter($n["HOOKS_BEFORE"] ?? [], fn($v) => $v !== "ok")),
				array_keys(array_filter($n["HOOKS_AFTER"] ?? [], fn($v) => $v !== "ok")))));
			if (!empty($n["APPS_CHECKED"])) {
				$line = $down ? sprintf(_("%d of %d apps not running again: %s"), count($down), count($apps), implode(", ", $down))
					: sprintf(_("All %d apps running again"), count($apps));
			} else {
				$line = sprintf(_("%d apps running before the work; checked once it is over"), count($apps));
			}
			if ($hooks) {
				$line .= " · " . sprintf(_("%d before/after commands run"), $hooks) . ($failed ? " (" . _("failed:") . " " . implode(", ", $failed) . ")" : "");
			}
			$h .= '<div class="' . ($down || $failed ? "mt-err" : "mt-msg") . '"><i class="fas fa-cubes"></i> ' . tohtml($line) . '</div>';
		}
		if (($n["ERROR"] ?? "") !== "") {
			$h .= '<div class="mt-err"><i class="fas fa-triangle-exclamation"></i> ' . tohtml($n["ERROR"]) . '</div>';
		}
		$h .= '</div><div class="mt-actions">';
		if (in_array($st, ["scheduled", "in-progress"], true)) {
			if ($st === "in-progress" || (int) $n["START"] <= time() + 3600) {
				$h .= $mt_post("finish", $n["ID"], _("Finish"), "fa-check icon-green", _("Mark this as done and send the all-done message?"));
			}
			$h .= $mt_post("cancel", $n["ID"], _("Cancel"), "fa-ban icon-red", _("Cancel this? Users who were told get a cancelled message."));
		} else {
			$h .= $mt_post("delete", $n["ID"], _("Remove"), "fa-trash icon-red", _("Remove this notice from the list?"));
		}
		return $h . '</div></div>';
	};
	$mt_default_start = date("Y-m-d\TH:i", (int) (ceil((time() + 86400) / 1800) * 1800));
?>
<?php if (array_filter($mt_active, fn($n) => $n["STATUS"] === "in-progress")) { ?><meta http-equiv="refresh" content="30"><?php } ?>

<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<a class="button button-secondary button-back js-button-back" href="/list/server/">
				<i class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
			</a>
			<a class="button button-secondary" href="/list/maintenance/">
				<i class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
			</a>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container">
	<h1 class="u-text-center u-hide-desktop u-mt20 u-pr30 u-mb20 u-pl30"><?= tohtml(_("Maintenance")) ?></h1>
	<div class="mt-wrap">

		<!-- Now and coming up -->
		<div class="mt-card">
			<h2><i class="fas fa-calendar-check icon-blue"></i> <?= tohtml(_("Planned and in progress")) ?></h2>
			<?php if ($mt_active) { ?>
				<div class="mt-list"><?php foreach ($mt_active as $n) { echo $mt_item($n); } ?></div>
			<?php } else { ?>
				<p class="mt-empty"><?= tohtml(_("Nothing planned. Users see no banner.")) ?></p>
			<?php } ?>
		</div>

		<!-- New notice -->
		<div class="mt-card">
			<h2><i class="fas fa-bullhorn icon-orange"></i> <?= tohtml(_("Tell users about planned work")) ?></h2>
			<form method="post" action="/add/maintenance/" id="mt-form">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="add">
				<input type="hidden" name="v_tz" id="mt-tz" value="">
				<div class="mt-grid">
					<div class="mt-field mt-full">
						<span><?= tohtml(_("What kind")) ?></span>
						<div class="mt-seg">
							<?php foreach ($mt_kinds as $k => $label) { ?>
								<label><input type="radio" name="v_kind" value="<?= tohtml($k) ?>" <?= $k === "update" ? "checked" : "" ?>> <?= tohtml($label) ?></label>
							<?php } ?>
						</div>
					</div>
					<label class="mt-full"><?= tohtml(_("Title")) ?>
						<input type="text" class="form-control" name="v_title" maxlength="120" required placeholder="<?= tohtml(_("Security updates")) ?>">
					</label>
					<div class="mt-field">
						<span><?= tohtml(_("When")) ?></span>
						<div class="mt-seg">
							<label><input type="radio" name="v_when" value="now" checked> <?= tohtml(_("Now")) ?></label>
							<label><input type="radio" name="v_when" value="later"> <?= tohtml(_("Later")) ?></label>
						</div>
					</div>
					<label id="mt-start" hidden><?= tohtml(_("Starts")) ?> <span class="mt-hint" style="margin:0">(<?= tohtml(date("T")) ?>)</span>
						<input type="datetime-local" class="form-control" name="v_start" value="<?= tohtml($mt_default_start) ?>" step="300">
					</label>
					<label><?= tohtml(_("Expected to take (minutes)")) ?>
						<input type="number" class="form-control" name="v_minutes" value="15" min="1" max="10080" required>
					</label>
					<label class="mt-full"><?= tohtml(_("Message to users (optional)")) ?>
						<textarea class="form-control" name="v_message" rows="3" maxlength="2000" placeholder="<?= tohtml(_("What is changing and anything they should know.")) ?>"></textarea>
					</label>
					<div class="mt-field mt-full">
						<div class="mt-checks">
							<label><input type="checkbox" name="v_reboot" value="1" id="mt-reboot"> <?= tohtml(_("Restart the server at the start")) ?></label>
							<label><input type="checkbox" name="v_email" value="1" checked> <?= tohtml(_("Email every user")) ?></label>
							<label><input type="checkbox" name="v_bell" value="1" checked> <?= tohtml(_("Add to their panel notifications")) ?></label>
							<label><input type="checkbox" name="v_sites" value="1" checked> <?= tohtml(_("Show a notice to website visitors")) ?></label>
						</div>
						<p class="mt-hint"><?= tohtml(_("Every panel page shows a banner while it is planned or in progress. Website visitors see a small bar from a day before until it is over, with no title or message, only the time (leave domains out in /usr/local/hestia/conf/maintenance-sites-skip). Planned work gets a reminder an hour before; everyone is told when it is done (after a restart, as soon as the server is back).")) ?></p>
					</div>
				</div>
				<div class="mt-actions" style="margin-top:14px">
					<button type="submit" class="button" id="mt-submit"><i class="fas fa-paper-plane"></i><?= tohtml(_("Send notice")) ?></button>
				</div>
			</form>
		</div>

		<?php if ($mt_past) { ?>
		<div class="mt-card">
			<h2><i class="fas fa-clock-rotate-left icon-maroon"></i> <?= tohtml(_("Earlier")) ?></h2>
			<div class="mt-list"><?php foreach ($mt_past as $n) { echo $mt_item($n); } ?></div>
		</div>
		<?php } ?>
	</div>
</div>

<script>
	(function () {
		var form = document.getElementById("mt-form");
		var start = document.getElementById("mt-start");
		var reboot = document.getElementById("mt-reboot");
		// the start is read in this device's time zone
		try { document.getElementById("mt-tz").value = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
		function sync() {
			var later = form.querySelector('input[name="v_when"]:checked').value === "later";
			var kind = form.querySelector('input[name="v_kind"]:checked').value;
			start.hidden = !later;
			if (kind === "reboot") { reboot.checked = true; }
			reboot.disabled = kind === "reboot";
		}
		form.addEventListener("change", sync);
		form.addEventListener("submit", function (e) {
			var now = form.querySelector('input[name="v_when"]:checked').value === "now";
			if (now && reboot.checked && !confirm(<?= json_encode(_("The server restarts in about two minutes, right after users are told. Go ahead?")) ?>)) {
				e.preventDefault();
			}
			if (reboot.disabled) { reboot.disabled = false; }
		});
		sync();
	})();
</script>
