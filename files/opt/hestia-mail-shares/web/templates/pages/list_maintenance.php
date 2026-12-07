<style>
	/* Maintenance notices page (HestiaCP kit) */
	.mt-wrap { padding: 20px; display: grid; gap: 18px; --mt-muted: var(--color-text-heading); }
	/* Secondary text: a softer colour mixed from the theme's own, so it stays readable in the light and the dark themes */
	@supports (color: color-mix(in srgb, red, blue)) { .mt-wrap { --mt-muted: color-mix(in srgb, var(--color-text-heading) 80%, var(--color-background)); } }
	.mt-card { padding: 16px 18px; border: 1px solid rgb(128 128 128 / 28%); border-radius: 8px; }
	.mt-card h2 { margin: 0 0 12px; font-size: 1.05rem; }
	.mt-hint { font-size: 0.82rem; color: var(--mt-muted); margin: 4px 0 0; }
	.mt-grid { display: grid; gap: 14px 18px; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }
	.mt-grid label, .mt-field { display: grid; gap: 4px; font-size: 0.85rem; align-content: start; }
	/* the rule above would otherwise show a field that is marked hidden */
	.mt-grid [hidden] { display: none; }
	.mt-full { grid-column: 1 / -1; }
	.mt-checks { display: flex; flex-wrap: wrap; gap: 8px 22px; }
	.mt-checks label { display: flex; align-items: center; gap: 8px; font-size: 0.88rem; }
	.mt-seg { display: flex; gap: 6px; flex-wrap: wrap; }
	.mt-seg label { display: flex; align-items: center; gap: 6px; padding: 6px 12px; border: 1px solid rgb(128 128 128 / 35%); border-radius: 6px; cursor: pointer; font-size: 0.88rem; }
	.mt-seg input { margin: 0; }
	.mt-seg label:has(input:checked) { border-color: var(--color-text-link); box-shadow: inset 0 0 0 1px var(--color-text-link); }
	.mt-list { display: grid; gap: 10px; }
	.mt-item { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: flex-start; justify-content: space-between; padding: 12px 14px; border: 1px solid rgb(128 128 128 / 22%); border-radius: 8px; }
	.mt-item h3 { margin: 0 0 4px; font-size: 0.98rem; }
	.mt-meta { font-size: 0.82rem; color: var(--mt-muted); display: flex; flex-wrap: wrap; gap: 4px 14px; }
	.mt-msg { font-size: 0.85rem; margin-top: 6px; white-space: pre-wrap; color: var(--color-text-heading); }
	/* An error is read in the text colour; its icon carries the red */
	.mt-err { font-size: 0.82rem; margin-top: 6px; color: var(--color-text-heading); }
	.mt-err i { color: var(--alert-danger-color, #d33); }
	.mt-actions { display: flex; gap: 8px; flex-wrap: wrap; }
	.mt-actions form { margin: 0; }
	/* The state colour is on the border; the word keeps the text colour, which is readable in every theme */
	.mt-badge { display: inline-block; padding: 1px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; color: var(--color-text-heading); border: 1px solid rgb(128 128 128 / 40%); white-space: nowrap; margin-left: 6px; vertical-align: 1px; }
	.mt-badge.is-scheduled { border-color: #2c7be5; }
	.mt-badge.is-in-progress { border-color: #c99a2e; }
	.mt-badge.is-done { border-color: var(--icon-color-green, #2f9e44); }
	.mt-badge.is-cancelled { color: var(--mt-muted); border-color: #888; }
	.mt-empty { font-size: 0.88rem; color: var(--mt-muted); margin: 0; }
	/* a wrapper that is only there to be refreshed: its card stays a row of the page */
	.mt-live { display: contents; }
</style>
<?php
	$mt_kinds = ["reboot" => _("Server restart"), "update" => _("Server update"), "maintenance" => _("Maintenance")];
	$mt_status = ["scheduled" => _("Planned"), "in-progress" => _("In progress"), "done" => _("Done"), "cancelled" => _("Cancelled")];
	$mt_post = function ($action, $id, $label, $icon, $confirm = "", $class = "button button-secondary") {
		$c = $confirm !== "" ? ' onsubmit="return confirm(this.dataset.confirm)" data-confirm="' . tohtml($confirm) . '"' : "";
		return '<form method="post" action="/add/maintenance/"' . $c . '><input type="hidden" name="token" value="' . tohtml($_SESSION["token"]) . '">'
			. '<input type="hidden" name="action" value="' . tohtml($action) . '"><input type="hidden" name="id" value="' . tohtml($id) . '">'
			. '<button type="submit" class="' . $class . '"><i aria-hidden="true" class="fas ' . $icon . '"></i>' . tohtml($label) . '</button></form>';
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
		$h .= '<div class="mt-meta"><span><i aria-hidden="true" class="fas fa-tag"></i> ' . tohtml($mt_kinds[$n["KIND"]] ?? $n["KIND"]) . '</span>'
			. '<span><i aria-hidden="true" class="fas fa-clock"></i> ' . tohtml(date("D j M Y, H:i", (int) $n["START"])) . ' · ' . tohtml($mt_span($n["MINUTES"])) . '</span>';
		if ($n["REBOOT"] === "yes") {
			$h .= '<span><i aria-hidden="true" class="fas fa-power-off"></i> ' . tohtml(_("Restarts the server")) . '</span>';
		}
		$tell = array_filter([$n["EMAIL"] === "yes" ? _("email") : "", $n["BELL"] === "yes" ? _("panel notification") : "", ($n["SITES"] ?? "no") === "yes" ? _("websites") : ""]);
		$h .= '<span><i aria-hidden="true" class="fas fa-bullhorn"></i> ' . tohtml($tell ? implode(" + ", $tell) . " + " . _("banner") : _("banner only")) . '</span>';
		if ($mt_sent($n) !== "") {
			$h .= '<span><i aria-hidden="true" class="fas fa-paper-plane"></i> ' . tohtml($mt_sent($n)) . '</span>';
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
			$h .= '<div class="' . ($down || $failed ? "mt-err" : "mt-msg") . '"><i aria-hidden="true" class="fas fa-cubes"></i> ' . tohtml($line) . '</div>';
		}
		if (($n["ERROR"] ?? "") !== "") {
			$h .= '<div class="mt-err"><i aria-hidden="true" class="fas fa-triangle-exclamation"></i> ' . tohtml($n["ERROR"]) . '</div>';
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
	// The earliest start the form takes, on a five-minute mark like its steps
	$mt_min_start = date("Y-m-d\TH:i", (int) (floor(time() / 300) * 300));
	// What a refused notice held is shown again; else the defaults
	$mt_form = is_array($mt_form ?? null) ? $mt_form : [];
	$mt_f = fn($k, $d) => is_string($mt_form[$k] ?? null) ? $mt_form[$k] : $d;
	$mt_on = fn($k, $d) => $mt_form ? ($mt_form[$k] ?? "") === "yes" : $d;
	$mt_kind = isset($mt_kinds[$mt_f("kind", "")]) ? $mt_f("kind", "") : "update";
	$mt_later = $mt_f("when", "now") === "later";
	$mt_start = preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/', $mt_f("start", "")) ? $mt_f("start", "") : $mt_default_start;
	$mt_following = (bool) array_filter($mt_active, fn($n) => $n["STATUS"] === "in-progress");
?>

<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<a class="button button-secondary button-back js-button-back" href="/list/server/">
				<i aria-hidden="true" class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
			</a>
			<a class="button button-secondary" href="/list/maintenance/">
				<i aria-hidden="true" class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
			</a>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container">
	<h1 class="u-text-center u-hide-desktop u-mt20 u-pr30 u-mb20 u-pl30"><?= tohtml(_("Maintenance")) ?></h1>
	<div class="mt-wrap">
		<!-- Changes of state are said here for screen readers; marked while work in progress is being followed -->
		<div id="mt-say" class="u-hidden-visually" role="status"<?= $mt_following ? " data-mt-follow" : "" ?>></div>

		<!-- Now and coming up -->
		<div class="mt-card">
			<h2><i aria-hidden="true" class="fas fa-calendar-check icon-blue"></i> <?= tohtml(_("Planned and in progress")) ?></h2>
			<div data-mt-live="active">
			<?php if ($mt_active) { ?>
				<div class="mt-list"><?php foreach ($mt_active as $n) { echo $mt_item($n); } ?></div>
			<?php } else { ?>
				<p class="mt-empty"><?= tohtml(_("Nothing planned. Users see no banner.")) ?></p>
			<?php } ?>
			</div>
		</div>

		<!-- New notice -->
		<div class="mt-card">
			<h2><i aria-hidden="true" class="fas fa-bullhorn icon-orange"></i> <?= tohtml(_("Tell users about planned work")) ?></h2>
			<form method="post" action="/add/maintenance/" id="mt-form">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="add">
				<input type="hidden" name="v_tz" id="mt-tz" value="">
				<div class="mt-grid">
					<div class="mt-field mt-full">
						<span id="mt-kind-l"><?= tohtml(_("What kind")) ?></span>
						<div class="mt-seg" role="radiogroup" aria-labelledby="mt-kind-l">
							<?php foreach ($mt_kinds as $k => $label) { ?>
								<label><input type="radio" name="v_kind" value="<?= tohtml($k) ?>" <?= $k === $mt_kind ? "checked" : "" ?>> <?= tohtml($label) ?></label>
							<?php } ?>
						</div>
					</div>
					<label class="mt-full"><?= tohtml(_("Title")) ?>
						<input type="text" class="form-control" name="v_title" maxlength="120" required value="<?= tohtml($mt_f("title", "")) ?>" placeholder="<?= tohtml(_("Security updates")) ?>">
					</label>
					<div class="mt-field">
						<span id="mt-when-l"><?= tohtml(_("When")) ?></span>
						<div class="mt-seg" role="radiogroup" aria-labelledby="mt-when-l">
							<label><input type="radio" name="v_when" value="now"<?= $mt_later ? "" : " checked" ?>> <?= tohtml(_("Now")) ?></label>
							<label><input type="radio" name="v_when" value="later"<?= $mt_later ? " checked" : "" ?>> <?= tohtml(_("Later")) ?></label>
						</div>
					</div>
					<label id="mt-start" hidden><?= tohtml(_("Starts")) ?> <span class="mt-hint" style="margin:0">(<?= tohtml(date("T")) ?>)</span>
						<input type="datetime-local" class="form-control" name="v_start" value="<?= tohtml($mt_start) ?>" min="<?= tohtml($mt_min_start) ?>" step="300">
					</label>
					<label><?= tohtml(_("Expected to take (minutes)")) ?>
						<input type="number" class="form-control" name="v_minutes" value="<?= tohtml((string) max(1, (int) $mt_f("minutes", "15"))) ?>" min="1" max="10080" required>
					</label>
					<label class="mt-full"><?= tohtml(_("Message to users (optional)")) ?>
						<textarea class="form-control" name="v_message" rows="3" maxlength="2000" placeholder="<?= tohtml(_("What is changing and anything they should know.")) ?>"><?= tohtml($mt_f("message", "")) ?></textarea>
					</label>
					<div class="mt-field mt-full">
						<div class="mt-checks">
							<label><input type="checkbox" name="v_reboot" value="1" id="mt-reboot"<?= $mt_on("reboot", false) ? " checked" : "" ?>> <?= tohtml(_("Restart the server at the start")) ?></label>
							<label><input type="checkbox" name="v_email" value="1"<?= $mt_on("email", true) ? " checked" : "" ?>> <?= tohtml(_("Email every user")) ?></label>
							<label><input type="checkbox" name="v_bell" value="1"<?= $mt_on("bell", true) ? " checked" : "" ?>> <?= tohtml(_("Add to their panel notifications")) ?></label>
							<label><input type="checkbox" name="v_sites" value="1"<?= $mt_on("sites", true) ? " checked" : "" ?>> <?= tohtml(_("Show a notice to website visitors")) ?></label>
						</div>
						<p class="mt-hint"><?= tohtml(_("Every panel page shows a banner while it is planned or in progress. Website visitors see a small bar from a day before until it is over, with no title or message, only the time (leave domains out in /usr/local/hestia/conf/maintenance-sites-skip). Planned work gets a reminder an hour before; everyone is told when it is done (after a restart, as soon as the server is back).")) ?></p>
					</div>
				</div>
				<div class="mt-actions" style="margin-top:14px">
					<button type="submit" class="button" id="mt-submit"><i aria-hidden="true" class="fas fa-paper-plane"></i><?= tohtml(_("Send notice")) ?></button>
				</div>
			</form>
		</div>

		<div class="mt-live" data-mt-live="past">
		<?php if ($mt_past) { ?>
		<div class="mt-card">
			<h2><i aria-hidden="true" class="fas fa-clock-rotate-left icon-maroon"></i> <?= tohtml(_("Earlier")) ?></h2>
			<div class="mt-list"><?php foreach ($mt_past as $n) { echo $mt_item($n); } ?></div>
		</div>
		<?php } ?>
		</div>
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
			// a hidden start is not sent and not checked
			start.querySelector("input").disabled = !later;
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
<?php if ($mt_following) { ?>
<script>
	(function () {
		// Follow the work in progress by refreshing only the two lists: reloading the page would wipe a notice being written
		var say = document.getElementById("mt-say");
		function state(doc) {
			return Array.prototype.map.call(doc.querySelectorAll('[data-mt-live="active"] h3'), function (h) {
				return Array.prototype.map.call(h.childNodes, function (n) { return n.textContent.trim(); }).join(" ");
			}).join(". ");
		}
		var said = state(document);
		// A form being sent ends the following: its answer must reach the page that comes next, not a request nobody reads
		var gone = false;
		document.addEventListener("submit", function (e) { if (!e.defaultPrevented) { gone = true; } });
		function tick() {
			if (gone) { return; }
			fetch(location.href, {credentials: "same-origin", headers: {"X-Follow": "1"}})
				.then(function (r) { return r.ok && !r.redirected ? r.text() : ""; })
				.then(function (html) {
					// signed out: nothing left to follow
					if (html === "" || gone) { return; }
					var doc = new DOMParser().parseFromString(html, "text/html");
					var found = true, waiting = false;
					document.querySelectorAll("[data-mt-live]").forEach(function (el) {
						var now = doc.querySelector('[data-mt-live="' + el.getAttribute("data-mt-live") + '"]');
						if (!now) { found = false; return; }
						if (now.innerHTML === el.innerHTML) { return; }
						// a list is left alone while one of its buttons has the focus, and done on a later round
						if (el.contains(document.activeElement)) { waiting = true; return; }
						el.innerHTML = now.innerHTML;
					});
					var is = state(doc);
					if (is !== said) { say.textContent = is !== "" ? is : <?= json_encode(_("Nothing planned. Users see no banner.")) ?>; said = is; }
					if (found && (waiting || doc.querySelector("[data-mt-follow]"))) { setTimeout(tick, 30000); }
				})
				.catch(function () { setTimeout(tick, 30000); });
		}
		setTimeout(tick, 30000);
	})();
</script>
<?php } ?>
