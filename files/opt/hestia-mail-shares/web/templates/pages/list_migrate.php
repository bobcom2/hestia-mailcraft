<style>
	/* Migrate page (HestiaCP kit): moving users to another server */
	.mg-wrap { padding: 20px; display: grid; gap: 18px; --mg-muted: var(--color-text-heading); }
	/* Secondary text: a softer colour mixed from the theme's own, so it stays readable in the light and the dark themes */
	@supports (color: color-mix(in srgb, red, blue)) { .mg-wrap { --mg-muted: color-mix(in srgb, var(--color-text-heading) 80%, var(--color-background)); } }
	.mg-card { min-width: 0; padding: 16px 18px; border: 1px solid rgb(128 128 128 / 28%); border-radius: 8px; }
	.mg-card h2 { margin: 0 0 12px; font-size: 1.05rem; }
	.mg-hint { font-size: 0.82rem; color: var(--mg-muted); margin: 0 0 10px; }
	.mg-row { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 10px 14px; }
	.mg-row label { display: grid; gap: 4px; font-size: 0.85rem; }
	.mg-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
	.mg-actions form { margin: 0; }
	.mg-table { width: 100%; border-collapse: collapse; }
	.mg-table th, .mg-table td { text-align: left; padding: 8px 10px; border-bottom: 1px solid rgb(128 128 128 / 20%); vertical-align: top; }
	.mg-table th { font-size: 0.8rem; color: var(--mg-muted); font-weight: 600; }
	/* A wide table scrolls sideways on a narrow screen instead of pushing the page wider */
	.mg-scroll { overflow-x: auto; }
	.mg-fp { font-family: monospace; font-size: 0.78rem; min-width: 14ch; overflow-wrap: anywhere; }
	/* a wrapper that is only there to be refreshed: its card stays a row of the page */
	.mg-live { display: contents; }
	.mg-key { width: 100%; min-height: 64px; box-sizing: border-box; font-family: monospace; font-size: 0.8rem; }
	.mg-pre { color: var(--color-text-heading); margin: 0; padding: 12px; max-height: 460px; overflow: auto; font-size: 0.78rem; line-height: 1.45; border-radius: 6px; background: rgb(128 128 128 / 10%); white-space: pre-wrap; word-break: break-word; }
	/* The state colour is on the border and the icon; the words keep the text colour, which is readable in every theme */
	.mg-badge { display: inline-block; padding: 1px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; color: var(--color-text-heading); border: 1px solid rgb(128 128 128 / 40%); white-space: nowrap; }
	.mg-badge.is-ok { border-color: var(--icon-color-green, #2f9e44); }
	.mg-badge.is-ok i { color: var(--icon-color-green, #2f9e44); }
	.mg-badge.is-bad { border-color: var(--alert-danger-color, #d33); }
	.mg-badge.is-bad i { color: var(--alert-danger-color, #d33); }
	.mg-badge.is-busy { border-color: #c99a2e; }
	.mg-badge.is-busy i { color: #c99a2e; }
	.mg-check li { margin: 3px 0; list-style: none; }
	.mg-check { padding: 0; margin: 0; }
	.mg-steps { margin: 0; padding-left: 20px; font-size: 0.85rem; line-height: 1.6; list-style: decimal; }
</style>
<?php
	$mg_post = function ($action, $label, $icon, $extra = [], $confirm = "", $class = "button button-secondary") {
		$c = $confirm !== "" ? ' onsubmit="return confirm(this.dataset.confirm)" data-confirm="' . tohtml($confirm) . '"' : "";
		$h = '<form method="post" action="/add/migrate/"' . $c . '><input type="hidden" name="token" value="' . tohtml($_SESSION["token"]) . '">'
			. '<input type="hidden" name="action" value="' . tohtml($action) . '">';
		foreach ($extra as $k => $v) {
			$h .= '<input type="hidden" name="' . tohtml($k) . '" value="' . tohtml($v) . '">';
		}
		return $h . '<button type="submit" class="' . $class . '"><i aria-hidden="true" class="fas ' . $icon . '"></i>' . tohtml($label) . '</button></form>';
	};
	$mg_busy_stages = ["copying", "syncing", "finishing", "rolling-back", "cancelling"];
	$mg_stage_badge = function ($stage) use ($mg_busy_stages) {
		$busy = $mg_busy_stages;
		$cls = in_array($stage, $busy, true) ? "is-busy" : ($stage === "failed" ? "is-bad" : (in_array($stage, ["copied", "finished"], true) ? "is-ok" : ""));
		$icon = in_array($stage, $busy, true) ? "fa-spinner fa-spin" : ($stage === "failed" ? "fa-triangle-exclamation" : "fa-circle");
		return '<span class="mg-badge ' . $cls . '"><i aria-hidden="true" class="fas ' . $icon . '"></i> ' . tohtml($stage) . '</span>';
	};
	$mg_when = function ($t) {
		return $t ? date("Y-m-d H:i", (int) $t) : "";
	};
	$mg_job = $mg_user !== "" ? ($mg_jobs[$mg_user] ?? null) : null;
	$mg_stage = $mg_job["STAGE"] ?? "";
	$mg_done = $mg_job["DONE"] ?? [];
	$mg_busy = in_array($mg_stage, $mg_busy_stages, true);
	$mg_locked_host = ($mg_job && !in_array($mg_stage, ["cancelled", "checked", "failed"], true)) ? ($mg_job["HOST"] ?? "") : "";
?>

<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<a class="button button-secondary button-back js-button-back" href="/list/user/">
				<i aria-hidden="true" class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
			</a>
			<a class="button button-secondary" href="/list/migrate/<?= $mg_user !== "" ? "?" . tohtml(http_build_query(["user" => $mg_user])) : "" ?>">
				<i aria-hidden="true" class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
			</a>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container">
	<h1 class="u-text-center u-hide-desktop u-mt20 u-pr30 u-mb20 u-pl30"><?= tohtml(_("Migrate")) ?></h1>
	<div class="mg-wrap">
		<!-- Changes of stage are said here for screen readers; marked while a running migration is being followed -->
		<div id="mg-say" class="u-hidden-visually" role="status"<?= $mg_running ? " data-mg-follow" : "" ?>></div>

		<!-- How a move goes -->
		<div class="mg-card">
			<h2><i aria-hidden="true" class="fas fa-truck-moving icon-orange"></i> <?= tohtml(_("Move a user to another server")) ?></h2>
			<ol class="mg-steps">
				<li><strong><?= tohtml(_("Check")) ?></strong>: <?= tohtml(_("reads both servers and changes nothing.")) ?></li>
				<li><strong><?= tohtml(_("Copy")) ?></strong>: <?= tohtml(_("a backup here is restored there, with mail shares, apps, firewall, alerts and the rest. The user keeps working here; there, cron jobs and apps wait.")) ?></li>
				<li><strong><?= tohtml(_("Sync")) ?></strong>: <?= tohtml(_("copies what changed here since. Test the copy there, sync as often as you like.")) ?></li>
				<li><strong><?= tohtml(_("Finish")) ?></strong>: <?= tohtml(_("the move: web domains and cron jobs are suspended here, everything is copied a last time, the user starts there, Cloudflare is handed over and the DNS zones here point there.")) ?></li>
				<li><strong><?= tohtml(_("Sync")) ?></strong> <?= tohtml(_("again a day later: mail that still arrived here is copied there. Then delete the user here yourself.")) ?></li>
			</ol>
			<p class="mg-hint" style="margin-top:10px"><?= tohtml(_("Before Finish, Cancel deletes the copy there. After Finish, Rollback undoes the move here. The user here is never deleted by a migration.")) ?></p>
		</div>

		<!-- One user -->
		<div class="mg-card">
			<h2><i aria-hidden="true" class="fas fa-user icon-blue"></i> <?= tohtml(_("User")) ?></h2>
			<form method="get" action="/list/migrate/" class="mg-row">
				<label><?= tohtml(_("User")) ?>
					<select class="form-select" name="user">
						<option value=""><?= tohtml(_("Choose a user")) ?></option>
						<?php foreach ($mg_users as $u) { ?>
							<option value="<?= tohtml($u) ?>"<?= $u === $mg_user ? " selected" : "" ?>><?= tohtml($u) ?><?= isset($mg_jobs[$u]) ? " (" . tohtml($mg_jobs[$u]["STAGE"] ?? "") . ")" : "" ?></option>
						<?php } ?>
					</select>
				</label>
				<button type="submit" class="button button-secondary"><i aria-hidden="true" class="fas fa-eye icon-blue"></i><?= tohtml(_("Show")) ?></button>
			</form>

			<?php if ($mg_user !== "") { ?>
				<?php if (empty($mg_hosts["HOSTS"])) { ?>
					<p class="mg-hint" style="margin-top:14px"><?= tohtml(_("Add the server to move to first (Servers, below).")) ?></p>
				<?php } else { ?>
					<div style="margin-top:14px" data-mg-live="job">
						<?php if ($mg_job) { ?>
							<p><span data-mg-say><?= $mg_stage_badge($mg_stage) ?> <?= tohtml(_("to")) ?> <strong><?= tohtml($mg_job["HOST"] ?? "") ?></strong>
								<?php if (!empty($mg_job["STEP"])) { ?> · <?= tohtml($mg_job["STEP"]) ?><?php } ?></span>
								<span class="mg-hint"> · <?= tohtml($mg_when($mg_job["UPDATED"] ?? 0)) ?></span></p>
							<?php if (!empty($mg_job["ERROR"])) { ?><p class="mg-badge is-bad" style="white-space:normal"><i aria-hidden="true" class="fas fa-triangle-exclamation" aria-hidden="true"></i> <?= tohtml($mg_job["ERROR"]) ?></p><?php } ?>
						<?php } ?>

						<?php if (!$mg_busy) { ?>
							<form method="post" action="/add/migrate/" class="mg-row" id="mg-form">
								<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
								<input type="hidden" name="v_user" value="<?= tohtml($mg_user) ?>">
								<label><?= tohtml(_("To server")) ?>
									<select class="form-select" name="v_host"<?= $mg_locked_host !== "" ? " disabled" : "" ?>>
										<?php foreach ($mg_hosts["HOSTS"] as $h => $i) { ?>
											<option value="<?= tohtml($h) ?>"<?= $h === ($mg_job["HOST"] ?? "") ? " selected" : "" ?>><?= tohtml($h) ?></option>
										<?php } ?>
									</select>
									<?php if ($mg_locked_host !== "") { ?><input type="hidden" name="v_host" value="<?= tohtml($mg_locked_host) ?>"><?php } ?>
								</label>
							</form>
							<div class="mg-actions">
								<button form="mg-form" type="submit" name="action" value="check" class="button button-secondary"><i aria-hidden="true" class="fas fa-list-check icon-blue"></i><?= tohtml(_("Check")) ?></button>
								<?php if (!in_array("finish", $mg_done, true)) { ?>
									<button form="mg-form" type="submit" name="action" value="copy" class="button button-secondary" onclick="return confirm(<?= tohtml(json_encode(in_array("copy", $mg_done, true) ? _("Copy again? The copy there is restored again from a new backup.") : _("Copy this user to the other server? Nothing here changes."))) ?>)"><i aria-hidden="true" class="fas fa-copy icon-green"></i><?= tohtml(in_array("copy", $mg_done, true) ? _("Copy again") : _("Copy")) ?></button>
								<?php } ?>
								<?php if (in_array("copy", $mg_done, true)) { ?>
									<button form="mg-form" type="submit" name="action" value="sync" class="button button-secondary"><i aria-hidden="true" class="fas fa-rotate icon-blue"></i><?= tohtml(in_array("finish", $mg_done, true) ? _("Sync late mail") : _("Sync")) ?></button>
								<?php } ?>
								<?php if (in_array("copy", $mg_done, true) && !in_array("finish", $mg_done, true)) { ?>
									<label class="mg-hint" style="display:flex;gap:6px;align-items:center;margin:0"><input form="mg-form" type="checkbox" name="v_keep_dns" value="1"> <?= tohtml(_("leave the DNS zones here as they are")) ?></label>
									<button form="mg-form" type="submit" name="action" value="finish" class="button" onclick="return confirm(<?= tohtml(json_encode(_("Finish the move? The user's web domains and cron jobs are suspended here, and the user starts on the other server."))) ?>)"><i aria-hidden="true" class="fas fa-flag-checkered"></i><?= tohtml(_("Finish")) ?></button>
									<button form="mg-form" type="submit" name="action" value="cancel" class="button button-secondary" onclick="return confirm(<?= tohtml(json_encode(_("Cancel? The copy of this user on the other server is deleted. Nothing here changes."))) ?>)"><i aria-hidden="true" class="fas fa-xmark icon-red"></i><?= tohtml(_("Cancel")) ?></button>
								<?php } ?>
								<?php if (in_array("finish", $mg_done, true)) { ?>
									<button form="mg-form" type="submit" name="action" value="rollback" class="button button-secondary" onclick="return confirm(<?= tohtml(json_encode(_("Roll back? The user works here again (web domains, cron jobs, DNS, Cloudflare) and is suspended there. Mail delivered there since stays there."))) ?>)"><i aria-hidden="true" class="fas fa-rotate-left icon-orange"></i><?= tohtml(_("Rollback")) ?></button>
								<?php } ?>
							</div>
						<?php } ?>

						<?php if (!empty($mg_job["CHECK"])) { ?>
							<h2 style="margin-top:18px"><?= tohtml(_("Last check")) ?> <span class="mg-hint"><?= tohtml($mg_when($mg_job["CHECKED"] ?? 0)) ?></span></h2>
							<ul class="mg-check">
								<?php foreach ($mg_job["CHECK"] as $c) {
									$lvl = $c[0] ?? "";
									$ic = $lvl === "fail" ? "fa-circle-xmark icon-red" : ($lvl === "warn" ? "fa-triangle-exclamation icon-orange" : "fa-circle-check icon-green");
									// the result as a word too: the icon alone says nothing to a screen reader
									$word = $lvl === "fail" ? _("Failed:") : ($lvl === "warn" ? _("Warning:") : _("OK:")); ?>
									<li><i aria-hidden="true" class="fas <?= $ic ?>" aria-hidden="true"></i><span class="u-hidden-visually"><?= tohtml($word) ?></span> <?= tohtml($c[1] ?? "") ?></li>
								<?php } ?>
							</ul>
						<?php } ?>

						<?php if ($mg_log !== "") { ?>
							<h2 style="margin-top:18px"><?= tohtml(_("Log")) ?></h2>
							<pre class="mg-pre"><?= tohtml($mg_log) ?></pre>
						<?php } ?>
					</div>
				<?php } ?>
			<?php } ?>
		</div>

		<!-- All migrations -->
		<div class="mg-live" data-mg-live="jobs">
		<?php if (!empty($mg_jobs)) { ?>
			<div class="mg-card">
				<h2><i aria-hidden="true" class="fas fa-list icon-blue"></i> <?= tohtml(_("Migrations")) ?></h2>
				<div class="mg-scroll">
				<table class="mg-table">
					<tr><th><?= tohtml(_("User")) ?></th><th><?= tohtml(_("Server")) ?></th><th><?= tohtml(_("Stage")) ?></th><th><?= tohtml(_("Now")) ?></th><th><?= tohtml(_("Updated")) ?></th></tr>
					<?php foreach ($mg_jobs as $u => $j) { ?>
						<tr>
							<td><a href="/list/migrate/?<?= tohtml(http_build_query(["user" => $u])) ?>"><strong><?= tohtml($u) ?></strong></a></td>
							<td><?= tohtml($j["HOST"] ?? "") ?></td>
							<td><?= $mg_stage_badge($j["STAGE"] ?? "") ?></td>
							<td><?= tohtml(($j["ERROR"] ?? "") !== "" ? $j["ERROR"] : ($j["STEP"] ?? "")) ?></td>
							<td><?= tohtml($mg_when($j["UPDATED"] ?? 0)) ?></td>
						</tr>
					<?php } ?>
				</table>
				</div>
			</div>
		<?php } ?>
		</div>

		<!-- Servers to move to -->
		<div class="mg-card">
			<h2><i aria-hidden="true" class="fas fa-server icon-purple"></i> <?= tohtml(_("Servers")) ?></h2>
			<p class="mg-hint"><?= tohtml(_("Another HestiaCP server with this kit. Its SSH host key is pinned when it is added: compare the fingerprints with the server's own (for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done). Then add this server's key to /root/.ssh/authorized_keys there.")) ?></p>
			<?php if (!empty($mg_hosts["HOSTS"])) { ?>
				<div class="mg-scroll">
				<table class="mg-table">
					<tr><th><?= tohtml(_("Server")) ?></th><th><?= tohtml(_("Port")) ?></th><th><?= tohtml(_("Host key fingerprints")) ?></th><th></th></tr>
					<?php foreach ($mg_hosts["HOSTS"] as $h => $i) { ?>
						<tr>
							<td><strong><?= tohtml($h) ?></strong></td>
							<td><?= tohtml((string) ($i["PORT"] ?? 22)) ?></td>
							<td class="mg-fp"><?= implode("<br>", array_map("tohtml", $i["FINGERPRINTS"] ?? [])) ?></td>
							<td style="text-align:right"><?= $mg_post("delete_host", _("Remove"), "fa-trash icon-red", ["v_host" => $h], _("Remove this server? Users already moved there are not touched.")) ?></td>
						</tr>
					<?php } ?>
				</table>
				</div>
			<?php } ?>
			<form method="post" action="/add/migrate/" class="mg-row" style="margin-top:14px">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="add_host">
				<label><?= tohtml(_("Server")) ?><input class="form-control" name="v_host" placeholder="new.example.com" required></label>
				<label><?= tohtml(_("SSH port")) ?><input class="form-control" name="v_port" value="22" size="6" inputmode="numeric"></label>
				<button type="submit" class="button button-secondary"><i aria-hidden="true" class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add server")) ?></button>
			</form>
			<?php if (!empty($mg_hosts["KEY"])) { ?>
				<p class="mg-hint" id="mg-key-l" style="margin-top:14px"><?= tohtml(_("This server's migration key (one line, for /root/.ssh/authorized_keys on the other server):")) ?></p>
				<textarea class="form-control mg-key" readonly onclick="this.select()" aria-labelledby="mg-key-l"><?= tohtml($mg_hosts["KEY"]) ?></textarea>
			<?php } ?>
		</div>

	</div>
</div>
<?php if ($mg_running) { ?>
<script>
	(function () {
		// Follow a running migration by refreshing only the parts that show it: reloading the page would wipe a form being filled in
		var say = document.getElementById("mg-say");
		function state(doc) {
			var s = doc.querySelector("[data-mg-say]");
			return s ? s.textContent.replace(/\s+/g, " ").trim() : "";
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
					document.querySelectorAll("[data-mg-live]").forEach(function (el) {
						var now = doc.querySelector('[data-mg-live="' + el.getAttribute("data-mg-live") + '"]');
						if (!now) { found = false; return; }
						if (now.innerHTML === el.innerHTML) { return; }
						// a part is left alone while a control in it has the focus, and done on a later round
						var at = document.activeElement;
						if (el.contains(at) && !at.matches(".mg-pre")) { waiting = true; return; }
						var log = el.querySelector(".mg-pre"), end = log && log.scrollHeight - log.scrollTop - log.clientHeight < 4, top = log ? log.scrollTop : 0;
						el.innerHTML = now.innerHTML;
						// the log stays where it was read, or on its last lines if it showed those
						log = el.querySelector(".mg-pre");
						if (log) { log.scrollTop = end ? log.scrollHeight : top; }
					});
					var is = state(doc);
					if (is !== said) { say.textContent = is; said = is; }
					if (found && (waiting || doc.querySelector("[data-mg-follow]"))) { setTimeout(tick, 10000); }
				})
				.catch(function () { setTimeout(tick, 10000); });
		}
		setTimeout(tick, 10000);
	})();
</script>
<?php } ?>
