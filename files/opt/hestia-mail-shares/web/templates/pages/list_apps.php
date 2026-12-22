<style>
	/* Apps page (HestiaCP kit): cards, forms and logs */
	.ap-wrap { padding: 20px; display: grid; gap: 18px; --ap-muted: var(--color-text-heading); }
	/* Secondary text: a softer colour mixed from the theme's own, so it stays readable in the light and the dark themes */
	@supports (color: color-mix(in srgb, red, blue)) { .ap-wrap { --ap-muted: color-mix(in srgb, var(--color-text-heading) 80%, var(--color-background)); } }
	.ap-card { min-width: 0; padding: 16px 18px; border: 1px solid rgb(128 128 128 / 28%); border-radius: 8px; }
	.ap-card h2 { margin: 0 0 12px; font-size: 1.05rem; }
	.ap-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 16px; }
	.ap-head .ap-name { font-size: 1.2rem; font-weight: 600; }
	.ap-state { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 16px; }
	.ap-facts { display: flex; flex-wrap: wrap; gap: 6px 18px; margin-top: 10px; font-size: 0.85rem; color: var(--ap-muted); }
	.ap-facts i { margin-right: 5px; opacity: 0.7; }
	/* The state colour is on the border and the icon; the word keeps the text colour, which is readable in every theme */
	.ap-badge { display: inline-block; padding: 1px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; color: var(--color-text-heading); border: 1px solid rgb(128 128 128 / 40%); white-space: nowrap; }
	.ap-badge.is-on { border-color: var(--icon-color-green, #2f9e44); }
	.ap-badge.is-on i { color: var(--icon-color-green, #2f9e44); }
	.ap-badge.is-off { color: var(--ap-muted); }
	.ap-badge.is-bad { border-color: var(--alert-danger-color, #d33); }
	.ap-badge.is-bad i { color: var(--alert-danger-color, #d33); }
	.ap-badge.is-busy { border-color: #c99a2e; }
	.ap-badge.is-busy i { color: #c99a2e; }
	.ap-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
	.ap-actions form { margin: 0; }
	.ap-grid { display: grid; gap: 12px 16px; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }
	.ap-grid .form-control, .ap-grid .form-select { width: 100%; box-sizing: border-box; }
	.ap-hint { font-size: 0.8rem; color: var(--ap-muted); margin-top: 4px; }
	.ap-pre { color: var(--color-text-heading); margin: 0; padding: 12px; max-height: 420px; overflow: auto; font-size: 0.78rem; line-height: 1.45; border-radius: 6px; background: rgb(128 128 128 / 10%); white-space: pre-wrap; word-break: break-word; }
	.ap-table { width: 100%; border-collapse: collapse; }
	.ap-table th, .ap-table td { text-align: left; padding: 9px 10px; border-bottom: 1px solid rgb(128 128 128 / 20%); vertical-align: middle; }
	.ap-table th { font-size: 0.8rem; color: var(--ap-muted); font-weight: 600; }
	.ap-table td:last-child { text-align: right; }
	.ap-env { width: 100%; min-height: 160px; box-sizing: border-box; font-family: monospace; font-size: 0.85rem; }
	.ap-details > summary { cursor: pointer; font-weight: 600; }
	/* The panel removes the browser's own marker: draw one, so it shows that the line opens and whether it is open */
	.ap-details > summary::before { content: ""; display: inline-block; width: 6px; height: 6px; margin: 0 10px 2px 2px; border-right: 2px solid currentcolor; border-bottom: 2px solid currentcolor; transform: rotate(-45deg); }
	.ap-details[open] > summary::before { transform: rotate(45deg); }
	/* A wide table scrolls sideways on a narrow screen, so no column has to be hidden */
	.ap-scroll { overflow-x: auto; }
</style>
<?php
	$ap_post = function ($action, $label, $icon, $extra = [], $confirm = "", $class = "button button-secondary") use ($ap_domain) {
		$c = $confirm !== "" ? ' onsubmit="return confirm(this.dataset.confirm)" data-confirm="' . tohtml($confirm) . '"' : "";
		$h = '<form method="post" action="/add/apps/"' . $c . '><input type="hidden" name="token" value="' . tohtml($_SESSION["token"]) . '">'
			. '<input type="hidden" name="action" value="' . tohtml($action) . '"><input type="hidden" name="v_domain" value="' . tohtml($ap_domain) . '">';
		foreach ($extra as $k => $v) {
			$h .= '<input type="hidden" name="' . tohtml($k) . '" value="' . tohtml($v) . '">';
		}
		return $h . '<button type="submit" class="' . $class . '"><i aria-hidden="true" class="fas ' . $icon . '"></i>' . tohtml($label) . '</button></form>';
	};
	$ap_state_badge = function ($state, $result = "") {
		if ($state === "active") { return '<span class="ap-badge is-on"><i aria-hidden="true" class="fas fa-circle-play"></i> ' . tohtml(_("Running")) . '</span>'; }
		if ($state === "activating" || $state === "reloading") { return '<span class="ap-badge is-busy"><i aria-hidden="true" class="fas fa-hourglass-half"></i> ' . tohtml(_("Starting")) . '</span>'; }
		if ($state === "failed") { return '<span class="ap-badge is-bad"><i aria-hidden="true" class="fas fa-triangle-exclamation"></i> ' . tohtml(_("Failed")) . '</span>'; }
		return '<span class="ap-badge is-off"><i aria-hidden="true" class="fas fa-circle-stop"></i> ' . tohtml(_("Stopped")) . '</span>';
	};
	$ap_rt_name = ["node" => "Node.js", "python" => "Python", "go" => "Go", "rust" => "Rust", "custom" => _("Other")];
	$ap_rt_icon = ["node" => "fa-brands fa-node-js icon-green", "python" => "fa-brands fa-python icon-blue", "go" => "fa-brands fa-golang icon-blue", "rust" => "fa-brands fa-rust icon-orange", "custom" => "fa-solid fa-gears icon-purple"];
?>

<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<a class="button button-secondary button-back js-button-back" href="<?= $ap_domain !== "" ? "/list/apps/" : "/list/web/" ?>">
				<i aria-hidden="true" class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
			</a>
			<?php if ($ap_domain !== "" && $ap_app) { ?>
				<a class="button button-secondary" href="/list/apps/?<?= tohtml(http_build_query(["domain" => $ap_domain])) ?>">
					<i aria-hidden="true" class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
				</a>
			<?php } ?>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container">
	<h1 class="u-text-center u-hide-desktop u-mt20 u-pr30 u-mb20 u-pl30"><?= tohtml(_("Apps")) ?></h1>
	<div class="ap-wrap">

	<?php if ($ap_domain === "") { ?>
		<!-- All the user's web domains and their apps -->
		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-cubes icon-orange"></i> <?= tohtml(_("Apps of your web domains")) ?></h2>
			<p class="ap-hint" style="margin:0 0 10px"><?= tohtml(_("A Node.js, Python, Go, Rust or other program behind a web domain: it runs as its own service (restarted when it stops, started at boot), on a local port nginx sends the domain's visitors to.")) ?></p>
			<div class="ap-scroll">
			<table class="ap-table">
				<tr><th><?= tohtml(_("Domain")) ?></th><th><?= tohtml(_("App")) ?></th><th><?= tohtml(_("Port")) ?></th><th><?= tohtml(_("Memory")) ?></th><th></th></tr>
				<?php foreach ($ap_webs as $ap_d => $ap_w) { $ap_r = $ap_list[$ap_d] ?? null; ?>
					<tr>
						<td><strong><?= tohtml($ap_d) ?></strong></td>
						<td>
							<?php if ($ap_r) { ?>
								<i aria-hidden="true" class="<?= $ap_rt_icon[$ap_r["RUNTIME"]] ?? "" ?>"></i> <?= tohtml(($ap_rt_name[$ap_r["RUNTIME"]] ?? $ap_r["RUNTIME"]) . " " . ($ap_r["VERSION"] === "system" ? "" : $ap_r["VERSION"])) ?>
								&nbsp;<?= $ap_state_badge($ap_r["STATE"] ?? "") ?>
							<?php } else { ?>
								<span style="color:var(--ap-muted)"><?= tohtml(_("none")) ?></span>
							<?php } ?>
						</td>
						<td><?= $ap_r ? tohtml($ap_r["PORT"]) : "" ?></td>
						<td><?= $ap_r && ($ap_r["MEMORY_MB"] ?? "") !== "" ? tohtml($ap_r["MEMORY_MB"] . " / " . $ap_r["MEMORY"] . " MB") : "" ?></td>
						<td>
							<a class="button button-secondary" href="/list/apps/?<?= tohtml(http_build_query(["domain" => $ap_d])) ?>">
								<i aria-hidden="true" class="fas <?= $ap_r ? "fa-sliders icon-blue" : "fa-circle-plus icon-green" ?>"></i><?= tohtml($ap_r ? _("Manage") : _("Add app")) ?>
							</a>
						</td>
					</tr>
				<?php } ?>
				<?php if (empty($ap_webs)) { ?><tr><td colspan="5" class="ap-hint"><?= tohtml(_("No web domains yet: add one under WEB first.")) ?></td></tr><?php } ?>
			</table>
			</div>
		</div>

		<?php if ($ap_admin) { ?>
			<div class="ap-card">
				<h2><i aria-hidden="true" class="fas fa-layer-group icon-blue"></i> <?= tohtml(_("Runtimes")) ?></h2>
				<div class="ap-grid">
					<div>
						<strong><i aria-hidden="true" class="fa-brands fa-node-js icon-green"></i> Node.js</strong>
						<table class="ap-table">
							<?php foreach ((array) $ap_runtimes["node"] as $ap_k => $ap_v) { ?>
								<tr><td><?= tohtml($ap_k === "system" ? _("System") : $ap_k) ?></td><td><?= tohtml("v" . $ap_v) ?></td>
									<td><?php if ($ap_k !== "system") { ?><?= $ap_post("node_delete", _("Remove"), "fa-trash icon-red", ["v_major" => (string) $ap_k], sprintf(_("Remove Node.js %s? Refused while an app uses it."), $ap_k)) ?><?php } ?></td></tr>
							<?php } ?>
						</table>
						<form method="post" action="/add/apps/" style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
							<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
							<input type="hidden" name="action" value="node_add">
							<select class="form-select" name="v_major" style="width:auto" aria-label="<?= tohtml(_("Node.js version")) ?>">
								<?php foreach (["24", "22", "20", "18"] as $ap_m) { ?><option value="<?= $ap_m ?>"><?= tohtml(sprintf(_("Node.js %s (LTS)"), $ap_m)) ?></option><?php } ?>
								<option value="25"><?= tohtml(_("Node.js 25 (current)")) ?></option>
							</select>
							<button type="submit" class="button"><i aria-hidden="true" class="fas fa-download icon-green"></i><?= tohtml(_("Install / update")) ?></button>
						</form>
						<p class="ap-hint"><?= tohtml(_("From nodejs.org, checked against its SHA-256 sums, in /opt/hestia-runtimes/node. Installing again updates to the newest release of that version and restarts its apps.")) ?></p>
					</div>
					<div>
						<strong><i aria-hidden="true" class="fa-brands fa-python icon-blue"></i> Python</strong>
						<table class="ap-table">
							<?php foreach ((array) $ap_runtimes["python"] as $ap_k => $ap_v) { ?>
								<tr><td><?= tohtml($ap_k === "system" ? _("System") : $ap_k) ?></td><td><?= tohtml($ap_v) ?></td><td></td></tr>
							<?php } ?>
						</table>
						<p class="ap-hint"><?= tohtml(_("The python3.X installed on the server (with venv). More come from the system's packages (python3.X and python3.X-venv).")) ?></p>
					</div>
					<div>
						<strong><i aria-hidden="true" class="fa-brands fa-golang icon-blue"></i> Go</strong>
						<table class="ap-table">
							<?php foreach ((array) ($ap_runtimes["go"] ?? []) as $ap_k => $ap_v) { ?>
								<tr><td><?= tohtml($ap_k === "system" ? _("System") : $ap_k) ?></td><td><?= tohtml($ap_v) ?></td>
									<td><?php if ($ap_k !== "system") { ?><?= $ap_post("go_delete", _("Remove"), "fa-trash icon-red", ["v_major" => (string) $ap_k], sprintf(_("Remove Go %s? Refused while an app uses it."), $ap_k)) ?><?php } ?></td></tr>
							<?php } ?>
							<?php if (empty($ap_runtimes["go"])) { ?><tr><td colspan="3" class="ap-hint"><?= tohtml(_("None yet: install one.")) ?></td></tr><?php } ?>
						</table>
						<form method="post" action="/add/apps/" style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
							<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
							<input type="hidden" name="action" value="go_add">
							<select class="form-select" name="v_major" style="width:auto" aria-label="<?= tohtml(_("Go version")) ?>">
								<?php foreach (["1.25", "1.24"] as $ap_m) { ?><option value="<?= $ap_m ?>"><?= tohtml(sprintf(_("Go %s"), $ap_m)) ?></option><?php } ?>
							</select>
							<button type="submit" class="button"><i aria-hidden="true" class="fas fa-download icon-green"></i><?= tohtml(_("Install / update")) ?></button>
						</form>
						<p class="ap-hint"><?= tohtml(_("From go.dev, checked against its SHA-256 sum, in /opt/hestia-runtimes/go. Installing again updates to the newest patch release; apps use it at their next deploy (it builds them).")) ?></p>
					</div>
					<div>
						<strong><i aria-hidden="true" class="fa-brands fa-rust icon-orange"></i> Rust</strong>
						<table class="ap-table">
							<?php foreach ((array) ($ap_runtimes["rust"] ?? []) as $ap_k => $ap_v) { ?>
								<tr><td><?= tohtml($ap_k === "system" ? _("System") : $ap_k) ?></td><td><?= tohtml($ap_v) ?></td>
									<td><?php if ($ap_k !== "system") { ?><?= $ap_post("rust_delete", _("Remove"), "fa-trash icon-red", ["v_major" => (string) $ap_k], sprintf(_("Remove Rust %s? Refused while an app uses it."), $ap_k)) ?><?php } ?></td></tr>
							<?php } ?>
							<?php if (empty($ap_runtimes["rust"])) { ?><tr><td colspan="3" class="ap-hint"><?= tohtml(_("None yet: install one.")) ?></td></tr><?php } ?>
						</table>
						<form method="post" action="/add/apps/" style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
							<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
							<input type="hidden" name="action" value="rust_add">
							<select class="form-select" name="v_major" style="width:auto" aria-label="<?= tohtml(_("Rust version")) ?>">
								<option value="stable"><?= tohtml(_("Newest stable")) ?></option>
								<?php foreach (["1.100", "1.99"] as $ap_m) { ?><option value="<?= $ap_m ?>"><?= tohtml(sprintf(_("Rust %s"), $ap_m)) ?></option><?php } ?>
							</select>
							<button type="submit" class="button"><i aria-hidden="true" class="fas fa-download icon-green"></i><?= tohtml(_("Install / update")) ?></button>
						</form>
						<p class="ap-hint"><?= tohtml(_("From rust-lang.org, checked against its SHA-256 sums, in /opt/hestia-runtimes/rust. It takes a minute or two. Apps use it at their next deploy (it builds them).")) ?></p>
					</div>
				</div>
			</div>
		<?php } ?>

	<?php } elseif (!$ap_app) { ?>
		<!-- A domain without an app: make one -->
		<?php $ap_new = is_array($ap_kept["set"] ?? null) ? $ap_kept["set"] : []; // what a refused form held ?>
		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-circle-plus icon-green"></i> <?= tohtml(sprintf(_("Add an app to %s"), $ap_domain)) ?></h2>
			<form method="post" action="/add/apps/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="create">
				<input type="hidden" name="v_domain" value="<?= tohtml($ap_domain) ?>">
				<div class="ap-grid">
					<div>
						<label class="form-label" for="ap_runtime"><?= tohtml(_("Runtime")) ?></label>
						<select class="form-select" name="v_runtime" id="ap_runtime">
							<option value="node">Node.js</option>
							<option value="python"<?= ($ap_new["RUNTIME"] ?? "") === "python" ? " selected" : "" ?>>Python</option>
							<option value="go"<?= ($ap_new["RUNTIME"] ?? "") === "go" ? " selected" : "" ?>>Go</option>
							<option value="rust"<?= ($ap_new["RUNTIME"] ?? "") === "rust" ? " selected" : "" ?>>Rust</option>
							<option value="custom"<?= ($ap_new["RUNTIME"] ?? "") === "custom" ? " selected" : "" ?>><?= tohtml(_("Other (any command)")) ?></option>
						</select>
					</div>
					<div>
						<label class="form-label" for="ap_version"><?= tohtml(_("Version")) ?></label>
						<select class="form-select" name="v_version" id="ap_version"></select>
					</div>
					<div>
						<label class="form-label" for="ap_root"><?= tohtml(_("Folder")) ?></label>
						<input class="form-control" name="v_root" id="ap_root" value="<?= tohtml((string) ($ap_new["ROOT"] ?? "")) ?>" placeholder="<?= tohtml("~/web/" . $ap_domain . "/app") ?>">
						<div class="ap-hint"><?= tohtml(_("Empty: web/DOMAIN/app in your home. The app can write here only.")) ?></div>
					</div>
					<div>
						<label class="form-label" for="ap_start"><?= tohtml(_("Start command")) ?></label>
						<input class="form-control" name="v_start" id="ap_start" value="<?= tohtml((string) ($ap_new["START"] ?? "")) ?>">
						<div class="ap-hint"><?= tohtml(_("Must listen on 127.0.0.1 and the port in \$PORT.")) ?></div>
					</div>
				</div>
				<div class="ap-actions"><button type="submit" class="button"><i aria-hidden="true" class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add app")) ?></button></div>
				<p class="ap-hint"><?= tohtml(_("The domain's proxy template becomes hestia-app, which sends its visitors to the app (SSL and Let's Encrypt keep working). Removing the app gives the domain its template back. To send it only some paths (like /api/) and keep the site, choose that in the app's settings.")) ?></p>
			</form>
		</div>
		<script>
			(function () {
				var versions = <?= json_encode(["node" => array_keys((array) $ap_runtimes["node"]), "python" => array_keys((array) $ap_runtimes["python"]), "go" => array_keys((array) ($ap_runtimes["go"] ?? [])), "rust" => array_keys((array) ($ap_runtimes["rust"] ?? [])), "custom" => []]) ?>;
				var full = <?= json_encode($ap_runtimes) ?>;
				var starts = {node: "npm start", python: "gunicorn app:app --bind 127.0.0.1:$PORT", go: "./server", rust: "./target/release/server", custom: ""};
				var rt = document.getElementById("ap_runtime"), ver = document.getElementById("ap_version"), start = document.getElementById("ap_start");
				var was = "", want = <?= json_encode((string) ($ap_new["VERSION"] ?? ""), JSON_HEX_TAG | JSON_HEX_AMP) ?>;
				function fill() {
					ver.innerHTML = "";
					var list = versions[rt.value] || [];
					if (!list.length) { var o = new Option(<?= json_encode(_("(not used)")) ?>, "system"); ver.add(o); ver.disabled = true; }
					else { ver.disabled = false; list.forEach(function (k) { var v = (full[rt.value] || {})[k] || ""; ver.add(new Option((k === "system" ? <?= json_encode(_("System")) ?> + " " : k + " — ") + v, k)); }); }
					// a start command the user typed stays: only the default of the runtime chosen before is replaced
					if (start.value === "" || start.value === was) { start.value = starts[rt.value]; }
					was = starts[rt.value];
					start.placeholder = rt.value === "custom" ? "./myserver --port $PORT" : "";
				}
				rt.addEventListener("change", fill);
				fill();
				if (want !== "" && (versions[rt.value] || []).map(String).indexOf(want) !== -1) { ver.value = want; }
			})();
		</script>

	<?php } else {
		$ap_rt = $ap_app["RUNTIME"];
		$ap_deploying = ($ap_app["DEPLOYING"] ?? "") === "yes";
		$ap_url = (($ap_app["SSL"] ?? "") === "yes" ? "https://" : "http://") . $ap_domain . "/";
		// The forms show what a refused save held; everything else shows what is stored
		$ap_set = array_merge($ap_app, is_array($ap_kept["set"] ?? null) ? $ap_kept["set"] : []);
	?>
		<!-- Changes of state are said here for screen readers; marked while a deploy is being followed -->
		<div id="ap-say" class="u-hidden-visually" role="status"<?= $ap_deploying ? " data-ap-follow" : "" ?>></div>
		<!-- One app -->
		<div class="ap-card">
			<div class="ap-head">
				<i aria-hidden="true" class="<?= $ap_rt_icon[$ap_rt] ?? "" ?>" style="font-size:1.6rem"></i>
				<span class="ap-name"><?= tohtml($ap_domain) ?></span>
				<span class="ap-state" data-ap-live="state">
				<?= $ap_state_badge($ap_app["STATE"] ?? "") ?>
				<?php if ($ap_deploying) { ?><span class="ap-badge is-busy"><i aria-hidden="true" class="fas fa-spinner fa-spin"></i> <?= tohtml(_("Deploying")) ?></span><?php } ?>
				<?php if (($ap_app["SUSPENDED"] ?? "") === "yes") { ?><span class="ap-badge is-bad" title="<?= tohtml(_("Stopped while the web domain is suspended; started again when it is unsuspended, if it was running.")) ?>"><i aria-hidden="true" class="fas fa-pause"></i> <?= tohtml(_("Domain suspended")) ?></span><?php } ?>
				<?php if (($ap_app["STATE"] ?? "") === "active" && ($ap_app["LISTENING"] ?? "") !== "yes") { ?>
					<span class="ap-badge is-bad" title="<?= tohtml(_("The app runs but doesn't listen on 127.0.0.1 and its \$PORT: visitors get an error.")) ?>"><i aria-hidden="true" class="fas fa-plug-circle-xmark"></i> <?= tohtml(sprintf(_("not listening on %s"), $ap_app["PORT"])) ?></span>
				<?php } ?>
				</span>
				<a href="<?= tohtml($ap_url) ?>" target="_blank" rel="noopener" style="margin-left:auto"><i aria-hidden="true" class="fas fa-arrow-up-right-from-square"></i> <?= tohtml($ap_url) ?></a>
			</div>
			<div class="ap-facts" data-ap-live="facts">
				<span><i aria-hidden="true" class="fas fa-code"></i><?= tohtml(($ap_rt_name[$ap_rt] ?? $ap_rt) . " " . ($ap_app["VERSION"] === "system" ? _("(system)") : $ap_app["VERSION"])) ?></span>
				<span><i aria-hidden="true" class="fas fa-ethernet"></i><?= tohtml(sprintf(_("port %s"), $ap_app["PORT"])) ?></span>
				<?php if (($ap_app["STATE"] ?? "") === "active") { ?>
					<span><i aria-hidden="true" class="fas fa-memory"></i><?= tohtml(sprintf(_("%s of %s MB"), $ap_app["MEMORY_MB"] !== "" ? $ap_app["MEMORY_MB"] : "?", $ap_app["MEMORY"])) ?></span>
					<span><i aria-hidden="true" class="fas fa-clock"></i><?= tohtml(sprintf(_("since %s"), $ap_app["SINCE"])) ?></span>
					<span><i aria-hidden="true" class="fas fa-hashtag"></i><?= tohtml(sprintf(_("PID %s"), $ap_app["PID"])) ?></span>
				<?php } ?>
				<span><i aria-hidden="true" class="fas fa-rotate"></i><?= tohtml(sprintf(_("%s restarts"), $ap_app["RESTARTS"])) ?></span>
				<span><i aria-hidden="true" class="fas fa-power-off"></i><?= tohtml(($ap_app["BOOT"] ?? "") === "yes" ? _("starts at boot") : _("not started at boot")) ?></span>
				<?php if (($ap_app["DEPLOYED"] ?? "") !== "") { ?><span><i aria-hidden="true" class="fas fa-rocket"></i><?= tohtml(sprintf(_("deployed %s: %s"), date("Y-m-d H:i", (int) $ap_app["DEPLOYED"]), $ap_app["DEPLOY_RESULT"] ?? "")) ?></span><?php } ?>
			</div>
			<div class="ap-actions" data-ap-live="actions">
				<?= $ap_post("deploy", _("Deploy"), "fa-rocket icon-orange", [], "", "button") ?>
				<?php if (($ap_app["STATE"] ?? "") === "active") { ?>
					<?= $ap_post("state", _("Restart"), "fa-arrows-rotate icon-blue", ["v_state" => "restart"]) ?>
					<?= $ap_post("state", _("Stop"), "fa-stop icon-red", ["v_state" => "stop"], sprintf(_("Stop the app of %s? It stays stopped, also after a reboot, until it is started."), $ap_domain)) ?>
				<?php } else { ?>
					<?= $ap_post("state", _("Start"), "fa-play icon-green", ["v_state" => "start"]) ?>
				<?php } ?>
			</div>
			<p class="ap-hint"><?= tohtml(_("Deploy: pulls the Git repository (when set), installs the dependencies (npm ci, yarn, pnpm, pip in .venv, go mod download, or cargo fetch), runs the build command, and restarts, as you, in the background.")) ?></p>
		</div>

		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-sliders icon-blue"></i> <?= tohtml(_("Settings")) ?></h2>
			<form method="post" action="/add/apps/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="settings">
				<input type="hidden" name="v_domain" value="<?= tohtml($ap_domain) ?>">
				<div class="ap-grid">
					<?php if ($ap_rt !== "custom") { ?>
						<div>
							<label class="form-label" for="ap_v"><?= tohtml(sprintf(_("%s version"), $ap_rt_name[$ap_rt])) ?></label>
							<select class="form-select" name="v_version" id="ap_v">
								<?php foreach ((array) $ap_runtimes[$ap_rt] as $ap_k => $ap_v) { ?>
									<option value="<?= tohtml((string) $ap_k) ?>"<?= (string) $ap_k === $ap_set["VERSION"] ? " selected" : "" ?>><?= tohtml(($ap_k === "system" ? _("System") . " " : $ap_k . " — ") . $ap_v) ?></option>
								<?php } ?>
							</select>
						</div>
					<?php } ?>
					<div>
						<label class="form-label" for="ap_s"><?= tohtml(_("Start command")) ?></label>
						<input class="form-control" name="v_start" id="ap_s" value="<?= tohtml($ap_set["START"]) ?>">
						<div class="ap-hint"><?= tohtml(sprintf(_("Listen on 127.0.0.1 and \$PORT (%s)."), $ap_app["PORT"])) ?><?php if ($ap_rt === "rust") { ?> <?= tohtml(_("The program is ./target/release/ and the package's name in Cargo.toml.")) ?><?php } ?></div>
					</div>
					<div>
						<label class="form-label" for="ap_r"><?= tohtml(_("Folder")) ?></label>
						<input class="form-control" name="v_root" id="ap_r" value="<?= tohtml($ap_set["ROOT"]) ?>">
					</div>
					<div>
						<?php $ap_inst = $ap_set["INSTALL"] ?? "auto"; $ap_custom = !in_array($ap_inst, ["", "auto", "none"], true); ?>
						<label class="form-label" for="ap_i"><?= tohtml(_("Install dependencies")) ?></label>
						<select class="form-select" name="v_install" id="ap_i" onchange="document.getElementById('ap_ic').style.display=this.value==='custom'?'':'none'">
							<option value="auto"<?= !$ap_custom && $ap_inst !== "none" ? " selected" : "" ?>><?= tohtml($ap_rt === "python" ? _("Automatic (.venv and pip)") : ($ap_rt === "node" ? _("Automatic (npm, yarn or pnpm, by lockfile)") : ($ap_rt === "go" ? _("Automatic (go mod download)") : ($ap_rt === "rust" ? _("Automatic (cargo fetch)") : _("Automatic (nothing for this runtime)"))))) ?></option>
							<option value="none"<?= $ap_inst === "none" ? " selected" : "" ?>><?= tohtml(_("None")) ?></option>
							<option value="custom"<?= $ap_custom ? " selected" : "" ?>><?= tohtml(_("A command of my own")) ?></option>
						</select>
						<input class="form-control" name="v_install_cmd" id="ap_ic" style="margin-top:6px;<?= $ap_custom ? "" : "display:none" ?>" value="<?= tohtml($ap_custom ? $ap_inst : "") ?>" placeholder="make deps" aria-label="<?= tohtml(_("Command that installs the dependencies")) ?>">
					</div>
					<div>
						<label class="form-label" for="ap_b"><?= tohtml(_("Build command")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span></label>
						<input class="form-control" name="v_build" id="ap_b" value="<?= tohtml($ap_set["BUILD"] ?? "") ?>" placeholder="<?= ["go" => "go build -o server .", "rust" => "cargo build --release"][$ap_rt] ?? "npm run build" ?>">
					</div>
					<div>
						<label class="form-label" for="ap_m"><?= tohtml(_("Memory limit (MB)")) ?></label>
						<input class="form-control" name="v_memory" id="ap_m" type="number" min="64" max="16384" value="<?= tohtml($ap_set["MEMORY"] ?? "512") ?>">
					</div>
					<div>
						<label class="form-label" for="ap_g"><?= tohtml(_("Git repository")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span></label>
						<input class="form-control" name="v_git_url" id="ap_g" value="<?= tohtml($ap_set["GIT_URL"] ?? "") ?>" placeholder="https://github.com/me/app.git">
						<div class="ap-hint"><?= tohtml(_("Deploy clones it into the empty folder, or pulls it (also when the folder is inside the checkout, like repo/backend). Private ones: your SSH key (git@host:path).")) ?></div>
					</div>
					<div>
						<label class="form-label" for="ap_gb"><?= tohtml(_("Branch")) ?></label>
						<input class="form-control" name="v_git_branch" id="ap_gb" value="<?= tohtml($ap_set["GIT_BRANCH"] ?? "main") ?>">
					</div>
					<div>
						<?php $ap_route = ($ap_set["ROUTE"] ?? "all") === "paths" ? "paths" : "all"; ?>
						<label class="form-label" for="ap_rt"><?= tohtml(_("What goes to the app")) ?></label>
						<select class="form-select" name="v_route" id="ap_rt" onchange="document.getElementById('ap_pw').style.display=this.value==='paths'?'':'none'">
							<option value="all"<?= $ap_route === "all" ? " selected" : "" ?>><?= tohtml(_("The whole domain")) ?></option>
							<option value="paths"<?= $ap_route === "paths" ? " selected" : "" ?>><?= tohtml(_("Only the paths listed")) ?></option>
						</select>
						<div id="ap_pw" style="margin-top:6px;<?= $ap_route === "paths" ? "" : "display:none" ?>">
							<textarea class="form-control" name="v_paths" id="ap_p" rows="4" spellcheck="false" placeholder="/api/&#10;=/sitemap.xml" aria-label="<?= tohtml(_("Paths that go to the app")) ?>"><?= tohtml(str_replace(" ", "\n", $ap_set["PATHS"] ?? "")) ?></textarea>
							<div class="ap-hint"><?= tohtml(_("One a line: /api/ is everything under it, =/file.json that path only. The rest stays the domain's own site and template.")) ?></div>
						</div>
					</div>
				</div>
				<div class="ap-actions"><button type="submit" class="button"><i aria-hidden="true" class="fas fa-floppy-disk icon-green"></i><?= tohtml(_("Save")) ?></button></div>
			</form>
		</div>

		<?php
			$ap_can_scale = $ap_rt === "python" && (bool) preg_match('/(^|[\s\/])(uvicorn|gunicorn)(\s|$)/', (string) ($ap_app["START"] ?? ""));
			$ap_scale_on = $ap_can_scale && ($ap_set["SCALE"] ?? "") !== "no";
			$ap_pool_on = ($ap_set["POOL"] ?? "") === "yes";
		?>
		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-gauge-high icon-blue"></i> <?= tohtml(_("Heavy traffic")) ?></h2>
			<p class="ap-hint" style="margin:0 0 12px"><?= tohtml(_("For an app with many visitors at once: more workers while it is busy, and a database pool so thousands of connections share a few real ones.")) ?></p>
			<form method="post" action="/add/apps/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="settings">
				<input type="hidden" name="v_domain" value="<?= tohtml($ap_domain) ?>">
				<div class="ap-grid">
					<div>
						<label class="form-label" for="ap_sc"><?= tohtml(_("Workers follow the load")) ?></label>
						<select class="form-select" name="v_scale" id="ap_sc"<?= $ap_can_scale ? "" : " disabled" ?>>
							<option value="yes"<?= $ap_scale_on ? " selected" : "" ?>><?= tohtml(_("On")) ?></option>
							<option value="no"<?= $ap_scale_on ? "" : " selected" ?>><?= tohtml(_("Off")) ?></option>
						</select>
						<div class="ap-hint">
							<?php if (!$ap_can_scale) { ?>
								<?= tohtml(_("Only for Python apps started with uvicorn or gunicorn: those can add and stop workers while running.")) ?>
							<?php } elseif (($ap_app["WORKERS_NOW"] ?? "") !== "") { ?>
								<?= tohtml(sprintf(_("%s workers running now."), $ap_app["WORKERS_NOW"])) ?>
								<?= tohtml(_("One more when all are busy and the server has CPU to spare; one less after 5 idle minutes.")) ?>
							<?php } else { ?>
								<?= tohtml(_("One more when all are busy and the server has CPU to spare; one less after 5 idle minutes. Turn it off for an app that keeps things in its own memory (each worker has its own).")) ?>
							<?php } ?>
						</div>
					</div>
					<?php if ($ap_can_scale) { ?>
						<div>
							<label class="form-label" for="ap_wn"><?= tohtml(_("Workers: fewest, most, at the start")) ?></label>
							<div style="display:flex;gap:8px">
								<input class="form-control" name="v_workers_min" id="ap_wn" type="number" min="1" max="64" value="<?= tohtml($ap_set["WORKERS_MIN"] ?? "") ?>" placeholder="2" aria-label="<?= tohtml(_("Fewest workers")) ?>">
								<input class="form-control" name="v_workers_max" type="number" min="1" max="64" value="<?= tohtml($ap_set["WORKERS_MAX"] ?? "") ?>" placeholder="<?= tohtml(_("2 per CPU core")) ?>" aria-label="<?= tohtml(_("Most workers")) ?>">
								<input class="form-control" name="v_workers" type="number" min="1" max="64" value="<?= tohtml($ap_set["WORKERS"] ?? "") ?>" placeholder="<?= tohtml(_("the fewest")) ?>" aria-label="<?= tohtml(_("Workers at the start")) ?>">
							</div>
							<div class="ap-hint"><?= tohtml(_("Empty: chosen for you. Each worker needs memory: raise the memory limit above with them.")) ?></div>
						</div>
					<?php } ?>
					<div>
						<label class="form-label" for="ap_po"><?= tohtml(_("Database pool (PostgreSQL)")) ?></label>
						<select class="form-select" name="v_pool" id="ap_po">
							<option value="no"<?= $ap_pool_on ? "" : " selected" ?>><?= tohtml(_("Off")) ?></option>
							<option value="yes"<?= $ap_pool_on ? " selected" : "" ?>><?= tohtml(_("On")) ?></option>
						</select>
						<div class="ap-hint">
							<?php if ($ap_pool_on && ($ap_app["POOL_NOW"] ?? "") !== "") { ?>
								<?= tohtml(sprintf(_("%s real connections now, %s in use, %s waiting."), $ap_app["POOL_NOW"], $ap_app["POOL_IN_USE"] ?? "0", $ap_app["POOL_WAITING"] ?? "0")) ?>
							<?php } ?>
							<?= tohtml(_("Point the app's database address at 127.0.0.1 port 6432 instead of 5432, same name and password (also given to it as DB_POOL_HOST and DB_POOL_PORT). The pool hands a connection out per transaction: an app that keeps session settings or advisory locks between queries can't use it.")) ?>
						</div>
					</div>
					<div>
						<label class="form-label" for="ap_pd"><?= tohtml(_("Database, and its connections: at rest, at most")) ?></label>
						<div style="display:flex;gap:8px">
							<input class="form-control" name="v_pool_db" id="ap_pd" maxlength="63" pattern="[A-Za-z0-9_]*" value="<?= tohtml($ap_set["POOL_DB"] ?? "") ?>" placeholder="<?= tohtml(_("database name")) ?>">
							<input class="form-control" name="v_pool_size" type="number" min="1" max="1000" value="<?= tohtml($ap_set["POOL_SIZE"] ?? "") ?>" placeholder="20" aria-label="<?= tohtml(_("Connections at rest")) ?>" style="max-width:90px">
							<input class="form-control" name="v_pool_max" type="number" min="1" max="1000" value="<?= tohtml($ap_set["POOL_MAX"] ?? "") ?>" placeholder="85" aria-label="<?= tohtml(_("Connections at most")) ?>" style="max-width:90px">
						</div>
						<div class="ap-hint"><?= tohtml(_("It grows while the app waits for a connection and shrinks back after 10 quiet minutes, and always leaves PostgreSQL room for everything else.")) ?></div>
					</div>
				</div>
				<div class="ap-actions"><button type="submit" class="button"><i aria-hidden="true" class="fas fa-floppy-disk icon-green"></i><?= tohtml(_("Save")) ?></button></div>
			</form>
		</div>

		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-bullhorn icon-orange"></i> <?= tohtml(_("Planned server maintenance")) ?></h2>
			<p class="ap-hint" style="margin:0 0 12px"><?= tohtml(_("When the administrator plans a restart or an update of the server: what this app's visitors see, and what the app does before and after.")) ?></p>
			<form method="post" action="/add/apps/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="settings">
				<input type="hidden" name="v_domain" value="<?= tohtml($ap_domain) ?>">
				<?php
					$ap_mn = $ap_set["MAINT_NOTICE"] ?? "auto";
					$ap_how = $ap_app["MAINT_HOW"] ?? "";
					$ap_kind = $ap_app["MAINT_KIND"] ?? "";
				?>
				<div class="ap-grid">
					<div>
						<label class="form-label" for="ap_mn"><?= tohtml(_("Notice to visitors")) ?></label>
						<select class="form-select" name="v_maint_notice" id="ap_mn">
							<option value="auto"<?= $ap_mn === "auto" ? " selected" : "" ?>><?= tohtml(_("Automatic, from the app's build")) ?></option>
							<option value="bar"<?= $ap_mn === "bar" ? " selected" : "" ?>><?= tohtml(_("HestiaCP's bar on the app's pages")) ?></option>
							<option value="own"<?= $ap_mn === "own" ? " selected" : "" ?>><?= tohtml(_("My app shows it")) ?></option>
							<option value="off"<?= $ap_mn === "off" ? " selected" : "" ?>><?= tohtml(_("None")) ?></option>
						</select>
						<div class="ap-hint">
							<?php if ($ap_kind !== "") { ?>
								<?= tohtml(sprintf(_("Seen as: %s app."), $ap_kind)) ?>
								<?= tohtml(["template" => sprintf(_("The notice script is in its built page (%s)."), $ap_app["MAINT_PAGE"] ?? ""),
									"bar" => _("Gets HestiaCP's bar on its pages."), "none" => _("Shows no notice (no HTML pages, or your choice).")][$ap_how] ?? "") ?>
								<?php if (($ap_app["MAINT_COMPONENT"] ?? "") !== "") { ?><?= tohtml(sprintf(_("A ready-made component is in %s/ for your own look."), $ap_app["MAINT_COMPONENT"])) ?><?php } ?>
							<?php } else { ?>
								<?= tohtml(_("Looked at on the next deploy, or when you save this.")) ?>
							<?php } ?>
						</div>
					</div>
					<div>
						<label class="form-label" for="ap_mb"><?= tohtml(_("Before (5 minutes ahead)")) ?></label>
						<input class="form-control" name="v_maint_before" id="ap_mb" value="<?= tohtml($ap_set["MAINT_BEFORE"] ?? "") ?>" placeholder="npm run drain">
						<div class="ap-hint"><?= tohtml(_("Run as you, in the app's folder, up to 3 minutes. Empty for nothing.")) ?></div>
					</div>
					<div>
						<label class="form-label" for="ap_ma"><?= tohtml(_("After (once the server is back)")) ?></label>
						<input class="form-control" name="v_maint_after" id="ap_ma" value="<?= tohtml($ap_set["MAINT_AFTER"] ?? "") ?>" placeholder="curl -fsS http://127.0.0.1:$PORT/health">
						<div class="ap-hint"><?= tohtml(_("If the app isn't running again by then, it is started once more and you are told.")) ?></div>
					</div>
				</div>
				<div class="ap-actions"><button type="submit" class="button"><i aria-hidden="true" class="fas fa-floppy-disk icon-green"></i><?= tohtml(_("Save")) ?></button></div>
			</form>
			<?php if (($ap_app["MAINT_LOG"] ?? "") !== "") { ?>
				<details class="ap-details" style="margin-top:12px">
					<summary><?= tohtml(_("Last run of these commands")) ?></summary>
					<pre class="ap-pre" style="margin-top:10px"><?= tohtml($ap_app["MAINT_LOG"]) ?></pre>
				</details>
			<?php } ?>
		</div>

		<div class="ap-card">
			<h2 id="ap_env_h"><i aria-hidden="true" class="fas fa-key icon-orange"></i> <?= tohtml(_("Environment variables")) ?></h2>
			<form method="post" action="/add/apps/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="env">
				<input type="hidden" name="v_domain" value="<?= tohtml($ap_domain) ?>">
				<textarea class="form-control ap-env" name="v_env" spellcheck="false" aria-labelledby="ap_env_h" aria-describedby="ap_env_d" placeholder="DATABASE_URL=postgres://...&#10;SECRET_KEY=..."><?= tohtml(is_string($ap_kept["env"] ?? null) ? $ap_kept["env"] : ($ap_app["ENV"] ?? "")) ?></textarea>
				<div class="ap-hint" id="ap_env_d"><?= tohtml(_("NAME=value, one a line. Kept on the server for the app only (not in its folder); saving restarts it. PORT, HOST, PATH, HOME, VIRTUAL_ENV and HESTIA_MAINTENANCE_FILE are set for it.")) ?></div>
				<div class="ap-actions"><button type="submit" class="button"><i aria-hidden="true" class="fas fa-floppy-disk icon-green"></i><?= tohtml(_("Save variables")) ?></button></div>
			</form>
		</div>

		<div class="ap-card">
			<details class="ap-details"<?= $ap_deploying || ($ap_app["DEPLOY_RESULT"] ?? "") === "failed" ? " open" : "" ?>>
				<summary data-ap-live="deploy-title"><i aria-hidden="true" class="fas fa-rocket icon-orange"></i> <?= tohtml(_("Last deploy")) ?> <?= ($ap_app["DEPLOY_RESULT"] ?? "") === "failed" ? '<span class="ap-badge is-bad">' . tohtml(_("failed")) . '</span>' : "" ?></summary>
				<pre class="ap-pre" style="margin-top:10px" data-ap-live="deploy-log"><?= tohtml(($ap_app["DEPLOY_LOG"] ?? "") !== "" ? $ap_app["DEPLOY_LOG"] : _("Not deployed yet.")) ?></pre>
			</details>
		</div>

		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-terminal icon-purple"></i> <?= tohtml(_("Log")) ?> <span class="ap-hint">(<?= tohtml(_("the last 200 lines; Refresh for new ones")) ?>)</span></h2>
			<pre class="ap-pre" id="ap_log" data-ap-live="log"><?= tohtml($ap_log !== "" ? $ap_log : _("Nothing yet.")) ?></pre>
			<script>(function(){var p=document.getElementById("ap_log"); if(p){p.scrollTop=p.scrollHeight;}})();</script>
		</div>

		<div class="ap-card">
			<h2><i aria-hidden="true" class="fas fa-trash icon-red"></i> <?= tohtml(_("Remove the app")) ?></h2>
			<p class="ap-hint" style="margin:0 0 10px"><?= tohtml(_("Stops it and removes its service, settings and variables; the domain gets its proxy template back. Its folder and files stay.")) ?></p>
			<?= $ap_post("delete", _("Remove app"), "fa-trash icon-red", [], sprintf(_("Remove the app of %s? Its files are kept."), $ap_domain)) ?>
		</div>

		<?php if ($ap_deploying) { ?>
		<script>
			(function () {
				// Follow the deploy by refreshing only the parts that show it: reloading the page would wipe a form being filled in
				var say = document.getElementById("ap-say");
				function state(doc) {
					var s = doc.querySelector('[data-ap-live="state"]');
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
							// signed out, or the app is gone: nothing left to follow
							if (html === "" || gone) { return; }
							var doc = new DOMParser().parseFromString(html, "text/html");
							var found = true, waiting = false;
							document.querySelectorAll("[data-ap-live]").forEach(function (el) {
								var now = doc.querySelector('[data-ap-live="' + el.getAttribute("data-ap-live") + '"]');
								if (!now) { found = false; return; }
								if (now.innerHTML === el.innerHTML) { return; }
								// a part is left alone while one of its buttons has the focus, and done on a later round
								if (el !== document.activeElement && el.contains(document.activeElement)) { waiting = true; return; }
								var end = el.scrollHeight - el.scrollTop - el.clientHeight < 4;
								el.innerHTML = now.innerHTML;
								// a log that showed its last lines keeps showing the last lines
								if (end) { el.scrollTop = el.scrollHeight; }
							});
							var is = state(doc);
							if (is !== said) { say.textContent = is; said = is; }
							if (found && (waiting || doc.querySelector("[data-ap-follow]"))) { setTimeout(tick, 4000); }
						})
						.catch(function () { setTimeout(tick, 4000); });
				}
				setTimeout(tick, 4000);
			})();
		</script>
		<?php } ?>
	<?php } ?>

	</div>
</div>
