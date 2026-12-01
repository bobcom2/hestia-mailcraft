<style>
	/* Security page: summary cards, collapsible forms, table filters and domain cards */
	.cs-cards { padding-left: 20px; padding-right: 20px; }
	.cs-stat { display: block; text-decoration: none; transition: border-color 0.15s; }
	.cs-stat:hover, .cs-stat:focus-visible { border-color: var(--color-text-link); }
	.cs-stat.is-active { border-color: var(--color-text-link-hover); }
	.cs-stat .card-content { text-align: left; padding: 14px 16px; }
	.cs-stat-label { font-size: 0.8rem; font-weight: 600; text-transform: uppercase; }
	.cs-stat-value { font-size: 1.7rem; font-weight: 700; line-height: 1.3; margin-top: 4px; }
	.cs-stat-value.is-bad { color: var(--alert-danger-color); }
	.cs-stat-value.is-good { color: var(--icon-color-green); }
	.cs-stat-note { font-size: 0.75rem; opacity: 0.8; min-height: 1.2em; }
	.cs-block { padding-left: 20px; padding-right: 20px; }
	.cs-details > summary { list-style: none; }
	.cs-details > summary::-webkit-details-marker { display: none; }
	.cs-details[open] > summary { margin-bottom: 12px; }
	.cs-form-row { display: grid; gap: 10px; }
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
	.cs-pill.is-bad { color: var(--alert-danger-color); border-color: currentcolor; }
	.cs-lists { display: grid; gap: 15px; margin-bottom: 12px; }
	.cs-list-title { font-size: 0.8rem; font-weight: 600; text-transform: uppercase; margin-bottom: 6px; }
	.cs-rule { display: flex; align-items: center; gap: 8px; padding: 6px 0; border-top: 1px solid rgb(128 128 128 / 25%); font-size: 0.85rem; }
	.cs-rule-main { flex: 1; min-width: 0; word-break: break-all; }
	.cs-rule-meta { display: block; font-size: 0.75rem; opacity: 0.75; }
	.cs-empty { font-size: 0.85rem; opacity: 0.75; }
	@media (min-width: 768px) {
		.cs-form-row { grid-template-columns: 2fr 1fr 2fr auto; align-items: end; }
		.cs-lists { grid-template-columns: 1fr 1fr; }
	}
	@media (min-width: 1024px) {
		.cs-cards, .cs-block { padding-left: 0; padding-right: 0; }
	}
</style>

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
				<a class="toolbar-link<?= $cs_section === $cs_key ? " selected" : "" ?>"<?= $cs_section === $cs_key ? ' aria-current="page"' : "" ?> href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => $cs_key])) ?>"><?= tohtml($cs_label) ?></a>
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

		<?php if ($cs_installed) { ?>
			<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml($cs_admin_view ? _("Latest Alerts") : _("Latest Alerts on Your Domains")) ?></h2>
			<?php if (empty($cs_summary["recent"])) { ?>
				<div class="units-table-footer">
					<p><?= tohtml(_("No alerts in the last 7 days.")) ?></p>
				</div>
			<?php } else { ?>
				<div class="units-table">
					<div class="units-table-header">
						<div class="units-table-cell"><?= tohtml(_("Time")) ?></div>
						<div class="units-table-cell"><?= tohtml(_("IP Address")) ?></div>
						<div class="units-table-cell u-text-center"><?= tohtml(_("Country")) ?></div>
						<div class="units-table-cell"><?= tohtml(_("Scenario")) ?></div>
						<div class="units-table-cell"><?= tohtml(_("Domain")) ?></div>
						<div class="units-table-cell u-text-center"><?= tohtml(_("Banned")) ?></div>
					</div>
					<?php foreach ($cs_summary["recent"] as $a) { ?>
						<div class="units-table-row">
							<div class="units-table-cell">
								<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Time")) ?>:</span>
								<?= tohtml(cs_str($a["TIME"] ?? "")) ?>
							</div>
							<div class="units-table-cell units-table-heading-cell u-text-bold">
								<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
								<span title="<?= tohtml(cs_str($a["AS"] ?? "")) ?>"><?= tohtml(cs_str($a["IP"] ?? "")) ?></span>
							</div>
							<div class="units-table-cell u-text-center-desktop">
								<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Country")) ?>:</span>
								<?= tohtml(cs_str($a["COUNTRY"] ?? "")) ?>
							</div>
							<div class="units-table-cell">
								<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Scenario")) ?>:</span>
								<?= tohtml(cs_str($a["SCENARIO"] ?? "")) ?>
							</div>
							<div class="units-table-cell">
								<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Domain")) ?>:</span>
								<?= tohtml(cs_str($a["DOMAIN"] ?? "")) ?>
							</div>
							<div class="units-table-cell u-text-center-desktop">
								<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Banned")) ?>:</span>
								<?php if (!empty($a["BANNED"])) { ?>
									<i class="fas fa-ban icon-red" title="<?= tohtml(_("Banned")) ?>"></i>
								<?php } else { ?>
									<i class="fas fa-minus icon-dim" title="<?= tohtml(_("No")) ?>"></i>
								<?php } ?>
							</div>
						</div>
					<?php } ?>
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
			<details class="cs-details cs-block u-mt20">
				<summary class="button"><i class="fas fa-ban icon-red"></i><?= tohtml(_("Ban IP")) ?></summary>
				<form method="post" action="/add/crowdsec/">
					<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
					<input type="hidden" name="action" value="ban">
					<div class="cs-form-row">
						<div>
							<label for="v_ban_ip" class="form-label">
								<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
							</label>
							<input type="text" class="form-control" name="v_ip" id="v_ban_ip" maxlength="64" required>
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
							<input type="text" class="form-control" name="v_reason" id="v_ban_reason" maxlength="100">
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
						<?= tohtml(cs_str($d["DURATION"] ?? "")) ?>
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
		<div class="cs-filter cs-block u-mb10 js-cs-filter-wrap" hidden>
			<input type="search" class="form-control js-cs-filter" data-target="cs-alerts-table" data-status="cs-alerts-status" data-format="<?= tohtml(_("Showing %s of %s")) ?>" value="<?= tohtml($cs_query) ?>" aria-label="<?= tohtml(_("Filter")) ?>" placeholder="<?= tohtml(_("IP, country, scenario, domain...")) ?>">
			<span class="u-text-small" id="cs-alerts-status" aria-live="polite"></span>
		</div>
		<div class="units-table" id="cs-alerts-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("Time")) ?></div>
				<div class="units-table-cell"><?= tohtml(_("IP Address")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Country")) ?></div>
				<div class="units-table-cell"><?= tohtml(_("Scenario")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Service")) ?></div>
				<div class="units-table-cell"><?= tohtml(_("Domain")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Events")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Banned")) ?></div>
			</div>
			<?php $cs_count = 0; foreach ($alerts as $a) {
				if (!is_array($a)) { continue; }
				++$cs_count;
				$cs_banned = cs_is_banned_flag($a["BANNED"] ?? false);
				$cs_filter = strtolower(implode(" ", array_map("cs_str", [
					$a["TIME"] ?? "", $a["IP"] ?? "", $a["COUNTRY"] ?? "", $a["AS"] ?? "",
					$a["SCENARIO"] ?? "", $a["SERVICE"] ?? "", $a["DOMAIN"] ?? "",
					// Also match the web domain an alias belongs to
					$cs_alias_map[strtolower(cs_str($a["DOMAIN"] ?? ""))] ?? "",
				])));
			?>
				<div class="units-table-row" data-filter="<?= tohtml($cs_filter) ?>">
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Time")) ?>:</span>
						<?= tohtml(cs_str($a["TIME"] ?? "")) ?>
					</div>
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
						<span title="<?= tohtml(cs_str($a["AS"] ?? "")) ?>"><?= tohtml(cs_str($a["IP"] ?? "")) ?></span>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Country")) ?>:</span>
						<?= tohtml(cs_str($a["COUNTRY"] ?? "")) ?>
					</div>
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Scenario")) ?>:</span>
						<?= tohtml(cs_str($a["SCENARIO"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Service")) ?>:</span>
						<?= tohtml(cs_str($a["SERVICE"] ?? "")) ?>
					</div>
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Domain")) ?>:</span>
						<?= tohtml(cs_str($a["DOMAIN"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Events")) ?>:</span>
						<span class="units-table-badge"><?= tohtml(cs_str($a["EVENTS"] ?? "")) ?></span>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Banned")) ?>:</span>
						<?php if ($cs_banned) { ?>
							<i class="fas fa-ban icon-red" title="<?= tohtml(_("Banned")) ?>"></i>
						<?php } else { ?>
							<i class="fas fa-minus icon-dim" title="<?= tohtml(_("No")) ?>"></i>
						<?php } ?>
					</div>
				</div>
			<?php } ?>
		</div>
		<div class="units-table-footer">
			<p><?php printf(ngettext("%d alert", "%d alerts", $cs_count), $cs_count); ?></p>
		</div>
		<!-- End alerts -->
	<?php } ?>

	<?php if ($cs_section === "allowlist" && $cs_admin_view && $cs_installed) { ?>
		<!-- Begin allowlist -->
		<details class="cs-details cs-block u-mt20">
			<summary class="button"><i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add to Allowlist")) ?></summary>
			<form method="post" action="/add/crowdsec/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="allowlist">
				<div class="cs-form-row">
					<div>
						<label for="v_allow_value" class="form-label">
							<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_value" id="v_allow_value" maxlength="64" required>
					</div>
					<div></div>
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
			<p class="u-mb10">
				<i class="fas <?= $cs_enrolled ? "fa-circle-check icon-green" : "fa-circle-minus icon-dim" ?> u-mr5"></i>
				<span class="u-text-bold"><?= tohtml(_("Console enrolled")) ?>:</span>
				<?= tohtml($cs_enrolled ? _("yes") : _("no")) ?>
			</p>
		</div>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Bouncers")) ?></h2>
		<div class="units-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("Name")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Service")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Last Pull")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Version")) ?></div>
			</div>
			<?php foreach ((array) ($status["BOUNCERS"] ?? []) as $b) { if (!is_array($b)) { continue; } ?>
				<div class="units-table-row">
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("Name")) ?>:</span>
						<?= tohtml(cs_str($b["NAME"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Service")) ?>:</span>
						<?php if (isset($b["SERVICE_ACTIVE"]) && $b["SERVICE_ACTIVE"] !== "") { ?>
							<?php $cs_b_active = in_array($b["SERVICE_ACTIVE"], ["active", "yes", true], true); ?>
							<i class="fas <?= $cs_b_active ? "fa-circle-check icon-green" : "fa-circle-xmark icon-red" ?> u-mr5"></i><?= tohtml(is_bool($b["SERVICE_ACTIVE"]) ? ($b["SERVICE_ACTIVE"] ? "active" : "inactive") : cs_str($b["SERVICE_ACTIVE"])) ?>
						<?php } ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Last Pull")) ?>:</span>
						<?= tohtml(cs_str($b["LAST_PULL"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Version")) ?>:</span>
						<?= tohtml(cs_str($b["VERSION"] ?? "")) ?>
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

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Collections")) ?></h2>
		<div class="units-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("Name")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Version")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Status")) ?></div>
			</div>
			<?php foreach ((array) ($status["COLLECTIONS"] ?? []) as $c) { if (!is_array($c)) { continue; } ?>
				<div class="units-table-row">
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("Name")) ?>:</span>
						<?= tohtml(cs_str($c["NAME"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Version")) ?>:</span>
						<?= tohtml(cs_str($c["VERSION"] ?? "")) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Status")) ?>:</span>
						<?= tohtml(cs_str($c["STATUS"] ?? "")) ?>
					</div>
				</div>
			<?php } ?>
		</div>
		<!-- End status -->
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
														class="js-confirm-action"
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
	// Table filters: show the search box and hide rows that do not match (no JS: all rows show)
	(function () {
		document.querySelectorAll(".js-cs-filter").forEach(function (input) {
			var table = document.getElementById(input.dataset.target || "");
			if (!table) {
				return;
			}
			var status = document.getElementById(input.dataset.status || "");
			var format = input.dataset.format || "";
			var rows = Array.prototype.slice.call(table.querySelectorAll(".units-table-row"));
			var wrap = input.closest(".js-cs-filter-wrap");
			if (wrap) {
				wrap.hidden = false;
			}
			function apply() {
				var q = input.value.toLowerCase().trim();
				var shown = 0;
				rows.forEach(function (row) {
					var text = row.dataset.filter || row.textContent.toLowerCase();
					var match = q === "" || text.indexOf(q) !== -1;
					row.style.display = match ? "" : "none";
					if (match) {
						shown++;
					}
				});
				if (status) {
					status.textContent = q === "" ? "" : format.replace("%s", String(shown)).replace("%s", String(rows.length));
				}
			}
			input.addEventListener("input", apply);
			apply();
		});
	})();
</script>
