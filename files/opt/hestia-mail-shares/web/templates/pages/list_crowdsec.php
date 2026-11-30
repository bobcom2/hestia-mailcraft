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
		<div class="toolbar-right">
			<?php foreach ($cs_sections as $cs_key => $cs_label) { ?>
				<a class="toolbar-link<?= $cs_section === $cs_key ? " selected" : "" ?>" href="/list/crowdsec/?<?= tohtml(http_build_query(["section" => $cs_key])) ?>"><?= tohtml($cs_label) ?></a>
			<?php } ?>
		</div>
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
				<?= tohtml(sprintf(_("Your current IP address %s has been banned by an administrator. Please contact the administrator."), $cs_my_ip)) ?>
			</p>
		</div>
	<?php } elseif ($cs_my_ip_range !== "") { ?>
		<div class="form-container form-container-wide u-mt20">
			<p class="inline-alert inline-alert-warning">
				<?= tohtml(sprintf(_("Your current IP address %s is inside the banned range %s. Please contact the administrator."), $cs_my_ip, $cs_my_ip_range)) ?>
			</p>
		</div>
	<?php } ?>

	<?php if ($cs_section === "bans" && $cs_installed) { ?>
		<!-- Begin bans -->
		<?php if ($cs_admin_view) { ?>
			<div class="form-container form-container-wide u-mt20">
				<h2 class="u-mb20"><?= tohtml(_("Ban IP Address or Range")) ?></h2>
				<form method="post" action="/add/crowdsec/">
					<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
					<input type="hidden" name="action" value="ban">
					<div class="u-mb10">
						<label for="v_ban_ip" class="form-label">
							<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_ip" id="v_ban_ip" maxlength="64" required placeholder="203.0.113.5 / 203.0.113.0/24">
					</div>
					<div class="u-mb10">
						<label for="v_ban_duration" class="form-label"><?= tohtml(_("Duration")) ?></label>
						<select class="form-select" name="v_duration" id="v_ban_duration">
							<?php foreach ($cs_durations as $cs_dkey => $cs_dlabel) { ?>
								<option value="<?= tohtml($cs_dkey) ?>"<?= $cs_dkey === "24h" ? " selected" : "" ?>><?= tohtml($cs_dlabel) ?></option>
							<?php } ?>
						</select>
					</div>
					<div class="u-mb20">
						<label for="v_ban_reason" class="form-label">
							<?= tohtml(_("Reason")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_reason" id="v_ban_reason" maxlength="100">
					</div>
					<button type="submit" class="button">
						<i class="fas fa-ban icon-red"></i><?= tohtml(_("Ban")) ?>
					</button>
				</form>
			</div>
		<?php } ?>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml($cs_admin_view ? _("Active Bans") : _("Active Bans on Your Domains")) ?></h2>
		<div class="units-table">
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
			<?php $cs_count = 0; foreach ($decisions as $d) { if (!is_array($d)) { continue; } ++$cs_count; ?>
				<div class="units-table-row">
					<div class="units-table-cell units-table-heading-cell u-text-bold">
						<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
						<?= tohtml($d["IP"] ?? "") ?>
					</div>
					<div class="units-table-cell">
						<?php if ($cs_admin_view && !empty($d["IP"])) { ?>
							<ul class="units-table-row-actions">
								<li class="units-table-row-action shortcut-delete" data-key-action="js">
									<a
										class="units-table-row-action-link data-controls js-confirm-action"
										href="/delete/crowdsec/?<?= tohtml(http_build_query(["ip" => $d["IP"], "token" => $_SESSION["token"]])) ?>"
										title="<?= tohtml(_("Unban")) ?>"
										data-confirm-title="<?= tohtml(_("Unban")) ?>"
										data-confirm-message="<?= tohtml(sprintf(_("Are you sure you want to unban %s?"), $d["IP"])) ?>"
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
						<?= tohtml($d["REASON"] ?? "") ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Origin")) ?>:</span>
						<?= tohtml($d["ORIGIN"] ?? "") ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Country")) ?>:</span>
						<?= tohtml($d["COUNTRY"] ?? "") ?>
					</div>
					<div class="units-table-cell">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("AS")) ?>:</span>
						<?= tohtml($d["AS"] ?? "") ?>
					</div>
					<?php if (!$cs_admin_view) { ?>
						<div class="units-table-cell">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Domains")) ?>:</span>
							<?= tohtml(implode(", ", array_map("strval", (array) ($d["DOMAINS"] ?? [])))) ?>
						</div>
					<?php } ?>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Time Left")) ?>:</span>
						<?= tohtml($d["DURATION"] ?? "") ?>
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
		<div x-data="{ q: '' }">
			<div class="form-container form-container-wide u-mt20">
				<h2 class="u-mb10"><?= tohtml($cs_admin_view ? _("Recent Alerts (last 7 days)") : _("Alerts on Your Domains (last 7 days)")) ?></h2>
				<label for="cs_alert_filter" class="form-label"><?= tohtml(_("Filter")) ?></label>
				<input type="search" class="form-control" id="cs_alert_filter" x-model="q" placeholder="<?= tohtml(_("IP, country, scenario, domain...")) ?>">
			</div>
			<div class="units-table">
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
					$cs_banned = $a["BANNED"] ?? false;
					$cs_banned = $cs_banned === true || $cs_banned === "yes" || $cs_banned === "true" || $cs_banned === 1 || $cs_banned === "1";
					$cs_filter = strtolower(implode(" ", array_map("strval", [
						$a["TIME"] ?? "", $a["IP"] ?? "", $a["COUNTRY"] ?? "", $a["AS"] ?? "",
						$a["SCENARIO"] ?? "", $a["SERVICE"] ?? "", $a["DOMAIN"] ?? "",
					])));
				?>
					<div class="units-table-row" data-filter="<?= tohtml($cs_filter) ?>" x-show="q === '' || $el.dataset.filter.includes(q.toLowerCase().trim())">
						<div class="units-table-cell">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Time")) ?>:</span>
							<?= tohtml($a["TIME"] ?? "") ?>
						</div>
						<div class="units-table-cell units-table-heading-cell u-text-bold">
							<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
							<span title="<?= tohtml($a["AS"] ?? "") ?>"><?= tohtml($a["IP"] ?? "") ?></span>
						</div>
						<div class="units-table-cell u-text-center-desktop">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Country")) ?>:</span>
							<?= tohtml($a["COUNTRY"] ?? "") ?>
						</div>
						<div class="units-table-cell">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Scenario")) ?>:</span>
							<?= tohtml($a["SCENARIO"] ?? "") ?>
						</div>
						<div class="units-table-cell u-text-center-desktop">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Service")) ?>:</span>
							<?= tohtml($a["SERVICE"] ?? "") ?>
						</div>
						<div class="units-table-cell">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Domain")) ?>:</span>
							<?= tohtml($a["DOMAIN"] ?? "") ?>
						</div>
						<div class="units-table-cell u-text-center-desktop">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Events")) ?>:</span>
							<span class="units-table-badge"><?= tohtml($a["EVENTS"] ?? "") ?></span>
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
		</div>
		<!-- End alerts -->
	<?php } ?>

	<?php if ($cs_section === "allowlist" && $cs_admin_view && $cs_installed) { ?>
		<!-- Begin allowlist -->
		<div class="form-container form-container-wide u-mt20">
			<h2 class="u-mb20"><?= tohtml(_("Add to Server Allowlist")) ?></h2>
			<form method="post" action="/add/crowdsec/">
				<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
				<input type="hidden" name="action" value="allowlist">
				<div class="u-mb10">
					<label for="v_allow_value" class="form-label">
						<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
					</label>
					<input type="text" class="form-control" name="v_value" id="v_allow_value" maxlength="64" required>
				</div>
				<div class="u-mb20">
					<label for="v_allow_description" class="form-label">
						<?= tohtml(_("Description")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span>
					</label>
					<input type="text" class="form-control" name="v_description" id="v_allow_description" maxlength="100">
				</div>
				<button type="submit" class="button">
					<i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add")) ?>
				</button>
			</form>
		</div>

		<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Server Allowlist")) ?></h2>
		<div class="units-table">
			<div class="units-table-header">
				<div class="units-table-cell"><?= tohtml(_("IP Address")) ?></div>
				<div class="units-table-cell"></div>
				<div class="units-table-cell"><?= tohtml(_("Description")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Created")) ?></div>
				<div class="units-table-cell u-text-center"><?= tohtml(_("Expires")) ?></div>
			</div>
			<?php $cs_count = 0; foreach ($allowlist as $al) { ++$cs_count; ?>
				<div class="units-table-row">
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
				<?= tohtml($status["CROWDSEC"] ?? _("unknown")) ?>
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
						<?= tohtml($b["NAME"] ?? "") ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Service")) ?>:</span>
						<?php if (isset($b["SERVICE_ACTIVE"]) && $b["SERVICE_ACTIVE"] !== "") { ?>
							<?php $cs_b_active = in_array($b["SERVICE_ACTIVE"], ["active", "yes", true], true); ?>
							<i class="fas <?= $cs_b_active ? "fa-circle-check icon-green" : "fa-circle-xmark icon-red" ?> u-mr5"></i><?= tohtml(is_bool($b["SERVICE_ACTIVE"]) ? ($b["SERVICE_ACTIVE"] ? "active" : "inactive") : $b["SERVICE_ACTIVE"]) ?>
						<?php } ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Last Pull")) ?>:</span>
						<?= tohtml($b["LAST_PULL"] ?? "") ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Version")) ?>:</span>
						<?= tohtml($b["VERSION"] ?? "") ?>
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
						<?= tohtml($cs_dom) ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Alerts")) ?>:</span>
						<span class="units-table-badge"><?= tohtml(is_scalar($cs_n) ? $cs_n : "") ?></span>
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
						<?= tohtml($c["NAME"] ?? "") ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Version")) ?>:</span>
						<?= tohtml($c["VERSION"] ?? "") ?>
					</div>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Status")) ?>:</span>
						<?= tohtml($c["STATUS"] ?? "") ?>
					</div>
				</div>
			<?php } ?>
		</div>
		<!-- End status -->
	<?php } ?>

	<?php if ($cs_section === "firewall") { ?>
		<!-- Begin web firewall -->
		<div class="form-container form-container-wide u-mt20">
			<h2 class="u-mb10"><?= tohtml(_("Web Firewall")) ?></h2>
			<p class="u-mb20 u-text-small">
				<?= tohtml(_("Block or allow IP addresses and ranges for one of your websites. Allow entries are exceptions inside your own block ranges; they do not lift server-wide CrowdSec bans.")) ?>
			</p>
			<?php if (empty($wf_domains)) { ?>
				<p class="inline-alert inline-alert-warning"><?= tohtml(_("You have no web domains.")) ?></p>
			<?php } else { ?>
				<form method="post" action="/add/web-firewall/">
					<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
					<div class="u-mb10">
						<label for="v_wf_domain" class="form-label"><?= tohtml(_("Domain")) ?></label>
						<select class="form-select" name="v_domain" id="v_wf_domain">
							<?php foreach ($wf_domains as $wf_d) { ?>
								<option value="<?= tohtml($wf_d) ?>"><?= tohtml($wf_d) ?></option>
							<?php } ?>
						</select>
					</div>
					<div class="u-mb10">
						<label for="v_wf_action" class="form-label"><?= tohtml(_("Action")) ?></label>
						<select class="form-select" name="v_action" id="v_wf_action">
							<option value="block"><?= tohtml(_("Block")) ?></option>
							<option value="allow"><?= tohtml(_("Allow")) ?></option>
						</select>
					</div>
					<div class="u-mb10">
						<label for="v_wf_ip" class="form-label">
							<?= tohtml(_("IP Address")) ?> <span class="optional">(<?= tohtml(_("Support CIDR format")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_ip" id="v_wf_ip" maxlength="64" required>
					</div>
					<div class="u-mb20">
						<label for="v_wf_comment" class="form-label">
							<?= tohtml(_("Comment")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_comment" id="v_wf_comment" maxlength="100">
					</div>
					<button type="submit" class="button">
						<i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add Rule")) ?>
					</button>
				</form>
			<?php } ?>
		</div>

		<?php if (empty($wf_by_domain)) { ?>
			<div class="units-table-footer">
				<p><?= tohtml(_("No web firewall rules.")) ?></p>
			</div>
		<?php } ?>

		<?php foreach ($wf_by_domain as $wf_d => $wf_list) { ?>
			<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml($wf_d) ?></h2>
			<div class="units-table">
				<div class="units-table-header">
					<div class="units-table-cell"><?= tohtml(_("Action")) ?></div>
					<div class="units-table-cell"></div>
					<div class="units-table-cell"><?= tohtml(_("IP Address")) ?></div>
					<div class="units-table-cell"><?= tohtml(_("Comment")) ?></div>
					<div class="units-table-cell u-text-center"><?= tohtml(_("Date")) ?></div>
				</div>
				<?php foreach ($wf_list as $wf_r) {
					$wf_block = ($wf_r["ACTION"] ?? "") === "block";
				?>
					<div class="units-table-row">
						<div class="units-table-cell units-table-heading-cell u-text-bold">
							<span class="u-hide-desktop"><?= tohtml(_("Action")) ?>:</span>
							<i class="fas <?= $wf_block ? "fa-circle-minus icon-red" : "fa-circle-check icon-green" ?> u-mr5"></i><?= tohtml($wf_block ? _("Block") : _("Allow")) ?>
						</div>
						<div class="units-table-cell">
							<ul class="units-table-row-actions">
								<li class="units-table-row-action shortcut-delete" data-key-action="js">
									<a
										class="units-table-row-action-link data-controls js-confirm-action"
										href="/delete/web-firewall/?<?= tohtml(http_build_query(["id" => $wf_r["ID"], "token" => $_SESSION["token"]])) ?>"
										title="<?= tohtml(_("Delete")) ?>"
										data-confirm-title="<?= tohtml(_("Delete")) ?>"
										data-confirm-message="<?= tohtml(sprintf(_("Are you sure you want to delete the rule for %s?"), $wf_r["IP"] ?? "")) ?>"
									>
										<i class="fas fa-trash icon-red"></i>
										<span class="u-hide-desktop"><?= tohtml(_("Delete")) ?></span>
									</a>
								</li>
							</ul>
						</div>
						<div class="units-table-cell u-text-bold">
							<span class="u-hide-desktop"><?= tohtml(_("IP Address")) ?>:</span>
							<?= tohtml($wf_r["IP"] ?? "") ?>
						</div>
						<div class="units-table-cell">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Comment")) ?>:</span>
							<?= tohtml($wf_r["COMMENT"] ?? "") ?>
						</div>
						<div class="units-table-cell u-text-center-desktop">
							<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Date")) ?>:</span>
							<?= tohtml(trim(($wf_r["DATE"] ?? "") . " " . ($wf_r["TIME"] ?? ""))) ?>
						</div>
					</div>
				<?php } ?>
			</div>
			<div class="units-table-footer">
				<p><?php printf(ngettext("%d rule", "%d rules", count($wf_list)), count($wf_list)); ?></p>
			</div>
		<?php } ?>
		<!-- End web firewall -->
	<?php } ?>

</div>
