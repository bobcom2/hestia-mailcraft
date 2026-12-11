<style>
	/* Amazon SES page (HestiaCP kit) */
	.ses-wrap { padding: 20px; display: grid; gap: 18px; --ses-muted: var(--color-text-heading); }
	@supports (color: color-mix(in srgb, red, blue)) { .ses-wrap { --ses-muted: color-mix(in srgb, var(--color-text-heading) 80%, var(--color-background)); } }
	.ses-card { padding: 16px 18px; border: 1px solid rgb(128 128 128 / 28%); border-radius: 8px; }
	.ses-card h2 { margin: 0 0 10px; font-size: 1.05rem; }
	.ses-hint { font-size: 0.85rem; color: var(--ses-muted); margin: 6px 0 0; max-width: 75ch; }
	.ses-meta { font-size: 0.84rem; color: var(--ses-muted); display: flex; flex-wrap: wrap; gap: 4px 16px; margin-top: 4px; }
	.ses-meta i { margin-right: 4px; }
	.ses-grid { display: grid; gap: 14px 18px; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); align-items: end; }
	.ses-grid label { display: grid; gap: 4px; font-size: 0.85rem; min-width: 0; }
	.ses-grid .form-control, .ses-grid .form-select { width: 100%; box-sizing: border-box; }
	/* Hestia places its check boxes absolutely; here they sit in the line */
	.ses-wrap .form-check-input { position: static; margin: 0; flex: none; }
	.ses-check { display: flex; gap: 8px; align-items: flex-start; font-size: 0.88rem; margin-top: 12px; cursor: pointer; }
	.ses-check input.form-check-input { margin-top: 3px; }
	.ses-chips { display: flex; flex-wrap: wrap; gap: 6px 14px; margin-top: 8px; font-size: 0.85rem; }
	.ses-chips label { display: flex; align-items: center; gap: 6px; cursor: pointer; }
	.ses-list { display: grid; gap: 10px; }
	.ses-item { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: flex-start; justify-content: space-between; padding: 12px 14px; border: 1px solid rgb(128 128 128 / 22%); border-radius: 8px; }
	.ses-item h3 { margin: 0; font-size: 0.98rem; display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; }
	.ses-item-main { flex: 1 1 380px; min-width: 0; }
	.ses-actions { display: flex; gap: 8px; flex-wrap: wrap; }
	.ses-actions form { margin: 0; }
	/* The state colour is on the border; the word keeps the text colour, readable in every theme */
	.ses-badge { display: inline-block; padding: 1px 10px; border-radius: 10px; font-size: 0.75rem; font-weight: 600; color: var(--color-text-heading); border: 1px solid rgb(128 128 128 / 40%); white-space: nowrap; }
	.ses-badge.is-on { border-color: var(--icon-color-green, #2f9e44); }
	.ses-badge.is-wait { border-color: #c99a2e; }
	.ses-badge.is-bad { border-color: var(--alert-danger-color, #d33); }
	.ses-note { font-size: 0.84rem; margin-top: 6px; color: var(--color-text-heading); }
	.ses-note i { margin-right: 4px; }
	.ses-note .fa-triangle-exclamation { color: var(--alert-danger-color, #d33); }
	.ses-records { margin-top: 8px; font-size: 0.82rem; }
	.ses-records summary { cursor: pointer; font-weight: 600; }
	.ses-records table { border-collapse: collapse; margin-top: 6px; width: 100%; }
	.ses-records th, .ses-records td { text-align: left; padding: 4px 10px 4px 0; vertical-align: top; border-bottom: 1px solid rgb(128 128 128 / 18%); }
	.ses-records td code { word-break: break-all; font-size: 0.8rem; }
	.ses-pre { font-size: 0.78rem; padding: 10px; border: 1px solid rgb(128 128 128 / 25%); border-radius: 6px; overflow-x: auto; white-space: pre; margin: 8px 0 0; }
	.ses-empty { font-size: 0.88rem; color: var(--ses-muted); margin: 0; }
</style>
<?php
	$s = $ses_settings;
	$ses_has_key = ($s["KEY"] ?? "") === "yes";
	$ses_region = (string) (($s["REGION"] ?? "") ?: "us-east-1");
	$ses_regions = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "il-central-1", "me-south-1", "me-central-1", "af-south-1", "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "us-gov-west-1", "us-gov-east-1"];
	$ses_post = function ($action, $fields, $label, $icon, $confirm = "", $class = "button button-secondary") {
		$c = $confirm !== "" ? ' onsubmit="return confirm(this.dataset.confirm)" data-confirm="' . tohtml($confirm) . '"' : "";
		$h = '<form method="post" action="/add/ses/"' . $c . '><input type="hidden" name="token" value="' . tohtml($_SESSION["token"]) . '">'
			. '<input type="hidden" name="action" value="' . tohtml($action) . '">';
		foreach ($fields as $k => $v) {
			$h .= '<input type="hidden" name="' . tohtml($k) . '" value="' . tohtml($v) . '">';
		}
		return $h . '<button type="submit" class="' . $class . '"><i aria-hidden="true" class="fas ' . $icon . '"></i>' . tohtml($label) . '</button></form>';
	};
	$ses_stage = [
		"off" => [_("Sends directly"), ""],
		"records" => [_("Add the DNS records"), "is-wait"],
		"verifying" => [_("Waiting for SES to verify"), "is-wait"],
		"sandbox" => [_("Verified · account in the SES sandbox"), "is-wait"],
		"on" => [_("Sending through Amazon SES"), "is-on"],
		"other-relay" => [_("Uses another SMTP relay"), ""],
		"dkim-failed" => [_("DKIM check failed"), "is-bad"],
		"no-key" => [_("AWS key not connected"), "is-bad"],
		"error" => [_("Error"), "is-bad"],
	];
	$ses_console = "https://" . rawurlencode($ses_region) . ".console.aws.amazon.com/ses/home?region=" . rawurlencode($ses_region) . "#/account";
	$ses_policy = json_encode(["Version" => "2012-10-17", "Statement" => [
		["Sid" => "SES", "Effect" => "Allow", "Action" => ["ses:GetAccount", "ses:CreateEmailIdentity", "ses:GetEmailIdentity", "ses:DeleteEmailIdentity", "ses:PutEmailIdentityMailFromAttributes", "ses:SendRawEmail", "ses:SendEmail"], "Resource" => "*"],
		["Sid" => "SmtpUsers", "Effect" => "Allow", "Action" => ["iam:GetUser", "iam:CreateUser", "iam:TagUser", "iam:DeleteUser", "iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:ListUserPolicies", "iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:ListAccessKeys"], "Resource" => "arn:aws:iam::*:user/ses-smtp/*"],
	]], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
?>
<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<a class="button button-secondary button-back js-button-back" href="/list/mail/">
				<i class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
			</a>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container">
	<div class="ses-wrap">
		<h1 class="u-mb0"><?= tohtml(_("Amazon SES")) ?></h1>

		<section class="ses-card" aria-labelledby="ses-account">
			<h2 id="ses-account"><i aria-hidden="true" class="fas fa-paper-plane <?= $ses_has_key ? "icon-orange" : "icon-dim" ?>"></i>
				<?= tohtml($ses_admin ? _("The server's AWS account") : _("Your AWS account")) ?></h2>
			<?php if ($ses_has_key) { ?>
				<div class="ses-meta">
					<span><i aria-hidden="true" class="fas fa-hashtag"></i><?= tohtml(sprintf(_("Account %s"), (string) ($s["ACCOUNT"] ?? ""))) ?></span>
					<span><i aria-hidden="true" class="fas fa-earth-americas"></i><?= tohtml((string) ($s["REGION"] ?? "")) ?> · <?= tohtml((string) ($s["SMTP_HOST"] ?? "")) ?></span>
					<span><i aria-hidden="true" class="fas fa-key"></i><?= tohtml((string) ($s["KEY_ID"] ?? "")) ?></span>
					<?php if (($s["QUOTA"] ?? "") !== "") { ?>
						<span><i aria-hidden="true" class="fas fa-gauge"></i><?= tohtml(sprintf(_("%s of %s messages in the last 24 hours, %s a second at most"), number_format((int) ($s["SENT_24H"] ?? 0)), number_format((int) $s["QUOTA"]), (int) ($s["RATE"] ?? 0))) ?></span>
					<?php } ?>
				</div>
				<?php if (($s["PRODUCTION"] ?? "") === "yes") { ?>
					<p class="ses-note"><i aria-hidden="true" class="fas fa-circle-check icon-green"></i><?= tohtml(_("Production access: mail can go to any address.")) ?></p>
				<?php } else { ?>
					<p class="ses-note"><i aria-hidden="true" class="fas fa-hourglass-half icon-orange"></i><?= tohtml(_("This account is still in the SES sandbox: SES only delivers to addresses verified in it. Domains are set up and verified now, but keep sending directly until AWS grants production access.")) ?>
						<a href="<?= tohtml($ses_console) ?>" target="_blank" rel="noopener noreferrer"><?= tohtml(_("Request production access")) ?></a><?= ($s["REVIEW"] ?? "") !== "" ? " · " . tohtml(sprintf(_("request: %s"), strtolower((string) $s["REVIEW"]))) : "" ?></p>
				<?php } ?>
				<?php if (($s["SENDING"] ?? "") === "no" || in_array($s["ENFORCEMENT"] ?? "", ["PROBATION", "SHUTDOWN"], true)) { ?>
					<p class="ses-note"><i aria-hidden="true" class="fas fa-triangle-exclamation"></i><?= tohtml(sprintf(_("AWS has limited sending on this account (%s). See the SES console."), strtolower((string) (($s["ENFORCEMENT"] ?? "") ?: "sending paused")))) ?></p>
				<?php } ?>
				<?php if (($s["ERROR"] ?? "") !== "") { ?>
					<p class="ses-note"><i aria-hidden="true" class="fas fa-triangle-exclamation"></i><?= tohtml((string) $s["ERROR"]) ?></p>
				<?php } ?>
				<p class="ses-hint"><?= tohtml(($s["AUTO"] ?? "") === "yes"
					? ($ses_admin ? _("New mail domains of the users ticked below go on Amazon SES by themselves.") : _("Your new mail domains go on Amazon SES by themselves."))
					: _("Mail domains go on Amazon SES one by one, below.")) ?></p>
			<?php } else { ?>
				<p class="ses-hint"><?= tohtml($ses_admin
					? _("Connect the server's AWS account to send mail domains through Amazon SES: better delivery than sending straight from this server, whose address may be on a provider's block list. Users can also connect their own AWS account for their own domains.")
					: ($ses_server_key
						? _("Your administrator may already send some of your domains through the server's Amazon SES account (below). Connect your own AWS account to send your domains through it instead, under your own quota and reputation.")
						: _("Connect your own AWS account to send your mail domains through Amazon SES, for better delivery than sending straight from this server."))) ?></p>
			<?php } ?>

			<details class="u-mt15"<?= $ses_has_key ? "" : " open" ?>>
				<summary class="button button-secondary"><i aria-hidden="true" class="fas fa-key icon-orange"></i><?= tohtml($ses_has_key ? _("AWS key settings") : _("Connect an AWS account")) ?></summary>
				<p class="ses-hint"><?= tohtml(_("In the AWS console: IAM > Users > Create user (no console access), add the policy below as an inline policy (Permissions > Add permissions > Create inline policy > JSON), then Security credentials > Create access key > Application running outside AWS. The secret key is kept on this server for root only and never shown again.")) ?></p>
				<details class="ses-records">
					<summary><?= tohtml(_("The policy for that IAM user (JSON)")) ?></summary>
					<pre class="ses-pre"><?= tohtml($ses_policy) ?></pre>
					<p class="ses-hint"><?= tohtml(_("The IAM part lets this server make one send-only SMTP user per mail domain (path /ses-smtp/). Without it the key itself is used as the SMTP login.")) ?></p>
				</details>
				<form method="post" action="/add/ses/" class="u-mt15" autocomplete="off">
					<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
					<input type="hidden" name="action" value="settings">
					<div class="ses-grid">
						<label><?= tohtml(_("Access key ID")) ?>
							<input type="text" class="form-control" name="v_key_id" maxlength="128" spellcheck="false" placeholder="AKIA…"<?= $ses_has_key ? "" : " required" ?>>
						</label>
						<label><?= tohtml(_("Secret access key")) ?><?php if ($ses_has_key) { ?> <span class="optional">(<?= tohtml(_("empty: keep the saved key")) ?>)</span><?php } ?>
							<input type="password" class="form-control" name="v_secret" maxlength="128" autocomplete="new-password"<?= $ses_has_key ? "" : " required" ?>>
						</label>
						<label><?= tohtml(_("Region")) ?>
							<select class="form-select" name="v_region">
								<?php foreach ($ses_regions as $r) { ?><option value="<?= tohtml($r) ?>"<?= $r === $ses_region ? " selected" : "" ?>><?= tohtml($r) ?></option><?php } ?>
							</select>
						</label>
						<div><button type="submit" class="button"><i aria-hidden="true" class="fas fa-floppy-disk icon-green"></i><?= tohtml(_("Save")) ?></button></div>
					</div>
					<label class="ses-check">
						<input type="checkbox" class="form-check-input" name="v_auto" value="yes"<?= ($s["AUTO"] ?? "") === "yes" ? " checked" : "" ?>>
						<span><?= tohtml($ses_admin
							? _("Put new mail domains of the users ticked here on Amazon SES by themselves (users who connect their own AWS account are left to it).")
							: _("Put my mail domains on Amazon SES by themselves (those with no other SMTP relay), including new ones.")) ?></span>
					</label>
					<?php if ($ses_admin) { $ses_auto_users = array_filter(explode(",", (string) ($s["AUTO_USERS"] ?? ""))); ?>
						<div class="ses-chips">
							<?php foreach ($ses_users as $u) { $u = (string) $u; ?>
								<label><input type="checkbox" class="form-check-input" name="v_auto_users[]" value="<?= tohtml($u) ?>"<?= in_array($u, $ses_auto_users, true) ? " checked" : "" ?>><?= tohtml($u) ?><?= in_array($u, $ses_own_users, true) ? " " . tohtml(_("(own account)")) : "" ?></label>
							<?php } ?>
						</div>
					<?php } ?>
				</form>
				<?php if ($ses_has_key) { ?>
					<div class="u-mt15"><?= $ses_post("settings", ["v_remove" => "yes"], _("Remove key"), "fa-trash icon-red", _("Remove the AWS key? Domains already sending through Amazon SES keep doing so, but are no longer checked or changed from here.")) ?></div>
				<?php } ?>
			</details>
		</section>

		<?php if ($ses_admin) { $ses_sys = (string) ($s["SYSTEM_RELAY"] ?? "off"); ?>
			<section class="ses-card" aria-labelledby="ses-system">
				<h2 id="ses-system"><i aria-hidden="true" class="fas fa-server <?= $ses_sys === "ses" ? "icon-green" : "icon-dim" ?>"></i><?= tohtml(_("Website and system mail")) ?></h2>
				<p class="ses-hint"><?= tohtml([
					"ses" => _("Mail sent by websites (PHP mail) and by the server itself goes through Amazon SES."),
					"other" => _("Mail sent by websites and by the server goes through another SMTP relay (Server settings > Mail)."),
					"off" => _("Mail sent by websites (PHP mail) and by the server itself is sent directly. Turn this on once every domain that websites send from is verified in the server's SES account."),
				][$ses_sys] ?? "") ?></p>
				<?php if ($ses_has_key && $ses_sys !== "other") { ?>
					<div class="ses-actions u-mt10">
						<?= $ses_sys === "ses"
							? $ses_post("system_relay", ["v_state" => "off"], _("Send directly again"), "fa-power-off icon-red", _("Send website and system mail directly from this server again?"))
							: $ses_post("system_relay", ["v_state" => "on"], _("Send through Amazon SES"), "fa-paper-plane icon-orange") ?>
					</div>
				<?php } ?>
			</section>
		<?php } ?>

		<section aria-labelledby="ses-domains">
			<h2 id="ses-domains" class="u-mb10"><?= tohtml(_("Mail domains")) ?></h2>
			<div class="ses-list">
				<?php if (empty($ses_domains)) { ?>
					<p class="ses-empty"><?= tohtml(_("No mail domains yet.")) ?></p>
				<?php } ?>
				<?php foreach ($ses_domains as $d => $e) {
					if (!is_array($e)) { continue; }
					$d = (string) $d;
					$stage = (string) ($e["STAGE"] ?? "off");
					$label = $ses_stage[$stage] ?? (str_starts_with($stage, "on-dkim-") ? [sprintf(_("Sending through SES · DKIM %s"), strtolower(substr($stage, 8))), "is-wait"] : [$stage, ""]);
					$linked = ($e["LINKED"] ?? "") === "yes";
					$owner = (string) ($e["USER"] ?? "");
					$acct = (string) ($e["ACCOUNT"] ?? "");
					$mine_to_change = $linked && ($acct !== "server" || $ses_can_server);
					$records = array_filter((array) ($e["RECORDS"] ?? []), "is_array");
					$by_hand = array_filter($records, fn($r) => ($r["WHERE"] ?? "") !== "hestia");
				?>
					<div class="ses-item">
						<div class="ses-item-main">
							<h3><?= tohtml($d) ?> <span class="ses-badge <?= tohtml($label[1]) ?>"><?= tohtml($label[0]) ?></span></h3>
							<div class="ses-meta">
								<?php if ($ses_admin) { ?><span><i aria-hidden="true" class="fas fa-user"></i><?= tohtml($owner) ?></span><?php } ?>
								<?php if ($linked) { ?>
									<span><i aria-hidden="true" class="fas fa-cloud"></i><?= tohtml($acct === "server"
										? ($ses_admin ? _("Server's AWS account") : _("Server's AWS account (your administrator's)"))
										: ($ses_admin ? sprintf(_("%s's own AWS account"), $acct) : _("Your AWS account"))) ?></span>
									<?php if (($e["IDENTITY"] ?? $d) !== $d) { ?><span><i aria-hidden="true" class="fas fa-sitemap"></i><?= tohtml(sprintf(_("Verified through %s"), (string) $e["IDENTITY"])) ?></span><?php } ?>
									<?php if (($e["DKIM"] ?? "") !== "") { ?><span><i aria-hidden="true" class="fas fa-signature"></i><?= tohtml(sprintf(_("DKIM: %s"), strtolower((string) $e["DKIM"]))) ?></span><?php } ?>
									<?php if (($e["MAIL_FROM"] ?? "") !== "") { ?><span><i aria-hidden="true" class="fas fa-reply"></i><?= tohtml(sprintf(_("MAIL FROM bounce.%s: %s"), (string) ($e["IDENTITY"] ?? $d), strtolower((string) $e["MAIL_FROM"]))) ?></span><?php } ?>
									<?php if ((int) ($e["CHECKED"] ?? 0) > 0) { ?><span><i aria-hidden="true" class="fas fa-rotate"></i><?= tohtml(sprintf(_("Checked %s"), date("Y-m-d H:i", (int) $e["CHECKED"]))) ?></span><?php } ?>
								<?php } elseif (($e["RELAY_HOST"] ?? "") !== "") { ?>
									<span><i aria-hidden="true" class="fas fa-right-left"></i><?= tohtml(sprintf(_("SMTP relay: %s"), (string) $e["RELAY_HOST"])) ?></span>
								<?php } ?>
							</div>
							<?php if ($stage === "other-relay") { ?>
								<p class="ses-note"><i aria-hidden="true" class="fas fa-circle-info"></i><?= tohtml(sprintf(_("This domain has its own SMTP relay (%s), set on its Edit Mail Domain page; it is left as it is."), (string) ($e["OTHER_RELAY"] ?? $e["RELAY_HOST"] ?? ""))) ?></p>
							<?php } elseif ($stage === "sandbox") { ?>
								<p class="ses-note"><i aria-hidden="true" class="fas fa-hourglass-half icon-orange"></i><?= tohtml(_("Verified. It starts sending through SES once AWS grants the account production access.")) ?></p>
							<?php } elseif ($stage === "verifying") { ?>
								<p class="ses-note"><i aria-hidden="true" class="fas fa-hourglass-half icon-orange"></i><?= tohtml(_("The DNS records are in place. SES usually verifies them within an hour (up to 72 hours); this page checks every 10 minutes and switches the domain over by itself.")) ?></p>
							<?php } elseif ($stage === "records") { ?>
								<p class="ses-note"><i aria-hidden="true" class="fas fa-arrow-right icon-orange"></i><?= tohtml(_("This domain's DNS isn't hosted here: add the records below where it is (registrar or DNS provider).")) ?></p>
							<?php } ?>
							<?php if (($e["ERROR"] ?? "") !== "") { ?><p class="ses-note"><i aria-hidden="true" class="fas fa-triangle-exclamation"></i><?= tohtml((string) $e["ERROR"]) ?></p><?php } ?>
							<?php foreach (array_slice((array) ($e["NOTES"] ?? []), 0, 5) as $n) { ?><p class="ses-note"><i aria-hidden="true" class="fas fa-triangle-exclamation"></i><?= tohtml((string) $n) ?></p><?php } ?>
							<?php if ($records) { ?>
								<details class="ses-records"<?= $by_hand ? " open" : "" ?>>
									<summary><?= tohtml($by_hand ? sprintf(_("DNS records (%d to add by hand)"), count($by_hand)) : _("DNS records (in this server's DNS zone)")) ?></summary>
									<table>
										<thead><tr><th scope="col"><?= tohtml(_("Name")) ?></th><th scope="col"><?= tohtml(_("Type")) ?></th><th scope="col"><?= tohtml(_("Value")) ?></th><th scope="col"><?= tohtml(_("Where")) ?></th></tr></thead>
										<tbody>
										<?php foreach ($records as $r) { ?>
											<tr>
												<td><code><?= tohtml((string) ($r["NAME"] ?? "")) ?></code></td>
												<td><?= tohtml((string) ($r["TYPE"] ?? "")) ?></td>
												<td><code><?= tohtml(trim(($r["PRIORITY"] ?? "") . " " . ($r["VALUE"] ?? ""))) ?></code></td>
												<td><?= tohtml(["hestia" => _("Here"), "conflict" => _("Differs here: fix by hand"), "manual" => _("Add by hand")][$r["WHERE"] ?? ""] ?? "") ?></td>
											</tr>
										<?php } ?>
										</tbody>
									</table>
								</details>
							<?php } ?>
						</div>
						<div class="ses-actions">
							<?php if (($e["SUSPENDED"] ?? "") === "yes") { ?>
								<span class="ses-badge"><?= tohtml(_("Suspended")) ?></span>
							<?php } elseif (!$linked && ($e["RELAY_HOST"] ?? "") === "") { ?>
								<?php if (in_array($owner, $ses_own_users, true)) { ?>
									<?= $ses_post("link", ["v_domain" => $d, "v_user" => $owner, "v_account" => "own"], $ses_admin ? sprintf(_("Use %s's AWS account"), $owner) : _("Send through Amazon SES"), "fa-paper-plane icon-orange", "", "button") ?>
								<?php } ?>
								<?php if ($ses_can_server && $ses_server_key) { ?>
									<?= $ses_post("link", ["v_domain" => $d, "v_user" => $owner, "v_account" => "server"], _("Use the server's AWS account"), "fa-paper-plane icon-orange", "", in_array($owner, $ses_own_users, true) ? "button button-secondary" : "button") ?>
								<?php } ?>
								<?php if (!in_array($owner, $ses_own_users, true) && !($ses_can_server && $ses_server_key)) { ?>
									<span class="ses-hint"><?= tohtml(_("Connect an AWS account above to send it through Amazon SES.")) ?></span>
								<?php } ?>
							<?php } elseif ($linked) { ?>
								<?= $ses_post("check", ["v_domain" => $d, "v_user" => $owner], _("Check now"), "fa-arrows-rotate icon-blue") ?>
								<?php if ($mine_to_change) { ?>
									<?= $ses_post("unlink", ["v_domain" => $d, "v_user" => $owner], _("Stop using SES"), "fa-power-off icon-red", sprintf(_("Stop sending %s through Amazon SES? Its SMTP relay and IAM user are removed, and the SES identity and DNS records when they were made here. Mail is then sent directly from this server."), $d)) ?>
								<?php } ?>
							<?php } ?>
						</div>
					</div>
				<?php } ?>
			</div>
		</section>
	</div>
</div>
