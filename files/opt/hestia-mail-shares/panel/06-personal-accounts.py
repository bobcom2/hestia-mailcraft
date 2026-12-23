"""Hestia panel: whether personal accounts (mailboxes on other mail servers, relayed by this one)
may be added in MailCraft (v-change-mailcraft-accounts). For the server, a tick box under Server
settings, Mail; for a user, a mail domain and a mailbox, a choice on their own pages (the level
above decides where it is left at Default). An administrator's to change, and shown where
MailCraft is one of the webmail clients. Run with the web/ directory."""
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


def saving(indent, args, what):
    """The lines that take the choice a page was sent (`args`: PHP for the command's USER...)."""
    text = '''// Personal accounts in MailCraft, WHAT
if (
	$_SESSION["userContext"] === "admin" &&
	in_array($_POST["v_mailcraft_accounts"] ?? "", ["default", "yes", "no"], true)
) {
	exec(HESTIA_CMD . "v-list-mailcraft-accounts " . ARGS, $output, $return_var);
	$mailcraft_accounts = explode(" ", trim($output[0] ?? ""))[0];
	unset($output);
	if ($return_var == 0 && $mailcraft_accounts !== $_POST["v_mailcraft_accounts"]) {
		exec(
			HESTIA_CMD . "v-change-mailcraft-accounts " . quoteshellarg($_POST["v_mailcraft_accounts"]) . " " . ARGS,
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
	}
}
'''.replace('ARGS', args).replace('WHAT', what)
    return ''.join(indent + line + '\n' if line else '\n' for line in text.split('\n')[:-1])


def choice(indent, args, above, title):
    """The choice itself, for a page's form (`above`: PHP for the arguments of the level above)."""
    text = '''<?php if ($_SESSION["userContext"] === "admin" && in_array("mailcraft", explode(",", $_SESSION["WEBMAIL_SYSTEM"] ?? ""))) { ?>
	<?php
		exec(HESTIA_CMD . "v-list-mailcraft-accounts " . ARGS, $mailcraft_here, $mailcraft_code);
		exec(HESTIA_CMD . "v-list-mailcraft-accounts " . ABOVE, $mailcraft_above, $mailcraft_code);
		$v_mailcraft_accounts = explode(" ", trim($mailcraft_here[0] ?? "default"))[0];
		$v_mailcraft_above = (explode(" ", trim($mailcraft_above[0] ?? "default no"))[1] ?? "no") == "yes";
	?>
	<div class="u-mb10">
		<label for="v_mailcraft_accounts" class="form-label"><?= tohtml( _("TITLE")) ?></label>
		<select class="form-select" name="v_mailcraft_accounts" id="v_mailcraft_accounts">
			<option value="default" <?= $v_mailcraft_accounts == "default" ? "selected" : "" ?>><?= tohtml($v_mailcraft_above ? _("Default (allowed)") : _("Default (not allowed)")) ?></option>
			<option value="yes" <?= $v_mailcraft_accounts == "yes" ? "selected" : "" ?>><?= tohtml( _("Allowed")) ?></option>
			<option value="no" <?= $v_mailcraft_accounts == "no" ? "selected" : "" ?>><?= tohtml( _("Not allowed")) ?></option>
		</select>
	</div>
<?php } ?>
'''.replace('ARGS', args).replace('ABOVE', above).replace('TITLE', title)
    # (A template has no "use function" for it, as the pages' own scripts have)
    text = text.replace('quoteshellarg(', r'\Hestiacp\quoteshellarg\quoteshellarg(')
    return ''.join(indent + line + '\n' for line in text.split('\n')[:-1])


# -- the server ---------------------------------------------------------------------------------
edit(WEB + '/edit/server/index.php', [
    ('''	if (!empty($_SESSION["MAIL_SYSTEM"])) {
		// Update webmail url
''', '''	// Personal accounts in MailCraft, for the whole server
	if (empty($_SESSION["error_msg"]) && isset($_POST["v_mailcraft_accounts_shown"])) {
		exec(HESTIA_CMD . "v-list-mailcraft-accounts", $output, $return_var);
		$mailcraft_accounts = explode(" ", trim($output[0] ?? ""))[0] == "yes" ? "yes" : "no";
		unset($output);
		$new_mailcraft_accounts = empty($_POST["v_mailcraft_accounts"]) ? "no" : "yes";
		if ($new_mailcraft_accounts !== $mailcraft_accounts) {
			exec(
				HESTIA_CMD . "v-change-mailcraft-accounts " . quoteshellarg($new_mailcraft_accounts),
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			$v_mail_adv = "yes";
		}
	}
	if (!empty($_SESSION["MAIL_SYSTEM"])) {
		// Update webmail url
'''),
])
edit(WEB + '/templates/pages/edit_server.php', [
    ('''						<div class="form-check u-mt20">
							<input
								x-model="hasSmtpRelay"
''', '''						<?php if (in_array("mailcraft", explode(",", $_SESSION["WEBMAIL_SYSTEM"] ?? ""))) { ?>
							<?php
								exec(HESTIA_CMD . "v-list-mailcraft-accounts", $mailcraft_accounts_out, $mailcraft_accounts_code);
								$v_mailcraft_accounts = explode(" ", trim($mailcraft_accounts_out[0] ?? ""))[0] == "yes" ? "yes" : "no";
							?>
							<div class="form-check u-mt20">
								<input type="hidden" name="v_mailcraft_accounts_shown" value="1">
								<input
									class="form-check-input"
									type="checkbox"
									name="v_mailcraft_accounts"
									id="v_mailcraft_accounts"
									<?= $v_mailcraft_accounts == "yes" ? "checked" : "" ?>
								>
								<label for="v_mailcraft_accounts">
									<?= tohtml( _("Allow personal accounts in MailCraft")) ?>
								</label>
								<p class="hint">
									<?= tohtml( _("Ticked, everybody may add mailboxes they have with other providers (Gmail, Yahoo and others) to the webmail, and this server relays them. It can also be set for a user, a mail domain or a mailbox, on their own pages.")) ?>
								</p>
							</div>
						<?php } ?>
						<div class="form-check u-mt20">
							<input
								x-model="hasSmtpRelay"
'''),
])

# -- a user -------------------------------------------------------------------------------------
USER = '''quoteshellarg(trim($v_username, "'"))'''
edit(WEB + '/edit/user/index.php', [
    ('''	// Check token
	verify_csrf($_POST);

	// A non-ROOT_USER admin must never modify the ROOT_USER account
''', '''	// Check token
	verify_csrf($_POST);

''' + saving('\t', USER, "for the user's mail domains") + '''
	// A non-ROOT_USER admin must never modify the ROOT_USER account
'''),
])
edit(WEB + '/templates/pages/edit_user.php', [
    ('''				<input type="hidden" name="v_username" value="<?= tohtml(trim($v_username, "'")) ?>">
			</div>
''', '''				<input type="hidden" name="v_username" value="<?= tohtml(trim($v_username, "'")) ?>">
			</div>
''' + choice('\t\t\t', USER, '""', "Personal accounts in MailCraft (this user's mail domains)")),
])

# -- a mail domain, and a mailbox ---------------------------------------------------------------
DOMAIN = '$user . " " . quoteshellarg($v_domain)'
ACCOUNT = DOMAIN + ' . " " . quoteshellarg($v_account)'
# Each form is found by the condition it starts with, not by what Hestia does after the token
# check: that changes between versions
def form(account):
    return '''	!empty($_GET["domain"]) &&
	%sempty($_GET["account"]) &&
	$read_only !== true
) {
	// Check token
	verify_csrf($_POST);
''' % account


edit(WEB + '/edit/mail/index.php', [
    (form(''), form('') + '\n' + saving('\t', DOMAIN, 'for the mail domain')),
    (form('!'), form('!') + '\n' + saving('\t', ACCOUNT, 'for the mailbox')),
])
edit(WEB + '/templates/pages/edit_mail.php', [
    ('''						<option value="disabled" <?php if (htmlentities(trim($v_webmail,"'")) == 'disabled') { echo "selected"; }?>><?= tohtml( _("Disabled")) ?></option>
					</select>
				</div>
			<?php } ?>
''', '''						<option value="disabled" <?php if (htmlentities(trim($v_webmail,"'")) == 'disabled') { echo "selected"; }?>><?= tohtml( _("Disabled")) ?></option>
					</select>
				</div>
			<?php } ?>
''' + choice('\t\t\t', DOMAIN, '$user', "Personal accounts in MailCraft (this mail domain's mailboxes)")),
])
edit(WEB + '/templates/pages/edit_mail_acc.php', [
    ('''					<div class="u-mb10">
						<label for="v_send_email" class="form-label">
''', choice('\t\t\t\t\t', ACCOUNT, DOMAIN, 'Personal accounts in MailCraft (this mailbox)') + '''					<div class="u-mb10">
						<label for="v_send_email" class="form-label">
'''),
])
print('patched')
