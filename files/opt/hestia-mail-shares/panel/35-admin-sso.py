"""Hestia panel: "Open mailbox" for administrators on the mail account's edit page (admin
mailbox SSO, v-add-mail-account-sso via /edit/mail/sso.php): read-only, or with full access
for a reason given. Shown where MailCraft is one of the webmail clients. Run with the web/
directory."""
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


SECTION = '''	</form>

	<?php include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
	if (hcp_can("mail_open") && in_array("mailcraft", explode(",", $_SESSION["WEBMAIL_SYSTEM"] ?? ""))) {
		$sso_fields = [
			"token" => $_SESSION["token"],
			"user" => (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : ($_GET["user"] ?? $_SESSION["user"])),
			"domain" => (string) ($_GET["domain"] ?? ""),
			"account" => (string) ($_GET["account"] ?? ""),
		];
	?>
		<div class="form-container form-container-wide u-mt20" id="mailbox-sso">
			<p class="form-label u-mb5"><?= tohtml( _("Open mailbox")) ?> <span class="optional">(<?= tohtml( _("troubleshooting, in MailCraft, without the password")) ?>)</span></p>
			<p class="hint u-mb10"><?= tohtml( _("The owner gets an email each time saying who opened it, when and how. The access ends at sign-out or after 2 hours without use.")) ?></p>
			<div style="display:flex;gap:10px;align-items:flex-start;flex-wrap:wrap;">
				<form method="post" action="/edit/mail/sso.php" target="_blank">
					<?php foreach ($sso_fields as $name => $value) { ?><input type="hidden" name="<?= $name ?>" value="<?= tohtml($value) ?>"><?php } ?>
					<input type="hidden" name="mode" value="read">
					<button type="submit" class="button button-secondary">
						<i class="fas fa-eye icon-blue"></i><?= tohtml( _("Open read-only")) ?>
					</button>
				</form>
				<?php if (hcp_can("mail_open_full")) { ?>
				<form method="post" action="/edit/mail/sso.php" target="_blank" style="display:flex;gap:10px;flex:1 1 360px;flex-wrap:wrap;">
					<?php foreach ($sso_fields as $name => $value) { ?><input type="hidden" name="<?= $name ?>" value="<?= tohtml($value) ?>"><?php } ?>
					<input type="hidden" name="mode" value="full">
					<input type="text" class="form-control" style="flex:1 1 220px;" name="reason" maxlength="300" required
						placeholder="<?= tohtml( _("Reason for full access (sent to the owner)")) ?>" aria-label="<?= tohtml( _("Reason for full access")) ?>">
					<button type="submit" class="button button-secondary">
						<i class="fas fa-unlock icon-red"></i><?= tohtml( _("Open with full access")) ?>
					</button>
				</form>
				<?php } ?>
			</div>
		</div>
	<?php } ?>

</div>'''

# the section as it was before roles (2026-12-13): an install that has it is upgraded in place
OLD_SECTION = '''	</form>

	<?php if ($_SESSION["userContext"] === "admin" && in_array("mailcraft", explode(",", $_SESSION["WEBMAIL_SYSTEM"] ?? ""))) {
		$sso_fields = [
			"token" => $_SESSION["token"],
			"user" => (string) (!empty($_SESSION["look"]) ? $_SESSION["look"] : ($_GET["user"] ?? $_SESSION["user"])),
			"domain" => (string) ($_GET["domain"] ?? ""),
			"account" => (string) ($_GET["account"] ?? ""),
		];
	?>
		<div class="form-container form-container-wide u-mt20" id="mailbox-sso">
			<p class="form-label u-mb5"><?= tohtml( _("Open mailbox")) ?> <span class="optional">(<?= tohtml( _("troubleshooting, in MailCraft, without the password")) ?>)</span></p>
			<p class="hint u-mb10"><?= tohtml( _("The owner gets an email each time saying who opened it, when and how. The access ends at sign-out or after 2 hours without use.")) ?></p>
			<div style="display:flex;gap:10px;align-items:flex-start;flex-wrap:wrap;">
				<form method="post" action="/edit/mail/sso.php" target="_blank">
					<?php foreach ($sso_fields as $name => $value) { ?><input type="hidden" name="<?= $name ?>" value="<?= tohtml($value) ?>"><?php } ?>
					<input type="hidden" name="mode" value="read">
					<button type="submit" class="button button-secondary">
						<i class="fas fa-eye icon-blue"></i><?= tohtml( _("Open read-only")) ?>
					</button>
				</form>
				<form method="post" action="/edit/mail/sso.php" target="_blank" style="display:flex;gap:10px;flex:1 1 360px;flex-wrap:wrap;">
					<?php foreach ($sso_fields as $name => $value) { ?><input type="hidden" name="<?= $name ?>" value="<?= tohtml($value) ?>"><?php } ?>
					<input type="hidden" name="mode" value="full">
					<input type="text" class="form-control" style="flex:1 1 220px;" name="reason" maxlength="300" required
						placeholder="<?= tohtml( _("Reason for full access (sent to the owner)")) ?>" aria-label="<?= tohtml( _("Reason for full access")) ?>">
					<button type="submit" class="button button-secondary">
						<i class="fas fa-unlock icon-red"></i><?= tohtml( _("Open with full access")) ?>
					</button>
				</form>
			</div>
		</div>
	<?php } ?>

</div>'''

PAGE = WEB + '/templates/pages/edit_mail_acc.php'
if OLD_SECTION.split('\n', 2)[2] in open(PAGE, encoding='utf-8', newline='').read().replace('\r\n', '\n'):
    edit(PAGE, [(OLD_SECTION, SECTION)])
else:
    edit(PAGE, [('''	</form>

</div>''', SECTION)])
