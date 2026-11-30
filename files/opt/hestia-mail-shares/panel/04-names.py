"""Hestia panel: the name of a mail account's owner, on the pages that add and edit a mail account
(v-change-mail-account-name, v-list-mail-account-name). Run with the web/ directory, after 03-new-folder.py."""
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


# The page that edits a mail account
edit(WEB + '/edit/mail/index.php', [
    ('''	// Shared with: the other accounts of the domain, and what each may do with this mailbox
''', '''	// Whose mailbox it is: the name it has in the organisation's contact list, and whether it is listed
	$v_name = "";
	$v_listed = "yes";
	exec(
		HESTIA_CMD .
			"v-list-mail-account-name " .
			$user .
			" " .
			quoteshellarg($v_domain) .
			" " .
			quoteshellarg($v_account) .
			" json",
		$output,
		$return_var,
	);
	if ($return_var == 0) {
		$named = json_decode(implode("", $output), true) ?: [];
		$v_name = (string) ($named["NAME"] ?? "");
		$v_listed = ($named["LISTED"] ?? "yes") == "no" ? "no" : "yes";
	}
	unset($output);

	// Shared with: the other accounts of the domain, and what each may do with this mailbox
'''),
    ('''	// Change who the mailbox is shared with
''', '''	// Change whose mailbox it is
	if (isset($_POST["v_name_present"]) && empty($_SESSION["error_msg"])) {
		$new_name = trim((string) ($_POST["v_name"] ?? ""));
		$new_listed = empty($_POST["v_listed"]) ? "no" : "yes";
		if ($new_name !== $v_name || $new_listed !== $v_listed) {
			exec(
				HESTIA_CMD .
					"v-change-mail-account-name " .
					$v_username .
					" " .
					quoteshellarg($v_domain) .
					" " .
					quoteshellarg($v_account) .
					" " .
					quoteshellarg($new_name) .
					" " .
					$new_listed,
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			if ($return_var == 0) {
				$v_listed = $new_listed;
			}
			$v_name = $new_name;
		}
	}

	// Change who the mailbox is shared with
'''),
])
edit(WEB + '/templates/pages/edit_mail_acc.php', [
    ('''						<input type="hidden" name="v_account" value="<?= tohtml(trim($v_account, "'")) ?>" class="js-account-input">
					</div>
''', '''						<input type="hidden" name="v_account" value="<?= tohtml(trim($v_account, "'")) ?>" class="js-account-input">
					</div>
					<div class="u-mb10">
						<input type="hidden" name="v_name_present" value="1">
						<label for="v_name" class="form-label">
							<?= tohtml( _("Name")) ?> <span class="optional">(<?= tohtml( _("whose mailbox it is, in the organization's contact list")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_name" id="v_name" maxlength="100" value="<?= tohtml($v_name ?? "") ?>">
					</div>
					<div class="form-check u-mb10">
						<input class="form-check-input" type="checkbox" name="v_listed" id="v_listed" <?php if (($v_listed ?? "yes") != "no") echo "checked"; ?>>
						<label for="v_listed"><?= tohtml( _("Show in the organization's contact list")) ?></label>
					</div>
'''),
])

# The page that adds one
edit(WEB + '/add/mail/index.php', [
    ('''				$v_quota,
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if (file_exists($v_password)) {
''', '''				$v_quota,
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		// Whose mailbox it is, for the organisation's contact list (it is listed there either way)
		if ($return_var == 0) {
			exec(
				HESTIA_CMD .
					"v-change-mail-account-name " .
					$user .
					" " .
					$v_domain .
					" " .
					$v_account .
					" " .
					quoteshellarg(trim((string) ($_POST["v_name"] ?? ""))),
				$output,
				$name_return_var,
			);
			if ($name_return_var != 0) {
				check_return_code($name_return_var, $output);
			}
			unset($output);
		}
		if (file_exists($v_password)) {
'''),
])
edit(WEB + '/templates/pages/add_mail_acc.php', [
    ('''						<input type="text" class="form-control js-account-input" name="v_account" id="v_account" value="<?= tohtml(trim($v_account, "'")) ?>" required>
					</div>
''', '''						<input type="text" class="form-control js-account-input" name="v_account" id="v_account" value="<?= tohtml(trim($v_account, "'")) ?>" required>
					</div>
					<div class="u-mb10">
						<label for="v_name" class="form-label">
							<?= tohtml( _("Name")) ?> <span class="optional">(<?= tohtml( _("whose mailbox it is, in the organization's contact list")) ?>)</span>
						</label>
						<input type="text" class="form-control" name="v_name" id="v_name" maxlength="100" value="<?= tohtml(empty($_SESSION["ok_msg"]) ? ($_POST["v_name"] ?? "") : "") ?>">
					</div>
'''),
])
print('panel patched')
