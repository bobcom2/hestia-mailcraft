"""Hestia panel: whether mail sent from a mailbox in MailCraft goes out under its owner's name
(the FROM of v-change-mail-account-name). Run with the web/ directory, after 04-names.py."""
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


edit(WEB + '/edit/mail/index.php', [
    ('''	$v_name = "";
	$v_listed = "yes";
''', '''	$v_name = "";
	$v_listed = "yes";
	$v_from_name = "no";
'''),
    ('''		$v_listed = ($named["LISTED"] ?? "yes") == "no" ? "no" : "yes";
''', '''		$v_listed = ($named["LISTED"] ?? "yes") == "no" ? "no" : "yes";
		$v_from_name = ($named["FROM"] ?? "no") == "yes" ? "yes" : "no";
'''),
    ('''		$new_listed = empty($_POST["v_listed"]) ? "no" : "yes";
		if ($new_name !== $v_name || $new_listed !== $v_listed) {
''', '''		$new_listed = empty($_POST["v_listed"]) ? "no" : "yes";
		$new_from_name = empty($_POST["v_from_name"]) || $new_name === "" ? "no" : "yes";
		if ($new_name !== $v_name || $new_listed !== $v_listed || $new_from_name !== $v_from_name) {
'''),
    ('''					quoteshellarg($new_name) .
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
''', '''					quoteshellarg($new_name) .
					" " .
					$new_listed .
					" " .
					$new_from_name,
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			if ($return_var == 0) {
				$v_listed = $new_listed;
				$v_from_name = $new_from_name;
			}
'''),
])
edit(WEB + '/templates/pages/edit_mail_acc.php', [
    ('''						<label for="v_listed"><?= tohtml( _("Show in the organization's contact list")) ?></label>
					</div>
''', '''						<label for="v_listed"><?= tohtml( _("Show in the organization's contact list")) ?></label>
					</div>
					<div class="form-check u-mb10">
						<input class="form-check-input" type="checkbox" name="v_from_name" id="v_from_name" <?php if (($v_from_name ?? "no") == "yes") echo "checked"; ?>>
						<label for="v_from_name"><?= tohtml( _("Send mail under this name (the From name, in MailCraft)")) ?></label>
					</div>
'''),
])
edit(WEB + '/add/mail/index.php', [
    ('''					quoteshellarg(trim((string) ($_POST["v_name"] ?? ""))),
				$output,
				$name_return_var,
''', '''					quoteshellarg(trim((string) ($_POST["v_name"] ?? ""))) .
					" yes " .
					(empty($_POST["v_from_name"]) || trim((string) ($_POST["v_name"] ?? "")) === "" ? "no" : "yes"),
				$output,
				$name_return_var,
'''),
])
edit(WEB + '/templates/pages/add_mail_acc.php', [
    ('''value="<?= tohtml(empty($_SESSION["ok_msg"]) ? ($_POST["v_name"] ?? "") : "") ?>">
					</div>
''', '''value="<?= tohtml(empty($_SESSION["ok_msg"]) ? ($_POST["v_name"] ?? "") : "") ?>">
					</div>
					<div class="form-check u-mb10">
						<input class="form-check-input" type="checkbox" name="v_from_name" id="v_from_name" <?php if (empty($_POST) || !empty($_POST["v_from_name"])) echo "checked"; ?>>
						<label for="v_from_name"><?= tohtml( _("Send mail under this name (the From name, in MailCraft)")) ?></label>
					</div>
'''),
])
print('panel patched')
