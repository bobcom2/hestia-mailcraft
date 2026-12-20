"""Hestia panel: the security phrase setting on the Edit User page (v-manage-login-phrase), next to
the two-factor settings. Only the account's own owner sees and changes it (not an administrator
editing someone else, not one looking in as the user); blank clears it. "Forget my browsers" makes
every browser sign in once more before it shows the phrase. Run with the web/ directory."""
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


READ = '''
$v_qrcode = $data[$v_username]["QRCODE"];
'''
READ_NEW = READ + '''// The security phrase on the password page (v-manage-login-phrase): the owner's own only
$v_phrase_own = $v_username === ($_SESSION["user"] ?? "") && empty($_SESSION["look"]);
$v_phrase = "";
$v_phrase_browsers = 0;
if ($v_phrase_own) {
	exec(HESTIA_CMD . "v-manage-login-phrase " . quoteshellarg("panel:" . $v_username) . " get json", $output, $return_var);
	$hcp_phrase_data = $return_var === 0 ? json_decode(implode("", $output), true) : null;
	$v_phrase = is_array($hcp_phrase_data) ? (string) ($hcp_phrase_data["PHRASE"] ?? "") : "";
	$v_phrase_browsers = is_array($hcp_phrase_data) ? (int) ($hcp_phrase_data["BROWSERS"] ?? 0) : 0;
	unset($output);
}
'''
SAVE_AT = '''	// Change full name
	if ($v_name != $_POST["v_name"]) {'''
SAVE_NEW = '''	// The security phrase (the owner's own): blank clears it
	if ($v_phrase_own && isset($_POST["v_phrase"]) && empty($_SESSION["error_msg"])) {
		$v_phrase_new = trim(preg_replace("/\\\\s+/", " ", (string) $_POST["v_phrase"]));
		if ($v_phrase_new !== $v_phrase) {
			$hcp_cmd = "v-manage-login-phrase " . quoteshellarg("panel:" . $v_username) . " " .
				($v_phrase_new === "" ? "clear" : "set " . quoteshellarg($v_phrase_new));
			exec(HESTIA_CMD . $hcp_cmd, $output, $return_var);
			check_return_code($return_var, $output);
			unset($output);
			if ($return_var === 0) {
				$v_phrase = $v_phrase_new;
			}
		}
		if (!empty($_POST["v_phrase_forget"]) && empty($_SESSION["error_msg"])) {
			exec(HESTIA_CMD . "v-manage-login-phrase " . quoteshellarg("panel:" . $v_username) . " forget", $output, $return_var);
			check_return_code($return_var, $output);
			unset($output);
			$v_phrase_browsers = 0;
		}
	}

''' + SAVE_AT

FORM_AT = '''							<?= tohtml( _("Enable two-factor authentication by email (a login code is sent to the contact email address)")) ?>
						</label>
					</div>
'''
FORM_NEW = FORM_AT + '''					<?php if (!empty($v_phrase_own)) { ?>
						<div class="u-mt15">
							<label for="v_phrase" class="form-label"><?= tohtml( _("Security phrase")) ?></label>
							<input type="text" class="form-control" name="v_phrase" id="v_phrase" maxlength="60" autocomplete="off" spellcheck="false" value="<?= tohtml($v_phrase ?? "") ?>">
							<p class="hint u-mt5"><?= tohtml( _("Shown on the password page after you type your name, in browsers you've signed in with before, and on top of the login-code emails. A copy of the page on another address can't show it: if it's missing or wrong, don't type your password. 3 to 60 characters; leave blank for none.")) ?></p>
							<?php if (($v_phrase_browsers ?? 0) > 0) { ?>
								<div class="form-check u-mt5">
									<input class="form-check-input" type="checkbox" name="v_phrase_forget" id="v_phrase_forget" value="1">
									<label for="v_phrase_forget"><?= tohtml(sprintf(_("Forget the %d browser(s) that show it (each shows it again after its next sign-in)"), $v_phrase_browsers)) ?></label>
								</div>
							<?php } ?>
						</div>
					<?php } ?>
'''

edit(WEB + '/edit/user/index.php', [(READ, READ_NEW), (SAVE_AT, SAVE_NEW)])
edit(WEB + '/templates/pages/edit_user.php', [(FORM_AT, FORM_NEW)])
print('patched')
