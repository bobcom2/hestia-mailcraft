"""Hestia panel: the Edit User page's setting for two-factor authentication by email (codes sent to
the contact email address at login, v-change-user-2fa-email), next to the authenticator app's.
Each user turns it on or off for themselves (and an administrator for any user). Run with the
web/ directory."""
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


READ = '''$v_twofa = $data[$v_username]["TWOFA"];
$v_qrcode = $data[$v_username]["QRCODE"];
'''
READ_NEW = '''$v_twofa = $data[$v_username]["TWOFA"];
$v_qrcode = $data[$v_username]["QRCODE"];
// Two-factor authentication by email (v-list-user-2fa-email)
exec(HESTIA_CMD . "v-list-user-2fa-email " . quoteshellarg($v_username) . " json", $output, $return_var);
$v_twofa_email = $return_var === 0 ? (json_decode(implode("", $output), true)["EMAIL2FA"] ?? "no") : "no";
unset($output);
'''

SAVE_AT = '''	// Change full name
	if ($v_name != $_POST["v_name"]) {'''
SAVE_NEW = '''	// Two-factor authentication by email (after the contact address, which the codes go to)
	$v_twofa_email_new = !empty($_POST["v_twofa_email"]) ? "yes" : "no";
	if ($v_twofa_email_new !== $v_twofa_email && empty($_SESSION["error_msg"])) {
		exec(
			HESTIA_CMD . "v-change-user-2fa-email " . quoteshellarg($v_username) . " " . $v_twofa_email_new,
			$output,
			$return_var,
		);
		check_return_code($return_var, $output);
		unset($output);
		if ($return_var === 0) {
			$v_twofa_email = $v_twofa_email_new;
		}
	}

''' + SAVE_AT

FORM_AT = '''						<div class="u-mb10">
							<img class="qr-code" src="<?= tohtml($v_qrcode) ?>" alt="<?= tohtml( _("2FA QR Code")) ?>">
						</div>
					<?php } ?>
'''
FORM_NEW = FORM_AT + '''					<div class="form-check">
						<input class="form-check-input" type="checkbox" name="v_twofa_email" id="v_twofa_email" <?php if (($v_twofa_email ?? "no") === "yes") echo 'checked' ?>>
						<label for="v_twofa_email">
							<?= tohtml( _("Enable two-factor authentication by email (a login code is sent to the contact email address)")) ?>
						</label>
					</div>
'''

edit(WEB + '/edit/user/index.php', [(READ, READ_NEW), (SAVE_AT, SAVE_NEW)])
edit(WEB + '/templates/pages/edit_user.php', [(FORM_AT, FORM_NEW)])
print('patched')
