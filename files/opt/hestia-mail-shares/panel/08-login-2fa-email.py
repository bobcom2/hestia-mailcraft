"""Hestia panel: two-factor authentication by email on the login page. After a correct password, a
user with codes by email on (v-change-user-2fa-email) gets a 6-digit code at their contact email
address (v-send-user-2fa-email-code) and logs in with it (v-check-user-2fa-email). A user who also
has an authenticator app can use either: the page then offers to email a code. Run with the web/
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


HELPERS = '''// Two-factor authentication by email (v-list-user-2fa-email): the methods a user has, as
// ["email" => the masked contact address, or false when codes by email are off, "app" => bool,
// "error" => true when they could not be read: the login is then refused, never let through]
function hcp_twofa_methods($user) {
	exec(HESTIA_CMD . "v-list-user-2fa-email " . quoteshellarg($user) . " json", $output, $return_var);
	$data = $return_var === 0 ? json_decode(implode("", $output), true) : null;
	if (!is_array($data) || !isset($data["EMAIL2FA"], $data["APP2FA"])) {
		return ["email" => false, "app" => false, "error" => true];
	}
	return [
		"email" => $data["EMAIL2FA"] === "yes" ? (string) ($data["CONTACT_MASKED"] ?? "") : false,
		"app" => $data["APP2FA"] === "yes",
		"error" => false,
	];
}

// Email a new login code (v-send-user-2fa-email-code): "sent", "wait" (one was sent less than a
// minute ago), "hour" (too many this hour) or "failed"
function hcp_twofa_email_send($user, $ip) {
	exec(
		HESTIA_CMD . "v-send-user-2fa-email-code " . quoteshellarg($user) . " " . quoteshellarg($ip),
		$output,
		$return_var,
	);
	if ($return_var === 0) {
		return "sent";
	}
	if ($return_var === 8) {
		return str_contains(implode(" ", $output), "hour") ? "hour" : "wait";
	}
	return "failed";
}

// What the two-factor page says about a code sent by email
function hcp_twofa_email_note($result) {
	switch ($result) {
		case "sent":
			return _("A new code has been sent by email.");
		case "wait":
			return _("A code was sent less than a minute ago: use that one, or wait a minute before asking for another.");
		case "hour":
			return _("Too many codes were sent in the last hour: use the last one you received, or try again later.");
		case "failed":
			return _("The code could not be sent.");
	}
	return "";
}

function authenticate_user($user, $password, $twofa = "") {'''

OLD_2FA = '''				if ($data[$user]["TWOFA"] != "") {
					if (empty($twofa)) {
						$_SESSION["login"]["username"] = $user;
						$_SESSION["login"]["password"] = $password;
						return false;
					} else {
						if (strlen($twofa) < 10) {
							$v_twofa = quoteshellarg($twofa);
							exec(
								HESTIA_CMD . "v-check-user-2fa " . $v_user . " " . $v_twofa,
								$output,
								$return_var,
							);
							unset($output);
'''
NEW_2FA = '''				$twofa_methods = hcp_twofa_methods($user);
				if ($twofa_methods["error"]) {
					// Fail closed: without knowing the user's second factors, nobody gets in
					sleep(2);
					return _("Two-factor authentication could not be checked, please try again later.");
				}
				if ($data[$user]["TWOFA"] != "" || $twofa_methods["email"] !== false) {
					if (empty($twofa)) {
						$_SESSION["login"]["username"] = $user;
						$_SESSION["login"]["password"] = $password;
						// Codes by email only: send one now (with an app too, the page offers it)
						if ($twofa_methods["email"] !== false && $data[$user]["TWOFA"] == "") {
							$_SESSION["twofa_email_note"] = hcp_twofa_email_note(hcp_twofa_email_send($user, $ip));
						}
						return false;
					} else {
						if (strlen($twofa) < 10) {
							$v_twofa = quoteshellarg($twofa);
							// The authenticator app first (no side effects), then a code sent by email
							$return_var = 9;
							if ($data[$user]["TWOFA"] != "") {
								exec(
									HESTIA_CMD . "v-check-user-2fa " . $v_user . " " . $v_twofa,
									$output,
									$return_var,
								);
								unset($output);
							}
							if ($return_var !== 0 && $twofa_methods["email"] !== false) {
								exec(
									HESTIA_CMD . "v-check-user-2fa-email " . $v_user . " " . $v_twofa,
									$output,
									$return_var,
								);
							}
							unset($output);
'''

OLD_FLOW = '''if (
	!empty($_SESSION["login"]["username"]) &&
	!empty($_SESSION["login"]["password"]) &&
	!empty($_POST["twofa"])
) {'''
NEW_FLOW = '''if (
	!empty($_SESSION["login"]["username"]) &&
	!empty($_SESSION["login"]["password"]) &&
	!empty($_POST["twofa_email"])
) {
	// "Email me a code" on the two-factor page (only reached after a correct password)
	if (verify_csrf($_POST, true)) {
		$_SESSION["twofa_email_note"] = hcp_twofa_email_note(
			hcp_twofa_email_send($_SESSION["login"]["username"], get_real_user_ip()),
		);
	}
	unset($_POST);
} elseif (
	!empty($_SESSION["login"]["username"]) &&
	!empty($_SESSION["login"]["password"]) &&
	!empty($_POST["twofa"])
) {'''

OLD_NAME = '''		$_SESSION["login"]["username"] = $_POST["user"];
'''
NEW_NAME = '''		// Another name ends a login that already passed the password (the two-factor step), so
		// that step only ever acts for the account whose password was checked
		if (
			!empty($_SESSION["login"]["password"]) &&
			($_SESSION["login"]["username"] ?? "") !== $_POST["user"]
		) {
			unset($_SESSION["login"]);
		}
		$_SESSION["login"]["username"] = $_POST["user"];
'''

edit(WEB + '/login/index.php', [
    ('function authenticate_user($user, $password, $twofa = "") {', HELPERS),
    (OLD_NAME, NEW_NAME),
    (OLD_2FA, NEW_2FA),
    (OLD_FLOW, NEW_FLOW),
])

OLD_TOKEN = '''		<?php if (!empty($error)) { ?>
			<p class="error"><?= tohtml($error) ?></p>
		<?php } ?>
		<div class="u-mb20">
			<label for="twofa" class="form-label u-side-by-side">
				<?= tohtml( _("2FA Token")) ?>
				<a class="login-form-link" href="/reset2fa/">
					<?= tohtml( _("Forgot Token")) ?>
				</a>
			</label>'''
NEW_TOKEN = '''		<?php if (!empty($error)) { ?>
			<p class="error"><?= tohtml($error) ?></p>
		<?php } ?>
		<?php
		$twofa_ways = function_exists("hcp_twofa_methods") ? hcp_twofa_methods($_SESSION["login"]["username"]) : ["email" => false, "app" => true];
		if (!empty($twofa_ways["error"])) {
			$twofa_ways = ["email" => false, "app" => true];
		}
		$twofa_note = $_SESSION["twofa_email_note"] ?? "";
		unset($_SESSION["twofa_email_note"]);
		?>
		<?php if ($twofa_note !== "") { ?>
			<p class="u-mb10"><?= tohtml($twofa_note) ?></p>
		<?php } ?>
		<?php if ($twofa_ways["email"] !== false && !$twofa_ways["app"]) { ?>
			<p class="u-mb10"><?= tohtml(sprintf(_("Enter the login code sent to %s. Codes are valid for 10 minutes."), $twofa_ways["email"])) ?></p>
		<?php } elseif ($twofa_ways["email"] !== false) { ?>
			<p class="u-mb10"><?= tohtml(sprintf(_("Enter the code from your authenticator app, or have a code sent to %s."), $twofa_ways["email"])) ?></p>
		<?php } ?>
		<div class="u-mb20">
			<label for="twofa" class="form-label u-side-by-side">
				<?= tohtml($twofa_ways["email"] !== false && !$twofa_ways["app"] ? _("Code") : _("2FA Token")) ?>
				<?php if ($twofa_ways["app"]) { ?>
				<a class="login-form-link" href="/reset2fa/">
					<?= tohtml( _("Forgot Token")) ?>
				</a>
				<?php } ?>
			</label>'''

OLD_END = '''			<a href="/login/?logout" class="button button-secondary">
				<?= tohtml( _("Back")) ?>
			</a>
		</div>
	</form>
</div>'''
NEW_END = '''			<a href="/login/?logout" class="button button-secondary">
				<?= tohtml( _("Back")) ?>
			</a>
		</div>
	</form>
	<?php if ($twofa_ways["email"] !== false) { ?>
		<form method="post" action="/login/" class="u-mt20">
			<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
			<input type="hidden" name="twofa_email" value="1">
			<button type="submit" class="button button-secondary">
				<i class="fas fa-envelope"></i><?= tohtml($twofa_ways["app"] ? _("Email me a code") : _("Send a new code")) ?>
			</button>
		</form>
	<?php } ?>
</div>'''

edit(WEB + '/templates/pages/login/login_2.php', [
    (OLD_TOKEN, NEW_TOKEN),
    (OLD_END, NEW_END),
])
print('patched')
