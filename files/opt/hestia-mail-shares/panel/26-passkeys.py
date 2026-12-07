"""Hestia panel: passkeys on the login page (v-add-user-passkey, v-check-user-passkey). After a
correct password, an account with passkeys gets the two-factor page with "Use a passkey": the
device's fingerprint, face or PIN signs the server's challenge and that is the second factor. An
account that needs a passkey (v-change-user-passkey USER require) takes nothing else; one whose
passkeys are its only second factor may go on without one ("Continue without a passkey"), and the
sign-in is then marked as from a device it doesn't trust. Run with the web/ directory."""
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


HELPERS = '''// Passkeys (v-list-user-passkeys): ["count" => how many, "require" => the account takes nothing
// else, "ids" => what navigator.credentials.get() may use, "rp" => the domain they are made for,
// "error" => they could not be read: the login is then refused, never let through]
function hcp_passkeys($user) {
	exec(HESTIA_CMD . "v-list-user-passkeys " . quoteshellarg($user) . " options", $output, $return_var);
	$data = $return_var === 0 ? json_decode(implode("", $output), true) : null;
	if (!is_array($data) || !isset($data["COUNT"], $data["RP_ID"])) {
		return ["count" => 0, "require" => false, "ids" => [], "rp" => "", "error" => true];
	}
	return [
		"count" => (int) $data["COUNT"],
		"require" => $data["REQUIRE"] === "yes",
		"ids" => is_array($data["IDS"] ?? null) ? $data["IDS"] : [],
		"rp" => (string) $data["RP_ID"],
		"error" => false,
	];
}

// The page's answer from navigator.credentials.get(), checked against the challenge this session
// made for it (used once, whatever the answer)
function hcp_passkey_check($user) {
	$challenge = (string) ($_SESSION["passkey_challenge"] ?? "");
	unset($_SESSION["passkey_challenge"]);
	$answer = (string) ($_POST["passkey"] ?? "");
	if ($challenge === "" || $answer === "" || strlen($answer) > 48000) {
		return false;
	}
	exec(
		HESTIA_CMD . "v-check-user-passkey " . quoteshellarg($user) . " " . quoteshellarg($challenge) . " " .
			quoteshellarg(base64_encode($answer)) . " " . quoteshellarg(get_real_user_ip()),
		$output,
		$return_var,
	);
	return $return_var === 0;
}

function authenticate_user($user, $password, $twofa = "") {'''

OLD_READ = '''				$twofa_methods = hcp_twofa_methods($user);
				if ($twofa_methods["error"]) {
					// Fail closed: without knowing the user's second factors, nobody gets in
					sleep(2);
					return _("Two-factor authentication could not be checked, please try again later.");
				}
				if ($data[$user]["TWOFA"] != "" || $twofa_methods["email"] !== false) {'''
NEW_READ = '''				$twofa_methods = hcp_twofa_methods($user);
				$passkeys = hcp_passkeys($user);
				if ($twofa_methods["error"] || $passkeys["error"]) {
					// Fail closed: without knowing the user's second factors, nobody gets in
					sleep(2);
					return _("Two-factor authentication could not be checked, please try again later.");
				}
				$_SESSION["hcp_trusted"] = "";
				if ($data[$user]["TWOFA"] != "" || $twofa_methods["email"] !== false || $passkeys["count"] > 0) {'''

OLD_SEND = '''						if ($twofa_methods["email"] !== false && $data[$user]["TWOFA"] == "") {'''
NEW_SEND = '''						// (not with passkeys: the page offers one first, and the code on request)
						if ($twofa_methods["email"] !== false && $data[$user]["TWOFA"] == "" && $passkeys["count"] === 0) {'''

OLD_CHECK = '''						if (strlen($twofa) < 10) {
							$v_twofa = quoteshellarg($twofa);'''
NEW_CHECK = '''						if ($twofa === "passkey" || $twofa === "untrusted") {
							// A passkey; or, for an account whose passkeys are its only second factor
							// and that doesn't need one, going on without (a device it doesn't trust)
							$alone = $data[$user]["TWOFA"] == "" && $twofa_methods["email"] === false;
							$ok = $twofa === "passkey"
								? hcp_passkey_check($user)
								: $passkeys["count"] > 0 && $alone && !$passkeys["require"];
							if (!$ok) {
								sleep(2);
								$_SESSION["login"]["username"] = $user;
								$_SESSION["login"]["password"] = $password;
								$v_session_id = quoteshellarg($_POST["token"]);
								exec(
									HESTIA_CMD . "v-log-user-login " . $v_user . " " . $v_ip . " failed " . $v_session_id . " " .
										$v_user_agent . ' yes "Passkey not accepted"',
									$output,
									$return_var,
								);
								unset($output);
								return $twofa === "passkey"
									? _("The passkey was not accepted. Try again, or sign in another way.")
									: _("This account needs a passkey or a code to sign in.");
							}
							$_SESSION["hcp_trusted"] = $twofa === "passkey" ? "yes" : "no";
						} elseif ($passkeys["require"]) {
							sleep(2);
							$_SESSION["login"]["username"] = $user;
							$_SESSION["login"]["password"] = $password;
							return _("This account signs in only with a passkey from one of its devices.");
						} elseif (strlen($twofa) < 10) {
							$v_twofa = quoteshellarg($twofa);'''

edit(WEB + '/login/index.php', [
    ('''function authenticate_user($user, $password, $twofa = "") {''', HELPERS),
    (OLD_READ, NEW_READ),
    (OLD_SEND, NEW_SEND),
    (OLD_CHECK, NEW_CHECK),
])

# the two-factor page
T = WEB + '/templates/pages/login/login_2.php'
edit(T, [
    ('''		$twofa_note = $_SESSION["twofa_email_note"] ?? "";
		unset($_SESSION["twofa_email_note"]);
		?>''', '''		$twofa_note = $_SESSION["twofa_email_note"] ?? "";
		unset($_SESSION["twofa_email_note"]);
		// passkeys (v-list-user-passkeys): a new challenge for each showing of the page
		$pk = function_exists("hcp_passkeys") ? hcp_passkeys($_SESSION["login"]["username"]) : ["count" => 0, "require" => false, "ids" => [], "rp" => ""];
		$pk_codes = ($twofa_ways["app"] || $twofa_ways["email"] !== false) && empty($pk["require"]);
		if ($pk["count"] > 0) {
			$_SESSION["passkey_challenge"] = rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");
		}
		?>'''),
    ('''		<?php if ($twofa_ways["email"] !== false && !$twofa_ways["app"]) { ?>''',
     '''		<?php if ($pk["count"] > 0) { ?>
			<div id="hcp-passkey" class="u-mb20" data-challenge="<?= tohtml($_SESSION["passkey_challenge"]) ?>" data-rp="<?= tohtml($pk["rp"]) ?>" data-ids="<?= tohtml(json_encode($pk["ids"])) ?>">
				<p class="u-mb10"><?= tohtml($pk["require"] ? _("This account signs in with a passkey from one of its devices.") : _("Use the passkey on this device: your fingerprint, face or PIN.")) ?></p>
				<button type="button" class="button" data-passkey>
					<i class="fas fa-fingerprint"></i><?= tohtml(_("Use a passkey")) ?>
				</button>
				<p class="error u-mt10" data-passkey-msg hidden></p>
				<input type="hidden" name="passkey" value="">
			</div>
			<script defer src="/js/hcp-passkey.js?v=<?= (int) @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-passkey.js") ?>"></script>
			<?php if ($pk_codes) { ?>
				<p class="u-mb10"><?= tohtml(_("Or use a code:")) ?></p>
			<?php } ?>
		<?php } ?>
		<?php if (!$pk_codes) { ?>
			<input type="hidden" name="twofa" value="">
		<?php } elseif ($twofa_ways["email"] !== false && !$twofa_ways["app"]) { ?>'''),
    ('''		<div class="u-mb20">
			<label for="twofa" class="form-label u-side-by-side">''', '''		<?php if ($pk_codes) { ?>
		<div class="u-mb20">
			<label for="twofa" class="form-label u-side-by-side">'''),
    ('''			<input type="text" class="form-control" name="twofa" id="twofa" autocomplete="one-time-code" required autofocus>
		</div>
		<div class="u-side-by-side">
			<button type="submit" class="button">
				<i class="fas fa-right-to-bracket"></i><?= tohtml( _("Login")) ?>
			</button>''', '''			<input type="text" class="form-control" name="twofa" id="twofa" autocomplete="one-time-code" required<?= $pk["count"] > 0 ? "" : " autofocus" ?>>
		</div>
		<?php } ?>
		<div class="u-side-by-side">
			<?php if ($pk_codes) { ?>
			<button type="submit" class="button">
				<i class="fas fa-right-to-bracket"></i><?= tohtml( _("Login")) ?>
			</button>
			<?php } ?>'''),
    ('''		<?php if ($twofa_ways["email"] !== false) { ?>
			<button type="submit" form="twofa-resend"''', '''		<?php if ($pk["count"] > 0 && !$pk["require"] && !$twofa_ways["app"] && $twofa_ways["email"] === false) { ?>
			<button type="submit" form="hcp-passkey-skip" class="button button-secondary u-mt15">
				<?= tohtml(_("Continue without a passkey")) ?>
			</button>
		<?php } ?>
		<?php if ($twofa_ways["email"] !== false && empty($pk["require"])) { ?>
			<button type="submit" form="twofa-resend"'''),
    ('''	<?php } ?>
</div>''', '''	<?php } ?>
	<?php if ($pk["count"] > 0 && !$pk["require"]) { ?>
		<form id="hcp-passkey-skip" method="post" action="/login/" hidden>
			<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
			<input type="hidden" name="twofa" value="untrusted">
		</form>
	<?php } ?>
</div>'''),
])
print('patched')
