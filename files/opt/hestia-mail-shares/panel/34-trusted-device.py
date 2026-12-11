"""Hestia panel: trusted devices on the login page (v-check-footprint-trust, v-add-footprint-trust).
The two-factor page offers "Trust this device"; after a sign-in with the second factor where it was
ticked, the browser keeps the cookie hcp_td. A later sign-in on that browser with the right password
skips the second factor when the sign-in looks as usual: the same browser footprint, a country the
account knows, no impossible travel, no VPN or hosting network, no address in the security history,
no run of wrong passwords. Anything else, or anything that can't be checked, asks for the second
factor as before, and the page says what was different. An account that signs in only with a
passkey never skips it. The trust is tied to a signing key the browser makes when the box is
ticked and can't export (js/hcp-trust.js): the password page carries a one-time challenge the key
signs, so a cookie copied to another browser doesn't skip anything. An enrolled device can stand
in instead with its sign-in certificate: the password page has the browser call the device check
(v-change-sys-device-check) with a second one-time challenge. Run with the web/ directory."""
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


edit(WEB + '/login/index.php', [
    ('''				$_SESSION["hcp_trusted"] = "";
				if ($data[$user]["TWOFA"] != "" || $twofa_methods["email"] !== false || $passkeys["count"] > 0) {''',
     '''				$_SESSION["hcp_trusted"] = "";
				// A trusted device whose sign-in looks as usual skips the second factor (never for an
				// account that signs in only with a passkey)
				$hcp_device_ok =
					empty($twofa) &&
					!$passkeys["require"] &&
					function_exists("hcp_td_check") &&
					hcp_td_check($user, $ip);
				if (
					!$hcp_device_ok &&
					($data[$user]["TWOFA"] != "" || $twofa_methods["email"] !== false || $passkeys["count"] > 0)
				) {'''),
    ('''				if (function_exists("hcp_fp_stitch")) {
					hcp_fp_stitch($v_user, $data[$user]["ROLE"], $ip);
				}''',
     '''				if (function_exists("hcp_fp_stitch")) {
					hcp_fp_stitch($v_user, $data[$user]["ROLE"], $ip);
				}
				// "Trust this device" ticked on the two-factor page, after a second factor
				unset($_SESSION["hcp_td_why"]);
				if (
					!empty($twofa) &&
					$twofa !== "untrusted" &&
					!empty($_POST["hcp_trust"]) &&
					function_exists("hcp_td_add")
				) {
					hcp_td_add($v_user, $ip);
				}'''),
])

edit(WEB + '/templates/pages/login/login_2.php', [
    ('''		<?php if ($twofa_note !== "") { ?>''',
     '''		<?php if (!empty($_SESSION["hcp_td_why"]) && is_array($_SESSION["hcp_td_why"])) { ?>
			<div class="u-mb10">
				<p><?= tohtml(_("This is a trusted device, but this sign-in looks different, so a code is needed:")) ?></p>
				<ul class="u-list-bulleted">
					<?php foreach ($_SESSION["hcp_td_why"] as $why) { ?>
						<li><?= tohtml($why) ?></li>
					<?php } ?>
				</ul>
			</div>
		<?php } ?>
		<?php if ($twofa_note !== "") { ?>'''),
    ('''		<div class="u-side-by-side">
			<?php if ($pk_codes) { ?>''',
     '''		<?php if (function_exists("hcp_td_offer") && hcp_td_offer() && empty($pk["require"])) { ?>
			<div class="form-check u-mb20">
				<input class="form-check-input" type="checkbox" name="hcp_trust" id="hcp_trust" value="1">
				<label for="hcp_trust"><?= tohtml(sprintf(_("Trust this device for %d days"), hcp_td_days())) ?></label>
				<p class="hint u-mt10"><?= tohtml(_("It then signs in without a code while its sign-ins look as usual. A new country, a VPN or anything else unusual still asks for one. Don't tick this on a shared computer.")) ?></p>
			</div>
		<?php } ?>
		<div class="u-side-by-side">
			<?php if ($pk_codes) { ?>'''),
])

# the password pages: a one-time challenge for the device key, and the script that signs it
FORM = '''	<form id="login-form" method="post" action="/login/">'''
SCRIPT = '''<script defer src="/js/hcp-trust.js?v=<?= (int) @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-trust.js") ?>"></script>
'''
CHALLENGE = '''	<?php $hcp_td_c = function_exists("hcp_td_challenge") ? hcp_td_challenge() : ""; $hcp_dc_u = function_exists("hcp_dc_url") ? hcp_dc_url() : ""; ?>
	<form id="login-form" method="post" action="/login/"<?php if ($hcp_td_c !== "") { ?> data-td-challenge="<?= tohtml($hcp_td_c) ?>"<?php } ?><?php if ($hcp_dc_u !== "") { ?> data-dc-url="<?= tohtml($hcp_dc_u) ?>"<?php } ?>>'''
for page in ('login_1.php', 'login_a.php'):
    edit(WEB + '/templates/pages/login/' + page, [(FORM, SCRIPT.replace('<script', '\t<script') + CHALLENGE)])
# the code page: the script makes the key when "Trust this device" is ticked
edit(WEB + '/templates/pages/login/login_2.php', [(FORM, '\t' + SCRIPT + FORM)])
