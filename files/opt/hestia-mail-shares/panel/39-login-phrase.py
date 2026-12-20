"""Hestia panel: the security phrase on the password page (inc/hcp_phrase.php, v-manage-login-phrase).
After the account name is typed, the password page shows the account's phrase, but only in a
browser that signed in to that account before (cookie hcp_ph, given on a full sign-in). A browser
the server doesn't know is told the phrase shows after its first sign-in here, whatever the name,
so a copy of the page on another address can't fetch it. The old one-page login style is left
alone (the name isn't known before the password there). Run with the web/ directory."""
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
    ('''include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";''',
     '''include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
// the security phrase on the password page (v-manage-login-phrase)
if (is_file($_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_phrase.php")) {
	include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_phrase.php";
}'''),
    ('''				if (function_exists("hcp_fp_stitch")) {
					hcp_fp_stitch($v_user, $data[$user]["ROLE"], $ip);
				}''',
     '''				if (function_exists("hcp_fp_stitch")) {
					hcp_fp_stitch($v_user, $data[$user]["ROLE"], $ip);
				}
				// this browser shows the account's security phrase from now on
				if (function_exists("hcp_ph_remember")) {
					hcp_ph_remember($v_user);
				}'''),
])

edit(WEB + '/templates/pages/login/login_1.php', [
    ('''		<div class="u-mb20">
			<label for="password" class="form-label u-side-by-side">''',
     '''		<?php $hcp_ph = function_exists("hcp_ph_show") ? hcp_ph_show((string) $_SESSION["login"]["username"]) : null; ?>
		<?php if (is_array($hcp_ph) && $hcp_ph["STATE"] === "shown") { ?>
			<div class="u-mb20" style="padding:10px 12px;border:1px solid rgba(46,160,67,.5);border-radius:6px;background:rgba(46,160,67,.08)">
				<p class="u-mb5" style="font-size:.85em;opacity:.8"><?= tohtml(_("Your security phrase")) ?></p>
				<p style="font-weight:600;overflow-wrap:anywhere"><?= tohtml($hcp_ph["PHRASE"]) ?></p>
				<p class="hint u-mt5"><?= tohtml(_("If this isn't your phrase, don't type your password: this may not be the real page.")) ?></p>
			</div>
		<?php } elseif (is_array($hcp_ph) && $hcp_ph["STATE"] === "no_phrase") { ?>
			<p class="hint u-mb20"><?= tohtml(_("Pick a security phrase under your account (your name at the top right): it then shows here, so you can tell this page is the real one.")) ?></p>
		<?php } elseif (is_array($hcp_ph)) { ?>
			<p class="hint u-mb20"><?= tohtml(_("Your security phrase shows here once you've signed in on this browser. If you usually see it here and it's missing now, check the address before typing your password.")) ?></p>
		<?php } ?>
		<div class="u-mb20">
			<label for="password" class="form-label u-side-by-side">'''),
])
