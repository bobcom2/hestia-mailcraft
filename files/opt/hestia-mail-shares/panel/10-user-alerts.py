"""Hestia panel: the Edit User page's "Email alerts" (v-change-user-alerts, sent by v-check-alerts):
what the user is alerted about (certificates, backups, disk quota, websites; for an administrator
the server's checks and a copy of every user's problems too) and how often a problem that is still
there is sent again. Each user sets their own (an administrator, anyone's). Run with the web/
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


READ = '''$v_role = $data[$v_username]["ROLE"];
'''
READ_NEW = READ + '''// Email alerts (v-list-user-alerts)
exec(HESTIA_CMD . "v-list-user-alerts " . quoteshellarg($v_username) . " json", $output, $return_var);
$v_alerts = $return_var === 0 ? json_decode(implode("", $output), true) : null;
unset($output);
'''

# Before the language: changing one's own language redirects and ends the save there
SAVE_AT = '''	// Change language
	if ($v_language != $_POST["v_language"] && empty($_SESSION["error_msg"])) {'''
SAVE_NEW = '''	// Email alerts (only when the page had them: a missing box means "no")
	if (!empty($_POST["v_alerts_form"]) && is_array($v_alerts) && empty($_SESSION["error_msg"])) {
		$alert_args = [];
		foreach ($v_alerts as $key => $value) {
			if (in_array($key, ["ROLE", "INTERVAL", "IGNORE_UNITS"], true)) {
				continue;
			}
			$new = !empty($_POST["v_alert_" . strtolower($key)]) ? "yes" : "no";
			if ($new !== $value) {
				$alert_args[] = $key . "=" . $new;
			}
		}
		$interval = (string) ($_POST["v_alert_interval"] ?? "");
		if ($interval !== "" && $interval !== $v_alerts["INTERVAL"]) {
			$alert_args[] = "INTERVAL=" . $interval;
		}
		if ($v_alerts["ROLE"] === "admin" && isset($_POST["v_alert_ignore_units"])) {
			$ignore = trim(preg_replace("/[\\s,]+/", " ", (string) $_POST["v_alert_ignore_units"]));
			if ($ignore !== $v_alerts["IGNORE_UNITS"]) {
				$alert_args[] = "IGNORE_UNITS=" . $ignore;
			}
		}
		if (!empty($alert_args)) {
			exec(
				HESTIA_CMD .
					"v-change-user-alerts " .
					quoteshellarg($v_username) .
					" " .
					implode(" ", array_map(fn($arg) => quoteshellarg($arg), $alert_args)),
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			exec(HESTIA_CMD . "v-list-user-alerts " . quoteshellarg($v_username) . " json", $output, $return_var);
			$v_alerts = $return_var === 0 ? json_decode(implode("", $output), true) : $v_alerts;
			unset($output);
		}
	}

''' + SAVE_AT

FORM_AT = '''			<?php if ($_SESSION['userContext'] === 'admin') { ?>
				<div class="u-mb20">
					<label for="v_package" class="form-label"><?= tohtml( _("Package")) ?></label>'''
FORM_NEW = '''			<?php if (!empty($v_alerts) && is_array($v_alerts)) { ?>
				<div class="u-mb20" id="email-alerts">
					<p class="form-label u-mb5"><?= tohtml( _("Email alerts")) ?></p>
					<p class="hint u-mb10"><?= tohtml( _("Sent to the contact email address, only when something is wrong.")) ?></p>
					<input type="hidden" name="v_alerts_form" value="1">
					<?php
						$alert_labels = [
							"CERTS" => _("Certificates expiring (or failing to renew)"),
							"BACKUPS" => _("Backups not made (over 36 hours old)"),
							"QUOTA" => _("Disk quota over 90% used"),
							"WEBSITES" => _("Websites down"),
						];
						if (($v_alerts["ROLE"] ?? "") === "admin") {
							$alert_labels += [
								"SERVER_DISK" => _("Server: disk space"),
								"SERVER_MEMORY" => _("Server: memory and swap"),
								"SERVER_SERVICES" => _("Server: stopped or failed services"),
								"SERVER_FIREWALL" => _("Server: firewall and CrowdSec"),
								"SERVER_UPDATES" => _("Server: security updates and pending reboot"),
								"SERVER_IP" => _("Server: public IP address changed"),
								"SERVER_MAILQ" => _("Server: mail queue backing up"),
								"ALL_USERS" => _("A copy of every user's problems"),
							];
						}
						foreach ($alert_labels as $key => $label) {
							if (!isset($v_alerts[$key])) {
								continue;
							}
							$id = "v_alert_" . strtolower($key);
					?>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" name="<?= $id ?>" id="<?= $id ?>" <?php if ($v_alerts[$key] === "yes") echo "checked" ?>>
							<label for="<?= $id ?>"><?= tohtml($label) ?></label>
						</div>
					<?php } ?>
					<div class="u-mt10">
						<label for="v_alert_interval" class="form-label"><?= tohtml( _("Send a problem that is still there again after")) ?></label>
						<select class="form-select" name="v_alert_interval" id="v_alert_interval">
							<?php
								$alert_intervals = ["1" => _("1 hour"), "3" => _("3 hours"), "6" => _("6 hours"), "12" => _("12 hours"), "24" => _("1 day"), "72" => _("3 days"), "168" => _("1 week")];
								foreach ($alert_intervals as $hours => $label) {
							?>
								<option value="<?= $hours ?>" <?php if (($v_alerts["INTERVAL"] ?? "") === (string) $hours) echo "selected" ?>><?= tohtml($label) ?></option>
							<?php } ?>
						</select>
						<p class="hint u-mt5"><?= tohtml( _("A new problem is sent at the next hourly check.")) ?></p>
					</div>
					<?php if (($v_alerts["ROLE"] ?? "") === "admin") { ?>
						<div class="u-mt10">
							<label for="v_alert_ignore_units" class="form-label"><?= tohtml( _("Ignore these failed services")) ?></label>
							<input type="text" class="form-control" name="v_alert_ignore_units" id="v_alert_ignore_units" value="<?= tohtml($v_alerts["IGNORE_UNITS"] ?? "") ?>" placeholder="unbound.service systemd-quotacheck.service">
						</div>
					<?php } ?>
				</div>
			<?php } ?>
''' + FORM_AT

edit(WEB + '/edit/user/index.php', [(READ, READ_NEW), (SAVE_AT, SAVE_NEW)])
edit(WEB + '/templates/pages/edit_user.php', [(FORM_AT, FORM_NEW)])
print('patched')
