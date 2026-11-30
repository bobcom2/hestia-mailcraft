"""Hestia panel: "Shared with" on the mail account's edit page (v-*-mail-account-share*). Run with the web/ directory."""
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


READ = '''	// Shared with: the other accounts of the domain, and what each may do with this mailbox
	$v_shares = [];
	$v_share_accounts = [];
	exec(
		HESTIA_CMD .
			"v-list-mail-account-shares " .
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
		foreach (json_decode(implode("", $output), true) ?: [] as $share_address => $share) {
			$v_shares[explode("@", $share_address)[0]] = $share;
		}
	}
	unset($output);
	exec(
		HESTIA_CMD . "v-list-mail-accounts " . $user . " " . quoteshellarg($v_domain) . " json",
		$output,
		$return_var,
	);
	if ($return_var == 0) {
		$v_share_accounts = array_map("strval", array_keys(json_decode(implode("", $output), true) ?: []));
		sort($v_share_accounts);
	}
	unset($output);
'''

edit(WEB + '/edit/mail/index.php', [
    ('''		$v_autoreply_message = str_replace("\\\\n", "\\n", $v_autoreply_message);
	} else {
		$v_autoreply_message = "";
	}
}
''', '''		$v_autoreply_message = str_replace("\\\\n", "\\n", $v_autoreply_message);
	} else {
		$v_autoreply_message = "";
	}

''' + READ + '''}
'''),
    ('''			$v_autoreply = "yes";
			$v_autoreply_message = $_POST["v_autoreply_message"];
		}
	}

	$hostname = get_hostname();
''', '''			$v_autoreply = "yes";
			$v_autoreply_message = $_POST["v_autoreply_message"];
		}
	}

	// Change who the mailbox is shared with
	if (isset($_POST["v_share_present"]) && empty($_SESSION["error_msg"])) {
		$share_levels = is_array($_POST["v_share_level"] ?? null) ? $_POST["v_share_level"] : [];
		$share_send = is_array($_POST["v_share_send"] ?? null) ? $_POST["v_share_send"] : [];
		foreach ($v_share_accounts as $share_account) {
			if ($share_account == $v_account || !empty($_SESSION["error_msg"])) {
				continue;
			}
			$share_level = $share_levels[$share_account] ?? "none";
			if (!in_array($share_level, ["read", "manage"], true)) {
				$share_level = "none";
			}
			$share_access = [];
			if ($share_level != "none") {
				$share_access[] = $share_level;
			}
			if (!empty($share_send[$share_account])) {
				$share_access[] = "send";
			}
			$share_access = implode(",", $share_access);
			if ($share_access == ($v_shares[$share_account]["ACCESS"] ?? "")) {
				continue;
			}
			exec(
				HESTIA_CMD .
					($share_access == "" ? "v-delete-mail-account-share " : "v-add-mail-account-share ") .
					$v_username .
					" " .
					quoteshellarg($v_domain) .
					" " .
					quoteshellarg($v_account) .
					" " .
					quoteshellarg($share_account) .
					($share_access == "" ? "" : " " . quoteshellarg($share_access)),
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			if ($return_var == 0) {
				if ($share_access == "") {
					unset($v_shares[$share_account]);
				} else {
					$v_shares[$share_account] = [
						"LEVEL" => $share_level,
						"SEND" => empty($share_send[$share_account]) ? "no" : "yes",
						"ACCESS" => $share_access,
					];
				}
			}
		}
	}

	$hostname = get_hostname();
'''),
])

edit(WEB + '/templates/pages/edit_mail_acc.php', [
    ('''						<input type="text" class="form-control" name="v_rate" id="v_rate" value="<?= tohtml(trim($v_rate, "'")) ?>" <?php if ($_SESSION['userContext'] != "admin"){ echo "disabled"; }?>>
					</div>
''', '''						<input type="text" class="form-control" name="v_rate" id="v_rate" value="<?= tohtml(trim($v_rate, "'")) ?>" <?php if ($_SESSION['userContext'] != "admin"){ echo "disabled"; }?>>
					</div>
					<?php if (!empty($v_share_accounts) && count($v_share_accounts) > 1) { ?>
						<div class="u-mb20">
							<input type="hidden" name="v_share_present" value="1">
							<p class="form-label u-mb5">
								<?= tohtml( _("Shared with")) ?> <span class="optional">(<?= tohtml( _("other accounts that may use this mailbox")) ?>)</span>
							</p>
							<?php foreach ($v_share_accounts as $share_account) {
								if ($share_account == $v_account) continue;
								$share_level = $v_shares[$share_account]["LEVEL"] ?? "none";
								$share_send = ($v_shares[$share_account]["SEND"] ?? "no") == "yes";
								$share_id = "v_share_" . md5($share_account);
							?>
								<div class="u-mb5" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
									<label for="<?= $share_id ?>" style="flex:1 1 170px;overflow-wrap:anywhere;margin:0;"><?= tohtml($share_account . "@" . $v_domain) ?></label>
									<select class="form-select" style="flex:0 1 190px;" name="v_share_level[<?= tohtml($share_account) ?>]" id="<?= $share_id ?>">
										<option value="none" <?php if ($share_level == "none") echo "selected"; ?>><?= tohtml( _("No access")) ?></option>
										<option value="read" <?php if ($share_level == "read") echo "selected"; ?>><?= tohtml( _("Read only")) ?></option>
										<option value="manage" <?php if ($share_level == "manage") echo "selected"; ?>><?= tohtml( _("Read and manage")) ?></option>
									</select>
									<div class="form-check" style="margin:0;">
										<input class="form-check-input" type="checkbox" name="v_share_send[<?= tohtml($share_account) ?>]" id="<?= $share_id ?>_send" <?php if ($share_send) echo "checked"; ?>>
										<label for="<?= $share_id ?>_send"><?= tohtml( _("Send as")) ?></label>
									</div>
								</div>
							<?php } ?>
						</div>
					<?php } ?>
'''),
])
print('panel patched')
