"""Hestia panel: "Shared folders" on the mail account's edit page (v-*-mail-account-folder-share*).
Run with the web/ directory, after patch_panel.py."""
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
    ('''		$v_share_accounts = array_map("strval", array_keys(json_decode(implode("", $output), true) ?: []));
		sort($v_share_accounts);
	}
	unset($output);
''', '''		$v_share_accounts = array_map("strval", array_keys(json_decode(implode("", $output), true) ?: []));
		sort($v_share_accounts);
	}
	unset($output);

	// Shared folders: the folders of this mailbox, and those given to another account by themselves
	$v_share_folders = [];
	$v_folder_shares = [];
	$read_folder_shares = function () use ($user, $v_domain, $v_account, &$v_share_folders, &$v_folder_shares) {
		exec(
			HESTIA_CMD .
				"v-list-mail-account-folder-shares " .
				$user .
				" " .
				quoteshellarg($v_domain) .
				" " .
				quoteshellarg($v_account) .
				" json",
			$output,
			$return_var,
		);
		if ($return_var != 0) {
			return;
		}
		$listed = json_decode(implode("", $output), true) ?: [];
		$v_share_folders = array_map("strval", $listed["FOLDERS"] ?? []);
		$v_folder_shares = [];
		foreach ($listed["SHARES"] ?? [] as $share) {
			$v_folder_shares[] = [
				"FOLDER" => (string) $share["FOLDER"],
				"ACCOUNT" => explode("@", (string) $share["DELEGATE"])[0],
				"LEVEL" => (string) $share["LEVEL"],
			];
		}
	};
	$read_folder_shares();
'''),
    ('''						"ACCESS" => $share_access,
					];
				}
			}
		}
	}
''', '''						"ACCESS" => $share_access,
					];
				}
			}
		}
	}

	// Change which folders are shared by themselves
	if (isset($_POST["v_fshare_present"]) && isset($read_folder_shares) && empty($_SESSION["error_msg"])) {
		$fshare_levels = is_array($_POST["v_fshare_level"] ?? null) ? $_POST["v_fshare_level"] : [];
		$fshare_changes = [];
		foreach ($v_folder_shares as $share) {
			$fshare_level = $fshare_levels[md5($share["FOLDER"] . "\\n" . $share["ACCOUNT"])] ?? $share["LEVEL"];
			if (in_array($fshare_level, ["none", "read", "manage"], true) && $fshare_level != $share["LEVEL"]) {
				$fshare_changes[] = [$share["FOLDER"], $share["ACCOUNT"], $fshare_level];
			}
		}
		$fshare_folder = (string) ($_POST["v_fshare_new_folder"] ?? "");
		$fshare_account = (string) ($_POST["v_fshare_new_account"] ?? "");
		if (
			$fshare_folder !== "" &&
			$fshare_account !== "" &&
			$fshare_account != $v_account &&
			in_array($fshare_folder, $v_share_folders, true) &&
			in_array($fshare_account, $v_share_accounts, true)
		) {
			$fshare_changes[] = [
				$fshare_folder,
				$fshare_account,
				($_POST["v_fshare_new_level"] ?? "") == "manage" ? "manage" : "read",
			];
		}
		foreach ($fshare_changes as $fshare_change) {
			if (!empty($_SESSION["error_msg"])) {
				break;
			}
			exec(
				HESTIA_CMD .
					($fshare_change[2] == "none"
						? "v-delete-mail-account-folder-share "
						: "v-add-mail-account-folder-share ") .
					$v_username .
					" " .
					quoteshellarg($v_domain) .
					" " .
					quoteshellarg($v_account) .
					" " .
					quoteshellarg($fshare_change[0]) .
					" " .
					quoteshellarg($fshare_change[1]) .
					($fshare_change[2] == "none" ? "" : " " . $fshare_change[2]),
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
		}
		if (!empty($fshare_changes)) {
			$read_folder_shares();
		}
	}
'''),
])

edit(WEB + '/templates/pages/edit_mail_acc.php', [
    ('''										<label for="<?= $share_id ?>_send"><?= tohtml( _("Send as")) ?></label>
									</div>
								</div>
							<?php } ?>
						</div>
					<?php } ?>
''', '''										<label for="<?= $share_id ?>_send"><?= tohtml( _("Send as")) ?></label>
									</div>
								</div>
							<?php } ?>
						</div>
					<?php } ?>
					<?php if (!empty($v_share_accounts) && count($v_share_accounts) > 1 && (!empty($v_share_folders) || !empty($v_folder_shares))) { ?>
						<div class="u-mb20">
							<input type="hidden" name="v_fshare_present" value="1">
							<p class="form-label u-mb5">
								<?= tohtml( _("Shared folders")) ?> <span class="optional">(<?= tohtml( _("one folder and what is in it, without the rest of the mailbox")) ?>)</span>
							</p>
							<?php foreach ($v_folder_shares ?? [] as $share) {
								$share_id = "v_fshare_" . md5($share["FOLDER"] . "\\n" . $share["ACCOUNT"]);
							?>
								<div class="u-mb5" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
									<label for="<?= $share_id ?>" style="flex:1 1 170px;overflow-wrap:anywhere;margin:0;"><b><?= tohtml($share["FOLDER"]) ?></b> &rarr; <?= tohtml($share["ACCOUNT"] . "@" . $v_domain) ?></label>
									<select class="form-select" style="flex:0 1 190px;" name="v_fshare_level[<?= md5($share["FOLDER"] . "\\n" . $share["ACCOUNT"]) ?>]" id="<?= $share_id ?>">
										<option value="none"><?= tohtml( _("Stop sharing")) ?></option>
										<option value="read" <?php if ($share["LEVEL"] == "read") echo "selected"; ?>><?= tohtml( _("Read only")) ?></option>
										<option value="manage" <?php if ($share["LEVEL"] == "manage") echo "selected"; ?>><?= tohtml( _("Read and manage")) ?></option>
									</select>
								</div>
							<?php } ?>
							<?php if (!empty($v_share_folders)) { ?>
								<div class="u-mb5" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
									<select class="form-select" style="flex:1 1 150px;" name="v_fshare_new_folder" aria-label="<?= tohtml( _("Folder to share")) ?>">
										<option value=""><?= tohtml( _("Share a folder")) ?>&hellip;</option>
										<?php foreach ($v_share_folders as $share_folder) { ?>
											<option value="<?= tohtml($share_folder) ?>"><?= tohtml($share_folder) ?></option>
										<?php } ?>
									</select>
									<select class="form-select" style="flex:1 1 150px;" name="v_fshare_new_account" aria-label="<?= tohtml( _("Account to share it with")) ?>">
										<option value=""><?= tohtml( _("with")) ?>&hellip;</option>
										<?php foreach ($v_share_accounts as $share_account) {
											if ($share_account == $v_account) continue;
										?>
											<option value="<?= tohtml($share_account) ?>"><?= tohtml($share_account . "@" . $v_domain) ?></option>
										<?php } ?>
									</select>
									<select class="form-select" style="flex:0 1 190px;" name="v_fshare_new_level" aria-label="<?= tohtml( _("Access")) ?>">
										<option value="read"><?= tohtml( _("Read only")) ?></option>
										<option value="manage"><?= tohtml( _("Read and manage")) ?></option>
									</select>
								</div>
							<?php } ?>
						</div>
					<?php } ?>
'''),
])
print('panel patched')
