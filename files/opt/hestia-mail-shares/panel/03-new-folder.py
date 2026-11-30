"""Hestia panel: "New folder" in "Shared folders" on the mail account's edit page (v-add-mail-account-folder).
Run with the web/ directory, after patch_panel2.py."""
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
    ('''		$fshare_account = (string) ($_POST["v_fshare_new_account"] ?? "");
''', '''		$fshare_account = (string) ($_POST["v_fshare_new_account"] ?? "");
		// A new folder, made on the server; shared at once when an account was picked for it
		$fshare_created = trim((string) ($_POST["v_fshare_create"] ?? ""));
		if ($fshare_created !== "") {
			exec(
				HESTIA_CMD .
					"v-add-mail-account-folder " .
					$v_username .
					" " .
					quoteshellarg($v_domain) .
					" " .
					quoteshellarg($v_account) .
					" " .
					quoteshellarg($fshare_created),
				$output,
				$return_var,
			);
			check_return_code($return_var, $output);
			unset($output);
			if ($return_var == 0) {
				$read_folder_shares();
				if ($fshare_folder === "") {
					$fshare_folder = $fshare_created;
				}
				$fshare_created = "";
			}
		}
'''),
])

edit(WEB + '/templates/pages/edit_mail_acc.php', [
    ('''<?php if (!empty($v_share_accounts) && count($v_share_accounts) > 1 && (!empty($v_share_folders) || !empty($v_folder_shares))) { ?>''',
     '''<?php if (!empty($v_share_accounts) && count($v_share_accounts) > 1) { ?>'''),
    ('''							<?php if (!empty($v_share_folders)) { ?>
								<div class="u-mb5" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
									<select class="form-select" style="flex:1 1 150px;" name="v_fshare_new_folder" aria-label="<?= tohtml( _("Folder to share")) ?>">
										<option value=""><?= tohtml( _("Share a folder")) ?>&hellip;</option>
										<?php foreach ($v_share_folders as $share_folder) { ?>
''', '''							<?php if (true) { ?>
								<div class="u-mb5">
									<input type="text" class="form-control" name="v_fshare_create" maxlength="200" value="<?= tohtml($fshare_created ?? "") ?>" placeholder="<?= tohtml( _("New folder (made in this mailbox on the server)")) ?>" aria-label="<?= tohtml( _("New folder")) ?>">
								</div>
								<div class="u-mb5" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
									<select class="form-select" style="flex:1 1 150px;" name="v_fshare_new_folder" aria-label="<?= tohtml( _("Folder to share")) ?>">
										<option value=""><?= tohtml( _("Share a folder (or the new one)")) ?>&hellip;</option>
										<?php foreach ($v_share_folders ?? [] as $share_folder) { ?>
'''),
])
print('panel patched')
