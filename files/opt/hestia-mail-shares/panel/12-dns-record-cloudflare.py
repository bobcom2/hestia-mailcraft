"""Hestia panel: on the Edit DNS Record page, a "Cloudflare proxy" choice (automatic, proxied, DNS
only) for an A, AAAA or CNAME record of a domain whose zone is copied to Cloudflare. Saving the
record sets it (v-change-cloudflare-proxy, which copies the zone to Cloudflare at once). Run with
the web/ directory."""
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
	// Cloudflare (hestia-mail-shares): the record's proxy setting, when its zone is copied there
	$cf_rec_proxy = null;
	if (file_exists("/usr/local/hestia/bin/v-list-cloudflare-proxy")) {
		exec(HESTIA_CMD . "v-list-cloudflare-proxy " . $user . " " . quoteshellarg($_GET["domain"]) . " json", $cf_out, $cf_rv);
		$cf_all = $cf_rv === 0 ? (json_decode(implode("", $cf_out), true) ?: []) : [];
		$cf_rec_proxy = $cf_all[$_GET["record_id"]] ?? null;
		unset($cf_out, $cf_all);
	}
'''

edit(WEB + '/edit/dns/index.php', [
    ('''	$v_ttl = $data[$v_record_id]["TTL"];
}''', '''	$v_ttl = $data[$v_record_id]["TTL"];
''' + READ + '''}'''),
    ('''	// Change url if record id was changed''', '''	// Cloudflare (hestia-mail-shares): the record's proxy, as chosen (only for A, AAAA and CNAME)
	$cf_choice = $_POST["v_cf_proxy"] ?? "";
	if (empty($_SESSION["error_msg"]) && in_array($cf_choice, ["auto", "yes", "no"], true)
		&& in_array(strtoupper((string) ($_POST["v_type"] ?? "")), ["A", "AAAA", "CNAME"], true)
		&& !($cf_choice === "auto" && ($_POST["v_cf_proxy_was"] ?? "") === "auto")) {
		exec(HESTIA_CMD . "v-change-cloudflare-proxy " . $user . " " . quoteshellarg($_GET["domain"]) . " " . quoteshellarg((string) ($_POST["v_record_id"] ?? $_GET["record_id"])) . " " . $cf_choice, $output, $return_var);
		check_return_code($return_var, $output);
		unset($output);
		if (!empty($_SESSION["error_msg"])) {
			unset($_SESSION["ok_msg"]);
		}
	}
''' + READ.replace('$_GET["record_id"]] ?? null', '(string) ($_POST["v_record_id"] ?? $_GET["record_id"])] ?? null') + '''
	// Change url if record id was changed'''),
])

edit(WEB + '/templates/pages/edit_dns_rec.php', [
    ('''				<input type="text" class="form-control" name="v_ttl" id="v_ttl" value="<?= tohtml(trim($v_ttl, "'")) ?>">
			</div>''', '''				<input type="text" class="form-control" name="v_ttl" id="v_ttl" value="<?= tohtml(trim($v_ttl, "'")) ?>">
			</div>
			<?php if (is_array($cf_rec_proxy ?? null) && ($cf_rec_proxy["CAN"] ?? "") === "yes") { $cf_m = $cf_rec_proxy["MODE"] ?? "auto"; ?>
				<div class="u-mb10">
					<label for="v_cf_proxy" class="form-label">
						<i class="fas fa-cloud" style="color:<?= ($cf_rec_proxy["PROXIED"] ?? "") === "yes" ? "#f38020" : "#8a8f98" ?>"></i> <?= tohtml(_("Cloudflare proxy")) ?>
					</label>
					<select class="form-select" name="v_cf_proxy" id="v_cf_proxy">
						<option value="auto"<?= $cf_m === "auto" ? " selected" : "" ?>><?= tohtml(sprintf(_("Automatic (%s)"), ($cf_rec_proxy["AUTO"] ?? "") === "yes" ? _("proxied: a website of this server") : _("DNS only"))) ?></option>
						<option value="yes"<?= $cf_m === "yes" ? " selected" : "" ?>><?= tohtml(_("Proxied through Cloudflare")) ?></option>
						<option value="no"<?= $cf_m === "no" ? " selected" : "" ?>><?= tohtml(_("DNS only (straight to the address)")) ?></option>
					</select>
					<input type="hidden" name="v_cf_proxy_was" value="<?= tohtml($cf_m) ?>">
					<small class="hint"><?= tohtml(_("The zone is on Cloudflare: saving applies this there at once. Proxied hides the server's address and puts Cloudflare's DDoS protection in front; only web traffic passes.")) ?></small>
				</div>
			<?php } ?>'''),
])
print('patched')
