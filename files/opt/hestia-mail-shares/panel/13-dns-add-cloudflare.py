"""Hestia panel: on the Add DNS Record page, a "Cloudflare proxy" choice (automatic, proxied, DNS
only) for a new A, AAAA or CNAME record of a domain whose zone is copied to Cloudflare. Once the
record is made, it is set (v-change-cloudflare-proxy), which also copies it to Cloudflare at once.
Run with the web/ directory."""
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


edit(WEB + '/add/dns/index.php', [
    # After the record is made: its proxy (a failure here doesn't undo the record)
    ('''
if (empty($v_ns1)) {''', '''
// Cloudflare (hestia-mail-shares): the new record's proxy, when its zone is copied there
$cf_choice = $_POST["v_cf_proxy"] ?? "";
if (!empty($_POST["v_rec"]) && !empty($_SESSION["ok_msg"]) && empty($_SESSION["error_msg"])
	&& in_array($cf_choice, ["auto", "yes", "no"], true)
	&& in_array(strtoupper((string) ($_POST["v_type"] ?? "")), ["A", "AAAA", "CNAME"], true)) {
	$cf_domain = quoteshellarg((string) ($_POST["v_domain"] ?? ""));
	exec(HESTIA_CMD . "v-list-dns-records " . $user . " " . $cf_domain . " json", $cf_out, $cf_rv);
	$cf_recs = $cf_rv === 0 ? (json_decode(implode("", $cf_out), true) ?: []) : [];
	unset($cf_out);
	// The record just made: the newest of its type
	$cf_id = "";
	foreach ($cf_recs as $cf_k => $cf_r) {
		if (strtoupper((string) ($cf_r["TYPE"] ?? "")) === strtoupper((string) $_POST["v_type"]) && (int) $cf_k > (int) $cf_id) {
			$cf_id = (string) $cf_k;
		}
	}
	if ($cf_id !== "") {
		exec(HESTIA_CMD . "v-change-cloudflare-proxy " . $user . " " . $cf_domain . " " . quoteshellarg($cf_id) . " " . $cf_choice, $cf_out, $cf_rv);
		if ($cf_rv !== 0) {
			$_SESSION["ok_msg"] .= " " . tohtml(sprintf(_("Its Cloudflare proxy couldn't be set: %s"), trim(preg_replace("/^Error: /", "", implode(" ", $cf_out)))));
		}
		unset($cf_out);
	}
}

if (empty($v_ns1)) {'''),
    # Whether the domain is on Cloudflare, for the form
    ('''	$accept = $_GET["accept"] ?? "";
	render_page($user, $TAB, "add_dns_rec");''', '''	$accept = $_GET["accept"] ?? "";
	// Cloudflare (hestia-mail-shares): whether the domain's zone is copied there
	$cf_zone_info = [];
	if (file_exists("/usr/local/hestia/bin/v-list-cloudflare-proxy")) {
		exec(HESTIA_CMD . "v-list-cloudflare-proxy " . $user . " " . quoteshellarg((string) $v_domain) . " json zone", $cf_out, $cf_rv);
		$cf_zone_info = $cf_rv === 0 ? (json_decode(implode("", $cf_out), true) ?: []) : [];
		unset($cf_out);
	}
	render_page($user, $TAB, "add_dns_rec");'''),
])

edit(WEB + '/templates/pages/add_dns_rec.php', [
    ('''				<input type="text" class="form-control" name="v_ttl" id="v_ttl" value="<?= tohtml(trim($v_ttl, "'")) ?>">
			</div>''', '''				<input type="text" class="form-control" name="v_ttl" id="v_ttl" value="<?= tohtml(trim($v_ttl, "'")) ?>">
			</div>
			<?php if (!empty($cf_zone_info)) { ?>
				<div class="u-mb10 js-cf-proxy">
					<label for="v_cf_proxy" class="form-label">
						<i class="fas fa-cloud" style="color:#f38020"></i> <?= tohtml(_("Cloudflare proxy")) ?>
					</label>
					<select class="form-select" name="v_cf_proxy" id="v_cf_proxy">
						<option value="auto" selected><?= tohtml(_("Automatic (proxied when it's a website of this server)")) ?></option>
						<option value="yes"><?= tohtml(_("Proxied through Cloudflare")) ?></option>
						<option value="no"><?= tohtml(_("DNS only (straight to the address)")) ?></option>
					</select>
					<small class="hint"><?= tohtml(_("The zone is on Cloudflare: the new record is copied there at once. Only A, AAAA and CNAME records can be proxied; only web traffic passes.")) ?></small>
				</div>
				<script>
					// Shown for the types Cloudflare can proxy only
					(function () {
						var type = document.getElementById("v_type"), box = document.querySelector(".js-cf-proxy");
						if (!type || !box) return;
						var show = function () { box.style.display = ["A", "AAAA", "CNAME"].indexOf(type.value) >= 0 ? "" : "none"; };
						type.addEventListener("change", show);
						show();
					})();
				</script>
			<?php } ?>'''),
])
print('patched')
