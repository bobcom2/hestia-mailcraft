"""Hestia panel: on the DNS records page, a cloud switch for each A, AAAA and CNAME record of a
domain whose zone is copied to Cloudflare (proxied through Cloudflare, or DNS only), and a cloud
beside the value of a proxied record. The switch goes to /edit/cloudflare-proxy/
(v-change-cloudflare-proxy), which copies the zone to Cloudflare at once. Run with the web/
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


# The records' proxy settings, read with the records
edit(WEB + '/list/dns/index.php', [
    ('''	unset($output);

	render_page($user, $TAB, "list_dns_rec");''', '''	unset($output);

	// Cloudflare (hestia-mail-shares): each record's proxy setting, when the zone is copied there
	$cf_proxy = [];
	if (file_exists("/usr/local/hestia/bin/v-list-cloudflare-proxy")) {
		exec(HESTIA_CMD . "v-list-cloudflare-proxy " . $user . " " . quoteshellarg($_GET["domain"]) . " json", $cf_out, $cf_rv);
		$cf_proxy = $cf_rv === 0 ? (json_decode(implode("", $cf_out), true) ?: []) : [];
		unset($cf_out);
	}

	render_page($user, $TAB, "list_dns_rec");'''),
])

CLOUD = '''<?php $cf_rec = $cf_proxy[$data[$key]["ID"]] ?? null; ?>'''

edit(WEB + '/templates/pages/list_dns_rec.php', [
    # The switch, among the record's actions
    ('''								<li class="units-table-row-action shortcut-delete" data-key-action="js">''',
     '''								<?php $cf_rec = $cf_proxy[$data[$key]["ID"]] ?? null; if (is_array($cf_rec) && $data[$key]["SUSPENDED"] == "no" && ($cf_rec["CAN"] ?? "") === "yes") { $cf_on = ($cf_rec["PROXIED"] ?? "") === "yes"; ?>
									<li class="units-table-row-action">
										<a
											class="units-table-row-action-link"
											href="/edit/cloudflare-proxy/?<?= tohtml(http_build_query(["domain" => $_GET["domain"], "record_id" => $data[$key]["ID"], "mode" => $cf_on ? "no" : "yes", "token" => $_SESSION["token"]])) ?>"
											title="<?= tohtml(($cf_on ? _("Proxied through Cloudflare") : _("DNS only (not through Cloudflare's proxy)")) . (($cf_rec["MODE"] ?? "") === "auto" ? " · " . _("automatic") : "") . " — " . ($cf_on ? _("click for DNS only") : _("click to proxy through Cloudflare"))) ?>"
										>
											<i class="fas fa-cloud" style="color:<?= $cf_on ? "#f38020" : "#8a8f98" ?>"></i>
											<span class="u-hide-desktop"><?= tohtml($cf_on ? _("DNS only") : _("Proxy through Cloudflare")) ?></span>
										</a>
									</li>
								<?php } ?>
								<li class="units-table-row-action shortcut-delete" data-key-action="js">'''),
    # A cloud beside the value of a proxied record
    ('''						<span class="u-text-break">
							<?= tohtml($data[$key]["VALUE"]) ?>
						</span>''', '''						<span class="u-text-break">
							<?= tohtml($data[$key]["VALUE"]) ?>
						</span>
						<?php if (($cf_proxy[$data[$key]["ID"]]["PROXIED"] ?? "") === "yes") { ?>
							<i class="fas fa-cloud" style="color:#f38020;margin-left:6px" title="<?= tohtml(_("Proxied through Cloudflare")) ?>"></i>
						<?php } ?>'''),
])
print('patched')
