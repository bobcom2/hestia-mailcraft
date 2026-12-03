"""Hestia panel: on the DNS domains list, a Cloudflare column (through Cloudflare, waiting for the
registrar's nameservers, or not on Cloudflare, and how many records are proxied), for a user with
at least one domain on Cloudflare (v-list-cloudflare-domains). Run with the web/ directory."""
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


edit(WEB + '/list/dns/index.php', [
    ('''	unset($output);

	render_page($user, $TAB, "list_dns");''', '''	unset($output);

	// Cloudflare (hestia-mail-shares): each domain's state there, when any is on Cloudflare
	$cf_domains = [];
	if (file_exists("/usr/local/hestia/bin/v-list-cloudflare-domains")) {
		exec(HESTIA_CMD . "v-list-cloudflare-domains " . $user . " json", $cf_out, $cf_rv);
		$cf_domains = $cf_rv === 0 ? (json_decode(implode("", $cf_out), true) ?: []) : [];
		unset($cf_out);
	}
	$cf_show = !empty(array_filter($cf_domains, fn($d) => is_array($d) && ($d["LINKED"] ?? "") === "yes"));

	render_page($user, $TAB, "list_dns");'''),
])

edit(WEB + '/templates/pages/list_dns.php', [
    ('''			<div class="units-table-cell u-text-center"><?= tohtml( _("Records")) ?></div>''',
     '''			<div class="units-table-cell u-text-center"><?= tohtml( _("Records")) ?></div>
			<?php if (!empty($cf_show)) { ?><div class="units-table-cell u-text-center"><?= tohtml(_("Cloudflare")) ?></div><?php } ?>'''),
    ('''					<?php if ($data[$key]['RECORDS']) {
						echo '<span>'.$data[$key]['RECORDS'].'</span>';
					} else {
						echo '<span>0</span>';
					} ?>
				</div>''', '''					<?php if ($data[$key]['RECORDS']) {
						echo '<span>'.$data[$key]['RECORDS'].'</span>';
					} else {
						echo '<span>0</span>';
					} ?>
				</div>
				<?php if (!empty($cf_show)) { $cf_d = $cf_domains[$key] ?? []; ?>
					<div class="units-table-cell u-text-center-desktop">
						<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Cloudflare")) ?>:</span>
						<?php if (($cf_d["LINKED"] ?? "") !== "yes") { ?>
							<span style="opacity:.55" title="<?= tohtml(_("Not on Cloudflare: answered by this server")) ?>">&mdash;</span>
						<?php } elseif (($cf_d["STATUS"] ?? "") === "active") { ?>
							<span title="<?= tohtml(sprintf(_("Through Cloudflare: %d of %d A, AAAA and CNAME records proxied"), (int) ($cf_d["PROXIED"] ?? 0), (int) ($cf_d["PROXIABLE"] ?? 0))) ?>">
								<i class="fas fa-cloud" style="color:#f38020"></i> <?= (int) ($cf_d["PROXIED"] ?? 0) ?>/<?= (int) ($cf_d["PROXIABLE"] ?? 0) ?>
							</span>
						<?php } else { ?>
							<span title="<?= tohtml(_("On Cloudflare, waiting for the registrar's nameservers to be Cloudflare's: not through Cloudflare yet")) ?>">
								<i class="fas fa-hourglass-half" style="color:#c99a2e"></i> <?= tohtml(_("pending")) ?>
							</span>
						<?php } ?>
					</div>
				<?php } ?>'''),
])
print('patched')
