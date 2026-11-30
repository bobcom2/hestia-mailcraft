"""Hestia panel: SECURITY in the main menu, after Backups, for every user (/list/crowdsec/: the
server's CrowdSec for an administrator; a user's own domains' alerts, bans and web firewall for a
user). Shown where CrowdSec is installed. Run with the web/ directory."""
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


BACKUPS_END = '''								<p class="main-menu-item-label"><?= _("BACKUP") ?><i class="fas fa-file-zipper"></i></p>
								<ul class="main-menu-stats">
									<li>
										<?= _("Backups") ?>: <?= $panel[$user]["U_BACKUPS"] ?> / <?= $panel[$user]["BACKUPS"] == "unlimited" ? "<span class=\\"u-text-bold\\">∞</span>" : $panel[$user]["BACKUPS"] ?>
									</li>
								</ul>
							</a>
						</li>
					<?php } ?>
				<?php } ?>

'''

SECURITY = '''				<!-- Security tab (CrowdSec) -->
				<?php if (file_exists("/usr/bin/cscli")) { ?>
					<li class="main-menu-item">
						<a class="main-menu-item-link <?php if ($TAB == "CROWDSEC") {
							echo "active";
						} ?>" href="/list/crowdsec/" title="<?= _("Firewall") ?>">
							<p class="main-menu-item-label"><?= _("SECURITY") ?><i class="fas fa-shield-halved"></i></p>
							<ul class="main-menu-stats">
								<li>
									<?= _("Firewall") ?>
								</li>
							</ul>
						</a>
					</li>
				<?php } ?>

'''

edit(WEB + '/templates/includes/panel.php', [
    (BACKUPS_END, BACKUPS_END + SECURITY),
])
print('patched')
