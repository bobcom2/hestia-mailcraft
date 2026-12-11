"""Hestia panel: SECURITY in the main menu, after Backups, for every user (/list/crowdsec/: the
server's CrowdSec for an administrator; a user's own domains' alerts, bans and web firewall for a
user). Shown where CrowdSec is installed. Run with the web/ directory."""
import sys

WEB = sys.argv[1]



# The Backups item: its label, then the end of the item and of its two ifs. What is between them
# changes between HestiaCP versions (1.10 lists the backups; later ones add the snapshots too).
BACKUP_LABEL = '<p class="main-menu-item-label"><?= _("BACKUP") ?>'
BACKUP_CLOSE = '''</a>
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

path = WEB + '/templates/includes/panel.php'
text = open(path, encoding='utf-8', newline='').read()
nl = '\r\n' if '\r\n' in text else '\n'
close, security = BACKUP_CLOSE.replace('\n', nl), SECURITY.replace('\n', nl)
assert text.count(BACKUP_LABEL) == 1, (path, BACKUP_LABEL, text.count(BACKUP_LABEL))
at = text.index(BACKUP_LABEL)
end = text.find(close, at)
assert end > at, (path, 'the end of the Backups item', 0)
# nothing but the Backups item between its label and that end
assert '<li class="main-menu-item">' not in text[at:end], (path, 'the end of the Backups item', 'too far')
end += len(close)
open(path, 'w', encoding='utf-8', newline='').write(text[:end] + security + text[end:])
print('patched')
