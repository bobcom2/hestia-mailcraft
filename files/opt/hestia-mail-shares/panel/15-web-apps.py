"""Hestia panel: on the web domains list, an "Apps" button (/list/apps/: Node.js, Python and other
apps of the user's web domains) and, on each domain, a link to its app. Run with the web/ directory."""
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


edit(WEB + '/templates/pages/list_web.php', [
    ('''				<a href="/add/web/" class="button button-secondary js-button-create">
					<i class="fas fa-circle-plus icon-green"></i><?= tohtml( _("Add Web Domain")) ?>
				</a>
			<?php } ?>''', '''				<a href="/add/web/" class="button button-secondary js-button-create">
					<i class="fas fa-circle-plus icon-green"></i><?= tohtml( _("Add Web Domain")) ?>
				</a>
			<?php } ?>
			<a href="/list/apps/" class="button button-secondary" title="<?= tohtml(_("Node.js, Python and other apps of your web domains")) ?>">
				<i class="fas fa-cubes icon-orange"></i><?= tohtml(_("Apps")) ?>
			</a>'''),
    ('''							<li class="units-table-row-action shortcut-l" data-key-action="href">''', '''							<li class="units-table-row-action" data-key-action="href">
								<a
									class="units-table-row-action-link"
									href="/list/apps/?<?= tohtml(http_build_query(["domain" => $key])) ?>"
									title="<?= tohtml(_("App (Node.js, Python, other)")) ?>"
								>
									<i class="fas fa-cubes icon-orange"></i>
									<span class="u-hide-desktop"><?= tohtml(_("App")) ?></span>
								</a>
							</li>
							<li class="units-table-row-action shortcut-l" data-key-action="href">'''),
])
print('patched')
