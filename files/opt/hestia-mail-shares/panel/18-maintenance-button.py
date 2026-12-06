"""Hestia panel: a Maintenance button beside Updates on the server page (administrators),
opening /list/maintenance/ (telling users about a planned restart or update,
v-add-sys-maintenance). Run with the web/ directory."""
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


UPDATES = '''			<a href="/list/updates/" class="button button-secondary">
				<i class="fas fa-arrows-rotate icon-green"></i><?= tohtml( _("Updates")) ?>
			</a>
'''

MAINTENANCE = '''			<a href="/list/maintenance/" class="button button-secondary">
				<i class="fas fa-bullhorn icon-orange"></i><?= tohtml( _("Maintenance")) ?>
			</a>
'''

edit(WEB + '/templates/pages/list_services.php', [
    (UPDATES, UPDATES + MAINTENANCE),
])
print('patched')
