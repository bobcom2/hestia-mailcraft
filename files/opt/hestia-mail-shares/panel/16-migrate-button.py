"""Hestia panel: a Migrate button beside Packages on the users list (administrators), opening
/list/migrate/ (moving a user to another HestiaCP server, v-migrate-user). Run with the web/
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


PACKAGES = '''			<a href="/list/package/" class="button button-secondary">
				<i class="fas fa-box-open icon-orange"></i><?= tohtml( _("Packages")) ?>
			</a>
'''

MIGRATE = '''			<a href="/list/migrate/" class="button button-secondary">
				<i class="fas fa-truck-moving icon-purple"></i><?= tohtml( _("Migrate")) ?>
			</a>
'''

edit(WEB + '/templates/pages/list_user.php', [
    (PACKAGES, PACKAGES + MIGRATE),
])
print('patched')
