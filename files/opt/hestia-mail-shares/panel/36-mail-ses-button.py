"""Hestia panel: an Amazon SES button beside Add Mail Domain on the mail domains list, opening
/list/ses/ (mail domains sent through the server's or the user's own Amazon SES account,
hcp_ses). Run with the web/ directory."""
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


ADD = '''				<a href="/add/mail/" class="button button-secondary js-button-create">
					<i class="fas fa-circle-plus icon-green"></i><?= tohtml( _("Add Mail Domain")) ?>
				</a>
			<?php } ?>
'''

SES = '''			<?php if (file_exists("/usr/local/hestia/bin/v-list-ses-domains")) { ?>
				<a href="/list/ses/" class="button button-secondary">
					<i class="fas fa-paper-plane icon-orange"></i><?= tohtml( _("Amazon SES")) ?>
				</a>
			<?php } ?>
'''

edit(WEB + '/templates/pages/list_mail.php', [
    (ADD, ADD + SES),
])
print('patched')
