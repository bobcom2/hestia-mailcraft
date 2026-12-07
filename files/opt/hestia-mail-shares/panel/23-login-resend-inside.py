"""Hestia panel: the "Send a new code" button of the login code page (step 08) inside the login
box, under Login and Back. It is a form of its own, and the page lays its forms side by side, so
it stood beside the box; the button now sits in the login form and sends the other form
(hidden) instead. Run with the web/ directory."""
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


OLD = '''				<?= tohtml( _("Back")) ?>
			</a>
		</div>
	</form>
	<?php if ($twofa_ways["email"] !== false) { ?>
		<form method="post" action="/login/" class="u-mt20">
			<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
			<input type="hidden" name="twofa_email" value="1">
			<button type="submit" class="button button-secondary">
				<i class="fas fa-envelope"></i><?= tohtml($twofa_ways["app"] ? _("Email me a code") : _("Send a new code")) ?>
			</button>
		</form>
	<?php } ?>
</div>'''
NEW = '''				<?= tohtml( _("Back")) ?>
			</a>
		</div>
		<?php if ($twofa_ways["email"] !== false) { ?>
			<button type="submit" form="twofa-resend" class="button button-secondary u-mt15">
				<i class="fas fa-envelope"></i><?= tohtml($twofa_ways["app"] ? _("Email me a code") : _("Send a new code")) ?>
			</button>
		<?php } ?>
	</form>
	<?php if ($twofa_ways["email"] !== false) { ?>
		<form id="twofa-resend" method="post" action="/login/" hidden>
			<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
			<input type="hidden" name="twofa_email" value="1">
		</form>
	<?php } ?>
</div>'''

edit(WEB + '/templates/pages/login/login_2.php', [(OLD, NEW)])
print('patched')
