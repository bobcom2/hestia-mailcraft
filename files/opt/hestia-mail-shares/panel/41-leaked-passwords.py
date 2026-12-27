"""Hestia panel: why a new password was not taken (v-check-sys-password: it is on the list of leaked
passwords, or it is the one in use now), said on the "Forgot Password" page and to webmail's password
form. The other pages show it by themselves. Run with the web/ directory."""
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


edit(WEB + '/reset/index.php', [
    ('''					$v_password = tempnam("/tmp", "vst");
''', '''					$output = [];
					$v_password = tempnam("/tmp", "vst");
'''),
    ('''					if ($return_var > 0) {
						sleep(5);
						$error = _("An internal error occurred");
''', '''					if ($return_var == 2 && !empty($output)) {
						// the password was not taken (v-check-sys-password says why)
						$error = ucfirst(preg_replace("/^Error: /", "", end($output)));
					} elseif ($return_var > 0) {
						sleep(5);
						$error = _("An internal error occurred");
'''),
])
edit(WEB + '/reset/mail/index.php', [
    ('''echo "error v-change-mail-account-password returned non-zero: " . $return_var;
''', '''if ($return_var == 2 && !empty($output)) {
	// the password was not taken (v-check-sys-password says why)
	echo "error refused: " . ucfirst(preg_replace("/^Error: /", "", end($output)));
	exit();
}
echo "error v-change-mail-account-password returned non-zero: " . $return_var;
'''),
])
