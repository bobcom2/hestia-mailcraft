"""Hestia panel: the mail the server sends from the command line (backup reports, Let's Encrypt
failures, the kit's alerts: web/inc/mail-wrapper.php run as root) comes from the address set as
FROM_EMAIL on the server page, as the panel's own mail does. Without it, $_SESSION is empty there
and the wrapper falls back to noreply@HOSTNAME, a name with no DKIM key, which mailbox providers
(Microsoft above all) trust less. Run with the web/ directory."""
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


edit(WEB + '/inc/mail-wrapper.php', [
    ('''$from = !empty($_SESSION["FROM_EMAIL"]) ? $_SESSION["FROM_EMAIL"] : "noreply@" . $hostname;
$from_name = !empty($_SESSION["FROM_NAME"]) ? $_SESSION["FROM_NAME"] : $_SESSION["APP_NAME"];
''', '''// from the command line there is no session: the server's settings (FROM_EMAIL, FROM_NAME) then
$from = !empty($_SESSION["FROM_EMAIL"]) ? $_SESSION["FROM_EMAIL"] : (!empty($data["config"]["FROM_EMAIL"]) ? $data["config"]["FROM_EMAIL"] : "noreply@" . $hostname);
$from_name = !empty($_SESSION["FROM_NAME"]) ? $_SESSION["FROM_NAME"] : (!empty($data["config"]["FROM_NAME"]) ? $data["config"]["FROM_NAME"] : $_SESSION["APP_NAME"]);
'''),
])
print('patched')
