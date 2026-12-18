"""Hestia panel: Hestia's own mail (backup reports, password resets, Let's Encrypt and every other
mail sent with send_email, from the panel or from the command line through mail-wrapper.php) in
the server's one look (lib/hcp_mailtheme.py), with the plain text as the text part. A finished
HTML page is sent as it is; if the theme can't run, the mail goes out as before. From HestiaCP
1.10.11 an administrator's own layout (data/templates/email/layout.html) wins: the theme is used
only when send_email left the text as it was. Fits 1.10.10 and 1.10.11. Run with the web/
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


edit(WEB + '/inc/main.php', [
    ('''function send_email($to, $subject, $mailtext, $from, $from_name, $to_name = "") {
''', '''// The mail as a page in the server's one look (hestia-mail-shares lib/hcp_mailtheme.py), or null
// when the theme can't run
function hcp_mail_theme_page($subject, $text) {
	$theme = "/opt/hestia-mail-shares/lib/hcp_mailtheme.py";
	if (!is_file($theme) || !function_exists("proc_open")) {
		return null;
	}
	$p = @proc_open(["/usr/bin/python3", "-I", $theme, "json"], [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes);
	if (!is_resource($p)) {
		return null;
	}
	fwrite($pipes[0], json_encode(["subject" => $subject, "text" => $text]));
	fclose($pipes[0]);
	$out = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	if (proc_close($p) !== 0) {
		return null;
	}
	$done = json_decode($out, true);
	return is_array($done) && is_string($done["html"] ?? null) ? $done["html"] : null;
}

function send_email($to, $subject, $mailtext, $from, $from_name, $to_name = "") {
'''),
    ('''	$mail->MsgHTML($content);
	$mail->Send();
''', '''	// the server's one look, unless the mail is a page already or HestiaCP's own layout was used
	$themed = $content === nl2br($mailtext) && !preg_match("/<html[\\s>]/i", $mailtext) ? hcp_mail_theme_page(trim($subject), $mailtext) : null;
	if ($themed !== null) {
		$mail->Body = $themed;
		$mail->AltBody = $mailtext;
	} else {
		$mail->MsgHTML($content);
	}
	$mail->Send();
'''),
])
print('patched')
