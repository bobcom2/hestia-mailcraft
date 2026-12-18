<?php
// Send one email alert (v-check-alerts) with the panel's mail settings, as Hestia's own mail does,
// and say whether it was sent: exit 0 when sent, 1 (with the reason on stderr) when not. Hestia's
// mail-wrapper.php always exits 0, so a failed alert would count as sent and never be tried again.
//
//     php alert-mail.php TO SUBJECT < BODY (text, or JSON {"text": ..., "html": ...})

use PHPMailer\PHPMailer\PHPMailer;

// The mail as a themed HTML page, or null when the theme can't run
function hcp_mail_theme($subject, $text, $html) {
	$theme = "/opt/hestia-mail-shares/lib/hcp_mailtheme.py";
	if (!is_file($theme)) {
		return null;
	}
	$p = proc_open(["/usr/bin/python3", "-I", $theme, "json"], [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes);
	if (!is_resource($p)) {
		return null;
	}
	fwrite($pipes[0], json_encode(["subject" => $subject, "text" => $text, "html" => $html]));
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

if (PHP_SAPI !== "cli" || count($argv) < 3) {
	fwrite(STDERR, "usage: alert-mail.php TO SUBJECT < BODY\n");
	exit(2);
}
define("NO_AUTH_REQUIRED", true);
include "/usr/local/hestia/web/inc/main.php";

$to = $argv[1];
$subject = str_replace(["\r", "\n"], " ", $argv[2]);
$body = stream_get_contents(STDIN);
if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
	fwrite(STDERR, "not an email address\n");
	exit(2);
}

$hostname = get_hostname();
$from = !empty($_SESSION["FROM_EMAIL"]) ? $_SESSION["FROM_EMAIL"] : "noreply@" . $hostname;
$from_name = !empty($_SESSION["FROM_NAME"]) ? $_SESSION["FROM_NAME"] : $_SESSION["APP_NAME"];

$mail = new PHPMailer();
if (isset($_SESSION["USE_SERVER_SMTP"]) && $_SESSION["USE_SERVER_SMTP"] == "true") {
	if (!empty($_SESSION["SERVER_SMTP_ADDR"]) && filter_var($_SESSION["SERVER_SMTP_ADDR"], FILTER_VALIDATE_EMAIL)) {
		$from = $_SESSION["SERVER_SMTP_ADDR"];
	}
	$mail->IsSMTP();
	$mail->Mailer = "smtp";
	$mail->SMTPDebug = 0;
	$mail->SMTPAuth = true;
	$mail->SMTPSecure = $_SESSION["SERVER_SMTP_SECURITY"];
	$mail->Port = $_SESSION["SERVER_SMTP_PORT"];
	$mail->Host = $_SESSION["SERVER_SMTP_HOST"];
	$mail->Username = $_SESSION["SERVER_SMTP_USER"];
	$mail->Password = $_SESSION["SERVER_SMTP_PASSWD"];
}
$mail->CharSet = "utf-8";
$mail->AddAddress($to);
$mail->SetFrom($from, $from_name);
$mail->Subject = $subject;
// The body is plain text, or JSON {"text": ..., "html": ...} with a designed HTML version
$html = null;
if (str_starts_with(ltrim($body), "{")) {
	$parts = json_decode($body, true);
	if (is_array($parts) && is_string($parts["text"] ?? null)) {
		$body = $parts["text"];
		$html = is_string($parts["html"] ?? null) ? $parts["html"] : null;
	}
}
// Every mail in the server's one look (lib/hcp_mailtheme.py): a plain text or a fragment goes in
// the card; a finished page is sent as it is. If the theme can't run, the mail still goes out.
if ($html === null || !preg_match('/<html[\s>]/i', $html)) {
	$themed = hcp_mail_theme($subject, $body, $html);
	if ($themed !== null) {
		$html = $themed;
	}
}
$mail->IsHTML(true);
$mail->Body = $html ?? nl2br(htmlspecialchars($body, ENT_QUOTES, "UTF-8"));
$mail->AltBody = $body;
if (!$mail->Send()) {
	fwrite(STDERR, $mail->ErrorInfo . "\n");
	exit(1);
}
exit(0);
