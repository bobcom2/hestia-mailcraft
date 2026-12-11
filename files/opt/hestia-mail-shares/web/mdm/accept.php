<?php
// HestiaCP kit: the page where a person accepts (or declines) a device the organization checked
// out to them (v-add-mdm-asset-checkout with acceptance asked). No sign-in: the one-time link is
// the proof. They type their name and may sign with a finger or the mouse. As in Snipe-IT.
use function Hestiacp\quoteshellarg\quoteshellarg;

define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-Robots-Tag: noindex, nofollow");
header("Referrer-Policy: same-origin");
header("Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");

function ac_run($cmd) {
	$output = [];
	exec("/usr/bin/timeout 15 " . HESTIA_CMD . $cmd . " 2>&1", $output, $code);
	return [implode("\n", $output), $code];
}
function ac_h($text) {
	return htmlspecialchars((string) $text, ENT_QUOTES, "UTF-8");
}

$host = strtolower(preg_replace("/:\d+$/", "", (string) ($_SERVER["HTTP_HOST"] ?? "")));
if (!preg_match('/^[a-z0-9.-]+$/', $host)) {
	http_response_code(400);
	exit();
}
$post = ($_SERVER["REQUEST_METHOD"] ?? "") === "POST";
$token = (string) ($post ? $_POST["t"] ?? "" : $_GET["t"] ?? "");
if (!preg_match('/^[A-Za-z0-9_-]{40,60}$/', $token)) {
	$token = "";
}
$error = "";
$answered = "";
$info = null;
if ($token !== "" && is_file("/usr/local/hestia/bin/v-list-mdm-asset-acceptance")) {
	if ($post) {
		// from this page only
		$origin = (string) ($_SERVER["HTTP_ORIGIN"] ?? "");
		if ($origin !== "" && strtolower((string) parse_url($origin, PHP_URL_HOST)) !== $host) {
			http_response_code(422);
			exit();
		}
		$answer = ($_POST["answer"] ?? "") === "yes" ? "yes" : (($_POST["answer"] ?? "") === "no" ? "no" : "");
		$name = mb_substr(trim(preg_replace("/[\\x00-\\x1f<>]+/", " ", (string) ($_POST["name"] ?? ""))), 0, 80);
		$sig = (string) ($_POST["signature"] ?? "");
		if ($sig !== "" && (strlen($sig) > 90000 || !preg_match('#^data:image/png;base64,[A-Za-z0-9+/]+=*$#', $sig))) {
			$sig = "";
		}
		if ($answer === "") {
			$error = "Press Accept or Decline.";
		} elseif ($answer === "yes" && empty($_POST["agree"])) {
			$error = "Tick the box to accept, or press Decline.";
		} elseif ($answer === "yes" && mb_strlen($name) < 2) {
			$error = "Type your name to accept.";
		} else {
			$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
			[$text, $rc] = ac_run("v-change-mdm-asset-acceptance " . quoteshellarg($token) . " " . quoteshellarg($answer) . " " . quoteshellarg($name) . " " . quoteshellarg($sig) . " " . quoteshellarg($ip));
			if ($rc === 0) {
				$answered = $answer;
			} else {
				sleep(1);
				$error = trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work. Try again.";
			}
		}
	}
	[$text, $rc] = ac_run("v-list-mdm-asset-acceptance " . quoteshellarg($token) . " json");
	$info = $rc === 0 ? json_decode($text, true) : null;
	if (!is_array($info)) {
		$info = null;
		sleep(1);
	}
}
$d = $info["DEVICE"] ?? [];
$what = trim(implode(" ", array_filter([(string) ($d["MAKER"] ?? ""), (string) ($d["MODEL"] ?? "")])));
$v = (int) @filemtime(__DIR__ . "/enrol.css");
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>Accept a device</title>
<link rel="stylesheet" href="/mdm/enrol.css?v=<?= $v ?>">
<script defer src="/mdm/accept.js?v=<?= (int) @filemtime(__DIR__ . "/accept.js") ?>"></script>
</head>
<body>
<main class="card">
<?php if (!$info): ?>
	<h1>This link does not work</h1>
	<p>It may be mistyped, or it was made for somebody else. Ask whoever handed you the device for a new link.</p>
<?php elseif ($answered === "yes" || $info["STATE"] === "accepted"): ?>
	<h1>Accepted</h1>
	<p>You accepted <b><?= ac_h($d["NAME"] ?? "the device") ?></b><?= $info["ANSWERED"] ? " on " . ac_h(date("F j, Y", (int) $info["ANSWERED"])) : "" ?>. Thank you. You can close this page.</p>
<?php elseif ($answered === "no" || $info["STATE"] === "declined"): ?>
	<h1>Declined</h1>
	<p>You declined <b><?= ac_h($d["NAME"] ?? "the device") ?></b>. Whoever handed it to you has been told. You can close this page.</p>
<?php elseif ($info["STATE"] !== "pending"): ?>
	<h1>This link no longer works</h1>
	<p><?= $info["STATE"] === "expired" ? "It has expired." : "The device was checked back in, so there is nothing to accept." ?> Ask for a new link if you still have the device.</p>
<?php else: ?>
	<h1>Accept a device</h1>
	<p><b><?= ac_h($info["PERSON"]) ?></b>, this device was handed to you<?= $info["ASKED"] ? " on " . ac_h(date("F j, Y", (int) $info["ASKED"])) : "" ?>. Please check it, then accept or decline it.</p>
	<ul class="facts">
		<li><span>Device</span><?= ac_h(($d["NUMBER"] ? "#" . $d["NUMBER"] . " " : "") . ($d["NAME"] ?? "")) ?></li>
		<?php if ($what !== ""): ?><li><span>Model</span><?= ac_h($what) ?></li><?php endif; ?>
		<?php if (($d["TAG"] ?? "") !== ""): ?><li><span>Asset tag</span><?= ac_h($d["TAG"]) ?></li><?php endif; ?>
		<?php if (($d["SERIAL"] ?? "") !== ""): ?><li><span>Serial number</span><?= ac_h($d["SERIAL"]) ?></li><?php endif; ?>
	</ul>
	<?php if (trim((string) $info["TERMS"]) !== ""): ?>
		<h2>What you agree to</h2>
		<div class="terms" tabindex="0"><?= nl2br(ac_h($info["TERMS"])) ?></div>
	<?php endif; ?>
	<?php if ($error !== ""): ?><p class="why" role="alert"><?= ac_h($error) ?></p><?php endif; ?>
	<form method="post" action="/mdm/accept.php" id="accept">
		<input type="hidden" name="t" value="<?= ac_h($token) ?>">
		<input type="hidden" name="signature" value="">
		<label for="ac-name">Your name</label>
		<input id="ac-name" name="name" maxlength="80" autocomplete="name" value="<?= ac_h($_POST["name"] ?? $info["PERSON"]) ?>">
		<div class="sign" id="ac-sign" hidden>
			<label for="ac-pad">Sign here <span class="quiet-text">(optional)</span></label>
			<canvas id="ac-pad" width="600" height="200" aria-label="Signature pad: draw your signature with a finger or the mouse"></canvas>
			<button type="button" class="btn quiet small" id="ac-clear">Clear the signature</button>
		</div>
		<label class="pick agree"><input type="checkbox" name="agree" value="1"> I have received this device<?= trim((string) $info["TERMS"]) !== "" ? " and agree to the terms above" : "" ?>.</label>
		<p class="row"><button class="btn" name="answer" value="yes">Accept</button> <button class="btn quiet" name="answer" value="no">Decline</button></p>
		<p class="quiet-text">Your answer, your name, the time and your address are recorded with the device. The link works once and for 30 days.</p>
	</form>
<?php endif; ?>
</main>
</body>
</html>
