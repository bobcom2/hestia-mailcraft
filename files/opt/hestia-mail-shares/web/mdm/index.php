<?php
// HestiaCP kit: the enroll page of device management (v-add-mdm-device). A phone or tablet opens
// it with a one-time code from the security dashboard, answers two questions and is enrolled; a
// computer gets the computer check's command with the code in it. No sign-in: the code is the
// proof. Nothing is recorded before the person presses the button.
use function Hestiacp\quoteshellarg\quoteshellarg;

define("NO_AUTH_REQUIRED", true);
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

header("Cache-Control: no-store");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-Robots-Tag: noindex, nofollow");
// same-origin, not no-referrer: with no-referrer a browser posts the form with no origin and the panel refuses it
header("Referrer-Policy: same-origin");
header("Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
// the browsers that can tell their true system version and model are asked to
header("Accept-CH: Sec-CH-UA-Platform-Version, Sec-CH-UA-Model");

function md_run($cmd) {
	$output = [];
	exec("/usr/bin/timeout 15 " . HESTIA_CMD . $cmd . " 2>&1", $output, $code);
	return [implode("\n", $output), $code];
}
function md_h($text) {
	return htmlspecialchars((string) $text, ENT_QUOTES, "UTF-8");
}

// Google sends the administrator back here after the sign-up for Android management, with a
// token that only fits the sign-up this server started
$android = null;
if (isset($_GET["enterpriseToken"])) {
	$token = (string) $_GET["enterpriseToken"];
	$android = ["ok" => false, "text" => "That did not work. Start again in the security dashboard: Devices, Android management."];
	if (preg_match('/^[A-Za-z0-9._~-]{8,600}$/', $token) && is_file("/usr/local/hestia/bin/v-change-sys-mdm-android")) {
		$output = [];
		exec("/usr/bin/timeout 90 " . HESTIA_CMD . "v-change-sys-mdm-android finish " . quoteshellarg($token) . " json 2>&1", $output, $rc);
		$r = $rc === 0 ? json_decode(implode("", $output), true) : null;
		if (is_array($r) && !empty($r["ENTERPRISE"])) {
			$android = ["ok" => true, "text" => ""];
		} else {
			sleep(1);
			$said = trim((string) preg_replace('/^Error:\s*/', "", implode(" ", $output)));
			if ($said !== "") {
				$android["text"] = mb_substr($said, 0, 300);
			}
		}
	}
}

$host = strtolower(preg_replace("/:\d+$/", "", (string) ($_SERVER["HTTP_HOST"] ?? "")));
if (!preg_match('/^[a-z0-9.-]+$/', $host)) {
	http_response_code(400);
	exit();
}
$hp = (string) ($_SERVER["HTTP_HOST"] ?? "");
$server = "https://" . (preg_match('/:\d+$/', $hp) ? strtolower($hp) : $host);
$post = ($_SERVER["REQUEST_METHOD"] ?? "") === "POST";
$code = strtoupper(preg_replace("/[^A-Za-z0-9]/", "", (string) ($post ? $_POST["code"] ?? "" : $_GET["code"] ?? "")));
$code = substr($code, 0, 20);
$for = [];
$error = "";
if ($code !== "") {
	if (is_file("/usr/local/hestia/bin/v-add-mdm-device")) {
		[$text, $rc] = md_run("v-add-mdm-device lookup " . quoteshellarg($code));
		$for = $rc === 0 ? (json_decode($text, true) ?: []) : [];
	}
	if (!$for) {
		sleep(1);
		$error = "That code is wrong, was used already or has expired. Codes last 10 minutes: make a new one in the security dashboard.";
	}
}
$ua = substr((string) ($_SERVER["HTTP_USER_AGENT"] ?? ""), 0, 300);
$done = null;

if ($post && $for && $for["KIND"] !== "computer") {
	// from this page only
	$origin = (string) ($_SERVER["HTTP_ORIGIN"] ?? "");
	if ($origin !== "" && strtolower((string) parse_url($origin, PHP_URL_HOST)) !== $host) {
		http_response_code(422);
		exit();
	}
	$platform = strtolower((string) ($_POST["platform"] ?? ""));
	if (!in_array($platform, ["ios", "ipados", "android"], true)) {
		$platform = str_contains($ua, "iPhone") ? "ios" : (str_contains($ua, "iPad") ? "ipados" : (str_contains($ua, "Android") ? "android" : "other"));
	}
	$seen = preg_replace("/[^0-9.]/", "", (string) ($_POST["os_seen"] ?? ""));
	$typed = preg_replace("/[^0-9.]/", "", (string) ($_POST["os_version"] ?? ""));
	$rooted = (string) ($_POST["rooted"] ?? "");
	// what the browser said about the hardware: short texts and numbers only
	$hw = [];
	$said = json_decode((string) ($_POST["hw"] ?? ""), true);
	foreach (is_array($said) ? $said : [] as $k => $v) {
		if (in_array($k, ["browser", "arch", "bits", "memory", "cores", "width", "height", "ratio", "gpu"], true) && is_scalar($v)) {
			$hw[$k] = mb_substr((string) $v, 0, 120);
		}
	}
	$info = [
		"name" => mb_substr(trim((string) ($_POST["name"] ?? "")), 0, 60),
		"platform" => $platform,
		"model" => mb_substr(trim((string) ($_POST["model"] ?? "")), 0, 80),
		"model_code" => mb_substr(trim((string) ($_POST["model_code"] ?? "")), 0, 60),
		"maker" => mb_substr(trim((string) ($_POST["maker"] ?? "")), 0, 60),
		"hw" => $hw,
		"os" => ["ios" => "iOS", "ipados" => "iPadOS", "android" => "Android"][$platform] ?? "",
		"os_version" => substr($typed !== "" ? $typed : $seen, 0, 30),
		"os_version_from" => $typed !== "" && $typed !== $seen ? "owner" : "browser",
		"imei" => substr((string) ($_POST["imei"] ?? ""), 0, 30),
		"rooted_declared" => in_array($rooted, ["yes", "no"], true) ? $rooted : "",
		"ua" => $ua,
		"hints" => ["model" => mb_substr((string) ($_POST["model_code"] ?? ""), 0, 80), "brands" => mb_substr((string) ($_POST["brands"] ?? ""), 0, 200)],
	];
	if (empty($_POST["agree"])) {
		$error = "Tick the box to agree, or close this page: nothing has been recorded.";
	} else {
		$ip = function_exists("get_real_user_ip") ? (string) get_real_user_ip() : (string) ($_SERVER["REMOTE_ADDR"] ?? "");
		$cookie = function_exists("hcp_fp_cookie") ? (string) hcp_fp_cookie() : "";
		[$text, $rc] = md_run("v-add-mdm-device " . quoteshellarg($code) . " " . quoteshellarg(base64_encode(json_encode($info, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))) . " " . quoteshellarg($ip) . " " . quoteshellarg($cookie));
		$done = $rc === 0 ? json_decode($text, true) : null;
		if (!is_array($done) || empty($done["ID"])) {
			$done = null;
			sleep(1);
			$error = trim(preg_replace('/^Error:\s*/', "", $text)) ?: "That did not work. Make a new code and try again.";
			// a mistyped IMEI: the code is still good, the form is shown again
			if (!str_contains($error, "IMEI")) {
				$for = [];
			}
		}
	}
}

$whose = [
	"own" => "the administrator's own device",
	"cope" => "a device the administrator hands out",
	"byod" => "your personal device",
][$for["OWNERSHIP"] ?? ""] ?? "";
$kept = ($for["OWNERSHIP"] ?? "") === "byod"
	? ["Its kind, model and system version", "Its IMEI, if you type it in", "Whether it has a screen lock and encrypted storage", "Whether you say it is rooted or jailbroken", "When it was last seen at the panel"]
	: ["Its kind, maker, model and system version", "What its browser tells about its hardware: processor, memory, screen, graphics and the browser itself", "Its IMEI", "Whether it has a screen lock and encrypted storage", "Whether it is rooted or jailbroken", "When and from which address it was last seen at the panel"];
$not_kept = ($for["OWNERSHIP"] ?? "") === "byod" ? "Not recorded: serial number, hardware details, address, location, apps, files, messages." : "Not recorded: files, messages. Where it was is recorded when its browser shares a position with the panel at sign-in. A phone the Hestia app owns also reports its apps and can be asked where it is.";
$v = (int) @filemtime(__DIR__ . "/enrol.css");
const MD_APP = "app.hestiakit.devicecheck";
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>Enroll a device</title>
<link rel="stylesheet" href="/mdm/enrol.css?v=<?= $v ?>">
<script defer src="/mdm/enrol.js?v=<?= (int) @filemtime(__DIR__ . "/enrol.js") ?>"></script>
</head>
<body>
<main class="card">
<?php if ($android !== null && $android["ok"]): ?>
	<h1>Android management is set up</h1>
	<p>Phones and tablets can now enroll with a token from the security dashboard, and report what they are by themselves.</p>
	<p class="row"><a class="btn" href="/list/security/#mdm/android">Back to the dashboard</a></p>
<?php elseif ($android !== null): ?>
	<h1>Android management is not set up</h1>
	<p class="why" role="alert"><?= md_h($android["text"]) ?></p>
	<p class="row"><a class="btn" href="/list/security/#mdm/android">Back to the dashboard</a></p>
<?php elseif ($done): ?>
	<h1>This device is enrolled</h1>
	<p>It now shows in the security dashboard for <b><?= md_h($done["USER"]) ?></b>.</p>
	<h2>One more step</h2>
	<p>Sign in to the panel on this device and add a passkey (Profile, Trusted devices). The passkey asks for this device's fingerprint, face or PIN, and that proves it has a screen lock.</p>
	<p class="row"><a class="btn" href="/">Sign in</a></p>
<?php elseif ($for && $for["KIND"] === "computer"): ?>
	<h1>Enroll this computer</h1>
	<p>For the account <b><?= md_h($for["USER"]) ?></b>, as <?= md_h($whose) ?>.</p>
	<p>A short script reads the computer's name, model, serial number, system, network adapters and how it is protected (disk encryption, sign-in, firewall, antivirus, updates). It shows all of it and asks before sending. It installs nothing.</p>
	<h2>Windows</h2>
	<p>Open PowerShell and paste:</p>
	<pre class="cmd" tabindex="0">irm '<?= md_h($server) ?>/device-check/?script=windows&amp;code=<?= md_h($code) ?>' | iex</pre>
	<h2>Mac or Linux</h2>
	<p>Open Terminal and paste:</p>
	<pre class="cmd" tabindex="0">curl -fsSL '<?= md_h($server) ?>/device-check/?script=unix&amp;code=<?= md_h($code) ?>' | sh</pre>
	<p class="quiet-text">The code is good for 10 minutes and works once.</p>
<?php elseif ($for): ?>
	<h1>Enroll this <?= $for["KIND"] === "tablet" ? "tablet" : "phone" ?></h1>
	<p>For the account <b><?= md_h($for["USER"]) ?></b>, as <?= md_h($whose) ?>.</p>
	<?php if ($error !== ""): ?><p class="why" role="alert"><?= md_h($error) ?></p><?php endif; ?>
	<?php if (is_file(__DIR__ . "/app.apk")):
		// the app takes the server and the code from this link; without the app, Chrome fetches it
		$open = "intent://enroll?server=" . rawurlencode($server) . "&code=" . rawurlencode($code) .
			"#Intent;scheme=hcpmdm;package=" . MD_APP . ";S.browser_fallback_url=" . rawurlencode($server . "/mdm/app.php") . ";end"; ?>
	<div class="app-way" id="app-way">
		<h2>On Android: with the Hestia app</h2>
		<p>The app reads what this phone is and how it is protected (screen lock, encryption, security update, USB debugging, signs of rooting) and checks in by itself every 12 hours. It can't lock, erase or read anything else on the phone.</p>
		<p class="row"><a class="btn" href="<?= md_h($open) ?>">Enroll with the Hestia app</a> <a class="btn quiet" href="/mdm/app.php">Get the app</a></p>
		<p class="quiet-text">Android asks before it installs an app from outside the Play Store. Once it is installed, come back here and press the first button. Or enroll from this browser below: then nothing is checked by itself.</p>
	</div>
	<?php endif; ?>
	<h2>What is recorded</h2>
	<ul>
		<?php foreach ($kept as $line): ?><li><?= md_h($line) ?></li><?php endforeach; ?>
	</ul>
	<p class="quiet-text"><?= md_h($not_kept) ?> Nothing on this device can be locked, read or erased from the dashboard.</p>
	<form method="post" action="/mdm/" id="enrol">
		<input type="hidden" name="code" value="<?= md_h($code) ?>">
		<input type="hidden" name="platform" value="">
		<input type="hidden" name="model_code" value="">
		<input type="hidden" name="hw" value="">
		<input type="hidden" name="brands" value="">
		<input type="hidden" name="os_seen" value="">
		<label for="name">A name for this device</label>
		<input id="name" name="name" maxlength="60" autocomplete="off" placeholder="My phone" required>
		<div class="pair">
			<div><label for="maker">Maker (optional)</label>
			<input id="maker" name="maker" maxlength="60" autocomplete="off" placeholder="for example Samsung" value="<?= md_h((string) ($_POST["maker"] ?? "")) ?>"></div>
			<div><label for="model">Model (optional)</label>
			<input id="model" name="model" maxlength="80" autocomplete="off" placeholder="for example Galaxy S24" value="<?= md_h((string) ($_POST["model"] ?? "")) ?>"></div>
		</div>
		<p class="quiet-text" id="model_hint">What it is sold as: in Settings, under About. Leave these empty if you are not sure.</p>
		<label for="os_version">System version</label>
		<input id="os_version" name="os_version" maxlength="20" inputmode="decimal" autocomplete="off" placeholder="for example 18.5">
		<p class="quiet-text" id="os_hint">It is in Settings, under About. Correct it if this is not right: browsers don't always tell the true version.</p>
		<?php $imei_needed = ($for["OWNERSHIP"] ?? "") !== "byod" && ($for["KIND"] ?? "") === "phone"; ?>
		<label for="imei">IMEI<?= $imei_needed ? "" : " (optional)" ?></label>
		<input id="imei" name="imei" maxlength="20" inputmode="numeric" autocomplete="off" placeholder="15 digits" value="<?= md_h(preg_replace("/[^0-9 -]/", "", (string) ($_POST["imei"] ?? ""))) ?>"<?= $imei_needed ? " required" : "" ?>>
		<p class="quiet-text">The number that identifies this device on mobile networks. Dial *#06# in the phone app to see it, or look in Settings under About. A tablet without mobile data has none: leave it empty.</p>
		<fieldset>
			<legend>Is this device rooted or jailbroken?</legend>
			<label class="pick"><input type="radio" name="rooted" value="no" required> No</label>
			<label class="pick"><input type="radio" name="rooted" value="yes"> Yes</label>
			<label class="pick"><input type="radio" name="rooted" value="unsure"> I don't know</label>
			<p class="quiet-text">Rooted or jailbroken means its built-in protections were removed on purpose. If nobody did that, the answer is No.</p>
		</fieldset>
		<label class="pick agree"><input type="checkbox" name="agree" value="1" required> I agree that the above is recorded for this device.</label>
		<p class="row"><button class="btn">Enroll this device</button></p>
	</form>
<?php else: ?>
	<h1>Enroll a device</h1>
	<?php if ($error !== ""): ?><p class="why" role="alert"><?= md_h($error) ?></p><?php endif; ?>
	<p>Type the code from the security dashboard (Devices, Enroll a device).</p>
	<form method="get" action="/mdm/">
		<label for="code">Code</label>
		<input id="code" name="code" maxlength="12" autocomplete="off" autocapitalize="characters" spellcheck="false" class="code" required>
		<p class="row"><button class="btn">Continue</button></p>
	</form>
<?php endif; ?>
</main>
</body>
</html>
