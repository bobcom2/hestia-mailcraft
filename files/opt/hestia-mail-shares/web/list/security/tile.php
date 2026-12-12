<?php
// One square of the device map, quickly: the map asks for dozens at once, and the panel's full
// start (inc/main.php) costs half a second each. A signed-in session that data.php gave a map
// pass in the last 15 minutes gets the square straight away; any other goes the long way.
use function Hestiacp\quoteshellarg\quoteshellarg;

session_start(["read_and_close" => true]);
require_once $_SERVER["DOCUMENT_ROOT"] . "/inc/vendor/autoload.php";
require_once $_SERVER["DOCUMENT_ROOT"] . "/inc/helpers.php";

$z = max(0, (int) ($_GET["z"] ?? 0));
$x = max(0, (int) ($_GET["x"] ?? 0));
$y = max(0, (int) ($_GET["y"] ?? 0));

$pass = $_SESSION["HCP_MAP"] ?? null;
$ok =
	!empty($_SESSION["user"]) &&
	!empty($_SESSION["LAST_ACTIVITY"]) &&
	!empty($_SESSION["INACTIVE_SESSION_TIMEOUT"]) &&
	$_SESSION["INACTIVE_SESSION_TIMEOUT"] * 60 + $_SESSION["LAST_ACTIVITY"] >= time() &&
	(($_SESSION["DISABLE_IP_CHECK"] ?? "") === "yes" || ($_SESSION["user_combined_ip"] ?? "") === get_real_user_ip()) &&
	is_array($pass) &&
	($pass["until"] ?? 0) >= time() &&
	preg_match('/^(all|[[:alnum:]][-.\w]{0,30})$/', (string) ($pass["whose"] ?? ""));
if (!$ok) {
	header("Cache-Control: no-store");
	header("Location: /list/security/data.php?view=mdmtile&z=$z&x=$x&y=$y", true, 302);
	exit();
}

$whose = $pass["whose"] === "all" ? "all" : quoteshellarg($pass["whose"]);
exec("/usr/bin/sudo /usr/local/hestia/bin/v-list-mdm-map-tile $z $x $y $whose 2>&1", $out, $code);
$png = $code === 0 ? base64_decode(trim(implode("\n", $out)), true) : false;
header("Content-Type: image/png");
header("X-Content-Type-Options: nosniff");
if ($png === false || $png === "") {
	// a blank square, not an error (a burst of errors looks like a scan to CrowdSec)
	header("Cache-Control: no-store");
	header("X-Map-Square: missing");
	echo base64_decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=");
	exit();
}
header("Cache-Control: private, max-age=2592000, immutable");
echo $png;
