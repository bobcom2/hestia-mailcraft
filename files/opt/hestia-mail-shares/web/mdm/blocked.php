<?php
// HestiaCP kit: what a device the gate refused gets to see (inc/hcp_mdm.php): why, what to do,
// and a way to sign out. "Check again" asks the gate anew.
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

$had = $_SESSION["hcp_mdm"] ?? [];
if (isset($_GET["again"])) {
	unset($_SESSION["hcp_mdm"]);
	header("Location: /");
	exit();
}
if (empty($_SESSION["user"]) || !is_array($had) || !empty($had["allow"])) {
	header("Location: /");
	exit();
}
$why = htmlspecialchars((string) ($had["why"] ?? ""), ENT_QUOTES, "UTF-8");
$fails = is_array($had["fails"] ?? null) ? $had["fails"] : [];
header("Cache-Control: no-store");
header("X-Robots-Tag: noindex, nofollow");
header("Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>This device can't be used here</title>
<link rel="stylesheet" href="/mdm/enrol.css?v=2">
</head>
<body>
<main class="card">
	<h1>This device can't be used here</h1>
<?php if ($fails) { ?>
	<p class="why">This device does not keep to the device policy. What has to be put right:</p>
	<ol class="fails">
<?php foreach ($fails as $f) { ?>
		<li><b><?= htmlspecialchars((string) ($f[0] ?? ""), ENT_QUOTES, "UTF-8") ?></b><?php if (($f[1] ?? "") !== "") { ?><span><?= htmlspecialchars((string) $f[1], ENT_QUOTES, "UTF-8") ?></span><?php } ?></li>
<?php } ?>
	</ol>
<?php } else { ?>
	<p class="why"><?= $why !== "" ? $why : "This device may not use the panel right now." ?></p>
<?php } ?>
	<p>Once that is put right, check again. If you think this is a mistake, ask the administrator.</p>
	<p class="row">
		<a class="btn" href="/mdm/blocked.php?again=1">Check again</a>
		<a class="btn quiet" href="/logout/?token=<?= htmlspecialchars((string) ($_SESSION["token"] ?? ""), ENT_QUOTES, "UTF-8") ?>">Sign out</a>
	</p>
</main>
</body>
</html>
