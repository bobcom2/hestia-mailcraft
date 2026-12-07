<?php
// HestiaCP kit: what js/custom_scripts/hcp-footprint.js sends (visitor footprints,
// v-change-sys-footprint): the browser's layer of the visitor's footprint. 204 when kept.
define("NO_AUTH_REQUIRED", true);
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

header("Cache-Control: no-store");
// what the page's script should do here: GET answers {"gps": "require"|"off"}
if (($_SERVER["REQUEST_METHOD"] ?? "") === "GET" && function_exists("hcp_fp_on") && hcp_fp_on()) {
	header("Content-Type: application/json");
	echo json_encode(["gps" => function_exists("hcp_fp_require_gps") && hcp_fp_require_gps() ? "require" : "off"]);
	exit();
}
if (($_SERVER["REQUEST_METHOD"] ?? "") !== "POST" || !function_exists("hcp_fp_on") || !hcp_fp_on()) {
	http_response_code(404);
	exit();
}
// from the panel's own pages only
$origin = (string) ($_SERVER["HTTP_ORIGIN"] ?? "");
$host = strtolower(preg_replace("/:\d+$/", "", (string) ($_SERVER["HTTP_HOST"] ?? "")));
if ($origin !== "" && strtolower((string) parse_url($origin, PHP_URL_HOST)) !== $host) {
	http_response_code(403);
	exit();
}
// a browser session sends a few of these, not many
$hour = (int) floor(time() / 3600);
if (($_SESSION["hcp_fp_hour"] ?? -1) !== $hour) {
	$_SESSION["hcp_fp_hour"] = $hour;
	$_SESSION["hcp_fp_posts"] = 0;
}
if (++$_SESSION["hcp_fp_posts"] > 30) {
	http_response_code(429);
	exit();
}
$body = (string) file_get_contents("php://input", false, null, 0, 16385);
if ($body === "" || strlen($body) > 16384 || !is_array(json_decode($body, true))) {
	http_response_code(400);
	exit();
}
$h = hcp_fp_headers();
$r = hcp_fp_call("v-add-footprint-telemetry", [
	"panel",
	hcp_fp_cookie(),
	get_real_user_ip(),
	base64_encode($body),
	$h["ua"],
	$h["cf"],
	$h["gpc"],
	$host,
]);
if ($r && !empty($r["VISITOR"])) {
	hcp_fp_set_cookie($r["COOKIE"] ?? "");
	if (empty($_SESSION["user"])) {
		$_SESSION["hcp_fp_visitor"] = (string) $r["VISITOR"];
		$_SESSION["hcp_fp_cookie"] = hcp_fp_cookie();
	}
}
http_response_code($r ? 204 : 503);
