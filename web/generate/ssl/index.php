<?php
use function Hestiacp\quoteshellarg\quoteshellarg;

$TAB = "WEB";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

// Prepare values
if (!empty($_GET["domain"])) {
	$v_domain = $_GET["domain"];
} else {
	$v_domain = "example.tld";
}

$v_aliases = "";
$v_email = "";
$v_country = "US";
$v_state = "California";
$v_locality = "San Francisco";
$v_org = "MyCompany Inc";
$v_org_unit = "IT";
$v_key_algo = "ecdsa-256";

// The units of the account's organizations in the directory (one per mail domain; v-add-directory-unit), offered as the Organization Unit
$v_org_units = [];
if (is_file("/usr/local/hestia/bin/v-list-directory-organizations")) {
	exec(HESTIA_CMD . "v-list-directory-organizations " . $user . " json", $units_out, $units_code);
	$units_rows = $units_code === 0 ? json_decode(implode("", $units_out), true) : null;
	foreach (is_array($units_rows) ? $units_rows : [] as $units_row) {
		foreach ($units_row["UNITS"] ?? [] as $units_unit) {
			$v_org_units[] = (string) $units_unit["NAME"];
		}
	}
	// (one organization per mail domain: the account's domains may share a unit name)
	$v_org_units = array_values(array_unique($v_org_units));
	sort($v_org_units, SORT_NATURAL | SORT_FLAG_CASE);
	unset($units_out, $units_code, $units_rows, $units_row, $units_unit);
}

// Back uri
$_SESSION["back"] = "";

// Check POST
if (!isset($_POST["generate"])) {
	render_page($user, $TAB, "generate_ssl");
	exit();
}

// Check token
verify_csrf($_POST);

// Check input
if (empty($_POST["v_domain"])) {
	$errors[] = _("Domain");
}
if (empty($_POST["v_country"])) {
	$errors[] = _("Country");
}
if (empty($_POST["v_state"])) {
	$errors[] = _("State");
}
if (empty($_POST["v_locality"])) {
	$errors[] = _("City");
}
if (empty($_POST["v_org"])) {
	$errors[] = _("Organization");
}
$v_domain = $_POST["v_domain"];
$v_aliases = $_POST["v_aliases"];
$v_email = $_POST["v_email"];
$v_country = $_POST["v_country"];
$v_state = $_POST["v_state"];
$v_locality = $_POST["v_locality"];
$v_org = $_POST["v_org"];
$v_org_unit = trim((string) ($_POST["v_org_unit"] ?? "")) ?: "IT";
$v_key_algo = $_POST["v_key_algo"] ?? "ecdsa-256";

// (it goes into the certificate's subject as /OU=...: no slash, equals sign or backslash)
if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9 ._&()-]{0,63}$/', $v_org_unit)) {
	$_SESSION["error_msg"] = _("The Organization Unit is letters, digits, spaces and . _ & ( ) -, at most 64.");
	render_page($user, $TAB, "generate_ssl");
	unset($_SESSION["error_msg"]);
	exit();
}

$valid_key_algos = ["ecdsa-256", "ecdsa-384", "rsa"];
if (!in_array($v_key_algo, $valid_key_algos, true)) {
	$_SESSION["error_msg"] = _("Invalid key algorithm selected.");
	render_page($user, $TAB, "generate_ssl");
	unset($_SESSION["error_msg"]);
	exit();
}

// Check for errors
if (!empty($errors[0])) {
	foreach ($errors as $i => $error) {
		if ($i == 0) {
			$error_msg = $error;
		} else {
			$error_msg = $error_msg . ", " . $error;
		}
	}
	$_SESSION["error_msg"] = sprintf(_('Field "%s" can not be blank.'), $error_msg);
	render_page($user, $TAB, "generate_ssl");
	unset($_SESSION["error_msg"]);
	exit();
}

// Protect input
$v_domain = quoteshellarg($_POST["v_domain"]);
$waliases = preg_replace("/\n/", " ", $_POST["v_aliases"]);
$waliases = preg_replace("/,/", " ", $waliases);
$waliases = preg_replace("/\s+/", " ", $waliases);
$waliases = trim($waliases);
$aliases = explode(" ", $waliases);
$v_aliases = quoteshellarg(str_replace(" ", "\n", $waliases));

$v_email = quoteshellarg($_POST["v_email"]);
$v_country = quoteshellarg($_POST["v_country"]);
$v_state = quoteshellarg($_POST["v_state"]);
$v_locality = quoteshellarg($_POST["v_locality"]);
$v_org = quoteshellarg($_POST["v_org"]);
$v_org_unit_arg = quoteshellarg($v_org_unit);
$v_key_algo = quoteshellarg($v_key_algo);

exec(
	HESTIA_CMD .
		"v-generate-ssl-cert " .
		$v_domain .
		" " .
		$v_email .
		" " .
		$v_country .
		" " .
		$v_state .
		" " .
		$v_locality .
		" " .
		$v_org .
		" " .
		$v_org_unit_arg .
		" " .
		$v_aliases .
		" json " .
		$v_key_algo,
	$output,
	$return_var,
);

// Revert to raw values
$v_domain = $_POST["v_domain"];
$v_email = $_POST["v_email"];
$v_country = $_POST["v_country"];
$v_state = $_POST["v_state"];
$v_locality = $_POST["v_locality"];
$v_org = $_POST["v_org"];
$v_key_algo = $_POST["v_key_algo"] ?? "ecdsa-256";

// Check return code
if ($return_var != 0) {
	$error = implode("<br>", $output);
	if (empty($error)) {
		$error = sprintf(_("Error code: %s"), $return_var);
	}
	$_SESSION["error_msg"] = $error;
	render_page($user, $TAB, "generate_ssl");
	unset($_SESSION["error_msg"]);
	exit();
}

// OK message
$_SESSION["ok_msg"] = _("Certificate has been generated successfully.");

// Parse output
$data = json_decode(implode("", $output), true);
unset($output);
$v_crt = $data[$v_domain]["CRT"];
$v_key = $data[$v_domain]["KEY"];
$v_csr = $data[$v_domain]["CSR"];

// Back uri
$_SESSION["back"] = $_SERVER["REQUEST_URI"];

// Render page
render_page($user, $TAB, "list_ssl");

unset($_SESSION["ok_msg"]);
