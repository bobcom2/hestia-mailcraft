<?php
// The security dashboard: a page of its own (no panel around it) over the security history.
// Signed in through the panel's own login; administrators, and users as far as their role allows
// when v-change-sys-security-dashboard-users is on. Its data comes from data.php.
$TAB = "SECURITY";
// With an address of its own (v-change-sys-security-dashboard), the dashboard opens there: the
// panel's copy of the address sends this page on, before the panel looks at anything else.
// Not while that address has no certificate: it can't be opened then, and the dashboard stays here.
$sd_front = (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel");
if (
	!preg_match("/^SSL='no'$/m", $sd_front) &&
	preg_match("/^DOMAIN='([a-z0-9.-]{1,253})'/m", $sd_front, $sd_d) &&
	strtolower((string) preg_replace('/:\d+$/', "", (string) ($_SERVER["HTTP_HOST"] ?? ""))) !== $sd_d[1]
) {
	header("Location: https://" . $sd_d[1] . "/", true, 302);
	header("Cache-Control: no-store");
	exit();
}
ob_start();
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";
ob_end_clean();

$sd_host = htmlspecialchars((string) gethostname(), ENT_QUOTES);
// On the dashboard's own address (v-change-sys-security-dashboard) the rest of the panel is not
// there: links to it go to the panel's own address and port.
$sd_here = strtolower((string) preg_replace('/:\d+$/', "", (string) ($_SERVER["HTTP_HOST"] ?? "")));
$sd_panel = $sd_here === strtolower((string) gethostname()) ? "" : "https://" . $sd_host . ":" . (int) ($_SERVER["SERVER_PORT"] ?? 8083);

include_once $_SERVER["DOCUMENT_ROOT"] . "/inc/hcp_secroles.php";
[$sd_admin, $sd_caps] = sd_access();
$sd_user = !$sd_admin && $sd_caps;
// the sections, and what a user's role needs for each ([]: administrators only)
$sd_needs = [
	"overview" => ["history"], "time" => ["history"], "sources" => ["history"], "usmap" => ["history"],
	"sites" => ["sites", "sites_all"], "mydomains" => ["cloudflare_own"], "address" => ["history"],
	"visitors" => ["visitors", "visitors_all"], "visitormap" => ["visitors", "visitors_all"],
	"patterns" => ["history", "patterns_own"], "bans" => ["bans_view", "bans_own"], "allowlist" => ["bans_view"],
	"blocklists" => ["bans_view"], "cloudflare" => ["cloudflare"], "status" => ["bans_view"], "mdm" => ["mdm", "mdm_all"], "events" => ["history", "sites"], "traps" => ["traps"], "response" => ["response"], "restore" => ["restore"], "mfa" => ["mfa_reset", "mfa_lift"], "holds" => ["hold_release"], "access" => ["access"],
	"directory" => [],
	"connected" => ["connected"],
	"mailrules" => ["mailrules"],
	"lookalikes" => ["sites", "sites_all"],
	"outside" => [],
	"sandbox" => [],
	"triage" => [],
	"connectors" => [],
	"boards" => [],
	"cloud" => [],
	"vulnerabilities" => [],
	"paths" => [],
	"websitecheck" => [],
	"logs" => [],
	"graph" => [],
	"risk" => [],
	"trapcatches" => ["traps"],
	"codes" => [],
	"profile" => ["*"],
];
// the profile is everybody's; "Your domains" is a user's (administrators have Cloudflare and Websites)
// Google Maps for the US maps (v-change-sys-security-dashboard-maps); without a key, the own map
$sd_gmaps = (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.maps");
$sd_gkey = preg_match("/^KEY='([A-Za-z0-9_-]{20,100})'$/m", $sd_gmaps, $sd_m_) ? $sd_m_[1] : "";
$sd_gid = preg_match("/^MAP_ID='([A-Za-z0-9_-]{1,64})'$/m", $sd_gmaps, $sd_m_) ? $sd_m_[1] : "";
$sd_shows = fn($view) => $view === "profile" || ($view === "mydomains" ? !$sd_admin && in_array("cloudflare_own", $sd_caps, true)
	: $sd_admin || (bool) array_intersect($sd_needs[$view] ?? [], $sd_caps));
$sd_home = "overview";
foreach (array_keys($sd_needs) as $sd_v_) {
	if ($sd_shows($sd_v_)) {
		$sd_home = $sd_v_;
		break;
	}
}
// the menu: a heading (its key, its name, and for the slim bar a shorter one and an icon) and the
// sections under it, each with its name and icon; sections with no heading stand on their own
$sd_menu = [
	["", "", [
		"overview" => ["Overview", '<path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z"/>'],
		"boards" => ["My dashboards", '<path d="M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z"/>'],
		"risk" => ["Risk score", '<path d="M4 17.500a8.500 8.500 0 1 1 16 0"/><path d="M12 14.500l4-5"/><circle cx="12" cy="15.500" r="1.400"/>'],
		"graph" => ["Connections", '<circle cx="12" cy="12" r="2.500"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="7" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="18.500" r="2"/><path d="M6.500 7.300l3.700 3M17.200 8.100l-3.100 2.500M7.300 17.400l3-3.500M16.600 17l-2.900-3.100"/>'],
	]],
	["attacks", "Attacks", '<path d="M12 3.500l8.500 15h-17z"/><path d="M12 9.500v4M12 16v.300"/>', "Attacks", [
		"time" => ["Over time", '<path d="M4 20V4M4 20h16M8 16v-5M12 16V8M16 16v-3"/>'],
		"sources" => ["Where from", '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c2.500 2.300 3.800 5.200 3.800 8.500s-1.300 6.200-3.800 8.500c-2.500-2.300-3.800-5.200-3.800-8.500S9.500 5.800 12 3.500z"/>'],
		"usmap" => ["US metro map", '<path d="M3.500 7.500l4.500-2 3 1.500 3.500-1.500 3 1 3 3-.500 3-2 2.500-.500 3-2.500-1-2.500 1.500-3-1.500-3.500.500-1.500-3L3 11z"/><circle cx="15" cy="11" r="1.300"/>'],
		"patterns" => ["Patterns", '<circle cx="6" cy="7" r="2"/><circle cx="18" cy="7" r="2"/><circle cx="12" cy="17" r="2"/><path d="M7.600 8.300l3 7M16.400 8.300l-3 7M8 7h8"/>'],
		"address" => ["Look up an address", '<circle cx="11" cy="11" r="6.500"/><path d="M20 20l-4.300-4.300"/>'],
	]],
	["protection", "Protection", '<path d="M12 3l7.500 2.800v5.400c0 4.500-3.100 8-7.500 9.600-4.400-1.600-7.500-5.100-7.500-9.600V5.800z"/>', "Protection", [
		"bans" => ["Bans", '<circle cx="12" cy="12" r="8"/><path d="M6.400 6.400l11.200 11.200"/>'],
		"codes" => ["Reference codes", '<rect x="3.500" y="6" width="17" height="12" rx="2"/><path d="M7 10v4M10 10v4M13 10v4M16.500 10v4"/>'],
		"allowlist" => ["Allowlist", '<circle cx="12" cy="12" r="8"/><path d="M8.500 12.300l2.300 2.300 4.700-5"/>'],
		"blocklists" => ["Blocklists", '<path d="M5 6h14M5 12h14M5 18h9"/>'],
		"cloudflare" => ["Cloudflare", '<path d="M7 18h10.500a3.500 3.500 0 00.400-7A5.500 5.500 0 007.300 9.600 4.200 4.200 0 007 18z"/>'],
		"traps" => ["Traps", '<path d="M5 19l5.500-12L16 19M7.300 14h6.400M17 5v4M15 7h4"/>'],
		"trapcatches" => ["Trap catches", '<path d="M5 6h14M5 12h14M5 18h8"/><path d="M16 18l2 2 3.500-4"/>'],
		"response" => ["Response", '<path d="M13 3L5 13.500h6L10 21l8-10.500h-6z"/>'],
		"vulnerabilities" => ["Vulnerabilities", '<rect x="8" y="8" width="8" height="11" rx="4"/><path d="M9.500 8a2.500 2.500 0 015 0M12 11v8M8 12H4.500M8 16l-3 2.500M16 12h3.500M16 16l3 2.500M8.500 9.500L6 7M15.500 9.500L18 7"/>'],
		"paths" => ["Attack paths", '<circle cx="5" cy="18" r="2"/><circle cx="19" cy="6" r="2"/><path d="M7 18h3.500a3 3 0 0 0 3-3V9a3 3 0 0 1 3-3H17"/>'],
		"outside" => ["Outside view", '<path d="M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12z"/><circle cx="12" cy="12" r="2.800"/>'],
		"cloud" => ["Cloud and containers", '<path d="M7 18.500h10a4 4 0 00.600-7.950A5.500 5.500 0 007 9.500a4.500 4.500 0 000 9z"/>'],
		"triage" => ["AI triage", '<path d="M12 3.500l1.700 4.300 4.300 1.700-4.300 1.700L12 15.500l-1.700-4.300L6 9.500l4.300-1.700z"/><path d="M18 15.500l.800 2 2 .800-2 .800-.800 2-.800-2-2-.800 2-.800z"/><path d="M4 18.500h7"/>'],
		"sandbox" => ["Malware sandbox", '<path d="M9.500 3.500h5M10.500 3.500v5.500L5.300 18a1.700 1.700 0 001.500 2.500h10.400a1.700 1.700 0 001.500-2.500L13.500 9V3.500"/><path d="M7.800 14.500h8.400"/>'],
		"connectors" => ["Connectors", '<path d="M9 7.500V4M15 7.500V4M7 7.500h10v3.500a5 5 0 01-10 0z"/><path d="M12 16v4"/>'],
		"status" => ["Status", '<path d="M3 12h4l2.500-6 5 12 2.500-6h4"/>'],
	]],
	["sites", "Websites &amp; visitors", '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c2.500 2.300 3.800 5.200 3.800 8.500s-1.300 6.200-3.800 8.500c-2.500-2.300-3.800-5.200-3.800-8.500S9.500 5.800 12 3.500z"/>', "Websites", [
		"sites" => ["Websites", '<rect x="3.500" y="5" width="17" height="14" rx="2"/><path d="M3.500 9.500h17M7 7.300h.01M9.500 7.300h.01"/>'],
		"websitecheck" => ["Website check", '<rect x="3.500" y="5" width="17" height="14" rx="2"/><path d="M3.500 9.500h17M8.500 14.300l2.300 2.200 4.500-4.500"/>'],
		"lookalikes" => ["Look-alike domains", '<circle cx="8" cy="12" r="4.500"/><circle cx="16" cy="12" r="4.500"/><path d="M12 9.200v5.600"/>'],
		"mydomains" => ["Your domains", '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c2.500 2.300 3.800 5.200 3.800 8.500s-1.300 6.200-3.800 8.500"/><path d="M15 17.500h6M18 14.500v6"/>'],
		"connected" => ["Connected sites", '<circle cx="6.500" cy="12" r="3"/><circle cx="17.500" cy="6.500" r="3"/><circle cx="17.500" cy="17.500" r="3"/><path d="M9.200 10.600l5.600-2.700M9.200 13.400l5.600 2.700"/>'],
		"visitors" => ["Visitors", '<circle cx="9" cy="8" r="3.200"/><path d="M3.500 19c.600-3.300 2.800-5.200 5.500-5.200s4.900 1.900 5.500 5.200"/><path d="M15.500 5.200a3 3 0 010 5.600M17.500 13.900c1.700.700 2.700 2.400 3 5.100"/>'],
		"visitormap" => ["Visitor map", '<path d="M3.500 7.500l4.500-2 3 1.500 3.500-1.500 3 1 3 3-.500 3-2 2.500-.500 3-2.500-1-2.500 1.500-3-1.500-3.500.500-1.500-3L3 11z"/><circle cx="9.500" cy="11" r="1.600"/><path d="M7.200 15.200c.500-1.300 1.300-2 2.300-2s1.800.700 2.300 2"/>'],
	]],
	["accounts", "Accounts &amp; mail", '<circle cx="9" cy="8" r="3.200"/><path d="M3.500 19c.600-3.300 2.800-5.200 5.500-5.200s4.900 1.900 5.500 5.200"/><path d="M15.500 5.200a3 3 0 010 5.600M17.500 13.900c1.700.700 2.700 2.400 3 5.100"/>', "Accounts", [
		"logs" => ["Server logs", '<rect x="3.500" y="4.500" width="17" height="15" rx="2"/><path d="M7 9l2.500 2.500L7 14M12 14.500h5"/>'],
		"events" => ["Sign-ins &amp; events", '<path d="M5 5h14M5 10h14M5 15h9M5 20h6"/><circle cx="18" cy="18" r="2.500"/>'],
		"holds" => ["Held sign-ins", '<path d="M12 3l7 3v5.500c0 4.300-2.900 7.600-7 9-4.100-1.400-7-4.700-7-9V6z"/><path d="M10 9.500v5M14 9.500v5"/>'],
		"mfa" => ["Authenticators", '<rect x="7" y="3" width="10" height="18" rx="2"/><path d="M10 8h4M10 12h4M11.500 17h1"/>'],
		"mailrules" => ["Mail rules", '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6M7 16h5"/>'],
		"directory" => ["Directory", '<rect x="9" y="3.500" width="6" height="4.500" rx="1"/><rect x="3.500" y="16" width="6" height="4.500" rx="1"/><rect x="14.500" y="16" width="6" height="4.500" rx="1"/><path d="M12 8v4M6.500 16v-4h11v4"/>'],
		"access" => ["Access", '<circle cx="9" cy="8" r="3.200"/><path d="M3.500 19c.600-3.300 2.800-5.200 5.500-5.200 1.200 0 2.300.400 3.200 1"/><rect x="14" y="13" width="7" height="6" rx="1.200"/><path d="M15.700 13v-1.600a1.800 1.800 0 013.600 0V13"/>'],
	]],
	["system", "Devices &amp; backups", '<rect x="3" y="5" width="12" height="9.500" rx="1.500"/><path d="M1.800 18h11"/><rect x="16" y="9" width="6" height="11" rx="1.500"/>', "Devices", [
		"mdm" => ["Devices", '<rect x="3.500" y="5" width="11" height="9" rx="1.500"/><path d="M2 17h11"/><rect x="15.500" y="9" width="6" height="11" rx="1.500"/><path d="M18 17.500h1"/>'],
		"restore" => ["Restore tests", '<path d="M4.500 12a7.500 7.500 0 102.200-5.300"/><path d="M4 4.500v4h4"/><path d="M9 12.300l2 2 4-4.300"/>'],
	]],
	["", "", [
		"profile" => ["Profile", '<circle cx="12" cy="8.500" r="3.500"/><path d="M5 20c.800-3.800 3.500-6 7-6s6.200 2.200 7 6"/>'],
	]],
];
if (!$sd_admin && !$sd_user) {
	if ($sd_panel === "") {
		header("Location: /list/crowdsec/");
		exit();
	}
	// not a 403: the panel's nginx shows its own "Page Not Found" in place of a 403, and this
	// page is what says why and offers to sign out
	http_response_code(200);
	header("Content-Type: text/html; charset=utf-8");
	header("Cache-Control: no-store");
	echo '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' .
		'<meta name="color-scheme" content="light dark"><title>Security</title>' .
		'<style>:root { color-scheme: light dark; --shell: light-dark(#17335c, #2d2e32); --ink: #f2f6fc }' .
		'body { margin: 0; min-height: 100vh; box-sizing: border-box; padding: 15vh 1.5rem 3rem; background: var(--shell); color: var(--ink); font: 1.06rem/1.5 "Segoe UI Variable Text", system-ui, sans-serif }' .
		'main { max-width: 34rem; margin: 0 auto } h1 { margin: 0 0 .6rem; font: 600 1.9rem/1.15 Bahnschrift, "DIN Alternate", sans-serif-condensed, sans-serif }' .
		'a { color: inherit; text-underline-offset: 3px } p a { display: inline-block; margin-right: 1.4rem; padding: .7rem 0 }</style>' .
		'<body><main><h1>This page is for administrators</h1>' .
		"<p>You are signed in as a user. The security of your own websites is in the panel, under Security.</p>" .
		'<p><a href="' . $sd_panel . '/list/crowdsec/">Open the panel</a><a href="/logout/?token=' .
		htmlspecialchars((string) ($_SESSION["token"] ?? ""), ENT_QUOTES) . '">Sign out</a></p></main></body></html>';
	exit();
}
// the name it was given (v-change-sys-security-dashboard on DOMAIN NAME)
$sd_name = preg_match("/^NAME='([A-Za-z0-9][A-Za-z0-9 ._-]{0,39})'/m", (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel"), $sd_m)
	? $sd_m[1]
	: "Security";
$sd_v = max(@filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-security.js") ?: 1, @filemtime($_SERVER["DOCUMENT_ROOT"] . "/css/hcp-security.css") ?: 1, @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-desk.js") ?: 1, @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-shell.js") ?: 1);
header("Cache-Control: no-store");
header("X-Frame-Options: DENY");
// a Google Maps key restricted to this address needs the address (only the origin) sent to Google
header("Referrer-Policy: " . (preg_match("/^KEY='/m", (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.maps")) ? "strict-origin" : "same-origin"));
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title><?= $sd_name ?> · <?= $sd_host ?></title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="/images/logo.svg" type="image/svg+xml">
<link rel="stylesheet" href="/css/hcp-security.css?v=<?= (int) $sd_v ?>">
<script>
	(function () {
		// the saved choice, else what the system asks for: the stylesheet goes by data-theme alone
		var t = null;
		try {
			t = localStorage.getItem("hcpSecTheme");
		} catch (e) {}
		if (t !== "light" && t !== "dark") t = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
		document.documentElement.setAttribute("data-theme", t);
	})();
</script>
<script defer src="/js/hcp-passkey.js?v=<?= (int) @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-passkey.js") ?>"></script>
<script defer src="/js/hcp-qr.js?v=<?= (int) @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-qr.js") ?>"></script>
<script defer src="/js/hcp-security.js?v=<?= (int) $sd_v ?>"></script>
<script defer src="/js/custom_scripts/hcp-footprint.js?v=<?= (int) @filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/custom_scripts/hcp-footprint.js") ?>"></script>
</head>
<body data-token="<?= htmlspecialchars((string) $_SESSION["token"], ENT_QUOTES) ?>" data-host="<?= $sd_host ?>" data-name="<?= $sd_name ?>" data-panel="<?= htmlspecialchars($sd_panel, ENT_QUOTES) ?>" data-role="<?= $sd_admin ? "admin" : "user" ?>" data-caps="<?= htmlspecialchars(implode(",", $sd_caps), ENT_QUOTES) ?>" data-home="<?= $sd_home ?>" data-user="<?= htmlspecialchars((string) $_SESSION["user"], ENT_QUOTES) ?>" data-gmaps="<?= $sd_gkey ?>" data-gmaps-id="<?= $sd_gid ?>">
<a class="skip" href="#main">Skip to the content</a>
<div class="shell">
	<nav class="rail" aria-label="Security">
		<a class="brand" href="#<?= $sd_home ?>" title="<?= $sd_name ?>, <?= $sd_host ?>">
			<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v5.5c0 4.3-2.9 7.9-7 9.5-4.1-1.600-7-5.200-7-9.500V6l7-3z"/><path d="M9 12l2.200 2.200L15.500 10"/></svg>
			<span><?= $sd_name ?><small><?= $sd_host ?></small></span>
		</a>
		<button type="button" class="menu" id="menu" aria-expanded="false" aria-controls="nav"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h10"/></svg><span>Menu</span></button>
		<ul class="nav" id="nav">
			<?php foreach ($sd_menu as $sd_group):
				[$sd_key, $sd_label] = $sd_group;
				$sd_items = end($sd_group);
				$sd_items = array_filter($sd_items, $sd_shows, ARRAY_FILTER_USE_KEY);
				if (!$sd_items) continue;
				// a role that sees one section of a group gets the section, without a heading over it
				$sd_cat = $sd_key !== "" && count($sd_items) > 1; ?>
			<?php if ($sd_cat): ?><li class="cat"><button type="button" aria-expanded="false" aria-controls="nav-<?= $sd_key ?>" data-cat="<?= $sd_key ?>"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><?= $sd_group[2] ?></svg><span class="full"><?= $sd_label ?></span><span class="brief"><?= $sd_group[3] ?></span><svg class="fold" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg></button><ul id="nav-<?= $sd_key ?>"><?php endif; ?>
			<?php foreach ($sd_items as $sd_view => [$sd_text, $sd_icon]): ?><li><a href="#<?= $sd_view ?>" data-view="<?= $sd_view ?>"><svg viewBox="0 0 24 24" aria-hidden="true"><?= $sd_icon ?></svg><span><?= $sd_text ?></span></a></li><?php endforeach; ?>
			<?php if ($sd_cat): ?></ul></li><?php endif; ?>
			<?php endforeach; ?>
		</ul>
		<div class="rail-foot">
			<button type="button" class="ghost" id="theme" aria-label="Switch between light and dark" title="Switch between light and dark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.500A8 8 0 019.500 4a8 8 0 1010.500 10.500z"/></svg><span>Theme</span></button>
			<a class="ghost" href="<?= $sd_panel ?>/list/crowdsec/" title="Panel"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 6H5v13h13v-5M13 4h7v7M20 4l-9 9"/></svg><span>Panel</span></a>
			<a class="ghost" href="/logout/?token=<?= htmlspecialchars((string) $_SESSION["token"], ENT_QUOTES) ?>" title="Sign out"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 4h5v16h-5M10 8l-4 4 4 4M6 12h9"/></svg><span>Sign out</span></a>
		</div>
	</nav>
	<div class="work">
		<header class="bar">
			<h1 id="title">Overview</h1>
			<form id="lookup" class="lookup" role="search">
				<label class="sr" for="lookup-ip">Look up an address</label>
				<input id="lookup-ip" name="ip" type="text" inputmode="text" autocomplete="off" spellcheck="false" placeholder="Look up an address, e.g. 203.0.113.9">
			</form>
			<div class="range" role="group" aria-label="Period">
				<button type="button" data-days="1">24 h</button>
				<button type="button" data-days="7">7 days</button>
				<button type="button" data-days="30">30 days</button>
				<button type="button" data-days="90">90 days</button>
			</div>
		</header>
		<main id="main" tabindex="-1" aria-labelledby="title">
			<noscript><p class="note">This page needs JavaScript. The same information is in the panel under Security.</p></noscript>
		</main>
	</div>
</div>
<div id="tip" class="tip" aria-hidden="true" hidden></div>
<div id="toast" class="toast" role="status" aria-live="polite" hidden></div>
</body>
</html>
