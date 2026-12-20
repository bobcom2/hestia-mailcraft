<?php
// The security dashboard: a page of its own (no panel around it) over the security history.
// Signed in through the panel's own login; administrators, and users as far as their role allows
// when v-change-sys-security-dashboard-users is on. Its data comes from data.php.
$TAB = "SECURITY";
// With an address of its own (v-change-sys-security-dashboard), the dashboard opens there: the
// panel's copy of the address sends this page on, before the panel looks at anything else.
if (
	preg_match("/^DOMAIN='([a-z0-9.-]{1,253})'/m", (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel"), $sd_d) &&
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
	"trapcatches" => ["traps"],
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
		'<body style="font: 16px/1.5 system-ui, sans-serif; max-width: 34rem; margin: 15vh auto; padding: 0 1.25rem">' .
		'<h1 style="font-size: 1.25rem">This page is for administrators</h1>' .
		"<p>You are signed in as a user. The security of your own websites is in the panel, under Security.</p>" .
		'<p><a href="' . $sd_panel . '/list/crowdsec/">Open the panel</a> · <a href="/logout/?token=' .
		htmlspecialchars((string) ($_SESSION["token"] ?? ""), ENT_QUOTES) . '">Sign out</a></p></body></html>';
	exit();
}
// the name it was given (v-change-sys-security-dashboard on DOMAIN NAME)
$sd_name = preg_match("/^NAME='([A-Za-z0-9][A-Za-z0-9 ._-]{0,39})'/m", (string) @file_get_contents("/usr/local/hestia/data/security-dashboard.panel"), $sd_m)
	? $sd_m[1]
	: "Security";
$sd_v = max(@filemtime($_SERVER["DOCUMENT_ROOT"] . "/js/hcp-security.js") ?: 1, @filemtime($_SERVER["DOCUMENT_ROOT"] . "/css/hcp-security.css") ?: 1);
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
		<a class="brand" href="#<?= $sd_home ?>">
			<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v5.5c0 4.3-2.9 7.9-7 9.5-4.1-1.600-7-5.200-7-9.500V6l7-3z"/><path d="M9 12l2.200 2.200L15.500 10"/></svg>
			<span><?= $sd_name ?><small><?= $sd_host ?></small></span>
		</a>
		<ul class="nav">
			<?php if ($sd_shows("overview")): ?><li><a href="#overview" data-view="overview"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z"/></svg>Overview</a></li><?php endif; ?>
			<?php if ($sd_shows("time")): ?><li><a href="#time" data-view="time"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20V4M4 20h16M8 16v-5M12 16V8M16 16v-3"/></svg>Over time</a></li><?php endif; ?>
			<?php if ($sd_shows("sources")): ?><li><a href="#sources" data-view="sources"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c2.500 2.300 3.800 5.200 3.800 8.500s-1.300 6.200-3.800 8.500c-2.500-2.300-3.800-5.200-3.800-8.500S9.500 5.800 12 3.500z"/></svg>Where from</a></li><?php endif; ?>
			<?php if ($sd_shows("usmap")): ?><li><a href="#usmap" data-view="usmap"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3.500 7.500l4.500-2 3 1.500 3.500-1.500 3 1 3 3-.500 3-2 2.500-.500 3-2.500-1-2.500 1.500-3-1.500-3.500.500-1.500-3L3 11z"/><circle cx="15" cy="11" r="1.300"/></svg>US metro map</a></li><?php endif; ?>
			<?php if ($sd_shows("sites")): ?><li><a href="#sites" data-view="sites"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.500" y="5" width="17" height="14" rx="2"/><path d="M3.500 9.500h17M7 7.300h.01M9.500 7.300h.01"/></svg>Websites</a></li><?php endif; ?>
			<?php if ($sd_shows("lookalikes")): ?><li><a href="#lookalikes" data-view="lookalikes"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="12" r="4.500"/><circle cx="16" cy="12" r="4.500"/><path d="M12 9.200v5.600"/></svg>Look-alike domains</a></li><?php endif; ?>
			<?php if ($sd_shows("mydomains")): ?><li><a href="#mydomains" data-view="mydomains"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c2.500 2.300 3.800 5.200 3.800 8.500s-1.300 6.200-3.800 8.500"/><path d="M15 17.500h6M18 14.500v6"/></svg>Your domains</a></li><?php endif; ?>
			<?php if ($sd_shows("address")): ?><li><a href="#address" data-view="address"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.500"/><path d="M20 20l-4.300-4.300"/></svg>Look up an address</a></li><?php endif; ?>
			<?php if ($sd_shows("visitors")): ?><li><a href="#visitors" data-view="visitors"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3.200"/><path d="M3.500 19c.600-3.300 2.800-5.200 5.500-5.200s4.900 1.900 5.500 5.200"/><path d="M15.500 5.200a3 3 0 010 5.600M17.500 13.900c1.700.700 2.700 2.400 3 5.100"/></svg>Visitors</a></li><?php endif; ?>
			<?php if ($sd_shows("visitormap")): ?><li><a href="#visitormap" data-view="visitormap"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3.500 7.500l4.500-2 3 1.500 3.500-1.500 3 1 3 3-.500 3-2 2.500-.500 3-2.500-1-2.500 1.500-3-1.500-3.500.500-1.500-3L3 11z"/><circle cx="9.500" cy="11" r="1.600"/><path d="M7.200 15.200c.500-1.300 1.300-2 2.300-2s1.800.700 2.300 2"/></svg>Visitor map</a></li><?php endif; ?>
			<?php if ($sd_shows("patterns")): ?><li><a href="#patterns" data-view="patterns"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="6" cy="7" r="2"/><circle cx="18" cy="7" r="2"/><circle cx="12" cy="17" r="2"/><path d="M7.600 8.300l3 7M16.400 8.300l-3 7M8 7h8"/></svg>Patterns</a></li><?php endif; ?>
			<?php if ($sd_shows("bans")): ?><li><a href="#bans" data-view="bans"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><path d="M6.400 6.400l11.200 11.200"/></svg>Bans</a></li><?php endif; ?>
			<?php if ($sd_shows("allowlist")): ?><li><a href="#allowlist" data-view="allowlist"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><path d="M8.500 12.300l2.300 2.300 4.700-5"/></svg>Allowlist</a></li><?php endif; ?>
			<?php if ($sd_shows("blocklists")): ?><li><a href="#blocklists" data-view="blocklists"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 6h14M5 12h14M5 18h9"/></svg>Blocklists</a></li><?php endif; ?>
			<?php if ($sd_shows("cloudflare")): ?><li><a href="#cloudflare" data-view="cloudflare"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 18h10.500a3.500 3.500 0 00.400-7A5.500 5.500 0 007.300 9.600 4.200 4.200 0 007 18z"/></svg>Cloudflare</a></li><?php endif; ?>
			<?php if ($sd_shows("status")): ?><li><a href="#status" data-view="status"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h4l2.500-6 5 12 2.500-6h4"/></svg>Status</a></li><?php endif; ?>
			<?php if ($sd_shows("mdm")): ?><li><a href="#mdm" data-view="mdm"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.500" y="5" width="11" height="9" rx="1.500"/><path d="M2 17h11"/><rect x="15.500" y="9" width="6" height="11" rx="1.500"/><path d="M18 17.500h1"/></svg>Devices</a></li><?php endif; ?>
			<?php if ($sd_shows("events")): ?><li><a href="#events" data-view="events"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 5h14M5 10h14M5 15h9M5 20h6"/><circle cx="18" cy="18" r="2.500"/></svg>Sign-ins &amp; events</a></li><?php endif; ?>
			<?php if ($sd_shows("traps")): ?><li><a href="#traps" data-view="traps"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 19l5.500-12L16 19M7.300 14h6.400M17 5v4M15 7h4"/></svg>Traps</a></li><?php endif; ?>
			<?php if ($sd_shows("trapcatches")): ?><li><a href="#trapcatches" data-view="trapcatches"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 6h14M5 12h14M5 18h8"/><path d="M16 18l2 2 3.500-4"/></svg>Trap catches</a></li><?php endif; ?>
			<?php if ($sd_shows("response")): ?><li><a href="#response" data-view="response"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 3L5 13.500h6L10 21l8-10.500h-6z"/></svg>Response</a></li><?php endif; ?>
			<?php if ($sd_shows("restore")): ?><li><a href="#restore" data-view="restore"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4.500 12a7.500 7.500 0 102.200-5.300"/><path d="M4 4.500v4h4"/><path d="M9 12.300l2 2 4-4.300"/></svg>Restore tests</a></li><?php endif; ?>
			<?php if ($sd_shows("mfa")): ?><li><a href="#mfa" data-view="mfa"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="3" width="10" height="18" rx="2"/><path d="M10 8h4M10 12h4M11.500 17h1"/></svg>Authenticators</a></li><?php endif; ?>
			<?php if ($sd_shows("holds")): ?><li><a href="#holds" data-view="holds"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v5.500c0 4.300-2.900 7.600-7 9-4.100-1.400-7-4.700-7-9V6z"/><path d="M10 9.500v5M14 9.500v5"/></svg>Held sign-ins</a></li><?php endif; ?>
			<?php if ($sd_shows("directory")): ?><li><a href="#directory" data-view="directory"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="3.500" width="6" height="4.500" rx="1"/><rect x="3.500" y="16" width="6" height="4.500" rx="1"/><rect x="14.500" y="16" width="6" height="4.500" rx="1"/><path d="M12 8v4M6.500 16v-4h11v4"/></svg>Directory</a></li><?php endif; ?>
			<?php if ($sd_shows("connected")): ?><li><a href="#connected" data-view="connected"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="6.500" cy="12" r="3"/><circle cx="17.500" cy="6.500" r="3"/><circle cx="17.500" cy="17.500" r="3"/><path d="M9.200 10.600l5.600-2.700M9.200 13.400l5.600 2.700"/></svg>Connected sites</a></li><?php endif; ?>
			<?php if ($sd_shows("mailrules")): ?><li><a href="#mailrules" data-view="mailrules"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6M7 16h5"/></svg>Mail rules</a></li><?php endif; ?>
			<?php if ($sd_shows("access")): ?><li><a href="#access" data-view="access"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3.200"/><path d="M3.500 19c.600-3.300 2.800-5.200 5.500-5.200 1.200 0 2.300.400 3.200 1"/><rect x="14" y="13" width="7" height="6" rx="1.200"/><path d="M15.700 13v-1.600a1.800 1.800 0 013.600 0V13"/></svg>Access</a></li><?php endif; ?>
			<li><a href="#profile" data-view="profile"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8.500" r="3.500"/><path d="M5 20c.800-3.800 3.500-6 7-6s6.200 2.200 7 6"/></svg>Profile</a></li>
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
