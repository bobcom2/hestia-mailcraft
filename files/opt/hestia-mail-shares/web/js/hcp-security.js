/* The security dashboard (web/list/security). Reads data.php, draws the views. No libraries. */
(() => {
	"use strict";
	const $ = (s, r = document) => r.querySelector(s);
	const main = $("#main"), title = $("#title"), tip = $("#tip"), toast = $("#toast");
	const TOKEN = document.body.dataset.token;
	const MADE = new URL(document.currentScript.src).search;	// ?v=…: for what is loaded later
	/* a user (not an administrator): only what their role allows (the sections the page lists) */
	const USER_MODE = document.body.dataset.role === "user";
	const CAPS = (document.body.dataset.caps || "").split(",");
	const can = (c) => !USER_MODE || CAPS.includes(c);
	const ALLOWED = [...document.querySelectorAll(".nav a[data-view]")].map((a) => a.dataset.view);
	const HOME = document.body.dataset.home || "overview";
	/* controls the role can't use: the server refuses them, the page doesn't offer them */
	if (USER_MODE) document.body.classList.add("role-user", ...["ban", "allow"].filter((c) => !can(c)).map((c) => "no-" + c));
	const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
	const num = (n) => Number(n || 0).toLocaleString("en");
	const plural = (n, one, many) => `${num(n)} ${Number(n) === 1 ? one : many}`;
	/* what catches attacks, each in a color of its own wherever it shows: CrowdSec, Cloudflare and every trap (the traps' names as the server gives them) */
	const SERIES = [
		["crowdsec", "CrowdSec alerts", "--s-crowdsec"],
		["cloudflare", "Stopped at Cloudflare", "--s-cloudflare"],
		["ssh-decoy", "Decoy SSH", "--s-ssh"],
		["web-decoy", "Decoy web path", "--s-web"],
		["bait", "Bait login used", "--s-bait"],
		["tripwire", "Tripwire port", "--s-tripwire"],
		["panel-decoy", "Decoy panel login", "--s-panel"],
		["mail-trap", "Mail trap", "--s-mail"],
	];
	const DECOYS = SERIES.slice(2).map((s) => s[0]);
	/* the traps' switches, by what each one catches */
	const TRAP_OF = { ssh: "ssh-decoy", web: "web-decoy", bait: "bait", tripwire: "tripwire", panel: "panel-decoy", mail: "mail-trap" };
	const colour = (kind) => `var(${(SERIES.find((s) => s[0] === kind) || [0, 0, "--accent"])[2]})`;
	/* the same color for a list that has only the name; what no trap did stays gray */
	const nameColour = (name) => (SERIES.find((s) => s[1] === name) || (/^CrowdSec/.test(name) ? SERIES[0] : [0, 0, "--s-bans"]))[2];
	/* how many of a place's attacks one of them caught, and what caught anything at all in ROWS: [series, count] */
	const by = (p, s) => (p.KINDS ? p.KINDS[s[0]] : p[s[0].toUpperCase()]) || 0;
	const caughtBy = (rows) => SERIES.map((s) => [s, rows.reduce((a, p) => a + by(p, s), 0)]).filter((r) => r[1]);
	const keyOf = (rows) => caughtBy(rows).map(([s, n]) => `<span><i style="--c:var(${s[2]})"></i>${s[1]} <b>${num(n)}</b></span>`).join("");
	const tipOf = (p) => caughtBy([p]).map(([s, n]) => `<span><i style="--c:var(${s[2]})"></i>${s[1]}<em>${num(n)}</em></span>`).join("");
	const ICON = {
		ban: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="5.500"/><path d="M4.200 4.200l7.600 7.600"/></svg>',
		ok: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.500 8.500l3 3 6-7"/></svg>',
		off: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 8h8"/></svg>',
		warn: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v6M8 12v.500"/></svg>',
	};
	/* a drawing for each kind of thing (Connections, Attack paths) */
	const GR_DRAW = { server: '<rect x="4" y="4.500" width="16" height="6" rx="1.500"/><rect x="4" y="13.500" width="16" height="6" rx="1.500"/><path d="M7.500 7.500h.01M7.500 16.500h.01"/>', account: '<circle cx="12" cy="8.500" r="3.500"/><path d="M5 20c.6-4 3.300-6 7-6s6.400 2 7 6"/>', mailbox: '<rect x="3.500" y="6" width="17" height="12" rx="2"/><path d="M4.500 7.500l7.500 6 7.500-6"/>', device: '<rect x="4" y="5" width="16" height="11" rx="1.500"/><path d="M9 20h6M12 16v4"/>', website: '<rect x="3.500" y="5" width="17" height="14" rx="2"/><path d="M3.500 9.500h17"/>', database: '<ellipse cx="12" cy="6.500" rx="7" ry="2.500"/><path d="M5 6.500v11c0 1.400 3.100 2.500 7 2.500s7-1.100 7-2.500v-11M5 12c0 1.400 3.100 2.500 7 2.500s7-1.100 7-2.500"/>', program: '<path d="M12 3.500l7.500 4v9l-7.500 4-7.500-4v-9zM4.500 7.500l7.500 4 7.500-4M12 11.500v9"/>', visitor: '<rect x="3.500" y="5" width="17" height="14" rx="2"/><path d="M3.500 9h17M9 14l2.500 2.200L15.500 12"/>', address: '<path d="M12 20.500s6.500-6 6.500-10.500a6.500 6.500 0 00-13 0c0 4.500 6.500 10.500 6.500 10.500z"/><circle cx="12" cy="10" r="2.300"/>', group: '<circle cx="9" cy="9" r="3"/><circle cx="16.500" cy="10" r="2.300"/><path d="M3.500 19c.5-3.400 2.600-5 5.500-5s5 1.600 5.500 5M15.500 14.300c2.600 0 4.400 1.300 5 4.200"/>', site: '<path d="M10 14a4 4 0 005.700 0l3-3a4 4 0 00-5.700-5.700l-1 1M14 10a4 4 0 00-5.700 0l-3 3A4 4 0 0011 18.700l1-1"/>' };
	/* an on/off switch: ATTRS tell its page which one it is and where it would go (data-to) */
	const onOff = (on, name, attrs) => `<button type="button" class="sw" role="switch" aria-checked="${!!on}" aria-label="${esc(name)}" ${attrs}>${on ? "On" : "Off"}</button>`;
	const pill = (cls, icon, text) => `<span class="pill ${cls}">${ICON[icon]}${esc(text)}</span>`;
	let regions;
	try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) { regions = null; }
	const country = (code) => {
		if (!code || code === "unknown") return "Unknown";
		try { return regions ? regions.of(code) : code; } catch (e) { return code; }
	};
	const state = { days: 7, token: 0 };
	try { state.days = [1, 7, 30, 90].includes(+localStorage.getItem("hcpSecDays")) ? +localStorage.getItem("hcpSecDays") : 7; } catch (e) { /* private mode */ }
	const earlier = () => (state.days === 1 ? "the 24 hours before" : `the ${state.days} days before`);
	const period = () => (state.days === 1 ? "the last 24 hours" : `the last ${state.days} days`);
	const ipLink = (ip) => (!can("history") ? `<span class="ip">${esc(ip)}</span>` : `<a class="ip" href="#address/${encodeURIComponent(ip)}">${esc(ip)}</a>`);
	/* a mailbox's name: for who may act on a mailbox, the way to its panel */
	const boxLink = (m) => (can("mailbox_act") ? `<a href="#mailbox/${encodeURIComponent(m)}" title="Act on this mailbox: end its sessions, hold it, ask for a new password">${esc(m)}</a>` : esc(m));

	async function get(view, arg) {
		const q = new URLSearchParams({ view, days: state.days });
		if (arg) q.set("arg", arg);
		const r = await fetch("/list/security/data.php?" + q, { credentials: "same-origin", headers: { Accept: "application/json" } });
		let data;
		try { data = await r.json(); } catch (e) {
			if (r.redirected || r.status === 401) { location.href = "/login/"; }
			throw new Error("You are signed out, or the server did not answer. Reload the page.");
		}
		if (data && data.error) throw new Error(data.error);
		return data;
	}
	/* Live updates (v-change-sys-live): one websocket to Centrifugo, opened with a token the panel signs
	   for this user. A message says only that a channel has news; the page then asks the panel as it
	   always does. live.watch(prefix, onNews, onState) for the page shown; live.stop() when it is left.
	   States: "on", "wait" (connecting again), "off" (this server has no live updates). */
	const live = (() => {
		let ws = null, wanted = null, timer = 0, renew = 0, tries = 0, was = false, n = 1, cur = "wait", idle = 0;
		const tell = (s) => { cur = s; if (wanted) wanted.state(s); };
		const again = () => { clearTimeout(timer); if (wanted) timer = setTimeout(open, Math.min(30000, 1000 * 2 ** tries++) + Math.random() * 500); };
		const shut = () => { clearTimeout(timer); clearTimeout(renew); const old = ws; ws = null; if (old) { old.onclose = null; try { old.close(); } catch (e) { /* gone already */ } } };
		async function open() {
			if (!wanted || ws || document.hidden) return;
			let t;
			try { t = await get("live"); } catch (e) { tell("wait"); return again(); }
			if (!wanted || ws) return;
			if (!t || !t.TOKEN) { tell("off"); return; }
			const sock = ws = new WebSocket(`wss://${location.host}${t.PATH}`);
			sock.onopen = () => sock.send(JSON.stringify({ id: n++, connect: { token: t.TOKEN, name: "hcp" } }));
			sock.onmessage = (e) => {
				for (const line of String(e.data).split("\n")) {
					let m;
					try { m = JSON.parse(line); } catch (err) { continue; }
					if (!m || typeof m !== "object") continue;
					if (!Object.keys(m).length) { sock.send("{}"); continue; }      // its ping: answered
					if (m.connect) {
						tries = 0;
						tell("on");
						// what happened while it was away is asked for once
						if (was && wanted) wanted.news();
						was = true;
						// a new token before this one runs out (the panel gives none once signed out)
						clearTimeout(renew);
						if (m.connect.expires && m.connect.ttl > 90) renew = setTimeout(async () => {
							try { const r = await get("live"); if (ws === sock && r && r.TOKEN) sock.send(JSON.stringify({ id: n++, refresh: { token: r.TOKEN } })); } catch (err) { /* closed when it runs out, opened again */ }
						}, (m.connect.ttl - 60) * 1000);
					}
					if (m.push && m.push.pub && wanted && String(m.push.channel || "").startsWith(wanted.prefix)) wanted.news(m.push.pub.data);
				}
			};
			sock.onclose = () => { if (ws === sock) { ws = null; clearTimeout(renew); tell("wait"); again(); } };
		}
		document.addEventListener("visibilitychange", () => { if (!wanted) return; if (document.hidden) { shut(); } else { tries = 0; open(); } });
		return {
			// (the connection is this person's, with every channel they may hear: the page shown picks its
			// own by PREFIX, so going from one live page to another keeps it open)
			watch(prefix, news, state) {
				clearTimeout(idle);
				wanted = { prefix, news, state: state || (() => {}) };
				if (ws && cur === "on") wanted.state("on"); else if (cur === "off") wanted.state("off"); else { tries = 0; open(); }
			},
			stop() { wanted = null; clearTimeout(idle); idle = setTimeout(() => { if (!wanted) { shut(); was = false; if (cur !== "off") cur = "wait"; } }, 4000); },
		};
	})();

	/* A page its view draws whole (Held sign-ins, Devices, Bans): on news it is drawn again where it
	   stands, unless a field has the focus or a form is open (then a button offers it); AUTO false:
	   always the button (a page in the middle of something, such as an enrollment). */
	function liveRedraw(prefix, mine, again, auto) {
		let soon = 0, pending = false, now = "wait", running = false;
		const mark = () => {
			let el = $("#live-mark");
			if (!el) { main.insertAdjacentHTML("afterbegin", `<div id="live-mark" class="rp-noprint" style="display:flex;justify-content:flex-end;gap:8px;align-items:center;margin:0 0 6px"></div>`); el = $("#live-mark"); }
			return el;
		};
		const busy = () => {
			const a = document.activeElement;
			return (a && main.contains(a) && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) || !!main.querySelector("details[open] form") || !!document.querySelector("dialog[open]") || String(getSelection() || "").length > 0;
		};
		const draw = () => {
			if (mine !== state.token) return;
			mark().innerHTML = pending ? `<button class="btn primary" id="live-now" title="Something changed while you were busy here">New activity: show it</button>`
				: now === "on" ? `<span title="This page shows what is new by itself, within seconds">${pill("good", "ok", "Live")}</span>`
				: now === "wait" ? `<span title="Connecting again; meanwhile, load the page again to see what is new">${pill("off", "off", "Live: connecting")}</span>` : "";
			if ($("#live-now")) $("#live-now").onclick = run;
		};
		const run = async () => {
			if (mine !== state.token || running) return;
			running = true;
			pending = false;
			const y = scrollY;
			main.style.minHeight = main.offsetHeight + "px";       // (the page keeps its height while it is drawn again)
			try { await again(); } catch (e) { /* drawn again at the next news */ }
			if (mine !== state.token) return;
			main.style.minHeight = "";
			scrollTo(0, y);
			running = false;
			draw();
		};
		live.watch(prefix, () => {
			clearTimeout(soon);
			soon = setTimeout(() => { if (mine !== state.token) return; if (!auto || busy()) { pending = true; draw(); } else run(); }, 600);
		}, (st) => { now = st; draw(); });
	}
	const LIVE_PAGES = { holds: "holds:", bans: "bans:", mdm: "mdm:" };

	/* "Right now" on the Overview: the last hour by the minute. Its start comes from the panel once
	   (view "now"); then live updates send the running minute's counts as they change, and the page
	   moves on a minute by its own clock. Columns: [name, colour, counts] stacked, the newest right. */
	let nowDraw = null;
	function minuteBars(el, minutes, series, fresh) {
		const W = Math.max(280, el.clientWidth), H = 150, L = 30, B = 20, T = 8, n = minutes.length, band = (W - L) / n, bw = Math.max(1.5, band - (band > 5 ? 2 : 0.5));
		const totals = minutes.map((_, i) => series.reduce((a, x) => a + (x[2][i] || 0), 0)), top = Math.max(4, nice(Math.max(1, ...totals)));
		const y = (v) => T + (H - T - B) * (1 - v / top), hm = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
		let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(series.map((x) => x[0]).join(", "))} each minute of the last hour">`;
		for (let g = 0; g <= 2; g++) svg += `<line class="${g ? "gridline" : "base"}" x1="${L}" x2="${W}" y1="${y((top / 2) * g)}" y2="${y((top / 2) * g)}"/><text x="${L - 5}" y="${y((top / 2) * g) + 4}" text-anchor="end">${num((top / 2) * g)}</text>`;
		minutes.forEach((t, i) => {
			svg += `<rect class="col" x="${L + band * i}" y="${T}" width="${band}" height="${H - T - B}"/>`;
			let base = 0;
			series.forEach((x) => {
				const v = x[2][i] || 0;
				if (!v) return;
				const h = Math.max(2, y(base) - y(base + v));
				svg += `<rect class="${i === n - 1 ? "running " : ""}${fresh && fresh.has(i) ? "pulse" : ""}" pointer-events="none" fill="var(${x[1]})" x="${L + band * i + (band - bw) / 2}" y="${y(base) - h}" width="${bw}" height="${h}" rx="${Math.min(2, bw / 2)}"/>`;
				base += v;
			});
			if ((t / 60) % 10 === 0) svg += `<text x="${L + band * (i + 0.5)}" y="${H - 5}" text-anchor="middle">${esc(hm(t))}</text>`;
		});
		el.innerHTML = svg + "</svg>";
		const cols = [...el.querySelectorAll(".col")];
		el.onpointermove = (e) => {
			const box = el.querySelector("svg").getBoundingClientRect(), i = Math.max(0, Math.min(n - 1, Math.floor(((e.clientX - box.left) / box.width * W - L) / band)));
			cols.forEach((c, k) => c.classList.toggle("on", k === i));
			showTip(`<b>${esc(hm(minutes[i]))}${i === n - 1 ? ", this minute so far" : ""}</b>` + series.map((x) => `<span><i style="--c:var(${x[1]})"></i>${esc(x[0])}<em>${num(x[2][i] || 0)}</em></span>`).join(""), e.clientX, e.clientY);
		};
		el.onpointerleave = () => { cols.forEach((c) => c.classList.remove("on")); hideTip(); };
	}
	async function nowGraph(mine) {
		if (!$("#now")) return;
		let d;
		try { d = await get("now"); } catch (e) { d = null; }
		if (mine !== state.token || !$("#now")) return;
		if (!d || d.OFF) { $("#now").remove(); return; }
		let M, A, S, F, skew;
		const take = (x) => { M = x.MINUTES.slice(); A = x.ATTACKS.slice(); S = x.SIGNINS.slice(); F = x.FAILED.slice(); skew = x.NOW * 1000 - Date.now(); };
		take(d);
		const sum = (v) => v.reduce((a, b) => a + b, 0);
		const draw = (fa, fs) => {
			if (!$("#now")) return;
			$("#now-sum").textContent = `${plural(sum(A), "attack", "attacks")}, ${plural(sum(S), "sign-in", "sign-ins")} and ${plural(sum(F), "wrong password", "wrong passwords")} in the last hour`;
			minuteBars($("#c-now-a"), M, [["Attacks caught", "--s-crowdsec", A]], fa);
			minuteBars($("#c-now-s"), M, [["Signed in", "--good", S], ["Wrong password", "--bad", F]], fs);
		};
		/* a minute went by: the columns move one to the left (by the server's clock) */
		const roll = () => {
			const cur = Math.floor((Date.now() + skew) / 60000) * 60;
			let moved = false;
			while (M[M.length - 1] < cur && cur - M[M.length - 1] < 7200) {
				M.push(M[M.length - 1] + 60); M.shift();
				for (const v of [A, S, F]) { v.push(0); v.shift(); }
				moved = true;
			}
			return moved;
		};
		const again = async () => { try { const x = await get("now"); if (mine === state.token && x && x.MINUTES) { take(x); draw(); } } catch (e) { /* at the next tick */ } };
		const tick = (t) => {
			if (mine !== state.token || !$("#now")) return;
			if (!t || t.m === undefined) return again();          // (connected again: what was missed)
			roll();
			const i = M.indexOf(t.m);
			if (i < 0) return again();
			const fa = new Set(), fs = new Set();
			const set = (v, k, val, fresh) => { if (k >= 0 && v[k] !== val) { if (val > v[k]) fresh.add(k); v[k] = val; } };
			set(A, i, t.a, fa); set(S, i, t.s, fs); set(F, i, t.f, fs);
			set(A, i - 1, t.pa, fa); set(S, i - 1, t.ps, fs); set(F, i - 1, t.pf, fs);
			draw(fa, fs);
		};
		const clock = setInterval(() => {
			if (mine !== state.token || !$("#now")) { clearInterval(clock); return; }
			if (roll()) draw();
		}, 1000);
		nowDraw = () => draw();
		draw();
		live.watch("graph:", tick, (st) => {
			const el = $("#now-live");
			if (mine !== state.token || !el) return;
			el.innerHTML = st === "on" ? `<span title="Moves by itself as attacks and sign-ins happen">${pill("good", "ok", "Live")}</span>`
				: st === "wait" ? `<span title="Connecting again">${pill("off", "off", "Live: connecting")}</span>` : `<span class="note">as of ${esc(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</span>`;
		});
	}

	async function act(fields) {
		const body = new URLSearchParams({ token: TOKEN, ...fields });
		const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body });
		let data = {};
		try { data = await r.json(); } catch (e) { data = { error: "The server did not answer. Reload the page and try again." }; }
		say(data.error || data.ok || "Done.", !!data.error);
		return data.error ? false : data;
	}
	/* the same, for a form with a file in it */
	async function send(form) {
		form.set("token", TOKEN);
		const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: form });
		let data = {};
		try { data = await r.json(); } catch (e) { data = { error: r.status === 413 ? "The file is larger than the web server takes." : "The server did not answer. Reload the page and try again." }; }
		say(data.error || data.ok || "Done.", !!data.error);
		return !data.error;
	}
	/* a street map with places on it. Its squares are OpenStreetMap's, fetched and kept by this
	   server (view mdmtile), so the browser asks nothing of any other site. Drag or use the arrow
	   keys to move; the buttons zoom. pts: [{lat, lon, acc, name, href, note}] */
	function streetMap(el, pts, trail = [], opts = {}) {
		if (!el || !pts.length) return;
		const T = 256, MINZ = 3, MAXZ = 18;
		const at = (lat, lon, z) => {
			const n = T * 2 ** z, s = Math.sin(Math.max(-85.0511, Math.min(85.0511, lat)) * Math.PI / 180);
			return [(lon + 180) / 360 * n, (0.5 - Math.log((1 + s) / (1 - s)) / (4 * Math.PI)) * n];
		};
		const perMetre = (lat, z) => 2 ** z / (156543.03392 * Math.cos(lat * Math.PI / 180));
		const box = (z) => {
			const P = pts.concat(trail).map((p) => { const [x, y] = at(p.lat, p.lon, z), r = (p.acc || 0) * perMetre(p.lat, z); return [x - r, y - r, x + r, y + r]; });
			return [Math.min(...P.map((p) => p[0])), Math.min(...P.map((p) => p[1])), Math.max(...P.map((p) => p[2])), Math.max(...P.map((p) => p[3]))];
		};
		el.innerHTML = `<div class="sm-view" tabindex="0" role="application" aria-label="${esc(`Street map with ${plural(pts.length, "device", "devices")}: ${pts.map((p) => p.name).join(", ")}. Arrow keys move it, plus and minus zoom.`)}"><div class="sm-tiles"></div><div class="sm-marks"></div></div>
			<div class="sm-zoom"><button class="btn" type="button" data-z="1" aria-label="Zoom in">+</button><button class="btn" type="button" data-z="-1" aria-label="Zoom out">&minus;</button><button class="btn" type="button" data-z="0" aria-label="Show every device">Fit</button></div>
			<span class="sm-credit">&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors</span>
			<p class="sm-offline" role="status" hidden></p>`;
		const view = el.querySelector(".sm-view"), tiles = el.querySelector(".sm-tiles"), marks = el.querySelector(".sm-marks");
		const have = new Map();
		let z = 17, cx = 0, cy = 0;
		/* a label while the squares come from the map kept on the server, because OpenStreetMap
		   can't be reached: asked a moment after squares load, at most every 10 seconds */
		let offTimer = 0, offAsked = 0;
		const checkOffline = () => {
			clearTimeout(offTimer);
			offTimer = setTimeout(async () => {
				if (Date.now() - offAsked < 10000 || !el.isConnected) return;
				offAsked = Date.now();
				let s = {};
				try { s = await get("mdmmapstate"); } catch (e) { return; }
				const lab = el.querySelector(".sm-offline");
				if (!lab) return;
				lab.hidden = s.OFFLINE !== "yes";
				if (s.OFFLINE === "yes") lab.innerHTML = `<b>Offline map</b> OpenStreetMap can't be reached, so this map is drawn from the copy kept on the server${s.MAP_MADE ? ` (Florida, ${esc(new Date(s.MAP_MADE * 1000).toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" }))})` : ""}. New roads may be missing.`;
			}, 500);
		};
		const size = () => [view.clientWidth || 600, view.clientHeight || 360];
		const fit = () => {
			const [W, H] = size();
			for (z = 17; z > MINZ; z--) { const b = box(z); if (b[2] - b[0] <= W * 0.7 && b[3] - b[1] <= H * 0.7) break; }
			const b = box(z);
			cx = (b[0] + b[2]) / 2; cy = (b[1] + b[3]) / 2;
		};
		/* a live view moves one pin and one line every frame: the same elements are kept and moved,
		   to the fraction of a pixel, rather than drawn anew */
		const drawLive = (left, top, W, H) => {
			if (!marks.dataset.live) {
				marks.dataset.live = "1";
				marks.innerHTML = `<svg class="sm-trail" aria-hidden="true"><polyline points=""/></svg><i class="sm-ring" hidden></i><i class="sm-dir" hidden aria-hidden="true"></i><span class="sm-pin"><span class="sr"></span></span>`;
			}
			const svg = marks.firstChild, pl = svg.firstChild, ring = svg.nextSibling, dir = ring.nextSibling, pin = dir.nextSibling;
			svg.setAttribute("width", W);
			svg.setAttribute("height", H);
			pl.setAttribute("points", trail.length > 1 ? trail.map((q) => { const [x, y] = at(q.lat, q.lon, z); return `${(x - left).toFixed(1)},${(y - top).toFixed(1)}`; }).join(" ") : "");
			const p = pts[0], [x, y] = at(p.lat, p.lon, z), px = (x - left).toFixed(1), py = (y - top).toFixed(1), r = (p.acc || 0) * perMetre(p.lat, z);
			pin.style.left = px + "px";
			pin.style.top = py + "px";
			if (p.color) { pin.style.setProperty("--pin", p.color); marks.style.setProperty("--pin", p.color); }
			if (pin.title !== p.name) { pin.title = p.name; pin.firstChild.textContent = p.name; }
			ring.hidden = !(r > 9);
			if (r > 9) ring.style.cssText = `left:${px}px;top:${py}px;width:${(2 * r).toFixed(0)}px;height:${(2 * r).toFixed(0)}px`;
			dir.hidden = p.brg === undefined;
			if (p.brg !== undefined) dir.style.cssText = `left:${px}px;top:${py}px;transform:translate(-50%,-50%) rotate(${p.brg.toFixed(1)}deg) translateY(-17px)`;
		};
		const draw = () => {
			const [W, H] = size(), n = 2 ** z, b = box(z), slack = T * 1.5;
			cx = Math.max(b[0] - slack, Math.min(b[2] + slack, cx));
			cy = Math.max(b[1] - slack, Math.min(b[3] + slack, cy));
			const left = cx - W / 2, top = cy - H / 2, seen = new Set();
			for (let x = Math.floor(left / T); x <= Math.floor((left + W) / T); x++) {
				for (let y = Math.floor(top / T); y <= Math.floor((top + H) / T); y++) {
					if (x < 0 || y < 0 || x >= n || y >= n) continue;
					const key = `${z}/${x}/${y}`;
					seen.add(key);
					let img = have.get(key);
					if (!img) {
						img = new Image(T, T);
						img.alt = ""; img.draggable = false; img.decoding = "async";
						img.onerror = () => { img.style.visibility = "hidden"; };
						img.onload = checkOffline;
						img.src = `/list/security/tile.php?z=${z}&x=${x}&y=${y}`;
						have.set(key, img);
						tiles.appendChild(img);
					}
					img.style.transform = opts.live ? `translate(${(x * T - left).toFixed(1)}px, ${(y * T - top).toFixed(1)}px)` : `translate(${Math.round(x * T - left)}px, ${Math.round(y * T - top)}px)`;
				}
			}
			for (const [key, img] of have) if (!seen.has(key)) { img.remove(); have.delete(key); }
			// a map of one device: its line and ring in its colour too
			marks.style.setProperty("--pin", pts.length === 1 && pts[0].color ? pts[0].color : "");
			if (opts.live) { drawLive(left, top, W, H); return; }
			/* the way it went: a line through the places it reported, oldest faint */
			const line = trail.length > 1 ? (() => {
				const xy = trail.map((p) => { const [x, y] = at(p.lat, p.lon, z); return [Math.round(x - left), Math.round(y - top)]; });
				return `<svg class="sm-trail" width="${W}" height="${H}" aria-hidden="true"><polyline points="${xy.map((q) => q.join(",")).join(" ")}"/>${xy.length > 200 ? "" : xy.slice(0, -1).map((q, i) => `<circle cx="${q[0]}" cy="${q[1]}" r="3" style="opacity:${(0.35 + 0.65 * i / xy.length).toFixed(2)}"/>`).join("")}</svg>`;
			})() : "";
			marks.innerHTML = line + pts.map((p) => {
				const [x, y] = at(p.lat, p.lon, z), r = (p.acc || 0) * perMetre(p.lat, z), px = Math.round(x - left), py = Math.round(y - top);
				const tip = esc(`${p.name}${p.note ? ": " + p.note : ""}`);
				return `${p.brg !== undefined ? `<i class="sm-dir" style="left:${px}px;top:${py}px;transform:translate(-50%,-50%) rotate(${Math.round(p.brg)}deg) translateY(-17px)${p.color ? ";--pin:" + p.color : ""}" aria-hidden="true"></i>` : ""}${r > 9 ? `<i class="sm-ring" style="left:${px}px;top:${py}px;width:${(2 * r).toFixed(0)}px;height:${(2 * r).toFixed(0)}px${p.color ? ";--pin:" + p.color : ""}"></i>` : ""}<${p.href ? `a href="${esc(p.href)}"` : "span"} class="sm-pin" style="left:${px}px;top:${py}px${p.color ? ";--pin:" + p.color : ""}" title="${tip}"><span class="sr">${tip}</span></${p.href ? "a" : "span"}>${pts.length > 1 ? `<span class="sm-name" style="left:${px}px;top:${py}px${p.color ? ";--pin:" + p.color : ""}" aria-hidden="true">${esc(p.name)}</span>` : ""}`;
			}).join("");
		};
		const zoom = (by) => {
			if (!by) { fit(); draw(); return; }
			const to = Math.max(MINZ, Math.min(MAXZ, z + by));
			if (to === z) return;
			const f = 2 ** (to - z);
			cx *= f; cy *= f; z = to;
			draw();
		};
		el.querySelector(".sm-zoom").onclick = (e) => { const b = e.target.closest("[data-z]"); if (b) zoom(+b.dataset.z); };
		let grab = null;
		view.onpointerdown = (e) => { if (e.target.closest("a")) return; grab = [e.clientX, e.clientY, cx, cy]; view.setPointerCapture(e.pointerId); view.classList.add("moving"); };
		view.onpointermove = (e) => { if (!grab) return; cx = grab[2] - (e.clientX - grab[0]); cy = grab[3] - (e.clientY - grab[1]); draw(); };
		view.onpointerup = view.onpointercancel = () => { grab = null; view.classList.remove("moving"); };
		view.onkeydown = (e) => {
			const step = { ArrowLeft: [-80, 0], ArrowRight: [80, 0], ArrowUp: [0, -80], ArrowDown: [0, 80] }[e.key];
			if (step) { cx += step[0]; cy += step[1]; draw(); e.preventDefault(); } else if (e.key === "+" || e.key === "=") zoom(1); else if (e.key === "-") zoom(-1);
		};
		fit();
		draw();
		if (window.ResizeObserver) new ResizeObserver(() => { if (el.isConnected) draw(); }).observe(view);
		/* for a live view: the pin and the line moved, and the map kept on the pin when asked */
		return {
			set(p, t, keep) { pts = p; if (t) trail = t; if (keep && pts.length) { const [x, y] = at(pts[0].lat, pts[0].lon, z); cx = x; cy = y; } draw(); },
			moving: () => !!grab,
		};
	}
	/* each device its own colour on the maps and lists: the server gives every device a number of
	   its own (COLOUR) that stays with it. The first eight are picked to tell apart well; after
	   them each number gets a hue of its own, turned on by the golden angle so none repeats. */
	const PIN_COLOURS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"];
	const colourOf = (n) => (n < PIN_COLOURS.length ? PIN_COLOURS[n] : `hsl(${((n - PIN_COLOURS.length) * 137.508 + 20) % 360} 62% ${n % 2 ? 42 : 52}%)`);
	const pinColour = (list, id) => {
		const v = list.find((x) => x.ID === id);
		return colourOf(v && v.COLOUR >= 0 ? v.COLOUR : Math.max(0, list.map((x) => x.ID).sort().indexOf(id)));
	};
	const swatch = (c) => `<i class="dev-swatch" style="--pin:${c}" aria-hidden="true"></i>`;
	/* a device's own number, 1, 2, 3... in the order it was enrolled */
	const devNo = (x) => (x.NUMBER > 0 ? `<span class="dev-no">#${x.NUMBER}</span>` : "");
	/* asset records: what the business keeps about a device it owns */
	const ASSET_STATUS = { in_use: "In use", in_stock: "In stock", in_repair: "In repair", loaned: "On loan", lost: "Lost", retired: "Retired", disposed: "Disposed of" };
	const ASSET_FIELDS = [
		["tag", "Asset tag", "text", 40], ["assigned_to", "Assigned to", "text", 80], ["department", "Department", "text", 80],
		["location", "Location", "text", 120], ["vendor", "Bought from", "text", 80], ["order_no", "Order or invoice number", "text", 60],
		["purchased", "Bought on", "date"], ["cost", "Cost", "cost"], ["warranty_until", "Warranty ends", "date"],
		["dep_months", "Depreciated over (months)", "int"], ["dep_floor", "Worth at the end", "cost"],
		["disposed_on", "Disposed of on", "date"], ["disposal", "How it was disposed of", "text", 120],
	];
	const money = (n) => (n === "" || n == null ? "" : Number(n).toLocaleString("en-US", { style: "currency", currency: "USD" }));
	const ymd = (v) => (v ? new Date(v + "T12:00:00").toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }) : "");
	/* days from today to a YYYY-MM-DD date: below 0 once it has passed */
	const daysTo = (v) => (v ? Math.round((new Date(v + "T12:00:00") - new Date(new Date().toDateString() + " 12:00")) / 86400000) : null);
	const warrantyWords = (v) => {
		const n = daysTo(v);
		if (n === null) return "";
		if (n < 0) return `<span class="asset-warn gone">ended ${ymd(v)}</span>`;
		if (n <= 90) return `<span class="asset-warn soon">ends ${ymd(v)}, in ${plural(n, "day", "days")}</span>`;
		return esc(ymd(v));
	};
	const assetStatus = (a) => `<span class="asset-status s-${esc(a.STATUS)}">${esc(ASSET_STATUS[a.STATUS] || a.STATUS)}</span>`;
	/* check-out, check-in, audits, depreciation, repairs and labels: as in Snipe-IT */
	const ASSET_LOG = { checkout: "Checked out", checkin: "Checked in", audit: "Audited", accepted: "Accepted", declined: "Declined" };
	/* loans: a check-out with a due date, paired with the check-in that followed it */
	function loansOf(x) {
		const log = ((x.ASSET || {}).LOG || []).slice().sort((p, q) => p.TS - q.TS || p.ID - q.ID);
		const out = [];
		let open = null;
		for (const l of log) {
			if (l.KIND === "checkout") {
				if (open) out.push(open); // checked out again without a check-in between
				open = l.DUE ? { x, person: l.PERSON, out: l.TS, due: l.DUE, where: l.LOCATION, note: l.NOTE, by: l.ACTOR, back: 0, backNote: "", backBy: "" } : null;
			} else if (l.KIND === "checkin" && open) {
				Object.assign(open, { back: l.TS, backNote: l.NOTE, backBy: l.ACTOR });
				out.push(open);
				open = null;
			}
		}
		if (open) out.push(open);
		return out.reverse();
	}
	/* how a loan went: on time, late by some days, overdue, or still out */
	const loanDays = (l) => Math.max(0, Math.round(((l.back || Date.now() / 1000) - l.out) / 86400));
	function loanResult(l) {
		const dueEnd = new Date(l.due + "T23:59:59").getTime() / 1000;
		if (l.back) {
			const late = Math.ceil((l.back - dueEnd) / 86400);
			return late > 0 ? ["late", `Back ${plural(late, "day", "days")} late`] : ["ok", "Back on time"];
		}
		const over = Math.ceil((Date.now() / 1000 - dueEnd) / 86400);
		return over > 0 ? ["over", `Overdue ${plural(over, "day", "days")}`] : ["out", "Still out"];
	}
	const loanRow = (l, withDevice) => {
		const [k, t] = loanResult(l);
		return `<tr data-find="${esc([withDevice ? "#" + l.x.NUMBER + " " + l.x.NAME : "", l.person, l.where, l.note, l.backNote, t].join(" ").toLowerCase())}" data-result="${k}">
			${withDevice ? `<td>${swatch(pinColour(withDevice, l.x.ID))}${devNo(l.x)}<a href="#mdm/d/${esc(l.x.ID)}/asset"><b>${esc(l.x.NAME)}</b></a></td>` : ""}
			<td><b>${esc(l.person)}</b>${l.where ? `<span class="sub">${esc(l.where)}</span>` : ""}</td><td class="when">${esc(stamp(l.out))}${l.by ? `<span class="sub">by ${esc(l.by)}</span>` : ""}</td>
			<td class="when">${esc(ymd(l.due))}</td><td class="when">${l.back ? esc(stamp(l.back)) + (l.backBy ? `<span class="sub">by ${esc(l.backBy)}</span>` : "") : "—"}</td>
			<td class="num">${num(loanDays(l))}</td><td><span class="loan-res r-${k}">${t}</span></td>
			<td>${[l.note ? "Out: " + esc(l.note) : "", l.backNote ? "Back: " + esc(l.backNote) : ""].filter(Boolean).join("<br>")}</td></tr>`;
	};
	const loanHead = (withDevice) => `<tr>${withDevice ? "<th>Device</th>" : ""}<th>Lent to</th><th>Out</th><th>Due back</th><th>Returned</th><th class="num">Days</th><th>How it went</th><th>Notes</th></tr>`;
	const localDay = (plus = 0) => { const t = new Date(); t.setDate(t.getDate() + plus); return t.toLocaleDateString("en-CA"); };
	const auditWords = (a) => (a.AUDIT_STATE === "none" ? ""
		: a.AUDIT_STATE === "never" ? `<span class="asset-warn soon">never audited</span>`
		: a.AUDIT_STATE === "overdue" ? `<span class="asset-warn gone">was due ${esc(ymd(a.AUDIT_NEXT))}</span>`
		: a.AUDIT_STATE === "soon" ? `<span class="asset-warn soon">due ${esc(ymd(a.AUDIT_NEXT))}</span>`
		: esc(ymd(a.AUDIT_NEXT)));
	/* Code 128, set B: the barcode label printers and handheld scanners read. Drawn as SVG, with
	   the quiet zone a scanner needs on each side. */
	const C128 = ("212222 222122 222221 121223 121322 131222 122213 122312 132212 221213 221312 231212 112232 122132 122231 113222 123122 123221 223211 221132 "
		+ "221231 213212 223112 312131 311222 321122 321221 312212 322112 322211 212123 212321 232121 111323 131123 131321 112313 132113 132311 211313 "
		+ "231113 231311 112133 112331 132131 113123 113321 133121 313121 211331 231131 213113 213311 213131 311123 311321 331121 312113 312311 332111 "
		+ "314111 221411 431111 111224 111422 121124 121421 141122 141221 112214 112412 122114 122411 142112 142211 241211 221114 413111 241112 134111 "
		+ "111242 121142 121241 114212 124112 124211 411212 421112 421211 212141 214121 412121 111143 111341 131141 114113 114311 411113 411311 113141 "
		+ "114131 311141 411131 211412 211214 211232 2331112").split(" ");
	const code128 = (text, label) => {
		const t = String(text || "").replace(/[^\x20-\x7e]/g, "").slice(0, 40);
		if (!t) return "";
		const vals = [104, ...[...t].map((c) => c.charCodeAt(0) - 32)];
		vals.push(vals.reduce((sum, v, i) => sum + v * (i || 1), 0) % 103, 106);
		let x = 10, path = "";
		[...vals.map((v) => C128[v]).join("")].forEach((w, i) => { if (i % 2 === 0) path += `M${x} 0h${w}v1h-${w}z`; x += +w; });
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${x + 10} 1" preserveAspectRatio="none" role="img" aria-label="${esc(label || "Barcode " + t)}" shape-rendering="crispEdges"><rect width="${x + 10}" height="1" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
	};
	/* live location: how often a phone says where it is */
	const TRACK = [[0, "Off"], [15, "Every 15 seconds"], [30, "Every 30 seconds"], [60, "Every minute"], [180, "Every 3 minutes"], [300, "Every 5 minutes"], [900, "Every 15 minutes"], [86400, "Every 24 hours"], [172800, "Every 48 hours"]];
	const everyWords = (n) => (n < 60 ? `${n} seconds` : n === 60 ? "minute" : n < 3600 ? `${n / 60} minutes` : `${n / 3600} hours`);
	let following = null;
	/* the approximate street address of where a device was last placed: a spot drawn first and
	   filled in when the server has looked it up (one at a time, as the address services ask) */
	const addrSpot = (x) => `<span class="addr" data-addr="${esc(x.USER + ":" + x.ID)}" data-at="${esc(x.WHERE.AT)}"><span class="muted">Looking up…</span></span>`;
	const addrKept = new Map();
	async function fillAddresses() {
		const token = state.token;
		for (const el of [...document.querySelectorAll("[data-addr]")]) {
			if (token !== state.token) return;
			const key = el.dataset.addr + "@" + el.dataset.at;
			let a = addrKept.get(key);
			if (!a) {
				try { a = await get("mdmaddress", el.dataset.addr); } catch (e) { a = { error: 1 }; }
				if (!a.error) addrKept.set(key, a);
			}
			if (token !== state.token || !el.isConnected) return;
			el.innerHTML = a.ADDRESS
				? `${esc(a.ADDRESS)}<span class="sub">${a.PRECISION === "house" ? "the nearest house" : "the nearest street"}${a.SOURCE ? ", from " + esc(a.SOURCE) : ""}</span>`
				: `<span class="muted">${a.error ? "Could not be looked up just now." : "No address found near it."}</span>`;
		}
	}
	/* how a device's place is known, in words */
	const whereWords = (w) => `${w.FROM === "app" ? (w.LIVE === "yes" ? "Sent by the phone (live location)" : "Found by the Hestia app") : "A position its browser shared with the panel"}, ${stamp(w.AT)}${w.ACCURACY ? `, to within ${num(w.ACCURACY)} m` : ""}`;
	/* what a phone the Hestia app manages says about itself beyond the policy: battery, network,
	   SIM, waiting updates, added certificates, and where it was when last found */
	function appHealth(x) {
		const e = x.APP_EXTRA || {}, h = e.HEALTH || {}, loc = e.LOCATED;
		if (!h.at && !loc && e.LOCATING !== "yes") return "";
		const row = (t, v) => (v === "" || v === null || v === undefined ? "" : `<div><dt>${t}</dt><dd>${v}</dd></div>`);
		const when = (t) => (t ? esc(new Date(t * 1000).toLocaleString()) : "");
		const certs = (h.certs || []).map((c) => esc(c.name)).join("<br>");
		const map = loc ? `https://www.openstreetmap.org/?mlat=${loc.LAT}&mlon=${loc.LON}#map=17/${loc.LAT}/${loc.LON}` : "";
		return `<div class="grid">${block("<h2>Health and network</h2><p>as it last reported" + (h.at ? ", " + when(h.at) : "") + "</p>", `<div class="body"><dl class="facts">
			${row("Battery", h.battery !== undefined && h.battery !== null ? esc(h.battery + "%" + (h.charging ? ", charging" : "") + (h.battery_health && h.battery_health !== "good" ? ", " + h.battery_health : "")) : "")}
			${row("Free storage", h.storage_free_gb !== undefined && h.storage_free_gb !== null ? esc(h.storage_free_gb + " GB") : "")}
			${row("Running since", when(h.boot))}
			${row("Wrong PINs in a row", h.failed_unlocks ? `<b>${esc(h.failed_unlocks)}</b>` : h.failed_unlocks === 0 ? "None" : "")}
			${row("Wi-Fi", esc(h.wifi || ""))}
			${row("Addresses", esc((h.ip || []).join(", ")))}
			${row("Wi-Fi MAC address", h.mac ? `<span class="mono">${esc(h.mac)}</span>` : "")}
			${row("Mobile network", esc([h.carrier, h.sim && h.sim !== h.carrier ? "SIM: " + h.sim : ""].filter(Boolean).join(", ")))}
			${row("Phone number", esc(h.phone || ""))}
			${row("System update", h.pending_update ? `waiting since ${when(h.pending_update)}` : h.at ? "None waiting" : "")}
			${row("Certificates added", certs ? `<b>${certs}</b><span class="sub">Added by someone: they can let that party read its encrypted traffic.</span>` : h.at ? "None" : "")}
			${row("Location", h.at ? (h.location_on ? "On" : "Off") : "")}
			${row("Last found", loc ? `<a href="${esc(map)}" target="_blank" rel="noopener noreferrer">${esc(loc.LAT.toFixed(5) + ", " + loc.LON.toFixed(5))}</a><span class="sub">to within ${esc(loc.ACCURACY)} m, ${when(loc.AT)}${loc.BY ? ", asked by " + esc(loc.BY) : ""}. The link opens OpenStreetMap.</span>` : e.LOCATING === "yes" ? "Being asked: reload in a minute." : "")}
			</dl></div>`)}</div>`;
	}
	/* a managed phone's logs (v-list-mdm-device-logs), shown after the password */
	async function showLogs(x) {
		const box = $("#md-logs"), pass = ($("#md-logs-pass") || {}).value || ($("#md-pass") || {}).value || "";
		if (!pass) { say("Type your password first.", true); if ($("#md-logs-pass")) $("#md-logs-pass").focus(); return; }
		let d = {};
		try {
			const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-logs", user: x.USER, id: x.ID, password: pass }) });
			d = await r.json();
		} catch (e) { d = { error: "The logs could not be read." }; }
		if (d.error || !d.LOGS) { say(d.error || "The logs could not be read.", true); return; }
		const L = d.LOGS, t = (a) => esc(new Date(a * 1000).toLocaleString());
		box.innerHTML = `<h3 class="sub-h">Security log</h3>${L.SECURITY.length ? `<div class="scroll" style="max-height:420px"><table><thead><tr><th>When</th><th>What</th><th>Detail</th></tr></thead><tbody>${L.SECURITY.map((e) => `<tr><td class="when">${t(e.AT)}</td><td>${esc(e.WHAT)}</td><td class="mono">${esc(e.TEXT)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">Nothing logged. Turn on “Security log” in the policy; Android hands the log over every few hours.</p>`}
			<h3 class="sub-h">Servers reached, by app</h3>${L.NETWORK.length ? `<form class="field" onsubmit="return false"><label class="sr" for="md-net-q">Find</label><input class="text" id="md-net-q" type="search" placeholder="Find an app or server" autocomplete="off"></form><div class="scroll" style="max-height:520px"><table><thead><tr><th>App</th><th>Server</th><th class="num">Times</th><th>Last day</th></tr></thead><tbody id="md-net-rows"></tbody></table></div>` : `<p class="empty">Nothing logged. Turn on “Network log” in the policy.</p>`}`;
		const q = $("#md-net-q");
		const draw = () => { const w = (q.value || "").toLowerCase(); $("#md-net-rows").innerHTML = L.NETWORK.filter((n) => !w || (n.APP + " " + n.PACKAGE + " " + n.HOST).toLowerCase().includes(w)).slice(0, 500).map((n) => `<tr><td>${esc(n.APP)}<span class="sub mono">${esc(n.PACKAGE)}</span></td><td class="mono">${esc(n.HOST)}</td><td class="num">${esc(n.COUNT)}</td><td class="when">${esc(n.LAST)}</td></tr>`).join(""); };
		if (q) { q.oninput = draw; draw(); }
	}
	/* the apps on a phone the Hestia app manages (v-list-mdm-device-apps): what was installed by
	   someone first, then what came with the phone, behind a switch */
	async function showApps(x, canPush) {
		const box = $("#md-apps");
		let d = {};
		try {
			const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-apps", user: x.USER, id: x.ID }) });
			d = await r.json();
		} catch (e) { d = { error: "The list could not be read." }; }
		if (!box.isConnected) return;
		if (d.error || !d.APPS) { box.innerHTML = `<p class="empty">${esc(d.error || "The list could not be read.")}</p>`; return; }
		const all = d.APPS.APPS || [];
		if (!all.length) { box.innerHTML = `<p class="empty"><b>No list yet.</b>The phone sends it at its next check-in (Check now in the Hestia app sends it at once).</p>`; return; }
		const day = (t) => (t ? new Date(t * 1000).toLocaleDateString() : "");
		const draw = () => {
			const q = ($("#md-apps-q").value || "").toLowerCase(), sys = $("#md-apps-sys").checked;
			const rows = all.filter((a) => (sys || !a.SYSTEM) && (!q || (a.NAME + " " + a.PACKAGE + " " + a.SOURCE).toLowerCase().includes(q)));
			$("#md-apps-rows").innerHTML = rows.map((a) => `<tr><td>${esc(a.NAME || a.PACKAGE)}<span class="sub mono">${esc(a.PACKAGE)}</span></td><td class="mono">${esc(a.VERSION)}</td><td>${esc(a.SYSTEM ? "came with the phone" : a.SOURCE || "unknown")}</td><td class="when">${esc(day(a.INSTALLED))}</td><td class="when">${esc(day(a.UPDATED))}</td>${canPush ? `<td>${a.SYSTEM || a.PACKAGE === "app.hestiakit.devicecheck" ? "" : `<button class="btn" type="button" data-app-remove="${esc(a.PACKAGE)}" data-sure="Yes, remove it">Remove</button>`}</td>` : ""}</tr>`).join("") || `<tr><td colspan="${canPush ? 6 : 5}" class="empty">None match.</td></tr>`;
			$("#md-apps-n").textContent = `${rows.length} of ${all.length}`;
		};
		const own = all.filter((a) => !a.SYSTEM).length;
		box.innerHTML = `<form class="field pad" onsubmit="return false"><label class="sr" for="md-apps-q">Find an app</label><input class="text" id="md-apps-q" type="search" placeholder="Find an app" autocomplete="off">
			<label><input type="checkbox" id="md-apps-sys"> Also what came with the phone</label><span class="note" id="md-apps-n"></span></form>
			<p class="note pad">${esc(own)} installed by someone, ${esc(all.length - own)} came with the phone. Reported ${esc(new Date(d.APPS.SEEN * 1000).toLocaleString())}; it is sent at every check-in, and what came and went is written to the phone's history.</p>
			<div class="scroll"><table><thead><tr><th>App</th><th>Version</th><th>From</th><th>Installed</th><th>Updated</th>${canPush ? "<th></th>" : ""}</tr></thead><tbody id="md-apps-rows"></tbody></table></div>`;
		$("#md-apps-q").oninput = draw;
		$("#md-apps-sys").onchange = draw;
		$("#md-apps-rows").onclick = async (e) => {
			const b = e.target.closest("[data-app-remove]");
			if (!b) return;
			const pass = $("#md-push-pass");
			if (!pass || !pass.value) { say("Type your password in the box above first.", true); if (pass) pass.focus(); return; }
			if (!b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = b.dataset.sure; return; }
			b.disabled = true;
			if (await act({ action: "mdm-remove", user: x.USER, id: x.ID, value: b.dataset.appRemove, password: pass.value })) { b.textContent = "Removing…"; pass.value = ""; } else b.disabled = false;
		};
		draw();
	}
	/* the programs on a computer (v-list-mdm-device-apps): what Windows management and the computer
	   check read, browser extensions with how much of the web each may read */
	const PROG_KIND = { program: "Program", store: "Store app", extension: "Browser extension", app: "Phone app" };
	const reach = (a) => (a === "all" ? pill("warn", "warn", "Reads every website") : a === "some" ? "Reads some websites" : a === "none" ? "Reads no website" : "");
	/* rows of values saved as a spreadsheet; one that starts like a formula is kept as text */
	const saveCsv = (name, lines) => {
		const q = (v) => { const t = String(v == null ? "" : v); return '"' + (/^[=+\-@]/.test(t) ? "'" + t : t).replace(/"/g, '""') + '"'; };
		const link = document.createElement("a");
		link.href = URL.createObjectURL(new Blob(["\ufeff" + lines.map((l) => l.map(q).join(",")).join("\r\n")], { type: "text/csv" }));
		link.download = name;
		link.click();
		setTimeout(() => URL.revokeObjectURL(link.href), 1000);
	};
	/* where "a newer version is out" comes from (lib/hcp_catalog.py) */
	const catalogNote = (c) => (c && c.AT ? `Newer versions: from Microsoft's public catalog of ${num(c.PACKAGES)} packages, fetched ${esc(stamp(c.AT))}. Nothing about your devices is sent there. A program it does not know has no mark.`
		: `Whether a newer version is out is not known yet: Microsoft's public catalog is fetched once a day${c && c.ERROR ? `, and the last try failed (${esc(c.ERROR)})` : ""}.`);
	async function showPrograms(x, pollHours) {
		const box = $("#md-apps");
		let d = {};
		try {
			const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-apps", user: x.USER, id: x.ID }) });
			d = await r.json();
		} catch (e) { d = { error: "The list could not be read." }; }
		if (!box.isConnected) return;
		if (d.error || !d.APPS) { box.innerHTML = `<p class="empty">${esc(d.error || "The list could not be read.")}</p>`; return; }
		const all = d.APPS.APPS || [], list = (e) => (d.APPS.LISTS || []).find((l) => l.EVIDENCE === e) || {};
		const led = list("managed"), check = list("reported"), when = (t) => esc(new Date(t * 1000).toLocaleString());
		const again = x.PLATFORM === "windows" ? `irm "${location.origin}/device-check/?script=windows" | iex` : `curl -fsSL "${location.origin}/device-check/?script=unix" | sh`;
		const check_how = x.LINKS.COMPUTER
			? `Run the computer check on it once more (a check from before this was added sends no list): <span class="mono">${esc(again)}</span>`
			: `Run the computer check on it: make a code under <a href="#mdm/enrol">Enroll a device</a>, Computer.`;
		const told = [
			led.REPORTED ? `Windows management read it ${when(led.REPORTED)}, and asks again about once a day.${led.NOTE ? ` <b>${esc(led.NOTE)}</b>: those come from the computer check.` : ""}` : x.PROVIDER === "apple" ? "Apple's management asks for it about once a day." : x.PROVIDER === "windows" ? `Windows management asks for it at the PC's next call: within ${esc(pollHours)} hours, or at once when Sync is pressed on the PC.${led.NOTE ? ` Last time: ${esc(led.NOTE)}.` : ""}` : "",
			check.REPORTED ? `The computer check read it ${when(check.REPORTED)}.` : `Browser extensions, and programs installed for one person only, come from the computer check. ${check_how}`,
		].filter(Boolean).join(" ");
		if (!all.length) { box.innerHTML = `<p class="empty"><b>No list yet.</b>${told}</p>`; return; }
		const kinds = ["program", "store", "extension"].filter((k) => all.some((a) => a.KIND === k));
		const parts = all.filter((a) => a.SYSTEM).length, outs = all.filter((a) => a.OUT === "yes" && !a.SYSTEM).length;
		box.innerHTML = `<form class="vi-tools" onsubmit="return false"><label class="sr" for="md-apps-q">Find a program</label><input class="vi-q" id="md-apps-q" type="search" placeholder="Find by name, maker or browser" autocomplete="off">
			<label class="sr" for="md-apps-k">Kind</label><select id="md-apps-k" class="vi-q as-s"><option value="">Every kind</option>${kinds.map((k) => `<option value="${k}">${PROG_KIND[k]}s (${num(all.filter((a) => a.KIND === k && !a.SYSTEM).length)})</option>`).join("")}</select>
			${outs ? `<label><input type="checkbox" id="md-apps-out"> Only with a newer version out (${num(outs)})</label>` : ""}${parts ? `<label><input type="checkbox" id="md-apps-sys"> Also parts of the system (${num(parts)})</label>` : ""}<span class="note" id="md-apps-n"></span></form>
			<p class="note pad">${told} What comes and goes is written to its history.${x.PLATFORM === "windows" ? " " + catalogNote(d.APPS.CATALOG) : ""}</p>
			<div class="scroll"><table><thead><tr><th>What</th><th>Kind</th><th>Version</th><th>Installed</th><th>How it is known</th></tr></thead><tbody id="md-apps-rows"></tbody></table></div>`;
		const draw = () => {
			const words = $("#md-apps-q").value.toLowerCase().split(/\s+/).filter(Boolean), k = $("#md-apps-k").value, sys = $("#md-apps-sys") && $("#md-apps-sys").checked, late = $("#md-apps-out") && $("#md-apps-out").checked;
			const rows = all.filter((a) => (sys || !a.SYSTEM) && (!k || a.KIND === k) && (!late || a.OUT === "yes") && words.every((w) => `${a.NAME} ${a.PUBLISHER} ${a.PLACE} ${a.REF}`.toLowerCase().includes(w)));
			$("#md-apps-rows").innerHTML = rows.slice(0, 500).map((a) => `<tr><td><b>${esc(a.NAME)}</b><span class="sub">${esc(a.PUBLISHER || (a.KIND === "extension" ? a.REF : ""))}</span></td><td>${esc(PROG_KIND[a.KIND])}${a.PLACE ? `<span class="sub">${esc(a.PLACE)}</span>` : ""}${a.ACCESS ? `<span class="sub">${reach(a.ACCESS)}</span>` : ""}</td><td><span class="mono">${esc(a.VERSION)}</span>${a.OUT === "yes" ? `<span class="sub">${pill("warn", "warn", a.LATEST + " is out")}</span>` : ""}</td><td class="when">${a.INSTALLED ? esc(ymd(a.INSTALLED)) : a.FIRST ? `seen since ${esc(new Date(a.FIRST * 1000).toLocaleDateString())}` : ""}</td><td>${a.EVIDENCE === "managed" ? "Device management" : "Computer check"}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">None match.</td></tr>`;
			$("#md-apps-n").textContent = rows.length > 500 ? `the first 500 of ${num(rows.length)}` : `${num(rows.length)} of ${num(all.length)}`;
		};
		$("#md-apps-q").oninput = draw;
		$("#md-apps-k").onchange = draw;
		if ($("#md-apps-sys")) $("#md-apps-sys").onchange = draw;
		if ($("#md-apps-out")) $("#md-apps-out").onchange = draw;
		draw();
	}
	/* program updates on a Windows PC (lib/hcp_pcupdate.py): what has an update, when it goes in, and what a person asks for */
	const UPD = {
		ordered: (p) => pill("warn", "warn", "Asked for") + `<span class="sub">goes in at its next call</span>`,
		ready: () => pill("good", "ok", "Ready") + `<span class="sub">goes in when nobody is using the PC</span>`,
		waits: (p) => `Waits until ${esc(stamp(p.UNTIL))}${p.WHY ? `<span class="sub">the last try failed: ${esc(p.WHY)}</span>` : ""}`,
		held: (p) => pill("off", "off", "On hold") + `<span class="sub">until ${esc(stamp(p.UNTIL))}</span>`,
		off: () => "Only when you ask",
		never: () => pill("off", "off", "Left alone") + `<span class="sub">on every PC</span>`,
		restart: () => pill("warn", "warn", "Needs a restart") + `<span class="sub">it is in, and counts after that</span>`,
		failed: (p) => pill("bad", "ban", "Failed 3 times") + `<span class="sub">${esc(p.WHY)}</span>`,
		running: () => pill("warn", "warn", "Going in now"),
		itself: () => `By hand<span class="sub">the updater itself runs on it</span>`,
	};
	/* the agent on a Windows PC (lib/hcp_pcagent.py): set up once, then it keeps its modules and itself up to date */
	/* antivirus (v-list-mdm-antivirus): shared by the Devices page and a PC's own tab */
	const AV = {
		day: (t) => (t ? new Date(t * 1000).toLocaleDateString("en", { year: "numeric", month: "short", day: "numeric" }) : "never"),
		runs: (p) => (!p.SEEN && p.RUNS === undefined ? "" : p.RUNS === "yes" ? pill("good", "ok", "Runs") : p.RUNS === "no" ? pill("bad", "ban", "Not running") : pill("off", "off", "No word yet")),
		current: (p) => (p.CURRENT === "yes" ? pill("good", "ok", "Up to date") : p.CURRENT === "no" ? pill("warn", "warn", "Out of date") : pill("off", "off", "Not known")),
		severity: (t) => pill({ severe: "bad", high: "bad", moderate: "warn" }[t.SEVERITY] || "off", { severe: "ban", high: "ban", moderate: "warn" }[t.SEVERITY] || "off", t.SEVERITY === "unknown" ? "Severity not known" : t.SEVERITY[0].toUpperCase() + t.SEVERITY.slice(1)),
		became: (t) => (t.OPEN === "yes" ? pill("bad", "ban", "Still there") + `<span class="sub">${esc(t.STATUS)}</span>` : `${esc(t.STATUS[0].toUpperCase() + t.STATUS.slice(1))}${t.WHY && t.WHY !== "dealt with" ? `<span class="sub">${esc(t.WHY === "handled" ? "marked as dealt with by an administrator" : t.WHY)}</span>` : ""}`),
		where: (t) => (t.FILES.length ? ((w) => `<span class="mono av-file" title="${esc(w)}">${esc(w.length > 130 ? w.slice(0, 130) + "…" : w)}</span>`)(t.FILES[0].replace(/^[A-Za-z]+:_/, "")) + `${t.FILES.length > 1 ? `<span class="sub">and ${plural(t.FILES.length - 1, "more place", "more places")}</span>` : ""}` : `<span class="sub">not said</span>`),
		/* what an outside list or the sandbox knows of a flagged file, by its fingerprint */
		known: (h) => {
			const l = h.LOOKUP || {}, o = l.OUTSIDE || {}, vt = o.virustotal, mb = o.malwarebazaar, out = [];
			if (mb && mb.KNOWN === "yes") out.push(pill("bad", "ban", `MalwareBazaar: ${mb.NAME || "known malware"}`));
			if (vt && vt.KNOWN === "yes") out.push(vt.BAD ? pill(vt.BAD >= 5 ? "bad" : "warn", vt.BAD >= 5 ? "ban" : "off", `VirusTotal: ${vt.BAD} of ${vt.ALL}`) : pill("good", "ok", `VirusTotal: 0 of ${vt.ALL}`));
			if (!out.length && ((vt && vt.KNOWN === "no") || (mb && mb.KNOWN === "no"))) out.push(pill("off", "off", "Not known outside"));
			if (l.HERE) out.push(`<a href="#sandbox/${esc(h.SHA256)}">${pill(l.HERE.VERDICT === "dangerous" ? "bad" : "warn", "warn", "Also in the sandbox")}</a>`);
			return `<span class="sub mono av-file" title="SHA-256 of ${esc(h.PATH)}">${esc(h.SHA256.slice(0, 16))}… ${out.join(" ") || `<span class="sub" style="display:inline">${l.ASKED === 0 ? "not looked up yet" : ""}</span>`}</span>`;
		},
		threat: (t) => `<b>${esc(t.NAME)}</b><span class="sub">${esc(t.CATEGORY)}${t.RAN === "yes" ? ", it ran" : ""}${t.WHO ? ", " + esc(t.WHO) : ""}</span>${t.EXPLAIN && t.EXPLAIN.SAYS ? `<span class="sub av-why">${esc(t.EXPLAIN.SAYS)}${t.EXPLAIN.ABOUT ? " " + esc(t.EXPLAIN.ABOUT) : ""}${t.EXPLAIN.HOW ? " " + esc(t.EXPLAIN.HOW) : ""}${t.RAN === "yes" && t.EXPLAIN.IF_RAN ? ` <b>${esc(t.EXPLAIN.IF_RAN)}</b>` : ""}</span>` : ""}${(t.HASHES || []).map(AV.known).join("")}`,
	};
	/* one PC's antivirus (v-list-mdm-antivirus USER DEVICE): how it stands, scans from here, what it
	   found and what it is told to skip */
	async function showAv(x) {
		const box = $("#md-av");
		if (!box) return;
		let d = null;
		try {
			const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-antivirus", user: x.USER, id: x.ID }) });
			d = await r.json();
		} catch (e) { d = { error: "It could not be read. Reload the page to try again." }; }
		if (!box.isConnected) return;
		const a = d.ANTIVIRUS;
		if (!a) { box.innerHTML = `<p class="empty">${esc(d.error || "It could not be read.")}</p>`; return; }
		const f = a.DEFENDER, mine = (box.dataset.at = String(Math.random()));
		const how = a.AGENT !== "yes" ? pill("off", "off", "No agent") + " The agent is not set up on this PC. Set it up under Agent: it reads the antivirus."
			: a.WANTED !== "yes" ? pill("off", "off", "Off") + " Antivirus is switched off for this PC. Switch it on under Agent."
			: !a.SEEN ? pill("warn", "warn", "Waiting for the PC") + " The PC tells of its antivirus at its agent's next call, within half an hour."
			: (a.LATE === "yes" ? pill("warn", "warn", "Not heard of lately") + " " : "") + `Last word ${esc(stamp(a.SEEN))}. The PC tells every ${esc(a.EVERY)} minutes while it is on, and at once when something is found.`;
		const others = (a.PRODUCTS || []).filter((p) => p.NAME !== a.PRODUCT);
		const yn = (v, yes = "On", no = "Off") => (v === "yes" ? yes : v === "no" ? no : "not known");
		const facts = !a.SEEN ? "" : `<dl class="asset-dl"><dt>Antivirus</dt><dd>${AV.runs(a)} ${esc(a.PRODUCT || (a.PRODUCTS[0] || {}).NAME || "none found")}${others.length ? `<span class="sub">also installed: ${others.map((p) => esc(p.NAME) + (p.ON === "yes" ? " (on)" : " (off)")).join(", ")}</span>` : ""}</dd>
			<dt>Definitions</dt><dd>${AV.current(a)}${f && f.UPDATED ? ` <span class="sub">version ${esc(f.SIGNATURES)}, fetched ${esc(stamp(f.UPDATED))}</span>` : ""}</dd>
			${f ? `<dt>Last quick scan</dt><dd>${f.QUICK ? esc(stamp(f.QUICK)) : "never"}</dd><dt>Last full scan</dt><dd>${f.FULL ? esc(stamp(f.FULL)) : "never"}</dd>
			<dt>Real-time protection</dt><dd>${yn(f.REALTIME)}</dd><dt>Tamper protection</dt><dd>${f.TAMPER === "no" ? pill("warn", "warn", "Off") + ` <span class="sub">a program with admin rights can switch Defender off</span>` : yn(f.TAMPER)}</dd>
			<dt>Cloud protection</dt><dd>${yn(f.CLOUD)}</dd><dt>Blocks unwanted apps</dt><dd>${yn(f.UNWANTED)}</dd>
			<dt>Defender</dt><dd>${esc(f.MODE || "?")} mode, engine ${esc(f.ENGINE || "?")}, program ${esc(f.PRODUCT || "?")}${f.REBOOT === "yes" ? ` ${pill("warn", "warn", "Wants a restart")}` : ""}</dd>` : `<dt>Microsoft Defender</dt><dd>not what runs on this PC: detections, scans and exclusions can only be read from Defender</dd>`}</dl>`;
		const can = a.SEEN && a.WANTED === "yes" && f && f.ON === "yes";
		const busy = (w) => (a.JOBS || []).some((j) => j.WHAT === w && ["waiting", "given", "started"].includes(j.STATE));
		const JOB = { waiting: ["off", "off", "Waiting for the PC"], given: ["warn", "warn", "Given to the PC"], started: ["warn", "warn", "Running"], done: ["good", "ok", "Done"], failed: ["bad", "ban", "Failed"], lapsed: ["off", "off", "Lapsed"] };
		const jobs = (a.JOBS || []).length ? `<div class="scroll"><table><thead><tr><th>Asked</th><th>What</th><th>By</th><th>State</th></tr></thead><tbody>${a.JOBS.map((j) => `<tr><td data-t="Asked">${esc(stamp(j.ASKED))}</td><td data-t="What">${esc(j.SAYS[0].toUpperCase() + j.SAYS.slice(1))}</td><td data-t="By">${esc(j.ACTOR || "an administrator")}</td><td data-t="State">${pill(...(JOB[j.STATE] || JOB.lapsed))}${j.SAID ? `<span class="sub">${esc(j.SAID)}</span>` : j.ENDED && j.STATE === "done" ? `<span class="sub">${esc(stamp(j.ENDED))}</span>` : ""}</td></tr>`).join("")}</tbody></table></div>` : "";
		const threats = a.THREATS || [], skips = (a.EXCLUSIONS || []);
		box.innerHTML = `<div class="body"><p>${how}</p>${facts}</div>
			${can ? `<div class="body"><h3 class="sub-h">Ask Defender on this PC</h3><p class="actions">${[["quick", "Quick scan"], ["full", "Full scan"], ["update", "Fetch new definitions"]].map(([w, t]) => `<button class="btn" type="button" data-av-scan="${w}"${busy(w) ? " disabled" : ""}>${t}</button>`).join(" ")}</p><p class="note">The PC starts it at its next call, within ${esc(a.EVERY)} minutes. A full scan can take hours and slows the PC while it runs.</p></div>${jobs ? `<div class="body flush">${jobs}</div>` : ""}` : ""}
			${!a.SEEN ? "" : `<div class="body"><h3 class="sub-h">What it found</h3>${a.READS_THREATS !== "yes" ? `<p class="note">Not read on this PC: that needs Microsoft Defender.</p>` : threats.length ? "" : `<p class="note">Nothing. Defender keeps what it found for about a month.</p>`}</div>
			${threats.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Found</th><th>Threat</th><th>Severity</th><th>What became of it</th><th>Where</th><th></th></tr></thead><tbody>${threats.map((t) => `<tr><td data-t="Found">${esc(stamp(t.FIRST))}</td><td data-t="Threat">${AV.threat(t)}</td><td data-t="Severity">${AV.severity(t)}</td><td data-t="What became of it">${AV.became(t)}</td><td data-t="Where">${AV.where(t)}</td><td>${t.OPEN === "yes" ? `<button class="btn" type="button" data-av-done="${esc(t.DET)}">Mark as dealt with</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
			<div class="body"><h3 class="sub-h">What it is told to skip</h3>${a.READS_EXCLUSIONS !== "yes" ? `<p class="note">${a.READS_THREATS === "yes" ? "This PC hides its exclusions, even from Windows itself." : "Not read on this PC: that needs Microsoft Defender."}</p>` : skips.length ? `<p class="note">Defender does not look at these. You get an email when one is added.</p>` : `<p class="note">Nothing: Defender looks at everything. You get an email when an exclusion is added.</p>`}</div>
			${skips.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Skipped</th><th>Kind</th><th>Since</th></tr></thead><tbody>${skips.map((e) => `<tr${e.GONE ? ` class="muted"` : ""}><td data-t="Skipped"><span class="mono av-file">${esc(e.VALUE)}</span></td><td data-t="Kind">${esc(e.WHAT)}</td><td data-t="Since">${e.GONE ? `taken off ${esc(stamp(e.GONE))}` : e.EARLY === "yes" ? `<span class="sub">there when first read, ${esc(AV.day(e.FIRST))}</span>` : pill("warn", "warn", "Added") + ` ${esc(stamp(e.FIRST))}`}</td></tr>`).join("")}</tbody></table></div></div>` : ""}`}`;
		box.querySelectorAll("[data-av-scan]").forEach((b) => (b.onclick = async () => { b.disabled = true; await act({ action: "mdm-antivirus-scan", user: x.USER, id: x.ID, value: b.dataset.avScan }); showAv(x); }));
		box.querySelectorAll("[data-av-done]").forEach((b) => (b.onclick = async () => {
			if (!confirm("Mark this threat as dealt with? The device no longer fails its check for it. Do this only when you removed it yourself or know it is a false alarm.")) return;
			if (await act({ action: "mdm-antivirus-handled", user: x.USER, id: x.ID, value: b.dataset.avDone })) showAv(x);
		}));
		// a scan that waits or runs, or a PC that has not told yet: looked at again by itself
		if (a.WANTED === "yes" && a.AGENT === "yes" && (!a.SEEN || (a.JOBS || []).some((j) => ["waiting", "given", "started"].includes(j.STATE)))) setTimeout(() => { if (box.isConnected && box.dataset.at === mine && !document.hidden) showAv(x); }, 30000);
	}
	async function showAgent(x) {
		const box = $("#md-agent");
		const ask = async (what, more = {}) => act({ action: "mdm-agent" + what, user: x.USER, id: x.ID, ...more });
		let a = null;
		try {
			const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-agent", user: x.USER, id: x.ID }) });
			a = await r.json();
		} catch (e) { a = { error: "The agent could not be read." }; }
		if (!box.isConnected) return;
		if (!a.AGENT) { box.innerHTML = `<p class="empty">${esc(a.error || "The agent could not be read.")}</p>`; return; }
		a = a.AGENT;
		const mods = a.MODULES || [];
		const setup = `<form class="field" id="md-ag-new"><label class="sr" for="md-ag-pass">Your password</label><input id="md-ag-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn primary" type="submit">${a.ON === "yes" ? "Set it up again" : "Set this PC up"}</button></form><div id="md-ag-code" aria-live="polite"></div>`;
		const wire = () => {
			$("#md-ag-new").onsubmit = async (e) => {
				e.preventDefault();
				const r = await ask("-code", { password: $("#md-ag-pass").value });
				if (!r) return;
				$("#md-ag-pass").value = "";
				$("#md-ag-code").innerHTML = `<p>On ${esc(x.NAME)}, open PowerShell as an administrator and run this within ${esc(r.AGENT.MINUTES)} minutes. It works once, on this PC only.</p><pre class="cmd" tabindex="0">irm "${esc(location.origin)}/device-check/?script=agent&amp;code=${esc(r.AGENT.CODE)}" | iex</pre>`;
			};
		};
		if (a.ON !== "yes" || a.LEAVING) {
			box.innerHTML = `<div class="body">${a.LEAVING ? `<p>The agent takes its modules and itself off this PC at its next call.</p>` : `<p>This PC has no agent yet. Setting it up puts one small program on it, which runs as Windows itself and calls here every ${esc(a.EVERY)} minutes. It sets up the modules you switch on below and keeps them, and itself, up to date, so nothing has to be run on the PC again. It only takes files this server has signed.</p>
				${mods.some((m) => m.BY_HAND === "yes") ? `<p>${mods.filter((m) => m.BY_HAND === "yes").map((m) => esc(m.TITLE)).join(" and ")} ${mods.filter((m) => m.BY_HAND === "yes").length > 1 ? "were" : "was"} set up by hand on this PC: the agent takes ${mods.filter((m) => m.BY_HAND === "yes").length > 1 ? "them" : "it"} over and brings ${mods.filter((m) => m.BY_HAND === "yes").length > 1 ? "them" : "it"} up to date.</p>` : ""}
				${setup}`}</div>`;
			if (!a.LEAVING) wire();
			return;
		}
		const behind = a.VERSION && a.CURRENT && Number(a.VERSION) < Number(a.CURRENT);
		const state = (m) => (m.ON !== "yes" ? (m.VERSION ? pill("warn", "warn", "Being taken off") : m.UNAVAILABLE ? pill("off", "off", "Not set up here") : pill("off", "off", "Off"))
			: m.UNAVAILABLE && !m.VERSION ? pill("warn", "warn", "Waiting for this server")
			: m.ERROR ? pill("bad", "ban", "Could not be set up") : !m.VERSION ? pill("warn", "warn", "Waiting for the PC") : Number(m.VERSION) < Number(m.CURRENT) ? pill("warn", "warn", "Update on its way") : pill("good", "ok", "Up to date"));
		box.innerHTML = `<div class="body"><p>${a.LATE === "yes" ? pill("warn", "warn", "Not heard of lately") + " " : ""}${a.SEEN ? `It last called ${esc(stamp(a.SEEN))}, and calls every ${esc(a.EVERY)} minutes while the PC is on.` : "Set up. Its first call has not come yet."}
				Agent version ${esc(a.VERSION || "?")}${behind ? `; version ${esc(a.CURRENT)} is on its way` : ""}. ${a.RING === "test" ? "This PC is in the test ring: new versions reach it at once." : `New versions reach this PC ${plural(a.DELAY_DAYS, "day", "days")} after the test ring.`}</p>
				${a.ERROR ? `<p>${pill("bad", "ban", "Its own update failed")} ${esc(a.ERROR)}</p>` : ""}</div>
			<div class="scroll"><table><thead><tr><th>Module</th><th>State</th><th class="num">Version</th><th></th></tr></thead><tbody>${mods.map((m) => `<tr><td><b>${esc(m.TITLE)}</b><span class="sub">${esc(m.SAYS)}</span></td><td>${state(m)}${m.ERROR && m.ON === "yes" ? `<span class="sub">${esc(m.ERROR)}</span>` : m.UNAVAILABLE ? `<span class="sub">${esc(m.UNAVAILABLE.charAt(0).toUpperCase() + m.UNAVAILABLE.slice(1))}.</span>` : ""}</td><td class="num">${esc(m.VERSION || "")}${m.VERSION && m.VERSION !== m.CURRENT ? `<span class="sub">current: ${esc(m.CURRENT)}</span>` : ""}</td><td><span class="actions">${m.UNAVAILABLE && m.ON !== "yes" ? "" : `<button class="btn" data-ag-mod="${esc(m.NAME)}:${m.ON === "yes" ? "off" : "on"}">${m.ON === "yes" ? "Switch off" : "Switch on"}</button>`}</span></td></tr>`).join("")}</tbody></table></div>
			<div class="body"><form class="field" id="md-ag-do"><label class="sr" for="md-ag-pw">Your password</label><input id="md-ag-pw" type="password" placeholder="Your password, to switch a module" autocomplete="current-password"></form>
				<details class="numbers"><summary>Set it up again, or take it off</summary><p class="note">Setting it up again is only needed if the agent was removed on the PC itself.</p>${setup}<p class="actions"><button class="btn" data-ag-remove>Take the agent off this PC</button></p></details></div>`;
		wire();
		$("#md-ag-do").onsubmit = (e) => e.preventDefault();
		box.querySelectorAll("[data-ag-mod]").forEach((b) => (b.onclick = async () => {
			b.disabled = true;
			if (await ask("-module", { value: b.dataset.agMod, password: $("#md-ag-pw").value })) showAgent(x); else b.disabled = false;
		}));
		box.querySelector("[data-ag-remove]").onclick = async (e) => {
			if (!confirm(`Take the agent and its modules off ${x.NAME}?`)) return;
			e.target.disabled = true;
			if (await ask("-remove")) showAgent(x); else e.target.disabled = false;
		};
	}
	async function showUpdates(x) {
		const box = $("#md-upd");
		const ask = async (what, more = {}) => act({ action: "mdm-updates" + what, user: x.USER, id: x.ID, ...more });
		let u = null;
		try {
			const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-updates", user: x.USER, id: x.ID }) });
			u = await r.json();
		} catch (e) { u = { error: "The updates could not be read." }; }
		if (!box.isConnected) return;
		if (!u.UPDATES) { box.innerHTML = `<p class="empty">${esc(u.error || "The updates could not be read.")}</p>`; return; }
		u = u.UPDATES;
		if (u.ON !== "yes" || u.LEAVING) {
			box.innerHTML = `<div class="body">${u.LEAVING ? `<p>The updater takes itself off this PC at its next call.</p>` : `<p>This PC does not take program updates from here yet. Setting it up puts a small updater on it, which runs as Windows itself. It can only update programs the PC already has, to versions in Microsoft's public catalog. It needs PowerShell 7.</p>`}
				<form class="field" id="md-upd-new"><label class="sr" for="md-upd-pass">Your password</label><input id="md-upd-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn primary" type="submit">Set this PC up</button></form><div id="md-upd-code" aria-live="polite"></div></div>`;
			$("#md-upd-new").onsubmit = async (e) => {
				e.preventDefault();
				const r = await ask("-code", { password: $("#md-upd-pass").value });
				if (!r) return;
				$("#md-upd-pass").value = "";
				$("#md-upd-code").innerHTML = `<p>On ${esc(x.NAME)}, open PowerShell as an administrator and run this within ${esc(r.UPDATES.MINUTES)} minutes. It works once, on this PC only.</p><pre class="cmd" tabindex="0">irm "${esc(location.origin)}/device-check/?script=updates&amp;code=${esc(r.UPDATES.CODE)}" | iex</pre>`;
			};
			return;
		}
		const list = u.UPDATES || [], can = (p) => ["ready", "waits", "held", "off", "failed", "never"].includes(p.STATE), some = list.filter((p) => can(p) && p.STATE !== "never");
		const late = u.SEEN && Date.now() / 1000 - u.SEEN > 3 * 86400;
		box.innerHTML = `<div class="body"><p>${u.SEEN ? `${late ? pill("warn", "warn", "Not heard of lately") + " " : ""}It last called ${esc(stamp(u.SEEN))}, and calls every hour while it is on.` : "Set up. Its first call has not come yet."} ${u.PROGRAMS === "on" ? (u.RING === "test" ? "It is in the test ring: updates go in as soon as they are out." : "Updates go in once they have waited, like everyone's.") : `Updates by themselves are off (<a href="#mdm/updates">Updates</a>): only what you ask for goes in.`} It sees what is installed for everyone on the PC, not what one person installed for themselves.</p>${u.ERROR ? `<p>${pill("bad", "ban", "It could not read its programs")} ${esc(u.ERROR)}</p>` : ""}</div>
			${list.length ? `<div class="scroll"><table><thead><tr><th>Program</th><th>Has</th><th>Update</th><th>When</th><th></th></tr></thead><tbody>${list.map((p) => `<tr><td><b>${esc(p.NAME)}</b><span class="sub mono">${esc(p.PACKAGE)}</span></td><td class="mono">${esc(p.HAVE)}</td><td class="mono">${esc(p.VERSION)}${p.VERSION !== p.NEWEST ? `<span class="sub">${esc(p.NEWEST)} is out and still waits</span>` : ""}</td><td>${(UPD[p.STATE] || (() => ""))(p)}</td><td><p class="actions">${can(p) ? `<button class="btn" data-upd="-order" data-value="${esc(p.PACKAGE)}" aria-label="Update ${esc(p.NAME)} now">Update now</button>` : ""}${p.STATE === "ordered" ? `<button class="btn" data-upd="-cancel" data-value="${esc(p.PACKAGE)}" aria-label="Take back the update of ${esc(p.NAME)}">Take back</button>` : ""}${p.STATE === "never" ? `<button class="btn" data-upd="-allow" data-value="${esc(p.PACKAGE)}" aria-label="Update ${esc(p.NAME)} again">Stop leaving alone</button>` : can(p) ? `<button class="btn" data-upd="-never" data-value="${esc(p.PACKAGE)}" aria-label="Leave ${esc(p.NAME)} alone on every PC">Leave alone</button>` : ""}</p></td></tr>`).join("")}</tbody></table></div>` : u.SEEN ? `<p class="empty"><b>Nothing to update.</b>Every program it can see is at the newest version it knows of.</p>` : ""}
			<div class="body"><p class="actions">${some.length > 1 ? `<button class="btn primary" data-upd="-order" data-value="all" data-sure="Yes, all ${num(some.length)} now">Update all ${num(some.length)} now</button>` : ""}<button class="btn" data-upd="-remove" data-sure="Yes, take it off">Take the updater off</button></p>${list.length ? `<p class="note">Update now goes in even while someone is using the PC, and may close the program.</p>` : ""}</div>
			${(u.RUNS || []).length ? `<div class="scroll"><table><thead><tr><th>When</th><th>Program</th><th>From, to</th><th>Result</th><th>By</th></tr></thead><tbody>${u.RUNS.map(updRun).join("")}</tbody></table></div>` : ""}`;
		box.onclick = async (e) => {
			const b = e.target.closest("[data-upd]");
			if (!b) return;
			if (b.dataset.sure && b.dataset.armed !== "1") { b.dataset.armed = "1"; b.textContent = b.dataset.sure; return; }
			b.disabled = true;
			if (await ask(b.dataset.upd, { value: b.dataset.value || "" })) showUpdates(x); else b.disabled = false;
		};
	}
	const updRun = (r) => `<tr><td class="when">${esc(stamp(r.DONE || r.SENT))}</td><td>${esc(r.NAME)}</td><td class="mono">${esc(r.WAS)}<span class="sub">to ${esc(r.VERSION)}</span></td><td>${!r.DONE ? pill("warn", "warn", "Going in now") : r.OK === "yes" ? pill("good", "ok", r.REBOOT ? "In, after a restart" : "Updated") : pill("bad", "ban", "Failed") + `<span class="sub">${esc([r.STATUS, r.CODE].filter(Boolean).join(", "))}</span>`}</td><td>${esc(r.BY)}</td></tr>`;
	/* remote desktop on a PC or Mac (lib/hcp_desk.py): how it stands, setting it up, opening a session */
	const DESK_WHY = {
		off: (pc) => (pc ? "Remote Desktop is turned off on it. Turn it on in Settings, System, Remote Desktop." : "Screen Sharing is turned off on it. Turn it on in System Settings, General, Sharing."),
		edition: () => "It has Windows Home, which has no Remote Desktop to connect to.",
		policy: () => "A policy on it keeps Remote Desktop off.",
		silent: (pc) => (pc ? "Remote Desktop is on, but does not answer." : "Screen Sharing does not answer."),
	};
	/* a command shell on a PC (v-list-mdm-shell; the window is hcp-shell.js): how it stands, opening
	   one, and the sessions there were, each with everything that was typed and answered */
	async function showShell(x) {
		const box = $("#md-shell");
		if (!box) return;
		const read = async (fields) => {
			try {
				const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, user: x.USER, id: x.ID, ...fields }) });
				return await r.json();
			} catch (e) { return { error: "It could not be read. Reload the page to try again." }; }
		};
		const d = await read({ action: "mdm-shell" });
		if (!box.isConnected) return;
		const s = d.SHELL;
		if (!s) { box.innerHTML = `<p class="empty">${esc(d.error || "It could not be read.")}</p>`; return; }
		const mine = box.dataset.at = String(Math.random());
		const when = (t) => esc(new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }));
		const ready = s.ON === "yes" && s.WANTED === "yes" && s.ONLINE === "yes";
		const how = s.ON !== "yes" ? pill("off", "off", "Off") + ` Remote access is off on this server. An administrator turns it on with <span class="mono">v-change-sys-mdm-remote on</span>.`
			: s.AGENT !== "yes" ? pill("off", "off", "No agent") + " The agent is not set up on this PC. Set it up under Agent first."
			: s.WANTED !== "yes" ? pill("off", "off", "Off") + " The command shell is off for this PC. Switch it on under Agent, with your password; the PC sets it up at its agent's next call, within half an hour."
			: s.ONLINE === "yes" ? pill("good", "ok", "Ready") + " The PC is connected."
			: s.SEEN ? pill("off", "off", "Not connected") + ` The PC is off, asleep or without a network. It was last here ${when(s.SEEN)}.`
			: pill("warn", "warn", "Being set up") + " The PC sets its command shell up at its agent's next call, within half an hour.";
		const took = (a) => (a.ENDED ? Math.max(1, Math.round((a.ENDED - a.STARTED) / 60)) + " min" : "open now");
		const list = s.SESSIONS || [];
		box.innerHTML = `<div class="body"><p>${how}</p>
			<form class="field" id="md-sh-open"><label class="sr" for="md-sh-pass">Your password</label><input id="md-sh-pass" type="password" placeholder="Your password" autocomplete="current-password" required${ready ? "" : " disabled"}><button class="btn primary"${ready ? "" : " disabled"}>Open a shell</button></form>
			<p class="note" style="margin-top:10px">Your password here first, then a user name and password of the PC, which Windows on the PC checks. PowerShell then runs on the PC as that account. Everything typed and answered is kept below, a bar on the PC's screen shows who is there and lets the person at it end the session, and the server's owner gets an email. A session ends after 15 minutes without anything being done, or an hour.</p></div>
			${list.length ? `<div class="body flush"><div class="scroll"><table class="usb-list"><thead><tr><th>When</th><th>Opened by</th><th>Signed in as</th><th>Lasted</th><th>Ended</th><th></th></tr></thead><tbody>${list.map((a) => `<tr><td data-t="When">${when(a.STARTED)}</td><td data-t="Opened by"><b>${esc(a.ACTOR || "an administrator")}</b><span class="sub mono">${esc(a.IP)}</span></td><td data-t="Signed in as">${esc(a.SIGNED)}<span class="sub">${a.ADMIN === "yes" ? "administrator of the PC" : "standard user"}${a.NOTICE === "yes" ? "" : ", nobody at the PC"}</span></td><td data-t="Lasted">${took(a)}<span class="sub">${esc(a.COMMANDS)} command${a.COMMANDS === 1 ? "" : "s"}</span></td><td data-t="Ended">${esc(!a.ENDED ? "" : a.WHY === "closed" ? "closed by the administrator" : a.WHY)}</td><td><button class="btn" type="button" data-sh="${esc(a.ID)}" aria-expanded="false">Transcript</button></td></tr>`).join("")}</tbody></table></div></div><div id="md-sh-text" aria-live="polite"></div>` : `<p class="empty">No session yet.</p>`}`;
		$("#md-sh-open").onsubmit = async (e) => {
			e.preventDefault();
			const b = $("#md-sh-open button"), p = $("#md-sh-pass");
			b.disabled = true;
			const r = await act({ action: "mdm-remote", user: x.USER, id: x.ID, password: p.value, mode: "shell" });
			b.disabled = false;
			if (!r || !r.REMOTE) { p.focus(); return; }
			p.value = "";
			try { (await import("/js/hcp-shell.js" + MADE)).openShell(r.REMOTE, () => showShell(x)); } catch (err) { say("The shell window could not be loaded. Reload the page and try again.", true); }
		};
		box.querySelectorAll("[data-sh]").forEach((b) => {
			b.onclick = async () => {
				const to = $("#md-sh-text"), open = b.getAttribute("aria-expanded") === "true";
				box.querySelectorAll("[data-sh]").forEach((o) => o.setAttribute("aria-expanded", "false"));
				if (open) { to.innerHTML = ""; return; }
				b.disabled = true;
				const t = (await read({ action: "mdm-shell-session", session: b.dataset.sh })).SHELL;
				b.disabled = false;
				if (!to.isConnected) return;
				if (!t) { to.innerHTML = `<div class="body"><p>The transcript could not be read.</p></div>`; return; }
				b.setAttribute("aria-expanded", "true");
				const kept = { yes: pill("good", "ok", "Unchanged") + " It is as it was when the session ended: its fingerprint is the one written to the event log, which the paper trail seals.",
					no: pill("bad", "ban", "Changed") + " It was changed after the session ended: its fingerprint is no longer the one written to the event log.",
					open: pill("warn", "warn", "Open now") + " The session is still open.", gone: pill("bad", "ban", "Gone") + " The transcript is no longer on the server." }[t.INTACT] || "";
				to.innerHTML = `<div class="body"><p>${kept}</p>${t.INTACT === "gone" ? "" : `<pre class="psh-kept" tabindex="0" aria-label="Transcript of session ${esc(t.SESSION.ID)}">${esc(t.TEXT)}</pre>`}${t.CUT === "yes" ? `<p class="note">Only its beginning is shown. All of it is on the server: <span class="mono">v-list-mdm-shell ${esc(x.USER)} session ${esc(t.SESSION.ID)}</span></p>` : ""}${t.SESSION.SHA256 ? `<p class="note">SHA-256 <span class="mono">${esc(t.SESSION.SHA256)}</span></p>` : ""}</div>`;
				to.scrollIntoView({ block: "nearest" });
			};
		});
		// told as it happens: set up, connected (not while a transcript is read or a password typed)
		if (s.ON === "yes" && s.WANTED === "yes" && !ready) setTimeout(() => { if (box.isConnected && box.dataset.at === mine && !document.hidden && !$("#md-sh-pass").value) showShell(x); }, 15000);
	}
	async function showDesk(x, d, code, again) {
		const box = $("#md-desk");
		if (!box) return;
		const pc = x.PLATFORM === "windows", it = pc ? "PC" : "Mac";
		const ask = (what, more = {}) => act({ action: "mdm-desktop" + what, user: x.USER, id: x.ID, ...more });
		const look = async () => {
			try {
				const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-desktop", user: x.USER, id: x.ID }) });
				return await r.json();
			} catch (e) { return { error: "How it stands could not be read. Reload the page to try again." }; }
		};
		// someone who types here is not interrupted: what is there stays, and is looked at again later
		const typing = () => { const a = document.activeElement; return a && a.tagName === "INPUT" && a.value && box.contains(a); };
		if (!d) {
			d = await look();
			if (!box.isConnected || typing()) return;
			if (!d.DESKTOP) { box.innerHTML = `<p class="empty">${esc(d.error || "How it stands could not be read.")}</p>`; return; }
			d = d.DESKTOP;
		}
		// told as it happens: set up, connected, turned on
		const how = (d) => JSON.stringify([d.SETUP, d.ONLINE, d.READY, d.WHY, d.LEAVING, d.SHARE, d.SINCE]), words = how(d);
		const follow = async () => {
			for (let i = 0; i < 300 && box.isConnected; i++) {
				await new Promise((r) => setTimeout(r, i < 100 ? 4000 : 15000));
				if (!box.isConnected || box.dataset.at !== mine) return;
				if (document.hidden || !box.offsetParent) continue;	// nobody is looking at it
				const n = (await look()).DESKTOP;
				if (box.dataset.at !== mine) return;
				if (n && how(n) !== words && !typing()) {
					// (being set up again: its new helper is there when it was set up later than the one before)
					const still = again && n.SINCE === again;
					showDesk(x, n, !still && n.SETUP === "yes" && n.ONLINE === "yes" ? null : code, still ? again : 0);
					return;
				}
			}
		};
		const mine = box.dataset.at = String(Math.random());
		if (d.ON !== "yes") {
			box.innerHTML = `<div class="body"><p>${pill("off", "off", "Off")} Remote access is off on this server. An administrator turns it on with <span class="mono">v-change-sys-mdm-remote on</span>.</p></div>`;
			return;
		}
		if (d.SETUP !== "yes" || d.LEAVING || again) {
			box.innerHTML = `<div class="body">${d.LEAVING ? `<p>The helper takes itself off this ${it} as soon as it is connected.</p>` : again ? `<p>The helper on this ${it} is replaced by the newest one.${pc ? " It can share the screen while the person at the PC goes on working." : ""}</p>` : `<p>See and use this ${it}'s screen from here, wherever it is. ${pc ? "Share its screen with the person who is working on it, or use Windows' own Remote Desktop." : "It uses the Mac's own Screen Sharing."} The ${it} asks for a user name and password of the ${it} each time.</p>
				<p>Setting it up puts a small helper on the ${it}, which keeps a connection to this server open. No port has to be opened on its network.${pc ? " If Remote Desktop is off, it is turned on. On Windows Home only the screen can be shared." : " Screen Sharing is turned on by hand, in System Settings, General, Sharing."}</p>`}
				<form class="field" id="md-desk-new"><label class="sr" for="md-desk-pass">Your password</label><input id="md-desk-pass" type="password" placeholder="Your password" autocomplete="current-password" required><button class="btn primary">Set this ${it} up${again ? " again" : ""}</button>${again ? `<button class="btn" type="button" id="md-desk-back">Cancel</button>` : ""}</form><div id="md-desk-code" aria-live="polite">${code || ""}</div></div>`;
			$("#md-desk-new").onsubmit = async (e) => {
				e.preventDefault();
				const r = await ask("-code", { password: $("#md-desk-pass").value });
				if (!r) return;
				$("#md-desk-pass").value = "";
				const url = `${esc(location.origin)}/device-check/?script=desktop${pc ? "" : "-mac"}&amp;code=${esc(r.DESKTOP.CODE)}`;
				$("#md-desk-code").innerHTML = code = `<p>On ${esc(x.NAME)}, open ${pc ? "PowerShell as an administrator" : "Terminal, as an administrator of the Mac,"} and run this within ${esc(r.DESKTOP.MINUTES)} minutes. It works once, on this ${it} only.${pc ? "" : " It asks for the Mac's password."}</p><pre class="cmd" tabindex="0">${pc ? `irm "${url}" | iex` : `curl -fsSL "${url}" | sudo perl -`}</pre>`;
			};
			if (again) $("#md-desk-back").onclick = () => showDesk(x);
			follow();
			return;
		}
		const up = d.ONLINE === "yes", ready = up && d.READY === "yes", share = up && d.SHARE === "yes";
		const go = (what, on, first, text) => `<button class="btn${first ? " primary" : ""}" value="${what}"${on ? "" : " disabled"}>${text}</button>`;
		box.innerHTML = `<div class="body"><p>${ready || share ? pill("good", "ok", "Ready") + ` The ${it} is connected.${ready ? "" : " " + esc((DESK_WHY[d.WHY] || (() => ""))(pc))}` : up ? pill("warn", "warn", "Can't be controlled now") + " " + esc((DESK_WHY[d.WHY] || (() => ""))(pc)) : pill("off", "off", "Not connected") + ` ${d.SEEN ? `Last heard of ${esc(stamp(d.SEEN))}. ` : ""}It may be off, asleep or without a network.`}</p>
			<form class="field" id="md-desk-open"><label class="sr" for="md-desk-pass">Your password</label><input id="md-desk-pass" type="password" placeholder="Your password" autocomplete="current-password" required${ready || share ? "" : " disabled"}>${!pc ? go("desk", ready, true, "Open a session") : share ? go("share", true, true, "Share the screen") + go("desk", ready, false, "Remote Desktop") : go("desk", ready, true, "Remote Desktop") + go("share", false, false, "Share the screen")}</form>
			${pc && up && d.SHARE !== "yes" ? `<p style="margin-top:10px">${d.SHARE === "old" ? "The helper on this PC is from before its screen could be shared." : "The part that shares the screen is missing on this PC."} Set it up again to share the screen.</p>` : pc && up && d.NEWER === "yes" ? `<p style="margin-top:10px">With the helper it has now, videos on its screen stutter or lag behind, above all on a phone. Set it up again and they play smoothly.</p>` : ""}
			${pc ? `<dl class="desk-ways"><dt>Share the screen</dt><dd>The person at the PC goes on working, and you both see and use the same screen, without its sound. Nobody is signed out. A bar on it shows your name and lets them end it. The lock screen and questions for an administrator can't be shared, and programs that run as administrator don't take your mouse and keys.</dd><dt>Remote Desktop</dt><dd>The PC to yourself, lock screen and administrator questions included. Windows locks the PC's own screen while you are connected.</dd></dl>` : ""}
			<p class="note" style="margin-top:10px">Your password here first, then a user name and password of the ${it}. ${pc ? "Open it from another device, not from the PC itself." : "Whoever is at the Mac sees what you do."} A session is written to the ${it}'s history, and ends after 15 minutes without anything being done, or an hour. The picture passes through this server and is not saved.</p>
			<p class="actions" style="margin-top:14px"><button class="btn" id="md-desk-again">Set it up again</button> <button class="btn" id="md-desk-off">Take the helper off</button></p></div>`;
		$("#md-desk-open").onsubmit = async (e) => {
			e.preventDefault();
			const b = e.submitter || $("#md-desk-open button"), p = $("#md-desk-pass");
			b.disabled = true;
			const r = await act({ action: "mdm-remote", user: x.USER, id: x.ID, password: p.value, ...(b.value === "share" ? { mode: "share" } : {}) });
			b.disabled = false;
			if (!r || !r.REMOTE) { p.focus(); return; }
			p.value = "";
			try { (await import("/js/hcp-desk.js" + MADE)).openDesk(r.REMOTE, () => showDesk(x)); } catch (err) { say("The session window could not be loaded. Reload the page and try again.", true); }
		};
		$("#md-desk-again").onclick = () => { showDesk(x, d, "", d.SINCE || 1).then(() => $("#md-desk-pass").focus()); };
		$("#md-desk-off").onclick = async (e) => {
			const b = e.currentTarget;
			if (b.dataset.armed !== "1") { b.dataset.armed = "1"; b.textContent = "Yes, take it off"; return; }
			b.disabled = true;
			if (await ask("-remove")) showDesk(x); else b.disabled = false;
		};
		follow();
	}
	/* remote control of a phone (v-add-mdm-remote-session): its screen in a window over the page,
	   video through WebCodecs, or pictures where the browser has no video decoder */
	function openRemote(r, name) {
		const box = document.createElement("div");
		box.className = "remote-view phone-view" + (matchMedia("(pointer: coarse)").matches ? " by-hand" : "");
		box.setAttribute("role", "dialog");
		box.setAttribute("aria-modal", "true");
		box.setAttribute("aria-label", "Remote control of " + name);
		const key = (k, path, says) => `<button class="rv-b" type="button" data-k="${k}"><svg viewBox="0 0 20 20" aria-hidden="true">${path}</svg><span>${says}</span></button>`;
		box.innerHTML = `<div class="remote-who"><b>${esc(name)}</b><span class="remote-state" aria-live="polite">Connecting…</span></div>
			<form class="remote-type"><label class="sr" for="rv-text">Type on the phone</label><input id="rv-text" class="text" placeholder="Type on the phone" autocomplete="off"><button class="rv-b">Send</button><button class="rv-b" type="button" data-k="backspace" aria-label="Delete one character" title="Delete one character"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7.300 5h8a1.700 1.700 0 0 1 1.700 1.700v6.600a1.700 1.700 0 0 1-1.700 1.700h-8L2.800 10zM9.500 8.200l3.600 3.600M13.100 8.200l-3.600 3.600"/></svg></button><button class="rv-b" type="button" data-k="enter">Enter</button></form>
			<div class="remote-tools" role="toolbar" aria-label="The phone's keys">${key("back", '<path d="M12.500 4.500L7 10l5.500 5.500"/>', "Back")}${key("home", '<path d="M3.500 9.300L10 3.800l6.500 5.500M5.300 8v7.200a1 1 0 0 0 1 1h7.400a1 1 0 0 0 1-1V8"/>', "Home")}${key("recents", '<rect x="6.500" y="3.500" width="7" height="13" rx="1.700"/><path d="M3.200 6v8M16.800 6v8"/>', "Apps")}${key("notifications", '<path d="M5.500 13.800V9a4.500 4.500 0 0 1 9 0v4.800l1.300 1H4.200zM8.500 17h3"/>', "Notifications")}${key("lock", '<rect x="4.500" y="8.800" width="11" height="8" rx="1.900"/><path d="M7 8.800V6.500a3 3 0 0 1 6 0v2.300"/>', "Lock screen")}</div>
			<button class="rv-b desk-end" type="button" id="rv-end"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5.200 5.200l9.600 9.600M14.800 5.200l-9.600 9.600"/></svg><span>End session</span></button>
			<div class="remote-stage"><canvas tabindex="0" aria-label="The phone's screen: click to tap, drag to swipe, hold to long-press, scroll to scroll"></canvas></div>`;
		document.body.appendChild(box);
		const cv = $("canvas", box), ctx = cv.getContext("2d"), st = $(".remote-state", box);
		const ws = new WebSocket(`wss://${location.host}/mdm/remote/view`);
		ws.binaryType = "arraybuffer";
		let dec = null, config = null, gotKey = false, closed = false, mode = "";
		const send = (m) => { if (ws.readyState === 1) ws.send(JSON.stringify(m)); };
		const close = () => {
			if (closed) return;
			closed = true;
			try { send({ in: "end" }); ws.close(); } catch (e) { /* already gone */ }
			if (dec && dec.state !== "closed") dec.close();
			box.remove();
			document.removeEventListener("keydown", onKey);
		};
		const draw = (img, w, h) => {
			if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; }
			ctx.drawImage(img, 0, 0, w, h);
		};
		// the codec name from the stream's SPS: avc1.PPCCLL
		const codecOf = (b) => {
			for (let i = 0; i + 4 < b.length; i++) {
				if (b[i] === 0 && b[i + 1] === 0 && b[i + 2] === 1 && (b[i + 3] & 0x1f) === 7) {
					const h = (n) => n.toString(16).padStart(2, "0");
					return "avc1." + h(b[i + 4]) + h(b[i + 5]) + h(b[i + 6]);
				}
			}
			return "avc1.42e01f";
		};
		const video = (kind, ts, data) => {
			if (kind === 1) {
				config = data;
				if (dec && dec.state !== "closed") dec.close();
				dec = new VideoDecoder({
					output: (f) => { draw(f, f.displayWidth, f.displayHeight); f.close(); },
					error: () => { gotKey = false; send({ in: "want", w: "key" }); },
				});
				dec.configure({ codec: codecOf(data), optimizeForLatency: true });
				gotKey = false;
				return;
			}
			if (!dec || dec.state !== "configured") return;
			if (kind === 2) {
				const both = new Uint8Array(config.length + data.length);
				both.set(config, 0);
				both.set(data, config.length);
				data = both;
				gotKey = true;
			} else if (!gotKey) return;
			// a decoder that falls behind skips ahead to the next key frame
			if (dec.decodeQueueSize > 30) { gotKey = false; send({ in: "want", w: "key" }); return; }
			dec.decode(new EncodedVideoChunk({ type: kind === 2 ? "key" : "delta", timestamp: ts, data }));
		};
		ws.onopen = () => send({ hello: "view", token: r.TOKEN });
		ws.onmessage = async (e) => {
			if (typeof e.data === "string") {
				let m = {};
				try { m = JSON.parse(e.data); } catch (err) { return; }
				if (m.ended) { st.textContent = m.ended.replace(/^./, (c) => c.toUpperCase()); closed = true; ws.close(); setTimeout(() => box.isConnected && box.remove(), 6000); return; }
				if (m.state === "waiting") {
					st.textContent = "Waiting for the phone…";
					if (!("VideoDecoder" in window)) send({ in: "want", w: "shots" });
				}
				if (m.mode) { mode = m.mode; st.textContent = m.mode === "video" ? "Live" : "Live (pictures: the phone could not start video)"; }
				if (m.note) st.textContent = m.note.replace(/^./, (c) => c.toUpperCase());
				return;
			}
			const b = new Uint8Array(e.data);
			if (b.length < 9) return;
			const kind = b[0], ts = Number(new DataView(e.data).getBigUint64(1)), data = b.subarray(9);
			if (kind === 4) {
				const bmp = await createImageBitmap(new Blob([data], { type: "image/jpeg" }));
				draw(bmp, bmp.width, bmp.height);
				bmp.close();
			} else if ("VideoDecoder" in window) {
				try { video(kind, ts, data.slice()); } catch (err) { send({ in: "want", w: "key" }); }
			}
		};
		ws.onclose = () => { if (!closed) { st.textContent = "The connection ended."; closed = true; } };
		// pointer: a click taps, a drag swipes, a hold long-presses, the wheel scrolls
		const at = (e) => {
			const rc = cv.getBoundingClientRect();
			return [Math.min(1, Math.max(0, (e.clientX - rc.left) / rc.width)), Math.min(1, Math.max(0, (e.clientY - rc.top) / rc.height))];
		};
		let down = null;
		cv.onpointerdown = (e) => { cv.setPointerCapture(e.pointerId); down = { p: at(e), t: performance.now(), px: [e.clientX, e.clientY] }; e.preventDefault(); };
		cv.onpointerup = (e) => {
			if (!down) return;
			const p = at(e), dt = performance.now() - down.t, moved = Math.hypot(e.clientX - down.px[0], e.clientY - down.px[1]);
			if (moved < 8) send(dt < 450 ? { in: "tap", x: p[0], y: p[1] } : { in: "long", x: p[0], y: p[1] });
			else send({ in: "swipe", x1: down.p[0], y1: down.p[1], x2: p[0], y2: p[1], ms: Math.max(80, Math.min(1500, Math.round(dt))) });
			down = null;
		};
		cv.onpointercancel = () => { down = null; };
		let wheelAt = 0;
		cv.onwheel = (e) => {
			e.preventDefault();
			if (performance.now() - wheelAt < 350) return;
			wheelAt = performance.now();
			const p = at(e), dy = e.deltaY > 0 ? -0.3 : 0.3;
			send({ in: "swipe", x1: p[0], y1: p[1], x2: p[0], y2: Math.min(0.98, Math.max(0.02, p[1] + dy)), ms: 250 });
		};
		box.addEventListener("click", (e) => { const k = e.target.closest("[data-k]"); if (k) { send({ in: "key", k: k.dataset.k }); cv.focus(); } });
		$(".remote-type", box).onsubmit = (e) => { e.preventDefault(); const t = $("#rv-text", box); if (t.value) send({ in: "text", t: t.value }); t.value = ""; };
		$("#rv-end", box).onclick = close;
		// typing straight into the screen, once it has the focus
		function onKey(e) {
			if (document.activeElement !== cv) { if (e.key === "Escape") close(); return; }
			if (e.key === "Backspace") send({ in: "key", k: "backspace" });
			else if (e.key === "Enter") send({ in: "key", k: "enter" });
			else if (e.key === "Escape") send({ in: "key", k: "back" });
			else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) send({ in: "text", t: e.key });
			else return;
			e.preventDefault();
		}
		document.addEventListener("keydown", onKey);
		cv.focus();
	}
	/* two records that look like one device, side by side: made one, or left as two. A is the one
	   just enrolled or looked at, B the other one with WHY they look alike and, if so, what BARs it */
	function compareDevices(user, a, b, done) {
		const [old, now] = (a.ENROLLED || 0) <= (b.ENROLLED || 0) ? [a, b] : [b, a];
		const OWN = { own: "Administrator's own", cope: "Handed out", byod: "Personal" }, LED = { windows: "Windows management", apple: "Apple management", android: "Android management", app: "The Hestia app" };
		const rows = [["Name", (x) => x.NAME], ["Model", (x) => [x.MAKER, x.MODEL].filter(Boolean).join(" ")], ["System", (x) => x.OS], ["Serial number", (x) => x.SERIAL], ["Whose it is", (x) => OWN[x.OWNERSHIP] || ""],
			["Reports through", (x) => LED[x.PROVIDER] || ""], ["Enrolled", (x) => (x.ENROLLED ? stamp(x.ENROLLED) : "")], ["Last seen", (x) => (x.LAST_SEEN ? stamp(x.LAST_SEEN) : "")]];
		const no = (x) => (x.NUMBER > 0 ? "#" + x.NUMBER : "the older one"), dlg = document.createElement("dialog");
		dlg.className = "same-device";
		dlg.setAttribute("aria-labelledby", "sd-title");
		dlg.innerHTML = `<h2 id="sd-title">Is this the same device?</h2>
			<p>They have ${esc(b.WHY.length > 1 ? b.WHY.slice(0, -1).join(", ") + " and " + b.WHY.at(-1) : b.WHY[0])}.</p>
			<div class="scroll"><table><thead><tr><th></th><th scope="col">${esc(no(old))}<span class="sub">enrolled first</span></th><th scope="col">${esc(no(now))}<span class="sub">enrolled later</span></th></tr></thead><tbody>${rows.map(([t, f]) => {
				const [p, q] = [String(f(old) || ""), String(f(now) || "")];
				return p || q ? `<tr${p === q ? ' class="alike"' : ""}><th scope="row">${t}</th><td>${esc(p || "—")}</td><td>${esc(q || "—")}</td></tr>` : "";
			}).join("")}</tbody></table></div>
			${b.BAR ? `<p class="warnline">They can't be merged yet: ${esc(b.BAR)}.</p>` : `<p class="note">Merged, it is ${esc(no(old))}: that number, its history, asset record, notes and known browsers stay. What the device reports comes from ${esc(no(now))}. This can't be undone.</p>`}
			<p class="actions">${b.BAR ? "" : `<button class="btn primary" type="button" data-sd="merge">Merge into ${esc(no(old))}</button>`}<button class="btn" type="button" data-sd="separate">They are two devices</button><button class="btn" type="button" data-sd="">Not now</button></p>`;
		document.body.appendChild(dlg);
		dlg.addEventListener("close", () => dlg.remove());
		dlg.onclick = async (e) => {
			const to = e.target.closest("[data-sd]");
			if (!to) return;
			if (!to.dataset.sd) { dlg.close(); return; }
			dlg.querySelectorAll("button").forEach((x) => { x.disabled = true; });
			const r = await act({ action: "mdm-" + to.dataset.sd, user, id: a.ID, other: b.ID });
			if (!r) { dlg.querySelectorAll("button").forEach((x) => { x.disabled = false; }); return; }
			dlg.close();
			done(r.DEVICE || null);
		};
		dlg.showModal();
	}

	/* an enrollment as it happens, under its code: told by the websocket service, or, where that is
	   off, by asking every few seconds. It ends when the device is in the list or the page is left */
	function followEnrollment(box, c, kind) {
		const token = state.token, link = (x) => `<a href="#mdm/d/${esc(x.ID)}">${x.NUMBER > 0 ? "#" + x.NUMBER + " " : ""}${esc(x.NAME)}</a>`;
		let over = false, before = "", asked = false, ws = null, timer = 0;
		const here = () => !over && box.isConnected && token === state.token;
		const stop = () => { over = true; clearTimeout(timer); if (ws && ws.readyState < 2) ws.close(); };
		const show = (s) => {
			if (!here()) { stop(); return; }
			if (!s || s.STEP === "unknown") { stop(); box.innerHTML = ""; return; }
			const at = ["waiting", "opened", "connected", "done"].indexOf(s.STEP), x = s.DEVICE, twin = s.TWIN;
			const key = JSON.stringify([s.STEP, s.HOW, x && x.ID, x && x.NAME, twin && twin.ID]);
			if (key === before) return;
			before = key;
			if (s.STEP === "expired") {
				stop();
				box.innerHTML = `<p>${pill("off", "off", "The code ran out")} No ${esc(kind)} used it in time. Make a new one.</p>`;
				return;
			}
			const end = s.STEP !== "done" || !x ? "Seeing whether you have it already"
				: s.HOW === "merged" ? `It is ${link(x)}, which you had already (${esc(s.WHY)}). It is one record, with its history`
				: s.HOW === "again" ? `It is ${link(x)}, which you had already. It keeps its record and its history`
				: s.HOW === "ask" && twin ? `It is in the list as ${link(x)}, and looks like ${link(twin)}. <button class="btn" type="button" id="md-enroll-ask">Compare them</button>`
				: `It is new: ${link(x)}`;
			const steps = [`Waiting for the ${esc(kind)}`, "The code was used", x ? `Connected: ${esc(x.NAME)}` : `The ${esc(kind)} connects`, end];
			box.innerHTML = `<ol class="live-steps">${steps.map((t, i) => `<li class="${i < at || s.STEP === "done" ? "is-done" : i === at ? "is-now" : ""}"${i === at && s.STEP !== "done" ? ' aria-current="step"' : ""}>${t}</li>`).join("")}</ol>`;
			if (s.STEP !== "done") return;
			stop();
			if (s.HOW === "ask" && twin) {
				const ask = () => compareDevices(s.USER, x, twin, (kept) => { box.innerHTML = `<p>${pill("good", "ok", kept ? "Merged" : "Enrolled")} ${kept ? `It is ${link(kept)} now, with its history.` : `${link(x)} and ${link(twin)} stay two devices.`}</p>`; });
				$("#md-enroll-ask", box).onclick = ask;
				if (!asked && !document.querySelector("dialog[open]")) { asked = true; ask(); }
			}
		};
		const poll = async () => {
			if (!here()) return;
			try {
				const r = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-enrollment", user: c.USER, value: c.LIVE }) });
				const data = await r.json();
				if (data.ENROLLMENT) show(data.ENROLLMENT);
			} catch (e) { /* asked again below */ }
			if (here()) timer = setTimeout(poll, 4000);
		};
		show({ STEP: "waiting" });
		try {
			ws = new WebSocket(`wss://${location.host}/mdm/remote/enroll`);
			let polling = false;
			const instead = () => { if (!polling && here()) { polling = true; poll(); } };
			ws.onopen = () => ws.send(JSON.stringify({ ticket: c.LIVE }));
			ws.onmessage = (e) => { const s = JSON.parse(e.data); if (s.BUSY) instead(); else show(s); };
			ws.onclose = instead;
			const left = setInterval(() => { if (!here()) { clearInterval(left); stop(); } }, 2000);
		} catch (e) { poll(); }
	}

	let toastTimer;
	function say(text, bad) {
		toast.textContent = text;
		toast.className = "toast" + (bad ? " bad" : "");
		toast.hidden = false;
		clearTimeout(toastTimer);
		toastTimer = setTimeout(() => { toast.hidden = true; }, bad ? 9000 : 4500);
	}
	const wait = (tall) => `<div class="wait" aria-hidden="true">${tall ? '<i class="tall"></i>' : ""}<i></i><i></i><i></i></div>`;
	const block = (head, body, more = "") => `<section class="block"><header>${head}</header>${more}${body}</section>`;
	/* tabs inside one item's page (a device, an address, a visitor, a website): its summary stays
	   on top and the rest shows one tab at a time. LIST: [key, label, html]; an item without html
	   is left out. The tab picked is kept (by KEY) while the page is drawn again. */
	const tabMemory = {};
	function itemTabs(key, label, list, first = "") {
		const items = list.filter((t) => t && t[2]);
		if (!items.length) return "";
		const has = (k) => items.some((t) => t[0] === k);
		const pick = has(tabMemory[key]) ? tabMemory[key] : has(first) ? first : items[0][0];
		const id = (k) => `it-${key}-${k}`.replace(/[^\w-]/g, "_");
		return `<div class="itabs" data-itabs="${esc(key)}"><div class="itab-bar" role="tablist" aria-label="${esc(label)}">${items
			.map(([k, t]) => `<button type="button" role="tab" id="${id(k)}-t" aria-controls="${id(k)}" aria-selected="${k === pick}" tabindex="${k === pick ? 0 : -1}" data-itab="${esc(k)}">${t}</button>`)
			.join("")}</div>${items.map(([k, , html]) => `<div class="itab-panel" role="tabpanel" id="${id(k)}" aria-labelledby="${id(k)}-t" tabindex="0"${k === pick ? "" : " hidden"}>${html}</div>`).join("")}</div>`;
	}
	function showItemTab(btn, focus) {
		const box = btn.closest(".itabs");
		if (!box) return;
		for (const b of box.querySelectorAll(":scope > .itab-bar > [role=tab]")) {
			const on = b === btn;
			b.setAttribute("aria-selected", String(on));
			b.tabIndex = on ? 0 : -1;
		}
		for (const p of box.querySelectorAll(":scope > .itab-panel")) p.hidden = p.id !== btn.getAttribute("aria-controls");
		tabMemory[box.dataset.itabs] = btn.dataset.itab;
		if (focus) btn.focus();
		// on a narrow screen the row of tabs scrolls: keep the one picked in sight
		const bar = btn.parentElement;
		if (btn.offsetLeft < bar.scrollLeft || btn.offsetLeft + btn.offsetWidth > bar.scrollLeft + bar.clientWidth) bar.scrollLeft = btn.offsetLeft - 16;
		// charts and maps in a tab that was hidden take their size now
		dispatchEvent(new Event("resize"));
	}
	const count = (n) => (n ? ` <span class="itab-n">${num(n)}</span>` : "");

	/* ---- hover ---- */
	let tipHtml = "", tipW = 0, tipH = 0;
	function showTip(html, x, y) {
		/* the same tip again (the pointer moved inside one bar or dot): only move it */
		if (tip.hidden || html !== tipHtml) {
			tip.innerHTML = html;
			tip.hidden = false;
			tipHtml = html;
			tipW = tip.offsetWidth;
			tipH = tip.offsetHeight;
		}
		const left = Math.max(8, Math.min(x + 14, innerWidth - tipW - 8)), top = Math.max(8, y - tipH - 12 < 8 ? y + 18 : y - tipH - 12);
		tip.style.transform = `translate(${Math.round(left)}px, ${Math.round(top)}px)`;
	}
	const hideTip = () => { tip.hidden = true; };

	/* ---- charts ---- */
	const short = (label, hourly) => {
		if (hourly) return label.slice(11, 13) + ":00";
		const d = new Date(label + "T12:00:00");
		return d.toLocaleDateString("en", { day: "numeric", month: "short" });
	};
	const long = (label, hourly) => {
		const d = new Date(hourly ? label.replace(" ", "T") + ":00" : label + "T12:00:00");
		return hourly ? d.toLocaleString("en", { weekday: "short", day: "numeric", month: "short", hour: "numeric" })
			: d.toLocaleDateString("en", { weekday: "long", day: "numeric", month: "long" });
	};
	const nice = (max) => {
		if (max <= 4) return 4;
		const p = Math.pow(10, Math.floor(Math.log10(max)));
		return [1, 1.2, 1.6, 2, 2.4, 3, 4, 5, 6, 8, 10].map((m) => m * p).find((v) => v >= max);
	};
	let clips = 0;
	/* Stacked columns: series = [[name, cssVar, values]], one axis, 2px gaps, rounded top end. */
	function columns(el, labels, series, hourly, height = 230) {
		const W = Math.max(300, el.clientWidth), H = height, L = 44, B = 24, n = labels.length, figures = (W - L) / n >= 44, T = figures ? 26 : 10;
		const totals = labels.map((_, i) => series.reduce((a, s) => a + (s[2][i] || 0), 0));
		const top = nice(Math.max(1, ...totals)), band = (W - L) / n, bw = Math.max(2, Math.min(56, band * 0.62, band - (band > 8 ? 4 : 1)));
		const y = (v) => T + (H - T - B) * (1 - v / top);
		let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(series.map((s) => s[0]).join(", "))} per ${hourly ? "hour" : "day"}">`;
		for (let g = 0; g <= 4; g++) {
			const v = (top / 4) * g;
			svg += `<line class="${g ? "gridline" : "base"}" x1="${L}" x2="${W}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${num(v)}</text>`;
		}
		const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor((W - L) / 64))));
		labels.forEach((label, i) => {
			const x = L + band * i + (band - bw) / 2;
			svg += `<rect class="col" data-i="${i}" x="${L + band * i}" y="${T}" width="${band}" height="${H - T - B}"/>`;
			let base = 0, parts = "";
			const live = series.filter((s) => s[2][i] > 0);
			live.forEach((s, k) => {
				const v = s[2][i], full = y(base) - y(base + v), next = k < live.length - 1 ? y(0) - y(live[k + 1][2][i]) : 0, h = Math.max(1.5, full - (full > 5 && next > 3 ? 2 : 0));
				parts += `<rect fill="var(${s[1]})" x="${x}" y="${y(base) - h}" width="${bw}" height="${h}"/>`;
				base += v;
			});
			/* the rounded end belongs to the whole column: its top piece can be thinner than the curve */
			if (parts) {
				const foot = y(0), head = Math.min(y(totals[i]), foot - 1.5), r = Math.min(4, bw / 2, foot - head), id = `col${++clips}`;
				svg += `<clipPath id="${id}"><path d="M${x} ${foot}V${head + r}q0 ${-r} ${r} ${-r}h${bw - 2 * r}q${r} 0 ${r} ${r}V${foot}z"/></clipPath><g class="up" style="--i:${i};transform-origin:0 ${foot}px" pointer-events="none" clip-path="url(#${id})">${parts}</g>`;
			}
			if (figures) svg += `<text class="n" x="${L + band * i + band / 2}" y="${y(totals[i]) - 8}" text-anchor="middle">${num(totals[i])}</text>`;
			if (i % every === 0) svg += `<text x="${L + band * i + band / 2}" y="${H - 6}" text-anchor="middle">${esc(short(label, hourly))}</text>`;
		});
		el.innerHTML = svg + "</svg>";
		const cols = [...el.querySelectorAll(".col")];
		let lit = -1;
		const at = (e) => {
			const box = el.querySelector("svg").getBoundingClientRect();
			const i = Math.max(0, Math.min(n - 1, Math.floor(((e.clientX - box.left) / box.width * W - L) / band)));
			if (i !== lit) {
				if (cols[lit]) cols[lit].classList.remove("on");
				cols[i].classList.add("on");
				lit = i;
			}
			showTip(`<b>${esc(long(labels[i], hourly))}</b>` + series.filter((s) => s[2][i] || series.length === 1).map((s) => `<span><i style="--c:var(${s[1]})"></i>${esc(s[0])}<em>${num(s[2][i])}</em></span>`).join("")
				+ (series.length > 1 ? `<span>Total<em>${num(totals[i])}</em></span>` : ""), e.clientX, e.clientY);
		};
		el.onpointermove = at;
		el.onpointerleave = () => { cols.forEach((c) => c.classList.remove("on")); lit = -1; hideTip(); };
	}
	/* One line over its shaded ground, a point a day, and the average as a dashed line: for one figure over time. */
	function area(el, labels, name, cssVar, values, hourly, height = 190) {
		const W = Math.max(300, el.clientWidth), H = height, L = 44, B = 24, T = 14, n = labels.length, band = (W - L) / n;
		const top = nice(Math.max(1, ...values)), y = (v) => T + (H - T - B) * (1 - v / top), x = (i) => L + band * (i + 0.5);
		const mean = values.reduce((a, b) => a + b, 0) / (n || 1), every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor((W - L) / 64))));
		let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(name)} per ${hourly ? "hour" : "day"}">`;
		for (let g = 0; g <= 4; g++) svg += `<line class="${g ? "gridline" : "base"}" x1="${L}" x2="${W}" y1="${y((top / 4) * g)}" y2="${y((top / 4) * g)}"/><text x="${L - 6}" y="${y((top / 4) * g) + 4}" text-anchor="end">${num((top / 4) * g)}</text>`;
		labels.forEach((l, i) => { if (i % every === 0) svg += `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${esc(short(l, hourly))}</text>`; });
		const line = values.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join("");
		svg += `<g style="--c:var(${cssVar})"><path class="ground" d="${line}L${x(n - 1).toFixed(1)} ${y(0)}L${x(0).toFixed(1)} ${y(0)}Z"/><path class="line" pathLength="1" d="${line}"/>${n <= 31 ? values.map((v, i) => `<circle class="point" cx="${x(i)}" cy="${y(v)}" r="3"/>`).join("") : ""}</g>
			<line class="mean" x1="${L}" x2="${W}" y1="${y(mean)}" y2="${y(mean)}"/><text class="mean-n" x="${W}" y="${y(mean) - 6}" text-anchor="end">average ${num(Math.round(mean))}</text>
			<g class="here" hidden><line y1="${T}" y2="${y(0)}"/><circle r="5" style="--c:var(${cssVar})"/></g></svg>`;
		el.innerHTML = svg;
		const here = el.querySelector(".here");
		el.onpointermove = (e) => {
			const box = el.querySelector("svg").getBoundingClientRect(), i = Math.max(0, Math.min(n - 1, Math.floor(((e.clientX - box.left) / box.width * W - L) / band)));
			here.removeAttribute("hidden");
			here.setAttribute("transform", `translate(${x(i)} 0)`);
			here.lastElementChild.setAttribute("cy", y(values[i]));
			showTip(`<b>${esc(long(labels[i], hourly))}</b><span><i style="--c:var(${cssVar})"></i>${esc(name)}<em>${num(values[i])}</em></span>`, e.clientX, e.clientY);
		};
		el.onpointerleave = () => { here.setAttribute("hidden", ""); hideTip(); };
	}
	/* a mark's own words: anything with data-tip in a chart says them under the pointer */
	const tips = (el) => {
		el.onpointermove = (e) => { const t = e.target.closest("[data-tip]"); t ? showTip(t.dataset.tip, e.clientX, e.clientY) : hideTip(); };
		el.onpointerleave = hideTip;
	};
	const share = (a, b) => (b ? Math.round((a / b) * 100) : 0);
	/* "up 12%": against the stretch before, when there is one to compare with */
	const moved = (now, was) => {
		if (!was) return "";
		const p = Math.round(((now - was) / was) * 100);
		return p ? `${p > 0 ? "up" : "down"} ${num(Math.abs(p))}%` : "unchanged";
	};
	/* How far the attacks get, as a funnel: STEPS = [{n, what, say, was, css}], each a part of the one over it.
	   A tier is as wide as its count on a log scale: 30,000 attacks and 500 addresses fit in one picture. */
	function pipeline(el, steps) {
		const W = Math.max(280, el.clientWidth), R = Math.min(118, W * (W < 340 ? 0.17 : 0.23)), cx = R + 2, th = W > 420 ? 58 : 46, gap = W > 420 ? 21 : 17, ry = R * 0.13, tx = cx + R + Math.min(26, W * 0.04);
		const first = Math.log10(steps[0].n + 1) || 1, r = (n) => R * Math.max(0.14, Math.log10(n + 1) / first), H = steps.length * (th + gap) + ry * 1.4;
		el.innerHTML = `<svg viewBox="0 0 ${W} ${H.toFixed(0)}" role="img" aria-label="${esc(steps.map((s) => `${num(s.n)} ${s.what}`).join(", "))}">${steps.map((s, i) => {
			const a = r(s.n), next = steps[i + 1] ? r(steps[i + 1].n) : a * 0.8, b = a - (a - next) * 0.75, ra = (ry * a) / R, y0 = ry + 2 + i * (th + gap), y1 = y0 + th, mid = y0 + th / 2 + 4;
			const tip = `<b>${num(s.n)} ${esc(s.what)}</b><span>${esc(s.say)}</span>${s.was === null ? "" : `<span>In ${earlier()}<em>${num(s.was)}</em></span>`}`;
			return `<g class="tier" style="--i:${i};--c:var(${s.css})" data-tip="${esc(tip)}"><path class="side" d="M${cx - a} ${y0}A${a} ${ra} 0 0 0 ${cx + a} ${y0}L${cx + b} ${y1}A${b} ${(ry * b) / R} 0 0 1 ${cx - b} ${y1}Z"/><ellipse class="lid" cx="${cx}" cy="${y0}" rx="${a}" ry="${ra}"/>
				<line class="lead" x1="${cx + (a + b) / 2 + 6}" x2="${tx - 6}" y1="${mid}" y2="${mid}"/>
				<text x="${tx}" y="${mid - 3}"><tspan class="n">${num(s.n)}</tspan><tspan class="what" dx="6">${esc(s.what)}</tspan></text><text class="say" x="${tx}" y="${mid + 14}">${esc([s.say, s.was === null ? "" : moved(s.n, s.was)].filter(Boolean).join(", "))}</text></g>`;
		}).join("")}</svg>`;
		tips(el);
	}
	/* What the attacks were after, on six axes with a log scale; the stretch before as an outline. AIMS = [[name, mitre, now, was]] */
	function radar(el, aims, compare) {
		const W = Math.max(280, el.clientWidth), small = W < 440, R = small ? Math.min(86, W * 0.25) : 112, H = R * 2 + (small ? 92 : 84), cx = W / 2, cy = H / 2, n = aims.length;
		const most = Math.max(10, ...aims.map((a) => Math.max(a[2], compare ? a[3] : 0))), edge = nice(most), far = (v) => (R * Math.log10(v + 1)) / Math.log10(edge + 1);
		const at = (i, d) => { const t = (i / n) * Math.PI * 2 - Math.PI / 2; return [cx + d * Math.cos(t), cy + d * Math.sin(t)]; };
		const shape = (of) => aims.map((a, i) => at(i, of(a, i)).map((v) => v.toFixed(1)).join(",")).join(" ");
		const rings = [...Array(7)].map((_, k) => 10 ** (k + 1)).filter((v) => far(v) < R - 9);
		let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(aims.map((a) => `${a[0]} ${num(a[2])}`).join(", "))}">`;
		svg += `<polygon class="ring edge" points="${shape(() => R)}"/>` + rings.map((v) => `<polygon class="ring" points="${shape(() => far(v))}"/>`).join("") + aims.map((_, i) => { const [x, y] = at(i, R); return `<line class="ring" x1="${cx}" y1="${cy}" x2="${x}" y2="${y}"/>`; }).join("");
		svg += `<g class="grow" style="transform-origin:${cx}px ${cy}px">${compare ? `<polygon class="was" points="${shape((a) => far(a[3]))}"/>` : ""}<polygon class="now" points="${shape((a) => far(a[2]))}"/>${aims.map((a, i) => { const [x, y] = at(i, far(a[2])); return `<circle class="knot" cx="${x}" cy="${y}" r="4"/>`; }).join("")}</g>`;
		svg += rings.map((v) => `<text class="scale" text-anchor="middle" x="${at(n - 0.5, far(v) * Math.cos(Math.PI / n))[0].toFixed(1)}" y="${(at(n - 0.5, far(v) * Math.cos(Math.PI / n))[1] + 4).toFixed(1)}">${v >= 1000 ? v / 1000 + "k" : v}</text>`).join("");
		svg += aims.map((a, i) => {
			const [x, y] = at(i, R + 12), side = Math.abs(x - cx) < 4 ? "middle" : x > cx ? "start" : "end";
			/* a name takes as many lines as the room beside the chart asks for */
			const room = side === "middle" ? 14 : Math.floor((side === "start" ? W - x : x) / 6.9), lines = [];
			for (const w of a[0].split(" ")) lines.length && (small ? `${lines.at(-1)} ${w}`.length <= room : true) ? (lines[lines.length - 1] += " " + w) : lines.push(w);
			const y0 = side === "middle" ? (y < cy ? y - 4 - lines.length * 14 : y + 12) : y - 4;
			const tip = `<b>${esc(a[0])}</b><span>${period()}<em>${num(a[2])}</em></span>${compare ? `<span>In ${earlier()}<em>${num(a[3])}</em></span>` : ""}${a[1] ? `<span>MITRE ATT&amp;CK: ${esc(a[1])}</span>` : ""}`;
			const [hx, hy] = at(i, far(a[2]));
			return `<g data-tip="${esc(tip)}"><circle class="hit" cx="${hx}" cy="${hy}" r="14"/><text x="${x}" y="${y0}" text-anchor="${side}"><tspan class="n">${num(a[2])}</tspan>${lines.map((l) => `<tspan class="what" x="${x}" dy="15">${esc(l)}</tspan>`).join("")}</text></g>`;
		}).join("");
		el.innerHTML = svg + "</svg>";
		tips(el);
	}
	/* The 24 hours as a clock, midnight at the top: a wedge's area is how many came in that hour, in the colors of what caught them. */
	function clock(el, series) {
		const S = 268, c = S / 2, r0 = 24, R = 104, sum = (h) => series.reduce((a, s) => a + s[2][h], 0), most = Math.max(1, ...[...Array(24)].map((_, h) => sum(h)));
		const far = (v) => Math.sqrt(r0 * r0 + (R * R - r0 * r0) * (v / most)), pt = (d, h) => { const t = (h / 24) * Math.PI * 2 - Math.PI / 2; return `${(c + d * Math.cos(t)).toFixed(2)} ${(c + d * Math.sin(t)).toFixed(2)}`; };
		const wedge = (a, b, h) => `M${pt(a, h + 0.05)}L${pt(b, h + 0.05)}A${b} ${b} 0 0 1 ${pt(b, h + 0.95)}L${pt(a, h + 0.95)}A${a} ${a} 0 0 0 ${pt(a, h + 0.05)}Z`;
		const two = (h) => String(h % 24).padStart(2, "0") + ":00";
		let svg = `<svg viewBox="0 0 ${S} ${S}" role="img" aria-label="Attacks by hour of the day; the numbers are in the table below"><circle class="ring edge" cx="${c}" cy="${c}" r="${R}"/><circle class="ring" cx="${c}" cy="${c}" r="${far(most / 2)}"/>`;
		for (let h = 0; h < 24; h++) {
			let base = 0, parts = "";
			for (const s of series) if (s[2][h]) { parts += `<path fill="var(${s[1]})" d="${wedge(far(base), far(base + s[2][h]), h)}"/>`; base += s[2][h]; }
			const tip = `<b>${two(h)} to ${two(h + 1)}</b>${series.filter((s) => s[2][h]).map((s) => `<span><i style="--c:var(${s[1]})"></i>${esc(s[0])}<em>${num(s[2][h])}</em></span>`).join("")}<span>Total<em>${num(base)}</em></span>`;
			svg += `<g class="hour" style="--i:${h};transform-origin:${c}px ${c}px" data-tip="${esc(tip)}"><path class="slot" d="${wedge(r0, R, h)}"/>${parts}</g>`;
		}
		svg += [[0, 0, -8, "middle"], [6, 8, 4, "start"], [12, 0, 17, "middle"], [18, -8, 4, "end"]].map(([h, dx, dy, a]) => { const [x, y] = pt(R, h).split(" ").map(Number); return `<text x="${x + dx}" y="${y + dy}" text-anchor="${a}">${two(h).slice(0, 2)}</text>`; }).join("");
		/* the scale stands over the quietest hour (not one beside 00, 06, 12 or 18): nothing is drawn that far out there */
		const quiet = [...Array(24)].map((_, h) => h).filter((h) => h % 6 && h % 6 !== 5).reduce((a, h) => (sum(h) < sum(a) ? h : a));
		el.innerHTML = svg + [[R, most], [far(most / 2), Math.round(most / 2)]].map(([d, v]) => { const [x, y] = pt(d - 1, quiet + 0.5).split(" "); return `<text class="scale" x="${x}" y="${+y + 4}" text-anchor="middle">${num(v)}</text>`; }).join("") + "</svg>";
		tips(el);
	}
	const legend = (series) => `<div class="legend">${series.map((s) => `<span><i style="--c:var(${s[1]})"></i>${esc(s[0])} <b>${num(s[2].reduce((a, b) => a + b, 0))}</b></span>`).join("")}</div>`;
	const numbers = (labels, series, hourly) => `<details class="numbers"><summary>Show the numbers</summary><div class="scroll"><table><thead><tr><th>${hourly ? "Hour" : "Day"}</th>${series.map((s) => `<th class="num">${esc(s[0])}</th>`).join("")}</tr></thead><tbody>${labels.map((l, i) => `<tr><td>${esc(long(l, hourly))}</td>${series.map((s) => `<td class="num">${num(s[2][i])}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
	function grouped(t) {
		const all = SERIES.map((s) => [s[1], s[2], t.SERIES[s[0]] || t.LABELS.map(() => 0)]), live = all.filter((s) => s[2].some(Boolean));
		return live.length ? live : all;
	}
	const rank = (rows, cssVar, empty) => {
		if (!rows.length) return `<p class="empty">${empty}</p>`;
		const max = Math.max(...rows.map((r) => r[1]));
		return `<ol class="rank">${rows.map((r) => `<li><span class="name" title="${esc(r[0])}">${r[2] || esc(r[0])}</span><span class="n">${num(r[1])}</span><span class="track"><i style="width:${(r[1] / max) * 100}%;${r[3] || cssVar ? `--c:var(${r[3] || cssVar})` : ""}"></i></span></li>`).join("")}</ol>`;
	};
	/* a row of KIND "device" is what happened to an enrolled device: it has no address, and
	   links to the device's page */
	const feed = (rows, withIp = true) => `<div class="scroll"><table><thead><tr><th>When</th>${withIp ? `<th>${rows.some((e) => e.KIND === "device") ? "Address or device" : "Address"}</th>` : ""}<th>What</th><th>Detail</th><th></th></tr></thead><tbody>${rows.map((e) => `<tr data-kind="${e.KIND === "device" ? "device" : "attack"}">
		<td class="when">${esc(e.TIME.slice(5))}</td>
		${!withIp ? "" : e.KIND === "device" ? `<td>${e.DEVICE ? `<a href="#mdm/d/${esc(e.DEVICE)}">${esc(e.NAME)}</a>` : `<a href="#mdm/policy">${esc(e.NAME)}</a>`}<span class="sub">${esc([e.USER, e.ACTOR && e.ACTOR !== e.USER ? "by " + e.ACTOR : ""].filter(Boolean).join(", "))}</span></td>` : `<td>${ipLink(e.IP)}<span class="sub">${esc([country(e.COUNTRY), e.NETWORK].filter(Boolean).join(", ").slice(0, 46))}</span></td>`}
		<td><span class="kind"><i style="--c:${colour(e.KIND)}"></i>${esc(e.WHAT)}</span>${e.SITE ? `<span class="sub"><a href="#sites/${encodeURIComponent(e.SITE)}">${esc(e.SITE)}</a></span>` : ""}</td>
		<td class="detail">${e.DETAIL ? `<span title="${esc(e.DETAIL)}">${esc(e.DETAIL)}</span>` : ""}</td>
		<td>${e.BANNED === "yes" ? pill("off", "ban", "Banned") : ""}</td></tr>`).join("")}</tbody></table></div>`;

	/* what happened to enrolled devices, one entry per account and, inside it, per device:
	   kept apart from the attacks */
	const deviceFeed = (rows) => {
		const users = new Map();
		for (const e of rows) {
			const u = e.USER || "everyone";
			if (!users.has(u)) users.set(u, new Map());
			const key = e.DEVICE || "policy:" + e.NAME;
			const devs = users.get(u);
			if (!devs.has(key)) devs.set(key, { ID: e.DEVICE, NAME: e.NAME, ROWS: [] });
			devs.get(key).ROWS.push(e);
		}
		return `<div class="dev-feed">${[...users].map(([u, devs], i) => {
			const all = [...devs.values()], n = all.reduce((a, d) => a + d.ROWS.length, 0);
			return `<details class="dev-user"${i === 0 ? " open" : ""}><summary><b>${esc(u)}</b><span class="muted">${plural(n, "event", "events")} on ${plural(all.length, "device", "devices")}, last ${esc(all[0].ROWS[0].TIME.slice(5))}</span></summary>
				${all.map((d) => `<div class="dev-one"><h3 class="sub-h">${d.ID ? `<a href="#mdm/d/${esc(d.ID)}">${esc(d.NAME)}</a>` : `<a href="#mdm/policy">${esc(d.NAME)}</a>`}</h3><ol class="dev-rows">${d.ROWS.map((e) => `<li><span class="when">${esc(e.TIME.slice(5))}</span><span>${esc(e.DETAIL || e.WHAT)}${e.ACTOR && e.ACTOR !== e.USER ? ` <span class="muted">by ${esc(e.ACTOR)}</span>` : ""}</span></li>`).join("")}</ol></div>`).join("")}</details>`;
		}).join("")}</div>`;
	};
	/* the overview's Latest: attacks, and device activity in a tab of its own */
	const latestBlock = (rows) => {
		const attacks = rows.filter((e) => e.KIND !== "device"), devices = rows.filter((e) => e.KIND === "device");
		const quiet = `<p class="empty"><b>Quiet.</b>Nothing was recorded in ${period()}. Pick a longer period above to look further back.</p>`;
		if (!devices.length) return block(`<h2>Latest</h2><p>newest first</p>`, attacks.length ? `<div class="body flush">${feed(attacks)}</div>` : quiet);
		return block(`<h2>Latest</h2><p>newest first</p>`, itemTabs("latest", "Latest", [
			["attacks", "Attacks" + count(attacks.length), attacks.length ? `<div class="body flush">${feed(attacks)}</div>` : quiet],
			["devices", "Device activity" + count(devices.length), `<div class="body">${deviceFeed(devices)}</div>`],
		]));
	};

	/* ---- the threat map ---- */
	let landShape = null, mapSeen = null;
	const land = () => (landShape = landShape || get("land").catch((e) => { landShape = null; throw e; }));
	/* what caught most of a place's attacks: the place's color */
	const lead = (p) => SERIES.reduce((a, s) => (by(p, s) && by(p, s) >= by(p, a) ? s : a))[2];
	const placeName = (p) => [p.CITY, p.COUNTRY && p.COUNTRY !== "unknown" ? country(p.COUNTRY) : ""].filter(Boolean).join(", ");
	/* Every place attacks came from, an arc from the busiest ones to this server. */
	function worldMap(el, m, shape) {
		const s = m.SERVER && typeof m.SERVER.X === "number" ? m.SERVER : null;
		const pts = m.POINTS.map((p, i) => ({ ...p, i, r: Math.round(Math.min(7.5, 1.6 + Math.sqrt(p.EVENTS) * 0.45) * 10) / 10, k: lead(p) }));
		const arc = (p) => {
			if (!s) return "";
			const d = Math.hypot(s.X - p.X, s.Y - p.Y);
			return d > 4 ? `M${p.X} ${p.Y}Q${((p.X + s.X) / 2).toFixed(1)} ${((p.Y + s.Y) / 2 - d * 0.32).toFixed(1)} ${s.X} ${s.Y}` : "";
		};
		const css = (k) => `var(${k})`;
		let svg = `<svg viewBox="0 0 ${shape.W} ${shape.H}" role="img" aria-label="${esc(`World map: attacks in ${period()} from ${plural(m.PLACES, "place", "places")} in ${plural(m.COUNTRIES, "country", "countries")}`)}"><defs><pattern id="map-grid" width="25" height="25" patternUnits="userSpaceOnUse"><path class="gridline" d="M25 0H0V25"/></pattern></defs><rect width="100%" height="100%" fill="url(#map-grid)"/><path class="land" d="${shape.LAND}"/>`;
		svg += `<g aria-hidden="true">` + pts.slice(0, 80).map((p) => { const d = arc(p); return d ? `<path class="trail" style="--c:${css(p.k)}" d="${d}"/>` : ""; }).join("");
		svg += pts.slice(0, 24).map((p, n) => { const d = arc(p); return d ? `<path class="shot" pathLength="1" style="--c:${css(p.k)};animation-delay:${(n * 0.37) % 4.8}s" d="${d}"/>` : ""; }).join("") + `</g>`;
		svg += pts.map((p) => `<g class="pt" data-i="${p.i}"><circle class="dot" style="--c:${css(p.k)}" cx="${p.X}" cy="${p.Y}" r="${p.r}"/><circle class="hit" cx="${p.X}" cy="${p.Y}" r="${Math.max(7, p.r + 3)}"/></g>`).join("");
		if (s) svg += `<g class="srv" transform="translate(${s.X} ${s.Y})"><circle class="srv-glow" r="14"/><circle class="srv-ring" r="6"/><circle class="srv-dot" r="3"/></g>`;
		el.innerHTML = svg + "</svg>";
		el.classList.add("radar");
		const svgEl = el.querySelector("svg");
		let lit = -1, litTip = "";
		const clear = () => { el.querySelectorAll(".pt.on").forEach((x) => x.classList.remove("on")); lit = -1; hideTip(); };
		/* the place under the pointer, by geometry: of the dots near enough, the one whose edge is nearest (a small dot's reach must not hide the big one under it) */
		const under = (e) => {
			const ctm = svgEl.getScreenCTM();
			if (!ctm) return null;
			const q = new DOMPoint(e.clientX, e.clientY).matrixTransform(ctm.inverse());
			let best = null, score = Infinity;
			for (const p of pts) {
				const d = Math.hypot(p.X - q.x, p.Y - q.y);
				if (d <= Math.max(7, p.r + 3) && d - p.r < score) { score = d - p.r; best = p; }
			}
			return best;
		};
		const over = (e) => {
			const hit = under(e);
			if (!hit) { if (lit !== -1) clear(); return false; }
			/* still on the same dot: the tip only follows the pointer */
			if (hit.i === lit) { showTip(litTip, e.clientX, e.clientY); return true; }
			el.querySelectorAll(".pt.on").forEach((x) => x.classList.remove("on"));
			const p = m.POINTS[hit.i];
			el.querySelector(`.pt[data-i="${hit.i}"]`).classList.add("on");
			lit = hit.i;
			litTip = `<b>${esc(placeName(p) || "Unknown place")}</b>`
				+ `<span>${plural(p.EVENTS, "attack", "attacks")} from ${plural(p.ADDRESSES, "address", "addresses")}${p.BANNED ? `, ${num(p.BANNED)} banned now` : ""}</span>`
				+ tipOf(p)
				+ (p.NETWORK ? `<span>${esc(p.NETWORK.slice(0, 44))}</span>` : "") + `<span>last ${esc(p.LAST.slice(5))}</span>`;
			showTip(litTip, e.clientX, e.clientY);
			return true;
		};
		el.onpointermove = (e) => { if (e.pointerType === "mouse") over(e); };
		el.onpointerleave = (e) => { if (e.pointerType === "mouse") clear(); };
		/* a finger: the tip stays after it lifts, until the next tap elsewhere or a scroll */
		el.onpointerdown = (e) => {
			const shown = over(e);
			if (e.pointerType === "mouse" || !shown) return;
			const off = (ev) => {
				if (ev.type === "pointerdown" && el.contains(ev.target)) return;
				clear();
				document.removeEventListener("pointerdown", off, true);
				removeEventListener("scroll", off, true);
			};
			setTimeout(() => { document.addEventListener("pointerdown", off, true); addEventListener("scroll", off, true); });
		};
		/* the moving arcs repaint the map on every frame: they rest while it is scrolled out of view */
		if (mapSeen) mapSeen.disconnect();
		mapSeen = "IntersectionObserver" in window ? new IntersectionObserver((seen) => el.classList.toggle("resting", !seen[seen.length - 1].isIntersecting)) : null;
		if (mapSeen) mapSeen.observe(el);
	}
	/* The map as a block: its skeleton at once, the map when its data is there. */
	const mapBlock = (more) => block(`<h2>Threat map</h2><p>where attacks came from, ${period()}</p>${more ? `<a class="end" href="#sources">Countries and networks</a>` : ""}`, `<div class="map" id="c-map">${wait(true)}</div>`, `<div class="legend" id="map-key"></div>`);
	async function fillMap(mine) {
		let m, shape;
		try { [m, shape] = await Promise.all([get("world"), land()]); } catch (err) {
			if (mine === state.token && $("#c-map")) $("#c-map").innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`;
			return;
		}
		const el = $("#c-map");
		if (mine !== state.token || !el) return;
		if (!m.POINTS.length) {
			el.innerHTML = `<p class="empty"><b>Nothing to place.</b>${m.EVENTS ? "None of the addresses in this period has a known place." : `Nothing was recorded in ${period()}.`}</p>`;
			return;
		}
		const kinds = caughtBy(m.POINTS).map((r) => r[0]);
		$("#map-key").innerHTML = keyOf(m.POINTS)
			+ (m.SERVER && m.SERVER.CITY ? `<span><i class="srv-key"></i>This server, ${esc(m.SERVER.CITY)}</span>` : m.SERVER && "X" in m.SERVER ? `<span><i class="srv-key"></i>This server</span>` : "");
		worldMap(el, m, shape);
		const rest = m.EVENTS - m.LOCATED, hidden = m.PLACES - m.POINTS.length;
		el.parentNode.querySelectorAll(".map-note, details.numbers").forEach((n) => n.remove());
		el.insertAdjacentHTML("afterend", `<p class="note map-note">A dot is a place, sized by its attacks and coloured by what caught most of them; lines run from the busiest places to this server. A place is where an address is registered (GeoLite2), not who is behind it.${rest > 0 ? ` ${plural(rest, "attack", "attacks")} had no known place.` : ""}${hidden > 0 ? ` The ${num(hidden)} quietest places are not drawn.` : ""}</p>`
			+ `<details class="numbers"><summary>Show the ${plural(m.POINTS.length, "place", "places")}</summary><div class="scroll map-table"><table><thead><tr><th>Place</th><th class="num">Attacks</th><th class="num">Addresses</th><th class="num">Banned now</th>${kinds.map((s) => `<th class="num">${s[1]}</th>`).join("")}<th>Network</th><th>Last seen</th></tr></thead><tbody>${m.POINTS.map((p) => `<tr><td>${esc(placeName(p) || "Unknown place")}</td><td class="num">${num(p.EVENTS)}</td><td class="num">${num(p.ADDRESSES)}</td><td class="num">${num(p.BANNED)}</td>${kinds.map((s) => `<td class="num">${num(by(p, s))}</td>`).join("")}<td>${esc(p.NETWORK)}</td><td class="when">${esc(p.LAST)}</td></tr>`).join("")}</tbody></table></div></details>`);
	}

	/* ---- the parts the panel's Security tab also shows ---- */
	const PANEL = document.body.dataset.panel || "";
	const panelLink = (section, text) => `<a class="end" href="${esc(PANEL)}/list/crowdsec/?section=${section}">${text}</a>`;
	const day = (ts) => (ts ? new Date(ts * 1000).toLocaleDateString("en", { day: "numeric", month: "short" }) : "");
	/* a CrowdSec scenario in plain words */
	const ATTACK_NAMES = [["user-enum", "SSH user enumeration"], ["ssh-slow-bf", "SSH slow brute force"], ["ssh-time-based-bf", "SSH brute force"], ["ssh-bf", "SSH brute force"], ["ssh-cve", "SSH exploit attempt"],
		["http-probing", "Web probing"], ["http-crawl-non_statics", "Aggressive crawling"], ["http-bad-user-agent", "Bad web client"], ["http-sensitive-files", "Sensitive file scan"], ["http-path-traversal", "Path traversal attempt"],
		["http-sqli", "SQL injection attempt"], ["http-xss", "Cross-site scripting attempt"], ["http-backdoors", "Backdoor scan"], ["http-admin-interface", "Admin page probing"], ["http-wordpress", "WordPress scan"], ["wordpress", "WordPress scan"],
		["http-generic-bf", "Web login brute force"], ["http-open-proxy", "Open proxy probing"], ["http-technology-probing", "Technology fingerprinting"], ["http-dos", "Web flood"], ["http-bf", "Web login brute force"], ["http-cve", "Exploit attempt"],
		["postfix-spam", "Mail spam attempt"], ["postfix", "Mail login brute force"], ["dovecot", "Mail login brute force"], ["exim", "Mail login brute force"], ["smb-bf", "SMB brute force"], ["mysql-bf", "MySQL brute force"],
		["ftp-bf", "FTP brute force"], ["vsftpd", "FTP brute force"], ["hestia", "Control panel brute force"], ["jmap", "Webmail login brute force"], ["port-scan", "Port scan"]];
	const attack = (scenario) => {
		const s = String(scenario || "").toLowerCase().replace(/^[^/]*\//, "");
		const cve = /(cve-\d{4}-\d+)/.exec(s);
		if (cve) return `Exploit attempt (${cve[1].toUpperCase()})`;
		const hit = ATTACK_NAMES.find((a) => s.includes(a[0]));
		if (hit) return hit[1];
		const plain = s.replace(/[-_]+/g, " ").replace(/^http /, "web ").trim();
		return plain ? plain[0].toUpperCase() + plain.slice(1) : "Unknown";
	};
	const attacks = (list) => [...new Set((Array.isArray(list) ? list : []).map(attack))].slice(0, 4).join(", ");
	/* why a ban was made: a trap of this kit, by hand, or a CrowdSec scenario */
	const TRAP_REASONS = { "ssh-decoy": "Decoy SSH", "web-decoy": "Decoy web path", bait: "Bait credentials", tripwire: "Tripwire port", "panel-decoy": "Decoy panel login", "mail-trap": "Mail trap", repeat: "Repeat offender" };
	const reason = (r) => {
		const s = String(r || "");
		const t = /^hestia\/(.+)$/.exec(s);
		if (t) return TRAP_REASONS[t[1]] || TRAP_REASONS[Object.keys(TRAP_REASONS).find((k) => t[1].includes(k))] || t[1].replace(/[-_]+/g, " ");
		if (/repeat/i.test(s)) return "Repeat offender";
		const l = /^blocklist:([^#]+)/.exec(s);
		if (l) return `Blocklist ${l[1]}`;
		if (!s.includes("/")) return s || "Unknown";
		return attack(s);
	};
	const CF_NAMES = { firewallManaged: "Managed rules (WAF)", firewallCustom: "Your custom rules", botFight: "Bot Fight Mode", botManagement: "Bot management", bic: "Browser Integrity Check", linkMaze: "AI Labyrinth",
		securitylevel: "Security level", ratelimit: "Rate limiting", firewallrules: "Firewall rules", l7ddos: "DDoS protection", hot: "Hotlink protection", ip: "IP access rules", country: "Country rules",
		asn: "Network rules", uaBlock: "User agent blocking", zoneLockdown: "Zone lockdown", validation: "Request validation", block: "Blocked", managed_challenge: "Challenged", challenge: "Challenged (captcha)",
		jschallenge: "Challenged (JavaScript)", link_maze_injected: "Sent into the AI Labyrinth", link_maze_visited: "Followed the AI Labyrinth", log: "Logged only", skip: "Let through by a rule", allow: "Allowed",
		challenge_solved: "Challenge solved", challenge_failed: "Challenge failed" };
	/* an address with where it is from under it */
	const who = (r) => `${ipLink(r.IP)}<span class="sub">${esc([country(r.COUNTRY), r.NETWORK].filter((x) => x && x !== "Unknown").join(", ").slice(0, 46))}</span>`;
	/* a table whose rows past the first few wait behind a button */
	const rows = (head, cells, show = 8) => {
		if (!cells.length) return `<p class="empty"><b>Nothing in ${period()}.</b></p>`;
		return `<div class="scroll"><table><thead><tr>${head.map((h) => `<th${h[1] ? ' class="num"' : ""}>${h[0]}</th>`).join("")}</tr></thead><tbody>${cells.map((c, i) => `<tr${i >= show ? ' class="extra" hidden' : ""}>${c}</tr>`).join("")}</tbody></table></div>`
			+ (cells.length > show ? `<p class="more"><button type="button" class="btn" data-more="${cells.length - show}">Show ${num(cells.length - show)} more</button></p>` : "");
	};
	/* names with how often each came up; the ones built from this server's own names stand out */
	const tags = (map, ours = []) => {
		const e = Object.entries(map && typeof map === "object" ? map : {});
		if (!e.length) return `<p class="note">Nothing in ${period()}.</p>`;
		return `<ul class="tags">${e.map(([k, n]) => `<li${ours.includes(k) ? ' class="ours" title="Built from a name of this server"' : ""}>${esc(k)}<b>${num(n)}</b></li>`).join("")}</ul>`;
	};
	main.addEventListener("click", (e) => {
		const b = e.target.closest("[data-more]");
		if (!b) return;
		const box = b.closest(".block") || main;
		const first = box.querySelector("tr.extra[hidden]");
		box.querySelectorAll("tr.extra[hidden]").forEach((tr) => (tr.hidden = false));
		b.parentNode.remove();
		/* the first row that was hidden: reading goes on from there */
		const go = first && first.querySelector("a, button");
		if (go) go.focus();
	});

	/* ---- one address on the map, with everything the GeoIP databases say about it (as echoip shows it) ---- */
	function whereBlock(g) {
		if (!g) return "";
		if (g.PUBLIC !== "yes") return `<div class="grid">${block(`<h2>Where it is</h2>`, `<p class="empty"><b>A private address.</b>It belongs to a local network, not the internet, so it has no place or owner to look up.</p>`)}</div>`;
		const place = [g.CITY, g.REGION_CODE || g.REGION, g.COUNTRY_NAME].filter(Boolean).join(", ");
		let clock = "";
		if (g.TIME_ZONE) { try { clock = new Date().toLocaleTimeString("en", { timeZone: g.TIME_ZONE, hour: "2-digit", minute: "2-digit" }); } catch (e) { clock = ""; } }
		const facts = [
			["Place", place || "Unknown"],
			g.POSTAL ? ["Postcode", g.POSTAL] : null,
			g.CONTINENT ? ["Continent", g.CONTINENT + (g.EU === "yes" ? " (EU)" : "")] : null,
			g.REGISTERED ? ["Registered in", country(g.REGISTERED)] : null,
			g.TIME_ZONE ? ["Time zone", g.TIME_ZONE + (clock ? `, ${clock} there now` : "")] : null,
			typeof g.LAT === "number" ? ["Coordinates", `${g.LAT}, ${g.LON}${g.ACCURACY ? `, within about ${num(g.ACCURACY)} km` : ""}`] : null,
			["Network", [g.ASN, g.ASN_ORG].filter(Boolean).join(", ") || "Unknown"],
			["Hostname", g.HOSTNAME || "None (no reverse DNS)"],
			[`IPv${g.VERSION} as a number`, g.DECIMAL],
		].filter(Boolean);
		return `<div class="grid two">
			${block(`<h2>Where it is</h2><p>from the GeoLite2 databases on this server</p>`, `<div class="body"><dl class="facts">${facts.map((f) => `<div><dt>${esc(f[0])}</dt><dd${f[0] === "Hostname" || f[0].endsWith("number") ? ' class="mono"' : ""}>${esc(f[1])}</dd></div>`).join("")}</dl>
				<p class="note" style="margin-top:12px">A place is where the address is registered, not where its user sits: often a data centre or the provider's office, and for a country-level match the middle of the country.</p></div>`)}
			${block(`<h2>On the map</h2>`, typeof g.X === "number" ? `<div class="map radar pin" id="pin">${wait(true)}</div>` : `<p class="empty"><b>No place to pin.</b>The databases know the country at most.</p>`)}
		</div>`;
	}
	async function pinMap(g, mine) {
		const el = $("#pin");
		if (!el || !g || typeof g.X !== "number") return;
		let shape;
		try { shape = await land(); } catch (err) { if (mine === state.token && el.isConnected) el.innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`; return; }
		if (mine !== state.token || !el.isConnected) return;
		/* the map is 1000 wide for 360 degrees: about 111 km to a degree at the equator */
		const ring = g.ACCURACY ? Math.min(60, Math.max(4, (g.ACCURACY / 111) * (shape.W / 360))) : 0;
		const w = 260, h = Math.round(w * 0.62), x0 = Math.max(0, Math.min(shape.W - w, g.X - w / 2)), y0 = Math.max(0, Math.min(shape.H - h, g.Y - h / 2));
		el.innerHTML = `<svg viewBox="${x0.toFixed(1)} ${y0.toFixed(1)} ${w} ${h}" role="img" aria-label="${esc(`Map: ${[g.CITY, g.COUNTRY_NAME].filter(Boolean).join(", ") || "the address"}`)}"><path class="land" d="${shape.LAND}"/>${ring ? `<circle class="pin-area" cx="${g.X}" cy="${g.Y}" r="${ring.toFixed(1)}"/>` : ""}<circle class="pin-dot" cx="${g.X}" cy="${g.Y}" r="3.2"/></svg>`;
	}

	/* ---- the live US map: metro and micro areas (Census CBSA), the Census Bureau's own layout ---- */
	let usShape = null;
	const usShapes = () => (usShape = usShape || get("usmap").catch((e) => { usShape = null; throw e; }));
	/* fewer to more attacks: the stylesheet's ramp, lighter to darker on the light map and the other way on the dark one */
	const HEAT = ["--us-1", "--us-2", "--us-3", "--us-4", "--us-5", "--us-6"];
	const ago = (s) => (s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`);
	const LIVE_EVERY = 30000;
	function usMap(el, shape, opts) {
		const W = shape.W, H = shape.H;
		const byCode = {};
		const paths = shape.AREAS.map((a, i) => { byCode[a.CODE] = a; return `<path class="cbsa ${a.KIND === "Metro" ? "metro" : "micro"}" data-code="${esc(a.CODE)}" d="${a.D}"/>`; }).join("");
		el.innerHTML = `<div class="us-tools" role="toolbar" aria-label="Map">
				<button type="button" class="btn" data-z="in" aria-label="Zoom in" title="Zoom in">+</button><button type="button" class="btn" data-z="out" aria-label="Zoom out" title="Zoom out">−</button><button type="button" class="btn" data-z="home" title="Show all of the US">Reset</button>
				${opts.tip ? "" : `<label class="us-check"><input type="checkbox" data-o="dots" checked> Addresses</label><label class="us-check"><input type="checkbox" data-o="arcs" checked> Arcs to this server</label>`}<label class="us-check"><input type="checkbox" data-o="quiet"> Hide quiet areas</label>
			</div>
			<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Map of the United States by metro and micro area"><defs><pattern id="us-grid" width="20" height="20" patternUnits="userSpaceOnUse"><path class="gridline" d="M20 0H0V20"/></pattern></defs>
				<rect width="100%" height="100%" fill="url(#us-grid)"/>
				<g class="us-view"><g class="us-states-fill">${shape.STATES.map((s) => `<path d="${s.D}"/>`).join("")}</g>
				<g class="us-areas">${paths}</g>
				<g class="us-states">${shape.STATES.map((s) => `<path d="${s.D}"/>`).join("")}</g>
				<g class="us-insets">${(shape.INSETS || []).map((r) => `<rect x="${r[0]}" y="${r[1]}" width="${r[2]}" height="${r[3]}"/>`).join("")}</g>
				<g class="us-arcs" aria-hidden="true"></g><g class="us-dots" aria-hidden="true"></g><g class="us-pulse" aria-hidden="true"></g><g class="us-srv" aria-hidden="true"></g></g>
			</svg>
			<p class="us-hint">Scroll or pinch to zoom, drag to move, click an area for its addresses.</p>`;
		const svg = el.querySelector("svg"), view = el.querySelector(".us-view");
		let k = 1, tx = 0, ty = 0, data = null, selected = "";
		const apply = () => {
			view.setAttribute("transform", `translate(${tx.toFixed(2)} ${ty.toFixed(2)}) scale(${k.toFixed(4)})`);
			el.style.setProperty("--k", k);
		};
		const clamp = () => {
			k = Math.max(1, Math.min(40, k));
			tx = Math.min(0, Math.max(W - W * k, tx));
			ty = Math.min(0, Math.max(H - H * k, ty));
		};
		const pt = (e) => { const m = svg.getScreenCTM(); return m ? new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse()) : { x: W / 2, y: H / 2 }; };
		const zoomAt = (x, y, f) => { const nk = Math.max(1, Math.min(40, k * f)); tx = x - ((x - tx) * nk) / k; ty = y - ((y - ty) * nk) / k; k = nk; clamp(); apply(); };
		const zoomTo = (code) => {
			const p = el.querySelector(`.cbsa[data-code="${CSS.escape(code)}"]`);
			if (!p) return;
			const b = p.getBBox();
			const nk = Math.max(1, Math.min(10, 0.42 * Math.min(W / Math.max(b.width, 4), H / Math.max(b.height, 4))));
			k = nk; tx = W / 2 - (b.x + b.width / 2) * k; ty = H / 2 - (b.y + b.height / 2) * k; clamp();
			view.classList.add("easing"); apply(); setTimeout(() => view.classList.remove("easing"), 450);
		};
		el.querySelector(".us-tools").onclick = (e) => {
			const b = e.target.closest("[data-z]");
			if (!b) return;
			if (b.dataset.z === "home") { k = 1; tx = ty = 0; view.classList.add("easing"); apply(); setTimeout(() => view.classList.remove("easing"), 450); }
			else zoomAt(W / 2, H / 2, b.dataset.z === "in" ? 1.6 : 1 / 1.6);
		};
		el.querySelector(".us-tools").onchange = (e) => {
			const o = e.target.dataset.o;
			if (o === "quiet") el.classList.toggle("quiet", e.target.checked);
			else if (o) el.classList.toggle("no-" + o, !e.target.checked);
		};
		svg.addEventListener("wheel", (e) => { e.preventDefault(); const p = pt(e); zoomAt(p.x, p.y, Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0018))); hideTip(); }, { passive: false });
		/* drag to move, two fingers to zoom */
		const down = new Map();
		let moved = 0, pinch = 0;
		svg.onpointerdown = (e) => { svg.setPointerCapture(e.pointerId); down.set(e.pointerId, pt(e)); moved = 0; if (down.size === 2) { const [a, b] = [...down.values()]; pinch = Math.hypot(a.x - b.x, a.y - b.y); } };
		svg.onpointerup = svg.onpointercancel = (e) => { down.delete(e.pointerId); pinch = 0; };
		svg.addEventListener("pointermove", (e) => {
			if (!down.has(e.pointerId)) return;
			const p = pt(e), last = down.get(e.pointerId);
			if (down.size === 2) {
				down.set(e.pointerId, p);
				const [a, b] = [...down.values()], d = Math.hypot(a.x - b.x, a.y - b.y);
				if (pinch) zoomAt((a.x + b.x) / 2, (a.y + b.y) / 2, d / pinch);
				pinch = d; moved = 99; return;
			}
			const dx = p.x - last.x, dy = p.y - last.y;
			moved += Math.abs(dx) + Math.abs(dy);
			if (moved > 3) { tx += dx; ty += dy; clamp(); apply(); el.classList.add("dragging"); hideTip(); }
			/* the point under the finger stays put: measure from where the view now is */
			down.set(e.pointerId, pt(e));
		});
		svg.addEventListener("pointerup", () => setTimeout(() => el.classList.remove("dragging"), 0));
		svg.ondblclick = (e) => { const p = pt(e); zoomAt(p.x, p.y, 2.2); };
		const areaTip = (a, shp) => `<b>${esc(shp.NAME)}</b><span>${esc(shp.KIND)} area, CBSA ${esc(shp.CODE)}</span>`
			+ (opts.tip ? opts.tip(a) : a ? `<span>${plural(a.EVENTS, "attack", "attacks")} from ${plural(a.ADDRESSES, "address", "addresses")}${a.BANNED ? `, ${num(a.BANNED)} banned now` : ""}</span>`
				+ tipOf(a)
				+ (a.NETWORKS.length ? `<span>${esc(a.NETWORKS.join(", ").slice(0, 60))}</span>` : "") + `<span>last ${ago(a.AGO)}</span>` : `<span>nothing in ${period()}</span>`);
		svg.addEventListener("pointermove", (e) => {
			if (down.size || e.pointerType !== "mouse") return;
			const p = e.target.closest(".cbsa");
			el.querySelectorAll(".cbsa.hover").forEach((x) => x !== p && x.classList.remove("hover"));
			if (!p) return hideTip();
			p.classList.add("hover");
			const code = p.dataset.code;
			showTip(areaTip(data && data.byCode[code], byCode[code]), e.clientX, e.clientY);
		});
		svg.addEventListener("pointerleave", () => { hideTip(); el.querySelectorAll(".cbsa.hover").forEach((x) => x.classList.remove("hover")); });
		svg.addEventListener("click", (e) => {
			if (moved > 3) return;
			/* the map holds the pointer while pressed (for dragging): find the area under it */
			const p = document.elementsFromPoint(e.clientX, e.clientY).find((x) => x.classList && x.classList.contains("cbsa"));
			select(p ? p.dataset.code : "");
		});
		const select = (code, zoom) => {
			selected = code;
			el.querySelectorAll(".cbsa.sel").forEach((x) => x.classList.remove("sel"));
			if (code) { const p = el.querySelector(`.cbsa[data-code="${CSS.escape(code)}"]`); if (p) { p.classList.add("sel"); p.parentNode.appendChild(p); } }
			if (zoom && code) zoomTo(code);
			opts.onSelect(code, data && data.byCode[code], byCode[code]);
		};
		/* new data: colours, dots, arcs, pulses; what is new since the last look flashes */
		const update = (u, fresh) => {
			const prev = data;
			data = { ...u, byCode: Object.fromEntries(u.AREAS.map((a) => [a.CODE, a])) };
			const max = Math.max(1, ...u.AREAS.map((a) => a.EVENTS));
			el.querySelectorAll(".cbsa").forEach((p) => {
				const a = data.byCode[p.dataset.code];
				if (!a) { p.classList.remove("hit"); p.style.removeProperty("--f"); return; }
				const lvl = Math.min(HEAT.length - 1, Math.floor((Math.log(1 + a.EVENTS) / Math.log(1 + max)) * (HEAT.length - 0.01)));
				p.classList.add("hit");
				p.style.setProperty("--f", `var(${HEAT[lvl]})`);
				const before = prev && prev.byCode[p.dataset.code];
				if (fresh && (!before || a.EVENTS > before.EVENTS)) { p.classList.remove("flash"); void p.getBBox(); p.classList.add("flash"); }
			});
			el.querySelector(".us-dots").innerHTML = u.DOTS.map((d) => `<circle cx="${d.X}" cy="${d.Y}" r="${Math.min(3, 0.9 + Math.sqrt(d.N) * 0.5).toFixed(2)}"/>`).join("");
			const s = u.SERVER && typeof u.SERVER.X === "number" ? u.SERVER : null;
			const top = u.AREAS.slice(0, 30).map((a) => ({ a, shp: byCode[a.CODE] })).filter((x) => x.shp);
			const arc = (p) => { const d = Math.hypot(s.X - p.X, s.Y - p.Y); return d > 3 ? `M${p.X} ${p.Y}Q${((p.X + s.X) / 2).toFixed(1)} ${((p.Y + s.Y) / 2 - d * 0.28).toFixed(1)} ${s.X} ${s.Y}` : ""; };
			const css = (a) => `var(${lead(a)})`;
			el.querySelector(".us-arcs").innerHTML = s ? top.map((x, n) => { const d = arc(x.shp); return d ? `<path class="trail" style="--c:${css(x.a)}" d="${d}"/>${n < 14 || x.a.RECENT ? `<path class="shot" pathLength="1" style="--c:${css(x.a)};animation-delay:${(n * 0.41) % 4.8}s;${x.a.RECENT ? "animation-duration:2.4s" : ""}" d="${d}"/>` : ""}` : ""; }).join("") : "";
			el.querySelector(".us-pulse").innerHTML = u.AREAS.filter((a) => a.AGO < 3600 && byCode[a.CODE]).map((a) => `<circle class="ping${a.AGO < 900 ? " hot" : ""}" cx="${byCode[a.CODE].X}" cy="${byCode[a.CODE].Y}" r="3"/>`).join("");
			el.querySelector(".us-srv").innerHTML = s ? `<g transform="translate(${s.X} ${s.Y})"><circle class="srv-glow" r="11"/><circle class="srv-ring" r="4.6"/><circle class="srv-dot" r="2.4"/></g>` : "";
			if (selected) opts.onSelect(selected, data.byCode[selected], byCode[selected]);
		};
		apply();
		if (mapSeen) mapSeen.disconnect();
		mapSeen = "IntersectionObserver" in window ? new IntersectionObserver((seen) => el.classList.toggle("resting", !seen[seen.length - 1].isIntersecting)) : null;
		if (mapSeen) mapSeen.observe(el);
		return { update, select, byCode };
	}
	async function usView() {
		const mine = state.token;
		main.innerHTML = `<p class="lede" id="us-lede">Reading the history…</p>
			<div class="grid two us-wrap">
				${block(`<h2>US metro areas</h2><p>live, ${period()}</p><span class="end live" id="us-live"><i></i>Live</span>`, `<div class="map radar us" id="us-map">${wait(true)}</div><div class="us-pick" id="us-pick-wrap" hidden><header><h3 id="us-pick-h"></h3><p id="us-pick-p"></p><button type="button" class="btn" id="us-back">Close</button></header><div id="us-pick"></div></div>`, `<div class="legend" id="us-key"></div>`)}
				${block(`<h2 id="us-side-h">Newest</h2><p id="us-side-p">attacks from US metro areas</p>`, `<div class="body flush us-side" id="us-side">${wait()}</div>`)}
				</div>
				<div class="grid">${block(`<h2>Areas</h2><p>click a row to find it on the map</p>`, `<div class="body flush" id="us-rows">${wait()}</div>`)}</div>`;
			let m, u;
			try { [m, u] = await Promise.all([usMapFor($("#us-map"), { onSelect: (...a) => side(...a) }), get("us")]); } catch (err) {
			if (mine === state.token) $("#us-map").innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`;
			return;
		}
		if (mine !== state.token) return;
		let feedRows = u.FEED;
			let shown = "";
			const side = (code, a, shp) => {
				let box = $("#us-side");
				if (!box) return;
				$("#us-pick-wrap").hidden = !(code && shp);
				if (!code || !shp) {
					shown = "";
				$("#us-side-h").textContent = "Newest";
				$("#us-side-p").textContent = "attacks from US metro areas";
				/* the same thing from the same address one after the other: one line, how many times */
				const runs = [];
				for (const e of feedRows) { const r = runs[runs.length - 1]; if (r && r.IP === e.IP && r.WHAT === e.WHAT) r.N++; else runs.push({ ...e, N: 1 }); }
				box.innerHTML = runs.length ? `<ol class="us-feed">${runs.map((e) => `<li><span class="when">${esc(e.TIME.slice(11))}</span><span><span class="kind"><i style="--c:${colour(e.KIND)}"></i>${esc(e.WHAT)}</span>${e.N > 1 ? ` <b>×${e.N}</b>` : ""} from ${ipLink(e.IP)}<button type="button" class="linkish" data-area="${esc(e.CODE)}">${esc(e.AREA)}</button></span></li>`).join("")}</ol>`
					: `<p class="empty"><b>Quiet.</b>No attack from a US metro area in ${period()}.</p>`;
				return;
			}
				/* the area picked: its addresses under the map */
				box = $("#us-pick");
				$("#us-pick-h").textContent = shp.NAME;
				$("#us-pick-p").textContent = `${shp.KIND} area, CBSA ${shp.CODE}`;
				$("#us-back").onclick = () => m.select("");
				if (shown !== code) requestAnimationFrame(() => $("#us-pick-wrap").scrollIntoView({ block: "nearest", behavior: "smooth" }));
				shown = code;
			box.innerHTML = `<div class="us-area">${a ? `<dl class="facts"><div><dt>Attacks</dt><dd>${num(a.EVENTS)}</dd></div><div><dt>Addresses</dt><dd>${num(a.ADDRESSES)}</dd></div><div><dt>Banned now</dt><dd>${num(a.BANNED)}</dd></div><div><dt>Last</dt><dd>${ago(a.AGO)}</dd></div></dl>
				<div class="legend">${keyOf([a])}</div>
				<table><thead><tr><th>Address</th><th class="num">Attacks</th><th></th></tr></thead><tbody>${a.IPS.map((r) => `<tr><td>${ipLink(r.IP)}<span class="sub">${esc((r.NETWORK || "").slice(0, 40))}</span></td><td class="num">${num(r.EVENTS)}</td><td>${r.BANNED === "yes" ? pill("off", "ban", "Banned") : ""}</td></tr>`).join("")}</tbody></table>
				${a.ADDRESSES > a.IPS.length ? `<p class="muted" style="margin:8px 0">and ${plural(a.ADDRESSES - a.IPS.length, "more address", "more addresses")}</p>` : ""}`
				: `<p class="empty"><b>Nothing here.</b>No attack came from this area in ${period()}.</p>`}
</div>`;
		};
		const rows = (u) => {
			$("#us-rows").innerHTML = u.AREAS.length ? `<div class="scroll map-table"><table><thead><tr><th>Area</th><th class="num">Attacks</th><th class="num">Addresses</th><th class="num">Banned now</th><th>Last</th></tr></thead><tbody>${u.AREAS.map((a) => `<tr class="pick" data-area="${esc(a.CODE)}" tabindex="0"><td>${esc(a.NAME)}<span class="sub">${esc(a.KIND)}${a.NETWORKS.length ? ", " + esc(a.NETWORKS[0].slice(0, 40)) : ""}</span></td><td class="num">${num(a.EVENTS)}</td><td class="num">${num(a.ADDRESSES)}</td><td class="num">${num(a.BANNED)}</td><td class="when">${ago(a.AGO)}</td></tr>`).join("")}</tbody></table></div>`
				: `<p class="empty"><b>None placed.</b>${u.US_ADDRESSES ? "The US addresses in this period have a GeoIP position too vague for a metro area." : `No US addresses in ${period()}.`}</p>`;
		};
		const lede = (u) => {
			$("#us-lede").innerHTML = u.EVENTS
				? `In ${period()}, <b>${plural(u.EVENTS, "attack", "attacks")}</b> came from <b>${plural(u.AREAS.length, "metro or micro area", "metro and micro areas")}</b> (${num(u.US_PLACED)} of ${plural(u.US_ADDRESSES, "US address", "US addresses")} placed)${u.RECENT ? `, <b>${num(u.RECENT)}</b> in the last 15 minutes` : ""}. A place is where an address is registered, often a data centre.`
				: `No attack from a US metro area in ${period()}.`;
			$("#us-key").innerHTML = `<span><i class="heat-key"></i>Fewer to more attacks</span>` + keyOf(u.AREAS)
				+ `<span><i class="metro-key"></i>Metro area</span><span><i class="micro-key"></i>Micro area</span>` + (u.SERVER && u.SERVER.CITY ? `<span><i class="srv-key"></i>This server, ${esc(u.SERVER.CITY)}</span>` : "");
			$("#us-live").title = "Updated " + new Date().toLocaleTimeString("en");
		};

		m.update(u, false);
		lede(u);
		rows(u);
		side("", null, null);
		const pick = (e) => {
			const r = e.target.closest("[data-area]");
			if (r) { m.select(r.dataset.area, true); $("#us-map").scrollIntoView({ block: "nearest", behavior: "smooth" }); }
		};
		$("#us-rows").onclick = $("#us-side").onclick = pick;
		$("#us-rows").onkeydown = (e) => { const r = e.target.closest("tr[data-area]"); if (r && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); r.click(); } };
		/* live: ask again every 30 s while this view is open and the tab is seen */
		const tick = async () => {
			if (mine !== state.token) return;
			if (!document.hidden) {
				try {
					const n = await get("us");
					if (mine !== state.token) return;
					feedRows = n.FEED;
					m.update(n, true);
					lede(n);
					rows(n);
					$("#us-live").classList.remove("stale");
				} catch (err) { if ($("#us-live")) $("#us-live").classList.add("stale"); }
			}
			setTimeout(tick, LIVE_EVERY);
		};
		setTimeout(tick, LIVE_EVERY);
	}


	/* ---- the same map on Google Maps (v-change-sys-security-dashboard-maps): the Census areas drawn on top ---- */
	const GKEY = document.body.dataset.gmaps || "";
	let gLoad = null, gFailed = false;
	function gmapsReady() {
		if (!GKEY || gFailed) return Promise.reject(new Error("no Google Maps"));
		gLoad = gLoad || new Promise((ok, no) => {
			/* Google calls this when it refuses the key: back to the dashboard's own map */
			window.gm_authFailure = () => { gFailed = true; say("Google refused the Maps key (check its restrictions). Showing the dashboard's own map.", true); route(); };
			window.__hcpGmaps = () => ok(window.google.maps);
			const sc = document.createElement("script");
			sc.src = `https://maps.googleapis.com/maps/api/js?key=${encodeURIComponent(GKEY)}&v=weekly&loading=async&callback=__hcpGmaps`;
			sc.async = true;
			sc.onerror = () => { gFailed = true; no(new Error("Google Maps could not be loaded")); };
			document.head.appendChild(sc);
		});
		return gLoad;
	}
	let usGeo = null;
	const usGeoAreas = () => (usGeo = usGeo || get("usgeo").catch((e) => { usGeo = null; throw e; }));
	/* Google's map when there is a key and it loads, else the dashboard's own */
	async function usMapFor(el, opts) {
		if (GKEY && !gFailed) {
			try {
				const [, geo] = await Promise.all([gmapsReady(), usGeoAreas()]);
				return gMap(el, geo, opts);
			} catch (err) { /* the own map below */ }
		}
		return usMap(el, await usShapes(), opts);
	}
	/* Google's map in the colors of the own one (it takes plain colors, not the stylesheet's names) */
	const cssColour = (name) => getComputedStyle(document.body).getPropertyValue(name).trim() || "#c8571b";
	const gStyles = () => {
		const paint = (what, how, name) => ({ ...(what ? { featureType: what } : {}), elementType: how, stylers: [{ color: cssColour(name) }] });
		const hide = (what, how) => ({ featureType: what, ...(how ? { elementType: how } : {}), stylers: [{ visibility: "off" }] });
		return [paint("", "geometry", "--land"), paint("", "labels.text.fill", "--ink-2"), paint("", "labels.text.stroke", "--surface"), paint("administrative", "geometry.stroke", "--coast"),
			hide("administrative.land_parcel"), hide("poi"), paint("road", "geometry", "--sunk"), hide("road", "labels"), hide("transit"), paint("water", "geometry", "--sea")];
	};
	function gMap(el, geo, opts) {
		const G = window.google.maps;
		const byCode = {};
		el.classList.add("gm");
		el.innerHTML = `<div class="us-tools" role="toolbar" aria-label="Map">${opts.tip ? "" : `<label class="us-check"><input type="checkbox" data-o="dots" checked> Addresses</label><label class="us-check"><input type="checkbox" data-o="arcs" checked> Arcs to this server</label>`}<label class="us-check"><input type="checkbox" data-o="quiet"> Hide quiet areas</label></div>
			<div class="gmap" role="region" aria-label="Map of the United States by metro and micro area"></div><p class="us-hint">Click an area for its addresses.</p>`;
		const mark = cssColour("--mark"), coast = cssColour("--coast");
		const mapId = document.body.dataset.gmapsId || "";
		const map = new G.Map(el.querySelector(".gmap"), {
			center: { lat: 38.6, lng: -96.5 }, zoom: 4, minZoom: 3, mapTypeControl: false, streetViewControl: false, clickableIcons: false,
			gestureHandling: "cooperative", ...(mapId ? { mapId } : { styles: gStyles(), backgroundColor: cssColour("--sea") }),
		});
		/* shapefile rings: an outer ring runs clockwise, a hole the other way, after its outer ring */
		const area = (r) => r.reduce((t, p, i) => { const q = r[(i + 1) % r.length]; return t + (q[0] - p[0]) * (q[1] + p[1]); }, 0);
		map.data.addGeoJson({ type: "FeatureCollection", features: geo.AREAS.map((a) => {
			byCode[a.CODE] = a;
			const polys = [];
			for (const r of a.RINGS) { if (area(r) >= 0 || !polys.length) polys.push([r]); else polys[polys.length - 1].push(r); }
			return { type: "Feature", id: a.CODE, properties: { code: a.CODE }, geometry: { type: "MultiPolygon", coordinates: polys } };
		}) });
		let data = null, selected = "", hover = "", quiet = false, showDots = true, showArcs = true;
		const colour = {};
		const style = (f) => {
			const c = f.getProperty("code"), a = data && data.byCode[c], sel = c === selected, hov = c === hover;
			return { fillColor: a ? colour[c] : coast, fillOpacity: a ? 0.8 : quiet ? 0 : 0.08, strokeColor: sel || hov ? mark : coast,
				strokeOpacity: sel || hov ? 1 : a ? 0.7 : quiet ? 0 : 0.3, strokeWeight: sel ? 2.6 : hov ? 1.6 : a ? 1 : 0.5, zIndex: sel ? 3 : a ? 2 : 1 };
		};
		map.data.setStyle(style);
		const restyle = () => map.data.setStyle(style);
		const tipOf = (code) => {
			const a = data && data.byCode[code], shp = byCode[code];
			return `<b>${esc(shp.NAME)}</b><span>${esc(shp.KIND)} area, CBSA ${esc(shp.CODE)}</span>` + (opts.tip ? opts.tip(a)
				: a ? `<span>${plural(a.EVENTS, "attack", "attacks")} from ${plural(a.ADDRESSES, "address", "addresses")}${a.BANNED ? `, ${num(a.BANNED)} banned now` : ""}</span>` + `<span>last ${ago(a.AGO)}</span>` : `<span>nothing in ${period()}</span>`);
		};
		map.data.addListener("mouseover", (e) => { hover = e.feature.getProperty("code"); restyle(); });
		map.data.addListener("mousemove", (e) => { if (e.domEvent && "clientX" in e.domEvent) showTip(tipOf(e.feature.getProperty("code")), e.domEvent.clientX, e.domEvent.clientY); });
		map.data.addListener("mouseout", () => { hover = ""; restyle(); hideTip(); });
		map.data.addListener("click", (e) => select(e.feature.getProperty("code")));
		const dots = new G.Data({ map });
		dots.setStyle((f) => ({ clickable: false, icon: { path: G.SymbolPath.CIRCLE, scale: Math.min(6, 2 + Math.sqrt(f.getProperty("n")) * 0.8), fillColor: mark, fillOpacity: 0.9, strokeColor: cssColour("--surface"), strokeWeight: 1 } }));
		let arcs = [], srv = null;
		el.querySelector(".us-tools").onchange = (e) => {
			const o = e.target.dataset.o;
			if (o === "quiet") { quiet = e.target.checked; restyle(); }
			if (o === "dots") { showDots = e.target.checked; dots.setMap(showDots ? map : null); }
			if (o === "arcs") { showArcs = e.target.checked; arcs.forEach((x) => x.setMap(showArcs ? map : null)); }
		};
		const zoomTo = (code) => {
			const b = byCode[code] && byCode[code].BOX;
			if (b) map.fitBounds(new G.LatLngBounds({ lat: b[1], lng: b[0] }, { lat: b[3], lng: b[2] }), 60);
		};
		const select = (code, zoom) => {
			selected = code || "";
			restyle();
			if (zoom && code) zoomTo(code);
			opts.onSelect(selected, data && data.byCode[selected], byCode[selected]);
		};
		const update = (u) => {
			data = { ...u, byCode: Object.fromEntries(u.AREAS.map((a) => [a.CODE, a])) };
			const max = Math.max(1, ...u.AREAS.map((a) => a.EVENTS));
			for (const a of u.AREAS) colour[a.CODE] = cssColour(HEAT[Math.min(HEAT.length - 1, Math.floor((Math.log(1 + a.EVENTS) / Math.log(1 + max)) * (HEAT.length - 0.01)))]);
			restyle();
			dots.forEach((f) => dots.remove(f));
			(u.DOTS || []).filter((d) => typeof d.LAT === "number").forEach((d) => dots.add({ geometry: new G.LatLng(d.LAT, d.LON), properties: { n: d.N } }));
			arcs.forEach((x) => x.setMap(null));
			arcs = [];
			const s = u.SERVER && typeof u.SERVER.LAT === "number" ? u.SERVER : null;
			if (s) {
				u.AREAS.slice(0, 30).forEach((a) => {
					const b = byCode[a.CODE] && byCode[a.CODE].BOX;
					if (!b) return;
					arcs.push(new G.Polyline({ path: [{ lat: (b[1] + b[3]) / 2, lng: (b[0] + b[2]) / 2 }, { lat: s.LAT, lng: s.LON }], geodesic: true, clickable: false,
						strokeColor: cssColour(lead(a)), strokeOpacity: 0.45, strokeWeight: 1.2, map: showArcs ? map : null }));
				});
				if (!srv) srv = new G.Marker({ map, position: { lat: s.LAT, lng: s.LON }, title: `This server${s.CITY ? ", " + s.CITY : ""}`, clickable: false,
					icon: { path: G.SymbolPath.CIRCLE, scale: 6, fillColor: mark, fillOpacity: 1, strokeColor: cssColour("--surface"), strokeWeight: 2 } });
			}
			if (selected) opts.onSelect(selected, data.byCode[selected], byCode[selected]);
		};
		return { update, select, byCode };
	}

	/* ---- Visitors: visitor footprints (v-change-sys-footprint) ---- */
	const FLAG = {
		tz_mismatch: ["warn", "Time zone doesn't fit the place"],
		impossible_travel: ["bad", "Impossible travel"],
		hosting_network: ["warn", "Hosting or VPN network"],
		known_attacker: ["bad", "Known attacker"],
		country_disagrees: ["warn", "Countries disagree"],
		gps_far_from_ip: ["warn", "GPS far from the address"],
		relinked: ["off", "Linked back"],
	};
	const flagPill = (f) => pill((FLAG[f] || ["off"])[0], (FLAG[f] || ["off"])[0] === "off" ? "ok" : "warn", (FLAG[f] || [0, f])[1]);
	const placeOf = (v) => [v.CITY, v.REGION, v.COUNTRY && country(v.COUNTRY)].filter(Boolean).join(", ");
	/* how a visitor was placed in its US metro area (hcp_footprint.metro_of) */
	const METRO_HOW = { gps: "from the GPS it shared", ip: "from its address", "ip-rough": "from its address, roughly: GeoIP is vague here" };
	const metroLine = (name, kind, how) => (name ? `<span class="sub vi-metro${how === "ip-rough" ? " rough" : ""}" title="US ${esc((kind || "metro").toLowerCase())} area (Census CBSA), ${esc(METRO_HOW[how] || "")}">${esc(name)}${how === "gps" ? ", GPS" : how === "ip-rough" ? ", rough" : ""}</span>` : "");
	const stamp = (ts) => (ts ? new Date(ts * 1000).toLocaleString("en", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "");
	const browserOf = (ua) => {
		if (!ua) return "";
		const b = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : /curl|wget|python|go-http|bot|spider|crawl/i.test(ua) ? "Script or bot" : "Other";
		const o = /Windows/.test(ua) ? "Windows" : /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
		return [b, o].filter(Boolean).join(" on ");
	};
	const hostsOf = (v) => {
		const h = (v.HOSTS && v.HOSTS.length ? v.HOSTS : [v.SITE || ""]).filter(Boolean).map((x) => (x === "panel" ? "the panel" : x));
		return h.length ? `${esc(h[0])}${h.length > 1 ? `<span class="sub">+ ${esc(h.slice(1, 3).join(", "))}${h.length > 3 ? ` and ${h.length - 3} more` : ""}</span>` : ""}` : '<span class="muted">unknown</span>';
	};
	const vLink = (id, text) => `<a class="mono" href="#visitors/${encodeURIComponent(id)}">${esc(text || id.slice(0, 8))}</a>`;
	const uLink = (u) => `<a href="#visitors/${encodeURIComponent(u)}">${esc(u)}</a>`;
	async function visitorsView(arg) {
		const mine = state.token;
		if (arg) return visitorDetail(arg, mine);
		main.innerHTML = `<p class="lede" id="vi-lede">Reading the footprints…</p><div class="grid">${block("<h2>Visitors</h2>", wait(true))}</div>`;
		const d = await get("visitors");
		if (mine !== state.token) return;
		if (d.ON !== "yes") {
			main.innerHTML = `<p class="empty"><b>Visitor footprints are ${d.ON === "missing" ? "not installed" : "off"}.</b>Turn them on on the server with <span class="mono">v-change-sys-footprint on</span>: every visitor of the panel without a session then gets a visitor id, and a login links it to the account.</p>`;
			return;
		}
		const s = d.SUMMARY, list = d.VISITORS, flags = Object.entries(s.FLAGS || {});
		const scope = d.SCOPE ? `<p class="note">You see the visitors of your own websites (${d.SCOPE.DOMAINS.length ? esc(d.SCOPE.DOMAINS.join(", ")) : "none yet"}), with only what was recorded there, and your own sign-ins to the panel. Footprints are kept on a website once it is turned on there.</p>` : "";
		const filters = [["all", "All", list.length], ["guest", "Guests", list.filter((v) => !v.USER).length], ["user", "Signed in", list.filter((v) => v.USER).length], ["flagged", "With risk notes", list.filter((v) => v.FLAGS.some((f) => f !== "relinked")).length]];
		main.innerHTML = `<p class="lede">In ${period()}, <b>${plural(s.VISITORS, "visitor", "visitors")}</b>: ${plural(s.GUESTS, "guest", "guests")} and ${plural(s.LINKED, "visitor", "visitors")} linked to an account. <b>${plural(s.RELINKED, "visitor", "visitors")}</b> came back without the cookie and ${s.RELINKED === 1 ? "was" : "were"} linked back by the fingerprint. <b>${plural(s.LOGINS, "login", "logins")}</b>, ${plural(s.STEPUPS, "of them asked", "of them asked")} for a step up.</p>${scope}
			${flags.length ? `<p class="vi-flags">${flags.map(([f, n]) => `${flagPill(f)} <b>${num(n)}</b>`).join(" ")}</p>` : ""}
			<div class="grid">${block(`<h2>Visitors</h2><p>newest first, ${list.length >= 300 ? "the last 300" : "all of them"}</p>`, `
				<div class="vi-tools"><div class="seg" role="group" aria-label="Show">${filters.map((f, i) => `<button type="button" class="btn" data-f="${f[0]}" aria-pressed="${i === 0}">${f[1]} <span class="n">${num(f[2])}</span></button>`).join("")}</div>
				<label class="sr" for="vi-q">Filter</label><input id="vi-q" class="vi-q" type="search" placeholder="Filter by address, place, network, account…"></div>
				<div class="body flush" id="vi-rows"></div>`)}</div>
			${(() => {
				const by = {};
				list.forEach((v) => { if (!v.METRO) return; const m = by[v.METRO] || (by[v.METRO] = { NAME: v.METRO, KIND: v.METRO_KIND, N: 0, GPS: 0, ROUGH: 0, USERS: new Set(), LAST: 0 }); m.N++; m.GPS += v.METRO_HOW === "gps"; m.ROUGH += v.METRO_HOW === "ip-rough"; if (v.USER) m.USERS.add(v.USER); m.LAST = Math.max(m.LAST, v.LAST_SEEN); });
				const rows = Object.values(by).sort((a, b) => b.N - a.N || b.LAST - a.LAST);
				const us = list.filter((v) => v.COUNTRY === "US").length;
				return `<div class="grid">${block(`<h2>US metro areas</h2><p>${plural(rows.length, "area", "areas")}, ${num(list.filter((v) => v.METRO).length)} of ${plural(us, "US visitor", "US visitors")} placed, by the GPS they shared or else their address, in the Census Bureau's metro and micro areas (CBSA)</p>`,
					`<div class="body flush">${rows.length ? `<div class="scroll"><table><thead><tr><th>Area</th><th class="num">Visitors</th><th class="num">By GPS</th><th>Accounts</th><th>Last seen</th></tr></thead><tbody id="vi-metros">${rows.map((m) => `<tr class="pick" tabindex="0" data-metro="${esc(m.NAME)}"><td>${esc(m.NAME)}<span class="sub">${esc(m.KIND || "")}${m.ROUGH ? `, ${num(m.ROUGH)} placed roughly` : ""}</span></td><td class="num">${num(m.N)}</td><td class="num">${num(m.GPS)}</td><td>${esc([...m.USERS].join(", "))}</td><td class="when">${esc(stamp(m.LAST))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty"><b>None placed.</b>${us ? "The Census metro area boundaries are not fetched yet, or no US visitor has a position." : `No visitor from the United States in ${period()}.`}</p>`}</div>`)}</div>`;
			})()}
			<div class="grid">${block(`<h2>Accounts</h2><p>the places each account signs in from: a new one asks for a step up</p>`, `<div class="body flush">${d.PROFILES.length ? `<div class="scroll"><table><thead><tr><th>Account</th><th class="num">Logins</th><th class="num">Places</th><th class="num">Browsers</th><th class="num">Step ups</th><th>Last login</th></tr></thead><tbody>${d.PROFILES.map((p) => `<tr><td>${uLink(p.USER)}<span class="sub">${esc(p.COUNTRIES.map(country).join(", "))}</span></td><td class="num">${num(p.LOGINS)}</td><td class="num">${num(p.PLACES)}</td><td class="num">${num(p.VISITORS)}</td><td class="num">${p.STEPUPS ? pill("warn", "warn", String(p.STEPUPS)) : "0"}</td><td class="when">${esc(stamp(p.LAST_LOGIN))}<span class="sub">${esc([p.LAST_PLACE, p.LAST_IP].filter(Boolean).join(", "))}</span></td></tr>`).join("")}</tbody></table></div>` : `<p class="empty"><b>No logins yet.</b>An account gets its profile at its first login after footprints were turned on.</p>`}</div>`)}</div>`;
		let mode = "all";
		const draw = () => {
			const q = $("#vi-q").value.trim().toLowerCase();
			const rows = list.filter((v) => (mode === "all" || (mode === "guest" && !v.USER) || (mode === "user" && v.USER) || (mode === "flagged" && v.FLAGS.some((f) => f !== "relinked")))
				&& (!q || [v.IP, v.CITY, v.REGION, v.COUNTRY, country(v.COUNTRY), v.METRO, v.NETWORK, v.ASN, v.USER, v.VISITOR, v.TZ, v.STREET, v.COMPUTER && v.COMPUTER.HOST, v.COMPUTER && v.COMPUTER.SERIAL, browserOf(v.UA), v.DEVICE && v.DEVICE.LABEL, v.DEVICE && v.DEVICE.CHIP, ...(v.HOSTS || [])].join(" ").toLowerCase().includes(q)));
			$("#vi-rows").innerHTML = rows.length ? `<div class="scroll vi-table"><table><thead><tr><th>Last seen</th><th>Visitor</th><th>Domains</th><th>Where from</th><th>Device and browser</th><th>Risk notes</th><th class="num">Requests</th></tr></thead><tbody>${rows.map((v) => `<tr>
				<td class="when">${esc(stamp(v.LAST_SEEN))}<span class="sub">first ${esc(day(v.CREATED))}</span></td>
				<td>${v.USER ? `${uLink(v.USER)} <span class="sub">${vLink(v.VISITOR)}, ${esc(v.ROLE)}</span>` : `${vLink(v.VISITOR)} <span class="sub">guest</span>`}</td>
				<td class="vi-hosts">${hostsOf(v)}</td>
				<td>${v.IP ? ipLink(v.IP) : ""}<span class="sub">${esc([placeOf(v), v.NETWORK].filter(Boolean).join(", ").slice(0, 70))}</span>${metroLine(v.METRO, v.METRO_KIND, v.METRO_HOW)}</td>
				<td>${v.DEVICE && v.DEVICE.LABEL ? `<span class="vi-dev">${esc(v.DEVICE.LABEL)}</span>` : ""}${esc(browserOf(v.UA)) ? `<span class="${v.DEVICE && v.DEVICE.LABEL ? "sub" : ""}">${esc(browserOf(v.UA))}</span>` : '<span class="muted">unknown</span>'}<span class="sub">${esc([v.TZ, v.LANGUAGE].filter(Boolean).join(", "))}${v.FINGERPRINTS ? `, ${plural(v.FINGERPRINTS, "fingerprint", "fingerprints")}` : ""}${v.GPS === "yes" ? ", GPS" : ""}</span>${v.STREET ? `<span class="sub vi-street" title="${v.STREET_VIA ? "This browser's position is only a rough estimate; the address is the account's own precise GPS fix inside it" : "Street address of the GPS position the visitor shared"}">${esc(v.STREET)}${v.STREET_VIA ? ` <i>(GPS of ${esc(v.STREET_VIA)})</i>` : ""}</span>` : ""}${v.COMPUTER && v.COMPUTER.ID ? `<span class="sub vi-pc" title="A computer registered with the computer check; linked: ${esc(v.COMPUTER.HOW)}">Registered computer ${esc(v.COMPUTER.HOST || v.COMPUTER.ID)}${v.COMPUTER.SERIAL ? `, ${esc(v.COMPUTER.SERIAL)}` : ""}</span>` : ""}</td>
				<td class="vi-notes">${v.FLAGS.map(flagPill).join(" ")}</td>
				<td class="num">${num(v.REQUESTS)}${v.ADDRESSES > 1 ? `<span class="sub">${num(v.ADDRESSES)} addresses</span>` : ""}</td></tr>`).join("")}</tbody></table></div>`
				: `<p class="empty"><b>${list.length ? "No visitor matches." : "No visitors yet."}</b>${list.length ? "Change the filter above." : `Nobody without a session opened the panel in ${period()}.`}</p>`;
		};
		$(".vi-tools .seg").onclick = (e) => {
			const b = e.target.closest("[data-f]");
			if (!b) return;
			mode = b.dataset.f;
			document.querySelectorAll(".vi-tools [data-f]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
			draw();
		};
		$("#vi-q").oninput = draw;
		if ($("#vi-metros")) {
			const pick = (e) => {
				const r = e.target.closest("[data-metro]");
				if (!r || (e.type === "keydown" && e.key !== "Enter")) return;
				$("#vi-q").value = r.dataset.metro;
				draw();
				$("#vi-q").scrollIntoView({ block: "center", behavior: "smooth" });
			};
			$("#vi-metros").onclick = pick;
			$("#vi-metros").onkeydown = pick;
		}
		draw();
	}
	/* where a visitor's coordinates were: GPS the visitor shared (with how sure the browser was) and
	   the places of the addresses it used, oldest to newest. Drawn from the maps on this server
	   (the US map when every point is in the United States, else the world): nothing is asked of
	   any other site. */
	async function miniMap(el, locs, mine) {
		if (!el) return;
		const pts = locs.filter((l) => typeof l.WX === "number").slice().sort((a, b) => a.ts - b.ts);
		const us = pts.every((l) => typeof l.UX === "number");
		let shape;
		try { shape = await (us ? usShapes() : land()); } catch (err) {
			if (mine === state.token && el.isConnected) el.innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`;
			return;
		}
		if (mine !== state.token || !el.isConnected) return;
		const W = us ? shape.W : shape.W, H = us ? shape.H : shape.H;
		const perKm = us ? 1070 / 6371 : shape.W / 360 / 111;
		const P = pts.map((l) => ({
			x: us ? l.UX : l.WX, y: us ? l.UY : l.WY, gps: l.tier === "gps", ts: l.ts,
			r: l.tier === "gps" ? (l.accuracy_meters || 0) / 1000 * perKm : (l.accuracy_km || 0) * perKm,
			label: l.tier === "gps" ? `GPS the visitor shared, ${stamp(l.ts)}: ${l.ADDRESS ? l.ADDRESS.address + ", " : ""}within ${Math.round(l.accuracy_meters || 0)} m` : `Address ${l.ip || ""}, ${stamp(l.ts)}: ${[l.city, l.region, l.country].filter(Boolean).join(", ")}${l.accuracy_km ? `, within ${l.accuracy_km} km` : ""}`,
		}));
		const xs = P.map((p) => p.x), ys = P.map((p) => p.y);
		const minW = us ? 70 : 60;
		let w = Math.max(minW, (Math.max(...xs) - Math.min(...xs)) * 1.5), h = w * 0.56;
		h = Math.max(h, (Math.max(...ys) - Math.min(...ys)) * 1.5);
		w = Math.max(w, h / 0.56);
		const cx = (Math.max(...xs) + Math.min(...xs)) / 2, cy = (Math.max(...ys) + Math.min(...ys)) / 2;
		const x0 = Math.max(0, Math.min(W - w, cx - w / 2)), y0 = Math.max(0, Math.min(H - h, cy - h / 2));
		const unit = w / 300; // the drawing is about 300 points wide: marks keep their size at any zoom
		const base = us
			? `<g class="vi-states">${shape.STATES.map((st) => `<path d="${st.D}"/>`).join("")}</g><g class="vi-areas">${shape.AREAS.filter((a) => a.KIND !== "micro").map((a) => `<path d="${a.D}"><title>${esc(a.NAME)}</title></path>`).join("")}</g>`
			: `<path class="land" d="${shape.LAND}"/>`;
		const line = P.length > 1 ? `<polyline class="vi-trail" points="${P.map((p) => `${p.x},${p.y}`).join(" ")}" style="stroke-width:${(unit * 1.2).toFixed(2)};stroke-dasharray:${(unit * 3).toFixed(2)} ${(unit * 3).toFixed(2)}"/>` : "";
		const marks = P.map((p, i) => {
			const last = i === P.length - 1;
			const ring = p.r > unit * 2 ? `<circle class="${p.gps ? "vi-ring-gps" : "vi-ring-net"}" cx="${p.x}" cy="${p.y}" r="${Math.min(p.r, w).toFixed(2)}" style="stroke-width:${unit.toFixed(2)}"/>` : "";
			return `<g>${ring}<circle class="${p.gps ? "vi-dot-gps" : "vi-dot-net"}${last ? " last" : ""}" cx="${p.x}" cy="${p.y}" r="${(unit * (last ? 4.2 : 3)).toFixed(2)}" style="stroke-width:${(unit * 1.4).toFixed(2)}"><title>${esc(p.label)}</title></circle></g>`;
		}).join("");
		const nGps = P.filter((p) => p.gps).length;
		el.innerHTML = `<svg viewBox="${x0.toFixed(1)} ${y0.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}" role="img" aria-label="${esc(`Map of ${plural(P.length, "location", "locations")}: ${plural(nGps, "GPS position", "GPS positions")} the visitor shared and ${plural(P.length - nGps, "address place", "address places")}`)}">${base}${line}${marks}</svg>`;
		if (el.nextElementSibling && el.nextElementSibling.classList.contains("vi-legend")) el.nextElementSibling.remove();
		el.insertAdjacentHTML("afterend", `<p class="vi-legend"><span><i class="k gps"></i>GPS the visitor shared</span><span><i class="k net"></i>Place of the address</span>${P.length > 1 ? `<span><i class="k trail"></i>Oldest to newest</span>` : ""}<span class="muted">${us ? "US map" : "World map"}, drawn on this server</span></p>`);
	}
	async function visitorDetail(key, mine) {
		main.innerHTML = `<p><a href="#visitors">← All visitors</a></p><div class="grid">${block(`<h2>${esc(key)}</h2>`, wait(true))}</div>`;
		const d = await get("visitor", key);
		if (mine !== state.token) return;
		const back = `<p class="vi-back"><a href="#visitors">← All visitors</a></p>`;
		const vs = d.VISITORS || [];
		let html = back;
		if (d.PROFILE && d.PROFILE.LOGINS) {
			const p = d.PROFILE;
			html += `<div class="grid">${block(`<div class="who"><h2>${esc(p.USER)}</h2>${pill("good", "ok", "Account")}</div><p>security profile</p>`, `<div class="body">${USER_MODE ? "" : `<p class="actions" style="margin:0 0 14px"><a class="btn" href="#graph/${encodeURIComponent("account:" + p.USER)}">Connections</a></p>`}<dl class="facts">
				<div><dt>Logins</dt><dd>${num(p.LOGINS)}</dd></div><div><dt>Last login</dt><dd>${esc(stamp(p.LAST_LOGIN))}</dd></div><div><dt>From</dt><dd>${esc([p.LAST_PLACE.city, p.LAST_PLACE.region, p.LAST_PLACE.country].filter(Boolean).join(", ") || "Unknown")}</dd></div><div><dt>Browsers</dt><dd>${num(p.VISITORS.length)}</dd></div>${(p.METROS || []).length ? `<div><dt>Signs in from</dt><dd>${p.METROS.map((m) => `${esc(m.NAME)} <span class="muted">${plural(m.COUNT, "login", "logins")}</span>`).join("<br>")}<span class="sub">US metro areas: a new one asks for a step up</span></dd></div>` : ""}</dl></div>`)}</div>${itemTabs("account", "About this account", [
				["places", "Known places" + count(p.PLACES.length), `<div class="grid">${block("<h2>Known places</h2><p>where it signs in from</p>", `<div class="body flush"><div class="scroll"><table><thead><tr><th>Place</th><th>Network</th><th>Time zone</th><th class="num">Logins</th><th>First</th><th>Last</th></tr></thead><tbody>${p.PLACES.map((x) => `<tr><td>${esc([x.CITY, x.REGION, country(x.COUNTRY)].filter(Boolean).join(", "))}</td><td>${esc(x.NETWORK || "")}<span class="sub mono">${esc(x.ASN || "")}</span></td><td>${esc(x.TZ || "")}</td><td class="num">${num(x.COUNT)}</td><td class="when">${esc(stamp(x.FIRST))}</td><td class="when">${esc(stamp(x.LAST))}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>`],
				["logins", "Last logins" + count(p.RECENT.length), `<div class="grid">${block("<h2>Last logins</h2>", `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Address</th><th>What it asked for</th></tr></thead><tbody>${p.RECENT.map((l) => `<tr><td class="when">${esc(stamp(l.TS))}</td><td>${ipLink(l.IP)}</td><td>${l.first ? pill("off", "ok", "First login: the baseline") : (l.reasons || []).length ? `${pill("warn", "warn", "Step up")} <span class="sub">${esc(l.reasons.join("; "))}</span>` : pill("good", "ok", "Known place")}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>`],
			])}`;
		}
		if (!vs.length && !(d.PROFILE && d.PROFILE.LOGINS)) {
			main.innerHTML = back + `<p class="empty"><b>Nothing recorded for ${esc(key)}.</b>Footprints only hold visitors of the panel (and of websites given them) since they were turned on.</p>`;
			return;
		}
		html += vs.map((v, vi) => {
			const kept = browserBlockForm(d, v, vi);
			const notes = (v.RISK.notes || []).slice().reverse();
			const net = v.LOCATIONS.find((l) => l.tier === "ip") || {};
			const tier = { ip: ["off", "Network"], browser: ["off", "Browser"], gps: ["good", "GPS"] };
			const layer = (l) => l.tier === "ip"
				? `${l.ip ? ipLink(l.ip) : ""} <span class="sub">${esc([[l.city, l.region, l.country && country(l.country)].filter(Boolean).join(", "), l.METRO ? l.METRO.NAME + (l.METRO.HOW === "ip-rough" ? " (rough)" : "") : l.metro, [l.asn, l.as_org].filter(Boolean).join(" "), l.accuracy_km ? `within ${l.accuracy_km} km` : "", l.hosting ? "hosting/VPN network" : "", l.attacked ? `${l.attacked} alerts in 90 days` : "", l.cf_country ? `Cloudflare: ${l.cf_country}` : ""].filter(Boolean).join(", "))}</span>`
				: l.tier === "browser" ? esc([l.tz, l.language, l.languages && l.languages !== l.language ? l.languages : ""].filter(Boolean).join(", ") || "nothing sent")
				: `${l.ADDRESS ? `<b>${esc(l.ADDRESS.address)}</b> <span class="sub">` : ""}${esc(`${l.lat}, ${l.lng}, within ${Math.round(l.accuracy_meters)} m${l.METRO ? `, ${l.METRO.NAME}` : ""}`)}${l.ADDRESS ? `, <a href="https://www.openstreetmap.org/?mlat=${encodeURIComponent(l.lat)}&amp;mlon=${encodeURIComponent(l.lng)}#map=18/${encodeURIComponent(l.lat)}/${encodeURIComponent(l.lng)}" target="_blank" rel="noopener noreferrer">map</a></span>` : ""}`;
			const note = (n) => {
				const t = { tz_mismatch: `browser says ${n.browser_tz}, the address is in ${n.ip_place || n.ip_tz} (${n.ip_tz})`, impossible_travel: `${num(n.km)} km in ${n.hours} h, ${n.from} to ${n.to}`, hosting_network: `${n.as_org || ""} ${n.asn || ""}`, known_attacker: `${n.ip}: ${n.alerts} alerts in 90 days`, country_disagrees: `GeoIP ${n.geoip}, Cloudflare ${n.cloudflare}`, gps_far_from_ip: `${num(n.km)} km apart`, relinked: n.first ? `first visit to ${n.site === "panel" ? "the panel" : n.site || "another website"} in this browser (a browser keeps a cookie per website), recognized by ${String(n.by || "").replace("+", " and ")}` : `came back without its cookie, linked back by ${String(n.by || "").replace("+", " and ")}` }[n.kind] || "";
				return `<li>${flagPill(n.kind)} <span>${esc(t)}</span> <span class="when">${esc(stamp(n.ts))}</span></li>`;
			};
			return `<div class="grid">${block(`<div class="who"><h2 class="mono">${esc(v.VISITOR)}</h2>${v.USER ? pill("good", "ok", "Linked to " + v.USER) : pill("off", "off", "Guest")}</div>`, `<div class="body">${USER_MODE ? "" : `<p class="actions" style="margin:0 0 14px"><a class="btn" href="#graph/${encodeURIComponent("visitor:" + v.VISITOR)}">Connections</a></p>`}<dl class="facts">
				<div><dt>Role</dt><dd>${esc(v.ROLE)}</dd></div>
				<div><dt>Domains</dt><dd>${esc([...new Set(v.EVENTS.map((e) => (e.HOST === "panel" ? "the panel" : e.HOST)).filter(Boolean))].join(", ") || "Unknown")}</dd></div>
				<div><dt>Account</dt><dd>${v.USER ? uLink(v.USER) : "None yet"}</dd></div>
				${v.DEVICE && v.DEVICE.LABEL ? `<div><dt>Device</dt><dd>${esc(v.DEVICE.LABEL)}${v.DEVICE.CHIP ? `<span class="sub">Graphics: ${esc(v.DEVICE.CHIP)}</span>` : ""}${v.DEVICE.HOW === "by screen size" ? `<span class="sub">iPhone model from its screen size: Apple doesn't let the browser say which</span>` : v.DEVICE.HOW === "the browser said" ? `<span class="sub">as the browser reported it</span>` : v.DEVICE.HOW === "by graphics chip" ? `<span class="sub">the browser hid the model; these are the phones with its chipset</span>` : ""}</dd></div>` : ""}
				<div><dt>First seen</dt><dd>${esc(stamp(v.CREATED))}</dd></div>
				<div><dt>Last seen</dt><dd>${esc(stamp(v.LAST_SEEN))}</dd></div>
				<div><dt>Last place</dt><dd>${esc([net.city, net.region, net.country && country(net.country)].filter(Boolean).join(", ") || "Unknown")}</dd></div>
				${(v.COMPUTERS || []).map((c) => `<div class="vi-addr"><dt>Registered computer</dt><dd><b>${esc(c.HOST || c.ID)}</b>${c.USER !== v.USER ? ` <span class="muted">of ${esc(c.USER)}</span>` : ""}<span class="sub">${esc([c.MAKER, c.MODEL].filter(Boolean).join(" "))}${c.SERIAL ? `, serial <span class="mono">${esc(c.SERIAL)}</span>` : ""}</span><span class="sub">${esc(c.OS || "")}</span>${(c.ADAPTERS || []).map((a) => `<span class="sub"><span class="mono">${esc(a.MAC)}</span> ${esc(a.KIND || a.NAME || "")}</span>`).join("")}<span class="sub">linked: ${esc(c.HOW)}, last check ${esc(stamp(c.LAST_CHECK))}${c.LAST_IP ? ` from ${esc(c.LAST_IP)}` : ""}, <a href="#devices">Devices</a></span></dd></div>`).join("")}
				${v.METRO && v.METRO.NAME ? `<div><dt>US metro area</dt><dd>${esc(v.METRO.NAME)}<span class="sub">${esc(v.METRO.KIND || "")} area, ${esc(METRO_HOW[v.METRO.HOW] || "")}</span></dd></div>` : ""}
				${(() => { const g = v.LOCATIONS.find((l) => l.tier === "gps" && l.ADDRESS); if (!g) return ""; const A = g.ADDRESS, acc = Math.round(g.accuracy_meters || 0);
					return `<div class="vi-addr"><dt>${A.precision === "house" ? "Address (GPS)" : "Area (GPS)"}</dt><dd>${esc(A.address)}<span class="sub">${A.via ? `this browser is only sure to ${acc} m${A.via.rough ? ` (${esc(A.via.rough)})` : ""}; the address is from ${esc(A.via.device || "another device")} of this account, sure to ${A.via.accuracy_m} m, ${esc(stamp(A.via.ts))}, inside that circle` : A.precision === "house" ? `browser sure to ${acc} m` : `browser only sure to ${acc} m, too rough for one house`}, ${esc(stamp(g.ts))}</span>${A.precision !== "house" && A.nearby && A.nearby.length ? `<span class="sub">Houses nearest the point: ${esc(A.nearby.slice(0, 3).join("; "))}</span>` : ""}<span class="sub">${esc(A.source)}</span></dd></div>`; })()}
				<div><dt>Cookies</dt><dd>${num(v.COOKIES.length)}</dd></div>
				<div><dt>Fingerprints</dt><dd>${num(v.FINGERPRINTS.length)}</dd></div>
				<div><dt>Global Privacy Control</dt><dd>${v.GPC === "yes" ? "Sent: no fingerprint kept" : "Not sent"}</dd></div></dl>
				</div>`)}</div>${kept}${itemTabs("visitor" + vi, "About this browser", [
					["notes", "Risk notes" + count(notes.length), notes.length ? `<div class="grid">${block("<h2>Risk notes</h2><p>newest first</p>", `<div class="body"><ul class="vi-notelist">${notes.map(note).join("")}</ul></div>`)}</div>` : ""],
					["where", "Where it was", `<div class="grid">${block("<h2>Where it was</h2><p>each layer: the network, what the browser said, and GPS where it was shared</p>", `${v.LOCATIONS.some((l) => typeof l.WX === "number") ? `<div class="body vi-mapwrap"><div class="map radar vi-map" id="vi-map-${vi}">${wait(true)}</div></div>` : ""}<div class="body flush"><div class="scroll"><table><tbody>${v.LOCATIONS.map((l) => `<tr><td class="when">${esc(stamp(l.ts))}</td><td>${pill(tier[l.tier] ? tier[l.tier][0] : "off", "ok", tier[l.tier] ? tier[l.tier][1] : l.tier)}</td><td>${layer(l)}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>`],
					["requests", "Requests" + count(v.EVENTS.length), `<div class="grid">${block("<h2>Requests</h2>", `<div class="body flush"><div class="scroll"><table><tbody>${v.EVENTS.map((e) => `<tr><td class="when">${esc(stamp(e.TS))}</td><td>${esc(e.KIND)}${e.CONSENT ? ` ${pill("good", "ok", "Agreed")}` : ""}<span class="sub">${esc(e.HOST || e.SITE || "")}</span></td><td class="mono">${esc(e.ROUTE || "")}</td><td>${e.IP ? ipLink(e.IP) : ""}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>`],
					["fingerprints", "Fingerprints" + count(v.FINGERPRINTS.length), v.FINGERPRINTS.length ? `<div class="grid">${block("<h2>Fingerprints</h2>", `<div class="body"><p class="mono vi-hash">${v.FINGERPRINTS.map((f) => `${esc(f.HASH.slice(0, 16))}… <span class="when">${esc(stamp(f.TS))}</span>`).join("<br>")}</p></div>`)}</div>` : ""],
				])}`;
		}).join("");
		main.innerHTML = html;
		browserBlockActions();
		vs.forEach((v, vi) => miniMap($(`#vi-map-${vi}`), v.LOCATIONS, mine));
	}

	/* the inventory as a spreadsheet, one row a device (Inventory and Report tabs) */
	function inventoryCsv(all) {
		const q = (v) => { const s = String(v == null ? "" : v); return '"' + (/^[=+\-@]/.test(s) ? "'" + s : s).replace(/"/g, '""') + '"'; };
		const day = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") : "");
		const lines = [["Account", "Name", "Kind", "Maker", "Model", "Model number", "System", "Version", "Serial", "IMEI", "Whose", "State", "Policy", "Refused", "Rooted", "Enrolled (UTC)", "Last seen (UTC)", "What fails"]]
			.concat(all.map((x) => [x.USER, x.NAME, x.KIND, x.MAKER, x.MODEL, x.MODEL_CODE, x.PLATFORM, x.OS_VERSION, x.SERIAL, x.IMEI, x.OWNERSHIP, x.STATE, x.COMPLIANCE, x.BLOCKED, x.ROOTED, day(x.ENROLLED), day(x.LAST_SEEN), x.FAILS.map((f) => f.WHAT).join(" ")]));
		const a = document.createElement("a");
		a.href = URL.createObjectURL(new Blob(["﻿" + lines.map((l) => l.map(q).join(",")).join("\r\n")], { type: "text/csv" }));
		a.download = "devices.csv";
		a.click();
		setTimeout(() => URL.revokeObjectURL(a.href), 1000);
	}
	/* ---- views ---- */
	const views = {
		visitors: (arg) => visitorsView(arg),
		usmap: () => usView(),
		async overview() {
			const mine = state.token;
			main.innerHTML = `<p class="lede" id="lede">Reading the history…</p>${can("history") ? `<section class="block widget" id="now" style="margin-bottom:16px"><header><h2>Right now</h2><p id="now-sum">the last hour, minute by minute</p><span class="end" id="now-live"></span></header>
				<div class="grid half pair" style="margin:0"><div><h3 class="sub-h" style="margin:4px 12px 0">Attacks caught</h3><div class="chart" id="c-now-a"></div></div><div><h3 class="sub-h" style="margin:4px 12px 0">Sign-ins <span class="note">and wrong passwords</span></h3><div class="chart" id="c-now-s"></div></div></div></section>` : ""}<section class="block widget" id="activity"><header><h2>Attacks</h2></header>${wait(true)}</section>`;
			nowGraph(mine);
			const [o, t] = await Promise.all([get("overview"), get("timeline")]);
			if (mine !== state.token) return;
			const hourly = t.BUCKET === "hour", series = grouped(t);
			const change = (now, before) => {
				if (o.COMPARABLE !== "yes" || !before) return "";
				const p = Math.round(((now - before) / before) * 100);
				if (Math.abs(p) < 5) return `, about the same as in ${earlier()}`;
				return `, <span class="${p > 0 ? "up" : "down"}">${p > 0 ? "up" : "down"} ${Math.abs(p)}%</span> on ${earlier()}`;
			};
			const on = o.SWITCHES.filter((s) => s.ON === "yes").length;
			$("#lede").innerHTML = o.NOW.EVENTS
				? `In ${period()}, <b>${plural(o.NOW.EVENTS, "attack", "attacks")}</b> ${o.NOW.EVENTS === 1 ? "was" : "were"} recorded from <b>${plural(o.NOW.ADDRESSES, "address", "addresses")}</b>${change(o.NOW.EVENTS, o.BEFORE.EVENTS)}. <b>${plural(o.BANS, "ban stands", "bans stand")}</b> right now, and ${on} of ${o.SWITCHES.length} traps are on.`
				: `Nothing was recorded in ${period()}. <b>${plural(o.BANS, "ban stands", "bans stand")}</b> right now, and ${on} of ${o.SWITCHES.length} traps are on.`;
			/* what became of it: only from a server that counts it */
			const N = o.NOW, B = o.BEFORE, cmp = o.COMPARABLE === "yes" && B.EVENTS > 0, was = (k) => (cmp ? B[k] : null), more = N.EVENTS > 0 && N.BANNED !== undefined;
			const aims = more ? Object.entries(o.AIMS).map(([k, [name, mitre]]) => [name, mitre, N.AIMS[k] || 0, B.AIMS[k] || 0]) : [], by24 = SERIES.filter((s) => (t.CLOCK || {})[s[0]]).map((s) => [s[1], s[2], t.CLOCK[s[0]]]);
			const steps = more ? [
				{ n: N.EVENTS, what: N.EVENTS === 1 ? "attack" : "attacks", say: "recorded", was: was("EVENTS"), css: "--tier-1" },
				{ n: N.ADDRESSES, what: N.ADDRESSES === 1 ? "address" : "addresses", say: `${(N.EVENTS / N.ADDRESSES).toFixed(1)} attacks each`, was: was("ADDRESSES"), css: "--tier-2" },
				{ n: N.BANNED, what: "banned", say: `${share(N.BANNED, N.ADDRESSES)}% of the addresses`, was: was("BANNED"), css: "--tier-3" },
				{ n: N.BACK, what: "tried again", say: `${share(N.BACK, N.BANNED)}% of the banned`, was: was("BACK"), css: "--bad" },
			] : [];
			/* a share, its bar, and where the bar stood in the stretch before */
			const figure = (a, b, a0, b0, text) => {
				const p = share(a, b), q = cmp && b0 && a0 !== undefined ? share(a0, b0) : null;
				return `<div><dt>${text}</dt><dd><b>${p}<small>%</small></b><span class="meter" aria-hidden="true"><i style="width:${p}%"></i>${q === null ? "" : `<u style="left:${q}%"></u>`}</span><span class="then">${q === null ? "" : p === q ? "the same as before" : `${p > q ? "up" : "down"} from ${q}%`}</span></dd></div>`;
			};
			const figures = more ? `<dl class="figures">${figure(N.BANNED, N.ADDRESSES, B.BANNED, B.ADDRESSES, "of the addresses were banned")}${figure(N.AT_ONCE, N.BANNED, B.AT_ONCE, B.BANNED, "of those on their very first attack")}${N.NEW === undefined ? "" : figure(N.NEW, N.ADDRESSES, B.NEW, B.ADDRESSES, "of the addresses were new to this server")}${figure(N.CLOUDFLARE, N.EVENTS, B.CLOUDFLARE, B.EVENTS, "of the attacks were stopped at Cloudflare")}</dl>` : "";
			const hourSum = [...Array(24)].map((_, h) => by24.reduce((a, s) => a + s[2][h], 0)), peak = hourSum.indexOf(Math.max(...hourSum)), hh = (h) => String(h % 24).padStart(2, "0") + ":00";
			const goal = aims.reduce((a, x) => (x[2] > a[2] ? x : a), ["", "", 0]);
			const insight = more ? `${figures}
				<div class="grid half pair">
					<section class="block widget" id="aims"><header><h2>What they were after</h2><p>mostly ${esc(goal[0].toLowerCase())}: ${share(goal[2], N.EVENTS)}%</p>${cmp ? `<div class="legend"><span><i style="--c:var(--accent)"></i>${period().replace(/^t/, "T")}</span><span><i class="was-key"></i>${earlier().replace(/^t/, "T")}</span></div>` : ""}</header><div class="chart" id="c-aims"></div>
						<details class="numbers"><summary>Show the numbers</summary><div class="scroll"><table><thead><tr><th>Goal</th><th>MITRE ATT&amp;CK technique</th><th class="num">Attacks</th>${cmp ? '<th class="num">Before</th>' : ""}</tr></thead><tbody>${aims.map((a) => `<tr><td>${esc(a[0])}</td><td>${esc(a[1] || "none")}</td><td class="num">${num(a[2])}</td>${cmp ? `<td class="num">${num(a[3])}</td>` : ""}</tr>`).join("")}</tbody></table></div></details></section>
					<section class="block widget" id="hours"><header><h2>When they come</h2><p>most from ${hh(peak)} to ${hh(peak + 1)}, server time</p></header>
						<div class="dial"><div class="chart" id="c-hours"></div><div class="busiest"><h3>Busiest hour of each</h3><ul>${by24.map((s) => { const n = Math.max(...s[2]), h = s[2].indexOf(n); return `<li><i style="--c:var(${s[1]})"></i><span>${esc(s[0])}</span><b>${hh(h)}</b></li>`; }).join("")}</ul></div></div>
						<details class="numbers"><summary>Show the numbers</summary><div class="scroll"><table><thead><tr><th>Hour</th>${by24.map((s) => `<th class="num">${esc(s[0])}</th>`).join("")}</tr></thead><tbody>${hourSum.map((_, h) => `<tr><td>${hh(h)}</td>${by24.map((s) => `<td class="num">${num(s[2][h])}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details></section>
				</div>` : "";
			const reasons = Object.entries(o.BAN_REASONS).map(([k, v]) => [k, v, "", nameColour(k)]);
			$("#activity").outerHTML = `<div class="grid lead${more ? "" : " alone"}"><section class="block widget" id="activity"><header><h2>Attacks each ${hourly ? "hour" : "day"}</h2>${legend(series)}<a class="end" href="#time">More over time</a></header><div class="chart" id="c-activity"></div>${numbers(t.LABELS, series, hourly)}</section>
				${more ? `<section class="block widget" id="path"><header><h2>From attack to ban</h2>${cmp ? `<p>and the change on ${earlier()}</p>` : ""}</header><div class="chart" id="c-path"></div><p class="hint">Widths follow a log scale, so small counts stay visible.</p></section>` : ""}</div>
				${insight}
				<div class="grid">${mapBlock(true)}</div>
				<div class="grid two">
					${latestBlock(o.FEED)}
					<div class="grid" style="margin-top:0;align-content:start">
						${block(`<h2>Bans standing</h2><p>${num(o.BANS)} in all, by reason</p>`, `<div class="body flush">${rank(reasons, "--s-bans", "<b>No bans stand.</b>CrowdSec bans an address when it catches one; nothing is caught at the moment.")}</div>`)}
						${block(`<h2>Traps</h2><a class="end" href="#traps">Switch them</a>`, `<div class="body flush"><table><tbody>${o.SWITCHES.map((s) => `<tr><td><span class="kind"><i style="--c:${TRAP_OF[s.KEY] ? colour(TRAP_OF[s.KEY]) : "var(--s-bans)"}"></i>${esc(s.NAME)}</span></td><td class="num">${s.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Off")}</td></tr>`).join("")}</tbody></table></div>`)}
					</div>
				</div>`;
			redraw = () => {
				columns($("#c-activity"), t.LABELS, series, hourly, more ? 262 : 230);
				if (more) { pipeline($("#c-path"), steps); radar($("#c-aims"), aims, cmp); clock($("#c-hours"), by24); }
				if (nowDraw && $("#now")) nowDraw();
			};
			/* the charts draw themselves in once: not again when the window changes size */
			main.classList.add("draw");
			redraw();
			setTimeout(() => main.classList.remove("draw"), 1600);
			fillMap(mine);
		},

		async time() {
			const mine = state.token;
			main.innerHTML = `<div class="grid">${block("<h2>Attacks</h2>", wait(true))}</div>`;
			const t = await get("timeline");
			if (mine !== state.token) return;
			const hourly = t.BUCKET === "hour", series = grouped(t), bans = [["Bans made", "--s-bans", t.BANS]];
			const total = series.reduce((a, s) => a + s[2].reduce((x, y) => x + y, 0), 0);
			if (!total && !t.BANS.some(Boolean)) {
				main.innerHTML = `<p class="empty"><b>Nothing in ${period()}.</b>Pick a longer period above. The history keeps 400 days.</p>`;
				return;
			}
			const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"], fullDays = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"], peak = Math.max(1, ...t.WEEK.flat());
			const step = (v) => (v ? Math.max(1, Math.ceil((v / peak) * 6)) : 0);
			let heat = `<div class="heat" role="img" aria-label="Attacks by day of the week and hour of the day; the numbers are in the table below"><span></span>${[...Array(24)].map((_, h) => `<span class="hour">${h % 3 ? "" : h}</span>`).join("")}`;
			t.WEEK.forEach((row, d) => { heat += `<span class="day">${days[d]}</span>` + row.map((v, h) => `<span class="cell" data-tip="${days[d]} ${h}:00, ${plural(v, "attack", "attacks")}" style="background:var(--heat-${step(v)})"></span>`).join(""); });
			heat += `</div><div class="heatkey">fewer ${[0, 1, 2, 3, 4, 5, 6].map((s) => `<i style="background:var(--heat-${s})"></i>`).join("")} more, busiest hour: ${num(peak)}</div>`;
			/* the colours as figures, for whoever cannot hover or tell the shades apart */
			const heatNumbers = `<details class="numbers"><summary>Show the numbers</summary><div class="scroll"><table><thead><tr><th scope="col">Day</th>${[...Array(24)].map((_, h) => `<th class="num" scope="col">${h}:00</th>`).join("")}</tr></thead><tbody>${t.WEEK.map((row, d) => `<tr><th scope="row">${fullDays[d]}</th>${row.map((v) => `<td class="num">${num(v)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
			const traps = Object.entries(t.SERIES).filter(([k]) => DECOYS.includes(k)).map(([k, v]) => [t.KINDS[k], v.reduce((a, b) => a + b, 0), "", nameColour(t.KINDS[k])]).filter((r) => r[1]).sort((a, b) => b[1] - a[1]);
			const services = Object.entries(t.SERVICES).map(([k, v]) => [{ ssh: "SSH logins", http: "Websites", mail: "Mail", bind9: "DNS" }[k] || k, v]);
			main.innerHTML = `
				<div class="grid">${block(`<h2>Attacks</h2><p>${hourly ? "per hour" : "per day"}, ${period()}</p>`, `<div class="chart" id="c-a"></div>${numbers(t.LABELS, series, hourly)}`, legend(series))}</div>
				<div class="grid">${block(`<h2>Bans made</h2><p>${hourly ? "per hour" : "per day"}: by CrowdSec, the traps and the repeat-offender rule</p>`, `<div class="chart" id="c-b"></div>${numbers(t.LABELS, bans, hourly)}`)}</div>
				<div class="grid half">
					${block(`<h2>When in the week</h2><p>server time</p>`, `<div class="body" id="heat">${heat}</div>${heatNumbers}`)}
					<div class="grid" style="margin-top:0;align-content:start">
						${block(`<h2>What CrowdSec caught</h2><p>alerts by service</p>`, `<div class="body flush">${rank(services, "--s-crowdsec", "<b>No alerts.</b>CrowdSec raised none in this period.")}</div>`)}
						${block(`<h2>What the traps caught</h2>`, `<div class="body flush">${rank(traps, "", `<b>Nothing yet.</b>The traps caught nothing in ${period()}. Their switches are under <a href="#traps">Traps</a>.`)}</div>`)}
					</div>
				</div>`;
			redraw = () => { columns($("#c-a"), t.LABELS, series, hourly); area($("#c-b"), t.LABELS, bans[0][0], "--accent", t.BANS, hourly); };
			main.classList.add("draw");
			redraw();
			setTimeout(() => main.classList.remove("draw"), 1600);
			$("#heat").onpointermove = (e) => { const c = e.target.closest("[data-tip]"); c ? showTip(esc(c.dataset.tip), e.clientX, e.clientY) : hideTip(); };
			$("#heat").onpointerleave = hideTip;
		},

		async sources() {
			const mine = state.token;
			main.innerHTML = `<div class="grid half">${block("<h2>Countries</h2>", wait())}${block("<h2>Networks</h2>", wait())}</div>`;
			const g = await get("geo");
			if (mine !== state.token) return;
			if (!g.EVENTS) {
				main.innerHTML = `<p class="empty"><b>Nothing in ${period()}.</b>Pick a longer period above.</p>`;
				return;
			}
			const table = (rows, first, name) => `<div class="scroll"><table><thead><tr><th>${first}</th><th class="num">Attacks</th><th class="num">Addresses</th><th class="num">Banned now</th><th>Caught by</th></tr></thead><tbody>${rows.map((r) => {
				const caught = caughtBy([r]), said = caught.map(([s, n]) => `${s[1]} ${num(n)}`).join(", ");
				return `<tr><td>${name(r.NAME)}</td><td class="num">${num(r.EVENTS)}</td><td class="num">${num(r.ADDRESSES)}</td><td class="num">${num(r.BANNED)}</td>
					<td><span class="split" aria-hidden="true" data-tip="${said}">${caught.map(([s, n]) => `<i style="--c:var(${s[2]});width:${(n / (r.EVENTS || 1)) * 100}%"></i>`).join("")}</span><span class="sr">${said}</span></td></tr>`;
			}).join("")}</tbody></table></div>`;
			const key = `<div class="legend" style="padding-bottom:8px">${caughtBy(g.COUNTRIES).map(([s]) => `<span><i style="--c:var(${s[2]})"></i>${s[1]}</span>`).join("")}</div>`;
			main.innerHTML = `<p class="lede">In ${period()}, attacks came from <b>${plural(g.ADDRESSES, "address", "addresses")}</b> in <b>${plural(g.COUNTRY_COUNT, "country", "countries")}</b> and <b>${plural(g.NETWORK_COUNT, "network", "networks")}</b>. A country says where an address is registered, not who is behind it.</p>
				<div class="grid">${mapBlock(false)}</div>
				<div class="grid half" id="geo">
					${block(`<h2>Countries</h2><p>top ${g.COUNTRIES.length}</p>`, `<div class="body flush">${table(g.COUNTRIES, "Country", (n) => `${esc(country(n))} <span class="mono" style="color:var(--ink-3)">${esc(n === "unknown" ? "" : n)}</span>`)}</div>`, key)}
					${block(`<h2>Networks</h2><p>top ${g.NETWORKS.length}: the provider an address belongs to</p>`, `<div class="body flush">${table(g.NETWORKS, "Network", (n) => esc(n === "unknown" ? "Unknown" : n))}</div>`, key)}
				</div>
				<div class="grid" id="geo-metro">
					${block(`<h2>US metro areas</h2><a class="end" href="#usmap">Live map</a><p>${(g.METROS || []).length ? `top ${(g.METROS || []).length} of ${num(g.METRO_COUNT)}, ` : ""}${num(g.US_PLACED || 0)} of ${plural(g.US_ADDRESSES || 0, "US address", "US addresses")} placed, by their GeoIP ZIP code (HUD's ZIP crosswalk) or else position, in the Census Bureau's metro and micro areas (CBSA)</p>`,
						`<div class="body flush">${(g.METROS || []).length ? table((g.METROS || []), "Metro area", (n) => esc(n)) : `<p class="empty"><b>None placed.</b>${g.US_ADDRESSES ? "Their GeoIP position is too vague (wider than 100 km) or the Census boundaries are not fetched yet." : `No US addresses in ${period()}.`}</p>`}</div>`, key)}
				</div>`;
			$("#geo").onpointermove = (e) => { const c = e.target.closest("[data-tip]"); c ? showTip(esc(c.dataset.tip), e.clientX, e.clientY) : hideTip(); };
			$("#geo").onpointerleave = hideTip;
			$("#geo-metro").onpointermove = $("#geo").onpointermove;
			$("#geo-metro").onpointerleave = hideTip;
			fillMap(mine);
		},

		async sites(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Websites</h2>", wait());
			const list = await get("sites");
			if (mine !== state.token) return;
			const domain = arg && list.includes(arg) ? arg : "";
			const pick = `<div class="field"><label class="sr" for="site">Website</label><select id="site" class="btn"><option value="">Pick a website…</option>${list.map((d) => `<option${d === domain ? " selected" : ""}>${esc(d)}</option>`).join("")}</select></div>`;
			if (!domain) {
				main.innerHTML = `<p class="lede">Pick one of your ${list.length} websites to see what was aimed at it: the attacks CrowdSec caught in its logs, what Cloudflare stopped for it, and its decoy paths.</p><div>${pick}</div>`;
			} else {
				main.innerHTML = `${pick}<div class="grid">${block(`<h2>${esc(domain)}</h2>`, wait(true))}</div>`;
			}
			const bind = () => { $("#site").onchange = (e) => { refocus = "#site"; location.hash = e.target.value ? "#sites/" + encodeURIComponent(e.target.value) : "#sites"; }; };
			bind();
			if (!domain) return;
			const s = await get("site", domain);
			if (mine !== state.token) return;
			const labels = Object.keys(s.PER_DAY), per = [["Attacks", "--s-crowdsec", Object.values(s.PER_DAY)]];
			const lede = s.EVENTS
				? `In ${period()}, <b>${plural(s.EVENTS, "attack", "attacks")}</b> from <b>${plural(s.ADDRESSES, "address", "addresses")}</b> ${s.EVENTS === 1 ? "was" : "were"} aimed at <b>${esc(domain)}</b>.`
				: `Nothing was aimed at <b>${esc(domain)}</b> in ${period()}, as far as the logs and traps show.`;
			main.innerHTML = `${pick}<p class="lede" style="margin-top:14px">${lede}</p>` + (s.EVENTS ? itemTabs("site", "About this website", [
				["day", "Attacks per day", `<div class="grid">${block(`<h2>Attacks per day</h2>`, `<div class="chart" id="c-s"></div>${numbers(labels, per, false)}`)}</div>`],
				["tried", "What was tried", `<div class="grid half">
					${block(`<h2>What was tried</h2>`, `<div class="body flush">${rank(Object.entries(s.ATTACKS), "--s-crowdsec", "")}</div>`)}
					${block(`<h2>Paths asked for</h2>`, `<div class="body flush">${rank(Object.entries(s.PATHS).slice(0, 14).map(([k, v]) => [k, v, `<span class="mono">${esc(k)}</span>`]), "--s-crowdsec", "<b>No paths.</b>The attacks on this site were not requests for pages.")}</div>`)}
				</div>`],
				["who", "Who", `<div class="grid">${block(`<h2>Who</h2><p>the addresses with the most attacks on this site</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Address</th><th>Where</th><th class="num">Attacks</th><th>Caught by</th><th></th></tr></thead><tbody>${s.TOP.map((r) => `<tr><td>${ipLink(r.IP)}</td><td>${esc(country(r.COUNTRY))}<span class="sub">${esc(r.NETWORK)}</span></td><td class="num">${num(r.EVENTS)}</td><td>${esc(r.KINDS.join(", "))}</td><td>${r.BANNED === "yes" ? pill("bad", "ban", "Banned") : ""}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>`],
				["latest", "Latest", `<div class="grid">${block(`<h2>Latest</h2>`, `<div class="body flush">${feed(s.FEED)}</div>`)}</div>`],
			]) : "");
			bind();
			if (s.EVENTS) { redraw = () => columns($("#c-s"), labels, per, false, 170); redraw(); }
		},

		async address(arg) {
			const mine = state.token;
			const form = `<form class="field" id="find"><label class="sr" for="find-ip">Address</label><input id="find-ip" value="${esc(arg || "")}" placeholder="203.0.113.9" autocomplete="off" spellcheck="false"><button class="btn primary">Look up</button><button type="button" class="btn" id="find-me">My address</button></form>`;
			if (!arg) {
				main.innerHTML = `<p class="lede">Type an address to see everything the server knows about it: where it is from, every attack recorded, every trap it touched, and its bans.</p><div>${form}</div>`;
			} else {
				main.innerHTML = form + `<div class="grid">${block(`<h2 class="mono">${esc(arg)}</h2>`, wait())}</div>`;
			}
			const bind = () => {
				$("#find").onsubmit = (e) => { e.preventDefault(); const v = $("#find-ip").value.trim(); if (v) location.hash = "#address/" + encodeURIComponent(v); };
				$("#find-me").onclick = async (e) => {
					e.target.disabled = true;
					try {
						const me = await get("me");
						if (me.IP) { refocus = "#find-me"; location.hash = "#address/" + encodeURIComponent(me.IP); } else say("Your address could not be told.", true);
					} catch (err) { say(err.message || String(err), true); }
					e.target.disabled = false;
				};
			};
			bind();
			if (!arg) { $("#find-ip").focus(); return; }
			const a = await get("address", arg);
			if (mine !== state.token) return;
			const day = (ts) => (ts ? new Date(ts * 1000).toLocaleString("en", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "never");
			const lists = Array.isArray(a.LISTS) ? a.LISTS : [];
			const marks = (a.CHANCE === "yes" ? pill("warn", "warn", "On a blocklist: one chance on the websites") : a.BANNED === "yes" ? pill("bad", "ban", "Banned") : lists.length ? pill("bad", "ban", "Blocked by a blocklist") : pill("off", "off", "Not banned")) + (a.OURS === "yes" ? " " + pill("good", "ok", "One of yours") : "");
			const facts = [["Country", country(a.COUNTRY)], ...(a.METRO && a.METRO.NAME ? [["US metro area", `${a.METRO.NAME} (${a.METRO.KIND})`]] : []), ["Network", a.NETWORK || "Unknown"], ["Range", a.RANGE || "Unknown"], ["Attacks recorded", num(a.EVENTS)], ["First seen", day(a.FIRST)], ["Last seen", day(a.LAST)]];
			if (lists.length) facts.push([lists.length === 1 ? "Blocklist" : "Blocklists", lists.join(", ")]);
			if (a.BANNED === "yes") facts.push(["Banned for", reason(a.BAN.REASON) || a.BAN.ORIGIN], ["Ban runs out in", /^8[67]\d{3}h/.test(a.BAN.LEFT) ? "never (for good)" : a.BAN.LEFT.replace(/(\d+h)(\d+m).*/, "$1 $2")]);
			const doing = a.BANNED === "yes"
				? `<button class="btn" data-act="lift">Lift the ban</button><button class="btn" data-act="allow">Lift and never ban again</button>`
				: `<label class="sr" for="for">Ban for</label><select id="for" class="btn"><option>24h</option><option>7d</option><option selected>30d</option><option>for good</option></select><button class="btn danger" data-act="ban">Ban this address</button>${a.OURS === "yes" ? "" : `<button class="btn" data-act="allow">Never ban it</button>`}`;
			main.innerHTML = form + `
				<div class="grid">${block(`<div class="who"><h2>${esc(a.IP)}</h2>${marks}</div>`, `<div class="body"><dl class="facts">${facts.map((f) => `<div><dt>${f[0]}</dt><dd>${esc(f[1])}</dd></div>`).join("")}</dl>
					<div class="actions" style="margin-top:18px" id="doing">${doing}</div>
					${a.OURS === "yes" ? `<p class="note" style="margin-top:10px">Somebody logged in from this address lately, an enrolled device checks in from it, or it is on the allowlist, so it is not banned.</p>` : ""}</div>`)}</div>
				${USER_MODE ? "" : `<p class="actions" style="margin:14px 0 0"><a class="btn" href="#logs/${encodeURIComponent(new URLSearchParams({ find: a.IP, hours: "168" }).toString())}">Find it in the server logs</a></p>`}
				${itemTabs("address", "About this address", [
					["recorded", "Everything recorded" + count(a.EVENTS), `<div class="grid">${block(`<h2>Everything recorded</h2><p>${a.EVENTS > a.LIST.length ? `the newest ${a.LIST.length} of ${num(a.EVENTS)}` : "newest first"}</p>`, a.EVENTS ? `<div class="body flush">${feed(a.LIST, false)}</div>` : `<p class="empty"><b>Nothing on record.</b>This address never set off CrowdSec, Cloudflare's firewall or a trap in the 400 days the history keeps.</p>`)}</div>`],
					["where", "Where it is", whereBlock(a.GEO)],
					["did", "What it did", a.EVENTS ? `<div class="grid half">
					${block(`<h2>Caught by</h2>`, `<div class="body flush">${rank(Object.entries(a.KINDS).map(([k, v]) => [k, v, "", nameColour(k)]), "", "")}</div>`)}
					${block(`<h2>Websites it went for</h2>`, `<div class="body flush">${rank(Object.entries(a.SITES).map(([k, v]) => [k, v, `<a href="#sites/${encodeURIComponent(k)}">${esc(k)}</a>`]), "--s-bans", "<b>None.</b>What it did was not aimed at a website: SSH, mail or a port.")}</div>`)}
				</div>` : ""],
					["bans", "Bans" + count(a.BANS.length), a.BANS.length ? `<div class="grid">${block(`<h2>Bans the traps made</h2>`, `<div class="body flush"><table><thead><tr><th>When</th><th>Why</th><th>Now</th></tr></thead><tbody>${a.BANS.map((b) => `<tr><td class="when">${esc(b.TIME)}</td><td>${esc(b.REASON)}</td><td>${esc(b.STATE)}</td></tr>`).join("")}</tbody></table></div>`)}</div>` : ""],
				], "recorded")}`;
			bind();
			pinMap(a.GEO, mine);
			$("#doing").onclick = async (e) => {
				const b = e.target.closest("[data-act]");
				if (!b) return;
				if (b.dataset.act === "ban" && !b.classList.contains("sure")) {
					b.classList.add("sure");
					b.textContent = `Yes, ban for ${$("#for").value === "for good" ? "good" : $("#for").value}`;
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure"); b.textContent = "Ban this address"; } }, 5000);
					return;
				}
				b.disabled = true;
				let ok;
				if (b.dataset.act === "ban") ok = await act({ action: "ban", ip: a.IP, for: $("#for").value });
				else if (b.dataset.act === "lift") ok = await act({ action: "lift", ip: a.IP });
				else ok = (a.BANNED !== "yes" || (await act({ action: "lift", ip: a.IP }))) && (await act({ action: "allow", ip: a.IP }));
				if (ok) { refocus = "#doing .btn"; route(); } else b.disabled = false;
			};
		},

		async patterns() {
			const mine = state.token;
			main.innerHTML = `<p class="lede">Reading the history…</p><div class="grid">${block("<h2>Repeat offenders</h2>", wait())}</div>`;
			const p = await get("patterns");
			if (mine !== state.token) return;
			const L = (v) => (Array.isArray(v) ? v : []), O = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
			const auto = O(p.AUTO), autoBans = O(auto.BANNED);
			const since = p.SINCE && p.SINCE > Date.now() / 1000 - state.days * 86400 + 86400 ? ` The history starts on ${day(p.SINCE)}, so longer periods fill up as time passes.` : "";
			const cf = O(p.CLOUDFLARE), cfn = (k) => CF_NAMES[k] || k, cfNamed = (m) => Object.fromEntries(Object.entries(O(m)).map(([k, v]) => [cfn(k), v]));
			const out = [];
			const own = !can("history");
			out.push(`<p class="lede">In ${period()}, <b>${plural(p.ALERTS, "alert", "alerts")}</b> ${own ? "against your websites " : ""}came from <b>${plural(p.ADDRESSES, "address", "addresses")}</b>, and ${num(p.BANNED)} of those alerts ended in a ban.${since}</p>`);
			if (own) out.push(attackersBlock(p.ATTACKERS, null));

			out.push(`<div class="grid">${block(`<h2>Repeat offenders</h2><p>caught 3 times or more: each ban ran out and they came back</p>`,
				`<p class="note pad">${own ? `The server bans an address when it catches one; a ban runs out and some come back.${can("bans_own") ? ` To keep one away from your websites for longer, <a href="#bans">block it</a>.` : ""}` : auto.ON === "yes" ? `${pill("good", "ok", "Banned automatically")} One caught on 3 separate occasions is banned for 30 days, and for good when it is caught again after that. ${plural(Object.keys(autoBans).length, "address is", "addresses are")} banned this way now. Your own addresses never are.` : `A longer ban stops them. <a href="#traps">Repeat offenders</a> can be banned automatically.`}</p>
				<div class="body flush">${rows([["Address"], ["Caught"], ["Attacks"], ["Now"]], L(p.REPEAT).map((r) => {
					const until = autoBans[r.IP];
					return `<td>${who(r)}</td><td>${r.DAYS > 1 ? `${num(r.ALERTS)} times on ${num(r.DAYS)} days<span class="sub">${day(r.FIRST)} to ${day(r.LAST)}</span>` : `${num(r.ALERTS)} times<span class="sub">${day(r.FIRST)}</span>`}</td><td>${esc(attacks(r.ATTACKS))}</td><td>${until !== undefined ? pill("bad", "ban", +until > 0 ? `Banned until ${day(until)}` : "Banned for good") : `<a href="#address/${encodeURIComponent(r.IP)}">Look up or ban</a>`}</td>`;
				}), 10)}</div>`)}</div>`);

			out.push(`<div class="grid">${block(`<h2>Campaigns</h2><p>several addresses using the same tool or the same list of usernames: one attacker behind many addresses</p>`,
				`<div class="body flush">${rows([["Addresses", 1], ["Attack"], ["What they share"], ["Alerts", 1], ["When"]], L(p.CAMPAIGNS).map((r) =>
					`<td class="num">${num(r.ADDRESSES)}</td><td>${esc(attack(r.ATTACK))}<span class="sub">${r.KIND === "login" ? "logins" : "tool"}${L(r.COUNTRIES).length ? ", " + esc(L(r.COUNTRIES).slice(0, 5).map(country).join(", ")) : ""}</span></td><td class="detail"><span title="${esc(r.MARK)}">${esc(r.MARK)}</span></td><td class="num">${num(r.ALERTS)}</td><td class="when">${day(r.FIRST)} to ${day(r.LAST)}</td>`), 8)}</div>`)}</div>`);

			const net = (first) => [[first], ["Addresses", 1], ["Alerts", 1], ["Attacks"]];
			out.push(`<div class="grid half">
				${block(`<h2>Ranges</h2><p>4 or more attacking addresses in one range. Blocking a range also blocks its honest users, so nothing here is blocked automatically.</p>`,
					`<div class="body flush">${rows(net("Range"), L(p.RANGES).map((r) => `<td><span class="mono">${esc(r.RANGE)}</span><span class="sub">${esc([country(r.COUNTRY), r.NETWORK].filter(Boolean).join(", ").slice(0, 46))}</span></td><td class="num">${num(r.ADDRESSES)}</td><td class="num">${num(r.ALERTS)}</td><td>${esc(attacks(r.ATTACKS))}</td>`), 6)}</div>`)}
				${block(`<h2>Networks</h2><p>providers with 4 or more attacking addresses</p>`,
					`<div class="body flush">${rows(net("Network"), L(p.PROVIDERS).map((r) => `<td>${esc(r.PROVIDER)}<span class="sub">${esc(country(r.COUNTRY))}</span></td><td class="num">${num(r.ADDRESSES)}</td><td class="num">${num(r.ALERTS)}</td><td>${esc(attacks(r.ATTACKS))}</td>`), 6)}</div>`)}
			</div>`);

			if (L(p.CROSS).length) {
				out.push(`<div class="grid">${block(`<h2>Attacking more than one service</h2><p>the same address going after, say, SSH and the websites: aimed at this server, not a passing scan</p>`,
					`<div class="body flush">${rows([["Address"], ["Services"], ["Alerts", 1]], L(p.CROSS).map((r) => `<td>${who(r)}</td><td>${esc(L(r.SERVICES).join(" + "))}</td><td class="num">${num(r.ALERTS)}</td>`), 6)}</div>`)}</div>`);
			}

			out.push(`<div class="grid three">
				${block(`<h2>Usernames tried</h2><p>alerts each one appeared in</p>`, `<div class="body">${tags(p.USERNAMES)}</div>`)}
				${block(`<h2>Paths probed</h2>`, `<div class="body">${tags(p.PATHS)}</div>`)}
				${block(`<h2>Websites probed</h2>`, `<div class="body">${tags(p.SITES)}</div>`)}
			</div>`);

			if (own) { main.innerHTML = out.join(""); siteActions(); return; }
			if (cf.ON === "yes") {
				out.push(`<h2 class="part">Stopped at Cloudflare</h2><p class="note">Requests Cloudflare blocked or challenged before they reached this server: ${num(cf.STOPPED)} from ${plural(cf.ADDRESSES, "address", "addresses")}, across ${plural(cf.ZONES, "zone", "zones")}. Read from Cloudflare every 15 minutes; Cloudflare keeps about 8 days itself, the history keeps them longer.</p>
					${Object.entries(O(cf.ERRORS)).map(([z, e]) => `<p class="error">${esc(z)} could not be read: ${esc(e)}</p>`).join("")}`);
				if (L(cf.BOTH).length) {
					out.push(`<div class="grid">${block(`<h2>Caught there and here too</h2><p>${plural(cf.BOTH_COUNT, "address", "addresses")}: Cloudflare stopped part of what they sent and the rest still set off an alert here, so they got part of the way through or went around Cloudflare</p>`,
						`<div class="body flush">${rows([["Address"], ["Cloudflare saw"], ["Here"], ["Stopped there", 1], ["Alerts here", 1]], L(cf.BOTH).map((r) => `<td>${who(r)}</td><td>${esc(L(r.RULES).map(cfn).join(", "))}</td><td>${esc(L(r.SERVICES).join(", "))}</td><td class="num">${num(r.EVENTS)}</td><td class="num">${num(r.ALERTS)}</td>`), 5)}</div>`)}</div>`);
				}
				out.push(`<div class="grid">${block(`<h2>Most stopped addresses</h2>`,
					`<div class="body flush">${rows([["Address"], ["Stopped by"], ["Requests", 1], ["Websites", 1]], L(cf.TOP).map((r) => `<td>${who(r)}</td><td>${esc(L(r.RULES).map(cfn).join(", "))}</td><td class="num">${num(r.EVENTS)}</td><td class="num">${num(r.SITES)}</td>`), 5)}</div>`)}</div>
					<div class="grid three">
						${block(`<h2>What Cloudflare did</h2>`, `<div class="body">${tags(cfNamed(cf.ACTIONS))}<h3 class="sub-h">Which protection</h3>${tags(cfNamed(cf.SOURCES))}</div>`)}
						${block(`<h2>Attacks recognised</h2>`, `<div class="body">${tags(cf.RULES)}<h3 class="sub-h">Websites aimed at</h3>${tags(cf.SITES)}</div>`)}
						${block(`<h2>Paths asked for</h2>`, `<div class="body">${tags(cf.PATHS)}</div>`)}
					</div>`);
			}

			/* what each trap recorded */
			out.push(`<h2 class="part">What the traps recorded</h2><p class="note">Switch them on or off under <a href="#traps">Traps</a>. None of them bans an address of your own.</p>`);
			const trap = (name, t, on, off, sentence, groups, more = "") => {
				const used = t.ON === "yes" || t.ATTEMPTS || t.HITS || t.USES || t.LOGINS || t.MAILS;
				return block(`<h2>${name}</h2>${t.ON === "yes" ? pill("good", "ok", on) : pill("off", "off", "Off")}`,
					used ? `<div class="body"><p class="note">${sentence}</p>${groups.length ? `<div class="tagcols">${groups.map((g) => `<div><h3 class="sub-h">${g[0]}</h3>${tags(g[1], g[2])}</div>`).join("")}</div>` : ""}</div>${more}`
						: `<p class="empty"><b>Off.</b>${off}</p>`);
			};
			const ban = (t, yes) => (t.BAN === "yes" ? yes : "Nobody is banned for it.");
			const ssh = O(p.DECOY), sshOurs = L(ssh.TARGETED).map((r) => r.PASSWORD);
			const web = O(p.WEBDECOY), bait = O(p.BAIT), trip = O(p.TRIPWIRE), panel = O(p.PANELDECOY), mail = O(p.MAILTRAP);
			const panelOurs = L(panel.TARGETED).map((r) => r.PASSWORD);
			const top = (head, list, cells) => (L(list).length ? `<div class="body flush">${rows(head, L(list).map(cells), 5)}</div>` : "");
			out.push(`<div class="grid half">
				${trap("Decoy SSH", ssh, `On, port ${esc(ssh.PORT)}`, "A fake SSH door that lets nobody in and records the passwords attackers type.",
					`${plural(ssh.ATTEMPTS, "password", "passwords")} tried from ${plural(ssh.ADDRESSES, "address", "addresses")}. ${ban(ssh, "Whoever tries one is banned for good.")}${ssh.REDIRECT === "yes" ? " Banned addresses that keep trying the real SSH end up here too." : ""}
					${sshOurs.length ? `</p><p class="warnline">${pill("bad", "warn", "Aimed at you")} These guesses contain a user, domain or host name of this server, so the attacker looked it up first. Never use a password of this shape: ${esc(L(ssh.TARGETED).slice(0, 12).map((r) => `${r.USER} / ${r.PASSWORD}`).join(", "))}` : ""}`,
					[["Passwords tried", ssh.PASSWORDS, sshOurs], ["Usernames tried", ssh.USERNAMES], ["Attack tools", ssh.CLIENTS]],
					top([["Addresses", 1], ["The same password list, starting"]], ssh.LISTS, (r) => `<td class="num">${num(r.ADDRESSES)}</td><td class="detail"><span>${esc(L(r.STARTS).join(", "))}</span></td>`))}
				${trap("Decoy web paths", web, `On, ${plural(web.WEBSITES, "website", "websites")}`, "Files no website has and no visitor asks for, such as /.env and /phpinfo.php. A request for one gives the attacker away on the first try.",
					`${plural(web.HITS, "request", "requests")} from ${plural(web.ADDRESSES, "address", "addresses")}. ${ban(web, "Whoever asks for one is banned for good on the first request.")}`,
					[["Paths asked for", web.PATHS], ["Websites probed", web.SITES], ["Attack tools", web.AGENTS]],
					top([["Who asked"], ["Requests", 1], ["Paths"]], web.TOP, (r) => `<td>${who(r)}</td><td class="num">${num(r.HITS)}<span class="sub">${plural(r.SITES, "website", "websites")}</span></td><td class="detail"><span>${esc(L(r.PATHS).join(", "))}</span></td>`))}
				${trap("Bait credentials", bait, "On", "Decoy files such as /.env hold a made-up login that works nowhere. Whoever tries it later shows that the stolen file was used, and from where.",
					`Handed out ${plural(bait.READS, "time", "times")} to ${plural(bait.READERS, "address", "addresses")}; tried ${plural(bait.USES, "time", "times")} from ${plural(bait.USERS, "address", "addresses")}. Whoever tries one is banned for good.`,
					[["Websites the bait was taken from", bait.SITES]],
					top([["Who tried it"], ["What"], ["Taken from"]], bait.USED, (r) => `<td>${who(r)}<span class="sub">${esc(r.TIME)}</span></td><td>${esc(r.USER)}<span class="sub">on ${esc(r.SERVICE)}</span></td><td>${esc(r.SITE || "?")}${L(r.READERS).length ? `<span class="sub">read there by ${esc(L(r.READERS).join(", "))}</span>` : ""}</td>`))}
				${trap("Tripwire ports", trip, `On, ${plural(L(trip.WATCHED).length, "port", "ports")}`, "Ports this server offers to nobody (Telnet, remote desktop, databases). Nothing legitimate connects there, so whoever does is scanning for a way in.",
					`${plural(trip.HITS, "connection", "connections")} from ${plural(trip.ADDRESSES, "address", "addresses")}. ${ban(trip, "Whoever connects is banned for good.")} Watched: ${esc(L(trip.WATCHED).join(", "))}.${L(trip.LEFT_OUT).length ? ` Left out because this server really offers them: ${esc(L(trip.LEFT_OUT).join(", "))}.` : ""}`,
					[["Ports tried", trip.PORTS], ["What was sent", trip.SENT]],
					top([["Who connected"], ["Connections", 1], ["Ports"]], trip.TOP, (r) => `<td>${who(r)}</td><td class="num">${num(r.HITS)}</td><td>${esc(L(r.PORTS).join(", "))}</td>`))}
				${trap("Decoy panel login", panel, `On, port ${esc(panel.PORT)}`, "A login page that looks like this panel's, on the port attackers expect the panel on. It logs nobody in and records what they type.",
					`${plural(panel.ATTEMPTS, "password", "passwords")} tried from ${plural(panel.ADDRESSES, "address", "addresses")}. ${ban(panel, "Whoever tries one is banned for good.")}
					${L(panel.REAL).map((r) => `</p><p class="warnline">${pill("bad", "warn", "Real password")} The real password of ${esc(r.USER)} was typed at the decoy on ${esc(r.TIME)}, from ${esc(r.IP)} (${esc([country(r.COUNTRY), r.NETWORK].filter(Boolean).join(", "))}). It was not kept and the address was not banned. If that was not them, a stranger knows the password: change it.`).join("")}`,
					[["Passwords tried", panel.PASSWORDS, panelOurs], ["Usernames tried", panel.USERNAMES], ["Other things asked for", panel.PATHS]])}
				${trap("Mail traps", mail, "On", "Login attempts for mailboxes nobody would have (test@, guest@, backup@) and mail sent to addresses nobody was ever given.",
					`${plural(mail.LOGINS, "login attempt", "login attempts")} for mailboxes nobody would have and ${plural(mail.MAILS, "mail", "mails")} for addresses nobody was given, from ${plural(mail.ADDRESSES, "address", "addresses")}. ${ban(mail, "They are banned for good on the first try; the big mail providers' servers are only recorded.")}${L(mail.NAMES).length ? ` Trap mailbox names: ${esc(L(mail.NAMES).join(", "))}.` : ""}`,
					[["Mailboxes tried", mail.TRIED], ["Trap addresses written to", mail.MAILED], ["Senders", mail.SENDERS]],
					top([["Who was caught"], ["Tries", 1], ["For"]], mail.TOP, (r) => `<td>${who(r)}${r.BIG === "yes" ? `<span class="sub">big mail provider: recorded, not banned</span>` : ""}</td><td class="num">${num(r.HITS)}<span class="sub">${r.KIND === "mail" ? "mails" : "logins"}</span></td><td class="detail"><span>${esc(L(r.ADDRESSES).join(", "))}</span></td>`)
					+ (Object.keys(O(mail.TRAPS)).length ? `<details class="numbers"><summary>Trap addresses to hide in your web pages</summary><div class="body"><p class="note">Paste the line of a domain into a page of its website, anywhere before &lt;/body&gt;. Visitors never see it; programs that collect addresses do. Whoever writes to it harvested it.</p>${Object.entries(O(mail.TRAPS)).map(([d, a]) => `<h3 class="sub-h">${esc(d)}</h3><pre class="code">${esc(`<a href="mailto:${a}" style="display:none" tabindex="-1" aria-hidden="true">${a}</a>`)}</pre>`).join("")}</div></details>` : ""))}
			</div>`);
			main.innerHTML = out.join("");
		},

		async bans() {
			const mine = state.token;
			main.innerHTML = block("<h2>Bans</h2>", wait());
			if (USER_MODE && can("bans_own")) {
				const s = await get("siteblocks");
				if (mine !== state.token) return;
				main.innerHTML = siteBlocks(s) + (can("bans_view") ? `<div id="server-bans"></div>` : "");
				siteActions();
				if (!can("bans_view")) return;
			}
			const [list, bl] = await Promise.all([get("bans"), get("blocklists").catch(() => null)]);
			if (mine !== state.token) return;
			const held = bl && Array.isArray(bl.LISTS) ? bl.LISTS.filter((l) => l.KIND !== "local" && l.TOTAL) : [];
			const listBlock = held.length ? `<div class="grid">${block(`<h2>Blocked by the blocklists</h2><p>${plural(bl.BLOCKED, "address", "addresses")}${bl.DROPPED ? `, ${plural(bl.DROPPED, "connection attempt", "connection attempts")} turned away` : ""}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>List</th><th class="num">Addresses</th><th class="num">Turned away</th></tr></thead><tbody>${held.map((l) => `<tr><td><a href="#blocklists">${esc(l.LABEL || l.NAME)}</a>${l.MODE === "firewall" ? `<span class="sub">in the firewall</span>` : ""}</td><td class="num">${num(l.TOTAL)}</td><td class="num">${num(l.DROPPED)}</td></tr>`).join("")}</tbody></table></div></div><p class="note pad">Too many to list one by one. Look up an address to see whether a list blocks it. "Turned away" counts from the last time the firewall rules were set.</p>`)}</div>` : "";
			const forGood = (d) => /^(8[67]\d{3}|\d{6,})h/.test(d.DURATION || "");
			const left = (d) => {
				if (forGood(d)) return "never (for good)";
				const m = /^(\d+)h(\d+)m/.exec(d.DURATION || "");
				if (!m) return (d.DURATION || "").replace(/\.\d+s$/, "s");
				const h = +m[1];
				return h >= 24 ? `${Math.floor(h / 24)}d ${h % 24}h` : `${h}h ${m[2]}m`;
			};
			const mineCount = list.filter((d) => d.ORIGIN === "crowdsec").length;
			const why = {};
			list.forEach((d) => { const w = reason(d.REASON); why[w] = (why[w] || 0) + 1; });
			const into = $("#server-bans") || main;
			into.innerHTML = `${into === main ? "" : `<h2 class="part">The server's bans</h2>`}<p class="lede"><b>${plural(list.length, "ban", "bans")} made on this server</b> ${list.length === 1 ? "stands" : "stand"} right now: ${num(mineCount)} by CrowdSec when it caught an attack, ${num(list.length - mineCount)} by the traps, repeat-offender bans or by hand. The addresses the blocklists block are not in this list (the overview counts them too); they are counted below and under <a href="#blocklists">Blocklists</a>.</p>
				${list.length ? `<div class="grid two">
					${block(`<h2>Every ban</h2><p id="ban-count">${plural(list.length, "ban", "bans")}</p>`, `<div class="body"><form class="field" id="ban-find" role="search"><label class="sr" for="ban-filter">Filter the bans</label><input id="ban-filter" placeholder="Filter by address, reason, country or network" autocomplete="off" spellcheck="false"></form></div>
						<div class="body flush"><div class="scroll"><table><thead><tr><th>Address</th><th>Why</th><th>Runs out</th><th></th></tr></thead><tbody id="ban-rows">${list.map((d) => `<tr data-find="${esc([d.IP, reason(d.REASON), d.REASON, country(d.COUNTRY), d.AS].join(" ").toLowerCase())}"><td>${ipLink(d.IP)}<span class="sub">${esc([country(d.COUNTRY), d.AS].filter(Boolean).join(", ").slice(0, 46))}</span></td><td>${esc(reason(d.REASON))}<span class="sub">${d.ORIGIN === "crowdsec" ? "CrowdSec" : "added"}</span></td><td class="when">${esc(left(d))}</td><td><button class="btn" data-lift="${esc(d.IP)}">Lift</button></td></tr>`).join("")}</tbody></table></div></div>`)}
					${block(`<h2>By reason</h2>`, `<div class="body flush">${rank(Object.entries(why).sort((a, b) => b[1] - a[1]).map(([k, v]) => [k, v, "", nameColour(k)]), "", "")}</div>`)}
				</div>` : `<p class="empty"><b>No bans stand.</b>CrowdSec bans an address when it catches one; nothing is caught at the moment.</p>`}
				${listBlock}`;
			if (!list.length) return;
			const rowsEl = $("#ban-rows");
			$("#ban-find").onsubmit = (e) => e.preventDefault();
			$("#ban-filter").oninput = (e) => {
				const q = e.target.value.trim().toLowerCase();
				let n = 0;
				rowsEl.querySelectorAll("tr").forEach((tr) => { const hit = !q || tr.dataset.find.includes(q); tr.hidden = !hit; n += hit; });
				$("#ban-count").textContent = q ? `${num(n)} of ${plural(list.length, "ban", "bans")}` : plural(list.length, "ban", "bans");
			};
			rowsEl.onclick = async (e) => {
				const b = e.target.closest("[data-lift]");
				if (!b) return;
				if (!b.classList.contains("sure")) {
					b.classList.add("sure", "danger");
					b.textContent = "Yes, lift it";
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure", "danger"); b.textContent = "Lift"; } }, 5000);
					return;
				}
				b.disabled = true;
				if (await act({ action: "lift", ip: b.dataset.lift })) {
					const tr = b.closest("tr"), next = tr.nextElementSibling || tr.previousElementSibling;
					tr.remove();
					((next && next.querySelector("[data-lift]")) || $("#ban-filter")).focus();
				} else b.disabled = false;
			};
		},

		async devices(arg, box) {
			const mine = state.token, root = box || main;
			root.innerHTML = block("<h2>Trusted devices</h2>", wait());
			const [d, pcs, td] = await Promise.all([get("passkeys"), get("computers").catch(() => null), get("trusted").catch(() => null)]);
			if (mine !== state.token) return;
			const P = window.HcpPasskey;
			const can = P && P.supported();
			const me = d.USERS.find((u) => u.USER === d.ME) || { KEYS: [], REQUIRE: "no" };
			const others = d.USERS.filter((u) => u.USER !== d.ME && u.KEYS.length);
			const when = (t) => (t ? esc(stamp(t)) : "never");
			const rows = (u) => u.KEYS.map((k) => `<tr><td><b>${esc(k.NAME)}</b>${k.DEVICE ? `<span class="sub">${esc(k.DEVICE)}</span>` : ""}${k.BACKUP === "yes" ? `<span class="sub">synced passkey (kept in the device's password manager)</span>` : ""}</td><td class="when">${when(k.CREATED)}</td><td class="when">${when(k.LAST_USED)}${k.LAST_IP ? `<span class="sub">${ipLink(k.LAST_IP)}</span>` : ""}</td><td><span class="actions"><button class="btn" data-pk-name="${esc(k.ID)}" data-user="${esc(u.USER)}" data-current="${esc(k.NAME)}">Rename</button><button class="btn" data-pk-drop="${esc(k.ID)}" data-user="${esc(u.USER)}">Remove</button></span></td></tr>`).join("");
			const table = (u) => (u.KEYS.length
				? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Passkey and device</th><th>Added</th><th>Last sign-in</th><th></th></tr></thead><tbody>${rows(u)}</tbody></table></div></div>`
				: `<p class="empty"><b>No passkeys yet.</b>Add one on each phone or computer you sign in from.</p>`);
			const requireBox = (u) => `<div class="body"><label class="check"><input type="checkbox" data-pk-require="${esc(u.USER)}"${u.REQUIRE === "yes" ? " checked" : ""}${u.KEYS.length ? "" : " disabled"}> Only trusted devices can sign in to <b>${esc(u.USER)}</b></label><p class="note">${u.REQUIRE === "yes" ? "A device without one of these passkeys can't sign in, even with the password and a code." : "A device without a passkey can still sign in with the password and a code from the authenticator app or by email."}</p></div>`;
			root.innerHTML = `<h2 class="part">Trusted devices</h2><p class="lede">A passkey turns a phone or computer into a trusted device: signing in from it takes its fingerprint, face or PIN, and the server checks a key that never leaves the device. It can't be phished or copied, and each one shows here with the device it was made on.</p>
				<div class="grid">${block(`<h2>Add this device</h2><p>to ${esc(d.ME)}</p>`, can
					? `<div class="body"><form class="field" id="pk-add"><label class="sr" for="pk-name">Name</label><input id="pk-name" placeholder="Name, e.g. My phone" maxlength="60" autocomplete="off" required><label class="sr" for="pk-pass">Password of ${esc(d.ME)}</label><input id="pk-pass" type="password" placeholder="Password of ${esc(d.ME)}" autocomplete="current-password" required><button class="btn primary">Add passkey</button></form><p class="note" style="margin-top:10px">The password is asked again so that a session left open can't add a device. The browser then asks for this device's fingerprint, face or PIN.</p></div>`
					: `<p class="empty"><b>This browser can't make passkeys.</b>Use a current browser on the phone or computer you want to trust.</p>`)}</div>
				<div class="grid">${block(`<h2>${esc(d.ME)}</h2><p>${plural(me.KEYS.length, "trusted device", "trusted devices")}</p>${me.REQUIRE === "yes" ? pill("good", "ok", "Passkey required") : ""}`, table(me) + requireBox(me))}</div>
				${others.map((u) => `<div class="grid">${block(`<h2>${uLink(u.USER)}</h2><p>${plural(u.KEYS.length, "trusted device", "trusted devices")}</p>${u.REQUIRE === "yes" ? pill("good", "ok", "Passkey required") : ""}`, table(u) + requireBox(u))}</div>`).join("")}
				${td ? trustedBrowsers(td, when) : ""}
				${pcs ? computers(pcs, when) : ""}`;
			if ($("#pc-code")) $("#pc-code").onsubmit = async (e) => {
				e.preventDefault();
				const btn = e.target.querySelector("button");
				btn.disabled = true;
				const r = await act({ action: "device-code", user: $("#pc-user").value });
				btn.disabled = false;
				if (!r) return;
				const c = r.CODE, base = `${location.origin}/device-check/?code=${encodeURIComponent(c.CODE)}&script=`;
				$("#pc-howto").innerHTML = `<p>Run one of these on the computer within ${c.MINUTES} minutes, as the person who uses it. The script shows everything it read and sends nothing until they answer yes. It then asks whether the computer should check in by itself every day: answer yes and it keeps its record current without anybody running it again. The code works once.</p>
					<h3>Windows (PowerShell)</h3><pre class="cmd" tabindex="0">irm '${esc(base)}windows' | iex</pre>
					<h3>Mac or Linux (Terminal)</h3><pre class="cmd" tabindex="0">curl -fsSL '${esc(base)}unix' | sh</pre>
					<p class="note">On Linux, <code>| sudo sh</code> includes the serial number, which only root can read. To check the computer in later, run the same line without <code>code=…&amp;</code>. Code <b class="mono">${esc(c.CODE)}</b> is for <b>${esc(c.USER)}</b>.</p>`;
			};
			if ($("#pk-add")) $("#pk-add").onsubmit = async (e) => {
				e.preventDefault();
				const btn = e.target.querySelector("button");
				btn.disabled = true;
				let answer;
				try {
					answer = await P.create(d.ADD);
				} catch (err) {
					say(P.why(err), true);
					btn.disabled = false;
					return;
				}
				const ok = await act({ action: "passkey-add", name: $("#pk-name").value.trim(), password: $("#pk-pass").value, response: JSON.stringify(answer) });
				refocus = "#pk-name";
				route();
				if (!ok) btn.disabled = false;
			};
			main.onclick = async (e) => {
				const drop = e.target.closest("[data-pk-drop]"), name = e.target.closest("[data-pk-name]"), pc = e.target.closest("[data-pc-drop]"), tdb = e.target.closest("[data-td-drop]");
				if (tdb) {
					if (!tdb.classList.contains("sure")) {
						tdb.classList.add("sure", "danger");
						tdb.textContent = tdb.dataset.tdDrop === "all" ? "Yes, stop trusting all" : "Yes, stop trusting it";
						setTimeout(() => { if (tdb.isConnected) { tdb.classList.remove("sure", "danger"); tdb.textContent = tdb.dataset.tdDrop === "all" ? "Stop trusting all" : "Stop trusting"; } }, 5000);
						return;
					}
					tdb.disabled = true;
					if (await act({ action: "trust-delete", user: tdb.dataset.user, id: tdb.dataset.tdDrop })) route(); else tdb.disabled = false;
				} else if (pc) {
					if (!pc.classList.contains("sure")) {
						pc.classList.add("sure", "danger");
						pc.textContent = "Yes, remove it";
						setTimeout(() => { if (pc.isConnected) { pc.classList.remove("sure", "danger"); pc.textContent = "Remove"; } }, 5000);
						return;
					}
					pc.disabled = true;
					if (await act({ action: "device-delete", user: pc.dataset.user, id: pc.dataset.pcDrop })) route(); else pc.disabled = false;
				} else if (drop) {
					if (!drop.classList.contains("sure")) {
						drop.classList.add("sure", "danger");
						drop.textContent = "Yes, remove it";
						setTimeout(() => { if (drop.isConnected) { drop.classList.remove("sure", "danger"); drop.textContent = "Remove"; } }, 5000);
						return;
					}
					drop.disabled = true;
					if (await act({ action: "passkey-delete", user: drop.dataset.user, id: drop.dataset.pkDrop })) route(); else drop.disabled = false;
				} else if (name) {
					const to = prompt("New name for this passkey", name.dataset.current);
					if (to && to.trim()) { if (await act({ action: "passkey-name", user: name.dataset.user, id: name.dataset.pkName, name: to.trim() })) route(); }
				}
			};
			main.onchange = async (e) => {
				const box = e.target.closest("[data-pk-require]");
				if (!box) return;
				box.disabled = true;
				if (await act({ action: "passkey-require", user: box.dataset.pkRequire, to: box.checked ? "require" : "offer" })) route(); else { box.checked = !box.checked; box.disabled = false; }
			};
		},

		/* the account: who, the role and what it allows, its domains, then its trusted devices */
		/* devices (v-list-mdm-devices): every phone, tablet and computer, whose it is, what is known
		   about it and how, and whether it keeps to the device policy */
		async mdm(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Devices</h2>", wait());
			const [tab, id, part] = (arg || "").split("/");
			// a link straight to one part of a device page (#mdm/d/ID/asset)
			if (tab === "d" && part) tabMemory.device = part;
			const [d, ev] = await Promise.all([get("mdm"), tab === "activity" || tab === "d" ? get("mdmevents") : null]);
			if (mine !== state.token) return;
			const all = d.DEVICES.USERS.flatMap((u) => u.DEVICES);
			const manage = d.CAN.manage, pol = d.POLICY;
			const OWN = { own: "Administrator's own", cope: "Handed out", byod: "Personal" };
			const OWN_LONG = { own: "The administrator's own devices", cope: "Devices the administrator hands out", byod: "People's personal devices" };
			const KIND = { phone: "Phone", tablet: "Tablet", computer: "Computer" };
			const SYS = { ios: "iPhone (iOS)", ipados: "iPad (iPadOS)", android: "Android", windows: "Windows", macos: "Mac (macOS)", linux: "Linux" };
			const EVID = { managed: "read by device management", reported: "read on the device", attested: "proven by its security chip", proven: "proven by a passkey", inferred: "worked out", declared: "said by its owner" };
			const status = (x) => (x.COMPROMISED === "yes" && x.STATE !== "retired" ? pill("bad", "ban", "Compromised")
				: x.STATE === "lost" ? pill("bad", "warn", "Lost")
				: x.STATE === "retired" ? pill("off", "off", "Retired")
				: x.COMPLIANCE === "ok" ? pill("good", "ok", "Keeps to the policy")
				: x.COMPLIANCE === "grace" ? pill("warn", "warn", "Needs attention")
				: x.COMPLIANCE === "failing" ? pill("bad", "ban", x.BLOCKED === "yes" ? "Refused at the panel" : "Fails the policy")
				: pill("off", "off", "Not checked in full"));
			const rooted = (x) => (x.ROOTED === "yes" ? " " + pill("warn", "warn", "Rooted") : x.ROOTED === "suspected" ? " " + pill("warn", "warn", "May be rooted") : "");
			/* on the watch list: signed out if it is used again (hcp_mdm_watch) */
			const watched = (x) => ((x.WATCH || {}).ON === "yes" ? " " + pill("warn", "warn", "Watched") : "");
			const seen = (t) => (t ? esc(stamp(t)) : "never");
			const andro = d.ANDROID || {};
			const win = d.WINDOWS || {};
			const apl = d.APPLE || {};
			const tabs = [["", "Inventory"], ["assets", "Assets"], ["software", "Software"], ["map", "Map"], ["report", "Report"], ["enrol", "Enroll a device"], ["policy", "Policy"], ["activity", "Activity"]].concat(d.CAN.manage ? [["control", "Firewall & USB"], ["updates", "Updates"], ["admin", "Admin rights"], ["antivirus", "Antivirus"], ["windows", "Windows management"], ["apple", "Apple management"], ["android", "Android management"]] : [], [["guide", "Guide"]]);
			const nav = `<nav class="mdm-tabs" aria-label="Parts of Devices">${tabs.map(([k, t]) => `<a class="btn" href="#mdm${k ? "/" + k : ""}"${tab === k || (tab === "d" && !k) || (!tab && !k) ? ' aria-current="page"' : ""}>${t}</a>`).join("")}</nav>`;
			const lede = `<p class="lede">Every phone, tablet and computer that is enrolled, whose it is, and whether it keeps to the device policy. Nothing here can lock or erase a device from afar: marking one lost or retiring it takes away its access.</p>`;
			const eventsTable = (list, withDevice) => (list.length
				? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th>${d.CAN.all ? "<th>Account</th>" : ""}${withDevice ? "<th>Device</th>" : ""}<th>What happened</th><th>By</th></tr></thead><tbody>${list.map((e) => `<tr><td class="when">${esc(stamp(e.TS))}</td>${d.CAN.all ? `<td>${esc(e.USER || "everyone")}</td>` : ""}${withDevice ? `<td>${e.DEVICE && all.some((x) => x.ID === e.DEVICE) ? `<a href="#mdm/d/${esc(e.DEVICE)}">${esc(e.NAME || "Device")}</a>` : esc(e.NAME || "")}</td>` : ""}<td>${esc(e.TEXT)}</td><td>${esc(e.ACTOR || "")}</td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>Nothing yet.</b>What happens to devices shows here.</p>`);

			/* USB drives, phones and cameras that were plugged into the organization's PCs (v-list-mdm-control) */
			const usbTable = (list, names) => `<div class="body flush"><div class="scroll"><table class="usb-list"><thead><tr><th>What</th>${names ? "<th>PC</th>" : ""}<th>First</th><th>Last</th></tr></thead><tbody>${list.map((s) => `<tr><td><b>${esc(s.NAME)}</b>${s.OUT === "yes" && s.OK !== "yes" ? " " + pill("bad", "ban", "Kept out") : ""}<span class="sub">${s.KIND === "phone" ? "Phone or camera" : s.DRIVE ? `USB drive, <span class="mono">${esc(s.DRIVE)}</span>` : s.NONE === "yes" ? "USB drive without a serial number of its own: it can't be approved" : "USB drive, its serial number was not read"}</span>${s.DRIVE ? `<span class="sub">${s.OK === "yes" ? pill("good", "ok", "Approved") : `<button class="btn" type="button" data-drive="${esc(s.DRIVE)}" data-name="${esc(s.NAME)}">Approve it</button>`}</span>` : ""}</td>${names ? `<td>${names[s.DEVICE] || ""}</td>` : ""}<td class="when" data-t="First">${s.FIRST ? esc(stamp(s.FIRST)) : "Not known"}</td><td class="when" data-t="Last">${s.LAST ? esc(stamp(s.LAST)) : "Not known"}</td></tr>`).join("")}</tbody></table></div></div>`;
			const USB_SAYS = { "": "no rule: they work as usual", encrypted: "written to only when encrypted", readonly: "read, not written to", approved: "only the approved ones", block: "blocked" };
			const usbSays = (p) => [USB_SAYS[p.USB_STORAGE || ""]].concat(p.USB_STORAGE !== "block" ? [p.NO_USB_RUN === "yes" ? "no programs started from them" : "", p.NO_USB_PHONES === "yes" ? "nothing copied to or from phones and cameras" : ""] : []).filter(Boolean).join("; ");
			const USB_HOURS = [[24, "a day"], [72, "3 days"], [168, "a week"], [720, "30 days"]];

			/* one device's history: a day at a time, newest first, one short line per event */
			const deviceHistory = (list) => {
				if (!list.length) return `<p class="empty"><b>Nothing yet.</b>What happens to this device shows here.</p>`;
				const days = new Map();
				for (const e of list) {
					const t = new Date(e.TS * 1000), key = t.toDateString();
					if (!days.has(key)) days.set(key, { DATE: t, ROWS: [] });
					days.get(key).ROWS.push(e);
				}
				const today = new Date().toDateString(), yday = new Date(Date.now() - 86400000).toDateString();
				return `<div class="body"><div class="dev-feed">${[...days].map(([key, g], i) => `<details class="dev-user"${i === 0 ? " open" : ""}><summary><b>${esc(key === today ? "Today" : key === yday ? "Yesterday" : g.DATE.toLocaleDateString([], { weekday: "short", month: "short", day: "numeric", year: g.DATE.getFullYear() === new Date().getFullYear() ? undefined : "numeric" }))}</b><span class="muted">${plural(g.ROWS.length, "event", "events")}</span></summary>
					<div class="dev-one"><ol class="dev-rows">${g.ROWS.map((e) => `<li><span class="when">${esc(new Date(e.TS * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }))}</span><span>${esc(e.TEXT)}${e.ACTOR && e.ACTOR !== e.USER ? ` <span class="muted">by ${esc(e.ACTOR)}</span>` : ""}</span></li>`).join("")}</ol></div></details>`).join("")}</div></div>`;
			};

			/* ---- one device ---- */
			/* two records that look like one device: said once for each pair, with the way to merge them */
			const sameLines = (list) => {
				const told = new Set();
				return list.flatMap((x) => (x.TWINS || []).map((t) => [x, t])).filter(([x, t]) => {
					const key = [x.ID, t.ID].sort().join();
					return (manage || (x.OWNERSHIP === "byod" && t.OWNERSHIP === "byod" && x.USER === d.ME)) && !told.has(key) && told.add(key);
				}).map(([x, t]) => `<p class="same-line">${pill("warn", "warn", "Same device?")} <span><b>${x.NUMBER > 0 ? "#" + x.NUMBER + " " : ""}${esc(x.NAME)}</b> and <b>${t.NUMBER > 0 ? "#" + t.NUMBER + " " : ""}${esc(t.NAME)}</b> have ${esc(t.WHY.join(", "))}.</span> <button class="btn" type="button" data-same="${esc(x.ID)}" data-twin="${esc(t.ID)}">Compare and merge</button></p>`).join("");
			};
			const sameButtons = () => document.querySelectorAll("[data-same]").forEach((b) => b.onclick = () => {
				const x = all.find((v) => v.ID === b.dataset.same), t = x.TWINS.find((v) => v.ID === b.dataset.twin);
				compareDevices(x.USER, x, t, (kept) => { if (kept && tab === "d" && kept.ID !== id) location.hash = "#mdm/d/" + kept.ID; else route(); });
			});
			if (tab === "d") {
				// (a link to a record that was made one with another leads to the one that stayed)
				const x = all.find((v) => v.ID === id) || all.find((v) => (v.WAS || []).includes(id));
				if (x && x.ID !== id) { location.replace("#mdm/d/" + x.ID); return; }
				if (!x) { main.innerHTML = nav + `<p class="empty"><b>No such device.</b><a href="#mdm">Back to the inventory</a></p>`; return; }
				const val = (p) => (p.ITEM === "idle_lock" ? `${esc(p.VALUE)} min`
					: p.ITEM === "check_in" ? esc(stamp(+p.VALUE))
					: p.ITEM === "updates" ? { auto: "Automatic", manual: "By hand", off: "Off" }[p.VALUE] || esc(p.VALUE)
					: p.ITEM === "rooted" ? { no: "No", yes: "Yes", suspected: "Maybe" }[p.VALUE] || esc(p.VALUE)
					: p.ITEM === "encryption" && p.VALUE === "partial" ? "Partly"
					: p.VALUE === "yes" ? "Yes" : p.VALUE === "no" ? "No" : esc(p.VALUE));
				const why = x.FAILS.length || x.UNKNOWN.length
					? `<ul class="plain-list">${x.FAILS.map((f) => `<li>${pill("bad", "ban", "Fails")} ${esc(f.WHAT)}${f.FIX ? `<span class="sub">To put it right: ${esc(f.FIX)}</span>` : ""}</li>`).join("")}${x.UNKNOWN.map((f) => `<li>${pill("off", "off", "Not known")} ${esc(f.WHAT)}</li>`).join("")}</ul>`
					: `<p class="note">Nothing to put right.</p>`;
				const grace = x.COMPLIANCE === "grace" && x.GRACE_ENDS ? `<p class="note">${((pol[x.GROUP] || {})[x.OWNERSHIP] || {}).ACTION === "block" ? "It will be refused at the panel" : "It counts as failing"} from ${esc(stamp(x.GRACE_ENDS))} unless this is put right.</p>` : "";
				const posture = x.POSTURE.length
					? `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>Value</th><th>How it is known</th><th>When</th></tr></thead><tbody>${x.POSTURE.map((p) => `<tr><td>${esc(p.LABEL)}</td><td><b>${val(p)}</b>${p.NOTE ? `<span class="sub">${esc(p.NOTE)}</span>` : ""}</td><td><span class="evid ${esc(p.EVIDENCE)}">${esc(EVID[p.EVIDENCE] || p.EVIDENCE)}</span></td><td class="when">${seen(p.SEEN)}</td></tr>`).join("")}</tbody></table></div><p class="note pad"><b>Read by device management</b>: the device's own management agent reported it. <b>Read on the device</b>: the check script or the Hestia app on it read this. <b>Proven by its security chip</b>: the phone's security chip signed it, and the signature leads to Google. <b>Proven by a passkey</b>: a passkey that asks for the screen lock was used on it. <b>Worked out</b>: it follows from other facts. <b>Said by its owner</b>: nobody checked.</p>${x.KIND === "computer" && x.STATE === "active" && !x.PROVIDER && !x.POSTURE.some((p) => p.ITEM === "auto_check" && p.VALUE === "yes") ? `<p class="note pad"><b>This computer is checked by hand.</b> What is shown is from the last time somebody ran the computer check on it. Run the check on it again and answer yes to "check in by itself every day", and it reports once a day from then on.</p>` : ""}</div>`
					: `<p class="empty"><b>Nothing is known about it yet.</b>${x.KIND === "computer" ? "Run the computer check on it." : "Sign in to the panel on it with a passkey."}</p>`;
				const refusedWhy = (r) => { const m = /^([A-Za-z/]+): (\d+)$/.exec(r.RESULT || ""); return x.PROVIDER === "apple" ? esc(r.RESULT || "it gave no reason") : m ? `it would not take “${esc(m[1])}” (answer ${esc(m[2])}), so the whole rule was left out` : r.RESULT === "507" ? "Windows left the whole rule out" : `answer ${esc(r.RESULT)}: this Windows edition or a protection on the PC does not take it`; };
				const RULE = { kept: ["good", "ok", "Taken"], refused: ["bad", "ban", "Refused"], waiting: ["off", "off", "Waiting for its next call"], "taking back": ["off", "off", "Being taken back"] };
				const given = (x.RULES || []).length
					? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Rule</th><th>What it said</th><th>When</th></tr></thead><tbody>${x.RULES.map((r) => `<tr><td>${esc(r.LABEL)}</td><td>${pill(...(RULE[r.STATE] || RULE.waiting))}${r.STATE === "refused" ? `<span class="sub">${refusedWhy(r)}</span>` : ""}</td><td class="when">${seen(r.WHEN)}</td></tr>`).join("")}</tbody></table></div><p class="note pad">“Taken” means ${x.PROVIDER === "apple" ? "the device" : x.PROVIDER === "app" ? "the phone" : "Windows"} accepted the setting. Whether ${x.PLATFORM === "windows" ? "the PC" : "it"} keeps to it shows under “How it is protected” after its next call.</p></div>`
					: "";
				const mineDev = x.USER === d.ME;
				const W = Object.assign({ ON: "no", SINCE: 0, WHY: "", SEEN: 0, LAST: 0, SIGHTINGS: [] }, x.WATCH || {});
				const cap = (t) => String(t || "").charAt(0).toUpperCase() + String(t || "").slice(1);
				const sightBox = !W.SIGHTINGS.length ? "" : block(`<h2>Seen again while watched</h2><p>the newest first</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>How</th><th>From</th><th>What was done</th></tr></thead><tbody>${W.SIGHTINGS.map((s) => `<tr><td class="when">${esc(stamp(s.TS))}${s.COUNT > 1 ? `<span class="sub">${esc(num(s.COUNT))} times, until ${esc(stamp(s.LAST))}</span>` : ""}</td><td>${esc(cap(s.HOW))}</td><td>${s.IP ? `<span class="mono">${esc(s.IP)}</span>${s.PLACE ? `<span class="sub">${esc(s.PLACE)}</span>` : ""}` : x.OWNERSHIP === "byod" ? "Not kept (a personal device)" : "Not known"}</td><td>${esc(cap(s.DONE))}</td></tr>`).join("")}</tbody></table></div></div>`);
				const u = `data-user="${esc(x.USER)}" data-id="${esc(x.ID)}"`;
				const act1 = x.STATE === "retired" ? "" : `<form class="field" id="md-name"><label class="sr" for="md-name-in">Name</label><input class="text" id="md-name-in" value="${esc(x.NAME)}" maxlength="60" autocomplete="off" required><button class="btn">Rename</button></form>`;
				const imei = x.KIND !== "computer" && x.STATE !== "retired" && (mineDev || manage) ? `<form class="field" id="md-imei" style="margin-top:10px"><label for="md-imei-in">IMEI</label><input id="md-imei-in" value="${esc(x.IMEI)}" maxlength="20" inputmode="numeric" placeholder="15 digits: dial *#06# on it" autocomplete="off"><button class="btn">Save</button></form>` : "";
				const hwRows = (x.HARDWARE || []).map((h) => `<tr><td>${esc(h.LABEL)}</td><td><b>${esc(h.VALUE)}</b></td><td><span class="evid ${esc(h.EVIDENCE)}">${esc(h.EVIDENCE === "declared" ? "typed in" : h.EVIDENCE === "inferred" ? (x.KIND === "computer" ? "worked out" : "from what its browser says") : EVID[h.EVIDENCE] || h.EVIDENCE)}</span></td></tr>`).join("");
				const hwEdit = x.STATE !== "retired" && (mineDev || manage) ? `<form class="field pad" id="md-what"><label for="md-maker-in">Maker</label><input class="text" id="md-maker-in" value="${esc(x.MAKER)}" maxlength="60" autocomplete="off"><label for="md-model-in">Model</label><input class="text" id="md-model-in" value="${esc(x.MODEL)}" maxlength="80" autocomplete="off"><button class="btn">Save</button></form><p class="note pad">Type what the device is sold as when the dashboard has it wrong or only knows its model number. Empty a box to go back to what was worked out.</p>` : "";
				const hardware = `<div class="body flush">${hwRows ? `<div class="scroll"><table><thead><tr><th>What</th><th>Value</th><th>How it is known</th></tr></thead><tbody>${hwRows}</tbody></table></div>` : `<p class="empty"><b>Nothing is known about what it is yet.</b>${x.KIND === "computer" ? "Run the computer check on it again." : "Type its maker and model below."}</p>`}${x.KIND !== "computer" && !x.HARDWARE.some((h) => h.ITEM === "model" && h.VALUE !== x.MODEL_CODE) && x.MODEL_CODE ? `<p class="note pad">Only its model number is known. An administrator can fetch the list that gives Android model numbers their names (v-update-mdm-models), or type the model below.</p>` : ""}${hwEdit}</div>`;
				const lost = x.STATE === "active" && (mineDev || manage) ? `<p class="actions" style="margin-top:12px"><button class="btn danger" data-md="lost" data-sure="Yes, mark it lost" ${u}>Mark lost</button><label class="check"><input type="checkbox" id="md-lost-watch" checked> Sign it out if it's used again</label></p><p class="note">Marking it lost takes its access away now: its passkeys, trusted browsers and sign-in certificate are removed and the account's open sessions are closed. With the box ticked it also goes on the watch list: if it shows up again, the account's panel sessions from that address are closed and the account and the main administrator are told.</p>` : "";
				/* live location: the phone says where it is by itself, as often as picked */
				const track = (x.APP_EXTRA || {}).TRACK || { EVERY: 0 };
				const canTrack = manage && x.PROVIDER === "app" && x.APP_OWNER === "yes" && x.OWNERSHIP !== "byod" && x.STATE !== "retired";
				const watching = canTrack && track.WATCH_UNTIL > Date.now() / 1000;
				/* apps put on it from here: kept on the server, installed by the Hestia app without asking */
				const canPush = canTrack, apks = d.APKS || [];
				const mb = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");
				const pushBox = !canPush ? "" : block(`<h2>Put an app on it</h2><p>installed without asking, as the phone's owner</p>`, `<div class="body">
					${apks.length ? `<form class="field" id="md-push"><label for="md-push-in">App</label><select id="md-push-in">${apks.map((a) => `<option value="${esc(a.SHA)}">${esc(a.LABEL)} ${esc(a.VERSION)}</option>`).join("")}</select><label class="sr" for="md-push-pass">Your password</label><input id="md-push-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn primary">Install</button></form>
					<p class="note" style="margin-top:6px">The same password lets you remove an app from the list below.</p>` : `<p class="note">No app is kept here yet. Add one below, then install it.</p><div class="field"><label class="sr" for="md-push-pass">Your password</label><input id="md-push-pass" type="password" placeholder="Your password, to remove an app below" autocomplete="current-password"></div>`}
					<h3 class="sub-h">Apps kept here</h3>
					${apks.length ? `<div class="scroll"><table><thead><tr><th>App</th><th>Version</th><th class="num">Size</th><th>On phones</th><th></th></tr></thead><tbody>${apks.map((a) => `<tr><td>${esc(a.LABEL)}<span class="sub mono">${esc(a.PACKAGE)}</span></td><td class="mono">${esc(a.VERSION)}</td><td class="num">${esc(mb(a.SIZE))}</td><td>${a.ON.length ? plural(a.ON.length, "phone", "phones") : "none"}</td><td><button class="btn danger" type="button" data-apk-del="${esc(a.SHA)}" data-sure="Yes, delete it">Delete</button></td></tr>`).join("")}</tbody></table></div>` : ""}
					<form class="field" id="md-apk-add" style="margin-top:10px"><label for="md-apk-file">Add an app (.apk)</label><input id="md-apk-file" type="file" accept=".apk,application/vnd.android.package-archive"><label class="sr" for="md-apk-name">Its name</label><input class="text" id="md-apk-name" placeholder="Its name (optional)" maxlength="80" autocomplete="off"><button class="btn">Add</button></form>
					<p class="note" style="margin-top:6px">Up to 256 MB. Only apps from a source you trust: the phone installs whatever is kept here when told to. Deleting an app here leaves it on the phones that have it.</p></div>`);
				const liveBox = !canTrack && !track.EVERY ? "" : block(`<h2>Live location</h2><p>${track.EVERY ? `on: every ${esc(everyWords(track.EVERY))}${track.BY ? ", set by " + esc(track.BY) : ""}, ${esc(stamp(track.SINCE))}` : "off: it says where it is only when asked (Find it)"}</p>`, `<div class="body">
					${canTrack ? `<form class="field" id="md-track"><label for="md-track-in">How often it says where it is</label><select id="md-track-in">${TRACK.map(([n, t]) => `<option value="${n}"${n === track.EVERY ? " selected" : ""}>${t}</option>`).join("")}</select><label class="sr" for="md-track-pass">Your password</label><input id="md-track-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn">Set</button></form>` : ""}
					${canTrack ? `<h3 class="sub-h">Watch it live</h3>${watching ? `<p class="live-on"><span class="live-dot" aria-hidden="true"></span>Being watched live${track.WATCH_BY ? ", started by " + esc(track.WATCH_BY) : ""}. <button class="btn" type="button" id="md-watch-stop">Stop</button></p>` : `<form class="field" id="md-watch"><label class="sr" for="md-watch-pass">Your password</label><input id="md-watch-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn primary">Watch live</button></form>`}<p class="note" style="margin-top:8px">The phone says where it is every second and the map moves with it, like a navigation app, for as long as this page is open. It stops a minute or so after the page closes, or when you press Stop, and goes back to the pace set above. It keeps the GPS on, so the phone's battery runs down faster while you watch.</p>` : ""}
					<p class="note"${canTrack ? ' style="margin-top:10px"' : ""}>Every 15 seconds to 5 minutes keeps its GPS on: the phone shows a notice that its location is shared, and it uses the battery noticeably. Every 15 minutes or more comes when Android lets it, so it can be a few minutes late. The places are kept 7 days and listed under Location history, on or off. A personal phone is never followed.</p></div>`);
				/* where it has been: live places and Find it answers of the last 7 days, live location on or off */
				const hist = (x.APP_EXTRA || {}).HISTORY || [];
				const HIST_RANGE = [[3600, "Last hour"], [86400, "Last 24 hours"], [259200, "Last 3 days"], [604800, "Last 7 days"]];
				const histBox = !hist.length ? "" : block(`<h2>Location history</h2><p id="md-hist-count">${plural((x.APP_EXTRA || {}).HISTORY_ALL || hist.length, "place", "places")} in the last 7 days</p>`, `<div class="body flush">
					<form class="field pad" id="md-hist" onsubmit="return false"><label for="md-hist-range">Show</label><select id="md-hist-range">${HIST_RANGE.map(([n, t]) => `<option value="${n}"${n === 86400 ? " selected" : ""}>${t}</option>`).join("")}</select></form>
					<div class="scroll" style="max-height:420px"><table><thead><tr><th>When</th><th>Where</th><th class="num">Within</th><th class="num">Speed</th><th>How</th></tr></thead><tbody id="md-hist-rows"></tbody></table></div><p class="note pad" id="md-hist-note"></p></div>`);
				const a = x.ASSET;
				const assetBox = !a ? "" : manage
					? block(`<h2>Asset record</h2><a class="end" href="#mdm/labels/${esc(x.ID)}">Print its label</a><p>${a.UPDATED ? `last changed ${esc(stamp(a.UPDATED))}${a.UPDATED_BY ? " by " + esc(a.UPDATED_BY) : ""}` : "not filled in yet"}</p>`, `<form class="body asset-form" id="md-asset">
						<div class="asset-grid">
							<label><span>Status</span><select name="status"><option value=""${a.STATUS_SET === "no" ? " selected" : ""}>From its state (${esc(ASSET_STATUS[a.STATUS])})</option>${Object.entries(ASSET_STATUS).map(([k, t]) => `<option value="${k}"${a.STATUS_SET === "yes" && a.STATUS === k ? " selected" : ""}>${t}</option>`).join("")}</select></label>
							${ASSET_FIELDS.map(([k, t, type, max]) => `<label><span>${t}</span><input name="${k}" ${type === "date" ? 'type="date"' : type === "cost" ? 'inputmode="decimal" placeholder="0.00"' : type === "int" ? 'type="number" min="1" max="600" step="1"' : `type="text" maxlength="${max}"`} value="${esc(a[k.toUpperCase()] === "" ? "" : type === "cost" ? Number(a[k.toUpperCase()]).toFixed(2) : a[k.toUpperCase()])}" autocomplete="off"></label>`).join("")}
						</div>
						<label class="asset-notes"><span>Notes</span><textarea name="notes" rows="3" maxlength="1000">${esc(a.NOTES)}</textarea></label>
						<p class="actions"><button class="btn primary">Save the asset record</button></p>
					</form>`)
					: block(`<h2>Asset record</h2><a class="end" href="#mdm/labels/${esc(x.ID)}">Print its label</a><p>kept by the administrators</p>`, `<div class="body"><dl class="asset-dl">
						<dt>Status</dt><dd>${assetStatus(a)}</dd>
						${ASSET_FIELDS.filter(([k]) => a[k.toUpperCase()] !== "").map(([k, t, type]) => `<dt>${t}</dt><dd>${type === "cost" ? money(a[k.toUpperCase()]) : type === "int" ? esc(plural(a[k.toUpperCase()], "month", "months")) : k === "warranty_until" ? warrantyWords(a.WARRANTY_UNTIL) : type === "date" ? esc(ymd(a[k.toUpperCase()])) : esc(a[k.toUpperCase()])}</dd>`).join("")}
						${a.NOTES ? `<dt>Notes</dt><dd class="asset-note">${esc(a.NOTES)}</dd>` : ""}
					</dl></div>`);
				const S = d.DEVICES.ASSET_SETTINGS || { AUDIT_MONTHS: 12, AUDIT_WARN_DAYS: 30 };
				const RK = d.DEVICES.REPAIR_KINDS || {};
				const outBox = !a ? "" : (() => {
					const c = a.ACCEPT;
					const accepted = !c ? ""
						: c.STATE === "pending" ? `<p style="margin-top:12px">${pill("warn", "warn", "Waiting for them to accept it")} asked ${esc(stamp(c.ASKED))}. The link was shown once, at check-out; check it in and out again for a new one.</p>`
						: c.STATE === "accepted" ? `<p style="margin-top:12px">${pill("good", "ok", "Accepted")} by ${esc(c.NAME)}, ${esc(stamp(c.ANSWERED))}</p>${c.SIGNATURE ? `<img class="asset-sig" src="${esc(c.SIGNATURE)}" alt="${esc("Signature of " + c.NAME)}">` : ""}`
						: c.STATE === "declined" ? `<p style="margin-top:12px">${pill("bad", "warn", "Declined")} ${esc(stamp(c.ANSWERED))}. Check it in when it comes back.</p>`
						: c.STATE === "expired" ? `<p style="margin-top:12px">${pill("off", "off", "Not answered")}: the link expired.</p>` : "";
					if (a.OUT_SINCE) {
						return block(`<h2>Who has it</h2><p>checked out ${esc(stamp(a.OUT_SINCE))}</p>`, `<div class="body"><dl class="asset-dl"><dt>Checked out to</dt><dd><b>${esc(a.ASSIGNED_TO)}</b></dd>${a.LOCATION ? `<dt>Kept at</dt><dd>${esc(a.LOCATION)}</dd>` : ""}${a.DUE_BACK ? `<dt>Due back</dt><dd>${a.OVERDUE === "yes" ? `<span class="asset-warn gone">was due ${esc(ymd(a.DUE_BACK))}</span>` : esc(ymd(a.DUE_BACK))}</dd>` : ""}</dl>${accepted}
							${manage ? `<form class="asset-form" id="md-checkin" style="margin-top:16px"><h3 class="sub-h">Check it in</h3><div class="asset-grid"><label><span>Now it is</span><select name="status">${["in_stock", "in_repair", "lost", "retired"].map((k) => `<option value="${k}">${ASSET_STATUS[k]}</option>`).join("")}</select></label><label><span>Where it now is</span><input name="location" maxlength="120" placeholder="${esc(a.LOCATION || "Where it is kept")}" autocomplete="off"></label><label><span>Note</span><input name="note" maxlength="300" autocomplete="off"></label></div><p class="actions"><button class="btn primary">Check in</button></p></form>` : ""}</div>`);
					}
					const canOut = manage && x.STATE !== "retired" && !["in_repair", "lost", "retired", "disposed"].includes(a.STATUS);
					return block(`<h2>Who has it</h2><p>${a.ASSIGNED_TO ? `assigned to ${esc(a.ASSIGNED_TO)}, not checked out` : "not checked out"}</p>`, canOut
						? `<form class="body asset-form" id="md-checkout"><div class="asset-grid"><label><span>Hand it to</span><input name="person" maxlength="80" required value="${esc(a.ASSIGNED_TO)}" autocomplete="off"></label><label><span>Where it will be kept</span><input name="location" maxlength="120" placeholder="${esc(a.LOCATION)}" autocomplete="off"></label><label><span>Due back (for a loan)</span><input name="due" type="date" min="${localDay()}"></label><label><span>Note</span><input name="note" maxlength="300" autocomplete="off"></label></div>
							<label class="asset-check"><input type="checkbox" name="accept" value="yes"> Ask them to accept it: a link to sign, good for 30 days</label><p class="actions"><button class="btn primary">Check out</button></p></form>`
						: `<div class="body"><p class="note">${manage ? `It is ${esc((ASSET_STATUS[a.STATUS] || a.STATUS).toLowerCase())}: set it in stock or in use to hand it out.` : "Administrators check devices out and in."}</p></div>`);
				})();
				const valueBox = !a || a.COST === "" ? "" : block(`<h2>Value</h2><p>${a.DEP_MONTHS ? `straight-line over ${plural(a.DEP_MONTHS, "month", "months")}` : "not depreciated"}</p>`, `<div class="body"><dl class="asset-dl"><dt>Cost</dt><dd>${money(a.COST)}${a.PURCHASED ? `, bought ${esc(ymd(a.PURCHASED))}` : ""}</dd>${a.VALUE !== ""
					? `<dt>Worth now</dt><dd><b>${money(a.VALUE)}</b></dd><dt>Fully depreciated</dt><dd>${esc(ymd(a.DEP_END))}${a.DEP_FLOOR !== "" && a.DEP_FLOOR > 0 ? `, then worth ${money(a.DEP_FLOOR)}` : ""}</dd>`
					: `<dt>Worth now</dt><dd class="muted">${a.DEP_MONTHS ? "add the day it was bought to work it out" : manage ? "fill in “Depreciated over” in the asset record to work it out" : "not worked out"}</dd>`}</dl></div>`);
				const auditBox = !a ? "" : block(`<h2>Audits</h2><p>every ${plural(S.AUDIT_MONTHS, "month", "months")}, unless a date is picked</p>`, `<div class="body"><dl class="asset-dl"><dt>Last audit</dt><dd>${a.LAST_AUDIT ? esc(stamp(a.LAST_AUDIT)) : "never"}</dd><dt>Next audit</dt><dd>${auditWords(a) || "none: it is " + esc((ASSET_STATUS[a.STATUS] || "").toLowerCase())}</dd></dl>
					${manage && a.AUDIT_STATE !== "none" ? `<form class="asset-form" id="md-audit" style="margin-top:16px"><h3 class="sub-h">Audit it now</h3><div class="asset-grid"><label><span>Where it is</span><input name="location" maxlength="120" value="${esc(a.LOCATION)}" autocomplete="off"></label><label><span>Note</span><input name="note" maxlength="300" autocomplete="off"></label><label><span>Next audit (empty: in ${plural(S.AUDIT_MONTHS, "month", "months")})</span><input name="next" type="date" min="${localDay(1)}"></label></div><p class="actions"><button class="btn primary">Record the audit</button></p></form>` : ""}</div>`);
				const fixCost = !a ? 0 : a.REPAIRS.reduce((t, r) => t + (r.COST === "" ? 0 : Number(r.COST)), 0);
				const repairBox = !a ? "" : block(`<h2>Repairs and maintenance</h2><p>${a.REPAIRS.length ? plural(a.REPAIRS.length, "record", "records") + (fixCost ? `, ${money(fixCost)} in all` : "") : "none yet"}</p>`,
					(a.REPAIRS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>Started</th><th>Finished</th><th>By</th><th class="num">Cost</th>${manage ? "<th></th>" : ""}</tr></thead><tbody>${a.REPAIRS.map((r) => `<tr><td><b>${esc(r.TITLE)}</b><span class="sub">${esc([RK[r.KIND] || r.KIND, r.NOTES].filter(Boolean).join(", "))}</span></td><td class="when">${esc(ymd(r.STARTED))}</td><td class="when">${r.FINISHED ? esc(ymd(r.FINISHED)) : pill("warn", "warn", "Open")}</td><td>${esc(r.VENDOR)}</td><td class="num">${money(r.COST)}</td>${manage ? `<td class="asset-acts">${r.FINISHED ? "" : `<button class="btn" type="button" data-rfin="${esc(r.ID)}">Finished today</button>`}<button class="btn" type="button" data-rdel="${esc(r.ID)}">Delete</button></td>` : ""}</tr>`).join("")}</tbody></table></div></div>` : "")
					+ (manage ? `<form class="body asset-form" id="md-repair"><h3 class="sub-h">Add a record</h3><div class="asset-grid"><label><span>Kind</span><select name="kind">${Object.entries(RK).map(([k, t]) => `<option value="${esc(k)}"${k === "repair" ? " selected" : ""}>${esc(t)}</option>`).join("")}</select></label><label><span>What is done</span><input name="title" maxlength="120" required autocomplete="off"></label><label><span>By (shop or vendor)</span><input name="vendor" maxlength="80" autocomplete="off"></label><label><span>Started</span><input name="started" type="date" value="${localDay()}"></label><label><span>Finished</span><input name="finished" type="date"></label><label><span>Cost</span><input name="cost" inputmode="decimal" placeholder="0.00" autocomplete="off"></label></div><label class="asset-notes"><span>Notes</span><textarea name="notes" rows="2" maxlength="1000"></textarea></label><p class="actions"><button class="btn primary">Add the record</button></p></form>`
						: a.REPAIRS.length ? "" : `<p class="empty"><b>None yet.</b>Repairs and maintenance show here.</p>`));
				const loans = a ? loansOf(x) : [];
				const loanBox = !loans.length ? "" : block(`<h2>Loan history</h2><p>${plural(loans.length, "loan", "loans")}, newest first</p>`, `<div class="body flush"><div class="scroll"><table class="loan-table"><thead>${loanHead(null)}</thead><tbody>${loans.map((l) => loanRow(l, null)).join("")}</tbody></table></div></div>`);
				const logBox = !a || !a.LOG.length ? "" : block(`<h2>Check-outs, check-ins and audits</h2><p>${plural(a.LOG.length, "entry", "entries")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>What</th><th>Who</th><th>Where</th><th>Note</th><th>By</th></tr></thead><tbody>${a.LOG.map((l) => `<tr><td class="when">${esc(stamp(l.TS))}</td><td>${esc(ASSET_LOG[l.KIND] || l.KIND)}${l.DUE ? `<span class="sub">${l.KIND === "audit" ? "next audit" : "due back"} ${esc(ymd(l.DUE))}</span>` : ""}</td><td>${esc(l.PERSON)}</td><td>${esc(l.LOCATION)}</td><td>${esc(l.NOTE)}</td><td>${esc(l.ACTOR)}</td></tr>`).join("")}</tbody></table></div></div>`);
				const managing = !manage ? "" : block("<h2>Manage</h2><p>for administrators</p>", `<div class="body">
					${x.STATE === "retired" ? "" : `<form class="field" id="md-own"><label for="md-own-in">Whose it is</label><select id="md-own-in">${Object.keys(OWN).map((k) => `<option value="${k}"${k === x.OWNERSHIP ? " selected" : ""}>${OWN[k]}</option>`).join("")}</select><button class="btn">Change</button></form>`}
					<form class="field" id="md-note" style="margin-top:10px"><label class="sr" for="md-note-in">Note</label><input class="text wide" id="md-note-in" value="${esc(x.NOTE)}" maxlength="300" placeholder="Note (only administrators see it)" autocomplete="off"><button class="btn">Save note</button></form>
					${x.KIND !== "computer" && x.STATE !== "retired" ? `<form class="field" id="md-root" style="margin-top:10px"><label for="md-root-in">Rooted or jailbroken</label><select id="md-root-in">${[["no", "No"], ["yes", "Yes"], ["suspected", "Maybe"]].map(([k, t]) => `<option value="${k}"${k === x.ROOTED ? " selected" : ""}>${t}</option>`).join("")}</select><button class="btn">Set</button></form>` : ""}
					<h3 class="sub-h">These ask for your password</h3>
					<div class="field"><label class="sr" for="md-pass">Your password</label><input id="md-pass" type="password" placeholder="Your password" autocomplete="current-password"></div>
					<p class="actions" style="margin-top:10px">
						${x.PROVIDER === "android" && x.STATE !== "retired" ? `<button class="btn" data-md="lock" ${u}>Lock its screen now</button><button class="btn danger" data-md="wipe" data-sure="Yes, erase it" data-pass="1" ${u}>Erase it</button>` : ""}
						${x.PROVIDER === "app" && x.STATE === "active" && (x.REMOTE || {}).ALLOWED === "yes" && (x.REMOTE || {}).ON === "yes" ? `<button class="btn primary" data-remote="1" data-name="${esc(x.NAME)}" ${u}${x.REMOTE.READY === "yes" && x.REMOTE.ONLINE === "yes" ? "" : " disabled"}>Remote control</button>` : ""}
						${x.PROVIDER === "app" && x.APP_OWNER === "yes" && x.STATE !== "retired" ? `<button class="btn" data-md="locate" data-pass="1" ${u}>Find it</button>` : ""}
						${x.PROVIDER === "app" && x.APP_OWNER === "yes" && x.STATE !== "retired" ? `<button class="btn" data-md="lock" ${u}>Lock its screen now</button><button class="btn" data-md="restart" data-sure="Yes, restart it" ${u}>Restart it</button><button class="btn danger" data-md="wipe" data-sure="Yes, erase it" data-pass="1" ${u}>Erase it</button>` : ""}
						${x.PROVIDER === "app" && x.STATE !== "retired" ? `<button class="btn" data-md="unmanage" data-sure="${x.APP_OWNER === "yes" ? "Yes, let it go" : "Yes, stop its reports"}" ${u}>${x.APP_OWNER === "yes" ? "Take out of management" : "Stop the app's reports"}</button>` : ""}
						${x.PROVIDER === "windows" && x.STATE !== "retired" ? `<button class="btn" data-md="restart" data-sure="Yes, restart it" ${u}>Restart it</button><button class="btn" data-md="unmanage" data-sure="Yes, take it out" ${u}>Take out of management</button><button class="btn danger" data-md="wipe" data-sure="Yes, erase it" data-pass="1" ${u}>Erase it</button>` : ""}
						${x.PROVIDER === "apple" && x.STATE !== "retired" ? `<button class="btn" data-md="lock" ${u}>Lock it now</button><button class="btn" data-md="restart" data-sure="Yes, restart it" ${u}>Restart it</button><button class="btn" data-md="unmanage" data-sure="Yes, take it out" ${u}>Take out of management</button><button class="btn danger" data-md="wipe" data-sure="Yes, erase it" data-pass="1" ${u}>Erase it</button>` : ""}
						${x.STATE === "lost" ? `<button class="btn" data-md="found" data-pass="1" ${u}>Mark found</button>` : ""}
						${W.ON === "yes" ? `<button class="btn" data-md="signout" data-value="no" data-pass="1" ${u}>Stop watching</button>` : x.STATE !== "retired" ? `<button class="btn" data-md="signout" data-value="yes" data-pass="1" data-sure="Yes, watch it" ${u}>Sign it out if it's used again</button>` : ""}
						${x.STATE === "retired" ? "" : x.COMPROMISED === "yes"
							? `<button class="btn" data-md="compromised" data-value="no" data-pass="1" ${u}>Clear the emergency</button>`
							: `<button class="btn danger" data-md="compromised" data-value="yes" data-pass="1" data-sure="Yes, it is compromised" ${u}>Emergency: it is compromised</button>`}
						${x.KIND !== "computer" && x.STATE !== "retired" ? (x.ROOT_ALLOWED === "yes"
							? `<button class="btn" data-md="allow-root" data-value="no" data-pass="1" ${u}>Stop allowing it rooted</button>`
							: `<button class="btn" data-md="allow-root" data-value="yes" data-pass="1" ${u}>Allow it although rooted</button>`) : ""}
						${x.STATE !== "retired" ? `<button class="btn danger" data-md="retire" data-sure="Yes, retire it" data-pass="1" ${u}>Retire</button>` : `<button class="btn danger" data-md="delete" data-sure="Yes, delete the record" ${u}>Delete the record</button>`}
					</p>
					${x.PROVIDER === "android" && x.STATE !== "retired" ? `<p class="note" style="margin-top:10px">Erase resets a wholly managed device to new, or removes the work profile from one that has only that. It can't be undone, and it happens the next time the device is online. Lock locks the screen (of a work profile: the work side).</p>` : ""}
					${x.PROVIDER === "app" && x.STATE === "active" && (x.REMOTE || {}).ON === "yes" ? `<p class="note" style="margin-top:10px">${(x.REMOTE || {}).ALLOWED !== "yes" ? "Remote control is only for the organization's own phones: this one is personal." : x.REMOTE.READY !== "yes" ? "Remote control: not turned on on the phone yet. In the Hestia app, under Remote access, follow the steps." : x.REMOTE.ONLINE !== "yes" ? "Remote control: the phone is not connected now" + (x.REMOTE.SEEN ? " (last connected " + esc(new Date(x.REMOTE.SEEN * 1000).toLocaleString()) + ")" : "") + ". It may be off or without a network." : "Remote control: the phone is connected. It shows a red frame and a notification while a session is open, and the session is written to its history."}</p>` : ""}
					${x.PROVIDER === "app" && x.STATE !== "retired" && x.APP_OWNER === "yes" ? `<p class="note" style="margin-top:10px">The Hestia app is this phone's device owner. It keeps the phone to the policy and reads its IMEI and serial number. Lock, restart and erase happen within seconds when the phone is connected for remote access, otherwise at its next check-in (every 12 hours, or when Check now is pressed on it). Erase resets the phone to new; it can't be undone. Taking it out of management lifts the rules and the app lets go of the phone.</p>` : ""}
					${x.PROVIDER === "app" && x.STATE !== "retired" && x.APP_OWNER !== "yes" ? `<p class="note" style="margin-top:10px">It reports through the Hestia app every 12 hours. The app only reads: it can't lock or erase the phone. To take its access away, mark it lost or retire it.</p>
						${x.OWNERSHIP !== "byod" ? `<h3 class="sub-h">Device owner</h3><p class="note">Made the phone's device owner, the app also reads the IMEI and serial number, keeps the phone to the policy, and lets the dashboard lock, restart and erase it. A new phone: use the second QR code under <a href="#mdm/enrol">Enroll a device</a>. A phone already in use, without a reset:</p>
						<ol class="plain-list"><li>On the phone, remove every account in Settings, Passwords and accounts (Google and others). Android allows a device owner only on a phone without accounts; add them back afterwards.</li><li>Turn on USB debugging (Settings, About phone, tap Build number seven times; then System, Developer options) and connect the phone to a computer with Android's platform tools.</li><li>Run: <span class="mono">adb shell dpm set-device-owner app.hestiakit.devicecheck/.AdminReceiver</span></li><li>Add the accounts back, turn USB debugging off, and press Check now in the app.</li></ol>` : ""}` : ""}
					${x.PROVIDER === "windows" && x.STATE !== "retired" ? `<p class="note" style="margin-top:10px">A managed PC is told at its next call: every ${esc(Math.round((win.POLL_MINUTES || 480) / 60))} hours, when someone signs in on it, or at once when Sync is pressed on it (Settings, Accounts, Access work or school, the connection, Info). Erase resets Windows and removes everything on the PC; it can't be undone. Windows has no lock from afar for a PC: mark it lost instead.</p>` : ""}
					${x.PROVIDER === "apple" && x.STATE !== "retired" ? `<p class="note" style="margin-top:10px">Apple's push service tells it within seconds when it is online, else when it next is. Erase resets it to new and removes everything on it; it can't be undone.${x.PLATFORM === "macos" ? " A Mac locked or erased from here asks for a six-digit code: it is in the History tab." : " An iPhone or iPad locked from here opens with its own passcode."}</p>` : ""}
					${x.STATE !== "retired" || W.ON === "yes" ? `<p class="note" style="margin-top:10px">${W.ON === "yes" ? "It is on the watch list: every time it comes to the panel or checks in, the account's panel sessions from that address are closed and the account and the main administrator are told (once an hour at most). Stop watching, or marking it found, ends that." : "“Sign it out if it's used again” puts it on the watch list: every time it comes to the panel or checks in, the account's panel sessions from that address are closed and you are told. For a device its owner still uses every day, that is the same as blocking it."}</p>` : ""}
					<p class="note" style="margin-top:10px">Retiring takes the device's access away for good and keeps its record. Erase the device itself first: see the checklist in the <a href="#mdm/guide">guide</a>.</p></div>`);
				main.innerHTML = nav + `<p class="lede"><a href="#mdm">Inventory</a> / ${esc(x.NAME)}</p>${sameLines([x])}
					<div class="grid">${block(`<h2>${swatch(pinColour(all, x.ID))}${devNo(x)}${esc(x.NAME)}</h2><p>${esc(KIND[x.KIND] || x.KIND)}${x.MODEL ? ", " + esc([x.MAKER, x.MODEL].filter(Boolean).join(" ")) : ""}</p>${status(x)}${rooted(x)}${watched(x)}${x.COMPROMISED === "yes" ? `<p class="dev-emergency" role="alert"><b>Emergency: marked compromised.</b> Its access is taken away, and its check-ins no longer free the network it uses from CrowdSec's bans. Clear it under Manage once the device is safe again.</p>` : ""}${W.ON === "yes" ? `<p class="dev-watch" role="status"><b>Watched since ${esc(stamp(W.SINCE))}${W.WHY ? " (" + esc(W.WHY) + ")" : ""}.</b> If it is used again, the account's panel sessions from that address are closed, and the account and the main administrator are told. ${W.SEEN ? `Seen again ${plural(W.SEEN, "time", "times")}, last ${esc(stamp(W.LAST))}: see History.` : "Not seen since."}</p>` : ""}`,
						`<div class="body"><dl class="facts"><div><dt>Account</dt><dd>${esc(x.USER)}</dd></div><div><dt>Whose it is</dt><dd>${esc(OWN[x.OWNERSHIP] || x.OWNERSHIP)}</dd></div><div><dt>System</dt><dd>${esc(x.OS || SYS[x.PLATFORM] || "Unknown")}${x.OS_VERSION && !String(x.OS).includes(x.OS_VERSION) ? " " + esc(x.OS_VERSION) : ""}</dd></div><div><dt>Enrolled</dt><dd>${seen(x.ENROLLED)}</dd></div><div><dt>Last seen</dt><dd>${seen(x.LAST_SEEN)}</dd></div>${x.SERIAL ? `<div><dt>Serial number</dt><dd class="mono">${esc(x.SERIAL)}</dd></div>` : ""}${x.IMEI ? `<div><dt>IMEI</dt><dd class="mono">${esc(x.IMEI)}<span class="sub">${x.IMEI_FROM === "managed" ? "read by device management" : "said by its owner"}</span></dd></div>` : ""}<div><dt>Passkeys on it</dt><dd>${x.LINKS.PASSKEYS.length ? x.LINKS.PASSKEYS.map((k) => esc(k.NAME)).join(", ") : "None"}</dd></div></dl>
						${x.OWNERSHIP === "byod" ? `<p class="note" style="margin-top:12px">A personal device: its serial number, hardware details, network adapters and address are not kept (its IMEI only if its owner typed it in), and its owner can see when somebody else looked at it.</p>` : ""}
						<div style="margin-top:14px">${act1}${imei}${lost}</div></div>`)}</div>
					${itemTabs("device", "About this device", [
						["policy", "Policy", `<div class="grid">${block("<h2>Does it keep to the policy?</h2>", `<div class="body">${why}${grace}</div>`)}</div>`],
						["protection", "Protection", `<div class="grid">${block("<h2>How it is protected</h2><p>and how that is known</p>", posture)}</div>`],
						["hardware", "Hardware", `<div class="grid">${block("<h2>What it is</h2><p>maker, model and hardware</p>", hardware)}</div>`],
						["asset", "Asset", assetBox ? `<div class="grid">${outBox}${assetBox}${valueBox}${auditBox}${repairBox}${loanBox}${logBox}</div>` : ""],
						["rules", "Rules", given ? `<div class="grid">${block(`<h2>Rules it was given</h2><p>by ${x.PROVIDER === "app" ? "the Hestia app" : x.PROVIDER === "apple" ? "Apple management" : "Windows management"}, from the device policy</p>`, given)}</div>` : ""],
						["health", "Health", appHealth(x)],
						["where", "Where it is", x.WHERE || liveBox || histBox ? `<div class="grid">${liveBox}${x.WHERE ? block(`<h2>Where it is</h2><p id="md-where-words">${esc(whereWords(x.WHERE))}</p><p class="where-addr">${addrSpot(x)}</p><a class="end" href="#mdm/map">Every device</a>`, `${watching ? `<p class="live-bar pad" id="md-live" aria-live="polite"><span class="live-dot" aria-hidden="true"></span><b>Live</b> <span id="md-live-text">waiting for the phone…</span><label class="live-follow"><input type="checkbox" id="md-live-follow" checked> Follow</label></p>` : ""}<div class="smap" id="md-map"></div><p class="note pad">${hist.length > 1 ? "The line is where it went in the period picked under Location history; pick a row there to put the pin on it. " : ""}${track.EVERY ? "This page follows it while it is open." : "This is where it was then, not where it is now."}${x.WHERE.ACCURACY > 9 ? " The ring shows how sure the position is." : ""}${x.PROVIDER === "app" && x.APP_OWNER === "yes" && manage ? " <b>Find it</b>, under Manage, asks the phone again." : ""} The map's pictures are OpenStreetMap's; this server fetched them, so your browser asked nothing of anyone else.</p>`) : ""}${histBox}</div>` : ""],
						["apps", x.KIND === "computer" ? "Programs" : "Apps", x.KIND === "computer" ? (x.OWNERSHIP === "byod" ? "" : `<div class="grid">${manage && x.PLATFORM === "windows" && x.STATE !== "retired" ? block("<h2>Program updates</h2><p>from Microsoft's public catalog</p>", `<div class="flush" id="md-upd"><p class="empty">Reading the updates…</p></div>`) : ""}${block("<h2>Programs</h2><p>programs, Store apps and browser extensions on it</p>", `<div class="body flush" id="md-apps"><p class="empty">Reading the list…</p></div>`)}</div>`) : (x.PROVIDER === "app" && x.APP_OWNER === "yes") || (x.PROVIDER === "apple" && x.OWNERSHIP !== "byod") ? `<div class="grid">${pushBox}${block("<h2>Apps</h2><p>installed on it, as it last reported</p>", `<div class="body flush" id="md-apps"><p class="empty">Reading the list…</p></div>`)}</div>` : ""],
						["desk", "Remote desktop", manage && ["windows", "macos"].includes(x.PLATFORM) && x.KIND === "computer" && x.OWNERSHIP !== "byod" && x.STATE !== "retired" ? `<div class="grid">${block(`<h2>Remote desktop</h2><p>${x.PLATFORM === "macos" ? "Its screen" : "Its screen, or a desktop of your own"}, in this browser</p>`, `<div class="flush" id="md-desk"><p class="empty">Looking for the computer…</p></div>`)}</div>` : ""],
						["antivirus", "Antivirus", manage && x.PLATFORM === "windows" && x.KIND === "computer" && x.OWNERSHIP !== "byod" && x.STATE !== "retired" ? `<div class="grid">${block("<h2>Antivirus</h2><p>how it stands, what it found, what it skips</p>", `<div class="flush" id="md-av"><p class="empty">Reading the antivirus…</p></div>`)}</div>` : ""],
						["agent", "Agent", manage && x.PLATFORM === "windows" && x.KIND === "computer" && x.OWNERSHIP !== "byod" && x.STATE !== "retired" ? `<div class="grid">${block("<h2>Agent</h2><p>one program that keeps the rest set up and up to date</p>", `<div class="flush" id="md-agent"><p class="empty">Reading the agent…</p></div>`)}</div>` : ""],
						["shell", "Command shell", manage && x.PLATFORM === "windows" && x.KIND === "computer" && x.OWNERSHIP !== "byod" && x.STATE !== "retired" ? `<div class="grid">${block("<h2>Command shell</h2><p>Windows PowerShell on the PC, after a sign-in of the PC</p>", `<div class="flush" id="md-shell"><p class="empty">Looking for the computer…</p></div>`)}</div>` : ""],
						["usb", "USB drives", manage && ["windows", "macos"].includes(x.PLATFORM) && x.OWNERSHIP !== "byod" && x.STATE !== "retired" ? `<div class="grid" id="md-usb">${block("<h2>USB drives</h2>", `<p class="empty">Reading the list…</p>`)}</div>` : ""],
						["logs", "Logs", x.PROVIDER === "app" && x.APP_OWNER === "yes" && manage ? `<div class="grid">${block("<h2>Logs</h2><p>security and network, where the policy turns them on</p>", `<div class="body" id="md-logs"><p class="note">${esc(((x.APP_EXTRA || {}).LOGS || {}).SECURITY || 0)} security events and ${esc(((x.APP_EXTRA || {}).LOGS || {}).NETWORK || 0)} app and server pairs kept (30 days). Showing them asks for your password.</p><form class="field" id="md-logs-form"><label class="sr" for="md-logs-pass">Your password</label><input id="md-logs-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn" id="md-logs-show">Show the logs</button></form></div>`)}</div>` : ""],
						["manage", "Manage", managing ? `<div class="grid">${managing}</div>` : ""],
						["history", "History", `<div class="grid">${sightBox}${block(`<h2>What happened to it</h2><p>last 90 days</p>`, deviceHistory(ev.EVENTS.filter((e) => e.DEVICE === x.ID)))}</div>`],
					])}`;
				if ($("#md-upd")) showUpdates(x);
				if ($("#md-agent")) showAgent(x);
				if ($("#md-av")) showAv(x);
				if ($("#md-shell")) showShell(x);
				if ($("#md-desk")) showDesk(x, x.REMOTE && x.REMOTE.SETUP ? x.REMOTE : null);
				if ($("#md-usb")) (async () => {
					let c;
					try { c = await get("mdmcontrol"); } catch (err) { c = null; }
					const box = $("#md-usb");
					if (mine !== state.token || !box) return;
					if (!c || !c.PCS) { box.innerHTML = block("<h2>USB drives</h2>", `<p class="empty">The list could not be read. Reload the page to try again.</p>`); return; }
					const mac = x.PLATFORM === "macos", it = mac ? "Mac" : "PC", under = mac ? `<a href="#mdm/apple">Apple management</a>` : `<a href="#mdm/windows">Windows management</a>`;
					const pc = (mac ? c.MACS || [] : c.PCS).find((p) => p.ID === x.ID) || {}, list = c.USB.filter((s) => s.DEVICE === x.ID), p = (mac ? c.MAC_POLICY || {} : c.POLICY)[x.OWNERSHIP] || {};
					const rule = p.USB_STORAGE || p.NO_USB_RUN === "yes" || p.NO_USB_PHONES === "yes";
					box.innerHTML = block(`<h2>What it may do with USB drives</h2><p>${pc.USB_UNTIL ? `everything, until ${esc(stamp(pc.USB_UNTIL))}` : esc(usbSays(p))}</p>`, `<div class="body">
						${pc.MANAGED !== "yes" ? `<p>${pill("off", "off", "Not managed")} This ${it} is not under ${under}, so it can't be given rules.</p>` : pc.GETS !== "yes" ? `<p>${pill("warn", "warn", "Gets no rules")} ${mac ? `The rules are off under ${under}.` : `Under ${under}, “Send the rules to” leaves this PC out.`}</p>` : ""}
						${rule || pc.USB_UNTIL ? `<form class="field" id="md-usb-form" style="margin-top:10px">${pc.USB_UNTIL ? "" : `<label for="md-usb-for">Allow USB drives for</label><select id="md-usb-for">${USB_HOURS.map(([h, w]) => `<option value="${h}">${w}</option>`).join("")}</select>`}<label class="sr" for="md-usb-pass">Your password</label><input id="md-usb-pass" type="password" placeholder="Your password" autocomplete="current-password" required><button class="btn">${pc.USB_UNTIL ? "End it now" : "Allow"}</button></form>
						<p class="note" style="margin-top:10px">${mac ? "The Mac is told straight away, if it is on and online. The end reaches it within half an hour." : `The PC hears of it at its next call, and Windows applies it ${p.USB_STORAGE === "approved" ? "when the drive is plugged in again" : "after a restart"}. The same goes for the end.`}</p>` : `<p class="note">The <a href="#mdm/policy/${mac ? "mac" : "windows"}">policy for ${mac ? "Macs" : "Windows"}</a> has no rule on USB drives.</p>`}</div>`)
						+ (mac ? "" : block(`<h2>What was plugged in</h2><p>${plural(list.length, "device", "devices")}</p>`, list.length ? usbTable(list) + `<p class="note pad">As Windows remembers it, at the last computer check. What is on a drive is never read.</p>` : `<p class="empty"><b>No list yet, or nothing was ever plugged in.</b>The computer check brings it: run it on this PC.</p>`));
					box.onclick = (e) => { const b = e.target.closest("[data-drive]"); if (b) { state.drive = { ref: b.dataset.drive, name: b.dataset.name }; location.hash = "#mdm/control"; } };
					const f = $("#md-usb-form");
					if (f) f.onsubmit = async (e) => {
						e.preventDefault();
						if (await act({ action: "mdm-usb", user: x.USER, id: x.ID, value: pc.USB_UNTIL ? "0" : $("#md-usb-for").value, password: $("#md-usb-pass").value })) route();
					};
				})();
				if ($("#md-apps")) x.KIND === "computer" ? showPrograms(x, Math.round((win.POLL_MINUTES || 480) / 60)) : showApps(x, canPush);
				const assetForm = $("#md-asset");
				if (assetForm) assetForm.onsubmit = async (e) => {
					e.preventDefault();
					const fields = Object.fromEntries(new FormData(assetForm));
					if (await act({ action: "mdm-asset", user: x.USER, id: x.ID, fields: JSON.stringify(fields) })) route();
				};
				sameButtons();
				const assetAct = (sel, action) => {
					const f = $(sel);
					if (f) f.onsubmit = async (e) => {
						e.preventDefault();
						if (await act({ action, user: x.USER, id: x.ID, fields: JSON.stringify(Object.fromEntries(new FormData(f))) })) route();
					};
				};
				assetAct("#md-checkin", "mdm-checkin");
				assetAct("#md-audit", "mdm-audit");
				assetAct("#md-repair", "mdm-repair-add");
				const outForm = $("#md-checkout");
				if (outForm) outForm.onsubmit = async (e) => {
					e.preventDefault();
					const fields = Object.fromEntries(new FormData(outForm));
					const r = await act({ action: "mdm-checkout", user: x.USER, id: x.ID, fields: JSON.stringify(fields) });
					if (!r) return;
					if (!r.LINK) { route(); return; }
					// the acceptance link: shown this once, as a link and a QR code to scan
					const link = `https://${location.host}/mdm/accept.php?t=${r.LINK}`;
					outForm.innerHTML = `<h3 class="sub-h">Checked out. Give ${esc(fields.person)} this link to accept it</h3>
						<p class="note">It shows only now, works once and lasts ${plural(r.DAYS || 30, "day", "days")}. They can scan the QR code with their phone.</p>
						${window.hcpQR ? `<div class="mdm-qr">${hcpQR.svg(link, "QR code for the link to accept the device")}</div>` : ""}<p class="mono asset-link">${esc(link)}</p>
						<p class="actions"><button class="btn" type="button" id="md-acc-copy">Copy the link</button> <button class="btn primary" type="button" id="md-acc-done">Done</button></p>`;
					$("#md-acc-copy").onclick = async () => { try { await navigator.clipboard.writeText(link); say("Copied."); } catch (err) { say("Copy it by hand.", true); } };
					$("#md-acc-done").onclick = () => route();
				};
				document.querySelectorAll("[data-rfin]").forEach((b) => b.onclick = async () => {
					const r = (a.REPAIRS || []).find((q) => String(q.ID) === b.dataset.rfin);
					if (!r) return;
					const fields = { kind: r.KIND, title: r.TITLE, vendor: r.VENDOR, started: r.STARTED, finished: localDay() < r.STARTED ? r.STARTED : localDay(), cost: r.COST === "" ? "" : Number(r.COST).toFixed(2), notes: r.NOTES };
					if (await act({ action: "mdm-repair-change", user: x.USER, id: x.ID, repair: b.dataset.rfin, fields: JSON.stringify(fields) })) route();
				});
				document.querySelectorAll("[data-rdel]").forEach((b) => b.onclick = async () => {
					// a second press deletes: one slip of the mouse does not
					if (!b.dataset.sure) { b.dataset.sure = "1"; b.textContent = "Press again to delete"; b.classList.add("danger"); return; }
					if (await act({ action: "mdm-repair-delete", user: x.USER, id: x.ID, repair: b.dataset.rdel })) route();
				});
				const pushForm = $("#md-push");
				if (pushForm) pushForm.onsubmit = async (e) => {
					e.preventDefault();
					const pass = $("#md-push-pass");
					if (!pass.value) { say("Type your password first.", true); pass.focus(); return; }
					if (await act({ action: "mdm-install", user: x.USER, id: x.ID, value: $("#md-push-in").value, password: pass.value })) route();
				};
				const addForm = $("#md-apk-add");
				if (addForm) addForm.onsubmit = async (e) => {
					e.preventDefault();
					const file = $("#md-apk-file").files[0];
					if (!file) { say("Pick the app's .apk file.", true); return; }
					const f = new FormData();
					f.set("action", "mdm-apk-add");
					f.set("value", $("#md-apk-name").value.trim());
					f.set("file", file);
					const b = addForm.querySelector("button");
					b.disabled = true; b.textContent = "Adding…";
					const ok = await send(f);
					b.disabled = false; b.textContent = "Add";
					if (ok) route();
				};
				main.querySelectorAll("[data-apk-del]").forEach((b) => b.onclick = async () => {
					if (!b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = b.dataset.sure; return; }
					if (await act({ action: "mdm-apk-delete", value: b.dataset.apkDel })) route();
				});
				/* speed in miles an hour; below 1 is standing still */
				const mph = (h) => (h.SPEED === undefined ? "" : h.SPEED * 2.23694 < 1 ? "still" : `${Math.round(h.SPEED * 2.23694)} mph`);
				const histWords = (h) => `${h.HOW === "find" ? "Find it" + (h.BY ? ", asked by " + h.BY : "") : "Live location"}, ${stamp(h.AT)}, to within ${num(h.ACCURACY)} m${mph(h) ? ", " + mph(h) : ""}`;
				/* the map is drawn once; later the pin and the line move on it, keeping its zoom and place */
				let whereMap = null, picked = null;
				const drawWhere = (pin, keep) => {
					picked = pin || null;
					const range = +(($("#md-hist-range") || {}).value || 86400), from = Date.now() / 1000 - range;
					const shown = hist.filter((h) => h.AT >= from);
					const p = pin || (x.WHERE ? { lat: x.WHERE.LAT, lon: x.WHERE.LON, acc: x.WHERE.ACCURACY, note: whereWords(x.WHERE) } : shown.length ? { lat: shown[shown.length - 1].LAT, lon: shown[shown.length - 1].LON, acc: shown[shown.length - 1].ACCURACY, note: histWords(shown[shown.length - 1]) } : null);
					if (p && $("#md-map") && !watching) {
						const pin1 = [{ ...p, name: x.NAME, color: pinColour(all, x.ID) }], line = shown.map((h) => ({ lat: h.LAT, lon: h.LON }));
						if (keep && whereMap && $("#md-map").querySelector(".sm-view")) whereMap.set(pin1, line, false);
						else whereMap = streetMap($("#md-map"), pin1, line);
					}
					const rows = $("#md-hist-rows");
					if (!rows) return shown;
					const newest = shown.slice().reverse(), cut = newest.slice(0, 300);
					rows.innerHTML = cut.length ? cut.map((h) => `<tr class="pick" tabindex="0" data-at="${h.AT}"><td class="when">${esc(stamp(h.AT))}</td><td class="mono">${esc(h.LAT.toFixed(5) + ", " + h.LON.toFixed(5))}</td><td class="num">${num(h.ACCURACY)} m</td><td class="num"${h.SPEED_HOW === "worked out" ? ' title="Worked out from the distance to the place before"' : ""}>${esc(mph(h))}${h.SPEED_HOW === "worked out" && mph(h) ? "*" : ""}</td><td>${h.HOW === "find" ? `Find it${h.BY ? `<span class="sub">asked by ${esc(h.BY)}</span>` : ""}` : "Live location"}</td></tr>`).join("") : `<tr><td colspan="5" class="empty">Nothing in this period.</td></tr>`;
					$("#md-hist-note").textContent = (newest.length > cut.length ? `The newest 300 of ${num(newest.length)} are listed; the map shows them all. ` : "") + "Places are kept 7 days. Pick a row to show it on the map. Speed is the GPS's own reading; * marks one worked out from the distance to the place before.";
					return shown;
				};
				drawWhere();
				fillAddresses();
				if ($("#md-hist-range")) $("#md-hist-range").onchange = () => drawWhere();
				if ($("#md-hist-rows")) {
					const pickRow = (tr) => {
						const h = tr && hist.find((v) => String(v.AT) === tr.dataset.at);
						if (!h) return;
						drawWhere({ lat: h.LAT, lon: h.LON, acc: h.ACCURACY, note: histWords(h) });
						const m = $("#md-map"); if (m) m.scrollIntoView({ block: "nearest", behavior: "smooth" });
					};
					$("#md-hist-rows").onclick = (e) => pickRow(e.target.closest("tr[data-at]"));
					$("#md-hist-rows").onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pickRow(e.target.closest("tr[data-at]")); } };
				}
				const trackForm = $("#md-track");
				if (trackForm) trackForm.onsubmit = async (e) => {
					e.preventDefault();
					const pass = $("#md-track-pass");
					if (!pass.value) { say("Type your password first.", true); pass.focus(); return; }
					if (await act({ action: "mdm-track", user: x.USER, id: x.ID, value: $("#md-track-in").value, password: pass.value })) route();
				};
				const watchForm = $("#md-watch");
				if (watchForm) watchForm.onsubmit = async (e) => {
					e.preventDefault();
					const pass = $("#md-watch-pass");
					if (!pass.value) { say("Type your password first.", true); pass.focus(); return; }
					if (await act({ action: "mdm-watch", user: x.USER, id: x.ID, value: "on", password: pass.value })) route();
				};
				if ($("#md-watch-stop")) $("#md-watch-stop").onclick = async () => { if (await act({ action: "mdm-watch-stop", user: x.USER, id: x.ID })) route(); };
				/* watching live, smoothly: the phone says where it is every second; the page plays its track
				   back DELAY behind, moving between fixes it already has, so the pin never stops and waits.
				   Past the newest fix it carries on along its speed and heading for a moment, and any jump
				   is eased away. */
				clearTimeout(following);
				if (watching && $("#md-map")) {
					const token = state.token, start = x.WHERE || hist[hist.length - 1], mapEl = $("#md-map"), follow = $("#md-live-follow");
					const MPH = 2.23694, buf = [];
					// how far behind it plays: a second more than the usual gap between fixes (a phone
					// lying still may send less often than asked), at least 2.5 s
					let DELAY = 2500, since = Math.floor(Date.now() / 1000) - 120, last = null, offset = null, target = null, shown = null, heading, lastFrame = performance.now(), map = null, told = 0;
					if (start) map = streetMap(mapEl, [{ lat: start.LAT, lon: start.LON, acc: start.ACCURACY, name: x.NAME, color: pinColour(all, x.ID) }], [], { live: true });
					const compass = (b) => ["north", "north-east", "east", "south-east", "south", "south-west", "west", "north-west"][Math.round(b / 45) % 8];
					const moving = (spd) => spd !== undefined && spd !== null && spd * MPH >= 1;
					const turn = (a, b, k) => (a + ((((b - a) % 360) + 540) % 360 - 180) * k + 360) % 360;
					const tell = () => {
						if (!last) return;
						const ago = Math.max(0, Math.round(Date.now() / 1000 - last.AT));
						$("#md-live-text").textContent = [last.SPEED !== undefined ? (moving(last.SPEED) ? `${Math.round(last.SPEED * MPH)} mph` : "standing still") : "", last.HEADING !== undefined && moving(last.SPEED) ? "heading " + compass(last.HEADING) : "", `to within ${num(last.ACCURACY)} m`, ago < 3 ? "just now" : `${ago} s ago`].filter(Boolean).join(", ");
					};
					// where the phone was at time t: between two fixes, or a little past the newest one
					const where = (t) => {
						const n = buf.length - 1;
						if (t <= buf[0].t) return { ...buf[0] };
						if (t >= buf[n].t) {
							const p = buf[n];
							if (!moving(p.spd) || p.brg === undefined || p.brg === null) return { ...p };
							const m = p.spd * (Math.min(3000, t - p.t) / 1000), r = (p.brg * Math.PI) / 180;
							return { ...p, lat: p.lat + (m * Math.cos(r)) / 111320, lon: p.lon + (m * Math.sin(r)) / (111320 * Math.cos((p.lat * Math.PI) / 180)) };
						}
						let i = n - 1;
						while (i > 0 && buf[i].t > t) i--;
						const a = buf[i], b = buf[i + 1], k = (t - a.t) / Math.max(1, b.t - a.t);
						return { lat: a.lat + (b.lat - a.lat) * k, lon: a.lon + (b.lon - a.lon) * k, acc: a.acc + (b.acc - a.acc) * k, spd: b.spd, brg: b.brg };
					};
					const frame = (now) => {
						if (token !== state.token || !mapEl.isConnected) return;
						requestAnimationFrame(frame);
						const dt = Math.min(250, now - lastFrame);
						lastFrame = now;
						if (target === null || !buf.length) return;
						// the clock never jumps: it runs a little fast or slow (more when far off) until it is where it should be
						const gap = target - (offset === null ? target : offset), rate = Math.abs(gap) > 1000 ? 0.3 : 0.05;
						offset = offset === null || Math.abs(gap) > 15000 ? target : offset + Math.max(-rate * dt, Math.min(rate * dt, gap));
						const t = now + offset, p = where(t), k = 1 - Math.exp(-dt / 180);
						shown = shown ? { lat: shown.lat + (p.lat - shown.lat) * k, lon: shown.lon + (p.lon - shown.lon) * k, acc: p.acc } : { lat: p.lat, lon: p.lon, acc: p.acc };
						if (moving(p.spd) && p.brg !== undefined && p.brg !== null) heading = heading === undefined ? p.brg : turn(heading, p.brg, k);
						const trail = [];
						for (const b of buf) { if (b.t > t) break; trail.push(b); }
						trail.push(shown);
						const pin = [{ ...shown, brg: moving(p.spd) ? heading : undefined, name: x.NAME, color: pinColour(all, x.ID) }];
						if (map && map.moving()) follow.checked = false;
						if (!map) map = streetMap(mapEl, pin, trail, { live: true });
						else map.set(pin, trail, follow.checked);
					};
					requestAnimationFrame(frame);
					const look = async () => {
						if (token !== state.token) return;
						let r = {};
						try {
							const res = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ token: TOKEN, action: "mdm-live", user: x.USER, id: x.ID, since }) });
							r = await res.json();
						} catch (err) { r = {}; }
						if (token !== state.token || !$("#md-live")) return;
						const L = r.LIVE;
						if (L) {
							for (const p of L.PLACES) {
								const t = p.T || p.AT * 1000;
								since = Math.max(since, p.AT);
								if (buf.length && t <= buf[buf.length - 1].t) continue;
								buf.push({ t, lat: p.LAT, lon: p.LON, acc: p.ACCURACY, spd: p.SPEED, brg: p.HEADING });
								last = p;
							}
							if (buf.length > 7200) buf.splice(0, buf.length - 7200);
							if (buf.length && last && L.PLACES.includes(last)) {
								// the playback clock should run DELAY behind the newest fix
								const gaps = buf.slice(-11).map((b, i, a) => (i ? b.t - a[i - 1].t : 0)).slice(1).sort((a, b) => a - b);
								if (gaps.length) DELAY = Math.min(12000, Math.max(2500, gaps[gaps.length >> 1] + 1000));
								const want = buf[buf.length - 1].t - DELAY - performance.now();
								target = target === null ? want : target + (want - target) * 0.3;
							}
							if (Date.now() - told > 900) { tell(); told = Date.now(); }
							if (!L.WATCH_UNTIL) { $("#md-live").innerHTML = `<b>The live view ended.</b> <a href="#" onclick="location.reload();return false">Reload</a> to watch again.`; return; }
						}
						following = setTimeout(look, 1000);
					};
					look();
				}
				/* while live location is on, the page follows the phone: it looks again as often as the phone reports */
				if (!watching && track.EVERY && track.EVERY <= 900 && x.WHERE) {
					const token = state.token;
					let seen = x.WHERE.AT, addrAt = { lat: x.WHERE.LAT, lon: x.WHERE.LON };
					const look = async () => {
						if (token !== state.token) return;
						const panel = $("#md-map") && $("#md-map").closest(".itab-panel");
						if (document.hidden || (panel && panel.hidden) || $(".sm-view.moving") || main.contains(document.activeElement) && document.activeElement.matches("input, select, textarea")) { following = setTimeout(look, 5000); return; }
						try {
							const d2 = await get("mdm"), y = d2.DEVICES.USERS.flatMap((u) => u.DEVICES).find((v) => v.ID === x.ID);
							if (token !== state.token) return;
							if (y && y.WHERE && y.WHERE.AT !== seen) {
								// only the map, the line under "Where it is" and the location history change
								seen = y.WHERE.AT;
								x.WHERE = y.WHERE;
								x.APP_EXTRA = y.APP_EXTRA;
								const fresh = (y.APP_EXTRA || {}).HISTORY || [];
								if (!$("#md-hist-rows") && fresh.length) { route(); return; }
								hist.splice(0, hist.length, ...fresh);
								if ($("#md-where-words")) $("#md-where-words").textContent = whereWords(x.WHERE);
								if ($("#md-hist-count")) $("#md-hist-count").textContent = `${plural((x.APP_EXTRA || {}).HISTORY_ALL || hist.length, "place", "places")} in the last 7 days`;
								drawWhere(picked, true);
								// the address is looked up again only once the phone has moved more than 25 m
								const spot = $(".where-addr .addr"), moved = Math.hypot((x.WHERE.LAT - addrAt.lat) * 111320, (x.WHERE.LON - addrAt.lon) * 111320 * Math.cos(x.WHERE.LAT * Math.PI / 180));
								if (spot && moved > 25) { addrAt = { lat: x.WHERE.LAT, lon: x.WHERE.LON }; spot.dataset.at = x.WHERE.AT; fillAddresses(); }
							}
						} catch (err) { /* tried again next time */ }
						following = setTimeout(look, Math.max(15, track.EVERY) * 1000);
					};
					following = setTimeout(look, Math.max(15, track.EVERY) * 1000);
				}
				if ($("#md-logs-form")) $("#md-logs-form").onsubmit = (ev) => { ev.preventDefault(); showLogs(x); };
				const form = (sel, fields) => { const f = $(sel); if (f) f.onsubmit = async (e) => { e.preventDefault(); if (await act({ user: x.USER, id: x.ID, ...fields() })) route(); }; };
				form("#md-name", () => ({ action: "mdm-name", value: $("#md-name-in").value.trim() }));
				form("#md-own", () => ({ action: "mdm-ownership", value: $("#md-own-in").value }));
				form("#md-imei", () => ({ action: "mdm-imei", value: $("#md-imei-in").value.trim() }));
				const what = $("#md-what");
				if (what) what.onsubmit = async (e) => {
					e.preventDefault();
					let ok = true;
					for (const [key, now, was] of [["maker", $("#md-maker-in").value.trim(), x.MAKER], ["model", $("#md-model-in").value.trim(), x.MODEL]]) {
						if (ok && now !== was) ok = !!(await act({ user: x.USER, id: x.ID, action: "mdm-" + key, value: now }));
					}
					if (ok) route();
				};
				form("#md-note", () => ({ action: "mdm-note", value: $("#md-note-in").value.trim() }));
				form("#md-root", () => ({ action: "mdm-rooted", value: $("#md-root-in").value }));
				main.onclick = async (e) => {
					const rb = e.target.closest("[data-remote]");
					if (rb) {
						const p = $("#md-pass");
						if (!p.value) { say("Type your password first.", true); p.focus(); return; }
						rb.disabled = true;
						const r = await act({ action: "mdm-remote", user: rb.dataset.user, id: rb.dataset.id, password: p.value });
						rb.disabled = false;
						if (r && r.REMOTE) { p.value = ""; openRemote(r.REMOTE, rb.dataset.name || "Phone"); }
						return;
					}
					const b = e.target.closest("[data-md]");
					if (!b) return;
					const f = { action: "mdm-" + b.dataset.md, user: b.dataset.user, id: b.dataset.id };
					if (b.dataset.value !== undefined) f.value = b.dataset.value;
					if (b.dataset.md === "lost" && $("#md-lost-watch") && !$("#md-lost-watch").checked) f.value = "nowatch";
					if (b.dataset.pass) {
						const p = $("#md-pass");
						if (!p.value) { say("Type your password first.", true); p.focus(); return; }
						f.password = p.value;
					}
					if (b.dataset.sure && !b.classList.contains("sure")) {
						const was = b.textContent;
						b.classList.add("sure");
						b.textContent = b.dataset.sure;
						setTimeout(() => { if (b.isConnected) { b.classList.remove("sure"); b.textContent = was; } }, 5000);
						return;
					}
					b.disabled = true;
					if (await act(f)) { if (b.dataset.md === "delete") location.hash = "#mdm"; else route(); } else b.disabled = false;
				};
				return;
			}

			/* ---- the report: totals, what fails and why, what is not known, what happened ---- */
			if (tab === "labels") {
				/* asset labels to print: a QR code that opens the device's Asset tab here, and a Code 128
				   barcode of its asset tag (or its number) for a handheld scanner, as in Snipe-IT */
				const owned = all.filter((x) => x.ASSET).sort((p, q) => (p.NUMBER || 1e9) - (q.NUMBER || 1e9));
				const LAYOUT = {
					sheet30: ["Avery 5160 or 8160: 30 on a letter sheet, 2⅝ × 1 in", 30],
					sheet10: ["Avery 5163 or 8163: 10 on a letter sheet, 4 × 2 in", 10],
					roll: ["Label printer: one 2¼ × 1¼ in label at a time", 1],
				};
				let layout = "sheet30";
				try { layout = LAYOUT[localStorage.getItem("hcpLabelLayout")] ? localStorage.getItem("hcpLabelLayout") : layout; } catch (e) { /* private mode */ }
				const picked = new Set(id && owned.some((x) => x.ID === id) ? [id] : owned.map((x) => x.ID));
				main.innerHTML = nav + `<div class="rp-noprint"><p class="lede">Labels to stick on the devices the organization owns. The QR code opens the device's Asset tab in this dashboard (after signing in); the barcode holds its asset tag, or its number when it has none, which the search on the Assets page finds.</p>`
					+ (owned.length
						? `<div class="grid">${block("<h2>Labels</h2><p>pick the devices and the paper</p>", `<form class="body asset-form" id="lb-form" onsubmit="return false"><div class="asset-grid"><label><span>Paper</span><select id="lb-layout">${Object.entries(LAYOUT).map(([k, [t]]) => `<option value="${k}"${k === layout ? " selected" : ""}>${esc(t)}</option>`).join("")}</select></label><label><span>Start at label (to use a sheet already started)</span><input id="lb-skip" type="number" min="1" max="30" value="1"></label></div>
							<fieldset class="lb-pick"><legend>Devices</legend><label class="asset-check"><input type="checkbox" id="lb-all"${picked.size === owned.length ? " checked" : ""}> All ${plural(owned.length, "device", "devices")}</label>${owned.map((x) => `<label class="asset-check"><input type="checkbox" data-lb="${esc(x.ID)}"${picked.has(x.ID) ? " checked" : ""}> ${swatch(pinColour(all, x.ID))}#${esc(x.NUMBER)} ${esc(x.NAME)}${x.ASSET.TAG ? ` <span class="muted">tag ${esc(x.ASSET.TAG)}</span>` : ""}</label>`).join("")}</fieldset>
							<p class="actions"><button class="btn primary" type="button" id="lb-print">Print</button> <a class="btn" href="#mdm/assets">Back to Assets</a></p><p class="note">In the print window, pick the actual size (100%, no "fit to page") and no margins or headers.</p></form>`)}</div></div>
							<div class="lbl-pages" id="lb-pages"></div>`
						: `<div class="grid">${block("<h2>Labels</h2>", `<p class="empty"><b>No devices the organization owns yet.</b>Labels are for its assets.</p>`)}</div></div>`);
				if (!owned.length) return;
				const base = `${location.origin}${location.pathname}`;
				const label = (x) => {
					const a = x.ASSET, code = a.TAG || `#${x.NUMBER}`;
					return `<div class="lbl"><div class="lbl-qr">${window.hcpQR ? hcpQR.svg(`${base}#mdm/d/${x.ID}/asset`, `QR code for ${x.NAME}`) : ""}</div><div class="lbl-text"><b>#${esc(x.NUMBER)} ${esc(x.NAME)}</b>${a.TAG ? `<span>Tag ${esc(a.TAG)}</span>` : ""}${x.SERIAL ? `<span>SN ${esc(x.SERIAL)}</span>` : x.MODEL ? `<span>${esc(x.MODEL)}</span>` : ""}<div class="lbl-bar">${code128(code, "Barcode " + code)}</div><span class="lbl-code">${esc(code)}</span></div></div>`;
				};
				const draw = () => {
					const per = LAYOUT[layout][1];
					const skip = per > 1 ? Math.max(0, Math.min(per - 1, (+$("#lb-skip").value || 1) - 1)) : 0;
					const cells = Array(skip).fill(`<div class="lbl blank"></div>`).concat(owned.filter((x) => picked.has(x.ID)).map(label));
					const pages = [];
					for (let i = 0; i < cells.length; i += per) pages.push(`<div class="lbl-page">${cells.slice(i, i + per).join("")}</div>`);
					const box = $("#lb-pages");
					box.dataset.layout = layout;
					box.innerHTML = pages.join("") || `<p class="empty rp-noprint"><b>No device picked.</b>Tick the devices to print.</p>`;
					$("#lb-print").disabled = !picked.size;
				};
				$("#lb-layout").onchange = (e) => { layout = e.target.value; try { localStorage.setItem("hcpLabelLayout", layout); } catch (err) { /* private mode */ } draw(); };
				$("#lb-skip").oninput = draw;
				$("#lb-all").onchange = (e) => {
					document.querySelectorAll("[data-lb]").forEach((c) => { c.checked = e.target.checked; if (c.checked) picked.add(c.dataset.lb); else picked.delete(c.dataset.lb); });
					draw();
				};
				document.querySelectorAll("[data-lb]").forEach((c) => c.onchange = () => {
					if (c.checked) picked.add(c.dataset.lb); else picked.delete(c.dataset.lb);
					$("#lb-all").checked = picked.size === owned.length;
					draw();
				});
				$("#lb-print").onclick = () => window.print();
				draw();
				return;
			}
			if (tab === "antivirus") {
				/* antivirus on the organization's computers, and this server's own (v-list-mdm-antivirus) */
				const v = await get("mdmantivirus");
				if (mine !== state.token) return;
				if (!v || !v.PCS) { main.innerHTML = nav + `<p class="empty"><b>${esc((v && v.error) || "Antivirus could not be read.")}</b></p>`; return; }
				const link = (p) => `<a class="rk-name" href="#mdm/d/${esc(p.ID)}/antivirus">${esc(p.PC || p.NAME)}</a>`;
				const open = v.THREATS.filter((t) => t.OPEN === "yes"), added = v.EXCLUSIONS.filter((e) => e.EARLY !== "yes");
				const quiet = v.PCS.filter((p) => !p.SEEN), off = v.PCS.filter((p) => p.SEEN && p.RUNS !== "yes"), old = v.PCS.filter((p) => p.SEEN && p.CURRENT === "no");
				const scans = (p) => { const f = p.DEFENDER; return !f ? `<span class="sub">only Defender tells</span>` : `${f.QUICK ? esc(AV.day(f.QUICK)) : "never"}<span class="sub">full: ${f.FULL ? esc(AV.day(f.FULL)) : "never"}</span>`; };
				const pcs = v.PCS.map((p) => `<tr><td data-t="Computer">${link(p)}<span class="sub">${esc(p.USER)}</span></td>
					<td data-t="Antivirus">${p.WANTED !== "yes" ? pill("off", "off", "Switched off") : p.AGENT !== "yes" ? pill("off", "off", "No agent") : !p.SEEN ? pill("warn", "warn", "Waiting for the PC") : AV.runs(p)}<span class="sub">${esc(p.PRODUCT || (p.SEEN ? "none running" : ""))}</span></td>
					<td data-t="Definitions">${p.SEEN ? AV.current(p) : ""}${p.DEFENDER && p.DEFENDER.UPDATED ? `<span class="sub">${esc(AV.day(p.DEFENDER.UPDATED))}</span>` : ""}</td>
					<td data-t="Last quick scan">${p.SEEN ? scans(p) : ""}</td>
					<td data-t="Tamper protection">${!p.DEFENDER ? "" : p.DEFENDER.TAMPER === "yes" ? "On" : p.DEFENDER.TAMPER === "no" ? pill("warn", "warn", "Off") : "not known"}</td>
					<td data-t="Found">${p.OPEN ? pill("bad", "ban", plural(p.OPEN, "still there", "still there")) : p.FOUND ? esc(p.FOUND) : "0"}<span class="sub">in 30 days${p.OPEN && p.FOUND ? `: ${esc(p.FOUND)}` : ""}</span></td>
					<td data-t="Skips">${p.READS_EXCLUSIONS === "yes" ? esc(p.SKIPS) : `<span class="sub">${p.SEEN ? "hidden" : ""}</span>`}</td></tr>`).join("");
				const found = v.THREATS.map((t) => `<tr><td data-t="Found">${esc(stamp(t.FIRST))}</td><td data-t="Computer">${link(t)}</td><td data-t="Threat">${AV.threat(t)}</td><td data-t="Severity">${AV.severity(t)}</td><td data-t="What became of it">${AV.became(t)}</td><td data-t="Where">${AV.where(t)}</td></tr>`).join("");
				const skips = v.EXCLUSIONS.map((e) => `<tr><td data-t="Computer">${link(e)}</td><td data-t="Skipped"><span class="mono av-file">${esc(e.VALUE)}</span></td><td data-t="Kind">${esc(e.WHAT)}</td><td data-t="Since">${e.EARLY === "yes" ? `<span class="sub">there when first read, ${esc(AV.day(e.FIRST))}</span>` : pill("warn", "warn", "Added") + ` ${esc(stamp(e.FIRST))}`}</td></tr>`).join("");
				const others = v.OTHERS.map((p) => `<tr><td data-t="Computer"><a class="rk-name" href="#mdm/d/${esc(p.ID)}">${esc(p.NAME)}</a><span class="sub">${esc(p.USER)}</span></td><td data-t="System">${esc({ macos: "Mac", linux: "Linux" }[p.PLATFORM] || p.PLATFORM)}</td><td data-t="Protection">${p.RUNS === "yes" ? pill("good", "ok", "Runs") : p.RUNS === "no" ? pill("bad", "ban", "Off") : pill("off", "off", "No word yet")}<span class="sub">${esc(p.PRODUCT)}</span></td><td data-t="Up to date">${p.CURRENT === "yes" ? "Yes" : p.CURRENT === "no" ? pill("warn", "warn", "Out of date") : `<span class="sub">not told</span>`}</td></tr>`).join("");
				const s = v.SERVER;
				const server = !s ? "" : s.INSTALLED !== "yes" ? block("<h2>This server</h2><p>ClamAV, which reads the mail</p>", `<p class="empty"><b>ClamAV is not installed on this server.</b>Mail is not checked for viruses.</p>`)
					: block("<h2>This server</h2><p>ClamAV, which reads the mail</p>", `<div class="body"><dl class="asset-dl">
						<dt>Scanner</dt><dd>${s.DAEMON === "yes" ? pill("good", "ok", "Runs") : pill("bad", "ban", "Stopped")} <span class="sub">ClamAV ${esc(s.VERSION)}</span></dd>
						<dt>Reads the mail</dt><dd>${s.MAIL === "yes" ? "Yes: mail with a virus is refused" : s.MAIL === "no" ? pill("warn", "warn", "No") + " Exim does not hand it the mail" : "not known"}</dd>
						<dt>Definitions</dt><dd>${s.AGE_DAYS < 0 ? pill("off", "off", "Not known") : s.OLD === "yes" ? pill("bad", "ban", plural(s.AGE_DAYS, "day old", "days old")) : pill("good", "ok", "Up to date")} <span class="sub">${s.MADE ? `number ${esc(s.DEFINITIONS)}, made ${esc(AV.day(s.MADE))}` : ""}</span></dd>
						<dt>Updater</dt><dd>${s.UPDATER === "yes" ? pill("good", "ok", "Runs") : pill("bad", "ban", "Stopped")}${s.UPDATER !== "yes" ? ` <span class="sub">new definitions are not fetched${s.UPDATER_ENABLED !== "yes" ? ", and it does not start with the server" : ""}: <span class="mono">systemctl enable --now clamav-freshclam</span></span>` : ""}</dd>
						<dt>Caught in ${esc(s.DAYS)} days</dt><dd>${esc(s.CAUGHT_COUNT)}</dd></dl></div>
						${s.CAUGHT.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>What</th><th>From</th></tr></thead><tbody>${s.CAUGHT.map((c) => `<tr><td data-t="When">${esc(stamp(c.TIME))}</td><td data-t="What"><b>${esc(c.NAME)}</b></td><td data-t="From"><span class="av-file">${esc(c.FROM || "nobody named")}</span><span class="sub mono">${esc(c.IP)}</span></td></tr>`).join("")}</tbody></table></div></div>` : ""}`);
				const sum = [open.length ? pill("bad", "ban", plural(open.length, "threat still there", "threats still there")) : pill("good", "ok", "No threat still there"),
					off.length ? pill("bad", "ban", plural(off.length, "PC without a running antivirus", "PCs without a running antivirus")) : "", old.length ? pill("warn", "warn", plural(old.length, "PC out of date", "PCs out of date")) : "",
					added.length ? pill("warn", "warn", plural(added.length, "exclusion added", "exclusions added")) : "", quiet.length ? pill("off", "off", plural(quiet.length, "PC has not told yet", "PCs have not told yet")) : "",
					s && s.INSTALLED === "yes" && (s.OLD === "yes" || s.DAEMON !== "yes" || s.UPDATER !== "yes") ? pill("bad", "ban", "This server's ClamAV needs a look") : ""].filter(Boolean).join(" ");
				main.innerHTML = nav + `<p class="lede">The antivirus on the organization's computers: whether it runs, how old its definitions are, what it found and what it is told to skip. A Windows PC tells through its agent every ${esc(v.EVERY)} minutes, and at once when Microsoft Defender finds something. A threat that is still there makes the device fail its check, and you get an email. Personal devices are never read.</p>
					<p class="av-sum">${sum}</p>
					<div class="grid">${block(`<h2>Windows PCs</h2><p>${plural(v.PCS.length, "PC", "PCs")} of the organization</p>`, v.PCS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Computer</th><th>Antivirus</th><th>Definitions</th><th>Last quick scan</th><th>Tamper protection</th><th>Found</th><th>Skips</th></tr></thead><tbody>${pcs}</tbody></table></div></div>` : `<p class="empty"><b>No Windows PC of the organization yet.</b>Enroll one and set up its agent: Devices, the PC, Agent.</p>`)}</div>
					<div class="grid">${block(`<h2>What was found</h2><p>the last 90 days, and anything still there</p>`, found ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Found</th><th>Computer</th><th>Threat</th><th>Severity</th><th>What became of it</th><th>Where</th></tr></thead><tbody>${found}</tbody></table></div></div>` : `<p class="empty"><b>Nothing was found.</b></p>`)}</div>
					<div class="grid">${block(`<h2>Told to skip</h2><p>what Defender does not look at</p>`, skips ? `<div class="body"><p class="note">Malware often adds itself here. One marked Added appeared after the PC was first read: you got an email for it.</p></div><div class="body flush"><div class="scroll"><table><thead><tr><th>Computer</th><th>Skipped</th><th>Kind</th><th>Since</th></tr></thead><tbody>${skips}</tbody></table></div></div>` : `<p class="empty"><b>No exclusions.</b>${v.PCS.some((p) => p.SEEN && p.READS_EXCLUSIONS !== "yes") ? "Some PCs hide theirs." : ""}</p>`)}</div>
					${others ? `<div class="grid">${block(`<h2>Macs and other computers</h2><p>what their computer check read</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Computer</th><th>System</th><th>Protection</th><th>Up to date</th></tr></thead><tbody>${others}</tbody></table></div></div>`)}</div>` : ""}
					<div class="grid">${server}</div>`;
				return;
			}
			if (tab === "admin") {
				/* temporary admin rights on the organization's PCs (v-list-mdm-admin) */
				const a = await get("pcadmin");
				if (mine !== state.token) return;
				const pc = (x) => `<a class="rk-name" href="#mdm/d/${esc(encodeURIComponent(x.USER))}/${esc(x.DEVICE)}">${esc(x.NAME)}</a>`;
				const len = (m) => (m >= 60 ? plural(m / 60, "hour", "hours") : `${m} minutes`);
				const when = (t) => (t ? new Date(t * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : "");
				const left = (s) => (s >= 60 ? `${Math.ceil(s / 60)} min left` : s > 0 ? "less than a minute left" : "");
				const pick = (x) => `<label class="sr" for="pa-len-${x.ID}">For how long</label><select id="pa-len-${x.ID}" class="btn">${a.MINUTES.map((m) => `<option value="${m}"${m === x.MINUTES ? " selected" : ""}>${len(m)}</option>`).join("")}</select>`;
				const waiting = a.WAITING.map((x) => `<li class="pa-ask"><div><p><b>${esc(x.PERSON)}</b> on ${pc(x)} <span class="sub">asked at ${esc(when(x.ASKED))}, for ${esc(len(x.MINUTES))}</span></p><p class="pa-why">${esc(x.REASON)}</p></div>
					<form class="pa-do" data-ask="${x.ID}">${pick(x)}<button class="btn primary" type="submit">Approve</button><button class="btn" type="button" data-refuse="${x.ID}">Refuse</button></form></li>`).join("");
				const active = a.ACTIVE.map((x) => `<tr><td><b>${esc(x.PERSON)}</b><span class="sub">${pc(x)}</span></td><td>${x.STATE === "granted" ? `${x.LATE ? pill("warn", "warn", "Not heard of since its end") : pill("bad", "warn", "Admin now")}<span class="sub">until ${esc(when(x.UNTIL))}${x.LATE ? "" : ", " + esc(left(x.LEFT))}</span>` : pill("off", "off", x.STATE === "approved" ? "Approved, not begun" : "Being taken back")}</td><td class="sub">${esc(x.REASON)}</td><td>${x.STATE === "ending" ? "" : `<button class="btn" type="button" data-end="${x.ID}">End now</button>`}</td></tr>`).join("");
				const TONE = { expired: "off", ended: "off", refused: "off", lapsed: "off", cancelled: "off", failed: "warn", gone: "off" };
				const past = a.PAST.map((x) => `<tr><td>${esc(new Date(x.ASKED * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }))}</td><td>${esc(x.PERSON)}<span class="sub">${pc(x)}</span></td><td class="sub">${esc(x.REASON)}</td><td>${pill(TONE[x.STATE] || "off", x.STATE === "failed" ? "warn" : "off", x.SAY[0].toUpperCase() + x.SAY.slice(1))}${x.NOTE ? `<span class="sub">${esc(x.NOTE)}</span>` : ""}${x.ACTOR ? `<span class="sub">by ${esc(x.ACTOR)}</span>` : ""}</td></tr>`).join("");
				main.innerHTML = nav + `<p class="lede">Somebody on one of the organization's Windows PCs can ask for admin rights for a short time, with the "Ask for admin rights" shortcut. Nothing is given until you approve it here; the PC takes it back by itself when the time is up, also after a restart. Never on personal devices.</p>
					<div class="grid">${block(`<h2>Waiting for you</h2><p>${a.WAITING.length ? "" : "nothing"}</p>`, a.WAITING.length ? `<div class="body"><p class="note">A request lapses after ${a.WAIT} minutes without an answer. Approving asks for your password.</p><label class="sr" for="pa-pass">Your password</label><input id="pa-pass" type="password" placeholder="Your password" autocomplete="current-password"><ul class="pa-list">${waiting}</ul></div>` : `<p class="empty"><b>Nobody is waiting.</b>You are emailed when somebody asks.</p>`)}</div>
					<div class="grid">${block("<h2>Admin rights now</h2>", a.ACTIVE.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Who</th><th>State</th><th>Why</th><th></th></tr></thead><tbody>${active}</tbody></table></div></div>` : `<p class="empty"><b>Nobody has admin rights from here right now.</b></p>`)}</div>
					<div class="grid">${block("<h2>Before</h2>", a.PAST.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Asked</th><th>Who</th><th>Why</th><th>What became of it</th></tr></thead><tbody>${past}</tbody></table></div></div>` : `<p class="empty"><b>No requests yet.</b></p>`)}
						${block("<h2>On which PCs</h2>", `<div class="body"><p>The shortcut is on each of the organization's Windows PCs that takes program updates from here (set up from version 2 of the updater: a PC set up before needs the command from its Updates part once more).</p><p class="sub">${a.PCS.length ? plural(a.PCS.length, "PC is", "PCs are") + " set up: " + a.PCS.map((p) => esc(p.NAME || "a PC")).join(", ") + "." : "No PC is set up yet."}</p></div>`)}</div>`;
				const again = () => { if (mine === state.token && location.hash === "#mdm/admin") route(); };
				main.querySelectorAll("form[data-ask]").forEach((f) => (f.onsubmit = async (e) => {
					e.preventDefault();
					const pass = $("#pa-pass");
					if (!pass.value) { say("Type your password first.", true); pass.focus(); return; }
					if (await act({ action: "mdm-admin-approve", request: f.dataset.ask, value: f.querySelector("select").value, password: pass.value })) again();
				}));
				main.querySelectorAll("[data-refuse]").forEach((b) => (b.onclick = async () => { if (await act({ action: "mdm-admin-refuse", request: b.dataset.refuse })) again(); }));
				main.querySelectorAll("[data-end]").forEach((b) => (b.onclick = async () => { if (await act({ action: "mdm-admin-end", request: b.dataset.end })) again(); }));
				if (a.WAITING.length || a.ACTIVE.length) setTimeout(() => { if (!document.activeElement || document.activeElement.id !== "pa-pass") again(); }, 20000);
				return;
			}
			if (tab === "updates") {
				/* updates and patches: the rings, the hold, each device's updates and the server's packages */
				const u = await get("patches");
				if (mine !== state.token) return;
				const S = u.SETTINGS, H = u.HOLD, srv = u.SERVER;
				const day = (t) => (t ? new Date(t * 1000).toLocaleDateString("en", { month: "short", day: "numeric" }) : "");
				const now = Date.now() / 1000;
				const devs = u.DEVICES.slice().sort((p, q) => (p.NUMBER || 1e9) - (q.NUMBER || 1e9));
				const sec = srv.PENDING.filter((p) => p.SECURITY === "yes" && p.HELD !== "yes");
				const major = srv.PENDING.filter((p) => p.MAJOR === "yes");
				const tests = devs.filter((x) => x.RING === "test");
				const patchAge = (p) => { const t = Date.parse(p); return isNaN(t) ? null : Math.floor((Date.now() - t) / 86400000); };
				const devState = (x) => {
					const bits = [];
					if (x.PLATFORM === "windows") {
						const w = x.WINDOWS || {};
						if (!w.AT) bits.push(`<span class="muted">Not reported yet: it tells at its next check-in</span>`);
						else {
							bits.push(w.SCAN ? `Last looked for updates ${esc(String(w.SCAN).replace("T", " ").replace(/:\d\d(\.\d+)?Z?$/, ""))}` : "Never looked for updates");
							if (w.REBOOT) bits.push(pill("warn", "warn", `${plural(w.REBOOT, "update waits", "updates wait")} for a restart`));
							if (w.FAILED) bits.push(pill("bad", "ban", `${plural(w.FAILED, "update failed", "updates failed")}`));
							if (!w.REBOOT && !w.FAILED) bits.push(pill("good", "ok", "Nothing waiting"));
						}
					}
					if (x.PLATFORM === "android") {
						const a = patchAge(x.PATCH);
						if (x.PATCH) bits.push(`Security update of ${esc(x.PATCH)}${a !== null ? ` (${plural(a, "day", "days")} old)` : ""}`);
						if (x.SYSTEM_UPDATE) bits.push(pill("warn", "warn", `A system update waits since ${day(x.SYSTEM_UPDATE)}`));
					}
					if (((u.PROGRAMS || {}).ON || {})[x.ID]) bits.push(`<a href="#mdm/d/${esc(x.ID)}/apps">${plural(u.PROGRAMS.ON[x.ID], "program has", "programs have")} a newer version out</a>`);
					const pc = ((u.PCS || {}).PCS || []).find((p) => p.ID === x.ID), c = (pc && pc.COUNT) || {};
					if (pc && pc.ON === "yes") bits.push(pc.LEAVING ? "The program updater is being taken off" : c.failed ? pill("bad", "ban", `${plural(c.failed, "program update failed", "program updates failed")}`) : c.restart ? pill("warn", "warn", `${plural(c.restart, "program waits", "programs wait")} for a restart`) : `Takes program updates${c.ready ? `: ${num(c.ready)} ready` : ""}`);
					else if (pc && S.PROGRAMS === "on") bits.push(`<a href="#mdm/d/${esc(x.ID)}/apps">Not set up for program updates</a>`);
					if (x.APP) bits.push(x.APP === u.APP.VERSION || !u.APP.VERSION ? `Hestia app ${esc(x.APP)}` : pill("warn", "warn", `Hestia app ${x.APP}: ${u.APP.VERSION} is out`));
					return bits.join("<br>") || `<span class="muted">Nothing reported</span>`;
				};
				const how = (x) => (x.PLATFORM === "windows" ? (S.WINDOWS === "on" ? (x.RING === "test" ? "Takes updates as soon as they come" : `Waits ${plural(S.DELAY_DAYS, "day", "days")}`) : "Windows' own choice")
					: x.PLATFORM === "android" && x.APP_OWNER === "yes" ? (S.ANDROID === "on" ? (x.RING === "test" ? "Installs system updates at once" : H.ON === "yes" ? "Holds system updates" : "Installs system updates at night") : "As the policy says")
					: x.APP_OWNER === "yes" ? "" : `<span class="muted">Not managed: the device decides</span>`);
				const due = (p) => (p.HELD === "yes" ? pill("off", "off", "Held") : p.MAJOR === "yes" ? pill("warn", "warn", "Needs you")
					: S.SERVER !== "ring" ? `<span class="muted">By hand</span>` : !p.DUE ? pill("off", "off", "On hold") : p.DUE <= now ? `Tonight at ${esc(S.SERVER_HOUR)}:00` : `${day(p.DUE)} at ${esc(S.SERVER_HOUR)}:00`);
				const kind = (p) => (p.SECURITY === "yes" ? pill("bad", "warn", "Security") : p.MAJOR === "yes" ? pill("warn", "warn", "Major") : "Fixes");
				const facts = [[srv.PENDING.length, srv.PENDING.length === 1 ? "server package waits" : "server packages wait"], [sec.length, "of them security"], [tests.length, tests.length === 1 ? "device in the test ring" : "devices in the test ring"], [devs.length - tests.length, "with everyone"]];
				const sel = (k, opts) => `<label><span>${opts.t}</span><select data-ps="${k}">${opts.o.map(([v, t]) => `<option value="${v}"${String(S[k]) === String(v) ? " selected" : ""}>${t}</option>`).join("")}</select></label>`;
				const kitBox = (k) => {
					const h = k.HESTIA || {}, f = k.FORK, kit = k.KIT;
					const short = (x) => esc(String(x || "").slice(0, 12));
					const hrow = h.LATEST ? (h.LATEST === h.INSTALLED ? pill("good", "ok", "Up to date") : pill("warn", "warn", "HestiaCP " + h.LATEST + " is out")) : pill("off", "ok", "Not looked yet");
					const runs = (k.RUNS || []).slice(0, 5);
					/* Centrifugo, which live updates run on: the kit names its version, so a newer one is only told */
					const L = k.LIVE, lrow = !L ? "" : `<h3>Live updates</h3><p>${L.ON !== "yes" ? pill("off", "off", "Off") : !L.INSTALLED ? pill("bad", "ban", "Not installed") : L.INSTALLED !== L.PINNED ? pill("warn", "warn", "Not the kit's version") : L.NEWER === "yes" ? pill("warn", "warn", "Centrifugo " + L.LATEST + " is out") : L.LATEST ? pill("good", "ok", "Up to date") : pill("off", "ok", "Not looked yet")}
						This server has Centrifugo ${esc(L.INSTALLED || "?")}${L.INSTALLED && L.INSTALLED !== L.PINNED ? `; the kit names ${esc(L.PINNED)}, which is put in at the kit's next check` : ""}${L.LATEST ? `; the newest release is ${L.URL ? `<a href="${esc(L.URL)}" target="_blank" rel="noopener noreferrer">${esc(L.LATEST)}</a>` : esc(L.LATEST)}${L.DATE ? ` <span class="sub">${esc(String(L.DATE).slice(0, 10))}</span>` : ""}` : ""}.
						${L.NEWER === "yes" ? "The kit names the version it downloads, with its checksum: the new one comes in with a kit update that names it." : ""}</p>`;
					let kitHtml = "";
					if (k.CONFIGURED !== "yes") kitHtml = `<p>No fork is set for the kit yet. On the server: <span class="mono">v-change-sys-patches kit-source OWNER/REPO BRANCH PATH</span>.</p>`;
					else if (kit) {
						const d = kit.DIFF || {};
						const state = kit.SAME === "yes" ? pill("good", "ok", "The same as the fork") : kit.INSTALLED && kit.INSTALLED !== kit.LATEST ? pill("warn", "warn", plural(kit.NEW || (kit.NEWS || []).length, "new commit", "new commits")) : pill("warn", "warn", plural(d.COUNT || 0, "file differs", "files differ"));
						const list = (t, a) => a && a.length ? `<p><b>${t}</b> ${esc(a.slice(0, 12).join(", "))}${a.length > 12 ? ` and ${num(a.length - 12)} more` : ""}</p>` : "";
						kitHtml = `<p>${state} Newest in the fork: <span class="mono">${short(kit.LATEST)}</span> ${esc(kit.TEXT)} <span class="sub">${esc(kit.DATE)}</span></p>
							<p>Here: ${kit.INSTALLED ? `<span class="mono">${short(kit.INSTALLED)}</span>, ${kit.INSTALLED_MATCHED === "yes" ? "found file for file the same on" : "put in"} ${esc(stamp(kit.INSTALLED_AT))}` : "copied by hand, not from a commit"}</p>
							${(kit.NEWS || []).length ? `<ul class="u-list-bulleted">${kit.NEWS.map((c) => `<li><span class="mono">${esc(c.SHA)}</span> ${esc(c.TEXT)}</li>`).join("")}</ul>` : ""}
							${kit.SAME !== "yes" ? list("Changed:", d.CHANGED) + list("Only here (not in the fork):", d.ONLY_HERE) + list("New in the fork:", d.ONLY_THERE) : ""}
							${kit.LOCAL && kit.LOCAL.length ? `<p>${pill("warn", "warn", "Changed here")} ${esc(kit.LOCAL.slice(0, 8).join(", "))}: these stay unless you tick the box below.</p>` : ""}
							${kit.CORE && kit.CORE.COUNT ? `<h3>Your HestiaCP files</h3><p>${kit.CORE.HELD ? pill("warn", "warn", "Waiting") + " " + esc(kit.CORE.HELD) : kit.CORE.DIFF_COUNT ? pill("warn", "warn", plural(kit.CORE.DIFF_COUNT, "file differs", "files differ")) : pill("good", "ok", "The same as the fork")} Your fork changes ${plural(kit.CORE.COUNT, "HestiaCP file", "HestiaCP files")}; they go in with the kit and are put back by themselves after a HestiaCP update on the same version. The pages the kit edits are kept by the kit.</p>
							${kit.CORE.DIFF_COUNT && !kit.CORE.HELD ? list("Differ:", kit.CORE.DIFF) : ""}
							${kit.CORE.LOCAL && kit.CORE.LOCAL.length ? `<p>${pill("warn", "warn", "Changed here")} ${esc(kit.CORE.LOCAL.slice(0, 8).join(", "))}: these stay unless you tick the box below.</p>` : ""}` : ""}
							${kit.SAME !== "yes" ? `<p class="actions"><label><input type="checkbox" id="kit-replace"> Replace what is different here too</label></p><p class="actions"><button class="btn primary" data-kit="${esc(kit.LATEST)}">Put in ${short(kit.LATEST)} from your fork</button></p><p class="note">Asks for your password above. What it replaces is saved first; if the check does not pass, it all comes back by itself.</p>` : ""}`;
					}
					return `<div class="grid">${block(`<h2>Control panel</h2><p>${k.AT ? "looked at " + esc(stamp(k.AT)) : "not looked yet"}</p>`, `<div class="body">
						${k.RUNNING === "yes" ? `<p>${pill("warn", "warn", "Your fork is going in now")} This page looks again by itself.</p>` : ""}
						<h3>HestiaCP</h3><p>${hrow} This server has ${esc(h.INSTALLED || "?")}${h.LATEST ? `; the newest release is ${esc(h.LATEST)}` : ""}. It comes in with the server's packages above.</p>
						${f ? (f.RELEASE_BEHIND === undefined ? `<p>Your HestiaCP fork is ${plural(f.BEHIND, "commit", "commits")} behind the main HestiaCP and ${plural(f.AHEAD, "commit", "commits")} ahead.</p>` : f.RELEASE_BEHIND ? `<p>${pill("warn", "warn", "Behind the release")} Your HestiaCP fork lacks ${plural(f.RELEASE_BEHIND, "commit", "commits")} of HestiaCP's release${h.LATEST ? " (" + esc(h.LATEST) + ")" : ""}: merge it into your fork's branch.</p>` : `<p>${pill("good", "ok", "Has the release")} Your HestiaCP fork has all of HestiaCP's release${h.LATEST ? " (" + esc(h.LATEST) + ")" : ""}, and ${plural(f.RELEASE_AHEAD, "commit", "commits")} of its own.</p>`) + (f.BEHIND ? `<p>${f.RELEASE_BEHIND === undefined ? "" : `Not in a release yet: ${plural(f.BEHIND, "commit", "commits")} on HestiaCP's main for its next version${f.RELEASE_BEHIND ? "" : " (your fork takes them when that version is out)"}.`}</p>${(f.NEW_UPSTREAM || []).length ? `<ul class="u-list-bulleted">${f.NEW_UPSTREAM.slice(0, 5).map((c) => `<li><span class="mono">${esc(c.SHA)}</span> ${esc(c.TEXT)}</li>`).join("")}</ul>` : ""}` : "") : ""}
						${lrow}
						<h3>The kit</h3>${kitHtml}
						${(k.ERRORS || []).length ? `<p>${pill("bad", "ban", "Could not look")} ${esc(k.ERRORS.join("; "))}</p>` : ""}
						${k.LIMITED ? `<p>${pill("warn", "warn", "GitHub asked to wait")} GitHub lets this server look ${k.SIGNED_IN === "yes" ? "5000" : "60"} times an hour, and that is used up${k.LIMITED !== "?" ? `; it can look again after ${esc(k.LIMITED)}` : ""}. What is shown is from ${esc(stamp(k.KIT_AT || k.AT))}.</p>` : ""}
						<p class="actions"><button class="btn" data-up="kit-check">Look again</button></p>
						${runs.length ? `<p><b>Kit updates:</b> ${runs.map((r) => `${esc(stamp(r.AT))} ${short(r.COMMIT)} ${r.RESULT === "done" ? pill("good", "ok", "In") : pill("bad", "ban", "Rolled back")} ${esc(r.BY)}`).join(", ")}</p>` : ""}
					</div>`)}</div>`;
				};
				const pqBox = (c) => {
					/* the daily post-quantum check (hcp_crypto.pq_check): which encrypted ports agree to it */
					if (!c.PORTS) return `<p>${pill("warn", "warn", "Not tested yet")} The post-quantum check runs once a day. On the server: <span class="mono">v-update-sys-crypto</span>.</p>`;
					const n = c.COUNT || { yes: 0, no: 0 }, g = c.GNUTLS || {};
					const missing = c.PORTS.filter((r) => r.POST_QUANTUM !== "yes");
					const rows = missing.map((r) => `<tr><td>${pill("warn", "warn", "Classic")}</td><td><b>${esc(r.SERVICE)}</b><span class="sub">${esc(r.HOST)}, port ${esc(r.PORT)}</span></td><td>${esc(r.WHY)}</td></tr>`).join("");
					return `<p>${n.no ? pill("warn", "warn", `${n.yes} of ${n.yes + n.no} encrypted ports post-quantum`) : pill("good", "ok", "Every encrypted port post-quantum")} Tested ${esc(stamp(c.AT))}. GnuTLS ${esc(g.VERSION || "?")}, which Exim and Samba use: ${g.POST_QUANTUM === "yes" ? "has ML-KEM, so they can be switched on." : "no ML-KEM yet. You'll be told when an update brings it."}</p>
						${rows ? `<div class="scroll"><table><thead><tr><th>State</th><th>Where</th><th>Why</th></tr></thead><tbody>${rows}</tbody></table></div>` : ""}
						<p class="note">Post-quantum: the connection adds ML-KEM to the usual key exchange, so traffic recorded today stays private even if a quantum computer breaks the usual math later. You're told by email when a port loses or gains it. On the server: <span class="mono">v-list-sys-crypto pq</span>.</p>`;
				};
				const keysBox = (k) => {
					/* the crypto inventory (lib/hcp_crypto.py): every key and certificate, the weak, old or ending ones listed */
					if (k.ERROR) return `<div class="grid">${block("<h2>Keys and certificates</h2>", `<div class="body"><p>${pill("bad", "ban", "Could not look")} ${esc(k.ERROR)}</p></div>`)}</div>`;
					const C = k.COUNT || { good: 0, warn: 0, bad: 0 }, o = k.OPENSSL || {};
					const kinds = { tls: "certificate", ca: "certificate authority", dkim: "DKIM key", "ssh-host": "SSH host key", "ssh-login": "SSH sign-in key", tunnel: "tunnel key", secret: "stored secret" };
					const many = { ca: "certificate authorities" };
					const counted = Object.entries(k.KINDS || {}).map(([t, n]) => plural(n, kinds[t] || t, many[t] || (kinds[t] || t) + "s")).join(", ");
					const size = (i) => (i.BITS ? `${esc(i.ALGORITHM)} ${num(i.BITS)}` : esc(i.ALGORITHM));
					const when = (i) => [i.EXPIRES ? "ends " + new Date(i.EXPIRES * 1000).toLocaleDateString("en", { year: "numeric", month: "short", day: "numeric" }) : "", i.AGE_DAYS !== null && i.AGE_DAYS !== undefined ? plural(i.AGE_DAYS, "day", "days") + " old" : ""].filter(Boolean).join(", ");
					const rows = (k.ITEMS || []).map((i) => `<tr><td>${i.STATE === "bad" ? pill("bad", "ban", "Bad") : pill("warn", "warn", "Look")}</td><td><b>${esc(i.NAME)}</b><span class="sub">${esc(kinds[i.KIND] || i.KIND)}${i.OWNER ? ", " + esc(i.OWNER) : ""}</span></td><td class="mono">${size(i)}${i.SIGNATURE && i.SIGNATURE !== i.ALGORITHM ? `<span class="sub">signed ${esc(i.SIGNATURE)}</span>` : ""}</td><td>${esc(when(i))}</td><td>${esc(i.WHY.join("; "))}</td></tr>`).join("");
					return `<div class="grid">${block(`<h2>Keys and certificates</h2><p>${k.AT ? "looked at " + esc(stamp(k.AT)) : ""}</p>`, `<div class="body">
						<p>${C.bad ? pill("bad", "ban", plural(C.bad, "is bad", "are bad")) + " " : ""}${C.warn ? pill("warn", "warn", plural(C.warn, "needs a look", "need a look")) + " " : ""}${!C.bad && !C.warn ? pill("good", "ok", "All good") + " " : ""}${counted ? "This server has " + esc(counted) + "." : ""}</p>
						<p>OpenSSL ${esc(o.VERSION || "?")}: ${o.POST_QUANTUM === "yes" ? "connections can use the post-quantum key exchange (X25519 with ML-KEM)." : "no post-quantum key exchange yet; it comes with OpenSSL 3.5 or later."}</p>
						${pqBox(k.CONNECTIONS || {})}
						<p class="note">Bad: a key that is too short, a certificate that ended or is signed with an old hash, or a private key every user on the server can read. Look: a certificate close to its end, or a DKIM key two years old. No key or secret is shown, only its kind, size and dates. On the server: <span class="mono">v-list-sys-crypto all</span>.</p>
					</div>${rows ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>State</th><th>What</th><th>Kind and size</th><th>Dates</th><th>Why</th></tr></thead><tbody>${rows}</tbody></table></div></div>` : ""}`)}</div>`;
				};
				const hours = [["", "Windows decides"]].concat(Array.from({ length: 24 }, (_, h) => [h, `${h}:00`]));
				main.innerHTML = nav + `<p class="lede">Updates go to the devices in the <b>test ring</b> first and to <b>everyone</b> else ${plural(S.DELAY_DAYS, "day", "days")} later, unless you hold them. The server's own packages are listed below, with what goes in by itself and what waits for you.${(u.PROGRAMS || {}).OUT ? ` Of the programs on the PCs, ${plural(u.PROGRAMS.OUT, "has", "have")} a newer version out: see <a href="#mdm/software">Software</a>.` : ""}</p>
					<ul class="tags mdm-counts">${facts.map(([n, t]) => `<li><b>${num(n)}</b> ${t}</li>`).join("")}${srv.REBOOT === "yes" ? `<li>${pill("warn", "warn", "The server needs a restart")}</li>` : ""}${H.ON === "yes" ? `<li>${pill("warn", "warn", "Updates held until " + day(H.UNTIL))}</li>` : ""}</ul>
					<div class="grid">${block(`<h2>Rings and the hold</h2><p>${H.ON === "yes" ? `Held since ${day(H.FROM)}, until ${day(H.UNTIL)}` : "Nothing is held"}</p>`, `<div class="body">
						<p>${H.ON === "yes" ? "While held, Windows PCs pause their updates, phones postpone system updates, and the Hestia app and the server's non-security packages wait. The test ring goes on." : "Hold the updates of everyone but the test ring when a test device shows a problem. Windows lets a hold last 35 days at most."}</p>
						<div class="field"><label class="sr" for="up-pass">Your password</label><input id="up-pass" type="password" placeholder="Your password" autocomplete="current-password"></div>
						<p class="actions">${H.ON === "yes" ? `<button class="btn primary" data-up="release">End the hold</button>` : ""}${[7, 14, 35].map((n) => `<button class="btn" data-up="hold" data-value="${n}">${H.ON === "yes" ? "Hold until" : "Hold for"} ${n === 35 ? "35 days (longest)" : n + " days"}</button>`).join("")}</p>
						<form id="up-set" class="asset-form"><div class="asset-grid">
							<label><span>Everyone waits (days, 0 to 30)</span><input data-ps="DELAY_DAYS" type="number" min="0" max="30" value="${esc(S.DELAY_DAYS)}"></label>
							<label><span>New Windows versions wait (days)</span><input data-ps="FEATURE_DELAY_DAYS" type="number" min="0" max="365" value="${esc(S.FEATURE_DELAY_DAYS)}"></label>
							${sel("ACTIVE_START", { t: "Windows in use from (no restarts)", o: hours })}${sel("ACTIVE_END", { t: "Windows in use until", o: hours })}
							${sel("WINDOWS", { t: "Windows updates", o: [["on", "By ring"], ["off", "Windows' own choice"]] })}
							${sel("ANDROID", { t: "Android system updates", o: [["on", "By ring"], ["off", "As the device policy says"]] })}
							${sel("APPS", { t: "Hestia app updates", o: [["on", "By ring"], ["off", "By hand"]] })}
							${sel("PROGRAMS", { t: "Programs on the PCs set up for it", o: [["on", "By ring, when nobody is using the PC"], ["off", "Only when you ask"]] })}
							${sel("SERVER", { t: "The server's packages", o: [["ring", "Security at once, the rest after the wait"], ["off", "Only by hand"]] })}
							${sel("SERVER_HOUR", { t: "Server packages go in at", o: Array.from({ length: 24 }, (_, h) => [h, `${h}:00 (server time)`]) })}
						</div><p class="actions"><button class="btn primary" type="submit">Save the settings</button><span class="note">Asks for your password above. Devices take it at their next check-in.</span></p></form>
					</div>`)}</div>
					<div class="grid">${block(`<h2>Devices</h2><p>${plural(devs.length, "device", "devices")}</p>`, devs.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Device</th><th>Ring</th><th>How updates go</th><th>Updates</th></tr></thead><tbody>${devs.map((x) => `<tr>
						<td>${swatch(pinColour(all, x.ID))}${devNo(x)} <a href="#mdm/d/${esc(x.ID)}">${esc(x.NAME)}</a><span class="sub">${esc(x.OS || x.PLATFORM)}${d.CAN.all ? ", " + esc(x.USER) : ""}</span></td>
						<td><label class="sr" for="ring-${esc(x.ID)}">Ring of ${esc(x.NAME)}</label><select id="ring-${esc(x.ID)}" data-ring="${esc(x.ID)}"><option value="test"${x.RING === "test" ? " selected" : ""}>Test</option><option value="everyone"${x.RING !== "test" ? " selected" : ""}>Everyone</option></select></td>
						<td>${how(x)}</td><td>${devState(x)}</td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty"><b>No devices yet.</b>Enrolled devices show here with their updates.</p>`)}</div>
					<div class="grid">${block(`<h2>This server</h2><p>${srv.AT ? "looked at " + esc(stamp(srv.AT)) : ""}, Ubuntu's automatic security updates are ${srv.UNATTENDED === "on" ? "on" : "off"}</p>`, `<div class="body">
						${srv.RUNNING === "yes" ? `<p>${pill("warn", "warn", "Packages are going in now")} This page looks again by itself.</p>` : ""}
						${srv.OK !== "yes" ? `<p>${pill("bad", "ban", "Could not list the packages")} ${esc(srv.ERROR)}</p>` : ""}
						${srv.REBOOT === "yes" ? `<p>${pill("warn", "warn", "Needs a restart")} for ${esc(srv.REBOOT_FOR.join(", ") || "updates already in")}. Plan it on the panel: Server, Maintenance (it tells users first).</p>` : ""}
						${srv.REMOVES.length ? `<p>${pill("warn", "warn", "Putting everything in also removes")} ${esc(srv.REMOVES.join(", "))}. Nothing that removes a package goes in by itself.</p>` : ""}
						${major.length ? `<p>A new major version never goes in by itself: ${esc(major.map((p) => p.NAME).join(", "))}. Read what changed before putting it in.</p>` : ""}
					</div>${srv.PENDING.length ? `<div class="body flush"><div class="scroll"><table id="up-pkgs"><thead><tr><th><label class="sr" for="up-all">All</label><input type="checkbox" id="up-all"></th><th>Package</th><th>Version</th><th>Kind</th><th>Goes in</th><th></th></tr></thead><tbody>${srv.PENDING.map((p) => `<tr>
						<td><input type="checkbox" data-pkg="${esc(p.NAME)}" aria-label="Pick ${esc(p.NAME)}"${p.HELD === "yes" ? " disabled" : ""}></td><td class="up-pkg"><b>${esc(p.NAME)}</b><span class="sub">${esc(p.ORIGIN)}</span></td><td class="mono up-ver">${esc(p.FROM)}<span class="sub">to ${esc(p.TO)}</span></td><td>${kind(p)}</td><td>${due(p)}</td>
						<td><button class="btn" data-up="${p.HELD === "yes" ? "server-unhold" : "server-hold"}" data-value="${esc(p.NAME)}">${p.HELD === "yes" ? "Stop holding" : "Hold"}</button></td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty"><b>Nothing waits.</b>The server's packages are up to date.</p>`}
					<div class="body"><p class="actions">${sec.length ? `<button class="btn primary" data-up="server-now" data-value="security">Put the ${plural(sec.length, "security update", "security updates")} in now</button>` : ""}${srv.PENDING.length ? `<button class="btn" data-up="server-picked">Put the picked ones in now</button>` : ""}<button class="btn" data-up="scan">Look again</button></p><p class="note">Putting packages in asks for your password above. Services that were running and stop are started again, after any package run.</p></div>`)}</div>
					${kitBox(u.KIT || {})}
					${keysBox(u.KEYS || {})}
					<div class="grid">${block("<h2>Package runs</h2><p>the last ones on this server</p>", srv.HISTORY.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>By</th><th class="num">Packages</th><th>Which</th></tr></thead><tbody>${srv.HISTORY.map((r) => `<tr><td class="when">${esc(r.START)}</td><td>${r.AUTOMATIC === "yes" ? "Ubuntu's automatic updates" : esc(r.COMMAND)}${r.ERROR === "yes" ? " " + pill("bad", "ban", "Error") : ""}</td><td class="num">${num(r.COUNT)}</td><td>${esc(r.NAMES.slice(0, 6).join(", "))}${r.NAMES.length > 6 ? ` and ${num(r.NAMES.length - 6)} more` : ""}</td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty">No package runs yet.</p>`)}
					${block("<h2>Services started again</h2><p>after package runs</p>", srv.RESTARTED.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Service</th><th>After</th><th>Result</th></tr></thead><tbody>${srv.RESTARTED.map((r) => `<tr><td class="when">${esc(stamp(r.AT))}</td><td>${esc(r.SERVICE)}</td><td>${esc(r.WHY)}</td><td>${r.OK === "yes" ? pill("good", "ok", "Running") : pill("bad", "ban", "Did not stay up")}</td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty"><b>None so far.</b>A service that stops during a package run is started again and shows here.</p>`)}</div>
					${((u.PCS || {}).RUNS || []).length ? `<div class="grid">${block("<h2>Program updates</h2><p>the last ones on the PCs</p>", `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Program</th><th>From, to</th><th>Result</th><th>By</th></tr></thead><tbody>${u.PCS.RUNS.map(updRun).join("")}</tbody></table></div></div>`)}</div>` : ""}
					${u.LOG.length ? `<div class="grid">${block("<h2>Changes</h2><p>to the update manager</p>", `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>What</th><th>By</th></tr></thead><tbody>${u.LOG.map((l) => `<tr><td class="when">${esc(stamp(l.AT))}</td><td>${esc(l.WHAT)}</td><td>${esc(l.BY)}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : ""}`;
				const pass = () => { const p = $("#up-pass"); if (!p.value) { say("Type your password first.", true); p.focus(); return null; } return p.value; };
				main.onchange = async (e) => {
					const r = e.target.closest("[data-ring]");
					if (r) { r.disabled = true; if (await act({ action: "patch-ring", id: r.dataset.ring, value: r.value })) route(); else r.disabled = false; return; }
					if (e.target.id === "up-all") document.querySelectorAll("#up-pkgs [data-pkg]:not(:disabled)").forEach((c) => { c.checked = e.target.checked; });
				};
				main.onclick = async (e) => {
					const kb = e.target.closest("[data-kit]");
					if (kb) {
						const p = pass();
						if (!p) return;
						kb.disabled = true;
						if (await act({ action: "patch-kit-install", value: kb.dataset.kit, replace: $("#kit-replace") && $("#kit-replace").checked ? "yes" : "", password: p })) route(); else kb.disabled = false;
						return;
					}
					const b = e.target.closest("[data-up]");
					if (!b) return;
					const what = b.dataset.up;
					const f = { action: "patch-" + what, value: b.dataset.value || "" };
					if (what === "server-picked") {
						const picked = [...document.querySelectorAll("#up-pkgs [data-pkg]:checked")].map((c) => c.dataset.pkg);
						if (!picked.length) { say("Pick the packages first.", true); return; }
						f.action = "patch-server-now"; f.value = picked.join(",");
					}
					if (["hold", "release", "server-now", "server-picked"].includes(what)) { const p = pass(); if (!p) return; f.password = p; }
					b.disabled = true;
					if (await act(f)) route(); else b.disabled = false;
				};
				$("#up-set").onsubmit = async (e) => {
					e.preventDefault();
					const p = pass();
					if (!p) return;
					const changed = [...e.target.querySelectorAll("[data-ps]")].filter((el) => String(el.value) !== String(S[el.dataset.ps]));
					if (!changed.length) { say("Nothing changed."); return; }
					for (const el of changed) if (!(await act({ action: "patch-setting", key: el.dataset.ps, value: el.value, password: p }))) return;
					route();
				};
				if (srv.RUNNING === "yes" || (u.KIT || {}).RUNNING === "yes") setTimeout(() => { if (mine === state.token && location.hash === "#mdm/updates") route(); }, 15000);
				return;
			}
			if (tab === "software") {
				/* every program on the organization's devices, once each, with who has it and in which version */
				const s = await get("mdmsoftware");
				if (mine !== state.token) return;
				const dev = Object.fromEntries(all.map((x) => [x.ID, x]));
				const progs = (s.PROGRAMS || []).map((p) => ({ ...p, ON: p.ON.filter((o) => dev[o.ID]) })).filter((p) => p.ON.length);
				const own = progs.filter((p) => !p.SYSTEM);
				const silent = (s.DEVICES || []).filter((q) => !q.SEEN && dev[q.ID]).map((q) => dev[q.ID]);
				const count = (k) => own.filter((p) => p.KIND === k).length;
				const wide = own.filter((p) => p.ACCESS === "all").length, old = own.filter((p) => p.BEHIND).length, out = own.filter((p) => p.OUT).length;
				const facts = [[count("program"), "programs"], [count("store"), "Store apps"], [count("extension"), "browser extensions"], [count("app"), "phone apps"]].filter(([n]) => n);
				const devLink = (x) => `<a href="#mdm/d/${esc(x.ID)}/apps">${x.NUMBER > 0 ? "#" + x.NUMBER + " " : ""}${esc(x.NAME)}</a>`;
				const quiet = silent.length ? `<p>${pill("off", "off", "No list yet")} ${silent.map(devLink).join(", ")}. Open one to see how its list comes.</p>` : "";
				main.innerHTML = nav + `<p class="lede">Every program, Store app, browser extension and phone app on the devices that belong to the organization. Personal devices are never listed. A version is marked <b>older</b> when another device here has a newer one. ${catalogNote(s.CATALOG)}</p>`
					+ (progs.length ? `<ul class="tags mdm-counts">${facts.map(([n, t]) => `<li><b>${num(n)}</b> ${t}</li>`).join("")}${out ? `<li>${pill("warn", "warn", plural(out, "program has a newer version out", "programs have a newer version out"))}</li>` : ""}${old ? `<li>${pill("warn", "warn", plural(old, "is older on one device than on another", "are older on one device than on another"))}</li>` : ""}${wide ? `<li>${pill("warn", "warn", plural(wide, "extension reads every website", "extensions read every website"))}</li>` : ""}</ul>
						<div class="grid">${block(`<h2>Software</h2><p>on ${plural((s.DEVICES || []).length - silent.length, "device", "devices")}</p>`, `<form class="vi-tools" onsubmit="return false"><label class="sr" for="sw-q">Find a program</label><input class="vi-q" id="sw-q" type="search" placeholder="Find by name, maker, browser or device" autocomplete="off">
							<label class="sr" for="sw-k">Kind</label><select id="sw-k" class="vi-q as-s"><option value="">Every kind</option>${["program", "store", "extension", "app"].filter(count).map((k) => `<option value="${k}">${PROG_KIND[k]}s</option>`).join("")}</select>
							<label class="sr" for="sw-s">Show</label><select id="sw-s" class="vi-q as-s"><option value="">Everything</option><option value="out">A newer version is out</option><option value="old">Older on some device</option><option value="wide">Extensions that read every website</option></select>
							<label><input type="checkbox" id="sw-sys"> Also parts of the system</label><button class="btn" id="sw-csv" type="button">Download as CSV</button><span class="note" id="sw-n" aria-live="polite"></span></form>
							${quiet ? `<div class="body">${quiet}</div>` : ""}
							<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>Kind</th><th>Version</th><th>Devices</th></tr></thead><tbody id="sw-rows"></tbody></table></div></div>`)}</div>`
						: `<div class="grid">${block("<h2>Software</h2>", `<p class="empty"><b>No lists yet.</b>A PC under Windows management gives its list at its next call, a computer with the computer check when the check is run once more, and a phone the Hestia app owns at its next check-in.</p>${quiet ? `<div class="body">${quiet}</div>` : ""}`)}</div>`);
				if (!progs.length) return;
				const picked = () => {
					const words = $("#sw-q").value.toLowerCase().split(/\s+/).filter(Boolean), k = $("#sw-k").value, st = $("#sw-s").value, sys = $("#sw-sys").checked;
					return (sys ? progs : own).filter((p) => (!k || p.KIND === k) && (!st || (st === "old" ? p.BEHIND : st === "out" ? p.OUT : p.ACCESS === "all")) && words.every((w) => `${p.NAME} ${p.PUBLISHER} ${p.PLACE} ${p.REF} ${p.ON.map((o) => dev[o.ID].NAME).join(" ")}`.toLowerCase().includes(w)));
				};
				const draw = () => {
					const rows = picked();
					$("#sw-rows").innerHTML = rows.slice(0, 400).map((p) => `<tr><td><b>${esc(p.NAME)}</b><span class="sub">${esc(p.PUBLISHER || p.REF)}</span></td><td>${esc(PROG_KIND[p.KIND])}<span class="sub">${esc(p.PLACE || SYS[p.PLATFORM] || "")}</span>${p.ACCESS ? `<span class="sub">${reach(p.ACCESS)}</span>` : ""}</td><td><span class="mono">${esc(p.NEWEST)}</span>${p.OUT ? `<span class="sub">${pill("warn", "warn", p.LATEST + " is out")}</span>` : ""}</td>
						<td><ul class="sw-on">${p.ON.slice(0, 6).map((o) => `<li>${devLink(dev[o.ID])}${o.BEHIND === "yes" || o.VERSIONS.length > 1 ? ` <span class="mono">${esc(o.VERSIONS.join(", "))}</span>` : ""}${o.BEHIND === "yes" ? " " + pill("warn", "warn", "Older") : ""}</li>`).join("")}${p.ON.length > 6 ? `<li class="muted">and ${num(p.ON.length - 6)} more</li>` : ""}</ul></td></tr>`).join("") || `<tr><td colspan="4" class="empty">None match.</td></tr>`;
					$("#sw-n").textContent = rows.length > 400 ? `the first 400 of ${num(rows.length)}: type a few letters to narrow it down` : `${num(rows.length)} shown`;
				};
				$("#sw-q").oninput = draw;
				["#sw-k", "#sw-s", "#sw-sys"].forEach((q) => { $(q).onchange = draw; });
				$("#sw-csv").onclick = () => saveCsv("software.csv", [["Name", "Publisher", "Kind", "Browser", "System", "Reads websites", "Newest here", "Newest released", "Device number", "Device", "Account", "Version", "Older than another device here", "Newer version out"]]
					.concat(picked().flatMap((p) => p.ON.flatMap((o) => o.VERSIONS.map((v) => [p.NAME, p.PUBLISHER, PROG_KIND[p.KIND], p.PLACE, p.PLATFORM, p.ACCESS, p.NEWEST, p.LATEST, dev[o.ID].NUMBER, dev[o.ID].NAME, dev[o.ID].USER, v, o.BEHIND, o.OUT])))));
				draw();
				return;
			}
			if (tab === "assets") {
				/* asset management: every device the organization owns, with what the business keeps about it */
				const owned = all.filter((x) => x.ASSET).sort((p, q) => (p.NUMBER || 1e9) - (q.NUMBER || 1e9));
				const personal = all.length - owned.length;
				const by = {};
				owned.forEach((x) => { by[x.ASSET.STATUS] = (by[x.ASSET.STATUS] || 0) + 1; });
				const live = owned.filter((x) => !["retired", "disposed"].includes(x.ASSET.STATUS));
				const spent = owned.reduce((t, x) => t + (x.ASSET.COST === "" ? 0 : Number(x.ASSET.COST)), 0);
				const inUseValue = live.reduce((t, x) => t + (x.ASSET.COST === "" ? 0 : Number(x.ASSET.COST)), 0);
				const soon = live.filter((x) => { const n = daysTo(x.ASSET.WARRANTY_UNTIL); return n !== null && n >= 0 && n <= 90; });
				const ended = live.filter((x) => { const n = daysTo(x.ASSET.WARRANTY_UNTIL); return n !== null && n < 0; });
				const blank = owned.filter((x) => !x.ASSET.UPDATED);
				const S = d.DEVICES.ASSET_SETTINGS || { AUDIT_MONTHS: 12, AUDIT_WARN_DAYS: 30, ACCEPT_TERMS: "" };
				const out = owned.filter((x) => x.ASSET.OUT_SINCE);
				const late = out.filter((x) => x.ASSET.OVERDUE === "yes");
				const waiting = out.filter((x) => x.ASSET.ACCEPT && x.ASSET.ACCEPT.STATE === "pending");
				const declined = out.filter((x) => x.ASSET.ACCEPT && x.ASSET.ACCEPT.STATE === "declined");
				const auditLate = owned.filter((x) => x.ASSET.AUDIT_STATE === "overdue");
				const auditSoon = owned.filter((x) => x.ASSET.AUDIT_STATE === "soon");
				const auditNever = owned.filter((x) => x.ASSET.AUDIT_STATE === "never");
				const fixing = owned.filter((x) => x.ASSET.REPAIRS.some((r) => !r.FINISHED));
				const worth = live.reduce((t, x) => t + (x.ASSET.VALUE === "" ? 0 : Number(x.ASSET.VALUE)), 0);
				const allLoans = owned.flatMap(loansOf).sort((p, q) => q.out - p.out);
				const loanCount = { ok: 0, late: 0, out: 0, over: 0 };
				allLoans.forEach((l) => { loanCount[loanResult(l)[0]]++; });
				const loanBlock = !allLoans.length ? "" : `<div class="grid">${block(`<h2>Loan history</h2><p>${plural(allLoans.length, "loan", "loans")} across every device: ${[
					loanCount.out ? num(loanCount.out) + " out now" : "", loanCount.over ? num(loanCount.over) + " overdue" : "",
					loanCount.ok ? num(loanCount.ok) + " back on time" : "", loanCount.late ? num(loanCount.late) + " back late" : ""].filter(Boolean).join(", ")}</p>`,
					`<div class="vi-tools"><label class="sr" for="ln-q">Find a loan</label><input class="vi-q" id="ln-q" type="search" placeholder="Find by device, person, place or note" autocomplete="off"><label class="sr" for="ln-s">How it went</label><select id="ln-s" class="vi-q as-s"><option value="">Every loan</option><option value="out">Still out</option><option value="over">Overdue</option><option value="ok">Back on time</option><option value="late">Back late</option></select><button class="btn" id="ln-csv" type="button">Download as CSV</button></div>
					<div class="body flush"><div class="scroll"><table id="ln-table" class="loan-table"><thead>${loanHead(true)}</thead><tbody>${allLoans.map((l) => loanRow(l, all)).join("")}</tbody></table></div></div><p class="empty" id="ln-none" hidden><b>No loan matches.</b>Try fewer words or every loan.</p>`)}</div>`;
				const linkList = (list, tab = "asset") => list.map((x) => `<a href="#mdm/d/${esc(x.ID)}/${tab}">#${x.NUMBER} ${esc(x.NAME)}</a>`).join(", ");
				const row = (x) => {
					const a = x.ASSET;
					return `<tr data-find="${esc(["#" + x.NUMBER, x.USER, x.NAME, x.MODEL, x.SERIAL, x.IMEI, ASSET_STATUS[a.STATUS], a.TAG, a.ASSIGNED_TO, a.DEPARTMENT, a.LOCATION, a.VENDOR, a.ORDER_NO, a.NOTES].join(" ").toLowerCase())}" data-status="${esc(a.STATUS)}">
						${d.CAN.all ? `<td>${esc(x.USER)}</td>` : ""}<td>${swatch(pinColour(all, x.ID))}${devNo(x)}<a href="#mdm/d/${esc(x.ID)}/asset"><b>${esc(x.NAME)}</b></a><span class="sub">${esc([x.MODEL, a.TAG ? "tag " + a.TAG : ""].filter(Boolean).join(", "))}</span></td>
						<td>${assetStatus(a)}</td><td>${esc(a.ASSIGNED_TO)}${a.DEPARTMENT ? `<span class="sub">${esc(a.DEPARTMENT)}</span>` : ""}</td><td>${esc(a.LOCATION)}</td>
						<td class="when">${esc(ymd(a.PURCHASED))}</td><td class="num">${money(a.COST)}</td><td class="num">${a.VALUE === "" ? "" : money(a.VALUE)}</td><td>${warrantyWords(a.WARRANTY_UNTIL)}</td><td>${auditWords(a)}</td></tr>`;
				};
				const facts = [
					[owned.length, "owned by the organization"], [by.in_use || 0, "in use"], [by.in_stock || 0, "in stock"], [by.in_repair || 0, "in repair"],
					[by.loaned || 0, "on loan"], [by.lost || 0, "lost"], [(by.retired || 0) + (by.disposed || 0), "retired or disposed of"], [out.length, "checked out"],
				].filter(([n], i) => i === 0 || n);
				const attention = [
					soon.length ? `<li><b>${plural(soon.length, "warranty ends", "warranties end")} within 90 days:</b> ${soon.map((x) => `<a href="#mdm/d/${esc(x.ID)}/asset">#${x.NUMBER} ${esc(x.NAME)}</a>`).join(", ")}</li>` : "",
					ended.length ? `<li><b>${plural(ended.length, "device in use is", "devices in use are")} out of warranty:</b> ${ended.map((x) => `<a href="#mdm/d/${esc(x.ID)}/asset">#${x.NUMBER} ${esc(x.NAME)}</a>`).join(", ")}</li>` : "",
					late.length ? `<li><b>${plural(late.length, "device is", "devices are")} past the day due back:</b> ${linkList(late)}</li>` : "",
					declined.length ? `<li><b>${plural(declined.length, "device was", "devices were")} declined by the person it was handed to:</b> ${linkList(declined)}</li>` : "",
					waiting.length ? `<li><b>${plural(waiting.length, "acceptance is", "acceptances are")} still waiting:</b> ${linkList(waiting)}</li>` : "",
					auditLate.length ? `<li><b>${plural(auditLate.length, "audit is", "audits are")} overdue:</b> ${linkList(auditLate)}</li>` : "",
					auditSoon.length ? `<li><b>${plural(auditSoon.length, "audit is", "audits are")} due within ${plural(S.AUDIT_WARN_DAYS, "day", "days")}:</b> ${linkList(auditSoon)}</li>` : "",
					auditNever.length ? `<li><b>${plural(auditNever.length, "device has", "devices have")} never been audited:</b> ${linkList(auditNever)}</li>` : "",
					fixing.length ? `<li><b>${plural(fixing.length, "repair is", "repairs are")} still open:</b> ${linkList(fixing)}</li>` : "",
					blank.length ? `<li><b>${plural(blank.length, "record has", "records have")} not been filled in:</b> ${blank.map((x) => `<a href="#mdm/d/${esc(x.ID)}/asset">#${x.NUMBER} ${esc(x.NAME)}</a>`).join(", ")}</li>` : "",
				].join("");
				main.innerHTML = nav + `<p class="lede">The devices the organization owns, as assets: who has each one, where it is kept, what it cost and when its warranty ends.${personal ? ` ${plural(personal, "personal device is", "personal devices are")} left out: they belong to their owners.` : ""}</p>`
					+ (owned.length
						? `<ul class="tags mdm-counts">${facts.map(([n, t]) => `<li><b>${num(n)}</b> ${t}</li>`).join("")}${spent ? `<li><b>${money(spent)}</b> spent in all</li>` : ""}${inUseValue && inUseValue !== spent ? `<li><b>${money(inUseValue)}</b> still in service</li>` : ""}${worth ? `<li><b>${money(worth)}</b> worth now, after depreciation</li>` : ""}</ul>
							${attention ? `<div class="grid">${block("<h2>Needs attention</h2>", `<div class="body"><ul class="plain-list">${attention}</ul></div>`)}</div>` : ""}
							<div class="grid">${block(`<h2>Assets</h2><p>${plural(owned.length, "device", "devices")}</p>`, `<div class="vi-tools"><label class="sr" for="as-q">Find an asset</label><input class="vi-q" id="as-q" type="search" placeholder="Find by number, name, tag, person, place or vendor" autocomplete="off"><label class="sr" for="as-s">Status</label><select id="as-s" class="vi-q as-s"><option value="">Every status</option>${Object.entries(ASSET_STATUS).filter(([k]) => by[k]).map(([k, t]) => `<option value="${k}">${t}</option>`).join("")}</select><button class="btn" id="as-csv" type="button">Download as CSV</button><a class="btn" href="#mdm/labels">Print labels</a></div>
								<div class="body flush"><div class="scroll"><table id="as-table"><thead><tr>${d.CAN.all ? "<th>Account</th>" : ""}<th>Device</th><th>Status</th><th>Assigned to</th><th>Location</th><th>Bought on</th><th class="num">Cost</th><th class="num">Worth now</th><th>Warranty</th><th>Next audit</th></tr></thead><tbody>${owned.map(row).join("")}</tbody></table></div></div><p class="empty" id="as-none" hidden><b>No asset matches.</b>Try fewer words or every status.</p>`)}</div>
							${loanBlock}
							${d.CAN.manage ? `<div class="grid">${block("<h2>Audits and acceptance</h2><p>for every asset</p>", `<form class="body asset-form" id="as-set"><div class="asset-grid"><label><span>Audit every (months)</span><input name="audit_months" type="number" min="1" max="120" value="${esc(S.AUDIT_MONTHS)}"></label><label><span>Warn this many days before</span><input name="audit_warn_days" type="number" min="0" max="365" value="${esc(S.AUDIT_WARN_DAYS)}"></label></div><label class="asset-notes"><span>What a person agrees to when accepting a device (empty: they only confirm they received it)</span><textarea name="accept_terms" rows="4" maxlength="4000">${esc(S.ACCEPT_TERMS)}</textarea></label><p class="actions"><button class="btn primary">Save</button></p></form>`)}</div>` : `<p class="note">Only administrators change asset records.</p>`}`
						: `<div class="grid">${block("<h2>Assets</h2>", `<p class="empty"><b>No devices the organization owns yet.</b>A device enrolled as the organization's own, or handed out, becomes an asset.</p>`)}</div>`);
				if (!owned.length) return;
				const filter = () => {
					const words = $("#as-q").value.toLowerCase().split(/\s+/).filter(Boolean), st = $("#as-s").value;
					let shown = 0;
					document.querySelectorAll("#as-table tbody tr").forEach((tr) => { tr.hidden = !(words.every((w) => tr.dataset.find.includes(w)) && (!st || tr.dataset.status === st)); if (!tr.hidden) shown++; });
					$("#as-none").hidden = shown > 0;
				};
				$("#as-q").oninput = filter;
				$("#as-s").onchange = filter;
				if ($("#ln-table")) {
					const lf = () => {
						const words = $("#ln-q").value.toLowerCase().split(/\s+/).filter(Boolean), r = $("#ln-s").value;
						let shown = 0;
						document.querySelectorAll("#ln-table tbody tr").forEach((tr) => { tr.hidden = !(words.every((w) => tr.dataset.find.includes(w)) && (!r || tr.dataset.result === r)); if (!tr.hidden) shown++; });
						$("#ln-none").hidden = shown > 0;
					};
					$("#ln-q").oninput = lf;
					$("#ln-s").onchange = lf;
					$("#ln-csv").onclick = () => {
						const q = (v) => { const t = String(v == null ? "" : v); return '"' + (/^[=+\-@]/.test(t) ? "'" + t : t).replace(/"/g, '""') + '"'; };
						const iso = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") : "");
						const lines = [["Number", "Device", "Lent to", "Where", "Out (UTC)", "Out by", "Due back", "Returned (UTC)", "Returned to", "Days", "How it went", "Note out", "Note back"]]
							.concat(allLoans.map((l) => [l.x.NUMBER, l.x.NAME, l.person, l.where, iso(l.out), l.by, l.due, iso(l.back), l.backBy, loanDays(l), loanResult(l)[1], l.note, l.backNote]));
						const link = document.createElement("a");
						link.href = URL.createObjectURL(new Blob(["\ufeff" + lines.map((l) => l.map(q).join(",")).join("\r\n")], { type: "text/csv" }));
						link.download = "loans.csv";
						link.click();
						setTimeout(() => URL.revokeObjectURL(link.href), 1000);
					};
				}
				const setForm = $("#as-set");
				if (setForm) setForm.onsubmit = async (e) => {
					e.preventDefault();
					if (await act({ action: "mdm-asset-settings", fields: JSON.stringify(Object.fromEntries(new FormData(setForm))) })) route();
				};
				$("#as-csv").onclick = () => {
					const q = (v) => { const t = String(v == null ? "" : v); return '"' + (/^[=+\-@]/.test(t) ? "'" + t : t).replace(/"/g, '""') + '"'; };
					const lines = [["Number", "Account", "Name", "Maker", "Model", "Serial", "IMEI", "Whose", "Status", "Asset tag", "Assigned to", "Department", "Location", "Bought from", "Order number", "Bought on", "Cost (USD)", "Warranty ends", "Disposed of on", "How it was disposed of", "Notes",
						"Checked out since", "Due back", "Depreciated over (months)", "Worth at the end (USD)", "Worth now (USD)", "Fully depreciated", "Last audit", "Next audit", "Open repairs", "Repairs cost (USD)"]]
						.concat(owned.map((x) => { const a = x.ASSET; return [x.NUMBER, x.USER, x.NAME, x.MAKER, x.MODEL, x.SERIAL, x.IMEI, x.OWNERSHIP, ASSET_STATUS[a.STATUS], a.TAG, a.ASSIGNED_TO, a.DEPARTMENT, a.LOCATION, a.VENDOR, a.ORDER_NO, a.PURCHASED, a.COST === "" ? "" : Number(a.COST).toFixed(2), a.WARRANTY_UNTIL, a.DISPOSED_ON, a.DISPOSAL, a.NOTES,
						a.OUT_SINCE ? new Date(a.OUT_SINCE * 1000).toLocaleDateString("en-CA") : "", a.DUE_BACK, a.DEP_MONTHS, a.DEP_FLOOR === "" ? "" : Number(a.DEP_FLOOR).toFixed(2), a.VALUE === "" ? "" : Number(a.VALUE).toFixed(2), a.DEP_END,
						a.LAST_AUDIT ? new Date(a.LAST_AUDIT * 1000).toLocaleDateString("en-CA") : "", a.AUDIT_NEXT, a.REPAIRS.filter((r) => !r.FINISHED).length, a.REPAIRS.reduce((t, r) => t + (r.COST === "" ? 0 : Number(r.COST)), 0).toFixed(2)]; }));
					const link = document.createElement("a");
					link.href = URL.createObjectURL(new Blob(["\ufeff" + lines.map((l) => l.map(q).join(",")).join("\r\n")], { type: "text/csv" }));
					link.download = "assets.csv";
					link.click();
					setTimeout(() => URL.revokeObjectURL(link.href), 1000);
				};
				return;
			}
			if (tab === "report") {
				const span = [7, 30, 90, 365].includes(+id) ? +id : 30;
				main.innerHTML = nav + block("<h2>Report</h2>", wait());
				const r = await get("mdmreport", String(span));
				if (mine !== state.token) return;
				const S = r.SCHEDULE;
				const who = (x) => `<a href="#mdm/d/${esc(x.ID)}">${esc(x.NAME)}</a>${d.CAN.all ? `<span class="sub">${esc(x.USER)}</span>` : ""}`;
				const n = (k) => (r.BY_STATE.find((s) => s.KEY === k) || {}).COUNT || 0;
				const tile = (v, t, pillHtml) => `<div class="rp-tile"><b>${num(v)}</b><span>${t}</span>${pillHtml || ""}</div>`;
				const devTable = (rows, cols, empty) => (rows.length
					? `<div class="body flush"><div class="scroll"><table><thead><tr>${cols.map((c) => `<th${c[2] ? ' class="num"' : ""}>${c[0]}</th>`).join("")}</tr></thead><tbody>${rows.map((x) => `<tr>${cols.map((c) => `<td${c[2] ? ' class="num"' : ""}>${c[1](x)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></div>`
					: `<p class="empty">${empty}</p>`);
				const groupTable = (groups, fix) => devTable(groups, [["What", (g) => esc(g.WHAT) + (fix && g.FIX ? `<span class="sub">To put it right: ${esc(g.FIX)}</span>` : "")], ["Devices", (g) => g.DEVICES.map((x) => `<a href="#mdm/d/${esc(x.ID)}">${esc(x.NAME)}</a>${d.CAN.all ? ` <span class="muted">(${esc(x.USER)})</span>` : ""}`).join(", ")], ["How many", (g) => num(g.DEVICES.length), 1]], "");
				const evid = Object.entries(r.EVIDENCE).map(([k, v]) => [EVID[k] || k, v]);
				const periods = [[7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "A year"]];
				const every = { off: "not mailed", weekly: "mailed every week", monthly: "mailed every month" };
				main.innerHTML = nav + `<div class="rp-printhead"><b>Device report</b>, ${esc(r.HOST)}, the last ${esc(r.DAYS)} days, made ${esc(stamp(r.MADE))}</div>
					<div class="rp-tools rp-noprint"><nav class="mdm-tabs sub" aria-label="Period of the report">${periods.map(([k, t]) => `<a class="btn" href="#mdm/report/${k}"${k === span ? ' aria-current="page"' : ""}>${t}</a>`).join("")}</nav>
						<span class="rp-gap"></span><button class="btn" type="button" id="rp-print">Print or save as PDF</button><button class="btn" type="button" id="rp-csv">Download the inventory as CSV</button></div>
					<p class="lede">Over the last ${esc(r.DAYS)} days${d.CAN.all ? "" : ", your devices"}: <b>${plural(r.TOTAL, "device", "devices")}</b>, of which <b>${num(n("ok"))}</b> keep to the policy${n("grace") + n("failing") ? ` and <b>${num(n("grace") + n("failing"))}</b> do not` : ""}${n("unknown") ? `; <b>${num(n("unknown"))}</b> could not be checked in full` : ""}. ${num(r.MANAGED)} ${r.MANAGED === 1 ? "is" : "are"} under management, the rest report through the check script or their browser.${r.RETIRED ? ` ${plural(r.RETIRED, "retired device is", "retired devices are")} left out.` : ""}</p>
					<div class="rp-tiles">${tile(r.TOTAL, "Devices")}${tile(n("ok"), "Keep to the policy", n("ok") ? pill("good", "ok", "Fine") : "")}${tile(n("grace") + n("failing"), "Do not keep to it", n("grace") + n("failing") ? pill("bad", "ban", "Act") : "")}${tile(n("unknown"), "Not checked in full")}${tile(r.MANAGED, "Under management")}${tile(r.BLOCKED, "Refused at the panel", r.BLOCKED ? pill("bad", "ban", "Refused") : "")}${n("lost") ? tile(n("lost"), "Lost", pill("warn", "warn", "Lost")) : ""}</div>
					<div class="grid two">
						${block("<h2>By kind</h2>", `<div class="body flush">${rank(r.BY_GROUP.map((g) => [g.LABEL, g.COUNT]), "--accent", "<b>No devices.</b>")}</div>`)}
						${block("<h2>By whose</h2>", `<div class="body flush">${rank(r.BY_OWNERSHIP.map((g) => [g.LABEL, g.COUNT]), "--accent", "<b>No devices.</b>")}</div>`)}
					</div>
					<div class="grid">${block(`<h2>What fails</h2><p>${r.FAILS.length ? "and how to put it right" : ""}</p>`, r.FAILS.length ? groupTable(r.FAILS, true) : `<p class="empty"><b>Nothing fails.</b>Every device that could be checked keeps to the policy.</p>`)}</div>
					<div class="grid">${block("<h2>What is not known</h2><p>a rule that can't be checked counts as not checked, never as fine</p>", r.UNKNOWN.length ? groupTable(r.UNKNOWN, false) : `<p class="empty"><b>Nothing missing.</b>Every rule could be checked on every device.</p>`)}</div>
					<div class="grid two">
						${block("<h2>How the facts are known</h2><p>across every device</p>", `<div class="body flush">${rank(evid, "--accent", "<b>Nothing reported yet.</b>")}</div>`)}
						${block("<h2>What happened</h2><p>in the period</p>", `<div class="body flush">${rank(r.HAPPENED.map((h) => [h.LABEL, h.COUNT]), "--accent", "<b>Nothing happened.</b>")}</div>`)}
					</div>
					${r.ENROLLED.length ? `<div class="grid">${block("<h2>Came and went</h2><p>enrolled, lost, found, retired and deleted</p>", devTable(r.ENROLLED, [["When", (e) => `<span class="when">${esc(stamp(e.TS))}</span>`], ...(d.CAN.all ? [["Account", (e) => esc(e.USER)]] : []), ["Device", (e) => (e.DEVICE && all.some((x) => x.ID === e.DEVICE) ? `<a href="#mdm/d/${esc(e.DEVICE)}">${esc(e.NAME)}</a>` : esc(e.NAME))], ["What happened", (e) => esc(e.TEXT)]], ""))}</div>` : ""}
					<div class="grid">${block(`<h2>Not seen for over ${esc(r.STALE_DAYS)} days</h2>`, devTable(r.STALE, [["Device", who], ["Last seen", (x) => `<span class="when">${esc(stamp(x.LAST_SEEN))}</span>`], ["Days", (x) => num(x.DAYS), 1]], "<b>None.</b>Every device was seen this week."))}</div>
					<div class="grid two">
						${block("<h2>Computers checked by hand only</h2><p>they report only when the check is run</p>", devTable(r.UNWATCHED, [["Computer", who]], "<b>None.</b>Every computer checks itself or is under management."))}
						${block("<h2>Rooted or jailbroken</h2>", devTable(r.ROOTED, [["Device", who], ["Rooted", (x) => (x.ROOTED === "yes" ? "Yes" : "Maybe")], ["Allowed", (x) => (x.ALLOWED === "yes" ? "Yes, as an exception" : "By the policy, or not")]], "<b>None found.</b>"))}
					</div>
					${S && manage ? `<div class="grid rp-noprint">${block("<h2>By email</h2><p>to the main administrator</p>", `<div class="body"><form class="field" id="rp-sched"><label for="rp-every">The report is</label><select id="rp-every">${Object.entries(every).map(([k, t]) => `<option value="${k}"${k === S.EVERY ? " selected" : ""}>${t}</option>`).join("")}</select><button class="btn primary">Save</button><button class="btn" type="button" id="rp-send">Send one now</button></form>
						<p class="note" style="margin-top:10px">${S.EVERY !== "off" && S.NEXT ? `The next one goes out about ${esc(stamp(S.NEXT))}. ` : ""}${S.TO.length ? `It goes to ${esc(S.TO[0])} with every account's devices${(S.TO_OWN || []).length ? `, and to ${esc(S.TO_OWN.join(", "))} with only their own devices` : ""}, at each account's contact address. An administrator with no devices gets none.` : "The main administrator has no contact address yet: set one on its Edit User page."} A weekly report covers 7 days, a monthly one 30.</p></div>`)}</div>` : ""}`;
				$("#rp-print").onclick = () => window.print();
				$("#rp-csv").onclick = () => inventoryCsv(all);
				if ($("#rp-sched")) {
					$("#rp-sched").onsubmit = async (e) => { e.preventDefault(); if (await act({ action: "mdm-report-schedule", value: $("#rp-every").value })) route(); };
					$("#rp-send").onclick = async (e) => { e.target.disabled = true; await act({ action: "mdm-report-send" }); e.target.disabled = false; };
				}
				return;
			}

			/* ---- the map: every device that has a place ---- */
			if (tab === "map") {
				const live = all.filter((x) => x.STATE !== "retired");
				const placed = live.filter((x) => x.WHERE).sort((a, b) => b.WHERE.AT - a.WHERE.AT), rest = live.filter((x) => !x.WHERE);
				const whyNot = (x) => (x.OWNERSHIP === "byod" ? "A personal device: its place is never kept."
					: x.PROVIDER === "app" && x.APP_OWNER === "yes" ? "Not asked yet: open it and press Find it."
					: x.KIND === "computer" ? "Its browser has not shared a position with the panel."
					: "Only a phone the Hestia app owns can be asked where it is; its browser has not shared a position either.");
				/* the address is looked up again only once a device has moved more than 25 m */
				const addrPos = new Map();
				const addrOf = (x) => {
					const w = x.WHERE, o = addrPos.get(x.ID);
					if (o && Math.hypot((w.LAT - o.lat) * 111320, (w.LON - o.lon) * 111320 * Math.cos(w.LAT * Math.PI / 180)) <= 25) return addrSpot({ ...x, WHERE: { ...w, AT: o.at } });
					addrPos.set(x.ID, { lat: w.LAT, lon: w.LON, at: w.AT });
					return addrSpot(x);
				};
				const mapRow = (x) => `<tr>${d.CAN.all ? `<td>${esc(x.USER)}</td>` : ""}<td>${swatch(pinColour(all, x.ID))}${devNo(x)}<a href="#mdm/d/${esc(x.ID)}"><b>${esc(x.NAME)}</b></a><span class="sub">${esc(KIND[x.KIND] || x.KIND)}${x.MODEL ? ", " + esc(x.MODEL) : ""}</span></td><td>${addrOf(x)}</td><td>${x.WHERE.FROM === "app" ? "Found by the Hestia app" : "Shared by its browser"}</td><td class="num">${x.WHERE.ACCURACY ? num(x.WHERE.ACCURACY) + " m" : ""}</td><td class="when">${esc(stamp(x.WHERE.AT))}</td><td class="mono">${esc(x.WHERE.LAT.toFixed(5) + ", " + x.WHERE.LON.toFixed(5))}</td></tr>`;
				const pinsOf = (list) => list.map((x) => ({ lat: x.WHERE.LAT, lon: x.WHERE.LON, acc: x.WHERE.ACCURACY, name: (x.NUMBER > 0 ? "#" + x.NUMBER + " " : "") + x.NAME, href: "#mdm/d/" + x.ID, note: whereWords(x.WHERE), color: pinColour(all, x.ID) }));
				main.innerHTML = nav + `<p class="lede">Where the devices were when they were last placed: <b>${plural(placed.length, "device", "devices")}</b> of ${num(live.length)}. A phone the Hestia app owns is placed when somebody presses Find it; any device is placed when its browser shares its position with the panel at sign-in. Personal devices are never placed.</p>`
					+ (placed.length
						? `<div class="grid">${block(`<h2>Where the devices are</h2><p>${placed.length === 1 ? "zoomed in on the one that has a place" : "zoomed in as far as shows them all"}</p>`, `<div class="smap tall" id="md-map"></div>
							<div class="body flush"><div class="scroll"><table><thead><tr>${d.CAN.all ? "<th>Account</th>" : ""}<th>Device</th><th>Approximate address</th><th>How it was placed</th><th class="num">To within</th><th>When</th><th>Coordinates</th></tr></thead><tbody id="md-map-rows">${placed.map(mapRow).join("")}</tbody></table></div></div>
							<p class="note pad">A pin is where a device was at the time shown, not where it is now. The map's pictures are OpenStreetMap's; this server fetched them and keeps them for 30 days, so your browser asked nothing of anyone else. OpenStreetMap sees which squares of the map this server asked for.</p>`)}</div>`
						: `<div class="grid">${block("<h2>Where the devices are</h2>", `<p class="empty"><b>No device has a place yet.</b>Open a phone the Hestia app owns and press Find it, under Manage.</p>`)}</div>`)
					+ (rest.length ? `<div class="grid">${block(`<h2>No place known</h2><p>${plural(rest.length, "device", "devices")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr>${d.CAN.all ? "<th>Account</th>" : ""}<th>Device</th><th>Why</th></tr></thead><tbody>${rest.map((x) => `<tr>${d.CAN.all ? `<td>${esc(x.USER)}</td>` : ""}<td>${swatch(pinColour(all, x.ID))}${devNo(x)}<a href="#mdm/d/${esc(x.ID)}"><b>${esc(x.NAME)}</b></a><span class="sub">${esc(KIND[x.KIND] || x.KIND)}</span></td><td>${whyNot(x)}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : "");
				const devMap = placed.length ? streetMap($("#md-map"), pinsOf(placed)) : null;
				/* when a device reports a new place, only its pin and its row change: the map keeps its
				   zoom and place, the page its scroll. A device gaining or losing a place redraws the page. */
				clearTimeout(following);
				if (devMap) {
					const token = state.token, seen = new Map(placed.map((x) => [x.ID, x.WHERE.AT]));
					const paces = placed.map((x) => ((x.APP_EXTRA || {}).TRACK || {}).EVERY).filter((n) => n > 0);
					const every = Math.max(15, paces.length ? Math.min(...paces) : 60) * 1000;
					const look = async () => {
						if (token !== state.token) return;
						if (document.hidden || $(".sm-view.moving")) { following = setTimeout(look, 5000); return; }
						try {
							const d2 = await get("mdm");
							if (token !== state.token) return;
							const now = d2.DEVICES.USERS.flatMap((u) => u.DEVICES).filter((x) => x.STATE !== "retired" && x.WHERE).sort((p, q) => q.WHERE.AT - p.WHERE.AT);
							if (now.length !== seen.size || now.some((x) => !seen.has(x.ID))) { route(); return; }
							if (now.some((x) => seen.get(x.ID) !== x.WHERE.AT)) {
								now.forEach((x) => seen.set(x.ID, x.WHERE.AT));
								devMap.set(pinsOf(now), [], false);
								$("#md-map-rows").innerHTML = now.map(mapRow).join("");
								fillAddresses();
							}
						} catch (err) { /* tried again next time */ }
						following = setTimeout(look, every);
					};
					following = setTimeout(look, every);
				}
				fillAddresses();
				return;
			}

			/* ---- enroll ---- */
			if (tab === "enrol") {
				const kept = (o) => (o === "byod"
					? ["Its kind, maker, model and system version", "Whether it has a screen lock, encrypted storage and (computers) a firewall and antivirus", "When it was last seen", "Phones and tablets: the IMEI, if its owner types it in", "Not kept: serial number, hardware details, network adapters, address, location, apps, files"]
					: ["Its kind, maker, model, serial number and system version", "Its hardware: processor, memory, storage, screen, graphics, firmware and security chip, as far as they can be read", "Whether it has a screen lock, encrypted storage and (computers) a firewall and antivirus", "Computers: their network adapters. Phones and tablets: their IMEI", "When and from which address it was last seen", "Where it was: when its browser shares a position with the panel at sign-in, and for a phone the Hestia app owns when it is asked to find itself", "A phone the Hestia app owns: its list of apps", "Computers: the names and versions of their programs, Store apps and browser extensions", "Windows PCs with the computer check: the names and serial numbers of the USB drives, phones and cameras that were plugged in, never what is on them", "Not kept: files"]);
				main.innerHTML = nav + `<p class="lede">Enrolling takes a one-time code, good for 10 minutes. A phone or tablet opens the enroll page in its own browser; a computer runs a short check script.</p>
					<div class="grid">${block("<h2>Make a code</h2>", `<div class="body"><form class="field" id="md-code">
						<label for="md-kind">Device</label><select id="md-kind"><option value="phone">Phone</option><option value="tablet">Tablet</option><option value="computer">Computer</option></select>
						${manage ? `<label for="md-who">Account</label><select id="md-who">${d.ACCOUNTS.map((a) => `<option${a === d.ME ? " selected" : ""}>${esc(a)}</option>`).join("")}</select><label for="md-ownership">Whose it is</label><select id="md-ownership">${Object.keys(OWN).map((k) => `<option value="${k}"${k === (d.ADMIN ? "own" : "byod") ? " selected" : ""}>${OWN[k]}</option>`).join("")}</select>` : ""}
${andro.ENTERPRISE || apl.ON === "yes" ? `<label for="md-how">How</label><select id="md-how">${apl.ON === "yes" ? `<option value="apple">iPhone or iPad: Apple management</option>` : ""}${andro.ENTERPRISE ? `<option value="profile">Android: a work profile (the device keeps its data)</option>${manage ? `<option value="full">Android: the whole device (it must be new or reset)</option>` : ""}` : ""}<option value="browser">Any phone or tablet: from its browser (you type the details)</option></select>` : ""}
						<button class="btn primary">Make a code</button></form>
						${andro.ENTERPRISE || apl.ON === "yes" ? `<p class="note" style="margin-top:10px">With Apple or Android management the device reports what it is and how it is protected by itself. A computer ignores How: it gets the check script${apl.ON === "yes" ? ", and a Mac can also be put under Apple management" : ""}.</p>` : ""}
						${manage ? "" : `<p class="note" style="margin-top:10px">The device is enrolled as your personal device. An administrator enrolls devices that belong to them.</p>`}
						<div id="md-code-out" class="howto" aria-live="polite"></div></div>`)}</div>
					<div class="grid three">${Object.keys(OWN).map((o) => block(`<h2>${OWN[o]}</h2><p>what is kept</p>`, `<div class="body"><ul class="plain-list">${kept(o).map((t) => `<li>${t}</li>`).join("")}</ul></div>`)).join("")}</div>`;
				const winServer = `https://${location.host}/mdm/windows.php`;
				const winLink = (c) => `ms-device-enrollment:?mode=mdm&username=${encodeURIComponent(c.USER + "@" + location.hostname)}&servername=${encodeURIComponent(winServer)}`;
				$("#md-code").onsubmit = async (e) => {
					e.preventDefault();
					const kind = $("#md-kind").value;
					const how = $("#md-how") && kind !== "computer" ? $("#md-how").value : "browser";
					if (how === "profile" || how === "full") {
						const own = manage ? $("#md-ownership").value : "byod";
						if (how === "full" && own === "byod") { say("A personal device gets a work profile: managing all of it would mean erasing it.", true); return; }
						const t = await act({ action: "mdm-android-token", user: manage ? $("#md-who").value : d.ME, ownership: own, kind, mode: how });
						if (!t || !t.ANDROID) return;
						const a = t.ANDROID, code = window.hcpQR && a.QR ? hcpQR.svg(a.QR, "QR code to enroll the device") : "";
						$("#md-code-out").innerHTML = `<h3 class="sub-h">Ready for ${esc(a.USER)}: ${how === "full" ? "manage the whole " + esc(kind) : "a work profile on the " + esc(kind)}</h3><p class="note">Good for ${esc(a.MINUTES)} minutes, for one ${esc(kind)}.</p>
							<ol class="plain-list">${how === "full"
								? `<li>Start with the ${esc(kind)} new or reset to factory settings. Everything on it is erased by a reset.</li><li>At its very first screen, tap the same spot six times. It opens a QR reader (it may ask for Wi-Fi first).</li><li>Scan the square below and follow the steps on the ${esc(kind)}.</li>`
								: `<li>On the ${esc(kind)}, point the camera at the square below, or open this link: <span class="mono mdm-link">${esc(a.LINK)}</span></li><li>Follow the steps: Android sets up a work profile and installs Google's "Android Device Policy". What is already on the ${esc(kind)} stays.</li>`}
							<li>The ${esc(kind)} shows up in the inventory within about ten minutes. "Fetch now" under Android management brings it sooner.</li></ol>
							${code ? `<div class="mdm-qr${how === "full" ? " big" : ""}">${code}</div>` : `<p class="note">The code is too long to draw here.</p>`}
							${a.LINK ? `<p class="actions" style="margin-top:8px"><button class="btn" type="button" id="md-copy">Copy the link</button></p>` : ""}`;
						if ($("#md-copy")) $("#md-copy").onclick = async () => { try { await navigator.clipboard.writeText(a.LINK); say("Copied."); } catch (err) { say("Copy it by hand.", true); } };
						return;
					}
					const r = await act({ action: "mdm-code", user: manage ? $("#md-who").value : d.ME, ownership: manage ? $("#md-ownership").value : "byod", kind });
					if (!r || !r.CODE) return;
					const c = r.CODE, link = `https://${location.host}/mdm/?code=${c.CODE}`;
					if (how === "apple") {
						$("#md-code-out").innerHTML = `<h3 class="sub-h">Ready for ${esc(c.USER)}: Apple management on the ${esc(kind)}</h3><p class="note">Good for ${esc(c.MINUTES)} minutes, for one ${kind === "tablet" ? "iPad" : "iPhone"}.</p>${c.LIVE ? `<div id="md-enroll-live"></div>` : ""}`;
						if (c.LIVE) followEnrollment($("#md-enroll-live"), c, kind);
					} else {
					const qr = kind !== "computer" && window.hcpQR ? hcpQR.svg(link, "QR code for the enroll link") : "";
					$("#md-code-out").innerHTML = `<h3 class="sub-h">Code for ${esc(c.USER)}: <span class="mono mdm-code">${esc(c.CODE)}</span></h3><p class="note">Good for ${esc(c.MINUTES)} minutes, for one ${esc(kind)}.</p>${c.LIVE ? `<div id="md-enroll-live"></div>` : ""}
						<ol class="plain-list">${kind === "computer"
							? `<li>On the computer, open this page in its browser: <a class="mono" href="${esc(link)}">${esc(link)}</a></li><li>Copy the command it shows into PowerShell (Windows) or Terminal (Mac, Linux).</li><li>The script lists what it read and asks before sending.</li>`
							: `${qr ? `<li>Point the ${esc(kind)}'s camera at the square below and open the link it shows.</li>` : ""}<li>${qr ? "Or, in its browser, open" : `On the ${esc(kind)}, open this page in its browser:`} <span class="mono mdm-link">${esc(link)}</span></li><li>Or open <span class="mono">${esc(location.host)}/mdm/</span> and type the code.</li><li>Answer the questions there, then sign in to the panel on the ${esc(kind)} and add a passkey: that proves it has a screen lock.</li><li>On Android, that page can also offer the Hestia app: it reads the screen lock, encryption, security update, USB debugging and signs of rooting, and checks in by itself every 12 hours.</li>`}</ol>
						${qr ? `<div class="mdm-qr">${qr}</div><p class="note">The square holds only the link above. It stops working when the code does.</p>` : ""}
						<p class="actions" style="margin-top:8px"><button class="btn" type="button" id="md-copy">Copy the link</button></p>
						${kind === "computer" && win.ON === "yes" ? `<h3 class="sub-h">Or, for a Windows PC: put it under management</h3><p class="note">The PC then reports by itself through the management client Windows carries, and nothing has to be run on it again. It needs Windows 10 or 11; Home takes part but ignores most rules.</p>
						<ol class="plain-list"><li>On the PC, open <b>Settings</b>, <b>Accounts</b>, <b>Access work or school</b>, and choose <b>Enroll only in device management</b>. Or open this on the PC: <a class="mono mdm-link" href="${esc(winLink(c))}">${esc(winLink(c))}</a></li><li>Email address: <span class="mono">${esc(c.USER)}@${esc(location.hostname)}</span>. If it asks for the server, type <span class="mono mdm-link">${esc(winServer)}</span></li><li>When it asks to sign in: any user name, and as the password the code <span class="mono">${esc(c.CODE)}</span>.</li><li>The PC shows up in the inventory within a minute or two.</li></ol>` : ""}`;
					$("#md-copy").onclick = async () => { try { await navigator.clipboard.writeText(link); say("Copied."); } catch (err) { say("Copy it by hand: " + link, true); } };
					if (c.LIVE) followEnrollment($("#md-enroll-live"), c, kind);
					}
					if (apl.ON === "yes") {
						// an iPhone, iPad or Mac under Apple's own management, with a profile made for this code
						const prof = `https://${location.host}/mdm/apple.php?s=enroll&code=${encodeURIComponent(c.CODE)}`;
						const aqr = kind !== "computer" && window.hcpQR ? hcpQR.svg(prof, "QR code for the Apple enrollment profile") : "";
						$("#md-code-out").insertAdjacentHTML("beforeend", `${how === "apple" ? "" : `<h3 class="sub-h">Or, for ${kind === "computer" ? "a Mac" : kind === "tablet" ? "an iPad" : "an iPhone"}: put it under Apple management</h3>`}
							<p class="note">It then reports by itself, and can be locked or erased from here.${how === "apple" ? "" : " The code works once, for whichever way is used first."}</p>
							<ol class="plain-list">${kind === "computer"
								? `<li>On the Mac, open this link in Safari: <a class="mono mdm-link" href="${esc(prof)}">${esc(prof)}</a></li><li>Open <b>System Settings</b>, <b>Privacy &amp; Security</b>, <b>Profiles</b> (on older Macs, <b>General</b>, <b>Device Management</b>), double-click the downloaded profile and press <b>Install</b>.</li>`
								: `<li>${aqr ? "Point the camera at the square below and open the link in Safari, or open" : "In Safari, open"} <span class="mono mdm-link">${esc(prof)}</span> and allow the download.</li><li>Open <b>Settings</b>: <b>Profile Downloaded</b> is at the top. Press <b>Install</b>, type the passcode, and press <b>Trust</b> for remote management.</li>`}
							<li>It shows up in the inventory within a minute.</li></ol>
							${aqr ? `<div class="mdm-qr">${aqr}</div>` : ""}`);
					}
					if (how !== "apple" && kind !== "computer" && c.APP_SUM && window.hcpQR) {
						// a new phone set up wholly managed by the Hestia app (it becomes the device owner)
						const prov = JSON.stringify({
							"android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME": "app.hestiakit.devicecheck/.AdminReceiver",
							"android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": `https://${location.host}/mdm/app.php`,
							"android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM": c.APP_SUM,
							"android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED": true,
							"android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE": { server: `https://${location.host}`, code: c.CODE },
						});
						$("#md-code-out").insertAdjacentHTML("beforeend", `<h3 class="sub-h">Or: a new Android ${esc(kind)} wholly managed by the Hestia app</h3>
							<p class="note">The app becomes the ${esc(kind)}'s device owner: it reads the IMEI and serial number, keeps the ${esc(kind)} to the policy (screen lock, USB debugging, apps from outside the Play Store), can't be removed, and the dashboard can lock, restart or erase the ${esc(kind)}. No Google account or Google management is needed.</p>
							<ol class="plain-list"><li>Start with the ${esc(kind)} new or reset to factory settings. A reset erases everything on it.</li><li>At its very first screen, tap the same spot six times. It opens a QR reader (it may ask for Wi-Fi first).</li><li>Scan the square below. The ${esc(kind)} fetches the Hestia app from this server, sets itself up and enrolls with code ${esc(c.CODE)}.</li><li>Open the Hestia app afterwards to turn on remote access, if you want it.</li></ol>
							<div class="mdm-qr big">${hcpQR.svg(prov, "QR code to set up the device managed by the Hestia app")}</div>
							<p class="note">A ${esc(kind)} already in use: see "Device owner" on its page once it is enrolled with the app.</p>`);
					}
				};
				return;
			}

			/* ---- the firewall rules and the USB drives of the organization's PCs ---- */
			if (tab === "control" && manage) {
				const c = await get("mdmcontrol");
				if (mine !== state.token) return;
				const pcLink = (p) => `<a href="#mdm/d/${esc(p.ID)}">${p.NUMBER > 0 ? "#" + p.NUMBER + " " : ""}${esc(p.NAME)}</a>`;
				const names = Object.fromEntries(c.PCS.map((p) => [p.ID, pcLink(p)]));
				const WHO = { org: "Every PC of the organization", own: "The administrator's own PCs", cope: "PCs handed out" };
				const whoWords = (w) => WHO[w] || `Only ${(c.PCS.find((p) => p.ID === w) || { NAME: "a PC that is gone" }).NAME}`;
				const SAID = { kept: ["good", "ok", "On it"], refused: ["bad", "ban", "Refused"], waiting: ["off", "off", "At its next call"], "taking back": ["off", "off", "Being taken back"], "not sent": ["off", "off", "Not sent"] };
				const IN_SAYS = { "": "no rule: as set on the PC", default: "only what a rule allows", public: "only what a rule allows, and nothing at all on public networks", all: "nothing at all" };
				const banner = c.LOST === "yes" ? `<p class="warnline">${pill("warn", "warn", "No PC gets these")} The one PC that rules were sent to has no record any more. Pick it again under <a href="#mdm/windows">Windows management</a>, “Send the rules to”.</p>`
					: c.SCOPE === "off" ? `<p class="warnline">${pill("warn", "warn", "No PC gets these")} You can prepare everything here. The PCs are given it once “Send the rules to” names one of them, or all, under <a href="#mdm/windows">Windows management</a>.</p>`
					: c.SCOPE === "one" ? `<p class="note" style="margin:0 0 12px">Only ${c.PCS.filter((p) => p.GETS === "yes").map(pcLink).join("") || "one PC"} is given these for now: “Send the rules to” under <a href="#mdm/windows">Windows management</a> says who.</p>` : "";
				const rows = c.RULES.map((r) => `<tr${r.LIVE === "yes" ? "" : ' class="fw-off"'}><td><b>${esc(r.NAME)}</b>${r.LIVE === "yes" ? "" : " " + pill("off", "off", "Off")}<span class="sub">${esc(r.WORDS)}</span>${r.HELD ? `<span class="sub">${pill("warn", "warn", "Held back")} ${esc(r.HELD)}</span>` : r.NOTE ? `<span class="sub">${pill("warn", "warn", "Mind")} ${esc(r.NOTE)}</span>` : ""}</td><td>${esc(whoWords(r.WHO))}</td>
					<td>${r.PCS.length ? `<ul class="sw-on">${r.PCS.slice(0, 8).map((p) => `<li>${names[p.ID] || esc(p.NAME)} ${pill(...(SAID[p.STATE] || SAID.waiting))}</li>`).join("")}${r.PCS.length > 8 ? `<li class="muted">and ${num(r.PCS.length - 8)} more</li>` : ""}</ul>` : `<span class="muted">none</span>`}</td>
					<td class="fw-do"><button class="btn" data-fw="edit" data-rule="${r.ID}">Change</button> <button class="btn" data-fw="${r.LIVE === "yes" ? "off" : "on"}" data-rule="${r.ID}">${r.LIVE === "yes" ? "Switch off" : "Switch on"}</button> <button class="btn danger" data-fw="delete" data-sure="Yes, delete it" data-rule="${r.ID}">Delete</button></td></tr>`).join("");
				/* ready-made rules: they only fill in the form */
				const READY = {
					rdp: ["Remote Desktop: nobody comes in", { name: "No Remote Desktop", way: "in", act: "block", proto: "tcp", ports: "3389" }],
					smb: ["Shared folders: nobody comes in", { name: "No shared folders", way: "in", act: "block", proto: "tcp", ports: "445, 139" }],
					smbout: ["Shared folders out on the internet: not reached", { name: "No shared folders on the internet", way: "out", act: "block", proto: "tcp", ports: "445, 139", addresses: "Internet" }],
					winrm: ["Remote administration (WinRM, SSH): nobody comes in", { name: "No remote administration", way: "in", act: "block", proto: "tcp", ports: "22, 5985, 5986" }],
					program: ["A program: kept off the network", { name: "Kept off the network", way: "out", act: "block", proto: "any" }],
					office: ["A port: open to one network only", { name: "Open to the office", way: "in", act: "allow", proto: "tcp", addresses: "LocalSubnet" }],
				};
				const opt = (list) => list.map(([v, t]) => `<option value="${esc(v)}">${esc(t)}</option>`).join("");
				const own = c.POLICY.own, cope = c.POLICY.cope;
				const says = (t, a, b) => `<div><dt>${t}</dt><dd>${a === b ? esc(a) : `${esc(a)}<span class="sub">handed out: ${esc(b)}</span>`}</dd></div>`;
				const macs = c.MACS || [], drives = c.DRIVES || [], mo = c.MAC_POLICY.own, mc = c.MAC_POLICY.cope;
				const lent = c.PCS.concat(macs).filter((p) => p.USB_UNTIL);
				const macWall = (p) => p.FIREWALL_IN === "all" ? "nothing, except what macOS itself needs" : [p.FIREWALL_BLOCK_APPS ? "everything but the apps on your list" : p.FIREWALL === "yes" || p.FIREWALL_STEALTH === "yes" ? "firewall on, as macOS decides per app" : "no rule: as set on the Mac"].concat(p.FIREWALL_STEALTH === "yes" ? "no answer to pings" : []).join("; ");
				const only = [own, cope].some((p) => p.USB_STORAGE === "approved");
				main.innerHTML = nav + `<p class="lede">What the organization's Windows PCs and Macs let in and out over the network, and what they do with USB drives. Personal computers are never given any of this, and what is plugged into them is never listed.</p>${banner}
					<div class="grid">${block(`<h2>What holds for all of them</h2><p>from the device policy</p><a class="end" href="#mdm/policy/windows">Change the policy</a>`, `<div class="body"><dl class="facts">${says("Let in from the network", IN_SAYS[own.FIREWALL_IN || ""], IN_SAYS[cope.FIREWALL_IN || ""])}${says("USB drives", usbSays(own), usbSays(cope))}</dl></div>`)}</div>
					<div class="grid">${block(`<h2>Firewall rules</h2><p>${plural(c.RULES.length, "rule", "rules")} on top of that</p>`, (rows ? `<div class="body flush"><div class="scroll"><table class="fw-rules"><thead><tr><th>Rule</th><th>For</th><th>What each PC said</th><th><span class="sr">Change it</span></th></tr></thead><tbody>${rows}</tbody></table></div></div><div class="body"><div class="field"><label for="fw-act-pass">Your password, to switch or delete one</label><input id="fw-act-pass" type="password" placeholder="Your password" autocomplete="current-password"></div></div>` : `<p class="empty"><b>No rules yet.</b>Make the first one below. Rules made on a PC itself stay as they are.</p>`)
						+ `<p class="note pad" style="padding-bottom:12px">Where one rule blocks and another allows the same thing, Windows blocks it. With “nothing at all” in the policy, nothing comes in even when a rule allows it.</p>`)}</div>
					<div class="grid">${block(`<h2 id="fw-title">Make a rule</h2><p id="fw-sub">each PC is given it at its next call</p>`, `<form class="body fw-form" id="fw-form"><input type="hidden" name="rule">
						<div class="mdm-os"><label id="fw-ready-box">Start from<select id="fw-ready"><option value="">An empty rule</option>${opt(Object.entries(READY).map(([k, v]) => [k, v[0]]))}</select></label><label>Name<input name="name" maxlength="60" autocomplete="off" required></label><label>For<select name="who">${opt(Object.entries(WHO))}${opt(c.PCS.map((p) => [p.ID, `Only ${p.NUMBER > 0 ? "#" + p.NUMBER + " " : ""}${p.NAME} (${p.USER})`]))}</select></label></div>
						<div class="mdm-os"><label>What it does<select name="act">${opt([["block", "Blocks"], ["allow", "Allows"]])}</select></label><label>Which way<select name="way">${opt([["in", "Coming in to the PC"], ["out", "Going out from the PC"]])}</select></label><label>What<select name="proto">${opt([["any", "Everything"], ["tcp", "TCP"], ["udp", "UDP"]])}</select></label><label>Ports<input name="ports" placeholder="all" maxlength="200" autocomplete="off" spellcheck="false" aria-describedby="fw-hint"></label></div>
						<div class="mdm-os"><label><span id="fw-addr">From</span><input name="addresses" placeholder="anywhere" maxlength="2000" autocomplete="off" spellcheck="false" aria-describedby="fw-hint"></label><label>Only for this program<input name="program" placeholder="any program" maxlength="250" autocomplete="off" spellcheck="false" aria-describedby="fw-hint"></label></div>
						<fieldset class="fw-nets"><legend>Only on these networks (none ticked: on all)</legend>${[["domain", "Work (domain)"], ["private", "Private"], ["public", "Public"]].map(([v, t]) => `<label class="check"><input type="checkbox" name="networks" value="${v}"> ${t}</label>`).join("")}</fieldset>
						<p class="note" id="fw-hint">Ports: 3389, or 5000-5010, several with commas. Addresses: 192.168.1.20, 192.168.1.0/24, 10.0.0.1-10.0.0.9, or the words LocalSubnet (the PC's own network) and Internet. A program is its full path, such as C:\\Program Files\\Example\\example.exe.</p>
						<div class="field"><label class="sr" for="fw-pass">Your password</label><input id="fw-pass" type="password" placeholder="Your password" autocomplete="current-password" required><button class="btn primary" id="fw-save">Make the rule</button><button class="btn" type="button" id="fw-cancel" hidden>Don't change it</button></div>
						<p class="note">A rule that would cut the PCs off from this server is refused: they would never call in again to have it taken back.</p></form>`)}</div>
					<div class="grid">${block(`<h2>Approved USB drives</h2><p>${plural(drives.length, "drive", "drives")}, each known by its serial number</p>`, `${only ? "" : `<div class="body"><p class="note">${pill("off", "off", "Not in use")} The list counts once the <a href="#mdm/policy/windows">policy for Windows</a> says “Only approved drives”.</p></div>`}
						${drives.length ? `<div class="body flush"><div class="scroll"><table class="fw-rules"><thead><tr><th>Drive</th><th>For</th><th>Approved</th><th><span class="sr">Change it</span></th></tr></thead><tbody>${drives.map((x) => `<tr><td><b>${esc(x.NAME)}</b><span class="sub mono">${esc(x.REF)}</span></td><td>${esc(whoWords(x.WHO))}</td><td class="when">${esc(stamp(x.MADE))}${x.ACTOR ? `<span class="sub">by ${esc(x.ACTOR)}</span>` : ""}</td><td class="fw-do"><button class="btn danger" type="button" data-undrive="${x.ID}" data-sure="Yes, take it off">Take off the list</button></td></tr>`).join("")}</tbody></table></div></div>` : ""}
						<form class="body fw-form" id="ok-form"><div class="mdm-os"><label>Drive<input name="ref" maxlength="200" placeholder="USB\\VID_0781&amp;PID_5581\\4C530001230101117392" autocomplete="off" spellcheck="false" required aria-describedby="ok-hint"></label></div><div class="mdm-os"><label>Name<input name="name" maxlength="60" autocomplete="off" required></label><label>For<select name="who">${opt(Object.entries(WHO))}${opt(c.PCS.map((p) => [p.ID, `Only ${p.NUMBER > 0 ? "#" + p.NUMBER + " " : ""}${p.NAME} (${p.USER})`]))}</select></label></div>
						<div class="field"><label class="sr" for="ok-pass">Your password</label><input id="ok-pass" type="password" placeholder="Your password" autocomplete="current-password" required><button class="btn primary" id="ok-save">Approve the drive</button></div>
						<p class="note" id="ok-hint">Easiest: “Approve it” in the list below fills this in. By hand: in Windows, Device Manager, Universal Serial Bus controllers, USB Mass Storage Device, Details, “Device instance path”.</p>
						<p class="note">With “Only approved drives”, every other USB drive and card reader is kept out. Keyboards, mice, printers and phones are another kind of device and are not touched. A PC that starts from a USB disk needs that disk on this list first. Serial numbers can be faked by somebody who sets out to, so this keeps strange drives out but proves nothing about a drive.</p></form>`)}</div>
					<div class="grid">${block(`<h2>Macs</h2><p>${macs.length ? plural(macs.length, "Mac", "Macs") + " of the organization" : "none enrolled that belong to the organization"}</p><a class="end" href="#mdm/policy/mac">Change the policy</a>`, `<div class="body"><dl class="facts">${says("Let in from the network", macWall(mo), macWall(mc))}${says("USB drives", USB_SAYS[mo.USB_STORAGE || ""], USB_SAYS[mc.USB_STORAGE || ""])}</dl></div>
						${macs.length ? `<div class="body flush"><div class="scroll"><table class="fw-rules"><thead><tr><th>Mac</th><th>What it said</th></tr></thead><tbody>${macs.map((p) => `<tr><td><b>${pcLink(p)}</b></td><td>${p.MANAGED !== "yes" ? `${pill("off", "off", "Not managed")} <span class="muted">not under Apple management</span>` : p.GETS !== "yes" ? pill("off", "off", "Rules are off") : p.RULES.length ? `<ul class="sw-on">${p.RULES.map((r) => `<li>${esc(r.LABEL)} ${pill(...(SAID[r.STATE] || SAID.waiting))}${r.STATE === "refused" ? `<span class="sub">${esc(r.RESULT)}</span>` : ""}</li>`).join("")}</ul>` : `<span class="muted">no rule for it</span>`}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
						<div class="body"><p class="note">Macs get these through <a href="#mdm/apple">Apple management</a>, once the rules are on there. macOS filters what comes in, app by app: the firewall rules above, and approving single drives, are for Windows only. Blocking drives needs macOS 15 or newer.</p></div>`)}</div>
					<div class="grid">${block(`<h2>USB drives</h2><p>${lent.length ? plural(lent.length, "computer may use them for now", "computers may use them for now") : "drives, phones and cameras that were plugged in"}</p>`, `${lent.length ? `<div class="body"><ul class="plain-list">${lent.map((p) => `<li>${pcLink(p)} may use USB drives until ${esc(stamp(p.USB_UNTIL))}. <a href="#mdm/d/${esc(p.ID)}/usb">End it</a></li>`).join("")}</ul></div>` : ""}${c.USB.length ? usbTable(c.USB.slice(0, 300), names) + (c.USB.length > 300 ? `<p class="note pad">The newest 300 of ${num(c.USB.length)}.</p>` : "") : `<p class="empty"><b>No list yet.</b>The computer check brings it. Run it on a PC of the organization, once or once a day by itself.</p>`}
						<div class="body"><p class="note">Rules on USB drives take hold after the PC is restarted; “Only approved drives” when a drive is plugged in. To let one computer use any drive for a while, open it and its USB drives tab.</p></div>`)}</div>`;
				const form = $("#fw-form"), el = form.elements;
				const show = (r) => {
					["name", "ports", "addresses", "program"].forEach((k) => { el[k].value = String(r[k] || "").replace(/,(?=\S)/g, ", "); });
					[["way", "in"], ["act", "block"], ["proto", "any"], ["who", "org"]].forEach(([k, v]) => { el[k].value = r[k] || v; });
					el.networks.forEach((n) => { n.checked = String(r.networks || "").split(",").includes(n.value); });
					words();
				};
				const words = () => {
					$("#fw-addr").textContent = el.way.value === "in" ? "From" : "To";
					el.ports.disabled = el.proto.value === "any";
					el.ports.placeholder = el.ports.disabled ? "choose TCP or UDP first" : "all";
					if (el.ports.disabled) el.ports.value = "";
				};
				const editing = (r) => {
					el.rule.value = r ? r.ID : "";
					$("#fw-title").textContent = r ? "Change “" + r.NAME + "”" : "Make a rule";
					$("#fw-save").textContent = r ? "Save the rule" : "Make the rule";
					$("#fw-cancel").hidden = !r;
					$("#fw-ready-box").hidden = !!r;
					$("#fw-ready").value = "";
					show(r ? Object.fromEntries(Object.entries(r).map(([k, v]) => [k.toLowerCase(), v])) : {});
				};
				// the second click within five seconds counts
				const sure = (b) => {
					if (!b.dataset.sure || b.classList.contains("sure")) return true;
					const was = b.textContent;
					b.classList.add("sure");
					b.textContent = b.dataset.sure;
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure"); b.textContent = was; } }, 5000);
					return false;
				};
				$("#fw-ready").onchange = (e) => { show((READY[e.target.value] || ["", {}])[1]); if (e.target.value === "program") el.program.focus(); else if (e.target.value === "office") el.ports.focus(); };
				el.way.onchange = el.proto.onchange = words;
				$("#fw-cancel").onclick = () => editing(null);
				form.onsubmit = async (e) => {
					e.preventDefault();
					const fields = Object.fromEntries(["name", "way", "act", "proto", "ports", "addresses", "program", "who"].map((k) => [k, el[k].value]));
					fields.networks = [...el.networks].filter((n) => n.checked).map((n) => n.value).join(",");
					$("#fw-save").disabled = true;
					const r = await act({ action: el.rule.value ? "mdm-fw-change" : "mdm-fw-add", rule: el.rule.value, fields: JSON.stringify(fields), password: $("#fw-pass").value });
					$("#fw-save").disabled = false;
					if (r) route();
				};
				const okForm = $("#ok-form");
				const pick = (x) => {
					okForm.elements.ref.value = x.ref;
					okForm.elements.name.value = x.name;
					okForm.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
					$("#ok-pass").focus({ preventScroll: true });
				};
				okForm.onsubmit = async (e) => {
					e.preventDefault();
					$("#ok-save").disabled = true;
					const r = await act({ action: "mdm-drive-add", fields: JSON.stringify(Object.fromEntries(["ref", "name", "who"].map((k) => [k, okForm.elements[k].value]))), password: $("#ok-pass").value });
					$("#ok-save").disabled = false;
					if (r) route();
				};
				main.onclick = async (e) => {
					const add = e.target.closest("[data-drive]"), off = e.target.closest("[data-undrive]");
					if (add) { pick({ ref: add.dataset.drive, name: add.dataset.name }); return; }
					if (off) {
						const p = $("#ok-pass");
						if (!p.value) { say("Type your password first, in the form below the list.", true); p.focus(); return; }
						if (!sure(off)) return;
						off.disabled = true;
						if (await act({ action: "mdm-drive-delete", rule: off.dataset.undrive, password: p.value })) route(); else off.disabled = false;
						return;
					}
					const b = e.target.closest("[data-fw]");
					if (!b) return;
					if (b.dataset.fw === "edit") { editing(c.RULES.find((r) => String(r.ID) === b.dataset.rule)); $("#fw-title").scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }); el.name.focus({ preventScroll: true }); return; }
					const p = $("#fw-act-pass");
					if (!p.value) { say("Type your password first.", true); p.focus(); return; }
					if (!sure(b)) return;
					b.disabled = true;
					if (await act({ action: "mdm-fw-" + b.dataset.fw, rule: b.dataset.rule, password: p.value })) route(); else b.disabled = false;
				};
				editing(null);
				if (state.drive) { pick(state.drive); state.drive = null; }     // (“Approve it” on a PC's own page)
				return;
			}

			/* ---- Windows management ---- */
			if (tab === "windows" && manage) {
				const isOn = win.ON === "yes";
				main.innerHTML = nav + `<p class="lede">With this, a Windows PC reports what it is and how it is protected by itself, through the management client Windows 10 and 11 carry. Nothing is installed on the PC and nothing is needed from Microsoft.</p>
					<div class="grid">${block(`<h2>${isOn ? "Windows PCs can enroll" : "Windows management is off"}</h2><p>${isOn ? `since ${seen(win.SINCE)}` : "one switch"}</p>`, `<div class="body">
						<dl class="facts"><div><dt>PCs under management</dt><dd>${esc(win.DEVICES || 0)}</dd></div><div><dt>Last call from a PC</dt><dd>${win.LAST_SEEN ? seen(win.LAST_SEEN) : "Not yet"}</dd></div><div><dt>Orders waiting for a PC</dt><dd>${esc(win.WAITING || 0)}</dd></div></dl>
						<div class="field" style="margin-top:12px"><label class="sr" for="md-pass">Your password</label><input id="md-pass" type="password" placeholder="Your password" autocomplete="current-password"><button class="btn${isOn ? "" : " primary"}" type="button" id="md-win">${isOn ? "Turn it off" : "Turn it on"}</button></div>
						<p class="note" style="margin-top:10px">${isOn ? "Off: no PC can enroll and none is answered. PCs keep their enrollment until taken out of management." : "Turning it on makes this server's own certificate authority for the PCs, once. Then enroll a PC under <a href=\"#mdm/enrol\">Enroll a device</a>, Computer."}</p></div>`)}</div>
					${isOn ? `<div class="grid">${block(`<h2>Hold PCs to the policy</h2><p>${{ off: "off", one: "one PC first", all: "every managed PC" }[win.RULES || "off"]}</p>`, `<div class="body">
						<p>The device <a href="#mdm/policy/windows">policy for Windows</a> can be sent to the PCs as Windows settings, so that a PC is set right and not only judged. Try it on one PC before all of them.</p>
						<ul class="plain-list">
						<li><b>Computers: firewall on</b> turns the Windows firewall on for work, private and public networks.</li>
						<li><b>Computers: antivirus running</b> turns Defender's real-time protection on. A PC with tamper protection or another antivirus may not take it.</li>
						<li><b>Storage must be encrypted</b> makes Windows ask whoever uses the PC to turn BitLocker on. It does not encrypt behind their back.</li>
						<li><b>Lock after idle minutes</b> makes the PC lock itself after that long.</li>
						<li><b>The rest</b> of the rules marked “also set” or “set, not checked” on the policy's Windows tab: updates that install by themselves and a deadline for them, Defender's cloud protection and blocking of unwanted apps, SmartScreen, and the guest account off.</li>
						<li><b><a href="#mdm/control">Firewall &amp; USB</a>:</b> your own firewall rules, what is let in from the network, and what the PCs do with USB drives. Only for the organization's own PCs.</li></ul>
						${win.RULES_LOST === "yes" ? `<p class="warnline">${pill("warn", "warn", "Pick a PC again")} The one PC that rules were sent to has no record any more, so no PC gets them.</p>` : ""}
						<form class="field" id="md-rules" style="margin-top:12px"><label for="md-rules-to">Send the rules to</label><select id="md-rules-to"><option value="off"${(win.RULES || "off") === "off" ? " selected" : ""}>No PC</option>${(win.PCS || []).map((p) => `<option value="${esc(p.ID)}"${win.RULES === "one" && win.RULES_DEVICE === p.ID ? " selected" : ""}>Only ${esc(p.NAME)} (${esc(p.USER)})</option>`).join("")}<option value="all"${win.RULES === "all" ? " selected" : ""}>Every managed PC</option></select><label class="sr" for="md-rules-pass">Your password</label><input id="md-rules-pass" type="password" placeholder="Your password" autocomplete="current-password" required><button class="btn">Save</button></form>
						<p class="note" style="margin-top:10px">A PC gets the rules at its next call, and each PC's page shows what it answered. Back to “No PC” takes the settings back at the next call, your firewall rules and the USB rules too (USB after a restart). The firewall itself stays on.</p></div>`)}</div>` : ""}
					<div class="grid">${block("<h2>What it does and does not do</h2>", `<div class="body"><ul class="plain-list">
						<li><b>Reads by itself:</b> maker, model, serial number, Windows edition and version, whether the disk is encrypted (BitLocker), whether antivirus and the firewall are on, Secure Boot, the security chip, memory and storage size. About once a day also the names and versions of its programs and Store apps, unless the PC is a personal one.</li>
						<li><b>When:</b> the PC calls in every ${esc(Math.round((win.POLL_MINUTES || 480) / 60))} hours and when someone signs in on it. Sync on the PC (Settings, Accounts, Access work or school) calls in at once.</li>
						<li><b>From here:</b> restart it, erase it, or take it out of management. Each happens at the PC's next call. There is no lock from afar for a PC.</li>
						<li><b>Rules:</b> off unless switched on above. Without them the PCs are only asked to report, and whether a PC keeps to your policy is judged here.</li>
						<li><b>The owner stays in charge:</b> anyone with administrator rights on the PC can take it out of management under Settings, Accounts, Access work or school. That shows here.</li>
						<li><b>A PC already added with the computer check</b> keeps its record: the two are joined by its name or network adapter. The other way round too: run on a managed PC, the check adds its browser extensions to the same record.</li>
						<li><b>Windows Home</b> enrolls and reports, but ignores most rules. Rules need Pro, Enterprise or Education.</li></ul></div>`)}</div>`;
				if ($("#md-rules")) $("#md-rules").onsubmit = async (e) => {
					e.preventDefault();
					if (await act({ action: "mdm-windows-rules", to: $("#md-rules-to").value, password: $("#md-rules-pass").value })) route();
				};
				$("#md-win").onclick = async () => {
					const r = await act({ action: isOn ? "mdm-windows-off" : "mdm-windows-on", password: $("#md-pass").value });
					if (r) route();
				};
				return;
			}

			/* ---- Apple management ---- */
			if (tab === "apple" && manage) {
				const step = (done, title, body) => `<li class="mdm-step"><b>${done ? pill("good", "ok", "Done") : pill("off", "off", "To do")} ${title}</b><div>${body}</div></li>`;
				const at = apl.STEP || "request", order = ["request", "sign", "off", "done"];
				const past = (s) => order.indexOf(at) > order.indexOf(s);
				const pass = (id) => `<label class="sr" for="${id}">Your password</label><input id="${id}" type="password" placeholder="Your password" autocomplete="current-password">`;
				const until = apl.CERT_UNTIL ? new Date(apl.CERT_UNTIL * 1000).toLocaleDateString() : "";
				const renewing = !!apl.TOPIC && at !== "done" && at !== "off";
				const steps = `<ol class="plain-list mdm-steps">
					${step(past("request"), "Make the request on this server", past("request")
						? `For <span class="mono">${esc(apl.EMAIL)}</span>, made ${seen(apl.MADE)}.`
						: `<p>This server makes the key for the push certificate and keeps it. The email address goes in the request; it does not have to be the Apple ID.</p>
						<form class="field" id="ap-req"><label class="sr" for="ap-email">Email address</label><input id="ap-email" type="email" placeholder="Email address" required value="${esc(apl.EMAIL || "")}">
						<label class="sr" for="ap-country">Country</label><input id="ap-country" size="3" maxlength="2" value="US" aria-label="Two-letter country code">${pass("ap-pass1")}<button class="btn primary">Make the request</button></form>`)}
					${step(past("sign"), "Have it signed at mdmcert.download", past("sign")
						? "Done."
						: at === "sign" ? `<p>Apple only takes a request signed by a company it knows. mdmcert.download signs it for free for open source device management like this, for organizations only (Apple's rule: not for personal use). Only the request leaves this server; the key stays here.</p>
						<ol class="plain-list"><li><button class="btn" type="button" id="ap-file">Download the request</button> <span class="sub">(push.csr)</span></li>
						<li>Open <a href="https://mdmcert.download/" target="_blank" rel="noopener noreferrer">mdmcert.download</a> and sign in with GitHub or GitLab. The first time, it asks you to register the organization and accept its terms.</li>
						<li>On its <b>Sign</b> page, upload <span class="mono">push.csr</span> and download the signed request it gives back.</li></ol>` : "After the request is made.")}
					${step(past("sign"), "Upload it at Apple and download the certificate", past("sign")
						? "Done."
						: at === "sign" ? `<ol class="plain-list">
						<li>Open <a href="https://identity.apple.com/pushcert/" target="_blank" rel="noopener noreferrer">identity.apple.com/pushcert</a> and sign in with an Apple ID. Use one the organization keeps, not a personal one: the certificate can only be renewed with the same Apple ID.</li>
						<li>${renewing ? "Press <b>Renew</b> next to the certificate you have" : "Press <b>Create a Certificate</b>"}, accept the terms, and upload the signed request from mdmcert.download.</li>
						<li>Download the certificate Apple makes (a <span class="mono">.pem</span> file) and choose it in the next step.</li></ol>` : "After it is signed.")}
					${step(past("off"), "Put the certificate on this server", past("off")
						? `${esc(apl.TOPIC)}, valid until ${esc(until)}.`
						: at === "sign" ? `<form class="field" id="ap-cert"><label class="sr" for="ap-pem">The certificate from Apple</label><input id="ap-pem" type="file" accept=".pem,.cer,.crt" required>${pass("ap-pass4")}<button class="btn primary">Put it in</button></form>
						${renewing ? `<p class="note">It has to be the renewal of the certificate in use now. A new one would mean enrolling every device again.</p>` : ""}` : "After Apple gives it.")}
					</ol>`;
				const isOn = apl.ON === "yes", warn = apl.TOPIC && apl.DAYS_LEFT <= 30;
				main.innerHTML = nav + `<p class="lede">With this, an iPhone, iPad or Mac reports what it is and how it is protected by itself, through the management client Apple puts in them, and can be locked or erased from here. It needs a push certificate from Apple, which is free with any Apple ID.</p>
					${apl.TOPIC ? `<div class="grid">${block(`<h2>${isOn ? "iPhones, iPads and Macs can enroll" : "Apple management is off"}</h2><p>${isOn ? "push certificate in place" : "one switch"}</p>`, `<div class="body">
						<dl class="facts"><div><dt>Devices under management</dt><dd>${esc(apl.DEVICES || 0)}</dd></div><div><dt>Last call from a device</dt><dd>${apl.LAST_SEEN ? seen(apl.LAST_SEEN) : "Not yet"}</dd></div>
						<div><dt>Orders waiting</dt><dd>${esc(apl.WAITING || 0)}</dd></div><div><dt>Push certificate</dt><dd>${warn ? pill("warn", "warn", apl.DAYS_LEFT < 0 ? "Ran out" : `${apl.DAYS_LEFT} days left`) : ""} valid until ${esc(until)}</dd></div></dl>
						${apl.LAST_PUSH_ERROR ? `<p class="note"><b>Last time Apple's push service said no:</b> ${esc(apl.LAST_PUSH_ERROR)} (${seen(apl.LAST_PUSH_ERROR_AT)})</p>` : ""}
						<div class="field" style="margin-top:12px">${pass("ap-pass5")}<button class="btn${isOn ? "" : " primary"}" type="button" id="ap-on">${isOn ? "Turn it off" : "Turn it on"}</button>${isOn ? `<button class="btn" type="button" id="ap-sync">Ask every device to report now</button>` : ""}</div>
						<p class="note" style="margin-top:10px">${isOn ? "Off: no device can enroll and none is woken. Enrolled devices keep their profile." : "Then enroll a device under <a href=\"#mdm/enrol\">Enroll a device</a>."}</p></div>`)}</div>` : ""}
					${isOn ? `<div class="grid">${block(`<h2>Give devices rules</h2><p>${apl.RULES === "all" ? "on" : "off"}</p>`, `<div class="body">
						<p>When the device <a href="#mdm/policy/apple">policy</a> asks for a screen lock, the organization's own and handed-out iPhones, iPads and Macs can be given a rule that makes them ask for a passcode and lock themselves when idle (the policy's idle minutes; iPhones and iPads at most 5). Macs are also given the <a href="#mdm/policy/mac">policy's</a> firewall and its rule on USB drives. Personal devices are never given any of it. Off takes everything back.</p>
						<form class="field" id="ap-rules"><label for="ap-rules-to">Rules</label><select id="ap-rules-to"><option value="off"${apl.RULES !== "all" ? " selected" : ""}>Off</option><option value="all"${apl.RULES === "all" ? " selected" : ""}>On</option></select>${pass("ap-pass6")}<button class="btn">Save</button></form></div>`)}</div>` : ""}
					<div class="grid">${block(`<h2>${apl.TOPIC && !renewing ? "Renewing the push certificate" : "Getting the push certificate"}</h2><p>${apl.TOPIC && !renewing ? "once a year" : "four steps, two of them at mdmcert.download and Apple"}</p>`, `<div class="body">
						${apl.TOPIC && !renewing
							? `<p>Apple's push certificate lasts a year. A month before it runs out, the alerts say so. Renew it with the same Apple ID, and the devices stay enrolled.</p>
							<form class="field" id="ap-renew">${pass("ap-pass7")}<button class="btn">Start the renewal</button></form>
							<p class="note">This makes a new request with the same key. Then follow the same steps as the first time, and press Renew at Apple.</p>`
							: steps}</div>`)}</div>
					<div class="grid">${block("<h2>What it does and does not do</h2>", `<div class="body"><ul class="plain-list">
						<li><b>Reads by itself:</b> model, serial number, IMEI, system version, storage, whether there is a passcode and data protection, and on a Mac FileVault, the firewall, Secure Boot and System Integrity Protection. Every ${esc(apl.REFRESH_HOURS || 8)} hours, and the list of apps once a day.</li>
						<li><b>From here:</b> lock it, restart it, erase it, or take it out of management, within seconds when it is online. A Mac locked or erased from here asks for a six-digit code, which the device's Activity shows.</li>
						<li><b>Personal devices:</b> no serial number, IMEI or apps are kept, and no rules are sent. Apple also keeps a personal device's own data out of reach of management.</li>
						<li><b>The owner stays in charge:</b> the profile can be removed on the device (Settings, General, VPN &amp; Device Management on an iPhone or iPad; System Settings, Privacy &amp; Security, Profiles on a Mac). That shows here.</li>
						<li><b>Not here:</b> Apple Business Manager and supervision, so no activation lock bypass, no silent app installs, and no lost mode. Jailbreaks are not reported by Apple; the browser signs stay as they are.</li></ul></div>`)}</div>`;
				if ($("#ap-req")) $("#ap-req").onsubmit = async (e) => {
					e.preventDefault();
					if (await act({ action: "mdm-apple-request", email: $("#ap-email").value, country: $("#ap-country").value, password: $("#ap-pass1").value })) route();
				};
				if ($("#ap-renew")) $("#ap-renew").onsubmit = async (e) => {
					e.preventDefault();
					if (await act({ action: "mdm-apple-request", email: apl.EMAIL || "", country: "US", renew: "yes", password: $("#ap-pass7").value })) route();
				};
				if ($("#ap-file")) $("#ap-file").onclick = async () => {
					const r = await act({ action: "mdm-apple-file" });
					if (!r || !r.FILE) return;
					const bin = Uint8Array.from(atob(r.FILE), (c) => c.charCodeAt(0));
					const a = document.createElement("a");
					a.href = URL.createObjectURL(new Blob([bin], { type: "application/pkcs10" }));
					a.download = "push.csr";
					document.body.append(a);
					a.click();
					a.remove();
					say("Downloaded. Upload it on mdmcert.download's Sign page.");
				};
				if ($("#ap-cert")) $("#ap-cert").onsubmit = async (e) => {
					e.preventDefault();
					const f = $("#ap-pem").files[0];
					if (!f) return;
					const raw = new Uint8Array(await f.arrayBuffer());
					const pem = new TextDecoder().decode(raw).includes("BEGIN CERTIFICATE");
					const file = pem ? new TextDecoder().decode(raw) : btoa(String.fromCharCode(...raw));
					if (await act({ action: "mdm-apple-cert", file, password: $("#ap-pass4").value })) route();
				};
				if ($("#ap-on")) $("#ap-on").onclick = async () => { if (await act({ action: isOn ? "mdm-apple-off" : "mdm-apple-on", password: $("#ap-pass5").value })) route(); };
				if ($("#ap-sync")) $("#ap-sync").onclick = async () => { if (await act({ action: "mdm-apple-sync" })) route(); };
				if ($("#ap-rules")) $("#ap-rules").onsubmit = async (e) => {
					e.preventDefault();
					if (await act({ action: "mdm-apple-rules", to: $("#ap-rules-to").value, password: $("#ap-pass6").value })) route();
				};
				return;
			}

			/* ---- Android management ---- */
			if (tab === "android" && manage) {
				const step = (done, title, body) => `<li class="mdm-step"><b>${done ? pill("good", "ok", "Done") : pill("off", "off", "To do")} ${title}</b><div>${body}</div></li>`;
				const keyOk = andro.KEY === "yes", ent = !!andro.ENTERPRISE;
				main.innerHTML = nav + `<p class="lede">With this, an Android phone or tablet reports what it is and how it is protected by itself, through Google's Android Management service and its agent on the device. Nothing has to be typed in, and a managed device can be locked or erased from here.</p>
					<div class="grid">${block(`<h2>Setting it up</h2><p>${ent ? "done" : "three steps, the first two at Google"}</p>`, `<div class="body"><ol class="plain-list mdm-steps">
						${step(keyOk, "A Google Cloud project and its key file", keyOk
							? `Project <span class="mono">${esc(andro.PROJECT)}</span>, service account <span class="mono">${esc(andro.ACCOUNT)}</span>.`
							: `${andro.KEY_ERROR ? `<p class="note"><b>${esc(andro.KEY_ERROR)}</b></p>` : ""}In the Google Cloud console: make a project, turn on the <b>Android Management API</b>, make a <b>service account</b>, give it the role <b>Android Management User</b>, and make a JSON key for it. Put that file on this server as <span class="mono">${esc(andro.KEY_FILE || "/usr/local/hestia/conf/mdm-android.json")}</span>, owned by root, with <span class="mono">chmod 600</span>. Google may ask you to request a device quota for the project before devices can enroll.`)}
						${step(ent, "Sign up with a Google account", ent
							? `Enterprise <span class="mono">${esc(andro.ENTERPRISE)}</span>.`
							: keyOk ? `Google asks you to sign in and name your organisation, then sends you back here. Use a Google account that is not tied to another device management service.<div class="field" style="margin-top:10px"><label class="sr" for="md-pass">Your password</label><input id="md-pass" type="password" placeholder="Your password here" autocomplete="current-password"><button class="btn primary" type="button" id="md-signup">Open the sign-up page</button></div>${andro.SIGNUP ? `<p class="note" style="margin-top:8px">A sign-up was started and not finished. Starting again is fine.</p>` : ""}<div id="md-signup-out" aria-live="polite"></div>` : "After the key file is in place.")}
						${step(ent && andro.MANAGED > 0, "Enroll a device", ent ? `<a href="#mdm/enrol">Enroll a device</a> and pick one of the managed ways.` : "After the sign-up.")}
						</ol></div>`)}</div>
					${ent ? `<div class="grid">${block("<h2>Now</h2>", `<div class="body"><dl class="facts"><div><dt>Devices under management</dt><dd>${esc(andro.MANAGED)}</dd></div><div><dt>Tokens waiting to be used</dt><dd>${esc(andro.WAITING)}</dd></div><div><dt>Last fetched</dt><dd>${andro.LAST_SYNC ? seen(andro.LAST_SYNC) : "Not yet"}</dd></div>${andro.LAST_ERROR ? `<div><dt>Last error from Google</dt><dd>${esc(andro.LAST_ERROR)}${andro.LAST_ERROR_AT ? `<span class="sub">${seen(andro.LAST_ERROR_AT)}</span>` : ""}</dd></div>` : ""}</dl>
						<p class="actions" style="margin-top:12px"><button class="btn" type="button" id="md-sync">Fetch now</button><span class="note">What the devices reported is fetched every ten minutes.</span></p></div>`)}</div>` : ""}
					<div class="grid">${block("<h2>What it does and does not do</h2>", `<div class="body"><ul class="plain-list">
						<li><b>Reads by itself:</b> maker, model, Android version and security update, whether the screen lock is set, whether storage is encrypted, Google's own verdict on whether the system was tampered with (rooted), memory and storage size.</li>
						<li><b>The whole device managed:</b> also its serial number, IMEI and screen. This needs the device new or reset.</li>
						<li><b>A work profile only:</b> Android keeps the serial number and IMEI to itself on a device its owner keeps using. Type the IMEI on the device's page if you want it.</li>
						<li><b>Sets no restrictions:</b> the devices are only asked to report. Whether a device keeps to your policy is still judged here.</li>
						<li><b>Personal devices:</b> not asked for network details or screens, and only the work profile can be locked or removed.</li>
						<li><b>Android only.</b> iPhones and iPads need Apple's own management service, which is not set up.</li></ul></div>`)}</div>`;
				const up = $("#md-signup");
				if (up) up.onclick = async () => {
					const r = await act({ action: "mdm-android-signup", password: $("#md-pass").value });
					if (r && r.ANDROID && r.ANDROID.URL) $("#md-signup-out").innerHTML = `<p style="margin-top:10px"><a class="btn primary" href="${esc(r.ANDROID.URL)}" rel="noopener">Continue at Google</a></p><p class="note">It opens Google's sign-up page. When you finish, Google brings you back to this dashboard.</p>`;
				};
				const sy = $("#md-sync");
				if (sy) sy.onclick = async () => { sy.disabled = true; const r = await act({ action: "mdm-android-sync" }); if (r) route(); else sy.disabled = false; };
				return;
			}

			/* ---- policy ---- */
			if (tab === "policy") {
				const GROUPS = { apple: "iPhone and iPad", mac: "Mac", android: "Android", windows: "Windows", other: "Linux and other" };
				const GOF = { ios: "apple", ipados: "apple", macos: "mac", android: "android", windows: "windows" };
				// the fifth kind only shows once a device of it is enrolled
				const kinds = Object.keys(GROUPS).filter((k) => k !== "other" || all.some((x) => !GOF[x.PLATFORM]));
				const g = kinds.includes(id) ? id : kinds[0];
				const SET = ` <span class="evid">also set</span>`, ONLY = ` <span class="evid">set, not checked</span>`;
				const PASSKEY = ["PASSKEY", "A passkey must be used on it"];
				const ROOT = (word) => ["ALLOW_ROOTED", `Allow ${word} devices`, "", `Off: one known to be ${word} fails. On: it is let through, with a “Rooted” mark in the inventory.`];
				const IDLE = (tag) => ["IDLE_LOCK_MINUTES", "Lock after idle minutes (0: no rule)", 240, tag];
				const PARTS = {
					apple: { lede: "iPhones and iPads. Until Apple management is set up, these are judged from what the device's browser and its passkeys show.", parts: [
						{ sw: [["SCREEN_LOCK", "Must have a passcode"], ["ENCRYPTION", "Storage must be encrypted", "", "An iPhone or iPad with a passcode encrypts itself."], PASSKEY, ROOT("jailbroken")] }] },
					mac: { lede: `Macs. These are read by the computer check on the Mac, or by Apple management. One marked “also set” is given to the organization's Macs as a rule too, once the rules are on under <a href="#mdm/apple">Apple management</a>. One marked “set, not checked” is only given: a Mac is not failed over it.`, parts: [
						{ sw: [["SCREEN_LOCK", "Must ask for a password to sign in", SET], ["ENCRYPTION", "Disk must be encrypted (FileVault)"], ["FIREWALL", "Firewall on", SET], ["ANTIVIRUS", "Antivirus running"], PASSKEY], nums: [IDLE(SET)] },
						{ h: "Firewall", org: 1, sels: [["FIREWALL_IN", "Let in from the network" + ONLY, [["", "As macOS decides per app"], ["all", "Nothing"]]]], sw: [["FIREWALL_STEALTH", "Doesn't answer pings and probes (stealth mode)", ONLY]],
							texts: [["FIREWALL_BLOCK_APPS", "Apps nothing may connect to" + ONLY, "App names as macOS knows them, such as com.example.app, separated by spaces. In Terminal: osascript -e 'id of app \"Name\"'."]], after: "Any of these also switches the firewall on. “Nothing” also stops screen sharing, file sharing and AirPlay to the Mac. What the Mac itself asks for still works." },
						{ h: "USB drives", org: 1, sels: [["USB_STORAGE", "USB drives and other external disks" + ONLY, [["", "No rule"], ["block", "Blocked"]]]], after: "Needs macOS 15 or newer; an older Mac says so on its page. macOS has no way to approve single drives, or to let an ordinary drive be read only. One Mac can be let off for a while on its USB drives tab." }] },
					android: { lede: "Android phones and tablets. The rules marked “needs management” are only known for a device under Android management, which is also held to them by Google. A screen lock, encryption and the oldest system are judged here and never handed to Google to enforce, because Google would lock out and in the end erase a phone over them.", parts: [
						{ sw: [["SCREEN_LOCK", "Must have a screen lock"], ["ENCRYPTION", "Storage must be encrypted"], PASSKEY, ROOT("rooted")] },
						{ h: "Apps and debugging (needs management)", sw: [["PLAY_PROTECT", "Play Protect on"], ["NO_USB_DEBUG", "USB debugging off"], ["NO_UNKNOWN_SOURCES", "No apps from outside the store"]],
							nums: [["MIN_PATCH_DAYS", "Security update no older than, in days (0: no rule)", 3650, ""]] },
						{ h: "Apps", owner: 1, sw: [["NO_INSTALL_APPS", "Installing apps blocked"], ["NO_UNINSTALL_APPS", "Removing apps blocked"]],
							texts: [["BLOCKED_APPS", "Blocked apps (hidden on the phone)", "Package names, such as com.zhiliaoapp.musically, separated by spaces. The app's page on the Play Store shows it after id= in the address."]] },
						{ h: "Hardware and network", owner: 1, sw: [["NO_CAMERA", "Camera off"], ["NO_MIC", "Microphone off"], ["NO_BLUETOOTH", "Bluetooth off"], ["NO_USB_FILES", "No file transfer over USB"], ["NO_SD_CARD", "No memory cards or USB storage"], ["NO_WIFI_CHANGE", "Wi-Fi settings locked"], ["NO_TETHERING", "No hotspot or tethering"], ["NO_VPN_CHANGE", "VPN settings locked"], ["NO_AIRPLANE", "Airplane mode blocked"]] },
						{ h: "Accounts, settings and updates", owner: 1, sw: [["NO_ACCOUNT_CHANGE", "Accounts can't be added or removed"], ["NO_DATE_CHANGE", "Date and time locked"], ["NO_SAFE_BOOT", "Safe mode blocked"], ["NO_FACTORY_RESET", "Reset from Settings blocked", "", "An erase from this dashboard still works."]],
							nums: [["IDLE_LOCK_MINUTES", "Lock after idle minutes (0: no rule)", 240, ""], ["WIPE_AFTER_FAILS", "Erase after this many wrong PINs (0: never)", 50, ""]],
							sels: [["UPDATE_MODE", "System updates", [["", "As the phone's user chooses"], ["auto", "Installed as soon as they come"], ["night", "Installed at night (2 to 5)"], ["postpone", "Held back for 30 days"]]]] },
						{ h: "Screen and kiosk", owner: 1, sw: [["NO_SCREENSHOTS", "Screenshots and screen recording blocked", "", "Allowed again while a remote control session is open, since that is a screen recording itself."], ["NO_LOCK_CAMERA", "No camera on the lock screen"], ["NO_LOCK_NOTIFICATIONS", "No notifications on the lock screen"]],
							texts: [["KIOSK_APPS", "Kiosk mode: keep the phone to these apps", "Package names separated by spaces; the first is opened. Empty: no kiosk mode. The phone's user can't leave these apps."]] },
						{ h: "Monitoring", owner: 1, sw: [["SECURITY_LOG", "Security log", "", "Unlocks and wrong PINs, USB debugging, memory cards, certificates, restarts, and which apps were started. Kept 30 days."], ["NETWORK_LOG", "Network log", "", "Every website and server each app reached, counted per day. Kept 30 days. Very revealing: only for phones used for work."]] }] },
					windows: { lede: `Windows PCs. Rules are checked here from what the PC reports. One marked “also set” is sent as a Windows setting too, to PCs under <a href="#mdm/windows">Windows management</a> once rules are switched on there. One marked “set, not checked” is only sent: a PC is not failed over it.`, parts: [
						{ sw: [["SCREEN_LOCK", "Must ask for a password or PIN to sign in"], ["ENCRYPTION", "Disk must be encrypted (BitLocker)", SET, "On a managed PC, Windows asks whoever uses it to turn BitLocker on."], ["FIREWALL", "Firewall on", SET], ["ANTIVIRUS", "Antivirus running", SET], PASSKEY] },
						{ h: "The PC itself", sw: [["SECURE_BOOT", "Secure Boot on"], ["TPM", "Has a TPM 2.0 security chip"]] },
						{ h: "Protection against bad software", sw: [["AV_CURRENT", "Antivirus has its latest updates", "", "Only known for a managed PC."], ["CLOUD_PROTECTION", "Defender cloud protection on", ONLY], ["BLOCK_UNWANTED", "Block unwanted apps (adware and the like)", ONLY], ["SMARTSCREEN", "SmartScreen checks downloaded programs", ONLY]] },
						{ h: "Updates", sw: [["AUTO_UPDATE", "Updates install by themselves", SET]], nums: [["UPDATE_DEADLINE_DAYS", "Updates must be installed within, in days (0: no rule)", 30, ONLY]], after: "Past that many days Windows installs the update and restarts the PC, also during working hours." },
						{ h: "Firewall", org: 1, sels: [["FIREWALL_IN", "Let in from the network" + ONLY, [["", "As set on the PC"], ["default", "Only what a rule allows"], ["public", "Only what a rule allows, nothing on public networks"], ["all", "Nothing, on any network"]]]], after: `“Nothing” also stops Remote Desktop, shared folders and printers that connect to the PC, whatever a rule allows. What the PC itself asks for still works. Rules for one port or program: <a href="#mdm/control">Firewall &amp; USB</a>.` },
						{ h: "USB drives", org: 1, sels: [["USB_STORAGE", "USB drives and memory cards" + ONLY, [["", "No rule"], ["encrypted", "Written to only when encrypted (BitLocker)"], ["readonly", "Read, not written to"], ["approved", "Only approved drives"], ["block", "Blocked"]]]], sw: [["NO_USB_RUN", "No programs started from USB drives", ONLY], ["NO_USB_PHONES", "Nothing copied to or from phones and cameras", ONLY]], after: `Takes hold after the PC is restarted. “Only approved drives” keeps out every USB drive and card reader that is not on <a href="#mdm/control">your list</a>, by its serial number. “Blocked” also covers CDs, phones and cameras. Keyboards, mice and printers keep working with any of these. One PC can be let off for a while on its USB drives tab.` },
						{ h: "Signing in and locking", sw: [["NO_GUEST", "Guest account off", ONLY]], nums: [IDLE(SET)] }] },
					other: { lede: "Linux computers and devices whose system is not known. These are read by the computer check.", parts: [
						{ sw: [["SCREEN_LOCK", "Must ask for a password to sign in"], ["ENCRYPTION", "Disk must be encrypted"], ["FIREWALL", "Firewall on"], ["ANTIVIRUS", "Antivirus running"], PASSKEY], nums: [IDLE("")] }] },
				};
				const dis = manage ? "" : " disabled";
				const col = (o) => {
					const p = pol[g][o];
					const sw = ([k, t, tag, hint]) => `<label class="check"><input type="checkbox" data-pk="${k}"${p[k] === "yes" ? " checked" : ""}${dis}> <span>${t}${tag || ""}</span></label>${hint ? `<p class="note">${hint}</p>` : ""}`;
					const num = ([k, t, max, tag]) => `<label><span>${t}${tag || ""}</span><input data-pk="${k}" type="number" min="0" max="${max}" value="${esc(p[k] || 0)}"${dis}></label>`;
					const txt = ([k, t, hint]) => `<label class="wide-field"><span>${t}</span><input class="text wide" data-pk="${k}" value="${esc(p[k] || "")}" autocomplete="off" spellcheck="false"${dis}></label>${hint ? `<p class="note">${hint}</p>` : ""}`;
					const sel = ([k, t, opts]) => `<label><span>${t}</span><select data-pk="${k}"${dis}>${opts.map(([v, w]) => `<option value="${v}"${(p[k] || "") === v ? " selected" : ""}>${w}</option>`).join("")}</select></label>`;
					// rules only the Hestia app as device owner can set, and those on the firewall and USB
					// drives of the organization's PCs: never on a personal device
					const parts = PARTS[g].parts.filter((part) => !((part.owner || part.org) && o === "byod"));
					return block(`<h2>${OWN[o]}</h2><p>${OWN_LONG[o]}</p>`, `<form class="body mdm-policy" data-own="${o}">
					${parts.map((part, i) => `${part.owner && !parts.slice(0, i).some((x) => x.owner) ? `<p class="note" style="margin:14px 0 0">The rules below are set on the phone by the Hestia app where it is the device owner (the organization's own phones). Other phones are not judged on them.</p>` : ""}${part.h ? `<h3 class="sub-h">${part.h}</h3>` : ""}${(part.sw || []).map(sw).join("")}${part.nums || part.sels ? `<div class="mdm-os">${(part.nums || []).map(num).join("")}${(part.sels || []).map(sel).join("")}</div>` : ""}${(part.texts || []).map(txt).join("")}${part.after ? `<p class="note" style="margin-left:0">${part.after}</p>` : ""}`).join("")}
					<h3 class="sub-h">Oldest system allowed</h3>
					<div class="mdm-os">${Object.keys(p.MIN_OS).map((s) => `<label>${SYS[s] || s}<input data-pk="MIN_OS.${s}" value="${esc(p.MIN_OS[s] || "")}" placeholder="any" inputmode="decimal" maxlength="20" autocomplete="off"${dis}></label>`).join("")}</div>
					<h3 class="sub-h">When a device fails</h3>
					<div class="mdm-os"><label>Days it may stay unseen (0: no limit)<input data-pk="MAX_DAYS" type="number" min="0" max="3650" value="${esc(p.MAX_DAYS)}"${dis}></label>
					<label>Days to put it right<input data-pk="GRACE_DAYS" type="number" min="0" max="90" value="${esc(p.GRACE_DAYS)}"${dis}></label>
					<label>Then<select data-pk="ACTION"${dis}><option value="notify"${p.ACTION === "notify" ? " selected" : ""}>Tell its owner and the administrator</option><option value="block"${p.ACTION === "block" ? " selected" : ""}>Also refuse it at the panel</option></select></label></div>
					</form>`);
				};
				const count = (k) => all.filter((x) => (GOF[x.PLATFORM] || "other") === k && x.STATE !== "retired").length;
				main.innerHTML = nav + `<p class="lede">What each kind of device must keep to. A rule that can't be checked on a device never counts as kept: the device shows as “Not checked in full”. Administrators are never refused at the panel.</p>
					<nav class="mdm-tabs sub" aria-label="Kinds of device">${kinds.map((k) => `<a class="btn" href="#mdm/policy/${k}"${k === g ? ' aria-current="page"' : ""}>${GROUPS[k]} <span class="count">${count(k)}</span></a>`).join("")}</nav>
					<p class="note" style="margin:0 0 12px">${PARTS[g].lede}${manage ? " Save before you switch to another kind of device." : ""}</p>
					<div class="grid three">${Object.keys(OWN).map(col).join("")}</div>
					<div class="grid">${block("<h2>Only enrolled devices</h2>", `<div class="body"><label class="check"><input type="checkbox" id="md-require"${pol.REQUIRE_ENROLLED === "yes" ? " checked" : ""}${manage ? "" : " disabled"}> Only enrolled devices may use the panel</label><p class="warnline">${pill("warn", "warn", "Careful")} With this on, every account except administrators is refused on a phone or computer that is not enrolled. Enroll people's devices first.</p></div>`)}</div>
					${manage ? `<div class="grid">${block("<h2>Save</h2>", `<div class="body"><form class="field" id="md-save"><label class="sr" for="md-pass">Your password</label><input id="md-pass" type="password" placeholder="Your password" autocomplete="current-password" required><button class="btn primary">Save the policy</button></form><div id="md-preview" role="status" aria-live="polite"></div><p class="note" style="margin-top:10px">The password is asked again so that a session left open can't change the rules. Before a change that would refuse somebody is saved, you are shown who. Devices under Windows or Android management are given the same rules where their system can hold them to it.</p></div>`)}</div>` : `<p class="note">Only an administrator can change the policy.</p>`}`;
				let shown = "";
				if (manage) $("#md-save").onsubmit = async (e) => {
					e.preventDefault();
					const changes = [];
					document.querySelectorAll(".mdm-policy").forEach((f) => f.querySelectorAll("[data-pk]").forEach((i) => {
						const o = f.dataset.own, k = i.dataset.pk;
						const now = i.type === "checkbox" ? (i.checked ? "yes" : "no") : i.value.trim();
						const was = k.startsWith("MIN_OS.") ? pol[g][o].MIN_OS[k.slice(7)] || "" : String(pol[g][o][k]);
						if (now !== was) changes.push([g + ":" + o, k, now]);
					}));
					const req = $("#md-require").checked ? "yes" : "no";
					if (req !== pol.REQUIRE_ENROLLED) changes.push(["all", "REQUIRE_ENROLLED", req]);
					if (!changes.length) { say("Nothing was changed."); return; }
					const sent = JSON.stringify(changes);
					if (sent !== shown) {
						// who these changes would keep out, shown once before they are saved
						const body = new URLSearchParams({ token: TOKEN, action: "mdm-policy-preview", changes: sent });
						let p = null, bad = "";
						try { const r = await (await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body })).json(); p = r.PREVIEW || null; bad = r.error || ""; } catch (err) { p = null; }
						// no answer on who would be refused: nothing is saved blind
						if (!p) { say(bad || "The changes could not be checked. Nothing was saved.", true); return; }
						const lock = req === "yes" && pol.REQUIRE_ENROLLED !== "yes";
						const line = (r) => `<li><b>${esc(r.NAME)}</b> of ${esc(r.USER)}: ${esc(r.WHY.join(" "))}</li>`;
						if (p.NOW.length || p.LATER.length || lock) {
							shown = sent;
							$("#md-preview").innerHTML = (lock ? `<div class="warnline" style="margin-top:12px">${pill("warn", "warn", "Check first")} With “Only enrolled devices” on, every account except administrators is refused on any phone or computer that is not enrolled, from its next page on.</div>` : "") + (!p.NOW.length && !p.LATER.length ? "" : `<div class="warnline" style="margin-top:12px">${pill("warn", "warn", "Check first")} With these changes${p.NOW.length ? `, ${p.NOW.length === 1 ? "one device is" : p.NOW.length + " devices are"} refused at the panel straight away` : ""}${p.NOW.length && p.LATER.length ? " and" : ""}${p.LATER.length ? ` ${p.LATER.length === 1 ? "one device is" : p.LATER.length + " devices are"} refused once the days to put it right are over` : ""}. Administrators are never refused.</div>
								${p.NOW.length ? `<h3 class="sub-h">Refused straight away</h3><ul class="plain-list">${p.NOW.map(line).join("")}</ul>` : ""}
								${p.LATER.length ? `<h3 class="sub-h">Refused later</h3><ul class="plain-list">${p.LATER.map((r) => line(r).replace("</li>", ` <span class="sub">from ${esc(stamp(r.ENDS))}</span></li>`)).join("")}</ul>` : ""}
`) + `<p class="note">Press “Save the policy” again to go ahead.</p>`;
							say("Check who would be refused, then save again.");
							return;
						}
					}
					if (await act({ action: "mdm-policy", changes: sent, password: $("#md-pass").value })) route();
				};
				return;
			}

			/* ---- activity ---- */
			if (tab === "activity") {
				main.innerHTML = nav + `<p class="lede">What happened to devices in the last 90 days${d.CAN.all ? "" : ", yours only"}. When somebody else looks at a personal device, that shows here too.</p><div class="grid">${block("<h2>Activity</h2>", eventsTable(ev.EVENTS, true))}</div>`;
				return;
			}

			/* ---- guide ---- */
			if (tab === "guide") {
				const G = { c: pill("good", "ok", "Covered"), p: pill("warn", "warn", "Partly"), l: pill("off", "off", "Needs a management service"), n: pill("off", "off", "Not covered") };
				const rows = (list) => list.map(([what, how, s]) => `<tr><td>${what}</td><td>${G[s]}</td><td>${how}</td></tr>`).join("");
				const table = (list) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>Risk or task</th><th>Here</th><th>How</th></tr></thead><tbody>${rows(list)}</tbody></table></div></div>`;
				main.innerHTML = nav + `<p class="lede">How this section measures up to NIST SP 800-124r2, the US guide to managing phones and tablets at work. “Needs a management service” means Apple's or Google's device management, which can reach into a device; it is not set up here.</p>
					<div class="grid">${block("<h2>Risks to devices</h2>", table([
						["Flaws in an old system", "The oldest system allowed is a rule. A phone's version is what its browser says, or what its owner typed.", "p"],
						["Loss and theft", "Mark lost takes the device's access away at once. It can't be locked or erased from here.", "p"],
						["Tampered devices from the seller", "Buy from sellers you trust.", "n"],
						["A badly set up device reaching your data", "Computers: read by the check script. Phones: screen lock proven by a passkey, the rest worked out.", "p"],
						["Passwords stolen by a fake page", "Passkeys can't be given to a fake page.", "c"],
						["Rogue certificates on a device", "", "l"],
						["Devices nobody knows", "Enrollment, and the switch “Only enrolled devices”.", "c"],
						["Listening in on Wi-Fi", "Everything here is encrypted in transit. A VPN can't be pushed.", "p"],
						["Malware", "Computers: antivirus rule. Phones: the rooted check, as far as a browser shows it.", "p"],
						["A device without a screen lock", "A rule; proven on phones by a passkey.", "c"],
						["People's privacy", "Less is kept for personal devices, and their owners see who looked.", "c"],
						["Work data copied to personal cloud", "", "l"],
						["Devices and apps the administrator never approved", "The inventory shows what is enrolled, and Software what is installed on the organization's own devices. Nothing is refused by itself.", "p"],
					]))}</div>
					<div class="grid">${block("<h2>Risks to this system itself</h2>", table([
						["Flaws in the management system", "Keep the server and the panel updated.", "p"],
						["The administrator's password stolen", "Changing rules, retiring and allowing devices ask for the password again; passkeys for sign-in.", "c"],
						["Somebody inside misusing it", "Everything done is in Activity and in the account's log.", "c"],
						["Rogue management profiles", "", "l"],
					]))}</div>
					<div class="grid">${block("<h2>From first use to retirement</h2>", table([
						["Know what you have", "The inventory, with a CSV file to keep.", "c"],
						["Decide whose each device is", "Administrator's own, handed out, or personal, each with its own rules.", "c"],
						["Set the rules", "The policy, with days to put things right before anything is refused.", "c"],
						["Enroll", "A one-time code per device.", "c"],
						["Check regularly", "Every hour; changes are told to the owner and the administrator.", "c"],
						["Retire", "Access is taken away and the record kept. The device is erased by hand: see below.", "p"],
					]))}</div>
					<div class="grid two">${block("<h2>Before retiring a device</h2>", `<div class="body"><ol class="plain-list"><li>Sign out of the panel, mail and other accounts on it.</li><li>Remove the mail accounts from it.</li><li>Erase it. iPhone and iPad: Settings, General, Transfer or Reset, Erase All Content and Settings. Android: Settings, System, Reset options, Erase all data. Windows: Settings, System, Recovery, Reset this PC, Remove everything. Mac: System Settings, General, Transfer or Reset, Erase All Content and Settings.</li><li>Take out the SIM and any memory card, and remove an eSIM.</li><li>Press Retire on its page here.</li></ol></div>`)}
					${block("<h2>What people agree to</h2>", `<div class="body"><ul class="plain-list"><li><b>Administrator's own and handed-out devices:</b> they belong to the administrator, who may see their serial number, system, address, state and installed programs, and take their access away.</li><li><b>Personal devices:</b> only what the policy needs is kept. No location, apps or files. The owner sees when somebody else looked, and can ask for the device to be retired at any time.</li><li>Everybody: keep a screen lock, install updates, and say at once when a device is lost.</li></ul></div>`)}</div>`;
				return;
			}

			/* ---- inventory ---- */
			const c = d.DEVICES.COUNTS;
			const counts = [["ok", "keep to the policy"], ["grace", "need attention"], ["failing", "fail"], ["unknown", "not checked in full"], ["lost", "lost"], ["retired", "retired"]];
			const row = (x) => `<tr data-find="${esc([x.NUMBER > 0 ? "#" + x.NUMBER : "", x.USER, x.NAME, x.MODEL, x.MAKER, x.OS, x.IMEI, x.SERIAL, x.OWNERSHIP, x.STATE, x.COMPLIANCE, x.COMPROMISED === "yes" ? "compromised emergency" : "", (x.WATCH || {}).ON === "yes" ? "watched" : ""].join(" ").toLowerCase())}">${d.CAN.all ? `<td>${esc(x.USER)}</td>` : ""}<td>${swatch(pinColour(all, x.ID))}${devNo(x)}<a href="#mdm/d/${esc(x.ID)}"><b>${esc(x.NAME)}</b></a><span class="sub">${esc(KIND[x.KIND] || x.KIND)}${x.MODEL ? ", " + esc(x.MODEL) : ""}</span></td><td>${esc(SYS[x.PLATFORM] ? SYS[x.PLATFORM].replace(/ \(.*/, "") : "")} ${esc(x.OS_VERSION)}</td><td>${esc(OWN[x.OWNERSHIP] || x.OWNERSHIP)}</td><td>${status(x)}${rooted(x)}${watched(x)}</td><td class="when">${seen(x.LAST_SEEN)}</td></tr>`;
			main.innerHTML = nav + lede + (all.length
				? `${sameLines(all)}<ul class="tags mdm-counts">${counts.filter(([k]) => c[k]).map(([k, t]) => `<li><b>${num(c[k])}</b> ${t}</li>`).join("")}</ul>
					<div class="grid">${block(`<h2>Inventory</h2><p>${plural(all.length, "device", "devices")}</p>`, `<div class="vi-tools"><label class="sr" for="md-q">Find a device</label><input class="vi-q" id="md-q" type="search" placeholder="Find by name, account, model, IMEI or state" autocomplete="off"><button class="btn" id="md-csv" type="button">Download as CSV</button></div>
						<div class="body flush"><div class="scroll"><table id="md-table"><thead><tr>${d.CAN.all ? "<th>Account</th>" : ""}<th>Device</th><th>System</th><th>Whose</th><th>State</th><th>Last seen</th></tr></thead><tbody>${all.map(row).join("")}</tbody></table></div></div><p class="empty" id="md-none" hidden><b>No device matches.</b>Try fewer words.</p>`)}</div>`
				: `<div class="grid">${block("<h2>Inventory</h2>", `<p class="empty"><b>No devices yet.</b><a href="#mdm/enrol">Enroll the first one.</a></p>`)}</div>`);
			if (!all.length) return;
			sameButtons();
			$("#md-q").oninput = (e) => {
				const words = e.target.value.toLowerCase().split(/\s+/).filter(Boolean);
				let shown = 0;
				document.querySelectorAll("#md-table tbody tr").forEach((tr) => { tr.hidden = !words.every((w) => tr.dataset.find.includes(w)); if (!tr.hidden) shown++; });
				$("#md-none").hidden = shown > 0;
			};
			$("#md-csv").onclick = () => inventoryCsv(all);
		},
		async profile() {
			const mine = state.token;
			main.innerHTML = block("<h2>Profile</h2>", wait());
			const p = await get("profile");
			if (mine !== state.token) return;
			const list = (a, empty) => (a && a.length ? `<ul class="tags">${a.map((d) => `<li>${esc(d)}</li>`).join("")}</ul>` : `<p class="note">${empty}</p>`);
			const zones = p.ZONES === null ? "" : `<h3 class="sub-h">On Cloudflare</h3>${list((p.ZONES || []).map((z) => z.ZONE), "None of your domains is on Cloudflare.")}`;
			main.innerHTML = `<p class="lede">Signed in as <b>${esc(p.USER)}</b>. ${p.ROLE === "Main administrator" ? "As the main administrator you see and do everything here." : p.ADMIN === "yes" ? `Your role is <b>${esc(p.ROLE)}</b>: you see and do everything here.` : `Your role here is <b>${esc(p.ROLE)}</b>${p.DEFAULT === "yes" ? " (the default role)" : ""}. The main administrator can change it.`}</p>
				<div class="grid two">
					${block(`<h2>What you can see and do</h2>`, `<div class="body"><ul class="plain-list">${p.CAN.map((c) => `<li>${esc(USER_MODE ? c.replace(/\bTheir\b/g, "Your").replace(/\btheir\b/g, "your") : c)}</li>`).join("")}</ul></div>`)}
					${block(`<h2>Your domains</h2><p>${plural(p.SITES.length, "website", "websites")}${p.DNS.length ? `, ${plural(p.DNS.length, "DNS domain", "DNS domains")}` : ""}</p>`,
						`<div class="body"><h3 class="sub-h">Websites</h3>${list(p.SITES, "No websites.")}${p.DNS.length ? `<h3 class="sub-h">DNS domains</h3>${list(p.DNS)}` : ""}${zones}
						${USER_MODE && can("cloudflare_own") ? `<p class="note"><a href="#mydomains">Details of your domains</a></p>` : ""}
						${p.BLOCKS !== null ? `<p class="note">${plural(p.BLOCKS, "address is", "addresses are")} blocked from your websites. <a href="#bans">Manage blocks</a></p>` : ""}</div>`)}
				</div>
				${can("devices") ? `<div id="pf-devices"></div>` : ""}`;
			if (can("devices")) await views.devices("", $("#pf-devices"));
		},

		/* a user's websites, DNS domains and the Cloudflare zones they are in, whoever added the zone */
		async mydomains() {
			const mine = state.token;
			main.innerHTML = block("<h2>Your domains</h2>", wait());
			const d = await get("mydomains");
			if (mine !== state.token) return;
			const zones = d.ZONES || [];
			const status = (z) => (z.LINKED !== "yes" ? pill("off", "off", "Not on Cloudflare") : z.STATUS === "active" ? pill("good", "ok", "Active") : pill("warn", "warn", z.STATUS ? `Cloudflare: ${z.STATUS}` : "Waiting"));
			const sites = d.SITES.map((site) => {
				const z = zones.find((x) => x.SITES.includes(site));
				return `<td>${esc(site)}</td><td>${z ? `${esc(z.ZONE)} ${status(z)}` : `<span class="sub">not on Cloudflare</span>`}</td><td>${(can("sites") || can("sites_all")) && d.WATCHED.includes(site) ? `<a href="#sites/${encodeURIComponent(site)}">Attacks on it</a>` : ""}</td>`;
			});
			const zrow = (z) => `<td><b>${esc(z.ZONE)}</b>${z.SHARED === "yes" ? `<span class="sub">shared with other accounts</span>` : ""}</td><td>${status(z)}</td><td>${esc(z.BY || "—")}</td>
				<td>${esc([...z.SITES, ...z.DNS.filter((x) => !z.SITES.includes(x))].join(", "))}</td>
				<td class="num">${num(z.RECORDS)}${z.PROXIED ? `<span class="sub">${num(z.PROXIED)} through Cloudflare</span>` : ""}</td>
				<td class="mono">${esc((z.NS || []).join(", ")) || "—"}</td><td class="when">${z.SYNCED ? esc(stamp(z.SYNCED)) : "—"}${z.PROBLEM ? `<span class="sub">${esc(z.PROBLEM)}</span>` : ""}</td>`;
			main.innerHTML = `<p class="lede">Your websites, your DNS domains and the Cloudflare zones they are in, whether you, the administrator or another account added the zone. In a shared zone you see only your own domains.</p>
				<div class="grid">${block(`<h2>Websites</h2><p>${plural(d.SITES.length, "website", "websites")}</p>`, d.SITES.length ? `<div class="body flush">${rows([["Website"], ["Cloudflare"], [""]], sites, 50)}</div>` : `<p class="empty"><b>No websites.</b>Add one in the panel.</p>`)}</div>
				${d.ZONES === null ? "" : `<div class="grid">${block(`<h2>Cloudflare zones</h2><p>${plural(zones.length, "zone", "zones")}</p>`, zones.length
					? `<div class="body flush">${rows([["Zone"], ["Status"], ["Added by"], ["Your domains in it"], ["Records", 1], ["Cloudflare name servers"], ["Last sync"]], zones.map(zrow), 50)}</div>`
					: `<p class="empty"><b>None.</b>None of your domains is in a Cloudflare zone. The administrator can link one.</p>`)}</div>`}`;
		},

		/* the visitors of the user's websites (or everybody's) by US metro area */
		async visitormap() {
			const mine = state.token;
			main.innerHTML = `<p class="lede" id="vm-lede">Reading the visitors…</p>
				<div class="grid two us-wrap">
					${block(`<h2>Visitors by US metro area</h2><p>${period()}</p>`, `<div class="map radar us" id="vm-map">${wait(true)}</div><div class="us-pick" id="vm-pick-wrap" hidden><header><h3 id="vm-pick-h"></h3><p id="vm-pick-p"></p><button type="button" class="btn" id="vm-back">Close</button></header><div id="vm-pick"></div></div>`, `<div class="legend" id="vm-key"></div>`)}
					${block(`<h2 id="vm-side-h">Newest</h2><p id="vm-side-p">visitors placed in a US metro area</p>`, `<div class="body flush us-side" id="vm-side">${wait()}</div>`)}
				</div>
				<div class="grid">${block(`<h2>Areas</h2><p>click a row to find it on the map</p>`, `<div class="body flush" id="vm-rows">${wait()}</div>`)}</div>`;
			let m, u;
			const tip = (a) => (a ? `<span>${plural(a.VISITORS, "visitor", "visitors")}, ${plural(a.EVENTS, "request", "requests")}</span><span>${plural(a.ADDRESSES, "address", "addresses")}${a.BANNED ? `, ${num(a.BANNED)} blocked` : ""}</span>${a.FLAGGED ? `<span>${plural(a.FLAGGED, "flagged visitor", "flagged visitors")}</span>` : ""}<span>last ${ago(a.AGO)}</span>` : `<span>no visitors in ${period()}</span>`);
			try { [m, u] = await Promise.all([usMapFor($("#vm-map"), { onSelect: (...a) => side(...a), tip }), get("visitormap")]); } catch (err) {
				if (mine === state.token) $("#vm-map").innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`;
				return;
			}
			if (mine !== state.token) return;
			const blocking = USER_MODE && can("bans_own");
			const vLink = (ip) => `<a class="ip" href="#visitors/${encodeURIComponent(ip)}">${esc(ip)}</a>`;
			const flags = (f) => (f && f.length ? ` ${pill("warn", "warn", plural(f.length, "flag", "flags"))}` : "");
			let shown = "";
			const side = (code, a, shp) => {
				let box = $("#vm-side");
				if (!box) return;
				$("#vm-pick-wrap").hidden = !(code && shp);
				if (!code || !shp) {
					shown = "";
					$("#vm-side-h").textContent = "Newest";
					$("#vm-side-p").textContent = "visitors placed in a US metro area";
					box.innerHTML = u.FEED.length ? `<ol class="us-feed">${u.FEED.map((e) => `<li><span class="when">${esc(stamp(e.TS))}</span><span>${e.USER ? `<b>${esc(e.USER)}</b>` : "A guest"} on ${esc(e.SITE)} from ${vLink(e.IP)}${flags(e.FLAGS)}<button type="button" class="linkish" data-area="${esc(e.CODE)}">${esc(e.AREA)}</button></span></li>`).join("")}</ol>`
						: `<p class="empty"><b>Nobody placed.</b>No visitor in ${period()} could be placed in a US metro area.</p>`;
					return;
				}
				/* the area picked: its addresses under the map */
				box = $("#vm-pick");
				$("#vm-pick-h").textContent = shp.NAME;
				$("#vm-pick-p").textContent = `${shp.KIND} area, CBSA ${shp.CODE}`;
				$("#vm-back").onclick = () => m.select("");
				if (shown !== code) requestAnimationFrame(() => $("#vm-pick-wrap").scrollIntoView({ block: "nearest", behavior: "smooth" }));
				shown = code;
				box.innerHTML = `<div class="us-area">${a ? `<dl class="facts"><div><dt>Visitors</dt><dd>${num(a.VISITORS)}</dd></div><div><dt>Requests</dt><dd>${num(a.EVENTS)}</dd></div><div><dt>Signed in</dt><dd>${num(a.SIGNED_IN)}</dd></div><div><dt>Last</dt><dd>${ago(a.AGO)}</dd></div></dl>
					<table><thead><tr><th>Address</th><th class="num">Requests</th><th></th></tr></thead><tbody>${a.IPS.map((r) => `<tr><td>${vLink(r.IP)}${flags(r.FLAGS)}<span class="sub">${esc([r.CITY, (r.NETWORK || "").slice(0, 36), r.HOW === "gps" ? "by GPS" : "by address"].filter(Boolean).join(", "))}</span></td><td class="num">${num(r.EVENTS)}</td><td>${r.BANNED === "yes" ? pill("bad", "ban", "Blocked") : blocking ? `<button class="btn" data-block="${esc(r.IP)}" data-note="from the visitor map">Block</button>` : ""}</td></tr>`).join("")}</tbody></table>
					${a.ADDRESSES > a.IPS.length ? `<p class="muted" style="margin:8px 0">and ${plural(a.ADDRESSES - a.IPS.length, "more address", "more addresses")}</p>` : ""}`
					: `<p class="empty"><b>Nobody here.</b>No visitor came from this area in ${period()}.</p>`}
</div>`;
			};

			m.update(u, false);
			$("#vm-lede").innerHTML = u.VISITORS
				? `In ${period()}, <b>${plural(u.VISITORS, "visitor", "visitors")}</b>${USER_MODE && !can("visitors_all") ? " of your websites" : ""} came from <b>${plural(u.AREAS.length, "metro or micro area", "metro and micro areas")}</b> (${num(u.US_PLACED)} of ${plural(u.ALL, "visitor", "visitors")} placed). A visitor is placed by GPS when they shared it, otherwise by their address, which is often where their provider is.`
				: `No visitor in ${period()} could be placed in a US metro area${u.ALL ? ` (${plural(u.ALL, "visitor", "visitors")} in all)` : ""}.`;
			$("#vm-key").innerHTML = `<span><i class="heat-key"></i>Fewer to more requests</span><span><i class="metro-key"></i>Metro area</span><span><i class="micro-key"></i>Micro area</span>`;
			$("#vm-rows").innerHTML = u.AREAS.length ? `<div class="scroll map-table"><table><thead><tr><th>Area</th><th class="num">Visitors</th><th class="num">Requests</th><th class="num">Addresses</th><th class="num">Signed in</th><th>Last</th></tr></thead><tbody>${u.AREAS.map((a) => `<tr class="pick" data-area="${esc(a.CODE)}" tabindex="0"><td>${esc(a.NAME)}<span class="sub">${esc(a.KIND)}${a.NETWORKS.length ? ", " + esc(a.NETWORKS[0].slice(0, 40)) : ""}</span></td><td class="num">${num(a.VISITORS)}</td><td class="num">${num(a.EVENTS)}</td><td class="num">${num(a.ADDRESSES)}</td><td class="num">${num(a.SIGNED_IN)}</td><td class="when">${ago(a.AGO)}</td></tr>`).join("")}</tbody></table></div>`
				: `<p class="empty"><b>None placed.</b>Visitors are placed when their GPS or address is precise enough.</p>`;
			side("", null, null);
			const pick = (e) => {
				const r = e.target.closest("[data-area]");
				if (r) { m.select(r.dataset.area, true); $("#vm-map").scrollIntoView({ block: "nearest", behavior: "smooth" }); }
			};
			$("#vm-rows").onclick = $("#vm-side").onclick = pick;
			$("#vm-rows").onkeydown = (e) => { const r = e.target.closest("tr[data-area]"); if (r && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); r.click(); } };
			if (blocking) siteActions();
		},

		async allowlist() {
			const mine = state.token;
			main.innerHTML = block("<h2>Allowlist</h2>", wait());
			const list = await get("allowlist");
			if (mine !== state.token) return;
			const when = (s) => (s ? esc(String(s).replace("T", " ").replace(/:\d\d(\.\d+)?Z?$/, "")) : "");
			main.innerHTML = `<p class="lede">CrowdSec never bans an address or range on this list. Bans it already has are not lifted by adding it. The traps also leave alone every address somebody really logged in from in the last 14 days, and CrowdSec bans on those are lifted within 5 minutes. Where an enrolled device checks in from is on this list by itself, until 24 hours after its last check-in from there: home and mobile addresses change hands, so a static one you want kept for good is added here.</p>
				<div class="grid">${block(`<h2>Add an address or range</h2>`, `<div class="body"><form class="field" id="allow-form"><label class="sr" for="allow-ip">Address or range</label><input id="allow-ip" placeholder="203.0.113.9 or 203.0.113.0/24" autocomplete="off" spellcheck="false" required><label class="sr" for="allow-note">Note</label><input id="allow-note" placeholder="Note, e.g. office" maxlength="60" autocomplete="off"><button class="btn primary">Add</button></form></div>`)}</div>
				<div class="grid">${block(`<h2>On the list</h2><p>${plural(list.length, "entry", "entries")}</p>`, list.length
					? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Address or range</th><th>Note</th><th>Added</th><th>Ends</th><th></th></tr></thead><tbody id="allow-rows">${list.map((a) => `<tr><td class="mono">${esc(a.VALUE)}</td><td>${esc(a.NOTE)}</td><td class="when">${when(a.ADDED)}</td><td class="when">${a.ENDS ? when(a.ENDS) : "never"}</td><td><button class="btn" data-unallow="${esc(a.VALUE)}">Remove</button></td></tr>`).join("")}</tbody></table></div></div>`
					: `<p class="empty"><b>Nothing is on the list.</b>Add the address or range of a place you work from, so a mistyped password there never gets it banned.</p>`)}</div>`;
			$("#allow-form").onsubmit = async (e) => {
				e.preventDefault();
				const btn = e.target.querySelector("button");
				btn.disabled = true;
				if (await act({ action: "allow", ip: $("#allow-ip").value.trim(), note: $("#allow-note").value.trim() })) { refocus = "#allow-ip"; route(); } else { btn.disabled = false; $("#allow-ip").focus(); }
			};
			if ($("#allow-rows")) $("#allow-rows").onclick = async (e) => {
				const b = e.target.closest("[data-unallow]");
				if (!b) return;
				if (!b.classList.contains("sure")) {
					b.classList.add("sure", "danger");
					b.textContent = "Yes, remove it";
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure", "danger"); b.textContent = "Remove"; } }, 5000);
					return;
				}
				b.disabled = true;
				if (await act({ action: "unallow", ip: b.dataset.unallow })) { refocus = "#allow-ip"; route(); } else b.disabled = false;
			};
		},

		async blocklists() {
			const mine = state.token;
			main.innerHTML = block("<h2>Blocklists</h2>", wait());
			const b = await get("blocklists");
			if (mine !== state.token) return;
			const lists = Array.isArray(b.LISTS) ? b.LISTS.filter((l) => l.KIND !== "local") : [];
			const kinds = Object.entries(b.CAPI_KINDS || {});
			const KIND = { community: "Community", curated: "Curated", custom: "Added here", other: "Other" };
			const from = (l) => (l.KIND !== "custom" ? esc(l.DESCRIPTION || l.NAME) : l.SOURCE === "file" ? `Uploaded: ${esc(l.SHOWN || "a file")}` : `<span class="mono">${esc(l.URL)}</span>`);
			const doing = (l) => (l.KIND !== "custom" ? "" : `<span class="actions">${l.SOURCE === "file" ? `<label class="btn">Replace file<input type="file" class="sr" data-replace="${esc(l.NAME)}" accept=".txt,.list,.netset,.ipset,.csv,text/plain"></label>` : ""}<button class="btn" data-drop="${esc(l.NAME)}">Delete</button></span>`);
			main.innerHTML = `<p class="lede"><b>${plural(b.BLOCKED, "address is", "addresses are")}</b> blocked before they reach the server by the lists below. Also blocked: ${plural(b.LOCAL, "address", "addresses")} banned on this server itself (see <a href="#bans">Bans</a>).</p>
				<div class="grid two">
					${block(`<h2>Lists</h2>${panelLink("blocklists", "Add one by its web address in the panel")}`, lists.length
						? `<div class="body flush"><div class="scroll"><table><thead><tr><th>List</th><th>Kind</th><th class="num">Blocked</th><th class="num">Turned away</th><th></th></tr></thead><tbody id="bl-rows">${lists.map((l) => `<tr><td>${esc(l.LABEL || l.NAME)}<span class="sub">${from(l)}</span>${l.MODE === "firewall" ? `<span class="sub">Too large for CrowdSec: blocked straight in the firewall</span>` : ""}${l.ERROR ? `<span class="sub bad">Last refresh failed: ${esc(l.ERROR)}</span>` : ""}</td><td>${KIND[l.KIND] || esc(l.KIND)}</td><td class="num">${num(l.TOTAL)}</td><td class="num">${num(l.DROPPED)}</td><td>${doing(l)}</td></tr>`).join("")}</tbody></table></div></div>`
						: `<p class="empty"><b>No lists.</b>Upload one here, or add one by its web address in the panel.</p>`)}
					${block(`<h2>Community list</h2><p>what CrowdSec's users reported, by kind</p>${b.CAPI_STATUS ? (b.CAPI_STATUS === "ok" ? pill("good", "ok", "Connected") : pill("warn", "warn", b.CAPI_STATUS)) : ""}`, `<div class="body flush">${rank(kinds.sort((x, y) => y[1] - x[1]), "--s-crowdsec", "<b>Nothing yet.</b>The community list arrives once CrowdSec has talked to its central service.")}</div>`)}
				</div>
				<div class="grid">${block(`<h2>Upload a list</h2>`, `<div class="body"><p class="note">A plain list, one address or range per line; text after # or ; is left out. It is kept on the server and read again every 6 hours, so its addresses stay blocked until you delete it or upload a new version. Private addresses and this server's own are never blocked.</p>
					<form class="field" id="bl-up" style="margin-top:12px"><label class="sr" for="bl-name">Name</label><input id="bl-name" placeholder="Name, e.g. my-list" maxlength="40" pattern="[a-z0-9][a-z0-9\-]{1,39}" autocomplete="off" spellcheck="false" required><label class="sr" for="bl-note">Description</label><input id="bl-note" placeholder="Description (optional)" maxlength="100" autocomplete="off"><label class="sr" for="bl-file">File</label><input id="bl-file" type="file" accept=".txt,.list,.netset,.ipset,.csv,text/plain" required><button class="btn primary">Upload</button></form></div>`)}</div>`;
			const busy = (el, text) => { el.disabled = true; say(text); };
			$("#bl-up").onsubmit = async (e) => {
				e.preventDefault();
				const f = new FormData();
				f.set("action", "list-upload");
				f.set("name", $("#bl-name").value.trim());
				f.set("note", $("#bl-note").value.trim());
				f.set("file", $("#bl-file").files[0]);
				busy(e.target.querySelector("button"), "Uploading and blocking the addresses… a large list takes a while.");
				if (await send(f)) { refocus = "#bl-name"; route(); } else e.target.querySelector("button").disabled = false;
			};
			if (!$("#bl-rows")) return;
			$("#bl-rows").onchange = async (e) => {
				const inp = e.target.closest("[data-replace]");
				if (!inp || !inp.files[0]) return;
				const f = new FormData();
				f.set("action", "list-replace");
				f.set("name", inp.dataset.replace);
				f.set("file", inp.files[0]);
				busy(inp, "Uploading the new file… a large list takes a while.");
				if (await send(f)) { refocus = `#bl-rows [data-replace="${inp.dataset.replace}"]`; route(); } else inp.disabled = false;
			};
			$("#bl-rows").onclick = async (e) => {
				const b = e.target.closest("[data-drop]");
				if (!b) return;
				if (!b.classList.contains("sure")) {
					b.classList.add("sure", "danger");
					b.textContent = "Yes, delete it";
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure", "danger"); b.textContent = "Delete"; } }, 5000);
					return;
				}
				b.disabled = true;
				const f = new FormData();
				f.set("action", "list-delete");
				f.set("name", b.dataset.drop);
				if (await send(f)) { refocus = "#bl-name"; route(); } else b.disabled = false;
			};
		},

		async cloudflare() {
			const mine = state.token;
			main.innerHTML = block("<h2>Cloudflare</h2>", wait());
			const c = await get("cloudflare");
			if (mine !== state.token) return;
			const s = c.SETTINGS || {}, zones = Object.entries(c.ZONES || {});
			const ago = (ts) => (ts ? new Date(ts * 1000).toLocaleString("en", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "never");
			const csv = (v) => String(v || "").split(",").filter(Boolean).join(", ");
			const facts = [["Token", s.TOKEN === "yes" ? "Set" : "Not set"], ["Account", s.ACCOUNT_NAME || "Unknown"], ["Copies new zones", s.AUTO === "yes" ? "Yes" : "No"], ["Checked", ago(+s.VERIFIED)], ["Zones copied for", csv(s.AUTO_USERS) || "Nobody"], ["Never proxied", csv(s.NOPROXY) || "Nothing"]];
			const state_ = (z) => z.LINKED !== "yes" ? pill("off", "off", "Not linked") : z.STATUS === "active" ? pill("good", "ok", "Active") : pill("warn", "warn", z.STATUS || "Pending");
			const issues = zones.filter(([, z]) => z.ERROR || (z.CONFLICTS || []).length).length;
			main.innerHTML = `<p class="lede">Hestia's DNS zones are copied to Cloudflare. <b>${plural(zones.length, "zone", "zones")}</b> ${zones.length === 1 ? "is" : "are"} there${issues ? `, and ${plural(issues, "zone has", "zones have")} something to look at` : ""}.</p>
				<div class="grid">${block(`<h2>Settings</h2>${panelLink("cloudflare", "Change them in the panel")}`, `<div class="body"><dl class="facts">${facts.map((f) => `<div><dt>${f[0]}</dt><dd>${esc(f[1])}</dd></div>`).join("")}</dl></div>`)}</div>
				<div class="grid">${block(`<h2>Zones</h2>`, zones.length
					? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Zone</th><th>State</th><th class="num">Records</th><th class="num">Proxied</th><th>Copied</th><th>To look at</th></tr></thead><tbody>${zones.map(([name, z]) => `<tr><td>${esc(name)}<span class="sub">${esc(z.USER || "")}${z.IN_HESTIA === "yes" ? "" : ", not in Hestia"}</span></td><td>${state_(z)}</td><td class="num">${num(z.RECORDS)}</td><td class="num">${num(z.PROXIED)}</td><td class="when">${ago(z.SYNCED)}</td><td class="detail">${z.ERROR ? `<span class="bad" title="${esc(z.ERROR)}">${esc(z.ERROR)}</span>` : (z.CONFLICTS || []).length ? `<span title="${esc(z.CONFLICTS.join("\n"))}">${plural(z.CONFLICTS.length, "record differs", "records differ")} at Cloudflare</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`
					: `<p class="empty"><b>No zones.</b>Set a Cloudflare token in the panel to copy the DNS zones there.</p>`)}</div>`;
		},

		async access() {
			const mine = state.token;
			main.innerHTML = block("<h2>Who can see what</h2>", wait());
			const d = await get("roles");
			if (mine !== state.token) return;
			const SHORT = { sites: "Their websites", visitors: "Their visitors", devices: "Their devices", sites_all: "Every website", history: "Server history", bans_view: "Bans and status", cloudflare: "Cloudflare", ban: "Ban and lift", allow: "Allowlist", visitors_all: "Every visitor", mdm: "Their devices and policy", mdm_all: "Every device", mdm_manage: "Manage devices", connected: "Connected sites", mailrules: "Mail rules",
				traps: "Traps", response: "Automatic response", restore: "Restore tests", mail_open: "Open mailboxes (read-only)", mail_open_full: "Open mailboxes (full)", mfa_reset: "Reset authenticators", mfa_lift: "Lift reset wait", hold_release: "Release held sign-ins", mailbox_act: "Act on a mailbox", maintenance: "Maintenance notices", mail_relay: "Mail relay", server_security: "Server security tab", apps: "Every account's web apps", migrate: "Migrate accounts", access: "Give roles" };
			const ME = d.ME, MAIN = d.ME === d.ROOT_USER, MINE = d.MY_CAPS || [], ADMIN_ONLY = d.ADMIN_ONLY || [];
			// who this account may change: not itself, not the main administrator; another administrator only as the main one
			const mayChange = (a) => a.USER !== ME && a.MAIN !== "yes" && (a.PANEL_ROLE !== "admin" || MAIN);
			// a role it may give: nothing it doesn't have itself
			const mayGive = (caps) => caps.every((c) => MINE.includes(c));
			const roleName = (k) => (d.ROLES.find((r) => r.KEY === k) || {}).NAME || k;
			const options = (sel, withDefault, admin) => (withDefault && !admin ? [`<option value="default"${sel === "default" ? " selected" : ""}>Default (${esc(roleName(d.DEFAULT))})</option>`] : [])
				.concat(d.ROLES.filter((r) => (withDefault || r.KEY !== "custom") && (admin || r.KEY !== "administrator")).map((r) => `<option value="${r.KEY}"${r.KEY === sel ? " selected" : ""}${r.KEY === sel || r.KEY === "custom" || mayGive(r.CAPS) ? "" : " disabled"}>${esc(r.NAME)}</option>`)).join("");
			const capList = (caps) => (caps.length ? caps.map((c) => SHORT[c] || c).join(", ") : "nothing");
			const boxes = (a) => `<div class="role-caps" data-caps-of="${esc(a.USER)}"${a.ROLE === "custom" ? "" : " hidden"}>${d.CAPS.filter((c) => a.PANEL_ROLE === "admin" || !ADMIN_ONLY.includes(c.KEY)).map((c) => `<label class="check"><input type="checkbox" value="${c.KEY}"${(a.ROLE === "custom" ? a.CUSTOM : a.CAPS).includes(c.KEY) ? " checked" : ""}${MINE.includes(c.KEY) ? "" : " disabled"}> ${esc(c.LABEL)}</label>`).join("")}<button class="btn primary" data-save-of="${esc(a.USER)}">Save ${esc(a.USER)}'s permissions</button></div>`;
			const users = d.ACCOUNTS.filter((a) => a.PANEL_ROLE !== "admin"), admins = d.ACCOUNTS.filter((a) => a.PANEL_ROLE === "admin");
			main.innerHTML = `<p class="lede"><b>${esc(d.ROOT_USER)}</b>, the main administrator, always has everything. Other administrators have the Administrator role (everything) until the main administrator gives them another; a role limits the kit's parts of the panel and this dashboard, not Hestia's own pages. ${d.USERS_ON === "yes" ? `Users sign in here with their panel login and see what their role allows.` : `<b>Users can't sign in here now.</b> Let them in below; each then sees what their role allows.`}</p>
				<div class="grid half">
					${block(`<h2>Users</h2><p>whether users can open this dashboard</p>`, `<div class="body"><label class="check"><input type="checkbox" id="users-access"${d.USERS_ON === "yes" ? " checked" : ""}> Users can sign in here</label>
						<div class="field" style="margin-top:12px"><label for="users-default">Role of a user without one of their own</label><select id="users-default" class="btn">${options(d.DEFAULT, false)}</select></div>
						<p class="note">A user only ever sees their own websites' visitors, with only what was recorded on those websites, unless their role includes every visitor.</p></div>`)}
					${block(`<h2>Roles</h2><p>what each one allows</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Role</th><th>Sees and does</th></tr></thead><tbody>${d.ROLES.filter((r) => r.KEY !== "custom").map((r) => `<tr><td><b>${esc(r.NAME)}</b>${r.KEY === d.DEFAULT ? `<span class="sub">the default</span>` : ""}</td><td>${esc(capList(r.CAPS))}</td></tr>`).join("")}<tr><td><b>Custom</b></td><td>the permissions picked for that account</td></tr></tbody></table></div></div>`)}
				</div>
				<div class="grid">${block(`<h2>Accounts</h2><p>${plural(users.length, "user", "users")}${admins.length ? ` and ${plural(admins.length, "administrator", "administrators")}` : ""}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Account</th><th>Role</th><th>Sees and does</th></tr></thead><tbody>
					${users.map((a) => `<tr><td><b>${esc(a.USER)}</b></td><td>${mayChange(a) ? `<label class="sr" for="role-${esc(a.USER)}">Role of ${esc(a.USER)}</label><select class="btn" id="role-${esc(a.USER)}" data-role-of="${esc(a.USER)}">${options(a.ROLE, true)}</select>` : esc(a.ROLE === "default" ? `Default (${roleName(d.DEFAULT)})` : roleName(a.ROLE))}</td><td>${d.USERS_ON === "yes" ? esc(capList(a.CAPS)) : `<span class="muted">${esc(capList(a.CAPS))} (once users are let in)</span>`}${boxes(a)}</td></tr>`).join("")}
					${admins.map((a) => a.MAIN === "yes" || !mayChange(a)
						? `<tr><td><b>${esc(a.USER)}</b><span class="sub">${a.MAIN === "yes" ? "main administrator" : "administrator"}</span></td><td>${a.MAIN === "yes" ? "Everything, always" : esc(roleName(a.ROLE))}</td><td>${a.MAIN === "yes" ? "everything" : esc(capList(a.CAPS))}</td></tr>`
						: `<tr><td><b>${esc(a.USER)}</b><span class="sub">administrator</span></td><td><label class="sr" for="role-${esc(a.USER)}">Role of ${esc(a.USER)}</label><select class="btn" id="role-${esc(a.USER)}" data-role-of="${esc(a.USER)}">${options(a.ROLE, true, true)}</select></td><td>${esc(capList(a.CAPS))}${boxes(a)}</td></tr>`).join("")}
					</tbody></table></div></div>`)}</div>`;
			const users_on = async () => {
				if (await act({ action: "users-access", to: $("#users-access").checked ? "yes" : "no", default: $("#users-default").value })) route();
			};
			$("#users-access").onchange = users_on;
			$("#users-default").onchange = users_on;
			main.onchange = async (e) => {
				const sel = e.target.closest("[data-role-of]");
				if (!sel) return;
				const box = main.querySelector(`[data-caps-of="${CSS.escape(sel.dataset.roleOf)}"]`);
				if (sel.value === "custom") { box.hidden = false; return; }
				box.hidden = true;
				sel.disabled = true;
				if (await act({ action: "role-set", user: sel.dataset.roleOf, role: sel.value })) { refocus = `#role-${CSS.escape(sel.dataset.roleOf)}`; route(); } else sel.disabled = false;
			};
			main.onclick = async (e) => {
				const b = e.target.closest("[data-save-of]");
				if (!b) return;
				const who = b.dataset.saveOf, caps = [...main.querySelectorAll(`[data-caps-of="${CSS.escape(who)}"] input:checked`)].map((i) => i.value);
				b.disabled = true;
				if (await act({ action: "role-set", user: who, role: "custom", caps: caps.join(",") })) { refocus = `#role-${CSS.escape(who)}`; route(); } else b.disabled = false;
			};
		},

		async status() {
			const mine = state.token;
			main.innerHTML = block("<h2>Status</h2>", wait());
			const d = await get("status");
			if (mine !== state.token) return;
			const s = d.STATUS || {}, bouncers = s.BOUNCERS || [], cols = (d.COLLECTIONS || []).filter((c) => c.ENABLED === "yes");
			const ok = (v) => (v === "active" || v === "ok" || v === "yes");
			const pull = (t) => (t ? new Date(t).toLocaleString("en", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "never");
			const allOk = ok(s.CROWDSEC) && bouncers.length && bouncers.every((b) => ok(b.SERVICE_ACTIVE));
			/* the kit's own long-running services (v-list-sys-kit-services): the slow kinds of trouble */
			const kit = (d.KIT && d.KIT.SERVICES) || [];
			const kitBad = kit.filter((x) => x.ISSUES.length);
			const ran = (sec) => (sec >= 2 * 86400 ? `${Math.floor(sec / 86400)} days` : sec >= 3600 ? `${Math.floor(sec / 3600)} h` : `${Math.max(1, Math.floor(sec / 60))} min`);
			const mb = (b) => `${num(Math.round(b / 1048576))} MB`;
			const kitRow = (x) => `<tr><td>${esc(x.UNIT)}${x.ISSUES.map((t) => `<span class="sub">${esc(t)}</span>`).join("")}</td>
				<td class="when">${ran(x.UP)}</td><td>${num(x.FILES)}</td>
				<td>${mb(x.MEMORY)}${x.MEMORY_MAX ? `<span class="sub">of ${mb(x.MEMORY_MAX)}</span>` : ""}</td>
				<td>${x.RESTARTS ? num(x.RESTARTS) : `<span class="sub">none</span>`}</td>
				<td>${x.ISSUES.length ? pill("warn", "warn", "Look") : pill("good", "ok", "OK")}</td></tr>`;
			const kitBlock = !kit.length ? "" : `<div class="grid">${block(`<h2>The kit's services</h2><p>${kitBad.length ? plural(kitBad.length, "service needs a look", "services need a look") : `${plural(kit.length, "service", "services")}, nothing wrong`}</p>`,
				`<p class="note" style="margin:12px 0 0">Watched every hour for trouble that builds slowly: open files that keep growing (over ${num(d.KIT.FILES_MAX)}), memory over ${num(d.KIT.MEMORY_PCT)}% of a service's limit, and a service that was started again by itself in the last day. Administrators who get the “Services” alerts are emailed.</p>
				<div class="body flush"><div class="scroll"><table><thead><tr><th>Service</th><th>Running for</th><th>Open files</th><th>Memory</th><th>Restarts</th><th>State</th></tr></thead><tbody>${kit.map(kitRow).join("")}</tbody></table></div></div>`)}</div>`;
			main.innerHTML = `<p class="lede">${allOk ? "CrowdSec and its bouncers are running." : "<b>Something is not running.</b> Look at the parts marked below."}${kitBad.length ? ` <b>${plural(kitBad.length, "kit service needs", "kit services need")} a look.</b>` : ""}</p>
				<div class="grid half">
					${block(`<h2>CrowdSec</h2>`, `<div class="body"><dl class="facts">
						<div><dt>Service</dt><dd>${ok(s.CROWDSEC) ? pill("good", "ok", "Running") : pill("bad", "warn", s.CROWDSEC || "Unknown")}</dd></div>
						<div><dt>Central service</dt><dd>${ok(s.CAPI) ? pill("good", "ok", "Connected") : pill("warn", "warn", s.CAPI || "Unknown")}</dd></div>
						<div><dt>CrowdSec Console</dt><dd>${s.ENROLLED === "yes" ? pill("good", "ok", "Enrolled") : pill("off", "off", s.ENROLLED === "no" ? "Not enrolled" : "Unknown")}</dd></div>
						<div><dt>Collections on</dt><dd>${num(cols.length)}</dd></div>
					</dl></div>`)}
					${block(`<h2>Bouncers</h2><p>what turns a ban into a block</p>`, bouncers.length
						? `<div class="body flush"><table><thead><tr><th>Bouncer</th><th>Running</th><th>Last asked</th></tr></thead><tbody>${bouncers.map((b) => `<tr><td>${esc(b.NAME)}<span class="sub">${esc(b.VERSION || "")}</span></td><td>${ok(b.SERVICE_ACTIVE) ? pill("good", "ok", "Yes") : pill("bad", "warn", b.SERVICE_ACTIVE || "No")}</td><td class="when">${pull(b.LAST_PULL)}</td></tr>`).join("")}</tbody></table></div>`
						: `<p class="empty"><b>No bouncers.</b>Without one, CrowdSec's bans block nothing.</p>`)}
				</div>
				<div class="grid half">
					${block(`<h2>Alerts by website</h2><p>the last 7 days</p>`, `<div class="body flush">${rank(Object.entries(s.DOMAINS || {}).map(([k, v]) => [k, v, `<a href="#sites/${encodeURIComponent(k)}">${esc(k)}</a>`]), "--s-crowdsec", "<b>None.</b>No alert named a website.")}</div>`)}
					${block(`<h2>Collections on</h2><p>the attacks CrowdSec knows how to spot</p>${panelLink("status", "Turn them on or off in the panel")}`, cols.length
						? `<div class="body flush"><div class="scroll"><table><tbody>${cols.map((c) => `<tr><td>${esc(c.NAME)}<span class="sub">${esc(c.DESCRIPTION || "")}</span></td><td class="when">${esc(c.VERSION || "")}${c.UPDATE === "yes" ? " " + pill("warn", "warn", "Update") : ""}</td></tr>`).join("")}</tbody></table></div></div>`
						: `<p class="empty"><b>None on.</b>CrowdSec spots nothing without a collection.</p>`)}
				</div>
				${kitBlock}`;
		},

		async traps() {
			const mine = state.token;
			main.innerHTML = block("<h2>Traps</h2>", wait());
			const [o, t] = await Promise.all([get("overview"), get("timeline")]);
			if (mine !== state.token) return;
			const caught = TRAP_OF;
			const what = {
				repeat: "Bans an address CrowdSec catches on 3 separate occasions in 90 days for 30 days, and for good when it is caught again after that.",
				ssh: "A fake SSH door that lets nobody in and records the usernames and passwords typed. Whoever tries one is banned for good.",
				web: "Files no website has and no visitor asks for, such as /.env and /phpinfo.php, in every website. Whoever asks for one is banned on the first request.",
				bait: "Makes decoy files such as /.env hold a made-up login. Whoever tries it later shows that the stolen file was used, and is banned.",
				tripwire: "Ports this server offers to nobody: Telnet, remote desktop, databases. Whoever connects is banned. A server behind a router only sees ports the router passes on.",
				panel: "A login page that looks like the panel's on the port attackers expect it on. It logs nobody in and records what is typed.",
				mail: "Login attempts for mailboxes nobody would have, and mail for addresses nobody was ever given.",
			};
			const catches = (k) => (caught[k] ? (t.SERIES[caught[k]] || []).reduce((a, b) => a + b, 0) : null), most = Math.max(1, ...Object.keys(caught).map(catches));
			main.innerHTML = `<p class="lede">Each trap bans for good and never touches an address of your own. Turning one off stops it catching; the bans it made stay.</p>
				<div class="grid">${block(`<h2>Switches</h2><p>caught in ${period()}</p>`, `<ul class="traps" id="traps">${o.SWITCHES.map((s) => {
					const n = catches(s.KEY);
					return `<li${n === null ? "" : ` style="--c:${colour(caught[s.KEY])}"`}><span class="name">${n === null ? "" : "<i></i>"}${esc(s.NAME)} <small>${esc(s.NOTE)}${n === null ? "" : ", " + plural(n, "catch", "catches")}</small></span>
						<span class="what">${what[s.KEY]}</span>${n === null ? "" : `<span class="track" aria-hidden="true"><i style="width:${(n / most) * 100}%"></i></span>`}
						<span class="do">${onOff(s.ON === "yes", s.NAME, `data-key="${s.KEY}" data-to="${s.ON === "yes" ? "off" : "on"}"`)}</span></li>`;
				}).join("")}</ul>`)}</div>`;
			$("#traps").onclick = async (e) => {
				const b = e.target.closest("[data-key]");
				if (!b) return;
				if (b.dataset.to === "off" && !b.classList.contains("sure")) {
					b.classList.add("sure");
					b.textContent = "Yes, turn it off";
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure"); b.textContent = "On"; } }, 5000);
					return;
				}
				b.disabled = true;
				b.textContent = b.dataset.to === "on" ? "Turning on…" : "Turning off…";
				await act({ action: "switch", key: b.dataset.key, to: b.dataset.to });
				refocus = `#traps [data-key="${b.dataset.key}"]`;
				route();
			};
		},
		async events(arg) {
			const mine = state.token;
			const q = new URLSearchParams(arg || "");
			const KIND = { signin: "Signed in", signin_failed: "Wrong password", mailbox_open: "Mailbox opened by an admin", action: "Done in the panel", response: "Automatic response", device: "Device", restore: "Restore test", verify: "Sign-in check", mfa: "Authenticator", hold: "Held sign-in", directory: "Directory", read: "Read the event log", lookalike: "Look-alike domain", reported: "Reported by another system", "reported-alert": "Alert from another system", "reported-urgent": "Urgent alert from another system", connector: "Connector", "cloud-urgent": "Cloud or container: serious finding", "cloud-finding": "Cloud or container finding", "container-new": "New container", "container-gone": "Container gone", "container-state": "Container started or stopped", "engine-new": "New container engine", outside: "Seen from outside", vulnerability: "Known hole in software", "website-check": "Weak spot on a website", "vulnerability-attack": "Attack on a known hole, answered" };
			const SRC = { panel: "Panel", mailcraft: "MailCraft", roundcube: "Roundcube", imap: "Mail app (IMAP)", pop3: "Mail app (POP3)", smtp: "Sending mail", kit: "BezearOps", api: "Another system (API)" };
			const opt = (map, sel, none) => `<option value="">${none}</option>` + Object.keys(map).map((k) => `<option value="${k}"${k === sel ? " selected" : ""}>${esc(map[k])}</option>`).join("");
			const form = `<form class="field" id="ev-find" style="flex-wrap:wrap;gap:8px">
				<label class="sr" for="ev-mailbox">Mailbox or @domain</label><input id="ev-mailbox" value="${esc(q.get("mailbox") || "")}" placeholder="name@example.com or @example.com" autocomplete="off" spellcheck="false">
				<label class="sr" for="ev-account">Account</label><input id="ev-account" value="${esc(q.get("account") || "")}" placeholder="Account" autocomplete="off" spellcheck="false" style="max-width:150px">
				<label class="sr" for="ev-ip">Address</label><input id="ev-ip" value="${esc(q.get("ip") || "")}" placeholder="Address" autocomplete="off" spellcheck="false" style="max-width:170px">
				<label class="sr" for="ev-text">Words</label><input id="ev-text" value="${esc(q.get("text") || "")}" placeholder="Words in the details" maxlength="100" autocomplete="off" style="max-width:200px">
				<label class="sr" for="ev-kind">What</label><select id="ev-kind" class="btn">${opt(KIND, q.get("kind") || "", "Everything")}</select>
				<label class="sr" for="ev-source">Where</label><select id="ev-source" class="btn">${opt(SRC, q.get("source") || "", "Everywhere")}</select>
				<label class="sr" for="ev-days">Period</label><select id="ev-days" class="btn">${[[1, "Last day"], [7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"], [400, "Everything kept"]].map(([v, t]) => `<option value="${v}"${String(v) === (q.get("days") || "7") ? " selected" : ""}>${t}</option>`).join("")}</select>
				<label class="check" style="align-self:center"><input type="checkbox" id="ev-unusual"${q.get("unusual") === "1" ? " checked" : ""}> Only unusual sign-ins</label>
				<button class="btn primary">Show</button></form>`;
			main.innerHTML = `<div class="rp-printhead" id="ev-printhead"></div><p class="lede rp-noprint">Every sign-in and wrong password, wherever it happened (the panel, MailCraft, Roundcube, mail apps, sending mail), with the visitor's own address, and what was done about it. Kept 400 days, each finished day sealed so a later change shows.</p><div class="rp-noprint">${form}</div><div class="grid">${block("<h2>Events</h2>", wait())}</div>`;
			const go = (extra) => {
				const n = new URLSearchParams();
				for (const k of ["mailbox", "account", "ip", "kind", "source", "days", "text"]) { const v = $("#ev-" + k) ? $("#ev-" + k).value.trim() : q.get(k) || ""; if (v) n.set(k, v); }
				if ($("#ev-unusual").checked) n.set("unusual", "1");
				if (extra) for (const [k, v] of Object.entries(extra)) n.set(k, v);
				return n.toString();
			};
			$("#ev-find").onsubmit = (e) => { e.preventDefault(); refocus = "#ev-mailbox"; location.hash = "#events/" + encodeURIComponent(go()); };
			if (!q.get("days")) q.set("days", "7");
			let d;
			try { d = await get("events", q.toString()); } catch (e) { if (mine === state.token) main.querySelector(".grid").innerHTML = block("<h2>Events</h2>", `<p class="empty">${esc(e.message)}</p>`); return; }
			if (mine !== state.token) return;
			if (d.ALL !== "yes" && $("#ev-account")) $("#ev-account").remove();
			const tone = (e) => e.KIND === "signin_failed" ? pill("bad", "ban", KIND[e.KIND]) : e.KIND === "signin" ? pill("good", "ok", KIND[e.KIND])
				: e.KIND === "mailbox_open" || e.KIND === "response" || e.KIND === "verify" || e.KIND === "mfa" || e.KIND === "hold" ? pill("warn", "off", KIND[e.KIND]) : pill("off", "off", KIND[e.KIND] || e.KIND);
			// what was unusual about a mailbox sign-in (hcp_places), most serious first
			const FLAG = [["travel", "bad", "Impossible travel"], ["new_country", "bad", "New country"], ["attacked", "bad", "Address in the security history"],
				["hosting", "warn", "Hosting or VPN network"], ["new_region", "warn", "New region"], ["new_network", "warn", "New network"], ["new_client", "warn", "New kind of client"]];
			const flags = (f) => {
				if (!f || !Object.keys(f).length) return "";
				// (while the mailbox is still learned, nothing counts against it: grey, not red)
				const got = FLAG.filter(([k]) => k in f).map(([k, cls, t]) => `<span title="${esc(String(f[k]))}">${pill(f.learning ? "off" : cls, f.learning ? "off" : cls === "bad" ? "ban" : "off", t + (k === "attacked" ? "" : ": " + String(f[k]).slice(0, 40)))}</span>`);
				if (f.learning) got.push(`<span class="note" title="Nothing is held against a mailbox until it has signed in a few times over a few days">still learning this mailbox (${esc(f.learning)})</span>`);
				return got.length ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px">${got.join("")}</div>` : "";
			};
			const link = (k, v, text) => v ? `<a href="#events/${esc(encodeURIComponent(go({ [k]: v })))}">${esc(text || v)}</a>` : "";
			// the enrolled device it came from (Devices): sure, or probably (a managed device at that address)
			const devName = (v) => v.DEVICE ? `${v.DEVICE.NAME}${v.DEVICE.NUMBER ? " (#" + v.DEVICE.NUMBER + ")" : ""}${v.DEVICE.HOW === "probably" ? ", probably" : ""}` : "";
			const devLine = (v, plain) => !v.DEVICE ? "" : plain ? `<br><span class="note">Device: ${esc(devName(v))}</span>`
				: `<br><span class="note" title="${v.DEVICE.HOW === "probably" ? "A managed device of this account was last at this address and runs the system this browser names" : "A browser or record this device is known by"}">Device: <a href="#mdm/d/${esc(v.DEVICE.ID)}">${esc(v.DEVICE.NAME)}${v.DEVICE.NUMBER ? " (#" + esc(v.DEVICE.NUMBER) + ")" : ""}</a>${v.DEVICE.HOW === "probably" ? ", probably" : ""}</span>`;
			const rowsOf = (list) => list.map((e) => `<tr><td class="when">${esc(stamp(e.TS))}${e.COUNT > 1 ? `<br><span class="note">${plural(e.COUNT, "time", "times")}, until ${esc(stamp(e.LAST))}</span>` : ""}</td>
				<td>${tone(e)}<br><span class="note">${esc(SRC[e.SOURCE] || e.SOURCE)}</span></td>
				<td>${e.MAILBOX ? link("mailbox", e.MAILBOX) : esc(e.ACCOUNT)}${e.MAILBOX && e.ACCOUNT ? `<br><span class="note">${esc(e.ACCOUNT)}</span>` : ""}${devLine(e)}</td>
				<td class="mono">${e.IP ? `${link("ip", e.IP)}${d.ALL === "yes" ? ` <a class="note" href="#address/${encodeURIComponent(e.IP)}" title="Everything known about this address">look up</a>` : ""}` : ""}${e.COUNTRY ? `<br><span class="note">${esc(e.COUNTRY)}</span>` : ""}</td>
				<td>${e.ACTOR ? `<b>${esc(e.ACTOR)}</b>: ` : ""}${esc(e.DETAIL)}${e.AGENT ? `<br><span class="note">${esc(e.AGENT.slice(0, 120))}</span>` : ""}${flags(e.FLAGS)}</td></tr>`).join("");
			const rows = rowsOf(d.EVENTS);
			// one mailbox: where it usually signs in from, and (with the permission) allowing a place ahead of a trip
			const P = d.PLACES, PK = { country: "Countries", region: "Regions", network: "Networks", client: "Clients" };
			const placeBox = !P ? "" : block(`<h2>Usual places of ${esc(P.MAILBOX)}</h2><p>${P.LEARNING === "yes" ? `still learning: ${plural(P.SIGNINS, "sign-in", "sign-ins")} so far (needs ${P.LEARN_SIGNINS} over ${P.LEARN_DAYS} days)` : `${plural(P.SIGNINS, "sign-in", "sign-ins")} since ${esc(stamp(P.FIRST))}`}</p>`,
				`<div class="body">${can("mailbox_act") ? `<p style="margin:0 0 12px"><a class="btn" href="#mailbox/${encodeURIComponent(P.MAILBOX)}">Act on this mailbox…</a> <span class="note">End its sessions, hold it, or ask for a new password.</span></p>` : ""}${Object.keys(PK).map((k) => P.PLACES[k].length ? `<h3 class="sub-h">${PK[k]}</h3><ul class="plain-list">${P.PLACES[k].map((r) => `<li><b>${esc(r.LABEL || r.VALUE)}</b> <span class="note">${r.HOW === "allowed" ? `allowed${r.ACTOR ? " by " + esc(r.ACTOR) : ""}${r.COUNT ? ", " + plural(r.COUNT, "sign-in", "sign-ins") : ""}` : `${plural(r.COUNT, "sign-in", "sign-ins")}, last ${esc(stamp(r.LAST))}`}${r.UNTIL ? (r.ENDED === "yes" ? `, <b>ended</b> ${esc(stamp(r.UNTIL))}, news again` : `, until ${esc(stamp(r.UNTIL))}`) : ""}</span>${d.CAN_CHANGE === "yes" ? ` <button class="btn" data-forget="${esc(k)}" data-value="${esc(r.VALUE)}" title="A sign-in from here is news again">Forget</button>` : ""}</li>`).join("")}</ul>` : "").join("") || `<p class="note">No sign-in from a real address yet.</p>`}
				${d.CAN_CHANGE === "yes" ? `<form class="field" id="ev-allow" style="margin-top:12px"><label class="sr" for="ev-allow-country">Country to allow</label><input id="ev-allow-country" maxlength="2" placeholder="PT" style="max-width:70px;text-transform:uppercase" autocomplete="off"><label class="sr" for="ev-allow-days">For how long</label><select id="ev-allow-days" class="btn"><option value="7">for 7 days</option><option value="14" selected>for 14 days</option><option value="30">for 30 days</option><option value="90">for 90 days</option><option value="">for good</option></select><button class="btn">Allow a country</button><span class="note">for an owner about to travel: a sign-in from there isn't news until then, and is again afterwards</span></form>` : ""}</div>`);
			const more = d.EVENTS.length >= 300 ? `<p class="rp-noprint" style="margin:12px"><a class="btn" href="#events/${esc(encodeURIComponent(go({ before: d.EVENTS[d.EVENTS.length - 1].ID })))}">Older</a></p>` : "";
			// the paper trail: how far the log is sealed, and what the last check found
			const T = d.TRAIL || {};
			const sealed = !T.SEALED ? pill("off", "off", "Not sealed yet") : (T.PROBLEMS || []).length ? pill("bad", "ban", `${plural(T.PROBLEMS.length, "problem", "problems")} in the seals`) : pill("good", "ok", "Every seal fits");
			const sealText = T.SEALED ? `Sealed through ${esc(T.LAST)} (${plural(T.SEALED, "day", "days")}${T.SIG_ALG ? ", signed " + esc(T.SIG_ALG) : ""})${T.CHECKED ? `, last checked ${esc(stamp(T.CHECKED))}` : ""}.` : "The finished days are sealed each night.";
			// what is shown, in words (the saved filter's default name, and the printed report's heading)
			const DAYS = { 1: "the last day", 7: "the last 7 days", 30: "the last 30 days", 90: "the last 90 days", 400: "everything kept" };
			const words = () => [q.get("account") && `account ${q.get("account")}`, q.get("mailbox") && q.get("mailbox"), q.get("ip") && `address ${q.get("ip")}`,
				q.get("kind") && (KIND[q.get("kind")] || q.get("kind")).toLowerCase(), q.get("source") && (SRC[q.get("source")] || q.get("source")), q.get("text") && `"${q.get("text")}"`,
				q.get("unusual") === "1" && "unusual sign-ins"].filter(Boolean).join(", ") || "everything";
			const period = DAYS[q.get("days")] || `the last ${q.get("days")} days`;
			const label = (() => { const w = words(); return w.charAt(0).toUpperCase() + w.slice(1) + ", " + period; })();
			const current = (() => { const n = new URLSearchParams(q); n.delete("before"); return n.toString(); })();
			const F = d.FILTERS || [], here = F.find((f) => f.QUERY === current);
			const tools = `<div class="rp-noprint" id="ev-tools" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0 0">
				${F.length ? `<label class="sr" for="ev-saved">Saved filters</label><select id="ev-saved" class="btn"><option value="">Saved filters (${F.length})</option>${F.map((f) => `<option value="${esc(f.QUERY)}"${f === here ? " selected" : ""}>${esc(f.NAME)}</option>`).join("")}</select>` : ""}
				${here ? `<button class="btn" id="ev-forget" data-name="${esc(here.NAME)}">Delete this saved filter</button>` : `<form class="field" id="ev-save" style="gap:6px"><label class="sr" for="ev-save-name">Name for this filter</label><input id="ev-save-name" maxlength="60" placeholder="Name for this filter" value="${esc(label.slice(0, 60))}" style="max-width:220px"><button class="btn">Save filter</button></form>`}
				<span style="flex:1"></span>
				<button class="btn" id="ev-csv" title="Up to 5,000 events, as a spreadsheet">Export CSV</button>
				<button class="btn" id="ev-print" title="Up to 5,000 events, with the seal's state: print, or save as PDF">Print or save as PDF</button></div>`;
			// each account's events in the period: the way into one account's trail
			const A = d.ACCOUNTS;
			const accBox = A && (d.ALL === "yes" ? A.length : A.length > 1) ? block(`<h2>By account</h2><p>${esc(period)}: open one for its own trail</p>`,
				`<div class="body flush"><div class="scroll"><table><thead><tr><th>Account</th><th class="num">Events</th><th class="num">Sign-ins</th><th class="num">Wrong passwords</th><th class="num">Mailboxes</th><th>Last</th></tr></thead><tbody>${A.slice(0, 50).map((r) => `<tr><td><a href="#events/${esc(encodeURIComponent(go({ account: r.ACCOUNT })))}"><b>${esc(r.ACCOUNT)}</b></a></td><td class="num">${num(r.EVENTS)}</td><td class="num">${num(r.SIGNINS)}</td><td class="num">${r.FAILED ? `<a href="#events/${esc(encodeURIComponent(go({ account: r.ACCOUNT, kind: "signin_failed" })))}">${num(r.FAILED)}</a>` : "0"}</td><td class="num">${num(r.MAILBOXES)}</td><td class="when">${esc(stamp(r.LAST))}</td></tr>`).join("")}</tbody></table></div></div>`) : "";
			const table = (list) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>What</th><th>Mailbox or account</th><th>Address</th><th>Details</th></tr></thead><tbody>${list}</tbody></table></div></div>`;
			main.querySelector(".grid").outerHTML = `<div class="rp-noprint" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px">${sealed}<span class="note">${sealText}</span><span id="ev-live"></span></div>` + tools
				+ (placeBox ? `<div class="grid rp-noprint">${placeBox}</div>` : "") + `<div class="grid" id="ev-list"></div>` + (accBox ? `<div class="grid rp-noprint">${accBox}</div>` : "");
			$("#ev-list").innerHTML = block(`<h2>${q.get("account") ? `Trail of ${esc(q.get("account"))}` : "Events"}</h2><p>${d.EVENTS.length >= 300 ? "the newest 300" : plural(d.EVENTS.length, "event", "events")}${d.ALL === "yes" ? "" : ", of your own mail and panel account"}</p>`,
				d.EVENTS.length ? table(rows) + more
					: `<p class="empty"><b>Nothing found.</b>Try a longer period or fewer filters. The log is filled every 5 minutes.</p>`);
			// live (v-change-sys-live): told there is news, the newest page asks for its rows again and
			// shows them in place; an older page ("Older") stays as it is
			if (!q.get("before")) {
				let due = 0, busy = false, shown = d.EVENTS.length ? d.EVENTS[0].ID : 0;
				const fresh = async () => {
					if (mine !== state.token) return live.stop();
					if (busy) { due = 1; return; }
					busy = true;
					try {
						const x = await get("events", q.toString());
						if (mine !== state.token || !$("#ev-list")) return;
						d.EVENTS = x.EVENTS;
						const top = x.EVENTS.length ? x.EVENTS[0].ID : 0;
						const head = `<h2>${q.get("account") ? `Trail of ${esc(q.get("account"))}` : "Events"}</h2><p>${x.EVENTS.length >= 300 ? "the newest 300" : plural(x.EVENTS.length, "event", "events")}${d.ALL === "yes" ? "" : ", of your own mail and panel account"}</p>`;
						$("#ev-list").innerHTML = block(head, x.EVENTS.length ? table(rowsOf(x.EVENTS)) + (x.EVENTS.length >= 300 ? `<p class="rp-noprint" style="margin:12px"><a class="btn" href="#events/${esc(encodeURIComponent(go({ before: x.EVENTS[x.EVENTS.length - 1].ID })))}">Older</a></p>` : "")
							: `<p class="empty"><b>Nothing found.</b>Try a longer period or fewer filters.</p>`);
						if (top !== shown) { shown = top; const first = $("#ev-list tbody tr"); if (first) first.animate([{ background: "color-mix(in srgb, currentColor 14%, transparent)" }, { background: "transparent" }], 1800); }
					} catch (e) { /* asked again at the next news */ } finally {
						busy = false;
						if (due) { due = 0; setTimeout(fresh, 1500); }
					}
				};
				let soon = 0;
				live.watch("events:", () => { clearTimeout(soon); soon = setTimeout(fresh, 400); }, (s) => {
					const el = $("#ev-live");
					if (mine !== state.token || !el) return;
					el.innerHTML = s === "on" ? `<span title="New sign-ins and events show here by themselves, within seconds">${pill("good", "ok", "Live")}</span>`
						: s === "wait" ? `<span title="Connecting again; meanwhile, load the page again to see what is new">${pill("off", "off", "Live: connecting")}</span>` : "";
				});
			} else { live.stop(); }
			if ($("#ev-saved")) $("#ev-saved").onchange = (e) => { if (e.target.value) location.hash = "#events/" + encodeURIComponent(e.target.value); };
			if ($("#ev-save")) $("#ev-save").onsubmit = async (e) => { e.preventDefault(); if (await act({ action: "events-filter", what: "add", name: $("#ev-save-name").value.trim(), query: current })) route(); };
			if ($("#ev-forget")) $("#ev-forget").onclick = async (e) => { if (await act({ action: "events-filter", what: "delete", name: e.target.dataset.name })) route(); };
			// the export: up to 5,000 events with the same filter (reading them is recorded like any other)
			const fetchAll = async (b) => {
				b.disabled = true;
				try { const x = new URLSearchParams(current); x.set("export", "1"); return await get("events", x.toString()); }
				catch (err) { say(err.message, true); return null; } finally { b.disabled = false; }
			};
			$("#ev-csv").onclick = async (e) => {
				const x = await fetchAll(e.target);
				if (!x) return;
				const cell = (v) => { const t = String(v == null ? "" : v); return '"' + (/^[=+\-@]/.test(t) ? "'" + t : t).replace(/"/g, '""') + '"'; };
				const utc = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ") : "");
				const lines = [["Event ID", "When (UTC)", "Last (UTC)", "Times", "What", "Where", "Account", "Mailbox", "Who", "Address", "Country", "Client", "Details", "Unusual", "Device"]]
					.concat(x.EVENTS.map((v) => [v.ID, utc(v.TS), utc(v.LAST), v.COUNT, KIND[v.KIND] || v.KIND, SRC[v.SOURCE] || v.SOURCE, v.ACCOUNT, v.MAILBOX, v.ACTOR, v.IP, v.COUNTRY, v.AGENT, v.DETAIL, Object.keys(v.FLAGS || {}).join(" "), devName(v)]));
				const a = document.createElement("a");
				a.href = URL.createObjectURL(new Blob(["\ufeff" + lines.map((l) => l.map(cell).join(",")).join("\r\n")], { type: "text/csv" }));
				a.download = `events-${(q.get("account") || q.get("mailbox") || "all").replace(/[^A-Za-z0-9.@_-]+/g, "_")}-${new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10)}.csv`;
				a.click();
				setTimeout(() => URL.revokeObjectURL(a.href), 1000);
				say(`${plural(x.EVENTS.length, "event", "events")} exported${x.EVENTS.length >= x.LIMIT ? " (the newest " + num(x.LIMIT) + ": narrow the filter for older ones)" : ""}.`);
			};
			$("#ev-print").onclick = async (e) => {
				const x = await fetchAll(e.target);
				if (!x || mine !== state.token) return;
				$("#ev-printhead").innerHTML = `<h1 style="font-size:1.3rem;margin:0 0 4px">Security event log of ${esc(x.HOST || "the server")}</h1>
					<p style="margin:0">${esc(label)}: ${plural(x.EVENTS.length, "event", "events")}${x.EVENTS.length >= x.LIMIT ? " (the newest " + num(x.LIMIT) + ")" : ""}. Printed ${esc(stamp(Math.floor(Date.now() / 1000)))} by ${esc(x.ME)}.</p>
					<p style="margin:0">${(x.TRAIL || {}).SEALED ? `${esc(sealText)} ${(x.TRAIL.PROBLEMS || []).length ? `<b>The last check found ${plural(x.TRAIL.PROBLEMS.length, "problem", "problems")}.</b>` : "The last check found every sealed day as it was sealed."} Events of today are not sealed yet.` : "The log was not sealed yet."} Each event's ID matches the seals (v-check-events-trail).</p>`;
				$("#ev-list").innerHTML = block(`<h2>${q.get("account") ? `Trail of ${esc(q.get("account"))}` : "Events"}</h2>`, x.EVENTS.length ? table(x.EVENTS.map((v) => `<tr><td class="when">${esc(stamp(v.TS))}${v.COUNT > 1 ? `<br><span class="note">${plural(v.COUNT, "time", "times")}</span>` : ""}<br><span class="note">#${v.ID}</span></td><td>${tone(v)}<br><span class="note">${esc(SRC[v.SOURCE] || v.SOURCE)}</span></td><td>${esc(v.MAILBOX || v.ACCOUNT)}${v.MAILBOX && v.ACCOUNT ? `<br><span class="note">${esc(v.ACCOUNT)}</span>` : ""}${devLine(v, true)}</td><td class="mono">${esc(v.IP)}${v.COUNTRY ? `<br><span class="note">${esc(v.COUNTRY)}</span>` : ""}</td><td>${v.ACTOR ? `<b>${esc(v.ACTOR)}</b>: ` : ""}${esc(v.DETAIL)}${v.AGENT ? `<br><span class="note">${esc(v.AGENT.slice(0, 120))}</span>` : ""}</td></tr>`).join("")) : `<p class="empty"><b>Nothing found.</b></p>`);
				window.addEventListener("afterprint", () => { if (mine === state.token) route(); }, { once: true });
				window.print();
			};
			if (P && d.CAN_CHANGE === "yes") {
				main.onclick = async (e) => {
					const b = e.target.closest("[data-forget]");
					if (!b) return;
					b.disabled = true;
					if (await act({ action: "place-set", mailbox: P.MAILBOX, what: "forget", kind: b.dataset.forget, value: b.dataset.value })) route(); else b.disabled = false;
				};
				const f = $("#ev-allow");
				if (f) f.onsubmit = async (e) => {
					e.preventDefault();
					const v = $("#ev-allow-country").value.trim().toUpperCase();
					if (!/^[A-Z]{2}$/.test(v)) { say("Type the country's two-letter code, like PT or US.", true); return; }
					refocus = "#ev-allow-country";
					if (await act({ action: "place-set", mailbox: P.MAILBOX, what: "allow", kind: "country", value: v, days: $("#ev-allow-days").value })) route();
				};
			}
		},

		async mfa() {
			const mine = state.token;
			main.innerHTML = block("<h2>Authenticators</h2>", wait());
			const d = await get("mfa");
			if (mine !== state.token) return;
			const reset = d.CAN_RESET === "yes", lift = d.CAN_LIFT === "yes", root = d.ROOT === "yes";
			const waiting = d.RESETS.filter((r) => r.STATE === "waiting"), past = d.RESETS.filter((r) => r.STATE !== "waiting");
			const CHECK = { callback: "Called back the phone number on file", email: "Code sent to their personal email", "questions+callback": "Security questions, and called back", "questions+email": "Security questions, and the emailed code" };
			const left = (ts) => { const h = Math.max(0, (ts - Date.now() / 1000) / 3600); return h >= 1 ? plural(Math.round(h), "hour", "hours") : plural(Math.max(1, Math.round(h * 60)), "minute", "minutes"); };
			// lifting a wait: only the checks this mailbox has the contacts for; questions never alone
			const liftForm = (r) => {
				if (!lift) return "";
				if (r.TWO_PERSON === "on" && r.BY === d.ME && !root) return `<p class="note" style="margin:8px 0 0">You asked for this reset, and ${esc(r.ACCOUNT)} keeps the two-person rule: someone else with “Lift reset wait” lifts it.</p>`;
				const ways = Object.keys(CHECK).filter((k) => (!k.includes("callback") || r.HAS_PHONE === "yes") && (!k.includes("email") || r.HAS_EMAIL === "yes") && (!k.includes("questions") || r.QUESTIONS.length >= 2));
				if (!ways.length) return `<p class="note" style="margin:8px 0 0">The owner has no phone number or personal email on file, so there is nothing to check them against: the reset takes effect when the wait is over.</p>`;
				return `<details class="numbers" style="margin-top:8px"><summary>Lift the wait…</summary><form class="mfa-lift" data-id="${r.ID}" data-box="${esc(r.MAILBOX)}" style="display:grid;gap:10px;max-width:560px">
					<p class="note" style="margin:0">Only after you checked that it is the owner asking. They are told, and your name, the check and the reason are recorded.</p>
					<label>How did you check?<br><select name="check" class="btn">${ways.map((k) => `<option value="${k}">${esc(CHECK[k])}</option>`).join("")}</select></label>
					<div data-part="email" hidden><button type="button" class="btn" data-send-code>Send the owner a code</button> <label class="sr" for="mfa-code-${r.ID}">The code they read back</label><input id="mfa-code-${r.ID}" name="code" inputmode="numeric" autocomplete="off" maxlength="7" placeholder="The code they read back" style="width:210px"></div>
					<div data-part="questions" hidden style="display:grid;gap:8px">${r.QUESTIONS.map((q, i) => `<label>${esc(q)}<br><input name="answer" data-i="${i}" autocomplete="off" maxlength="200" style="width:min(360px,100%)"></label>`).join("")}</div>
					<label>Why is the wait lifted?<br><input name="reason" required minlength="5" maxlength="300" placeholder="Owner on the phone, leaves on a trip tomorrow" style="width:100%"></label>
					<p style="margin:0"><button class="btn danger">Lift the wait and reset now</button></p></form></details>`;
			};
			const waitBox = waiting.length ? `<div class="body"><ul class="plain-list" style="list-style:none;padding:0">${waiting.map((r) => `<li style="max-width:none;padding:10px 0;border-top:1px solid var(--line, var(--sunk))">
				<b>${esc(r.MAILBOX)}</b> <span class="note">${esc(r.ACCOUNT)}</span> ${pill("warn", "off", "takes effect in " + left(r.DUE))}
				<br><span class="note">Asked by <b>${esc(r.BY)}</b> on ${esc(stamp(r.REQUESTED))}: ${esc(r.REASON)}</span>
				${reset ? `<br><button class="btn" data-stop="${r.ID}" style="margin-top:8px">Stop this reset</button>` : ""}${liftForm(r)}</li>`).join("")}</ul></div>`
				: `<p class="empty"><b>No reset is waiting.</b>A reset asked for below waits ${plural(d.RESET_DELAY_HOURS, "hour", "hours")} before it takes effect, so an owner who did not ask for it can stop it.</p>`;
			const hasWait = new Set(waiting.map((r) => r.MAILBOX));
			const boxRow = (m) => `<tr><td>${boxLink(m.MAILBOX)}<br><span class="note">${esc(m.ACCOUNT)}</span></td>
				<td>${m.AUTHENTICATOR === "on" ? pill("good", "ok", "On") : pill("off", "off", "Not set up")}${m.SINCE ? `<br><span class="note">since ${esc(stamp(m.SINCE))}</span>` : ""}${m.PAUSED_UNTIL ? `<br><span class="note">codes paused until ${esc(stamp(m.PAUSED_UNTIL))}</span>` : ""}</td>
				<td>${m.EMAIL ? `<span class="mono">${esc(m.EMAIL)}</span>` : `<span class="note">none</span>`}${m.PHONE ? `<br><span class="mono">phone ${esc(m.PHONE)}</span>` : ""}${m.QUESTIONS.length ? `<br><span class="note">${plural(m.QUESTIONS.length, "question", "questions")}</span>` : ""}</td>
				<td>${m.TRUSTED ? `${plural(m.TRUSTED, "device", "devices")}${reset ? ` <button class="btn" data-forget-trust="${esc(m.MAILBOX)}" title="The next sign-in from a new address asks for a code again">Forget</button>` : ""}` : `<span class="note">none</span>`}</td>
				<td>${hasWait.has(m.MAILBOX) ? pill("warn", "off", "Reset waiting") : reset && m.AUTHENTICATOR === "on" ? `<details class="numbers"><summary>Reset…</summary><form class="mfa-reset field" data-box="${esc(m.MAILBOX)}"><label class="sr" for="mfa-why-${esc(m.MAILBOX)}">Why</label><input id="mfa-why-${esc(m.MAILBOX)}" class="text" name="reason" required minlength="5" maxlength="300" placeholder="Owner called: new phone" style="width:min(300px,100%)"><button class="btn danger">Ask for the reset</button></form></details>` : ""}</td></tr>`;
			const on = d.MAILBOXES.filter((m) => m.AUTHENTICATOR === "on").length;
			// neither an app nor a personal email: a held sign-in can't be put to the owner
			const bare = (m) => m.AUTHENTICATOR !== "on" && !m.EMAIL;
			const exposed = d.MAILBOXES.filter((m) => bare(m) && m.LAST_SIGNIN > 0).length;
			// the list: a few at a time, narrowed by name, organization and state
			const PAGE = 10;
			const KINDS = [["all", "All mailboxes", () => true], ["on", "App on", (m) => m.AUTHENTICATOR === "on"], ["off", "Not set up", (m) => m.AUTHENTICATOR !== "on"],
				["waiting", "Reset waiting", (m) => hasWait.has(m.MAILBOX)], ["unreachable", "App on, no contact on file", (m) => m.AUTHENTICATOR === "on" && !m.EMAIL && !m.PHONE],
				["exposed", "Signs in, nothing to ask with", (m) => bare(m) && m.LAST_SIGNIN > 0], ["nothing", "Nothing to ask with", bare]];
			const orgs = [...new Set(d.MAILBOXES.map((m) => m.ACCOUNT))].sort();
			const boxTable = d.MAILBOXES.length ? `<div class="body"><div class="field" id="mfa-filters"><label class="sr" for="mfa-find">Find a mailbox</label><input id="mfa-find" class="text" type="search" placeholder="Find a mailbox" autocomplete="off">
				<label class="sr" for="mfa-kind">Show</label><select id="mfa-kind">${KINDS.map(([k, name, f]) => `<option value="${k}">${esc(name)} (${num(d.MAILBOXES.filter(f).length)})</option>`).join("")}</select>
				${orgs.length > 1 ? `<label class="sr" for="mfa-org">Organization</label><select id="mfa-org"><option value="">Every organization</option>${orgs.map((o) => `<option value="${esc(o)}">${esc(o)} (${num(d.MAILBOXES.filter((m) => m.ACCOUNT === o).length)})</option>`).join("")}</select>` : ""}</div></div>
				<div class="body flush"><div class="scroll"><table id="mfa-boxes"><thead><tr><th>Mailbox</th><th>Authenticator app</th><th>Contacts on file</th><th>Trusted devices</th><th></th></tr></thead><tbody></tbody></table></div><p class="more" id="mfa-count" aria-live="polite"></p></div>`
				: `<p class="empty"><b>No mailboxes.</b></p>`;
			const END = { done: ["good", "ok", "Reset"], cancelled: ["off", "off", "Stopped"] };
			const pastBox = past.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Asked</th><th>Mailbox</th><th>Asked by, and why</th><th>How it ended</th></tr></thead><tbody>${past.map((r) => `<tr><td class="when">${esc(stamp(r.REQUESTED))}</td><td>${esc(r.MAILBOX)}<br><span class="note">${esc(r.ACCOUNT)}</span></td><td><b>${esc(r.BY)}</b>: ${esc(r.REASON)}</td>
				<td>${pill(...(END[r.STATE] || ["off", "off", r.STATE]))} <span class="note">${esc(stamp(r.DONE))}${r.STATE === "cancelled" ? `, by ${esc(r.ENDED_BY === "owner" ? "the owner" : r.ENDED_BY)}` : ""}</span>${r.LIFTED_BY ? `<br><span class="note">wait lifted by <b>${esc(r.LIFTED_BY)}</b> (${esc(CHECK[r.LIFTED_CHECK] || r.LIFTED_CHECK)}): ${esc(r.LIFTED_REASON)}</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>No resets yet.</b></p>`;
			// the two-person rule: each organization's own; the main administrator can keep it on for all
			const locked = d.LOCKED === "yes";
			const mayRule = (o) => !locked && (o.ACCOUNT === d.ME || d.CAN_RULES === "yes");
			const rules = `<div class="body"><p class="note" style="margin:0 0 10px">With the rule on, whoever asked for a reset cannot lift its wait themselves: a second person with “Lift reset wait” does. The main administrator is the exception.</p>
				<ul class="traps" id="mfa-rules">${d.ORGS.map((o) => `<li><span class="name">${esc(o.ACCOUNT)}</span><span class="what"></span><span class="state">${o.TWO_PERSON === "on" ? pill("good", "ok", "Two people") : pill("warn", "off", "One person")}</span><span class="do">${mayRule(o) ? `<button class="btn" data-rule="${esc(o.ACCOUNT)}" data-to="${o.TWO_PERSON === "on" ? "off" : "on"}">${o.TWO_PERSON === "on" ? "Allow one person" : "Need two people"}</button>` : ""}</span></li>`).join("")}</ul>
				${locked ? `<p class="note" style="margin:10px 0 0">The main administrator keeps the rule on for every organization.</p>` : ""}
				${root ? `<p style="margin:12px 0 0"><button class="btn" id="mfa-lock" data-to="${locked ? "off" : "on"}">${locked ? "Let each organization choose" : "Keep it on for every organization"}</button></p>` : ""}</div>`;
			main.innerHTML = `<p class="lede">An authenticator app proves a mailbox's owner at a sign-in from a new address. ${plural(on, "mailbox has", "mailboxes have")} one, of ${num(d.MAILBOXES.length)}. Owners set theirs up on their own Security page in webmail; here you help one who lost their phone.</p>
				${exposed ? `<p class="note">${pill("warn", "off", "Nothing to ask with")} ${plural(exposed, "mailbox that signs in has", "mailboxes that sign in have")} neither an app nor a personal email. When a sign-in to one is held, its owner can't be asked: it comes to an administrator. Webmail asks these owners to add one; <button type="button" class="btn" id="mfa-exposed">Show them</button></p>` : ""}
				<div class="grid">${block(`<h2>Resets waiting</h2><p>${waiting.length ? plural(waiting.length, "reset", "resets") : "none"}</p>`, waitBox)}</div>
				<div class="grid">${block(`<h2>Mailboxes</h2><p>${d.EVERY === "yes" ? "every organization's" : "your organization's"}</p>`, boxTable)}</div>
				<div class="grid">${block(`<h2>Two-person rule</h2><p>for lifting a reset's wait</p>`, rules)}</div>
				<div class="grid">${block(`<h2>Earlier resets</h2><p>newest first</p>`, pastBox)}</div>`;
			const find = $("#mfa-find"), kind = $("#mfa-kind"), org = $("#mfa-org");
			let most = PAGE;
			const draw = () => {
				const q = find.value.trim().toLowerCase(), test = KINDS.find((k) => k[0] === kind.value)[2], o = org ? org.value : "";
				const hit = d.MAILBOXES.filter((m) => test(m) && (!o || m.ACCOUNT === o) && (!q || (m.MAILBOX + " " + m.ACCOUNT).toLowerCase().includes(q)));
				const narrowed = q || o || kind.value !== "all";
				$("#mfa-boxes tbody").innerHTML = hit.slice(0, most).map(boxRow).join("") || `<tr><td colspan="5"><span class="note">No mailbox matches.</span></td></tr>`;
				const rest = hit.length - most;
				$("#mfa-count").innerHTML = `<span class="note">${hit.length ? `Showing ${num(Math.min(most, hit.length))} of ${plural(hit.length, "mailbox", "mailboxes")}${narrowed && hit.length < d.MAILBOXES.length ? ` (${num(d.MAILBOXES.length)} in all)` : ""}` : `None of ${plural(d.MAILBOXES.length, "mailbox", "mailboxes")}`}</span>
					${rest > 0 ? ` <button type="button" class="btn" data-mfa-more="${PAGE}">Show ${num(Math.min(PAGE, rest))} more</button>${rest > PAGE ? ` <button type="button" class="btn" data-mfa-more="all">Show all ${num(hit.length)}</button>` : ""}` : ""}
					${narrowed ? ` <button type="button" class="btn" data-mfa-clear>Clear filters</button>` : ""}`;
			};
			if (find && $("#mfa-exposed")) $("#mfa-exposed").onclick = () => { kind.value = "exposed"; if (org) org.value = ""; find.value = ""; most = PAGE; draw(); $("#mfa-boxes").scrollIntoView({ block: "nearest" }); };
			if (find) {
				find.oninput = kind.onchange = () => { most = PAGE; draw(); };
				if (org) org.onchange = find.oninput;
				draw();
			}
			// which parts of a lift form its chosen check needs
			const parts = (f) => {
				const k = f.elements.check.value;
				f.querySelector('[data-part="email"]').hidden = !k.includes("email");
				const qs = f.querySelector('[data-part="questions"]');
				qs.hidden = !k.includes("questions");
				qs.style.display = qs.hidden ? "none" : "grid";
			};
			document.querySelectorAll("form.mfa-lift").forEach(parts);
			main.onchange = (e) => { const f = e.target.closest("form.mfa-lift"); if (f && e.target.name === "check") parts(f); };
			main.onsubmit = async (e) => {
				const f = e.target.closest("form.mfa-reset, form.mfa-lift");
				if (!f) return;
				e.preventDefault();
				const b = f.querySelector("button:not([type=button])");
				if (f.classList.contains("mfa-lift") && !b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = "Yes, lift the wait and reset now"; return; }
				b.disabled = true;
				const ok = f.classList.contains("mfa-reset")
					? await act({ action: "mfa-reset", mailbox: f.dataset.box, reason: f.elements.reason.value })
					: await act({ action: "mfa-lift", id: f.dataset.id, check: f.elements.check.value, reason: f.elements.reason.value,
						code: f.elements.check.value.includes("email") ? f.elements.code.value : "",
						answers: JSON.stringify(f.elements.check.value.includes("questions") ? [...f.querySelectorAll('[name="answer"]')].map((i) => i.value) : []) });
				if (ok) route(); else { b.disabled = false; b.classList.remove("sure"); }
			};
			main.onclick = async (e) => {
				const b = e.target.closest("[data-stop], [data-forget-trust], [data-send-code], [data-rule], #mfa-lock, [data-mfa-more], [data-mfa-clear]");
				if (!b) return;
				if (b.dataset.mfaMore) { most = b.dataset.mfaMore === "all" ? Infinity : most + PAGE; draw(); return; }
				if (b.dataset.mfaClear !== undefined) { find.value = ""; kind.value = "all"; if (org) org.value = ""; most = PAGE; draw(); find.focus(); return; }
				if (b.dataset.sendCode !== undefined) {
					b.disabled = true;
					await act({ action: "mfa-identity-code", mailbox: b.closest("form").dataset.box });
					setTimeout(() => { b.disabled = false; }, 30000);
					return;
				}
				if ((b.dataset.stop || b.dataset.forgetTrust || b.id === "mfa-lock" || b.dataset.to === "off") && !b.classList.contains("sure")) {
					b.classList.add("sure", "danger");
					b.dataset.was = b.textContent;
					b.textContent = "Yes, " + b.textContent.charAt(0).toLowerCase() + b.textContent.slice(1);
					return;
				}
				b.disabled = true;
				const ok = b.dataset.stop ? await act({ action: "mfa-reset-stop", id: b.dataset.stop })
					: b.dataset.forgetTrust ? await act({ action: "mfa-trust-forget", mailbox: b.dataset.forgetTrust })
					: b.id === "mfa-lock" ? await act({ action: "mfa-lock", to: b.dataset.to })
					: await act({ action: "mfa-rule", user: b.dataset.rule, to: b.dataset.to });
				if (ok) route(); else b.disabled = false;
			};
		},
		async holds() {
			const mine = state.token;
			main.innerHTML = block("<h2>Held sign-ins</h2>", wait());
			const d = await get("holds");
			if (mine !== state.token) return;
			const root = d.ROOT === "yes", every = d.EVERY === "yes";
			const open = d.HOLDS.filter((h) => h.STATE === "open"), watched = d.HOLDS.filter((h) => h.STATE === "watched");
			const past = d.HOLDS.filter((h) => h.STATE !== "open" && h.STATE !== "watched");
			const CHECK = { callback: "Called back the phone number on file", email: "Code sent to their personal email", "questions+callback": "Security questions, and called back",
				"questions+email": "Security questions, and the emailed code", in_person: "Saw them in person, or know their voice" };
			const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);
			const from = (h) => `${esc([h.PLACE || h.COUNTRY, h.NETLABEL].filter(Boolean).join(", "))} <span class="mono">${esc(h.IP)}</span>`;
			const input = "padding:8px 11px;border:1px solid var(--field);border-radius:7px;background:var(--surface)";
			const answer = (h) => `<details class="numbers" style="margin-top:8px"><summary>Answer…</summary><form class="hold-answer" data-id="${h.ID}" style="display:grid;gap:10px;max-width:560px">
				<p class="note" style="margin:0">${h.CONTACT === "yes" ? "The owner was sent a notice and can answer it themselves. Answer for them only after you checked with them." : "This mailbox has no authenticator app and no personal email on file, so its owner can't approve this: you can, after you checked with them."} Your name, the check and the reason are recorded, and the owner is told.</p>
				<label>What happened?<br><select name="what" class="btn"><option value="approve">It was the owner: approve</option><option value="block">It was not the owner: block</option><option value="release">End the hold, approve nothing</option></select></label>
				<label data-part="check">How did you check?<br><select name="check" class="btn">${d.CHECKS.filter((k) => CHECK[k]).map((k) => `<option value="${k}">${esc(CHECK[k])}</option>`).join("")}</select></label>
				<p class="note" data-part="block" hidden style="margin:0">Blocking bans that address for ${plural(d.TIMES.hold_ban_days, "day", "days")}, signs the mailbox out everywhere, and lets it sign in only from its usual places until its password is changed.</p>
				<label>Why?<br><input name="reason" required minlength="5" maxlength="300" placeholder="Owner on the phone: at a conference in Bucharest this week" style="${input};width:100%"></label>
				<p style="margin:0"><button class="btn">Save the answer</button></p></form></details>`;
			const openBox = open.length ? `<div class="body"><ul class="plain-list" style="list-style:none;padding:0">${open.map((h) => `<li style="max-width:none;padding:10px 0;border-top:1px solid var(--line, var(--sunk))">
				<b>${boxLink(h.MAILBOX)}</b> <span class="note">${esc(h.ACCOUNT)}</span> ${h.LEVEL === "mailbox" ? pill("bad", "ban", "Mailbox held") : pill("warn", "off", "Sign-in held")} ${h.CONTACT === "yes" ? "" : pill("off", "off", "Nothing on file")}
				<br><span class="note">${esc(cap(h.CLIENT))} from ${from(h)}, ${esc(stamp(h.CREATED))}${h.ATTEMPTS > 1 ? `, tried ${num(h.ATTEMPTS)} times, last ${esc(stamp(h.LAST))}` : ""}</span>
				<br><span class="note">Why: ${esc(h.WHY)}. Told: ${esc(h.TOLD.join(", ") || "nobody yet")}.</span>${answer(h)}</li>`).join("")}</ul></div>`
				: `<p class="empty"><b>Nothing is held.</b>A sign-in with the right password from a place its mailbox never used waits here until its owner, or you, says whose it was.</p>`;
			const lockedBox = d.LOCKED.length ? `<div class="body"><ul class="plain-list" style="list-style:none;padding:0">${d.LOCKED.map((m) => `<li style="max-width:none;padding:10px 0;border-top:1px solid var(--line, var(--sunk))">
				<b>${boxLink(m.MAILBOX)}</b> <span class="note">${esc(m.ACCOUNT)}</span> ${pill("warn", "off", "Usual places only")}<br><span class="note">Since ${esc(stamp(m.SINCE))}: ${m.BY === "staff" ? "staff asked for a new password" : "a sign-in was reported as not the owner's"}. It ends by itself when the password is changed.</span>
				<details class="numbers" style="margin-top:8px"><summary>Let it out without a new password…</summary><form class="hold-unlock field" data-box="${esc(m.MAILBOX)}"><label class="sr" for="hold-why-${esc(m.MAILBOX)}">Why</label><input id="hold-why-${esc(m.MAILBOX)}" class="text" name="reason" required minlength="5" maxlength="300" placeholder="Reported by mistake: owner confirmed" style="width:min(340px,100%)"><button class="btn danger">Let it out</button></form></details></li>`).join("")}</ul></div>`
				: `<p class="empty"><b>No mailbox is waiting for a new password.</b></p>`;
			const staffHeld = d.STAFF_HOLDS || [];
			const staffBox = `<div class="body"><ul class="plain-list" style="list-style:none;padding:0">${staffHeld.map((m) => `<li style="max-width:none;padding:10px 0;border-top:1px solid var(--line, var(--sunk))">
				<b>${boxLink(m.MAILBOX)}</b> <span class="note">${esc(m.ACCOUNT)}</span> ${pill("bad", "ban", "Held by staff")}<br><span class="note">Since ${esc(stamp(m.SINCE))}, by ${esc(m.BY || "root")}: ${esc(m.REASON)}</span>
				<br><span class="note">${m.TRIES ? `${plural(m.TRIES, "sign-in was", "sign-ins were")} refused since, the last ${esc(stamp(m.LAST))}.` : "No sign-in was tried since."} Nobody signs in to it until it is released${can("mailbox_act") ? `: <a href="#mailbox/${encodeURIComponent(m.MAILBOX)}">open its panel</a>` : ""}.</span></li>`).join("")}</ul></div>`;
			const watchBox = watched.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Mailbox</th><th>Would have held</th><th>From</th><th>Why</th></tr></thead><tbody>${watched.map((h) => `<tr><td class="when">${esc(stamp(h.CREATED))}</td><td>${esc(h.MAILBOX)}<br><span class="note">${esc(h.ACCOUNT)}</span></td>
				<td>${h.LEVEL === "mailbox" ? "The mailbox" : "The sign-in"}<br><span class="note">${esc(h.CLIENT)}${h.ATTEMPTS > 1 ? `, ${num(h.ATTEMPTS)} times` : ""}</span></td><td>${from(h)}</td><td>${esc(cap(h.WHY))}</td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>Nothing would have been held.</b>While holds only watch, a sign-in they would have stopped is let in and listed here, so you can see what turning them on would do.</p>`;
			const BAN = { banned: ["bad", "ban", "Banned"], would: ["off", "off", "Would be banned"], lifted: ["good", "ok", "Lifted"], ended: ["off", "off", "Over"] };
			const now = Date.now() / 1000;
			const banBox = d.BANS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Address</th><th>Guessing at</th><th>Ban</th><th></th></tr></thead><tbody>${d.BANS.map((b) => { const st = b.STATE === "banned" && b.UNTIL <= now ? "ended" : b.STATE; return `<tr><td class="when">${esc(stamp(b.TS))}</td><td class="mono">${esc(b.IP)}</td>
				<td>${esc(b.MAILBOX)}${b.ACCOUNT ? `<br><span class="note">${esc(b.ACCOUNT)}</span>` : `<br><span class="note">no such mailbox</span>`}</td>
				<td>${pill(...(BAN[st] || ["off", "off", st]))}${st === "banned" ? ` <span class="note">until ${esc(stamp(b.UNTIL))}</span>` : st === "lifted" && b.LIFTED_BY ? ` <span class="note">by ${esc(b.LIFTED_BY)}</span>` : ""}</td>
				<td>${st === "banned" ? `<button class="btn" data-ban-lift="${esc(b.IP)}">Lift</button>` : ""}</td></tr>`; }).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>No spread-out guessing.</b>${num(d.TIMES.guess_fails)} wrong passwords for one mailbox from ${num(d.TIMES.guess_addresses)} or more addresses within ${plural(d.TIMES.guess_hours, "hour", "hours")} bans every one of those addresses for ${plural(d.TIMES.hold_ban_days, "day", "days")}.</p>`;
			const END = { approved: ["good", "ok", "Approved"], blocked: ["bad", "ban", "Blocked"], released: ["off", "off", "Released"], lapsed: ["off", "off", "Lapsed"], noted: ["off", "off", "Let in, noted"] };
			const pastBox = past.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Mailbox</th><th>From</th><th>Why</th><th>How it ended</th></tr></thead><tbody>${past.slice(0, 200).map((h) => `<tr><td class="when">${esc(stamp(h.CREATED))}</td><td>${esc(h.MAILBOX)}<br><span class="note">${esc(h.ACCOUNT)}</span></td>
				<td>${from(h)}<br><span class="note">${esc(h.CLIENT)}</span></td><td>${esc(cap(h.WHY))}</td>
				<td>${pill(...(END[h.STATE] || ["off", "off", h.STATE]))}${h.ENDED ? ` <span class="note">${esc(stamp(h.ENDED))}${h.ENDED_BY ? `, by ${esc(h.ENDED_BY === "owner" ? "the owner" : h.ENDED_BY)}` : ""}</span>` : ""}${h.REASON ? `<br><span class="note">${h.CHECK ? esc(CHECK[h.CHECK] || h.CHECK) + ": " : ""}${esc(h.REASON)}</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>No earlier holds.</b></p>`;
			// the mode: the server's is the main administrator's; each organization may have its own
			const MODE = { off: "Off", watch: "Watching only", on: "On" };
			const modePill = (m) => m === "on" ? pill("good", "ok", "On") : m === "watch" ? pill("warn", "off", "Watching only") : pill("off", "off", "Off");
			const pick = (who, own, opts) => `<label class="sr" for="hold-mode-${esc(who)}">Holds for ${esc(who === "system" ? "the server" : who)}</label><select id="hold-mode-${esc(who)}" class="btn" data-hold-mode="${esc(who)}">${opts.map(([k, name]) => `<option value="${k}"${k === own ? " selected" : ""}>${esc(name)}</option>`).join("")}</select>`;
			const serverOpts = [["off", "Off"], ["watch", "Watching only"], ["on", "On"]];
			const orgOpts = [["default", `As the server (${MODE[d.MODE] || d.MODE})`], ...serverOpts];
			const modes = `<div class="body"><p class="note" style="margin:0 0 10px">Watching only holds nothing: what would have been held is listed, so you can see what it would do. Off for the server is off for everybody.</p>
				<ul class="traps"><li><span class="name">The server</span><span class="state">${modePill(d.MODE)}</span><span class="do">${root ? pick("system", d.MODE, serverOpts) : ""}</span></li>
				${d.ORGS.map((o) => `<li><span class="name">${esc(o.ACCOUNT)}</span><span class="state">${modePill(o.MODE)}${o.OWN ? "" : ` <span class="note">as the server</span>`}</span><span class="do">${d.MODE !== "off" && (every || o.ACCOUNT === d.ME) ? pick(o.ACCOUNT, o.OWN || "default", orgOpts) : ""}</span></li>`).join("")}</ul></div>`;
			const TIME = { hold_wait_minutes: "Minutes a webmail sign-in from a new country or a VPN has for its code, before the mailbox is held", hold_link_hours: "Hours the two links of a notice work",
				hold_network_days: "Days an approved network stays approved without being used", hold_trip_days: "Days a place approved for a trip stays approved", hold_lapse_days: "Days after which a held sign-in nobody answered is dropped",
				hold_ban_days: "Days an address is banned: after “Not me”, and for spread-out guessing", guess_fails: "Wrong passwords for one mailbox that count as guessing", guess_addresses: "…from at least this many addresses", guess_hours: "…within this many hours" };
			const times = `<div class="body"><ul class="traps">${Object.keys(TIME).filter((k) => k in d.TIMES).map((k) => `<li><span class="name" style="font-weight:400">${esc(TIME[k])}</span><span class="state">${root ? "" : num(d.TIMES[k])}</span>
				<span class="do">${root ? `<form class="hold-time field" data-key="${k}"><label class="sr" for="hold-time-${k}">${esc(TIME[k])}</label><input id="hold-time-${k}" name="value" type="number" inputmode="numeric" min="${d.LIMITS[k][1]}" max="${d.LIMITS[k][2]}" value="${d.TIMES[k]}" style="width:96px"><button class="btn">Save</button></form>` : ""}</span></li>`).join("")}</ul></div>`;
			main.innerHTML = `<p class="lede">A sign-in with the right password from a place its mailbox never used is held until someone says whose it was. ${d.MODE === "on" ? "Holds are on." : d.MODE === "watch" ? "Holds are only watching: nothing is refused yet." : "Holds are off."} ${open.length ? plural(open.length, "sign-in waits", "sign-ins wait") + " for an answer." : ""}</p>
				<div class="grid">${block(`<h2>Waiting for an answer</h2><p>${open.length ? plural(open.length, "sign-in", "sign-ins") : "none"}</p>`, openBox)}</div>
				${staffHeld.length ? `<div class="grid">${block(`<h2>Held by staff</h2><p>${plural(staffHeld.length, "mailbox", "mailboxes")}</p>`, staffBox)}</div>` : ""}
				${d.LOCKED.length ? `<div class="grid">${block(`<h2>Waiting for a new password</h2><p>${plural(d.LOCKED.length, "mailbox", "mailboxes")}</p>`, lockedBox)}</div>` : ""}
				${watched.length || d.MODE === "watch" || d.ORGS.some((o) => o.MODE === "watch") ? `<div class="grid">${block(`<h2>Would have been held</h2><p>while only watching</p>`, watchBox)}</div>` : ""}
				<div class="grid">${block(`<h2>Password guessing from many addresses</h2><p>${d.BANS.length ? plural(d.BANS.length, "address", "addresses") : "none"}</p>`, banBox)}</div>
				<div class="grid">${block(`<h2>Holds on or off</h2><p>${every ? "the server and each organization" : "your organization"}</p>`, modes)}</div>
				<div class="grid">${block(`<h2>Times and limits</h2><p>${root ? "for the whole server" : "set by the main administrator"}</p>`, times)}</div>
				<div class="grid">${block(`<h2>Earlier holds</h2><p>newest first</p>`, pastBox)}</div>`;
			const parts = (f) => {
				const what = f.elements.what.value;
				f.querySelector('[data-part="check"]').hidden = what !== "approve";
				f.querySelector('[data-part="block"]').hidden = what !== "block";
				const b = f.querySelector("button");
				b.classList.toggle("danger", what === "block");
				b.classList.remove("sure");
				b.textContent = what === "approve" ? "Approve the sign-in" : what === "block" ? "Block it" : "Release the hold";
			};
			document.querySelectorAll("form.hold-answer").forEach(parts);
			main.onchange = async (e) => {
				const f = e.target.closest("form.hold-answer");
				if (f && e.target.name === "what") { parts(f); return; }
				const s = e.target.closest("select[data-hold-mode]");
				if (!s) return;
				s.disabled = true;
				refocus = "#" + s.id;
				await act({ action: "hold-mode", user: s.dataset.holdMode, to: s.value });
				route();
			};
			main.onsubmit = async (e) => {
				const f = e.target.closest("form.hold-answer, form.hold-unlock, form.hold-time");
				if (!f) return;
				e.preventDefault();
				const b = f.querySelector("button");
				const sure = f.classList.contains("hold-unlock") || (f.classList.contains("hold-answer") && f.elements.what.value === "block");
				if (sure && !b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = "Yes, " + b.textContent.charAt(0).toLowerCase() + b.textContent.slice(1); return; }
				b.disabled = true;
				const ok = f.classList.contains("hold-answer")
					? await act({ action: "hold-answer", id: f.dataset.id, what: f.elements.what.value, check: f.elements.what.value === "approve" ? f.elements.check.value : "", reason: f.elements.reason.value })
					: f.classList.contains("hold-unlock") ? await act({ action: "hold-unlock", mailbox: f.dataset.box, reason: f.elements.reason.value })
					: await act({ action: "hold-time", key: f.dataset.key, value: f.elements.value.value });
				if (ok) route(); else { b.disabled = false; b.classList.remove("sure"); }
			};
			main.onclick = async (e) => {
				const b = e.target.closest("[data-ban-lift]");
				if (!b) return;
				if (!b.classList.contains("sure")) { b.classList.add("sure", "danger"); b.textContent = "Yes, lift the ban"; return; }
				b.disabled = true;
				if (await act({ action: "hold-ban-lift", ip: b.dataset.banLift })) route(); else b.disabled = false;
			};
		},
		async mailbox(arg) {
			const mine = state.token;
			const box = String(arg || "").trim().toLowerCase();
			if (!box) {
				main.innerHTML = `<p class="empty"><b>No mailbox picked.</b>Open one by its name in Held sign-ins, Sign-ins and events or Authenticators.</p>`;
				return;
			}
			main.innerHTML = block(`<h2>${esc(box)}</h2>`, wait());
			const d = await get("mailbox", box);
			if (mine !== state.token) return;
			const held = d.HELD === "yes", asked = d.ASKED === "yes", locked = d.LOCKED === "yes";
			const input = "padding:8px 11px;border:1px solid var(--field);border-radius:7px;background:var(--surface)";
			/* what can be done now: [key, name, what it does, an example reason] */
			const DO = [
				["end", "End its sessions", "Signs the mailbox out everywhere: every webmail session, mail app and calendar app. The password stays the same, so whoever has it signs in again.", "Their phone was lost at the airport"],
				!held && ["hold", "Hold the mailbox", "Nobody signs in to it, from anywhere, until you release it: webmail, mail apps, calendars, sending. Mail sent to it keeps arriving and will be there afterwards.", "Left the company today"],
				!asked && ["password", "Ask for a new password", "Signs the mailbox out and asks its owner for a new password. Until it is changed, only the places the mailbox usually signs in from can sign in, and webmail opens on “Change your password”.", "The password was on a shared screen"],
				held && ["release", "Release the hold", "The mailbox can sign in again, with the same password.", "Back from leave"],
				asked && ["unask", "Take back the password request", "New places can sign in again without a new password. This also happens by itself once the password is changed.", "Asked for the wrong mailbox"],
			].filter(Boolean);
			const SURE = ["end", "hold", "password"];
			const heldLine = held ? `${pill("bad", "ban", "Held")} since ${esc(stamp(d.HELD_SINCE))}, by <b>${esc(d.HELD_BY || "root")}</b>: ${esc(d.HELD_REASON)}<br><span class="note">${d.HELD_TRIES ? `${plural(d.HELD_TRIES, "sign-in was", "sign-ins were")} refused since, the last ${esc(stamp(d.HELD_LAST))}.` : "No sign-in was tried since."} Mail sent to it keeps arriving.</span>`
				: `${pill("good", "ok", "Not held")}`;
			const pwLine = asked ? `${pill("warn", "off", "New password asked")} since ${esc(stamp(d.LOCKED_SINCE))}<br><span class="note">Only its usual places sign in until the password is changed.</span>`
				: locked ? `${pill("warn", "off", "Usual places only")} since ${esc(stamp(d.LOCKED_SINCE))}<br><span class="note">A sign-in was answered “Not me”: its owner is asked for a new password.</span>`
				: `${pill("off", "off", "Not asked")}`;
			const facts = `<ul class="traps">
				<li><span class="name">Hold</span><span class="what">${heldLine}</span></li>
				<li><span class="name">New password</span><span class="what">${pwLine}</span></li>
				<li><span class="name">Mail apps connected now</span><span class="what">${d.CONNECTED === null || d.CONNECTED === undefined ? `<span class="note">Could not be told.</span>` : `${d.CONNECTED ? plural(d.CONNECTED, "connection", "connections") : "None"}. <span class="note">Webmail sessions are not counted here; “End its sessions” ends those too.</span>`}</span></li>
				<li><span class="name">Reaching the owner</span><span class="what">${d.EMAIL === "yes" ? "A personal email is on file: they are told there." : `<b>Nothing on file</b> outside the mailbox. <span class="note">Only the administrators are told${held ? "" : ", and a note is left in the mailbox"}.</span>`}${d.APP === "yes" ? ` <span class="note">Authenticator app: on.</span>` : ""}</span></li>
				${d.WAITING ? `<li><span class="name">Held sign-ins</span><span class="what">${plural(d.WAITING, "sign-in waits", "sign-ins wait")} for an answer${ALLOWED.includes("holds") ? `: <a href="#holds">Held sign-ins</a>` : ""}.</span></li>` : ""}
			</ul>`;
			const form = `<form id="mb-act" style="display:grid;gap:10px;max-width:600px">
				<label for="mb-what">What to do</label><select id="mb-what" name="what" class="btn" style="justify-self:start">${DO.map(([k, name]) => `<option value="${k}">${esc(name)}</option>`).join("")}</select>
				<p class="note" id="mb-note" style="margin:0"></p>
				<label for="mb-why">Why?</label><input id="mb-why" name="reason" required minlength="5" maxlength="300" autocomplete="off" style="${input};width:100%">
				<p class="note" style="margin:0">Your name, the time and the reason are recorded. The owner is told what was done, not your reason.</p>
				<p style="margin:0"><button class="btn" id="mb-go"></button></p></form>`;
			const acts = d.ACTS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>What</th><th>By</th><th>Why</th></tr></thead><tbody>${d.ACTS.map((a) => `<tr><td class="when">${esc(stamp(a.TS))}</td><td>${esc(a.WORDS)}</td><td>${esc(a.BY)}</td><td>${esc(a.REASON)}</td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>Nothing was done to this mailbox yet.</b>What staff do to it shows here, with who did it and why.</p>`;
			const back = [ALLOWED.includes("events") && `<a href="#events/${encodeURIComponent(new URLSearchParams({ mailbox: d.MAILBOX }).toString())}">Its sign-ins and events</a>`,
				ALLOWED.includes("holds") && `<a href="#holds">Held sign-ins</a>`, ALLOWED.includes("mfa") && `<a href="#mfa">Authenticators</a>`].filter(Boolean).join(", ");
			main.innerHTML = `<p class="lede">This acts on <b>${esc(d.MAILBOX)}</b> alone: the other mailboxes of ${esc(d.ACCOUNT)} are not touched. It works whether held sign-ins are on, only watching or off.${back ? ` ${back}.` : ""}</p>
				<div class="grid">${block(`<h2>${esc(d.MAILBOX)}</h2><p>${esc(d.ACCOUNT)}</p>`, `<div class="body">${facts}</div>`)}</div>
				<div class="grid">${block(`<h2>Act on it</h2><p>one mailbox</p>`, `<div class="body">${form}</div>`)}</div>
				<div class="grid">${block(`<h2>What was done to it</h2><p>${d.ACTS.length ? "newest first" : "nothing yet"}</p>`, acts)}</div>`;
			const f = $("#mb-act"), go = $("#mb-go");
			const parts = () => {
				const row = DO.find((x) => x[0] === f.elements.what.value);
				$("#mb-note").textContent = row[2];
				$("#mb-why").placeholder = row[3];
				go.textContent = row[1];
				go.classList.toggle("danger", SURE.includes(row[0]));
				go.classList.remove("sure");
			};
			parts();
			main.onchange = (e) => { if (e.target.id === "mb-what") parts(); };
			main.onsubmit = async (e) => {
				if (e.target !== f) return;
				e.preventDefault();
				const what = f.elements.what.value;
				if (SURE.includes(what) && !go.classList.contains("sure")) { go.classList.add("sure"); go.textContent = "Yes, " + go.textContent.charAt(0).toLowerCase() + go.textContent.slice(1); return; }
				go.disabled = true;
				refocus = "#mb-what";
				if (await act({ action: "mailbox-act", mailbox: d.MAILBOX, what, reason: f.elements.reason.value })) route(); else { go.disabled = false; parts(); }
			};
		},
		/* the shared list of addresses the traps caught (v-update-trap-catches, v-send-trap-catches) */
		/* the block notice as visitors see it (v-list-block-notice preview): the server's own page, in a frame that runs nothing */
		codesPreview() {
			const frame = $("#bn-frame"), error = $("#bn-error");
			let html = "", asked = 0;
			const draw = () => {
				/* the page follows the visitor's device: here the choice above stands in for it */
				const dark = $("#bn-look").value === "dark";
				frame.classList.toggle("phone", $("#bn-size").value === "phone");
				frame.srcdoc = html.replace("color-scheme: light dark", `color-scheme: ${dark ? "dark" : "light"}`).replace("@media (prefers-color-scheme: dark)", dark ? "@media all" : "@media not all");
			};
			const load = async () => {
				const mine = ++asked;
				try {
					const d = await get("codespreview", `${$("#bn-kind").value}/${$("#bn-lang").value}`);
					if (mine !== asked || !frame.isConnected) return;
					html = d.HTML;
					error.hidden = true;
					frame.hidden = false;
					draw();
				} catch (err) {
					if (mine !== asked || !frame.isConnected) return;
					error.textContent = err.message;
					error.hidden = false;
					frame.hidden = true;
				}
			};
			$("#bn-form").onsubmit = (e) => e.preventDefault();
			$("#bn-kind").onchange = $("#bn-lang").onchange = load;
			$("#bn-look").onchange = $("#bn-size").onchange = () => html && draw();
			load();
		},
		/* what a reference code of the block notice stands for, and lifting it (v-list-block-notice) */
		async codes(arg) {
			const mine = state.token;
			const form = `<form class="field" id="code"><label class="sr" for="code-in">Reference code</label><input id="code-in" value="${esc(arg || "")}" placeholder="BN1-ABCD-EFGH" autocomplete="off" autocapitalize="characters" spellcheck="false"><button class="btn primary">Look up</button></form>`;
			const lede = `<p class="lede">A blocked visitor sees a notice with a reference code. Type the code they send you to see who is blocked and why, and to unblock them.</p>`;
			const bind = () => { $("#code").onsubmit = (e) => { e.preventDefault(); const v = $("#code-in").value.trim(); if (!v) return; const to = "#codes/" + encodeURIComponent(v); if (location.hash === to) route(); else location.hash = to; }; };
			main.innerHTML = lede + form + (arg ? wait() : "");
			bind();
			const d = await get("codes", arg);
			if (mine !== state.token) return;
			const off = d.NOTICE.ON === "yes" ? "" : `<p class="note">The block notice is off on this server, so blocked visitors see no code now. Turn it on with <span class="mono">v-change-sys-block-notice on</span>.</p>`;
			if (!arg) {
				const pick = (id, name, options, now) => `<label for="${id}">${name}</label><select id="${id}">${options.map(([v, t]) => `<option value="${v}"${v === now ? " selected" : ""}>${t}</option>`).join("")}</select>`;
				main.innerHTML = lede + form + (off || (d.NOTICE.CONTACT ? `<p class="note">The notice tells people to contact <b>${esc(d.NOTICE.CONTACT)}</b>.</p>` : "")) +
					`<div class="grid">${block(`<h2>Preview the notice</h2><p>the page a blocked visitor sees, with an example address</p>`, `<div class="body"><form class="field" id="bn-form">${pick("bn-kind", "Reason", [
						["signin", "Too many failed sign-ins"], ["detected", "Looked like an attack or a scan"], ["security", "Trap, or an administrator's block"], ["lists", "On a shared blocklist"], ["community", "On the community list"],
						["other", "Any other firewall block"], ["site", "Address blocked by a website's owner"], ["browser", "Browser blocked by a website's owner"], ["account", "Browser blocked from an account"]], "signin")}${
						pick("bn-lang", "Language", [["en", "English"], ["es", "Spanish"]], "en")}${pick("bn-look", "Colors", [["light", "Light"], ["dark", "Dark"]], document.documentElement.dataset.theme)}${
						pick("bn-size", "Screen", [["wide", "Computer"], ["phone", "Phone"]], "wide")}</form><p class="error" id="bn-error" role="alert" hidden></p><iframe id="bn-frame" class="notice-preview" title="Preview of the block notice" sandbox=""></iframe></div>`)}</div>`;
				bind();
				this.codesPreview();
				$("#code-in").focus({ preventScroll: true });
				return;
			}
			if (d.WRONG) {
				main.innerHTML = lede + form + off + `<p class="error" role="alert">${esc(d.WRONG)}. Codes look like BN1-ABCD-EFGH.</p>`;
				bind();
				return;
			}
			const f = d.FOUND, addr = f.BLOCKS.filter((b) => b.LIFT === "address"), listed = addr.some((b) => b.LIST === "yes");
			const by = { CrowdSec: "CrowdSec", blocklist: "Blocklist", fail2ban: "fail2ban", "the owner of a website": "Website owner", "a browser block": "Browser block", "the web firewall": "Web firewall", "a firewall rule": "Firewall rule" };
			const ends = (s) => (!s ? "" : /^[78]\d{4}h/.test(s) ? "Never (for good)" : s.replace(/(\d+h)(\d+m).*/, "$1 $2"));
			const why = (b) => (b.BY === "CrowdSec" ? esc(reason(b.WHY.replace(/ \(the network .*/, ""))) + ((b.WHY.match(/the network ([^)]+)\)/) || [])[1] ? `<span class="sub">the whole network ${esc(b.WHY.match(/the network ([^)]+)\)/)[1])}</span>` : "") : b.BY === "a browser block" ? `${esc(b.ORIGIN)} blocked <a href="#visitors/${encodeURIComponent(b.LIFT.split(":")[2])}">a browser</a> seen at this address` : b.BY === "the owner of a website" ? `${esc(b.ORIGIN)}: ${esc(b.WHY)}` : `${esc(b.ORIGIN)}<span class="sub">${esc(b.WHY)}</span>`);
			const row = (b) => `<tr><td><b>${esc(by[b.BY] || b.BY)}</b></td><td>${why(b)}</td><td class="when">${esc(ends(b.ENDS_IN))}</td><td>${b.LIFT === "address" ? "" : b.LIFT ? `<button class="btn" data-lift="${esc(b.LIFT)}">${b.LIFT.startsWith("net:") ? "Unblock the network" : "Lift"}</button>` : `<span class="note">Lifted ${esc(b.UNBLOCK)}</span>`}</td></tr>`;
			main.innerHTML = lede + form + off + `<div class="grid">${block(`<div class="who"><h2>${esc(f.IP)}</h2>${f.BLOCKS.length ? pill("bad", "ban", "Blocked") : pill("good", "ok", "Not blocked now")}</div><p class="mono">${esc(f.CODE)}</p>`, `<div class="body"><dl class="facts"><div><dt>What the notice said</dt><dd>${esc(f.TOLD)}</dd></div><div><dt>Address</dt><dd>${ipLink(f.IP)}</dd></div></dl>
				${addr.length ? `<div class="actions" style="margin-top:18px">${listed ? `<button class="btn primary" data-lift="address" data-allow="1">Unblock and allowlist</button>` : `<button class="btn primary" data-lift="address">Unblock this address</button><button class="btn" data-lift="address" data-allow="1">Unblock and never ban again</button>`}</div>
				<p class="note" style="margin-top:10px">${listed ? "A shared list holds this address and would block it again, so unblocking also puts it on the allowlist. " : ""}An address on the allowlist is never banned, whatever it does, until you take it off under <a href="#allowlist">Allowlist</a>.</p>` : ""}</div>`)}</div>
				<div class="grid">${block(`<h2>What blocks it now</h2>`, f.BLOCKS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Blocked by</th><th>Why</th><th>Ends in</th><th></th></tr></thead><tbody>${f.BLOCKS.map(row).join("")}</tbody></table></div></div>` : `<p class="empty"><b>Nothing.</b>The block has ended or was lifted. If they still see the notice, ask them to wait a minute and reload.</p>`)}</div>`;
			bind();
			main.onclick = async (e) => {
				const b = e.target.closest("[data-lift]");
				if (!b) return;
				main.querySelectorAll("[data-lift]").forEach((x) => { x.disabled = true; });
				await act({ action: "code-unblock", value: f.CODE, key: b.dataset.lift, to: b.dataset.allow ? "allow" : "" });
				route();
			};
		},
		async trapcatches() {
			const mine = state.token;
			main.innerHTML = block("<h2>Trap catches</h2>", wait());
			const r = await get("trapcatches");
			if (mine !== state.token) return;
			const pub = r.PUBLISH === "yes";
			const fact = (name, what, pillHtml = "", doHtml = "") => `<li><span class="name">${name}</span><span class="what">${what}</span>${pillHtml ? `<span class="state">${pillHtml}</span>` : ""}${doHtml ? `<span class="do">${doHtml}</span>` : ""}</li>`;
			const more = (t) => `<br><span class="note">${t}</span>`;
			/* the repository as owner/name, however it was given (git@github.com:owner/name.git too) */
			const repo = ((r.GITHUB || "").match(/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?$/) || [])[1] || "";
			const blocked = !r.LIST ? fact("Blocked here", `<span class="note">This server doesn't block the list's addresses yet. It is added within the hour.</span>`, pill("warn", "off", "Not taken"))
				: fact("Blocked here", `${plural(r.LIST_COUNT, "address", "addresses")}${r.LIST_UPDATED ? `, refreshed ${esc(stamp(r.LIST_UPDATED))}` : ""}${more(r.LIST === "kit copy" ? "From the copy that came with the kit, until the list answers." : pub ? "Its own list." : "From " + esc(r.LIST))}${r.LIST_ERROR ? more(esc(r.LIST_ERROR)) : ""}`,
					r.LIST_ERROR ? pill("bad", "ban", "Failed") : pill("good", "ok", "Blocking"));
			const facts = pub ? [
				fact("Addresses", `<b>${num(r.COUNT)}</b>${"OWN" in r ? more(`${num(r.OWN)} caught by this server's traps, ${num(r.SHARED)} agreed on by other servers.`) : ""}`),
				fact("Made", r.MADE ? `${esc(stamp(r.MADE))}${more("Checked every hour and written again when it changes.")}` : `<span class="note">The first one is made within the hour.</span>`,
					!r.MADE ? pill("off", "off", "Not made yet") : (Date.now() / 1000 - r.MADE) > 2 * 86400 ? pill("warn", "off", "No change lately") : pill("good", "ok", "Up to date")),
				fact("Where servers get it", `${repo ? `<a href="https://github.com/${esc(repo)}" rel="noopener" target="_blank">github.com/${esc(repo)}</a>` : `<span class="note">Not on GitHub.</span>`}${r.URL ? more(`<span class="mono">${esc(r.URL)}</span>`) : ""}`),
				blocked,
			] : [
				blocked,
				fact("Taken from", r.FEED === "off" ? `<span class="note">Nowhere: this server doesn't take the list.</span>` : `<span class="mono">${esc(r.FEED)}</span>`),
				fact("This server's catches", r.SHARE === "yes" ? (r.MEMBER === "yes" ? "Sent every hour." : "It joins by itself on the first send, within the hour.") : `<span class="note">Kept to this server.</span>`,
					r.SHARE === "yes" ? pill("good", "ok", "Sent") : pill("off", "off", "Not sent"),
					`<button class="btn${r.SHARE === "yes" ? " danger" : ""}" data-tc="share" data-to="${r.SHARE === "yes" ? "off" : "on"}">${r.SHARE === "yes" ? "Stop sending" : "Send them"}</button>`),
			];
			const counts = (x) => x.STATE !== "on" ? pill("off", "off", "Taken off") : x.COUNTS === "yes" ? pill("good", "ok", "Counts")
				: (Date.now() / 1000 - x.JOINED) < r.MIN_AGE_DAYS * 86400 ? pill("warn", "off", "Too new") : pill("off", "off", "Quiet");
			const row = (x) => `<tr><td><b>${esc(x.HOST || "no name")}</b><span class="sub mono">${esc(x.ID)}</span></td>
				<td class="mono">${esc(x.IP)}</td><td class="when">${esc(stamp(x.JOINED))}</td><td class="when">${x.LAST ? esc(stamp(x.LAST)) : `<span class="sub">never</span>`}</td>
				<td>${num(x.COUNT)}</td><td>${counts(x)}</td>
				<td><span class="actions"><button class="btn${x.STATE === "on" ? " danger" : ""}" data-tc="server" data-id="${esc(x.ID)}" data-to="${x.STATE === "on" ? "off" : "on"}">${x.STATE === "on" ? "Take off" : "Put back"}</button></span></td></tr>`;
			const servers = !pub ? "" : `<div class="grid">${block(`<h2>Servers using the kit</h2><p>${plural(r.SERVERS.length, "server", "servers")}${r.SERVERS.length ? `, ${num(r.MEMBERS_REPORTING || 0)} reported in the last ${r.STALE_HOURS} hours` : ""}</p>`,
				r.SERVERS.length ? `<p class="note" style="margin:12px 0 0">A server's catches count once it has been a member for ${r.MIN_AGE_DAYS} days and while it keeps reporting. An address goes on the list when ${r.AGREE} servers in different networks caught it: ${plural(r.AGREED || 0, "address is", "addresses are")} agreed on now. Take a server off if its reports look wrong; it can be put back.</p>
					<div class="body flush"><div class="scroll"><table><thead><tr><th>Server</th><th>Address</th><th>Joined</th><th>Last report</th><th>Sends</th><th>State</th><th></th></tr></thead><tbody>${r.SERVERS.map(row).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>No server has joined yet.</b>Each server set up with the kit joins by itself within the hour and shows here.</p>`)}</div>`;
			main.innerHTML = `<p class="lede">Nobody with a reason to be there touches a trap, so an address one caught is safe to block everywhere. ${pub ? `This server keeps the kit's shared list: its own catches, and the addresses that ${r.AGREE} of the kit's servers in different networks caught too. Every server set up with the kit blocks the list from its first hour.` : `This server blocks the kit's shared list and sends its own catches to it. A catch of this server goes on the list once ${r.AGREE} servers in different networks caught the same address.`}</p>
				<div class="grid">${block(`<h2>The list</h2><p>${pub ? "kept by this server" : "kept by the kit's publisher"}</p>`, `<div class="body"><ul class="traps" id="tc-facts">${facts.join("")}</ul></div>`)}</div>
				${servers}`;
			main.onclick = async (e) => {
				const b = e.target.closest("[data-tc]");
				if (!b) return;
				if (b.dataset.to === "off" && !b.classList.contains("sure")) {
					const was = b.textContent;
					b.classList.add("sure");
					b.textContent = b.dataset.tc === "share" ? "Yes, stop sending" : "Yes, take it off";
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure"); b.textContent = was; } }, 5000);
					return;
				}
				b.disabled = true;
				if (await act({ action: "trapcatch", key: b.dataset.tc, id: b.dataset.id || "", to: b.dataset.to })) route(); else b.disabled = false;
			};
		},
		/* software with a known hole (v-update-sys-vulnerabilities) */
		async vulnerabilities(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Vulnerabilities</h2>", wait());
			const one = /^(server|sites|devices|attack)\|/.test(arg || "");
			const r = await get("vulnerabilities", one ? arg : "");
			if (mine !== state.token) return;
			const LEVEL = { now: pill("bad", "ban", "Attacked now"), high: pill("bad", "ban", "Urgent"), medium: pill("warn", "off", "Serious"), low: pill("off", "off", "Minor") };
			const WAY = { apt: `Install it under <a href="#mdm/updates">Updates</a>.`, restart: "Restart the server: the fixed one is installed, but the old one is still running.", npm: "Run npm update in its folder.", pip: "Run pip install --upgrade in its environment.",
				composer: "Run composer update in its folder.", app: "Update it in the app itself.", pro: "Only with Ubuntu Pro, which is free for five computers.", pc: "Update it on the computer." };
			const evil = (x) => x.HOLES.some((h) => h.EVIL);
			const todo = (x) => evil(x) ? "Remove it, and change every password and key it could reach." : x.FIX ? `Update to ${esc(x.FIX)}${x.FIX.includes(",") ? "" : " or later"}. ${WAY[x.WITH] || ""}` : x.LATEST ? `The list names no fixed version. The newest is ${esc(x.LATEST)}.` : "No fix is out yet.";
			const why = (h) => h.EVIL ? "made to do harm" : h.NOW ? `attacked since at least ${esc(h.NOW)}${h.RANSOM ? ", also by ransomware" : ""}` : h.CHANCE >= .01 ? `${Math.round(h.CHANCE * 100)}% chance of attacks within 30 days` : "attacks unlikely within 30 days";
			const link = (h) => /^CVE-/.test(h.CVE) ? `<a href="https://www.cve.org/CVERecord?id=${esc(h.CVE)}" target="_blank" rel="noopener noreferrer">${esc(h.CVE)}</a>` : `<a href="https://osv.dev/vulnerability/${esc(h.CVE)}" target="_blank" rel="noopener noreferrer">${esc(h.CVE)}</a>`;
			const closed = (x) => (x.CLOSED && x.CLOSED.length ? `<span class="sub">built on this server: ${x.CLOSED.length > 2 ? plural(x.CLOSED.length, "hole", "holes") : esc(x.CLOSED.join(" and "))} closed in this build</span>` : "");
			const place = (x) => `${esc(x.WHERE)}${x.WHO ? `<span class="sub">${esc(x.WHO)}</span>` : ""}`;
			const RESULT = { given: pill("bad", "ban", "Answered"), idle: pill("warn", "off", "Answered, not running"), refused: pill("good", "ok", "Refused"), none: pill("off", "off", "Not a hole here") };
			const codes = (c) => Object.entries(c).map(([k, n]) => `${esc(k)}${n > 1 ? ` (${n} times)` : ""}`).join(", ");
			const tried = (rows, have) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>Address</th><th>Website</th><th>What</th><th>Answers</th><th>Last</th></tr></thead><tbody>${rows.map((t) => `<tr><td>${ipLink(t.IP)}</td><td>${esc(t.SITE)}</td>
				<td>${t.KIND === "attack" ? plural(t.COUNT, "attack", "attacks") : `looked for it ${plural(t.COUNT, "time", "times")}`}<span class="sub mono" style="overflow-wrap:anywhere;display:block;max-width:520px">${esc(t.SAMPLE)}</span></td>
				<td>${codes(t.CODES)}<span class="sub">${t.GIVEN ? (have ? "something was given out" : "answered") : Object.keys(t.CODES).some((c) => c[0] === "2") ? "only the site's usual page" : "nothing given out"}</span></td><td>${esc(stamp(t.LAST))}</td></tr>`).join("")}</tbody></table></div></div>`;
			const BLIND = `<p class="note" style="margin:12px 0 0">The logs show what was asked for and how it was answered, not what was sent inside a request.</p>`;
			if (one && /^attack\|/.test(arg)) {
				main.innerHTML = !r.CVE ? `<div class="grid">${block("<h2>Not found</h2>", `<p class="empty"><b>No attack on this hole is in the logs.</b><a href="#vulnerabilities">All findings</a></p>`)}</div>`
					: `<p class="lede">${esc(r.NAME)}. ${r.HAVE.length ? (r.RESULT === "given" ? "You have software with this hole, and at least one attack got an answer. Look at it now." : r.RESULT === "idle" ? "You have software with this hole. It answered, but nothing was running it at the last check." : "You have software with this hole. Every attack was refused.") : "Nothing found here has this hole, so these attacks could not work."}</p>
					<div class="grid">${block(`<h2>Who tried it</h2><p>${plural(r.COUNT, "attack", "attacks")} from ${plural(r.IPS, "address", "addresses")}</p>`, `${BLIND}${tried(r.ROWS, r.HAVE.length)}<div class="body">${r.HAVE.map((k) => `<p style="margin:0 0 6px"><a href="#vulnerabilities/${esc(encodeURIComponent(k))}">The software with this hole</a></p>`).join("")}<a href="#vulnerabilities">All findings</a></div>`)}</div>`;
				return;
			}
			const attacks = (x) => { const t = x.TRIED; return !t ? "" : t.COUNT ? `${RESULT[t.RESULT]} attacked ${plural(t.COUNT, "time", "times")} by ${plural(t.IPS, "address", "addresses")}` : t.SEE === "yes" ? (t.LOOKS ? `looked for ${plural(t.LOOKS, "time", "times")}, not attacked` : "no attack in the logs") : "attacks can't be seen in the logs"; };
			if (one) {
				if (!r.KEY) { main.innerHTML = `<div class="grid">${block("<h2>Not found</h2>", `<p class="empty"><b>This finding is no longer kept.</b><a href="#vulnerabilities">All findings</a></p>`)}</div>`; return; }
				const hole = (h) => `<tr><td>${h.EVIL ? pill("bad", "ban", "Malicious") : LEVEL[h.LEVEL]}</td><td><b>${link(h)}</b><span class="sub">${esc(h.ABOUT)}</span></td><td>${h.SCORE ? h.SCORE.toFixed(1) : `<span class="sub">none</span>`}</td><td><span class="sub">${why(h)}</span></td><td>${h.FIX ? esc(h.FIX) : `<span class="sub">not yet</span>`}${h.PRO ? `<span class="sub">Ubuntu Pro</span>` : ""}</td></tr>`;
				main.innerHTML = `<p class="lede">${esc(r.NAME)} ${esc(r.VERSION)}, ${esc(r.KIND)} on ${esc(r.WHERE)}. ${todo(r)}</p>
					<div class="grid">${block(`<h2>Where it is</h2>`, `<div class="body">${(r.FOLDERS || []).length ? r.FOLDERS.map((f) => `<p class="mono" style="margin:0 0 4px;overflow-wrap:anywhere">${esc(f)}</p>`).join("") : `<p style="margin:0">${esc((r.PACKAGES || []).join(", ") || r.WHERE)}</p>`}${r.RUNS ? `<p class="note" style="margin:8px 0 0">${r.RUNS === "yes" ? "A program is running from here." : "Nothing was running from here at the last check."}</p>` : ""}${r.SURE === "maybe" ? `<p class="note" style="margin:8px 0 0">Matched by its name only, so it may be another program.</p>` : ""}${(r.CLOSED || []).length ? `<p class="note" style="margin:8px 0 0">This build was made on this server. Its changelog names ${esc(r.CLOSED.join(", "))} as closed, so ${r.CLOSED.length > 1 ? "they are" : "it is"} not counted here.</p>` : ""}</div>`)}</div>
					<div class="grid">${block(`<h2>Known holes</h2><p>${r.COUNT > r.HOLES.length ? `the worst ${r.HOLES.length} of ${r.COUNT}` : plural(r.COUNT, "hole", "holes")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>How urgent</th><th>What</th><th>Score</th><th>Attacks</th><th>Fixed in</th></tr></thead><tbody>${r.HOLES.map(hole).join("")}</tbody></table></div></div>${r.ROWS && r.ROWS.length ? "" : `<div class="body"><a href="#vulnerabilities">All findings</a></div>`}`)}</div>
					${r.TRIED ? `<div class="grid">${block("<h2>Who tried it</h2>", r.ROWS && r.ROWS.length ? `${BLIND}${tried(r.ROWS, 1)}<div class="body"><a href="#vulnerabilities">All findings</a></div>` : `<div class="body"><p style="margin:0">${r.TRIED.SEE === "yes" ? "No attack on it is in the websites' logs." : "Attacks on this can't be seen in the websites' logs: they don't come as a request to a website, or nobody has described yet what they look like."}</p></div>`)}</div>` : ""}`;
				return;
			}
			const last = r.LAST, busy = r.BUSY === "yes", all = arg === "all", unfixed = arg === "unfixed", tries = arg === "attacks";
			/* Ubuntu Pro: whether this server has it, and what only it can fix */
			const pro = r.PRO || {}, proN = plural(pro.ONLY || 0, "finding", "findings");
			const proNote = pro.ATTACHED === "yes" ? `<p class="note" style="margin:8px 0 0">This server has Ubuntu Pro, so its extra fixes come with the ordinary updates.</p>`
				: pro.ATTACHED !== "no" || !pro.ONLY ? ""
				: pro.IGNORE === "yes" ? `<p class="note" style="margin:8px 0 0">This server has no Ubuntu Pro. ${proN} that only Ubuntu Pro can fix ${pro.ONLY === 1 ? "is" : "are"} left out${pro.HIDDEN < pro.ONLY ? `, except ${plural(pro.ONLY - pro.HIDDEN, "one that is", "those that are")} attacked now` : ""}. <button class="btn" data-vp="show">Show them</button></p>`
				: `<p class="note" style="margin:8px 0 0">This server has no Ubuntu Pro. ${proN} can only be fixed with it; it is free for five computers. <button class="btn" data-vp="ignore">Leave them out</button></p>`;
			/* where: everything, this server, the websites, or one computer */
			const placeOf = (x) => (x.PART === "devices" ? x.KEY.split("|").slice(0, 2).join("|") : x.PART);
			const open = r.FOUND.filter((x) => !x.GONE && !x.FINE), places = [["", "Everywhere", open.length]];
			if (r.FOUND.some((x) => x.PART === "server")) places.push(["server", "This server", open.filter((x) => x.PART === "server").length]);
			if (r.FOUND.some((x) => x.PART === "sites")) places.push(["sites", "Websites", open.filter((x) => x.PART === "sites").length]);
			if (r.FOUND.some((x) => x.PART === "containers")) places.push(["containers", "Containers", open.filter((x) => x.PART === "containers").length]);
			[...new Map(r.FOUND.filter((x) => x.PART === "devices").map((x) => [placeOf(x), x.WHERE])).entries()].sort((a, b) => a[1].localeCompare(b[1]))
				.forEach(([k, name]) => places.push([k, name, open.filter((x) => placeOf(x) === k).length]));
			const at = places.some((p) => p[0] === state.vulnAt) ? state.vulnAt : "";
			const here = (x) => !at || (x.KEY + "|").startsWith(at + "|");
			const whereBar = places.length > 2 ? `<div class="vi-tools" id="vu-at" style="padding:0">${places.length > 7
				? `<label for="vu-at-in">Show</label><select id="vu-at-in" class="vi-q as-s">${places.map((p) => `<option value="${esc(p[0])}"${p[0] === at ? " selected" : ""}>${esc(p[1])} (${num(p[2])})</option>`).join("")}</select>`
				: `<div class="seg" role="group" aria-label="Show">${places.map((p) => `<button type="button" class="btn" data-at="${esc(p[0])}" aria-pressed="${p[0] === at}">${esc(p[1])} <span class="n">${num(p[2])}</span></button>`).join("")}</div>`}</div>` : "";
			r.FOUND = r.FOUND.filter(here);
			r.IGNORED = (r.IGNORED || []).filter(here);
			const live = r.FOUND.filter((x) => !x.GONE && !x.FINE), fine = r.FOUND.filter((x) => !x.GONE && x.FINE), gone = r.FOUND.filter((x) => x.GONE);
			const first = live.filter((x) => x.LEVEL === "now" || (x.LEVEL === "high" && x.FIX && x.WITH !== "pro"));
			const can = live.filter((x) => !first.includes(x) && x.FIX), not = live.filter((x) => !first.includes(x) && !x.FIX);
			const row = (x) => `<tr><td>${x.GONE ? pill("good", "ok", "Gone") : LEVEL[x.LEVEL]}${x.SURE === "maybe" ? `<span class="sub">possible match</span>` : ""}</td>
				<td><b>${esc(x.NAME)}</b> ${esc(x.VERSION)}<span class="sub">${esc(x.KIND)}${x.RUNS === "yes" ? ", running" : x.RUNS === "no" ? ", not running" : ""}</span>${closed(x)}</td><td>${place(x)}</td>
				<td><a href="#vulnerabilities/${esc(encodeURIComponent(x.KEY))}">${plural(x.COUNT, "hole", "holes")}</a><span class="sub">${x.HOLES[0] ? `${esc(x.HOLES[0].CVE)}: ${why(x.HOLES[0])}` : ""}</span>${x.TRIED && (x.TRIED.COUNT || first.includes(x)) ? `<span class="sub">${attacks(x)}</span>` : ""}</td>
				<td>${x.GONE ? esc(stamp(x.GONE)) : `<span class="sub">${todo(x)}</span>`}${x.FINE ? `<span class="sub">set aside by ${esc(x.FINE)}</span>` : ""}</td>
				<td><span class="actions">${x.GONE ? "" : `<button class="btn" data-vk="${esc(x.KEY)}" data-to="${x.FINE ? "open" : "fine"}">${x.FINE ? "Put back" : "It's fine"}</button><button class="btn" data-vk="${esc(x.KEY)}" data-to="ignore" data-name="${esc(x.NAME)}" data-where="${esc(x.WHERE)}">Ignore in scans</button>`}</span></td></tr>`;
			const table = (xs, end) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>How urgent</th><th>Software</th><th>Where</th><th>Known holes</th><th>${end || "What to do"}</th><th></th></tr></thead><tbody>${xs.map(row).join("")}</tbody></table></div></div>`;
			const failed = r.LISTS.filter((l) => l.ERROR), c = r.COUNT || {};
			const NAMES = { ubuntu: "Ubuntu", nvd: "NVD", kev: "attacked now (CISA)", epss: "chance of attack (EPSS)", npm: "JavaScript", PyPI: "Python", Packagist: "PHP" };
			const status = busy ? pill("warn", "off", "Checking now") : r.OVERDUE === "yes" ? pill("bad", "ban", "Overdue") : last ? (r.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Nightly check off")) : pill("off", "off", "Not checked yet");
			const looked = [c.server && plural(c.server, "package", "packages") + " on the server", c.sites && plural(c.sites, "piece", "pieces") + " of software in the websites", c.devices !== undefined && plural(c.devices, "program", "programs") + " on the computers"].filter(Boolean).join(", ");
			main.innerHTML = `<p class="lede">Every night the software on this server, in its websites and on your computers is held against the public lists of known holes. The lists are kept here, so nothing about you is sent out. The check changes nothing by itself.</p>
				<div class="grid">${block("<h2>Nightly check</h2>", `<div class="body"><p style="margin:0">${status} ${last ? `Last check ${esc(stamp(last.AT))}: ${looked}.` : "Nothing has been checked yet."}</p>
					${failed.length ? `<p class="note" style="margin:8px 0 0">Not renewed, so an older copy was used: ${failed.map((l) => `${esc(NAMES[l.NAME] || l.NAME)} (${esc(l.ERROR)})`).join(", ")}.</p>` : ""}
					${last && !c.devices ? `<p class="note" style="margin:8px 0 0">No computer has sent its programs yet. They come from the computer check on the <a href="#mdm">Devices</a> page.</p>` : ""}
					${r.UNKNOWN.length ? `<p class="note" style="margin:8px 0 0">On no list, so not checked: ${esc(r.UNKNOWN.join(", "))}.</p>` : ""}
					${proNote}
					<p class="actions" style="margin:12px 0 0"><button class="btn" data-vc${busy ? " disabled" : ""}>Check now</button></p></div>`)}</div>
				${last ? whereBar : ""}
				${last ? `<div class="grid">${block(`<h2>Do these first</h2><p>${first.length}</p>`, first.length ? table(first) : `<p class="empty"><b>Nothing urgent.</b>No hole here is known to be attacked, and nothing urgent is waiting for an update.</p>`)}</div>` : ""}
				${r.TRIES && r.TRIES.AT && (!at || at === "sites") ? `<div class="grid">${block(`<h2>Attacks on known holes</h2><p>since ${esc(day(r.TRIES.SINCE))}</p>`, r.TRIES.LIST.length ? `<p class="note" style="margin:12px 0 0">From your websites' logs, read every few minutes. You get an email when software you have was attacked and the website answered.</p><div class="body flush"><div class="scroll"><table><thead><tr><th>Result</th><th>What they tried</th><th>Websites</th><th>Attacks</th><th>Last</th></tr></thead><tbody>${r.TRIES.LIST.slice(0, tries ? 300 : 8).map((t) => `<tr><td>${RESULT[t.RESULT]}</td><td><b>${esc(t.NAME)}</b><span class="sub">${esc(t.CVE)}</span></td><td>${esc(t.SITES.slice(0, 3).join(", "))}${t.SITES.length > 3 ? `<span class="sub">and ${t.SITES.length - 3} more</span>` : ""}</td><td><a href="#vulnerabilities/${esc(encodeURIComponent("attack|" + t.CVE))}">${plural(t.COUNT, "attack", "attacks")}</a><span class="sub">from ${plural(t.IPS, "address", "addresses")}</span></td><td>${esc(stamp(t.LAST))}</td></tr>`).join("")}</tbody></table></div></div>${r.TRIES.LIST.length > 8 ? `<div class="body"><a href="#vulnerabilities${tries ? "" : "/attacks"}">${tries ? "Show fewer" : `Show all ${r.TRIES.LIST.length}`}</a></div>` : ""}` : `<p class="empty"><b>No attack on a known hole.</b>Nothing in your websites' logs looks like one.</p>`)}</div>` : ""}
				${can.length ? `<div class="grid">${block(`<h2>Can be updated</h2><p>${can.length}</p>`, table(all ? can : can.slice(0, 15)) + (can.length > 15 ? `<div class="body"><a href="#vulnerabilities${all ? "" : "/all"}">${all ? "Show fewer" : `Show all ${can.length}`}</a></div>` : ""))}</div>` : ""}
				${not.length ? `<div class="grid">${block(`<h2>No fix out yet</h2><p>${not.length}</p>`, `<p class="note" style="margin:12px 0 0">There is nothing to install for these yet. They move up by themselves when a fix comes out or attacks start.</p>${unfixed ? table(not) : ""}<div class="body"><a href="#vulnerabilities${unfixed ? "" : "/unfixed"}">${unfixed ? "Hide them" : `Show all ${not.length}`}</a></div>`)}</div>` : ""}
				${fine.length ? `<div class="grid">${block(`<h2>Fine as they are</h2><p>${fine.length}</p>`, table(fine))}</div>` : ""}
				${gone.length ? `<div class="grid">${block(`<h2>Gone</h2><p>in the last 60 days</p>`, table(gone.sort((a, b) => b.GONE - a.GONE).slice(0, 20), "Gone since"))}</div>` : ""}
				${(r.IGNORED || []).length ? `<div class="grid">${block(`<h2>Ignored in scans</h2><p>${r.IGNORED.length}</p>`, `<p class="note" style="margin:12px 0 0">The checks leave these out, whatever is found against them. They are not counted anywhere, and you get no email about them.</p><div class="body flush"><div class="scroll"><table><thead><tr><th>Software</th><th>Where</th><th>Ignored</th><th></th></tr></thead><tbody>${r.IGNORED.map((x) => `<tr><td><b>${esc(x.NAME)}</b></td><td>${esc(x.WHERE)}</td><td>${esc(stamp(x.AT))}<span class="sub">by ${esc(x.BY)}</span></td><td><span class="actions"><button class="btn" data-vk="${esc(x.KEY)}" data-to="check">Check it again</button></span></td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : ""}`;
			main.onclick = async (e) => {
				const pick = e.target.closest("#vu-at [data-at]");
				if (pick) { state.vulnAt = pick.dataset.at; route(); return; }
				const vp = e.target.closest("[data-vp]");
				if (vp) { vp.disabled = true; if (await act({ action: "vulnerability-pro", state: vp.dataset.vp })) route(); else vp.disabled = false; return; }
				const b = e.target.closest("[data-vk],[data-vc]");
				if (!b) return;
				if (b.dataset.to === "ignore" && !window.confirm(`Ignore ${b.dataset.name} on ${b.dataset.where} in every scan from now on?\n\nNothing found against it later will be shown, counted or emailed, until you press "Check it again".`)) return;
				b.disabled = true;
				if (await act(b.dataset.vk ? { action: "vulnerability-mark", key: b.dataset.vk, state: b.dataset.to } : { action: "vulnerability-check" })) route(); else b.disabled = false;
			};
			main.onchange = (e) => { if (e.target.id === "vu-at-in") { state.vulnAt = e.target.value; route(); } };
		},
		/* the server's logs, searched (v-list-sys-logs) */
		async logs(arg) {
			const mine = state.token, q = new URLSearchParams(arg || "");
			const HOURS = [[1, "Last hour"], [24, "Last day"], [168, "Last 7 days"], [720, "Last 30 days"], [9600, "Everything kept"]];
			if (!q.get("from") && !q.get("hours")) q.set("hours", "24");
			main.innerHTML = block("<h2>Server logs</h2>", wait(true));
			const d = await get("logs", q.toString());
			if (mine !== state.token) return;
			const FIELDS = ["find", "source", "file", "level"], full = (ts) => new Date(ts * 1000).toLocaleString("en", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
			const mb = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round(n / 1e6))} MB`), NAME = Object.fromEntries(d.SOURCES.map((s) => [s.KEY, s.NAME]));
			const to = (more, drop) => { const n = new URLSearchParams(q); for (const k of drop || []) n.delete(k); for (const [k, v] of Object.entries(more)) n.set(k, v); return "#logs/" + encodeURIComponent(n.toString()); };
			const opt = (rows, sel) => rows.map(([v, t]) => `<option value="${esc(v)}"${String(v) === String(sel) ? " selected" : ""}>${esc(t)}</option>`).join("");
			const switches = d.ON === "yes"
				? `<div class="body"><form class="field" id="lg-keep"><label for="lg-days" style="align-self:center">Keep</label><input id="lg-days" type="number" min="1" max="400" value="${d.KEEP}" style="max-width:90px"><span style="align-self:center">days, in at most</span><label class="sr" for="lg-most">Megabytes</label><input id="lg-most" type="number" min="100" max="100000" value="${d.MOST}" style="max-width:110px"><span style="align-self:center">MB</span><button class="btn">Save</button></form>
					<p class="note" style="margin-top:12px">${num(d.COUNT)} lines since ${esc(stamp(d.SINCE) || "now")}: ${mb(d.RAW)}, stored as ${mb(d.SIZE)}. Passwords and keys are hidden by what they look like, so one in an unusual form can slip through. Database logs, the audit log and what the traps caught are never read.</p>
					<p class="actions" style="margin-top:14px"><button class="btn" data-lg="logs-off">Stop collecting</button><button class="btn danger" data-lg="logs-clear">Delete what was collected</button></p></div>`
				: `<div class="body"><p class="note">The logs of the websites, mail, the panel, SSH and the system lie in many files. Turned on, their new lines are collected every minute, so you can search all of them here at once. They are kept for ${d.KEEP} days, in at most ${num(d.MOST)} MB.</p><p class="actions" style="margin-top:14px"><button class="btn primary" data-lg="logs-on">Turn it on</button>${d.COUNT ? '<button class="btn danger" data-lg="logs-clear">Delete what was collected</button>' : ""}</p></div>`;
			const act2 = (redo) => { main.onclick = async (e) => {
				const b = e.target.closest("[data-lg]");
				if (b) {
					if (b.dataset.lg === "logs-clear" && !confirm("Delete everything collected here? The log files themselves stay on the server.")) return;
					b.disabled = true;
					if (await act({ action: b.dataset.lg, id: b.dataset.id || "" })) route(); else b.disabled = false;
				}
			}; };
			if (d.ON !== "yes" && !d.COUNT) { main.innerHTML = `<div class="grid">${block("<h2>Search every log in one place</h2>", switches)}</div>`; act2(); return; }
			const words = [...d.WORDS].sort((a, b) => b.length - a.length), rx = words.length ? new RegExp(words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi") : null;
			const IP = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
			/* a line's text: what was looked for is marked, addresses lead to their page */
			const marked = (t) => { if (!rx) return esc(t); let out = "", at = 0; for (const m of t.matchAll(rx)) { out += esc(t.slice(at, m.index)) + `<mark>${esc(m[0])}</mark>`; at = m.index + m[0].length; } return out + esc(t.slice(at)); };
			const text = (t) => { let out = "", at = 0; for (const m of t.matchAll(IP)) { if (m[0].split(".").some((x) => x > 255)) continue; out += marked(t.slice(at, m.index)) + `<a href="#address/${m[0]}">${marked(m[0])}</a>`; at = m.index + m[0].length; } return out + marked(t.slice(at)); };
			const rows = (ls) => ls.map((l) => `<li class="${l.LEVEL ? "lg-" + l.LEVEL : ""}"><div class="lg-head"><time>${esc(full(l.TS))}</time><a href="${to({ file: l.LOG, source: l.SOURCE }, ["skip"])}" title="${esc(l.PATH)}">${esc(l.LOG)}</a>${l.LEVEL ? `<b>${l.LEVEL === "error" ? "Error" : "Warning"}</b>` : ""}<a class="lg-near" href="${to({ from: l.TS - 60, to: l.TS + 60 }, [...FIELDS, "hours", "skip"])}">What else happened then</a></div><p>${text(l.TEXT)}</p></li>`).join("");
			const most = Math.max(1, ...d.BARS.map((b) => b.N)), count = Math.floor(d.TO / d.STEP) - Math.floor(d.FROM / d.STEP) + 1, first = Math.floor(d.FROM / d.STEP), known = new Map(d.BARS.map((b) => [b.TS / d.STEP, b.N]));
			const from = q.get("hours") === "9600" && d.BARS.length ? Math.floor(d.BARS[0].TS / d.STEP) : first, n = Math.floor(d.TO / d.STEP) - from + 1;
			const chart = d.TOTAL ? `<div class="lg-bars" role="group" aria-label="Lines over time">${Array.from({ length: n }, (_, i) => { const k = from + i, v = known.get(k) || 0, tip = `${full(k * d.STEP)}: ${plural(v, "line", "lines")}`; return v && d.STEP > 60 ? `<a href="${to({ from: k * d.STEP, to: (k + 1) * d.STEP - 1 }, ["hours", "skip"])}" title="${esc(tip)}" aria-label="${esc(tip)}"><i style="height:${Math.max(3, v / most * 100)}%"></i></a>` : `<span title="${esc(tip)}">${v ? `<i style="height:${Math.max(3, v / most * 100)}%"></i>` : ""}</span>`; }).join("")}</div><p class="lg-axis"><span>${esc(stamp(from * d.STEP))}</span><span>${esc(stamp(d.TO))}</span></p>` : "";
			const logs = d.SOURCES.filter((s) => !q.get("source") || s.KEY === q.get("source")).flatMap((s) => s.LOGS), file = q.get("file") || "";
			main.innerHTML = `<p class="lede">Every log of the server in one place: websites, mail, the panel, SSH and the system. All words must be in a line. Put "words in quotes" to keep them together, and -word to leave lines out.</p>
				${d.STOPPED ? `<div class="warnline">${esc(d.STOPPED)}</div>` : d.ON !== "yes" ? `<div class="warnline">Collecting is off, so nothing new is added.</div>` : Date.now() / 1000 - d.AT > 900 ? `<div class="warnline">Nothing was collected since ${esc(stamp(d.AT) || "it was turned on")}. New lines may be missing.</div>` : d.BEHIND === "yes" ? `<div class="warnline">It is still reading older lines, so some may be missing for a few minutes.</div>` : ""}
				<form class="field" id="lg-find"><label class="sr" for="lg-q">Words</label><input id="lg-q" type="search" class="lg-q" value="${esc(q.get("find") || "")}" placeholder="Words, an address, a name" maxlength="300" autocomplete="off" spellcheck="false">
					<label class="sr" for="lg-source">Kind</label><select id="lg-source" class="btn">${opt([["", "Every log"], ...d.SOURCES.map((s) => [s.KEY, s.NAME])], q.get("source") || "")}</select>
					<label class="sr" for="lg-file">Log</label><input id="lg-file" list="lg-files" value="${esc(file)}" placeholder="Website or log" autocomplete="off" spellcheck="false" style="max-width:220px"><datalist id="lg-files">${[...new Set(logs)].map((l) => `<option value="${esc(l)}">`).join("")}</datalist>
					<label class="sr" for="lg-level">Level</label><select id="lg-level" class="btn">${opt([["", "Every line"], ["warning", "Warnings and errors"], ["error", "Errors only"]], q.get("level") || "")}</select>
					<label class="sr" for="lg-hours">Time</label><select id="lg-hours" class="btn">${q.get("from") ? '<option value="" selected>The time picked</option>' : ""}${opt(HOURS, q.get("hours") || "")}</select><button class="btn primary">Search</button></form>
				<div class="grid">${block(`<h2>${plural(d.TOTAL, "line", "lines")}</h2><p>${q.get("from") ? `${esc(full(d.FROM))} to ${esc(full(d.TO))}` : ""}</p>`, `<div class="body">${d.BACK ? `<div class="warnline">This was too much to look through at once, so only lines since ${esc(stamp(d.BACK))} were searched. Pick a shorter time or one log.</div>` : ""}${chart}${d.LINES.length ? `<ul class="lg-lines">${rows(d.LINES)}</ul>${d.TOTAL > d.LINES.length ? '<p class="actions" style="margin-top:14px"><button class="btn" id="lg-more">Show older lines</button></p>' : ""}` : `<p class="empty"><b>No line fits.</b>Try fewer words or a longer time.</p>`}</div>`)}</div>
				<div class="grid half">${block("<h2>Saved searches</h2>", `<div class="body">${d.SAVED.length ? `<ul class="lg-saved">${d.SAVED.map((s) => { const n = new URLSearchParams({ hours: "24" }); for (const [k, v] of Object.entries(s.QUERY)) n.set(k === "words" ? "find" : k, v); return `<li><a href="#logs/${encodeURIComponent(n.toString())}"><b>${esc(s.NAME)}</b></a><span class="sub">${s.TELL === "yes" ? `Tells you by email${s.HIT ? `, last found ${esc(stamp(s.HIT))}` : ""}` : "Only saved"}</span><button type="button" class="btn" data-lg="logs-delete" data-id="${s.ID}" aria-label="Delete ${esc(s.NAME)}">Delete</button></li>`; }).join("")}</ul>` : `<p class="note">None yet. Search for something, then save it here.</p>`}
					<form class="field" id="lg-save" style="margin-top:16px"><label class="sr" for="lg-name">Name</label><input id="lg-name" maxlength="60" placeholder="Name for this search" autocomplete="off"><label class="check" style="align-self:center"><input type="checkbox" id="lg-tell"> Email me about new lines, at most once an hour</label><button class="btn">Save this search</button></form></div>`)}
					${block("<h2>What is kept</h2>", switches)}</div>`;
			act2();
			$("#lg-find").onsubmit = (e) => {
				e.preventDefault();
				const n = new URLSearchParams();
				for (const [k, i] of [["find", "q"], ["source", "source"], ["file", "file"], ["level", "level"], ["hours", "hours"]]) { const v = $("#lg-" + i).value.trim(); if (v) n.set(k, v); }
				if (!n.get("hours") && q.get("from")) { n.set("from", q.get("from")); n.set("to", q.get("to") || ""); }
				refocus = "#lg-q";
				const h = "#logs/" + encodeURIComponent(n.toString());
				if (h === location.hash) route(); else location.hash = h;
			};
			$("#lg-source").onchange = $("#lg-level").onchange = $("#lg-hours").onchange = () => $("#lg-find").requestSubmit();
			if ($("#lg-keep")) $("#lg-keep").onsubmit = async (e) => { e.preventDefault(); if (await act({ action: "logs-keep", days: $("#lg-days").value, most: $("#lg-most").value })) route(); };
			$("#lg-save").onsubmit = async (e) => { e.preventDefault(); const f = { action: "logs-save", name: $("#lg-name").value.trim(), tell: $("#lg-tell").checked ? "yes" : "no" }; for (const k of FIELDS) f[k] = q.get(k) || ""; if (await act(f)) route(); };
			let skip = d.LINES.length;
			if ($("#lg-more")) $("#lg-more").onclick = async (e) => {
				const b = e.currentTarget, n = new URLSearchParams(q);
				b.disabled = true;
				/* (the same end as the first page, so new lines don't move the others) */
				n.delete("hours"); n.set("from", d.FROM); n.set("to", d.TO); n.set("skip", skip);
				try {
					const x = await get("logs", n.toString());
					if (mine !== state.token) return;
					main.querySelector(".lg-lines").insertAdjacentHTML("beforeend", rows(x.LINES));
					skip += x.LINES.length;
					if (!x.LINES.length || skip >= x.TOTAL || skip >= 5000) b.remove();
				} catch (err) { say(err.message || String(err), true); }
				b.disabled = false;
			};
		},
		/* the likeliest ways in (v-list-sys-paths) */
		async paths(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Attack paths</h2>", wait(true));
			const r = await get("paths", arg || "");
			if (mine !== state.token) return;
			if (arg && !r.TARGET) { main.innerHTML = `<div class="grid">${block("<h2>Not found</h2>", `<p class="empty"><b>This is not here any more.</b><a href="#paths">All attack paths</a></p>`)}</div>`; return; }
			const KIND = { server: "Server", account: "Account", mailbox: "Mailbox", device: "Device", website: "Website", database: "Database", visitor: "Visitor", group: "Group", site: "Connected site" };
			const BAND = { likely: pill("bad", "ban", "Likely"), possible: pill("warn", "warn", "Possible"), unlikely: pill("off", "off", "Unlikely") };
			const icon = (k) => `<svg viewBox="0 0 24 24" aria-hidden="true">${GR_DRAW[k] || ""}</svg>`;
			const at = (id) => `#graph/${esc(encodeURIComponent(id))}`, to = (t) => (t.startsWith("#vulnerabilities/") ? "#vulnerabilities/" + encodeURIComponent(t.slice(17)) : t);
			const card = (n, cls) => `<a class="pt-card ${cls}" href="${at(n.ID)}">${icon(n.KIND)}<span><b>${esc(n.NAME)}</b><small>${esc(KIND[n.KIND] || n.KIND)}</small></span></a>`;
			const link = (n) => `<a class="rk-name" href="${at(n.ID)}">${esc(n.NAME)}</a>`;
			const arrow = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h15M14 7l5 5-5 5"/></svg>';
			const lost = (r.MISSING || []).length ? `<div class="warnline">Not everything could be read, so some paths may be missing: ${esc(r.MISSING.join("; "))}.</div>` : "";
			const path = (p) => `<li class="pt-path"><div class="pt-head">${BAND[p.BAND]}<p>${p.STEPS.length ? `${plural(p.STEPS.length, "step", "steps")} to <b>${esc(p.TARGET.NAME)}</b>` : `<b>${esc(p.TARGET.NAME)}</b> itself is weak`}</p></div>
				<div class="pt-chain">${card(p.ENTRY, "pt-entry" + (p.STEPS.length ? "" : " pt-goal"))}${p.STEPS.map((s) => `<span class="pt-step">${arrow}<span>${esc(s.BY)}</span></span>${card(s.NODE, s.NODE.ID === p.TARGET.ID ? "pt-goal" : "")}`).join("")}</div>
				<p class="sub pt-start">It starts with ${esc(p.ENTRY.NAME)}: ${esc(p.WHY)}</p></li>`;
			const cut = (c) => `<li><div>${c.KIND === "link" ? `<p class="sub">${link(c.FROM)} ${esc(c.BY)} ${link(c.TO)}</p><p><b>${esc(c.BREAK)}</b></p>` : `<p class="sub">${link(c.FROM)}: ${esc(c.TEXT)}${c.MORE ? ` And ${plural(c.MORE, "other problem", "other problems")}.` : ""}</p><p><b>${esc(c.FIX || "Mend what is wrong with it.")}</b></p>`}</div><p class="rk-drop">Stops <b>${num(c.STOPS)}</b> of ${num(r.PATHS.length)}<span class="sub">${c.SHARE}% less danger</span></p><a class="btn" href="${esc(c.KIND === "link" ? at(c.FROM.ID) : to(c.PAGE || "#graph/" + encodeURIComponent(c.FROM.ID)))}">Open</a></li>`;
			const pick = `<label class="sr" for="pt-to">Paths to</label><select id="pt-to" class="btn"><option value="">Everything that matters</option>${r.TARGETS.map((t) => `<option value="${esc(t.ID)}"${r.TARGET && r.TARGET.ID === t.ID ? " selected" : ""}>${esc(t.NAME)} (${esc(KIND[t.KIND])})</option>`).join("")}${r.TARGET && !r.TARGETS.some((t) => t.ID === r.TARGET.ID) ? `<option selected>${esc(r.TARGET.NAME)}</option>` : ""}</select>`;
			const head = r.TARGET ? `${esc(r.TARGET.NAME)}: the likeliest ways somebody could get to it, step by step, from something that is already known to be weak.` : "The likeliest ways somebody could get to the server, a database or an account, step by step, starting from something that is already known to be weak.";
			main.innerHTML = `<p class="lede">${head}</p>${lost}
				${r.PATHS.length ? `<div class="grid">${block(`<h2>Break these first</h2><p>${r.CUTS.length ? "" : "nothing on these paths can be broken here"}</p>`, r.CUTS.length ? `<div class="body"><p class="note">Each one is a step on the paths below, or the weak spot they start from. "Less danger" is how much all the paths together lose once it is done.</p><ol class="rk-steps">${r.CUTS.map(cut).join("")}</ol></div>` : "")}</div>` : ""}
				<div class="grid">${block(`<h2>${r.TARGET ? "Paths to it" : "The likeliest paths"}</h2><p>${r.ALL > r.PATHS.length ? `${r.PATHS.length} of ${num(r.ALL)}` : ""}</p>`, `<div class="body"><div class="field">${pick}${r.TARGET ? `<a class="btn" href="${at(r.TARGET.ID)}">See its connections</a>` : ""}</div>${r.PATHS.length ? `<ul class="pt-list">${r.PATHS.map(path).join("")}</ul>` : `<p class="empty"><b>No way in was found.</b>${r.ENTRIES ? "Nothing that is known to be weak leads here." : "Nothing is known to be weak right now."} That covers only what this server looks for.</p>`}</div>`)}</div>
				<div class="grid half">${block("<h2>Where they lead</h2>", r.TARGETS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th class="num">Ways in</th><th>Likeliest</th></tr></thead><tbody>${r.TARGETS.map((t) => `<tr><td><a class="rk-name" href="#paths/${esc(encodeURIComponent(t.ID))}">${esc(t.NAME)}</a><span class="sub">${esc(KIND[t.KIND])}</span></td><td class="num">${num(t.WAYS)}</td><td>${BAND[t.BAND]}</td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty"><b>Nowhere.</b></p>`)}
					${block("<h2>How it is worked out</h2>", `<div class="body rk-how"><p>A path starts at something with a known problem: a website with a hole, a leaked password, a lost device. Each step follows what opens what: an account can set new passwords for its mailboxes, a mailbox gets an account's new-password mail, a device is signed in to its account, websites of one account can reach each other's files.</p><p>Its chance is that of the problem, less a little for every step that might not work. It is rough, and only puts the paths in order.</p><p>These are ways the setup allows. They don't say that anybody tried or did it.</p></div>`)}</div>`;
			$("#pt-to").onchange = (e) => { location.hash = e.target.value ? "#paths/" + encodeURIComponent(e.target.value) : "#paths"; };
		},
		/* what needs attention first (v-list-sys-risk) */
		async risk(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Risk score</h2>", wait(true));
			const r = await get("risk", arg || "");
			if (mine !== state.token) return;
			const KIND = { server: ["Server", "Server"], account: ["Account", "Accounts"], mailbox: ["Mailbox", "Mailboxes"], device: ["Device", "Devices"], website: ["Website", "Websites"] };
			const BAND = { high: pill("bad", "ban", "High"), medium: pill("warn", "off", "Medium"), low: pill("off", "off", "Low"), "": pill("good", "ok", "Nothing known") };
			const day = (ts) => new Date(ts * 1000).toLocaleDateString("en", { month: "short", day: "numeric" });
			const to = (t) => (t.startsWith("#vulnerabilities/") ? "#vulnerabilities/" + encodeURIComponent(t.slice(17)) : t);
			const here = (n) => `<a class="rk-name" href="#risk/${esc(encodeURIComponent(n.ID))}">${esc(n.NAME)}</a>`, what = (n) => `${KIND[n.KIND][0]}${n.SUB ? `, ${n.SUB}` : ""}`;
			const lost = (r.MISSING || []).length ? `<div class="warnline">Not everything could be read, so these scores may be too low: ${esc(r.MISSING.join("; "))}.</div>` : "";
			/* the score day by day: one line, read off by pointing at it */
			const trend = (days, now, name) => {
				const d = [...days.filter((x) => day(x.AT) !== day(Date.now() / 1000)), { AT: Date.now() / 1000, TOTAL: now }];
				if (d.length < 2) return `<p class="note rk-none">A line of how it changes starts here tomorrow.</p>`;
				const from = d[0].AT, x = (t) => ((t - from) / (d[d.length - 1].AT - from)) * 100, pts = d.map((p) => `${x(p.AT).toFixed(2)},${(100 - p.TOTAL).toFixed(1)}`).join(" ");
				return `<figure class="rk-trend" data-days="${esc(JSON.stringify(d.map((p) => [Number(x(p.AT).toFixed(2)), p.TOTAL, day(p.AT)])))}"><div class="rk-plot"><svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label="${esc(`${name}: ${d[0].TOTAL} on ${day(from)}, ${now} now`)}"><path class="rk-line-hi" d="M0 50H100M0 80H100"/><polygon points="0,100 ${pts} 100,100"/><polyline points="${pts}"/></svg><span class="rk-lab" style="top:50%">High</span><span class="rk-lab" style="top:80%">Medium</span><i class="rk-at" hidden></i></div><figcaption><span>${esc(day(from))}</span><output></output><span>Today</span></figcaption></figure>`;
			};
			const point = () => main.querySelectorAll(".rk-trend").forEach((f) => {
				const days = JSON.parse(f.dataset.days), plot = f.querySelector(".rk-plot"), at = f.querySelector(".rk-at"), out = f.querySelector("output");
				plot.onpointermove = (e) => {
					const b = plot.getBoundingClientRect(), x = ((e.clientX - b.left) / b.width) * 100, n = days.reduce((a, c) => (Math.abs(c[0] - x) < Math.abs(a[0] - x) ? c : a));
					at.hidden = false;
					at.style.cssText = `left:${n[0]}%;top:${100 - n[1]}%`;
					out.textContent = `${n[2]}: ${n[1]}`;
				};
				plot.onpointerleave = () => { at.hidden = true; out.textContent = ""; };
			});
			const big = (n, band, more) => `<div class="rk-big"><p><b>${n}</b> of 100</p>${BAND[band]}${more || ""}</div>`;
			if (arg) {
				const n = r.NODE;
				if (!n) { main.innerHTML = `<div class="grid">${block("<h2>Not found</h2>", `<p class="empty"><b>This is not here any more.</b><a href="#risk">All scores</a></p>`)}</div>`; return; }
				const rows = [...r.REASONS.map((x) => `<li><b class="num">${x.POINTS}</b><div><p>${esc(x.TEXT)}</p>${x.FIX ? `<p class="sub">${esc(x.FIX)}</p>` : ""}</div>${x.TO ? `<a class="btn" href="${esc(to(x.TO))}">Open</a>` : ""}</li>`),
					...(r.VIA ? [`<li><b class="num">${r.VIA.POINTS}</b><div><p>Whoever gets into ${esc(r.VIA.NODE.NAME)} can get in here too. ${esc(r.VIA.TEXT)}</p><p class="sub">It counts by half. It goes away when ${esc(r.VIA.NODE.NAME)} is safe.</p></div><a class="btn" href="#risk/${esc(encodeURIComponent(r.VIA.NODE.ID))}">Open</a></li>`] : [])];
				const stake = r.OPENS < 0 ? (n.KIND === "server" ? "This is the whole server, so everything is at stake." : "It leads to the whole server, so everything is at stake.") : r.OPENS ? `Somebody who got in could get at ${plural(r.OPENS, "other thing", "other things")} from here.` : "It leads to nothing else.";
				main.innerHTML = `<p class="lede">${esc(what(n))}. How its score comes about, and what brings it down.</p>${lost}
					<div class="grid">${block(`<h2>${esc(n.NAME)}</h2>`, `<div class="body rk-top">${big(n.SCORE, n.BAND)}${trend(r.DAYS, n.SCORE, n.NAME)}</div><div class="body"><p class="actions">${n.TO ? `<a class="btn" href="${esc(to(n.TO))}">Open its own page</a>` : ""}<a class="btn" href="#graph/${esc(encodeURIComponent(n.ID))}">See its connections</a><a class="btn" href="#risk">All scores</a></p></div>`)}</div>
					<div class="grid">${block("<h2>What makes it weak</h2>", rows.length ? `<div class="body"><ul class="rk-sum">${rows.join("")}</ul>
						<dl class="rk-calc"><div><dt>Taken together</dt><dd>${r.WEAK}%</dd></div><div><dt>What is at stake<span class="sub">${esc(stake)}</span></dt><dd>× ${r.STAKE}%</dd></div><div><dt>Score</dt><dd>${n.SCORE}</dd></div></dl><p class="note" style="margin-top:12px">Two problems count for more than one, but less than both added up.</p></div>` : `<p class="empty"><b>Nothing is known against it.</b>That covers only what this server looks for.</p>`)}</div>`;
				point();
				return;
			}
			const change = r.SINCE ? (r.WAS === r.TOTAL ? `<p>The same as on ${esc(day(r.SINCE))}.</p>` : `<p>${r.TOTAL < r.WAS ? "Better" : "Worse"} than on ${esc(day(r.SINCE))}, when it was ${r.WAS}.</p>`) : "";
			const step = (s) => `<li><div><p class="sub">${here(s.NODE)}, ${esc(what(s.NODE).replace(/^./, (c) => c.toLowerCase()))}${s.OTHERS ? `. Also helps ${plural(s.OTHERS, "other", "others")}` : ""}</p><p><b>${esc(s.TEXT)}</b></p>${s.FIX ? `<p>${esc(s.FIX)}</p>` : ""}</div><p class="rk-drop"><b>−${num(s.DROP)}</b> points</p>${s.TO ? `<a class="btn" href="${esc(to(s.TO))}">Open</a>` : ""}</li>`;
			const kinds = Object.keys(KIND).filter((k) => r.THINGS.some((n) => n.KIND === k)), MOST = 50;
			main.innerHTML = `<p class="lede">What needs attention first. Every account, mailbox, device and website gets a score from 0 to 100: how weak it is, times what somebody could get at through it. Lower is better.</p>${lost}
				<div class="grid">${block("<h2>This server</h2>", `<div class="body rk-top">${big(r.TOTAL, r.BAND, `${change}<p class="sub">The average of its ten highest scores. ${r.COUNT.high} high, ${r.COUNT.medium} medium, ${r.COUNT.low} low.</p>`)}${trend(r.DAYS, r.TOTAL, "This server")}</div>`)}</div>
				<div class="grid">${block(`<h2>Do these first</h2><p>${r.MORE > r.STEPS.length ? `${r.STEPS.length} of ${num(r.MORE)}` : ""}</p>`, r.STEPS.length ? `<div class="body"><p class="note">The points are what all scores together drop by once it is done.</p><ol class="rk-steps">${r.STEPS.map(step).join("")}</ol></div>` : `<p class="empty"><b>Nothing to do.</b>No problem is known right now.</p>`)}</div>
				${r.THINGS.length ? `<div class="grid">${block(`<h2>Every score</h2><p>${plural(r.COUNT.none, "other has", "others have")} no known problem</p>`, `<div class="body"><div class="vi-tools"><div class="seg" role="group" aria-label="Show"><button type="button" class="btn" data-rk="" aria-pressed="true">All</button>${kinds.map((k) => `<button type="button" class="btn" data-rk="${k}" aria-pressed="false">${KIND[k][1]}</button>`).join("")}</div></div></div><div id="rk-all"></div>`)}</div>` : ""}
				<div class="grid half">${block(`<h2>What changed</h2><p>${r.SINCE ? `since ${esc(day(r.SINCE))}` : ""}</p>`, r.CHANGED.length ? `<div class="body"><ul class="rk-moved">${r.CHANGED.slice(0, 12).map((c) => `<li><span>${here(c)}<span class="sub">${esc(what(c))}</span></span><span class="${c.SCORE > c.WAS ? "up" : "down"}">${c.WAS} to ${c.SCORE}, ${c.SCORE > c.WAS ? "worse" : "better"}</span></li>`).join("")}</ul></div>` : `<p class="empty"><b>${r.SINCE ? "No score moved much." : "Nothing to compare with yet."}</b>${r.SINCE ? "" : "The scores are written down once a day."}</p>`)}
					${block("<h2>How it is worked out</h2>", `<div class="body rk-how"><p>Counted are known holes and attacks on them, weak spots of the websites, what is open from outside, leaked passwords, administrators with only a password, lost devices and those that break the device policy, held mailboxes, and late updates.</p><p>An urgent problem weighs 70, a serious one 25, a minor one 5. 50 and more is high, 20 and more medium. The weakest thing that opens it counts by half. What is at stake then takes that down to between 60% and 100%.</p><p>The numbers put things in order. They are not the chance of a break-in, and a 0 only means that nothing is known. What you marked as fine elsewhere doesn't count.</p></div>`)}</div>`;
			point();
			let kind = "", all = false;
			const show = () => {
				const box = $("#rk-all");
				if (!box) return;
				const xs = r.THINGS.filter((n) => !kind || n.KIND === kind), cut = all ? xs : xs.slice(0, MOST);
				box.innerHTML = `<div class="body flush"><div class="scroll"><table class="rk-table"><thead><tr><th>What</th><th>Score</th><th>Why</th></tr></thead><tbody>${cut.map((n) => `<tr><td>${here(n)}<span class="sub">${esc(what(n))}</span></td><td><span class="rk-score ${n.BAND}"><b>${n.SCORE}</b><i aria-hidden="true"><u style="width:${n.SCORE}%"></u></i></span></td><td>${n.WHY ? esc(n.WHY) : n.VIA ? `Through ${esc(n.VIA.NODE.NAME)}: ${esc(n.VIA.TEXT)}` : ""}${n.PROBLEMS > 1 ? `<span class="sub">and ${plural(n.PROBLEMS - 1, "other problem", "other problems")}</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>${xs.length > cut.length ? `<div class="body"><button type="button" class="btn" data-rk-all>Show all ${num(xs.length)}</button></div>` : ""}`;
			};
			show();
			main.onclick = (e) => {
				const b = e.target.closest("[data-rk]");
				if (e.target.closest("[data-rk-all]")) { all = true; show(); }
				if (!b) return;
				kind = b.dataset.rk;
				main.querySelectorAll("[data-rk]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
				show();
			};
		},
		/* how everything hangs together (v-list-sys-graph) */
		async graph(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Connections</h2>", wait(true));
			const r = await get("graph", arg || "");
			if (mine !== state.token) return;
			const KIND = { server: ["Server", "Servers"], account: ["Account", "Accounts"], mailbox: ["Mailbox", "Mailboxes"], device: ["Device", "Devices"], website: ["Website", "Websites"], database: ["Database", "Databases"], program: ["Program", "Programs"], visitor: ["Visitor", "Visitors"], address: ["Address", "Addresses"], group: ["Group", "Groups"], site: ["Connected site", "Connected sites"] };
			const DRAW = GR_DRAW;
			const LEVEL = { high: pill("bad", "ban", "Urgent"), medium: pill("warn", "off", "Look at it"), low: pill("off", "off", "Good to know"), "": "" };
			const icon = (k) => `<svg viewBox="0 0 24 24" aria-hidden="true">${DRAW[k] || ""}</svg>`;
			const to = (id) => `#graph/${esc(encodeURIComponent(id))}`;
			const name = (n) => `<a class="gr-name" href="${to(n.ID)}">${icon(n.KIND)}<span>${esc(n.NAME)}</span></a>`;
			const what = (n) => `${KIND[n.KIND][0]}${n.SUB ? `, ${n.SUB}` : ""}`;
			const lost = (r.MISSING || []).length ? `<div class="warnline">Not everything could be read, so something may be missing here: ${esc(r.MISSING.join("; "))}.</div>` : "";
			/* what is connected at this moment, as rows of a table */
			const ago = (s) => (s < 90 ? `${s} seconds` : s < 5400 ? `${Math.round(s / 60)} minutes` : s < 129600 ? `${Math.round(s / 3600)} hours` : `${Math.round(s / 86400)} days`);
			const nowRows = (rows, id) => {
				if (!rows.length) return `<p class="empty"><b>Nothing is connected right now.</b>${id.startsWith("database:") || id.startsWith("website:") ? "A PHP page connects for a moment and leaves again, so it is seldom caught here." : ""}</p>`;
				return `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>From</th><th>State</th><th class="num">Connections</th></tr></thead><tbody>${rows.map((l) => {
					const other = l.THING.ID === id ? l.WITH : l.THING, out = l.STATE === "out";
					const who = out ? (l.THING.ID === id ? "Its own program, to elsewhere" : name(l.THING)) : other && other.ID !== id ? name(other) : esc(l.PROGRAM || (l.FROM ? "Somebody" : "A program on this server"));
					return `<tr><td>${who}${l.USER ? `<span class="sub">as the user ${esc(l.USER)}</span>` : ""}</td><td>${l.FROM ? (out ? `to ${esc(l.FROM)}` : l.KNOWN === "yes" ? `<a class="ip" href="${to("address:" + l.FROM)}">${esc(l.FROM)}</a>` : `<a class="ip" href="#address/${esc(encodeURIComponent(l.FROM))}">${esc(l.FROM)}</a>`) : "This server"}</td><td>${esc({ busy: "Working", idle: "Waiting", out: "Open", "": "Open" }[l.STATE] || l.STATE)}${l.FOR ? `<span class="sub">for ${ago(l.FOR)}</span>` : ""}</td><td class="num">${num(l.N)}</td></tr>`;
				}).join("")}</tbody></table></div></div>`;
			};
			if (arg) {
				const n = r.NODE;
				if (!n) { main.innerHTML = `<div class="grid">${block("<h2>Not found</h2>", `<p class="empty"><b>This is not here any more.</b>It was removed, or nothing was seen of it in the last 30 days. <a href="#graph">Everything</a></p>`)}</div>`; return; }
				/* the picture: what leads here on the left, where it leads on the right, as many of each kind as fit */
				const FEW = 5, sides = { no: new Map(), yes: new Map() };
				for (const l of r.LINKS) { const m = sides[l.OUT]; if (!m.has(l.REL)) m.set(l.REL, []); m.get(l.REL).push(l); }
				const card = (l) => `<a class="gr-card ${l.NODE.LEVEL}" href="${to(l.NODE.ID)}" title="${esc(`${n.NAME} ${l.TEXT} ${l.NODE.NAME}`)}">${icon(l.NODE.KIND)}<span>${esc(l.NODE.NAME)}</span>${l.NODE.LEVEL === "high" ? `<em>${ICON.ban}<span class="sr">urgent</span></em>` : ""}</a>`;
				const side = (m) => [...m.values()].map((xs) => `<div class="gr-set"><p>${esc(xs[0].TEXT)}</p>${xs.slice(0, FEW).map(card).join("")}${xs.length > FEW ? `<a class="gr-more" href="#gr-all">and ${xs.length - FEW} more</a>` : ""}</div>`).join("");
				const picture = `<div class="gr-pic"><svg class="gr-lines" aria-hidden="true"></svg><div class="gr-side">${side(sides.no)}</div><div class="gr-mid"><div class="gr-card gr-this ${n.LEVEL}">${icon(n.KIND)}<b>${esc(n.NAME)}</b><span>${esc(what(n))}</span></div></div><div class="gr-side">${side(sides.yes)}</div></div>`;
				const walk = (xs) => { const cut = xs.slice(0, 60); return `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>How</th><th class="num">Steps away</th></tr></thead><tbody>${cut.map((x) => `<tr><td>${name(x.NODE)}<span class="sub">${esc(what(x.NODE))}</span></td><td>${x.STEP > 1 ? `<span class="sub">through ${esc(x.VIA)}</span>` : ""}${esc(x.BY)}</td><td class="num">${x.STEP}</td></tr>`).join("")}</tbody></table></div></div>${xs.length > cut.length ? `<p class="note">and ${xs.length - cut.length} more</p>` : ""}`; };
				const page = n.TO ? `<a class="btn" href="${esc(n.TO.startsWith("#vulnerabilities/") ? "#vulnerabilities/" + encodeURIComponent(n.TO.slice(17)) : n.TO)}">Open its own page</a>` : "";
				main.innerHTML = `<p class="lede">${esc(n.NAME)} and everything the server has seen connected to it. Sign-ins count for ${r.DAYS} days. Click anything to put it in the middle.</p>${lost}
					<div class="grid">${block(`<h2>${esc(n.NAME)}</h2><p>${esc(what(n))}</p>`, `<div class="body">${n.WHY.length ? `<div class="gr-why">${LEVEL[n.LEVEL]}<ul>${n.WHY.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></div>` : ""}<p class="actions">${page}${["server", "account", "mailbox", "device", "website"].includes(n.KIND) ? `<a class="btn" href="#risk/${esc(encodeURIComponent(n.ID))}">Its risk score</a>` : ""}${["server", "account", "database"].includes(n.KIND) ? `<a class="btn" href="#paths/${esc(encodeURIComponent(n.ID))}">Ways in to it</a>` : ""}<a class="btn" href="#graph">Everything</a></p></div>${r.LINKS.length ? picture : `<p class="empty"><b>Nothing is connected to it.</b></p>`}`)}</div>
					${n.KIND === "database" ? (() => {
						const uses = r.LINKS.filter((l) => l.REL === "uses"), open = new Map();
						for (const l of r.LIVE) if (l.WITH) open.set(l.WITH.ID, (open.get(l.WITH.ID) || 0) + l.N);
						const extra = r.LIVE.filter((l) => l.WITH && l.WITH.KIND === "website" && !uses.some((u) => u.NODE.ID === l.WITH.ID)).filter((l, i, a) => a.findIndex((x) => x.WITH.ID === l.WITH.ID) === i).map((l) => ({ NODE: l.WITH, LAST: 0, NOTE: "" }));
						const all = [...uses, ...extra], file = (u) => (u.NOTE ? u.NOTE.replace(/^named/, "Named") : "Not named in its files");
						return `<div class="grid">${block(`<h2>Websites that use it</h2><p>${all.length || ""}</p>`, all.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Website</th><th>How it is known</th><th>Connected</th></tr></thead><tbody>${all.map((u) => `<tr><td>${name(u.NODE)}<span class="sub">${esc(what(u.NODE))}</span></td><td class="gr-file">${esc(file(u))}</td><td>${open.has(u.NODE.ID) ? pill("good", "ok", `Now: ${num(open.get(u.NODE.ID))}`) : u.LAST ? `Last seen ${esc(stamp(u.LAST))}` : "Not seen yet"}</td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty"><b>No website was found using it.</b>${r.READ && r.READ.AT ? `No file of the websites here names it, read ${esc(stamp(r.READ.AT))}, and none was seen connected${r.READ.SINCE ? ` since ${esc(stamp(r.READ.SINCE))}` : ""}. It may be left over, but something other than a website could still need it.` : "The websites' files were not read yet. That happens once a day."}</p>`)}</div>`;
					})() : ""}
					${["server", "account", "mailbox", "website", "database", "address"].includes(n.KIND) ? `<div class="grid">${block('<h2>Connected now</h2><p id="gr-when"></p>', `<div id="gr-now">${nowRows(r.LIVE, n.ID)}</div>`)}</div>` : ""}
					<div class="grid half">${block("<h2>If somebody got into it</h2><p>what they could get at next</p>", r.ALL === "yes" ? `<p class="empty"><b>Everything on this server.</b>${n.KIND === "server" ? "" : "It leads to an administrator."}</p>${r.REACH.length ? walk(r.REACH) : ""}` : r.REACH.length ? walk(r.REACH) : `<p class="empty"><b>Nothing further that is known.</b></p>`)}
						${block("<h2>What leads to it</h2><p>who or what could open it</p>", r.INTO.length ? walk(r.INTO) : `<p class="empty"><b>Nothing that is known.</b></p>`)}</div>
					<p class="note gr-note">These two lists say what is possible with the way things are set up. They don't say that anybody did it.</p>
					${r.LINKS.length ? `<div class="grid" id="gr-all">${block(`<h2>Every connection</h2><p>${r.LINKS.length}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Connection</th><th>What</th><th>Last seen</th></tr></thead><tbody>${r.LINKS.map((l) => `<tr><td>${esc(l.TEXT)}${l.NOTE ? `<span class="sub">${esc(l.NOTE)}</span>` : ""}</td><td>${name(l.NODE)}<span class="sub">${esc(what(l.NODE))}</span>${l.NODE.LEVEL === "high" || l.NODE.LEVEL === "medium" ? `<span class="gr-level">${LEVEL[l.NODE.LEVEL]}</span>` : ""}</td><td>${l.LAST ? esc(stamp(l.LAST)) : ""}${l.COUNT > 1 ? `<span class="sub">${plural(l.COUNT, "time", "times")}</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : ""}`;
				/* looked at again every ten seconds, while somebody is looking */
				const box = $("#gr-now");
				if (box) {
					const again = async () => {
						if (mine !== state.token || !box.isConnected) return;
						if (!document.hidden && !box.contains(document.activeElement)) {
							try {
								const x = await get("graphnow", n.ID);
								if (mine !== state.token || !box.isConnected) return;
								box.innerHTML = nowRows(x.LIVE, n.ID);
								$("#gr-when").textContent = `at ${new Date(x.AT * 1000).toLocaleTimeString("en")}`;
							} catch (e) { $("#gr-when").textContent = "could not be read again"; }
						}
						setTimeout(again, 10000);
					};
					$("#gr-when").textContent = `at ${new Date().toLocaleTimeString("en")}`;
					setTimeout(again, 10000);
				}
				const pic = main.querySelector(".gr-pic");
				if (!pic) return;
				/* the lines follow the cards, so they are drawn from where those really are */
				const lines = () => {
					const svg = pic.querySelector("svg.gr-lines"), box = pic.getBoundingClientRect(), mid = pic.querySelector(".gr-this").getBoundingClientRect();
					if (getComputedStyle(svg).display === "none") return;
					svg.setAttribute("viewBox", `0 0 ${box.width} ${box.height}`);
					svg.innerHTML = [...pic.querySelectorAll(".gr-side")].map((s, right) => [...s.querySelectorAll("a")].map((a) => {
						const b = a.getBoundingClientRect(), y1 = b.top + b.height / 2 - box.top, y2 = mid.top + mid.height / 2 - box.top, x1 = (right ? b.left : b.right) - box.left, x2 = (right ? mid.right : mid.left) - box.left, half = (x1 + x2) / 2;
						return `<path class="${a.classList.contains("high") ? "high" : ""}" d="M${x1} ${y1}C${half} ${y1} ${half} ${y2} ${x2} ${y2}"/>`;
					}).join("")).join("");
				};
				lines();
				const eye = new ResizeObserver(() => (pic.isConnected ? lines() : eye.disconnect()));
				eye.observe(pic);
				main.onclick = (e) => { if (e.target.closest(".gr-more")) { e.preventDefault(); $("#gr-all").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }); } };
				return;
			}
			const first = r.NODES.filter((n) => n.LEVEL === "high" || n.LEVEL === "medium"), kinds = Object.keys(KIND).filter((k) => r.NODES.some((n) => n.KIND === k)), MOST = 100;
			const table = (xs) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>Why</th><th class="num">Connections</th><th></th></tr></thead><tbody>${xs.map((n) => `<tr><td>${name(n)}<span class="sub">${esc(what(n))}</span></td><td>${esc(n.WHY[0] || "")}</td><td class="num">${num(n.LINKS)}${n.NOW ? `<span class="sub gr-live">${num(n.NOW)} now</span>` : ""}</td><td>${LEVEL[n.LEVEL]}</td></tr>`).join("")}</tbody></table></div></div>`;
			main.innerHTML = `<p class="lede">Who uses what, where it leads and what is connected now: accounts, mailboxes, devices, websites, databases and visitors, joined from everything the server knows. Open one to see what is connected to it.</p>${lost}
				<div class="grid">${block(`<h2>Find something</h2><p>${plural(r.NODES.length, "thing", "things")}, ${plural(r.LINKS, "connection", "connections")}</p>`, `<div class="vi-tools"><div class="seg" role="group" aria-label="Show"><button type="button" class="btn" data-gk="" aria-pressed="true">All</button>${kinds.filter((k) => k !== "server").map((k) => `<button type="button" class="btn" data-gk="${k}" aria-pressed="false">${KIND[k][1]} <span class="n">${num(r.NODES.filter((n) => n.KIND === k).length)}</span></button>`).join("")}</div><label class="sr" for="gr-q">Find by name</label><input id="gr-q" class="vi-q" type="search" placeholder="Name, address or account" autocomplete="off" spellcheck="false"></div><div id="gr-found" aria-live="polite"></div>`)}</div>`;
			const found = $("#gr-found");
			let kind = "";
			const show = () => {
				const q = $("#gr-q").value.trim().toLowerCase(), free = !q && !kind;
				const xs = free ? first : r.NODES.filter((n) => (!kind || n.KIND === kind) && (!q || `${n.NAME} ${n.SUB} ${n.ID}`.toLowerCase().includes(q)));
				found.innerHTML = `<h3 class="sub-h">${free ? "Look at these first" : plural(xs.length, "found", "found")}</h3>` + (xs.length ? table(xs.slice(0, MOST)) + (xs.length > MOST ? `<p class="note">The first ${MOST} are shown. Type a name to find the others.</p>` : "") : `<p class="empty"><b>${free ? "Nothing stands out." : "Nothing by that name."}</b>${free ? "Pick a kind above, or type a name." : ""}</p>`);
			};
			show();
			$("#gr-q").oninput = show;
			main.onclick = (e) => {
				const b = e.target.closest("[data-gk]");
				if (!b) return;
				kind = b.dataset.gk;
				main.querySelectorAll("[data-gk]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
				show();
			};
		},
		/* weak spots of the websites here (v-update-sys-website-check) */
		async websitecheck(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Website check</h2>", wait());
			const r = await get("websitecheck");
			if (mine !== state.token) return;
			const LEVEL = { high: pill("bad", "ban", "Urgent"), medium: pill("warn", "off", "Serious"), low: pill("off", "off", "Minor") };
			const DEPTH = { off: "Not at all", look: "Look only", try: "Look and try" };
			const link = (key, text) => `<a href="#websitecheck/${esc(encodeURIComponent(key))}">${text}</a>`;
			const live = r.FOUND.filter((f) => !f.GONE && !f.FINE), fine = r.FOUND.filter((f) => !f.GONE && f.FINE), gone = r.FOUND.filter((f) => f.GONE);
			const button = (f) => f.GONE ? "" : `<button class="btn" data-wk="${esc(f.KEY)}" data-to="${f.FINE ? "open" : "fine"}">${f.FINE ? "Put back" : "It's fine"}</button>`;
			const places = (f, n) => { const p = Object.entries(f.PLACES); return p.slice(0, n).map(([w, seen]) => `<span class="mono" style="overflow-wrap:anywhere;display:block">${esc(w)}</span>${seen ? `<span class="sub" style="overflow-wrap:anywhere">${esc(seen)}</span>` : ""}`).join("") + (p.length > n ? `<span class="sub">and ${p.length - n} more</span>` : ""); };
			const row = (f) => `<tr><td>${f.GONE ? pill("good", "ok", "Gone") : LEVEL[f.LEVEL]}</td><td><b>${esc(f.SITE)}</b></td><td>${link(f.KEY, esc(f.NAME))}<span class="sub">${esc(f.GONE ? `gone since ${stamp(f.GONE)}` : f.WHY)}</span>${f.FINE ? `<span class="sub">set aside by ${esc(f.FINE)}</span>` : ""}</td><td>${places(f, 2)}</td><td><span class="actions">${button(f)}</span></td></tr>`;
			const table = (xs) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>How urgent</th><th>Website</th><th>What</th><th>Where on it</th><th></th></tr></thead><tbody>${xs.map(row).join("")}</tbody></table></div></div>`;
			const site = r.SITES.find((s) => s.SITE === arg), one = !site && (arg || "").includes("|") ? r.FOUND.find((f) => f.KEY === arg) : null;
			const back = `<div class="body"><a href="#websitecheck">All websites</a></div>`;
			const listen = () => {
				main.onclick = async (e) => {
					const b = e.target.closest("[data-wk],[data-wn]");
					if (!b) return;
					b.disabled = true;
					if (await act(b.dataset.wk ? { action: "website-check-mark", key: b.dataset.wk, state: b.dataset.to } : { action: "website-check-now", site: b.dataset.wn })) route(); else b.disabled = false;
				};
				main.onchange = async (e) => {
					const s = e.target.closest("[data-wd]");
					if (!s) return;
					s.disabled = true;
					await act({ action: "website-check-depth", site: s.dataset.wd, mode: s.value });
					route();
				};
			};
			const depth = (s) => `<select data-wd="${esc(s.SITE)}" aria-label="How deep to look at ${esc(s.SITE)}">${Object.entries(DEPTH).map(([k, n]) => `<option value="${k}"${k === s.MODE ? " selected" : ""}>${n}</option>`).join("")}</select>`;
			const busy = r.BUSY === "yes";
			listen();
			if (one) {
				main.innerHTML = `<p class="lede">${esc(one.NAME)}, on ${esc(one.SITE)}. ${esc(one.WHY)}</p>
					<div class="grid">${block("<h2>What to do</h2>", `<div class="body"><p style="margin:0">${one.GONE ? pill("good", "ok", "Gone") : LEVEL[one.LEVEL]} ${esc(one.FIX)}</p>${one.FINE ? `<p class="note" style="margin:8px 0 0">Set aside by ${esc(one.FINE)}. It comes back if it turns up in another place.</p>` : ""}<p class="note" style="margin:8px 0 0">First seen ${esc(stamp(one.FIRST))}, last seen ${esc(stamp(one.LAST))}.</p>
						<p class="actions" style="margin:12px 0 0">${button(one)}<button class="btn" data-wn="${esc(one.SITE)}"${busy ? " disabled" : ""}>Check this website again</button></p></div>`)}</div>
					<div class="grid">${block(`<h2>Where on it</h2><p>${plural(Object.keys(one.PLACES).length, "place", "places")}</p>`, `<div class="body">${places(one, 25)}</div><div class="body"><a href="#websitecheck/${esc(one.SITE)}">Everything about ${esc(one.SITE)}</a></div>`)}</div>`;
				return;
			}
			if (arg && !site && arg !== "minor") { main.innerHTML = `<div class="grid">${block("<h2>Not found</h2>", `<p class="empty"><b>This is no longer kept.</b><a href="#websitecheck">All websites</a></p>`)}</div>`; return; }
			if (site) {
				const its = (xs) => xs.filter((f) => f.SITE === site.SITE), a = its(live), b = its(fine), c = its(gone);
				main.innerHTML = `<p class="lede">${esc(site.SITE)}, of ${esc(site.USER)}. ${site.AT ? `${site.PAGES ? `${plural(site.PAGES, "page", "pages")} opened` : "No page could be opened"} on ${esc(stamp(site.AT))}.` : "Not looked at yet."}</p>
					<div class="grid">${block("<h2>How deep to look</h2>", `<div class="body"><p class="actions" style="margin:0">${depth(site)}<a class="btn" href="#graph/${esc(encodeURIComponent("website:" + site.SITE))}">Connections</a><button class="btn" data-wn="${esc(site.SITE)}"${busy ? " disabled" : ""}>Check this website now</button></p>
						<p class="note" style="margin:8px 0 0">"Look and try" also puts harmless marks into search boxes and addresses, to see whether they come back as code or reach the database. Forms that send something are never sent.</p>
						${site.VIEWS ? `<p class="note" style="margin:8px 0 0">${plural(site.VIEWS, "page was", "pages were")} also opened in a real browser, not signed in.${site.REFUSED ? ` ${plural(site.REFUSED, "thing they tried to send was", "things they tried to send were")} stopped.` : ""}</p>` : ""}
						${site.NOTE ? `<p class="note" style="margin:8px 0 0">Not looked at to the end: ${esc(site.NOTE)}.</p>` : ""}${site.POSTS ? `<p class="note" style="margin:8px 0 0">${plural(site.POSTS, "form that sends something was", "forms that send something were")} seen and left alone.</p>` : ""}</div>`)}</div>
					<div class="grid">${block(`<h2>Found</h2><p>${a.length}</p>`, (a.length ? table(a) : `<p class="empty"><b>${site.AT ? "Nothing found." : "Nothing yet."}</b></p>`) + back)}</div>
					${b.length ? `<div class="grid">${block(`<h2>Fine as they are</h2><p>${b.length}</p>`, table(b))}</div>` : ""}${c.length ? `<div class="grid">${block("<h2>Gone</h2><p>in the last 60 days</p>", table(c))}</div>` : ""}`;
				return;
			}
			const by = (l) => live.filter((f) => f.LEVEL === l), high = by("high"), medium = by("medium"), low = by("low");
			/* the minor ones are the same few on many websites: one row each */
			const kinds = Object.values(low.reduce((a, f) => { (a[f.ID] ||= { ...f, ON: [] }).ON.push(f); return a; }, {})), all = arg === "minor";
			const count = (s, l) => live.filter((f) => f.SITE === s.SITE && f.LEVEL === l).length;
			const last = r.LAST, status = busy ? pill("warn", "off", "Checking now") : r.OVERDUE === "yes" ? pill("bad", "ban", "Overdue") : last ? (r.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Weekly check off")) : pill("off", "off", "Not checked yet");
			main.innerHTML = `<p class="lede">Once a week every website on this server is opened the way a visitor would, and looked at for weak spots: files that should not be public, missing encryption, sign-ins without protection. It only opens pages: forms that send or change something are never sent.</p>
				<div class="grid">${block("<h2>Weekly check</h2>", `<div class="body"><p style="margin:0">${status} ${last ? `Last check ${esc(stamp(last.AT))}: ${plural(last.SITES, "website", "websites")}.` : "No website has been looked at yet."}</p>${r.BROWSER === "no" ? `<p class="note" style="margin:8px 0 0">There is no Chrome or Chromium on this server, so pages that are built in the browser stay unseen.</p>` : ""}<p class="actions" style="margin:12px 0 0"><button class="btn" data-wn=""${busy ? " disabled" : ""}>Check all now</button></p></div>`)}</div>
				${last || live.length ? `<div class="grid">${block(`<h2>Do these first</h2><p>${high.length}</p>`, high.length ? table(high) : `<p class="empty"><b>Nothing urgent.</b>No website here gives out something it should not, as far as this check can see.</p>`)}</div>` : ""}
				${medium.length ? `<div class="grid">${block(`<h2>Worth repairing</h2><p>${medium.length}</p>`, table(medium))}</div>` : ""}
				${kinds.length ? `<div class="grid">${block(`<h2>Minor</h2><p>${plural(kinds.length, "kind", "kinds")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>What</th><th>Websites</th><th>What to do</th></tr></thead><tbody>${kinds.map((k) => `<tr><td><b>${esc(k.NAME)}</b><span class="sub">${esc(k.WHY)}</span></td><td>${(all ? k.ON : k.ON.slice(0, 3)).map((f) => link(f.KEY, esc(f.SITE))).join("<br>")}${!all && k.ON.length > 3 ? `<span class="sub">and ${k.ON.length - 3} more</span>` : ""}</td><td><span class="sub">${esc(k.FIX)}</span></td></tr>`).join("")}</tbody></table></div></div>${all || kinds.some((k) => k.ON.length > 3) ? `<div class="body"><a href="#websitecheck${all ? "" : "/minor"}">${all ? "Show fewer websites" : "Show every website"}</a></div>` : ""}`)}</div>` : ""}
				<div class="grid">${block(`<h2>Websites</h2><p>${r.SITES.length}</p>`, r.SITES.length ? `<p class="note" style="margin:12px 0 0">"Look and try" also puts harmless marks into search boxes and addresses. Use it for websites you know well.</p><div class="body flush"><div class="scroll"><table><thead><tr><th>Website</th><th>Found</th><th>Last looked at</th><th>How deep</th></tr></thead><tbody>${r.SITES.map((s) => { const h = count(s, "high"), m = count(s, "medium"), l = count(s, "low"); return `<tr><td><b>${link(s.SITE, esc(s.SITE))}</b><span class="sub">${esc(s.USER)}</span></td>
					<td>${h ? pill("bad", "ban", `${h} urgent`) : ""} ${m ? pill("warn", "off", `${m} serious`) : ""}${s.AT && s.NOTE ? pill("warn", "off", "Not finished") : h || m ? "" : s.AT ? pill("good", "ok", l ? "Only minor" : "Nothing") : `<span class="sub">not yet</span>`}</td><td>${s.AT ? `${esc(stamp(s.AT))}<span class="sub">${esc(s.NOTE || plural(s.PAGES, "page", "pages"))}</span>` : `<span class="sub">never</span>`}</td><td>${depth(s)}</td></tr>`; }).join("")}</tbody></table></div></div>` : `<p class="empty"><b>No website on this server.</b></p>`)}</div>
				${fine.length ? `<div class="grid">${block(`<h2>Fine as they are</h2><p>${fine.length}</p>`, table(fine))}</div>` : ""}
				${gone.length ? `<div class="grid">${block("<h2>Gone</h2><p>in the last 60 days</p>", table(gone.sort((a, b) => b.GONE - a.GONE).slice(0, 20)))}</div>` : ""}`;
		},
		/* cloud and containers (lib/hcp_cloud.py): what runs beside the server and what its cloud accounts allow */
		async cloud() {
			const mine = state.token;
			main.innerHTML = block("<h2>Cloud and containers</h2>", wait());
			const r = await get("cloud");
			if (mine !== state.token) return;
			const LEVEL = { high: ["bad", "warn", "High"], medium: ["warn", "off", "Medium"], low: ["off", "off", "Low"] };
			const open = r.FINDINGS.filter((f) => !f.GONE && !f.FINE), rest = r.FINDINGS.filter((f) => f.GONE || f.FINE);
			const partOf = (f) => r.PART_NAMES[f.PART] || f.PART;
			const frow = (f) => `<tr><td>${f.GONE ? pill("good", "ok", "Gone") : f.FINE ? pill("off", "off", "Marked fine") : pill(...LEVEL[f.LEVEL])}<span class="sub">${esc(partOf(f))}</span></td>
				<td><b>${esc(f.TITLE)}</b><div class="av-why">${esc(f.MEANS)}</div>${f.GONE ? "" : `<div class="av-why"><b>What to do:</b> ${esc(f.FIX)}</div>`}</td>
				<td class="when">since ${esc(stamp(f.FIRST))}${f.FINE ? `<span class="sub">by ${esc(f.FINE)}</span>` : ""}</td>
				<td class="actions">${f.GONE ? "" : `${f.FIXABLE && !f.FINE ? `<button class="btn primary" data-cl="fix" data-key="${esc(f.KEY)}" data-ask="${esc(f.FIXABLE)}">Fix it</button> ` : ""}<button class="btn" data-cl="${f.FINE ? "again" : "fine"}" data-key="${esc(f.KEY)}">${f.FINE ? "Count it again" : "It is fine"}</button>`}</td></tr>`;
			const boxes = r.THINGS.filter((t) => t.PART === "containers"), zones = r.THINGS.filter((t) => t.PART === "cloudflare");
			const foundAt = (prefix) => { const n = open.filter((f) => f.KEY.startsWith(prefix)); const worst = ["high", "medium", "low"].find((l) => n.some((f) => f.LEVEL === l)); return worst ? `${pill(...LEVEL[worst])}<span class="sub">${plural(n.length, "finding", "findings")}</span>` : pill("good", "ok", "Nothing found"); };
			const SSL = { strict: "Full (strict)", full: "Full", flexible: "Flexible", off: "Off" };
			const zrow = (t) => `<tr><td><b>${esc(t.NAME)}</b><span class="sub">${esc(t.PLAN || "")}${t.OWNER && t.OWNER !== "server" ? ` · token of ${esc(t.OWNER)}` : ""}</span></td><td>${t.STATE === "active" ? pill("good", "ok", "Active") : pill("warn", "off", t.STATE === "paused" ? "Paused" : "Not active")}</td>
				<td>${esc(SSL[t.SSL] || t.SSL || "")}</td><td>${esc(t.MIN_TLS || "")}</td><td>${t.HTTPS === "on" ? "On" : "Off"}</td><td>${esc({ on: "On", off: "Off", pending: "Pending", unknown: "Not read" }[t.DNSSEC] || "")}</td><td>${num(t.PROXIED)} of ${num(t.RECORDS)}</td><td>${foundAt(`cloudflare|${t.NAME}|`)}</td></tr>`;
			const awsUsers = r.THINGS.filter((t) => t.PART === "aws"), repos = r.THINGS.filter((t) => t.PART === "github");
			const YN = { yes: "Yes", no: "No", unknown: "Not read" };
			const arow = (t) => `<tr><td><b>${esc(t.NAME)}</b>${t.ADMIN === "yes" ? `<span class="sub">full rights</span>` : ""}</td><td>${YN[t.CONSOLE] || ""}</td><td>${t.MFA === "" ? "Not read" : t.MFA ? "Yes" : "No"}</td><td>${num(t.KEYS)}</td><td>${t.OLDEST === "" ? "" : `${num(t.OLDEST)} days`}</td><td>${foundAt(`aws|user|${t.NAME}|`)}</td></tr>`;
			const grow = (t) => `<tr><td><b>${esc(t.NAME)}</b><span class="sub">${t.VISIBILITY === "private" ? "Private" : "Public"}${t.FORK === "yes" ? ", a fork" : ""}${t.ARCHIVED === "yes" ? ", archived" : ""}</span></td><td>${YN[t.PROTECTED] || ""}</td><td>${t.SECRETS === "" ? "Not read" : num(t.SECRETS)}</td><td>${t.ALERTS === "" ? "Not read" : num(t.ALERTS)}</td><td>${foundAt(`github|repo|${t.NAME}|`)}</td></tr>`;
			/* the same fixable finding on several domains: one button for all of them */
			const many = [...new Set(open.filter((f) => f.FIXABLE && f.GROUP).map((f) => f.GROUP))].map((g) => [g, open.filter((f) => f.FIXABLE && f.GROUP === g)]).filter((x) => x[1].length > 1);
			const manyBar = many.length ? `<div class="body">${many.map(([g, fs]) => `<p style="margin:0 0 8px"><b>${esc(g)}</b> on ${num(fs.length)} domains. <button class="btn primary" data-cl="fixall" data-group="${esc(g)}">Fix all ${num(fs.length)}</button></p>`).join("")}</div>` : "";
			const trow = (t) => `<tr><td><b>${esc(t.NAME)}</b><span class="sub">${t.KIND === "vm" ? "Virtual machine" : "Container"}, ${esc(t.ENGINE)}</span></td><td>${t.STATE === "running" ? pill("good", "ok", "Running") : pill("off", "off", "Stopped")}${t.AUTOSTART === "yes" ? `<span class="sub">starts with the server</span>` : ""}</td>
				<td>${esc(t.OS || "")}${t.ADDRESSES.length ? `<span class="sub">${esc(t.ADDRESSES.join(", "))}</span>` : ""}</td><td>${esc([t.CPU && `${t.CPU} CPU`, t.MEMORY].filter(Boolean).join(", ") || "No limit")}</td>
				<td>${(() => { const n = open.filter((f) => f.KEY.startsWith(`containers|${t.KEY}|`)); const worst = ["high", "medium", "low"].find((l) => n.some((f) => f.LEVEL === l)); return worst ? `${pill(...LEVEL[worst])}<span class="sub">${plural(n.length, "finding", "findings")}</span>` : pill("good", "ok", "Nothing found"); })()}</td></tr>`;
			const P = r.PARTS, when = (p) => (P[p] ? (P[p].ERROR ? `could not be looked at: ${esc(P[p].ERROR)}` : `looked at ${esc(stamp(P[p].AT))}${P[p].NOTE ? `; ${esc(P[p].NOTE)}` : ""}`) : "not looked at yet");
			main.innerHTML = `<p class="lede">What runs beside this server (containers and virtual machines) and what its cloud accounts allow. The check <b>reports</b>: it changes nothing in a container or an account. What it finds counts in the <a href="#risk">risk score</a>, and known holes inside running containers show under <a href="#vulnerabilities">Vulnerabilities</a>.</p>
				<div class="grid">${block("<h2>How it stands</h2>", `<div class="body"><p class="av-sum" style="margin:0 0 10px">${r.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Off")} ${r.COUNT.high ? pill("bad", "warn", `${num(r.COUNT.high)} high`) : ""} ${r.COUNT.medium ? pill("warn", "off", `${num(r.COUNT.medium)} medium`) : ""} ${pill("off", "off", `${num(r.COUNT.low)} low`)}</p>
					<p style="margin:0">Containers and virtual machines: ${when("containers")}${r.ENGINES.length ? ` (${esc(r.ENGINES.join(", "))})` : ""}.</p>
					${Object.keys(r.ACCOUNTS || {}).map((a) => `<p style="margin:6px 0 0">${esc(r.PART_NAMES[a] || a)}: ${r.ACCOUNTS[a].CONNECTED === "yes" ? `${esc(r.ACCOUNTS[a].NAME || "connected")}, ${when(a)}` : esc(r.ACCOUNTS[a].HOW || "not connected")}.</p>`).join("")}
					<p class="actions" style="margin:12px 0 0"><button class="btn primary" data-cl="now">Look now</button> <button class="btn" data-cl="${r.ON === "yes" ? "off" : "on"}">${r.ON === "yes" ? "Switch off" : "Switch on"}</button></p></div>`)}</div>
				<div class="grid">${block(`<h2>Findings</h2><p>${plural(open.length, "open finding", "open findings")}</p>`, open.length ? `${manyBar}<div class="body flush"><div class="scroll"><table><thead><tr><th>Level</th><th>Finding</th><th>When</th><th></th></tr></thead><tbody>${open.map(frow).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">High and medium findings count in the risk score and are told once. A low one is shown only. Mark one as fine when it is meant to be so.</p></div>` : `<p class="empty"><b>Nothing found.</b>Nothing risky in how the containers and accounts are set up.</p>`)}</div>
				<div class="grid">${block(`<h2>Containers and virtual machines</h2><p>${num(boxes.length)} listed</p>`, boxes.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Name</th><th>State</th><th>System and address</th><th>Limits</th><th>Found</th></tr></thead><tbody>${boxes.map(trow).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">One that is made, started, stopped or deleted shows on <a href="#events">Sign-ins and events</a>, and a new one is sent to your connectors as an alert.</p></div>` : `<p class="empty"><b>None here.</b>This server runs no container or virtual machine.</p>`)}</div>
				${zones.length ? `<div class="grid">${block(`<h2>Domains at Cloudflare</h2><p>${num(zones.length)} listed</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Domain</th><th>State</th><th>Encryption to the server</th><th>Oldest TLS</th><th>Always HTTPS</th><th>DNSSEC</th><th>Through Cloudflare</th><th>Found</th></tr></thead><tbody>${zones.map(zrow).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">Looked at once a day. Three findings can have a <b>Fix it</b> button: minimum TLS 1.2, Always Use HTTPS, and Full (strict), which is offered only while every address of the domain shows a valid certificate (looked at again when you press). Pressing changes that one setting at Cloudflare, and the message says how to put it back. Everything else is yours to change at Cloudflare.</p></div>`)}</div>` : ""}
				${awsUsers.length ? `<div class="grid">${block(`<h2>Users at Amazon</h2><p>${num(awsUsers.length)} listed</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>User</th><th>Console sign-in</th><th>Second step</th><th>Active keys</th><th>Oldest key</th><th>Found</th></tr></thead><tbody>${awsUsers.map(arow).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">Looked at once a day, and only read: nothing at Amazon is changed from here.</p></div>`)}</div>` : ""}
				${repos.length ? `<div class="grid">${block(`<h2>Repositories at GitHub</h2><p>${num(repos.length)} listed</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Repository</th><th>Main branch protected</th><th>Secrets found</th><th>Serious Dependabot alerts</th><th>Found</th></tr></thead><tbody>${repos.map(grow).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">Looked at once a day, and only read: nothing at GitHub is changed from here.</p></div>`)}</div>` : ""}
				${rest.length ? `<div class="grid">${block(`<h2>Gone or marked fine</h2><p>${plural(rest.length, "finding", "findings")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>State</th><th>Finding</th><th>When</th><th></th></tr></thead><tbody>${rest.map(frow).join("")}</tbody></table></div></div>`)}</div>` : ""}`;
			main.onclick = async (ev) => {
				const b = ev.target.closest("[data-cl]");
				if (!b) return;
				const what = b.dataset.cl;
				if (what === "fixall") {
					const fs = open.filter((f) => f.FIXABLE && f.GROUP === b.dataset.group);
					if (!confirm(`${b.dataset.group}: change this setting at Cloudflare for ${fs.length} domains now?\n\n${fs.map((f) => f.KEY.split("|")[1]).join(", ")}`)) return;
					b.disabled = true;
					for (const f of fs) if (!(await act({ action: "cloud-fix", key: f.KEY }))) break;
					route();
					return;
				}
				if (what === "fix" && !confirm(`${b.dataset.ask}\n\nThis changes the setting in your cloud account now.`)) return;
				b.disabled = true;
				if (what === "now") say("Looking…");
				if (await act(what === "now" ? { action: "cloud-now", part: "all" } : { action: "cloud-" + what, key: b.dataset.key || "" })) route(); else b.disabled = false;
			};
		},
		/* custom dashboards (lib/hcp_boards.py): pages an administrator puts together from ready widgets */
		async boards(arg) {
			const mine = state.token;
			const [id, mode] = (arg || "").split("/");
			main.innerHTML = block("<h2>My dashboards</h2>", wait());
			const r = await get("boards", id);
			if (mine !== state.token) return;
			if (!id) {
				const all = r.MINE.concat(r.SHARED);
				const row = (b) => `<tr><td><a href="#boards/${b.ID}"><b>${esc(b.NAME)}</b></a>${r.START === b.ID ? ` ${pill("good", "ok", "Start page")}` : ""}${b.MINE !== "yes" ? `<span class="sub">by ${esc(b.OWNER)}</span>` : ""}</td>
					<td>${plural(b.COUNT, "widget", "widgets")}</td><td>${b.MINE !== "yes" ? "Shared with you" : b.SHARED === "yes" ? "Shared with the other administrators" : "Only you"}</td><td class="when">${esc(stamp(b.CHANGED))}</td></tr>`;
				main.innerHTML = `<p class="lede">Put together pages of your own from ready widgets: pick what you want to see, in the order and width you like. A page can be the one the dashboard opens on, and you can share it with the other administrators.</p>
					<div class="grid">${block(`<h2>Pages</h2><p>${plural(all.length, "page", "pages")}</p>`, all.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Page</th><th>Holds</th><th>Seen by</th><th>Changed</th></tr></thead><tbody>${all.map(row).join("")}</tbody></table></div></div>` : `<p class="empty"><b>No page yet.</b>Make your first one below.</p>`)}</div>
					<div class="grid">${block("<h2>New page</h2>", `<div class="body"><form id="bd-new" class="asset-form bd-form"><label><span>Name</span><input name="name" maxlength="60" required placeholder="Morning check"></label>
						<p class="note" style="margin:0">It starts with a few widgets; you then add, move and remove them.</p><p class="actions" style="margin:0"><button class="btn primary">Make the page</button></p></form></div>`)}</div>`;
				$("#bd-new").onsubmit = async (ev) => {
					ev.preventDefault();
					const b = ev.target.querySelector("button");
					b.disabled = true;
					const res = await act({ action: "board-save", id: "new", board: JSON.stringify({ name: String(new FormData(ev.target).get("name")).trim(), shared: false, widgets: ["risk", "attack-now", "devices", "alerts", "fix"].map((kind) => ({ kind })) }) });
					if (res && res.ID) location.hash = `#boards/${res.ID}/edit`; else b.disabled = false;
				};
				return;
			}
			const b = r.BOARD, own = b.MINE === "yes", CAT = Object.fromEntries(r.CATALOG.map((c) => [c.KIND, c]));
			let ws = b.WIDGETS.map((w) => ({ ...w })), name = b.NAME, shared = b.SHARED === "yes";
			const editing = own && mode === "edit";
			const cap = (t) => String(t || "").charAt(0).toUpperCase() + String(t || "").slice(1);
			const delta = (now, was) => (!was ? "" : now === was ? "the same as the week before" : `${now > was ? "up" : "down"} ${Math.round(Math.abs(now - was) / was * 100)}% on the week before`);
			const bars = (sets, label) => {
				const n = sets[0].length || 1, top = Math.max(1, ...sets[0].map((_, i) => sets.reduce((t, x) => t + (x[i] || 0), 0))), w = 300 / n;
				return `<svg class="bd-bars" viewBox="0 0 300 70" preserveAspectRatio="none" role="img" aria-label="${esc(label)}">${sets[0].map((_, i) => { let y = 70; return sets.map((x, k) => { const h = (x[i] || 0) / top * 66; y -= h; return h ? `<rect class="bd-c${k}" x="${(i * w + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, w - 2).toFixed(1)}" height="${h.toFixed(1)}"/>` : ""; }).join(""); }).join("")}</svg>`;
			};
			const axis = (labels) => (labels.length ? `<p class="bd-axis"><span>${esc(labels[0])}</span><span>${esc(labels[labels.length - 1])}</span></p>` : "");
			const sum = (a) => (a || []).reduce((t, x) => t + (x || 0), 0);
			const none = (b1, t) => `<p class="empty"><b>${b1}</b>${t}</p>`;
			const evList = (list, by) => (list.length ? `<ul class="bd-list">${list.map((e) => `<li><b>${esc(by ? e.BY || e.WHAT : e.WHAT)}</b>${e.URGENT === "yes" ? ` ${pill("bad", "warn", "Urgent")}` : ""}<span class="sub">${esc(stamp(e.TS))}${e.WHO ? `, ${esc(e.WHO)}` : ""}${e.IP ? `, from ${esc(e.IP)}` : ""}</span>${esc(e.DETAIL)}</li>`).join("")}</ul>` : "");
			const BAND = { high: ["bad", "warn", "High"], medium: ["warn", "off", "Medium"], low: ["good", "ok", "Low"], none: ["good", "ok", "None"] };
			const DEV = { ok: "Compliant", grace: "In the grace period", failing: "Failing the policy", unknown: "Not checked yet", lost: "Lost", retired: "Retired" };
			const LEVEL = { now: "Urgent", high: "High", medium: "Medium", low: "Low", unknown: "Not rated" };
			const CON = { working: ["good", "ok", "Working"], failing: ["bad", "warn", "Failing"], off: ["off", "off", "Off"], new: ["off", "off", "Nothing sent yet"] };
			const SHOW = {
				risk: (d) => `<p class="bd-big">${num(d.TOTAL)}</p><p style="margin:0">${pill(...(BAND[d.BAND] || ["off", "off", cap(d.BAND)]))}${d.WAS !== null && d.WAS !== undefined && d.WAS !== d.TOTAL ? ` <span class="note">was ${num(d.WAS)}</span>` : ""}</p>`,
				fix: (d) => (d.STEPS.length ? `<ol class="bd-list">${d.STEPS.map((x) => `<li><a href="${esc(x.TO || "#risk")}"><b>${esc(x.TEXT)}</b></a>${x.ON ? `<span class="sub">${esc(x.ON)}</span>` : ""}${esc(x.FIX || "")}</li>`).join("")}</ol>` : none("Nothing to fix.", "No step would lower the score now.")),
				"attack-now": (d) => `<dl class="bd-stats">${[["Attacks", "EVENTS"], ["Attacking addresses", "ADDRESSES"], ["Banned", "BANNED"], ["Seen for the first time", "NEW"]].map(([t, k]) => `<div><dt>${t}</dt><dd>${num(d.NOW[k])}${d.COMPARABLE === "yes" && delta(d.NOW[k], d.BEFORE[k]) ? `<small>${delta(d.NOW[k], d.BEFORE[k])}</small>` : ""}</dd></div>`).join("")}</dl>`,
				attacks: (d) => (sum(d.TOTALS) ? `${bars([d.TOTALS], `Attacks per day: ${d.TOTALS.join(", ")}`)}${axis(d.LABELS)}<p class="bd-key"><span>${num(sum(d.TOTALS))} attacks</span><span>${num(sum(d.BANS))} new bans</span><span>most in a day: ${num(Math.max(...d.TOTALS))}</span></p>` : none("No attack in two weeks.", "")),
				bans: (d) => `<p class="bd-big">${num(d.BANS)}</p>${d.REASONS.length ? `<dl class="bd-stats">${d.REASONS.map((x) => `<div><dt>${esc(x.NAME)}</dt><dd>${num(x.COUNT)}</dd></div>`).join("")}</dl>` : ""}`,
				alerts: (d) => evList(d.EVENTS) || none("No alert in seven days.", ""),
				reported: (d) => evList(d.EVENTS, true) || none("Nothing was reported.", `Your other systems report events with a key from <a href="#connectors">Connectors</a>.`),
				signins: (d) => (sum(d.OK) + sum(d.FAILED) ? `${bars([d.OK, d.FAILED], `Sign-ins per day: ${d.OK.join(", ")}; wrong passwords per day: ${d.FAILED.join(", ")}`)}${axis(d.LABELS)}<p class="bd-key"><span><i class="bd-k0"></i>${num(sum(d.OK))} sign-ins</span><span><i class="bd-k1"></i>${num(sum(d.FAILED))} wrong passwords</span></p>` : none("No sign-in in two weeks.", "")),
				events: (d) => (d.KINDS.length ? `<ul class="bd-list">${d.KINDS.map((x) => `<li>${esc(x.NAME)} <b style="float:right">${num(x.COUNT)}</b><div class="bd-meter"><i style="width:${Math.max(2, Math.round(x.COUNT / Math.max(1, d.KINDS[0].COUNT) * 100))}%"></i></div></li>`).join("")}</ul><p class="note" style="margin:10px 0 0">${num(d.TOTAL)} in seven days</p>` : none("Nothing happened in seven days.", "")),
				devices: (d) => (d.TOTAL ? `<p class="bd-big">${num(d.TOTAL)}</p><dl class="bd-stats">${Object.entries(d.COUNTS).filter(([, v]) => v).map(([k, v]) => `<div><dt>${esc(DEV[k] || cap(k))}</dt><dd>${num(v)}</dd></div>`).join("")}</dl>` : none("No device is enrolled.", "")),
				vulnerabilities: (d) => (d.TOTAL ? `<dl class="bd-stats">${Object.entries(d.LEVELS).sort((a, c) => Object.keys(LEVEL).indexOf(a[0]) - Object.keys(LEVEL).indexOf(c[0])).map(([k, v]) => `<div><dt>${esc(LEVEL[k] || cap(k))}</dt><dd>${num(v)}</dd></div>`).join("")}</dl>${d.TOP.length ? `<ul class="bd-list" style="margin-top:14px">${d.TOP.map((x) => `<li><b>${esc(x.NAME)} ${esc(x.VERSION || "")}</b><span class="sub">${esc(x.WHERE || "")}</span>${x.FIX ? `Fixed in ${esc(x.FIX)}` : "No fixed version is known"}</li>`).join("")}</ul>` : ""}` : none("No known hole.", "")),
				triage: (d) => (d.ITEMS.length ? `<ul class="bd-list">${d.ITEMS.map((x) => `<li>${x.URGENCY >= 80 ? pill("bad", "warn", "Today") : x.URGENCY >= 50 ? pill("warn", "off", "This week") : pill("off", "off", "Not urgent")} <a href="${esc(x.LINK || "#triage")}"><b>${esc(x.TITLE)}</b></a><span class="sub">${esc(x.SAYS || x.VERDICT || "")}</span>${esc(x.NEXT || "")}</li>`).join("")}</ul>${d.WAITING ? `<p class="note" style="margin:10px 0 0">${plural(d.WAITING, "alert waits", "alerts wait")} to be read</p>` : ""}` : none(d.ON === "yes" ? "No alert was read yet." : "The AI triage is off.", d.WAITING ? `${plural(d.WAITING, "alert waits", "alerts wait")}.` : "")),
				sandbox: (d) => `<dl class="bd-stats"><div><dt>Dangerous files</dt><dd>${num(d.COUNTS.dangerous)}</dd></div><div><dt>Suspicious files</dt><dd>${num(d.COUNTS.suspicious)}</dd></div><div><dt>Mail watch</dt><dd>${d.MAIL === "yes" ? "On" : "Off"}</dd></div><div><dt>Website watch</dt><dd>${d.WEB === "yes" ? "On" : "Off"}</dd></div></dl>`,
				cloud: (d) => `<dl class="bd-stats"><div><dt>Containers and virtual machines</dt><dd>${num(d.THINGS)}<small>${num(d.RUNNING)} running${d.ZONES ? `, ${num(d.ZONES)} domains at Cloudflare` : ""}</small></dd></div><div><dt>High findings</dt><dd>${num(d.COUNT.high)}</dd></div><div><dt>Medium findings</dt><dd>${num(d.COUNT.medium)}</dd></div></dl>${d.TOP.length ? `<ul class="bd-list" style="margin-top:14px">${d.TOP.map((x) => `<li>${esc(x.TITLE)}</li>`).join("")}</ul>` : ""}`,
				connectors: (d) => (d.LIST.length ? `<ul class="bd-list">${d.LIST.map((x) => `<li>${pill(...(CON[x.STATE] || CON.off))} <b>${esc(x.NAME)}</b><span class="sub">${esc(x.KIND_NAME)}</span></li>`).join("")}</ul>` : none("No connector yet.", "Nothing is sent anywhere but your email.")),
			};
			const body = (w, i) => {
				if (w.kind === "note") return editing ? `<label class="sr" for="bd-t${i}">Title of the note</label><input class="text" id="bd-t${i}" data-bd-title="${i}" maxlength="80" placeholder="Title" value="${esc(w.title || "")}"><label class="sr" for="bd-x${i}">Text of the note</label><textarea id="bd-x${i}" data-bd-text="${i}" rows="5" maxlength="1000" placeholder="Your text">${esc(w.text || "")}</textarea>` : `<p class="bd-note">${esc(w.text || "")}</p>`;
				const d = r.DATA[w.kind];
				if (!d) return `<p class="note">Shows once the page is saved.</p>`;
				if (d.ERROR) return `<p class="note">This cannot be read now.</p>`;
				try { return SHOW[w.kind](d); } catch (e) { return `<p class="note">This cannot be shown.</p>`; }
			};
			const tile = (w, i) => {
				const c = CAT[w.kind] || { TITLE: w.kind, LINK: "" }, t = w.kind === "note" ? esc(w.title || "Note") : c.LINK && !editing ? `<a href="${c.LINK}">${esc(c.TITLE)}</a>` : esc(c.TITLE);
				return `<section class="block bd-w bd-s${w.size}" data-i="${i}"><header><h2>${t}</h2></header>${editing ? `<div class="bd-tools"><button class="btn" data-bd="up" data-i="${i}"${i ? "" : " disabled"}>Earlier</button><button class="btn" data-bd="down" data-i="${i}"${i < ws.length - 1 ? "" : " disabled"}>Later</button>
					<label class="sr" for="bd-s${i}">Width of ${esc(c.TITLE)}</label><select class="btn" id="bd-s${i}" data-bd-size="${i}">${[[1, "Narrow"], [2, "Wide"], [3, "Full width"]].map(([v, t2]) => `<option value="${v}"${w.size === v ? " selected" : ""}>${t2}</option>`).join("")}</select><button class="btn danger" data-bd="drop" data-i="${i}">Remove</button></div>` : ""}<div class="body">${body(w, i)}</div></section>`;
			};
			const draw = (focus) => {
				main.innerHTML = `<p class="lede"><a href="#boards">&larr; My dashboards</a>${own ? "" : ` &middot; a page by ${esc(b.OWNER)}, shared with you`}</p>
					${editing ? `<div class="grid">${block(`<h2>Change this page</h2>`, `<div class="body"><form id="bd-form" class="asset-form bd-form"><label><span>Name</span><input id="bd-name" maxlength="60" required value="${esc(name)}"></label>
						<label class="check"><input type="checkbox" id="bd-shared"${shared ? " checked" : ""}> The other administrators see this page too</label>
						<div class="bd-add"><label class="sr" for="bd-kind">Widget to add</label><select class="btn" id="bd-kind">${r.CATALOG.map((c) => `<option value="${c.KIND}">${esc(c.TITLE)}</option>`).join("")}</select><button type="button" class="btn" data-bd="add"${ws.length >= r.WIDGETS_MOST ? " disabled" : ""}>Add this widget</button></div>
						<p class="note" id="bd-about" style="margin:0"></p>
						<p class="actions" style="margin:0"><button class="btn primary">Save</button> <a class="btn" href="#boards/${b.ID}">Cancel</a> <button type="button" class="btn danger" data-bd="delete">Delete the page</button></p></form></div>`)}</div>`
					: `<p class="actions" style="margin-top:14px">${own ? `<a class="btn" href="#boards/${b.ID}/edit">Change this page</a>` : `<button class="btn" data-bd="copy">Copy to my pages</button>`} ${r.START === b.ID ? `<button class="btn" data-bd="unstart">No longer my start page</button>` : `<button class="btn" data-bd="start">Open the dashboard on this page</button>`}</p>`}
					${ws.length ? `<div class="bd-grid${editing ? " bd-editing" : ""}">${ws.map(tile).join("")}</div>` : `<div class="grid">${block("<h2>No widget yet</h2>", `<p class="empty"><b>This page is empty.</b>${own ? (editing ? "Add a widget above." : "Choose \"Change this page\" to add widgets.") : ""}</p>`)}</div>`}`;
				if (editing) {
					const about = () => { $("#bd-about").textContent = (CAT[$("#bd-kind").value] || {}).ABOUT || ""; };
					$("#bd-kind").onchange = about;
					about();
					$("#bd-form").onsubmit = async (ev) => {
						ev.preventDefault();
						sync();
						if (await act({ action: "board-save", id: b.ID, board: JSON.stringify({ name, shared, widgets: ws }) })) location.hash = `#boards/${b.ID}`;
					};
				}
				if (focus) { const el = main.querySelector(focus); if (el) el.focus(); }
			};
			/* what was typed is kept while the widgets are drawn again */
			const sync = () => {
				if (!editing) return;
				name = $("#bd-name").value.trim();
				shared = $("#bd-shared").checked;
				main.querySelectorAll("[data-bd-title]").forEach((el) => { ws[+el.dataset.bdTitle].title = el.value; });
				main.querySelectorAll("[data-bd-text]").forEach((el) => { ws[+el.dataset.bdText].text = el.value; });
			};
			document.title = `${b.NAME} · ${document.body.dataset.name || "Security"} · ${document.body.dataset.host}`;
			title.textContent = b.NAME;
			draw();
			main.onclick = async (ev) => {
				const el = ev.target.closest("[data-bd]");
				if (!el) return;
				const what = el.dataset.bd, i = +el.dataset.i;
				if (what === "up" || what === "down") {
					const j = what === "up" ? i - 1 : i + 1;
					if (j < 0 || j >= ws.length) return;
					sync();
					[ws[i], ws[j]] = [ws[j], ws[i]];
					draw(`[data-bd="${what}"][data-i="${j}"]:not(:disabled), [data-bd="${what === "up" ? "down" : "up"}"][data-i="${j}"]`);
				} else if (what === "drop") {
					sync();
					ws.splice(i, 1);
					draw("#bd-kind");
				} else if (what === "add") {
					sync();
					const kind = $("#bd-kind").value;
					if (ws.length >= r.WIDGETS_MOST || !CAT[kind]) return;
					ws.push({ kind, size: CAT[kind].SIZE });
					draw(`[data-bd="up"][data-i="${ws.length - 1}"]`);
				} else if (what === "delete") {
					if (!confirm(`Delete the page "${b.NAME}"?${b.SHARED === "yes" ? " The other administrators lose it too." : ""}`)) return;
					if (await act({ action: "board-delete", id: b.ID })) location.hash = "#boards";
				} else if (what === "start" || what === "unstart") {
					el.disabled = true;
					if (await act({ action: "board-start", id: what === "start" ? b.ID : "none" })) route(); else el.disabled = false;
				} else if (what === "copy") {
					el.disabled = true;
					const res = await act({ action: "board-copy", id: b.ID });
					if (res && res.ID) location.hash = `#boards/${res.ID}/edit`; else el.disabled = false;
				}
			};
			main.onchange = (ev) => {
				const sel = ev.target.closest("[data-bd-size]");
				if (!sel) return;
				sync();
				ws[+sel.dataset.bdSize].size = +sel.value;
				draw(`#bd-s${sel.dataset.bdSize}`);
			};
		},
		/* connectors out (v-update-connectors): security events sent on to a webhook, a chat, a phone or a log collector */
		async connectors() {
			const mine = state.token;
			main.innerHTML = block("<h2>Connectors</h2>", wait());
			const r = await get("connectors");
			if (mine !== state.token) return;
			const api = r.API || { KEYS: [], WHATS: {}, EVENTS_MOST: 0, HOUR_MOST: 0, DAYS_MOST: 0 };
			const HELP = {
				webhook: "Each event is sent as one JSON request to your address. You get a secret once: every request is signed with it, so the receiver can tell it came from here.",
				slack: "In Slack, add an incoming webhook to a channel and paste its address (it starts with https://hooks.slack.com/).",
				teams: "In Teams, add the workflow \"Post to a channel when a webhook request is received\" to a channel and paste its address.",
				discord: "In Discord, open a channel's settings, Integrations, Webhooks, and paste the webhook's address.",
				telegram: "Make a bot with @BotFather for its token, write to the bot once, and give the id of your chat with it.",
				ntfy: "Give the address of a topic, such as https://ntfy.sh/a-name-nobody-can-guess, and subscribe to it in the ntfy app. Anyone who knows the topic can read it unless your ntfy server asks for a token.",
				pushover: "Make an application at pushover.net for its token, and give your user key.",
				syslog: "Every line is a syslog message (RFC 5424) with the event as JSON or CEF. Over TLS the collector must have a certificate this server trusts.",
			};
			const TYPE = { url: "url", port: "number" };
			const state_ = (c) => (c.ON !== "yes" ? pill("off", "off", "Off") : c.ERROR ? pill("bad", "warn", "Failing") : c.LAST_OK ? pill("good", "ok", "Working") : pill("off", "off", "Nothing sent yet"));
			const row = (c) => `<tr><td>${state_(c)}</td><td><b>${esc(c.NAME)}</b><span class="sub">${esc(c.KIND_NAME)}${c.HINT ? `, ${esc(c.HINT)}` : ""}</span>${c.ERROR ? `<span class="sub">${esc(c.ERROR.charAt(0).toUpperCase() + c.ERROR.slice(1))}${c.ON === "yes" && c.NEXT_TRY ? `; next try ${esc(stamp(c.NEXT_TRY))}` : ""}</span>` : ""}</td>
				<td><select class="btn" data-what="${c.ID}" aria-label="How much it gets">${Object.entries(r.WHATS).map(([k, v]) => `<option value="${k}"${k === c.WHAT ? " selected" : ""}>${esc(v)}</option>`).join("")}</select></td>
				<td>${num(c.SENT)} sent${c.SKIPPED ? `<span class="sub">${num(c.SKIPPED)} given up on</span>` : ""}<span class="sub">${c.LAST_OK ? `last ${esc(stamp(c.LAST_OK))}` : "none yet"}</span></td>
				<td class="actions"><button class="btn" data-con="test" data-id="${c.ID}">Send a test</button> <button class="btn" data-con="${c.ON === "yes" ? "off" : "on"}" data-id="${c.ID}">${c.ON === "yes" ? "Switch off" : "Switch on"}</button> <button class="btn danger" data-con="delete" data-id="${c.ID}" data-name="${esc(c.NAME)}">Delete</button></td></tr>`;
			main.innerHTML = `<p class="lede">A connector sends this server's security events on to where you read them, besides email: a chat, your phone, a log collector, or any address that takes a webhook. It gets what happens <b>from the moment it is made</b>.</p>
				<div class="grid">${block(`<h2>Your connectors</h2><p>${plural(r.CONNECTORS.length, "connector", "connectors")}</p>`, r.CONNECTORS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>State</th><th>Connector</th><th>Gets</th><th>Sent</th><th></th></tr></thead><tbody>${r.CONNECTORS.map(row).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">An event that cannot be delivered is tried again, with growing pauses, for ${r.GIVE_UP_DAYS} days. Addresses and keys are kept for root only and are not shown again.</p></div>` : `<p class="empty"><b>No connector yet.</b>Nothing is sent anywhere but your email.</p>`)}</div>
				<div class="grid">${block("<h2>Add a connector</h2>", `<div class="body"><form id="con-add" class="asset-form con-form">
					<label><span>Send to</span><select id="con-kind" name="kind">${Object.entries(r.KINDS).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select></label>
					<p class="note" id="con-help" style="margin:0"></p>
					<label><span>Name</span><input id="con-name" name="name" maxlength="60" required placeholder="My phone"></label>
					<div id="con-fields"></div>
					<label><span>It gets</span><select id="con-what" name="what">${Object.entries(r.WHATS).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select></label>
					<p class="note" style="margin:0"><b>Only what is urgent:</b> antivirus and sandbox finds, urgent vulnerabilities, what the AI triage says to act on today, and what your other systems report as urgent. <b>Every alert:</b> also sign-in holds, automatic responses, look-alike domains, unusual sign-ins, and weak spots found on websites or from outside. <b>Every event:</b> everything on Sign-ins and events, for a log collector.</p>
					<p class="actions" style="margin:0"><button class="btn primary">Add</button></p></form>
					<p class="note" style="margin:12px 0 0">What is sent names mailboxes, accounts and addresses, as the events do. A chat or push service outside your server sees it.</p></div>`)}</div>
				<h2 class="part">Coming in</h2>
				<p class="lede">Your other systems (a website, a script, an app) can report their own security events here, or read what this dashboard knows. Each gets a key of its own, which is all it needs.</p>
				<div class="grid">${block(`<h2>Keys</h2><p>${plural(api.KEYS.length, "key", "keys")}</p>`, api.KEYS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>For</th><th>It can</th><th>Used</th><th></th></tr></thead><tbody>${api.KEYS.map((k) => `<tr><td><b>${esc(k.NAME)}</b><span class="sub">made ${esc(stamp(k.MADE))}${k.BY ? ` by ${esc(k.BY)}` : ""}</span></td>
					<td>${k.KIND === "send" ? "Report events" : `Read ${esc(k.WHAT.join(", "))}`}</td><td>${num(k.USES)} ${k.KIND === "send" ? "events" : "times"}<span class="sub">${k.LAST_USED ? `last ${esc(stamp(k.LAST_USED))}` : "never"}</span></td>
					<td class="actions"><button class="btn danger" data-key-del="${esc(k.ID)}" data-name="${esc(k.NAME)}">Delete</button></td></tr>`).join("")}</tbody></table></div></div>` : `<p class="empty"><b>No key yet.</b>No other system reports events or reads data.</p>`)}</div>
				<div class="grid">${block("<h2>Add a key</h2>", `<div class="body"><form id="key-add" class="asset-form con-form">
					<label><span>The key lets a system</span><select id="key-kind" name="kind"><option value="send">Report its events</option><option value="read">Read the dashboard's data</option></select></label>
					<label><span>Name of the system</span><input name="name" maxlength="40" required placeholder="Shop website"></label>
					<div id="key-what" hidden><p class="note" style="margin:0 0 6px">It may read:</p>${Object.entries(api.WHATS).map(([k, v]) => `<label class="check"><input type="checkbox" name="w" value="${k}"> ${esc(v)}</label>`).join("")}</div>
					<p class="actions" style="margin:0"><button class="btn primary">Make the key</button></p></form>
					<p class="note" style="margin:12px 0 0">The key is shown once. Only a fingerprint of it is kept, so a lost key is deleted and made again.</p></div>`)}
				${block("<h2>How a system uses its key</h2>", `<div class="body"><p style="margin:0"><b>Report an event</b> (at most ${api.EVENTS_MOST} in one request, ${num(api.HOUR_MOST)} an hour):</p>
					<pre class="tri-sent">curl -X POST https://${esc(location.host)}/api/events/ \\\n  -H "Authorization: Bearer bze_…" -H "Content-Type: application/json" \\\n  -d '{"title": "Admin sign-in from a new country", "severity": "alert",\n       "address": "203.0.113.7", "detail": "user 14, Chrome on Windows"}'</pre>
					<p class="note" style="margin:8px 0 0"><code>title</code> is needed. <code>severity</code> is <code>info</code>, <code>alert</code> or <code>urgent</code>. Also taken: <code>detail</code>, <code>address</code>, <code>mailbox</code>, <code>account</code>, <code>time</code> and an <code>id</code> of yours, so that the same event sent twice is kept once. Several at once: <code>{"events": [...]}</code>.</p>
					<p style="margin:14px 0 0"><b>Read data</b> (<code>what</code> is ${Object.keys(api.WHATS).map((k) => `<code>${k}</code>`).join(", ")}; <code>days</code> up to ${api.DAYS_MOST}):</p>
					<pre class="tri-sent">curl "https://${esc(location.host)}/api/data/?what=alerts&amp;days=7" -H "Authorization: Bearer bzr_…"</pre>
					<p class="note" style="margin:8px 0 0">Reported events show on <a href="#events">Sign-ins and events</a>, go on to your connectors, and the alerts among them are read by the AI triage. A read key changes nothing.</p></div>`)}</div>`;
			const kindSel = $("#con-kind"), draw = () => {
				const k = kindSel.value;
				$("#con-help").textContent = HELP[k] || "";
				$("#con-fields").innerHTML = (r.FIELDS[k] || []).map((f) => (f.KEY === "proto" ? `<label><span>Sent over</span><select id="con-f-proto" name="proto"><option value="tls">TLS (encrypted)</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>`
					: f.KEY === "form" ? `<label><span>Each event as</span><select id="con-f-form" name="form"><option value="json">JSON</option><option value="cef">CEF</option></select></label>`
					: `<label><span>${esc(f.LABEL.charAt(0).toUpperCase() + f.LABEL.slice(1))}</span><input id="con-f-${f.KEY}" name="${f.KEY}" type="${TYPE[f.KEY] || (f.KEY === "token" || f.KEY === "user" ? "password" : "text")}" autocomplete="off" maxlength="2000"${f.OPTIONAL === "yes" ? "" : " required"}></label>`)).join("");
				$("#con-what").value = k === "syslog" ? "all" : k === "webhook" ? "alerts" : "urgent";
			};
			kindSel.onchange = draw;
			draw();
			$("#key-kind").onchange = (ev) => { $("#key-what").hidden = ev.target.value !== "read"; };
			$("#key-add").onsubmit = async (ev) => {
				ev.preventDefault();
				const f = new FormData(ev.target), b = ev.target.querySelector("button");
				const fields = { action: "apikey-add", kind: String(f.get("kind")), name: String(f.get("name")).trim(), what: f.get("kind") === "read" ? f.getAll("w").join(",") : "" };
				if (fields.kind === "read" && !fields.what) { say("Pick what the key may read.", true); return; }
				b.disabled = true;
				const res = await act(fields);
				if (!res) { b.disabled = false; return; }
				if (res.SECRET) alert(`The key, shown only now:\n\n${res.SECRET}\n\nPut it in the system that will use it.`);
				route();
			};
			$("#con-add").onsubmit = async (ev) => {
				ev.preventDefault();
				const b = ev.target.querySelector("button"), f = { action: "connector-add" };
				new FormData(ev.target).forEach((v, k) => { f[k] = String(v).trim(); });
				b.disabled = true;
				const res = await act(f);
				if (!res) { b.disabled = false; return; }
				if (res.SECRET) alert(`The webhook's secret, shown only now:\n\n${res.SECRET}\n\nEvery request carries X-BezearOps-Time and X-BezearOps-Signature: "sha256=" and the HMAC-SHA256 of TIME.BODY with this secret.`);
				route();
			};
			main.onclick = async (ev) => {
				const kd = ev.target.closest("[data-key-del]");
				if (kd) {
					if (!confirm(`Delete the key for "${kd.dataset.name}"? The system that uses it is turned away from then on.`)) return;
					kd.disabled = true;
					if (await act({ action: "apikey-delete", id: kd.dataset.keyDel })) route(); else kd.disabled = false;
					return;
				}
				const b = ev.target.closest("[data-con]");
				if (!b) return;
				const what = b.dataset.con;
				if (what === "delete" && !confirm(`Delete the connector "${b.dataset.name}" and its address or key?`)) return;
				b.disabled = true;
				if (what === "test") say("Sending…");
				if ((await act({ action: "connector-" + what, id: b.dataset.id })) && what !== "test") route(); else b.disabled = false;
				if (what === "test") route();
			};
			main.onchange = async (ev) => {
				const sel = ev.target.closest("[data-what]");
				if (sel) await act({ action: "connector-what", id: sel.dataset.what, to: sel.value });
			};
		},
		/* AI triage (v-update-triage): every alert with what the AI said of it; it explains and ranks only */
		async triage(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>AI triage</h2>", wait());
			const sent = arg === "sent";
			const r = await get("triage", sent ? "sent" : "");
			if (mine !== state.token) return;
			if (sent) {
				main.innerHTML = `<p class="lede"><a href="#triage">&larr; AI triage</a></p>
					<p class="lede">Every request of the last ${r.KEEP_SENT} days, exactly as it left. Names of accounts, mailboxes, your domains, devices and this server's addresses were swapped for stand-ins first; what stands here is all the AI saw.</p>
					${(r.SENT || []).length ? r.SENT.map((x) => `<div class="grid">${block(`<h2>${esc(stamp(x.AT))}</h2><p>${x.TO === "local" ? "to the model on this server" : "to Claude"} (${esc(x.MODEL)}): ${esc(x.WHAT)}${x.ALERTS ? `, ${plural(x.ALERTS, "alert", "alerts")}` : ""}. ${esc(x.RESULT)}</p>`,
						`<div class="body"><pre class="tri-sent">${esc(x.TEXT)}</pre></div>`)}</div>`).join("") : `<div class="grid">${block("<h2>Nothing was sent</h2>", `<p class="empty"><b>No request yet.</b>Nothing has left the server.</p>`)}</div>`}`;
				return;
			}
			const VERDICT = { attack: ["bad", "ban"], "likely attack": ["bad", "warn"], unclear: ["warn", "off"], "likely harmless": ["off", "ok"], harmless: ["good", "ok"] };
			const level = (u) => (u >= 80 ? pill("bad", "warn", "Today") : u >= 50 ? pill("warn", "off", "This week") : u >= 20 ? pill("off", "off", "When convenient") : pill("good", "ok", "Nothing to do"));
			const read = r.ITEMS.filter((i) => i.AT), waits = r.ITEMS.filter((i) => !i.AT);
			const row = (i) => `<tr><td>${level(i.URGENCY)}<span class="sub">${i.URGENCY} of 100</span></td><td>${pill(...(VERDICT[i.VERDICT] || ["off", "off"]), i.SAYS || i.VERDICT)}</td>
				<td><a href="${esc(i.LINK || "#triage")}"><b>${esc(i.TITLE)}</b></a><div class="av-why">${esc(i.REASON)}</div><div class="av-why"><b>Next:</b> ${esc(i.NEXT)}</div></td>
				<td class="when">${esc(stamp(i.AT))}<span class="sub">${i.PRIVATE === "yes" ? "read on this server" : "read by Claude"}</span><button class="btn" data-again="${esc(i.KEY)}" style="margin-top:6px">Read again</button></td></tr>`;
			const wrow = (i) => `<tr><td><a href="${esc(i.LINK || "#triage")}"><b>${esc(i.TITLE)}</b></a>${i.ERROR ? `<span class="sub">${esc(i.ERROR)}</span>` : ""}</td>
				<td>${i.WAITS === "local" ? (r.LOCAL ? "Waits for the model on this server" : "Found in mail: stays on the server, and no model here is set") : i.WAITS === "given up" ? "Not read after three tries" : r.ON === "yes" ? "At the next look" : "Triage is off"}</td><td class="when">${esc(stamp(i.TS))}</td></tr>`;
			const failed = waits.some((i) => i.WAITS === "given up");
			main.innerHTML = `<p class="lede">Every security alert is read by an AI that says what it most likely is, why, how urgent it is and what to do next. It <b>explains and ranks only</b>: it cannot ban, hold or change anything.</p>
				<div class="grid">${block("<h2>How it stands</h2>", `<div class="body"><p class="av-sum" style="margin:0 0 10px">${r.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Off")} ${r.KEY === "yes" ? pill("good", "ok", `Claude: ${r.MODEL}`) : pill("warn", "off", "Claude: no key")} ${r.LOCAL ? pill(r.LOCAL_RUNS === "yes" ? "good" : "warn", r.LOCAL_RUNS === "yes" ? "ok" : "off", `On this server: ${r.LOCAL}`) : pill("off", "off", "No model on this server")} ${r.SUMMARY === "yes" ? pill("good", "ok", `Morning note after ${r.HOUR}:00`) : pill("off", "off", "No morning note")}</p>
					<p style="margin:0">In the last day ${plural(r.TODAY.ALERTS, "alert", "alerts")} went to Claude, about $${r.TODAY.COST.toFixed(2)}; in 30 days ${num(r.MONTH.ALERTS)}, about $${r.MONTH.COST.toFixed(2)}. At most ${num(r.MOST)} a day are sent.${r.LAST ? ` Last look ${esc(stamp(r.LAST))}.` : ""}</p>
					${r.NOTE ? `<p class="note" style="margin:10px 0 0"><b>${esc(r.NOTE.charAt(0).toUpperCase() + r.NOTE.slice(1))}.</b></p>` : ""}
					${r.KEY !== "yes" ? `<p class="note" style="margin:10px 0 0">Claude needs an API key from your Anthropic Console account. Put the key in a file on the server, then as root: <code>v-change-triage key /root/key.txt</code>. The key is tried, kept for root only, and the file is deleted.</p>` : ""}
					<p class="actions" style="margin:12px 0 0"><button class="btn${r.ON === "yes" ? "" : " primary"}" data-switch="${r.ON === "yes" ? "off" : "on"}"${r.KEY === "yes" || r.ON === "yes" ? "" : " disabled"}>${r.ON === "yes" ? "Switch off" : "Switch on"}</button> <button class="btn" data-summary="${r.SUMMARY === "yes" ? "off" : "on"}">${r.SUMMARY === "yes" ? "Stop the morning note" : "Send the morning note"}</button>${failed ? ` <button class="btn" data-again="failed">Try the unread again</button>` : ""}</p></div>`)}
				${block("<h2>What leaves the server</h2>", `<div class="body"><p style="margin:0">Before an alert goes to Claude, the names in it are swapped for stand-ins such as <code>account-1</code> or <code>mailbox-2@domain-1.example</code>: accounts, mailboxes, your domains, device names, PC user names and this server's own addresses. They are put back in the answer here. An alert in which a known name is still found is not sent. Addresses of outsiders are sent as they are, and so is a look-alike domain: it is somebody else's name, though it resembles yours.</p>
					<p class="note" style="margin:10px 0 0"><b>What was found in mail never leaves.</b> It is read by a model that runs on this server${r.LOCAL ? ` (${esc(r.LOCAL)})` : ", once one is set: until then it waits"}. Anthropic may keep what it is sent for 30 days.</p>
					<p class="actions" style="margin:12px 0 0"><a class="btn" href="#triage/sent">See what was sent</a></p></div>`)}</div>
				<div class="grid">${block(`<h2>Read</h2><p>${plural(read.length, "alert", "alerts")}, the most urgent first</p>`, read.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>How soon</th><th>What it is</th><th>Alert</th><th>Read</th></tr></thead><tbody>${read.map(row).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">An AI wrote these from what each alert holds. It can be wrong: open the alert before acting on a verdict.</p></div>` : `<p class="empty"><b>No alert was read yet.</b>${r.ON === "yes" ? "New alerts are read every five minutes." : "Switch the triage on to have the alerts read."}</p>`)}</div>
				${waits.length ? `<div class="grid">${block(`<h2>Not read yet</h2><p>${plural(waits.length, "alert", "alerts")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Alert</th><th>Why not</th><th>When</th></tr></thead><tbody>${waits.slice(0, 100).map(wrow).join("")}</tbody></table></div></div>`)}</div>` : ""}`;
			main.onclick = async (ev) => {
				const b = ev.target.closest("[data-switch],[data-summary],[data-again]");
				if (!b) return;
				if (b.dataset.switch === "on" && !confirm("Switch the AI triage on? From now on the alerts go to Claude, with names swapped for stand-ins. What was found in mail stays on the server.")) return;
				b.disabled = true;
				const f = b.dataset.switch ? { action: "triage-switch", to: b.dataset.switch } : b.dataset.summary ? { action: "triage-summary", to: b.dataset.summary } : { action: "triage-again", to: b.dataset.again };
				if (await act(f)) route(); else b.disabled = false;
			};
		},
		/* the malware sandbox (v-check-sandbox-file): a file examined without running it */
		async sandbox(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Malware sandbox</h2>", wait());
			const one = /^[0-9a-f]{64}$/.test(arg || "");
			const r = await get("sandbox", one ? arg : "");
			if (mine !== state.token) return;
			const VERDICT = { dangerous: pill("bad", "ban", "Dangerous"), suspicious: pill("warn", "off", "Suspicious"), none: pill("good", "ok", "Nothing found") };
			const bytes = (n) => (n >= 2 ** 20 ? (n / 2 ** 20).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : n + " bytes");
			const weight = (n) => (n >= 60 ? pill("bad", "ban", "Heavy") : n >= 25 ? pill("warn", "off", "Counts") : pill("off", "off", "Small"));
			if (one) {
				const o = r.OUTSIDE || {}, res = r.RESULT || {}, prog = (res.FACTS || {}).PROGRAM;
				const LIST = { virustotal: "VirusTotal", malwarebazaar: "MalwareBazaar" };
				const said = (k) => {
					const v = o[k];
					if (!v) return `<span class="sub">not asked: no key</span>`;
					if (v.KNOWN === "") return `${pill("warn", "off", "No answer")}<span class="sub">${esc(v.ERROR || "")}</span>`;
					if (v.KNOWN === "no") return `${pill("off", "off", "Not known")}<span class="sub">nobody has shown it this exact file</span>`;
					if (k === "virustotal") return `${v.BAD + v.ODD ? pill(v.BAD >= 5 ? "bad" : "warn", v.BAD >= 5 ? "ban" : "off", `${v.BAD} of ${v.ALL} call it malicious`) : pill("good", "ok", `0 of ${v.ALL} call it malicious`)}<span class="sub">${esc(v.NAME || "")}${v.SCANNED ? ` scanned ${esc(stamp(v.SCANNED))}` : ""}</span>`;
					return `${pill("bad", "ban", "Known malware")}<span class="sub">${esc([v.NAME, ...(v.TAGS || [])].filter(Boolean).join(", "))}</span>`;
				};
				const why = r.REASONS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Weight</th><th>What was found</th><th>Where</th></tr></thead><tbody>${r.REASONS.map((f) => `<tr><td>${weight(f.SCORE)}</td><td>${esc(f.TEXT)}</td><td><span class="sub av-file">${esc(f.IN || "the file itself")}</span></td></tr>`).join("")}</tbody></table></div></div>`
					: `<p class="empty"><b>Nothing stood out.</b>That is not a promise that the file is safe: new malware is made to pass exactly these checks.</p>`;
				main.innerHTML = `<p class="lede"><a href="#sandbox">&larr; All files</a></p>
					<div class="grid">${block(`<h2>${esc(r.NAME)}</h2><p>${esc(r.FROM)}${r.ACTOR ? ` by ${esc(r.ACTOR)}` : ""}</p>`, `<div class="body"><p style="margin:0">${VERDICT[r.VERDICT] || esc(r.SAYS)} ${r.VERDICT === "dangerous" ? "Do not open this file." : r.VERDICT === "suspicious" ? "Open it only if you expected it and know who sent it." : r.REASONS.length ? "Nothing that counts against it was found." : "None of the checks found anything."}</p>
						<dl class="facts"><div><dt>What it is</dt><dd>${esc(r.TYPE || "unknown")}</dd></div><div><dt>Size</dt><dd>${bytes(r.SIZE)}</dd></div><div><dt>Examined</dt><dd>${esc(stamp(r.LAST))}${r.TIMES > 1 ? `<span class="sub">${r.TIMES} times, first ${esc(stamp(r.FIRST))}</span>` : ""}</dd></div>
						${prog ? `<div><dt>Signed by its maker</dt><dd>${prog.SIGNED === "yes" ? "Yes" : "No"}</dd></div>` : ""}<div><dt>ClamAV</dt><dd>${r.CLAM ? esc(r.CLAM) : res.CLAM_LOOKED === "yes" ? "Nothing" : "Did not look (too large)"}</dd></div></dl>
						<p class="sub mono" style="margin:14px 0 0;overflow-wrap:anywhere">SHA-256 ${esc(r.SHA256)}</p>${r.ORIGIN ? `<p class="sub" style="margin:4px 0 0;overflow-wrap:anywhere">From ${esc(r.ORIGIN)}</p>` : ""}
						<p class="actions" style="margin:14px 0 0"><button class="btn" data-sb="delete">Delete from the sandbox</button></p></div>`)}</div>
					<div class="grid">${block(`<h2>Why</h2><p>${plural(r.REASONS.length, "finding", "findings")}</p>`, why)}</div>
					<div class="grid">${block("<h2>Outside lists</h2><p>asked by SHA-256 only</p>", `<div class="body flush"><div class="scroll"><table><tbody>${Object.keys(LIST).map((k) => `<tr><td><b>${LIST[k]}</b></td><td>${said(k)}</td></tr>`).join("")}</tbody></table></div></div>
						<div class="body"><p class="actions" style="margin:0"><button class="btn" data-sb="again"${Object.keys(o).length ? "" : " disabled"}>Ask again</button> <button class="btn" data-sb="send"${r.CAN_SEND === "yes" ? "" : " disabled"}>Send the file to VirusTotal</button></p>
						<p class="note" style="margin:10px 0 0">${r.SENT ? `Sent to VirusTotal ${esc(stamp(r.SENT))}. ` : ""}${r.KEPT !== "yes" ? "The sandbox no longer has the file itself, only this record. " : ""}Sending gives VirusTotal the whole file: about 70 scanners look at it, and from then on its paying customers can fetch it. Do not send a file with private content.</p></div>`)}</div>
					${(res.LINKS || []).length ? `<div class="grid">${block(`<h2>Links inside</h2><p>${plural(res.LINKS.length, "link", "links")}, not followed</p>`, `<div class="body"><p class="mono sub" style="margin:0;overflow-wrap:anywhere;line-height:1.8">${res.LINKS.map((u) => esc(u)).join("<br>")}</p></div>`)}</div>` : ""}
					${(res.PARTS || []).length ? `<div class="grid">${block(`<h2>What is inside</h2><p>${plural(res.PARTS.length, "file", "files")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Name</th><th>Size</th></tr></thead><tbody>${res.PARTS.map((p) => `<tr><td><span class="av-file" style="max-width:none">${esc(p.NAME)}</span></td><td>${bytes(p.SIZE)}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : ""}`;
				main.onclick = async (e) => {
					const b = e.target.closest("[data-sb]");
					if (!b) return;
					const what = b.dataset.sb;
					if (what === "send" && !confirm("Send this file to VirusTotal? Its paying customers can fetch it from then on, and it cannot be taken back.")) return;
					if (what === "delete" && !confirm("Delete this file and its record from the sandbox?")) return;
					b.disabled = true;
					if (what !== "delete") say(what === "send" ? "Sending…" : "Asking…");
					if (await act({ action: "sandbox-" + what, sha: r.SHA256 })) { if (what === "delete") location.hash = "#sandbox"; else route(); } else b.disabled = false;
				};
				return;
			}
			const e = r.ENGINES, k = r.KEYS, m = r.MAIL, w = r.WEB;
			const pcKnown = (p) => {
				const o = p.OUTSIDE || {}, vt = o.virustotal, mb = o.malwarebazaar, out = [];
				if (mb && mb.KNOWN === "yes") out.push(pill("bad", "ban", `MalwareBazaar: ${mb.NAME || "known malware"}`));
				if (vt && vt.KNOWN === "yes") out.push(vt.BAD ? pill(vt.BAD >= 5 ? "bad" : "warn", vt.BAD >= 5 ? "ban" : "off", `VirusTotal: ${vt.BAD} of ${vt.ALL}`) : pill("good", "ok", `VirusTotal: 0 of ${vt.ALL}`));
				if (!out.length && ((vt && vt.KNOWN === "no") || (mb && mb.KNOWN === "no"))) out.push(pill("off", "off", "Not known outside"));
				if (p.HERE) out.push(`<a href="#sandbox/${esc(p.SHA256)}">${pill("warn", "warn", "Also examined here")}</a>`);
				return out.join(" ") || `<span class="sub">${!p.ASKED ? (k.virustotal === "yes" || k.malwarebazaar === "yes" ? "asked at the next look" : "not asked: no key") : "no answer"}</span>`;
			};
			const part = (ok, text) => pill(ok ? "good" : "warn", ok ? "ok" : "off", text);
			const row = (f) => `<tr><td>${VERDICT[f.VERDICT] || esc(f.SAYS)}</td><td><a href="#sandbox/${esc(f.SHA256)}"><b class="av-file" style="font-size:inherit">${esc(f.NAME)}</b></a><span class="sub">${esc(f.WHY || f.TYPE || "")}</span></td><td>${esc(f.FROM)}<span class="sub">${esc(f.SOURCE === "mail" || f.SOURCE === "web" ? f.ORIGIN : `${f.TYPE}, ${bytes(f.SIZE)}`)}</span></td><td class="when">${esc(stamp(f.LAST))}</td></tr>`;
			main.innerHTML = `<p class="lede">A file you don't trust is examined here before anyone opens it. It is <b>never run</b>: it is taken apart in a locked room with no network, checked by ClamAV, and its fingerprint is looked up in outside lists of known malware.</p>
				<div class="grid">${block("<h2>Examine a file</h2>", `<div class="body">
					<form class="field" id="sb-up"><label for="sb-file">A file from this computer (up to ${r.MAX_MB} MB)</label><input id="sb-file" type="file" required> <button class="btn primary">Examine</button></form>
					<form class="field" id="sb-link" style="margin-top:14px"><label for="sb-url">Or a link to a file</label><input id="sb-url" type="url" placeholder="https://…" maxlength="1990" required> <button class="btn">Fetch and examine</button></form>
					<p class="note" style="margin:12px 0 0">The server fetches a link itself, so your computer never touches the file. Files are kept ${r.KEEP_DAYS} days, for root only.</p></div>`)}
				${block("<h2>What looks at it</h2>", `<div class="body"><p class="av-sum" style="margin:0 0 10px">${part(e.BOX === "yes", "Locked room")} ${part(e.CLAMAV === "yes", "ClamAV")} ${part(e.YARA === "yes", "Rules")} ${part(e.PROGRAMS === "yes", "Programs")} ${part(e.OFFICE === "yes", "Office files")} ${part(e.ARCHIVES === "yes", "Archives")}</p>
					${e.BOX !== "yes" ? `<p class="note" style="margin:0 0 10px"><b>Nothing can be examined</b> until bubblewrap is installed on the server.</p>` : ""}
					<p style="margin:0">${k.virustotal === "yes" ? pill("good", "ok", "VirusTotal") : pill("off", "off", "VirusTotal: no key")} ${k.malwarebazaar === "yes" ? pill("good", "ok", "MalwareBazaar") : pill("off", "off", "MalwareBazaar: no key")}</p>
					<p class="note" style="margin:10px 0 0">${k.virustotal === "yes" && k.malwarebazaar === "yes" ? "Both lists are asked about every file, by its SHA-256 only." : `A list is asked once it has a key (both are free). Put the key in a file on the server, then as root: <code>v-change-sandbox key virustotal /root/key.txt</code> (or <code>malwarebazaar</code>). The file is deleted once the key is kept.`}${e.OWN_RULES ? ` ${plural(e.OWN_RULES, "rule file", "rule files")} of your own in use.` : ""}</p></div>`)}</div>
				<div class="grid">${block(`<h2>Incoming mail</h2><p>${m.ON === "yes" ? `watched since ${esc(stamp(m.SINCE))}` : "not watched"}</p>`, `<div class="body"><p style="margin:0">${m.ON === "yes" ? pill("good", "ok", "Watching") : pill("off", "off", "Off")} ${m.ON === "yes"
						? `In the last 30 days ${plural(m.MESSAGES, "message", "messages")} arrived. ${m.EXAMINED} had an attachment and ${m.EXAMINED === 1 ? "was" : "were"} examined; ${m.FOUND} ${m.FOUND === 1 ? "is" : "are"} listed below to look at.${m.LAST ? ` Last look ${esc(stamp(m.LAST))}.` : ""}`
						: `Every two minutes the new messages in ${plural(m.BOXES, "mailbox", "mailboxes")} that carry an attachment would be examined.`}</p>
					<p class="note" style="margin:10px 0 0">It only watches: mail is delivered as always and nothing is moved or deleted. A message with nothing found leaves no trace here. A suspicious or dangerous one is kept and listed with its sender and subject, and a dangerous one is emailed to you.</p>
					<p class="actions" style="margin:12px 0 0"><button class="btn" data-mail="${m.ON === "yes" ? "off" : "on"}">${m.ON === "yes" ? "Stop watching" : "Watch incoming mail"}</button></p></div>`)}</div>
				<div class="grid">${block(`<h2>Websites</h2><p>${w.ON === "yes" ? `watched since ${esc(stamp(w.SINCE))}` : "not watched"}</p>`, `<div class="body"><p style="margin:0">${w.ON === "yes" ? pill("good", "ok", "Watching") : pill("off", "off", "Off")} ${w.ON === "yes"
						? `In the last 30 days ${plural(w.FILES, "file", "files")} appeared or changed on your ${plural(w.SITES, "website", "websites")}. ${w.EXAMINED} ${w.EXAMINED === 1 ? "was" : "were"} of a kind worth examining; ${w.FOUND} ${w.FOUND === 1 ? "is" : "are"} listed below to look at.${w.LAST ? ` Last look ${esc(stamp(w.LAST))}.` : ""}`
						: `Every two minutes the files that appeared on your ${plural(w.SITES, "website", "websites")} would be looked at.`}</p>
					<p class="note" style="margin:10px 0 0">Examined are files put in upload folders, programs, archives and documents anywhere, pictures with code inside, and PHP scripts that look like a web shell. It only reports: no file of a site is changed or deleted. A dangerous one is emailed to you.</p>
					<p class="actions" style="margin:12px 0 0"><button class="btn" data-web="${w.ON === "yes" ? "off" : "on"}">${w.ON === "yes" ? "Stop watching" : "Watch the websites"}</button></p></div>`)}</div>
				${r.PCS.length ? `<div class="grid">${block(`<h2>Found on PCs</h2><p>${plural(r.PCS.length, "file", "files")} flagged by a PC's antivirus</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Found</th><th>Threat</th><th>Fingerprint</th><th>What is known</th></tr></thead><tbody>${r.PCS.map((p) => `<tr><td class="when">${esc(stamp(p.FIRST))}</td><td><b>${esc(p.THREAT)}</b></td><td><span class="mono sub av-file">${esc(p.SHA256)}</span></td><td>${pcKnown(p)}</td></tr>`).join("")}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0">The files stay on the PCs: only their fingerprints come here. What each threat means is on <a href="#mdm/antivirus">Devices, Antivirus</a>.</p></div>`)}</div>` : ""}
				<div class="grid">${block(`<h2>Examined</h2><p>last 30 days: ${r.COUNTS.dangerous} dangerous, ${r.COUNTS.suspicious} suspicious, ${r.COUNTS.none} with nothing found</p>`, r.FILES.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Verdict</th><th>File</th><th>From</th><th>When</th></tr></thead><tbody>${r.FILES.map(row).join("")}</tbody></table></div></div>` : `<p class="empty"><b>No file examined yet.</b>Pick one above.</p>`)}</div>`;
			const go = async (form, fields) => {
				const b = form.querySelector("button");
				b.disabled = true;
				say("Examining… a large file or archive takes a minute or two.");
				const f = new FormData();
				Object.entries(fields).forEach(([key, v]) => f.set(key, v));
				f.set("token", TOKEN);
				let data = {};
				try {
					const res = await fetch("/list/security/data.php", { method: "POST", credentials: "same-origin", body: f });
					try { data = await res.json(); } catch (err) { data = { error: res.status === 413 ? "The file is larger than the web server takes." : "The server did not answer. Reload the page and try again." }; }
				} catch (err) { data = { error: "The file could not be sent. Try again." }; }
				say(data.error || data.ok || "Done.", !!data.error);
				if (!data.error && data.SHA256) location.hash = "#sandbox/" + data.SHA256; else b.disabled = false;
			};
			main.onclick = async (ev) => {
				const b = ev.target.closest("[data-mail],[data-web]");
				if (!b) return;
				b.disabled = true;
				if (await act(b.dataset.web ? { action: "sandbox-web", to: b.dataset.web } : { action: "sandbox-mail", to: b.dataset.mail })) route(); else b.disabled = false;
			};
			$("#sb-up").onsubmit = (ev) => { ev.preventDefault(); const file = $("#sb-file").files[0]; if (file) go(ev.target, { action: "sandbox-upload", file }); };
			$("#sb-link").onsubmit = (ev) => { ev.preventDefault(); go(ev.target, { action: "sandbox-link", url: $("#sb-url").value.trim() }); };
		},
		/* this server as the internet sees it (v-update-outside-scan) */
		async outside(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Outside view</h2>", wait());
			const r = await get("outside");
			if (mine !== state.token) return;
			const lede = `<p class="lede">Every night a small rented server elsewhere looks at this one the way a stranger would: which ports answer, where your names lead, and whether their certificates hold. It holds nothing of yours and has no way in here.</p>`;
			if (!r.POINT) {
				main.innerHTML = `${lede}<div class="grid">${block("<h2>Set up the scan point</h2>", `<div class="body"><ol style="margin:0;padding-left:1.4em;list-style:decimal;line-height:1.9">
					<li>Rent the smallest server you can find with Ubuntu, at another provider than this one's.</li>
					<li>There, make an ordinary user: <code>adduser --disabled-password scan</code></li>
					<li>Here, as root, show this server's key: <code>v-change-sys-outside-scan key</code></li>
					<li>Put that line into <code>/home/scan/.ssh/authorized_keys</code> on the rented server.</li>
					<li>Here again: <code>v-change-sys-outside-scan point scan@ITS-ADDRESS</code></li></ol></div>`)}</div>`;
				return;
			}
			const on = r.ON === "yes", last = r.LAST, busy = r.BUSY === "yes";
			const LEVEL = { high: pill("bad", "ban", "Urgent"), medium: pill("warn", "off", "To look at"), low: pill("off", "off", "Could be better") };
			const live = r.FINDINGS.filter((x) => !x.GONE), open = live.filter((x) => !x.FINE), fine = live.filter((x) => x.FINE), gone = r.FINDINGS.filter((x) => x.GONE);
			const row = (x) => `<tr><td>${x.GONE ? pill("good", "ok", "Gone") : x.FINE ? pill("off", "ok", "Fine") : LEVEL[x.LEVEL]}</td>
				<td><b>${esc(x.TITLE)}</b><span class="sub">${esc(x.DETAIL)}</span>${x.GONE || x.FINE ? "" : `<span class="sub"><b>What to do:</b> ${esc(x.FIX)}</span>`}</td>
				<td class="when">${esc(stamp(x.GONE || x.FIRST))}${x.FINE ? `<span class="sub">set aside by ${esc(x.FINE)}</span>` : ""}</td>
				<td><span class="actions">${x.GONE ? "" : `<button class="btn" data-of="${esc(x.KEY)}" data-to="${x.FINE ? "open" : "fine"}">${x.FINE ? "Put back" : "It's fine"}</button>`}</span></td></tr>`;
			const table = (xs, when) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>How urgent</th><th>What was seen</th><th>${when}</th><th></th></tr></thead><tbody>${xs.map(row).join("")}</tbody></table></div></div>`;
			const status = busy ? pill("warn", "off", "Looking now") : !on ? pill("off", "off", "Off") : r.OVERDUE === "yes" ? pill("bad", "ban", "Overdue") : r.ERROR ? pill("bad", "ban", "Last look failed") : last ? pill("good", "ok", "Working") : pill("off", "off", "Not looked yet");
			const head = `${status} ${last ? `Last look ${esc(stamp(last.AT))} from ${esc(r.POINT)}: ${plural(last.NAMES, "name", "names")} and ${plural(last.PORTS, "open port", "open ports")}.` : `The scan point is ${esc(r.POINT)}.`}${r.WHOLE ? ` Every port was last tried ${esc(stamp(r.WHOLE))}.` : ""}`;
			const port = (x) => `<tr><td><b>${x.port}</b></td><td>${esc(x.known || "Not a usual one")}${x.trap ? ` ${pill("off", "ok", "Your trap")}` : ""}</td><td>${x.here ? esc(x.by || "this server") : pill("warn", "off", "Not this server")}</td><td><span class="sub mono">${esc(x.said || (x.tls ? "speaks TLS" : ""))}</span></td></tr>`;
			const now = Date.now() / 1000;
			const name = (x) => `<tr><td><b>${esc(x.name)}</b>${x.guessed ? `<span class="sub">found by guessing</span>` : x.kind ? "" : `<span class="sub">from the certificate logs</span>`}</td>
				<td>${x.a.length ? (x.here ? "This server" : `Elsewhere`) + `<span class="sub mono">${esc(x.a[0])}</span>` : `<span class="sub">nowhere</span>`}</td>
				<td>${x.https ? `${x.https.status}<span class="sub">${esc(x.https.title)}</span>` : `<span class="sub">no website</span>`}</td>
				<td>${x.cert.until ? `${x.cert.until < now ? pill("bad", "ban", "Expired") : x.trust ? pill("bad", "ban", "Not trusted") : pill("good", "ok", plural(Math.floor((x.cert.until - now) / 86400), "day left", "days left"))}<span class="sub">${esc(x.cert.by)}</span>` : `<span class="sub">none</span>`}</td></tr>`;
			const names = arg === "names" ? r.NAMES : r.NAMES.filter((x) => x.a.length).slice(0, 12);
			main.innerHTML = `${lede}
				<div class="grid">${block(`<h2>Nightly look</h2><p>${esc(r.IP || "public address not known")}</p>`, `<div class="body"><p style="margin:0">${head}</p>${r.ERROR ? `<p class="note" style="margin:8px 0 0">${esc(r.ERROR[0].toUpperCase() + r.ERROR.slice(1))}.</p>` : ""}${r.LOGS_FAILED.length ? `<p class="note" style="margin:8px 0 0">The certificate logs didn't answer for ${esc(r.LOGS_FAILED.join(", "))}: asked again tomorrow.</p>` : ""}
					<p class="actions" style="margin:12px 0 0"><button class="btn" data-ol="no"${busy || !on ? " disabled" : ""}>Look now</button> <button class="btn" data-ol="yes"${busy || !on ? " disabled" : ""}>Try every port now</button></p></div>`)}</div>
				<div class="grid">${block(`<h2>To look at</h2><p>${plural(open.length, "finding", "findings")}</p>`, open.length ? table(open, "First seen") : `<p class="empty"><b>Nothing stands out from outside.</b>${last ? "" : "The first look runs tonight."}</p>`)}</div>
				${r.PORTS.length ? `<div class="grid">${block(`<h2>Open ports</h2><p>${plural(r.PORTS.length, "port", "ports")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Port</th><th>Used for</th><th>Who answers</th><th>What it says</th></tr></thead><tbody>${r.PORTS.map(port).join("")}</tbody></table></div></div>`)}</div>` : ""}
				${r.NAMES.length ? `<div class="grid">${block(`<h2>Your names</h2><p>${plural(r.NAMES.length, "name", "names")}</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Name</th><th>Leads to</th><th>Website</th><th>Certificate</th></tr></thead><tbody>${names.map(name).join("")}</tbody></table></div></div>${names.length < r.NAMES.length || arg === "names" ? `<div class="body"><a href="#outside${arg === "names" ? "" : "/names"}">${arg === "names" ? "Show fewer" : `Show all ${r.NAMES.length}`}</a></div>` : ""}`)}</div>` : ""}
				${fine.length ? `<div class="grid">${block(`<h2>Fine as they are</h2><p>${plural(fine.length, "finding", "findings")}</p>`, table(fine, "First seen"))}</div>` : ""}
				${gone.length ? `<div class="grid">${block(`<h2>Gone</h2><p>in the last 90 days</p>`, table(gone, "Gone since"))}</div>` : ""}`;
			main.onclick = async (e) => {
				const b = e.target.closest("[data-of],[data-ol]");
				if (!b) return;
				b.disabled = true;
				if (await act(b.dataset.of ? { action: "outside-mark", key: b.dataset.of, state: b.dataset.to } : { action: "outside-look", whole: b.dataset.ol })) route(); else b.disabled = false;
			};
		},
		/* names registered by someone else that look like this server's domains (v-update-lookalike-domains) */
		async lookalikes(arg) {
			const mine = state.token;
			main.innerHTML = block("<h2>Look-alike domains</h2>", wait());
			const r = await get("lookalikes", arg === "all" ? "all" : "");
			if (mine !== state.token) return;
			const last = r.LAST;
			const STATE = { new: pill("warn", "off", "To look at"), seen: pill("off", "ok", "Looked at"), mine: pill("good", "ok", "Yours"), ignored: pill("off", "off", "Ignored"), gone: pill("off", "off", "Gone") };
			const groups = [["new", "To look at", "Registered by someone and not looked at yet. The ones that take mail come first: those can send mail that seems to come from you."],
				["seen", "Looked at", "You'll still hear if one starts taking mail or gets a website."],
				["mine", "Yours", "Owned by you somewhere else. No alerts."], ["ignored", "Ignored", "Harmless. No alerts."], ["gone", "No longer registered", "Let go, or not found in the last check."]];
			const buttons = (x) => [["seen", "Looked at"], ["mine", "It's mine"], ["ignored", "Ignore"], ["new", "To look at"]]
				.filter(([s]) => s !== x.STATE && !(x.STATE === "gone" && s !== "mine" && s !== "ignored"))
				.map(([s, t]) => `<button class="btn" data-la="${esc(x.NAME)}" data-to="${s}">${t}</button>`).join(" ");
			const row = (x) => `<tr><td><b>${esc(x.SHOWN)}</b>${x.SHOWN !== x.NAME ? `<span class="sub mono">${esc(x.NAME)}</span>` : ""}<span class="sub">looks like ${esc(x.TARGET)}${r.ALL === "yes" && x.OWNERS.length ? " (" + esc(x.OWNERS.join(", ")) + ")" : ""}</span></td>
				<td>${esc(x.HOW[0].toUpperCase() + x.HOW.slice(1))}</td>
				<td>${x.MX ? pill("bad", "ban", "Takes mail") : `<span class="sub">no</span>`}${x.MX ? `<span class="sub mono">${esc(x.MX.split(" ")[0])}</span>` : ""}</td>
				<td>${x.A ? "yes" : `<span class="sub">no</span>`}${x.CERT ? `<span class="sub">certificate ${esc(x.CERT)}</span>` : ""}${x.REGISTERED === "maybe" ? `<span class="sub">its DNS doesn't answer</span>` : ""}</td>
				<td class="when">${esc(stamp(x.FIRST))}${x.MARKED_BY ? `<span class="sub">marked by ${esc(x.MARKED_BY)}</span>` : ""}</td>
				<td><span class="actions">${buttons(x)}</span></td></tr>`;
			const table = (xs) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>Name</th><th>How it looks alike</th><th>Mail</th><th>Website</th><th>First found</th><th></th></tr></thead><tbody>${xs.map(row).join("")}</tbody></table></div></div>`;
			const head = !last ? `${pill("off", "off", "Not checked yet")} The first check runs tonight.`
				: `${(Date.now() / 1000 - last.AT) > 3 * 86400 ? pill("bad", "ban", "Overdue") : pill("good", "ok", "Checked")} Last check ${esc(stamp(last.AT))}: ${plural(last.CHECKED, "name", "names")} for ${plural(r.WATCHED.length, "domain", "domains")}, ${plural(r.ROWS.filter((x) => x.STATE !== "gone").length, "registered by someone", "registered by someone")}.${last.CT_FAILED ? ` The certificate logs didn't answer for ${esc(last.CT_FAILED.split(",").join(", "))}; they're asked again tomorrow.` : ""}`;
			const parts = groups.map(([s, t, about]) => {
				const xs = r.ROWS.filter((x) => x.STATE === s);
				return xs.length ? `<div class="grid">${block(`<h2>${t}</h2><p>${plural(xs.length, "name", "names")}</p>`, `<p class="note" style="margin:12px 0 0">${about}</p>${table(xs)}`)}</div>` : "";
			}).join("");
			main.innerHTML = `<p class="lede">Every day the server makes the typing slips of ${r.ALL === "yes" ? "its domains" : "your domains"} (a letter left out or swapped, letters that look alike such as rn for m or 0 for o, a hyphen or a word like "login" added, another ending) and asks DNS which are registered. It also searches the public certificate logs for names that contain your domain's name. Someone who registers one can send mail that looks like yours or copy your sign-in page. You're told about new ones, and when one starts taking mail or gets a website.</p>
				<div class="grid">${block(`<h2>Watch</h2><p>${esc(r.WATCHED.join(", ") || "no domains")}</p>`, `<div class="body"><p style="margin:0">${head}</p><p class="note" style="margin:8px 0 0">To have a name taken down, look it up with whois and report it to its registrar's abuse address. <a href="#lookalikes${arg === "all" ? "" : "/all"}">${arg === "all" ? "Hide names no longer registered" : "Show names no longer registered too"}</a></p></div>`)}</div>
				${parts || `<div class="grid">${block("<h2>Nothing found</h2>", `<p class="empty"><b>No look-alike is registered.</b>${last ? "" : "The first check runs tonight."}</p>`)}</div>`}`;
			main.onclick = async (e) => {
				const b = e.target.closest("[data-la]");
				if (!b) return;
				b.disabled = true;
				if (await act({ action: "lookalike-mark", name: b.dataset.la, state: b.dataset.to })) route(); else b.disabled = false;
			};
		},
		async restore() {
			const mine = state.token;
			main.innerHTML = block("<h2>Restore tests</h2>", wait());
			const r = await get("restore");
			if (mine !== state.token) return;
			const c = r.CONF, on = c.ON === "yes";
			const res = (x) => x === "passed" ? pill("good", "ok", "Passed") : x === "warning" ? pill("warn", "ok", "Passed, with warnings")
				: x === "failed" ? pill("bad", "ban", "Failed") : pill("off", "off", "Not tested");
			const ago = (ts) => ts ? Math.max(0, Math.round((Date.now() / 1000 - ts) / 86400)) : null;
			const days = ago(r.LAST_PASS);
			const head = r.LAST_PASS
				? `${days > 2 * Number(c.EVERY) ? pill("bad", "ban", "Overdue") : pill("good", "ok", "Good")} The last backup that restored passed ${esc(stamp(r.LAST_PASS))} (${days === 0 ? "today" : plural(days, "day", "days") + " ago"}).`
				: `${pill("warn", "off", "Never")} No backup has been restored yet.`;
			const runBtn = r.RUNNING === "yes" ? `<button class="btn" disabled>A test is running…</button>` : `<button class="btn" data-run="">Test the next account now</button>`;
			const lines = (x, cls, word) => x.map((t) => `<li class="${cls}"><b>${word}</b> ${esc(t)}</li>`).join("");
			const sel = (key, opts) => `<select data-key="${key}" id="rt-${key}">${opts.map(([v, t]) => `<option value="${v}"${String(c[key]) === String(v) ? " selected" : ""}>${esc(t)}</option>`).join("")}</select>`;
			const settings = `<ul class="traps" id="rt-set">
				<li><span class="name">Test every</span><span class="what">One account at a time, the one tested longest ago next, after the night's backups. ${r.NEXT ? "Next: " + esc(stamp(r.NEXT)) + (r.NEXT_USER ? " (" + esc(r.NEXT_USER) + ")" : "") + "." : ""}</span><span class="state"></span><span class="do">${sel("EVERY", [[1, "Every day"], [3, "Every 3 days"], [7, "Every week"], [14, "Every 2 weeks"], [30, "Every 30 days"]])}</span></li>
				<li><span class="name">Offsite copy</span><span class="what">Also restore the account's newest restic snapshot: in full up to the size below, otherwise a sample of 200 files. Downloads from the backup host.</span><span class="state"></span><span class="do">${sel("OFFSITE", [["yes", "Test it"], ["no", "Leave it"]])}</span></li>
				<li><span class="name">Restore the whole snapshot up to</span><span class="what">A larger snapshot is tested with a sample of files.</span><span class="state"></span><span class="do">${sel("OFFSITE_MAX_GB", [[0, "Always a sample"], [1, "1 GB"], [2, "2 GB"], [5, "5 GB"], [10, "10 GB"]])}</span></li>
				<li><span class="name">Databases</span><span class="what">Load every database dump into a throwaway database and count its tables, then drop it.</span><span class="state"></span><span class="do">${sel("DATABASES", [["yes", "Load them"], ["no", "Skip"]])}</span></li>
				<li><span class="name">Server backup</span><span class="what">With each scheduled test, also restore the newest server backup's database dumps, SQLite files and lists, open them, and compare a sample of its other files.</span><span class="state"></span><span class="do">${sel("SERVER", [["yes", "Test it"], ["no", "Leave it"]])}</span></li>
				</ul>`;
			// the server backup (v-backup-sys-server): what the account backups leave out
			const sv = r.SERVER;
			const mb = (n) => n >= 2 ** 30 ? (n / 2 ** 30).toFixed(1) + " GB" : (n / 2 ** 20).toFixed(1) + " MB";
			let server = "";
			if (sv) {
				const svOn = sv.ON === "yes", last = sv.LAST, busy = sv.RUNNING === "yes";
				const age = sv.LAST_GOOD ? (Date.now() / 1000 - sv.LAST_GOOD) / 3600 : null;
				const state = sv.READY !== "yes" ? `${pill("off", "off", "Not set up")} ${esc(sv.WHY_NOT ? sv.WHY_NOT[0].toUpperCase() + sv.WHY_NOT.slice(1) + "." : "No offsite backup host is set.")}`
					: !svOn ? `${pill("off", "off", "Off")} The server backup is off.`
					: last && last.RESULT === "failed" ? `${pill("bad", "ban", "Failed")} The last server backup failed${sv.LAST_GOOD ? "; the last good one is from " + esc(stamp(sv.LAST_GOOD)) : ""}.`
					: !sv.LAST_GOOD ? `${pill("warn", "off", "Never")} No server backup has been made yet. The first runs tonight, or press "Back up now".`
					: `${age > 50 ? pill("bad", "ban", "Overdue") : last && last.RESULT === "warning" ? pill("warn", "ok", "Made, with warnings") : pill("good", "ok", "Good")} The last server backup was made ${esc(stamp(sv.LAST_GOOD))}${last && last.BYTES ? " (" + esc(mb(last.BYTES)) + ", " + esc(mb(last.NEW_BYTES || 0)) + " new)" : ""}.`;
				const tested = sv.TESTED ? `Its last restore test: ${res(sv.TEST_RESULT)} ${esc(stamp(sv.TESTED))}.` : "It has not been through a restore test yet.";
				const key = sv.STARTED !== "yes" ? ""
					: sv.KEY_SAVED === "yes" ? `<p style="margin:12px 0 0">${pill("good", "ok", "Recovery sheet stored")} You said the recovery sheet is kept somewhere that is not this server. <button class="btn" data-sb-set="key-saved" data-to="no">It is not</button></p>`
					: `<p style="margin:12px 0 0">${pill("bad", "ban", "Key on this server only")} If this server is lost, nobody can open its backups. On the server, run <code>v-list-sys-server-backups recovery</code> as root, keep what it prints somewhere else (a password manager, or paper), then say so here. The key is never shown on this page. <button class="btn" data-sb-set="key-saved" data-to="yes">I have stored it</button></p>`;
				const said = last ? `<details style="margin-top:12px"><summary>${esc(last.PROBLEMS[0] || last.WARNINGS[0] || "What the last run did")}</summary><ul class="rt-lines">${lines(last.PROBLEMS, "bad", "Failed:")}${lines(last.WARNINGS, "warn", "Warning:")}${lines(last.CHECKS, "", "OK:")}</ul></details>` : "";
				const more = (sv.EXTRA.length || sv.SKIP.length) ? `<p class="note" style="margin:12px 0 0">${sv.EXTRA.length ? "Also taken: " + esc(sv.EXTRA.join(", ")) + ". " : ""}${sv.SKIP.length ? "Left out: " + esc(sv.SKIP.join(", ")) + "." : ""}</p>` : "";
				const buttons = sv.READY !== "yes" ? "" : `<p style="margin:12px 0 0">${busy ? `<button class="btn" disabled>A server backup is running…</button>` : `<button class="btn" data-sb-run="1">Back up now</button>`} ${sv.LAST_GOOD && r.RUNNING !== "yes" ? `<button class="btn" data-run="_server">Test it now</button>` : ""} <button class="btn${svOn ? " danger" : ""}" data-sb-set="on" data-to="${svOn ? "no" : "yes"}">${svOn ? "Turn the server backup off" : "Turn the server backup on"}</button></p>`;
				server = `<div class="grid">${block(`<h2>Server backup</h2><p>${esc(sv.REPO || "no backup host")}</p>`, `<div class="body"><p style="margin:0 0 8px">${state}</p><p class="note" style="margin:0">Every night, what the account backups leave out goes to the same backup host, encrypted with its own key: the settings of every service, the panel's and this dashboard's records and keys, the apps installed beside the panel, and every database that belongs to no account. ${sv.LAST_GOOD ? tested : ""}</p>${said}${more}${key}${buttons}</div>`)}</div>`;
			}
			const accounts = `<div class="body flush"><div class="scroll"><table id="rt-acc"><thead><tr><th>Account</th><th>Newest local backup</th><th>Offsite</th><th>Last good restore</th><th></th></tr></thead><tbody>${r.ACCOUNTS.map((a) => `<tr><td>${esc(a.USER)}</td><td class="mono">${esc(a.LOCAL || "none")}</td><td>${a.OFFSITE === "yes" ? "yes" : "no"}</td><td class="when">${a.LAST_GOOD ? esc(stamp(a.LAST_GOOD)) : "never"}</td><td>${r.RUNNING === "yes" || (!a.LOCAL && a.OFFSITE !== "yes") ? "" : `<button class="btn" data-run="${esc(a.USER)}">Test now</button>`}</td></tr>`).join("")}</tbody></table></div></div>`;
			const runs = r.RUNS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Account</th><th>Backup</th><th>Result</th><th>What was checked</th></tr></thead><tbody>${r.RUNS.map((x) => `<tr><td class="when">${esc(stamp(x.TS))}<br><span class="note">${plural(x.SECONDS, "second", "seconds")}${x.ACTOR ? ", " + esc(x.ACTOR) : ""}</span></td><td>${esc(x.USER === "_server" ? "The server" : x.USER)}</td><td>${esc(x.KIND === "local" ? "Local" : x.KIND === "server" ? "Server" : "Offsite")}<br><span class="mono note">${esc(x.SOURCE)}</span></td><td>${res(x.RESULT)}</td><td><details><summary>${esc(x.PROBLEMS[0] || x.WARNINGS[0] || x.CHECKS.length + " checks passed")}</summary><ul class="rt-lines">${lines(x.PROBLEMS, "bad", "Failed:")}${lines(x.WARNINGS, "warn", "Warning:")}${lines(x.CHECKS, "", "OK:")}</ul></details></td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>No test yet.</b>The first runs at the next daily check, or press "Test the next account now".</p>`;
			main.innerHTML = `<p class="lede">A backup is only known to be good once it was restored. Each test restores one account's newest backups into a scratch folder on this server, never over the live account, checks every website, mail domain and database, and deletes the copy again.</p>
				<div class="grid">${block(`<h2>Last good restore</h2><p>${on ? "tests on" : "tests off"}</p>`, `<div class="body"><p style="margin:0 0 12px">${head}</p><p style="margin:0">${runBtn} <button class="btn${on ? " danger" : ""}" id="rt-on" data-to="${on ? "no" : "yes"}">${on ? "Turn tests off" : "Turn tests on"}</button></p></div>`)}</div>
				${server}
				<div class="grid">${block(`<h2>Settings</h2>`, `<div class="body">${settings}</div>`)}</div>
				<div class="grid">${block(`<h2>Accounts</h2><p>${plural(r.ACCOUNTS.length, "account", "accounts")}</p>`, accounts)}</div>
				<div class="grid">${block(`<h2>Results</h2><p>newest first</p>`, runs)}</div>`;
			$("#rt-set").onchange = async (e) => {
				const s = e.target.closest("[data-key]");
				if (!s) return;
				s.disabled = true;
				await act({ action: "restore-set", key: s.dataset.key, to: s.value });
				refocus = `#rt-${s.dataset.key}`;
				route();
			};
			$("#rt-on").onclick = async (e) => {
				const b = e.currentTarget;
				if (b.dataset.to === "no" && !b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = "Yes, turn tests off"; return; }
				b.disabled = true;
				if (await act({ action: "restore-set", key: "ON", to: b.dataset.to })) route(); else b.disabled = false;
			};
			// look again while a test or a server backup runs
			const watch = () => {
				const tick = setInterval(async () => {
					if (mine !== state.token || location.hash !== "#restore") return clearInterval(tick);
					const again = await get("restore");
					if (again.RUNNING !== "yes" && !(again.SERVER && again.SERVER.RUNNING === "yes")) { clearInterval(tick); if (location.hash === "#restore") route(); }
				}, 15000);
			};
			main.onclick = async (e) => {
				const set = e.target.closest("[data-sb-set]");
				if (set) {
					if (set.dataset.sbSet === "on" && set.dataset.to === "no" && !set.classList.contains("sure")) { set.classList.add("sure"); set.textContent = "Yes, turn it off"; return; }
					set.disabled = true;
					if (await act({ action: "server-backup-set", key: set.dataset.sbSet, to: set.dataset.to })) route(); else set.disabled = false;
					return;
				}
				const sb = e.target.closest("[data-sb-run]");
				if (sb) {
					sb.disabled = true;
					if (await act({ action: "server-backup-run" })) { route(); watch(); } else sb.disabled = false;
					return;
				}
				const b = e.target.closest("[data-run]");
				if (!b) return;
				b.disabled = true;
				if (await act({ action: "restore-run", user: b.dataset.run })) { route(); watch(); } else b.disabled = false;
			};
			if (r.RUNNING === "yes" || (sv && sv.RUNNING === "yes")) watch();
		},
		async connected() {
			const mine = state.token;
			main.innerHTML = block("<h2>Connected sites</h2>", wait());
			const r = await get("connected");
			if (mine !== state.token) return;
			const open = state.site && r.SITES.some((x) => String(x.ID) === String(state.site)) ? String(state.site) : "";
			const d = open ? await get("connectedsite", open) : null;
			if (mine !== state.token) return;
			const statePill = (st) => st === "verified" ? pill("good", "ok", "Proven") : st === "paused" ? pill("bad", "ban", "Paused") : pill("warn", "off", "Waiting for its record");
			const day = (ts) => ts ? new Date(ts * 1000).toLocaleDateString("en", { day: "numeric", month: "short", year: "numeric" }) : "";
			const shown = (title, value) => `<div class="body"><p style="margin:0 0 6px"><b>${esc(title)}</b> Copy it now: it is not shown again.</p><p class="mono" style="margin:0;user-select:all;word-break:break-all">${esc(value)}</p></div>`;
			const err = r.ERROR ? `<p class="empty"><b>The sites could not be read.</b>${esc(r.ERROR)}</p>` : "";
			// the list, and adding one
			const list = r.SITES.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Site</th><th>Organization</th><th>Domains</th><th>Sign-in</th><th>State</th><th></th></tr></thead><tbody>${r.SITES.map((x) => `<tr${String(x.ID) === open ? ' class="on"' : ""}><td>${esc(x.NAME)}</td><td>${esc(x.ORGANIZATION)}</td><td class="mono">${x.DOMAINS.map(esc).join("<br>")}</td><td>${x.PROTOCOL === "saml" ? "SAML" : "OpenID Connect"}</td><td>${statePill(x.STATE)}</td><td><button class="btn" data-open="${x.ID}">${String(x.ID) === open ? "Close" : "Open"}</button></td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>No connected site yet.</b>Add a website your people should sign in to with their mail address.</p>`;
			const add = r.ORGS.length ? `<div class="body"><form id="cs-add" class="row" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
				<label>Organization<br><select name="org">${r.ORGS.map((o) => `<option>${esc(o)}</option>`).join("")}</select></label>
				<label>Name<br><input name="name" maxlength="80" required placeholder="Staff wiki"></label>
				<label>Its address<br><input name="domain" maxlength="253" required placeholder="wiki.example.com"></label>
				<button class="btn">Add the site</button></form>
				<p class="note" style="margin:8px 0 0">Next you add a TXT record to the site's DNS. That proves the address is yours. Until it is found, nobody can sign in to the site.</p></div>` : "";
			// invitations to share someone else's site with an organization of yours
			const myOrgs = new Set(r.ORGS);
			const received = r.INVITATIONS.filter((i) => myOrgs.has(i.guest) && !myOrgs.has(i.host));
			const inbox = received.length ? `<div class="grid">${block(`<h2>Shared with you</h2><p>sites of other organizations</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Site</th><th>From</th><th>For</th><th>Roles offered</th><th>Until</th><th>State</th><th></th></tr></thead><tbody>${received.map((i) => `<tr><td>${esc(i.site_name)}${i.message ? `<br><span class="note">${esc(i.message)}</span>` : ""}</td><td>${esc(i.host)}</td><td>${esc(i.guest)}</td><td>${i.roles.map(esc).join(", ")}${i.need_mfa ? "<br><span class=\"note\">an authenticator app is required</span>" : ""}</td><td>${i.ends ? esc(day(i.ends)) : "no end"}</td><td>${esc(i.state)}</td><td>${i.state === "waiting" ? `<button class="btn" data-answer="${i.id}" data-to="yes">Accept</button> <button class="btn" data-answer="${i.id}" data-to="no">Decline</button>` : i.state === "accepted" ? `<form class="cs-guest" data-site="${i.site}" data-inv="${i.id}" style="display:flex;gap:6px;flex-wrap:wrap"><select name="kind"><option value="person">Person</option><option value="group">Group</option></select><input name="who" maxlength="120" placeholder="name@${esc(i.guest)}" required><select name="role">${i.roles.map((x) => `<option>${esc(x)}</option>`).join("")}</select><button class="btn">Let in</button></form> <button class="btn danger" data-end="${i.id}">End</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : "";
			let detail = "";
			if (d) {
				const recs = d.RECORDS.map((x) => {
					const st = x.VERIFIED && !x.MISSING_SINCE ? pill("good", "ok", "Proven " + day(x.VERIFIED)) : x.MISSING_SINCE ? pill("bad", "ban", "Gone; paused on " + day(x.PAUSE_AT)) : pill("warn", "off", x.CHECKED ? "Not found yet" : "Not checked yet");
					return `<tr><td class="mono">${esc(x.DOMAIN)}</td><td class="mono" style="word-break:break-all">${esc(x.NAME)}<br>TXT <span style="user-select:all">${esc(x.VALUE)}</span></td><td>${st}</td><td><button class="btn" data-addrec="${esc(x.DOMAIN)}">Add it for me</button>${d.DOMAINS.length > 1 ? ` <button class="btn" data-deldom="${esc(x.DOMAIN)}">Remove</button>` : ""}</td></tr>`;
				}).join("");
				const records = `<div class="body flush"><div class="scroll"><table><thead><tr><th>Domain</th><th>Record to add</th><th>State</th><th></th></tr></thead><tbody>${recs}</tbody></table></div></div>
					<div class="body"><p class="note" style="margin:0 0 8px">Records are looked up through public DNS (1.1.1.1 and 9.9.9.9) when you press "Check now", and again every day. A record that is gone is warned about at once; after ${7} days without it, the site is paused. "Add it for me" works when this server keeps the domain's DNS.</p>
					<form id="cs-dom" style="display:flex;gap:8px;flex-wrap:wrap"><input name="domain" maxlength="253" placeholder="another.example.com" required><button class="btn">Add a domain</button></form>
					<p style="margin:10px 0 0"><button class="btn" id="cs-check">Check now</button></p></div>`;
				const oidc = d.PROTOCOL !== "saml";
				const settings = `<div class="body"><ul class="traps">
					<li><span class="name">Sign-in</span><span class="what">${oidc ? "OpenID Connect (most apps, WordPress, Nextcloud)" : "SAML (Snipe-IT and other apps that only speak SAML)"}</span><span class="state"></span><span class="do">${oidc ? `<form id="cs-saml" style="display:flex;gap:6px"><input name="entity" maxlength="300" placeholder="https://${esc(d.DOMAINS[0])}/saml/metadata" required><button class="btn">Use SAML</button></form>` : `<button class="btn" id="cs-oidc">Use OpenID Connect</button>`}</span></li>
					${d.ISSUER ? oidc ? `<li><span class="name">Issuer</span><span class="what mono" style="user-select:all">${esc(d.ISSUER)}</span></li>
					<li><span class="name">Client id</span><span class="what mono" style="user-select:all">${esc(d.CLIENT)}</span><span class="state"></span><span class="do"><button class="btn" id="cs-secret">New client secret</button></span></li>`
						: `<li><span class="name">IdP metadata</span><span class="what mono" style="user-select:all">${esc(d.SAML_METADATA)}</span></li><li><span class="name">Entity id</span><span class="what mono">${esc(d.CLIENT)}</span></li>`
						: `<li><span class="name">Not yet</span><span class="what">The sign-in service has no public address yet; the settings for the site appear here once it has.</span></li>`}
					<li><span class="name">Set it up for me</span><span class="what">A WordPress or Nextcloud site on this server is set up for you (this makes a new client secret). For one elsewhere, or Snipe-IT, you get what to enter there.</span><span class="state"></span><span class="do"><button class="btn" data-connect="wordpress">WordPress</button> <button class="btn" data-connect="nextcloud">Nextcloud</button> <button class="btn" data-connect="snipeit">Snipe-IT</button></span></li>
					<li><span class="name">Webhook</span><span class="what">Where the site is told, signed, when someone it lets in is suspended, leaves or changes role. ${d.WEBHOOK ? "Now: <span class=\"mono\">" + esc(d.WEBHOOK) + "</span>" : "None: the site can also ask the API."}</span><span class="state"></span><span class="do"><form id="cs-hook" style="display:flex;gap:6px"><input name="url" maxlength="500" placeholder="https://${esc(d.DOMAINS[0])}/hooks/bezearops" required><button class="btn">Save</button></form>${d.WEBHOOK ? ` <button class="btn" id="cs-hook-off">Turn off</button>` : ""}</span></li>
					</ul><div id="cs-shown"></div></div>`;
				const roleOpts = d.ROLES.map((x) => `<option>${esc(x)}</option>`).join("");
				const grants = `<div class="body flush"><div class="scroll"><table><thead><tr><th>Who</th><th>Role</th><th></th></tr></thead><tbody>${d.GRANTS.length ? d.GRANTS.map((g) => `<tr><td>${g.kind === "group" ? "Group " : ""}${esc(g.who)}${g.guest_of ? ' <span class="note">guest</span>' : ""}</td><td>${esc(g.role)}</td><td>${g.guest_of ? "" : `<button class="btn" data-revoke="${esc(g.who)}" data-kind="${g.kind}" data-role="${esc(g.role)}">Take away</button>`}</td></tr>`).join("") : `<tr><td colspan="3" class="note">Nobody yet: give the access role to people or groups below.</td></tr>`}</tbody></table></div></div>
					<div class="body"><form id="cs-grant" style="display:flex;gap:8px;flex-wrap:wrap"><select name="kind"><option value="person">Person</option><option value="group">Group</option></select><input name="who" maxlength="120" required placeholder="name@${esc(d.ORGANIZATION)} or Everyone at ${esc(d.ORGANIZATION)}"><select name="role">${roleOpts}</select><button class="btn">Give</button></form>
					<form id="cs-roles" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px"><input name="roles" maxlength="400" value="${esc(d.ROLES.filter((x) => x !== "access").join(","))}" placeholder="editor,admin"><button class="btn">Save the site's roles</button></form>
					<p class="note" style="margin:6px 0 0">Everyone given a role may also sign in. The site gets the roles in the sign-in (the <span class="mono">roles</span> claim, or the SAML <span class="mono">Role</span> attribute).</p></div>`;
				const invs = d.INVITATIONS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Organization</th><th>Roles offered</th><th>Until</th><th>State</th><th></th></tr></thead><tbody>${d.INVITATIONS.map((i) => `<tr><td>${esc(i.guest)}</td><td>${i.roles.map(esc).join(", ")}</td><td>${i.ends ? esc(day(i.ends)) : "no end"}</td><td>${esc(i.state)}</td><td>${["waiting", "accepted"].includes(i.state) ? `<button class="btn danger" data-end="${i.id}">${i.state === "waiting" ? "Withdraw" : "End"}</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>` : "";
				const share = d.STATE === "verified" ? `<div class="body"><form id="cs-invite" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
					<label>Organization<br><input name="guest" maxlength="253" required placeholder="partner.com"></label>
					<label>Roles offered<br><select name="roles" multiple size="${Math.min(4, d.ROLES.length)}">${d.ROLES.filter((x) => x !== "access").map((x) => `<option>${esc(x)}</option>`).join("")}</select></label>
					<label>Until<br><input name="ends" type="date"></label>
					<label><input name="mfa" type="checkbox"> Authenticator app required</label>
					<label>Message<br><input name="message" maxlength="500"></label>
					<button class="btn">Invite</button></form>
					<p class="note" style="margin:8px 0 0">Their administrator accepts it and picks who of theirs may sign in. Those people are marked as guests. They lose access when you end it, when it reaches its end date, or when their own organization suspends them.</p></div>` : `<div class="body"><p class="note" style="margin:0">A site can be shared once its domain is proven.</p></div>`;
				detail = `<div class="grid">${block(`<h2>${esc(d.NAME)}</h2><p>${statePill(d.STATE)}</p>`, `${records}`)}</div>
					<div class="grid">${block("<h2>For the site's developers</h2>", settings)}</div>
					<div class="grid">${block("<h2>Who may sign in</h2>", grants)}</div>
					<div class="grid">${block("<h2>Shared with other organizations</h2>", invs + share)}</div>
					<p><button class="btn danger" id="cs-delete">Delete this site</button></p>`;
			}
			main.innerHTML = `<p class="lede">Websites your people sign in to with their mail address and password (and their authenticator app, when they have one). Each site gets in only the people you let in, with the roles you give them. Nobody can sign in until the site's domain is proven yours.</p>
				${err}<div class="grid">${block(`<h2>Sites</h2><p>${plural(r.SITES.length, "site", "sites")}</p>`, list + add)}</div>${inbox}${detail}`;
			const siteAct = async (what, ...a) => act(Object.fromEntries([["action", "site"], ["what", what], ...a.map((v, i) => ["a" + i, v ?? ""])]));
			const form = (id, fn) => { const f = $(id); if (f) f.onsubmit = async (e) => { e.preventDefault(); const b = f.querySelector("button"); b.disabled = true; if (await fn(f.elements)) route(); else b.disabled = false; }; };
			form("#cs-add", async (el) => { const got = await siteAct("add", el.org.value, el.name.value.trim(), el.domain.value.trim().toLowerCase()); if (got) state.site = got.result.ID; return got; });
			if (d) {
				form("#cs-dom", (el) => siteAct("domain", open, "add", el.domain.value.trim().toLowerCase()));
				form("#cs-grant", (el) => siteAct("grant", open, el.kind.value, el.who.value.trim(), el.role.value));
				form("#cs-roles", (el) => siteAct("roles", open, el.roles.value.trim() || "-"));
				form("#cs-saml", (el) => siteAct("saml", open, el.entity.value.trim()));
				form("#cs-invite", (el) => siteAct("invite", open, el.guest.value.trim().toLowerCase(), [...el.roles.selectedOptions].map((o) => o.value).join(",") || "-",
					el.ends.value ? "ends=" + el.ends.value : "", el.mfa.checked ? "mfa=yes" : "", el.message.value.trim() ? "message=" + el.message.value.trim() : ""));
				const hook = $("#cs-hook");
				if (hook) hook.onsubmit = async (e) => {
					e.preventDefault();
					const got = await siteAct("hook", open, hook.elements.url.value.trim());
					if (got && got.result && got.result.SECRET) $("#cs-shown").innerHTML = shown("Webhook signing secret", got.result.SECRET) + `<div class="body"><p class="note" style="margin:0">Each notice is a JSON POST with the header <span class="mono">X-BezearOps-Signature: t=TIME,v1=HMAC</span>: the HMAC-SHA256, with this secret, of TIME, a dot, then the body.</p></div>`;
				};
			}
			main.onclick = async (e) => {
				const t = e.target.closest("button");
				if (!t || t.form) return;
				const ds = t.dataset;
				if (ds.open) { state.site = String(state.site) === ds.open ? "" : ds.open; return route(); }
				if (t.id === "cs-delete" && !t.classList.contains("sure")) { t.classList.add("sure"); t.textContent = "Yes, delete it: nobody can sign in to it any more"; return; }
				if (ds.end && !t.classList.contains("sure")) { t.classList.add("sure"); t.textContent = "Yes, end it"; return; }
				t.disabled = true;
				let got = false;
				if (ds.addrec) got = await siteAct("add-record", open, ds.addrec);
				else if (ds.deldom) got = await siteAct("domain", open, "remove", ds.deldom);
				else if (ds.revoke) got = await siteAct("revoke", open, ds.kind, ds.revoke, ds.role === "access" ? "" : ds.role);
				else if (ds.answer) got = await siteAct("answer", ds.answer, ds.to);
				else if (ds.end) got = await siteAct("end", ds.end);
				else if (ds.connect) { got = await siteAct("connect", open, ds.connect); if (got) { t.disabled = false; return; } }
				else if (t.id === "cs-check") got = await siteAct("check", open);
				else if (t.id === "cs-oidc") got = await siteAct("saml", open, "off");
				else if (t.id === "cs-hook-off") got = await siteAct("hook", open, "off");
				else if (t.id === "cs-delete") { got = await siteAct("delete", open); if (got) state.site = ""; }
				else if (t.id === "cs-secret") {
					got = await siteAct("secret", open);
					t.disabled = false;
					if (got && got.result) $("#cs-shown").innerHTML = shown("Client secret", got.result.SECRET);
					return;
				}
				if (got) route(); else t.disabled = false;
			};
			main.querySelectorAll(".cs-guest").forEach((f) => { f.onsubmit = async (e) => {
				e.preventDefault();
				const b = f.querySelector("button");
				b.disabled = true;
				if (await siteAct("grant", f.dataset.site, f.elements.kind.value, f.elements.who.value.trim(), f.elements.role.value, "guest=" + f.dataset.inv)) route(); else b.disabled = false;
			}; });
		},
		async mailrules() {
			const mine = state.token;
			main.innerHTML = block("<h2>Mail rules</h2>", wait());
			const r = await get("mailrules", state.mrorg || "");
			if (mine !== state.token) return;
			const o = r.ORG;
			const err = r.ERROR ? `<p class="empty"><b>The mail rules could not be read.</b>${esc(r.ERROR)}</p>` : "";
			if (!o) { main.innerHTML = `<p class="lede">Rules for your organization's mail.</p>${err || `<p class="empty"><b>No organization.</b>Mail rules are set for an organization (a mail domain) of the directory.</p>`}`; return; }
			state.mrorg = o.ORGANIZATION;
			const s = o.SETTINGS;
			const day = (ts) => ts ? new Date(ts * 1000).toLocaleDateString("en", { day: "numeric", month: "short", year: "numeric" }) : "";
			const pick = r.ORGS.length > 1 ? `<p><label>Organization <select id="mr-org">${r.ORGS.map((x) => `<option${x === o.ORGANIZATION ? " selected" : ""}>${esc(x)}</option>`).join("")}</select></label></p>` : "";
			const fields = "{name} {title} {department} {phone} {email} {organization}";
			const footer = `<div class="body"><form id="mr-sig"><label><b>Signature</b><br><textarea name="v" rows="5" style="width:100%" maxlength="4000" placeholder="{name}&#10;{title}, {department}&#10;{phone}">${esc(s.signature)}</textarea></label>
				<p class="note" style="margin:4px 0 8px">Filled in for each person from the directory: ${esc(fields)}. A line whose fields are all empty for someone is left out.</p><button class="btn">Save the signature</button></form></div>
				<div class="body"><form id="mr-disc"><label><b>Disclaimer</b><br><textarea name="v" rows="3" style="width:100%" maxlength="4000">${esc(s.disclaimer)}</textarea></label><p style="margin:8px 0 0"><button class="btn">Save the disclaimer</button></p></form></div>
				<div class="body"><form id="mr-prev" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><label>See it for<br><input name="who" placeholder="name@${esc(o.ORGANIZATION)}" required></label><button class="btn">Preview</button></form><div id="mr-shown"></div>
				<p class="note" style="margin:8px 0 0">Added to mail sent to other servers, below the message, once. Signed or encrypted mail is left as it is.</p></div>`;
			const ret = `<div class="body"><form id="mr-ret" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
				<label>Delete mail older than<br><input name="days" type="number" min="0" max="36500" value="${esc(s.retention_days)}" style="width:7em"> days</label>
				<label>From<br><select name="folders">${[["all", "Every folder"], ["trash", "Trash only"], ["trash+junk", "Trash and Junk"]].map(([v, t]) => `<option value="${v}"${s.retention_folders === v ? " selected" : ""}>${t}</option>`).join("")}</select></label>
				<button class="btn">Save</button></form><p class="note" style="margin:8px 0 0">0 turns it off. At least 30 days. Runs every night. Mailboxes on legal hold are never cleaned.</p></div>`;
			const aways = o.AWAY.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Mailbox</th><th>Reply</th><th>From</th><th>Until</th><th>State</th><th></th></tr></thead><tbody>${o.AWAY.map((x) => `<tr><td class="mono">${esc(x.mailbox)}</td><td>${esc(x.message.length > 80 ? x.message.slice(0, 80) + "…" : x.message)}</td><td>${x.starts ? day(x.starts) : "Now"}</td><td>${x.ends ? day(x.ends - 86400) : "Until turned off"}</td><td>${x.state === "on" ? pill("good", "ok", "On") : pill("warn", "off", "Waiting")}</td><td><button class="btn" data-off="${esc(x.mailbox)}">Turn off</button></td></tr>`).join("")}</tbody></table></div></div>` : "";
			const awayForm = `<div class="body"><form id="mr-away" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
				<label>Mailbox<br><input name="who" placeholder="name@${esc(o.ORGANIZATION)}" required></label>
				<label>From<br><input name="starts" type="date"></label><label>Until<br><input name="ends" type="date"></label>
				<label style="flex-basis:100%">Reply<br><textarea name="msg" rows="3" style="width:100%" maxlength="4000" required></textarea></label>
				<button class="btn">Set the reply</button></form><p class="note" style="margin:8px 0 0">Starts and ends on its own. A reply the person set themself comes back after.</p></div>`;
			const holds = o.HOLDS ? `<div class="grid">${block("<h2>Legal hold</h2><p>Administrators only</p>", (o.HOLDS.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>#</th><th>Mailbox</th><th>Matter</th><th>Placed</th><th>Kept</th><th>State</th><th></th></tr></thead><tbody>${o.HOLDS.map((h) => `<tr><td>${h.id}</td><td class="mono">${esc(h.mailbox)}</td><td>${esc(h.matter)}</td><td>${day(h.started)} by ${esc(h.by)}</td><td>${num(h.files)}</td><td>${h.released ? pill("warn", "off", "Released " + day(h.released)) : pill("good", "ok", "Held")}</td><td><button class="btn" data-export="${h.id}">Export</button>${h.released ? "" : ` <button class="btn danger" data-release="${h.id}">Release</button>`}</td></tr>`).join("")}</tbody></table></div></div>` : "")
				+ `<div class="body"><form id="mr-hold" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><label>Mailbox<br><input name="who" placeholder="name@${esc(o.ORGANIZATION)}" required></label><label>Matter<br><input name="matter" maxlength="200" placeholder="Case 2027-03" required></label><button class="btn">Place a hold</button></form>
				<p class="note" style="margin:8px 0 0">Everything in the mailbox now, and every message to or from it while held, is kept where its owner can't reach or delete it. The person is not told. Every hold, release and export is in the paper trail.</p><div id="mr-file"></div></div>`)}</div>` : "";
			const cals = r.CALENDARS;
			const kindName = (k) => k === "equipment" ? "Equipment" : "Room";
			const roomRows = cals && cals.RESOURCES.length ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Name</th><th>Address</th><th>Kind</th><th>Seats</th><th>Bookings</th><th>State</th><th></th></tr></thead><tbody>${cals.RESOURCES.map((x) => `<tr><td>${esc(x.name)}</td><td class="mono">${esc(x.address)}</td><td>${kindName(x.kind)}</td><td>${x.capacity ? num(x.capacity) : ""}</td><td style="white-space:nowrap">${x.longest_hours} h max, ${x.ahead_days} days ahead<br><span class="note">${x.outside ? "Anyone may book" : "Own people only"}</span></td><td>${x.state === "active" ? pill("good", "ok", "Taking bookings") : pill("warn", "off", "Paused")}</td><td><button class="btn" data-pause="${esc(x.address)}" data-to="${x.state === "active" ? "paused" : "active"}">${x.state === "active" ? "Pause" : "Resume"}</button> <button class="btn" data-outside="${esc(x.address)}" data-to="${x.outside ? 0 : 1}">${x.outside ? "Own people only" : "Let anyone book"}</button> <button class="btn danger" data-rmres="${esc(x.address)}">Remove</button></td></tr>`).join("")}</tbody></table></div></div>` : "";
			const roomForm = `<div class="body"><form id="cal-room" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
				<label>Kind<br><select name="kind"><option value="room">Room</option><option value="equipment">Equipment</option></select></label>
				<label>Name<br><input name="title" maxlength="80" placeholder="Boardroom" required></label>
				<label>Address<br><input name="local" maxlength="63" placeholder="boardroom" required style="width:9em">@${esc(o.ORGANIZATION)}</label>
				<label>Seats<br><input name="seats" type="number" min="0" max="100000" style="width:6em"></label><button class="btn">Add</button></form>
				<p class="note" style="margin:8px 0 0">Invite its address to a meeting: it accepts when the time is free and declines (saying why) when it isn't. People of ${esc(o.ORGANIZATION)} see its calendar beside their own.${o.ON === "yes" ? "" : " It answers once mail rules are turned on."}</p></div>`;
			const sharedRows = cals && cals.SHARED.length ? cals.SHARED.map((c) => `<div class="body"><p style="margin:0 0 6px"><b>${esc(c.name)}</b> <button class="btn danger" data-unshare="${c.id}">Remove</button></p>
				${c.grants.length ? `<p style="margin:0 0 6px">${c.grants.map((g) => `<span class="pill">${g.kind === "group" ? "Group" : ""} ${esc(g.who)}: ${g.access === "edit" ? "can change" : "can read"} <button class="btn" data-revoke="${c.id}" data-kind="${g.kind}" data-who="${esc(g.who)}" title="Take away">×</button></span>`).join(" ")}</p>` : `<p class="note" style="margin:0 0 6px">Nobody may use it yet.</p>`}
				<form class="cal-grant" data-id="${c.id}" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><label>Give<br><select name="kind"><option value="group">a group</option><option value="person">a person</option></select></label>
				<label>Who<br><input name="who" placeholder="Support, or name@${esc(o.ORGANIZATION)}" required></label><label>May<br><select name="access"><option value="read">read</option><option value="edit">change</option></select></label><button class="btn">Give</button></form></div>`).join("") : "";
			const sharedForm = `<div class="body"><form id="cal-shared" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><label>New shared calendar<br><input name="title" maxlength="80" placeholder="Holidays" required></label><button class="btn">Add</button></form>
				<p class="note" style="margin:8px 0 0">It shows beside their own calendar for those it's given to, in their mail app and on their phone. Colleagues see only when each other is busy, never what the meetings are.</p></div>`;
			/* distribution groups (v-manage-mail-groups): an address that hands its mail on to its members */
			const SENDERS = { organization: `People of ${o.ORGANIZATION}`, members: "Its members only", anyone: "Anyone, also from outside" };
			const senderPick = (g) => `<select data-senders="${esc(g.ADDRESS)}" aria-label="Who may send to ${esc(g.ADDRESS)}">${Object.entries(SENDERS).map(([v, t]) => `<option value="${v}"${g.SENDERS === v ? " selected" : ""}>${esc(t)}</option>`).join("")}</select>`;
			const groupRows = r.GROUPS && r.GROUPS.length ? r.GROUPS.map((g) => `<div class="body"><p style="margin:0 0 6px"><b>${esc(g.NAME)}</b> <span class="mono">${esc(g.ADDRESS)}</span>
				${g.TAKES_MAIL === "yes" ? pill("good", "ok", "Takes mail") : pill("warn", "off", g.TAKES_MAIL.replace(/^no: /, ""))} <button class="btn danger" data-rmgroup="${esc(g.ADDRESS)}">Remove</button></p>
				<p style="margin:0 0 6px"><label>Who may send to it ${senderPick(g)}</label></p>
				${g.MEMBERS.length ? `<p style="margin:0 0 6px">${g.MEMBERS.map((m) => `<span class="pill mono">${esc(m)} <button class="btn" data-unmember="${esc(g.ADDRESS)}" data-who="${esc(m)}" title="Take out">×</button></span>`).join(" ")}</p>` : `<p class="note" style="margin:0 0 6px">No members yet.</p>`}
				<form class="grp-member" data-group="${esc(g.ADDRESS)}" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end"><label>Add a member<br><input name="who" placeholder="name@${esc(o.ORGANIZATION)}" required></label><button class="btn">Add</button></form></div>`).join("") : "";
			const groupForm = `<div class="body"><form id="grp-add" style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
				<label>Name<br><input name="title" maxlength="80" placeholder="Sales" required></label>
				<label>Address<br><input name="local" maxlength="63" placeholder="sales" required style="width:9em">@${esc(o.ORGANIZATION)}</label>
				<label>Who may send to it<br><select name="senders">${Object.entries(SENDERS).map(([v, t]) => `<option value="${v}">${esc(t)}</option>`).join("")}</select></label><button class="btn">Add</button></form>
				<p class="note" style="margin:8px 0 0">Mail to the group's address goes to each member. A member can be a mailbox, an alias or another group of ${esc(o.ORGANIZATION)}. Mail from someone the group isn't open to is refused, and they're told why. The group is in ${esc(o.ORGANIZATION)}'s address book with its members.${o.ON === "yes" ? "" : " It takes mail once mail rules are turned on."}</p></div>`;
			const groupBlock = r.GROUPS ? `<div class="grid">${block(`<h2>Distribution groups</h2><p>${plural(r.GROUPS.length, "group", "groups")}</p>`, groupRows + groupForm)}</div>` : "";
			const calBlocks = cals ? `<div class="grid">${block(`<h2>Rooms and equipment</h2><p>${plural(cals.RESOURCES.length, "one", "of them")}</p>`, roomRows + roomForm)}</div>
				<div class="grid">${block("<h2>Shared calendars</h2>", sharedRows + sharedForm)}</div>` : "";
			main.innerHTML = `<p class="lede">Rules for ${esc(o.ORGANIZATION)}'s mail and calendars: the signature and disclaimer on mail going out, out-of-office replies, how long mail is kept, distribution groups, rooms and shared calendars.</p>${err}${pick}${o.ON === "yes" ? "" : `<p class="empty"><b>Mail rules are off on this server.</b>What you set here is kept, and takes effect when an administrator turns mail rules on.</p>`}
				<div class="grid">${block("<h2>Signature and disclaimer</h2>", footer)}</div>
				<div class="grid">${block(`<h2>Out-of-office replies</h2><p>${plural(o.AWAY.length, "reply", "replies")}</p>`, aways + awayForm)}</div>
				<div class="grid">${block("<h2>Retention</h2>", ret)}</div>${groupBlock}${calBlocks}${holds}`;
			const mr = async (what, ...a) => act(Object.fromEntries([["action", "mailrule"], ["what", what], ...a.map((v, i) => ["a" + i, v ?? ""])]));
			const form = (id, fn) => { const f = $(id); if (f) f.onsubmit = async (e) => { e.preventDefault(); const b = f.querySelector("button"); b.disabled = true; if (await fn(f.elements)) route(); else b.disabled = false; }; };
			const org = o.ORGANIZATION;
			const sel = $("#mr-org");
			if (sel) sel.onchange = () => { state.mrorg = sel.value; route(); };
			form("#mr-sig", (el) => mr("set", org, "signature", el.v.value.trim() || "-"));
			form("#mr-disc", (el) => mr("set", org, "disclaimer", el.v.value.trim() || "-"));
			form("#mr-ret", async (el) => await mr("set", org, "retention_days", el.days.value || "0") && mr("set", org, "retention_folders", el.folders.value));
			form("#mr-away", (el) => mr("away", el.who.value.trim().toLowerCase(), el.msg.value.trim(), el.starts.value ? "starts=" + el.starts.value : "", el.ends.value ? "ends=" + el.ends.value : ""));
			form("#mr-hold", (el) => mr("hold", el.who.value.trim().toLowerCase(), el.matter.value.trim()));
			const cal = async (what, ...a) => act(Object.fromEntries([["action", "calendar"], ["what", what], ...a.map((v, i) => ["a" + i, v ?? ""])]));
			form("#cal-room", (el) => el.kind.value === "equipment" ? cal("equipment", org, el.local.value.trim().toLowerCase(), el.title.value.trim())
				: cal("room", org, el.local.value.trim().toLowerCase(), el.title.value.trim(), el.seats.value || ""));
			form("#cal-shared", (el) => cal("shared", org, el.title.value.trim()));
			const grp = async (what, ...a) => act(Object.fromEntries([["action", "mailgroup"], ["what", what], ...a.map((v, i) => ["a" + i, v ?? ""])]));
			form("#grp-add", (el) => grp("add", el.local.value.trim().toLowerCase() + "@" + org, el.title.value.trim(), el.senders.value));
			main.querySelectorAll(".grp-member").forEach((f) => { f.onsubmit = async (e) => {
				e.preventDefault();
				const b = f.querySelector("button");
				b.disabled = true;
				if (await grp("member", f.dataset.group, f.elements.who.value.trim().toLowerCase())) route(); else b.disabled = false;
			}; });
			main.querySelectorAll("[data-senders]").forEach((s) => { s.onchange = async () => {
				s.disabled = true;
				if (await grp("set", s.dataset.senders, "senders", s.value)) route(); else s.disabled = false;
			}; });
			main.querySelectorAll(".cal-grant").forEach((f) => { f.onsubmit = async (e) => {
				e.preventDefault();
				const b = f.querySelector("button");
				b.disabled = true;
				if (await cal("grant", f.dataset.id, f.elements.kind.value, f.elements.who.value.trim(), f.elements.access.value)) route(); else b.disabled = false;
			}; });
			const prev = $("#mr-prev");
			prev.onsubmit = async (e) => {
				e.preventDefault();
				const got = await mr("preview", org, prev.elements.who.value.trim().toLowerCase());
				if (got && got.result) $("#mr-shown").innerHTML = got.result.TEXT ? `<pre class="mono" style="white-space:pre-wrap;margin:10px 0 0">${esc(got.result.TEXT.replace(/^\n+/, ""))}</pre>` : `<p class="note" style="margin:10px 0 0">No footer: there is no signature or disclaimer yet.</p>`;
			};
			main.onclick = async (e) => {
				const t = e.target.closest("button");
				if (!t || t.form) return;
				const ds = t.dataset;
				if (ds.release && !t.classList.contains("sure")) { t.classList.add("sure"); t.textContent = "Yes, release it"; return; }
				if ((ds.rmres || ds.unshare || ds.rmgroup) && !t.classList.contains("sure")) { t.classList.add("sure"); t.textContent = "Yes, remove it"; return; }
				t.disabled = true;
				let got = false;
				if (ds.off) got = await mr("away-off", ds.off);
				else if (ds.pause) got = await cal("set", ds.pause, "state", ds.to);
				else if (ds.outside) got = await cal("set", ds.outside, "outside", ds.to);
				else if (ds.rmres) got = await cal("remove", ds.rmres);
				else if (ds.unshare) got = await cal("unshare", ds.unshare);
				else if (ds.rmgroup) got = await grp("remove", ds.rmgroup);
				else if (ds.unmember) got = await grp("unmember", ds.unmember, ds.who);
				else if (ds.revoke) got = await cal("revoke", ds.revoke, ds.kind, ds.who);
				else if (ds.release) got = await mr("release", ds.release);
				else if (ds.export) {
					got = await mr("export", ds.export);
					t.disabled = false;
					if (got && got.result) $("#mr-file").innerHTML = `<p class="note" style="margin:8px 0 0">Saved on the server as <span class="mono" style="user-select:all">${esc(got.result.FILE)}</span> (root only).</p>`;
					return;
				}
				if (got) route(); else t.disabled = false;
			};
		},
		async directory() {
			const mine = state.token;
			main.innerHTML = block("<h2>Directory</h2>", wait());
			const r = await get("directory");
			if (mine !== state.token) return;
			const s = r.STATUS, mode = s.SYNC || "off", set = !!s.DC_ADDRESS;
			/* the tunnel joined PCs reach the domain controller through (v-manage-tunnel) */
			const tunnelBlock = () => {
				const t = r.TUNNEL;
				if (!t || !set) return "";
				const KIND = { wireguard: "WireGuard", ikev2: "IKEv2 (Windows VPN)" };
				const ends = `${t.WIREGUARD === "on" ? pill("good", "ok", "WireGuard") + " " + esc(t.ENDPOINT) : pill("off", "off", "WireGuard not set up")}
					${t.IKEV2 === "on" ? pill("good", "ok", "IKEv2") + " " + esc(t.SERVER_NAME) : pill("off", "off", "IKEv2 not set up")}`;
				const inTunnel = new Set(t.PCS.map((p) => p.DEVICE));
				const free = (r.PCS || []).filter((p) => !inTunnel.has(p.ID));
				const rows = t.PCS.map((p) => `<tr><td><b>${esc(p.NAME)}</b><br><span class="note">${esc(p.DEVICE)}</span></td><td>${esc(KIND[p.KIND] || p.KIND)}</td><td>${esc(p.ADDRESS)}</td>
					<td>${p.STATE === "active" ? pill("good", "ok", "Set up") : pill("warn", "off", "Waits for its setup")}</td>
					<td>${p.KIND === "wireguard" && p.KEY_AGE_DAYS !== null ? plural(p.KEY_AGE_DAYS, "day", "days") + " old" : '<span class="note">—</span>'}</td>
					<td>${p.KIND !== "wireguard" ? '<span class="note">—</span>' : p.SEEN ? esc(stamp(p.SEEN)) : '<span class="note">Never</span>'}</td>
					<td><button class="btn" data-tn-remove="${esc(p.DEVICE)}" data-name="${esc(p.NAME)}">Remove</button></td></tr>`).join("");
				const form = !free.length ? `<p class="note" style="margin:12px 0 0">Every Windows PC in Devices has a place in the tunnel already.</p>`
					: `<form class="field" id="tn-add" style="margin-top:12px"><label class="sr" for="tn-dev">PC</label><select id="tn-dev" name="device">${free.map((p) => `<option value="${esc(p.ID)}">${esc(p.NAME || p.ID)} (${esc(p.USER)})</option>`).join("")}</select>
						<label class="sr" for="tn-name">Windows name</label><input id="tn-name" name="name" placeholder="Windows name" maxlength="15" required pattern="[A-Za-z0-9-]{1,15}" autocomplete="off" spellcheck="false">
						<label class="sr" for="tn-kind">Tunnel</label><select id="tn-kind" name="kind"><option value="wireguard">WireGuard</option><option value="ikev2">IKEv2 (Windows VPN)</option></select>
						<button class="btn primary">Add</button></form><div id="tn-code"></div>`;
				return `<div class="grid">${block(`<h2>Tunnel</h2><p>${plural(t.PCS.length, "PC", "PCs")}, always on, to the domain controller only</p>`,
					`<div class="body"><p style="margin:0 0 8px">${ends}</p>
					<p class="note" style="margin:0">Joined PCs reach the domain controller through it from anywhere, and nothing else goes through it. WireGuard: a one-time setup on the PC, then a new pre-shared key every 7 days by itself. IKEv2: handed to the PC by device management, nothing to run on it (before sign-in on Windows Enterprise and Education, after it on Pro). The server's ends are set up with <code>v-manage-tunnel setup</code>.</p>${form}</div>
					${t.PCS.length ? `<div class="body flush"><div class="scroll"><table id="tn-list"><thead><tr><th>PC</th><th>Tunnel</th><th>Address</th><th>State</th><th>Key</th><th>Last fetched</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></div>` : ""}`)}</div>`;
			};
			const ago = (ts) => (ts ? Math.max(0, Math.round((Date.now() / 1000 - ts) / 3600)) : null);
			const size = (n) => (n >= 2 ** 20 ? (n / 2 ** 20).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");
			const STATE = { active: pill("good", "ok", "Active"), disabled: pill("warn", "off", "Disabled"), removed: pill("off", "ban", "Removed") };
			const KIND = { everyone: "Everyone at a domain", alias: "Alias", shared: "Shared mailbox", role: "Role group" };
			const modePill = mode === "on" ? pill("good", "ok", "On") : mode === "plan" ? pill("warn", "off", "Plan only") : pill("off", "off", "Off");
			const head = !set
				? `${pill("off", "off", "Not set up")} There is no domain controller here yet. It is set up on the server with <code>v-setup-directory</code>, one stage at a time.`
				: `${modePill} ${mode === "on" ? "The sync keeps the directory in step with the accounts and mailboxes by itself, within a minute of a change."
					: mode === "plan" ? "Nothing is changed in the directory. Look at what the sync would do, then turn it on."
					: "The sync does nothing, and the directory is not read from here."}`;
			const dc = !set ? "" : `<p style="margin:12px 0 0"><b>${esc(s.REALM || "No Windows domain name yet")}</b>, domain controller ${esc(s.DC_ADDRESS)} ${s.ANSWERS === "yes" ? pill("good", "ok", "Answers") : pill("bad", "ban", "No answer")}${s.SYNC_KEY === "yes" ? "" : ", " + pill("warn", "off", "The sync's sign-in is not made yet")}</p>`;
			const last = !s.LAST_RUN ? `<p class="note" style="margin:12px 0 0">The sync has not run yet.</p>`
				: `<p class="note" style="margin:12px 0 0">Last run ${esc(stamp(s.LAST_RUN))}: ${plural(s.LAST_DONE, "change", "changes")}${s.LAST_FAILED ? ", " + plural(s.LAST_FAILED, "failure", "failures") : ""}. ${s.REMOVED ? plural(s.REMOVED, "removed person waits", "removed people wait") + " out their " + plural(s.GRACE_DAYS, "day", "days") + " before being deleted." : ""}</p>`;
			const buttons = !set ? "" : `<p style="margin:12px 0 0">${mode !== "off" ? `<button class="btn" id="dir-plan-btn">See what it would do</button> ` : ""}${mode === "on" ? `<button class="btn primary" id="dir-now">Sync now</button> ` : ""}
				<label class="sr" for="dir-mode">The sync</label><select id="dir-mode">${[["off", "Off"], ["plan", "Plan only"], ["on", "On"]].map(([v, t]) => `<option value="${v}"${v === mode ? " selected" : ""}>${t}</option>`).join("")}</select></p>`;
			const fails = s.LAST_FAILED && s.LAST_ERRORS.length ? `<div class="grid">${block(`<h2>What failed</h2><p>${esc(stamp(s.LAST_ERROR_AT))}</p>`,
				`<div class="body flush"><div class="scroll"><table><thead><tr><th>Step</th><th>Object</th><th>Why</th></tr></thead><tbody>${s.LAST_ERRORS.map((f) => `<tr><td>${esc(f.ACTION)}</td><td class="mono">${esc(f.MARK)}</td><td>${esc(f.ERROR)}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>` : "";
			const backup = !set ? "" : `<div class="grid">${block("<h2>Backup</h2><p>each night at 05:50</p>", `<div class="body"><p style="margin:0">${s.BACKUP_LAST
				? `${ago(s.BACKUP_LAST) > 50 ? pill("bad", "ban", "Overdue") : pill("good", "ok", "Good")} The last backup of the directory was made ${esc(stamp(s.BACKUP_LAST))} (${esc(size(s.BACKUP_SIZE))}; ${plural(s.BACKUP_COUNT, "backup is", "backups are")} kept here).`
				: `${pill("warn", "off", "Never")} The directory has not been backed up yet.`}</p>
				<p class="note" style="margin:8px 0 0">A whole copy of the domain controller's database, its passwords included. The server backup takes it offsite, encrypted, and the weekly restore test opens it.</p>
				<p style="margin:12px 0 0">${s.BACKUP_RUNNING === "yes" ? `<button class="btn" disabled>A backup is being made…</button>` : `<button class="btn" id="dir-backup">Back up now</button>`}</p></div>`)}</div>`;
			const settings = `<ul class="traps" id="dir-set">
				<li><span class="name">Main domain</span><span class="what">The Windows domain is the Windows name in front of it. Neither can change once the sync has made something: every PC would have to join again.</span><span class="state"></span><span class="do"><input id="dir-MAIN_DOMAIN" data-key="MAIN_DOMAIN" value="${esc(s.MAIN_DOMAIN)}" placeholder="example.com" spellcheck="false" autocomplete="off" size="20"></span></li>
				<li><span class="name">Windows name</span><span class="what">${s.REALM ? "The Windows domain: <b>" + esc(s.REALM) + "</b>." : "Short, such as <b>son</b>."}</span><span class="state"></span><span class="do"><input id="dir-WINDOWS_NAME" data-key="WINDOWS_NAME" value="${esc(s.WINDOWS_NAME)}" placeholder="son" spellcheck="false" autocomplete="off" size="12"></span></li>
				<li><span class="name">Keep removed people</span><span class="what">A deleted mailbox's person is disabled and kept this long, then deleted. If the mailbox comes back first, so does the person.</span><span class="state"></span><span class="do"><select id="dir-GRACE_DAYS" data-key="GRACE_DAYS">${[[7, "7 days"], [14, "14 days"], [30, "30 days"], [60, "60 days"], [90, "90 days"], [180, "180 days"]].map(([v, t]) => `<option value="${v}"${Number(s.GRACE_DAYS) === v ? " selected" : ""}>${t}</option>`).join("")}</select></span></li>
				</ul>`;
			const people = r.PEOPLE, groups = r.GROUPS, orgRows = r.ORGS || [];
			const unitsOf = (acc) => ((orgRows.find((o) => o.ORGANIZATION === acc) || {}).UNITS || []).map((u) => u.NAME);
			const ROLE_NAMES = [["org-admins", "Organization admins", "Manage their organization's people and groups (from single sign-on on)."], ["helpdesk", "Help desk", "Reset passwords and unlock accounts in their organization."], ["auditors", "Auditors", "Read their organization's paper trail."]];
			let orgPick = orgRows.some((o) => o.ORGANIZATION === state.dirOrg) ? state.dirOrg : orgRows.length ? orgRows[0].ORGANIZATION : "";
			const drawOrg = () => {
				const box = $("#dir-orgs");
				if (!box) return;
				const o = orgRows.find((x) => x.ORGANIZATION === orgPick);
				if (!o) { box.innerHTML = ""; return; }
				const mine = people.filter((x) => x.ORGANIZATION === o.ORGANIZATION && x.STATE !== "removed");
				const who = (email) => { const x = people.find((y) => y.EMAIL === email); return x && x.NAME && x.NAME !== email ? `${esc(x.NAME)} <span class="note">${esc(email)}</span>` : esc(email); };
				const adder = (role, have) => mine.length
					? `<select data-pick="${role}" aria-label="Pick a person"><option value="">Add a person…</option>${mine.filter((x) => !have.includes(x.EMAIL)).map((x) => `<option value="${esc(x.EMAIL)}">${esc(x.NAME && x.NAME !== x.EMAIL ? x.NAME + " (" + x.EMAIL + ")" : x.EMAIL)}</option>`).join("")}</select>`
					: `<form class="field" data-pick-form="${role}" onsubmit="return false"><input type="email" placeholder="name@domain" aria-label="Mailbox to add" autocomplete="off" spellcheck="false"><button class="btn">Add</button></form>`;
				box.innerHTML = `<ul class="traps">${ROLE_NAMES.map(([k, name, what]) => {
					const picked = o.ROLES[k] || [];
					const auto = k === "org-admins" && o.CONTACT ? `<li style="max-width:none">${who(o.CONTACT)} <span class="note">· the owning account's contact email, an admin by itself</span></li>` : "";
					return `<li><span class="name">${name}</span><span class="what">${what}<ul class="plain-list" style="margin:6px 0 0;padding-left:18px">${auto}${picked.filter((e) => e !== (k === "org-admins" ? o.CONTACT : "")).map((e) => `<li style="max-width:none">${who(e)} <button class="btn" data-unpick="${k}" data-mailbox="${esc(e)}">Take out</button></li>`).join("") || (auto ? "" : '<li class="note">Nobody yet.</li>')}</ul></span><span class="state"></span><span class="do">${adder(k, picked.concat(k === "org-admins" && o.CONTACT ? [o.CONTACT] : []))}</span></li>`;
				}).join("")}</ul>
				${k_note(o)}
				<h3 style="margin:18px 0 8px">Units</h3>
				<p class="note" style="margin:0 0 10px">Folders of the organization's own (OU) for its people, such as Sales or IT. They are also offered as the Organization Unit of its certificate requests.</p>
				${o.UNITS.length ? `<ul class="traps">${o.UNITS.map((u) => `<li><span class="name">${esc(u.NAME)}</span><span class="what">${u.PEOPLE.length ? u.PEOPLE.map(who).join(", ") : '<span class="note">Nobody in it yet: put people in from their Edit.</span>'}</span><span class="state"></span><span class="do"><button class="btn danger" data-unit-del="${esc(u.NAME)}">Delete</button></span></li>`).join("")}</ul>` : '<p class="note">No units yet.</p>'}
				<form class="field" id="dir-unit-add" onsubmit="return false" style="margin-top:10px"><label class="sr" for="dir-unit-name">New unit</label><input id="dir-unit-name" maxlength="64" placeholder="New unit, e.g. Sales" autocomplete="off"><button class="btn">Add the unit</button></form>`;
			};
			const k_note = (o) => o.CONTACT ? "" : `<p class="note" style="margin:10px 0 0">The owning account's contact email is not a mailbox of ${esc(o.ORGANIZATION)}, so nobody here is an Organization admin by itself.</p>`;
			const orgs = [...new Set(people.map((p) => p.ORGANIZATION).concat(groups.map((g) => g.ORGANIZATION)))].sort();
			const read = mode === "off" || !set ? "" : r.ERROR ? `<div class="grid">${block("<h2>People and groups</h2>", `<p class="empty"><b>The directory could not be read.</b>${esc(r.ERROR)}</p>`)}</div>`
				: `<div class="grid">${block(`<h2>People</h2><p>${plural(people.length, "person", "people")}, one per mailbox</p>`,
					`<div class="body"><form class="field" id="dir-find" onsubmit="return false"><label class="sr" for="dir-org">Organization</label><select id="dir-org"><option value="">Every organization</option>${orgs.map((o) => `<option>${esc(o)}</option>`).join("")}</select>
					<label class="sr" for="dir-q">Find a person</label><input id="dir-q" type="search" placeholder="Find a person" autocomplete="off" spellcheck="false"></form></div>
					<div class="body flush"><div class="scroll"><table id="dir-people"><thead><tr><th>Person</th><th>Windows name</th><th>Organization</th><th>Unit</th><th>State</th><th>Password</th><th>Title</th><th>Department</th><th>Phone</th><th>Manager</th><th></th></tr></thead><tbody></tbody></table></div></div>
					<div class="body" id="dir-edit" hidden></div>`)}</div>
				<div class="grid">${block(`<h2>Groups</h2><p>${plural(groups.length, "group", "groups")} the sync keeps</p>`,
					`<div class="body flush"><div class="scroll"><table id="dir-groups"><thead><tr><th>Group</th><th>Organization</th><th>Kind</th><th>Members</th></tr></thead><tbody></tbody></table></div></div>
					<p class="note" style="padding:0 0 12px;margin:0">The sync sets the members of these groups from the mailboxes, aliases and shares; anyone added by hand is taken out again. The role groups (Organization admins, Help desk, Auditors) are left as they are. Groups made by hand are not listed.</p>`)}</div>`;
			main.innerHTML = `<p class="lede">Every mail domain is an organization in the Windows domain (its Hestia account is its owner), and every mailbox a person in it, signing in with the mailbox's address. The groups follow the mail domains, aliases and shared mailboxes. Nothing here can sign in yet: that comes with single sign-on.</p>
				<div class="grid">${block(`<h2>The sync</h2><p>${esc(s.REALM || "")}</p>`, `<div class="body"><p style="margin:0">${head}</p>${dc}${set ? last : ""}${buttons}</div>`)}</div>
				<div id="dir-plan"></div>
				${fails}
				${set ? `<div class="grid">${block("<h2>Settings</h2>", `<div class="body">${settings}</div>`)}</div>` : ""}
				${backup}
				${orgRows.length ? `<div class="grid">${block(`<h2>Organizations</h2><p>one per mail domain: role groups and units</p>`, `<div class="body"><p class="note" style="margin:0 0 10px">Who is in each organization's role groups, and its units. These are kept here and reach the directory with the sync's next run; a member added to a role group in the directory itself is taken out again.</p>
					<form class="field" onsubmit="return false"><label class="sr" for="dir-org-pick">Organization</label><select id="dir-org-pick">${orgRows.map((o) => `<option value="${esc(o.ORGANIZATION)}"${o.ORGANIZATION === orgPick ? " selected" : ""}>${esc(o.ORGANIZATION)} (${esc(o.OWNER)})</option>`).join("")}</select></form>
					<div id="dir-orgs" style="margin-top:12px"></div></div>`)}</div>` : ""}
				${read}
				${tunnelBlock()}`;
			/* the people and groups tables, filtered in the page */
			const moved = new Map((r.MOVED || []).map((m) => [m.MAILBOX, m]));
			const pwCell = (email) => {
				const m = moved.get((email || "").toLowerCase());
				if (!m) return r.PASSWORDS && r.PASSWORDS.PASSWORDS !== "off" ? '<span class="note" title="Moves at the next mail sign-in">In Hestia</span>' : '<span class="note">In Hestia</span>';
				return m.SWITCHED === "yes" ? `<span title="Moved ${esc(stamp(m.MOVED))}; mail checks the directory">Directory</span>` : `<span title="Moved ${esc(stamp(m.MOVED))}; mail still checks Hestia">Moved</span>`;
			};
			const sg = r.SIGNIN, pw = r.PASSWORDS;
			const signin = sg || pw ? `<div class="grid">${block("<h2>Single sign-on</h2><p>the sign-in service and passwords</p>", `<div class="body"><ul class="traps">
				<li><span class="name">Sign-in service</span><span class="what">${sg && sg.ANSWERS === "yes" ? "Keycloak answers. " + plural(Number(sg.CARRIED) || 0, "authenticator app was", "authenticator apps were") + " carried over from mail." : "Not set up on this server yet (it waits for the memory)."}</span><span class="state">${sg && sg.ANSWERS === "yes" ? pill("good", "ok", "Up") : pill("off", "off", "Not yet")}</span><span class="do"></span></li>
				<li><span class="name">Mail passwords</span><span class="what">${!pw || pw.PASSWORDS === "off" ? "Mail checks Hestia's passwords only; nothing moves into the directory." : pw.PASSWORDS === "copy" ? "Each password mail accepts is copied into the directory; mail still checks Hestia." : "Copied into the directory, and mail checks the directory for a mailbox once its password has moved."} ${pw ? plural(Number(pw.MOVED) || 0, "password has", "passwords have") + " moved, " + plural(Number(pw.SWITCHED) || 0, "mailbox checks", "mailboxes check") + " the directory." : ""}</span><span class="state">${pill(pw && pw.PASSWORDS !== "off" ? "good" : "off", pw && pw.PASSWORDS !== "off" ? "ok" : "off", pw ? ({ off: "Off", copy: "Copy", "switch": "Switch" })[pw.PASSWORDS] || esc(pw.PASSWORDS) : "Off")}</span><span class="do"></span></li>
				</ul></div>`)}</div>` : "";
			if (signin) $("#dir-plan").insertAdjacentHTML("beforebegin", signin);
			const drawPeople = () => {
				const t = $("#dir-people tbody");
				if (!t) return;
				const org = $("#dir-org").value, q = $("#dir-q").value.trim().toLowerCase();
				const shown = people.filter((p) => (!org || p.ORGANIZATION === org) && (!q || (p.EMAIL + " " + p.NAME + " " + p.SHORT + " " + p.TITLE + " " + p.DEPARTMENT).toLowerCase().includes(q)));
				t.innerHTML = shown.length ? shown.slice(0, 500).map((p) => `<tr><td>${esc(p.NAME && p.NAME !== p.EMAIL ? p.NAME : "")}${p.NAME && p.NAME !== p.EMAIL ? "<br>" : ""}<span class="note">${esc(p.EMAIL)}</span></td><td class="mono">${esc(p.SHORT)}</td><td>${esc(p.ORGANIZATION || "-")}</td><td>${esc(p.UNIT || "")}</td><td>${STATE[p.STATE] || esc(p.STATE)}</td><td>${pwCell(p.EMAIL)}</td><td>${esc(p.TITLE)}</td><td>${esc(p.DEPARTMENT)}</td><td>${esc(p.PHONE)}</td><td>${esc(p.MANAGER)}</td><td>${p.STATE === "removed" || mode !== "on" ? "" : `<button class="btn" data-edit="${esc(p.EMAIL)}">Edit</button>`}</td></tr>`).join("")
					+ (shown.length > 500 ? `<tr><td colspan="11" class="note">${plural(shown.length - 500, "more person", "more people")}: narrow the search.</td></tr>` : "")
					: `<tr><td colspan="10" class="note">Nobody matches.</td></tr>`;
				const g = $("#dir-groups tbody");
				const gs = groups.filter((x) => !org || x.ORGANIZATION === org);
				g.innerHTML = gs.length ? gs.map((x) => `<tr><td>${esc(x.NAME)}<br><span class="note mono">${esc(x.SHORT)}</span></td><td>${esc(x.ORGANIZATION)}</td><td>${esc(KIND[x.KIND] || x.KIND)}</td><td>${x.MEMBERS.length ? x.MEMBERS.map(esc).join(", ") : '<span class="note">nobody</span>'}</td></tr>`).join("")
					: `<tr><td colspan="4" class="note">No groups.</td></tr>`;
			};
			if ($("#dir-org-pick")) {
				drawOrg();
				$("#dir-org-pick").onchange = (e) => { orgPick = state.dirOrg = e.target.value; drawOrg(); };
				$("#dir-orgs").onchange = async (e) => {
					const sel = e.target.closest("[data-pick]");
					if (!sel || !sel.value) return;
					sel.disabled = true;
					if (await act({ action: "directory-role", user: orgPick, role: sel.dataset.pick, to: "add", mailbox: sel.value })) { refocus = "#dir-org-pick"; route(); } else sel.disabled = false;
				};
				$("#dir-orgs").onsubmit = async (e) => {
					const f = e.target;
					if (f.id === "dir-unit-add") {
						const name = $("#dir-unit-name").value.trim();
						if (!name) { say("Type the unit's name.", true); return; }
						if (await act({ action: "directory-unit", what: "add", user: orgPick, value: name })) route();
						return;
					}
					if (f.dataset.pickForm) {
						const v = f.querySelector("input").value.trim().toLowerCase();
						if (v && await act({ action: "directory-role", user: orgPick, role: f.dataset.pickForm, to: "add", mailbox: v })) route();
					}
				};
			}
			if ($("#dir-people")) {
				drawPeople();
				$("#dir-org").onchange = drawPeople;
				$("#dir-q").oninput = drawPeople;
			}
			/* a person's profile fields */
			const edit = (email) => {
				const p = people.find((x) => x.EMAIL === email), box = $("#dir-edit");
				if (!p) return;
				const peers = people.filter((x) => x.ORGANIZATION === p.ORGANIZATION && x.EMAIL !== p.EMAIL && x.STATE !== "removed");
				const field = (k, t, v, extra = "") => `<label><span>${t}</span><input name="${k}" value="${esc(v)}" maxlength="${k === "phone" ? 32 : 128}" autocomplete="off"${extra}></label>`;
				box.hidden = false;
				box.innerHTML = `<h3 style="margin:0 0 10px">${esc(p.NAME || p.EMAIL)} <span class="note">${esc(p.EMAIL)}</span></h3>
					<form id="dir-person" class="asset-form"><div class="asset-grid">
					${field("title", "Title", p.TITLE)}${field("department", "Department", p.DEPARTMENT)}${field("phone", "Phone", p.PHONE, ' inputmode="tel" pattern="[0-9+() .x-]{3,32}"')}
					${unitsOf(p.ORGANIZATION).length ? `<label><span>Unit</span><select name="unit"><option value="">None (the organization itself)</option>${unitsOf(p.ORGANIZATION).map((u) => `<option${u === p.UNIT ? " selected" : ""}>${esc(u)}</option>`).join("")}</select></label>` : ""}
					<label><span>Manager</span><select name="manager"><option value="">Nobody</option>${peers.map((x) => `<option value="${esc(x.EMAIL)}"${x.EMAIL === p.MANAGER ? " selected" : ""}>${esc(x.NAME && x.NAME !== x.EMAIL ? x.NAME + " (" + x.EMAIL + ")" : x.EMAIL)}</option>`).join("")}</select></label></div>
					<p class="actions"><button class="btn primary">Save</button> <button type="button" class="btn" id="dir-close">Close</button></p></form>
					<form id="dir-photo" style="margin-top:16px"><p class="note" style="margin:0 0 6px">Photo: ${p.PHOTO === "yes" ? "there is one." : "none."} A JPEG of at most 100 KB; Windows and Outlook show it.</p>
					<input type="file" name="photo" accept="image/jpeg" aria-label="Photo"> <button class="btn">Upload</button>${p.PHOTO === "yes" ? ` <button type="button" class="btn danger" id="dir-photo-off">Take it off</button>` : ""}</form>`;
				box.scrollIntoView({ block: "nearest" });
				$("#dir-close").onclick = () => { box.hidden = true; box.innerHTML = ""; };
				$("#dir-person").onsubmit = async (e) => {
					e.preventDefault();
					const f = e.currentTarget, btn = f.querySelector("button.primary");
					const was = { title: p.TITLE, department: p.DEPARTMENT, phone: p.PHONE, manager: p.MANAGER };
					const changed = Object.keys(was).filter((k) => f.elements[k].value.trim() !== (was[k] || ""));
					const unitTo = f.elements.unit ? f.elements.unit.value : p.UNIT || "";
					if (!changed.length && unitTo === (p.UNIT || "")) { say("Nothing was changed."); return; }
					btn.disabled = true;
					if (unitTo !== (p.UNIT || "") && !(await act({ action: "directory-unit", what: "put", user: p.ORGANIZATION, mailbox: p.EMAIL, value: unitTo }))) { btn.disabled = false; return; }
					for (const k of changed) {
						if (!(await act({ action: "directory-person", mailbox: p.EMAIL, what: k, value: f.elements[k].value.trim() }))) { btn.disabled = false; return; }
					}
					route();
				};
				$("#dir-photo").onsubmit = async (e) => {
					e.preventDefault();
					const file = e.currentTarget.elements.photo.files[0];
					if (!file) { say("Pick a JPEG file first.", true); return; }
					if (file.size > 100 * 1024) { say("The photo is larger than 100 KB.", true); return; }
					const fd = new FormData();
					fd.set("action", "directory-photo");
					fd.set("mailbox", p.EMAIL);
					fd.set("photo", file);
					if (await send(fd)) route();
				};
				const off = $("#dir-photo-off");
				if (off) off.onclick = async () => {
					if (!off.classList.contains("sure")) { off.classList.add("sure"); off.textContent = "Yes, take it off"; return; }
					off.disabled = true;
					if (await act({ action: "directory-photo", mailbox: p.EMAIL })) route(); else off.disabled = false;
				};
			};
			/* what a run would do */
			const showPlan = async () => {
				const area = $("#dir-plan");
				area.innerHTML = `<div class="grid">${block("<h2>What the sync would do</h2>", wait())}</div>`;
				let p;
				try { p = await get("directoryplan"); } catch (e) {
					area.innerHTML = `<div class="grid">${block("<h2>What the sync would do</h2>", `<p class="empty"><b>No plan.</b>${esc(e.message)}</p>`)}</div>`;
					return;
				}
				if (mine !== state.token) return;
				const leaving = p.ACTIONS.filter((a) => a.ACTION === "remove" || a.ACTION === "retire").length;
				const rows = p.ACTIONS.slice(0, 300).map((a) => `<tr><td>${esc(a.ACTION.replace(/_/g, " "))}</td><td class="mono">${esc(a.DN)}</td></tr>`).join("");
				area.innerHTML = `<div class="grid">${block(`<h2>What the sync would do</h2><p>nothing is changed</p>`, `<div class="body"><p style="margin:0">${plural(p.ORGANIZATIONS, "organization", "organizations")}, ${plural(p.PEOPLE, "person", "people")}, ${plural(p.GROUPS, "group", "groups")}, ${plural(p.SERVICES, "service entry", "service entries")} wanted. ${p.ACTIONS.length ? plural(p.ACTIONS.length, "change", "changes") + " would be made." : "Nothing to do: the directory is in step."}</p>
					${leaving ? `<p style="margin:10px 0 0">${pill("warn", "off", "People leave")} ${plural(leaving, "person would be", "people would be")} removed or retired. If that is many, the sync stops and waits; read the list before going past it.</p>` : ""}
					${p.CONFLICTS && p.CONFLICTS.length ? `<p style="margin:10px 0 0">${pill("bad", "ban", "Left alone")} ${esc(p.CONFLICTS.join(", "))}: the sync's mark is on more than one object, or outside its folders.</p>` : ""}</div>
					${rows ? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Step</th><th>Object</th></tr></thead><tbody>${rows}${p.ACTIONS.length > 300 ? `<tr><td colspan="2" class="note">and ${plural(p.ACTIONS.length - 300, "more", "more")}</td></tr>` : ""}</tbody></table></div></div>` : ""}`)}</div>`;
			};
			const watch = () => {
				const tick = setInterval(async () => {
					if (mine !== state.token || location.hash !== "#directory") return clearInterval(tick);
					const again = await get("directory");
					if (again.STATUS.BACKUP_RUNNING !== "yes") { clearInterval(tick); if (location.hash === "#directory") route(); }
				}, 10000);
			};
			main.onclick = async (e) => {
				const b = e.target.closest("button");
				if (!b) return;
				if (b.dataset.edit) { edit(b.dataset.edit); return; }
				if (b.dataset.unpick) {
					b.disabled = true;
					if (await act({ action: "directory-role", user: orgPick, role: b.dataset.unpick, to: "remove", mailbox: b.dataset.mailbox })) route(); else b.disabled = false;
					return;
				}
				if (b.dataset.unitDel) {
					if (!b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = "Yes, delete it"; return; }
					b.disabled = true;
					if (await act({ action: "directory-unit", what: "delete", user: orgPick, value: b.dataset.unitDel })) route(); else b.disabled = false;
					return;
				}
				if (b.id === "dir-plan-btn") { b.disabled = true; await showPlan(); b.disabled = false; return; }
				if (b.id === "dir-backup") {
					b.disabled = true;
					if (await act({ action: "directory-backup" })) { route(); watch(); } else b.disabled = false;
					return;
				}
				if (b.id === "dir-now" || b.id === "dir-force") {
					if (b.id === "dir-force" && !b.classList.contains("sure")) { b.classList.add("sure"); b.textContent = "Yes, remove them"; return; }
					b.disabled = true;
					const done = await act({ action: "directory-sync", to: b.id === "dir-force" ? "force" : "" });
					if (done) { route(); return; }
					b.disabled = false;
					/* the brake: offer to go past it, under the plan */
					if (b.id === "dir-now" && !$("#dir-force")) {
						await showPlan();
						const area = $("#dir-plan .body");
						if (area) area.insertAdjacentHTML("beforeend", `<p style="margin:12px 0 0">If the sync stopped at its brake and this list is right, <button class="btn danger" id="dir-force">Sync, removing them</button></p>`);
					}
				}
			};
			const modeSel = $("#dir-mode");
			if (modeSel) modeSel.onchange = async () => {
				const to = modeSel.value;
				if (to === "on" && !confirm("Turn the sync on? It then changes the directory by itself, within a minute of any change to an account or mailbox.")) { modeSel.value = mode; return; }
				modeSel.disabled = true;
				if (await act({ action: "directory-set", key: "SYNC", to })) route(); else { modeSel.disabled = false; modeSel.value = mode; }
			};
			const tn = $("#tn-add");
			if (tn) tn.onsubmit = async (e) => {
				e.preventDefault();
				const btn = tn.querySelector("button");
				btn.disabled = true;
				const got = await act({ action: "tunnel", what: "add", device: tn.elements.device.value, name: tn.elements.name.value.trim(), kind: tn.elements.kind.value });
				btn.disabled = false;
				if (!got) return;
				const res = got.result || {};
				if (res.CODE) {
					const line = `irm "${location.origin}/tunnel/?script=windows&code=${res.CODE}" -OutFile "$env:TEMP\\hestia-tunnel-setup.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\\hestia-tunnel-setup.ps1"`;
					$("#tn-code").innerHTML = `<p style="margin:12px 0 4px"><b>Setup code:</b> <code>${esc(res.CODE)}</code> (good for 72 hours, once)</p>
						<p class="note" style="margin:0 0 4px">On the PC, in PowerShell run as administrator:</p><pre style="white-space:pre-wrap;word-break:break-all;margin:0">${esc(line)}</pre>
						<p class="note" style="margin:8px 0 0"><button class="btn" id="tn-done">Done</button></p>`;
					$("#tn-done").onclick = () => route();
				} else route();
			};
			const tnList = $("#tn-list");
			if (tnList) tnList.onclick = async (e) => {
				const b = e.target.closest("[data-tn-remove]");
				if (!b || !confirm(`Take ${b.dataset.name}'s place in the tunnel away? It can't reach the domain controller after.`)) return;
				b.disabled = true;
				if (await act({ action: "tunnel", what: "remove", device: b.dataset.tnRemove })) route(); else b.disabled = false;
			};
			const setList = $("#dir-set");
			if (setList) setList.onchange = async (e) => {
				const el = e.target.closest("[data-key]");
				if (!el) return;
				el.disabled = true;
				const ok = await act({ action: "directory-set", key: el.dataset.key, to: el.value.trim().toLowerCase() });
				refocus = `#dir-${el.dataset.key}`;
				if (ok) route(); else el.disabled = false;
			};
			if (s.BACKUP_RUNNING === "yes") watch();
		},
		async response() {
			const mine = state.token;
			main.innerHTML = block("<h2>Automatic response</h2>", wait());
			const r = await get("response");
			if (mine !== state.token) return;
			const on = r.ON === "yes";
			const help = {
				device: "Set off when an enrolled device fails a rule where the device policy says block (after its grace days), or is marked lost. A rooted phone counts only where rooted devices are not allowed below.",
				signin: "Set off by a panel sign-in that worked from an address that attacked this server before, or after impossible travel from the sign-in before it.",
				attacker: "Set off when an address that was just caught attacking (CrowdSec, a decoy, a trap) holds an open panel session or mail connection. Only that address's sessions are ended, and a mailbox it was signed in to is signed out and asked for a new password (that mailbox alone).",
			};
			const actions = r.ACTIONS.map((a) => a.ACTION);
			const word = Object.fromEntries(r.ACTIONS.map((a) => [a.ACTION, a.NAME]));
			const rules = `<ul class="traps" id="rs-rules">${r.RULES.map((x) => `<li><span class="name">${esc(x.NAME)}</span>
				<span class="what">${help[x.TRIGGER]}</span>
				<span class="state">${x.ACTION === "off" ? pill("off", "off", "Off") : x.ACTION === "note" ? pill("warn", "ok", "Tell only") : pill("good", "ok", word[x.ACTION])}</span>
				<span class="do"><label class="sr" for="rs-${x.TRIGGER}">What to do</label><select id="rs-${x.TRIGGER}" data-trigger="${x.TRIGGER}">${actions.map((a) => `<option value="${a}"${a === x.ACTION ? " selected" : ""}>${esc(word[a])}</option>`).join("")}</select></span></li>`).join("")}</ul>
				<p class="note" style="margin-top:10px"><b>End sessions</b> signs the account out of the panel and drops its mail connections; a mail app that has the password connects again. <b>Hold mail</b> also suspends the account's mail accounts until you release the incident below. Administrator accounts are never held or locked out: for them a device or sign-in is told only.</p>`;
			const ro = r.ROOTED;
			const cell = (g, o, v) => `<td><button class="btn${v === "yes" ? "" : " danger"}" data-where="${g}:${o}" data-to="${v === "yes" ? "no" : "yes"}" title="${v === "yes" ? "Allowed: click to refuse" : "Refused: click to allow"}">${v === "yes" ? "Allowed" : "Not allowed"}</button></td>`;
			const rooted = !ro ? `<p class="empty"><b>Devices aren't set up.</b>The Devices section isn't on this server.</p>`
				: `<div class="body flush"><div class="scroll"><table id="rs-root"><thead><tr><th>Kind of device</th><th>Your own</th><th>Handed out</th><th>Personal</th></tr></thead><tbody>${Object.entries(ro.GROUPS).map(([g, v]) => `<tr><td>${esc(v.NAME)}</td>${cell(g, "own", v.own)}${cell(g, "cope", v.cope)}${cell(g, "byod", v.byod)}</tr>`).join("")}</tbody></table></div>
				<p class="note" style="margin:10px 0">An allowed rooted or jailbroken device never sets the response off and is not refused at the panel. ${ro.EXCEPTIONS.length ? "Allowed one by one: " + ro.EXCEPTIONS.map((e) => esc(e.NAME) + " (" + esc(e.USER) + ")").join(", ") + "." : "To allow just one device, open it under Devices and allow it there."}</p>
				<p style="margin:0 0 14px"><button class="btn" data-where="all:all" data-to="yes">Allow everywhere</button> <button class="btn danger" data-where="all:all" data-to="no">Refuse everywhere</button></p></div>`;
			const inc = r.INCIDENTS;
			const state_ = (i) => i.STATE === "released" ? pill("off", "ok", "Released") : i.HELD.length ? pill("bad", "ban", "Mail held") : pill("warn", "ok", "Open");
			const list = inc.length ? `<div class="body flush"><div class="scroll"><table id="rs-inc"><thead><tr><th>When</th><th>What</th><th>Account</th><th>Done</th><th>State</th><th></th></tr></thead><tbody>${inc.map((i) => `<tr><td class="when">${esc(stamp(i.TS))}</td><td>${esc(i.WHAT)}</td><td>${esc(i.USER || "-")}</td><td>${esc(i.DONE.join("; ") || word[i.ACTION] || i.ACTION)}</td><td>${state_(i)}${i.STATE === "open" && i.HELD.length > 1 ? `<ul class="plain-list" style="list-style:none;padding:0;margin:8px 0 0">${i.HELD.map((m) => `<li style="margin:4px 0;white-space:nowrap"><span class="note">${esc(m)}</span> <button class="btn" data-release-one="${i.ID}" data-box="${esc(m)}" aria-label="Release ${esc(m)} only">Release</button></li>`).join("")}</ul>` : ""}</td><td>${i.STATE === "open" ? `<button class="btn" data-release="${i.ID}">${i.HELD.length > 1 ? "Release all" : i.HELD.length ? "Release mail" : "Close"}</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>Nothing yet.</b>What the response does shows here.</p>`;
			main.innerHTML = `<p class="lede">When a device, a sign-in or an attacker looks risky, access is taken away by itself instead of only being reported. It looks every 5 minutes${r.LAST ? ", last at " + esc(stamp(r.LAST)) : ""}.</p>
				<div class="grid">${block(`<h2>Automatic response</h2><span class="end">${onOff(on, "Automatic response", `id="rs-on" data-to="${on ? "no" : "yes"}"`)}</span>`, `<div class="body">${rules}</div>`)}</div>
				<div class="grid">${block(`<h2>Rooted or jailbroken devices</h2><p>kept in the device policy</p>`, rooted)}</div>
				<div class="grid">${block(`<h2>Incidents</h2><p>${plural(inc.length, "incident", "incidents")}, newest first</p>`, list)}</div>`;
			$("#rs-on").onclick = async (e) => {
				const b = e.currentTarget;
				if (b.dataset.to === "no" && !b.classList.contains("sure")) {
					b.classList.add("sure");
					b.textContent = "Yes, turn it off";
					return;
				}
				b.disabled = true;
				if (await act({ action: "response-set", key: "on", to: b.dataset.to })) route();
				else b.disabled = false;
			};
			$("#rs-rules").onchange = async (e) => {
				const sel = e.target.closest("[data-trigger]");
				if (!sel) return;
				sel.disabled = true;
				await act({ action: "response-set", key: sel.dataset.trigger, to: sel.value });
				refocus = `#rs-${sel.dataset.trigger}`;
				route();
			};
			main.onclick = async (e) => {
				const one = e.target.closest("[data-release-one]");
				if (one) {
					if (!one.classList.contains("sure")) { one.classList.add("sure"); one.textContent = "Yes, release it"; return; }
					one.disabled = true;
					if (await act({ action: "response-release-one", id: one.dataset.releaseOne, mailbox: one.dataset.box })) route(); else one.disabled = false;
					return;
				}
				const b = e.target.closest("[data-where],[data-release]");
				if (!b) return;
				if (!b.classList.contains("sure") && (b.dataset.release !== undefined || b.dataset.where === "all:all")) {
					b.classList.add("sure");
					b.textContent = b.dataset.release !== undefined ? "Yes, release" : "Yes, change all";
					return;
				}
				b.disabled = true;
				const ok = b.dataset.release !== undefined ? await act({ action: "response-release", id: b.dataset.release })
					: await act({ action: "response-rooted", where: b.dataset.where, to: b.dataset.to });
				if (ok) route();
				else b.disabled = false;
			};
		},
	};

	/* ---- blocks from a user's own websites (v-add-web-domains-block) ---- */
	function attackersBlock(list, blocked, banned) {
		list = Array.isArray(list) ? list : [];
		const cell = (r) => (blocked && blocked.has(r.IP) ? pill("bad", "ban", "Blocked from your websites")
			: (banned && banned[r.IP] !== undefined ? pill("warn", "ban", "Banned by the server") + " " : "") + (can("bans_own") ? `<button class="btn" data-block="${esc(r.IP)}">Block</button>` : ""));
		return `<div class="grid">${block(`<h2>Who attacked your websites</h2><p>${period()}, most alerts first</p>`,
			`<div class="body flush">${rows([["Address"], ["Alerts", 1], ["Attacks"], ["Websites"], ["Last"], [""]], list.map((r) => `<td>${who(r)}</td><td class="num">${num(r.ALERTS)}</td><td>${esc(attacks(r.ATTACKS))}</td><td>${esc((r.SITES || []).join(", "))}</td><td class="when">${esc(day(r.LAST))}</td><td>${cell(r)}</td>`), 10)}</div>`)}</div>`;
	}
	/* ---- one browser kept from an account's websites, its sign-in or both (v-add-user-browser-block) ---- */
	const keptFrom = (b) => (b.SITES && b.SIGNIN ? "Websites and sign-in" : b.SITES ? "Websites" : "Sign-in");
	function browserBlockTable(list, withUser) {
		return `<div class="body flush"><div class="scroll"><table><thead><tr>${withUser ? "<th>Account</th>" : "<th>Browser</th>"}<th>Kept from</th><th>Note</th><th>Since</th><th>Ends</th><th></th></tr></thead><tbody>${list.map((b) => `<tr><td>${withUser ? esc(b.USER) : `<a href="#visitors/${encodeURIComponent(b.VISITOR)}">${esc(b.LABEL || b.VISITOR.slice(0, 8))}</a>${b.IP ? `<span class="sub">last at ${ipLink(b.IP)}</span>` : ""}`}</td><td>${keptFrom(b)}</td><td>${esc(b.NOTE)}</td><td class="when">${esc(stamp(b.ADDED))}</td><td class="when">${b.UNTIL ? esc(stamp(b.UNTIL)) : "never (for good)"}</td><td><button class="btn" data-bb-lift="${esc(b.VISITOR)}" data-user="${esc(b.USER)}">Lift</button></td></tr>`).join("")}</tbody></table></div></div>`;
	}
	function browserBlockForm(d, v, vi) {
		if (!d.BROWSERS || !d.BROWSERS.USERS) return "";
		const users = Object.keys(d.BROWSERS.USERS), now = d.BROWSERS.BLOCKS.filter((b) => b.VISITOR === v.VISITOR);
		if (v.VISITOR === d.HERE) return `<div class="grid">${block("<h2>Block this browser</h2>", `<div class="body"><p class="note">This is the browser you're using now, so it can't be blocked from here.</p></div>`)}</div>`;
		/* the account this is most likely about: the one it signed in to, else the owner of a website it visited */
		const hosts = new Set(v.EVENTS.map((e) => e.HOST));
		const likely = users.includes(v.USER) ? v.USER : users.find((u) => d.BROWSERS.USERS[u].some((s) => hosts.has(s) || hosts.has("www." + s))) || users[0];
		return `<div class="grid">${block(`<h2>Block this browser</h2><p>wherever it connects from</p>`, `${now.length ? browserBlockTable(now, true) : ""}<div class="body"><form class="field" data-bb-add="${esc(v.VISITOR)}">
			${users.length > 1 ? `<label class="sr" for="bb-user-${vi}">Account</label><select id="bb-user-${vi}" name="user">${users.map((u) => `<option value="${esc(u)}"${u === likely ? " selected" : ""}>${esc(u)}</option>`).join("")}</select>` : `<input type="hidden" name="user" value="${esc(users[0] || "")}">`}
			<label class="sr" for="bb-where-${vi}">Kept from</label><select id="bb-where-${vi}" name="where"><option value="both">Websites and sign-in</option><option value="sites">Websites only</option><option value="signin">Sign-in only</option></select>
			<label class="sr" for="bb-for-${vi}">How long</label><select id="bb-for-${vi}" name="for"><option value="7d">7 days</option><option value="30d" selected>30 days</option><option value="90d">90 days</option><option value="for good">For good</option></select>
			<label class="sr" for="bb-note-${vi}">Note</label><input id="bb-note-${vi}" name="note" class="text" placeholder="Note (optional)" maxlength="60" autocomplete="off"><button class="btn danger">Block</button></form>
			<p class="note" style="margin-top:10px">Only this browser is turned away, from the ${users.length > 1 ? "chosen account's" : "account's"} websites, panel sign-in or both. If it clears its cookies it's recognized again on the same network or in the same city. A different browser or device isn't affected.</p></div>`)}</div>`;
	}
	function browserBlockActions() {
		document.querySelectorAll("[data-bb-add]").forEach((form) => {
			form.onsubmit = async (e) => {
				e.preventDefault();
				const b = form.querySelector("button"), f = Object.fromEntries(new FormData(form));
				b.disabled = true;
				const ok = await act({ action: "browser-block", visitor: form.dataset.bbAdd, ...f });
				b.disabled = false;
				if (ok) route();
			};
		});
		document.querySelectorAll("[data-bb-lift]").forEach((b) => {
			b.onclick = async (e) => {
				e.stopPropagation();
				b.disabled = true;
				if (await act({ action: "browser-unblock", visitor: b.dataset.bbLift, user: b.dataset.user })) route(); else b.disabled = false;
			};
		});
	}
	function siteBlocks(s) {
		const blocked = new Set(s.BLOCKS.map((b) => b.IP));
		const ends = (b) => (b.UNTIL ? stamp(b.UNTIL) : "never (for good)");
		return `<p class="lede">Keep an address away from <b>your websites</b>${s.SITES.length ? ` (${esc(s.SITES.join(", "))})` : ""}. Each of them turns it away, and so will websites you add later. Mail, the rest of the server and other accounts' websites aren't affected.</p>
			<div class="grid">${block(`<h2>Block an address</h2><p>an address, or a range up to /24</p>`, `<div class="body"><form class="field" id="sb-add"><label class="sr" for="sb-ip">Address</label><input id="sb-ip" placeholder="203.0.113.9" autocomplete="off" spellcheck="false" required><label class="sr" for="sb-for">How long</label><select id="sb-for"><option value="7d">7 days</option><option value="30d" selected>30 days</option><option value="90d">90 days</option><option value="for good">For good</option></select><label class="sr" for="sb-note">Note</label><input id="sb-note" class="text" placeholder="Note (optional)" maxlength="60" autocomplete="off"><button class="btn danger">Block</button></form><p class="note" style="margin-top:10px">Addresses you or other accounts sign in from, and addresses on the allowlist, can't be blocked.</p></div>`)}</div>
			<div class="grid">${block(`<h2>Blocked from your websites</h2><p>${plural(s.BLOCKS.length, "address", "addresses")}</p>`, s.BLOCKS.length
				? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Address</th><th>Note</th><th>Since</th><th>Ends</th><th></th></tr></thead><tbody>${s.BLOCKS.map((b) => `<tr><td class="mono">${esc(b.IP)}</td><td>${esc(b.NOTE)}</td><td class="when">${esc(stamp(b.ADDED))}</td><td class="when">${esc(ends(b))}</td><td><button class="btn" data-unblock="${esc(b.IP)}">Lift</button></td></tr>`).join("")}</tbody></table></div></div>`
				: `<p class="empty"><b>None.</b>Block an address above, or pick one from the attackers below.</p>`)}</div>
			${(s.BROWSERS || []).length ? `<div class="grid">${block(`<h2>Blocked browsers</h2><p>${plural(s.BROWSERS.length, "browser", "browsers")}, wherever they connect from</p>`, browserBlockTable(s.BROWSERS, false))}</div>` : ""}
			${attackersBlock(s.ATTACKERS, blocked, s.BANNED)}`;
	}
	function siteActions() {
		browserBlockActions();
		const form = $("#sb-add");
		if (form) form.onsubmit = async (e) => {
			e.preventDefault();
			const b = form.querySelector("button");
			b.disabled = true;
			const ok = await act({ action: "site-block", ip: $("#sb-ip").value.trim(), for: $("#sb-for").value, note: $("#sb-note").value.trim() });
			b.disabled = false;
			if (ok) { refocus = "#sb-ip"; route(); }
		};
		main.onclick = async (e) => {
			const b = e.target.closest("[data-block],[data-unblock]");
			if (!b) return;
			const lift = b.dataset.unblock !== undefined;
			const how = ($("#sb-for") || {}).value || "30d";
			if (!b.classList.contains("sure")) {
				const was = b.textContent;
				b.classList.add("sure", "danger");
				b.textContent = lift ? "Yes, lift it" : how === "for good" ? "Yes, block for good" : `Yes, block for ${how.replace("d", " days")}`;
				setTimeout(() => { if (b.isConnected) { b.classList.remove("sure", "danger"); b.textContent = was; } }, 5000);
				return;
			}
			b.disabled = true;
			const ok = await act(lift ? { action: "site-unblock", ip: b.dataset.unblock } : { action: "site-block", ip: b.dataset.block, for: how, note: b.dataset.note || "attacked my website" });
			if (ok) route(); else b.disabled = false;
		};
	}

	/* ---- frame ---- */
	/* the Devices view's computers: those registered with the computer check (v-add-user-device) */
	// browsers that skip the code at sign-in (v-list-footprint-trust), each account's together
	function trustedBrowsers(td, when) {
		const by = {};
		for (const r of td.ROWS) (by[r.USER] = by[r.USER] || []).push(r);
		const users = Object.keys(by).sort((a, b) => (a === td.ME ? -1 : b === td.ME ? 1 : a.localeCompare(b)));
		const row = (r) => `<tr><td><b>${esc(r.LABEL || "Browser")}</b>${r.ID === td.HERE ? `<span class="sub">this browser</span>` : ""}${r.PLACE ? `<span class="sub">trusted in ${esc(r.PLACE)}</span>` : ""}</td>
			<td class="when">${when(r.CREATED)}</td>
			<td class="when">${r.USES ? when(r.LAST_USED) : "not yet"}${r.USES && r.IP ? `<span class="sub">${ipLink(r.IP)}</span>` : ""}${r.USES ? `<span class="sub">${plural(r.USES, "sign-in", "sign-ins")} without a code</span>` : ""}</td>
			<td class="when">${r.ACTIVE === "yes" ? when(r.EXPIRES) : pill("off", "ok", "Ended")}</td>
			<td><span class="actions"><button class="btn" data-td-drop="${esc(r.ID)}" data-user="${esc(r.USER)}">Stop trusting</button></span></td></tr>`;
		const table = (u) => `<div class="body flush"><div class="scroll"><table><thead><tr><th>Browser</th><th>Trusted</th><th>Last sign-in without a code</th><th>Until</th><th></th></tr></thead><tbody>${by[u].map(row).join("")}</tbody></table></div></div>
			${by[u].length > 1 ? `<div class="body"><button class="btn" data-td-drop="all" data-user="${esc(u)}">Stop trusting all</button></div>` : ""}`;
		return `<h2 class="part">Browsers that skip the code</h2><p class="lede">Ticking <b>Trust this device</b> on the code page at sign-in puts the browser here. It then signs in with the password alone, but only while the sign-in looks as usual: the same browser, a country the account knows, no impossible travel, no VPN or hosting network, no address in the security history and no run of wrong passwords. Anything else asks for the code again, and the code page says why.</p>
			${users.length ? users.map((u) => `<div class="grid">${block(`<h2>${u === td.ME ? esc(u) : uLink(u)}</h2><p>${plural(by[u].length, "trusted browser", "trusted browsers")}</p>`, table(u))}</div>`).join("")
				: `<div class="grid">${block("<h2>None yet</h2>", `<p class="empty"><b>No browser skips the code.</b>Tick Trust this device on the code page the next time you sign in.</p>`)}</div>`}`;
	}

	function computers(pcs, when) {
		const users = pcs.USERS.map((u) => u.USER);
		const adapter = (a) => `<span class="sub"><span class="mono">${esc(a.MAC)}</span> ${esc(a.KIND || a.NAME)}${a.RANDOM === "yes" ? ", locally assigned (may be random)" : ""}${a.CURRENT ? `, now using <span class="mono">${esc(a.CURRENT)}</span>` : ""}</span>`;
		const row = (u, c) => `<tr><td><b>${esc(c.HOST || c.ID)}</b><span class="sub">${esc([c.MAKER, c.MODEL].filter(Boolean).join(" "))}</span><span class="sub">${esc(c.OS)}</span></td>
			<td>${c.SERIAL ? `<span class="mono">${esc(c.SERIAL)}</span>` : `<span class="sub">not read</span>`}</td>
			<td>${(c.ADAPTERS || []).map(adapter).join("") || `<span class="sub">none</span>`}</td>
			<td>${(c.VISITORS || []).map((x) => `<span class="sub"><a class="mono" href="#visitors/${encodeURIComponent(x.VISITOR)}">${esc(x.VISITOR.slice(0, 8))}</a> ${esc(x.HOW)}</span>`).join("") || `<span class="sub">none yet: run the check from a computer this account signs in on</span>`}</td>
			<td class="when">${when(c.LAST_CHECK)}<span class="sub">${c.SCHEDULED === "yes" ? "checks itself daily" : "checked by hand"}</span>${c.LAST_IP ? `<span class="sub">${ipLink(c.LAST_IP)}</span>` : ""}<span class="sub">${plural(c.CHECKS || 0, "check", "checks")}, since ${when(c.CREATED)}</span>${(c.CHANGES || []).slice(-3).map((x) => `<span class="sub vi-change">${esc(stamp(x.TS))}: ${esc(x.WHAT)}</span>`).join("")}</td>
			<td><button class="btn" data-pc-drop="${esc(c.ID)}" data-user="${esc(u.USER)}">Remove</button></td></tr>`;
		const has = pcs.USERS.filter((u) => u.DEVICES.length);
		return `<div class="grid">${block(`<h2>Register a computer</h2><p>its hardware addresses and serial number, with the owner's consent</p>`,
			`<div class="body"><p class="note" style="margin-bottom:10px">A browser can't read a computer's MAC addresses or serial number. The computer check is a short script run on the computer itself: it shows what it read and asks before sending. It keeps nothing running unless its owner lets it check in by itself once a day. From a computer that belongs to the organization it also sends the names and versions of its programs and browser extensions, and the names and serial numbers of the USB drives, phones and cameras that were plugged in, never from a personal one.</p>
			<form class="field" id="pc-code"><label class="sr" for="pc-user">Account</label><select id="pc-user">${users.map((u) => `<option${u === pcs.ME ? " selected" : ""}>${esc(u)}</option>`).join("")}</select><button class="btn primary">Make a code</button></form><div id="pc-howto" class="howto"></div></div>`)}</div>
			${has.length ? has.map((u) => `<div class="grid">${block(`<h2>${u.USER === pcs.ME ? esc(u.USER) : uLink(u.USER)}</h2><p>${plural(u.DEVICES.length, "registered computer", "registered computers")}</p>`,
				`<div class="body flush"><div class="scroll"><table><thead><tr><th>Computer</th><th>Serial number</th><th>Network adapters</th><th>Browsers on it</th><th>Last check</th><th></th></tr></thead><tbody>${u.DEVICES.map((c) => row(u, c)).join("")}</tbody></table></div></div>`)}</div>`).join("")
				: `<div class="grid">${block("<h2>Registered computers</h2>", `<p class="empty"><b>None yet.</b>Make a code above and run the check on a computer.</p>`)}</div>`}`;
	}

	const TITLES = { paths: "Attack paths", risk: "Risk score", logs: "Server logs", graph: "Connections", websitecheck: "Website check", vulnerabilities: "Vulnerabilities", outside: "Outside view", sandbox: "Malware sandbox", triage: "AI triage", connectors: "Connectors", boards: "My dashboards", cloud: "Cloud and containers", overview: "Overview", time: "Over time", sources: "Where attacks come from", usmap: "US metro map", visitors: "Visitors", visitormap: "Visitor map", mydomains: "Your domains", profile: "Profile", sites: "Websites", address: "Look up an address", patterns: "Patterns", bans: "Bans", codes: "Reference codes", allowlist: "Allowlist", devices: "Trusted devices", blocklists: "Blocklists", cloudflare: "Cloudflare", status: "Status", traps: "Traps", response: "Response", restore: "Restore tests", events: "Sign-ins and events", mfa: "Authenticators", holds: "Held sign-ins", mailbox: "A mailbox", access: "Who can see what", mdm: "Devices", directory: "Directory", connected: "Connected sites", mailrules: "Mail rules", lookalikes: "Look-alike domains", trapcatches: "Trap catches" };
	/* views that show what is there now, not a period */
	const NOW = ["address", "codes", "bans", "allowlist", "devices", "profile", "mydomains", "blocklists", "cloudflare", "status", "access", "mdm", "response", "restore", "events", "mfa", "holds", "mailbox", "directory", "connected", "mailrules", "lookalikes", "outside", "sandbox", "vulnerabilities", "websitecheck", "graph", "risk", "paths", "logs", "trapcatches", "boards", "connectors", "triage", "cloud"];
	let redraw = null;
	/* set before a view is drawn again in place: what to hand the keyboard focus back to */
	let refocus = "";
	/* the menu's headings: the ones opened by hand stay open on the next visit; the heading over
	   the section being read opens by itself */
	const cats = [...document.querySelectorAll(".nav [data-cat]")];
	let opened = [], shown = "";
	try { opened = (localStorage.getItem("hcpSecMenu") || "").split(","); } catch (e) { /* private mode */ }
	const unfold = (b, on) => b.setAttribute("aria-expanded", String(on));
	/* wide screens: the menu is a slim bar. Pointing at one of its headings (or pressing it) rolls a panel
	   down from the page's head, with every page there is in a column under its heading; pressed, it stays
	   until it is pressed again, Escape, or a press anywhere else. */
	const wide = matchMedia("(min-width: 821px)"), pages = document.createElement("div"), mark = document.createElement("i");
	pages.className = "pages";
	pages.id = "pages";
	pages.inert = true;
	mark.className = "at";
	/* the parts of Devices people go to by themselves */
	const PARTS = { mdm: [["enrol", "Enroll a device"], ["software", "Software"], ["policy", "Policy"]].concat(USER_MODE ? [] : [["control", "Firewall & USB"], ["updates", "Updates"], ["admin", "Admin rights"], ["antivirus", "Antivirus"]], [["map", "Map"], ["report", "Report"], ["activity", "Activity"]]) };
	pages.innerHTML = `<div class="cols" style="--n:${cats.length}"><i class="beam" aria-hidden="true"></i>${cats.map((b, i) => `<section data-col="${b.dataset.cat}" style="--i:${i}" aria-labelledby="col-${b.dataset.cat}"><h2 id="col-${b.dataset.cat}">${b.querySelector(".full").innerHTML}</h2><ul>${[...b.nextElementSibling.querySelectorAll("a")].map((a) => [[a.dataset.view, a.textContent]].concat((PARTS[a.dataset.view] || []).map(([k, t]) => [a.dataset.view + "/" + k, t])).map(([to, t]) => `<li><a href="#${to}">${esc(t)}</a></li>`).join("")).join("")}</ul></section>`).join("")}</div>`;
	let openCat = null, held = false, soon = 0;
	const column = (b) => pages.querySelector(`[data-col="${b.dataset.cat}"]`);
	const place = () => {
		pages.style.setProperty("--bar", Math.round($(".bar").getBoundingClientRect().bottom) + "px");
		if (!openCat) return;
		const c = column(openCat);
		pages.style.setProperty("--x", c.offsetLeft + "px");
		pages.style.setProperty("--w", c.offsetWidth + "px");
		mark.style.setProperty("--y", openCat.getBoundingClientRect().top - $(".rail").getBoundingClientRect().top + $(".rail").scrollTop + "px");
		mark.style.setProperty("--h", openCat.offsetHeight + "px");
	};
	const showPages = (b, hold, focus) => {
		clearTimeout(soon);
		const fresh = !openCat;
		held = held || !!hold;
		openCat = b;
		cats.forEach((x) => unfold(x, x === b));
		pages.querySelectorAll("[data-col]").forEach((c) => c.classList.toggle("lit", c === column(b)));
		/* opening: the light is there already; going on to another heading: it slides over */
		if (fresh) { pages.classList.add("still"); mark.classList.add("still"); }
		place();
		if (fresh) { pages.offsetWidth; pages.classList.remove("still"); mark.classList.remove("still"); }
		pages.inert = false;
		pages.classList.add("open");
		mark.classList.add("on");
		if (focus) (column(b).querySelector('[aria-current="page"]') || column(b).querySelector("a")).focus({ preventScroll: true });
	};
	const hidePages = (back) => {
		clearTimeout(soon);
		if (!openCat) return;
		const b = openCat;
		openCat = null;
		held = false;
		unfold(b, false);
		if (back) b.focus();
		pages.inert = true;
		pages.classList.remove("open");
		mark.classList.remove("on");
	};
	if (cats.length) {
		$(".rail").after(pages);
		$(".rail").append(mark);
		$(".rail").addEventListener("pointerover", (e) => {
			if (e.pointerType !== "mouse" || !wide.matches) return;
			const b = e.target.closest("[data-cat]");
			clearTimeout(soon);
			if (b && b !== openCat) soon = setTimeout(() => showPages(b), openCat ? 60 : 110);
			else if (!b && openCat && !held) soon = setTimeout(hidePages, 260);
		});
		[$(".rail"), pages].forEach((el) => el.addEventListener("pointerleave", (e) => {
			if (e.pointerType !== "mouse") return;
			clearTimeout(soon);
			if (openCat && !held) soon = setTimeout(hidePages, 260);
		}));
		pages.addEventListener("pointerenter", () => clearTimeout(soon));
		pages.addEventListener("click", (e) => { if (e.target.closest("a")) hidePages(); });
		pages.addEventListener("focusout", (e) => { if (e.relatedTarget && !pages.contains(e.relatedTarget) && !e.relatedTarget.closest(".rail")) hidePages(); });
		pages.addEventListener("keydown", (e) => {
			const a = e.target.closest("a"), step = { ArrowDown: [0, 1], ArrowUp: [0, -1], ArrowRight: [1, 0], ArrowLeft: [-1, 0] }[e.key];
			if (!a || !step) return;
			e.preventDefault();
			const c = a.closest("[data-col]"), i = cats.findIndex((b) => column(b) === c), to = cats[(i + step[0] + cats.length) % cats.length], links = [...column(to).querySelectorAll("a")], at = [...c.querySelectorAll("a")].indexOf(a);
			if (step[0]) showPages(to);
			links[step[0] ? Math.min(at, links.length - 1) : (at + step[1] + links.length) % links.length].focus();
		});
		document.addEventListener("keydown", (e) => { if (e.key === "Escape" && openCat) { e.stopPropagation(); hidePages(true); } }, true);
		document.addEventListener("pointerdown", (e) => { if (openCat && !e.target.closest(".rail, .pages")) hidePages(); });
		addEventListener("resize", place);
	}
	/* narrow: each heading opens and closes its own list, and the ones opened by hand are remembered */
	const folds = () => {
		hidePages();
		const over = ($('.nav a[aria-current="page"]') || document.body).closest(".cat");
		cats.forEach((b) => {
			b.setAttribute("aria-controls", wide.matches ? "pages" : "nav-" + b.dataset.cat);
			unfold(b, !wide.matches && (opened.includes(b.dataset.cat) || (!!over && over.contains(b))));
		});
	};
	wide.addEventListener("change", folds);
	folds();
	cats.forEach((b) => {
		b.onclick = (e) => {
			if (wide.matches) {
				if (openCat === b && held) hidePages();
				else showPages(b, true, e.detail === 0);
				return;
			}
			const on = b.getAttribute("aria-expanded") !== "true";
			unfold(b, on);
			opened = opened.filter((k) => k && k !== b.dataset.cat).concat(on ? b.dataset.cat : []);
			try { localStorage.setItem("hcpSecMenu", opened.join(",")); } catch (e) { /* private mode */ }
		};
	});
	/* narrow screens: the menu lies behind its button */
	const rail = $(".rail"), menu = $("#menu");
	const openMenu = (on) => {
		rail.classList.toggle("open", on);
		menu.setAttribute("aria-expanded", String(on));
		menu.lastElementChild.textContent = on ? "Close" : "Menu";
		document.documentElement.style.overflow = on ? "hidden" : "";
	};
	menu.onclick = () => openMenu(!rail.classList.contains("open"));
	rail.addEventListener("keydown", (e) => { if (e.key === "Escape" && rail.classList.contains("open")) { openMenu(false); menu.focus(); } });
	/* (the section that is open already: nothing to go to, only the menu to put away) */
	rail.addEventListener("click", (e) => { if (e.target.closest(".nav a, .brand")) { openMenu(false); hidePages(); } });
	matchMedia("(max-width: 820px)").addEventListener("change", () => openMenu(false));
	/* an administrator's own start page (a custom dashboard), asked once when the dashboard is opened without a page named */
	let START = "", startAsked = USER_MODE || !ALLOWED.includes("boards");
	async function route(e) {
		if (!location.hash && !startAsked) {
			startAsked = true;
			try { const st = await get("board-start"); if (st && /^[0-9a-f]{8}$/.test(st.START || "")) START = "boards/" + st.START; } catch (x) { /* the overview then */ }
		}
		let [name, ...rest] = (location.hash.slice(1) || START || HOME).split("/");
		/* the devices are in the profile now */
		if (name === "devices") name = "profile";
		/* (a mailbox's panel has no entry of its own in the menu: it is opened from a mailbox's name) */
		const view = views[name] && (ALLOWED.includes(name) || (name === "mailbox" && can("mailbox_act"))) ? name : HOME, arg = decodeURIComponent(rest.join("/") || "");
		const mine = ++state.token;
		live.stop();        // (a page that is live asks for it again as it is drawn)
		nowDraw = null;
		redraw = null;
		main.onclick = main.onchange = main.onsubmit = null;
		hideTip();
		title.textContent = TITLES[view];
		document.title = `${TITLES[view]} · ${document.body.dataset.name || "Security"} · ${document.body.dataset.host}`;
		document.querySelectorAll(".nav a").forEach((a) => (a.dataset.view === view ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
		const cur = $('.nav a[aria-current="page"]');
		if (cur && shown !== view) {
			/* the others opened by themselves close again */
			folds();
		}
		const here = location.hash.slice(1).split("/").slice(0, 2).join("/");
		const links = [...pages.querySelectorAll("a")], exact = links.find((a) => a.hash === "#" + here) || links.find((a) => a.hash === "#" + view);
		links.forEach((a) => (a === exact ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
		shown = view;
		document.querySelector(".range").hidden = NOW.includes(view);
		$("#lookup").hidden = view === "address" || !can("history");
		const back = refocus;
		refocus = "";
		main.setAttribute("aria-busy", "true");
		/* another view was opened: reading and tabbing go on from its top */
		if (e && !back) main.focus({ preventScroll: true });
		try {
			await views[view](arg);
		} catch (err) {
			if (mine === state.token) main.innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`;
		}
		if (mine !== state.token) return;
		main.removeAttribute("aria-busy");
		/* live (v-change-sys-live): these pages are drawn again when there is news of what they show.
		   Devices: only its lists by themselves; a device's own page, the enroll page and the rest offer it */
		if (LIVE_PAGES[view]) {
			const auto = view !== "mdm" || ["", "activity"].includes(arg.split("/")[0]);
			liveRedraw(LIVE_PAGES[view], mine, () => views[view](arg), auto);
		}
		/* drawing the view again removed the control that was used: give the focus to the one in its place, unless it has moved on */
		const now = document.activeElement;
		if (back && (!now || now === document.body || main.contains(now))) ($(back) || main).focus({ preventScroll: true });
	}
	function ranges() {
		document.querySelectorAll(".range button").forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.days === state.days)));
	}
	document.querySelector(".range").onclick = (e) => {
		const b = e.target.closest("[data-days]");
		if (!b) return;
		state.days = +b.dataset.days;
		try { localStorage.setItem("hcpSecDays", state.days); } catch (err) { /* private mode */ }
		ranges();
		route();
	};
	$("#lookup").onsubmit = (e) => {
		e.preventDefault();
		const v = $("#lookup-ip").value.trim();
		if (v) { location.hash = "#address/" + encodeURIComponent(v); $("#lookup-ip").value = ""; }
	};
	$("#theme").onclick = () => {
		const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
		document.documentElement.dataset.theme = dark ? "light" : "dark";
		try { localStorage.setItem("hcpSecTheme", document.documentElement.dataset.theme); } catch (err) { /* private mode */ }
	};
	/* no choice saved: keep following the system when it changes between light and dark */
	matchMedia("(prefers-color-scheme: dark)").addEventListener("change", (e) => {
		let saved = null;
		try { saved = localStorage.getItem("hcpSecTheme"); } catch (err) { /* private mode */ }
		if (saved !== "light" && saved !== "dark") document.documentElement.dataset.theme = e.matches ? "dark" : "light";
	});
	let resizing;
	addEventListener("resize", () => { clearTimeout(resizing); resizing = setTimeout(() => redraw && redraw(), 120); });
	main.addEventListener("click", (e) => {
		const b = e.target.closest(".itab-bar > [role=tab]");
		if (b) showItemTab(b, false);
	});
	main.addEventListener("keydown", (e) => {
		const b = e.target.closest(".itab-bar > [role=tab]");
		if (!b || !["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
		const all = [...b.parentElement.children], i = all.indexOf(b);
		const to = e.key === "Home" ? 0 : e.key === "End" ? all.length - 1 : (i + (e.key === "ArrowRight" ? 1 : -1) + all.length) % all.length;
		e.preventDefault();
		showItemTab(all[to], true);
	});
	addEventListener("hashchange", route);
	ranges();
	route();
})();
