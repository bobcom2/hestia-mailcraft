/* The security dashboard (web/list/security). Reads data.php, draws the views. No libraries. */
(() => {
	"use strict";
	const $ = (s, r = document) => r.querySelector(s);
	const main = $("#main"), title = $("#title"), tip = $("#tip"), toast = $("#toast");
	const TOKEN = document.body.dataset.token;
	/* a user (not an administrator): their own websites, visitors and devices only */
	const USER_MODE = document.body.dataset.role === "user";
	const USER_VIEWS = ["sites", "visitors", "devices"];
	const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
	const num = (n) => Number(n || 0).toLocaleString("en");
	const plural = (n, one, many) => `${num(n)} ${Number(n) === 1 ? one : many}`;
	const SERIES = [
		["crowdsec", "CrowdSec alerts", "--s-crowdsec"],
		["cloudflare", "Stopped at Cloudflare", "--s-cloudflare"],
		["decoys", "Caught by the traps", "--s-decoys"],
	];
	const DECOYS = ["ssh-decoy", "web-decoy", "bait", "tripwire", "panel-decoy", "mail-trap"];
	const group = (kind) => (DECOYS.includes(kind) ? "decoys" : kind);
	const colour = (kind) => `var(${SERIES.find((s) => s[0] === group(kind))[2]})`;
	const ICON = {
		ban: '<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="5.500"/><path d="M4.200 4.200l7.600 7.600"/></svg>',
		ok: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.500 8.500l3 3 6-7"/></svg>',
		off: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 8h8"/></svg>',
		warn: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v6M8 12v.500"/></svg>',
	};
	const pill = (cls, icon, text) => `<span class="pill ${cls}">${ICON[icon]}${esc(text)}</span>`;
	let regions;
	try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) { regions = null; }
	const country = (code) => {
		if (!code || code === "unknown") return "Unknown";
		try { return regions ? regions.of(code) : code; } catch (e) { return code; }
	};
	const state = { days: 7, token: 0 };
	try { state.days = [1, 7, 30, 90].includes(+localStorage.getItem("hcpSecDays")) ? +localStorage.getItem("hcpSecDays") : 7; } catch (e) { /* private mode */ }
	const period = () => (state.days === 1 ? "the last 24 hours" : `the last ${state.days} days`);
	const ipLink = (ip) => (USER_MODE ? `<span class="ip">${esc(ip)}</span>` : `<a class="ip" href="#address/${encodeURIComponent(ip)}">${esc(ip)}</a>`);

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
	/* Stacked columns: series = [[name, cssVar, values]], one axis, 2px gaps, rounded top end. */
	function columns(el, labels, series, hourly, height = 230) {
		const W = Math.max(320, el.clientWidth - 14), H = height, L = 40, B = 22, T = 8;
		const n = labels.length, totals = labels.map((_, i) => series.reduce((a, s) => a + (s[2][i] || 0), 0));
		const top = nice(Math.max(1, ...totals)), band = (W - L) / n, bw = Math.max(2, Math.min(34, band - (band > 8 ? 4 : 1)));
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
			let base = 0;
			const live = series.filter((s) => s[2][i] > 0);
			live.forEach((s, k) => {
				const v = s[2][i], y1 = y(base + v), h = Math.max(1, y(base) - y1 - (k < live.length - 1 ? 2 : 0));
				const r = k === live.length - 1 ? Math.min(4, bw / 2, h) : 0;
				const yy = y(base) - h;
				svg += r
					? `<path pointer-events="none" fill="var(${s[1]})" d="M${x} ${yy + h}V${yy + r}q0 ${-r} ${r} ${-r}h${bw - 2 * r}q${r} 0 ${r} ${r}V${yy + h}z"/>`
					: `<rect pointer-events="none" fill="var(${s[1]})" x="${x}" y="${yy}" width="${bw}" height="${h}"/>`;
				base += v;
			});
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
			showTip(`<b>${esc(long(labels[i], hourly))}</b>` + series.map((s) => `<span><i style="--c:var(${s[1]})"></i>${esc(s[0])}<em>${num(s[2][i])}</em></span>`).join("")
				+ (series.length > 1 ? `<span>Total<em>${num(totals[i])}</em></span>` : ""), e.clientX, e.clientY);
		};
		el.onpointermove = at;
		el.onpointerleave = () => { cols.forEach((c) => c.classList.remove("on")); lit = -1; hideTip(); };
	}
	const legend = (series) => `<div class="legend">${series.map((s) => `<span><i style="--c:var(${s[1]})"></i>${esc(s[0])} <b>${num(s[2].reduce((a, b) => a + b, 0))}</b></span>`).join("")}</div>`;
	const numbers = (labels, series, hourly) => `<details class="numbers"><summary>Show the numbers</summary><div class="scroll"><table><thead><tr><th>${hourly ? "Hour" : "Day"}</th>${series.map((s) => `<th class="num">${esc(s[0])}</th>`).join("")}</tr></thead><tbody>${labels.map((l, i) => `<tr><td>${esc(long(l, hourly))}</td>${series.map((s) => `<td class="num">${num(s[2][i])}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
	function grouped(t) {
		const sum = (keys) => t.LABELS.map((_, i) => keys.reduce((a, k) => a + ((t.SERIES[k] || [])[i] || 0), 0));
		return [["CrowdSec alerts", "--s-crowdsec", sum(["crowdsec"])], ["Stopped at Cloudflare", "--s-cloudflare", sum(["cloudflare"])], ["Caught by the traps", "--s-decoys", sum(DECOYS)]];
	}
	const rank = (rows, cssVar, empty) => {
		if (!rows.length) return `<p class="empty">${empty}</p>`;
		const max = Math.max(...rows.map((r) => r[1]));
		return `<ol class="rank">${rows.map((r) => `<li><span class="name" title="${esc(r[0])}">${r[2] || esc(r[0])}</span><span class="n">${num(r[1])}</span><span class="track"><i style="width:${(r[1] / max) * 100}%;${cssVar ? `--c:var(${cssVar})` : ""}"></i></span></li>`).join("")}</ol>`;
	};
	const feed = (rows, withIp = true) => `<div class="scroll"><table><thead><tr><th>When</th>${withIp ? "<th>Address</th>" : ""}<th>What</th><th>Detail</th><th></th></tr></thead><tbody>${rows.map((e) => `<tr>
		<td class="when">${esc(e.TIME.slice(5))}</td>
		${withIp ? `<td>${ipLink(e.IP)}<span class="sub">${esc([country(e.COUNTRY), e.NETWORK].filter(Boolean).join(" · ").slice(0, 46))}</span></td>` : ""}
		<td><span class="kind"><i style="--c:${colour(e.KIND)}"></i>${esc(e.WHAT)}</span>${e.SITE ? `<span class="sub"><a href="#sites/${encodeURIComponent(e.SITE)}">${esc(e.SITE)}</a></span>` : ""}</td>
		<td class="detail">${e.DETAIL ? `<span title="${esc(e.DETAIL)}">${esc(e.DETAIL)}</span>` : ""}</td>
		<td>${e.BANNED === "yes" ? pill("bad", "ban", "Banned") : ""}</td></tr>`).join("")}</tbody></table></div>`;

	/* ---- the threat map ---- */
	let landShape = null, mapSeen = null;
	const land = () => (landShape = landShape || get("land").catch((e) => { landShape = null; throw e; }));
	const lead = (p) => (p.DECOYS >= p.CROWDSEC && p.DECOYS >= p.CLOUDFLARE && p.DECOYS ? "decoys" : p.CLOUDFLARE > p.CROWDSEC ? "cloudflare" : "crowdsec");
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
		const css = (k) => `var(${SERIES.find((x) => x[0] === k)[2]})`;
		let svg = `<svg viewBox="0 0 ${shape.W} ${shape.H}" role="img" aria-label="${esc(`World map: attacks in ${period()} from ${plural(m.PLACES, "place", "places")} in ${plural(m.COUNTRIES, "country", "countries")}`)}"><defs><pattern id="map-grid" width="25" height="25" patternUnits="userSpaceOnUse"><path class="gridline" d="M25 0H0V25"/></pattern><radialGradient id="map-glow"><stop offset="0" stop-color="#5ee7ff" stop-opacity="0.55"/><stop offset="1" stop-color="#5ee7ff" stop-opacity="0"/></radialGradient></defs><rect width="100%" height="100%" fill="url(#map-grid)"/><path class="land" d="${shape.LAND}"/>`;
		svg += `<g aria-hidden="true">` + pts.slice(0, 80).map((p) => { const d = arc(p); return d ? `<path class="trail" style="--c:${css(p.k)}" d="${d}"/>` : ""; }).join("");
		svg += pts.slice(0, 24).map((p, n) => { const d = arc(p); return d ? `<path class="shot" pathLength="1" style="--c:${css(p.k)};animation-delay:${(n * 0.37) % 4.8}s" d="${d}"/>` : ""; }).join("") + `</g>`;
		svg += pts.map((p) => `<g class="pt" data-i="${p.i}"><circle class="dot" style="--c:${css(p.k)}" cx="${p.X}" cy="${p.Y}" r="${p.r}"/><circle class="hit" cx="${p.X}" cy="${p.Y}" r="${Math.max(7, p.r + 3)}"/></g>`).join("");
		if (s) svg += `<g class="srv" transform="translate(${s.X} ${s.Y})"><circle r="16" fill="url(#map-glow)"/><circle class="srv-ring" r="5"/><circle class="srv-dot" r="3"/></g>`;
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
				+ SERIES.filter((x) => p[x[0].toUpperCase()]).map((x) => `<span><i style="--c:var(${x[2]})"></i>${x[1]}<em>${num(p[x[0].toUpperCase()])}</em></span>`).join("")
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
		const sum = (k) => m.POINTS.reduce((a, p) => a + p[k], 0);
		$("#map-key").innerHTML = SERIES.map((x) => `<span><i style="--c:var(${x[2]})"></i>${x[1]} <b>${num(sum(x[0].toUpperCase()))}</b></span>`).join("")
			+ (m.SERVER && m.SERVER.CITY ? `<span><i class="srv-key"></i>This server, ${esc(m.SERVER.CITY)}</span>` : m.SERVER && "X" in m.SERVER ? `<span><i class="srv-key"></i>This server</span>` : "");
		worldMap(el, m, shape);
		const rest = m.EVENTS - m.LOCATED, hidden = m.PLACES - m.POINTS.length;
		el.parentNode.querySelectorAll(".map-note, details.numbers").forEach((n) => n.remove());
		el.insertAdjacentHTML("afterend", `<p class="note map-note">A dot is a place, sized by its attacks and coloured by what caught most of them; lines run from the busiest places to this server. A place is where an address is registered (GeoLite2), not who is behind it.${rest > 0 ? ` ${plural(rest, "attack", "attacks")} had no known place.` : ""}${hidden > 0 ? ` The ${num(hidden)} quietest places are not drawn.` : ""}</p>`
			+ `<details class="numbers"><summary>Show the ${plural(m.POINTS.length, "place", "places")}</summary><div class="scroll map-table"><table><thead><tr><th>Place</th><th class="num">Attacks</th><th class="num">Addresses</th><th class="num">Banned now</th>${SERIES.map((x) => `<th class="num">${x[1]}</th>`).join("")}<th>Network</th><th>Last seen</th></tr></thead><tbody>${m.POINTS.map((p) => `<tr><td>${esc(placeName(p) || "Unknown place")}</td><td class="num">${num(p.EVENTS)}</td><td class="num">${num(p.ADDRESSES)}</td><td class="num">${num(p.BANNED)}</td>${SERIES.map((x) => `<td class="num">${num(p[x[0].toUpperCase()])}</td>`).join("")}<td>${esc(p.NETWORK)}</td><td class="when">${esc(p.LAST)}</td></tr>`).join("")}</tbody></table></div></details>`);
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
	const who = (r) => `${ipLink(r.IP)}<span class="sub">${esc([country(r.COUNTRY), r.NETWORK].filter((x) => x && x !== "Unknown").join(" · ").slice(0, 46))}</span>`;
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
			g.TIME_ZONE ? ["Time zone", g.TIME_ZONE + (clock ? ` · ${clock} there now` : "")] : null,
			typeof g.LAT === "number" ? ["Coordinates", `${g.LAT}, ${g.LON}${g.ACCURACY ? ` · within about ${num(g.ACCURACY)} km` : ""}`] : null,
			["Network", [g.ASN, g.ASN_ORG].filter(Boolean).join(" · ") || "Unknown"],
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
	const HEAT = ["#4a2a10", "#7a3a0e", "#b04c10", "#e2661c", "#ff8f3f", "#ffc27d"];
	const ago = (s) => (s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`);
	const LIVE_EVERY = 30000;
	function usMap(el, shape, opts) {
		const W = shape.W, H = shape.H;
		const byCode = {};
		const paths = shape.AREAS.map((a, i) => { byCode[a.CODE] = a; return `<path class="cbsa ${a.KIND === "Metro" ? "metro" : "micro"}" data-code="${esc(a.CODE)}" d="${a.D}"/>`; }).join("");
		el.innerHTML = `<div class="us-tools" role="toolbar" aria-label="Map">
				<button type="button" class="btn" data-z="in" aria-label="Zoom in" title="Zoom in">+</button><button type="button" class="btn" data-z="out" aria-label="Zoom out" title="Zoom out">−</button><button type="button" class="btn" data-z="home" title="Show all of the US">Reset</button>
				<label class="us-check"><input type="checkbox" data-o="dots" checked> Addresses</label><label class="us-check"><input type="checkbox" data-o="arcs" checked> Arcs to this server</label><label class="us-check"><input type="checkbox" data-o="quiet"> Hide quiet areas</label>
			</div>
			<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Map of the United States by metro and micro area"><defs><pattern id="us-grid" width="20" height="20" patternUnits="userSpaceOnUse"><path class="gridline" d="M20 0H0V20"/></pattern><radialGradient id="us-glow"><stop offset="0" stop-color="#5ee7ff" stop-opacity="0.55"/><stop offset="1" stop-color="#5ee7ff" stop-opacity="0"/></radialGradient></defs>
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
		const areaTip = (a, shp) => `<b>${esc(shp.NAME)}</b><span>${esc(shp.KIND)} area · CBSA ${esc(shp.CODE)}</span>`
			+ (a ? `<span>${plural(a.EVENTS, "attack", "attacks")} from ${plural(a.ADDRESSES, "address", "addresses")}${a.BANNED ? `, ${num(a.BANNED)} banned now` : ""}</span>`
				+ SERIES.filter((x) => a[x[0].toUpperCase()]).map((x) => `<span><i style="--c:var(${x[2]})"></i>${x[1]}<em>${num(a[x[0].toUpperCase()])}</em></span>`).join("")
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
			const p = e.target.closest(".cbsa");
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
				p.style.setProperty("--f", HEAT[lvl]);
				const before = prev && prev.byCode[p.dataset.code];
				if (fresh && (!before || a.EVENTS > before.EVENTS)) { p.classList.remove("flash"); void p.getBBox(); p.classList.add("flash"); }
			});
			el.querySelector(".us-dots").innerHTML = u.DOTS.map((d) => `<circle cx="${d.X}" cy="${d.Y}" r="${Math.min(3, 0.9 + Math.sqrt(d.N) * 0.5).toFixed(2)}"/>`).join("");
			const s = u.SERVER && typeof u.SERVER.X === "number" ? u.SERVER : null;
			const top = u.AREAS.slice(0, 30).map((a) => ({ a, shp: byCode[a.CODE] })).filter((x) => x.shp);
			const arc = (p) => { const d = Math.hypot(s.X - p.X, s.Y - p.Y); return d > 3 ? `M${p.X} ${p.Y}Q${((p.X + s.X) / 2).toFixed(1)} ${((p.Y + s.Y) / 2 - d * 0.28).toFixed(1)} ${s.X} ${s.Y}` : ""; };
			const css = (a) => `var(${SERIES.find((x) => x[0] === lead(a))[2]})`;
			el.querySelector(".us-arcs").innerHTML = s ? top.map((x, n) => { const d = arc(x.shp); return d ? `<path class="trail" style="--c:${css(x.a)}" d="${d}"/>${n < 14 || x.a.RECENT ? `<path class="shot" pathLength="1" style="--c:${css(x.a)};animation-delay:${(n * 0.41) % 4.8}s;${x.a.RECENT ? "animation-duration:2.4s" : ""}" d="${d}"/>` : ""}` : ""; }).join("") : "";
			el.querySelector(".us-pulse").innerHTML = u.AREAS.filter((a) => a.AGO < 3600 && byCode[a.CODE]).map((a) => `<circle class="ping${a.AGO < 900 ? " hot" : ""}" cx="${byCode[a.CODE].X}" cy="${byCode[a.CODE].Y}" r="3"/>`).join("");
			el.querySelector(".us-srv").innerHTML = s ? `<g transform="translate(${s.X} ${s.Y})"><circle r="12" fill="url(#us-glow)"/><circle class="srv-ring" r="4"/><circle class="srv-dot" r="2.4"/></g>` : "";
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
				${block(`<h2>US metro areas</h2><p>live, ${period()}</p><span class="end live" id="us-live"><i></i>Live</span>`, `<div class="map radar us" id="us-map">${wait(true)}</div>`, `<div class="legend" id="us-key"></div>`)}
				${block(`<h2 id="us-side-h">Newest</h2><p id="us-side-p">attacks from US metro areas</p>`, `<div class="body flush us-side" id="us-side">${wait()}</div>`)}
			</div>
			<div class="grid">${block(`<h2>Areas</h2><p>click a row to find it on the map</p>`, `<div class="body flush" id="us-rows">${wait()}</div>`)}</div>`;
		let shape, u;
		try { [shape, u] = await Promise.all([usShapes(), get("us")]); } catch (err) {
			if (mine === state.token) $("#us-map").innerHTML = `<p class="error" role="alert">${esc(err.message || err)}</p>`;
			return;
		}
		if (mine !== state.token) return;
		let feedRows = u.FEED;
		const side = (code, a, shp) => {
			const box = $("#us-side");
			if (!box) return;
			if (!code || !shp) {
				$("#us-side-h").textContent = "Newest";
				$("#us-side-p").textContent = "attacks from US metro areas";
				/* the same thing from the same address one after the other: one line, how many times */
				const runs = [];
				for (const e of feedRows) { const r = runs[runs.length - 1]; if (r && r.IP === e.IP && r.WHAT === e.WHAT) r.N++; else runs.push({ ...e, N: 1 }); }
				box.innerHTML = runs.length ? `<ol class="us-feed">${runs.map((e) => `<li><span class="when">${esc(e.TIME.slice(11))}</span><span><span class="kind"><i style="--c:${colour(e.KIND)}"></i>${esc(e.WHAT)}</span>${e.N > 1 ? ` <b>×${e.N}</b>` : ""} from ${ipLink(e.IP)}<button type="button" class="linkish" data-area="${esc(e.CODE)}">${esc(e.AREA)}</button></span></li>`).join("")}</ol>`
					: `<p class="empty"><b>Quiet.</b>No attack from a US metro area in ${period()}.</p>`;
				return;
			}
			$("#us-side-h").textContent = shp.NAME;
			$("#us-side-p").textContent = `${shp.KIND} area · CBSA ${shp.CODE}`;
			box.innerHTML = `<div class="us-area">${a ? `<dl class="facts"><div><dt>Attacks</dt><dd>${num(a.EVENTS)}</dd></div><div><dt>Addresses</dt><dd>${num(a.ADDRESSES)}</dd></div><div><dt>Banned now</dt><dd>${num(a.BANNED)}</dd></div><div><dt>Last</dt><dd>${ago(a.AGO)}</dd></div></dl>
				<div class="legend">${SERIES.filter((x) => a[x[0].toUpperCase()]).map((x) => `<span><i style="--c:var(${x[2]})"></i>${x[1]} <b>${num(a[x[0].toUpperCase()])}</b></span>`).join("")}</div>
				<table><thead><tr><th>Address</th><th class="num">Attacks</th><th></th></tr></thead><tbody>${a.IPS.map((r) => `<tr><td>${ipLink(r.IP)}<span class="sub">${esc((r.NETWORK || "").slice(0, 40))}</span></td><td class="num">${num(r.EVENTS)}</td><td>${r.BANNED === "yes" ? pill("bad", "ban", "Banned") : ""}</td></tr>`).join("")}</tbody></table>
				${a.ADDRESSES > a.IPS.length ? `<p class="muted" style="margin:8px 16px">and ${plural(a.ADDRESSES - a.IPS.length, "more address", "more addresses")}</p>` : ""}`
				: `<p class="empty"><b>Nothing here.</b>No attack came from this area in ${period()}.</p>`}
				<p style="margin:12px 16px"><button type="button" class="btn" id="us-back">Back to the newest attacks</button></p></div>`;
			$("#us-back").onclick = () => m.select("");
		};
		const rows = (u) => {
			$("#us-rows").innerHTML = u.AREAS.length ? `<div class="scroll map-table"><table><thead><tr><th>Area</th><th class="num">Attacks</th><th class="num">Addresses</th><th class="num">Banned now</th><th>Last</th></tr></thead><tbody>${u.AREAS.map((a) => `<tr class="pick" data-area="${esc(a.CODE)}" tabindex="0"><td>${esc(a.NAME)}<span class="sub">${esc(a.KIND)}${a.NETWORKS.length ? " · " + esc(a.NETWORKS[0].slice(0, 40)) : ""}</span></td><td class="num">${num(a.EVENTS)}</td><td class="num">${num(a.ADDRESSES)}</td><td class="num">${num(a.BANNED)}</td><td class="when">${ago(a.AGO)}</td></tr>`).join("")}</tbody></table></div>`
				: `<p class="empty"><b>None placed.</b>${u.US_ADDRESSES ? "The US addresses in this period have a GeoIP position too vague for a metro area." : `No US addresses in ${period()}.`}</p>`;
		};
		const lede = (u) => {
			$("#us-lede").innerHTML = u.EVENTS
				? `In ${period()}, <b>${plural(u.EVENTS, "attack", "attacks")}</b> came from <b>${plural(u.AREAS.length, "metro or micro area", "metro and micro areas")}</b> (${num(u.US_PLACED)} of ${plural(u.US_ADDRESSES, "US address", "US addresses")} placed)${u.RECENT ? `, <b>${num(u.RECENT)}</b> in the last 15 minutes` : ""}. A place is where an address is registered, often a data centre.`
				: `No attack from a US metro area in ${period()}.`;
			const sum = (k) => u.AREAS.reduce((s, a) => s + a[k], 0);
			$("#us-key").innerHTML = `<span><i class="heat-key"></i>Fewer to more attacks</span>` + SERIES.map((x) => `<span><i style="--c:var(${x[2]})"></i>${x[1]} <b>${num(sum(x[0].toUpperCase()))}</b></span>`).join("")
				+ `<span><i class="metro-key"></i>Metro area</span><span><i class="micro-key"></i>Micro area</span>` + (u.SERVER && u.SERVER.CITY ? `<span><i class="srv-key"></i>This server, ${esc(u.SERVER.CITY)}</span>` : "");
			$("#us-live").title = "Updated " + new Date().toLocaleTimeString("en");
		};
		const m = usMap($("#us-map"), shape, { onSelect: side });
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
	const metroLine = (name, kind, how) => (name ? `<span class="sub vi-metro${how === "ip-rough" ? " rough" : ""}" title="US ${esc((kind || "metro").toLowerCase())} area (Census CBSA), ${esc(METRO_HOW[how] || "")}">${esc(name)}${how === "gps" ? " · GPS" : how === "ip-rough" ? " · rough" : ""}</span>` : "");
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
				return `<div class="grid">${block(`<h2>US metro areas</h2><p>${plural(rows.length, "area", "areas")} · ${num(list.filter((v) => v.METRO).length)} of ${plural(us, "US visitor", "US visitors")} placed, by the GPS they shared or else their address, in the Census Bureau's metro and micro areas (CBSA)</p>`,
					`<div class="body flush">${rows.length ? `<div class="scroll"><table><thead><tr><th>Area</th><th class="num">Visitors</th><th class="num">By GPS</th><th>Accounts</th><th>Last seen</th></tr></thead><tbody id="vi-metros">${rows.map((m) => `<tr class="pick" tabindex="0" data-metro="${esc(m.NAME)}"><td>${esc(m.NAME)}<span class="sub">${esc(m.KIND || "")}${m.ROUGH ? ` · ${num(m.ROUGH)} placed roughly` : ""}</span></td><td class="num">${num(m.N)}</td><td class="num">${num(m.GPS)}</td><td>${esc([...m.USERS].join(", "))}</td><td class="when">${esc(stamp(m.LAST))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty"><b>None placed.</b>${us ? "The Census metro area boundaries are not fetched yet, or no US visitor has a position." : `No visitor from the United States in ${period()}.`}</p>`}</div>`)}</div>`;
			})()}
			<div class="grid">${block(`<h2>Accounts</h2><p>the places each account signs in from: a new one asks for a step up</p>`, `<div class="body flush">${d.PROFILES.length ? `<div class="scroll"><table><thead><tr><th>Account</th><th class="num">Logins</th><th class="num">Places</th><th class="num">Browsers</th><th class="num">Step ups</th><th>Last login</th></tr></thead><tbody>${d.PROFILES.map((p) => `<tr><td>${uLink(p.USER)}<span class="sub">${esc(p.COUNTRIES.map(country).join(", "))}</span></td><td class="num">${num(p.LOGINS)}</td><td class="num">${num(p.PLACES)}</td><td class="num">${num(p.VISITORS)}</td><td class="num">${p.STEPUPS ? pill("warn", "warn", String(p.STEPUPS)) : "0"}</td><td class="when">${esc(stamp(p.LAST_LOGIN))}<span class="sub">${esc([p.LAST_PLACE, p.LAST_IP].filter(Boolean).join(" · "))}</span></td></tr>`).join("")}</tbody></table></div>` : `<p class="empty"><b>No logins yet.</b>An account gets its profile at its first login after footprints were turned on.</p>`}</div>`)}</div>`;
		let mode = "all";
		const draw = () => {
			const q = $("#vi-q").value.trim().toLowerCase();
			const rows = list.filter((v) => (mode === "all" || (mode === "guest" && !v.USER) || (mode === "user" && v.USER) || (mode === "flagged" && v.FLAGS.some((f) => f !== "relinked")))
				&& (!q || [v.IP, v.CITY, v.REGION, v.COUNTRY, country(v.COUNTRY), v.METRO, v.NETWORK, v.ASN, v.USER, v.VISITOR, v.TZ, v.STREET, v.COMPUTER && v.COMPUTER.HOST, v.COMPUTER && v.COMPUTER.SERIAL, browserOf(v.UA), v.DEVICE && v.DEVICE.LABEL, v.DEVICE && v.DEVICE.CHIP, ...(v.HOSTS || [])].join(" ").toLowerCase().includes(q)));
			$("#vi-rows").innerHTML = rows.length ? `<div class="scroll vi-table"><table><thead><tr><th>Last seen</th><th>Visitor</th><th>Domains</th><th>Where from</th><th>Device and browser</th><th>Risk notes</th><th class="num">Requests</th></tr></thead><tbody>${rows.map((v) => `<tr>
				<td class="when">${esc(stamp(v.LAST_SEEN))}<span class="sub">first ${esc(day(v.CREATED))}</span></td>
				<td>${v.USER ? `${uLink(v.USER)} <span class="sub">${vLink(v.VISITOR)} · ${esc(v.ROLE)}</span>` : `${vLink(v.VISITOR)} <span class="sub">guest</span>`}</td>
				<td class="vi-hosts">${hostsOf(v)}</td>
				<td>${v.IP ? ipLink(v.IP) : ""}<span class="sub">${esc([placeOf(v), v.NETWORK].filter(Boolean).join(" · ").slice(0, 70))}</span>${metroLine(v.METRO, v.METRO_KIND, v.METRO_HOW)}</td>
				<td>${v.DEVICE && v.DEVICE.LABEL ? `<span class="vi-dev">${esc(v.DEVICE.LABEL)}</span>` : ""}${esc(browserOf(v.UA)) ? `<span class="${v.DEVICE && v.DEVICE.LABEL ? "sub" : ""}">${esc(browserOf(v.UA))}</span>` : '<span class="muted">unknown</span>'}<span class="sub">${esc([v.TZ, v.LANGUAGE].filter(Boolean).join(" · "))}${v.FINGERPRINTS ? ` · ${plural(v.FINGERPRINTS, "fingerprint", "fingerprints")}` : ""}${v.GPS === "yes" ? " · GPS" : ""}</span>${v.STREET ? `<span class="sub vi-street" title="${v.STREET_VIA ? "This browser's position is only a rough estimate; the address is the account's own precise GPS fix inside it" : "Street address of the GPS position the visitor shared"}">${esc(v.STREET)}${v.STREET_VIA ? ` <i>(GPS of ${esc(v.STREET_VIA)})</i>` : ""}</span>` : ""}${v.COMPUTER && v.COMPUTER.ID ? `<span class="sub vi-pc" title="A computer registered with the computer check; linked: ${esc(v.COMPUTER.HOW)}">Registered computer ${esc(v.COMPUTER.HOST || v.COMPUTER.ID)}${v.COMPUTER.SERIAL ? ` · ${esc(v.COMPUTER.SERIAL)}` : ""}</span>` : ""}</td>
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
			html += `<div class="grid">${block(`<div class="who"><h2>${esc(p.USER)}</h2>${pill("good", "ok", "Account")}</div><p>security profile</p>`, `<div class="body"><dl class="facts">
				<div><dt>Logins</dt><dd>${num(p.LOGINS)}</dd></div><div><dt>Last login</dt><dd>${esc(stamp(p.LAST_LOGIN))}</dd></div><div><dt>From</dt><dd>${esc([p.LAST_PLACE.city, p.LAST_PLACE.region, p.LAST_PLACE.country].filter(Boolean).join(", ") || "Unknown")}</dd></div><div><dt>Browsers</dt><dd>${num(p.VISITORS.length)}</dd></div>${(p.METROS || []).length ? `<div><dt>Signs in from</dt><dd>${p.METROS.map((m) => `${esc(m.NAME)} <span class="muted">${plural(m.COUNT, "login", "logins")}</span>`).join("<br>")}<span class="sub">US metro areas: a new one asks for a step up</span></dd></div>` : ""}</dl>
				<h3 class="sub-h" style="margin-top:18px">Known places</h3></div>
				<div class="body flush"><div class="scroll"><table><thead><tr><th>Place</th><th>Network</th><th>Time zone</th><th class="num">Logins</th><th>First</th><th>Last</th></tr></thead><tbody>${p.PLACES.map((x) => `<tr><td>${esc([x.CITY, x.REGION, country(x.COUNTRY)].filter(Boolean).join(", "))}</td><td>${esc(x.NETWORK || "")}<span class="sub mono">${esc(x.ASN || "")}</span></td><td>${esc(x.TZ || "")}</td><td class="num">${num(x.COUNT)}</td><td class="when">${esc(stamp(x.FIRST))}</td><td class="when">${esc(stamp(x.LAST))}</td></tr>`).join("")}</tbody></table></div></div>
				<div class="body"><h3 class="sub-h">Last logins</h3></div><div class="body flush"><div class="scroll"><table><thead><tr><th>When</th><th>Address</th><th>What it asked for</th></tr></thead><tbody>${p.RECENT.map((l) => `<tr><td class="when">${esc(stamp(l.TS))}</td><td>${ipLink(l.IP)}</td><td>${l.first ? pill("off", "ok", "First login: the baseline") : (l.reasons || []).length ? `${pill("warn", "warn", "Step up")} <span class="sub">${esc(l.reasons.join("; "))}</span>` : pill("good", "ok", "Known place")}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>`;
		}
		if (!vs.length && !(d.PROFILE && d.PROFILE.LOGINS)) {
			main.innerHTML = back + `<p class="empty"><b>Nothing recorded for ${esc(key)}.</b>Footprints only hold visitors of the panel (and of websites given them) since they were turned on.</p>`;
			return;
		}
		html += vs.map((v, vi) => {
			const notes = (v.RISK.notes || []).slice().reverse();
			const net = v.LOCATIONS.find((l) => l.tier === "ip") || {};
			const tier = { ip: ["off", "Network"], browser: ["off", "Browser"], gps: ["good", "GPS"] };
			const layer = (l) => l.tier === "ip"
				? `${l.ip ? ipLink(l.ip) : ""} <span class="sub">${esc([[l.city, l.region, l.country && country(l.country)].filter(Boolean).join(", "), l.METRO ? l.METRO.NAME + (l.METRO.HOW === "ip-rough" ? " (rough)" : "") : l.metro, [l.asn, l.as_org].filter(Boolean).join(" "), l.accuracy_km ? `within ${l.accuracy_km} km` : "", l.hosting ? "hosting/VPN network" : "", l.attacked ? `${l.attacked} alerts in 90 days` : "", l.cf_country ? `Cloudflare: ${l.cf_country}` : ""].filter(Boolean).join(" · "))}</span>`
				: l.tier === "browser" ? esc([l.tz, l.language, l.languages && l.languages !== l.language ? l.languages : ""].filter(Boolean).join(" · ") || "nothing sent")
				: `${l.ADDRESS ? `<b>${esc(l.ADDRESS.address)}</b> <span class="sub">` : ""}${esc(`${l.lat}, ${l.lng} · within ${Math.round(l.accuracy_meters)} m${l.METRO ? ` · ${l.METRO.NAME}` : ""}`)}${l.ADDRESS ? ` · <a href="https://www.openstreetmap.org/?mlat=${encodeURIComponent(l.lat)}&amp;mlon=${encodeURIComponent(l.lng)}#map=18/${encodeURIComponent(l.lat)}/${encodeURIComponent(l.lng)}" target="_blank" rel="noopener noreferrer">map</a></span>` : ""}`;
			const note = (n) => {
				const t = { tz_mismatch: `browser says ${n.browser_tz}, the address is in ${n.ip_place || n.ip_tz} (${n.ip_tz})`, impossible_travel: `${num(n.km)} km in ${n.hours} h, ${n.from} to ${n.to}`, hosting_network: `${n.as_org || ""} ${n.asn || ""}`, known_attacker: `${n.ip}: ${n.alerts} alerts in 90 days`, country_disagrees: `GeoIP ${n.geoip}, Cloudflare ${n.cloudflare}`, gps_far_from_ip: `${num(n.km)} km apart`, relinked: `came back without its cookie, linked back by ${String(n.by || "").replace("+", " and ")}` }[n.kind] || "";
				return `<li>${flagPill(n.kind)} <span>${esc(t)}</span> <span class="when">${esc(stamp(n.ts))}</span></li>`;
			};
			return `<div class="grid">${block(`<div class="who"><h2 class="mono">${esc(v.VISITOR)}</h2>${v.USER ? pill("good", "ok", "Linked to " + v.USER) : pill("off", "off", "Guest")}</div>`, `<div class="body"><dl class="facts">
				<div><dt>Role</dt><dd>${esc(v.ROLE)}</dd></div>
				<div><dt>Domains</dt><dd>${esc([...new Set(v.EVENTS.map((e) => (e.HOST === "panel" ? "the panel" : e.HOST)).filter(Boolean))].join(", ") || "Unknown")}</dd></div>
				<div><dt>Account</dt><dd>${v.USER ? uLink(v.USER) : "None yet"}</dd></div>
				${v.DEVICE && v.DEVICE.LABEL ? `<div><dt>Device</dt><dd>${esc(v.DEVICE.LABEL)}${v.DEVICE.CHIP ? `<span class="sub">Graphics: ${esc(v.DEVICE.CHIP)}</span>` : ""}${v.DEVICE.HOW === "by screen size" ? `<span class="sub">iPhone model from its screen size: Apple doesn't let the browser say which</span>` : v.DEVICE.HOW === "the browser said" ? `<span class="sub">as the browser reported it</span>` : v.DEVICE.HOW === "by graphics chip" ? `<span class="sub">the browser hid the model; these are the phones with its chipset</span>` : ""}</dd></div>` : ""}
				<div><dt>First seen</dt><dd>${esc(stamp(v.CREATED))}</dd></div>
				<div><dt>Last seen</dt><dd>${esc(stamp(v.LAST_SEEN))}</dd></div>
				<div><dt>Last place</dt><dd>${esc([net.city, net.region, net.country && country(net.country)].filter(Boolean).join(", ") || "Unknown")}</dd></div>
				${(v.COMPUTERS || []).map((c) => `<div class="vi-addr"><dt>Registered computer</dt><dd><b>${esc(c.HOST || c.ID)}</b>${c.USER !== v.USER ? ` <span class="muted">of ${esc(c.USER)}</span>` : ""}<span class="sub">${esc([c.MAKER, c.MODEL].filter(Boolean).join(" "))}${c.SERIAL ? ` · serial <span class="mono">${esc(c.SERIAL)}</span>` : ""}</span><span class="sub">${esc(c.OS || "")}</span>${(c.ADAPTERS || []).map((a) => `<span class="sub"><span class="mono">${esc(a.MAC)}</span> ${esc(a.KIND || a.NAME || "")}</span>`).join("")}<span class="sub">linked: ${esc(c.HOW)} · last check ${esc(stamp(c.LAST_CHECK))}${c.LAST_IP ? ` from ${esc(c.LAST_IP)}` : ""} · <a href="#devices">Devices</a></span></dd></div>`).join("")}
				${v.METRO && v.METRO.NAME ? `<div><dt>US metro area</dt><dd>${esc(v.METRO.NAME)}<span class="sub">${esc(v.METRO.KIND || "")} area · ${esc(METRO_HOW[v.METRO.HOW] || "")}</span></dd></div>` : ""}
				${(() => { const g = v.LOCATIONS.find((l) => l.tier === "gps" && l.ADDRESS); if (!g) return ""; const A = g.ADDRESS, acc = Math.round(g.accuracy_meters || 0);
					return `<div class="vi-addr"><dt>${A.precision === "house" ? "Address (GPS)" : "Area (GPS)"}</dt><dd>${esc(A.address)}<span class="sub">${A.via ? `this browser is only sure to ${acc} m${A.via.rough ? ` (${esc(A.via.rough)})` : ""}; the address is from ${esc(A.via.device || "another device")} of this account, sure to ${A.via.accuracy_m} m, ${esc(stamp(A.via.ts))}, inside that circle` : A.precision === "house" ? `browser sure to ${acc} m` : `browser only sure to ${acc} m, too rough for one house`} · ${esc(stamp(g.ts))}</span>${A.precision !== "house" && A.nearby && A.nearby.length ? `<span class="sub">Houses nearest the point: ${esc(A.nearby.slice(0, 3).join("; "))}</span>` : ""}<span class="sub">${esc(A.source)}</span></dd></div>`; })()}
				<div><dt>Cookies</dt><dd>${num(v.COOKIES.length)}</dd></div>
				<div><dt>Fingerprints</dt><dd>${num(v.FINGERPRINTS.length)}</dd></div>
				<div><dt>Global Privacy Control</dt><dd>${v.GPC === "yes" ? "Sent: no fingerprint kept" : "Not sent"}</dd></div></dl>
				${notes.length ? `<h3 class="sub-h" style="margin-top:18px">Risk notes</h3><ul class="vi-notelist">${notes.map(note).join("")}</ul>` : ""}
				${v.FINGERPRINTS.length ? `<h3 class="sub-h" style="margin-top:18px">Fingerprints</h3><p class="mono vi-hash">${v.FINGERPRINTS.map((f) => `${esc(f.HASH.slice(0, 16))}… <span class="when">${esc(stamp(f.TS))}</span>`).join("<br>")}</p>` : ""}</div>
				${v.LOCATIONS.some((l) => typeof l.WX === "number") ? `<div class="body vi-mapwrap"><h3 class="sub-h">Where the coordinates were</h3><div class="map radar vi-map" id="vi-map-${vi}">${wait(true)}</div></div>` : ""}
				<div class="grid half" style="margin:0 16px 16px">
					<div><h3 class="sub-h">Location layers</h3><div class="scroll vi-small"><table><tbody>${v.LOCATIONS.map((l) => `<tr><td class="when">${esc(stamp(l.ts))}</td><td>${pill(tier[l.tier] ? tier[l.tier][0] : "off", "ok", tier[l.tier] ? tier[l.tier][1] : l.tier)}</td><td>${layer(l)}</td></tr>`).join("")}</tbody></table></div></div>
					<div><h3 class="sub-h">Requests</h3><div class="scroll vi-small"><table><tbody>${v.EVENTS.map((e) => `<tr><td class="when">${esc(stamp(e.TS))}</td><td>${esc(e.KIND)}${e.CONSENT ? ` ${pill("good", "ok", "Agreed")}` : ""}<span class="sub">${esc(e.HOST || e.SITE || "")}</span></td><td class="mono">${esc(e.ROUTE || "")}</td><td>${e.IP ? ipLink(e.IP) : ""}</td></tr>`).join("")}</tbody></table></div></div>
				</div>`)}</div>`;
		}).join("");
		main.innerHTML = html;
		vs.forEach((v, vi) => miniMap($(`#vi-map-${vi}`), v.LOCATIONS, mine));
	}

	/* ---- views ---- */
	const views = {
		visitors: (arg) => visitorsView(arg),
		usmap: () => usView(),
		async overview() {
			const mine = state.token;
			main.innerHTML = `<p class="lede" id="lede">Reading the history…</p><div class="grid">${block("<h2>Activity</h2>", wait(true))}</div>`;
			const [o, t] = await Promise.all([get("overview"), get("timeline")]);
			if (mine !== state.token) return;
			const hourly = t.BUCKET === "hour", series = grouped(t);
			const change = (now, before) => {
				if (o.COMPARABLE !== "yes" || !before) return "";
				const p = Math.round(((now - before) / before) * 100);
				if (Math.abs(p) < 5) return ", about the same as the stretch before";
				return `, <span class="${p > 0 ? "up" : "down"}">${p > 0 ? "up" : "down"} ${Math.abs(p)}%</span> on the stretch before`;
			};
			const on = o.SWITCHES.filter((s) => s.ON === "yes").length;
			$("#lede").innerHTML = o.NOW.EVENTS
				? `In ${period()}, <b>${plural(o.NOW.EVENTS, "attack", "attacks")}</b> ${o.NOW.EVENTS === 1 ? "was" : "were"} recorded from <b>${plural(o.NOW.ADDRESSES, "address", "addresses")}</b>${change(o.NOW.EVENTS, o.BEFORE.EVENTS)}. <b>${plural(o.BANS, "ban stands", "bans stand")}</b> right now, and ${on} of ${o.SWITCHES.length} traps are on.`
				: `Nothing was recorded in ${period()}. <b>${plural(o.BANS, "ban stands", "bans stand")}</b> right now, and ${on} of ${o.SWITCHES.length} traps are on.`;
			const reasons = Object.entries(o.BAN_REASONS);
			main.querySelector(".grid").outerHTML = `
				<div class="grid">${block(`<h2>Activity</h2><p>${hourly ? "per hour" : "per day"}</p><a class="end" href="#time">More over time</a>`, `<div class="chart" id="c-activity"></div>${numbers(t.LABELS, series, hourly)}`, legend(series))}</div>
				<div class="grid">${mapBlock(true)}</div>
				<div class="grid two">
					${block(`<h2>Latest</h2><p>newest first</p>`, o.FEED.length ? `<div class="body flush">${feed(o.FEED)}</div>` : `<p class="empty"><b>Quiet.</b>Nothing was recorded in ${period()}. Pick a longer period above to look further back.</p>`)}
					<div class="grid" style="margin-top:0;align-content:start">
						${block(`<h2>Bans standing</h2><p>${num(o.BANS)} in all, by reason</p>`, `<div class="body flush">${rank(reasons, "--s-bans", "<b>No bans stand.</b>CrowdSec bans an address when it catches one; nothing is caught at the moment.")}</div>`)}
						${block(`<h2>Traps</h2><a class="end" href="#traps">Switch them</a>`, `<div class="body flush"><table><tbody>${o.SWITCHES.map((s) => `<tr><td>${esc(s.NAME)}</td><td class="num">${s.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Off")}</td></tr>`).join("")}</tbody></table></div>`)}
					</div>
				</div>`;
			columns($("#c-activity"), t.LABELS, series, hourly);
			redraw = () => columns($("#c-activity"), t.LABELS, series, hourly);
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
			heat += `</div><div class="heatkey">fewer ${[0, 1, 2, 3, 4, 5, 6].map((s) => `<i style="background:var(--heat-${s})"></i>`).join("")} more · busiest hour: ${num(peak)}</div>`;
			/* the colours as figures, for whoever cannot hover or tell the shades apart */
			const heatNumbers = `<details class="numbers"><summary>Show the numbers</summary><div class="scroll"><table><thead><tr><th scope="col">Day</th>${[...Array(24)].map((_, h) => `<th class="num" scope="col">${h}:00</th>`).join("")}</tr></thead><tbody>${t.WEEK.map((row, d) => `<tr><th scope="row">${fullDays[d]}</th>${row.map((v) => `<td class="num">${num(v)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
			const traps = Object.entries(t.SERIES).filter(([k]) => DECOYS.includes(k)).map(([k, v]) => [t.KINDS[k], v.reduce((a, b) => a + b, 0)]).filter((r) => r[1]).sort((a, b) => b[1] - a[1]);
			const services = Object.entries(t.SERVICES).map(([k, v]) => [{ ssh: "SSH logins", http: "Websites", mail: "Mail", bind9: "DNS" }[k] || k, v]);
			main.innerHTML = `
				<div class="grid">${block(`<h2>Attacks</h2><p>${hourly ? "per hour" : "per day"}, ${period()}</p>`, `<div class="chart" id="c-a"></div>${numbers(t.LABELS, series, hourly)}`, legend(series))}</div>
				<div class="grid">${block(`<h2>Bans made</h2><p>${hourly ? "per hour" : "per day"}: by CrowdSec, the traps and the repeat-offender rule</p>`, `<div class="chart" id="c-b"></div>${numbers(t.LABELS, bans, hourly)}`)}</div>
				<div class="grid half">
					${block(`<h2>When in the week</h2><p>server time</p>`, `<div class="body" id="heat">${heat}</div>${heatNumbers}`)}
					<div class="grid" style="margin-top:0;align-content:start">
						${block(`<h2>What CrowdSec caught</h2><p>alerts by service</p>`, `<div class="body flush">${rank(services, "--s-crowdsec", "<b>No alerts.</b>CrowdSec raised none in this period.")}</div>`)}
						${block(`<h2>What the traps caught</h2>`, `<div class="body flush">${rank(traps, "--s-decoys", `<b>Nothing yet.</b>The traps caught nothing in ${period()}. Their switches are under <a href="#traps">Traps</a>.`)}</div>`)}
					</div>
				</div>`;
			redraw = () => { columns($("#c-a"), t.LABELS, series, hourly); columns($("#c-b"), t.LABELS, bans, hourly, 150); };
			redraw();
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
				const max = r.CROWDSEC + r.CLOUDFLARE + r.DECOYS || 1;
				const part = (v, k) => (v ? `<i style="--c:var(${k});width:${(v / max) * 100}%"></i>` : "");
				return `<tr><td>${name(r.NAME)}</td><td class="num">${num(r.EVENTS)}</td><td class="num">${num(r.ADDRESSES)}</td><td class="num">${num(r.BANNED)}</td>
					<td><span class="split" aria-hidden="true" data-tip="CrowdSec ${num(r.CROWDSEC)} · Cloudflare ${num(r.CLOUDFLARE)} · traps ${num(r.DECOYS)}">${part(r.CROWDSEC, "--s-crowdsec")}${part(r.CLOUDFLARE, "--s-cloudflare")}${part(r.DECOYS, "--s-decoys")}</span><span class="sr">CrowdSec ${num(r.CROWDSEC)}, Cloudflare ${num(r.CLOUDFLARE)}, traps ${num(r.DECOYS)}</span></td></tr>`;
			}).join("")}</tbody></table></div>`;
			const key = `<div class="legend" style="padding-bottom:8px">${SERIES.map((s) => `<span><i style="--c:var(${s[2]})"></i>${s[1]}</span>`).join("")}</div>`;
			main.innerHTML = `<p class="lede">In ${period()}, attacks came from <b>${plural(g.ADDRESSES, "address", "addresses")}</b> in <b>${plural(g.COUNTRY_COUNT, "country", "countries")}</b> and <b>${plural(g.NETWORK_COUNT, "network", "networks")}</b>. A country says where an address is registered, not who is behind it.</p>
				<div class="grid">${mapBlock(false)}</div>
				<div class="grid half" id="geo">
					${block(`<h2>Countries</h2><p>top ${g.COUNTRIES.length}</p>`, `<div class="body flush">${table(g.COUNTRIES, "Country", (n) => `${esc(country(n))} <span class="mono" style="color:var(--ink-3)">${esc(n === "unknown" ? "" : n)}</span>`)}</div>`, key)}
					${block(`<h2>Networks</h2><p>top ${g.NETWORKS.length}: the provider an address belongs to</p>`, `<div class="body flush">${table(g.NETWORKS, "Network", (n) => esc(n === "unknown" ? "Unknown" : n))}</div>`, key)}
				</div>
				<div class="grid" id="geo-metro">
					${block(`<h2>US metro areas</h2><a class="end" href="#usmap">Live map</a><p>${(g.METROS || []).length ? `top ${(g.METROS || []).length} of ${num(g.METRO_COUNT)} · ` : ""}${num(g.US_PLACED || 0)} of ${plural(g.US_ADDRESSES || 0, "US address", "US addresses")} placed, from their GeoIP position and the Census Bureau's metro and micro areas (CBSA)</p>`,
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
				main.innerHTML = `<p class="lede">Pick one of your ${list.length} websites to see what was aimed at it: the attacks CrowdSec caught in its logs, what Cloudflare stopped for it, and its decoy paths.</p><div style="margin-top:16px">${pick}</div>`;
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
			main.innerHTML = `${pick}<p class="lede" style="margin-top:14px">${lede}</p>` + (s.EVENTS ? `
				<div class="grid">${block(`<h2>Attacks per day</h2>`, `<div class="chart" id="c-s"></div>${numbers(labels, per, false)}`)}</div>
				<div class="grid half">
					${block(`<h2>What was tried</h2>`, `<div class="body flush">${rank(Object.entries(s.ATTACKS), "--s-crowdsec", "")}</div>`)}
					${block(`<h2>Paths asked for</h2>`, `<div class="body flush">${rank(Object.entries(s.PATHS).slice(0, 14).map(([k, v]) => [k, v, `<span class="mono">${esc(k)}</span>`]), "--s-crowdsec", "<b>No paths.</b>The attacks on this site were not requests for pages.")}</div>`)}
				</div>
				<div class="grid">${block(`<h2>Who</h2><p>the addresses with the most attacks on this site</p>`, `<div class="body flush"><div class="scroll"><table><thead><tr><th>Address</th><th>Where</th><th class="num">Attacks</th><th>Caught by</th><th></th></tr></thead><tbody>${s.TOP.map((r) => `<tr><td>${ipLink(r.IP)}</td><td>${esc(country(r.COUNTRY))}<span class="sub">${esc(r.NETWORK)}</span></td><td class="num">${num(r.EVENTS)}</td><td>${esc(r.KINDS.join(", "))}</td><td>${r.BANNED === "yes" ? pill("bad", "ban", "Banned") : ""}</td></tr>`).join("")}</tbody></table></div></div>`)}</div>
				<div class="grid">${block(`<h2>Latest</h2>`, `<div class="body flush">${feed(s.FEED)}</div>`)}</div>` : "");
			bind();
			if (s.EVENTS) { redraw = () => columns($("#c-s"), labels, per, false, 170); redraw(); }
		},

		async address(arg) {
			const mine = state.token;
			const form = `<form class="field" id="find"><label class="sr" for="find-ip">Address</label><input id="find-ip" value="${esc(arg || "")}" placeholder="203.0.113.9" autocomplete="off" spellcheck="false"><button class="btn primary">Look up</button><button type="button" class="btn" id="find-me">My address</button></form>`;
			if (!arg) {
				main.innerHTML = `<p class="lede">Type an address to see everything the server knows about it: where it is from, every attack recorded, every trap it touched, and its bans.</p><div style="margin-top:16px">${form}</div>`;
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
			const marks = (a.BANNED === "yes" ? pill("bad", "ban", "Banned") : lists.length ? pill("bad", "ban", "Blocked by a blocklist") : pill("off", "off", "Not banned")) + (a.OURS === "yes" ? " " + pill("good", "ok", "One of yours") : "");
			const facts = [["Country", country(a.COUNTRY)], ...(a.METRO && a.METRO.NAME ? [["US metro area", `${a.METRO.NAME} (${a.METRO.KIND})`]] : []), ["Network", a.NETWORK || "Unknown"], ["Range", a.RANGE || "Unknown"], ["Attacks recorded", num(a.EVENTS)], ["First seen", day(a.FIRST)], ["Last seen", day(a.LAST)]];
			if (lists.length) facts.push([lists.length === 1 ? "Blocklist" : "Blocklists", lists.join(", ")]);
			if (a.BANNED === "yes") facts.push(["Banned for", reason(a.BAN.REASON) || a.BAN.ORIGIN], ["Ban runs out in", /^8[67]\d{3}h/.test(a.BAN.LEFT) ? "never (for good)" : a.BAN.LEFT.replace(/(\d+h)(\d+m).*/, "$1 $2")]);
			const doing = a.BANNED === "yes"
				? `<button class="btn" data-act="lift">Lift the ban</button><button class="btn" data-act="allow">Lift and never ban again</button>`
				: `<label class="sr" for="for">Ban for</label><select id="for" class="btn"><option>24h</option><option>7d</option><option selected>30d</option><option>for good</option></select><button class="btn danger" data-act="ban">Ban this address</button>${a.OURS === "yes" ? "" : `<button class="btn" data-act="allow">Never ban it</button>`}`;
			main.innerHTML = form + `
				<div class="grid">${block(`<div class="who"><h2>${esc(a.IP)}</h2>${marks}</div>`, `<div class="body"><dl class="facts">${facts.map((f) => `<div><dt>${f[0]}</dt><dd>${esc(f[1])}</dd></div>`).join("")}</dl>
					<div class="actions" style="margin-top:18px" id="doing">${doing}</div>
					${a.OURS === "yes" ? `<p class="note" style="margin-top:10px">Somebody really logged in from this address, or it is on the allowlist, so the traps never ban it.</p>` : ""}</div>`)}</div>
				${whereBlock(a.GEO)}
				${a.EVENTS ? `<div class="grid half">
					${block(`<h2>Caught by</h2>`, `<div class="body flush">${rank(Object.entries(a.KINDS), "--s-bans", "")}</div>`)}
					${block(`<h2>Websites it went for</h2>`, `<div class="body flush">${rank(Object.entries(a.SITES).map(([k, v]) => [k, v, `<a href="#sites/${encodeURIComponent(k)}">${esc(k)}</a>`]), "--s-bans", "<b>None.</b>What it did was not aimed at a website: SSH, mail or a port.")}</div>`)}
				</div>` : ""}
				${a.BANS.length ? `<div class="grid">${block(`<h2>Bans the traps made</h2>`, `<div class="body flush"><table><thead><tr><th>When</th><th>Why</th><th>Now</th></tr></thead><tbody>${a.BANS.map((b) => `<tr><td class="when">${esc(b.TIME)}</td><td>${esc(b.REASON)}</td><td>${esc(b.STATE)}</td></tr>`).join("")}</tbody></table></div>`)}</div>` : ""}
				<div class="grid">${block(`<h2>Everything recorded</h2><p>${a.EVENTS > a.LIST.length ? `the newest ${a.LIST.length} of ${num(a.EVENTS)}` : "newest first"}</p>`, a.EVENTS ? `<div class="body flush">${feed(a.LIST, false)}</div>` : `<p class="empty"><b>Nothing on record.</b>This address never set off CrowdSec, Cloudflare's firewall or a trap in the 400 days the history keeps.</p>`)}</div>`;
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
			out.push(`<p class="lede">In ${period()}, <b>${plural(p.ALERTS, "alert", "alerts")}</b> came from <b>${plural(p.ADDRESSES, "address", "addresses")}</b>, and ${num(p.BANNED)} of those alerts ended in a ban.${since}</p>`);

			out.push(`<div class="grid">${block(`<h2>Repeat offenders</h2><p>caught 3 times or more: each ban ran out and they came back</p>`,
				`<p class="note pad">${auto.ON === "yes" ? `${pill("good", "ok", "Banned automatically")} One caught on 3 separate occasions is banned for 30 days, and for good when it is caught again after that. ${plural(Object.keys(autoBans).length, "address is", "addresses are")} banned this way now. Your own addresses never are.` : `A longer ban stops them. <a href="#traps">Repeat offenders</a> can be banned automatically.`}</p>
				<div class="body flush">${rows([["Address"], ["Caught"], ["Attacks"], ["Now"]], L(p.REPEAT).map((r) => {
					const until = autoBans[r.IP];
					return `<td>${who(r)}</td><td>${r.DAYS > 1 ? `${num(r.ALERTS)} times on ${num(r.DAYS)} days<span class="sub">${day(r.FIRST)} to ${day(r.LAST)}</span>` : `${num(r.ALERTS)} times<span class="sub">${day(r.FIRST)}</span>`}</td><td>${esc(attacks(r.ATTACKS))}</td><td>${until !== undefined ? pill("bad", "ban", +until > 0 ? `Banned until ${day(until)}` : "Banned for good") : `<a href="#address/${encodeURIComponent(r.IP)}">Look up or ban</a>`}</td>`;
				}), 10)}</div>`)}</div>`);

			out.push(`<div class="grid">${block(`<h2>Campaigns</h2><p>several addresses using the same tool or the same list of usernames: one attacker behind many addresses</p>`,
				`<div class="body flush">${rows([["Addresses", 1], ["Attack"], ["What they share"], ["Alerts", 1], ["When"]], L(p.CAMPAIGNS).map((r) =>
					`<td class="num">${num(r.ADDRESSES)}</td><td>${esc(attack(r.ATTACK))}<span class="sub">${r.KIND === "login" ? "logins" : "tool"}${L(r.COUNTRIES).length ? " · " + esc(L(r.COUNTRIES).slice(0, 5).map(country).join(", ")) : ""}</span></td><td class="detail"><span title="${esc(r.MARK)}">${esc(r.MARK)}</span></td><td class="num">${num(r.ALERTS)}</td><td class="when">${day(r.FIRST)} to ${day(r.LAST)}</td>`), 8)}</div>`)}</div>`);

			const net = (first) => [[first], ["Addresses", 1], ["Alerts", 1], ["Attacks"]];
			out.push(`<div class="grid half">
				${block(`<h2>Ranges</h2><p>4 or more attacking addresses in one range. Blocking a range also blocks its honest users, so nothing here is blocked automatically.</p>`,
					`<div class="body flush">${rows(net("Range"), L(p.RANGES).map((r) => `<td><span class="mono">${esc(r.RANGE)}</span><span class="sub">${esc([country(r.COUNTRY), r.NETWORK].filter(Boolean).join(" · ").slice(0, 46))}</span></td><td class="num">${num(r.ADDRESSES)}</td><td class="num">${num(r.ALERTS)}</td><td>${esc(attacks(r.ATTACKS))}</td>`), 6)}</div>`)}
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
					${L(panel.REAL).map((r) => `</p><p class="warnline">${pill("bad", "warn", "Real password")} The real password of ${esc(r.USER)} was typed at the decoy on ${esc(r.TIME)}, from ${esc(r.IP)} (${esc([country(r.COUNTRY), r.NETWORK].filter(Boolean).join(" · "))}). It was not kept and the address was not banned. If that was not them, a stranger knows the password: change it.`).join("")}`,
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
			main.innerHTML = `<p class="lede"><b>${plural(list.length, "ban", "bans")} made on this server</b> ${list.length === 1 ? "stands" : "stand"} right now: ${num(mineCount)} by CrowdSec when it caught an attack, ${num(list.length - mineCount)} by the traps, repeat-offender bans or by hand. The addresses the blocklists block are not in this list (the overview counts them too); they are counted below and under <a href="#blocklists">Blocklists</a>.</p>
				${list.length ? `<div class="grid two">
					${block(`<h2>Every ban</h2><p id="ban-count">${plural(list.length, "ban", "bans")}</p>`, `<div class="body"><form class="field" id="ban-find" role="search"><label class="sr" for="ban-filter">Filter the bans</label><input id="ban-filter" placeholder="Filter by address, reason, country or network" autocomplete="off" spellcheck="false"></form></div>
						<div class="body flush"><div class="scroll"><table><thead><tr><th>Address</th><th>Why</th><th>Runs out</th><th></th></tr></thead><tbody id="ban-rows">${list.map((d) => `<tr data-find="${esc([d.IP, reason(d.REASON), d.REASON, country(d.COUNTRY), d.AS].join(" ").toLowerCase())}"><td>${ipLink(d.IP)}<span class="sub">${esc([country(d.COUNTRY), d.AS].filter(Boolean).join(" · ").slice(0, 46))}</span></td><td>${esc(reason(d.REASON))}<span class="sub">${d.ORIGIN === "crowdsec" ? "CrowdSec" : "added"}</span></td><td class="when">${esc(left(d))}</td><td><button class="btn" data-lift="${esc(d.IP)}">Lift</button></td></tr>`).join("")}</tbody></table></div></div>`)}
					${block(`<h2>By reason</h2>`, `<div class="body flush">${rank(Object.entries(why).sort((a, b) => b[1] - a[1]), "--s-bans", "")}</div>`)}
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

		async devices() {
			const mine = state.token;
			main.innerHTML = block("<h2>Trusted devices</h2>", wait());
			const [d, pcs] = await Promise.all([get("passkeys"), get("computers").catch(() => null)]);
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
			main.innerHTML = `<p class="lede">A passkey turns a phone or computer into a trusted device: signing in from it takes its fingerprint, face or PIN, and the server checks a key that never leaves the device. It can't be phished or copied, and each one shows here with the device it was made on.</p>
				<div class="grid">${block(`<h2>Add this device</h2><p>to ${esc(d.ME)}</p>`, can
					? `<div class="body"><form class="field" id="pk-add"><label class="sr" for="pk-name">Name</label><input id="pk-name" placeholder="Name, e.g. My phone" maxlength="60" autocomplete="off" required><label class="sr" for="pk-pass">Password of ${esc(d.ME)}</label><input id="pk-pass" type="password" placeholder="Password of ${esc(d.ME)}" autocomplete="current-password" required><button class="btn primary">Add passkey</button></form><p class="note" style="margin-top:10px">The password is asked again so that a session left open can't add a device. The browser then asks for this device's fingerprint, face or PIN.</p></div>`
					: `<p class="empty"><b>This browser can't make passkeys.</b>Use a current browser on the phone or computer you want to trust.</p>`)}</div>
				<div class="grid">${block(`<h2>${esc(d.ME)}</h2><p>${plural(me.KEYS.length, "trusted device", "trusted devices")}</p>${me.REQUIRE === "yes" ? pill("good", "ok", "Passkey required") : ""}`, table(me) + requireBox(me))}</div>
				${others.map((u) => `<div class="grid">${block(`<h2>${uLink(u.USER)}</h2><p>${plural(u.KEYS.length, "trusted device", "trusted devices")}</p>${u.REQUIRE === "yes" ? pill("good", "ok", "Passkey required") : ""}`, table(u) + requireBox(u))}</div>`).join("")}
				${pcs ? computers(pcs, when) : ""}`;
			if ($("#pc-code")) $("#pc-code").onsubmit = async (e) => {
				e.preventDefault();
				const btn = e.target.querySelector("button");
				btn.disabled = true;
				const r = await act({ action: "device-code", user: $("#pc-user").value });
				btn.disabled = false;
				if (!r) return;
				const c = r.CODE, base = `${location.origin}/device-check/?code=${encodeURIComponent(c.CODE)}&script=`;
				$("#pc-howto").innerHTML = `<p>Run one of these on the computer within ${c.MINUTES} minutes, as the person who uses it. The script shows everything it read and sends nothing until they answer yes. The code works once.</p>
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
				const drop = e.target.closest("[data-pk-drop]"), name = e.target.closest("[data-pk-name]"), pc = e.target.closest("[data-pc-drop]");
				if (pc) {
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

		async allowlist() {
			const mine = state.token;
			main.innerHTML = block("<h2>Allowlist</h2>", wait());
			const list = await get("allowlist");
			if (mine !== state.token) return;
			const when = (s) => (s ? esc(String(s).replace("T", " ").replace(/:\d\d(\.\d+)?Z?$/, "")) : "");
			main.innerHTML = `<p class="lede">CrowdSec never bans an address or range on this list. Bans it already has are not lifted by adding it. The traps also leave alone every address somebody really logged in from.</p>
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
					? `<div class="body flush"><div class="scroll"><table><thead><tr><th>Zone</th><th>State</th><th class="num">Records</th><th class="num">Proxied</th><th>Copied</th><th>To look at</th></tr></thead><tbody>${zones.map(([name, z]) => `<tr><td>${esc(name)}<span class="sub">${esc(z.USER || "")}${z.IN_HESTIA === "yes" ? "" : " · not in Hestia"}</span></td><td>${state_(z)}</td><td class="num">${num(z.RECORDS)}</td><td class="num">${num(z.PROXIED)}</td><td class="when">${ago(z.SYNCED)}</td><td class="detail">${z.ERROR ? `<span class="bad" title="${esc(z.ERROR)}">${esc(z.ERROR)}</span>` : (z.CONFLICTS || []).length ? `<span title="${esc(z.CONFLICTS.join("\n"))}">${plural(z.CONFLICTS.length, "record differs", "records differ")} at Cloudflare</span>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`
					: `<p class="empty"><b>No zones.</b>Set a Cloudflare token in the panel to copy the DNS zones there.</p>`)}</div>`;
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
			main.innerHTML = `<p class="lede">${allOk ? "CrowdSec and its bouncers are running." : "<b>Something is not running.</b> Look at the parts marked below."}</p>
				<div class="grid">${block(`<h2>Users</h2><p>who else can open this dashboard</p>`, `<div class="body"><label class="check"><input type="checkbox" id="users-access"${d.USERS === "yes" ? " checked" : ""}> Users can sign in here for their own websites</label><p class="note">A user then sees only what is theirs: the attacks aimed at their websites, the visitors of their websites (only what was recorded there) and the accounts that signed in there, and their own sign-ins, passkeys and computers. Bans, allowlists, blocklists, Cloudflare, traps and the server's wider history stay with administrators.</p></div>`)}</div>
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
				</div>`;
			$("#users-access").onchange = async (ev) => {
				ev.target.disabled = true;
				if (!(await act({ action: "users-access", to: ev.target.checked ? "yes" : "no" }))) ev.target.checked = !ev.target.checked;
				ev.target.disabled = false;
			};
		},

		async traps() {
			const mine = state.token;
			main.innerHTML = block("<h2>Traps</h2>", wait());
			const [o, t] = await Promise.all([get("overview"), get("timeline")]);
			if (mine !== state.token) return;
			const caught = { ssh: "ssh-decoy", web: "web-decoy", bait: "bait", tripwire: "tripwire", panel: "panel-decoy", mail: "mail-trap" };
			const what = {
				repeat: "Bans an address CrowdSec catches on 3 separate occasions in 90 days for 30 days, and for good when it is caught again after that.",
				ssh: "A fake SSH door that lets nobody in and records the usernames and passwords typed. Whoever tries one is banned for good.",
				web: "Files no website has and no visitor asks for, such as /.env and /phpinfo.php, in every website. Whoever asks for one is banned on the first request.",
				bait: "Makes decoy files such as /.env hold a made-up login. Whoever tries it later shows that the stolen file was used, and is banned.",
				tripwire: "Ports this server offers to nobody: Telnet, remote desktop, databases. Whoever connects is banned. A server behind a router only sees ports the router passes on.",
				panel: "A login page that looks like the panel's on the port attackers expect it on. It logs nobody in and records what is typed.",
				mail: "Login attempts for mailboxes nobody would have, and mail for addresses nobody was ever given.",
			};
			main.innerHTML = `<p class="lede">Each trap bans for good and never touches an address of your own. Turning one off stops it catching; the bans it made stay.</p>
				<div class="grid">${block(`<h2>Switches</h2><p>caught in ${period()}</p>`, `<ul class="traps" id="traps">${o.SWITCHES.map((s) => {
					const n = caught[s.KEY] ? (t.SERIES[caught[s.KEY]] || []).reduce((a, b) => a + b, 0) : null;
					return `<li><span class="name">${esc(s.NAME)} <span style="color:var(--ink-3);font-weight:400">· ${esc(s.NOTE)}${n === null ? "" : " · " + plural(n, "catch", "catches")}</span></span>
						<span class="what">${what[s.KEY]}</span>
						<span class="state">${s.ON === "yes" ? pill("good", "ok", "On") : pill("off", "off", "Off")}</span>
						<span class="do"><button class="btn${s.ON === "yes" ? " danger" : ""}" data-key="${s.KEY}" data-to="${s.ON === "yes" ? "off" : "on"}">${s.ON === "yes" ? "Turn off" : "Turn on"}</button></span></li>`;
				}).join("")}</ul>`)}</div>`;
			$("#traps").onclick = async (e) => {
				const b = e.target.closest("[data-key]");
				if (!b) return;
				if (b.dataset.to === "off" && !b.classList.contains("sure")) {
					b.classList.add("sure");
					b.textContent = "Yes, turn it off";
					setTimeout(() => { if (b.isConnected) { b.classList.remove("sure"); b.textContent = "Turn off"; } }, 5000);
					return;
				}
				b.disabled = true;
				b.textContent = b.dataset.to === "on" ? "Turning on…" : "Turning off…";
				await act({ action: "switch", key: b.dataset.key, to: b.dataset.to });
				refocus = `#traps [data-key="${b.dataset.key}"]`;
				route();
			};
		},
	};

	/* ---- frame ---- */
	/* the Devices view's computers: those registered with the computer check (v-add-user-device) */
	function computers(pcs, when) {
		const users = pcs.USERS.map((u) => u.USER);
		const adapter = (a) => `<span class="sub"><span class="mono">${esc(a.MAC)}</span> ${esc(a.KIND || a.NAME)}${a.RANDOM === "yes" ? " · locally assigned (may be random)" : ""}${a.CURRENT ? ` · now using <span class="mono">${esc(a.CURRENT)}</span>` : ""}</span>`;
		const row = (u, c) => `<tr><td><b>${esc(c.HOST || c.ID)}</b><span class="sub">${esc([c.MAKER, c.MODEL].filter(Boolean).join(" "))}</span><span class="sub">${esc(c.OS)}</span></td>
			<td>${c.SERIAL ? `<span class="mono">${esc(c.SERIAL)}</span>` : `<span class="sub">not read</span>`}</td>
			<td>${(c.ADAPTERS || []).map(adapter).join("") || `<span class="sub">none</span>`}</td>
			<td>${(c.VISITORS || []).map((x) => `<span class="sub"><a class="mono" href="#visitors/${encodeURIComponent(x.VISITOR)}">${esc(x.VISITOR.slice(0, 8))}</a> ${esc(x.HOW)}</span>`).join("") || `<span class="sub">none yet: run the check from a computer this account signs in on</span>`}</td>
			<td class="when">${when(c.LAST_CHECK)}${c.LAST_IP ? `<span class="sub">${ipLink(c.LAST_IP)}</span>` : ""}<span class="sub">${plural(c.CHECKS || 0, "check", "checks")}, since ${when(c.CREATED)}</span>${(c.CHANGES || []).slice(-3).map((x) => `<span class="sub vi-change">${esc(stamp(x.TS))}: ${esc(x.WHAT)}</span>`).join("")}</td>
			<td><button class="btn" data-pc-drop="${esc(c.ID)}" data-user="${esc(u.USER)}">Remove</button></td></tr>`;
		const has = pcs.USERS.filter((u) => u.DEVICES.length);
		return `<div class="grid">${block(`<h2>Register a computer</h2><p>its hardware addresses and serial number, with the owner's consent</p>`,
			`<div class="body"><p class="note" style="margin-bottom:10px">A browser can't read a computer's MAC addresses or serial number. The computer check is a short script run on the computer itself: it shows what it read, asks before sending, and keeps nothing running.</p>
			<form class="field" id="pc-code"><label class="sr" for="pc-user">Account</label><select id="pc-user">${users.map((u) => `<option${u === pcs.ME ? " selected" : ""}>${esc(u)}</option>`).join("")}</select><button class="btn primary">Make a code</button></form><div id="pc-howto" class="howto"></div></div>`)}</div>
			${has.length ? has.map((u) => `<div class="grid">${block(`<h2>${u.USER === pcs.ME ? esc(u.USER) : uLink(u.USER)}</h2><p>${plural(u.DEVICES.length, "registered computer", "registered computers")}</p>`,
				`<div class="body flush"><div class="scroll"><table><thead><tr><th>Computer</th><th>Serial number</th><th>Network adapters</th><th>Browsers on it</th><th>Last check</th><th></th></tr></thead><tbody>${u.DEVICES.map((c) => row(u, c)).join("")}</tbody></table></div></div>`)}</div>`).join("")
				: `<div class="grid">${block("<h2>Registered computers</h2>", `<p class="empty"><b>None yet.</b>Make a code above and run the check on a computer.</p>`)}</div>`}`;
	}

	const TITLES = { overview: "Overview", time: "Over time", sources: "Where attacks come from", usmap: "US metro map", visitors: "Visitors", sites: "Websites", address: "Look up an address", patterns: "Patterns", bans: "Bans", allowlist: "Allowlist", devices: "Trusted devices", blocklists: "Blocklists", cloudflare: "Cloudflare", status: "Status", traps: "Traps" };
	/* views that show what is there now, not a period */
	const NOW = ["address", "bans", "allowlist", "devices", "blocklists", "cloudflare", "status"];
	let redraw = null;
	/* set before a view is drawn again in place: what to hand the keyboard focus back to */
	let refocus = "";
	async function route(e) {
		const [name, ...rest] = (location.hash.slice(1) || (USER_MODE ? "visitors" : "overview")).split("/");
		const home = USER_MODE ? "visitors" : "overview";
		const view = views[name] && (!USER_MODE || USER_VIEWS.includes(name)) ? name : home, arg = decodeURIComponent(rest.join("/") || "");
		const mine = ++state.token;
		redraw = null;
		main.onclick = main.onchange = null;
		hideTip();
		title.textContent = TITLES[view];
		document.title = `${TITLES[view]} · ${document.body.dataset.name || "Security"} · ${document.body.dataset.host}`;
		document.querySelectorAll(".nav a").forEach((a) => (a.dataset.view === view ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
		/* narrow screens: the sections scroll sideways, keep the current one in sight */
		const strip = $(".nav"), cur = $('.nav a[aria-current="page"]');
		if (cur && strip.scrollWidth > strip.clientWidth) {
			const s = strip.getBoundingClientRect(), c = cur.getBoundingClientRect();
			strip.scrollLeft += c.left - s.left - (s.width - c.width) / 2;
		}
		document.querySelector(".range").style.visibility = NOW.includes(view) ? "hidden" : "";
		$("#lookup").hidden = view === "address" || USER_MODE;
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
	addEventListener("hashchange", route);
	ranges();
	route();
})();
