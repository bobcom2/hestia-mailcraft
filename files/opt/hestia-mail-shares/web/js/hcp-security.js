/* The security dashboard (web/list/security). Reads data.php, draws the views. No libraries. */
(() => {
	"use strict";
	const $ = (s, r = document) => r.querySelector(s);
	const main = $("#main"), title = $("#title"), tip = $("#tip"), toast = $("#toast");
	const TOKEN = document.body.dataset.token;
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
	const ipLink = (ip) => `<a class="ip" href="#address/${encodeURIComponent(ip)}">${esc(ip)}</a>`;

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

	/* ---- views ---- */
	const views = {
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
				</div>`;
			$("#geo").onpointermove = (e) => { const c = e.target.closest("[data-tip]"); c ? showTip(esc(c.dataset.tip), e.clientX, e.clientY) : hideTip(); };
			$("#geo").onpointerleave = hideTip;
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
			const form = `<form class="field" id="find"><label class="sr" for="find-ip">Address</label><input id="find-ip" value="${esc(arg || "")}" placeholder="203.0.113.9" autocomplete="off" spellcheck="false"><button class="btn primary">Look up</button></form>`;
			if (!arg) {
				main.innerHTML = `<p class="lede">Type an address to see everything the server knows about it: where it is from, every attack recorded, every trap it touched, and its bans.</p><div style="margin-top:16px">${form}</div>`;
			} else {
				main.innerHTML = form + `<div class="grid">${block(`<h2 class="mono">${esc(arg)}</h2>`, wait())}</div>`;
			}
			const bind = () => { $("#find").onsubmit = (e) => { e.preventDefault(); const v = $("#find-ip").value.trim(); if (v) location.hash = "#address/" + encodeURIComponent(v); }; };
			bind();
			if (!arg) { $("#find-ip").focus(); return; }
			const a = await get("address", arg);
			if (mine !== state.token) return;
			const day = (ts) => (ts ? new Date(ts * 1000).toLocaleString("en", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "never");
			const marks = (a.BANNED === "yes" ? pill("bad", "ban", "Banned") : pill("off", "off", "Not banned")) + (a.OURS === "yes" ? " " + pill("good", "ok", "One of yours") : "");
			const facts = [["Country", country(a.COUNTRY)], ["Network", a.NETWORK || "Unknown"], ["Range", a.RANGE || "Unknown"], ["Attacks recorded", num(a.EVENTS)], ["First seen", day(a.FIRST)], ["Last seen", day(a.LAST)]];
			if (a.BANNED === "yes") facts.push(["Banned for", a.BAN.REASON || a.BAN.ORIGIN], ["Ban runs out in", /^8[67]\d{3}h/.test(a.BAN.LEFT) ? "never (for good)" : a.BAN.LEFT.replace(/(\d+h)(\d+m).*/, "$1 $2")]);
			const doing = a.BANNED === "yes"
				? `<button class="btn" data-act="lift">Lift the ban</button><button class="btn" data-act="allow">Lift and never ban again</button>`
				: `<label class="sr" for="for">Ban for</label><select id="for" class="btn"><option>24h</option><option>7d</option><option selected>30d</option><option>for good</option></select><button class="btn danger" data-act="ban">Ban this address</button>${a.OURS === "yes" ? "" : `<button class="btn" data-act="allow">Never ban it</button>`}`;
			main.innerHTML = form + `
				<div class="grid">${block(`<div class="who"><h2>${esc(a.IP)}</h2>${marks}</div>`, `<div class="body"><dl class="facts">${facts.map((f) => `<div><dt>${f[0]}</dt><dd>${esc(f[1])}</dd></div>`).join("")}</dl>
					<div class="actions" style="margin-top:18px" id="doing">${doing}</div>
					${a.OURS === "yes" ? `<p class="note" style="margin-top:10px">Somebody really logged in from this address, or it is on the allowlist, so the traps never ban it.</p>` : ""}</div>`)}</div>
				${a.EVENTS ? `<div class="grid half">
					${block(`<h2>Caught by</h2>`, `<div class="body flush">${rank(Object.entries(a.KINDS), "--s-bans", "")}</div>`)}
					${block(`<h2>Websites it went for</h2>`, `<div class="body flush">${rank(Object.entries(a.SITES).map(([k, v]) => [k, v, `<a href="#sites/${encodeURIComponent(k)}">${esc(k)}</a>`]), "--s-bans", "<b>None.</b>What it did was not aimed at a website: SSH, mail or a port.")}</div>`)}
				</div>` : ""}
				${a.BANS.length ? `<div class="grid">${block(`<h2>Bans the traps made</h2>`, `<div class="body flush"><table><thead><tr><th>When</th><th>Why</th><th>Now</th></tr></thead><tbody>${a.BANS.map((b) => `<tr><td class="when">${esc(b.TIME)}</td><td>${esc(b.REASON)}</td><td>${esc(b.STATE)}</td></tr>`).join("")}</tbody></table></div>`)}</div>` : ""}
				<div class="grid">${block(`<h2>Everything recorded</h2><p>${a.EVENTS > a.LIST.length ? `the newest ${a.LIST.length} of ${num(a.EVENTS)}` : "newest first"}</p>`, a.EVENTS ? `<div class="body flush">${feed(a.LIST, false)}</div>` : `<p class="empty"><b>Nothing on record.</b>This address never set off CrowdSec, Cloudflare's firewall or a trap in the 400 days the history keeps.</p>`)}</div>`;
			bind();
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
	const TITLES = { overview: "Overview", time: "Over time", sources: "Where attacks come from", sites: "Websites", address: "Look up an address", traps: "Traps" };
	let redraw = null;
	/* set before a view is drawn again in place: what to hand the keyboard focus back to */
	let refocus = "";
	async function route(e) {
		const [name, ...rest] = (location.hash.slice(1) || "overview").split("/");
		const view = views[name] ? name : "overview", arg = decodeURIComponent(rest.join("/") || "");
		const mine = ++state.token;
		redraw = null;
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
		document.querySelector(".range").style.visibility = view === "address" ? "hidden" : "";
		$("#lookup").hidden = view === "address";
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
