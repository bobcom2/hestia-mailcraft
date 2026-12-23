/* HestiaCP kit: visitor footprints (v-change-sys-footprint). Sends the browser's layer once per
   browser session: a fingerprint (user agent, screen, languages, time zone, cores, memory, touch,
   canvas and WebGL hashes), the time zone and language, and the device where the browser tells it
   (model, OS version: client hints). Does nothing when the feature is off (the
   server answers 404). On the panel it posts to /footprint/collect.php without asking (sign-in
   security; with PANEL_GPS=require it stays covered until the browser shares its location). On a website (v-add-web-footprint; loaded from /.well-known/hestia-footprint/fp.js,
   posting to .../collect) it first asks the visitor, with a small bar, to share their location for
   security purposes, and sends nothing, location included, unless they agree. */
(() => {
	"use strict";
	const src = (document.currentScript && document.currentScript.src) || "";
	const EP = src.includes("/.well-known/hestia-footprint/") ? "/.well-known/hestia-footprint/collect" : "/footprint/collect.php";
	const KEY = "hcpFootprintSent";
	const GPS_KEY = "hcpFootprintGps";
	const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");
	async function sha(text) {
		try {
			return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text))));
		} catch (e) {
			let h = 0;
			for (const c of String(text)) h = (h * 31 + c.charCodeAt(0)) | 0;
			return "x" + (h >>> 0).toString(16);
		}
	}
	function canvas() {
		try {
			const c = document.createElement("canvas");
			c.width = 240;
			c.height = 60;
			const g = c.getContext("2d");
			g.textBaseline = "top";
			g.font = "16px Arial";
			g.fillStyle = "#f60";
			g.fillRect(100, 1, 62, 20);
			g.fillStyle = "#069";
			g.fillText("HestiaCP fp ☕ 1.0", 2, 15);
			g.fillStyle = "rgba(102, 204, 0, 0.7)";
			g.fillText("HestiaCP fp ☕ 1.0", 4, 17);
			return c.toDataURL();
		} catch (e) {
			return "";
		}
	}
	function webgl() {
		try {
			const gl = document.createElement("canvas").getContext("webgl");
			if (!gl) return {};
			const d = gl.getExtension("WEBGL_debug_renderer_info");
			const params = [gl.MAX_TEXTURE_SIZE, gl.MAX_RENDERBUFFER_SIZE, gl.MAX_VIEWPORT_DIMS, gl.ALIASED_LINE_WIDTH_RANGE, gl.MAX_VERTEX_ATTRIBS, gl.SHADING_LANGUAGE_VERSION];
			return {
				vendor: String(d ? gl.getParameter(d.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR)),
				renderer: String(d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)),
				params: params.map((p) => String(gl.getParameter(p))).join("|"),
			};
		} catch (e) {
			return {};
		}
	}
	/* the device, where the browser tells it (Chromium's client hints): the model of an Android
	   phone, the real Windows or macOS version, whether it is a phone or tablet */
	async function device() {
		try {
			const u = navigator.userAgentData;
			if (!u || !u.getHighEntropyValues) return null;
			const h = await u.getHighEntropyValues(["model", "platform", "platformVersion", "architecture", "bitness", "formFactors"]);
			return { model: String(h.model || "").slice(0, 64), platform: String(h.platform || u.platform || "").slice(0, 32), platformVersion: String(h.platformVersion || "").slice(0, 32), architecture: String(h.architecture || "").slice(0, 16), bitness: String(h.bitness || "").slice(0, 4), mobile: !!u.mobile, formFactors: (h.formFactors || []).slice(0, 4).map((x) => String(x).slice(0, 16)) };
		} catch (e) {
			return null;
		}
	}
	async function collect(extra) {
		const tz = (Intl.DateTimeFormat().resolvedOptions().timeZone || "").slice(0, 64);
		const wg = webgl();
		const languages = (navigator.languages || []).join(",").slice(0, 200);
		const components = {
			ua: navigator.userAgent,
			platform: navigator.platform || "",
			screen: `${screen.width}x${screen.height}`,
			depth: screen.colorDepth || 0,
			dpr: window.devicePixelRatio || 1,
			languages,
			tz,
			cores: navigator.hardwareConcurrency || 0,
			memory: navigator.deviceMemory || 0,
			touch: navigator.maxTouchPoints || 0,
			canvas: await sha(canvas()),
			webgl_vendor: wg.vendor || "",
			webgl_renderer: wg.renderer || "",
			webgl: await sha(wg.params || ""),
		};
		const body = {
			components,
			hash: await sha(JSON.stringify(Object.keys(components).sort().map((k) => [k, components[k]]))),
			tz,
			tz_offset: -new Date().getTimezoneOffset(),
			language: navigator.language || "",
			languages,
			route: location.pathname.slice(0, 300),
			referrer: document.referrer.slice(0, 300),
			device: await device(),
			...extra,
		};
		try {
			const r = await fetch(EP, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), keepalive: true });
			return r.ok;
		} catch (e) {
			return false;
		}
	}
	/* gives ROOT its CSS. A website's Content-Security-Policy may refuse a <style> in
	   the page, and the bar would lie unstyled at its end: a constructed sheet is not refused */
	function style(root, css) {
		try {
			const sheet = new CSSStyleSheet();
			sheet.replaceSync(css);
			root.adoptedStyleSheets = [sheet];
		} catch (e) { // an older browser
			const el = document.createElement("style");
			el.textContent = css;
			root.prepend(el);
		}
	}
	/* the panel's requirement: a cover over the page until the browser shares where it is */
	function gate() {
		const where = () => new Promise((done) => {
			if (!navigator.geolocation) return done({ error: "none" });
			navigator.geolocation.getCurrentPosition(
				(p) => done({ gps: { lat: p.coords.latitude, lng: p.coords.longitude, accuracy_meters: p.coords.accuracy } }),
				(e) => done({ error: e && e.code === 1 ? "denied" : "unavailable" }),
				{ enableHighAccuracy: true, timeout: 20000, maximumAge: 60000 },
			);
		});
		const host = document.createElement("div");
		host.id = "hcp-fp-gate";
		const root = host.attachShadow ? host.attachShadow({ mode: "open" }) : host;
		const box = document.createElement("div");
		style(root, `
			:host { all: initial; }
			.cover { position: fixed; inset: 0; z-index: 2147483647; display: grid; place-items: center; padding: 20px; box-sizing: border-box;
				background: rgba(12, 16, 24, .72); backdrop-filter: blur(6px); -webkit-backdrop-filter: blur(6px);
				font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
			.card { box-sizing: border-box; width: min(460px, 100%); padding: 26px 24px 22px; border-radius: 14px; background: #fff; color: #1d2433;
				border: 1px solid #d0d5dd; box-shadow: 0 18px 50px rgba(0, 0, 0, .35); }
			svg { width: 34px; height: 34px; color: #1f5fd6; }
			h1 { font-size: 19px; line-height: 1.3; margin: 10px 0 8px; }
			p { margin: 0 0 12px; }
			.small { font-size: 13px; color: #5b6475; }
			.msg { margin: 0 0 14px; padding: 10px 12px; border-radius: 8px; background: #fff4e5; color: #7a4100; font-size: 14px; }
			.msg:empty { display: none; }
			button { font: inherit; font-weight: 600; width: 100%; padding: 11px 14px; border-radius: 9px; cursor: pointer; border: 1px solid #1f5fd6; background: #1f5fd6; color: #fff; }
			button[disabled] { opacity: .65; cursor: progress; }
			button:focus-visible { outline: 3px solid #8fb3ff; outline-offset: 2px; }
			@media (prefers-color-scheme: dark) {
				.card { background: #1b1f27; color: #e7eaf0; border-color: #343b48; }
				.small { color: #a3abba; }
				.msg { background: #3a2a12; color: #ffd8a8; }
				svg { color: #6c9cff; }
				button { background: #3b7cf5; border-color: #3b7cf5; }
			}
		`);
		box.innerHTML = `<div class="cover"><div class="card" role="dialog" aria-modal="true" aria-labelledby="t" aria-describedby="d">
			<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5.5c0 4.3-2.9 7.9-7 9.5-4.1-1.6-7-5.2-7-9.5V6l7-3z"/><circle cx="12" cy="11" r="2.5"/></svg>
			<h1 id="t">Share your location to continue</h1>
			<p id="d">This server hosts websites and mail, so every visit to its control panel is checked against where it comes from. That keeps your account protected if someone else gets your password.</p>
			<p class="small">Your location is kept on this server with your sign-in history, for security only. You're asked once each time you open the browser.</p>
			<p class="msg" role="alert"></p>
			<button type="button">Share location</button>
		</div></div>`;
		root.appendChild(box);
		const btn = root.querySelector("button");
		const msg = root.querySelector(".msg");
		const lock = (on) => {
			document.documentElement.style.overflow = on ? "hidden" : "";
			if (document.body) document.body.inert = on;
		};
		const open = () => {
			lock(false);
			host.remove();
		};
		const tryIt = async () => {
			btn.disabled = true;
			btn.textContent = "Finding your location…";
			msg.textContent = "";
			const r = await where();
			if (r.gps) {
				const ok = await collect({ gps: r.gps, required: "yes" });
				mark(ok);
				try { sessionStorage.setItem(GPS_KEY, "1"); } catch (e) { /* private mode */ }
				return open();
			}
			btn.disabled = false;
			btn.textContent = "Try again";
			msg.textContent = r.error === "denied"
				? "Location is blocked for this site. Allow it in your browser's site settings (the icon to the left of the address), then press Try again."
				: r.error === "none"
					? "This browser can't share a location. Open the panel in a current browser."
					: "Your device couldn't find its location. Turn on location services (and Wi-Fi on a computer), then press Try again.";
		};
		btn.addEventListener("click", tryIt);
		document.documentElement.appendChild(host);
		lock(true);
		btn.focus();
		// allowed before: the browser answers without asking again
		if (navigator.permissions && navigator.permissions.query) {
			navigator.permissions.query({ name: "geolocation" }).then((st) => { if (st.state === "granted") tryIt(); }).catch(() => {});
		}
	}

	/* for a page that offers something that needs the visitor's place: asks the browser for it */
	window.HestiaFootprint = {
		locate() {
			return new Promise((done) => {
				if (!navigator.geolocation) return done(false);
				navigator.geolocation.getCurrentPosition(
					(p) => collect({ gps: { lat: p.coords.latitude, lng: p.coords.longitude, accuracy_meters: p.coords.accuracy } }).then(done),
					() => done(false),
					{ enableHighAccuracy: true, timeout: 15000, maximumAge: 60000 },
				);
			});
		},
	};
	let sent = false;
	try { sent = sessionStorage.getItem(KEY) === "1"; } catch (e) { /* private mode */ }
	const mark = (ok) => { if (ok) try { sessionStorage.setItem(KEY, "1"); } catch (e) { /* private mode */ } };
	if (EP === "/footprint/collect.php") {
		// the panel (and the security dashboard): its own sign-in security, sent without asking.
		// With PANEL_GPS=require the page stays covered until the browser shares its location.
		let located = false;
		try { located = sessionStorage.getItem(GPS_KEY) === "1"; } catch (e) { /* private mode */ }
		const plain = () => {
			if (sent) return;
			const go = () => collect({}).then(mark);
			if ("requestIdleCallback" in window) requestIdleCallback(go, { timeout: 3000 });
			else setTimeout(go, 800);
		};
		if (located) return;
		fetch(EP, { credentials: "same-origin", cache: "no-store" })
			.then((r) => (r.ok ? r.json() : {}))
			.catch(() => ({}))
			.then((c) => (c && c.gps === "require" ? gate() : plain()));
		return;
	}

	/* A website: nothing is sent until the visitor agrees. A small bar says the site asks for the
	   visitor's location for security purposes; the browser's own question comes only after
	   "Share location". The answer is kept in this browser (a "no" for 180 days). A "yes" that
	   gave no location is asked again on a later visit, unless the browser or the website's own
	   Permissions-Policy header blocks location: then the browser would not ask anyway. */
	const CONF = window.HCP_FP_CONF || {};
	const CHOICE = "hcpFootprintConsent";
	const ASK_AGAIN = 180 * 86400000;
	if (CONF.gpc === "honor" && navigator.globalPrivacyControl) return;
	let choice = null;
	try { choice = JSON.parse(localStorage.getItem(CHOICE) || "null"); } catch (e) { choice = null; }
	if (choice && choice.v === "no" && Date.now() - (choice.ts || 0) > ASK_AGAIN) choice = null;
	const remember = (v, located) => { try { localStorage.setItem(CHOICE, JSON.stringify({ v, ts: Date.now(), located: !!located })); } catch (e) { /* private mode */ } };
	const policy = document.permissionsPolicy || document.featurePolicy;
	const forbidden = !!(policy && policy.allowsFeature && !policy.allowsFeature("geolocation"));
	let refused = false;
	const position = () => new Promise((done) => {
		if (!navigator.geolocation) return done(null);
		navigator.geolocation.getCurrentPosition(
			(p) => done({ lat: p.coords.latitude, lng: p.coords.longitude, accuracy_meters: p.coords.accuracy }),
			(e) => { refused = !!e && e.code === 1; done(null); },
			{ enableHighAccuracy: true, timeout: 15000, maximumAge: 300000 },
		);
	});
	const send = async (ask) => {
		let gps = null;
		if (ask) gps = await position();
		else if (navigator.permissions && navigator.permissions.query) {
			try {
				// asked before and allowed: the browser answers without asking again
				if ((await navigator.permissions.query({ name: "geolocation" })).state === "granted") gps = await position();
			} catch (e) { /* no permissions API */ }
		}
		if (gps) remember("yes", true);
		collect(gps ? { consent: "yes", gps } : { consent: "yes" }).then(mark);
		return !!gps;
	};
	const permission = async () => {
		try { return (await navigator.permissions.query({ name: "geolocation" })).state; } catch (e) { return "prompt"; }
	};
	if (choice && choice.v === "no") return;


	const es = /^es\b/i.test(document.documentElement.lang || navigator.language || "");
	const T = es
		? { text: "Por motivos de seguridad, este sitio solicita su ubicación. Nos ayuda a detectar fraudes y a proteger a los visitantes. Se guardan su ubicación y datos básicos de su navegador en el servidor de este sitio.", blocked: "Su navegador bloquea la ubicación para este sitio, por eso no le preguntó. Para compartirla, permita la ubicación en los ajustes del sitio (el icono junto a la dirección) y en los ajustes del teléfono para este navegador, y vuelva a cargar la página.", ok: "Entendido", yes: "Compartir ubicación", no: "No, gracias", label: "Solicitud de ubicación" }
		: { text: "For security purposes, this site asks for your location. It helps us spot fraud and protect visitors. Your location and basic details of your browser are kept on this site's server.", blocked: "Your browser is blocking location for this site, so it didn't ask. To share it, allow location in the site settings (the icon next to the address) and in your phone's settings for this browser, then reload the page.", ok: "OK", yes: "Share location", no: "No thanks", label: "Location request" };
	/* The bar has to float over any website, however it is built. So it is made without innerHTML
	   (Trusted Types refuse it), sits beside <body> and in the browser's top layer (a transformed
	   or scrolling page, or its z-index, would carry it along or cover it), takes nothing from the
	   website's CSS, and comes back when an app that redraws its page (React, Vue, Turbo) drops it. */
	function banner() {
		if (document.getElementById("hcp-fp-consent")) return;
		const make = (tag, cls, text) => {
			const el = document.createElement(tag);
			if (cls) el.className = cls;
			if (text) el.textContent = text;
			return el;
		};
		const host = make("div");
		host.id = "hcp-fp-consent";
		const display = (v) => {
			host.style.setProperty("all", "initial", "important");
			host.style.setProperty("display", v, "important");
		};
		display("block");
		const root = host.attachShadow ? host.attachShadow({ mode: "open" }) : host;
		style(root, `
			.bar { position: fixed; left: 50%; bottom: 16px; bottom: calc(16px + env(safe-area-inset-bottom, 0px)); transform: translateX(-50%); z-index: 2147483647; box-sizing: border-box;
				width: min(560px, calc(100vw - 24px)); max-height: calc(100vh - 32px); overflow: auto; padding: 14px 16px; border-radius: 10px; border: 1px solid #d0d5dd;
				background: #fff; color: #1d2433; box-shadow: 0 8px 28px rgba(16, 24, 40, .18); text-align: start;
				font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
			p { margin: 0 0 12px; }
			.row { display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
			button { font: inherit; font-weight: 600; padding: 8px 14px; border-radius: 7px; cursor: pointer; border: 1px solid #d0d5dd; background: #fff; color: #1d2433; }
			button.yes { background: #1f5fd6; border-color: #1f5fd6; color: #fff; }
			button:focus-visible { outline: 3px solid #8fb3ff; outline-offset: 2px; }
			@media (prefers-color-scheme: dark) {
				.bar { background: #1b1f27; color: #e7eaf0; border-color: #343b48; }
				button { background: #1b1f27; color: #e7eaf0; border-color: #343b48; }
				button.yes { background: #3b7cf5; border-color: #3b7cf5; color: #fff; }
			}
			@media print { .bar { display: none; } }
		`);
		const bar = make("div", "bar");
		bar.setAttribute("role", "region");
		bar.setAttribute("aria-label", T.label);
		const row = make("div", "row");
		const no = make("button", "no", T.no);
		const yes = make("button", "yes", T.yes);
		no.type = yes.type = "button";
		row.append(no, yes);
		bar.append(make("p", "", T.text), row);
		root.appendChild(bar);
		const put = () => {
			document.documentElement.appendChild(host);
			try {
				host.popover = "manual";
				host.showPopover();
			} catch (e) { /* an older browser: its z-index has to do */ }
			// an older browser under a policy that refuses <style>: the least it needs
			if (getComputedStyle(bar).position !== "fixed") bar.style.cssText = "position:fixed;left:12px;right:12px;bottom:16px;z-index:2147483647;padding:14px 16px;border-radius:10px;border:1px solid #d0d5dd;background:#fff;color:#1d2433;font:14px/1.45 system-ui,sans-serif";
		};
		let back = 0;
		const watch = new MutationObserver(() => { if (!host.isConnected && back++ < 20) put(); });
		const close = () => {
			watch.disconnect();
			host.remove();
		};
		let said = false; // the bar now tells that location is blocked: its button only closes it
		root.querySelector(".yes").addEventListener("click", async () => {
			remember("yes");
			display("none"); // the browser's own question comes now
			const asked = Date.now();
			if (await send(true)) return close();
			// refused at once: the browser had it blocked already and showed no question. Where the
			// website itself forbids it, no setting of the visitor's helps, so nothing is said
			if (!refused || forbidden || Date.now() - asked > 600) return close();
			root.querySelector("p").textContent = T.blocked;
			root.querySelector(".yes").remove();
			root.querySelector(".no").textContent = T.ok;
			said = true;
			display("block");
		});
		root.querySelector(".no").addEventListener("click", () => { if (!said) remember("no"); close(); });
		put();
		watch.observe(document, { childList: true });
		watch.observe(document.documentElement, { childList: true });
	}
	function ready() {
		if (window.top !== window) return; // a frame: the page around it asks
		// nothing outside a website's own open dialog can be pressed: the bar waits for it to close
		const busy = () => { try { return !!document.querySelector("dialog:modal"); } catch (e) { return false; } };
		const ask = () => (busy() ? setTimeout(ask, 1000) : banner());
		const show = () => setTimeout(ask, 1200);
		if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", show);
		else show();
	}
	if (choice && choice.v === "yes") {
		if (sent) return;
		if (choice.located || forbidden) send(false);
		else permission().then((state) => { if (state === "prompt") ready(); else send(false); });
		return;
	}
	ready();
})();
