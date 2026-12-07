/* HestiaCP kit: visitor footprints (v-change-sys-footprint). Sends the browser's layer once per
   browser session: a fingerprint (user agent, screen, languages, time zone, cores, memory, touch,
   canvas and WebGL hashes), the time zone and language, and the device where the browser tells it
   (model, OS version: client hints). Does nothing when the feature is off (the
   server answers 404). On the panel it posts to /footprint/collect.php without asking (sign-in
   security). On a website (v-add-web-footprint; loaded from /.well-known/hestia-footprint/fp.js,
   posting to .../collect) it first asks the visitor, with a small bar, to share their location for
   security purposes, and sends nothing, location included, unless they agree. */
(() => {
	"use strict";
	const src = (document.currentScript && document.currentScript.src) || "";
	const EP = src.includes("/.well-known/hestia-footprint/") ? "/.well-known/hestia-footprint/collect" : "/footprint/collect.php";
	const KEY = "hcpFootprintSent";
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
		// the panel: its own sign-in security, sent without asking
		if (sent) return;
		const go = () => collect({}).then(mark);
		if ("requestIdleCallback" in window) requestIdleCallback(go, { timeout: 3000 });
		else setTimeout(go, 800);
		return;
	}

	/* A website: nothing is sent until the visitor agrees. A small bar says the site asks for the
	   visitor's location for security purposes; the browser's own question comes only after
	   "Share location". The answer is kept in this browser (a "no" for 180 days). */
	const CONF = window.HCP_FP_CONF || {};
	const CHOICE = "hcpFootprintConsent";
	const ASK_AGAIN = 180 * 86400000;
	if (CONF.gpc === "honor" && navigator.globalPrivacyControl) return;
	let choice = null;
	try { choice = JSON.parse(localStorage.getItem(CHOICE) || "null"); } catch (e) { choice = null; }
	if (choice && choice.v === "no" && Date.now() - (choice.ts || 0) > ASK_AGAIN) choice = null;
	const remember = (v) => { try { localStorage.setItem(CHOICE, JSON.stringify({ v, ts: Date.now() })); } catch (e) { /* private mode */ } };
	const position = () => new Promise((done) => {
		if (!navigator.geolocation) return done(null);
		navigator.geolocation.getCurrentPosition(
			(p) => done({ lat: p.coords.latitude, lng: p.coords.longitude, accuracy_meters: p.coords.accuracy }),
			() => done(null),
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
		return collect(gps ? { consent: "yes", gps } : { consent: "yes" }).then(mark);
	};
	if (choice && choice.v === "no") return;
	if (choice && choice.v === "yes") {
		if (!sent) send(false);
		return;
	}

	const es = /^es\b/i.test(document.documentElement.lang || navigator.language || "");
	const T = es
		? { text: "Por motivos de seguridad, este sitio solicita su ubicación. Nos ayuda a detectar fraudes y a proteger a los visitantes. Se guardan su ubicación y datos básicos de su navegador en el servidor de este sitio.", yes: "Compartir ubicación", no: "No, gracias", label: "Solicitud de ubicación" }
		: { text: "For security purposes, this site asks for your location. It helps us spot fraud and protect visitors. Your location and basic details of your browser are kept on this site's server.", yes: "Share location", no: "No thanks", label: "Location request" };
	function banner() {
		if (document.getElementById("hcp-fp-consent")) return;
		const host = document.createElement("div");
		host.id = "hcp-fp-consent";
		const root = host.attachShadow ? host.attachShadow({ mode: "open" }) : host;
		root.innerHTML = `<style>
			:host { all: initial; }
			.bar { position: fixed; left: 50%; bottom: 16px; transform: translateX(-50%); z-index: 2147483647; box-sizing: border-box;
				width: min(560px, calc(100vw - 24px)); padding: 14px 16px; border-radius: 10px; border: 1px solid #d0d5dd;
				background: #fff; color: #1d2433; box-shadow: 0 8px 28px rgba(16, 24, 40, .18);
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
		</style>
		<div class="bar" role="region" aria-label="${T.label}"><p>${T.text}</p>
			<div class="row"><button type="button" class="no">${T.no}</button><button type="button" class="yes">${T.yes}</button></div></div>`;
		const close = () => host.remove();
		root.querySelector(".yes").addEventListener("click", () => { remember("yes"); close(); send(true); });
		root.querySelector(".no").addEventListener("click", () => { remember("no"); close(); });
		document.body.appendChild(host);
	}
	const show = () => setTimeout(banner, 1200);
	if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", show);
	else show();
})();
