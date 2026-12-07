/* HestiaCP kit: visitor footprints (v-change-sys-footprint). Sends the browser's layer once per
   browser session: a fingerprint (user agent, screen, languages, time zone, cores, memory, touch,
   canvas and WebGL hashes), the time zone and language. Coordinates only when a page calls
   HestiaFootprint.locate() and the visitor allows it. Does nothing when the feature is off (the
   server answers 404). On the panel it posts to /footprint/collect.php; on a website set up with
   v-add-web-footprint, loaded from /.well-known/hestia-footprint/fp.js, to .../collect. */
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
	if (sent) return;
	const go = () => collect({}).then((ok) => { if (ok) try { sessionStorage.setItem(KEY, "1"); } catch (e) { /* private mode */ } });
	if ("requestIdleCallback" in window) requestIdleCallback(go, { timeout: 3000 });
	else setTimeout(go, 800);
})();
