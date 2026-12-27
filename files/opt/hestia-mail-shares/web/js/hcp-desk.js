/* A remote desktop session with a PC or a Mac, in a window over the security dashboard (loaded by
   hcp-security.js when one opens). A PC's Remote Desktop is shown by IronRDP; a Mac, and a PC whose
   screen is shared with the person at it, by noVNC. Both are kept in remote/.
   Three connections to this server's relay (lib/hcp_mdm_remote.py): "desk" says how the session stands
   and lasts as long as it does; "screen" is the computer's own Remote Desktop or Screen Sharing,
   or the program that shares a PC's screen (device-check/hestia-screen.cs).
   The computer's user name and password go into that second one and are kept nowhere. */
const HERE = new URL("remote/", import.meta.url);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const socket = (path) => `wss://${location.host}/mdm/remote/${path}`;
const load = (path) => import(new URL(path, HERE).href);
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const IDLE = 15 * 60000;

/* What is on the buttons: one set, drawn for a square of 20 */
const GLYPH = {
	touch: '<path d="M8 11.200V5a1.500 1.500 0 0 1 3 0v4.500l3.700.8a1.800 1.800 0 0 1 1.400 2.100l-.6 2.900a2.200 2.200 0 0 1-2.200 1.700H9.900a2.500 2.500 0 0 1-1.900-.9l-3.300-3.900a1.200 1.200 0 0 1 1.700-1.700z"/>',
	mouse: '<rect x="5.500" y="2.800" width="9" height="14.400" rx="4.500"/><path d="M10 6v2.600"/>',
	type: '<rect x="2.300" y="5" width="15.400" height="10" rx="2.200"/><path d="M5.500 8.200h.01M8.500 8.200h.01M11.500 8.200h.01M14.500 8.200h.01M7 11.800h6"/>',
	zoom: '<circle cx="8.800" cy="8.800" r="5.500"/><path d="M12.900 12.900l3.900 3.900M6.500 8.800h4.600"/><path class="plus" d="M8.800 6.500v4.600"/>',
	menu: '<path d="M4 6h12M4 10h12M4 14h12"/>',
	next: '<rect x="2.500" y="3.500" width="10.500" height="8" rx="1.600"/><path d="M7 14.500v.3a1.700 1.700 0 0 0 1.700 1.700h7.100a1.700 1.700 0 0 0 1.700-1.700V10a1.700 1.700 0 0 0-1.700-1.700"/>',
	win: '<rect x="3" y="3" width="14" height="14" rx="3"/><path d="M6.500 13.500h7"/>',
	cad: '<rect x="4.500" y="8.800" width="11" height="8" rx="1.900"/><path d="M7 8.800V6.500a3 3 0 0 1 6 0v2.300"/>',
	give: '<path d="M7.200 4H6a1.800 1.800 0 0 0-1.800 1.800v9.400A1.800 1.800 0 0 0 6 17h8a1.800 1.800 0 0 0 1.800-1.800V5.800A1.800 1.800 0 0 0 14 4h-1.200"/><rect x="7.200" y="2.600" width="5.600" height="2.900" rx="1"/><path d="M10 14V9M7.900 11l2.100-2.100 2.100 2.100"/>',
	take: '<path d="M7.200 4H6a1.800 1.800 0 0 0-1.800 1.800v9.400A1.800 1.800 0 0 0 6 17h8a1.800 1.800 0 0 0 1.800-1.800V5.800A1.800 1.800 0 0 0 14 4h-1.200"/><rect x="7.200" y="2.600" width="5.600" height="2.900" rx="1"/><path d="M10 8.700v5M7.900 11.700l2.100 2.100 2.100-2.100"/>',
	full: '<path d="M3.500 7.300V3.500h3.800M12.700 3.500h3.800v3.800M16.500 12.700v3.800h-3.800M7.300 16.500H3.500v-3.800"/>',
	end: '<path d="M5.200 5.200l9.600 9.600M14.800 5.200l-9.600 9.600"/>',
};
// a button of the session: WHAT it does is an attribute, IT the glyph, NAME what it says
const button = (what, it, name, more = "") => `<button class="rv-b" type="button" ${what} ${more}><svg viewBox="0 0 20 20" aria-hidden="true">${GLYPH[it]}</svg><span>${name}</span></button>`;

/* A PC: IronRDP's own element, asked for its events rather than its menus */
async function windows(stage, key, who, name, hooks) {
	const [, rdp] = await Promise.all([load("ironrdp-0.9.0/iron-remote-desktop.js"), load("ironrdp-0.9.0/iron-remote-desktop-rdp.js")]);
	await rdp.init("ERROR");
	const el = document.createElement("iron-remote-desktop");
	el.setAttribute("scale", "fit");
	el.setAttribute("verbose", "false");
	el.setAttribute("flexcenter", "true");
	// (the element keeps its session to itself, and typing on a phone needs it: taken as it is made)
	let session = null;
	const D = rdp.Backend.DeviceEvent;
	el.module = {
		...rdp.Backend,
		SessionBuilder: function () {
			const b = new rdp.Backend.SessionBuilder(), connect = b.connect.bind(b);
			b.connect = async () => (session = await connect());
			return b;
		},
	};
	const press = (events) => {
		const t = new rdp.Backend.InputTransaction();
		for (const e of events) t.addEvent(e);
		if (session) session.applyInputs(t);
	};
	const ready = new Promise((r) => el.addEventListener("ready", (e) => r(e.detail.irgUserInteraction || e.detail), { once: true }));
	stage.replaceChildren(el);
	const it = await ready;
	// text can be passed on by hand, with the two buttons: never by itself
	it.setEnableClipboard(true);
	it.setEnableAutoClipboard(false);
	let theirs = false;
	it.onClipboardRemoteUpdateCallback(() => { theirs = true; hooks.clip(); });
	// as many points as the window really has, so that text is sharp; Windows scales its own things
	const size = () => {
		const k = Math.min(3, Math.max(1, window.devicePixelRatio || 1)), even = (n) => Math.max(200, Math.min(8192, Math.floor(n * k / 2) * 2));
		return { width: even(stage.clientWidth), height: even(stage.clientHeight), scale: Math.min(500, Math.max(100, Math.round(k * 100))) };
	};
	let s = size();
	const at = who.user.indexOf("\\");
	const config = it.configBuilder()
		.withDestination((name.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "") || "computer") + ":3389")
		.withProxyAddress(socket("screen")).withAuthToken(key)
		.withDesktopSize({ width: s.width, height: s.height })
		.withExtension(rdp.desktopScaleFactor(s.scale))
		.withExtension(rdp.displayControl(true))
		.withExtension(rdp.credentialsCallback(() => ({ username: at < 0 ? who.user : who.user.slice(at + 1), password: who.password, domain: at < 0 ? "" : who.user.slice(0, at) })))
		.build();
	let info;
	try { info = await it.connect(config); } catch (e) {
		const kind = e && typeof e.kind === "function" ? e.kind() : -1, more = kind === 4 && e.rdcleanpathDetails ? e.rdcleanpathDetails() || {} : {};
		try { it.shutdown(); } catch (err) { /* it never began */ }
		throw new Error(kind === 1 || kind === 2 ? "The PC did not accept that user name and password. A PIN does not work here: it has to be the account's password."
			: kind === 3 ? "The PC knows this person, but does not let them in through Remote Desktop. Only administrators and members of “Remote Desktop Users” are."
				: more.errorCode === 105 ? "The PC broke off the secure connection."
					: more.errorCode === 2 || kind === 6 ? "The PC wants another way of signing in than this window has."
						: kind === 4 || kind === 5 ? "The connection to the PC was lost. Try again." : "The PC ended the connection. Try again.");
	}
	it.setVisibility(true);
	const focus = () => el.shadowRoot && el.shadowRoot.querySelector("canvas") && el.shadowRoot.querySelector("canvas").focus({ preventScroll: true });
	focus();
	let timer = 0;
	const fit = () => { clearTimeout(timer); timer = setTimeout(() => {
		const n = size();
		// (a phone's keyboard takes room for a moment: that is no reason for another screen)
		if (hooks.typing() && n.width === s.width && n.height < s.height) return;
		if (n.width === s.width && n.height === s.height && n.scale === s.scale) return;
		s = n;
		// the PC is asked for the new size; what is on the screen until then, or if it can't, is fitted in
		try { it.resize(n.width, n.height, n.scale); it.setScale(1); } catch (e) { /* it ended */ }
	}, 400); };
	const watch = new ResizeObserver(fit);
	watch.observe(stage);
	return {
		over: info.run().then((r) => (r && r.reason ? r.reason() : ""), () => ""),
		focus, canvas: () => el.shadowRoot && el.shadowRoot.querySelector("canvas"),
		keys: { cad: () => it.ctrlAltDel(), win: () => it.metaKey() },
		type: (c) => { const k = { "\b": 0x0e, "\n": 0x1c }[c]; press(k ? [D.keyPressed(k), D.keyReleased(k)] : [D.unicodePressed(c), D.unicodeReleased(c)]); },
		give: () => it.sendClipboardData(), take: async () => { if (!theirs) throw new Error("none"); await it.saveRemoteClipboardData(); theirs = false; },
		stop: () => { watch.disconnect(); clearTimeout(timer); try { it.shutdown(); } catch (e) { /* gone already */ } },
	};
}

/* A PC whose screen is shared speaks as a Mac does, and two keys that no keyboard has ask it for more.
   Its clipboard text is UTF-8 behind a 1 (VNC's own is Latin only) */
const NEXT_SCREEN = 0x0100f8e1, ITS_CLIPBOARD = 0x0100f8e2;
const pack = (t) => {
	const b = new TextEncoder().encode(t);
	if (b.length > 1000000) throw new Error("too much");
	return "\x01" + Array.from(b, (n) => String.fromCharCode(n)).join("");
};
const unpack = (t) => (t[0] === "\x01" ? new TextDecoder().decode(Uint8Array.from(t.slice(1), (c) => c.charCodeAt(0))) : t);
const NOT_IN = {
	login: "The PC did not accept that user name and password. A PIN does not work here: it has to be the account's password.",
	rights: "The PC knows this person, but does not let them use its screen. Administrators, members of “Remote Desktop Users” and whoever is signed in on it may.",
	start: "The user name and password are right, but the PC could not start sharing its screen. Try again.",
};

/* A Mac, or with SHARE a PC's screen: noVNC on a connection this page opened, with the computer's own
   sign-in (user name and password) */
async function vnc(stage, key, who, it, share, touch, hooks) {
	const { default: RFB } = await load("novnc-1.7.0/core/rfb.js");
	const ws = new WebSocket(socket("screen"));
	ws.binaryType = "arraybuffer";
	return new Promise((good, bad) => {
		let rfb = null, up = false, gone = false, why = "", over, text = "", came = null;
		const ended = new Promise((r) => { over = r; });
		const lost = () => bad(new Error(`The connection to the ${it} was lost. Try again.`));
		ws.onclose = ws.onerror = lost;
		ws.onopen = () => ws.send(JSON.stringify({ key }));
		ws.onmessage = () => {
			// it says it is ready, and what follows is the computer: noVNC takes over from here at once
			stage.replaceChildren();
			rfb = new RFB(stage, ws, { shared: true, credentials: { username: who.user, password: who.password } });
			rfb.scaleViewport = true;
			rfb.background = "transparent";
			rfb.showDotCursor = share;	// (its own pointer is in the picture, and comes a moment later)
			rfb.focusOnClick = !touch;	// (a phone's keyboard stays open while something is tapped)
			if (share && touch) rfb.qualityLevel = 4;	// (a phone's screen is small: a lighter picture will do)
			// noVNC leaves the decoder of a film that is over to the browser to clear away; a phone has only a few
			const films = rfb._decoders && rfb._decoders[50], clear = films && films._resetAllContexts;
			const quit = () => { for (const c of Object.values((clear && films._contexts) || {})) try { c._decoder.close(); } catch (e) { /* it never began */ } };
			if (clear) films._resetAllContexts = () => { quit(); clear.call(films); };
			let large = false, mouse = false;
			const how = () => { rfb.scaleViewport = !large; rfb.clipViewport = large; rfb.dragViewport = large && !mouse; rfb.showDotCursor = share && !mouse; };
			rfb.addEventListener("credentialsrequired", () => { why = `The ${it} asks for something else than a user name and password.`; rfb.disconnect(); });
			rfb.addEventListener("securityfailure", (e) => { why = share ? NOT_IN[e.detail.reason] || NOT_IN.start : "The Mac did not accept that user name and password, or does not let this person use Screen Sharing (System Settings, General, Sharing)."; });
			rfb.addEventListener("clipboard", (e) => { text = share ? unpack(e.detail.text) : e.detail.text; if (came) came(text); hooks.clip(); });
			rfb.addEventListener("desktopname", (e) => { if (share) hooks.screens(Number(e.detail.name.split("|")[1]) || 1); });
			rfb.addEventListener("disconnect", () => { gone = true; quit(); over(""); if (!up) bad(new Error(why || `The ${it} ended the connection. Try again.`)); });
			rfb.addEventListener("connect", () => {
				up = true;
				rfb.focus({ preventScroll: true });
				if (share) hooks.clip();
				// asked for when it is wanted, never sent by itself
				const theirs = () => new Promise((r, no) => {
					const late = setTimeout(() => no(new Error("none")), 4000);
					came = (t) => { came = null; clearTimeout(late); if (t) r(t); else no(new Error("none")); };
					rfb.sendKey(ITS_CLIPBOARD, null);
				});
				good({
					over: ended, focus: () => rfb.focus({ preventScroll: true }), canvas: () => stage.querySelector("canvas"),
					keys: { win: () => rfb.sendKey(0xffeb, "MetaLeft"), next: () => rfb.sendKey(NEXT_SCREEN, null) },
					// as large as it really is, moved about with a finger; or all of it in the window
					zoom: (on) => { large = on; how(); },
					// noVNC knows fingers by itself; as a mouse they are taken before it sees them, and the view goes along with the pointer
					taps: true, mouse: (on) => { mouse = on; how(); },
					pan: (x, y) => { const d = rfb._display, was = [d.absX(0), d.absY(0)]; d.viewportChangePos(x, y); return [d.absX(0) - was[0], d.absY(0) - was[1]]; },
					type: (c) => { const n = c.codePointAt(0); rfb.sendKey({ "\b": 0xff08, "\n": 0xff0d }[c] || (n < 256 ? n : 0x1000000 | n), null); },
					give: async () => { const t = await navigator.clipboard.readText(); rfb.clipboardPasteFrom(share ? pack(t) : t); },
					take: async () => {
						// (a browser that wants to hear about it at the click gets a promise of the text)
						if (share && window.ClipboardItem) await navigator.clipboard.write([new ClipboardItem({ "text/plain": theirs().then((t) => new Blob([t], { type: "text/plain" })) })]);
						else if (share) await navigator.clipboard.writeText(await theirs());
						else if (text) await navigator.clipboard.writeText(text);
						else throw new Error("none");
					},
					// (what is still on its way is of no use any more)
					stop: () => { if (gone) return; ws.onmessage = null; try { rfb.disconnect(); } catch (e) { /* gone already */ } },
				});
			});
		};
	});
}

/* Fingers on the screen of a phone or tablet. As a mouse (MOUSE) they push a pointer about, as on a laptop's
   touchpad, which is how small things are hit; otherwise what is under the finger is meant.
   Either way the viewer is handed what a mouse would have done. */
const HOLD = 550, TWICE = 240, SLACK = 9;
function fingers(body, stage, arrow) {
	let live = null, mouse = false, x = 0, y = 0, held = 0;	// where the pointer is, and which button is down
	let on = null, was = null, wait = 0, up = 0, tap = null, part = [0.5, 0.5];
	const canvas = () => live && live.canvas();
	// what of the picture can be seen
	const room = () => {
		const c = canvas(), a = stage.getBoundingClientRect(), b = c ? c.getBoundingClientRect() : a;
		return { l: Math.max(a.left, b.left), t: Math.max(a.top, b.top), r: Math.min(a.right, b.right) - 0.5, b: Math.min(a.bottom, b.bottom) - 0.5 };
	};
	const show = () => {
		const b = body.getBoundingClientRect();
		arrow.toggleAttribute("hidden", !(live && mouse));
		arrow.style.transform = `translate(${x - b.left}px, ${y - b.top}px)`;
		arrow.classList.toggle("down", held > 0);
	};
	const put = (nx, ny) => { const m = room(); x = Math.min(m.r, Math.max(m.l, nx)); y = Math.min(m.b, Math.max(m.t, ny)); part = [(x - m.l) / (m.r - m.l || 1), (y - m.t) / (m.b - m.t || 1)]; show(); };
	// (noVNC puts a sheet over the page while a button is down, and hears the mouse through that)
	const fire = (type, button = 0, more) => {
		const sheet = document.getElementById("noVNC_mouse_capture_elem"), to = sheet && sheet.style.display !== "none" && type !== "wheel" ? sheet : canvas();
		if (!to) return;
		const all = { bubbles: true, composed: true, cancelable: true, view: window, clientX: x, clientY: y, button, buttons: held, ...more };
		// (a mouse event has whole points only, and one of those can be five of the computer's)
		to.dispatchEvent(more ? new WheelEvent(type, all) : new PointerEvent(type, { ...all, pointerType: "mouse" }));
	};
	const BUTTON = [1, 4, 2];	// left, middle, right, as "buttons" counts them
	const press = (b) => { fire("mousemove"); held = BUTTON[b]; fire("mousedown", b); show(); };
	const release = () => {
		clearTimeout(up);
		up = 0;
		if (!held) return;
		const b = BUTTON.indexOf(held);
		held = 0;
		fire("mouseup", b);
		show();
	};
	const click = (b) => { release(); press(b); release(); };
	const buzz = () => { try { navigator.vibrate && navigator.vibrate(12); } catch (e) { /* not on this one */ } };
	const middle = (list) => { let a = 0, b = 0; for (const t of list) { a += t.clientX; b += t.clientY; } return [a / list.length, b / list.length]; };
	const mine = () => live && (mouse || !live.taps);

	const down = (e) => {
		if (!mine()) return;
		e.preventDefault();
		e.stopPropagation();
		const p = middle(e.touches), now = performance.now(), n = e.touches.length;
		if (!on) {
			// a second touch right after a tap: the button is still down, and stays so while the finger moves
			on = { at: p, t: now, x, y, far: 0, n: 1, moved: false, done: false, drag: held > 0 };
			if (up) { clearTimeout(up); up = 0; }
			if (!mouse) {
				const again = tap && now - tap.t < 350 && Math.hypot(p[0] - tap.at[0], p[1] - tap.at[1]) < 40;
				on.at0 = again ? tap.at : p;
				put(...on.at0);
			}
			wait = setTimeout(() => {
				if (!on || on.moved || on.n > 1) return;
				if (on.drag) { on.long = true; buzz(); return; }
				on.done = true;
				buzz();
				click(2);
			}, HOLD);
		}
		if (n > on.n) {
			on.n = n;
			clearTimeout(wait);
			if (n === 2 && !on.moved && on.drag) { release(); on.drag = false; }
		}
		was = { p, t: now, n };
	};
	const move = (e) => {
		if (!mine()) return;
		e.preventDefault();
		e.stopPropagation();
		if (!on || !was) return;
		const p = middle(e.touches), now = performance.now();
		if (e.touches.length !== was.n) { was = { p, t: now, n: e.touches.length }; return; }
		const dx = p[0] - was.p[0], dy = p[1] - was.p[1];
		on.far = Math.max(on.far, Math.hypot(p[0] - on.at[0], p[1] - on.at[1]));
		if (!on.moved) {
			// (a finger never lies quite still; but one that aims at something small sets out slowly)
			if (Math.hypot(dx, dy) < (mouse && on.n === 1 ? SLACK / 3 : SLACK)) return;
			on.moved = true;
			clearTimeout(wait);
			if (!mouse && on.n === 1 && !on.done) { press(0); on.drag = true; }
			// (nothing jumps by what it took to notice)
			was = { p: mouse || on.n > 1 ? p : was.p, t: now, n: was.n };
			if (mouse || on.n > 1) return;
		}
		was = { p, t: now, n: was.n };
		if (on.done) return;
		if (on.n > 1 && !on.drag) {
			// two fingers: what is under the pointer goes along with them
			if (e.touches.length > 1) fire("wheel", 0, { deltaX: -dx * 1.4, deltaY: -dy * 1.4, deltaMode: 0 });
			return;
		}
		if (e.touches.length > 1) return;
		if (!mouse) put(p[0], p[1]);
		else {
			// slowly for what is small, faster for the way there
			const v = Math.hypot(dx, dy) / Math.max(4, now - on.last || 16), k = Math.min(2.6, 0.55 + v * 1.5), m = room();
			let nx = x + dx * k, ny = y + dy * k;
			if (live.pan) {
				// at the edge of what can be seen of the screen in its real size, the view moves on
				const edge = 36, gx = Math.max(0, nx - (m.r - edge)) + Math.min(0, nx - (m.l + edge)), gy = Math.max(0, ny - (m.b - edge)) + Math.min(0, ny - (m.t + edge));
				if ((gx && gx * dx > 0) || (gy && gy * dy > 0)) {
					const [sx, sy] = live.pan(gx * dx > 0 ? Math.round(gx) : 0, gy * dy > 0 ? Math.round(gy) : 0);
					nx -= sx;
					ny -= sy;
				}
			}
			put(nx, ny);
		}
		on.last = now;
		fire("mousemove");
	};
	const end = (e) => {
		if (!mine()) return;
		e.preventDefault();
		e.stopPropagation();
		if (e.touches.length) { was = { p: middle(e.touches), t: performance.now(), n: e.touches.length }; return; }
		clearTimeout(wait);
		const g = on, now = performance.now();
		on = was = null;
		if (!g) return;
		// (a tap that slipped a little is a tap, where the pointer was)
		if (mouse && g.moved && g.n === 1 && !g.drag && g.far < SLACK && now - g.t < 220) { g.moved = false; put(g.x, g.y); }
		if (e.type === "touchcancel" || g.done || g.moved) { release(); tap = null; return; }
		if (g.n > 1) { if (g.n < 4) click(g.n === 2 ? 2 : 1); tap = null; return; }
		if (!mouse) { click(0); tap = { t: now, at: g.at0 }; return; }
		if (g.drag) { release(); if (!g.long) click(0); return; }	// tapped twice
		// the button goes down at once, and up a moment later: if the finger comes back by then, it drags
		press(0);
		up = setTimeout(release, TWICE);
	};
	stage.addEventListener("touchstart", down, { capture: true, passive: false });
	stage.addEventListener("touchmove", move, { capture: true, passive: false });
	stage.addEventListener("touchend", end, { capture: true, passive: false });
	stage.addEventListener("touchcancel", end, { capture: true, passive: false });
	// the phone is turned, its keyboard comes up, the picture gets another size: the pointer stays where it was in it
	const place = () => { if (live && mouse && !on) { const m = room(); put(m.l + part[0] * (m.r - m.l), m.t + part[1] * (m.b - m.t)); } };
	const again = new ResizeObserver(place);
	return {
		// a session begins (or, with nothing, is over); the pointer starts in the middle
		use(l, m) {
			clearTimeout(wait);
			if (live) release();
			clearTimeout(up);
			on = was = tap = null;
			held = up = 0;
			const fresh = l && (l !== live || !mouse);
			live = l;
			mouse = m;
			if (live && live.mouse) live.mouse(mouse);
			again.disconnect();
			if (live) { again.observe(stage); if (canvas()) again.observe(canvas()); }
			if (fresh && mouse) { part = [0.5, 0.5]; place(); fire("mousemove"); } else show();
		},
		stop() { this.use(null, false); again.disconnect(); },
	};
}
const TOLD = {
	mouse: "Slide to move the pointer. Tap to click, tap twice to open. Two fingers scroll, and a tap with two is a right-click. To drag, tap, then touch again and slide.",
	touch: "Tap what you mean. Hold for a right-click, slide to drag, two fingers to scroll.",
};

/* R: what v-add-mdm-remote-session gave (TOKEN, NAME, SPEAKS, MODE). DONE is called when the window closes */
export function openDesk(r, done) {
	const pc = r.SPEAKS === "rdp", share = r.MODE === "share", it = pc || share ? "PC" : "Mac", before = document.activeElement, touch = matchMedia("(pointer: coarse)").matches;
	const box = document.createElement("div");
	box.className = "remote-view desk-view" + (touch ? " by-hand" : "");
	box.setAttribute("role", "dialog");
	box.setAttribute("aria-modal", "true");
	box.setAttribute("aria-label", (share ? "The screen of " : "Remote desktop on ") + r.NAME);
	box.innerHTML = `<div class="remote-who"><b>${esc(r.NAME)}</b><span class="remote-state" role="status">Connecting…</span></div>
		<div class="remote-tools remote-keys" role="toolbar" aria-label="Controls" hidden>
			${touch ? `<span class="desk-how" role="group" aria-label="What a finger on the screen does">${button('data-how="touch"', "touch", "Touch", 'aria-pressed="true"')}${button('data-how="mouse"', "mouse", "Mouse", 'aria-pressed="false"')}</span>${button('data-type="1"', "type", "Keyboard")}` : ""}
			${touch && !pc ? button('data-zoom="1"', "zoom", "Real size", 'aria-pressed="false"') : ""}
			${button('data-menu="1"', "menu", "Menu", 'aria-expanded="false" aria-controls="dk-menu"')}
			<div class="remote-menu" id="dk-menu" role="group" aria-label="Menu">
				${share ? button('data-k="next"', "next", "Next screen", "hidden") : ""}${pc ? button('data-k="cad"', "cad", "Ctrl Alt Del") : ""}${it === "PC" ? button('data-k="win"', "win", "Windows key") : ""}${it === "PC" ? "<hr>" : ""}
				${button('data-c="give"', "give", "Send my clipboard")}${button('data-c="take"', "take", "Get its clipboard", "disabled")}${document.fullscreenEnabled ? `<hr>${button('data-full="1"', "full", "Full screen")}` : ""}
			</div></div>
		${button("", "end", "End session").replace('"rv-b"', '"rv-b desk-end"')}
		${touch ? `<textarea class="desk-type" tabindex="-1" aria-label="Type on ${esc(r.NAME)}" autocapitalize="none" autocomplete="off" autocorrect="off" spellcheck="false"></textarea>` : ""}
		<div class="desk-body"><div class="desk-stage"></div>
		${touch ? `<svg class="desk-arrow" width="22" height="30" viewBox="0 0 22 30" aria-hidden="true" hidden><path d="M1 1v22.5l5.2-4.9 3.6 8.6 4.6-1.9-3.6-8.4h7.4z" fill="#fff" stroke="#000" stroke-width="1.6" stroke-linejoin="round"/></svg><p class="desk-tip" role="status" hidden></p>` : ""}
		<form class="desk-form" hidden><h2>Sign in to ${esc(r.NAME)}</h2>
			<label for="dk-user">User name</label><input id="dk-user" class="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="120" required${it === "PC" ? ' aria-describedby="dk-user-how"' : ""}>
			${it === "PC" ? `<p class="desk-hint" id="dk-user-how">For a Microsoft account, its email address. For a work domain, DOMAIN\\name.</p>` : ""}
			<label for="dk-pass">Password</label><span class="desk-secret"><input id="dk-pass" class="text" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="256" required aria-describedby="dk-error dk-pass-how"><button class="desk-show" type="button" aria-pressed="false" aria-label="Show the password">Show</button></span>
			<p class="desk-error" id="dk-error" role="alert" hidden></p>
			<p class="desk-hint" id="dk-pass-how">${it === "PC" ? "The account's password, not its PIN." : "The password of an account on the Mac."} It goes to the ${it} and is kept nowhere.</p>
			<button class="rv-b rv-main" type="submit"><span>Connect</span></button>
			<p class="desk-hint desk-note">${pc ? "Windows locks the PC's own screen while you are connected, so do this from another device. If somebody else is signed in, Windows asks them first." : share ? "The person at the PC goes on working: you both see and use the same screen. A bar on it shows your name and lets them end this." : "Whoever is at the Mac sees what you do."}</p></form></div>
		<div class="remote-shade" hidden></div>`;
	document.body.appendChild(box);
	const $ = (s) => box.querySelector(s), state = $(".remote-state"), form = $(".desk-form"), stage = $(".desk-stage"), keys = $(".remote-keys"), user = $("#dk-user"), pass = $("#dk-pass");
	let live = null, over = false, wanted = null, last = Date.now(), told = 0, warned = false, calm = "Connected";
	/* on a phone or tablet: fingers as they are, or as a mouse. What was chosen last holds, on this device */
	const hand = touch ? fingers($(".desk-body"), stage, $(".desk-arrow")) : null, tip = $(".desk-tip");
	let how = "touch", fades = 0;
	try { if (localStorage.getItem("hcpDeskFingers") === "mouse") how = "mouse"; } catch (e) { /* private mode */ }
	// a word about what was just done: over the screen on a phone, where the line above has no room for it
	const note = (t, ms) => {
		if (!tip) { say(t); setTimeout(() => { if (live && !warned) say(calm); }, ms); return; }
		clearTimeout(fades);
		tip.hidden = false;
		tip.textContent = t;
		if (ms) fades = setTimeout(() => { tip.hidden = true; }, ms);
	};
	const choose = (h, tell) => {
		how = h;
		for (const b of box.querySelectorAll("[data-how]")) b.setAttribute("aria-pressed", b.dataset.how === how);
		hand.use(live, how === "mouse");
		clearTimeout(fades);
		tip.hidden = true;
		if (live && tell) note(how === "touch" && $('[data-zoom][aria-pressed="true"]') ? "Tap what you mean, slide to move the view. Hold for a right-click." : TOLD[how], 9000);
	};
	const desk = new WebSocket(socket("desk"));
	const send = (m) => { if (desk.readyState === 1) desk.send(JSON.stringify(m)); };
	const say = (t) => { state.textContent = t; };
	const name = (b, t) => { b.querySelector("span").textContent = t; };
	/* what does not fit beside the screen is in a menu; with a mouse and room for it, it all lies open */
	const more = $("[data-menu]"), menu = $(".remote-menu"), shade = $(".remote-shade"), room = matchMedia("(min-width: 1100px) and (min-height: 501px)");
	const unfold = (on, back) => {
		menu.classList.toggle("open", on);
		more.setAttribute("aria-expanded", on);
		shade.hidden = !on;
		if (on && tip) { clearTimeout(fades); tip.hidden = true; }
		if (!on && back) more.focus();
	};
	const fold = () => { box.classList.toggle("folds", touch || !room.matches); unfold(false); };
	fold();
	room.addEventListener("change", fold);
	// (a touch beside it closes it, and does nothing on the computer)
	shade.addEventListener("pointerdown", (e) => { e.preventDefault(); unfold(false, true); });
	/* a phone's keyboard lies over the page: the session takes what is left, so that what is typed can be seen */
	const seen = touch && window.visualViewport;
	const above = () => {
		if (seen.scale > 1.05) return;
		box.style.top = seen.offsetTop + "px";
		box.style.bottom = "auto";
		box.style.height = seen.height + "px";
		box.style.setProperty("--rv-h", seen.height + "px");
		// (sideways the keyboard leaves room for two buttons: the one that puts it away, and the end)
		box.classList.toggle("low", seen.height < 260);
	};
	if (seen) for (const k of ["resize", "scroll"]) seen.addEventListener(k, above);
	const close = () => {
		if (!box.isConnected) return;
		finish("");
		if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
		document.removeEventListener("keydown", trap, true);
		document.removeEventListener("fullscreenchange", wide);
		room.removeEventListener("change", fold);
		if (seen) for (const k of ["resize", "scroll"]) seen.removeEventListener(k, above);
		box.remove();
		if (before && before.isConnected) before.focus();
		if (done) done();
	};
	// the session is over: what is left is why, until the window is closed
	const finish = (why) => {
		if (over) return;
		over = true;
		clearInterval(tick);
		if (hand) { hand.stop(); clearTimeout(fades); tip.hidden = true; }
		if (live) live.stop();
		live = null;
		pass.value = "";
		send({ in: "end" });
		desk.close();
		if (wanted) wanted.bad(new Error(""));
		unfold(false);
		keys.hidden = form.hidden = true;
		stage.replaceChildren();
		say("Ended");
		if (why) { stage.innerHTML = `<p class="desk-over">${esc(why)}</p>`; name($(".desk-end"), "Close"); $(".desk-end").focus(); }
	};
	const ask = (error) => {
		if (over) return;
		unfold(false);
		keys.hidden = true;
		stage.replaceChildren();
		form.hidden = false;
		pass.setAttribute("aria-invalid", !!error);
		$("#dk-pass-how").hidden = !!error;
		$(".desk-error").textContent = error || "";
		$(".desk-error").hidden = !error;
		form.querySelector("[type=submit]").disabled = false;
		say("Waiting for a user name and password");
		(user.value ? pass : user).focus();
	};
	// a way to the computer: the relay asks its helper for one, and gives a key for it
	const way = () => new Promise((good, bad) => { wanted = { good, bad }; send({ in: "open" }); }).finally(() => { wanted = null; });
	desk.onopen = () => send({ token: r.TOKEN });
	desk.onmessage = (e) => {
		let m = {};
		try { m = JSON.parse(e.data); } catch (err) { return; }
		if (m.ended) finish(m.ended);
		else if (m.state === "ready") ask("");
		else if (m.key && wanted) wanted.good(m.key);
		else if (m.no && wanted) wanted.bad(new Error(m.no));
	};
	desk.onclose = () => finish("The connection to the server was lost. Open the session again.");
	const reveal = (on) => { const b = $(".desk-show"); pass.type = on ? "text" : "password"; b.setAttribute("aria-pressed", on); b.textContent = on ? "Hide" : "Show"; };
	$(".desk-show").onclick = () => { reveal(pass.type === "password"); pass.focus(); };
	form.onsubmit = async (e) => {
		e.preventDefault();
		const who = { user: user.value.trim(), password: pass.value };
		if (!who.user || !who.password) return;
		pass.value = "";
		reveal(false);
		form.querySelector("[type=submit]").disabled = true;
		$(".desk-error").hidden = true;
		say(`Reaching the ${it}…`);
		// (there already, so that the picture is asked for in the size it will have)
		keys.hidden = false;
		keys.inert = true;
		let mine = null;
		try {
			const key = await way();
			say("Signing in…");
			// (the picture needs its room before it is asked for; the form lies over it until then)
			const hooks = { typing: () => !!field && document.activeElement === field, clip: () => { $('[data-c="take"]').disabled = false; }, screens: (n) => { $('[data-k="next"]').hidden = n < 2; } };
			mine = await (pc ? windows(stage, key, who, r.NAME, hooks) : vnc(stage, key, who, it, share, touch, hooks));
			who.password = "";
		} catch (err) {
			who.password = "";
			ask(err.message || "That did not work. Try again.");
			return;
		}
		if (over) { mine.stop(); return; }
		live = mine;
		form.hidden = true;
		const zoom = $("[data-zoom]");
		if (zoom) { zoom.setAttribute("aria-pressed", "false"); name(zoom, "Real size"); }
		keys.inert = false;
		calm = "Connected as " + who.user;
		say(calm);
		send({ in: "signed", as: who.user });
		live.focus();
		if (hand) choose(how, true);
		const why = await live.over;
		if (over || live !== mine) return;
		live = null;
		if (hand) choose(how, false);
		mine.stop();
		// (what the relay has to say about it comes first)
		await pause(300);
		ask(`The ${it} ended the session${why && why.length < 200 ? ": " + why.replace(/\.$/, "") : ""}. Sign in to go on, or end it.`);
	};
	/* someone who does something keeps the session going: the relay ends it after 15 quiet minutes */
	const busy = () => {
		last = Date.now();
		if (warned) { warned = false; if (live) say(calm); if (tip && !tip.hidden) tip.hidden = true; }
		if (last - told > 20000) { told = last; send({ in: "busy" }); }
	};
	for (const k of ["pointermove", "pointerdown", "wheel", "keydown"]) box.addEventListener(k, busy, { capture: true, passive: true });
	const tick = setInterval(() => {
		send({ in: "here" });
		if (live && !warned && Date.now() - last > IDLE - 90000) { warned = true; say(touch ? "Ends in a minute: touch the screen to go on" : "Ends in a minute: move the mouse to go on"); if (tip) note(state.textContent, 0); }
	}, 30000);
	/* Tab stays in the window; the keys for the computer go to the computer */
	function trap(e) {
		if (e.key === "Escape" && !shade.hidden) { e.preventDefault(); e.stopPropagation(); unfold(false, true); return; }
		if (e.key !== "Tab" || (live && stage.contains(document.activeElement))) return;
		const all = [...box.querySelectorAll("button, input")].filter((b) => !b.disabled && b.offsetParent);
		const i = all.indexOf(document.activeElement);
		if (!all.length) return;
		e.preventDefault();
		all[(i + (e.shiftKey ? -1 : 1) + all.length) % all.length].focus();
	}
	document.addEventListener("keydown", trap, true);
	/* a phone's own keyboard writes into a field nobody sees; what changes in it is typed on the computer.
	   It is never empty, so that there is always something for its backspace key to take away */
	const field = $(".desk-type");
	if (field) {
		const FILL = "_".repeat(40);
		let had = field.value = FILL;
		field.oninput = () => {
			const now = field.value;
			let same = 0;
			while (same < had.length && same < now.length && had[same] === now[same]) same++;
			if (live) for (const c of "\b".repeat([...had.slice(same)].length) + now.slice(same)) live.type(c);
			had = now;
			if (now.length < 10 || now.length > 300) had = field.value = FILL;
			busy();
		};
	}
	box.addEventListener("click", async (e) => {
		const b = e.target.closest("button");
		if (!b || !live) return;
		if (b === more) { unfold(shade.hidden); if (!shade.hidden && !e.detail) menu.querySelector("button:not([hidden], :disabled)").focus(); return; }
		if (menu.contains(b)) unfold(false);
		if (b.dataset.type) { field.focus({ preventScroll: true }); field.setSelectionRange(field.value.length, field.value.length); return; }
		if (b.dataset.how) { choose(b.dataset.how, true); try { localStorage.setItem("hcpDeskFingers", how); } catch (err) { /* private mode */ } }
		else if (b.dataset.k) live.keys[b.dataset.k]();
		else if (b.dataset.zoom) {
			const on = b.getAttribute("aria-pressed") !== "true";
			live.zoom(on);
			b.setAttribute("aria-pressed", on);
			name(b, on ? "Fit screen" : "Real size");
		}
		else if (b.dataset.full) {
			// in full screen the browser may leave Alt+Tab and the like to the computer
			if (document.fullscreenElement) await document.exitFullscreen().catch(() => {});
			else await box.requestFullscreen().then(() => navigator.keyboard && navigator.keyboard.lock && navigator.keyboard.lock()).catch(() => {});
		} else if (b.dataset.c) {
			try {
				await live[b.dataset.c]();
				note(b.dataset.c === "give" ? `Sent: paste it on the ${it}` : `Copied from the ${it}`, 4000);
			} catch (err) { note(b.dataset.c === "give" ? "Nothing to send, or the browser does not allow it" : `Copy something on the ${it} first`, 4000); }
		} else return;
		if (live) live.focus();
	});
	function wide() { const b = $("[data-full]"); if (b) name(b, document.fullscreenElement ? "Leave full screen" : "Full screen"); }
	document.addEventListener("fullscreenchange", wide);
	$(".desk-end").onclick = close;
}
