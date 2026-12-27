/* A remote desktop session with a PC or a Mac, in a window over the security dashboard (loaded by
   hcp-security.js when one opens). A PC is shown by IronRDP, a Mac by noVNC, both kept in remote/.
   Three connections to this server's relay (lib/hcp_mdm_remote.py): "desk" says how the session stands
   and lasts as long as it does; "screen" is the computer's own Remote Desktop or Screen Sharing.
   The computer's user name and password go into that second one and are kept nowhere. */
const HERE = new URL("remote/", import.meta.url);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const socket = (path) => `wss://${location.host}/mdm/remote/${path}`;
const load = (path) => import(new URL(path, HERE).href);
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const IDLE = 15 * 60000;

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
		if (n.width === s.width && n.height === s.height && n.scale === s.scale) return;
		s = n;
		// the PC is asked for the new size; what is on the screen until then, or if it can't, is fitted in
		try { it.resize(n.width, n.height, n.scale); it.setScale(1); } catch (e) { /* it ended */ }
	}, 400); };
	const watch = new ResizeObserver(fit);
	watch.observe(stage);
	return {
		over: info.run().then((r) => (r && r.reason ? r.reason() : ""), () => ""),
		focus, keys: { cad: () => it.ctrlAltDel(), win: () => it.metaKey() },
		type: (c) => { const k = { "\b": 0x0e, "\n": 0x1c }[c]; press(k ? [D.keyPressed(k), D.keyReleased(k)] : [D.unicodePressed(c), D.unicodeReleased(c)]); },
		give: () => it.sendClipboardData(), take: async () => { if (!theirs) throw new Error("none"); await it.saveRemoteClipboardData(); theirs = false; },
		stop: () => { watch.disconnect(); clearTimeout(timer); try { it.shutdown(); } catch (e) { /* gone already */ } },
	};
}

/* A Mac: noVNC on a connection this page opened, with the Mac's own sign-in (user name and password) */
async function mac(stage, key, who, name, hooks) {
	const { default: RFB } = await load("novnc-1.7.0/core/rfb.js");
	const ws = new WebSocket(socket("screen"));
	ws.binaryType = "arraybuffer";
	return new Promise((good, bad) => {
		let rfb = null, up = false, why = "", over, text = "";
		const ended = new Promise((r) => { over = r; });
		const lost = () => bad(new Error("The connection to the Mac was lost. Try again."));
		ws.onclose = ws.onerror = lost;
		ws.onopen = () => ws.send(JSON.stringify({ key }));
		ws.onmessage = () => {
			// it says it is ready, and what follows is the Mac: noVNC takes over from here at once
			stage.replaceChildren();
			rfb = new RFB(stage, ws, { shared: true, credentials: { username: who.user, password: who.password } });
			rfb.scaleViewport = true;
			rfb.background = "transparent";
			rfb.addEventListener("credentialsrequired", () => { why = "The Mac asks for something else than a user name and password."; rfb.disconnect(); });
			rfb.addEventListener("securityfailure", () => { why = "The Mac did not accept that user name and password, or does not let this person use Screen Sharing (System Settings, General, Sharing)."; });
			rfb.addEventListener("clipboard", (e) => { text = e.detail.text; hooks.clip(); });
			rfb.addEventListener("disconnect", () => { over(""); if (!up) bad(new Error(why || "The Mac ended the connection. Try again.")); });
			rfb.addEventListener("connect", () => {
				up = true;
				rfb.focus({ preventScroll: true });
				good({
					over: ended, focus: () => rfb.focus({ preventScroll: true }), keys: {},
					type: (c) => { const n = c.codePointAt(0); rfb.sendKey({ "\b": 0xff08, "\n": 0xff0d }[c] || (n < 256 ? n : 0x1000000 | n), null); },
					give: async () => rfb.clipboardPasteFrom(await navigator.clipboard.readText()),
					take: async () => { if (!text) throw new Error("none"); await navigator.clipboard.writeText(text); },
					stop: () => { try { rfb.disconnect(); } catch (e) { /* gone already */ } },
				});
			});
		};
	});
}

/* R: what v-add-mdm-remote-session gave (TOKEN, NAME, SPEAKS). DONE is called when the window closes */
export function openDesk(r, done) {
	const pc = r.SPEAKS === "rdp", it = pc ? "PC" : "Mac", before = document.activeElement, touch = matchMedia("(pointer: coarse)").matches;
	const box = document.createElement("div");
	box.className = "remote-view desk-view";
	box.setAttribute("role", "dialog");
	box.setAttribute("aria-modal", "true");
	box.setAttribute("aria-label", "Remote desktop on " + r.NAME);
	box.innerHTML = `<div class="remote-bar"><b>${esc(r.NAME)}</b><span class="remote-state" role="status">Connecting…</span>
		<span class="remote-keys" hidden>${touch ? `<button class="btn" type="button" data-type="1">Keyboard</button>` : ""}${pc ? `<button class="btn" type="button" data-k="cad">Ctrl Alt Del</button><button class="btn" type="button" data-k="win">Windows key</button>` : ""}<button class="btn" type="button" data-c="give">Send my clipboard</button><button class="btn" type="button" data-c="take" disabled>Get its clipboard</button><button class="btn" type="button" data-full="1">Full screen</button></span>
		<button class="btn danger desk-end" type="button">End session</button></div>
		${touch ? `<textarea class="desk-type" tabindex="-1" aria-label="Type on ${esc(r.NAME)}" autocapitalize="none" autocomplete="off" autocorrect="off" spellcheck="false"></textarea>` : ""}
		<div class="desk-body"><div class="desk-stage"></div>
		<form class="desk-form" hidden><h2>Sign in to ${esc(r.NAME)}</h2><p class="desk-error" role="alert" hidden></p>
			<label for="dk-user">User name</label><input id="dk-user" class="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="120" required>
			${pc ? `<p class="desk-hint">For a Microsoft account, its email address. For a work domain, DOMAIN\\name.</p>` : ""}
			<label for="dk-pass">Password</label><input id="dk-pass" class="text" type="password" autocomplete="off" maxlength="256" required>
			<p class="desk-hint">${pc ? "The account's password, not its PIN." : "The password of an account on the Mac."} It goes to the ${it} and is kept nowhere.</p>
			<button class="btn primary">Connect</button>
			<p class="desk-hint">${pc ? "Windows locks the PC's own screen while you are connected, so do this from another device. If somebody else is signed in, Windows asks them first." : "Whoever is at the Mac sees what you do."}</p></form></div>`;
	document.body.appendChild(box);
	const $ = (s) => box.querySelector(s), state = $(".remote-state"), form = $(".desk-form"), stage = $(".desk-stage"), keys = $(".remote-keys"), user = $("#dk-user"), pass = $("#dk-pass");
	let live = null, over = false, wanted = null, last = Date.now(), told = 0, warned = false;
	const desk = new WebSocket(socket("desk"));
	const send = (m) => { if (desk.readyState === 1) desk.send(JSON.stringify(m)); };
	const say = (t) => { state.textContent = t; };
	const close = () => {
		if (!box.isConnected) return;
		finish("");
		if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
		document.removeEventListener("keydown", trap, true);
		box.remove();
		if (before && before.isConnected) before.focus();
		if (done) done();
	};
	// the session is over: what is left is why, until the window is closed
	const finish = (why) => {
		if (over) return;
		over = true;
		clearInterval(tick);
		if (live) live.stop();
		live = null;
		pass.value = "";
		send({ in: "end" });
		desk.close();
		if (wanted) wanted.bad(new Error(""));
		keys.hidden = form.hidden = true;
		stage.replaceChildren();
		say("Ended");
		if (why) { stage.innerHTML = `<p class="desk-over">${esc(why)}</p>`; $(".desk-end").textContent = "Close"; $(".desk-end").focus(); }
	};
	const ask = (error) => {
		if (over) return;
		keys.hidden = true;
		stage.replaceChildren();
		form.hidden = false;
		$(".desk-error").textContent = error || "";
		$(".desk-error").hidden = !error;
		form.querySelector("button").disabled = false;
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
	form.onsubmit = async (e) => {
		e.preventDefault();
		const who = { user: user.value.trim(), password: pass.value };
		if (!who.user || !who.password) return;
		pass.value = "";
		form.querySelector("button").disabled = true;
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
			mine = await (pc ? windows : mac)(stage, key, who, r.NAME, { clip: () => { $('[data-c="take"]').disabled = false; } });
			who.password = "";
		} catch (err) {
			who.password = "";
			ask(err.message || "That did not work. Try again.");
			return;
		}
		if (over) { mine.stop(); return; }
		live = mine;
		form.hidden = true;
		keys.inert = false;
		say("Connected as " + who.user);
		send({ in: "signed", as: who.user });
		live.focus();
		const why = await live.over;
		if (over || live !== mine) return;
		live = null;
		mine.stop();
		// (what the relay has to say about it comes first)
		await pause(300);
		ask(`The ${it} ended the session${why && why.length < 200 ? ": " + why.replace(/\.$/, "") : ""}. Sign in to go on, or end it.`);
	};
	/* someone who does something keeps the session going: the relay ends it after 15 quiet minutes */
	const busy = () => {
		last = Date.now();
		if (warned) { warned = false; if (live) say("Connected"); }
		if (last - told > 20000) { told = last; send({ in: "busy" }); }
	};
	for (const k of ["pointermove", "pointerdown", "wheel", "keydown"]) box.addEventListener(k, busy, { capture: true, passive: true });
	const tick = setInterval(() => {
		send({ in: "here" });
		if (live && !warned && Date.now() - last > IDLE - 90000) { warned = true; say("Ends in a minute: move the mouse to go on"); }
	}, 30000);
	/* Tab stays in the window; the keys for the computer go to the computer */
	function trap(e) {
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
		if (b.dataset.type) { field.focus({ preventScroll: true }); field.setSelectionRange(field.value.length, field.value.length); return; }
		if (b.dataset.k) live.keys[b.dataset.k]();
		else if (b.dataset.full) {
			// in full screen the browser may leave Alt+Tab and the like to the computer
			if (document.fullscreenElement) await document.exitFullscreen().catch(() => {});
			else await box.requestFullscreen().then(() => navigator.keyboard && navigator.keyboard.lock && navigator.keyboard.lock()).catch(() => {});
		} else if (b.dataset.c) {
			try {
				await live[b.dataset.c]();
				say(b.dataset.c === "give" ? `Sent: paste it on the ${it}` : `Copied from the ${it}`);
			} catch (err) { say(b.dataset.c === "give" ? "Nothing to send, or the browser does not allow it" : `Copy something on the ${it} first`); }
			setTimeout(() => { if (live && !warned) say("Connected"); }, 4000);
		} else return;
		if (live) live.focus();
	});
	document.addEventListener("fullscreenchange", () => { const b = $("[data-full]"); if (b) b.textContent = document.fullscreenElement ? "Leave full screen" : "Full screen"; });
	$(".desk-end").onclick = close;
}
