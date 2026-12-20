// Hestia: sign-in screen for MailCraft (JMAP through the local proxy).
// Asks for the email address and password, checks them against /jmap/session, then starts
// MailCraft with the account named and the password handed over through mailcraftJmap.secret(),
// so MailCraft never asks for it itself. The password lives only in this page's memory: a reload,
// a closed tab or the sign-out button (bottom left) signs out. The address is remembered in this browser to fill the form in.
// index.html waits for window.mailcraftSignedIn before it starts the app.
(function () {
	"use strict";
	var EMAIL_KEY = "mailcraft_jmap_email";
	var MAILBOX_KEY = "mailcraft.mailbox.v1"; // MailCraft's own copy of the mailbox (web.rs)
	var UI_KEY = "mailcraft.ui.v1"; // MailCraft's interface settings (web.rs)
	var SESSION = location.origin + "/jmap/session";
	var SHARES = location.origin + "/jmap/shares"; // the mailboxes shared with who signs in
	var SHARED_KEY = "mailcraft_jmap_shared"; // which of them MailCraft's copy was made with
	var ok = /^[^\s@"<>:]+@[^\s@"<>]+\.[^\s@"<>]+$/;

	var start;
	window.mailcraftSignedIn = new Promise(function (resolve) { start = resolve; });

	// Browser autofill (Chrome's suggestions on MailCraft's hidden text field) fires plain
	// Event("keydown"/"input"/"keyup") objects with no key and no inputType. eframe reads those
	// fields unconditionally, which throws in the middle of its input handling and leaves the app
	// stuck until a reload. Catch such events first: drop the fake key presses, and hand the input
	// on as ordinary typing, so the picked text still arrives. (The sign-in form is left alone.)
	function outsideApp(t) {
		return !(t instanceof Element) || !!t.closest("#mc_login, #mc_dialog");
	}
	// A form of the page shown while MailCraft runs (#mc_dialog): what is typed, pasted or
	// clicked in it never reaches MailCraft, which listens for all of it on the whole page.
	["keydown", "keyup", "keypress", "input", "beforeinput", "paste", "copy", "cut", "compositionstart", "compositionupdate",
		"compositionend", "pointerdown", "pointerup", "pointermove", "mousedown", "mouseup", "mousemove", "click", "dblclick",
		"contextmenu", "wheel", "touchstart", "touchmove", "touchend", "focusin", "focusout"].forEach(function (type) {
		// (Registered before MailCraft starts, so ahead of its own listeners on the document.)
		document.addEventListener(type, function (e) {
			if (e.target instanceof Element && e.target.closest("#mc_dialog")) e.stopImmediatePropagation();
		}, false);
	});
	["keydown", "keyup", "keypress"].forEach(function (type) {
		window.addEventListener(type, function (e) {
			if (typeof e.key === "string" || outsideApp(e.target)) return;
			e.stopImmediatePropagation();
		}, true);
	});
	window.addEventListener("input", function (e) {
		var t = e.target;
		if (typeof e.inputType === "string" || !(t instanceof HTMLInputElement) || outsideApp(t)) return;
		e.stopImmediatePropagation();
		t.dispatchEvent(new InputEvent("input", { inputType: "insertText", data: t.value, bubbles: true }));
	}, true);

	function get(key) { try { return localStorage.getItem(key); } catch (e) { return null; } }
	function set(key, value) { try { localStorage.setItem(key, value); } catch (e) {} }
	function drop(key) { try { localStorage.removeItem(key); } catch (e) {} }

	// MailCraft keeps its copy of the mailbox as one text in localStorage, which a browser caps at
	// about 5 MB: a mailbox of any size doesn't fit, isn't kept, and is read from the server again
	// at every start. So that one entry is kept in IndexedDB instead (hundreds of megabytes): what
	// MailCraft reads and writes under MAILBOX_KEY goes to a copy in memory, saved there shortly
	// after each change and when the page is left. MailCraft starts once it is read (`stored`).
	// A browser without IndexedDB keeps localStorage as it was.
	var stored = (function () {
		var mem = null, db = null, timer = null, leaving = false, DB = "mailcraft-hestia", STORE = "kept";
		// Whose copy it is: each account signed in to on this browser has its own
		var owner = null;
		function slot(address) { return MAILBOX_KEY + "|" + String(address).trim().toLowerCase(); }
		var proto = window.Storage && Storage.prototype;
		var none = Promise.resolve();
		none.use = function () { return Promise.resolve(); };
		none.forget = function () { drop(MAILBOX_KEY); return Promise.resolve(); };
		if (!window.indexedDB || !proto) return none;
		var realGet = proto.getItem, realSet = proto.setItem, realRemove = proto.removeItem;
		function mine(storage, key) {
			try { return key === MAILBOX_KEY && storage === window.localStorage; } catch (e) { return false; }
		}
		function save() {
			timer = null;
			if (!db) return;
			try {
				if (owner === null) return;
				var store = db.transaction(STORE, "readwrite").objectStore(STORE);
				if (mem === null) store.delete(slot(owner)); else store.put(mem, slot(owner));
			} catch (e) {}
		}
		function changed() {
			// (While the page is being left there is no later: MailCraft saves once more then.)
			if (leaving) { if (timer !== null) { clearTimeout(timer); } save(); return; }
			if (timer === null) timer = setTimeout(save, 400);
		}
		var ready = new Promise(function (resolve) {
			var open;
			try { open = indexedDB.open(DB, 1); } catch (e) { resolve(); return; }
			open.onupgradeneeded = function () { open.result.createObjectStore(STORE); };
			open.onerror = open.onblocked = function () { resolve(); };
			open.onsuccess = function () {
				db = open.result;
				(function () {
					// From here on the entry lives in memory and IndexedDB
					proto.getItem = function (key) { return mine(this, key) ? mem : realGet.apply(this, arguments); };
					proto.setItem = function (key, value) {
						if (!mine(this, key)) return realSet.apply(this, arguments);
						mem = String(value);
						changed();
					};
					proto.removeItem = function (key) {
						if (!mine(this, key)) return realRemove.apply(this, arguments);
						mem = null;
						changed();
					};
					// Whether a copy is kept, for MailCraft (0.16 asks `key in localStorage`, which
					// doesn't see it here; src/web.rs `stored_present` asks this instead)
					window.mailcraftStoredPresent = function () { return mem !== null; };
					function left() { leaving = true; if (timer !== null) { clearTimeout(timer); save(); } }
					window.addEventListener("beforeunload", left);
					window.addEventListener("pagehide", left);
					window.addEventListener("pageshow", function () { leaving = false; });
					document.addEventListener("visibilitychange", function () {
						if (document.visibilityState === "hidden" && timer !== null) { clearTimeout(timer); save(); }
					});
					// (Asked once: a browser short of space then removes this site's data last.)
					try { if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(function () {}); } catch (e) {}
					resolve();
				})();
			};
		});
		function entry(key) {
			return new Promise(function (resolve) {
				if (!db) { resolve(undefined); return; }
				try {
					var read = db.transaction(STORE, "readonly").objectStore(STORE).get(key);
					read.onsuccess = function () { resolve(read.result); };
					read.onerror = function () { resolve(undefined); };
				} catch (e) { resolve(undefined); }
			});
		}
		function remove(key) {
			try { if (db) db.transaction(STORE, "readwrite").objectStore(STORE).delete(key); } catch (e) {}
		}
		// MailCraft is about to start as `address`: its copy is the one read and written from now on.
		// (The one copy an earlier version of this page kept is its last account's.)
		ready.use = function (address) {
			return ready.then(function () {
				if (timer !== null) { clearTimeout(timer); save(); }
				owner = String(address).trim().toLowerCase();
				mem = null;
				return entry(slot(owner));
			}).then(function (kept) {
				if (!db) {
					// (No IndexedDB after all: the one copy in localStorage, which is the last account's.)
					var before = String(get(EMAIL_KEY) || "").toLowerCase();
					if (before && before !== owner) drop(MAILBOX_KEY);
					return;
				}
				if (typeof kept === "string") { mem = kept; return; }
				var last = String(get(EMAIL_KEY) || "").toLowerCase(), was = null;
				try { was = realGet.call(localStorage, MAILBOX_KEY); } catch (e) {}
				return entry(MAILBOX_KEY).then(function (old) {
					if (last === owner && typeof old === "string") { mem = old; changed(); }
					else if (last === owner && was !== null) { mem = was; changed(); }
					if (last === owner || !last) {
						remove(MAILBOX_KEY);
						try { realRemove.call(localStorage, MAILBOX_KEY); } catch (e) {}
					}
				});
			});
		};
		// The copy of `address` is removed from this browser (signing out, without keeping the mail).
		ready.forget = function (address) {
			return ready.then(function () {
				remove(slot(address));
				if (owner === String(address).trim().toLowerCase()) { mem = null; }
			});
		};
		return ready;
	})();

	// Animations (sign-in card, wrong-password shake, fades, sign-out) follow MailCraft's own option,
	// File › Options › General › Animations ("system", "on" or "off" in mailcraft.ui.v1), which the
	// sign-in page can also switch. "system" follows the device's reduce-motion setting. They play
	// while <html> has the class mc-motion.
	var reduceMotion = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
	function uiState() {
		try {
			var ui = JSON.parse(get(UI_KEY) || "{}");
			return ui && typeof ui === "object" && !Array.isArray(ui) ? ui : {};
		} catch (e) { return {}; }
	}
	function motionPlays() {
		var v = uiState().animations;
		return v === "on" || (v !== "off" && !(reduceMotion && reduceMotion.matches));
	}
	function applyMotion() {
		document.documentElement.classList.toggle("mc-motion", motionPlays());
	}
	function setAnimations(on) {
		// MailCraft reads a partial ui.v1 (every field has a default), so this works before its first run.
		var ui = uiState();
		ui.animations = !on ? "off" : reduceMotion && reduceMotion.matches ? "on" : "system";
		set(UI_KEY, JSON.stringify(ui));
		applyMotion();
	}
	applyMotion();
	if (reduceMotion && reduceMotion.addEventListener) reduceMotion.addEventListener("change", applyMotion);

	function basic(email, password) {
		var bytes = new TextEncoder().encode(email + ":" + password), bin = "";
		for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
		return "Basic " + btoa(bin);
	}

	// The session of a sign-in. A password that is right may still owe a code (the mailbox
	// authenticator: a new address, a new country, a VPN): mfa.js asks for it, then this is
	// asked once more. A token never owes one.
	function session(email, password, again) {
		return fetch(SESSION, {
			headers: { Authorization: basic(email, password) },
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) {
			if (r.status === 403 && !again && window.hcpMfa) {
				return r.text().then(function (text) {
					if (text.indexOf('"mfa"') < 0) throw new Error("Wrong email address or password.");
					return window.hcpMfa.pass(email, basic(email, password)).then(function () { return session(email, password, true); });
				});
			}
			if (r.status === 401 || r.status === 403) throw new Error("Wrong email address or password.");
			if (r.status === 429) throw new Error("Too many attempts. Wait a minute and try again.");
			if (!r.ok) throw new Error("The mail server didn't answer (" + r.status + "). Try again shortly.");
			return r.json();
		}, function () {
			throw new Error("Couldn't reach the mail server. Check your connection.");
		});
	}

	function check(email, password) {
		return session(email, password).then(function (s) {
			if (!s || !s.primaryAccounts || !s.primaryAccounts["urn:ietf:params:jmap:mail"])
				throw new Error("This account has no mailbox on this server.");
			return shared(email, password);
		});
	}

	// The mailboxes other accounts shared with this one (Hestia: Mail, edit the account,
	// "Shared with"). Each opens in MailCraft as an account of its own, under one's own: its mail
	// for who may read it, and for who may only send from it, the folder of what they sent.
	// One of which only some folders were shared ("Shared folders" there) shows those folders.
	function shared(email, password) {
		return fetch(SHARES, {
			headers: { Authorization: basic(email, password) },
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) {
			return r.ok ? r.json() : {};
		}).then(function (answer) {
			var list = (answer.shared || []).filter(function (m) {
				return ok.test(m.address) && (m.access === "read" || m.access === "manage" || m.send === true || folders(m) > 0);
			});
			// The names mail goes out under (Hestia: "Send mail under this name"), by address
			list.fromNames = answer.fromNames && typeof answer.fromNames === "object" ? answer.fromNames : {};
			return list;
		}, function () {
			return []; // signing in doesn't fail over this
		});
	}

	function folders(m) { return Array.isArray(m.folders) ? m.folders.length : 0; }

	// Personal accounts: mailboxes on other mail servers (Gmail, another provider) that the
	// server relays for who is signed in, where its administrator allows it (Hestia:
	// v-change-mailcraft-accounts). {allowed, accounts: [{email, name}]}; nothing where it
	// can't be asked.
	var RELAY = location.origin + "/jmap/relay";
	function personal(email, password) {
		return fetch(RELAY, {
			headers: { Authorization: basic(email, password) },
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) {
			return r.ok ? r.json() : {};
		}).then(function (answer) {
			return {
				allowed: answer.allowed === true,
				accounts: (Array.isArray(answer.accounts) ? answer.accounts : []).filter(function (a) { return a && ok.test(a.email); }),
			};
		}, function () {
			return { allowed: false, accounts: [] };
		});
	}

	// Signing out reloads the page, which forgets the password (it is only held in memory). The
	// copy of the mail MailCraft keeps in this browser stays, so that signing in again finds it and
	// only what is new is read from the server; unless "Keep my mail on this device" was unticked on
	// the sign-in page (someone else's computer). It is then removed on the next load, before
	// MailCraft starts, so a save MailCraft makes while the page unloads can't put it back.
	var SIGNOUT_KEY = "mailcraft_jmap_signout";
	var KEEP_KEY = "mailcraft_jmap_keep"; // "0": remove the copy when signing out
	function keeps() { return get(KEEP_KEY) !== "0"; }
	(function () {
		var whose = null;
		try { whose = sessionStorage.getItem(SIGNOUT_KEY); sessionStorage.removeItem(SIGNOUT_KEY); } catch (e) {}
		if (whose) stored.forget(whose);
	})();

	// Who is signed in on this tab: each account with the token the server gave for it in its
	// password's place (/jmap/login), and which one is in view. Kept for as long as the tab is
	// open (sessionStorage): a reload comes back signed in, a closed tab is signed out. A token
	// is good for that one mailbox, until it is signed out of or half a day without use.
	var SESSIONS_KEY = "mailcraft_jmap_sessions", ACTIVE_KEY = "mailcraft_jmap_active";
	function sessions() {
		try {
			var list = JSON.parse(sessionStorage.getItem(SESSIONS_KEY) || "[]");
			return Array.isArray(list) ? list.filter(function (x) { return x && ok.test(x.email) && typeof x.token === "string"; }) : [];
		} catch (e) { return []; }
	}
	function keepSessions(list, active) {
		try {
			sessionStorage.setItem(SESSIONS_KEY, JSON.stringify(list));
			if (active) sessionStorage.setItem(ACTIVE_KEY, active); else sessionStorage.removeItem(ACTIVE_KEY);
		} catch (e) {}
	}
	function activeSession() {
		var list = sessions(), active = "";
		try { active = String(sessionStorage.getItem(ACTIVE_KEY) || "").toLowerCase(); } catch (e) {}
		return list.filter(function (x) { return x.email.toLowerCase() === active; })[0] || list[0] || null;
	}
	// Admin mailbox SSO (Hestia panel: Mail, edit an account, "Open mailbox"). The panel sends
	// the admin here with ?sso=<one-time ticket>, traded at /jmap/sso for a session token
	// (proxy sso.py). The session is marked with its mode ("read" or "full"); a strip at the
	// top says whose mailbox it is and how it was opened. The owner's mail isn't kept on the
	// admin's device: removed at sign-out, and at the next load of any tab that hasn't it open.
	var SSO_URL = location.origin + "/jmap/sso", SSO_FORGET_KEY = "mailcraft_sso_forget";
	function ssoOf(address) {
		var a = String(address).toLowerCase();
		return sessions().filter(function (x) { return x.sso && x.email.toLowerCase() === a; })[0] || null;
	}
	function ssoRemembered() {
		try { var l = JSON.parse(localStorage.getItem(SSO_FORGET_KEY) || "[]"); return Array.isArray(l) ? l : []; } catch (e) { return []; }
	}
	function ssoRemember(list) {
		try { if (list.length) localStorage.setItem(SSO_FORGET_KEY, JSON.stringify(list)); else localStorage.removeItem(SSO_FORGET_KEY); } catch (e) {}
	}
	function ssoStrip(email) {
		var old = document.getElementById("mc_sso");
		var mine = ssoOf(email);
		if (!mine) { if (old) { old.remove(); document.documentElement.style.removeProperty("--mc-sso"); } return; }
		var bar = old || document.createElement("div");
		bar.id = "mc_sso";
		bar.setAttribute("role", "status");
		bar.style.cssText = "position:fixed;top:0;left:0;right:0;height:24px;z-index:9;display:flex;align-items:center;" +
			"justify-content:center;gap:6px;font:12px/1 system-ui,sans-serif;color:#fff;" +
			"background:" + (mine.sso === "full" ? "#b3261e" : "#8a5a00") + ";white-space:nowrap;overflow:hidden;padding:0 8px";
		bar.textContent = "Admin view of " + mine.email + " \u2014 " +
			(mine.sso === "full" ? "full access: what you do here is done as them" : "read-only: nothing is changed or sent") +
			". The owner was told. Sign out from the account picture to close.";
		if (!old) document.body.appendChild(bar);
		// MailCraft's window starts below the strip
		var canvas = document.getElementById("mailcraft_canvas");
		if (canvas) {
			canvas.style.top = "calc(24px + env(safe-area-inset-top, 0px))";
			canvas.style.height = "calc(100% - 24px - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px))";
		}
	}
	// A copy of an admin-opened mailbox that no session of this tab has open is removed.
	(function () {
		var open = sessions().filter(function (x) { return x.sso; }).map(function (x) { return x.email.toLowerCase(); });
		var keep = [];
		ssoRemembered().forEach(function (a) { if (open.indexOf(a) < 0) stored.forget(a); else keep.push(a); });
		ssoRemember(keep);
	})();
	// The ticket from the panel, once: the address bar loses it at once either way.
	function ssoOpen(ticket, failed) {
		var params = new URLSearchParams(location.search);
		params.delete("sso");
		try { history.replaceState(null, "", location.pathname + (params.toString() ? "?" + params : "") + location.hash); } catch (e) {}
		fetch(SSO_URL, {
			method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ticket: ticket }),
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) {
			return r.json().catch(function () { return {}; }).then(function (a) {
				if (!r.ok || !a || !ok.test(a.email) || typeof a.token !== "string")
					throw new Error((a && a.error) || "The mailbox couldn't be opened (" + r.status + ").");
				return a;
			});
		}, function () {
			throw new Error("Couldn't reach the mail server. Check your connection.");
		}).then(function (a) {
			var email = a.email.toLowerCase();
			var list = withoutSession(email);
			list.push({ email: email, token: a.token, sso: a.mode === "full" ? "full" : "read", admin: String(a.admin || "") });
			keepSessions(list, email);
			var forget = ssoRemembered();
			if (forget.indexOf(email) < 0) { forget.push(email); ssoRemember(forget); }
			return check(email, a.token).then(function (mailboxes) { signedIn(email, a.token, mailboxes); });
		}).catch(function (e) { failed(e.message); });
	}

	function withoutSession(address) {
		return sessions().filter(function (x) { return x.email.toLowerCase() !== String(address).toLowerCase(); });
	}
	// The token for a mailbox just signed in to with its password; none from a server without them.
	function token(email, password) {
		return fetch(location.origin + "/jmap/login", {
			method: "POST", headers: { Authorization: basic(email, password), "Content-Type": "application/json" }, body: "{}",
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) { return r.ok ? r.json() : {}; }).then(function (a) {
			return a && typeof a.token === "string" && a.token ? a.token : null;
		}, function () { return null; });
	}
	function leave() {
		if (!motionPlays()) { location.reload(); return; }
		// Fade the window out to the page colour, then reload.
		var cover = document.createElement("div");
		cover.id = "mc_cover";
		document.body.appendChild(cover);
		requestAnimationFrame(function () { cover.style.opacity = "1"; });
		setTimeout(function () { location.reload(); }, 220);
	}

	// Signing out of the account in view: its token is given back, its copy of the mail removed
	// unless it is kept, and the page comes back as the next account signed in, or to sign in.
	function signOut(email) {
		// (No question: the mail stays on the server, and signing in again brings it back.)
		var mine = sessions().filter(function (x) { return x.email.toLowerCase() === email.toLowerCase(); })[0];
		if (mine) {
			try {
				fetch(location.origin + "/jmap/logout", {
					method: "POST", headers: { Authorization: basic(mine.email, mine.token), "Content-Type": "application/json" }, body: "{}",
					credentials: "omit", keepalive: true,
				}).catch(function () {});
			} catch (e) {}
		}
		var rest = withoutSession(email);
		keepSessions(rest, rest.length ? rest[0].email : "");
		if (!keeps() || (mine && mine.sso)) { try { sessionStorage.setItem(SIGNOUT_KEY, email); } catch (e) { stored.forget(email); } }
		leave();
	}

	function signOutButton(email) {
		var b = document.createElement("button");
		b.id = "mc_signout";
		b.type = "button";
		b.title = "Sign out (" + email + ")";
		b.setAttribute("aria-label", "Sign out of " + email);
		b.innerHTML = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" ' +
			'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
			'<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>';
		b.addEventListener("click", function () { signOut(email); });
		// (MailCraft's account panel has Sign out now: this one stays out of sight, and is what
		// carries the sizes and the animations the page follows.)
		b.hidden = true;
		b.style.display = "none";
		var style = document.createElement("style");
		// The bottom of MailCraft's left icon strip, which is empty, just above the status bar.
		// Sizes are in MailCraft's own units (egui points) and scaled to match it: see place().
		style.textContent =
			"#mc_signout{position:fixed;left:4px;bottom:27px;z-index:5;width:30px;height:30px;padding:0;" +
			"transform-origin:left bottom;" +
			"display:flex;align-items:center;justify-content:center;border:0;border-radius:6px;" +
			"background:transparent;color:#6e6e73;cursor:pointer}" +
			"#mc_signout:hover{background:rgba(128,128,128,.2);color:#c4302b}" +
			"#mc_signout:focus-visible{outline:2px solid #2f6fdf;outline-offset:0}" +
			"#mc_cover{position:fixed;inset:0;z-index:20;background:#e6e6e6;opacity:0;transition:opacity .2s ease-in}" +
			".mc-motion #mc_signout{animation:mc-fade .4s .8s both;transition:background-color .15s,color .15s}" +
			".mc-motion #mc_signout svg{transition:transform .15s}" +
			".mc-motion #mc_signout:hover svg{transform:translateX(2px)}" +
			// "Loading MailCraft…" (index.html) breathes until MailCraft takes over the window.
			".mc-motion #mailcraft_loading{animation:mc-pulse 1.6s ease-in-out infinite}" +
			"@keyframes mc-fade{from{opacity:0}}" +
			"@keyframes mc-pulse{50%{opacity:.45}}" +
			"@media (prefers-color-scheme:dark){#mc_signout{color:#9a9a9f}#mc_signout:hover{color:#ff6b61}" +
			"#mc_cover{background:#1f1f1f}}";
		document.head.appendChild(style);
		document.body.appendChild(b);

		// CSS pixels per egui point: the device scale, MailCraft's Interface size (File › Options)
		// and how the canvas is stretched (phones draw it larger). Checked every second, as the
		// Interface size can change at any time without an event to listen for.
		// The Animations option is picked up the same way.
		var canvas = document.getElementById("mailcraft_canvas"), k = 0, lastUi = null;
		function place() {
			var ui = get(UI_KEY) || "";
			if (ui !== lastUi) { lastUi = ui; applyMotion(); }
			if (!canvas || !canvas.width || !canvas.clientWidth) return;
			var size = /"interfaceSize":\s*(\d+)/.exec(ui);
			var scale = (window.devicePixelRatio || 1) * (size ? +size[1] / 100 : 1) * canvas.clientWidth / canvas.width;
			scale = Math.min(4, Math.max(0.5, scale));
			if (Math.abs(scale - k) < 0.01) return;
			k = scale;
			b.style.left = 4 * k + "px";
			b.style.bottom = 27 * k + "px";
			b.style.transform = "scale(" + k + ")";
		}
		window.addEventListener("resize", place);
		setInterval(place, 1000);
		place();
	}

	// MailCraft keeps a folder made in it in this browser only: it sends no new folders to the
	// server. So they are made there from here (see syncFolders), where every mail app and Hestia
	// ("Shared folders") see them.
	function jmap(url, user, password, body) {
		return fetch(url, {
			method: body ? "POST" : "GET",
			headers: body ? { Authorization: basic(user, password), "Content-Type": "application/json" } :
				{ Authorization: basic(user, password) },
			body: body ? JSON.stringify(body) : undefined,
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) {
			if (!r.ok) throw new Error("The mail server didn't answer (" + r.status + ").");
			return r.json();
		}, function () {
			throw new Error("Couldn't reach the mail server. Check your connection.");
		});
	}

	function makeFolder(box, password, path, under) {
		var using = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], api, account;
		function call(name, args) {
			args.accountId = account;
			return jmap(api, box.email, password, { using: using, methodCalls: [[name, args, "0"]] }).then(function (a) {
				var first = a && a.methodResponses && a.methodResponses[0];
				if (!first || first[0] === "error")
					throw new Error(first && first[1] && first[1].type === "forbidden" ?
						"This mailbox wasn't given to you to make folders in." :
						"The mail server refused (" + (first && first[1] && (first[1].description || first[1].type) || "no answer") + ").");
				return first[1];
			});
		}
		return jmap(box.session, box.email, password).then(function (session) {
			api = session.apiUrl;
			account = session.primaryAccounts && session.primaryAccounts["urn:ietf:params:jmap:mail"];
			if (!api || !account || new URL(api, location.href).origin !== location.origin)
				throw new Error("The mail server's answer wasn't understood.");
			return call("Mailbox/get", {});
		}).then(function (got) {
			var have = got.list || [], parent = under || null, made = 0;
			// One name of the path after another: the folders it is in are made when missing
			function next(i) {
				if (i >= path.length) return { made: made, id: parent };
				var found = have.filter(function (m) {
					return (m.parentId || null) === parent && String(m.name).toLowerCase() === path[i].toLowerCase();
				})[0];
				if (found) { parent = found.id; return next(i + 1); }
				return call("Mailbox/set", { create: { n: { name: path[i], parentId: parent } } }).then(function (set) {
					var id = set.created && set.created.n && set.created.n.id;
					if (!id) {
						var why = set.notCreated && set.notCreated.n;
						throw new Error("The folder couldn't be made" + (why ? " (" + (why.description || why.type) + ")." : "."));
					}
					parent = id; made++;
					return next(i + 1);
				});
			}
			return next(0);
		});
	}

	// A short note at the bottom of the window, gone by itself.
	function note(text, bad) {
		var n = document.createElement("div");
		n.setAttribute("role", "status");
		n.textContent = text;
		n.style.cssText = "position:fixed;left:50%;bottom:44px;transform:translateX(-50%);z-index:15;max-width:min(90vw,520px);" +
			"padding:10px 16px;border-radius:8px;font:14px system-ui,-apple-system,'Segoe UI',sans-serif;color:#fff;" +
			"box-shadow:0 2px 12px rgba(0,0,0,.25);transition:opacity .3s;background:" + (bad ? "#c4302b" : "#2b2b2e");
		document.body.appendChild(n);
		setTimeout(function () { n.style.opacity = "0"; }, bad ? 9000 : 5000);
		setTimeout(function () { n.remove(); }, bad ? 9400 : 5400);
	}

	// What is done to folders in MailCraft (the Folder tab) is looked for in the copy of the mailbox
	// it keeps in this browser, and done on the server too, in one's own mailbox and in those
	// shared to manage:
	// - a folder made here is made there. At its next Send/Receive MailCraft takes the server's
	//   folder of the same name in the same place for its own, and mail can be moved into it;
	// - one renamed or moved here (its name or place is no longer what the server last said) is
	//   renamed or moved there. Deleting a folder moves it into Deleted Items, there as here;
	// - one deleted for good here, out of Deleted Items, is deleted there with what is in it.
	//   Only a folder that was seen in Deleted Items before it went: one that goes for any other
	//   reason (the server no longer has it, the copy was made again) is left alone.
	function syncFolders(boxes, password) {
		var seen = null, busy = false, tried = {}, made = {}, before = null, conns = {};
		var using = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];
		var byEmail = {};
		boxes.forEach(function (b) { byEmail[b.email.toLowerCase()] = b; });

		function call(box, name, args) {
			var key = box.email.toLowerCase();
			conns[key] = conns[key] || jmap(box.session, box.email, password).then(function (session) {
				var api = session.apiUrl, account = session.primaryAccounts && session.primaryAccounts["urn:ietf:params:jmap:mail"];
				if (!api || !account || new URL(api, location.href).origin !== location.origin)
					throw new Error("The mail server's answer wasn't understood.");
				return { api: api, account: account };
			});
			conns[key].catch(function () { delete conns[key]; });
			return conns[key].then(function (c) {
				args.accountId = c.account;
				return jmap(c.api, box.email, password, { using: using, methodCalls: [[name, args, "0"]] });
			}).then(function (a) {
				var first = a && a.methodResponses && a.methodResponses[0];
				if (!first || first[0] === "error")
					throw new Error(first && first[1] && first[1].type === "forbidden" ?
						"This mailbox wasn't given to you to change folders in." :
						"The mail server refused (" + (first && first[1] && (first[1].description || first[1].type) || "no answer") + ").");
				return first[1];
			});
		}
		function refusal(why) {
			return new Error("The mail server refused" + (why ? " (" + (why.description || why.type) + ")." : "."));
		}
		function badName(name) {
			return !name || name.charAt(0) === "." || /[\u0000-\u001f\/:*%\\"~]/.test(name);
		}
		function kept(first) {
			first = String(first || "").toLowerCase();
			return first === "inbox" || first === "shared" || first === "virtual";
		}

		// What differs between the stored mailbox and its servers, as things to do there
		function differences(text) {
			var mailbox, todo = [], now = {};
			try { mailbox = JSON.parse(text); } catch (e) { return null; }
			var folders = Array.isArray(mailbox && mailbox.folders) ? mailbox.folders : [], byId = {};
			folders.forEach(function (f) { if (f && typeof f === "object") byId[f.id] = f; });
			function once(key) { if (tried[key]) return false; tried[key] = true; return true; }
			(Array.isArray(mailbox && mailbox.accounts) ? mailbox.accounts : []).forEach(function (account) {
				var box = account && account.kind === "jmap" && byEmail[String(account.email || "").toLowerCase()];
				if (!box) return;
				var email = box.email.toLowerCase(), here = now[email] = {};
				folders.forEach(function (f) {
					if (!f || f.account !== account.id || typeof f.name !== "string") return;
					// Its place: the names from the top, and whether it lies in Deleted Items
					var path = [], own = true, deleted = false, at = f, depth = 0;
					while (at && depth++ < 20) {
						if (at.account !== account.id) return;
						if (at.kind !== "custom") { own = false; if (at.kind === "deleted" && at !== f) deleted = true; }
						path.unshift(String(at.name).trim());
						at = at.parent == null ? null : byId[at.parent];
						if (at === undefined) return;
					}
					var shown = path.join(" › "), name = f.name.trim();
					var server = f.server && typeof f.server === "object" && f.server.id ? f.server : null;
					if (server) here[server.id] = { shown: shown, deleted: deleted, depth: path.length };
					if (f.kind !== "custom" || (server && server.wellKnown)) return;
					var parent = f.parent == null ? null : byId[f.parent];
					// (The server's id of the folder it is in; none yet when that one is still to be made)
					var parentThere = !parent ? "" : parent.server && parent.server.id ? parent.server.id : null;

					if (!server) {
						var mine = made[email + "\n" + f.id];
						if (mine) {
							// Made there by this page, not joined yet, and renamed here since
							if (mine.name !== name && once("n\n" + email + "\n" + mine.id + "\n" + name)) {
								if (badName(name)) note("The folder " + shown + " keeps its old name on the server: it can't have that name.", true);
								else todo.push({ kind: "rename", box: box, id: mine.id, update: { name: name }, shown: shown, mine: mine, name: name });
							}
							return;
						}
						// Made under the nearest folder the server has (the Inbox, say), or at the top:
						// the names from there down, each a folder made here that it hasn't got
						var parts = [], under = null, node = f, steps = 0;
						while (node && steps++ < 20) {
							if (node !== f && node.server && node.server.id) { under = node; break; }
							if (node.kind !== "custom") return;
							parts.unshift(String(node.name).trim());
							node = node.parent == null ? null : byId[node.parent];
						}
						if (deleted || (under && (under.kind === "deleted" || under.kind === "outbox"))) return;
						if (!once("c\n" + email + "\n" + path.join("/").toLowerCase())) return;
						if (path.join("/").length > 200 || (!under && kept(parts[0])) || parts.some(badName)) {
							note("The folder " + shown + " stays in this browser only: the server can't have a folder of that name.", true);
							return;
						}
						todo.push({ kind: "create", box: box, path: parts, under: under ? under.server.id : null, depth: path.length,
							shown: shown, local: email + "\n" + f.id, name: name });
						return;
					}

					var update = {}, moved = parentThere !== null && parentThere !== (server.parent || "");
					if (name !== server.name) update.name = name;
					if (moved) update.parentId = parentThere || null;
					if (!("name" in update) && !moved) return;
					if (!once("u\n" + email + "\n" + server.id + "\n" + name + "\n" + parentThere)) return;
					if (("name" in update && badName(name)) || (!parent && kept(name)) || (parent && parent.kind === "outbox")) {
						note("The folder " + shown + " stays as it was on the server: it can't have that name or place there.", true);
						return;
					}
					todo.push({ kind: moved ? (deleted || (parent && parent.kind === "deleted") ? "bin" : "move") : "rename",
						box: box, id: server.id, update: update, shown: shown });
				});
				// Deleted for good here: it was in Deleted Items at the last look, and is gone now
				var was = before && before[email], gone = [];
				if (was && Object.keys(here).length) {
					Object.keys(was).forEach(function (id) {
						if (!here[id] && was[id].deleted && once("d\n" + email + "\n" + id))
							gone.push({ kind: "destroy", box: box, id: id, shown: was[id].shown, depth: was[id].depth });
					});
					gone.sort(function (x, y) { return y.depth - x.depth; }); // what is in a folder before the folder
					todo = todo.concat(gone);
				}
			});
			before = now;
			return todo;
		}

		function run(op) {
			if (op.kind === "create") {
				return makeFolder(op.box, password, op.path, op.under).then(function (r) {
					made[op.local] = { id: r.id, name: op.name };
					return r.made ? "The folder " + op.shown + " is on the server too now. Send/Receive joins the two." : null;
				});
			}
			if (op.kind === "destroy") {
				return call(op.box, "Mailbox/set", { destroy: [op.id], onDestroyRemoveEmails: true }).then(function (set) {
					var why = set.notDestroyed && set.notDestroyed[op.id];
					if (why && why.type !== "notFound") throw refusal(why);
					return why ? null : "The folder " + op.shown + " was deleted on the server too.";
				});
			}
			var change = {};
			change[op.id] = op.update;
			return call(op.box, "Mailbox/set", { update: change }).then(function (set) {
				var why = set.notUpdated && set.notUpdated[op.id];
				if (why) throw refusal(why);
				if (op.mine) op.mine.name = op.name;
				return "The folder " + op.shown + (op.kind === "rename" ? " was renamed on the server too." :
					op.kind === "bin" ? " is in Deleted Items on the server too." : " was moved on the server too.");
			});
		}

		function look() {
			if (busy) return;
			var text = get(MAILBOX_KEY);
			if (!text || text === seen) return;
			seen = text;
			var todo = differences(text);
			if (!todo || !todo.length) return;
			busy = true;
			// Folders are made first, the folders they are in before them; the rest in turn
			var order = { create: 0, rename: 1, move: 1, bin: 1, destroy: 2 };
			todo = todo.map(function (op, i) { return [op, i]; }).sort(function (x, y) {
				return order[x[0].kind] - order[y[0].kind] ||
					(x[0].kind === "create" ? x[0].depth - y[0].depth : 0) || x[1] - y[1];
			}).map(function (pair) { return pair[0]; });
			(function next(i) {
				if (i >= todo.length) { busy = false; return; }
				run(todo[i]).then(function (said) {
					if (said) note(said);
				}, function (e) {
					var what = { create: "made", rename: "renamed", move: "moved", bin: "moved to Deleted Items", destroy: "deleted" }[todo[i].kind];
					note("The folder " + todo[i].shown + " couldn't be " + what + " on the server. " + e.message, true);
				}).then(function () { next(i + 1); });
			})(0);
		}
		setInterval(look, 4000);
	}

	// Share Folder (Folder tab, in this server's build of MailCraft). The window is MailCraft's;
	// this page talks to the server for it (/jmap/folder-shares, Hestia's folder shares), for
	// folders of one's own mailbox. MailCraft hands over the folder in view
	// (window.mailcraftShareFolder), asks for each change (window.mailcraftShareAction), and reads
	// what is known from window.mailcraftShareState, a JSON text:
	// {status: "loading" | "ready" | "busy" | "error", domain, shares: [{address, access}], message, bad}
	function shareFolders(email, password) {
		var domain = email.split("@")[1], url = location.origin + "/jmap/folder-shares";
		var folder = null, shares = [], turn = 0;
		function say(status, message, bad) {
			window.mailcraftShareState = JSON.stringify({
				status: status, domain: domain, shares: shares, message: message || "", bad: !!bad,
			});
		}
		function ask(body) {
			return fetch(body ? url : url + "?mailbox=" + encodeURIComponent(folder), {
				method: body ? "POST" : "GET",
				headers: body ? { Authorization: basic(email, password), "Content-Type": "application/json" } :
					{ Authorization: basic(email, password) },
				body: body ? JSON.stringify(body) : undefined,
				credentials: "omit", cache: "no-store", redirect: "error",
			}).then(function (r) {
				return r.json().then(function (answer) {
					if (!r.ok) throw new Error(answer && answer.error ? answer.error : "The mail server didn't answer (" + r.status + ").");
					return answer;
				}, function () {
					throw new Error("The mail server didn't answer (" + r.status + ").");
				});
			}, function () {
				throw new Error("Couldn't reach the mail server. Check your connection.");
			});
		}
		function taken(answer) {
			shares = (Array.isArray(answer.shares) ? answer.shares : []).map(function (s) {
				return { address: String(s.address), access: s.access === "manage" ? "manage" : "read" };
			});
		}
		function sentence(text) {
			text = String(text || "It couldn't be done");
			return text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? "" : ".");
		}

		window.mailcraftShareFolder = function (detail) {
			var d, mine = ++turn;
			folder = null; shares = [];
			try { d = JSON.parse(String(detail)); } catch (e) { say("error", "This folder can't be shared."); return; }
			if (String(d.email || "").toLowerCase() !== email.toLowerCase()) {
				say("error", "Only folders of your own mailbox (" + email + ") are shared from here. This one belongs to " +
					(d.email || "another mailbox") + ": its owner shares it, or the server's administrator in Hestia.");
				return;
			}
			if (d.kind === "inbox" || d.kind === "outbox") {
				say("error", d.kind === "inbox" ? "The Inbox isn't shared by itself: the server's administrator shares the whole mailbox in Hestia." :
					"The Outbox is kept in this browser only and can't be shared.");
				return;
			}
			if (!d.server) {
				say("error", "The server hasn't got this folder yet. Press Send/Receive, then try again.");
				return;
			}
			folder = String(d.server);
			say("loading");
			ask().then(function (answer) {
				if (mine !== turn) return;
				taken(answer);
				say("ready");
			}, function (e) {
				if (mine === turn) say("error", sentence(e.message));
			});
		};

		window.mailcraftShareAction = function (text) {
			var a, mine = turn;
			try { a = JSON.parse(String(text)); } catch (e) { return; }
			if (!folder || !a || typeof a.address !== "string") return;
			var who = a.address.trim().toLowerCase(), access = a.access === "manage" ? "manage" : a.access === "none" ? "none" : "read";
			if (!who) return;
			if (who.indexOf("@") < 0) who += "@" + domain;
			say("busy");
			ask({ mailbox: folder, address: who, access: access }).then(function (answer) {
				if (mine !== turn) return;
				taken(answer);
				say("ready", access === "none" ? "No longer shared with " + who + "." :
					"Shared with " + who + " (" + (access === "manage" ? "read and manage" : "read only") +
					"). They see it after signing out of MailCraft and in again.");
			}, function (e) {
				if (mine === turn) say("ready", sentence(e.message), true);
			});
		};
	}

	// The organisation's contact list (Hestia: the mailboxes of one's mail domain, each with the
	// name it was given there). MailCraft asks for it for People's Address Book and for Check
	// The calendar on the server (window.mailcraftCalendar: a request as JSON text in, a promise of
	// JSON text out). MailCraft mirrors the calendars kept in it to /jmap/calendar (CalDAV on the
	// server), so every browser one signs in on has the same calendar. "load" and "save" keep what
	// this browser last had of the server's list, for the account; "sync" asks the server.
	function serverCalendar(email, password) {
		var KEY = "mailcraft_calsync|" + String(email).trim().toLowerCase();
		window.mailcraftCalendar = function (text) {
			var ask;
			try { ask = JSON.parse(String(text)); } catch (e) { return Promise.reject("not understood"); }
			if (ask.op === "load") {
				var known = {};
				try { known = JSON.parse(localStorage.getItem(KEY) || "{}") || {}; } catch (e) { known = {}; }
				return Promise.resolve(JSON.stringify({ known: known }));
			}
			if (ask.op === "save") {
				try { localStorage.setItem(KEY, JSON.stringify(ask.known || {})); } catch (e) {}
				return Promise.resolve("{}");
			}
			if (ask.op !== "sync") return Promise.reject("not understood");
			return fetch(location.origin + "/jmap/calendar", {
				method: "POST",
				headers: { Authorization: basic(email, password), "Content-Type": "application/json" },
				body: JSON.stringify(ask.body || {}),
				credentials: "omit", cache: "no-store", redirect: "error",
			}).then(function (r) {
				return r.text().then(function (body) {
					if (r.ok) return body;
					var why = null;
					try { why = JSON.parse(body).error; } catch (e) {}
					throw String(why || "the server answered " + r.status).slice(0, 200);
				});
			}, function () {
				throw "the mail server couldn't be reached";
			});
		};
	}

	// Names in a message (window.mailcraftDirectory: a request as JSON text in, a promise of the
	// result as JSON text out). The list is read from the server (/jmap/directory) and kept for a
	// few minutes; a name is looked for in it here.
	function directory(email, password) {
		var held = null, at = 0;
		function load() {
			if (held && Date.now() - at < 5 * 60 * 1000) return Promise.resolve(held);
			return fetch(location.origin + "/jmap/directory", {
				headers: { Authorization: basic(email, password) },
				credentials: "omit", cache: "no-store", redirect: "error",
			}).then(function (r) {
				if (!r.ok) throw new Error("The contact list couldn't be read (" + r.status + ")");
				return r.json();
			}, function () {
				throw new Error("The mail server couldn't be reached");
			}).then(function (list) {
				held = {
					domain: String(list.domain || ""), version: (list.version >>> 0),
					people: (Array.isArray(list.people) ? list.people : []).filter(function (p) {
						return p && typeof p.email === "string";
					}).map(function (p) {
						// (with the organization's address book: title, department and phone; groups as lists)
						var out = { name: String(p.name || "").trim() || p.email, email: p.email,
							kind: ["mailbox", "list", "other"].indexOf(p.kind) >= 0 ? p.kind : "mailbox" };
						["company", "department", "title", "phone"].forEach(function (k) {
							if (typeof p[k] === "string" && p[k]) out[k] = p[k].slice(0, 200);
						});
						return out;
					}),
				};
				at = Date.now();
				return held;
			});
		}
		window.mailcraftDirectory = function (text) {
			var ask;
			try { ask = JSON.parse(String(text)); } catch (e) { return Promise.reject("The contact list couldn't be read"); }
			return load().then(function (list) {
				if (ask.addressList) {
					if (ask.addressListHeld === list.version)
						return JSON.stringify({ account: ask.account, found: [], addressListUnchanged: true });
					return JSON.stringify({ account: ask.account, found: [], addressList: {
						name: list.domain, sequence: list.version, people: list.people, more: false,
					} });
				}
				return JSON.stringify({ account: ask.account, found: (Array.isArray(ask.texts) ? ask.texts : []).map(function (typed) {
					var q = String(typed).trim().toLowerCase();
					var hits = !q ? [] : list.people.filter(function (p) {
						return p.name.toLowerCase().indexOf(q) >= 0 || p.email.toLowerCase().indexOf(q) >= 0;
					});
					return { text: typed, people: hits.slice(0, 100), more: hits.length > 100 };
				}) });
			}, function (e) {
				throw String(e && e.message || "The contact list couldn't be read").slice(0, 200);
			});
		};
	}

	function signedIn(email, password, mailboxes) {
		// (Once MailCraft's stored copy is read: it is looked at here, and MailCraft starts with it.)
		Promise.all([stored.use(email), personal(email, password)]).then(function (got) {
			signedInNow(email, password, mailboxes, got[1]);
		});
	}

	function signedInNow(email, password, mailboxes, relayed) {
		// (`password` is what the server takes for this account: its token, where it gave one.)
		// Each account has its own stored copy (see `stored`), so one never sees another's.
		if (!ssoOf(email)) set(EMAIL_KEY, email);
		var SHARED_OF = SHARED_KEY + "|" + email.toLowerCase();
		ssoStrip(email);
		// A shared mailbox is opened at its own address with one's own password; the server knows
		// whose password it is from the address of the session.
		// (displayName: the name mail from the account goes out under, where the server gives one.)
		var fromNames = mailboxes.fromNames || {};
		function fromName(address) {
			var name = fromNames[String(address).toLowerCase()];
			return typeof name === "string" && name.trim() ? name.trim() : undefined;
		}
		var accounts = [{ email: email, session: SESSION, name: email, displayName: fromName(email) }];
		function sharedAccount(m, names) {
			var name = (names || fromNames)[String(m.address).toLowerCase()];
			return {
				displayName: typeof name === "string" && name.trim() ? name.trim() : undefined,
				email: m.address,
				session: location.origin + "/jmap/shared/" + encodeURIComponent(email).replace(/%40/g, "@") + "/session",
				name: m.address + (m.access === "manage" ? " (shared)" :
					m.access !== "read" && !m.send ? (folders(m) === 1 ? " (shared folder)" : " (shared folders)") :
					m.access !== "read" ? " (shared, send only)" :
					m.send ? " (shared, read and send)" : " (shared, read only)"),
			};
		}
		mailboxes.forEach(function (m) { accounts.push(sharedAccount(m)); });
		// Personal accounts, each at its own address with one's own password here: the server
		// keeps what signs in to the account's own server
		window.mailcraftPolicy = JSON.stringify({ personalAccounts: relayed.allowed });
		relayed.accounts.forEach(function (r) {
			accounts.push({
				email: r.email, name: r.email,
				displayName: typeof r.name === "string" && r.name.trim() ? r.name.trim() : undefined,
				session: RELAY + "/" + encodeURIComponent(email).replace(/%40/g, "@") + "/session",
			});
		});
		// MailCraft only adds the accounts it is told of. When the shared mailboxes are no longer
		// the ones its copy was made with, the copy is made again, so that one taken away is gone.
		var now = mailboxes.map(function (m) { return m.address.toLowerCase() + " " + m.access + " " + !!m.send + " " + folders(m); }).sort().join(",");
		if (relayed.accounts.length) now += "|" + relayed.accounts.map(function (r) { return r.email.toLowerCase(); }).sort().join(",");
		if ((get(SHARED_OF) || "") !== now) {
			if (get(SHARED_OF) !== null || now) drop(MAILBOX_KEY);
			set(SHARED_OF, now);
		}
		window.mailcraftJmap = {
			accounts: accounts,
			secret: function () { return password; },
		};
		// The account panel (MailCraft's, under the picture at the top right): signing out;
		// opening a mailbox that was shared with one, by its address; signing in to a different
		// account; and switching to one signed in to before. The last two reload the page as
		// that account, which is then the only one shown.
		function keyOf(address, session) { return String(address).trim().toLowerCase() + "\n" + String(session || "").trim(); }
		function said(where) {
			return function (status, message, more) {
				var state = { status: status, message: message || "" };
				if (more) { state.email = more.email; state.session = more.session; state.name = more.name || more.email; }
				window[where] = JSON.stringify(state);
			};
		}
		function named(account) {
			if (!accounts.some(function (a) { return keyOf(a.email, a.session) === keyOf(account.email, account.session); }))
				accounts.push(account);
		}
		window.mailcraftSignOut = function () { signOut(email); };
		// The other accounts signed in on this tab, for the panel to list
		window.mailcraftSessions = JSON.stringify({ list: withoutSession(email).map(function (x) { return { email: x.email, name: x.email }; }) });
		window.mailcraftSwitch = function (address) {
			var to = sessions().filter(function (x) { return x.email.toLowerCase() === String(address).trim().toLowerCase(); })[0];
			if (!to) return;
			keepSessions(sessions(), to.email);
			leave();
		};

		// Open another mailbox: one that was shared with who is signed in (Hestia: "Shared with",
		// "Shared folders"; or its owner's Share Folder). Asked of the server again, so one shared
		// since signing in is found.
		var mailboxState = said("mailcraftMailboxState");
		window.mailcraftOpenMailbox = function (text) {
			var asked = null;
			try { asked = text ? JSON.parse(String(text)) : null; } catch (e) {}
			if (!asked) { mailboxState("idle"); return; }
			var address = String(asked.email || "").trim().toLowerCase();
			if (address && address.indexOf("@") < 0) address += "@" + email.split("@")[1].toLowerCase();
			if (!ok.test(address)) { mailboxState("error", "Enter the mailbox's email address."); return; }
			if (address === email.toLowerCase()) { mailboxState("error", "That is your own mailbox."); return; }
			mailboxState("busy");
			shared(email, password).then(function (list) {
				var m = list.filter(function (x) { return String(x.address).toLowerCase() === address; })[0];
				if (!m) {
					mailboxState("error", address + " isn't shared with you. Its owner, or the server's administrator, can share it with " + email + ".");
					return;
				}
				var account = sharedAccount(m, list.fromNames);
				named(account);
				mailboxState("ok", "", account);
			}, function () {
				mailboxState("error", "Couldn't reach the mail server. Check your connection.");
			});
		};
		mailboxState("idle");

		// Sign in with a different account: another mailbox of this server, with its own password.
		// The page then comes back as that account; this one stays signed in, a click away.
		var signInState = said("mailcraftSignInState");
		window.mailcraftSignInAnother = function (text) {
			var asked = null;
			try { asked = text ? JSON.parse(String(text)) : null; } catch (e) {}
			if (!asked) { signInState("idle"); return; }
			var address = String(asked.email || "").trim(), secret = String(asked.password || "");
			if (!ok.test(address) || !secret) { signInState("error", "Enter the full email address and its password."); return; }
			if (address.toLowerCase() === email.toLowerCase()) { signInState("error", "That is the mailbox you are signed in to."); return; }
			signInState("busy");
			fetch(SESSION, {
				headers: { Authorization: basic(address, secret) },
				credentials: "omit", cache: "no-store", redirect: "error",
			}).then(function (r) {
				if (r.status === 401 || r.status === 403) throw new Error("Wrong email address or password.");
				if (r.status === 429) throw new Error("Too many attempts. Wait a minute and try again.");
				if (!r.ok) throw new Error("The mail server didn't answer (" + r.status + "). Try again shortly.");
				return r.json();
			}, function () {
				throw new Error("Couldn't reach the mail server. Check your connection.");
			}).then(function (s) {
				if (!s || !s.primaryAccounts || !s.primaryAccounts["urn:ietf:params:jmap:mail"])
					throw new Error("This account has no mailbox on this server.");
				return token(address, secret);
			}).then(function (given) {
				if (!given) throw new Error("This mail server can't keep two accounts signed in. Sign out, then sign in as " + address + ".");
				var list = withoutSession(address);
				list.push({ email: address, token: given });
				keepSessions(list, address);
				signInState("closed");
				leave();
			}).catch(function (e) {
				signInState("error", e.message);
			});
		};
		signInState("idle");

		// The same, as a form of this page in place of MailCraft's dialog: a browser's password
		// manager fills in (and offers to save) a form of the page, never fields MailCraft draws.
		// It is made to look like MailCraft's dialogs, in the colours MailCraft is shown in.
		window.mailcraftSignInForm = function () {
			if (document.getElementById("mc_dialog")) return;
			var look = uiState().theme;
			var dark = look === "dark" || (look !== "light" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
			var c = dark ? { scrim: "rgba(0,0,0,.45)", panel: "#2b2b2e", edge: "#4a4a4f", text: "#f2f2f2", dim: "#a9a9ae", field: "#1f1f21", bad: "#ff6b61" }
				: { scrim: "rgba(0,0,0,.25)", panel: "#ffffff", edge: "#c8c8cc", text: "#1d1d1f", dim: "#5f5f65", field: "#ffffff", bad: "#c4302b" };
			var box = document.createElement("div");
			box.id = "mc_dialog";
			box.style.cssText = "position:fixed;inset:0;z-index:30;display:flex;align-items:center;justify-content:center;padding:16px;" +
				"background:" + c.scrim + ";font:14px system-ui,-apple-system,'Segoe UI',sans-serif;color:" + c.text;
			box.innerHTML =
				'<form novalidate autocomplete="on" style="box-sizing:border-box;width:100%;max-width:420px;margin-top:-80px;border:1px solid ' + c.edge +
				';border-radius:8px;background:' + c.panel + ';box-shadow:0 8px 28px rgba(0,0,0,.35);padding:0 12px 12px">' +
				'<div style="position:relative;text-align:center;font-weight:600;padding:10px 28px">Sign In with a Different Account' +
				'<button type="button" data-close aria-label="Close" style="position:absolute;right:-4px;top:6px;width:26px;height:26px;border:0;' +
				'background:transparent;color:' + c.text + ';font:18px/1 system-ui;cursor:pointer">\u00d7</button></div>' +
				'<div style="border-top:1px solid ' + c.edge + ';margin:0 -12px 10px"></div>' +
				'<p style="margin:0 0 10px;color:' + c.dim + '">Another mailbox on this mail server. MailCraft switches to it; this one stays signed in, a click away.</p>' +
				'<input name="username" type="email" autocomplete="username" placeholder="Email address" required ' +
				'style="display:block;box-sizing:border-box;width:100%;margin:0 0 8px;padding:6px 8px;font:inherit;color:inherit;background:' + c.field +
				';border:1px solid ' + c.edge + ';border-radius:5px">' +
				'<input name="password" type="password" autocomplete="current-password" placeholder="Password" required ' +
				'style="display:block;box-sizing:border-box;width:100%;margin:0 0 8px;padding:6px 8px;font:inherit;color:inherit;background:' + c.field +
				';border:1px solid ' + c.edge + ';border-radius:5px">' +
				'<p class="err" role="alert" style="margin:0 0 8px;min-height:0;color:' + c.bad + '"></p>' +
				'<div style="display:flex;justify-content:flex-end;gap:8px">' +
				'<button type="submit" style="min-width:76px;padding:5px 14px;font:inherit;font-weight:600;color:#fff;background:#2f6fdf;border:0;border-radius:5px;cursor:pointer">Sign in</button>' +
				'<button type="button" data-close style="min-width:76px;padding:5px 14px;font:inherit;color:inherit;background:transparent;border:1px solid ' + c.edge +
				';border-radius:5px;cursor:pointer">Cancel</button></div></form>';
			document.body.appendChild(box);
			var f = box.querySelector("form"), err = f.querySelector(".err"), go = f.querySelector("button[type=submit]"), watch = null;
			function shut(status) {
				if (watch !== null) clearInterval(watch);
				document.removeEventListener("keydown", keys, true);
				box.remove();
				if (status) signInState(status);
			}
			function keys(e) {
				if (e.key === "Escape") { e.preventDefault(); shut("closed"); }
			}
			document.addEventListener("keydown", keys, true);
			Array.prototype.forEach.call(box.querySelectorAll("[data-close]"), function (b) {
				b.addEventListener("click", function () { shut("closed"); });
			});
			box.addEventListener("mousedown", function (e) { if (e.target === box) e.preventDefault(); });
			f.addEventListener("submit", function (e) {
				e.preventDefault();
				if (watch !== null) return;
				err.textContent = "";
				go.disabled = true;
				go.textContent = "Signing in\u2026";
				window.mailcraftSignInAnother(JSON.stringify({ email: f.username.value, password: f.password.value }));
				// (What came of it is said where MailCraft reads it too.)
				watch = setInterval(function () {
					var state = {};
					try { state = JSON.parse(window.mailcraftSignInState); } catch (e2) {}
					if (state.status === "busy") return;
					clearInterval(watch);
					watch = null;
					if (state.status === "ok" || state.status === "closed") { shut(null); return; }
					go.disabled = false;
					go.textContent = "Sign in";
					err.textContent = state.message || "The mailbox couldn't be opened.";
					f.password.select();
				}, 120);
			});
			signInState("idle");
			f.username.focus();
		};
		// Folders are made in one's own mailbox and in those shared to manage (the whole mailbox)
		// (and in one's personal accounts, which come after the shared ones)
		syncFolders(accounts.filter(function (a, i) { return i === 0 || i > mailboxes.length || mailboxes[i - 1].access === "manage"; }), password);
		shareFolders(email, password);
		directory(email, password);
		serverCalendar(email, password);
		// Pictures on the web: a page can't read another site's pictures, so the server fetches
		// them (/jmap/picture: an image, from the public internet, of a size). MailCraft asks
		// only for a message whose pictures the owner said to download.
		window.mailcraftPicture = function (url) {
			return fetch(location.origin + "/jmap/picture?url=" + encodeURIComponent(String(url)), {
				headers: { Authorization: basic(email, password) },
				credentials: "omit", redirect: "error",
			}).then(function (r) {
				if (r.ok) return r.arrayBuffer();
				return r.json().then(function (a) { return a && a.error; }, function () { return null; }).then(function (why) {
					throw String(why || "the picture couldn't be downloaded (" + r.status + ")").slice(0, 200);
				});
			}, function () {
				throw "the mail server couldn't be reached";
			});
		};
		// Add Account, where personal accounts are allowed: a form of this page, in MailCraft's
		// look. The server signs in to the account's own servers before it keeps it; the page
		// then comes back with the account in it. (MailCraft in a browser reaches no mail server.)
		var PROVIDERS = [
			[/^(gmail|googlemail)\.com$/, "imap.gmail.com", 993, "smtp.gmail.com", 465,
				"Google takes an app password here, not your usual one: Google Account \u203a Security \u203a 2-Step Verification \u203a App passwords."],
			[/^(yahoo|ymail|rocketmail)\.[a-z.]+$/, "imap.mail.yahoo.com", 993, "smtp.mail.yahoo.com", 465,
				"Yahoo takes an app password here: Account security \u203a Generate app password."],
			[/^(icloud|me|mac)\.com$/, "imap.mail.me.com", 993, "smtp.mail.me.com", 587,
				"Apple takes an app-specific password here: account.apple.com \u203a Sign-In and Security."],
			[/^aol\.com$/, "imap.aol.com", 993, "smtp.aol.com", 465, "AOL takes an app password here: Account security \u203a Generate app password."],
			[/^(outlook|hotmail|live|msn)\.[a-z.]+$/, "outlook.office365.com", 993, "smtp-mail.outlook.com", 587,
				"Microsoft no longer lets a password sign in to these accounts from other programs, so adding one will most likely be refused."],
			[/^(fastmail\.(com|fm)|sent\.com)$/, "imap.fastmail.com", 993, "smtp.fastmail.com", 465, "Fastmail takes an app password here: Settings \u203a Privacy & Security."],
			[/^zoho(mail)?\.com$/, "imap.zoho.com", 993, "smtp.zoho.com", 465, ""],
			[/^gmx\.(com|us)$/, "imap.gmx.com", 993, "mail.gmx.com", 587, ""],
			[/^(gmx\.(net|de|at|ch)|web\.de)$/, "imap.gmx.net", 993, "mail.gmx.net", 587, ""],
		];
		function relayCall(body) {
			return fetch(RELAY, {
				method: "POST",
				headers: { Authorization: basic(email, password), "Content-Type": "application/json" },
				body: JSON.stringify(body), credentials: "omit", cache: "no-store", redirect: "error",
			}).then(function (r) {
				return r.json().then(function (a) { return a; }, function () { return {}; }).then(function (a) {
					if (!r.ok) throw new Error(a.error || (r.status === 401 ? "Sign in again." : "The mail server didn't answer (" + r.status + ")."));
					return a;
				});
			}, function () {
				throw new Error("Couldn't reach the mail server. Check your connection.");
			});
		}
		window.mailcraftAddAccount = function () {
			if (document.getElementById("mc_dialog")) return;
			var look = uiState().theme;
			var dark = look === "dark" || (look !== "light" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
			var c = dark ? { scrim: "rgba(0,0,0,.45)", panel: "#2b2b2e", edge: "#4a4a4f", text: "#f2f2f2", dim: "#a9a9ae", field: "#1f1f21", bad: "#ff6b61" }
				: { scrim: "rgba(0,0,0,.25)", panel: "#ffffff", edge: "#c8c8cc", text: "#1d1d1f", dim: "#5f5f65", field: "#ffffff", bad: "#c4302b" };
			var field = "display:block;box-sizing:border-box;width:100%;margin:0 0 8px;padding:6px 8px;font:inherit;color:inherit;background:" + c.field +
				";border:1px solid " + c.edge + ";border-radius:5px";
			var label = "display:block;margin:0 0 3px;font-size:12px;color:" + c.dim;
			function server(id, title, ports) {
				return '<label style="' + label + '">' + title + '</label><div style="display:flex;gap:8px">' +
					'<input name="' + id + '_host" autocomplete="off" spellcheck="false" autocapitalize="off" required style="' + field + ';flex:1">' +
					'<select name="' + id + '_port" style="' + field + ';width:auto">' +
					ports.map(function (p) { return "<option>" + p + "</option>"; }).join("") + "</select></div>";
			}
			var box = document.createElement("div");
			box.id = "mc_dialog";
			box.style.cssText = "position:fixed;inset:0;z-index:30;display:flex;align-items:flex-start;justify-content:center;padding:16px;overflow:auto;" +
				"background:" + c.scrim + ";font:14px system-ui,-apple-system,'Segoe UI',sans-serif;color:" + c.text;
			box.innerHTML =
				'<form novalidate autocomplete="off" style="box-sizing:border-box;width:100%;max-width:440px;margin:auto;border:1px solid ' + c.edge +
				';border-radius:8px;background:' + c.panel + ';box-shadow:0 8px 28px rgba(0,0,0,.35);padding:0 12px 12px">' +
				'<div style="position:relative;text-align:center;font-weight:600;padding:10px 28px">Add Account' +
				'<button type="button" data-close aria-label="Close" style="position:absolute;right:-4px;top:6px;width:26px;height:26px;border:0;' +
				'background:transparent;color:' + c.text + ';font:18px/1 system-ui;cursor:pointer">\u00d7</button></div>' +
				'<div style="border-top:1px solid ' + c.edge + ';margin:0 -12px 10px"></div>' +
				'<p style="margin:0 0 10px;color:' + c.dim + '">A mailbox you have with another mail provider. This server signs in to it for you and keeps its password locked with your own.</p>' +
				'<label style="' + label + '">Email address</label>' +
				'<input name="address" type="email" autocomplete="off" spellcheck="false" autocapitalize="off" required style="' + field + '">' +
				'<label style="' + label + '">Password</label>' +
				'<input name="secret" type="password" autocomplete="new-password" required style="' + field + '">' +
				'<p class="hint" style="margin:-2px 0 8px;font-size:12px;color:' + c.dim + '"></p>' +
				'<label style="' + label + '">Your name (the one people you write to see)</label>' +
				'<input name="shown" autocomplete="off" style="' + field + '">' +
				server("imap", "Incoming mail server (IMAP)", [993, 143]) +
				server("smtp", "Outgoing mail server (SMTP)", [465, 587]) +
				'<label style="' + label + '">User name, if it isn\u2019t the email address</label>' +
				'<input name="user" autocomplete="off" spellcheck="false" autocapitalize="off" style="' + field + '">' +
				'<p class="err" role="alert" style="margin:0 0 8px;min-height:0;color:' + c.bad + '"></p>' +
				'<div style="display:flex;justify-content:flex-end;gap:8px">' +
				'<button type="submit" style="min-width:76px;padding:5px 14px;font:inherit;font-weight:600;color:#fff;background:#2f6fdf;border:0;border-radius:5px;cursor:pointer">Add</button>' +
				'<button type="button" data-close style="min-width:76px;padding:5px 14px;font:inherit;color:inherit;background:transparent;border:1px solid ' + c.edge +
				';border-radius:5px;cursor:pointer">Cancel</button></div></form>';
			document.body.appendChild(box);
			var f = box.querySelector("form"), err = f.querySelector(".err"), hint = f.querySelector(".hint"), go = f.querySelector("button[type=submit]");
			var busy = false, typed = false;
			function shut() {
				document.removeEventListener("keydown", keys, true);
				box.remove();
			}
			function keys(e) {
				if (e.key === "Escape" && !busy) { e.preventDefault(); shut(); }
			}
			document.addEventListener("keydown", keys, true);
			Array.prototype.forEach.call(box.querySelectorAll("[data-close]"), function (b) {
				b.addEventListener("click", function () { if (!busy) shut(); });
			});
			// The servers of the address, as far as they are known: until the owner types their own
			["imap_host", "smtp_host"].forEach(function (name) {
				f[name].addEventListener("input", function () { typed = true; });
			});
			f.address.addEventListener("input", function () {
				var domain = (f.address.value.split("@")[1] || "").trim().toLowerCase();
				var known = PROVIDERS.filter(function (p) { return p[0].test(domain); })[0];
				hint.textContent = known ? known[5] : "";
				if (typed) return;
				if (known) {
					f.imap_host.value = known[1]; f.imap_port.value = known[2]; f.smtp_host.value = known[3]; f.smtp_port.value = known[4];
				} else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) {
					f.imap_host.value = "imap." + domain; f.imap_port.value = 993; f.smtp_host.value = "smtp." + domain; f.smtp_port.value = 465;
					hint.textContent = "The servers below are a guess from the address: check them with your provider.";
				} else {
					f.imap_host.value = f.smtp_host.value = "";
				}
			});
			f.addEventListener("submit", function (e) {
				e.preventDefault();
				if (busy) return;
				err.textContent = "";
				if (!ok.test(f.address.value.trim())) { err.textContent = "Type the email address of the account."; f.address.focus(); return; }
				if (!f.secret.value) { err.textContent = "Type the password of the account."; f.secret.focus(); return; }
				if (!f.imap_host.value.trim() || !f.smtp_host.value.trim()) { err.textContent = "Name the account's mail servers."; return; }
				busy = true;
				go.disabled = true;
				go.textContent = "Signing in\u2026";
				relayCall({
					email: f.address.value.trim(), password: f.secret.value, name: f.shown.value.trim(), user: f.user.value.trim(),
					imap: { host: f.imap_host.value.trim(), port: Number(f.imap_port.value) },
					smtp: { host: f.smtp_host.value.trim(), port: Number(f.smtp_port.value) },
				}).then(function () {
					f.secret.value = "";
					leave(); // the page comes back with the account in it
				}, function (e2) {
					busy = false;
					go.disabled = false;
					go.textContent = "Add";
					err.textContent = e2.message;
				});
			});
			f.address.focus();
		};
		// Taking a personal account out again (MailCraft's Remove, on File \u203a Info): the server
		// forgets it and its password, and the page comes back without it.
		window.mailcraftRemoveAccount = function (address) {
			address = String(address || "").trim().toLowerCase();
			if (!relayed.accounts.some(function (r) { return r.email.toLowerCase() === address; })) return;
			relayCall({ remove: address }).then(function () { leave(); }, function (e) { note(e.message, true); });
		};
		signOutButton(email);
		protectNudge(email, password);
		holdNudge(email, password);
		start();
	}

	// A sign-in that waits for the owner's answer (the holds: one that was held, or a mail app
	// on a new network), or a password that has to be changed: a bar that leads to the Security
	// page, and stays until it is closed. Not for a mailbox an administrator opened.
	var HOLD_KEY = "mailcraft_hold_seen";
	function holdNudge(email, secret) {
		if (ssoOf(email) || !window.hcpMfa) return;
		window.hcpMfa.ask(basic(email, secret), { op: "holds" }).then(function (a) {
			if (a.status !== 200 || document.getElementById("mc_hold")) return;
			var seen = [];
			try { seen = JSON.parse(sessionStorage.getItem(HOLD_KEY) || "[]") || []; } catch (e) {}
			var waiting = (a.data.HOLDS || []).filter(function (h) { return seen.indexOf(h.ID) < 0; });
			var held = waiting.filter(function (h) { return h.STATE === "open"; });
			var locked = a.data.LOCKED === "yes" && seen.indexOf("locked") < 0;
			if (!waiting.length && !locked) return;
			// (a new password is waited for: the bar can't be closed, and comes back until it is changed)
			var must = a.data.LOCKED === "yes";
			locked = locked || must;
			var text = locked ? (a.data.LOCKED_BY === "staff" ? "Your administrator asks you to set a new password." : "A sign-in was reported as not yours. Change your password.")
				: held.length ? (held.length > 1 ? held.length + " sign-ins to this mailbox were held." : "A sign-in to this mailbox was held.") + " Was it you?"
				: "A mail app signed in from a new network. Was it you?";
			var bar = document.createElement("div");
			bar.id = "mc_hold";
			bar.setAttribute("role", "alert");
			bar.style.cssText = "position:fixed;left:50%;bottom:" + (document.getElementById("mc_nudge") ? 96 : 44) + "px;transform:translateX(-50%);z-index:15;display:flex;align-items:center;gap:12px;" +
				"max-width:min(92vw,560px);padding:10px 12px 10px 16px;border-radius:8px;font:14px system-ui,-apple-system,'Segoe UI',sans-serif;" +
				"color:#fff;background:#8a2d16;box-shadow:0 2px 12px rgba(0,0,0,.3)";
			var words = document.createElement("span");
			words.textContent = text;
			bar.appendChild(words);
			bar.insertAdjacentHTML("beforeend", '<a href="./security.html' + (locked ? "#password" : "") + '" target="_blank" rel="opener" style="color:#fff;font-weight:600;white-space:nowrap">' + (locked ? "Change it" : "Review") + "</a>" +
				(must ? "" : '<button type="button" aria-label="Close" style="border:0;background:none;color:#f3d6cd;font:18px/1 system-ui;cursor:pointer;padding:4px 6px">\u00d7</button>'));
			if (must) bar.style.paddingRight = "16px";
			function close() {
				try { sessionStorage.setItem(HOLD_KEY, JSON.stringify(seen.concat(waiting.map(function (h) { return h.ID; })))); } catch (e) {}
				bar.remove();
			}
			if (!must) {
				bar.querySelector("button").addEventListener("click", close);
				bar.querySelector("a").addEventListener("click", function () { setTimeout(close, 0); });
			}
			document.body.appendChild(bar);
		});
	}

	// A mailbox with neither an authenticator app nor a personal email is told where to set them
	// up (the Security page): a bar that stays until it is closed or followed, and then stays
	// away for two weeks. Not for a mailbox an administrator opened.
	var NUDGE_KEY = "mailcraft_security_nudge";
	function protectNudge(email, secret) {
		if (ssoOf(email) || !window.hcpMfa) return;
		var seen = {};
		try { seen = JSON.parse(localStorage.getItem(NUDGE_KEY) || "{}") || {}; } catch (e) {}
		if (Date.now() - (Number(seen[email.toLowerCase()]) || 0) < 14 * 86400000) return;
		window.hcpMfa.ask(basic(email, secret), { op: "gate" }).then(function (a) {
			if (a.status !== 200 || a.data.UNPROTECTED !== "yes" || document.getElementById("mc_nudge")) return;
			var bar = document.createElement("div");
			bar.id = "mc_nudge";
			bar.setAttribute("role", "status");
			bar.style.cssText = "position:fixed;left:50%;bottom:44px;transform:translateX(-50%);z-index:14;display:flex;align-items:center;gap:12px;" +
				"max-width:min(92vw,560px);padding:10px 12px 10px 16px;border-radius:8px;font:14px system-ui,-apple-system,'Segoe UI',sans-serif;" +
				"color:#fff;background:#2b2b2e;box-shadow:0 2px 12px rgba(0,0,0,.25)";
			bar.innerHTML = '<span>Only a password protects this mailbox, and you can\u2019t be asked if a sign-in looks wrong. Add a personal email or an authenticator app.</span>' +
				'<a href="./security.html" target="_blank" rel="opener" style="color:#9cc2ff;white-space:nowrap">Set it up</a>' +
				'<button type="button" aria-label="Close" style="border:0;background:none;color:#bbb;font:18px/1 system-ui;cursor:pointer;padding:4px 6px">\u00d7</button>';
			function close() {
				seen[email.toLowerCase()] = Date.now();
				try { localStorage.setItem(NUDGE_KEY, JSON.stringify(seen)); } catch (e) {}
				bar.remove();
			}
			bar.querySelector("button").addEventListener("click", close);
			bar.querySelector("a").addEventListener("click", function () { setTimeout(close, 0); });
			document.body.appendChild(bar);
		});
	}

	var css =
		"#mc_login{position:fixed;inset:0;z-index:10;display:flex;align-items:center;justify-content:center;padding:16px;" +
		"background:#e6e6e6;font:15px system-ui,-apple-system,'Segoe UI',sans-serif;color:#1d1d1f}" +
		"#mc_login form{width:100%;max-width:340px;background:#fff;border-radius:12px;padding:28px 24px;" +
		"box-shadow:0 2px 12px rgba(0,0,0,.08)}" +
		"#mc_login h1{margin:0 0 4px;font-size:22px;font-weight:600}" +
		"#mc_login p.sub{margin:0 0 20px;color:#666;font-size:14px}" +
		"#mc_login label{display:block;margin:0 0 14px;font-size:13px;color:#444}" +
		"#mc_login input{display:block;box-sizing:border-box;width:100%;margin-top:6px;padding:10px 12px;font:inherit;" +
		"color:inherit;background:#fff;border:1px solid #c8c8cc;border-radius:8px}" +
		"#mc_login input:focus{outline:2px solid #2f6fdf;outline-offset:-1px;border-color:transparent}" +
		"#mc_login button{width:100%;margin-top:6px;padding:11px;font:inherit;font-weight:600;color:#fff;" +
		"background:#2f6fdf;border:0;border-radius:8px;cursor:pointer}" +
		"#mc_login button:disabled{opacity:.6;cursor:default}" +
		"#mc_login .err{min-height:1.3em;margin:12px 0 0;color:#c4302b;font-size:13px}" +
		"#mc_login p.more{margin:16px 0 0;padding-top:12px;border-top:1px solid rgba(128,128,128,.25);color:#777;font-size:13px}" +
		"#mc_login p.more a{color:#2f6fdf}" +
		"#mc_login button .spin{display:inline-block;width:13px;height:13px;margin:0 8px -2px 0;" +
		"border:2px solid rgba(255,255,255,.4);border-top-color:#fff;border-radius:50%;animation:mc-spin .7s linear infinite}" +
		"#mc_login label.opt{display:flex;align-items:center;gap:8px;margin:10px 0 0;cursor:pointer;width:max-content}" +
		"#mc_login label.opt input{width:auto;margin:0;padding:0;accent-color:#2f6fdf;cursor:pointer}" +
		// Animations, only while they play (see motionPlays)
		".mc-motion #mc_login form{animation:mc-rise .35s cubic-bezier(.2,.8,.2,1) both}" +
		".mc-motion #mc_login form.shake{animation:mc-shake .4s cubic-bezier(.36,.07,.19,.97) both}" +
		".mc-motion #mc_login.leaving{transition:opacity .3s ease;opacity:0}" +
		".mc-motion #mc_login.leaving form{transition:transform .3s ease;transform:translateY(-8px) scale(.98)}" +
		".mc-motion #mc_login input{transition:border-color .15s,background-color .15s}" +
		".mc-motion #mc_login button{transition:background-color .15s,transform .1s}" +
		".mc-motion #mc_login button:hover:not(:disabled){background:#2a63c9}" +
		".mc-motion #mc_login button:active:not(:disabled){transform:scale(.98)}" +
		".mc-motion #mc_login .err.show{animation:mc-fade .25s ease both}" +
		"@keyframes mc-rise{from{opacity:0;transform:translateY(14px) scale(.98)}}" +
		"@keyframes mc-shake{10%,90%{transform:translateX(-1px)}20%,80%{transform:translateX(3px)}" +
		"30%,50%,70%{transform:translateX(-6px)}40%,60%{transform:translateX(6px)}}" +
		"@keyframes mc-fade{from{opacity:0}}" +
		// The spinner turns even with animations off: it says something is happening.
		"@keyframes mc-spin{to{transform:rotate(360deg)}}" +
		// the security phrase (shown in a browser that signed in to the mailbox before)
		"#mc_login .phrase{margin:-4px 0 14px;font-size:12.5px;color:#666;line-height:1.4}#mc_login .phrase:empty{display:none}" +
		"#mc_login .phrase.shown{padding:8px 10px;border:1px solid rgba(46,160,67,.5);border-radius:8px;background:rgba(46,160,67,.08)}" +
		"#mc_login .phrase.shown span{display:block;font-size:11.5px;opacity:.8}#mc_login .phrase.shown b{display:block;margin:2px 0;font-size:14px;color:#1d1d1f;overflow-wrap:anywhere}" +
		"@media (prefers-color-scheme:dark){#mc_login{background:#1f1f1f;color:#eee}" +
		"#mc_login form{background:#2a2a2c;box-shadow:none}#mc_login p.sub,#mc_login label{color:#aaa}" +
		"#mc_login input{background:#1f1f1f;border-color:#48484a}#mc_login .err{color:#ff6b61}" +
		"#mc_login .phrase{color:#aaa}#mc_login .phrase.shown{background:rgba(46,160,67,.12);border-color:rgba(46,160,67,.45)}#mc_login .phrase.shown b{color:#eee}}";

	function form() {
		var style = document.createElement("style");
		style.textContent = css;
		document.head.appendChild(style);
		var box = document.createElement("div");
		box.id = "mc_login";
		box.innerHTML =
			'<form novalidate autocomplete="on">' +
			"<h1>MailCraft</h1><p class=\"sub\">Sign in with your mailbox on " + location.hostname.replace(/^webmail\./, "") + "</p>" +
			'<label>Email address<input name="username" type="email" autocomplete="username" required></label>' +
			'<p class="phrase" aria-live="polite"></p>' +
			'<label>Password<input name="password" type="password" autocomplete="current-password" required></label>' +
			'<button type="submit">Sign in</button><p class="err" role="alert"></p>' +
			'<label class="opt" title="Also in MailCraft: File › Options › General › Animations">' +
			'<input type="checkbox" name="animations"> Animations</label>' +
			'<label class="opt" title="Untick on a computer that isn\u2019t yours: your mail is then removed from this browser when you sign out">' +
			'<input type="checkbox" name="keep"> Keep my mail on this device</label>' +
			'<p class="more"><a href="./security.html">Security settings</a>: authenticator app, recovery contacts</p></form>';
		document.body.appendChild(box);
		var loading = document.getElementById("mailcraft_loading");
		if (loading) loading.style.visibility = "hidden";

		var f = box.querySelector("form"), user = f.username, pass = f.password, anim = f.animations;
		var button = f.querySelector("button[type=submit]"), err = f.querySelector(".err");
		var given = new URLSearchParams(location.search).get("email");
		user.value = (given && ok.test(given) ? given : get(EMAIL_KEY)) || "";
		(user.value ? pass : user).focus();
		anim.checked = motionPlays();
		anim.addEventListener("change", function () { setAnimations(anim.checked); });
		f.keep.checked = keeps();
		f.keep.addEventListener("change", function () { set(KEEP_KEY, f.keep.checked ? "1" : "0"); });

		// The security phrase: asked for as soon as an address is typed. The server answers only
		// for a browser that signed in to that mailbox before (its cookie), so a copy of this page
		// on another address can't show it.
		var phraseBox = f.querySelector(".phrase"), phraseFor = "", phraseWait = null;
		function phrase() {
			var email = user.value.trim().toLowerCase();
			if (!ok.test(email)) { phraseFor = ""; phraseBox.className = "phrase"; phraseBox.textContent = ""; return; }
			if (email === phraseFor) return;
			phraseFor = email;
			fetch(location.origin + "/jmap/security", {
				method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op: "phrase", email: email }),
				credentials: "same-origin", cache: "no-store", redirect: "error",
			}).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
				if (phraseFor !== email) return;
				phraseBox.className = "phrase";
				if (d && d.STATE === "shown" && d.PHRASE) {
					phraseBox.className = "phrase shown";
					phraseBox.innerHTML = "<span>Your security phrase</span><b></b>If this isn\u2019t your phrase, don\u2019t type your password.";
					phraseBox.querySelector("b").textContent = d.PHRASE;
				} else if (d && d.STATE === "no_phrase") {
					phraseBox.innerHTML = 'Pick a security phrase in <a href="./security.html">Security settings</a>: it then shows here, so you can tell this page is the real one.';
				} else {
					phraseBox.textContent = "Your security phrase shows here once you\u2019ve signed in on this browser. If you usually see it and it\u2019s missing now, check the address before typing your password.";
				}
			}, function () { /* no phrase: the page works as before */ });
		}
		user.addEventListener("change", phrase);
		user.addEventListener("blur", phrase);
		user.addEventListener("input", function () { clearTimeout(phraseWait); phraseWait = setTimeout(phrase, 700); });
		if (user.value) phrase();

		function problem(text, field, shake) {
			err.textContent = text;
			err.classList.remove("show");
			f.classList.remove("shake");
			void f.offsetWidth; // restart the animations
			err.classList.add("show");
			if (shake) f.classList.add("shake");
			if (field) field.focus();
		}

		f.addEventListener("submit", function (e) {
			e.preventDefault();
			var email = user.value.trim(), password = pass.value;
			if (!ok.test(email)) { problem("Enter your full email address.", user); return; }
			if (!password) { problem("Enter your password.", pass); return; }
			err.textContent = "";
			button.disabled = true;
			button.innerHTML = '<span class="spin" aria-hidden="true"></span>Signing in…';
			check(email, password).then(function (mailboxes) {
				return token(email, password).then(function (given) {
					if (given) {
						var list = withoutSession(email);
						list.push({ email: email, token: given });
						keepSessions(list, email);
					}
					return { mailboxes: mailboxes, secret: given || password };
				});
			}).then(function (signed) {
				// from now on this browser shows the mailbox's security phrase (a cookie of the server's)
				fetch(location.origin + "/jmap/security", {
					method: "POST", headers: { Authorization: basic(email, signed.secret), "Content-Type": "application/json" },
					body: JSON.stringify({ op: "phrase_remember" }), credentials: "same-origin", cache: "no-store", redirect: "error",
				}).catch(function () {});
				if (loading) loading.style.visibility = "";
				signedIn(email, signed.secret, signed.mailboxes);
				// MailCraft starts underneath while the sign-in card fades away.
				function gone() { box.remove(); style.remove(); }
				if (!motionPlays()) { gone(); return; }
				box.classList.add("leaving");
				setTimeout(gone, 320);
			}, function (e) {
				button.disabled = false;
				button.textContent = "Sign in";
				problem(e.message, null, true);
				pass.select();
			});
		});
	}

	// The account this tab was last in view as is come back to without asking again, while the
	// server still takes its token; else its sign-in is forgotten and the page asks.
	function begin() {
		var ticket = new URLSearchParams(location.search).get("sso");
		if (ticket) {
			ssoOpen(ticket, function (text) {
				form();
				var err = document.querySelector("#mc_login .err");
				if (err) { err.textContent = text; err.classList.add("show"); }
			});
			return;
		}
		var back = activeSession();
		if (!back) { form(); return; }
		check(back.email, back.token).then(function (mailboxes) {
			keepSessions(sessions(), back.email);
			signedIn(back.email, back.token, mailboxes);
		}, function (e) {
			if (/Wrong email address or password/.test(e.message)) {
				var rest = withoutSession(back.email);
				keepSessions(rest, rest.length ? rest[0].email : "");
				if (rest.length) { begin(); return; }
			}
			form();
		});
	}

	if (document.body) begin();
	else document.addEventListener("DOMContentLoaded", begin);
})();
