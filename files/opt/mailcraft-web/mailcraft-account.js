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
		return !(t instanceof Element) || !!t.closest("#mc_login");
	}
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
		var proto = window.Storage && Storage.prototype;
		if (!window.indexedDB || !proto) return Promise.resolve();
		var realGet = proto.getItem, realSet = proto.setItem, realRemove = proto.removeItem;
		function mine(storage, key) {
			try { return key === MAILBOX_KEY && storage === window.localStorage; } catch (e) { return false; }
		}
		function save() {
			timer = null;
			if (!db) return;
			try {
				var store = db.transaction(STORE, "readwrite").objectStore(STORE);
				if (mem === null) store.delete(MAILBOX_KEY); else store.put(mem, MAILBOX_KEY);
			} catch (e) {}
		}
		function changed() {
			// (While the page is being left there is no later: MailCraft saves once more then.)
			if (leaving) { if (timer !== null) { clearTimeout(timer); } save(); return; }
			if (timer === null) timer = setTimeout(save, 400);
		}
		return new Promise(function (resolve) {
			var open;
			try { open = indexedDB.open(DB, 1); } catch (e) { resolve(); return; }
			open.onupgradeneeded = function () { open.result.createObjectStore(STORE); };
			open.onerror = open.onblocked = function () { resolve(); };
			open.onsuccess = function () {
				db = open.result;
				var read;
				try { read = db.transaction(STORE, "readonly").objectStore(STORE).get(MAILBOX_KEY); } catch (e) { db = null; resolve(); return; }
				read.onerror = function () { db = null; resolve(); };
				read.onsuccess = function () {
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
					var was = null;
					try { was = realGet.call(localStorage, MAILBOX_KEY); } catch (e) {}
					if (typeof read.result === "string") mem = read.result;
					else if (was !== null) { mem = was; changed(); } // the copy an earlier version kept
					if (was !== null) { try { realRemove.call(localStorage, MAILBOX_KEY); } catch (e) {} }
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
				};
			};
		});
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

	function check(email, password) {
		return fetch(SESSION, {
			headers: { Authorization: basic(email, password) },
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

	// Signing out reloads the page, which forgets the password (it is only held in memory). The
	// copy of the mail MailCraft keeps in this browser stays, so that signing in again finds it and
	// only what is new is read from the server; unless "Keep my mail on this device" was unticked on
	// the sign-in page (someone else's computer). It is then removed on the next load, before
	// MailCraft starts, so a save MailCraft makes while the page unloads can't put it back.
	var SIGNOUT_KEY = "mailcraft_jmap_signout";
	var KEEP_KEY = "mailcraft_jmap_keep"; // "0": remove the copy when signing out
	function keeps() { return get(KEEP_KEY) !== "0"; }
	stored.then(function () {
		try {
			if (sessionStorage.getItem(SIGNOUT_KEY)) {
				sessionStorage.removeItem(SIGNOUT_KEY);
				drop(MAILBOX_KEY);
			}
		} catch (e) {}
	});

	function signOut(email) {
		// (No question: the mail stays on the server, and signing in again brings it back.)
		if (!keeps()) { try { sessionStorage.setItem(SIGNOUT_KEY, "1"); } catch (e) { drop(MAILBOX_KEY); } }
		if (!motionPlays()) { location.reload(); return; }
		// Fade the window out to the page colour, then reload.
		var cover = document.createElement("div");
		cover.id = "mc_cover";
		document.body.appendChild(cover);
		requestAnimationFrame(function () { cover.style.opacity = "1"; });
		setTimeout(function () { location.reload(); }, 220);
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
						return { name: String(p.name || "").trim() || p.email, email: p.email, kind: "mailbox" };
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
		stored.then(function () { signedInNow(email, password, mailboxes); });
	}

	function signedInNow(email, password, mailboxes) {
		// Another person signing in on this browser must not see the last one's stored mail.
		var last = get(EMAIL_KEY);
		if (last && last.toLowerCase() !== email.toLowerCase()) drop(MAILBOX_KEY);
		set(EMAIL_KEY, email);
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
		// MailCraft only adds the accounts it is told of. When the shared mailboxes are no longer
		// the ones its copy was made with, the copy is made again, so that one taken away is gone.
		var now = mailboxes.map(function (m) { return m.address.toLowerCase() + " " + m.access + " " + !!m.send + " " + folders(m); }).sort().join(",");
		if ((get(SHARED_KEY) || "") !== now) {
			if (get(SHARED_KEY) !== null || now) drop(MAILBOX_KEY);
			set(SHARED_KEY, now);
		}
		window.mailcraftJmap = {
			accounts: accounts,
			// (One's own password, but for a mailbox opened since with another: see below.)
			secret: function (address, session) {
				var key = keyOf(address, session);
				return Object.prototype.hasOwnProperty.call(opened, key) ? opened[key] : password;
			},
		};
		// The account panel (MailCraft's, under the picture at the top right): signing out;
		// opening a mailbox that was shared with one, by its address; and signing in to another
		// mailbox of this server with its own password. That password is kept here in memory, as
		// the first one is, and handed to MailCraft for that mailbox alone.
		var opened = {};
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

		// Sign in with a different account: another mailbox of this server, with its own password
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
				opened[keyOf(address, SESSION)] = secret;
				var account = { email: address, session: SESSION, name: address };
				named(account);
				signInState("ok", "", account);
			}).catch(function (e) {
				signInState("error", e.message);
			});
		};
		signInState("idle");
		// Folders are made in one's own mailbox and in those shared to manage (the whole mailbox)
		syncFolders(accounts.filter(function (a, i) { return i === 0 || mailboxes[i - 1].access === "manage"; }), password);
		shareFolders(email, password);
		directory(email, password);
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
		signOutButton(email);
		start();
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
		"@media (prefers-color-scheme:dark){#mc_login{background:#1f1f1f;color:#eee}" +
		"#mc_login form{background:#2a2a2c;box-shadow:none}#mc_login p.sub,#mc_login label{color:#aaa}" +
		"#mc_login input{background:#1f1f1f;border-color:#48484a}#mc_login .err{color:#ff6b61}}";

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
			'<label>Password<input name="password" type="password" autocomplete="current-password" required></label>' +
			'<button type="submit">Sign in</button><p class="err" role="alert"></p>' +
			'<label class="opt" title="Also in MailCraft: File › Options › General › Animations">' +
			'<input type="checkbox" name="animations"> Animations</label>' +
			'<label class="opt" title="Untick on a computer that isn\u2019t yours: your mail is then removed from this browser when you sign out">' +
			'<input type="checkbox" name="keep"> Keep my mail on this device</label></form>';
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
				if (loading) loading.style.visibility = "";
				signedIn(email, password, mailboxes);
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

	if (document.body) form();
	else document.addEventListener("DOMContentLoaded", form);
})();
