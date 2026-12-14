/* The mailbox authenticator's code prompt (Hestia's kit: hcp_mfa), for the sign-in page of
   MailCraft and for the Security page.

   A sign-in whose password is right may still owe a code: from a new address, a new country, a
   VPN. The server says so (403 {"mfa": "required"}); hcpMfa.pass(email, authorization) then asks
   /jmap/security what is owed and settles it:
     - a sign-in that is held (403 {"mfa": "held"}: an unusual place, and nothing on file to ask
       the owner with) is told so, and nothing opens;
     - a browser trusted before proves it with a signing key that never leaves it (Web Crypto,
       kept in IndexedDB so that it can't be exported): no code, when only the address is new;
     - otherwise the owner types the code of their authenticator app, or one sent to their
       personal email, and may have this browser trusted for 30 days.
   It resolves once the server lets the sign-in by, and rejects when the owner gives up. */
(function () {
	"use strict";
	var API = location.origin + "/jmap/security";
	var DB = "hcp-mfa", STORE = "keys";
	var can = !!(window.crypto && crypto.subtle && window.indexedDB);

	function b64u(buf) {
		var bytes = new Uint8Array(buf), bin = "";
		for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
		return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
	}
	function open() {
		return new Promise(function (ok, no) {
			var r = indexedDB.open(DB, 1);
			r.onupgradeneeded = function () { r.result.createObjectStore(STORE); };
			r.onsuccess = function () { ok(r.result); };
			r.onerror = function () { no(r.error); };
		});
	}
	function store(mode, work) {
		return open().then(function (db) {
			return new Promise(function (ok, no) {
				var t = db.transaction(STORE, mode), r = work(t.objectStore(STORE));
				t.oncomplete = function () { db.close(); ok(r && r.result); };
				t.onerror = t.onabort = function () { db.close(); no(t.error); };
			});
		});
	}
	// what this browser holds for a mailbox: {pair, id}, the key pair and the server's name for it
	function held(email) {
		if (!can) return Promise.resolve(null);
		return store("readonly", function (s) { return s.get(email.toLowerCase()); }).then(function (v) { return v || null; }, function () { return null; });
	}
	function keep(email, rec) {
		return store("readwrite", function (s) { return s.put(rec, email.toLowerCase()); }).catch(function () {});
	}
	function drop(email) {
		if (!can) return Promise.resolve();
		return store("readwrite", function (s) { return s.delete(email.toLowerCase()); }).catch(function () {});
	}

	// One question to the server. {status, data}; never rejects.
	function ask(auth, body) {
		return fetch(API, {
			method: "POST", headers: { Authorization: auth, "Content-Type": "application/json" }, body: JSON.stringify(body),
			credentials: "omit", cache: "no-store", redirect: "error",
		}).then(function (r) {
			return r.text().then(function (t) {
				var data = {};
				try { data = JSON.parse(t) || {}; } catch (e) { /* not JSON: an error page */ }
				return { status: r.status, data: data };
			});
		}, function () {
			return { status: 0, data: { error: "Couldn't reach the mail server. Check your connection." } };
		});
	}
	function failed(a) {
		if (a.status === 401) return "Wrong email address or password.";
		if (a.status === 429) return "Too many attempts. Wait a minute and try again.";
		return a.data.error || "The mail server didn't answer (" + a.status + "). Try again shortly.";
	}

	var WHY = {
		new_address: "an address this mailbox hasn't signed in from before",
		new_country: "a country this mailbox hasn't signed in from before",
		travel: "a place too far from the last sign-in to have travelled to",
		hosting: "a VPN or hosting network",
		attacked: "an address that has attacked this server",
	};
	function why(gate) {
		var list = (gate.REASONS || []).map(function (k) { return WHY[k] || k; });
		return list.length ? list.join(", and ") : "somewhere new";
	}

	// The trusted device: the challenge signed with the key this browser holds for the mailbox.
	function trusted(email, auth, gate) {
		if (gate.STRONG === "yes" || !gate.CHALLENGE) return Promise.resolve(false);
		return held(email).then(function (rec) {
			if (!rec || !rec.pair || !rec.id) return false;
			return crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, rec.pair.privateKey, new TextEncoder().encode("hcp-mfa:" + gate.CHALLENGE)).then(function (sig) {
				return ask(auth, { op: "prove", trust: { id: rec.id, challenge: gate.CHALLENGE, sig: b64u(sig) } });
			}).then(function (a) {
				if (a.status === 200 && a.data.OK === "yes") return true;
				// (the server no longer knows this browser: its trust ended or was taken away)
				if (a.status === 200 && /not a trusted device|has ended/.test(a.data.ERROR || "")) return drop(email).then(function () { return false; });
				return false;
			}, function () { return false; });
		});
	}

	var STYLE =
		"#hcp_mfa{position:fixed;inset:0;z-index:40;display:flex;align-items:center;justify-content:center;padding:16px;" +
		"background:rgba(20,20,24,.55);font:15px/1.45 system-ui,-apple-system,'Segoe UI',sans-serif;color:#1d1d1f}" +
		"#hcp_mfa form{width:100%;max-width:380px;box-sizing:border-box;background:#fff;border-radius:12px;padding:26px 24px 20px;box-shadow:0 8px 40px rgba(0,0,0,.3)}" +
		"#hcp_mfa h1{margin:0 0 6px;font-size:20px;font-weight:600}" +
		"#hcp_mfa p{margin:0 0 14px;color:#555;font-size:14px}" +
		"#hcp_mfa p b{color:#1d1d1f;font-weight:600;overflow-wrap:anywhere}" +
		"#hcp_mfa label.code{display:block;margin:0 0 12px;font-size:13px;color:#444}" +
		"#hcp_mfa input[name=code]{display:block;box-sizing:border-box;width:100%;margin-top:6px;padding:10px 12px;font:600 22px/1.2 ui-monospace,SFMono-Regular,Consolas,monospace;" +
		"letter-spacing:.3em;text-align:center;color:inherit;background:#fff;border:1px solid #c7c7cc;border-radius:8px}" +
		"#hcp_mfa input[name=code]:focus{outline:2px solid #2f6fdf;outline-offset:-1px;border-color:transparent}" +
		"#hcp_mfa label.opt{display:flex;align-items:flex-start;gap:8px;margin:0 0 14px;font-size:14px;color:#333;cursor:pointer}" +
		"#hcp_mfa label.opt input{margin:3px 0 0;accent-color:#2f6fdf}" +
		"#hcp_mfa .row{display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap}" +
		"#hcp_mfa button{min-height:40px;padding:8px 16px;font:inherit;font-weight:600;border-radius:8px;cursor:pointer;border:1px solid #c7c7cc;background:transparent;color:inherit}" +
		"#hcp_mfa button.go{color:#fff;background:#2f6fdf;border-color:#2f6fdf}" +
		"#hcp_mfa button:disabled{opacity:.6;cursor:default}" +
		"#hcp_mfa button.link{min-height:0;padding:0;border:0;font-weight:400;color:#2f6fdf;text-decoration:underline;background:none}" +
		"#hcp_mfa .err{min-height:1.3em;margin:0 0 10px;color:#c4302b;font-size:13px}" +
		"#hcp_mfa .said{color:#1a7f37}" +
		"#hcp_mfa .other{margin:14px 0 0;font-size:13px}" +
		"@media (prefers-color-scheme:dark){#hcp_mfa{color:#eee}#hcp_mfa form{background:#2a2a2d}#hcp_mfa p{color:#b0b0b5}#hcp_mfa p b{color:#fff}" +
		"#hcp_mfa label.code,#hcp_mfa label.opt{color:#d0d0d4}#hcp_mfa input[name=code]{background:#1f1f21;border-color:#48484d}" +
		"#hcp_mfa button{border-color:#5a5a60}#hcp_mfa button.link{color:#7fb0ff}#hcp_mfa .err{color:#ff7b72}#hcp_mfa .said{color:#56d364}}";

	function esc(s) {
		return String(s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; });
	}

	// The prompt. Resolves once a code was taken; rejects when the owner gives up.
	function prompt(email, auth, gate) {
		return new Promise(function (done, gaveUp) {
			var app = (gate.METHODS || []).indexOf("totp") >= 0, mail = (gate.METHODS || []).indexOf("email") >= 0;
			var method = app ? "totp" : "email", sent = false, busy = false;
			var style = document.createElement("style");
			style.textContent = STYLE;
			var box = document.createElement("div");
			box.id = "hcp_mfa";
			box.setAttribute("role", "dialog");
			box.setAttribute("aria-modal", "true");
			box.setAttribute("aria-labelledby", "hcp_mfa_h");
			box.innerHTML = '<form novalidate><h1 id="hcp_mfa_h">Check that it’s you</h1>' +
				"<p>This sign-in to <b>" + esc(email) + "</b> comes from " + esc(why(gate)) + ".</p>" +
				'<p class="how"></p>' +
				'<label class="code"><span></span><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" pattern="[0-9 ]*" aria-describedby="hcp_mfa_err"></label>' +
				(can ? '<label class="opt"><input type="checkbox" name="trust"><span>Trust this browser for 30 days. Only on a device that is yours: it then skips the code when just the address is new.</span></label>' : "") +
				'<p class="err" id="hcp_mfa_err" role="alert"></p>' +
				'<div class="row"><button type="button" data-close>Cancel</button><button type="submit" class="go">Verify</button></div>' +
				'<p class="other"></p></form>';
			var f = box.querySelector("form"), how = f.querySelector(".how"), label = f.querySelector("label.code span"),
				code = f.elements.code, err = f.querySelector(".err"), go = f.querySelector("button.go"), other = f.querySelector(".other");
			function say(text, good) {
				err.textContent = text || "";
				err.classList.toggle("said", !!good);
			}
			function send() {
				if (busy) return;
				busy = true;
				say("Sending…", true);
				ask(auth, { op: "send_code" }).then(function (a) {
					busy = false;
					if (a.status !== 200) { say(failed(a)); return; }
					sent = true;
					say("A code was sent to " + (a.data.SENT || "your personal email") + ". It works for 10 minutes.", true);
					show();
					code.focus();
				});
			}
			function show() {
				if (method === "totp") {
					how.textContent = "Open your authenticator app and type the 6-digit code it shows for this mailbox.";
					label.textContent = "Code from the app";
					other.innerHTML = mail ? '<button type="button" class="link" data-mail>Email me a code instead</button>' : "";
				} else {
					how.textContent = sent ? "Type the 6-digit code from the message sent to " + (gate.EMAIL || "your personal email") + "."
						: "A code can be sent to your personal email, " + (gate.EMAIL || "the one on file") + ".";
					label.textContent = "Code from the email";
					other.innerHTML = (sent ? '<button type="button" class="link" data-send>Send another code</button>' : "") +
						(app ? (sent ? " · " : "") + '<button type="button" class="link" data-app>Use the authenticator app</button>' : "");
					go.textContent = sent ? "Verify" : "Send the code";
					code.closest("label").hidden = !sent;
					return;
				}
				go.textContent = "Verify";
				code.closest("label").hidden = false;
			}
			function shut() {
				document.removeEventListener("keydown", keys, true);
				box.remove();
				style.remove();
			}
			function keys(e) {
				if (e.key === "Escape") { e.preventDefault(); shut(); gaveUp(new Error("The sign-in was not finished: no code was entered.")); }
				// (the page behind is not reached with the keyboard while this is open)
				if (e.key === "Tab") {
					var all = Array.prototype.filter.call(f.querySelectorAll("input,button"), function (x) { return !x.disabled && x.offsetParent !== null; });
					var first = all[0], last = all[all.length - 1];
					if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
					else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
				}
			}
			box.addEventListener("click", function (e) {
				var b = e.target.closest("button");
				if (!b) return;
				if (b.hasAttribute("data-close")) { shut(); gaveUp(new Error("The sign-in was not finished: no code was entered.")); }
				else if (b.hasAttribute("data-mail")) { method = "email"; say(""); show(); if (!sent) send(); }
				else if (b.hasAttribute("data-app")) { method = "totp"; say(""); show(); code.focus(); }
				else if (b.hasAttribute("data-send")) send();
			});
			f.addEventListener("submit", function (e) {
				e.preventDefault();
				if (busy) return;
				if (method === "email" && !sent) { send(); return; }
				var typed = code.value.replace(/[\s-]/g, "");
				if (!/^\d{6}$/.test(typed)) { say("Type the 6 digits of the code."); code.focus(); return; }
				busy = true;
				go.disabled = true;
				say("");
				var trust = can && f.elements.trust && f.elements.trust.checked;
				// (the key is made first: only its public half is sent, with the code)
				var made = !trust ? Promise.resolve(null)
					: crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]).then(function (pair) {
						return crypto.subtle.exportKey("raw", pair.publicKey).then(function (raw) { return { pair: pair, pub: b64u(raw) }; });
					}).catch(function () { return null; });
				made.then(function (key) {
					var body = { op: "prove", code: typed, method: method };
					if (key) body.remember = key.pub;
					return ask(auth, body).then(function (a) {
						busy = false;
						go.disabled = false;
						if (a.status !== 200) { say(failed(a)); return; }
						if (a.data.HELD === "yes") {
							// (held meanwhile: a code opens nothing)
							shut();
							heldPanel(email, a.data.ERROR, a.data.HELD_BY).catch(gaveUp);
							return;
						}
						if (a.data.OK !== "yes") {
							say(a.data.ERROR || "That code isn't right.");
							code.value = "";
							code.focus();
							return;
						}
						var after = key && a.data.TRUST ? keep(email, { pair: key.pair, id: a.data.TRUST }) : Promise.resolve();
						after.then(function () { shut(); done(true); });
					});
				});
			});
			document.head.appendChild(style);
			document.body.appendChild(box);
			document.addEventListener("keydown", keys, true);
			show();
			if (method === "totp") code.focus(); else go.focus();
		});
	}

	// A sign-in that is held: told so. Always rejects, once the owner has read it. `by`: "staff"
	// (the administrator holds the whole mailbox: no place gets in), "password" (a new password
	// is waited for: usual places still get in), or nothing (an unusual place).
	function heldPanel(email, words, by) {
		var staff = by === "staff";
		return new Promise(function (done, gaveUp) {
			var style = document.createElement("style");
			style.textContent = STYLE;
			var box = document.createElement("div");
			box.id = "hcp_mfa";
			box.setAttribute("role", "alertdialog");
			box.setAttribute("aria-modal", "true");
			box.setAttribute("aria-labelledby", "hcp_mfa_h");
			box.setAttribute("aria-describedby", "hcp_mfa_why");
			box.innerHTML = '<form novalidate><h1 id="hcp_mfa_h">' + (staff ? "This mailbox is held" : "This sign-in is held") + "</h1>" +
				"<p>The password for <b>" + esc(email) + "</b> is right, but " + (staff ? "nobody can sign in to this mailbox right now." : "this sign-in was not let in.") + "</p>" +
				'<p id="hcp_mfa_why">' + esc(words || "It comes from a place this mailbox has not signed in from before. Your administrator has been told and can release it.") + "</p>" +
				(staff ? "" : "<p>Signing in from a place you usually use still works.</p>") +
				'<div class="row"><button type="submit" class="go">OK</button></div></form>';
			function shut(e) {
				if (e) e.preventDefault();
				document.removeEventListener("keydown", keys, true);
				box.remove();
				style.remove();
				gaveUp(new Error(staff ? "This mailbox is held by its administrator." : "This sign-in is held."));
			}
			function keys(e) {
				if (e.key === "Escape") shut(e);
				if (e.key === "Tab") { e.preventDefault(); box.querySelector("button").focus(); }
			}
			box.querySelector("form").addEventListener("submit", shut);
			document.head.appendChild(style);
			document.body.appendChild(box);
			document.addEventListener("keydown", keys, true);
			box.querySelector("button").focus();
		});
	}

	// What a sign-in owes, settled. `auth` is its Authorization header (the password's).
	function pass(email, auth) {
		return ask(auth, { op: "gate" }).then(function (a) {
			if (a.status !== 200) throw new Error(failed(a));
			var gate = a.data;
			if (gate.HELD === "yes") return heldPanel(email, gate.HELD_WHY, gate.HELD_BY);
			if (gate.ASK !== "yes") return true;
			return trusted(email, auth, gate).then(function (ok) {
				return ok || prompt(email, auth, gate);
			});
		});
	}

	window.hcpMfa = { pass: pass, ask: ask, forget: drop, held: held };
})();
