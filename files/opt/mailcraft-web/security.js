/* The Security page of a mailbox (security.html): the authenticator app, the ways to reach the
   owner that are not the mailbox itself, the browsers they trusted, and stopping a reset they
   did not ask for. Everything is asked of /jmap/security (mfa.js: hcpMfa.ask), as the mailbox
   signed in: with MailCraft's session of this tab when there is one, else with the password
   typed here, traded at once for a token that is kept only while the page is open. */
(function () {
	"use strict";
	var $ = function (s, r) { return (r || document).querySelector(s); };
	var ok = /^[^\s@*:]+@[^\s@*:]+\.[^\s@*:]+$/;
	var me = null;      // {email, secret}
	var S = null;       // what the server says of the mailbox (op status)
	var setup = null;   // a setup of the app under way: {SECRET, URI}
	var mine = "";      // this browser's trusted-device id, when it is one

	function esc(s) {
		return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; });
	}
	function basic(email, secret) {
		var bytes = new TextEncoder().encode(email + ":" + secret), bin = "";
		for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
		return "Basic " + btoa(bin);
	}
	function when(ts) {
		return ts ? new Date(ts * 1000).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
	}

	// --- asking the server ---------------------------------------------------------------------

	// One question, as the mailbox. A code owed for the sign-in or for a change is asked for
	// (once each), then the question again. Rejects with what to tell the owner.
	function api(op, extra, tried) {
		tried = tried || {};
		var body = { op: op };
		Object.keys(extra || {}).forEach(function (k) { body[k] = extra[k]; });
		return window.hcpMfa.ask(basic(me.email, me.secret), body).then(function (a) {
			if (a.status === 200) return a.data;
			if (a.status === 403 && a.data.mfa === "required" && !tried.gate) {
				tried.gate = true;
				return window.hcpMfa.pass(me.email, basic(me.email, me.secret)).then(function () { return api(op, extra, tried); });
			}
			if (a.status === 422 && /^enter a code first/.test(a.data.error || "") && !tried.unlock) {
				tried.unlock = true;
				return unlock().then(function () { return api(op, extra, tried); });
			}
			if (a.status === 401) {
				signedOut("You were signed out. Sign in again.");
				throw new Error("You were signed out.");
			}
			var text = a.data.error || "The mail server didn't answer (" + a.status + "). Try again shortly.";
			throw new Error(text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? "" : "."));
		});
	}

	// A change to what protects the mailbox needs a fresh code: the app's, or one by email.
	function unlock() {
		return new Promise(function (done, gaveUp) {
			var d = $("#unlock"), f = $("form", d), msg = $(".msg", d), how = $(".how", d), mail = $("[data-mail]", d);
			var app = S && S.AUTHENTICATOR === "on", method = app ? "totp" : "email", settled = false;
			function say(text, good) { msg.textContent = text || ""; msg.classList.toggle("good", !!good); }
			function send() {
				mail.disabled = true;
				window.hcpMfa.ask(basic(me.email, me.secret), { op: "send_code", purpose: "unlock" }).then(function (a) {
					mail.disabled = false;
					if (a.status !== 200) { say(a.data.error || "The code could not be sent."); return; }
					method = "email";
					how.textContent = "Type the 6-digit code from the message sent to " + (a.data.SENT || "your personal email") + ". It works for 10 minutes.";
					mail.textContent = "Send another code";
					say("");
					f.elements.code.focus();
				});
			}
			function end(fn, value) {
				if (settled) return;
				settled = true;
				f.onsubmit = mail.onclick = d.oncancel = null;
				$("[data-close]", d).onclick = null;
				if (d.open) d.close();
				fn(value);
			}
			f.elements.code.value = "";
			say("");
			how.textContent = app ? "Type the 6-digit code your authenticator app shows for this mailbox." : "A code is sent to your personal email.";
			mail.hidden = !(S && S.EMAIL);
			mail.textContent = app ? "Email me a code instead" : "Send another code";
			mail.onclick = send;
			$("[data-close]", d).onclick = function () { end(gaveUp, new Error("Nothing was changed: no code was entered.")); };
			d.oncancel = function (e) { e.preventDefault(); end(gaveUp, new Error("Nothing was changed: no code was entered.")); };
			f.onsubmit = function (e) {
				e.preventDefault();
				var code = f.elements.code.value.replace(/[\s-]/g, "");
				if (!/^\d{6}$/.test(code)) { say("Type the 6 digits of the code."); return; }
				window.hcpMfa.ask(basic(me.email, me.secret), { op: "unlock", code: code, method: method }).then(function (a) {
					if (a.status === 200) { end(done, true); return; }
					say(a.data.error ? a.data.error.charAt(0).toUpperCase() + a.data.error.slice(1) + "." : "That code isn't right.");
					f.elements.code.value = "";
					f.elements.code.focus();
				});
			};
			d.showModal();
			if (!app) send(); else f.elements.code.focus();
		});
	}

	// --- signing in ----------------------------------------------------------------------------

	// MailCraft's own session of this tab (see mailcraft-account.js), when the page was opened from it
	function fromMailCraft() {
		try {
			var list = JSON.parse(sessionStorage.getItem("mailcraft_jmap_sessions") || "[]");
			var active = (sessionStorage.getItem("mailcraft_jmap_active") || "").toLowerCase();
			list = (Array.isArray(list) ? list : []).filter(function (x) { return x && ok.test(x.email) && typeof x.token === "string" && !x.sso; });
			var one = list.filter(function (x) { return x.email.toLowerCase() === active; })[0] || list[0];
			return one ? { email: one.email, secret: one.token } : null;
		} catch (e) { return null; }
	}

	function signedOut(text) {
		me = S = setup = null;
		$("#page").hidden = true;
		$("#signin").hidden = false;
		var f = $("#signin form");
		$(".msg", f).textContent = text || "";
		(f.elements.username.value ? f.elements.password : f.elements.username).focus();
	}

	function signIn(e) {
		e.preventDefault();
		var f = e.target, msg = $(".msg", f), go = $("button", f);
		var email = f.elements.username.value.trim(), password = f.elements.password.value;
		if (!ok.test(email)) { msg.textContent = "Enter your full email address."; return; }
		if (!password) { msg.textContent = "Enter your password."; return; }
		msg.textContent = "";
		go.disabled = true;
		var auth = basic(email, password);
		// the code, where one is owed; then a token in the password's place
		window.hcpMfa.pass(email, auth).then(function () {
			return fetch(location.origin + "/jmap/login", {
				method: "POST", headers: { Authorization: auth, "Content-Type": "application/json" }, body: "{}",
				credentials: "omit", cache: "no-store", redirect: "error",
			}).then(function (r) { return r.ok ? r.json() : {}; }, function () { return {}; });
		}).then(function (a) {
			me = { email: email, secret: a && typeof a.token === "string" && a.token ? a.token : password };
			f.elements.password.value = "";
			go.disabled = false;
			return load();
		}).catch(function (err) {
			go.disabled = false;
			msg.textContent = err.message;
			f.elements.password.select();
		});
	}

	// --- the page --------------------------------------------------------------------------------

	function load() {
		return Promise.all([api("status"), window.hcpMfa.held(me.email)]).then(function (got) {
			S = got[0];
			mine = got[1] && got[1].id ? got[1].id : "";
			$("#signin").hidden = true;
			$("#page").hidden = false;
			$("#who").textContent = S.MAILBOX;
			document.title = "Security · " + S.MAILBOX;
			draw();
		});
	}

	function card(id, title, body, cls) {
		return '<section class="card' + (cls ? " " + cls : "") + '" id="' + id + '" aria-labelledby="' + id + '-h"><h2 id="' + id + '-h">' + title + "</h2>" + body + '<p class="msg" role="status"></p></section>';
	}

	function draw() {
		var out = "";
		// a reset somebody asked for: the owner's to stop
		(S.RESETS || []).forEach(function (r) {
			out += card("reset-" + r.ID, "A reset of your authenticator app is waiting",
				"<p>Asked for by <b>" + esc(r.BY) + "</b> on " + esc(when(r.REQUESTED)) + ": “" + esc(r.REASON) + "”. It takes effect on <b>" + esc(when(r.DUE)) +
				"</b>. Afterwards you set the app up again here.</p><p>If you asked for this, leave it. If you did not, stop it.</p>" +
				'<div class="row"><button type="button" class="danger" data-act="reset-stop" data-id="' + r.ID + '">Stop it: I didn’t ask for this</button></div>', "warn");
		});
		// the app
		if (S.AUTHENTICATOR === "on") {
			out += card("app", "Authenticator app",
				'<p><span class="state on">On</span> since ' + esc(when(S.SINCE)) + ". A sign-in from a new address, a new country or a VPN asks for its code.</p>" +
				(S.PAUSED_UNTIL ? "<p>Too many wrong codes were typed: codes are paused until " + esc(when(S.PAUSED_UNTIL)) + ".</p>" : "") +
				'<p>New phone? Remove the app here while you still have the old one, then set it up again. Lost the phone: ask your administrator or help desk for a reset.</p>' +
				'<div class="row"><button type="button" class="danger" data-act="app-remove">Remove the app</button></div>');
		} else if (setup) {
			out += card("app", "Set up the authenticator app",
				'<div class="qr">' + (window.hcpQR ? window.hcpQR.svg(setup.URI, "QR code to scan with the authenticator app") : "") +
				"<ol><li>Open an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Aegis, 1Password…).</li>" +
				"<li>Add an account by scanning this code. Can’t scan? Type this key instead: <code class=\"secret\">" + esc(setup.SECRET.replace(/(.{4})/g, "$1 ").trim()) + "</code></li>" +
				"<li>Type the 6-digit code the app now shows.</li></ol></div>" +
				'<form data-form="app-confirm" novalidate><label>Code from the app<input class="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7"></label>' +
				'<div class="row"><button type="submit" class="go">Turn it on</button><button type="button" data-act="app-cancel">Cancel</button></div></form>');
		} else {
			out += card("app", "Authenticator app",
				'<p><span class="state off">Not set up</span></p><p>An app on your phone shows a 6-digit code that changes every half minute. A sign-in from a new address, a new country or a VPN then needs that code as well as your password, so a stolen password alone opens nothing.</p>' +
				'<div class="row"><button type="button" class="go" data-act="app-begin">Set it up</button></div>');
		}
		// the personal email
		out += card("email", "Personal email",
			"<p>An address with another provider (not on this mail server). Codes can be sent there when you don’t have the app at hand, and you are told there when something changes.</p>" +
			(S.EMAIL ? '<p><span class="state on">' + esc(S.EMAIL) + "</span></p>" : '<p><span class="state off">None</span></p>') +
			(S.EMAIL_PENDING ? '<form data-form="email-confirm" novalidate><p>A code was sent to <b>' + esc(S.EMAIL_PENDING) + '</b>. Type it to finish.</p><label>Code from the email<input class="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7"></label>' +
				'<div class="row"><button type="submit" class="go">Confirm</button></div></form>' : "") +
			'<form data-form="email-set" novalidate><label>' + (S.EMAIL ? "Change it to" : "Your personal email") + '<input name="email" type="email" autocomplete="email" placeholder="you@example.org"></label>' +
			'<div class="row"><button type="submit">Send me a code</button>' + (S.EMAIL ? '<button type="button" class="danger" data-act="email-remove">Remove</button>' : "") + "</div></form>");
		// the phone number
		out += card("phone", "Phone number",
			"<p>For the help desk to call you back before it resets your authenticator app. No codes are sent to it.</p>" +
			'<form data-form="phone-set" novalidate><label>Phone number, with the country code<input name="phone" type="tel" autocomplete="tel" placeholder="+1 555 010 0142" value="' + esc(S.PHONE) + '"></label>' +
			'<div class="row"><button type="submit">Save</button>' + (S.PHONE ? '<button type="button" class="danger" data-act="phone-remove">Remove</button>' : "") + "</div></form>");
		// the security questions
		var have = S.QUESTIONS || [];
		var rows = "";
		for (var i = 0; i < 3; i++) {
			rows += '<label>Question ' + (i + 1) + (i === 2 ? " (optional)" : "") + '<input name="q' + i + '" type="text" maxlength="120" autocomplete="off" value="' + esc(have[i] || "") + '" placeholder="' + ["The street you grew up on?", "Your first pet’s name?", ""][i] + '"></label>' +
				'<label>Its answer<input name="a' + i + '" type="text" maxlength="200" autocomplete="off"></label>';
		}
		out += card("questions", "Security questions",
			"<p>An extra check the help desk can ask on top of calling you back or a code by email, never instead of them. " +
			(have.length ? "<b>" + have.length + " set.</b> To change them, type all of them again with their answers." : "Pick questions whose answers can’t be looked up about you.") + "</p>" +
			'<form data-form="questions-set" novalidate>' + rows + '<div class="row"><button type="submit">Save the questions</button>' +
			(have.length ? '<button type="button" class="danger" data-act="questions-remove">Remove them</button>' : "") + "</div></form>");
		// trusted browsers
		var devs = S.DEVICES || [];
		out += card("devices", "Trusted browsers",
			"<p>A browser you chose to trust skips the code when only the address is new, for 30 days. A new country or a VPN still asks.</p>" +
			(devs.length ? '<ul class="list">' + devs.map(function (d) {
				return "<li><span><b>" + esc(d.LABEL || "A browser") + "</b>" + (d.ID === mine ? " (this one)" : "") + "<small>last used " + esc(when(d.LAST)) + (d.IP ? " from " + esc(d.IP) : "") +
					", trusted until " + esc(when(d.EXPIRES)) + '</small></span><button type="button" data-act="device-remove" data-id="' + esc(d.ID) + '">Remove</button></li>';
			}).join("") + "</ul>" : '<p><span class="state off">None</span></p>'));
		// not me
		out += card("notme", "Something wasn’t you?",
			"<p>A sign-in, a code you didn’t ask for, a reset you didn’t request: this forgets every trusted browser and approved address, stops any waiting reset and signs your mailbox out of webmail everywhere. Then change your password.</p>" +
			'<div class="row"><button type="button" class="danger" data-act="not-me">This wasn’t me: lock it down</button></div>');
		$("#sections").innerHTML = out;
	}

	function note(sectionId, text, good) {
		var m = $("#" + sectionId + " .msg");
		if (!m) return;
		m.textContent = text || "";
		m.classList.toggle("good", !!good);
	}

	// What was asked, done; the page drawn again with what the server now says; then a word on it.
	function run(sectionId, work, done) {
		note(sectionId, "");
		return work().then(function () {
			return api("status");
		}).then(function (s) {
			S = s;
			draw();
			if (done) note(sectionId, done, true);
		}, function (e) {
			note(sectionId, e.message);
		});
	}

	// (a button that undoes protection is pressed twice)
	function sure(b) {
		if (!b.classList.contains("danger") || b.classList.contains("sure")) return true;
		b.classList.add("sure");
		b.dataset.was = b.textContent;
		b.textContent = "Yes: " + b.textContent.charAt(0).toLowerCase() + b.textContent.slice(1);
		return false;
	}

	function clicked(e) {
		var b = e.target.closest("[data-act]");
		if (!b || b.disabled) return;
		var act = b.dataset.act;
		if (!sure(b)) return;
		b.disabled = true;
		var again = function () { b.disabled = false; };
		if (act === "app-begin") {
			note("app", "");
			api("begin").then(function (d) { setup = d; draw(); var c = $('#app input[name="code"]'); if (c) c.focus(); }, function (err) { again(); note("app", err.message); });
		} else if (act === "app-cancel") {
			setup = null;
			draw();
		} else if (act === "app-remove") {
			run("app", function () { return api("remove"); }, "The app was removed. Only your password protects sign-ins now" + (S.EMAIL ? ", with codes by email." : ".")).then(again);
		} else if (act === "email-remove") {
			run("email", function () { return api("set_email", { email: "" }); }, "Removed.").then(again);
		} else if (act === "phone-remove") {
			run("phone", function () { return api("set_phone", { phone: "" }); }, "Removed.").then(again);
		} else if (act === "questions-remove") {
			run("questions", function () { return api("set_questions", { items: [] }); }, "Removed.").then(again);
		} else if (act === "device-remove") {
			var id = b.dataset.id;
			run("devices", function () {
				return api("trust_delete", { id: id }).then(function () { if (id === mine) { mine = ""; return window.hcpMfa.forget(me.email); } });
			}, "Removed: that browser is asked for a code again.").then(again);
		} else if (act === "reset-stop") {
			run("app", function () { return api("reset_cancel", { id: Number(b.dataset.id) }); }, "The reset was stopped. If you didn’t ask for it, tell your administrator, and consider the button at the bottom of this page.").then(again);
		} else if (act === "not-me") {
			note("notme", "");
			api("not_me").then(function () {
				return window.hcpMfa.forget(me.email);
			}).then(function () {
				try { sessionStorage.removeItem("mailcraft_jmap_sessions"); sessionStorage.removeItem("mailcraft_jmap_active"); } catch (err) { /* private mode */ }
				signedOut("Done: trusted browsers and approved addresses are forgotten, and webmail is signed out everywhere. Change your mailbox password now (in Roundcube: Settings, Password), or ask your administrator to.");
				$("#signin .msg").classList.add("good");
			}, function (err) { again(); note("notme", err.message); });
		}
	}

	function submitted(e) {
		var f = e.target.closest("form[data-form]");
		if (!f) return;
		e.preventDefault();
		var kind = f.dataset.form, go = $("button[type=submit]", f), sec = f.closest("section").id;
		var code = f.elements.code ? f.elements.code.value.replace(/[\s-]/g, "") : "";
		if (f.elements.code && !/^\d{6}$/.test(code)) { note(sec, "Type the 6 digits of the code."); f.elements.code.focus(); return; }
		go.disabled = true;
		var again = function () { go.disabled = false; };
		if (kind === "app-confirm") {
			run("app", function () { return api("confirm", { code: code }).then(function () { setup = null; }); }, "The authenticator app is on. Keep the phone safe: without it, the help desk has to reset the app, and that takes a day.").then(again);
		} else if (kind === "email-set") {
			var email = f.elements.email.value.trim();
			if (!ok.test(email)) { again(); note(sec, "Type the email address."); f.elements.email.focus(); return; }
			run("email", function () { return api("set_email", { email: email }); }, "").then(function () { again(); var c = $('#email input[name="code"]'); if (c) c.focus(); });
		} else if (kind === "email-confirm") {
			run("email", function () { return api("confirm_email", { code: code }); }, "Confirmed. Codes can be sent there now.").then(again);
		} else if (kind === "phone-set") {
			var phone = f.elements.phone.value.trim();
			if (!phone) { again(); note(sec, "Type the phone number."); return; }
			run("phone", function () { return api("set_phone", { phone: phone }); }, "Saved.").then(again);
		} else if (kind === "questions-set") {
			var items = [];
			for (var i = 0; i < 3; i++) {
				var q = f.elements["q" + i].value.trim(), a = f.elements["a" + i].value.trim();
				if (q || a) items.push({ q: q, a: a });
			}
			if (items.length < 2) { again(); note(sec, "Write at least two questions, each with its answer."); return; }
			run("questions", function () { return api("set_questions", { items: items }); }, "Saved. The answers are kept in a form nobody can read back, the help desk included.").then(again);
		}
	}

	function start() {
		$("#signin form").addEventListener("submit", signIn);
		$("#sections").addEventListener("click", clicked);
		$("#sections").addEventListener("submit", submitted);
		$("#leave").addEventListener("click", function () { signedOut(""); });
		var given = new URLSearchParams(location.search).get("email");
		if (given && ok.test(given)) $("#signin form").elements.username.value = given;
		me = fromMailCraft();
		if (!me) { signedOut(""); return; }
		load().catch(function () { signedOut(""); });
	}
	if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
