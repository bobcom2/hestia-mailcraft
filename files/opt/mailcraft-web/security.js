/* The Security page of a mailbox (security.html): the authenticator app, the ways to reach the
   owner that are not the mailbox itself, the browsers they trusted, and stopping a reset they
   did not ask for. And the holds: the sign-ins that wait for the owner's answer (This was me /
   Not me, also reached by the two links of the notice: #hold=ID.TOKEN&answer=me|no, which only
   point at the buttons and do nothing by themselves), the networks approved for mail apps, a
   new password, and the mailbox's own log. Everything is asked of /jmap/security (mfa.js: hcpMfa.ask), as the mailbox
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
	var H = null;       // the holds' side (op holds); null on a server without them
	var P = null;       // the mailbox's entry in the directory (op profile); null without one
	var link = null;    // the notice's link the page was opened with: {id, token, answer}
	var log = null;     // the mailbox's own log, once asked for (op signins)
	var logAsk = { days: 30, kind: "" };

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
		me = S = setup = P = null;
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
			// from now on this browser shows the mailbox's security phrase (a cookie of the server's)
			fetch(location.origin + "/jmap/security", {
				method: "POST", headers: { Authorization: basic(me.email, me.secret), "Content-Type": "application/json" },
				body: JSON.stringify({ op: "phrase_remember" }), credentials: "same-origin", cache: "no-store", redirect: "error",
			}).catch(function () {});
			go.disabled = false;
			return load();
		}).catch(function (err) {
			go.disabled = false;
			msg.textContent = err.message;
			f.elements.password.select();
		});
	}

	// The security phrase under the address, as on MailCraft's sign-in: the server answers only in
	// a browser that signed in to that mailbox before (its hcp_ph cookie); a copy of the page can't.
	var phraseFor = "", phraseWait = null;
	function signinPhrase() {
		var f = $("#signin form"), box = $(".phrase", f), email = f.elements.username.value.trim().toLowerCase();
		if (!ok.test(email)) { phraseFor = ""; box.className = "phrase"; box.textContent = ""; return; }
		if (email === phraseFor) return;
		phraseFor = email;
		fetch(location.origin + "/jmap/security", {
			method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op: "phrase", email: email }),
			credentials: "same-origin", cache: "no-store", redirect: "error",
		}).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
			if (phraseFor !== email) return;
			box.className = "phrase";
			if (d && d.STATE === "shown" && d.PHRASE) {
				box.className = "phrase shown";
				box.innerHTML = "<span>Your security phrase</span><b></b>If this isn\u2019t your phrase, don\u2019t type your password.";
				$("b", box).textContent = d.PHRASE;
			} else if (d && d.STATE === "no_phrase") {
				box.textContent = "Once you\u2019re signed in, you can pick a security phrase below: it then shows here, so you can tell this page is the real one.";
			} else {
				box.textContent = "Your security phrase shows here once you\u2019ve signed in on this browser. If you usually see it and it\u2019s missing now, check the address before typing your password.";
			}
		}, function () { /* no phrase: the page works as before */ });
	}

	// --- the page --------------------------------------------------------------------------------

	// (a server without the holds answers nothing: the page is then as it was before them)
	function holds() {
		return api("holds", link ? { id: link.id, token: link.token } : {}).catch(function () { return null; });
	}

	// (a server without the directory, or a mailbox not in it, answers nothing: no card)
	function profile() {
		return api("profile").then(function (p) { return p && p.ON === "yes" ? p : null; }, function () { return null; });
	}

	// the security phrase on the sign-in page (hcp_phrase); null on a server without it
	var PH = null;
	function phraseNow() {
		return api("phrase_get").then(function (p) { return p && typeof p.PHRASE === "string" ? p : null; }, function () { return null; });
	}

	function load() {
		return Promise.all([api("status"), window.hcpMfa.held(me.email), holds(), profile(), phraseNow()]).then(function (got) {
			S = got[0];
			mine = got[1] && got[1].id ? got[1].id : "";
			H = got[2];
			P = got[3];
			PH = got[4];
			log = null;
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

	function cap(s) {
		s = String(s || "");
		return s.charAt(0).toUpperCase() + s.slice(1);
	}

	// The holds, first on the page: a password to change, and each sign-in that waits for an answer.
	function holdCards() {
		if (!H) return "";
		var out = "";
		if (H.LOCKED === "yes") {
			out += card("locked", "Change your password",
				"<p>" + (H.LOCKED_BY === "staff" ? "Your administrator asks you to set a new password for this mailbox." : "A sign-in to this mailbox was reported as not yours.") +
				" Until the password is changed, only the places this mailbox usually signs in from can sign in.</p>" +
				'<p><a href="#password">Change it below.</a></p>', "warn");
		}
		var list = H.HOLDS || [];
		if (link && !list.some(function (h) { return h.ID === link.id; })) {
			out += card("answered", "That sign-in is not waiting any more",
				"<p>The link you opened is for a sign-in that was already answered, or whose time ran out. Nothing was changed.</p>");
		}
		list.forEach(function (h) {
			var noted = h.STATE === "noted", whole = h.LEVEL === "mailbox", admin = H.HOW === "admin" && !noted;
			var title = noted ? "A mail app signed in from a new network" : whole ? "Your mailbox is held after an unusual sign-in" : "A sign-in was held";
			var where = [h.PLACE || h.COUNTRY, h.NETLABEL].filter(Boolean).join(" · ") + (h.IP ? " (" + h.IP + ")" : "");
			var body = '<dl class="facts"><dt>When</dt><dd>' + esc(when(h.CREATED)) + (h.ATTEMPTS > 1 ? ", tried " + h.ATTEMPTS + " times, last " + esc(when(h.LAST)) : "") + "</dd>" +
				"<dt>Where</dt><dd>" + esc(where) + "</dd><dt>With</dt><dd>" + esc(cap(h.CLIENT)) + "</dd><dt>Why</dt><dd>" + esc(cap(h.WHY)) + "</dd></dl>";
			if (noted) body += "<p>It was let in, because only the network is new. If it was you, nothing needs doing.</p>";
			else if (whole) body += "<p>The password was right, but nothing was let in from there. Until this is answered, only the places this mailbox usually signs in from can sign in.</p>";
			else body += "<p>The password was right, but that network was not let in. Everything else keeps working.</p>";
			if (link && link.id === h.ID) {
				body += '<p class="picked">You opened the “' + (link.answer === "no" ? "Not me" : "This was me") + "” link. Press the button to confirm: nothing was changed yet.</p>";
			}
			if (admin) {
				body += "<p>With no authenticator app and no personal email on file, your administrator approves this, and has been told. If it was not you, say so here.</p>";
			}
			body += '<form data-form="hold-me" data-id="' + h.ID + '" novalidate>' +
				(whole && !admin ? '<label class="inline">Travelling? Let that place in for <input name="days" type="number" inputmode="numeric" min="1" max="' + esc(H.TRIP_MOST) + '" value="' + esc(H.TRIP_DAYS) + '"> days</label>' : "") +
				'<div class="row">' + (admin ? "" : '<button type="submit" class="go" data-answer="me">This was me</button>') +
				'<button type="button" class="danger" data-act="hold-no" data-id="' + h.ID + '" data-answer="no">Not me</button></div></form>' +
				'<p class="fine">“Not me” blocks that address, signs this mailbox out everywhere and asks you for a new password.</p>';
			out += card("hold-" + h.ID, title, body, noted ? "" : "warn");
		});
		return out;
	}

	var HOW = { seen: "used before", seeded: "used before", noted: "new, let in", owner: "approved by you", trip: "approved for a trip", staff: "approved by your administrator" };
	var KIND = { signin: "Signed in", signin_failed: "Sign-in failed", verify: "Code checked", hold: "Hold", mfa: "Security change", mailbox_open: "Opened by an administrator" };

	// The mailbox's entry in the organization's directory: what colleagues see in the address
	// book and on Windows. The owner changes the work phone and the photo; the rest is the
	// administrator's.
	function profileCard() {
		if (!P) return "";
		var facts = [["Name", P.NAME], ["Title", P.TITLE], ["Department", P.DEPARTMENT], ["Manager", P.MANAGER]].filter(function (x) { return x[1]; });
		return card("profile", "Your entry in the directory",
			"<p>What your colleagues see in the address book and on the organization’s Windows computers. Your administrator keeps the name, title, department and manager; the phone and the photo are yours to change.</p>" +
			'<div class="who-card">' + (P.PHOTO ? '<img class="face" alt="Your photo" src="data:image/jpeg;base64,' + esc(P.PHOTO) + '">' : '<span class="face none" aria-hidden="true"></span>') +
			(facts.length ? '<dl class="facts">' + facts.map(function (x) { return "<dt>" + x[0] + "</dt><dd>" + esc(x[1]) + "</dd>"; }).join("") + "</dl>" : "") + "</div>" +
			'<form data-form="work-phone" novalidate><label>Work phone<input name="phone" type="tel" autocomplete="tel" maxlength="32" placeholder="+1 555 010 0142" value="' + esc(P.PHONE) + '"></label>' +
			'<div class="row"><button type="submit">Save</button>' + (P.PHONE ? '<button type="button" class="danger" data-act="work-phone-remove">Remove</button>' : "") + "</div></form>" +
			'<form data-form="photo-set" novalidate style="margin-top:16px"><label>Photo: a JPEG file of at most 100 KB<input name="photo" type="file" accept="image/jpeg"></label>' +
			'<div class="row"><button type="submit">Upload</button>' + (P.PHOTO ? '<button type="button" class="danger" data-act="photo-remove">Take it off</button>' : "") + "</div></form>");
	}

	// A JPEG file as base64, after a look at it here (the server looks again)
	function jpeg(file) {
		return new Promise(function (ok, no) {
			if (!file) return no(new Error("Pick a JPEG file first."));
			if (file.size > 100 * 1024) return no(new Error("The photo is larger than 100 KB. Make it smaller first."));
			var r = new FileReader();
			r.onload = function () {
				var b = new Uint8Array(r.result);
				if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return no(new Error("That is not a JPEG file."));
				var s = "";
				for (var i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
				ok(btoa(s));
			};
			r.onerror = function () { no(new Error("The file could not be read.")); };
			r.readAsArrayBuffer(file);
		});
	}

	// The rest of the holds' side, lower on the page: approved networks, the password, the log.
	function phraseCard() {
		if (!PH) return "";
		return card("phrase", "Security phrase",
			"<p>Shown on MailCraft\u2019s sign-in page and on this page\u2019s, after you type your address, in browsers you\u2019ve signed in with before, and on top of every security email about this mailbox (codes, held sign-ins). A copy of the page or a fake email can\u2019t show it: if it\u2019s missing or wrong, don\u2019t type your password or click.</p>" +
			(PH.PHRASE ? '<p>Now: <b>' + esc(PH.PHRASE) + "</b></p>" : '<p><span class="state off">None yet</span></p>') +
			'<form data-form="phrase-set" novalidate><label>' + (PH.PHRASE ? "New phrase" : "Phrase") + ' (3 to 60 characters)<input name="phrase" type="text" maxlength="60" autocomplete="off" spellcheck="false"></label>' +
			'<div class="row"><button type="submit">Save</button>' + (PH.PHRASE ? '<button type="button" class="danger" data-act="phrase-remove">Remove</button>' : "") +
			(PH.BROWSERS ? '<button type="button" data-act="phrase-forget">Forget the ' + PH.BROWSERS + " browser" + (PH.BROWSERS === 1 ? "" : "s") + " that show it</button>" : "") + "</div></form>");
	}

	function moreCards() {
		if (!H) return "";
		var nets = H.NETWORKS || [];
		var out = card("networks", "Networks approved for your mail apps",
			"<p>A mail app (a phone, Outlook, Thunderbird) connects without being held from these networks, and from the places this mailbox already signs in from. A sign-in from anywhere else waits for your answer. A network you stop using drops off by itself.</p>" +
			(nets.length ? '<ul class="list">' + nets.map(function (n) {
				var far = n.UNTIL - Date.now() / 1000 > 300 * 86400;
				return "<li><span><b>" + esc(n.LABEL || n.NETWORK) + "</b><small>" + esc(HOW[n.HOW] || "approved") + ", last used " + esc(when(n.LAST)) +
					(far ? "" : ", until " + esc(when(n.UNTIL))) + '</small></span><button type="button" data-act="network-remove" data-id="' + esc(n.NETWORK) + '">Remove</button></li>';
			}).join("") + "</ul>" : '<p><span class="state off">None yet</span></p>'));
		out += card("password", "Change your password",
			"<p>At least 10 characters, with letters and a digit or a sign. Every webmail session and mail app is signed out, and signs in again with the new one.</p>" +
			'<form data-form="password-set" novalidate autocomplete="on"><input type="text" name="username" autocomplete="username" value="' + esc(me.email) + '" hidden>' +
			'<label>Current password<input name="current" type="password" autocomplete="current-password"></label>' +
			'<label>New password<input name="fresh" type="password" autocomplete="new-password" minlength="10" maxlength="128"></label>' +
			'<label>New password, again<input name="again" type="password" autocomplete="new-password" maxlength="128"></label>' +
			'<div class="row"><button type="submit">Change the password</button></div></form>');
		out += card("activity", "Recent activity",
			"<p>What happened on this mailbox: sign-ins, failed sign-ins, holds, and changes to its security.</p>" +
			'<div class="row filters"><label class="inline">Show <select data-log="kind">' +
			[["", "everything"], ["signin", "sign-ins"], ["signin_failed", "failed sign-ins"], ["hold", "holds"], ["mfa", "security changes"], ["verify", "code checks"], ["mailbox_open", "opened by an administrator"]].map(function (o) {
				return '<option value="' + o[0] + '"' + (o[0] === logAsk.kind ? " selected" : "") + ">" + o[1] + "</option>";
			}).join("") + '</select></label><label class="inline">from the last <select data-log="days">' +
			[7, 30, 90].map(function (d) { return '<option value="' + d + '"' + (d === logAsk.days ? " selected" : "") + ">" + d + " days</option>"; }).join("") +
			'</select></label></div><div class="loglist">' + logList() + "</div>");
		return out;
	}

	function logList() {
		if (!log) return "<p>Loading…</p>";
		var rows = log.EVENTS || [];
		if (!rows.length) return "<p>Nothing in that time.</p>";
		return '<ul class="list log">' + rows.map(function (e) {
			var bits = [when(e.TS) + (e.COUNT > 1 ? " (" + e.COUNT + " times, last " + when(e.LAST) + ")" : ""), cap(e.CLIENT), e.PLACE, e.IP].filter(Boolean);
			if ((e.UNUSUAL || []).length) bits.push("unusual: " + e.UNUSUAL.join(", "));
			if (e.BY) bits.push("by " + e.BY);
			return '<li class="k-' + esc(e.KIND) + '"><span><b>' + esc(e.DETAIL || KIND[e.KIND] || e.KIND) + "</b><small>" + esc((e.DETAIL ? (KIND[e.KIND] || e.KIND) + " · " : "") + bits.join(" · ")) + "</small></span></li>";
		}).join("") + "</ul>" + (rows.length >= 200 ? '<p class="fine">The 200 latest are shown. Pick one kind or fewer days to see further back.</p>' : "");
	}

	function loadLog() {
		var asked = logAsk.kind + "/" + logAsk.days;
		return api("signins", { days: logAsk.days, kind: logAsk.kind }).then(function (d) {
			if (asked !== logAsk.kind + "/" + logAsk.days) return;   // (asked again meanwhile)
			log = d;
			var box = $("#activity .loglist");
			if (box) box.innerHTML = logList();
		}, function (e) { note("activity", e.message); });
	}

	function draw() {
		var out = '<p class="msg good" id="flash" role="status"></p>' + holdCards();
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
		out += profileCard();
		out += phraseCard();
		out += moreCards();
		// not me
		out += card("notme", "Something wasn’t you?",
			"<p>A sign-in, a code you didn’t ask for, a reset you didn’t request: this forgets every trusted browser and approved address, stops any waiting reset and signs your mailbox out of webmail everywhere. Then change your password.</p>" +
			'<div class="row"><button type="button" class="danger" data-act="not-me">This wasn’t me: lock it down</button></div>');
		$("#sections").innerHTML = out;
		// (opened to change the password: a new one is waited for, and webmail's bar led here)
		if (location.hash === "#password" && !draw.went) {
			var pw = document.getElementById("password");
			if (pw) { draw.went = true; pw.scrollIntoView(); }
		}
		if (H && !log) loadLog();
		// (the notice's link points at its button; pressing it is the owner's to do)
		if (link) {
			var picked = $("#hold-" + link.id + ' [data-answer="' + link.answer + '"]') || $("#answered");
			if (picked) { picked.scrollIntoView({ block: "center" }); if (picked.focus) picked.focus({ preventScroll: true }); }
		}
	}

	// A word in a card; when the card is gone (a hold that was answered), at the top of the page.
	function note(sectionId, text, good) {
		var m = $("#" + sectionId + " .msg") || (text ? $("#flash") : null);
		if (!m) return;
		m.textContent = text || "";
		m.classList.toggle("good", !!good);
		if (m.id === "flash" && text) m.scrollIntoView({ block: "center" });
	}

	// Every session of the mailbox was ended, this page's too: back to its sign-in, with a word.
	function ended(text) {
		link = null;
		try { sessionStorage.removeItem("mailcraft_jmap_sessions"); sessionStorage.removeItem("mailcraft_jmap_active"); } catch (err) { /* private mode */ }
		signedOut(text);
		$("#signin .msg").classList.add("good");
	}

	// The new password, asked for with the current one (never with this page's token). A code
	// owed for the sign-in or for the change is asked for once each, as in api().
	function changePassword(current, fresh, tried) {
		tried = tried || {};
		var auth = basic(me.email, current), body = { op: "set_password", password: fresh };
		if (link) { body.id = link.id; body.token = link.token; }
		return window.hcpMfa.ask(auth, body).then(function (a) {
			if (a.status === 200) return a.data;
			if (a.status === 401) throw new Error("The current password isn’t right.");
			if (a.status === 403 && a.data.mfa === "required" && !tried.gate) {
				tried.gate = true;
				return window.hcpMfa.pass(me.email, auth).then(function () { return changePassword(current, fresh, tried); });
			}
			if (a.status === 403 && a.data.mfa === "held") throw new Error("This sign-in is held: the password can be changed from a place you usually sign in from.");
			if (a.status === 422 && /^enter a code first/.test(a.data.error || "") && !tried.unlock) {
				tried.unlock = true;
				return unlock().then(function () { return changePassword(current, fresh, tried); });
			}
			var text = a.data.error || "The mail server didn't answer (" + a.status + "). Try again shortly.";
			throw new Error(cap(text) + (/[.!?]$/.test(text) ? "" : "."));
		});
	}

	// What was asked, done; the page drawn again with what the server now says; then a word on it.
	function run(sectionId, work, done) {
		note(sectionId, "");
		return work().then(function () {
			return Promise.all([api("status"), holds(), P ? profile() : null, PH ? phraseNow() : null]);
		}).then(function (got) {
			S = got[0];
			H = got[1];
			P = got[2];
			PH = got[3];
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
		} else if (act === "phrase-remove") {
			run("phrase", function () { return api("phrase_set", { phrase: "" }); }, "Removed.").then(again);
		} else if (act === "phrase-forget") {
			run("phrase", function () { return api("phrase_forget"); }, "Forgotten: each browser shows the phrase again after its next sign-in.").then(again);
		} else if (act === "work-phone-remove") {
			run("profile", function () { return api("set_profile", { kind: "phone", phone: "" }); }, "Removed.").then(again);
		} else if (act === "photo-remove") {
			run("profile", function () { return api("set_profile", { kind: "photo", photo: "" }); }, "The photo is taken off.").then(again);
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
				ended("Done: trusted browsers and approved addresses are forgotten, and webmail is signed out everywhere. Sign in again here and change your password, or ask your administrator to.");
			}, function (err) { again(); note("notme", err.message); });
		} else if (act === "hold-no") {
			var hid = Number(b.dataset.id);
			note("hold-" + hid, "");
			api("hold_answer", { id: hid, answer: "no", token: link && link.id === hid ? link.token : "" }).then(function () {
				ended("Done: that address is blocked and this mailbox was signed out everywhere. Sign in again here and change your password.");
			}, function (err) { again(); note("hold-" + hid, err.message); });
		} else if (act === "network-remove") {
			var net = b.dataset.id;
			run("networks", function () { return api("network_delete", { network: net }); }, "Removed: a mail app on that network is held until you approve it again.").then(again);
		}
	}

	function changed(e) {
		var s = e.target.closest("select[data-log]");
		if (!s) return;
		if (s.dataset.log === "days") logAsk.days = Number(s.value) || 30; else logAsk.kind = s.value;
		log = null;
		note("activity", "");
		$("#activity .loglist").innerHTML = logList();
		loadLog();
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
		if (kind === "hold-me") {
			var hid = Number(f.dataset.id), days = f.elements.days ? Number(f.elements.days.value) : 0;
			var ask = { id: hid, answer: "me", token: link && link.id === hid ? link.token : "" };
			if (f.elements.days) {
				if (!(days >= 1 && days <= Number(f.elements.days.max))) { again(); note(sec, "Type a number of days, from 1 to " + f.elements.days.max + "."); f.elements.days.focus(); return; }
				ask.days = Math.round(days);
			}
			run(sec, function () { return api("hold_answer", ask).then(function () { if (link && link.id === hid) link = null; }); },
				"Thanks: that sign-in is approved. A mail app that was refused connects on its next try.").then(again);
			return;
		}
		if (kind === "phrase-set") {
			var text = f.elements.phrase.value.replace(/\s+/g, " ").trim();
			if (text.length < 3 || text.length > 60) { again(); note(sec, "The phrase is 3 to 60 characters."); f.elements.phrase.focus(); return; }
			if (/[<>]/.test(text)) { again(); note(sec, "The phrase may not hold < or >."); f.elements.phrase.focus(); return; }
			run(sec, function () { return api("phrase_set", { phrase: text }); }, "Saved. It shows on the sign-in page in browsers you\u2019ve signed in with.").then(again);
			return;
		}
		if (kind === "password-set") {
			var current = f.elements.current.value, fresh = f.elements.fresh.value;
			var wrong = !current ? ["current", "Type your current password."] : fresh.length < 10 ? ["fresh", "The new password needs at least 10 characters."]
				: !(/[A-Za-z]/.test(fresh) && /[^A-Za-z]/.test(fresh)) ? ["fresh", "The new password needs letters and at least one digit or sign."]
				: fresh !== f.elements.again.value ? ["again", "The two new passwords are not the same."] : fresh === current ? ["fresh", "That is the password you have now."] : null;
			if (wrong) { again(); note(sec, wrong[1]); f.elements[wrong[0]].focus(); return; }
			note(sec, "");
			changePassword(current, fresh).then(function () {
				ended("The password was changed, and this mailbox was signed out everywhere. Sign in with the new one.");
			}, function (err) { again(); note(sec, err.message); });
			return;
		}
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
		} else if (kind === "work-phone") {
			var work = f.elements.phone.value.trim();
			if (!/^[0-9+() .x-]{3,32}$/.test(work)) { again(); note(sec, "Type the phone number: digits, spaces, + ( ) - . and x."); f.elements.phone.focus(); return; }
			run("profile", function () { return api("set_profile", { kind: "phone", phone: work }); }, "Saved. Colleagues see it in the address book.").then(again);
		} else if (kind === "photo-set") {
			jpeg(f.elements.photo.files[0]).then(function (data) {
				return run("profile", function () { return api("set_profile", { kind: "photo", photo: data }); }, "The photo is saved.");
			}, function (err) { note(sec, err.message); }).then(again);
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
		var user = $("#signin form").elements.username;
		user.addEventListener("change", signinPhrase);
		user.addEventListener("blur", signinPhrase);
		user.addEventListener("input", function () { clearTimeout(phraseWait); phraseWait = setTimeout(signinPhrase, 700); });
		$("#sections").addEventListener("click", clicked);
		$("#sections").addEventListener("submit", submitted);
		$("#sections").addEventListener("change", changed);
		$("#leave").addEventListener("click", function () { link = null; signedOut(""); });
		// the notice's link: #hold=ID.TOKEN&answer=me|no (kept in mind, and taken out of the address bar)
		var m = /^#hold=(\d{1,12})\.([A-Za-z0-9_-]{16,128})&answer=(me|no)$/.exec(location.hash);
		if (m) {
			link = { id: Number(m[1]), token: m[2], answer: m[3] };
			try { history.replaceState(null, "", location.pathname + location.search); } catch (err) { /* an old browser keeps it */ }
		}
		var given = new URLSearchParams(location.search).get("email");
		if (given && ok.test(given)) { user.value = given; signinPhrase(); }
		me = fromMailCraft();
		if (!me) { signedOut(""); return; }
		load().catch(function () { signedOut(""); });
	}
	if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
