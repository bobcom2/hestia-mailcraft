/* A command shell on a PC, in a window over the security dashboard (loaded by hcp-security.js when
   one opens). One connection to this server's relay (lib/hcp_mdm_remote.py, "shell"): first the user
   name and password of the PC, which go to the PC and are kept nowhere; then each command typed
   here, and what Windows PowerShell on the PC answers. The server keeps both with the session. */
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const glyph = (d) => `<svg viewBox="0 0 20 20" aria-hidden="true">${d}</svg>`;
const KEPT = 600000;	// how much of what was answered stays on the page (all of it is in the transcript)

export function openShell(r, done) {
	const before = document.activeElement;
	const box = document.createElement("div");
	box.className = "remote-view psh-view";
	box.setAttribute("role", "dialog");
	box.setAttribute("aria-modal", "true");
	box.setAttribute("aria-label", "Command shell on " + r.NAME);
	box.innerHTML = `<div class="remote-who"><b>${esc(r.NAME)}</b><span class="remote-state" role="status">Connecting…</span></div>
		<div class="remote-tools" hidden><button class="rv-b" type="button" data-stop disabled>${glyph('<rect x="5.500" y="5.500" width="9" height="9" rx="1.600"/>')}<span>Stop command</span></button></div>
		<button class="rv-b desk-end" type="button">${glyph('<path d="M5.200 5.200l9.600 9.600M14.800 5.200l-9.600 9.600"/>')}<span>End session</span></button>
		<div class="desk-body">
			<form class="desk-form" hidden><h2>Sign in to ${esc(r.NAME)}</h2>
				<label for="ps-user">User name</label><input id="ps-user" class="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="120" required aria-describedby="ps-user-how">
				<p class="desk-hint" id="ps-user-how">An account of the PC. For a Microsoft account, its email address. For a work domain, DOMAIN\\name.</p>
				<label for="ps-pass">Password</label><input id="ps-pass" class="text" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="256" required aria-describedby="ps-error ps-pass-how">
				<p class="desk-error" id="ps-error" role="alert" hidden></p>
				<p class="desk-hint" id="ps-pass-how">The account's password, not its PIN. It goes to the PC, where Windows checks it, and is kept nowhere.</p>
				<button class="rv-b rv-main" type="submit"><span>Open the shell</span></button>
				<p class="desk-hint desk-note">PowerShell runs on the PC as that account, with its rights: an administrator's if it is one. Everything you type and everything the PC answers is kept with the session, a bar on the PC's screen shows your name with a button that ends it, and the server's owner gets an email.</p></form>
			<div class="psh-term" hidden>
				<div class="psh-out" tabindex="0" role="log" aria-label="What was typed and what the PC answered"></div>
				<form class="psh-line"><label class="psh-at" for="ps-in">PS&gt;</label><textarea id="ps-in" rows="1" maxlength="6000" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" aria-describedby="ps-in-how"></textarea><button class="rv-b rv-main psh-run" type="submit"><span>Run</span></button>
					<p class="desk-hint" id="ps-in-how">Enter runs it, Shift+Enter makes a new line, the up arrow brings back what you typed before. A command that asks a question can't be answered here: give what it needs on its line.</p></form>
			</div>
		</div>`;
	document.body.appendChild(box);
	const $ = (s) => box.querySelector(s), state = $(".remote-state"), form = $(".desk-form"), term = $(".psh-term"), out = $(".psh-out"), line = $(".psh-line");
	const typed = $("#ps-in"), at = $(".psh-at"), stop = $("[data-stop]"), end = $(".desk-end"), error = $("#ps-error"), go = form.querySelector("button");
	const say = (t) => { state.textContent = t; };
	let over = false, signed = false, running = false, where = "", shown = 0, calm = "";
	const past = [];
	let back = 0;

	const put = (text, cls) => {
		const near = out.scrollHeight - out.scrollTop - out.clientHeight < 60;
		const s = document.createElement("span");
		if (cls) s.className = cls;
		s.textContent = text;
		out.appendChild(s);
		shown += text.length;
		while (shown > KEPT && out.firstChild && out.firstChild !== s) { shown -= out.firstChild.textContent.length; out.firstChild.remove(); }
		if (near) out.scrollTop = out.scrollHeight;
	};
	const ready = () => {
		running = false;
		stop.disabled = true;
		at.textContent = `PS ${where}>`;
		at.title = where;
		typed.disabled = false;
		line.querySelector("button").disabled = false;
		say(calm);
		if (box.contains(document.activeElement) || document.activeElement === document.body) typed.focus();
	};
	const finish = (why) => {
		if (over) return;
		over = true;
		say(why);
		if (signed) put("\n" + why + "\n", "psh-note");
		else { error.textContent = why; error.hidden = false; go.disabled = true; }
		typed.disabled = true;
		line.querySelector("button").disabled = true;
		stop.disabled = true;
		end.querySelector("span").textContent = "Close";
		end.focus();
	};

	const ws = new WebSocket(`wss://${location.host}/mdm/remote/shell`);
	const tell = (m) => { if (ws.readyState === 1) ws.send(JSON.stringify(m)); };
	ws.onopen = () => tell({ token: r.TOKEN });
	ws.onclose = ws.onerror = () => finish("The connection to the server was lost. What was typed and answered until then is kept with the session.");
	ws.onmessage = (e) => {
		let m = null;
		try { m = JSON.parse(e.data); } catch (err) { return; }
		if (m.ended) { finish(m.ended); return; }
		if (m.state === "ready") {
			form.hidden = false;
			say("Sign in to the PC");
			$("#ps-user").focus();
		} else if (m.no || m.signed === "no") {
			error.textContent = m.no || `Windows on the PC did not take that user name and password.${m.left ? ` ${m.left} more ${m.left === 1 ? "try" : "tries"} in this session.` : ""}`;
			error.hidden = false;
			go.disabled = false;
			$("#ps-pass").value = "";
			$("#ps-pass").focus();
			say("Sign in to the PC");
		} else if (m.signed === "yes") {
			signed = true;
			$("#ps-pass").value = "";
			form.hidden = true;
			term.hidden = false;
			$(".remote-tools").hidden = false;
			where = m.at || "";
			calm = `Signed in as ${m.as}${m.admin === "yes" ? ", an administrator of the PC" : ""}`;
			put(`Windows PowerShell on ${r.NAME}, as ${m.as}${m.admin === "yes" ? " (administrator)" : ""}.\n${m.notice === "yes" ? "A bar on the PC's screen says you are here and lets the person there end this." : "Nobody is signed in at the PC, so nobody there sees a notice."}\nSession ${m.session}: everything typed and answered is kept.\n`, "psh-note");
			ready();
		} else if (typeof m.out === "string") {
			put(m.out);
		} else if (m.done === "yes" || m.restarted === "yes") {
			where = m.at || where;
			if (m.restarted === "yes") put("\nStopped. PowerShell was started anew: variables, and the folder you were in, are gone.\n", "psh-note");
			ready();
		}
	};

	form.onsubmit = (e) => {
		e.preventDefault();
		if (over || signed) return;
		error.hidden = true;
		go.disabled = true;
		say("Windows on the PC is checking…");
		tell({ in: "sign", user: $("#ps-user").value.trim(), password: $("#ps-pass").value });
	};
	const run = () => {
		const text = typed.value.replace(/\r\n/g, "\n");
		if (over || !signed || running || !text.trim()) return;
		put(`\nPS ${where}> ${text}\n`, "psh-typed");
		out.scrollTop = out.scrollHeight;
		tell({ in: "run", text });
		running = true;
		if (past[past.length - 1] !== text) past.push(text);
		if (past.length > 200) past.shift();
		back = past.length;
		typed.value = "";
		typed.style.height = "";
		typed.disabled = true;
		line.querySelector("button").disabled = true;
		stop.disabled = false;
		say("Running… " + calm);
	};
	line.onsubmit = (e) => { e.preventDefault(); run(); };
	typed.oninput = () => { typed.style.height = ""; typed.style.height = Math.min(typed.scrollHeight + 2, innerHeight * 0.3) + "px"; };
	typed.onkeydown = (e) => {
		if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); run(); return; }
		const one = !typed.value.includes("\n");
		if (e.key === "ArrowUp" && one && back > 0) { e.preventDefault(); typed.value = past[--back]; typed.oninput(); }
		else if (e.key === "ArrowDown" && one && back < past.length) { e.preventDefault(); back++; typed.value = past[back] || ""; typed.oninput(); }
	};
	stop.onclick = () => { if (running && !over) { stop.disabled = true; say("Stopping…"); tell({ in: "stop" }); } };
	// Ctrl+C with nothing selected stops what runs, as in a terminal
	box.addEventListener("keydown", (e) => {
		if (e.key === "c" && (e.ctrlKey || e.metaKey) && running && !String(getSelection()).length) { e.preventDefault(); stop.onclick(); }
		// (the keyboard stays in the window while it is open)
		if (e.key === "Tab") {
			const all = [...box.querySelectorAll("input, textarea, button, [tabindex='0']")].filter((n) => !n.disabled && n.offsetParent);
			if (!all.length) return;
			const first = all[0], last = all[all.length - 1];
			if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
			else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
		}
	});
	end.onclick = () => {
		over = true;
		tell({ in: "end" });
		ws.onclose = ws.onerror = ws.onmessage = null;
		try { ws.close(); } catch (e) { /* gone already */ }
		box.remove();
		if (before && before.isConnected) before.focus();
		if (done) done();
	};
}
