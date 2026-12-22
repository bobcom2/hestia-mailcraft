// Trusted devices on the login page. "Trust this device" makes a signing key in this browser that
// can't be exported (Web Crypto, kept in IndexedDB); only its public half goes to the server. At a
// later sign-in the password page's one-time challenge is signed with it, so a cookie copied to
// another browser doesn't skip the code. A browser that can make a post-quantum key (ML-DSA-65)
// makes a second one beside it and signs with both.
(() => {
	const DB = "hcp-trust", STORE = "keys", NAME = "device", PQ_NAME = "device-pq", PQ = "ML-DSA-65";
	// (asked where the browser can say; one that can't say is tried: making the key fails where it can't)
	const canPq = (() => {
		try {
			if (!(window.crypto && crypto.subtle && window.indexedDB)) return false;
			return typeof SubtleCrypto === "undefined" || typeof SubtleCrypto.supports !== "function" || !!SubtleCrypto.supports("sign", PQ);
		} catch (e) {
			return true;
		}
	})();
	const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
	const can = !!(window.crypto && crypto.subtle && window.indexedDB);
	const open = () => new Promise((ok, no) => {
		const r = indexedDB.open(DB, 1);
		r.onupgradeneeded = () => r.result.createObjectStore(STORE);
		r.onsuccess = () => ok(r.result);
		r.onerror = () => no(r.error);
	});
	const read = async (name = NAME) => {
		const db = await open();
		return new Promise((ok, no) => {
			const r = db.transaction(STORE).objectStore(STORE).get(name);
			r.onsuccess = () => ok(r.result || null);
			r.onerror = () => no(r.error);
		});
	};
	const keep = async (pair, name = NAME) => {
		const db = await open();
		return new Promise((ok, no) => {
			const t = db.transaction(STORE, "readwrite");
			t.objectStore(STORE).put(pair, name);
			t.oncomplete = () => ok();
			t.onerror = () => no(t.error);
		});
	};
	const field = (form, name, value) => {
		let f = form.querySelector(`input[name="${name}"]`);
		if (!f) {
			f = Object.assign(document.createElement("input"), { type: "hidden", name });
			form.appendChild(f);
		}
		f.value = value;
	};
	const form = document.getElementById("login-form");
	if (!form) return;

	// the password page: an enrolled device shows its sign-in certificate at the device check. The
	// browser may ask which certificate to use; the sign-in waits a few seconds for the answer.
	const dc = form.dataset.dcUrl;
	if (dc && window.fetch) {
		let done = false;
		const asked = fetch(dc, { mode: "no-cors", credentials: "include", cache: "no-store" }).catch(() => {}).finally(() => { done = true; });
		let sending = false;
		form.addEventListener("submit", (e) => {
			if (done || sending) return;
			e.preventDefault();
			sending = true;
			Promise.race([asked, new Promise((ok) => setTimeout(ok, 8000))]).then(() => form.submit());
		});
	}

	// the password page: sign its challenge
	const challenge = form.dataset.tdChallenge;
	const signing = [];
	if (challenge && can) {
		signing.push(read().then(async (pair) => {
			if (!pair) return;
			const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode("hcp-trust:" + challenge));
			field(form, "hcp_td_sig", b64u(sig));
		}).catch(() => {}));
		if (canPq) {
			signing.push(read(PQ_NAME).then(async (pair) => {
				if (!pair) return;
				field(form, "hcp_td_pqsig", b64u(await crypto.subtle.sign(PQ, pair.privateKey, new TextEncoder().encode("hcp-trust:" + challenge))));
			}).catch(() => {}));
		}
		// a password sent before the signatures are ready (a password manager is that fast) waits
		// for them, a moment at most: without them the sign-in would ask for a code
		let signed = false, held = false;
		Promise.all(signing).then(() => { signed = true; });
		form.addEventListener("submit", (e) => {
			if (signed || held || e.defaultPrevented) return;
			e.preventDefault();
			held = true;
			Promise.race([Promise.all(signing), new Promise((ok) => setTimeout(ok, 3000))]).then(() => form.submit());
		});
	}

	// the code page: the key is made (or the one this browser has is used) as soon as the box is ticked
	const box = document.getElementById("hcp_trust");
	if (!box) return;
	if (!can) {
		box.closest(".form-check").hidden = true;
		box.checked = false;
		return;
	}
	const ready = async () => {
		field(form, "hcp_td_pqpub", "");
		if (!box.checked) {
			field(form, "hcp_td_pub", "");
			return;
		}
		try {
			let pair = await read();
			if (!pair) {
				pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
				await keep(pair);
			}
			field(form, "hcp_td_pub", b64u(await crypto.subtle.exportKey("spki", pair.publicKey)));
		} catch (e) {
			box.checked = false;
			box.disabled = true;
			return;
		}
		// the post-quantum key beside it: left out when the browser can't make, keep or read one
		// back (hcp_td_pqnote says at which step, for the server's log)
		if (!canPq) {
			field(form, "hcp_td_pqnote", "browser says no");
			return;
		}
		let step = "read";
		try {
			let pq = await read(PQ_NAME);
			if (!pq) {
				step = "make";
				pq = await crypto.subtle.generateKey(PQ, false, ["sign", "verify"]);
				step = "keep";
				await keep(pq, PQ_NAME);
				step = "read back";
				pq = await read(PQ_NAME);
			}
			step = "export";
			if (pq && box.checked) field(form, "hcp_td_pqpub", b64u(await crypto.subtle.exportKey("spki", pq.publicKey)));
			field(form, "hcp_td_pqnote", pq ? "made" : "not read back");
		} catch (e) {
			field(form, "hcp_td_pqnote", step + ": " + String((e && e.name) || e).slice(0, 40));
		}
	};
	box.addEventListener("change", ready);
	ready();
})();
