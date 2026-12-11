// Trusted devices on the login page. "Trust this device" makes a signing key in this browser that
// can't be exported (Web Crypto, kept in IndexedDB); only its public half goes to the server. At a
// later sign-in the password page's one-time challenge is signed with it, so a cookie copied to
// another browser doesn't skip the code.
(() => {
	const DB = "hcp-trust", STORE = "keys", NAME = "device";
	const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
	const can = !!(window.crypto && crypto.subtle && window.indexedDB);
	const open = () => new Promise((ok, no) => {
		const r = indexedDB.open(DB, 1);
		r.onupgradeneeded = () => r.result.createObjectStore(STORE);
		r.onsuccess = () => ok(r.result);
		r.onerror = () => no(r.error);
	});
	const read = async () => {
		const db = await open();
		return new Promise((ok, no) => {
			const r = db.transaction(STORE).objectStore(STORE).get(NAME);
			r.onsuccess = () => ok(r.result || null);
			r.onerror = () => no(r.error);
		});
	};
	const keep = async (pair) => {
		const db = await open();
		return new Promise((ok, no) => {
			const t = db.transaction(STORE, "readwrite");
			t.objectStore(STORE).put(pair, NAME);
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
	if (challenge && can) {
		read().then(async (pair) => {
			if (!pair) return;
			const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode("hcp-trust:" + challenge));
			field(form, "hcp_td_sig", b64u(sig));
		}).catch(() => {});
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
		}
	};
	box.addEventListener("change", ready);
	ready();
})();
