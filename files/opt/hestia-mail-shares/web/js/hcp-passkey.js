/* HestiaCP kit: passkeys on the login page (panel/26-passkeys.py). "Use a passkey" asks the
   browser to sign the server's challenge with one of the account's passkeys (the device checks
   the fingerprint, face or PIN) and sends the answer as the second factor. Also window.HcpPasskey
   for the security dashboard: create() and the base64url helpers. */
(() => {
	"use strict";
	const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
	const unb64u = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(s).length + 3) % 4)), (c) => c.charCodeAt(0));
	const why = (e) => (e && e.name === "NotAllowedError" ? "It was cancelled, timed out, or this device has no passkey for this account." : e && e.name === "SecurityError" ? "This address can't use the account's passkeys." : (e && e.message) || "It didn't work.");

	async function get(o) {
		const cred = await navigator.credentials.get({
			publicKey: {
				challenge: unb64u(o.challenge),
				rpId: o.rp,
				allowCredentials: (o.ids || []).map((x) => ({ type: "public-key", id: unb64u(x.id), ...(x.transports && x.transports.length ? { transports: x.transports } : {}) })),
				userVerification: "required",
				timeout: 120000,
			},
		});
		const r = cred.response;
		return { id: cred.id, rawId: b64u(cred.rawId), type: cred.type, response: { clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData), signature: b64u(r.signature), userHandle: r.userHandle ? b64u(r.userHandle) : null } };
	}
	async function create(o) {
		const cred = await navigator.credentials.create({
			publicKey: {
				challenge: unb64u(o.challenge),
				rp: { id: o.rp, name: o.rpName || o.rp },
				user: { id: unb64u(o.userId), name: o.user, displayName: o.user },
				pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }, { type: "public-key", alg: -257 }],
				excludeCredentials: (o.ids || []).map((x) => ({ type: "public-key", id: unb64u(x.id) })),
				authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
				attestation: "none",
				timeout: 180000,
			},
		});
		const r = cred.response;
		return { id: cred.id, rawId: b64u(cred.rawId), type: cred.type, response: { clientDataJSON: b64u(r.clientDataJSON), attestationObject: b64u(r.attestationObject), transports: r.getTransports ? r.getTransports() : [] } };
	}
	window.HcpPasskey = { get, create, b64u, unb64u, why, supported: () => !!window.PublicKeyCredential };

	const box = document.getElementById("hcp-passkey");
	if (!box) return;
	const btn = box.querySelector("[data-passkey]");
	const msg = box.querySelector("[data-passkey-msg]");
	const say = (t) => { msg.textContent = t; msg.hidden = !t; };
	if (!window.PublicKeyCredential) {
		btn.disabled = true;
		say("This browser can't use passkeys.");
		return;
	}
	btn.addEventListener("click", async () => {
		btn.disabled = true;
		say("");
		try {
			const answer = await get({ challenge: box.dataset.challenge, rp: box.dataset.rp, ids: JSON.parse(box.dataset.ids || "[]") });
			const form = document.getElementById("login-form");
			form.noValidate = true;
			box.querySelector('input[name="passkey"]').value = JSON.stringify(answer);
			const code = form.querySelector('[name="twofa"]');
			code.removeAttribute("required");
			code.value = "passkey";
			form.submit();
		} catch (e) {
			btn.disabled = false;
			say(why(e));
		}
	});
	btn.focus();
})();
