/* The acceptance page of a device checked out to somebody (accept.php): a signature pad drawn
   with a finger, a pen or the mouse. Without this script the page still works, unsigned. */
(function () {
	const form = document.getElementById("accept");
	const pad = document.getElementById("ac-pad");
	if (!form || !pad || !pad.getContext) return;
	document.getElementById("ac-sign").hidden = false;
	const ctx = pad.getContext("2d");
	let drawing = false, drawn = false, last = null;
	const ink = () => {
		ctx.lineWidth = 3;
		ctx.lineCap = "round";
		ctx.lineJoin = "round";
		ctx.strokeStyle = "#111";
	};
	const clear = () => {
		ctx.fillStyle = "#fff";
		ctx.fillRect(0, 0, pad.width, pad.height);
		drawn = false;
		ink();
	};
	clear();
	const at = (e) => {
		const r = pad.getBoundingClientRect();
		return [((e.clientX - r.left) * pad.width) / r.width, ((e.clientY - r.top) * pad.height) / r.height];
	};
	pad.addEventListener("pointerdown", (e) => {
		e.preventDefault();
		pad.setPointerCapture(e.pointerId);
		drawing = true;
		last = at(e);
		ctx.beginPath();
		ctx.arc(last[0], last[1], 1.5, 0, Math.PI * 2);
		ctx.fillStyle = "#111";
		ctx.fill();
		drawn = true;
	});
	pad.addEventListener("pointermove", (e) => {
		if (!drawing) return;
		const p = at(e);
		ctx.beginPath();
		ctx.moveTo(last[0], last[1]);
		ctx.lineTo(p[0], p[1]);
		ctx.stroke();
		last = p;
	});
	const stop = () => { drawing = false; };
	pad.addEventListener("pointerup", stop);
	pad.addEventListener("pointercancel", stop);
	document.getElementById("ac-clear").addEventListener("click", clear);
	form.addEventListener("submit", (e) => {
		const yes = e.submitter && e.submitter.value === "yes";
		form.elements.signature.value = yes && drawn ? pad.toDataURL("image/png") : "";
		// a very long signature does not fit: send it without one rather than fail
		if (form.elements.signature.value.length > 90000) form.elements.signature.value = "";
	});
})();
