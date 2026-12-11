/* The enroll page of device management: fills in what this browser knows about the device (its
   system, version and model) before the form is sent. The person can correct the version. */
(function () {
	"use strict";
	var form = document.getElementById("enrol");
	if (!form) return;
	var ua = navigator.userAgent || "";
	var set = function (name, value) {
		var el = form.elements[name];
		if (el && value) el.value = String(value).slice(0, 200);
	};
	var version = function (v) {
		var el = form.elements.os_version;
		v = String(v || "").replace(/[^0-9.]/g, "");
		if (!v) return;
		set("os_seen", v);
		if (el && !el.value) el.value = v;
	};
	var platform = "";
	/* an iPad that asks for desktop pages calls itself a Mac: it has a touch screen, a Mac has none */
	if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) platform = "ipados";
	else if (/iPhone|iPod/.test(ua)) platform = "ios";
	else if (/Android/.test(ua)) platform = "android";
	set("platform", platform);
	var m = ua.match(/OS (\d+(?:_\d+){0,2}) like Mac OS X/);
	if (m && platform !== "android") version(m[1].replace(/_/g, "."));
	if (platform === "ios" || platform === "ipados") {
		var maker = form.elements.maker, model = form.elements.model;
		if (maker && !maker.value) maker.value = "Apple";
		if (model) model.placeholder = platform === "ios" ? "for example iPhone 15 Pro" : "for example iPad Air";
	}
	/* what this browser tells about the hardware, sent along as one field */
	var hw = {};
	var keep = function () { set("hw", JSON.stringify(hw)); };
	var modelCode = function (code) {
		set("model_code", code);
		var hint = document.getElementById("model_hint");
		if (hint && code) hint.textContent = "This device says its model number is " + String(code).slice(0, 40) + ". What it is sold as is in Settings, under About: leave these empty if you are not sure.";
	};
	if (navigator.deviceMemory) hw.memory = navigator.deviceMemory;
	if (navigator.hardwareConcurrency) hw.cores = navigator.hardwareConcurrency;
	if (window.screen && screen.width) {
		hw.width = screen.width;
		hw.height = screen.height;
		hw.ratio = window.devicePixelRatio || 1;
	}
	try {
		var gl = document.createElement("canvas").getContext("webgl");
		var ext = gl && gl.getExtension("WEBGL_debug_renderer_info");
		if (ext) hw.gpu = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "").slice(0, 100);
	} catch (e) {}
	var b = ua.match(/(CriOS|FxiOS|EdgiOS|EdgA|SamsungBrowser|Firefox|OPR)\/(\d+)/) || ua.match(/(Chrome)\/(\d+)/) || ua.match(/Version\/(\d+)[\d.]* .*(Safari)/);
	if (b) {
		var names = { CriOS: "Chrome", FxiOS: "Firefox", EdgiOS: "Edge", EdgA: "Edge", SamsungBrowser: "Samsung Internet", OPR: "Opera" };
		hw.browser = b[2] === "Safari" ? "Safari " + b[1] : (names[b[1]] || b[1]) + " " + b[2];
	}
	keep();
	/* Android browsers that tell more when asked: the true version and the model */
	var data = navigator.userAgentData;
	if (data && data.getHighEntropyValues) {
		set("brands", (data.brands || []).map(function (b) { return b.brand; }).join(", "));
		data.getHighEntropyValues(["platformVersion", "model", "architecture", "bitness", "fullVersionList"]).then(function (h) {
			if (h.model) modelCode(h.model);
			if (h.platformVersion && platform === "android") version(h.platformVersion);
			if (h.architecture) hw.arch = h.architecture;
			if (h.bitness) hw.bits = h.bitness;
			var own = (h.fullVersionList || []).filter(function (x) { return !/not.?a.?brand|chromium/i.test(x.brand); })[0];
			if (own) hw.browser = own.brand.replace(/^Google /, "") + " " + String(own.version).split(".")[0];
			keep();
		}).catch(function () {});
	} else if (platform === "android") {
		var a = ua.match(/Android (\d+(?:\.\d+)*)/);
		if (a) version(a[1]);
		var d = ua.match(/Android [^;]*; ([^;)]+?)(?: Build|\))/);
		if (d && d[1] !== "K") modelCode(d[1]);
	}
	var name = form.elements.name;
	if (name && !name.value) name.value = platform === "ipados" ? "My iPad" : platform === "ios" ? "My iPhone" : "";
})();
