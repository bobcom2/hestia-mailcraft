// HestiaCP kit: what the panel's own pages lack for people who use a keyboard, a screen reader
// or a touch screen. The panel loads every script in js/custom_scripts on every page, so this
// needs no change to its templates and stays through its updates. It adds names, states and
// roles the markup does not carry, a way past the menus, a focus mark that can be seen, and
// room around the smallest controls. Nothing here changes what a control does.
(function () {
	"use strict";

	var css = [
		// the way past the header and the menus: off screen until the keyboard reaches it
		".hcp-skip{position:absolute;left:8px;top:-60px;z-index:10000;padding:10px 14px;border-radius:6px;background:#111;color:#fff;font-weight:600;text-decoration:none}",
		".hcp-skip:focus{top:8px;outline:2px solid #fff;outline-offset:2px}",
		// a focus mark everywhere; it has no weight of its own, so a page's own mark wins
		":where(a,button,input,select,textarea,summary,[tabindex]):focus-visible{outline:2px solid var(--hcp-focus,#1d6fd6);outline-offset:2px}",
		// the fields whose own rule takes the outline away
		".form-control:focus-visible,.form-select:focus-visible{outline:2px solid var(--hcp-focus,#1d6fd6)!important;outline-offset:2px}",
		// the controls that sit on the top bar's own colour, which is dark in every theme
		".top-bar-logo:focus-visible,.top-bar-menu-link:focus-visible{outline-color:#fff}",
		// the content starts below the fixed top bar, and shows no mark when the skip link lands on it
		"main[tabindex=\"-1\"]{scroll-margin-top:40px}",
		"main[tabindex=\"-1\"]:focus,main[tabindex=\"-1\"]:focus-visible{outline:none!important}",
		// the row's actions and its check box: 24px to hit; on a touch screen the actions
		// are 44px and the check box keeps 10px clear around it
		".units-table-row-action-link{display:inline-flex;align-items:center;justify-content:center;gap:4px;min-width:24px;min-height:24px}",
		// the check box is drawn here, so it reads as one in every theme: a 16px outline in the
		// text colour (24px to hit with the space around it), filled with a tick when checked
		".units-table input[type=checkbox]{-webkit-appearance:none;appearance:none;width:16px;height:16px;margin:4px;color:inherit;border:1.5px solid currentColor;border-radius:4px;background:transparent center/12px 12px no-repeat;vertical-align:middle;cursor:pointer}",
		".units-table input[type=checkbox]:checked{border-color:#2370cd;background-color:#2370cd;background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath d='M3 8.5l3.2 3.2L13 4.8' fill='none' stroke='%23fff' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E\")}",
		"@media (forced-colors:active){.units-table input[type=checkbox]{-webkit-appearance:auto;appearance:auto}}",
		"@media (pointer:coarse){.units-table-row-action-link,.toolbar-sorting-toggle{min-height:44px}.units-table-row-action-link{min-width:44px}.units-table input[type=checkbox]{width:20px;height:20px;margin:12px}}",
		// the row's actions on a wide screen: always there for the keyboard and a screen reader,
		// seen while the row is hovered or holds the focus, and always seen on a touch screen
		"@media (min-width:1024px){.units-table .units-table-row-actions{visibility:visible;opacity:0}.units-table .units-table-row:hover .units-table-row-actions,.units-table .units-table-row:focus-within .units-table-row-actions{opacity:1}}",
		"@media (hover:none),(pointer:coarse){.units-table .units-table-row-actions{opacity:1}}"
	].join("");
	var style = document.createElement("style");
	style.textContent = css;
	document.head.appendChild(style);

	// ---- colours: the ratio between two of them, as WCAG counts it ----
	function rgb(text) {
		var m = /rgba?\(([^)]+)\)/.exec(text || "");
		if (!m) return null;
		var p = m[1].split(/[\s,\/]+/).map(parseFloat);
		return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
	}
	function light(c) {
		var v = c.slice(0, 3).map(function (x) {
			x /= 255;
			return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
		});
		return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
	}
	function ratio(a, b) {
		var x = light(a), y = light(b);
		return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
	}
	// The see-through colours laid over the solid one beneath them, nearest last
	function mix(over, base) {
		var out = base.slice(0, 3);
		for (var i = over.length - 1; i >= 0; i--) {
			var a = over[i][3], top = over[i];
			out = out.map(function (x, k) { return top[k] * a + x * (1 - a); });
		}
		return out.concat(1);
	}
	function backdrop(el) {
		// what is behind the element: every colour up the tree, down to the first solid one
		var over = [];
		for (var e = el; e; e = e.parentElement) {
			var c = rgb(getComputedStyle(e).backgroundColor);
			if (!c || !(c[3] > 0)) continue;
			if (c[3] >= 0.99) return mix(over, c);
			over.push(c);
		}
		return mix(over, [255, 255, 255, 1]);
	}
	// The colour moved towards white or black, whichever stands out more on the backdrop,
	// until it can be read on it
	function readable(color, back, need) {
		var to = ratio([255, 255, 255], back) >= ratio([0, 0, 0], back) ? 255 : 0, c = color.slice(0, 3);
		for (var i = 0; i < 20 && ratio(c, back) < need; i++) {
			c = c.map(function (x) { return x + (to - x) * 0.12; });
		}
		return "rgb(" + c.map(Math.round).join(",") + ")";
	}

	function each(sel, fn, root) {
		Array.prototype.forEach.call((root || document).querySelectorAll(sel), fn);
	}
	function words(el) {
		return (el.textContent || "").replace(/\s+/g, " ").trim();
	}
	function clean(text) {
		return (text || "").replace(/\s+/g, " ").trim();
	}
	function shown(el) {
		return !!el && !el.classList.contains("u-hidden") && getComputedStyle(el).display !== "none";
	}
	// A part the kit's pages refresh in place by comparing its HTML with the server's: an
	// attribute written there would make it look changed, so it is left alone. Those pages
	// hide their own icons from screen readers
	var LIVE = "[data-ap-live],[data-mt-live],[data-mg-live]";
	function kept(el) {
		var part = el.closest(LIVE);
		return !!part && part._src === undefined;
	}

	function run() {
		var main = document.querySelector("main");

		// ---- the focus mark's colour: the theme's link colour, made visible on whatever is
		// behind the control that holds the focus ----
		var link = rgb(getComputedStyle(document.querySelector("a") || document.body).color) || [29, 111, 214, 1];
		var root = document.documentElement;
		function mark(el) {
			root.style.setProperty("--hcp-focus", readable(link, backdrop(el), 3));
		}
		mark(document.body);
		// the mark is drawn just outside the control, so on its parent's backdrop
		document.addEventListener("focusin", function (e) {
			var t = e.target;
			if (t && t.nodeType === 1) mark(t.parentElement || t);
		}, true);
		var held = document.activeElement;
		if (held && held !== document.body && held.parentElement) mark(held.parentElement);

		// 1. Past the header and the menus in one step
		if (main && !document.querySelector(".hcp-skip")) {
			if (!main.id) main.id = "hcp-main";
			main.setAttribute("tabindex", "-1");
			var skip = document.createElement("a");
			skip.className = "hcp-skip";
			skip.href = "#" + main.id;
			skip.textContent = "Skip to content";
			// the page may be in another language; this text is English
			skip.lang = "en";
			document.body.insertBefore(skip, document.body.firstChild);
		}

		// 2. An icon with a tooltip that nothing beside it says is an image with that name;
		// every other icon says nothing of its own
		var titled = [];
		function icon(i) {
			var t = clean(i.getAttribute("title"));
			var said = !t || !i.parentNode || Array.prototype.some.call(i.parentNode.childNodes, function (n) {
				if (n === i) return false;
				if (n.nodeType === 3) return clean(n.textContent) === t;
				return n.nodeType === 1 && shown(n) && words(n) === t;
			});
			if (said) {
				i.removeAttribute("role");
				i.removeAttribute("aria-label");
				i.setAttribute("aria-hidden", "true");
			} else {
				i.removeAttribute("aria-hidden");
				i.setAttribute("role", "img");
				i.setAttribute("aria-label", t);
			}
		}

		// The panel's own word for "Help", from its link in the top bar
		var helpIcon = document.querySelector("a.top-bar-menu-link[title] i.fa-circle-question");
		var helpLink = helpIcon && helpIcon.closest("a");
		var helpWord = (helpLink && clean(helpLink.getAttribute("title"))) || "Help";

		// Steps 2 to 4 give names; they run again for anything the page adds later
		function names(scope) {
			each("i.fas, i.far, i.fab, i.fa", function (i) {
				if (i.hasAttribute("aria-label") || i.hasAttribute("aria-hidden") || kept(i)) return;
				if (clean(i.getAttribute("title"))) titled.push(i);
				icon(i);
			}, scope);

			// 3. A control whose only name is its tooltip gets that as its name
			each("a[title], button[title], input[title], select[title]", function (el) {
				if (el.hasAttribute("aria-label") || el.hasAttribute("aria-labelledby") || kept(el)) return;
				if ((el.tagName === "A" || el.tagName === "BUTTON") && words(el)) {
					// its text may all be hidden with display:none, which a screen reader skips too
					var seen = Array.prototype.some.call(el.querySelectorAll("*"), function (n) {
						return n.children.length === 0 && words(n) && shown(n) && !n.classList.contains("u-hidden");
					}) || Array.prototype.some.call(el.childNodes, function (n) { return n.nodeType === 3 && n.textContent.trim(); });
					if (seen) return;
				}
				if ((el.tagName === "INPUT" || el.tagName === "SELECT") && el.labels && el.labels.length) return;
				var name = clean(el.getAttribute("title"));
				if (name) el.setAttribute("aria-label", name);
			}, scope);

			// 4. A link or button that holds only an icon and has no tooltip: named by what
			// the icon stands for
			each("a[href], button", function (el) {
				if (el.hasAttribute("aria-label") || el.hasAttribute("aria-labelledby") || el.hasAttribute("title") || kept(el)) return;
				if (words(el) || el.querySelector("img[alt]:not([alt='']), svg title, [role=img][aria-label]")) return;
				var i = el.querySelector("i[class*='fa-']");
				if (!i) return;
				if (/fa-(circle-question|question-circle)/.test(i.className)) {
					// the bare word: inside a field's label a longer name would be read with the field
					el.setAttribute("aria-label", helpWord);
				} else if (/fa-pencil/.test(i.className)) {
					// "Edit" and the line the pencil ends, or the value just before it
					var p = el.closest("p"), prev = el.previousElementSibling;
					var near = p ? words(p).replace(/\s*:\s*/, ": ") : (prev ? words(prev) : "");
					el.setAttribute("aria-label", near ? "Edit " + near : "Edit");
				}
			}, scope);
		}
		names(document);
		// only added nodes are watched and only attributes are written, so this cannot loop
		new MutationObserver(function (list) {
			var done = [];
			list.forEach(function (m) {
				Array.prototype.forEach.call(m.addedNodes, function (n) {
					var scope = n.nodeType === 1 ? (n.parentNode || n) : null;
					if (!scope || done.indexOf(scope) !== -1) return;
					done.push(scope);
					names(scope);
				});
			});
		}).observe(document.body, { childList: true, subtree: true });

		// 5. The lists in the toolbar: "apply to selected" is named by the button that
		// applies it, any other by its first entry
		each("select[name=action], .toolbar select", function (sel) {
			if (sel.hasAttribute("aria-label") || sel.hasAttribute("aria-labelledby") || (sel.labels && sel.labels.length)) return;
			var go = sel.name === "action" && sel.form && sel.form.querySelector("button[type=submit][title]");
			sel.setAttribute("aria-label", go ? go.getAttribute("title") : (sel.options[0] ? sel.options[0].text : "Action"));
		});

		// 6. A row's check box says which row it selects
		each(".js-unit-checkbox", function (box) {
			var what = box.value || "";
			// a bare number or a yes/no flag does not say which row: the row's heading does
			if (/^\d+$/.test(what) || !/\[\]$/.test(box.name || "")) {
				var row = box.closest(".units-table-row");
				var head = row && row.querySelector(".units-table-heading-cell");
				if (head) {
					var copy = head.cloneNode(true);
					each(".u-hide-desktop", function (n) { n.parentNode.removeChild(n); }, copy);
					var text = words(copy);
					// records often share a name: their type and value tell them apart
					var type = row.getAttribute("data-sort-type"), value = row.getAttribute("data-sort-value");
					if (text && type && value) text += " " + type + " " + clean(value).slice(0, 60);
					// the row's number keeps rows with the same heading apart
					if (text && /^\d+$/.test(box.value) && text !== box.value) text += " " + box.value;
					what = text || what;
				}
			}
			if (what && box.getAttribute("aria-label") !== null && box.getAttribute("aria-label").indexOf(what) !== -1) return;
			var word = box.getAttribute("title") || (box.labels && box.labels[0] && words(box.labels[0])) || "Select";
			if (what) {
				box.setAttribute("aria-label", word + " " + what);
				// a tooltip that only repeats the start of the name would be read a second time
				var tip = clean(box.getAttribute("title"));
				if (tip && (word + " " + what).indexOf(tip) === 0) box.removeAttribute("title");
			}
		});

		// 7. The section that is open, in the tabs and in the top bar: "page" where the link
		// leads to this very page, "true" on the pages beneath it
		each("a.main-menu-item-link.active, a.top-bar-menu-link.active", function (a) {
			var same = a.pathname.replace(/\/+$/, "") === location.pathname.replace(/\/+$/, "");
			a.setAttribute("aria-current", same ? "page" : "true");
		});

		// 8. The tabs' text, where the theme's colour cannot be read on its own background,
		// also while the tab is hovered or picked with the arrow-key shortcut
		var recolour = [];
		function tabColour(el) {
			el.style.color = "";
			var c = rgb(getComputedStyle(el).color), b = backdrop(el);
			if (c && ratio(c, b) < 4.5) el.style.color = readable(c, b, 4.5);
		}
		each(".main-menu-item", function (item) {
			function redo() { each(".main-menu-item-label, .main-menu-stats", tabColour, item); }
			redo();
			recolour.push(redo);
			var a = item.querySelector(".main-menu-item-link");
			if (a) {
				a.addEventListener("mouseenter", redo);
				a.addEventListener("mouseleave", redo);
			}
			// the item's class is watched and only its children's style is written
			new MutationObserver(redo).observe(item, { attributes: true, attributeFilter: ["class"] });
		});

		// 9. Buttons that open and close something say which it is now
		var tells = [];
		function follow(button, panel, name) {
			if (!panel) return;
			function tell() {
				button.setAttribute("aria-expanded", shown(panel) ? "true" : "false");
				if (name) {
					var text = words(name);
					if (text) button.setAttribute("aria-label", text);
				}
			}
			tell();
			tells.push(tell);
			new MutationObserver(tell).observe(panel, { attributes: true, attributeFilter: ["style", "class"] });
			if (name) new MutationObserver(tell).observe(name, { childList: true, characterData: true, subtree: true });
		}
		each(".top-bar-menu-link, .main-menu-toggle", function (button) {
			if (button.tagName !== "BUTTON") return;
			var label = button.querySelector("span");
			// the label is named again only where it is hidden from everyone (display:none)
			follow(button, button.nextElementSibling, label && !shown(label) ? label : null);
		});
		each(".js-toggle-sorting-menu", function (button) {
			follow(button, button.parentElement && button.parentElement.querySelector(".js-sorting-menu"), null);
		});

		// 10. The lists (users, domains, ...): a table where they are laid out as one, a list
		// of entries where each is shown as a card
		function shape() {
			each(".units-table", function (table) {
				var head = table.querySelector(".units-table-header");
				var rows = Array.prototype.filter.call(table.children, function (r) { return r.classList.contains("units-table-row"); });
				if (!rows.length) return;
				var regular = rows.concat(head ? [head] : []).every(function (r) {
					return Array.prototype.every.call(r.children, function (c) { return c.classList.contains("units-table-cell"); });
				});
				var grid = regular && head && shown(head);
				table.setAttribute("role", grid ? "table" : "list");
				if (head) {
					head.setAttribute("role", grid ? "row" : "presentation");
					each(".units-table-cell", function (c) {
						if (c.parentElement !== head) return;
						// a header with nothing in it (above the actions) is a plain cell
						var named = words(c) || c.querySelector("input,select,button,a,[aria-label],[title]");
						if (grid) c.setAttribute("role", named ? "columnheader" : "cell"); else c.removeAttribute("role");
					}, head);
				}
				rows.forEach(function (r) {
					r.setAttribute("role", grid ? "row" : "listitem");
					Array.prototype.forEach.call(r.children, function (c) {
						if (grid) c.setAttribute("role", "cell"); else c.removeAttribute("role");
					});
				});
			});
		}
		shape();

		// A new window size can show or hide text, menus and the lists' header: say it all again
		var again;
		window.addEventListener("resize", function () {
			clearTimeout(again);
			again = setTimeout(function () {
				shape();
				tells.forEach(function (tell) { tell(); });
				recolour.forEach(function (redo) { redo(); });
				titled = titled.filter(function (i) { return document.documentElement.contains(i); });
				titled.forEach(icon);
			}, 200);
		});
	}

	if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run);
	else run();
})();
