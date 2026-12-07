/*
 * Share dialog for the mail account page ("Shared with" and "Shared folders").
 *
 * Progressive enhancement only: the original controls stay in the form (hidden) and are kept in
 * sync, so the form posts exactly what the original form would. Does nothing on other pages, and
 * leaves the original controls alone when the markup is not what it expects.
 */
(function () {
	"use strict";

	var T = {
		read: "Read only",
		manage: "Read and manage",
		send: "Send as",
		sendOnly: "Send as only",
		addPeople: "Add people",
		searchPeople: "Search people",
		person: "Person",
		access: "Access",
		add: "Add",
		remove: "Remove",
		undo: "Undo",
		noMatch: "No matches",
		noOne: "Not shared with anyone yet.",
		everyone: "Everyone already has access",
		pickPerson: "Pick someone from the list.",
		added: "Added",
		removed: "Removed",
		changed: "Not saved yet",
		saveHint: "Changes are saved when you click Save.",
		folder: "Folder",
		chooseFolder: "Choose a folder",
		newFolder: "New folder…",
		newFolderName: "Name of the new folder",
		pickFolder: "Choose a folder.",
		nameFolder: "Type a name for the new folder.",
		noFolders: "No folders are shared on their own.",
		shareFolder: "Share a folder",
		pending: "New",
		pendingNote: "Saved when you click Save.",
		oneAtATime: "One new folder share at a time. Click Save, then add the next one.",
		alreadyShared: "Already shared. Access updated.",
		stopSharing: "Stop sharing",
		willStop: "Sharing stops when you click Save.",
	};

	var ROLES = {
		none: ["none", false],
		read: ["read", false],
		manage: ["manage", false],
		"read+send": ["read", true],
		"manage+send": ["manage", true],
		send: ["none", true],
	};

	var CSS = [
		".hcp-sp{margin-top:6px}",
		".hcp-sp-list{display:flex;flex-direction:column;gap:6px;margin-bottom:10px}",
		".hcp-sp-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;padding:8px 10px;border:1px solid rgb(128 128 128 / 35%);border-radius:6px}",
		".hcp-sp-row.is-flash{border-color:var(--color-text-link)}",
		".hcp-sp-row.is-removed .hcp-sp-folder,.hcp-sp-row.is-removed .hcp-sp-person{text-decoration:line-through}",
		".hcp-sp-row.is-removed .hcp-sp-avatar,.hcp-sp-row.is-removed .hcp-sp-folder .fas{opacity:.55}",
		".hcp-sp-who{display:flex;align-items:center;flex-wrap:wrap;gap:6px 10px;flex:1 1 140px;min-width:0}",
		".hcp-sp-name,.hcp-sp-folder{overflow-wrap:anywhere;color:var(--color-text-heading);min-width:0}",
		".hcp-sp-person,.hcp-sp-name{max-width:100%}",
		".hcp-sp-folder{font-weight:600}",
		".hcp-sp-folder .fas{margin-right:6px;color:var(--icon-color-orange)}",
		".hcp-sp-arrow{opacity:.6}",
		".hcp-sp-person{display:inline-flex;align-items:center;gap:8px;min-width:0}",
		".hcp-sp-avatar{flex:none;display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:50%;color:#fff;font-size:13px;font-weight:600;line-height:1}",
		".hcp-sp-row .form-select{flex:0 1 210px;width:auto;min-width:0}",
		".hcp-sp-badge{font-size:.75rem;line-height:1.4;color:var(--color-text-heading);padding:0 7px;border-radius:10px;border:1px solid var(--icon-color-orange);white-space:nowrap}",
		".hcp-sp-icon-button{flex:none;width:34px;height:34px;display:inline-flex;align-items:center;justify-content:center;border-radius:50%;cursor:pointer;color:inherit}",
		".hcp-sp-icon-button:hover,.hcp-sp-icon-button:focus-visible{background-color:rgb(128 128 128 / 18%)!important}",
		".hcp-sp-undo{flex:none;cursor:pointer;color:var(--color-text-link);text-decoration:underline;padding:4px 6px!important}",
		".hcp-sp-empty{margin:0 0 10px;font-style:italic;color:var(--color-text-heading)}",
		".hcp-sp-add{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px}",
		".hcp-sp-add>.form-select{flex:0 1 200px;width:auto;min-width:0}",
		".hcp-sp-add>.hcp-sp-folder-select{flex:1 1 180px}",
		".hcp-sp-add>.button{flex:none}",
		".hcp-sp-newfolder{margin-top:8px}",
		".hcp-sp-combo{position:relative;flex:1 1 220px;min-width:0}",
		".hcp-sp-listbox{position:absolute;z-index:20;left:0;right:0;top:calc(100% + 2px);margin:0;padding:4px 0;list-style:none;max-height:240px;overflow-y:auto;background-color:var(--color-background);border:1px solid rgb(128 128 128 / 45%);border-radius:var(--border-radius-base);box-shadow:0 4px 12px rgb(0 0 0 / 25%)}",
		".hcp-sp-option{display:flex;align-items:center;gap:8px;padding:6px 10px;cursor:pointer;overflow-wrap:anywhere;color:var(--color-text-heading)}",
		".hcp-sp-option .hcp-sp-avatar{width:24px;height:24px;font-size:11px}",
		".hcp-sp-option[aria-selected=true],.hcp-sp-option:not([aria-disabled]):hover{background-color:rgb(128 128 128 / 22%)}",
		".hcp-sp-option[aria-selected=true]{outline:2px solid var(--color-text-link);outline-offset:-2px}",
		".hcp-sp-option[aria-disabled]{cursor:default;font-style:italic;color:var(--color-text)}",
		".hcp-sp-note{margin:8px 0 0;font-size:.85rem;color:var(--color-text-heading)}",
		".hcp-sp-note .fas{margin-right:6px;color:var(--icon-color-orange)}",
		".hcp-sp-error{margin:6px 0 0;font-size:.85rem;color:var(--color-text-heading)}",
		".hcp-sp-error .fas{margin-right:6px;color:var(--icon-color-red)}",
		"@media (max-width:600px){.hcp-sp-who{flex-basis:100%}.hcp-sp-row .form-select{flex:1 1 0}.hcp-sp-add>.form-select,.hcp-sp-add>.hcp-sp-combo{flex:1 1 100%}.hcp-sp-add>.button{flex:1 1 auto;justify-content:center}.hcp-sp-icon-button{width:44px;height:44px}.hcp-sp-undo{min-height:44px;padding:10px 8px!important}.hcp-sp-option{padding:10px}}",
	].join("\n");

	// White initials are readable on these in the light themes (green is too light for white text);
	// the dark theme brightens them, so avatarInk() switches to dark initials there
	var AVATAR_COLORS = ["--icon-color-blue", "--icon-color-purple", "--icon-color-maroon"];
	var AVATAR_DARK_INK = "#1c1c1c";
	var avatarInks = {};
	var uid = 0;

	function nextId(prefix) {
		uid += 1;
		return "hcp-sp-" + prefix + "-" + uid;
	}

	function el(tag, cls, text) {
		var node = document.createElement(tag);
		if (cls) node.className = cls;
		if (text !== undefined && text !== null) node.textContent = String(text);
		return node;
	}

	function icon(cls) {
		var i = el("i", "fas " + cls);
		i.setAttribute("aria-hidden", "true");
		return i;
	}

	function fire(node) {
		try {
			node.dispatchEvent(new Event("change", { bubbles: true }));
		} catch (e) {
			/* old browser: nothing listens anyway */
		}
	}

	function optionText(select, value, fallback) {
		if (select) {
			for (var i = 0; i < select.options.length; i++) {
				if (select.options[i].value === value) {
					var text = select.options[i].textContent.trim();
					if (text) return text;
				}
			}
		}
		return fallback;
	}

	function hasValues(select, values) {
		for (var i = 0; i < values.length; i++) {
			if (!optionText(select, values[i], "")) return false;
		}
		return true;
	}

	function addOption(select, value, text) {
		var option = el("option", null, text);
		option.value = value;
		select.appendChild(option);
		return option;
	}

	function initials(address) {
		var local = String(address).split("@")[0];
		var parts = local.split(/[._+\-]+/).filter(Boolean);
		var text = parts.length > 1 ? parts[0].charAt(0) + parts[1].charAt(0) : local.slice(0, 2);
		return (text || "?").toUpperCase();
	}

	/* Relative luminance (WCAG) of an "rgb(r, g, b)" colour, or null when it cannot be read. */
	function luminance(rgb) {
		var m = /^rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)/.exec(rgb || "");
		if (!m) return null;
		var sum = 0;
		var weights = [0.2126, 0.7152, 0.0722];
		for (var i = 0; i < 3; i++) {
			var c = Number(m[i + 1]) / 255;
			sum += weights[i] * (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
		}
		return sum;
	}

	/* The theme decides how bright each avatar colour is: white initials unless they would be too faint. */
	function avatarInk(token) {
		if (avatarInks[token] === undefined) {
			var ink = "";
			try {
				var probe = el("span");
				probe.style.setProperty("color", "var(" + token + ")");
				probe.style.setProperty("display", "none");
				document.body.appendChild(probe);
				var lum = luminance(window.getComputedStyle(probe).color);
				document.body.removeChild(probe);
				if (lum !== null && 1.05 / (lum + 0.05) < 4.5) ink = AVATAR_DARK_INK;
			} catch (e) {
				/* keep the white from the stylesheet */
			}
			avatarInks[token] = ink;
		}
		return avatarInks[token];
	}

	function avatar(address) {
		var node = el("span", "hcp-sp-avatar", initials(address));
		node.setAttribute("aria-hidden", "true");
		var hash = 0;
		for (var i = 0; i < address.length; i++) hash = (hash * 31 + address.charCodeAt(i)) >>> 0;
		var token = AVATAR_COLORS[hash % AVATAR_COLORS.length];
		node.style.setProperty("background-color", "var(" + token + ")");
		var ink = avatarInk(token);
		if (ink) node.style.setProperty("color", ink);
		return node;
	}

	function person(address) {
		var node = el("span", "hcp-sp-person");
		node.appendChild(avatar(address));
		node.appendChild(el("span", "hcp-sp-name", address));
		return node;
	}

	function iconButton(iconCls, label) {
		var button = el("button", "u-unstyled-button hcp-sp-icon-button");
		button.type = "button";
		button.title = label;
		button.setAttribute("aria-label", label);
		button.appendChild(icon(iconCls));
		return button;
	}

	function addButton() {
		var button = el("button", "button button-secondary");
		button.type = "button";
		button.appendChild(icon("fa-user-plus icon-green"));
		button.appendChild(document.createTextNode(T.add));
		return button;
	}

	function flash(row) {
		row.classList.add("is-flash");
		window.setTimeout(function () {
			row.classList.remove("is-flash");
		}, 1500);
	}

	function liveRegion() {
		var node = el("div", "u-hidden-visually");
		node.setAttribute("aria-live", "polite");
		return node;
	}

	function say(region, text) {
		region.textContent = "";
		window.setTimeout(function () {
			region.textContent = text;
		}, 30);
	}

	/*
	 * Hestia's Enter shortcut listens on the document and, once the form has changes, opens its
	 * "leave the page?" dialog. Keep Enter pressed inside this UI to this UI.
	 */
	function keepEnter(node) {
		node.addEventListener("keydown", function (e) {
			if (e.key === "Enter") e.stopPropagation();
		});
	}

	/* Run fn just before the form is submitted (before Hestia's own submit handler reads it). */
	function beforeSubmit(form, fn) {
		document.addEventListener(
			"submit",
			function (e) {
				if (e.target !== form) return;
				try {
					fn();
				} catch (err) {
					/* submit what is there */
				}
			},
			true,
		);
	}

	function noteNode() {
		var node = el("p", "hcp-sp-note u-hidden");
		return node;
	}

	function setNote(node, text) {
		while (node.firstChild) node.removeChild(node.firstChild);
		if (!text) {
			node.classList.add("u-hidden");
			return;
		}
		node.appendChild(icon("fa-circle-info"));
		node.appendChild(document.createTextNode(text));
		node.classList.remove("u-hidden");
	}

	function errorNode() {
		var node = el("p", "hcp-sp-error u-hidden");
		node.id = nextId("error");
		node.setAttribute("role", "alert");
		return node;
	}

	/* Show (or, with no text, clear) the message; field is the control it is about. */
	function setError(node, text, field) {
		var linked = document.querySelectorAll('[aria-describedby="' + node.id + '"]');
		for (var i = 0; i < linked.length; i++) linked[i].removeAttribute("aria-describedby");
		while (node.firstChild) node.removeChild(node.firstChild);
		if (text) {
			node.appendChild(icon("fa-circle-exclamation"));
			node.appendChild(document.createTextNode(text));
			if (field) field.setAttribute("aria-describedby", node.id);
		}
		node.classList.toggle("u-hidden", !text);
	}

	/* A search box with a filtered list of people (ARIA combobox). */
	function createPicker(opts) {
		var wrap = el("div", "hcp-sp-combo");
		var input = el("input", "form-control");
		var list = el("ul", "hcp-sp-listbox u-hidden");
		var listId = nextId("list");
		var shown = [];
		var active = -1;
		var chosen = null;

		input.type = "text";
		input.id = nextId("search");
		input.setAttribute("autocomplete", "off");
		input.setAttribute("spellcheck", "false");
		input.setAttribute("placeholder", opts.placeholder);
		input.setAttribute("role", "combobox");
		input.setAttribute("aria-autocomplete", "list");
		input.setAttribute("aria-expanded", "false");
		input.setAttribute("aria-controls", listId);
		if (opts.label) input.setAttribute("aria-label", opts.label);
		list.id = listId;
		list.setAttribute("role", "listbox");
		list.setAttribute("aria-label", opts.placeholder);
		list.addEventListener("mousedown", function (e) {
			e.preventDefault();
		});
		wrap.appendChild(input);
		wrap.appendChild(list);

		function matches() {
			var query = input.value.trim().toLowerCase();
			return opts.candidates().filter(function (c) {
				return !query || c.label.toLowerCase().indexOf(query) !== -1;
			});
		}

		function setActive(index, scroll) {
			active = index;
			var items = list.querySelectorAll('[role="option"]:not([aria-disabled])');
			for (var i = 0; i < items.length; i++) {
				items[i].setAttribute("aria-selected", i === index ? "true" : "false");
			}
			if (index >= 0 && items[index]) {
				input.setAttribute("aria-activedescendant", items[index].id);
				if (scroll && items[index].scrollIntoView) items[index].scrollIntoView({ block: "nearest" });
			} else {
				input.removeAttribute("aria-activedescendant");
			}
		}

		function render() {
			while (list.firstChild) list.removeChild(list.firstChild);
			shown = matches();
			shown.forEach(function (c, i) {
				var item = el("li", "hcp-sp-option");
				item.id = listId + "-" + i;
				item.setAttribute("role", "option");
				item.appendChild(avatar(c.label));
				item.appendChild(el("span", null, c.label));
				item.addEventListener("click", function () {
					choose(i);
				});
				list.appendChild(item);
			});
			if (!shown.length) {
				var none = el("li", "hcp-sp-option", T.noMatch);
				none.setAttribute("role", "option");
				none.setAttribute("aria-disabled", "true");
				list.appendChild(none);
			}
			setActive(input.value.trim() && shown.length ? 0 : -1, false);
		}

		function isOpen() {
			return input.getAttribute("aria-expanded") === "true";
		}

		function open() {
			if (input.disabled) return;
			render();
			list.classList.remove("u-hidden");
			input.setAttribute("aria-expanded", "true");
		}

		function close() {
			list.classList.add("u-hidden");
			input.setAttribute("aria-expanded", "false");
			input.removeAttribute("aria-activedescendant");
			active = -1;
		}

		function choose(index) {
			var c = shown[index];
			if (!c) return;
			chosen = c;
			input.value = c.label;
			input.removeAttribute("aria-invalid");
			close();
		}

		input.addEventListener("keydown", function (e) {
			var key = e.key;
			if (key === "ArrowDown" || key === "ArrowUp") {
				e.preventDefault();
				if (!isOpen()) open();
				if (!shown.length) return;
				var next;
				if (key === "ArrowDown") next = active + 1 >= shown.length ? 0 : active + 1;
				else next = active <= 0 ? shown.length - 1 : active - 1;
				setActive(next, true);
			} else if (key === "Enter") {
				// Never submit the whole form from here, nor trigger Hestia's Enter shortcut
				e.preventDefault();
				e.stopPropagation();
				if (isOpen() && active >= 0) {
					choose(active);
				} else {
					close();
					if (opts.onEnter) opts.onEnter();
				}
			} else if (key === "Escape") {
				if (isOpen()) {
					e.preventDefault();
					e.stopPropagation();
					close();
				}
			} else if (key === "Tab") {
				close();
			}
		});
		input.addEventListener("input", function () {
			chosen = null;
			input.removeAttribute("aria-invalid");
			if (opts.onInput) opts.onInput();
			open();
		});
		input.addEventListener("click", function () {
			if (!isOpen()) open();
		});
		input.addEventListener("blur", close);

		return {
			el: wrap,
			input: input,
			value: function () {
				var candidates = opts.candidates();
				var query = input.value.trim().toLowerCase();
				var i;
				if (chosen && chosen.label === input.value) {
					for (i = 0; i < candidates.length; i++) {
						if (candidates[i].value === chosen.value) return chosen.value;
					}
				}
				if (!query) return null;
				for (i = 0; i < candidates.length; i++) {
					var label = candidates[i].label.toLowerCase();
					if (label === query || label.split("@")[0] === query) return candidates[i].value;
				}
				var found = matches();
				return found.length === 1 ? found[0].value : null;
			},
			/* Only a person picked from the list or typed out in full, never a partial match. */
			confirmed: function () {
				var candidates = opts.candidates();
				var query = input.value.trim().toLowerCase();
				if (!query) return null;
				for (var i = 0; i < candidates.length; i++) {
					if (chosen && chosen.label === input.value && candidates[i].value === chosen.value) return chosen.value;
					if (candidates[i].label.toLowerCase() === query) return candidates[i].value;
				}
				return null;
			},
			clear: function () {
				input.value = "";
				chosen = null;
				input.removeAttribute("aria-invalid");
				close();
			},
			setDisabled: function (disabled, placeholder) {
				input.disabled = disabled;
				input.setAttribute("placeholder", placeholder || opts.placeholder);
				if (disabled) close();
			},
		};
	}

	function roleSelect(labels, roles, ariaLabel) {
		var select = el("select", "form-select");
		select.setAttribute("aria-label", ariaLabel);
		roles.forEach(function (role) {
			addOption(select, role, labels[role]);
		});
		return select;
	}

	/* "Shared with": the whole mailbox, per account. */
	function enhanceSharedWith(form, style) {
		var marker = form.querySelector('input[type="hidden"][name="v_share_present"]');
		if (!marker) return;
		var box = marker.parentElement;
		var selects = box.querySelectorAll('select[name^="v_share_level["]');
		if (!selects.length) return;

		var people = [];
		for (var i = 0; i < selects.length; i++) {
			var select = selects[i];
			var match = /^v_share_level\[(.+)\]$/.exec(select.name);
			var row = select.parentElement;
			if (!match || !row || row === box || row.parentElement !== box) throw new Error("shared with: unexpected row");
			if (!hasValues(select, ["none", "read", "manage"])) throw new Error("shared with: unexpected levels");
			var send = null;
			var boxes = row.querySelectorAll('input[type="checkbox"]');
			for (var j = 0; j < boxes.length; j++) {
				if (boxes[j].name === "v_share_send[" + match[1] + "]") send = boxes[j];
			}
			if (!send) throw new Error("shared with: no send checkbox");
			var label = row.querySelector("label");
			var address = (label && label.textContent.trim()) || match[1];
			people.push({ account: match[1], address: address, select: select, send: send, origRow: row });
		}

		var first = people[0];
		var sendLabel = (first.send.parentElement.querySelector("label") || {}).textContent;
		sendLabel = (sendLabel && sendLabel.trim()) || T.send;
		var readLabel = optionText(first.select, "read", T.read);
		var manageLabel = optionText(first.select, "manage", T.manage);
		var labels = {
			read: readLabel,
			manage: manageLabel,
			"read+send": readLabel + " + " + sendLabel,
			"manage+send": manageLabel + " + " + sendLabel,
			send: T.sendOnly,
		};
		var addRoles = ["read", "manage", "read+send", "manage+send"];

		function currentRole(p) {
			var level = p.select.value;
			var send = p.send.checked;
			if (level === "read" || level === "manage") return level + (send ? "+send" : "");
			return send ? "send" : "none";
		}

		function applyRole(p, role) {
			var values = ROLES[role] || ROLES.none;
			if (p.select.value !== values[0]) {
				p.select.value = values[0];
				fire(p.select);
			}
			if (p.send.checked !== values[1]) {
				p.send.checked = values[1];
				fire(p.send);
			}
		}

		var ui = el("div", "hcp-sp");
		var list = el("div", "hcp-sp-list");
		list.setAttribute("role", "list");
		var empty = el("p", "hcp-sp-empty", T.noOne);
		var live = liveRegion();
		var note = noteNode();
		var error = errorNode();

		people.forEach(function (p) {
			p.initial = currentRole(p);
			p.row = el("div", "hcp-sp-row");
			p.row.setAttribute("role", "listitem");
			var who = el("div", "hcp-sp-who");
			who.appendChild(person(p.address));
			p.badge = el("span", "hcp-sp-badge u-hidden", T.changed);
			who.appendChild(p.badge);
			p.ui = roleSelect(labels, addRoles, T.access + ": " + p.address);
			if (p.initial === "send") addOption(p.ui, "send", labels.send);
			p.ui.addEventListener("change", function () {
				applyRole(p, p.ui.value);
				refresh();
			});
			var remove = iconButton("fa-xmark icon-red", T.remove + " " + p.address);
			remove.addEventListener("click", function () {
				applyRole(p, "none");
				refresh();
				say(live, T.removed + " " + p.address);
				picker.input.focus();
			});
			p.row.appendChild(who);
			p.row.appendChild(p.ui);
			p.row.appendChild(remove);
			list.appendChild(p.row);
		});

		var picker = createPicker({
			placeholder: T.searchPeople,
			candidates: function () {
				return people
					.filter(function (p) {
						return currentRole(p) === "none";
					})
					.map(function (p) {
						return { value: p.account, label: p.address };
					});
			},
			onEnter: add,
			onInput: function () {
				setError(error, "");
			},
		});
		var addLabel = el("label", "form-label u-mb5", T.addPeople);
		addLabel.htmlFor = picker.input.id;
		var addRow = el("div", "hcp-sp-add");
		var addRole = roleSelect(labels, addRoles, T.access);
		var addBtn = addButton();
		addBtn.addEventListener("click", add);
		addRow.appendChild(picker.el);
		addRow.appendChild(addRole);
		addRow.appendChild(addBtn);

		function add() {
			var account = picker.value();
			var p = null;
			for (var k = 0; k < people.length; k++) {
				if (people[k].account === account) p = people[k];
			}
			if (!p) {
				setError(error, T.pickPerson, picker.input);
				picker.input.setAttribute("aria-invalid", "true");
				picker.input.focus();
				return;
			}
			setError(error, "");
			applyRole(p, addRole.value);
			picker.clear();
			refresh();
			flash(p.row);
			say(live, T.added + " " + p.address + ": " + labels[addRole.value]);
		}

		function refresh() {
			var visible = 0;
			var dirty = false;
			people.forEach(function (p) {
				var role = currentRole(p);
				var has = role !== "none";
				p.row.classList.toggle("u-hidden", !has);
				if (has) {
					visible += 1;
					if (role === "send" && !optionText(p.ui, "send", "")) addOption(p.ui, "send", labels.send);
					p.ui.value = role;
				}
				p.badge.classList.toggle("u-hidden", role === p.initial || !has);
				if (role !== p.initial) dirty = true;
			});
			empty.classList.toggle("u-hidden", visible > 0);
			var left = visible < people.length;
			picker.setDisabled(!left, left ? null : T.everyone);
			addRole.disabled = !left;
			addBtn.disabled = !left;
			setNote(note, dirty ? T.saveHint : "");
		}

		ui.appendChild(list);
		ui.appendChild(empty);
		ui.appendChild(addLabel);
		ui.appendChild(addRow);
		ui.appendChild(error);
		ui.appendChild(note);
		ui.appendChild(live);
		keepEnter(ui);
		refresh();

		return function commit() {
			try {
				var heading = box.querySelector("p.form-label");
				box.insertBefore(ui, heading && heading.parentElement === box ? heading.nextSibling : marker.nextSibling);
				style();
				people.forEach(function (p) {
					p.origRow.classList.add("u-hidden");
				});
				// Someone picked but Add not clicked: save it too. Half-typed text is left out, so
				// nobody gets access from a partial match that was never shown as a row
				beforeSubmit(form, function () {
					if (!picker.input.disabled && picker.confirmed()) add();
				});
			} catch (e) {
				if (ui.parentNode) ui.parentNode.removeChild(ui);
				people.forEach(function (p) {
					p.origRow.classList.remove("u-hidden");
				});
				throw e;
			}
		};
	}

	/* "Shared folders": one folder at a time, per account. */
	function enhanceFolders(form, style) {
		var marker = form.querySelector('input[type="hidden"][name="v_fshare_present"]');
		if (!marker) return;
		var box = marker.parentElement;
		var newFolder = box.querySelector('select[name="v_fshare_new_folder"]');
		var newAccount = box.querySelector('select[name="v_fshare_new_account"]');
		var newLevel = box.querySelector('select[name="v_fshare_new_level"]');
		var create = box.querySelector('input[name="v_fshare_create"]');
		if (!newFolder || !newAccount || !newLevel) return;
		var newRow = newFolder.parentElement;
		if (newRow === box || newAccount.parentElement !== newRow || newLevel.parentElement !== newRow) {
			throw new Error("folders: unexpected add row");
		}
		if (!hasValues(newLevel, ["read", "manage"]) || !hasValues(newFolder, [""]) || !hasValues(newAccount, [""])) {
			throw new Error("folders: unexpected add row");
		}
		var createRow = create ? create.parentElement : null;
		if (create && (createRow === box || createRow.parentElement !== box)) throw new Error("folders: unexpected new folder row");

		var labels = {
			read: optionText(newLevel, "read", T.read),
			manage: optionText(newLevel, "manage", T.manage),
		};

		var accounts = [];
		for (var a = 0; a < newAccount.options.length; a++) {
			var opt = newAccount.options[a];
			if (opt.value !== "") accounts.push({ value: opt.value, label: opt.textContent.trim() || opt.value });
		}
		function addressOf(account) {
			for (var k = 0; k < accounts.length; k++) if (accounts[k].value === account) return accounts[k].label;
			return account;
		}
		var folders = [];
		for (var f = 0; f < newFolder.options.length; f++) {
			if (newFolder.options[f].value !== "") folders.push(newFolder.options[f].value);
		}

		var shares = [];
		var levelSelects = box.querySelectorAll('select[name^="v_fshare_level["]');
		for (var s = 0; s < levelSelects.length; s++) {
			var select = levelSelects[s];
			var row = select.parentElement;
			var label = row ? row.querySelector("label") : null;
			if (!row || row === box || row.parentElement !== box || !label) throw new Error("folders: unexpected row");
			if (!hasValues(select, ["none", "read", "manage"])) throw new Error("folders: unexpected levels");
			var bold = label.querySelector("b");
			var folderName = bold ? bold.textContent : "";
			var rest = label.cloneNode(true);
			var restBold = rest.querySelector("b");
			if (restBold) restBold.parentNode.removeChild(restBold);
			var address = rest.textContent.replace(/^[\s→>-]+/, "").trim();
			shares.push({ folder: folderName, address: address, select: select, origRow: row, initial: select.value });
		}

		var ui = el("div", "hcp-sp");
		var list = el("div", "hcp-sp-list");
		list.setAttribute("role", "list");
		var empty = el("p", "hcp-sp-empty", T.noFolders);
		var live = liveRegion();
		var note = noteNode();
		var error = errorNode();
		var pending = null;

		function shareWho(folderName, address, isNew) {
			var who = el("div", "hcp-sp-who");
			var folderNode = el("span", "hcp-sp-folder");
			folderNode.appendChild(icon(isNew ? "fa-folder-plus" : "fa-folder"));
			folderNode.appendChild(document.createTextNode(folderName));
			who.appendChild(folderNode);
			who.appendChild(icon("fa-arrow-right hcp-sp-arrow"));
			who.appendChild(person(address));
			return who;
		}

		shares.forEach(function (sh) {
			sh.last = sh.initial === "none" ? "read" : sh.initial;
			sh.row = el("div", "hcp-sp-row");
			sh.row.setAttribute("role", "listitem");
			var who = shareWho(sh.folder, sh.address, false);
			sh.badge = el("span", "hcp-sp-badge u-hidden", T.changed);
			who.appendChild(sh.badge);
			sh.ui = roleSelect(labels, ["read", "manage"], T.access + ": " + sh.folder + ", " + sh.address);
			sh.ui.addEventListener("change", function () {
				sh.select.value = sh.ui.value;
				sh.last = sh.ui.value;
				fire(sh.select);
				refresh();
			});
			sh.remove = iconButton("fa-xmark icon-red", T.stopSharing + ": " + sh.folder + ", " + sh.address);
			sh.remove.addEventListener("click", function () {
				sh.select.value = "none";
				fire(sh.select);
				refresh();
				say(live, T.willStop);
				sh.undo.focus();
			});
			sh.undo = el("button", "u-unstyled-button hcp-sp-undo", T.undo);
			sh.undo.type = "button";
			sh.undo.setAttribute("aria-label", T.undo + ": " + sh.folder + ", " + sh.address);
			sh.undo.addEventListener("click", function () {
				sh.select.value = sh.last;
				fire(sh.select);
				refresh();
				sh.remove.focus();
			});
			sh.row.appendChild(who);
			sh.row.appendChild(sh.ui);
			sh.row.appendChild(sh.remove);
			sh.row.appendChild(sh.undo);
			list.appendChild(sh.row);
		});

		// Pending new share (the server takes one per save)
		var pendingRow = el("div", "hcp-sp-row u-hidden");
		pendingRow.setAttribute("role", "listitem");
		var pendingWhoSlot = el("div", "hcp-sp-who");
		var pendingRole = roleSelect(labels, ["read", "manage"], T.access);
		pendingRole.addEventListener("change", function () {
			newLevel.value = pendingRole.value;
			fire(newLevel);
		});
		var pendingCancel = iconButton("fa-xmark icon-red", T.remove);
		pendingCancel.addEventListener("click", function () {
			cancelPending();
			folderSelect.focus();
		});
		pendingRow.appendChild(pendingWhoSlot);
		pendingRow.appendChild(pendingRole);
		pendingRow.appendChild(pendingCancel);
		list.appendChild(pendingRow);

		// Add row
		var NEW = "\u0001new";
		var addLabel = el("label", "form-label u-mb5", T.shareFolder);
		var addRow = el("div", "hcp-sp-add");
		var folderSelect = el("select", "form-select hcp-sp-folder-select");
		folderSelect.id = nextId("folder");
		addLabel.htmlFor = folderSelect.id;
		addOption(folderSelect, "", T.chooseFolder);
		folders.forEach(function (name) {
			addOption(folderSelect, name, name);
		});
		if (create) addOption(folderSelect, NEW, T.newFolder);
		var picker = createPicker({
			placeholder: T.searchPeople,
			label: T.person,
			candidates: function () {
				return accounts.slice();
			},
			onEnter: add,
			onInput: function () {
				setError(error, "");
			},
		});
		var addRole = roleSelect(labels, ["read", "manage"], T.access);
		var addBtn = addButton();
		addBtn.addEventListener("click", add);
		addRow.appendChild(folderSelect);
		addRow.appendChild(picker.el);
		addRow.appendChild(addRole);
		addRow.appendChild(addBtn);
		var newFolderBox = el("div", "hcp-sp-newfolder u-hidden");

		folderSelect.addEventListener("change", function () {
			var isNew = folderSelect.value === NEW;
			newFolderBox.classList.toggle("u-hidden", !isNew);
			if (create && !isNew && !pending) create.value = "";
			if (isNew && create) create.focus();
			setError(error, "");
		});

		function add() {
			if (pending) return;
			var folderValue = folderSelect.value;
			var isNew = folderValue === NEW;
			if (!folderValue) {
				setError(error, T.pickFolder, folderSelect);
				folderSelect.focus();
				return;
			}
			var folderName = isNew ? create.value.trim() : folderValue;
			if (!folderName) {
				setError(error, T.nameFolder, create);
				create.focus();
				return;
			}
			var account = picker.value();
			if (!account) {
				setError(error, T.pickPerson, picker.input);
				picker.input.setAttribute("aria-invalid", "true");
				picker.input.focus();
				return;
			}
			setError(error, "");
			var address = addressOf(account);
			if (!isNew) {
				for (var k = 0; k < shares.length; k++) {
					if (shares[k].folder === folderName && shares[k].address === address) {
						shares[k].select.value = addRole.value;
						shares[k].last = addRole.value;
						fire(shares[k].select);
						picker.clear();
						refresh();
						flash(shares[k].row);
						say(live, T.alreadyShared);
						return;
					}
				}
			}
			newFolder.value = isNew ? "" : folderName;
			newAccount.value = account;
			newLevel.value = addRole.value;
			if (newAccount.value !== account || newLevel.value !== addRole.value) {
				// Not offered by the original form: leave it as it was
				cancelPending();
				setError(error, T.pickPerson, picker.input);
				return;
			}
			fire(newFolder);
			fire(newAccount);
			fire(newLevel);
			setPending(folderName, address, isNew, addRole.value);
			picker.clear();
			folderSelect.value = "";
			addRole.value = "read";
			say(live, T.added + " " + folderName + ", " + address + ". " + T.pendingNote);
		}

		function setPending(folderName, address, isNew, level) {
			pending = { folder: folderName, address: address, isNew: isNew };
			if (create && isNew) create.readOnly = true;
			newFolderBox.classList.add("u-hidden");
			while (pendingRow.firstChild) pendingRow.removeChild(pendingRow.firstChild);
			var who = shareWho(folderName, address, isNew);
			who.appendChild(el("span", "hcp-sp-badge", T.pending));
			pendingRole.value = level === "manage" ? "manage" : "read";
			pendingRole.setAttribute("aria-label", T.access + ": " + folderName + ", " + address);
			pendingCancel.setAttribute("aria-label", T.remove + ": " + folderName + ", " + address);
			pendingCancel.title = T.remove;
			pendingRow.appendChild(who);
			pendingRow.appendChild(pendingRole);
			pendingRow.appendChild(pendingCancel);
			refresh();
			flash(pendingRow);
		}

		function cancelPending() {
			var wasNew = pending && pending.isNew;
			pending = null;
			newFolder.value = "";
			newAccount.value = "";
			newLevel.value = "read";
			fire(newFolder);
			fire(newAccount);
			fire(newLevel);
			if (create) {
				create.readOnly = false;
				if (wasNew) create.value = "";
			}
			refresh();
		}

		function refresh() {
			var visible = 0;
			var dirty = !!pending;
			shares.forEach(function (sh) {
				var level = sh.select.value;
				var removed = level !== "read" && level !== "manage";
				sh.row.classList.toggle("is-removed", removed);
				sh.ui.disabled = removed;
				if (!removed) sh.ui.value = level;
				sh.remove.classList.toggle("u-hidden", removed);
				sh.undo.classList.toggle("u-hidden", !removed);
				sh.badge.textContent = removed ? T.stopSharing : T.changed;
				sh.badge.classList.toggle("u-hidden", level === sh.initial);
				if (level !== sh.initial) dirty = true;
				visible += 1;
			});
			pendingRow.classList.toggle("u-hidden", !pending);
			if (pending) visible += 1;
			empty.classList.toggle("u-hidden", visible > 0);
			folderSelect.disabled = !!pending;
			picker.setDisabled(!!pending || !accounts.length);
			addRole.disabled = !!pending;
			addBtn.disabled = !!pending || !accounts.length;
			var text = "";
			if (pending) text = T.oneAtATime;
			else if (dirty) text = T.saveHint;
			setNote(note, text);
		}

		ui.appendChild(list);
		ui.appendChild(empty);
		ui.appendChild(addLabel);
		ui.appendChild(addRow);
		ui.appendChild(newFolderBox);
		ui.appendChild(error);
		ui.appendChild(note);
		ui.appendChild(live);
		keepEnter(ui);

		// A share already picked (the original form keeps none after a save, but be faithful)
		if (newAccount.value !== "") {
			var startFolder = newFolder.value || (create ? create.value.trim() : "");
			if (startFolder) {
				setPending(startFolder, addressOf(newAccount.value), newFolder.value === "", newLevel.value);
			}
		}
		refresh();

		return function commit() {
			var oldPlaceholder = create ? create.getAttribute("placeholder") : null;
			try {
				var heading = box.querySelector("p.form-label");
				box.insertBefore(ui, heading && heading.parentElement === box ? heading.nextSibling : marker.nextSibling);
				style();
				if (create) {
					// The new folder's name: the original field itself, so it posts as before
					create.setAttribute("placeholder", T.newFolderName);
					newFolderBox.appendChild(create);
					createRow.classList.add("u-hidden");
					if (create.value.trim() !== "" && !pending) {
						folderSelect.value = NEW;
						newFolderBox.classList.remove("u-hidden");
					}
				}
				shares.forEach(function (sh) {
					sh.origRow.classList.add("u-hidden");
				});
				newRow.classList.add("u-hidden");
				if (create) {
					// Enter in the folder name moves on to the person instead of saving the whole form
					create.addEventListener("keydown", function (e) {
						if (e.key === "Enter" && newFolderBox.contains(create)) {
							e.preventDefault();
							picker.input.focus();
						}
					});
					create.addEventListener("input", function () {
						if (newFolderBox.contains(create)) setError(error, "");
					});
				}
				// A folder and person picked but Add not clicked: save it too (half-typed text is left out)
				beforeSubmit(form, function () {
					if (pending || !folderSelect.value || picker.input.disabled) return;
					if (folderSelect.value === NEW && (!create || create.value.trim() === "")) return;
					if (picker.confirmed()) add();
				});
			} catch (e) {
				if (create && create.parentNode !== createRow) {
					createRow.appendChild(create);
					create.readOnly = false;
					if (oldPlaceholder !== null) create.setAttribute("placeholder", oldPlaceholder);
				}
				if (create) createRow.classList.remove("u-hidden");
				if (ui.parentNode) ui.parentNode.removeChild(ui);
				shares.forEach(function (sh) {
					sh.origRow.classList.remove("u-hidden");
				});
				newRow.classList.remove("u-hidden");
				throw e;
			}
		};
	}

	function init() {
		var form = document.querySelector('form[name="v_edit_mail_acc"]');
		if (!form) return;
		var styled = false;
		function style() {
			if (styled) return;
			styled = true;
			var node = el("style", null, CSS);
			node.setAttribute("data-hcp-share-picker", "");
			document.head.appendChild(node);
		}
		[enhanceSharedWith, enhanceFolders].forEach(function (enhance) {
			var commit = null;
			try {
				commit = enhance(form, style);
			} catch (e) {
				commit = null;
				if (window.console) console.warn("hcp-share-picker: original controls kept", e);
			}
			if (commit) {
				try {
					commit();
				} catch (e) {
					if (window.console) console.warn("hcp-share-picker: could not finish", e);
				}
			}
		});
	}

	try {
		if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
		else init();
	} catch (e) {
		/* never break other pages */
	}
})();
