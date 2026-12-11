/* QR codes drawn in the page itself, so a link is never sent anywhere to be drawn.
   Byte mode, error correction level M, versions 1 to 25 (up to 997 bytes). */
(function (root) {
	"use strict";

	// Per version: error words per block, then pairs of (blocks, data words in each).
	const BLOCKS = [null, [10, 1, 16], [16, 1, 28], [26, 1, 44], [18, 2, 32], [24, 2, 43], [16, 4, 27], [18, 4, 31], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37], [26, 4, 43, 1, 44],
		[30, 1, 50, 4, 51], [22, 6, 36, 2, 37], [22, 8, 37, 1, 38], [24, 4, 40, 5, 41], [24, 5, 41, 5, 42], [28, 7, 45, 3, 46], [28, 10, 46, 1, 47],
		[26, 9, 43, 4, 44], [26, 3, 44, 11, 45], [26, 3, 41, 13, 42], [26, 17, 42], [28, 17, 46], [28, 4, 47, 14, 48], [28, 6, 45, 14, 46], [28, 8, 47, 13, 48]];
	const TOP = BLOCKS.length - 1;
	// Per version: where the small alignment squares are centred.
	const ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
		[6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66], [6, 26, 48, 70], [6, 26, 50, 74], [6, 30, 54, 78], [6, 30, 56, 82], [6, 30, 58, 86], [6, 34, 62, 90],
		[6, 28, 50, 72, 94], [6, 26, 50, 74, 98], [6, 30, 54, 78, 102], [6, 28, 54, 80, 106], [6, 32, 58, 84, 110]];

	const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
	for (let i = 0, x = 1; i < 255; i++) {
		EXP[i] = x;
		LOG[x] = i;
		x <<= 1;
		if (x & 256) x ^= 0x11d;
	}
	for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
	const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);

	function errorWords(data, n) {
		let gen = [1];
		for (let i = 0; i < n; i++) {
			const next = new Array(gen.length + 1).fill(0);
			for (let j = 0; j < gen.length; j++) {
				next[j] ^= gen[j];
				next[j + 1] ^= mul(gen[j], EXP[i]);
			}
			gen = next;
		}
		const rem = new Array(n).fill(0);
		for (const b of data) {
			const f = b ^ rem.shift();
			rem.push(0);
			for (let j = 0; j < n; j++) rem[j] ^= mul(gen[j + 1], f);
		}
		return rem;
	}

	const dataWords = (v) => {
		const b = BLOCKS[v];
		let n = 0;
		for (let i = 1; i < b.length; i += 2) n += b[i] * b[i + 1];
		return n;
	};

	// The text as the final run of code words: data blocks, then error blocks, interleaved.
	function codeWords(bytes, v) {
		const bits = [];
		const put = (value, len) => { for (let i = len - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
		put(4, 4);
		put(bytes.length, v < 10 ? 8 : 16);
		for (const b of bytes) put(b, 8);
		const cap = dataWords(v) * 8;
		put(0, Math.min(4, cap - bits.length));
		while (bits.length % 8) bits.push(0);
		for (let pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) put(pad, 8);
		const words = [];
		for (let i = 0; i < bits.length; i += 8) words.push(parseInt(bits.slice(i, i + 8).join(""), 2));

		const spec = BLOCKS[v], data = [], error = [];
		for (let i = 1, at = 0; i < spec.length; i += 2) {
			for (let k = 0; k < spec[i]; k++) {
				const block = words.slice(at, at + spec[i + 1]);
				at += spec[i + 1];
				data.push(block);
				error.push(errorWords(block, spec[0]));
			}
		}
		const out = [];
		const longest = Math.max(...data.map((b) => b.length));
		for (let i = 0; i < longest; i++) for (const b of data) if (i < b.length) out.push(b[i]);
		for (let i = 0; i < spec[0]; i++) for (const b of error) out.push(b[i]);
		return out;
	}

	const MASKS = [
		(x, y) => (x + y) % 2 === 0,
		(x, y) => y % 2 === 0,
		(x) => x % 3 === 0,
		(x, y) => (x + y) % 3 === 0,
		(x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
		(x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
		(x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
		(x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
	];

	// How hard a pattern is to read: lower is better.
	function penalty(m, size) {
		let score = 0, dark = 0;
		const lines = [];
		for (let y = 0; y < size; y++) lines.push(m[y]);
		for (let x = 0; x < size; x++) lines.push(m.map((row) => row[x]));
		for (const line of lines) {
			for (let i = 0, run = 1; i < size; i++) {
				if (i + 1 < size && line[i + 1] === line[i]) run++;
				else {
					if (run >= 5) score += run - 2;
					run = 1;
				}
			}
			const s = line.join("");
			for (const look of ["10111010000", "00001011101"]) {
				for (let at = s.indexOf(look); at !== -1; at = s.indexOf(look, at + 1)) score += 40;
			}
		}
		for (let y = 0; y < size; y++) {
			for (let x = 0; x < size; x++) {
				if (m[y][x]) dark++;
				if (x + 1 < size && y + 1 < size && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) score += 3;
			}
		}
		return score + Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5) * 10;
	}

	// The finished grid for a text: { size, rows } with rows[y][x] 1 for dark. null when it is too long.
	function matrix(text, forceMask) {
		const bytes = Array.from(new TextEncoder().encode(String(text)));
		let v = 1;
		while (v <= TOP && 4 + (v < 10 ? 8 : 16) + bytes.length * 8 > dataWords(v) * 8) v++;
		if (v > TOP) return null;
		const size = 17 + 4 * v;
		const m = [], fixed = [];
		for (let y = 0; y < size; y++) {
			m.push(new Array(size).fill(0));
			fixed.push(new Array(size).fill(false));
		}
		const set = (x, y, dark) => {
			m[y][x] = dark ? 1 : 0;
			fixed[y][x] = true;
		};

		for (const [cx, cy] of [[0, 0], [size - 7, 0], [0, size - 7]]) {
			for (let dy = -1; dy <= 7; dy++) {
				for (let dx = -1; dx <= 7; dx++) {
					const x = cx + dx, y = cy + dy;
					if (x < 0 || y < 0 || x >= size || y >= size) continue;
					const inside = dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6;
					set(x, y, inside && (dx === 0 || dx === 6 || dy === 0 || dy === 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4)));
				}
			}
		}
		for (let i = 8; i < size - 8; i++) {
			set(i, 6, i % 2 === 0);
			set(6, i, i % 2 === 0);
		}
		for (const cy of ALIGN[v]) {
			for (const cx of ALIGN[v]) {
				if ((cx === 6 && cy === 6) || (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6)) continue;
				for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
			}
		}
		// Room for the format bits, filled in once the mask is chosen.
		for (let i = 0; i < 9; i++) {
			if (!fixed[8][i]) set(i, 8, false);
			if (!fixed[i][8]) set(8, i, false);
		}
		for (let i = 0; i < 8; i++) {
			set(size - 1 - i, 8, false);
			set(8, size - 1 - i, false);
		}
		set(8, size - 8, true);
		if (v >= 7) {
			let rem = v;
			for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
			const bits = (v << 12) | rem;
			for (let i = 0; i < 18; i++) {
				const a = size - 11 + (i % 3), b = Math.floor(i / 3), dark = (bits >>> i) & 1;
				set(a, b, dark);
				set(b, a, dark);
			}
		}

		const words = codeWords(bytes, v);
		let at = 0;
		for (let right = size - 1; right >= 1; right -= 2) {
			if (right === 6) right = 5;
			for (let step = 0; step < size; step++) {
				for (let j = 0; j < 2; j++) {
					const x = right - j, y = ((right + 1) & 2) === 0 ? size - 1 - step : step;
					if (fixed[y][x]) continue;
					if (at < words.length * 8) m[y][x] = (words[at >>> 3] >>> (7 - (at & 7))) & 1;
					at++;
				}
			}
		}

		const finish = (mask) => {
			const out = m.map((row) => row.slice());
			for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fixed[y][x] && MASKS[mask](x, y)) out[y][x] ^= 1;
			let rem = mask;
			for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
			const bits = ((mask << 10) | rem) ^ 0x5412;
			const bit = (i) => (bits >>> i) & 1;
			for (let i = 0; i <= 5; i++) out[i][8] = bit(i);
			out[7][8] = bit(6);
			out[8][8] = bit(7);
			out[8][7] = bit(8);
			for (let i = 9; i < 15; i++) out[8][14 - i] = bit(i);
			for (let i = 0; i < 8; i++) out[8][size - 1 - i] = bit(i);
			for (let i = 8; i < 15; i++) out[size - 15 + i][8] = bit(i);
			return out;
		};
		let best = null, bestScore = Infinity, bestMask = 0;
		for (let mask = 0; mask < 8; mask++) {
			if (forceMask !== undefined && mask !== forceMask) continue;
			const out = finish(mask), score = penalty(out, size);
			if (score < bestScore) {
				best = out;
				bestScore = score;
				bestMask = mask;
			}
		}
		return { size, rows: best, version: v, mask: bestMask };
	}

	// The grid as an SVG picture: always dark on white, with the blank border a reader needs.
	function svg(text, label) {
		const q = matrix(text);
		if (!q) return "";
		const edge = 4, full = q.size + edge * 2;
		let path = "";
		for (let y = 0; y < q.size; y++) {
			for (let x = 0; x < q.size; x++) {
				if (!q.rows[y][x]) continue;
				let run = 1;
				while (x + run < q.size && q.rows[y][x + run]) run++;
				path += `M${x + edge} ${y + edge}h${run}v1h-${run}z`;
				x += run;
			}
		}
		const name = String(label || "QR code").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${full} ${full}" role="img" aria-label="${name}" shape-rendering="crispEdges"><rect width="${full}" height="${full}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
	}

	root.hcpQR = { matrix, svg };
})(typeof window !== "undefined" ? window : globalThis);
