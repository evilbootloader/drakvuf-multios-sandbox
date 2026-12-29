/* The names in a .7z, read in the browser: zip.js for the other format, and for
 * the same reason (the platform never opens a sample). 2026-12-26.
 *
 * A 7z keeps its list of files at its end, itself packed with LZMA, and
 * encrypted when whoever made it chose to hide the names. So this has the part
 * of an LZMA decoder that reads one, and the key derivation; the ciphers are
 * the browser's own. It decodes no file.
 *
 * `sandboxd/sevenzip.py` reads the same list on the analysis host and looks the
 * chosen name up again; `test_unpack.py` runs both over the same archives.
 */
var sandboxSevenZip = (function () {
    "use strict";

    /* sandboxd/sevenzip.py: MAX_HEADER, MAX_CODERS; unpack.py: MAX_FILES */
    var MAX_HEADER = 32 << 20, MAX_CODERS = 8, MAX_FILES = 5000;
    var TOO_MANY = "This 7z has more than " + MAX_FILES + " files, which is the most that can be unpacked.";
    var DAMAGED = "This 7z is damaged: its list of files cannot be read.";

    /* An error for the submitter. `password`: one is needed, or this one is wrong. */
    function problem(text, password) {
        var err = new Error(text);
        err.password = password || "";
        return err;
    }

    function crc32(bytes) {
        var crc = -1;
        for (var i = 0; i < bytes.length; i++) {
            crc ^= bytes[i];
            for (var k = 0; k < 8; k++) { crc = (crc >>> 1) ^ (0xEDB88320 & -(crc & 1)); }
        }
        return (crc ^ -1) >>> 0;
    }

    /* --- the list, front to back ------------------------------------------ */

    function Cursor(bytes) { this.bytes = bytes; this.at = 0; }
    Cursor.prototype = {
        take: function (n) {
            if (!(n >= 0) || this.at + n > this.bytes.length) { throw problem(DAMAGED); }
            this.at += n;
            return this.bytes.subarray(this.at - n, this.at);
        },
        byte: function () { return this.take(1)[0]; },
        u32: function () { var b = this.take(4); return (b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24) >>> 0; },
        /* The first byte's leading ones say how many bytes follow; its other
         * bits are the top of the value. Exact to 2^53, far past any size here. */
        number: function () {
            var first = this.byte(), value = 0, unit = 1;
            for (var mask = 0x80; mask; mask >>= 1, unit *= 256) {
                if (!(first & mask)) { return value + (first & (mask - 1)) * unit; }
                value += this.byte() * unit;
            }
            return value;
        },
        count: function (each) {
            var n = this.number();
            if (n > MAX_FILES * (each || 1)) { throw problem(TOO_MANY); }
            return n;
        },
        bits: function (n) {
            var data = this.take((n + 7) >> 3), out = [];
            for (var i = 0; i < n; i++) { out.push((data[i >> 3] & (0x80 >> (i & 7))) !== 0); }
            return out;
        },
        defined: function (n) { return this.byte() ? new Array(n).fill(true) : this.bits(n); },
        digests: function (n) {
            var self = this;
            return this.defined(n).map(function (there) { return there ? self.u32() : null; });
        },
        expect: function (value) { if (this.byte() !== value) { throw problem(DAMAGED); } }
    };

    function few(n) {
        if (!(n >= 1 && n <= MAX_CODERS)) { throw problem(DAMAGED); }
        return n;
    }

    /* The files compressed as one, and the chain of coders they went through */
    function folder(c) {
        var coders = [], total = 0, binds = [], packed = 1, i;
        for (var n = few(c.number()); n; n--) {
            var flags = c.byte(), coder = { method: Array.from(c.take(flags & 15)).join("."), inputs: 1, props: new Uint8Array(0) };
            if (flags & 0x10) {
                coder.inputs = few(c.number());
                if (c.number() !== 1) { throw problem(DAMAGED); }
            }
            if (flags & 0x20) { coder.props = c.take(c.number()); }
            total += coder.inputs;
            coders.push(coder);
        }
        for (i = 1; i < coders.length; i++) { binds.push([c.number(), c.number()]); }
        packed = total - binds.length;
        if (packed > 1) { for (i = 0; i < packed; i++) { c.number(); } }
        var read = binds.map(function (b) { return b[1]; });
        var main = coders.findIndex(function (_, k) { return read.indexOf(k) < 0; });
        if (packed < 1 || main < 0) { throw problem(DAMAGED); }
        return { coders: coders, binds: binds, packed: packed, main: main, sizes: [], crc: null,
                 encrypted: coders.some(function (k) { return k.method === "6.241.7.1"; }) };
    }

    function streams(c) {
        var packs = [], folders = [], files = [], kind = c.byte(), at, n, i;
        if (kind === 6) {
            at = 32 + c.number();
            n = c.count(MAX_CODERS);
            while ((kind = c.byte()) !== 0) {
                if (kind === 9) {
                    for (i = 0; i < n; i++) { packs.push([at, c.number()]); at += packs[i][1]; }
                } else if (kind === 10) { c.digests(n); } else { throw problem(DAMAGED); }
            }
            kind = c.byte();
        }
        if (kind === 7) {
            c.expect(11);
            n = c.count();
            c.expect(0);
            for (i = 0; i < n; i++) { folders.push(folder(c)); }
            c.expect(12);
            folders.forEach(function (f) { f.sizes = f.coders.map(function () { return c.number(); }); });
            if ((kind = c.byte()) === 10) {
                c.digests(n).forEach(function (crc, k) { folders[k].crc = crc; });
                kind = c.byte();
            }
            if (kind !== 0) { throw problem(DAMAGED); }
            kind = c.byte();
        }
        var counts = folders.map(function () { return 1; }), sizes = null;
        if (kind === 8) {
            kind = c.byte();
            if (kind === 13) {
                counts = folders.map(function () { return c.count(); });
                if (counts.reduce(function (a, b) { return a + b; }, 0) > MAX_FILES) { throw problem(TOO_MANY); }
                kind = c.byte();
            }
            sizes = folders.map(function (f, k) {
                var own = [], left = f.sizes[f.main];
                for (var j = 1; j < counts[k]; j++) {
                    if (kind !== 9) { throw problem(DAMAGED); }
                    own.push(c.number());
                    left -= own[j - 1];
                }
                if (left < 0) { throw problem(DAMAGED); }
                return counts[k] ? own.concat(left) : own;
            });
            if (kind === 9) { kind = c.byte(); }
            var unknown = folders.reduce(function (sum, f, k) { return sum + (counts[k] !== 1 || f.crc === null ? counts[k] : 0); }, 0);
            while (kind !== 0) {
                if (kind !== 10) { throw problem(DAMAGED); }
                c.digests(unknown);
                kind = c.byte();
            }
            kind = c.byte();
        }
        if (kind !== 0) { throw problem(DAMAGED); }
        folders.forEach(function (f, k) {
            (sizes ? sizes[k] : [f.sizes[f.main]]).forEach(function (size) { files.push({ size: size, encrypted: f.encrypted }); });
        });
        return { packs: packs, folders: folders, files: files };
    }

    function listed(c, contents) {
        var n = c.count(), names = null, folders = [], empty = [], emptyFile = [], kind, seen = {};
        while ((kind = c.number()) !== 0) {
            var body = new Cursor(c.take(c.number()));
            /* Each is there once. Two bytes ask for a pass over all files, so a
             * list of 32 MiB could ask for sixteen million of them. */
            if (kind >= 14 && kind <= 21) {
                if (seen[kind]) { throw problem(DAMAGED); }
                seen[kind] = true;
            }
            if (kind === 14) {
                empty = body.bits(n);
            } else if (kind === 15) {
                emptyFile = body.bits(empty.filter(Boolean).length);
            } else if (kind === 17) {
                body.expect(0);
                var text = body.take(body.bytes.length - 1), units = [];
                names = [];
                for (var i = 0; i + 1 < text.length; i += 2) {
                    var unit = text[i] | text[i + 1] << 8;
                    /* One at a time, so that a lone surrogate stays one, for the API to refuse */
                    if (unit) { units.push(String.fromCharCode(unit)); } else { names.push(units.join("")); units = []; }
                }
            } else if (kind === 21) {
                var there = body.defined(n);
                body.expect(0);
                folders = there.map(function (t) { return t && (body.u32() & 0x10) !== 0; });
            }
        }
        if (names === null ? n : names.length !== n) { throw problem(DAMAGED); }
        var next = 0, nextEmpty = 0, out = [];
        for (var k = 0; k < n; k++) {
            var isFolder = folders[k], content = { size: 0, encrypted: false };
            if (empty[k]) {
                isFolder = !emptyFile[nextEmpty++] || isFolder;
            } else if (!(content = contents[next++])) { throw problem(DAMAGED); }
            if (!isFolder) { out.push({ name: names[k].replace(/\\/g, "/"), size: content.size, encrypted: content.encrypted }); }
        }
        return out;
    }

    /* --- unpacking the list ----------------------------------------------- */

    /* LZMA as `LzmaSpec.cpp` of the LZMA SDK has it, for output of a known
     * size, which is then its own dictionary. */
    function lzma(data, props, size) {
        var d = props[0], lc = d % 9, lp = Math.floor(d / 9) % 5, pb = Math.floor(d / 45);
        if (props.length !== 5 || d >= 225) { throw problem(DAMAGED); }
        var out = new Uint8Array(size), pos = 0, at = 5, range = 0xFFFFFFFF, code = 0;
        for (var i = 1; i < 5; i++) { code = (code << 8 | data[i]) >>> 0; }

        function odds(n) { return new Uint16Array(n).fill(1024); }
        function bit(p, i) {
            var bound = (range >>> 11) * p[i], b;
            if (code < bound) { range = bound; p[i] += (2048 - p[i]) >> 5; b = 0; }
            else { range -= bound; code -= bound; p[i] -= p[i] >> 5; b = 1; }
            if (range < 0x1000000) { more(); }
            return b;
        }
        function more() {
            if (at >= data.length) { throw problem(DAMAGED); }
            range = (range << 8) >>> 0;
            code = (code << 8 | data[at++]) >>> 0;
        }
        function direct(n) {
            var v = 0;
            while (n--) {
                range >>>= 1;
                var b = code >= range ? 1 : 0;
                if (b) { code -= range; }
                v = v * 2 + b;
                if (range < 0x1000000) { more(); }
            }
            return v;
        }
        function tree(p, from, bits) {
            var m = 1;
            for (var i = 0; i < bits; i++) { m = m << 1 | bit(p, from + m); }
            return m - (1 << bits);
        }
        function reversed(p, from, bits) {
            var m = 1, v = 0;
            for (var i = 0; i < bits; i++) { var b = bit(p, from + m); m = m << 1 | b; v |= b << i; }
            return v;
        }
        function lengths() { return { choice: odds(2), low: odds(16 << 3), mid: odds(16 << 3), high: odds(256) }; }
        function length(l, posState) {
            if (!bit(l.choice, 0)) { return tree(l.low, posState << 3, 3); }
            if (!bit(l.choice, 1)) { return 8 + tree(l.mid, posState << 3, 3); }
            return 16 + tree(l.high, 0, 8);
        }

        var literals = odds(0x300 << (lc + lp)), isMatch = odds(12 << 4), isRep = odds(12), isRep0 = odds(12), isRep1 = odds(12),
            isRep2 = odds(12), isRep0Long = odds(12 << 4), slots = odds(4 << 6), special = odds(128), align = odds(16),
            len = lengths(), repLen = lengths(), rep = [0, 0, 0, 0], state = 0;
        while (pos < size) {
            var posState = pos & ((1 << pb) - 1), n;
            if (!bit(isMatch, (state << 4) + posState)) {
                var from = 0x300 * (((pos & ((1 << lp) - 1)) << lc) + ((pos ? out[pos - 1] : 0) >> (8 - lc))), symbol = 1;
                if (state >= 7) {
                    var match = out[pos - rep[0] - 1];
                    do {
                        var mb = match >> 7 & 1, b = bit(literals, from + ((1 + mb) << 8) + symbol);
                        match <<= 1;
                        symbol = symbol << 1 | b;
                        if (mb !== b) { break; }
                    } while (symbol < 0x100);
                }
                while (symbol < 0x100) { symbol = symbol << 1 | bit(literals, from + symbol); }
                out[pos++] = symbol;
                state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
                continue;
            }
            if (bit(isRep, state)) {
                if (!bit(isRep0, state)) {
                    if (!bit(isRep0Long, (state << 4) + posState)) {
                        state = state < 7 ? 9 : 11;
                        copy(1);
                        continue;
                    }
                } else {
                    var k = !bit(isRep1, state) ? 1 : !bit(isRep2, state) ? 2 : 3;
                    rep.unshift(rep.splice(k, 1)[0]);
                }
                n = length(repLen, posState);
                state = state < 7 ? 8 : 11;
            } else {
                n = length(len, posState);
                state = state < 7 ? 7 : 10;
                var slot = tree(slots, Math.min(n, 3) << 6, 6), distance = slot;
                if (slot >= 4) {
                    var extra = (slot >> 1) - 1;
                    distance = (2 | slot & 1) * Math.pow(2, extra);
                    distance += slot < 14 ? reversed(special, distance - slot, extra)
                                          : direct(extra - 4) * 16 + reversed(align, 0, 4);
                }
                if (distance === 0xFFFFFFFF) { break; }     // the end marker
                rep = [distance, rep[0], rep[1], rep[2]];
            }
            copy(n + 2);
        }
        if (pos !== size) { throw problem(DAMAGED); }
        return out;

        function copy(n) {
            if (rep[0] >= pos) { throw problem(DAMAGED); }
            for (; n && pos < size; n--, pos++) { out[pos] = out[pos - rep[0] - 1]; }
        }
    }

    /* AES-256-CBC with a key of 2^n rounds of SHA-256 over salt, password and a
     * counter: one long message, so the browser's hash takes it in one go. */
    async function decrypted(data, props, password) {
        var subtle = self.crypto && self.crypto.subtle;
        if (!subtle) { throw problem("The list of files in this 7z is encrypted, and a browser decrypts only on an https page."); }
        var c = new Cursor(props), first = c.byte(), second = first & 0xC0 ? c.byte() : 0;
        var salt = c.take((first >> 7) + (second >> 4)), iv = new Uint8Array(16), rounds = first & 0x3F;
        iv.set(c.take((first >> 6 & 1) + (second & 15)));
        var one = new Uint8Array(salt.length + 2 * password.length + 8), raw, i;
        one.set(salt);
        for (i = 0; i < password.length; i++) {
            one[salt.length + 2 * i] = password.charCodeAt(i);
            one[salt.length + 2 * i + 1] = password.charCodeAt(i) >> 8;
        }
        if (rounds === 0x3F) {
            raw = new Uint8Array(32);
            raw.set(one.subarray(0, Math.min(32, one.length - 8)));
        } else {
            if (one.length * Math.pow(2, rounds) > 0x20000000) { throw problem("The password of this 7z takes more work than the form can do."); }
            var all = new Uint8Array(one.length * Math.pow(2, rounds)), view = new DataView(all.buffer);
            for (i = 0; i < 1 << rounds; i++) {
                all.set(one, i * one.length);
                view.setUint32((i + 1) * one.length - 8, i, true);
            }
            raw = await subtle.digest("SHA-256", all);
        }
        if (!data.length || data.length % 16) { throw problem(DAMAGED); }
        var key = await subtle.importKey("raw", raw, "AES-CBC", false, ["encrypt", "decrypt"]);
        /* The browser wants padding at the end and a 7z has none, so a block of
         * it is made that fits after the last one */
        var pad = await subtle.encrypt({ name: "AES-CBC", iv: data.slice(-16) }, key, new Uint8Array(0));
        var whole = new Uint8Array(data.length + 16);
        whole.set(data);
        whole.set(new Uint8Array(pad), data.length);
        return new Uint8Array(await subtle.decrypt({ name: "AES-CBC", iv: iv }, key, whole));
    }

    async function unpacked(s, bytes, password) {
        var f = s.folders[0];
        /* 7-Zip packs its list with LZMA, with AES over it, or either */
        if (s.folders.length !== 1 || f.packed !== 1 || !s.packs.length) { throw problem(DAMAGED); }
        if (f.encrypted && !password) {
            throw problem("The list of files in this 7z is encrypted. Type its password to see it.", "needed");
        }
        async function output(n, depth) {
            var coder = f.coders[n], from = f.binds.find(function (b) { return b[0] === n; }), size = f.sizes[n];
            if (coder.inputs !== 1 || depth > MAX_CODERS || size > MAX_HEADER) { throw problem(DAMAGED); }
            var data = from ? await output(from[1], depth + 1) : await bytes(s.packs[0][0], s.packs[0][1]);
            if (coder.method === "0") { return data.subarray(0, size); }
            if (coder.method === "3.1.1") { return lzma(data, coder.props, size); }
            if (coder.method === "6.241.7.1") { return (await decrypted(data, coder.props, password)).subarray(0, size); }
            throw problem("The list of files in this 7z is packed in a way the form cannot read.");
        }
        var list;
        try {
            list = await output(f.main, 0);
            if (f.crc !== null && crc32(list) !== f.crc) { throw problem(DAMAGED); }
        } catch (err) {
            /* Nothing in the format tells a wrong password from damage */
            throw f.encrypted && err.message === DAMAGED ? problem("Wrong password, or this 7z is damaged.", "wrong") : err;
        }
        return list;
    }

    /* Whether `file` begins as a 7z. The analysis host goes by this and not by
     * the name, and a file can be a 7z in front and a ZIP at its end. */
    async function begins(file) {
        var head = new Uint8Array(await file.slice(0, 6).arrayBuffer());
        return [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C].every(function (b, i) { return head[i] === b; });
    }

    /* [{name, size, encrypted}], as sandboxZip.list. An error's `password` is
     * "needed" or "wrong" when the list is encrypted. */
    async function list(file, password) {
        async function bytes(at, size) {
            if (size > MAX_HEADER || at + size > file.size) { throw problem("This 7z is damaged or cut short: its list of files is not where it says."); }
            return new Uint8Array(await file.slice(at, at + size).arrayBuffer());
        }
        var head = new Cursor(await bytes(0, Math.min(32, file.size)));
        if (file.size < 32 || !await begins(file)) {
            throw problem("This is not a 7z, or it is cut short.");
        }
        head.at = 12;
        var offset = head.u32() + head.u32() * 4294967296, size = head.u32() + head.u32() * 4294967296, crc = head.u32();
        var files = [];
        if (size) {
            var data = await bytes(32 + offset, size);
            if (crc32(data) !== crc) { throw problem(DAMAGED); }
            var c = new Cursor(data), kind = c.byte();
            for (var i = 0; i < 2 && kind === 0x17; i++) {
                c = new Cursor(await unpacked(streams(c), bytes, password || ""));
                kind = c.byte();
            }
            if (kind !== 1) { throw problem(DAMAGED); }
            kind = c.byte();
            if (kind === 2) {
                while (c.number()) { c.take(c.number()); }
                kind = c.byte();
            }
            var contents = [];
            if (kind === 4) { contents = streams(c).files; kind = c.byte(); }
            if (kind === 5) { files = listed(c, contents); }
        }
        if (!files.length) { throw problem("This 7z has no files in it."); }
        return files;
    }

    return { list: list, begins: begins };
}());
