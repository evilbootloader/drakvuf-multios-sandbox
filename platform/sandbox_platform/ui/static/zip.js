/* The names in a ZIP, read in the browser: what the submit form offers as the
 * file to start. 2026-12-26.
 *
 * Here and not on the server, because the platform never opens a sample: it
 * holds every credential. The browser has the file already. Only the ZIP's
 * directory is read, from the end of the file, so a gigabyte is as quick as a
 * kilobyte. The directory is not encrypted, so no password is needed for it.
 *
 * A name is decoded by the same rule as in `sandboxd/unpack.py`
 * (`member_name`), which looks the chosen one up again: UTF-8 where the entry
 * says so, else code page 437, unless Info-ZIP's Unicode field (0x7075) has a
 * name for these very bytes. What a name may be is the API's to say.
 *
 * Whoever made the ZIP must not be able to have one file listed here and
 * another found there under its name. So what the two could read differently is
 * an error in both: two such fields for one file, a ZIP64 list of files (which
 * is not read here), and a file that begins as a 7z.
 */
var sandboxZip = (function () {
    "use strict";

    var CP437 = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐" +
                "└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0";
    /* sandboxd/unpack.py, MAX_FILES. The host refuses a ZIP with more. */
    var MAX_FILES = 5000;

    function crc32(bytes) {
        var crc = -1;
        for (var i = 0; i < bytes.length; i++) {
            crc ^= bytes[i];
            for (var k = 0; k < 8; k++) { crc = (crc >>> 1) ^ (0xEDB88320 & -(crc & 1)); }
        }
        return (crc ^ -1) >>> 0;
    }

    function decoded(raw, extra, utf8) {
        var crc = null, name = null;
        for (var at = 0; at + 4 <= extra.length;) {
            var tag = extra[at] | extra[at + 1] << 8, size = extra[at + 2] | extra[at + 3] << 8;
            var body = extra.subarray(at + 4, at + 4 + size);
            if (tag === 0x7075 && body.length > 5 && body[0] === 1) {
                /* Once: there is room for thousands of these fields beside a name of 64 KiB */
                if (crc === null) { crc = crc32(raw); }
                if (((body[1] | body[2] << 8 | body[3] << 16 | body[4] << 24) >>> 0) === crc) {
                    if (name !== null) { throw new Error("This ZIP has two names for one of its files."); }
                    name = new TextDecoder("utf-8", { ignoreBOM: true }).decode(body.subarray(5));
                }
            }
            at += 4 + size;
        }
        if (name !== null) { return name; }
        if (utf8) { return new TextDecoder("utf-8", { ignoreBOM: true }).decode(raw); }
        return Array.from(raw, function (b) { return b < 128 ? String.fromCharCode(b) : CP437[b - 128]; }).join("");
    }

    /* [{name, size, encrypted}] of the files in `file`, a File or Blob, in the
     * ZIP's own order and without its folders. Throws, with a sentence for the
     * submitter, when it cannot be listed. */
    async function list(file) {
        async function bytes(from, to) { return new Uint8Array(await file.slice(from, to).arrayBuffer()); }

        if (String.fromCharCode.apply(null, await bytes(0, 6)) === "7z\u00bc\u00af'\u001c") {
            throw new Error("This is a 7z, whatever its name says.");
        }
        /* The directory's own record is last, before a comment of up to 64 KiB.
         * Twenty bytes more, for what may stand before it */
        var from = Math.max(0, file.size - 65577), tail = await bytes(from, file.size), end = tail.length - 22;
        while (end >= 0 && !(tail[end] === 0x50 && tail[end + 1] === 0x4B && tail[end + 2] === 5 && tail[end + 3] === 6)) { end--; }
        if (end < 0) { throw new Error("This is not a ZIP, or it is cut short."); }
        var view = new DataView(tail.buffer), length = view.getUint32(end + 12, true);
        if (length === 0xFFFFFFFF || view.getUint16(end + 10, true) === 0xFFFF) {
            throw new Error("This ZIP has too many files to run from it.");
        }
        if (end >= 20 && view.getUint32(end - 20, true) === 0x07064B50) {
            throw new Error("This ZIP is in the ZIP64 format, whose list of files the form cannot read.");
        }
        /* Counted back from the record, as `zipfile` does: a ZIP may have
         * something in front of it */
        var stop = from + end;
        if (length > stop) { throw new Error("This ZIP is damaged: its list of files is not where it says."); }
        var dir = await bytes(stop - length, stop), files = [];
        view = new DataView(dir.buffer);
        for (var at = 0, seen = 0; at < dir.length; seen++) {
            if (at + 46 > dir.length || view.getUint32(at, true) !== 0x02014B50) {
                throw new Error("This ZIP is damaged: its list of files cannot be read.");
            }
            if (seen === MAX_FILES) { throw new Error("This ZIP has more than " + MAX_FILES + " files, which is the most that can be unpacked."); }
            var flags = view.getUint16(at + 8, true), n = view.getUint16(at + 28, true),
                m = view.getUint16(at + 30, true), rest = at + 46 + n;
            var name = decoded(dir.subarray(at + 46, rest), dir.subarray(rest, rest + m), flags & 0x800).replace(/\\/g, "/");
            if (!name.endsWith("/")) {
                files.push({ name: name, size: view.getUint32(at + 24, true), encrypted: (flags & 1) === 1 });
            }
            at = rest + m + view.getUint16(at + 32, true);
        }
        if (!files.length) { throw new Error("This ZIP has no files in it."); }
        return files;
    }

    return { list: list };
}());
