"""Reading a .7z, for `sandboxd/unpack.py`: its list of files and their content.

**In Python and not with Dom0's `7z`**, for the reason `unpack.py` gives: the
archive is hostile, this runs as root, and nothing here can be made to write
past a buffer. `py7zr` was not the answer either: it brings nine packages and
does not read BCJ2, which 7-Zip uses for programs at its highest setting.

The heavy work is the standard library's. What `lzma` does not do is here: the
container, the key from a password, and BCJ2. Read: LZMA, LZMA2, Deflate, BZip2
and stored, the branch filters (x86 `BCJ`, ARM, ARMT, PPC, SPARC, IA64), Delta,
BCJ2, AES-256 on the content and on the list of files. Not read, and said so:
PPMd, Deflate64, Zstandard, the ARM64 and RISC-V filters, and archives in
volumes.

The format is `DOC/7zFormat.txt` and `DOC/Methods.txt` of the LZMA SDK. The
submit form has the part that lists the files again (`ui/static/sevenzip.js`),
because a file is chosen there by its name; one test holds the two together.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import re
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import chain

MAGIC = b"7z\xbc\xaf\x27\x1c"
CHUNK = 1 << 20
#: Bytes of the list of files, packed or not: 5,000 names of the most a path may
#: have here, in UTF-16, are 5 MB
MAX_HEADER = 32 << 20
#: Rounds of the key derivation as a power of two. 7-Zip writes 19 and reads up to
#: 24, which takes ten seconds here.
MAX_ROUNDS = 24
MAX_CODERS = 8
_LINK, _REPARSE_POINT, _DIRECTORY = 0o120000, 0x400, 0x10

_COPY, _LZMA, _LZMA2, _DELTA = b"\x00", b"\x03\x01\x01", b"\x21", b"\x03"
_DEFLATE, _BZIP2, _BCJ2, _AES = b"\x04\x01\x08", b"\x04\x02\x02", b"\x03\x03\x01\x1b", b"\x06\xf1\x07\x01"
_BRANCH = {b"\x03\x03\x01\x03": lzma.FILTER_X86, b"\x04": lzma.FILTER_X86,
           b"\x03\x03\x02\x05": lzma.FILTER_POWERPC, b"\x05": lzma.FILTER_POWERPC,
           b"\x03\x03\x04\x01": lzma.FILTER_IA64, b"\x06": lzma.FILTER_IA64,
           b"\x03\x03\x05\x01": lzma.FILTER_ARM, b"\x07": lzma.FILTER_ARM,
           b"\x03\x03\x07\x01": lzma.FILTER_ARMTHUMB, b"\x08": lzma.FILTER_ARMTHUMB,
           b"\x03\x03\x08\x05": lzma.FILTER_SPARC, b"\x09": lzma.FILTER_SPARC}
_UNREAD = {b"\x03\x04\x01": "PPMd", b"\x04\x01\x09": "Deflate64", b"\x04\xf7\x11\x01": "Zstandard",
           b"\x0a": "the ARM64 filter", b"\x0b": "the RISC-V filter"}


class Refused(ValueError):
    """The archive cannot be run as asked. The text is for the submitter."""


class Damaged(Exception):
    """What was read is not what the format has there."""


@dataclass(frozen=True)
class File:
    name: str
    size: int
    is_dir: bool
    is_link: bool
    mtime: int | None
    crc: int | None
    folder: int | None          # None: it has no content
    #: Its content is encrypted
    encrypted: bool


@dataclass
class _Coder:
    method: bytes
    props: bytes
    inputs: int


@dataclass
class _Folder:
    """7-Zip's word for what is compressed as one: a chain of coders over one
    or more packed streams, and the content of one or more files after another."""
    coders: list[_Coder]
    binds: dict[int, int]       # input stream -> the coder whose output it is
    packed: list[int]           # input streams that are packed streams, in their order
    first_pack: int = 0
    sizes: list[int] | None = None      # of each coder's output
    crc: int | None = None

    @property
    def main(self) -> int:
        """The coder nothing reads from: its output is the content."""
        return next(n for n in range(len(self.coders)) if n not in self.binds.values())

    @property
    def size(self) -> int:
        return self.sizes[self.main]

    @property
    def encrypted(self) -> bool:
        return any(c.method == _AES for c in self.coders)


@dataclass
class _Streams:
    packs: list[tuple[int, int]]        # (offset in the file, bytes)
    folders: list[_Folder]
    files: list[tuple[int, int, int | None]]    # (folder, bytes, CRC) of each file with content


class _Cursor:
    """The header's bytes, read from the front. Damaged past their end."""

    def __init__(self, data: bytes, max_items: int) -> None:
        self._data, self._at, self._max = data, 0, max_items

    def take(self, n: int) -> bytes:
        if n < 0 or self._at + n > len(self._data):
            raise Damaged("its list of files ends early")
        self._at += n
        return self._data[self._at - n:self._at]

    def byte(self) -> int:
        return self.take(1)[0]

    def number(self) -> int:
        """7-Zip's variable-length number: the first byte's leading ones say how
        many bytes follow, its other bits are the top of the value."""
        first, value, mask = self.byte(), 0, 0x80
        for n in range(8):
            if not first & mask:
                return value | (first & (mask - 1)) << (8 * n)
            value |= self.byte() << (8 * n)
            mask >>= 1
        return value

    def count(self, each: int = 1) -> int:
        n = self.number()
        if n > self._max * each:
            raise Refused(f"the 7z has more than {self._max} entries")
        return n

    def bits(self, n: int) -> list[bool]:
        data = self.take((n + 7) // 8)
        return [bool(data[i // 8] & 0x80 >> i % 8) for i in range(n)]

    def defined(self, n: int) -> list[bool]:
        return [True] * n if self.byte() else self.bits(n)

    def digests(self, n: int) -> list[int | None]:
        return [struct.unpack("<L", self.take(4))[0] if there else None for there in self.defined(n)]

    def expect(self, value: int) -> None:
        if self.byte() != value:
            raise Damaged("its list of files is not as the format has it")


# --- the list of files -------------------------------------------------------

def _folder(c: _Cursor) -> _Folder:
    coders = []
    for _ in range(_few(c.number())):
        flags = c.byte()
        method, inputs = c.take(flags & 0x0F), 1
        if flags & 0x10:
            inputs, outputs = _few(c.number()), c.number()
            if outputs != 1:
                raise Refused("the 7z is packed in a way 7-Zip has not written since 2003")
        coders.append(_Coder(method, c.take(c.number()) if flags & 0x20 else b"", inputs))
    total = sum(x.inputs for x in coders)
    binds = {}
    for _ in range(len(coders) - 1):
        into, out = c.number(), c.number()
        if into >= total or out >= len(coders) or into in binds or out in binds.values():
            raise Damaged("its streams are joined in a way that cannot be")
        binds[into] = out
    free = [n for n in range(total) if n not in binds]
    packed = free if len(free) == 1 else [c.number() for _ in free]
    if sorted(packed) != free:
        raise Damaged("its streams are joined in a way that cannot be")
    return _Folder(coders, binds, packed)


def _few(n: int) -> int:
    if not 1 <= n <= MAX_CODERS:
        raise Damaged("its streams are joined in a way that cannot be")
    return n


def _streams(c: _Cursor) -> _Streams:
    packs, folders, sizes, digests = [], [], None, []
    kind = c.byte()
    if kind == 0x06:
        at, n = 32 + c.number(), c.count(MAX_CODERS)      # BCJ2 makes four of a file
        while (kind := c.byte()) != 0:
            if kind == 0x09:
                for _ in range(n):
                    packs.append((at, c.number()))
                    at += packs[-1][1]
            elif kind == 0x0A:
                c.digests(n)
            else:
                raise Damaged("its list of files is not as the format has it")
        kind = c.byte()
    if kind == 0x07:
        c.expect(0x0B)
        n = c.count()
        c.expect(0)                     # the folders follow, and are not elsewhere
        folders = [_folder(c) for _ in range(n)]
        c.expect(0x0C)
        first = 0
        for f in folders:
            f.sizes = [c.number() for _ in f.coders]
            f.first_pack = first
            first += len(f.packed)
        if first > len(packs):
            raise Damaged("it has fewer packed streams than it says")
        if (kind := c.byte()) == 0x0A:
            for f, crc in zip(folders, c.digests(n)):
                f.crc = crc
            kind = c.byte()
        if kind != 0:
            raise Damaged("its list of files is not as the format has it")
        kind = c.byte()
    counts = [1] * len(folders)
    if kind == 0x08:
        kind = c.byte()
        if kind == 0x0D:
            counts = [c.count() for _ in folders]
            if sum(counts) > c._max:
                raise Refused(f"the 7z has more than {c._max} entries")
            kind = c.byte()
        sizes = []
        for f, n in zip(folders, counts):
            if n:
                own = [c.number() for _ in range(n - 1)] if kind == 0x09 else []
                if len(own) != n - 1 or sum(own) > f.size:
                    raise Damaged("the sizes of its files do not add up")
                sizes.append([*own, f.size - sum(own)])
            else:
                sizes.append([])
        if kind == 0x09:
            kind = c.byte()
        # Only what the folder's own CRC does not say already
        unknown = sum(n for f, n in zip(folders, counts) if n != 1 or f.crc is None)
        while kind != 0:
            if kind != 0x0A:
                raise Damaged("its list of files is not as the format has it")
            digests = c.digests(unknown)
            kind = c.byte()
        kind = c.byte()
    if kind != 0:
        raise Damaged("its list of files is not as the format has it")
    files, given = [], iter(digests)
    for i, (f, n) in enumerate(zip(folders, counts)):
        for size in sizes[i] if sizes is not None else [f.size]:
            files.append((i, size, f.crc if n == 1 and f.crc is not None else next(given, None)))
    return _Streams(packs, folders, files)


def _files(c: _Cursor, streams: _Streams) -> list[File]:
    n = c.count()
    names, attributes, times = [""] * n, [0] * n, [None] * n
    empty, empty_file, seen = [False] * n, [], set()
    while (kind := c.number()) != 0:
        body = _Cursor(c.take(c.number()), c._max)
        # Each is there once. Only the padding (0x19) and what is unknown here repeat.
        if 0x0E <= kind <= 0x15:
            if kind in seen:
                raise Damaged("its list of files has one property twice")
            seen.add(kind)
        if kind == 0x0E:
            empty = body.bits(n)
        elif kind == 0x0F:
            empty_file = body.bits(sum(empty))
        elif kind == 0x11:
            body.expect(0)
            text = body.take(len(body._data) - 1)
            # A lone surrogate is kept, for `archive_path` to refuse
            names = text.decode("utf-16-le", "surrogatepass").split("\0")[:-1]
            if len(names) != n:
                raise Damaged("it has not as many names as files")
        elif kind in (0x14, 0x15):
            there = body.defined(n)
            body.expect(0)
            values = [struct.unpack(*(("<Q", body.take(8)) if kind == 0x14 else ("<L", body.take(4))))[0] if t else None
                      for t in there]
            if kind == 0x14:            # 100 ns since 1601
                times = [v if v is None else v // 10_000_000 - 11_644_473_600 for v in values]
            else:
                attributes = [v or 0 for v in values]
    with_content, no_content, out = iter(streams.files), iter(empty_file), []
    for i in range(n):
        folder = crc = None
        size, is_dir = 0, bool(attributes[i] & _DIRECTORY)
        if empty[i]:
            a_file = next(no_content, False)
            is_dir = is_dir or not a_file
        else:
            try:
                folder, size, crc = next(with_content)
            except StopIteration:
                raise Damaged("it has more files than content") from None
        mode = attributes[i] >> 16 if attributes[i] & 0x8000 else 0
        out.append(File(name=names[i].replace("\\", "/"), size=size, is_dir=is_dir,
                        is_link=mode & 0o170000 == _LINK or bool(attributes[i] & _REPARSE_POINT),
                        mtime=times[i], crc=crc, folder=folder,
                        encrypted=folder is not None and streams.folders[folder].encrypted))
    return out


class SevenZip:
    """An open .7z: `files`, and what is in them. Refused when it cannot be
    read, or its list of files is encrypted and the password does not fit."""

    def __init__(self, fh, password: str, max_files: int) -> None:
        self._fh, self._password, self._keys = fh, password, {}
        try:
            self.files = self._read(max_files)
        except (Damaged, struct.error, UnicodeDecodeError) as exc:
            raise Refused(f"the 7z is damaged: {exc}") from None

    def _read(self, max_files: int) -> list[File]:
        self._end = self._fh.seek(0, io.SEEK_END)
        self._fh.seek(0)
        head = self._fh.read(32)
        if len(head) < 32 or head[:6] != MAGIC:
            raise Damaged("it does not begin as one")
        offset, size, crc = struct.unpack_from("<QQL", head, 12)
        if zlib.crc32(head[12:]) != struct.unpack_from("<L", head, 8)[0]:
            raise Damaged("its first bytes were changed")
        self._streams = _Streams([], [], [])
        if not size:
            return []
        data = self._stored(32 + offset, size)
        if zlib.crc32(data) != crc:
            raise Damaged("its list of files was changed")
        c = _Cursor(data, max_files)
        # The list is itself packed, and encrypted when the names are to be
        # hidden. Twice, because nothing says it cannot be.
        for _ in range(2):
            if (kind := c.byte()) != 0x17:
                break
            streams = _streams(c)
            if len(streams.folders) != 1:
                raise Damaged("its list of files is not as the format has it")
            c = _Cursor(self._header(streams), max_files)
        if kind != 0x01:
            raise Damaged("its list of files is not as the format has it")
        kind = c.byte()
        if kind == 0x02:
            while c.number():
                c.take(c.number())
            kind = c.byte()
        if kind == 0x04:
            self._streams = _streams(c)
            kind = c.byte()
        files = _files(c, self._streams) if kind == 0x05 else []
        return files

    def _stored(self, at: int, size: int) -> bytes:
        if size > MAX_HEADER:
            raise Refused("the list of files in the 7z is too large to be one")
        if at + size > self._end:
            raise Damaged("it is cut short")
        self._fh.seek(at)
        return self._fh.read(size)

    def _header(self, streams: _Streams) -> bytes:
        folder = streams.folders[0]
        if folder.size > MAX_HEADER:
            raise Refused("the list of files in the 7z is too large to be one")
        if folder.encrypted and not self._password:
            raise Refused("the list of files in the 7z is encrypted and no password was given")
        try:
            data = b"".join(self._decoded(streams, folder))
            if len(data) != folder.size or folder.crc is not None and zlib.crc32(data) != folder.crc:
                raise Damaged("its list of files was changed")
        except (Damaged, lzma.LZMAError, zlib.error, OSError, EOFError, ValueError) as exc:
            if isinstance(exc, Refused):
                raise
            raise Refused("wrong password for the 7z, or it is damaged" if folder.encrypted
                          else f"the 7z is damaged: {exc}") from None
        return data

    # --- content -------------------------------------------------------------

    def contents(self, wanted: list[File]) -> Iterator[tuple[File, Iterator[bytes]]]:
        """Each of `wanted` with its content, in the archive's order and not
        the list's: files are compressed after one another, so they can only be
        had that way. Each content must be read to its end before the next."""
        for f in wanted:
            if f.folder is None:
                yield f, iter(())
        chosen = {id(f) for f in wanted}
        by_folder: dict[int, list[File]] = {}
        for f in self.files:
            if f.folder is not None:
                by_folder.setdefault(f.folder, []).append(f)
        for n, files in by_folder.items():
            while files and id(files[-1]) not in chosen:
                files.pop()             # nothing wanted comes after these
            if not files:
                continue
            folder = self._streams.folders[n]
            if folder.encrypted and not self._password:
                name = next(f.name for f in files if id(f) in chosen)
                raise Refused(f"{name!r} is encrypted and no password was given")
            pieces = _Pieces(self._decoded(self._streams, folder))
            for f in files:
                content = self._checked(f, pieces)
                if id(f) in chosen:
                    yield f, content
                else:
                    for _ in content:
                        pass

    def _checked(self, f: File, pieces: _Pieces) -> Iterator[bytes]:
        crc = 0
        try:
            for piece in pieces.next(f.size):
                crc = zlib.crc32(piece, crc)
                yield piece
            if f.crc is not None and crc != f.crc:
                raise Damaged("it is not what the 7z says it is")
        except (Damaged, lzma.LZMAError, zlib.error, EOFError, OSError, ValueError) as exc:
            if isinstance(exc, Refused) or isinstance(exc, OSError) and exc.errno:
                raise
            # Nothing in the format tells a wrong password from damage
            raise Refused((f"wrong password for {f.name!r}, or it is damaged" if f.encrypted
                           else f"{f.name!r} is damaged") + f": {exc}") from None

    def _decoded(self, streams: _Streams, folder: _Folder) -> Iterator[bytes]:
        """The folder's content. A generator, so that what is wrong with its
        coders is found where the reading of a file is guarded."""
        starts = [sum(x.inputs for x in folder.coders[:n]) for n in range(len(folder.coders))]
        seen = set()

        def output(n: int) -> Iterator[bytes]:
            if n in seen:
                raise Damaged("its streams are joined in a way that cannot be")
            seen.add(n)
            coder = folder.coders[n]
            inputs = [output(folder.binds[i]) if i in folder.binds
                      else self._packed(*streams.packs[folder.first_pack + folder.packed.index(i)])
                      for i in range(starts[n], starts[n] + coder.inputs)]
            return _exactly(self._decoder(coder, inputs, folder.sizes[n]), folder.sizes[n])
        yield from output(folder.main)

    def _packed(self, at: int, size: int) -> Iterator[bytes]:
        if at + size > self._end:
            raise Damaged("it is cut short")
        while size:
            self._fh.seek(at)           # BCJ2 reads four of these in turn
            data = self._fh.read(min(CHUNK, size))
            if not data:
                raise Damaged("it is cut short")
            at, size = at + len(data), size - len(data)
            yield data

    def _decoder(self, coder: _Coder, inputs: list[Iterator[bytes]], size: int) -> Iterator[bytes]:
        method, props = coder.method, coder.props
        if len(inputs) != (4 if method == _BCJ2 else 1):
            raise Damaged("its streams are joined in a way that cannot be")
        data = inputs[0]
        if method == _COPY:
            return data
        if method == _LZMA:
            if len(props) != 5 or props[0] >= 225:
                raise Damaged("its LZMA settings are none")
            lc, lp, pb = props[0] % 9, props[0] // 9 % 5, props[0] // 45
            if lc + lp > 4:
                raise _not_read(f"LZMA with {lc} literal context bits")
            return _lzma(data, [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb,
                                 "dict_size": _window(struct.unpack("<L", props[1:])[0], size)}])
        if method == _LZMA2:
            if len(props) != 1 or props[0] > 40:
                raise Damaged("its LZMA2 settings are none")
            return _lzma(data, [{"id": lzma.FILTER_LZMA2,
                                 "dict_size": _window((2 | props[0] & 1) << props[0] // 2 + 11, size)}])
        if method in _BRANCH:
            return _filtered(data, {"id": _BRANCH[method]})
        if method == _DELTA:
            return _filtered(data, {"id": lzma.FILTER_DELTA, "dist": (props or b"\0")[0] + 1})
        if method == _DEFLATE:
            return inflated(data)
        if method == _BZIP2:
            return bunzipped(data)
        if method == _BCJ2:
            return _bcj2(*inputs)
        if method == _AES:
            return self._decrypted(data, props)
        raise _not_read(_UNREAD.get(method) or f"method {method.hex()}")

    def _decrypted(self, data: Iterator[bytes], props: bytes) -> Iterator[bytes]:
        from Crypto.Cipher import AES

        c = _Cursor(props, 0)
        first = c.byte()
        second = c.byte() if first & 0xC0 else 0
        salt = c.take((first >> 7) + (second >> 4))
        iv = c.take((first >> 6 & 1) + (second & 0x0F)).ljust(16, b"\0")
        cipher = AES.new(self._key(salt, first & 0x3F), AES.MODE_CBC, iv=iv)
        kept = b""
        for piece in data:
            piece = kept + piece
            whole = len(piece) & ~15
            kept = piece[whole:]
            yield cipher.decrypt(piece[:whole])
        if kept:
            raise Damaged("what is encrypted is not a whole number of blocks")

    def _key(self, salt: bytes, rounds: int) -> bytes:
        if (salt, rounds) not in self._keys:
            password = salt + self._password.encode("utf-16-le", "surrogatepass")
            if rounds == 0x3F:          # no derivation: the password is the key
                self._keys[salt, rounds] = password[:32].ljust(32, b"\0")
            elif rounds > MAX_ROUNDS:
                raise Refused(f"the 7z asks for 2^{rounds} rounds to make its key; this host does 2^{MAX_ROUNDS}")
            else:
                h = hashlib.sha256()
                for n in range(1 << rounds):
                    h.update(password + n.to_bytes(8, "little"))
                self._keys[salt, rounds] = h.digest()
        return self._keys[salt, rounds]


def _not_read(what: str) -> Refused:
    return Refused(f"the 7z is packed with {what}, which this host cannot read; "
                   "pack it again with 7-Zip's standard settings")


# --- decoders: an iterator of bytes in, one out ------------------------------

def _window(asked: int, size: int) -> int:
    """No match reaches back further than what there is, and `lzma` allocates
    all it is told."""
    return max(4096, min(asked, size))


def _exactly(data: Iterator[bytes], size: int) -> Iterator[bytes]:
    while size > 0:
        piece = next(data, None)
        if piece is None:
            raise Damaged("it ends early")
        if piece:
            yield piece[:size]
            size -= len(piece)


def _lzma(data: Iterator[bytes], filters: list[dict]) -> Iterator[bytes]:
    d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
    for piece in data:
        yield d.decompress(piece, CHUNK)
        while not d.eof and not d.needs_input:
            yield d.decompress(b"", CHUNK)
        if d.eof:
            return


def _filtered(data: Iterator[bytes], one: dict) -> Iterator[bytes]:
    """`data` through one of liblzma's filters. They are to be had only in front
    of a decompressor, and behind LZMA their last bytes never come out (a
    filter waits for more, and LZMA here does not say when it ends). So `data`
    is passed as LZMA2 that is stored and not compressed, which does."""
    def stored() -> Iterator[bytes]:
        control = 1
        for piece in data:
            for at in range(0, len(piece), 1 << 16):
                part = piece[at:at + (1 << 16)]
                yield struct.pack(">BH", control, len(part) - 1) + part
                control = 2
        yield b"\0"
    return _lzma(stored(), [one, {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])


def inflated(data: Iterator[bytes]) -> Iterator[bytes]:
    z = zlib.decompressobj(-zlib.MAX_WBITS)
    for piece in data:
        while piece and not z.eof:
            yield z.decompress(piece, CHUNK)
            piece = z.unconsumed_tail
    yield z.flush()


def bunzipped(data: Iterator[bytes]) -> Iterator[bytes]:
    b = bz2.BZ2Decompressor()
    for piece in data:
        while piece or not b.needs_input:
            yield b.decompress(piece, CHUNK)
            piece = b""
            if b.eof:
                piece, b = b.unused_data, bz2.BZ2Decompressor()
                if not piece:
                    break


#: Where a branch may be: CALL, JMP, and the second byte of a long Jcc
_BRANCHES = re.compile(rb"[\xe8\xe9]|(?<=\x0f)[\x80-\x8f]")


def _bcj2(main: Iterator[bytes], calls: Iterator[bytes], jumps: Iterator[bytes],
          coded: Iterator[bytes]) -> Iterator[bytes]:
    """The x86 filter that keeps branch targets in streams of their own: CALL's
    in one, JMP's and Jcc's in the other, and in the fourth, range coded, whether
    each candidate was taken for one. `Bcj2.c` of the LZMA SDK."""
    calls, jumps = _Pieces(calls), _Pieces(jumps)
    bits = chain.from_iterable(coded)
    odds, width, code = [1024] * 258, 0xFFFFFFFF, 0
    for _ in range(5):
        code = (code << 8 | next(bits, 0)) & 0xFFFFFFFF
    done, before = 0, 0         # bytes put out, and the last of them
    for data in main:
        out, at = bytearray(), 0
        while at < len(data):
            if before == 0x0F and data[at] & 0xF0 == 0x80:
                hit = at
            else:
                found = _BRANCHES.search(data, at)
                hit = found.start() if found else -1
            if hit < 0:
                out += data[at:]
                before = data[-1]
                break
            if hit > at:
                before = data[hit - 1]
            out += data[at:hit + 1]
            op, at = data[hit], hit + 1
            which = before if op == 0xE8 else 256 if op == 0xE9 else 257
            before = op
            bound = (width >> 11) * odds[which]
            if code < bound:
                width = bound
                odds[which] += 2048 - odds[which] >> 5
            else:
                width, code = width - bound, code - bound
                odds[which] -= odds[which] >> 5
                try:
                    target = int.from_bytes((calls if op == 0xE8 else jumps).take(4), "big")
                except Damaged:
                    # The last branch of all is put out by its opcode alone
                    yield bytes(out)
                    raise
                target = target - (done + len(out) + 4) & 0xFFFFFFFF
                out += target.to_bytes(4, "little")
                before = target >> 24
            if width < 1 << 24:
                width, code = width << 8 & 0xFFFFFFFF, (code << 8 | next(bits, 0)) & 0xFFFFFFFF
            if len(out) >= CHUNK:
                done += len(out)
                yield bytes(out)
                out = bytearray()
        done += len(out)
        yield bytes(out)


class _Pieces:
    """An iterator of bytes, to be had in other sizes than it comes in."""

    def __init__(self, source: Iterator[bytes]) -> None:
        self._source, self._data, self._at = source, b"", 0

    def next(self, n: int) -> Iterator[bytes]:
        while n:
            while self._at >= len(self._data):
                self._data, self._at = next(self._source, None), 0
                if self._data is None:
                    self._data = b""
                    raise Damaged("it ends early")
            piece = self._data[self._at:self._at + n]
            self._at += len(piece)
            n -= len(piece)
            yield piece

    def take(self, n: int) -> bytes:
        return b"".join(self.next(n))


def is_sevenzip(fh: io.BufferedIOBase) -> bool:
    fh.seek(0)
    return fh.read(len(MAGIC)) == MAGIC
