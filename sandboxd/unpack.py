"""Unpacking a submitted ZIP or 7z for the guest, as a child of the daemon.

The submitter uploads an archive and names the one file in it to start
(`Lease.archive_member`). All of its files go to the guest, because a program
in an archive usually needs what is beside it: a DLL it loads, the payload a
shortcut runs. Which of the two formats it is, its first bytes say.

**Only the chosen file becomes a file on Dom0, under its own name in the job's
sample directory.** What the archive calls the others never becomes a Dom0
path: they are streamed into one tar, and the guest's own `tar` unpacks that
(`guests.argv_unpack`). So `../../etc/cron.d/x` in a ZIP is text here, not a
write to refuse.

**One tar, because an injection is not cheap.** Measured on Dom0 2026-12-26:
one `writefile` takes 0.2 s on the Windows guest and 1 to 26 s on Ubuntu, where
PID 1 has to be scheduled first; its size hardly matters (100 MiB in 0.8 s and
4.4 s). 1,004 files unpacked in the guest in 2.2 s.

**In Python rather than with Dom0's `7z`**: the archive is hostile, this runs
as root, and nothing here can be made to write past a buffer. The cost is the
old ZIP cipher, about 2 MiB of compressed data a second (2026-12-26); AES goes
through pycryptodome at over 200. A 7z is read by `sandboxd/sevenzip.py`.

The password arrives in the environment (`PASSWORD_ENV`), so it is in no
command line and no log.

    python -m sandboxd.unpack ARCHIVE --member app/run.exe --os windows \\
        --sample-out DIR/run.exe --tar-out files.tar --json unpacked.json

Exit 2 and one `unpack: ...` line on stderr when the archive cannot be used.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import lzma
import os
import resource
import struct
import sys
import tarfile
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from .guests import TargetOs, zip_names
from .naming import archive_path
from .sevenzip import Refused, SevenZip, bunzipped, inflated, is_sevenzip

PASSWORD_ENV = "SANDBOXD_ARCHIVE_PASSWORD"
#: The one line of a refusal, as `stages` finds it
REFUSED = "unpack: "
EXIT_REFUSED = 2

#: Files in one archive. A bundled Python program has about two thousand.
MAX_FILES = 5000
#: The names of what was left out that are kept, of however many there were
KEPT_NAMES = 20
#: The child's own memory. The ZIP's directory is read whole by `zipfile`.
MAX_MEMORY = 512 << 20
CHUNK = 1 << 20

_AES = 99                               # WinZip AE-1 and AE-2, in the method field
_LINK = 0o120000


# --- names -------------------------------------------------------------------

def member_name(info: zipfile.ZipInfo) -> str:
    """A member's name, with `/` between folders.

    UTF-8 where its flag says so, else code page 437, unless Info-ZIP's Unicode
    path field (0x7075) has a name for these very bytes. Not left to `zipfile`,
    which reads that field in some Python versions only: the submit form lists
    the names by this same rule (`ui/static/zip.js`), and a file is chosen by
    its name.
    """
    raw = info.orig_filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437")
    crc = zlib.crc32(raw)
    names = [body[5:].decode("utf-8", "replace") for tag, body in _extra(info.extra)
             if tag == 0x7075 and len(body) > 5 and body[0] == 1 and struct.unpack_from("<L", body, 1)[0] == crc]
    if len(names) > 1:
        # Nothing that packs writes two, and whoever lists the ZIP may go by the other
        raise Refused("the ZIP has two names for one of its files")
    return (names[0] if names else info.orig_filename).replace("\\", "/")


def _extra(data: bytes) -> Iterator[tuple[int, bytes]]:
    at = 0
    while at + 4 <= len(data):
        tag, size = struct.unpack_from("<2H", data, at)
        yield tag, data[at + 4:at + 4 + size]
        at += 4 + size


# --- one member's bytes ------------------------------------------------------

def chunks(zf: zipfile.ZipFile, info: zipfile.ZipInfo, password: bytes) -> Iterator[bytes]:
    """The member's content, checked: Refused when it is not what the ZIP's
    directory says, or the password is wrong."""
    name = member_name(info)
    if info.flag_bits & 1 and not password:
        raise Refused(f"{name!r} is encrypted and no password was given")
    try:
        if info.compress_type == _AES:
            yield from _aes(zf, info, password)
            return
        with zf.open(info, pwd=password or None) as fh:
            while data := fh.read(CHUNK):
                yield data
    except NotImplementedError as exc:
        raise Refused(f"{name!r} is packed in a way this host cannot read ({exc}); "
                      "pack it again as an ordinary ZIP") from None
    except RuntimeError as exc:         # zipfile's word for a password that fails its check
        raise Refused(f"wrong password for {name!r}" if "password" in str(exc).lower()
                      else f"{name!r} cannot be read: {exc}") from None
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, UnicodeDecodeError, OSError, EOFError) as exc:
        # The old cipher checks a password by one byte, so one wrong password
        # in 256 gets this far
        raise Refused(f"{name!r} is damaged" + (", or the password is wrong" if info.flag_bits & 1 else "")
                      + f": {exc}") from None


def _aes(zf: zipfile.ZipFile, info: zipfile.ZipInfo, password: bytes) -> Iterator[bytes]:
    """A WinZip AES member (AE-1, AE-2), which `zipfile` does not read.

    Its key is PBKDF2-HMAC-SHA1 of the password with 1000 rounds, its cipher AES
    in counter mode with a little-endian counter from 1, and its last ten bytes
    an HMAC-SHA1 of what is encrypted. All of that is the format's."""
    from Crypto.Cipher import AES
    from Crypto.Util import Counter

    name = member_name(info)
    field = next((body for tag, body in _extra(info.extra) if tag == 0x9901 and len(body) >= 7), None)
    if field is None or field[4] not in (1, 2, 3):
        raise Refused(f"{name!r} says it is AES-encrypted and not how")
    version, strength, method = struct.unpack("<H2xBH", field[:7])
    key_size, salt_size = 8 + 8 * strength, 4 + 4 * strength

    fh = zf.fp
    fh.seek(info.header_offset)
    header = fh.read(30)
    if len(header) < 30 or header[:4] != b"PK\3\4":
        raise Refused(f"{name!r} is damaged: no header where its directory says")
    fh.seek(sum(struct.unpack_from("<2H", header, 26)), 1)
    left = info.compress_size - salt_size - 2 - 10
    if left < 0:
        raise Refused(f"{name!r} is damaged: shorter than its own encryption header")
    salt, check = fh.read(salt_size), fh.read(2)
    keys = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * key_size + 2)
    if keys[-2:] != check:
        raise Refused(f"wrong password for {name!r}")
    cipher = AES.new(keys[:key_size], AES.MODE_CTR,
                     counter=Counter.new(128, little_endian=True, initial_value=1))
    seal = hmac.new(keys[key_size:2 * key_size], digestmod="sha1")

    def plain() -> Iterator[bytes]:
        nonlocal left
        while left:
            data = fh.read(min(CHUNK, left))
            if not data:
                raise Refused(f"{name!r} is damaged: the ZIP ends inside it")
            left -= len(data)
            seal.update(data)
            yield cipher.decrypt(data)

    size = crc = 0
    for data in _inflated(plain(), method, name):
        size += len(data)
        if size > info.file_size:
            break
        crc = zlib.crc32(data, crc)
        yield data
    for _ in plain():                   # what a decompressor had no use for is sealed too
        pass
    # AE-2 leaves the CRC out on purpose: it would tell of the content
    if (size != info.file_size or not hmac.compare_digest(seal.digest()[:10], fh.read(10))
            or version == 1 and crc != info.CRC):
        raise Refused(f"{name!r} is damaged, or the password is wrong: it is not what the ZIP says it is")


def _inflated(data: Iterator[bytes], method: int, name: str) -> Iterator[bytes]:
    """`data` decompressed, never more than CHUNK of it at a time."""
    if method == zipfile.ZIP_STORED:
        return data
    if method == zipfile.ZIP_DEFLATED:
        return inflated(data)
    if method == zipfile.ZIP_BZIP2:
        return bunzipped(data)
    raise Refused(f"{name!r} is AES-encrypted over compression method {method}, which this host "
                  "cannot read; pack it again as an ordinary ZIP")


class _Reader(io.RawIOBase):
    """An iterator of bytes as the file `tarfile` reads from."""

    def __init__(self, source: Iterator[bytes]) -> None:
        self._source, self._left = source, b""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        while not self._left:
            self._left = next(self._source, None)
            if self._left is None:
                self._left = b""
                return 0
        n = min(len(buffer), len(self._left))
        buffer[:n], self._left = self._left[:n], self._left[n:]
        return n


# --- the archive -------------------------------------------------------------

@dataclass(frozen=True)
class Entry:
    """A file or folder of an archive, whichever kind it is."""
    name: str
    size: int
    is_dir: bool
    is_link: bool
    mtime: int
    source: object              # what `contents` finds it by


class _Zip:
    kind = "ZIP"

    def __init__(self, path: Path, password: str, max_files: int) -> None:
        self._password = password.encode()
        try:
            # Counted before `zipfile` makes an object of each
            for n, _ in enumerate(zip_names(path), 1):
                if n > max_files:
                    raise Refused(f"the ZIP has more than {max_files} entries")
            self._zf = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, struct.error, UnicodeDecodeError, NotImplementedError) as exc:
            raise Refused(f"not a ZIP or 7z this host can read: {exc}") from None
        self.entries = [Entry(name=name, size=info.file_size, is_dir=name.endswith("/"),
                              is_link=(info.external_attr >> 16) & 0o170000 == _LINK, mtime=_when(info), source=info)
                        for info in self._zf.infolist() for name in [member_name(info)]]

    def contents(self, wanted: list[Entry]) -> Iterator[tuple[Entry, Iterator[bytes]]]:
        for entry in wanted:
            yield entry, chunks(self._zf, entry.source, self._password)


class _SevenZip:
    kind = "7z"

    def __init__(self, path: Path, password: str, max_files: int) -> None:
        self._archive = SevenZip(open(path, "rb"), password, max_files)
        self.entries = [Entry(name=f.name, size=f.size, is_dir=f.is_dir, is_link=f.is_link,
                              mtime=f.mtime if f.mtime and 0 < f.mtime < 1 << 33 else _FIRST_DAY, source=f)
                        for f in self._archive.files]

    def contents(self, wanted: list[Entry]) -> Iterator[tuple[Entry, Iterator[bytes]]]:
        by_source = {id(entry.source): entry for entry in wanted}
        for f, data in self._archive.contents([entry.source for entry in wanted]):
            yield by_source[id(f)], data


def opened(path: Path, password: str, max_files: int = MAX_FILES) -> _Zip | _SevenZip:
    with open(path, "rb") as fh:
        sevenzip = is_sevenzip(fh)
        _one_reading(fh, sevenzip)
    return (_SevenZip if sevenzip else _Zip)(path, password, max_files)


def _one_reading(fh: BinaryIO, sevenzip: bool) -> None:
    """Refuse an archive that another program lists differently.

    The submitter chose a file from a list somebody else's program made, and
    only its name arrives here. An archive with two lists has a harmless file
    under that name in the one used here, and the report says it was started.
    Two ways to have two lists: a 7z with a ZIP behind it, which every ZIP
    program opens from its end; and a ZIP whose ZIP64 record names another list
    than the ordinary one. What packs writes neither: a ZIP stored inside a 7z
    is not at its end, and an ordinary record beside a ZIP64 one has the same
    number or all ones.
    """
    length = fh.seek(0, io.SEEK_END)
    fh.seek(max(0, length - 22 - 0xFFFF - 76))
    tail = fh.read()
    at = tail.rfind(b"PK\5\6")
    if at < 0 or at + 22 > len(tail):
        return
    size, _, comment = struct.unpack_from("<2LH", tail, at + 12)
    if sevenzip:
        if at + 22 + comment == len(tail):
            raise Refused("the file is a 7z with a ZIP behind it, and which of the two was meant is not known")
    elif at >= 76 and tail[at - 76:at - 72] == b"PK\6\6" and tail[at - 20:at - 16] == b"PK\6\7":
        if size not in (0xFFFFFFFF, struct.unpack_from("<Q", tail, at - 36)[0]):
            raise Refused("the ZIP has two lists of its files, which are not the same")


def plan(archive: _Zip | _SevenZip, member: tuple[str, ...], windows: bool,
         max_bytes: int) -> tuple[dict[int, tuple[str, ...]], list[Entry], Entry, list[tuple[str, str]]]:
    """(the path of each file in the guest by `id`, the files, the chosen one,
    what is left out and why)."""
    paths, wanted, left_out, chosen = {}, [], [], []
    for entry in archive.entries:
        if entry.is_dir:
            continue                    # a folder comes with the files in it
        try:
            parts = archive_path(entry.name, windows=windows)
        except ValueError as exc:
            left_out.append((entry.name, str(exc)))
            continue
        if entry.is_link:
            left_out.append((entry.name, "a link"))
            continue
        wanted.append(entry)
        paths[id(entry)] = parts
        if parts == member:
            chosen.append(entry)
    shown = "/".join(member)
    if len(chosen) != 1:
        why = next((why for name, why in left_out if name == shown), None)
        raise Refused(f"{shown!r} is in the {archive.kind} {len(chosen)} times" if chosen
                      else f"{shown!r} cannot be started from the {archive.kind}: {why}" if why
                      else f"{shown!r} is not in the {archive.kind}")
    total = sum(entry.size for entry in wanted)
    if total > max_bytes:
        raise Refused(f"the {archive.kind} unpacks to {total >> 20} MiB; this host takes {max_bytes >> 20}")
    return paths, wanted, chosen[0], left_out


def unpack(path: Path, member: tuple[str, ...], os_: TargetOs, sample_out: Path, tar_out: Path,
           password: str, max_bytes: int, max_files: int = MAX_FILES) -> dict:
    """Write the chosen file and the tar of all of them; what was done.

    **The chosen file is the last one in the tar.** Two names of an archive can
    be one file to the guest: Windows compares them without case (`run.exe`,
    `RUN.EXE`), and by a long name's short form too (`INVOIC~1.EXE`). Its `tar`
    writes the later one over the earlier, so what is started has to come last,
    or the guest runs another file than the one analysed here."""
    archive = opened(path, password, max_files)
    paths, wanted, chosen, left_out = plan(archive, member, os_ is TargetOs.WINDOWS, max_bytes)
    with open(sample_out, "wb") as sample, tarfile.open(tar_out, "w", format=tarfile.PAX_FORMAT) as tar:
        for entry, data in archive.contents(wanted):
            name = "/".join(paths[id(entry)])
            body = io.BufferedReader(_Reader(data), CHUNK)
            try:
                if entry is chosen:
                    _copy(body, sample, entry.size)
                else:
                    tar.addfile(_header(name, entry), body)
            except OSError as exc:
                if exc.errno:           # the disk's, not `tarfile`'s "unexpected end of data"
                    raise
                raise Refused(f"{name!r} is damaged: {exc}") from None
            if body.read(1):            # reads to the end, which is where the checks are
                raise Refused(f"{name!r} is longer than the {archive.kind} says")
        sample.flush()
        with open(sample_out, "rb") as fh:
            tar.addfile(_header("/".join(paths[id(chosen)]), chosen), fh)
    return {"files": len(wanted), "bytes": sum(entry.size for entry in wanted),
            "left_out_count": len(left_out), "left_out": left_out[:KEPT_NAMES]}


def _copy(body: io.BufferedReader, to: BinaryIO, size: int) -> None:
    """`size` bytes and no more; fewer end as `tarfile`'s own copy does."""
    while size:
        piece = body.read(min(size, CHUNK))
        if not piece:
            raise OSError("unexpected end of data")
        to.write(piece)
        size -= len(piece)


def _header(name: str, entry: Entry) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    # Executable, as `writefile` leaves a sample (sandboxd/guests.py)
    info.size, info.mode, info.mtime = entry.size, 0o755, entry.mtime
    return info


#: 1980-01-01, a ZIP's first day, for a file without a date
_FIRST_DAY = 315532800


def _when(info: zipfile.ZipInfo) -> int:
    """The file's own date: a sample may look at it, and a person unpacking the
    ZIP gets it."""
    try:
        return int(datetime(*info.date_time, tzinfo=UTC).timestamp())
    except ValueError:                  # a month of 0, as a ZIP without dates has
        return _FIRST_DAY


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sandboxd.unpack")
    ap.add_argument("archive", type=Path)
    ap.add_argument("--member", required=True)
    ap.add_argument("--os", required=True, type=TargetOs)
    ap.add_argument("--sample-out", required=True, type=Path)
    ap.add_argument("--tar-out", required=True, type=Path)
    ap.add_argument("--json", required=True, type=Path)
    ap.add_argument("--max-mib", required=True, type=int)
    args = ap.parse_args(argv)
    try:
        member = archive_path(args.member, windows=args.os is TargetOs.WINDOWS)
        done = unpack(args.archive, member, args.os, args.sample_out, args.tar_out,
                      os.environ.get(PASSWORD_ENV, ""), args.max_mib << 20)
    except (ValueError, MemoryError) as exc:
        text = str(exc) or "it needs more memory than unpacking may take"
        print(REFUSED + text.replace("\n", " ")[:500], file=sys.stderr)
        return EXIT_REFUSED
    args.json.write_text(json.dumps(done))
    print(f"unpacked {done['files']} files, {done['bytes']} bytes, {done['left_out_count']} left out")
    return 0


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_DATA, (MAX_MEMORY, MAX_MEMORY))
    sys.exit(main())