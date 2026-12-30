"""What a script here does with bytes and names somebody else chose.

bazaar-submit.py, detection-eval.py and fetch-flirt-sets.py run on the
operator's workstation, as the operator, on what a sample feed and software
distributions send; the hook-list generators write other projects' names into
a file DRAKVUF reads as root. Whoever answers for one of those chooses the
bytes, so what they say of themselves (a size, a file name, a type) decides
nothing.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import tarfile
from pathlib import Path

#: What reading one tar may decompress. The packages, releases and toolchains
#: these scripts take are under 200 MB packed.
MAX_UNPACKED = 4 << 30
#: What its headers may be of that, which tarfile keeps: 512 bytes a file, and
#: long names and attributes as large as the archive says. The largest of those
#: archives have some 20,000 files.
MAX_HEADERS = 64 << 20
#: Attributes for every file after them, copied for each. git archive writes one.
MAX_GLOBALS = 32

#: A line of a hook list as a generator writes it: module, function, action, and
#: `Name:type` or `type` for each argument. DRAKVUF cuts it at the commas, takes
#: a field too many before the action for an offset to hook, and refuses the
#: whole list for a line it cannot read (libusermode/utils.cpp, parse_entry).
_ARGUMENT = r"[A-Za-z_][A-Za-z0-9_*]*(?::[A-Za-z_][A-Za-z0-9_*]*(?:\[[A-Za-z_][A-Za-z0-9_]*\])?)?"
_HOOK_LINE = re.compile(rf"[A-Za-z0-9_][A-Za-z0-9_.-]*,[A-Za-z_][A-Za-z0-9_]*,log(?:\+stack)?(?:,{_ARGUMENT})*")


class TooBig(Exception):
    """A file over the limit: a fact about the source, recorded as a skip."""


def printable(text: object) -> str:
    """`text` with everything a terminal acts on, or that turns a line around, as its escape."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(text))


def copy_capped(src, dest: Path, max_bytes: int) -> None:
    """Copy a file object, or chunks of bytes, into a new 0600 file, refusing past max_bytes."""
    chunks = iter(lambda: src.read(1 << 20), b"") if hasattr(src, "read") else src
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    n = 0
    with os.fdopen(fd, "wb") as out:
        for chunk in chunks:
            n += len(chunk)
            if n > max_bytes:
                raise TooBig(f"over {max_bytes} bytes once unpacked")
            out.write(chunk)


def not_hook_lines(lines) -> list[str]:
    """Those of a generated list's lines that are not a hook by name, one line each."""
    return [line for line in lines if not _HOOK_LINE.fullmatch(line)]


class _Budget:
    """A tar's bytes as they come out of its compression, MAX_UNPACKED of them.

    Every byte counts each time it is made: a seek back starts a compressed
    file over, and a member's size is skipped by decompressing it.
    """

    def __init__(self, raw):
        self.raw, self.left, self.headers = raw, MAX_UNPACKED, MAX_HEADERS
        self.in_header = False

    def _spend(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            raise TooBig(f"over {MAX_UNPACKED} bytes to unpack")

    def read(self, n: int) -> bytes:
        if self.in_header:
            self.headers -= n
        if n < 0 or self.headers < 0:
            raise TooBig(f"over {MAX_HEADERS} bytes of headers")
        self._spend(n)
        return self.raw.read(n)

    def seek(self, to: int) -> None:
        at = self.raw.tell()
        self._spend(to - at if to >= at else to)
        self.raw.seek(to)

    def tell(self) -> int:
        return self.raw.tell()

    def seekable(self) -> bool:
        return self.raw.seekable()

    def close(self) -> None:
        self.raw.close()


class CappedTar(tarfile.TarFile):
    """A tar whose listing ends in TooBig, not in a full memory or a day later.

    `CappedTar.open(fileobj=..., mode="r:*")`, or `r|*` for a download as it
    comes. tarfile hands __init__ the decompressed stream in either.
    """

    def __init__(self, name=None, mode="r", fileobj=None, **kwargs):
        super().__init__(name, mode, _Budget(fileobj), **kwargs)

    def next(self):
        self.fileobj.in_header = True
        try:
            member = super().next()
        finally:
            self.fileobj.in_header = False
        if len(self.pax_headers) > MAX_GLOBALS:
            raise TooBig(f"over {MAX_GLOBALS} attributes for every file")
        return member


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()
