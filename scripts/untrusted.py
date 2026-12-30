"""What a script here does with bytes somebody else chose.

bazaar-submit.py, detection-eval.py and fetch-flirt-sets.py run on the
operator's workstation, as the operator, on what a sample feed and software
distributions send. Whoever answers for one of those chooses the bytes, so
what a reply says of itself (a size, a file name, a type) decides nothing.
"""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path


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


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()
