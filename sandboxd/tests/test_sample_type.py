"""The type and the package of a sample are what the guest would make of the file,
whichever way its author linked, laid out or named it: the score is made by
rules for programs only where the type says `executable`, and signatures ask
for a package by its name.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.postprocessing.plugins.cape_plugin.filetype import package, sniff  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin.scoring import calc_scoring  # noqa: E402

EXEC, DYN = 2, 3                            # e_type
LOAD, DYNAMIC, INTERP = 1, 2, 3             # p_type


def elf(path: Path, kind: int, *segments: int, entry: int = 0x1040, table: int = 0x40, said: tuple = (2, 1)) -> Path:
    """An x86-64 ELF: its header, and its program headers at `table`. `said`: EI_CLASS and EI_DATA."""
    header = b"\x7fELF" + bytes((*said, 1, 0)) + bytes(8)
    header += struct.pack("<HHIQQQIHHHHHH", kind, 62, 1, entry, table, 0, 0, 0x40, 56, len(segments), 0, 0, 0)
    path.write_bytes(header.ljust(table, b"\0") + b"".join(struct.pack("<IIQQQQQQ", p, 5, 0, 0, 0, 0, 0, 0) for p in segments))
    return path


def verdict(path: Path) -> tuple:
    return calc_scoring({"target": {"category": "file", "file": {"type": sniff(path)}}},
                        [{"name": "x", "severity": 2, "confidence": 100, "weight": 1, "categories": ["ransomware"]}])


# -- an ELF ----------------------------------------------------------------------

PROGRAMS = {
    "as compilers link by default": (DYN, LOAD, DYNAMIC, INTERP),
    "static and position-independent": (DYN, LOAD, DYNAMIC),
    "packed, with nothing but its segments": (DYN, LOAD, LOAD),
}


@pytest.mark.parametrize("form", PROGRAMS)
def test_a_program_scores_the_same_however_it_was_linked(tmp_path, form):
    kind, *segments = PROGRAMS[form]
    fixed, moving = elf(tmp_path / "fixed", EXEC, LOAD), elf(tmp_path / "pie", kind, *segments)
    assert "LSB pie executable, x86-64" in sniff(moving)
    assert verdict(moving) == verdict(fixed) == (7.0, "Malicious")


def test_an_interpreter_is_enough_without_an_entry_point(tmp_path):
    assert "pie executable" in sniff(elf(tmp_path / "a", DYN, LOAD, DYNAMIC, INTERP, entry=0))


def test_a_library_is_still_one(tmp_path):
    path = elf(tmp_path / "liba.so", DYN, LOAD, DYNAMIC, entry=0)
    assert sniff(path) == "ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked"
    assert verdict(path)[1] is None


def test_the_program_headers_may_be_anywhere_in_the_file(tmp_path):
    path = elf(tmp_path / "a", DYN, LOAD, DYNAMIC, INTERP, entry=0, table=1 << 20)
    assert sniff(path) == "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked"
    # or, as far as the header says, nowhere
    data = bytearray(path.read_bytes()[:64])
    data[0x20:0x28] = b"\xff" * 8
    path.write_bytes(data)
    assert "shared object" in sniff(path)


@pytest.mark.parametrize("said", [(1, 1), (2, 2), (1, 2), (0, 0)])
@pytest.mark.parametrize("kind", [EXEC, DYN])
def test_the_two_bytes_linux_does_not_look_at_do_not_make_it_another_file(tmp_path, kind, said):
    honest, lying = elf(tmp_path / "a", kind, LOAD, DYNAMIC, INTERP), elf(tmp_path / "b", kind, LOAD, DYNAMIC, INTERP, said=said)
    assert sniff(lying) == sniff(honest) and verdict(lying) == (7.0, "Malicious")


def test_a_header_cut_short_is_read_as_far_as_it_goes(tmp_path):
    whole = elf(tmp_path / "a", DYN, LOAD, INTERP).read_bytes()
    for n in range(0, 0x80, 3):
        (tmp_path / "b").write_bytes(whole[:n])
        assert isinstance(sniff(tmp_path / "b"), str)
