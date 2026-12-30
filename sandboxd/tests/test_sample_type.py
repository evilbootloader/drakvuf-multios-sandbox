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
from sandboxd.postprocessing.plugins.cape_plugin.plugins import list_plugins  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin.scoring import calc_scoring  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures  # noqa: E402
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection  # noqa: E402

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

# -- a document --------------------------------------------------------------------

OLE, ZIP, RTF, MAIL = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(64), b"PK\x03\x04" + bytes(64), b"{\\rtf1 x}", b"From: a@b.example\r\n\r\nx\r\n"
DOCUMENTS = [("a.doc", OLE, "doc"), ("a.DOCX", ZIP, "doc"), ("a.docm", ZIP, "doc"), ("a.rtf", RTF, "doc"), ("a.xls", OLE, "xls"),
             ("a.xlsx", ZIP, "xls"), ("a.xlsm", ZIP, "xls"), ("a.ppt", OLE, "ppt"), ("a.pptx", ZIP, "ppt"), ("a.eml", MAIL, "eml")]


def package_of(path: Path, content: bytes) -> str:
    path.write_bytes(content)
    return package(sniff(path), path.name)


@pytest.mark.parametrize("name, content, expected", DOCUMENTS, ids=[d[0] for d in DOCUMENTS])
def test_a_document_has_the_package_of_the_program_that_opens_it(tmp_path, name, content, expected):
    assert package_of(tmp_path / name, content) == expected


def test_what_is_a_program_is_none_by_its_name(tmp_path):
    assert package(sniff(elf(tmp_path / "a.doc", EXEC, LOAD)), "a.doc") == "elf"
    assert package_of(tmp_path / "b.doc", b"MZ" + bytes(100)) == "exe"
    assert package_of(tmp_path / "c.zip", ZIP) == "zip" and package_of(tmp_path / "d.txt", MAIL) == "generic"


@pytest.mark.parametrize("name, matches", [("a.docm", True), ("a.txt", False)])
def test_the_signature_of_a_document_that_starts_a_program_is_asked(tmp_path, name, matches):
    load_signatures(CapeConfigSection().community)
    found = [s for s in list_plugins("signatures") or () if s.name == "office_martian_children"]
    if not found:
        pytest.skip("no community signatures here")
    word = {"pid": 1, "module_path": "C:\\Program Files\\Microsoft Office\\Office15\\WINWORD.EXE", "children": [
        {"pid": 2, "module_path": "C:\\Windows\\System32\\cmd.exe", "children": []}]}
    assert bool(found[0]({"info": {"package": package_of(tmp_path / name, ZIP)}, "target": {"category": "file"},
                          "behavior": {"processtree": [word]}}).run()) is matches


@pytest.mark.parametrize("at", (0x40, 0xFF80, 0x10000, 0x500000))
@pytest.mark.parametrize("dll, dotnet, words", (
    (False, False, "PE32+ executable (console) x86-64, for MS Windows"), (True, False, "PE32+ executable (DLL) x86-64, for MS Windows"),
    (False, True, "PE32+ executable (console) x86-64 Mono/.Net assembly, for MS Windows")))
def test_a_programs_header_is_read_wherever_it_is(tmp_path, at, dll, dotnet, words):
    """Past the first 64 KiB it was no header, and the program one for DOS."""
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<H", optional, 68, 3)
    struct.pack_into("<I", optional, 108, 16)
    struct.pack_into("<II", optional, 112 + 14 * 8, 0x2008 if dotnet else 0, 72)
    head = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(optional), 0x2022 if dll else 0x22) + optional
    path = tmp_path / "sample.bin"
    with path.open("wb") as f:
        f.write(b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", at))
        f.seek(at)
        f.write(head)
    assert sniff(path) == words
    assert package(words, path.name) == ("dll" if dll else "exe")


@pytest.mark.parametrize("at", (0, 0x3C, 0x1000, 0xFFFFFFFF))
def test_a_program_for_dos_is_one(tmp_path, at):
    path = tmp_path / "old.exe"
    path.write_bytes(b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", at) + bytes(0x1000) + b"PE\0\0")
    assert sniff(path) == "MS-DOS executable"
