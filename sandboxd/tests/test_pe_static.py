"""The header fields of a PE as the signatures read them (cape_plugin/static.py, pe_info).

2026-12-27: `static._text` was defined twice from 2026-11-14 on, and the later one, for the first lines of a script, is
None for bytes with a NUL. Every section name shorter than eight characters was null in the report, every PDB path was
null, and twelve signatures raised on every Windows program, the packers' among them; a thirteenth raised for `osversion`,
which was never written. The jobs were `completed` and the failures were in a list nobody read.
"""
from __future__ import annotations

import ast
import struct
import time
import tracemalloc
from pathlib import Path

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_analysis import _target
from sandboxd.postprocessing.plugins.cape_plugin import static
from sandboxd.postprocessing.plugins.cape_plugin.plugins import list_plugins
from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection

pytest.importorskip("pefile")
PACKAGE = Path(static.__file__).resolve().parents[3]
PDB = b"C:\\build\\Release\\tool.pdb"


def pe(path: Path, *names: bytes, osversion=(6, 1), pdb: bytes = PDB, signature: int = 0) -> Path:
    """A PE32+ with a section of each name, as a linker writes it: padded with NULs to eight bytes."""
    debug_at = 0x1000
    codeview = b"RSDS" + bytes(16) + struct.pack("<L", 1) + pdb + b"\0"
    directory = struct.pack("<LLHHLLLL", 0, 0, 0, 0, 2, len(codeview), debug_at + 28, 0x400 + 28)
    body = (directory + codeview).ljust(0x200, b"\0")
    directories = [(0, 0)] * 16
    directories[6] = (debug_at, 28)
    directories[4] = (0x600, signature)
    optional = struct.pack("<HBBLLLLLQLLHHHHHHLLLLHHQQQQLL", 0x20B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x140000000, 0x1000,
                           0x200, *osversion, 0, 0, 6, 0, 0, 0x1000 * (len(names) + 1), 0x400, 0, 3, 0,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<LL", *d) for d in directories)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<L", 0x40) + b"PE\0\0"
    head += struct.pack("<HHLLLHH", 0x8664, len(names), 0x5F000000, 0, 0, len(optional), 0x22) + optional
    for i, name in enumerate(names):
        head += struct.pack("<8sLLLLLLHHL", name, 0x200, 0x1000 * (i + 1), 0x200, 0x400 + 0x200 * i, 0, 0, 0, 0, 0x60000020)
    path.write_bytes(head.ljust(0x400, b"\0") + body + bytes(0x200) * (len(names) - 1))
    return path


def signatures():
    load_signatures(CapeConfigSection().community)
    read = {"packer_", "antianalysis_tls", "static_pe"}
    found = [c for c in list_plugins("signatures") or () if "run" in vars(c)
             and any(c.__module__.rsplit(".", 1)[-1].startswith(name) for name in read)]
    if not found:
        pytest.skip("no community signatures here")
    return found


def fired(info: dict) -> set:
    """The names of the static signatures that match; one that raises fails the test, where the pipeline goes on."""
    results = {"target": {"category": "file", "file": {"name": "a.exe", "path": "a.exe", "pe": info,
                                                       "type": "PE32+ executable (GUI) x86-64, for MS Windows"}}, "info": {}}
    return {sig.name for sig in (cls(results) for cls in signatures()) if sig.run()}


def test_the_names_the_version_and_the_pdb_path_are_in_the_report(tmp_path):
    info = static.pe_info(pe(tmp_path / "a.exe", b".text", b"UPX0", b".gnu_dbg", b"\xe9\x01.x", b""))
    assert [s["name"] for s in info["sections"]] == [".text", "UPX0", ".gnu_dbg", "\xe9\x01.x", ""]
    assert info["osversion"] == "6.1"
    assert info["pdbpath"] == PDB.decode()


def test_no_signature_raises_on_a_plain_program(tmp_path):
    assert not {n for n in fired(static.pe_info(pe(tmp_path / "a.exe", b".text", b".rdata"))) if n.startswith("packer_")}


@pytest.mark.parametrize("section, signature", [
    (b"UPX0", "packer_upx"), (b".UPX1", "packer_upx"), (b".aspack", "packer_aspack"), (b"ASPack", "packer_aspack"),
    (b".MPRESS1", "packer_mpress"), (b".vmp0", "packer_vmprotect"), (b".themida", "packer_themida"),
    (b".enigma1", "packer_enigma"), (b".nsp0", "packer_nspack"), (b".y0da", "packer_yoda"), (b".tls", "antianalysis_tls_section"),
])
def test_a_packers_section_is_that_packers_signature(tmp_path, section, signature):
    assert signature in fired(static.pe_info(pe(tmp_path / "a.exe", b".text", section)))


def target(path: Path) -> tuple:
    """The sample's own fields as the report has them, and what `incomplete` says."""
    cut: dict = {}
    return _target(TargetOs.WINDOWS, path, "", cut=cut)["file"], cut.get("incomplete", [])


def importing(path: Path, *descriptors: tuple) -> Path:
    """A PE with an import descriptor for each (DLL, function), in this order."""
    data = bytearray(pe(path, b".text", b".idata").read_bytes())
    at, rva = 0x600, 0x2000
    texts = 20 * (len(descriptors) + 1)
    table = b""
    rest = bytearray()
    for dll, function in descriptors:
        thunk = texts + len(rest)
        name = thunk + 16
        rest += struct.pack("<QQ", rva + name, 0) + b"\0\0" + function + b"\0"
        table += struct.pack("<5L", rva + thunk, 0, 0, rva + texts + len(rest), rva + thunk)
        rest += dll + b"\0"
    body = table + bytes(20) + rest
    data[at:at + len(body)] = body
    struct.pack_into("<LL", data, 0x40 + 24 + 112 + 8, rva, len(table) + 20)
    path.write_bytes(data)
    return path


def test_a_dll_named_twice_has_the_functions_of_both(tmp_path):
    """The second descriptor stood in the place of the first."""
    info = static.pe_info(importing(tmp_path / "a.exe", (b"KERNEL32.dll", b"CreateRemoteThread"), (b"USER32.dll", b"MessageBoxA"),
                                    (b"KERNEL32.dll", b"GetTickCount"), (b"USER32.drv", b"Other")))
    assert {k: (v["dll"], [f["name"] for f in v["imports"]]) for k, v in info["imports"].items()} == {
        "KERNEL32": ("KERNEL32.dll", ["CreateRemoteThread", "GetTickCount"]), "USER32": ("USER32.dll", ["MessageBoxA"]),
        "USER32.drv": ("USER32.drv", ["Other"])}
    assert info["imported_dll_count"] == 3


def test_a_signature_that_is_not_read_is_said(tmp_path):
    """The list of signers is empty for it as for a file without one."""
    signed, said = target(pe(tmp_path / "a.exe", b".text", b".rdata", signature=0x100))
    assert signed["pe"]["digital_signers"] == [] and ["who signed" in e["what"] for e in said] == [True]
    assert target(pe(tmp_path / "b.exe", b".text", b".rdata"))[1] == []


def overlapping(path: Path, sections: int, content: bytes) -> Path:
    """A PE whose `sections` all hold the same `content`, each from a little further on."""
    data = bytearray(pe(path, *(b"s%d" % i for i in range(sections))).read_bytes()[:0x400 + 40 * sections])
    at = len(data) + -len(data) % 0x200
    for i in range(sections):
        struct.pack_into("<LL", data, 328 + 40 * i + 16, len(content), at + 0x200 * i)
    path.write_bytes(data.ljust(at, b"\0") + content + bytes(0x200 * sections))
    return path


def test_sections_over_the_same_bytes_do_not_cost_the_job_its_time(tmp_path):
    content = bytes(range(256)) * (4 << 10)     # 1 MiB; 200 times that is half a minute
    began = time.thread_time()
    file, said = target(overlapping(tmp_path / "a.exe", 200, content))
    assert time.thread_time() - began < 10
    assert len(file["pe"]["sections"]) == 200 and file["pe"]["sections"][0]["entropy"] == "8.00"
    [entry] = said
    assert "entropy" in entry["what"] and entry["count"] == sum("entropy" not in s for s in file["pe"]["sections"]) > 190


def test_an_ordinary_program_has_every_entropy_and_nothing_is_missing(tmp_path):
    file, said = target(pe(tmp_path / "a.exe", b".text", b".rdata", b".data"))
    assert [s["entropy"] for s in file["pe"]["sections"]][1:] == ["0.00", "0.00"] and said == []


def test_a_pe_that_cannot_be_read_is_not_one_with_nothing_to_find(tmp_path, monkeypatch):
    broken = pe(tmp_path / "a.exe", b".text")
    broken.write_bytes(broken.read_bytes()[:0x60])
    file, said = target(broken)
    assert "pe" not in file and ["PE" in e["what"] for e in said] == [True]
    # Not one at all
    dos = tmp_path / "dos.exe"
    dos.write_bytes(b"MZ" + bytes(200))
    assert target(dos)[1] == []

    def endless(*_, **__):
        while True:
            pass
    monkeypatch.setattr(static, "MAX_PE_SECONDS", 1)
    monkeypatch.setattr(static.pefile, "PE", endless)
    [entry] = target(pe(tmp_path / "b.exe", b".text"))[1]
    assert "ended after 1 s" in entry["why"]


def test_a_long_text_in_utf_16_is_read_like_any_other(tmp_path):
    """`re` kept 33 bytes for each byte of it: 90 MB ran the child out of its memory, and the strings were gone without a word."""
    log = tmp_path / "log.txt"
    log.write_bytes("abcdefgh".encode("utf-16-le") * (256 << 10))
    tracemalloc.start()
    facts = static.file_static(log)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert facts["strings_total"] == 1 and peak < 8 * log.stat().st_size


def test_static_facts_that_could_not_be_read_are_in_incomplete(tmp_path, monkeypatch):
    def out_of_memory(*_):
        raise MemoryError
    monkeypatch.setattr(static, "_strings", out_of_memory)
    file, said = target(pe(tmp_path / "a.exe", b".text"))
    assert "static" not in file and ["MemoryError" in e["why"] for e in said] == [True]


def test_the_first_lines_of_a_script_and_none_of_a_binary(tmp_path):
    script, binary = tmp_path / "a.bat", tmp_path / "a.bin"
    script.write_bytes(b"@echo off\r\necho hello\r\n")
    binary.write_bytes(b"\x01\x02\x00\x03" * 100)
    assert static.file_static(script)["text"].startswith("@echo off")
    assert not static.file_static(binary).get("text")


def test_no_module_defines_a_function_twice():
    """The later one takes the place of the first for every caller, without a word."""
    twice = []
    for path in sorted(PACKAGE.rglob("*.py")):
        if "data" in path.relative_to(PACKAGE).parts:
            continue
        tree = ast.parse(path.read_text())
        for scope in [tree, *(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef))]:
            seen = set()
            for node in scope.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not node.decorator_list:
                    if node.name in seen:
                        twice.append(f"{path.relative_to(PACKAGE)}:{node.lineno} {node.name}")
                    seen.add(node.name)
    assert not twice
