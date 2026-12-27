"""The header fields of a PE as the signatures read them (cape_plugin/static.py, pe_info).

2026-12-27: `static._text` was defined twice from 2026-11-14 on, and the later one, for the first lines of a script, is
None for bytes with a NUL. Every section name shorter than eight characters was null in the report, every PDB path was
null, and twelve signatures raised on every Windows program, the packers' among them; a thirteenth raised for `osversion`,
which was never written. The jobs were `completed` and the failures were in a list nobody read.
"""
from __future__ import annotations

import ast
import struct
from pathlib import Path

import pytest

from sandboxd.postprocessing.plugins.cape_plugin import static
from sandboxd.postprocessing.plugins.cape_plugin.plugins import list_plugins
from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection

pytest.importorskip("pefile")
PACKAGE = Path(static.__file__).resolve().parents[3]
PDB = b"C:\\build\\Release\\tool.pdb"


def pe(path: Path, *names: bytes, osversion=(6, 1), pdb: bytes = PDB) -> Path:
    """A PE32+ with a section of each name, as a linker writes it: padded with NULs to eight bytes."""
    debug_at = 0x1000
    codeview = b"RSDS" + bytes(16) + struct.pack("<L", 1) + pdb + b"\0"
    directory = struct.pack("<LLHHLLLL", 0, 0, 0, 0, 2, len(codeview), debug_at + 28, 0x400 + 28)
    body = (directory + codeview).ljust(0x200, b"\0")
    directories = [(0, 0)] * 16
    directories[6] = (debug_at, 28)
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
