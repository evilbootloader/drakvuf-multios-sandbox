"""The .NET methods a sample ran are read out of files the sample made: such a file costs their names, never the report."""
from __future__ import annotations

import json
import struct

import pytest

from sandboxd.postprocessing import clrjit
from sandboxd.tests.test_cape_noise import SAMPLE, launched
from sandboxd.tests.test_cape_split import cape_analysis, rec, write_trace
from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig

BODY = bytes.fromhex("0202")        # two bytes of IL
TYPEDEF, METHODDEF = 2, 6


def assembly(method: str = "Run", types: bool = True, methods: int = 1) -> bytes:
    """A managed PE32 of one section. `types`: whether it has the TypeDef table every compiler writes."""
    base = 0x2000
    names = b"\0Stage\0Loader\0" + method.encode() + b"\0"
    method_name, code = 14, base + 72
    body = bytes([len(BODY) << 2 | 2]) + BODY + b"\0"
    rows = {METHODDEF: struct.pack("<IHHHHH", code, 0, 0x16, method_name, 0, 1) * methods}
    if types:
        rows[TYPEDEF] = struct.pack("<IHHHHH", 1, 1, 7, 0, 1, 1)
    count = {TYPEDEF: 1, METHODDEF: methods}
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, sum(1 << t for t in rows), 0)
    tables += b"".join(struct.pack("<I", count[t]) for t in sorted(rows)) + b"".join(rows[t] for t in sorted(rows))
    tables += bytes(-len(tables) % 4)
    names += bytes(-len(names) % 4)
    version = b"v4.0.30319\0\0"
    head = 16 + len(version) + 4 + 12 + 20
    root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version + struct.pack("<HH", 0, 2)
    root += struct.pack("<II", head, len(tables)) + b"#~\0\0"
    root += struct.pack("<II", head + len(tables), len(names)) + b"#Strings\0\0\0\0"
    metadata = root + tables + names
    cor = struct.pack("<IHHIIII", 72, 2, 5, code + len(body), len(metadata), 1, 0) + bytes(48)
    section = cor + body + metadata
    raw = len(section) + -len(section) % 512
    optional = struct.pack("<HBBIIIIII", 0x10B, 8, 0, raw, 0, 0, 0, base, 0)
    optional += struct.pack("<IIIHHHHHHIIIIHHIIIIII", 0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0,
                            base + raw + -raw % 0x1000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    directories = bytearray(16 * 8)
    struct.pack_into("<II", directories, 14 * 8, base, 72)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional) + len(directories), 0x2102)
    header = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + coff + optional + directories
    header += b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(section), base, raw, 0x200, 0, 0, 0, 0, 0x60000020)
    return header.ljust(0x200, b"\0") + section.ljust(raw, b"\0")


def report(tmp_path, files: dict) -> dict:
    """The report of a job whose sample compiled the one method of `assembly`, with `files` in extracted/."""
    compiled = rec("apimon", 0x20, 130, Event="api_called", Method=clrjit.JIT_API, ReturnValue="0x0", Arguments=[
        f"Info=0x1f0:{{ftn=0x1,scope=0x2,il=0x20001050,size={len(BODY)},code={BODY.hex()}}}", "NativeEntry=0x7ff0"])
    job = write_trace(tmp_path, *launched(compiled))
    (job / "extracted").mkdir()
    for name, content in files.items():
        (job / "extracted" / name).write_bytes(content)
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                           CapeConfigSection(capa=False, signatures=False, compress_trace=False))
    return json.loads((job / "cape_results.json").read_bytes())


def test_a_program_without_a_type_table_costs_its_own_names_only(tmp_path):
    results = report(tmp_path, {"a.mm": assembly(types=False), "b.mm": assembly("Decrypt") + bytes(512)})
    assert SAMPLE.rsplit("\\", 1)[1] in {p["process_name"] for p in results["behavior"]["processes"]}
    [method] = results["dotnet_jit"]["methods"]
    assert (method["method"], method["assembly"]) == ("Loader.Stage::Decrypt", "b.mm")
    [said] = [e for e in results["incomplete"] if ".NET" in e["what"]]
    assert said["count"] == 1 and "could not be read" in said["why"]


def test_a_program_that_takes_too_long_to_read_is_said(tmp_path, monkeypatch):
    (tmp_path / "x.mm").write_bytes(assembly())
    clrjit.method_bodies(tmp_path / "x.mm")         # the parser's import is not what is timed
    monkeypatch.setattr(clrjit, "MAX_SECONDS", 2)
    read = clrjit.method_bodies

    def slow(path):
        while path.name == "b.mm":
            pass
        return read(path)
    monkeypatch.setattr(clrjit, "method_bodies", slow)
    results = report(tmp_path, {"a.mm": assembly("First"), "b.mm": assembly() + bytes(512), "c.mm": assembly() + bytes(1024)})
    assert results["dotnet_jit"]["methods"][0]["method"] == "Loader.Stage::First"
    [said] = [e for e in results["incomplete"] if ".NET" in e["what"]]
    assert said["count"] == 2 and "time" in said["why"]


@pytest.mark.parametrize("where", ["add", "_read_bodies"])
def test_whatever_the_timeline_raises_the_report_is_written(tmp_path, monkeypatch, where):
    def broken(*_):
        raise RuntimeError("no such thing")
    monkeypatch.setattr(clrjit.Timeline, where, broken)
    results = report(tmp_path, {})
    assert results["behavior"]["processes"] and "dotnet_jit" not in results
    assert [f["key"] for f in results["statistics"]["processing_failures"]] == ["dotnet_jit"]
    [said] = [e for e in results["incomplete"] if "dotnet_jit" in e["what"]]
    assert "no such thing" in said["why"]
