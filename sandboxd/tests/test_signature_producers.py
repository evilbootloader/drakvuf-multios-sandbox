"""A signature that waits for something nobody writes says "no match" of every sample: it is not run, or the report says what was not read."""
from __future__ import annotations

import inspect
import re
from pathlib import Path

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import load_signatures, plugins
from sandboxd.postprocessing.plugins.cape_plugin.filetype import sniff
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection
from sandboxd.tests.windows_records import cape_analysis, fresh_loader  # noqa: F401 - a fixture

ROOT = Path(cape_analysis.__file__).resolve().parents[3]
CAPE = ROOT / "sandboxd" / "postprocessing" / "plugins" / "cape_plugin"
# Asked for by a signature that has another name for it, or another way to match
ALTERNATIVES = {
    "Javascript", "MemType", "ObjectAttributesName", "ExistedBefore", "VectorHandler", "lpDriverName", "pwszTaskFolderName", "pwszTaskName",
}
# The signatures' to mend: what they ask for is in the calls under another name, or could be hooked
SIGNATURES_OWN = {"antisandbox_check_userdomain", "dllload_suspicious_directory", "modify_zoneid_ads", "stealth_system_procname"}
READ = re.compile(r"""get_(?:raw_)?argument\(\s*call,\s*["'](\w+)["']""")


def test_every_argument_a_signature_waits_for_has_a_writer(fresh_loader):  # noqa: F811
    cfg = CapeConfigSection()
    if not (Path(cfg.community) / "modules" / "signatures").is_dir() or not (ROOT / "drakvuf" / "src" / "plugins").is_dir():
        pytest.skip("the community checkout or the engine is not here")
    load_signatures(cfg.community)
    written = set()
    for file in [*(ROOT / "sandboxd" / "data").glob("*hooks*.txt"), *CAPE.rglob("*.py"), *(CAPE / "data").glob("*.json"),
                 *(p for p in (ROOT / "drakvuf" / "src" / "plugins").rglob("*") if p.suffix in (".cpp", ".h"))]:
        written.update(re.findall(r"\w+", file.read_text(errors="replace")))
    waits = {}
    for signature in plugins.list_plugins("signatures"):
        if signature.enabled and signature.name not in cfg.signatures_disabled:
            missing = set(READ.findall(inspect.getsource(signature))) - written - ALTERNATIVES
            if missing:
                waits[signature.name] = missing
    assert {name: missing for name, missing in waits.items() if name not in SIGNATURES_OWN} == {}


def dotnet():
    """An i386 PE with a CLR header (filetype._pe), as file(1) words it."""
    head = bytearray(0x400)
    head[:2], head[0x3C] = b"MZ", 0x80
    head[0x80:0x84] = b"PE\0\0"
    head[0x84:0x86], head[0x94:0x96], head[0x98:0x9A] = b"\x4c\x01", b"\xe0\x00", b"\x0b\x01"
    head[0x98 + 68] = 2
    head[0x98 + 92] = 16
    head[0x98 + 96 + 14 * 8 + 1] = 0x20
    return bytes(head)


OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600)


@pytest.mark.parametrize("name, content, said", [
    ("a.exe", dotnet(), ".NET"), ("a.doc", OLE, "macros"), ("a.docm", b"PK\x03\x04" + bytes(60), "macros"), ("a.rtf", b"{\\rtf1 x}", "macros"),
    ("a.pdf", b"%PDF-1.4\n", "PDF"), ("a.jar", b"PK\x03\x04" + bytes(60), "Java"),
    ("a.msi", OLE, None), ("a.sh", b"#!/bin/sh\necho\n", None), ("a.zip", b"PK\x03\x04" + bytes(60), None)])
def test_a_file_that_nothing_reads_is_said_to_be_unread(tmp_path, monkeypatch, name, content, said):
    monkeypatch.setattr(cape_analysis.FileInfo, "describe", lambda self, path: {"type": sniff(path)})
    (tmp_path / name).write_bytes(content)
    cut = {}
    cape_analysis._target(TargetOs.WINDOWS, tmp_path / name, "", cut=cut)
    notes = [n["what"] for n in cut.get("incomplete", []) if "cannot match" in n["why"]]
    assert (len(notes) == 1 and said in notes[0]) if said else notes == []
