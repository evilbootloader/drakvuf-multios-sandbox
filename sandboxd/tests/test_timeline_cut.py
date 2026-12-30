"""Text a timeline row had no room for is said: in the text, on the row and in the index.

The platform's search reads the rows' text alone. A path or host behind some padding, or behind other arguments, was
cut without a word and the search said that no row holds it (until 2026-12-29).
"""
from __future__ import annotations

import json

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import timeline
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_split import BASE, rec, write_trace
from sandboxd.tests.test_cape_timeline import _rows, cape_analysis

VALUE, TEXT = timeline.MAX_VALUE_CHARS, timeline.MAX_TEXT_CHARS
LONG = "C:\\" + "a" * VALUE + "\\evil.example"
CLASSES = "\\Software\\Microsoft\\Ole\\FeatureDevelopmentProperties"
KEY = "\\REGISTRY\\USER\\S-1-5-21-889034223-433144579-4196888248-1000_CLASSES\\LOCAL SETTINGS" + CLASSES


def named(**values):
    return timeline.call_text([{"name": n, "value": v} for n, v in values.items()])


def test_a_value_without_room_is_marked():
    shown = named(FileName=LONG, remoteip="203.0.113.7")
    assert shown == {"text": f"FileName={LONG[:VALUE]}{timeline.CUT} remoteip=203.0.113.7", "cut": True}


def test_arguments_without_room_are_marked():
    over = {f"a{i}": "b" * 200 for i in range(TEXT // 200)}
    text = " ".join(f"{n}={v}" for n, v in over.items())
    assert named(**over) == named(**over, host="evil.example") == named(**over, remoteport="0x1bb")
    assert named(**over) == {"text": text[:TEXT] + timeline.CUT, "cut": True}
    assert len(named(**over)["text"]) <= 1024       # what the platform reads of a row


def test_an_ordinary_registry_call_has_room():
    """The key as the call has it, as the engine and as the report name it: from a recorded run."""
    shown = named(ObjectAttributes=KEY, Key=KEY, FullName="HKEY_CURRENT_USER\\Software\\Classes\\LOCAL SETTINGS" + CLASSES)
    assert "cut" not in shown and shown["text"].endswith("FeatureDevelopmentProperties")


def test_a_row_that_holds_all_of_it_is_not():
    """Also where only numbers, which no row has, come after the last text there was room for."""
    assert named(FileName="C:\\x", Size="4096") == {"text": "FileName=C:\\x"}
    full = {f"a{i}": "b" * 196 for i in range(TEXT // 200)}     # with their names and spaces 200 each, but for the last space
    full["a0"] += "b"
    assert named(**full, Handle="0x7ffa544cfe94", Flags=3) == {"text": " ".join(f"{n}={v}" for n, v in full.items())}


def test_the_index_counts_them_by_process(tmp_path):
    job = write_trace(tmp_path, *BASE,
                      rec("filetracer", 0x11, 100, method="NtCreateFile", FileName="\\??\\" + LONG, FileHandle="0x60"),
                      rec("filetracer", 0x12, 100, method="NtCreateFile", FileName="\\??\\C:\\short", FileHandle="0x64"),
                      rec("rootkitmon", 0x13, 4, Type="ssdt", Message="m" * (TEXT + 1)))
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                           CapeConfigSection(capa=False, signatures=False, compress_trace=False))
    cut = [r for r in _rows(job) if r.get("cut")]
    assert all(timeline.CUT in r["text"] for r in cut) and {r["plugin"] for r in cut} == {"filetracer", "rootkitmon"}
    [mine] = {str(r["seqid"]) for r in cut if r["seqid"] is not None}
    assert json.loads((job / timeline.TIMELINE_INDEX).read_text())["cut"] == {mine: 1, "-1": 1}
