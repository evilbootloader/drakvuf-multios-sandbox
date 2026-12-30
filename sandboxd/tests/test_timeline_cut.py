"""Text a timeline row had no room for is said: in the text, on the row and in the index.

The platform's search reads the rows' text alone. A path or host behind 120 characters of padding, or behind 320 of other arguments,
was cut without a word and the search said that no row holds it (until 2026-12-29).
"""
from __future__ import annotations

import json

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import timeline
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_split import BASE, rec, write_trace
from sandboxd.tests.test_cape_timeline import _rows, cape_analysis

LONG = "C:\\" + "a" * 200 + "\\evil.example"


def named(**values):
    return timeline.call_text([{"name": n, "value": v} for n, v in values.items()])


def test_a_value_without_room_is_marked():
    shown = named(FileName=LONG, remoteip="203.0.113.7")
    assert shown == {"text": f"FileName={LONG[:timeline.MAX_VALUE_CHARS]}{timeline.CUT} remoteip=203.0.113.7", "cut": True}


def test_arguments_without_room_are_marked():
    four = {f"a{i}": "b" * 100 for i in range(4)}
    assert named(**four, host="evil.example") == {"text": " ".join(f"{n}={v}" for n, v in four.items())[:320] + timeline.CUT, "cut": True}
    three = {f"a{i}": "b" * 104 for i in range(3)}      # 3 * 108: over the row's by their own length
    assert named(**three)["cut"] and named(**three, remoteport="0x1bb")["cut"]


def test_a_row_that_holds_all_of_it_is_not():
    """Also where only numbers, which no row has, come after the last text there was room for."""
    assert named(FileName="C:\\x", Size="4096") == {"text": "FileName=C:\\x"}
    full = {"a": "b" * 118, "c": "d" * 118, "e": "f" * 76}
    assert named(**full, Handle="0x7ffa544cfe94", Flags=3) == {"text": " ".join(f"{n}={v}" for n, v in full.items())}


def test_the_index_counts_them_by_process(tmp_path):
    job = write_trace(tmp_path, *BASE,
                      rec("filetracer", 0x11, 100, method="NtCreateFile", FileName="\\??\\" + LONG, FileHandle="0x60"),
                      rec("filetracer", 0x12, 100, method="NtCreateFile", FileName="\\??\\C:\\short", FileHandle="0x64"),
                      rec("rootkitmon", 0x13, 4, Type="ssdt", Message="m" * 400))
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                           CapeConfigSection(capa=False, signatures=False, compress_trace=False))
    cut = [r for r in _rows(job) if r.get("cut")]
    assert all(timeline.CUT in r["text"] for r in cut) and {r["plugin"] for r in cut} == {"filetracer", "rootkitmon"}
    [mine] = {str(r["seqid"]) for r in cut if r["seqid"] is not None}
    assert json.loads((job / timeline.TIMELINE_INDEX).read_text())["cut"] == {mine: 1, "-1": 1}
