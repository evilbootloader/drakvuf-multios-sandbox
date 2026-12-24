"""A file YARA did not get through is not a file without a match.

2026-12-24: one rule set of the lab costs 12 s per MiB of a crafted file. Its
scan ran into the minute's limit and the report said "no hits"; thirty such
files were the whole of the postprocessing child's time, and there was no report.
"""
from __future__ import annotations

import gzip
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

pytest.importorskip("yara_x")

from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import modules  # noqa: E402
from sandboxd.tests.test_cape_noise import (  # noqa: E402
    BASE, CapeConfigSection, PostprocessContext, PostprocessingConfig, cape_analysis, rec, write_trace,
)

# About 6 s over a file that holds SLOW, nothing over any other, and never a match
SLOW = """
rule slow { strings: $a = "SLOW" condition: $a and
  not for all i in (0..400000): (for all j in (0..1000): ((uint8(j % 8) + i * j) % 7 < 7)) }
rule marker { strings: $a = "MARKER" condition: $a }
"""


@pytest.fixture
def job(tmp_path):
    rules, community = tmp_path / "rules", tmp_path / "community"
    rules.mkdir()
    (rules / "general.yar").write_text(SLOW)
    family = community / "data" / "yara" / "CAPE"
    family.mkdir(parents=True)
    (family / "F.yar").write_text('rule F { meta: cape_type = "F Payload" strings: $a = "SLOW" condition: $a }')
    config = PostprocessingConfig()
    config.yara.rules_directory = rules

    def run(files: dict, sample: bytes = b"MARKER sample") -> dict:
        """The report of a job that left `files`: name -> content, by the directory they are in."""
        d = tmp_path / "job"
        records = list(BASE)
        for name, data in files.items():
            path = d / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            if name.startswith("extracted/"):
                records.append(rec("fileextractor", 0x900 + len(records), 100, method="close", DumpFile=str(path),
                                   FileName=f"/tmp/{path.name}"))
            elif name.startswith("dumps/"):
                records.append(rec("memdump", 0x900 + len(records), 100, method="write", DumpFilename=path.name,
                                   DumpPID=100, DumpAddr=hex(len(records) << 12), DumpSize="0x1000"))
            else:
                path.with_name(path.name + ".metadata").write_text(json.dumps(
                    {"DataFileName": path.name, "PID": 100, "ProcessName": "bot", "Compression": "gzip"}))
        d.mkdir(exist_ok=True)
        write_trace(d, *records)
        (tmp_path / "staged").mkdir()
        (tmp_path / "staged" / "s.bin").write_bytes(sample)
        return cape_analysis.run_cape(
            PostprocessContext(d, config, TargetOs.UBUNTU),
            CapeConfigSection(capa=False, signatures=False, compress_trace=False, community=community),
            tmp_path / "staged" / "s.bin")
    run.rules, run.family = rules, family
    return run


def limits(monkeypatch, one: int, seconds: int) -> None:
    if hasattr(modules, "Scans"):
        monkeypatch.setattr(modules.Scans, "MAX_ONE", one)
        monkeypatch.setattr(modules.Scans, "MAX_SECONDS", seconds)


def yara_notes(results: dict) -> list:
    return [(e["what"], e["count"]) for e in results.get("incomplete", []) if "YARA" in e["what"]]


def names(entry: dict, key: str = "yara") -> list:
    return [h["name"] for h in entry[key]]


def test_a_scan_that_ran_out_of_time_says_so_wherever_the_file_is(job, monkeypatch):
    limits(monkeypatch, 1, 600)
    results = job({"extracted/a": b"SLOW MARKER a", "extracted/b": b"MARKER b",
                   "procdumps/procdump.0": gzip.compress(b"SLOW dump"), "dumps/r0": b"SLOW region", "dumps/r1": b"MARKER r"},
                  sample=b"SLOW sample")
    a, b = sorted(results["dropped"], key=lambda e: e["name"])
    [dump], [memory] = results["procdump"], results["procmemory"]
    for entry in (results["target"]["file"], a, dump, memory, memory["address_space"][0]):
        assert "not finished in 1 s" in entry["scan_error"]
    # What the other rule set found is there all the same
    assert names(a) == [] and names(a, "cape_yara") == ["F"] and names(dump, "cape_yara") == ["F"]
    assert names(b) == ["marker"] and "scan_error" not in b and "scan_error" not in memory["address_space"][1]
    assert yara_notes(results) == [("YARA scans", 4)]


def test_the_same_content_is_scanned_once(job, monkeypatch):
    scanned = []
    real = modules.yara_x.Scanner

    class Counting:
        def __init__(self, rules):
            self.scanner = real(rules)

        def set_timeout(self, seconds):
            self.scanner.set_timeout(seconds)

        def scan_file(self, path):
            scanned.append(Path(path).read_bytes())
            return self.scanner.scan_file(path)

    monkeypatch.setattr(modules.yara_x, "Scanner", Counting)
    same = b"MARKER twice"
    results = job({"extracted/a": same, "extracted/b": same, "dumps/r0": same, "dumps/r1": same,
                   "procdumps/procdump.0": gzip.compress(same, mtime=1), "procdumps/procdump.1": gzip.compress(same, mtime=2)},
                  sample=same)
    assert len(scanned) == 2, "one for each of the two rule sets"
    assert names(results["target"]["file"]) == names(results["dropped"][0]) == ["marker"]
    assert [names(e) for e in results["procdump"]] == [["marker"]] * 2
    assert names(results["procmemory"][0]) == ["marker"] and yara_notes(results) == []


def test_slow_files_do_not_take_the_time_of_the_whole_job(job, monkeypatch):
    """And an ordinary file after them is still scanned while there is time."""
    limits(monkeypatch, 60, 8)
    files = {f"extracted/a{i}": b"SLOW file %d" % i for i in range(4)}
    began = time.monotonic()
    results = job({**files, "extracted/z": b"MARKER z"})
    took = time.monotonic() - began
    by_name = {e["name"][0]: e for e in results["dropped"]}
    assert all("not finished in" in by_name[f"a{i}"]["scan_error"] for i in range(4)), took
    assert names(by_name["z"]) == ["marker"] and "scan_error" not in by_name["z"]


def test_what_comes_after_the_time_is_used_up_is_said(job, monkeypatch):
    limits(monkeypatch, 60, 2)
    results = job({**{f"extracted/a{i}": b"SLOW file %d" % i for i in range(4)}, "extracted/z": b"MARKER z",
                   "procdumps/procdump.0": gzip.compress(b"MARKER dump")})
    late = {e["name"][0]: e for e in results["dropped"]}["z"]
    assert "used up" in late["scan_error"] and late["yara"] == [] and late["sha256"]
    assert "used up" in results["procdump"][0]["scan_error"]
    assert any(e["limit"] == 2 and e["count"] >= 3 for e in results["incomplete"] if e["what"] == "YARA scans")


@pytest.mark.parametrize("break_it", ["empty", "wrong"])
def test_rules_that_are_not_there_are_not_no_match(job, break_it):
    if break_it == "empty":
        (job.rules / "general.yar").unlink()
    else:
        (job.rules / "general.yar").write_text("rule {")
    results = job({"extracted/a": b"SLOW MARKER"})
    assert names(results["dropped"][0], "cape_yara") == ["F"]
    assert yara_notes(results) == [("YARA scans with the general rules", None)]
