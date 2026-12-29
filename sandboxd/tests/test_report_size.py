"""The platform shows nothing of a report over 64 MiB. The sample chooses how many things it does and how long their names
are, so what is written is cut to fit, where it is largest, and says so."""
from __future__ import annotations

import json
import os
from pathlib import Path

import orjson
import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import shorten
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_signatures_linux import Trace
from sandboxd.tests.test_cape_split import cape_analysis, write_trace


def report(job: Path, *names: str) -> tuple:
    """The report of a Linux program that opens files of these `names`, and its size."""
    trace = Trace()
    for name in names:
        trace.open(name, flags="0x241")
    write_trace(job, *trace.records)
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.UBUNTU),
                           CapeConfigSection(capa=False, signatures=False))
    written = (job / "cape_results.json").read_bytes()
    return json.loads(written), len(written)


def test_a_flood_of_long_names_is_cut_to_what_the_page_reads(tmp_path, monkeypatch):
    names = [f"/tmp/{n:04d}{'x' * 900}" for n in range(600)]
    names.insert(300, "/etc/cron.d/persist")
    (tmp_path / "whole").mkdir()
    whole, size = report(tmp_path / "whole", *names)
    assert size > 1_500_000 and "incomplete" not in whole
    monkeypatch.setattr(shorten, "MAX_BYTES", 400_000, raising=False)
    (tmp_path / "cut").mkdir()
    cut, size = report(tmp_path / "cut", *names)
    assert size <= 400_000
    files = cut["behavior"]["summary"]["write_files"]
    assert files[0] == names[0] and files[-1] == names[-1] and "/etc/cron.d/persist" in files
    [said] = cut["incomplete"]
    assert "behavior.summary.write_files" in said["what"] and said["limit"] == 400_000 and said["count"] > 600
    # nothing else of it is touched
    def process(results):
        [one] = results["behavior"]["processes"]
        return {k: v for k, v in one.items() if k != "file_activities"}
    assert process(cut) == process(whole) and cut["target"] == whole["target"]


def fitted(doc: dict) -> tuple:
    out = shorten.fitted(doc, lambda value: orjson.dumps(value, option=orjson.OPT_NON_STR_KEYS))
    return out, len(orjson.dumps(out, option=orjson.OPT_NON_STR_KEYS))


def test_a_report_that_fits_is_the_same_object(monkeypatch):
    doc = {"behavior": {"summary": {"files": ["x" * 20_000] * 40}}, "signatures": [{"name": "a", "data": [{"x": 1}]}], 5: None}
    assert fitted(doc)[0] is doc


@pytest.mark.parametrize("doc", [
    # Escapes: six bytes of JSON for each character
    {"behavior": {"encryptedbuffers": [{"buffer": "\x01" * 5000} for _ in range(200)]}},
    # Many lists of one length, one for each process, and none of them large
    {"behavior": {"summary_by_process": {n: {"files": [f"{n}-{i}" * 10 for i in range(20)]} for n in range(1500)}}},
    # A few long texts
    {"behavior": {"summary": {"executed_commands": ["c" * 100_000 + str(n) for n in range(12)]}}},
    # Entries that have lists of their own
    {"dropped": [{"name": [str(n)], "sha256": "0" * 64, "guest_paths": ["/tmp/" + "y" * 200]} for n in range(3000)]},
], ids=["escapes", "per-process", "texts", "outer"])
def test_whatever_is_large_the_findings_stay(monkeypatch, doc):
    monkeypatch.setattr(shorten, "MAX_BYTES", 300_000)
    findings = [{"name": f"finding{n}", "severity": 3, "data": [{"call": n}]} for n in range(50)]
    whole = {**doc, "signatures": findings, "malscore": 7.5, "incomplete": [{"what": "a", "why": "b", "limit": None, "count": None}]}
    before = orjson.dumps(whole, option=orjson.OPT_NON_STR_KEYS)
    out, size = fitted(whole)
    assert size <= 300_000 and out["signatures"] == findings and out["malscore"] == 7.5
    assert len(out["incomplete"]) == 2 and "page reads" in out["incomplete"][1]["why"]
    # A third of the room at least is used, and the document that was given is as it was
    assert size > 100_000 and orjson.dumps(whole, option=orjson.OPT_NON_STR_KEYS) == before


def test_the_budget_is_under_what_the_platform_reads(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "platform"))
    monkeypatch.setenv("DATABASE_URL", os.environ.get("DATABASE_URL") or "postgresql:///unused")
    page = pytest.importorskip("sandbox_platform.cape")
    assert shorten.MAX_BYTES < page.MAX_RESULTS_BYTES and shorten.MAX_TEXT == page.MAX_STRING
