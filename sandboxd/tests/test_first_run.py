"""What only the first of two runs did is in the report of the second (sandboxd/postprocessing/first_run.py).

The second run replaces the first, whose files are deleted: a sample that left itself a mark the first time, and did nothing
the second, had a clean report of what the host had recorded as malicious.
"""
from __future__ import annotations

import json
import sys
import time

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing import first_run as F
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests import test_stagehints as H
from sandboxd.tests import test_stages as S
from sandboxd.tests.fake import Completed
from sandboxd.tests.windows_trace import DESKTOP, SAMPLE, TEMP, Trace, cape_analysis

NONE = {kind: [] for kind in F.KINDS}


def compared(first: dict, second: dict, past=None) -> dict:
    return F.compare({"seen": {**NONE, **first}, "past": past or {}}, {**NONE, **second})


# --- the comparison ----------------------------------------------------------------------------------------------------------

def test_what_only_the_first_run_had_is_listed():
    first = {"signatures": [{"name": "ransom", "description": "d", "severity": 3}, {"name": "sleeps", "description": "d", "severity": 1}],
             "hosts": ["198.51.100.7:443", "evil.example"], "files": ["C:\\a.txt", "C:\\b.txt"], "registry": ["HKLM\\Run\\x"]}
    out = compared(first, {"signatures": first["signatures"][1:], "files": ["c:\\A.TXT"], "hosts": ["198.51.100.8:443"]})
    assert out["missing"] == {"signatures": first["signatures"][:1], "processes": [], "files": ["C:\\b.txt"],
                              "hosts": ["198.51.100.7:443", "evil.example"],     # another address is another host
                              "registry": ["HKLM\\Run\\x"]}
    assert out["had"]["files"] == [2, 1] and not (out["more"] or out["renamed"] or out["not_compared"])


def test_a_name_made_anew_is_the_same_file_and_is_counted():
    first = [TEMP + "\\nsk3F2A.tmp", TEMP + "\\__PSScriptPolicyTest_errrp3pn.jby.ps1", "C:\\x\\cache.bin.vFk25O"]
    again = [TEMP + "\\nsb91C0.tmp", TEMP + "\\__PSScriptPolicyTest_xmp3oz4x.yyc.ps1", "C:\\x\\cache.bin.a8K1zz"]
    out = compared({"files": first}, {"files": again})
    assert out["missing"]["files"] == [] and out["renamed"] == {"files": 3}


@pytest.mark.parametrize("now,missing", [
    (["C:\\x\\stage1.exe"], ["C:\\x\\stage2.exe"]),                     # the second is not the first under another name
    (["C:\\x\\stage1.exe", "C:\\y\\stage9.exe"], ["C:\\x\\stage2.exe"]),  # nor one of another folder
    (["C:\\x\\stage1.exe", "C:\\x\\log2.exe"], ["C:\\x\\stage2.exe"]),
    (["C:\\x\\stage1.exe", "C:\\x\\stage7.exe"], [])])
def test_one_name_stands_for_one(now, missing):
    out = compared({"files": ["C:\\x\\stage1.exe", "C:\\x\\stage2.exe"]}, {"files": now})
    assert out["missing"]["files"] == missing


def test_every_list_has_an_end_and_says_what_is_past_it():
    first = {"files": [f"C:\\{'ab'[i % 2]}\\{'x' * i}" for i in range(1, 1000)]}
    out = compared(first, {}, past={"files": 7, "registry": 2})
    assert len(out["missing"]["files"]) == F.MAX_LISTED and out["more"] == {"files": 999 - F.MAX_LISTED}
    assert out["not_compared"] == {"files": 7, "registry": 2} and out["had"]["files"] == [1006, 0]


def test_a_long_text_is_cut_and_still_told_from_another():
    long, other = "powershell " + "a" * 9000 + "1", "powershell " + "a" * 9000 + "2"
    one, two = (F._texts([text]) for text in (long, other))
    assert len(one[0]) <= F.MAX_TEXT and "9012 characters" in one[0] and one != two
    assert F._texts(["b", "a", "b", None, ""]) == ["b", "a"]


# --- of whole runs --------------------------------------------------------------------------------------------------------------

def run_of(tmp_path, name, *, active):
    """The directory of a run in which the sample did its work, or found its mark."""
    trace = Trace().handed_off(DESKTOP + "\\s.exe")
    trace.sets(SAMPLE, "Mark")
    if active:
        trace.create(SAMPLE, 7600, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet")
        trace.loads(7600)
        trace.sets(SAMPLE, "Persistence")
        trace.add("filetracer", SAMPLE, "NtCreateFile", FileName="\\??\\" + TEMP + "\\stage2.exe", DesiredAccess="GENERIC_WRITE",
                  Status="0x0", IoStatusBlock="FILE_CREATED", FileHandle="0x44")
    trace.sets(832, "OfTheGuest")
    directory = tmp_path / name
    directory.mkdir()
    (directory / "trace.log").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in trace.records))
    return directory


def second_report(tmp_path, first, second, **cfg):
    sample, work = tmp_path / "s.exe", tmp_path / "work"
    sample.write_bytes(b"MZ")
    work.mkdir(exist_ok=True)
    if first is not None:
        assert F.main([str(first), "--os", "windows", "--max-mib", "0", "--sample", str(sample), "--out", str(work / F.FIRST_RUN_SEEN)]) == 0
    context = PostprocessContext(second, PostprocessingConfig(), TargetOs.WINDOWS)
    context.work_dir = work
    cape_analysis.run_cape(context, CapeConfigSection(capa=False, compress_trace=False, **cfg), sample)
    return json.loads((second / "cape_results.json").read_text())


def test_a_sample_that_acts_only_once_has_what_it_did_in_the_report(tmp_path):
    first, second = run_of(tmp_path, "one", active=True), run_of(tmp_path, "two", active=False)
    report = second_report(tmp_path, first, second)
    missing = report["first_run"]["missing"]
    assert missing["processes"] == ["vssadmin.exe delete shadows /all /quiet"]
    assert missing["files"] == [TEMP + "\\stage2.exe"]
    assert [key.rsplit("SOFTWARE\\", 1)[-1] for key in missing["registry"]] in (["Persistence"], ["Persistence\\v"], ["Persistence", "Persistence\\v"])
    assert "OfTheGuest" not in json.dumps(report["first_run"])
    gone = {s["name"] for s in missing["signatures"]}
    assert any("shadow" in name or "ransom" in name for name in gone) and not gone & {s["name"] for s in report["signatures"]}
    # The first run's own files are as they were: they may still be the job's result
    assert (first / "trace.log").is_file()


def test_the_comparison_makes_no_score_and_no_signature(tmp_path):
    first = run_of(tmp_path, "one", active=True)
    alone = second_report(tmp_path, None, run_of(tmp_path, "two", active=False))
    beside = second_report(tmp_path, first, run_of(tmp_path, "three", active=False))
    assert "first_run" not in alone and beside["first_run"]["missing"]["signatures"]
    assert [s["name"] for s in alone["signatures"]] == [s["name"] for s in beside["signatures"]]
    assert (alone["malscore"], alone["malstatus"]) == (beside["malscore"], beside["malstatus"])


def test_two_runs_that_do_the_same_have_nothing_missing(tmp_path):
    report = second_report(tmp_path, run_of(tmp_path, "one", active=True), run_of(tmp_path, "two", active=True))
    assert report["first_run"]["missing"] == NONE and report["first_run"]["had"]["signatures"][0] > 0


def test_a_comparison_that_fails_costs_the_report_nothing_else(tmp_path):
    second = run_of(tmp_path, "two", active=False)
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / F.FIRST_RUN_SEEN).write_text('{"seen": ')
    report = second_report(tmp_path, None, second, signatures=False)
    assert "first_run" not in report and any("first_run" in e["what"] for e in report["incomplete"])


# --- the host ---------------------------------------------------------------------------------------------------------------------

def told_of(tmp_path, monkeypatch, how="ok", **lease):
    r, state = H.two_run_runner()
    told = []

    def child(argv):
        assert not state["up"]
        if how == "raises":
            raise OSError("no such program")
        out = argv[argv.index("--out") + 1]
        if how != "empty":
            with open(out, "w") as f:
                f.write("{")
        return Completed(argv=argv, returncode={"ok": 0, "empty": 0}.get(how, -9), stdout="", stderr="", duration=0.0, timed_out=how == "late")
    if how != "ok":
        r.hooks.insert(0, ((sys.executable, "-m", "sandboxd.postprocessing.first_run"), child))

    def look(runner, job_dir, *args, work_dir, **kw):
        cut = work_dir / "incomplete.json"
        told.append(((work_dir / F.FIRST_RUN_SEEN).is_file(), [c["why"] for c in (json.loads(cut.read_text()) if cut.is_file() else [])
                                                               if c["what"] == "a comparison with the first of the two runs"]))
    monkeypatch.setattr(S.S, "postprocess_in_child", look)
    outcome, _ = S.run(tmp_path, runner=r, lease=H.Lease(plugins=H.PLUGINS, **lease))
    assert outcome.state == "completed" and outcome.cleanup_status == "clean"
    return told[0], state


def test_the_first_run_is_analysed_before_the_second_and_after_its_clone(tmp_path, monkeypatch):
    (there, said), state = told_of(tmp_path, monkeypatch)
    argv, = state["first_run"]
    assert there and said == []
    assert argv[3].endswith("/first-run") and argv[argv.index("--os") + 1] == "ubuntu" and argv[argv.index("--vlan") + 1] == "3"
    assert int(argv[argv.index("--max-mib") + 1]) > 0       # the trace is the sample's: a limit, as postprocessing has


@pytest.mark.parametrize("how,why", [("late", "it ran out of time"), ("killed", "making it failed"), ("raises", "making it failed"),
                                     ("empty", "making it failed")])
def test_a_comparison_that_was_not_made_is_said_to_be_missing(tmp_path, monkeypatch, how, why):
    (there, (said,)), _ = told_of(tmp_path, monkeypatch, how)
    assert not there and said.startswith(why)


def test_a_job_of_one_run_has_no_comparison(tmp_path, monkeypatch):
    (there, said), state = told_of(tmp_path, monkeypatch, second_pass=False)
    assert not there and said == [] and state["first_run"] == []


def test_a_job_cancelled_while_the_first_run_is_analysed_ends(tmp_path):
    r, _ = H.two_run_runner()
    api = S.FakeApi()

    def child(argv):
        api.cancel_after = 0
        time.sleep(0.2)
        return Completed(argv=argv, returncode=-2, stdout="", stderr="", duration=0.2)
    r.hooks.insert(0, ((sys.executable, "-m", "sandboxd.postprocessing.first_run"), child))
    cfg = S.config(tmp_path)
    cfg.config_dir.mkdir(parents=True, exist_ok=True)
    cfg.heartbeat_interval = 0.01
    outcome = S.S.Analysis(api, r, cfg).run(H.Lease(plugins=H.PLUGINS), 3)
    assert outcome.state == "cancelled" and outcome.cleanup_status == "clean"
