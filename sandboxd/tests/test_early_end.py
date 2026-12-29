"""A trace that ended before its time, or began after the sample did, says so in the report.

The reason was in the manifest's notes, which no page shows but as raw JSON, so a sample that shut its machine down after
two seconds got a `completed` report with nothing in it and nothing said about that.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import guests as G  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd.guests import SampleKind, TargetOs  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_stages as TS  # noqa: E402
from sandboxd.tests.test_analysis_clock import Drakvuf, windows  # noqa: E402

PROCMON = ["syscalls", "procmon"]
SAMPLE = f"/home/{S.config.ANALYSIS_USERNAME}/Desktop/sample.bin"


def exec_record(file: str, command: str) -> str:
    """As in docs/runbooks/21-verify-injection-following.md"""
    return json.dumps({"Plugin": "procmon", "TimeStamp": "1798363660.709115", "PID": 1358, "PPID": 1, "TID": 1358, "UserId": 0,
                       "ProcessName": "/usr/lib/systemd/systemd", "Method": "do_execveat_common", "EventUID": "0x51c0",
                       "ThreadName": "systemd", "CommandLine": command, "ImagePathName": file, "interp": file, "FileName": file},
                      separators=(",", ":")) + "\n"


OURS = (exec_record("/bin/sh", f'/bin/sh -c /usr/bin/sleep 5; exec "$1" sh {SAMPLE}')
        + exec_record("/usr/bin/sleep", "/usr/bin/sleep 5"))


def analyse(tmp_path, monkeypatch, *, rc=0, seconds=None, trace="", timed_out=False, **lease) -> tuple:
    """One Ubuntu run: ([(what, why)] its report is told, the manifest's notes)."""
    told = []

    def look(runner, job_dir, *args, work_dir, **kw):
        cut = work_dir / "incomplete.json"
        told.extend((c["what"], c["why"]) for c in (json.loads(cut.read_text()) if cut.is_file() else []))

    monkeypatch.setattr(S, "postprocess_in_child", look)
    r = TS.runner_ready()
    r.hook(("drakvuf",), lambda argv: Completed(argv=argv, returncode=rc, stdout=trace, stderr="", timed_out=timed_out,
                                               duration=120.0 if seconds is None else seconds))
    outcome, _ = TS.run(tmp_path, runner=r, lease=TS.FakeLease(**lease))
    assert outcome.state == "completed"
    return told, outcome.manifest.get("notes") or ""


@pytest.mark.parametrize("rc,seconds,says", [
    (11, 12.0, "the analysis machine was shut down or restarted after 12 of 120 s"),
    (10, 12.0, "the analysis machine crashed after 12 of 120 s"),
    (3, 4.0, "the sample was not started"),
    (4, 4.0, "the sample was not started"),
    (1, 30.0, "DRAKVUF ended it after 30 of 120 s with an error (exit 1)"),
    (-11, 30.0, "DRAKVUF crashed (signal 11) after 30 of 120 s"),
    (0, 30.0, "DRAKVUF ended it after 30 of 120 s and gave no reason"),
    (7, 151.0, "it ran its time")])
def test_a_trace_that_is_not_whole_is_in_the_report(tmp_path, monkeypatch, rc, seconds, says):
    told, notes = analyse(tmp_path, monkeypatch, rc=rc, seconds=seconds)
    assert [what for what, _ in told] == ["the trace"] and told[0][1].startswith(says)
    assert "not complete: the trace" in notes
    if rc == 11:        # what a sample asked for is not our failure
        assert not any(word in told[0][1] for word in ("error", "failed", "DRAKVUF"))


def test_a_trace_that_was_killed_is_in_the_report(tmp_path, monkeypatch):
    told, _ = analyse(tmp_path, monkeypatch, rc=-9, seconds=190.0, timed_out=True)
    assert [what for what, _ in told] == ["the trace"] and "was killed" in told[0][1]


def test_a_whole_trace_says_nothing(tmp_path, monkeypatch):
    assert analyse(tmp_path, monkeypatch) == ([], "")


@pytest.mark.parametrize("trace,seen", [
    (OURS + exec_record(SAMPLE, SAMPLE), True),
    (OURS + exec_record("/bin/sh", f"/bin/sh {SAMPLE}"), True),     # a script with no `#!`, which dash runs
    (OURS, False), ("", False), (OURS + exec_record(SAMPLE + "2", SAMPLE + "2"), False)])
def test_an_ubuntu_sample_that_began_before_the_trace_is_said_to_have(tmp_path, monkeypatch, trace, seen):
    told, _ = analyse(tmp_path, monkeypatch, trace=trace, plugins=PROCMON)
    assert [what for what, _ in told] == ([] if seen else ["the sample's start"])


@pytest.mark.parametrize("lease", [
    {"plugins": ["syscalls"]}, {"plugins": PROCMON, "launch_command": "id"},
    {"plugins": PROCMON, "submitted_filename": "caf\u00e9"}])
def test_nothing_is_said_where_no_record_is_to_be_expected(tmp_path, monkeypatch, lease):
    assert analyse(tmp_path, monkeypatch, **lease)[0] == []


@pytest.mark.parametrize("name,says", [("SteamSetup.exe", "the sample's start"), ("50% & x.exe", "the sample's first seconds")])
def test_a_windows_sample_that_began_before_the_trace_is_said_to_have(tmp_path, name, says):
    j = windows(tmp_path, submitted_filename=name)
    j = S.replace(j, result_dir=tmp_path / "out", options=S.replace(j.options, timeout=1))
    j.result_dir.mkdir()

    class Dom0(TS.FakeRunner):
        def spawn(self, argv, *, stdout_path=None, **kw):
            if argv[0] != "drakvuf":
                return super().spawn(argv, **kw)
            Path(stdout_path).write_text("")
            child = Drakvuf(runs_for=0.3)
            wait = child.wait
            child.wait = lambda **kw: S.replace(wait(**kw), duration=91.0)
            return child

    a = S.Analysis(TS.FakeApi(), Dom0(), TS.config(tmp_path))
    a._trace(j, None, S.Heartbeat(TS.FakeApi(), "j"))
    assert [cut["what"] for cut in a._incomplete] == [says]
    assert j.kind is SampleKind.PE and j.target_os is TargetOs.WINDOWS and bool(G.launch_caveat(j)) == ("first" in says)
