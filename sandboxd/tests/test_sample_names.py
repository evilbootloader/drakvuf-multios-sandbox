"""The submitter chooses the sample's file name, and the daemon has files of its
own for the job. Whatever the name is, the bytes the platform admitted are the
ones delivered in every run and the ones the report describes.

2026-12-24: the two lay in one directory, and a sample named `hooks.txt` was
replaced by the daemon's hook list before it was delivered.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import samplehooks  # noqa: E402
from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_stagehints as two  # noqa: E402
from sandboxd.tests import test_stages as stages  # noqa: E402
from sandboxd.tests.test_cape_split import cape_analysis  # noqa: E402

NAMES = ["sample.bin", "hooks.txt", "located.json", "hints.txt", "hints.json", "located.stage01.json", "hooks.txt.tmp",
         "first-run", "incomplete.json"]
PLUGINS = ["syscalls", "libmon", "procdump2"]
RESULTS = "cape_results.json"


def done(argv, rc=0, stdout=""):
    return Completed(argv=tuple(argv), returncode=rc, stdout=stdout, stderr="", duration=0.0)


def read(path) -> bytes | None:
    return Path(path).read_bytes() if Path(path).is_file() else None


def child(argv, reports: list):
    """The postprocessing child's work with everything its command line says."""
    from sandboxd.postprocessing.__main__ import parse_args
    from sandboxd.postprocessing.plugins.plugin_base import load_postprocessing_config
    from sandboxd.postprocessing.postprocess import postprocess_analysis_dir
    args = parse_args(list(argv[3:]))
    said = {k: getattr(args, k) for k in ("sample", "work_dir") if hasattr(args, k)}
    failed = postprocess_analysis_dir(args.analysis_dir, load_postprocessing_config(), TargetOs(args.os_name), args.vlan, **said)
    reports.append(json.loads((args.analysis_dir / RESULTS).read_text()))
    return done(argv, 3 if failed else 0)


def watched(found: bool = True, located: bool = True):
    """test_stagehints' host with two runs, recording the bytes each delivery
    read and the report. The first locator is the real one; the second one's
    part is taken by what it writes, since it needs process dumps."""
    runner, state = two.two_run_runner(found=found)
    seen = {"delivered": [], "reports": []}

    def injector(argv):
        if "-B" in argv:
            seen["delivered"].append(read(argv[argv.index("-B") + 1]))
        return done(argv)

    def locator(argv):
        state["samplehooks"].append(argv)
        return done(argv, samplehooks.main([*argv[3:], "--max-mib", "0"]) if located else 1)

    runner.hooks[:0] = [(("injector",), injector), ((sys.executable, "-m", "sandboxd.samplehooks"), locator),
                        ((sys.executable, "-m", "sandboxd.postprocessing"), lambda argv: child(argv, seen["reports"]))]
    return runner, state, seen


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setenv("SANDBOXD_POSTPROCESS_CAPE", json.dumps({"capa": False, "signatures": False}))


def job(tmp_path, name, lease, api=None, runs=1, **host):
    runner, state, seen = watched(**host)
    lease.submitted_filename = name
    outcome, _ = stages.run(tmp_path, runner=runner, api=api, lease=lease)
    assert outcome.state == "completed", f"{outcome.failure_stage}: {outcome.failure_reason}"
    assert state["clones"] == runs
    assert not (tmp_path / "staging" / lease.job_id).exists(), "nothing of the job stays on Dom0"
    return seen


def assert_admitted(seen, runs=1):
    assert [b == stages._ELF for b in seen["delivered"]] == [True] * runs, [(b or b"(no file)")[:24] for b in seen["delivered"]]
    [report] = seen["reports"]
    assert report["target"]["file"]["sha256"] == hashlib.sha256(stages._ELF).hexdigest()


@pytest.mark.parametrize("name", NAMES)
def test_a_first_job(tmp_path, name):
    assert_admitted(job(tmp_path, name, stages.FakeLease(plugins=PLUGINS)))


@pytest.mark.parametrize("name", NAMES)
def test_a_job_with_a_second_pass(tmp_path, name):
    assert_admitted(job(tmp_path, name, two.Lease(plugins=PLUGINS), runs=2), 2)


@pytest.mark.parametrize("name", NAMES)
def test_a_job_made_with_run_again(tmp_path, name):
    seen = job(tmp_path, name, two.Again(plugins=PLUGINS), api=two.ApiWithHints())
    assert_admitted(seen)
    # The daemon's own record of the hints still reaches the report
    assert seen["reports"][0]["target"]["file"]["located"]["second_pass"]["applied"] is True


@pytest.mark.parametrize("name", ["sample.bin", "located.stage01.json"])
def test_a_job_whose_sample_drops_a_program(tmp_path, name):
    """The stage watcher's report is written while the sample runs."""
    runner, state, seen = watched(found=False)
    job_dir = tmp_path / "results" / stages.FakeLease().job_id
    dump = "00000000__tmp_stage2"
    record = json.dumps({"Plugin": "fileextractor", "TimeStamp": "1000.1", "PID": 100, "PPID": 1, "TID": 100, "UserId": 0,
                         "ProcessName": "s", "Method": "do_syscall_64", "EventUID": "0x40", "Reason": "WriteFile",
                         "FileName": "/tmp/stage2", "Size": 64, "DumpFile": f"{job_dir}/extracted/{dump}"}) + "\n"

    def drakvuf(argv):
        (job_dir / "extracted" / dump).write_bytes(stages._ELF)
        (job_dir / "trace.log").write_text(record)
        until = time.monotonic() + 20
        while time.monotonic() < until and not any("--append-to" in a for a in state["samplehooks"]):
            time.sleep(0.05)
        time.sleep(0.5)         # the locator's own last write
        return done(argv, stdout=record)

    runner.hooks[:0] = [(("drakvuf",), drakvuf)]
    lease = stages.FakeLease(plugins=[*PLUGINS, "fileextractor"], submitted_filename=name)
    outcome, _ = stages.run(tmp_path, runner=runner, lease=lease)
    assert outcome.state == "completed", outcome.failure_reason
    assert any("--append-to" in a for a in state["samplehooks"]), "the watcher followed the program"
    assert_admitted(seen)
    assert len(seen["reports"][0]["target"]["file"]["located"]["stages"]) == 1


@pytest.mark.parametrize("name", ["sample.bin", "incomplete.json"])
def test_what_the_run_cut_is_in_the_report_under_any_name(tmp_path, name):
    seen = job(tmp_path, name, stages.FakeLease(plugins=PLUGINS), located=False)
    assert_admitted(seen)
    assert "functions located in the sample" in [c["what"] for c in seen["reports"][0].get("incomplete", [])]


@pytest.mark.parametrize("name, content", [
    ("sample.bin", b'{"analysed": true, "functions": [{"name": "SAMPLES-OWN-WORDS"}]}'),
    ("located.json", b'{"analysed": true, "functions": [{"name": "SAMPLES-OWN-WORDS"}]}'),
    ("hints.json", b'{"hooked": 7, "from_job": "SAMPLES-OWN-WORDS", "applied": true}'),
    ("located.stage01.json", b'{"analysed": true, "functions": [{"name": "SAMPLES-OWN-WORDS"}]}'),
    ("located.json", b'["no object: the report was lost"]')])
def test_the_sample_is_not_read_as_the_daemons_record_of_it(tmp_path, name, content):
    """Without the hook plugin nothing overwrites the sample, and the report's
    maker took it for one of the daemon's files."""
    (tmp_path / name).write_bytes(content)
    file = cape_analysis._target(TargetOs.UBUNTU, tmp_path / name, None)["file"]
    assert "SAMPLES-OWN-WORDS" not in json.dumps(file.get("located", {}))
