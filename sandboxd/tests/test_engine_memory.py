"""`drakvuf` and `injector` have a memory limit, and a trace that ended at it says so.

What the engine keeps in memory follows what the guest does. Until 2026-12-29 nothing bounded it but Dom0's own memory,
which it shares with the daemon and every other clone (audit run 3: F-8309513ce9, X-47a12f753d, X-aa9e6a0cbf,
X-772e3d59f0, X-510681a2af). The engine here is a program of the test's, under the real Runner.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import runner as R  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd.tests import test_cancelled_trace as traces  # noqa: E402
from sandboxd.tests import test_daemon as D  # noqa: E402
from sandboxd.tests import test_stages as stages  # noqa: E402

BIG = 512           # MiB that the engine asks for
SMALL = 128         # the limit; Python itself has some 20

# Waits until the limit is there, which the parent sets a moment after the start; a parent that sets none is waited for 1 s
PROGRAM = f"""#!{sys.executable}
import mmap, os, resource, sys, time
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))      # it aborts, as the engine does
end = time.monotonic() + 1
while resource.getrlimit(resource.RLIMIT_DATA)[0] == resource.RLIM_INFINITY and time.monotonic() < end:
    time.sleep(0.01)
print('{{"Plugin":"filetracer","PID":1688,"EventUID":"0x1","Method":"openat"}}', flush=True)
what = os.environ.get("ENGINE_DOES", "allocate")
if what == "map":
    # As the guest's pages are mapped: shared, and not this process's data
    pages = mmap.mmap(-1, {BIG} << 20, flags=mmap.MAP_SHARED)
elif what == "allocate":
    try:
        kept = bytearray({BIG} << 20)
    except MemoryError:
        sys.stderr.write(SAYS)
        sys.stderr.flush()
        os.abort()
elif what == "crash":
    os.abort()
print("whole", flush=True)
"""
CPP = "terminate called after throwing an instance of 'std::bad_alloc'\\n  what():  std::bad_alloc\\n"
GLIB = "\\n(process:7): GLib-ERROR **: 12:00:00.000: ../../../glib/gmem.c:177: failed to allocate 536870912 bytes\\n"
# Its other wording, of a text it could not format: seen on Dom0 2026-12-29, the whole of trace.stderr but for the banner
GLIB_TEXT = "../../../glib/gprintf.c:350: failed to allocate memory\\n"


@pytest.fixture
def engine(tmp_path, monkeypatch):
    """Puts a `drakvuf`, an `injector` and an `xl` on PATH."""
    def put(says=CPP) -> None:
        (tmp_path / "bin").mkdir(exist_ok=True)
        for name in ("drakvuf", "injector", "xl"):
            program = tmp_path / "bin" / name
            program.write_text(PROGRAM.replace("SAYS", f"'{says}'" if '"' in says else f'"{says}"'))
            program.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
        monkeypatch.delenv("ENGINE_DOES", raising=False)
    put()
    return put


def limited(mib=SMALL):
    """A Runner with this limit; one of before 2026-12-29 takes none."""
    try:
        return R.Runner(mib)
    except TypeError:
        return R.Runner()


@pytest.mark.parametrize("name", ["drakvuf", "injector"])
def test_the_engine_gets_no_more_than_the_limit(engine, tmp_path, name):
    result = limited().run([name], timeout=30)
    assert "whole" not in result.stdout and result.returncode < 0
    child = limited().spawn([name], stdout_path=tmp_path / "out")
    assert child.wait(timeout=30).returncode < 0 and "whole" not in (tmp_path / "out").read_text()


def test_nothing_else_does_and_zero_is_no_limit(engine):
    assert "whole" in limited().run(["xl"], timeout=30).stdout
    assert "whole" in limited(0).run(["drakvuf"], timeout=30).stdout


def test_the_guests_pages_do_not_count(engine, monkeypatch):
    monkeypatch.setenv("ENGINE_DOES", "map")
    assert "whole" in limited().run(["drakvuf"], timeout=30).stdout


def job(tmp_path, *, mib=SMALL) -> tuple:
    """(its outcome, what the report is told is missing), of a job whose DRAKVUF is the real program."""
    fake, told = stages.runner_ready(), []
    plain, real = fake.run, limited(mib)

    def run(argv, **kw):
        if Path(argv[0]).name == "drakvuf":
            return real.run(argv, **kw)
        if "sandboxd.postprocessing" in argv:
            cut = Path(argv[argv.index("--work-dir") + 1]) / "incomplete.json"
            told.extend(json.loads(cut.read_text()) if cut.is_file() else [])
        return plain(argv, **kw)
    fake.run = run
    analysis = traces.analysis(tmp_path, stages.FakeApi(), fake)
    analysis._cfg.engine_max_mib = mib
    return analysis.run(stages.FakeLease(), 3), told


@pytest.mark.parametrize("says", [CPP, GLIB, GLIB_TEXT])
def test_a_trace_that_ended_at_the_limit_says_so(engine, tmp_path, says):
    engine(says)
    outcome, told = job(tmp_path)
    # What was recorded until then is the result
    assert outcome.state == "completed" and "trace.log.gz" in outcome.artifacts
    [cut] = told
    assert cut["what"] == "the trace" and "out of the memory" in cut["why"] and cut["limit"] == SMALL << 20
    assert "not complete: the trace (DRAKVUF ended " in outcome.manifest["notes"]


def test_a_crash_of_another_kind_is_not_called_that(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_DOES", "crash")
    outcome, told = job(tmp_path)
    assert [t["why"].split(")")[0] for t in told] == ["DRAKVUF crashed (signal 6"]
    assert "drakvuf exited -6" in outcome.manifest["notes"] and "memory" not in outcome.manifest["notes"]


def test_the_limit_comes_from_the_environment(tmp_path, monkeypatch):
    base = {"SANDBOXD_API": "https://p:8443", "WORKER_TOKEN": "t", "SANDBOXD_TOTAL_MIB": "8192"}
    assert D.D.Settings.from_env(base).engine_max_mib == S.config.ENGINE_MAX_MIB > 0
    assert D.D.Settings.from_env({**base, "SANDBOXD_ENGINE_MAX_MIB": "0"}).engine_max_mib == 0
    for wrong in ("lots", "-1"):
        with pytest.raises((ValueError, SystemExit)):
            D.D.Settings.from_env({**base, "SANDBOXD_ENGINE_MAX_MIB": wrong})
    made = []
    monkeypatch.setattr(D.D, "Runner", lambda *a: made.append(a) or stages.runner_ready())
    d = D.D.Daemon(D.D.Settings.from_env({**base, "SANDBOXD_ENGINE_MAX_MIB": "777"}), config=stages.config(tmp_path),
                   api=D.FakeApi())
    assert made == [(777,)] and d._cfg.engine_max_mib == 777
