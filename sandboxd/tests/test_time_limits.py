"""One signature that never ends costs itself, not the report.

2026-12-24: the patterns of the Linux command signatures needed hours for one
argument of 128 KB, and the signatures ran without any limit but the half hour
of the whole postprocessing, after which its report is not written.
"""
from __future__ import annotations

import json
import signal
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import plugins
from sandboxd.postprocessing.plugins.cape_plugin import signatures as loader
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_signatures_linux import Trace
from sandboxd.tests.test_cape_split import cape_analysis, write_trace
from sandboxd.tests.test_sample_strings import seconds

HEAD = '''
    import re
    import time
    from lib.cuckoo.common.abstracts import Signature


    class Base(Signature):
        name = None
        description = "made for a test"
        severity = 1
        categories = ["test"]
        authors = ["test"]
        minimum = "0.5"


    class Quick(Base):
        name = "quick"
        def run(self):
            return True


    class Counts(Base):
        name = "counts"
        evented = True
        kernel_calls = True
        filter_apinames = {"do_execveat_common"}
        def on_call(self, call, process):
            self.data.append({"call": self.cid})
        def on_complete(self):
            return len(self.data) >= 3
    '''
EVENTED = '''
        evented = True
        kernel_calls = True
        filter_apinames = {"do_execveat_common"}
    '''
# A pattern that takes for ever within one search; one that begins again at each character, as the record's do
BACKTRACKS = 're.search(r"(a+)+$", "a" * 60 + "b")'
BEGINS_AGAIN = 're.search(r".*\\\\\\\\system", "a" * 262144)'


@pytest.fixture
def run(tmp_path):
    """run(classes) -> the report of three execs with only these signatures there."""
    def forget():
        loader._loaded_from = None
        loader.list_plugins("signatures").clear()
        for name in [n for n in sys.modules if n.startswith("modules.signatures")]:
            del sys.modules[name]

    def go(body: str) -> dict:
        folder = tmp_path / "community" / "modules" / "signatures" / "all"
        folder.mkdir(parents=True)
        (folder / "made.py").write_text(textwrap.dedent(HEAD) + textwrap.dedent(body))
        job = tmp_path / "job"
        job.mkdir()
        t = Trace()
        t.clone(t.pid, 102)
        for word in ("one", "two", "three"):
            t.exec(102, f"true {word}", "/usr/bin/true")
        write_trace(job, *t.records)
        with seconds(8):
            return cape_analysis.run_cape(
                PostprocessContext(job, PostprocessingConfig(), TargetOs.UBUNTU),
                CapeConfigSection(capa=False, community=tmp_path / "community", compress_trace=False))
    forget()
    yield go
    forget()


def names(results: dict) -> set:
    return {s["name"] for s in results["signatures"]}


@pytest.mark.parametrize("search", [BACKTRACKS, BEGINS_AGAIN], ids=["backtracks", "begins-again"])
@pytest.mark.parametrize("stage", ["on_call", "on_complete", "run"])
def test_a_search_that_does_not_end_is_ended(run, monkeypatch, stage, search):
    """While the one `re.search` is running: nothing else of the process is"""
    monkeypatch.setattr(plugins, "SIGNATURE_SECONDS", 1.0, raising=False)
    head = "class Stuck(Base):\n    name = 'stuck'\n" + (textwrap.dedent(EVENTED).replace("\n", "\n    ") if stage != "run" else "")
    if stage == "on_complete":
        head += "\n    def on_call(self, call, process):\n        pass\n"
    arguments = "self, call, process" if stage == "on_call" else "self"
    began = time.monotonic()
    results = run(f"{head}\n    def {stage}({arguments}):\n        return bool({search})\n")
    took = time.monotonic() - began
    assert names(results) == {"quick", "counts"} and "malscore" in results
    [failure] = results["statistics"]["signature_failures"]
    assert (failure["name"], failure["stage"], failure["error"]) == ("stuck", stage, "TimeUp")
    # The line of the search, not the timer's
    assert failure["where"].startswith("made.py:")
    [entry] = results["incomplete"]
    assert "stuck" in entry["what"] and (entry["limit"], entry["count"]) == (1.0, 1)
    assert took < 25


def test_what_it_had_found_before_counts(run, monkeypatch):
    """Else one hostile argument after the deed would take the deed out of the report"""
    monkeypatch.setattr(plugins, "SIGNATURE_SECONDS", 0.5, raising=False)
    results = run(f'''
class Stuck(Base):
    name = "stuck"
    evented = True
    kernel_calls = True
    filter_apinames = {{"do_execveat_common"}}
    calls = 0
    def on_call(self, call, process):
        self.calls += 1
        if self.calls == 2:
            {BACKTRACKS}
        self.data.append({{"call": self.cid}})
    def on_complete(self):
        return bool(self.data)
''')
    assert "stuck" in names(results)
    [mine] = [s for s in results["signatures"] if s["name"] == "stuck"]
    assert len(mine["data"]) == 1
    assert [(f["name"], f["stage"]) for f in results["statistics"]["signature_failures"]] == [("stuck", "on_call")]


def test_many_calls_add_up(run, monkeypatch):
    """No call long enough for the timer; nor does it help to raise each time"""
    from sandboxd.postprocessing.plugins.cape_plugin import deadline
    monkeypatch.setattr(plugins, "SIGNATURE_SECONDS", 0.15)
    monkeypatch.setattr(deadline.Watch, "TICK", 60)
    results = run('''
class Slow(Base):
    name = "slow"
    evented = True
    kernel_calls = True
    filter_apinames = {"do_execveat_common"}
    calls = 0
    def on_call(self, call, process):
        self.calls += 1
        time.sleep(0.1)
        if self.calls == 1:
            raise KeyError("x")
    def on_complete(self):
        self.data.append({"calls": self.calls})
        return True
''')
    [mine] = [s for s in results["signatures"] if s["name"] == "slow"]
    assert mine["data"] == [{"calls": 2, "type": "generic"}] or mine["data"][0]["calls"] == 2
    assert {f["error"] for f in results["statistics"]["signature_failures"]} == {"KeyError", "TimeUp"}


def test_a_handler_of_its_own_does_not_keep_it(run, monkeypatch):
    """`except Exception` does not see it, and a bare `except` sees the next one"""
    monkeypatch.setattr(plugins, "SIGNATURE_SECONDS", 0.5, raising=False)
    results = run(f'''
class Stuck(Base):
    name = "stuck"
    def run(self):
        for _ in range(2):
            try:
                {BACKTRACKS}
            except Exception:
                return True
            except:
                pass
        {BACKTRACKS}
''')
    assert names(results) == {"quick", "counts"}
    assert [(f["name"], f["error"]) for f in results["statistics"]["signature_failures"]] == [("stuck", "TimeUp")]


def test_all_of_them_together_have_an_end(run, monkeypatch):
    monkeypatch.setattr(plugins, "CALLS_BY", 0, raising=False)
    monkeypatch.setattr(plugins, "SIGNATURES_BY", 0, raising=False)
    monkeypatch.setattr(plugins, "AT_LEAST", -1, raising=False)
    results = run("")
    assert names(results) == set() and "malscore" in results
    said = {e["what"].split(":")[0]: e for e in results["incomplete"]}
    assert set(said) == {"the calls the signatures were given", "what the signatures look for that were stopped"}
    assert {f["name"] for f in results["statistics"]["signature_failures"]} == {"quick", "counts"}
    assert all("not run" in f["message"] for f in results["statistics"]["signature_failures"])


def test_ordinary_signatures_run_as_they_did(run):
    results = run("")
    assert names(results) == {"quick", "counts"}
    assert results["statistics"]["signature_failures"] == [] and not results.get("incomplete")


# --- the timer ---------------------------------------------------------------------

@pytest.fixture
def deadline():
    from sandboxd.postprocessing.plugins.cape_plugin import deadline
    return deadline


def test_the_timer_is_gone_afterwards(deadline):
    Watch, TimeUp = deadline.Watch, deadline.TimeUp
    before = signal.getsignal(signal.SIGALRM)
    with Watch() as watch:
        assert signal.getitimer(signal.ITIMER_REAL)[1] == Watch.TICK
        assert watch.run(5, sum, (1, 2)) == 3
        with pytest.raises(TimeUp):
            watch.run(0.1, time.sleep, 5)
        time.sleep(2 * Watch.TICK)      # nothing runs under a limit now
    assert signal.getsignal(signal.SIGALRM) == before and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


def test_another_thread_has_no_timer_and_runs(deadline):
    """signal.signal raises there. The postprocessing child runs it in its main thread"""
    out = []

    def work():
        with deadline.Watch() as watch:
            out.append(watch.run(5, sum, (1, 2)))
            watch.end = time.monotonic() - 1
            try:
                watch.run(5, sum, (1, 2))
            except deadline.TimeUp:
                out.append("over")
    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    assert out == [3, "over"]


def test_in_the_postprocessing_child(tmp_path):
    """The process the daemon starts, with its trace compression in a second thread and its memory limit"""
    community = tmp_path / "community" / "modules" / "signatures" / "all"
    community.mkdir(parents=True)
    (community / "made.py").write_text(textwrap.dedent(HEAD) + f"class Stuck(Base):\n    name = 'stuck'\n    def run(self):\n        return bool({BACKTRACKS})\n")
    job = tmp_path / "job"
    job.mkdir()
    t = Trace()
    t.clone(t.pid, 102)
    t.exec(102, "true", "/usr/bin/true")
    write_trace(job, *t.records)
    starter = tmp_path / "start.py"
    starter.write_text("import sys\nfrom sandboxd.postprocessing.plugins.cape_plugin import plugins\nplugins.SIGNATURE_SECONDS = 1\n"
                       "from sandboxd.postprocessing.__main__ import main\nsys.exit(main())\n")
    done = subprocess.run([sys.executable, str(starter), str(job), "--os", "ubuntu", "--max-mib", "2048"], capture_output=True, text=True,
                          timeout=60, cwd=Path(__file__).resolve().parents[2],
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[2]), "PYTHONDONTWRITEBYTECODE": "1",
                               "SANDBOXD_POSTPROCESS_CAPE": json.dumps({"capa": False, "community": str(tmp_path / "community")})})
    assert done.returncode == 0, done.stderr[-2000:]
    report = json.loads((job / "cape_results.json").read_text())
    assert names(report) == {"quick"} and [f["name"] for f in report["statistics"]["signature_failures"]] == ["stuck"]
    assert (job / "trace.log.gz").is_file() and not (job / "trace.log").exists()


def test_the_limits_leave_time_to_write_the_report(deadline):
    from sandboxd import timing
    assert plugins.SIGNATURE_SECONDS < plugins.CALLS_BY < plugins.SIGNATURES_BY <= timing.POSTPROCESS_BUDGET - 300
    assert deadline.Watch.TICK < 1
