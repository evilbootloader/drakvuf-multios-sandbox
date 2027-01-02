"""A recording that is not whole says so, and its verdict is never Clean.

On 2026-12-30 DRAKVUF exited with 7 under a Windows job: its last files and memory dumps could be missing, and the word
beside the score could still be Clean.

Every case is one whole job of `stages.Analysis`: the engine is a process of the test's, the report is made by the real
postprocessing, and what `/complete` is sent is the real client's body. **`platform/tests/recordings.json` holds what
each case sent**, and `platform/tests/test_recording.py` gives it to the real API and looks at the database, the API,
the history and the job's page: neither suite can run in the other's CI job. After a change of the wording:

    platform/.venv/bin/python -m sandboxd.tests.test_recording
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import api as A  # noqa: E402
from sandboxd import disk, proc  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_cape_signatures_linux as linux  # noqa: E402
from sandboxd.tests import test_daemon as D  # noqa: E402
from sandboxd.tests import test_stages as T  # noqa: E402
from sandboxd.tests import windows_trace as windows  # noqa: E402
from sandboxd.tests.linux_guest import forget_signatures  # noqa: E402

SENT = ROOT / "platform" / "tests" / "recordings.json"
OSES = ("ubuntu", "windows")

#: argv: the plan, and `--procdump-dir`. It ends as DRAKVUF does: after its time or when it is interrupted, it writes
#: what it has left to write and exits. `deaf`: it does not end when asked
ENGINE = """
import json, os, resource, signal, sys, time
plan, dumps = json.loads(sys.argv[1]), sys.argv[2]
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
asked = []
signal.signal(signal.SIGINT, signal.SIG_IGN if plan.get("deaf") else lambda *_: asked.append(1))
numbers = iter(range(1000))
def record(r):
    if r["Plugin"] == "procdump":       # the file and what is beside it are there before the record is
        n = next(numbers)
        with open(f"{dumps}/procdump.{n}", "wb") as f: f.write(b"" if plan.get("empty") else b"MDMP" * 100)
        with open(f"{dumps}/procdump.{n}.metadata", "w") as f:
            json.dump({**r, "DataFileName": f"procdump.{n}", "SequenceNumber": n, "Compression": "none", "DumpSize": "0x190"}, f)
        r = {**r, "SN": n}
    print(json.dumps(r, separators=(",", ":")), flush=True)
for r in plan["records"]: record(r)
end = time.monotonic() + plan.get("runs", 30)
while not asked and time.monotonic() < end: time.sleep(0.02)
for r in plan.get("dumps", ()): record(r)
code = plan.get("exit", 0)
if code < 0: os.kill(os.getpid(), -code)
sys.exit(code)
"""

#: A 64-bit program of each guest's, as far as its type is read
SAMPLES = {"ubuntu": b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00\x01\x00\x00\x00" + bytes(40),
           "windows": b"MZ" + bytes(62)}

SIGNATURES = """
import os
from lib.cuckoo.common.abstracts import Signature
class Minor(Signature):
    name, description, severity, confidence, weight, categories = "minor", "d", 1, 100, 1, ["generic"]
    def run(self): return os.environ.get("MATCHES") in ("minor", "bad")
class Bad(Signature):
    name, description, severity, confidence, weight, categories = "bad", "d", 3, 100, 1, ["trojan"]
    def run(self): return os.environ.get("MATCHES") == "bad"
class Almost(Signature):        # 3.96: CAPE's word is Clean, and the number is shown as 4.0
    name, description, severity, confidence, weight, categories = "almost", "d", 2, 99, 4, ["generic"]
    def run(self): return os.environ.get("MATCHES") == "almost"
"""

#: What the engine does, whether the job is cancelled, and what matches. `dumps`: the sample's at the end of the trace.
#: `empty`: every dump's file has no byte. `again`: a child ended and had its dump, and its PID went to another, which
#: runs on: "old", without a dump of its own; "both", with one. `fails`: DRAKVUF says that a dump of the sample failed.
#: `unread`: Dom0 cannot read this log when it makes the report
CASES = {
    "exit 0": dict(dumps=True),
    "exit 7": dict(exit=7),
    "exit 7, malicious": dict(exit=7, matches="bad"),
    "exit 7, nothing matched": dict(exit=7, matches=""),
    "a crash": dict(exit=-11, runs=1.5, timeout=30),
    "a missing dump": dict(),
    "ended early": dict(ended=True),
    "cancelled": dict(cancel=True, timeout=30),
    "cancelled and killed": dict(cancel=True, deaf=True, timeout=30),
    "an empty dump": dict(dumps=True, empty=True),
    "another's dump": dict(dumps=True, again="old"),
    "a PID used again": dict(dumps=True, again="both"),
    "exit 0, almost 4": dict(dumps=True, matches="almost"),
    "exit 7, almost 4": dict(dumps=True, matches="almost", exit=7),
    "an empty dump, its log unread": dict(dumps=True, empty=True, unread="procdump.log"),
    "no dump, its failure unread": dict(fails=True, unread="engine_limits.log"),
    "a dump, its log unread": dict(dumps=True, unread="procdump.log"),
    "a dump, a failure unread": dict(dumps=True, fails=True, unread="engine_limits.log"),
}
# The times leave a slow machine room: what is to be before the end of a trace is so by half a minute, and sandboxd looks
# for the sample's start twice before the crash and the cancellation


#: The PID that two processes had, one after the other
AGAIN = 7500


def recorded(os_: str, ended: bool, again: str | None = None) -> tuple[list, int]:
    """The trace of a sample that runs, or `ended`; and its PID. `again`: as in CASES."""
    if os_ == "windows":
        trace = windows.Trace().launched(f"C:\\Users\\{S.config.ANALYSIS_USERNAME}\\Desktop\\s.exe", "")
        for name in ("first.exe", "second.exe") if again else ():
            trace.create(windows.SAMPLE, AGAIN, f"{windows.TEMP}\\{name}")
            trace.loads(AGAIN)
            if name == "first.exe":
                trace.records.append(dumped(AGAIN, "TerminateProcess", trace.name[AGAIN], trace.records[-1]["TimeStamp"]))
                trace.exits(AGAIN)
        if ended:
            trace.exits(windows.SAMPLE)
        return trace.records, windows.SAMPLE
    file = f"/home/{S.config.ANALYSIS_USERNAME}/Desktop/s.exe"
    trace = linux.Trace(image=file)
    for name in ("first.exe", "second.exe") if again else ():
        trace.clone(trace.pid, AGAIN)
        trace.exec(AGAIN, f"/tmp/{name}", f"/tmp/{name}")
        if name == "first.exe":
            trace._record("procmon", AGAIN, "do_exit", ExitStatus=0, ExitStatusStr="0")
            trace.records.append(dumped(AGAIN, "TerminateProcess", f"/tmp/{name}", trace.records[-1]["TimeStamp"]))
    trace.clone(trace.pid, 102)
    if ended:
        for pid in (102, trace.pid):
            trace._record("procmon", pid, "do_exit", ExitStatus=0, ExitStatusStr="0")
        return trace.records, trace.pid
    trace._record("procmon", 102, "do_exit", ExitStatus=0, ExitStatusStr="0")
    return trace.records, trace.pid


def dumped(pid: int, why: str = "FinishAnalysis", name: str = "s.exe", at: str = "1789666800.000000") -> dict:
    return {"Plugin": "procdump", "TimeStamp": at, "PID": pid, "PPID": 1, "TID": pid, "UserId": 0, "ProcessName": name,
            "Method": "NtTerminateProcess", "EventUID": "0xffff", "TargetPID": pid, "TargetName": name, "DumpReason": why,
            "DumpSize": 400, "Status": "Success"}


def refuse(patch, name: str) -> list:
    """From now on Dom0 cannot read a file of this name, and can write it; the times that it was asked for."""
    asked, real = [], Path.open

    def opened(path, mode="r", *args, **kw):
        if path.name == name and "r" in mode:
            asked.append(path)
            raise OSError(5, "Input/output error")
        return real(path, mode, *args, **kw)
    patch.setattr(Path, "open", opened)
    return asked


class Dom0(T.FakeRunner):
    """The engine is a process, everything else is the usual stand-in."""

    plan: dict
    capture_dies = False

    def _engine(self, argv) -> list[str]:
        dumps = argv[argv.index("--procdump-dir") + 1] if "--procdump-dir" in argv else ""
        return [sys.executable, "-I", "-c", ENGINE, json.dumps(self.plan), dumps]

    def run(self, argv, **kw):
        if argv[0] != "drakvuf":
            return super().run(argv, **kw)
        self._record(argv, kw["timeout"], "drakvuf", False, None, None, "run")
        return proc.run(self._engine(argv), **kw)

    def spawn(self, argv, **kw):
        if argv[0] != "drakvuf":
            child = super().spawn(argv, **kw)
            child.stopped = argv[0] == "tcpdump" and self.capture_dies
            return child
        self._record(argv, None, "drakvuf", False, None, None, "spawn")
        return proc.spawn(self._engine(argv), **kw)


class Platform(T.FakeApi):
    """Cancels the job soon after it began to run, when asked to; `sent` is the body of `/complete`."""

    cancel = False
    since = None
    sent = None
    report = None

    def heartbeat(self, job_id):
        if self.job_state == "executing" and self.since is None:
            self.since = time.monotonic()
        asked = self.cancel and self.since is not None and time.monotonic() - self.since > 1.5
        return A.Heartbeat(lease_expires_at="", cancel_requested=asked)

    def upload_artifact(self, ticket, name, path):
        super().upload_artifact(ticket, name, path)
        if name == "cape_results.json":
            self.report = json.loads(path.read_bytes())

    def complete(self, job_id, manifest, *args, **kw):
        client = object.__new__(A.WorkerAPI)
        client._post = lambda path, json: setattr(self, "sent", json)
        client.complete(job_id, manifest, *args, **kw)
        super().complete(job_id, manifest)
        self.job_state = kw.get("state", "completed")


def postprocess(argv, community: Path) -> Completed:
    """The child's work, in this process: with our signatures, and nothing that takes long."""
    from sandboxd.postprocessing.__main__ import parse_args
    from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessingConfig
    from sandboxd.postprocessing.postprocess import postprocess_analysis_dir
    args = parse_args(list(argv[3:]))
    failed = postprocess_analysis_dir(
        args.analysis_dir, PostprocessingConfig(cape=CapeConfigSection(capa=False, community=community)),
        TargetOs(args.os_name), args.vlan, sample=args.sample, work_dir=args.work_dir, recording_cuts=args.recording_cuts)
    assert not failed, failed
    return Completed(argv=tuple(argv), returncode=0, stdout="", stderr="", duration=0.0)


def job(tmp_path: Path, os_: str, *, matches="minor", cancel=False, dumps=False, ended=False, plugins=("procmon", "procdump2"),
        again=None, timeout=1, seen=True, capture_dies=False, child=postprocess, fails=False, unread=None, **plan):
    """One job from its lease to `/complete`: the platform as it then is, and the run's outcome."""
    community = tmp_path / "community"
    (community / "modules" / "signatures" / "all").mkdir(parents=True)
    (community / "modules" / "signatures" / "all" / "ours.py").write_text(SIGNATURES)
    (community / "data" / "yara" / "CAPE").mkdir(parents=True)
    (community / "data" / "yara" / "CAPE" / "ours.yar").write_text('rule ours { strings: $a = "in no file here" condition: $a }')
    records, pid = recorded(os_, ended, again)
    ready = T.runner_ready(clone=f"{os_}_sandbox-3-clone", origin=f"{os_}_sandbox")
    runner = Dom0(responses=ready.responses)
    runner.capture_dies = capture_dies
    if not seen:        # the record of its start is not there, whatever else is
        records = [r for r in records if "s.exe" not in json.dumps(r)]
    # Linux's trace has a clock of its own: DRAKVUF ends it. Windows' is ended by sandboxd, a second after the start
    last = [dumped(pid), *([dumped(AGAIN, name="second.exe")] if again == "both" else [])]
    failed = [{**dumped(pid), "Plugin": "procdump_fail", "Message": "Timeout"}] if fails else []
    runner.plan = {"records": records, "dumps": failed + (last if dumps else []), **({"runs": 1.1} if os_ == "ubuntu" and timeout == 1 else {}), **plan}
    runner.hook((sys.executable, "-m", "sandboxd.postprocessing"), lambda argv: child(argv, community))
    api = Platform(sample_bytes=SAMPLES[os_])
    api.cancel = cancel
    cfg = T.config(tmp_path)
    cfg.config_dir.mkdir(parents=True, exist_ok=True)
    cfg.heartbeat_interval = 0.05
    cfg.disk = disk.Limits(trace=0, capture=0, job=0, free=0, pool=0)       # not this machine's disk
    lease = T.FakeLease(target_os=os_, submitted_filename="s.exe", sha256=T.digest(SAMPLES[os_]), timeout=timeout,
                        plugins=list(plugins))
    forget_signatures()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("MATCHES", matches)
        patch.setattr(S.timing, "CANCEL_GRACE", 0.3)
        asked = refuse(patch, unread) if unread else []
        try:
            outcome = S.Analysis(api, runner, cfg).run(lease, 3)
        finally:
            forget_signatures()
    assert outcome.failure_reason is None, outcome
    assert bool(asked) is bool(unread), "nothing wanted to read it, so the case shows nothing"
    return api, outcome


def told(api) -> dict:
    """What the platform was sent, without what differs between two runs of one case."""
    body = json.loads(re.sub(r"(after) \d+ (of) \d+ s", r"\1 37 \2 120 s", json.dumps(api.sent)))
    # The names, sizes and digests of the files are the platform test's own
    body["manifest"]["artifacts"] = []
    report = json.loads(re.sub(r"(after) \d+ (of) \d+ s", r"\1 37 \2 120 s", json.dumps(
        {k: api.report[k] for k in ("malscore", "malstatus", "recording_incomplete", "incomplete") if k in api.report})))
    return {"complete": body, "report": report}


@pytest.fixture(scope="module")
def ran(tmp_path_factory):
    """(os, case) -> (the platform, the outcome), each run once."""
    made = {}

    def get(os_, case):
        if (os_, case) not in made:
            made[os_, case] = job(tmp_path_factory.mktemp("job"), os_, **CASES[case])
        return made[os_, case]
    return get


def missing(api) -> dict:
    """{what: why} of the report's entries about the recording."""
    return {e["what"]: e["why"] for e in api.report.get("incomplete", ()) if e.get("recording")}


# --- the recordings that are whole ------------------------------------------------------------------------------------

@pytest.mark.parametrize("os_", OSES)
@pytest.mark.parametrize("case, score", [("exit 0", 0.5), ("ended early", 0.5), ("a PID used again", 0.5), ("exit 0, almost 4", 3.96),
                                         ("a dump, its log unread", 0.5), ("a dump, a failure unread", 0.5)])
def test_a_whole_recording_keeps_its_word(ran, os_, case, score):
    """A sample that ended has no dump at the end of the trace, and that is no fault."""
    api, outcome = ran(os_, case)
    assert missing(api) == {} and "recording_incomplete" not in api.report
    assert api.report["malstatus"] == "Clean" and api.sent["score"] == {"malscore": score, "malstatus": "Clean"}
    assert api.sent["recording_incomplete"] is False and "notes" not in outcome.manifest


# --- and those that are not -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("os_", OSES)
@pytest.mark.parametrize("case, what, why, note", [
    ("exit 7", "the trace", "the plugins were not done with their work", "drakvuf exited 7"),
    ("a crash", "the trace", "DRAKVUF crashed (signal 11) after ", "drakvuf exited -11"),
    ("a missing dump", "the memory of processes of the sample, among them s.exe", "no dump of it", ""),
    ("cancelled", "the trace", "it was ended on request after ", ""),
    ("cancelled and killed", "the last files and memory dumps", "the run was ended before DRAKVUF was done with them", ""),
    ("an empty dump", "the memory of processes of the sample, among them s.exe", "the file of its dump has nothing in it", ""),
    ("another's dump", "the memory of processes of the sample, among them second.exe (PID 7500)", "before its turn came", ""),
    ("exit 7, almost 4", "the trace", "the plugins were not done with their work", "drakvuf exited 7"),
    ("an empty dump, its log unread", "the memory of processes of the sample, among them s.exe", "the file of its dump has nothing in it", ""),
    ("no dump, its failure unread", "the memory of processes of the sample, among them s.exe",
     "before its turn came, or what DRAKVUF wrote about its dump could not be read", ""),
])
def test_a_recording_that_is_not_whole_is_never_clean(ran, os_, case, what, why, note):
    api, outcome = ran(os_, case)
    said = missing(api)
    assert [w for w in said if w.startswith(what)] and any(why in text for text in said.values()), said
    assert api.report["recording_incomplete"] is True and api.report["malstatus"] == "Incomplete"
    # The number stays. The word is not one of CAPE's, and a platform of before refuses any other: it is said beside it
    assert api.sent["score"] == {"malscore": 3.96 if "almost" in case else 0.5, "malstatus": None, "incomplete": True}
    assert api.sent["recording_incomplete"] is True
    notes = outcome.manifest.get("notes", "")
    assert ("drakvuf exited" in notes) is bool(note) and note in notes


@pytest.mark.parametrize("os_", OSES)
def test_a_sample_without_its_dump_is_said_beside_the_exit_too(ran, os_):
    """Until now it was looked for only where the dump of some other process had been finished."""
    for case in ("exit 7", "a crash"):
        [why] = [w for what, w in missing(ran(os_, case)[0]).items() if what.startswith("the memory of processes")]
        assert "the trace ended before its turn came" in why


@pytest.mark.parametrize("os_", OSES)
@pytest.mark.parametrize("case", [case for case in CASES if "unread" in case])
def test_a_log_that_could_not_be_read_is_said_and_is_no_fault_of_the_recording(ran, os_, case):
    """A sample without its dump is Incomplete for that, and one with it is Clean. Of the log, the report says the same in both."""
    api, _ = ran(os_, case)
    assert [(f["key"], f["error"]) for f in api.report["statistics"]["processing_failures"]] == [("engine_limits", "OSError")]
    [entry] = [e for e in api.report["incomplete"] if e["what"].startswith("`engine_limits` of this report")]
    assert "Input/output error" in entry["why"] and "recording" not in entry and "engine_limits" not in api.report


@pytest.mark.parametrize("os_", OSES)
def test_malicious_stays_and_nothing_matched_is_no_good_news(ran, os_):
    api, _ = ran(os_, "exit 7, malicious")
    assert api.report["malstatus"] == "Malicious" and api.report["recording_incomplete"] is True
    assert api.sent["score"] == {"malscore": api.report["malscore"], "malstatus": "Malicious"} and api.sent["recording_incomplete"] is True
    api, _ = ran(os_, "exit 7, nothing matched")
    assert api.report["malscore"] == 0 and api.report["malstatus"] == "Incomplete"


@pytest.mark.parametrize("os_", OSES)
@pytest.mark.parametrize("case", ["cancelled", "cancelled and killed"])
def test_an_end_that_was_asked_for_is_no_fault_of_the_engines(ran, os_, case):
    api, outcome = ran(os_, case)
    assert outcome.state == "cancelled" and "drakvuf exited" not in outcome.manifest["notes"]
    assert not [why for why in missing(api).values() if re.search(r"crash|error|did not end|gave no reason", why)]


@pytest.mark.parametrize("os_", OSES)
def test_an_engine_that_crashes_as_it_is_ended_has_crashed(tmp_path, os_):
    api, outcome = job(tmp_path, os_, cancel=True, timeout=30, exit=-11)
    assert outcome.state == "cancelled" and "drakvuf exited -11" in outcome.manifest["notes"]
    why = [e["why"] for e in api.report["incomplete"] if e["what"] == "the trace"]
    assert any("on request" in w for w in why) and any("DRAKVUF crashed (signal 11)" in w for w in why)


@pytest.mark.parametrize("os_", OSES)
def test_no_dump_is_missing_where_none_was_asked_for(tmp_path, os_):
    api, _ = job(tmp_path, os_, plugins=("procmon",))
    assert api.sent["recording_incomplete"] is False and api.report["malstatus"] == "Clean"


@pytest.mark.parametrize("os_", OSES)
def test_a_cancellation_after_its_time_does_not_hide_that_the_sample_was_never_seen(tmp_path, os_):
    """The trace ran for all of the time that was asked for, so nothing was cut. Whether the sample ran at all is not known."""
    api, outcome = job(tmp_path, os_, cancel=True, seen=False, runs=30)
    assert outcome.state == "cancelled"
    assert "the trace has no record of it" in missing(api)["the sample's start"]
    assert api.sent["recording_incomplete"] is True and api.report["malstatus"] not in ("Clean", "Undetected")


@pytest.mark.parametrize("os_", OSES)
def test_a_capture_that_ended_by_itself_is_no_quiet_sample(tmp_path, os_):
    api, outcome = job(tmp_path, os_, dumps=True, capture_dies=True)
    assert list(missing(api)) == ["the packet capture"] and "tcpdump ended by itself" in missing(api)["the packet capture"]
    assert api.sent["recording_incomplete"] is True and api.report["malstatus"] == "Incomplete"
    assert "not complete: the packet capture (tcpdump ended by itself" in outcome.manifest["notes"]


# --- what the host knows reaches the report --------------------------------------------------------------------------

@pytest.mark.parametrize("os_", OSES)
@pytest.mark.parametrize("fails", [None, "write_text", "read_text"])
def test_a_file_that_fails_takes_nothing_from_what_is_said_of_the_recording(tmp_path, monkeypatch, os_, fails):
    """incomplete.json is the way for everything the run cut. A disk that takes or gives no file must not make a run Clean."""
    refused = []
    if fails:
        real = getattr(Path, fails)

        def refuse(path, *args, **kw):
            if path.name == "incomplete.json":
                refused.append(path)
                raise OSError(28, "No space left on device")
            return real(path, *args, **kw)
        monkeypatch.setattr(Path, fails, refuse)
    api, outcome = job(tmp_path, os_, exit=7, dumps=True)
    assert bool(refused) is bool(fails)
    [entry] = api.report["incomplete"]
    assert entry["what"] == "the trace" and "the plugins were not done" in entry["why"] and entry["recording"] is True
    assert api.report["recording_incomplete"] is True and api.report["malstatus"] == "Incomplete"
    assert api.sent["recording_incomplete"] is True and "cape_results.json" in api.uploaded
    assert outcome.manifest["truncated"] is False


def deaf_child(argv, community):
    """A child that makes the report of another run, or an older one: nothing of what the host said is in it."""
    at = argv.index("--recording-cuts")
    work_dir = Path(argv[argv.index("--work-dir") + 1])
    (work_dir / "incomplete.json").unlink()
    return postprocess([*argv[:at], *argv[at + 2:]], community)


@pytest.mark.parametrize("os_", OSES)
def test_a_report_that_says_clean_against_the_host_is_not_published(tmp_path, os_):
    api, outcome = job(tmp_path, os_, exit=7, dumps=True, child=deaf_child)
    assert api.report is None and "cape_results.json" not in api.uploaded and "trace.log.gz" in api.uploaded
    assert api.sent["recording_incomplete"] is True
    notes = outcome.manifest["notes"]
    assert "drakvuf exited 7" in notes and "cape_results.json: 1" in notes and "does not say that the recording is not whole" in notes
    # It stays on Dom0, as whatever was not uploaded
    [kept] = tmp_path.rglob("cape_results.json")
    assert json.loads(kept.read_text())["malstatus"] == "Clean"


@pytest.mark.parametrize("os_", OSES)
def test_what_was_found_is_published_all_the_same(tmp_path, os_):
    api, _ = job(tmp_path, os_, exit=7, dumps=True, matches="bad", child=deaf_child)
    assert api.report["malstatus"] == "Malicious" and api.sent["score"]["malstatus"] == "Malicious"
    assert api.sent["recording_incomplete"] is True


# --- what was recorded is kept, and the host goes on ------------------------------------------------------------------

@pytest.mark.parametrize("os_", OSES)
@pytest.mark.parametrize("case", [c for c in CASES if c != "exit 0"])
def test_everything_that_was_recorded_is_uploaded(ran, os_, case):
    api, outcome = ran(os_, case)
    assert outcome.state == ("cancelled" if case.startswith("cancelled") else "completed") and outcome.cleanup_status == "clean"
    assert {"trace.log.gz", "cape_results.json", "trace.stderr"} <= set(api.uploaded)
    assert outcome.manifest["truncated"] is False


@pytest.mark.parametrize("code", [7, -11])
def test_the_next_job_runs(tmp_path, code):
    api, runner = D.FakeApi(queue=[D.lease("first"), D.lease("second")]), D.runner()
    runner.script(("drakvuf",), rc=code, times=1)
    runner.script((sys.executable, "-m", "sandboxd.postprocessing"))
    daemon = D.daemon(tmp_path, api, runner)
    table = daemon.start()
    vlans = table.free().vlans
    for _ in range(2):
        daemon._claim_once(table)
        for thread in daemon._workers:
            thread.join(timeout=20)
    assert [state for state in api.states if state[1] == "completed"] == [("first", "completed"), ("second", "completed")]
    assert table.free().vlans == vlans


# --- the platform's half ----------------------------------------------------------------------------------------------

def everything(get) -> dict:
    return {f"{os_}: {case}": told(get(os_, case)[0]) for os_ in OSES for case in CASES}


def test_the_platforms_test_has_what_is_sent_today(ran):
    assert everything(ran) == json.loads(SENT.read_text()), "run the command in this file's first lines"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=Path.home()) as root:
        SENT.write_text(json.dumps(everything(lambda os_, case: job(Path(tempfile.mkdtemp(dir=root)), os_, **CASES[case])),
                                   indent=1, sort_keys=True) + "\n")
