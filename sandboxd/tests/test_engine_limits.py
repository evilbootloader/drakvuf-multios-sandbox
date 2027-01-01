"""What DRAKVUF says it could not do is in the report, once for each kind, and only where it is about the sample."""
from __future__ import annotations

import gzip
import itertools
import json
import os
from pathlib import Path

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_noise import created, followed, launched, service
from sandboxd.tests.test_cape_signatures_linux import Trace
from sandboxd.tests.test_cape_split import cape_analysis, rec, write_trace

BOT = 102
ANOTHER = 900       # a process of the guest's


def not_tracked(pid, reason):
    """As libmon prints it: no time, no EventUID, no program"""
    return {"Plugin": "libmon", "Event": "not_tracked", "PID": pid, "Reason": reason}


def of(plugin, pid, at=2000.0, **fields):
    return {"Plugin": plugin, "TimeStamp": f"{at:.6f}", "PID": pid, "PPID": 1, "TID": pid, "ProcessName": "bot", "UserId": 0,
            "EventUID": hex(int(at * 100)), "Method": "do_syscall_64", **fields}


def report(job, os_, records) -> dict:
    write_trace(job, *records)
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), os_), CapeConfigSection(capa=False, signatures=False))
    return json.loads((job / "cape_results.json").read_bytes())


def linux(job, *records, image="/tmp/bot") -> dict:
    trace = Trace()
    trace.clone(trace.pid, BOT)
    trace.exec(BOT, image, image)
    return report(job, TargetOs.UBUNTU, [*trace.records, *records])


def windows(job, *records) -> dict:
    return report(job, TargetOs.WINDOWS, launched(*records))


def test_what_every_run_has_is_counted_and_not_called_incomplete(tmp_path):
    results = linux(
        tmp_path, *(not_tracked(pid, "already-running process could not be read at startup; not monitored") for pid in range(300, 305)),
        not_tracked(BOT, "no AT_BASE: statically linked, or saved_auxv missing from the kernel profile"),
        not_tracked(BOT, "cached ld.so layout disagreed with r_debug.r_brk; re-learning"),
        of("fileextractor_fail", BOT, FileName="/dev/null", Message="ZwQueryVolumeInformationFile stop processing device type 21"),
        of("procdump_fail", ANOTHER, Message="Timeout"),
        of("memdump", ANOTHER, DumpPID=ANOTHER, DumpAddr="0x1000", DumpSize="0x5000000",
           DumpFilename="(not dumped: size above ceiling)"))
    assert "incomplete" not in results
    counted = {(e["plugin"], e["says"][:12]): (e["records"], e["of_sample"]) for e in results["engine_limits"]}
    assert counted == {("libmon", "already-runn"): (5, 0), ("libmon", "no AT_BASE: "): (1, 1), ("libmon", "cached ld.so"): (1, 1),
                       ("fileextractor_fail", "ZwQueryVolum"): (1, 1), ("procdump_fail", "Timeout"): (1, 0),
                       ("memdump", "(not dumped:"): (1, 0)}


@pytest.mark.parametrize("image,records,what,why,count", [
    ("/tmp/bot", [not_tracked(BOT, "its list of libraries is too large to follow; what it loads is not monitored"),
                  not_tracked(BOT, "too many hooks: libraries it loads from now on are not hooked")],
     "library calls of processes of the sample, among them bot (PID 102)", "list of libraries is too large", 1),
    ("/usr/lib64/ld-linux-x86-64.so.2", [not_tracked(BOT, "no AT_BASE: statically linked, or saved_auxv missing")],
     "library calls", "no AT_BASE", 1),
    ("/tmp/bot", [of("procdump_fail", BOT, Message="Timeout")], "memory of processes of the sample, among them s.elf (PID 100)",
     "the time for the dumps was up", 2),
    ("/tmp/bot", [of("procdump_fail", BOT, Message="Failed to read process memory", at=1999), of("procdump_fail", 100, Message="Timeout")],
     "memory of processes", "could not be read; the time", 2),
    # Said twice of one region; another
    ("/tmp/bot", [of("memdump", BOT, DumpPID=BOT, DumpAddr=addr, DumpSize="0x5000000", DumpFilename="(not dumped: size above ceiling)")
                  for addr in ("0x1000", "0x1000", "0x9000000")], "memory regions the sample used, among them 0x5000000 bytes at 0x1000",
     "larger than what is dumped", 2),
    # The beginning of a large one; a whole one, and one of an older engine
    ("/tmp/bot", [of("memdump", BOT, DumpPID=BOT, DumpAddr=addr, DumpSize="0x3000", DumpFilename="1000_aa", **size)
                  for addr, size in (("0x1000", {"RegionSize": "0x5000000", "AbsentPages": 0}),
                                     ("0x9000", {"RegionSize": "0x3000", "AbsentPages": 2}), ("0xc000", {}))],
     "memory regions the sample used, among them 0x5000000 bytes at 0x1000", "only in part", 1),
    ("/tmp/bot", [{"Plugin": "syscall", "Event": "calls_dropped", "Calls": 16384, "Reason": "too many calls have not returned"}] * 2,
     "calls of the guest's processes (syscall)", "in no record", 32768),
    # An engine newer than this
    ("/tmp/bot", [of("memdump_fail", BOT, Message="the disk is full")] * 3, "what memdump records of the sample", "the disk is full", 3),
], ids=["libraries", "through-the-loader", "dump-late", "dump-failed", "region", "region-in-part", "calls", "unknown"])
def test_a_loss_of_the_samples_is_one_entry(tmp_path, image, records, what, why, count):
    [entry] = linux(tmp_path, *records, image=image)["incomplete"]
    assert what in entry["what"] and why in entry["why"] and entry["count"] == count


def test_a_region_says_what_its_dump_does_not_have(tmp_path):
    (tmp_path / "dumps").mkdir()
    for name in ("1000_aa", "9000_bb", "c000_cc"):
        (tmp_path / "dumps" / name).write_bytes(b"\x90" * 0x3000)
    results = linux(tmp_path, *(
        of("memdump", BOT, DumpPID=BOT, DumpAddr=addr, DumpSize="0x3000", DumpFilename=name, **size)
        for addr, name, size in (("0x1000", "1000_aa", {"RegionSize": "0x5000000", "AbsentPages": 1}),
                                 ("0x9000", "9000_bb", {"RegionSize": "0x3000", "AbsentPages": 0, "ProtectedPages": 2}), ("0xc000", "c000_cc", {}))))
    [process] = results["procmemory"]
    assert [(r.get("size"), r.get("region_size"), r.get("absent_pages"), r.get("protected_pages")) for r in process["address_space"]] == [
        ("0x3000", "0x5000000", 1, None), ("0x3000", None, None, 2), ("0x3000", None, None, None)]


def extracted(job, name, content=b"\x7fELF the first part"):
    (job / "extracted").mkdir(exist_ok=True)
    (job / "extracted" / name).write_bytes(content)
    return f"/srv/results/job/extracted/{name}"


def test_a_file_past_the_limit_of_one_is_no_whole_file(tmp_path):
    dump = extracted(tmp_path, "00000000__tmp_payload")
    results = linux(tmp_path, of("fileextractor", BOT, Reason="WriteFile", FileName="/tmp/payload", Size=20, DumpFile=dump),
                    of("fileextractor", BOT, Reason="WriteFile past the per-file cap; this file is no longer extracted",
                       FileName="/tmp/payload", Size=134217729, DumpFile=dump, at=2001),
                    # none of it was copied
                    of("fileextractor", BOT, Reason="WriteFile past the per-file cap; this file is no longer extracted",
                       FileName="/tmp/large", Size=134217729, DumpFile="/srv/results/job/extracted/00000001__tmp_large", at=2002))
    [entry] = results["incomplete"]
    assert "/tmp/payload" in entry["what"] and "only in part" in entry["why"] and entry["count"] == 2
    [dropped] = results["dropped"]
    assert "incomplete copy" in dropped["reason"]


def test_a_linux_file_written_where_the_engine_does_not_look_is_said(tmp_path):
    dump = extracted(tmp_path, "00000000__tmp_part")
    way = "Written by copy_file_range, which is not followed: the copy is incomplete or missing"
    results = linux(tmp_path, of("fileextractor_fail", BOT, FileName="/tmp/copied", Source="/tmp/payload", Message=way),
                    of("fileextractor_fail", BOT, FileName="/tmp/mapped", at=2001,
                       Message="Mapped shared and writable, which is not followed: the copy is incomplete or missing"),
                    # A byte written the ordinary way afterwards takes nothing back
                    of("fileextractor", BOT, Reason="WriteFile", FileName="/tmp/copied", Size=1, DumpFile=dump, at=2002),
                    of("fileextractor_fail", BOT, FileName="/tmp/part", at=2003,
                       Message="Some of what was written could not be read from the memory of the process: the copy is incomplete"))
    unfollowed, cut = sorted(results["incomplete"], key=lambda e: "only in part among" in e["why"])
    assert "/tmp/copied" in unfollowed["what"] and "shared mapping" in unfollowed["why"] and unfollowed["count"] == 2
    assert "/tmp/part" in cut["what"] and cut["count"] == 1


def test_the_limit_of_the_trace_is_said_whoever_came_to_it(tmp_path):
    results = linux(tmp_path, of("fileextractor", ANOTHER, Reason="per-trace extraction cap reached; nothing more is extracted",
                                 FileName="/var/log/syslog", Size=4294967297, DumpFile="/srv/results/job/extracted/00000001__x"))
    [entry] = results["incomplete"]
    assert "late in the trace" in entry["what"]


def test_a_file_call_whose_name_was_not_read_is_said_and_names_no_file(tmp_path):
    """filetracer prints the call with a null name, and beside it what it could not read."""
    calls = {"NtWriteFile": {"FileHandle": "0x44"}, "NtQueryAttributesFile": {"Status": "0x0"}, "NtOpenDirectoryObject": {},
             "NtOpenFile": {"FileHandle": "0x48", "DesiredAccess": "FILE_WRITE_DATA", "Status": "0x0", "IoStatusBlock": 1}}
    records = []
    for n, (method, fields) in enumerate(calls.items()):
        records += [rec("filetracer_fail", 0x40 + n, 130, method=method, Message="The name that a file call was given could not be read"),
                    rec("filetracer", 0x40 + n, 130, method=method, FileName=None, **fields)]
    results = windows(tmp_path, *records)
    [entry] = results["incomplete"]
    assert entry["what"] == "what filetracer records of the sample" and entry["count"] == 4
    summary = results["behavior"]["summary"]
    named = [name for kind in ("files", "read_files", "write_files", "delete_files") for name in summary.get(kind) or ()]
    assert not [name for name in named if not name or "None" in name or "null" in name], named


@pytest.mark.parametrize("plugin, says, what", [
    ("regmon", "CmSetValueKey is not in this Windows' profile: a registry value that is changed during the call, and back before it returns, is not seen",
     "registry calls"),
    ("fileextractor", "nothing that was written is found in this Windows' file cache: a buffer that is changed during a write, and back before it returns, "
     "is not seen", "the content of files"),
])
def test_what_drakvuf_cannot_compare_on_this_windows_is_said_whole(tmp_path, plugin, says, what):
    """As the engine prints it: of no process, `Event` first."""
    [entry] = windows(tmp_path, {"Plugin": plugin, "Event": "not_tracked", "Reason": says})["incomplete"]
    assert what in entry["what"] and entry["why"].endswith("is not seen") and entry["count"] == 1


def failed(uid, name, pid=130, message="ZwMapViewOfSection failed with status 0xc0000017"):
    return rec("fileextractor_fail", uid, pid, FileName=name, Message=message)


def test_a_file_that_could_not_be_copied_is_said_to_be_missing(tmp_path):
    copied = rec("fileextractor", 0x60, 130, FileName="\\Users\\u\\later.exe", Size=9, SeqNum=1, Reason="WriteFile")
    results = windows(tmp_path, failed(0x40, "\\Users\\u\\later.exe"), failed(0x41, "\\Users\\u\\payload.exe"),
                      failed(0x42, "\\Users\\u\\payload.exe"), failed(0x43, "\\Windows\\log.etl", pid=ANOTHER), copied,
                      failed(0x70, "\\Users\\u\\full.exe", message="Per-trace extraction cap reached; the file is not extracted"))
    late, missing = sorted(results["incomplete"], key=lambda e: "payload" in e["what"])
    assert "payload.exe" in missing["what"] and "a step of the copy failed" in missing["why"] and missing["count"] == 1
    assert "full.exe" in late["what"] and "limit together" in late["why"] and late["count"] == 1


def test_a_process_whose_dump_was_not_finished_or_not_begun(tmp_path):
    (tmp_path / "procdumps").mkdir()
    for n, status in enumerate(("Success", "Empty")):
        (tmp_path / "procdumps" / f"procdump.{n}").write_bytes(b"x" * (10 if n == 0 else 0))
        (tmp_path / "procdumps" / f"procdump.{n}.metadata").write_text(json.dumps(
            {"DataFileName": f"procdump.{n}", "PID": 130 + n, "ProcessName": "s", "TargetPID": 130 + n, "TargetName": "s.exe",
             "Compression": "none", "DumpSize": "0xa", "Status": status}))
    done = rec("procdump", 0x90, 130, TargetPID=130, TargetName="s.exe", DumpReason="FinishAnalysis", DumpSize=10, Status="Success")
    child = [created(0x20 + n, 130, pid, "C:\\Users\\u\\c.exe", "c.exe") for n, pid in enumerate((131, 132))]
    [entry] = windows(tmp_path, *child, done)["incomplete"]
    assert entry["count"] == 2 and "PID 131" in entry["what"]
    assert "before it was finished" in entry["why"] and "before its turn" in entry["why"]


def test_a_process_in_its_creation_is_not_one_without_a_dump(tmp_path):
    """Its creator's records in its address space have its name and parent, and PID 0 (Dom0 2026-12-29)."""
    (tmp_path / "procdumps").mkdir()
    for n, pid in enumerate((130, 131)):
        (tmp_path / "procdumps" / f"procdump.{n}").write_bytes(b"x" * 10)
        (tmp_path / "procdumps" / f"procdump.{n}.metadata").write_text(json.dumps(
            {"DataFileName": f"procdump.{n}", "PID": pid, "ProcessName": "s", "TargetPID": pid, "TargetName": "s.exe",
             "Compression": "none", "DumpSize": "0xa", "Status": "Success"}))
    console = "\\Device\\HarddiskVolume2\\Windows\\System32\\conhost.exe"
    early = rec("syscall", 0x20, 0, ppid=130, method="NtAllocateVirtualMemory", ProcessName=console)
    child = created(0x21, 130, 131, "C:\\Windows\\System32\\conhost.exe", "conhost.exe 0x4")
    done = rec("procdump", 0x90, 130, TargetPID=130, TargetName="s.exe", DumpReason="FinishAnalysis", DumpSize=10, Status="Success")
    results = windows(tmp_path, early, child, done)
    assert "incomplete" not in results, results["incomplete"]


def test_a_dump_that_lacks_something_is_no_missing_dump(tmp_path):
    (tmp_path / "procdumps").mkdir()
    (tmp_path / "procdumps" / "procdump.0").write_bytes(b"x" * 10)
    (tmp_path / "procdumps" / "procdump.0.metadata").write_text(json.dumps(
        {"DataFileName": "procdump.0", "PID": 130, "ProcessName": "s", "TargetPID": 130, "TargetName": "s.exe", "Compression": "none",
         "DumpSize": "0xa", "Status": "Truncated", "Truncated": True, "Reason": "the size limit of one dump was reached"}))
    done = rec("procdump", 0x90, 130, TargetPID=130, TargetName="s.exe", DumpReason="FinishAnalysis", DumpSize=10, Status="Truncated")
    [entry] = windows(tmp_path, done)["incomplete"]
    assert entry["what"].startswith("process dump procdump.0 of") and entry["why"] == "the size limit of one dump was reached"


# --- which missing dump is one of the recording (2026-12-31) ----------------------------------------------------------

def sample_dumped(job, pid):
    """The sample's own dump, made at the end of the trace; its record."""
    (job / "procdumps").mkdir()
    (job / "procdumps" / "procdump.0").write_bytes(b"x" * 10)
    fields = {"TargetPID": pid, "TargetName": "s.exe", "Status": "Success"}
    (job / "procdumps" / "procdump.0.metadata").write_text(json.dumps(
        {"DataFileName": "procdump.0", "PID": pid, "ProcessName": "s", "Compression": "none", "DumpSize": "0xa", **fields}))
    return rec("procdump", 0x90, pid, DumpReason="FinishAnalysis", DumpSize=10, **fields)


def recording(results) -> list:
    return [(e["what"], e["count"]) for e in results.get("incomplete", ()) if e.get("recording")]


def test_a_process_of_the_guests_that_was_taken_over_is_not_dumped_at_the_end(tmp_path):
    """The engine dumps what began during the trace. explorer.exe (PID 50) ran before it: no dump of it was to be had."""
    results = windows(tmp_path, *service(0x21, 130, "NtCreateThreadEx", ProcessHandle="0x2f0", StartRoutine="0x1000", TargetPID=50),
                      sample_dumped(tmp_path, 130))
    assert [target for _, target, _ in followed(results)] == [50]
    assert recording(results) == [] and "recording_incomplete" not in results


def test_a_process_that_began_while_the_plugins_were_stopped_is_not_missed(tmp_path):
    """procmon is stopped first, and the system calls go on for up to two minutes: nobody can say how such a process ended,
    and a program that starts another every second has some in every run."""
    late = {**rec("syscall", 0xa0, 140, ppid=130, method="NtClose"), "ProcessName": "\\Device\\HarddiskVolume2\\Users\\u\\late.exe"}
    results = windows(tmp_path, sample_dumped(tmp_path, 130), late)
    assert 140 in [p["process_id"] for p in results["behavior"]["processes"]]
    assert recording(results) == [] and "recording_incomplete" not in results


@pytest.mark.parametrize("ended", [False, True])
def test_a_child_without_its_dump_counts_while_it_runs(tmp_path, ended):
    child = [created(0x20, 130, 131, "C:\\Users\\u\\c.exe", "c.exe")]
    if ended:
        child.append(rec("procmon", 0x30, 131, method="MmCleanProcessAddressSpace", ExitPid=131))
    results = windows(tmp_path, *child, sample_dumped(tmp_path, 130))
    assert recording(results) == ([] if ended else [("the memory of processes of the sample, among them c.exe (PID 131)", 1)])


def test_a_failed_dump_of_a_process_that_had_ended_is_said_and_is_no_fault_of_the_recording(tmp_path):
    ended = [rec("procdump_fail", 0x20, 130, Message="The file of the dump could not be created"),
             rec("procmon", 0x30, 130, method="MmCleanProcessAddressSpace", ExitPid=130)]
    results = windows(tmp_path, *ended)
    [entry] = results["incomplete"]
    assert "could not be created" in entry["why"] and recording(results) == []
    (tmp_path / "running").mkdir()
    assert recording(windows(tmp_path / "running", ended[0])) == [("the memory of processes of the sample, among them sample.exe (PID 130)", 1)]


@pytest.mark.parametrize("asked", [True, False])
def test_a_linux_sample_without_a_dump_counts_where_dumps_were_asked_for(tmp_path, asked):
    """The injected process ran before the plugins, and becomes the sample: it is dumped at the end as what began later is."""
    if asked:
        (tmp_path / "procdumps").mkdir()
    assert recording(linux(tmp_path)) == ([("the memory of processes of the sample, among them s.elf (PID 100)", 2)] if asked else [])


# --- the dump is that process's own, and there is something in it ----------------------------------------------------

def dump(job, n, pid, at, name="s.exe", content=b"x" * 10, compression="none", status="Success", reason="FinishAnalysis"):
    """procdump2's dump `n`, finished at `at`: its file and what is beside it. Its record, whose SN is the number."""
    (job / "procdumps").mkdir(exist_ok=True)
    (job / "procdumps" / f"procdump.{n}").write_bytes(content)
    (job / "procdumps" / f"procdump.{n}.metadata").write_text(json.dumps(
        {"DataFileName": f"procdump.{n}", "SequenceNumber": n, "PID": pid, "ProcessName": name, "TargetPID": pid, "TargetName": name,
         "Compression": compression, "DumpSize": "0xa", "Status": status}))
    return {**rec("procdump", 0xffff, pid, TargetPID=pid, TargetName=name, DumpReason=reason, DumpSize=10, SN=n, Status=status),
            "TimeStamp": f"{at:.6f}"}


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
@pytest.mark.parametrize("content, compression, status, missing", [
    (b"x", "none", "Success", False), (b"", "none", "Success", True), (b"", "none", "Truncated", True),
    (gzip.compress(b"x"), "gzip", "Success", False), (gzip.compress(b""), "gzip", "Success", True), (b"", "gzip", "Success", True),
    (gzip.compress(b"x")[:10], "gzip", "Success", True), (gzip.compress(b"x")[:-8], "gzip", "Truncated", False),
], ids=["data", "no-byte", "truncated-to-nothing", "gzip", "gzip-of-nothing", "gzip-no-byte", "gzip-header", "gzip-cut"])
def test_a_dump_with_nothing_in_it_is_no_dump(tmp_path, os_, content, compression, status, missing):
    """gzip, which sandboxd asks for, makes a file of 20 bytes of no memory at all."""
    pid = 130 if os_ == "windows" else BOT
    others = [] if os_ == "windows" else [dump(tmp_path, 1, 100, 3000, "s.elf")]
    results = (windows if os_ == "windows" else linux)(
        tmp_path, *others, dump(tmp_path, 0, pid, 3000, content=content, compression=compression, status=status))
    assert [(f"(PID {pid})" in what, count) for what, count in recording(results)] == ([(True, 1)] if missing else [])
    if missing:
        assert "has nothing in it" in next(e["why"] for e in results["incomplete"] if e.get("recording"))


def one_after_the_other(os_, *between, second="second"):
    """The trace's records of two processes of the sample that had PID 131. The first ends at 1000.048, the second begins at 1000.064."""
    if os_ == "windows":
        return [created(0x20, 130, 131, "C:\\Users\\u\\first.exe", "first.exe"), *between,
                rec("procmon", 0x30, 131, method="MmCleanProcessAddressSpace", ExitPid=131, ProcessName="\\Device\\HarddiskVolume2\\Users\\u\\first.exe"),
                created(0x40, 130, 131, f"C:\\Users\\u\\{second}.exe", f"{second}.exe")]
    trace = Trace()
    trace.uid = 0x20
    trace.clone(trace.pid, 131)
    trace.exec(131, "/tmp/first", "/tmp/first")
    trace.uid = 0x30
    trace._record("procmon", 131, "do_exit", ExitStatus=0, ExitStatusStr="0")
    trace.uid = 0x3f
    trace.clone(trace.pid, 131)
    trace.exec(131, f"/tmp/{second}", f"/tmp/{second}")
    return [*trace.records, *between]


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
@pytest.mark.parametrize("second", ["second", "first"], ids=["another-program", "the-same-program"])
@pytest.mark.parametrize("dumps, missing", [
    ((1000.035,), True), ((1000.035, 3000), False), ((3000,), False), ((), True), ((None,), True), ((None, 3000), False),
], ids=["the-first's", "both", "its-own", "none", "no-record-says-whose", "no-record-and-its-own"])
def test_the_dump_of_the_process_that_had_the_pid_before_is_no_dump_of_this_one(tmp_path, os_, second, dumps, missing):
    """By the time of the dump's record, and not by the program: a sample that starts itself again and again is one program."""
    suffix = ".exe" if os_ == "windows" else ""
    records = [dump(tmp_path, 0, 130 if os_ == "windows" else 100, 3000)]
    for n, at in enumerate(dumps, 1):
        record = dump(tmp_path, n, 131, at or 0, f"{'first' if at != 3000 else second}{suffix}",
                      reason="FinishAnalysis" if at == 3000 else "TerminateProcess")
        if at:
            records.append(record)
    run = one_after_the_other(os_, second=second)
    results = report(tmp_path, TargetOs.WINDOWS, launched(*run, *records)) if os_ == "windows" else report(tmp_path, TargetOs.UBUNTU, [*run, *records])
    assert recording(results) == ([(f"the memory of processes of the sample, among them {second}{suffix} (PID 131)", 1)] if missing else [])


def test_a_failed_dump_is_of_the_process_it_was_tried_on(tmp_path):
    """The first one's failed, which is said and no fault of the recording; the second one has its dump."""
    run = one_after_the_other("windows", rec("procdump_fail", 0x28, 131, Message="Failed to read process memory"))
    results = windows(tmp_path, *run, dump(tmp_path, 0, 130, 3000), dump(tmp_path, 1, 131, 3000, "second.exe"))
    [entry] = results["incomplete"]
    assert "first.exe (PID 131)" in entry["what"] and "could not be read" in entry["why"] and recording(results) == []


def test_the_dump_of_the_guests_process_that_had_the_pid_is_no_dump_of_the_samples(tmp_path):
    svchost = "C:\\Windows\\System32\\svchost.exe"
    before = [created(0x18, 50, 131, svchost, "svchost.exe"), rec("procmon", 0x1a, 131, method="MmCleanProcessAddressSpace", ExitPid=131),
              created(0x20, 130, 131, svchost, "svchost.exe")]
    results = windows(tmp_path, *before, dump(tmp_path, 0, 130, 3000), dump(tmp_path, 1, 131, 1000.025, svchost, reason="TerminateProcess"))
    assert recording(results) == [("the memory of processes of the sample, among them svchost.exe (PID 131)", 1)]


# --- Dom0 cannot read something of its own (2027-01-01) ---------------------------------------------------------------

def unreadable(monkeypatch, *names, after=0):
    """These files cannot be read, or only their first `after` lines; the names of those that were asked for."""
    asked, real = [], Path.open

    class Broken:
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.f.close()

        def __iter__(self):
            yield from itertools.islice(self.f, after)
            raise OSError(5, "Input/output error")

    def opened(path, mode="r", *args, **kw):
        if path.name not in names or "r" not in mode:
            return real(path, mode, *args, **kw)
        asked.append(path.name)
        if not after:
            raise OSError(5, "Input/output error")
        return Broken(real(path, mode, *args, **kw))
    monkeypatch.setattr(Path, "open", opened)
    return asked


def failures(results) -> list:
    return [(f["key"], f["error"]) for f in results["statistics"]["processing_failures"]]


def sample_and(os_, job, *records, dumped=True, content=b"x" * 10) -> dict:
    """The report of a sample that runs on, and has its dump or has none."""
    pid, name, run = (130, "s.exe", windows) if os_ == "windows" else (BOT, "bot", linux)
    (job / "procdumps").mkdir(exist_ok=True)
    others = [] if os_ == "windows" else [dump(job, 1, 100, 3000, "s.elf")]
    return run(job, *records, *others, *([dump(job, 0, pid, 3000, name, content)] if dumped else []))


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
@pytest.mark.parametrize("dumped", [True, False], ids=["a-dump", "no-dump"])
@pytest.mark.parametrize("names", [("engine_limits.log",), ("fileextractor.log",), ("procdump.log",), ("memdump.log",),
                                   ("engine_limits.log", "fileextractor.log", "procdump.log", "memdump.log")],
                         ids=["engine_limits", "fileextractor", "procdump", "memdump", "all"])
def test_a_log_that_cannot_be_read_decides_nothing_about_a_dump(tmp_path, monkeypatch, os_, dumped, names):
    pid = 130 if os_ == "windows" else BOT
    records = [of("fileextractor_fail", pid, FileName="/tmp/a", Message="a step failed"), of("fileextractor", pid, FileName="/tmp/b"),
               of("memdump", pid, DumpPID=pid, DumpAddr="0x1000", DumpSize="0x1000", DumpFilename="(not dumped: size above ceiling)")]
    asked = unreadable(monkeypatch, *names)
    # On Windows none is dumped then, and procdump.log has the record of another process's
    others = [dump(tmp_path, 7, ANOTHER, 2000, "svchost.exe", reason="TerminateProcess")]
    results = sample_and(os_, tmp_path, *records, *others, dumped=dumped)
    assert set(asked) == set(names)
    assert [(f"(PID {pid})" in what, count) for what, count in recording(results)] == ([] if dumped else [(True, 1)])
    assert results.get("recording_incomplete", False) is not dumped
    assert failures(results) == [("engine_limits", "OSError")] * len(names)
    # That the trace ended before is known only where nothing was there to be read
    for why in (e["why"] for e in results["incomplete"] if e.get("recording")):
        assert ("could not be read" in why) is bool({"engine_limits.log", "procdump.log"} & set(names))


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
def test_what_was_read_before_the_error_is_kept(tmp_path, monkeypatch, os_):
    """One line of each: the failed dump of the sample, with its reason; and of the dumps, the first."""
    pid = 130 if os_ == "windows" else BOT
    asked = unreadable(monkeypatch, "engine_limits.log", "procdump.log", after=1)
    results = sample_and(os_, tmp_path, of("procdump_fail", pid, Message="Timeout"), of("procdump_fail", pid, Message="later"),
                         dump(tmp_path, 7, ANOTHER, 2000, "svchost.exe", reason="TerminateProcess"), dumped=False)
    assert set(asked) == {"engine_limits.log", "procdump.log"}
    [why] = [e["why"] for e in results["incomplete"] if e.get("recording")]
    assert why.endswith(": the time for the dumps was up")


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
def test_without_the_times_a_dump_of_a_pid_used_again_is_nobodys(tmp_path, monkeypatch, os_):
    """Each of the two has its dump, and nothing says which is whose. Of the others' it is known."""
    suffix = ".exe" if os_ == "windows" else ""
    records = [dump(tmp_path, 0, 130 if os_ == "windows" else 100, 3000), dump(tmp_path, 1, 131, 1000.035, f"first{suffix}", reason="TerminateProcess"),
               dump(tmp_path, 2, 131, 3000, f"second{suffix}")]
    unreadable(monkeypatch, "procdump.log")
    run = one_after_the_other(os_)
    results = report(tmp_path, TargetOs.WINDOWS, launched(*run, *records)) if os_ == "windows" else report(tmp_path, TargetOs.UBUNTU, [*run, *records])
    assert recording(results) == [(f"the memory of processes of the sample, among them second{suffix} (PID 131)", 1)]


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
@pytest.mark.parametrize("fails, content, missing", [("scan", b"x", False), ("scan", b"", True), ("sidecar", b"x", True)],
                         ids=["a-dump-that-was-not-scanned", "an-empty-one", "nothing-says-whose-it-is"])
def test_a_list_of_dumps_that_could_not_be_made_is_no_missing_dump(tmp_path, monkeypatch, os_, fails, content, missing):
    """`procdump` is not in the report then, which says so. The files tell whether the process was dumped."""
    from sandboxd.postprocessing.plugins.cape_plugin.modules import FileInfo

    real, described = Path.read_text, FileInfo.describe

    def refused(path, *args, **kw):
        if path.name == "procdump.0.metadata":
            raise OSError(5, "Input/output error")
        return real(path, *args, **kw)

    def broken(self, path):
        if path.name.startswith("procdump."):
            raise MemoryError("no room")
        return described(self, path)
    monkeypatch.setattr(*((Path, "read_text", refused) if fails == "sidecar" else (FileInfo, "describe", broken)))
    results = sample_and(os_, tmp_path, content=content)
    assert failures(results) == [("procdump", "OSError" if fails == "sidecar" else "MemoryError")] and "procdump" not in results
    whys = [e["why"] for e in results["incomplete"] if e.get("recording")]
    assert len(whys) == missing and all(("nothing in it" if fails == "scan" else "could not be read") in why for why in whys)


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
@pytest.mark.parametrize("error, missing", [(PermissionError(13, "Permission denied"), True), (OSError(5, "Input/output error"), True),
                                            (FileNotFoundError(2, "No such file or directory"), False)], ids=["denied", "io", "not-asked-for"])
def test_a_folder_that_does_not_answer_is_one_that_was_asked_for(tmp_path, monkeypatch, os_, error, missing):
    real = os.stat

    def refused(path, *args, **kw):
        if str(path).endswith("/procdumps"):
            raise error
        return real(path, *args, **kw)
    monkeypatch.setattr(os, "stat", refused)
    assert bool(recording(sample_and(os_, tmp_path, dumped=False) if os_ == "windows" else linux(tmp_path))) is missing


def test_what_was_not_compared_of_the_kernel_is_no_rootkit(tmp_path):
    """A driver was unloaded and something else is in its place: rootkitmon cannot tell, and says that."""
    unlisted = {"Plugin": "rootkitmon", "Event": "not_tracked", "Type": "DriverCRC", "Action": "Unlisted",
                "Reason": "not in the list of drivers any more, and something else is in its place: b.sys"}
    changed = {"Plugin": "rootkitmon", "TimeStamp": "1001.5", "Type": "SSDT", "Action": "Modified"}
    results = windows(tmp_path, unlisted, changed)
    assert [a["message"] for a in results["behavior"]["anomaly"] if a["category"] == "rootkit"] == ["Modified"]
    [entry] = results["incomplete"]
    assert entry["what"] == "changes of the guest's kernel" and "in its place: b.sys" in entry["why"]


@pytest.mark.parametrize("plugin", ["fileextractor", "unixsocketmon", "filetracer"])
def test_dropped_calls_are_said_whatever_log_the_plugin_has(tmp_path, plugin):
    dropped = {"Plugin": plugin, "Event": "calls_dropped", "Calls": 1024, "Reason": "too many calls have not returned"}
    [entry] = linux(tmp_path, dropped)["incomplete"]
    assert plugin in entry["what"] and entry["count"] == 1024


@pytest.mark.parametrize("message, why", [("Timeout", "the time for the dumps was up"),
                                          ("Failed to read process memory", "its memory could not be read"),
                                          ("Too many processes wait to be dumped", "Too many processes wait to be dumped")])
def test_a_missing_dump_has_the_reason_drakvuf_gave(tmp_path, message, why):
    [entry] = windows(tmp_path, rec("procdump_fail", 0x90, 130, Message=message))["incomplete"]
    assert entry["what"].startswith("the memory of processes") and entry["why"].endswith(why)


def test_flooding_the_records_does_not_flood_the_report(tmp_path):
    records = [failed(0x100 + n, f"\\Users\\u\\{n}.exe", message=f"ZwCreateSection failed with status {n:#x}{'abcdefgh'[n % 8]}{n % 97}")
               for n in range(12_000)]
    results = windows(tmp_path, *records)
    [entry] = results["incomplete"]
    assert entry["count"] == 10_000 and len(json.dumps(results["engine_limits"])) < 20_000


def test_a_file_known_with_and_without_its_drive_is_counted_once():
    from sandboxd.postprocessing.plugins.cape_plugin.engine_limits import _Names

    names = _Names()
    for name in ("\\Users\\u\\a.exe", "C:\\Users\\u\\a.exe", "/tmp/a", "C:relative"):
        names.add(name)
    assert [name for _, name in names.seen.values()] == ["C:\\Users\\u\\a.exe", "/tmp/a", "C:relative"]


def test_a_deleted_file_whose_name_came_late_is_in_the_list(tmp_path):
    """The syscalls plugin has the call without a name, and filetracer the name, read where the call returned."""
    record = rec("syscall", 0x40, 130, method="NtDeleteFile", ObjectAttributes="0x20000")
    late = rec("filetracer", 0x41, 130, method="NtDeleteFile", FileName="\\??\\C:\\Users\\u\\payload.exe", ObjectAttributes="OBJ_CASE_INSENSITIVE")
    results = windows(tmp_path, record, late)
    assert [name for name in results["behavior"]["summary"]["delete_files"] if name.endswith("payload.exe")]
    assert "incomplete" not in results
