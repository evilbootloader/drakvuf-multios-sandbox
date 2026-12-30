"""Code the sample puts into a process outside its tree, by the ways that need no thread started there.

Until 2026-12-27 a process was the sample's from a remote thread, an APC or a thread's context set through a handle
the trace saw opened (Windows), from ptrace setting its registers, or from the exec of a file the sample wrote
(Linux). What these cover was in the trace and in no part of the report:

* a thread handle that was never opened by number: NtGetNextThread's, a duplicate, an inherited one;
* memory written and made executable with nothing started in it: a thread pool's queue, a callback pointer, a
  window message run it;
* a file the sample wrote that a Windows broker starts or a process loads as a library, with no API that names it;
* on Linux, memory written with ptrace, process_vm_writev or /proc/<pid>/mem, a thread named in place of its
  process, and a library the sample wrote that a daemon maps.

The shapes of the records are DRAKVUF's own: `TargetPID`, `TargetTID` and `TargetExecutable` on a system service
(syscalls/win.cpp), `TargetTID` from ptracemon, filetracer's `mmap`.
"""
from __future__ import annotations

import pytest

from sandboxd.guests import TargetOs
from sandboxd.tests.linux_guest import NR, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_noise import (
    COMMUNITY, PING, SAMPLE, api, by_broker, created, followed, handed_off, key_set, launched, opened, run, service,
    signed,
)
from sandboxd.tests.test_cape_signatures_linux import needs_tree
from sandboxd.tests.test_cape_split import rec, running, split
from sandboxd.tests.test_report_attribution import (
    UBIN, execs, forked, ftrace, linux, linux_job, pids, report_of,
)

VOLUME = "\\Device\\HarddiskVolume2"
SVCHOST = VOLUME + "\\Windows\\System32\\svchost.exe"
EXPLORER = VOLUME + "\\Windows\\explorer.exe"
NO_TRIGGER = "no trigger seen"


def unresolved(results):
    return [(u["pid"], u["call"]) for u in results["trace_split"]["transfers_unresolved"]]


def remote_writes(results):
    return [(w["pid"], w["target_pid"], w["call"]) for w in results["trace_split"]["remote_writes"]]


def incomplete(results):
    return [(e["what"], e["count"]) for e in results.get("incomplete", ())]


def keys(results):
    return " ".join(results["behavior"]["summary"]["write_keys"])


# --- Windows: whose a handle is, the engine says ---------------------------------------------------------------

@pytest.mark.parametrize("call, arguments, how", (
    ("NtQueueApcThread", {"ThreadHandle": "0x2f4", "ApcRoutine": "0x1000"}, "APC queued to a thread"),
    ("NtQueueApcThreadEx2", {"ThreadHandle": "0x2f4", "ApcFlags": "0x1", "ApcRoutine": "0x1000"}, "APC queued to a thread"),
    ("NtSetContextThread", {"ThreadHandle": "0x2f4", "ThreadContext": "0x2000"}, "thread context set"),
    ("NtCreateThreadEx", {"ProcessHandle": "0x2f0", "StartRoutine": "0x1000"}, "remote thread"),
))
def test_a_handle_nothing_saw_opened_is_followed_by_what_the_engine_read(tmp_path, call, arguments, how):
    """From NtGetNextThread or NtDuplicateObject, used by a direct syscall: no procmon record of an open, no apimon."""
    named = {"TargetPID": 50, **({"TargetTID": 7} if "ThreadHandle" in arguments else {})}
    results = run(tmp_path, *launched(
        key_set(0x20, 50, "ExplorersOwn"),
        *service(0x21, 130, call, **arguments, **named),
        key_set(0x23, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [(130, 50, f"{how} ({call})")]
    assert "ByTheSampleInExplorer" in keys(results) and "ExplorersOwn" not in keys(results)
    assert unresolved(results) == []


def test_a_thread_made_to_run_through_a_handle_nothing_names_is_said_not_dropped(tmp_path):
    results = run(tmp_path, *launched(
        # a trace of an engine from before: the handle is NtGetNextThread's
        *service(0x20, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ApcRoutine="0x1000"),
        # the engine looked and could not read it
        *service(0x22, 130, "NtSetContextThread", ThreadHandle="0x2f8", ThreadContext="0x2000",
                 TargetPID=None, TargetTID=None),
        # the sample's own thread, as the engine names it: nobody's injection, and nothing to say
        *service(0x24, 130, "NtQueueApcThread", ThreadHandle="0x2fc", ApcRoutine="0x1000", TargetPID=130, TargetTID=9),
        # one that failed
        *service(0x26, 130, "NtQueueApcThread", ret="0xc0000008", ThreadHandle="0x300", ApcRoutine="0x1000")))
    assert followed(results) == []
    assert unresolved(results) == [(130, "NtQueueApcThread"), (130, "NtSetContextThread")]
    assert [e["why"][:8] for e in results["incomplete"] if e["what"] == "processes the sample may have taken over"] == ["2 times "]


def test_the_engines_reading_wins_over_a_handle_value_given_out_again(tmp_path):
    """procmon saw 0x1c4 opened on explorer; the sample closed it by a route no record has and the value now names
    its own thread."""
    results = run(tmp_path, *launched(
        opened(0x20, 130, "0x1c4", 50, tid=3),
        *service(0x21, 130, "NtSetContextThread", ThreadHandle="0x1c4", ThreadContext="0x2000", TargetPID=130,
                 TargetTID=9)))
    assert followed(results) == [] and unresolved(results) == []


# --- Windows: code put into a process, and nothing seen to run it ----------------------------------------------

def written_into(uid, target, executable=None, source=130, handle="0x1c4", ret="0x0"):
    return service(uid, source, "NtWriteVirtualMemory", ret=ret, ProcessHandle=handle, BaseAddress="0x1f0000",
                   BufferSize="0x200", TargetPID=target, TargetExecutable=executable)


@pytest.mark.parametrize("prepared, how", (
    # PoolParty, a callback pointer, a window message: allocate, write, and a queue or a table runs it
    ((service(0x20, 130, "NtAllocateVirtualMemory", ProcessHandle="0x1c4", Protect="0x40", TargetPID=50),
      written_into(0x22, 50)),
     "memory of it written (NtWriteVirtualMemory) and made executable (NtAllocateVirtualMemory)"),
    ((written_into(0x20, 50, executable=0),
      service(0x22, 130, "NtProtectVirtualMemory", ProcessHandle="0x1c4", NewProtectWin32="0x20", TargetPID=50)),
     "memory of it written (NtWriteVirtualMemory) and made executable (NtProtectVirtualMemory)"),
    # a function of the target patched where it stands, which its own threads then call
    ((written_into(0x20, 50, executable=1),), "memory of it that may run written (NtWriteVirtualMemory)"),
    ((service(0x20, 130, "NtMapViewOfSection", SectionHandle="0x90", ProcessHandle="0x1c4", Win32Protect="0x20",
              TargetPID=50),), "an executable section mapped into it (NtMapViewOfSection)"),
), ids=("allocated-executable", "protected-executable", "written-where-it-runs", "section"))
def test_code_put_into_a_process_outside_the_tree_makes_it_the_samples(tmp_path, prepared, how):
    results = run(tmp_path, *launched(
        key_set(0x1f, 50, "ExplorersOwn"),
        *(r for call in prepared for r in call),
        # what runs it names no process: an entry on the target's own queue
        *service(0x28, 130, "NtSetIoCompletion", IoCompletionHandle="0x2c0", KeyContext="0x1f0000"),
        key_set(0x2a, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [(130, 50, f"{how}: {NO_TRIGGER}")]
    assert "ByTheSampleInExplorer" in keys(results) and "ExplorersOwn" not in keys(results)
    assert remote_writes(results) == []


def test_a_thread_made_to_run_after_the_write_is_the_transfer_and_is_listed_once(tmp_path):
    results = run(tmp_path, *launched(
        *service(0x20, 130, "NtAllocateVirtualMemory", ProcessHandle="0x1c4", Protect="0x40", TargetPID=50),
        *written_into(0x22, 50),
        *service(0x24, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1f0000", TargetPID=50)))
    assert followed(results) == [(130, 50, "remote thread (NtCreateThreadEx) after NtWriteVirtualMemory")]


def test_bytes_nothing_made_executable_are_data_and_the_report_says_so(tmp_path):
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"),
        *written_into(0x20, 50, executable=0),
        # memory that is not there to look at
        *written_into(0x22, 60, handle="0x1c8"),
        key_set(0x24, 50, "ExplorersOwn")))
    assert followed(results) == []
    assert remote_writes(results) == [(130, 50, "NtWriteVirtualMemory"), (130, 60, "NtWriteVirtualMemory")]
    assert "ExplorersOwn" not in keys(results)
    assert ("what processes the sample wrote into did afterwards", 2) in incomplete(results)


def test_what_every_process_creation_does_is_no_injection(tmp_path):
    """A creator writes its child's parameters; the launch's shell does that to the sample; a write that failed
    put nothing anywhere."""
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"),
        created(0x20, 130, 140, PING, PING),
        *written_into(0x21, 140, executable=1, handle="0xd8"),
        *service(0x23, 130, "NtProtectVirtualMemory", ProcessHandle="0xd8", NewProtectWin32="0x20", TargetPID=140),
        *written_into(0x25, 130, executable=1, source=100, handle="0xd8"),
        *written_into(0x27, 60, executable=1, handle="0x1c8", ret="0xc0000005"),
        # its own memory, by a real handle to itself
        *written_into(0x29, 130, executable=1, handle="0x1cc"),
        key_set(0x2b, 60, "ByAService")))
    assert followed(results) == []
    assert remote_writes(results) == [] and unresolved(results) == []
    assert "incomplete" not in results
    assert "ByAService" not in keys(results)


def test_a_trace_without_the_engines_reading_follows_what_memdump_and_procmon_name(tmp_path):
    """An engine from before 2026-12-27: procmon saw the handle opened, memdump names the target of the write."""
    results = run(tmp_path, *launched(
        opened(0x20, 130, "0x1c4", 50),
        *service(0x21, 130, "NtAllocateVirtualMemory", ProcessHandle="0x1c4", Protect="0x40"),
        rec("syscall", 0x23, 130, method="NtWriteVirtualMemory", Module="nt", Syscall=58, PreviousMode="User",
            ProcessHandle="0x1c4", BaseAddress="0x1f0000"),
        rec("memdump", 0x24, 130, method="NtWriteVirtualMemory", DumpReason="NtWriteVirtualMemory called",
            DumpPID=130, TargetPID=50),
        rec("sysret", 0x25, 130, method="NtWriteVirtualMemory", Module="nt", Syscall=58, Ret="0x0"),
        # a handle that trace says nothing of: the caller's own as likely as not, and left alone
        *service(0x26, 130, "NtProtectVirtualMemory", ProcessHandle="0x1d8", NewProtectWin32="0x20")))
    assert followed(results) == [
        (130, 50, f"memory of it written (NtWriteVirtualMemory) and made executable (NtAllocateVirtualMemory): {NO_TRIGGER}")]
    assert unresolved(results) == []


# --- Windows: a file the sample wrote, run by a process outside it ---------------------------------------------

LIBRARY, BINARY = "C:\\Users\\u\\AppData\\Local\\x.dll", "C:\\Users\\u\\AppData\\svc.exe"


def wrote(uid, pid, path, status="0x0"):
    """filetracer's record of a file made to be written, as CreateFile(GENERIC_WRITE, CREATE_ALWAYS) left it on a
    clone (2026-12-27): the name the caller gave, what was done (FILE_CREATED) and the status."""
    return rec("filetracer", uid, pid, method="NtCreateFile", FileName="\\??\\" + path, FileHandle="0x40",
               ObjectAttributes="OBJ_CASE_INSENSITIVE", IoStatusBlock=2 if status == "0x0" else 0,
               DesiredAccess="FILE_READ_ATTRIBUTES | SYNCHRONIZE | GENERIC_WRITE", Status=status)


def maps_image(uid, pid, image, path, attributes="0x1000000"):
    """NtCreateSection as the loader calls it for a library (SEC_IMAGE), with the file's name as the engine adds it."""
    return [{**r, "ProcessName": image} for r in service(
        uid, pid, "NtCreateSection", SectionHandle="0x911edfe2d8", DesiredAccess="0xd", SectionPageProtection="0x10",
        AllocationAttributes=attributes, FileHandle="0x7cc", FileName=VOLUME + path[2:])]


def test_a_library_the_sample_wrote_makes_the_process_that_loads_it_the_samples(tmp_path):
    """A hook's library, a provider's, one found before the real one: no call of the sample's goes into svchost."""
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"), running(70, 4, "spoolsv.exe"),
        wrote(0x20, 130, LIBRARY),
        # the shell looks at the new file for its icon: mapped as an image that cannot run
        *maps_image(0x21, 50, EXPLORER, LIBRARY, attributes="0x11000000"),
        key_set(0x23, 60, "SvchostsOwn"),
        *maps_image(0x24, 60, SVCHOST, LIBRARY),
        key_set(0x26, 60, "ByTheLibraryInSvchost"),
        # a library the sample had no part in
        wrote(0x27, 70, "C:\\Windows\\Temp\\own.dll"),
        *maps_image(0x28, 70, VOLUME + "\\Windows\\System32\\spoolsv.exe", "C:\\Windows\\Temp\\own.dll"),
        key_set(0x2a, 70, "ByTheSpooler"), key_set(0x2b, 50, "ByTheShell")))
    assert followed(results) == [
        (130, 60, "svchost.exe loaded as an image a file it wrote (\\users\\u\\appdata\\local\\x.dll)")]
    written = keys(results)
    assert "ByTheLibraryInSvchost" in written
    assert not [k for k in ("SvchostsOwn", "ByTheSpooler", "ByTheShell") if k in written]


def test_a_file_the_sample_wrote_is_followed_when_a_broker_starts_it_with_no_api_naming_it(tmp_path):
    """A service set up in the registry, a task from XML, a COM server: services.exe or svchost starts the file."""
    rundll = "C:\\Windows\\System32\\rundll32.exe"
    results = run(tmp_path, *launched(
        running(60, 4, "services.exe"), running(70, 4, "svchost.exe"),
        wrote(0x20, 130, BINARY),
        rec("filetracer", 0x21, 130, method="NtSetInformationFile", Operation="FileRenameInformation",
            FileSrc=VOLUME + "\\Users\\u\\AppData\\Local\\x.tmp", FileDst="\\??\\" + LIBRARY),
        by_broker(0x30, 60, "services.exe", 300, "C:\\Windows\\system32\\sppsvc.exe"),
        by_broker(0x31, 60, "services.exe", 310, f'"{BINARY}" -k run'),
        by_broker(0x32, 70, "svchost.exe", 320, f"{rundll} {LIBRARY},Run"),
        key_set(0x40, 300, "ByAnotherService"), key_set(0x41, 310, "ByTheService"), key_set(0x42, 320, "ByTheTask")))
    assert followed(results) == [
        (130, 310, "services.exe started a file it wrote (\\users\\u\\appdata\\svc.exe)"),
        (130, 320, "svchost.exe started a file it wrote (\\users\\u\\appdata\\local\\x.dll)")]
    written = keys(results)
    assert "ByTheService" in written and "ByTheTask" in written and "ByAnotherService" not in written


def test_the_samples_own_library_and_child_are_nothing_to_follow(tmp_path):
    results = run(tmp_path, *launched(
        wrote(0x20, 130, LIBRARY), wrote(0x21, 130, BINARY),
        *maps_image(0x22, 130, VOLUME + SAMPLE[2:], LIBRARY),
        created(0x24, 130, 140, BINARY, f'"{BINARY}"'),
        key_set(0x25, 140, "ByItsChild")))
    assert followed(results) == []
    assert "ByItsChild" in keys(results)


def test_the_samples_own_file_started_again_by_a_broker_is_the_sample(tmp_path):
    """`sc create` with its own path, a Run key: the sample wrote no file, and services.exe runs it once more."""
    results = run(tmp_path, *handed_off(),
                  running(60, 4, "services.exe"),
                  by_broker(0x30, 60, "services.exe", 310, f'"{SAMPLE}" -service'),
                  by_broker(0x31, 60, "services.exe", 320, "C:\\Windows\\System32\\cmd.exe /c ver"),
                  key_set(0x32, 310, "ByTheService"), key_set(0x33, 320, "ByAnotherShell"))
    assert followed(results) == [
        (100, 130, "explorer.exe started the file of the `explorer.exe <file>` it ran"),
        (130, 310, "services.exe started the sample's own file (\\users\\u\\desktop\\sample.exe)")]
    assert "ByTheService" in keys(results) and "ByAnotherShell" not in keys(results)


# --- Linux: a running process the sample wrote into -----------------------------------------------------------

CRON, DOCKERD = "/usr/sbin/cron", "/usr/bin/dockerd"


def ptraced(uid, request, **target):
    return linux("ptracemon", uid, 100, 1, UBIN, "ptrace", Type=request, **target)


def touched(uid, pid, image, name):
    """A file `pid` makes: what shows whose it is in the report."""
    return ftrace(uid, pid, 1, "openat", name, image=image, flags="577")


def transfers(results):
    return [(f["pid"], f["target_pid"], f["how"]) for f in results["trace_split"]["followed"]]


def test_ptrace_writing_code_into_a_process_makes_it_the_samples(tmp_path):
    """POKETEXT over the instruction the target stopped at: it runs when the target goes on (akamai's
    ptrace_poketext_write). The engine names the process (TargetPID) and the thread the call named."""
    results = report_of(tmp_path, *linux_job(
        touched(0x20, 60, CRON, "/var/crons-own"),
        ptraced(0x21, "PTRACE_ATTACH", TargetPID=60, TargetTID=60),
        ptraced(0x22, "PTRACE_POKETEXT", TargetPID=60, TargetTID=60),
        ptraced(0x23, "PTRACE_DETACH", TargetPID=60, TargetTID=60),
        touched(0x24, 60, CRON, "/tmp/by-the-code-in-cron"),
        # looked at, and left as it was
        ptraced(0x25, "PTRACE_PEEKTEXT", TargetPID=70, TargetTID=70),
        touched(0x26, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "ptrace PTRACE_POKETEXT")]
    assert pids(results) == {100, 60}
    files = results["behavior"]["summary"]["write_files"]
    assert "/tmp/by-the-code-in-cron" in files and not [f for f in files if f.startswith("/var/")]


def test_a_thread_named_in_place_of_its_process_is_found_by_its_own_records(tmp_path):
    """ptrace takes a thread's number. One that is no process's first names no process to the engine (TargetTID
    alone); until 2026-12-27 such a call left no record."""
    results = report_of(tmp_path, *linux_job(
        {**touched(0x20, 70, DOCKERD, "/var/dockers-own"), "TID": 71},
        ptraced(0x21, "PTRACE_SETREGS", TargetTID=71),
        {**touched(0x22, 70, DOCKERD, "/tmp/by-the-code-in-dockerd"), "TID": 71},
        # a thread no record of the trace is of
        ptraced(0x23, "PTRACE_POKEDATA", TargetTID=999)), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 70, "ptrace PTRACE_SETREGS")]
    assert unresolved(results) == [(100, "ptrace PTRACE_POKEDATA")]
    assert [e["why"][:7] for e in results["incomplete"] if e["what"] == "processes the sample may have taken over"] == ["1 time "]


def test_an_exec_by_a_thread_that_is_not_the_first_is_the_same_process_going_on(tmp_path):
    """The registers set are those of a thread of dockerd's that is not its first, and the code it is made to run
    execs (akamai's shell code aimed at such a thread, on a clone, 2026-12-27). The kernel ends the other threads
    for it, the first among them, and it goes on under the process's number. procmon had no record of that exec;
    now it has, and says which thread came in (CallerTID): the first thread's exit just before it was the end
    of the process in the tree, and the shell and what it did were in no part of the report."""
    results = report_of(tmp_path, *linux_job(
        {**touched(0x20, 70, DOCKERD, "/var/dockers-own"), "TID": 71},
        ptraced(0x21, "PTRACE_SETREGS", TargetTID=71),
        linux("procmon", 0x22, 70, 1, DOCKERD, "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS"),
        {**execs(0x23, 70, 1, "/bin/sh", "/bin/sh -c id", DOCKERD), "CallerTID": 71},
        touched(0x24, 70, "/usr/bin/dash", "/tmp/by-the-shell")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 70, "ptrace PTRACE_SETREGS")]
    [taken] = [p for p in results["behavior"]["processes"] if p["process_id"] == 70]
    assert (taken["process_name"], taken["environ"]["CommandLine"], taken["exited_ts"]) == ("sh", "/bin/sh -c id", None)
    assert taken["file_activities"]["write_files"] == ["/tmp/by-the-shell"]
    assert "/bin/sh -c id" in results["behavior"]["summary"]["executed_commands"]


def test_a_process_that_ended_and_whose_number_another_took_is_two(tmp_path):
    """Without CallerTID an exec after the exit is what it always was: another process."""
    results = report_of(tmp_path, *linux_job(
        forked(0x20, 100, 110, UBIN), execs(0x21, 110, 100, "/usr/bin/id", image=UBIN),
        linux("procmon", 0x22, 110, 100, "/usr/bin/id", "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS"),
        execs(0x23, 110, 100, "/usr/bin/whoami", image=UBIN)), os_=TargetOs.UBUNTU)
    assert sorted((p["process_name"], p["exited_ts"] is None) for p in results["behavior"]["processes"]
                  if p["process_id"] == 110) == [("id", False), ("whoami", True)]


def vm_write(uid, target, ret="0x40"):
    return ({**linux("syscall", uid, 100, 1, UBIN, "process_vm_writev", Module="linux", Syscall=311), "pid": hex(target)},
            linux("sysret", uid + 1, 100, 1, UBIN, "process_vm_writev", Module="linux", Syscall=311, Ret=ret))


def test_process_vm_writev_into_a_process_makes_it_the_samples_once_it_wrote(tmp_path):
    results = report_of(tmp_path, *linux_job(
        *vm_write(0x20, 60),
        touched(0x22, 60, CRON, "/tmp/by-the-code-in-cron"),
        # EPERM, and the sample writing into itself
        *vm_write(0x23, 70, ret="0xffffffffffffffff"), *vm_write(0x25, 100),
        touched(0x27, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "process_vm_writev")]
    assert pids(results) == {100, 60}


def test_memdumps_record_of_the_write_stands_in_where_the_syscalls_plugin_has_none(tmp_path):
    results = report_of(tmp_path, *linux_job(
        linux("memdump", 0x20, 100, 1, UBIN, "do_syscall_64", Syscall="process_vm_writev",
              DumpReason="Remote process memory write", TargetPID=60),
        touched(0x21, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "process_vm_writev (memdump's record)")]


def test_another_process_memory_file_opened_for_writing_makes_it_the_samples(tmp_path):
    """/proc/<pid>/mem ignores what the pages allow: the code the target runs is replaced where it stands. The
    open's record is of the call being made; the descriptor seen used says that it was."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", "/proc/60/mem", flags="2"),
        ftrace(0x21, 100, 1, "lseek", "/proc/60/mem", FileHandle=4),
        touched(0x22, 60, CRON, "/tmp/by-the-code-in-cron"),
        # read only (a credential dumper's, which has its own signature), and its own
        ftrace(0x23, 100, 1, "openat", "/proc/70/mem", flags="0"),
        ftrace(0x24, 100, 1, "read", "/proc/70/mem", FileHandle=5),
        ftrace(0x25, 100, 1, "openat", "/proc/self/mem", flags="2"),
        ftrace(0x26, 100, 1, "openat", "/proc/100/mem", flags="2"),
        ftrace(0x27, 100, 1, "close", "/proc/100/mem", FileHandle=6),
        touched(0x28, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]
    assert pids(results) == {100, 60}
    assert unresolved(results) == []


def test_a_memory_file_opened_and_never_seen_used_is_said_and_not_followed(tmp_path):
    """Linux refuses the open to a process that may not ptrace the target, and the record is of the call being
    made. Where it was not refused, what was written went by a way the trace does not have (io_uring)."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", "/proc/60/mem", flags="2"),
        touched(0x21, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}
    assert unresolved(results) == [(100, "/proc/60/mem opened for writing, not seen used")]


EACCES, EBADF, ENOTDIR = "0xfffffffffffffff3", "0xfffffffffffffff7", "0xffffffffffffffec"


def called(uid, call, name, ret, pid=100, **arguments):
    """A call on a file as a trace with the syscalls plugin has it: filetracer's record and the plugin's own at the
    entry, the return."""
    return (ftrace(uid, pid, 1, call, name, **arguments),
            {**linux("syscall", uid, pid, 1, UBIN, call, Module="linux", Syscall=257), "pathname": name},
            linux("sysret", uid + 1, pid, 1, UBIN, call, Module="linux", Syscall=257, Ret=ret))


def opens_memory(uid, target, ret):
    """An open of a process's memory for writing."""
    return called(uid, "openat", f"/proc/{target}/mem", ret, flags="2")


def test_the_opens_own_return_says_whether_it_was_made(tmp_path):
    """A descriptor returned is enough, used or not; EACCES is nothing, and not a transfer nobody could follow."""
    results = report_of(tmp_path, *linux_job(
        *opens_memory(0x20, 60, "0x4"),
        touched(0x22, 60, CRON, "/tmp/by-the-code-in-cron"),
        *opens_memory(0x23, 70, "0xfffffffffffffff3"),
        touched(0x25, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]
    assert pids(results) == {100, 60} and unresolved(results) == []
    assert not [what for what, _ in incomplete(results) if "taken over" in what]


def ptrace_call(uid, request, number, ret, **target):
    """A ptrace call as a trace with the syscalls plugin has it: the entry, ptracemon's record, the return."""
    return ({**linux("syscall", uid, 100, 1, UBIN, "ptrace", Module="linux", Syscall=101), "request": hex(number)},
            ptraced(uid + 1, request, **target),
            linux("sysret", uid + 2, 100, 1, UBIN, "ptrace", Module="linux", Syscall=101, Ret=ret))


def test_a_ptrace_call_the_kernel_refused_takes_nobody_over(tmp_path):
    """ptracemon's record is of the call being made. Without an attach before it the kernel answers ESRCH, and
    EIO for an address the target has nothing at (seen on a clone, 2026-12-27): nothing was written, and until
    then the target was followed all the same."""
    results = report_of(tmp_path, *linux_job(
        *ptrace_call(0x20, "PTRACE_POKETEXT", 4, "0xfffffffffffffffd", TargetPID=60, TargetTID=60),
        *ptrace_call(0x23, "PTRACE_SETREGS", 13, "0xfffffffffffffffb", TargetPID=60, TargetTID=60),
        touched(0x26, 60, CRON, "/var/crons-own"),
        *ptrace_call(0x27, "PTRACE_POKEDATA", 5, "0x0", TargetPID=70, TargetTID=70),
        touched(0x2a, 70, DOCKERD, "/tmp/by-the-code-in-dockerd")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 70, "ptrace PTRACE_POKEDATA")]
    assert pids(results) == {100, 70}


def test_a_write_through_a_descriptor_of_a_memory_file_is_one_too(tmp_path):
    """The descriptor came from somewhere the trace has no open of (inherited, passed over a socket)."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "pwrite64", "/proc/70/mem", FileHandle=4),
        touched(0x21, 70, DOCKERD, "/tmp/by-the-code-in-dockerd")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 70, "/proc/70/mem written")]


# --- Linux: a library the sample wrote, loaded by a process outside it ----------------------------------------

MODULE, LIBC = "/usr/lib/x86_64-linux-gnu/security/pam_x.so", "/usr/lib/x86_64-linux-gnu/libc.so.6"


def maps(uid, pid, image, name, call="mmap"):
    """filetracer's record of a file mapped with PROT_EXEC: PROT_READ|PROT_EXEC, MAP_PRIVATE."""
    return ftrace(uid, pid, 1, call, name, image=image, prot="5", flags="2")


def test_a_library_the_sample_wrote_makes_the_daemon_that_loads_it_the_samples(tmp_path):
    """A PAM or NSS module, a name in /etc/ld.so.preload: the daemon never execs anything of the sample's."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", MODULE, flags="577"),
        maps(0x21, 100, UBIN, MODULE),      # the sample trying its own library: nothing to follow
        touched(0x22, 60, CRON, "/var/crons-own"),
        maps(0x23, 60, CRON, MODULE),
        touched(0x24, 60, CRON, "/tmp/by-the-module-in-cron"),
        # what every process maps, which the sample only read; and a 32-bit daemon's mapping of it
        ftrace(0x25, 100, 1, "openat", LIBC, flags="524288"),
        maps(0x26, 70, DOCKERD, LIBC), maps(0x27, 70, DOCKERD, LIBC, call="mmap2"),
        touched(0x28, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]
    assert pids(results) == {100, 60}
    files = results["behavior"]["summary"]["write_files"]
    assert "/tmp/by-the-module-in-cron" in files and not [f for f in files if f.startswith("/var/")]
    # a mapping is no write of the file
    assert LIBC not in files


def test_a_library_named_for_the_record_alone_is_none_the_sample_wrote(tmp_path):
    """A thread of the sample has the name of a library that every process loads in memory when its open comes in, and
    another one when the kernel copies it: the call's second record has that one."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", LIBC, flags="577"),
        ftrace(0x20, 100, 1, "openat", MODULE, flags="577", name_at_call=LIBC),
        maps(0x23, 60, CRON, MODULE), touched(0x24, 60, CRON, "/tmp/by-the-module-in-cron"),
        maps(0x26, 70, DOCKERD, LIBC), touched(0x28, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]
    assert pids(results) == {100, 60}


def test_a_library_without_code_in_its_file_is_loaded_all_the_same(tmp_path):
    """Its relocations write the code into memory of no file. The loader's first mapping of it is PROT_READ, with
    MAP_PRIVATE|MAP_DENYWRITE."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", MODULE, flags="577"),
        ftrace(0x21, 60, 1, "mmap", MODULE, image=CRON, prot="1", flags="2050"),
        touched(0x22, 60, CRON, "/tmp/by-the-module-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]


def test_a_file_mapped_to_be_read_is_not_one_loaded(tmp_path):
    """The engine reports the mappings to run from; a record that says another protection is none of them."""
    data = "/var/lib/x/data.bin"
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", data, flags="577"),
        ftrace(0x21, 60, 1, "mmap", data, image=CRON, prot="1", flags="2"),
        touched(0x22, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}


def test_a_memfd_two_processes_name_alike_is_not_one_file(tmp_path):
    """`/memfd:jit (deleted)` is what the kernel calls every memfd of that name."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "write", "/memfd:jit (deleted)"),
        maps(0x21, 70, DOCKERD, "/memfd:jit (deleted)"),
        touched(0x22, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}


def test_what_the_guest_runs_by_itself_is_still_nobodys(tmp_path):
    """A daemon that writes into a child it traces, loads what it wrote and runs what it wrote: none is the
    sample's doing, whatever the sample does beside it."""
    results = report_of(tmp_path, *linux_job(
        forked(0x20, 70, 400, DOCKERD), execs(0x21, 400, 70, "/usr/bin/runc"),
        linux("ptracemon", 0x22, 70, 1, DOCKERD, "ptrace", Type="PTRACE_POKEDATA", TargetPID=400, TargetTID=400),
        {**linux("syscall", 0x23, 70, 1, DOCKERD, "process_vm_writev", Module="linux", Syscall=311), "pid": hex(400)},
        linux("sysret", 0x24, 70, 1, DOCKERD, "process_vm_writev", Module="linux", Syscall=311, Ret="0x8"),
        ftrace(0x25, 70, 1, "openat", "/proc/400/mem", image=DOCKERD, flags="2"),
        ftrace(0x26, 70, 1, "openat", "/var/lib/docker/plugin.so", image=DOCKERD, flags="577"),
        maps(0x27, 60, CRON, "/var/lib/docker/plugin.so"),
        touched(0x28, 400, "/usr/bin/runc", "/var/by-runc"), touched(0x29, 60, CRON, "/var/by-cron")),
        os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}
    assert "incomplete" not in results


# --- Linux: the signature ------------------------------------------------------------------------------------

INJECTION = "linux_process_injection"


def guest():
    """The sample (100) beside a daemon of the guest's (60), and a child of its own (110)."""
    g = Guest(image="/home/u/Desktop/sample")
    g._raw({"Plugin": "procmon", "PID": 60, "PPID": 1, "RunningProcess": CRON})
    g.clone(110)
    return g


def ptrace(g, request, **target):
    g.uid += 1
    g._record("ptracemon", g.pid, "ptrace", Type=request, **target)


def ptrace_returning(g, request, number, ret, **target):
    """The call as a trace with the syscalls plugin has it: the entry, ptracemon's record, the return."""
    g.uid += 1
    g._record("syscall", g.pid, "ptrace", ThreadName=g.comm[g.pid], Module="linux", vCPU=0, CR3="0x1c28000", Syscall=101,
              NArgs=4, Type="x64", request=hex(number), pid=hex(target["TargetTID"]), addr="0x0", data="0x0")
    ptrace(g, request, **target)
    g.uid += 1
    g._record("sysret", g.pid, "ptrace", Module="linux", vCPU=0, CR3="0x1c28000", Syscall=101,
              Ret=hex(ret & 0xFFFFFFFFFFFFFFFF), Info="")


def vm_writev(g, target, ret=64):
    NR["process_vm_writev"] = 311       # the x86-64 table has it; the guest's own list is of file calls
    try:
        g.syscall("process_vm_writev", ret, pid=target, lvec=0x7FFD0000, liovcnt=1, rvec=0x7FFD0100, riovcnt=1, flags=0)
    finally:
        del NR["process_vm_writev"]


def by(g, how, target):
    """Put code into `target` by `how`; what the signature then says of it."""
    if how == "ptrace-code":
        ptrace_returning(g, "PTRACE_POKETEXT", 4, 0, TargetPID=target, TargetTID=target, TargetProcessName=CRON)
        return {"ptrace": "PTRACE_POKETEXT", "what": "wrote its memory", "target": target}
    if how == "ptrace-registers":
        ptrace(g, "PTRACE_SETREGS", TargetPID=target, TargetTID=target, TargetProcessName=CRON)
        return {"ptrace": "PTRACE_SETREGS", "what": "set its registers", "target": target}
    if how == "ptrace-thread":      # a thread that is no process's first: the engine names no process
        ptrace(g, "PTRACE_POKEDATA", TargetPID=None, TargetTID=target + 1, TargetProcessName=None)
        return {"ptrace": "PTRACE_POKEDATA", "target": target + 1}
    if how == "process_vm_writev":
        vm_writev(g, target)
        return {"process_vm_writev": "wrote its memory", "target": target}
    fd = g.openat(f"/proc/{target}/mem", 0o2)
    if how == "mem-open":
        return {"file": f"/proc/{target}/mem", "how": "opened for writing", "target": target}
    g.by_fd("write", fd, count=8)
    return {"file": f"/proc/{target}/mem", "how": "written", "target": target}


def signature(results, name):
    # One that raised did not fire either: "it stays quiet" must not pass on a crash
    failed = [f for f in (results.get("statistics") or {}).get("signature_failures") or () if f.get("name") == name]
    assert not failed, failed
    return next((s for s in results.get("signatures", []) if s["name"] == name), None)


WAYS = ("ptrace-code", "ptrace-registers", "ptrace-thread", "process_vm_writev", "mem-open", "mem-write")


@needs_tree
@pytest.mark.parametrize("how", WAYS)
def test_code_put_into_a_daemon_is_an_injection_whichever_way(tmp_path, how):
    g = guest()
    said = by(g, how, 60)
    found = signature(g.report(tmp_path), INJECTION)
    assert found is not None and found["severity"] == 3
    assert [e for e in found["data"] if said.items() <= e.items()], found["data"]


@needs_tree
@pytest.mark.parametrize("how", WAYS)
def test_a_debugger_writing_into_the_child_it_started_is_none(tmp_path, how):
    g = guest()
    g.syscall("prctl", 0, on=110, option=15, arg2=0x1000)        # the child has a record: its threads are known
    if how == "ptrace-thread":
        ptrace(g, "PTRACE_POKEDATA", TargetPID=None, TargetTID=110, TargetProcessName=None)
    else:
        by(g, how, 110)
    assert signature(g.report(tmp_path), INJECTION) is None


@needs_tree
def test_what_only_looks_or_fails_is_no_injection(tmp_path):
    g = guest()
    ptrace(g, "PTRACE_ATTACH", TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    ptrace(g, "PTRACE_PEEKTEXT", TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    ptrace(g, "PTRACE_GETREGS", TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    # refused: no attach before it (ESRCH), an address the target has nothing at (EIO)
    ptrace_returning(g, "PTRACE_POKETEXT", 4, -3, TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    ptrace_returning(g, "PTRACE_SETREGS", 13, -5, TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    g.openat("/proc/60/mem", 0)                 # read only
    g.openat("/proc/60/mem", 0o2, failed=True)  # EACCES
    g.openat("/proc/self/mem", 0o2)
    vm_writev(g, 60, ret=-1)                    # EPERM
    results = g.report(tmp_path)
    assert signature(results, INJECTION) is None
    assert signature(results, "linux_process_memory_read") is not None


@needs_tree
def test_a_memory_file_read_and_sent_on_is_not_one_written(tmp_path):
    """sendfile's record names the file the bytes come from: a memory file opened to be read was "written"."""
    g = guest()
    NR["sendfile"] = 40
    try:
        g.by_fd("sendfile", g.openat("/proc/60/mem", 0), count=8)
    finally:
        del NR["sendfile"]
    results = g.report(tmp_path)
    assert signature(results, INJECTION) is None
    assert signature(results, "linux_process_memory_read") is not None


# --- Linux: reading another process's memory, which the injection signature leaves to this one ------------------

MEMORY_READ = "linux_process_memory_read"


def vm_readv(g, target, ret=64):
    NR["process_vm_readv"] = 310
    try:
        g.syscall("process_vm_readv", ret, pid=target, lvec=0x7FFD0000, liovcnt=1, rvec=0x7FFD0100, riovcnt=1, flags=0)
    finally:
        del NR["process_vm_readv"]


def read_by(g, how, failed=False):
    """Read the memory of cron (60) by `how`, or be refused; what the signature says of a read that was made."""
    target = dict(TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    if how in ("mem-open", "mem-open-thread"):     # the second by a thread's file, which is the same memory
        name = "/proc/60/mem" if how == "mem-open" else "/proc/60/task/61/mem"
        g.openat(name, 0, failed=failed)                                            # EACCES
        return {"file": name}
    if how == "process_vm_readv":
        vm_readv(g, 60, ret=-1 if failed else 64)                                   # EPERM
        return {"process_vm_readv": 60}
    if how == "ptrace-thread":      # a thread of cron's that is not its first: the engine names no process
        target = dict(TargetPID=None, TargetTID=61, TargetProcessName=None)
    ptrace_returning(g, "PTRACE_PEEKDATA", 2, -3 if failed else 0, **target)        # ESRCH: no attach before it
    return {"ptrace": "PTRACE_PEEKDATA", "target": target["TargetTID"]}


READS = ("mem-open", "mem-open-thread", "process_vm_readv", "ptrace", "ptrace-thread")


@needs_tree
@pytest.mark.parametrize("how", READS)
def test_another_processs_memory_read_is_credential_dumping_whichever_way(tmp_path, how):
    g = guest()
    said = read_by(g, how)
    found = signature(g.report(tmp_path), MEMORY_READ)
    assert found is not None and [e for e in found["data"] if said.items() <= e.items()], found


@needs_tree
@pytest.mark.parametrize("how", READS)
def test_a_read_the_kernel_refused_read_nothing(tmp_path, how):
    """As nobody (uid 65534) every way is refused. The open alone scored a job that read nothing 7.0, Malicious,
    on a clone (2026-12-27): a program that walks /proc as an ordinary user gets the same for every process."""
    g = guest()
    read_by(g, how, failed=True)
    assert signature(g.report(tmp_path), MEMORY_READ) is None


@needs_tree
def test_a_ptrace_read_with_no_return_in_the_trace_counts_as_made(tmp_path):
    """A trace without the syscalls plugin's records has ptracemon's alone."""
    g = guest()
    ptrace(g, "PTRACE_PEEKTEXT", TargetPID=60, TargetTID=60, TargetProcessName=CRON)
    assert signature(g.report(tmp_path), MEMORY_READ) is not None


# --- a library the sample wrote, loaded by a process outside it: what was followed is also named ----------------

LOADED = "injection_library_loaded_by_other_process"


@needs_tree
def test_a_library_another_process_loads_is_named_as_well_as_followed(tmp_path):
    """SetWindowsHookEx on a clone, 2026-12-27: explorer.exe was followed from the load of the sample's DLL, and
    the job scored 3.2, Clean, with no signature saying what had happened. The signature reads the fields
    trace_split gives what it followed for this reason (`library`, `loaded_by`), so this holds the two to each
    other."""
    found, results = signed(tmp_path, running(60, 4, "svchost.exe"), wrote(0x20, 130, LIBRARY),
                            *maps_image(0x21, 60, SVCHOST, LIBRARY))
    assert followed(results) == [
        (130, 60, "svchost.exe loaded as an image a file it wrote (\\users\\u\\appdata\\local\\x.dll)")]
    assert found[LOADED]["severity"] == 2
    [loaded] = found[LOADED]["data"]
    assert (loaded["library"], loaded["loaded_by"]) == ("\\users\\u\\appdata\\local\\x.dll", "svchost.exe (60)")
    assert loaded["process"].endswith("(130)")


@needs_tree
def test_its_own_library_in_itself_and_a_program_a_broker_starts_are_no_library_loaded(tmp_path):
    """The second is followed, by the file run: another thing, with signatures of its own."""
    found, results = signed(
        tmp_path, running(60, 4, "services.exe"), wrote(0x20, 130, LIBRARY), wrote(0x21, 130, BINARY),
        *maps_image(0x22, 130, VOLUME + SAMPLE[2:], LIBRARY),
        by_broker(0x30, 60, "services.exe", 310, f'"{BINARY}" -k run'))
    assert followed(results) == [(130, 310, "services.exe started a file it wrote (\\users\\u\\appdata\\svc.exe)")]
    assert LOADED not in found


@needs_tree
def test_a_library_a_daemon_loads_is_named_on_linux_too(tmp_path):
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", MODULE, flags="577"), maps(0x21, 100, UBIN, MODULE),
        maps(0x22, 60, CRON, MODULE)), os_=TargetOs.UBUNTU, signatures=True, community=COMMUNITY)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]
    [loaded] = signature(results, LOADED)["data"]
    assert (loaded["library"], loaded["loaded_by"]) == (MODULE, "cron (60)")


# --- what the review of 2026-12-27 found: a call is its record's own, and one refused is none -------------------

def test_a_call_is_known_by_its_own_name_whatever_else_its_record_holds(tmp_path):
    """The lines of memory and section calls were told apart by their text anywhere: a sample whose file is named
    after one has that name in every record of its own, and none of them was read; nor a service whose path has."""
    named = VOLUME + "\\Users\\u\\Desktop\\NtCreateSection.exe"
    binary = "C:\\Users\\u\\NtCreateSection\\svc.exe"
    results = run(tmp_path, *launched(
        running(60, 4, "services.exe"),
        *({**r, "ProcessName": named} for r in service(0x20, 130, "NtCreateThreadEx", ProcessHandle="0x2f0",
                                                       StartRoutine="0x1000", TargetPID=50)),
        key_set(0x23, 50, "ByTheSampleInExplorer"),
        api(0x24, 130, "CreateServiceW", ret="0x5f0", lpServiceName='0x1:"upd"',
            lpBinaryPathName='0x2:"' + binary.replace("\\", "\\\\") + '"'),
        by_broker(0x30, 60, "services.exe", 310, binary),
        key_set(0x31, 310, "ByTheService")))
    assert followed(results) == [
        (130, 50, "remote thread (NtCreateThreadEx)"),
        (130, 310, "services.exe started the service binary it registered (CreateServiceW)")]
    assert "ByTheSampleInExplorer" in keys(results) and "ByTheService" in keys(results)


def test_a_handle_the_engine_did_not_look_up_is_whose_the_trace_saw_it_opened_on(tmp_path):
    """On a guest whose structures the engine does not know its records have no `TargetPID`, as an older engine's
    have none (until the second review of 2026-12-27 they had null, on every call). procmon's record of the open
    and apimon's of the call are then what says whose the handle is."""
    results = run(tmp_path, *launched(
        opened(0x20, 130, "0x1c8", 50),
        *service(0x21, 130, "NtCreateThreadEx", ProcessHandle="0x1c8", StartRoutine="0x1000"),
        opened(0x23, 130, "0x1c4", 50, tid=3),
        *service(0x24, 130, "NtSetContextThread", ThreadHandle="0x1c4", ThreadContext="0x2000"),
        *service(0x26, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ApcRoutine="0x1000"),
        api(0x28, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ProcessId="50", ThreadId="7"),
        key_set(0x29, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [(130, 50, "remote thread (NtCreateThreadEx)"),
                                 (130, 50, "thread context set (NtSetContextThread)"),
                                 (130, 50, "APC queued to a thread (NtQueueApcThread)")]
    assert unresolved(results) == []


def test_a_handle_the_engine_read_nothing_under_names_nobody(tmp_path):
    """`TargetPID` null is the engine's answer: at the call the caller's table had no process under that handle,
    and the kernel refuses. A handle procmon saw opened on explorer.exe, closed since by a call it does not see
    (NtDuplicateObject closing its source), had explorer.exe followed for such a thread -- a Windows trace has no
    returns to say it was refused. apimon's lookup of a thread's handle does not ask what it is open on either."""
    unread = {"TargetPID": None, "TargetTID": None}
    results = run(tmp_path, *launched(
        opened(0x20, 130, "0x1c8", 50),
        service(0x21, 130, "NtCreateThreadEx", ProcessHandle="0x1c8", StartRoutine="0x1000", TargetPID=None)[0],
        opened(0x23, 130, "0x1c4", 50, tid=3),
        service(0x24, 130, "NtSetContextThread", ThreadHandle="0x1c4", ThreadContext="0x2000", **unread)[0],
        service(0x26, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ApcRoutine="0x1000", **unread)[0],
        api(0x28, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ProcessId="50", ThreadId="7"),
        key_set(0x29, 50, "ByExplorerItself")))
    assert followed(results) == [] and "ByExplorerItself" not in keys(results)
    assert unresolved(results) == [(130, "NtCreateThreadEx"), (130, "NtSetContextThread"), (130, "NtQueueApcThread")]


def test_a_handle_another_thread_closed_during_the_call_is_unresolved(tmp_path):
    """The engine prints such a call a second time: what the kernel found under the number is not known, whatever the
    handle was open on when the call came in -- here the sample's own process, in whose stead another was opened."""
    write = {"ProcessHandle": "0x1c4", "BaseAddress": "0x1f0000", "BufferSize": "0x8"}
    thread = {"ProcessHandle": "0x1c4", "StartRoutine": "0x1000"}
    results = run(tmp_path, *launched(
        service(0x20, 130, "NtWriteVirtualMemory", **write, TargetPID=130)[0],
        service(0x21, 130, "NtWriteVirtualMemory", **write, TargetPID=None, HandleClosedBy=8)[0],
        service(0x22, 130, "NtCreateThreadEx", **thread, TargetPID=130)[0],
        service(0x23, 130, "NtCreateThreadEx", **thread, TargetPID=None, HandleClosedBy=8)[0]))
    assert followed(results) == [] and remote_writes(results) == []
    assert sorted(unresolved(results)) == [(130, "NtCreateThreadEx"), (130, "NtWriteVirtualMemory")]


def memdump_of_a_write(uid, target, source=130):
    return rec("memdump", uid, source, method="NtWriteVirtualMemory", DumpReason="NtWriteVirtualMemory called",
               TargetPID=target)


@pytest.mark.parametrize("handle, named, first", (
    ("0x800000b4", 0, "call"), ("0x800000b4", 60, "call"), ("0x1c4", 60, "call"), ("0x1c4", 60, "memdump")))
def test_memdumps_word_on_a_handle_does_not_stand_against_the_engines(tmp_path, handle, named, first):
    """On a clone, 2026-12-27 (winj-khandle): NtWriteVirtualMemory through the shell's handle with bit 31 set,
    which the kernel refuses. The syscalls plugin read the caller's own table and said null. memdump looks such a
    handle up as the kernel's own callers' are, in the System process's table, and said 0: the report had a write
    into process 0. And it takes whatever a handle is open on for a process: a thread's handle, which the kernel
    refuses as well, named whatever number lies where a process has its own. Where the record has the engine's
    reading, memdump's is not asked -- in whichever order the two records come, in a trace without returns too."""
    call = service(0x20, 130, "NtWriteVirtualMemory", ProcessHandle=handle, BaseAddress="0x1f0000",
                   BufferSize="0x8", TargetPID=None)[0]
    pair = (call, memdump_of_a_write(0x20, named))
    results = run(tmp_path, *launched(running(60, 4, "svchost.exe"), *(pair if first == "call" else pair[::-1])))
    assert remote_writes(results) == [] and followed(results) == []
    assert unresolved(results) == [(130, "NtWriteVirtualMemory")]


def test_memdumps_record_before_the_calls_own_is_the_same_call(tmp_path):
    """An older engine's trace, without returns, where memdump's record comes first: one write into 60, not that
    and one more that nobody resolved."""
    call = service(0x20, 130, "NtWriteVirtualMemory", ProcessHandle="0x1c4", BaseAddress="0x1f0000",
                   BufferSize="0x8")[0]
    results = run(tmp_path, *launched(running(60, 4, "svchost.exe"), memdump_of_a_write(0x20, 60), call))
    assert remote_writes(results) == [(130, 60, "NtWriteVirtualMemory")] and unresolved(results) == []


def test_memdumps_word_is_taken_where_the_engine_has_none(tmp_path):
    """A trace of an engine from before 2026-12-27: the syscall's record has the handle and no reading of it."""
    call, returned = service(0x20, 130, "NtWriteVirtualMemory", ProcessHandle="0x1c4", BaseAddress="0x1f0000",
                             BufferSize="0x8")
    results = run(tmp_path, *launched(running(60, 4, "svchost.exe"), call, memdump_of_a_write(0x20, 60), returned))
    assert remote_writes(results) == [(130, 60, "NtWriteVirtualMemory")] and unresolved(results) == []


def test_a_file_write_no_record_says_was_made_makes_no_file_the_samples(tmp_path):
    """filetracer prints NtWriteFile and NtSetInformationFile as the call comes in, with no status. WriteFile on a
    handle of svchost.exe that is open for reading and a rename onto version.dll are refused, and each made the
    sample that file's writer: every svchost.exe services.exe started afterwards was the sample's, and every
    process that loaded version.dll. So was a version.dll made on a volume that is not the one Windows runs from,
    which a letter given to a directory of the sample's own (subst) is enough for."""
    version = "C:\\Windows\\System32\\version.dll"
    spooler = VOLUME + "\\Windows\\System32\\spoolsv.exe"
    results = run(tmp_path, *launched(
        running(60, 4, "services.exe"), running(70, 4, spooler),
        rec("filetracer", 0x20, 130, method="NtWriteFile", FileName=SVCHOST, FileHandle="0x40"),
        rec("filetracer", 0x21, 130, method="NtSetInformationFile", Operation="FileRenameInformation",
            FileSrc=VOLUME + "\\Users\\u\\x.tmp", FileDst="\\??\\" + version),
        wrote(0x22, 130, version, status="0xc0000022"),
        wrote(0x23, 130, "X:" + version[2:]),
        by_broker(0x30, 60, "services.exe", 310, "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        *maps_image(0x32, 70, spooler, version),
        key_set(0x34, 310, "ByAService"), key_set(0x35, 70, "ByTheSpooler")))
    assert followed(results) == []
    assert not [k for k in ("ByAService", "ByTheSpooler") if k in keys(results)]


def test_a_library_put_into_windows_own_directory_is_followed_where_it_was(tmp_path):
    """What an administrator's sample can do, and the rule above must not lose: the file made where Windows is."""
    planted = "C:\\Windows\\System32\\wbem\\planted.dll"
    spooler = VOLUME + "\\Windows\\System32\\spoolsv.exe"
    results = run(tmp_path, *launched(
        running(70, 4, spooler), wrote(0x20, 130, planted), *maps_image(0x22, 70, spooler, planted)))
    assert followed(results) == [
        (130, 70, "spoolsv.exe loaded as an image a file it wrote (\\windows\\system32\\wbem\\planted.dll)")]


def test_what_a_process_did_in_its_own_right_does_not_hide_what_it_does_for_the_sample(tmp_path):
    """svchost writes code into the spooler and starts a thread there, as itself. Taken over, it writes again and
    starts none: only the first time of each pair was kept, and a pair that ever had a thread was passed over."""
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"), running(70, 4, "spoolsv.exe"),
        *written_into(0x20, 70, executable=1, source=60),
        *service(0x22, 60, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=70),
        key_set(0x24, 70, "TheSpoolersOwn"),
        *service(0x30, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=60),
        *written_into(0x40, 70, executable=1, source=60),
        key_set(0x42, 70, "ByTheSampleInTheSpooler")))
    assert followed(results) == [
        (130, 60, "remote thread (NtCreateThreadEx)"),
        (60, 70, f"memory of it that may run written (NtWriteVirtualMemory): {NO_TRIGGER}")]
    assert "ByTheSampleInTheSpooler" in keys(results) and "TheSpoolersOwn" not in keys(results)


BAD_WINDOWS = {
    "memdump-thread": {**rec("memdump", 0x60, 130, method="NtWriteVirtualMemory", DumpReason="NtWriteVirtualMemory called",
                             DumpPID=130, TargetPID=50), "TID": [1]},
    "section-time": {**maps_image(0x60, 60, SVCHOST, LIBRARY)[0], "TimeStamp": "soon"},
    "open-answer": {**wrote(0x60, 130, BINARY), "IoStatusBlock": [2]},
    "open-time": {**wrote(0x60, 130, LIBRARY), "TimeStamp": ["soon"]},
}


@pytest.mark.parametrize("bad", sorted(BAD_WINDOWS))
def test_a_windows_record_no_reader_can_use_is_one_record_and_not_the_report(tmp_path, bad):
    """Every field is the guest's to choose. Each of these raised where the new readers took it, and with it went
    the whole report."""
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"), BAD_WINDOWS[bad],
        wrote(0x70, 130, LIBRARY), *maps_image(0x71, 60, SVCHOST, LIBRARY)))
    assert followed(results) == [
        (130, 60, "svchost.exe loaded as an image a file it wrote (\\users\\u\\appdata\\local\\x.dll)")]


def test_the_records_left_out_are_counted(tmp_path):
    """A creation whose image is a number, by a process outside the sample: one record the reader of what
    processes do to each other cannot use, and says so."""
    result = split(tmp_path, *launched(
        running(60, 4, "svchost.exe"),
        {**created(0x60, 60, 140, BINARY, f'"{BINARY}"'), "ImagePathName": 7},
        wrote(0x70, 130, LIBRARY), *maps_image(0x71, 60, SVCHOST, LIBRARY)))
    assert [(f["pid"], f["target_pid"], f["library"], f["loaded_by"]) for f in result.followed] == [
        (130, 60, "\\users\\u\\appdata\\local\\x.dll", "svchost.exe")]
    assert result.unread == 1


BAD_LINUX = {
    "pid-of-5000-digits": ftrace(0x60, 100, 1, "openat", "/proc/" + "9" * 5000 + "/mem", flags="2"),
    "map-time": {**maps(0x60, 60, CRON, MODULE), "TimeStamp": "soon"},
    "call-a-list": {**ftrace(0x60, 100, 1, "openat", "/proc/70/mem", flags="2"), "Syscall": ["openat"]},
    "thread-a-list": {**ptraced(0x60, "PTRACE_POKETEXT", TargetPID=70, TargetTID=70), "TID": [1]},
    "dump-time": {**linux("memdump", 0x60, 100, 1, UBIN, "do_syscall_64", Syscall="process_vm_writev",
                          DumpReason="Remote process memory write", TargetPID=70), "TimeStamp": ["soon"]},
}


@pytest.mark.parametrize("bad", sorted(BAD_LINUX))
def test_a_linux_record_no_reader_can_use_is_one_record_and_not_the_report(tmp_path, bad):
    results = report_of(tmp_path, *linux_job(
        BAD_LINUX[bad],
        ptraced(0x70, "PTRACE_POKETEXT", TargetPID=60, TargetTID=60),
        touched(0x71, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert (100, 60, "ptrace PTRACE_POKETEXT") in transfers(results)
    assert 70 not in pids(results)


def test_a_file_the_sample_was_refused_to_write_is_not_one_it_wrote(tmp_path):
    """filetracer's record is of the call being made. An open of libc for writing that the kernel refuses, a write
    through a descriptor that is open for reading, a rename that fails: each made the sample that file's writer,
    and every process that mapped libc afterwards the sample's. The syscalls plugin has what each returned."""
    results = report_of(tmp_path, *linux_job(
        *called(0x20, "openat", LIBC, EACCES, flags="2"),
        *called(0x22, "openat", LIBC, "0x3", flags="0"),
        *called(0x24, "write", LIBC, EBADF, FileHandle=3),
        *called(0x26, "rename", "/tmp/x", EACCES, newpath=LIBC),
        maps(0x28, 70, DOCKERD, LIBC), touched(0x29, 70, DOCKERD, "/var/dockers-own"),
        # and one it was let: the second of two opens, the first refused
        *called(0x2a, "openat", MODULE, EACCES, flags="577"),
        *called(0x2c, "openat", MODULE, "0x4", flags="577"),
        maps(0x2e, 60, CRON, MODULE), touched(0x2f, 60, CRON, "/tmp/by-the-module-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({MODULE})")]
    assert pids(results) == {100, 60}


def test_a_file_only_read_from_is_not_written(tmp_path):
    """sendfile's record names the file the bytes come from."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "sendfile", LIBC, FileHandle=3, out_fd="4", in_fd="3"),
        maps(0x21, 70, DOCKERD, LIBC), touched(0x22, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}


def test_a_memory_file_only_named_is_not_one_opened(tmp_path):
    """stat, truncate and creat carry the name the caller gave: no descriptor, and no proof of the open before
    them. A refused open and a stat by name was cron followed as "opened for writing"; a refused truncate alone,
    as "written"."""
    results = report_of(tmp_path, *linux_job(
        *opens_memory(0x20, 60, EACCES),
        ftrace(0x22, 100, 1, "newfstatat", "/proc/60/mem"),
        *called(0x23, "truncate", "/proc/60/mem", EACCES),
        *called(0x25, "creat", "/proc/70/mem", EACCES),
        touched(0x27, 60, CRON, "/var/crons-own"), touched(0x28, 70, DOCKERD, "/var/dockers-own")),
        os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and pids(results) == {100}
    assert unresolved(results) == []


def test_each_open_of_a_memory_file_has_its_own_return(tmp_path):
    """Only the first open of each file was kept, with the first return after it: one that failed and then one
    that was let read as refused. And a write through a descriptor counts once it wrote."""
    results = report_of(tmp_path, *linux_job(
        *opens_memory(0x20, 60, ENOTDIR),
        *opens_memory(0x22, 60, "0x4"),
        touched(0x24, 60, CRON, "/tmp/by-the-code-in-cron"),
        *called(0x25, "pwrite64", "/proc/70/mem", EBADF, FileHandle=5),
        touched(0x27, 70, DOCKERD, "/var/dockers-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]
    assert pids(results) == {100, 60} and unresolved(results) == []


def test_many_opens_of_memory_files_are_each_paired_with_their_return(tmp_path):
    """One thread, hundreds of opens, each refused but one: the pairing is by order, not a search per open (which
    was quadratic, and the sample chooses how many)."""
    uid = iter(range(0x100, 0x1000, 2))
    before = [r for n in range(100) for r in opens_memory(next(uid), 1000 + n, EACCES)]
    let = opens_memory(next(uid), 60, "0x4")
    after = [r for n in range(200) for r in opens_memory(next(uid), 2000 + n, EACCES)]
    results = report_of(tmp_path, *linux_job(
        *before, *let, *after, touched(0x1000, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]
    assert unresolved(results) == []


def test_an_open_whose_flags_the_engine_could_not_read_is_said(tmp_path):
    """openat2's flags are in a struct of the caller's; where the engine could not read it the open was dropped,
    with a descriptor returned or not."""
    results = report_of(tmp_path, *linux_job(
        *called(0x20, "openat2", "/proc/60/mem", "0x4"),
        *called(0x22, "openat2", "/proc/70/mem", EACCES),
        touched(0x24, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == []
    assert unresolved(results) == [(100, "/proc/60/mem opened, for writing or not the trace does not say")]


def test_an_exec_by_another_thread_brings_back_no_process_of_another_parent(tmp_path):
    """A number is given out again. cron's child 400 ended; the sample's vfork child is 400, and its exec, by a
    thread that is not its first, is printed before the clone's return. With CallerTID alone to go by, that exec
    brought cron's dead child back as `/bin/sh -c id`, and the sample's own process had no name."""
    results = report_of(tmp_path, *linux_job(
        forked(0x20, 60, 400, CRON), execs(0x21, 400, 60, "/usr/bin/run-parts", "run-parts /etc/cron.hourly", CRON),
        linux("procmon", 0x22, 400, 60, "/usr/bin/run-parts", "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS"),
        # eight seconds on: an exec that ends a process's first thread comes within milliseconds of that exit
        {**execs(0x2000, 400, 100, "/bin/sh", "/bin/sh -c id", UBIN), "CallerTID": 401},
        forked(0x2001, 100, 400, UBIN, ppid=1),
        touched(0x2010, 400, "/usr/bin/dash", "/tmp/by-the-shell")), os_=TargetOs.UBUNTU)
    assert [(p["process_name"], p["environ"]["CommandLine"]) for p in results["behavior"]["processes"]
            if p["process_id"] == 400] == [("sh", "/bin/sh -c id")]
    assert "/bin/sh -c id" in results["behavior"]["summary"]["executed_commands"]
    assert "/tmp/by-the-shell" in results["behavior"]["summary"]["write_files"]


@needs_tree
def test_a_library_is_named_by_the_reports_fields_whatever_its_name_says(tmp_path):
    """A file's name is the sample's to choose. While the signature read the words of `how`, a library in a
    directory with a line feed in its name was followed and not named."""
    odd = "/tmp/a\nb/pam_x.so"
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", odd, flags="577"), maps(0x21, 60, CRON, odd)),
        os_=TargetOs.UBUNTU, signatures=True, community=COMMUNITY)
    assert transfers(results) == [(100, 60, f"cron loaded a library it wrote ({odd})")]
    [loaded] = signature(results, LOADED)["data"]
    assert (loaded["library"], loaded["loaded_by"]) == (odd, "cron (60)")


@needs_tree
def test_a_program_started_is_no_library_loaded_whatever_its_name_says(tmp_path):
    """...and a program cron started, named with the words of the other reason, was a library cron had loaded."""
    crafted = "/tmp/a loaded a library it wrote (b"
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "openat", crafted, flags="577"),
        forked(0x21, 60, 400, CRON), execs(0x22, 400, 60, crafted, image=CRON)),
        os_=TargetOs.UBUNTU, signatures=True, community=COMMUNITY)
    assert transfers(results) == [(100, 400, f"cron started a file it wrote ({crafted})")]
    assert signature(results, LOADED) is None


# --- the second review of 2026-12-27: what the first one's fixes lost or let in ---------------------------------

from sandboxd.postprocessing.plugins.cape_plugin import trace_split as split_module  # noqa: E402


def test_a_write_of_nothing_is_no_write(tmp_path):
    """NtWriteVirtualMemory of no bytes at an address in explorer's code: the engine says the page may run, and
    that was code put into explorer."""
    results = run(tmp_path, *launched(
        *service(0x20, 130, "NtWriteVirtualMemory", ProcessHandle="0x1c4", BaseAddress="0x7ff600001000",
                 BufferSize="0x0", TargetPID=50, TargetExecutable=1),
        key_set(0x29, 50, "ByExplorerItself")))
    assert followed(results) == [] and remote_writes(results) == []


def test_memdumps_record_of_a_write_of_nothing_is_no_write_either(tmp_path):
    """On a clone, 2026-12-27 (winj-zero): the call's own record was rightly left out, and memdump's record of
    the same call, which names the target and has `DumpSize` 0, was then taken for a write of its own: the report
    listed a remote write into the shell."""
    call = service(0x20, 130, "NtWriteVirtualMemory", ProcessHandle="0x1c4", BaseAddress="0x7ff814c51000",
                   BufferSize="0x0", TargetPID=50, TargetExecutable=0)[0]
    results = run(tmp_path, *launched(call, {**memdump_of_a_write(0x24, 50), "DumpSize": "0x0"},
                                      key_set(0x29, 50, "ByExplorerItself")))
    assert followed(results) == [] and remote_writes(results) == [] and unresolved(results) == []


def test_memory_made_executable_before_the_sample_came_makes_no_code_of_its_data(tmp_path):
    """A service host allocates executable memory in a service it hosts, in its own right. The sample takes the
    host over and writes plain data into the service -- every page of it there, none that may run. With the last
    times of both taken together the service was the sample's."""
    results = run(tmp_path, *launched(
        running(60, 4, "svchost.exe"), running(70, 4, "spoolsv.exe"),
        *service(0x20, 60, "NtAllocateVirtualMemory", ProcessHandle="0x2a0", Protect="0x40", TargetPID=70),
        *service(0x30, 130, "NtCreateThreadEx", ProcessHandle="0x1c8", StartRoutine="0x1000", TargetPID=60),
        *written_into(0x40, 70, executable=0, source=60, handle="0x2a0"),
        key_set(0x50, 70, "ByTheSpoolerItself")))
    assert followed(results) == [(130, 60, "remote thread (NtCreateThreadEx)")]
    assert remote_writes(results) == [(60, 70, "NtWriteVirtualMemory")]


def test_all_a_file_allows_is_no_write_of_one_of_windows_own(tmp_path):
    """An open that asks for MAXIMUM_ALLOWED is let on version.dll in System32, and allows no write there: the
    spooler loading it is nobody's."""
    version = "C:\\Windows\\System32\\version.dll"
    spooler = VOLUME + "\\Windows\\System32\\spoolsv.exe"
    result = split(tmp_path, *launched(
        running(70, 4, spooler),
        {**wrote(0x70, 130, version), "DesiredAccess": "SYNCHRONIZE | MAXIMUM_ALLOWED", "IoStatusBlock": 1},
        *maps_image(0x71, 70, spooler, version)))
    assert result.followed == []


@pytest.mark.parametrize("changes", ({"DesiredAccess": "SYNCHRONIZE | MAXIMUM_ALLOWED", "IoStatusBlock": 1},
                                     {"Status": "0x108", "IoStatusBlock": 1}))
def test_a_file_opened_to_be_written_in_a_less_usual_way_is_the_samples_too(tmp_path, changes):
    """With NtWriteFile no longer asked, a library overwritten through a handle opened with MAXIMUM_ALLOWED, or
    by an open whose status of success is not 0, had no writer: svchost loading it was not followed."""
    result = split(tmp_path, *launched(
        running(60, 4, "svchost.exe"),
        {**wrote(0x70, 130, LIBRARY), **changes}, *maps_image(0x71, 60, SVCHOST, LIBRARY)))
    assert [(f["pid"], f["target_pid"]) for f in result.followed] == [(130, 60)]


def test_a_memory_file_written_through_descriptor_0_is_written(tmp_path):
    """The engine prints FileHandle for every descriptor but 0. A memory file opened by another name, as
    descriptor 0, and written: the write's record names /proc/60/mem and has no FileHandle."""
    results = report_of(tmp_path, *linux_job(
        ftrace(0x20, 100, 1, "pwrite64", "/proc/60/mem", count="8"),
        touched(0x22, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem written")]


def test_a_descriptor_that_allows_no_write_is_no_open_for_writing(tmp_path):
    """open(x, O_PATH | O_RDWR) gives anyone a descriptor, of libc as of a daemon's memory, and nothing can be
    written through it."""
    path_only = str(0o10000002)
    results = report_of(tmp_path, *linux_job(
        *called(0x20, "openat", "/proc/60/mem", "0x4", flags=path_only),
        *called(0x24, "openat", LIBC, "0x5", flags=path_only),
        maps(0x28, 70, DOCKERD, LIBC), touched(0x2a, 70, DOCKERD, "/var/dockers-own"),
        touched(0x2c, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and unresolved(results) == [] and pids(results) == {100}


def opened_by(uid, pid, image, target, ret):
    """An open of a process's memory for writing by a process that is not the sample's first, and its return."""
    return (ftrace(uid, pid, 1, "openat", f"/proc/{target}/mem", image=image, flags="2"),
            linux("sysret", uid + 1, pid, 1, image, "openat", Module="linux", Syscall=257, Ret=ret))


def test_a_memory_file_opened_again_once_the_sample_is_in_the_opener_is_followed(tmp_path):
    """dockerd opens cron's memory in its own right; the sample takes dockerd over; dockerd opens it again. Of
    the opens that were let only the first was kept, which is not the sample's."""
    results = report_of(tmp_path, *linux_job(
        *opened_by(0x20, 70, DOCKERD, 60, "0x5"),
        *vm_write(0x30, 70),
        *opened_by(0x40, 70, DOCKERD, 60, "0x6"),
        touched(0x50, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert set(transfers(results)) == {(100, 70, "process_vm_writev"), (70, 60, "/proc/60/mem opened for writing")}


def test_an_open_past_what_is_kept_is_followed_once_its_descriptor_is_used_and_said(tmp_path, monkeypatch):
    """Past MAX_CALLS an open's return is not read. One that was let and whose descriptor is then used was
    neither followed nor listed; and nothing said that the limit was passed."""
    monkeypatch.setattr(split_module._LinuxEvidence, "MAX_CALLS", 2)
    results = report_of(tmp_path, *linux_job(
        *opens_memory(0x20, 1000, EACCES), *opens_memory(0x24, 1001, EACCES),
        *opens_memory(0x28, 60, "0x4"),
        ftrace(0x2c, 100, 1, "lseek", "/proc/60/mem", FileHandle=4),
        touched(0x30, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]
    assert [count for what, count in incomplete(results) if what.startswith("which of the sample's opens")] == [1]


def test_an_exec_by_another_thread_of_a_daemon_init_adopted_is_the_same_process(tmp_path):
    """The record's PPID is the parent now; the node's is the one that made it. A sample's child that init
    adopted, exec'ing from a thread that is not its first, was a new process of systemd's and out of the report."""
    results = report_of(tmp_path, *linux_job(
        forked(0x20, 100, 300, UBIN),
        linux("procmon", 0x30, 300, 1, UBIN, "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS"),
        {**execs(0x31, 300, 1, "/bin/sh", "/bin/sh -c id", UBIN), "CallerTID": 301},
        touched(0x40, 300, "/usr/bin/dash", "/tmp/by-the-shell")), os_=TargetOs.UBUNTU)
    assert [(p["process_name"], p["environ"]["CommandLine"]) for p in results["behavior"]["processes"]
            if p["process_id"] == 300] == [("sh", "/bin/sh -c id")]
    assert "/tmp/by-the-shell" in results["behavior"]["summary"]["write_files"]


def test_a_number_given_out_again_under_the_same_parent_brings_back_no_dead_child(tmp_path):
    """The sample's child 400 ended. Seconds later its vfork child is 400 again and execs from a thread that is
    not its first, before the clone's return is printed: two processes, where the parent alone to go by made
    the first one run on."""
    results = report_of(tmp_path, *linux_job(
        forked(0x20, 100, 400, UBIN), execs(0x21, 400, 100, "/usr/bin/run-parts", "run-parts /etc/cron.hourly", UBIN),
        linux("procmon", 0x22, 400, 100, "/usr/bin/run-parts", "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS"),
        {**execs(0x2000, 400, 100, "/bin/sh", "/bin/sh -c id", UBIN), "CallerTID": 401},
        forked(0x2001, 100, 400, UBIN, ppid=1),
        touched(0x2010, 400, "/usr/bin/dash", "/tmp/by-the-shell")), os_=TargetOs.UBUNTU)
    assert [p["environ"]["CommandLine"] for p in results["behavior"]["processes"] if p["process_id"] == 400] == [
        "run-parts /etc/cron.hourly", "/bin/sh -c id"]


@needs_tree
def test_whose_a_target_is_does_not_wear_out():
    """linux_process_injection leaves out what a process does to its own children. The walk that found them had
    a limit on its steps in all, so a sample with a long line of forks could use it up: from then on its own
    children were reported, and filled the list before the daemon it then wrote into."""
    import importlib
    from pathlib import Path

    from sandboxd.postprocessing.plugins.cape_plugin import signatures as cape_signatures

    cape_signatures._install_cape_names(Path(COMMUNITY).resolve())
    module = importlib.import_module("modules.signatures.linux.injection_linux")
    line = [{"process_id": 1000 + i, "parent_id": 999 + i, "seqid": i + 1, "parent_seqid": i,
             "threads": [str(1000 + i), str(5000 + i)]} for i in range(2000)]
    daemon = {"process_id": 60, "parent_id": 1, "seqid": 9000, "parent_seqid": 0, "threads": ["60"]}
    tree = module._Tree(line + [daemon])
    first = line[0]
    assert all(tree.under(2999, first) for _ in range(600))         # 1.2 million steps of the old walk
    assert tree.under(1001, first) and tree.under(5001, first)      # its child, and a thread of its child's
    assert tree.under(2999, first) and tree.under(6999, line[1998])
    assert not tree.under(60, first) and not tree.under(1000, line[1]) and not tree.under(4242, first)
    # a report without sequence numbers: by the numbers of the processes, in the order they are listed
    plain = [{"process_id": p["process_id"], "parent_id": p["parent_id"], "threads": p["threads"]} for p in line[:50]]
    older = module._Tree(plain + [{"process_id": 60, "parent_id": 1, "threads": ["60"]}])
    assert older.under(1049, plain[0]) and older.under(5049, plain[3]) and not older.under(60, plain[0])
    assert not older.under(1000, plain[1])
    # a daemon whose parent is not in the report and ended before a child of the sample's was given that number
    child = {"process_id": 700, "parent_id": 1000, "seqid": 3000, "parent_seqid": 1, "threads": ["700"]}
    orphan = {"process_id": 60, "parent_id": 700, "seqid": 9000, "parent_seqid": 8000, "threads": ["60"]}
    reused = module._Tree([first, child, orphan])
    assert reused.under(700, first) and not reused.under(60, first)


def test_the_names_a_sample_writes_by_do_not_use_up_the_search_for_its_library(tmp_path):
    """Each name written by was compared with every file of its base name that some process mapped, up to a limit on
    the comparisons in all. A thousand files called x, mapped by the sample itself, and four thousand opens of an x
    that is not there used it up, and the library the sample then wrote for cron was nobody's."""
    job, uid = linux_job(), 0x100
    for i in range(1000):
        job += [ftrace(uid, 100, 1, "openat", f"/tmp/d{i}/x", flags="577", dirfd="-100"), maps(uid + 1, 100, UBIN, f"/tmp/d{i}/x")]
        uid += 2
    for i in range(4001):
        job.append(ftrace(uid, 100, 1, "openat", f"/tmp/e{i}/x", flags="1", dirfd="-100"))
        uid += 1
    job += [ftrace(uid, 100, 1, "openat", MODULE, flags="577", dirfd="-100"), maps(uid + 1, 60, CRON, MODULE)]
    found = split(tmp_path, *job, os_=TargetOs.UBUNTU)
    assert [(f["pid"], f["target_pid"], f["how"]) for f in found.followed] == [
        (100, 60, f"cron loaded a library it wrote ({MODULE})")]


def test_a_name_without_its_directory_is_every_file_that_ends_in_it(tmp_path):
    """...and how a name is looked up changes nothing of what it names: whole, by its end at a slash and not in the
    middle of a word, with `./` and `../` taken out, and never the guest's own programs."""
    files = {"/opt/a/lib/x.so", "/opt/b/lib/x.so", "/opt/b/mylib/x.so", "/usr/lib/x.so", "/opt/x.so"}
    find = split_module._LinuxEvidence._named_files(files)
    assert find("/opt/a/lib/x.so") == ("/opt/a/lib/x.so",) and find("/opt/c/x.so") == ()
    assert find("/usr/lib/x.so") == ("/usr/lib/x.so",)
    assert set(find("lib/x.so")) == {"/opt/a/lib/x.so", "/opt/b/lib/x.so"}
    assert set(find("../.././lib/x.so")) == {"/opt/a/lib/x.so", "/opt/b/lib/x.so"}
    assert set(find("x.so")) == files - {"/usr/lib/x.so"}
    assert find("so") == () and find("y.so") == () and find("..") == () and find(".") == ()


def test_code_written_where_it_may_run_dates_the_takeover_whatever_thread_comes_later(tmp_path):
    """A function of the shell's written over runs when the shell next calls it. An APC queued much later, for
    nothing, made the shell the sample's from the APC on only, and what it did in between was not in the report."""
    results = run(tmp_path, *launched(
        *written_into(0x20, 50, executable=1),
        key_set(0x30, 50, "ByTheCodeWrittenOverTheShells"),
        *service(0x900, 130, "NtQueueApcThread", ThreadHandle="0x2f4", ApcRoutine="0x1000", TargetPID=50, TargetTID=7),
        key_set(0x910, 50, "AfterTheApc")))
    assert "ByTheCodeWrittenOverTheShells" in keys(results) and "AfterTheApc" in keys(results)
    assert any(how.endswith(NO_TRIGGER) for _, _, how in followed(results))


# --- the third review of 2026-12-27: what the second one's fixes lost, and what was still open ----------------

def older_write(uid, handle, size="0x200"):
    """NtWriteVirtualMemory as an engine from before 2026-12-27 prints it: a handle, and not whose it is."""
    return service(uid, 130, "NtWriteVirtualMemory", ProcessHandle=handle, BaseAddress="0x1f0000", BufferSize=size)[0]


def test_memdumps_record_after_the_calls_own_is_that_calls_and_not_the_next_ones(tmp_path):
    """On every trace of a clone memdump's record of a write comes after the call's own (236 of 236 looked at). Of a
    handle nothing saw opened, an older engine's record left no entry, memdump's made one, and the thread's next
    write took it for its own: a write was in no part of the report, and an injection with it."""
    def in_its_own(directory, *records):
        (tmp_path / directory).mkdir()
        return run(tmp_path / directory, *records)
    services = running(60, 4, "svchost.exe"), running(70, 4, "spoolsv.exe")
    two = older_write(0x20, "0x2c8"), memdump_of_a_write(0x21, 60), older_write(0x24, "0x2cc"), memdump_of_a_write(0x25, 70)
    results = in_its_own("two", *launched(*services, *two))
    assert remote_writes(results) == [(130, 60, "NtWriteVirtualMemory"), (130, 70, "NtWriteVirtualMemory")]
    assert unresolved(results) == []
    results = in_its_own("made-executable", *launched(
        *services, opened(0x1e, 130, "0x1c4", 70),
        service(0x1f, 130, "NtAllocateVirtualMemory", ProcessHandle="0x1c4", Protect="0x40")[0], *two,
        key_set(0x30, 70, "ByTheSampleInTheSpooler")))
    assert [(s, t) for s, t, _ in followed(results)] == [(130, 70)] and "ByTheSampleInTheSpooler" in keys(results)
    # a write of nothing after it takes nothing with it
    results = in_its_own("nothing", *launched(*services, *two[:2], older_write(0x24, "0x2cc", "0x0")))
    assert remote_writes(results) == [(130, 60, "NtWriteVirtualMemory")]
    # and memdump's records alone, in a trace without the syscalls plugin's
    results = in_its_own("alone", *launched(*services, two[1], two[3]))
    assert remote_writes(results) == [(130, 60, "NtWriteVirtualMemory"), (130, 70, "NtWriteVirtualMemory")]


def test_a_write_an_older_engine_does_not_resolve_waits_for_what_it_returned(tmp_path):
    """The same record in a trace with returns: refused, it put nothing anywhere; with no word of memdump's it is
    left alone, as before."""
    refused = service(0x20, 130, "NtWriteVirtualMemory", ret="0xc0000005", ProcessHandle="0x2c8", BaseAddress="0x1f0000",
                      BufferSize="0x200")
    alone = service(0x24, 130, "NtWriteVirtualMemory", ProcessHandle="0x2cc", BaseAddress="0x1f0000", BufferSize="0x200")
    results = run(tmp_path, *launched(running(60, 4, "svchost.exe"), refused[0], memdump_of_a_write(0x20, 60), refused[1],
                                      *alone))
    assert remote_writes(results) == [] and followed(results) == [] and unresolved(results) == []


@pytest.mark.parametrize("read", (None, 50), ids=("nobody", "the-shell"))
def test_memdumps_heuristic_does_not_stand_against_the_engines_reading(tmp_path, read):
    """memdump's record of a remote thread names the process its own lookup of the handle came to. Where the engine
    read no process under that handle the kernel refuses the call, and the shell was followed for it."""
    call = service(0x20, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000", TargetPID=read)[0]
    heuristic = rec("memdump", 0x21, 130, method="NtCreateThreadEx", DumpReason="CreateRemoteThread heuristic", DumpPID=130,
                    TargetPID=50)
    results = run(tmp_path, *launched(call, heuristic, key_set(0x29, 50, "InTheShell")))
    if read is None:
        assert followed(results) == [] and unresolved(results) == [(130, "NtCreateThreadEx")]
        assert "InTheShell" not in keys(results)
    else:
        assert followed(results) == [(130, 50, "remote thread (NtCreateThreadEx)"),
                                     (130, 50, "memdump CreateRemoteThread heuristic")]


def ended(uid, pid, ppid, image):
    return linux("procmon", uid, pid, ppid, image, "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS")


@pytest.mark.parametrize("adopted", (False, True), ids=("the-injected-process", "a-daemon-init-adopted"))
def test_a_process_goes_on_however_long_ago_its_first_thread_ended(tmp_path, adopted):
    """main() leaves by pthread_exit and another thread runs on, and execs a second later. Taken for the exec's own
    end of the first thread only within a quarter of a second, the shell was a new process of nobody's, and what it
    did was in no part of the report. The exit's record and the exec's name the same program and the same parent."""
    pid = 300 if adopted else 100
    results = report_of(tmp_path, *linux_job(
        *([forked(0x20, 100, 300, UBIN)] if adopted else []),
        touched(0x21, pid, UBIN, "/tmp/by-the-sample"),
        ended(0x30, pid, 100 if adopted else 1, UBIN),
        {**execs(0x30 + 1000, pid, 1, "/bin/sh", "/bin/sh -c id", UBIN), "CallerTID": pid + 1},
        touched(0x30 + 1010, pid, "/usr/bin/dash", "/tmp/by-the-shell")), os_=TargetOs.UBUNTU)
    assert [p["environ"]["CommandLine"] for p in results["behavior"]["processes"] if p["process_id"] == pid] == ["/bin/sh -c id"]
    assert "/tmp/by-the-shell" in results["behavior"]["summary"]["write_files"]


def test_an_open_after_the_takeover_is_the_last_one_whatever_was_written_before(tmp_path):
    """dockerd opens cron's memory in its own right and writes through it; then the sample is in dockerd, and opens
    it again. The write, read after the opens, put the time of the last one back to before the takeover."""
    def by_docker(uid, call, ret, **arguments):
        return (ftrace(uid, 70, 1, call, "/proc/60/mem", image=DOCKERD, **arguments),
                linux("sysret", uid + 1, 70, 1, DOCKERD, call, Module="linux", Syscall=257, Ret=ret))
    results = report_of(tmp_path, *linux_job(
        *by_docker(0x20, "openat", "0x5", flags="2"), *by_docker(0x24, "pwrite64", "0x8", FileHandle=5, count="8"),
        *vm_write(0x30, 70), *by_docker(0x40, "openat", "0x6", flags="2"),
        touched(0x50, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 70, "process_vm_writev"), (70, 60, "/proc/60/mem opened for writing")]


@pytest.mark.parametrize("flags", (str(0o10000000), "0"), ids=("O_PATH", "O_RDONLY"))
def test_a_descriptor_that_may_be_of_another_open_does_not_say_the_refused_one_was_let(tmp_path, flags):
    """open(O_RDWR) is refused, an open that asks for less is let, and its descriptor is closed. A record of a
    descriptor was taken for proof that the open for writing was let, and cron was followed."""
    results = report_of(tmp_path / "refused", *linux_job(
        *opens_memory(0x20, 60, EACCES), *called(0x24, "openat", "/proc/60/mem", "0x3", flags=flags),
        *called(0x28, "close", "/proc/60/mem", "0x0", FileHandle=3),
        touched(0x40, 60, CRON, "/var/crons-own")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [] and unresolved(results) == []
    # where the open for writing was let, its own return says so
    results = report_of(tmp_path / "let", *linux_job(
        *called(0x20, "openat", "/proc/60/mem", "0x3", flags=flags), *opens_memory(0x24, 60, "0x4"),
        *called(0x28, "close", "/proc/60/mem", "0x0", FileHandle=3),
        touched(0x40, 60, CRON, "/tmp/by-the-code-in-cron")), os_=TargetOs.UBUNTU)
    assert transfers(results) == [(100, 60, "/proc/60/mem opened for writing")]


@needs_tree
@pytest.mark.parametrize("at, fires", (("2026-12-27 12:00:09,000", True), ("2026-12-27 12:00:01,200", False)),
                         ids=("the-daemon", "the-child"))
def test_a_number_given_out_again_is_whose_it_was_at_the_call(at, fires):
    """The sample's child 812 ended and a daemon has the number: a write into the daemon was one into the sample's
    own child, and linux_process_injection stayed quiet."""
    import importlib
    from datetime import datetime, timezone
    from pathlib import Path

    from sandboxd.postprocessing.plugins.cape_plugin import signatures as cape_signatures

    cape_signatures._install_cape_names(Path(COMMUNITY).resolve())
    module = importlib.import_module("modules.signatures.linux.injection_linux")
    noon = datetime(2026, 12, 27, 12, tzinfo=timezone.utc).timestamp()
    sample = {"process_id": 100, "parent_id": 50, "seqid": 1, "parent_seqid": 0, "process_name": "sample", "threads": ["100"],
              "started_ts": noon, "exited_ts": None}
    child = {"process_id": 812, "parent_id": 100, "seqid": 2, "parent_seqid": 1, "process_name": "sample", "threads": ["812"],
             "started_ts": noon + 1, "exited_ts": noon + 1.5}
    daemon = {"process_id": 812, "parent_id": 1, "seqid": 40, "parent_seqid": 7, "process_name": "cron", "threads": ["812"],
              "started_ts": noon + 5, "exited_ts": None}
    found = module.ProcessInjection({"behavior": {"processes": [sample, child, daemon]}, "statistics": {}})
    found.pid = None
    found.on_call({"syscall": "process_vm_writev", "arguments": [{"name": "pid", "value": "812"}], "return": "0x40",
                   "timestamp": at}, sample)
    assert bool(found.on_complete()) is fires
