"""What a creation does in the process it makes is no injection; what comes after it, or into another process, is."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, service, signed
from sandboxd.tests.test_cape_noise import opened as process_opened
from sandboxd.tests.test_cape_split import rec

WRITTEN, RESUMED = "injection_write_process", "resumethread_remote_process"
TOOL = "C:\\Windows\\System32\\tool.exe"
PROCESS, THREAD, CHILD = 0x2B0, 0x2B4, 5000


def child(uid, pid=130, image=TOOL, win32=True, size=0x11C0, flags=0x80000, ret=1):
    """CreateProcess as the recorded runs of cmd.exe show it: the kernel makes the process, its creator writes into it and resumes it, and
    CreateProcessInternalW returns. Suspended: it leaves out the resume. `win32` False: the sample calls the service by itself."""
    kernel = rec("procmon", uid, pid, Method="NtCreateUserProcess", Status="0x0", NewProcessHandle=hex(PROCESS), NewPid=CHILD,
                 NewThreadHandle=hex(THREAD), NewTid=CHILD + 4, CommandLine=image, ImagePathName=image)
    calls = [called(uid, pid, "NtCreateUserProcess", outputs={"ProcessHandle": PROCESS, "ThreadHandle": THREAD}, kernel=[kernel]),
             wrote(uid + 1, pid, size=size), wrote(uid + 2, pid, size=8)]
    if not flags & 4:
        calls.append(resumed(uid + 3, pid))
    if win32:
        calls.append(called(uid + 4, pid, "CreateProcessInternalW", ret=ret, lpCommandLine=image, dwCreationFlags=flags,
                            kernel=[kernel] if ret else None))
    return calls


def wrote(uid, pid=130, api="NtWriteVirtualMemory", handle=PROCESS, size=0x200, ret=0, tid=None):
    record = called(uid, pid, api, ret=ret, **(
        dict(ProcessHandle=handle, BaseAddress=0x1F0000, Buffer="x", NumberOfBytesToWrite=size) if api.startswith("Nt") else
        dict(hProcess=handle, lpBaseAddress=0x1F0000, lpBuffer="x", nSize=size)))
    return record if tid is None else {**record, "TID": tid}


def resumed(uid, pid=130, handle=THREAD, of=CHILD):
    """apimon reads in the handle table whose thread it is (NtQueueApcThread_hook)."""
    return called(uid, pid, "NtResumeThread", ThreadHandle=handle, resolved={"ThreadHandle": [f"ProcessId={of}", f"ThreadId={of + 4}"]})


def opened(uid, of, handle=0x1A4):
    return called(uid, 130, "NtOpenProcess", DesiredAccess=0x1FFFFF, ClientId=f"{of}:0", outputs={"ProcessHandle": handle}, kernel=[
        rec("procmon", uid, 130, Method="NtOpenProcess", ProcessHandle=hex(handle), DesiredAccess="0x1fffff", ClientID=of)])


def got_into(uid, target):
    """The engine's records of a thread started in `target`: trace_split then follows it."""
    return [process_opened(uid, 130, "0x1c4", target),
            rec("memdump", uid + 1, 130, method="NtWriteVirtualMemory", DumpReason="NtWriteVirtualMemory called", DumpPID=130, TargetPID=target),
            *service(uid + 2, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1000")]


def of(found):
    return {WRITTEN, RESUMED} & set(found)


@pytest.mark.parametrize("flags, after", [(0x80000, []), (4, [resumed(0x30)]), (4, [])])
def test_control_a_program_that_starts_another(tmp_path, flags, after):
    """cmd.exe and explorer.exe; an installer that puts its child in a job before it lets it run."""
    assert not of(signed(tmp_path, *child(0x20, flags=flags), *after)[0])


def test_a_write_into_a_child_beyond_what_its_creation_wrote(tmp_path):
    found = signed(tmp_path, *child(0x20, flags=4), wrote(0x30), resumed(0x31))[0]
    assert of(found) == {WRITTEN, RESUMED}
    # the evidence is that call, not one of the creation
    assert found[WRITTEN]["call_marks"] == found[RESUMED]["call_marks"] == 1
    assert "sample.exe" in str(found[WRITTEN]["data"]) and str(CHILD) in str(found[WRITTEN]["data"])


def test_a_write_into_a_child_that_runs(tmp_path):
    assert of(signed(tmp_path, *child(0x20), wrote(0x30))[0]) == {WRITTEN}


@pytest.mark.parametrize("after", [[], [called(0x40, 130, "CreateProcessInternalW", ret=0, lpCommandLine="no such")], child(0x40)])
def test_a_creation_by_the_service_alone_writes_nothing_by_itself(tmp_path, after):
    """So the write between is the sample's, whatever creation it lets follow."""
    assert of(signed(tmp_path, *child(0x20, win32=False), *after)[0]) == {WRITTEN, RESUMED}


def test_a_write_from_another_thread_and_a_large_one_during_a_creation(tmp_path):
    calls = child(0x20)
    calls.insert(1, wrote(0x20, tid=9))
    assert WRITTEN in signed(tmp_path, *calls)[0]
    assert WRITTEN in signed(tmp_path, *child(0x20, size=0x20000))[0]


@pytest.mark.parametrize("api, ret, does", [("NtWriteVirtualMemory", 0, True), ("NtWriteVirtualMemory", 0xC0000005, False),
                                            ("NtWriteVirtualMemory", 0x8000000D, True), ("WriteProcessMemory", 1, True),
                                            ("WriteProcessMemory", 0, False)])
def test_a_write_into_a_process_that_was_there(tmp_path, api, ret, does):
    found = signed(tmp_path, opened(0x20, 50), wrote(0x21, api=api, handle=0x1A4, ret=ret))[0]
    assert (WRITTEN in found) is does


def test_every_process_written_to_is_named(tmp_path):
    opens = [opened(0x20 + i, pid, 0x1A4 + 4 * i) for i, pid in enumerate((50, 120))]
    text = str(signed(tmp_path, *opens, *(wrote(0x28 + i, handle=0x1A4 + 4 * i) for i in range(2)))[0][WRITTEN]["data"])
    assert "(50)" in text and "(120)" in text


BROWSER = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"


@pytest.mark.parametrize("image, runs, matches", [(BROWSER, BROWSER, set()), (BROWSER, TOOL, {WRITTEN, RESUMED}),
                                                  ("C:\\Users\\u\\chrome.exe", "C:\\Users\\u\\chrome.exe", {WRITTEN, RESUMED})])
def test_control_a_browser_and_its_sandboxed_child(tmp_path, image, runs, matches):
    """It writes the policy into its child before that runs. Another program's process, and a file of that name elsewhere, are not that."""
    by = [{**r, "ProcessName": "\\Device\\HarddiskVolume2" + image[2:]}
          for r in (*child(0x30, 140, runs, flags=4), wrote(0x38, 140, size=0x8000), resumed(0x39, 140))]
    assert of(signed(tmp_path, created(0x20, 130, 140, image, image), *by)[0]) == matches


def test_control_the_reporter_of_a_crash(tmp_path):
    fault = "C:\\Windows\\System32\\WerFault.exe"
    for path, does in ((fault, False), ("C:\\Users\\u\\WerFault.exe", True)):
        resumes = {**resumed(0x31, 140, of=130), "ProcessName": "\\Device\\HarddiskVolume2" + path[2:]}
        found = signed(tmp_path, created(0x20, 130, 140, path, f"{path} -u -p 130 -s 100"), resumes)[0]
        assert (RESUMED in found) is does
