"""A read of another process's memory: by Win32's function or by the service itself, and of every process that was read."""
from __future__ import annotations

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, signed
from sandboxd.tests.test_sig_memory_creation import opened

READS, VICTIM, HANDLE, OWN, DENIED = "reads_memory_remote_process", 50, 0x1A4, 0xFFFFFFFFFFFFFFFF, 0xC0000005


def read(uid, handle=HANDLE, api="NtReadVirtualMemory", ret=0, pid=130):
    return called(uid, pid, api, ret=ret, **(dict(ProcessHandle=handle) if api.startswith("Nt") else dict(hProcess=handle, nSize=8)))


def test_a_read_of_another_process_by_either_function(tmp_path):
    assert READS in signed(tmp_path, opened(0x20, VICTIM), read(0x21))[0]
    assert READS in signed(tmp_path, opened(0x20, VICTIM), read(0x21, api="ReadProcessMemory", ret=1))[0]


def test_every_process_read_is_named(tmp_path):
    """A decoy first, a hundred times."""
    records = [opened(0x20, 120), opened(0x21, VICTIM, 0x1B8), *(read(0x30 + i) for i in range(101)), read(0x99, 0x1B8)]
    text = str(signed(tmp_path, *records)[0][READS]["data"])
    assert "(120)" in text and f"({VICTIM})" in text


def test_control_a_program_that_reads_itself_and_the_reporter_of_a_crash(tmp_path):
    """ntdll reads the process's own memory by NtReadVirtualMemory in every recorded run."""
    assert READS not in signed(tmp_path, read(0x20, OWN), opened(0x21, 130), read(0x22), read(0x23, 0x2F0, ret=DENIED))[0]
    for path, does in (("C:\\Windows\\System32\\WerFault.exe", False), ("C:\\Users\\u\\WerFault.exe", True)):
        by = {**read(0x31, 0x2F0, pid=140), "ProcessName": "\\Device\\HarddiskVolume2" + path[2:]}
        assert (READS in signed(tmp_path, created(0x20, 130, 140, path, f"{path} -u -p 130 -s 100"), by)[0]) is does
