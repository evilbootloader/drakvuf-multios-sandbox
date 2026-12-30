"""Who opens lsass to read its memory is reported, whatever rights are asked for beside it and whether or not the call goes through a library."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import LSASS, Sample
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

NAME = "lsass_credential_dumping"
PID = 744


def read(trace, size, handle="0x2c0"):
    return trace.service_call("NtReadVirtualMemory", 63, ProcessHandle=handle, BaseAddress="0x7ff811b00000", Buffer="0x1c0000", BufferSize=hex(size),
                              NumberOfBytesRead="0x5ff8a0")


@pytest.mark.parametrize("access", [0x1010, 0x1038, 0x10, 0x1FFFFF, 0x1478, 0x2000000], ids=hex)
def test_asking_for_the_right_to_read(tmp_path, access):
    found = Sample().opened(PID, LSASS, access).matched(tmp_path)[NAME]
    assert "sample.exe requested read access" in str(found["data"])


def test_a_denied_request_is_one_too(tmp_path):
    assert NAME in Sample().opened(PID, LSASS, 0x1010, status="0xc0000022").matched(tmp_path)


@pytest.mark.parametrize("access", [0x1010, 0x410], ids=hex)
def test_reading_it(tmp_path, access):
    """What a dump asks for is what a list of the modules asks for; how much it reads is not."""
    found = read(Sample().opened(PID, LSASS, access), 0x10000).matched(tmp_path)[NAME]
    assert "reading memory from the lsass.exe" in str(found["data"]) and "dumps memory" in found["description"]


def test_by_a_program_of_the_guest(tmp_path):
    """rundll32 comsvcs.dll, MiniDump"""
    trace = Sample().process(300, "C:\\Windows\\System32\\rundll32.exe").opened(PID, LSASS, 0x1FFFFF)
    assert NAME in trace.matched(tmp_path)


@pytest.mark.parametrize("trace", [
    lambda: Sample().opened(PID, LSASS, 0x1000),                                                                # its name only
    lambda: read(read(Sample().opened(PID, LSASS, 0x410), 0x88), 0x208),                                        # Get-Process, with modules
    lambda: Sample().opened(PID, "C:\\Windows\\explorer.exe", 0x1010),
    lambda: read(Sample().opened(PID, LSASS, 0x410).opened(800, "C:\\Windows\\explorer.exe", 0x410, handle="0x2c4"), 0x10000, "0x2c4"),
], ids=["name", "modules", "explorer", "another"])
def test_a_list_of_the_programs_that_run_is_not_theft(tmp_path, trace):
    assert NAME not in trace().matched(tmp_path)
