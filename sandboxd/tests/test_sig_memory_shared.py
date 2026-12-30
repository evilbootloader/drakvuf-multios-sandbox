"""Two processes that share a pipe, a mutex or a section: whichever of them is looked at first, however each spells the name."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, signed

PIPE, MUTEX, MEMORY = "interprocess_comms_named_pipe", "interprocess_comms_mutex", "interprocess_comms_shared_memory"
FIRST, SECOND = 130, 140        # the sample, and the child it starts
OTHER = "C:\\Users\\u\\other.exe"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"


def pair(tmp_path, *records, image=OTHER):
    """The signatures that two processes set off with these records: FIRST runs cmd.exe, as test_cape_noise's records say, SECOND `image`."""
    records = [{**r, "ProcessName": "\\Device\\HarddiskVolume2" + image[2:]} if r["PID"] == SECOND else r for r in records]
    return {PIPE, MUTEX, MEMORY} & set(signed(tmp_path, created(0x18, FIRST, SECOND, image, image), *records)[0])


def serves(uid, pid, name="\\\\.\\pipe\\x"):
    return called(uid, pid, "CreateNamedPipeW", ret=0x90, lpName=name)


def mutex(uid, pid, name="Local\\m", api="CreateMutexW"):
    return called(uid, pid, api, ret=0x90, lpName=name)


def section(uid, pid, name="Local\\s", api="CreateFileMappingW"):
    return called(uid, pid, api, ret=0x90, lpName=name)


@pytest.mark.parametrize("server, client", [(FIRST, SECOND), (SECOND, FIRST)])
@pytest.mark.parametrize("name", ["\\\\.\\pipe\\x", "\\\\localhost\\pipe\\X", "\\\\?\\pipe\\x"])
def test_a_pipe_by_any_of_its_names(tmp_path, server, client, name):
    opens = called(0x21, client, "CreateFileW", ret=0x94, lpFileName=name)
    assert pair(tmp_path, serves(0x20, server), opens) == {PIPE}


def test_a_pipe_through_ntdll(tmp_path):
    makes = called(0x20, SECOND, "NtCreateNamedPipeFile", outputs={"NamedPipeFileHandle": 0x90},
                   resolved={"ObjectAttributes": ["PipeName=\\Device\\NamedPipe\\x"]})
    opens = called(0x21, FIRST, "NtOpenFile", outputs={"FileHandle": 0x94}, resolved={"ObjectAttributes": ["FileName=\\??\\pipe\\x"]})
    assert pair(tmp_path, makes, opens) == {PIPE}


@pytest.mark.parametrize("maker, user", [(FIRST, SECOND), (SECOND, FIRST)])
def test_a_mutex_and_a_section_in_either_order(tmp_path, maker, user):
    assert pair(tmp_path, mutex(0x20, maker), mutex(0x21, user, "m", "OpenMutexW")) == {MUTEX}
    assert pair(tmp_path, section(0x20, maker), section(0x21, user, "\\Sessions\\1\\BaseNamedObjects\\s", "OpenFileMappingW")) == {MEMORY}


@pytest.mark.parametrize("name", ["Local\\ZoneIO_x", "Local\\SM0:x", "\\\\.\\pipe\\lsass_x", "Local\\MSCTF.x", "Global\\MSDTC_x"])
def test_a_name_that_only_begins_like_one_of_windows(tmp_path, name):
    if "pipe" in name:
        assert pair(tmp_path, serves(0x20, FIRST, name), called(0x21, SECOND, "CreateFileW", ret=0x94, lpFileName=name)) == {PIPE}
    else:
        assert pair(tmp_path, mutex(0x20, FIRST, name), mutex(0x21, SECOND, name)) == {MUTEX}


def test_control_names_that_are_not_shared(tmp_path):
    """Names of Windows' libraries; another name; the other session's; one process alone; an opening that failed."""
    for name in ("Local\\ZonesCacheCounterMutex", "Local\\SM0:5568:304:WilStaging_02", "MSCTF.Asm.MutexDefault1", "Local\\SessionImmersiveColorMutex"):
        assert not pair(tmp_path, mutex(0x20, FIRST, name), mutex(0x21, SECOND, name))
    assert not pair(tmp_path, mutex(0x20, FIRST), mutex(0x21, SECOND, "Local\\n"), mutex(0x22, SECOND, "Global\\m"))
    assert not pair(tmp_path, mutex(0x20, FIRST), mutex(0x21, FIRST), serves(0x22, FIRST), section(0x23, SECOND, api="OpenFileMappingW"))
    refused = called(0x21, SECOND, "NtOpenFile", ret=0xC0000034, resolved={"ObjectAttributes": ["FileName=\\??\\pipe\\x"]})
    assert not pair(tmp_path, serves(0x20, FIRST), refused)


def test_control_a_browser_and_its_children(tmp_path):
    talks = [serves(0x20, FIRST, "\\\\.\\pipe\\mojo.1.2.3"), called(0x21, SECOND, "CreateFileW", ret=0x94, lpFileName="\\\\.\\pipe\\mojo.1.2.3")]
    assert not pair(tmp_path, *talks, image=CHROME)
    assert pair(tmp_path, *talks) == {PIPE}        # a program that is not installed at one end
