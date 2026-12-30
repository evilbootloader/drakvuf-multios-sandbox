"""The newer forms of the memory calls are hooked with the types of the old ones, so that what a signature reads of one it has of the other.

VirtualAlloc2 and MapViewOfFile3 end in NtAllocateVirtualMemoryEx and NtMapViewOfSectionEx. Until 2026-12-30 hooks.txt had the old forms alone,
and a sample that called the new ones had no call in the report that says what memory it made.
"""
from __future__ import annotations

import pytest

from sandboxd.postprocessing.plugins.cape_plugin import api_tables
from sandboxd.tests.apimon_records import called, hook_line
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_sig_memory_creation import opened, wrote

NEWER = ("NtAllocateVirtualMemory", "NtCreateSection", "NtMapViewOfSection", "NtReadVirtualMemory", "NtUnmapViewOfSection")
# What the newer form does not have, or has another way
WITHOUT = {"ZeroBits", "CommitSize", "InheritDisposition"}


@pytest.mark.parametrize("api", NEWER)
def test_the_newer_form_gives_what_the_older_does(api):
    (old, old_at_hook), (new, new_at_hook) = hook_line(api), hook_line(api + "Ex")
    assert {k: v for k, v in old if k not in WITHOUT}.items() <= dict(new).items() and old_at_hook == new_at_hook
    has = dict(new)
    for table in (api_tables._arguments(), api_tables._formats()):
        assert {k: v for k, v in table.get(api, {}).items() if k in has or table is not api_tables._arguments()}.items() <= table.get(api + "Ex", {}).items()
    assert set(api_tables._outputs().get(api, ())) - WITHOUT == set(api_tables._outputs().get(api + "Ex", ()))


def test_a_listed_directory_has_its_pattern():
    assert dict(hook_line("NtQueryDirectoryFileEx")[0])["FileName"] == dict(hook_line("NtQueryDirectoryFile")[0])["FileName"] == "punicode_string"


VICTIM, HANDLE = 50, 0x1A4


def test_a_thread_in_memory_that_virtualalloc2_made_in_another_process(tmp_path):
    steps = (called(0x21, 130, "NtAllocateVirtualMemoryEx", ProcessHandle=HANDLE, PageProtection=0x40, outputs={"BaseAddress": 0x1F0000, "RegionSize": 0x1000}),
             wrote(0x22, handle=HANDLE), called(0x23, 130, "NtCreateThreadEx", ProcessHandle=HANDLE, StartRoutine=0x1F0000, outputs={"ThreadHandle": 0x1D0}))
    assert "injection_createremotethread" in signed(tmp_path, opened(0x20, VICTIM), *steps)[0]


def test_a_section_that_mapviewoffile3_put_into_two_processes(tmp_path):
    section = called(0x21, 130, "NtCreateSectionEx", SectionPageProtection=0x40, outputs={"SectionHandle": 0x90})
    views = [called(0x22 + i, 130, "NtMapViewOfSectionEx", SectionHandle=0x90, ProcessHandle=handle, PageProtection=0x40,
                    outputs={"BaseAddress": 0x1F0000, "ViewSize": 0x1000}) for i, handle in enumerate((0xFFFFFFFFFFFFFFFF, HANDLE))]
    assert "section_mapping_injection" in signed(tmp_path, opened(0x20, VICTIM), section, *views)[0]


def test_a_read_by_the_newer_call(tmp_path):
    read = called(0x21, 130, "NtReadVirtualMemoryEx", ProcessHandle=HANDLE, BaseAddress=0x1000, NumberOfBytesToRead=0x40)
    assert "reads_memory_remote_process" in signed(tmp_path, opened(0x20, VICTIM), read)[0]


def test_control_its_own_memory(tmp_path):
    own = 0xFFFFFFFFFFFFFFFF
    calls = (called(0x21, 130, "NtAllocateVirtualMemoryEx", ProcessHandle=own, PageProtection=4, outputs={"BaseAddress": 0x1F0000, "RegionSize": 0x1000}),
             called(0x22, 130, "NtReadVirtualMemoryEx", ProcessHandle=own, BaseAddress=0x1F0000, NumberOfBytesToRead=0x40),
             called(0x23, 130, "NtMapViewOfSectionEx", SectionHandle=0x90, ProcessHandle=own, PageProtection=4, outputs={"BaseAddress": 0x2F0000, "ViewSize": 0x1000}))
    found = signed(tmp_path, opened(0x20, VICTIM), *calls)[0]
    assert not {"reads_memory_remote_process", "section_mapping_injection", "injection_createremotethread"} & set(found)
