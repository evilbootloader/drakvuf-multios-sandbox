"""Memory made executable that is none of a compiler's: a thread's stack, the data of an image."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_cape_split import rec
from sandboxd.tests.test_sig_memory_unbacked import OWN, RWX

DEP = "dep_bypass"


def kernel(uid, mem_type, use, ret="0x0"):
    """The system call's two records, and its result, as DRAKVUF prints them."""
    return [rec("syscall", uid, 130, method="NtProtectVirtualMemory", Module="nt", ProcessHandle="0xffffffffffffffff", NewProtectWin32="0x40"),
            rec("procmon", uid + 1, 130, method="NtProtectVirtualMemory", ProcessHandle="0xffffffffffffffff",
                NewProtectWin32="PAGE_EXECUTE_READWRITE", MemType=mem_type, MemUse=use),
            rec("sysret", uid + 2, 130, method="NtProtectVirtualMemory", Module="nt", Ret=ret)]


@pytest.mark.parametrize("sample", ["sample.exe", "sample.docm", "sample.zip"])
@pytest.mark.parametrize("mem_type, use, memory", [
    ("MEM_PRIVATE", "STACK", "the stack of the calling thread"), ("MEM_IMAGE", "IMAGE_DATA", "the data of an image")])
def test_a_stack_and_an_images_data(tmp_path, sample, mem_type, use, memory):
    file = tmp_path / sample
    file.write_bytes(b"MZ" + bytes(64))
    found = signed(tmp_path, *kernel(0x20, mem_type, use), sample=file)[0]
    assert {"memory": memory} == {k: v for d in found[DEP]["data"] for k, v in d.items() if k == "memory"}
    assert [d["process"] for d in found[DEP]["data"] if "process" in d][0].endswith(":130")


@pytest.mark.parametrize("mem_type, use", [("MEM_PRIVATE", None), ("MEM_IMAGE", "IMAGE_CODE"), ("MEM_IMAGE", None), ("MEM_MAPPED", None), (None, None)],
                         ids=["a compiler's", "a hook", "parts not known", "a view", "not known"])
def test_control_what_ordinary_programs_make_executable(tmp_path, mem_type, use):
    assert DEP not in signed(tmp_path, *kernel(0x20, mem_type, use))[0]


def test_control_a_refused_call(tmp_path):
    assert DEP not in signed(tmp_path, *kernel(0x20, "MEM_PRIVATE", "STACK", ret="0xc0000045"))[0]


@pytest.mark.parametrize("api, given", [("VirtualProtect", dict(lpAddress=0x5FF000, dwSize=0x1000, flNewProtect=RWX)),
                                        ("VirtualProtectEx", dict(hProcess=OWN, lpAddress=0x5FF000, dwSize=0x1000, flNewProtect=RWX)),
                                        ("NtProtectVirtualMemory", dict(ProcessHandle=OWN, NewProtection=RWX))])
def test_through_a_library_call(tmp_path, api, given):
    """It is one call, whichever function the program made it with."""
    records = kernel(0x20, "MEM_PRIVATE", "STACK")
    found = signed(tmp_path, *records, called(0x23, 130, api, ret=1 if api.startswith("V") else 0, **given))[0]
    assert len([d for d in found[DEP]["data"] if "process" in d]) == 1 and len([d for d in found[DEP]["data"] if d.get("type") == "call"]) == 1


def test_control_no_word_of_the_memory(tmp_path):
    """A trace of an older engine."""
    record = rec("procmon", 0x20, 130, method="NtProtectVirtualMemory", ProcessHandle="0xffffffffffffffff", NewProtectWin32="PAGE_EXECUTE_READWRITE")
    assert DEP not in signed(tmp_path, record)[0]
