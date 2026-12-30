"""ETW and AMSI turned off in a process by shellcode: by where their functions are, as a call names an address and no module."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_sig_memory_unbacked import BASE, OWN, RW, RWX, allocated, module, protected

ETW, AMSI = "unbacked_etw_patching", "unbacked_amsi_patching"
NTDLL, AMSI_DLL, WRITER = 0x7FF814C50000, 0x7FF80A000000, 0x7FF814C5B0F0
PROGRAM = 0x7FF6A0001234


def of(found):
    return {ETW, AMSI} & set(found)


def resolved(uid, name, at, api="LdrGetProcedureAddressForCaller"):
    if api == "GetProcAddress":
        return called(uid, 130, api, ret=at, hModule=NTDLL, lpProcName=name)
    return called(uid, 130, api, DllHandle=NTDLL, outputs={"ProcedureAddress": at}, resolved=None, **{"ProcedureName": name})


def writes(uid, at, api="NtWriteVirtualMemory", caller=BASE + 0x100):
    given = dict(ProcessHandle=OWN, BaseAddress=at, NumberOfBytesToWrite=1) if api.startswith("Nt") else dict(hProcess=OWN, lpBaseAddress=at, nSize=1)
    return called(uid, 130, api, ret=0 if api.startswith("Nt") else 1, caller=caller, **given)


def opens_up(uid, at, protection=RWX, caller=BASE + 0x100):
    return {**protected(uid, protection, base=at & ~0xFFF, size=0x1000), "Caller": hex(caller)}


BEFORE = [module(0x10, "\\Windows\\System32\\ntdll.dll", NTDLL), module(0x11, "\\Windows\\System32\\amsi.dll", AMSI_DLL), allocated(0x12)]


@pytest.mark.parametrize("api", ["GetProcAddress", "LdrGetProcedureAddress", "LdrGetProcedureAddressForCaller"])
@pytest.mark.parametrize("change", [opens_up, writes])
def test_etw_patched(tmp_path, api, change):
    assert of(signed(tmp_path, *BEFORE, resolved(0x20, "EtwEventWrite", WRITER, api), change(0x21, WRITER))[0]) == {ETW}


@pytest.mark.parametrize("change", [opens_up(0x21, AMSI_DLL + 0x3620), writes(0x21, AMSI_DLL + 0x3620, "WriteProcessMemory"),
                                    called(0x21, 130, "FreeLibrary", ret=1, caller=BASE + 0x100, hLibModule=AMSI_DLL)])
def test_amsi_patched_and_unloaded(tmp_path, change):
    assert of(signed(tmp_path, *BEFORE, change)[0]) == {AMSI}


def test_control_other_changes_and_other_code(tmp_path):
    """Shellcode that loads amsi.dll, whose tables the loader writes to for it; that writes to its own memory and to another function; a
    program, not shellcode, that opens the same pages."""
    found = signed(tmp_path, *BEFORE, resolved(0x20, "EtwEventWrite", WRITER), opens_up(0x21, AMSI_DLL + 0x12000, RW),
                   writes(0x22, BASE + 0x4000), opens_up(0x23, NTDLL + 0x9F000), opens_up(0x24, WRITER, caller=PROGRAM),
                   opens_up(0x25, AMSI_DLL + 0x3620, caller=PROGRAM))[0]
    assert not of(found)
