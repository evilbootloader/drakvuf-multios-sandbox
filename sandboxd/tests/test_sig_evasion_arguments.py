"""A signature reads what a report has: the arguments of the hooked calls by their names there, a handle in either width, the file a process was started
from. And where ordinary programs ask the same, it says no more than that."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_evasion_patterns import HKLM, module_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_sig_evasion_text import Calls
from sandboxd.tests.windows_records import VOLUME, matched

OFFICE = "\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
CPU = HKLM + "HARDWARE\\DESCRIPTION\\SYSTEM\\CENTRALPROCESSOR\\0"


def found(trace, tmp_path):
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


@pytest.mark.parametrize("image, name, reported", (("\\Users\\u\\Desktop\\sample.exe", "ProcessorNameString", True), ("\\Users\\u\\winword.exe", "ProcessorNameString", True),
                                                   ("\\Users\\u\\Desktop\\sample.exe", "~MHz", False), (OFFICE, "ProcessorNameString", False),
                                                   ("\\Windows\\System32\\WerFault.exe", "ProcessorNameString", False),
                                                   ("\\Users\\u\\WerFault.exe", "ProcessorNameString", True)))
def test_the_name_of_the_processor_is_a_weak_sign(tmp_path, module_loader, image, name, reported):  # noqa: F811
    got = found(Calls(direct=True, image=image).value(CPU, name), tmp_path).get("antivm_generic_cpu")
    assert got["severity"] == 1 if reported else got is None


@pytest.mark.parametrize("api", ("SetupDiGetClassDevsW", "SetupDiGetClassDevsA"))
@pytest.mark.parametrize("guid, disks", (("4D36E967-E325-11CE-BFC1-08002BE10318", True), ("4D36E965-E325-11CE-BFC1-08002BE10318", True),
                                         ("53F56307-B6BF-11D0-94F2-00A0C91EFB8B", True), ("4D36E972-E325-11CE-BFC1-08002BE10318", False), (None, False)))
def test_a_list_of_the_disks_is_a_weak_sign(tmp_path, module_loader, api, guid, disks):  # noqa: F811
    """A GUID as apimon prints it, in the form of CoCreateInstance's in w-d3."""
    trace = Calls(direct=True).api(api, [f'ClassGuid="{guid}"' if guid else "ClassGuid=0x0", "Enumerator=0x0", "hwndParent=0x0", "Flags=0x2"], ret="0x29cbb3b0570",
                                   module="sample.exe")
    got = found(trace, tmp_path).get("antivm_generic_disk_setupapi")
    assert got["severity"] == 1 if disks else got is None


def starts(trace, image):
    """A process of the sample that has started: procmon's record, and a first call of its own."""
    pid = 0x200 + trace.uid
    trace.ran(image)
    name = VOLUME + image[2:]
    trace.records.append(trace._record("syscall", "NtTestAlert", pid=pid, ppid=100, name=name, Module="nt", vCPU=0, CR3="0x1a2b000", Syscall=469, NArgs=0,
                                       PreviousMode="User", Bitness=None, Caller="0x7ffb10001234", FromModule="\\Windows\\System32\\ntdll.dll"))
    return trace


TEMP = "C:\\Users\\u\\AppData\\Local\\Temp\\"


@pytest.mark.parametrize("image, severity", ((TEMP + "svchost.exe", 2), (TEMP + "lsass.exe", 3), ("C:\\Windows\\svchost.exe", 2), ("C:\\ProgramData\\Explorer.EXE", 3),
                                             (TEMP + "winlogon.exe", 3), (TEMP + "Windows\\System32\\services.exe", 3)))
def test_a_process_with_the_name_of_one_of_windows_own(tmp_path, module_loader, image, severity):  # noqa: F811
    got = found(starts(Calls(direct=True), image), tmp_path)["stealth_system_procname"]
    assert got["severity"] == severity and got["data"] == [{"process": image}]


def test_control_windows_own_are_what_they_are_called(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True)
    for image in ("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\SysWOW64\\svchost.exe", "C:\\Windows\\explorer.exe", "C:\\Windows\\SysWOW64\\explorer.exe",
                  "C:\\WINDOWS\\system32\\Taskmgr.exe", TEMP + "myexplorer.exe", "C:\\Program Files\\App\\services-host.exe"):
        starts(trace, image)
    assert "stealth_system_procname" not in found(trace, tmp_path)


def exits(trace, handle):
    return trace.api("NtTerminateProcess", [f"ProcessHandle={handle}", "ExitStatus=0x0"], ret="0x0" if handle == "0x0" else None, module="ntdll.dll")


@pytest.mark.parametrize("handle", ("0x0", "0xffffffff", "0xffffffffffffffff"))
@pytest.mark.parametrize("clock", ("GetLocalTime", "GetSystemTime"))
def test_a_program_that_looks_at_the_date_and_ends(tmp_path, module_loader, clock, handle):  # noqa: F811
    trace = exits(Calls(direct=True).api(clock, ["lpSystemTime=0x5ffd60"], module="sample.exe"), handle)
    assert found(trace, tmp_path)["stealth_timeout"]["severity"] == 1


def test_control_the_time_that_every_program_asks_for_and_one_long_before_the_end(tmp_path, module_loader):  # noqa: F811
    """GetSystemTimeAsFileTime is the C runtime's, at the start and before the end of each recorded program."""
    trace = Calls(direct=True).api("GetLocalTime", ["lpSystemTime=0x5ffd60"], module="sample.exe")
    for n in range(150):
        trace.api("GetSystemMetrics", [f"nIndex={hex(n)}"], module="sample.exe")
    exits(trace.api("GetSystemTimeAsFileTime", ["lpSystemTimeAsFileTime=0x5ffd60"], module="sample.exe"), "0x0")
    exits(trace, "0xffffffffffffffff")
    assert "stealth_timeout" not in found(trace, tmp_path)


def test_control_the_end_of_another_process_is_not_its_own(tmp_path, module_loader):  # noqa: F811
    trace = exits(Calls(direct=True).api("GetLocalTime", ["lpSystemTime=0x5ffd60"], module="sample.exe"), "0x1f4")
    assert "stealth_timeout" not in found(trace, tmp_path)


HOME = "C:\\Users\\u\\"
PERSONAL = [HOME + f for f in ("*", "Desktop\\*", "Documents\\*", "Documents\\taxes\\*.*", "Documents\\work\\*", "Downloads\\*", "Pictures\\*", "Pictures\\2025\\*",
                               "Music\\*", "Videos\\*", "AppData\\*", "AppData\\Roaming\\*")]


@pytest.mark.parametrize("api", ("FindFirstFileW", "FindFirstFileExW", "FindFirstFileA"))
def test_a_walk_through_all_that_a_user_has(tmp_path, module_loader, api):  # noqa: F811
    trace = Calls(direct=True)
    for name in PERSONAL:
        trace.finds(api, name)
    got = found(trace, tmp_path)["folder_enumeration"]
    assert {"target_folder": HOME + "Documents\\taxes\\*.*"} in got["data"]


@pytest.mark.parametrize("names", ([HOME + f"AppData\\Local\\Browser\\User Data\\{n}\\*" for n in range(40)] + [HOME + "Downloads\\*"],
                                   [HOME + f"Documents\\project\\src{n}\\*.py" for n in range(40)], [n.replace("*", "a.txt") for n in PERSONAL], PERSONAL[1:4]))
def test_control_a_browser_an_editor_and_a_program_that_asks_for_a_file(tmp_path, module_loader, names):  # noqa: F811
    trace = Calls(direct=True)
    for name in names:
        trace.finds("FindFirstFileW", name)
    assert "folder_enumeration" not in found(trace, tmp_path)
