"""Comparisons that could not hold: a number with a text, a name in another case or with other backslashes, an argument no call has."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import SAMPLE, created, key_opened, signed
from sandboxd.tests.test_cape_split import rec
from sandboxd.tests.test_sig_memory_creation import CHILD, TOOL, child, got_into, opened
from sandboxd.tests.windows_records import SAMPLE as IMAGE
from sandboxd.tests.windows_records import VOLUME, Trace, fresh_loader, matched  # noqa: F401 - a fixture

OWN = 0xFFFFFFFFFFFFFFFF
DENIED = 0xC0000022


def matches(tmp_path, name, *records):
    return name in signed(tmp_path, *records)[0]


def by(image, *records):
    """The records of a process that runs `image`."""
    return [{**r, "ProcessName": "\\Device\\HarddiskVolume2" + image[2:]} for r in records]


# -- NtSetInformationProcess ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind, value, ret, name", [
    (29, 1, 0, "critical_process"), (29, 0, 0, None), (29, 1, DENIED, None), (12, 1, 0, None),       # what programs of Windows set
    (34, 2, 0, "dep_disable"), (34, 0xA, 0, "dep_disable"), (34, 1, 0, None), (34, 2, DENIED, None), (35, 0, 0, None)])
def test_what_a_process_sets_of_itself(tmp_path, kind, value, ret, name):
    found = signed(tmp_path, called(0x20, 130, "NtSetInformationProcess", ret=ret, ProcessHandle=OWN, ProcessInformationClass=kind,
                                    outputs={"ProcessInformation": value}, ProcessInformationLength=4))[0]
    assert {"critical_process", "dep_disable"} & set(found) == ({name} if name else set())


# -- the process a creation made -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("image, flags, does", [(SAMPLE, 1, True), (SAMPLE, 2, True), (SAMPLE, 0x80000, False), (TOOL, 1, False)])
def test_a_program_that_debugs_itself(tmp_path, image, flags, does):
    """A debugger's child is another program."""
    records = by(SAMPLE, *child(0x20, image=image, flags=flags), created(0x28, 130, CHILD, image, image))
    records += by(image, called(0x30, CHILD, "NtOpenSection"))
    assert matches(tmp_path, "debugs_self", *records) is does


# -- the kernel's own symbols --------------------------------------------------------------------------------------------------

KERNEL = called(0x20, 130, "LdrLoadDll", FileName="C:\\Windows\\System32\\ntoskrnl.exe")
OLD_KERNEL = called(0x20, 130, "LdrLoadDll", FileName="ntkrnlpa.exe")
DRIVERS = called(0x22, 130, "NtQuerySystemInformation", SystemInformationClass=11)


def asks(name, uid=0x21, api="LdrGetProcedureAddressForCaller"):
    return called(uid, 130, api, ProcedureName=name, outputs={"ProcedureAddress": 0x7FF700001000})


@pytest.mark.parametrize("kernel", [KERNEL, OLD_KERNEL])
@pytest.mark.parametrize("api", ["LdrGetProcedureAddress", "LdrGetProcedureAddressForCaller"])
def test_a_place_in_the_kernel_looked_for(tmp_path, kernel, api):
    assert matches(tmp_path, "exploit_getbasekerneladdress", kernel, asks("PsInitialSystemProcess", api=api), DRIVERS)
    assert matches(tmp_path, "exploit_gethaldispatchtable", kernel, asks("HalDispatchTable", api=api))


def test_control_a_program_that_lists_the_drivers(tmp_path):
    """Asked twice, for the size and for the list."""
    assert not matches(tmp_path, "exploit_getbasekerneladdress", DRIVERS, {**DRIVERS, "EventUID": "0x23"}, asks("EnumDeviceDrivers", 0x24))


def test_functions_of_tokens_and_accounts_looked_up(tmp_path):
    name = "malicious_dynamic_function_loading"
    load = called(0x20, 130, "LdrLoadDll", FileName="advapi32.dll")

    def looked_up(*names):
        return matches(tmp_path, name, load, *(asks(n, 0x21 + i) for i, n in enumerate(names)))
    assert looked_up("OpenProcessToken", "DuplicateTokenEx", "SetThreadToken")
    # an installer that can restart Windows (NSIS), and what every recorded program looks up
    assert not looked_up("OpenProcessToken", "LookupPrivilegeValueW", "AdjustTokenPrivileges", "OpenProcessToken")
    assert not looked_up("CoTaskMemAlloc", "CoTaskMemFree", "CoCreateInstance", "RoInitialize")


# -- DLLs ----------------------------------------------------------------------------------------------------------------------


def module(uid, path, pid=130):
    return rec("apimon", uid, pid, Event="dll_loaded", DllName=path, DllBase=hex(0x7FF800000000 + uid * 0x100000), Rva={})


def test_a_dll_from_a_directory_a_user_can_write_to(tmp_path):
    name = "dllload_suspicious_directory"
    found = signed(tmp_path, module(0x20, "\\Users\\u\\AppData\\Local\\Temp\\version.dll"))[0]
    assert "version.dll" in str(found[name]["data"]) and found[name]["severity"] == 1


def test_a_dll_this_run_wrote_where_windows_is(tmp_path, fresh_loader):  # noqa: F811
    path = "\\Windows\\Tasks\\x.dll"
    for writes in (True, False):
        trace = Trace(direct=True)
        if writes:
            trace.create("\\??\\C:" + path).write(VOLUME + path)
        trace.records.append(module(0x900, path, 100))
        assert ("dllload_suspicious_directory" in matched(trace.run(tmp_path))) is writes


def test_control_the_dlls_of_windows_and_of_programs(tmp_path):
    """And the program itself, a module of its process and of its console host as well."""
    ordinary = ["\\Windows\\System32\\winhttp.dll", "\\Windows\\SysWOW64\\msi.dll", "\\Windows\\WinSxS\\x86_c\\comctl32.dll",
                "\\Program Files\\App\\app.dll", "\\Program Files (x86)\\App\\app.dll", SAMPLE[2:],
                "\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MpOAV.dll"]
    assert not matches(tmp_path, "dllload_suspicious_directory", *(module(0x20 + i, path) for i, path in enumerate(ordinary)))


def test_control_a_program_mapped_by_its_console_host(tmp_path, fresh_loader):  # noqa: F811
    """For the icon of the window (w-d3, w-probe3)."""
    for path, does in ((IMAGE, False), ("\\Users\\u\\Desktop\\other.dll", True)):
        trace = Trace(direct=True)
        trace.ran("C:\\Windows\\System32\\conhost.exe")
        [console] = [r["NewPid"] for r in trace.records if r.get("NewPid")]
        trace.records += by("C:\\Windows\\System32\\conhost.exe", module(0x900, path, console))
        assert ("dllload_suspicious_directory" in matched(trace.run(tmp_path))) is does


def test_control_windows_dlls_in_a_process_that_was_injected_into(tmp_path):
    """They are Windows' there too; so in a sample the shell started for the launch, which is found as one that was (w-d3)."""
    found, results = signed(tmp_path, *got_into(0x20, 50), module(0x24, "\\Windows\\System32\\InputSwitch.dll", 50))
    assert [f["target_pid"] for f in results["trace_split"]["followed"]] == [50]
    assert "dllload_suspicious_directory" not in found


# -- shared memory and Explorer's window ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("section", ["\\BaseNamedObjects\\ShimSharedMemory", "windows_shell_global_counters", "UrlZonesSM_carlos"])
@pytest.mark.parametrize("read, does", [(0x1A4, True), (OWN, False)])
def test_explorer_given_code_by_a_window_message(tmp_path, section, read, does):
    steps = [called(0x20, 130, "NtOpenSection", outputs={"SectionHandle": 0x58}, resolved={"ObjectAttributes": [f"ObjectName={section}"]}),
             opened(0x21, 50), called(0x22, 130, "NtReadVirtualMemory", ProcessHandle=read, BaseAddress=0x1000, NumberOfBytesToRead=8),
             called(0x23, 130, "FindWindowW", ret=0x10010, lpClassName="Shell_TrayWnd"),
             called(0x24, 130, "SetWindowLongPtrW", ret=1, hWnd=0x10010, nIndex=0, dwNewLong=0x1F0000),
             called(0x25, 130, "SendNotifyMessageW", ret=1, hWnd=0x10010, Msg=0xF)]
    assert matches(tmp_path, "injection_explorer", *steps) is does


# -- names ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("program", ["FLTLDR.EXE", "HimTrayIcon.exe", "AcroRd32.exe"])
def test_a_heap_spray_in_a_program_named_in_capitals(tmp_path, program):
    image = f"C:\\Program Files\\Common Files\\{program}"
    spray = [called(0x30 + i, 140, "NtAllocateVirtualMemory", ProcessHandle=OWN, PageProtection=4,
                    outputs={"BaseAddress": 0x10000000 + i * 0x1000000, "RegionSize": 0x500000}) for i in range(60)]
    assert matches(tmp_path, "exploit_heapspray", created(0x20, 130, 140, image, image), *spray)


def test_armadillo_s_key(tmp_path):
    for key, does in (("The Silicon Realms Toolworks\\Armadillo", True), ("The Silicon Realms\\Armadillo", False)):
        assert matches(tmp_path, "packer_armadillo_regkey", key_opened(0x20, f"SOFTWARE\\{key}", "0x20019")) is does


CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
NATIVE = 'C:\\Windows\\System32\\cmd.exe /d /c "C:\\Program Files\\Host\\host.exe" chrome-extension://a/ < \\\\.\\pipe\\chrome.in.1 > \\\\.\\pipe\\chrome.out.1'


@pytest.mark.parametrize("browser, command, does", [
    (None, "cmd.exe /c echo x > \\\\.\\pipe\\y", True), (CHROME, NATIVE, False), ("C:\\Users\\u\\chrome.exe", NATIVE, True),
    (None, "cmd.exe /c echo pipe > C:\\x\\pipe\\y", False)])
def test_a_command_that_writes_to_a_pipe(tmp_path, browser, command, does):
    kernel = rec("procmon", 0x30, 140 if browser else 130, Method="NtCreateUserProcess", NewPid=CHILD, NewProcessHandle="0x2b0", NewTid=CHILD + 4,
                 CommandLine=command.replace("\\", "\\\\").replace('"', '\\"'), ImagePathName="C:\\Windows\\System32\\cmd.exe")
    records = [called(0x30, 140 if browser else 130, "CreateProcessInternalW", ret=1, lpCommandLine=command, kernel=[kernel])]
    if browser:
        records = [created(0x20, 130, 140, browser, browser), *by(browser, *records)]
    assert matches(tmp_path, "escalate_privilege_via_named_pipe", *records) is does
