"""This project's own capa rules (sandboxd/data/capa-rules-local), each loaded instead of the pinned rule of its name.

Every rule there exists because capa could not see in a trace what the pinned one is about: SEEN has the calls, as the engine
prints them. ORDINARY has the calls of programs that do nothing of the kind, most of them out of the traces of two benign
programs of 2026-12-29 (explorer.exe, cmd.exe, conhost.exe).
"""
from __future__ import annotations

import hashlib
import re
import time

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import capa_integration as ci
from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import launched
from sandboxd.tests.test_cape_split import cape_analysis, inject, processes, rec

pytestmark = pytest.mark.skipif(not ci.HAVE_FLARE_CAPA or not ci.DEFAULT_RULES.is_dir(),
                                reason="flare-capa or its rules are not here")
SELF, THREAD, CHILD = 0xFFFFFFFFFFFFFFFF, 0x2A4, 0x2A8
SEC_IMAGE = 0x1000000


def rule_name(path) -> str:
    return re.search(r"^    name: (.+)$", path.read_text(), re.M).group(1)


# --- the pinned rules they are loaded instead of ---------------------------------------------------------------------------

def test_a_rule_that_is_replaced_is_still_the_one_that_was_read():
    """After an update of the pin: read what the rule says now. Where it has become right, remove the local one; otherwise
    correct the local one, and give it the new hash."""
    pinned = {rule_name(p): p for p in ci.DEFAULT_RULES.rglob("*.yml") if ".github" not in p.parts}
    local = sorted(ci.LOCAL_RULES.rglob("*.yml"))
    assert local
    gone, changed = [], []
    for path in local:
        said = re.match(r"# Instead of capa-rules' own, sha256 ([0-9a-f]{64})\.\n", path.read_text())
        assert said, f"{path} does not say which rule it was made from"
        theirs = pinned.get(rule_name(path))
        if theirs is None:
            gone.append(path.name)
        elif hashlib.sha256(theirs.read_bytes()).hexdigest() != said.group(1):
            changed.append(path.name)
    assert not gone, "capa-rules has no rule of this name any more"
    assert not changed, "capa-rules has changed the rule"


def test_each_of_them_is_loaded_once_and_from_here():
    rules = ci._rules(str(ci.DEFAULT_RULES)).rules
    for path in ci.LOCAL_RULES.rglob("*.yml"):
        # From the directory's name on: capa keeps a set it has read in the user's cache, with the paths of the tree that was read first
        assert rules[rule_name(path)].meta["capa/path"].endswith("/" + path.relative_to(ci.LOCAL_RULES.parent).as_posix())
    files = ci.rule_files(ci.DEFAULT_RULES)
    pinned = ci.capa.rules.collect_rule_file_paths([ci.DEFAULT_RULES])
    assert len(files) == len(pinned) and len({rule_name(p) for p in files}) == len(files)


# --- what they see ---------------------------------------------------------------------------------------------------------

def capabilities(tmp_path, *records, os_=TargetOs.WINDOWS) -> set:
    """The names in the report's capa_summary, from the trace on."""
    procs = processes(tmp_path, *(launched(*records) if os_ == TargetOs.WINDOWS else (inject(130), *records)), os_=os_)
    status: dict = {}
    found = ci.flare_capa_details(
        {"info": {"guest_type": cape_analysis.TARGET_FILE_TYPE[os_]},
         "behavior": {"processes": [p for p in procs if p["process_id"] == 130]}}, status=status)
    assert status["completed"], status
    return {re.sub(r" \(\d+ matches\)$", "", name) for names in found["CAPABILITY"].values() for name in names}


def calls(*each) -> list:
    """(API, arguments, the outputs) one after the other, in the sample."""
    return [called(0x20 + i, 130, api, outputs=dict(*out), **given) for i, (api, given, *out) in enumerate(each)]


def service(name, **arguments):
    """A system call that hooks.txt has no line for: the syscall plugin's record alone."""
    return rec("syscall", 0x20, 130, tid=1, method=name, Module="nt", Syscall=1, NArgs=len(arguments), PreviousMode="User", **arguments)


WRITE_CHILD = ("NtWriteVirtualMemory", dict(ProcessHandle=CHILD, BaseAddress=0x400000, Buffer="MZ", NumberOfBytesToWrite=2))
SUSPENDED = ("NtCreateUserProcess", dict(ProcessFlags=0, ThreadFlags=1), dict(ProcessHandle=CHILD, ThreadHandle=THREAD))
RESUME = ("NtResumeThread", dict(ThreadHandle=THREAD))

SEEN = {}
ORDINARY = {}

SEEN["read process memory"] = [
    calls(("ReadProcessMemory", dict(hProcess=CHILD, lpBaseAddress=0x10000, lpBuffer=0x5FF000, nSize=0x1000))),
    calls(("Toolhelp32ReadProcessMemory", dict(th32ProcessID=0x3E8, lpBaseAddress=0x10000, cbRead=0x1000))),
]
ORDINARY["read process memory"] = [
    calls(("ReadProcessMemory", dict(hProcess=SELF, lpBaseAddress=0x1BCD837010, lpBuffer=0x1BCD72E678, nSize=8))),
    calls(("ReadProcessMemory", dict(hProcess=0xFFFFFFFF, lpBaseAddress=0x837010, lpBuffer=0x72E678, nSize=8))),
]
SEEN["add value to global atom table"] = [
    calls(("GlobalAddAtomW", dict(lpString="\u9090\u9090")), ("NtQueueApcThread", dict(ThreadHandle=THREAD, ApcRoutine=0x7FF812345678))),
    calls(("GlobalAddAtomExA", dict(lpString="x")), ("QueueUserAPC", dict(hThread=THREAD, pfnAPC=0x7FF812345678))),
]
ORDINARY["add value to global atom table"] = [
    calls(("GlobalAddAtomW", dict(lpString="Delphi00001A2C")), ("AddAtomW", dict(lpString="ControlOfs")),
          ("GlobalAddAtomA", dict(lpString="x"))),
]

SEEN["capture screenshot via keybd event"] = [
    calls(("keybd_event", dict(bVk=0x2C)), ("keybd_event", dict(bVk=0x2C, dwFlags=2)), ("Sleep", dict(dwMilliseconds=100)),
          ("OpenClipboard", {}), ("GetClipboardData", dict(uFormat=2))),
]
ORDINARY["capture screenshot via keybd event"] = [
    calls(("keybd_event", dict(bVk=0x11)), ("keybd_event", dict(bVk=0x43)), ("keybd_event", dict(bVk=0x43, dwFlags=2)),
          ("OpenClipboard", {}), ("GetClipboardData", dict(uFormat=0xD))),
    calls(("keybd_event", dict(bVk=0x2C)), ("keybd_event", dict(bVk=0x2C, dwFlags=2))),
]
DELETE_PENDING = [("NtOpenFile", dict(DesiredAccess=0xC0110000, OpenOptions=0x20), dict(FileHandle=0x1F4)),
                  ("NtSetInformationFile", dict(FileHandle=0x1F4, Length=1, FileInformationClass=0xD)),
                  ("NtWriteFile", dict(FileHandle=0x1F4, Buffer="MZ", Length=2)),
                  ("NtCreateSection", dict(DesiredAccess=0xF001F, SectionPageProtection=2, AllocationAttributes=SEC_IMAGE,
                                           FileHandle=0x1F4), dict(SectionHandle=0x1F8))]
OTHERS = [("GetTickCount", {})] * 30
SEEN["process ghostly hollowing"] = [
    calls(*DELETE_PENDING, ("NtCreateProcessEx", dict(ParentProcess=SELF, SectionHandle=0x1F8), dict(ProcessHandle=CHILD))),
    # Another process is made in between, and that is many calls
    calls(*DELETE_PENDING, *OTHERS, ("NtMapViewOfSection", dict(SectionHandle=0x1F8, ProcessHandle=CHILD, PageProtection=2))),
]
ORDINARY["process ghostly hollowing"] = [
    # An installer: a temporary file goes, a DLL is unpacked and loaded, a program started
    calls(*DELETE_PENDING, ("NtMapViewOfSection", dict(SectionHandle=0x1F8, ProcessHandle=SELF, PageProtection=4)), SUSPENDED, RESUME),
]
SEEN["decode PE stored as UUID"] = [
    calls(("UuidFromStringA", dict(StringUuid="00905A4D-0003-0000-0400-0000FFFF0000"))),
    calls(("UuidFromStringA", dict(StringUuid="00785a4d-0001-0000-0400-000000000000"))),
]
ORDINARY["decode PE stored as UUID"] = [
    calls(*(("UuidFromStringA", dict(StringUuid=u)) for u in (
        "00000000-0000-0000-C000-000000000046", "12345A4D-B5A3-F393-E0A9-E50E24DCCA9E", "6B29FC40-CA47-1067-B31D-00DD010662DA",
        "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "90909090-0000-0000-4D5A-000000000000"))),
]


def activated(api, clsid) -> list:
    """As GuidPrinter prints an interface or a class (drakvuf, libusermode/printers): the text in quotes, and no address."""
    return [rec("apimon", 0x20, 130, method=api, Event="api_called", ReturnValue="0x0", Arguments=[
        f'rclsid="{clsid}"', "pUnkOuter=0x0", "dwClsContext=0x17", 'riid="00000000-0000-0000-C000-000000000046"', "ppv=0x5ffd20"])]


SEEN["access firewall policy via INetFwPolicy2"] = [activated("CoCreateInstance", "E2B3C97F-6AE1-41AC-817A-F6F92166D7DD"),
                                                    activated("CoCreateInstanceEx", "E2B3C97F-6AE1-41AC-817A-F6F92166D7DD")]
SEEN["access firewall rule properties via INetFwRule"] = [activated("CoCreateInstance", "2C5BC43E-3369-4C33-AB0C-BE9469677AF4")]
SEEN["access firewall settings via INetFwMgr"] = [activated("CoGetClassObject", "304CE942-6E39-40D8-943A-B913C40C9CD4")]
for _name in list(SEEN)[-3:]:
    ORDINARY[_name] = [activated("CoCreateInstance", "8BC3F05E-D86B-11D0-A075-00C04FB68820")]

SEEN["make suspicious NtQuerySystemInformation call"] = [
    calls(("NtQuerySystemInformation", dict(SystemInformationClass=0x4D, SystemInformationLength=0x20000)))]
ORDINARY["make suspicious NtQuerySystemInformation call"] = [
    calls(("NtQuerySystemInformation", dict(SystemInformationClass=5, SystemInformationLength=0x20000)))]
SEEN["resolve ntoskrnl gadgets"] = [
    calls((api, dict(ProcedureName="PsInitialSystemProcess")))
    for api in ("LdrGetProcedureAddress", "LdrGetProcedureAddressEx", "LdrGetProcedureAddressForCaller")]
ORDINARY["resolve ntoskrnl gadgets"] = [calls(("LdrGetProcedureAddressForCaller", dict(ProcedureName="RtlDisownModuleHeapAllocation")))]
SEEN["set UEFI variable"] = [[service("NtSetSystemEnvironmentValueEx", VariableName="0x5ffd10", VendorGuid="0x5ffd20", ValueLength="0x10")],
                             [service("NtSetSystemEnvironmentValue", VariableName="0x5ffd10", VariableValue="0x5ffd20")]]
ORDINARY["set UEFI variable"] = [[service("NtQuerySystemEnvironmentValueEx", VariableName="0x5ffd10", VendorGuid="0x5ffd20")]]
SEEN["query service configuration"] = [
    [rec("apimon", 0x20, 130, method=api, Event="api_called", ReturnValue="0x1", Arguments=["hService=0x5a0"])]
    for api in ("QueryServiceConfigW", "QueryServiceConfig2W", "QueryServiceConfigA")]
ORDINARY["query service configuration"] = [calls(("QueryServiceStatus", dict(hService=0x5A0)))]
SEEN["get disk information via IOCTL"] = [calls(("DeviceIoControl", dict(hDevice=0x1F4, dwIoControlCode=code)))
                                          for code in (0x700A0, 0x70000)]
ORDINARY["get disk information via IOCTL"] = [calls(*(("DeviceIoControl", dict(hDevice=0x1F4, dwIoControlCode=code))
                                                      for code in (0x900A8, 0x4D0008, 0x6D0008, 0x500006, 0x390008, 0x2D1400)))]


def opened(name) -> list:
    return calls(("CreateFileW", dict(lpFileName=name, dwDesiredAccess=0x80000000)))


def on_linux(name) -> list:
    return [rec("syscall", 0x20, 130, tid=1, ppid=1, method="openat", Module="linux", Syscall=257, pathname=name)]


SEEN["load ntoskrnl"] = [
    calls(("LoadLibraryExW", dict(lpLibFileName="NTOSKRNL.EXE", dwFlags=1))),
    calls(("LoadLibraryA", dict(lpLibFileName="C:\\Windows\\System32\\ntoskrnl.exe"))),
    calls(("LdrLoadDll", dict(FileName="C:/Windows/System32/NtOsKrnl.exe"))),
]
ORDINARY["load ntoskrnl"] = [calls(("LoadLibraryExW", dict(lpLibFileName="C:\\Windows\\System32\\ntdll.dll")),
                                   ("LoadLibraryW", dict(lpLibFileName="C:\\app\\notntoskrnl.exe")))]
SEEN["access AWS credentials"] = [opened("C:\\Users\\u\\.aws\\credentials"), opened("C:\\Users\\u\\.AWS\\config"),
                                  opened("C:\\Users\\u\\.s3cfg"), on_linux("/root/.aws/credentials"), on_linux(".aws/credentials.gpg")]
ORDINARY["access AWS credentials"] = [opened("C:\\Users\\u\\.aws\\cli\\cache"), opened("C:\\app\\config"),
                                      opened("C:\\app\\aws\\credentials"), on_linux("/etc/ssh/ssh_config"), on_linux("/home/u/x.boto3")]
SEEN["access Docker credentials"] = [opened("C:\\Users\\u\\.docker\\config.json"), on_linux("/root/.docker/config.json")]
ORDINARY["access Docker credentials"] = [opened("C:\\ProgramData\\docker\\config\\daemon.json"), on_linux("/app/config.json")]
ACTIVE_SETUP = "Microsoft\\Active Setup\\Installed Components\\{A1B2C3D4-0000-0000-0000-000000000001}"


def written(key, value) -> list:
    return [rec("regmon", 0x20, 130, tid=1, method="NtSetValueKey", Key="\\REGISTRY\\MACHINE\\SOFTWARE\\" + key, ValueName=value,
                Value="C:\\Users\\u\\a.exe")]


SEEN["persist via Active Setup registry key"] = [written("WOW6432NODE\\" + ACTIVE_SETUP, "StubPath"), written(ACTIVE_SETUP, "stubpath")]
ORDINARY["persist via Active Setup registry key"] = [
    written(ACTIVE_SETUP, "Version"),
    # It reads the key, and writes another
    calls(("RegOpenKeyExW", dict(hKey=0x80000002, lpSubKey="SOFTWARE\\" + ACTIVE_SETUP)),
          ("RegQueryValueExW", dict(hKey=0x1F4, lpValueName="StubPath"))) + written("Vendor", "Version"),
]

SEEN["allocate or change RWX memory"] = [
    *(calls(("NtAllocateVirtualMemory", dict(ProcessHandle=SELF, AllocationType=0x3000, PageProtection=protection)))
      for protection in (0x40, 0x240, 0x440, 0x40000040)),
    calls(("VirtualProtect", dict(lpAddress=0x10000, dwSize=0x1000, flNewProtect=0x140))),
]
ORDINARY["allocate or change RWX memory"] = [
    calls(*(("NtAllocateVirtualMemory", dict(ProcessHandle=SELF, AllocationType=0x3000, PageProtection=protection))
            for protection in (0x4, 0x104, 0x204, 0x404, 0x20, 0x40000020))),
    # Handles have these values too: PING.EXE, svchost.exe
    calls(*(("NtMapViewOfSection", dict(SectionHandle=handle, ProcessHandle=SELF, PageProtection=2)) for handle in (0x140, 0x240, 0x440))),
]
SEEN["use process replacement"] = [
    # Made by the system call itself, and its image goes: another one is written in its place
    calls(SUSPENDED, *OTHERS, ("NtUnmapViewOfSection", dict(ProcessHandle=CHILD, BaseAddress=0x400000)), WRITE_CHILD, *OTHERS, RESUME),
    calls(SUSPENDED, *OTHERS, WRITE_CHILD, ("NtSetContextThread", dict(ThreadHandle=THREAD)), RESUME),
]
ORDINARY["use process replacement"] = [
    # What CreateProcess is made of
    calls(SUSPENDED, ("NtReadVirtualMemory", dict(ProcessHandle=CHILD, BaseAddress=0x10000)), WRITE_CHILD,
          ("NtUnmapViewOfSection", dict(ProcessHandle=SELF, BaseAddress=0x7FFFE5F10000)), RESUME),
    # .NET stops its own threads to collect garbage
    calls(("SuspendThread", dict(hThread=THREAD)), ("GetThreadContext", dict(hThread=THREAD)), ("SetThreadContext", dict(hThread=THREAD)),
          ("ResumeThread", dict(hThread=THREAD))),
]


# --- the two tables --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,records", [(name, records) for name, each in SEEN.items() for records in each],
                         ids=[f"{name}-{i}" for name, each in SEEN.items() for i in range(len(each))])
def test_what_the_rule_is_about_is_seen(tmp_path, name, records):
    assert name in capabilities(tmp_path, *records, os_=TargetOs.UBUNTU if records[0].get("Module") == "linux" else TargetOs.WINDOWS)


@pytest.mark.parametrize("name,records", [(name, records) for name, each in ORDINARY.items() for records in each],
                         ids=[f"{name}-{i}" for name, each in ORDINARY.items() for i in range(len(each))])
def test_an_ordinary_program_is_not_named(tmp_path, name, records):
    assert name not in capabilities(tmp_path, *records, os_=TargetOs.UBUNTU if records[0].get("Module") == "linux" else TargetOs.WINDOWS)


def test_every_rule_of_this_directory_is_in_both_tables():
    names = {rule_name(path) for path in ci.LOCAL_RULES.rglob("*.yml")}
    assert names == set(SEEN) == set(ORDINARY)


def test_the_patterns_do_not_go_back_over_a_text():
    """A sample chooses the text, of up to 128 KiB (test_capa_time.py)."""
    patterns = {m for path in ci.LOCAL_RULES.rglob("*.yml") for m in re.findall(r"^\s*- string: (/.*/i?)$", path.read_text(), re.M)}
    assert patterns
    texts = [(part * (131072 // len(part)))[:131072] for part in (
        "\\", "/", "ntoskrnl.exe", "\\ntoskrnl.exe\\", ".aws\\", ".aws\\\\config", "\\.docker", ".s3ql/", "0", "00005a4d-0000-0000",
        "Software\\", "Software\\WOW6432Node\\", "Software\\Microsoft\\Active Setup\\", "StubPath", "\\StubPath")]
    for pattern in patterns:
        for text in texts:
            began = time.thread_time()
            ci.capa.features.common.Regex(pattern).evaluate({ci.capa.features.common.String(text): {1}})
            assert time.thread_time() - began < 0.5, (pattern, text[:30])
