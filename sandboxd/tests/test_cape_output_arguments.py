"""An output argument is the value the call wrote, not its address.

A signature follows a handle from the call that opened it to the calls that
use it. apimon printed most output handles as the address of the caller's
variable, so no such signature could match on Windows.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.postprocessing.plugins.cape_plugin import api_tables  # noqa: E402
from sandboxd.tests.apimon_records import called  # noqa: E402
from sandboxd.tests.test_cape_noise import SAMPLE, created, signed  # noqa: E402
from sandboxd.tests.test_cape_split import rec  # noqa: E402

VICTIM = 4242
HANDLE = 0x1A4
THREAD = 0x1A8
SCSI = "HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0"


def opened_process(uid, kernel=True):
    return called(uid, 130, "NtOpenProcess", DesiredAccess=0x1FFFFF, ClientId=f"{VICTIM}:0", outputs={"ProcessHandle": HANDLE},
                  kernel=[rec("procmon", uid, 130, Method="NtOpenProcess", ProcessHandle=hex(HANDLE),
                              DesiredAccess="0x1fffff", ClientID=VICTIM)] if kernel else None)


def injected(handle=HANDLE):
    return [called(0x21, 130, "NtAllocateVirtualMemory", ProcessHandle=handle, PageProtection=0x4,
                   outputs={"BaseAddress": 0x1F0000, "RegionSize": 0x1000}),
            called(0x22, 130, "NtWriteVirtualMemory", ProcessHandle=handle, BaseAddress=0x1F0000, Buffer="x"),
            called(0x23, 130, "NtCreateThreadEx", ProcessHandle=handle, StartRoutine=0x1F0000, outputs={"ThreadHandle": 0x1D0})]


def opened_file(uid, api, path, handle, **given):
    return called(uid, 130, api, outputs={"FileHandle": handle}, resolved={"ObjectAttributes": [f"FileName={path}"]}, **given)


def written(uid, path, handle, length=0x10):
    return called(uid, 130, "NtWriteFile", FileHandle=handle, Buffer="x", Length=length,
                  resolved={"FileHandle": [f"FileName={path}"]})


def test_an_injection_through_ntopenprocess_is_found(tmp_path):
    found, _ = signed(tmp_path, opened_process(0x20), *injected())
    assert "injection_createremotethread" in found
    # with no procmon record of the call either
    found, _ = signed(tmp_path, opened_process(0x20, kernel=False), *injected())
    assert "injection_createremotethread" in found


def test_a_program_that_works_on_itself_injects_nothing(tmp_path):
    found, _ = signed(tmp_path, opened_process(0x20), *injected(0xFFFFFFFFFFFFFFFF))
    assert "injection_createremotethread" not in found


def test_an_existing_program_written_to_is_an_infection(tmp_path):
    path = "\\??\\C:\\Users\\u\\Desktop\\victim.exe"
    device = "\\Device\\HarddiskVolume2\\Users\\u\\Desktop\\victim.exe"
    found, _ = signed(tmp_path, opened_file(0x20, "NtOpenFile", path, 0x2C0, DesiredAccess=0x40000000),
                      written(0x21, device, 0x2C0))
    assert "virus" in found


def test_the_disk_and_the_scsi_probes_are_found(tmp_path):
    found, _ = signed(tmp_path, opened_file(0x20, "NtCreateFile", "\\??\\PhysicalDrive0", 0x9C, CreateDisposition=1),
                      called(0x21, 130, "NtDeviceIoControlFile", FileHandle=0x9C, IoControlCode=0x7405C))
    assert "antivm_generic_disk" in found
    # a 32-bit process: HKEY_LOCAL_MACHINE is not sign-extended
    found, _ = signed(tmp_path,
                      called(0x20, 130, "RegOpenKeyExW", hKey=0x80000002, lpSubKey=SCSI, outputs={"phkResult": 0x1B8}),
                      called(0x21, 130, "RegQueryValueExW", hKey=0x1B8, lpValueName="Identifier",
                             resolved={"hKey": ["Key=\\REGISTRY\\MACHINE\\" + SCSI]}))
    assert "antivm_generic_scsi" in found


def test_a_hollowed_child_is_found(tmp_path):
    created = called(0x20, 130, "CreateProcessInternalW", ret=1, lpCommandLine="svchost.exe", dwCreationFlags=4,
                     kernel=[rec("procmon", 0x20, 130, Method="NtCreateUserProcess", NewProcessHandle="0x2b0", NewPid=5000,
                                 NewThreadHandle="0x2b4", NewTid=5004, CommandLine="svchost.exe")])
    hollow = [called(0x21, 130, "NtUnmapViewOfSection", ProcessHandle=0x2B0),
              called(0x22, 130, "NtWriteVirtualMemory", ProcessHandle=0x2B0, Buffer="x"),
              called(0x23, 130, "NtSetContextThread", ThreadHandle=0x2B4),
              called(0x24, 130, "NtResumeThread", ThreadHandle=0x2B4)]
    found, _ = signed(tmp_path, created, *hollow)
    assert "injection_runpe" in found
    # an ordinary child, started and left alone
    found, _ = signed(tmp_path, created, hollow[-1])
    assert "injection_runpe" not in found


def started(uid, process, thread, pid):
    """CreateProcess as apimon shows it (Windows 10, 2026-12-25): what it does in the child comes before its own record."""
    at = iter(range(uid, uid + 8))
    n = next(at)
    kernel = rec("procmon", n, 130, Method="NtCreateUserProcess", NewProcessHandle=hex(process), NewPid=pid,
                 NewThreadHandle=hex(thread), NewTid=pid + 4, CommandLine="tool.exe")
    return [called(n, 130, "NtCreateUserProcess", outputs={"ProcessHandle": process, "ThreadHandle": thread}, kernel=[kernel]),
            called(next(at), 130, "NtAllocateVirtualMemory", ProcessHandle=process, PageProtection=0x4,
                   outputs={"BaseAddress": 0x200B1E80000, "RegionSize": 0x2000}),
            called(next(at), 130, "NtWriteVirtualMemory", ProcessHandle=process, BaseAddress=0x200B1E80000, Buffer="x"),
            called(next(at), 130, "NtWriteVirtualMemory", ProcessHandle=process, BaseAddress=0x458798B2D8, Buffer="x"),
            called(next(at), 130, "NtResumeThread", ThreadHandle=thread),
            called(next(at), 130, "CreateProcessInternalW", ret=1, lpCommandLine="tool.exe", kernel=[kernel])]


def test_a_program_that_starts_one_child_after_another_injects_nothing(tmp_path):
    """The handles of a benign run: closed, and their numbers given to the next child."""
    children = [call for i, (process, thread) in enumerate(((0x104, 0x100), (0xF0, 0x100), (0x100, 0xF0), (0xF0, 0x100)))
                for call in started(0x20 + 0x10 * i, process, thread, 5000 + 8 * i)]
    found, _ = signed(tmp_path, *children)
    assert "injection_runpe" not in found
    # nor a program that had looked at another process before, under the same number
    found, _ = signed(tmp_path, opened_process(0x10), *started(0x20, HANDLE, THREAD, 5000))
    assert not {"injection_runpe", "injection_createremotethread"} & set(found)
    # the last child hollowed out: that is one
    hollow = [called(0x81, 130, "NtUnmapViewOfSection", ProcessHandle=0xF0),
              called(0x82, 130, "NtWriteVirtualMemory", ProcessHandle=0xF0, Buffer="x"),
              called(0x83, 130, "NtSetContextThread", ThreadHandle=0x100),
              called(0x84, 130, "NtResumeThread", ThreadHandle=0x100)]
    found, _ = signed(tmp_path, *children, *hollow)
    assert "injection_runpe" in found


def test_a_handle_s_number_used_again_is_another_file(tmp_path):
    """apimon does not hook NtClose: a signature that kept the first file of
    a handle would find an infection in any program that looked at an .exe,
    and a bootkit in one that read the disk's serial number."""
    looked = opened_file(0x20, "NtOpenFile", "\\??\\C:\\Users\\u\\Desktop\\setup.exe", 0x2C0, DesiredAccess=0x80100080)
    log = "\\Device\\HarddiskVolume2\\Users\\u\\AppData\\Local\\Temp\\setup.log"
    for between in ([], [opened_file(0x21, "NtCreateFile", "\\??\\C:\\Users\\u\\AppData\\Local\\Temp\\setup.log", 0x2C0,
                                     CreateDisposition=2)]):
        found, _ = signed(tmp_path, looked, *between, written(0x22, log, 0x2C0))
        assert "virus" not in found

    drive = opened_file(0x20, "NtCreateFile", "\\??\\PhysicalDrive0", 0x9C, CreateDisposition=1, DesiredAccess=0xC0100080)
    found, _ = signed(tmp_path, drive, written(0x21, "\\Device\\NamedPipe\\setup", 0x9C))
    assert not {"bootkit", "physical_drive_access"} & set(found)
    found, _ = signed(tmp_path, drive, written(0x21, "\\Device\\Harddisk0\\DR0", 0x9C))
    assert {"bootkit", "physical_drive_access"} <= set(found)


def test_ntdll_looked_at_and_another_dll_loaded_through_the_same_number(tmp_path):
    """w3-paths-control and w2-paths-hidden, 2026-12-24: both programs did."""
    def mapped(path):
        return [opened_file(0x20, "NtOpenFile", "\\??\\C:\\Windows\\System32\\ntdll.dll", 0x54, DesiredAccess=0x100020),
                called(0x21, 130, "NtCreateSection", FileHandle=0x54, outputs={"SectionHandle": 0x58},
                       resolved={"FileHandle": [f"FileName=\\Device\\HarddiskVolume2\\Windows\\System32\\{path}"]}),
                called(0x22, 130, "NtProtectVirtualMemory", ProcessHandle=0xFFFFFFFFFFFFFFFF, NewProtection=0x4)]
    assert "suspicious_ntdll_disk_load" in signed(tmp_path, *mapped("ntdll.dll"))[0]
    assert "suspicious_ntdll_disk_load" not in signed(tmp_path, *mapped("winhttp.dll"))[0]


def test_a_program_that_reads_itself_and_then_another_file(tmp_path):
    own = opened_file(0x20, "NtCreateFile", f"\\??\\{SAMPLE}", 0x2C0, CreateDisposition=1)

    def read(uid):
        return called(uid, 130, "NtReadFile", FileHandle=0x2C0, Length=0x200)
    found, _ = signed(tmp_path, own, read(0x21))
    assert len(found["reads_self"]["data"]) == 1
    other = opened_file(0x21, "NtCreateFile", "\\??\\C:\\Users\\u\\settings.ini", 0x2C0, CreateDisposition=1)
    found, _ = signed(tmp_path, own, other, read(0x22))
    assert "reads_self" not in found


def test_the_console_s_icon_is_no_self_read(tmp_path):
    """conhost.exe opens and reads its own file whenever a console program starts: the header, the sections, the icon."""
    def icon(conhost):
        return [created(0x20, 130, 140, conhost, f"{conhost} 0xffffffff -ForceV1"),
                called(0x21, 140, "NtOpenFile", outputs={"FileHandle": 0x25C},
                       resolved={"ObjectAttributes": ["FileName=\\??\\" + conhost]}),
                called(0x22, 140, "NtReadFile", FileHandle=0x25C, Length=0x40,
                       resolved={"FileHandle": ["FileName=\\Device\\HarddiskVolume2" + conhost[2:]]})]
    assert "reads_self" not in signed(tmp_path, *icon("C:\\Windows\\System32\\conhost.exe"))[0]
    # a program of that name elsewhere is not Windows'
    assert "reads_self" in signed(tmp_path, *icon("C:\\Users\\u\\conhost.exe"))[0]


def test_a_program_that_opens_itself_by_its_pid(tmp_path):
    own = called(0x20, 130, "NtOpenProcess", DesiredAccess=0x1FFFFF, ClientId="130:0", outputs={"ProcessHandle": HANDLE})
    found, _ = signed(tmp_path, own, *injected())
    assert "injection_createremotethread" not in found


def test_a_key_made_is_an_event_and_a_key_opened_is_none(tmp_path):
    def made(uid, name, disposition):
        return called(uid, 130, "RegCreateKeyExW", hKey=0xFFFFFFFF80000001, lpSubKey=f"Software\\{name}", samDesired=0xF003F,
                      outputs={"phkResult": 0x1B8, "lpdwDisposition": disposition},
                      resolved={"hKey": ["Key=\\REGISTRY\\USER\\S-1-5-21-1"]})
    _, results = signed(tmp_path, made(0x20, "Made", 1), made(0x21, "Opened", 2))
    events = [str(e) for e in results["behavior"]["enhanced"] if "Software" in str(e)]
    assert any("Made" in e for e in events) and not any("Opened" in e for e in events)
    written_ = " ".join(results["behavior"]["summary"]["write_keys"])
    assert "Made" in written_ and "Opened" not in written_


def test_an_entry_time_pointer_keeps_no_name_a_signature_reads():
    """The syscall plugin prints arguments at entry: the variable's address."""
    def names(api, plugin, **kwargs):
        given = [{"name": "ProcessHandle", "value": "0x5ffd28"}, {"name": "DesiredAccess", "value": "0x1fffff"}]
        return [a["name"] for a in api_tables.settle_outputs(api, plugin, given, **kwargs)]
    assert names("NtOpenProcess", "syscall") == ["ProcessHandle_ptr", "DesiredAccess"]
    assert names("NtOpenProcess", "syscall", returned=("ProcessHandle",)) == ["ProcessHandle", "DesiredAccess"]
    # apimon's hook list reads it at return; an input of the same name is no output
    assert names("NtOpenProcess", "apimon") == ["ProcessHandle", "DesiredAccess"]
    assert names("NtAllocateVirtualMemory", "syscall") == ["ProcessHandle", "DesiredAccess"]


def test_every_line_of_the_hook_list_reads_an_output_through_its_pointer():
    """`_hook_types` knows an API by its name, whichever DLL's line hooked it:
    one line that prints the pointer makes the others' values unreadable."""
    wrong = []
    for line in api_tables.HOOKS.read_text().splitlines():
        fields = line.split(",")
        if line.startswith("#") or len(fields) < 4:
            continue
        outputs = api_tables._outputs().get(api_tables.canonical(fields[1]), ())
        for field in fields[3:]:
            name, sep, kind = field.partition(":")
            if sep and name in outputs and kind in ("lpvoid", "lpdword", "pdword", "phkey"):
                wrong.append((fields[0], fields[1], name, kind))
    # An INPUT buffer capemon reads four bytes of when it is that long
    assert [w for w in wrong if w[1:3] != ("InternetSetOptionA", "lpBuffer")] == []
