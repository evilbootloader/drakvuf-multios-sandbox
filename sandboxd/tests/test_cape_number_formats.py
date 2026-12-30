"""A number reaches CAPE's signatures as capemon writes it.

capemon logs an `h` argument as eight hex digits and an `i` argument in
decimal (its log.c, `loq`); apimon prints every number in the fewest hex
digits. A signature compares text: '0x40' is not '0x00000040', '0x1e' not
'30', and the raw value of a decimal argument is a number.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.tests.apimon_records import called  # noqa: E402
from sandboxd.tests.test_cape_noise import SAMPLE, launched, signed  # noqa: E402
from sandboxd.tests.test_cape_split import processes, rec  # noqa: E402

SELF = 0xFFFFFFFFFFFFFFFF
VOLUME = "\\Device\\HarddiskVolume2\\Users\\u\\Documents"


def arguments_of(tmp_path, api, **given):
    """{name: argument} of the one call, as the signatures are given it."""
    (call,) = [c for p in processes(tmp_path, *launched(called(0x20, 130, api, **given))) for c in p["calls"] if c.get("api") == api]
    return {a["name"]: a for a in call["arguments"]}


def on_file(uid, api, path, handle=0x2C0, **given):
    return called(uid, 130, api, FileHandle=handle, resolved={"FileHandle": [f"FileName={path}"]}, **given)


@pytest.mark.parametrize("record", [
    lambda p: called(0x20, 130, "NtAllocateVirtualMemory", ProcessHandle=SELF, PageProtection=p,
                     outputs={"BaseAddress": 0x1F0000, "RegionSize": 0x1000}),
    lambda p: called(0x20, 130, "NtProtectVirtualMemory", ProcessHandle=SELF, NewProtection=p),
    lambda p: called(0x20, 130, "VirtualProtectEx", ret=1, hProcess=SELF, flNewProtect=p),
], ids=["allocate", "protect", "protectex"])
def test_memory_made_writable_and_executable(tmp_path, record):
    assert "injection_rwx" in signed(tmp_path, record(0x40))[0]
    assert "injection_rwx" not in signed(tmp_path, record(0x4))[0]


def test_a_kernel_driver_service(tmp_path):
    def service(kind, path):
        return called(0x20, 130, "CreateServiceW", ret=0x5A0, lpServiceName="svc", dwServiceType=kind, dwStartType=3,
                      lpBinaryPathName=path)
    assert "install_kernel_driver_service" in signed(tmp_path, service(0x1, "C:\\Users\\u\\evil.sys"))[0]
    assert "install_kernel_driver_service" not in signed(tmp_path, service(0x10, "C:\\Program Files\\App\\svc.exe"))[0]


def test_a_stopped_service(tmp_path):
    opened = called(0x20, 130, "OpenServiceW", ret=0x5A0, lpServiceName="WinDefend", dwDesiredAccess=0x20)
    assert "antiav_servicestop" in signed(tmp_path, opened, called(0x21, 130, "ControlService", ret=1, hService=0x5A0,
                                                                   dwControl=1))[0]
    assert "antiav_servicestop" not in signed(tmp_path, opened, called(0x21, 130, "ControlService", ret=1, hService=0x5A0,
                                                                       dwControl=4))[0]


def test_the_boot_record_and_an_ordinary_sector_sized_write(tmp_path):
    assert "potential_overwrite_mbr" in signed(tmp_path, on_file(0x20, "NtWriteFile", "\\Device\\Harddisk0\\DR0", Buffer="x",
                                                                 Length=512))[0]
    assert "potential_overwrite_mbr" not in signed(tmp_path, on_file(0x20, "NtWriteFile", VOLUME + "\\a.txt", Buffer="x",
                                                                     Length=512))[0]


def bound(directory, write):
    out = []
    for i in range(60):
        out.append(on_file(0x100 + 2 * i, "NtSetInformationFile", f"{directory}\\{i}.docx", FileInformationClass=30, Length=16))
        if write:
            out.append(on_file(0x101 + 2 * i, "NtWriteFile", f"{directory}\\{i}.docx", Buffer="x", Length=0x1000))
    return out


def test_files_bound_to_a_completion_port_and_overwritten(tmp_path):
    name = "ransomware_iocp_asynchronous_encryption"
    assert name in signed(tmp_path, *bound(VOLUME, True))[0]
    # a .NET program that reads sixty files, a browser and its pipes
    assert name not in signed(tmp_path, *bound(VOLUME, False))[0]
    assert name not in signed(tmp_path, *bound("\\Device\\NamedPipe\\mojo.1234", True))[0]


def test_zeros_written_over_files_and_the_beginning_of_a_disk_image(tmp_path):
    def zeros(uid, path):
        return on_file(uid, "NtWriteFile", path, Buffer="\0" * 4096, Length=0x100000)
    wiped = [zeros(0x20 + i, f"{VOLUME}\\{i}.docx") for i in range(3)]
    assert "wiper_zeroedbytes_large_file" in signed(tmp_path, *wiped)[0]
    copied = [zeros(0x20, VOLUME + "\\setup.iso")]
    copied += [on_file(0x21 + i, "NtWriteFile", VOLUME + "\\setup.iso", Buffer="data", Length=0x100000) for i in range(3)]
    assert "wiper_zeroedbytes_large_file" not in signed(tmp_path, *copied)[0]


def test_a_program_that_draws_windows_and_one_that_waits_for_the_user(tmp_path):
    def asked(action):
        return signed(tmp_path, *(called(0x20 + i, 130, "SystemParametersInfoW", ret=1, uiAction=action, uiParam=i) for i in range(25)))[0]
    name = "antisandbox_system_parameters_info"
    # SPI_GETWORKAREA, SPI_GETHIGHCONTRAST, SPI_GETNONCLIENTMETRICS, SPI_GETCLIENTAREAANIMATION
    for action in (0x30, 0x42, 0x29, 0x1042):
        assert name not in asked(action)
    # SPI_GETSCREENSAVERRUNNING, SPI_GETSCREENSAVETIMEOUT
    for action in (0x72, 0x0E):
        assert name in asked(action)


def test_files_deleted_and_moved_by_an_installer_and_by_ransomware(tmp_path):
    def deleted(directory):
        return [called(0x100 + i, 130, "NtOpenFile", DesiredAccess=0x110080, outputs={"FileHandle": 0x2C0},
                       resolved={"ObjectAttributes": [f"FileName=\\??\\{directory}\\{i}.dat"]}) for i in range(50)]
    name = "mass_file_modification_access"
    assert name in signed(tmp_path, *deleted("C:\\Users\\u\\Documents"))[0]
    assert name not in signed(tmp_path, *deleted("C:\\Users\\u\\AppData\\Local\\Temp\\is-1A2B3.tmp"))[0]

    def renamed(old, new):
        """SetFileInformationByHandle: what filetracer resolves of it."""
        records = []
        for i in range(30):
            kernel = rec("filetracer", 0x100 + 2 * i, 130, Method="NtSetInformationFile", Operation="FileRenameInformation",
                         FileSrc=f"{VOLUME}\\{i}{old}", FileDst=f"\\??\\C:\\Users\\u\\Documents\\{i}{new}", FileHandle="0x2c0")
            records += [kernel, on_file(0x101 + 2 * i, "NtSetInformationFile", f"{VOLUME}\\{i}{old}", FileInformationClass=10, kernel=[kernel])]
        return records
    name = "ransomware_file_modifications"
    assert name in signed(tmp_path, *renamed(".docx", ".docx.locked"))[0]
    assert name not in signed(tmp_path, *renamed(".tmp", ".dll"))[0]


def test_a_process_list_read_by_shellcode_and_by_dotnet(tmp_path):
    region = called(0x20, 130, "NtAllocateVirtualMemory", ProcessHandle=SELF, PageProtection=0x40,
                    outputs={"BaseAddress": 0x1F0000, "RegionSize": 0x1000})
    asked = called(0x22, 130, "NtQuerySystemInformation", caller=0x1F0010, SystemInformationClass=5)
    assert "unbacked_process_enumeration" in signed(tmp_path, region, asked)[0]
    runtime = called(0x21, 130, "LdrLoadDll", FileName="C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll")
    assert "unbacked_process_enumeration" not in signed(tmp_path, region, runtime, asked)[0]


@pytest.mark.parametrize("api, given, name, value, raw", [
    ("NtAllocateVirtualMemory", {"PageProtection": 0x40}, "Protection", "0x00000040", "0x00000040"),
    ("NtSetInformationFile", {"FileInformationClass": 30}, "FileInformationClass", "30", 30),
    ("NtWriteFile", {"Length": 512}, "Length", "512", 512),
    ("NtQuerySystemInformation", {"SystemInformationClass": 5}, "SystemInformationClass", "5", 5),
    ("SystemParametersInfoW", {"uiAction": 0x72}, "Action", "0x00000072", "0x00000072"),
    ("NtSetInformationThread", {"ThreadInformationClass": 0x11}, "ThreadInformationClass", "17", 17),
    ("CreateServiceW", {"dwServiceType": 0x1}, "ServiceType", "1", 1),
    ("WinHttpSetTimeouts", {"nResolveTimeout": 5000}, "ResolveTimeout", "5000", 5000),
])
def test_the_spelling_capemon_gives_a_number(tmp_path, api, given, name, value, raw):
    argument = arguments_of(tmp_path, api, **given)[name]
    assert (argument["value"], argument["raw_value"]) == (value, raw)


def test_what_drakvuf_printed_stays_under_the_prototype_s_name(tmp_path):
    parsed = arguments_of(tmp_path, "CreateServiceW", lpServiceName="s", dwServiceType=0x10, hSCManager=0x5A0)
    values = {name: a["value"] for name, a in parsed.items()}
    assert (values["dwServiceType"], values["ServiceType"]) == ("0x10", "16")
    # a handle is not a number: as printed under both of its names
    assert values["hSCManager"] == "0x5a0"


@pytest.mark.parametrize("name, records", [
    ("antidebug_ntsetinformationthread", lambda: [called(0x20, 130, "NtSetInformationThread", ThreadInformationClass=0x11)]),
    ("antidebug_checkremotedebuggerpresent", lambda: [called(0x20, 130, "NtQueryInformationProcess", ProcessHandle=SELF,
                                                             ProcessInformationClass=7)]),
    ("creates_largekey", lambda: [called(0x20, 130, "RegSetValueExW", hKey=0x1B8, lpValueName="v", dwType=3, cbData=0x10000)]),
    ("antisandbox_mouse_hook", lambda: [called(0x20, 130, "SetWindowsHookExW", ret=0x5, idHook=14, dwThreadId=0)]),
    ("infostealer_keylog", lambda: [called(0x20, 130, "SetWindowsHookExW", ret=0x5, idHook=13, dwThreadId=0)]),
    ("antivm_vbox_provname", lambda: [called(0x20, 130, "WNetGetProviderNameW", dwNetType=0x250000)]),
])
def test_the_signatures_that_read_apimon_s_hex_still_match(tmp_path, name, records):
    assert name in signed(tmp_path, *records())[0]


def test_a_program_that_reads_itself_at_a_place_nobody_printed(tmp_path):
    """slui.exe, 2026-12-24: the address of the position, read as eight bytes
    of text, was an offset of 0x6139626134317830."""
    own = "\\Device\\HarddiskVolume2\\Users\\u\\Desktop\\sample.exe"
    opened = called(0x20, 130, "NtCreateFile", CreateDisposition=1, outputs={"FileHandle": 0x2C0},
                    resolved={"ObjectAttributes": [f"FileName=\\??\\{SAMPLE}"]})
    placed = on_file(0x21, "NtSetInformationFile", own, FileInformation=0x14AB9A0, FileInformationClass=14)
    read = [on_file(0x22 + i, "NtReadFile", own, Length=0x40 + i) for i in range(2)]
    other = on_file(0x30, "NtReadFile", VOLUME + "\\a.txt", Length=0x1000)
    found = signed(tmp_path, opened, placed, *read, other)[0]["reads_self"]
    assert [d["self_read"].split(", ", 2)[2] for d in found["data"]] == ["offset: not known, length: 0x00000081 in all"]


def test_a_shown_window_and_a_hidden_one(tmp_path):
    def shown(code):
        return called(0x20, 130, "ShellExecuteExW", ret=1, resolved={"pExecInfo": ["FilePath=C:\\a.exe", f"Show={code}"]})
    assert "stealth_window" in signed(tmp_path, shown(0))[0]
    assert "stealth_window" not in signed(tmp_path, shown(1))[0]
