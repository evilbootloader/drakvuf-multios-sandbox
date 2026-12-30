"""The signatures on Office: it is where the guest has it, and what it starts and writes is compared as a report has it."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import CMD, DESKTOP, SAMPLE, WORD, Trace, api, creates, matched, report
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SYSTEM = "C:\\Windows\\System32\\"
ROOT = "C:\\Program Files\\Microsoft Office\\root\\"
DOCUMENT = b"PK\x03\x04" + bytes(60)


def opened(*children):
    """Word with a document, started by the shell of the launch, and the programs that it starts in turn: (image, command)."""
    trace = Trace().waits()
    trace.create(CMD, SAMPLE, WORD, f'"{WORD}" /n "{DESKTOP}\\a.docx"')
    trace.loads(SAMPLE)
    by = SAMPLE
    for n, (image, line) in enumerate(children):
        creates(trace, by, line, image)
        trace.create(by, 7500 + 8 * n, image, line)
        trace.loads(7500 + 8 * n)
        by = 7500 + 8 * n
    return trace


def found(trace, tmp_path):
    return matched(report(trace, tmp_path, "a.docx", DOCUMENT))


def test_a_document_that_starts_a_shell_and_a_script(tmp_path):
    seen = found(opened((SYSTEM + "cmd.exe", "CMD /c powershell"), (SYSTEM + "WindowsPowerShell\\v1.0\\powershell.exe", "PowerShell -nop")), tmp_path)
    assert "office_suspicious_processes" in seen
    assert SYSTEM.lower() + "cmd.exe" in [entry["office_martian"] for entry in seen["office_martian_children"]["data"]]


def test_the_equation_editor_is_none_of_offices_own_programs(tmp_path):
    editor = ROOT + "VFS\\ProgramFilesCommonX86\\Microsoft Shared\\EQUATION\\EQNEDT32.EXE"
    assert "office_martian_children" in found(opened((editor, f'"{editor}" -Embedding')), tmp_path)


def test_control_what_office_starts_by_itself(tmp_path):
    """Its helpers, and the printing of a 32-bit program."""
    for image in (ROOT + "Office16\\ai.exe", ROOT + "Office16\\SDXHelper.exe", "C:\\Windows\\splwow64.exe"):
        assert not {"office_martian_children", "office_suspicious_processes"} & set(found(opened((image, f'"{image}"')), tmp_path)), image


# --- what it writes and opens ----------------------------------------------------------------------------------------------

def writes(trace, path, text, pid=SAMPLE):
    return api(trace, pid, "NtWriteFile", "FileHandle=0x2c0", f"FileName=\\Device\\HarddiskVolume2{path[2:]}", "Event=0x0", "ApcRoutine=0x0", "ApcContext=0x0",
               "IoStatusBlock=0x5ffd20", f'Buffer=0x1c0000:"{text}"', f"Length={len(text):#x}", "ByteOffset=0x0", "Key=0x0", ret="0x0")


def writable(trace, path):
    trace.add("filetracer", SAMPLE, "NtCreateFile", FileName="\\??\\" + path, FileHandle="0x2c0", ObjectAttributes="OBJ_CASE_INSENSITIVE", IoStatusBlock=2,
              DesiredAccess="FILE_WRITE_DATA | FILE_APPEND_DATA | SYNCHRONIZE", FileAttributes="FILE_ATTRIBUTE_NORMAL", ShareAccess="FILE_SHARE_READ",
              CreateDisposition="FILE_OVERWRITE_IF", CreateOptions="FILE_SYNCHRONOUS_IO_NONALERT", Status="0x0")
    return trace


ADDINS = "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\"


@pytest.mark.parametrize("path, hit", [("Word\\STARTUP\\a.wll", True), ("Excel\\XLSTART\\b.XLL", True), ("AddIns\\c.xlam", True), ("AddIns\\d.xla", True),
                                       ("AddIns\\c.xlam.txt", False), ("Word\\STARTUP\\notes.txt", False), ("Excel\\Excel15.xlb", False)])
def test_an_addin_that_office_loads_at_every_start(tmp_path, path, hit):
    assert ("office_addinloading" in found(writable(opened(), ADDINS + path), tmp_path)) is hit


def test_an_executable_that_office_writes(tmp_path):
    header = "MZ\\x90\\x00\\x03\\x00\\x00\\x00!This program cannot be run in DOS mode."
    seen = found(writes(opened(), DESKTOP + "\\a.dat", header), tmp_path)
    assert {"office_write_exe", "document_script_exe_drop"} <= set(seen)
    assert "document_script_exe_drop" in found(writes(opened(), DESKTOP + "\\B.EXE", "x"), tmp_path)


def test_control_a_document_that_office_saves(tmp_path):
    seen = found(writes(opened(), DESKTOP + "\\~WRD0000.tmp", "PK\\x03\\x04\\x14\\x00MZ This program"), tmp_path)
    assert not {"office_write_exe", "document_script_exe_drop", "office_addinloading"} & set(seen)


@pytest.mark.parametrize("cabinet", [True, False])
def test_a_control_panel_handler_and_a_cabinet(tmp_path, cabinet):
    """CVE-2021-40444: the look for a handler of `.cpl:`, and the cabinet that was loaded for it."""
    trace = api(opened(), SAMPLE, "RegOpenKeyExA", "hKey=0x80000000", "lpSubKey=PROTOCOLS\\Name-Space Handler\\.cpl\\", "ulOptions=0x0", "samDesired=0x20019",
                "phkResult=0x5ffd00", ret="0x2")
    if cabinet:
        api(trace, SAMPLE, "InternetCrackUrlW", "lpszUrl=http://x.example/a.cab", "dwUrlLength=0x0", "dwFlags=0x0", "lpUrlComponents=0x5ffd00", module="wininet.dll")
    assert ("office_cve_2021_40444_m2" in found(trace, tmp_path)) is cabinet
