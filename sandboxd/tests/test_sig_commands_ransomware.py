"""The signatures that take a sample for ransomware or a wiper: what it encrypts with, what it does to files that were there, and its note."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import PROGRAM, WORD, api, report
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.tests.windows_trace import CMD, DESKTOP, SAMPLE, TEMP, Trace

pytestmark = pytest.mark.usefixtures("fresh_loader")

OWN = DESKTOP + "\\sample.exe"
DOCUMENTS = "C:\\Users\\user\\Documents"


def running(image):
    """A trace in which the sample's process runs `image`."""
    return Trace().launched(image, "x")


# --- encryption ------------------------------------------------------------------------------------------------------------

def encrypts(trace, times):
    for n in range(times):
        api(trace, SAMPLE, "CryptEncrypt", "hKey=0x1f0a20", "hHash=0x0", "Final=0x0", "dwFlags=0x0", f'pbData=0x2000:"block{n}"',
            "pdwDataLen=0x5ff000", "dwBufLen=0x1000", module="cryptsp.dll")
    return trace


def ksecdd(trace, times, code):
    for n in range(times):
        api(trace, SAMPLE, "NtDeviceIoControlFile", "FileHandle=0x180", "FileName=\\Device\\KsecDD", "Event=0x0", "ApcRoutine=0x0", "ApcContext=0x0",
            "IoStatusBlock=0x5ca8fd0a0", f"IoControlCode={code}", f"InputBuffer={0x20000 + n:#x}", "InputBufferLength=0x68", "OutputBuffer=0x5ca8fd0b0",
            "OutputBufferLength=0x68", ret="0x0", module="cryptbase.dll")
    return trace


@pytest.mark.parametrize("image, found", [(TEMP + "\\chrome.exe", True), ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", False)])
def test_a_browser_is_left_out_by_where_it_is_installed_and_not_by_its_name(tmp_path, image, found):
    seen = matched(report(ksecdd(encrypts(running(image), 200), 60, "0x39000e"), tmp_path, "chrome.exe"))
    assert {"mass_data_encryption", "kernel_crypto_driver_abuse"} & set(seen) == ({"mass_data_encryption", "kernel_crypto_driver_abuse"} if found else set())


def test_control_random_numbers_and_the_list_of_algorithms_are_no_encryption(tmp_path):
    """What the recorded harmless programs ask of the device."""
    assert "kernel_crypto_driver_abuse" not in matched(report(ksecdd(ksecdd(running(OWN), 60, "0x390400"), 60, "0x390008"), tmp_path))


# --- backups ---------------------------------------------------------------------------------------------------------------

BACKUPS = {"deletes_shadow_copies", "deletes_system_state_backup"}


def commands(tmp_path, *lines, name="sample.exe", api_too=False):
    """The names of the signatures that match a sample which starts these commands. Without `api_too` the kernel's record is the only one, as of a
    process made by a system call of the sample's own."""
    trace = running(OWN)
    for n, line in enumerate(lines):
        image = "C:\\Windows\\System32\\" + line.split()[0].strip('"').rsplit("\\", 1)[-1].removesuffix(".exe") + ".exe"
        if api_too:
            api(trace, SAMPLE, "CreateProcessInternalW", "hUserToken=0x0", "lpApplicationName=0x0", f"lpCommandLine={line}", "lpProcessAttributes=0x0",
                "lpThreadAttributes=0x0", "bInheritHandles=0x0", "dwCreationFlags=0x0", "lpEnvironment=0x0", "lpCurrentDirectory=0x0", "lpStartupInfo=0x1",
                "lpProcessInformation=0x1", "hRestrictedUserToken=0x0")
        trace.create(SAMPLE, 7500 + 8 * n, image, line)
        trace.loads(7500 + 8 * n)
    return set(matched(report(trace, tmp_path, name)))


@pytest.mark.parametrize("line, found", [
    ("vssadmin delete shadows /all /quiet", {"deletes_shadow_copies"}),
    ('"C:\\Windows\\System32\\VSSADMIN.EXE"  Resize ShadowStorage /for=c: /on=c: /maxsize=401MB', {"deletes_shadow_copies"}),
    ("powershell -c \"Get-WmiObject Win32_ShadowCopy | % { $_.Delete() }\"", {"deletes_shadow_copies"}),
    ("wbadmin.exe DELETE catalog -quiet", {"deletes_system_state_backup"}),
    # an administrator who looks at them, and a file called so
    ("vssadmin list shadows", set()), ("wbadmin get versions", set()), ("cmd /c delete-old.cmd C:\\catalog\\2025", set())])
def test_backups_deleted_by_a_process_that_only_the_kernel_saw(tmp_path, line, found):
    assert commands(tmp_path, line, api_too=not found) & BACKUPS == found


def test_backups_deleted_through_the_api_mark_the_call(tmp_path):
    assert BACKUPS <= commands(tmp_path, "vssadmin delete shadows /all", "wbadmin delete systemstatebackup", api_too=True)
