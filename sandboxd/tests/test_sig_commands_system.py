"""The signatures on where a process runs from, on a driver that is installed for a moment, and on the language of the computer."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import DESKTOP, SAMPLE, TEMP, Trace, api, creates, matched, report
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

OWN = DESKTOP + "\\sample.exe"


@pytest.mark.parametrize("line, image, hit", [
    (f'"{TEMP}\\a.exe" /q', None, True),                                        # CreateProcess(NULL, command)
    (f"{TEMP}\\a.exe /q".upper(), None, True),
    ("a.exe", TEMP.upper() + "\\A.EXE", True),
    (f'"C:\\Windows\\notepad.exe" {TEMP}\\a.txt', None, False),
    (f"C:\\Windows\\notepad.exe {TEMP}\\a.txt", None, False)])
def test_a_process_from_a_temporary_folder_however_it_is_named(tmp_path, line, image, hit):
    trace = creates(Trace().launched(OWN, "x"), SAMPLE, line, image)
    assert ("process_creation_suspicious_location" in matched(report(trace, tmp_path))) is hit


@pytest.mark.parametrize("form", ["A", "W"])
@pytest.mark.parametrize("kind, hit", [("0x1", True), ("0x10", False)])
def test_a_driver_that_is_installed_and_deleted_in_one_run(tmp_path, form, kind, hit):
    trace = Trace().launched(OWN, "x")
    api(trace, SAMPLE, "CreateService" + form, "hSCManager=0x5a0", "lpServiceName=svc", "lpDisplayName=svc", "dwDesiredAccess=0xf01ff", f"dwServiceType={kind}",
        "dwStartType=0x3", "dwErrorControl=0x1", f"lpBinaryPathName={TEMP}\\a.sys", "lpLoadOrderGroup=0x0", "lpdwTagId=0x0", "lpDependencies=0x0",
        "lpServiceStartName=0x0", "lpPassword=0x0", ret="0x5b0", module="advapi32.dll")
    api(trace, SAMPLE, "StartService" + form, "hService=0x5b0", "dwNumServiceArgs=0x0", "lpServiceArgVectors=0x0", module="advapi32.dll")
    api(trace, SAMPLE, "DeleteService", "hService=0x5b0", module="advapi32.dll")
    found = matched(report(trace, tmp_path)).get("transient_kernel_driver")
    assert (found["data"][-1]["driver_service"], found["data"][-1]["was_started"]) == ("svc", True) if hit else found is None
