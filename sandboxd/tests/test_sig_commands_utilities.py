"""The signatures on Windows' own command line programs: which program a command starts, not which letters are in it."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import DESKTOP, SAMPLE, TEMP, Trace, api, matched, report
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SYSTEM = "C:\\Windows\\System32\\"


# --- copies and moves ------------------------------------------------------------------------------------------------------

def copies(tmp_path, *pairs):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    for old, new in pairs:
        api(trace, SAMPLE, "CopyFileExW", f"lpExistingFileName={old}", f"lpNewFileName={new}", "lpProgressRoutine=0x0", "lpData=0x0", "pbCancel=0x0",
            "dwCopyFlags=0x0")
    return set(matched(report(trace, tmp_path))) & {"alters_windows_utility", "overwrites_accessibility_utility"}


def test_a_later_harmless_copy_does_not_clear_the_match(tmp_path):
    assert copies(tmp_path, (SYSTEM + "CertReq.exe", SYSTEM + "Sethc.exe"), (SYSTEM + "WScript.exe", TEMP + "\\a.exe"),
                  (TEMP + "\\a.txt", TEMP + "\\b.txt")) == {"alters_windows_utility", "overwrites_accessibility_utility"}


def test_control_programs_whose_names_only_end_so(tmp_path):
    """What an installer puts in its place."""
    assert not copies(tmp_path, *((f"{TEMP}\\{name}", f"C:\\Program Files\\App\\{name}") for name in ("dotnet.exe", "csc.exe", "format.exe", "kiosk.exe")))
