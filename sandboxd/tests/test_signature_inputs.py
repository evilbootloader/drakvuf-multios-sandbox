"""What a signature is given to look in is what the sample did, in whichever spelling the sample or the kernel used: abstracts.py's checks and
the dispatch of calls (plugins.py)."""
from __future__ import annotations

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.abstracts import Signature
from sandboxd.tests.windows_records import VOLUME, Trace, fresh_loader, matched  # noqa: F401 - a fixture

POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def signature(**summary):
    return Signature({"behavior": {"summary": summary, "processes": []}})


# --- a line break ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("breaks", ["; ", "\n", "\r\n", "\n\n# more\n"])
def test_a_line_break_before_it_does_not_hide_what_a_command_does(tmp_path, fresh_loader, breaks):  # noqa: F811
    trace = Trace(direct=True)
    trace._created(100, VOLUME + trace.image, 300, POWERSHELL, f'{POWERSHELL} -Command "$x = 1{breaks}$env:COMPlus_ETWEnabled=0"')
    assert "tampers_etw" in matched(trace.run(tmp_path))


def test_control_an_ordinary_script_of_several_lines_matches_nothing_the_same_on_one_line_does_not(tmp_path, fresh_loader):  # noqa: F811
    """An installer's shortcut."""
    lines = ["$s = New-Object -ComObject WScript.Shell", "$l = $s.CreateShortcut('C:\\Users\\u\\Desktop\\App.lnk')",
             "$l.TargetPath = 'C:\\Program Files\\App\\app.exe'", "$l.Save()"]
    found = []
    for between in ("; ", "\n"):
        trace = Trace(direct=True)
        trace._created(100, VOLUME + trace.image, 300, POWERSHELL, f'{POWERSHELL} -Command "{between.join(lines)}"')
        found.append(set(matched(trace.run(tmp_path))))
    assert found[1] <= found[0]


def test_a_line_break_in_the_name_of_a_file_or_key_hides_neither():
    s = signature(files=["C:\\a\nb\\payload.exe"], write_keys=["HKEY_CURRENT_USER\\Software\\a\nb\\Run\\x"])
    assert s.check_file(pattern=r".*\\payload\.exe$", regex=True) == "C:\\a\nb\\payload.exe"
    assert s.check_write_key(pattern=r".*\\Run\\.*", regex=True, all=True) == {"HKEY_CURRENT_USER\\Software\\a\nb\\Run\\x"}
