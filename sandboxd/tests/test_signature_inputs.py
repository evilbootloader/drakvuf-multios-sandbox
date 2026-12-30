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


# --- the control set -------------------------------------------------------------------------------------------------------

LSA = "\\REGISTRY\\MACHINE\\SYSTEM\\{}\\CONTROL\\LSA"
CRASH = "\\REGISTRY\\MACHINE\\SYSTEM\\{}\\CONTROL\\CRASHCONTROL"


@pytest.mark.parametrize("control_set", ["CONTROLSET001", "CurrentControlSet", "ControlSet002"])
def test_a_key_of_the_control_set_in_use_matches_by_the_name_the_signature_has(tmp_path, fresh_loader, control_set):  # noqa: F811
    """The kernel's name of it is CONTROLSET001; lsa_tampering names only CurrentControlSet, disables_crashdumps only ControlSet001."""
    trace = Trace(direct=True)
    trace.value_set(LSA.format(control_set), "RunAsPPL", "0")
    trace.value_set(CRASH.format(control_set), "CrashDumpEnabled", "0")
    results = trace.run(tmp_path)
    found = matched(results)
    assert {"lsa_tampering", "disables_crashdumps"} <= set(found)
    # The evidence is the key as the report lists it
    listed = results["behavior"]["summary"]["write_keys"]
    assert all(value in listed for name in ("lsa_tampering", "disables_crashdumps") for row in found[name]["data"] for value in row.values())


def test_a_key_is_offered_by_other_names_only_to_a_pattern_that_names_a_control_set():
    keys = ["HKEY_LOCAL_MACHINE\\SYSTEM\\CONTROLSET001\\SERVICES\\X", "HKEY_LOCAL_MACHINE\\SYSTEM\\SETUP\\X",
            "HKEY_CURRENT_USER\\Software\\ControlSet001\\X"]
    s = signature(keys=keys)
    assert s.check_key(r".*\\SYSTEM\\CurrentControlSet\\.*", regex=True, all=True) == {keys[0]}
    assert s.check_key(r".*\\X$", regex=True, all=True) == set(keys)
    assert s.check_key("hkey_local_machine\\system\\currentcontrolset\\services\\x") == keys[0]
    assert s.check_key(r".*\\CurrentControlSet\\Enum\\.*", regex=True) is None
    assert s.check_key(r".*\\Software\\CurrentControlSet\\.*", regex=True) is None
