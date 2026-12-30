"""Nothing harmless that a sample does beside it takes a match back."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_system_registry import DLL, WINDOWS, found, loader, set_value  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import HKCU, VOLUME, Trace, matched

JAVA = "C:\\Program Files\\Java\\jre7\\bin\\jp2iexp.dll"
MAIL = 'rundll32.exe shell32.dll,Control_RunDLL "C:\\Program Files\\Microsoft Office\\root\\Office16\\MLCFG32.CPL"'


def commands(tmp_path, *lines):
    trace = Trace(direct=True)
    for n, line in enumerate(lines):
        trace._created(100, VOLUME + trace.image, 300 + 4 * n, "C:\\Windows\\System32\\x.exe", line)
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


@pytest.mark.parametrize("signature, key", [("persistence_autorun", "\\Run"), ("persistence_autorun_tasks", "\\Explorer\\SharedTaskScheduler")])
def test_a_known_value_written_before_the_real_one_hides_nothing(tmp_path, signature, key):
    trace = set_value(Trace(direct=True), HKCU + WINDOWS + key, "x", JAVA)
    set_value(trace, HKCU + WINDOWS + key, "x", DLL, through_the_api=False)
    assert signature in matched(trace.run(tmp_path))


def test_a_run_value_whose_data_could_not_be_read(tmp_path):
    """It raised an error at the end of the signature, and no other key counted either."""
    key = HKCU + WINDOWS + "\\Run"
    trace = Trace(direct=True).service("NtSetValueKey", {"KeyHandle": "0xb0", "ValueName": "y"}, (
        "regmon", {"Key": key, "ValueName": "y", "Value": None, "Unread": "Value", "RegOptions": ""}))
    trace.api("NtSetValueKey", ["KeyHandle=0xb0", f"Key={key}", 'ValueName=0x5ffd50:"y"', "TitleIndex=0x0", "Type=0x1"])
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    assert "persistence_autorun" in matched(results)


def test_a_command_that_is_left_out_leaves_out_no_other(tmp_path):
    share = "net.exe use Z: \\\\203.0.113.5@80\\DavWWWRoot\\x"
    assert commands(tmp_path, MAIL, share)["mount_copy_to_webdav_share"]["data"] == [{"command": share}]
    assert "mount_copy_to_webdav_share" in commands(tmp_path, f"cmd.exe /c {MAIL} & {share}")
    assert "mount_copy_to_webdav_share" in commands(tmp_path, "xcopy.exe \\\\webdav.example\\x C:\\y")
    # On its own it is none
    assert "mount_copy_to_webdav_share" not in commands(tmp_path, MAIL, "ping.exe 127.0.0.1")
