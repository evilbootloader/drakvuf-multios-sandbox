"""A signature for the processes of one name is given them whatever the letter case the sample started them in."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.tests.windows_trace import DESKTOP, SAMPLE, Trace

pytestmark = pytest.mark.usefixtures("fresh_loader")


@pytest.mark.parametrize("image, found", [
    ("SCHTASKS.EXE", True), ("SchTasks.exe", True), ("schtasks.exe", True), ("NOTEPAD.EXE", False)])
def test_a_program_started_in_another_letter_case(tmp_path, image, found):
    path = "C:\\Windows\\System32\\" + image
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    trace.create(SAMPLE, 7500, path, f"{path} /query")
    trace.loads(7500)
    trace.add("apimon", 7500, "GetTickCount", Event="api_called", CalledFrom="0x1", ReturnValue="0x1", Arguments=[])
    results = trace.run(tmp_path, "sample.exe", signatures=True)
    [process] = [p for p in results["behavior"]["processes"] if p["process_id"] == 7500]
    assert process["process_name"] == image
    assert ("uses_windows_utilities_to_create_scheduled_task" in matched(results)) is found
