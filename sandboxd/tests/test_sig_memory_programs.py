"""A program of the guest that may list the processes is known by where it is installed, not by its name."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, signed


@pytest.mark.parametrize("image, does", [("C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe", False),
                                         ("C:\\Users\\u\\Desktop\\acrobat.exe", True)])
def test_processes_listed_by_a_reader_of_documents_and_by_one_called_so(tmp_path, image, does):
    asks = [{**called(0x30 + i, 140, "Process32NextW", ret=1, outputs={"lppe": 0x5FFD00}, resolved={"lppe": [
        f"ProcessName=p{i}.exe", f"ProcessId={400 + i}"]}), "ProcessName": "\\Device\\HarddiskVolume2" + image[2:]} for i in range(8)]
    found = signed(tmp_path, created(0x20, 130, 140, image, image), *asks)[0]
    assert ("enumerates_running_processes" in found) is does
