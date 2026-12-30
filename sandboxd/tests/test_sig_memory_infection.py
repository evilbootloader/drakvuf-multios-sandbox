"""A program that was there and is written to, however it was opened."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_split import rec
from sandboxd.tests.test_sig_memory_comparisons import matches


@pytest.mark.parametrize("disposition, found_there, does", [(3, 1, True), (3, 2, False), (1, 1, True), (5, 3, False), (2, 2, False)])
def test_an_existing_program_written_to_however_it_was_opened(tmp_path, disposition, found_there, does):
    """FILE_OPEN_IF says in IO_STATUS_BLOCK whether the file was there; a program an installer creates or replaces was not."""
    path = "\\Users\\u\\Desktop\\victim.exe"
    opens = called(0x20, 130, "NtCreateFile", CreateDisposition=disposition, DesiredAccess=0xC0100080, outputs={"FileHandle": 0x2C0},
                   resolved={"ObjectAttributes": [f"FileName=\\??\\C:{path}"]},
                   kernel=[rec("filetracer", 0x20, 130, Method="NtCreateFile", FileName=f"\\??\\C:{path}", FileHandle="0x2c0",
                               IoStatusBlock=found_there, Status="0x0")])
    writes = called(0x21, 130, "NtWriteFile", FileHandle=0x2C0, Buffer="x", Length=16,
                    resolved={"FileHandle": [f"FileName=\\Device\\HarddiskVolume2{path}"]})
    assert matches(tmp_path, "virus", opens, writes) is does
