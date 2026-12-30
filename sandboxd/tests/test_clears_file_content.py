"""A file that is emptied is said to be, by the file and the size it was given (signatures/windows/clears_file_content.py).

capa's rule for it, "clear file content", goes by two names of calls: one SetFilePointer near the SetEndOfFile kept it out.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import api, report
from sandboxd.tests.test_sig_commands_ransomware import DOCUMENTS, OWN, running, touched, wrote
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.tests.windows_trace import SAMPLE, device

pytestmark = pytest.mark.usefixtures("fresh_loader")
FILE = DOCUMENTS + "\\thesis.docx"


def end(trace, path, size=0, name=None):
    trace.add("filetracer", SAMPLE, "NtSetInformationFile", Operation="FileEndOfFileInformation", FileHandle="0x2c0",
              FileName=name or device(path), FileSize=size)
    return trace


def cleared(trace, tmp_path):
    found = matched(report(trace, tmp_path)).get("clears_file_content")
    return {e["file"]: (e["how"], e["written_again"]) for e in found["data"] if "file" in e} if found else {}


@pytest.mark.parametrize("before", ["", "a seek", "a write"])
def test_a_file_that_is_emptied(tmp_path, before):
    trace = touched(running(OWN), FILE)
    if before == "a seek":              # what kept capa's rule from matching
        api(trace, SAMPLE, "SetFilePointer", "hFile=0x2c0", "lDistanceToMove=0x0", "lpDistanceToMoveHigh=0x0", "dwMoveMethod=0x0", ret="0x0")
    elif before == "a write":
        wrote(trace, FILE)
    assert cleared(end(trace, FILE), tmp_path) == {FILE.lower(): ("its end set to 0", False)}


def test_a_file_whose_name_that_record_could_not_read_is_known_by_its_handle(tmp_path):
    assert list(cleared(end(touched(running(OWN), FILE), FILE, name="<UNKNOWN>"), tmp_path)) == [FILE.lower()]


def test_one_write_after_it_does_not_hide_it(tmp_path):
    trace = wrote(end(touched(running(OWN), FILE), FILE), FILE)
    assert cleared(trace, tmp_path) == {FILE.lower(): ("its end set to 0", True)}
    assert matched(report(trace, tmp_path))["clears_file_content"]["description"] == "Empties a file that had content, and writes to it again"
    end(trace, FILE + ".bak")
    assert matched(report(trace, tmp_path))["clears_file_content"]["description"] == "Empties a file that had content"


def test_a_file_that_the_sample_made_is_emptied_once_it_has_something_in_it(tmp_path):
    new = touched(running(OWN), FILE, found=False)
    assert cleared(end(new, FILE), tmp_path) == {}
    assert list(cleared(end(wrote(new, FILE), FILE), tmp_path)) == [FILE.lower()]


@pytest.mark.parametrize("disposition,found", [("FILE_OVERWRITE", True), ("FILE_OPEN | FILE_OVERWRITE | FILE_OVERWRITE_IF", False)])
def test_an_open_that_only_empties_a_file(tmp_path, disposition, found):
    """TRUNCATE_EXISTING, and CREATE_ALWAYS as filetracer prints it: the way in which any program writes a file."""
    trace = running(OWN)
    touched(trace, FILE)
    trace.records[-1].update(IoStatusBlock=3, CreateDisposition=disposition)
    assert cleared(trace, tmp_path) == ({FILE.lower(): ("opened to be emptied", False)} if found else {})


def test_control_a_program_that_sets_the_size_it_wrote(tmp_path):
    assert cleared(end(wrote(touched(running(OWN), FILE), FILE), FILE, 0x2000), tmp_path) == {}


def test_control_sqlite_and_the_files_beside_its_database(tmp_path):
    """Recorded of Word and of Chrome. A side file whose database the program never opened is a file like any other."""
    base = DOCUMENTS + "\\mail.db"
    trace = touched(running(OWN), base)
    for side in ("-journal", "-wal", "-shm"):
        end(touched(trace, base + side), base + side)
    other = DOCUMENTS + "\\other.db-wal"
    assert list(cleared(end(touched(trace, other), other), tmp_path)) == [other.lower()]


def test_many_files_are_counted_and_the_list_has_an_end(tmp_path):
    trace = running(OWN)
    for n in range(70):
        end(touched(trace, f"{DOCUMENTS}\\{n}.docx"), f"{DOCUMENTS}\\{n}.docx")
    data = matched(report(trace, tmp_path))["clears_file_content"]["data"]
    assert sum("file" in e for e in data) == 50 and {"more_files": 20} in data
