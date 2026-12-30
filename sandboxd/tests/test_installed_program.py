"""A signature that leaves the guest's own Office out does not leave out a sample that is called winword.exe."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_cape_split import cape_analysis  # noqa: F401 - puts the plugin where its imports are found
from sandboxd.postprocessing.plugins.cape_plugin.abstracts import Signature

OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"


def asked(path, names=("winword.exe", "excel.exe"), followed=(), written=(), seqid=7, pid=100):
    signature = Signature(results={"trace_split": {"followed": list(followed)}, "behavior": {"summary": {"write_files": list(written)}}})
    return signature.is_installed_program({"process_name": "WINWORD.EXE", "module_path": path, "process_id": pid, "seqid": seqid}, names)


def test_the_guests_own_is():
    assert asked(OFFICE) and asked("C:\\Windows\\System32\\svchost.exe", ("svchost.exe",))


@pytest.mark.parametrize("path", ("C:\\Users\\u\\Desktop\\winword.exe", "C:\\ProgramData\\winword.exe", "D:\\Program Files\\winword.exe",
                                  "C:\\Program Files.x\\winword.exe", "winword.exe", "", None, OFFICE.replace("WINWORD", "other")))
def test_a_program_that_only_has_the_name_is_not(path):
    assert not asked(path)


def test_one_that_this_run_wrote_is_not():
    assert not asked(OFFICE, written=["C:\\x", OFFICE.upper()]) and asked(OFFICE, written=["C:\\x"])


@pytest.mark.parametrize("entry, own", (({"target_pid": 100, "target_seqid": 7}, False), ({"target_pid": 100, "target_seqid": 9}, True),
                                        ({"target_pid": 100, "target_seqid": None}, False), ({"target_pid": 100}, False), ({"target_pid": 300}, True)))
def test_one_the_samples_code_got_into_is_not(entry, own):
    """By seqid where the report has it: a PID can have been another process before."""
    assert asked(OFFICE, followed=[entry]) is own
