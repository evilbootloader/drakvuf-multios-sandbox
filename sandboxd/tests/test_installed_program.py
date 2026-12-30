"""A signature that leaves the guest's own Office out does not leave out a sample that is called winword.exe."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_cape_split import cape_analysis  # noqa: F401 - puts the plugin where its imports are found
from sandboxd.postprocessing.plugins.cape_plugin.abstracts import Signature
from sandboxd.tests.test_cape_noise import created, key_set, launched, run
from sandboxd.tests.test_follow_injection import LIBRARY, VOLUME, maps_image, wrote, written_into

OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"


def asked(path, names=("winword.exe", "excel.exe"), followed=(), written=(), seqid=7, pid=100, into_own=(), others=()):
    processes = [{"seqid": n, "module_path": p} for n, p in ((seqid, path), *others)]
    signature = Signature(results={"trace_split": {"followed": list(followed), "into_own": list(into_own)},
                                   "behavior": {"summary": {"write_files": list(written)}, "processes": processes}})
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


def test_one_that_was_only_started_for_the_sample_is():
    """A document: explorer.exe opens it with Office. Until 2026-12-30 Office was then no program of the guest's own."""
    assert asked(OFFICE, followed=[{"target_pid": 100, "target_seqid": 7, "started": True}])
    assert not asked(OFFICE, followed=[{"target_pid": 100, "target_seqid": 7, "started": True}, {"seqid": 1, "target_pid": 100, "target_seqid": 7}])


CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"


@pytest.mark.parametrize("sources, own", (
    ({5: CHROME}, True),                                    # a browser prepares its sandboxed child
    ({5: "C:\\Users\\u\\chrome.exe"}, False), ({5: ""}, False), ({}, False),       # the sample in its child; nobody known
    ({5: CHROME, 4: "C:\\Users\\u\\a.exe"}, False)))         # a browser that the sample is in
def test_a_child_that_code_was_put_into_is_its_own_only_by_the_same_program(sources, own):
    chain = [{"seqid": 5, "target_seqid": 7, "target_pid": 100}] + ([{"seqid": 4, "target_seqid": 5, "target_pid": 90}] if 4 in sources else [])
    assert asked(CHROME, ("chrome.exe",), into_own=chain, others=tuple(sources.items())) is own


def in_report(results, pid, name):
    [process] = [p for p in results["behavior"]["processes"] if p["process_id"] == pid]
    return Signature(results=results).is_installed_program(process, (name,))


def test_in_a_report_the_samples_child_that_it_wrote_code_into(tmp_path):
    """Office started by the sample is Office; with code of the sample's in it, and no thread seen made to run, it is not."""
    office, itself = created(0x20, 130, 140, OFFICE, f'"{OFFICE}"'), key_set(0x30, 140, "ByOffice")
    (tmp_path / "a").mkdir()
    assert in_report(run(tmp_path / "a", *launched(office, itself)), 140, "winword.exe")
    (tmp_path / "b").mkdir()
    results = run(tmp_path / "b", *launched(office, *written_into(0x21, 140, executable=1, handle="0xd8"), itself))
    [entry] = results["trace_split"]["into_own"]
    assert (entry["pid"], entry["target_pid"]) == (130, 140) and results["trace_split"]["followed"] == []
    assert not in_report(results, 140, "winword.exe")


def test_in_a_report_the_samples_child_that_loaded_the_samples_library(tmp_path):
    """A genuine program that a library was laid beside: it is the sample's code that runs in it."""
    results = run(tmp_path, *launched(created(0x20, 130, 140, OFFICE, f'"{OFFICE}"'), wrote(0x21, 130, LIBRARY),
                                      *maps_image(0x22, 140, VOLUME + OFFICE[2:], LIBRARY)))
    assert [(e["pid"], e["target_pid"]) for e in results["trace_split"]["into_own"]] == [(130, 140)]
    assert not in_report(results, 140, "winword.exe")
