"""The process DRAKVUF was given for the sample is compared with the file it was told to start.

The PID is read from a handle in explorer.exe's memory (win_shellexec.c), and a sample started directly runs while it is:
it could put any other handle there, and the report was then of that process and not of the sample.
"""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.windows_trace import CMD, DESKTOP, SAMPLE, TEMP, USER_EXPLORER, Trace, reported, written

FILE = DESKTOP + "\\50% & x.exe"
NOTEPAD = "C:\\Windows\\System32\\notepad.exe"
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
WHAT = "which process is the sample"


def direct(named, runs=(), file=FILE):
    """`file` started directly. `named`: the program in the process DRAKVUF was given; `runs`: PIDs that run the file."""
    trace = Trace(injected_file=file, injected=CMD, injected_name=named)
    for pid in runs:
        trace.running(pid, USER_EXPLORER, file)
        trace.sets(pid, f"BySample{pid}")
    trace.sets(CMD, "ByTheNamed")
    return trace


def said(results):
    return [entry["why"] for entry in results.get("incomplete") or [] if entry["what"] == WHAT]


def misnamed(results):
    return results["trace_split"].get("misnamed") or []


def test_a_sample_that_names_another_process_is_followed_all_the_same(tmp_path):
    results = direct(NOTEPAD, [SAMPLE]).run(tmp_path, "50% & x.exe")
    assert written(results) == {"ByTheNamed", f"BySample{SAMPLE}"}       # both: neither is known to be the wrong one
    assert set(reported(results)) >= {CMD, SAMPLE}
    why, = said(results)
    assert f"PID {CMD}, which runs notepad.exe" in why and f"50% & x.exe, runs in PID {SAMPLE}." in why
    assert len(why) <= 300                                              # all the page shows of one
    assert misnamed(results) == [
        {"file": FILE, "pid": CMD, "program": "\\Device\\HarddiskVolume2\\Windows\\System32\\notepad.exe", "count": 1, "others": [SAMPLE]}]


def test_and_so_is_what_it_starts_and_its_file_started_again(tmp_path):
    trace = direct(NOTEPAD, [SAMPLE])
    trace.create(SAMPLE, 7600, TEMP + "\\stage2.exe")
    trace.sets(7600, "ByStage2")
    trace.create(832, 7700, FILE)           # services.exe, for a service set up in a way no record has
    trace.sets(7700, "ByTheService")
    assert {"ByStage2", "ByTheService"} <= written(trace.run(tmp_path, "50% & x.exe"))


def test_a_sample_that_names_no_process_is_followed(tmp_path):
    trace = Trace(injected_file=FILE, injected=0, injected_name="Idle")
    trace.running(SAMPLE, USER_EXPLORER, FILE)
    trace.sets(SAMPLE, "ByTheSample")
    results = trace.run(tmp_path, "50% & x.exe")
    assert written(results) == {"ByTheSample"}
    assert said(results) == [f"DRAKVUF was given no process. The file that was started, 50% & x.exe, runs in PID {SAMPLE}. "
                             "All of them are in this report"]


@pytest.mark.parametrize("copies,listed,more", [(5, 5, False), (40, 20, True)])
def test_the_list_of_processes_has_an_end(tmp_path, copies, listed, more):
    results = direct(NOTEPAD, range(8000, 8000 + copies * 4, 4)).run(tmp_path, "50% & x.exe")
    start, = misnamed(results)
    assert start["count"] == copies and len(start["others"]) == listed
    assert (" and more" in said(results)[0]) is more and len(said(results)[0]) <= 300


# --- what is no decoy ------------------------------------------------------------------------------------------------------

def test_a_sample_in_its_own_process_is_not_remarked_upon(tmp_path):
    trace = direct(FILE)
    trace.create(CMD, 7600, FILE)           # and starts itself once more
    results = trace.run(tmp_path, "50% & x.exe")
    assert said(results) == [] and misnamed(results) == []


@pytest.mark.parametrize("path", [FILE.upper(), "\\\\?\\" + FILE])
def test_nor_is_one_whose_path_is_spelled_in_another_way(tmp_path, path):
    assert said(direct(FILE, file=path).run(tmp_path, "50% & x.exe")) == []


@pytest.mark.parametrize("host,name", [
    (WORD, "a & b.docx"), ("C:\\Windows\\System32\\wscript.exe", "a & b.js"), ("C:\\Windows\\System32\\msiexec.exe", "a & b.msi"),
    ("C:\\Windows\\System32\\cmd.exe", "a & b.bat"), ("C:\\Windows\\System32\\mshta.exe", "a & b.hta")])
def test_a_file_that_opens_in_its_program_is_not_remarked_upon(tmp_path, host, name):
    file = DESKTOP + "\\" + name
    trace = direct(host, file=file)
    trace.add("filetracer", CMD, "NtCreateFile", FileName="\\??\\" + file, DesiredAccess="GENERIC_READ", Status="0x0",
              IoStatusBlock="FILE_OPENED")
    assert said(trace.run(tmp_path, name)) == []


def test_a_program_that_never_opened_the_file_is_told_of_as_what_it_is(tmp_path):
    """A shortcut's program, one that had read the file before the recording, or another process: nobody can tell, and
    the report says no more than that."""
    file = DESKTOP + "\\a & b.lnk"
    trace = direct("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", file=file)
    trace.add("filetracer", USER_EXPLORER, "NtCreateFile", FileName="\\??\\" + file, DesiredAccess="GENERIC_READ", Status="0x0")
    results = trace.run(tmp_path, "a & b.lnk")
    why, = said(results)
    assert f"PID {CMD}, which runs powershell.exe" in why and "a shortcut names it" in why and len(why) <= 300
    assert not any(word in json.dumps(results["incomplete"]).lower() for word in ("decoy", "malicious", "hides"))
    assert written(results) == {"ByTheNamed"}


@pytest.mark.parametrize("name", ["s.exe", "50% & x.exe", "a^b!.exe", "%TEMP%.exe"])
@pytest.mark.parametrize("make", [lambda t, path: t.handed_off(path), lambda t, path: t.launched(path, '/S "a & b"')])
def test_a_launch_through_the_shell_is_not_remarked_upon(tmp_path, make, name):
    results = make(Trace(), DESKTOP + "\\" + name).run(tmp_path, name)
    assert said(results) == [] and misnamed(results) == [] and written(results) == {"ByTheSample"}


def test_other_processes_of_the_shell_are_not_the_samples(tmp_path):
    """The launch's cmd.exe is Windows' own: that another cmd.exe runs says nothing."""
    trace = Trace(injected_name=NOTEPAD)
    trace.running(2664, 832, "C:\\Windows\\System32\\cmd.exe")
    trace.sets(2664, "BySomeoneElse")
    trace.sets(CMD, "ByTheShell")
    results = trace.run(tmp_path, "s.exe")
    assert written(results) == {"ByTheShell"}
    assert [start["others"] for start in misnamed(results)] in ([], [[]])
