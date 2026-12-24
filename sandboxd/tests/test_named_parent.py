"""A process a sample process was seen creating is the sample's, whatever parent it was given.

On Windows the creator names its child's parent (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, NtCreateProcessEx's ParentProcess),
and every record's PPID is that name. AppInfo's svchost.exe starts an elevated program in the same way, naming the one that
asked for it: there the PPID is what makes the child the sample's, and that must stay."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_trace import (
    APPINFO, CMD, DESKTOP, EXPLORER, HANDOFF, HOST, SAMPLE, SERVICES_PID, SVCHOST, TEMP, USER_EXPLORER, WAITING, Trace,
    launchers, reported, written,
)

PAYLOAD, STAGE2 = 7500, 7600
LAUNCHES = {
    "command line": lambda: Trace().launched(DESKTOP + "\\sample.exe", "x"),
    "handed off": lambda: Trace().handed_off(DESKTOP + "\\sample.exe"),
}
both = pytest.mark.parametrize("launch", LAUNCHES)


def works(trace, pid, name):
    trace.loads(pid)
    trace.sets(pid, name)


# --- controls: pass on HEAD, and must go on passing ---------------------------------------------------------------------

@both
def test_control_an_ordinary_child(tmp_path, launch):
    trace = LAUNCHES[launch]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe")
    works(trace, PAYLOAD, "ByThePayload")
    results = trace.run(tmp_path, "sample.exe")
    assert written(results) == {"ByTheSample", "ByThePayload"}


@both
def test_control_an_elevated_child_appinfo_starts_for_the_sample(tmp_path, launch):
    """svchost.exe (AppInfo) is the creator and names the sample as the parent."""
    trace = LAUNCHES[launch]()
    trace.create(APPINFO, PAYLOAD, TEMP + "\\setup.exe", parent=SAMPLE)
    works(trace, PAYLOAD, "Elevated")
    trace.create(PAYLOAD, STAGE2, TEMP + "\\stage2.exe")
    works(trace, STAGE2, "ByStage2")
    results = trace.run(tmp_path, "sample.exe")
    assert written(results) == {"ByTheSample", "Elevated", "ByStage2"}
    assert APPINFO not in reported(results)


def test_control_what_appinfo_starts_for_somebody_else(tmp_path):
    trace = LAUNCHES["command line"]()
    trace.create(APPINFO, PAYLOAD, "C:\\Windows\\System32\\mmc.exe", parent=USER_EXPLORER)
    works(trace, PAYLOAD, "ForTheUser")
    trace.create(APPINFO, STAGE2, "C:\\Windows\\System32\\consent.exe")
    works(trace, STAGE2, "Consent")
    assert written(trace.run(tmp_path, "sample.exe")) == {"ByTheSample"}


# --- the flaw  -------------------------------------------------------------------------------------------------------

@both
@pytest.mark.parametrize("named", [USER_EXPLORER, SERVICES_PID, APPINFO])
def test_a_child_given_another_parent_and_what_it_starts(tmp_path, launch, named):
    trace = LAUNCHES[launch]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=named)
    works(trace, PAYLOAD, "ByThePayload")
    trace.create(PAYLOAD, STAGE2, TEMP + "\\stage2.exe")
    works(trace, STAGE2, "ByStage2")
    results = trace.run(tmp_path, "sample.exe")
    assert written(results) == {"ByTheSample", "ByThePayload", "ByStage2"}
    assert named not in reported(results)


@both
def test_a_child_made_from_a_section_with_another_parent(tmp_path, launch):
    trace = LAUNCHES[launch]()
    trace.create_ex(SAMPLE, PAYLOAD, TEMP + "\\sec.exe", parent=USER_EXPLORER)
    works(trace, PAYLOAD, "ByThePayload")
    assert written(trace.run(tmp_path, "sample.exe")) == {"ByTheSample", "ByThePayload"}


@pytest.mark.parametrize("image, command_line", [
    (TEMP + "\\conhost.exe", "conhost.exe -o pool"),
    ("C:\\Windows\\System32\\conhost.exe", "conhost.exe payload"),
    (EXPLORER, "explorer.exe C:\\x.dat"),
])
def test_a_child_given_the_launchs_shell_as_its_parent(tmp_path, image, command_line):
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, image, command_line, parent=CMD)
    works(trace, PAYLOAD, "ByThePayload")
    results = trace.run(tmp_path, "sample.exe")
    assert launchers(results) == [CMD, HOST, WAITING]
    assert written(results) == {"ByTheSample", "ByThePayload"}


# --- more of the same ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("wiped", ["process", "both"])
def test_control_handles_wiped_and_the_real_parent(tmp_path, wiped):
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", wiped=wiped)
    works(trace, PAYLOAD, "ByThePayload")
    assert written(trace.run(tmp_path, "sample.exe")) == {"ByTheSample", "ByThePayload"}


def test_another_parent_and_the_process_handle_wiped(tmp_path):
    """process_tree.identified finds the child of a creation without a PID by its PPID, the creator's: not here. Its
    first thread, which the record does name, is one."""
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=USER_EXPLORER, wiped="process")
    works(trace, PAYLOAD, "ByThePayload")
    assert "ByThePayload" in written(trace.run(tmp_path, "sample.exe"))


def test_a_creation_whose_process_was_never_found_is_said(tmp_path):
    """Both handles wiped and another parent: nothing in the record names the child, so the report must say that one is
    missing."""
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=USER_EXPLORER, wiped="both")
    works(trace, PAYLOAD, "ByThePayload")
    results = trace.run(tmp_path, "sample.exe")
    assert "ByThePayload" in written(results) or results.get("incomplete")


def test_a_process_taken_over_giving_its_child_another_parent(tmp_path):
    """follow_transfers takes what a taken-over process started by the same edges (_started_from)."""
    trace = LAUNCHES["command line"]()
    trace.add("procmon", SAMPLE, "NtOpenProcess", ProcessHandle="0x1c4", DesiredAccess="0x1fffff", ObjectAttributes="0x0",
              ClientID=USER_EXPLORER, ClientName="x", Bitness=64)
    trace.add("syscall", SAMPLE, "NtCreateThreadEx", Module="nt", Syscall=194, PreviousMode="User", ThreadHandle="0x5ff8a0",
              ProcessHandle="0x1c4", StartRoutine="0x1000")
    trace.add("sysret", SAMPLE, "NtCreateThreadEx", Module="nt", Syscall=194, Ret="0x0", Info="STATUS_SUCCESS")
    trace.create(USER_EXPLORER, PAYLOAD, TEMP + "\\payload.exe", parent=SERVICES_PID)
    works(trace, PAYLOAD, "ByThePayload")
    results = trace.run(tmp_path, "sample.exe")
    assert USER_EXPLORER in reported(results)
    assert "ByThePayload" in written(results)


def test_a_whole_creation_leaves_nothing_unsaid(tmp_path):
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=USER_EXPLORER)
    works(trace, PAYLOAD, "ByThePayload")
    results = trace.run(tmp_path, "sample.exe")
    assert "incomplete" not in results and results["trace_split"]["transfers_unresolved"] == []


def test_the_report_shows_the_child_under_its_creator_and_the_pid_windows_shows(tmp_path):
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=USER_EXPLORER)
    works(trace, PAYLOAD, "ByThePayload")
    processes = {p["process_id"]: p for p in trace.run(tmp_path, "sample.exe")["behavior"]["processes"]}
    assert processes[PAYLOAD]["parent_seqid"] == processes[SAMPLE]["seqid"]
    assert processes[PAYLOAD]["parent_id"] == USER_EXPLORER


# --- what is not the sample's stays out --------------------------------------------------------------------------------

@pytest.mark.parametrize("wiped", ["process", "both"])
def test_a_process_the_guest_starts_meanwhile_is_not_taken_for_the_lost_child(tmp_path, wiped):
    """svchost.exe starts a program of its own while a creation of the sample's is waiting for its child."""
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=USER_EXPLORER, wiped=wiped)
    trace.create(APPINFO, STAGE2, "C:\\Windows\\System32\\backgroundTaskHost.exe")
    works(trace, STAGE2, "ByTheGuest")
    trace.sets(USER_EXPLORER, "ByExplorer")
    results = trace.run(tmp_path, "sample.exe")
    assert written(results) == {"ByTheSample"}
    assert reported(results) == [CMD, HOST, WAITING, SAMPLE]


def test_a_handle_of_explorers_thread_does_not_make_explorer_the_samples(tmp_path):
    """The sample put handles of explorer.exe where procmon reads the new process's."""
    trace = LAUNCHES["command line"]()
    trace.create(SAMPLE, PAYLOAD, TEMP + "\\payload.exe", parent=SERVICES_PID)
    trace.records[-1].update(NewPid=USER_EXPLORER, NewTid=USER_EXPLORER + 4)
    trace.loads(USER_EXPLORER)
    trace.sets(USER_EXPLORER, "ByExplorer")
    results = trace.run(tmp_path, "sample.exe")
    assert written(results) == {"ByTheSample"} and USER_EXPLORER not in reported(results)
    assert [e["what"] for e in results["incomplete"]] == ["processes the sample created"]
