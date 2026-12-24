"""Only the processes sandboxd's own Windows launch starts are the launcher, whatever a sample is called.

The launch is guests._windows_launch: the injected cmd.exe, the console host Windows gives it, one PING wait and, for a
sample without a command line that is no .bat/.cmd/.ps1, one explorer.exe asked to open the staged file."""
from __future__ import annotations

import pytest

from sandboxd import guests
from sandboxd.guests import PATHS, TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import launch
from sandboxd.tests.windows_trace import (
    CMD, DESKTOP, EXPLORER, HANDOFF, HOST, PING, SAMPLE, TEMP, USER_EXPLORER, WAIT, WAITING, Trace, launchers, written,
)

CHILD = 7500


# --- controls: pass on HEAD -------------------------------------------------------------------------------------------

def test_control_the_fixture_is_the_launch_guests_makes():
    paths = PATHS[TargetOs.WINDOWS]
    sample = DESKTOP + "\\sample.exe"
    assert guests._windows_launch(paths, sample, "x")[3] == f'/c {PING} {WAIT} >nul & "{sample}" x'
    assert guests._windows_launch(paths, sample)[3] == f'/c {PING} {WAIT} >nul & {EXPLORER} "{sample}"'
    assert guests._windows_launch(paths, DESKTOP + "\\run.bat")[3].endswith(f'& "{DESKTOP}\\run.bat"')


def test_control_an_ordinary_sample_with_arguments(tmp_path):
    results = Trace().launched(DESKTOP + "\\sample.exe", "x").run(tmp_path, "sample.exe")
    assert launchers(results) == [CMD, HOST, WAITING]
    assert written(results) == {"ByTheSample"}


def test_control_an_ordinary_sample_handed_to_the_shell(tmp_path):
    results = Trace().handed_off(DESKTOP + "\\sample.exe").run(tmp_path, "sample.exe")
    assert launchers(results) == [CMD, HOST, WAITING, HANDOFF]
    assert written(results) == {"ByTheSample"}


@pytest.mark.parametrize("name", ["conhost.exe", "explorer.exe", "PING.EXE"])
def test_control_a_sample_with_a_launchers_name_handed_to_the_shell(tmp_path, name):
    results = Trace().handed_off(f"{DESKTOP}\\{name}").run(tmp_path, name)
    assert launchers(results) == [CMD, HOST, WAITING, HANDOFF]
    assert written(results) == {"ByTheSample"}


def script(tmp_path, image, command_line, runs=None, name="run.bat"):
    """run.bat, which cmd.exe runs in itself, starting one program."""
    trace = Trace().waits()
    trace.create(CMD, CHILD, image, command_line, runs=runs)
    trace.loads(CHILD)
    trace.sets(CHILD, "ByThePayload")
    return trace.run(tmp_path, name)


def test_control_a_script_starting_an_ordinary_program(tmp_path):
    results = script(tmp_path, TEMP + "\\payload.exe", f"{TEMP}\\payload.exe -o pool")
    assert launchers(results) == [HOST, WAITING]
    assert written(results) == {"ByTheShell", "ByThePayload"}


# --- the flaw  -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, arguments", [
    (DESKTOP + "\\conhost.exe", "x"),
    (TEMP + "\\CONHOST.EXE", "--pool a.b:3333"),
    (DESKTOP + "\\explorer.exe", "x"),
    (DESKTOP + "\\PING.EXE", WAIT),
])
def test_a_sample_with_a_launchers_name_is_the_sample(tmp_path, path, arguments):
    results = Trace().launched(path, arguments).run(tmp_path, path.rsplit("\\", 1)[1])
    assert launchers(results) == [CMD, HOST, WAITING]
    assert written(results) == {"ByTheSample"}


@pytest.mark.parametrize("name", ["run.bat", "run.cmd"])
@pytest.mark.parametrize("image, arguments", [
    (TEMP + "\\conhost.exe", "-o pool"),
    (TEMP + "\\ping.exe", WAIT),
    (TEMP + "\\explorer.exe", "C:\\x.dat"),
])
def test_a_scripts_payload_with_a_launchers_name_is_the_samples(tmp_path, name, image, arguments):
    results = script(tmp_path, image, f"{image} {arguments}", name=name)
    assert launchers(results) == [HOST, WAITING]
    assert "ByThePayload" in written(results)


# --- more of the same: Windows' own programs, started by the script. The whole path does not tell these from the launch --------

@pytest.mark.parametrize("image, arguments", [
    ("C:\\Windows\\System32\\conhost.exe", f"{TEMP}\\payload.exe"),         # runs what it is given (a known proxy)
    ("C:\\Windows\\System32\\PING.EXE", WAIT),                              # the script's own wait, the same words
    (EXPLORER, f"{TEMP}\\payload.exe"),                                     # a .bat is never handed to the shell
])
def test_windows_own_program_started_by_the_script(tmp_path, image, arguments):
    results = script(tmp_path, image, f"{image} {arguments}")
    assert launchers(results) == [HOST, WAITING]
    assert "ByThePayload" in written(results)


def test_what_the_misnamed_sample_injects_into_is_followed(tmp_path):
    trace = Trace().launched(DESKTOP + "\\conhost.exe", "x")
    trace.add("procmon", SAMPLE, "NtOpenProcess", ProcessHandle="0x1c4", DesiredAccess="0x1fffff", ObjectAttributes="0x0",
              ClientID=USER_EXPLORER, ClientName="x", Bitness=64)
    trace.add("syscall", SAMPLE, "NtCreateThreadEx", Module="nt", Syscall=194, PreviousMode="User", ThreadHandle="0x5ff8a0",
              ProcessHandle="0x1c4", StartRoutine="0x1000")
    trace.add("sysret", SAMPLE, "NtCreateThreadEx", Module="nt", Syscall=194, Ret="0x0", Info="STATUS_SUCCESS")
    trace.sets(USER_EXPLORER, "ByTheSampleInExplorer")
    results = trace.run(tmp_path, "conhost.exe")
    assert [(f["pid"], f["target_pid"]) for f in results["trace_split"]["followed"]] == [(SAMPLE, USER_EXPLORER)]
    assert "ByTheSampleInExplorer" in written(results)


def test_the_hand_off_is_the_program_the_launch_names():
    assert launch.HANDOFF_IMAGE == guests._EXPLORER


def test_the_console_host_procmon_only_listed_is_the_launchs(tmp_path):
    """In the recorded traces it runs before procmon arms: a name and a parent, and no command line."""
    trace = Trace()
    trace.running(HOST, CMD, "C:\\Windows\\System32\\conhost.exe")
    trace.create(CMD, WAITING, PING, f"{PING}  {WAIT}  ")
    trace.loads(HOST)
    trace.loads(WAITING)
    trace.create(CMD, SAMPLE, DESKTOP + "\\sample.exe", f'"{DESKTOP}\\sample.exe" x')
    trace.sets(SAMPLE, "ByTheSample")
    results = trace.run(tmp_path, "sample.exe")
    assert launchers(results) == [CMD, HOST, WAITING]
    assert written(results) == {"ByTheSample"}
