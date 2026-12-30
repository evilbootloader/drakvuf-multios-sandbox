"""A batch file that a launch command names runs in the launch's own shell, and is the sample there.

`cmd.exe /c PING.EXE ... & run.bat` with the archive's run.bat: cmd.exe reads it and does what it says in itself. The shell was the
launch and not the sample unless the submitted file was a .bat, so the registry values and files of the script were in no summary
and no signature, and nothing said so (until 2026-12-29). The trace has it: the shell opens the script to read it.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_trace import CMD, DESKTOP, HOST, TEMP, WAITING, Trace, launchers, written

SCRIPT = DESKTOP + "\\x\\run.bat"


def opens(trace, path, access="FILE_READ_ATTRIBUTES | SYNCHRONIZE | GENERIC_READ", status="0x0", by=CMD):
    trace.add("filetracer", by, "NtCreateFile", FileName="\\??\\" + path, FileHandle="0x90", ObjectAttributes="OBJ_CASE_INSENSITIVE",
              IoStatusBlock=1, DesiredAccess=access, Status=status)


@pytest.mark.parametrize("script", (SCRIPT, DESKTOP + "\\x\\RUN.CMD", DESKTOP + "\\x\\Run.Bat"))
def test_what_the_script_does_in_the_shell_is_the_samples(tmp_path, script):
    trace = Trace().waits()
    opens(trace, script)
    trace.sets(CMD, "ByTheScript")
    trace.create(CMD, 7500, TEMP + "\\payload.exe")
    trace.sets(7500, "ByItsProgram")
    results = trace.run(tmp_path, "archive.zip")
    assert launchers(results) == sorted((HOST, WAITING))
    assert {"ByTheScript", "ByItsProgram"} <= written(results) and "ByTheWait" not in written(results)


@pytest.mark.parametrize("path, access, status, by", (
    (SCRIPT, "SYNCHRONIZE | DELETE", "0x0", CMD), (SCRIPT, "GENERIC_READ", "0xc0000034", CMD),
    (DESKTOP + "\\x\\notes.txt", "GENERIC_READ", "0x0", CMD), (SCRIPT, "GENERIC_READ", "0x0", WAITING)),
    ids=("deleted", "not-there", "another-file", "another-process"))
def test_a_command_of_the_shells_own_leaves_it_the_launch(tmp_path, path, access, status, by):
    """What cmd.exe does with its own copy or del for a command is in the call log and not scored (analysis-pipeline.md)."""
    trace = Trace().waits()
    opens(trace, path, access, status, by)
    trace.sets(CMD, "ByTheCommand")
    results = trace.run(tmp_path, "archive.zip")
    assert launchers(results) == sorted((CMD, HOST, WAITING)) and written(results) == set()
