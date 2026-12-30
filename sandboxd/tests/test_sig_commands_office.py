"""The signatures on Office: it is where the guest has it, and what it starts and writes is compared as a report has it."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import CMD, DESKTOP, SAMPLE, WORD, Trace, api, creates, matched, report
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SYSTEM = "C:\\Windows\\System32\\"
ROOT = "C:\\Program Files\\Microsoft Office\\root\\"
DOCUMENT = b"PK\x03\x04" + bytes(60)


def opened(*children):
    """Word with a document, started by the shell of the launch, and the programs that it starts in turn: (image, command)."""
    trace = Trace().waits()
    trace.create(CMD, SAMPLE, WORD, f'"{WORD}" /n "{DESKTOP}\\a.docx"')
    trace.loads(SAMPLE)
    by = SAMPLE
    for n, (image, line) in enumerate(children):
        creates(trace, by, line, image)
        trace.create(by, 7500 + 8 * n, image, line)
        trace.loads(7500 + 8 * n)
        by = 7500 + 8 * n
    return trace


def found(trace, tmp_path):
    return matched(report(trace, tmp_path, "a.docx", DOCUMENT))


def test_a_document_that_starts_a_shell_and_a_script(tmp_path):
    seen = found(opened((SYSTEM + "cmd.exe", "CMD /c powershell"), (SYSTEM + "WindowsPowerShell\\v1.0\\powershell.exe", "PowerShell -nop")), tmp_path)
    assert "office_suspicious_processes" in seen
    assert SYSTEM.lower() + "cmd.exe" in [entry["office_martian"] for entry in seen["office_martian_children"]["data"]]


def test_the_equation_editor_is_none_of_offices_own_programs(tmp_path):
    editor = ROOT + "VFS\\ProgramFilesCommonX86\\Microsoft Shared\\EQUATION\\EQNEDT32.EXE"
    assert "office_martian_children" in found(opened((editor, f'"{editor}" -Embedding')), tmp_path)


def test_control_what_office_starts_by_itself(tmp_path):
    """Its helpers, and the printing of a 32-bit program."""
    for image in (ROOT + "Office16\\ai.exe", ROOT + "Office16\\SDXHelper.exe", "C:\\Windows\\splwow64.exe"):
        assert not {"office_martian_children", "office_suspicious_processes"} & set(found(opened((image, f'"{image}"')), tmp_path)), image
