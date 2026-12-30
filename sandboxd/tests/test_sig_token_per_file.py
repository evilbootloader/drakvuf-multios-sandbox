"""per_file_acl_token_check: a program that asks for its token's user and groups at each file it opens, which is what an access check of its own is
made with. How often a token is asked for says nothing: programs without any such check do it some hundred to some thousand times a run."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import Trace, fresh_loader, matched  # noqa: F401 - a fixture

USER, GROUPS, ELEVATION = "0x1", "0x2", "0x14"


def asks(trace, *classes, ret="0x0"):
    for cls in classes:
        trace.service("NtQueryInformationToken", {"TokenHandle": "0x2c4", "TokenInformationClass": cls, "TokenInformation": "0x910a87e250",
                                                  "TokenInformationLength": "0x100", "ReturnLength": "0x910a87e254"}, ret=ret)


def found(tmp_path, *steps, files=120, direct=True):
    """`steps` for each of `files`, None the opening of it."""
    trace = Trace(direct=direct)
    for n in range(files):
        for step in steps:
            if step is None:
                trace.create(f"\\??\\C:\\Users\\u\\Documents\\{n}.docx")
            else:
                asks(trace, *step)
    return "per_file_acl_token_check" in matched(trace.run(tmp_path))


@pytest.mark.parametrize("steps", [(None, (USER, GROUPS)), ((USER, GROUPS), None), (None, (USER, USER, ELEVATION, GROUPS, GROUPS))])
def test_a_check_at_each_file(tmp_path, steps):
    assert found(tmp_path, *steps)


@pytest.mark.parametrize("steps, files", [
    ((None, (USER, GROUPS)), 90), ((None, (USER,)), 300), ((None, (GROUPS, ELEVATION)), 300), ((None, ("0x5", "0x6")), 300), ((None,), 300)])
def test_control_other_questions_or_too_few_files(tmp_path, steps, files):
    assert not found(tmp_path, *steps, files=files)


def test_control_many_questions_and_few_files(tmp_path):
    """explorer.exe: 3,847 questions, 93 files, both asked after 2 of them (w-word, 2026-12-30)."""
    trace = Trace(direct=True)
    for n in range(5):
        trace.create(f"\\??\\C:\\Users\\u\\{n}.txt")
        for _ in range(100):
            asks(trace, USER, GROUPS)
    assert "per_file_acl_token_check" not in matched(trace.run(tmp_path))


def test_control_a_question_that_was_refused(tmp_path):
    trace = Trace(direct=True, sysret=True)
    for n in range(120):
        trace.create(f"\\??\\C:\\Users\\u\\{n}.txt")
        asks(trace, USER, GROUPS, ret="0xc0000008")
    assert "per_file_acl_token_check" not in matched(trace.run(tmp_path))
