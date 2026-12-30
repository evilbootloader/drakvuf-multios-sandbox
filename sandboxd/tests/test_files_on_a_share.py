"""A file on another computer is a file of the summary when it is opened, not only when it is read or written; a pipe there is none."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import DELETE, PLAIN, Trace, fresh_loader, matched, summary  # noqa: F401 - a fixture

POLICY = "\\\\corp.example\\SYSVOL\\corp.example\\Policies\\x\\Groups.xml"
READ = ("FILE_READ_DATA | SYNCHRONIZE", "0x100001")
UNC = "\\??\\UNC\\"


def opened(tmp_path, name, access=READ):
    return Trace(direct=True).open(name, access=access, options=PLAIN).run(tmp_path, signatures=False)


@pytest.mark.parametrize("name", (UNC + "corp.example\\SYSVOL\\a.xml", "\\Device\\Mup\\10.0.0.5\\share\\a.xml", UNC + "HOST\\C$\\Users\\u\\a.xml"))
def test_a_file_there_is_listed(tmp_path, name):
    assert "a.xml" in str(summary(opened(tmp_path, name))["read_files"])


@pytest.mark.parametrize("name", (UNC + "HOST\\pipe\\svcctl", UNC + "HOST\\IPC$\\x", UNC + "HOST\\mailslot\\x", UNC + "HOST\\share", "\\??\\pipe\\x"))
def test_control_what_is_no_file(tmp_path, name):
    lists = summary(opened(tmp_path, name))
    assert not lists["read_files"] and not lists["files"], lists


def test_a_policy_with_passwords_that_is_only_opened(tmp_path, fresh_loader):  # noqa: F811
    trace = Trace(direct=True).open(UNC + POLICY.lstrip("\\"), access=READ, options=PLAIN)
    assert "accesses_sysvol" in matched(trace.run(tmp_path))
