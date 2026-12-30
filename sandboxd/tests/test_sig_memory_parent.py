"""A child that is given another parent, by the attribute of CreateProcess that no call shows."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_cape_noise import created
from sandboxd.tests.test_cape_split import rec
from sandboxd.tests.test_sig_memory_comparisons import by, matches
from sandboxd.tests.test_sig_memory_creation import CHILD, TOOL, child


@pytest.mark.parametrize("parent, does", [(130, False), (50, True)])
def test_a_child_given_another_parent(tmp_path, parent, does):
    works = rec("procmon", 0x30, CHILD, ppid=parent, method="NtOpenProcess", ProcessHandle="0x10", ClientID=CHILD)
    records = [*child(0x20), created(0x28, 130, CHILD, TOOL, TOOL), *by(TOOL, works)]
    assert matches(tmp_path, "stealth_childproc", *records) is does
