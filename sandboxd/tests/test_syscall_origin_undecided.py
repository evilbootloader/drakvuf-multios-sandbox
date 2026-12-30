"""A syscall whose code's file the engine could not name is told apart from one that Windows' own stub made.

The name of a sample's image is the sample's choice, and one the engine cannot convert (half a surrogate pair) comes as
`FromModule` null: nothing is found against the call, which read as if there was nothing (until 2026-12-29).
"""
from __future__ import annotations

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.syscall_origin import classify, undecided
from sandboxd.tests.test_syscall_origin import IN_SAMPLE, ORDINARY, SAMPLE, syscall

NOT_NAMED = {**ORDINARY, "Caller": IN_SAMPLE, "FromModule": None}


@pytest.mark.parametrize("fields, linux", (
    (NOT_NAMED, False), ({k: v for k, v in NOT_NAMED.items() if k != "FromModule"}, False),
    (dict(Caller="0x401234", FromModule=None, Type="x64"), True)), ids=("null", "left-out", "linux"))
def test_a_call_from_a_file_without_a_name_is_undecided(fields, linux):
    rec = syscall(**fields)
    assert classify(rec, linux) is None and undecided(rec, linux)


@pytest.mark.parametrize("fields, linux", (
    (ORDINARY, False), ({**ORDINARY, "FromParentModule": None}, False), ({**NOT_NAMED, "PreviousMode": "Kernel"}, False), ({}, False),
    ({**NOT_NAMED, "ParentCallTarget": IN_SAMPLE, "ParentCallTargetModule": SAMPLE}, False), ({**ORDINARY, "FromModule": ""}, False),
    (dict(Caller="0x7f0000001234", FromModule="[vdso]", Type="x64"), True)),
    ids=("the-stub", "only-its-caller-not-named", "a-drivers", "no-frames", "told-by-something-else", "no-file", "linux"))
def test_one_that_was_judged_is_not(fields, linux):
    assert not undecided(syscall(**fields), linux)


@pytest.mark.parametrize("pid, counts", ((130, [3]), (50, []), (100, [])), ids=("the-samples", "explorers", "the-launch"))
def test_the_report_says_how_many_of_the_samples_could_not_be_judged(tmp_path, pid, counts):
    """And once, though the calls of a process are read for the summary, for the signatures and for capa."""
    from sandboxd.tests.test_cape_noise import launched, rec, run

    def called(uid, who, fields):
        return rec("syscall", uid, who, method="NtAllocateVirtualMemory", Syscall=24, PreviousMode="User", **fields)

    results = run(tmp_path, *launched(*(called(0x20 + n, pid, NOT_NAMED) for n in range(3)), called(0x30, 130, ORDINARY)))
    assert [e["count"] for e in results.get("incomplete", []) if e["what"] == "where some system calls were made from"] == counts
