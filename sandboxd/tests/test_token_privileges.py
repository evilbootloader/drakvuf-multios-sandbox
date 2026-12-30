"""The privileges a program asks for are in the calls by name, in place of the address they were at."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import NR, Trace, argument, fresh_loader, matched  # noqa: F401 - a fixture

NR.setdefault("NtAdjustPrivilegesToken", 65)
ARGUMENTS = {"TokenHandle": "0x1a4", "DisableAllPrivileges": "0x0", "NewState": "0x5ffd30", "BufferLength": "0x10", "PreviousState": "0x0",
             "ReturnLength": "0x0"}
STAGE = "0x7ff6a0000000"      # what windows_records' calls come from lies in it


def adjusts(trace, state, api):
    """procmon/win.cpp adjust_privileges_token_cb, between the system call and the return of the function the program called."""
    trace.service("NtAdjustPrivilegesToken", ARGUMENTS,
                  ("procmon", {"ProcessHandle": 420, "NewState": state, "PrivilegeCount": None}))
    if api:
        trace.api(api, [f"{k}={v}" for k, v in ARGUMENTS.items()], ret="0x1")
    return trace


@pytest.mark.parametrize("sysret", [False, True])
@pytest.mark.parametrize("api", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"])
def test_the_names_take_the_place_of_the_address(tmp_path, api, sysret):
    trace = adjusts(Trace(direct=True, sysret=sysret), [{"SE_DEBUG_PRIVILEGE": "SE_PRIVILEGE_ENABLED"},
                                                        {"SE_INC_BASE_PRIORITY_PRIVILEGE": "SE_PRIVILEGE_REMOVED"}, {"0x63": "0x0"}], api)
    trace.run(tmp_path, signatures=False)
    named = "SeDebugPrivilege (SE_PRIVILEGE_ENABLED), SeIncreaseBasePriorityPrivilege (SE_PRIVILEGE_REMOVED), 0x63 (0x0)"
    assert argument(trace, api, "NewState") == [named]
    assert named in argument(trace, "NtAdjustPrivilegesToken", "NewState", kernel=True)


def shellcode(state):
    trace = Trace(direct=True)
    trace.api("VirtualAlloc", [f"lpAddress={STAGE}", "dwSize=0x10000", "flAllocationType=0x3000", "flProtect=0x40"], ret=STAGE)
    return adjusts(trace, state, "AdjustTokenPrivileges")


@pytest.mark.parametrize("privilege, found", [("SE_DEBUG_PRIVILEGE", True), ("SE_SHUTDOWN_PRIVILEGE", False)])
def test_the_signature_is_told_which_privilege(tmp_path, fresh_loader, privilege, found):  # noqa: F811
    results = matched(shellcode([{privilege: "SE_PRIVILEGE_ENABLED"}]).run(tmp_path))
    assert ("unbacked_privilege_escalation" in results) is found
