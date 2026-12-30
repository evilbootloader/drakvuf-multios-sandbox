"""How often a program did something is counted for what it is: equal calls folded into one, looks with a sleep between them, a list read to its end."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_evasion_patterns import Asks, module_loader  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import matched


class Polls(Asks):
    def sleeps(self, milliseconds=100):
        return self.api("NtDelayExecution", ["Alertable=0x0", f'DelayInterval=0x5ffd30:"-{milliseconds * 10000}"'])

    def foreground(self, window="0x10a2c"):
        return self.api("GetForegroundWindow", [], ret=window, module="sample.exe")

    def parameter(self, action, ret="0x1"):
        return self.api("SystemParametersInfoW", [f"uiAction={action}", "uiParam=0x0", "pvParam=0x5ffd60", "fWinIni=0x0"], ret=ret, module="sample.exe")

    def directory(self, name, handle="0x44", ret="0x0"):
        """apimon's record of w-d3: the handle that was given out, and the name as an argument of its own."""
        return self.api("NtOpenDirectoryObject", [f"DirectoryHandle={handle}", "DesiredAccess=0x3", "ObjectAttributes=0x6c9b19edb0", f"ObjectName={name}"], ret=ret,
                        module="sample.exe")

    def entries(self, context, handle="0x44", ret="0x0", single="0x1"):
        """`Context` is printed as what it points to: the entry the next call starts from."""
        return self.api("NtQueryDirectoryObject", [f"DirectoryHandle={handle}", "Buffer=0x5ffd60", "Length=0x800", f"ReturnSingleEntry={single}",
                                                   f"RestartScan={hex(int(not context))}", f"Context=0x5ffd30:{hex(context)}", "ReturnLength=0x5ffd38"], ret=ret,
                        module="sample.exe")


def found(trace, tmp_path):
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


@pytest.mark.parametrize("looks, waits", ((120, True), (20, False)))
def test_a_loop_that_sleeps_until_another_window_is_in_front(tmp_path, module_loader, looks, waits):  # noqa: F811
    trace = Polls(direct=True)
    for _ in range(looks):
        trace.foreground().sleeps()
    assert ("antisandbox_foregroundwindows" in found(trace, tmp_path)) is waits


def test_control_a_program_with_windows_asks_and_then_sleeps(tmp_path, module_loader):  # noqa: F811
    trace = Polls(direct=True)
    for n in range(150):
        trace.foreground(hex(0x10000 + n))
    for n in range(150):
        trace.sleeps(10 + n)
    assert "antisandbox_foregroundwindows" not in found(trace, tmp_path)


@pytest.mark.parametrize("action, times, polls", (("0x72", 40, True), ("0x70", 40, True), ("0x1026", 40, True), ("0x72", 5, False), ("0x30", 40, False)))
def test_a_question_about_the_user_asked_again_and_again(tmp_path, module_loader, action, times, polls):  # noqa: F811
    """With nothing between them the calls are one with a count (behaviour.py)."""
    trace = Polls(direct=True)
    for _ in range(times):
        trace.parameter(action)
    got = found(trace, tmp_path).get("antisandbox_system_parameters_info")
    assert ([d["call_count"] for d in got["data"] if "call_count" in d] == [times]) if polls else got is None


@pytest.mark.parametrize("times, waits", ((30, True), (5, False)))
def test_a_mouse_that_is_looked_at_until_it_moves(tmp_path, module_loader, times, waits):  # noqa: F811
    trace = Polls(direct=True)
    for _ in range(times):
        trace.api("GetCursorPos", ["lpPoint=0x5ffd30", "x=0x64", "y=0xc8"], ret="0x1", module="sample.exe")
    assert ("mouse_movement_detect" in found(trace, tmp_path)) is waits


@pytest.mark.parametrize("name, severity", (("\\Device", 2), ("\\Driver", 2), ("\\GLOBAL??", 1)))
@pytest.mark.parametrize("calls, end", ((60, True), (60, False), (1, True)))
def test_a_list_of_the_machines_objects(tmp_path, module_loader, name, severity, calls, end):  # noqa: F811
    """One by one, to the end or until it has seen enough, or all of them in one large buffer."""
    trace = Polls(direct=True).directory("\\KnownDlls", handle="0x40").directory(name)
    for n in range(calls):
        trace.entries(n, single=hex(int(calls > 1)))
    if end:
        trace.entries(calls, ret="0x8000001a")
    got = found(trace, tmp_path)["antivm_directory_objects"]
    assert got["severity"] == severity and {"Object": name} in got["data"]


def test_control_a_directory_that_is_only_opened_is_no_list(tmp_path, module_loader):  # noqa: F811
    trace = Polls(direct=True).directory("\\KnownDlls").directory("\\Device", ret="0xc0000022").directory("\\Sessions\\1\\BaseNamedObjects", handle="0x64")
    trace.entries(0, handle="0x64").entries(0, handle="0x999", ret="0x8000001a")
    assert "antivm_directory_objects" not in found(trace, tmp_path)
