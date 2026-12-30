"""A sample that calls itself winword.exe is judged as any other: the exemptions are for the guest's own programs. And what the report says of a sleep
is what happened: nothing here cuts one short."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_evasion_patterns import HKLM, module_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_sig_evasion_text import Calls
from sandboxd.tests.windows_records import matched

OFFICE = "\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
CHECKS = {"antivm_generic_disk", "antivm_generic_system", "antivm_network_adapters", "uiautomationcore_load", "antisandbox_sleep", "mouse_movement_detect"}


def sleeps(trace, *milliseconds, ret="0x0"):
    for n in milliseconds:
        trace.api("NtDelayExecution", ["Alertable=0x0", f'DelayInterval=0x5ffd30:"-{n * 10000}"'], ret=ret, module="KernelBase.dll")
    return trace


def checks(image):
    """A program that asks for all that the exemptions are about."""
    trace = Calls(direct=True, image=image).create("\\??\\PhysicalDrive0").ioctl("0x2d1400")
    trace.value(HKLM + "SYSTEM\\CONTROLSET001\\CONTROL\\SYSTEMINFORMATION", "SystemManufacturer")
    trace.api("GetAdaptersAddresses", ["Family=0x0", "Flags=0x0", "Reserved=0x0", "AdapterAddresses=0x5ffd60", "SizePointer=0x3a98"], module="sample.exe")
    trace.api("LdrLoadDll", ["DllPath=0x1", "DllCharacteristics=0x0", 'FileName=0x5ffd30:"UIAutomationCore.dll"', "DllHandle=0x7ff80a000000"])
    for n in range(20):
        trace.api("GetCursorPos", ["lpPoint=0x5ffd30", f"x={hex(100 + n)}", "y=0xc8"], ret="0x1", module="sample.exe")
    return sleeps(trace, 600_000)


@pytest.mark.parametrize("image", ("\\Users\\u\\Desktop\\sample.exe", "\\Users\\u\\AppData\\Local\\Temp\\WINWORD.EXE", "\\ProgramData\\winword.exe"))
def test_a_sample_is_not_left_out_for_the_name_it_has(tmp_path, module_loader, image):  # noqa: F811
    assert CHECKS - set(matched(checks(image).run(tmp_path))) == set()


def test_control_the_guests_own_office_is_left_out(tmp_path, module_loader):  # noqa: F811
    assert CHECKS & set(matched(checks(OFFICE).run(tmp_path))) == set()


POWERSHELL = "\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


@pytest.mark.parametrize("image, reported", ((POWERSHELL, True), ("\\Windows\\System32\\dwm.exe", False)))
def test_a_script_that_waits_is_the_sample_that_waits(tmp_path, module_loader, image, reported):  # noqa: F811
    assert ("antisandbox_sleep" in matched(sleeps(Calls(direct=True, image=image), 600_000).run(tmp_path))) is reported


def note(trace, tmp_path):
    got = matched(trace.run(tmp_path)).get("antisandbox_sleep")
    return got and [d["note"] for d in got["data"] if "note" in d]


def test_a_sleep_that_was_slept_is_said_to_have_been(tmp_path, module_loader):  # noqa: F811
    assert note(sleeps(Calls(direct=True), 200_000, 100_000), tmp_path) == [
        "sample.exe tried to sleep 300.0 seconds, actually delayed analysis time by 300.0 seconds"]


def test_a_sleep_that_outlasts_the_recording_is_said_to_have(tmp_path, module_loader):  # noqa: F811
    assert note(sleeps(sleeps(Calls(direct=True), 10_000), 900_000, ret=None), tmp_path) == [
        "sample.exe tried to sleep 910.0 seconds, actually delayed analysis time by 10.0 seconds, and was asleep when the recording ended"]


def test_a_sleep_repeated_with_nothing_between_is_as_long_as_all_of_them(tmp_path, module_loader):  # noqa: F811
    """behaviour.py folds equal neighbours into one call with a count."""
    assert note(sleeps(Calls(direct=True), *[1000] * 300), tmp_path)


@pytest.mark.parametrize("milliseconds", ([2**63 / 10000], [1000] * 100, []))
def test_control_a_thread_that_is_done_or_a_program_that_waits_a_little_delays_nothing(tmp_path, module_loader, milliseconds):  # noqa: F811
    """Sleep(INFINITE) is an interval of -2**63: a service's first thread, or one that others work beside."""
    trace = Calls(direct=True)
    for n in milliseconds:
        trace.api("NtDelayExecution", ["Alertable=0x0", f'DelayInterval=0x5ffd30:"{-2**63 if n > 10**14 else -n * 10000}"'], ret=None if n > 10**14 else "0x0")
    assert note(trace, tmp_path) is None
