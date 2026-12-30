"""A service that is made to start on demand and changed later to start with Windows."""
from __future__ import annotations

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_sig_system_registry import loader  # noqa: F401 - a fixture

NO_CHANGE = 0xFFFFFFFF


def created(start, name="svc"):
    return called(0x20, 130, "CreateServiceW", ret=0x5A0, lpServiceName=name, dwServiceType=0x10, dwStartType=start, lpBinaryPathName="C:\\Users\\u\\x.exe")


def changed(start, ret=1, program=0):
    return called(0x22, 130, "ChangeServiceConfigW", ret=ret, hService=0x5A0, dwServiceType=NO_CHANGE, dwStartType=start, dwErrorControl=NO_CHANGE,
                  lpBinaryPathName=program)


def opened(name):
    return called(0x21, 130, "OpenServiceW", ret=0x5A0, lpServiceName=name, dwDesiredAccess=0xF01FF)


def autorun(tmp_path, *records):
    matches, results = signed(tmp_path, *records)
    assert not results["statistics"]["signature_failures"]
    return matches.get("persistence_autorun")


def test_a_service_of_the_sample_that_is_changed_to_start_with_windows(tmp_path):
    match = autorun(tmp_path, created(3), changed(2))
    assert {"service": "svc"} in match["data"]
    assert {"service_path": "C:\\Users\\u\\x.exe"} in match["data"]
    # Through a handle of its own
    assert autorun(tmp_path, created(3), opened("SVC"), changed(2))


def test_a_service_that_was_there_before(tmp_path):
    """An administrator's script does the same, and an attacker's: nobody can see from the call which it is."""
    assert {"service": "RemoteRegistry"} in autorun(tmp_path, opened("RemoteRegistry"), changed(2))["data"]
    data = autorun(tmp_path, opened("Fax"), changed(NO_CHANGE, program="C:\\Users\\u\\x.exe"))["data"]
    assert {"service": "Fax"} in data and {"service_path": "C:\\Users\\u\\x.exe"} in data


def test_control_a_change_that_starts_nothing_with_windows(tmp_path):
    assert not autorun(tmp_path, created(3))
    assert not autorun(tmp_path, created(3), changed(NO_CHANGE))
    assert not autorun(tmp_path, created(3), changed(2, ret=0))
    assert not autorun(tmp_path, opened("wuauserv"), changed(3)) and not autorun(tmp_path, opened("wuauserv"), changed(4))
