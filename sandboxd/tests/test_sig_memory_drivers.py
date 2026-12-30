"""A driver is a driver by the type of its service, not by the name of its file, and one that was loaded is said."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed

NAME = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\drv"
PRIVILEGE_NOT_HELD = 0xC0000061


def service(kind, path, api="CreateServiceW"):
    return called(0x20, 130, api, ret=0x5A0, lpServiceName="drv", dwServiceType=kind, dwStartType=3, lpBinaryPathName=path)


@pytest.mark.parametrize("kind, path, api", [(1, "C:\\x\\drv.dat", "CreateServiceW"), (2, "C:\\x\\drv.sys", "CreateServiceA"),
                                             (2, "\\??\\C:\\x\\drv", "CreateServiceW"), (1, "C:\\x\\drv.sys", "CreateServiceW")])
def test_the_service_of_a_driver_whatever_its_file_is_called(tmp_path, kind, path, api):
    found = signed(tmp_path, service(kind, path, api))[0]
    assert found["install_kernel_driver_service"]["call_marks"] == 1


@pytest.mark.parametrize("kind", [0x10, 0x20, 0x110])
def test_control_the_service_an_installer_makes(tmp_path, kind):
    """SERVICE_WIN32_OWN_PROCESS, _SHARE_PROCESS, and one that may show a window."""
    assert "install_kernel_driver_service" not in signed(tmp_path, service(kind, "C:\\Program Files\\App\\svc.exe"))[0]


def test_a_driver_loaded_and_one_refused(tmp_path):
    loads = [called(0x20, 130, "NtLoadDriver", ret=ret, DriverServiceName=NAME) for ret in (0, PRIVILEGE_NOT_HELD)]
    found = signed(tmp_path, loads[0])[0]
    assert {"driver_service_name": NAME} in found["driver_load"]["data"]
    assert "driver_load" not in signed(tmp_path, loads[1])[0]
