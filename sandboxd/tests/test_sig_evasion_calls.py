"""A signature listens to each of the calls that do the same, by the names they have in a trace, and to what the kernel saw where the call itself does
not come back."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_evasion_patterns import Asks, module_loader  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import matched

SCM, SERVICE = "0x29cbb3b0100", "0x29cbb3b0570"


class Calls(Asks):
    def module(self, name, api="LdrGetDllHandle"):
        """GetModuleHandle ends in LdrGetDllHandle with the same name, in every call of the recorded programs that gave a name."""
        self.api(api, ["DllPath=0x1", "DllCharacteristics=0x0", f'FileName=0x5ffd30:"{name}"', "DllHandle=0x0"], ret="0xc0000135", module="KernelBase.dll")
        return self

    def address(self, name, ret="0x0", apis=("LdrGetProcedureAddressForCaller", "GetProcAddress")):
        """GetProcAddress as the traces have it: ntdll's call within it returns first, an NTSTATUS."""
        status = "0xc0000139" if ret == "0x0" else "0x0"
        for api in apis:
            if api == "GetProcAddress":
                self.api(api, ["hModule=0x7ff814c50000", f'lpProcName=0x5ffd30:"{name}"'], ret=ret, module="sample.exe")
            else:
                self.api(api, ["DllHandle=0x7ff814c50000", f'ProcedureName=0x5ffd30:"{name}"', "ProcedureNumber=0x0", f"ProcedureAddress={ret}"], ret=status,
                         module="KernelBase.dll")
        return self

    def service_opened(self, name):
        return self.api("OpenServiceW", [f"hSCManager={SCM}", f'lpServiceName=0x5ffd30:"{name}"', "dwDesiredAccess=0x20"], ret=SERVICE, module="sample.exe")

    def service_told(self, api, code):
        rest = ["lpServiceStatus=0x5ffd60"] if api == "ControlService" else ["dwInfoLevel=0x1", "pControlParams=0x5ffd60"]
        return self.api(api, [f"hService={SERVICE}", f"dwControl={code}", *rest], ret="0x1", module="sample.exe")

    def process_asked(self, information_class):
        return self.api("NtQueryInformationProcess", ["ProcessHandle=0xffffffffffffffff", f"ProcessInformationClass={information_class}",
                                                      "ProcessInformation=0x5ffd60", "ProcessInformationLength=0x8", "ReturnLength=0x0"], module="sample.exe")


def found(trace, tmp_path):
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


@pytest.mark.parametrize("name, library", (("antiav_ahnlab_libs", "AhnTrust.dll"), ("antiav_ahnlab_libs", "AhnI18N2.dll"), ("antiav_ahnlab_libs", "AhnACtrl.dll"),
                                           ("antiav_ahnlab_libs", "AhnI2.dll"), ("antiav_360_libs", "360Tray.dll"), ("antivm_vbox_libs", "VBoxHook.dll"),
                                           ("antivm_vbox_libs", "vboxhook"), ("antivm_vbox_libs", "C:\\\\Windows\\\\System32\\\\VBoxMRXNP.dll"),
                                           ("antivm_vmware_libs", "vmGuestLib.dll"), ("antisandbox_sboxie_libs", "SbieDll.dll")))
def test_a_library_that_is_only_asked_for_is_found_however_it_is_written(tmp_path, module_loader, name, library):  # noqa: F811
    assert name in found(Calls(direct=True).module(library), tmp_path)


def test_a_library_that_is_loaded_still_is(tmp_path, module_loader):  # noqa: F811
    assert {"antivm_vbox_libs", "antivm_vmware_libs"} <= set(found(Calls(direct=True).module("VBoxOGL.dll", "LdrLoadDll").module("vmGuestLib", "LdrLoadDll"), tmp_path))


def test_control_the_libraries_every_program_asks_for(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True)
    for library in ("ntdll.dll", "api-ms-win-core-synch-l1-2-0.dll", "mscoree.dll", "C:\\\\Windows\\\\system32\\\\IMM32.DLL", "LPK"):
        trace.module(library)
    assert not [name for name in found(trace, tmp_path) if name.endswith("_libs")]


@pytest.mark.parametrize("apis", (("LdrGetProcedureAddressForCaller", "GetProcAddress"), ("GetProcAddress",), ("LdrGetProcedureAddress",),
                                  ("LdrGetProcedureAddressForCaller",)))
def test_wine_is_looked_for_with_getprocaddress(tmp_path, module_loader, apis):  # noqa: F811
    assert found(Calls(direct=True).address("wine_get_version", apis=apis), tmp_path)["antiemu_wine_func"]["severity"] == 1


def test_control_another_function_or_one_that_is_there_is_no_look_for_wine(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True).address("RtlGetVersion", ret="0x7ff814cd11e0").address("SetThreadDescription").address("wine_get_version", ret="0x7ff814cd11e0")
    assert "antiemu_wine_func" not in found(trace, tmp_path)


@pytest.mark.parametrize("information_class", ("0x7", "0x1e", "0x1f"))
def test_each_class_that_tells_of_a_debugger_is_a_look_for_one(tmp_path, module_loader, information_class):  # noqa: F811
    assert "antidebug_checkremotedebuggerpresent" in found(Calls(direct=True).process_asked(information_class), tmp_path)


def test_control_the_classes_the_recorded_programs_ask_for(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True)
    for information_class in (52, 0, 12, 36, 37, 23, 26, 3, 43, 1, 86, 60, 24, 19):
        trace.process_asked(hex(information_class))
    assert "antidebug_checkremotedebuggerpresent" not in found(trace, tmp_path)


def test_a_vectored_exception_handler_has_the_name_of_ntdlls_function(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True).api("RtlAddVectoredExceptionHandler", ["First=0x1", "Handler=0x7ff6a0002000"], ret="0x29cbb3b0570", module="sample.exe")
    assert found(trace, tmp_path)["antidebug_addvectoredexceptionhandler"]["severity"] == 1


@pytest.mark.parametrize("api", ("ControlService", "ControlServiceExW", "ControlServiceExA"))
def test_a_service_is_stopped_by_the_other_function_too(tmp_path, module_loader, api):  # noqa: F811
    assert {"service": "WinDefend"} in found(Calls(direct=True).service_opened("WinDefend").service_told(api, "0x1"), tmp_path)["antiav_servicestop"]["data"]


def test_control_a_service_asked_how_it_is_is_not_stopped(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True).service_opened("Schedule").service_told("ControlServiceExW", "0x4").service_told("ControlService", "0x80")
    assert "antiav_servicestop" not in found(trace, tmp_path)


RESTARTS = {"antisandbox_restart", "antisandbox_restart_syscall"}
SHUTDOWN = {"InitiateShutdown": "dwGracePeriod=0x0 dwShutdownFlags=0x4 dwReason=0x0", "InitiateSystemShutdown": "dwTimeout=0x0 bForceAppsClosed=0x1 bRebootAfterShutdown=0x1",
            "InitiateSystemShutdownEx": "dwTimeout=0x0 bForceAppsClosed=0x1 bRebootAfterShutdown=0x1 dwReason=0x0"}


@pytest.mark.parametrize("api", [name + form for name in SHUTDOWN for form in "AW"])
def test_a_restart_of_the_guest_is_one_with_an_ansi_text_too(tmp_path, module_loader, api):  # noqa: F811
    trace = Calls(direct=True).api(api, ["lpMachineName=0x0", 'lpMessage=0x5ffd30:"bye"', *SHUTDOWN[api[:-1]].split()], ret="0x1", module="sample.exe")
    assert RESTARTS & set(found(trace, tmp_path)) == {"antisandbox_restart"}


SERVICES = {"NtShutdownSystem": {"Action": "0x1"}, "NtSetSystemPowerState": {"SystemAction": "0x4", "MinSystemState": "0x4", "Flags": "0xc0000004"},
            "NtRaiseHardError": {"ErrorStatus": "0xc0000420", "NumberOfParameters": "0x0", "UnicodeStringParameterMask": "0x0", "Parameters": "0x0",
                                 "ValidResponseOptions": "0x6", "Response": "0x5ffd60"}}


@pytest.mark.parametrize("through_ntdll", (False, True))
@pytest.mark.parametrize("service", SERVICES)
def test_a_system_call_that_takes_the_guest_down_is_one_restart(tmp_path, module_loader, service, through_ntdll):  # noqa: F811
    """The kernel's record is made at the call's entry. ntdll's function has one from apimon beside it, without a return value (2026-12-29), and
    the two are the same act."""
    trace = Calls(direct=True).service(service, SERVICES[service])
    if through_ntdll:
        trace.api(service, [f"{k}={v}" for k, v in SERVICES[service].items()], ret=None, module="sample.exe")
    assert RESTARTS & set(found(trace, tmp_path)) == {"antisandbox_restart_syscall"}


def test_control_an_error_box_is_no_restart(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True)
    for options in ("0x0", "0x1", "0x2", "0x5"):
        trace.service("NtRaiseHardError", {**SERVICES["NtRaiseHardError"], "ValidResponseOptions": options})
    assert not RESTARTS & set(found(trace, tmp_path))
