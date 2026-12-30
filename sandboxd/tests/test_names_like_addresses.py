"""A name that looks like an address is a name where the engine read a text, and an address where it did not."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import NR, Trace, summary

NR.setdefault("NtCreateMutant", 179)
SERVICES = "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\"
NTDLL = "0x7ffb10000000"


def named(name):
    """The same name for a mutex, by its API and by the system call, a service made and started, another made by its key, and a function."""
    trace = Trace(direct=True)
    trace.api("DllLoadNotification", ["NotificationReason=load", "DllName=0x1:\"C:\\\\Windows\\\\x.dll\"", f"DllBase={NTDLL}"], module="ntdll.dll")
    trace.api("CreateMutexW", ["lpMutexAttributes=0x0", "bInitialOwner=0x1", f"lpName={name}"], ret="0x1f0")
    trace.api("CreateServiceW", ["hSCManager=0x1", f"lpServiceName={name}", f"lpDisplayName={name}"], ret="0x5a0")
    trace.api("StartServiceW", ["hService=0x5a0", "dwNumServiceArgs=0x0", "lpServiceArgVectors=0x0"], ret="0x1")
    trace.api("GetProcAddress", [f"hModule={NTDLL}", f"lpProcName={name}"], ret="0x7ffb10001000")
    return trace


@pytest.mark.parametrize("name", ["0xUpdateLock", "0xC0DE", "Update"])
def test_a_name_is_listed_whatever_it_begins_with(tmp_path, name):
    lists = summary(named(f'0x5ffd30:"{name}"').run(tmp_path, signatures=False))
    assert (lists["mutexes"], lists["created_services"], lists["started_services"]) == ([name], [name], [name])
    assert lists["resolved_apis"] == [f"x.dll.{name}"]


def test_control_the_address_of_a_name_that_was_not_read_is_none(tmp_path):
    lists = summary(named("0x5ffd30").run(tmp_path, signatures=False))
    assert [lists[k] for k in ("mutexes", "created_services", "started_services", "resolved_apis")] == [[], [], [], []]


@pytest.mark.parametrize("fields, listed", [({"ObjectName": "0xC0DE"}, ["0xC0DE"]), ({}, [])])
def test_a_mutex_made_by_the_system_call_alone(tmp_path, fields, listed):
    trace = Trace(direct=True).service("NtCreateMutant", {"MutantHandle": "0x5ffd10", "DesiredAccess": "0x1f0001",
                                                          "ObjectAttributes": "0x5ffd40", "InitialOwner": "0x0", **fields})
    assert summary(trace.run(tmp_path, signatures=False))["mutexes"] == listed


def test_a_service_made_by_writing_its_key(tmp_path):
    trace = Trace(direct=True).value_set(SERVICES + "0xC0DE", "ImagePath", "C:\\x.exe")
    assert summary(trace.run(tmp_path, signatures=False))["created_services"] == ["0xC0DE"]
