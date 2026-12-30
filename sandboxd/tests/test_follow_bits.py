"""The program BITS starts for a job of the sample's is the sample's.

IBackgroundCopyJob2::SetNotifyCmdLine names a program and its command line, which the service starts when the transfer is done or
has failed: a way to run Windows' own cmd.exe out of the sample's tree. The command was in the report, and what it did was not
(until 2026-12-29). `gave` is the record of the call (test_bits_jobs.py); the start by the service is the shape procmon gives
any creation, not yet recorded in a guest.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_bits_jobs import SET_NOTIFY_CMD_LINE, gave
from sandboxd.tests.test_cape_noise import by_broker, created, followed, key_set, launched, run
from sandboxd.tests.test_cape_split import running
from sandboxd.tests.test_follow_injection import SVCHOST, keys, unresolved

CMD, LINE = "C:\\Windows\\System32\\cmd.exe", "cmd.exe /c reg add HKLM\\Software\\x"
HOW = "svchost.exe started the command it gave a BITS job (SetNotifyCmdLine)"
SERVICE = running(730, 4, "svchost.exe")


def notify(uid, pid, *command):
    return gave(uid, pid, SET_NOTIFY_CMD_LINE, *command, interface="IBackgroundCopyJob2")


@pytest.mark.parametrize("command, line", (
    ((CMD, LINE), LINE), ((CMD, f'"{CMD}" /c "echo a > b"'), f'"{CMD}" /c "echo a > b"'),
    ((CMD, " /c reg add HKLM\\Software\\x"), " /c reg add HKLM\\Software\\x"), ((CMD,), f'"{CMD}"')),
    ids=("line", "quoted", "without-the-program", "program-alone"))
def test_what_the_service_starts_for_the_samples_job_is_followed(tmp_path, command, line):
    results = run(tmp_path, *launched(
        SERVICE, notify(0x20, 130, *command), key_set(0x21, 730, "TheServicesOwn"),
        {**created(0x30, 730, 300, CMD, line), "ProcessName": SVCHOST},
        key_set(0x32, 300, "ByTheJobsCommand")))
    assert followed(results) == [(130, 300, HOW)]
    assert "ByTheJobsCommand" in keys(results) and "TheServicesOwn" not in keys(results) and unresolved(results) == []


def test_bitsadmin_asks_for_it_too(tmp_path):
    results = run(tmp_path, *launched(
        SERVICE, created(0x1e, 130, 140, "C:\\Windows\\System32\\bitsadmin.exe", f"bitsadmin /SetNotifyCmdLine j {CMD} x"),
        notify(0x20, 140, CMD, LINE), by_broker(0x30, 730, "svchost.exe", 300, LINE), key_set(0x32, 300, "ByTheJobsCommand")))
    assert followed(results) == [(140, 300, HOW)]


def test_what_the_service_hosts_start_otherwise_is_nobodys(tmp_path):
    """Another command, the same one by another program or before it was asked for, and an updater's own job."""
    results = run(tmp_path, *launched(
        SERVICE, running(60, 4, "MicrosoftEdgeUpdate.exe"),
        by_broker(0x18, 730, "svchost.exe", 301, LINE), key_set(0x19, 301, "Before"),
        notify(0x20, 130, CMD, LINE), notify(0x21, 60, CMD, "cmd.exe /c update"),
        by_broker(0x30, 730, "svchost.exe", 302, "cmd.exe /c reg add HKLM\\Software\\y"), key_set(0x31, 302, "Another"),
        by_broker(0x32, 730, "svchost.exe", 303, "cmd.exe /c update"), key_set(0x33, 303, "TheUpdaters"),
        by_broker(0x34, 60, "taskeng.exe", 304, LINE), key_set(0x35, 304, "ByTaskeng")))
    assert followed(results) == []
    assert not [name for name in ("Before", "Another", "TheUpdaters", "ByTaskeng") if name in keys(results)]
