"""What apimon's `LastError` tells: a call that failed from one still under way, and an error a program set itself (apimon/last_error.h).

The engine prints the field where a call returned 0 or -1, and leaves out an error of 0; a trace from before 2026-12-30 has none.
"""
from __future__ import annotations

import gzip
import json

import pytest

from sandboxd.tests.windows_records import Trace, cape_analysis, fresh_loader, matched  # noqa: F401 - a fixture

WOULD_BLOCK, IS_CONNECTED, TIMED_OUT, REFUSED, IO_PENDING, ACCESS_DENIED = 10035, 10056, 10060, 10061, 997, 5


def call(trace, method, arguments, ret, tid=7, **fields):
    trace.api(method, arguments, ret=ret, module="sample.exe")
    trace.records[-1].update(fields, TID=tid)


def connected(trace, api, error, port=443, ret="0xffffffff"):
    call(trace, api, ["s=0x1c4", f'name=0x5ffd10:"203.0.113.7:{port}"', "namelen=0x10"], ret, **({} if error is None else {"LastError": error}))


def calls(trace):
    with gzip.open(trace.job / cape_analysis.CALLS_LOG, "rt") as f:
        return [r for r in map(json.loads, f) if not r["kernel"]]


@pytest.mark.parametrize("api", ["connect", "WSAConnect"])
@pytest.mark.parametrize("error, status", [(REFUSED, False), (TIMED_OUT, False), (WOULD_BLOCK, True), (IS_CONNECTED, True), (None, True)])
def test_a_connection_that_was_refused_is_told_from_one_still_being_made(tmp_path, api, error, status):
    trace = Trace(direct=True)
    connected(trace, api, error)
    results = trace.run(tmp_path)
    (made,) = calls(trace)
    assert (made["status"], made.get("last_error")) == (status, None if status else error)
    assert ("dead_connect" in matched(results)) is (not status)


def test_a_refusal_after_the_same_call_was_under_way_is_not_one_more_of_it(tmp_path):
    trace = Trace(direct=True)
    for error in (WOULD_BLOCK, REFUSED):
        connected(trace, "connect", error)
    assert "dead_connect" in matched(trace.run(tmp_path))
    assert [c["status"] for c in calls(trace)] == [True, False]


@pytest.mark.parametrize("error, status", [(IO_PENDING, True), (ACCESS_DENIED, False), (None, True)])
def test_a_control_code_refused_is_told_from_one_under_way(tmp_path, error, status):
    trace = Trace(direct=True)
    call(trace, "DeviceIoControl", ["hDevice=0x1c4", "dwIoControlCode=0x70000"], "0x0", **({} if error is None else {"LastError": error}))
    trace.run(tmp_path, signatures=False)
    assert [c["status"] for c in calls(trace)] == [status]


def test_a_failed_call_says_why_and_one_that_worked_does_not(tmp_path):
    trace = Trace(direct=True)
    call(trace, "StartServiceW", ["hService=0x5a0", "dwNumServiceArgs=0x0", "lpServiceArgVectors=0x0"], "0x0", LastError=1056)
    call(trace, "FindResourceW", ["hModule=0x1", "lpName=0x2", "lpType=0x3"], "0x0", LastError=1056)       # left over: its failure is not known here
    trace.run(tmp_path, signatures=False)
    assert [(c["api"], c["status"], c.get("last_error")) for c in calls(trace)] == [("StartServiceW", False, 1056), ("FindResourceW", True, None)]
