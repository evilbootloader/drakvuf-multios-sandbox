"""antidebug_outputdebugstring: an error the program set, text for a debugger, and the error asked for. SetLastError has no hook: that the program
set the error is known from the thread's last error at OutputDebugString's entry (apimon's `LastErrorBefore`, or `LastError` where it stayed the same)."""
from __future__ import annotations


import pytest

from sandboxd.tests.windows_records import Trace, fresh_loader, matched  # noqa: F401 - a fixture


def call(trace, method, arguments, ret, tid=7, **fields):
    trace.api(method, arguments, ret=ret, module="sample.exe")
    trace.records[-1].update(fields, TID=tid)


def debugger_asked(trace, error=0xdead, after=None, got=None, tid=7):
    """SetLastError(error), which is not hooked; OutputDebugStringA; GetLastError. A debugger, or its absence, leaves another error."""
    after = error if after is None else after
    fields = {"LastError": after} if after else {}
    if error != after:
        fields["LastErrorBefore"] = error
    call(trace, "OutputDebugStringA", ['lpOutputString=0x1:"x"'], "0x0", tid=tid, **fields)
    call(trace, "GetLastError", [], hex(after if got is None else got), tid=tid)


@pytest.mark.parametrize("after", [0xdead, 2, 0])
def test_an_error_set_then_text_for_a_debugger_then_the_error_asked_for(tmp_path, after):
    trace = Trace(direct=True)
    debugger_asked(trace, after=after)
    found = matched(trace.run(tmp_path))["antidebug_outputdebugstring"]
    assert {"error_set_before": 0xdead, "error_after": after} in found["data"] + found["new_data"]


def test_what_comes_later_does_not_take_the_match_back(tmp_path):
    trace = Trace(direct=True)
    debugger_asked(trace)
    call(trace, "OutputDebugStringA", ['lpOutputString=0x1:"y"'], "0x0")
    call(trace, "GetLastError", [], "0x0")
    assert "antidebug_outputdebugstring" in matched(trace.run(tmp_path))


def test_control_text_after_a_call_that_failed_is_no_question_for_a_debugger(tmp_path):
    """`if (!OpenService(..)) { OutputDebugString(".."); return GetLastError(); }`"""
    trace = Trace(direct=True)
    call(trace, "OpenServiceW", ["hSCManager=0x1", 'lpServiceName=0x1:"none"', "dwDesiredAccess=0x10"], "0x0", LastError=1060)
    debugger_asked(trace, error=1060)
    assert "antidebug_outputdebugstring" not in matched(trace.run(tmp_path))


@pytest.mark.parametrize("asked", [dict(error=0), dict(got=5)])
def test_control_no_error_before_or_another_one_asked_for(tmp_path, asked):
    trace = Trace(direct=True)
    debugger_asked(trace, **asked)
    assert "antidebug_outputdebugstring" not in matched(trace.run(tmp_path))


def test_control_threads_are_kept_apart(tmp_path):
    trace = Trace(direct=True)
    call(trace, "OutputDebugStringA", ['lpOutputString=0x1:"x"'], "0x0", tid=7, LastError=0xdead)
    call(trace, "GetLastError", [], hex(0xdead), tid=8)
    assert "antidebug_outputdebugstring" not in matched(trace.run(tmp_path))
