"""A sleep to a point in time: its length is not in the trace, and the report says that it is not."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import Trace, argument


def slept(*intervals):
    trace = Trace(direct=True)
    for interval in intervals:      # apimon, `plarge_integer`: the address and what is there; the address alone where it could not be read
        trace.api("NtDelayExecution", ["Alertable=0x0", f"DelayInterval={interval}"])
    return trace


def said(results):
    return [n["count"] for n in results.get("incomplete", []) if "sleep" in n["what"]]


def test_a_sleep_until_a_time_is_said_and_given_no_length(tmp_path):
    trace = slept('0x5ffd30:"134430517681200000"', '0x5ffd30:"134430517681200000"', '0x5ffd30:"134430517699900000"')
    assert said(trace.run(tmp_path, signatures=False)) == [3]
    assert argument(trace, "NtDelayExecution", "Milliseconds") == []


@pytest.mark.parametrize("interval, milliseconds", [('0x5ffd30:"-100000"', ["10"]), ('0x5ffd30:"0"', ["0"]), ("0x5ffd30", [])])
def test_control_other_sleeps_are_no_gap(tmp_path, interval, milliseconds):
    trace = slept(interval)
    assert said(trace.run(tmp_path, signatures=False)) == []
    assert argument(trace, "NtDelayExecution", "Milliseconds") == milliseconds
