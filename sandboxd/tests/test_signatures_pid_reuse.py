"""A PID is given out again: what a signature says of one is of the process that had it at the call."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.tests.windows_trace import DESKTOP, SAMPLE, TEMP, Trace

pytestmark = pytest.mark.usefixtures("fresh_loader")

SIGNATURE = """
from lib.cuckoo.common.abstracts import Signature

class Names(Signature):
    name = "names_who_had_the_pid"
    description = "test"
    severity = 1
    categories = ["generic"]
    authors = ["test"]
    minimum = "1.2"
    evented = True
    filter_apinames = {"OpenProcess"}

    def on_call(self, call, process):
        self.data.append({"then": self.get_name_from_pid("7500"), "cid": self.cid, "of": self.pid})
        self.mark_call()

    def on_complete(self):
        self.data.append({"after": self.get_name_from_pid(7500), "one": self.get_name_from_pid(%d), "none": self.get_name_from_pid(9999)})
        return True
""" % SAMPLE


def asks(trace, pid):
    trace.add("apimon", pid, "OpenProcess", Event="api_called", CalledFrom="0x1", ReturnValue="0x1", Arguments=[])


@pytest.fixture
def said(tmp_path):
    community = tmp_path / "community"
    (community / "modules" / "signatures" / "windows").mkdir(parents=True)
    (community / "modules" / "signatures" / "windows" / "names.py").write_text(SIGNATURE)
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    trace.create(SAMPLE, 7500, TEMP + "\\first.exe")
    trace.loads(7500)
    asks(trace, SAMPLE)
    trace.exits(7500)
    trace.create(SAMPLE, 7500, TEMP + "\\second.exe")
    trace.loads(7500)
    asks(trace, SAMPLE)
    asks(trace, 7500)
    results = trace.run(tmp_path, "sample.exe", signatures=True, community=community)
    return results, matched(results)["names_who_had_the_pid"]["data"]


def test_the_name_is_that_of_the_process_that_had_the_pid_at_the_call(said):
    _, data = said
    assert [d["then"] for d in data if "then" in d] == ["first.exe", "second.exe", "second.exe"]


def test_after_the_calls_it_is_the_names_of_them_all(said):
    _, data = said
    assert [d for d in data if "after" in d] == [{"after": "first.exe or second.exe", "one": "sample.exe", "none": None}]


def test_a_marked_call_says_which_process_it_is_of(said):
    results, data = said
    of = {p["seqid"]: p for p in results["behavior"]["processes"]}
    marks = [d for d in data if d.get("type") == "call"]
    assert [of[m["seqid"]]["process_name"] for m in marks] == ["sample.exe", "sample.exe", "second.exe"]
    assert [m["pid"] for m in marks] == [SAMPLE, SAMPLE, 7500]
