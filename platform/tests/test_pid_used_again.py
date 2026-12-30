"""Two processes of the sample with one PID: the guest gives the PID of an ended process out again, and the sample decides
how soon. What the report has of the second is not shown as the first one's.

The host writes `seqid` into a signature's call mark and into a control transfer from 2026-12-29 on. A row without it
is placed by its time, and where that does not say either, the page names each process it can be."""

from __future__ import annotations

import html
import json
import re

import cape_fixture as F
import pytest
from sandbox_platform import cape
from test_ui_report import _job, _objects

T0 = F.T0
#: The PID of schtasks.exe (seqid 12), which ran from +3.5 s to +9.75 s, and again of a process that began at +20 s
PID, FIRST, SECOND = 4232, 12, 14


def document(mark: dict | None = None, followed: dict | None = None, **second) -> dict:
    doc = F.document()
    old = next(p for p in doc["behavior"]["processes"] if p["seqid"] == FIRST)
    doc["behavior"]["processes"].append({**old, "seqid": SECOND, "process_name": "payload.exe", "module_path": "C:\\payload.exe",
                                         "started_ts": T0 + 20, "exited_ts": None, "exit_code": None, "exit_code_str": None, **second})
    split = doc["trace_split"]
    split["sample"].append(SECOND)
    split["sample_processes"] = split["processes"] = 5
    if mark:
        doc["signatures"] = [{"name": "marked", "severity": 3, "data": [{"type": "call", "pid": PID, **mark}]}]
    if followed:
        split["followed"] = [{"pid": 4100, "target_pid": PID, "how": "CreateRemoteThread", **followed}]
    return doc


def report_of(doc: dict) -> cape.Report:
    loaded = cape.parse(json.dumps(doc).encode())
    assert loaded.error is None
    return loaded.report


def text(answer) -> str:
    assert answer.status_code == 200, answer.text
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", answer.text)).split())


@pytest.fixture
def ask(client, conn, put_object):
    """ask(document, path): the page as text, of a run whose first process made 12 calls and whose second 40."""
    def get(doc: dict, path: str) -> str:
        index, log = F.calls_log({FIRST: 12, 11: 40})
        # The fixture has calls for its own processes only: the 40 are the second one's
        index = json.loads(index)
        index["processes"][str(SECOND)] = index["processes"].pop("11")
        job = _job(conn, put_object, objects=_objects(doc, **{"calls_index.json": json.dumps(index).encode(), "calls.jsonl.gz": log}))
        return text(client.get(f"/ui/jobs/{job}/{path}"))
    return get


# --- a signature's call ------------------------------------------------------------------------------------------

def test_a_mark_with_a_seqid_opens_the_call_of_that_process(ask):
    doc = document({"cid": 3, "seqid": SECOND})
    marks = ask(doc, "signature/0")
    assert "payload.exe 4232 #3" in marks and "schtasks.exe" not in marks
    page = ask(doc, f"call?seqid={SECOND}&cid=3")
    assert "payload.exe 4232" in page and "schtasks.exe" not in page
    report = report_of(doc)
    assert [report.process_marks(report.by_seqid[s]).get("high", 0) for s in (FIRST, SECOND)] == [0, 1]
    assert [len(report.activity(report.by_seqid[s])["signatures"]) for s in (FIRST, SECOND)] == [0, 1]


def test_the_row_of_a_mark_asks_for_that_process(client, conn, put_object):
    job = _job(conn, put_object, objects=_objects(document({"cid": 3, "seqid": SECOND})))
    assert f"/ui/jobs/{job}/call?seqid={SECOND}&amp;cid=3" in client.get(f"/ui/jobs/{job}/signature/0").text


def test_a_mark_without_one_is_not_shown_as_the_first_processs(ask):
    """A report from before. Call 3 can be of either, and both are there with a word on it; call 30 only the second made."""
    doc = document({"cid": 3})
    assert "schtasks.exe 4232 or payload.exe 4232 #3" in ask(doc, "signature/0")
    page = ask(doc, f"call?pid={PID}&cid=3")
    assert "does not say which of them this call is of" in page and page.index("schtasks.exe 4232") < page.index("payload.exe 4232")
    page = ask(doc, f"call?pid={PID}&cid=30")
    assert "payload.exe 4232" in page and "schtasks.exe" not in page and "does not say" not in page


def test_a_mark_of_a_pid_nobody_shares_is_as_it_was(ask):
    page = ask(F.document(), f"call?pid={PID}&cid=0")
    assert "schtasks.exe 4232" in page and "does not say" not in page


# --- a control transfer ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("followed, taken", [
    ({"time": T0 + 25, "target_seqid": SECOND}, {SECOND}),
    ({"time": T0 + 25}, {SECOND}),              # a report from before: the first had ended at +9.75 s
    ({"time": T0 + 5}, {FIRST}),
    ({"time": T0 + 15}, {SECOND}),              # neither ran then: never the one that had ended
    ({"time": None}, {FIRST, SECOND}),
])
def test_only_the_process_that_ran_then_is_marked_as_taken_over(followed, taken):
    assert report_of(document(followed=followed)).followed_seqids == taken


def test_a_program_that_had_ended_is_not_named_as_taken_over(ask):
    page = ask(document(followed={"time": T0 + 25}), "tabs?tab=overview")
    assert "Took over payload.exe 4232 from invoice.exe 4100" in page


# --- a row with a PID and nothing else ---------------------------------------------------------------------------

def test_a_row_that_can_be_of_either_says_so_everywhere(ask):
    doc = document()
    who = {"process_id": PID, "process_name": "schtasks.exe"}
    doc["behavior"]["network_map"]["endpoint_map"] = [{"ip_port": "198.51.100.9:443", "ip": "198.51.100.9", "port": 443, "pinfo": [who]}]
    assert "schtasks.exe 4232 or payload.exe 4232" in ask(doc, "tabs?tab=network")
    tree = ask(doc, "tabs?tab=behaviour")
    assert tree.count("PID used again") == 2
    report = report_of(doc)
    assert [report.process_marks(report.by_seqid[s]).get("network") for s in (FIRST, SECOND, 11)] == [1, 1, None]
    assert "2 processes of the sample had 4232" in ask(doc, f"process/{FIRST}")


def test_an_ordinary_run_has_nothing_of_it(ask):
    page = ask(F.document(), "tabs?tab=behaviour")
    assert "used again" not in page and " or " not in page.split("Processes", 1)[1].split("invoice.exe", 1)[1]


def test_a_time_that_is_not_of_the_clock_chooses_nobody():
    """The capture counts from its own start: 5.0 there is not a moment before every process."""
    report = report_of(document())
    assert [p.seqid for p in report.who(PID, ts=5.0)] == [FIRST, SECOND]
    assert [p.seqid for p in report.who(PID, ts=f"{T0 + 21:.6f}")] == [SECOND]
    assert report.who(PID, seqid=999) == []
