"""A report whose list of processes is not whole.

The host lists at most 20,000 processes (sandboxd's cape_plugin/shorten.py) and the sample chooses how many there are, so
it chooses who is left out. What the report has of such a process is on the page all the same, and the page says that
the list is not whole. Until 2026-12-29 a process missing from the list was taken for one of the guest's own.
"""

from __future__ import annotations

import json

import cape_fixture as F
import pytest
from sandbox_platform import cape
from test_ui_report import _job, _objects

PAYLOAD = 5000      # the PID of the process that is not listed
SEQID = 77
KEY = "HKEY_CURRENT_USER\\Software\\payload"


def document(everybody: bool = False, whole: bool = False) -> dict:
    """The fixture's run with a payload process that the list left out, and what the host found of it. `everybody`:
    with the guest's own processes. `whole`: nothing was cut, and 5000 is a process nobody listed."""
    doc = F.document(scope_all=everybody)
    who = {"process_id": PAYLOAD, "process_name": "payload.exe"}
    behavior, network = doc["behavior"], doc["behavior"]["network_map"]
    doc["signatures"].append({"name": "payload_signature", "severity": 3, "data": [{"type": "call", "pid": PAYLOAD, "cid": 0}]})
    doc["dropped"].append({**doc["dropped"][0], "sha256": "d" * 64, "guest_paths": ["C:\\payload.bin"], "pid": PAYLOAD})
    doc["procdump"].append({**doc["procdump"][0], "name": ["payload.dmp"], "pid": PAYLOAD})
    doc["falco"]["alerts"].append({"rule": "payload rule", "pid": PAYLOAD})
    network["endpoint_map"].append({"ip_port": "198.51.100.9:443", "ip": "198.51.100.9", "port": 443, "pinfo": [who]})
    doc["network"]["tcp"].append({"src": "10.0.0.5", "sport": 5, "dst": "198.51.100.9", "dport": 443, **who, "source": "behavior"})
    behavior["enhanced"].append({"event": "write", "object": "registry", "data": {"regkey": KEY}, "pid": PAYLOAD, "seqid": SEQID})
    behavior["summary"]["by_process"][str(SEQID)] = {"write_keys": [KEY]}
    behavior["summary"]["write_keys"].append(KEY)
    if not whole:
        split = doc["trace_split"]
        split["sample"].append(SEQID)
        split["sample_processes"] += 1
        split["processes"] += 1
    return doc


def shown(report: cape.Report) -> dict[str, bool]:
    return {"signature": any(s.name == "payload_signature" for s in report.signatures),
            "file": any(d.sha256 == "d" * 64 for d in report.dropped),
            "dump": any(d.display_name == "payload.dmp" for d in report.procdump),
            "alert": bool(report.falco.alerts),
            "endpoint": any(e.ip == "198.51.100.9" for e in report.network_map.endpoint_map),
            "flow": any(f.dst == "198.51.100.9" for f in report.network.tcp),
            "event": any(e.target == KEY for e in report.events),
            "summary": KEY in report.summary["write_keys"]}


def report_of(doc: dict) -> cape.Report:
    loaded = cape.parse(json.dumps(doc).encode())
    assert loaded.error is None
    return loaded.report


@pytest.mark.parametrize("everybody", (False, True))
def test_what_a_process_left_out_of_the_list_did_is_on_the_page(everybody):
    report = report_of(document(everybody))
    assert all(shown(report).values()), shown(report)
    said = report.incomplete[0]
    assert "not in the list of processes" in said.what and said.count == 1
    assert ("the guest's own" in said.why) is everybody
    # The guest's processes that are listed are known not to be the sample's
    assert not any(s.name == "guest_only_signature" for s in report.signatures) or not everybody
    if everybody:
        assert "192.0.2.99" not in {e.ip for e in report.network_map.endpoint_map}
        assert not any("GUEST-ONLY" in f for f in report.summary.get("write_files", []))


def test_a_list_cut_on_both_sides_loses_no_listed_process():
    """The list of the sample's seqids is as long as that of its processes, and cut like it: not at the same ones."""
    doc = document()
    doc["trace_split"]["sample"] = [10, 11, SEQID]
    assert {p.seqid for p in report_of(doc).processes} == set(F.SAMPLE)


@pytest.mark.parametrize("everybody", (False, True))
def test_in_a_whole_list_a_process_that_is_not_there_is_not_the_samples(everybody):
    report = report_of(document(everybody, whole=True))
    found = shown(report)
    # The run's own summary is the sample's alone already, unless everybody is in it
    assert not any(v for k, v in found.items() if k != "summary") and found["summary"] is not everybody
    assert report.incomplete == []


def test_the_page_says_that_the_list_is_not_whole(client, conn, put_object):
    job = _job(conn, put_object, objects=_objects(document()))
    page = client.get(f"/ui/jobs/{job}/tabs?tab=dropped").text
    assert "processes that are not in the list of processes" in page and "(count 1)" in page
    assert "not in this report's list of processes, which is not whole" in page.replace("&#39;", "'") and "pid 5000" in page
