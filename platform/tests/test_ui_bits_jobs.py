"""The page of a job whose sample, and another program, gave BITS downloads:
the sample's connection names the service that made it, the other's entry the
program that asked. Both names are the guest's text.
"""
from __future__ import annotations

import html
import json

import pytest

from sandbox_platform import cape
from tests.test_ui_claims import BITS, HOSTILE, UPDATE, document, page  # noqa: F401  (page is a fixture)

EDGE = {"process_id": 60, "process_name": "MicrosoftEdgeUpdate.exe", "url": "https://edge.example/setup.exe"}
THEIRS = {**{k: v for k, v in BITS.items() if k != "note"}, "requested_by": EDGE}


def test_the_program_that_asked_is_named_and_is_not_the_sample(page):  # noqa: F811
    text, _ = page("tabs?tab=network", services=[THEIRS, UPDATE])
    assert "Asked for by MicrosoftEdgeUpdate.exe (PID 60) , which is not the sample's https://edge.example/setup.exe" in text
    assert text.count("Asked for by") == 1 and "may be the sample's" not in text and "Whose it is" not in text


def test_the_samples_connection_names_the_service_that_made_it():
    doc = document()
    pid = next(p for p in doc["behavior"]["processes"] if p["seqid"] == 11)["process_id"]
    flow = {"src": "10.0.0.5", "sport": 1, "dst": "192.0.2.46", "dport": 80, "process_id": pid, "process_name": "x.exe",
            "service": "BITS (PID 730)", "source": "behavior"}
    doc["network"]["tcp"].append(flow)
    flows = cape.parse(json.dumps(doc).encode()).report.network.tcp
    assert [f.service for f in flows if f.dst == "192.0.2.46"] == ["BITS (PID 730)"]
    assert {f.service for f in flows if f.dst != "192.0.2.46"} <= {""}


@pytest.mark.parametrize("bad", [7, "text", [], {"process_id": "x", "process_name": 7, "url": {}}])
def test_a_requester_that_is_none_costs_only_its_entry(page, bad):  # noqa: F811
    text, _ = page("tabs?tab=network", services=[{**THEIRS, "requested_by": bad}, UPDATE])
    assert "not known (PID 710) 198.51.100.77:443" in text


def test_its_text_is_escaped(page):  # noqa: F811
    _, markup = page("tabs?tab=network", services=[{**THEIRS, "requested_by": {**EDGE, "process_name": HOSTILE, "url": HOSTILE}}])
    assert HOSTILE in html.unescape(markup) and "<img" not in markup and "<script>alert" not in markup
