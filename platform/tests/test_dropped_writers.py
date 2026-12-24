"""A dropped file that several of the sample's processes wrote is on the page,
with every one of them: until 2026-12-24 its `pid` was "4100,4188", which the
model did not take, and the file and its YARA hits were missing."""

from __future__ import annotations

import json
import re

import cape_fixture as F
import pytest
from sandbox_platform import cape
from test_ui_report import _job


def document(**entry) -> dict:
    doc = F.document()
    doc["dropped"][0].update({"yara": [{"name": "payload_marker", "namespace": "general", "strings": ["$a"]}], **entry})
    return doc


def report(**entry) -> cape.Report:
    return cape.parse(json.dumps(document(**entry)).encode()).report


@pytest.mark.parametrize("entry, writers", [
    ({"pid": 4100}, [4100]), ({"pid": "4100"}, [4100]), ({"pid": 4100, "pids": [4100, 4188]}, [4100, 4188]),
    # a report from before: CAPE's joined text
    ({"pid": "4100,4188"}, [4100, 4188]), ({"pid": "4188,4100,4188"}, [4188, 4100]),
    # the guest's own processes are not named, and a file only they wrote is not shown
    ({"pid": 900, "pids": [900, 4188]}, [4188]), ({"pid": "900,4188"}, [4188]),
    ({"pid": 900}, None), ({"pid": "900,901"}, None), ({"pid": None}, None),
    # not numbers at all
    ({"pid": "4100,x," + "9" * 5000}, [4100]), ({"pid": ",,"}, None)])
def test_a_dropped_file_is_there_when_the_sample_wrote_it(entry, writers):
    r = report(**entry)
    assert [(d.pid, d.pids) for d in r.dropped] == ([(writers[0], writers)] if writers else [])
    assert "dropped" not in r.section_errors
    assert ("payload_marker" in {h.name for _, _, h in r.yara_hits}) == bool(writers)


def test_the_page_names_every_writer(client, conn, put_object):
    doc = document(pid=4100, pids=[4100, 4188, 4232])
    job = _job(conn, put_object, objects={"cape_results.json": json.dumps(doc).encode()})
    page = client.get(f"/ui/jobs/{job}/tabs?tab=dropped").text
    [row] = re.findall(r'<tr class="xr".*?</tr>', page, re.S)
    assert "4100" in row and "and 2 more" in row and "payload_marker" in row
    panel = page[page.index("<dt>Written by</dt>"):]
    assert all(f'<span class="pid">{pid}</span>' in panel for pid in (4100, 4188, 4232))
    assert "payload_marker" in client.get(f"/ui/jobs/{job}/tabs?tab=signatures").text


def test_a_file_one_process_wrote_looks_as_it_did(client, conn, put_object):
    job = _job(conn, put_object)
    page = client.get(f"/ui/jobs/{job}/tabs?tab=dropped").text
    assert "<dt>Written by</dt>" not in page and " more</span>" not in page
