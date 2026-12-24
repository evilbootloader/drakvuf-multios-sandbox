"""The page says where a dropped file or a memory region can be had: in its
archive, on its own, or nowhere but on the analysis host. Until 2026-12-24 it
said "in extracted.zip" of every one, also of those the archive had no room for."""

from __future__ import annotations

import json
import re

import cape_fixture as F
import pytest
from test_ui_report import _job

DROPPED, REGION = "extracted/file.000001.mm", "dumps/7ff000_aa"


def panel_of(client, conn, put_object, tab: str, name: str, *artifacts: str, **mark) -> str:
    """The panel of the one entry of `tab`, with these artifacts beside the report."""
    doc = F.document()
    doc["dropped"][0].update(mark)
    doc["procmemory"][0]["address_space"][0].update(mark)
    objects = {"cape_results.json": json.dumps(doc).encode(), "extracted.zip": b"PK", "dumps.zip": b"PK",
               **{a: b"x" for a in artifacts}}
    page = client.get(f"/ui/jobs/{_job(conn, put_object, objects=objects)}/tabs?tab={tab}").text
    [panel] = [p for p in re.findall(r'<div class="xbody">(.*?)</dl>', page, re.S) if name.split("/")[1] in p]
    return panel


@pytest.mark.parametrize("tab, name", [("dropped", DROPPED), ("memory", REGION)])
def test_a_file_the_archive_had_no_room_for(client, conn, put_object, tab, name):
    archive = name.split("/")[0] + ".zip"
    there = panel_of(client, conn, put_object, tab, name, name, unpacked=True)
    assert "download</a>" in there and "not uploaded" not in there and f"in {archive}" not in there
    lost = panel_of(client, conn, put_object, tab, name, unpacked=True)
    assert "not uploaded" in lost and "download</a>" not in lost and f"in {archive}" not in lost


@pytest.mark.parametrize("tab, name", [("dropped", DROPPED), ("memory", REGION)])
def test_a_file_in_its_archive_and_a_report_from_before(client, conn, put_object, tab, name):
    panel = panel_of(client, conn, put_object, tab, name)
    assert "not uploaded" not in panel
    if tab == "dropped":
        assert "in extracted.zip" in panel
        # a run from before the archives has the file on its own
        assert "download</a>" in panel_of(client, conn, put_object, tab, name, name)
