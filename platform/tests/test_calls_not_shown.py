"""Calls that are in the log and past what a page reads: the page says how many and where, and never that there are none.

The sample chooses its calls' arguments, and so how large the chunk of the log is that they are in."""

from __future__ import annotations

import gzip
import html
import json
import re

import cape_fixture as F
import pytest
from sandbox_platform import calls
from test_ui_report import _job, _objects

SEQID = 10          # 450 calls in chunks of 200, 200 and 50


def store(replace: dict[int, bytes] | None = None, cut: int = 0):
    """(available, reader) of the fixture's log; `replace`: a chunk's bytes by its number."""
    index, log = F.calls_log({SEQID: 450})
    index = json.loads(index)
    out = bytearray()
    for n, chunk in enumerate(index["processes"][str(SEQID)]["chunks"]):
        member = (replace or {}).get(n, log[chunk[0]:chunk[0] + chunk[1]])
        chunk[:2] = [len(out), len(member)]
        out += member
    data = bytes(out)
    return json.dumps(index).encode(), data


def available(index: bytes) -> calls.Available:
    return calls.Available(calls.parse_index(index), "results/job/calls.jsonl.gz")


def walk(index: bytes, log: bytes, **filters) -> tuple[list[int], list[calls.Unread]]:
    cids, gaps, cursor = [], [], ""
    while cursor is not None:
        page = calls.page(available(index), SEQID, cursor, reader=lambda k, s, e: log[s:e], **filters)
        assert [r.cid for r in page.rows] == sorted(r.cid for r in page.rows)
        cids += [c.cid for c in page.calls]
        gaps += page.unread
        cursor = page.next
    return cids, gaps


@pytest.mark.parametrize("limit, reads", [("MAX_MEMBER_BYTES", 0), ("MAX_INFLATED", 1)])
def test_a_chunk_over_a_limit_is_a_gap_with_its_calls_counted(monkeypatch, limit, reads):
    index, log = store()
    member = json.loads(index)["processes"][str(SEQID)]["chunks"][1]
    whole = len(gzip.decompress(log[member[0]:member[0] + member[1]]))
    # The second chunk is made the largest: ten times the text, in as many calls
    rows = [{**r, "arguments": [{"name": "s", "value": f"{i}-" + "padding" * 900}]} for i, r in enumerate(F.calls_for(SEQID, 200))]
    big = gzip.compress(b"\n".join(json.dumps(r).encode() for r in rows) + b"\n", compresslevel=0)
    index, log = store({1: big})
    monkeypatch.setattr(calls, limit, len(big) // 2 if limit == "MAX_INFLATED" else len(big) - 1)
    cids, gaps = walk(index, log)
    assert whole < len(big) // 2, "the other chunks are under the limit"
    assert len(gaps) == 1 and gaps[0].why == calls.TOO_LONG
    assert (gaps[0].cid > 200) is bool(reads), "what was read of it is shown"
    # Every call is either on the page or counted as missing, once
    assert sorted([*cids, *range(gaps[0].cid, gaps[0].cid + gaps[0].count)]) == list(range(450))


def test_a_filter_counts_what_it_could_not_search():
    index, log = store({1: b"not gzip"})
    _, gaps = walk(index, log, category="crypto")
    assert [(g.count, g.why) for g in gaps] == [(40, calls.UNREADABLE)]     # one call in five
    cids, gaps = walk(index, log, api="NoSuchApi")
    assert cids == [] and [g.count for g in gaps] == [200]


def test_a_line_that_is_no_call_is_counted_too():
    rows = [json.dumps(r).encode() for r in F.calls_for(SEQID, 50)]
    rows[7] = b"{cut sho"
    index, log = store({2: gzip.compress(b"\n".join(rows))})
    cids, gaps = walk(index, log)
    assert 407 not in cids and [(g.cid, g.count) for g in gaps] == [(407, 1)]


def test_a_whole_log_has_no_gap():
    assert walk(*store()) == (list(range(450)), [])


def test_a_call_is_found_by_the_first_of_each_chunk():
    """The host may end a chunk before its 200 calls are full, where they are long."""
    parts, rows = [(0, 3), (3, 120), (120, 450)], F.calls_for(SEQID, 450)
    log, chunks = b"", []
    for start, end in parts:
        member = gzip.compress(b"\n".join(json.dumps(r).encode() for r in rows[start:end]))
        chunks.append([len(log), len(member), start, {}])
        log += member
    doc = {"version": 1, "chunk": 200, "processes": {str(SEQID): {"pid": 1, "count": 450, "chunks": chunks}}}
    index = json.dumps(doc).encode()
    for cid in (0, 2, 3, 119, 120, 449):
        found = calls.call(available(index), SEQID, cid, reader=lambda k, s, e: log[s:e])
        assert found.cid == cid and found.ts == rows[cid]["ts"]
    assert calls.call(available(index), SEQID, 450, reader=lambda k, s, e: log[s:e]) is None


def test_the_page_says_it_in_place_of_no_call_matches(client, conn, put_object):
    index, log = store({0: b"not gzip", 1: b"nor this", 2: b"nor that"})
    job = _job(conn, put_object, objects=_objects(**{"calls_index.json": index, "calls.jsonl.gz": log}))
    page = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", client.get(f"/ui/jobs/{job}/process/{SEQID}").text)).split())
    assert "200 recorded calls from #200 on are not shown here and not searched: that part of the log could not be read." in page
    assert "50 recorded calls from #400 on" in page and "No call matches" not in page
    # And a signature's call that is there
    refused = client.get(f"/ui/jobs/{job}/call?seqid={SEQID}&cid=5")
    assert refused.status_code == 404 and "call #5 is recorded, but that part of the log" in refused.json()["detail"]
    assert client.get(f"/ui/jobs/{job}/call?seqid={SEQID}&cid=999").json()["detail"] == "no such call"
    assert "has them" not in page and "has it" not in refused.json()["detail"], "the download is damaged there too"


def test_the_page_says_that_the_download_has_what_is_only_too_long_for_it(client, conn, put_object, monkeypatch):
    job = _job(conn, put_object)
    monkeypatch.setattr(calls, "MAX_MEMBER_BYTES", 1)
    assert "Download calls.jsonl.gz</a>, which has them." in client.get(f"/ui/jobs/{job}/process/{SEQID}").text
    assert client.get(f"/ui/jobs/{job}/call?seqid={SEQID}&cid=5").json()["detail"].endswith("; calls.jsonl.gz has it")
