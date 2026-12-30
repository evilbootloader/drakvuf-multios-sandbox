"""The timeline and the calls: what one request parses, how many run at a time, and that a search still finds the same.

Reading either was outside every limit, and a search upwards parsed all it had read, some 128,000 rows, before it looked at
the first (audit of 2026-12, F-c99c4088c6). `test_ui_report.py` has the pages.
"""

from __future__ import annotations

import gzip
import json
import random
import threading
import time
import tracemalloc

import pytest
from conftest import owner_id
from fastapi import Header
from test_tenancy import B
from test_ui_report import _job

from sandbox_platform import objects, timeline

WORDS = ("NtClose", "connect", "203.0.113.7", "upd.exe", "seqid", "Größe", "CurrentVersion")


def store(rows: int, chunk: int, seed: int = 1) -> tuple[timeline.Store, list[dict]]:
    """A timeline of made-up rows in the format sandboxd writes, and the rows."""
    r, all_rows = random.Random(seed), []
    for i in range(rows):
        all_rows.append({"ts": f"{i}.000000", "seqid": r.choice((1, 1, 2, 3, None)), "pid": 4, "cid": i, "plugin": "apimon",
                         "name": r.choice(WORDS[:3]), "category": "c", "status": True,
                         "text": " ".join(r.choices(WORDS, weights=(9, 3, 1, 1, 1, 1, 2), k=2)) + f" row{i}."})
    log, chunks = bytearray(), []
    for start in range(0, rows, chunk):
        part = all_rows[start:start + chunk]
        member = gzip.compress(b"\n".join(json.dumps(p).encode() for p in part) + b"\n")
        seqids: dict[str, int] = {}
        for p in part:
            key = str(-1 if p["seqid"] is None else p["seqid"])
            seqids[key] = seqids.get(key, 0) + 1
        chunks.append([len(log), len(member), start, start, {k: n for k, n in seqids.items() if k != "-1"}])
        log += member
    index = timeline.parse_index(json.dumps({"version": 1, "count": rows, "plugins": {}, "processes": {}, "chunks": chunks}).encode())
    return timeline.Store(index, "k", reader=lambda key, start, end: bytes(log[start:end])), all_rows


@pytest.fixture
def parsed(monkeypatch):
    """The number of every row that was parsed."""
    seen, real = [], json.loads

    class Counting:
        dumps = staticmethod(json.dumps)

        @staticmethod
        def loads(text, *args, **kw):
            row = real(text, *args, **kw)
            if "cid" in row:
                seen.append(row["cid"])
            return row
    monkeypatch.setattr(timeline, "json", Counting)
    return seen


@pytest.mark.parametrize("backwards", [True, False], ids=["prev", "next"])
def test_a_search_parses_no_member_behind_the_match(parsed, backwards):
    """`seqid` is a key of every line, so no member can be left out by its bytes: the search that cost the most."""
    s, rows = store(4000, 50)
    at = next(i for i in (range(3999, -1, -1) if backwards else range(4000)) if "seqid" in rows[i]["text"])
    assert s.find("seqid", 4000 if backwards else 0, backwards=backwards).index == at
    first, last = at // 50, 3999 // 50
    assert len({cid // 50 for cid in parsed}) == (last - first + 1 if backwards else first + 1)

    # And with nothing to find, each of them once
    parsed.clear()
    assert s.find('"seqid"', 4000 if backwards else 0, backwards=backwards).index is None
    assert len(parsed) == len(set(parsed))


def test_a_search_upwards_keeps_one_member_and_not_the_file():
    s, _ = store(20_000, 250)

    def peak(**kw) -> int:
        tracemalloc.start()
        try:
            assert s.find("nowhere: row", **kw).index is None
            assert s.find("plugin", **kw).index is None         # in every line, and in no row's text
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    down, up = peak(start=0), peak(start=20_000, backwards=True)
    assert up < 1.5 * down and up < 4 << 20, (up, down)


def _find_upwards_as_it_was(s: timeline.Store, needle: str, start: int, seqid=None) -> timeline.Found:
    """`Store.find(backwards=True)` before it stopped at the match: every member parsed, then looked through."""
    needle, chunks = needle.lower()[:timeline.MAX_QUERY], s.index.chunks
    if start <= 0:
        return timeline.Found(None, None, 0)
    last = s.index.chunk_of(min(start, s.count) - 1)
    first, size = last, chunks[last].length
    while first > 0 and last - first < timeline.MAX_SEARCH_MEMBERS and size + chunks[first - 1].length <= timeline.SEARCH_BYTES:
        first -= 1
        size += chunks[first].length
    for ci, rows in reversed(list(s._members(first, last, timeline._probe(needle)))):
        if not s._wanted(ci, seqid):
            continue
        for li in range(len(rows) - 1, -1, -1):
            row = timeline._row(rows[li], chunks[ci].first + li)
            if row is None or row.index >= start or (seqid is not None and row.seqid != seqid):
                continue
            if row.matches(needle):
                return timeline.Found(row.index, None, row.index)
    top = chunks[first].first
    return timeline.Found(None, top if top > 0 else None, top)


@pytest.mark.parametrize("one_request", [timeline.SEARCH_BYTES, 3000], ids=["whole", "in parts"])
def test_a_search_finds_what_it_found_before_in_both_directions(monkeypatch, one_request):
    monkeypatch.setattr(timeline, "SEARCH_BYTES", one_request)
    s, rows = store(900, 40, seed=7)

    def holds(row: dict, needle: str) -> bool:
        return any(needle.lower() in str(row[k]).lower() for k in ("name", "text", "plugin", "category"))
    starts = [*range(0, 900, 37), 1, 39, 40, 41, 899, 900, 5000]
    for needle in (*WORDS, "ROW40.", "größe", "row899.", "nowhere", "apimon"):
        for seqid in (None, 1, 3, 99):
            mine = [i for i, r in enumerate(rows) if holds(r, needle) and (seqid is None or r["seqid"] == seqid)]
            for start in starts:
                assert s.find(needle, start, seqid, backwards=True) == _find_upwards_as_it_was(s, needle, start, seqid)
                for backwards in (True, False):
                    # As the page does: again from where it stopped, until there is a match or no more
                    found = s.find(needle, start, seqid, backwards=backwards)
                    while found.index is None and found.resume is not None:
                        found = s.find(needle, found.resume, seqid, backwards=backwards)
                    want = [i for i in mine if i < start][-1:] if backwards else [i for i in mine if i >= start][:1]
                    assert found.index == (want[0] if want else None), (needle, seqid, start, backwards)


# --- how many at a time ------------------------------------------------------------------------------------------------

@pytest.fixture
def reading(monkeypatch):
    """Reads of a log's members: held there while `reading.gate` is closed, and how many got there."""
    class Reading:
        gate, there = threading.Event(), threading.Semaphore(0)
    Reading.gate.set()
    real = objects.range_bytes

    def range_bytes(*args):
        Reading.there.release()
        assert Reading.gate.wait(30)
        return real(*args)
    monkeypatch.setattr(objects, "range_bytes", range_bytes)
    yield Reading
    Reading.gate.set()


PAGES = ("/timeline/find?q=nowhere&dir=prev&start=500", "/timeline/matches?q=nowhere", "/timeline?part=rows&start=20",
         "/timeline?part=before&end=300", "/process/10/calls?api=nowhere", "/process/10", "/call?seqid=10&cid=3")


@pytest.mark.parametrize("path", PAGES)
def test_visitors_together_have_a_share_of_the_reads_and_not_all(client, conn, put_object, reading, monkeypatch, path):
    from sandbox_platform import auth, loading
    from sandbox_platform.app import app

    def named(x_test_as: str | None = Header(None)) -> str | None:
        return x_test_as
    app.dependency_overrides[auth.access_identity] = named      # nobody without the header
    as_b = {"X-Test-As": B}
    if hasattr(loading, "members"):
        monkeypatch.setattr(loading, "members", loading.Gate(3, 2, 2, 0, 0.3))
    shared, private = _job(conn, put_object), _job(conn, put_object)
    conn.execute("UPDATE jobs SET visibility = 'public' WHERE id = %s", (shared,))
    conn.execute("UPDATE jobs SET owner = %s WHERE id = %s", (owner_id(conn, B), private))
    for job, who in ((shared, {}), (private, as_b)):    # the report and the indexes are on the shelf
        assert client.get(f"/ui/jobs/{job}/tabs?tab=timeline", headers=who).status_code == 200
        assert client.get(f"/ui/jobs/{job}/process/10", headers=who).status_code == 200
    while reading.there.acquire(blocking=False):
        pass

    reading.gate.clear()
    got: list = []
    threads = [threading.Thread(target=lambda: got.append(client.get(f"/ui/jobs/{shared}{path}")), daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    assert all(reading.there.acquire(timeout=10) for _ in range(2))
    start = time.monotonic()
    third = client.get(f"/ui/jobs/{shared}{path}", timeout=5)
    assert third.status_code == 503 and "busy" in third.json()["detail"] and third.headers["Retry-After"]
    assert time.monotonic() - start < 3
    # The page itself says so in place of the timeline, and not that the run has none
    page = client.get(f"/ui/jobs/{shared}?tab=timeline")
    assert page.status_code == 200 and "busy reading other reports" in page.text and "predates" not in page.text

    # Whoever has an account is not in their queue
    mine = threading.Thread(target=lambda: got.append(client.get(f"/ui/jobs/{private}{path}", headers=as_b)), daemon=True)
    mine.start()
    assert reading.there.acquire(timeout=10)
    reading.gate.set()
    for t in (*threads, mine):
        t.join(20)
    assert [r.status_code for r in got] == [200] * 3
    assert client.get(f"/ui/jobs/{shared}{path}").status_code == 200


@pytest.mark.parametrize("seqid, cut, said", ((None, {1: 2, 2: 5}, "7 rows have only the beginning"), (2, {1: 2, 2: 5}, "5 rows have only the beginning"),
                                              (3, {1: 2}, None), (None, {}, None), (None, None, None)),
                         ids=("all", "one-process", "not-this-one", "none-cut", "an-older-run"))
def test_a_search_that_found_nothing_says_what_it_could_not_see(seqid, cut, said):
    """A row holds the beginning of a long text only: "no row holds it" was not true of the run (until 2026-12-29)."""
    import json
    from types import SimpleNamespace

    from sandbox_platform.ui import templates

    index = {"version": 1, "count": 0, "chunks": [], **({} if cut is None else {"cut": {str(k): v for k, v in cut.items()}})}
    source = timeline.Store(timeline.parse_index(json.dumps(index).encode()), "k", reader=None)
    html = templates.get_template("tabs/_timeline_status.html").render(
        job=SimpleNamespace(id="j"), tl=source, tl_q="needle", tl_seqid=seqid, dir="next", found=timeline.Found(None, None, 0))
    assert "holds" in html and ((said in html) if said else "beginning" not in html)
