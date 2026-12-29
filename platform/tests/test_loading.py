"""Reports are read once, few at a time, and kept within a number of bytes. Finding 23 of 2026-12-24."""

from __future__ import annotations

import json
import threading
import time

import cape_fixture as F
import pytest
from test_ui_report import _job

from sandbox_platform import objects


@pytest.fixture
def job(conn, put_object):
    return _job(conn, put_object)


@pytest.fixture
def reads(monkeypatch):
    """Every whole read of a report from the store; `reads.gate` cleared holds them inside it."""
    class Reads(list):
        gate = threading.Event()
        fail = False
    seen, real = Reads(), objects.chunks
    seen.gate.set()

    def chunks(key, *args):
        if key.endswith("cape_results.json"):
            seen.append(key)
            assert seen.gate.wait(20)
            if seen.fail:
                raise ConnectionError("the store went away")
        return real(key, *args)
    monkeypatch.setattr(objects, "chunks", chunks)
    return seen


def together(*calls):
    out = [None] * len(calls)
    threads = [threading.Thread(target=lambda i=i, c=c: out.__setitem__(i, c()), daemon=True) for i, c in enumerate(calls)]
    for t in threads:
        t.start()
    return threads, out


def tab(client, job, name="summary"):
    return client.get(f"/ui/jobs/{job}/tabs?tab={name}")


def test_readers_of_one_report_share_one_read(client, job, reads):
    reads.gate.clear()
    threads, pages = together(*[lambda: tab(client, job)] * 6)
    time.sleep(1)
    reads.gate.set()
    for t in threads:
        t.join(20)
    assert [p.status_code for p in pages] == [200] * 6 and len({p.text for p in pages}) == 1
    assert "invoice.exe" in pages[0].text
    assert len(reads) == 1


def test_a_store_that_failed_once_is_asked_again(client, job, reads):
    reads.fail = True
    assert "could not be read from the store" in tab(client, job).text
    assert client.get(f"/ui/jobs/{job}/process/10").status_code == 503
    reads.fail = False
    assert "could not be read" not in tab(client, job).text
    assert client.get(f"/ui/jobs/{job}/process/10").status_code == 200


def test_past_the_limit_the_answer_is_busy_and_not_that_there_is_no_report(client, conn, put_object, reads, monkeypatch):
    from sandbox_platform import loading
    monkeypatch.setattr(loading, "shelf", loading.Shelf(parallel=1, waiting=1, patience=0.3, kept_bytes=1 << 20))
    one, other = _job(conn, put_object), _job(conn, put_object)
    reads.gate.clear()
    threads, pages = together(lambda: tab(client, one))
    while not reads:
        time.sleep(0.01)
    page = tab(client, other)
    assert page.status_code == 200 and "busy reading other reports" in page.text and "No CAPE report" not in page.text
    fragment = client.get(f"/ui/jobs/{other}/process/10")
    assert fragment.status_code == 503 and "busy" in fragment.json()["detail"] and fragment.headers["retry-after"]
    assert client.get(f"/api/v1/jobs/{other}").status_code == 200       # the job itself needs no report
    reads.gate.set()
    threads[0].join(20)
    assert "busy" not in tab(client, other).text and "invoice.exe" in tab(client, other).text


def test_a_busy_timeline_index_is_not_reported_as_an_old_run(client, job, monkeypatch):
    from sandbox_platform import loading, timeline
    assert "predates the full timeline" not in tab(client, job, "timeline").text

    def busy(*args):
        raise loading.Busy
    monkeypatch.setattr(timeline, "_load", busy)
    page = tab(client, job, "timeline").text
    assert "busy reading other reports" in page and "predates the full timeline" not in page
    assert client.get(f"/ui/jobs/{job}/timeline").status_code == 503


# --- who asks ----------------------------------------------------------------------------------------------------

def test_visitors_together_leave_an_account_its_place(client, conn, put_object, monkeypatch):
    """Finding of 2026-12: fourteen requests of one visitor were both reads and every place to wait."""
    from conftest import owner_id
    from fastapi import Header
    from sandbox_platform import auth, loading
    from sandbox_platform.app import app
    account = "reader@example.test"

    def named(x_test_as: str | None = Header(None)) -> str | None:
        return x_test_as
    app.dependency_overrides[auth.access_identity] = named      # nobody without the header
    shared = [_job(conn, put_object) for _ in range(loading.PARALLEL + loading.WAITING)]
    conn.execute("UPDATE jobs SET visibility = 'public'")
    private = _job(conn, put_object)
    conn.execute("UPDATE jobs SET owner = %s WHERE id = %s", (owner_id(conn, account), private))

    gate, real, held = threading.Event(), objects.chunks, []

    def chunks(key, *args):
        if any(str(job) in key for job in shared):
            held.append(key)
            assert gate.wait(30)
        return real(key, *args)
    monkeypatch.setattr(objects, "chunks", chunks)
    threads, pages = together(*[lambda job=job: tab(client, job) for job in shared])
    time.sleep(1.5)
    try:
        mine = client.get(f"/ui/jobs/{private}/tabs?tab=summary", headers={"X-Test-As": account})
        assert mine.status_code == 200 and "busy" not in mine.text and "invoice.exe" in mine.text
        assert len(held) == 1       # one of the two reads is all that visitors have
    finally:
        gate.set()
        for t in threads:
            t.join(20)
    assert {p.status_code for p in pages} == {200}
    # Those that found no place were told so, and the others got the report
    assert 1 <= sum("busy reading other reports" in p.text for p in pages) < len(pages)


# --- the shelf itself --------------------------------------------------------------------------------------------

def shelf(**kw):
    from sandbox_platform import loading
    return loading.Shelf(**({"parallel": 2, "waiting": 4, "patience": 0.2, "kept_bytes": 100} | kw))


def test_what_is_kept_is_weighed_and_the_longest_unused_goes_first():
    s, read = shelf(), []

    def get(key, weight):
        def load():
            read.append(key)
            return key, weight
        return s.get(key, load)
    for key in "abc":
        get(key, 40)                    # c pushes a out
    get("b", 40)                        # used again
    get("d", 40)                        # pushes c out, not b
    get("b", 40)
    assert read == list("abcd")
    get("huge", 101)
    get("huge", 101)                    # never kept, and it pushed nothing out
    get("b", 40)
    assert read == list("abcd") + ["huge"] * 2


def test_a_read_that_raises_frees_its_place_and_keeps_nothing():
    s = shelf(parallel=1)

    def broken():
        raise ValueError
    for _ in range(3):
        with pytest.raises(ValueError):
            s.get("k", broken)
    assert s.get("k", lambda: ("v", 1)) == "v"


def test_only_so_many_threads_wait():
    from sandbox_platform import loading
    s, gate = shelf(parallel=1, waiting=2, patience=20), threading.Event()
    threads, _ = together(*[lambda: s.get("k", lambda: (gate.wait(20), 1))] * 3)
    time.sleep(0.3)
    start = time.monotonic()
    with pytest.raises(loading.Busy):
        s.get("k", lambda: ("v", 1))
    assert time.monotonic() - start < 1
    gate.set()
    for t in threads:
        t.join(20)
    assert s.get("k", lambda: ("again", 1)) is True


def test_an_ordinary_report_weighs_little():
    """Thousands of ordinary runs fit; the limit is for the few large ones."""
    from sandbox_platform import cape, loading
    raw = json.dumps(F.document()).encode()
    assert len(raw) * cape.WEIGHT * 100 < loading.KEPT_BYTES
    assert cape.MAX_RESULTS_BYTES * cape.WEIGHT <= loading.KEPT_BYTES       # the largest one can be kept too
