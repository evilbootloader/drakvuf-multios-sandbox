"""An admission reads a whole sample: few at a time, and nobody's database connection meanwhile.

`/uploaded` and `/second-run` hashed the object inside a pooled connection, with no limit on how many did, so ten calls of
one account left none for anybody else, the heartbeats of running jobs among them (audit of 2026-12, F-21dc18469b).
"""

from __future__ import annotations

import threading
import time

import httpx
import pytest
from test_jobs_api import REGISTRATION
from test_second_pass import finished
from test_state_races import FREE, create, host, post, row  # noqa: F401 - a fixture among them
from test_tenancy import as_a, as_b  # noqa: F401 - fixtures
from test_ui_report import _job

from sandbox_platform import db, objects


@pytest.fixture
def slow(monkeypatch):
    """`objects.inspect` as a large sample makes it: in there until `slow.gate` opens. `slow.keys` is what it read."""
    class Slow:
        gate, keys, inside = threading.Event(), [], threading.Semaphore(0)
    real = objects.inspect

    def inspect(key, *args):
        Slow.keys.append(key)
        Slow.inside.release()
        assert Slow.gate.wait(30)
        return real(key, *args)
    monkeypatch.setattr(objects, "inspect", inspect)
    yield Slow
    Slow.gate.set()


class Calls:
    """Requests in threads of their own; `answers()` waits for all of them."""

    def __init__(self, *calls):
        self.got = [None] * len(calls)
        self.threads = [threading.Thread(target=lambda i=i, c=c: self.got.__setitem__(i, c()), daemon=True)
                        for i, c in enumerate(calls)]
        for t in self.threads:
            t.start()

    def answers(self):
        for t in self.threads:
            t.join(40)
        return self.got


def test_many_admissions_leave_a_connection_for_everybody_else(client, conn, put_object, host, as_a, slow):
    """More at once than the pool has connections, of one job, and the host's heartbeat among those who need one."""
    running = create(client, as_a, put_object)
    slow.gate.set()
    assert post(client, f"jobs/{running}/uploaded", as_a).json()["state"] == "queued"
    assert post(client, "worker/claim", host, **FREE).json()["job_id"] == running
    slow.gate.clear()

    job = create(client, as_a, put_object)
    calls = Calls(*[lambda: post(client, f"jobs/{job}/uploaded", as_a)] * (db.get_pool().max_size + 2))
    assert slow.inside.acquire(timeout=10) and slow.inside.acquire(timeout=10)      # `running`'s, then this job's
    time.sleep(0.5)

    start = time.monotonic()
    assert post(client, f"worker/jobs/{running}/heartbeat", host, free_mib=0).status_code == 200
    assert client.get(f"/api/v1/jobs/{job}", headers=as_a).json()["state"] == "received"
    assert time.monotonic() - start < 3

    slow.gate.set()
    codes = sorted(r.status_code for r in calls.answers())
    assert codes[0] == 200 and set(codes[1:]) <= {409, 429}
    assert row(conn, job, "state") == "queued"


def test_a_job_is_admitted_once_at_a_time_and_the_other_call_may_ask_again(client, conn, put_object, host, as_a, slow):
    job = create(client, as_a, put_object)
    first = Calls(lambda: post(client, f"jobs/{job}/uploaded", as_a))
    assert slow.inside.acquire(timeout=10)
    again = post(client, f"jobs/{job}/uploaded", as_a)
    assert again.status_code == 429 and int(again.headers["Retry-After"]) > 0
    assert row(conn, job, "state") == "received"
    slow.gate.set()
    assert first.answers()[0].json()["state"] == "queued"
    assert len(slow.keys) == 1
    # It is told what became of the job, as ever
    assert post(client, f"jobs/{job}/uploaded", as_a).status_code == 409


def test_one_tenant_has_its_share_and_the_others_theirs(client, conn, put_object, host, as_a, as_b, slow, monkeypatch):
    from sandbox_platform import loading
    from sandbox_platform.routers import jobs
    monkeypatch.setattr(jobs, "_admissions", loading.Gate(parallel=3, each=2))
    mine, theirs = ([create(client, who, put_object) for _ in range(3)] for who in (as_a, as_b))
    held = Calls(*[lambda j=j: post(client, f"jobs/{j}/uploaded", as_a) for j in mine[:2]])
    assert all(slow.inside.acquire(timeout=10) for _ in range(2))

    third = post(client, f"jobs/{mine[2]}/uploaded", as_a)
    assert third.status_code == 429 and third.headers["Retry-After"]
    # Whose job it is comes first: a full house is no way to learn that somebody else's exists
    assert post(client, f"jobs/{theirs[0]}/uploaded", as_a).status_code == 404

    other = Calls(lambda: post(client, f"jobs/{theirs[0]}/uploaded", as_b))
    assert slow.inside.acquire(timeout=10)
    full = post(client, f"jobs/{theirs[1]}/uploaded", as_b)
    assert full.status_code == 503 and full.headers["Retry-After"]
    assert {row(conn, j, "state") for j in mine + theirs} == {"received"}

    slow.gate.set()
    assert [r.json()["state"] for r in held.answers() + other.answers()] == ["queued"] * 3
    # The refused ones lost nothing: the same request admits them
    assert post(client, f"jobs/{mine[2]}/uploaded", as_a).json()["state"] == "queued"
    assert post(client, f"jobs/{theirs[1]}/uploaded", as_b).json()["state"] == "queued"


def test_a_refused_second_run_made_no_job_and_works_when_asked_again(client, conn, put_object, worker_headers, slow):
    slow.gate.set()
    first = finished(client, conn, put_object, worker_headers)["job_id"]
    slow.gate.clear()
    slow.keys.clear()
    while slow.inside.acquire(blocking=False):
        pass

    def again():
        return client.post(f"/api/v1/jobs/{first}/second-run")
    held = Calls(again)
    assert slow.inside.acquire(timeout=10)
    before = conn.execute("SELECT count(*) FROM jobs").fetchone()[0]
    refused = again()
    assert refused.status_code == 429 and refused.headers["Retry-After"]
    assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == before and len(slow.keys) == 1

    slow.gate.set()
    assert held.answers()[0].json()["state"] == "queued"
    assert again().json()["state"] == "queued"
    assert conn.execute("SELECT count(*) FROM jobs WHERE state = 'received'").fetchone()[0] == 0


def test_no_request_holds_a_connection_while_it_asks_the_store(client, conn, put_object, worker_headers, monkeypatch):
    """Every route a caller can reach that asks the store. Not `/worker/claim`: it holds the head of the queue and its
    connection on purpose, for at most 30 s, and only an analysis host's credential gets there."""
    client.post("/api/v1/worker/register", headers=worker_headers, json=REGISTRATION)
    pool, here = db.get_pool(), threading.local()
    taking = pool.connection

    class Counted:
        def __init__(self, *args, **kw):
            self.inner = taking(*args, **kw)

        def __enter__(self):
            here.held = getattr(here, "held", 0) + 1
            return self.inner.__enter__()

        def __exit__(self, *exc):
            here.held -= 1
            return self.inner.__exit__(*exc)
    monkeypatch.setattr(pool, "connection", Counted)
    asked, holding = set(), set()
    for name in ("head", "_get", "range_bytes"):        # every read there is goes through one of them
        def ask(*args, name=name, real=getattr(objects, name)):
            asked.add(name)
            if getattr(here, "held", 0):
                holding.add((name, args[0]))
            return real(*args)
        monkeypatch.setattr(objects, name, ask)

    first = finished(client, conn, put_object, worker_headers)["job_id"]            # /uploaded
    assert client.post(f"/api/v1/jobs/{first}/second-run").status_code == 201
    assert client.get(f"/api/v1/jobs/{first}/artifact.zip?name=hints.txt").status_code == 200
    report = _job(conn, put_object)
    for path in ("?tab=timeline", "/tabs?tab=screenshots", "/process/10", "/process/10/calls?category=network",
                 "/call?seqid=10&cid=3", "/timeline/find?q=connect", "/timeline/matches?q=203.0.113.7"):
        assert client.get(f"/ui/jobs/{report}{path}").status_code == 200, path
    assert asked == {"head", "_get", "range_bytes"} and not holding


# --- the gate itself ------------------------------------------------------------------------------------------------

def test_a_gate_lets_one_caller_wait_without_keeping_the_others_out():
    from sandbox_platform import loading
    gate, leave, inside = loading.Gate(3, 2, 2, 1, 5.0), threading.Event(), threading.Semaphore(0)

    def hold(who):
        try:
            with gate.place(who):
                inside.release()
                leave.wait(20)
            return "in"
        except loading.Busy as exc:
            return "mine" if exc.mine else "all"
    held = Calls(*[lambda: hold("a")] * 2)
    assert all(inside.acquire(timeout=5) for _ in range(2))
    waiting = Calls(lambda: hold("a"))              # past its share: it waits, and one of a caller's may
    time.sleep(0.3)
    start = time.monotonic()
    assert hold("a") == "mine" and time.monotonic() - start < 1
    other = Calls(lambda: hold("b"))
    assert inside.acquire(timeout=5)                # the place that is left is not for "a"
    more = Calls(lambda: hold("c"))
    time.sleep(0.3)
    assert hold(None) == "all"                      # nobody's: held to the totals, and two wait already
    leave.set()
    assert [c.answers() for c in (held, waiting, other, more)] == [["in"] * 2, ["in"], ["in"], ["in"]]
    assert not gate._inside and not gate._waiters   # callers that left are not kept


def test_a_gate_gives_the_place_back_when_the_work_fails():
    from sandbox_platform import loading
    gate = loading.Gate(1, 1)
    for _ in range(3):
        with pytest.raises(ValueError):
            with gate.place("a"):
                with pytest.raises(loading.Busy):
                    with gate.place("b"):
                        pass
                raise ValueError


# --- the command-line client ------------------------------------------------------------------------------------------

def test_submit_asks_again_when_the_server_has_no_place(monkeypatch, capsys):
    import submit
    answers = [httpx.Response(429, headers={"Retry-After": "5"}, json={"detail": "being admitted right now"}),
               httpx.Response(503, headers={"Retry-After": "7"}, json={"detail": "too many"}),
               httpx.Response(200, json={"state": "queued"})]
    slept = []
    monkeypatch.setattr(submit.time, "sleep", slept.append)
    s = submit.Submitter("http://platform.invalid")
    s.http = httpx.Client(base_url="http://platform.invalid", transport=httpx.MockTransport(lambda r: answers.pop(0)))
    assert s.admit("J") == {"state": "queued"} and slept == [5, 7]
    assert "being admitted right now" in capsys.readouterr().out

    # A refusal that waiting does not change is one at once, and nobody asks for ever
    for code, headers in ((409, {}), (503, {"Retry-After": "600"})):
        s.http = httpx.Client(base_url="http://platform.invalid", transport=httpx.MockTransport(
            lambda r, code=code, headers=headers: httpx.Response(code, headers=headers, json={"detail": "no"})))
        with pytest.raises(httpx.HTTPStatusError):
            s.admit("J")
    assert slept == [5, 7]
