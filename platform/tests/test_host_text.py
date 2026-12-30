"""What the analysis host says of a run in its own words -- commands, paths, volumes, interfaces -- is for the job's owner.
Everybody else who may read a published job has a plain sentence for the kind of failure (host_text.py)."""

from __future__ import annotations

import html
import json

import cape_fixture as F
import pytest
from conftest import owner_id
from psycopg.types.json import Jsonb
from sandbox_platform import auth
from sandbox_platform.app import app
from test_tenancy import A, B
from test_ui_report import _job, _objects

pytestmark = pytest.mark.usefixtures("no_identity")

VOLUME, PATH, DEVICE = "/dev/vg0/windows-golden-3", "/srv/sandboxd/results", "wg-exit7"
RAW = f"lvcreate of the clone snapshot exited 5\n  argv: ('lvcreate', '-s', '{VOLUME}')\n  output: {PATH}: no space"
WORDS = (VOLUME, PATH, DEVICE, "argv", "VLAN 2")
READERS = [None, B]         # without an account, and another account
ANY = ("analysis host", "Something on the analysis host failed. That says nothing about the sample.")


@pytest.fixture
def read(client):
    """read(path, who): what that reader is answered; None is a visitor."""
    def get(path: str, who: str | None):
        if who is None:
            app.dependency_overrides.pop(auth.access_identity, None)
        else:
            app.dependency_overrides[auth.access_identity] = lambda: who
        return client.get(path)
    return get


@pytest.fixture
def failed(conn):
    """failed(stage, reason, ...): A's published job that failed so."""
    def make(stage="lvm", reason=RAW, state="failed", **columns):
        columns = {"queue_reason": f"waiting for {VOLUME}", "manifest": Jsonb({
                       "schema_version": 1, "artifacts": [], "documents": [], "truncated": False, "debug": PATH,
                       "notes": f"second pass: the second run failed (CommandError: {RAW}); this is the first run"}),
                   "egress_applied": Jsonb({"mode": "offline", "exit": "offline", "interface": DEVICE, "country": None, "caveats": ["tcp-only"],
                                            "reason": "the tor of VLAN 2 could not be restarted; ran with no network instead", "table": PATH}), **columns}
        names = list(columns)
        return conn.execute(
            f"INSERT INTO jobs (target_os, submitted_filename, state, visibility, owner, egress_mode, failure_stage, failure_reason, {', '.join(names)})"
            f" VALUES ('ubuntu', 'a.bin', %s, 'public', %s, 'tor', %s, %s{', %s' * len(names)}) RETURNING id",
            (state, owner_id(conn, A), stage, reason, *columns.values())).fetchone()[0]
    return make


@pytest.mark.parametrize("who", READERS)
def test_a_stranger_reads_the_kind_of_failure_and_none_of_the_hosts_words(read, failed, who):
    job = failed()
    for tab in ("overview", "artifacts"):
        page = html.unescape(read(f"/ui/jobs/{job}?tab={tab}", who).text)
        assert "The virtual machine for it could not be made." in page
        assert not [w for w in WORDS if w in page], tab
        assert "applied: offline" in page or tab != "overview"
    if who:
        body = read(f"/api/v1/jobs/{job}", who).json()
        assert not [w for w in WORDS if w in json.dumps(body)]
        assert (body["failure_stage"], body["failure_reason"]) == ("cloning", "The virtual machine for it could not be made.")
        assert body["egress_applied"] == {"mode": "offline", "exit": "offline", "country": None, "caveats": ["tcp-only"],
                                          "reason": "the analysis host could not give it the way out it asked for"}
        assert set(body["manifest"]) == {"schema_version", "artifacts", "documents", "truncated"}


def test_the_owner_reads_them_as_they_are(read, failed):
    job = failed()
    body = read(f"/api/v1/jobs/{job}", A).json()
    assert (body["failure_stage"], body["failure_reason"]) == ("lvm", RAW)
    assert body["egress_applied"]["interface"] == DEVICE and VOLUME in body["manifest"]["notes"] and VOLUME in body["queue_reason"]
    page = html.unescape(read(f"/ui/jobs/{job}", A).text)
    assert RAW in page and "VLAN 2" in page


@pytest.mark.parametrize("stage, reason, said", [
    ("sandboxd", f"EgressUnavailable: exit '{DEVICE}'", ("preparing", "The network it asked for could not be set up.")),
    ("sandboxd", f"HTTPStatusError: https://store/{PATH}?X-Amz-Signature=1", ANY),
    ("injector writefile", RAW, ("preparing", "The sample could not be placed in the virtual machine.")),
    (f"lvremove of '{VOLUME}'", RAW, ("cloning", "The virtual machine for it could not be made.")),
    ("a stage of tomorrow", RAW, ANY),
    (None, RAW, ANY),
    (f"lvremove of '{VOLUME}'", None, ("cloning", "The virtual machine for it could not be made.")),
])
def test_every_kind_has_a_sentence_and_an_unknown_one_too(stage, reason, said):
    from sandbox_platform import host_text
    assert host_text.failure(stage, reason) == said


@pytest.mark.parametrize("stage, reason, state", [("queued", "no_gpu", "rejected"), ("executing", "lease_expired", "interrupted"),
                                                  (None, None, "completed")])
def test_what_the_platform_says_itself_is_for_everybody(read, failed, stage, reason, state):
    body = read(f"/api/v1/jobs/{failed(stage, reason, state)}", B).json()
    assert (body["failure_stage"], body["failure_reason"]) == (stage, reason)


def test_an_exception_in_the_report_is_its_name_only(read, conn, put_object):
    doc = F.document()
    doc["incomplete"] = [{"what": "`network` of this report", "why": f"making it failed: FileNotFoundError, [Errno 2] No such file: '{PATH}/x'"}]
    doc["dropped"][0]["scan_error"] = f"OSError: [Errno 5] {PATH}/y"
    job = _job(conn, put_object, objects=_objects(doc))
    conn.execute("UPDATE jobs SET visibility = 'public', owner = %s WHERE id = %s", (owner_id(conn, A), job))
    for who in (*READERS, A):
        page = html.unescape(read(f"/ui/jobs/{job}?tab=dropped", who).text)
        assert "making it failed: FileNotFoundError" in page and "OSError" in page
        assert (PATH in page) is (who == A)
