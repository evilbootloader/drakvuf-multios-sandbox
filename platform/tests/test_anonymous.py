"""A visitor without an account: the published analyses whose files are still kept, and signing in. Nothing else."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import uuid

import pytest
from conftest import owner_id
from test_acting import writing_routes
from test_caching import reading_routes
from test_screenshots import png
from test_tenancy import A, B

from sandbox_platform import auth
from sandbox_platform.app import app
from sandbox_platform.config import settings

pytestmark = pytest.mark.usefixtures("no_identity")

SIGN_IN = (303, "/ui/login")
#: GET routes on one job that a visitor may use when it is published, by what follows the id
OPEN = {"/ui/jobs/{job_id}" + rest for rest in (
    "", "/live", "/tabs", "/process/{seqid}", "/process/{seqid}/calls", "/call", "/signature/{index}", "/timeline",
    "/timeline/find", "/timeline/matches", "/list/{name}", "/buffer/{index}")} | {"/api/v1/jobs/{job_id}/events", "/api/v1/jobs/{job_id}/screenshot"}
JOB_ROUTES = [p for p in reading_routes() if "{job_id}" in p and "/worker/" not in p]


@pytest.fixture
def job(conn, put_object):
    """job(name, visibility, days): one of A's finished jobs, that old, with a screenshot and a file."""
    def make(name="shared.bin", visibility="public", days=0):
        job_id = uuid.uuid4()
        files = {"trace.txt": b"trace", "screenshots/000.png": png()}
        manifest = {"schema_version": 1, "truncated": False, "documents": [],
                    "artifacts": [{"name": n, "size_bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()]}
        conn.execute("INSERT INTO jobs (id, target_os, submitted_filename, state, owner, visibility, manifest, created_at)"
                     " VALUES (%s, 'ubuntu', %s, 'completed', %s, %s, %s, now() - make_interval(days => %s))",
                     (job_id, name, owner_id(conn, A), visibility, json.dumps(manifest), days))
        for path, body in files.items():
            put_object(f"results/{job_id}/{path}", body)
        return job_id
    return make


def ask(client, path, job_id):
    url = path.replace("{job_id}", str(job_id)).replace("{name}", "files").replace("{seqid}", "1").replace("{index}", "0")
    query = {"screenshot": "?name=screenshots/000.png", "artifact.zip": "?name=trace.txt", "call": "?cid=1&seqid=1",
             "find": "?q=x", "matches": "?q=x"}.get(path.rsplit("/", 1)[1], "")
    r = client.get(url + query, follow_redirects=False)
    return r.status_code, r.headers.get("location")


# --- where a visitor lands, and what the page offers ---------------------------------------------------------------

def test_the_bare_hostname_leads_to_the_published_analyses(client, job):
    job()
    r = client.get("/")
    assert (r.status_code, r.url.path) == (200, "/ui/jobs")
    assert "shared.bin" in r.text


@pytest.mark.parametrize("page", ["/ui/jobs", "/ui/login", "job"])
def test_a_visitor_is_offered_signing_in_and_neither_submit_nor_account(client, job, page):
    shared = job()
    text = client.get(f"/ui/jobs/{shared}" if page == "job" else page).text
    assert 'href="/ui/login"' in text and 'href="/ui/jobs"' in text
    for absent in ("/ui/submit", "/ui/account", "balance", "sign-out", "data-publish="):
        assert absent not in text, absent


def test_somebody_with_an_account_still_gets_the_form_and_the_whole_masthead(client):
    app.dependency_overrides[auth.access_identity] = lambda: A
    for page in ("/ui", "/ui/jobs"):
        r = client.get(page, follow_redirects=False)
        assert r.status_code == 200
        assert 'href="/ui/submit"' in r.text and 'href="/ui/account"' in r.text and 'id="balance"' in r.text
    assert 'name="target_os"' in client.get("/ui").text


# --- which analyses ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/ui/jobs", "/ui/jobs/table", "/ui/jobs?state=completed&target_os=ubuntu"])
def test_the_history_is_the_published_analyses_within_retention(client, job, path):
    job("fresh.bin", days=settings.retention_days - 1)
    job("old.bin", days=settings.retention_days + 1)
    job("private.bin", visibility="private")
    text = client.get(path).text
    assert "fresh.bin" in text and "old.bin" not in text and "private.bin" not in text
    if "table" not in path:
        assert "1–1 of 1<" in text, "the count speaks of analyses the page does not show"


def test_an_empty_history_does_not_say_that_nothing_was_submitted(client, job):
    job(visibility="private")
    text = client.get("/ui/jobs").text
    assert "No public analyses" in text and "Nothing submitted" not in text


def test_without_a_retention_window_nothing_is_too_old(client, job, monkeypatch):
    old = job("old.bin", days=4000)
    assert "old.bin" not in client.get("/ui/jobs").text
    monkeypatch.setattr(auth, "settings", dataclasses.replace(auth.settings, retention_days=0))
    assert "old.bin" in client.get("/ui/jobs").text
    assert client.get(f"/ui/jobs/{old}").status_code == 200


@pytest.mark.parametrize("who", [A, B])
def test_with_an_account_the_old_ones_stay(client, job, who):
    old = job("old.bin", days=settings.retention_days + 1)
    app.dependency_overrides[auth.access_identity] = lambda: who
    assert "old.bin" in client.get("/ui/jobs").text
    assert client.get(f"/ui/jobs/{old}").status_code == 200


# --- one analysis --------------------------------------------------------------------------------------------------

def test_a_published_report_opens_and_does_not_name_its_owner(client, conn, job):
    shared = job()
    for tab in ("overview", "artifacts", "screenshots"):
        r = client.get(f"/ui/jobs/{shared}?tab={tab}")
        assert r.status_code == 200
        assert A not in r.text and str(owner_id(conn, A)) not in r.text
    assert client.get(f"/api/v1/jobs/{shared}/screenshot?name=screenshots/000.png").content == png()
    assert '"state": "completed"' in client.get(f"/api/v1/jobs/{shared}/events").text


def test_the_inventory_finds_the_routes_there_are():
    assert OPEN <= set(JOB_ROUTES) and len(JOB_ROUTES) > len(OPEN)


@pytest.mark.parametrize("path", JOB_ROUTES)
def test_every_reading_route_is_open_for_a_published_job_or_asks_to_sign_in(client, job, path):
    """A new route is in this test at once, and has to be named in OPEN to be open."""
    answer = ask(client, path, job())
    assert (answer != SIGN_IN) if path in OPEN else (answer == SIGN_IN)


@pytest.mark.parametrize("path", JOB_ROUTES)
def test_a_private_an_old_and_an_absent_job_are_answered_alike(client, job, path):
    """To sign in, all three: which ids exist is nobody's business, and one may be the visitor's own."""
    ids = job(visibility="private"), job(days=settings.retention_days + 1), uuid.uuid4()
    assert [ask(client, path, i) for i in ids] == [SIGN_IN] * 3


@pytest.mark.parametrize("path", writing_routes() + ["/api/v1/jobs", "/api/v1/account/balance"])
def test_a_visitor_changes_nothing(client, conn, job, path):
    shared = job()
    before = conn.execute("SELECT * FROM jobs WHERE id = %s", (shared,)).fetchone()
    r = client.post(path.replace("{job_id}", str(shared)), json={}, follow_redirects=False)
    assert (r.status_code, r.headers.get("location")) == SIGN_IN
    assert conn.execute("SELECT * FROM jobs WHERE id = %s", (shared,)).fetchone() == before


@pytest.mark.parametrize("path", ["/ui/submit", "/ui/account", "/ui/plugins/ubuntu", "/api/v1/jobs"])
def test_the_rest_asks_to_sign_in(client, path):
    r = client.get(path, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == SIGN_IN


@pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"])
@pytest.mark.parametrize("who", [None, A])
def test_nobody_is_served_the_schema_of_the_api(client, path, who):
    """FastAPI's own routes, which no router's dependency is on."""
    if who:
        app.dependency_overrides[auth.access_identity] = lambda: who
    assert client.get(path, follow_redirects=False).status_code == 404
    assert any("/worker/" in p for p in app.openapi()["paths"]), "what it would have said"


@pytest.mark.parametrize("who, offered", [(A, True), (B, False)])
def test_only_the_owner_is_offered_to_unpublish(client, job, who, offered):
    shared = job()
    app.dependency_overrides[auth.access_identity] = lambda: who
    assert ('data-publish="unpublish"' in client.get(f"/ui/jobs/{shared}").text) is offered


def test_no_writing_predicate_takes_a_visitor():
    with pytest.raises(ValueError):
        auth.acts_on(auth.ANONYMOUS)
