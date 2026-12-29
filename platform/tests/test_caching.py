"""No cache in front of the API may keep one tenant's answer. Finding 27 of 2026-12-24."""

from __future__ import annotations

import datetime
import hashlib
import json
import uuid

import pytest
from conftest import owner_id
from test_screenshots import png
from test_tenancy import A, as_a, as_b  # noqa: F401

from sandbox_platform.app import app

PRIVATE = "private, no-store"
#: Routes that say something else on purpose, by the end of their path
OWN = {"events": "no-cache", "screenshot": "private, max-age=86400, immutable"}


@pytest.fixture
def job(conn, put_object):
    job_id = uuid.uuid4()
    objects = {"trace.txt": b"one tenant's trace", "screenshots/000.png": png(), "screenshots/001.png": b"not a PNG"}
    manifest = {"schema_version": 1, "truncated": False, "documents": [],
                "artifacts": [{"name": n, "size_bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in objects.items()]}
    conn.execute("INSERT INTO jobs (id, target_os, submitted_filename, state, owner, manifest) VALUES (%s, 'ubuntu', 'x', 'completed',"
                 " %s, %s)", (job_id, owner_id(conn, A), json.dumps(manifest)))
    for name, body in objects.items():
        put_object(f"results/{job_id}/{name}", body)
    return job_id


def reading_routes() -> list[str]:
    def walk(routes):
        for r in routes:
            if "GET" in (getattr(r, "methods", None) or ()):
                yield r.path
            inner = getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None)
            if inner and not getattr(r, "path", "").startswith("/ui/static"):
                yield from walk(inner)
    return sorted(set(walk(app.routes)))


@pytest.mark.parametrize("path", reading_routes())
def test_every_answer_to_a_get_is_kept_by_nobody(client, job, as_a, path):
    """Whatever it answers: a kept 404 or redirect would shut the owner out as surely as a kept 200 lets others in."""
    url = path.replace("{job_id}", str(job)).replace("{name}", "x").replace("{seqid}", "1").replace("{index}", "0")
    url = url.replace("{target_os}", "ubuntu")
    if url.endswith(("artifact.zip", "screenshot")):
        url += "?name=screenshots/000.png"
    r = client.get(url, headers=as_a, follow_redirects=False)
    assert r.headers.get("cache-control") == OWN.get(path.rsplit("/", 1)[1], PRIVATE), (url, r.status_code)


DOWNLOADS = {"artifacts.zip": 200, "artifact.zip?name=trace.txt": 200, "artifact.zip?name=nothing": 404,
             "screenshot?name=screenshots/001.png": 415, "screenshot?name=nothing": 404}


@pytest.mark.parametrize("what, status", DOWNLOADS.items())
def test_every_download_and_every_refusal_of_one(client, conn, job, as_a, as_b, what, status):
    url = f"/api/v1/jobs/{job}/{what}"
    answers = [client.get(url, headers=as_a), client.get(url, headers=as_b),
               client.get(url, headers={"Cf-Access-Jwt-Assertion": ""}, follow_redirects=False)]
    conn.execute("UPDATE jobs SET created_at = %s WHERE id = %s",
                 (datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=400), job))
    answers.append(client.get(url, headers=as_a))       # past retention
    assert [r.status_code for r in answers][:2] == [status, 404] and answers[3].status_code == 410
    assert answers[2].status_code in (303, 401)
    assert [r.headers.get("cache-control") for r in answers] == [PRIVATE] * 4


def test_the_first_and_the_later_downloads_differ_in_no_header(client, job, as_a):
    """The edge answered MISS, then BYPASS. Nothing this service sends explains that: see the report of finding 27."""
    answers = [client.get(f"/api/v1/jobs/{job}/artifacts.zip", headers=as_a) for _ in range(3)]
    assert len({tuple(sorted(r.headers.items())) for r in answers}) == 1
    assert "set-cookie" not in answers[0].headers and len({len(r.content) for r in answers}) == 1


def test_other_methods_and_static_files(client, as_a):
    assert client.post("/api/v1/account/balance", headers=as_a).headers["cache-control"] == "no-store"
    assert client.post("/api/v1/auth/login", json={"email": "x@example.test", "password": "y"}).headers["cache-control"] == PRIVATE
    static = client.get("/ui/static/app.css")
    assert static.status_code == 200 and "cache-control" not in static.headers and static.headers["etag"]
    again = client.get("/ui/static/app.css", headers={"If-None-Match": static.headers["etag"]})
    assert again.status_code == 304
