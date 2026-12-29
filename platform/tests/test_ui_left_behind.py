"""What a private report leaves in the browser after signing out (audit of 2026-12-28).

In a real browser against the real application, signed in by a cookie of its own: htmx's copies of pages in localStorage,
and the HTTP cache.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid

import pytest
from test_screenshots import png
from test_totp import _login, account, configured  # noqa: F401
from test_ui_browser import _free_port

pytest.importorskip("playwright.sync_api")

HTMX_KEY = "htmx-history-cache"


@pytest.fixture
def base(conn, configured, monkeypatch):  # noqa: F811
    """The application in a thread of this process, so that the test can count what reaches it."""
    import uvicorn

    from sandbox_platform.app import app
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    end = time.monotonic() + 20
    while not server.started and time.monotonic() < end:
        time.sleep(0.05)
    assert server.started
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(20)


@pytest.fixture
def signed_in(base, page, account):  # noqa: F811
    import httpx
    with httpx.Client(base_url=base) as client:
        r = _login(client, account[0])
        assert r.status_code == 204, r.text
        page.context.add_cookies([{"name": "sandbox_access", "value": r.cookies["sandbox_access"], "url": base,
                                   "httpOnly": True, "sameSite": "Lax"}])
    return page


@pytest.fixture
def job_id(conn, put_object, account):  # noqa: F811
    job_id, frame = uuid.uuid4(), png()
    manifest = {"schema_version": 1, "truncated": False, "documents": [],
                "artifacts": [{"name": "screenshots/000.png", "size_bytes": len(frame), "sha256": hashlib.sha256(frame).hexdigest()}]}
    conn.execute("INSERT INTO jobs (id, target_os, submitted_filename, state, owner, manifest)"
                 " VALUES (%s, 'ubuntu', 'private-sample.bin', 'completed', %s, %s)", (job_id, account[1], json.dumps(manifest)))
    put_object(f"results/{job_id}/screenshots/000.png", frame)
    return job_id


def test_no_page_of_a_report_stays_in_local_storage(signed_in, base, job_id):
    page = signed_in
    page.goto(f"{base}/ui/jobs/{job_id}")
    for tab in ("Artifacts", "Behaviour"):
        page.get_by_role("link", name=tab).first.click()
        page.wait_for_url(f"**tab={tab.lower()}")
        page.wait_for_selector(f'nav.tabs a[aria-selected="true"]:has-text("{tab}")')
    kept = page.evaluate("Object.keys(localStorage).filter(k => localStorage[k].includes('private-sample'))")
    assert kept == []
    # And "Back" still leads back, with the page's own scripts at work
    page.go_back()
    page.wait_for_selector('nav.tabs a[aria-selected="true"]:has-text("Artifacts")')
    page.get_by_role("link", name="Behaviour").first.click()
    page.wait_for_selector('nav.tabs a[aria-selected="true"]:has-text("Behaviour")')


def test_what_was_kept_before_goes_with_the_next_page(signed_in, base):
    page = signed_in
    page.goto(f"{base}/ui/jobs")
    page.evaluate(f"localStorage.setItem('{HTMX_KEY}', '[]')")
    page.goto(f"{base}/ui/submit")
    page.wait_for_load_state("load")
    assert page.evaluate(f"localStorage.getItem('{HTMX_KEY}')") is None


def test_a_frame_is_shown_from_the_cache_to_its_own_session_only(signed_in, base, job_id, monkeypatch):
    from sandbox_platform.routers import jobs
    page, asked, real = signed_in, [], jobs._for_download
    monkeypatch.setattr(jobs, "_for_download", lambda *a: asked.append(a) or real(*a))
    load = f"fetch('/api/v1/jobs/{job_id}/screenshot?name=screenshots/000.png').then(r => r.headers.get('content-type'))"
    page.goto(f"{base}/ui/submit")
    assert page.evaluate(load) == "image/png" and len(asked) == 1
    page.goto(f"{base}/ui/account")
    assert page.evaluate(load) == "image/png" and len(asked) == 1       # what the header is for: the player does not load twice
    page.click("#sign-out")
    page.wait_for_url("**/ui/login")
    page.context.clear_cookies()
    assert page.evaluate(load) == "text/html; charset=utf-8" and len(asked) == 2      # the way to the sign-in page
