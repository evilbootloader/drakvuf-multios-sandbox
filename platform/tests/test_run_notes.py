"""What limits a run is said above every tab, in plain words: until 2026-12-29 the manifest's notes were on the page as JSON
in a closed element of the Artifacts tab only, and a recording that had crashed looked like a quiet sample."""

from __future__ import annotations

import html
import json
import re

import cape_fixture as F
import pytest
from conftest import owner_id
from sandbox_platform import auth
from sandbox_platform.app import app
from test_tenancy import A, B
from test_ui_report import TABS, _job, _objects

START = "the sample was not seen to start: traced for 125s from DRAKVUF's start"
CRASHED = "drakvuf exited -11; see trace.stderr"
FAILED = "postprocessing: capa_analysis (MemoryError: /srv/sandboxd/x), report failed; see sandboxd's log on Dom0"
MISSING = f"not complete: 3 of 1027 files not uploaded (extracted: 3); 1 of them larger than the 9 bytes the platform takes as one file: '{F.HOSTILE}' (10 bytes)"
CUT = "not complete: the trace (the analysis machine crashed after 30 of 120 s, and the trace ends there)"
#: What an ordinary run can have
ORDINARY = ("procdumps: 3 dumps of processes not the sample's left out",
            "second run available: 4 functions found in this run's memory that the file did not have (hints.txt)",
            "second run of 5d0c1f6a-0000-4000-8000-000000000000, with 4 functions found in its memory to hook. One whose code is not the same",
            "second pass: not made, the first run's memory showed no function the hook list knows that the file did not")


@pytest.fixture
def page(client, conn, put_object):
    """page(notes, tab, ...): the job page as text, and as it was sent."""
    def get(notes, tab="overview", report=True, who=A, **manifest):
        job = _job(conn, put_object, objects=_objects() if report else {"trace.log.gz": b"x"})
        stored = conn.execute("SELECT manifest FROM jobs WHERE id = %s", (job,)).fetchone()[0]
        conn.execute("UPDATE jobs SET manifest = %s, visibility = 'public', owner = %s WHERE id = %s",
                     (json.dumps({**stored, "notes": notes, **manifest}), owner_id(conn, A), job))
        app.dependency_overrides[auth.access_identity] = lambda: who
        answer = client.get(f"/ui/jobs/{job}/tabs?tab={tab}")
        assert answer.status_code == 200
        return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", answer.text)).split()), answer.text
    return get


@pytest.mark.parametrize("tab", TABS)
def test_what_limits_a_run_stands_above_every_tab(page, tab):
    text, sent = page("; ".join((START, CRASHED, FAILED, MISSING)), tab)
    assert sent.index("Read this run with care.") < sent.index('<nav class="tabs"')
    for said in ("The sample was not seen to start.", "did not end as it should (exit code -11)", "A step of making the report failed",
                 "3 of the 1027 files of this run were not uploaded"):
        assert said in text, said
    assert F.HOSTILE not in sent and "capa_analysis (MemoryError" in text, "the owner has the host's line too, escaped"


def test_the_hosts_line_is_the_owners(page):
    text, _ = page(FAILED, who=B)
    assert "A step of making the report failed" in text and "As the analysis host wrote it" not in text
    assert "capa_analysis" not in text and "/srv/sandboxd" not in text


@pytest.mark.parametrize("notes", [None, *ORDINARY, "; ".join(ORDINARY)])
def test_an_ordinary_run_says_nothing(page, notes):
    assert "Read this run with care" not in page(notes)[0]


@pytest.mark.parametrize("notes, said", [
    ("a note of tomorrow", "that this page has no words for"),
    ("drakvuf exited None (timed out); see trace.stderr", "(it left no exit code)"),
    ("second pass: the second run failed (CloneError: x; y); this is the first run", "The second run failed or was not whole."),
    ("second pass: not made, the first clone did not go away cleanly; the lines are kept (hints.txt)", "was not made."),
    ("postprocessing exited -9; derived data may be incomplete", "A step of making the report failed"),
    ("postprocessing stopped at its 1800s budget; derived data may be incomplete", "took too long and was stopped"),
    ("archive: 2 files left out: a, b", "2 of the files in the submitted archive"),
    (["not", "a", "text"], None),
])
def test_every_note_has_its_sentence(page, notes, said):
    text, _ = page(notes)
    assert (said in text) if said else "Read this run with care" not in text


def test_what_was_cut_is_in_the_report_and_said_here_only_without_one(page):
    assert "Read this run with care" not in page(CUT)[0]
    assert "there is no report that says what" in page(CUT, report=False)[0]


def test_files_that_are_missing_are_said_without_a_note_too(page):
    assert "Not every file of this run was uploaded." in page(None, truncated=True)[0]


def test_the_api_has_the_sentences_and_keeps_the_line_for_the_owner(client, conn, put_object):
    job = _job(conn, put_object)
    conn.execute("UPDATE jobs SET manifest = manifest || %s::jsonb, visibility = 'public', owner = %s WHERE id = %s",
                 (json.dumps({"notes": CRASHED}), owner_id(conn, A), job))
    for who, notes in ((A, CRASHED), (B, None)):
        app.dependency_overrides[auth.access_identity] = lambda who=who: who
        body = client.get(f"/api/v1/jobs/{job}").json()
        assert len(body["run_notes"]) == 1 and "exit code -11" in body["run_notes"][0]
        assert body["manifest"].get("notes") == notes
