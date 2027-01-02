"""A run whose recording is not whole is never plain Clean: not in the database, the API, the history or on its page.

The host's half is `sandboxd/tests/test_recording.py`. It runs every case with sandboxd's own code and leaves what that
sent in `recordings.json`; here that goes through the real `/complete`, and the report into the store.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import uuid
from pathlib import Path

import pytest
from conftest import enqueue, owner_id
from sandbox_platform import cape, host_text, verdict
from sandbox_platform.enums import MalStatus
from test_worker_api import FREE_MIB, SMALL_MIB, claim

HERE = Path(__file__).resolve().parent
SENT = json.loads((HERE / "recordings.json").read_text())
MIGRATION = HERE.parent / "migrations" / "0025_recording_incomplete.sql"
WHOLE = ("exit 0", "ended early", "a PID used again", "exit 0, almost 4", "a dump, its log unread", "a dump, a failure unread")
#: That something is missing is in no note of a host from before
UNSAID = ("a missing dump", "an empty dump", "another's dump", "an empty dump, its log unread", "no dump, its failure unread")
CASES = [(os_, case) for os_ in ("ubuntu", "windows")
         for case in ("exit 0", "exit 7", "exit 7, malicious", "exit 7, nothing matched", "a crash", "a missing dump", "ended early",
                      "cancelled", "cancelled and killed", "an empty dump", "another's dump", "a PID used again", "exit 0, almost 4",
                      "exit 7, almost 4", "an empty dump, its log unread", "no dump, its failure unread", "a dump, its log unread",
                      "a dump, a failure unread")]


def text_of(page: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page)).split())


@pytest.fixture
def ended(client, conn, worker_headers, put_object):
    """ended(os, body, report): a job that a host took, ran and completed with this; its id."""
    def run(os_: str, body: dict, report: dict | None) -> str:
        enqueue(conn, os_, SMALL_MIB)
        job = claim(client, worker_headers, free_mib=FREE_MIB).json()["job_id"]
        for state in ("preparing", "executing", "collecting", "cleaning"):
            assert client.post(f"/api/v1/worker/jobs/{job}/state", headers=worker_headers, json={"state": state}).status_code == 204
        body = json.loads(json.dumps(body))
        if report is not None:
            stored = json.dumps(report).encode()
            prefix = conn.execute("SELECT key_prefix FROM jobs WHERE id = %s", (uuid.UUID(job),)).fetchone()[0]
            put_object(f"{prefix}results/{job}/cape_results.json", stored)
            body["manifest"]["artifacts"] = [{"name": "cape_results.json", "size_bytes": len(stored), "sha256": hashlib.sha256(stored).hexdigest()}]
        answer = client.post(f"/api/v1/worker/jobs/{job}/complete", headers=worker_headers, json=body)
        assert answer.status_code == 204, answer.text
        return job
    return run


def everywhere(client, conn, job) -> dict:
    """The word and whether the recording is whole, by each who says it."""
    row = conn.execute("SELECT malstatus, recording_incomplete FROM jobs WHERE id = %s", (uuid.UUID(job),)).fetchone()
    detail = client.get(f"/api/v1/jobs/{job}").json()
    [listed] = [j for j in client.get("/api/v1/jobs").json() if j["id"] == job]
    [shown] = [r for r in re.findall(r"<tr.*?</tr>", client.get("/ui/jobs").text, re.S) if job in r]
    page = client.get(f"/ui/jobs/{job}").text
    head = page.split('class="facts"', 1)[1].split("</dl>\n</div>", 1)[0]

    def word(fragment):
        return (re.findall(r'<span class="word">([^<]*)</span>', fragment) or [None])[0]
    for fragment in (shown, head):
        assert word(fragment) is None or f'data-status="{word(fragment)}"' in fragment
    return {"database": tuple(row), "api": (detail["malstatus"], detail["recording_incomplete"]),
            "api list": (listed["malstatus"], listed["recording_incomplete"]),
            "history": (word(shown), "ncomplete" in text_of(shown)), "page": (word(head), "Recording not complete" in text_of(head))}


@pytest.mark.parametrize("os_, case", CASES)
def test_each_case_is_the_same_wherever_it_is_said(client, conn, ended, os_, case):
    sent = SENT[f"{os_}: {case}"]
    job = ended(os_, sent["complete"], sent["report"])
    want = ("Clean", False) if case in WHOLE else ("Malicious" if case == "exit 7, malicious" else "Incomplete", True)
    said = everywhere(client, conn, job)
    assert set(said.values()) == {want}, said

    listed = {v: job in client.get(f"/ui/jobs?verdict={v}").text for v in ("Malicious", "Suspicious", "Clean", "Undetected", "Incomplete")}
    assert [v for v, there in listed.items() if there] == [want[0]]
    page = text_of(client.get(f"/ui/jobs/{job}").text)
    assert ("The recording of this run is not complete." in page) is want[1]
    assert client.get(f"/api/v1/jobs/{job}").json()["state"] == ("cancelled" if case.startswith("cancelled") else "completed")


@pytest.mark.parametrize("os_", ["ubuntu", "windows"])
@pytest.mark.parametrize("case, said, not_said", [
    ("exit 7", ("DRAKVUF, which records the sample, did not end as it should (exit code 7).", "the last files and memory dumps may be missing",
                "no dump of it"), ()),
    ("a crash", ("(exit code -11)", "DRAKVUF crashed (signal 11) after 37 of 120 s"), ()),
    ("a missing dump", ("the memory of processes of the sample, among them s.exe", "no dump of it"), ("did not end as it should",)),
    ("cancelled", ("it was ended on request after 37 of 120 s", "This job was terminated."), ("did not end as it should", "crashed")),
    ("cancelled and killed", ("the run was ended before DRAKVUF was done with them",), ("did not end as it should", "crashed")),
    ("exit 0", (), ("not complete", "Read this run with care")),
    ("ended early", (), ("not complete", "Read this run with care", "no dump of it")),
])
def test_the_page_says_what_is_missing_and_blames_nobody_for_a_request(client, conn, ended, os_, case, said, not_said):
    sent = SENT[f"{os_}: {case}"]
    page = text_of(client.get(f"/ui/jobs/{ended(os_, sent['complete'], sent['report'])}").text)
    assert [s for s in said if s not in page] == [] and [s for s in not_said if s in page] == []


def test_what_is_missing_of_the_recording_comes_first(client, conn, ended):
    """Five entries are shown and the others are behind a click: the one that changes the verdict is not among those."""
    sent = json.loads(json.dumps(SENT["windows: a missing dump"]))
    others = [{"what": f"list {n}", "why": "cut", "limit": 1, "count": 1} for n in range(20)]
    sent["report"]["incomplete"] = others + sent["report"]["incomplete"]
    page = client.get(f"/ui/jobs/{ended('windows', sent['complete'], sent['report'])}").text
    assert page.index("the memory of processes of the sample") < page.index("list 0") < page.index("16 more")


def test_a_run_without_a_report_says_it_too(client, conn, ended):
    """Making the report failed as well: no score and no word, and it is no run like another."""
    body = {k: v for k, v in SENT["windows: exit 7"]["complete"].items() if k != "score"}
    job = ended("windows", body, None)
    said = everywhere(client, conn, job)
    assert set(said.values()) == {(None, True)}, said
    assert "did not end as it should (exit code 7)" in text_of(client.get(f"/ui/jobs/{job}").text)


# --- a host from before the field -------------------------------------------------------------------------------------

def from_before(sent: dict) -> dict:
    """The same run as sandboxd of 2026-12-30 sent it: CAPE's word, and nothing about the recording but the notes."""
    old = json.loads(json.dumps(sent))
    del old["complete"]["recording_incomplete"]
    old["report"].pop("recording_incomplete", None)
    word = "Clean" if old["report"]["malscore"] else "Undetected"
    if old["report"]["malstatus"] == "Incomplete":
        old["report"]["malstatus"] = old["complete"]["score"]["malstatus"] = word
        del old["complete"]["score"]["incomplete"]
    for entry in old["report"].get("incomplete", ()):
        entry.pop("recording", None)
    return old


@pytest.mark.parametrize("os_, case", CASES)
def test_an_old_host_still_completes_and_its_notes_are_read(client, conn, ended, os_, case):
    old = from_before(SENT[f"{os_}: {case}"])
    if case == "cancelled and killed":
        old["complete"]["manifest"]["notes"] = "drakvuf exited -9 (timed out); see trace.stderr"
    said = everywhere(client, conn, ended(os_, old["complete"], None if case == "cancelled and killed" else old["report"]))
    whole = case in (*WHOLE, *UNSAID)
    want = ("Clean", False) if whole else ("Malicious" if case == "exit 7, malicious" else "Incomplete", True)
    assert set(said.values()) == {want}, said


def test_a_number_without_a_word_is_read_as_it_is_shown(client, conn, ended):
    """3.96 is shown as 4.0. With CAPE's word it was Clean, and is Incomplete; of a script, which CAPE gives no word, it is
    Suspicious. Only the host knows which of the two it was."""
    sent = json.loads(json.dumps(SENT["windows: exit 7, almost 4"]))
    assert sent["complete"]["score"] == {"malscore": 3.96, "malstatus": None, "incomplete": True}
    del sent["complete"]["score"]["incomplete"]
    sent["report"]["malstatus"] = None
    said = everywhere(client, conn, ended("windows", sent["complete"], sent["report"]))
    row = said.pop("database")
    assert row == (None, True) and set(said.values()) == {("Suspicious", True)}, said


@pytest.mark.parametrize("word, want", [("Malicious", "Malicious"), ("Clean", "Incomplete"), ("Incomplete", "Incomplete"), (None, "Incomplete")])
def test_the_score_can_say_incomplete_by_itself(client, conn, ended, word, want):
    """The mark is about the word that is not there. One that is there is read, and the flag beside the score follows."""
    sent = json.loads(json.dumps(SENT["windows: exit 0"]))
    sent["complete"]["score"] = {"malscore": 3.96, "malstatus": word, "incomplete": True}
    sent["complete"]["recording_incomplete"] = word is not None
    row = conn.execute("SELECT malstatus, recording_incomplete FROM jobs WHERE id = %s",
                       (uuid.UUID(ended("windows", sent["complete"], None)),)).fetchone()
    assert row == (want, True)


def test_the_field_wins_over_the_notes(client, conn, ended):
    """A sample chooses names that a note can have in it. What the host says of the recording is not read out of them."""
    sent = json.loads(json.dumps(SENT["windows: exit 0"]))
    sent["complete"]["manifest"]["notes"] = "not complete: 1 of 9 files not uploaded (extracted: 1); drakvuf exited 7"
    said = everywhere(client, conn, ended("windows", sent["complete"], sent["report"]))
    assert set(said.values()) == {("Clean", False)}, said


# --- the word, and the rows there are ---------------------------------------------------------------------------------

@pytest.mark.parametrize("score, said, want", [
    (0.0, None, "Incomplete"), (3.9, None, "Incomplete"), (4.0, None, "Suspicious"), (10.0, None, "Malicious"),
    (0.0, "Undetected", "Incomplete"), (2.0, "Clean", "Incomplete"), (5.0, "Suspicious", "Suspicious"),
    (9.0, "Malicious", "Malicious"), (0.0, "Failed", "Failed"), (None, None, None)])
def test_the_word_of_a_run_whose_recording_is_not_whole(score, said, want):
    assert verdict.word(score, said, incomplete=True) == want
    report = cape.parse(json.dumps({"malscore": score, "malstatus": said, "recording_incomplete": True}).encode()).report
    assert (report.malstatus, report.recording_incomplete) == (want, True)


def test_the_database_takes_no_clean_run_with_part_of_a_recording(conn):
    import psycopg
    for status, incomplete in (("Clean", True), ("Undetected", True), ("Incomplete", False)):
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, malscore, malstatus, recording_incomplete, owner)"
                         " VALUES ('windows', 'a', 'completed', 1, %s, %s, %s)", (status, incomplete, owner_id(conn)))


NOTES = [
    None, "", "procdumps: 3 dumps of processes not the sample's left out",
    "drakvuf exited 7; see trace.stderr", "drakvuf exited -11; see trace.stderr", "drakvuf exited None (timed out); see trace.stderr",
    "the sample was not seen to start: traced for 125s from DRAKVUF's start; drakvuf exited 3; see trace.stderr",
    "the sample was not seen to start: traced for 125s from DRAKVUF's start", "the sample was not seen to start before the trace was ended",
    "not complete: the trace (it was ended at its size limit)", "not complete: the packet capture (it was ended at its size limit)",
    "not complete: the sample's start (the trace has no record of it)", "archive: 2 files left out: a, b; not complete: the trace (x)",
    "not complete: functions only in the sample's memory (the search failed)", "not complete: 3 of 9 files not uploaded (extracted: 3)",
    "postprocessing: capa_analysis (MemoryError), report failed", "second pass: the second run failed (CommandError: drakvuf exited 7); this is the first run",
    "a file called drakvuf exited 7", "line one\ndrakvuf exited 7",
]


def test_the_migration_reads_the_rows_of_before(conn):
    """The jobs of a database at 0024, and what each is afterwards. Their other columns are as they were."""
    rows = [(notes, score, said) for notes in NOTES for score, said in (
        (0.5, "Clean"), (0.0, "Undetected"), (8.0, "Malicious"), (5.0, "Suspicious"), (1.5, None), (4.0, None), (9.0, None), (None, None))]
    owner = owner_id(conn)
    with conn.transaction(force_rollback=True):
        conn.execute("ALTER TABLE jobs DROP COLUMN recording_incomplete, DROP CONSTRAINT jobs_malstatus_check,"
                     " ADD CONSTRAINT jobs_malstatus_check CHECK (malstatus IN ('Malicious', 'Suspicious', 'Clean', 'Undetected', 'Failed'))")
        for n, (notes, score, said) in enumerate(rows):
            manifest = {"schema_version": 1, "artifacts": [], **({"notes": notes} if notes is not None else {})}
            conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, malscore, malstatus, manifest, owner, updated_at)"
                         " VALUES ('windows', %s, 'completed', %s, %s, %s, %s, '2026-11-01')", (str(n), score, said, json.dumps(manifest), owner))
        # Without a manifest, and with one that is no object
        for manifest in (None, '"drakvuf exited 7"', '["drakvuf exited 7"]', '{"notes": 7}'):
            conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, malscore, malstatus, manifest, owner, updated_at)"
                         " VALUES ('ubuntu', 'odd', 'completed', 1, 'Clean', %s, %s, '2026-11-01')", (manifest, owner))
        conn.execute(MIGRATION.read_text())
        after = conn.execute("SELECT submitted_filename, malscore, malstatus, recording_incomplete, manifest, updated_at::date::text FROM jobs").fetchall()
    odd = [r for r in after if r[0] == "odd"]
    assert len(odd) == 4 and {(r[2], r[3], r[5]) for r in odd} == {("Clean", False, "2026-11-01")}
    assert len(after) == len(rows) + 4
    for name, score, status, incomplete, manifest, updated in (r for r in after if r[0] != "odd"):
        notes, before, said = rows[int(name)]
        # The same answer that `/complete` gives a host from before the field
        assert incomplete is host_text.recording_incomplete(manifest), notes
        assert score == before and updated == "2026-11-01"
        # Any other word stays as it was sent, and none stays none: verdict.py reads it
        now = verdict.word(before, said, incomplete=incomplete)
        assert status == ("Incomplete" if now == "Incomplete" else said), (notes, before, said)
    assert {rows[int(r[0])][0] for r in after if r[0] != "odd" and r[3]} == set(NOTES[3:13])


def test_a_report_of_before_says_what_its_row_says(conn):
    """Its entries have no `recording`: those about the trace are known by what they are of."""
    for what, why, incomplete in (
            ("the trace", "x", True), ("the sample's start", "x", True), ("the trace of a file called the trace", "x", False),
            ("the packet capture", "it was ended at its size limit; later traffic is not in it", True),
            # It is there, and only its reading was cut (sandboxd's pcap.py)
            ("the packet capture", "reading it was ended after 9 packets, for its time (seconds)", False)):
        report = cape.parse(json.dumps({"malscore": 1.0, "malstatus": "Clean", "incomplete": [{"what": what, "why": why}]}).encode()).report
        assert (report.recording_incomplete, report.malstatus) == (incomplete, "Incomplete" if incomplete else "Clean"), what


def test_scores_that_are_filled_in_later_are_no_exception(conn, put_object):
    import backfill_scores
    from test_ui_report import _job
    for name, flagged in (("exit 0", False), ("exit 7", True), ("exit 7, malicious", True)):
        report = SENT[f"windows: {name}"]["report"]
        job = _job(conn, put_object, objects={"cape_results.json": json.dumps(report).encode()})
        assert backfill_scores.backfill(conn)["scored"] == 1
        assert conn.execute("SELECT malstatus, recording_incomplete FROM jobs WHERE id = %s", (job,)).fetchone() == (report["malstatus"], flagged)
    # The row knew it from its notes, and the report is one of before
    job = _job(conn, put_object, objects={"cape_results.json": json.dumps({"malscore": 1.0, "malstatus": "Clean"}).encode()})
    conn.execute("UPDATE jobs SET recording_incomplete = true WHERE id = %s", (job,))
    assert backfill_scores.backfill(conn)["scored"] == 1
    assert conn.execute("SELECT malstatus FROM jobs WHERE id = %s", (job,)).fetchone()[0] == "Incomplete"


def test_the_column_knows_every_word_there_is(conn):
    """0025's CHECK lists what enums.MalStatus has."""
    said = conn.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'jobs_malstatus_check'").fetchone()[0]
    assert set(re.findall(r"'(\w+)'", said)) == {s.value for s in MalStatus}
