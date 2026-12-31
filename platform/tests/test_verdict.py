"""The word a score gets where CAPE gives none (verdict.py), and that every
place showing or filtering by it agrees."""

from __future__ import annotations

import json
import re

import cape_fixture as F
import pytest
from conftest import owner_id
from sandbox_platform import cape, verdict
from test_ui_report import _job


@pytest.mark.parametrize("score, want", [
    (10.0, "Malicious"), (7.0, "Malicious"), (6.999999999, "Malicious"), (6.9, "Suspicious"), (6.0, "Suspicious"),
    (4.0, "Suspicious"), (3.9, "Clean"), (0.5, "Clean"), (0.0, "Undetected"), (None, None),
])
def test_a_score_without_a_word_gets_the_executables_one(score, want):
    assert verdict.word(score, None) == want


@pytest.mark.parametrize("said", ["Malicious", "Suspicious", "Clean", "Undetected", "Failed"])
def test_capes_own_word_stands_whatever_the_number(said):
    assert verdict.word(10.0, said) == verdict.word(0.0, said) == said


def _run(conn, name, score, said=None, incomplete=False):
    return conn.execute(
        "INSERT INTO jobs (target_os, submitted_filename, state, malscore, malstatus, recording_incomplete, owner)"
        " VALUES ('windows', %s, 'completed', %s, %s, %s, %s) RETURNING id", (name, score, said, incomplete, owner_id(conn))).fetchone()[0]


def test_the_database_and_python_give_the_same_word(conn):
    """Every score to the twentieth, with no word and with one, of a whole
    recording and of a part: the filter is SQL and the report's own score is
    Python."""
    for i in range(201):
        _run(conn, f"{i}", i / 20)
        _run(conn, f"part {i}", i / 20, incomplete=True)
    _run(conn, "said", 10.0, "Clean")
    _run(conn, "part said", 1.0, "Malicious", incomplete=True)
    _run(conn, "none", None)
    _run(conn, "part none", None, incomplete=True)
    rows = conn.execute(f"SELECT submitted_filename, malscore, malstatus, {verdict.SQL}, recording_incomplete FROM jobs").fetchall()
    assert len(rows) == 406
    assert [r for r in rows if verdict.word(r[1], r[2], r[4]) != r[3]] == []
    assert not {r[3] for r in rows if r[4]} & {"Clean", "Undetected"} and "Incomplete" in {r[3] for r in rows if r[4]}


def _names(page: str) -> set[str]:
    return set(re.findall(r'<td class="filename"><a [^>]*>([^<]*)</a>', page))


def test_the_history_colours_and_finds_a_script_by_its_score(client, conn):
    """A 10.0 with no word was grey, and was not under Malicious."""
    _run(conn, "dropper.js", 10.0)
    _run(conn, "macro.docm", 6.0)
    _run(conn, "readme.pdf", 1.5)
    _run(conn, "known.exe", 9.0, "Malicious")
    page = client.get("/ui/jobs").text
    rows = {n: r for r in re.findall(r"<tr.*?</tr>", page, re.S) for n in _names(r)}
    for name, want in (("dropper.js", "Malicious"), ("macro.docm", "Suspicious"), ("readme.pdf", "Clean")):
        assert rows[name].startswith(f'<tr data-status="{want}"') and f'<span class="word">{want}</span>' in rows[name]
    assert _names(client.get("/ui/jobs?verdict=Malicious").text) == {"dropper.js", "known.exe"}
    assert _names(client.get("/ui/jobs?verdict=Suspicious").text) == {"macro.docm"}
    assert _names(client.get("/ui/jobs?verdict=Clean").text) == {"readme.pdf"}


def test_the_api_says_the_word_the_page_does(client, conn):
    job_id = _run(conn, "dropper.js", 10.0)
    assert client.get(f"/api/v1/jobs/{job_id}").json()["malstatus"] == "Malicious"
    assert [j["malstatus"] for j in client.get("/api/v1/jobs").json()] == ["Malicious"]
    assert conn.execute("SELECT malstatus FROM jobs WHERE id = %s", (job_id,)).fetchone()[0] is None, "the row keeps what CAPE said"


@pytest.mark.parametrize("kind, says, says_not", [
    ("ASCII text, with very long lines", "adds up every match", "recognised by YARA is 10"),
    ("PE32+ executable (GUI) x86-64, for MS Windows", "recognised by YARA is 10", "adds up every match"),
])
def test_overview_explains_the_score_this_kind_of_file_gets(client, conn, put_object, kind, says, says_not):
    doc = F.document()
    doc["target"]["file"]["type"] = kind
    doc.update(malscore=8.0, malstatus=None)
    job_id = _job(conn, put_object, objects={"cape_results.json": json.dumps(doc).encode()})
    page = client.get(f"/ui/jobs/{job_id}").text
    assert says in page and says_not not in page
    # No score on the row: the header's is the report's
    assert '<span class="word">Malicious</span>' in page.split('class="facts"', 1)[1][:900]


def test_a_word_that_is_not_one_of_capes_reads_by_its_score():
    doc = F.document()
    doc.update(malscore=8.0, malstatus="<b>Pwned</b>")
    assert cape.parse(json.dumps(doc).encode()).report.malstatus == "Malicious"
