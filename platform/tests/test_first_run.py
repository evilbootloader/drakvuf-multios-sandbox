"""What only the first of a job's two runs did, on the job's page (sandboxd/postprocessing/first_run.py writes it)."""

from __future__ import annotations

import html
import re

import cape_fixture as F
import pytest
from test_ui_report import TABS, _job, _objects

from sandbox_platform import cape

WORDS = "The first of this job's two runs had what this one has not."
SAID = {"missing": {"signatures": [{"name": "ransom_note", "description": "Writes a note", "severity": 3}], "processes": [],
                    "files": [f"C:\\x\\{F.HOSTILE}{i}" for i in range(9)], "hosts": ["evil.example"], "registry": []},
        "more": {"files": 12345}, "renamed": {"registry": 2, "files": 4}, "not_compared": {"processes": 7}, "had": {"files": [12354, 0]}}


def shown(client, conn, put_object, tab="overview", **more):
    """The page as it was sent, and as text."""
    sent = client.get(f"/ui/jobs/{_job(conn, put_object, objects=_objects({**F.document(), **more}))}/tabs?tab={tab}").text
    return sent, " ".join(html.unescape(re.sub(r"<[^>]+>", " ", sent)).split())


@pytest.mark.parametrize("tab", TABS)
def test_what_only_the_first_run_did_stands_above_every_tab(client, conn, put_object, tab):
    sent, text = shown(client, conn, put_object, tab, first_run=SAID)
    assert WORDS in text and sent.index("The first of this job") < sent.index('<nav class="tabs"')
    assert "ransom_note: Writes a note" in text and "evil.example" in text and "None of it is in the score" in text
    assert "6 more" in text and "and 12,345 more that are not listed" in text and "4 more seem to be in this run under another name" in text
    assert "7 were too many to be compared" in text and "Registry" not in text.partition("Overview")[0]
    assert F.HOSTILE not in sent


def test_a_report_of_one_run_says_nothing_of_it(client, conn, put_object):
    assert "two runs" not in shown(client, conn, put_object)[1]


def test_two_runs_with_no_difference_say_so(client, conn, put_object):
    _, text = shown(client, conn, put_object, first_run={"missing": {kind: [] for kind, _ in cape.FIRST_RUN_KINDS}, "renamed": {"files": 3}})
    assert "had no signature, program, file, host or registry write that this one has not" in text and WORDS not in text


@pytest.mark.parametrize("said", [None, [], "x", {}, {"missing": []}, {"missing": {"files": "x"}, "more": 3},
                                  {"missing": {"files": [None, 3, {}, ["a"]], "signatures": ["x", {"name": {}}]}, "more": {"files": "9" * 5000}}])
def test_a_block_that_is_not_one_costs_the_page_nothing(said):
    assert cape._first_run(said) in (None, []) or all(isinstance(e, str) for kind in cape._first_run(said) for e in kind.entries)


def test_its_texts_and_lists_are_bounded():
    one, = cape._first_run({"missing": {"files": ["y" * 9000] * 5000}, "more": {"files": 1 << 80}})
    assert len(one.entries) == cape.MAX_FIRST_RUN and all(len(e) <= cape.MAX_REASON for e in one.entries)
    assert one.more == 5000 - cape.MAX_FIRST_RUN
