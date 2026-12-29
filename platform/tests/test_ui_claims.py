"""Two facts of the report on the job page: the name a process's creator gave it
where Windows ran another file (`claimed_path`), and what Windows' own services
connected to while the sample ran (`network.services`). The sample chooses most
of the text and how much of it there is."""

from __future__ import annotations

import html
import json
import re

import cape_fixture as F
import pytest
from sandbox_platform import cape
from test_ui_report import _job

CLAIMED = "C:\\Windows\\System32\\svchost.exe"
BITS = {"service": "BITS", "process_id": 730, "protocol": "tcp", "src": "10.0.0.5", "sport": 49811, "dst": "192.0.2.46", "dport": 80,
        "time": F.T0 + 5.5, "host": "cdn.example", "user_agent": "Microsoft BITS/7.8", "count": 3,
        "requests": [{"method": "GET", "uri": "http://cdn.example/file.bin"}], "note": "the sample used BITS; no record says whose job this was"}
UPDATE = {"service": "", "process_id": 710, "protocol": "tcp", "src": "10.0.0.5", "sport": 49900, "dst": "198.51.100.77", "dport": 443,
          "time": F.T0 + 6, "host": "", "user_agent": "", "count": 1, "requests": []}
HOSTILE = "\"><img src=x onerror=alert(1)><script>alert(1)</script>"


def document(claimed=None, services=None) -> dict:
    doc = F.document()
    if claimed is not None:
        next(p for p in doc["behavior"]["processes"] if p["seqid"] == 11)["claimed_path"] = claimed
    if services is not None:
        doc["network"]["services"] = services
    return doc


@pytest.fixture
def page(client, conn, put_object):
    """page(path, claimed=, services=): the text and the markup of a part of a job's page."""
    def get(path: str, **what) -> tuple[str, str]:
        job = _job(conn, put_object, objects={"cape_results.json": json.dumps(document(**what)).encode()})
        answer = client.get(f"/ui/jobs/{job}/{path}")
        assert answer.status_code == 200
        return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", answer.text)).split()), answer.text
    return get


def test_the_name_its_creator_gave_is_in_the_tree_and_in_the_panel(page):
    text, _ = page("tabs?tab=behaviour", claimed=CLAIMED)
    assert text.count("started as svchost.exe") == 1
    text, _ = page("process/11", claimed=CLAIMED)
    assert f"Started as {CLAIMED} The name its parent process gave. Windows ran the file above" in text
    text, _ = page("process/10", claimed=CLAIMED)
    assert "Started as" not in text, "the other process was started under its own name"


def test_a_process_started_without_a_name(page):
    assert "started without a name" in page("tabs?tab=behaviour", claimed="")[0]
    assert "Started as no name Its parent process gave none, or had wiped it" in page("process/11", claimed="")[0]


def test_a_services_connections_are_a_section_with_the_samples_possible_ones_first(page):
    text, _ = page("tabs?tab=network", services=[UPDATE, BITS])
    section = text[text.index("Connections by Windows services 2"):]
    assert "Made by Windows' own services while the sample ran." in section
    bits, update = section.index("BITS (PID 730) may be the sample's 192.0.2.46:80"), section.index("not known (PID 710) 198.51.100.77:443")
    assert bits < update and section.count("may be the sample's") == 1
    assert "Whose it is Not known. The sample used BITS, Windows' download service" in section
    assert "GET http://cdn.example/file.bin" in section and "Microsoft BITS/7.8" in section
    assert "none could be read: the connection is encrypted" in section[update:]


def test_they_are_not_counted_as_the_samples():
    def counts(**what):
        r = cape.parse(json.dumps(document(**what)).encode()).report
        return r.tab_counts(), len(r.network.tcp), len(r.network_map.endpoint_map)
    assert counts(services=[UPDATE, BITS]) == counts()


def test_a_report_with_neither_has_nothing_new(page):
    """Every report from before 2026-12-24, every Linux one, and an ordinary Windows one."""
    doc = document()
    assert "services" not in doc["network"] and not any("claimed_path" in p for p in doc["behavior"]["processes"])
    for path in ("tabs?tab=behaviour", "process/11", "tabs?tab=network"):
        text, markup = page(path)
        assert not re.search("started as|started without|Windows services|svc-", text + markup, re.I), path
    assert "Windows services" not in page("tabs?tab=network", services=[])[0]


def test_every_text_is_escaped(page):
    entry = {**BITS, **{k: HOSTILE for k in ("service", "protocol", "dst", "host", "user_agent", "note")},
             "requests": [{"method": HOSTILE, "uri": HOSTILE}]}
    for path in ("tabs?tab=behaviour", "process/11", "tabs?tab=network"):
        _, markup = page(path, claimed=HOSTILE, services=[entry])
        assert HOSTILE in html.unescape(markup), path
        assert "<img" not in markup and "<script>alert" not in markup and 'title=""><' not in markup, path


def test_every_text_and_every_list_has_an_end(page):
    long = "C:\\" + "a" * 5000
    entry = {**BITS, "host": "h" * 5000, "user_agent": "u" * 5000, "requests": [{"method": "GET", "uri": f"http://c/{n}/" + "p" * 5000}
                                                                                 for n in range(500)]}
    markup = page("tabs?tab=behaviour", claimed=long)[1] + page("process/11", claimed=long)[1]
    assert "a" * 301 not in markup and ">" + "a" * 59 + "…<" in markup
    text, markup = page("tabs?tab=network", services=[{**UPDATE, "dst": f"198.51.100.{n % 250}", "sport": n} for n in range(3000)] + [entry])
    assert not re.search("(h|u|p){301}", markup) and markup.count('data-x="svc-') == 2 * 20      # a page of them
    last = page("list/services?offset=180", services=[{**UPDATE, "dst": f"198.51.100.{n % 250}", "sport": n} for n in range(3000)] + [entry])[1]
    assert 'data-x="svc-199"' in last and "Show more" not in last
    assert "and 480 more, in cape_results.json" in text and "2,801 more are in cape_results.json, under network.services." in text
    assert "BITS (PID 730) may be the sample's" in text, "a flood of others does not push it out"
    assert len(markup) < 600_000


@pytest.mark.parametrize("claimed", [7, ["a"], {"a": 1}, "\x00\r\n\t  "])
def test_a_claimed_path_that_is_no_text_costs_no_process(claimed):
    r = cape.parse(json.dumps(document(claimed=claimed)).encode()).report
    assert 11 in r.by_seqid and "processes" not in r.section_errors


@pytest.mark.parametrize("bad", [7, None, "text", [], {**BITS, "requests": "x", "time": "y", "count": -1, "dport": "80", "process_id": 10 ** 400},
                                 {**BITS, "requests": [1, None, {"uri": 7}], "host": None, "note": {}}])
def test_an_entry_of_the_wrong_type_costs_only_itself(page, bad):
    text, _ = page("tabs?tab=network", services=[bad, UPDATE])
    assert "not known (PID 710) 198.51.100.77:443" in text and "203.0.113.7:443" in text
    assert "198.51.100.77" not in page("tabs?tab=network", services={"a": UPDATE})[0]
