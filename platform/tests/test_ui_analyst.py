"""What an analyst takes out of a report and how a history is cut: the IOCs tab,
the header's facts and links, the process badges, and the name and verdict
filters. Through the routes, like test_ui_report.py."""

from __future__ import annotations

import json
import re
import uuid

import cape_fixture as F
import pytest
from conftest import owner_id
from markupsafe import escape
from sandbox_platform import cape, indicators, screenshots
from sandbox_platform.ui import _attack_url
from test_ui_report import _job


@pytest.fixture
def job(conn, put_object):
    return _job(conn, put_object)


# --- indicators --------------------------------------------------------------

@pytest.mark.parametrize("value, want", [
    ("evil.example", "evil[.]example"),
    ("203.0.113.7", "203[.]0[.]113[.]7"),
    ("2001:db8::7", "2001[:]db8[:][:]7"),
    ("http://a.example/x.y?z=1.2", "hxxp://a[.]example/x.y?z=1.2"),
    ("HTTPS://a.example", "hxxps://a[.]example"),
    ("ftp://a.example/f.bin", "fxp://a[.]example/f.bin"),
])
def test_defanging_changes_the_host_and_leaves_the_path(value, want):
    assert indicators.defang(value) == want


@pytest.mark.parametrize("address, lab", [
    ("10.0.0.1", True), ("192.168.1.9", True), ("172.31.0.1", True), ("127.0.0.1", True), ("fe80::1", True),
    ("172.32.0.1", False), ("203.0.113.7", False), ("2001:db8::7", False), ("not an address", False), ("", False),
])
def test_the_labs_addresses_are_told_from_the_samples(address, lab):
    assert indicators.in_lab(address) is lab


def _report(**network) -> cape.Report:
    doc = F.document()
    doc["behavior"]["network_map"].update(network)
    return cape.parse(json.dumps(doc).encode()).report


def test_a_lab_address_is_listed_and_never_copied(client, conn, put_object):
    """A block list with the clone's own gateway in it is worse than none."""
    doc = F.document()
    who = doc["behavior"]["network_map"]["endpoint_map"][0]["pinfo"]
    doc["behavior"]["network_map"]["endpoint_map"].append(
        {"ip_port": "10.0.0.1:53", "ip": "10.0.0.1", "port": 53, "pinfo": who})
    job_id = _job(conn, put_object, objects={"cape_results.json": json.dumps(doc).encode()})
    page = client.get(f"/ui/jobs/{job_id}/tabs?tab=iocs").text
    assert "10.0.0.1" in page and "lab address" in page
    assert 'data-v="10.0.0.1"' not in page
    assert 'data-v="203.0.113.7"' in page and 'data-d="203[.]0[.]113[.]7"' in page


def test_what_was_only_written_in_the_file_is_not_copied_with_what_was_seen(client, job):
    page = client.get(f"/ui/jobs/{job}/tabs?tab=iocs").text
    written = page.split('id="iocs-strings"', 1)
    assert len(written) == 2, "the fixture has strings with indicators in them"
    assert "data-v=" in written[0] and "data-v=" not in written[1]


def test_no_indicator_is_a_link(client, job):
    """One click on a live C2 is one too many."""
    page = client.get(f"/ui/jobs/{job}/tabs?tab=iocs").text
    for href in re.findall(r'href="([^"]*)"', page):
        assert href.startswith("/ui/"), href


# --- links out ----------------------------------------------------------------

@pytest.mark.parametrize("text, url", [
    ("T1055", "https://attack.mitre.org/techniques/T1055/"),
    ("T1547.001", "https://attack.mitre.org/techniques/T1547/001/"),
    ("T1055/../../evil", None), ("T1055\n", None), ("javascript:alert(1)", None), ("", None), (None, None),
])
def test_a_technique_links_to_mitre_by_its_digits_alone(text, url):
    assert _attack_url(text) == url


@pytest.mark.parametrize("tab", ["overview", "iocs", "signatures", "static", "dropped"])
def test_no_link_takes_a_digest_to_another_site(client, job, tab):
    """Asking elsewhere about a hash tells that site somebody has the file
    (operator, 2026-12-28: no VirusTotal, MalwareBazaar or Triage links)."""
    page = client.get(f"/ui/jobs/{job}?tab={tab}").text
    assert "2" * 64 in page
    for url in re.findall(r'(?:href|src|action)="((?:https?:)?//[^"]*)"', page):
        assert url.startswith("https://attack.mitre.org/techniques/T"), url


def test_links_to_other_sites_say_nothing_about_where_they_were_followed(client, job):
    """A report's address names a private job; the Referer would carry it."""
    page = client.get(f"/ui/jobs/{job}").text
    out = re.findall(r"<a [^>]*href=\"https?://[^>]*>", page)
    assert out
    for tag in out:
        assert 'rel="noopener noreferrer"' in tag, tag


# --- the tree and the header ----------------------------------------------------

def test_a_process_is_badged_with_its_own_evidence_only():
    r = _report()
    marks = r.process_marks
    known = {p.process_id for p in r.processes}
    credited = {d.get("pid") if isinstance(d, dict) else getattr(d, "pid", None) for s in r.signatures for d in s.data}
    for pid, kinds in marks.items():
        assert all(n > 0 for n in kinds.values())
        if {"high", "medium", "low"} & set(kinds):
            assert pid in credited or pid in known
    assert any("network" in kinds for kinds in marks.values())


def test_the_tactics_run_in_the_matrixs_order():
    names = [t.lower() for t, _ in _report().tactics if t]
    order = [t.lower() for t in cape.TACTICS]
    assert names == sorted(names, key=order.index)


def test_a_sub_technique_is_named_with_its_parent():
    doc = F.document()
    doc["capa_summary"]["ATTCK"] = {"DEFENSE EVASION": ["Obfuscated Files or Information::Software Packing:: T1027.002",
                                                        "Process Injection:: T1055"]}
    r = cape.parse(json.dumps(doc).encode()).report
    by_id = {t.id: t.name for t in r.techniques}
    assert by_id["T1027.002"] == "Obfuscated Files or Information: Software Packing"
    assert by_id["T1055"] == "Process Injection"


def test_the_glimpse_is_spread_over_the_run():
    names = {f"screenshots/{i:03}.png": "u" for i in range(40)} | {"screenshots.json": "u"}
    srcs = screenshots.glimpse(uuid.uuid4(), names, 6)
    assert len(srcs) == 6 and "000" in srcs[0] and "039" in srcs[-1]
    assert screenshots.glimpse(uuid.uuid4(), {"cape_results.json": "u"}, 6) == []


def test_a_job_that_never_ran_is_not_said_to_predate_the_report(client, conn):
    job_id = conn.execute(
        "INSERT INTO jobs (target_os, submitted_filename, state, failure_stage, failure_reason, owner)"
        " VALUES ('ubuntu', 'a.elf', 'failed', 'preparing', 'injector exited 1', %s) RETURNING id",
        (owner_id(conn),)).fetchone()[0]
    page = client.get(f"/ui/jobs/{job_id}").text
    assert "predates" not in page and "before a report was written" in page


# --- history --------------------------------------------------------------------------

def _row(conn, name, *, status=None, owner=None):
    conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, malscore, malstatus, owner)"
                 " VALUES ('ubuntu', %s, 'completed', %s, %s, %s)",
                 (name, None if status is None else 5.0, status, owner_id(conn, owner) if owner else owner_id(conn)))


def _names(page: str) -> set[str]:
    return set(re.findall(r'<td class="filename"><a [^>]*>([^<]*)</a>', page))


def test_a_name_is_found_by_any_part_of_it_in_any_case(client, conn):
    _row(conn, "INV_2026_scan.pdf.exe")
    _row(conn, "putty.exe")
    assert _names(client.get("/ui/jobs", params={"name": "2026_SCAN"}).text) == {"INV_2026_scan.pdf.exe"}


@pytest.mark.parametrize("wild", ["%", "_"])
def test_a_wildcard_in_a_name_is_only_a_character(client, conn, wild):
    _row(conn, f"50{wild}off.exe")
    _row(conn, "plain.exe")
    assert _names(client.get("/ui/jobs", params={"name": wild}).text) == {f"50{wild}off.exe"}


def test_the_verdict_cuts_the_history(client, conn):
    _row(conn, "bad.exe", status="Malicious")
    _row(conn, "odd.exe", status="Suspicious")
    _row(conn, "none.exe")
    assert _names(client.get("/ui/jobs?verdict=Malicious").text) == {"bad.exe"}
    assert _names(client.get("/ui/jobs?verdict=").text) == {"bad.exe", "odd.exe", "none.exe"}


def test_a_name_search_does_not_reach_another_owners_private_job(client, conn):
    _row(conn, "secret-plan.exe", owner="someone-else@example.test")
    page = client.get("/ui/jobs", params={"name": "secret-plan"}).text
    assert _names(page) == set() and "Nothing matches" in page


def test_every_way_on_from_a_filtered_history_keeps_the_filters(client, conn):
    """The poll above all: one that dropped a filter would swap the whole
    history in under a filtered page five seconds after it was opened."""
    name = 'a&b"c'
    for _ in range(60):
        _row(conn, name + ".exe", status="Malicious")
    conn.execute("INSERT INTO jobs (target_os, submitted_filename, state, malstatus, owner)"
                 " VALUES ('ubuntu', %s, 'executing', 'Malicious', %s)", (name, owner_id(conn)))
    page = client.get("/ui/jobs", params={"name": name, "verdict": "Malicious"}).text
    want = "name=a%26b%22c"
    poll = re.search(r'hx-get="(/ui/jobs[^"]*)"', page)
    assert poll and want in poll[1] and "verdict=Malicious" in poll[1]
    onward = re.findall(r'href="(\?page=[^"]*)"', page)
    assert onward and all(want in h and "verdict=Malicious" in h for h in onward)
    assert str(escape(name)) in page
