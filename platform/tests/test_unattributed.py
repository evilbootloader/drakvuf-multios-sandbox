"""What the capture shows and no process is credited with is on the Network tab,
marked unattributed. Dom0 keeps it (docs/architecture/sample-scope.md 4.1: a
hooking gap must not become a clean report) and until 2026-12-24 the page cut
it: a C2 spoken to in raw frames was in the results and not on the page."""

from __future__ import annotations

import html
import json
import re

import cape_fixture as F
import pytest
from sandbox_platform import cape
from test_ui_report import _job

GUEST, OWN, RAW_C2, NTP = "10.0.0.5", "203.0.113.7", "198.51.100.20", "192.0.2.123"


def flow(dst: str, dport: int, src: str = GUEST, sport: int = 40000, pid: int | None = None) -> dict:
    return {"src": src, "sport": sport, "dst": dst, "dport": dport, "time": 1.0,
            **({"process_id": pid, "process_name": "x", "source": "behavior"} if pid else {})}


def document(scope_all: bool = False, **network) -> dict:
    doc = F.document(scope_all=scope_all)
    doc["network"].update(network)
    return doc


def report(**network) -> cape.Report:
    return cape.parse(json.dumps(document(**network)).encode()).report


def section(client, conn, put_object, **network) -> tuple[str, list[str]]:
    """The markup of "In the capture" and its rows' texts, those that load as it is scrolled too."""
    job = _job(conn, put_object, objects={"cape_results.json": json.dumps(document(**network)).encode()})
    page = client.get(f"/ui/jobs/{job}/tabs?tab=network").text
    found = re.search(r"<h2>In the capture\b.*?</section>", page, re.S)
    markup = table = found.group(0) if found else ""
    while more := re.search(r'hx-get="([^"]+/list/flows[^"]+)"', table):
        table = table[:more.start()] + client.get(html.unescape(more.group(1))).text
    return markup, [" ".join(html.unescape(re.sub(r"<[^>]+>", " ", r)).split())
                    for r in re.findall(r'<tr class="xr"[^>]*>(.*?)</tr>', table, re.S)]


def test_a_flow_nobody_is_credited_with_is_a_row(client, conn, put_object):
    _, rows = section(client, conn, put_object, tcp=[flow(RAW_C2, 443), flow(OWN, 443, pid=4100)], udp=[flow(RAW_C2, 4444)])
    assert [("unattributed" in r, OWN in r) for r in rows] == [(False, True), (True, False), (True, False)], "the sample's first"
    assert f"{RAW_C2}:443" in rows[1] and rows[1].startswith("TCP") and f"{RAW_C2}:4444" in rows[2] and rows[2].startswith("UDP")


def test_alone_it_fills_the_tab(client, conn, put_object):
    doc = document(tcp=[flow(RAW_C2, 443)])
    doc["behavior"]["network_map"] = {}
    rep = cape.parse(json.dumps(doc).encode()).report
    assert "network" in rep.filled_tabs()
    doc["network"] = {"udp": [flow("224.0.0.252", 5355)]}
    assert "network" not in cape.parse(json.dumps(doc).encode()).report.filled_tabs(), "discovery is no finding"


@pytest.mark.parametrize("scope_all", [False, True])
def test_what_only_the_guests_own_processes_used_stays_out(scope_all):
    """Under scope "all" sandboxd cuts nothing: 192.0.2.99 is the fixture's svchost's, 900 a process of the guest."""
    r = report(scope_all=scope_all, tcp=[flow("192.0.2.99", 80), flow(OWN, 443, pid=4100), flow(RAW_C2, 443)],
               udp=[flow(NTP, 123, pid=900), flow(NTP, 123, sport=124), flow(GUEST, 124, src=NTP, sport=123)],
               http=[{"uri": "http://192.0.2.99/a", "host": "other.example", "dst": "192.0.2.99", "method": "GET"}])
    assert [f.dst for f in r.network.tcp] == [OWN, RAW_C2] and r.network.udp == [] and r.network.http == []


def test_a_connection_made_to_the_guest(client, conn, put_object):
    """A back door on a raw socket: the far end is the flow's `src`."""
    _, [row] = section(client, conn, put_object, tcp=[flow(GUEST, 4444, src=RAW_C2, sport=51000)])
    assert RAW_C2 in row and f"{GUEST}:4444" in row


def test_a_name_and_a_request_only_the_wire_has(client, conn, put_object):
    markup, rows = section(
        client, conn, put_object, tcp=[], dns=[{"request": "raw-c2.example", "type": t, "answers": []} for t in ("A", "AAAA")],
        http=[{"uri": "http://raw-host.example/<b>gate</b>", "host": "raw-host.example", "method": "POST", "dst": RAW_C2},
              {"uri": "http://long.example/" + "a" * 5000, "host": "long.example", "method": "GET", "dst": RAW_C2}])
    assert [r.split()[:3] for r in rows] == [["HTTP", "POST", "http://raw-host.example/<b>gate</b>"], ["HTTP", "GET", rows[1].split()[2]]]
    assert markup.count(">raw-c2.example<") == 1, "a line of names: the guest's own asks for a dozen in every Windows job"
    assert "<b>gate" not in markup and "a" * 301 not in markup


def test_flows_to_one_port_are_a_row_and_answers_are_none(client, conn, put_object):
    udp = [flow(RAW_C2, 4444, sport=40000 + n) for n in range(40)] + [flow(GUEST, 40000 + n, src=RAW_C2, sport=4444) for n in range(40)]
    udp += [flow(OWN, 53, sport=5000, pid=4100), flow(GUEST, 5000, src=OWN, sport=53)]
    _, rows = section(client, conn, put_object, tcp=[], udp=udp)
    assert len(rows) == 2 and "unattributed" not in rows[0] and f"{RAW_C2}:4444" in rows[1] and "× 40" in rows[1]


def test_many_have_an_end_and_it_is_said(client, conn, put_object):
    """A scan in raw frames; the first and the last of it are there."""
    tcp = [flow(f"198.51.{n >> 8}.{n & 255}", 23) for n in range(5000)]
    markup, rows = section(client, conn, put_object, tcp=tcp, udp=[flow(RAW_C2, 4444)])
    assert len(rows) == 101 and "198.51.0.0:23" in rows[0] and "198.51.19.135:23" in rows[99] and RAW_C2 in rows[100]
    assert "Unattributed and not listed: 4,900 TCP." in markup and '<span class="count">5,001</span>' in markup


def test_many_names_have_an_end_too(client, conn, put_object):
    names = [{"request": f"n{n}.<i>tunnel</i>.example", "type": "TXT", "answers": []} for n in range(5000)]
    markup, rows = section(client, conn, put_object, tcp=[], dns=names)
    assert rows == [] and "not listed: 4,900 DNS." in markup and "<i>" not in markup
    assert "n0." in markup and "n4999." in markup and "n2500." not in markup


def test_discovery_and_dhcp_are_a_line(client, conn, put_object):
    udp = [flow("224.0.0.252", 5355, sport=50000 + n) for n in range(3)] + [flow("255.255.255.255", 67), flow("10.0.0.255", 137)]
    markup, rows = section(client, conn, put_object, tcp=[], udp=udp)
    assert rows == [] and "multicast and broadcast" in markup and "× 3" in markup and "10.0.0.255:137" in markup


def test_a_report_with_nothing_of_the_kind_has_what_it_had(client, conn, put_object):
    markup, [row] = section(client, conn, put_object, tcp=[flow(OWN, 443, pid=4100)])
    assert f"{OWN}:443" in row and "Unattributed" not in markup
    assert section(client, conn, put_object, tcp=[]) == ("", [])
