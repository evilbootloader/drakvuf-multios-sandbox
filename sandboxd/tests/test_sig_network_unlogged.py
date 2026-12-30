"""Traffic that no logged call speaks of is said by host: one harmless call does not answer for the rest."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.test_pcap_limits import C2, answer, query, tcp
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SERVER = "192.0.2.80"


def lookup(trace, name):
    trace.dns(name)
    return trace.call("DnsQuery_W", pszName=name, wType=1)


def hosts(trace, tmp_path, *frames):
    found = trace.matched(tmp_path, *frames).get("stealth_network")
    return found and [d["ip"] for d in found["data"] if "ip" in d]


def test_a_logged_lookup_does_not_hide_a_connection_past_the_log(tmp_path):
    trace = lookup(Sample(), "www.example.com").connected(SERVER, 443).connected(C2, 4444)
    assert hosts(trace, tmp_path, query("www.example.com"), answer("www.example.com", SERVER), tcp(SERVER, 443), tcp(C2, 4444)) == [C2]


def test_a_library_that_connects_to_a_name_it_looked_up_is_logged(tmp_path):
    """ConnectEx is not hooked; .NET, WinHTTP and WinINet use it."""
    trace = lookup(Sample(), "www.example.com").connected(SERVER, 443)
    assert hosts(trace, tmp_path, query("www.example.com"), answer("www.example.com", SERVER), tcp(SERVER, 443)) is None


def test_traffic_of_a_guest_nobody_is_known_to_have_made_is_not_the_samples(tmp_path):
    """Windows' own telemetry, beside a program that uses the network."""
    trace = lookup(Sample(), "www.example.com").connected(SERVER, 443)
    frames = [query("www.example.com"), answer("www.example.com", SERVER), tcp(SERVER, 443), query("telemetry.example", 9),
              answer("telemetry.example", "192.0.2.90", ident=9), tcp("192.0.2.90", 443)]
    assert hosts(trace, tmp_path, *frames) is None


def test_without_any_logged_call_all_of_it_is_said_as_before(tmp_path):
    assert hosts(Sample().connected(C2, 4444), tmp_path, tcp(C2, 4444)) == [C2]
