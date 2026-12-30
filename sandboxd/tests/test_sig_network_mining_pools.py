"""A mining pool is known by its name in any letter case, and no name a sample looks up stops the search for the others."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.test_pcap_limits import C2, answer, query
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

NAME = "cryptopool_domains"
MINER = "C:\\Users\\u\\Desktop\\m.exe"


def looks_up(*names, api="GetAddrInfoW"):
    trace = Sample().process(300, MINER, "m.exe www.example.com").by(100)
    for name in names:
        trace.call(api, pNodeName=name)
    return trace


@pytest.mark.parametrize("names", [("SupportXMR.com",), ("pool.supportxmr.com",), ("(", "supportxmr.com"), ("eth-eu1.nanopool.org",)])
def test_a_pool(tmp_path, names):
    assert {"domain": names[-1].lower()} in looks_up(*names).matched(tmp_path)[NAME]["data"]


def test_a_pool_by_the_other_call_the_capture_or_a_command(tmp_path):
    assert NAME in looks_up("minexmr.com", api="getaddrinfo").matched(tmp_path)
    assert NAME in looks_up("a.example").matched(tmp_path, query("MineXMR.com"), answer("MineXMR.com", C2))
    assert NAME in Sample().process(300, MINER, "m.exe -o stratum+tcp://pool.minexmr.com:4444 -u x").matched(tmp_path)


@pytest.mark.parametrize("names", [("",), (".*",), ("www.example.com",), ("minexmr.com.example",), ("notminexmr.com",)])
def test_what_is_no_pool(tmp_path, names):
    """An empty name, or one that is a pattern, was taken for a pool when a command had been run."""
    assert NAME not in looks_up(*names).matched(tmp_path)
