"""What a system process connects to: an address is local by the network it is in, a name never is."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created
from sandboxd.tests.test_sig_memory_comparisons import matches

EXPLORER = "C:\\Windows\\explorer.exe"


@pytest.mark.parametrize("address, does", [("220.181.38.148:443", True), ("172.32.1.1:80", True), ("8.8.8.8:53", True), ("172.20.0.1:80", False),
                                           ("10.0.0.1:80", False), ("127.0.0.1:80", False), ("239.255.255.250:1900", False)])
def test_what_a_system_process_connects_to(tmp_path, address, does):
    connect = called(0x21, 140, "connect", s=0x80, resolved=None, **{"name": address})
    connect["Arguments"] = [a if not a.startswith("name=") else f"name={address}" for a in connect["Arguments"]]
    assert matches(tmp_path, "injection_network_traffic", created(0x20, 130, 140, EXPLORER, EXPLORER), connect) is does


@pytest.mark.parametrize("host, does", [("10.example.net", True), ("192.168.evil.example", True), ("192.168.0.1", False)])
def test_a_host_s_name_is_no_address(tmp_path, host, does):
    asks_for = called(0x21, 140, "InternetConnectW", ret=0xCC0008, lpszServerName=host)
    assert matches(tmp_path, "injection_network_traffic", created(0x20, 130, 140, EXPLORER, EXPLORER), asks_for) is does
