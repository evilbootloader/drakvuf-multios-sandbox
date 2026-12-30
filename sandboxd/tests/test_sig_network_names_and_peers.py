"""Names, pings and peers of a run: what a sample chooses about them does not take a sign back, and what every guest sends is none."""
from __future__ import annotations

import socket
import struct

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.test_pcap_limits import C2, GUEST, answer, frame, qname, query, tcp, udp
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

OURS = {"network_dga", "network_dyndns", "network_icmp", "network_p2p"}


def found(tmp_path, *frames):
    matches = Sample().file("C:\\Users\\u\\Desktop\\a.txt").matched(tmp_path, *frames)
    return {name: s for name, s in matches.items() if name in OURS}


def fails(name, ident):
    question = qname(name) + struct.pack("!HH", 1, 1)
    return [query(name, ident), udp("192.0.2.53", 53, GUEST, 5000, struct.pack("!6H", ident, 0x8183, 1, 0, 0, 0) + question)]


def resolves(name, *addresses, ident=7):
    return [query(name, ident), answer(name, *addresses, ident=ident)]


def generated(count):
    return [f for i in range(count) for f in fails(f"xkqzvwpt{chr(97 + i)}rj.com", 100 + i)]


# -- names that are generated


def test_one_name_with_many_addresses_does_not_hide_the_ones_that_fail(tmp_path):
    many = [f"198.51.{i}.{n}" for i in range(2) for n in range(1, 60)]
    signature = found(tmp_path, *resolves("c2.example", *many), *generated(6))["network_dga"]
    assert {"domain": "xkqzvwptarj.com"} in signature["data"]


def test_nor_do_many_names_that_exist(tmp_path):
    own = [f for i in range(40) for f in resolves(f"n{i}.c2.example", C2, ident=1000 + i)]
    assert set(found(tmp_path, *own, *generated(12))) == {"network_dga"}


def test_a_dead_link_or_two_is_no_generator(tmp_path):
    live = [f for i in range(3) for f in resolves(f"www{i}.example", C2, ident=1000 + i)]
    assert not found(tmp_path, *live, *generated(3), *generated(3))
    assert not found(tmp_path, *generated(12))      # a guest whose resolver knows nothing


# -- dynamic DNS


@pytest.mark.parametrize("name, dynamic", [
    ("c2.duckdns.org", True), ("C2.DDNS.net", True), ("a.no-ip.co.uk", True), ("a.b.hopto.org", True), ("x.now-ip.org", True), ("x.001www.com", True),
    ("duckdns.org.example", False), ("ddns.company.example", False), ("www.example.com", False)])
def test_dynamic_dns(tmp_path, name, dynamic):
    assert ("network_dyndns" in found(tmp_path, *resolves(name, C2))) is dynamic


# -- ICMP


def icmp(kind, src=GUEST, dst=C2, data=b"data"):
    return frame(src, dst, 1, struct.pack("!BBHHH", kind, 0, 0, 1, 1) + data)


def quoted(src, dst):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 60, 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst)) + b"\0" * 8


@pytest.mark.parametrize("frames, names", [
    ([icmp(0, data=b"stolen")], [C2]), ([icmp(3, data=b"stolen data" * 4)], [C2]), ([icmp(0, src=C2, dst=GUEST)], [GUEST]),
    ([icmp(8), icmp(0, src=C2, dst=GUEST)], [C2])], ids=["reply", "error", "reply-to-the-guest", "ping"])
def test_a_reply_nobody_asked_for(tmp_path, frames, names):
    assert [d["ip"] for d in found(tmp_path, *frames)["network_icmp"]["data"]] == names


@pytest.mark.parametrize("frames", [
    [icmp(3, data=quoted(C2, GUEST))], [icmp(3, src="192.0.2.1", dst=GUEST, data=quoted(GUEST, C2))]], ids=["by-the-guest", "by-a-router"])
def test_an_error_about_a_datagram_is_ordinary(tmp_path, frames):
    assert not found(tmp_path, *frames)


# -- peers


def peers(count, port=4444, make=tcp):
    return [make(f"93.184.{i}.7", port, sport=40000 + i) for i in range(count)]


def test_many_peers_on_high_ports(tmp_path):
    assert [d["ip"] for d in found(tmp_path, *peers(5))["network_p2p"]["data"]] == [f"93.184.{i}.7" for i in range(5)]
    assert not found(tmp_path, *peers(4)) and not found(tmp_path, *peers(5, 443))


def test_tor_and_the_guests_own_groups_are_not(tmp_path):
    groups = [udp(GUEST, 5353, a, 5353) for a in ("224.0.0.251", "224.0.0.252", "239.255.255.250", "172.20.1.1", "100.64.0.1", "10.0.0.255")]
    assert not found(tmp_path, *peers(5, 9001), *groups)
