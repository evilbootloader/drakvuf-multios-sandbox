"""A flood in the capture hides nothing that came before it, after it, or to
another host in the middle of it. Until 2026-12-24 every list was the first
ones: 1000 echo replies, which are kept apart from pings, hid the ping, and
50,000 flows the one to the C2.
"""
from __future__ import annotations

import struct
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.postprocessing.plugins.cape_plugin import modules, pcap  # noqa: E402
from sandboxd.tests.test_cape_signatures_linux import Trace, fresh_loader, matched, needs_tree  # noqa: E402,F401 - the fixture
from sandboxd.tests.test_pcap_limits import C2, GUEST, frame, http, network, query, read, tcp, udp, write  # noqa: E402

PAD, PEER, C2_6 = "192.0.2.1", "198.51.100.5", "2001:db8::9"


def icmp(kind: int, src: str = GUEST, dst: str = C2, code: int = 0) -> bytes:
    return frame(src, dst, 1, struct.pack("!BBHHH", kind, code, 0, 1, 1) + b"data")


def icmp6(kind: int, dst: str = C2_6, src: str = "fe80::1") -> bytes:
    import socket
    l4 = struct.pack("!BBHHH", kind, 0, 0, 1, 1) + b"data"
    return b"\x02\0\0\0\0\1\x02\0\0\0\0\2\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(l4), 58, 64) \
        + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + l4


REPLY, REQUEST = icmp(0, dst=PAD), icmp(8)


def signature(tmp_path, frames) -> list | None:
    """The addresses network_icmp names, None when it does not match."""
    write(tmp_path / "capture.pcap", *frames)
    found = matched(Trace().run(tmp_path)).get("network_icmp")
    return found and [d["ip"] for d in found["data"]]


@needs_tree
@pytest.mark.parametrize("before", [
    [], [REPLY] * 1000, [icmp(3, src=PEER, dst=GUEST, code=3)] * 1000, [icmp6(129)] * 1000,
    [icmp(0, dst=f"198.51.{i >> 8}.{i & 255}") for i in range(3000)]],
    ids=["nothing", "replies", "unreachables", "ipv6-replies", "replies-to-3000-hosts"])
def test_the_signature_sees_the_ping_after(tmp_path, fresh_loader, before):  # noqa: F811
    assert C2 in signature(tmp_path, [*before, REQUEST])


@needs_tree
def test_the_signature_names_the_host_pinged_amid_pings_of_others(tmp_path, fresh_loader):  # noqa: F811
    others = [icmp(8, dst=f"198.51.{i >> 8}.{i & 255}") for i in range(3000)]
    assert C2 in signature(tmp_path, [icmp(8, dst=PAD)] * 1000 + [REQUEST] + [icmp(8, dst=PAD)] * 1000)
    assert C2 in signature(tmp_path, [REQUEST, *others]) and C2 in signature(tmp_path, [*others, REQUEST])


@needs_tree
@pytest.mark.parametrize("kind", [1, 2, 3, 4])
def test_an_ipv6_error_is_no_ping(tmp_path, fresh_loader, kind):  # noqa: F811
    """It quotes the datagram that it is about, which its receiver sent."""
    error = icmp6(kind, dst="2001:db8::1", src=C2_6)[14 + 40:14 + 48]
    quoted = icmp6(128, dst=C2_6, src="2001:db8::1")[14:]
    header = icmp6(kind, dst="2001:db8::1", src=C2_6)[:14 + 40]
    header = header[:18] + struct.pack("!H", len(error) + len(quoted)) + header[20:]
    assert signature(tmp_path, [header + error + quoted]) is None


@needs_tree
def test_an_ipv6_reply_to_a_ping_is_not_another(tmp_path, fresh_loader):  # noqa: F811
    assert signature(tmp_path, [icmp6(128, dst=C2_6, src="2001:db8::1"), icmp6(129, dst="2001:db8::1", src=C2_6)]) == [C2_6]


@needs_tree
def test_an_ipv6_ping_is(tmp_path, fresh_loader):  # noqa: F811
    assert signature(tmp_path, [icmp6(128)]) == [C2_6]


def test_messages_of_one_kind_are_one_entry_with_their_number(tmp_path):
    net, cut = read(write(tmp_path / "c.pcap", *[REQUEST] * 5000, REPLY, icmp6(129)))
    assert [(e["dst"], e["type"], e["count"], e.get("icmpv6_type")) for e in net["icmp"]] == [
        (C2, 8, 5000, None), (PAD, 0, 1, None), (C2_6, 0, 1, 129)]
    assert cut == []


# -- the other lists -------------------------------------------------------------------------------

@pytest.fixture
def few(monkeypatch):
    monkeypatch.setattr(pcap, "MAX_ENTRIES", 40)
    monkeypatch.setattr(modules, "MAX_ENTRIES", 40)


#: kind -> (the flood's n-th packet, the packet that matters)
KINDS = {"udp": (lambda n: udp(GUEST, 1000 + n, PAD, 9), udp(GUEST, 9, C2, 4444)),
         "tcp": (lambda n: tcp(PAD, 9, sport=1000 + n), tcp(C2, 4444)),
         "dns": (lambda n: query(f"n{n}.pad.example"), query("c2.example")),
         "http": (lambda n: tcp(PAD, 80, 0x18, f"GET /{n} HTTP/1.1\r\nHost: pad\r\n\r\n".encode()), http("c2.example")),
         "hosts": (lambda n: tcp(f"198.51.{n >> 8}.{n & 255}", 9), tcp(C2, 4444))}


@pytest.mark.parametrize("at", [0, 10, 100, 199, 200])
@pytest.mark.parametrize("key", KINDS)
def test_the_one_that_matters_is_listed_wherever_it_is(tmp_path, few, key, at):
    if key == "hosts" and at == 100:
        pytest.skip("one address in the middle of a scan of 200: nothing tells it from the others, and the note says so")
    pad, late = KINDS[key]
    frames = [pad(n) for n in range(200)]
    net, cut = read(write(tmp_path / "c.pcap", *frames[:at], late, *frames[at:]))
    assert any(e.get("dst", e.get("ip")) == C2 or e.get("request") == "c2.example" for e in net[key])
    assert len(net[key]) == 40 and cut


def test_large_requests_do_not_hide_the_one_after_them(tmp_path, few, monkeypatch):
    monkeypatch.setattr(pcap, "MAX_HTTP_BYTES", 40_000)
    large = [tcp(PAD, 80, 0x18, f"GET /{n} HTTP/1.1\r\nHost: pad\r\nX: {'x' * 5000}\r\n\r\n".encode()) for n in range(50)]
    net, cut = read(write(tmp_path / "c.pcap", *large, http("c2.example")))
    assert net["http"][-1]["host"] == "c2.example" and sum(len(r["data"]) for r in net["http"]) <= 40_000
    assert ("HTTP requests of the capture", 40_000) in [(c["what"], c["limit"]) for c in cut]


@pytest.mark.parametrize("at", [0, 100, 200])
def test_what_the_guests_kernel_reported(tmp_path, few, at):
    def connection(n, ip=PAD, **extra):
        return {"PID": 100, "Protocol": "TCP", "LocalIp": GUEST, "LocalPort": 1000 + n, "RemoteIp": ip, "RemotePort": 80,
                "TimeStamp": "1.0", "ProcessName": "/tmp/bot", **extra}

    records = [connection(n, DnsName=f"n{n}.pad.example") for n in range(200)]
    records.insert(at, connection(9000, C2, DnsName="c2.example"))
    net, cut = network(tmp_path, records, write(tmp_path / "c.pcap"))
    assert C2 in [f["dst"] for f in net["tcp"]] and C2 in [h["ip"] for h in net["hosts"]]
    assert len(net["tcp"]) == 40 and "connections the guest's kernel reported" in [c["what"] for c in cut]
    module = modules.Network.__new__(modules.Network)
    module.aux_path, module.pcap_path, module.results, module.platform = tmp_path / "aux", "", {}, "windows"
    module.options = SimpleNamespace(scope="sample", sample_pids={100})
    (tmp_path / "aux" / "unixsocketmon.log").rename(tmp_path / "aux" / "socketmon.log")
    assert "c2.example" in [d["request"] for d in module.run()["dns"]]
    assert "names the processes asked for" in [c["what"] for c in module.results["incomplete"]]


def test_a_flood_costs_no_more_time_than_the_reader_has(tmp_path):
    """60 million packets are what a capture holds, MAX_SECONDS what reading may take; a flow each is the dearest."""
    n = 200_000
    path = write(tmp_path / "c.pcap", *(udp(GUEST, i & 0xFFFF, PAD, 1 + (i >> 16)) for i in range(n)), tcp(C2, 4444))
    began = time.process_time()
    net, _ = read(path)
    took = time.process_time() - began
    print(f"{took / n * 1e6:.2f} us each")
    assert took < n * 20e-6 and [f["dst"] for f in net["tcp"]] == [C2]
