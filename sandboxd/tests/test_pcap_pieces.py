"""A conversation in the capture is in the report however its packets were cut:
Linux on the way (Dom0's connection tracking) puts fragments together, and a
program with root can send its own. What was not put together is said.
"""
from __future__ import annotations

import socket
import struct
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.postprocessing.plugins.cape_plugin import pcap  # noqa: E402
from sandboxd.tests.test_pcap_limits import C2, GUEST, query, read, tcp, udp, write  # noqa: E402

GUEST6, C6 = "2001:db8::2", "2001:db8::7"


def cut(packet: bytes, *at: int, ident: int = 1, end: bool = True) -> list:
    """An IPv4 frame as fragments, cut at these bytes of what it carries; without `end`, the last one does not come."""
    ethernet, header, data = packet[:14], packet[14:34], packet[34:]
    ends = [*at, len(data)]
    out = []
    for start, stop in zip([0, *at], ends):
        field = start // 8 | (0x2000 if stop < len(data) else 0)
        out.append(ethernet + header[:2] + struct.pack("!HHH", 20 + stop - start, ident, field) + header[8:] + data[start:stop])
    return out if end else out[:-1]


def ip6(l4: bytes, *extensions: tuple, proto: int = 6) -> bytes:
    """An IPv6 frame with these extension headers, each (its number, its bytes after the next header's number)."""
    kinds = [kind for kind, _ in extensions] + [proto]
    chain = b"".join(bytes([after]) + rest for (_, rest), after in zip(extensions, kinds[1:])) + l4
    return (b"\xaa" * 12 + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(chain), kinds[0], 64)
            + socket.inet_pton(socket.AF_INET6, GUEST6) + socket.inet_pton(socket.AF_INET6, C6) + chain)


SYN = tcp(C2, 4444)[34:]
SYN_LIST = [(C2, 4444)]


def seen(tmp_path: Path, *frames: bytes) -> tuple:
    net, said = read(write(tmp_path / "c.pcap", *frames))
    return [(f["dst"], f["dport"]) for f in net["tcp"]], [(h["ip"], h["ports"]) for h in net["hosts"]], said


# -- what is put together ----------------------------------------------------------

@pytest.mark.parametrize("order", [(0, 1, 2), (2, 1, 0), (1, 0, 1, 2)], ids=["in order", "backwards", "one twice"])
def test_a_connection_whose_header_came_in_pieces_is_listed(tmp_path, order):
    pieces = cut(tcp(C2, 4444), 8, 16)
    assert seen(tmp_path, *(pieces[i] for i in order)) == (SYN_LIST, [(C2, [4444])], [])


def test_a_request_in_pieces_is_read_whole(tmp_path):
    request = b"GET /gate HTTP/1.1\r\nHost: c2.example\r\n\r\n"
    net, said = read(write(tmp_path / "c.pcap", tcp(C2, 80), *cut(tcp(C2, 80, 0x18, request), 24, 48)))
    assert [r["uri"] for r in net["http"]] == ["http://c2.example/gate"] and said == []


def test_a_question_in_pieces_is_read_whole(tmp_path):
    net, said = read(write(tmp_path / "c.pcap", *cut(query("c2.example"), 16)))
    assert [d["request"] for d in net["dns"]] == ["c2.example"] and len(net["udp"]) == 1 and said == []


def test_a_later_piece_is_not_read_as_a_header(tmp_path):
    """Its bytes are the sender's text, and named a connection to a port of its choice."""
    data = bytes(8) + struct.pack("!HHIIBBHHH", 1, 6666, 1, 0, 5 << 4, 2, 1024, 0, 0) + bytes(4)
    pieces = cut(udp(GUEST, 1, C2, 9, data), 16)
    tampered = [p[:23] + b"\x06" + p[24:] for p in pieces]
    assert seen(tmp_path, *tampered)[0] == []


@pytest.mark.parametrize("extensions", [
    [(60, b"\0" + bytes(6))], [(0, b"\1" + bytes(14)), (43, b"\0" + bytes(6))], [(44, bytes(7))], [(51, b"\1" + bytes(10))]],
    ids=["options", "two", "a fragment that is whole", "authentication"])
def test_a_header_before_the_connections_own_does_not_hide_it(tmp_path, extensions):
    assert seen(tmp_path, ip6(SYN, *extensions)) == ([(C6, 4444)], [(C6, [4444])], [])


def test_fragments_of_ipv6(tmp_path):
    def piece(start, stop):
        field = start | (1 if stop < len(SYN) else 0)
        return ip6(SYN[start:stop], (44, b"\0" + struct.pack("!HI", field, 77)))
    assert seen(tmp_path, piece(8, 20), piece(0, 8)) == ([(C6, 4444)], [(C6, [4444])], [])


# -- what is not ----------------------------------------------------------------------

def lost(said: list) -> list:
    return [(e["count"], e["limit"]) for e in said if "fragments" in e["what"] and C2 in e["what"]]


def test_a_datagram_that_is_not_whole_is_said(tmp_path):
    flows, _, said = seen(tmp_path, *cut(tcp(C2, 4444), 8, 16, end=False))
    assert flows == [] and lost(said) == [(1, pcap.MAX_FRAGMENT_BYTES)]
    # what its first piece has is there
    net, said = read(write(tmp_path / "d.pcap", *cut(udp(GUEST, 5, C2, 9, bytes(100)), 64, end=False)))
    assert [(f["dst"], f["dport"]) for f in net["udp"]] == [(C2, 9)] and lost(said)


def test_pieces_that_lie_over_each_other_are_no_datagram(tmp_path):
    """Linux drops all of it, so what it says went nowhere."""
    first, second = cut(tcp(C2, 4444), 8), cut(tcp(C2, 5555), 16)
    flows, _, said = seen(tmp_path, first[0], second[1], cut(tcp(C2, 5555), 8)[1])
    assert flows == [] and lost(said) == [(1, pcap.MAX_FRAGMENT_BYTES)]


def test_an_old_piece_does_not_spoil_a_new_datagram(tmp_path):
    path = write(tmp_path / "c.pcap")
    stale, fresh = cut(tcp(C2, 5555), 8, end=False), cut(tcp(C2, 4444), 8)
    with path.open("ab") as f:
        for at, frame in ((100, stale[0]), (200, fresh[0]), (200, fresh[1])):
            f.write(struct.pack("<4I", at, 0, len(frame), len(frame)) + frame)
    net, said = read(path)
    assert [f["dport"] for f in net["tcp"]] == [4444] and len(lost(said)) == 1


def test_a_flood_of_pieces_has_a_limit_and_is_said(tmp_path):
    flood = [f for i in range(20_000) for f in cut(udp(GUEST, 5, C2, 9, bytes(1200)), 1000, ident=i, end=False)]
    path = write(tmp_path / "c.pcap", *flood, *cut(tcp(C2, 4444), 8, ident=30_000))
    began = time.process_time()
    net, said = read(path)
    assert time.process_time() - began < 3
    assert [f["dport"] for f in net["tcp"]] == [4444] and lost(said) == [(20_000, pcap.MAX_FRAGMENT_BYTES)]


def test_what_is_held_is_given_back(tmp_path):
    whole = pcap.Fragments(lambda key, data, ts: None)
    for i in range(50):
        for piece, last in ((b"a" * 8, False), (b"b" * 8, False), (b"c" * 8, True)):
            whole.add((6, GUEST, C2, i), 0 if i % 2 else 8 * "abc".index(chr(piece[0])), last, piece, 1.0)
    whole.end()
    assert (whole._held, whole._waiting) == (0, {}) and whole.lost > 0


def test_a_protocol_nothing_reads_is_said(tmp_path):
    from sandboxd.tests.test_pcap_limits import frame
    net, said = read(write(tmp_path / "c.pcap", *[frame(GUEST, C2, 132, bytes(40))] * 3, frame(GUEST, "224.0.0.22", 2, bytes(8))))
    [entry] = said
    assert C2 in entry["what"] and "132" in entry["why"] and entry["count"] == 3


def test_headers_without_end_cost_nothing(tmp_path):
    chain = ip6(b"", *[(60, b"\0" + bytes(6))] * 8000)
    path = write(tmp_path / "c.pcap", *[chain] * 50, tcp(C2, 4444))
    began = time.process_time()
    assert seen(tmp_path, *[chain] * 50, tcp(C2, 4444))[0] == SYN_LIST and path.exists()
    assert time.process_time() - began < 3
