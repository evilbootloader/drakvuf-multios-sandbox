"""A TCP connection is read by its bytes, not by the segments its sender cut them
into: a request, a TLS name and a question to a resolver are in the report
whichever way they were sent. What began and has no end is said.
"""
from __future__ import annotations

import random
import struct
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.postprocessing.plugins.cape_plugin import pcap  # noqa: E402
from sandboxd.tests.test_pcap_limits import C2, GUEST, frame, qname, read, write  # noqa: E402

FIRST = 0xFFFFFFF0          # the numbers of a connection begin anywhere, and start over
RESOLVER = "192.0.2.53"


def segment(at: int, data: bytes = b"", flags: int = 0x18, port: int = 80, sport: int = 40000, src: str = GUEST, dst: str = C2) -> bytes:
    """`data` from byte `at` of the connection on."""
    number = (FIRST + 1 + at) & 0xFFFFFFFF
    return frame(src, dst, 6, struct.pack("!HHIIBBHHH", sport, port, number, 0, 5 << 4, flags, 1024, 0, 0) + data)


def syn(**ends) -> bytes:
    return segment(-1, flags=2, **ends)


def cut(data: bytes, *at: int, **ends) -> list:
    """The segments of a connection that sends `data`."""
    return [segment(start, data[start:stop], **ends) for start, stop in zip([0, *at], [*at, len(data)])]


def request(path: str = "/gate", body: bytes = b"", host: str = "c2.example", more: str = "") -> bytes:
    length = f"Content-Length: {len(body)}\r\n" if body and not more else ""
    return f"{'POST' if body else 'GET'} {path} HTTP/1.1\r\nHost: {host}\r\n{length}{more}\r\n".encode() + body


def hello(name: str = "c2.example", padding: int = 0, record: int = 1 << 14) -> bytes:
    """A TLS ClientHello whose server name comes after `padding` bytes of another extension, in records of this size."""
    host = name.encode()
    entry = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    extensions = struct.pack("!HH", 21, padding) + bytes(padding) + struct.pack("!HH", 0, len(entry)) + entry
    body = b"\x03\x03" + bytes(32) + b"\0" + struct.pack("!H", 2) + b"\x13\x01" + b"\1\0" + struct.pack("!H", len(extensions)) + extensions
    message = b"\1" + len(body).to_bytes(3, "big") + body
    return b"".join(b"\x16\x03\x01" + struct.pack("!H", len(message[i:i + record])) + message[i:i + record]
                    for i in range(0, len(message), record))


def question(name: str, ident: int = 7) -> bytes:
    message = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    return struct.pack("!H", len(message)) + message


def seen(tmp_path: Path, *frames: bytes) -> tuple:
    net, said = read(write(tmp_path / "c.pcap", *frames))
    return [(r["method"], r["uri"], r["body"], r["count"]) for r in net["http"]], [t["sni"] for t in net["tls"]], \
        [(d["request"], [a["data"] for a in d["answers"]]) for d in net["dns"]], said


GATE = [("GET", "http://c2.example/gate", "", 1)]


# -- however it was cut ------------------------------------------------------------

@pytest.mark.parametrize("order", ["sent", "backwards", "one twice"])
@pytest.mark.parametrize("at", [(2,), (1, 2, 3, 4), (20,), (39,), tuple(range(1, 40))], ids=["GE", "bytes", "path", "end", "each byte"])
def test_a_request(tmp_path, at, order):
    pieces = cut(request(), *at)
    pieces = {"sent": pieces, "backwards": pieces[::-1], "one twice": [*pieces[:2], *pieces[:1], *pieces[2:]]}[order]
    assert seen(tmp_path, syn(), *pieces) == (GATE, [], [], [])


def test_a_server_name(tmp_path):
    """A browser's greeting has 1.8 KB since its keys are post-quantum, and the name at any place in it."""
    data = hello(padding=1800)
    assert seen(tmp_path, syn(), *cut(data, 1400)) == ([], ["c2.example"], [], [])
    assert seen(tmp_path, syn(), *cut(hello(record=20), 3, 30)) == ([], ["c2.example"], [], [])


def test_a_question_over_tcp_and_its_answer(tmp_path):
    ask = question("a.c2.example") + question("b.c2.example", 8)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes((203, 0, 113, 9))
    answer = struct.pack("!6H", 7, 0x8180, 1, 1, 0, 0) + qname("a.c2.example") + struct.pack("!HH", 1, 1) + record
    answer = struct.pack("!H", len(answer)) + answer
    there, back = {"dst": RESOLVER, "port": 53}, {"src": RESOLVER, "dst": GUEST, "port": 40000, "sport": 53}
    got = seen(tmp_path, syn(**there), *cut(ask, 2, 40, **there), syn(**back), *cut(answer, 2, **back))
    assert got == ([], [], [("a.c2.example", ["203.0.113.9"]), ("b.c2.example", [])], [])


def test_the_requests_of_one_connection(tmp_path):
    data = request("/1") + request("/2", b"id=1") + request("/3")
    for at in ((), (50,), (len(request("/1")) + 2, 130)):
        assert [u for _, u, _, _ in seen(tmp_path, syn(), *cut(data, *at))[0]] == [f"http://c2.example/{n}" for n in (1, 2, 3)]


@pytest.mark.parametrize("more, body", [("", b"stolen=1"), ("Transfer-Encoding: chunked\r\n", b"8\r\nstolen=1\r\n0\r\n\r\n"),
                                        ("", b"x" * 5000)], ids=["length", "chunks", "long"])
def test_a_body_that_comes_after_its_head(tmp_path, more, body):
    data = request("/p", body, more=more)
    head = data.index(b"\r\n\r\n") + 4
    got, _, _, said = seen(tmp_path, syn(), *cut(data, head, head + 3), segment(len(data), request("/after")))
    assert got == [("POST", "http://c2.example/p", body[:4096].decode(), 1), ("GET", "http://c2.example/after", "", 1)] and said == []


def test_a_request_with_the_connections_first_packet(tmp_path):
    assert seen(tmp_path, segment(-1, request(), flags=2)) == (GATE, [], [], [])


def test_what_each_segment_had_is_still_there(tmp_path):
    """Whole requests, with no beginning of the connection in the capture, after a hole in it, and one sent again."""
    assert seen(tmp_path, segment(500, request()), segment(9000, request("/2")), segment(500, request()))[0] == [
        (*GATE[0][:3], 2), ("GET", "http://c2.example/2", "", 1)]
    # another connection between the same two ports
    assert [u for _, u, _, _ in seen(tmp_path, syn(), *cut(request(), 3)[:1], syn(), *cut(request("/new"), 3))[0]] == ["http://c2.example/new"]


@pytest.mark.parametrize("at", [(), (2,), (7,)], ids=["whole", "EH", "word"])
def test_mail_and_irc_are_named(tmp_path, at):
    """The two lists were always empty, which their signatures read as a no."""
    mail, chat = b"EHLO victim-pc\r\n", b"NICK [DEU]x64|4711\r\nUSER bot 0 * :bot\r\n"
    frames = [syn(port=587), *cut(mail, *at, port=587), syn(port=6667), *cut(chat, *at, port=6667)]
    net, said = read(write(tmp_path / "c.pcap", *frames))
    assert [(m["dst"], m["dport"], m["raw"]) for m in net["smtp"]] == [(C2, 587, "EHLO victim-pc")]
    assert [(m["dst"], m["dport"], m["command"], m["params"]) for m in net["irc"]] == [(C2, 6667, "NICK", "[DEU]x64|4711")]
    assert said == []


def test_what_is_neither_mail_nor_irc_is_not(tmp_path):
    """A login to an FTP or POP3 server, a page that has the words, and a client of a server in the guest."""
    login = [syn(port=21), segment(0, b"USER anonymous\r\n", port=21), segment(16, b"PASS NICK\r\n", port=21)]
    page = [syn(), segment(0, request("/", b"EHLO x\r\nNICK y\r\n"))]
    served = [syn(), segment(0, b"EHLO scanner\r\n", src=C2, dst=GUEST, port=25, sport=999)]
    net, said = read(write(tmp_path / "c.pcap", *login, *page, *served))
    assert (net["smtp"], net["irc"], said) == ([], [], [])
    # an IRC client may give a password and its other names first
    first = segment(0, b"PASS x\r\nCAP LS 302\r\nUSER a 0 * :b\r\nNICK c\r\n", port=6667)
    assert [m["params"] for m in read(write(tmp_path / "d.pcap", first))[0]["irc"]] == ["c"]


def test_every_name_an_address_was_asked_for_by_is_listed(tmp_path):
    """The latest one replaced the others; under FakeNet all names have one address."""
    frames = [f for n, name in enumerate(("c2.example", "www.example.org", "c2.example")) for f in (syn(sport=n), segment(0, hello(name), sport=n))]
    net, said = read(write(tmp_path / "c.pcap", *frames, segment(0, hello("other.example"), dst="198.51.100.9")))
    assert net["tls"] == [{"dst": "198.51.100.9", "sni": "other.example"}, {"dst": C2, "sni": "c2.example"}, {"dst": C2, "sni": "www.example.org"}]
    assert [h["hostname"] for h in net["hosts"]] == ["c2.example"] and said == []


def test_an_ordinary_connection_says_nothing(tmp_path):
    """Data that begins like something this reads: a byte of a body, a TLS record of the handshake that is encrypted, a server's answers."""
    noise = random.Random(1)
    data = hello() + b"\x14\x03\x03\0\1\1" + b"\x16\x03\x03\0\x28" + bytes([1]) + bytes(39) + b"\x17\x03\x03\1\0" + bytes(256)
    frames = [syn(), *cut(data, 100, len(hello()), len(hello()) + 6)]
    at = len(data)
    for _ in range(300):
        piece = bytes([noise.choice(b"GPH\x16\x17\0")]) + noise.randbytes(noise.randrange(1, 60))
        frames.append(segment(at, piece))
        at += len(piece)
    back = {"src": C2, "dst": GUEST, "port": 40000, "sport": 80}
    frames += [syn(**back), *cut(b"HTTP/1.1 200 OK\r\n\r\nx", 1, **back)]
    assert seen(tmp_path, *frames) == ([], ["c2.example"], [], [])


# -- and what is not read ------------------------------------------------------------

def test_what_has_no_end_is_said_and_read_as_far_as_it_goes(tmp_path):
    got, names, _, said = seen(tmp_path, syn(), segment(0, request()[:-2]), syn(sport=2), *cut(hello(padding=900), 700, sport=2)[:1])
    assert got == GATE and names == []
    [entry] = said
    assert C2 in entry["what"] and (entry["count"], entry["limit"]) == (2, pcap.MAX_MESSAGE)


def test_a_request_longer_than_is_read_is_said(tmp_path):
    long = request(more="A: " + "b" * 70_000 + "\r\n")
    got, _, _, said = seen(tmp_path, syn(), *cut(long, *range(1400, len(long), 1400)))
    assert got == GATE and [e["count"] for e in said] == [1]


def test_a_hole_that_is_not_filled_does_not_hide_what_follows(tmp_path):
    frames = [syn(), segment(0, b"GET /never HTTP/1.1\r\n"), *(segment(1000 + 100 * i, bytes(100)) for i in range(200)),
              segment(30_000, request("/after"))]
    got, _, _, said = seen(tmp_path, *frames)
    assert "http://c2.example/after" in [u for _, u, _, _ in got] and [e["count"] for e in said] == [1]


def test_what_waits_does_not_cost_the_square_of_it(tmp_path):
    """Connections by the ten thousand that each begin a request, or send it by the byte, or from its end."""
    half = b"POST /x HTTP/1.1\r\nA: " + b"a" * 1300
    flood = [segment(0, half, sport=1 + i % 60_000, port=1 + i // 60_000) for i in range(30_000)]
    byte = half + b"b" * 20_000
    flood += [segment(i, byte[i:i + 1], sport=9) for i in range(len(byte))]
    flood += [segment(1 + 7 * i, b"x" * 7, sport=8) for i in range(9000, 0, -1)]
    path = write(tmp_path / "c.pcap", *flood, syn(port=81), *cut(request(), 3, port=81))
    began = time.process_time()
    net, said = read(path)
    took = time.process_time() - began
    assert "http://c2.example/gate" in [r["uri"] for r in net["http"]] and said
    assert took < 6, f"{took:.1f} s for {len(flood)} packets"


def test_what_waits_has_a_limit_in_memory(monkeypatch):
    monkeypatch.setattr(pcap, "MAX_HELD_BYTES", 1 << 20)
    streams = pcap.Streams(lambda flow, data, ts: None)
    for i in range(3000):
        streams.add((GUEST, i, C2, 80), 1, b"GET /x HTTP/1.1\r\nA: " + b"a" * 1300, False, 1.0)
        streams.add((GUEST, i, C2, 81), 1, b"", True, 1.0)
        streams.add((GUEST, i, C2, 81), 9000, b"b" * 1400, False, 1.0)
        assert streams._held <= 1 << 20
    assert streams.lost > 2000


def test_the_accounts_are_even_at_the_end(tmp_path):
    chance, got = random.Random(3), []
    streams = pcap.Streams(lambda flow, data, ts: got.append(data))
    data = b"".join(request(f"/{i}", b"b" * chance.choice((0, 9, 5000))) for i in range(40))
    for n in range(60):
        cuts = sorted(chance.sample(range(1, len(data)), 30))
        pieces = [(a, data[a:b + chance.choice((0, 0, 40))]) for a, b in zip([0, *cuts], [*cuts, len(data)])]
        chance.shuffle(pieces)
        streams.add((GUEST, n, C2, 80), 99, b"", True, 1.0)
        for at, piece in pieces[:len(pieces) - n % 2]:
            streams.add((GUEST, n, C2, 80), 100 + at, piece, False, 1.0)
    streams.end()
    assert (streams._held, len(streams._holding)) == (0, 0)
    whole = [g.split(b" ", 2)[1] for g in got if b"\r\n\r\n" in g]
    assert whole.count(b"/0") >= 30


@pytest.mark.parametrize("size", range(0, 60, 7))
def test_noise_is_nothing(tmp_path, size):
    chance = random.Random(size)
    frames = [segment(chance.randrange(1 << 32), bytes([chance.choice(b"\x16GP\0")]) + chance.randbytes(size), flags=chance.randrange(256),
                      sport=chance.randrange(5), port=chance.choice((53, 80))) for _ in range(3000)]
    seen(tmp_path, *frames)
