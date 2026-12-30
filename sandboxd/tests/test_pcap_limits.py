"""A capture is read to its end, and what the report leaves out of it is said.

2026-12-24, a guest: 2,050,240 frames in 8 s, then five pings. The pings were
in capture.pcap and not in the report, which said nothing of the 2,000,000
packets it had stopped at.
"""
from __future__ import annotations

import hashlib
import socket
import struct
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.postprocessing.plugins.cape_plugin import modules, pcap  # noqa: E402

GUEST, C2 = "10.10.1.2", "203.0.113.7"


def frame(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\xaa" * 12 + b"\x08\x00" + ip + l4


def tcp(dst: str, dport: int, flags: int = 2, payload: bytes = b"", sport: int = 40000) -> bytes:
    return frame(GUEST, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 1024, 0, 0) + payload)


def udp(src: str, sport: int, dst: str, dport: int, payload: bytes = b"") -> bytes:
    return frame(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)


def ping(dst: str = C2) -> bytes:
    return frame(GUEST, dst, 1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"data")


def qname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def query(name: str, ident: int = 7) -> bytes:
    return udp(GUEST, 5000, "192.0.2.53", 53, struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1))


def answer(name: str, *addresses: str, ident: int = 7) -> bytes:
    body = struct.pack("!6H", ident, 0x8180, 1, len(addresses), 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    for a in addresses:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(a)
    return udp("192.0.2.53", 53, GUEST, 5000, body)


def write(path: Path, *frames: bytes, junk: int = 0) -> Path:
    """A classic pcap: `junk` frames that are not IP, then the frames."""
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        one = struct.pack("<4I", 1000, 0, 14, 14) + b"\xff" * 12 + b"\x88\xb5"
        for at in range(0, junk, 1 << 16):
            f.write(one * min(1 << 16, junk - at))
        for x in frames:
            f.write(struct.pack("<4I", 2000, 0, len(x), len(x)) + x)
    return path


def read(path: Path) -> tuple:
    results: dict = {}
    try:
        return pcap.read_pcap(path, results), results.get("incomplete", [])
    except TypeError:       # before 2026-12-24: there was no way to say it
        return pcap.read_pcap(path), []


def test_what_comes_after_two_million_packets_is_in_the_report(tmp_path):
    path = write(tmp_path / "c.pcap", *[ping()] * 5, tcp(C2, 4444), junk=2_000_100)
    net, cut = read(path)
    assert [e["count"] for e in net["icmp"]] == [5] and [f["dst"] for f in net["tcp"]] == [C2] and cut == []
    assert net["pcap_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_capture_that_takes_too_long_is_cut_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(pcap, "MAX_SECONDS", 0, raising=False)
    monkeypatch.setattr(pcap, "MAX_PACKETS", 3000, raising=False)
    path = write(tmp_path / "c.pcap", tcp(C2, 4444), junk=5000)
    net, cut = read(path)
    assert net["tcp"] == []
    assert [c["what"] for c in cut] == ["the packet capture"] and "packets" in cut[0]["why"]
    # The file's own hash, not the hash of the part that was read
    assert net["pcap_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def few(monkeypatch):
    monkeypatch.setattr(pcap, "MAX_ENTRIES", 20, raising=False)
    monkeypatch.setattr(modules, "MAX_ENTRIES", 20, raising=False)


def http(host: str, path: str = "/", dst: str = C2, dport: int = 80, body: str = "") -> bytes:
    head = f"{'POST' if body else 'GET'} {path} HTTP/1.1\r\nHost: {host}\r\n"
    return tcp(dst, dport, 0x18, f"{head}Content-Length: {len(body)}\r\n\r\n{body}".encode() if body else f"{head}\r\n".encode())


@pytest.mark.parametrize("key,frames,what", [
    ("udp", [udp(GUEST, 1000 + i, C2, 9) for i in range(50)], ["UDP flows of the capture"]),
    ("tcp", [tcp(C2, 9, sport=1000 + i) for i in range(50)], ["TCP connections of the capture"]),
    ("dns", [query(f"n{i}.example") for i in range(50)], ["DNS questions of the capture"]),
    ("http", [http("h", f"/{i}") for i in range(50)], ["HTTP requests of the capture"]),
    ("hosts", [tcp(f"198.51.100.{i}", 9) for i in range(50)], ["TCP connections of the capture", "hosts of the capture"])])
def test_a_list_has_an_end_and_the_report_says_where(tmp_path, few, key, frames, what):
    net, cut = read(write(tmp_path / "c.pcap", *frames))
    assert len(net[key]) == 20
    assert [(c["what"], c["limit"]) for c in cut] == [(w, 20) for w in what]


def test_requests_that_look_alike_are_one_only_where_they_are_the_same(tmp_path):
    """The first server and the first body stood for all of them, with a count of 5."""
    other = "198.51.100.9"
    net, _ = read(write(tmp_path / "c.pcap", *[http("a.example", "/x", body="hello")] * 3, http("a.example", "/x", other, body="hello"),
                        http("a.example", "/x", body="the passwords"), http("a.example", "/x", dport=8080, body="hello")))
    assert [(r["dst"], r["port"], r["body"], r["count"]) for r in net["http"]] == [
        (C2, 80, "hello", 3), (other, 80, "hello", 1), (C2, 80, "the passwords", 1), (C2, 8080, "hello", 1)]


def test_a_scan_of_one_hosts_ports_does_not_hide_the_next_host(tmp_path, few):
    net, cut = read(write(tmp_path / "c.pcap", *(tcp("198.51.100.1", 1 + i) for i in range(50)), tcp(C2, 4444)))
    assert [h["ip"] for h in net["hosts"]] == ["198.51.100.1", C2]
    assert "ports of the capture's hosts" in [c["what"] for c in cut]


def test_pings_and_answers_past_what_is_listed_are_said(tmp_path, monkeypatch):
    addresses = [f"198.51.{i >> 8}.{i & 255}" for i in range(400)]
    frames = [ping(a) for a in addresses for _ in range(3)] + [ping(f"203.0.113.{i}") for i in range(5)]
    frames += [query("many.example")] + [answer("many.example", *addresses[i:i + 40]) for i in range(0, 400, 40)]
    monkeypatch.setattr(pcap, "MAX_ICMP", 400)
    net, cut = read(write(tmp_path / "c.pcap", *frames))
    assert len(net["icmp"]) == 400 and len(net["dns"][0]["answers"]) == 256
    assert {(c["what"], c["limit"], c["count"]) for c in cut} == {
        ("ICMP messages of the capture", 400, 15), ("DNS answers of the capture", 256, None)}


def forged(name: str, size: int, mark: int) -> bytes:
    """An answer nobody asked for, with one record of a type that is kept as hex."""
    body = struct.pack("!6H", 9, 0x8180, 1, 1, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    return udp(C2, 53, GUEST, 5000, body + b"\xc0\x0c" + struct.pack("!HHIHL", 1, 99, 60, size, mark) + bytes(size - 4))


def test_forged_answers_have_a_limit_together_and_leave_the_addresses(tmp_path, monkeypatch):
    """50,000 names of 256 answers, twice as long as on the wire: more than the memory the postprocessing has (2026-12-29)."""
    monkeypatch.setattr(pcap, "MAX_ANSWER_BYTES", 100_000, raising=False)
    flood = [forged(f"n{n % 40}.example", 1200, n) for n in range(400)]
    out, said = read(write(tmp_path / "a.pcap", query("c2.example"), *flood, answer("c2.example", "203.0.113.5", "203.0.113.6")))
    kept = {q["request"]: [a["data"] for a in q["answers"]] for q in out["dns"]}
    assert sum(len(data) for answers in kept.values() for data in answers) <= 100_000
    assert kept["c2.example"] == ["203.0.113.5", "203.0.113.6"] and len(kept) == 41
    [entry] = said
    assert "DNS answers" in entry["what"] and entry["limit"] == 100_000


def test_an_ordinary_answer_of_every_type_is_kept_whole(tmp_path):
    out, said = read(write(tmp_path / "a.pcap", query("a.example"), answer("a.example", *(f"198.51.100.{n}" for n in range(1, 60))),
                           forged("a.example", 4000, 1)))
    assert said == [] and len(out["dns"][0]["answers"]) == 60 and len(out["dns"][0]["answers"][-1]["data"]) == 8000


def test_a_message_of_endless_names_costs_nothing(tmp_path):
    """Its answers' names each point into a chain of one-byte labels, and the
    pointers at its end back to the start: 60 KB of names from two bytes."""
    head = struct.pack("!6H", 7, 0x8180, 1, 4000, 0, 0) + qname("a.example") + struct.pack("!HH", 1, 1)
    chain = b"\x01a" * 4000
    at = len(head)
    rr = struct.pack("!H", 0xC000 | at) + struct.pack("!HHIH", 1, 1, 60, 4) + b"\1\2\3\4"
    body = head + chain + struct.pack("!H", 0xC000 | at) + rr * 3000
    path = write(tmp_path / "c.pcap", *[udp("192.0.2.53", 53, GUEST, 5000, body)] * 3, tcp(C2, 4444))
    began = time.process_time()
    net, _ = read(path)
    assert time.process_time() - began < 1.0 and [f["dst"] for f in net["tcp"]] == [C2]


def test_a_mixed_capture_reads_as_it_did(tmp_path):
    """Nothing near a limit: the values themselves."""
    net, cut = read(write(
        tmp_path / "c.pcap", query("c2.example"), answer("c2.example", C2), tcp(C2, 80),
        tcp(C2, 80, 0x18, b"POST /gate HTTP/1.1\r\nHost: c2.example\r\nUser-Agent: bot\r\n\r\nid=1"),
        udp(GUEST, 1234, "198.51.100.9", 53000, b"x"), ping("198.51.100.1"),
        frame(GUEST, C2, 6, b"\0" * 5), b"\xaa" * 12 + b"\x08\x00\x45"))
    assert cut == []
    assert net["domains"] == [{"domain": "c2.example", "ip": C2}]
    assert [(h["ip"], h["hostname"], h["ports"]) for h in net["hosts"]] == [
        ("192.0.2.53", "", [53]), ("198.51.100.9", "", [53000]), (C2, "c2.example", [80])]
    assert [(r["uri"], r["method"], r["user-agent"], r["body"], r["count"]) for r in net["http"]] == [
        ("http://c2.example/gate", "POST", "bot", "id=1", 1)]
    assert net["dns"][0]["answers"] == [{"type": "A", "data": C2}] and len(net["udp"]) == 3 and len(net["icmp"]) == 1


def network(tmp_path, records: list, path: Path) -> tuple:
    import orjson
    (tmp_path / "aux").mkdir(exist_ok=True)
    (tmp_path / "aux" / "unixsocketmon.log").write_bytes(b"".join(orjson.dumps(r) + b"\n" for r in records))
    module = modules.Network.__new__(modules.Network)
    module.aux_path, module.pcap_path, module.results = tmp_path / "aux", str(path), {}
    module.options = SimpleNamespace(scope="sample", sample_pids={100})
    module.platform = "ubuntu"
    return module.run(), module.results.get("incomplete", [])


def connection(i: int, dport: int = 80) -> dict:
    return {"PID": 100, "Protocol": "TCP", "LocalIp": GUEST, "LocalPort": 1000 + i, "RemoteIp": C2, "RemotePort": dport,
            "TimeStamp": "1.0", "ProcessName": "/tmp/bot"}


def test_many_connections_to_one_peer_do_not_cost_their_square(tmp_path):
    n = 12_000
    path = write(tmp_path / "c.pcap", *(tcp(C2, 80, sport=1000 + i) for i in range(n)))
    began = time.process_time()
    net, cut = network(tmp_path, [connection(i) for i in range(n)], path)
    took = time.process_time() - began
    assert len(net["tcp"]) == n and {f["process_id"] for f in net["tcp"]} == {100} and cut == []
    assert took < 5, f"{took:.0f} s for {n} connections"


def test_what_the_guest_reported_has_an_end_too(tmp_path, few):
    net, cut = network(tmp_path, [connection(i, dport=5000 + i) for i in range(50)], write(tmp_path / "c.pcap"))
    assert len(net["tcp"]) == 20 and [c["what"] for c in cut] == ["connections the guest's kernel reported"]
