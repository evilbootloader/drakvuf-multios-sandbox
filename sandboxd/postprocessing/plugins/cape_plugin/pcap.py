"""capture.pcap, read with the standard library, in the shapes of CAPE's
`network` processing module.

CAPE's own reader (modules/processing/network.py) is dpkt, dnspython and a
good part of CAPE; none of the three is in the venv. What signatures and the
report read from it is small -- who was talked to, what was asked of DNS and
answered, which HTTP requests were made, which TLS names were asked for --
and a classic pcap of Ethernet frames, which is what `argv_tcpdump` writes
(tcpdump -w on the clone's VLAN sub-interface: linktype 1, no 802.1Q tag),
needs only `struct` to give it up.

Nothing here resolves, looks up or connects to anything: CAPE's reader can
do reverse DNS and GeoIP, and a sandbox's Dom0 must not ask the internet
about a sample's peers.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
import time
from collections import OrderedDict, deque
from pathlib import Path
from socket import inet_ntoa
from typing import Callable, Dict, Optional, Tuple

from .incomplete import note

_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ",
                 b"CONNECT ")
# How a client begins with a mail server and with an IRC server; an IRC client
# can say up to three other things first
_LINES = (b"EHLO ", b"HELO ", b"NICK ")
_IRC = re.compile(rb"(?:(?:PASS|CAP|USER) [^\r\n]{0,500}\r?\n){0,3}NICK +([^\r\n ]{1,100})")
# Seconds of processor time for one capture, of the postprocessing child's
# 1800. A small packet takes 1.5 us, one that opens a connection 3.2
# (2026-12-29), so the 60 million of them that a capture can hold
# (config.CAPTURE_MAX_MIB) take 90 to 190 s. It was 2,000,000
# packets until 2026-12-24, which a clone sends in 8 s, and what it did after them
# was not in the report.
MAX_SECONDS = 300
# Entries of one kind the report lists: a sample chooses how many ports, names
# and paths it uses. The browser is given all of them, 160 bytes each and more.
MAX_ENTRIES = 50_000
MAX_ICMP = 1000             # sender, receiver and type; and as many again of what is no ping
MAX_ANSWERS = 256           # of one name
# And of all names, with what an answer takes in memory beside its text: a
# record of another type is twice its bytes. Anyone can answer a question the
# guest never asked. An ordinary capture has some hundreds
MAX_ANSWER_BYTES = 32 << 20
ANSWER_BYTES = 300
# The addresses and names a name has whatever the others had
ANSWERS_ALWAYS = 8
MAX_HTTP_BYTES = 32 << 20   # of all requests, as they were on the wire
MAX_NAME = 255              # a DNS name's length, and so a TLS server's
# Pieces of datagrams sent in fragments that wait for the rest of theirs: Linux
# keeps 4 MiB too, for 30 s
MAX_FRAGMENT_BYTES = 4 << 20
FRAGMENT_BYTES = 700        # what one takes beside its bytes, the first of a datagram
FRAGMENT_SECONDS = 30
# Of a TCP connection, the beginning of a request, of a TLS greeting or of a
# question to a resolver that waits for its end: of one (a DNS message can have
# 65,535 bytes) and of all of them, with what a piece takes beside its bytes
MAX_MESSAGE = (1 << 16) + 1
MAX_HELD_BYTES = 16 << 20
HELD_BYTES = 500
MAX_EARLY = 64              # segments of a connection that came before the one they follow
MAX_BODY = 4096             # of a request's body
MAX_HELLO_RECORDS = 16
MORE = "there are more than are listed: the first and the latest are"


class Bounded(dict):
    """The entries of one kind, up to `limit`. The sample chooses how many
    there are and which come first, so a full table is not the first ones: half
    of it is, a quarter is for the first entry of each far end (`end`) not in
    it yet, and the rest is the latest. A flood then hides neither what came
    before it, nor what comes after it, nor another host in the middle of it.
    `dropped` counts what had to go, `gone` is called with each."""

    def __init__(self, limit: int, gone: Callable[[object], None] = lambda entry: None):
        super().__init__()
        self.dropped, self._gone = 0, gone
        self._room, self._first, self._new = limit, limit // 2, limit // 4
        self._ends: set = set()
        self._late: deque = deque()

    def entry(self, key, make: Callable[[], object], end=None, size: int = 1):
        """The entry of `key`, made if there is none. `size`: how many entries' room it takes."""
        found = self.get(key)
        if found is None:
            found = self[key] = make()
            self._room -= size
            if size <= self._first:
                self._first -= size
                self._ends.add(end)
            elif end is not None and size <= self._new and end not in self._ends:
                self._new -= size
                self._ends.add(end)
            else:
                self._late.append((key, size))
            while self._room < 0 and self._late:
                oldest, freed = self._late.popleft()
                self._gone(self.pop(oldest))
                self._room += freed
                self.dropped += 1
        return found


class Fragments:
    """Datagrams that were sent in fragments, put together as Linux does it: a
    piece that comes twice is one, pieces that lie over each other are no
    datagram. `read` gets each that is whole, and of one that is given up the
    first piece, which has the ports. `lost` counts those, `first` is the
    receiver of the first."""

    def __init__(self, read: Callable[[tuple, bytes, float], None]):
        self._read = read
        self._waiting: OrderedDict = OrderedDict()  # key -> [since, pieces by offset, their bytes, the datagram's length]
        self._held = 0
        self.lost, self.first = 0, ""

    def add(self, key: tuple, offset: int, last: bool, piece: bytes, ts: float) -> None:
        """`key` begins with the protocol and the two addresses."""
        if key in self._waiting and ts - self._waiting[key][0] > FRAGMENT_SECONDS:
            self._give_up(key)
        waiting = self._waiting.setdefault(key, [ts, {}, 0, None])
        pieces = waiting[1]
        if last:
            waiting[3] = offset + len(piece)
        else:
            piece = piece[:len(piece) & ~7]
        if pieces.get(offset) == piece:
            return
        if offset in pieces or waiting[2] + len(piece) > 0xFFFF:
            self._give_up(key)
            return
        pieces[offset] = piece
        waiting[2] += len(piece)
        self._held += len(piece) + FRAGMENT_BYTES
        if waiting[3] is not None and waiting[2] >= waiting[3]:
            end = 0
            for at in sorted(pieces):
                if at != end:
                    self._give_up(key)
                    return
                end += len(pieces[at])
            self._forget(key)
            self._read(key, b"".join(pieces[at] for at in sorted(pieces)), ts)
        while self._held > MAX_FRAGMENT_BYTES:
            self._give_up(next(iter(self._waiting)))

    def _forget(self, key: tuple) -> list:
        waiting = self._waiting.pop(key)
        self._held -= sum(len(piece) + FRAGMENT_BYTES for piece in waiting[1].values())
        return waiting

    def _give_up(self, key: tuple) -> None:
        since, pieces, _, _ = self._forget(key)
        self.lost += 1
        self.first = self.first or key[2]
        if 0 in pieces:
            self._read(key, pieces[0], since)

    def end(self) -> None:
        while self._waiting:
            self._give_up(next(iter(self._waiting)))


def _ipv6_payload(proto: int, data: bytes, at: int) -> tuple:
    """(protocol, offset, fragment header) of what follows IPv6's extension
    headers from `at` on, of which there may be any number; the third is None
    where it is not a fragment."""
    while True:
        if proto == 44:
            field, ident = struct.unpack_from("!HI", data, at + 2)
            if field & 0xFFF9:
                return data[at], at + 8, (field, ident)
            size = 8                                # the only piece there is
        elif proto in (0, 43, 60, 135):             # options, routing, mobility
            size = (data[at + 1] + 1) * 8
        elif proto == 51:                           # AH
            size = (data[at + 1] + 2) * 4
        else:
            return proto, at, None
        proto, at = data[at], at + size


def zone(name: str) -> str:
    """The far end of a DNS name for `Bounded`: a thousand names below one
    domain (a tunnel) are one."""
    return ".".join(name.lower().rsplit(".", 2)[-2:])


# ICMPv6's numbers for what ICMPv4 calls an echo request, an echo reply and
# "unreachable" -- which here is every error ICMPv6 has (too big, time
# exceeded, a bad header). network_icmp knows ICMPv4's numbers only, and took
# an IPv6 host that answered "unreachable" (1) for a ping the sample sent.
_ICMP6 = {128: 8, 129: 0, 1: 3, 2: 3, 3: 3, 4: 3}


def _dns_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    """The name at `offset` (compression followed), and the offset after it.
    IndexError for one longer than a name can be: pointers can make 64 KB of
    labels out of each of a message's thousands of names."""
    labels, end, size = [], None, 0
    while offset < len(data) and depth < 16:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            offset, depth = pointer, depth + 1
            continue
        size += length + 1
        if size > MAX_NAME:
            raise IndexError("a DNS name too long")
        labels.append(data[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    return ".".join(labels), end if end is not None else offset


def _parse_dns(data: bytes) -> Optional[dict]:
    if len(data) < 12:
        return None
    ident, flags, qd, an = struct.unpack_from("!HHHH", data, 0)
    if qd == 0 or qd > 8:
        return None
    offset, questions = 12, []
    try:
        for _ in range(qd):
            name, offset = _dns_name(data, offset)
            qtype, _ = struct.unpack_from("!HH", data, offset)
            offset += 4
            questions.append((name, _DNS_TYPES.get(qtype, str(qtype))))
        answers = []
        for _ in range(an if flags & 0x8000 else 0):
            _, offset = _dns_name(data, offset)
            rtype, _, _, rdlen = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            rdata = data[offset:offset + rdlen]
            if rtype == 1 and rdlen == 4:
                value = str(ipaddress.IPv4Address(rdata))
            elif rtype == 28 and rdlen == 16:
                value = str(ipaddress.IPv6Address(rdata))
            elif rtype in (2, 5, 12):
                value, _ = _dns_name(data, offset)
            else:
                value = rdata.hex()
            answers.append({"type": _DNS_TYPES.get(rtype, str(rtype)), "data": value})
            offset += rdlen
    except (struct.error, IndexError):
        return None
    return {"id": ident, "response": bool(flags & 0x8000), "rcode": flags & 0xF,
            "questions": questions, "answers": answers}


def _hello(data: bytes) -> Tuple[bytes, int]:
    """The TLS ClientHello that `data` begins with, in one record whatever
    number it was sent in, and how many bytes it takes: more than there are
    where its end is not there yet."""
    hello, at, need = b"", 0, MAX_MESSAGE + 1
    for _ in range(MAX_HELLO_RECORDS):
        if len(data) < at + 5:
            need = at + 5
            break
        size = struct.unpack_from("!H", data, at + 3)[0]
        # A record of another kind: there is no more of it, or it was none
        if data[at] != 0x16:
            need = at
            break
        hello += bytes(data[at + 5:at + 5 + size])
        at += 5 + size
        if len(data) < at or len(hello) >= 4 and len(hello) >= 4 + int.from_bytes(hello[1:4], "big"):
            need = at
            break
    return bytes(data[:3]) + struct.pack("!H", len(hello) & 0xFFFF) + hello, need


def _need(data: bytes, looked: int, resolver: bool) -> Optional[int]:
    """How many bytes the message at the beginning of `data` takes, more than
    there are where its end is not there yet; None where nothing that is read
    here begins like this. The first `looked` bytes were looked at before.
    `resolver`: one end is port 53."""
    size = len(data)
    if data[0] == 0x16:
        if (size < 2 or data[1] == 3) and (size < 6 or data[5] == 1) and (size < 10 or data[9] == 3):
            return _hello(data)[1]
    elif data.startswith(_HTTP_METHODS):
        end = data.find(b"\r\n\r\n", max(0, looked - 3))
        if end < 0:
            return size + 1
        body = end + 4
        length = _BODY_LENGTH.search(data, 0, body)
        if length and length[1]:
            return body + min(int(length[1]), MAX_BODY)
        if length and size < body + MAX_BODY:       # in chunks, the last one empty
            last = data.find(b"0\r\n\r\n", body)
            # Not looked for at every byte: `_unfinished` finds it too
            return last + 5 if last >= 0 else min(size + 256, body + MAX_BODY)
        return min(size, body + MAX_BODY) if length else body
    elif size < 8 and any(word.startswith(bytes(data)) for word in _HTTP_METHODS + _LINES):
        return size + 1
    elif data.startswith(_LINES) or _IRC.match(data):
        end = data.find(b"\n", max(0, looked - 1))
        return size if end >= 0 else size + 1
    if resolver:
        if size < 14:
            return 14
        length, _, _, questions = struct.unpack_from("!4H", data)
        if length >= 12 and 0 < questions <= 8:
            return 2 + length
    return None


class _Stream:
    """One direction of a TCP connection: the number of the next byte; the
    beginning of a message that waits for its end, how much of it was looked
    at and how long it has to be; segments that came early, by their number;
    how much of a request's body is still to come."""
    __slots__ = ("next", "begun", "looked", "need", "early", "body")

    def __init__(self, first: int):
        self.next, self.begun, self.looked, self.need, self.early, self.body = first, bytearray(), 0, 0, {}, 0


class Streams:
    """What TCP connections carry, by the order of its bytes and not by the
    segments the sender cut them into. `read` gets each message (`_need`) once
    it is whole. `lost` counts those that began and were given up, with what
    there is of them read; `first` is the receiver of the first.

    Bytes that are sent again are not compared with the first ones: which of
    two the other end took is not in the capture. What is whole in a segment
    of its own is read each time it comes."""

    def __init__(self, read: Callable[[tuple, bytes, float], None]):
        self._read = read
        self._streams: OrderedDict = OrderedDict()      # (source, port, destination, port) -> _Stream
        self._holding: OrderedDict = OrderedDict()      # those of them that hold something
        self._held, self._now = 0, 0.0
        self.lost, self.first = 0, ""

    def add(self, flow: tuple, number: int, data: bytes, syn: bool, ts: float) -> None:
        self._now = ts
        stream = self._streams.get(flow)
        if syn:
            if stream is not None:
                self._end(flow, stream)                 # another connection between the same ports
            number = (number + 1) & 0xFFFFFFFF
        if syn or stream is None:
            stream = self._streams[flow] = _Stream(number)
            if len(self._streams) > MAX_ENTRIES:
                self._end(*self._streams.popitem(last=False))
        if not data:
            return
        ahead = (number - stream.next) & 0xFFFFFFFF
        if not ahead:
            self._take(flow, stream, data)
        elif ahead < 1 << 31:
            before = stream.early.get(number)
            if before is None or len(before) < len(data):
                stream.early[number] = data
                self._hold(flow, len(data) + HELD_BYTES if before is None else len(data) - len(before))
            if len(stream.early) > MAX_EARLY or ahead > MAX_MESSAGE:
                self._pass_gap(flow, stream)
        else:
            self._read_all(flow, data)                  # sent again, all of it or the first bytes
            data = data[(1 << 32) - ahead:]
            if data:
                self._take(flow, stream, data)
        if stream.early:
            self._catch_up(flow, stream)
        while self._held > MAX_HELD_BYTES and self._holding:
            flow = next(iter(self._holding))
            self._end(flow, self._streams[flow])

    def _take(self, flow: tuple, stream: _Stream, data: bytes) -> None:
        """The next bytes of a connection."""
        stream.next = (stream.next + len(data)) & 0xFFFFFFFF
        if stream.body:
            body, data = data[:stream.body], data[stream.body:]
            stream.body -= len(body)
            self._read_all(flow, body)
            if not data:
                return
        if stream.begun:
            stream.begun += data
            self._hold(flow, len(data))
            if len(stream.begun) < min(stream.need, MAX_MESSAGE):
                return
            data = stream.begun
        left, need, stream.body = self._read_all(flow, data, stream.looked)
        if left and len(left) < MAX_MESSAGE:
            if left is not stream.begun:
                self._drop(flow, stream)
                stream.begun = bytearray(left)
                self._hold(flow, len(left) + HELD_BYTES)
            # Up to where there is no end of a head
            stream.looked = len(left) if left.find(b"\r\n\r\n", max(0, stream.looked - 3)) < 0 else 0
            stream.need = need
            return
        self._drop(flow, stream)
        if left:
            self._give_up(flow, left)

    def _read_all(self, flow: tuple, data: bytes, looked: int = 0) -> Tuple[bytes, int, int]:
        """Read the messages that are whole at the beginning of `data`. Returns
        what is left where another one begins, how many bytes that one needs,
        and how many of the last request's body are still to come."""
        resolver = 53 in (flow[1], flow[3])
        while data:
            need = _need(data, looked, resolver)
            if need is None:
                break
            if need > len(data):
                return data, need, 0
            looked, to_come = 0, 0
            message, data = bytes(data[:need]), data[need:]
            if message.startswith(_HTTP_METHODS):
                length = _BODY_LENGTH.search(message) if need > MAX_BODY else None
                more = message.index(b"\r\n\r\n") + 4 + int(length[1]) - need if length and length[1] else 0
                # Of a long body, or one whose head does not say how long it is
                if more > 0:
                    to_come = max(0, more - len(data))
                    data = data[more:]
                elif data and _need(data, 0, False) is None:
                    message, data = message + bytes(data[:MAX_BODY]), b""
            self._read(flow, message, self._now)
            if to_come:
                return b"", 0, to_come
        return b"", 0, 0

    def _catch_up(self, flow: tuple, stream: _Stream) -> None:
        """Take what came early, as far as it follows."""
        while stream.early:
            number = min(stream.early, key=lambda n: (n - stream.next + (1 << 31)) & 0xFFFFFFFF)
            ahead = (number - stream.next) & 0xFFFFFFFF
            if 0 < ahead < 1 << 31:
                return
            data = stream.early.pop(number)
            self._held -= len(data) + HELD_BYTES
            data = data[(1 << 32) - ahead:] if ahead else data
            if data:
                self._take(flow, stream, data)
        if not stream.begun:
            self._holding.pop(flow, None)

    def _pass_gap(self, flow: tuple, stream: _Stream) -> None:
        """What is missing does not come, or not in time: read on after it."""
        self._unfinished(flow, stream)
        stream.body = 0
        stream.next = min(stream.early, key=lambda n: (n - stream.next) & 0xFFFFFFFF)
        self._catch_up(flow, stream)

    def _unfinished(self, flow: tuple, stream: _Stream) -> None:
        begun = stream.begun
        if begun:
            self._drop(flow, stream)
            left = self._read_all(flow, begun)[0]
            if left:
                self._give_up(flow, left)

    def _give_up(self, flow: tuple, data: bytes) -> None:
        """Read what there is of a message without its end. Not counted: a few
        bytes, which may begin anything, and a request that lacks some of its body."""
        if len(data) >= 14 and not (data.startswith(_HTTP_METHODS) and b"\r\n\r\n" in data):
            self.lost += 1
            self.first = self.first or flow[2]
        self._read(flow, bytes(data), self._now)

    def _hold(self, flow: tuple, size: int) -> None:
        self._held += size
        self._holding[flow] = None

    def _drop(self, flow: tuple, stream: _Stream) -> None:
        if stream.begun:
            self._held -= len(stream.begun) + HELD_BYTES
            stream.begun, stream.looked, stream.need = bytearray(), 0, 0
            if not stream.early:
                self._holding.pop(flow, None)

    def _end(self, flow: tuple, stream: _Stream) -> None:
        self._unfinished(flow, stream)
        while stream.early:
            self._pass_gap(flow, stream)
        self._unfinished(flow, stream)

    def end(self) -> None:
        while self._holding:
            flow = next(iter(self._holding))
            self._end(flow, self._streams[flow])


def _tls_sni(payload: bytes) -> Optional[str]:
    """The server_name of a TLS ClientHello in one record."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 5 + 4 + 2 + 32
        pos += 1 + payload[pos]                                   # session id
        pos += 2 + struct.unpack_from("!H", payload, pos)[0]      # cipher suites
        pos += 1 + payload[pos]                                   # compression
        end = pos + 2 + struct.unpack_from("!H", payload, pos)[0]
        pos += 2
        while pos + 4 <= min(end, len(payload)):
            ext, length = struct.unpack_from("!HH", payload, pos)
            pos += 4
            if ext == 0 and length >= 5:
                name_len = struct.unpack_from("!H", payload, pos + 3)[0]
                if name_len > MAX_NAME:
                    return None
                return payload[pos + 5:pos + 5 + name_len].decode("ascii", "replace")
            pos += length
    except (struct.error, IndexError):
        pass
    return None


# A request's `Content-Length`, or without a number that it comes in chunks
_BODY_LENGTH = re.compile(rb"\r\n(?:content-length:[ \t]*(\d{1,9})|transfer-encoding:[ \t]*chunked)", re.IGNORECASE)


def _parse_http(payload: bytes, dst: str, dport: int) -> Optional[dict]:
    if not payload.startswith(_HTTP_METHODS):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    try:
        method, path, version = lines[0].decode("latin-1").split(" ", 2)
    except ValueError:
        return None
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.decode("latin-1").partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    host = headers.get("host", dst)
    # `dst`: the server's address, which the Host header need not be -- and
    # what says whose request this was (modules.Network)
    return {"count": 1, "host": host, "dst": dst, "port": dport, "method": method, "path": path,
            "uri": f"http://{host}{path}" if path.startswith("/") else path,
            "version": version.replace("HTTP/", ""), "user-agent": headers.get("user-agent", ""),
            "data": head.decode("latin-1") + "\r\n\r\n", "body": body[:MAX_BODY].decode("latin-1")}


def read_pcap(path: Path, results: Optional[dict] = None) -> dict:
    """CAPE's `network` keys from a pcap: {} when there is none or it is not
    a classic Ethernet pcap. What is left out is noted on `results`
    (incomplete.py)."""
    results = {} if results is None else results
    if not path.is_file() or path.stat().st_size < 24:
        return {}
    sha = hashlib.sha256()
    tcp, udp, http, queries, sni, smtp, irc = (Bounded(MAX_ENTRIES) for _ in range(7))
    hosts = Bounded(MAX_ENTRIES, lambda known: add_ports(-len(known)))
    # What network_icmp leaves out (echo replies, unreachables) has a table of
    # its own: a thousand of them hid the ping it looks for
    icmp, icmp_other = Bounded(MAX_ICMP), Bounded(MAX_ICMP)
    messages = ports = answer_bytes = 0
    ports_left_out = False
    by_id: Dict[tuple, dict] = {}       # (DNS id, name) -> its entry in `queries`
    locals_ = Bounded(MAX_ENTRIES)      # addresses, as keys
    unread: Dict[int, list] = {}        # an IP protocol nothing here reads -> its first receiver, and how many
    until = time.process_time() + MAX_SECONDS

    def add_ports(n: int) -> None:
        nonlocal ports
        ports += n

    def add_host(ip: str, port: int) -> None:
        """A host stays listed when there is no room for another port: a scan
        of one must not hide the next."""
        nonlocal ports_left_out
        known = hosts.entry(ip, set)
        if port not in known:
            if ports < MAX_ENTRIES:
                known.add(port)
                add_ports(1)
            else:
                ports_left_out = True

    def dns(payload: bytes, src: str, ts: float) -> None:
        nonlocal answer_bytes
        message = _parse_dns(payload)
        if message is None:
            return
        for name, qtype in message["questions"]:
            key = (name.lower(), qtype)
            if not message["response"]:
                locals_.entry(src, lambda: True)
            entry = by_id.get((message["id"], name.lower())) if message["response"] else None
            entry = entry or queries.entry(key, lambda: {
                "request": name, "type": qtype, "answers": [], "first_seen": ts}, zone(name))
            if not message["response"]:
                if len(by_id) >= MAX_ENTRIES:
                    by_id.clear()       # a later answer finds its entry by name and type
                by_id[(message["id"], name.lower())] = entry
            else:
                if message["rcode"] == 3 and not entry["answers"]:
                    entry["answers"].append({"type": "NXDOMAIN", "data": ""})
                for answer in message["answers"]:
                    if answer in entry["answers"]:
                        continue
                    if len(entry["answers"]) >= MAX_ANSWERS:
                        note(results, "DNS answers of the capture",
                             "a name has more than are listed", MAX_ANSWERS)
                        break
                    if len(entry["answers"]) >= ANSWERS_ALWAYS or len(answer["data"]) > MAX_NAME:
                        answer_bytes += ANSWER_BYTES + len(answer["data"])
                        if answer_bytes > MAX_ANSWER_BYTES:
                            note(results, "DNS answers of the capture", "they are longer together than what "
                                 "is kept (bytes): of each name the first addresses are there", MAX_ANSWER_BYTES)
                            continue
                    entry["answers"].append(answer)

    def message(flow: tuple, data: bytes, ts: float) -> None:
        """What a TCP connection carries, from the beginning of a message on."""
        src, sport, dst, dport = flow
        request = _parse_http(data, dst, dport)
        if request:
            # The same request again, to the same server, is one with a count
            key = (request["host"], request["path"], request["method"], dst, dport, hash(data))
            known = http.entry(key, lambda: request, dst, 1 + len(data) * MAX_ENTRIES // MAX_HTTP_BYTES)
            if known is not request:
                known["count"] += 1
            return
        nick = _IRC.match(data)
        # What the guest sends, not what is sent to a server of its own
        if (nick or data.startswith(_LINES)) and dst not in locals_:
            ends = {"src": src, "sport": sport, "dst": dst, "dport": dport}
            if nick:
                irc.entry((dst, dport, nick[1]), lambda: {
                    **ends, "type": "client", "command": "NICK", "params": nick[1].decode("latin-1")}, dst)
            else:
                line = data.splitlines()[0][:MAX_NAME + 5].decode("latin-1")
                smtp.entry((dst, dport, line), lambda: {**ends, "raw": line}, dst)
        elif data[0] == 0x16:
            name = _tls_sni(_hello(data)[0])
            if name:
                sni.entry((dst, name), lambda: name, zone(name))
        elif 53 in (sport, dport):
            dns(data[2:], src, ts)

    streams = Streams(message)

    def packet(proto: int, src: str, dst: str, l4: bytes, ts: float) -> None:
        """What a datagram carries, from its own header on."""
        nonlocal messages
        if proto == 6 and len(l4) >= 20:
            sport, dport, number = struct.unpack_from("!HHI", l4, 0)
            flags = l4[13]
            payload = l4[(l4[12] >> 4) * 4:]
            if flags & 0x02 and not flags & 0x10:     # SYN: the connection
                locals_.entry(src, lambda: True)
                tcp.entry((src, sport, dst, dport), lambda: {
                    "src": src, "sport": sport, "dst": dst, "dport": dport,
                    "offset": 0, "time": round(ts - first_ts, 6)}, dst)
                add_host(dst, dport)
            if payload or flags & 0x02:
                streams.add((src, sport, dst, dport), number, payload, bool(flags & 0x02), ts)
        elif proto == 17 and len(l4) >= 8:
            sport, dport = struct.unpack_from("!HH", l4, 0)
            payload = l4[8:]
            udp.entry((src, sport, dst, dport), lambda: {
                "src": src, "sport": sport, "dst": dst, "dport": dport,
                "offset": 0, "time": round(ts - first_ts, 6)}, dst)
            if 53 in (sport, dport) or 5355 in (sport, dport):
                dns(payload, src, ts)
        elif proto in (1, 58) and len(l4) >= 4:
            # ICMPv6's housekeeping is every IPv6 interface's, not a
            # ping: multicast listener reports (130-132, 143) and
            # neighbour discovery (133-137). A router solicitation to
            # ff02::2 made network_icmp (severity 3) fire on every
            # Linux job.
            if proto == 58 and (130 <= l4[0] <= 137 or l4[0] == 143):
                return
            messages += 1
            kind = _ICMP6.get(l4[0], l4[0]) if proto == 58 else l4[0]
            (icmp_other if kind in (0, 3) else icmp).entry((src, dst, l4[0]), lambda: {
                "src": src, "dst": dst, "type": kind, "data": l4[4:68].hex(), "count": 0,
                **({"icmpv6_type": l4[0]} if proto == 58 else {})}, dst)["count"] += 1
        elif proto not in (1, 2, 6, 17, 58):        # 2: IGMP, which every guest's kernel speaks
            unread.setdefault(proto, [dst, 0])[1] += 1

    def whole(key: tuple, data: bytes, ts: float) -> None:
        """A datagram put together from its fragments, of `key`."""
        proto, src, dst, _ = key
        try:
            if ":" in src:
                proto, at, _ = _ipv6_payload(proto, data, 0)
                data = data[at:]
            packet(proto, src, dst, data, ts)
        except (struct.error, IndexError, ValueError):
            pass

    fragments = Fragments(whole)
    with path.open("rb") as f:
        header = f.read(24)
        sha.update(header)
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            return {}
        nanos = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        if struct.unpack_from(endian + "I", header, 20)[0] != 1:
            return {}
        first_ts = None
        n = 0
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                sha.update(rec)
                break
            n += 1
            if not n & 0x3FF and time.process_time() > until:
                note(results, "the packet capture",
                     f"reading it was ended after {n - 1} packets, for its time (seconds)", MAX_SECONDS)
                sha.update(rec)
                for piece in iter(lambda: f.read(1 << 20), b""):
                    sha.update(piece)
                break
            sec, frac, caplen, _ = struct.unpack(endian + "IIII", rec)
            frame = f.read(caplen)
            sha.update(rec)
            sha.update(frame)
            if len(frame) < caplen:
                break
            ts = sec + frac / (1e9 if nanos else 1e6)
            if first_ts is None:
                first_ts = ts
            ethertype = struct.unpack_from("!H", frame, 12)[0] if len(frame) >= 14 else 0
            offset = 14
            if ethertype == 0x8100 and len(frame) >= 18:
                ethertype = struct.unpack_from("!H", frame, 16)[0]
                offset = 18
            try:
                if ethertype == 0x0800:
                    ihl = (frame[offset] & 0x0F) * 4
                    total, ident, field = struct.unpack_from("!HHH", frame, offset + 2)
                    proto = frame[offset + 9]
                    src = inet_ntoa(frame[offset + 12:offset + 16])
                    dst = inet_ntoa(frame[offset + 16:offset + 20])
                    l4 = frame[offset + ihl:offset + total]
                    if field & 0x3FFF:
                        fragments.add((proto, src, dst, ident), (field & 0x1FFF) * 8, not field & 0x2000, l4, ts)
                        continue
                elif ethertype == 0x86DD:
                    src = str(ipaddress.IPv6Address(frame[offset + 8:offset + 24]))
                    dst = str(ipaddress.IPv6Address(frame[offset + 24:offset + 40]))
                    size = struct.unpack_from("!H", frame, offset + 4)[0]
                    data = frame[offset + 40:offset + 40 + size] if size else frame[offset + 40:]
                    proto, at, piece = _ipv6_payload(frame[offset + 6], data, 0)
                    l4 = data[at:]
                    if piece:
                        fragments.add((proto, src, dst, piece[1]), piece[0] & 0xFFF8, not piece[0] & 1, l4, ts)
                        continue
                else:
                    continue
                packet(proto, src, dst, l4, ts)
            except (struct.error, IndexError, ValueError, OSError):
                continue        # OSError: inet_ntoa's, of an address cut short
        fragments.end()
        streams.end()

    # The guest is whoever opened connections or asked DNS; a host is what it
    # sent to, broadcast and multicast aside. A capture in which it did
    # neither names no hosts rather than guessing which side was the guest.
    for flow in udp.values():
        try:
            address = ipaddress.ip_address(flow["dst"])
        except ValueError:
            continue
        if flow["src"] in locals_ and not (address.is_multicast or address.is_unspecified
                                           or flow["dst"] == "255.255.255.255"):
            add_host(flow["dst"], flow["dport"])

    for table, what in ((tcp, "TCP connections"), (udp, "UDP flows"), (http, "HTTP requests"), (queries, "DNS questions"),
                        (hosts, "hosts"), (sni, "TLS names"), (smtp, "greetings to mail servers"), (irc, "names given to IRC servers"),
                        (locals_, "addresses of the guest")):
        if table is http and table.dropped and len(table) < MAX_ENTRIES:
            note(results, "HTTP requests of the capture", "they are longer together than what is kept (bytes)", MAX_HTTP_BYTES)
        elif table.dropped:
            note(results, f"{what} of the capture", MORE, MAX_ENTRIES)
    if ports_left_out:
        note(results, "ports of the capture's hosts", "there are more than are listed", MAX_ENTRIES)
    if fragments.lost:
        note(results, f"datagrams of the capture sent in fragments, among them one to {fragments.first}",
             "they were not put together: a piece is not there, two do not fit each other, or there were more at once than are "
             "kept (bytes)", MAX_FRAGMENT_BYTES, fragments.lost)
    if streams.lost:
        note(results, f"requests, TLS names and DNS questions of the capture's TCP connections, among them one to {streams.first}",
             "one began and its end is not there, or is further on than is read (bytes)", MAX_MESSAGE, streams.lost)
    if unread:
        note(results, f"packets of the capture that are neither TCP, UDP nor ICMP, among them one to {next(iter(unread.values()))[0]}",
             "what they carry is not read, and who they went to is in no list: IP protocol "
             + ", ".join(map(str, list(unread)[:8])), count=sum(n for _, n in unread.values()))
    pings = [*icmp.values(), *icmp_other.values()]
    left_out = messages - sum(entry["count"] for entry in pings)
    if left_out:
        note(results, "ICMP messages of the capture", MORE, MAX_ICMP, left_out)

    names: Dict[str, str] = {}
    domains = []
    for entry in queries.values():
        ips = [a["data"] for a in entry["answers"] if a["type"] in ("A", "AAAA")]
        for ip in ips:
            names.setdefault(ip, entry["request"])
        if entry["type"] in ("A", "AAAA"):
            domains.append({"domain": entry["request"], "ip": ips[0] if ips else ""})
    for ip, name in sni:
        names.setdefault(ip, name)
    return {
        "pcap_sha256": sha.hexdigest(),
        "hosts": [{"ip": ip, "country_name": "", "hostname": names.get(ip, ""), "inaddrarpa": "",
                   "ports": sorted(ports)} for ip, ports in sorted(hosts.items())],
        "domains": domains,
        "tcp": list(tcp.values()), "udp": list(udp.values()), "icmp": pings,
        "dns": list(queries.values()), "http": list(http.values()),
        "tls": [{"dst": ip, "sni": name} for ip, name in sorted(sni, key=lambda known: known[0])],
        "smtp": list(smtp.values()), "irc": list(irc.values()), "dead_hosts": [],
    }
