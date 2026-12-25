"""The strings of a sample are gone through once, whatever they are.

2026-12-24: 1.2 MB of `a.a.a.` in a program, which ran as before, kept the e-mail
pattern busy past the half hour the postprocessing has: no report, no score, and
the trace not even compressed for the upload.
"""
from __future__ import annotations

import random
import re
import signal
import time
from contextlib import contextmanager

import pytest

from sandboxd.postprocessing.plugins.cape_plugin import static

# What the pattern was: the new one has to find the same
BEFORE = re.compile(r"\b[\w.+-]{2,}@[\w-]+(?:\.[\w-]+)+\b")


@contextmanager
def seconds(limit: float):
    """The block may take this much processor time, on a timer of its own;
    then again each second, for what catches it and goes on."""
    def late(*_):
        raise AssertionError(f"not through after {limit} s")
    before = signal.signal(signal.SIGVTALRM, late)
    signal.setitimer(signal.ITIMER_VIRTUAL, limit, 1)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        signal.signal(signal.SIGVTALRM, before)


def scan(tmp_path, body: bytes, results: dict | None = None) -> dict:
    path = tmp_path / "sample"
    path.write_bytes(b"\x7fELF\x00\x00\x01" + body + b"\x00\x01")
    return static.file_static(path, results)


def emails(out: dict) -> list:
    return [i["value"] for i in out["iocs"] if i["kind"] == "email"]


@pytest.mark.parametrize("text,found", [
    ("contact admin@example.com now", ["admin@example.com"]),
    ("x first.last+tag@mail.sub.example.org.", ["first.last+tag@mail.sub.example.org"]),
    ("..dots@example.com --opt=me@example.com", ["dots@example.com", "me@example.com"]),
    ("<mailto:one@example.com>,two@example.net;three@example.net", ["one@example.com", "two@example.net", "three@example.net"]),
    ("noatsign.example.com a@example.com nobody@localhost", [])])
def test_addresses_are_found_as_they_were(tmp_path, text, found):
    assert emails(scan(tmp_path, text.encode())) == found
    assert emails(scan(tmp_path, text.encode("utf-16-le"))) == found


def test_any_text_gives_the_addresses_it_gave():
    [pattern] = [p for kind, p in static._IOCS if kind == "email"]
    rng, some = random.Random(19), 0
    for _ in range(60000):
        text = "".join(rng.choice(("a", "b1", ".", "-", "+", "_", "@", "@", " ", "/", "a@b.c", ".example")) for _ in range(rng.randint(3, 16)))
        matches = list(BEFORE.finditer(text))
        if any(a.end() == b.start() for a, b in zip(matches, matches[1:])):
            continue        # `one@a.example+two@b.example`: the second, `+two@b.example`, is no longer one
        before = [m.group(0) for m in matches]
        assert [m.group(m.lastindex or 0) for m in pattern.finditer(text)] == before, text
        some += bool(before)
    assert some > 10000


@pytest.mark.parametrize("wide", [False, True], ids=["ascii", "utf16"])
@pytest.mark.parametrize("unit,tail", [("a.", ""), ("a-", ""), ("a+", ""), ("a.", "@"), (".a", "@-"), ("a@", ""), ("a@a.", ""), ("a@-.", ""), ("%a", ""),
                                       ("http://", ""), ("1.", ""), ("/etc/", "")])
def test_a_long_run_is_gone_through_once(tmp_path, unit, tail, wide):
    text = unit * (300_000 // len(unit)) + tail
    with seconds(5):
        out = scan(tmp_path, text.encode("utf-16-le" if wide else "ascii"))
    assert out["strings_total"] == 1


def test_the_time_for_it_has_an_end_and_the_report_says_so(tmp_path, monkeypatch):
    clock = iter(range(1000))
    monkeypatch.setattr(static, "MAX_IOC_SECONDS", 7)
    monkeypatch.setattr(static, "time", type("Clock", (), {"process_time": lambda: next(clock), "monotonic": time.monotonic}))
    results: dict = {}
    out = scan(tmp_path, b"\x00".join(b"http://host%d.example/" % i for i in range(9)), results)
    # One indicator pattern after the other, a second each: the first text whole, the second not
    assert out["strings_total"] == 9 and [i["value"] for i in out["iocs"]] == ["http://host0.example/", "http://host1.example/"]
    [entry] = results["incomplete"]
    assert entry["what"].startswith("indicators") and entry["limit"] == 7
