"""What reading one ELF may cost, whatever its headers claim: the report's reader
(cape_plugin/static.py) and the locator's (samplehooks.read_elf).

2026-12-24: a program of 1.7 MB, which still ran, named one symbol table 1600
times; the postprocessing child was at its half hour before it wrote a report.
"""
from __future__ import annotations

import json
import struct
import sys
import zlib
from pathlib import Path

import pytest
from elftools.elf.sections import Section, SymbolTableSection

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import samplehooks as sh  # noqa: E402
from sandboxd.postprocessing.plugins.cape_analysis import _target  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import static  # noqa: E402

TEXT = 0x401000


def section(name=0, kind=0, flags=0, offset=0, size=0, link=0, entsize=0):
    return struct.pack("<IIQQQQIIQQ", name, kind, flags, 0, offset, size, link, 0, 0, entsize)


def symbols(names: list) -> bytes:
    """A symbol table: a function at TEXT + i for each offset into the strings."""
    return b"".join(struct.pack("<IBBHQQ", n, 0x12, 0, 1, TEXT + i, 0) for i, n in enumerate(names))


def elf(path: Path, sections: list, segments: int = 1, tail: bytes = b"") -> Path:
    """An ELF of `sections` (made by a function of where the body starts, or
    bytes), its strings and tables in `tail`; `segments` code headers that
    all name the whole file."""
    strings = b"\0.symtab\0.shstrtab\0connect\0"
    count = len(sections) + 2
    body = 64 + 56 * segments + 64 * count
    at = body + len(strings)
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, TEXT, 64, 64 + 56 * segments, 0, 64, 56, segments, 64, count, 1)
    length = at + len(tail)
    phdrs = b"".join(struct.pack("<IIQQQQQQ", 1, 5, 0, TEXT + i * 0x1000000, 0, length, length, 0x1000)
                     for i in range(segments))
    shdrs = section() + section(9, 3, 0, body, len(strings)) + b"".join(s(at) for s in sections)
    path.write_bytes(head + phdrs + shdrs + strings + tail)
    return path


def symtab(offset: int, size: int, link: int = 1):
    return lambda at: section(1, 2, 0, at + offset, size, link, 24)


@pytest.fixture
def walked(monkeypatch):
    """How many symbols pyelftools was asked for."""
    count = [0]
    real = SymbolTableSection.iter_symbols

    def counting(self):
        for symbol in real(self):
            count[0] += 1
            yield symbol
    monkeypatch.setattr(SymbolTableSection, "iter_symbols", counting)
    return count


CONNECT = 19        # in elf()'s strings


def test_a_table_under_many_headers_is_read_once(tmp_path, walked):
    table = symbols([CONNECT] * 100)
    one = elf(tmp_path / "one", [symtab(0, len(table))], tail=table)
    many = elf(tmp_path / "many", [symtab(0, len(table))] * 300, tail=table)
    want, got = static.elf_info(one), static.elf_info(many)
    assert walked == [200]
    assert got["symbols_total"] == want["symbols_total"] == 100 and got["symbol_tables"] == want["symbol_tables"]
    results: dict = {}
    assert static.elf_info(many, results)["stripped"] is False and results == {}

    walked[0] = 0
    for path in (one, many):
        image = sh.read_image(path)
        assert image.symbols == {"connect": TEXT} and not image.stripped and not image.cut
    assert walked == [200]


def test_tables_that_overlap_share_one_budget_and_the_report_says_so(tmp_path, walked, monkeypatch):
    """Each starts one symbol further on, so none is another's."""
    monkeypatch.setattr(static, "MAX_ELF_STEPS", 3000)
    monkeypatch.setattr(sh, "MAX_ELF_STEPS", 3000)
    table = symbols([CONNECT] * 500)
    path = elf(tmp_path / "x", [symtab(24 * i, 24 * 200) for i in range(300)], tail=table)
    results: dict = {}
    got = static.elf_info(path, results)
    assert walked[0] <= 3001 and got["symbols_total"] >= 2000
    assert [(e["what"], e["limit"]) for e in results["incomplete"]] == [
        ("headers, symbols and notes of the sample's ELF", 3000)]
    walked[0] = 0
    image = sh.read_image(path)
    assert walked[0] <= 3001 and image.symbols and "than are read" in image.cut


def test_long_names_cost_by_their_length(tmp_path, walked):
    """A name is read to its NUL, wherever the sample put that."""
    mib = 1 << 20
    table = symbols([1] * 400)
    path = elf(tmp_path / "x", [symtab(0, len(table), link=3), lambda at: section(9, 3, 0, at + len(table), mib + 2)],
               tail=table + b"\0" + b"A" * mib + b"\0")
    results: dict = {}
    got = static.elf_info(path, results)
    assert walked[0] <= static.MAX_ELF_STEPS // (mib // 64) + 1 < 100
    assert all(len(s["ndx_name"]) < 2 * static.MAX_NAME_CHARS for s in got["symbol_tables"])
    assert results["incomplete"]
    walked[0] = 0
    assert sh.read_image(path).cut and walked[0] < 100


def test_the_names_of_one_file_are_bounded_together_and_the_report_says_so(tmp_path, monkeypatch):
    """5,000 symbols of 4,096 characters each were 20 MB of a report of which the platform reads 64 MiB."""
    room = 100_000
    monkeypatch.setattr(static, "MAX_ELF_NAME_CHARS", room, raising=False)
    names = b"\0" + b"".join(b"%04d" % i + b"A" * 3000 + b"\0" for i in range(400))

    def info(name, count, results):
        table = symbols([1 + 3005 * i for i in range(count)])
        return static.elf_info(elf(tmp_path / name, [
            symtab(0, len(table), link=3), lambda at: section(9, 3, 0, at + len(table), len(names))], tail=table + names), results)
    results: dict = {}
    got = info("many", 400, results)
    kept = [s["ndx_name"] for s in got["symbol_tables"]]
    assert sum(map(len, kept)) <= room and got["symbols_total"] == 400
    assert kept == [f"{i:04}" + "A" * 3000 for i in range(len(kept))] and len(kept) > 30, "whole, and the first of them"
    assert [(e["what"], e["limit"]) for e in results["incomplete"]] == [
        ("names of symbols, sections and notes in the sample's ELF", room)]
    results = {}
    assert len(info("few", 20, results)["symbol_tables"]) == 20 and results == {}


def test_what_is_hashed_is_bounded_over_all_sections(tmp_path, monkeypatch):
    read = [0]
    real = Section.data

    def counting(self):
        out = real(self)
        read[0] += len(out)
        return out
    monkeypatch.setattr(Section, "data", counting)
    monkeypatch.setattr(static, "MAX_ELF_BYTES", 3 << 20)
    region = bytes(1 << 20)
    # one region under many names is hashed once
    path = elf(tmp_path / "same", [lambda at: section(1, 1, 0, at, 1 << 20)] * 50, tail=region)
    results: dict = {}
    assert all(float(s["entropy"]) == 0 for s in static.elf_info(path, results)["section_headers"][2:])
    assert read[0] < 2 << 20 and results == {}
    # and a stream that says it inflates to more than the limit is not inflated
    bomb = struct.pack("<IIQQ", 1, 0, 1 << 30, 1) + zlib.compress(bytes(1 << 24))
    read[0] = 0
    path = elf(tmp_path / "bomb", [lambda at: section(1, 1, 0x800, at, len(bomb))], tail=bomb)
    assert "entropy" not in static.elf_info(path, results)["section_headers"][2]
    assert read[0] < 1000
    assert [e["limit"] for e in results["incomplete"]] == [3 << 20]


def test_code_named_by_many_headers_is_not_copied_for_each(tmp_path):
    path = elf(tmp_path / "x", [], segments=200, tail=bytes(1 << 20))
    image = sh.read_image(path)
    assert sum(len(code) for _, _, code in image.code) <= 2 * path.stat().st_size
    assert "than a program has" in image.cut


def test_a_go_table_over_many_ranges_is_not_tested_against_each():
    """200,000 entries over 4,000 ranges were 120 s of a Dom0 core."""
    spans = [(0x1000 * i, 0x1000 * i + 16) for i in range(1, 4001)]
    inside = sh._inside(spans + [(0x1008, 0x1020)])
    for address, want in ((0xFFF, False), (0x1000, True), (0x100F, True), (0x101F, True), (0x1020, False),
                          (0x2010, False), (4000 * 0x1000 + 15, True), (4000 * 0x1000 + 16, False)):
        assert inside(address) is want
    assert not sh._inside([])(0)


def test_a_broken_section_table_costs_the_symbols_and_not_the_program(tmp_path):
    """The kernel does not read section headers; the code is still there."""
    path = elf(tmp_path / "x", [symtab(0, 24, link=2)], tail=symbols([CONNECT]))
    image = sh.read_image(path)
    assert image is not None and image.code and "symbol table could not be read" in image.cut


def test_what_the_locator_did_not_read_is_in_the_report(tmp_path):
    from sandboxd.guests import TargetOs
    sample = elf(tmp_path / "s", [], segments=200, tail=bytes(4096))
    static_list = tmp_path / "static.txt"
    static_list.write_text("libc,connect,log,Fd:int\n")
    assert sh.main([str(sample), "--guest-path", "/tmp/s", "--static", str(static_list), "--max-mib", "0",
                    "--out", str(tmp_path / "hooks.txt"), "--json", str(tmp_path / "located.json")]) == 0
    assert json.loads((tmp_path / "located.json").read_text())["cut"]
    cut: dict = {}
    _target(TargetOs.UBUNTU, sample, "", cut=cut, work_dir=tmp_path)
    assert "functions located in the sample's programs" in [e["what"] for e in cut["incomplete"]]


def test_an_ordinary_program_is_read_whole():
    exe = Path(sys.executable).resolve()
    if exe.read_bytes()[:4] != b"\x7fELF":
        pytest.skip("the interpreter is not an ELF here")
    results: dict = {}
    assert static.elf_info(exe, results)["section_headers"] and results == {}
    image = sh.read_image(exe)
    assert image.code and not image.cut


def test_a_search_that_failed_is_said_on_the_job(tmp_path):
    from sandboxd.tests import test_stages as T
    api, runner = T.FakeApi(), T.runner_ready()
    runner.script((sys.executable, "-m", "sandboxd.samplehooks"), rc=-9, timed_out=True)
    lease = T.FakeLease(plugins=["syscalls", "libmon"])
    outcome, _ = T.run(tmp_path, api=api, runner=runner, lease=lease)
    assert "functions located in the sample (the search ran out of time)" in outcome.manifest["notes"]
