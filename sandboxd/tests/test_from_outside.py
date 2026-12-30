"""What scripts/bazaar-submit.py, detection-eval.py and fetch-flirt-sets.py do
with a reply that is not what they asked for: a name that is a path, an
archive that is bigger than it says or holds a link, text with terminal
sequences in it.

They run on a workstation, with the operator's account, on what MalwareBazaar
and the software distributions send. Each test runs the script's own command
against a made-up service. The "samples" are ELF headers written by hand.
"""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import runpy
import stat
import struct
import sys
import tarfile
import tracemalloc
import zlib
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_") + "_outside", ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


de = load("detection-eval")
bz = de.bz
fetch = load("fetch-flirt-sets")

ELF = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HH", 2, 0x3E) + bytes(44)


@pytest.fixture
def bazaar(monkeypatch, tmp_path):
    """MalwareBazaar as `rows` and `files` ({sha256: archive}) have it, and a
    dry run of either script against it, in tmp_path/work."""
    class Service:
        rows: list = []
        files: dict = {}

        def answer(self, request):
            form = dict(httpx.QueryParams(request.content.decode()))
            if form["query"] == "get_file":
                return httpx.Response(200, content=self.files.get(form["sha256_hash"], b"PK"))
            if form["query"] == "get_info":
                return httpx.Response(200, json={"query_status": "ok", "data": [{"file_type": "elf"}]})
            return httpx.Response(200, json={"query_status": "ok", "data": self.rows})

        def submit(self, *flags):
            return bz.main(["--platform", "https://lab.invalid", "--dry-run", "--query", "recent", "--seconds", "120",
                            "--workdir", str(tmp_path / "work"), *flags])

        def evaluate(self, *flags):
            return de.main(["submit", "--platform", "https://lab.invalid", "--dry-run", "--os", "ubuntu", "--seconds", "120",
                            "--malicious", "1", "--benign", "0", "--query", "detections",
                            "--workdir", str(tmp_path / "work"), *flags])

        def state(self):
            path = tmp_path / "work" / "state.json"
            return json.loads(path.read_text()) if path.exists() else {}

    service, client = Service(), httpx.Client
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "key")
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(service.answer)))
    return service


def aes_zip(data: bytes, name: str = "sample.elf", mode: int = stat.S_IFREG | 0o644, says: int | None = None,
            version: int = 1, method: int = 8) -> bytes:
    """`data` as abuse.ch wraps a sample: one AES-256 member, sizes in its local
    header. The directory says `says` of the size and `mode` of the kind."""
    from Crypto.Cipher import AES
    from Crypto.Hash import HMAC, SHA1
    from Crypto.Util import Counter
    salt = bytes(16)
    keys = hashlib.pbkdf2_hmac("sha1", b"infected", salt, 1000, 66)
    deflate = zlib.compressobj(9, wbits=-15)
    packed = deflate.compress(data) + deflate.flush() if method == 8 else data
    sealed = AES.new(keys[:32], AES.MODE_CTR, counter=Counter.new(128, little_endian=True)).encrypt(packed)
    body = salt + keys[64:] + sealed + HMAC.new(keys[32:64], sealed, SHA1).digest()[:10]
    crc = zlib.crc32(data) if version == 1 else 0
    extra = struct.pack("<HHH2sBH", 0x9901, 7, version, b"AE", 3, method)
    head = struct.pack("<HHHHIII", 1, 99, 0, 0x21, crc, len(body), len(data))
    local = b"PK\3\4" + struct.pack("<H", 51) + head + struct.pack("<HH", len(name), len(extra)) + name.encode() + extra + body
    head = struct.pack("<HHHHIII", 1, 99, 0, 0x21, crc, len(body), len(data) if says is None else says)
    listed = (b"PK\1\2" + struct.pack("<HH", 3 << 8 | 51, 51) + head
              + struct.pack("<HHHHHII", len(name), len(extra), 0, 0, 0, mode << 16, 0) + name.encode() + extra)
    return local + listed + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(listed), len(local), 0)


# --- names --------------------------------------------------------------------

@pytest.mark.parametrize("run", ["submit", "evaluate"])
@pytest.mark.parametrize("name", ["../planted", "AB" * 32, "ab" * 32 + "\n", "", None, 7])
def test_a_row_whose_hash_is_no_hash_names_no_file(bazaar, tmp_path, run, name):
    bazaar.rows = [{"sha256_hash": name, "file_type": "elf", "signature": "X"}]
    try:
        getattr(bazaar, run)()
    finally:
        assert [p.name for p in tmp_path.iterdir()] == ["work"]
        assert [p for p in (tmp_path / "work").iterdir() if p.name != "state.json"] == []
        assert bazaar.state() == {}


@pytest.mark.parametrize("version", ["../../planted", "/etc/planted", "1.2\x1b[2J", '1"', ".."])
def test_a_toolchains_version_is_no_path(version):
    assert fetch.set_name("musl", "x86-64", {"musl": version, "gcc": "12.3.0"}) is None
    assert fetch.set_name("musl", "x86-64", {"musl": "1.2.5", "gcc": version}) is None


def test_a_go_archive_is_not_written_under_the_indexs_name(monkeypatch, tmp_path):
    index = [{"version": "go1.25.3", "stable": True, "files": [
        {"os": "linux", "arch": "amd64", "kind": "archive", "sha256": "0" * 64, "filename": str(tmp_path / "planted")}]}]

    class Reply:
        def __init__(self, body):
            self.body = body

        def read(self, n=-1):
            body, self.body = self.body, b""
            return body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(fetch, "get", lambda url, timeout=0: Reply(
        json.dumps(index).encode() if url == fetch.GO_INDEX else b"not the archive"))
    assert fetch.fetch_go("1.25.3", tmp_path / "out", False) == (0, len(fetch.GO_TARGETS))
    assert not (tmp_path / "planted").exists()


# --- the archive of a sample ------------------------------------------------------

RUNS = pytest.mark.parametrize("run", ["submit", "evaluate"])


def offer(bazaar, archive: bytes, sha: str, **row) -> None:
    bazaar.rows = [{"sha256_hash": sha, "file_type": "elf", "signature": "X", **row}]
    bazaar.files = {sha: archive}


@RUNS
@pytest.mark.parametrize("version, method", [(1, 8), (2, 8), (1, 0)])
def test_a_sample_is_taken_out_of_its_archive(bazaar, tmp_path, capsys, run, version, method):
    sha = hashlib.sha256(ELF).hexdigest()
    offer(bazaar, aes_zip(ELF, version=version, method=method), sha)
    assert getattr(bazaar, run)("--keep") == 0
    assert f"{sha}.elf" in capsys.readouterr().out
    (sample,) = (p for p in (tmp_path / "work").glob("*/*") if p.suffix != ".zip")
    assert sample.read_bytes() == ELF and stat.S_IMODE(sample.stat().st_mode) == 0o600


@RUNS
@pytest.mark.parametrize("says", [None, 64])
def test_a_sample_is_unpacked_no_further_than_the_limit(bazaar, tmp_path, monkeypatch, run, says):
    """32 MiB in 32 kB, whether the archive's directory admits it or not."""
    data = ELF + bytes(32 << 20)
    sha = hashlib.sha256(data).hexdigest()
    offer(bazaar, aes_zip(data, says=says), sha, file_size=64)
    largest = []
    done = bz.shutil.rmtree
    monkeypatch.setattr(bz.shutil, "rmtree", lambda path, **kw: (
        largest.append(max(p.stat().st_size for p in Path(path).iterdir())), done(path, **kw)))
    assert getattr(bazaar, run)("--max-bytes", "100000") == 0
    assert largest and max(largest) <= 100_000
    (entry,) = bazaar.state().values()
    assert "bytes" in entry["skipped"]


@RUNS
def test_an_answer_is_read_no_further_than_the_limit(bazaar, run):
    data = os.urandom(4 << 20)
    sha = hashlib.sha256(data).hexdigest()
    offer(bazaar, aes_zip(data), sha)
    assert getattr(bazaar, run)("--max-bytes", "100000") == 0
    (entry,) = bazaar.state().values()
    assert "answer to get_file is over" in entry["skipped"]


@RUNS
def test_a_link_in_the_archive_is_not_followed(bazaar, tmp_path, run):
    own = tmp_path / "a program of the operator's"
    own.write_bytes(ELF)
    own.chmod(0o755)
    sha = hashlib.sha256(ELF).hexdigest()
    offer(bazaar, aes_zip(str(own).encode(), mode=stat.S_IFLNK | 0o777), sha)
    with pytest.raises(SystemExit, match="expected one regular file"):
        getattr(bazaar, run)()
    assert stat.S_IMODE(own.stat().st_mode) == 0o755


@RUNS
def test_another_file_than_the_one_asked_for_ends_the_run(bazaar, run):
    offer(bazaar, aes_zip(ELF), "ab" * 32)
    with pytest.raises(SystemExit, match="for " + "ab" * 32):
        getattr(bazaar, run)()
    assert bazaar.state() == {}


# --- text -----------------------------------------------------------------------

#: A title, a cleared line, a colour in one byte, a line of its own, and text turned around
HOSTILE = "Mirai\x1b]0;owned\x07\x1b[2K\x9b31m\r\n[2026-01-01] job published\u202e"


def shown(captured) -> list[str]:
    """The characters of what was printed that a terminal acts on."""
    return [c for line in (captured.out + captured.err).split("\n") for c in line if not c.isprintable()]


@RUNS
def test_what_the_feed_calls_a_sample_is_printed_as_text(bazaar, capsys, run):
    sha = hashlib.sha256(ELF).hexdigest()
    offer(bazaar, aes_zip(ELF), sha, signature=HOSTILE)
    assert getattr(bazaar, run)() == 0
    captured = capsys.readouterr()
    assert "Mirai" in captured.out and shown(captured) == []
    assert "\n[2026-01-01] job published" not in captured.out


@pytest.mark.parametrize("script, flags", [
    ("bazaar-submit", ["--query", "recent"]),
    ("detection-eval", ["submit", "--malicious", "1", "--benign", "0"]),
])
def test_a_refusal_of_the_feed_is_printed_as_text(bazaar, monkeypatch, tmp_path, script, flags):
    monkeypatch.setattr(type(bazaar), "answer", lambda self, request: httpx.Response(200, json={"query_status": HOSTILE}))
    monkeypatch.setattr(sys, "argv", [script, *flags, "--platform", "https://lab.invalid", "--dry-run",
                                      "--workdir", str(tmp_path / "work")])
    monkeypatch.delitem(sys.modules, "bazaar_submit")
    with pytest.raises(SystemExit) as end:
        runpy.run_path(str(ROOT / "scripts" / f"{script}.py"), run_name="__main__")
    assert "MalwareBazaar refused" in end.value.code and end.value.code.isprintable()


def test_the_report_has_no_terminal_sequence_of_a_samples_name(tmp_path, capsys):
    hits = [{"name": n, "severity": 3, "confidence": 100, "weight": 1, "categories": ["rootkit"], "data": [{"x": 1}]}
            for n in "ab"]
    results = {"target": {"category": "file", "file": {"type": "ELF 64-bit LSB executable, x86-64", "yara": []}},
               "behavior": {"processes": [{"process_id": 1}], "processtree": [{"pid": 1}]},
               "signatures": hits, "info": {"duration": 120}}
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "j1.json").write_text(json.dumps({"state": "completed", "report": de.summarize(results)}))
    (tmp_path / "state.json").write_text(json.dumps(
        {"s": {"job_id": "j1", "label": "benign", "target_os": "ubuntu", "name": HOSTILE, "state": "completed"}}))
    assert de.main(["report", "--workdir", str(tmp_path), "--os", "ubuntu", "--signatures-dir", str(tmp_path / "no")]) == 0
    captured = capsys.readouterr()
    assert "| Mirai" in captured.out and shown(captured) == []
    for name in ("report.md", "runs.csv"):
        text = (tmp_path / "report" / name).read_text()
        assert "Mirai" in text and [c for line in text.split("\n") for c in line if not c.isprintable()] == []


# --- tars ---------------------------------------------------------------------------

BLOCK = gzip.compress(bytes(16 << 20))          # 16 MiB in 16 kB, and gzip files can be laid end to end


def member(name: str, size: int, kind: bytes = tarfile.REGTYPE) -> bytes:
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.type = size, 0o755, kind
    return info.tobuf(tarfile.GNU_FORMAT)


def tar_gz(filler: int, kind: bytes = tarfile.REGTYPE, name: str = "usr/share/filler") -> bytes:
    """A tar.gz of `filler` times 16 MiB under one header, then the program /usr/bin/tool."""
    return (gzip.compress(member(name, filler * (16 << 20), kind)) + BLOCK * filler
            + gzip.compress(member("usr/bin/tool", len(ELF)) + ELF.ljust(512, b"\0") + bytes(1024)))


def one_gz(*parts) -> bytes:
    """The parts, bytes or a number of times 16 MiB, in the one gzip stream a download is read as."""
    def piece(data: bytes, flush: int) -> bytes:
        deflate = zlib.compressobj(wbits=-15)
        return deflate.compress(data) + deflate.flush(flush)
    zeros = piece(bytes(16 << 20), zlib.Z_FULL_FLUSH)
    return (b"\x1f\x8b\x08" + bytes(6) + b"\x03"
            + b"".join(zeros * p if isinstance(p, int) else piece(p, zlib.Z_FULL_FLUSH) for p in parts)
            + piece(bytes(1024), zlib.Z_FINISH) + bytes(8))


def deb(data: bytes) -> bytes:
    return b"!<arch>\n" + f"{'data.tar.gz':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode() + data


def out_of_a_release(archive: bytes, tmp_path: Path):
    (tmp_path / "x.tar.gz").write_bytes(archive)
    return de.extract_member(tmp_path / "x.tar.gz", "x.tar.gz", "tool", tmp_path / "out", 1000)


def out_of_a_package(archive: bytes, tmp_path: Path):
    return de.deb_program(deb(archive), "tool", random.Random(1), tmp_path / "out", 1000)


TARS = pytest.mark.parametrize("take", [out_of_a_release, out_of_a_package])


@TARS
def test_a_program_behind_other_files_is_taken_out(tmp_path, take):
    assert take(tar_gz(2), tmp_path) == "usr/bin/tool"
    assert (tmp_path / "out").read_bytes() == ELF


@TARS
def test_a_tar_is_unpacked_no_further_than_the_limit(tmp_path, take):
    """5 GiB in 5 MB."""
    with pytest.raises(de.TooBig):
        take(tar_gz(320), tmp_path)
    assert not (tmp_path / "out").exists()


@TARS
@pytest.mark.parametrize("kind", [tarfile.GNUTYPE_LONGNAME, tarfile.XHDTYPE])
def test_a_tar_header_does_not_fill_the_memory(tmp_path, take, kind):
    """tarfile reads one of 320 MiB at once, or by the megabyte in its later versions."""
    archive = tar_gz(20, kind, "././@LongLink")
    tracemalloc.start()
    try:
        with pytest.raises(de.TooBig):
            take(archive, tmp_path)
        assert tracemalloc.get_traced_memory()[1] < 160 << 20
    finally:
        tracemalloc.stop()


@TARS
def test_the_headers_of_a_tar_do_not_fill_the_memory_together(tmp_path, take):
    name = member("././@LongLink", 1 << 20, tarfile.GNUTYPE_LONGNAME) + b"n" * (1 << 20) + member("x", 0)
    with pytest.raises(de.TooBig, match="of headers"):
        take(gzip.compress(name * 100, 1) + tar_gz(0), tmp_path)


@TARS
def test_attributes_for_every_file_of_a_tar_are_few(tmp_path, take):
    """Each file gets a copy of them: 1 MB of them and 3 MB of files are gigabytes."""
    def archive(count):
        records = b"".join(b"%d k%05d=\n" % (len("10 k00000=\n"), i) for i in range(count))
        return gzip.compress(member("g", len(records), tarfile.XGLTYPE) + records.ljust(-(-len(records) // 512) * 512, b"\0")
                             + member("usr/bin/tool", len(ELF)) + ELF.ljust(512, b"\0") + bytes(1024))
    assert take(archive(1), tmp_path) == "usr/bin/tool"
    (tmp_path / "out").unlink()
    with pytest.raises(de.TooBig, match="attributes"):
        take(archive(1000), tmp_path)


def test_a_toolchain_is_unpacked_no_further_than_the_limit(monkeypatch, tmp_path):
    archive = one_gz(member("t/filler", 320 * (16 << 20)), 320)
    monkeypatch.setattr(fetch, "get", lambda url, timeout=0: io.BytesIO(archive))
    with pytest.raises(de.TooBig):
        fetch.libraries("x86-64", "x.tar.gz", tmp_path)
    with pytest.raises(de.TooBig):
        fetch.rust_libraries("1.75.0", "x86_64-unknown-linux-gnu", tmp_path)


def test_the_libraries_of_a_toolchain_do_not_fill_the_disk(monkeypatch, tmp_path):
    monkeypatch.setattr(fetch, "MAX_LIBRARIES", 40 << 20, raising=False)
    archive = one_gz(*[member("t/sysroot/usr/lib/libc.a", 16 << 20), 1] * 4)
    monkeypatch.setattr(fetch, "get", lambda url, timeout=0: io.BytesIO(archive))
    with pytest.raises(de.TooBig):
        fetch.libraries("x86-64", "x.tar.gz", tmp_path)
    assert sum(p.stat().st_size for p in tmp_path.iterdir()) <= 40 << 20


def test_an_index_is_unpacked_no_further_than_the_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(de, "MAX_INDEX", 1 << 20, raising=False)
    args = de.argparse.Namespace(benign_exclude=None, bazaar_state=[], max_bytes=1000, ubuntu_components="main",
                                 ubuntu_mirror="https://lab.invalid", ubuntu_dist="jammy")
    feeder = de.Feeder(args, {}, lambda: None, random.Random(0), tmp_path)
    monkeypatch.setattr(feeder, "cached_index", lambda url, cache, age: BLOCK)
    with pytest.raises(de.TooBig):
        feeder.archive_index()


def test_a_manifest_that_is_no_manifest_is_left_out():
    app = json.dumps({"version": "1", "url": "https://e.org/b.zip", "hash": "ab" * 32, "bin": "b.exe"}).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in (("m/bucket/a.json", app), ("m/bucket/big.json", app + bytes(b" ") * (4 << 20))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    assert [a.name for a in de.scoop_apps(buf.getvalue())] == ["a"]


# --- static libraries (gen-flirt-pats.py) ---------------------------------------------

pats = fetch.pats
CODE = bytes(range(1, 65))


def elf_object(functions, code: bytes = CODE, kind: int = 1, flags: int = 0x6, size: int | None = None) -> bytes:
    """A relocatable x86-64 object: .text and a symbol per (name, start, size)."""
    names, symbols = b"\0", bytes(24)
    for name, start, length in functions:
        symbols += struct.pack("<IBBHQQ", len(names), 0x12, 0, 1, start, length)
        names += name.encode() + b"\0"
    titles = b"\0.text\0.symtab\0.strtab\0"
    at, bodies, headers = 64, b"", bytes(64)
    for title, sh_type, sh_flags, body, link, entry in (
            (1, kind, flags, code, 0, 0), (7, 2, 0, symbols, 3, 24), (15, 3, 0, names, 0, 0), (15, 3, 0, titles, 0, 0)):
        length = size if size is not None and title == 1 else len(body)
        headers += struct.pack("<IIQQQQIIQQ", title, sh_type, sh_flags, 0, at + len(bodies), length, link, 1, 1, entry)
        bodies += body
    return (b"\x7fELF\2\1\1" + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, at + len(bodies), 0, 64, 0, 0, 64, 5, 4) + bodies + headers)


def coff_object(functions, code: bytes = CODE) -> bytes:
    """An amd64 COFF object: .text and an external function per (name of at most 8 letters, start, size)."""
    symbols = b"".join(struct.pack("<8sIhHBB", name.encode(), start, 1, 0x20, 2, 1) + struct.pack("<IIIIH", 0, size, 0, 0, 0)
                       for name, start, size in functions)
    return (struct.pack("<HHIIIHH", 0x8664, 1, 0, 60 + len(code), 2 * len(functions), 0, 0)
            + struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(code), 60, 0, 0, 0, 0, 0x60000020) + code + symbols
            + struct.pack("<I", 4))


FORMATS = pytest.mark.parametrize("build, read", [(elf_object, pats.patterns), (coff_object, pats.coff_patterns)])


@FORMATS
def test_an_objects_functions_have_a_pattern_each(build, read):
    found = list(read(build([("one", 0, 32), ("two", 32, 32)])))
    assert [line.split(" ")[5] for line in found] == ["one", "two"]
    assert all(line.split(" ")[3] == "0020" for line in found)


@FORMATS
def test_functions_that_lie_over_each_other_are_not_written_out(build, read):
    """4000 of them, each a byte shorter than the last: 16 kB of code are 40 MB of patterns."""
    code = bytes(i % 251 + 1 for i in range(16000))
    obj = build([(f"f{i}", 0 if build is coff_object else i, 16000 - 2 * i) for i in range(4000)], code)
    with pytest.raises(ValueError, match="larger than the object"):
        list(read(obj))


def test_a_large_function_of_an_ordinary_object_keeps_its_pattern():
    """OpenSSL's AES-GCM for AVX-512 is 337 kB in one function."""
    code = bytes(i % 251 + 1 for i in range(340000))
    found = list(pats.patterns(elf_object([("huge", 0, 339000), ("last", 339000, 64)], code)))
    assert [line.split(" ")[5] for line in found] == ["huge", "last"]


@pytest.mark.parametrize("kind, flags", [(8, 0x6), (1, 0x806)])      # SHT_NOBITS, SHF_COMPRESSED
def test_code_that_is_not_in_the_object_is_not_made_up(kind, flags):
    """A section that says 256 MiB and has none of them, or inflates to them."""
    packed = struct.pack("<IIQQ", 1, 0, 256 << 20, 1) + zlib.compress(bytes(256 << 20), 1) if flags & 0x800 else b""
    obj = elf_object([("f", 0, 64)], packed, kind, flags, None if packed else 256 << 20)
    tracemalloc.start()
    try:
        assert list(pats.patterns(obj)) == []
        assert tracemalloc.get_traced_memory()[1] < 32 << 20
    finally:
        tracemalloc.stop()


def test_what_one_object_holds_does_not_cost_the_library(tmp_path, capsys):
    (tmp_path / "bad.o").write_bytes(elf_object([(f"f{i}", i, 16000 - 2 * i) for i in range(4000)], bytes(16000)))
    (tmp_path / "good.o").write_bytes(elf_object([("one", 0, 32)]))
    assert pats.write_set("s", [tmp_path / "bad.o", tmp_path / "good.o"], tmp_path / "out") == 1
    assert "bad.o" in capsys.readouterr().err


# --- names in a hook list (gen-hook-lists*.py) ------------------------------------------

@pytest.fixture(params=["gen-hook-lists-speakeasy", "gen-hook-lists"])
def generate(request, monkeypatch, tmp_path):
    """Run a generator on one capa rule and one declared function; what is in
    hooks.txt after it, below a hand-written line, and its exit status."""
    generator = load(request.param)
    lists = tmp_path / "hooks.txt", tmp_path / "so-hooks-linux.txt"
    monkeypatch.setattr(generator, "ROOT", tmp_path)
    monkeypatch.setattr(generator, "HOOKS_WIN", lists[0])
    monkeypatch.setattr(generator, "HOOKS_LINUX", lists[1])
    for path in lists:
        path.write_text("mine.dll,Mine,log\n")

    def run(api: str, dll: str, revision: str = "0123456789abcdef"):
        (tmp_path / "rules").mkdir()
        (tmp_path / "rules" / "r.yml").write_text(f"rule:\n  features:\n    - api: {api}\n")
        flags = ["--rules", str(tmp_path / "rules"), "--profiles", str(tmp_path / "none")]
        if request.param == "gen-hook-lists":
            (tmp_path / "w32").mkdir()
            (tmp_path / "w32" / "a.json").write_text(json.dumps({"Functions": [
                {"Name": "CreateThing", "DllImport": dll, "Params": [{"Name": "hThing", "Type": {"Kind": "Native"}}]}]}))
            flags += ["--win32json", str(tmp_path / "w32"), "--win32json-rev", "x"]
        else:
            for source, functions in (("win32json", {"CreateThing": [{"dll": dll, "params": [["hThing", "u32", "i"]]}]}),
                                      ("phnt", {})):
                (tmp_path / f"{source}_signatures.json.gz").write_bytes(gzip.compress(json.dumps(
                    {"format": 2, "source": source, "commit": revision, "functions": functions}).encode()))
            flags += ["--speakeasy", str(tmp_path)]
        monkeypatch.setattr(sys, "argv", [request.param, *flags])
        return generator.main(), [line for line in lists[0].read_text().splitlines()
                                  if line and not line.startswith("#")]
    return run


def test_a_function_a_rule_names_is_hooked(generate):
    status, lines = generate("thing32.CreateThing", "Thing32.dll")
    assert status == 0 and lines[0] == "mine.dll,Mine,log" and "thing32.dll,CreateThing,log,hThing:dword" in lines


@pytest.mark.parametrize("api, dll", [
    ("thing32.CreateOther,1000", "thing32.dll"),                       # a hook at offset 0x1000
    ("thing32.CreateOther,no-retval", "thing32.dll"),
    ("thing32.Create Other", "thing32.dll"),
    ("thing32.CreateThing", "thing32.dll,DllMain,1000,log\nthing32.dll"),
    ("thing32.CreateThing", "#thing32.dll"),
    ("thing32.CreateThing", "..\\thing32.dll"),
])
def test_a_name_that_is_no_name_is_not_written_into_the_hook_list(generate, capsys, api, dll):
    status, lines = generate(api, dll)
    assert [line for line in lines if not re.fullmatch(r"\w+\.dll,\w+,log(,[\w:*]+)*", line)] == []
    assert lines == ["mine.dll,Mine,log"]       # not even the lines that are hooks: the operator sees which is none
    assert status == 2 and "No hook by name" in capsys.readouterr().err


@pytest.mark.parametrize("generate", ["gen-hook-lists-speakeasy"], indirect=True)
def test_a_revision_with_a_line_of_its_own_adds_no_hook(generate):
    status, lines = generate("thing32.CreateThing", "thing32.dll", "\nk.dll,F,log")
    assert status == 0 and [line for line in lines if line.startswith("k.dll")] == []


def test_the_hook_lists_in_use_are_of_the_grammar_that_is_checked():
    from untrusted import not_hook_lines
    for name in ("hooks.txt", "so-hooks-linux.txt"):
        generated = (ROOT / "sandboxd" / "data" / name).read_text().split("# BEGIN GENERATED")[1].splitlines()[1:]
        lines = [line for line in generated if line and not line.startswith("#")]
        # no-retval is written in by hand after the generator
        assert len(lines) > 50 and not_hook_lines(line.replace(",no-retval,", ",") for line in lines) == []


# --- documents ------------------------------------------------------------------------------

def test_no_document_has_pdbconv_fetch_a_symbol_file():
    """`pdbconv.py --guid` fetches over http and takes what comes; the project's script does neither."""
    told = []
    for path in [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / "profiles").glob("*.md")]:
        text = path.read_text().replace("\\\n", " ")
        told += [f"{path.name}: {line.strip()}" for line in text.splitlines()
                 if re.match(r"\s*(sudo )?python3? \S*pdbconv\.py .*--guid", line)]
    assert told == []
