"""What scripts/bazaar-submit.py, detection-eval.py and fetch-flirt-sets.py do
with a reply that is not what they asked for: a name that is a path, an
archive that is bigger than it says or holds a link, text with terminal
sequences in it.

They run on a workstation, with the operator's account, on what MalwareBazaar
and the software distributions send. Each test runs the script's own command
against a made-up service. The "samples" are ELF headers written by hand.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import runpy
import stat
import struct
import sys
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
    assert de.main(["report", "--workdir", str(tmp_path), "--os", "ubuntu"]) == 0
    captured = capsys.readouterr()
    assert "| Mirai" in captured.out and shown(captured) == []
    for name in ("report.md", "runs.csv"):
        text = (tmp_path / "report" / name).read_text()
        assert "Mirai" in text and [c for line in text.split("\n") for c in line if not c.isprintable()] == []
