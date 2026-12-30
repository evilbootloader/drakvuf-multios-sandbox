"""What scripts/bazaar-submit.py, detection-eval.py and fetch-flirt-sets.py do
with a reply that is not what they asked for: a name that is a path, an
archive that is bigger than it says or holds a link, text with terminal
sequences in it.

They run on a workstation, with the operator's account, on what MalwareBazaar
and the software distributions send. Each test runs the script's own command
against a made-up service. The "samples" are ELF headers written by hand.
"""
from __future__ import annotations

import importlib.util
import json
import struct
import sys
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
