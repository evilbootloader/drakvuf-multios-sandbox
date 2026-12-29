"""What does not fit extracted.zip or dumps.zip is uploaded on its own; where
there is no room for that either, the report, the manifest and Dom0's disk say
so. Until 2026-12-24 such a file was deleted and nothing said it.

Whole jobs through Analysis.run with a faked host: `drakvuf` leaves the files
fileextractor or memdump would, postprocessing and the upload are the real ones.
"""
from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import stages as S  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_stages as stages  # noqa: E402

LIMIT = 1000


class Store(stages.FakeApi):
    """Keeps the bytes of every upload, as the object store does."""

    def __init__(self):
        super().__init__()
        self.bytes = {}

    def upload_artifact(self, ticket, name, path):
        super().upload_artifact(ticket, name, path)
        self.bytes[name] = Path(path).read_bytes()

    def packed(self, directory: str) -> dict:
        with zipfile.ZipFile(io.BytesIO(self.bytes[f"{directory}.zip"])) as z:
            return {name: z.read(name) for name in z.namelist()}


def record(plugin: str, uid: int, method: str, **extra) -> dict:
    return {"Plugin": plugin, "TimeStamp": f"{1000 + uid / 1000:.6f}", "PID": 100, "PPID": 1, "TID": 100, "UserId": 0,
            "ProcessName": "/home/u/s.elf", "Method": method, "EventUID": hex(uid), **extra}


def job(tmp_path, monkeypatch, directory: str, sizes: list, frames: int = 0):
    """(outcome, store, job directory, {name: content}) of a job whose sample left files of `sizes`."""
    monkeypatch.setenv("SANDBOXD_POSTPROCESS_EXTRACTED", json.dumps({"max_total_extracted_size": LIMIT}))
    monkeypatch.setenv("SANDBOXD_POSTPROCESS_MEMDUMP", json.dumps({"max_total_packed_size": LIMIT}))
    monkeypatch.setenv("SANDBOXD_POSTPROCESS_CAPE", json.dumps({"capa": False, "signatures": False}))
    job_dir = tmp_path / "results" / stages.FakeLease().job_id
    records = [{"Plugin": "inject", "TimeStamp": "1000.0", "Method": "ExecProc", "Status": "Success", "InjectedPid": 100},
               {"Plugin": "procmon", "PID": 100, "PPID": 1, "RunningProcess": "sh"},
               record("procmon", 0x10, "do_execveat_common", CommandLine="s.elf", ImagePathName="/home/u/s.elf", FileName="/home/u/s.elf")]
    files = {f"screenshots/{n:03d}.png": b"PNG" for n in range(frames)}
    for n, size in enumerate(sizes):
        if directory == "extracted":
            name = f"{n:08d}__tmp_f{n}"
            records.append(record("fileextractor", 0x40 + n, "do_syscall_64", Reason="WriteFile", FileName=f"/tmp/f{n}", Size=1,
                                  DumpFile=f"{job_dir}/extracted/{name}"))
        else:
            name = f"{0x1000 * (n + 1):x}_aa"
            records.append(record("memdump", 0x40 + n, "mprotect", DumpReason="write", DumpPID=100, DumpAddr=hex(0x1000 * (n + 1)),
                                  DumpSize=hex(size), DumpFilename=name))
        files[f"{directory}/{name}"] = bytes([65 + n]) * size

    def drakvuf(argv):
        for name, content in files.items():
            (job_dir / name).parent.mkdir(exist_ok=True)
            (job_dir / name).write_bytes(content)
        return Completed(argv=tuple(argv), returncode=0, stderr="", duration=120.0, timed_out=False,
                         stdout="".join(json.dumps(r) + "\n" for r in records))

    runner = stages.runner_ready()
    runner.hook(("drakvuf",), drakvuf)
    outcome, api = stages.run(tmp_path, api=Store(), runner=runner)
    assert outcome.state == "completed", outcome.failure_reason
    return outcome, api, job_dir, {n: c for n, c in files.items() if n.startswith(directory)}


def report_of(api) -> dict:
    return json.loads(api.bytes["cape_results.json"])


def marked(report: dict, directory: str) -> set:
    entries = report["dropped"] if directory == "extracted" else [r for p in report["procmemory"] for r in p["address_space"]]
    return {f"{directory}/{Path(e['path']).name}" for e in entries if e.get("unpacked")}


@pytest.mark.parametrize("directory", ["extracted", "dumps"])
def test_what_fits_is_in_the_archive_and_nothing_is_said(tmp_path, monkeypatch, directory):
    outcome, api, job_dir, files = job(tmp_path, monkeypatch, directory, [300, 300, 300])
    assert api.packed(directory) == files and not set(files) & set(api.bytes)
    assert not job_dir.exists() and not outcome.manifest["truncated"] and "notes" not in outcome.manifest
    assert marked(report_of(api), directory) == set() and "incomplete" not in report_of(api)


@pytest.mark.parametrize("sizes, left", [([500, 500, 40], [2]), ([600, 256, 128, 16, 40, 1], [4, 5]), ([700, 400], [1])],
                         ids=["filled-to-the-byte", "small-ones-after-large", "the-last-is-too-large"])
@pytest.mark.parametrize("directory", ["extracted", "dumps"])
def test_what_does_not_fit_is_uploaded_on_its_own(tmp_path, monkeypatch, directory, sizes, left):
    outcome, api, job_dir, files = job(tmp_path, monkeypatch, directory, sizes)
    names = list(files)
    alone = {n: api.bytes[n] for n in names if n in api.bytes}
    assert {**api.packed(directory), **alone} == files and set(alone) == {names[i] for i in left}
    assert not job_dir.exists() and not outcome.manifest["truncated"]
    report = report_of(api)
    assert marked(report, directory) == set(alone)
    [said] = [c for c in report["incomplete"] if f"{directory}.zip" in c["what"]]
    assert (said["limit"], said["count"]) == (LIMIT, len(left))


def test_without_room_for_them_the_screenshots_come_first_and_dom0_keeps_the_rest(tmp_path, monkeypatch):
    """Thousands of small files after a full archive must not push anything else out of the upload."""
    sizes = [LIMIT] + [1] * 20
    outcome, api, job_dir, files = job(tmp_path / "a", monkeypatch, "extracted", sizes, frames=3)
    everything = len(outcome.manifest["artifacts"])
    monkeypatch.setattr(S, "MAX_ARTIFACTS", everything - 15)
    outcome, api, job_dir, files = job(tmp_path / "b", monkeypatch, "extracted", sizes, frames=3)
    names = list(files)
    lost = [n for n in names[1:] if n not in api.bytes]
    assert len(lost) == 15 and sum(n.startswith("screenshots/") for n in api.bytes) == 3
    assert outcome.manifest["truncated"] and "15 of" in outcome.manifest["notes"] and "extracted: 15" in outcome.manifest["notes"]
    assert all((job_dir / n).read_bytes() == files[n] for n in lost), "Dom0 has the only copy"
    assert marked(report_of(api), "extracted") == set(names[1:])
