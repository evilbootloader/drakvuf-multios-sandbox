"""What a file SAYS it holds is the sample's to choose, with one call and at no cost: terabytes, of which the disk
holds nothing. Nothing on Dom0 may read such a file whole, and what is left out is said on the job.

Until 2026-12-29 the collection hashed every file before it looked at a size, at its deadline or at a cancellation, so
one file held the analysis slot for hours (X-1ddd9e9d95). The files here are sparse and larger than what is read of them.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import stages as S  # noqa: E402
from sandboxd import timing  # noqa: E402
from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import modules  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_dropped_writers as writers  # noqa: E402
from sandboxd.tests import test_stages as stages  # noqa: E402

GIB = 1 << 30
# The platform's `max_artifact_bytes`
ONE_ARTIFACT = 4 * GIB - 16


def sparse(path: Path, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.truncate(path, size)
    if path.stat().st_blocks > 64:
        pytest.skip("this file system has no sparse files")
    return path


def collected(tmp_path, *files) -> tuple:
    """(manifest, what was uploaded) of a job directory with `files`: (name, size)."""
    job_dir = tmp_path / "results" / "job"
    for name, size in files:
        sparse(job_dir / name, size)
    (job_dir / "trace.stderr").write_bytes(b"x")
    api = stages.FakeApi()
    analysis = S.Analysis(api, stages.runner_ready(), stages.config(tmp_path))
    return analysis._collect(stages.FakeLease(), job_dir).manifest, api.uploaded


def test_a_file_larger_than_one_artifact_is_left_out_and_said(tmp_path):
    manifest, uploaded = collected(tmp_path, ("extracted/file.000001.mm", ONE_ARTIFACT + 1), ("extracted/file.000002.mm", 10))
    assert uploaded == ["trace.stderr", "extracted/file.000002.mm"]
    assert [a["name"] for a in manifest["artifacts"]] == uploaded
    # Truncated: Dom0 keeps the job's directory, which has the only copy (`_remove_results`)
    assert manifest["truncated"] is True
    assert (f"1 of 3 files not uploaded (extracted: 1); 1 of them larger than the {ONE_ARTIFACT} bytes the platform takes "
            f"as one file: 'extracted/file.000001.mm' ({ONE_ARTIFACT + 1} bytes)") in manifest["notes"]


def test_the_time_for_the_upload_has_the_hashing_in_it(tmp_path, monkeypatch):
    monkeypatch.setattr(timing, "COLLECT_BUDGET", 0.05)
    manifest, uploaded = collected(tmp_path, ("procdumps/procdump.0", 4 * GIB - 4096))
    assert uploaded == ["trace.stderr"]
    assert manifest["truncated"] is True and "(procdumps: 1)" in manifest["notes"]


class CancelledDuringTheUpload(stages.FakeApi):
    """The operator's request arrives once the first tickets were asked for."""

    asked = False

    def artifact_tickets(self, job_id, sizes):
        self.asked = True
        return super().artifact_tickets(job_id, sizes)

    def heartbeat(self, job_id):
        from sandboxd.api import Heartbeat
        return Heartbeat(lease_expires_at="", cancel_requested=self.asked)


def test_a_cancellation_during_the_upload_ends_the_hashing(tmp_path):
    cfg = stages.config(tmp_path)
    cfg.config_dir.mkdir(parents=True)
    cfg.heartbeat_interval = 0.02
    api, runner = CancelledDuringTheUpload(), stages.runner_ready()

    def drakvuf(argv):
        # Last in the order of the upload
        sparse(cfg.results_dir / stages.FakeLease().job_id / "zz" / "large", 4 * GIB - 4096)
        return Completed(argv=tuple(argv), returncode=0, stdout="", stderr="", duration=0.0)

    runner.hook(("drakvuf",), drakvuf)
    outcome = S.Analysis(api, runner, cfg).run(stages.FakeLease(), 3)
    assert api.asked and "zz/large" not in api.uploaded
    assert outcome.state == "cancelled" and stages.states_of(api)[-2:] == ["cleaning", "cancelled"]


def test_the_report_leaves_out_a_dropped_file_that_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(modules.Dropped, "MAX_BYTES", 1000, raising=False)
    (tmp_path / "extracted").mkdir()
    for n, size in enumerate((600, 700, 300), 1):
        (tmp_path / "extracted" / f"file.{n:06d}.mm").write_bytes(bytes([n]) * size)
        (tmp_path / "extracted" / f"file.{n:06d}.metadata").write_text(json.dumps(
            {"FileName": f"\\Users\\u\\copy{n}.exe", "FileSize": size, "PID": 130, "PPID": 100,
             "ProcessName": writers.DESKTOP + "\\sample.exe"}))
    dropped = writers.dropped(tmp_path, writers.launched(), TargetOs.WINDOWS)
    assert sorted(d["size"] for d in dropped) == [300, 600]
    said = json.loads((tmp_path / "cape_results.json").read_text())["incomplete"]
    [entry] = [e for e in said if e["what"].startswith("the dropped files")]
    assert "copy2.exe (700 bytes)" in entry["what"] and (entry["limit"], entry["count"]) == (1000, 1)


def test_the_limit_of_one_file_never_exceeds_the_platforms(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "platform"))
    monkeypatch.setenv("DATABASE_URL", os.environ.get("DATABASE_URL") or "postgresql:///unused")
    monkeypatch.delenv("MAX_ARTIFACT_BYTES", raising=False)
    from sandbox_platform.config import Settings
    assert S.MAX_ARTIFACT_BYTES <= Settings.__dataclass_fields__["max_artifact_bytes"].default == ONE_ARTIFACT
