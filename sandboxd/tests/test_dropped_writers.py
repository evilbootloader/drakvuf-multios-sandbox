"""A file that several of the sample's processes wrote with the same bytes is one
entry of `dropped`, whose `pid` stays a number: the platform reads one, and an
entry with "100,101" was left off the report page (2026-12-24)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.plugin_base import (CapeConfigSection, PostprocessContext,  # noqa: E402
                                                         PostprocessingConfig)
from sandboxd.tests.test_cape_noise import launched  # noqa: E402
from sandboxd.tests.test_cape_split import cape_analysis, rec, running  # noqa: E402
from sandboxd.tests.test_report_attribution import DESKTOP, VOLUME, created, protects  # noqa: E402

PAYLOAD = b"#!/bin/sh\n# the same bytes\n"


def linux(plugin: str, uid: int, pid: int, method: str, **extra) -> dict:
    return {"Plugin": plugin, "TimeStamp": f"{1000 + uid / 1000:.6f}", "PID": pid, "PPID": 1 if pid == 100 else 100, "TID": pid,
            "UserId": 0, "ProcessName": "/home/u/s.elf", "Method": method, "EventUID": hex(uid), **extra}


def dropped(job: Path, records: list, os_: TargetOs) -> list:
    (job / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in records))
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), os_), CapeConfigSection(capa=False, signatures=False))
    return json.loads((job / cape_analysis.CAPE_RESULTS).read_text())["dropped"]


def on_linux(job: Path, *writers: int, more: tuple = ()) -> list:
    """fileextractor on Linux: a dump per process and descriptor, announced at its first write."""
    (job / "extracted").mkdir()
    records = [{"Plugin": "inject", "TimeStamp": "1000.0", "Method": "ExecProc", "Status": "Success", "InjectedPid": 100},
               {"Plugin": "procmon", "PID": 100, "PPID": 1, "RunningProcess": "sh"},
               linux("procmon", 0x10, 100, "do_execveat_common", CommandLine="s.elf", ImagePathName="/home/u/s.elf",
                     FileName="/home/u/s.elf")]
    records += [linux("procmon", 0x20 + i, 100, "kernel_clone", Flags="(null)", Signal=17, NewPid=pid)
                for i, pid in enumerate(sorted(set(writers) - {100}))]
    for n, pid in enumerate(writers):
        name = f"{n:08d}__tmp_copy{n}"
        (job / "extracted" / name).write_bytes(PAYLOAD)
        records.append(linux("fileextractor", 0x40 + n, pid, "do_syscall_64", Reason="WriteFile", FileName=f"/tmp/copy{n}",
                             Size=len(PAYLOAD), DumpFile=f"/srv/results/job/extracted/{name}"))
    return dropped(job, records + list(more), TargetOs.UBUNTU)


@pytest.mark.parametrize("writers, pids", [((100, 100), None), ((100, 101), [100, 101]), ((100, 101, 102), [100, 101, 102]),
                                           ((101, 100, 101), [101, 100])], ids=["one", "two", "three", "one-of-them-twice"])
def test_the_writers_of_the_same_bytes(tmp_path, writers, pids):
    [entry] = on_linux(tmp_path, *writers)
    assert (entry["pid"], entry.get("pids")) == (writers[0], pids)
    assert entry["guest_paths"] == [f"/tmp/copy{n}" for n in range(len(writers))]


def test_a_copy_of_bytes_that_changed_during_the_write_says_so(tmp_path):
    """Another thread changed them between the call and the kernel's own copy: the file has those, and so has ours."""
    says = "WriteFile of bytes that changed during the call; the copy has what the file got"
    [entry] = on_linux(tmp_path, 100, more=(linux(
        "fileextractor", 0x40, 100, "do_syscall_64", Reason=says, FileName="/tmp/copy0", Size=8, ChangedAt=0, BytesAtCall="6861726d6c657373",
        BytesInFile="7061796c6f616421", DumpFile="/srv/results/job/extracted/00000000__tmp_copy0"),))
    assert entry["reason"] == says and entry["guest_paths"] == ["/tmp/copy0"]


def test_on_windows_the_guests_own_writer_is_not_among_them(tmp_path):
    """fileextractor on Windows: file.NNNNNN.mm and a sidecar with the process."""
    child = DESKTOP + "\\child.exe"
    (tmp_path / "extracted").mkdir()
    for n, (pid, image) in enumerate(((900, "svchost.exe"), (130, DESKTOP + "\\sample.exe"), (140, child)), 1):
        (tmp_path / "extracted" / f"file.{n:06d}.mm").write_bytes(PAYLOAD)
        (tmp_path / "extracted" / f"file.{n:06d}.metadata").write_text(json.dumps(
            {"FileName": f"\\Users\\u\\copy{n}.exe", "FileSize": len(PAYLOAD), "PID": pid, "PPID": 100, "ProcessName": image}))
    [entry] = dropped(tmp_path, launched(
        created(0x20, 130, 140, "C:\\Users\\u\\Desktop\\child.exe", "child.exe"), protects(0x21, 140, 700, ppid=130, image=child),
        running(900, 4, VOLUME + "\\Windows\\System32\\svchost.exe"), rec("regmon", 0x30, 140, method="NtOpenKey", Key="k")),
        TargetOs.WINDOWS)
    assert (entry["pid"], entry["pids"]) == (130, [130, 140])
