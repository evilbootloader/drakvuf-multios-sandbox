"""A section mapped into another process is recorded whatever protection the call asks for.

A view of an image takes its pages' rights from the image, so PAGE_READONLY maps code as well; and a pagefile section mapped
PAGE_READWRITE is filled through the caller's own view, with no write into the target, and made executable there afterwards.
Until 2026-12-29 a mapping counted by the execute bits of `Win32Protect` alone: both were in no part of the report.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_noise import PING, created, followed, key_set, launched, run, service
from sandboxd.tests.test_cape_split import running
from sandboxd.tests.test_follow_injection import NO_TRIGGER, VOLUME, incomplete, keys, remote_writes, unresolved, written_into

READONLY, READWRITE, EXECUTE_READ, SEC_COMMIT, SEC_IMAGE = "0x2", "0x4", "0x20", "0x8000000", "0x1000000"


def makes_section(uid, attributes, file=None, pid=130):
    return service(uid, pid, "NtCreateSection", SectionHandle="0x911edfe2d8", DesiredAccess="0xf", SectionPageProtection="0x4",
                   AllocationAttributes=attributes, FileHandle="0x7cc" if file else "0x0", **({"FileName": VOLUME + file} if file else {}))


def maps(uid, target, protection, pid=130, call="NtMapViewOfSection", handle="0x1c4"):
    return service(uid, pid, call, SectionHandle="0x90", ProcessHandle=handle, Win32Protect=protection, TargetPID=target)


def protects(uid, target, protection=EXECUTE_READ, pid=130):
    return service(uid, pid, "NtProtectVirtualMemory", ProcessHandle="0x1c4", NewProtectWin32=protection, TargetPID=target)


@pytest.mark.parametrize("call", ("NtMapViewOfSection", "NtMapViewOfSectionEx"))
def test_an_image_mapped_read_only_is_code(tmp_path, call):
    results = run(tmp_path, *launched(
        key_set(0x1e, 50, "ExplorersOwn"),
        *makes_section(0x20, SEC_IMAGE, "\\Users\\u\\payload.dll"), *maps(0x22, 50, READONLY, call=call),
        key_set(0x2a, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [(130, 50, f"an executable section mapped into it ({call}): {NO_TRIGGER}")]
    assert "ByTheSampleInExplorer" in keys(results) and "ExplorersOwn" not in keys(results)


def test_a_view_filled_from_this_side_and_made_executable_there(tmp_path):
    results = run(tmp_path, *launched(
        *makes_section(0x20, SEC_COMMIT), *maps(0x22, 130, READWRITE, handle="0xffffffffffffffff"), *maps(0x24, 50, READWRITE),
        key_set(0x25, 50, "ExplorersOwn"), *protects(0x26, 50), key_set(0x2a, 50, "ByTheSampleInExplorer")))
    assert followed(results) == [
        (130, 50, f"a section mapped into it (NtMapViewOfSection) and made executable (NtProtectVirtualMemory): {NO_TRIGGER}")]
    assert "ByTheSampleInExplorer" in keys(results) and "ExplorersOwn" not in keys(results)


@pytest.mark.parametrize("section", (
    makes_section(0x20, SEC_COMMIT), makes_section(0x20, SEC_IMAGE, "\\Windows\\System32\\version.dll"),
    makes_section(0x20, "0x11000000", "\\Users\\u\\icons.dll"),
    [*makes_section(0x1e, SEC_IMAGE, "\\Users\\u\\own.dll"), *makes_section(0x20, SEC_COMMIT)]),
    ids=("pagefile", "windows-own", "looked-at", "made-after-an-image"))
def test_a_view_nothing_made_executable_is_data_and_said(tmp_path, section):
    """A program that shares memory with a service: not followed, and the report has the mapping."""
    results = run(tmp_path, *launched(*section, *maps(0x22, 50, READWRITE), key_set(0x25, 50, "ExplorersOwn")))
    assert followed(results) == [] and "ExplorersOwn" not in keys(results)
    assert remote_writes(results) == [(130, 50, "NtMapViewOfSection")]
    assert ("what processes the sample wrote into did afterwards", 1) in incomplete(results)


def test_what_windows_does_all_day_is_nobodys(tmp_path):
    """csrss maps into every new process (43 a job, PAGE_READONLY); the sample into its own child; a handle that is none."""
    results = run(tmp_path, *launched(
        running(588, 4, "csrss.exe"), *maps(0x20, 50, READONLY, pid=588), *maps(0x22, 130, READONLY, pid=588),
        created(0x24, 130, 140, PING, PING), *makes_section(0x25, SEC_COMMIT), *maps(0x27, 140, READWRITE),
        *maps(0x29, 130, READWRITE)))
    assert followed(results) == [] and remote_writes(results) == [] and unresolved(results) == []


def test_written_through_the_view_and_run_by_a_thread(tmp_path):
    results = run(tmp_path, *launched(
        *makes_section(0x20, SEC_COMMIT), *maps(0x22, 50, READWRITE), *protects(0x24, 50), *written_into(0x26, 50, executable=0),
        *service(0x28, 130, "NtCreateThreadEx", ProcessHandle="0x1c4", StartRoutine="0x1f0000", TargetPID=50)))
    assert followed(results) == [
        (130, 50, "remote thread (NtCreateThreadEx) after NtWriteVirtualMemory and a section mapped (NtMapViewOfSection)")]


def test_the_transfer_names_the_processes_and_not_only_their_numbers(tmp_path):
    """A PID can have been several processes: the page took the first (until 2026-12-29)."""
    results = run(tmp_path, *launched(
        *makes_section(0x20, SEC_IMAGE, "\\Users\\u\\payload.dll"), *maps(0x22, 50, READONLY), key_set(0x2a, 50, "ByTheSampleInExplorer")))
    (entry,) = results["trace_split"]["followed"]
    seqids = {p["process_id"]: p["seqid"] for p in results["behavior"]["processes"]}
    assert (entry["seqid"], entry["target_seqid"]) == (seqids[130], seqids[50])


def test_an_image_counts_from_when_it_was_mapped_whatever_comes_after_it(tmp_path):
    """A second view made executable later was taken for the only way in, and what explorer did before it for its own (until 2026-12-30)."""
    results = run(tmp_path, *launched(
        *makes_section(0x20, SEC_IMAGE, "\\Users\\u\\payload.dll"), *maps(0x22, 50, READONLY), key_set(0x2a, 50, "ByTheImageInExplorer"),
        *makes_section(0x30, SEC_COMMIT), *maps(0x32, 50, READWRITE), *protects(0x34, 50), key_set(0x3a, 50, "ByTheView")))
    assert "an executable section mapped" in results["trace_split"]["followed"][0]["how"]
    keys = " ".join(results["behavior"]["summary"]["write_keys"])
    assert "ByTheImageInExplorer" in keys and "ByTheView" in keys
