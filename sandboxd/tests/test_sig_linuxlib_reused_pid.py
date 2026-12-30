"""A PID that was several processes: the evidence names the one that did it, and leaves none out (audit of 2026-12)."""
from __future__ import annotations

from sandboxd.guests import TargetOs
from sandboxd.tests.test_cape_signatures_linux import COMMUNITY, NR, Trace, fresh_loader, matched, needs_tree  # noqa: F401
from sandboxd.tests.test_clone_number import exits
from sandboxd.tests.test_follow_injection import CRON, LOADED, MODULE, ftrace, maps, report_of, signature
from sandboxd.tests.test_report_attribution import execs, forked, linux_job

pytestmark = needs_tree
NR.update({"mprotect": 10})


def from_no_file(trace, on, **where):
    trace.syscall("mprotect", on=on, addr="0x7f0000001000", len="0x1000", prot="PROT_READ", **(where or dict(Caller="0x7f0000001010", FromModule="")))


def test_a_syscall_from_no_file_is_said_of_each_process_that_had_the_number(tmp_path, fresh_loader):
    trace = Trace()
    for image in ("/tmp/first", "/tmp/second"):
        trace.clone(trace.pid, 101)
        trace.exec(101, image, image)
        from_no_file(trace, 101)
        from_no_file(trace, 101)
        trace._record("procmon", 101, "do_exit", ExitStatus=0, ExitStatusStr="SUCCESS")
    data = matched(trace.run(tmp_path))["syscall_from_unbacked_memory"]["data"]
    [said] = [d["syscalls"] for d in data if "syscalls" in d]
    assert [line.split(" (")[0] for line in said] == ["first", "second"]
    assert len({mark["seqid"] for mark in data if mark.get("type") == "call"}) == 2


def job(*records):
    return linux_job(forked(0x20, 100, 101, "/tmp/s"), execs(0x21, 101, 100, "/tmp/writer"),
                     ftrace(0x22, 101, 100, "openat", MODULE, image="/tmp/writer", flags="577"), exits(0x23, 101, "/tmp/writer", 100),
                     *records, maps(0x30, 60, CRON, MODULE))


def test_the_writer_of_a_loaded_library_is_not_a_later_process_of_its_number(tmp_path, fresh_loader):
    later = (forked(0x24, 100, 101, "/tmp/s"), execs(0x25, 101, 100, "/tmp/later"), ftrace(0x26, 101, 100, "openat", "/tmp/x", image="/tmp/later"))
    for name, records in (("alone", ()), ("reused", later)):
        (tmp_path / name).mkdir()
        results = report_of(tmp_path / name, *job(*records), os_=TargetOs.UBUNTU, signatures=True, community=COMMUNITY)
        [loaded] = signature(results, LOADED)["data"]
        assert loaded["process"] == "writer (101)", name


def test_a_writer_the_tree_does_not_know_has_no_name(tmp_path, fresh_loader):
    """Of entries by hand: a report of before `seqid`, where one process had the number and where two had."""
    Trace().run(tmp_path)
    from modules.signatures.all.injection_library_loaded import LibraryLoadedByOtherProcess
    for names, said in ((["a"], "a (7)"), (["a", "b"], "None (7)")):
        found = LibraryLoadedByOtherProcess({
            "behavior": {"processes": [{"process_id": 7, "process_name": n, "seqid": i} for i, n in enumerate(names)]},
            "trace_split": {"followed": [{"pid": 7, "target_pid": 60, "library": "/l.so", "loaded_by": "cron"}]}})
        assert found.run() and found.data[0]["process"] == said


def test_a_cut_list_of_libraries_says_so(tmp_path, fresh_loader):
    Trace().run(tmp_path)
    from modules.signatures.all.injection_library_loaded import LibraryLoadedByOtherProcess
    found = LibraryLoadedByOtherProcess({"trace_split": {"followed": [
        {"pid": 7, "target_pid": 60, "library": f"/l{i}.so", "loaded_by": "cron"} for i in range(53)]}})
    assert found.run() and len(found.data) == 50 and found.as_result()["data"][-1] == {"not_listed": 3}
