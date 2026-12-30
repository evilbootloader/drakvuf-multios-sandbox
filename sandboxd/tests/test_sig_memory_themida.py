"""The process that Themida packed is the one that looked for the windows."""
from __future__ import annotations

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import created, signed
from sandboxd.tests.test_cape_split import rec
from sandboxd.tests.test_sig_memory_comparisons import by


def test_themida_s_windows_looked_for_by_the_process_that_did(tmp_path):
    """A PID given out again: neither the name of the first process that had it nor its lookups are the second one's."""
    names = ["OLLYDBG", "GBDYLLO", "pediy06", "FilemonClass", "PROCMON_WINDOW_CLASS", "RegmonClass", "18467-41",
             "File Monitor - Sysinternals: www.sysinternals.com"]

    def run(first, second):
        def looks(uid, some):
            return [called(uid + i, 140, "FindWindowA", lpClassName=n) for i, n in enumerate(some)]
        gone = rec("procmon", 0x2A, 140, ppid=130, method="NtTerminateProcess", ExitPid=140, ExitStatus="0x0", ExitStatusStr="STATUS_SUCCESS",
                   Status="0x0")
        return signed(tmp_path, created(0x20, 130, 140, "C:\\Users\\u\\a.exe", "a.exe"), *by("C:\\Users\\u\\a.exe", *looks(0x21, first), gone),
                      created(0x30, 130, 140, "C:\\Users\\u\\b.exe", "b.exe"), *by("C:\\Users\\u\\b.exe", *looks(0x31, second)))
    found, results = run(names[:1], names)
    pids = [p["process_name"] for p in results["behavior"]["processes"] if p["process_id"] == 140]
    assert pids == ["a.exe", "b.exe"]
    [text] = [s["description"] for s in found.values() if "Themida: " in s["description"]]
    assert text.endswith("Themida: b.exe")
    assert not [s for s in run(names[:4], names[4:])[0].values() if "Themida: " in s["description"]]
