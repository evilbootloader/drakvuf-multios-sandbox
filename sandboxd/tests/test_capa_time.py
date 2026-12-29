"""capa has a time of its own, for the pass and for each text pattern of its rules, and the report says what that cost.

The rules are not ours, and a sample chooses the texts they go over: DRAKVUF prints up to 128 KiB of one.
"""
from __future__ import annotations

import time

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import capa_integration as ci
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_noise import launched
from sandboxd.tests.test_cape_split import cape_analysis, inject, processes, rec, write_trace

pytestmark = pytest.mark.skipif(not ci.HAVE_FLARE_CAPA or not ci.DEFAULT_RULES.is_dir(),
                                reason="flare-capa or its rules are not here")
LONG = 128 << 10


def times(text: str) -> str:
    return text * (LONG // len(text))


#: The capability, its guest, the calls that make capa ask the pattern, and what the pattern begins with
SLOW = [
    ("self delete", "windows", [("CreateProcessW", ["cmd.exe", "del x", times(" ")])], r"/\s*>\s*nul"),
    ("gather firefox profile information", "windows", [("OutputDebugStringA", ["SELECT" + times(" ")])], r"/SELECT\s+"),
    ("reference SQL statements", "windows", [("OutputDebugStringA", ["SELECT" * 6000 + "FROM" * 6000 + times("x")])],
     "/SELECT.*FROM"),
    ("delete volume shadow copies", "windows", [("OutputDebugStringA", [times("vssadmin ")])], "/vssadmin.* "),
    ("decode PE stored as UUID", "windows",
     [("UuidFromStringA", [times("90909090 00000000 -0000- ffffffff -ffff- ")])], "/.*4d-?5a"),
    ("get MAC address on Linux", "linux", [("openat", [times("/sys/class/net/")]), ("read", ["3"])], r"/\/sys\/class\/net"),
    ("persist via Filter Handlers registry key", "windows", [("NtSetValueKey", [times("\\.")])], r"/\\\..*"),
    ("persist via iphlpapi.dll hijack", "windows", [("CopyFileA", [times("\\Appdata\\Local\\Microsoft\\")])],
     r"/\\Appdata\\Local\\Microsoft"),
    ("persist via network provider registry key", "windows",
     [("RegSetValueExW", [times("SYSTEM\\CurrentControlSet\\Services\\")])], r"/SYSTEM\\"),
    ("persist via Print Processors registry key", "windows",
     [("RegSetKeyValueA", [times("SYSTEM\\CurrentControlSet\\Control\\Print\\Environments\\"), "Driver"])], r"/SYSTEM\\"),
    ("persist via Windows Terminal profile", "windows",
     [("MoveFileA", [times("Local\\Packages\\Microsoft.WindowsTerminal_")])], r"/Local\\Packages"),
    ("write to browser extension directory", "windows", [("CopyFileA", [times("\\Mozilla\\Firefox\\Profiles\\")])],
     r"/\\Mozilla\\Firefox"),
    ("persist via desktop autostart", "linux", [("write", ["3"]), ("open", [times("/.config/autostart/")])],
     r"/\/\.config\/autostart"),
]


def results_of(guest: str, *calls) -> dict:
    os_ = TargetOs.WINDOWS if guest == "windows" else TargetOs.UBUNTU
    return {"info": {"guest_type": cape_analysis.TARGET_FILE_TYPE[os_]}, "behavior": {"processes": [
        {"seqid": 1, "process_id": 100, "process_name": "s", "calls": [
            {"thread_id": 7, "api": api, "arguments": [{"name": f"a{i}", "value": v} for i, v in enumerate(values)]}
            for api, values in calls]}]}}


ORDINARY = {"windows": [("CreateMutexW", ["OnlyOne"]), ("OutputDebugStringA", ["vssadmin.exe delete shadows /all"])],
            "linux": [("open", ["/home/u/.config/autostart/x.desktop"]), ("write", ["3"])]}


@pytest.mark.parametrize("rule,guest,calls,pattern", SLOW, ids=[s[0] for s in SLOW])
def test_a_text_that_keeps_a_pattern_busy_costs_that_pattern_only(monkeypatch, rule, guest, calls, pattern):
    monkeypatch.setattr(ci, "PATTERN_SECONDS", 0.1)
    monkeypatch.setattr(ci._CapaWatch, "TICK", 0.05)
    real = ci._rules(str(ci.DEFAULT_RULES))
    status: dict = {}
    # Four texts: the lightest of these patterns takes 0.3 s for one, and the timer has to come twice in one evaluation
    calls = [(api, [f"{v}x{n}" if len(v) > 1000 else v for v in values]) for n in range(4) for api, values in calls]
    began = time.thread_time()
    # An ordinary call after it, in another span of calls, is still looked at
    found = ci.flare_capa_details(results_of(guest, *calls, *[("Sleep", [str(i)]) for i in range(25)], *ORDINARY[guest]),
                                  status=status)
    assert time.thread_time() - began < 20
    given_up = status["patterns_given_up"]
    assert [p for p in given_up if p.startswith(pattern)], given_up
    # and that pattern too, in a text of ordinary length
    assert status["completed"], status
    assert ("delete volume shadow copies" if guest == "windows" else "persist via .desktop autostart") in str(found["CAPABILITY"])
    [said] = ci.gaps(status)
    assert said[3] == len(given_up) and given_up[0][:20] in said[1]
    # the rules are as they were, for the next caller
    assert ci._rules(str(ci.DEFAULT_RULES)) is real
    assert ci.capa.features.common.Regex("/a+/").evaluate({ci.capa.features.common.String("caab"): {1}}).success


def test_a_pattern_given_up_keeps_what_it_had_matched(monkeypatch):
    """capa evaluates a rule that matched again, for its tree, and raises when it does not match then."""
    monkeypatch.setattr(ci, "PATTERN_SECONDS", 0.1)
    monkeypatch.setattr(ci._CapaWatch, "TICK", 0.05)
    long = "vssadmin delete shadows " + "x" * ci.SHORT_TEXT
    status: dict = {}
    found = ci.flare_capa_details(results_of("windows", ("OutputDebugStringA", [long]),
                                             ("OutputDebugStringA", [times("vssadmin ")])), status=status)
    assert status["completed"] and status["patterns_given_up"], status
    assert "delete volume shadow copies" in str(found["CAPABILITY"])


@pytest.mark.parametrize("guest", ["windows", "linux"])
def test_a_pass_that_came_to_its_end_says_nothing(guest):
    status: dict = {}
    assert ci.flare_capa_details(results_of(guest, *ORDINARY[guest]), status=status)["CAPABILITY"]
    assert status["completed"] and not ci.gaps(status) and "patterns_given_up" not in status


def test_what_was_found_before_the_time_was_up_is_listed(tmp_path, monkeypatch):
    ci._rules(str(ci.DEFAULT_RULES))
    monkeypatch.setattr(ci, "CAPA_SECONDS", 1)

    def call(uid, method, **arguments):
        return rec("syscall", uid, 100, tid=7, ppid=1, method=method, Module="linux", Syscall=4, **arguments)
    procs = processes(tmp_path, inject(100), call(0x10, "open", filename="/home/u/.config/autostart/x.desktop"),
                      call(0x11, "write", fd="0x3"), *(call(0x20 + i, "stat", filename=f"/tmp/{i}") for i in range(20_000)),
                      os_=TargetOs.UBUNTU)
    status: dict = {}
    found = ci.flare_capa_details({"info": {"guest_type": cape_analysis.TARGET_FILE_TYPE[TargetOs.UBUNTU]},
                                   "behavior": {"processes": procs}}, status=status)
    assert "persist via .desktop autostart" in str(found["CAPABILITY"])
    assert status["completed"] is False and 0 < status["calls_left"] == 20_002 - status["calls_seen"]
    [said] = ci.gaps(status)
    assert said[2:] == (1, status["calls_left"])


def report(tmp_path) -> dict:
    job = write_trace(tmp_path, *launched())
    return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                                  CapeConfigSection(capa=True, signatures=False, compress_trace=False))


def endless(*_, **__):
    while True:
        pass


def out_of_memory(*_, **__):
    raise MemoryError


@pytest.mark.parametrize("fails,why", [(endless, "stopped after 1 s"), (out_of_memory, "MemoryError")])
def test_a_pass_without_a_result_is_in_incomplete(tmp_path, monkeypatch, fails, why):
    monkeypatch.setattr(ci, "CAPA_SECONDS", 1, raising=False)
    monkeypatch.setattr(ci, "ENDS_IN", 0, raising=False)
    monkeypatch.setattr(ci.capa.capabilities.common, "find_capabilities", fails)
    results = report(tmp_path)
    assert results["behavior"]["summary"] and results["capa_summary"] == {}
    [said] = [e for e in results["incomplete"] if "capa" in e["what"]]
    assert why in said["why"]


def test_a_late_analysis_leaves_capa_less_time(monkeypatch):
    status: dict = {}
    monkeypatch.setattr(ci, "AT_LEAST", 0)
    monkeypatch.setattr(ci, "ENDS_IN", 0)
    monkeypatch.setattr(ci.capa.capabilities.common, "find_capabilities", endless)
    assert ci.flare_capa_details(results_of("windows", *ORDINARY["windows"]), status=status,
                                 began=time.monotonic() - ci.CAPA_BY - 1) == {}
    assert status["error"] == "stopped after 0 s"
