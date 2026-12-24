"""Every Falco rule that matched is in the report, however often another one matched before.

The budget (FalcoConfigSection.max_alerts) is of raw alerts in trace order, and the module groups what is left of them by
(rule, process) afterwards."""
from __future__ import annotations

import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import (
    CapeConfigSection, FalcoConfigSection, PostprocessContext, PostprocessingConfig,
)
from sandboxd.tests.test_cape_signatures_linux import (  # noqa: F401  (fresh_loader is a fixture)
    NR, Trace, cape_analysis, fresh_loader, matched,
)

TRACEME = "Process checks for a debugger with PTRACE_TRACEME"
FROM_TMP = "Library loaded from a temporary directory"
DEFAULT = FalcoConfigSection().max_alerts


def libc(trace, method, *arguments, on=None):
    """A libmon record as libmon.cpp print_call prints one."""
    trace._record("libmon", on or trace.pid, method, Event="api_called", Library="/usr/lib/x86_64-linux-gnu/libc.so.6",
                  Caller="0x55aa00001000", ReturnValue="0x0", Arguments=list(arguments))


def traceme(trace, times, on=None):
    for _ in range(times):
        libc(trace, "ptrace", "Request=0x0", "Pid=0x0", "Addr=0x0", "Data=0x0", on=on)


def dlopen(trace, on=None):
    libc(trace, "dlopen", 'Path=0x7ffc00001000:"/tmp/.x/payload.so"', "Flags=0x2", on=on)


def run(trace, tmp_path, max_alerts=DEFAULT, signatures=True):
    """The project's own rules (falco-rules-local) with the shipped configuration."""
    (tmp_path / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in trace.records))
    config = PostprocessingConfig(falco=FalcoConfigSection(rules_files=[], max_alerts=max_alerts))
    return cape_analysis.run_cape(PostprocessContext(tmp_path, config, TargetOs.UBUNTU),
                                  CapeConfigSection(capa=False, signatures=signatures, compress_trace=False))


def rows(results):
    return {(a["rule"], a["pid"]): a["count"] for a in results["falco"]["alerts"]}


# --- controls: pass on HEAD -------------------------------------------------------------------------------------------

def test_control_one_below_the_budget(tmp_path, fresh_loader):
    trace = Trace()
    traceme(trace, DEFAULT - 1)
    dlopen(trace)
    results = run(trace, tmp_path)
    assert rows(results) == {(TRACEME, 100): DEFAULT - 1, (FROM_TMP, 100): 1}
    signature = matched(results)["falco_alerts"]
    assert signature["severity"] == 2


# --- the flaw  -------------------------------------------------------------------------------------------------------

def test_a_loop_of_one_rule_leaves_the_others(tmp_path, fresh_loader):
    trace = Trace()
    traceme(trace, DEFAULT)
    dlopen(trace)
    results = run(trace, tmp_path)
    assert results["falco"]["coverage"]["rules_matched"] == {TRACEME: DEFAULT, FROM_TMP: 1}
    assert rows(results) == {(TRACEME, 100): DEFAULT, (FROM_TMP, 100): 1}
    assert matched(results)["falco_alerts"]["severity"] == 2
    assert "T1129" in next(t["ttps"] for t in results["ttps"] if t["signature"] == "falco_alerts")


def test_the_count_is_the_whole_one(tmp_path):
    trace = Trace()
    traceme(trace, 30)
    assert rows(run(trace, tmp_path, max_alerts=10, signatures=False)) == {(TRACEME, 100): 30}


def test_many_processes_of_one_rule_leave_the_others(tmp_path):
    """The same with a fork per match: the budget is then full of (rule, process) pairs."""
    trace = Trace()
    for child in range(200, 220):
        trace.clone(trace.pid, child)
        traceme(trace, 1, on=child)
    dlopen(trace)
    results = run(trace, tmp_path, max_alerts=10, signatures=False)
    assert (FROM_TMP, 100) in rows(results)
    assert len(rows(results)) <= 11
    # and the pairs that are not listed are said where the page shows it
    assert any("alco" in entry["what"] for entry in results.get("incomplete", []))


# --- more of the same ---------------------------------------------------------------------------------------------------------

def test_what_a_process_did_before_it_was_the_samples_is_not_counted(tmp_path):
    """The module drops these after the engine has spent the budget on them."""
    trace = Trace()
    trace.records.insert(2, {"Plugin": "procmon", "PID": 900, "PPID": 1, "RunningProcess": "/usr/sbin/cron"})
    trace.names[900] = "/usr/sbin/cron"
    traceme(trace, 12, on=900)
    trace._record("ptracemon", trace.pid, "ptrace", Type="PTRACE_SETREGS", TargetPID=900, TargetProcessName="/usr/sbin/cron")
    traceme(trace, 2, on=900)
    dlopen(trace)
    results = run(trace, tmp_path, max_alerts=10, signatures=False)
    assert rows(results) == {(TRACEME, 900): 2, (FROM_TMP, 100): 1}


def test_control_what_a_signature_says_of_a_replaced_sshd(tmp_path, fresh_loader):
    trace = Trace()
    trace.open("/usr/sbin/sshd", flags="0x241", ret="0x3")
    assert matched(run(trace, tmp_path))["linux_system_binary_modification"]["severity"] == 3


def test_fifty_other_files_before_the_replaced_sshd(tmp_path, fresh_loader):
    """DrakvufSignature.hit keeps MAX_DATA (50) entries, and on_complete looks for sshd among those."""
    trace = Trace()
    for i in range(50):
        trace.open(f"/usr/local/bin/tool{i}", flags="0x241", ret="0x3")
    trace.open("/usr/sbin/sshd", flags="0x241", ret="0x3")
    assert matched(run(trace, tmp_path))["linux_system_binary_modification"]["severity"] == 3


SURVEY = ("/etc/os-release", "/proc/version", "/proc/cpuinfo", "/etc/hostname")


def test_control_a_survey(tmp_path, fresh_loader):
    trace = Trace()
    for path in SURVEY:
        trace.open(path)
    assert "linux_system_info_discovery" in matched(run(trace, tmp_path))


def test_fifty_children_reading_one_file_before_the_survey(tmp_path, fresh_loader):
    """... and over_threshold counts one process's files among the same fifty entries."""
    trace = Trace()
    for child in range(200, 250):
        trace.clone(trace.pid, child)
        trace.open("/etc/os-release", on=child)
    trace.clone(trace.pid, 300)
    for path in SURVEY:
        trace.open(path, on=300)
    assert "linux_system_info_discovery" in matched(run(trace, tmp_path))
