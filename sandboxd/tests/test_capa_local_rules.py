"""This project's own capa rules (sandboxd/data/capa-rules-local), each loaded instead of the pinned rule of its name.

Every rule there exists because capa could not see in a trace what the pinned one is about: SEEN has the calls, as the engine
prints them. ORDINARY has the calls of programs that do nothing of the kind, most of them out of the traces of two benign
programs of 2026-12-29 (explorer.exe, cmd.exe, conhost.exe).
"""
from __future__ import annotations

import hashlib
import re

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import capa_integration as ci
from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import launched
from sandboxd.tests.test_cape_split import cape_analysis, inject, processes, rec

pytestmark = pytest.mark.skipif(not ci.HAVE_FLARE_CAPA or not ci.DEFAULT_RULES.is_dir(),
                                reason="flare-capa or its rules are not here")
SELF, THREAD, CHILD = 0xFFFFFFFFFFFFFFFF, 0x2A4, 0x2A8
SEC_IMAGE = 0x1000000


def rule_name(path) -> str:
    return re.search(r"^    name: (.+)$", path.read_text(), re.M).group(1)


# --- the pinned rules they are loaded instead of ---------------------------------------------------------------------------

def test_a_rule_that_is_replaced_is_still_the_one_that_was_read():
    """After an update of the pin: read what the rule says now. Where it has become right, remove the local one; otherwise
    correct the local one, and give it the new hash."""
    pinned = {rule_name(p): p for p in ci.DEFAULT_RULES.rglob("*.yml") if ".github" not in p.parts}
    local = sorted(ci.LOCAL_RULES.rglob("*.yml"))
    assert local
    gone, changed = [], []
    for path in local:
        said = re.match(r"# Instead of capa-rules' own, sha256 ([0-9a-f]{64})\.\n", path.read_text())
        assert said, f"{path} does not say which rule it was made from"
        theirs = pinned.get(rule_name(path))
        if theirs is None:
            gone.append(path.name)
        elif hashlib.sha256(theirs.read_bytes()).hexdigest() != said.group(1):
            changed.append(path.name)
    assert not gone, "capa-rules has no rule of this name any more"
    assert not changed, "capa-rules has changed the rule"


def test_each_of_them_is_loaded_once_and_from_here():
    rules = ci._rules(str(ci.DEFAULT_RULES)).rules
    for path in ci.LOCAL_RULES.rglob("*.yml"):
        assert rules[rule_name(path)].meta["capa/path"] == path.as_posix()
    files = ci.rule_files(ci.DEFAULT_RULES)
    pinned = ci.capa.rules.collect_rule_file_paths([ci.DEFAULT_RULES])
    assert len(files) == len(pinned) and len({rule_name(p) for p in files}) == len(files)


# --- what they see ---------------------------------------------------------------------------------------------------------

def capabilities(tmp_path, *records, os_=TargetOs.WINDOWS) -> set:
    """The names in the report's capa_summary, from the trace on."""
    procs = processes(tmp_path, *(launched(*records) if os_ == TargetOs.WINDOWS else (inject(130), *records)), os_=os_)
    status: dict = {}
    found = ci.flare_capa_details(
        {"info": {"guest_type": cape_analysis.TARGET_FILE_TYPE[os_]},
         "behavior": {"processes": [p for p in procs if p["process_id"] == 130]}}, status=status)
    assert status["completed"], status
    return {re.sub(r" \(\d+ matches\)$", "", name) for names in found["CAPABILITY"].values() for name in names}


def calls(*each) -> list:
    """(API, arguments, the outputs) one after the other, in the sample."""
    return [called(0x20 + i, 130, api, outputs=dict(*out), **given) for i, (api, given, *out) in enumerate(each)]


def service(name, **arguments):
    """A system call that hooks.txt has no line for: the syscall plugin's record alone."""
    return rec("syscall", 0x20, 130, tid=1, method=name, Module="nt", Syscall=1, NArgs=len(arguments), PreviousMode="User", **arguments)


WRITE_CHILD = ("NtWriteVirtualMemory", dict(ProcessHandle=CHILD, BaseAddress=0x400000, Buffer="MZ", NumberOfBytesToWrite=2))
SUSPENDED = ("NtCreateUserProcess", dict(ProcessFlags=0, ThreadFlags=1), dict(ProcessHandle=CHILD, ThreadHandle=THREAD))
RESUME = ("NtResumeThread", dict(ThreadHandle=THREAD))

SEEN = {}
ORDINARY = {}

SEEN["read process memory"] = [
    calls(("ReadProcessMemory", dict(hProcess=CHILD, lpBaseAddress=0x10000, lpBuffer=0x5FF000, nSize=0x1000))),
    calls(("Toolhelp32ReadProcessMemory", dict(th32ProcessID=0x3E8, lpBaseAddress=0x10000, cbRead=0x1000))),
]
ORDINARY["read process memory"] = [
    calls(("ReadProcessMemory", dict(hProcess=SELF, lpBaseAddress=0x1BCD837010, lpBuffer=0x1BCD72E678, nSize=8))),
    calls(("ReadProcessMemory", dict(hProcess=0xFFFFFFFF, lpBaseAddress=0x837010, lpBuffer=0x72E678, nSize=8))),
]
SEEN["add value to global atom table"] = [
    calls(("GlobalAddAtomW", dict(lpString="\u9090\u9090")), ("NtQueueApcThread", dict(ThreadHandle=THREAD, ApcRoutine=0x7FF812345678))),
    calls(("GlobalAddAtomExA", dict(lpString="x")), ("QueueUserAPC", dict(hThread=THREAD, pfnAPC=0x7FF812345678))),
]
ORDINARY["add value to global atom table"] = [
    calls(("GlobalAddAtomW", dict(lpString="Delphi00001A2C")), ("AddAtomW", dict(lpString="ControlOfs")),
          ("GlobalAddAtomA", dict(lpString="x"))),
]


# --- the two tables --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,records", [(name, records) for name, each in SEEN.items() for records in each],
                         ids=[f"{name}-{i}" for name, each in SEEN.items() for i in range(len(each))])
def test_what_the_rule_is_about_is_seen(tmp_path, name, records):
    assert name in capabilities(tmp_path, *records, os_=TargetOs.UBUNTU if records[0].get("Module") == "linux" else TargetOs.WINDOWS)


@pytest.mark.parametrize("name,records", [(name, records) for name, each in ORDINARY.items() for records in each],
                         ids=[f"{name}-{i}" for name, each in ORDINARY.items() for i in range(len(each))])
def test_an_ordinary_program_is_not_named(tmp_path, name, records):
    assert name not in capabilities(tmp_path, *records, os_=TargetOs.UBUNTU if records[0].get("Module") == "linux" else TargetOs.WINDOWS)


def test_every_rule_of_this_directory_is_in_both_tables():
    names = {rule_name(path) for path in ci.LOCAL_RULES.rglob("*.yml")}
    assert names == set(SEEN) == set(ORDINARY)
