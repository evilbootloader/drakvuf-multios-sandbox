"""How many of the functions a second run was given were hooked: apimon's and libmon's `hook_placed`, counted against the job's hints."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessingConfig
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_noise import launched
from sandboxd.tests.test_cape_split import cape_analysis, write_trace

HINTS = ("s.exe,connect,401a30,when:4883ec28,log,s:lpvoid", "s.exe,connect,402b40,when:4883ec38,log,s:lpvoid", "s.exe,send,403c50,when:4053,log,s:lpvoid")


def by_apimon(function, rva, pid=130, dll="\\Users\\u\\s.exe"):
    return {"Plugin": "apimon", "Event": "hook_placed", "PID": pid, "DllName": dll, "Function": function, "Rva": hex(rva)}


def by_libmon(function, address, pid=130, library="/tmp/s.exe"):
    return {"Plugin": "libmon", "Event": "hook_placed", "PID": pid, "Library": library, "Function": function, "Address": hex(address)}


def second_pass(tmp_path, *records, applied=True, hints=HINTS):
    job, work = tmp_path / "job", tmp_path / "work"
    for directory in (job, work):
        directory.mkdir(parents=True)
    sample = work / "s.exe"
    sample.write_bytes(b"MZ")
    (work / "hints.txt").write_text("# found in memory\n" + "\n".join(hints) + "\n")
    (work / "hints.json").write_text(json.dumps({"hooked": len(hints), "applied": applied}))
    context = SimpleNamespace(analysis_dir=write_trace(job, *launched(*records)), config=PostprocessingConfig(), target_os=TargetOs.WINDOWS,
                              sample=sample, work_dir=work, vlan=None)
    results = cape_analysis.run_cape(context, CapeConfigSection(capa=False, signatures=False))
    said = [(n["what"], n.get("count")) for n in results.get("incomplete", []) if "first run's memory" in n["what"]]
    return results["target"]["file"]["located"]["second_pass"].get("placed"), said


@pytest.mark.parametrize("records, placed", [
    ((), 0), ((by_apimon("send", 0x403c50),), 1),
    # One name at two places, and one place in two processes
    ((by_apimon("connect", 0x401a30), by_apimon("connect", 0x402b40), by_apimon("connect", 0x402b40, pid=131), by_apimon("send", 0x403c50)), 3),
    ((by_apimon("connect", 0x401a30), by_apimon("connect", 0x401a30, pid=131)), 1),
    # libmon says an address: the same function of two processes is at two
    ((by_libmon("connect", 0x5501a30), by_libmon("connect", 0x7701a30, pid=131)), 1),
    # Of the list every job has, and another program's
    ((by_libmon("open", 0x7f001000, library="/lib/libc.so.6"), by_apimon("send", 0x403c50, dll="\\Users\\u\\other.exe")), 0)])
def test_what_was_hooked_is_counted_and_what_was_not_is_said(tmp_path, records, placed):
    missing = 3 - placed
    said = [(f"the calls of {missing} of the 3 functions found in the first run's memory", missing)] if missing else []
    assert second_pass(tmp_path, *records) == (placed, said)


def test_the_run_they_were_found_in_has_no_number(tmp_path):
    assert second_pass(tmp_path, applied=False) == (None, [])
