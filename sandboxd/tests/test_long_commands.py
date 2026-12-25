"""One long string a Windows sample names as a command costs neither the report nor the signatures.

2026-12-24: two signatures looked for `.*\\\\shellex\\\\...` in each executed command
with re.search, which begins again at every character: 2.5 s for one
ShellExecuteExW with 64 K characters, and a sample can make hundreds of them.
"""
from __future__ import annotations

import re
import sys

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import behaviour
from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_noise import launched
from sandboxd.tests.test_cape_split import cape_analysis, rec, write_trace
from sandboxd.tests.test_sample_strings import seconds

REG, NET = "C:\\Windows\\System32\\reg.exe", "C:\\Windows\\System32\\net.exe"
LOGGING, MENU, ODBC, TASKS, ADMIN = ("disables_windows_defender_logging", "removes_windows_defender_contextmenu", "odbcconf_bypass",
                                     "persistence_autorun_tasks", "adds_admin_user")
SIGNATURES = {LOGGING, MENU, ODBC, TASKS, ADMIN}


def shell_execute(path: str, parameters: str = "", uid: int = 0x20) -> dict:
    # apimon.cpp ShellExecuteExW_hook appends the two as name=text, without an address
    return rec("apimon", uid, 130, Event="api_called", Method="ShellExecuteExW", ReturnValue="0x1",
               Arguments=["pExecInfo=0x7ffe0010", f"FilePath={path}", f"Parameters={parameters}"])


def create_process(command: str, uid: int = 0x20) -> dict:
    return rec("apimon", uid, 130, Event="api_called", Method="CreateProcessInternalW", ReturnValue="0x1",
               Arguments=["hUserToken=0x0", "lpApplicationName=0x0", f'lpCommandLine=0x7ffe0010:"{command}"'])


def run(job, *records) -> dict:
    write_trace(job, *launched(*records))
    return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                                  CapeConfigSection(capa=False, compress_trace=False))


@pytest.fixture(scope="module", autouse=True)
def loaded():
    load_signatures(CapeConfigSection().community)      # its time is not a command's


@pytest.mark.parametrize("path,parameters,name", [
    (REG, "add HKLM\\System\\CurrentControlSet\\Control\\WMI\\Autologger\\DefenderApiLogger /v Start /t REG_DWORD /d 0 /f", LOGGING),
    (REG, "add HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\DefenderAuditLogger /v Start /d 0", LOGGING),
    (REG, "delete HKCR\\Directory\\shellex\\ContextMenuHandlers\\EPP /f", MENU),
    ("odbcconf.exe", "-f C:\\Users\\u\\x.rsp", ODBC),
    ("schtasks", "/Create /TN x /SC minute /TR C:\\x.exe", TASKS),
    (NET, "localgroup administrators evil /add", ADMIN),
    (NET, "user evil Passw0rd /add", None),
    (REG, "query HKLM\\System\\CurrentControlSet\\Control\\WMI\\Autologger", None),
    ("schtasks.exe", "/Query /FO LIST", None),
    ("C:\\Program Files\\App\\app.exe", "--file C:\\notes.txt", None)])
def test_each_command_matches_what_it_did(tmp_path, path, parameters, name):
    found = {s["name"] for s in run(tmp_path, shell_execute(path, parameters))["signatures"]}
    assert found & SIGNATURES == ({name} if name else set())


@pytest.mark.parametrize("make", [
    lambda i: shell_execute(f"{i:02}" + "A" * 65500, "B" * 65500, uid=0x20 + i),
    lambda i: create_process(f"{i:02}" + "A" * 65500, uid=0x20 + i),
    lambda i: shell_execute("odbcconf", f"{i:02}" + "odbcconf-f " * 5900, uid=0x20 + i),
    lambda i: shell_execute("schtasks", f"{i:02}" + "schtasks/CREATE " * 4000, uid=0x20 + i),
    lambda i: shell_execute(NET, f"{i:02}" + "net localgroup administrators " * 2100, uid=0x20 + i)],
    ids=["ShellExecuteExW", "CreateProcessInternalW", "odbcconf", "schtasks", "net"])
def test_a_dozen_of_the_longest_strings_cost_little(tmp_path, make):
    """64 Ki characters is where the engine cuts one (VMI_READ_STR_MAX)"""
    with seconds(20):
        results = run(tmp_path, *map(make, range(12)), shell_execute(REG, "delete HKCR\\Directory\\shellex\\ContextMenuHandlers\\EPP /f", uid=0x60))
    assert MENU in {s["name"] for s in results["signatures"]}
    assert results["statistics"]["signature_failures"] == [] or not (
        SIGNATURES & {f["name"] for f in results["statistics"]["signature_failures"]})


def test_a_command_has_a_longest_and_the_report_says_so(tmp_path):
    longest = behaviour.MAX_COMMAND_CHARS
    results = run(tmp_path, shell_execute("C:\\a.exe", "x" * 40000), create_process("C:\\b.exe " + "y" * 60000, uid=0x21),
                  shell_execute("C:\\c.exe", "z" * (longest - 9), uid=0x22))
    commands = [c for c in results["behavior"]["summary"]["executed_commands"] if len(c) > 1000]
    assert [len(c) for c in commands] == [longest] * 3 and commands[2] == "C:\\c.exe " + "z" * (longest - 9)
    [entry] = [e for e in results["incomplete"] if "command" in e["what"]]
    assert (entry["limit"], entry["count"]) == (longest, 2)


def test_no_pattern_of_a_search_begins_with_everything():
    """In the signatures that look through the executed commands themselves"""
    module = sys.modules["modules.signatures.windows.disables_windefender"]
    with open(module.__file__, encoding="utf-8") as f:
        compiled = re.findall(r'pat = re\.compile\(r"(.{2})', f.read())
    assert compiled and ".*" not in compiled
