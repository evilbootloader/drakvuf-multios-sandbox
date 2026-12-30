"""The signatures on programs of Windows and of Microsoft that run something else: a decoy, a harmless word in the command, or another spelling of the name
switches none of them off, and what ordinary programs do with the same tools matches none."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import DESKTOP, SAMPLE, Trace, api, matched, report
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

OWN = DESKTOP + "\\sample.exe"


def commands(tmp_path, *lines, before=()):
    """{signature: its evidence} of a sample that starts these commands, in this order."""
    trace = Trace().launched(OWN, "x")
    for n, line in enumerate(lines):
        trace.create(SAMPLE, 7500 + 8 * n, "C:\\Windows\\System32\\cmd.exe", line)
        trace.loads(7500 + 8 * n)
    for call in before:
        api(trace, SAMPLE, *call)
    return {name: [e["command"] for e in s["data"] if "command" in e] for name, s in matched(report(trace, tmp_path)).items()}


def test_a_decoy_command_does_not_end_the_search(tmp_path):
    agent = "C:\\x\\vsls-agent.exe --agentExtensionPath C:\\Users\\user\\evil.dll"
    odbc = "odbcconf /a {regsvr C:\\Users\\user\\evil.dll}"
    found = commands(tmp_path, 'notepad {configsysdsn "sql server"', "notepad --pipe visualstudio.com/", odbc, agent)
    assert found["Register_DLL_Via_Odbcconf"] == [odbc]
    assert found["Execute_Binary_Via_VisualStudioLiveShare"] == [agent]


def test_control_a_data_source_and_the_installed_visual_studio(tmp_path):
    found = commands(tmp_path, 'odbcconf /a {CONFIGSYSDSN "SQL Server" "DSN=crm|Server=db1"}',
                     '"C:\\Program Files\\Microsoft Visual Studio\\2022\\Common7\\vsls-agent.exe" --pipe 1234 '
                     '--agentExtensionPath "C:\\Program Files\\Microsoft Visual Studio\\2022\\Common7\\agent.dll"')
    assert not {"Register_DLL_Via_Odbcconf", "Execute_Binary_Via_VisualStudioLiveShare"} & set(found)


SPELLINGS = {
    "Evade_Execution_Via_Filter_Manager_Control": "fltMC.exe unload ElasticEndpointDriver",
    "Indirect_Command_Execution_Via_ConsoleWindowHost": "conhost cmd.exe /c C:\\x\\a.exe",
    "execute_suspicious_powershell_via_runscripthelper": "runscripthelper surfacecheck \\\\?\\C:\\Test\\Microsoft\\Diagnosis\\scripts\\test.txt C:\\Test",
    "execute_binary_via_cdb": "cdb -cf C:\\x\\a.wds -o notepad.exe",
    "execute_suspicious_powershell_via_sqlps": '"C:\\Tools\\SQLPS" -noprofile -enc ZQBjAGgAbwA=',
}


def test_a_name_without_its_ending_and_a_word_in_the_other_letter_case(tmp_path):
    found = commands(tmp_path, *SPELLINGS.values())
    assert {name: found.get(name) for name in SPELLINGS} == {name: [line] for name, line in SPELLINGS.items()}


def test_a_dll_beside_extexport_that_the_loader_opens(tmp_path):
    opened = ("NtOpenFile", "FileHandle=0x1c4", "DesiredAccess=0x100021", "ObjectAttributes=0x5ffd40", "FileName=\\??\\C:\\Users\\user\\program files\\sqlite3.dll",
              "IoStatusBlock=0x5ffd20", "ShareAccess=0x5", "OpenOptions=0x60")
    system = tuple(field.replace("\\Users\\user\\program files", "\\Windows\\System32") for field in opened)
    line = "extexport C:\\Users\\user\\program files a b"
    name = "execute_binary_via_internet_explorer_exporter"
    assert name in commands(tmp_path, line, before=[(*opened,)])
    assert name not in commands(tmp_path, line, before=[(*system,)])


def test_control_a_database_administrators_script(tmp_path):
    found = commands(tmp_path, 'powershell -ExecutionPolicy RemoteSigned -Command "Import-Module sqlps -DisableNameChecking; Backup-SqlDatabase crm"',
                     "fltmc unload luafv", "powershell -Command Invoke-Pester C:\\src\\tests")
    assert not set(SPELLINGS) & set(found)
