"""The text of the scripts that Windows' engines had AMSI scan: in the calls, in the summary, and for the signatures that read it.

The records are the engine's (libusermode/printers, ScriptPrinter). What JScript gives to AMSI, a line for each call the script made, is from what is
written about it; one out of a guest has not been read yet.
"""
from __future__ import annotations

import gzip
import json

import pytest

from sandboxd.tests.windows_records import Trace, cape_analysis, fresh_loader, matched  # noqa: F401 - a fixture

RUN = 'IHost.CreateObject("WScript.Shell");\nIWshShell3.Run("calc.exe", "0");\n'
SAVE = 'IHost.CreateObject("ADODB.Stream");\n_Stream.SaveToFile("C:\\Users\\Public\\a.exe", "2");\n'
CONTEXT = "0x1f0a2c0"


def quoted(text):
    """BufferPrinter's and the string printers' escapes."""
    named = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return "".join(named.get(c) or (c if ord(c) >= 32 else f"\\x{ord(c):02X}") for c in text)


def engine_starts(trace, app="JScript", context=CONTEXT, ret="0x0"):
    trace.api("AmsiInitialize", [f'appName=0x7ff:"{quoted(app)}"', f"amsiContext={context}"], ret=ret, module="jscript.dll")


def scan(trace, text, length=None, name="C:\\a.js", ret="0x0", context=CONTEXT, result="0x1"):
    length = 2 * len(text) if length is None else length
    trace.api("AmsiScanBuffer", [f"amsiContext={context}", f'buffer=0x2c016:"{quoted(text)}"' if text else "buffer=0x2c016", f"length={length:#x}",
                                 f'contentName=0x2c1:"{quoted(name)}"', "amsiSession=0x0", f"result={result}"], ret=ret, module="jscript.dll")


def loads(trace, dll="jscript.dll"):
    trace.records.append({**trace.records[-1], "Plugin": "apimon", "Event": "dll_discovered", "DllName": f"\\Windows\\System32\\{dll}", "DllBase": "0x7ff810000000"})


def calls(trace, api="AmsiScanBuffer"):
    with gzip.open(trace.job / cape_analysis.CALLS_LOG, "rt") as f:
        return [{a["name"]: a["value"] for a in r["arguments"]} for r in map(json.loads, f) if r["api"] == api]


def about_scripts(results):
    return [n["what"] for n in results.get("incomplete", []) if "script" in n["what"]]


def test_the_text_is_in_the_calls_and_in_the_summary(tmp_path):
    trace = Trace(direct=True)
    engine_starts(trace, "PowerShell_C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0.19041.1")
    scan(trace, "Write-Host 'a \\ \"b\"'\n", name="")
    results = trace.run(tmp_path, signatures=False)
    assert calls(trace) == [{"Engine": "PowerShell", "ContentName": "", "Script": "Write-Host 'a \\ \"b\"'\n", "Length": "42", "Result": "AMSI_RESULT_NOT_DETECTED"}]
    summary = results["behavior"]["summary"]
    assert summary["executed_scripts"] == ["Write-Host 'a \\ \"b\"'\n"]
    assert [p["executed_scripts"] for p in summary["by_process"].values() if "executed_scripts" in p] == [summary["executed_scripts"]]
    assert summary["executed_commands"] == [] or summary["executed_scripts"][0] not in summary["executed_commands"]


def test_a_text_that_goes_on_from_the_last_is_one(tmp_path):
    trace = Trace(direct=True)
    engine_starts(trace)
    for text in (RUN, RUN + SAVE, RUN + SAVE, RUN):
        scan(trace, text)
    scan(trace, "x();\n", name="C:\\b.js")
    results = trace.run(tmp_path, signatures=False)
    assert results["behavior"]["summary"]["executed_scripts"] == [RUN + SAVE, "x();\n"]


def test_what_was_cut_or_not_read_is_said(tmp_path):
    trace = Trace(direct=True)
    scan(trace, "a" * 32768, length=200000)
    scan(trace, "", length=100)
    results = trace.run(tmp_path, signatures=False)
    assert [c.get("Unread") for c in calls(trace)] == [str(200000 - 65536), "100"]
    assert about_scripts(results) == ["the whole text of the scripts that were run"]


def test_an_assembly_is_no_script(tmp_path):
    trace = Trace(direct=True)
    engine_starts(trace, "DotNet")
    scan(trace, "MZ\x90\x00\x03\x00\x00\x00", length=9000)
    results = trace.run(tmp_path, signatures=False)
    assert results["behavior"]["summary"]["executed_scripts"] == [] and "Script" not in calls(trace)[0]


def test_all_the_texts_have_an_end(tmp_path, monkeypatch):
    trace = Trace(direct=True)
    for n in range(200):
        scan(trace, f"{n:03}" + "x" * 32000, name=str(n))
    results = trace.run(tmp_path, signatures=False)
    kept = results["behavior"]["summary"]["executed_scripts"]
    assert 100 < len(kept) < 200 and sum(map(len, kept)) <= 4 << 20
    assert about_scripts(results) == ["scripts that were run, in the summary"]


def test_an_engine_that_had_nothing_scanned_is_said(tmp_path):
    for name, scans, said in (("a", False, True), ("b", True, False)):
        trace = Trace(direct=True)
        trace.api("GetTickCount", [], module="sample.exe")
        loads(trace)
        if scans:
            scan(trace, RUN)
        (tmp_path / name).mkdir()
        assert bool(about_scripts(trace.run(tmp_path / name, signatures=False))) is said
    trace = Trace(direct=True)
    trace.api("GetTickCount", [], module="sample.exe")
    loads(trace, "amsi.dll")
    (tmp_path / "c").mkdir()
    assert about_scripts(trace.run(tmp_path / "c", signatures=False)) == []


@pytest.mark.parametrize("text, found", [
    (RUN, {"suspicious_js_script"}), (SAVE, {"exe_dropper_js"}), ('IHTMLWindow2.setTimeout("f()", "90000");\n', {"javascript_timer"}),
    ('IHTMLWindow2.alert("Your PayPal ID or password was entered incorrectly");\n', {"js_phish"}),
    ('_Stream.SaveToFile("C:\\a.txt", "2");\nIFileSystem3.FileExists("C:\\b.exe");\n', set()), ('IFileSystem3.FileExists("C:\\b.txt");\n', set())])
@pytest.mark.parametrize("engine", ["JScript", None])
def test_what_a_script_did(tmp_path, text, found, engine):
    trace = Trace(direct=True)
    if engine:
        engine_starts(trace, engine)
    scan(trace, text)
    assert {"suspicious_js_script", "exe_dropper_js", "javascript_timer", "js_phish", "amsi_scan_refused"} & set(matched(trace.run(tmp_path))) == found


def test_control_powershells_text_is_no_javascript(tmp_path):
    trace = Trace(direct=True)
    engine_starts(trace, "PowerShell_C:\\x.exe_10.0")
    scan(trace, "cmd.exe /c dir; $s.SaveToFile(\"C:\\a.exe\"); setTimeout\n")
    assert not {"suspicious_js_script", "exe_dropper_js", "javascript_timer"} & set(matched(trace.run(tmp_path)))


@pytest.mark.parametrize("ret, text, length, found", [
    ("0x80070057", RUN, None, True), ("0xffffffff80070057", "MZ\x90\x00", None, True), ("0x0", RUN, None, False), ("0x80070057", "", 0, False),
    ("0x80070015", RUN, None, False)])
def test_a_scan_refused_for_no_reason_is_amsi_written_over(tmp_path, ret, text, length, found):
    trace = Trace(direct=True)
    engine_starts(trace)
    scan(trace, text, length=length, ret=ret)
    assert ("amsi_scan_refused" in matched(trace.run(tmp_path))) is found
