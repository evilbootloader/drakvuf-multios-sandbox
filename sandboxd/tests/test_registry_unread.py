"""What regmon says beside a key, a name and data (docs/architecture/result-schema.md): text behind a NUL, what it could not read, and what
another thread changed during the call."""
from __future__ import annotations

import gzip
import json

import pytest

from sandboxd.tests.windows_records import HKCU, Trace, argument, cape_analysis, events, summary

RUN = HKCU + "\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN"
LISTED = "HKEY_CURRENT_USER\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN"


def regmon(trace, method, key, name=None, value=None, **rare):
    """regmon.cpp print_registry_call_info: with one of the rare fields there, all five are keys of the record."""
    fields = dict.fromkeys(("ValueAfterNul", "Unread", "ValueNameAtEntry", "ValueAtEntry", "ReadFrom")) if rare else {}
    trace.records.append(trace._record("regmon", method, Key=key, ValueName=name, Value=value, **{**fields, **rare}, RegOptions=""))
    return trace


def notes(results):
    return [(n["what"], n["count"]) for n in results.get("incomplete", [])]


def test_the_text_behind_a_nul_is_with_the_value_and_the_data_stays_what_a_program_reads(tmp_path):
    trace = regmon(Trace(direct=True), "NtSetValueKey", RUN, "upd", "C:\\ok.exe", ValueAfterNul="powershell -enc AAAA")
    results = trace.run(tmp_path, signatures=False)
    assert argument(trace, "NtSetValueKey", "ValueAfterNul", kernel=True) == ["powershell -enc AAAA"]
    assert argument(trace, "NtSetValueKey", "Buffer", kernel=True) == ["C:\\ok.exe"]
    assert [e[2]["content"] for e in events(results, "write")] == ["C:\\ok.exe (after a NUL: powershell -enc AAAA)"]
    assert notes(results) == []


def test_a_name_that_could_not_be_read_is_said(tmp_path):
    trace = Trace(direct=True)
    for _ in range(2):
        regmon(trace, "NtSetValueKey", RUN, "(unread)", None, Unread="ValueName,Value")
    results = trace.run(tmp_path, signatures=False)
    assert LISTED + "\\(unread)" in summary(results)["write_keys"]
    assert notes(results) == [("the data of some registry values the sample wrote", 2),
                              ("the names of some registry values the sample used: (unread) in the lists", 2)]


@pytest.mark.parametrize("method", ["NtOpenKey", "NtCreateKey"])
def test_a_key_whose_name_could_not_be_read_does_not_vanish(tmp_path, method):
    results = regmon(Trace(direct=True), method, "", Unread="Key").run(tmp_path, signatures=False)
    assert summary(results)["keys"] == []
    assert notes(results) == [("the names of some registry keys the sample opened, made or changed", 1)]


def test_a_rename_to_a_name_that_could_not_be_read_took_the_key_away(tmp_path):
    trace = Trace(direct=True)
    trace.service("NtRenameKey", {"KeyHandle": "0x204", "NewName": "0x5ffd30"},
                  ("regmon", {"Key": HKCU + "\\Software\\Tmp", "Unread": "NewName", "NewName": None, "FileName": None}))
    results = trace.run(tmp_path, signatures=False)
    assert summary(results)["delete_keys"] == ["HKEY_CURRENT_USER\\Software\\Tmp"]
    assert notes(results) == [("the new names of some registry keys the sample renamed", 1)]


@pytest.mark.parametrize("sysret", [False, True])
@pytest.mark.parametrize("read_from", [None, "kernel"])
def test_a_name_that_was_another_when_the_call_began_is_listed_too(tmp_path, sysret, read_from):
    """Without returns each record of regmon's is a call; with them both are folded into the system call, and the last one was all it had."""
    trace = Trace(direct=True, sysret=sysret)
    trace.service("NtSetValueKey", {"KeyHandle": "0x204", "ValueName": "harmless", "TitleIndex": "0x0", "Type": "0x1", "Data": "0x5ffd30",
                                    "DataSize": "0x10"}, ("regmon", {"Key": RUN, "ValueName": "harmless", "Value": "a.exe", "RegOptions": ""}))
    second = trace._record("regmon", "NtSetValueKey", Key=RUN, ValueName="evil", Value="b.exe", ValueAfterNul=None, Unread=None,
                           ValueNameAtEntry="harmless", ValueAtEntry="a.exe", ReadFrom=read_from, RegOptions="")
    trace.records.insert(len(trace.records) - 1 if sysret else len(trace.records), second)
    results = trace.run(tmp_path, signatures=False)
    assert {LISTED + "\\harmless", LISTED + "\\evil"} <= set(summary(results)["write_keys"])
    with gzip.open(trace.job / cape_analysis.CALLS_LOG, "rt") as f:
        said = {a["name"]: a["value"] for row in map(json.loads, f) for a in row["arguments"]}
    assert (said["ValueNameAtEntry"], said["ValueAtEntry"], said.get("ReadFrom")) == ("harmless", "a.exe", read_from)
