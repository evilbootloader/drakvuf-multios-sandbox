"""A record of trace.log cut over several lines by a raw newline in a string the sample chose is put together again, whatever the
string says before the newline.

DRAKVUF escapes control characters in every string since a6ab42de (jsonfmt.h, print_quoted), so its traces have one line per record;
a trace written before that has regmon's REG_SZ data, value names and key paths as they were in the guest.
"""
from __future__ import annotations

import json
import re

import pytest

from sandboxd.tests.windows_records import (  # noqa: F401  (fresh_loader is a fixture)
    HKCU, Trace, argument, fresh_loader, matched, summary,
)

RUN = HKCU + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
RUN_CAPE = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"


def before_the_fix(text):
    """trace.log as DRAKVUF before a6ab42de wrote it: std::quoted escapes the quote and the backslash and nothing else."""
    raw = {"\\n": "\n", "\\r": "\r", "\\t": "\t"}
    return re.sub(r"\\(?:\\|\"|[nrt])", lambda m: raw.get(m.group(0), m.group(0)), text)


# (value name, data): what stands before the first newline is what decides
CASES = {
    "no_newline": ("upd", '"C:\\x.exe" y'),
    "after_a_letter": ("upd", '"C:\\x.exe" x\ny'),
    "after_a_brace": ("upd", '"C:\\x.exe" }\ny'),
    "after_a_brace_crlf": ("upd", '"C:\\x.exe" }\r\ny'),
    "after_a_brace_and_a_space": ("upd", '"C:\\x.exe" } \ny'),
    "after_quote_and_brace": ("upd", '"C:\\x.exe"}\ny'),
    "in_the_value_name": ("a}\nb", '"C:\\x.exe"'),
    "a_brace_before_a_later_one": ("upd", 'a\nb}\nc'),
    "a_json_document": ("upd", json.dumps({"a": {"b": 1}, "c": [{}, {}]}, indent=1)),
    "ends_in_a_newline": ("upd", "x}\n"),
}


@pytest.mark.parametrize("engine", ["escaping", "before_the_fix"])
@pytest.mark.parametrize("case", CASES)
def test_the_value_is_in_the_report_with_its_data(tmp_path, fresh_loader, engine, case):
    name, data = CASES[case]
    trace = Trace().value_set(RUN, name, data).value_set(RUN, "after", "z")
    text = trace.text()
    results = trace.run(tmp_path, text=before_the_fix(text) if engine == "before_the_fix" else text)
    assert summary(results)["write_keys"] == [f"{RUN_CAPE}\\{name}", RUN_CAPE + "\\after"]
    written = [v for v in argument(trace, "NtSetValueKey", "Buffer", kernel=True) if v != "0x5ffd30"]   # the system call's pointer
    assert written == [data, "z"]
    assert results["trace_split"]["bad_json"] == 0
    assert "persistence_autorun" in matched(results)


def test_a_record_cut_for_good_costs_itself_alone_and_is_reported(tmp_path):
    """DRAKVUF killed in the middle of a record, and a line that is no record: what follows is read, and the report says that a
    record is missing."""
    trace = Trace().value_set(RUN, "first", "1").value_set(RUN, "second", "2").value_set(RUN, "third", "3")
    lines = trace.text().splitlines(keepends=True)
    cut = next(i for i, line in enumerate(lines) if '"regmon"' in line and '"second"' in line)
    half = lines[cut][:lines[cut].index("second") + 3]
    for spoiled in (half + "\n", half + "}\n", half + "}\nnot a record }\n"):
        results = trace.run(tmp_path, signatures=False, text="".join(lines[:cut]) + spoiled + "".join(lines[cut + 1:]))
        assert summary(results)["write_keys"] == [RUN_CAPE + "\\first", RUN_CAPE + "\\third"]
        assert results["trace_split"]["bad_json"] >= 1
        assert [e["count"] for e in results.get("incomplete", []) if "trace" in e["what"]] == [results["trace_split"]["bad_json"]]


def test_a_whole_trace_is_not_said_to_lack_anything(tmp_path):
    results = Trace().value_set(RUN, "first", "1").run(tmp_path, signatures=False)
    assert "incomplete" not in results or not [e for e in results.get("incomplete", []) if "trace" in e["what"]]
