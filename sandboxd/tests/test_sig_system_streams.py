"""The mark of the web and the other streams of a file: by what is written into them, not by the stream's name alone."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_system_registry import loader  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import TEMP, VOLUME, Trace, matched

FILE = TEMP + "\\a.exe"
MARK = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/\r\nHostUrl=https://example.com/a.exe?" + "s=0123456789abcdef&" * 200 + "\r\n"
SUGGESTED = "\\Users\\u\\Favorites\\Links\\Suggested Sites.url:favicon"
OURS = {"persistence_ads", "modify_zoneid_ads", "removes_zoneid_ads"}


def written(tmp_path, name, *buffers):
    trace = Trace(direct=True).create("\\??\\C:" + name)
    for buffer in buffers:
        trace.write(VOLUME + name, buffer=buffer, length=hex(len(buffer)))
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return OURS & set(matched(results))


@pytest.mark.parametrize("stream", [":Zone.Identifier", ":zone.identifier", ":Zone.Identifier:$DATA"])
def test_a_mark_that_says_the_file_is_from_this_computer(tmp_path, stream):
    assert written(tmp_path, FILE + stream, "[ZoneTransfer]\r\nZoneId=0\r\n") == {"modify_zoneid_ads"}
    # `(echo [ZoneTransfer]& echo ZoneId=1) > a.exe:Zone.Identifier` writes line by line
    assert written(tmp_path, FILE + stream, "[ZoneTransfer]\r\n", "ZoneId=1\r\n") == {"modify_zoneid_ads"}


def test_control_the_mark_a_browser_writes(tmp_path):
    assert written(tmp_path, FILE + ":Zone.Identifier", MARK) == set()
    assert written(tmp_path, FILE, "ZoneId=0") == set()


@pytest.mark.parametrize("buffers", [("MZ\x90\x00\x03",), ("[ZoneTransfer]\r\nZoneId=3\r\n", "MZ\x90\x00\x03"),
                                     ("[ZoneTransfer]\r\nZoneId=3\r\nstart calc.exe\r\n",), ("ZoneId=3\r\nHostUrl=" + "A" * 20000,)])
def test_a_program_kept_under_the_name_of_the_mark(tmp_path, buffers):
    assert written(tmp_path, FILE + ":Zone.Identifier", *buffers) == {"persistence_ads"}


def test_a_favourite_s_picture_that_the_sample_wrote(tmp_path):
    assert written(tmp_path, SUGGESTED, "MZ\x90\x00\x03") == {"persistence_ads"}
    # The browser's own, looked at and not written
    assert not OURS & set(matched(Trace(direct=True).open("\\??\\C:" + SUGGESTED).run(tmp_path)))


@pytest.mark.parametrize("stream", [":Zone.Identifier", ":zone.identifier", ":ZONE.IDENTIFIER:$DATA"])
def test_the_mark_is_taken_away(tmp_path, stream):
    trace = Trace(direct=True).api("DeleteFileW", [f'lpFileName=0x1:"C:\\\\Users\\\\u\\\\a.exe{stream}"'], ret="0x1")
    assert "removes_zoneid_ads" in matched(trace.run(tmp_path))
    trace = Trace(direct=True).api("DeleteFileW", ['lpFileName=0x1:"C:\\\\Users\\\\u\\\\Zone.Identifier"'], ret="0x1")
    assert "removes_zoneid_ads" not in matched(trace.run(tmp_path))
