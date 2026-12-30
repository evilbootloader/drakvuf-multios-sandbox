"""Signatures that read a call's arguments: a text, a name or a number in the form a report has it."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_sig_system_registry import WINDOWS, found, loader  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import HKCU, Trace, matched


def names(tmp_path, *records):
    matches, results = signed(tmp_path, *records)
    assert not results["statistics"]["signature_failures"]
    return matches


def test_a_program_kept_in_the_registry(tmp_path):
    key = HKCU + "\\Software\\x"
    assert "store_executable_registry" in found(tmp_path, (key, "a", b"MZ\x90\x00" + b"\x03" * 200))
    assert "store_executable_registry" not in found(tmp_path, (key, "a", b"MZ\x90\x00"), (key, "b", b"\x4d\x5b" * 100), (key, "c", "MZ and more" * 20))


@pytest.mark.parametrize("name", ["\u2400Run", "a\u2400b"])
def test_a_name_with_a_nul_that_regedit_does_not_show(tmp_path, name):
    """regmon prints a NUL in a counted name as its symbol (NUL_SYMBOL, libdrakvuf/private.h; job w-probe2)."""
    match = found(tmp_path, (HKCU + WINDOWS + "\\Run", name, "x"))["creates_nullvalue"]
    assert [row["keyval"] for row in match["data"] if "keyval" in row] == ["HKEY_CURRENT_USER" + WINDOWS + "\\Run\\" + name]
    assert "creates_nullvalue" in found(tmp_path, (HKCU + WINDOWS + "\\Run", name, "x"), through_the_api=False)
    assert "creates_nullvalue" not in found(tmp_path, (HKCU + WINDOWS + "\\Run", "a\\x00b", "x"))


def asked(tmp_path, url, api="InternetOpenUrlW", image="\\Windows\\System32\\mshta.exe"):
    trace = Trace(direct=True, image=image)
    trace.api(api, ["hInternet=0xcc0004", f'lpszUrl=0x1:"{url}"', "lpszHeaders=0x0", "dwHeadersLength=0x0", "dwFlags=0x0", "dwContext=0x0"], ret="0xcc0008")
    return "ip_address_discovery_via_trusted_program" in matched(trace.run(tmp_path))


def test_a_script_host_asks_for_the_public_address(tmp_path):
    for url in ("https://iplogger.org/x", "https://get.geojs.io/v1/ip", "http://IP-API.com/json", "http://a.portmap.io:8080/"):
        assert asked(tmp_path, url)
    assert asked(tmp_path, "http://ip-api.com/json", api="InternetOpenUrlA")
    assert not asked(tmp_path, "https://example.com/?from=ipinfo.io")
    assert not asked(tmp_path, "http://ip-api.com/json", image="\\Users\\u\\Desktop\\sample.exe")


def test_a_file_moved_at_the_next_start(tmp_path):
    def moved(old, new, flags):
        return names(tmp_path, called(0x20, 130, "MoveFileWithProgressTransactedW", ret=1, lpExistingFileName=old, lpNewFileName=new, dwFlags=flags)
                     ).get("move_file_on_reboot")
    # With MOVEFILE_REPLACE_EXISTING as well. An installer does the same: not malicious by itself
    for flags in (4, 5):
        match = moved("C:\\Users\\u\\x.dll", "C:\\Windows\\System32\\x.dll", flags)
        assert match["severity"] == 1 and match["confidence"] <= 70
    assert not moved("C:\\Users\\u\\x.dll", "C:\\Windows\\System32\\x.dll", 1)
    icons = "C:\\Users\\u\\AppData\\Local\\Microsoft\\Windows\\Explorer\\"
    assert not moved(icons + "iconcache_32.db", icons + "IconCacheToDelete\\icn30DD.tmp", 4)
