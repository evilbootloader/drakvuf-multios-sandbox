"""What a browser stores is stolen by who is no browser, however the file is read: in place, copied, or by a system call of the program's own."""
from __future__ import annotations

import time

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

LOCAL, ROAMING = "C:\\Users\\u\\AppData\\Local", "C:\\Users\\u\\AppData\\Roaming"
CHROME = LOCAL + "\\Google\\Chrome\\User Data\\Default\\"
FIREFOX = ROAMING + "\\Mozilla\\Firefox\\Profiles\\ab12cd34.default-release\\"
OURS = {"infostealer_browser", "infostealer_cookies", "infostealer_browser_password"}
STORES = {"chrome": [CHROME + n for n in ("Login Data", "Web Data", "Network\\Cookies")],
          "firefox": [FIREFOX + n for n in ("logins.json", "key4.db", "cookies.sqlite")]}


def reads(trace, files, **how):
    for name in files:
        trace.file(name, **how)
    return trace


def found(trace, tmp_path):
    return OURS & set(trace.matched(tmp_path))


@pytest.mark.parametrize("browser", STORES)
def test_a_profile_read_in_place(tmp_path, browser):
    matched = reads(Sample(), STORES[browser]).matched(tmp_path)
    assert OURS & set(matched) == {"infostealer_browser", "infostealer_cookies"}
    assert [d["file"] for d in matched["infostealer_browser"]["data"]] == sorted(STORES[browser])


def test_one_file_read_often_is_one_file(tmp_path):
    assert found(reads(Sample(), [CHROME + "History"] * 5), tmp_path) == set()


@pytest.mark.parametrize("path, stolen", [
    ("C:\\Users\\u\\Desktop\\chrome.exe", True), ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", False),
    ("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", False)])
def test_a_browser_reads_its_own_and_a_program_that_has_its_name_does_not(tmp_path, path, stolen):
    trace = reads(Sample().process(300, path), STORES["chrome"])
    assert found(trace, tmp_path) == ({"infostealer_browser", "infostealer_cookies"} if stolen else set())


@pytest.mark.parametrize("name", [
    LOCAL + "\\Microsoft\\Windows\\INetCookies", LOCAL + "\\Microsoft\\Windows\\INetCookies\\ABCD1234.cookie",      # WinINet, in every program
    ROAMING + "\\Vendor\\cookies.sqlite", LOCAL + "\\Vendor\\Cookies"])
def test_a_programs_own_cookies_are_no_theft(tmp_path, name):
    assert found(reads(Sample(), [name]), tmp_path) == set()


def resolves(trace, *names, api="LdrGetProcedureAddressForCaller"):
    for name in names:
        trace.call(api, DllHandle=0x7FF811B00000, ProcedureName=name)
    return trace


NSS = ("PK11_CheckUserPassword", "PK11_Authenticate", "PK11SDR_Decrypt", "sqlite3_prepare_v2")


@pytest.mark.parametrize("api", ["LdrGetProcedureAddress", "LdrGetProcedureAddressForCaller"])
def test_firefoxs_own_functions_on_its_passwords(tmp_path, api):
    trace = reads(resolves(Sample(), *NSS, api=api), [FIREFOX + "logins.json"])
    assert "infostealer_browser_password" in found(trace, tmp_path)


def test_one_without_the_other_is_not(tmp_path):
    assert found(resolves(Sample(), *NSS), tmp_path) == set()
    assert found(reads(resolves(Sample(), *NSS[3:]), [FIREFOX + "logins.json"]), tmp_path) == set()


def test_a_long_name_costs_no_time(tmp_path):
    long = [LOCAL + "\\UCBrowser\\User Data_i18n" * 1100 + f"\\{n}\\cookies" for n in range(150)]
    trace = reads(Sample(), long)
    began = time.process_time()
    trace.matched(tmp_path)
    assert time.process_time() - began < 20
