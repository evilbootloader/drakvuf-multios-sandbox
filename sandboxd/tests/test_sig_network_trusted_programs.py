"""A signature that leaves browsers and Office out leaves out the installed ones, and a trusted site is known by its whole name."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SITES = {"legitimate_domain_abuse", "suspicious_communication_trusted_site"}
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
FALSE_OFFICE = "C:\\Users\\u\\AppData\\Local\\Temp\\winword.exe"


@pytest.mark.parametrize("path, found", [(FALSE_OFFICE, True), (OFFICE, False)])
def test_a_program_that_is_only_called_word(tmp_path, path, found):
    trace = Sample().process(300, path).call("WinHttpConnect", ret=0x9000, hSession=0x8000, pswzServerName="api.github.com", nServerPort=443)
    trace.call("CryptGenKey", ret=1, hProv=0x500, Algid=0x6610)
    names = trace.matched(tmp_path)
    assert (SITES | {"generates_crypto_key"} <= set(names)) is found and (bool((SITES | {"generates_crypto_key"}) & set(names))) is found


@pytest.mark.parametrize("host, found", [
    ("GitHub.com", SITES), ("a.b.workers.dev", SITES), ("t.me", {"suspicious_communication_trusted_site"}),
    ("www.microsoft.media", set()), ("github.com.example", set()), ("notdropbox.com", set())])
def test_a_site_by_its_whole_name(tmp_path, host, found):
    trace = Sample().call("GetAddrInfoExW", pName=host).call("WinHttpConnect", ret=0x9000, hSession=0x8000, pswzServerName=host, nServerPort=443)
    assert SITES & set(trace.matched(tmp_path)) == found


@pytest.mark.parametrize("path, found", [("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", True), (OFFICE, False)])
def test_a_program_that_does_what_a_script_says_is_not_left_out(tmp_path, path, found):
    trace = Sample().process(300, path).call("CryptGenKey", ret=1, hProv=0x500, Algid=0x6610)
    assert ("generates_crypto_key" in trace.matched(tmp_path)) is found
