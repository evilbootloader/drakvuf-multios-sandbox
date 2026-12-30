"""The calls that these signatures name are ones the engine prints, and what they find in them is reported."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

DNS = {"network_dns_idn", "network_dns_suspicious_querytype"}
HOSTING = "downloads_from_filehosting"


@pytest.mark.parametrize("api", ["DnsQuery_A", "DnsQuery_W", "DnsQuery_UTF8"])
def test_a_lookup_by_every_form_of_the_call(tmp_path, api):
    found = Sample().call(api, pszName="www.XN--80ak6aa92e.example", wType=10).matched(tmp_path)
    assert DNS <= set(found) and found["network_dns_idn"]["severity"] == 1


@pytest.mark.parametrize("kind", [1, 28, 16, 33, 65])
def test_what_windows_and_browsers_ask_for_is_ordinary(tmp_path, kind):
    assert not DNS & set(Sample().call("DnsQuery_W", pszName="_ldap._tcp.xn.example", wType=kind).matched(tmp_path))


@pytest.mark.parametrize("url, found", [("https://u@raw.githubusercontent.com/a/b", True), ("https://www.example.com/?github.com", False)])
def test_a_file_fetched_by_urlmon(tmp_path, url, found):
    trace = Sample().call("URLDownloadToFileW", szURL=url, szFileName="C:\\Users\\u\\a.bin")
    assert ("legitimate_domain_abuse" in trace.matched(tmp_path)) is found


@pytest.mark.parametrize("api, name", [("InternetOpenUrlW", "lpszUrl"), ("InternetOpenUrlA", "lpszUrl"), ("URLDownloadToFileW", "szURL"),
                                       ("WinHttpGetProxyForUrl", "lpcwszUrl")])
def test_a_file_from_a_public_store(tmp_path, api, name):
    found = Sample().call(api, ret=1, **{name: "https://files.catbox.moe/a.bin"}).matched(tmp_path)[HOSTING]
    assert {"urls": ["https://files.catbox.moe/a.bin"]} in found["data"]


@pytest.mark.parametrize("server, path, found", [
    ("cdn.discordapp.com", "/attachments/1/2/a.exe", True), ("drive.google.com", "/u/0/uc?id=1", True),
    ("wiki.example", "/attachments/1/a.png", False), ("cdn.discordapp.com", "/avatars/1.png", False)])
def test_a_path_belongs_to_its_server(tmp_path, server, path, found):
    trace = Sample().call("WinHttpConnect", ret=0x9000, hSession=0x8000, pswzServerName=server, nServerPort=443)
    trace.call("WinHttpConnect", ret=0x9100, hSession=0x8000, pswzServerName="www.example.com", nServerPort=443)
    trace.call("WinHttpOpenRequest", ret=0xA000, hConnect=0x9000, pwszVerb="GET", pwszObjectName=path)
    assert (HOSTING in trace.matched(tmp_path)) is found
