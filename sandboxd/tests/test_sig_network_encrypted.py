"""What a program sends before it is encrypted: the site is the one that is asked, the evidence is short, and what is found is reported."""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

GENERIC = "network_cnc_https_generic"


def sends(trace, text):
    return trace.call("SslEncryptPacket", pbInput=text, cbInput=len(text))


def request(host, path="/", more=""):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: x/1.0\r\n{more}\r\n"


def https(trace, tmp_path):
    return {n for n in trace.matched(tmp_path) if n.startswith(("network_cnc_https", "network_cnc_smtps"))} - {GENERIC}


@pytest.mark.parametrize("host, found", [
    ("pastebin.com", {"network_cnc_https_pastesite"}), ("PasteBin.com:443", {"network_cnc_https_pastesite"}),
    ("t.co", {"network_cnc_https_urlshortener"}), ("t.company.example", set()), ("pastebin.com.example", set()),
    ("a.repl.co", {"network_cnc_https_free_webhosting"}), ("x.interact.sh", {"network_cnc_https_interactsh"}),
    ("ab12.devtunnels.ms", {"network_cnc_https_serviceinterface"})])
def test_a_site_is_the_host_that_is_asked(tmp_path, host, found):
    assert https(sends(Sample(), request(host)), tmp_path) == found


def test_a_site_only_mentioned_is_not_the_one(tmp_path):
    trace = sends(Sample(), request("www.example.com", "/?to=.repl.co", "Referer: https://pastebin.com/\r\n"))
    trace.call("InternetOpenUrlW", ret=0xCC000C, hInternet=0xCC0004, lpszUrl="https://www.example.com/?u=https://a.glitch.me/")
    assert https(trace, tmp_path) == set()


@pytest.mark.parametrize("url", ["https://paste.ee/r/1", "https://user@paste.ee:443/r/1", "HTTPS://PASTE.EE"])
def test_a_site_by_an_address_given_to_wininet(tmp_path, url):
    trace = Sample().call("InternetOpenUrlW", ret=0xCC000C, hInternet=0xCC0004, lpszUrl=url)
    assert https(trace, tmp_path) == {"network_cnc_https_pastesite"}


def test_many_requests_leave_little_evidence(tmp_path):
    """One buffer that named every site was kept once for each, 4096 characters at a time."""
    trace = Sample()
    for i in range(300):
        sends(trace, request("t.co", f"/{i}", "".join(f"X{i}-{n}: Host: bit.ly\r\n" for n in range(120))))
    found = trace.matched(tmp_path)["network_cnc_https_urlshortener"]
    texts = [d["http_request"] for d in found["data"] if "http_request" in d]
    assert len(texts) <= 200 and max(map(len, texts)) <= 512 and len(json.dumps(found)) < 300_000


@pytest.mark.parametrize("program", (None, "C:\\Windows\\System32\\curl.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                     "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"))
def test_a_request_is_said_whoever_sent_it(tmp_path, program):
    """The sample itself, or a program of the guest's that it sends with. From 2026-12-30 04:00 to 09:00 an installed one was left out."""
    trace = Sample().process(300, program, "x") if program else Sample()
    found = sends(trace, request("www.example.com")).matched(tmp_path)[GENERIC]
    assert found["severity"] == 2 and "www.example.com" in found["data"][0]["http_request"]


@pytest.mark.parametrize("text, found", [
    ("-----------------------------8D\r\nContent: api.telegram.org\r\nSnake Keylogger", True),
    ("POST /bot1/sendDocument HTTP/1.1\r\nHost: api.telegram.org\r\n\r\nMatiex Keylogger", True),
    ("POST /bot1/sendMessage HTTP/1.1\r\nHost: api.telegram.org\r\n\r\nmy Keylogger project", False)])
def test_stolen_data_sent_to_telegram(tmp_path, text, found):
    assert ("network_cnc_https_telegram" in https(sends(Sample(), text), tmp_path)) is found


@pytest.mark.parametrize("subject, found", [
    ("PW_u/DESKTOP", True), ("u/DESKTOP Recovered Accounts", True), ("MassLogger | u", True), ("Pc Name: u | Snake", True), ("PSWD | u", True),
    ("Photos of the Orion nebula and Neptune", False), ("Files Recovered from the backup", False), ("Report for March", False)])
def test_stolen_data_sent_by_mail(tmp_path, subject, found):
    mail = f"MIME-Version: 1.0\r\nFrom: a@b.example\r\nTo: c@d.example\r\nSubject: {subject}\r\n\r\ntext"
    assert ("network_cnc_smtps_exfil" in https(sends(Sample(), mail), tmp_path)) is found
