"""A call on a handle belongs to the connection, the socket or the page that the handle is of, whatever is opened or asked for in between."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")


def connects(trace, handle, host, port=80):
    return trace.call("InternetConnectW", ret=handle, hInternet=0xCC0004, lpszServerName=host, nServerPort=port)


def asks(trace, connection, path, handle=0xCC0100, flags=0):
    return trace.call("HttpOpenRequestW", ret=handle, hConnect=connection, lpszVerb="GET", lpszObjectName=path, dwFlags=flags)


def evidence(trace, tmp_path, name):
    found = trace.matched(tmp_path).get(name)
    return found and [d for d in found["data"] if "type" not in d]


# -- requests


def test_a_connection_in_between_hides_no_request(tmp_path):
    trace = connects(connects(Sample(), 0xCC0008, "c2.example"), 0xCC000C, "www.example.com")
    asks(asks(trace, 0xCC0008, "/gate"), 0xCC0008, "/second")
    assert evidence(trace, tmp_path, "http_request") == [{"url": "c2.example:80/gate"}, {"url": "c2.example:80/second"}]


def drops(trace, *hosts, path="/a.exe"):
    for i, host in enumerate(hosts):
        asks(connects(trace, 0xCC0200 + 4 * i, host), 0xCC0200 + 4 * i, path)
    return trace


def test_one_file_asked_of_several_servers(tmp_path):
    assert evidence(drops(Sample(), "a.example", "b.test", "www.c.example"), tmp_path, "internet_dropper") == [
        {"File": "/a.exe was requested from hosts: a.example, b.test, www.c.example"}]


@pytest.mark.parametrize("hosts", [("a.example",) * 3, ("mirror1.vendor.example", "mirror2.vendor.example"), ("dl1.vendor.co.uk", "dl2.vendor.co.uk"),
                                   ("dl.hp.com", "ftp.hp.com")])
def test_the_mirrors_of_one_vendor_are_no_dropper(tmp_path, hosts):
    assert evidence(drops(Sample(), *hosts), tmp_path, "internet_dropper") is None


# -- sockets


def listens(trace, *steps):
    for step in steps:
        if step == "listen":
            trace.call("listen", s=0x1A4, backlog=1)
        else:
            trace.call("bind", s=0x1A4, resolved={"name": [f"ip={step[0]}", f"port={step[1]}"]})
    return trace


def said(trace, tmp_path):
    return trace.matched(tmp_path).get("network_bind", {}).get("description")


def test_the_address_is_the_one_that_was_listening(tmp_path):
    trace = listens(Sample(), ("0.0.0.0", 4444), "listen", ("127.0.0.1", 80))
    assert said(trace, tmp_path) == "Starts servers listening on 0.0.0.0:4444"
    listens(trace.process(300, "C:\\Users\\u\\Desktop\\b.exe"), ("0.0.0.0", 5555), "listen")
    assert said(trace, tmp_path) == "Starts servers listening on 0.0.0.0:4444, 0.0.0.0:5555"


def test_a_program_that_talks_to_itself_is_no_server(tmp_path):
    """curl's pair of sockets, in the recordings of w-curl4."""
    assert said(listens(Sample(), ("127.0.0.1", 0), "listen"), tmp_path) is None
    assert said(listens(Sample(), ("127.0.0.1", 8080), "listen"), tmp_path) == "Starts servers listening on 127.0.0.1:8080"


# -- pages

PAGE = "<html><title>Secure Login</title>"


def reads(trace, handle, text=PAGE):
    return trace.call("InternetReadFile", ret=1, hFile=handle, lpBuffer=text, dwNumberOfBytesToRead=len(text))


def cracks(trace, url):
    return trace.call("InternetCrackUrlW", ret=1, lpszUrl=url)


def test_a_page_is_that_of_its_handle(tmp_path):
    trace = Sample().call("InternetOpenUrlW", ret=0xCC0300, hInternet=0xCC0004, lpszUrl="http://phish.example/")
    reads(cracks(trace, "https://www.example.com/"), 0xCC0300)
    assert evidence(trace, tmp_path, "secure_login_phishing") == [{"url": "http://phish.example/"}]


def test_an_encrypted_one_is_none_whatever_else_was_parsed(tmp_path):
    trace = asks(connects(Sample(), 0xCC0008, "bank.example", 443), 0xCC0008, "/login", flags=0x800000)
    assert evidence(reads(cracks(trace, "http://www.example.com/"), 0xCC0100), tmp_path, "secure_login_phishing") is None


def test_a_handle_nobody_saw_opened_goes_by_the_addresses_of_its_process(tmp_path):
    trace = cracks(cracks(Sample(), "http://phish.example/"), "https://www.example.com/")
    assert evidence(reads(trace, 0xCC0300), tmp_path, "secure_login_phishing") == [{"url": "http://phish.example/"}]
    assert evidence(reads(cracks(Sample(), "https://www.example.com/"), 0xCC0300), tmp_path, "secure_login_phishing") is None
