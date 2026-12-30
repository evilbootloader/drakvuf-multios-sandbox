"""A request is left out as Windows' own by the host it went to, never by a text in it that the sample chose."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.test_pcap_limits import C2, answer, query, tcp
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

OURS = {"network_http", "network_http_post", "network_cnc_http"}
MICROSOFT = "192.0.2.80"


def asked(name, address):
    return [query(name), answer(name, address)]


def http(host, path="/", method="GET", dst=C2, more="User-Agent: x\r\n"):
    return tcp(dst, 80, 0x18, f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{more}\r\n".encode())


def ran():
    return Sample().file("C:\\Users\\u\\Desktop\\a.txt")


def found(tmp_path, *frames):
    return OURS & set(ran().matched(tmp_path, *frames))


@pytest.mark.parametrize("host, path", [
    ("c2.example", "/gate?x=.microsoft.com/"), ("c2.example", "/http://go.microsoft.com/"), ("go.microsoft.com.c2.example", "/"),
    ("notmicrosoft.com", "/"), ("go.microsoft.com", "/gate")])
def test_a_server_of_the_samples_is_not_microsofts(tmp_path, host, path):
    """The last one only says so: the name was never asked for."""
    assert found(tmp_path, *asked("c2.example", C2), http(host, path, "POST", more="")) == OURS


def test_nor_when_the_name_it_says_leads_elsewhere(tmp_path):
    assert found(tmp_path, *asked("go.microsoft.com", MICROSOFT), http("go.microsoft.com", "/gate", "POST", more="")) == OURS


@pytest.mark.parametrize("host, path", [("go.microsoft.com", "/fwlink"), ("ctldl.windowsupdate.com", "/a.cab"), ("www.microsoft.com", "/pki/a.crl")])
def test_what_went_to_microsoft_is_left_out(tmp_path, host, path):
    assert found(tmp_path, *asked(host, MICROSOFT), http(host, path, dst=MICROSOFT, more="")) == set()


def test_a_request_without_headers_in_the_report_is_not_one_without_a_user_agent(tmp_path):
    """No capture: the call says what was asked for, and nothing says what was sent with it."""
    trace = Sample().call("InternetOpenUrlW", ret=0xCC000C, hInternet=0xCC0004, lpszUrl="http://www.example.com/")
    assert OURS & set(trace.matched(tmp_path)) == {"network_http"}


def test_only_the_request_that_is_odd_is_named_so(tmp_path):
    signature = ran().matched(tmp_path, *asked("a.example", C2), http("a.example", "/odd", more=""), http("a.example", "/plain", more="user-agent: x\r\n"))
    assert [d["suspicious_request"] for d in signature["network_cnc_http"]["data"] if "suspicious_request" in d] == ["http://a.example/odd"]
