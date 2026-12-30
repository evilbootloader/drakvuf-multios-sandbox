"""What the network map leaves out is what the guest's own libraries reach, not
what a sample can make look like it: a name of its own with a `wpad` label or
below a probe's host, a Host header it wrote itself (2026-12-24: all of these
were left out, and the report said how many and not which).
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.plugin_base import (CapeConfigSection, PostprocessContext,  # noqa: E402
                                                         PostprocessingConfig)
from sandboxd.tests.test_cape_split import BASE, api, cape_analysis, rec  # noqa: E402
from sandboxd.tests.test_report_attribution import (BITS_CLASS, SERVICES, launched, report_of, sends as service_sends,  # noqa: E402
                                                    service_started)

C2, PEER = "198.51.100.20", "203.0.113.80"


def linux(plugin: str, uid: int, method: str, **extra) -> dict:
    return {"Plugin": plugin, "TimeStamp": f"{1000 + uid / 1000:.6f}", "PID": 100, "PPID": 1, "TID": 100, "UserId": 0,
            "ProcessName": "/home/u/s.elf", "Method": method, "EventUID": hex(uid), **extra}


LINUX = [{"Plugin": "inject", "TimeStamp": "1000.0", "Method": "ExecProc", "Status": "Success", "InjectedPid": 100},
         {"Plugin": "procmon", "PID": 100, "PPID": 1, "RunningProcess": "sh"},
         linux("procmon", 0x10, "do_execveat_common", CommandLine="s.elf", ImagePathName="/home/u/s.elf", FileName="/home/u/s.elf")]


def lookup(uid: int, name: str, answer: str = C2) -> dict:
    """libmon's getaddrinfo, the name as the hook list's `lpstr` prints it."""
    return linux("libmon", uid, "getaddrinfo", Event="api_called", ReturnValue="0x0", Library="/usr/lib/x86_64-linux-gnu/libc.so.6",
                 Arguments=[f'Node=0x1:"{name}"', 'Service=0x2:"443"', "Hints=0x0", f'Result=0x3:"{answer}"'])


def sends(uid: int, value: str, ip: str = C2, port: int = 80, proto: str = "TCP") -> dict:
    return linux("unixsocketmon", uid, "sock_sendmsg", Type="AF_INET", Protocol=proto, LocalIp="10.0.0.6", LocalPort=40100,
                 RemoteIp=ip, RemotePort=port, Size=len(value), Value=value)


def get(host: str, path: str = "/gate.php?id=42") -> str:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bot/1\r\n\r\n"


def nmap_of(job: Path, *records, os_=TargetOs.UBUNTU, **section) -> dict:
    (job / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in ([*LINUX, *records] if os_ is TargetOs.UBUNTU else records)))
    return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), os_),
                                  CapeConfigSection(capa=False, signatures=False, **section))["behavior"]["network_map"]


def names(nmap: dict) -> list:
    return [d["domain"] for d in nmap["dns_intents"]]


def urls(nmap: dict) -> list:
    return [r["url"] for r in nmap["http_requests"]]


# -- what the sample chose is listed -------------------------------------------------------------

@pytest.mark.parametrize("name", ["evil-c2.example", "wpad.evil-c2.example", "cdn.wpad.evil-c2.example", "wpad.com", "c2.local",
                                  "beacon.crl.microsoft.com", "x.connectivity-check.ubuntu.com", "data.4.3.2.1.in-addr.arpa"])
def test_a_name_the_sample_looked_up(tmp_path, name):
    nmap = nmap_of(tmp_path, lookup(0x20, name))
    assert names(nmap) == [name] and nmap["filtered"] == {}
    assert nmap["dns_answers"] == [{"domain": name, "answers": [C2]}]


def test_a_name_asked_of_the_samples_own_resolver(tmp_path):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in ("c2", "local")) + b"\0"
    query = struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    assert names(nmap_of(tmp_path, sends(0x20, query.hex(), port=53, proto="UDP"))) == ["c2.local"]
    # over TCP, two at once: each has its length before it
    two = b"".join(struct.pack("!H", len(q)) + q for q in (query, query.replace(b"\2c2", b"\2c3")))
    assert names(nmap_of(tmp_path, sends(0x20, two.hex(), port=53, proto="TCP"))) == ["c2.local", "c3.local"]


@pytest.mark.parametrize("host", ["evil-c2.example", "crl.microsoft.com", "crl.microsoft.com:80", "wpad.evil-c2.example", "localhost"])
def test_a_request_is_not_judged_by_the_host_header_the_sample_wrote(tmp_path, host):
    nmap = nmap_of(tmp_path, sends(0x20, get(host)))
    assert urls(nmap) == [f"http://{host}/gate.php?id=42"]
    assert [e["ip"] for e in nmap["endpoint_map"]] == [C2]


def test_nor_when_the_name_it_wrote_leads_elsewhere(tmp_path):
    """The program looks the real host up first, and sends the bytes to its own."""
    nmap = nmap_of(tmp_path, lookup(0x20, "crl.microsoft.com", PEER), sends(0x21, get("crl.microsoft.com")))
    assert urls(nmap) == ["http://crl.microsoft.com/gate.php?id=42"]
    assert nmap["filtered_names"] == {"dns": ["crl.microsoft.com"]}


@pytest.mark.parametrize("what", ["wininet", "url", "lookup"])
def test_a_server_name_given_to_windows(tmp_path, what):
    host = "wpad.evil-c2.example"
    records = {
        "wininet": (api(0x10, 100, "InternetOpenW", "0xcc0004", lpszAgent='0x1:"bot"', dwAccessType="0x0"),
                    api(0x11, 100, "InternetConnectW", "0xcc0008", hInternet="0xcc0004", lpszServerName=f'0x2:"{host}"',
                        nServerPort="0x50", dwService="0x3"),
                    api(0x12, 100, "HttpOpenRequestW", "0xcc000c", hConnect="0xcc0008", lpszVerb='0x3:"GET"',
                        lpszObjectName='0x4:"/a"', dwFlags="0x0"),
                    api(0x13, 100, "HttpSendRequestW", "0x1", hRequest="0xcc000c", lpszHeaders="0x0", dwHeadersLength="0x0")),
        "url": (api(0x10, 100, "URLDownloadToFileW", pCaller="0x0", szURL=f'0x1:"http://{host}/a"', szFileName='0x2:"C:\\\\a"'),),
        "lookup": (rec("socketmon", 0x10, 100, method="DnsQuery_W", DnsName=host),)}[what]
    nmap = nmap_of(tmp_path, *BASE, *records, os_=TargetOs.WINDOWS)
    assert host in names(nmap) + [r["host"] for r in nmap["http_requests"]]


@pytest.mark.parametrize("name", ("http://crl.microsoft.com/x", "/r?u=http://crl.microsoft.com/", "https://www.example.org/"))
@pytest.mark.parametrize("library", ("wininet", "winhttp"))
def test_a_request_goes_to_the_server_connected_to_whatever_the_object_is_called(tmp_path, library, name):
    """The URL in the object name was taken for the request's: a harmless server, or the certificate check's, which was left out."""
    records = {
        "wininet": (api(0x11, 100, "InternetConnectW", "0xcc0008", hInternet="0xcc0004", lpszServerName='0x2:"c2.example"',
                        nServerPort="0x1bb", dwService="0x3"),
                    api(0x12, 100, "HttpOpenRequestW", "0xcc000c", hConnect="0xcc0008", lpszVerb='0x3:"GET"',
                        lpszObjectName=f'0x4:"{name}"', dwFlags="0x800000"),
                    api(0x13, 100, "HttpSendRequestW", "0x1", hRequest="0xcc000c", lpszHeaders="0x0", dwHeadersLength="0x0")),
        "winhttp": (api(0x11, 100, "WinHttpConnect", "0xcc0008", hSession="0xcc0004", pswzServerName='0x2:"c2.example"',
                        nServerPort="0x1bb"),
                    api(0x12, 100, "WinHttpOpenRequest", "0xcc000c", hConnect="0xcc0008", pwszVerb='0x3:"GET"',
                        pwszObjectName=f'0x4:"{name}"', dwFlags="0x800000"),
                    api(0x13, 100, "WinHttpSendRequest", "0x1", hRequest="0xcc000c", lpszHeaders="0x0", dwHeadersLength="0x0"))}[library]
    nmap = nmap_of(tmp_path, *BASE, *records, os_=TargetOs.WINDOWS)
    assert [(r["host"], r["url"]) for r in nmap["http_requests"]] == [("c2.example", "https://c2.example/" + name.lstrip("/"))]
    assert "requests" not in nmap["filtered_names"]


def test_the_cloud_metadata_address_is_an_endpoint(tmp_path):
    """Link-local, but it hands out a cloud machine's credentials and no library of the guest asks it."""
    nmap = nmap_of(tmp_path, *(linux("unixsocketmon", 0x20 + i, "connect", Type="AF_INET", Protocol="TCP", RemoteIp=ip, RemotePort=80)
                               for i, ip in enumerate(("169.254.169.254", "169.254.255.255", "224.0.0.251"))))
    assert [e["ip_port"] for e in nmap["endpoint_map"]] == ["169.254.169.254:80"]
    assert nmap["filtered_names"] == {"endpoints": ["169.254.255.255", "224.0.0.251"]}


# -- what a benign program's libraries reach is still left out, and named --------------------------

OWN = ("wpad", "localhost", "ctldl.windowsupdate.com", "crl.microsoft.com", "connectivity-check.ubuntu.com", "www.msftconnecttest.com",
       "4.3.2.1.in-addr.arpa", ".".join("8b0d0100" * 4) + ".ip6.arpa")


def test_the_guests_own_lookups(tmp_path):
    nmap = nmap_of(tmp_path, *(lookup(0x20 + i, n) for i, n in enumerate(OWN)))
    assert names(nmap) == [] and nmap["dns_answers"] == []
    assert nmap["filtered"] == {"dns": len(OWN)} and nmap["filtered_names"] == {"dns": list(OWN)}


def test_a_request_that_goes_where_its_host_leads(tmp_path):
    """Ubuntu's connectivity probe, from inside a process that loaded the library for it."""
    host = "connectivity-check.ubuntu.com"
    nmap = nmap_of(tmp_path, lookup(0x20, host, PEER), sends(0x21, get(host, "/"), PEER),
                   sends(0x22, get("localhost:8080", "/health"), "127.0.0.1", 8080))
    assert urls(nmap) == [] and nmap["http_host_map"] == []
    assert nmap["filtered_names"] == {"dns": [host], "requests": [f"http://{host}/", "http://localhost:8080/health"]}


def test_a_certificate_check_is_one_request_of_the_librarys(tmp_path):
    """CryptoAPI's WinHTTP call inside the program that verifies a signature, and the bytes of the same request."""
    url = "http://crl.microsoft.com/pki/crl/products/x.crl"
    nmap = nmap_of(
        tmp_path, *BASE,
        api(0x10, 100, "WinHttpOpen", "0xcc0004", pszAgentW='0x1:"Microsoft-CryptoAPI/10.0"', dwAccessType="0x0"),
        api(0x11, 100, "WinHttpConnect", "0xcc0008", hSession="0xcc0004", pswzServerName='0x2:"crl.microsoft.com"', nServerPort="0x50"),
        api(0x12, 100, "WinHttpOpenRequest", "0xcc000c", hConnect="0xcc0008", pwszVerb='0x3:"GET"',
            pwszObjectName='0x4:"/pki/crl/products/x.crl"', dwFlags="0x0"),
        api(0x13, 100, "WinHttpSendRequest", "0x1", hRequest="0xcc000c", lpszHeaders="0x0", dwHeadersLength="0x0"),
        rec("socketmon", 0x14, 100, method="AfdSend", Protocol="TCPv4", RemoteIp=PEER, RemotePort=80, LocalIp="10.0.0.5",
            LocalPort=49200, Size=90, Value=get("crl.microsoft.com", "/pki/crl/products/x.crl")), os_=TargetOs.WINDOWS)
    assert urls(nmap) == [] and nmap["filtered_names"]["requests"] == [url]


def test_a_configured_domain_covers_what_is_below_it(tmp_path):
    nmap = nmap_of(tmp_path, lookup(0x20, "wpad.lab.example"), lookup(0x21, "wpad"), network_exclude_domains=["lab.example"])
    assert names(nmap) == ["wpad"] and nmap["filtered_names"] == {"dns": ["wpad.lab.example"]}


def test_the_names_are_limited_and_the_rest_counted(tmp_path):
    """The sample chooses the paths, and so how many there are and how long."""
    nmap = nmap_of(tmp_path, lookup(0x20, "crl.microsoft.com", PEER),
                   *(sends(0x30 + i, get("crl.microsoft.com", f"/{i}" + "a" * 500), PEER) for i in range(230)))
    assert nmap["filtered"]["requests"] == 230 and nmap["filtered_unnamed"] == {"requests": 30}
    assert len(nmap["filtered_names"]["requests"]) == 200 and max(map(len, nmap["filtered_names"]["requests"])) == 300


# -- the guest's services, which have a rule of their own ------------------------------------------

def services(job: Path, port: int, *what) -> list:
    return [(e["service"], e["dst"], e["dport"]) for e in report_of(job, *launched(
        *SERVICES, rec("regmon", 0x30, 130, method="NtOpenKeyEx", Key=BITS_CLASS), service_started(0x31, 730, "BITS"),
        *service_sends(0x32, 730, C2, port, *what)))["network"].get("services", [])]


@pytest.mark.parametrize("port", [80, 53])
def test_a_download_by_bits_is_listed_whatever_its_port(tmp_path, port):
    assert services(tmp_path, port, C2, "Microsoft BITS/7.8", "/a.bin") == [("BITS", C2, port)]
