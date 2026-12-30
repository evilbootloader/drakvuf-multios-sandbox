"""What the network signatures count: every send of a merged record, the ones before the call they belong to, and all to one host."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace, fresh_loader, matched, needs_tree  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux_rules import ask, dns_query, entries, run

pytestmark = needs_tree
NR.update({"sendfile64": 40})
METADATA, UPLOAD, WORM = "linux_cloud_metadata_access", "linux_large_upload", "linux_self_propagation"
TUNNEL, FLOOD, HOST = "linux_dns_tunneling", "linux_network_flood", "45.1.2.3"


def sends(t, size=0x4000, times=1, port=80, protocol="TCP", ip=HOST, value="00", method="sock_sendmsg", family="AF_INET"):
    for _ in range(times):
        t.socketmon(method, Type=family, Protocol=protocol, LocalIp="172.16.1.2", LocalPort=40000, RemoteIp=ip, RemotePort=port,
                    Size=size, Value=value)


# --- a cloud's metadata service ----------------------------------------------------------------------------------------------

REQUEST = b"GET /computeMetadata/v1/ HTTP/1.1\r\nHost: metadata.google.internal\r\n\r\n"


@pytest.mark.parametrize("steps", (
    lambda t: ask(t, "127.0.0.53", "metadata.google.internal"), lambda t: ask(t, "127.0.0.53", "Metadata.Google.Internal"),
    lambda t: sends(t, len(REQUEST), value=REQUEST.hex()),
    lambda t: sends(t, method="connect", ip="::ffff:169.254.169.254", family="AF_INET6"),
    lambda t: sends(t, method="connect", ip="169.254.169.254")), ids=("dns", "dns-other-case", "http-host", "mapped-address", "address"))
def test_the_metadata_service_by_its_name_or_by_either_form_of_its_address(tmp_path, fresh_loader, steps):  # noqa: F811
    t = Trace()
    steps(t)
    assert METADATA in run(t, tmp_path)


def test_control_other_names(tmp_path, fresh_loader):  # noqa: F811
    t = Trace()
    for name in ("google.internal.example.org", "metadata.google.internal.example.org", "metadata.example.org", "storage.googleapis.com"):
        ask(t, "127.0.0.53", name)
    sends(t, method="connect", ip="::ffff:93.184.216.34", family="AF_INET6")
    assert METADATA not in run(t, tmp_path)


# --- how much was sent --------------------------------------------------------------------------------------------------------

def test_an_upload_whose_sends_the_report_has_as_one(tmp_path, fresh_loader):  # noqa: F811
    t = Trace()
    sends(t, 0x4000, 80)
    assert entries(run(t, tmp_path / "a")[UPLOAD]) == [{"remote": HOST, "bytes": 80 * 0x4000}]
    t = Trace()
    sends(t, 0x4000, 60)
    assert UPLOAD not in run(t, tmp_path / "b")


def test_a_tunnel_that_asks_the_same_again(tmp_path, fresh_loader):  # noqa: F811
    t = Trace()
    data = dns_query("poll.c2.example.org", 16)
    sends(t, len(data), 25, 53, "UDP", "9.9.9.9", data.hex())
    assert TUNNEL in run(t, tmp_path)


def sent_itself(source="/proc/self/exe", chunks=1, size=0x8000, own=0x8000):
    """A sendfile of its own file: the engine has the sends when they are made and the call when it returns."""
    t = Trace()
    t.open(source, ret="0x3")
    sends(t, size, chunks, 23, value="")
    t.syscall("sendfile64", out_fd="0x4", in_fd="0x3", offset="0x0", count=hex(own), ret=hex(own))
    return t


def test_a_worm_that_sends_itself_with_one_call(tmp_path, fresh_loader):  # noqa: F811
    assert entries(run(sent_itself(), tmp_path / "a")[WORM])[0]["sent"] == 0x8000
    assert entries(run(sent_itself(chunks=8, size=0x1000), tmp_path / "b")[WORM])[0]["sent"] == 0x8000
    assert WORM not in run(sent_itself("/home/u/notes.txt"), tmp_path / "c")
    assert WORM not in run(sent_itself(size=0x100), tmp_path / "d")


# --- a flood -----------------------------------------------------------------------------------------------------------------

def flood(t, times, ports, protocol="UDP", ip=HOST):
    for n in range(times):
        sends(t, 512, port=ports[n % len(ports)], protocol=protocol, ip=ip, value=f"{n:08x}")


@pytest.mark.parametrize("times, ports", ((600, range(1024, 1624)), (600, (7, 9, 19))), ids=("a-port-each", "three-ports"))
def test_a_flood_of_one_host_over_many_ports(tmp_path, fresh_loader, times, ports):  # noqa: F811
    t = Trace()
    flood(t, times, ports)
    found = entries(run(t, tmp_path)[FLOOD])
    assert found == [{"target": HOST, "ports": len(ports), "protocol": "UDP", "sends": times}]


@pytest.mark.parametrize("port", (53, 443))
def test_a_flood_of_a_port_with_much_ordinary_traffic(tmp_path, fresh_loader, port):  # noqa: F811
    t = Trace()
    sends(t, 512, 12000, port, "UDP")
    assert entries(run(t, tmp_path)[FLOOD])[0]["target"] == f"{HOST}:{port}"


def test_one_port_is_said_once(tmp_path, fresh_loader):  # noqa: F811
    t = Trace()
    sends(t, 512, 600, 80, "UDP")
    sends(t, 512, 5, 81, "UDP")
    assert entries(run(t, tmp_path)[FLOOD]) == [{"target": HOST + ":80", "protocol": "UDP", "sends": 600}]


def test_control_ordinary_traffic(tmp_path, fresh_loader):  # noqa: F811
    """A browser with a server, a resolver that is asked for every name, some hosts asked a few times each, the same bytes to port 443 of
    one host and to port 80 of it."""
    t = Trace()
    sends(t, 1200, 3000, 443, "UDP")
    sends(t, 1200, 300, 80, "UDP")
    sends(t, 60, 2000, 53, "UDP", "9.9.9.9")
    for n in range(60):
        flood(t, 9, (6881, 6882, 6883), ip=f"45.1.3.{n}")
    assert FLOOD not in run(t, tmp_path)
