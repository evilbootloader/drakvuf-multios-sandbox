"""Whose a name on the wire is goes by who was seen to ask for it, never by the
address it leads to: that one the owner of the name chooses, and could choose
one that Windows talks to all day. What nobody was seen to ask for is listed,
and marked as nobody's.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import modules  # noqa: E402
from sandboxd.tests.test_pcap_limits import GUEST, answer, qname, query, tcp, udp, write  # noqa: E402

RESOLVER, THEIRS = "192.0.2.53", "203.0.113.50"       # a server that a process outside the sample talks to
SVCHOST = "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe"
SAMPLE, OTHER = 100, 900


def record(plugin: str, pid: int, name: str, **extra) -> dict:
    return {"Plugin": plugin, "PID": pid, "ProcessName": name, "TimeStamp": "1.0", **extra}


def connection(pid: int, name: str = SVCHOST, ip: str = THEIRS, plugin: str = "socketmon", port: int = 443, **extra) -> dict:
    return record(plugin, pid, name, Protocol="TCPv4", LocalIp=GUEST, LocalPort=1000, RemoteIp=ip, RemotePort=port, **extra)


def lookup(pid: int, name: str) -> dict:
    return record("socketmon", pid, SVCHOST, Method="DnsQueryEx", DnsName=name)


def asked_over_a_socket(pid: int, name: str, program: str) -> dict:
    question = struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)
    return record("unixsocketmon", pid, program, Protocol="UDP", Type="AF_INET", LocalIp=GUEST, LocalPort=5000, RemoteIp=RESOLVER,
                  RemotePort=53, Value=question.hex())


def network(tmp_path: Path, frames: list, records: list, os_=TargetOs.WINDOWS, behavior: dict | None = None) -> dict:
    (tmp_path / "aux").mkdir()
    for plugin in {r["Plugin"] for r in records}:
        (tmp_path / "aux" / f"{plugin}.log").write_text("".join(json.dumps(r) + "\n" for r in records if r["Plugin"] == plugin))
    module = modules.Network.__new__(modules.Network)
    module.aux_path, module.pcap_path, module.platform = tmp_path / "aux", str(write(tmp_path / "c.pcap", *frames)), os_
    module.results = {"behavior": behavior or {}}
    module.options = SimpleNamespace(scope="sample", sample_pids={SAMPLE})
    return module.run()


def names(net: dict) -> list:
    """(name, the process, whether it is marked as nobody's), of `dns`; `domains` has to say the same."""
    out = [(d["request"], d.get("process_id"), d.get("unattributed", False)) for d in net["dns"]]
    assert {(n, nobody) for n, _, nobody in out} == {(d["domain"], d.get("unattributed", False)) for d in net["domains"]}
    return out


def test_a_name_that_leads_to_an_address_of_the_guests_own_is_listed_as_nobodys(tmp_path):
    """The sample asks over a socket of its own, which Windows' instrumentation does not read."""
    net = network(tmp_path, [query("data1.c2.example"), answer("data1.c2.example", THEIRS), tcp(THEIRS, 443)], [connection(OTHER)])
    assert names(net) == [("data1.c2.example", None, True)]
    # the connection to the address is still that process's
    assert net["tcp"] == [] and net["background"] == {"hosts": 1, "tcp": 1}


def test_a_name_only_others_asked_for_is_still_not_the_samples(tmp_path):
    frames = [query("update.example"), answer("update.example", THEIRS), query("c2.example", 8), answer("c2.example", "198.51.100.9", ident=8)]
    net = network(tmp_path, frames, [connection(OTHER), lookup(OTHER, "Update.example."), lookup(SAMPLE, "c2.example")])
    assert names(net) == [("c2.example", SAMPLE, False)]
    assert (net["background"]["dns"], net["background"]["domains"]) == (1, 1)


def test_both_questions_of_a_name_are_the_ones_of_who_asked(tmp_path):
    """An A and an AAAA; and the name as the program wrote it, with the root's dot."""
    aaaa = struct.pack("!6H", 9, 0x100, 1, 0, 0, 0) + qname("c2.example") + struct.pack("!HH", 28, 1)
    net = network(tmp_path, [query("c2.example"), udp(GUEST, 5000, RESOLVER, 53, aaaa)], [lookup(SAMPLE, "C2.example.")])
    assert names(net) == [("c2.example", SAMPLE, False)] * 2 and [d["type"] for d in net["dns"]] == ["A", "AAAA"]


@pytest.mark.parametrize("program, listed", [("/usr/lib/systemd/systemd-timesyncd", False), ("/usr/lib/systemd/systemd-resolved", True)])
def test_on_linux_a_question_over_its_own_socket_is_that_processs(tmp_path, program, listed):
    """But for a resolver's: it asks for all the others, and can have asked for the sample."""
    net = network(tmp_path, [query("ntp.example"), answer("ntp.example", THEIRS)], [
        asked_over_a_socket(OTHER, "ntp.example", program), connection(OTHER, program, plugin="unixsocketmon", port=123)], TargetOs.UBUNTU)
    assert names(net) == ([("ntp.example", None, True)] if listed else [])


def test_what_the_sample_asked_for_too_is_its_own(tmp_path):
    asked = {"network_map": {"dns_intents": [{"domain": "ntp.example", "intents": [{"process": {"process_id": SAMPLE}}]}]}}
    net = network(tmp_path, [query("ntp.example")], [asked_over_a_socket(OTHER, "ntp.example", "/usr/bin/ntpd")], TargetOs.UBUNTU, asked)
    assert names(net) == [("ntp.example", SAMPLE, False)]
