"""`network-setup.sh` and the rules of a job, followed packet by packet (fake_iptables.py).

The promise is that a clone never runs without its isolation chains. A clone can run while the script does: an operator's
re-run beside a job, or a daemon that starts after one that died and left its clones behind.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sandboxd import egress
from sandboxd.egress import EgressMode, Exit
from sandboxd.proc import Completed
from sandboxd.tests import fake_iptables as fw

ROOT = Path(__file__).resolve().parents[2]
SIMULATED = Exit(name="sim-local", mode=EgressMode.SIMULATED)


class Host:
    """Dom0's firewall, and the script run on it as Dom0 does (dash)."""

    def __init__(self, tmp_path: Path, uplink: str = "192.168.1.5/24"):
        self.bin = tmp_path / "bin"
        if not fw.install(self.bin, uplink):
            pytest.skip("no file in the temporary directory can be run here (noexec): set TMPDIR")
        script = (ROOT / "automation" / "network-setup.sh").read_text()
        self.script = tmp_path / "network-setup.sh"
        # The one thing the script writes that is not a command on PATH
        self.script.write_text(script.replace("/proc/sys/net/ipv4/ip_forward", str(tmp_path / "ip_forward")))
        shutil.copy(ROOT / "automation" / "platform.env", tmp_path)

    @property
    def rules(self) -> dict:
        return json.loads((self.bin / "rules.json").read_text())

    def run(self, fail: str | None = None) -> subprocess.CompletedProcess:
        (self.bin / "log").unlink(missing_ok=True)
        env = {"PATH": f"{self.bin}:/usr/bin:/bin"} | ({"FAKE_FAIL": fail} if fail else {})
        return subprocess.run([shutil.which("dash") or "/bin/sh", str(self.script), "3"], env=env, capture_output=True,
                              text=True, timeout=120)

    def steps(self) -> list[dict]:
        return [json.loads(line) for line in (self.bin / "log").read_text().splitlines()]

    def change(self, *commands: list[str]) -> None:
        rules = self.rules
        for argv in commands:
            fw.command(rules, argv)
        (self.bin / "rules.json").write_text(json.dumps(rules))


@pytest.fixture(scope="module")
def provisioned(tmp_path_factory) -> str:
    """What one run leaves on a host that had nothing."""
    host = Host(tmp_path_factory.mktemp("first"))
    done = host.run()
    assert done.returncode == 0, done.stderr
    return (host.bin / "rules.json").read_text()


@pytest.fixture
def host(tmp_path, provisioned):
    host = Host(tmp_path)
    (host.bin / "rules.json").write_text(provisioned)
    return host


def test_the_script_closes_every_way(host):
    assert "clone to Dom0" in fw.open_ways(fw.new()), "the stand-in has nothing to close"
    assert fw.open_ways(host.rules) == []


def test_a_second_run_opens_nothing_at_any_moment_and_cuts_no_job(host):
    host.change(*[argv for argv in egress.argv_apply(1, SIMULATED) if argv[0] == "iptables"])
    before = host.rules
    assert host.run().returncode == 0
    steps = host.steps()
    assert [s for s in steps if s["open"]] == []
    assert [s for s in steps if s["job"] != "ACCEPT"] == [], "the running job lost its responder"
    assert host.rules == before, "a run on what a run left changes nothing"


@pytest.mark.parametrize("fail", ["DRAKVUF_INPUT ! -i xenbr1.+ -p tcp --dport 38926", "DRAKVUF_INPUT6"])
def test_a_run_that_fails_leaves_the_clones_with_nothing(host, fail):
    host.change(*[argv for argv in egress.argv_apply(1, SIMULATED) if argv[0] == "iptables"])
    done = host.run(fail=fail)
    assert done.returncode != 0
    assert host.steps()[-1]["job"] == "DROP", "the network of a run that failed is not one to analyse on"
    assert [s for s in host.steps() if s["open"]] == []
    # and the next run that succeeds puts it right
    assert host.run().returncode == 0
    assert host.steps()[-1] == host.steps()[-1] | {"open": [], "job": "ACCEPT"}


def test_a_direct_job_reaches_the_internet_and_nothing_nearer(tmp_path):
    """On a host whose uplink has a public address: its neighbours there are no more the Internet than a LAN is."""
    host = Host(tmp_path, uplink="203.0.113.5/24")
    assert host.run().returncode == 0
    host.change(*[argv for argv in egress.argv_apply(1, Exit(name="direct", mode=EgressMode.DIRECT, interface="xenbr0"))
                  if argv[0] == "iptables"])

    def said(address: str) -> str:
        return fw.verdict(host.rules, "FORWARD", {"i": "xenbr1.1", "o": "xenbr0", "p": "tcp", "dport": 443, "d": address})

    assert [a for a in ("1.1.1.1", "8.8.8.8", "203.0.114.1", "100.63.255.255", "100.128.0.1", "198.20.0.1") if said(a) != "ACCEPT"] == []
    assert [a for a in ("10.1.2.3", "172.31.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.254", "192.0.0.1",
                        "198.18.0.1", "198.19.255.1", "240.0.0.1", "203.0.113.1") if said(a) != "DROP"] == []


@pytest.mark.parametrize("exit_", [SIMULATED, Exit(name="tor-default", mode=EgressMode.TOR)], ids=lambda e: e.name)
def test_an_open_connection_has_a_limit_too(provisioned, exit_):
    """In the two modes that end in a process on Dom0. Through the whole of INPUT: a limit in the job's chain says nothing
    when an open connection is let in before that chain is asked, and it was."""
    rules = json.loads(provisioned)
    for argv in egress.argv_apply(1, exit_):
        fw.command(rules, argv)
    port = egress.LISTENER_PORT.get(exit_.mode) or egress.tor_ports(1)[0]

    def said(vlan=1, dport=port, **more) -> str:
        return fw.verdict(rules, "INPUT", {"i": f"xenbr1.{vlan}", "p": "tcp", "dport": dport, "d": f"172.16.{vlan}.1"} | more)

    for state in ("NEW", "ESTABLISHED"):
        assert said(state=state) == "ACCEPT"
        assert said(state=state, over="bytes") == "DROP", state
    assert said(over="new") == said(over="parallel") == "DROP"
    assert said(dport=22) == "DROP"
    # What Dom0 opened itself is answered, on this VLAN and on one with no such mode
    assert said(dport=40000, state="ESTABLISHED") == said(vlan=2, dport=40000, state="ESTABLISHED") == "ACCEPT"
    assert said(vlan=2) == "DROP"


class OnHost:
    """A runner whose iptables is the firewall of `host`; whatever else it is asked to run works."""

    def __init__(self, rules: dict):
        self.rules = rules

    def run(self, argv, **_kw) -> Completed:
        try:
            if argv[0] in self.rules:
                fw.command(self.rules, argv)
            return Completed(argv=tuple(argv), returncode=0, stdout="", stderr="", duration=0.0)
        except fw.Refused as exc:
            return Completed(argv=tuple(argv), returncode=1, stdout="", stderr=str(exc), duration=0.0)


@pytest.fixture(params=["0", "1"])
def ipv6_off(request, monkeypatch, tmp_path):
    (tmp_path / "disable_ipv6").write_text(request.param + "\n")
    monkeypatch.setattr(egress, "_IPV6_OFF", str(tmp_path / "disable_ipv6"))
    return request.param == "1"


def test_what_the_script_installs_is_what_is_asked_for(provisioned, ipv6_off):
    assert egress.isolation_missing(OnHost(json.loads(provisioned))) is None


@pytest.mark.parametrize("family, table, chain", [
    ("iptables", "filter", None), ("iptables", "filter", "FORWARD"), ("iptables", "filter", "INPUT"),
    ("iptables", "filter", "DRAKVUF_INPUT"), ("iptables", "filter", "DRAKVUF_ISOLATION"), ("iptables", "nat", None),
    ("iptables", "raw", None), ("ip6tables", "filter", None)])
def test_a_firewall_that_was_flushed_is_noticed(provisioned, ipv6_off, family, table, chain):
    """`iptables -F` with and without a chain: the chains stay, and stay empty."""
    rules = json.loads(provisioned)
    for name in [chain] if chain else rules[family][table]:
        fw.command(rules, [family, "-t", table, "-F", name])
    said = egress.isolation_missing(OnHost(rules))
    if family == "ip6tables" and ipv6_off:
        assert said is None, "there is no IPv6 to filter on this host"
    else:
        assert said and family in said and "sandboxd" in said


def test_a_first_run_that_fails_closes_what_was_never_there(tmp_path):
    """Something flushed the firewall under a clone that still runs, and then the script fails."""
    host = Host(tmp_path)
    assert host.run(fail="iptables-restore").returncode != 0
    left = fw.open_ways(host.rules)
    assert not {"clone to Dom0", "clone to LAN", "clone to clone"} & set(left), left
