"""A tor's ports are closed to the LAN before it opens them, whoever starts it (automation/tor-ports.sh).

The rules were network-setup.sh's alone, which only sandboxd runs: `make sandboxd` starts VLAN 1's tor to see that it starts,
and until the daemon had run once, that was an open proxy for the LAN.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from sandboxd import config, egress
from sandboxd.egress import EgressMode, Exit
from sandboxd.tests import fake_iptables as fw
from sandboxd.tests.test_network_setup import Host

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "automation" / "tor-ports.sh"
TOR = Exit(name="tor-default", mode=EgressMode.TOR)
PORTS = [("tcp", config.TOR_TRANS_BASE + vlan) for vlan in (1, 2, 254)] + [("udp", config.TOR_DNS_BASE + vlan) for vlan in (1, 2, 254)]


class Dom0(Host):
    def close(self, fail: str | None = None) -> subprocess.CompletedProcess:
        """The script as the unit and the Makefile run it: by sh, with nothing beside it."""
        env = {"PATH": f"{self.bin}:/usr/bin:/bin"} | ({"FAKE_FAIL": fail} if fail else {})
        return subprocess.run([shutil.which("dash") or "/bin/sh", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)

    def meets(self, interface: str) -> set[str]:
        rules = self.rules if (self.bin / "rules.json").exists() else fw.new()
        return {fw.verdict(rules, "INPUT", {"i": interface, "p": p, "dport": port, "d": "192.168.1.5"}) for p, port in PORTS}


def test_a_host_on_which_sandboxd_never_ran_has_them_closed(tmp_path):
    host = Dom0(tmp_path)
    assert host.meets(fw.UPLINK) == {"ACCEPT"}, "nothing to close"
    done = host.close()
    assert done.returncode == 0, done.stderr
    assert host.meets(fw.UPLINK) == host.meets("wg0") == {"DROP"}
    assert host.meets("lo") == {"ACCEPT"}, "the unit sends each new tor a lookup over it"
    assert fw.verdict(host.rules, "INPUT", {"i": fw.UPLINK, "p": "tcp", "dport": 22, "d": "192.168.1.5"}) == "ACCEPT", "the operator's ssh"


def test_beside_a_running_job_it_cuts_nothing_and_changes_nothing_the_second_time(tmp_path):
    host = Dom0(tmp_path)
    assert host.run().returncode == 0       # the daemon's start
    host.change(*[argv for argv in egress.argv_apply(1, TOR) if argv[0] == "iptables"])
    job = {"i": fw.CLONE, "p": "tcp", "dport": config.TOR_TRANS_BASE + 1, "d": "172.16.1.1"}
    assert fw.verdict(host.rules, "INPUT", job) == "ACCEPT"
    (host.bin / "log").unlink()
    assert host.close().returncode == 0
    once = host.rules
    assert host.close().returncode == 0 and host.rules == once
    assert [step["open"] for step in host.steps()] == [[]] * len(host.steps())
    assert fw.verdict(host.rules, "INPUT", job) == "ACCEPT" and host.meets(fw.UPLINK) == {"DROP"}
    assert fw.verdict(host.rules, "INPUT", job | {"i": "xenbr1.2"}) == "DROP", "another VLAN's clone is network-setup.sh's to stop"
    assert host.run().returncode == 0 and host.meets(fw.UPLINK) == {"DROP"}
    assert host.rules["iptables"]["filter"]["DRAKVUF_TOR_PORTS"] == once["iptables"]["filter"]["DRAKVUF_TOR_PORTS"]


@pytest.mark.parametrize("fail", ["-A DRAKVUF_TOR_PORTS -p udp", "-I INPUT 1"])
def test_a_tor_whose_ports_could_not_be_closed_is_not_started(tmp_path, fail):
    assert Dom0(tmp_path).close(fail).returncode != 0      # systemd starts nothing after an ExecStartPre= that failed


def test_the_unit_closes_them_first_as_root():
    lines = [line for line in (ROOT / "automation" / "drakvuf-tor@.service").read_text().splitlines() if line.startswith("ExecStart")]
    assert lines[0] == "ExecStartPre=+/bin/sh /etc/tor/drakvuf-ports.sh" and lines[1].startswith("ExecStart=")


def test_the_makefile_closes_them_before_it_starts_a_tor_and_cuts_no_running_one():
    recipe = (ROOT / "Makefile").read_text().partition("\nsandboxd:")[2]
    steps = [line.strip().removesuffix("; \\") for line in recipe.splitlines() if not line.strip().startswith("#")]
    installs, closes, starts = (steps.index(step) for step in (
        "install -m 0644 $(REPO_ROOT)/automation/tor-ports.sh /etc/tor/drakvuf-ports.sh", "sh /etc/tor/drakvuf-ports.sh",
        "systemctl start drakvuf-tor@1"))
    assert installs < closes < starts
    assert not [step for step in steps if re.search(r"systemctl (?:re|try-re|stop|reload).*drakvuf-tor@", step)]


def test_its_numbers_and_its_interface_are_the_projects():
    text = "\n".join(line for line in SCRIPT.read_text().splitlines() if not line.startswith("#"))
    assert re.findall(r"-i (\S+)", text) == ["lo", f"{config.ANALYSIS_BRIDGE}.+"]
    ranges = re.search(r"for ports in (.*); do", text).group(1).split()
    assert ranges == [f"{base + 1}:{base + 254}" for base in (config.TOR_TRANS_BASE, config.TOR_DNS_BASE)]
    assert " ".join(ranges) in (ROOT / "automation" / "network-setup.sh").read_text()
