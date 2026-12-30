"""One tor for each analysis VLAN, whose address map ends with the job (NV03).

tor maps the address it gave out for a .onion name back to that name for whoever connects to it, and keeps every entry
until the process ends. One process for all clones let a job use what another job had looked up. Here: each VLAN's rules
lead to its own tor alone, that tor is restarted before the VLAN is given to another job, and a job that cannot have a
clean one runs without tor and says why.
"""
from __future__ import annotations

import dataclasses
import logging
import re
import shutil
import socket
import struct
import subprocess
from pathlib import Path

import pytest

from sandboxd import config, egress
from sandboxd.egress import EgressMode, Exit, argv_apply, available_exits, in_chain
from sandboxd.naming import MAX_VLAN, MIN_VLAN
from sandboxd.tests import test_daemon as TD

ROOT = Path(__file__).resolve().parents[2]
AUTOMATION = ROOT / "automation"
VLANS = range(MIN_VLAN, MAX_VLAN + 1)
TOR = Exit(name="tor-default", mode=EgressMode.TOR)
OTHERS = [Exit(name="sim-local", mode=EgressMode.SIMULATED), Exit(name="offline", mode=EgressMode.OFFLINE),
          Exit(name="es", mode=EgressMode.ROUTED, interface="wg0"),
          Exit(name="host-uplink", mode=EgressMode.DIRECT, interface="xenbr0")]


def ports(vlan: int) -> dict[str, str]:
    """Where this VLAN's rules send its TCP and its DNS."""
    return {argv[argv.index("-p") + 1]: argv[argv.index("--to-ports") + 1]
            for argv in argv_apply(vlan, TOR) if "REDIRECT" in argv}


# --- the rules --------------------------------------------------------------

def test_two_vlans_are_sent_to_different_ports():
    first, second = ports(1), ports(2)
    assert set(first) == set(second) == {"tcp", "udp"}
    assert not set(first.values()) & set(second.values()), "two VLANs share one tor, and with it one address map"


def test_no_rule_of_a_vlan_names_another_vlans_port():
    owner = {}
    for vlan in VLANS:
        for port in ports(vlan).values():
            assert port not in owner, f"VLAN {vlan} and VLAN {owner[port]} are both sent to port {port}"
            owner[port] = vlan
    for vlan in VLANS:
        for argv in argv_apply(vlan, TOR):
            for flag in ("--dport", "--to-ports"):
                if flag in argv:
                    assert owner.get(argv[argv.index(flag) + 1], vlan) == vlan, argv


def test_dom0_admits_a_clone_to_its_own_tor_only():
    """A UDP packet to the gateway that is not for port 53 is not redirected, so it is the INPUT chain that keeps VLAN 1
    from asking VLAN 2's tor: its accepts name VLAN 1's ports, and the end of the chain drops the rest."""
    rules = [a for a in argv_apply(1, TOR) if "-A" in a and a[a.index("-A") + 1] == in_chain(1)]
    accepted = [a[a.index("--dport") + 1] for a in rules if a[-1] == "ACCEPT" and "ESTABLISHED,RELATED" not in a]
    assert sorted(accepted) == sorted(ports(1).values())
    assert not set(accepted) & set(ports(2).values())
    assert rules[-1][-1] == "DROP" and "--dport" not in rules[-1]


# --- jobs, through the daemon -----------------------------------------------

class Host:
    """A daemon with one or more VLANs, and what it ran. A restart of a VLAN's tor fails while the VLAN is in `broken`."""

    def __init__(self, tmp_path, monkeypatch, *, vlans=1, broken=(), stderr="tor said no"):
        self.broken, self.free_at_restart = set(broken), []
        # No tor and no FakeNet in this container: what listens is what the daemon started
        self.listening = lambda port: True
        monkeypatch.setattr(egress, "listener_ready", lambda port, **_: self.listening(port))
        self.runner = TD.runner()
        self.api = TD.FakeApi()
        self.daemon = TD.daemon(tmp_path, self.api, self.runner, vlans=range(1, vlans + 1), total_slots=vlans)
        self.table = None

        def restart(argv):
            vlan = int(re.search(r"@(\d+)", argv[2]).group(1))
            if self.table is not None:
                self.free_at_restart.append(self.table.free().vlans)
            bad = vlan in self.broken
            return TD.D.proc.Completed(argv=argv, returncode=int(bad), stdout="", stderr=stderr if bad else "", duration=0.0)
        self.runner.hook(("systemctl", "restart"), restart)
        # A second and third clone build on the same fake host
        self.runner.responses = [r for r in self.runner.responses if r["times"] is None]

    def start(self):
        table = self.daemon.start()
        self.table = table
        self.runner.calls.clear()
        return self

    def job(self, name: str, wanted: str | None):
        """One job from its lease to its VLAN's release: what the platform was told of its egress."""
        lease = dataclasses.replace(TD.lease(name), egress_exit=wanted)
        seen = {}
        original = self.api.report_state

        def report(job_id, state, **extra):
            seen.update({k: v for k, v in extra.items() if k in ("egress", "vlan", "cleanup_status")})
            return original(job_id, state, **extra)
        self.api.report_state = report
        self.api.queue.append(lease)
        self.runner.script(("xl", "domid"), rc=1, times=1)
        self.runner.responses.insert(0, self.runner.responses.pop())
        self.daemon._claim_once(self.table)
        for thread in self.daemon._workers:
            thread.join(timeout=20)
        self.api.report_state = original
        return seen

    def restarts(self) -> list[str]:
        return [a[2] for a in self.runner.find(("systemctl", "restart"))]

    def tor_rules(self) -> list:
        return [a for a in self.runner.find(("iptables",)) if "REDIRECT" in a]


def test_teardown_restarts_that_vlans_tor_before_the_vlan_is_free(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch, vlans=3).start()
    told = host.job("j1", "tor-default")
    assert told["egress"]["mode"] == "tor" and told["cleanup_status"] == "clean"
    assert host.restarts() == ["drakvuf-tor@1.service"], "exactly the tor of the job's VLAN"
    assert host.free_at_restart == [2], "the VLAN was free, or another job could have it, while its tor was not yet empty"
    order = [a[:3] for a in host.runner.argvs()]
    restart = order.index(("systemctl", "restart", "drakvuf-tor@1.service"))
    for before in (("ss", "-K", "dst"), ("xl", "destroy", "ubuntu_sandbox-1-clone")):
        assert order.index(before) < restart, "something could still put an entry into the new tor"
    assert host.table.free().vlans == 3


@pytest.mark.parametrize("wanted", [None, "sim-local"])
def test_a_job_without_tor_restarts_none(tmp_path, monkeypatch, wanted):
    host = Host(tmp_path, monkeypatch, vlans=2).start()
    told = host.job("j1", wanted)
    assert told["egress"]["mode"] == ("simulated" if wanted else "offline")
    assert host.restarts() == []


def test_a_failed_restart_takes_tor_from_the_vlan_and_says_so(tmp_path, monkeypatch, caplog):
    host = Host(tmp_path, monkeypatch).start()
    host.broken = {1}
    assert host.job("j1", "tor-default")["cleanup_status"] == "clean", "the VLAN itself is fine"
    assert host.table.free().vlans == 1
    assert "drakvuf-tor@1.service" in caplog.text and "tor said no" in caplog.text

    # The old tor may still run and listen, with the last job's names in it
    host.runner.calls.clear()
    told = host.job("j2", "tor-default")["egress"]
    assert told["mode"] == "offline" and host.tor_rules() == []
    assert "VLAN 1" in told["reason"] and "could not be restarted" in told["reason"]
    assert "tor said no" not in told["reason"], "what systemd said is for the operator"

    # The other modes do not need it, and it comes back with the first restart that works
    assert host.job("j3", "sim-local")["egress"]["mode"] == "simulated"
    host.broken = set()
    host.runner.calls.clear()
    assert host.job("j4", "tor-default")["egress"]["mode"] == "tor"
    assert host.restarts() == ["drakvuf-tor@1.service"] * 2, "before the job, and after it"


def test_a_tor_job_gets_a_vlan_whose_tor_works_when_there_is_one(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch, vlans=2, broken={1}).start()
    assert "tor-default" in [e.name for e in host.api.registered["exits"]]
    told = host.job("j1", "tor-default")
    assert (told["vlan"], told["egress"]["mode"]) == (2, "tor")
    assert host.job("j2", None)["vlan"] == 1


def test_a_tor_that_nobody_used_for_long_is_restarted_before_the_job(tmp_path, monkeypatch):
    from sandboxd import tor
    host = Host(tmp_path, monkeypatch).start()
    monkeypatch.setattr(tor.time, "monotonic", lambda real=tor.time.monotonic: real() + tor.REFRESH_AFTER + 1)
    assert host.job("j1", "tor-default")["egress"]["mode"] == "tor"
    assert host.restarts() == ["drakvuf-tor@1.service"] * 2


def test_a_tor_that_died_is_started_for_the_job(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch).start()
    host.listening = lambda port: bool(host.restarts())
    assert host.job("j1", "tor-default")["egress"]["mode"] == "tor"


@pytest.mark.parametrize("restarts, said", [("2\n", True), ("0\n", False), ("", False)], ids=["ended", "lasted", "unknown"])
def test_a_tor_that_ended_during_the_job_is_in_the_report(tmp_path, monkeypatch, caplog, restarts, said):
    """A sample can fill its tor up to the memory limit. Its connections end there, which is not what a server did."""
    host = Host(tmp_path, monkeypatch).start()
    host.runner.script(("systemctl", "show"), stdout=restarts)
    host.job("j1", "tor-default")
    notes = host.api.manifests[-1].get("notes") or ""
    assert ("not complete: the sample's connections through tor" in notes) is said
    assert ("not known whether its tor ended" in caplog.text) is (restarts == ""), "a question without an answer is no 'no'"
    assert host.restarts() == ["drakvuf-tor@1.service"]
    asked = [a[1] for a in host.runner.argvs() if a[0] == "systemctl"]
    assert asked == ["show", "reset-failed", "restart"], "a restart sets the count back to zero"


def test_the_daemons_start_empties_every_tor_after_the_sweep(tmp_path, monkeypatch):
    """A daemon that died left its last jobs' names behind, and nothing says on which VLAN."""
    host = Host(tmp_path, monkeypatch, vlans=3)
    host.daemon.start()
    assert host.restarts() == [f"drakvuf-tor@{v}.service" for v in (1, 2, 3)]
    order = [a[0] for a in host.runner.argvs()]
    assert max(i for i, a in enumerate(order) if a == "ss") < order.index("systemctl"), "a leftover clone could still use it"


def test_a_dom0_with_only_the_old_tor_offers_none_and_says_what_to_do(tmp_path, monkeypatch, caplog):
    host = Host(tmp_path, monkeypatch, vlans=2, broken={1, 2}, stderr="Unit drakvuf-tor@1.service not found.")
    # The one tor of before, and FakeNet
    host.listening = lambda port: port in (9040, config.FAKENET_PROXY_PORT)
    with caplog.at_level(logging.WARNING):
        host.daemon.start()
    assert sorted(e.name for e in host.api.registered["exits"]) == ["offline", "sim-local"]
    refusal = next(r.getMessage() for r in caplog.records if "NOT offering" in r.getMessage())
    assert "tor-default" in refusal and "tor of its own" in refusal and "make sandboxd" in refusal
    assert "Unit drakvuf-tor@1.service not found." in caplog.text


def test_a_job_with_the_display_card_shares_the_daemons_view_of_the_tors():
    cfg = TD.Config()
    assert cfg.for_gpu().tor is cfg.tor


# --- what a host offers -----------------------------------------------------

def test_the_host_is_asked_about_each_vlans_own_tor():
    asked = []
    exits = {"tor-default": {"mode": "tor"}}
    offered = available_exits(exits=exits, vlans=(1, 2), probe=lambda port: asked.append(port) or port == int(ports(2)["tcp"]))
    assert [e.name for e in offered] == ["offline", "tor-default"]
    assert [str(p) for p in asked] == [ports(1)["tcp"], ports(2)["tcp"]]


def test_another_vlans_tor_does_not_answer_for_this_one():
    reason = egress.dependency_reason(TOR, vlans=(1,), probe=lambda port: port == int(ports(2)["tcp"]))
    assert ports(1)["tcp"] in reason and "VLAN 1" in reason
    assert egress.dependency_reason(TOR, probe=lambda port: True), "a caller that names no VLAN was told yes"


# --- the files that have to agree -------------------------------------------

def unit() -> dict[str, str]:
    lines = (AUTOMATION / "drakvuf-tor@.service").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if re.match(r"[A-Za-z]+=", line))


@pytest.mark.skipif(shutil.which("sh") is None, reason="no sh")
def test_the_unit_starts_each_vlans_tor_on_the_ports_of_its_rules():
    """The unit's own command, as systemd hands it to the shell, with `echo` for tor."""
    shell, flag, command = re.fullmatch(r"(/bin/sh) (-c) '(.*)'", unit()["ExecStart"]).groups()
    seen = set()
    for vlan in (1, 2, 8, 9, 10, 99, 100, MAX_VLAN):
        text = command.replace("$$", "$").replace("%i", str(vlan)).replace("/usr/bin/tor", "echo")
        argv = subprocess.run([shell, flag, text], capture_output=True, text=True, check=True).stdout.split()
        options = dict(zip(argv[::2], argv[1::2]))
        assert options["--TransPort"] == f"0.0.0.0:{ports(vlan)['tcp']}"
        assert options["--DNSPort"] == f"0.0.0.0:{ports(vlan)['udp']}"
        assert options["--DataDirectory"] == "/var/lib/" + unit()["StateDirectory"].replace("%i", str(vlan))
        seen.add(options["--DataDirectory"])
    assert len(seen) == 8


def test_the_unit_bounds_each_tor_and_a_restart_ends_in_time():
    from sandboxd import timing
    u = unit()
    assert u["Type"] == "notify", "`systemctl restart` would return before the ports are open"
    # Three VLANs (automation/sandboxd.env.example) beside two postprocessing children, on 8 GiB
    clones = int(re.search(r"^SANDBOXD_MAX_CLONES=(\d+)", (AUTOMATION / "sandboxd.env.example").read_text(), re.M).group(1))
    assert clones * int(u["MemoryMax"].removesuffix("M")) + 2 * config.POSTPROCESS_MAX_MIB <= 7 * 1024
    assert u["MemorySwapMax"] == "0"
    assert int(u["TimeoutStartSec"]) + int(u["TimeoutStopSec"]) < timing.CLEANUP_BUDGET


def test_no_vlans_tor_is_open_to_the_lan():
    script = (AUTOMATION / "network-setup.sh").read_text()
    listed = re.search(r"^for tor_port in (.*); do$", script, re.M).group(1).split()
    covered = set()
    for item in listed:
        first, _, last = item.partition(":")
        covered |= set(range(int(first), int(last or first) + 1))
    assert {int(p) for vlan in VLANS for p in ports(vlan).values()} <= covered
    assert {9040, 9053} <= covered, "the one tor of before may still run on a Dom0"


def test_the_torrc_leaves_the_ports_to_the_unit():
    options = {line.split()[0] for line in (AUTOMATION / "torrc").read_text().splitlines() if line and line[0] != "#"}
    assert "AutomapHostsOnResolve" in options
    assert not options & {"TransPort", "DNSPort", "DataDirectory", "ControlPort", "ControlSocket"}


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash")
def test_the_makefile_installs_the_unit_and_stops_the_one_tor(tmp_path):
    lines = (ROOT / "Makefile").read_text().split("\n")
    start = next(i for i, line in enumerate(lines) if "/automation/torrc " in line)
    stop = next(i for i, line in enumerate(lines) if i > start and line.startswith("\tsystemctl daemon-reload"))
    text = "\n".join(line.removeprefix("\t") for line in lines[start:stop + 1]).replace("$(REPO_ROOT)", str(ROOT))
    text = text.replace("/etc/", f"{tmp_path}/etc/")
    for directory in ("tor", "systemd/system/tor@default.service.d"):
        (tmp_path / "etc" / directory).mkdir(parents=True)
    old = tmp_path / "etc/systemd/system/tor@default.service.d/drakvuf.conf"
    old.write_text("[Service]\nMemoryMax=512M\n")
    stub = f'systemctl() {{ echo "$@" >> {tmp_path}/systemctl.log; }}\n'
    subprocess.run(["bash", "-c", stub + "set -e; \\\n" + text + "\ntrue\n"], check=True, timeout=60)
    assert (tmp_path / "etc/tor/drakvuf.torrc").read_text() == (AUTOMATION / "torrc").read_text()
    assert (tmp_path / "etc/systemd/system/drakvuf-tor@.service").is_file() and not old.exists()
    assert (tmp_path / "etc/tor/drakvuf-ports.sh").read_text() == (AUTOMATION / "tor-ports.sh").read_text()
    ran = (tmp_path / "systemctl.log").read_text().splitlines()
    assert ran == ["disable --now tor.service", "stop tor@default.service", "daemon-reload"]


# --- the other ways out -----------------------------------------------------

@pytest.mark.parametrize("exit_", OTHERS, ids=lambda e: e.mode.value)
def test_no_other_mode_leads_to_a_tor(exit_):
    """Control: true before this change as well."""
    named = {p for vlan in VLANS for p in ports(vlan).values()}
    for argv in argv_apply(7, exit_):
        assert not named & set(argv), argv


# --- a tor that a refused connection would end ------------------------------
#
# tor 0.4.9.11 dies when the first connection it gets is one it refuses: one to a private address, which sandboxd's own
# check from 127.0.0.1 was, or to a .onion address nobody looked up.

def listen(address: str) -> socket.socket:
    s = socket.create_server((address, 0))
    s.settimeout(0.3)
    return s


def test_the_check_does_not_connect():
    with listen("0.0.0.0") as s:
        assert egress.listener_ready(s.getsockname()[1])
        with pytest.raises(TimeoutError):
            s.accept()


def test_the_check_wants_a_listener_that_a_redirect_reaches():
    """A REDIRECT leads to the VLAN interface's address, so one on loopback alone would refuse every clone."""
    with listen("127.0.0.1") as s:
        assert not egress.listener_ready(s.getsockname()[1])
    with listen("0.0.0.0") as s:
        port = s.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port)) as c:
            assert not egress.listener_ready(c.getsockname()[1]), "a connected socket is no listener"
    assert not egress.listener_ready(port), "closed again"


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash")
def test_each_tor_gets_a_lookup_before_a_clone_can_reach_it():
    """The unit's own command, as systemd hands it to the shell. An ordinary name: a .onion one makes tor no stream."""
    shell, flag, command = re.fullmatch(r"(/bin/bash) (-c) '(.*)'", unit()["ExecStartPost"]).groups()
    for vlan in (1, 9, MAX_VLAN):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", int(ports(vlan)["udp"])))
            s.settimeout(5)
            subprocess.run([shell, flag, command.replace("\\\\", "\\").replace("$$", "$").replace("%i", str(vlan))], check=True)
            data = s.recv(600)
            s.settimeout(0.2)
            with pytest.raises(TimeoutError):
                s.recv(600)                         # one datagram, not one for each piece of it
        assert struct.unpack(">HHHHH", data[2:12]) == (0x0100, 1, 0, 0, 0), "one question, recursion wanted"
        labels, at = [], 12
        while data[at]:
            labels.append(data[at + 1:at + 1 + data[at]].decode())
            at += 1 + data[at]
        assert data[at + 1:] == struct.pack(">HH", 1, 1)
        assert len(labels) >= 2 and labels[-1] not in ("onion", "exit", "local", "localhost"), labels


def test_no_tor_goes_dormant():
    """A dormant one has no directory and no circuit when a job comes, and a restart does not wake it."""
    options = dict(line.split(None, 1) for line in (AUTOMATION / "torrc").read_text().splitlines() if line and line[0] != "#")
    assert options.get("DormantTimeoutEnabled") == "0"
