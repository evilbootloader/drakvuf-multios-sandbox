"""A stand-in for iptables that keeps the rules it is given and says what they let through.

`iptables` does not exist in the development container (CLAUDE.md, "Infrastructure boundary"), and a stub that only answers 0
cannot tell a closed firewall from an open one. This one holds chains, takes the commands `network-setup.sh` and
`sandboxd/egress.py` use, and follows one packet through them. It knows the matches those two write and stops at any other.

As a program (`install`) it is `iptables`, `ip6tables` and their `-restore` on PATH, and writes down after EVERY command which
forbidden ways are open at that moment: what is open between two commands is what a clone that still runs can use.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILTIN = {"filter": ("INPUT", "FORWARD", "OUTPUT"), "nat": ("PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"),
           "raw": ("PREROUTING", "OUTPUT")}
#: Matches with one value, and those with none
VALUED = {"-i", "-o", "-s", "-d", "-p", "-m", "-j", "--dport", "--ctstate", "--to-ports", "--connlimit-above", "--connlimit-mask",
          "--hashlimit-above", "--hashlimit-burst", "--hashlimit-mode", "--hashlimit-srcmask", "--hashlimit-name"}
CLONE, UPLINK, LAN = "xenbr1.1", "xenbr0", "192.168.1.10"


class Refused(Exception):
    """What iptables answers with a status that is not 0."""


def new() -> dict:
    return {family: {table: {chain: [] for chain in chains} for table, chains in BUILTIN.items()}
            for family in ("iptables", "ip6tables")}


def _matches(rule: list[str], packet: dict) -> tuple[bool, str | None]:
    met, target, words = True, None, iter(rule)
    negated = False
    for word in words:
        if word == "!":
            negated = True
            continue
        if word == "--invert":              # of rpfilter: the packets of these tests have the source they should have
            met = False
            continue
        assert word in VALUED, f"the stand-in does not know {word} in {rule}"
        value = next(words)
        if word == "-j":
            target = value
            continue
        if word in ("-i", "-o"):
            name = packet.get(word[1:], "")
            hit = name.startswith(value[:-1]) if value.endswith("+") else name == value
        elif word in ("-s", "-d"):
            hit = word[1:] in packet and ipaddress.ip_address(packet[word[1:]]) in ipaddress.ip_network(value, strict=False)
        elif word == "-p":
            hit = packet.get("p") == value
        elif word == "--dport":
            first, _, last = value.partition(":")
            hit = int(first) <= packet.get("dport", -1) <= int(last or first)
        elif word == "--ctstate":
            hit = packet.get("state", "NEW") in value.split(",")
        elif word == "--hashlimit-above":   # `over` names what the packet is too much of: "bytes" or "new"
            hit = packet.get("over") == ("bytes" if value.endswith("b/s") else "new")
        elif word == "--connlimit-above":
            hit = packet.get("over") == "parallel"
        else:
            hit = True
        met = met and (hit != negated)
        negated = False
    return met, target


def verdict(rules: dict, chain: str, packet: dict, family: str = "iptables", table: str = "filter") -> str:
    """ACCEPT or DROP. A packet that reaches the end of a built-in chain meets its policy, which is ACCEPT on Dom0."""
    def walk(name: str) -> str | None:
        for rule in rules[family][table][name]:
            met, target = _matches(rule, packet)
            if not met:
                continue
            if target in ("ACCEPT", "DROP"):
                return target
            if target == "RETURN":
                return None
            if target in rules[family][table] and (said := walk(target)):
                return said
        return None
    return walk(chain) or "ACCEPT"


def open_ways(rules: dict) -> list[str]:
    """Which of the ways a clone must never have it has now."""
    ways = {
        "clone to Dom0": ("INPUT", {"i": CLONE, "p": "tcp", "dport": 22, "d": "172.16.1.1"}, "iptables"),
        "clone to LAN": ("FORWARD", {"i": CLONE, "o": UPLINK, "p": "tcp", "dport": 445, "d": LAN}, "iptables"),
        "clone to clone": ("FORWARD", {"i": CLONE, "o": "xenbr1.2", "p": "tcp", "dport": 80, "d": "172.16.2.2"}, "iptables"),
        "LAN to FakeNet": ("INPUT", {"i": UPLINK, "p": "tcp", "dport": 38926, "d": "192.168.1.5"}, "iptables"),
        "clone to Dom0, IPv6": ("INPUT", {"i": CLONE, "p": "tcp", "dport": 22}, "ip6tables"),
        "clone to LAN, IPv6": ("FORWARD", {"i": CLONE, "o": UPLINK, "p": "tcp", "dport": 22}, "ip6tables"),
    }
    return [name for name, (chain, packet, family) in ways.items() if verdict(rules, chain, packet, family) == "ACCEPT"]


def _change(chains: dict, argv: list[str]) -> str:
    """One command on one table: `-A chain rule...` and its relatives. What it prints."""
    action, name, *rest = argv
    if action == "-N":
        if name in chains:
            raise Refused("Chain already exists.")
        chains[name] = []
        return ""
    if name not in chains:
        raise Refused("No chain/target/match by that name.")
    rules = chains[name]
    if action == "-S":
        return "\n".join([f"-N {name}", *(" ".join(["-A", name, *rule]) for rule in rules)])
    if action == "-F":
        rules.clear()
    elif action == "-X":
        if rules or any(name in rule for others in chains.values() for rule in others):
            raise Refused("Too many links.")
        del chains[name]
    elif action in ("-C", "-D"):
        if rest not in rules:
            raise Refused("Bad rule (does a matching rule exist in that chain?).")
        if action == "-D":
            rules.remove(rest)
    elif action in ("-A", "-I"):
        at = int(rest.pop(0)) - 1 if action == "-I" and rest[0].isdigit() else 0 if action == "-I" else len(rules)
        target = rest[rest.index("-j") + 1]
        if target.startswith("DRAKVUF") and target not in chains:
            raise Refused(f"Couldn't load target `{target}'")
        _matches(rest, {})
        rules.insert(at, rest)
    else:
        raise AssertionError(f"the stand-in does not know {action}")
    return ""


def command(rules: dict, argv: list[str]) -> str:
    """`iptables [-w N] [-t TABLE] ...` on `rules`. Raises `Refused` where iptables fails."""
    family, *words = argv
    table = "filter"
    while words[0] in ("-w", "-t"):
        table = words[1] if words[0] == "-t" else table
        del words[:2]
    return _change(rules[family][table], words)


def restore(rules: dict, family: str, text: str) -> None:
    """`iptables-restore --noflush`: every line or none. A chain it declares is emptied first, any other is left alone."""
    after = json.loads(json.dumps(rules[family]))
    table = None
    for line in text.splitlines():
        if line.startswith("*"):
            table = after[line[1:]]
        elif line.startswith(":"):
            table[line[1:].split()[0]] = []
        elif line == "COMMIT":
            rules[family] = after
            return
        elif line:
            _change(table, line.split())
    raise Refused("no COMMIT")


# --- as programs on PATH ---------------------------------------------------------------------------------------------------

def install(directory: Path, uplink: str = "192.168.1.5/24") -> bool:
    """Put the stand-ins, `ip` and `modprobe` into `directory`. False where a file there cannot be run (noexec)."""
    directory.mkdir(exist_ok=True)
    program = (f"#!{sys.executable} -S\nimport sys\nsys.path.insert(0, {str(ROOT)!r})\n"
               "from sandboxd.tests.fake_iptables import main\nmain()\n")
    scripts = {name: program for name in ("iptables", "ip6tables", "iptables-restore", "ip6tables-restore")}
    scripts["modprobe"] = "#!/bin/sh\n"
    scripts["ip"] = f'#!/bin/sh\n[ "$1" != -o ] || echo "2: xenbr0    inet {uplink} brd 192.168.1.255 scope global xenbr0"\n'
    for name, text in scripts.items():
        (directory / name).write_text(text)
        (directory / name).chmod(0o755)
    return os.access(directory / "iptables", os.X_OK)


def main() -> None:
    """The state is `rules.json` beside the program; `log` gets a line for each command: what it was, and what is open after
    it. A command that has the text in $FAKE_FAIL, in its words or its input, fails and changes nothing."""
    here, name, argv = Path(sys.argv[0]).parent, Path(sys.argv[0]).name, sys.argv[1:]
    state = here / "rules.json"
    rules = json.loads(state.read_text()) if state.exists() else new()
    is_restore = name.endswith("-restore")
    text = sys.stdin.read() if is_restore else ""
    status = 0
    try:
        if (fail := os.environ.get("FAKE_FAIL")) and fail in " ".join([name, *argv]) + "\n" + text:
            raise Refused("told to fail")
        if is_restore:
            assert "--noflush" in argv, "without it every other rule of the table goes"
            restore(rules, name.removesuffix("-restore"), text)
        elif argv == ["-S"]:
            pass
        else:
            print(command(rules, [name, *argv]))
    except Refused as exc:
        print(f"{name}: {exc}", file=sys.stderr)
        status = 1
    state.write_text(json.dumps(rules))
    job = {"i": CLONE, "p": "tcp", "dport": 38926, "d": "172.16.1.1"}
    with (here / "log").open("a") as log:
        log.write(json.dumps({"command": " ".join([name, *argv]), "open": open_ways(rules),
                              "job": verdict(rules, "INPUT", job)}) + "\n")
    sys.exit(status)
