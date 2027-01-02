#!/usr/bin/env python3
"""The sizes of Makefile.local, for the Makefile's recipes.

    scripts/host-size.py resize SOURCE TARGET [memory=MIB] [vcpus=N]
        Writes SOURCE to TARGET with that size. The two may be the same file.
    scripts/host-size.py room PLATFORM_CFG DOMAIN GUEST_MIB
        Prints the MiB that clones may have on this host, SANDBOXD_TOTAL_MIB.
        Where not even one guest fits, says what it needs and what is there, and fails.

From the totals and not from Xen's free_memory, which counts whatever runs at the moment (review L-6): the host's memory,
less what Dom0 has, less the platform's, less XEN_MIB. The same on every run.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sandboxd.resources import DOMAIN_OVERHEAD_MIB, required_mib, template_config  # noqa: E402

#: For Xen's own use
XEN_MIB = 2000
#: A guest has all of its memory and all of its CPUs from the start
LINES = {"memory": ("memory", "maxmem"), "vcpus": ("vcpus", "maxvcpus")}


def resized(text: str, sizes: dict[str, str]) -> str:
    for size, value in sizes.items():
        text, found = re.subn(rf"^({'|'.join(LINES[size])})(\s*=\s*)\d+", rf"\g<1>\g<2>{value}", text, flags=re.M)
        if not re.search(rf"^{size}\s*=", text, re.M):
            text = f"{text.rstrip()}\n{size} = {value}\n"
    return text


def resize(source: str, target: str, *sizes: str) -> None:
    before = Path(source).read_text()
    after = resized(before, dict(size.split("=") for size in sizes))
    if source == target and after == before:
        return
    Path(target).write_text(after)
    print(f"{target}: {', '.join(sizes)}")


def xl(command: str) -> str:
    return subprocess.run(["xl", command], check=True, stdout=subprocess.PIPE, text=True).stdout


def needs(guest_mib: int) -> dict[int, str]:
    """{MiB one clone takes: the guest it is of}. Of the templates that are saved, or else of the one that will be made."""
    out = {}
    for saved in sorted((ROOT / "state").glob("*_sandbox.bak")):
        config = template_config(ROOT, saved.stem)
        if config.is_file():
            out[required_mib(config)] = f"{config.relative_to(ROOT)}, which make setup_hooks_* writes"
    return out or {guest_mib + DOMAIN_OVERHEAD_MIB: "GUEST_MIB"}


def room(platform_config: str, domain: str, guest_mib: str) -> None:
    total = int(re.search(r"^total_memory\s*:\s*(\d+)", xl("info"), re.M)[1])
    running = {name: int(mib) for name, mib in re.findall(r"^(\S+)\s+\d+\s+(\d+)", xl("list"), re.M)}
    dom0 = running["Domain-0"]
    configured = required_mib(Path(platform_config), overhead=0)
    # It keeps the size it was started with until it is started again
    platform = max(configured, running.get(domain, 0))
    left = total - dom0 - platform - XEN_MIB

    guests = needs(int(guest_mib))
    need = min(guests)
    if need > left:
        again = f". It runs with that; {platform_config} says {configured}: xl shutdown {domain}, then run this again" if platform > configured else ""
        sys.exit(f"host-size: no guest fits on this host. One needs {need} MiB, and {max(left, 0)} MiB are there.\n"
                 f"  {need:6} = {need - DOMAIN_OVERHEAD_MIB} ({guests[need]}) and {DOMAIN_OVERHEAD_MIB} on top\n"
                 f"  {left:6} = {total} in all\n"
                 f"         - {dom0} that Dom0 has (DOM0_MIB, which counts after make xen and a reboot)\n"
                 f"         - {platform} for the platform (PLATFORM_MIB){again}\n"
                 f"         - {XEN_MIB} for Xen itself\n"
                 "Put smaller sizes in Makefile.local: README.md, \"The host's size\"")
    print(left)


if __name__ == "__main__":
    commands = {"resize": (resize, range(4, 6)), "room": (room, range(4, 5))}
    command, counts = commands.get(sys.argv[1] if len(sys.argv) > 1 else "", (None, ()))
    if command is None or len(sys.argv) - 1 not in counts:
        sys.exit(__doc__)
    command(*sys.argv[2:])
