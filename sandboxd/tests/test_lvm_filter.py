"""automation/lvmlocal.conf keeps lvm2 on Dom0 away from what is inside a clone (record 02, 2026-12-24)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

CONF = Path(__file__).resolve().parents[2] / "automation" / "lvmlocal.conf"


def _patterns() -> list[tuple[str, str]]:
    body = "".join(line for line in CONF.read_text().splitlines(True) if not line.lstrip().startswith("#"))
    return [(p[0], p[2:-1]) for p in re.findall(r'"([ar]\|[^"]*\|)"', body)]


def _accepted(names: list[str]) -> bool:
    """lvm2's rule (lib/filters/filter-regex.c): each name goes by the first pattern it meets. One accepted name accepts the
    device; otherwise one rejected name rejects it; a device none of whose names meets a pattern is accepted."""
    rejected = False
    for name in names:
        for kind, pattern in _patterns():
            if re.search(pattern, name):
                if kind == "a":
                    return True
                rejected = True
                break
    return not rejected


def test_a_partition_of_a_clone_is_not_read_under_any_of_its_names():
    for clone in ("windows_sandbox--3--clone", "ubuntu_sandbox--3--clone", "android_sandbox--7--clone"):
        assert not _accepted([f"/dev/mapper/vg--root-{clone}2", "/dev/dm-31", "/dev/block/253:31",
                              f"/dev/disk/by-id/dm-name-vg--root-{clone}2", "/dev/disk/by-uuid/0f3a"])
        assert not _accepted(["/dev/dm-31"]), "udev's pvscan is given this name only"


def test_the_clone_volume_itself_is_not_read():
    assert not _accepted(["/dev/vg-root/windows_sandbox-3-clone", "/dev/mapper/vg--root-windows_sandbox--3--clone", "/dev/dm-30"])


def test_dom0_still_finds_its_own_volume_group():
    for disk in ("/dev/nvme0n1p3", "/dev/sda3", "/dev/md0", "/dev/xvda2"):
        assert _accepted(["/dev/disk/by-path/pci-0000:01:00.0-part3", disk, "/dev/block/259:3"])


def test_the_golden_ubuntu_can_still_be_attached():
    assert _accepted(["/dev/dm-12", "/dev/mapper/vg--root-ubuntu3"])


def test_the_makefile_replaces_the_old_block_and_nothing_else(tmp_path):
    """The step of `make sandboxd` on a host with the denylist of 2026-11-03, whose last line had no newline: what was appended
    after it starts on the line of its closing brace."""
    root = CONF.parents[1]
    recipe = subprocess.run(["make", "-C", str(root), "-n", "sandboxd"], capture_output=True, text=True, check=True).stdout
    step = recipe[recipe.index("if ! grep -q 'DRAKVUF volumes, allowlist'"):]
    step = step[:step.index("fi; \\\n", step.index("fi; \\\n") + 1) + 3]
    conf = tmp_path / "lvmlocal.conf"
    step = step.replace("/etc/lvm/lvmlocal.conf", str(conf)).replace("sudo vgs vg-root", "true").replace("sudo ", "")
    conf.write_text("local {\n}\n# DRAKVUF clone volumes -- appended\n# more\ndevices {\n    global_filter = [ \"a|.*|\" ]\n}log {\n    verbose = 0\n}\n")
    for _ in range(2):
        subprocess.run(["bash", "-c", step], check=True)
        assert conf.read_text() == "local {\n}\nlog {\n    verbose = 0\n}\n" + CONF.read_text()
