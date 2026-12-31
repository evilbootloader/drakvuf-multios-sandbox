"""automation/lvmlocal.conf keeps lvm2 on Dom0 away from what is inside a clone (record 02, 2026-12-24)."""
from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from pathlib import Path

import pytest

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


def test_an_array_made_of_a_clone_volume_is_not_read():
    """mdadm's udev rule makes /dev/md127 of any volume with a RAID label, and a sample can write one."""
    assert not _accepted(["/dev/md127", "/dev/md/any:0", "/dev/block/9:127", "/dev/disk/by-id/md-uuid-0f3a"])
    assert not _accepted(["/dev/md127p1", "/dev/block/259:9"])


def test_dom0_still_finds_its_own_volume_group():
    for disk in ("/dev/nvme0n1p3", "/dev/sda3", "/dev/xvda2"):
        assert _accepted(["/dev/disk/by-path/pci-0000:01:00.0-part3", disk, "/dev/block/259:3"])


def test_the_golden_ubuntu_can_still_be_attached():
    assert _accepted(["/dev/dm-12", "/dev/mapper/vg--root-ubuntu3"])


DENYLIST = "# DRAKVUF clone volumes -- appended\n# more\ndevices {\n    global_filter = [ \"a|.*|\" ]\n}"
WITH_MD = ("# DRAKVUF volumes, allowlist -- appended\n# more\ndevices {\n    global_filter = [\n"
           '        "a|^/dev/(sd|hd|vd|xvd|nvme|mmcblk|md)[^/]*$|",\n        "r|.*|"\n    ]\n}\n')


@pytest.mark.parametrize("old", [DENYLIST, WITH_MD, ""], ids=["of 2026-11-03", "of 2026-12-24", "none"])
@pytest.mark.parametrize("found", [True, False])
def test_the_makefile_replaces_the_old_block_and_nothing_else(tmp_path, old, found):
    """The step of `make sandboxd`. The denylist's last line had no newline: what was appended after it starts on the line of its
    closing brace. And where vg-root is not found with the new filter, the next boot would have no root: the old file is back."""
    root = CONF.parents[1]
    recipe = subprocess.run(["make", "-C", str(root), "-n", "sandboxd", "VMADDR=10.0.0.2/24"], capture_output=True, text=True, check=True).stdout
    step = recipe[recipe.index("if ! grep", recipe.index("must never parse a clone volume")):]
    step = step[:step.index("fi; \\\n", step.index("fi; \\\n") + 1) + 3]
    conf = tmp_path / "lvmlocal.conf"
    step = step.replace("/etc/lvm/lvmlocal.conf", str(conf))
    step = step.replace("sudo vgs vg-root", "true" if found else "false").replace("sudo ", "")
    conf.write_text(before := "local {\n}\n" + old + "log {\n    verbose = 0\n}\n")
    for _ in range(2):
        done = subprocess.run(["bash", "-c", step], capture_output=True, text=True)
        if found:
            assert done.returncode == 0, done.stderr
            assert conf.read_text() == "local {\n}\nlog {\n    verbose = 0\n}\n" + CONF.read_text()
        else:
            assert done.returncode == 1 and "hides vg-root" in done.stdout
            assert conf.read_text() == before


MDADM = CONF.with_name("mdadm-dom0.conf")


def _array_step(tmp_path, conf: str, slaves: str = ""):
    """The step of `make sandboxd` that keeps mdadm away from the clones, in a directory for a root: (how often it made the initramfs, what it said)."""
    root = CONF.parents[1]
    recipe = subprocess.run(["make", "-C", str(root), "-n", "sandboxd", "VMADDR=10.0.0.2/24"], capture_output=True, text=True, check=True).stdout
    step = recipe[recipe.index("if [ -d /etc/mdadm ]"):]
    step = step[:step.index("\nfi; \\\n") + 4]
    etc = tmp_path / "etc"
    (etc / "mdadm").mkdir(parents=True, exist_ok=True)
    (etc / "mdadm" / "mdadm.conf").write_text(conf)
    (tmp_path / "md0" / "slaves").mkdir(parents=True, exist_ok=True)
    if slaves:
        (tmp_path / "md0" / "slaves" / slaves).touch()
    step = re.sub(r"(?<= )/etc/(?=mdadm|initramfs)", f"{etc}/", step).replace("/sys/block/md*", f"{tmp_path}/md*")
    step = step.replace("sudo update-initramfs -u", f"echo made >> {tmp_path}/made").replace("sudo ", "")
    done = subprocess.run(["sh", "-c", step], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert (etc / "mdadm" / "mdadm.conf").read_text() == conf, "the host's own file is never changed"
    made = tmp_path / "made"
    return made.read_text().count("made") if made.exists() else 0, done.stderr


@pytest.mark.parametrize("slaves", ["", "sda1", "nvme0n1p2"])
def test_mdadm_makes_no_array_of_a_clone_volume(tmp_path, slaves):
    """Ubuntu's own file has the line as a comment only. A second run changes nothing, and the initramfs gets the file as well."""
    for _ in range(2):
        assert _array_step(tmp_path, "#DEVICE partitions containers\nHOMEHOST <system>\n", slaves) == (1, "")
    installed = tmp_path / "etc/mdadm/mdadm.conf.d/drakvuf.conf"
    assert installed.read_text() == MDADM.read_text()
    hook = (tmp_path / "etc/initramfs-tools/hooks/drakvuf-mdadm")
    assert subprocess.run([hook, "prereqs"], capture_output=True, text=True).stdout == "mdadm\n", "after mdadm's own, which makes the directory"
    script = hook.read_text().replace("/etc/mdadm/mdadm.conf.d/drakvuf.conf ", f"{installed} ")
    subprocess.run(["sh", "-c", script], env={"DESTDIR": str(tmp_path / "image"), "PATH": os.environ["PATH"]}, check=True)
    assert (tmp_path / "image/etc/mdadm/mdadm.conf.d/drakvuf.conf").read_text() == MDADM.read_text()


@pytest.mark.parametrize("conf, slaves", [("DEVICE /dev/mapper/crypt*\n", ""), ("  device partitions\n", ""), ("HOMEHOST <system>\n", "dm-4")])
def test_a_host_with_arrays_of_its_own_kind_is_told_and_left_alone(tmp_path, conf, slaves):
    made, said = _array_step(tmp_path, conf, slaves)
    assert made == 0 and "NOT protected" in said and not (tmp_path / "etc/mdadm/mdadm.conf.d").exists()


def test_a_member_of_an_array_is_a_disk_or_a_partition():
    """mdadm compares the name udev gives it, and the links beside it, by fnmatch (config.c, conf_test_dev)."""
    allowed = next(line for line in MDADM.read_text().splitlines() if line.startswith("DEVICE")).split()[1:]
    def may(*names):
        return any(fnmatch.fnmatchcase(name, pattern) for name in names for pattern in allowed)
    assert not may("/dev/dm-17", "/dev/mapper/vg--root-windows_sandbox--3--clone", "/dev/vg-root/windows_sandbox-3-clone", "/dev/disk/by-id/dm-name-vg--root-x")
    assert may("/dev/sda1") and may("/dev/nvme0n1p3") and not may("/dev/nvme0")
