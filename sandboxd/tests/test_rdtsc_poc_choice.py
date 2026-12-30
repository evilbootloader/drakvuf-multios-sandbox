"""A new host's choice before its first start: measure the RDTSC compensation, or turn it off.

The variants the evasion searches try, the switch in the Makefile, and the search that has to refuse
a Dom0 whose boot line compensates nothing. README.md, "Before the first start".
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EVASION = ROOT / "evasion-tests"
VARIANT_FILES = sorted((EVASION / "variants").glob("*.txt"))


def variants(path: Path) -> list:
    """[(name, {define: value})], read as the searches read the file."""
    rows = [line.split("#")[0].split() for line in path.read_text().splitlines()]
    return [(row[0], dict(kv.split("=", 1) for kv in row[1:])) for row in rows if row]


@pytest.mark.parametrize("path", VARIANT_FILES, ids=lambda p: p.name)
def test_every_variant_sets_defines_the_patch_has(path):
    """The search checks this too, but only once it runs against a Dom0."""
    patch = (ROOT / "automation" / "xen-rdtsc-poc.patch").read_text()
    rows = variants(path)
    assert len({name for name, _ in rows}) == len(rows), "a name is used twice"
    for name, values in rows:
        for key, value in values.items():
            assert len(re.findall(rf"^\+#define {key} ", patch, re.M)) == 1, (name, key)
            assert re.fullmatch(r"(0x[0-9a-fA-F]+|[0-9]+)(U|ULL)?", value), (name, key, value)


def test_a_new_host_starts_with_the_shipped_values_and_the_control():
    """README.md runs these two by name, and without the control a pass says nothing."""
    rows = variants(EVASION / "variants" / "new-host.txt")
    assert rows[0] == ("baseline", {})
    assert dict(rows)["control_off"] == {"RDTSC_USER_CLOSE": "0", "RDTSC_USER_XVCPU": "0"}


# --- the switch ------------------------------------------------------------------------------------

def make_xen(*args) -> subprocess.CompletedProcess:
    if shutil.which("make") is None:
        pytest.skip("no make")
    return subprocess.run(["make", "-n", "xen", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("value, option, unit", [("1", True, "enable"), ("0", False, "disable")])
def test_the_switch_sets_the_boot_option_and_the_unit_together(value, option, unit):
    """The unit without the option makes Xen report a compensation that no guest has."""
    recipe = make_xen(f"RDTSC_POC={value}").stdout
    boot_line = re.search(r"s\|@XEN_CMDLINE@\|([^|]*)\|", recipe).group(1)
    assert ("rdtsc-poc=1" in boot_line.split()) is option
    assert "altp2m=1" in boot_line.split()
    assert re.findall(r"systemctl (\w+) xen-rdtsc-poc\.service", recipe) == [unit]


@pytest.mark.parametrize("value", ["", "2", "yes", "0 1"])
def test_the_switch_takes_nothing_else(value):
    result = make_xen(f"RDTSC_POC={value}")
    assert result.returncode != 0
    assert "RDTSC_POC must be 0 or 1" in result.stderr


@pytest.mark.parametrize("value, entry, ok", [("1", "rdtsc-poc=1", True), ("1", "", False),
                                              ("0", "", True), ("0", "rdtsc-poc=1", False)])
def test_make_xen_stops_when_grub_has_the_other_setting(tmp_path, value, entry, ok):
    recipe = make_xen(f"RDTSC_POC={value}").stdout
    check = recipe[recipe.index('if sudo grep -q "multiboot2.*rdtsc-poc=1"'):]
    grub = tmp_path / "grub.cfg"
    grub.write_text(f"\tmultiboot2 /boot/xen.gz altp2m=1 {entry}\n")
    script = "set -e; sudo() { \"$@\"; }\n" + check.replace("/boot/grub/grub.cfg", str(grub))
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert (result.returncode == 0) is ok, result.stdout
    assert ("compensation is OFF" in result.stdout) is (ok and value == "0")


# --- the search -------------------------------------------------------------------------------------

@pytest.mark.parametrize("line, refused", [("altp2m=1 smt=0", True), ("altp2m=1 rdtsc-poc=1", False)])
def test_a_search_refuses_a_dom0_that_compensates_nothing(tmp_path, line, refused):
    """Every variant would then test the same Xen. With the option it goes on to its next check, /boot."""
    stubs = {"ssh": 'while [[ "$1" == -* ]]; do case "$1" in -i|-o) shift 2;; *) shift;; esac; done\n'
                    'shift; exec bash -c "$*"',
             "fuser": "exit 1", "grub-probe": "echo lvm"}
    for name, text in stubs.items():
        (tmp_path / name).write_text(f"#!/bin/bash\n{text}\n")
        (tmp_path / name).chmod(0o755)
    if not os.access(tmp_path / "ssh", os.X_OK):
        pytest.skip("the temporary directory does not allow execution")
    cfg = tmp_path / "xen.cfg"
    cfg.write_text(f'GRUB_CMDLINE_XEN_DEFAULT="{line}"\n')
    result = subprocess.run(
        ["bash", "-c", 'set -Eeuo pipefail; SCRIPT_DIR=$1 DOM0=root@dom0; source "$1/search_common.sh"; '
                       'GRUB_XEN_CFG=$2; search_begin', "bash", str(EVASION), str(cfg)],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 1
    assert ("has no rdtsc-poc=1" in result.stderr) is refused
    assert ("needs /boot on a plain partition" in result.stderr) is not refused
