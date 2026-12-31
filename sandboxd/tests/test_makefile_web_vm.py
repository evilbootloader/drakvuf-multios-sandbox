"""`make web_vm` builds the platform's machine of packages that Debian signed, or of none.

debootstrap only warns when it has no keyring for the suite, and what it downloads over plain HTTP then runs as root in a
chroot on Dom0. The recipe runs here as make gives it to the shell, with `sudo` a function that writes down what it is asked
to do, and a debootstrap that behaves like the real one as far as its keyring goes.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SUDO = r"""
sudo() {
    echo "$1" >> "$LOG"
    case "$1" in
        lvs) [ "$2" = vg-root/thinpool ] ;;
        debootstrap)
            keyring= force=
            for word in "$@"; do
                case "$word" in --keyring=*) keyring=${word#*=} ;; --force-check-gpg) force=1 ;; esac
            done
            if [ -s "$keyring" ]; then echo "checked with $keyring" >> "$LOG"
            elif [ -n "$force" ]; then echo "E: Release signed by unknown key" >&2; return 1
            else echo "W: Cannot check Release signature" >&2; fi ;;
        *) cat > /dev/null < /dev/null ;;
    esac
}
"""


@pytest.fixture
def web_vm(tmp_path):
    def run(keyring: Path) -> tuple[subprocess.CompletedProcess, list[str]]:
        log = tmp_path / "log"
        log.write_text("")
        recipe = subprocess.run(["make", "-s", "-C", str(ROOT), "-n", "web_vm", "VMADDR=10.0.0.2/24", "RSA_KEY=ssh-ed25519 AAAA t",
                                 f"DEBIAN_KEYRING={keyring}"],
                                capture_output=True, text=True, check=True).stdout
        done = subprocess.run(["bash", "-c", SUDO + recipe], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "LOG": str(log)},
                              stdin=subprocess.DEVNULL, timeout=60)
        return done, log.read_text().splitlines()
    return run


def test_without_debians_keys_nothing_is_built(web_vm, tmp_path):
    done, asked = web_vm(tmp_path / "missing.gpg")
    assert done.returncode != 0
    assert "chroot" not in asked, "packages nobody checked ran as root on Dom0"
    assert not {"lvcreate", "mkfs.ext4", "debootstrap"} & set(asked), "and a second run would refuse the volumes of the first"


def test_debootstrap_checks_with_debians_keys(web_vm, tmp_path):
    keyring = tmp_path / "debian.gpg"
    keyring.write_text("keys")
    done, asked = web_vm(keyring)
    assert done.returncode == 0, done.stderr
    assert f"checked with {keyring}" in asked
    assert asked.index("debootstrap") < asked.index("chroot")
