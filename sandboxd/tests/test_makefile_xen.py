"""`make xen` on a Dom0 that has built Xen before, after the pin of drakvuf/xen moved to another release.

Found on 2026-12-31, before the pin moved to 4.22.1 and not on Dom0: the last build's patches are still in the tree, and git does not check a moved pin out
over a file they changed, so the recipe would have stopped there, on the plain kernel and with the platform down. dist/install also keeps the older release's
hypervisor, which then goes into the new package, and the older package matched what apt was told to install. The recipe's own lines run here, on a small
repository that stands for Xen, with a `make` that does of Xen's build only what decides this.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("git")), reason="no bash or no git")

VMX = "xen/arch/x86/hvm/vmx/vmx.c"
PATCHES = {"XEN_PATCH": "altp2m.c", "XEN_RDTSC_PATCH": VMX, "XEN_IDENTITY_PATCH": "smbios.c", "QEMU_CDROM_PATCH": "atapi.c", "QEMU_VGA_PATCH": "vga.c"}
OVMF = {"OVMF_URL": "https://example.org/edk2.git", "OVMF_REVISION": "0123abc"}

# Xen's own targets, as far as they matter here. install never empties dist/install, and mkdeb packs all of it (tools/misc/mkdeb)
MAKE = r"""#!/bin/bash
set -e
version=$(cat version)
for target; do case $target in
qemu-xen-dir-find)
    [ -d tools/qemu-xen-dir-remote ] || git clone -q "$QEMU" tools/qemu-xen-dir-remote ;;
dist-xen)
    mkdir -p dist/install/boot; cp xen/arch/x86/hvm/vmx/vmx.c "dist/install/boot/xen-$version.gz" ;;
debball)
    ls dist/install/boot > "dist/xen-upstream-$version.deb" ;;
xenversion)
    echo "$version" ;;
esac; done
"""
SUDO = """#!/bin/bash
printf '%s\\n' "$*" >> "$SUDO_LOG"
"""


def recipe(root: Path) -> str:
    """From the recipe's first line to the package's installation, as make hands it to the shell."""
    lines = (ROOT / "Makefile").read_text().partition("\nxen:")[2].split("\n")
    first = next(i for i, line in enumerate(lines) if line.startswith("\tset -e;"))
    last = next(i for i, line in enumerate(lines) if re.match(r"\tsudo apt(-get)? install -y \./dist/", line))
    text = "\n".join(line.removeprefix("\t") for line in lines[first:last + 1]).rstrip("\\ ;")
    values = {"REPO_ROOT": str(root), "XEN_IDENTITY": str(root / "identity.py"), **{name: str(root / f"{name}.patch") for name in PATCHES}, **OVMF}
    for name, value in values.items():
        text = text.replace(f"$({name})", value)
    assert not re.search(r"(?<!\$)\$\([A-Z_0-9]+\)", text), "a make variable is left"
    return text.replace("$$", "$") + "\n"


@pytest.fixture
def host(tmp_path):
    stubs, log = tmp_path / "bin", tmp_path / "sudo.log"
    stubs.mkdir()
    for name, text in {"make": MAKE, "sudo": SUDO}.items():
        (stubs / name).write_text(text)
        (stubs / name).chmod(0o755)
        if not os.access(stubs / name, os.X_OK):
            pytest.skip("the temporary directory does not allow execution")
    env = {"PATH": f"{stubs}:{os.environ['PATH']}", "HOME": str(tmp_path), "LC_ALL": "C.UTF-8", "SUDO_LOG": str(log), "QEMU": str(tmp_path / "qemu"),
           "GIT_CONFIG_COUNT": "4", "GIT_CONFIG_KEY_0": "protocol.file.allow", "GIT_CONFIG_VALUE_0": "always",
           "GIT_CONFIG_KEY_1": "user.name", "GIT_CONFIG_VALUE_1": "t", "GIT_CONFIG_KEY_2": "user.email", "GIT_CONFIG_VALUE_2": "t@t",
           "GIT_CONFIG_KEY_3": "uploadpack.allowAnySHA1InWant", "GIT_CONFIG_VALUE_3": "true"}

    def git(where, *args):
        return subprocess.run(["git", "-C", str(where), *args], env=env, check=True, capture_output=True, text=True).stdout

    def commit(where, files):
        for name, text in files.items():
            (where / name).parent.mkdir(parents=True, exist_ok=True)
            (where / name).write_text(text)
        git(where, "add", "-A")
        git(where, "commit", "-q", "-m", "c")
        return git(where, "rev-parse", "HEAD").strip()

    xen, qemu, engine, root = (tmp_path / name for name in ("upstream", "qemu", "engine", "root"))
    for made in (xen, qemu, engine, root):
        made.mkdir()
        git(made, "init", "-q", "-b", "main")
    body = "".join(f"line {n}\n" for n in range(1, 21))
    sources = {name: body for name in PATCHES.values()}
    commit(qemu, {name: sources[name] for name in ("atapi.c", "vga.c")})
    config = "OVMF_UPSTREAM_URL ?= x\nOVMF_UPSTREAM_REVISION ?= y\n"
    (xen / "configure").write_text("#!/bin/sh\n")
    (xen / "configure").chmod(0o755)
    old = commit(xen, {"version": "4.22.0\n", "Config.mk": config, ".gitignore": "dist/\ntools/qemu-xen-dir-remote/\n",
                       **{name: sources[name] for name in ("altp2m.c", VMX, "smbios.c")}})
    # The next release changes the file our largest patch is in, at another place
    new = commit(xen, {"version": "4.22.1\n", VMX: body.replace("line 20\n", "line 20, fixed\n")})
    for name, file in PATCHES.items():
        where = qemu if file in ("atapi.c", "vga.c") else xen
        (where / file).write_text((where / file).read_text().replace("line 2\n", "line 2, ours\n"))
        (root / f"{name}.patch").write_text(f"Why {name}.\n\n" + git(where, "diff"))
        git(where, "checkout", "-q", "--", ".")
    (root / "identity.py").write_text("import pathlib\np = pathlib.Path('smbios.c')\np.write_text(p.read_text().replace('line 9\\n', 'line 9, identity\\n'))\n")

    git(engine, "submodule", "add", "-q", str(xen), "xen")

    def pin(commit_id):
        """drakvuf's commit names this commit of Xen, and the repository's names that one of drakvuf."""
        git(engine, "update-index", "--cacheinfo", f"160000,{commit_id},xen")
        git(engine, "commit", "-q", "-m", "pin")
        if (root / "drakvuf").exists():
            head = git(engine, "rev-parse", "HEAD").strip()
            git(root, "update-index", "--cacheinfo", f"160000,{head},drakvuf")
        else:
            git(root, "submodule", "add", "-q", str(engine), "drakvuf")

    def run():
        log.write_text("")
        return subprocess.run([shutil.which("bash"), "-c", recipe(root)], env=env, capture_output=True, text=True, timeout=120)

    pin(old)
    run.pin, run.new, run.git = pin, new, git
    run.tree = root / "drakvuf" / "xen"
    run.asked = lambda: [line for line in log.read_text().splitlines() if "./dist/" in line]
    return run


def built(host):
    """What the hypervisor was built from."""
    return (host.tree / "dist" / "install" / "boot" / f"xen-{(host.tree / 'version').read_text().strip()}.gz").read_text()


def test_the_first_build_on_a_new_host(host):
    done = host()
    assert done.returncode == 0, done.stderr
    assert "line 2, ours\n" in built(host)
    assert host.asked() == ["apt install -y ./dist/xen-upstream-4.22.0.deb"]


def test_it_builds_the_release_a_moved_pin_names(host):
    assert host().returncode == 0
    host.pin(host.new)
    done = host()
    assert done.returncode == 0, done.stderr
    assert host.git(host.tree, "rev-parse", "HEAD").strip() == host.new
    assert "line 2, ours\n" in built(host) and "line 20, fixed\n" in built(host)


def test_the_new_package_has_nothing_of_the_older_release_and_is_the_only_one_installed(host):
    assert host().returncode == 0
    # What the update needs by hand on the recipe of before, so that this test is about the package alone
    host.git(host.tree, "checkout", "--", ".")
    host.pin(host.new)
    done = host()
    assert done.returncode == 0, done.stderr
    assert (host.tree / "dist" / "xen-upstream-4.22.1.deb").read_text().split() == ["xen-4.22.1.gz"]
    assert host.asked() == ["apt install -y ./dist/xen-upstream-4.22.1.deb"]
    assert (host.tree / "dist" / "xen-upstream-4.22.0.deb").exists(), "the older package is the way back"


def test_a_build_again_at_the_same_pin_starts_from_the_pinned_files(host):
    for _ in range(3):
        done = host()
        assert done.returncode == 0, done.stderr
        assert (host.tree / "smbios.c").read_text().count("identity") == 1
        assert host.asked() == ["apt install -y ./dist/xen-upstream-4.22.0.deb"]
