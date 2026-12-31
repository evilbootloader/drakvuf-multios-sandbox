"""The host's size is a setting of Makefile.local, and no make target writes it, or anything else, into a tracked file.

Until 2026-12-31 the sizes stood in the recipes and in platform.cfg, for a host with 32 GiB, and the guests' recipes wrote
over four configs that git tracks. The real recipes run here with stand-ins only, on `Host` of
test_makefile_platform_owner.py, in a checkout that the real git looks at afterwards.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sandboxd.resources import required_mib, template_config
from sandboxd.tests.test_makefile_platform_owner import CONFIRM, MAKEFILE, REAL, ROOT, Host, pytestmark  # noqa: F401

GUESTS = ("ubuntu", "windows")
#: The 16 GB host of the card
SMALL = ("DOM0_MIB := 4096   # the blanks before a comment do not count", "DOM0_VCPUS := 1", "PLATFORM_MIB := 3072", "PLATFORM_VCPUS := 1",
         "GUEST_MIB := 6144", "GUEST_VCPUS := 2")
#: As the Makefile had it when the sizes were not settings yet, at efa9c47
BOOT_LINE = ("dom0_mem=8192M,max:8192M dom0_max_vcpus=8 dom0_vcpus_pin=1 force-ept=1 ept=ad=0 hap_1gb=0 hap_2mb=0 altp2m=1 "
             "hpet=legacy-replacement smt=0 sched=credit rdtsc-poc=1")
#: The targets that leave something in the checkout, in the order of the README
EVERY = ("xen", "web_vm", "sandboxd", "gen_firmware_vms", "windows_analysis_vm", "modify_windows", "setup_hooks_windows",
         "ubuntu_analysis_vm", "modify_ubuntu", "setup_hooks_ubuntu")
ISOS = ("ubuntu-22.04.5-live-server-amd64.iso", "Win11_23H2_EnglishInternational_x64.iso")
SHA256 = hashlib.sha256(b"iso\n").hexdigest()
TOOLS = ("find", "ln", "nproc", "sort", "tee", "tr")
STAND_INS = ("cloud-localds", "genisoimage", "go", "kpartx", "ldconfig", "lvchange", "lvcreate", "mount", "sleep", "umount", "vgchange")


def git(where: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "protocol.file.allow=always", "-C", where, *args],
                          check=True, capture_output=True, text=True).stdout


class Dom0(Host):
    """A Host whose checkout is one of git, with the configs and .gitignore of this repository, and where guests can be made."""

    def __init__(self, tmp: Path, makefile: str = MAKEFILE):
        super().__init__(tmp, makefile=makefile.replace("/root/win11iso", f"{tmp}/host/root/win11iso"))
        bin_, repo = tmp / "bin", self.repo
        for made in ("root", "mnt/casper", "mnt/boot", "etc/default/grub.d", "etc/ld.so.conf.d"):
            (tmp / "host" / made).mkdir(parents=True, exist_ok=True)
        for file in ("mnt/casper/initrd", "mnt/casper/vmlinuz", "etc/fstab", "etc/modules"):
            (tmp / "host" / file).write_text("x\n")
        for tool in TOOLS:
            (bin_ / tool).symlink_to(shutil.which(tool))
        for tool in STAND_INS:
            self._program(bin_ / tool, self.note)
        self._program(bin_ / "vmi-process-list", self.note + 'printf "[ 4696] explorer.exe x\\n[  816] services.exe x\\n"\n')
        self._program(bin_ / "sudo", self.note + 'case "$1" in lvs) [ "$2" = vg-root/thinpool ];; tee|*/platform-owner.sh) "$@";; esac\n')
        # The one thing of git's that decides what `git status` shows
        self._program(bin_ / "git", f'{self.note}case "$1" in config) exec {shutil.which("git")} "$@";; esac\n')
        # The identity's lines, and its MAC
        self._program(bin_ / "python3", f'{self.note}case "$1 $2" in */host-size.py\\ *) exec {sys.executable} "$@";; '
                                        '*xen-identity.py\\ mac) echo "00:11:22:33:44:$3";; *xen-identity.py\\ xl-cfg) echo "smbios_firmware = \'$3\'";; esac\n')
        # What it writes on a host beside profiles/*.json
        self._program(repo / ".venv-sandboxd/bin/python", f'{self.note}echo x | tee "${{@: -1}}/dotnet-index.json" > "${{@: -1}}/hooks-dotnet.txt"\n')

        for tree in ("xen", "libvmi", "volatility3", "dwarf2json"):
            (repo / "drakvuf" / tree).mkdir(exist_ok=True)
        self._program(repo / "drakvuf/xen/configure", self.note)
        self._program(repo / "drakvuf/dwarf2json/dwarf2json", self.note)
        (repo / "drakvuf/xen/Config.mk").write_text("OVMF_UPSTREAM_URL ?= x\nOVMF_UPSTREAM_REVISION ?= y\n")
        git(repo / "drakvuf/volatility3", "init", "-q")
        git(repo / "drakvuf/volatility3", "commit", "-q", "--allow-empty", "-m", "the pin")
        git(repo / "drakvuf", "init", "-q")
        git(repo / "drakvuf", "submodule", "--quiet", "add", str(repo / "drakvuf/volatility3"), "volatility3")
        git(repo / "drakvuf", "add", "-A")
        git(repo / "drakvuf", "commit", "-qm", "the engine")

        shutil.copytree(ROOT / "misc/xen-vms", repo / "misc/xen-vms")
        for file in (".gitignore", "state/README.md", "state/xen-vms/.gitkeep", "profiles/README.md", "misc/iso/cidata/meta-data"):
            (repo / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / file, repo / file)
        git(repo, "init", "-q")
        git(repo, "submodule", "--quiet", "add", str(repo / "drakvuf"), "drakvuf")
        git(repo, "config", "-f", ".gitmodules", "submodule.drakvuf.ignore", "untracked")
        git(repo, "add", "-A")
        git(repo, "add", "-f", "misc/iso/cidata/meta-data")
        git(repo, "commit", "-qm", "a checkout")
        for iso in ISOS:
            (repo / "misc/iso" / iso).write_text("iso\n")
        self.keyring = tmp / "debian.gpg"
        self.keyring.write_text("keys")
        assert self.status() == ""

    def make(self, target: str, *settings: str, **kw):
        kw.setdefault("cfg", "misc/xen-vms/platform.cfg")
        cfg = f"CFG := {kw.pop('cfg')}"
        return super().make(target, cfg, *settings, CONFIRM, f"UBUNTU_ISO_SHA256={SHA256}", f"WIN_ISO_SHA256={SHA256}",
                            f"DEBIAN_KEYRING={self.keyring}", **kw)

    def made(self, target: str, *settings: str, **kw):
        done = self.make(target, *settings, **kw)
        assert done.returncode == 0, done.stderr[-2000:]
        return done

    def status(self) -> str:
        return git(self.repo, "status", "--short")

    def boot_line(self) -> str:
        return re.search(r'^GRUB_CMDLINE_XEN_DEFAULT="(.*)"$', (self.tmp / "host/etc/default/grub.d/xen.cfg").read_text(), re.M)[1]

    def environment(self) -> dict[str, str]:
        text = (self.tmp / "host/etc/sandboxd/sandboxd.env").read_text()
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line and line[0] != "#")


def size(config: Path) -> dict[str, int]:
    return {key: int(value) for key, value in re.findall(r"^(memory|maxmem|vcpus|maxvcpus)\s*=\s*(\d+)", config.read_text(), re.M)}


def guest(mib: int, vcpus: int) -> dict[str, int]:
    return {"memory": mib, "maxmem": mib, "vcpus": vcpus, "maxvcpus": vcpus}


def started(done) -> list[str]:
    """The configs that the target gave to `xl create`."""
    return [line.split()[-1] for line in done.did if re.match(r"(sudo )?xl create ", line)]


@pytest.fixture
def dom0(tmp_path):
    return Dom0(tmp_path)


# --- what each config says ----------------------------------------------------------------------

def test_without_settings_every_size_is_todays(dom0):
    dom0.made("xen")
    assert dom0.boot_line() == BOOT_LINE
    assert started(dom0.made("web_vm")) == ["misc/xen-vms/platform.cfg"]
    dom0.made("sandboxd")
    assert dom0.environment()["SANDBOXD_TOTAL_MIB"] == str(32000 - 8192 - 4096 - 2000)
    assert "SANDBOXD_INJECTION_HEADROOM" not in dom0.environment(), "sandboxd has its own 60 s"
    for os_ in GUESTS:
        golden, template = (dom0.repo / f"state/xen-vms/{os_}{kind}.cfg" for kind in ("", "_sandbox"))
        assert started(dom0.made(f"{os_}_analysis_vm")) == [str(golden)]
        assert size(golden) == guest(8192, 4)
        assert started(dom0.made(f"setup_hooks_{os_}")) == [str(template)]
        assert size(golden) == size(template) == guest(8192, 4)
    assert not (dom0.repo / "state/xen-vms/platform.cfg").exists()


def test_a_host_with_16_gb_and_4_cpus_needs_makefile_local_only(dom0):
    dom0.xl(16384, 4096)
    dom0.made("xen", *SMALL)
    assert dom0.boot_line() == BOOT_LINE.replace("8192M", "4096M").replace("dom0_max_vcpus=8", "dom0_max_vcpus=1")

    platform = dom0.repo / "state/xen-vms/platform.cfg"
    xl = dom0.tmp / "bin/xl"
    xl.write_text(xl.read_text().replace('case "$1" in', 'case "$1" in domid) exit 1;;'))      # it is down
    for target in ("web_vm", "sandboxd"):
        platform.unlink(missing_ok=True)
        assert started(dom0.made(target, *SMALL, "INJECTION_HEADROOM := 150")) == [str(platform)]
        assert size(platform) == {"memory": 3072, "maxmem": 3072, "vcpus": 1}
    lines = (ROOT / "misc/xen-vms/platform.cfg").read_text().splitlines()
    assert sum(a != b for a, b in zip(lines, platform.read_text().splitlines(), strict=True)) == 3, "and nothing else is another"
    assert dom0.environment()["SANDBOXD_INJECTION_HEADROOM"] == "150"

    for os_ in GUESTS:
        dom0.made(f"{os_}_analysis_vm", *SMALL)
        assert size(dom0.repo / f"state/xen-vms/{os_}.cfg") == guest(6144, 2)
        dom0.made(f"setup_hooks_{os_}", *SMALL)
        assert size(dom0.repo / f"state/xen-vms/{os_}_sandbox.cfg") == guest(6144, 2)
        need = required_mib(template_config(dom0.repo, f"{os_}_sandbox"))
        assert need == 6294 <= int(dom0.environment()["SANDBOXD_TOTAL_MIB"]) == 16384 - 4096 - 3072 - 2000


def test_the_platforms_config_can_have_one_of_the_two_sizes_and_another_name(dom0):
    other = dom0.tmp / "other.cfg"
    other.write_text("name = 'other'\nmemory=4096 # MiB\n")
    dom0.made("web_vm", "PLATFORM_VCPUS := 2", cfg=str(other))
    assert (dom0.repo / "state/xen-vms/other.cfg").read_text() == "name = 'other'\nmemory=4096 # MiB\nvcpus = 2\n"
    dom0.made("web_vm", "PLATFORM_MIB := 3072", cfg=str(other))
    assert (dom0.repo / "state/xen-vms/other.cfg").read_text() == "name = 'other'\nmemory=3072 # MiB\n"


@pytest.mark.parametrize("os_", GUESTS)
def test_the_golden_guest_follows_a_size_that_was_changed_after_it_was_made(dom0, os_):
    """Golden guest and template must agree, and nobody should have to edit a file for it."""
    golden = dom0.repo / f"state/xen-vms/{os_}.cfg"
    dom0.made(f"{os_}_analysis_vm")
    before = golden.read_text()
    dom0.made(f"modify_{os_}")
    assert golden.read_text() == before
    assert started(dom0.made(f"modify_{os_}", "GUEST_MIB := 5120")) == [str(golden)]
    assert size(golden) == guest(5120, 4)
    dom0.made(f"setup_hooks_{os_}", *SMALL)
    assert size(golden) == size(dom0.repo / f"state/xen-vms/{os_}_sandbox.cfg") == guest(6144, 2)
    assert golden.read_text().replace("6144", "8192").replace("vcpus = 2", "vcpus = 4") == before, "only the size changed"


@pytest.mark.parametrize("os_", GUESTS)
def test_a_golden_guest_from_before_starts_with_its_own_config(dom0, os_):
    """On a Dom0 set up before 2026-12-31 the host's own configs are in misc/xen-vms/, and stay as they are."""
    own = dom0.repo / f"misc/xen-vms/{os_}.cfg"
    own.write_text("name = 'mine'\n")
    assert started(dom0.made(f"modify_{os_}", *SMALL)) == [str(own)]
    assert own.read_text() == "name = 'mine'\n"


@pytest.mark.parametrize("name", ["DOM0_MIB", "DOM0_VCPUS", "PLATFORM_MIB", "PLATFORM_VCPUS", "GUEST_MIB", "GUEST_VCPUS", "INJECTION_HEADROOM"])
@pytest.mark.parametrize("value", ["", "0", "8G", "4096 8192", "-1", "4.5", "$$(id)"])
def test_a_size_is_one_number(dom0, name, value):
    if value == "" and name in ("PLATFORM_MIB", "PLATFORM_VCPUS", "INJECTION_HEADROOM"):
        assert started(dom0.made("modify_ubuntu", f"{name} :=")), "empty is the default of these"
        return
    done = dom0.make("modify_ubuntu", f"{name} := {value}")
    assert done.returncode != 0 and f"{name} must be a number" in done.stderr
    assert done.did == []


@pytest.mark.parametrize("seconds", ["1", "9", "10", "42", "59"])
def test_a_headroom_that_sandboxd_would_refuse_is_refused_by_make(dom0, seconds):
    """`make sandboxd` gave the worker a new token and wrote the environment, and the daemon did not start with it."""
    env = dom0.tmp / "host/etc/sandboxd/sandboxd.env"
    env.write_text("WORKER_TOKEN=before\n")
    done = dom0.make("sandboxd", f"INJECTION_HEADROOM := {seconds}   # seconds")
    assert done.returncode != 0 and f"INJECTION_HEADROOM must be at least 60 seconds, not '{seconds}'" in done.stderr
    assert done.did == [] and env.read_text() == "WORKER_TOKEN=before\n"


@pytest.mark.parametrize("seconds", ["60", "61", "100", "120", "590"])
def test_make_and_sandboxd_agree_on_the_least_headroom(dom0, seconds):
    dom0.made("sandboxd", f"INJECTION_HEADROOM := {seconds}")
    assert dom0.environment()["SANDBOXD_INJECTION_HEADROOM"] == seconds
    code = "import sandboxd.config as c; print(c.INJECTION_HEADROOM)"
    for value, accepted in ((seconds, True), ("59", False)):
        run = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={"SANDBOXD_INJECTION_HEADROOM": value}, capture_output=True, text=True)
        assert (run.returncode == 0) is accepted, run.stderr


# --- too small ----------------------------------------------------------------------------------

@pytest.mark.parametrize("total, dom0_mib, settings, need, left", [
    (16384, 8192, (), 8342, 2096),
    (16384, 4096, SMALL[:4], 8342, 7216),
    (16384, 4096, ("GUEST_MIB := 6144", "PLATFORM_MIB := 4096", "GUEST_VCPUS := 2"), 6294, 6192),
    (8192, 8192, (), 8342, 0),
    (4096 + 3072 + 2000 + 6293, 4096, SMALL, 6294, 6293),
], ids=["today's values", "only the guest is too large", "only the platform is", "nothing left", "one MiB short"])
def test_a_host_where_no_guest_fits_is_refused_before_anything_is_built(dom0, total, dom0_mib, settings, need, left):
    dom0.xl(total, dom0_mib)
    done = dom0.make("sandboxd", *settings)
    assert done.returncode != 0
    assert f"One needs {need} MiB, and {left} MiB are there" in done.stderr
    for part in (f"= {total} in all", f"- {dom0_mib} that Dom0 has", "GUEST_MIB", "PLATFORM_MIB", "Makefile.local"):
        assert part in done.stderr
    assert not [line for line in done.did if not line.startswith(("python3 ", "xl info", "xl list", "ssh "))], done.did
    assert not (dom0.tmp / "host/etc/sandboxd/sandboxd.env").exists()


def test_exactly_one_guest_is_enough(dom0):
    dom0.xl(4096 + 3072 + 2000 + 6294, 4096)
    dom0.made("sandboxd", *SMALL)
    assert dom0.environment()["SANDBOXD_TOTAL_MIB"] == "6294"


def test_a_platform_that_still_runs_with_its_old_size_counts_with_that(dom0):
    """What somebody does after the refusal: a smaller PLATFORM_MIB, and make again. The platform is up, with 4096."""
    dom0.xl(16384, 4096, platform=4096)
    done = dom0.make("sandboxd", *SMALL)
    assert done.returncode != 0
    assert "One needs 6294 MiB, and 6192 MiB are there" in done.stderr and "xl shutdown platform" in done.stderr
    dom0.xl(16384, 4096, platform=3072)
    dom0.made("sandboxd", *SMALL)
    assert dom0.environment()["SANDBOXD_TOTAL_MIB"] == "7216"


def test_the_guests_that_are_saved_decide_and_one_that_fits_is_enough(dom0):
    """A setting that no guest was made with yet makes none of them smaller."""
    dom0.xl(16384, 4096)
    for os_ in GUESTS:
        dom0.made(f"{os_}_analysis_vm"), dom0.made(f"setup_hooks_{os_}")
        (dom0.repo / f"state/{os_}_sandbox.bak").write_text("saved")
    done = dom0.make("sandboxd", *SMALL)
    assert done.returncode != 0 and "One needs 8342 MiB" in done.stderr and "_sandbox.cfg, which make setup_hooks_* writes" in done.stderr
    dom0.made("setup_hooks_ubuntu", *SMALL)
    dom0.made("sandboxd", *SMALL)


# --- the checkout -------------------------------------------------------------------------------

@pytest.mark.parametrize("settings", [(), SMALL], ids=["today's sizes", "a small host"])
def test_git_status_stays_clean_after_every_target(dom0, settings):
    dom0.xl(32000, 4096)
    for target in EVERY:
        if target == "sandboxd":        # also where Xen was built before `make xen` said it
            git(dom0.repo, "config", "--unset", "submodule.drakvuf.ignore")
        dom0.made(target, *settings)
        # What the builds leave below drakvuf: files they patched, submodules at another commit, new files
        if target in ("xen", "sandboxd"):
            (dom0.repo / "drakvuf/xen/Config.mk").write_text("patched\n")
            (dom0.repo / "drakvuf/build").write_text("new\n")
            git(dom0.repo / "drakvuf/volatility3", "commit", "-q", "--allow-empty", "-m", "pull request 650")
        assert dom0.status() == "", target
    assert {file.name for file in (dom0.repo / "state/xen-vms").glob("*.cfg")} - {"platform.cfg"} == {
        f"{os_}{kind}.cfg" for os_ in GUESTS for kind in ("", "_sandbox")}

    git(dom0.repo / "drakvuf", "commit", "-q", "--allow-empty", "-m", "another commit of the engine")
    assert dom0.status() == " M drakvuf\n", "that is not the build's doing, and shows"


@pytest.mark.parametrize("place", ["state/xen-vms", "misc/xen-vms"])
def test_the_display_cards_template_has_the_size_of_the_ordinary_one(dom0, place):
    """scripts/windows-gpu-template.sh, from its paths to the config it writes. The ordinary one is in the old place on a
    Dom0 set up before 2026-12-31."""
    script = (ROOT / "scripts/windows-gpu-template.sh").read_text()
    paths = re.search(r"^ROOT=.*?^CONFIG=[^\n]*\n", script, re.M | re.S)[0]
    write = re.search(r'^\{\n    sed .*?^\} > "\$CONFIG"\n', script, re.M | re.S)[0]
    ordinary = (ROOT / "misc/xen-vms/windows_sandbox.cfg").read_text().replace("= 8192", "= 6144").replace("vcpus = 4", "vcpus = 2")
    (dom0.repo / place / "windows_sandbox.cfg").write_text(ordinary)
    subprocess.run(["bash", "-c", f"set -euo pipefail\n{paths}VIDEO=1\n{write}", dom0.repo / "scripts/windows-gpu-template.sh"], check=True)
    assert size(dom0.repo / "state/xen-vms/windows_gpu_sandbox.cfg") == guest(6144, 2)
    assert "gpu" not in dom0.status()


def test_the_targets_above_are_all_that_write_into_the_checkout():
    """A new target that names a config, or a directory that git sees, has to be in EVERY. setup_hooks_windows_gpu writes by
    its script, tested above."""
    from sandboxd.tests.test_makefile_platform_owner import targets
    writes = {name for name, recipe in targets().items() if re.search(r"XEN_VMS|GOLDEN|PLATFORM_SIZE|git submodule|GUEST_FIRMWARE|profiles/", recipe)}
    assert writes == set(EVERY)


def test_only_these_tools_are_real():
    assert not set(REAL + TOOLS) & {"ssh", "scp", "xl", "sudo", "wget", "apt", "apt-get", "mount", "lvcreate"}
