"""No `make` target changes a platform by accident: not without an address, and not the platform of another host.

Until 2026-12-31 `VMADDR` defaulted to the address of the platform in use, so `make web_sandbox` on any other host wrote to
that one, and `make sandboxd` gave its worker a new token. The real recipes run here, from the first line to the last. Only
stand-ins are on PATH, and /etc, /opt, /var, /srv and /mnt are directories of the test.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MAKEFILE = (ROOT / "Makefile").read_text()
ADDRESS = "10.0.0.2"
TOKEN = "t" * 43
#: What Dom0's checkout is at
COMMIT = "c" * 40
#: What each target that writes to the platform sends it, in order. "ssh" and "scp" are told apart by what they hold
WRITES = {
    "web_sandbox": ["apt install -y postgresql", "cat >> /etc/sandbox_platform/api.env", "systemctl restart sandbox-api"],
    "sandboxd": ["tls/ca.crt", "tls/dom0-lab.crt", "tls/dom0-lab.key", "create_worker.py dom0-1 --rotate"],
    "win_installers_mirror": ["install -d -m 755", *["7z.exe.part", "chmod 644"], *["office.exe.part", "chmod 644"],
                              "win-installers-mirror.conf"],
}
#: And those that need the address for something else
NEED_IT_TOO = ["web_vm", "win_installers", "windows_analysis_vm", "platform_is_ours"]
REAL = ("awk", "cat", "chmod", "cmp", "cp", "cut", "grep", "head", "install", "mkdir", "mv", "rm", "sed", "sha256sum", "touch", "uname")
LOGGED = ("apt", "apt-get", "autoreconf", "git", "make", "meson", "ninja", "openssl", "ovs-vsctl", "patch", "python3", "sh",
          "systemctl")

pytestmark = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("make")), reason="no bash or no make")


def targets() -> dict[str, str]:
    """{target: its recipe}"""
    return {name: recipe for name, recipe in re.findall(r"^([a-z_]+):(?!=)[^\n]*\n((?:(?:[ \t].*|#.*|)\n)*)", MAKEFILE + "\n", re.M)}


class Host:
    """A Dom0 with a checkout, and the platform that answers on ADDRESS."""

    def __init__(self, tmp: Path, machine: str = "a" * 32, makefile: str = MAKEFILE):
        self.tmp, self.repo, self.log = tmp, tmp / "repo", tmp / "log"
        self.owner = tmp / "platform" / "drakvuf-dom0"
        self.down = tmp / "down"
        bin_ = tmp / "bin"
        for made in (bin_, self.repo / "scripts", self.repo / "misc/iso/win-installers", self.repo / "drakvuf/libvmi",
                     self.repo / "drakvuf/volatility3", self.repo / ".venv-sandboxd/bin", self.owner.parent,
                     *(tmp / "host" / name for name in ("etc/tor", "etc/lvm", "etc/systemd/system", "etc/sandboxd/tls",
                                                         "opt/fakenet-ng/bin", "mnt/platform/etc"))):
            made.mkdir(parents=True, exist_ok=True)
        # The counts of FakeNet's patch need an installed FakeNet. test_fakenet_shared.py has them
        makefile = "".join(line for line in makefile.splitlines(True) if not line.startswith('\ttest "$$(grep -c'))
        (self.repo / "Makefile").write_text(self._moved(makefile))
        (self.repo / "automation").mkdir()
        for file in (ROOT / "automation").iterdir():
            (self.repo / "automation" / file.name).symlink_to(file)
        (self.repo / "automation/win-installers.list").unlink()
        (self.repo / "automation/win-installers.list").write_text("# a comment\n7z.exe  00  https://vendor.test/7z.exe\n"
                                                                 "office.exe  00  https://vendor.test/office.exe\n")
        for name in ("7z.exe", "office.exe"):
            (self.repo / "misc/iso/win-installers" / name).write_text(name)
        (self.repo / "platform.cfg").write_text("memory = 4096\n")
        script = ROOT / "scripts/platform-owner.sh"
        if script.exists():
            self._program(self.repo / "scripts/platform-owner.sh",
                          script.read_text().replace("/etc/machine-id", f"{tmp}/host/etc/machine-id"))
        (tmp / "host/etc/machine-id").write_text(machine + "\n")
        (tmp / "host/etc/sandboxd/tls/ca.crt").write_text("ca\n")

        for tool in REAL:
            (bin_ / tool).symlink_to(shutil.which(tool))
        self.note = note = f'#!/bin/bash\nline="${{0##*/}} $*"; printf "%s\\n" "${{line//$\'\\n\'/ }}" >> {self.log}\n'
        for path in (*(bin_ / tool for tool in LOGGED if tool != "git"), self.repo / "drakvuf/libvmi/configure", self.repo / ".venv-sandboxd/bin/pip",
                     tmp / "host/opt/fakenet-ng/bin/pip", tmp / "host/opt/fakenet-ng/bin/python"):
            self._program(path, note)
        self._program(bin_ / "git", f'{note}case "$*" in *" rev-parse "*) [ -z "$NO_COMMIT" ] || exit 128; echo {COMMIT};; esac\n')
        self._program(bin_ / "ninja", f"{note}rm -f {self.down}\n")        # the machine that was starting is up by now
        # The memory that clones may have is worked out for real: test_makefile_size.py
        shutil.copy(ROOT / "scripts/host-size.py", self.repo / "scripts/host-size.py")
        (self.repo / "sandboxd").symlink_to(ROOT / "sandboxd")
        self._program(bin_ / "python3", f'{note}case "$1" in */host-size.py) exec {sys.executable} "$@";; esac\n')
        self.xl(32000, 8192)
        # web_vm: no platform yet, and the pool is there. Nothing else is done, except to write the owner
        self._program(bin_ / "sudo", note + 'case "$1" in lvs) [ "$2" = vg-root/thinpool ];; */platform-owner.sh) "$@";; esac\n')
        self._program(bin_ / "wget", note + 'while [ "$1" != -O ]; do shift; done\n'
                                            f'if [ "$2" = - ]; then cat "{self.repo}/misc/iso/win-installers/${{3##*/}}"; else echo new > "$2"; fi\n')
        # The question whose platform it is, and its answer, are carried out. What else is sent is only written down. As the
        # real one, it takes the rest of its input when it is not told to leave it
        refused = f'[ ! -e {self.down} ] || {{ echo "ssh: connect to host: No route to host" >&2; exit 255; }}\n'
        self.asked = ("#!/bin/bash\n" + refused + "leave=\nwhile [[ $1 == -* ]]; do\n  case $1 in -n) leave=1;; -o) shift;; esac; shift\ndone\n"
                      f'where=$1; shift; line="$*"; own=/etc/drakvuf-dom0\n'
                      f'if [[ $line == *$own* ]]; then exec bash -c "${{line//$own/{self.owner}}}"; fi\n'
                      f'printf "%s\\n" "ssh $where ${{line//$\'\\n\'/ }}" >> {self.log}\n')
        self._program(bin_ / "ssh", self.asked + '[ -n "$leave" ] || cat > /dev/null\n'
                      f'case $line in *--rotate*) echo "  WORKER_TOKEN={TOKEN}";; esac\n')
        (bin_ / "bash").symlink_to("/bin/bash")
        self._program(bin_ / "scp", note + refused + 'case "${@: -1}" in *:*) ;; *) echo file > "${@: -1}";; esac\n')
        if not os.access(bin_ / "ssh", os.X_OK):
            pytest.skip("no file in the temporary directory can be run here (noexec): set TMPDIR")

    def xl(self, total: int, dom0: int, **running: int) -> None:
        """An `xl` for a host with that much memory, its Dom0's, and that of the domains that run."""
        domains = "".join(f"{name} {n} {mib} 4 -b---- 1.0\\n" for n, (name, mib) in enumerate({"Domain-0": dom0, **running}.items()))
        self._program(self.tmp / "bin/xl", f'{self.note}case "$1" in info) echo "total_memory : {total}";; '
                                           f'list) printf "Name ID Mem VCPUs State Time(s)\\n{domains}";; esac\n')

    def _moved(self, text: str) -> str:
        return re.sub(r"(?<![\w$).}/])/(?=(?:etc|opt|var|srv|mnt)\b)", f"{self.tmp}/host/", text)

    @staticmethod
    def _program(path: Path, text: str) -> None:
        path.unlink(missing_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def make(self, target: str, *settings: str, address: str | None = ADDRESS, env: dict | None = None):
        """What the target did: `did` is every command, `sent` what went to the platform. A setting with `:=` is one of
        Makefile.local, the others are on the command line."""
        self.log.write_text("")
        local = [f"VMADDR := {address}/24"] if address is not None else []
        local += ["CFG := platform.cfg", "RSA_KEY := ssh-ed25519 AAAA t", *(s for s in settings if ":=" in s)]
        (self.repo / "Makefile.local").write_text("\n".join(local) + "\n")
        done = subprocess.run([shutil.which("make"), "--no-print-directory", "-C", str(self.repo), target, *(s for s in settings if ":=" not in s)],
                              env={"PATH": str(self.tmp / "bin"), "HOME": str(self.tmp), **(env or {})}, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120)
        # make itself asks git for the commit when it reads the recipe
        done.did = [line.replace(f"{self.tmp}/host/", "/") for line in self.log.read_text().splitlines() if "rev-parse" not in line]
        done.sent = [line for line in done.did if line.startswith(("ssh ", "scp "))]
        return done


def assert_complete(target: str, done) -> None:
    assert done.returncode == 0, done.stderr[-2000:]
    assert len(done.sent) == len(WRITES[target]), done.sent
    for line, part in zip(done.sent, WRITES[target]):
        assert part in line and ADDRESS in line, (part, line[:300])


@pytest.fixture
def host(tmp_path):
    return Host(tmp_path)


CONFIRM = f"CONFIRM_PLATFORM={ADDRESS}"


@pytest.fixture
def another(tmp_path_factory, host):
    """The platform was set up by a host with the same name: only the machine is another."""
    first = Host(tmp_path_factory.mktemp("another"), machine="b" * 32)
    said = subprocess.run([first.repo / "scripts/platform-owner.sh", "name"], env={"PATH": str(first.tmp / "bin")}, capture_output=True, text=True, check=True).stdout
    host.owner.write_text(said)
    return said


# --- the address --------------------------------------------------------------------------------

def test_every_target_that_reaches_the_platform_is_tested_here():
    """The lists above, from the Makefile: a new target fails here until it has its own tests."""
    reach = {name for name, recipe in targets().items() if re.search(r"^\s*[^#\s].*\b(?:ssh|scp)\b.*\$\(VMIP\)", recipe, re.M)}
    assert reach == set(WRITES)


@pytest.mark.parametrize("address", [None, ""], ids=["unset", "empty"])
@pytest.mark.parametrize("target", [*WRITES, *NEED_IT_TOO])
def test_without_an_address_nothing_runs(host, target, address):
    settings = [] if address is None else ["VMADDR :="]
    done = host.make(target, *settings, address=None)
    assert done.returncode != 0
    assert "Makefile.local" in done.stderr and "VMADDR := " in done.stderr
    assert done.did == []


def test_the_mirror_needs_the_address_also_when_the_installers_have_another_source(host):
    (host.repo / "misc/iso/win-installers/7z.exe").unlink()
    done = host.make("win_installers_mirror", "INSTALLERS_MIRROR := https://mirror.test", address=None)
    assert done.returncode != 0 and "VMADDR := " in done.stderr
    assert done.did == [], "it downloaded the installers first"


def test_the_installers_need_no_platform_when_the_mirror_is_turned_off(host):
    """And say so, instead of leaving the lab's mirror for the vendors in silence."""
    (host.repo / "misc/iso/win-installers/7z.exe").unlink()
    assert "INSTALLERS_MIRROR :=" in host.make("win_installers", address=None).stderr
    done = host.make("win_installers", "INSTALLERS_MIRROR :=", address=None)
    assert done.returncode == 0, done.stderr
    assert [line.split()[-1] for line in done.did] == ["https://vendor.test/7z.exe"]
    (host.repo / "misc/iso/win-installers/7z.exe").unlink()
    done = host.make("win_installers")
    assert [line.split()[-1] for line in done.did] == [f"https://{ADDRESS}:9100/win-installers/7z.exe"]


@pytest.mark.parametrize("target", sorted(set(targets()) - set(WRITES) - set(NEED_IT_TOO)))
def test_the_other_targets_run_without_an_address(host, target):
    done = host.make(target, "--dry-run", address=None)
    assert done.returncode == 0, done.stderr
    assert "VMADDR" not in done.stderr


# --- whose platform it is -----------------------------------------------------------------------

@pytest.mark.parametrize("target", WRITES)
def test_the_platform_of_another_host_is_refused_before_the_first_write(host, another, target):
    done = host.make(target)
    assert done.returncode != 0
    assert done.did == [], "nothing at all runs, here or there"
    assert host.owner.read_text() == another
    assert "another host" in done.stderr and CONFIRM in done.stderr


@pytest.mark.parametrize("target", WRITES)
def test_the_platform_of_another_host_is_changed_when_it_is_confirmed_and_stays_its_own(host, another, target):
    """Otherwise the host it belongs to would be the one that is refused afterwards."""
    assert_complete(target, host.make(target, CONFIRM))
    assert host.owner.read_text() == another
    assert host.make(target).did == [], "it was confirmed for one run"


@pytest.mark.parametrize("target", WRITES)
def test_a_platform_that_names_no_host_is_confirmed_once(host, target):
    done = host.make(target)
    assert done.returncode != 0 and done.did == [] and not host.owner.exists()
    assert "does not say" in done.stderr and CONFIRM in done.stderr

    confirmed = host.make(target, CONFIRM)
    assert_complete(target, confirmed)
    assert host.owner.exists()
    again = host.make(target)
    assert_complete(target, again)
    assert again.sent == confirmed.sent and sorted(again.did) == sorted(confirmed.did)


@pytest.mark.parametrize("target", WRITES)
@pytest.mark.parametrize("settings, env", [(["CONFIRM_PLATFORM=10.0.0.3"], {}), (["CONFIRM_PLATFORM=1"], {}), (["CONFIRM_PLATFORM="], {}),
                                           ([f"CONFIRM_PLATFORM := {ADDRESS}"], {}), ([], {"CONFIRM_PLATFORM": ADDRESS})],
                         ids=["another address", "yes", "empty", "Makefile.local", "environment"])
def test_only_this_address_on_the_command_line_confirms(host, another, target, settings, env):
    """What stands in a file or in the environment was not said for this run."""
    done = host.make(target, *settings, env=env)
    assert done.returncode != 0 and done.did == []


@pytest.mark.parametrize("said", ["", "\n", "two\nlines\n", "\x1b[2J" + "x" * 5000, "$(touch /tmp/x) `id`"], ids=["empty", "blank", "lines", "long", "shell"])
def test_an_owner_that_cannot_be_read_is_not_this_host(host, said):
    host.owner.write_text(said)
    done = host.make("web_sandbox")
    assert done.returncode != 0 and done.did == [] and CONFIRM in done.stderr
    assert "\x1b" not in done.stderr and "x" * 400 not in done.stderr.split("whose platform")[-1]


@pytest.mark.parametrize("target", ["web_sandbox", "win_installers_mirror"])
def test_a_platform_that_does_not_answer_is_not_written_to(host, target):
    host.down.touch()
    done = host.make(target, CONFIRM)
    assert done.returncode != 0 and done.did == []
    assert "No route to host" in done.stderr


def test_sandboxd_asks_again_a_platform_that_was_still_starting(host, another):
    """It starts the platform's machine itself, and needs it an hour later."""
    host.down.touch()
    done = host.make("sandboxd")
    assert done.returncode != 0 and "another host" in done.stderr
    assert any(line.startswith("ninja") for line in done.did), "it went on, as before"
    assert done.sent == [], "and still stopped before it took the certificates and changed the token"

    host.down.touch()
    assert_complete("sandboxd", host.make("sandboxd", CONFIRM))
    host.owner.unlink()
    host.down.touch()
    assert_complete("sandboxd", host.make("sandboxd", CONFIRM))
    assert host.owner.exists()


@pytest.mark.parametrize("target", WRITES)
def test_the_platform_that_web_vm_builds_is_this_hosts(host, tmp_path, target):
    keyring = tmp_path / "debian.gpg"
    keyring.write_text("keys")
    done = host.make("web_vm", f"DEBIAN_KEYRING={keyring}")
    assert done.returncode == 0, done.stderr
    steps = [line.split()[1].rsplit("/", 1)[-1] for line in done.did if line.startswith("sudo ")]
    assert steps.index("chroot") < steps.index("platform-owner.sh") < steps.index("umount")
    shutil.copy(tmp_path / "host/mnt/platform/etc/drakvuf-dom0", host.owner)
    assert_complete(target, host.make(target))


def test_it_can_be_asked_without_changing_anything(host, another):
    """Before the API is stopped for a `make web_sandbox` (docs/DEVELOPING.md, section 5)."""
    assert host.make("platform_is_ours").returncode != 0
    host.owner.unlink()
    assert host.make("platform_is_ours").returncode != 0 and not host.owner.exists()
    assert host.make("platform_is_ours", CONFIRM).returncode == 0 and host.owner.exists()
    done = host.make("platform_is_ours")
    assert done.returncode == 0 and "is this host's platform" in done.stderr and done.did == []


def test_the_machine_id_itself_is_not_given_away(host):
    """machine-id(5): it is confidential. The platform is the less trusted of the two."""
    host.make("web_sandbox", CONFIRM)
    assert "a" * 32 not in host.owner.read_text()


# --- the worker's name --------------------------------------------------------------------------

@pytest.mark.parametrize("settings, name", [([], "dom0-1"), (["WORKER_ID := lab-2"], "lab-2")])
def test_the_worker_has_one_name_everywhere(host, settings, name):
    web = host.make("web_sandbox", *settings, CONFIRM)
    assert f"create_worker.py {name} 2>&1" in web.sent[-1] and f"worker {name} exists already" in web.sent[-1]
    done = host.make("sandboxd", *settings)
    assert f"create_worker.py {name} --rotate" in done.sent[-1]
    env = (host.tmp / "host/etc/sandboxd/sandboxd.env").read_text().splitlines()
    assert f"SANDBOXD_WORKER_ID={name}" in env and f"WORKER_TOKEN={TOKEN}" in env


@pytest.mark.parametrize("name", ["", "two words"])
def test_a_worker_needs_a_name(host, name):
    done = host.make("sandboxd", f"WORKER_ID={name}", CONFIRM)
    assert done.returncode != 0 and "WORKER_ID" in done.stderr and done.did == []
