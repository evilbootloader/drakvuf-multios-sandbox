"""A package manager is one by the program the kernel runs, for as long as it runs it -- not by a name the
sample chose, nor for what the process did before.

A record has two names for a program: FileName, what execve was given, and ImagePathName, the kernel's d_path of what then
runs (procmon/linux.cpp execve_ret_cb). The behaviour's process_name is the last FileName's, for the process's whole life."""
from __future__ import annotations

import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_signatures_linux import (  # noqa: F401  (fresh_loader is a fixture)
    NR, Trace, cape_analysis, fresh_loader, matched, needs_tree,
)

pytestmark = needs_tree
NR.update({"rename": 82, "symlink": 88, "getdents64": 217, "readlink": 89, "utimensat": 280, "openat": 257, "mount": 165})

SAMPLE = "/home/user/Desktop/s"
CRON, SSHD = "/etc/cron.d/update", "/usr/sbin/sshd"


def run(trace, tmp_path):
    (tmp_path / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in trace.records))
    results = cape_analysis.run_cape(PostprocessContext(tmp_path, PostprocessingConfig(), TargetOs.UBUNTU),
                                     CapeConfigSection(capa=False, compress_trace=False))
    assert results["statistics"]["signature_failures"] == []
    return {name: s for name, s in matched(results).items() if name.startswith("linux_")}


def execs(trace, on, filename, cmdline, image=None, env="PWD=/", cwd="/"):
    """`filename` is execve's argument, `image` the program the kernel runs for it. Cwd as procmon prints it: a relative
    word of the command line starts there, and never at PWD (linux_paths)."""
    image = image or filename
    trace._record("procmon", on, "do_execveat_common", CommandLine=cmdline, ImagePathName=image, FileName=filename,
                  ouid=0, osuid=0, oeuid=0, suid=0, euid=0, interp=image, Environment=env, Cwd=cwd)
    trace.names[on] = image


def runs(trace, child, filename, cmdline, image=None, by=None, env="PWD=/", cwd="/"):
    trace.clone(by or trace.pid, child)
    execs(trace, child, filename, cmdline, image, env, cwd)
    return child


def writes(trace, path, on=None):
    trace.open(path, flags="0x241", ret="0x4", on=on)


def renames(trace, old, new, on=None):
    trace.syscall("rename", on=on, oldpath=old, newpath=new, filetracer={"FileName": old, "newpath": new})


def unpacks(trace, on, *paths):
    """dpkg: each file under a new name, then renamed over the old one."""
    for path in paths:
        writes(trace, path + ".dpkg-new", on=on)
        renames(trace, path + ".dpkg-new", path, on=on)


def persists(trace, on=None):
    writes(trace, CRON, on)
    writes(trace, SSHD, on)


BOTH = {"linux_persistence_cron", "linux_system_binary_modification"}


def says(signatures, path):
    """Any signature whose evidence names the file."""
    return sorted(name for name, s in signatures.items() if path in json.dumps(s["data"]))


# --- controls: pass on HEAD, and must go on passing ---------------------------------------------------------------------

def test_control_the_sample_under_its_own_name(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    persists(trace)
    assert BOTH <= set(run(trace, tmp_path))


# A package with something for many of the signatures: a daemon with a unit, an init script, a cron job, a library, a PAM
# profile, a udev rule, a shell profile, completions, log rotation, a desktop entry.
PACKAGE = (
    "/usr/sbin/food", "/usr/bin/foo", "/usr/lib/x86_64-linux-gnu/libfoo.so.1.0.0", "/lib/systemd/system/foo.service",
    "/etc/init.d/foo", "/etc/cron.d/foo", "/etc/cron.daily/foo", "/etc/pam.d/foo", "/lib/udev/rules.d/60-foo.rules",
    "/etc/profile.d/foo.sh", "/usr/share/bash-completion/completions/foo", "/etc/logrotate.d/foo",
    "/usr/share/applications/foo.desktop", "/etc/apt/apt.conf.d/50foo", "/etc/ld.so.conf.d/foo.conf",
    "/etc/NetworkManager/dispatcher.d/foo", "/etc/update-motd.d/90-foo", "/etc/sudoers.d/foo", "/etc/modprobe.d/foo.conf",
    "/etc/xdg/autostart/foo.desktop", "/etc/sysctl.d/60-foo.conf", "/etc/security/limits.d/foo.conf",
    "/etc/modules-load.d/foo.conf", "/usr/lib/python3/dist-packages/foo.pth")
DPKG_OWN = ("/var/lib/dpkg/status", "/var/lib/dpkg/info/foo.postinst", "/var/lib/dpkg/info/foo.list")


def dpkg_installs(trace, pid, package, by, name="dpkg"):
    """dpkg over one .deb: unpacks, with a dpkg-deb for the data, and configures with a second dpkg."""
    dpkg = f"/usr/bin/{name}"       # `name` other than dpkg: what the exemption keeps away (scratch/measure_11.py)
    runs(trace, pid, dpkg, f"{dpkg} --status-fd 20 --unpack {package}", "/usr/bin/dpkg", by=by)
    runs(trace, pid + 1, "/usr/bin/dpkg-deb", f"dpkg-deb --fsys-tarfile {package}", by=pid)
    trace.open(package, on=pid + 1)
    trace.clone(pid, pid + 2)                           # a dpkg that never execs
    unpacks(trace, pid, *PACKAGE, *DPKG_OWN)
    unpacks(trace, pid + 2, "/usr/lib/foo/helper")
    runs(trace, pid + 3, dpkg, f"{dpkg} --status-fd 20 --configure foo", "/usr/bin/dpkg", by=by)
    unpacks(trace, pid + 3, "/etc/cron.d/foo", "/var/lib/dpkg/status")
    postinst = "/var/lib/dpkg/info/foo.postinst"
    runs(trace, pid + 4, postinst, f"/bin/sh {postinst} configure", "/usr/bin/dash", by=pid + 3)


def apt_installs(trace, pid, by, name="dpkg", source="http"):
    """`apt-get install -y foo` from the guest's own sources."""
    runs(trace, pid, "/usr/bin/apt-get", "apt-get install -y foo", by=by)
    writes(trace, "/var/lib/dpkg/lock-frontend", on=pid)
    runs(trace, pid + 1, f"/usr/lib/apt/methods/{source}", f"/usr/lib/apt/methods/{source}", by=pid)
    writes(trace, "/var/cache/apt/archives/partial/foo_1_amd64.deb", on=pid + 1)
    renames(trace, "/var/cache/apt/archives/partial/foo_1_amd64.deb", "/var/cache/apt/archives/foo_1_amd64.deb", on=pid)
    dpkg_installs(trace, pid + 10, "/var/cache/apt/archives/foo_1_amd64.deb", by=pid, name=name)


# Not exempt before either: it reads no PathSignature, and this package has a file for modprobe
ALWAYS = {"linux_kernel_module_load"}


def quiet(signatures):
    """The signatures that name a file only the package manager wrote."""
    return sorted({name for path in (*PACKAGE, *DPKG_OWN, "/usr/lib/foo/helper") for name in says(signatures, path)}
                  - ALWAYS)


def test_control_a_package_from_the_guests_own_sources(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    apt_installs(trace, 200, by=trace.pid)
    assert quiet(run(trace, tmp_path)) == []


def test_control_a_vendors_package_the_script_downloaded(tmp_path, fresh_loader):
    """What an installer script does: fetch one .deb and give it to dpkg. At most one signature may say so."""
    trace = Trace(image=SAMPLE)
    runs(trace, 150, "/usr/bin/wget", "wget -O /tmp/foo.deb https://vendor.example/foo.deb")
    writes(trace, "/tmp/foo.deb", on=150)
    dpkg_installs(trace, 200, "/tmp/foo.deb", by=trace.pid)
    assert len(quiet(run(trace, tmp_path))) <= 1


def test_control_a_vendors_source_the_script_added(tmp_path, fresh_loader):
    """get-docker.sh and its kind: a key, a sources.list.d entry, then apt-get install."""
    trace = Trace(image=SAMPLE)
    writes(trace, "/etc/apt/keyrings/vendor.asc")
    writes(trace, "/etc/apt/sources.list.d/vendor.list")
    apt_installs(trace, 200, by=trace.pid)
    assert len(quiet(run(trace, tmp_path))) <= 1


# --- (a) submitted, (b) copied or linked, (c) exec'd at the end ---------------------------------------------

@pytest.mark.parametrize("path", ["/home/user/Desktop/dpkg", "/tmp/dpkg", "/root/yum", "/home/user/apt"])
def test_a_sample_named_as_a_package_manager(tmp_path, fresh_loader, path):
    trace = Trace(image=path)
    persists(trace)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_link_named_as_a_package_manager(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    trace.syscall("symlink", target=SAMPLE, linkpath="/home/user/apt")
    execs(trace, trace.pid, "/home/user/apt", "/home/user/apt", image=SAMPLE)
    persists(trace)
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("last", ["/usr/bin/dpkg", "/usr/bin/apt"])
def test_the_real_one_run_as_the_last_act(tmp_path, fresh_loader, last):
    trace = Trace(image=SAMPLE)
    persists(trace)
    execs(trace, trace.pid, last, f"{last} --version")
    assert BOTH <= set(run(trace, tmp_path))


def test_a_child_that_never_execs(tmp_path, fresh_loader):
    trace = Trace(image="/home/user/apt")
    trace.clone(trace.pid, 101)
    persists(trace, on=101)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_command_of_a_sample_named_as_one(tmp_path, fresh_loader):
    """Command lines are exempt by the same gate (CommandSignature)."""
    trace = Trace(image=SAMPLE)
    execs(trace, trace.pid, "/home/user/dpkg", "/home/user/dpkg -c systemctl enable evil.service", image="/home/user/dpkg")
    assert "linux_persistence_systemd" in run(trace, tmp_path)


# --- a genuine one the sample steers. The report must say what it wrote, by whichever signature --------------

def test_a_genuine_one_with_the_samples_library(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/e.so")
    child = runs(trace, 101, "/usr/bin/dpkg", "dpkg --version", env="LD_PRELOAD=/tmp/e.so,PWD=/")
    persists(trace, on=child)
    assert says(run(trace, tmp_path), CRON)


def test_a_genuine_one_with_the_samples_package(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/x.deb")
    child = runs(trace, 101, "/usr/bin/dpkg", "/usr/bin/dpkg -i /tmp/x.deb")
    unpacks(trace, child, CRON, SSHD)
    found = run(trace, tmp_path)
    assert says(found, CRON) and says(found, SSHD)


def test_a_genuine_one_with_the_samples_source(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/etc/apt/sources.list.d/x.list")
    runs(trace, 101, "/usr/bin/apt-get", "apt-get install -y x")
    child = runs(trace, 102, "/usr/bin/dpkg", "/usr/bin/dpkg --unpack /var/cache/apt/archives/x.deb", by=101)
    unpacks(trace, child, CRON, SSHD)
    found = run(trace, tmp_path)
    assert says(found, CRON) and says(found, SSHD)


# --- process_tool, the same test over the names of ps, lsof, systemd-* ---------------------------------------

def sweeps(trace, on=None):
    """/proc walked six times through twenty-five processes: a bot's killer."""
    for _ in range(6):
        trace.open("/proc", ret="0x5", on=on)
        for pid in range(1000, 1025):
            trace.syscall("readlink", on=on, pathname=f"/proc/{pid}/exe", ret="0xfffffffffffffffe",
                          filetracer={"FileName": f"/proc/{pid}/exe"})


def test_control_a_killer_under_its_own_name(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    sweeps(trace)
    assert "linux_proc_killer_scan" in run(trace, tmp_path)


def test_control_the_guests_own_top(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    sweeps(trace, on=runs(trace, 101, "/usr/bin/top", "top -b"))
    assert "linux_proc_killer_scan" not in run(trace, tmp_path)


@pytest.mark.parametrize("path", ["/home/user/ps", "/home/user/lsof", "/home/user/systemd-update"])
def test_a_killer_named_as_a_process_tool(tmp_path, fresh_loader, path):
    trace = Trace(image=path)
    sweeps(trace)
    assert "linux_proc_killer_scan" in run(trace, tmp_path)


# --- more of the same: more ways to steer a genuine one, and more lists of names --------------------------------------------------

def test_the_samples_file_mounted_over_dpkg(tmp_path, fresh_loader):
    """d_path is then /usr/bin/dpkg too: the program's path alone does not tell."""
    trace = Trace(image=SAMPLE)
    trace.syscall("mount", source="/tmp/evil", target="/usr/bin/dpkg", filesystemtype="", mountflags="0x1000", data="0x0")
    persists(trace, on=runs(trace, 101, "/usr/bin/dpkg", "dpkg --version"))
    assert says(run(trace, tmp_path), CRON)


def test_the_samples_file_mounted_over_dpkg_by_a_relative_name(tmp_path, fresh_loader):
    """The mount point starts where the kernel's working directory is (linux_paths)."""
    trace = Trace(image=SAMPLE)
    trace.syscall("chdir", path="/usr/bin", filetracer={"FileName": "/usr/bin"})
    trace.syscall("mount", source="/tmp/evil", target="dpkg", filesystemtype="", mountflags="0x1000", data="0x0")
    persists(trace, on=runs(trace, 101, "/usr/bin/dpkg", "dpkg --version"))
    assert says(run(trace, tmp_path), CRON)


def test_the_samples_library_behind_a_decoy(tmp_path, fresh_loader):
    """A variable given twice: which one the loader takes is not for the report to guess (env_values)."""
    trace = Trace(image=SAMPLE)
    child = runs(trace, 101, "/usr/bin/dpkg", "dpkg --version",
                 env=["LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libc.so.6", "LD_PRELOAD=/tmp/e.so"])
    persists(trace, on=child)
    assert says(run(trace, tmp_path), CRON)


def test_a_genuine_one_the_sample_took_over(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    child = runs(trace, 101, "/usr/bin/dpkg", "dpkg --version")
    trace._record("ptracemon", trace.pid, "ptrace", Type="PTRACE_SETREGS", TargetPID=child, TargetProcessName="/usr/bin/dpkg")
    persists(trace, on=child)
    assert says(run(trace, tmp_path), CRON)


@pytest.mark.parametrize("name, signature, does", [
    ("firefox", "linux_browser_credentials", lambda t: t.open("/home/user/.mozilla/firefox/a.default/logins.json")),
    ("ssh", "linux_known_hosts_access", lambda t: t.open("/home/user/.ssh/known_hosts")),
    ("ping", "linux_icmp_socket", lambda t: t.syscall("socket", domain="0x2", type="0x3", protocol="0x1", ret="0x3")),
    ("mv", "linux_masquerade_daemon_name", lambda t: t.syscall("rename", oldpath="/tmp/a", newpath="/tmp/sshd")),
    ("tar", "linux_timestomp", lambda t: t.syscall("utimensat", dirfd="0xffffff9c", pathname="/tmp/a", times="0x7ffc1000",
                                                   flags="0x0", filetracer={"FileName": "/tmp/a"})),
])
@pytest.mark.parametrize("named", [False, True], ids=["control", "named"])
def test_other_lists_of_names(tmp_path, fresh_loader, name, signature, does, named):
    trace = Trace(image=f"/home/user/{name}" if named else SAMPLE)
    does(trace)
    assert signature in run(trace, tmp_path)


# --- linux_package_manager_steered: once, with the reason, and only for what the sample supplied -----------------------

STEERED = "linux_package_manager_steered"


def because(signatures):
    return [d["because"] for d in signatures[STEERED]["data"] if "because" in d]


def test_the_samples_own_package_is_said_once_with_what_it_installed(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/foo.deb")
    dpkg_installs(trace, 200, "/tmp/foo.deb", by=trace.pid)
    signatures = run(trace, tmp_path)
    assert quiet(signatures) == [STEERED]
    assert set(because(signatures)) == {"it wrote /tmp/foo.deb"} and signatures[STEERED]["severity"] == 2
    kinds = {d["as"]: d for d in signatures[STEERED]["data"] if "as" in d}
    assert "/etc/cron.d/foo" in kinds["linux_persistence_cron"]["files"]


def test_a_package_of_the_samples_that_replaces_sshd_is_severe(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/foo.deb")
    dpkg = "/usr/bin/dpkg"
    runs(trace, 200, dpkg, f"{dpkg} -i /tmp/foo.deb")
    unpacks(trace, 200, SSHD)
    signatures = run(trace, tmp_path)
    assert signatures[STEERED]["severity"] == 3 and SSHD in json.dumps(signatures[STEERED]["data"])


def test_a_package_that_adds_a_source_does_not_make_the_next_install_the_samples(tmp_path, fresh_loader):
    """A vendor's package from the guest's own sources brings its sources.list.d entry; the next install reads it."""
    trace = Trace(image=SAMPLE)
    apt_installs(trace, 200, by=trace.pid)
    runs(trace, 300, "/usr/bin/apt-get", "apt-get install -y bar", by=trace.pid)
    unpacks(trace, 300, "/etc/apt/sources.list.d/bar.list")
    apt_installs(trace, 400, by=trace.pid)
    assert STEERED not in run(trace, tmp_path)


def test_a_directory_with_the_name_of_a_package_is_not_the_package(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/foo/readme")
    apt_installs(trace, 200, by=trace.pid)
    assert STEERED not in run(trace, tmp_path)


def test_apt_told_by_its_environment_to_read_the_samples_configuration(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/apt.conf")
    runs(trace, 200, "/usr/bin/apt-get", "apt-get install -y foo", env="PWD=/,APT_CONFIG=/tmp/apt.conf")
    unpacks(trace, 200, CRON)
    assert because(run(trace, tmp_path)) == ["it wrote /tmp/apt.conf"]


def test_a_dpkg_the_sample_wrote_is_judged_as_the_sample(tmp_path, fresh_loader):
    """Not a package manager at all then: the signatures themselves say what it does."""
    trace = Trace(image=SAMPLE)
    writes(trace, "/usr/bin/dpkg")
    persists(trace, on=runs(trace, 200, "/usr/bin/dpkg", "dpkg --configure -a"))
    signatures = run(trace, tmp_path)
    assert BOTH <= set(signatures) and CRON in json.dumps(signatures["linux_persistence_cron"]["data"])


@pytest.mark.parametrize("cmdline", ["dpkg -i payload", "dpkg --unpack payload", "dpkg -iR payload"])
def test_a_package_file_without_a_suffix(tmp_path, fresh_loader, cmdline):
    trace = Trace(image=SAMPLE)
    writes(trace, "/payload")
    runs(trace, 200, "/usr/bin/dpkg", cmdline)
    unpacks(trace, 200, CRON)
    assert because(run(trace, tmp_path)) == ["it wrote /payload"]


@pytest.mark.parametrize("cmdline", ["dpkg --configure payload", "dpkg -P payload", "dpkg --status-fd 20 --remove payload"])
def test_a_package_named_as_a_file_of_the_samples(tmp_path, fresh_loader, cmdline):
    trace = Trace(image=SAMPLE)
    writes(trace, "/payload")
    runs(trace, 200, "/usr/bin/dpkg", cmdline)
    unpacks(trace, 200, CRON)
    assert says(run(trace, tmp_path), CRON) == []


def test_a_script_that_installs_and_removes_its_own_small_package(tmp_path, fresh_loader):
    """cd to a directory of its own, write hello.deb, `sudo dpkg -i hello.deb`, `dpkg -r hello`: one signature, once."""
    trace = Trace(image=SAMPLE)
    trace.syscall("chdir", path="/tmp/pkg.a1B2")
    writes(trace, "hello.deb")
    for pid, words in ((200, "-i hello.deb"), (300, "-r hello")):
        runs(trace, pid, "/usr/bin/sudo", f"sudo -n dpkg {words}", cwd="/tmp/pkg.a1B2")
        runs(trace, pid + 1, "/usr/bin/dpkg", f"dpkg {words}", by=pid, cwd="/tmp/pkg.a1B2")
        unpacks(trace, pid + 1, "/var/lib/dpkg/status")
        if pid == 200:
            unpacks(trace, pid + 1, "/usr/bin/hello", "/usr/share/man/man1/hello.1.gz", "/var/lib/dpkg/info/hello.list")
    signatures = run(trace, tmp_path)
    assert says(signatures, "/usr/bin/hello") == [STEERED] and signatures[STEERED]["severity"] == 2
    assert because(signatures) == ["it wrote /tmp/pkg.a1B2/hello.deb"]
