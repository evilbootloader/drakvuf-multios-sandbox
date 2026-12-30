"""A package manager's work is the sample's as soon as the sample has a hand in it: in the process, in the code it loads, in the
file it is, in what it was told to install and where from.

The records are those of test_package_manager_exemption.py, which has the controls: an ordinary `apt-get install`, a repository's
package given to dpkg, a vendor's package. What is new here is the ways round it (audit of 2026-12)."""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace, fresh_loader, needs_tree  # noqa: F401  (a fixture)
from sandboxd.tests.test_package_manager_exemption import (
    BOTH, CRON, SAMPLE, SSHD, STEERED, apt_installs, because, execs, persists, quiet, renames, run, runs, says, sweeps, unpacks, writes,
)

pytestmark = needs_tree
NR.update({"clone": 56, "process_vm_writev": 311, "move_mount": 429, "mkdir": 83})
DPKG = "/usr/bin/dpkg"


def pokes(trace, by, into):
    trace._record("ptracemon", by, "ptrace", Type="PTRACE_POKETEXT", TargetPID=into, TargetProcessName=DPKG)


# --- in the process --------------------------------------------------------------------------------------------------

def test_a_fork_of_one_the_sample_wrote_into(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --version")
    pokes(trace, trace.pid, 101)
    trace.clone(101, 102)
    persists(trace, on=102)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_genuine_one_that_a_fork_of_a_taken_one_starts_with_the_samples_package(tmp_path, fresh_loader):
    """The taken dpkg wrote the package: it is no package manager's file."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --version")
    pokes(trace, trace.pid, 101)
    writes(trace, "/var/cache/apt/archives/x.deb", on=101)
    unpacks(trace, runs(trace, 102, DPKG, "dpkg -i /var/cache/apt/archives/x.deb", by=101), CRON)
    assert says(run(trace, tmp_path), CRON)


def test_one_that_a_later_process_of_the_samples_writes_into(tmp_path, fresh_loader):
    """The signatures read one process after the other, dpkg's calls before the injector's: trace_split has told them (`followed`)."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --version")
    trace.clone(trace.pid, 105)
    trace.syscall("process_vm_writev", on=105, ret="0x10", pid=hex(101), local_iov="0x7ffc1000", liovcnt="0x1", remote_iov="0x7ffc2000",
                  riovcnt="0x1", flags="0x0")
    persists(trace, on=101)
    found = run(trace, tmp_path)
    assert says(found, CRON) and says(found, SSHD)


def test_the_number_of_a_clone_in_another_namespace_is_not_the_process_that_has_it(tmp_path, fresh_loader):
    """dpkg forks in a PID namespace the sample made, where the next number is the sample's to choose: that of its own process."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --configure -a")
    trace.clone(trace.pid, 103)
    trace._record("procmon", 101, "kernel_clone", Flags="(null)", Signal=17, SignalStr="SIGCHLD", NewPid=103)
    trace.names[103] = SAMPLE
    persists(trace, on=103)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_clone_that_failed_is_no_process(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    trace._record("procmon", trace.pid, "kernel_clone", Flags="(null)", Signal=17, SignalStr="SIGCHLD", NewPid=(1 << 64) - 11)
    persists(trace)
    assert BOTH <= set(run(trace, tmp_path))
    from modules.signatures.drakvuf_utils import FdTable
    table, clone = FdTable(), {"syscall": "kernel_clone", "thread_id": 1}
    for number, known in (((1 << 64) - 11, {1}), (-11, {1}), (0, {1}), (7, {1, 7})):
        table.feed({**clone, "arguments": [{"name": "NewPid", "value": str(number)}]}, 1)
        assert set(table.fds) == known


def test_control_a_fork_of_an_ordinary_one(tmp_path, fresh_loader):
    """Also one that outlives it, and has PPID 1 then."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, DPKG, "dpkg --configure -a")
    trace.clone(101, 102)
    unpacks(trace, 102, CRON)
    trace._record("procmon", 101, "do_exit", ExitStatus=0, ExitStatusStr="SUCCESS")
    unpacks(trace, 102, "/etc/cron.d/late")
    found = run(trace, tmp_path)
    assert says(found, CRON) == [] and says(found, "/etc/cron.d/late") == []


# --- in the code it loads --------------------------------------------------------------------------------------------

LIBS = "/usr/lib/x86_64-linux-gnu"
UPGRADE, PYTHON = "/usr/bin/unattended-upgrade", "/usr/bin/python3.12"


def maps(trace, on, path, code=True):
    """ld.so and Python over a library: filetracer has the kernel's path of the file that is mapped to run (l-probe3). `code`
    False: its first mapping alone, of a library whose code its relocations write."""
    trace.syscall("mmap", on=on, ret="0x7f0000000000", addr="0x7f0000000000", length="0x1000",
                  prot="PROT_READ | PROT_EXEC" if code else "PROT_READ", flags="0x812" if code else "0x802", fd="0x3", offset="0x0",
                  filetracer={"FileName": path, "FileHandle": 3, "flags": "2066" if code else "2050", "prot": "5" if code else "1"})


def upgrades(trace, pid, env="PWD=/", cwd="/"):
    return runs(trace, pid, UPGRADE, f"/usr/bin/python3 {UPGRADE} -v", PYTHON, env=env, cwd=cwd)


@pytest.mark.parametrize("path", [".", "lib", "/usr/lib/x:.", "../x", "/usr/lib/../../tmp/x"])
def test_a_library_path_that_starts_at_the_samples_directory(tmp_path, fresh_loader, path):
    trace = Trace(image=SAMPLE)
    persists(trace, on=runs(trace, 101, DPKG, "dpkg --version", env=f"LD_LIBRARY_PATH={path},PWD=/", cwd="/tmp/x"))
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("env", ["LD_LIBRARY_PATH=/usr/local/lib:,PWD=/", "LD_LIBRARY_PATH=:/usr/local/lib,PWD=/",
                                 "LD_LIBRARY_PATH=/usr/lib/$LIB,PWD=/", "PWD=/"])
@pytest.mark.parametrize("library, whose", [("/tmp/x/libselinux.so.1", BOTH), (f"{LIBS}/libselinux.so.1", set())], ids=["own", "control"])
def test_a_library_is_the_samples_by_the_file_and_not_by_the_variable(tmp_path, fresh_loader, env, library, whose):
    """An empty part is the working directory as well, and `export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH` makes one by
    accident: what is loaded decides."""
    trace = Trace(image=SAMPLE)
    dpkg = runs(trace, 101, DPKG, "dpkg --configure -a", env=env, cwd="/tmp/x")
    maps(trace, dpkg, library)
    persists(trace, on=dpkg)
    assert set(run(trace, tmp_path)) & BOTH == whose


def test_a_library_with_no_code_in_its_file(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    dpkg = runs(trace, 101, DPKG, "dpkg --configure -a", env="LD_LIBRARY_PATH=:,PWD=/", cwd="/tmp/x")
    maps(trace, dpkg, "/tmp/x/libselinux.so.1", code=False)
    persists(trace, on=dpkg)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_preloaded_library_that_the_sample_put_among_the_systems(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, f"{LIBS}/e.so")
    dpkg = runs(trace, 101, DPKG, "dpkg --version", env="LD_PRELOAD=e.so,PWD=/")
    maps(trace, dpkg, f"{LIBS}/e.so")
    writes(trace, CRON, on=dpkg)
    assert "linux_persistence_cron" in run(trace, tmp_path)


@pytest.mark.parametrize("module", ["/tmp/evil/apt_pkg.py", "/tmp/evil/__pycache__/apt_pkg.cpython-312.pyc",
                                    "/root/.local/lib/python3.12/site-packages/x.pth", "/var/tmp/e.zip"])
def test_a_python_one_that_opens_a_module_of_the_samples(tmp_path, fresh_loader, module):
    """PYTHONPATH and HOME led there, and procmon prints neither."""
    trace = Trace(image=SAMPLE)
    upgrades(trace, 101)
    trace.open(module, flags="0x80000", on=101)
    persists(trace, on=101)
    assert BOTH <= set(run(trace, tmp_path))


def test_a_python_one_with_a_module_the_sample_put_among_the_systems(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/usr/lib/python3/dist-packages/x.pth")
    upgrades(trace, 101)
    trace.open("/usr/lib/python3/dist-packages/x.pth", flags="0x80000", on=101)
    persists(trace, on=101)
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("env, whose", [("PYTHONPATH=/tmp/evil.dat", BOTH), ("PYTHONPATH=/usr/lib/python3:evil", BOTH),
                                        ("PYTHONHOME=/usr", set()), ("PYTHONPATH=:/usr/lib/python3/dist-packages:", set())])
def test_a_python_one_told_by_a_variable(tmp_path, fresh_loader, env, whose):
    trace = Trace(image=SAMPLE)
    persists(trace, on=upgrades(trace, 101, env=env + ",PWD=/", cwd="/tmp"))
    assert set(run(trace, tmp_path)) & BOTH == whose


def test_control_an_ordinary_unattended_upgrade(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    upgrades(trace, 101, env="LD_LIBRARY_PATH=,PWD=/")
    maps(trace, 101, f"{LIBS}/libc.so.6")
    for module in ("/usr/lib/python3.12/os.py", "/usr/lib/python3/dist-packages/__pycache__/lsb_release.cpython-312.pyc",
                   "/usr/lib/python3/dist-packages/distutils-precedence.pth", "/etc/python3.12/sitecustomize.py"):
        trace.open(module, flags="0x80000", on=101)
    maps(trace, 101, "/usr/lib/python3/dist-packages/apt_pkg.cpython-312-x86_64-linux-gnu.so")
    writes(trace, "/tmp/apt.conf.Xa1", on=101)
    trace.open("/tmp/apt.conf.Xa1", on=101)
    unpacks(trace, runs(trace, 102, DPKG, f"{DPKG} --unpack --auto-deconfigure /var/cache/apt/archives/foo.deb", by=101), CRON, SSHD)
    unpacks(trace, 101, "/etc/cron.d/own")
    found = run(trace, tmp_path)
    assert [says(found, path) for path in (CRON, SSHD, "/etc/cron.d/own")] == [[], [], []]


@pytest.mark.parametrize("library, whose", [("/tmp/x/libproc2.so.0", True), (f"{LIBS}/libproc2.so.0", False)], ids=["own", "control"])
def test_a_process_tool_that_loads_the_samples_library(tmp_path, fresh_loader, library, whose):
    trace = Trace(image=SAMPLE)
    top = runs(trace, 101, "/usr/bin/top", "top -b", env="LD_LIBRARY_PATH=/usr/lib/x:,PWD=/", cwd="/tmp/x")
    maps(trace, top, library)
    sweeps(trace, on=top)
    assert ("linux_proc_killer_scan" in run(trace, tmp_path)) == whose


# --- in the file it is, and in what it was told to install and where from: what a rename, a link or a mount put there ---------

def mounts(trace, source, target, flags="0x1000", on=None):
    trace.syscall("mount", on=on, source=source, target=target, filesystemtype="", mountflags=flags, data="0x0")


def move_mounts(trace, target, to=-100):
    trace.syscall("move_mount", from_dfd="0x6", from_path="", to_dfd=hex(to & 0xffffffff), to_path=target, ms_flags="0x4")


@pytest.mark.parametrize("wrote, moved, image, asked", [
    ("/tmp/d/dpkg", ("/tmp/d", "/opt/d"), "/opt/d/dpkg", "/opt/d/dpkg"),
    ("/tmp/b/dpkg", ("/tmp/b", "/usr/bin"), DPKG, DPKG),
    ("/bin/dpkg", None, DPKG, DPKG),            # /bin links to usr/bin, and did before the trace
    (DPKG, None, DPKG, "/bin/dpkg"),
    ("/proc/self/root/usr/bin/dpkg", None, DPKG, DPKG),
    ("/proc/1/root/usr/bin/dpkg", None, DPKG, DPKG),
], ids=["directory", "all-of-usr-bin", "bin", "asked-as-bin", "proc-root", "init-root"])
def test_a_program_the_sample_put_there(tmp_path, fresh_loader, wrote, moved, image, asked):
    trace = Trace(image=SAMPLE)
    writes(trace, wrote)
    if moved:
        renames(trace, *moved)
    persists(trace, on=runs(trace, 101, asked, "dpkg --configure -a", image))
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("mount", [
    lambda t: move_mounts(t, DPKG),
    lambda t: mounts(t, "/tmp/evil", "/bin/dpkg"),
    lambda t: mounts(t, "/tmp/evil", "/proc/self/root/usr/bin/dpkg"),
    lambda t: mounts(t, "/tmp/evil", DPKG, "0x41000"),          # MS_BIND | MS_PRIVATE is a bind
    lambda t: mounts(t, "/tmp/evil", DPKG, "0xc0ed1000"),       # MS_MGC_VAL
], ids=["move_mount", "bin", "proc-root", "bind-private", "magic"])
def test_a_program_the_sample_mounted_there(tmp_path, fresh_loader, mount):
    trace = Trace(image=SAMPLE)
    mount(trace)
    persists(trace, on=runs(trace, 101, DPKG, "dpkg --configure -a"))
    assert BOTH <= set(run(trace, tmp_path))


@pytest.mark.parametrize("steer, why", [
    (lambda t: mounts(t, "/tmp/x", "/etc/apt"), "it mounted something on /etc/apt"),
    (lambda t: mounts(t, "/tmp/x", "/etc"), "it mounted something on /etc"),
    (lambda t: mounts(t, "/tmp/x", "/etc/apt/sources.list"), "it mounted something on /etc/apt/sources.list"),
    (lambda t: (writes(t, "/tmp/x/sources.list"), renames(t, "/tmp/x", "/etc/apt")), "it wrote /etc/apt"),
    (lambda t: (writes(t, "/tmp/x/a.gpg"), renames(t, "/tmp/x", "/usr/share/keyrings")), "it wrote /usr/share/keyrings"),
    (lambda t: move_mounts(t, "/etc/apt"), "it mounted something on /etc/apt"),
], ids=["mount", "above", "file", "rename", "keyrings", "move_mount"])
def test_sources_the_sample_brought_as_a_whole(tmp_path, fresh_loader, steer, why):
    trace = Trace(image=SAMPLE)
    steer(trace)
    runs(trace, 101, "/usr/bin/apt-get", "apt-get install -y x")
    unpacks(trace, runs(trace, 102, DPKG, f"{DPKG} --unpack /var/cache/apt/archives/x.deb", by=101), SSHD)
    found = run(trace, tmp_path)
    assert says(found, SSHD) == [STEERED] and because(found) == [why]


@pytest.mark.parametrize("put, why", [
    (lambda t: mounts(t, "/tmp/evil.deb", "/var/lib/vendor/x.deb"), "it mounted something on /var/lib/vendor/x.deb"),
    (lambda t: mounts(t, "/tmp/evil", "/var/lib/vendor"), "it mounted something on /var/lib/vendor"),
    (lambda t: renames(t, "/tmp/evil", "/var/lib/vendor"), "it wrote /var/lib/vendor"),
], ids=["file", "directory", "rename"])
def test_a_package_the_sample_put_where_the_systems_are(tmp_path, fresh_loader, put, why):
    trace = Trace(image=SAMPLE)
    put(trace)
    unpacks(trace, runs(trace, 101, DPKG, "dpkg -i /var/lib/vendor/x.deb"), CRON)
    found = run(trace, tmp_path)
    assert says(found, CRON) == [STEERED] and because(found) == [why]


def test_control_what_scripts_mount_move_and_link(tmp_path, fresh_loader):
    """None of it is above a program of the system's or a source: `mount --make-rprivate /`, a remount, a tmpfs, a program of its
    own in /usr/local, `cp tool /usr/bin` (whose words name the directory)."""
    trace = Trace(image=SAMPLE)
    mounts(trace, "none", "/", "0x44000")
    mounts(trace, "none", "/", "0xc0ed0020")
    mounts(trace, "tmpfs", "/mnt/x", "0x0")
    renames(trace, "/tmp/foo-1.2", "/usr/local/foo")
    trace.syscall("symlink", target="/usr/local/foo/bin/foo", linkpath="/usr/bin/own-tool")
    runs(trace, 150, "/usr/bin/cp", "cp tool /usr/bin", cwd="/tmp")
    writes(trace, "/usr/bin/tool", on=150)
    apt_installs(trace, 200, by=trace.pid)
    assert quiet(run(trace, tmp_path)) == []


def test_control_the_next_install_after_one_of_the_samples_package(tmp_path, fresh_loader):
    """`apt-get install ./vendor.deb` locks and fills apt's cache as every run does."""
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/vendor.deb")
    runs(trace, 101, "/usr/bin/apt-get", "apt-get install -y /tmp/vendor.deb")
    writes(trace, "/var/cache/apt/archives/lock", on=101)
    http = runs(trace, 102, "/usr/lib/apt/methods/http", "/usr/lib/apt/methods/http", by=101)
    writes(trace, "/var/cache/apt/archives/partial/dep.deb", on=http)
    unpacks(trace, runs(trace, 103, DPKG, f"{DPKG} --unpack /tmp/vendor.deb", by=101), "/etc/cron.d/vendor")
    apt_installs(trace, 200, by=trace.pid)
    found = run(trace, tmp_path)
    assert says(found, "/etc/cron.d/vendor") == [STEERED] and quiet(found) == []


def test_the_next_install_after_one_whose_package_brought_a_source(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/tmp/vendor.deb")
    unpacks(trace, runs(trace, 101, DPKG, "dpkg -i /tmp/vendor.deb"), "/etc/apt/sources.list.d/vendor.list")
    runs(trace, 102, "/usr/bin/apt-get", "apt-get install -y more")
    unpacks(trace, 102, CRON)
    found = run(trace, tmp_path)
    assert says(found, CRON) == [STEERED] and because(found) == ["it wrote /tmp/vendor.deb"]


# --- what came with the sample: unpacked beside it before the trace began, so nobody is seen writing it -----------------------

DROP = "/home/user/Desktop"


@pytest.mark.parametrize("program, cmdline, what", [
    ("dpkg", "dpkg -i ./evil.deb", f"{DROP}/evil.deb"),
    ("dpkg", "dpkg -i payload", f"{DROP}/payload"),
    ("dpkg", "dpkg --status-fd 3 -iR debs", f"{DROP}/debs"),
    ("dpkg", "dpkg -i /proc/self/fd/3", "/proc/self/fd/3"),     # a memfd
    ("dpkg", "dpkg -i /dev/fd/3", "/dev/fd/3"),
    ("apt-get", "apt-get install -y ./evil.deb", f"{DROP}/evil.deb"),
    ("apt", "apt install -y ../Desktop/evil.deb", f"{DROP}/evil.deb"),
    ("apt-get", f"apt-get -o Dir::Etc::sourcelist={DROP}/x.list install -y x", f"{DROP}/x.list"),
    ("apt-get", "apt-get -c evil.conf install -y x", f"{DROP}/evil.conf"),
    ("apt-get", f"apt-get -c{DROP}/evil.conf install -y x", f"{DROP}/evil.conf"),
    ("apt-get", "apt-get --config-file=evil.conf install -y x", f"{DROP}/evil.conf"),
])
def test_a_package_or_a_configuration_that_came_with_the_sample(tmp_path, fresh_loader, program, cmdline, what):
    trace = Trace(image=f"{DROP}/run.sh")
    unpacks(trace, runs(trace, 101, f"/usr/bin/{program}", cmdline, cwd=DROP), CRON, SSHD)
    found = run(trace, tmp_path)
    assert says(found, CRON) == [STEERED] == says(found, SSHD) and because(found) == ["it brought " + what]
    assert found[STEERED]["severity"] == 3      # sshd


def test_a_configuration_by_the_environment_and_a_relative_name(tmp_path, fresh_loader):
    trace = Trace(image=f"{DROP}/run.sh")
    writes(trace, f"{DROP}/a.conf")
    unpacks(trace, runs(trace, 101, "/usr/bin/apt-get", "apt-get install -y x", env="APT_CONFIG=a.conf,PWD=/", cwd=DROP), CRON)
    assert because(run(trace, tmp_path)) == [f"it wrote {DROP}/a.conf"]


def test_a_package_that_dpkg_built_from_what_came_with_the_sample(tmp_path, fresh_loader):
    """The package has a writer then, and it is dpkg."""
    trace = Trace(image=f"{DROP}/run.sh")
    runs(trace, 101, DPKG, "dpkg -b evil evil.deb", cwd=DROP)
    execs(trace, 101, "/usr/bin/dpkg-deb", "dpkg-deb -b evil evil.deb", cwd=DROP)
    writes(trace, f"{DROP}/evil.deb", on=101)
    unpacks(trace, runs(trace, 102, DPKG, "dpkg -i evil.deb", cwd=DROP), CRON)
    assert says(run(trace, tmp_path), CRON) == [STEERED]


@pytest.mark.parametrize("program, cmdline", [
    ("dpkg", "dpkg -i /var/cache/apt/archives/foo_1_amd64.deb"),
    ("dpkg", "dpkg --status-fd 20 --unpack /usr/share/vendor/foo.deb"),
    ("apt-get", "apt-get install -y nginx/stable linux-image-generic/noble-updates"),
    ("apt-get", "apt-get -o Dir::Etc::sourceparts=/dev/null -o Dpkg::Options::=--force-confold install -y foo"),
    ("apt-get", "apt-get -o Acquire::http::Proxy=http://10.0.0.1:3128/ -c /etc/apt/apt.conf install -y foo"),
    ("apt-get", "apt-get install -qqy --no-install-recommends foo=1.2-3/stable"),
])
def test_control_words_that_name_nothing_of_the_samples(tmp_path, fresh_loader, program, cmdline):
    trace = Trace(image=SAMPLE)
    unpacks(trace, runs(trace, 101, f"/usr/bin/{program}", cmdline, cwd="/home/user"), CRON, SSHD)
    found = run(trace, tmp_path)
    assert says(found, CRON) == [] == says(found, SSHD)


def test_control_apts_own_directory_for_dpkg(tmp_path, fresh_loader):
    """apt hands dpkg many packages by a directory of links in /tmp: its own words, and not the sample's."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, "/usr/bin/apt-get", "apt-get install -y foo")
    unpacks(trace, runs(trace, 102, DPKG, f"{DPKG} --unpack --recursive /tmp/apt-dpkg-install-a1B2c3", by=101), CRON)
    postinst = runs(trace, 103, "/var/lib/dpkg/info/foo.postinst", "/bin/sh /var/lib/dpkg/info/foo.postinst configure", "/usr/bin/dash", by=102)
    unpacks(trace, runs(trace, 104, DPKG, "dpkg -i /tmp/of-the-package.deb", by=postinst), SSHD)
    found = run(trace, tmp_path)
    assert says(found, CRON) == [] == says(found, SSHD)


@pytest.mark.parametrize("by_method", [False, True])
def test_control_a_package_apt_downloaded_for_dpkg(tmp_path, fresh_loader, by_method):
    """`apt-get download foo && dpkg -i foo_1_amd64.deb`: the repository's."""
    trace = Trace(image=SAMPLE)
    runs(trace, 101, "/usr/bin/apt-get", "apt-get download foo", cwd="/home/user")
    who = runs(trace, 102, "/usr/lib/apt/methods/http", "/usr/lib/apt/methods/http", by=101) if by_method else 101
    writes(trace, "/home/user/foo_1_amd64.deb", on=who)
    unpacks(trace, runs(trace, 103, DPKG, "dpkg -i foo_1_amd64.deb", cwd="/home/user"), CRON)
    assert says(run(trace, tmp_path), CRON) == []


def test_control_a_vendors_package_that_brings_a_newer_dpkg_does_not_replace_it(tmp_path, fresh_loader):
    trace = Trace(image=SAMPLE)
    writes(trace, "/etc/apt/sources.list.d/vendor.list")
    unpacks(trace, runs(trace, 101, "/usr/bin/apt-get", "apt-get dist-upgrade -y"), DPKG, "/usr/bin/apt-get", CRON)
    unpacks(trace, runs(trace, 102, "/usr/bin/apt-get", "apt-get install -y more"), "/etc/cron.d/more")
    found = run(trace, tmp_path)
    assert set(because(found)) == {"it wrote /etc/apt/sources.list.d/vendor.list"} and found[STEERED]["severity"] == 2
