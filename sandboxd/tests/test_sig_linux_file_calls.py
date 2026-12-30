"""A signature about a file that is opened, made or changed is given every call that does it, not the two its author thought of."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import AT_FDCWD, NR, O_WRONLY, WRITE, Guest, files_of, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
NR.update({"creat": 85, "truncate": 76, "openat2": 437, "unshare": 272, "splice": 275})
MODULE, CONF = "linux_kernel_module_load", "/etc/modules-load.d/evil.conf"


def by_creat(g, path=CONF, on=None):
    return g.syscall("creat", 9, on, dict(name=path, mode=0o644), pathname=path, mode=0o644)


def by_openat2(g, path=CONF, flags=WRITE, on=None):
    return g.syscall("openat2", 9, on, dict(name=path, dirfd=AT_FDCWD, how_flags=flags), dfd=AT_FDCWD, filename=path, how=0x7FFC0000, usize=24)


@pytest.mark.parametrize("steps", (
    lambda g: g.two("rename", "/tmp/x", CONF), lambda g: g.two("renameat2", "/tmp/x", CONF, AT_FDCWD, AT_FDCWD, flags=0),
    lambda g: g.two("link", "/tmp/x", CONF), lambda g: g.two("symlinkat", "/tmp/x", CONF, newdirfd=AT_FDCWD), by_creat, by_openat2),
    ids=("rename", "renameat2", "link", "symlinkat", "creat", "openat2"))
def test_a_kernel_module_for_the_next_boot(tmp_path, steps):
    g = Guest()
    steps(g)
    assert files_of(g.report(tmp_path), MODULE) == [CONF]


def test_control_a_package_with_a_kernel(tmp_path):
    """dpkg writes x.ko.dpkg-new and renames it; the module of a package the sample brought is said once, by the signature for that."""
    names = {}
    for case, deb in (("guest", "/var/cache/apt/archives/linux-image.deb"), ("sample", "/tmp/mine.deb")):
        g = Guest()
        g.openat("/tmp/mine.deb")
        g.clone(101)
        g.execve("/usr/bin/dpkg", ["dpkg", "-i", deb], [], on=101)
        for path in ("/lib/modules/6.8.0/kernel/fs/ext4/ext4.ko.zst", "/etc/modprobe.d/x.conf"):
            g.openat(path + ".dpkg-new", on=101)
            g.two("rename", path + ".dpkg-new", path, on=101)
        g.openat("/home/u/notes.conf")
        names[case] = matched(g.report(tmp_path / case))
        assert MODULE not in names[case]
    assert "linux_package_manager_steered" not in names["guest"]
    assert MODULE in {d.get("as") for d in names["sample"]["linux_package_manager_steered"]["data"]}


def test_the_module_calls_themselves_and_insmod(tmp_path):
    NR["finit_module"] = 313
    g = Guest()
    g.syscall("finit_module", fd=3, param_values="", flags=0)
    g.clone(101)
    g.execve("/bin/sh", ["sh", "-c", "insmod /tmp/a.ko; modprobe -r b"], [], on=101)
    data = matched(g.report(tmp_path))[MODULE]["data"]
    assert [d.get("syscall") or d["command"] for d in data if d.get("type") != "call"] == ["finit_module", "sh -c insmod /tmp/a.ko; modprobe -r b"]


@pytest.mark.parametrize("steps", (lambda g: by_creat(g, "/dev/xvda"), lambda g: by_openat2(g, "/dev/xvda", O_WRONLY)), ids=("creat", "openat2"))
def test_a_disk_opened_to_be_overwritten(tmp_path, steps):
    g = Guest()
    steps(g)
    assert files_of(g.report(tmp_path), "linux_disk_wipe") == ["/dev/xvda"]


@pytest.mark.parametrize("call", ("truncate", "openat"))
def test_the_users_files_emptied_one_after_another(tmp_path, call):
    g = Guest()
    for n in range(61):
        path = f"/home/u/doc/f{n}.odt"
        if call == "truncate":
            g.one("truncate", path, length=0)
        else:
            g.openat(path, WRITE)
    assert "linux_ransomware_file_modifications" in matched(g.report(tmp_path / "a"))
    g = Guest()
    for n in range(61):
        g.one("truncate", f"/tmp/build/f{n}.o", length=0)
        by_creat(g, "/home/u/doc/one.odt")
    assert "linux_ransomware_file_modifications" not in matched(g.report(tmp_path / "b"))


def test_openat2_in_the_other_signatures_that_wait_for_an_open(tmp_path):
    g = Guest()
    by_openat2(g, f"/proc/{g.pid}/oom_score_adj", O_WRONLY)
    by_openat2(g, "/sys/fs/bpf/p")
    by_openat2(g, "/etc/passwd", 0)
    g.syscall("splice", 1, fd_in=9, off_in=0, fd_out=4, off_out=0, len=1, flags=0)
    by_creat(g, "/proc/4321/mem")
    names = matched(g.report(tmp_path))
    assert {"linux_oom_killer_evasion", "linux_ebpf_program_load", "linux_dirty_pipe_exploit", "linux_process_memory_read"} <= set(names)


def test_control_the_same_calls_on_other_files(tmp_path):
    g = Guest()
    for path in ("/home/u/oom_score_adj", "/home/u/bpf/p", "/home/u/mem", "/dev/null", "/dev/shm/x"):
        by_openat2(g, path, O_WRONLY)
        by_creat(g, path)
    names = matched(g.report(tmp_path))
    assert not {"linux_oom_killer_evasion", "linux_ebpf_program_load", "linux_disk_wipe", "linux_process_memory_read", MODULE} & set(names)
