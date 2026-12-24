"""The Linux path signatures name the file the kernel took the name for (run-2 finding 14).

They made a relative name absolute with a chdir they had seen and nothing else: openat(dirfd, "ld.so.preload") was no
/etc/ld.so.preload, and a name after an fchdir was another file's. Now they read `filename` and `newname`, which
sandboxd/postprocessing/linux_paths.py resolved. Each case is one sequence of calls of a guest (linux_guest.Guest) that
knows which file its kernel took the last name for; the signature must name exactly that one.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import (  # noqa: F401
    AT_FDCWD, O_DIRECTORY, O_WRONLY, WRITE, Fs, Guest, files_of, fresh_loader,
)
from sandboxd.tests.test_cape_signatures_linux import needs_tree

pytestmark = needs_tree

PRELOAD, ROOTKIT = "/etc/ld.so.preload", "linux_ld_preload_rootkit"


# --- one file, however it is named ------------------------------------------------------------------------------------

def absolute(g):
    g.openat(PRELOAD)


def after_chdir(g):
    g.chdir("/etc")
    g.openat("ld.so.preload")


def by_dirfd(g):
    g.openat("ld.so.preload", dirfd=g.opendir("/etc"))


def by_dirfd_after_chdir_elsewhere(g):
    g.chdir("/tmp")
    g.openat("ld.so.preload", dirfd=g.opendir("/etc"))


def after_fchdir(g):
    g.fchdir(g.opendir("/etc"))
    g.openat("ld.so.preload")


def from_the_inherited_directory(g):    # no chdir in the trace
    g.fs[g.pid] = Fs("/tmp/drop")
    g.openat("../../etc/ld.so.preload")


def renamed_into_a_dirfd(g):
    g.two("renameat2", "/tmp/p", "ld.so.preload", AT_FDCWD, g.opendir("/etc"), flags=0)


def unlinked_by_dirfd(g):
    g.one("unlinkat", "ld.so.preload", g.opendir("/etc"), flags=0)


def a_filetracer_record_alone(g):    # no syscall record to join
    g.chdir("/etc")
    g.syscalls = False
    g.openat("ld.so.preload")


def linked_into_a_dirfd(g):
    g.two("linkat", "/tmp/p", "ld.so.preload", AT_FDCWD, g.opendir("/etc"), flags=0)


def symlinked_into_a_dirfd(g):
    g.two("symlinkat", "/tmp/p", "ld.so.preload", newdirfd=g.opendir("/etc"))


def old_open_from_the_inherited_directory(g):
    g.fs[g.pid] = Fs("/etc")
    g.openat("ld.so.preload", call="open")


@pytest.mark.parametrize("said", (True, False), ids=("", "older-engine"))
@pytest.mark.parametrize("steps", (
    absolute, after_chdir, by_dirfd, by_dirfd_after_chdir_elsewhere, after_fchdir, from_the_inherited_directory,
    renamed_into_a_dirfd, unlinked_by_dirfd, a_filetracer_record_alone, linked_into_a_dirfd, symlinked_into_a_dirfd,
    old_open_from_the_inherited_directory), ids=lambda f: f.__name__)
def test_the_preload_rootkit_is_seen_however_the_file_is_named(tmp_path, steps, said):
    g = Guest(said=said)
    steps(g)
    assert files_of(g.report(tmp_path), ROOTKIT) == [PRELOAD]


def test_a_directory_left_by_fchdir_does_not_name_the_file(tmp_path):
    g = Guest()
    g.chdir("/etc")
    g.fchdir(g.opendir("/tmp"))
    g.openat("ld.so.preload")                                                       # /tmp/ld.so.preload
    assert files_of(g.report(tmp_path), ROOTKIT) is None


def test_an_unknown_directory_names_no_file(tmp_path):
    g = Guest()
    g.files[g.pid][7] = "/srv"                                                      # open before the trace
    g.openat("ld.so.preload", dirfd=7)
    assert files_of(g.report(tmp_path), ROOTKIT) is None


# --- the signatures that are given no directory at all ---------------------------------------------------------------

def kernel_module(g, how):
    where = "/etc/modules-load.d"
    if how == "absolute":
        g.openat(where + "/evil.conf")
    elif how == "chdir":
        g.chdir(where)
        g.openat("evil.conf")
    else:
        g.openat("evil.conf", dirfd=g.opendir(where))
    return "linux_kernel_module_load", where + "/evil.conf"


def process_memory(g, how):
    where = "/proc/4321"
    if how == "absolute":
        g.openat(where + "/mem", 0)
    elif how == "chdir":
        g.chdir(where)
        g.openat("mem", 0)
    else:
        g.openat("mem", 0, dirfd=g.opendir(where))
    return "linux_process_memory_read", where + "/mem"


def disk(g, how):
    if how == "absolute":
        g.openat("/dev/xvda", O_WRONLY)
    elif how == "chdir":
        g.chdir("/dev")
        g.openat("xvda", O_WRONLY)
    else:
        g.openat("xvda", O_WRONLY, dirfd=g.opendir("/dev"))
    return "linux_disk_wipe", "/dev/xvda"


def dirty_pipe(g, how):
    if how == "absolute":
        g.openat("/etc/passwd", 0)
    elif how == "chdir":
        g.chdir("/etc")
        g.openat("passwd", 0)
    else:
        g.openat("passwd", 0, dirfd=g.opendir("/etc"))
    g.syscall("splice", 1)
    return "linux_dirty_pipe_exploit", "/etc/passwd"


def bpf_pin(g, how):
    where = "/sys/fs/bpf"
    if how == "absolute":
        g.openat(where + "/p", WRITE)
    elif how == "chdir":
        g.chdir(where)
        g.openat("p", WRITE)
    else:
        g.openat("p", WRITE, dirfd=g.opendir(where))
    return "linux_ebpf_program_load", where + "/p"


@pytest.mark.parametrize("how", ("absolute", "chdir", "dirfd"))
@pytest.mark.parametrize("steps", (kernel_module, process_memory, disk, dirty_pipe, bpf_pin), ids=lambda f: f.__name__)
def test_a_signature_without_a_directory_of_its_own(tmp_path, steps, how):
    g = Guest()
    signature, path = steps(g, how)
    assert files_of(g.report(tmp_path), signature) == [path]


@pytest.mark.parametrize("how", ("absolute", "dirfd"))
def test_a_write_through_a_descriptor_is_listed_under_the_kernels_name(tmp_path, how):
    """writes_files prefers its table's name to the write record's own, and drops a relative one."""
    g = Guest()
    fd = g.openat("/srv/d/x") if how == "absolute" else g.openat("x", dirfd=g.opendir("/srv/d"))
    g.by_fd("write", fd, count=4)
    assert files_of(g.report(tmp_path), "writes_files") == ["/srv/d/x"]



def test_a_duplicated_directory_descriptor(tmp_path):
    """fcntl(F_DUPFD), in a trace whose filetracer does not say what a descriptor is."""
    g = Guest(said=False)
    fd = g.opendir("/etc")
    g.files[g.pid][10] = "/etc"
    g.syscall("fcntl", 10, fd=fd, cmd=0, arg=10)
    g.openat("ld.so.preload", dirfd=10)
    assert files_of(g.report(tmp_path), ROOTKIT) == [PRELOAD]


def test_a_child_that_shares_the_working_directory(tmp_path):
    """clone(CLONE_FS): the child's chdir moves the parent."""
    g = Guest(cwd="/tmp")
    g.clone(101, flags=("CLONE_FS",))
    g.chdir("/etc", on=101)
    g.openat("ld.so.preload")
    assert files_of(g.report(tmp_path), ROOTKIT) == [PRELOAD]


def test_an_ordinary_name_with_an_equals_sign(tmp_path):
    """`=` was refused in every new name, for a DRAKVUF that read it from the wrong register: filetracer's is read right."""
    g = Guest()
    g.two("rename", "/tmp/p", "/etc/cron.d/a=b")
    assert files_of(g.report(tmp_path), "linux_persistence_cron") == ["/etc/cron.d/a=b"]


@pytest.mark.parametrize("said", (True, False), ids=("", "older-engine"))
@pytest.mark.parametrize("pwd", ("/tmp", "/proc"), ids=("true-PWD", "false-PWD"))
def test_a_command_lines_name_is_not_where_PWD_says(tmp_path, pwd, said):
    """chmod +x x; ./x: the script's name is in the command line, relative to where the shell is, whatever PWD it was given."""
    g = Guest(said=said)
    g.chdir("/tmp")
    g.one("chmod", "/tmp/x", mode=0o755)
    g.clone(101)
    g.execve("/bin/sh", ["/bin/sh", "./x"], [f"PWD={pwd}"], on=101)
    assert files_of(g.report(tmp_path), "linux_chmod_then_exec") == ["/tmp/x"]


def test_reading_a_directory_is_no_write(tmp_path):
    g = Guest()
    g.openat("/etc", O_DIRECTORY)
    assert files_of(g.report(tmp_path), ROOTKIT) is None


@pytest.mark.parametrize("cwd, hit", (("/home/u/doc", True), ("/tmp/build", False)), ids=("user-data", "elsewhere"))
def test_a_relative_rename_counts_as_the_file_it_is(tmp_path, cwd, hit):
    """linux_ransomware_file_modifications took every relative rename to `x.locked` for the user's data, wherever it was."""
    g = Guest(cwd=cwd)
    for n in range(25):
        g.two("rename", f"f{n}", f"f{n}.locked")
    assert (files_of(g.report(tmp_path), "linux_ransomware_file_modifications") is not None) is hit
