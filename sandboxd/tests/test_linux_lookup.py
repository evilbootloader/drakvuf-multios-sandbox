"""One file has one name in the report, by whatever name a program goes to it: linux_paths looks a name up as the kernel does.

A name was put together and not looked up: /proc/self/root/etc/shadow, a link of the sample's own to it, the same file below
a bind mount or after a chroot were files no rule and no signature knew, and nothing said so (until 2026-12-29).
"""
from __future__ import annotations

import time

import pytest

from sandboxd.postprocessing.linux_paths import Paths
from sandboxd.tests.linux_guest import AT_FDCWD, Guest, alerts, files_of, fresh_loader, summary  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree

SHADOW, SENSITIVE = "/etc/shadow", "Read sensitive file untrusted"
READ, NOFOLLOW, EXCL = 0, 0o400000, 0o301
MS_BIND, MS_MOVE, MS_REC, MS_PRIVATE, MS_SLAVE, MS_REMOUNT = 0x1000, 0x2000, 0x4000, 1 << 18, 1 << 19, 0x20


class Tasks:
    """Calls as a trace has them, into Paths; each gives the file it named."""

    def __init__(self, **how):
        self.paths = Paths(**how)

    def __call__(self, call, *, on=100, ret=0, tid=None, **args):
        shown = {k: hex(v & (1 << 64) - 1) if isinstance(v, int) else v for k, v in args.items()}
        files = self.paths.entered(on, tid or on, call, shown)
        self.paths.returned(on, tid or on, call, shown, ret, files)
        return files.get("newname") if call.startswith("symlink") else files.get("filename")

    def open(self, name, flags=READ, fd=3, on=100):
        return self("openat", on=on, ret=fd, dirfd=AT_FDCWD, pathname=name, flags=flags)

    def mount(self, source, target, flags=0, kind="none", ret=0, on=100):
        self("mount", on=on, ret=ret, source=source, target=target, filesystemtype=kind, mountflags=flags)

    def clone(self, child, *flags, on=100):
        self.paths.procmon({"Method": "kernel_clone", "PID": on, "TID": on, "NewPid": child, "Flags": " | ".join(flags)})


@pytest.fixture
def t():
    return Tasks()


# --- /proc's own links --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", (
    "/proc/self/root/etc/shadow", "/proc/100/root/etc/shadow", "/proc/thread-self/root/etc/shadow", "/proc/1/root/etc/shadow",
    "/proc/self/task/100/root/etc/shadow", "/proc/self/root/proc/self/root/etc/shadow", "//proc//self/./root//etc/shadow",
    "/proc/self/root/../etc/shadow", "/proc/77/root/etc/shadow", "/proc/self/cwd/shadow", "/proc/self/cwd/../etc/shadow",
    "/proc/self/fd/9/etc/shadow", "/dev/fd/9/etc/shadow", "/proc/self/fd/8"))
def test_a_way_through_proc(t, name):
    t("chdir", path="/etc")
    t.open("/", fd=9)
    t.open(SHADOW, fd=8)
    assert t.open(name, fd=5) == SHADOW


def test_what_is_in_proc_itself_keeps_its_name(t):
    for name in ("/proc/self/maps", "/proc/self/fd", "/proc/1/root", "/proc/self/fd/7", "/proc/100/rootfs", "/proc/rootdir/root/x"):
        assert t("lstat", filename=name) == name
    assert t.open("/proc/self/fd/7") == "/proc/self/fd/7"       # a pipe, or nobody knows what
    assert t.paths.unknown == 0


def test_below_what_nobody_knows_a_name_is_relative_and_counted(t):
    assert t.open("/proc/77/cwd/shadow") == t.open("/proc/self/fd/7/shadow") == "shadow"
    assert t.paths.unknown == 2


def test_the_init_process_root_stays_in_a_write_where_the_signature_knows_it_by_that(t):
    t = Tasks(keep_init_root=True)
    assert t.open("/proc/1/root/etc/cron.d/x", 0o1101) == "/proc/1/root/etc/cron.d/x"
    assert t.open("/proc/1/root/etc/shadow") == SHADOW


# --- the links the trace shows being made ----------------------------------------------------------------------------------

@pytest.mark.parametrize("target, link, name", (
    (SHADOW, "/tmp/l", "/tmp/l"), ("/", "/tmp/r", "/tmp/r/etc/shadow"), ("../etc", "/tmp/r", "/tmp/r/shadow"),
    ("/etc/ssl", "/tmp/r", "/tmp/r/../shadow"), ("/proc/self/root", "/tmp/r", "/tmp/r/etc/shadow")))
def test_through_a_link(t, target, link, name):
    assert t("symlink", target=target, linkpath=link) == link
    assert t.open(name) == SHADOW


def test_a_link_that_leads_to_a_link(t):
    t("symlink", target="/etc", linkpath="/tmp/a")
    t("symlink", target="a/shadow", linkpath="/tmp/b")
    assert t.open("/tmp/b") == SHADOW


def test_a_link_itself(t):
    t("symlink", target=SHADOW, linkpath="/tmp/l")
    assert t("lstat", filename="/tmp/l") == t("readlink", pathname="/tmp/l") == "/tmp/l"
    assert t.open("/tmp/l", NOFOLLOW) == t.open("/tmp/l", EXCL) == "/tmp/l"
    assert t("newfstatat", dirfd=AT_FDCWD, pathname="/tmp/l", flags=0x100) == "/tmp/l"
    assert t("newfstatat", dirfd=AT_FDCWD, pathname="/tmp/l", flags=0) == SHADOW
    assert t("unlink", pathname="/tmp/l") == "/tmp/l"
    assert t.open("/tmp/l") == "/tmp/l"             # gone, and the next of that name is a file


def test_a_link_that_was_refused_is_none(t):
    t("symlink", ret=-13, target="/etc", linkpath="/tmp/l")
    assert t.open("/tmp/l/shadow") == "/tmp/l/shadow"


def test_links_go_with_their_directory(t):
    t("symlink", target="/etc", linkpath="/tmp/d/l")
    t("rename", oldpath="/tmp/d", newpath="/tmp/e")
    assert t.open("/tmp/e/l/shadow") == SHADOW and t.open("/tmp/d/l/shadow") == "/tmp/d/l/shadow"
    t("rename", oldpath="/tmp/x", newpath="/tmp/e/l")       # a file in the link's place
    assert t.open("/tmp/e/l") == "/tmp/e/l"


def test_a_second_name_of_a_link(t):
    t("symlink", target="/etc", linkpath="/tmp/l")
    t("linkat", olddirfd=AT_FDCWD, oldpath="/tmp/l", newdirfd=AT_FDCWD, newpath="/tmp/m", flags=0)
    assert t.open("/tmp/m/shadow") == SHADOW


def test_links_in_a_circle_and_a_target_nobody_read(t):
    t("symlink", target="b", linkpath="/tmp/a")
    t("symlink", target="a", linkpath="/tmp/b")
    assert t.open("/tmp/a") == "/tmp/a"                     # the kernel: ELOOP
    t("symlink", target=0x7F0000001000, linkpath="/tmp/u")
    assert t.open("/tmp/u/shadow") == "shadow" and t.paths.unknown == 1


# --- a chroot, and what is mounted in a second place ------------------------------------------------------------------------

def test_after_a_chroot(t):
    t("chroot", path="/etc")
    t("chdir", path="/")
    assert t.open("/shadow") == t.open("shadow") == t.open("/../shadow") == SHADOW
    t.clone(101)
    assert t.open("/shadow", on=101) == SHADOW and t.open("/shadow", on=300) == "/shadow"


@pytest.mark.parametrize("how", ("mount", "move_mount", "moved"))
def test_below_a_bind_mount(t, how):
    if how == "move_mount":         # mount(8) since util-linux 2.39
        t("open_tree", ret=6, dfd=AT_FDCWD, path="/etc", flags=1)
        t("move_mount", from_dfd=6, from_path="", to_dfd=AT_FDCWD, to_path="/tmp/r", ms_flags=4)
    else:
        t.mount("/etc", "/tmp/q" if how == "moved" else "/tmp/r", MS_BIND | MS_REC)
        if how == "moved":
            t.mount("/tmp/q", "/tmp/r", MS_MOVE)
            assert t.open("/tmp/q/shadow") == "/tmp/q/shadow"
    assert t.open("/tmp/r/shadow") == t.open("/tmp/r/ssl/../shadow") == SHADOW
    assert t.open("/tmp/r/../x") == "/tmp/x"                # the parent of a mount point
    t("umount2", target="/tmp/r", flags=0)
    assert t.open("/tmp/r/shadow") == "/tmp/r/shadow"


@pytest.mark.parametrize("new", (False, True), ids=("mount", "fsopen"))
def test_a_second_procfs(t, new):
    if new:
        t("fsopen", ret=6, fs_name="proc", flags=1)
        t("fsmount", ret=7, fs_fd=6, flags=1, ms_flags=0)
        t("move_mount", from_dfd=7, from_path="", to_dfd=AT_FDCWD, to_path="/tmp/p", ms_flags=4)
    else:
        t.mount("proc", "/tmp/p", kind="proc")
    assert t.open("/tmp/p/4321/mem", 2, fd=8) == "/proc/4321/mem"
    # The kernel names a descriptor's file by the mount it was opened through
    assert t.paths.entered(100, 100, "pwrite64", {"fd": "0x8"}, {"FileHandle": 8, "FileName": "/tmp/p/4321/mem"}) == {
        "filename": "/proc/4321/mem"}
    assert t.paths.entered(100, 100, "write", {"fd": "0x9"}, {"FileHandle": 9, "FileName": "/tmp/x"}) == {}


def test_what_a_mount_is_not(t):
    t.mount("/etc", "/tmp/r", MS_BIND, ret=-1)              # refused
    t.mount("tmpfs", "/tmp/s", kind="tmpfs")                # nowhere else
    t.mount("/etc", "/tmp/t", MS_BIND | MS_REMOUNT)         # one that was there
    for name in ("/tmp/r/x", "/tmp/s/x", "/tmp/t/x"):
        assert t.open(name) == name


@pytest.mark.parametrize("flags", (("CLONE_NEWNS", "CLONE_NEWUSER"), ("CLONE_NEWNS",)), ids=("user-namespace", "made-private"))
def test_a_services_own_mounts_are_its_own(t, flags):
    """PrivateTmp, snap, bubblewrap: /tmp is another directory in there, and the guest's own /tmp outside."""
    t.clone(500, *flags, on=1)
    if "CLONE_NEWUSER" not in flags:
        t.mount("none", "/", MS_REC | MS_SLAVE, on=500)
    t.mount("/tmp/systemd-private-1/tmp", "/tmp", MS_BIND, on=500)
    assert t.open("/tmp/x", on=500) == "/tmp/systemd-private-1/tmp/x"
    assert t.open("/tmp/x") == "/tmp/x"


def test_a_mount_in_a_namespace_that_still_shares(t):
    t("unshare", flags=0x20000)
    t.mount("/", "/tmp/r", MS_BIND)
    assert t.open("/tmp/r/etc/shadow", on=300) == SHADOW


# --- what it costs --------------------------------------------------------------------------------------------------------------

def test_a_name_cannot_be_made_to_cost_more_than_its_length(t):
    long = "/".join(["d", ".."] * 600 + ["x"])
    for i in range(45):
        t("symlink", target=f"{long}/../l{i + 1}", linkpath=f"/tmp/l{i}")
    began = time.process_time()
    for _ in range(2000):
        t.open("/tmp/l0")
    assert time.process_time() - began < 3
    assert t.paths.unknown == 2000


def test_no_more_is_kept_than_the_limits(t):
    text = "x" * 4000
    for i in range(3000):
        t("symlink", target=text, linkpath=f"/tmp/{i}")
    assert t.paths.unknown > 1500 and len(t.paths.links.top["tmp"]) < 1100
    for i in range(400):
        t.mount(f"/a{i}", f"/b{i}", MS_BIND)
    assert len(t.paths.mounts.at) == 256 and t.open("/b399/x") == "/a399/x"


# --- the report -----------------------------------------------------------------------------------------------------------------

@needs_tree
@pytest.mark.parametrize("name", ("/proc/self/root/etc/shadow", "/tmp/r/etc/shadow"), ids=("proc", "link"))
def test_the_password_file_by_another_name(tmp_path, name):
    g = Guest(cwd="/tmp")
    g.two("symlink", "/", "/tmp/r")
    g.links = {"/tmp/r": "", "/proc/self/root": ""}
    g.openat(name, READ)
    results = g.report(tmp_path)
    assert files_of(results, "linux_shadow_access") == [SHADOW]
    # Falco's rule asks for the program's ancestors too, which this trace does not have: undetermined, as for the plain name,
    # where it was a definite no
    assert [r["undetermined"] for r in results["falco"]["coverage"]["rules"] if r["rule"] == SENSITIVE] == [1]


@needs_tree
def test_an_installer_and_its_links(tmp_path):
    """Libraries with their version links, a directory unpacked beside its place and renamed into it: no finding of it."""
    g = Guest(cwd="/opt/app.new")
    g.openat("lib/libx.so.1.2")
    g.two("symlink", "libx.so.1.2", "lib/libx.so.1")
    g.two("symlink", "lib", "lib64")
    g.two("rename", "/opt/app.new", "/opt/app")
    g.openat("/opt/app/lib64/libx.so.1", READ)
    results = g.report(tmp_path)
    assert sorted(summary(results, "write_files")) == ["/opt/app", "/opt/app.new/lib/libx.so.1", "/opt/app.new/lib/libx.so.1.2",
                                                       "/opt/app.new/lib64"]
    assert SENSITIVE not in alerts(results) and not results["trace_split"]["names_unresolved"]
