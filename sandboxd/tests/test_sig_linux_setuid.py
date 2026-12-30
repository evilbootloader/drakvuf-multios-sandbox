"""linux_setuid_setgid goes by the bits and the capabilities a file gets, whichever call gives them."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, WRITE, Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
NR.update({"creat": 85, "mknod": 133, "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190, "fchmod": 91})
SETUID, STEERED = "linux_setuid_setgid", "linux_package_manager_steered"
CAPS = "security.capability"


def opened(g, mode=0o4755, on=None, path="/home/u/.sh", flags=WRITE, ret=5):
    g.syscall("openat", ret, on, dict(name=path, dirfd=-100, flags=flags), dirfd=-100, pathname=path, flags=flags, mode=mode)


def created(g):
    g.syscall("creat", 5, None, dict(name="/home/u/.sh", mode=0o6755), pathname="/home/u/.sh", mode=0o6755)


def opened_by_openat2(g):
    """Flags and mode are in a struct, which filetracer read."""
    NR["openat2"] = 437
    g.syscall("openat2", 5, None, dict(name="/home/u/.sh", dirfd=-100, how_flags=hex(WRITE), how_mode=hex(0o4755), how_resolve="0x0"),
              dfd=-100, filename="/home/u/.sh", how=0x7FFC0000, size=24)


def made_as_a_node(g):
    g.one("mknod", "/home/u/.sh", mode=0o104755, dev=0)


def with_a_bit_the_kernel_drops(g):
    opened(g, 0o4755 | 0x10000)
    g.lines[-2] = g.lines[-2].replace(b'"Type":"x64"', b'"Type":"x64","Caller":"0x401000","FromModule":"/home/u/s.elf"')


def given_capabilities(g):
    g.syscall("setxattr", path="/home/u/.sh", name=CAPS, value=0x7FFC0000, size=20, flags=0)


def given_capabilities_by_descriptor(g):
    g.files[g.pid][5] = "/home/u/.sh"
    opened(g, 0o755)
    g.syscall("fsetxattr", fd=5, name=CAPS, value=0x7FFC0000, size=20, flags=0)


@pytest.mark.parametrize("steps", (opened, created, opened_by_openat2, made_as_a_node, with_a_bit_the_kernel_drops, given_capabilities,
                                   given_capabilities_by_descriptor), ids=lambda f: f.__name__)
def test_a_privileged_file_made_without_chmod(tmp_path, steps):
    g = Guest()
    steps(g)
    found = matched(g.report(tmp_path))[SETUID]["data"]
    assert found[0]["file"] == "/home/u/.sh", found


@pytest.mark.parametrize("words", (("=ep", "/home/u/x"), ("cap_net_raw=ep =ep", "/home/u/x"), ("-", "/home/u/x"), ("cap_setuid+ep", "/home/u/x")),
                         ids=" ".join)
@pytest.mark.parametrize("argv0", ("setcap", "x"))
def test_setcap_that_gives_more_than_a_package_would(tmp_path, argv0, words):
    """By what it is told, and not by a line the signature knows: argv[0] is the sample's to choose."""
    g = Guest()
    g.clone(101)
    g.execve("/usr/sbin/setcap", [argv0, *words], [], on=101)
    g.syscall("setxattr", on=101, path="/home/u/x", name=CAPS, value=0x7FFC0000, size=20, flags=0)
    assert SETUID in matched(g.report(tmp_path))


def runs(g, child, image, *args):
    g.clone(child)
    g.execve(image, [image.rsplit("/", 1)[-1], *args], [], on=child)


def test_control_what_ordinary_programs_do(tmp_path):
    """A file made with the usual modes, one opened and not made (its mode says nothing), a refused one, a directory, a mode that an old
    engine read in the wrong register, setcap giving ping its own capability, and a copy that keeps it."""
    g = Guest()
    opened(g, 0o666)
    opened(g, 0o4755, flags=0)
    opened(g, 0o4755, ret=-13)
    opened(g, 0xF4A66CB7)
    g.one("mkdir", "/home/u/d", mode=0o2775)
    g.syscall("setxattr", path="/home/u/x", name="user.xdg.origin.url", value=0x7FFC0000, size=20, flags=0)
    runs(g, 101, "/usr/sbin/setcap", "cap_net_raw+ep", "/usr/bin/ping")
    g.syscall("setxattr", on=101, path="/usr/bin/ping", name=CAPS, value=0x7FFC0000, size=20, flags=0)
    runs(g, 102, "/usr/bin/cp", "-a", "/usr/bin/ping", "/srv/root/")
    g.files[102][5] = "/srv/root/ping"
    g.syscall("fsetxattr", on=102, fd=5, name=CAPS, value=0x7FFC0000, size=20, flags=0)
    assert SETUID not in matched(g.report(tmp_path))


def installs(g, package):
    runs(g, 101, "/usr/bin/dpkg", "-i", package)
    g.files[101][5] = "/usr/bin/sudo.dpkg-new"
    g.syscall("openat", 5, 101, dict(name="/usr/bin/sudo.dpkg-new", dirfd=-100, flags=WRITE), dirfd=-100,
              pathname="/usr/bin/sudo.dpkg-new", flags=WRITE, mode=0)
    g.syscall("fchmod", 0, 101, dict(name="/usr/bin/sudo.dpkg-new", handle=5), fd=5, mode=0o4755)
    g.two("rename", "/usr/bin/sudo.dpkg-new", "/usr/bin/sudo", on=101)


def test_control_a_package_with_a_setuid_program(tmp_path):
    g = Guest()
    installs(g, "/var/cache/apt/archives/sudo.deb")
    names = matched(g.report(tmp_path))
    assert SETUID not in names and STEERED not in names


def test_the_samples_own_package_with_one(tmp_path):
    g = Guest()
    g.openat("/tmp/mine.deb")
    installs(g, "/tmp/mine.deb")
    assert SETUID in {d.get("as") for d in matched(g.report(tmp_path))[STEERED]["data"]}


@pytest.mark.parametrize("image", ("/home/u/setcap", "/home/u/dpkg"))
def test_a_sample_with_a_programs_name(tmp_path, image):
    g = Guest()
    runs(g, 101, image, "x")
    g.syscall("setxattr", on=101, path="/home/u/.sh", name=CAPS, value=0x7FFC0000, size=20, flags=0)
    assert SETUID in matched(g.report(tmp_path))
