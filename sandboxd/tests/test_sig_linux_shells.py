"""A shell on a connection is one by its standard streams, whatever its file is called."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace, fresh_loader, matched, needs_tree  # noqa: F401

pytestmark = needs_tree
NR.update({"accept": 43})
REVERSE, BIND, PTY = "linux_reverse_shell", "linux_bind_shell", "linux_pty_shell"


def connects(t, fd="0x3", ip="6.6.6.6", on=None):
    t.syscall("socket", on=on, domain="0x2", type="0x1", protocol="0x0", ret=fd)
    t.socketmon("connect", on=on, Type="AF_INET", Protocol="TCP", RemoteIp=ip, RemotePort=4444)
    t.syscall("connect", on=on, sockfd=fd, addr="0x1", addrlen="0x10")


def on_the_streams(t, fd="0x3", on=None):
    for n in (0, 1, 2):
        t.syscall("dup2", on=on, oldfd=fd, newfd=hex(n), ret=hex(n))


@pytest.mark.parametrize("image", ("/bin/sh", "/home/u/x", "/dev/shm/.b"))
def test_a_reverse_shell_by_any_name(tmp_path, fresh_loader, image):  # noqa: F811
    t = Trace()
    connects(t)
    on_the_streams(t)
    t.exec(t.pid, "x -i", image)
    names = matched(t.run(tmp_path))
    assert names[REVERSE]["data"][0]["peer"] == "6.6.6.6:4444" and BIND not in names


def test_a_bind_shell_by_another_name(tmp_path, fresh_loader):  # noqa: F811
    t = Trace()
    t.syscall("socket", domain="0x2", type="0x1", protocol="0x0", ret="0x3")
    t.syscall("accept", sockfd="0x3", addr="0x1", addrlen="0x1", ret="0x4")
    on_the_streams(t, "0x4")
    t.exec(t.pid, "x", "/home/u/x")
    names = matched(t.run(tmp_path))
    assert BIND in names and REVERSE not in names


def test_a_shell_of_another_name_on_a_terminal(tmp_path, fresh_loader):  # noqa: F811
    t = Trace()
    connects(t)
    t.open("/dev/ptmx", flags="0x2", ret="0x5")
    t.clone(t.pid, 101)
    t.exec(101, "x -i", "/home/u/x")
    assert PTY in matched(t.run(tmp_path))


def test_control_what_ordinary_programs_do(tmp_path, fresh_loader):  # noqa: F811
    """A service of the system's that inetd gives its connection; a program started again whose closed streams were taken by two
    sockets; one that is started beside a connection; a terminal without one."""
    t = Trace(image="/usr/sbin/xinetd")
    connects(t, ip="10.0.0.9")
    t.clone(t.pid, 101)
    on_the_streams(t, on=101)
    t.exec(101, "sshd -i", "/usr/sbin/sshd")
    (tmp_path / "a").mkdir()
    names = matched(t.run(tmp_path / "a"))
    assert not {REVERSE, BIND, PTY} & set(names)
    t = Trace()
    for fd in ("0x0", "0x1"):
        connects(t, fd)
    t.clone(t.pid, 101)
    t.exec(101, "s.elf --worker", "/home/u/s.elf")
    (tmp_path / "b").mkdir()
    assert not {REVERSE, BIND, PTY} & set(matched(t.run(tmp_path / "b")))
    t = Trace()
    t.open("/dev/ptmx", flags="0x2", ret="0x5")
    t.clone(t.pid, 101)
    t.exec(101, "x", "/home/u/x")
    (tmp_path / "c").mkdir()
    assert PTY not in matched(t.run(tmp_path / "c"))
