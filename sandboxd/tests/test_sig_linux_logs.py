"""linux_log_tampering says that a log was replaced by a rename as it says that one was emptied, and is silent about logrotate."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, Guest, files_of, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree

pytestmark = needs_tree
NR.update({"symlink": 88, "rename": 82, "renameat2": 316})
TAMPERING, AUTH = "linux_log_tampering", "/var/log/auth.log"
ROTATE = "/usr/sbin/logrotate"


def replaced(g):
    g.two("rename", "/tmp/x", AUTH)


def replaced_from_its_directory(g):
    g.chdir("/var/log")
    g.two("renameat2", "/tmp/x", "auth.log", -100, -100, flags=0)


def replaced_by_mv(g):
    g.clone(101)
    g.execve("/usr/bin/mv", ["mv", "/tmp/x", AUTH], [], on=101)
    g.two("renameat2", "/tmp/x", AUTH, -100, -100, on=101, flags=0)


def switched_off(g):
    g.two("symlink", "/dev/null", AUTH)


@pytest.mark.parametrize("steps", (replaced, replaced_from_its_directory, replaced_by_mv, switched_off), ids=lambda f: f.__name__)
def test_a_log_that_another_file_took_the_place_of(tmp_path, steps):
    g = Guest()
    steps(g)
    assert files_of(g.report(tmp_path), TAMPERING) == [AUTH]


def test_control_what_programs_put_beside_the_logs(tmp_path):
    """An installer's own log moved there, a directory of logs it links to, a line appended."""
    g = Guest()
    g.two("rename", "/tmp/install.4711", "/var/log/foo-install.log")
    g.two("symlink", "/opt/foo/log", "/var/log/foo")
    g.openat(AUTH, 0o2001)
    assert files_of(g.report(tmp_path), TAMPERING) is None


def rotates(g, image=ROTATE, *args):
    g.clone(101)
    g.execve(image, [image, *(args or ("/etc/logrotate.conf",))], [], on=101)
    g.two("rename", "/var/log/syslog.1", "/var/log/syslog.2", on=101)
    g.two("rename", "/var/log/syslog", "/var/log/syslog.1", on=101)
    g.one("unlink", "/var/log/syslog.8.gz", on=101)


@pytest.mark.parametrize("args", ((), ("-s", "/var/lib/logrotate/status", "/etc/logrotate.conf"), ("/etc/logrotate.d/rsyslog",)), ids=" ".join)
def test_control_logrotate_with_the_guests_configuration(tmp_path, args):
    g = Guest()
    rotates(g, ROTATE, *args)
    assert files_of(g.report(tmp_path), TAMPERING) is None


def test_logrotate_told_by_the_sample_what_to_remove(tmp_path):
    g = Guest()
    rotates(g, ROTATE, "/tmp/mine.conf")
    assert "/var/log/syslog" in files_of(g.report(tmp_path / "a"), TAMPERING)
    g = Guest()
    g.openat("/etc/logrotate.d/mine")
    rotates(g)
    assert "/var/log/syslog" in files_of(g.report(tmp_path / "b"), TAMPERING)


def test_a_sample_called_logrotate(tmp_path):
    g = Guest()
    rotates(g, "/home/u/logrotate")
    assert "/var/log/syslog" in files_of(g.report(tmp_path), TAMPERING)


@pytest.mark.parametrize("log", ("/var/log/dpkg.log", "/var/log/apt/history.log"))
def test_the_package_managers_log_replaced_by_the_sample(tmp_path, log):
    """As mv(1) does it on a real guest: renameat2 that may not replace, and is refused, then rename."""
    g = Guest(cwd="/tmp/x")
    g.two("renameat2", "new", log, -100, -100, ret=-17, flags=1)
    g.two("rename", "new", log)
    assert log in files_of(g.report(tmp_path), TAMPERING)
