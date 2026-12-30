"""The name a link gives is a file the process wrote, whatever it was linked from (run-2 finding 27).

linkat(fd, "", AT_FDCWD, name, AT_EMPTY_PATH) gives an O_TMPFILE its name. filetracer's record of it has no FileName, and
the Summary returned before it looked at the new name: a unit file made this way was no written file and no service. Of a
symlink it listed the text in the link, which is no file the call touched, and not the link.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import AT_FDCWD, Guest, fresh_loader, summary  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree

pytestmark = needs_tree

UNIT = "/etc/systemd/system/upd.service"
AT_EMPTY_PATH, AT_SYMLINK_FOLLOW, O_TMPFILE = 0x1000, 0x400, 0o20200000


def link(g, new, how="empty", ret=0):
    fd = g.openat("/etc/systemd/system", O_TMPFILE | 1)
    g.files[g.pid][fd] = "/etc/systemd/system/#1234"
    if how == "empty":
        g.two("linkat", "", new, fd, AT_FDCWD, ret=ret, flags=AT_EMPTY_PATH)
    else:
        g.two("linkat", f"/proc/self/fd/{fd}", new, AT_FDCWD, AT_FDCWD, ret=ret, flags=AT_SYMLINK_FOLLOW)


@pytest.mark.parametrize("alone", (False, True), ids=("folded", "filetracer-alone"))
@pytest.mark.parametrize("how", ("empty", "proc-fd"))
def test_the_new_name_is_a_written_file_and_a_service(tmp_path, how, alone):
    g = Guest()
    g.syscalls = not alone
    link(g, UNIT, how)
    results = g.report(tmp_path)
    assert summary(results, "write_files") == [UNIT]
    assert summary(results, "created_services") == ["upd"]
    [process] = [v for v in results["behavior"]["summary"]["by_process"].values() if v.get("write_files")]
    assert process["write_files"] == [UNIT]


def test_a_link_that_failed_wrote_nothing(tmp_path):
    g = Guest()
    link(g, UNIT, ret=-2)
    assert summary(g.report(tmp_path), "write_files") == []


def test_a_link_made_where_everybody_only_reads_is_written_too(tmp_path):
    g = Guest()
    link(g, "/run/x")
    assert summary(g.report(tmp_path), "write_files") == ["/run/x"]


# --- a symbolic link's name ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("call", ("symlink", "symlinkat"))
def test_a_symlink_writes_its_name_and_not_its_target(tmp_path, call):
    g = Guest(cwd="/tmp")
    if call == "symlink":
        g.two(call, "/etc/passwd", "/tmp/l")
    else:
        g.two(call, "/etc/passwd", "/tmp/l", newdirfd=AT_FDCWD)
    results = g.report(tmp_path)
    assert summary(results, "write_files") == ["/tmp/l"]
    assert "/etc/passwd" not in summary(results, "files")


def test_a_symlink_that_enables_a_unit(tmp_path):
    """systemctl enable's link is no created service (the comment above _LINUX_SERVICE_FILE); an alias in its place is."""
    g = Guest()
    g.two("symlink", "/opt/x/evil.service", "/etc/systemd/system/evil.service")
    g.two("symlink", "/usr/lib/systemd/system/cron.service", "/etc/systemd/system/multi-user.target.wants/cron.service")
    assert summary(g.report(tmp_path), "created_services") == ["evil"]


def test_a_symlink_without_a_target_fails(tmp_path):
    """symlink("", x) fails in the kernel (ENOENT): nothing was written."""
    g = Guest()
    g.two("symlink", "", "/etc/cron.d/x", ret=-2)
    assert summary(g.report(tmp_path), "write_files") == []
