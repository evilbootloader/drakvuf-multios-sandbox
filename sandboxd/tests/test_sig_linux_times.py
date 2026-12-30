"""linux_timestomp leaves out a program for what it did with the file, and touch for what it was told."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, Guest, files_of, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
NR.update({"utimensat": 280, "utimes": 235})
STOMP, TIMES = "linux_timestomp", 0x7FFC1000


def sets_times(g, path, on, times=TIMES):
    g.syscall("utimensat", 0, on, dirfd=-100, pathname=path, times=times, flags=0)


def runs(g, child, image, *argv):
    g.clone(child)
    g.execve(image, list(argv), [], on=child)


@pytest.mark.parametrize("argv", (
    ("touch", "-t202001010000", "/usr/bin/x"), ("touch", "-d2020-01-01", "/usr/bin/x"), ("touch", "-r/bin/ls", "/usr/bin/x"), ("touch", "-cmt", "202001010000", "/x"),
    ("touch", "--ref=/bin/ls", "/usr/bin/x"), ("touch", "--da=yesterday", "/usr/bin/x"), ("touch", "/usr/bin/x", "-d", "2020-01-01"),
    ("x", "-t202001010000", "/usr/bin/x"), ("touch", "-t", "202001010000", "/usr/bin/x")), ids=" ".join)
def test_touch_with_a_date_however_it_is_written(tmp_path, argv):
    g = Guest()
    runs(g, 101, "/usr/bin/touch", *argv)
    sets_times(g, "/usr/bin/x", 101)
    assert STOMP in matched(g.report(tmp_path))


def test_a_script_that_gives_its_files_a_date(tmp_path):
    """os.utime: of a file another process left, and of one the script itself has just written out of its own code."""
    g = Guest()
    runs(g, 101, "/usr/bin/python3", "python3", "/tmp/x.py")
    sets_times(g, "/usr/bin/a", 101)
    fd = g.openat("/usr/bin/b", on=101)
    g.by_fd("close", fd, on=101)
    sets_times(g, "/usr/bin/b", 101)
    assert files_of(g.report(tmp_path), STOMP) == ["/usr/bin/a", "/usr/bin/b"]


@pytest.mark.parametrize("image, argv", (("/usr/bin/python3", ("python3", "/tmp/x.py")), ("/usr/bin/node", ("node", "/tmp/x.js")),
                                         ("/usr/bin/perl", ("perl", "/tmp/x.pl"))))
def test_control_a_script_that_copies_or_unpacks_files(tmp_path, image, argv):
    """shutil.copy2, tarfile and npm: the file that is read is open when the copy is made, and the copy gets its times."""
    g = Guest()
    runs(g, 101, image, *argv)
    for n in range(3):
        source = g.openat(f"/home/u/a/f{n}", 0, on=101)
        copy = g.openat(f"/home/u/b/f{n}", on=101)
        g.by_fd("close", copy, on=101)
        g.by_fd("close", source, on=101)
        sets_times(g, f"/home/u/b/f{n}", 101)
    archive = g.openat("/home/u/x.tar", 0, on=101)
    for n in range(3):
        member = g.openat(f"/home/u/c/f{n}", on=101)
        g.by_fd("close", member, on=101)
        sets_times(g, f"/home/u/c/f{n}", 101)
    g.by_fd("close", archive, on=101)
    assert STOMP not in matched(g.report(tmp_path))


def test_control_touch_and_the_programs_that_keep_times(tmp_path):
    g = Guest()
    runs(g, 101, "/usr/bin/touch", "touch", "a", "b")
    sets_times(g, "/home/u/a", 101, times=0)
    runs(g, 102, "/usr/bin/touch", "touch", "-m", "a")                    # {UTIME_OMIT, UTIME_NOW}: a pointer
    sets_times(g, "/home/u/a", 102)
    runs(g, 103, "/bin/sh", "sh", "-c", "touch stamp; grep -r foo src; rm -rf old && cp -r a b; ls -lrt")
    for n, image in enumerate(("/usr/bin/tar", "/usr/bin/rsync", "/usr/bin/cp", "/usr/bin/pip3")):
        runs(g, 104 + n, image, image.rsplit("/", 1)[-1], "x")
        sets_times(g, "/home/u/a", 104 + n)
    assert STOMP not in matched(g.report(tmp_path))
