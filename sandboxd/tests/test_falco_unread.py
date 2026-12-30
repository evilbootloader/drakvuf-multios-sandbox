"""A string that nobody could read is no text to a Falco rule: it is unknown, and the rule undetermined.

A page that a program has mapped and not touched is not in memory when DRAKVUF reads a name from it, and the kernel brings
it in a moment later. The syscalls plugin then prints the address (syscalls/linux.cpp), libmon too (printers.cpp), and
filetracer's record has `name_unread` and no FileName; a second record of the same EventUID has it when it could be read
where the call returned. Until 2026-12-29 the address was compared as if it were the name, and every rule on a path said no.
"""
from __future__ import annotations

import pytest

from sandboxd.postprocessing.falco import events
from sandboxd.postprocessing.falco.condition import UNKNOWN
from sandboxd.tests.linux_guest import AT_FDCWD, NR, Guest, alerts, fresh_loader  # noqa: F401
from sandboxd.tests.test_falco_paths import evaluate

ADDRESS = 0x7F3A5C001000
HISTORY, SYMLINK = "Delete or rename shell history", "Create Symlink Over Sensitive Files"
CUT = " [rest unreadable by DRAKVUF]"


def undetermined(results):
    return {r["rule"]: (r["undetermined"], sorted(r["missing"])) for r in results["falco"]["coverage"]["rules"] if r["undetermined"]}


def unread(g, call, *read_later, **arguments):
    """A call whose names were not in memory at its entry; `read_later`: what filetracer's second record has."""
    g.uid += 1
    g.filetracer(call, name_unread=1)
    for later in read_later:
        g.filetracer(call, **later)
    g.uid -= 1
    g.syscall(call, 0, **arguments)


def test_a_deleted_file_whose_name_nobody_could_read_leaves_the_rule_undetermined(tmp_path):
    g = Guest()
    unread(g, "unlink", pathname=ADDRESS)
    results = g.report(tmp_path)
    assert HISTORY not in alerts(results)
    assert undetermined(results)[HISTORY] == (1, ["evt.arg.path"])


def test_the_name_read_at_the_return_decides(tmp_path):
    g = Guest()
    unread(g, "unlink", {"name": "/root/.bash_history"}, pathname=ADDRESS)
    unread(g, "unlink", {"name": "/tmp/x"}, pathname=ADDRESS)
    results = g.report(tmp_path)
    assert len(alerts(results)[HISTORY]) == 1
    assert HISTORY not in undetermined(results)


@pytest.mark.parametrize("call, arguments, field", (
    ("unlinkat", dict(dirfd=AT_FDCWD, pathname=ADDRESS), "evt.arg.name"),
    ("rename", dict(oldpath=ADDRESS, newpath="/tmp/x"), "evt.arg.oldpath"),
    ("rename", dict(oldpath="/tmp/x", newpath=ADDRESS), "evt.arg.newpath"),
    ("symlink", dict(target=ADDRESS, linkpath="/tmp/x"), "evt.arg.target"),
    ("symlink", dict(target="/etc", linkpath=ADDRESS), "evt.arg.linkpath"),
    ("openat", dict(dirfd=AT_FDCWD, pathname=ADDRESS, flags=0, mode=0), "evt.arg.name"),
    ("openat", dict(dirfd=AT_FDCWD, pathname=ADDRESS, flags=0, mode=0), "fd.name"),
    ("openat", dict(dirfd=AT_FDCWD, pathname=ADDRESS, flags=0, mode=0), "fd.nameraw"),
    # read up to the end of the page: another file's name
    ("unlink", dict(pathname="/root/.bash_h" + CUT), "evt.arg.path"),
    ("openat", dict(dirfd=AT_FDCWD, pathname="/etc/sha" + CUT, flags=0, mode=0), "fd.name")))
def test_every_name_a_rule_can_ask_for(tmp_path, call, arguments, field):
    g = Guest()
    g.syscall(call, 3 if call == "openat" else 0, ft=None, **arguments)
    assert evaluate(g, tmp_path, ("r", f"evt.type = {call} and {field} endswith history")) == ([], {"r": 1})


def test_the_name_that_was_read_beside_one_that_was_not(tmp_path):
    g = Guest()
    g.syscall("rename", 0, ft=dict(name="/root/.bash_history", name_unread=1), oldpath=ADDRESS, newpath=ADDRESS + 64)
    assert evaluate(g, tmp_path, ("old", "evt.type = rename and evt.arg.oldpath endswith ash_history"),
                    ("new", "evt.type = rename and evt.arg.newpath startswith /tmp/")) == (["old"], {"new": 1})


def test_a_symlinks_target_read_at_the_return(tmp_path):
    g = Guest()
    unread(g, "symlink", {"name": "/etc/shadow", "newpath": "/tmp/s"}, target=ADDRESS, linkpath=ADDRESS + 64)
    results = g.report(tmp_path)
    assert "target=/etc/shadow linkpath=/tmp/s" in alerts(results)[SYMLINK][0]


def changed(g, call, first, second, **arguments):
    """A call whose names another thread wrote between DRAKVUF's reading of them and the kernel's."""
    g.uid += 1
    g.filetracer(call, **first)
    g.filetracer(call, **second)
    g.uid -= 1
    g.syscall(call, 0, **arguments)


def test_the_name_the_kernel_took_decides(tmp_path):
    g = Guest()
    history, decoy = "/root/.bash_history", "/tmp/x"
    changed(g, "unlink", dict(name=decoy), dict(name=history, name_at_call=decoy), pathname=decoy)
    changed(g, "unlink", dict(name=history), dict(name=decoy, name_at_call=history), pathname=history)
    changed(g, "symlink", dict(name="/tmp/y", newpath="/tmp/z"), dict(name="/etc/shadow", newpath="/tmp/s", name_at_call="/tmp/y", newpath_at_call="/tmp/z"),
            target="/tmp/y", linkpath="/tmp/z")
    results = g.report(tmp_path)
    assert len(alerts(results)[HISTORY]) == 1
    assert "target=/etc/shadow linkpath=/tmp/s" in alerts(results)[SYMLINK][0]


def test_a_file_may_be_called_like_an_address(tmp_path):
    """filetracer's reading is the name whatever it looks like; NULL is no string, and the kernel refuses it."""
    g = Guest(cwd="/tmp")
    g.one("unlink", "0x7f00_history")
    g.two("symlink", "0x7f00", "/tmp/l")
    g.syscall("unlink", -14, ft=None, pathname=0)
    assert evaluate(g, tmp_path, ("name", "evt.type = unlink and evt.arg.path = /tmp/0x7f00_history"),
                    ("text", "evt.type = symlink and evt.arg.target = 0x7f00")) == (["name", "text"], {})


def test_a_command_line_that_could_not_be_read(tmp_path):
    g = Guest()
    g.execve("/usr/bin/nc", ["(null)"], [])
    assert evaluate(g, tmp_path, ("r", "evt.type = execve and proc.name = nc and proc.args contains -e")) == ([], {"r": 1})


def test_a_string_libmon_could_not_read():
    by_name, by_pos = events.parse_libmon_arguments(["Path=0x7f3a5c001000", "Flags=0x101"], "dlopen")
    assert by_name["Path"] is by_pos[0] is UNKNOWN and by_name["Flags"] == by_pos[1] == 0x101
    # the main program (NULL), a string of no characters, and a number that is one
    assert events.parse_libmon_arguments(['Path=0x0:""', "Flags=0x1"], "dlopen")[0] == {"Path": "", "Flags": 1}
    assert events.parse_libmon_arguments(['Name=0x7f3a5c001000:""', "Flags=0x1"], "memfd_create")[0] == {"Name": "", "Flags": 1}
    assert events.parse_libmon_arguments(["Handle=0x7f3a5c001000", 'Symbol=0x1:"system"'], "dlsym")[0]["Handle"] == 0x7F3A5C001000


def test_a_library_loaded_from_a_name_nobody_could_read(tmp_path):
    g = Guest()
    for path in ('0x55aa00002000:"/tmp/x.so"', "0x7f3a5c001000"):
        g.uid += 1
        g._record("libmon", g.pid, "dlopen", Event="api_called", Library="/lib/libc.so.6", ReturnValue="0x7f00",
                  Arguments=[f"Path={path}", "Flags=0x101"])
    results = g.report(tmp_path)
    rule = "Library loaded from a temporary directory"
    assert len(alerts(results)[rule]) == 1 and undetermined(results)[rule] == (1, ["api.arg[Path]"])
    assert "dlopen" not in NR
