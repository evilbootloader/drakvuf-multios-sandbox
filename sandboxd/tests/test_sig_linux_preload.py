"""linux_ld_preload_environment goes by the file the loader takes, not by how the variable's text begins."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
PRELOADS = "linux_ld_preload_environment"


def started(tmp_path, *envp, cwd="/home/u", wrote=()):
    g = Guest()
    for path in wrote:
        g.openat(path)
    g.chdir(cwd)
    g.clone(101)
    g.execve("/usr/bin/id", ["id"], list(envp), on=101)
    return matched(g.report(tmp_path)).get(PRELOADS)


@pytest.mark.parametrize("value, wrote", (
    ("/usr/lib/../../home/u/evil.so", ()), ("/opt/x/../../home/u/evil.so", ()), ("//home/u/evil.so", ()), ("./evil.so", ()),
    ("/usr/$LIB/../../../home/u/evil.so", ()), ("/opt/evil.so", ("/opt/evil.so",)), ("/usr/lib/evil.so", ("/usr/lib/evil.so",))),
    ids=("up-from-usr-lib", "up-from-opt", "two-slashes", "relative", "a-word-of-the-loader", "wrote-it-to-opt", "wrote-it-to-usr-lib"))
@pytest.mark.parametrize("name", ("LD_PRELOAD", "LD_AUDIT"))
def test_a_library_of_the_samples(tmp_path, name, value, wrote):
    found = started(tmp_path, f"{name}={value}", wrote=wrote)
    assert found["severity"] == 3 and found["data"][0][name] == value


def test_a_bare_name_that_the_samples_directory_answers(tmp_path):
    found = started(tmp_path, "LD_PRELOAD=evil.so", "LD_LIBRARY_PATH=/home/u/lib", wrote=("/home/u/lib/evil.so",))
    assert found["severity"] == 3


@pytest.mark.parametrize("value, cwd", (("/tmp", "/"), ("/usr/lib:/tmp", "/"), ("/usr/lib/../../tmp/x", "/"), (".", "/tmp"), ("lib", "/dev/shm"),
                                        ("/dev/shm/", "/")))
def test_a_library_path_that_leads_to_a_temporary_directory(tmp_path, value, cwd):
    found = started(tmp_path, f"LD_LIBRARY_PATH={value}", cwd=cwd)
    assert found["severity"] == 2 and found["data"][0]["LD_LIBRARY_PATH"] == value


def test_an_empty_element_with_a_library_of_the_samples_there(tmp_path):
    assert started(tmp_path, "LD_LIBRARY_PATH=/usr/lib:", cwd="/tmp", wrote=("/tmp/libc.so.6",))


@pytest.mark.parametrize("envp, cwd", (
    (("LD_PRELOAD=/usr/libexec/coreutils/libstdbuf.so",), "/home/u"),       # stdbuf(1)
    (("LD_PRELOAD=libfakeroot-sysv.so", "LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu/libfakeroot:/usr/lib32/libfakeroot"), "/tmp/build"),
    (("LD_PRELOAD=:/snap/core22/current/usr/lib/libbindtextdomain.so",), "/home/u"), (("LD_PRELOAD=/opt/app/lib/libtcmalloc.so.4",), "/"),
    (("LD_PRELOAD=/system/lib64/libwrap.so",), "/"),                      # Android
    (("LD_LIBRARY_PATH=/opt/app/lib:",), "/tmp"),                         # LD_LIBRARY_PATH=/opt/app/lib:$LD_LIBRARY_PATH, which was not set
    (("LD_LIBRARY_PATH=/home/u/build/lib",), "/tmp")))
def test_control_what_ordinary_programs_are_started_with(tmp_path, envp, cwd):
    assert started(tmp_path, *envp, cwd=cwd, wrote=("/tmp/build.log",)) is None
