"""A program is left out of a signature when it is the system's and does what it is left out for, not because of what its file is called."""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import NR, Guest, files_of, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree, matched

pytestmark = needs_tree
SPOOFING, GAINS_ROOT, HISTORY = "linux_argv0_spoofing", "linux_privilege_escalation_exec", "linux_shell_history_access"


def entries(signature):
    return [d for d in signature["data"] if d.get("type") != "call"]


# --- argv[0] ---------------------------------------------------------------------------------------------------------------

def shown_as(tmp_path, *execs):
    """[(argv[0], severity)] of the execs (file, argv...) that the signature names."""
    g = Guest()
    for n, (image, *argv) in enumerate(execs):
        g.clone(101 + n)
        g.execve(image, argv, [], on=101 + n)
    found = matched(g.report(tmp_path)).get(SPOOFING)
    return ([e["argv0"] for e in entries(found)], found["severity"]) if found else ([], 0)


@pytest.mark.parametrize("image, argv0", (
    ("/home/u/bash", "[kworker/0:1]"), ("/home/u/busybox", "sshd"), ("/home/u/s", "sshd"), ("/home/u/sys", "systemd"), ("/home/u/crondx", "crond"),
    ("/usr/bin/bash", "[kworker/0:1]"), ("/usr/bin/bash", "[kworker/bash]"), ("/usr/bin/busybox", "[kswapd0]")))
def test_a_daemons_name_over_a_file_of_the_samples_choice(tmp_path, image, argv0):
    assert shown_as(tmp_path, (image, argv0, "-x")) == ([argv0], 3)


def test_control_names_that_ordinary_programs_are_started_under(tmp_path):
    assert shown_as(tmp_path, ("/usr/bin/bash", "-bash"), ("/usr/bin/bash", "sh", "-c", "true"), ("/usr/bin/busybox", "[", "-f", "x", "]"),
                    ("/usr/bin/busybox", "ls"), ("/usr/bin/python3.12", "python3", "x.py"), ("/home/u/miniconda3/bin/python3.11", "python"),
                    ("/home/u/nginx/sbin/nginx-1.25.3", "nginx"), ("/home/u/firefox/firefox-bin", "/home/u/firefox/firefox"),
                    ("/home/u/.nvm/versions/node/v20/bin/node", "node", "x.js"), ("/tmp/go-build1/b001/exe/main", "/tmp/go-build1/b001/exe/main"),
                    ("/home/u/postgres/bin/postgres", "postgres:")) == ([], 0)


# --- a setuid program --------------------------------------------------------------------------------------------------------

def gains_root(tmp_path, image, envp=(), wrote=()):
    g = Guest()
    for path in wrote:
        g.openat(path)
    g.clone(101)
    g.execve(image, [image], list(envp), on=101)
    g.lines[-1] = g.lines[-1].replace(b'"oeuid":0', b'"oeuid":1000')
    return GAINS_ROOT in matched(g.report(tmp_path))


@pytest.mark.parametrize("image, wrote", (("/tmp/ping", ()), ("/home/u/su", ()), ("/var/tmp/sudo", ()), ("/usr/bin/chsh", ("/usr/bin/chsh",))))
def test_root_through_a_file_called_as_a_setuid_tool(tmp_path, image, wrote):
    assert gains_root(tmp_path, image, wrote=wrote)


@pytest.mark.parametrize("image, envp", (("/usr/bin/sudo", ()), ("/usr/lib/snapd/snap-confine", ()), ("/opt/google/chrome/chrome-sandbox", ()),
                                         ("/usr/bin/pkexec", ("LD_LIBRARY_PATH=/home/u/app/lib",))))
def test_control_the_systems_setuid_tools(tmp_path, image, envp):
    """An application with libraries of its own that starts pkexec: the loader ignores the variable in a setuid program."""
    assert not gains_root(tmp_path, image, envp)


# --- who reads a history ------------------------------------------------------------------------------------------------------

def read_by(tmp_path, *readers):
    """The histories the signature names: (file, argv..., history) each in a process of its own."""
    g = Guest()
    for n, (image, *argv, history) in enumerate(readers):
        g.clone(101 + n)
        g.execve(image, argv, [], on=101 + n)
        g.openat(history, 0, on=101 + n)
    return files_of(g.report(tmp_path), HISTORY)


BASH, PYTHON, MYSQL = "/root/.bash_history", "/root/.python_history", "/home/u/.mysql_history"


@pytest.mark.parametrize("reader", (
    ("/usr/bin/python3", "python3", "/tmp/x.py", BASH), ("/usr/bin/python3", "python3", BASH), ("/usr/bin/python3", "python3", "-c", "x", PYTHON),
    ("/usr/bin/bash", "bash", "-c", "while read l; do :; done", BASH), ("/usr/bin/bash", "/bin/bash", "/tmp/x.sh", BASH),
    ("/usr/bin/bash", "bash", "--rcfile", "/tmp/x", "-i", BASH), ("/usr/bin/bash", "bash", MYSQL), ("/usr/bin/node", "node", "/tmp/x.js", BASH),
    ("/usr/bin/vim.basic", "vi", BASH), ("/usr/bin/cat", "cat", BASH), ("/home/u/bash", "bash", BASH)), ids=lambda r: " ".join(r[1:]))
def test_a_history_read_by_another_program_or_by_a_script(tmp_path, reader):
    assert read_by(tmp_path, reader) == [reader[-1]]


def test_a_history_read_by_a_script_in_a_shell_of_its_own(tmp_path):
    """`( read < ~/.bash_history )`: a fork that execs nothing goes on with the script."""
    g = Guest()
    g.clone(101)
    g.execve("/usr/bin/bash", ["bash", "/tmp/x.sh"], [], on=101)
    g.clone(102, on=101)
    g.openat(BASH, 0, on=102)
    assert files_of(g.report(tmp_path), HISTORY) == [BASH]


def test_control_a_program_that_loads_its_own_history(tmp_path):
    assert read_by(tmp_path, ("/usr/bin/bash", "bash", BASH), ("/usr/bin/bash", "-bash", BASH), ("/usr/bin/bash", "bash", "-i", BASH),
                   ("/usr/bin/bash", "bash", "--login", BASH), ("/usr/bin/python3", "python3", PYTHON), ("/usr/bin/mysql", "mysql", "-u", "root", MYSQL),
                   ("/usr/bin/zsh", "zsh", "/home/u/.zsh_history"), ("/usr/bin/node", "node", "/home/u/.node_repl_history"),
                   ("/usr/bin/psql", "psql", "shop", "/home/u/.psql_history")) is None
