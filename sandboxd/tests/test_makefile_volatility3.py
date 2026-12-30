"""`make sandboxd` on Dom0, the part that updates drakvuf's submodules and leaves volatility3 on pull request 650 with a patch of ours in its pdbconv.py.

2026-12-30: the update would not check volatility3's pin out over that patched file, so every run after the first stopped there, before anything was
built. The recipe's own lines run here, twice and more, on small repositories that stand for the three.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PDBCONV = "volatility3/framework/symbols/windows/pdbconv.py"
pytestmark = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("git")), reason="no bash or no git")


def recipe(root: Path, pull_request: str) -> str:
    """The recipe's two pieces, as make hands them to the shell."""
    lines = (ROOT / "Makefile").read_text().partition("\nsandboxd:")[2].split("\n")
    at = [next(i for i, line in enumerate(lines) if line.startswith(start)) for start in
          ("\tcd drakvuf;", "\tcd libvmi;", "\tcd $(REPO_ROOT)/drakvuf/volatility3;", "\tsudo apt-get install -y python3-pefile")]
    taken = lines[at[0]:at[1]] + [line for line in lines[at[2]:at[3]]]
    text = "\n".join(line.removeprefix("\t") for line in taken).rstrip("\\\n ")
    for name, value in {"REPO_ROOT": str(root), "VOLATILITY3_PR650": pull_request}.items():
        text = text.replace(f"$({name})", value)
    assert not re.search(r"(?<!\$)\$\([A-Z_0-9]+\)", text), "a make variable is left"
    return f"set -e; cd {root}; \\\n" + text.replace("$$", "$") + "\n"


@pytest.fixture
def host(tmp_path):
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "LC_ALL": "C.UTF-8", "GIT_CONFIG_COUNT": "4",
           "GIT_CONFIG_KEY_0": "protocol.file.allow", "GIT_CONFIG_VALUE_0": "always",
           "GIT_CONFIG_KEY_1": "user.name", "GIT_CONFIG_VALUE_1": "t", "GIT_CONFIG_KEY_2": "user.email", "GIT_CONFIG_VALUE_2": "t@t",
           "GIT_CONFIG_KEY_3": "uploadpack.allowAnySHA1InWant", "GIT_CONFIG_VALUE_3": "true"}

    def git(where, *args):
        return subprocess.run(["git", "-C", str(where), *args], env=env, check=True, capture_output=True, text=True).stdout.strip()

    def commit(where, name, text):
        (where / name).parent.mkdir(parents=True, exist_ok=True)
        (where / name).write_text(text)
        git(where, "add", name)
        git(where, "commit", "-q", "-m", name)
        return git(where, "rev-parse", "HEAD")

    upstream, engine, root = tmp_path / "upstream", tmp_path / "engine", tmp_path / "root"
    for made in (upstream, engine, root):
        made.mkdir()
        git(made, "init", "-q", "-b", "main")
    commit(upstream, PDBCONV, "one\ntwo\nthree\n")
    git(upstream, "switch", "-q", "-c", "pull-request")
    pull_request = commit(upstream, PDBCONV, "one\ntwo\nthree\nof the pull request\n")
    (upstream / PDBCONV).write_text("one\ntwo\nthree\nof the pull request\nours\n")
    (root / "automation").mkdir()
    (root / "automation" / "volatility3-pdbconv.patch").write_text("Why.\n\n" + git(upstream, "diff") + "\n")
    git(upstream, "checkout", "-q", "--", ".")
    git(upstream, "switch", "-q", "main")
    git(engine, "submodule", "add", "-q", str(upstream), "volatility3")
    git(engine, "commit", "-q", "-m", "pin")
    git(root, "submodule", "add", "-q", str(engine), "drakvuf")

    def run():
        return subprocess.run([shutil.which("bash"), "-c", recipe(root, pull_request)], env=env, capture_output=True, text=True, timeout=120)
    run.file = root / "drakvuf" / "volatility3" / PDBCONV
    run.other = root / "drakvuf" / "volatility3" / "notes.txt"
    return run


def test_it_runs_again_on_a_host_where_it_ran(host):
    for _ in range(3):
        done = host()
        assert done.returncode == 0, done.stderr
        assert host.file.read_text() == "one\ntwo\nthree\nof the pull request\nours\n"


def test_an_edit_of_the_operators_stops_it_and_is_still_there(host):
    assert host().returncode == 0
    host.other.write_text("theirs\n")
    edited = host.file.read_text().replace("one\n", "one, edited by the operator\n")
    host.file.write_text(edited)
    done = host()
    assert done.returncode != 0 and "would be overwritten" in done.stderr
    assert "edited by the operator" in host.file.read_text() and host.other.read_text() == "theirs\n"
