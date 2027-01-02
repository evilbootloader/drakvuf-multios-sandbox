"""`make sandboxd` on Dom0, the part that takes the worker's token from the
platform VM and writes /etc/sandboxd/sandboxd.env.

2026-12-24: what the VM printed after `WORKER_TOKEN=` went into a sed program
run as root and into a file that root's shell sources, so a platform VM that
was taken over had Dom0 at the next deployment. The recipe's own text runs
here, with a stub for ssh and xl and another directory for /etc/sandboxd.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="no bash")
TOKEN = secrets.token_urlsafe(32)
#: What the recipe and this test call besides the two stubs
TOOLS = ("awk", "cat", "cut", "env", "grep", "install", "rm", "sed", "sh", "touch")


def recipe(etc: Path, cfg: Path) -> str:
    """The recipe from the token to the installed file, as make hands it to bash."""
    lines = (ROOT / "Makefile").read_text().split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith("\tTOKEN=$$(ssh "))
    stop = next(i for i, line in enumerate(lines) if i > start and line.startswith("\trm -f /etc/sandboxd/"))
    text = "\n".join(line.removeprefix("\t") for line in lines[start:stop + 1])
    for name, value in {"VMIP": "10.0.0.2", "WORKER_ID": "dom0-1", "CFG": str(cfg), "GPU_SETTING": "", "REPO_ROOT": str(ROOT),
                        "ANALYSIS_VM_USER": "user", "HEADROOM_SETTING": "",
                        "CLONE_MIB": f"python3 {ROOT}/scripts/host-size.py room {cfg} platform 8192"}.items():
        text = text.replace(f"$({name})", value)
    assert not re.search(r"(?<!\$)\$\([A-Z_]+\)", text), "a make variable is left"
    return "set -e; \\\n" + text.replace("$$", "$").replace("/etc/sandboxd/", f"{etc}/") + "\n"


@pytest.fixture
def deploy(tmp_path):
    etc, bin_ = tmp_path / "etc", tmp_path / "bin"
    etc.mkdir()
    bin_.mkdir()
    cfg = tmp_path / "platform.cfg"
    cfg.write_text("memory = 4096\n")
    (etc / "sandboxd.env").write_text("SANDBOXD_INJECTION_PID_WINDOWS=4696\nWORKER_TOKEN=old\n")
    (bin_ / "ssh").write_text(f"#!/bin/sh\ncat {tmp_path}/printed\n")
    (bin_ / "xl").write_text('#!/bin/sh\n[ "$1" = info ] && echo "total_memory : 32000" ||\n'
                             'printf "Name ID Mem\\nDomain-0 0 8192\\n"\n')
    for stub in bin_.iterdir():
        stub.chmod(0o755)
    if not os.access(bin_ / "ssh", os.X_OK):
        pytest.skip("no file in the temporary directory can be run here (noexec): set TMPDIR")
    # Nothing else on PATH: until 2026-12-26 /usr/bin came after the stubs, and where these cannot be run (noexec) the
    # shell went on to the real ssh, with the command that rotates the worker's token
    for tool in TOOLS:
        (bin_ / tool).symlink_to(shutil.which(tool))
    (bin_ / "python3").symlink_to(sys.executable)

    def run(printed: str) -> tuple:
        """(the recipe's result, the environment a root shell gets from the file it left)"""
        (tmp_path / "printed").write_text(printed)
        env = {"PATH": str(bin_), "HOME": str(tmp_path)}
        done = subprocess.run([shutil.which("bash"), "-c", recipe(etc, cfg)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
        sourced = subprocess.run([shutil.which("bash"), "-c", f"set -a; . {etc}/sandboxd.env; env"], cwd=tmp_path, env=env,
                                 capture_output=True, text=True, timeout=60).stdout
        return done, dict(line.split("=", 1) for line in sourced.splitlines() if "=" in line)
    run.marker, run.old = tmp_path / "marker", etc / "sandboxd.env"
    return run


def printed(token: str) -> str:
    """What platform/create_worker.py prints."""
    return f"database: postgresql:///sandbox_platform\nrotated worker dom0-1\n\n  WORKER_TOKEN={token}\n\nPut that in ...\n"


def test_a_token_is_written_and_the_file_can_be_sourced(deploy):
    with deploy.old.open("a") as f:
        f.write("SANDBOXD_INJECTION_PID_UBUNTU=1; touch ./marker\n")
    done, env = deploy(printed(TOKEN))
    assert done.returncode == 0, done.stderr
    assert env["WORKER_TOKEN"] == TOKEN and env["SANDBOXD_TOTAL_MIB"] == str(32000 - 8192 - 4096 - 2000)
    assert env["SANDBOXD_WORKER_ID"] == "dom0-1", "the name the token was made for"
    assert env["SANDBOXD_INJECTION_PID_WINDOWS"] == "4696", "the anchors survive a re-run"
    # A line of the old file that is no number is not carried on
    assert "SANDBOXD_INJECTION_PID_UBUNTU" not in env and not deploy.marker.exists()


@pytest.mark.parametrize("token", [
    "x$(touch ./marker)", "x`touch ./marker`", "x touch ./marker", "x;touch ./marker", "x;touch ./marker|e;#",
    "x|;s|^.*$|touch ./marker|e;#", f"{TOKEN[:-1]}&", f"{TOKEN}\n  WORKER_TOKEN={TOKEN}", f"{TOKEN}\r", TOKEN[:-1], TOKEN + "a", ""],
    ids=["dollar", "backtick", "blank", "semicolon", "sed-flag", "sed-command", "ampersand", "two-lines", "return",
         "short", "long", "none"])
def test_anything_else_is_refused_and_runs_nowhere(deploy, token):
    done, env = deploy(printed(token))
    assert not deploy.marker.exists(), "text of the platform VM ran"
    assert done.returncode != 0
    assert "no worker token of the known shape" in done.stderr
    assert env["WORKER_TOKEN"] == "old", "the file was replaced"
