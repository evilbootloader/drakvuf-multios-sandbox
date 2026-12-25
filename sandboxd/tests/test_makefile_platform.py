"""`make web_sandbox` on a platform that is already running: the new code has to run afterwards.

2026-12-25: the fixes of 2026-12-24 were on the platform VM's disk since 18:10, and the process that served was the one
started the day before. `systemctl enable --now` leaves a running unit alone. The recipe's own lines run here, with a
systemctl that does what the real one does with a running unit.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="no bash")

SYSTEMCTL = """#!/bin/sh
PATH=/usr/bin:/bin
cd "$(dirname "$0")/.."
now= ; for word in "$@"; do [ "$word" = --now ] && now=1; done
start() { cp unit running; }
case "$1" in
    daemon-reload) cp file unit;;
    enable) [ -n "$now" ] && [ ! -e running ] && start; exit 0;;
    start) [ -e running ] || start;;
    restart) start;;
esac
"""


def recipe() -> str:
    """From the unit's reload to its status line, as make hands it to the shell."""
    lines = (ROOT / "Makefile").read_text().split("\n")
    stop = next(i for i, line in enumerate(lines) if line.startswith("\tsystemctl status sandbox-api"))
    start = max(i for i, line in enumerate(lines[:stop]) if line.startswith("\tsystemctl daemon-reload"))
    return "set -e; \\\n" + "\n".join(line.removeprefix("\t").replace("$$", "$") for line in lines[start:stop]) + "\ntrue\n"


@pytest.mark.parametrize("before", ["old", None])
def test_the_api_runs_the_deployed_code_afterwards(tmp_path, before):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "systemctl").write_text(SYSTEMCTL)
    (tmp_path / "bin" / "systemctl").chmod(0o755)
    if not os.access(tmp_path / "bin" / "systemctl", os.X_OK):
        pytest.skip("no file in the temporary directory can be run here (noexec): set TMPDIR")
    (tmp_path / "file").write_text("new")
    (tmp_path / "unit").write_text("old")
    if before:
        (tmp_path / "running").write_text(before)
    # Nothing else on PATH: where files in tmp_path cannot be run (noexec), the shell would go on to the real systemctl
    subprocess.run([shutil.which("bash"), "-c", recipe()], check=True, timeout=60, env={"PATH": f"{tmp_path}/bin"})
    assert (tmp_path / "running").read_text() == "new"
