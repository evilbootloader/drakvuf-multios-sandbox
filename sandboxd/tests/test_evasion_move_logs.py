"""The evasion searches move their DRAKVUF logs off Dom0 (`evasion-tests/search_common.sh`).

They delete on Dom0 what cannot be recorded again without another run, so each way a move can go
wrong has to leave the log in one of the two places. `ssh` is a stub that runs the command here,
and 7-Zip one that stores what it is given: the order of the steps is under test, not the packing.
"""

import gzip
import os
import subprocess
from pathlib import Path

import pytest

EVASION = Path(__file__).resolve().parents[2] / "evasion-tests"
LOG = b'{"Plugin":"syscall","Method":"NtClose"}\n' * 5000

SSH = """#!/bin/bash
while [[ "$1" == -* ]]; do case "$1" in -i|-o) shift 2;; *) shift;; esac; done
shift
case "${BREAK-}:$*" in
    cut:gzip\\ -c1*) sh -c "$*" | head -c 100; exit 0;;
    down:gzip\\ -c1*) exit 255;;
    rm:rm\\ *) exit 255;;
esac
exec sh -c "$*"
"""
SEVENZIP = """#!/bin/bash
archive=${!#}
case "$1" in
    a) cat > "$archive"; [[ "${BREAK-}" != full ]];;
    t) [[ "${BREAK-}" != bad && -s "$archive" ]];;
esac
"""
RUN = """set -Eeuo pipefail
IFS=$'\\n\\t'
SCRIPT_DIR=$1 DOM0=root@dom0
source "$SCRIPT_DIR/search_common.sh"
find_7zip
collect_test "$2" "$3"
"""


@pytest.fixture
def lab(tmp_path):
    """A test's output on "Dom0", and a function that collects it."""
    stubs = tmp_path / "bin"
    stubs.mkdir()
    for name, text in (("ssh", SSH), ("7z", SEVENZIP)):
        (stubs / name).write_text(text)
        (stubs / name).chmod(0o755)
        if not os.access(stubs / name, os.X_OK):
            pytest.skip("the temporary directory does not allow execution")
    dom0 = tmp_path / "dom0" / "t01" / "vm1"
    (dom0 / "dumps").mkdir(parents=True)
    (dom0 / "01-dev-all.log").write_bytes(LOG)
    (dom0 / "xen-restore.log").write_bytes(b"Restore successful\n")
    (dom0 / "summary.csv").write_text("run,round\n")
    here = tmp_path / "here"

    def collect(path=None, **env):
        return subprocess.run(
            ["bash", "-c", RUN, "bash", str(EVASION), str(here), str(dom0)],
            env={"PATH": path or f"{stubs}:/usr/bin:/bin", "HOME": str(tmp_path), **env},
            capture_output=True, text=True, timeout=60)

    return collect, dom0, here / "vm1"


def test_the_logs_move_and_the_small_files_are_copied(lab):
    collect, dom0, here = lab
    result = collect()
    assert result.returncode == 0, result.stderr
    assert (here / "01-dev-all.log.7z").read_bytes() == LOG
    assert (here / "xen-restore.log.7z").exists()
    assert (here / "summary.csv").exists()
    assert [p.name for p in dom0.glob("*.log*")] == []


@pytest.mark.parametrize("broken", ["cut", "down", "full", "bad"])
def test_a_log_that_did_not_arrive_whole_stays_on_dom0(lab, broken):
    """The stream cut short, no connection, 7-Zip failing (a full disk), an archive that tests bad."""
    collect, dom0, here = lab
    result = collect(BREAK=broken)
    assert result.returncode == 0, result.stderr
    assert gzip.decompress((dom0 / "01-dev-all.log.gz").read_bytes()) == LOG
    assert not (here / "01-dev-all.log.7z").exists()
    assert "Could not move 01-dev-all.log" in result.stdout


def test_the_archive_stays_when_the_deletion_on_dom0_is_not_confirmed(lab):
    """The connection can break after Dom0 has deleted the log: the archive is then the only copy."""
    collect, _dom0, here = lab
    result = collect(BREAK="rm")
    assert result.returncode == 0, result.stderr
    assert (here / "01-dev-all.log.7z").read_bytes() == LOG


def test_move_logs_0_leaves_them_gzipped_on_dom0(lab):
    collect, dom0, here = lab
    result = collect(MOVE_LOGS="0")
    assert result.returncode == 0, result.stderr
    assert gzip.decompress((dom0 / "01-dev-all.log.gz").read_bytes()) == LOG
    assert list(here.glob("*.7z")) == []


def test_no_7zip_stops_the_search_before_it_starts(lab, tmp_path):
    collect, dom0, _here = lab
    only = tmp_path / "no7z"
    only.mkdir()
    for tool in ("bash", "dirname"):
        (only / tool).symlink_to(f"/usr/bin/{tool}")
    result = collect(path=str(only))
    assert result.returncode == 1
    assert "No 7-Zip" in result.stderr
    assert (dom0 / "01-dev-all.log").exists()


@pytest.mark.parametrize("search", ["rdtsc_search.sh", "alkhaser_search.sh"])
def test_each_search_looks_for_7zip_before_it_reaches_dom0(search, tmp_path):
    """With Dom0 out of reach and no 7-Zip, it is 7-Zip that the search names."""
    only = tmp_path / "bin"
    only.mkdir()
    for tool in ("bash", "dirname", "date", "cat"):
        (only / tool).symlink_to(f"/usr/bin/{tool}")
    key = tmp_path / "key"
    key.touch()
    result = subprocess.run(
        ["bash", str(EVASION / search)],
        env={"PATH": str(only), "HOME": str(tmp_path), "SITE_CONF": "/nonexistent", "DOM0": "root@dom0",
             "SSH_KEY": str(key), "ALKHASER": str(key), "LINUX_VM1": "CFG=x CLONE_NAME=y",
             "WINDOWS_VM1": "CFG=x CLONE_NAME=y", "RESULTS_BASE": str(tmp_path / "results")},
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 1
    assert "No 7-Zip" in result.stderr
    assert not (tmp_path / "results").exists()
