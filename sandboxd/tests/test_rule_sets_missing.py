"""The suite says in one line that a rule set is not checked out, and runs nothing (conftest.py)."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sandboxd.tests import conftest

RULES = ("capa-rules", "cape-community", "falco-rules", "protections-artifacts")


def checkout(tmp_path: Path) -> Path:
    """This repository's list of submodules, a file in each rule set, none in the engine, and one test that fails."""
    tests = tmp_path / "sandboxd" / "tests"
    tests.mkdir(parents=True)
    shutil.copy(conftest.ROOT / ".gitmodules", tmp_path)
    shutil.copy(conftest.__file__, tests)
    for package in (tests.parent, tests):
        (package / "__init__.py").touch()
    (tests / "test_one.py").write_text("def test_one():\n    assert not 'it ran'\n")
    (tmp_path / "drakvuf").mkdir()
    for name in RULES:
        (tmp_path / "sandboxd" / "data" / name).mkdir(parents=True)
        (tmp_path / "sandboxd" / "data" / name / "rule.yml").touch()
    return tmp_path


def suite(root: Path, what: str = "sandboxd/tests") -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", what], cwd=root, capture_output=True, text=True)


@pytest.mark.parametrize("what", ["sandboxd/tests", "sandboxd/tests/test_one.py"], ids=["the suite", "one file"])
@pytest.mark.parametrize("left", [None, ".git"], ids=["no file", "only git's own"])
def test_a_missing_rule_set_stops_the_suite_with_one_line(tmp_path, what, left):
    root = checkout(tmp_path)
    for name in RULES[:2]:
        (root / "sandboxd/data" / name / "rule.yml").unlink()
        if left:
            (root / "sandboxd/data" / name / left).touch()
    done = suite(root, what)
    said = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    paths = " ".join(f"sandboxd/data/{name}" for name in RULES[:2])
    assert done.returncode == pytest.ExitCode.USAGE_ERROR
    assert len(said) == 1 and said[0].endswith(f"git submodule update --init {paths}"), said


def test_with_all_rule_sets_the_tests_run(tmp_path):
    """The engine is not one of them: its tests say for themselves that it is not there."""
    done = suite(checkout(tmp_path))
    assert done.returncode == pytest.ExitCode.TESTS_FAILED and "1 failed" in done.stdout


def test_a_rule_set_that_is_not_even_a_folder_is_missing(tmp_path):
    root = checkout(tmp_path)
    assert conftest.missing_rules(root) == []
    shutil.rmtree(root / "sandboxd/data/falco-rules")
    assert conftest.missing_rules(root) == ["sandboxd/data/falco-rules"]
