"""Stops the suite where a rule set is missing. Without the four of them a thousand tests failed and another thousand were
skipped, and none said why (GitHub, until 2026-12-31)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def missing_rules(root: Path) -> list[str]:
    """The submodules under sandboxd/data/ that have no files."""
    paths = re.findall(r"^\s*path = (sandboxd/data/\S+)$", (root / ".gitmodules").read_text(), re.M)
    return [path for path in paths if not (root / path).is_dir() or {file.name for file in (root / path).iterdir()} <= {".git"}]


def pytest_configure() -> None:
    if missing := missing_rules(ROOT):
        pytest.exit(f"no test was run, because these rule sets are empty: {', '.join(missing)}. "
                    f"Fetch them with: git submodule update --init {' '.join(missing)}", returncode=pytest.ExitCode.USAGE_ERROR)
