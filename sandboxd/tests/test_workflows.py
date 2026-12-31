"""What the CI workflows install, and what their token may do.

A job runs whatever a package index or a repository serves that day. So
nothing is installed from PyPI without a hash in the project's own workflow,
and in the engine's and LibVMI's, which are upstream's and build third-party
code, that code runs beside a token that can only read. No network: this
reads the files. The two submodules are not in every checkout.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
OWN = ROOT / ".github" / "workflows"
ENGINE = ROOT / "drakvuf" / ".github" / "workflows"
LIBVMI = ROOT / "drakvuf" / "libvmi" / ".github" / "workflows"


def jobs(directory: Path):
    """(file name, job name, job, what its token may do) of every workflow."""
    files = sorted(directory.glob("*.yml"))
    if not files:
        pytest.skip(f"{directory.relative_to(ROOT)} is not checked out")
    for path in files:
        workflow = yaml.safe_load(path.read_text())
        for name, job in workflow["jobs"].items():
            yield path.name, name, job, job.get("permissions", workflow.get("permissions"))


def commands(job: dict) -> list[str]:
    return [line.strip() for step in job["steps"] for line in step.get("run", "").splitlines()]


def test_the_projects_workflow_installs_no_package_without_a_hash():
    installs = [line for _, _, job, _ in jobs(OWN) for line in commands(job) if re.search(r"\bpip3? install\b", line)]
    assert installs and [line for line in installs if "--require-hashes -r" not in line] == []
    # what its jobs run and import beside the requirements' own users
    pinned = (ROOT / "platform" / "requirements.txt").read_text()
    for package in ("pytest", "boto3"):
        assert re.search(rf"^{package}==\S+ \\\n +--hash=sha256:", pinned, re.M), package


def test_the_sandboxd_job_has_the_rule_sets_and_the_engine():
    """No test runs without the first (conftest.py), and those that read the second are skipped without it."""
    [steps] = [job["steps"] for _, name, job, _ in jobs(OWN) if name == "sandboxd"]
    [checkout] = [i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/checkout@")]
    [suite] = [i for i, step in enumerate(steps) if "pytest sandboxd/tests" in step.get("run", "")]
    # not "recursive", which fetches Xen
    assert checkout < suite and steps[checkout]["with"]["submodules"] is True


def test_only_code_scanning_may_write_in_the_engines_workflow():
    writers = {name for file, name, _, may in jobs(ENGINE) if file == "ci.yml"
               and (may is None or "write" in (may.values() if isinstance(may, dict) else [may]))}
    assert writers == {"codeql-analyze"}


def test_libkvmi_is_built_beside_a_token_that_reads():
    builds = 0
    for file, name, job, may in jobs(LIBVMI):
        assert isinstance(may, dict), f"{file}, {name}: the repository's default token"
        assert {k for k, v in may.items() if v == "write"} <= ({"security-events"} if file == "codeql.yml" else set())
        if not any("libvmi/libkvmi" in line for line in commands(job)):
            continue
        builds += 1
        steps = job["steps"]
        built = next(i for i, step in enumerate(steps) if "libvmi/libkvmi" in step.get("run", ""))
        for step in steps[:built]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False, f"{file}, {name}: the token is in .git/config"
    assert builds == 5
