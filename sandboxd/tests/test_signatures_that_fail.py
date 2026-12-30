"""A signature that says nothing is not one that says no: the report names those that failed, and runs those it can."""
from __future__ import annotations

import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import load_signatures, plugins
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_noise import created, launched, signed
from sandboxd.tests.test_cape_split import cape_analysis, write_trace
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")
SYSTEM32 = "C:\\Windows\\System32\\"
POWERSHELL = SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"


def test_a_command_that_makes_a_signature_raise_is_in_incomplete(tmp_path, monkeypatch):
    # A strict decoder and half a character, which the sample can write into any command
    load_signatures(CapeConfigSection().community)
    [fails] = [s for s in plugins.list_plugins("signatures") if s.name == "powershell_command_suspicious"]
    monkeypatch.setattr(fails, "run", lambda self: b"\x00".decode("utf-16-le"))
    _, results = signed(tmp_path, created(0x20, 130, 140, POWERSHELL, "powershell -enc AAAA"))
    failed = {f["name"] for f in results["statistics"]["signature_failures"]}
    assert failed
    [said] = [e for e in results["incomplete"] if "signatures" in e["what"]]
    assert said["count"] == len(failed) and all(name in said["what"] for name in failed)


@pytest.mark.parametrize("command,signature", [
    ("whoami /all", "system_user_discovery_cmd"), ("systeminfo", "system_info_discovery_cmd"), ("PING.EXE -n 1 192.0.2.1", None)])
def test_a_signature_with_an_end_and_no_calls_is_run(tmp_path, command, signature):
    found, results = signed(tmp_path, created(0x20, 130, 140, SYSTEM32 + command.split()[0], command))
    assert {name for name in found if name.startswith("system_")} == ({signature} if signature else set())
    assert results["statistics"]["signature_failures"] == [] and not results.get("incomplete")


def report(tmp_path, **cape) -> dict:
    job = write_trace(tmp_path, *launched())
    cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                           CapeConfigSection(capa=False, compress_trace=False, **cape))
    return json.loads((job / "cape_results.json").read_bytes())


def test_signatures_that_fail_as_a_whole_leave_the_report(tmp_path, monkeypatch):
    def broken(*_):
        raise RuntimeError("no such thing")
    monkeypatch.setattr(plugins, "calc_scoring", broken)
    results = report(tmp_path)
    assert results["behavior"]["summary"]["write_keys"]
    [said] = results["incomplete"]
    assert "`signatures`" in said["what"] and "no such thing" in said["why"]


def test_a_host_without_signatures_says_so(tmp_path):
    (tmp_path / "job").mkdir()
    [said] = report(tmp_path / "job", community=tmp_path / "none")["incomplete"]
    assert "signatures" in said["what"]
