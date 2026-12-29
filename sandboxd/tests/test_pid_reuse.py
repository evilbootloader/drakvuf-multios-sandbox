"""Capa is given exactly the sample's processes less the launch's, each with its own calls, whatever PIDs the
guest used again. What reaches capa is read off the extractor the real code builds, where capa itself would read it."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import behaviour, capa_integration
from sandboxd.postprocessing.plugins.plugin_base import (
    CapeConfigSection, FalcoConfigSection, PostprocessContext, PostprocessingConfig,
)
from sandboxd.tests.test_cape_signatures_linux import Trace as LinuxTrace, cape_analysis
from sandboxd.tests.windows_trace import DESKTOP, SAMPLE, SERVICES_PID, SVCHOST, TEMP, WAITING, Trace, reported

needs_capa = pytest.mark.skipif(not capa_integration.HAVE_FLARE_CAPA, reason="flare-capa is not installed")


@pytest.fixture
def fed(monkeypatch):
    """[(process name, PID, the calls capa read of it)], filled by a run."""
    import capa.capabilities.common
    out = []

    def read(rules, extractor, **_):
        for ph in extractor.get_processes():
            calls = [ch.inner.api for th in extractor.get_threads(ph) for ch in extractor.get_calls(ph, th)]
            out.append((extractor.get_process_name(ph), ph.address.pid, calls))
        return SimpleNamespace(matches={})

    monkeypatch.setattr(capa_integration, "_rules", lambda path: {})
    monkeypatch.setattr(capa.capabilities.common, "find_capabilities", read)
    return out


def calls(trace, pid, *names, tid=None):
    for name in names:
        trace.add("apimon", pid, name, tid=tid, Event="api_called", CalledFrom="0x1", ReturnValue="0x1", Arguments=[])


def launched():
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    calls(trace, SAMPLE, "GetTickCount")
    return trace


def of(fed, name):
    return [(pid, [c for c in calls if not c.startswith(("Nt", "Mm"))]) for process, pid, calls in fed if process == name]


# --- controls: pass on HEAD -------------------------------------------------------------------------------------------

@needs_capa
def test_control_the_sample_and_its_child_and_not_the_launch(tmp_path, fed):
    trace = launched()
    calls(trace, WAITING, "Sleep")
    trace.create(SAMPLE, 7500, TEMP + "\\svc.exe")
    calls(trace, 7500, "OpenProcess")
    trace.run(tmp_path, "sample.exe", capa=True)
    assert {name for name, _, _ in fed} == {"sample.exe", "svc.exe"}
    assert of(fed, "sample.exe") == [(SAMPLE, ["GetTickCount"])]
    assert of(fed, "svc.exe") == [(7500, ["OpenProcess"])]


# --- the flaw  -------------------------------------------------------------------------------------------------------

@needs_capa
def test_a_process_with_a_pid_the_launch_had(tmp_path, fed):
    trace = launched()                                  # PING has ended
    trace.create(SAMPLE, WAITING, TEMP + "\\svc.exe")
    calls(trace, WAITING, "OpenProcess", "WinExec")
    results = trace.run(tmp_path, "sample.exe", capa=True)
    assert reported(results).count(WAITING) == 2
    assert of(fed, "svc.exe") == [(WAITING, ["OpenProcess", "WinExec"])]
    assert "PING.EXE" not in {name for name, _, _ in fed}


@needs_capa
def test_two_children_of_one_process_with_one_pid(tmp_path, fed):
    trace = launched()
    trace.create(SAMPLE, 7500, TEMP + "\\stage1.exe")
    calls(trace, 7500, "OpenProcess", tid=7504)
    trace.exits(7500)
    trace.create(SAMPLE, 7500, TEMP + "\\stage2.exe")
    calls(trace, 7500, "WinExec", tid=7508)
    trace.run(tmp_path, "sample.exe", capa=True)
    assert of(fed, "stage1.exe") == [(7500, ["OpenProcess"])]
    assert of(fed, "stage2.exe") == [(7500, ["WinExec"])]


@needs_capa
def test_the_guests_process_with_a_pid_the_sample_had(tmp_path, fed):
    """scope "all": every process is in the behaviour, and capa still looks at the sample's only."""
    trace = launched()
    trace.create(SAMPLE, 7500, TEMP + "\\stage1.exe")
    calls(trace, 7500, "OpenProcess")
    trace.exits(7500)
    trace.create(SERVICES_PID, 7500, SVCHOST)
    calls(trace, 7500, "WinExec")
    trace.run(tmp_path, "sample.exe", capa=True, scope="all")
    assert {name for name, _, _ in fed} == {"sample.exe", "stage1.exe"}


# --- more of the same: other readers that ask by PID ----------------------------------------------------------------------------

def dropped(tmp_path, trace, pid, process, name):
    directory = tmp_path / "job" / "extracted"
    directory.mkdir(parents=True)
    (directory / "file.000001.mm").write_bytes(b"content")
    (directory / "file.000001.metadata").write_text(json.dumps(
        {"FileName": name, "PID": pid, "PPID": 1, "ProcessName": process, "SequenceNumber": 1}))
    (tmp_path / "job" / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in trace.records))
    return cape_analysis.run_cape(PostprocessContext(tmp_path / "job", PostprocessingConfig(), TargetOs.WINDOWS),
                                  CapeConfigSection(capa=False, signatures=False, compress_trace=False))


def pid_used_again():
    trace = launched()
    trace.create(SAMPLE, 7500, TEMP + "\\stage1.exe")
    trace.loads(7500)
    trace.exits(7500)
    trace.create(SERVICES_PID, 7500, SVCHOST)
    trace.loads(7500)
    return trace


def test_control_a_file_the_samples_process_dropped(tmp_path):
    results = dropped(tmp_path, pid_used_again(), 7500,
                      "\\Device\\HarddiskVolume2\\Users\\user\\AppData\\Local\\Temp\\stage1.exe", "\\Users\\user\\a.bin")
    assert len(results["dropped"]) == 1


def test_a_file_of_the_guests_process_with_a_pid_the_sample_had(tmp_path):
    results = dropped(tmp_path, pid_used_again(), 7500,
                      "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe", "\\Windows\\Temp\\b.bin")
    assert results["dropped"] == []


def test_falco_and_the_guests_process_with_a_pid_the_sample_had(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(json.dumps([{"rule": "shadow opened", "desc": "d", "output": "%fd.name", "priority": "WARNING",
                                  "condition": "evt.type = open and fd.name = /etc/shadow"}]))
    trace = LinuxTrace(image="/home/user/Desktop/s")
    trace.clone(trace.pid, 200)
    trace.exec(200, "/usr/bin/true", "/usr/bin/true")
    trace._record("procmon", 200, "do_exit", ExitStatus=0, ExitStatusStr="EXIT_SUCCESS")
    trace.names[1] = "/usr/lib/systemd/systemd"
    trace.clone(1, 200)
    trace.exec(200, "/usr/sbin/cron", "/usr/sbin/cron")
    trace.open("/etc/shadow", on=200)
    job = tmp_path / "job"
    job.mkdir()
    (job / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in trace.records))
    config = PostprocessingConfig(falco=FalcoConfigSection(rules_files=[rules], local_rules_directory=tmp_path / "none"))
    results = cape_analysis.run_cape(PostprocessContext(job, config, TargetOs.UBUNTU),
                                     CapeConfigSection(capa=False, signatures=False, compress_trace=False))
    assert results["falco"]["alerts"] == []


@pytest.mark.parametrize("image, listed", [
    ("\\Device\\HarddiskVolume2\\Users\\user\\AppData\\Local\\Temp\\stage1.exe", 1),
    ("\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe", 0),
    ("", 1),        # a dump that names no program stays: nothing says it is not the sample's
])
def test_a_dump_of_a_process_with_a_pid_the_sample_had(tmp_path, image, listed):
    directory = tmp_path / "job" / "procdumps"
    directory.mkdir(parents=True)
    (directory / "procdump.1").write_bytes(b"content")
    (directory / "procdump.1.metadata").write_text(json.dumps(
        {"DataFileName": "procdump.1", "PID": 7500, "ProcessName": image, "TargetPID": 7500, "TargetName": image}))
    (tmp_path / "job" / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in pid_used_again().records))
    results = cape_analysis.run_cape(PostprocessContext(tmp_path / "job", PostprocessingConfig(), TargetOs.WINDOWS),
                                     CapeConfigSection(capa=False, signatures=False, compress_trace=False))
    assert len(results["procdump"]) == listed
