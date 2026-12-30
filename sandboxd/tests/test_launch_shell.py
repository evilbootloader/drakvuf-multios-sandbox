"""A guest whose shell execs the sample has no launcher, and neither has a sample started directly.

guests._linux_launch runs `/usr/bin/sleep 5; exec "$1"` in the injected shell, so the injected process IS the sample and
every later exec of it, and every child, is the sample's doing. Until 2026-12-30 guests._windows_launch started a sample
directly when its name or command line had a character cmd.exe would read: the reports of such traces are made again."""
from __future__ import annotations

import json

import pytest

from sandboxd import guests
from sandboxd.guests import PATHS, TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_signatures_linux import (  # noqa: F401  (fresh_loader is a fixture)
    NR, Trace, cape_analysis, fresh_loader, matched,
)
from sandboxd.tests import windows_trace as wintrace
from sandboxd.tests.windows_trace import DESKTOP, PING, WAIT

NR.setdefault("open", 2)


def run(trace, tmp_path, os_=TargetOs.UBUNTU, signatures=True):
    (tmp_path / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in trace.records))
    return cape_analysis.run_cape(PostprocessContext(tmp_path, PostprocessingConfig(), os_),
                                  CapeConfigSection(capa=False, signatures=signatures, compress_trace=False))


def launchers(results):
    return [p["process_name"] for p in results["behavior"]["processes"] if p.get("launcher")]


def works(trace, on=None):
    """What the report must not lose: a cron job."""
    trace.open("/etc/cron.d/update", flags="0x241", ret="0x4", on=on)


def the_samples(results):
    """No launcher, and the cron job is in the summary and matched."""
    assert launchers(results) == []
    assert "/etc/cron.d/update" in results["behavior"]["summary"]["write_files"]
    assert "linux_persistence_cron" in matched(results)


def sleeps(trace, pid=101, image="/usr/bin/sleep", seconds="5"):
    trace.clone(trace.pid, pid)
    trace.exec(pid, f"{image} {seconds}", image)


# --- controls: pass on HEAD -------------------------------------------------------------------------------------------

def test_control_the_launch_guests_makes():
    argv = guests._linux_launch(PATHS[TargetOs.UBUNTU], "/home/user/Desktop/s")
    assert argv == ["-e", "/usr/bin/sh", "-f", "-c", "-f", '/usr/bin/sleep 5; exec "$1"', "-f", "sh",
                    "-f", "/home/user/Desktop/s"]
    argv = guests._windows_launch(PATHS[TargetOs.WINDOWS], DESKTOP + "\\cmd.exe", '"C:\\some path"')
    assert argv == ["-e", PATHS[TargetOs.WINDOWS].shell, "-f", f'/c {PING} {WAIT} >nul & "{DESKTOP}\\cmd.exe" "C:\\some path"']


def test_control_a_sample_with_a_sleeping_child(tmp_path, fresh_loader):
    trace = Trace(image="/home/user/Desktop/s")
    sleeps(trace)
    works(trace)
    the_samples(run(trace, tmp_path))


def test_control_a_sample_that_ends_as_a_shell_and_slept_otherwise(tmp_path, fresh_loader):
    trace = Trace(image="/home/user/Desktop/s")
    sleeps(trace, seconds="6")
    works(trace)
    trace.exec(trace.pid, "/bin/sh -c :", "/bin/sh")
    the_samples(run(trace, tmp_path))


def test_control_the_windows_launch_still_has_its_launcher(tmp_path):
    results = wintrace.Trace().launched(DESKTOP + "\\sample.exe", "x").run(tmp_path, "sample.exe")
    assert wintrace.launchers(results) == [wintrace.CMD, wintrace.HOST, wintrace.WAITING]


# --- the flaw  -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("listed", [True, False], ids=["listed", "not listed"])
@pytest.mark.parametrize("shell", ["/bin/sh", "/usr/bin/sh", "/tmp/SH"])
def test_a_sample_that_ends_as_a_shell(tmp_path, fresh_loader, shell, listed):
    trace = Trace(image="/home/user/Desktop/s")
    if not listed:
        trace.records = [r for r in trace.records if "RunningProcess" not in r]
    sleeps(trace)
    works(trace)
    trace.exec(trace.pid, f"{shell} -c :", shell)
    the_samples(run(trace, tmp_path))


def test_a_child_named_as_the_windows_console_host(tmp_path, fresh_loader):
    trace = Trace(image="/home/user/Desktop/s")
    sleeps(trace)
    trace.clone(trace.pid, 102)
    trace.exec(102, "/tmp/conhost.exe", "/tmp/conhost.exe")
    works(trace, on=102)
    trace.exec(trace.pid, "/bin/sh -c :", "/bin/sh")
    the_samples(run(trace, tmp_path))


def test_a_script_for_env_sh_that_waits_five_seconds(tmp_path, fresh_loader):
    """No evasion: `#!/usr/bin/env sh` and a `sleep 5`. env execs /usr/bin/sh with the script."""
    script = "/home/user/Desktop/s.sh"
    trace = Trace(image="/usr/bin/env")
    trace.records[-1].update(FileName=script, CommandLine=f"/usr/bin/env sh {script}", interp="/usr/bin/env")
    trace.exec(trace.pid, f"sh {script}", "/usr/bin/sh")
    sleeps(trace)
    works(trace)
    the_samples(run(trace, tmp_path))


def test_the_launchs_own_sleep_and_a_file_submitted_as_sh(tmp_path, fresh_loader):
    """procmon armed before the launch's shell forked its `sleep 5`."""
    trace = Trace(image="/usr/bin/sh")
    trace.records.pop()                                 # the injected shell: only listed, never seen exec'd
    sleeps(trace)
    trace.exec(trace.pid, "/home/user/Desktop/sh", "/home/user/Desktop/sh")
    works(trace)
    the_samples(run(trace, tmp_path))


def test_an_android_program_that_ends_as_a_shell(tmp_path):
    trace = Trace(image="/data/local/tmp/s")
    sleeps(trace, image="/system/bin/sleep")
    works(trace)
    trace.exec(trace.pid, "/system/bin/sh -c :", "/system/bin/sh")
    results = run(trace, tmp_path, TargetOs.ANDROID, signatures=False)
    assert launchers(results) == []
    assert "/etc/cron.d/update" in results["behavior"]["summary"]["write_files"]


def test_a_windows_sample_named_cmd_started_directly(tmp_path):
    path = DESKTOP + "\\cmd.exe"
    trace = wintrace.Trace(injected_file=path)
    trace.loads(wintrace.CMD)
    trace.create(wintrace.CMD, 7500, PING, f"{PING} {WAIT}")
    trace.loads(7500)
    trace.sets(wintrace.CMD, "ByTheSample")
    results = trace.run(tmp_path, "cmd.exe")
    assert wintrace.launchers(results) == []
    assert wintrace.written(results) == {"ByTheSample"}


# --- more of the same: what else hangs on the classification -----------------------------------------------------------------

def test_a_process_it_takes_over_is_followed(tmp_path):
    trace = Trace(image="/home/user/Desktop/s")
    trace.records.insert(2, {"Plugin": "procmon", "PID": 900, "PPID": 1, "RunningProcess": "/usr/sbin/cron"})
    trace.names[900] = "/usr/sbin/cron"
    sleeps(trace)
    trace._record("ptracemon", trace.pid, "ptrace", Type="PTRACE_SETREGS", TargetPID=900)
    works(trace, on=900)
    trace.exec(trace.pid, "/bin/sh -c :", "/bin/sh")
    results = run(trace, tmp_path, signatures=False)
    assert [(f["pid"], f["target_pid"]) for f in results["trace_split"]["followed"]] == [(trace.pid, 900)]
    assert "/etc/cron.d/update" in results["behavior"]["summary"]["write_files"]
