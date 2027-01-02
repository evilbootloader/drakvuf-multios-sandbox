#!/usr/bin/env python3
"""Dom0: ONE job through the deployed sandboxd (stages.Analysis.run) with an in-process stand-in for the platform.

VLAN 3, directories of its own, offline egress, no sweep. It holds the daemon's lock while it runs: a daemon starts by
destroying every clone it finds. Nothing starts unless no other clone and no drakvuf runs. A monitor samples drakvuf's memory and ends it past --kill-mib,
so a memory test cannot take Dom0 down.

usage: gjob.py OUT OS SAMPLE [--timeout S] [--plugins a,b] [--kill-mib N] [--no-post] [--gpu] [--keep]
               [--repo DIR] [--drakvuf BINARY]
   --repo is where sandboxd is imported from; the directory of --drakvuf goes first on PATH, so an `injector`
   beside it is used too."""
import argparse
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("out", type=Path); ap.add_argument("os"); ap.add_argument("sample", type=Path)
ap.add_argument("--timeout", type=int, default=60); ap.add_argument("--plugins", default="")
ap.add_argument("--kill-mib", type=int, default=3000); ap.add_argument("--no-post", action="store_true")
ap.add_argument("--gpu", action="store_true")
ap.add_argument("--sim", action="store_true", help="simulated egress through the local FakeNet"); ap.add_argument("--keep", action="store_true")
ap.add_argument("--repo", default="/root/drakvuf-multios-sandbox", help="where sandboxd is imported from"); ap.add_argument("--env", action="append", default=[])
ap.add_argument("--cancel", type=float, default=None); ap.add_argument("--args", default=None); ap.add_argument("--drakvuf", default=None, help="another drakvuf binary")
a = ap.parse_args()
REPO, VLAN = Path(a.repo), 3


def sh(*argv, timeout=60):
    return subprocess.run([str(x) for x in argv], capture_output=True, text=True, timeout=timeout)


# sandboxd.daemon's LOCK_PATH, until this process ends. Asking only at the start whether a daemon ran let one start
# during a job: its sweep destroyed the clone and removed its volume, which read as a clone lost for no reason
lock = os.open("/run/lock/sandboxd.lock", os.O_RDWR | os.O_CREAT, 0o600)
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    sys.exit("/run/lock/sandboxd.lock is held, the operator's daemon is running or another job is: not started")
doms = [x.split()[0] for x in sh("xl", "list").stdout.splitlines()[1:]]
if set(doms) - {"Domain-0", "platform", "auditvm"} or sh("pgrep", "-x", "drakvuf").returncode == 0:
    sys.exit(f"Dom0 is not idle: {doms}")
free = int(re.search(r"free_memory\s*:\s*(\d+)", sh("xl", "info").stdout).group(1))
if free < 9000:
    sys.exit(f"only {free} MiB free in Xen")
for line in Path("/etc/sandboxd/sandboxd.env").read_text().splitlines():
    m = re.match(r"([A-Z_][A-Z0-9_]*)=(.*)$", line)
    if m and not re.search("TOKEN|SECRET|PASS|KEY|CRED|AUTH", m[1]) or m and m[1] == "SANDBOXD_PASSTHROUGH_WINDOWS":
        os.environ[m[1]] = m[2].strip("\"'")
os.environ.update(x.split("=", 1) for x in a.env)
os.environ["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
if a.drakvuf:
    # sandboxd finds `drakvuf` and `injector` by PATH: one that is not there is the installed one, unsaid. So the
    # binary is a file called drakvuf, with an injector beside it, and its directory is named as it is from here:
    # the directory changes below, where a path that was right here named nothing, and the installed engine ran
    engine = Path(a.drakvuf).resolve()
    if engine.name != "drakvuf":
        sys.exit(f"--drakvuf names a file called drakvuf (the engine is found by PATH), not {engine.name}")
    missing = [name for name in ("drakvuf", "injector") if not os.access(engine.parent / name, os.X_OK)]
    if missing:
        sys.exit(f"no {' and no '.join(missing)} in {engine.parent}: the installed engine would run in its place")
    os.environ["PATH"] = str(engine.parent) + ":" + os.environ["PATH"]
os.chdir(REPO); sys.path.insert(0, str(REPO))
if a.drakvuf and [shutil.which(name) for name in ("drakvuf", "injector")] != [str(engine.parent / name) for name in ("drakvuf", "injector")]:
    sys.exit(f"PATH does not find the engine in {engine.parent}: the installed one would run in its place")
import logging  # noqa: E402
a.out.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", filename=a.out / "sandboxd.log")
from sandboxd import api as A, stages as S  # noqa: E402
from sandboxd.runner import Runner  # noqa: E402

BODY, NAME, JOB = a.sample.read_bytes(), a.sample.name, str(uuid.uuid4())
if a.no_post:
    S.postprocess_in_child = lambda *x, **k: None


BEGAN = [None]


class Platform:
    worker_id = "review"
    asked = None
    manifest = None

    def report_state(self, *x, **k): pass
    def heartbeat(self, job_id):
        ask = a.cancel is not None and BEGAN[0] is not None and time.time() - BEGAN[0] >= a.cancel
        if ask and not self.asked: self.asked = time.time(); print(f"cancellation asked for {self.asked - BEGAN[0]:.0f} s into the trace", flush=True)
        return A.Heartbeat(lease_expires_at="2099-01-01T00:00:00Z", cancel_requested=ask)
    def fetch_sample(self, url, dest, *, expected_sha256, timeout=None):
        dest.parent.mkdir(parents=True, exist_ok=True); dest.write_bytes(BODY); return len(BODY)
    def artifact_tickets(self, job_id, sizes): return {n: A.Ticket(url="x", fields={}, expires_in=900) for n in sizes}
    def upload_artifact(self, ticket, name, path):
        to = a.out / "kept" / name; to.parent.mkdir(parents=True, exist_ok=True); shutil.copy(path, to)
    def complete(self, job_id, manifest, score=None, state="completed", recording_incomplete=False): self.manifest = manifest


work = a.out / "work"
cfg = S.Config(staging_dir=work / "staging", results_dir=work / "results", config_dir=work / "cfg")
cfg.console_enabled = False
cfg.keep_results = a.keep
if hasattr(cfg, "disk"):        # as daemon.Settings reads them
    mib = {k: int(os.environ[v]) << 20 for k, v in (("trace", "SANDBOXD_TRACE_MAX_MIB"), ("capture", "SANDBOXD_CAPTURE_MAX_MIB")) if v in os.environ}
    cfg.disk = dataclasses.replace(cfg.disk, **mib); print("limits", cfg.disk)
if a.sim:
    from sandboxd import egress as E
    cfg.exits = (E.OFFLINE_EXIT, E.Exit(name="sim-local", mode=E.EgressMode.SIMULATED))
for d in (cfg.staging_dir, cfg.results_dir, cfg.config_dir):
    d.mkdir(parents=True, exist_ok=True)
done, peak, log = threading.Event(), [0], open(a.out / "monitor.jsonl", "w")
CLONE = ("windows_gpu" if a.gpu else a.os) + f"_sandbox-{VLAN}-clone"


def ours(pid):
    """Whether process `pid` was started by this one, or by one it started."""
    for _ in range(8):
        try:
            pid = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1]
        except (OSError, IndexError):
            return False
        if int(pid) == os.getpid():
            return True
        if int(pid) <= 1:
            return False
    return False


def monitor():
    began = None
    while not done.wait(1):
        me = Path("/proc/self/status").read_text()
        size = max((f.stat().st_size for f in cfg.results_dir.glob("*/trace.log")), default=0)
        kids = [x for x in sh("pgrep", "-af", "samplehooks").stdout.splitlines() if "pgrep" not in x]
        print(json.dumps({"t": round(time.time() - (began or time.time()), 1), "self_rss": int(re.search(r"VmRSS:\s+(\d+)", me).group(1)) // 1024,
                          "self_hwm": int(re.search(r"VmHWM:\s+(\d+)", me).group(1)) // 1024, "trace_mib": size >> 20, "locators": len(kids)}), file=log, flush=True)
        for pid in sh("pgrep", "-x", "drakvuf").stdout.split():
            if not ours(pid):
                continue        # one somebody else started meanwhile is not this job's to measure, or to end
            try:
                st = Path(f"/proc/{pid}/status").read_text()
                argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if "VmRSS:" not in st:
                continue
            rss = int(re.search(r"VmRSS:\s+(\d+)", st).group(1)) // 1024
            swap = int(re.search(r"VmSwap:\s+(\d+)", st).group(1)) // 1024
            if began is None and b"-a" in argv:
                began = BEGAN[0] = time.time(); (a.out / "drakvuf.argv").write_text(" ".join(x.decode() for x in argv))
            if rss + swap > peak[0]: peak[0] = rss + swap
            print(json.dumps({"t": round(time.time() - (began or time.time()), 1), "pid": int(pid), "rss": rss, "swap": swap,
                              "domains": None}), file=log, flush=True)
            if rss + swap > a.kill_mib:
                os.kill(int(pid), signal.SIGKILL); print(f"STOPPED drakvuf at {rss + swap} MiB, {time.time() - began:.0f} s into the trace", flush=True)


t = threading.Thread(target=monitor, daemon=True); t.start()
want = dict(job_id=JOB, target_os=a.os, submitted_filename=NAME, required_mib=8400, attempt=1, sample_url="x",
            sha256=hashlib.sha256(BODY).hexdigest(), lease_expires_at="2099-01-01T00:00:00Z", use_gpu=a.gpu,
            plugins=[p for p in a.plugins.split(",") if p], egress_exit="sim-local" if a.sim else None, egress_mode="simulated" if a.sim else None, timeout=a.timeout, disable_sysret=None, arguments=a.args)
fields, api, t0 = {f.name for f in dataclasses.fields(A.Lease)}, Platform(), time.time()
try:
    analysis = S.Analysis(api, Runner(), cfg)
    out = analysis.run(A.Lease(**{k: v for k, v in want.items() if k in fields}), VLAN)
    print("teardown", getattr(analysis, "cleanup_status", "not kept"), f"{time.time() - api.asked:.0f} s after the cancellation" if api.asked else "")
    print("OUTCOME", out.state, out.failure_reason, out.cleanup_status, f"{time.time() - t0:.0f} s")
except BaseException as exc:  # noqa: BLE001
    print("OUTCOME raised", repr(exc)[:400])
done.set(); t.join(5)
(a.out / "manifest.json").write_text(json.dumps(api.manifest, indent=1, default=str))
left = cfg.results_dir / JOB
if left.exists():
    shutil.move(str(left), str(a.out / "results"))
print("notes:", (api.manifest or {}).get("notes"), "| drakvuf peak", peak[0], "MiB | domains after:",
      [x.split()[0] for x in sh("xl", "list").stdout.splitlines()[1:]], "| LV left:", CLONE in sh("lvs", "--noheadings", "-o", "lv_name", "vg-root").stdout)
print("GJOB-END")
