"""One analysis, start to finish.

Issue #41 (DRAFT-060). The sequence the C watcher drove through five shell
callbacks, as one function with the state reporting the platform expects.

## The shape the server enforces

`/claim` sets the job to `cloning` before this ever runs, and
`WORKER_TRANSITIONS` (routers/worker.py:58) permits:

    cloning    -> preparing  | cleaning
    preparing  -> executing  | cleaning
    executing  -> collecting | cleaning
    collecting -> cleaning
    cleaning   -> completed | failed | cancelled | interrupted

**Every terminal state is reachable only from `cleaning`.** That is not a
formality: it is the server refusing to record an analysis as finished by a
path that did not tear its clone down. So every exit here goes through
`_destroy`, including the ones that failed before a clone existed -- reporting
`cleaning` for a job with nothing to clean is honest, and the alternative is a
409 on the terminal report and a job stuck in `executing` forever.

**The domain is destroyed BEFORE `collecting`, not after it** (2026-10-30).
Nothing in collection needs a live guest -- postprocessing reads files, the
upload sends them -- and a guest left running meant a console could still type
into it while its artifacts were being pulled (the `KNOWN GAP (DRAFT-056)`
that `routers/console.py` carried). The staged sample is the one thing that
outlives the domain: `cape_analysis` scans it, so `_remove_staging` runs last.

## Why the heartbeat is not optional

`LEASE_SECONDS` is 120 and the trace phase alone can run to 180. Without a
heartbeat the lease lapses mid-analysis, the platform's maintenance sweep marks
the job `interrupted`, and this process carries on tracing a job that has
already been written off. The beat also carries the ONLY cancellation signal
that can reach a running job, because Dom0 has no inbound listener.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import signal
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path

from . import (config, disk, egress, guests, samplehooks, screenshots, stagehooks, sweep, timing,
               tor, unpack, vnc)
from .api import TooLarge
from .clone import CloneBuilder, CloneError, CloneSpec
from .egress import EgressUnavailable, Exit
from .guests import Interaction, Job, SampleKind, TargetOs, TraceOptions
from .passthrough import Passthrough, WithdrawnError, configured
from .proc import CommandError
from .resources import template_config
from .postprocessing.paths import (CAPE_RESULTS, DUMPS_DIR, DUMPS_ZIP, EXTRACTED_DIR,
                                   EXTRACTED_ZIP, IPT_DIR, IPT_ZIP, PROCDUMPS_DIR,
                                   SCREENSHOTS_DIR, SCREENSHOTS_INDEX)
# The child-process runner, not the plugins: since 2026-11-03 the daemon does
# not import capa or vivisect at all (sandboxd/postprocessing/child.py).
from .postprocessing.child import postprocess_in_child
from .postprocessing.first_run import FIRST_RUN_SEEN
# Standard library only: which procdumps are the sample's, by the report
from .postprocessing import procdumps, report_facts

# Well inside LEASE_SECONDS=120: twelve beats per lease, so a run of failures
# on a busy platform is survivable where a single missed beat used to eat a
# quarter of the margin.
#
# Lowered from 30s on 2026-08-26, and the console is why. The beat is the only
# channel that can reach a running job -- Dom0 has no inbound listener -- so
# **one interval is the latency floor for opening a live console** (DRAFT-056)
# and for a cancellation landing. At 30s an operator waited half a minute to
# see a screen; at 10s it is prompt enough to be usable.
#
# The cost is one small row UPDATE per beat per running job. With MAX_CLONES=2
# that is twelve updates a minute, against a Postgres on the same container.
log = logging.getLogger("sandboxd.stages")

# A guest with no emulated display has nothing on its VNC
_NO_VGA = re.compile(r"""^\s*vga\s*=\s*['"]none""", re.M)

HEARTBEAT_INTERVAL = 10.0

#: The sample's own directory in the job's staging directory. The submitter
#: chooses the sample's name, and the daemon keeps work files of its own for
#: the job (hooks.txt, located.json, hints.txt, hints.json, incomplete.json,
#: the first of two runs). In one directory a sample named `hooks.txt` was
#: replaced by the hook list before it was delivered (2026-12-24).
SAMPLE_DIR = "sample"


def _work_dir(sample: Path) -> Path:
    """Where the work files of the staged `sample`'s job are: the job's staging
    directory, one above the sample's own, where no submitted name reaches."""
    return sample.parent.parent


def _must_stay_inside(path: Path, root: Path, what: str) -> None:
    """Refuse a path that escaped the directory it was built from.

    `naming` rejects the values that could do this before they are joined, so
    reaching here means either that check was weakened or a new caller built a
    path some other way. Either is worth stopping for: the paths guarded by
    this are handed to `open(..., "wb")` and `shutil.rmtree` as root.

    `resolve()` on both sides, so `..` and any symlink in the staging or
    results tree are settled before the comparison rather than after it.
    """
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(
            f"{what} path escapes its root: {path} is not inside {root}. "
            f"Refusing the job rather than writing outside the tree."
        )

# The platform's `manifest.MAX_ARTIFACTS`, and it must not exceed it.
# `extracted/` is named after files the SAMPLE wrote, so the real ceiling is
# however many it drops; hitting the cap sets `truncated` rather than silently
# listing a prefix.
#
# **It was 2048 against the platform's 1024 until 2026-10-30.** A run with
# 1025-2048 files built a manifest `/complete` refused with a 422, raised as a
# ProtocolError from `_report_terminal` -- outside `run`'s `try` -- so the job
# sat in `cleaning` with its artifacts uploaded and no manifest. Screenshots
# (DRAFT-054) add up to `config.SCREENSHOT_MAX_FRAMES` files per job (450
# then, 750 since 2026-11-02) and made that reachable. Lower is
# safe; higher is that bug.
MAX_ARTIFACTS = 1024

# The platform's `config.max_artifact_bytes`, and it must not exceed it: a larger
# file gets no upload ticket. The sample chooses how large a file it writes
# SAYS it is, terabytes for the price of one call, so a file over this is not
# read either (`_collect`).
MAX_ARTIFACT_BYTES = 0xFFFFFFF0

# **`ArtifactRequest.artifacts` on the platform is capped at 64 names, and that
# cap is PER CALL rather than per job** -- routers/worker.py says so and invites
# a second call. This module used to ask for all of them in one request, so any
# run producing more than 64 files got a 422, which `_post` raises as a
# ProtocolError with no retry, which `run` records as `failed`. A completely
# successful analysis was thrown away, artifacts and all, and `memdump` alone
# routinely produces more than 64 files.
#
# Must not exceed the server's `max_length`. Lower is safe; higher is the bug
# above.
TICKET_BATCH = 64

# Reserved names from result-schema.md §4.1.
TRACE_LOG = disk.TRACE_LOG
TRACE_STDERR = "trace.stderr"
PRECONFIG_LOG = "preconfig.log"
CAPTURE = "capture.pcap"
#: The lines a run's memory gave for a second one, as an artifact: the
#: platform offers "Run again" on a job whose manifest lists it, and leases
#: the job made from that a URL to it (routers/jobs.py::second_run).
HINTS = "hints.txt"


class Cancelled(Exception):
    """The operator asked for this to stop. Not a failure."""


class FellShort(Exception):
    """The second of two runs shows less than the first by its own account."""


@dataclass
class Outcome:
    state: str
    failure_stage: str | None = None
    failure_reason: str | None = None
    cleanup_status: str | None = None
    manifest: dict | None = None
    artifacts: list = field(default_factory=list)
    # CAPE's malscore and its word (report_facts.score), sent with the
    # manifest; None for a run with no report or none in it
    score: dict | None = None
    # What was recorded of the run is not all of it: an entry of `_incomplete`,
    # or of the report's list, has `recording`
    recording_incomplete: bool = False


class Heartbeat:
    """Extends the lease in the background, and watches for cancellation.

    A thread rather than a beat between stages: the trace is a single blocking
    call that outlives the lease, so nothing else would beat during it.

    **It beats until the clone is gone, a cancellation included.** It used to
    end with the beat that brought one. The lease then ran out under a clone
    that was still being traced, the platform wrote the job off, its refusal
    of the `cleaning` report ended the run in an exception, and the host kept
    back a VLAN that had been cleaned up (finding 41 of 2026-12-24).
    """

    def __init__(self, api, job_id: str, interval: float = HEARTBEAT_INTERVAL):
        self._api = api
        self._job_id = job_id
        self._interval = interval
        self._stop = threading.Event()
        self.cancelled = threading.Event()
        # Set when the operator asks for a live console. An Event rather than a
        # flag because the trace is a blocking call: the stage machine waits on
        # this without polling the API itself.
        self.console_wanted = threading.Event()
        self._thread: threading.Thread | None = None
        # The command the run is blocked on, if a cancellation may end it, how
        # long it may take to, and the one that was asked and when.
        self._child = None
        self._grace = 0.0
        self._asked = None
        self._asked_at = 0.0

    def __enter__(self) -> Heartbeat:
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"heartbeat-{self._job_id[:8]}")
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self._interval)

    def ends(self, child, grace: float = 0.0) -> None:
        """A cancellation ends `child`, a command that may take minutes. The
        run finds out as it returns. `grace`: seconds it is given to finish
        what it writes, for one whose output is wanted all the same."""
        self._child, self._grace = child, grace
        if self.cancelled.is_set():
            self._end()

    def _end(self) -> None:
        """Ask first, for DRAKVUF to take its hooks out of the guest; kill
        what is still there at the first beat after its grace."""
        child = self._child
        try:
            if child is None or not child.running():
                return
            if child is not self._asked:
                self._asked, self._asked_at = child, time.monotonic()
                child.interrupt()
            elif time.monotonic() - self._asked_at >= self._grace:
                child.stop(grace=0)
        except ProcessLookupError:
            pass            # it ended by itself, just now

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self.beat()

    def beat(self) -> None:
        """One beat: the thread's, and the run's own where it has to know now
        whether it was cancelled."""
        try:
            beat = self._api.heartbeat(self._job_id)
        except Exception:
            # Not fatal on its own: the platform may be restarting, and the
            # lease has room for a missed beat -- four fit inside
            # LEASE_SECONDS=120.
            #
            # **A sustained outage is NOT handled here, deliberately.** A
            # counter of consecutive failures used to be kept, with a
            # comment arguing that "one blip" and "the platform is gone"
            # need different answers -- but nothing ever read it, so the
            # answer was the same either way. Rather than leave a field
            # describing behaviour that does not exist, the honest position
            # is recorded: if the platform stays away the lease lapses,
            # `maintenance.reap` marks the job `interrupted`, and this run
            # traces to the end of its budget and then gets a 409 on its
            # terminal report. Wasteful, bounded, and not silent. The VLAN
            # is not part of the cost: `Analysis.cleanup_status`.
            return
        if beat.console_requested:
            self.console_wanted.set()
        if beat.cancel_requested:
            self.cancelled.set()
            self._end()


@dataclass
class Config:
    """Everything about this Dom0 that an analysis needs."""

    # **Defaults come from `sandboxd/config.py`, which is where an operator
    # tunes this host.** They were literals here until 2026-08-31, duplicating
    # `automation/platform.env` -- so changing the bridge there moved the shell
    # pipeline and left sandboxd writing the old name into every clone config.
    # A clone on a bridge with no isolation rules looks like a working analysis.
    vg: str = config.VG_NAME
    bridge: str = config.ANALYSIS_BRIDGE
    subnet: str = config.SUBNET_PREFIX
    staging_dir: Path = config.STAGING_DIR
    results_dir: Path = config.RESULTS_DIR
    config_dir: Path = config.CONFIG_DIR
    repo_root: Path = config.DOM0_REPO_ROOT
    # Per-host, as the Android env file's ${APK_INSTALL_WAIT:-20} already was.
    # Lowering one below what was measured is how a preconfig starts handing a
    # still-running install to the trace -- see `timing.py` for each number and
    # what measured it.
    waits: timing.Waits = field(default_factory=timing.Waits)
    # Well inside LEASE_SECONDS=120, so two consecutive failures still leave
    # margin. Configurable because the lease TTL is, and because a fixed value
    # made cancellation untestable without waiting a real interval.
    heartbeat_interval: float = config.HEARTBEAT_INTERVAL
    # SANDBOXD_PLUGINS. None means "use the measured per-OS defaults", which is
    # what an unset variable gives -- so absence is exactly today's behaviour.
    # A measurement tool for sizing a plugin's cost (DRAKVUF #108) rather than
    # a configuration knob; DRAFT-052 records a real per-job selection and
    # supersedes it. See guests.parse_plugins_override.
    plugins: tuple[str, ...] | None = None

    # --- live console (DRAFT-056), off unless the platform asks -------------
    #
    # `console_enabled` here is a local kill switch, set from
    # SANDBOXD_CONSOLE_ENABLED. The platform has its own CONSOLE_ENABLED and
    # will simply never set console_requested when it is off, so this is a
    # second, Dom0-side "no" -- an operator can refuse sessions on this host
    # without touching the platform.
    #
    # **Off by default, and it really is off**, which it was not until
    # 2026-08-27: the field read `True` with no environment override at all,
    # while the comment below and routers/console.py both said the console was
    # off by default on both sides. A host therefore opened a relay socket per
    # analysis with no way to stop it short of editing this file, and only the
    # platform's own default kept that from reaching anything.
    #
    # DEPLOYMENT NOTE: a Dom0 that was relying on the old hard-coded `True`
    # must now set SANDBOXD_CONSOLE_ENABLED=1 to keep serving consoles.
    console_enabled: bool = config.CONSOLE_ENABLED

    # --- screenshots (DRAFT-054), on unless the host turns them off --------
    #
    # SANDBOXD_SCREENSHOTS_ENABLED. Unlike the console this opens nothing
    # toward the platform: it reads the clone's VNC console on Dom0's loopback
    # and writes PNGs into the job directory. See sandboxd/screenshots.py.
    screenshots_enabled: bool = config.SCREENSHOTS_ENABLED
    screenshot_interval: float = config.SCREENSHOT_INTERVAL
    screenshot_max_frames: int = config.SCREENSHOT_MAX_FRAMES
    screenshot_max_bytes: int = config.SCREENSHOT_MAX_BYTES

    # SANDBOXD_KEEP_RESULTS. See `_remove_results` for when a results
    # directory is deleted, and the two cases that keep it anyway.
    keep_results: bool = config.KEEP_RESULTS
    # SANDBOXD_POSTPROCESS_MAX_MIB: the postprocessing child's RLIMIT_DATA.
    # The arithmetic, and the OOM kill it answers, are at the constant.
    postprocess_max_mib: int = config.POSTPROCESS_MAX_MIB
    # SANDBOXD_ENGINE_MAX_MIB, to say it on a job: `Runner` is what sets it.
    engine_max_mib: int = config.ENGINE_MAX_MIB
    # What one run may write, and what is left free: SANDBOXD_TRACE_MAX_MIB
    # and its neighbours, at the constants.
    disk: disk.Limits = field(default_factory=disk.Limits)
    # `disk.Results.outstanding` of the daemon: what the jobs beside this one
    # still need of the disk
    outstanding: Callable[[str], int] = lambda job_id: 0
    api_base: str = ""
    # The listener the BROWSER reaches -- see Settings.console_api.
    console_api: str = ""
    worker_token: str = ""
    ssl_context: object = None
    # The anchor must be schedulable with no guest input -- `nano`, `gedit` and
    # a SIGTTIN-stopped background job are all not -- and it must be root.
    #
    # **A job that chooses whose rights its sample has (`Lease.run_as`) keeps
    # these anchors** (2026-12-26). One was looked for, for each guest, and what
    # was found is worse than changing the rights at the launch
    # (`GuestPaths.run_as`). Measured on Dom0 against the states saved
    # 2026-12-26 and 2026-12-23:
    #
    # * Ubuntu, as the user. Nothing of the desktop's user wakes by itself often
    #   enough. An injection into `gnome-shell` waited up to 49 s (12 in one
    #   clone), into `gsd-color` and `tracker-miner-fs-3` 38 to 61 s, and
    #   `systemd --user` never ran in 100 s. PID 1, asked in the same way,
    #   waited up to 26 s, and `setpriv` adds nothing to that. The preconfig
    #   budget is 60 s for all of its injections.
    # * Windows, as administrator. `services.exe`, the network step's anchor, is
    #   SYSTEM in session 0: no desktop, no screenshots of what the sample
    #   shows, another profile. One process of the desktop had the full token,
    #   a `taskhostw.exe` that a scheduled task had left there; it took the
    #   injection, but nothing promises it in the next saved state, and
    #   `vmi-process-list` cannot tell it from the other one. `explorer.exe` with
    #   the verb `runas` gives the user's own full token on the desktop.
    #
    # **Only Ubuntu anchors on PID 1.** systemd, so samples run as root; that
    # cost was accepted deliberately when the Ubuntu path was built, and is
    # accepted still.
    #
    # Android went to PID 1 on 2026-08-29 and came back on 2026-08-31, because
    # Android's `init` does not provide a runtime environment for
    # `app_process64` and the APK path needs one. So the anchor is a
    # backgrounded `ping` against 127.0.0.1 -- self-scheduling, single-threaded,
    # and aimed at loopback so anchor traffic stays out of the per-sample pcap.
    # The full case, including the argument for PID 1 that it reversed, is in
    # `docs/checklists/android.md` and `docs/TROUBLESHOOTING.md`.
    #
    # **The costs PID 1 removed are therefore live again for Android, and for
    # Windows, which is the same shape.** These PIDs are valid only for the
    # .bak they were read from and must be re-derived after every template
    # re-save; a stale one fails SILENTLY, because `injector` attaches to
    # whatever PID it is handed. Android has been 3163, 3164, 3174 and now
    # 3251.
    #
    # **Windows 4696 was recorded once, not three times.** Android's list above
    # is what makes its current value trustworthy -- the anchor was confirmed
    # stable across re-saves. DRAFT-034 asked for the same three-boot record on
    # Windows and closed without it, so 4696 rests on the single job of
    # 2026-09-05. Treat a Windows trace that produces nothing as a question
    # about this number first.
    #
    # Do not auto-discover either by process-name grep: Android runs two
    # processes named `init`, and the anchor is deliberately unremarkable so
    # the string `drakvuf` appears nowhere a sample can read (issue #7).
    injection_pids: dict = field(default_factory=lambda: {
        os_: pid
        for os_, pid in {
            TargetOs.UBUNTU: config.INJECTION_PID_UBUNTU,
            TargetOs.WINDOWS: config.INJECTION_PID_WINDOWS,
            TargetOs.ANDROID: config.INJECTION_PID_ANDROID,
        }.items()
        if pid
    })
    # The guests whose NETWORK step anchors on a different process from the
    # rest of the job. A guest not listed configures its network from its
    # `injection_pids` anchor, as every guest did until 2026-11-11.
    #
    # **Windows, because `netsh` needs an administrator token.** The sample's
    # anchor is `explorer.exe`, which runs as the analysis user at Medium
    # integrity: UAC filters the Administrators group out of its token. From it
    # `netsh` printed "The requested operation requires elevation (Run as
    # administrator)" and exited 1, and `shellexec` returns at process start, so
    # Dom0 saw a successful injection while every clone kept DHCP, took a
    # 169.254 address and reached nothing in any egress mode (2026-11-11,
    # TROUBLESHOOTING "A Windows clone has no network in any egress mode").
    #
    # `services.exe` runs as SYSTEM, so the `cmd.exe` it is made to create does
    # too. Measured on Dom0 2026-11-11 against the state saved 2026-11-04, ten
    # clones in a row each: services.exe 10/10 with the address set and HTTPS
    # out through `tor`, `createproc` taking 19.0 s every time; the first
    # svchost.exe 9/10 plus one unverified at 0.2 s, but it is one of ~50
    # svchost.exe and has no name to be found by after a re-save;
    # winlogon.exe never scheduled and timed out at 60 s. The 19 s comes out of
    # the 60 s preconfig budget the sample's writefile shares -- re-time it
    # after every re-save, since it is a property of the saved state.
    #
    # The sample itself still starts from explorer.exe: as the user, on the
    # desktop, the way a person would launch it. Only the network step, which
    # runs before the trace and carries no sample-derived text, runs elevated.
    netcfg_pids: dict = field(default_factory=lambda: {
        os_: pid
        for os_, pid in {
            TargetOs.WINDOWS: config.INJECTION_PID_WINDOWS_NETCFG,
        }.items()
        if pid
    })
    # The display card a Windows job can ask for, or None. One object, shared by
    # every job: it holds the lock that makes a second one wait.
    passthrough: Passthrough | None = field(default_factory=lambda: (
        Passthrough(functions, firmware=config.DOM0_REPO_ROOT / "state")
        if (functions := configured("SANDBOXD_PASSTHROUGH_WINDOWS",
                                    config.PASSTHROUGH_WINDOWS))
        else None))
    # Which of a guest's templates: `<os>_<template>` names its volume, its
    # config and its saved state. `for_gpu` changes it.
    template: str = "sandbox"
    # `lv_sizes` was dropped 2026-08-29 with CLONE_LV_SIZE. Clones are thin
    # snapshots and inherit the golden LV's size, so there is no per-OS
    # number left to hold -- see clone.argv_lvcreate.
    profiles: dict = field(default_factory=lambda: {
        TargetOs.UBUNTU: "profiles/linux.json",
        TargetOs.ANDROID: "profiles/android.json",
        TargetOs.WINDOWS: "profiles/windows.json"})

    # --- egress (DRAFT-057) -------------------------------------------------
    #
    # What this host can offer, resolved once at startup from `config.EXITS`
    # and `SANDBOXD_ALLOW_DIRECT`. Read per job to match the name the lease
    # carries; a name not in here is refused rather than approximated.
    #
    # Defaults to offline-only, which is also what an unconfigured host gets.
    # That is the correct failure direction: a host that cannot work out what
    # it offers runs samples with no way out, rather than with whichever way
    # out happened to be lying around.
    exits: tuple[Exit, ...] = field(
        default_factory=lambda: (egress.OFFLINE_EXIT,))
    # The tor of each VLAN, and whether a job may use it. One object for every
    # job of the daemon, `for_gpu`'s copies of this included.
    tor: tor.Instances = field(default_factory=tor.Instances)

    def origin(self, os_: TargetOs) -> str:
        return f"{os_.value}_{self.template}"

    def for_gpu(self) -> Config:
        """This configuration for a job that has the display card: its own
        template, and the anchors read from that one's saved state. Windows
        only, which is why no other guest has an anchor in it."""
        pids = {TargetOs.WINDOWS: config.INJECTION_PID_WINDOWS_GPU}
        netcfg = {TargetOs.WINDOWS: config.INJECTION_PID_WINDOWS_GPU_NETCFG}
        return replace(self, template="gpu_sandbox",
                       injection_pids={k: v for k, v in pids.items() if v},
                       netcfg_pids={k: v for k, v in netcfg.items() if v})

    def domain_config(self, os_: TargetOs) -> Path:
        return template_config(self.repo_root, self.origin(os_))

    def saved_state(self, os_: TargetOs) -> Path:
        return self.repo_root / "state" / f"{self.origin(os_)}.bak"

    def profile(self, os_: TargetOs) -> Path:
        return self.repo_root / self.profiles[os_]


class Analysis:
    """Runs one job. One instance per job; not reused."""

    def __init__(self, api, runner, config: Config):
        self._api = api
        self._runner = runner
        self._cfg = config
        # The filmstrip, while there is one. An attribute rather than an
        # argument for the same reason `_trace_note` is: `_trace` marks on it,
        # and threading it through every stage signature would change all of
        # them for one observer.
        self._screens: screenshots.Capture | None = None
        # The live console of the clone that is up, for the same reason
        self._console = None
        # What the manifest's `notes` will say about this run: the trace's
        # exit and launch caveat (`_trace`), and the postprocessing child's
        # outcome (`run`). Joined in `_collect`.
        self._trace_note: str | None = None
        self._postprocess_note: str | None = None
        # What a job that asked for a second pass got (`_stage_hints`)
        self._second_pass_note: str | None = None
        # The files of a submitted archive the guest did not get (`_unpack`)
        self._unpack_note: str | None = None
        # The display card is not what it was, or not back (`_return_device`)
        self._card_note: str | None = None
        # What of the run in the job directory was cut or passed over while
        # it ran, for the report's `incomplete` list (`_write_incomplete`)
        self._incomplete: list[dict] = []
        # Why the last trace broke off or missed the sample's start (`_trace`)
        self._fell_short: str | None = None
        # A clone was begun: a failed build may have left some of it
        self._built = False
        # The passed-through device while this job holds it
        self._device: Passthrough | None = None
        self._device_job: str | None = None
        # What the teardown came to, for whoever gives the VLAN back. Not only
        # on the outcome: `run` raises when the platform refuses its last
        # reports, and that says nothing about the clone. None until the
        # teardown has run to its end.
        self.cleanup_status: str | None = None

    def run(self, lease, vlan: int) -> Outcome:
        """Drive one analysis and return its terminal outcome.

        Never raises for an analysis failure -- a failure is a result, and the
        caller has a VLAN to release and a job row to close either way. It
        raises only if the platform itself becomes unreachable, which is not
        something this can report.
        """
        os_ = TargetOs(lease.target_os)
        if getattr(lease, "use_gpu", False):
            self._cfg = self._cfg.for_gpu()
        job_dir = self._cfg.results_dir / lease.job_id
        # The file that is started: the upload, or the one chosen out of an archive
        member = lease.archive_member or (lease.submitted_filename,)
        sample = self._cfg.staging_dir / lease.job_id / SAMPLE_DIR / member[-1]

        # Belt and braces over `api.py`'s grammar check, and cheap.
        #
        # The grammar is what SHOULD make these containable; this asserts that
        # they actually are, on the joined result, which is the thing that gets
        # opened and rmtree'd as root. Two independent mechanisms, for the same
        # reason the isolation chain denies clone-to-clone twice: the property
        # is worth more than either check.
        _must_stay_inside(job_dir, self._cfg.results_dir, "results")
        _must_stay_inside(sample, self._cfg.staging_dir, "staging")
        clone = None
        self._console = None
        self._screens = None
        destroyed = False
        problems: list[str] = []
        outcome = Outcome(state="failed")

        with Heartbeat(self._api, lease.job_id,
                       self._cfg.heartbeat_interval) as beat:
            try:
                job_dir.mkdir(parents=True, exist_ok=True)

                # 1. Fetch. Before the clone, so a store that is unreachable
                #    costs no VM. Bounded by FETCH_BUDGET rather than by the
                #    HTTP client's default: a sample is bounded by the API's
                #    upload cap, not by anything here, and a stalled download
                #    would otherwise hold a worker slot indefinitely.
                # The digest the platform admitted, checked against the bytes
                # that will actually run. `fetch_sample` raises rather than
                # returning on a mismatch, so `classify` below can only ever
                # see the admitted sample.
                upload = _work_dir(sample) / "upload.archive" if lease.archive_member else sample
                self._api.fetch_sample(lease.sample_url, upload,
                                       expected_sha256=lease.sha256,
                                       timeout=timing.FETCH_BUDGET)
                # Before the clone, so a location, subfolder or command line
                # this guest cannot honour fails the job without costing a VM.
                launch = guests.resolve_launch(os_, lease.drop_location,
                                               lease.drop_subdir,
                                               lease.arguments,
                                               lease.launch_command, member,
                                               lease.run_as)
                archive = (self._unpack(lease, os_, upload, sample, beat)
                           if lease.archive_member else None)
                kind = guests.classify(sample)
                # **Once, or twice for a job that asked for a second pass**
                # (2026-11-14, sandboxd/stagehints.py): the first run's
                # process dumps show code that is in no file -- what a packer
                # unpacked -- and the second run is the same sample, in a new
                # clone, with hooks on it. The second run is the job's
                # result and the first one's files are removed: one trace on
                # the report, and it should be the one that saw more
                # (`FellShort`, `_compare_with_first`). Not run when
                # the first run's memory had nothing to add, so asking costs
                # a second run only where it has something to show.
                #
                # The platform is told `preparing` and `executing` once: its
                # state machine goes forwards only, and to it this is one
                # execution that took twice as long.
                #
                # **A job made from a finished one** ("Run again" on its page)
                # is the second run on its own: the lines come with the
                # lease, from that job's `hints.txt`, and it runs once. And
                # every job that could have a second run leaves that file,
                # so the page can offer one after the report has been read.
                hints = self._given_hints(lease, sample)
                given = hints is not None
                unread = None if given else self._second_pass_note
                for run_number in (1, 2):
                    clone, destroyed = None, False
                    self._incomplete = []
                    try:
                        self._take_device(lease, os_, beat)
                        clone = self._clone(os_, vlan, lease)
                        job = self._job(lease, os_, kind, clone, vlan, job_dir,
                                        sample, launch, archive)
                        job = self._sample_hooks(job, sample, hints)
                        self._run_once(job, lease, vlan, beat, first=run_number == 1)
                        if run_number == 2:
                            self._check(beat)
                            if self._fell_short and not first_fell_short:
                                raise FellShort(self._fell_short)
                            self._compare_with_first(job, sample)
                    except Exception as exc:  # noqa: BLE001 - see below
                        if run_number == 1:
                            raise
                        # The second run is an addition. A clone that would
                        # not build or a preconfig that failed takes it away
                        # and leaves the job what it was without it: the
                        # first run, put back. So does a cancellation: a
                        # whole first run is worth more than part of a second.
                        # And a trace that broke off or missed the sample's
                        # start, where the first did not: a sample that left
                        # itself a mark can do that.
                        why = ("was ended on request" if isinstance(exc, Cancelled)
                               else f"was not whole ({exc})" if isinstance(exc, FellShort)
                               else f"failed ({type(exc).__name__}: {exc})"[:300])
                        log.warning("job %s: the second run %s; the "
                                    "first run is the result", lease.job_id, why)
                        self._stop_observers(self._console)
                        problems += self._destroy(clone, vlan)
                        destroyed = True
                        self._restore_first_run(job_dir, sample)
                        # The report is the first run's, and the lines are
                        # still good for a job made later
                        self._mark_hints(sample, applied=False)
                        self._incomplete, self._trace_note = first_incomplete, first_note
                        if hints is not None and hints.is_file() and not given:
                            shutil.copyfile(hints, job_dir / HINTS)
                        self._second_pass_note = f"second pass: the second run {why}; this is the first run"
                        break

                    # **The domain goes BEFORE collection** (2026-10-30). The
                    # trace is over, so nothing still needs a guest: the
                    # observers end first -- the filmstrip must be complete
                    # before `_collect` declares file sizes, and the console
                    # must not outlive its domain -- and then the clone is
                    # destroyed. A console can therefore no longer type into
                    # a guest whose artifacts are being pulled, which
                    # `routers/console.py` used to carry as a KNOWN GAP.
                    #
                    # A dirty destroy does not stop the collection. The trace
                    # is the result; `cleanup_status` still records the
                    # problem and `daemon._work` still withholds the VLAN on it.
                    self._stop_observers(self._console)
                    problems += self._destroy(clone, vlan)
                    destroyed = True
                    if run_number == 2 or given:
                        break
                    asked = getattr(lease, "second_pass", False)
                    whole = list(self._incomplete)
                    hints = (None if beat.cancelled.is_set() else
                             self._stage_hints(job, sample, asked, started=beat.ends))
                    if beat.cancelled.is_set():
                        # Which ended the search as well: nothing failed
                        self._incomplete = whole
                        self._second_pass_note = ("second pass: not made, the job was ended on request"
                                                  if asked else unread)
                        break
                    if hints is None:
                        break
                    # Not now: not asked for, or a clone that did not go away
                    # cleanly, which is not followed by another on its VLAN.
                    # The lines are left with the results for a job made later.
                    if not asked or problems:
                        shutil.copyfile(hints, job_dir / HINTS)
                        self._mark_hints(sample, applied=False)
                        if asked:
                            self._second_pass_note = (
                                "second pass: not made, the first clone did not go away "
                                f"cleanly; the lines are kept ({HINTS})")
                        break
                    self._set_first_run_aside(job_dir, sample)
                    first_incomplete, first_note = self._incomplete, self._trace_note
                    first_fell_short = self._fell_short
                    self._mark_hints(sample, applied=True)

                if unread and self._second_pass_note != unread:
                    self._second_pass_note = f"{unread}; {self._second_pass_note}"

                self._api.report_state(lease.job_id, "collecting")
                # **A cancellation asked for while the sample ran ends the
                # clone, not the job**: what was recorded until then is
                # analysed and uploaded like any run's, and the job ends as
                # `cancelled` with it. The beat is made here because the
                # request may be up to an interval old and still untold. One
                # that comes later was asked for during collection, and ends
                # that with nothing uploaded, as it always did.
                beat.beat()
                stopped = beat.cancelled.is_set()
                if not stopped:
                    self._see_first_run(os_, vlan, sample, beat.ends)
                    self._check(beat)
                self._write_incomplete(sample)

                # In a child process with a memory limit, through the Runner
                # (sandboxd/postprocessing/child.py) -- in this process until
                # 2026-11-03, which is how a 20-minute trace got the daemon
                # OOM-killed. A failure here is a note on the manifest, never
                # a failed job: the trace is the result and this derives from
                # it. The heartbeat thread keeps the lease meanwhile.
                self._postprocess_note = postprocess_in_child(
                    self._runner, job_dir, os_.value, vlan,
                    max_mib=self._cfg.postprocess_max_mib,
                    timeout=timing.POSTPROCESS_BUDGET, sample=sample,
                    work_dir=_work_dir(sample), started=None if stopped else beat.ends,
                    recording_cuts=self._recording_cuts())

                if not stopped:
                    self._check(beat)
                outcome = self._collect(lease, job_dir, None if stopped else beat)
                if stopped:
                    outcome.state = "cancelled"

            except Cancelled:
                outcome = Outcome(state="cancelled")
            except CloneError as exc:
                outcome = Outcome(state="failed", failure_stage=exc.stage,
                                  failure_reason=str(exc)[:2000])
            except CommandError as exc:
                outcome = Outcome(state="failed", failure_stage=exc.what,
                                  failure_reason=str(exc)[:2000])
            except Exception as exc:  # noqa: BLE001 - a failure is a result
                outcome = Outcome(state="failed",
                                  failure_stage="sandboxd",
                                  failure_reason=f"{type(exc).__name__}: {exc}"[:2000])
            finally:
                # **The observers end before the domain does, on every path.**
                #
                # `_destroy` destroys the clone, and a relay or a capture still
                # pointed at its VNC port is a socket into a domain being torn
                # down. On the success path this already happened after the
                # trace; both stops are idempotent, so this is the failure and
                # cancellation path. Ordering here is the whole of that
                # protection: the stop and the destroy must not be swapped.
                self._stop_observers(self._console)

                # ALWAYS, and always before the terminal report: the server
                # refuses every terminal state that does not arrive from
                # `cleaning`. Exactly once -- the success path destroyed the
                # domain before collecting.
                if not destroyed:
                    problems += self._destroy(clone, vlan)
                # The sample last: postprocessing scans it.
                problems += self._remove_staging(sample)
                outcome.cleanup_status = ("clean" if not problems
                                          else "dirty: " + ",".join(problems))
                self.cleanup_status = outcome.cleanup_status

        self._api.report_state(lease.job_id, "cleaning",
                               cleanup_status=outcome.cleanup_status)
        self._report_terminal(lease, outcome)
        # **Only here, after `/complete` has RETURNED.** It raises on any
        # refusal or unreachable platform, so reaching this line means the
        # manifest is committed and every file it lists is in the store. A
        # run without one -- failed, or cancelled before there was anything
        # to upload -- keeps its directory for whoever investigates it.
        if outcome.manifest is not None:
            self._remove_results(job_dir, outcome.manifest)
        return outcome

    def _run_once(self, job: Job, lease, vlan: int, beat: Heartbeat, first: bool) -> None:
        """One clone's life from the console's first frame to the trace's end:
        observers, egress, preconfig, trace.

        `first`: the platform hears of `preparing` and `executing` from the
        first run only (see `run`)."""
        # **Dialled as soon as the domain exists, not at trace start.**
        #
        # The console's window opens with the CLONE, not the trace
        # (2026-09-05). The relay ends at a VNC port QEMU serves for
        # this domain, so it can be opened the moment `_clone` returns
        # a domid -- which lets an operator watch preconfig, where an
        # injector failure is otherwise only visible as a log line
        # after the fact. It closes when the trace ends, because the
        # domain is destroyed then rather than after collection.
        #
        # Started BEFORE egress is applied deliberately: if a rule fails
        # to install, the screen showing what the guest is doing is
        # exactly what is wanted, and `_start_console` never fails the
        # analysis.
        #
        # To watch, not to act: it takes no input before the sample was
        # started (`_let_viewer_act`), on each of two runs.
        self._console = self._start_console(job, beat)
        # The filmstrip, from the same moment and for the same reason:
        # a guest that never got as far as running the sample is the
        # most useful thing a screenshot can show (DRAFT-054 TEST 4).
        self._screens = self._start_screenshots(job)

        # 2. Egress, BEFORE the guest's network is configured and long
        #    before the sample runs. Ordered this way so that a clone
        #    never holds an address on a VLAN whose way out has not
        #    been decided -- the window in which it would be routed by
        #    whatever rule happened to be there.
        #
        #    Deliberately AFTER the clone exists: the rules name the
        #    VLAN, and installing them for a clone that then fails to
        #    build would leave a permit with nothing behind it.
        self._check(beat)
        applied = self._apply_egress(lease, vlan)

        if first:
            self._api.report_state(lease.job_id, "preparing",
                                   clone_domain=job.clone_domain, vlan=vlan,
                                   egress=applied)
        self._await_device(job, beat)
        component = self._preconfig(job, beat)

        self._check(beat)
        if first:
            self._api.report_state(lease.job_id, "executing")
        self._trace(job, component, beat)

    # -- stages -------------------------------------------------------------

    def _clone(self, os_: TargetOs, vlan: int, lease):
        spec = CloneSpec(
            origin=self._cfg.origin(os_), vlan=vlan,
            config=self._cfg.domain_config(os_),
            saved_state=self._cfg.saved_state(os_),
            vg=self._cfg.vg, bridge=self._cfg.bridge,
            passthrough=self._device,
        )
        builder = CloneBuilder(self._runner,
                               config_dir=self._cfg.config_dir,
                               budget=timing.CLONE_BUDGET,
                               settle=self._cfg.waits.destroy_settle)
        self._built = True
        return builder.build(spec)

    def _unpack(self, lease, os_: TargetOs, upload: Path, sample: Path,
                beat: Heartbeat) -> Path:
        """Unpack a submitted ZIP or 7z on Dom0 (sandboxd/unpack.py): the chosen
        file to `sample`, all of them to the tar that is returned. The archive is
        gone afterwards. One that cannot be used fails the job here, before a clone, with the reason the child gave."""
        sample.parent.mkdir(parents=True, exist_ok=True)
        tar, out = _work_dir(sample) / "files.tar", _work_dir(sample) / "unpacked.json"
        result = self._runner.run(
            [sys.executable, "-m", "sandboxd.unpack", str(upload),
             # One word: a file may be called `-x.exe`
             f"--member={'/'.join(lease.archive_member)}", "--os", os_.value,
             "--sample-out", str(sample), "--tar-out", str(tar), "--json", str(out),
             "--max-mib", str(config.ARCHIVE_MAX_MIB)],
            timeout=timing.UNPACK_BUDGET, what="unpack", started=beat.ends,
            # Not in the argv, which every process list and error message shows
            env={**os.environ, unpack.PASSWORD_ENV: lease.archive_password or ""})
        self._check(beat)
        upload.unlink(missing_ok=True)
        if not result.ok:
            said = [line[len(unpack.REFUSED):] for line in result.stderr.splitlines()
                    if line.startswith(unpack.REFUSED)]
            log.error("job %s: unpacking the archive: %s", lease.job_id, result.stderr.strip()[-2000:])
            raise CloneError("unpack", said[-1] if said else
                             f"unpacking the archive {'timed out' if result.timed_out else 'failed'} "
                             f"(exit {result.returncode})")
        done = json.loads(out.read_text())
        log.info("job %s: %d files, %d bytes unpacked from the archive", lease.job_id,
                 done["files"], done["bytes"])
        if done["left_out_count"]:
            named = ", ".join(f"{name!r} ({why})" for name, why in done["left_out"][:3])
            self._unpack_note = (f"archive: {done['left_out_count']} file"
                                 f"{'s' if done['left_out_count'] != 1 else ''} left out: {named}")[:600]
        return tar

    def _take_device(self, lease, os_: TargetOs, beat: Heartbeat) -> None:
        """Take the display card, for a job that asked for it.

        The daemon leases one such job at a time, so waiting here is the
        exception; it is before the clone so that a job that does wait holds
        no domain. The heartbeat keeps the lease meanwhile."""
        if not getattr(lease, "use_gpu", False):
            return
        device = self._cfg.passthrough
        if device is None or os_ not in self._cfg.injection_pids:
            raise CloneError(
                "passthrough",
                f"this host has no display card for {os_.value} analyses",
                "docs/runbooks/19-gpu-passthrough.md sets one up; submitted "
                "without it, the job runs")
        if not device.lock.acquire(blocking=False):
            log.info("waiting for %s: another analysis has it", device)
            while not device.lock.acquire(timeout=1.0):
                self._check(beat)
        self._device, self._device_job = device, lease.job_id

    def _await_device(self, job: Job, beat: Heartbeat) -> None:
        """Run the clone until its driver has the device.

        A sample started before that reads the display Windows falls back to,
        which is what the device is there to replace. Not getting there fails
        the job rather than being noted on it: the report would look the same
        as one made with the device. After the egress rules, because this is
        the clone's first instruction."""
        if self._device is None:
            return
        self._runner.run(["xl", "unpause", job.clone_domain], timeout=timing.CLEANUP_BUDGET,
                         what="xl unpause", check=True)
        began = time.monotonic()
        while not self._device.started():
            if time.monotonic() - began > timing.PASSTHROUGH_BUDGET:
                raise CloneError(
                    "passthrough",
                    f"the guest's driver did not start {self._device} in "
                    f"{timing.PASSTHROUGH_BUDGET:.0f}s")
            self._sleep(0.5, beat)
        log.info("job %s: the guest's driver has %s after %.0f s", job.job_id,
                 self._device, time.monotonic() - began)

    def _return_device(self) -> None:
        """Take the device back from a destroyed clone. Never raises.

        What is wrong with the card is said on the job, which had it since it
        was last looked at, and is never a dirty teardown: that is about the
        VLAN, which jobs without the card want as well, and whether the domain
        is gone from it is `_remove_clone`'s to say."""
        device, self._device = self._device, None
        if device is None:
            return
        try:
            device.give_back(self._runner)
        except WithdrawnError as exc:
            # The daemon takes it out of the form (`_withdraw_gpu`)
            log.error("after job %s: %s", self._device_job, exc)
            self._card_note = f"display card: {exc}"
        except Exception as exc:  # noqa: BLE001 - teardown never raises
            # Not free until it is back: `_gpu_free` looks at every claim
            log.error("after job %s: %s did not come back: %s", self._device_job, device, exc)
            self._card_note = f"display card: it did not come back from this job's clone: {exc}"
        finally:
            device.lock.release()

    def _resolve_exit(self, lease) -> Exit:
        """Match the name the job asked for against what this host declares.

        **Fails closed twice.** A lease naming no exit -- an older platform, or
        a job created before DRAFT-057 -- gets `offline`, because the safe
        reading of "nobody said" is "no way out". A lease naming an exit this
        host does not have is refused outright rather than downgraded: the
        submitter asked a specific question about where their sample's traffic
        goes, and silently answering a different one produces a report whose
        network section means something other than what it says.
        """
        wanted = getattr(lease, "egress_exit", None)
        if not wanted:
            return egress.OFFLINE_EXIT

        for candidate in self._cfg.exits:
            if candidate.name == wanted:
                return candidate

        raise EgressUnavailable(
            f"job asked for exit {wanted!r}, which this host does not offer. "
            f"Available: {', '.join(e.name for e in self._cfg.exits)}. The "
            f"platform should have refused this at submission -- it offers only "
            f"what this host declared, so the two have diverged."
        )

    def _apply_egress(self, lease, vlan: int) -> dict:
        """Install this job's way out, and return what was actually installed.

        The return value goes on the job row and onto the report. It records
        what the host DID, which is not always what was asked for, and the
        difference is the point: DRAFT-057 makes recording the mode a
        correctness requirement, because a report showing no network activity
        means nothing without knowing whether egress existed at all.
        """
        if open_ := egress.isolation_missing(self._runner, bridge=self._cfg.bridge):
            raise EgressUnavailable(open_)
        exit_ = self._resolve_exit(lease)
        fallback_reason = None

        # **Re-checked here, not just at startup.** A responder that was up
        # when the host registered can be down by the time a job actually
        # runs -- tor restarted, FakeNet crashed, the operator stopped it.
        # Installing the rules anyway would redirect the clone's traffic to a
        # closed port, and the analysis would complete having observed a sample
        # that "could not connect" when in fact nothing was listening.
        #
        # Falling back to `offline` is the maintainer's decision (2026-08-31)
        # and it only ever moves towards LESS egress. It is recorded rather
        # than silent: the report shows what was requested beside what ran.
        #
        # `tor` asks more than whether something listens: this VLAN's own tor,
        # without what an earlier job left in it.
        if exit_.mode is egress.EgressMode.TOR:
            unhealthy = self._cfg.tor.take(self._runner, vlan, exit_)
        else:
            unhealthy = egress.dependency_reason(exit_)
        if unhealthy:
            if exit_.mode in egress.DOWNGRADE_ON_FAILURE:
                fallback_reason = (
                    f"{unhealthy} at launch; ran with no network instead")
                log.warning("job %s: %s", lease.job_id, fallback_reason)
                exit_ = egress.OFFLINE_EXIT
            else:
                # **Fails rather than downgrading, and the difference is
                # deliberate** (2026-09-02, docs/architecture/routed-egress.md).
                #
                # Downgrading is justified for the redirect modes because it
                # only ever moves towards LESS egress. `routed` already fails
                # closed structurally -- nothing in its rules names the uplink
                # -- so nothing escapes either way and a downgrade buys no
                # safety at all. What it would cost is the run: `offline`
                # spends a sample that may only ever check in once, and the
                # report would correctly say it did nothing. Failing leaves the
                # sample unexecuted and re-submittable.
                raise EgressUnavailable(
                    f"job asked for exit {exit_.name!r} ({exit_.mode.value}) "
                    f"and {unhealthy}. Refused rather than downgraded: the "
                    f"submitter asked to reach the Internet from somewhere "
                    f"specific, and running with no network instead answers a "
                    f"different question while spending the sample."
                )

        for argv in egress.argv_apply(vlan, exit_, bridge=self._cfg.bridge,
                                      subnet=self._cfg.subnet):
            # check=True throughout. A partly-installed rule set is the one
            # outcome worse than none: the jumps are added last, so failing
            # here leaves the clone with no egress, which is safe -- but
            # continuing as though the mode were applied would put a sample on
            # a network nobody chose.
            self._runner.run(argv, timeout=timing.CLEANUP_BUDGET,
                             what="egress apply", check=True)

        log.info("job %s: egress %s via %s", lease.job_id, exit_.mode.value,
                 exit_.interface or "no interface (nothing is forwarded)")

        applied = {
            "mode": exit_.mode.value,
            "exit": exit_.name,
            "interface": exit_.interface,
            "country": exit_.country,
            # Rendered on the report so that "no SMTP traffic" and "SMTP was
            # blocked upstream" are different sentences on the page.
            "caveats": list(exit_.caveats),
        }
        if fallback_reason:
            # Present ONLY when something was downgraded, so its absence is a
            # positive statement that the job got what it asked for.
            applied["reason"] = fallback_reason
        return applied

    def _trace_options(self, os_, kind, plugins, timeout, disable_sysret) -> TraceOptions:
        """The measured defaults, unless the job or the host overrides them.

        Three layers, weakest first, and the order is the point:

        1. `guests.default_trace_options(os_, kind)` -- the measured per-OS
           package. It decides the timeout, `-F`, `--disable-sysret` and the
           interaction mode, and NONE of those move below. Only the plugin
           list does.
        2. The job's own selection (DRAFT-052), when it made one.
        3. `SANDBOXD_PLUGINS`, which is a measurement tool and therefore has
           the last word -- see `guests.parse_plugins_override`.

        **An empty selection means "the defaults", not "no plugins".** A job
        queued before migration 0010 has `plugins = NULL`, and the lease
        renders that as `[]`; so does a submitter who ticked nothing. Reading
        either as a literal empty set would run DRAKVUF with no `-a` at all,
        which completes normally and produces a trace containing nothing --
        the silent absence of evidence `parse_plugins_override` warns about
        for the same reason.

        The host override is applied HERE rather than inside
        `guests.default_trace_options` so that function stays pure and keeps
        answering one question: what do the shell scripts do for this guest.
        Mixing a host's environment into it would make the answer depend on
        where it was asked, and #41's acceptance criterion is that the port
        produces the same argv the scripts do.
        """
        options = guests.default_trace_options(os_, kind)
        if plugins:
            options = replace(options, plugins=tuple(plugins))
        if timeout:
            options = replace(options, timeout=timeout)
        if isinstance(disable_sysret, bool):
            options = replace(options, disable_sysret=disable_sysret)
        if self._cfg.plugins is None:
            return options
        return replace(options, plugins=tuple(self._cfg.plugins))

    def _job(self, lease, os_, kind, clone, vlan, job_dir, sample,
             launch: guests.Launch | None = None, archive: Path | None = None) -> Job:
        # Checked first, and explicitly. Reading `injection_pids[os_]` inline
        # below made a Windows job die on a bare KeyError -- Python evaluates
        # the arguments in order, so the dict lookup won the race against
        # `default_trace_options`, which is the one that explains WHY there is
        # no Windows package. A failure_reason of `KeyError: TargetOs.WINDOWS`
        # tells an operator nothing.
        if os_ not in self._cfg.injection_pids:
            raise NotImplementedError(
                f"no injection PID configured for {os_.value}: it is a "
                f"property of that guest's saved memory image, and re-saving "
                f"the template almost certainly changes it. Re-derive it from "
                f"the new .bak and set SANDBOXD_INJECTION_PID_{os_.name} in "
                f"/etc/sandboxd/sandboxd.env -- see state/README.md."
            )

        return Job(
            job_id=lease.job_id, target_os=os_,
            submitted_filename=lease.submitted_filename,
            attempt=lease.attempt, domid=clone.domid, vlan=vlan,
            clone_domain=clone.name, sample_path=sample,
            profile=self._cfg.profile(os_),
            injection_pid=self._cfg.injection_pids[os_],
            netcfg_pid=self._cfg.netcfg_pids.get(os_),
            result_dir=job_dir,
            options=self._trace_options(os_, kind, lease.plugins, lease.timeout, lease.disable_sysret),
            kind=kind,
            launch=launch,
            archive=archive,
        )

    def _watch_stages(self, job: Job):
        """Start following what the sample drops (sandboxd/stagehooks.py), for
        a job that has its own hook list to add to. Never fails the trace."""
        if job.hooks_list is None:
            return None
        try:
            watcher = stagehooks.StageWatcher(
                self._runner.run,
                stagehooks.candidates(guests.EXTRACTED_ANNOUNCED[job.target_os],
                                      job.result_dir / TRACE_LOG, job.result_dir / EXTRACTED_DIR),
                job.hooks_list,
                guests.STATIC_HOOKS[job.target_os], job.hooks_list.parent)
            watcher.start()
            return watcher
        except Exception as exc:  # noqa: BLE001
            log.warning("job %s: later stages are not followed: %s", job.job_id, exc)
            return None

    #: Where the first of two runs waits for the second to succeed: among
    #: the work files, so it goes with the staging directory either way
    FIRST_RUN = "first-run"

    def _given_hints(self, lease, sample: Path) -> Path | None:
        """The lines an earlier job's memory gave, for a job made from it to
        run its sample again. None for any other job, and for one whose lines
        could not be had: it then runs as a first run does, and says so."""
        url = getattr(lease, "hints_url", None)
        if not url:
            return None
        out = _work_dir(sample) / "hints.txt"
        earlier = getattr(lease, "second_run_of", None) or "an earlier job"
        try:
            self._api.fetch_hints(url, out, timeout=timing.FETCH_BUDGET)
            count = len(samplehooks.hint_lines(out.read_text(errors="replace")))
        except Exception as exc:  # noqa: BLE001 - a first run, as every job was
            log.warning("job %s: the hints of %s were not read: %s", lease.job_id, earlier, exc)
            count = 0
        if not count:
            out.unlink(missing_ok=True)
            self._second_pass_note = (f"second run of {earlier}: its hints could not be read; "
                                      "this ran as a first run")
            return None
        (_work_dir(sample) / "hints.json").write_text(
            # Not which job: whoever may read this one's report need not see that one
            json.dumps({"hooked": count, "applied": True}))
        self._second_pass_note = (f"second run of {earlier}, with {count} "
                                  f"function{'s' if count != 1 else ''} found in its memory to hook. {_NOT_ALL_HOOKED}")
        return out

    @staticmethod
    def _mark_hints(sample: Path, applied: bool) -> None:
        """Say in what the report reads (`hints.json`, cape_analysis) whether
        the trace it describes ran with the lines in its hook list, which is
        not that each was hooked (`_NOT_ALL_HOOKED`). Never raises."""
        path = _work_dir(sample) / "hints.json"
        try:
            found = json.loads(path.read_text())
            found["applied"] = applied
            path.write_text(json.dumps(found))
        except (OSError, ValueError, TypeError):
            pass

    def _write_incomplete(self, sample: Path) -> None:
        """Leave what the run cut where the report's maker reads it, among the
        work files as `located.json` is (cape_analysis). Never raises. The
        manifest's notes say it too (`_collect`): a report may fail."""
        out = _work_dir(sample) / "incomplete.json"
        if not self._incomplete:
            return
        try:
            out.write_text(json.dumps(self._incomplete))
        except OSError as exc:
            log.warning("what the run cut is not in the report, but for the recording's own: %s", exc)

    def _recording_cuts(self) -> list[dict]:
        """What is known to be missing in the recording itself, with which no
        run is Clean. The report's maker is told of these without a file."""
        return [cut for cut in self._incomplete if cut.get("recording")]

    def _stage_hints(self, job: Job, sample: Path, asked: bool = True,
                     started=None) -> Path | None:
        """Hook-list lines for a second run, from the process dumps of the
        run that just ended (sandboxd/stagehints.py has what and why). None
        when there is no second run to make: the guest has no dumps to read,
        the job had no hook list of its own, or the memory showed nothing the
        list did not have. Never raises.

        Made for every job that can have them, `asked` or not: one that did
        not ask keeps them as an artifact, which is what the job page offers
        a second run from. Only a job that asked is told why there is none,
        and every report is told of a search that did not end: how the
        sample's memory looks, and so how long it takes, is the sample's."""
        def not_searched(why: str) -> None:
            self._incomplete.append({"what": "functions only in the sample's memory", "count": None, "why": f"the search {why}",
                                     "limit": int(timing.STAGEHINTS_BUDGET) if why == "ran out of time" else None})

        how = guests.PROCESS_DUMPS.get(job.target_os)
        if how is None or job.hooks_list is None or guests.PROCDUMP2_PLUGIN not in job.options.plugins:
            self._second_pass_note = ("second pass: not made, it needs this guest's hook plugin "
                                      "and procdump2 among the job's plugins") if asked else None
            return None
        out = _work_dir(sample) / "hints.txt"
        try:
            out.unlink(missing_ok=True)
            result = self._runner.run(
                [sys.executable, "-m", "sandboxd.stagehints",
                 "--procdumps", str(job.result_dir / PROCDUMPS_DIR),
                 "--trace-log", str(job.result_dir / TRACE_LOG),
                 "--sample", str(sample), "--guest-path", job.guest_sample,
                 "--list", str(job.hooks_list), "--how", how,
                 "--out", str(out), "--json", str(_work_dir(sample) / "hints.json")],
                timeout=timing.STAGEHINTS_BUDGET, what="stagehints", started=started)
        except Exception as exc:  # noqa: BLE001 - one run, as every job was
            log.warning("job %s: no second pass: %s", job.job_id, exc)
            not_searched("failed")
            if asked:
                self._second_pass_note = "second pass: not made, the first run's memory could not be read"
            return None
        if not result.ok:
            log.warning("job %s: the memory of its run was not searched (%s)", job.job_id,
                        "timed out" if result.timed_out else f"exit {result.returncode}")
            not_searched("ran out of time" if result.timed_out else "failed")
            if asked:
                self._second_pass_note = (
                    "second pass: not made, reading the first run's memory "
                    + ("timed out" if result.timed_out else f"failed (exit {result.returncode})"))
            return None
        if not out.is_file():
            if asked:
                self._second_pass_note = ("second pass: not made, the first run's memory showed no "
                                          "function the hook list knows that the file did not")
            return None
        count = len(samplehooks.hint_lines(out.read_text(errors="replace")))
        if not count:
            return None
        self._second_pass_note = (
            f"second pass: this is the second run, with {count} "
            f"function{'s' if count != 1 else ''} found in the first run's memory to hook. {_NOT_ALL_HOOKED}"
            if asked else
            f"second run available: {count} function{'s' if count != 1 else ''} found in this "
            f"run's memory that the file did not have ({HINTS})")
        return out

    def _set_first_run_aside(self, job_dir: Path, sample: Path) -> None:
        """Empty the job directory for a second run, keeping what the first
        left until the second has ended (`_restore_first_run`)."""
        aside = _work_dir(sample) / self.FIRST_RUN
        shutil.rmtree(aside, ignore_errors=True)
        aside.mkdir(parents=True)
        for entry in job_dir.iterdir():
            shutil.move(str(entry), str(aside / entry.name))

    def _compare_with_first(self, job: Job, sample: Path) -> None:
        """Say in the report of a second run that the first one recorded a lot
        more: it goes with the staging directory, and a sample can find what
        it left itself in the first run and do nothing in this one.

        By the size of the two traces. Two runs of a sample that does the same
        differ by a third, and this one has the more hooks; so half is not
        chance. What is missing, and anything smaller, the report has from
        `_see_first_run`."""
        first, second = (disk.size_of(path / TRACE_LOG)
                         for path in (_work_dir(sample) / self.FIRST_RUN, job.result_dir))
        if second * 2 < first:
            self._incomplete.append({
                "what": "what the sample did in the first of the two runs", "limit": None, "count": None,
                "why": f"this is the second, and its trace is {second} bytes where the first one's was {first}. "
                       "The sample may have done things there that it did not do again"})

    def _see_first_run(self, os_: TargetOs, vlan: int, sample: Path, started) -> None:
        """Have the first of two runs analysed, for what it had and the second
        has not to be in the report (postprocessing/first_run.py). In a child,
        for the reasons postprocessing is in one. Nothing where the job had one
        run, or the first one is the result. Never raises."""
        aside = _work_dir(sample) / self.FIRST_RUN
        if not (aside / TRACE_LOG).is_file():
            return
        out = _work_dir(sample) / FIRST_RUN_SEEN
        why = "making it failed"
        try:
            result = self._runner.run(
                [sys.executable, "-m", "sandboxd.postprocessing.first_run", str(aside), "--os", os_.value, "--vlan", str(vlan),
                 "--max-mib", str(self._cfg.postprocess_max_mib), "--sample", str(sample), "--out", str(out)],
                timeout=timing.FIRST_RUN_BUDGET, what="first run", started=started)
            if result.ok and out.is_file():
                return
            if result.timed_out:
                why = "it ran out of time"
            log.warning("the first run was not analysed: exit %s\n%s", result.returncode, (result.stderr or "")[-2000:])
        except Exception as exc:  # noqa: BLE001 - the second run is the result
            log.warning("the first run was not analysed: %s", exc)
        out.unlink(missing_ok=True)     # half of one says that the rest was not there
        self._incomplete.append({
            "what": "a comparison with the first of the two runs", "limit": None, "count": None,
            "why": f"{why}. This is the second: what the sample did only in the first is not said here"})

    def _restore_first_run(self, job_dir: Path, sample: Path) -> None:
        """The first run's files back in the job directory, in place of
        whatever a failed second run left there. Never raises."""
        aside = _work_dir(sample) / self.FIRST_RUN
        if not aside.is_dir():
            return
        try:
            for entry in job_dir.iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)
            for entry in aside.iterdir():
                shutil.move(str(entry), str(job_dir / entry.name))
        except OSError as exc:
            log.warning("the first run's files were not put back in %s: %s", job_dir, exc)

    def _sample_hooks(self, job: Job, sample: Path, hints: Path | None = None) -> Job:
        """The job with its own hook list, when the sample's own functions
        could be located (sandboxd/samplehooks.py has what and why).

        A child through the Runner, as postprocessing is: the sample is
        hostile input to an ELF and a PE parser, and this is the daemon. It
        never fails a job -- without the list the trace is what every trace
        was before 2026-11-14 -- and it leaves `located.json` among the
        work files for the report (cape_analysis reads it there).

        CANDIDATE: the lines name the sample's own image, which libmon and
        apimon hook from drakvuf 28bc7658 on; with an older build deployed
        the list reaches DRAKVUF and matches no module. Not yet run on a guest.
        """
        if (job.kind is SampleKind.APK
                or guests.HOOK_PLUGIN[job.target_os] not in job.options.plugins):
            return job
        out = _work_dir(sample) / "hooks.txt"
        result = self._runner.run(
            [sys.executable, "-m", "sandboxd.samplehooks", str(sample),
             "--guest-path", job.guest_sample,
             "--static", str(guests.STATIC_HOOKS[job.target_os]),
             "--out", str(out), "--json", str(_work_dir(sample) / "located.json")]
            + [arg for name in guests.DEPLOYMENT_HOOKS[job.target_os]
               for arg in ("--also", str(self._cfg.profile(job.target_os).parent / name))]
            # A second run: what the first one's memory showed (`_stage_hints`)
            + (["--hints", str(hints)] if hints is not None else []),
            timeout=timing.SAMPLEHOOKS_BUDGET, what="samplehooks")
        if not result.ok or not out.is_file():
            log.warning("job %s: the sample's functions were not located (%s); "
                        "the static hook list is used", job.job_id,
                        "timed out" if result.timed_out else f"exit {result.returncode}")
            self._incomplete.append({
                "what": "functions located in the sample", "limit": int(timing.SAMPLEHOOKS_BUDGET), "count": None,
                "why": "the search ran out of time" if result.timed_out else "the search failed"})
            if hints is not None:       # they were for the list that was not made
                self._mark_hints(sample, applied=False)
                self._second_pass_note = ("second run: the functions found in the first run's memory were not hooked, "
                                          "making the hook list failed")
            return job
        return replace(job, hooks_list=out)

    def _preconfig(self, job: Job, beat: Heartbeat) -> str | None:
        """Stage the sample and configure the clone. Returns an APK component.

        The order is deliberate and matches the scripts: delivery FIRST,
        before any network exists, because it does not depend on guest
        networking -- which is what keeps an offline analysis mode reachable.
        """
        log = job.result_dir / PRECONFIG_LOG
        unpacks = job.archive is not None       # and makes the folder itself
        makes_drop_dir = bool(job.launch and job.launch.subdir) and not unpacks
        budgets = timing.budgets(job.target_os, job.kind,
                                 job.options.timeout, self._cfg.waits,
                                 makes_drop_dir=makes_drop_dir, unpacks=unpacks)

        # **`budgets.preconfig` guards the PHASE, and this deadline is what
        # makes that true.** It was passed as the `timeout=` of each command
        # instead, so the real ceiling was the budget times the number of
        # injections plus the APK sleep -- up to 320s on the Android APK path
        # for a phase whose stated guard is 60s. `PhaseBudgets` calls these
        # "wall-clock guards over a whole stage, distinct from the per-command
        # timeouts in clone.py", and `timing.budgets` argues the value "cannot
        # be under-set by arithmetic"; neither was so while each command got
        # the whole budget to itself.
        #
        # RISK, stated plainly because it has not been measured: the Android
        # APK path must now fit a 12 MB `writefile`, a network injection, a
        # `pm install`, the 20s install wait, a `readfile` and an `rm` inside
        # 60s. The 12 MB writefile has never been timed, and the one evidenced
        # APK run (2026-08-17) completed under the old unbounded behaviour. If
        # this budget proves too tight the symptom is a preconfig timeout,
        # clone teardown and a retry -- the loop `timing.budgets` warns about
        # -- and the fix is to raise the floor in `timing.budgets`, not to
        # restore the per-command timeouts.
        deadline = time.monotonic() + budgets.preconfig

        def left(what: str) -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CommandError(
                    what, _phase_overran("preconfig", what, budgets.preconfig))
            return remaining

        if unpacks:
            self._deliver_archive(job, log, left, beat)
        elif makes_drop_dir:
            self._deliver_into_subdir(job, log, left, beat)
        else:
            self._runner.run(guests.argv_deliver(job), timeout=left("writefile"),
                             what="injector writefile", check=True,
                             stdout_path=log, stderr_path=log.with_suffix(".stderr"))

        self._check(beat)
        self._runner.run(guests.argv_configure_network(job, self._cfg.subnet),
                         timeout=left("network configuration"),
                         what="injector network configuration", check=True)

        if job.kind is not SampleKind.APK:
            return None

        # **The APK path is Android's, and this used to branch on `kind` ALONE.**
        # `guests.argv_install_apk` hardcodes Android's shell, while the handoff
        # below comes from `PATHS[job.target_os]` -- so an APK submitted against
        # Ubuntu on 2026-08-29 built `injector -r .../linux.json -e
        # /system/bin/sh` with a /home/carlos/Desktop handoff and died at execve
        # with ENOENT, one clone and several minutes in.
        #
        # The platform now refuses that combination at submission
        # (`routers/jobs.py` _CONTRADICTS), which is where it belongs -- this is
        # the second line, for a job admitted before that rule existed or by a
        # caller that is not the UI. Failing loudly beats composing a command
        # out of two guests' paths.
        if job.target_os is not TargetOs.ANDROID:
            raise NotImplementedError(
                f"an APK was routed to {job.target_os.value}: only Android can "
                f"install one, and the install path is Android-specific. The "
                f"submission should have been refused as a detected-type "
                f"contradiction."
            )

        handoff = guests.apk_handoff(job)
        self._runner.run(guests.argv_install_apk(job, handoff),
                         timeout=left("pm install"), what="pm install",
                         check=True)

        dest = job.result_dir / "launch-component"
        component = self._await_component(job, handoff, dest, left, beat)
        # Removed before the sample runs: a file in its own staging directory
        # naming its own component is what an evasive application looks for.
        #
        # Checked for the same reason, and one more: the comment above states a
        # guarantee. Unchecked, a failed `rm` leaves the guest holding exactly
        # the artifact this exists to remove, silently, for every subsequent
        # analysis. It is also not plausibly an isolated failure -- the readfile
        # immediately above proves injection works, so an `rm` that fails here
        # means something changed underneath the run and the trace is not worth
        # starting.
        self._runner.run(guests.argv_remove_handoff(job, handoff),
                         timeout=left("rm"), what="injector rm", check=True)
        return component

    def _deliver_into_subdir(self, job: Job, log: Path, left,
                             beat: Heartbeat) -> None:
        """Make the job's subfolder, then write the sample into it.

        `mkdir` is an injected process and its injection returns when it
        STARTS, so the folder may not exist yet when `writefile` runs. The
        write is therefore retried until it lands -- an open that fails is the
        expected "not yet", the same reading `_await_component` gives ENOENT
        -- and a write that never lands is reported as the `writefile` failure
        it is, carrying `injector`'s own words.

        The injection itself is checked: one that fails means `mkdir` never
        ran, and retrying a write into a folder nothing is making would only
        spend the ceiling.
        """
        self._runner.run(guests.argv_make_drop_dir(job),
                         timeout=left("mkdir"), what="injector mkdir",
                         check=True)
        argv = guests.argv_deliver(job)
        deadline = time.monotonic() + self._cfg.waits.drop_dir_timeout
        while True:
            self._check(beat)
            done = self._runner.run(argv, timeout=left("writefile"),
                                    what="injector writefile", check=False,
                                    stdout_path=log,
                                    stderr_path=log.with_suffix(".stderr"))
            if done.ok:
                return
            if time.monotonic() >= deadline:
                raise CommandError("injector writefile", done)
            self._sleep(self._cfg.waits.drop_dir_poll, beat)

    def _deliver_archive(self, job: Job, log: Path, left, beat: Heartbeat) -> None:
        """Write an archive's files into the guest as one tar, and have the
        guest unpack it (guests.argv_unpack).

        The sample may start only once every file is there, and the injection
        returns when the unpacking begins, so the file the guest ends it with
        is read until it says how it went: `OK`, or what `tar` had to say."""
        self._runner.run(guests.argv_deliver_archive(job), timeout=left("writefile"),
                         what="injector writefile", check=True,
                         stdout_path=log, stderr_path=log.with_suffix(".stderr"))
        self._check(beat)
        self._runner.run(guests.argv_unpack(job), timeout=left("tar"),
                         what="injector tar", check=True)
        dest = _work_dir(job.sample_path) / "unpacked.log"
        argv = guests.argv_read_unpacked(job, dest)
        deadline = time.monotonic() + self._cfg.waits.unpacked_timeout
        while True:
            self._check(beat)
            dest.unlink(missing_ok=True)
            done = self._runner.run(argv, timeout=left("readfile"),
                                    what="injector readfile", check=False)
            said = _guest_text(dest).split() if done.ok and dest.exists() else []
            if said[-1:] in ([guests.UNPACKED], [guests.NOT_UNPACKED]):
                break
            if time.monotonic() >= deadline:
                if not done.ok:
                    raise CommandError("injector readfile", done)
                raise CommandError("unpacking in the guest", _not_unpacked(
                    "it did not end in time", self._cfg.waits.unpacked_timeout))
            self._sleep(self._cfg.waits.unpacked_poll, beat)
        self._runner.run(guests.argv_remove_unpacked(job), timeout=left("rm"),
                         what="injector rm", check=True)
        if said[-1] == guests.NOT_UNPACKED:
            raise CommandError("unpacking in the guest", _not_unpacked(" ".join(said[:-1])[-1000:]))

    def _await_component(self, job: Job, handoff: str, dest: Path,
                         left, beat: Heartbeat) -> str:
        """Read the handoff until it holds a launcher component, or give up.

        **Replaces a fixed sleep that was timing the wrong thing** (2026-09-04).
        `execproc` returns when the guest shell STARTS, so Dom0 had no
        completion signal and slept `APK_INSTALL_WAIT` instead. The install fits
        that easily; `pm list packages`, which runs before it, does not always
        -- it waits on the package service, which a freshly restored clone may
        not have up yet. The handoff is created by the install line's redirect,
        so a slow service means this `readfile` returns `-ENOENT` and a healthy
        sample fails. Intermittently, because a warm service returns at once.

        **Polling for the FILE would be wrong, and quietly so.** The handoff is
        written twice: `pm install` redirects its own output there first, on
        purpose, so a failed install explains itself, and `resolve-activity`
        overwrites it on success. An existence check therefore passes on the
        install diagnostic and hands it on as a component -- rejected downstream
        as "no usable launcher component", blaming the sample for a Dom0-side
        timing fault. That is the misdiagnosis the 2026-08-29 redirect fix
        removed, arriving by a different route. So the predicate is the content:
        `component_is_launchable`, the same one that gates the return value.

        **On expiry the two failures are reported differently, and keeping them
        apart is most of the value here.** A `readfile` that never succeeded is
        reported AS a readfile failure, carrying `injector`'s own output --
        `syscall return code: -2`, `Could not open file in guest`. That message
        is what made this bug diagnosable at all, and collapsing it into "no
        usable launcher component" would have thrown it away. Only when the
        read succeeded and the content is not a component does this report
        `resolve-activity`, which is the honest answer for an APK that declares
        no launcher activity.
        """
        # `check=False` INSIDE the loop, and this is NOT a relaxation of the
        # 2026-08-29 fix that made this checked. That fix existed so a failed
        # injection could not masquerade as an APK with no launcher activity,
        # and the branch below preserves exactly that: the failure is still
        # raised, still named `injector readfile`, still carrying the guest's
        # words. What changed is that ENOENT is now the EXPECTED answer while
        # the guest shell is still behind us, so it must not end the job on the
        # first attempt -- the deadline is what turns "not yet" into a failure.
        argv = guests.argv_read_component(job, handoff, dest)
        deadline = time.monotonic() + self._cfg.waits.apk_component_timeout
        last = ""
        while True:
            self._check(beat)
            done = self._runner.run(argv, timeout=left("readfile"),
                                    what="injector readfile", check=False)
            if done.ok and dest.exists():
                last = _guest_text(dest).strip()
            if guests.component_is_launchable(last):
                return last
            if time.monotonic() >= deadline:
                if not done.ok:
                    raise CommandError("injector readfile", done)
                raise CommandError("resolve-activity", _no_component(last))
            self._sleep(self._cfg.waits.apk_component_poll, beat)

    def _trace(self, job: Job, component: str | None, beat: Heartbeat) -> None:
        """Run DRAKVUF with the capture alongside it."""
        budgets = timing.budgets(job.target_os, job.kind,
                                 job.options.timeout, self._cfg.waits,
                                 launch_slack=job.options.launch_slack,
                                 stop_wait=guests.plugin_stop_wait(job.options.plugins))

        if job.options.interaction is not Interaction.NONE:
            # DRAFT-055 (hidsim) and DRAFT-056 (VNC). Nothing supplies this
            # yet -- the submit form has no such control -- so reaching here
            # means a future change wired an input without wiring its
            # behaviour, which should fail loudly rather than run unattended
            # while claiming otherwise.
            raise NotImplementedError(
                f"interaction={job.options.interaction.value} is not "
                f"implemented; DRAFT-055 and DRAFT-056 own it"
            )

        capture = job.result_dir / CAPTURE
        tcpdump = self._runner.spawn(
            guests.argv_tcpdump(job, self._cfg.bridge, capture))
        # The first of two runs is split after all when the second fails
        aside = _work_dir(job.sample_path) / self.FIRST_RUN / TRACE_LOG
        size_watch = disk.RunWatch(job.result_dir, self._cfg.disk,
                                   job.result_dir / TRACE_LOG, capture, tcpdump,
                                   lambda: disk.pool_free(self._runner, self._cfg.vg),
                                   lambda: self._cfg.outstanding(job.job_id) + disk.size_of(aside))
        stage_watcher = None
        # **The console is NOT started here**, and has not been since
        # 2026-09-05. It is dialled in `run()` as soon as the clone exists and
        # stopped there before teardown, so its window is the domain's lifetime
        # rather than the trace's -- see the comment at the `_start_console`
        # call. Starting it here would open a second relay for the same job.
        #
        # It is not request-driven either, and never can be. That version could
        # NEVER work: the panel only appeared once the job reached `executing`,
        # so the operator could only ask after the trace had begun -- and the
        # check happened before it. Every request arrived too late and the
        # browser sat at "Waiting for the analysis host..." until the pair
        # timeout (Dom0 2026-08-26, F8).
        #
        # So a relay socket is opened for every analysis whenever the console is
        # enabled on this host. `console_enabled` therefore means "this host
        # opens a relay socket per analysis" rather than "consoles may be
        # requested" -- which is why it is off by default and why turning it on
        # is a deliberate act (SANDBOXD_CONSOLE_ENABLED).
        try:
            # **DRAKVUF does not create these, and says nothing when they are
            # missing.** The Ubuntu trace script created both with a single
            # `mkdir -p` and the port to this module dropped it, which was not
            # visible because the two plugins fail differently: `-D` ends up
            # created anyway, so `dump/` appears and looks like proof the
            # output paths work, while `--memdump-dir` does not and `memdump`
            # writes nothing at all. Measured on Dom0 2026-08-27 -- a completed
            # trace with 48 memdump lines in trace.log and no memdump directory
            # beside it.
            #
            # A silent partial loss of evidence is the worst shape this failure
            # could take: the analysis reports `completed`, the manifest lists
            # the artifacts that did survive, and nothing anywhere records that
            # a plugin was asked to collect memory and could not.
            #
            # `parents=True, exist_ok=True` for the same reason the shell used
            # `-p`: a retry reuses the job directory.
            #
            # The names are `argv_trace`'s, which are the postprocessing
            # package's -- see sandboxd/postprocessing/paths.py. `ipt/` only
            # when the plugin was selected: compress_ipt runs whenever the
            # directory exists, and an empty `ipt.zip` on every job would
            # say IPT ran when it did not.
            subdirs = [EXTRACTED_DIR, DUMPS_DIR]
            if guests.IPT_PLUGIN in job.options.plugins:
                subdirs.append(IPT_DIR)
            if guests.PROCDUMP2_PLUGIN in job.options.plugins:
                subdirs.append(PROCDUMPS_DIR)
            for sub in subdirs:
                (job.result_dir / sub).mkdir(parents=True, exist_ok=True)

            self._sleep(timing._trace_waits(job.target_os, job.kind,
                                            self._cfg.waits), beat)
            # Where in the filmstrip the sample was launched and the trace
            # ended, so the report can mark both frames.
            if self._screens is not None:
                self._screens.mark("trace_start")
            # SEPARATE, and there is no merge option. `-o json` makes
            # stdout a JSONL event stream and `2>&1` is what contaminates
            # it -- which is what blocks capa (DRAFT-019).
            outputs = dict(stdout_path=job.result_dir / TRACE_LOG,
                           stderr_path=job.result_dir / TRACE_STDERR)
            marker = guests.sample_start_marker(job)
            started = None
            stage_watcher = self._watch_stages(job)
            try:
                if marker is None:
                    def began(child) -> None:
                        size_watch.trace(child)
                        beat.ends(child, grace=timing.CANCEL_GRACE)
                        self._let_viewer_act(job)
                    result = self._runner.run(guests.argv_trace(job, component),
                                              timeout=budgets.trace, what="drakvuf",
                                              started=began, **outputs)
                else:
                    child = self._runner.spawn(guests.argv_trace(job, component), capture=True, **outputs)
                    size_watch.trace(child)
                    self._let_viewer_act(job)
                    result, started = self._await_trace(
                        child, job.result_dir / TRACE_LOG, marker, job.options.timeout, budgets.trace, beat,
                        unless=guests.NOT_THE_START if job.command else (),
                        is_start=None if job.command else partial(guests.starts_sample, job),
                        on_start=self._console.allow_input if self._console is not None else None)
            finally:
                # The sample stops with its trace. What follows can take two
                # minutes before `_destroy` (a locator is let finish), and it
                # would run, with its network, and nothing would record it.
                self._pause(job.clone_domain)
            # Not raised: the sample ran, and what it did is the result
            # (`run`). Seconds of trace, not of the sample's own time where
            # its start was not seen.
            stopped = beat.cancelled.is_set()
            # Ended by sandboxd before its time: a cancellation, or a limit of
            # `disk.RunWatch`. How DRAKVUF took that is no fault of the engine
            asked = stopped or size_watch.ended_the_trace
            failed = not result.ok and not (asked and _ended_by_us(result))
            traced = result.duration - (started or 0)
            limit, cuts = None, []
            if not result.ok and self._cfg.engine_max_mib and _ran_out_of_memory(job.result_dir / TRACE_STDERR):
                limit = self._cfg.engine_max_mib << 20
                cuts = [f"DRAKVUF ended {result.duration:.0f} s after its start, out of the memory one may have "
                        "on this host. What the sample did after that is not recorded"]
            else:
                if stopped and traced < job.options.timeout:    # else it was at its end anyway
                    cuts.append(f"it was ended on request after {traced:.0f} of {job.options.timeout} s")
                if failed or not asked:     # `RunWatch` says itself that it ended it, below
                    cuts += filter(None, [_cut_short(result, traced, job.options.timeout)])
            self._incomplete += [{"what": "the trace", "why": cut, "limit": limit, "count": None, "recording": True}
                                 for cut in cuts]
            if asked and not failed and not result.ok:
                self._incomplete.append({"what": "the last files and memory dumps", "limit": None, "count": None,
                                         "why": "the run was ended before DRAKVUF was done with them: some may be missing",
                                         "recording": True})
            self._fell_short = cuts[0] if cuts and not stopped and traced < job.options.timeout else None
            # Also of a run that was cancelled after its time: it has no cut
            if not (cuts or size_watch.ended_the_trace or self._saw_start(job, marker, started)):
                self._incomplete.append({
                    "what": "the sample's start", "limit": None, "count": None, "recording": True,
                    "why": "the trace has no record of it. The sample began before the plugins were in place, or it "
                           "did not run"})
                self._fell_short = "the trace has no record of the sample's start"
            if self._screens is not None:
                self._screens.mark("trace_end")
            # NOT `check=True`, and the choice is deliberate rather than an
            # omission -- it was one, found in review, which is why it is
            # spelled out.
            #
            # The C watcher read DRAKVUF's exit status and then ignored it --
            # it printed the status, but only its own phase timer decided the
            # outcome -- so failing here would diverge from the behaviour this
            # was ported to match.
            # DRAKVUF also exits non-zero for reasons that are not analysis
            # failures -- a traced process ending oddly, for one.
            #
            # But completing silently after a trace that never attached is the
            # exact failure this architecture exists to remove: correct-looking
            # output with nothing behind it. So the artifacts are kept, the job
            # completes, and the status is RECORDED: in this note with its
            # number, and above as `recording`, with which no run is Clean.
            notes = []
            if marker is not None and started is None:
                notes.append("the sample was not seen to start"
                             + (" before the trace was ended" if stopped else
                                f": traced for {job.options.timeout + job.options.launch_slack}s "
                                "from DRAKVUF's start"))
            if failed:
                notes.append(
                    f"drakvuf exited {result.returncode}"
                    + (" (timed out)" if result.timed_out else "")
                    + f"; see {TRACE_STDERR}"
                )
            # A launch that is not what the job asked for, said on the job.
            if caveat := guests.launch_caveat(job):
                notes.append(caveat)
            if (self._device is not None and self._screens is not None
                    and _NO_VGA.search(self._cfg.domain_config(job.target_os).read_text())):
                notes.append("the desktop was on the display card only: "
                             "the screenshots cannot show it")
            self._trace_note = "; ".join(notes) or None
        finally:
            if stage_watcher is not None:
                stage_watcher.stop()
                self._incomplete += stage_watcher.incomplete()
            self._incomplete += size_watch.stop()
            tcpdump.stop()

    @staticmethod
    def _saw_start(job: Job, marker, started: float | None) -> bool:
        """Whether the trace has the record of the sample starting, or need not
        have one. Read here where nothing followed it during the trace: to the
        record, which is in the first seconds of it, or to its end."""
        record = guests.sample_start_record(job)
        if started is not None or record is None:
            return True
        return marker is None and any(
            all(part in line for part in record) and guests.starts_sample(job, line)
            for line in stagehooks.TraceTail(job.result_dir / TRACE_LOG, record[-1]).lines())

    def _start_console(self, job: Job, beat: Heartbeat):
        """Dial out, if a console was asked for. Never fails the analysis.

        The console is an OBSERVER of the run, never a participant in its
        lifecycle -- so every failure here is logged and swallowed. A missing
        VNC port, a relay that refuses, a platform that is down: the trace
        continues regardless, and the operator sees no screen rather than a
        failed job.

        Called unconditionally at the start of the trace when the console is
        enabled -- see the comment at the call site for why waiting for a
        request cannot work.
        """
        if not self._cfg.console_enabled:
            return None
        try:
            port = vnc.resolve_vnc_port(self._runner, job.domid,
                                        job.clone_domain)
            session = vnc.ConsoleSession(
                self._cfg.console_api or self._cfg.api_base,
                self._cfg.worker_token, job.job_id,
                ssl_context=self._cfg.ssl_context,
                # The platform pairs the socket only if this matches the job's
                # `lease_owner`, so it comes from the same client that took the
                # lease rather than from configuration that could drift.
                worker_id=self._api.worker_id)
            session.start(port)
            return session
        except Exception as exc:  # noqa: BLE001 - never fail the analysis
            log.warning("no live console for job %s: %s", job.job_id, exc)
            return None

    def _let_viewer_act(self, job: Job) -> None:
        """Have the live console take input once the sample was started.
        Called as DRAKVUF starts, whose injection still trusts the guest, so
        not at once. Never fails the analysis.

        Where the trace names the sample's start, `_await_trace` opens the
        console at that record, and this is for a record that never comes. On
        the guests without one (`sample_start_marker`) the launch waits
        LAUNCH_DELAY after its injection, and DRAKVUF's first output is behind
        the injection."""
        if self._console is None:
            return
        try:
            self._console.allow_input_later(
                job.result_dir / TRACE_LOG, None if job.options.launch_slack else guests.LAUNCH_DELAY,
                timing.CONSOLE_INPUT_AT_MOST)
        except Exception as exc:  # noqa: BLE001 - never fail the analysis
            log.warning("job %s: the live console stays without input: %s", job.job_id, exc)

    def _start_screenshots(self, job: Job):
        """Start the filmstrip, if this host takes one. Never fails the analysis.

        The port is resolved again rather than shared with the console: one
        `xenstore-read` costs nothing, and the console path stays exactly as it
        was evidenced. A capture that cannot start is still returned, marked
        unavailable, so its `stop()` writes a `failed` index saying why -- the
        report then shows "no console" rather than an empty strip that reads as
        a screen nothing happened on.
        """
        if not self._cfg.screenshots_enabled:
            return None
        capture = screenshots.Capture(
            job.job_id, job.result_dir,
            interval=self._cfg.screenshot_interval,
            max_frames=self._cfg.screenshot_max_frames,
            max_bytes=self._cfg.screenshot_max_bytes)
        try:
            port = vnc.resolve_vnc_port(self._runner, job.domid,
                                        job.clone_domain)
            capture.start(port)
        except Exception as exc:  # noqa: BLE001 - never fail the analysis
            log.warning("no screenshots for job %s: %s", job.job_id, exc)
            capture.unavailable(str(exc)[:500])
        return capture

    def _stop_observers(self, console) -> None:
        """End everything watching the clone's console. Idempotent.

        The filmstrip first: once this returns, nothing more is written into
        the job directory, which `_collect` relies on.
        """
        if self._screens is not None:
            self._screens.stop()
        if console is not None:
            console.stop()

    def _collect(self, lease, job_dir: Path, beat: Heartbeat | None = None) -> Outcome:
        """Upload what the run produced and build its manifest.

        `beat`: a cancellation it brings ends this, in the middle of a file as
        well. None for a run that is collected because it was cancelled."""
        # `ipt/` is left out ONLY when `ipt.zip` exists beside it: that is
        # compress_ipt having packed all of it. When it did not run --
        # postprocessing failed before it, or timed out -- the raw directory
        # is all there is and it uploads. An unconditional exclusion here
        # would drop the traces of such a job with nothing in the manifest to
        # say so, the exact failure `_trace`'s mkdir comment describes.
        packed = {IPT_DIR} if (job_dir / IPT_ZIP).exists() else set()
        # What `dumps/` and `extracted/` hold beside their archive did not fit
        # it (plugins/pack_dirs.py removes what it packed). The only copy is
        # here, so it uploads too, last: a sample can leave thousands of them.
        left_over = {directory for directory, archive in
                     ((DUMPS_DIR, DUMPS_ZIP), (EXTRACTED_DIR, EXTRACTED_ZIP))
                     if (job_dir / archive).exists()}
        # `trace.log` never uploads: `trace.log.gz` is the stream, and
        # cape_analysis removes the raw file once that is whole. A raw trace
        # that outlived a failed analysis is gigabytes. It is not lost: it
        # keeps the job directory on Dom0 after the upload (`_remove_results`),
        # and the postprocessing note says what went wrong.
        skipped = packed | {TRACE_LOG}
        # procdump2's dumps upload for the sample's processes only, as
        # cape_results.json names the sample (operator, 2026-11-12): it dumps
        # every process that exits, the guest's services included, and those
        # are tens of megabytes each of the result budget. Left on Dom0, not
        # deleted. Without a readable report every dump uploads, as before --
        # they are most of what is left of a run whose postprocessing failed.
        # The report, read once: for which dumps upload, and for the score
        # `/complete` carries to the jobs row (report_facts.py)
        report = report_facts.read(job_dir)
        # What the child was told is in the report it made. One that says Clean
        # all the same was not made by it, or not of this run: not sent, and so
        # kept here (`_remove_results`)
        cuts = self._recording_cuts()
        denied = {CAPE_RESULTS} if cuts and report_facts.denies(report) else set()
        not_sample = procdumps.outside_sample(job_dir, report)
        left_out = not_sample or set()
        procdump_note = ""
        if left_out:
            n = sum(1 for name in left_out if not name.endswith(".metadata"))
            procdump_note = (f"procdumps: {n} dump{'s' if n != 1 else ''} of processes "
                             "not the sample's left out")
        elif not_sample is None and any((job_dir / PROCDUMPS_DIR).glob("*")):
            procdump_note = "procdumps: no CAPE report to name the sample; every dump uploaded"
        # **What a run writes once first, then what the sample can multiply,
        # then the screenshots, then what an archive had no room for.** The MAX_ARTIFACTS cap and COLLECT_BUDGET cut
        # from the end. Sorted by path alone, `screenshots/` came before
        # `trace.stderr`, and the dumps of a sample that started 507 processes
        # before the trace and the timeline (2026-12-24).
        def order(path: Path) -> tuple:
            top = path.relative_to(job_dir).parts[0]
            return (3 if top in left_over else 2 if top == SCREENSHOTS_DIR else 0 if path.parent == job_dir else 1,
                    path)

        found = sorted((p for p in job_dir.rglob("*")
                        if p.is_file()
                        and p.relative_to(job_dir).parts[0] not in skipped
                        and str(p.relative_to(job_dir)) not in left_out),
                       key=order)
        wanted = [(str(p.relative_to(job_dir)), p.stat().st_size) for p in found]
        too_large = [(name, size) for name, size in wanted if size > MAX_ARTIFACT_BYTES]
        to_send = [(name, size) for name, size in wanted if size <= MAX_ARTIFACT_BYTES and name not in denied][:MAX_ARTIFACTS]

        # Hashing is in this budget, a file at a time and after its ticket:
        # what the platform has no room for is not read.
        deadline = time.monotonic() + timing.COLLECT_BUDGET

        def in_time() -> bool:
            if beat is not None:
                self._check(beat)
            return time.monotonic() <= deadline

        # The manifest must describe what was UPLOADED, not what was found:
        # listing an artifact that never reached the store is a download link
        # that 404s.
        entries = []
        # Tickets are minted a batch at a time, immediately before that
        # batch is sent, rather than all of them up front. Two reasons, and
        # only the first is about the 64-name cap: minting is also what
        # CHARGES the job's byte budget, so tickets for artifacts that a
        # budget overrun means we never send would be charged for nothing.
        for start in range(0, len(to_send), TICKET_BATCH):
            if not in_time():
                break
            batch = [{"name": name, "size_bytes": size} for name, size in to_send[start:start + TICKET_BATCH]]
            tickets = self._tickets(lease.job_id, batch)
            for entry in batch:
                ticket = tickets.get(entry["name"])
                if ticket is None:
                    continue
                digest = _digest(job_dir / entry["name"], in_time)
                if digest is None:
                    break
                self._api.upload_artifact(ticket, entry["name"], job_dir / entry["name"])
                entries.append({**entry, "sha256": digest})
        truncated = len(entries) < len(wanted)

        # The report is among what was sent, so this is said on the job only
        sent = {e["name"] for e in entries}
        missing = Counter(name.partition("/")[0] for name, _ in wanted if name not in sent)
        upload_note = ""
        if missing:
            upload_note = (f"not complete: {missing.total()} of {len(wanted)} files not uploaded ("
                           + ", ".join(f"{name}: {n}" for name, n in missing.most_common(8)) + ")")
        if too_large:
            upload_note += (f"; {len(too_large)} of them larger than the {MAX_ARTIFACT_BYTES} bytes the platform takes "
                            "as one file: " + ", ".join(f"{name[:200]!r} ({size} bytes)" for name, size in too_large[:3]))
        if denied:
            upload_note += f"; {CAPE_RESULTS} does not say that the recording is not whole, and would read Clean"

        # The capability documents this run produced, each of which must also
        # be among what was UPLOADED -- the platform refuses a manifest that
        # claims a document it does not list (result-schema.md §4.2).
        documents = [n for n in (SCREENSHOTS_INDEX,)
                     if any(e["name"] == n for e in entries)]
        manifest = {"schema_version": 1, "artifacts": entries,
                    "documents": documents, "truncated": truncated}
        # The platform bounds `notes` at 4096 characters (result-schema.md
        # 4.2); every part is a short sentence, the postprocessing one at
        # most a list of plugins with a line of error each.
        notes = [n for n in (self._card_note, self._unpack_note, self._trace_note,
                             self._second_pass_note,
                             self._postprocess_note, procdump_note, upload_note,
                             *(f"not complete: {cut['what']} ({cut['why']})"
                               for cut in self._incomplete)) if n]
        if notes:
            manifest["notes"] = "; ".join(notes)[:4096]
        return Outcome(
            state="completed", manifest=manifest,
            artifacts=[e["name"] for e in entries],
            score=report_facts.score(report),
            # The report has the run's own, and the dumps that are missing.
            # Without a report the run's are all there is
            recording_incomplete=report_facts.recording_incomplete(report) or bool(cuts),
        )

    def _destroy(self, clone, vlan: int) -> list[str]:
        """Revoke egress and destroy the clone. Never raises; returns problems.

        Runs on every path -- success, failure, cancellation -- because a clone
        left running is malware with NAT'd egress and nothing watching it. That
        was a real defect in the C watcher before 2026-08-19: cleanup ran only
        in the timeout branch, so a normal completion left its clone up until
        the next sample happened to take the same VLAN slot.

        On the success path it runs right after the trace, before `collecting`
        (see `run`); everywhere else from `run`'s `finally`. Exactly once
        either way. The staged sample is NOT removed here -- `_remove_staging`
        does that after postprocessing, which scans it.
        """
        problems = []

        # Egress FIRST, before the domain is destroyed.
        #
        # A clone that was traced is paused since (`_trace`). One that was not,
        # because its job failed or was cancelled before that, still runs and
        # holds its address: it loses the network before anything else about
        # the teardown can go slowly or fail.
        #
        # Runs even when `clone is None` -- a build that failed part-way may
        # still have left rules, and this is the only place that removes them
        # on the failure path.
        #
        # UNCHECKED, and that is not laziness: every command here fails
        # legitimately when there was nothing to remove, which is the normal
        # case for an `offline` job. `iptables -D` on an absent rule and `-X`
        # on an absent chain both exit 1. What matters is that the chain ends
        # up gone, and `-X` failing because it is already gone is success.
        #
        # Which is exactly why the loop below has to ask separately. Unchecked
        # here means these exit codes carry no signal at all, so "the revoke
        # worked" cannot be inferred from them -- it has to be observed.
        for argv in egress.argv_revoke(vlan, bridge=self._cfg.bridge,
                                       subnet=self._cfg.subnet):
            try:
                self._runner.run(argv, timeout=timing.CLEANUP_BUDGET,
                                 what="egress revoke")
            except Exception:  # noqa: BLE001 - teardown never raises
                log.warning("job cleanup: egress revoke failed on vlan %d: %s",
                            vlan, " ".join(argv))

        # Then ASK whether it worked, rather than assuming it did.
        #
        # The revoke loop above cannot tell us: most of its commands fail on
        # the ordinary path, so its exit codes carry no signal (see
        # `egress.argv_probe_chains`). This used to be left to the startup
        # sweep on the grounds that a leftover chain is unambiguous there --
        # true, but the sweep runs at START, and the VLAN is reused minutes
        # later by this same long-lived process. With the default pool of two
        # slots the gap before reuse is one job.
        #
        # A surviving chain therefore becomes a recorded problem, which
        # withholds the VLAN (daemon._work). That is the same trade `admit`
        # already makes for the sweep: reduced capacity is a visible cost,
        # handing out a contaminated VLAN is an invisible one.
        for argv in egress.argv_probe_chains(vlan, bridge=self._cfg.bridge):
            try:
                probe = self._runner.run(argv, timeout=timing.CLEANUP_BUDGET,
                                         what="egress probe")
            except Exception:  # noqa: BLE001 - teardown never raises
                # Could not ask. Unknown is not clean.
                problems.append("egress")
                break
            if probe.ok:
                # `-S` succeeded, so the chain is still there.
                log.error(
                    "job cleanup: vlan %d still has egress chains after "
                    "revoke (%s). Withholding it: the next sample would "
                    "inherit this one's way out.", vlan, argv[-1])
                problems.append("egress")
                break

        if clone is not None:
            problems += self._remove_clone(clone.name)
            clone.config_path.unlink(missing_ok=True)
            sweep.remove_frames(self._runner)
        elif self._built:
            # A build that failed removes what it made, and only logs what
            # would not go. The next job here may be another guest's, whose
            # clone has another name and would not find it.
            try:
                left = sweep.left_on(self._runner, vlan, self._cfg.vg)
            except Exception:  # noqa: BLE001 - teardown never raises
                left = None
            if left is None or any(left):
                problems.append("half-built clone")

        # Not one of the problems: a tor that cannot be restarted takes tor
        # from this VLAN, and every other mode still works on it.
        if cut := self._cfg.tor.give_back(self._runner, vlan):
            self._incomplete.append(cut)

        self._return_device()
        return problems

    def _pause(self, name: str) -> None:
        """Never raises: the clone is destroyed next either way."""
        try:
            self._runner.run(["xl", "pause", name], timeout=timing.CLEANUP_BUDGET, what="pause")
        except Exception as exc:  # noqa: BLE001
            log.warning("%s was not paused: %s", name, exc)

    def _remove_clone(self, name: str) -> list[str]:
        """Destroy the domain and remove its volume: what of the two failed.

        Each is tried again until `destroy_settle` is over. `xl destroy`
        returns before the block device is released, and an `lvremove` right
        after it can fail with "Logical volume in use" (timing.DESTROY_SETTLE).
        The daemon looks again later at what is left (`sweep.reclaim`)."""
        def done(argv: list[str], what: str) -> bool:
            try:
                return self._runner.run(argv, timeout=timing.CLEANUP_BUDGET, what=what).ok
            except Exception:  # noqa: BLE001 - teardown never raises
                return False

        # Again for one that was traced; a clone that never was still runs
        self._pause(name)
        left = [(["xl", "destroy", name], "destroy"),
                (["lvremove", "-f", f"/dev/{self._cfg.vg}/{name}"], "lvremove")]
        deadline = time.monotonic() + self._cfg.waits.destroy_settle
        while True:
            left = [step for step in left if not done(*step)]
            if not left or time.monotonic() >= deadline:
                return [what for _, what in left]
            time.sleep(1)

    @staticmethod
    def _remove_staging(sample: Path) -> list[str]:
        """Remove the sample, and the job's work files with it. Never raises.

        It reached Dom0 disk because `injector -m writefile -B` takes a path
        and there is no stdin form. Removed after collection rather than with
        the domain: `cape_analysis` scans it during postprocessing.
        """
        try:
            shutil.rmtree(_work_dir(sample), ignore_errors=True)
        except OSError:
            return ["staging"]
        return []

    def _tickets(self, job_id: str, batch: list[dict]) -> dict:
        """Upload tickets for `batch`, without those of files the platform has
        no room for. It answers for the whole request, so one refused is asked
        again a file at a time: how much a run leaves is the sample's to say,
        and until 2026-12-24 a run over the 8 GiB failed for it, report and all."""
        try:
            return self._api.artifact_tickets(job_id, {e["name"]: e["size_bytes"] for e in batch})
        except TooLarge:
            tickets = {}
        for entry in batch:
            try:
                tickets.update(self._api.artifact_tickets(job_id, {entry["name"]: entry["size_bytes"]}))
            except TooLarge as exc:
                log.warning("not uploaded: %s", exc)
        return tickets

    # -- reporting ----------------------------------------------------------

    def _remove_results(self, job_dir: Path, manifest: dict) -> None:
        """Delete a job's results directory once the store holds it. Never raises.

        Called only after `/complete` succeeded (operator, 2026-11-01), for a
        run cancelled during its trace as for a completed one. Before
        that, results directories were never removed by anything, so Dom0's
        disk held a copy of every run.

        **Two cases keep the directory anyway**, because in each something
        that should have reached the store did not, and Dom0 has the only copy:

          * a **truncated** manifest -- the MAX_ARTIFACTS cap or COLLECT_BUDGET
            stopped the upload, and the files past that point were never sent;
          * a raw **`trace.log`** still present -- `cape_analysis` removes it
            once `trace.log.gz` is whole, so one that survived means the
            analysis failed (or `compress_trace` is off). It never uploads
            (`_collect`), and it may be the only whole copy of the trace.

        Files `_collect` skips on purpose go with the directory: `ipt/` beside
        `ipt.zip` is in the store as the archive. A file `dumps.zip` or
        `extracted.zip` had no room for uploads on its own, and one that could
        not makes the manifest a truncated one.

        A failure to delete is logged, not reported. The job has already
        ended and nothing it uploaded depends on the Dom0 copy; what
        a leftover costs is disk, which the log line names.

        `job_dir` was proven inside `results_dir` at the top of `run`, and
        `shutil.rmtree` does not follow symlinks below it.
        """
        if self._cfg.keep_results:
            log.info("keeping %s: SANDBOXD_KEEP_RESULTS is set", job_dir)
            return
        if manifest.get("truncated"):
            log.warning("keeping %s: its manifest is truncated, so some of "
                        "its files never reached the store", job_dir)
            return
        if (job_dir / TRACE_LOG).exists():
            log.warning("keeping %s: %s was not replaced by its .gz, so "
                        "it is the only copy of the trace", job_dir, TRACE_LOG)
            return
        try:
            shutil.rmtree(job_dir)
        except OSError as exc:
            log.error("could not remove %s after its upload: %s -- delete it "
                      "by hand, nothing in the store depends on it",
                      job_dir, exc)

    def _report_terminal(self, lease, outcome: Outcome) -> None:
        extra = {}
        if outcome.failure_stage:
            extra["failure_stage"] = outcome.failure_stage
        if outcome.failure_reason:
            extra["failure_reason"] = outcome.failure_reason

        # **`completed` is reported BY `/complete`, never by `/state`.**
        #
        # `/complete` requires the job to be `cleaning` and sets `completed`
        # itself, in one committed UPDATE together with the manifest -- that
        # single row is what makes publication atomic, so a half-uploaded
        # result set is never served as finished.
        #
        # Reporting `completed` through `/state` first therefore does two bad
        # things at once: it makes `/complete` unreachable (409, "the worker no
        # longer owns it" -- the lease is released with the terminal state),
        # and because `/complete` is the ONLY writer of `jobs.manifest`, the
        # run finishes with its artifacts in the store and no record of them.
        # Observed on Dom0 2026-08-26, F3.
        #
        # **A cancelled run that has results goes the same way**, for the same
        # manifest: `/complete` records it as `cancelled`.
        if outcome.state == "completed" and outcome.manifest is None:
            raise RuntimeError(
                "a completed run has no manifest; /complete is the only "
                "writer of jobs.manifest and it cannot be skipped"
            )
        if outcome.manifest is not None:
            self._api.complete(lease.job_id, outcome.manifest, outcome.score, state=outcome.state,
                               recording_incomplete=outcome.recording_incomplete)
            return

        self._api.report_state(lease.job_id, outcome.state, **extra)

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _check(beat: Heartbeat) -> None:
        if beat.cancelled.is_set():
            raise Cancelled()

    @staticmethod
    def _await_trace(child, trace_log: Path, marker: tuple[bytes, ...], timeout: int,
                     budget: float, beat: Heartbeat, *, poll: float = 0.5,
                     unless: tuple[bytes, ...] = (), is_start=None, on_start=None):
        """Wait for DRAKVUF, ending the trace `timeout` seconds after the
        sample started: (its result, seconds from DRAKVUF's start to the
        sample's, or None when it was never seen).

        DRAKVUF's own clock starts when its loop does, and the sample starts
        whenever a guest slowed by the hooks being placed gets to it -- 37 to
        63 s into a 120 s window on 2026-11-12, one sample left with 8.5 s.
        So DRAKVUF is given `timeout` plus a slack as its `-t`, the trace is
        read as it is written for the record of the sample starting, and
        `timeout` seconds after that record DRAKVUF is interrupted: it stops
        its plugins as it does when `-t` runs out. The start is when the
        record was READ, at most a poll and DRAKVUF's output buffer after it
        was made, which only lengthens the window. `budget` guards the phase
        as before: past it the group is killed.

        A line that holds any of `unless`, or that `is_start` says no to, is
        not that record. `on_start` is called when it was read.

        A cancellation ends the trace in the same way, with less time to
        finish: the caller looks at `beat` for it."""
        began = time.monotonic()
        started = end_at = None
        # In pieces: how much is written between two polls is the sample's
        trace = stagehooks.TraceTail(trace_log, marker[0])
        while child.running() and time.monotonic() - began < budget:
            if beat.cancelled.is_set():
                child.interrupt()
                budget = min(budget, time.monotonic() - began + timing.CANCEL_GRACE)
                break
            now = time.monotonic()
            if end_at is None:
                if any(all(part in line for part in marker) and not any(part in line for part in unless)
                       and (is_start is None or is_start(line)) for line in trace.lines()):
                    started = now - began
                    end_at = now + timeout
                    if on_start is not None:
                        on_start()
            elif now >= end_at:
                child.interrupt()
                break
            time.sleep(poll)
        return child.wait(timeout=max(1.0, budget - (time.monotonic() - began))), started

    @staticmethod
    def _sleep(seconds: float, beat: Heartbeat) -> None:
        """Wait, but notice a cancellation while waiting.

        A plain `sleep(20)` through the APK install would ignore a cancel for
        the whole of it, which is most of the preconfig phase.
        """
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if beat.cancelled.is_set():
                raise Cancelled()
            time.sleep(min(0.5, deadline - time.monotonic()))


#: Said with every number of functions a second run was given. A hook waits for
#: the first bytes the function had (`when:`), and a packer can write others.
#: How many were placed is in the report, from the trace: `located.second_pass.placed`
#: (cape_analysis._hints_placed), and a line of `incomplete` where some were not.
_NOT_ALL_HOOKED = "One whose code is not the same in this run is not hooked, and its calls are not in the report"

#: Bytes read of a file that came out of the guest: its last, where the
#: guest's own shell says how a step went. tar's complaints before it are text
#: for a failure message, which keeps 1000 characters.
GUEST_TEXT_MAX = 64 * 1024


def _guest_text(path: Path) -> str:
    """The end of a file `injector readfile` brought from the guest. How long
    that file is, the guest decides, and this is the daemon's own memory."""
    with open(path, "rb") as fh:
        fh.seek(max(0, fh.seek(0, os.SEEK_END) - GUEST_TEXT_MAX))
        return fh.read(GUEST_TEXT_MAX).decode(errors="replace")


#: What a C++ program and GLib say of an allocation that failed, as they end.
#: Of a plain `malloc` nothing is said: that one is a crash like any other.
_NO_MEMORY = re.compile(rb"std::bad_alloc|glib/\w+\.c:\d+: failed to allocate (?:\d+ bytes|memory)")


def _ran_out_of_memory(stderr: Path) -> bool:
    """Whether the engine's last words, in `stderr`, are about its memory."""
    try:
        with open(stderr, "rb") as fh:
            fh.seek(max(0, fh.seek(0, os.SEEK_END) - 4096))
            return _NO_MEMORY.search(fh.read(4096)) is not None
    except OSError:
        return False


#: Of DRAKVUF's exit statuses (drakvuf/src/exitcodes.h): the sample was never
#: started; the plugins were not done in the time they have after the trace;
#: the guest crashed; it was shut down or restarted.
_NOT_STARTED, _NOT_STOPPED, _CRASHED, _POWERED_OFF = (2, 3, 4), 7, 10, 11


def _ended_by_us(result) -> bool:
    """Whether a DRAKVUF that was asked to end before its time (a cancellation,
    `disk.RunWatch`) ended as one does that was not given its time: killed, or
    not done with its plugins. One that crashed, or whose guest did, has not."""
    return result.timed_out or result.returncode in (0, _NOT_STOPPED, -signal.SIGINT, -signal.SIGKILL)


def _cut_short(result, traced: float, timeout: int) -> str | None:
    """Why the trace is not all of what was asked for, for the report, or None
    when it is. The guest going down is a result and not a failure: samples do
    that, and what they did before it is there."""
    status = result.returncode
    when = (f"after {traced:.0f} of {timeout} s" if traced < timeout
            else f"{result.duration:.0f} s after DRAKVUF's start")
    after = "What the sample did after that is not recorded"
    if result.timed_out:
        return "DRAKVUF did not end in the time it has for that and was killed: what it had not written yet is missing"
    if status == 0:
        return None if traced >= timeout else f"DRAKVUF ended it {when} and gave no reason. {after}"
    if status in _NOT_STARTED:
        return "the sample was not started: DRAKVUF's launch of it did not work"
    if status == _NOT_STOPPED:
        return ("it ran its time, and the plugins were not done with their work in the time they have after it: "
                "the last files and memory dumps may be missing")
    if status == _POWERED_OFF:
        return (f"the analysis machine was shut down or restarted {when}, and the trace ends there. "
                "A sample can do that itself; what it did until then is recorded")
    if status == _CRASHED:
        return (f"the analysis machine crashed {when}, and the trace ends there. "
                "A sample can bring that about; what it did until then is recorded")
    if status < 0:
        return f"DRAKVUF crashed (signal {-status}) {when}. {after}"
    return f"DRAKVUF ended it {when} with an error (exit {status}). {after}"


def _digest(path: Path, goes_on) -> str | None:
    """The file's sha256, or None when `goes_on()`, asked before each piece,
    said no first."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while goes_on():
            chunk = fh.read(1024 * 1024)
            if not chunk:
                return h.hexdigest()
            h.update(chunk)
    return None


def _phase_overran(phase: str, what: str, budget: float):
    """A phase deadline reached before its next command could start.

    Shaped as a `Completed` with `timed_out` set so it reads like every other
    timeout the pipeline produces -- the caller is the C watcher's phase guard
    in a new form, and a phase that overruns tears the clone down and retries.
    """
    from .proc import Completed
    return Completed(
        argv=(what,), returncode=None, stdout="",
        stderr=f"the {phase} phase exceeded its {budget:.0f}s budget before "
               f"{what} could run; the clone is being torn down",
        duration=budget, timed_out=True,
    )


def _not_unpacked(why: str, duration: float = 0.0):
    from .proc import Completed
    return Completed(argv=("tar",), returncode=1, stdout="", duration=duration,
                     stderr=f"the archive's files are not all in the guest, nothing executed: {why}")


def _no_component(got: str):
    from .proc import Completed
    return Completed(
        argv=("cmd", "package", "resolve-activity"), returncode=1, stdout="",
        stderr=f"no usable launcher component (got {got!r}); nothing executed. "
               f"An APK need not declare a launcher activity at all.",
        duration=0.0,
    )
