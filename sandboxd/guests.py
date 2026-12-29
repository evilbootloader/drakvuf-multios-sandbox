"""Per-guest analysis packages: how a sample is staged and how it is run.

Issue #41 (DRAFT-060).

This is the per-OS boundary that `preconfig-<os>.sh` and `drakvuf-<os>.sh`
occupied, expressed as argv builders. Everything here is a **pure function**
returning a list, so the parity criterion -- "the same sample produces the same
artifact set" -- was checkable at the desk against the literal commands those
scripts ran, before any Dom0 time was spent. They were deleted 2026-09-15; the
literals they contributed are recorded at each builder below.

## What is carried across, and why each one

A port that loses these re-earns them the hard way, so each arrives with its
reason attached:

  * **No `chmod` after `writefile`.** `writefile` leaves the staged file
    executable. Established on Dom0 2026-08-09 by REMOVING a chmod injection
    that had been there and confirming runs still traced. The injector help
    does not say this. If a sample ever traces empty with a successful
    WriteFile, check the staged file's mode first -- that is the assumption.
  * **Android traces with `-F --disable-sysret`; Ubuntu does not** (it did
    from 2026-08-29 to 2026-10-23, `default_trace_options` says why it
    stopped). On Android it is a property of the guest, not a preference: every binder IPC is an `ioctl()` and every
    system service runs a Looper on `epoll_pwait`, so an idle BlissOS clone
    emits thousands of events before anything is analysed. Without these an
    APK installed and launched correctly and still could not finish drawing
    inside the window.
  * **`am`, never `monkey`.** `monkey` reaches `app_process64`, which aborts
    with exit 134 without the `/data/system/environ/classpath` import; and
    `ActivityManager.isUserAMonkey()` reports it to the sample. `am` is a
    two-line wrapper around the native `cmd`, so it needs no import.
  * **The install is not traced.** `pm install` takes 3s untraced and does not
    finish in 120s under the trace. Nothing is lost -- an Android application
    cannot run its own code during installation.
  * **The guest sees the SUBMITTED filename, not a digest** (C5, DRAFT-030).
    Extension dispatch and `argv[0]` self-checks are real evasion surface that
    a hash-named file exercises none of.

## What is NOT carried across, because it was wrong

**The sample is no longer launched directly** (2026-10-02). The scripts did
`-e <sample>`, which starts it before DRAKVUF has armed a single plugin --
`main.cpp` injects, then calls `start_plugins()`, then `loop()` -- so the
sample's first seconds were never recorded by any of them, on any guest, and
the trace completed normally without saying so. `LAUNCH_DELAY` below is the
wait that closes that, and the two `_*_launch` builders are how each guest
spends it. Parity with the scripts is the acceptance criterion everywhere else
in this module; here it is the defect.

## What is deliberately NOT carried

`1>"$OUT/drakvuf.log" 2>&1`. Every trace in the scripts merges DRAKVUF's
diagnostics into what `-o json` makes a pure JSONL event stream, which is what
blocks capa (DRAFT-019). `proc.spawn` takes separate paths and offers no merge.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import shlex
import struct
import zipfile
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Callable, Iterator
from . import config

from .postprocessing.paths import DUMPS_DIR, EXTRACTED_DIR, IPT_DIR, PROCDUMPS_DIR

log = logging.getLogger("sandboxd.guests")

# The one plugin whose selection changes the argv beyond `-a`: it needs a
# directory (`--ipt-dir`) and a ring to trace. The name is DRAKVUF's, as the
# platform's catalogue spells it (`catalogue.PLUGINS`).
IPT_PLUGIN = "ipt"
UNIXSOCKETMON_PLUGIN = "unixsocketmon"
HIDSIM_PLUGIN = "hidsim"
PROCMON_PLUGIN = "procmon"
PROCDUMP2_PLUGIN = "procdump2"
MEMDUMP_PLUGIN = "memdump"
FILEEXTRACTOR_PLUGIN = "fileextractor"
APIMON_PLUGIN = "apimon"
RPCMON_PLUGIN = "rpcmon"
# The Linux counterpart of apimon, from the DRAKVUF fork (`drakvuf/` submodule,
# `src/plugins/libmon`). Like apimon it needs a hook list to do anything at
# all -- "without it the plugin does nothing", its README says -- but the
# option and the file format are its own: `--so-hooks-list`, keyed by shared
# object rather than by DLL.
LIBMON_PLUGIN = "libmon"
# `--procmon-envs-list`, read by `argv_trace` and by FalcoConfigSection,
# which must agree on which variables procmon printed.
PROCMON_ENVS_LIST = Path(__file__).parent.absolute() / "data" / "procmon-envs.txt"


class TargetOs(str, Enum):
    UBUNTU = "ubuntu"
    ANDROID = "android"
    WINDOWS = "windows"


class SampleKind(str, Enum):
    """Chosen from the sample's own BYTES, never from `detected_type`.

    `detected_type` is advisory and submitter-influenced; this decides whether
    a file is installed or executed. The Android trace script drew the same
    distinction and it is kept: a structural test, repeated where it is needed
    rather than carried between stages, because a marker file is state a sample
    could read.
    """

    ELF = "elf"
    APK = "apk"
    PE = "pe"
    UNSUPPORTED = "unsupported_type"


class Interaction(str, Enum):
    """Who drives the guest while the trace runs.

    **Not yet supplied by anything.** The submit form renders no such control
    and `submit.js` posts only `target_os`, `filename` and `size_bytes`. The
    field exists so the stage machine has one place to read it from when
    DRAFT-055 (`hidsim`) and DRAFT-056 (VNC) land, and `NONE` reproduces
    exactly what the scripts do today.
    """

    NONE = "none"           # today: the sample runs unattended
    AUTOMATIC = "automatic"  # DRAFT-055: hidsim synthesises mouse/keyboard
    MANUAL = "manual"        # DRAFT-056: an operator drives it over VNC


@dataclass(frozen=True)
class TraceOptions:
    """The trace budget and plugin set for one job.

    **Nothing supplies these per-job yet**, and the UI says so in red:
    `_plugins.html` reads "Nothing here takes effect yet ... The selection is
    not sent, not stored and not honoured." DRAFT-052 is what wires the picker
    to the job row.

    So `for_os()` below returns exactly what the shell scripts hard-code. That
    is the point: until a job carries its own, the port must produce the same
    argv the scripts do, which is #41's acceptance criterion rather than an
    aspiration.
    """

    plugins: tuple[str, ...]
    timeout: int
    fast_singlestep: bool = False    # -F
    disable_sysret: bool = False
    interaction: Interaction = Interaction.NONE
    # `-s`: "Hide Hypervisor bits and signature in CPUID" (`drakvuf --help`,
    # operator-confirmed 2026-09-19), by trapping every CPUID into DRAKVUF.
    # Off where the guest's own config hides the hypervisor instead
    # (`cpuid = 'host,hypervisor=0'`, docs/architecture/guest-identity.md):
    # from boot, for every CPUID, and Xen's leaves at 0x40000100 too, which
    # `-s` left visible.
    cpuid_stealth: bool = True
    # Seconds the trace may run past `timeout` waiting for the sample to
    # start: `timeout` then counts from the sample's start, not from
    # DRAKVUF's (`LAUNCH_SLACK`). 0: `-t` is the whole trace, as it always
    # was -- Ubuntu's and Android's evidenced runs.
    launch_slack: int = 0

    def drakvuf_flags(self) -> list[str]:
        flags: list[str] = []
        if self.fast_singlestep:
            flags.append("-F")
        if self.disable_sysret:
            flags.append("--disable-sysret")
        return flags


# Per guest, rather than shared, because the plugin matrix is per-guest
# (`drakvuf_plugin_os_support` in plugins.h) and a shared tuple would invite a
# Windows-only plugin into a Linux list. They began as the literals the per-OS
# trace scripts passed.
#
# **Still load-bearing after DRAFT-052.** A job now carries its own selection
# (`Lease.plugins`), but these remain what a job that selected nothing gets --
# a row queued before migration 0010, or a submitter who ticked no boxes. See
# `stages._trace_options`, which overlays the selection onto these rather than
# replacing them.
#
# **Every plugin the platform offers but `ipt` and `hidsim`, on every guest**
# (operator, 2026-10-23) -- the submit form pre-ticks the same set
# (`catalogue.Plugin.default`). `ipt` records every instruction and is
# selected per job; `hidsim` moves the desktop's mouse, and under it most of
# the trace is the desktop handling that input rather than the sample.
# procmon is what the process tree and every Falco exec rule rest on, and
# unixsocketmon what fills the Linux Network tab; neither costs measurable
# throughput (CURRENT-STATE, 2026-10-23).
_LINUX_PLUGINS = ("syscalls", "filetracer", "fileextractor", "memdump",
                  "procmon", "procdump2", "cpuidmon", "debugmon",
                  "ptracemon", "ebpfmon", "unixsocketmon")

# Ubuntu's set is the shared Linux one plus `libmon`, added 2026-09-26.
#
# **Android is excluded on evidence, not on suspicion** (operator, 2026-09-26),
# and stays so under "every plugin" (2026-10-23): libmon is for glibc Linux.
# The guest is BlissOS, so the linker is bionic. `readelf --dyn-syms` on its
# bootstrap linker (`system/bin/bootstrap/linker64`, inside `system_a.img`)
# returns 27 entries and **`_r_debug` is not one of them**:
#
#   - Not a layout problem. bionic implements the same SVR4 `r_debug` /
#     `link_map` shape `dl_rendezvous_abi.hpp` hardcodes.
#   - It is one symbol lookup. `dl_rendezvous.cpp:268` resolves `_r_debug` at
#     the LINKER's base, justifying it with a glibc version tag. bionic does
#     not export it, so `try_arm` cannot succeed: libmon retries
#     ARM_MAX_ATTEMPTS times and then emits `not_tracked` for every process.
#     Cost with no output, which is why it is not in the default set.
#   - **A newer BlissOS does not help.** bionic's export map
#     (`linker/linker.generic.map`) is an allowlist -- 25 `global:` names,
#     then `local: *;` -- and `_r_debug` is not on it in AOSP main either. No
#     Android version ships glibc, so there is no ROM to switch to.
#
# **The same output shows the way through.** `rtld_db_dlactivity` IS exported
# -- bionic's analogue of `_dl_debug_state`, which glibc hides and libmon's
# README records as unresolvable there. The two libcs export opposite halves
# of the rendezvous protocol, so a bionic port breakpoints that symbol rather
# than reaching `r_brk` through `_r_debug`. Walking `link_map` still wants the
# `DT_DEBUG` route `dl_rendezvous_abi.hpp` already names as v2.
#
# Revisit this row when libmon grows either path, not before.
#
# The sets are separate names rather than one shared tuple for the reason the
# `_WINDOWS_PLUGINS` comment below gives: sharing invites an edit to one set
# to become a silent edit to the other.
_UBUNTU_PLUGINS = _LINUX_PLUGINS + (LIBMON_PLUGIN,)

_ANDROID_PLUGINS = _LINUX_PLUGINS

# `apimon` added 2026-09-27, and it is what makes `hooks.txt` mean anything to
# capa. Without it the hook list is passed (memdump takes the same
# `--dll-hooks-list`) but only drives where memdump dumps: no `apimon.log` is
# written, so capa's dynamic pass reads `syscall.log` alone, and the 175
# file-scope rules get nothing because `Import` features come from apimon's
# `dll_loaded` event (`apimon.cpp:290`).
#
# **It is `heavy` in `catalogue.py` and this is the change that makes ~1,330
# hooks start firing for real.** Cost on a Windows trace is unmeasured; see the
# CURRENT-STATE row.
#
# The rest from 2026-10-23, as on Linux: every plugin offered but `ipt` and
# `hidsim`.
_WINDOWS_PLUGINS = ("syscalls", "filetracer", "fileextractor", "memdump",
                    "apimon", "procmon", "procdump2", "cpuidmon", "debugmon",
                    "regmon", "socketmon", "tlsmon", "rootkitmon")


# A plugin name as `-a` will accept it. Restrictive on purpose: this value
# arrives from the environment and goes straight into argv, and while the
# runner never uses a shell, a name with a space in it would silently become
# two arguments and `-a` would take the wrong one.
_PLUGIN_NAME = re.compile(r"\A[a-z][a-z0-9_]*\Z")


class PluginOverrideError(ValueError):
    """`SANDBOXD_PLUGINS` was set to something that cannot be a plugin set.

    Raised at startup rather than at trace time. An unknown name makes DRAKVUF
    exit, so without this every job would claim the host and fail identically
    — a misconfiguration reported once per sample instead of once.
    """


def parse_plugins_override(raw: str | None) -> tuple[str, ...] | None:
    """`SANDBOXD_PLUGINS=syscalls,memdump` -> `("syscalls", "memdump")`.

    **A measurement tool, not a configuration knob.** DRAKVUF issue #108 says
    the only way to size a plugin's cost is to run the same workload with and
    without it and compare; issue #517's advice for a slow guest is "disable
    the plugins you don't need". Both need the set changed without editing
    code, which is what this is for. DRAFT-052 is what records a real
    per-job selection, and it will supersede this.

    Unset or empty means "use the measured defaults", so the variable being
    absent is exactly today's behaviour.

    **Whatever this is set to applies to every job on the host, and nothing
    records that per job.** A trace missing `filetracer` output then looks
    identical to one where `filetracer` found nothing — the same silent
    absence of evidence that let the missing `memdump` directory go unnoticed
    (§F, 2026-08-27). The daemon logs the override loudly at startup for that
    reason, and it should be unset again once a measurement is finished.
    """
    if raw is None or not raw.strip():
        return None

    names = tuple(n.strip() for n in raw.split(",") if n.strip())
    if not names:
        raise PluginOverrideError(
            "SANDBOXD_PLUGINS is set but names no plugins. Unset it to use the "
            "defaults; an empty set would run DRAKVUF with no plugin at all."
        )
    for name in names:
        if not _PLUGIN_NAME.match(name):
            raise PluginOverrideError(
                f"SANDBOXD_PLUGINS contains {name!r}, which is not a plugin "
                f"name. Expected a comma-separated list such as "
                f"'syscalls,memdump'."
            )
    if "syscalls" not in names:
        # Not a hard error -- there are real reasons to trace without it -- but
        # it is far more often a typo, and the resulting trace is nearly empty
        # while still reporting success.
        log.warning(
            "SANDBOXD_PLUGINS does not include 'syscalls': traces will record "
            "almost nothing and will still complete normally"
        )
    return names


def default_trace_options(os_: TargetOs, kind: SampleKind) -> TraceOptions:
    """What the per-OS trace scripts did, per guest.

    `kind` matters only on Android, where the APK path gets `-t 150` rather
    than 120: the C watcher armed a 180s timer over the trace, so 150 leaves
    roughly 20s of headroom where 120 left 55s unused -- and a launch is
    heavier than an execve (zygote fork, ART init, an activity start, all at
    the trace's slowdown).
    """
    if os_ is TargetOs.UBUNTU:
        # `-F` added 2026-08-27 at the operator's request, after pinning Dom0
        # and the clones to disjoint pCPUs left the guest still crawling. The
        # measurement that decided it (runbook §F6e/§F7): with two traces
        # running, Dom0 sat at 196% of 600% -- four idle cores -- while each
        # clone got ~7% of its single vCPU. Nothing was CPU-starved; the guest
        # was paused ~93% of wall time waiting for Dom0 to service traps. That
        # is per-event cost, and no amount of scheduling fixes it.
        #
        # **`-F` costs no information at all.** It swaps the full singlestep
        # round trip after each hooked event for a second altp2m view: the same
        # events, carrying the same data, delivered more cheaply. Requires Xen
        # 4.14+; Dom0 runs 4.20.1, and Android has run it evidenced since
        # 2026-08-17.
        #
        # **Return values are kept again, from 2026-10-23.** `--disable-sysret`
        # stops hooking syscall returns: the trace still shows that a sample
        # called openat/connect/execve and with what arguments, but not
        # whether any of it succeeded, nor the fd that came back. It was
        # adopted 2026-08-29 for 2.06x (415 -> 856 syscalls/s,
        # baremetal-trial.md Part H) on one stated condition: that nothing
        # consumed return values.
        #
        # Two things changed. The Falco rules (`postprocessing/falco`) consume
        # them -- `fd.num >= 0`, `evt.res`, the fd table behind every
        # `fd.name` -- and without them most file rules can only report
        # "undetermined". And the price fell: on the parallel-events build,
        # this plugin set ran 557k-603k syscalls and 49-55 workload loops a
        # minute with returns, against 720k-776k and 67-73 without (3 runs
        # each, 2026-10-23), about a quarter rather than half.
        #
        # The returns were also all 0x0 until drakvuf 44b6a19 -- the Linux
        # dispatchers return void and the result is in pt_regs->ax -- so a
        # trace from an older pin has sysret records with no information in
        # them, whichever way this flag was set.
        #
        # DRAFT-052's syscall filter is still the better lever: it removes
        # syscall ENTRIES too while keeping returns for the calls analysed.
        # No `-s`: `make ubuntu_analysis_vm` and `setup_hooks_ubuntu` write the
        # guest config with the hypervisor bit cleared (operator, 2026-11-01).
        # A guest saved before that shows the bit until it is re-created.
        return TraceOptions(plugins=_UBUNTU_PLUGINS, timeout=120,
                            fast_singlestep=True, disable_sysret=False,
                            cpuid_stealth=False)

    if os_ is TargetOs.ANDROID:
        return TraceOptions(
            plugins=_ANDROID_PLUGINS,
            timeout=150 if kind is SampleKind.APK else 120,
            fast_singlestep=True,
            disable_sysret=True,
        )

    # **CANDIDATE. Every value below is a starting hypothesis, not a
    # measurement.** Until 2026-09-01 this branch did not exist and Windows
    # raised instead, on the grounds that defaulting to the Linux set would be
    # inventing evidence. What changed is that a guest now exists to try them
    # on -- not that anything has been measured on it.
    #
    # So the refusal moved rather than disappeared: `catalogue.py` still
    # declines to claim a Windows analysis works, and the checklist entry stays
    # Candidate until a run fills it in. Read these as the values to test
    # first, and treat a Windows trace that produces nothing as a question
    # about this tuple before anything else.
    #
    # Three of them are load-bearing guesses, in decreasing order of how likely
    # they are to be wrong:
    #
    #   `syscalls`        needs the kernel symbol table from `profiles/
    #                     windows.json`. On Linux the same plugin resolves
    #                     against a kernel built from source; here it depends
    #                     on whatever the symbol JSON actually covers, and a
    #                     partial table degrades to silence, not to an error.
    #
    #   `disable_sysret`  adopted on Ubuntu for a measured 2.06x, on the
    #                     condition that nothing in this repository parses
    #                     return values. That condition still holds, but the
    #                     COST was measured on Linux syscall shapes. Windows
    #                     may pay differently.
    #
    #   `timeout=120`     copied from Ubuntu with no Windows run behind it.
    #                     A Windows guest boots and settles slower than the
    #                     Ubuntu clone, so this is the value most likely to
    #                     cut a trace short.
    #
    # `_WINDOWS_PLUGINS` is deliberately its own name: sharing a tuple with
    # the Linux set would make an edit to one silently an edit to the other,
    # and their Windows-only and Linux-only plugins would cross.
    # `test_guests.py` pins that this branch reads its own name.
    if os_ is TargetOs.WINDOWS:
        # No `-s`, as for Ubuntu: `make windows_analysis_vm` and
        # `setup_hooks_windows` clear the hypervisor bit in the guest config.
        return TraceOptions(
            plugins=_WINDOWS_PLUGINS, timeout=120,
            fast_singlestep=True,
            disable_sysret=True,
            cpuid_stealth=False,
            launch_slack=LAUNCH_SLACK,
        )

    # Not dead code: it is what a fourth `TargetOs` member gets on the day one
    # is added, instead of silently inheriting whichever branch fell through.
    raise NotImplementedError(
        f"no analysis package for {os_}: there is no measured plugin set or "
        f"timeout to default to, and guessing one would be inventing evidence."
    )


# **Seconds the sample waits, inside the guest, before its own first
# instruction** -- the one wait that is not in `timing.py`, because the guest
# spends it rather than sandboxd (the inventory there points here).
#
# It covers DRAKVUF's plugin arming, which happens AFTER the injection.
# `drakvuf/src/main.cpp` runs `inject_cmd()`, then `start_plugins()`, then
# `loop()`, and `inject_cmd` returns once the injected `execve` has returned in
# the child (`libinjector/linux/methods/linux_execve.c`, STEP4) -- so the sample
# is already running, unhooked, while the plugins are still going in. Nothing in
# that window is recorded and nothing anywhere says so: the trace completes
# normally and its events simply begin partway through the sample's life.
#
# That window is the most informative part of a trace -- unpacking,
# anti-analysis probes and the first connect() all happen in a sample's first
# moments. `libmon`'s README states the same ordering as the reason it has to
# adopt already-running processes at startup, and its limitations put the cost
# plainly: "a process that does its work and exits inside that window is
# missed".
#
# **UNMEASURED on this host (2026-10-02).** 10s is chosen for the asymmetry, not
# from a measurement: too short silently reinstates the gap this exists to
# close, too long costs a few seconds of late-trace runtime. Arming cost is a
# property of Dom0 and of the plugin set rather than of the guest, so it is one
# number and not a per-OS row -- only the command that spends it is per-OS.
#
# **Lower it from a trace, not from an argument.** The sample's own `execve` is
# now an event in `trace.log` (`do_execveat_common`, `FileName` = the staged
# path), which it could not be before: the exec used to happen before the
# syscalls plugin existed. The span from the first event of the run to that one
# IS the arming cost, measured on the real plugin set.
#
# `drakvuf -t` is deliberately NOT raised to compensate. The trace window still
# opens when `loop()` does, so a sample is observed from its first instruction
# for `timeout` minus however much of the delay outlasted arming. That trades a
# few seconds at the end of the window for the whole beginning of it, which is
# the trade this exists to make; raising `-t` instead would also move the phase
# budget and the Android APK path's 150s, neither of which this change has
# evidence to touch. (Windows no longer makes that trade: its clock starts
# with the sample -- `LAUNCH_SLACK` below, 2026-11-12. Ubuntu and Android do.)
LAUNCH_DELAY = 5

# How long past its `-t` a trace may wait for the sample to start, where the
# analysis clock runs from the sample's start rather than DRAKVUF's
# (`TraceOptions.launch_slack`, `stages._await_trace`). The launch is not the
# five seconds its name says: arming ~1,300 usermode hooks slows the guest so
# much that on Windows the injected shell took 14 to 45 s to start the wait and
# the wait itself 17 to 22 s, and the samples of 2026-11-12 started 37, 45 and
# 63 s into a 120 s window. 90 covers the slowest of those with room; a sample
# that has not started by then is traced for what is left of `-t`, as before.
LAUNCH_SLACK = 90

# The wait's own arguments: how the clock tells the launch's PING.EXE from what
# a launch command starts after it (`sample_start_marker`).
_WINDOWS_WAIT = f"-n {LAUNCH_DELAY} 127.0.0.1"
_UBUNTU_WAIT = f"/usr/bin/sleep {LAUNCH_DELAY}"


@dataclass(frozen=True)
class _StartRecord:
    """The record of a guest that says a program started."""

    plugin: str
    method: str
    image: str                          # the field with the program's file
    wait: str                           # in the command lines of the launch's own wait
    spelled: Callable[[str], str]       # one spelling for a path, however it is written


# The record that says the sample started, per OS (`starts_sample`). The
# analysis clock starts with it where the launch has a slack
# (`sample_start_marker`); without one the clock is DRAKVUF's own, and the
# record is looked for once the trace is over (`sample_start_record`).
_SAMPLE_START = {
    # A command line is escaped once more than JSON does, and an image path may
    # have a device for its drive
    TargetOs.WINDOWS: _StartRecord(
        "procmon", "NtCreateUserProcess", "ImagePathName", _WINDOWS_WAIT,
        lambda text: re.sub(r"\b[a-z]:(?=\\)", "", re.sub(r"\\+", r"\\", text).casefold())),
    TargetOs.UBUNTU: _StartRecord(
        "procmon", "do_execveat_common", "FileName", _UBUNTU_WAIT, str),
}
# A .bat or .cmd is no program of its own: the cmd.exe of the launch reads it
# and runs it in itself, and no creation ever names it. It starts where cmd.exe
# opens it (Dom0 2026-12-29).
_CMD_SCRIPT_START = replace(_SAMPLE_START[TargetOs.WINDOWS], plugin="filetracer", method="NtCreateFile", image="FileName")


class DropLocation(str, Enum):
    """Where a submitter may ask for the sample to be dropped (2026-11-01).

    A KEY, never a path. The platform stores and sends one of these names, and
    each guest's row in `PATHS` turns it into a directory -- so nothing a
    submitter types becomes a guest path, there is no traversal to refuse, and
    a location a guest does not have cannot be asked for. The platform's copy
    of the table is `sandbox_platform/launch.py`; `test_guests.py` pins that
    the two agree, key for key and path for path.
    """

    DESKTOP = "desktop"
    DOWNLOADS = "downloads"
    HOME = "home"
    TEMP = "temp"
    APPDATA = "appdata"
    PROGRAMDATA = "programdata"


class RunAs(str, Enum):
    """Whose rights the sample starts with, when the job says (2026-12-26).

    `ADMIN` is root on Linux, and on Windows the desktop's user as "Run as
    administrator" makes them: not SYSTEM. The platform's copy of what each
    guest offers is `launch.RUN_AS`; `test_guests.py` pins that they agree.
    """

    USER = "user"
    ADMIN = "admin"


@dataclass(frozen=True)
class GuestPaths:
    """Where a sample lands inside the guest, per OS.

    Carried from the per-OS env files. `/data/local/tmp` is not arbitrary: it pre-exists
    in the saved Android image and permits execution, where
    `/storage/self/primary/Download` is a noexec mount on which `chmod` is
    silently a no-op.

    `staging_dir` is where a job that names no location is dropped -- what
    every job did before locations could be chosen, so a job queued before
    then, or an API client that never sends one, runs exactly as it did.
    `locations` is every directory a job may choose instead, and holds
    `staging_dir` too. **Every location but each guest's `staging_dir` is
    Candidate** (2026-11-01): none has been written to by `writefile` on Dom0,
    and `writefile` does not create a missing directory.

    `delay` is a guest command that waits `LAUNCH_DELAY` seconds and prints
    nothing, rendered here rather than templated so the row shows exactly what
    the guest runs. `None` means this guest launches its sample immediately.

    `splits_arguments` says what a job's command line becomes. True: it is
    split into words like a POSIX shell would split it -- by `shlex`, on Dom0,
    never by a shell -- and each word reaches the sample as its own `argv`
    element. False: the guest has no `argv` to fill, only one command line the
    program parses itself, so the text is passed as typed.

    `mkdir` makes a job's subfolder, with the path as its own argv element.
    `None` means the guest has no such program and the shell's builtin is used
    instead -- see `argv_make_drop_dir` for what that costs.

    `sep` joins a subfolder and the sample's name onto a location.
    `reserved_names` matches folder names the guest cannot create.

    `scratch_dir` is where a ZIP job's archive lands before the guest's own
    `tar` unpacks it into the drop folder, `rm` what removes it there. `None`
    is the shell's builtin, as for `mkdir`.

    `shell_stays` says whether the shell of a delayed launch goes on as a
    process of its own, with the sample beneath it. True only where there is
    no exec: elsewhere the injected process BECOMES the sample, and everything
    it is or starts later is the sample's (cape_plugin/launch.py).

    `run_as` is what a job may choose there, the guest's default first: what
    the injection anchor is, and so what every job got before there was a
    choice. How the other one is reached differs, and neither needs an anchor
    of its own (stages.Config.injection_pids has what was measured):

    * `become_user`, where the anchor is root: the argv that turns root into
      the desktop's user and then becomes the program after it.
    * `elevate`, where it is not: the verb `ShellExecuteEx` starts the launch
      with.

    `prepare` is what each of them needs done with full rights first. It goes
    before the network step's own text, so it ends in `& `, and so that none of
    it is done by the launch, where it would read as the sample's. On Linux `$1`
    is the sample. `session` is the shell text with which the launch takes up the
    environment that left.
    """

    staging_dir: str
    shell: str
    locations: dict[DropLocation, str] = field(default_factory=dict)
    nameserver: str = "1.1.1.1"
    delay: str | None = None
    splits_arguments: bool = True
    mkdir: str | None = None
    sep: str = "/"
    reserved_names: re.Pattern | None = None
    shell_stays: bool = False
    scratch_dir: str = "/tmp"
    tar: str = "/usr/bin/tar"
    rm: str | None = "/usr/bin/rm"
    run_as: tuple[RunAs, ...] = (RunAs.ADMIN,)
    become_user: tuple[str, ...] = ()
    elevate: str | None = None
    prepare: dict[RunAs, str] = field(default_factory=dict)
    session: dict[RunAs, str] = field(default_factory=dict)


# Names Windows maps to devices in every directory, with any extension:
# `mkdir "...\CON"` fails, and a sample cannot be written beneath one.
_WINDOWS_DEVICE = re.compile(r"\A(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\..*)?\Z",
                             re.IGNORECASE)

_UBUNTU_HOME = f"/home/{config.ANALYSIS_USERNAME}"
_WINDOWS_HOME = f"C:\\Users\\{config.ANALYSIS_USERNAME}"

# util-linux's, an essential package. It execs, so the injected PID stays the
# sample's.
_SETPRIV = ("/usr/bin/setpriv", "--reuid", config.ANALYSIS_USERNAME, "--regid", config.ANALYSIS_USERNAME,
            "--init-groups", "--reset-env")
# Between `prepare` and `session` on Ubuntu: a pipe, which is gone as soon as it
# is read, so before the sample starts.
_SESSION_PIPE = "/run/session-environment"
# What root needs to open a window on the user's desktop, and no more: its HOME,
# PATH and name stay root's. `sudo` in a terminal leaves a program much the same.
_DISPLAY = "DISPLAY|WAYLAND_DISPLAY|XAUTHORITY|XDG_RUNTIME_DIR"


def _leave_session(only: str = "") -> str:
    """Ubuntu's `prepare`: what the user's own systemd hands to a program of the
    desktop (the display, the session bus, the locale), into the pipe.

    The injected process has none of it, being PID 1's child: a sample with a
    window ended with "cannot open display", one that looks for the clipboard or
    the keyring found no desktop (Dom0 2026-12-26). Asked of systemd and not
    written here, because the name of the XAUTHORITY file is another in each
    saved state. The launch waits on the pipe, so the asking has a limit: a
    manager that does not answer costs the sample the variables, not the run.
    `only` is a pattern of names.
    """
    ask = (f"/usr/bin/timeout 5 {' '.join(_SETPRIV)} /usr/bin/env "
           f"XDG_RUNTIME_DIR=/run/user/$(/usr/bin/id -u {config.ANALYSIS_USERNAME}) "
           f"/usr/bin/systemctl --user show-environment")
    if only:
        ask += f" | /usr/bin/grep -E '^({only})='"
    return (f"/usr/bin/mkfifo -m 644 {_SESSION_PIPE}; {{ e=$({ask}); "
            f"printf '%s\\n' \"$e\" >{_SESSION_PIPE}; /usr/bin/rm -f {_SESSION_PIPE}; }} & ")


# systemctl writes it as shell text
_TAKE_SESSION = f"[ -p {_SESSION_PIPE} ] && {{ set -a; . {_SESSION_PIPE}; set +a; }}; "

PATHS = {
    # `/tmp` is not noexec on the golden image's root filesystem, and the
    # injection anchor is PID 1, so `writefile` writes as root wherever it is
    # pointed (CURRENT-STATE §1.4).
    TargetOs.UBUNTU: GuestPaths(staging_dir=f"{_UBUNTU_HOME}/Desktop",
                                shell="/usr/bin/sh",
                                locations={
                                    DropLocation.DESKTOP: f"{_UBUNTU_HOME}/Desktop",
                                    DropLocation.DOWNLOADS: f"{_UBUNTU_HOME}/Downloads",
                                    DropLocation.HOME: _UBUNTU_HOME,
                                    DropLocation.TEMP: "/tmp",
                                },
                                delay=_UBUNTU_WAIT,
                                mkdir="/usr/bin/mkdir",
                                run_as=(RunAs.ADMIN, RunAs.USER),
                                become_user=_SETPRIV,
                                prepare={
                                    RunAs.ADMIN: _leave_session(_DISPLAY),
                                    # `writefile` made the file root's, and in a sticky
                                    # /tmp the sample could not even delete itself
                                    RunAs.USER: (f"/usr/bin/chown {config.ANALYSIS_USERNAME}:{config.ANALYSIS_USERNAME} "
                                                 f'-- "$1"; {_leave_session()}'),
                                },
                                # PID 1's umask is 0, Ubuntu's users have 002
                                session={RunAs.ADMIN: _TAKE_SESSION, RunAs.USER: f"umask 002; {_TAKE_SESSION}"}),
    # /system/bin/sh, not /usr/bin/sh: the Ubuntu path does not exist here. No
    # sudo and no `su -c` either -- the guest is already root and ships
    # neither. All three measured by DRAFT-013.
    #
    # `sleep` is toybox, in the same directory as the shell.
    #
    # **One location, deliberately.** The obvious second one,
    # `/storage/self/primary/Download`, is the noexec mount the class docstring
    # describes: a native sample dropped there could not run, and the job would
    # complete as a sample that did nothing.
    TargetOs.ANDROID: GuestPaths(staging_dir="/data/local/tmp",
                                 shell="/system/bin/sh",
                                 locations={DropLocation.TEMP: "/data/local/tmp"},
                                 delay=f"/system/bin/sleep {LAUNCH_DELAY}",
                                 mkdir="/system/bin/mkdir",
                                 # Candidate: no ZIP job has run on this guest
                                 scratch_dir="/data/local/tmp",
                                 tar="/system/bin/tar", rm="/system/bin/rm"),

    # **`ping`, because `timeout` cannot be used here.** `timeout /t` reads the
    # console to watch for a keypress and aborts with "ERROR: Input redirection
    # is not supported" whenever it does not own one -- which is the normal case
    # for a command cmd.exe runs under `/c` from an injected `ShellExecuteEx`.
    # `ping` to loopback is the idiom that works without a console, and it is
    # the operator's call (2026-10-02).
    #
    # **`-n` is a COUNT, not a duration**, which is why this row is spelled out
    # rather than templated from `LAUNCH_DELAY`: the first echo goes out
    # immediately and the gap between consecutive ones is a second, so five
    # pings wait about four. Windows therefore gets a second less than the
    # Linux guests, deliberately (operator, 2026-10-02) -- five pings is the
    # idiom, and a `+1` to make the two exactly equal would be arithmetic
    # nobody reading `ping -n 6` would expect. If arming turns out to need the
    # whole `LAUNCH_DELAY`, raise the constant rather than patching this row.
    #
    # Absolute path for the same reason as the Linux rows: the injected process
    # inherits the ANCHOR's environment, and a `ping` found on PATH is a `ping`
    # that can be "not found" in a guest whose anchor has a thin one.
    #
    # Every location is one a standard user may create files in, so the
    # choice moves where the sample runs from, not what it is allowed to do.
    #
    # `splits_arguments=False`: Windows has no argv. A process gets one command
    # line and splits it itself (`CommandLineToArgvW`, or its own parser), so
    # splitting it on Dom0 would only guess at what the sample does.
    TargetOs.WINDOWS: GuestPaths(
        staging_dir=f"{_WINDOWS_HOME}\\Desktop",
        shell="C:\\Windows\\System32\\cmd.exe",
        locations={
            DropLocation.DESKTOP: f"{_WINDOWS_HOME}\\Desktop",
            DropLocation.DOWNLOADS: f"{_WINDOWS_HOME}\\Downloads",
            DropLocation.HOME: _WINDOWS_HOME,
            DropLocation.TEMP: f"{_WINDOWS_HOME}\\AppData\\Local\\Temp",
            DropLocation.APPDATA: f"{_WINDOWS_HOME}\\AppData\\Roaming",
            DropLocation.PROGRAMDATA: "C:\\ProgramData",
        },
        delay=f"C:\\Windows\\System32\\PING.EXE {_WINDOWS_WAIT} >nul",
        splits_arguments=False,
        sep="\\",
        reserved_names=_WINDOWS_DEVICE,
        shell_stays=True,
        scratch_dir=f"{_WINDOWS_HOME}\\AppData\\Local\\Temp",
        # bsdtar, in Windows since 10 1803
        tar="C:\\Windows\\System32\\tar.exe", rm=None,
        run_as=(RunAs.USER, RunAs.ADMIN),
        elevate="runas",
        # The consent prompt, which nobody is there to answer. AppInfo reads the
        # value at each elevation. It stays 0 in that clone: putting back the
        # 5 of a fresh Windows would need a command after the launch, in the
        # trace and in the sample's parent.
        prepare={RunAs.ADMIN: "C:\\Windows\\System32\\reg.exe add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
                              "\\Policies\\System /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 0 /f >nul & "}),
}


# A job's command line, in UTF-8 bytes. The platform refuses longer at
# submission (`launch.MAX_ARGUMENT_BYTES`, pinned equal by `test_guests.py`).
# Far under every limit on the way -- cmd.exe's 8191 characters, Linux's 128
# KiB per argv string -- and the Linux words go onto the injected thread's
# stack (`linux_syscalls.c`), which is the one place a long one could matter.
MAX_ARGUMENT_BYTES = 1024

# What stands for the sample's path in a launch command.
SAMPLE_TOKEN = "{sample}"

# Characters of a filled-in Windows launch: cmd.exe takes 8191.
MAX_CMD_LINE = 8000

# A job's subfolder under its drop location. Bounded so the joined path stays
# well inside Windows' 260-character MAX_PATH with any location and a long
# filename, which `writefile` would otherwise fail on with a bare error.
MAX_SUBDIR_BYTES = 128
MAX_SUBDIR_DEPTH = 8

# **An allowlist, and ASCII, on purpose.** On Windows the folder is made by
# `cmd.exe /c mkdir "<dir>"` -- cmd has no argv, so the path IS shell text there
# (`argv_make_drop_dir`) -- and it is part of the staged path the delayed launch
# quotes. None of these is special to cmd inside double quotes, and none to any
# shell anywhere, so reviewing this needs no knowledge of cmd's parser. Unlike
# the sample's own name, a folder is the submitter's choice rather than part of
# the evidence (DRAFT-030), so refusing one costs no analysis.
_SUBDIR_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                          "abcdefghijklmnopqrstuvwxyz"
                          "0123456789 ._-()+")


def split_subdir(os_: TargetOs, raw: str | None) -> tuple[str, ...]:
    """`"tools\\x64"` or `"tools/x64"` -> `("tools", "x64")`. Raises ValueError.

    Either separator is accepted, so a submitter can type the folder the way
    the guest spells paths; the platform stores it `/`-joined. A trailing
    separator is forgiven, a leading one is not -- it reads as an absolute path
    and would not be one.

    `sandbox_platform/launch.py` has the same rule; `test_guests.py` runs one
    table of cases through both, because two copies of a path rule that
    disagree is what CLAUDE.md's three filename checks warn about.
    """
    text = (raw or "").strip()
    if not text:
        return ()
    if len(text.encode()) > MAX_SUBDIR_BYTES:
        raise ValueError(f"subfolder exceeds {MAX_SUBDIR_BYTES} bytes")
    parts = re.split(r"[\\/]", text.rstrip("\\/"))
    if len(parts) > MAX_SUBDIR_DEPTH:
        raise ValueError(f"subfolder is more than {MAX_SUBDIR_DEPTH} levels deep")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError(f"subfolder {text!r} is not a plain relative path")
        bad = sorted(set(part) - _SUBDIR_CHARS)
        if bad:
            raise ValueError(
                f"subfolder name {part!r} contains {''.join(bad)!r}; use letters, "
                f"digits, spaces and . _ - ( ) +")
        # Windows drops a trailing dot or space when it makes the folder, so the
        # path it made would not be the one written to. Refused on every guest
        # so there is one rule.
        if part != part.strip() or part.endswith("."):
            raise ValueError(
                f"subfolder name {part!r} starts or ends with a space, or ends "
                f"with a dot")
        reserved = PATHS[os_].reserved_names
        if reserved is not None and reserved.match(part):
            raise ValueError(
                f"subfolder name {part!r} is reserved on {os_.value}")
    return tuple(parts)


@dataclass(frozen=True)
class Launch:
    """Where the job asked for its sample to be dropped, and what to pass it.

    `drop_dir` is the whole guest directory, subfolder included. `subdir` is
    kept as well because a non-empty one is a folder that does not exist yet:
    preconfig makes it before writing the sample (`argv_make_drop_dir`).

    `command` is a shell line that replaces the normal start of the sample
    (2026-12-26). `file` is the sample's path under `drop_dir` when it is not
    the submitted filename: the file chosen out of a ZIP. `run_as` None is the
    guest's default.
    """

    drop_dir: str
    subdir: tuple[str, ...] = ()
    arguments: str = ""
    command: str = ""
    file: tuple[str, ...] = ()
    run_as: RunAs | None = None


def fill_sample(os_: TargetOs, command: str, path: str) -> str:
    """`command` with the sample's path for each `{sample}`, as one word
    whatever quotes the submitter put round it.

    **On Linux the path never becomes shell text** (CLAUDE.md): `{sample}`
    becomes `"${1}"`, and the path is `$1` of the shell that runs the line. cmd.exe
    has no such thing, so there the path is text between double quotes, and
    `resolve_launch` refuses one that quotes do not hold.
    """
    windows = os_ is TargetOs.WINDOWS
    inside = {"": f'"{path}"', '"': path} if windows else {
        "": '"${1}"', '"': "${1}", "'": "'\"${1}\"'"}
    escape = "^" if windows else "\\"
    out, quote, at = [], "", 0
    while at < len(command):
        if command.startswith(SAMPLE_TOKEN, at):
            out.append(inside[quote])
            at += len(SAMPLE_TOKEN)
            continue
        c = command[at]
        if c == escape and quote != ('"' if windows else "'"):
            out.append(command[at:at + 2])      # what follows opens no quote
            at += 2
            continue
        if c == quote:
            quote = ""
        elif not quote and (c == '"' or c == "'" and not windows):
            quote = c
        out.append(c)
        at += 1
    return "".join(out)


def resolve_launch(os_: TargetOs, location: str | None, subdir: str | None,
                   arguments: str | None, command: str | None = None,
                   file: tuple[str, ...] = (), run_as: str | None = None) -> Launch:
    """The job's drop location and command line, checked. Raises ValueError.

    Called before a clone exists, so a value no guest can honour costs no VM.
    The platform refuses all of these at submission; this is the second check,
    for a job queued by a platform that disagrees with this one.

    No control character in the command line, the platform's rule for
    filenames and for the same reasons: a newline ends a cmd.exe command early,
    and forges a log line anywhere the command line is printed.
    """
    paths = PATHS[os_]
    if location is None:
        base = paths.staging_dir
    else:
        try:
            base = paths.locations[DropLocation(location)]
        except (ValueError, KeyError):
            raise ValueError(
                f"drop location {location!r} is not offered on {os_.value}; "
                f"it offers {sorted(k.value for k in paths.locations)}"
            ) from None

    parts = split_subdir(os_, subdir)
    drop_dir = paths.sep.join((base, *parts))

    if run_as is not None:
        try:
            run_as = paths.run_as[paths.run_as.index(run_as)]
        except ValueError:
            raise ValueError(f"running the sample as {run_as!r} is not offered on {os_.value}; "
                             f"it offers {[r.value for r in paths.run_as]}") from None

    raw = (arguments or "").strip()
    if len(raw.encode()) > MAX_ARGUMENT_BYTES:
        raise ValueError(f"command line exceeds {MAX_ARGUMENT_BYTES} bytes")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"command line contains a control character: {raw!r}")
    if raw and paths.splits_arguments:
        # Parsed now so a quote left open fails here, before the clone, and
        # not at trace time with the guest already prepared.
        shlex.split(raw)

    line = (command or "").strip()
    if line:
        if raw:
            raise ValueError("a launch command replaces the command line: give one of the two")
        if len(line.encode()) > MAX_ARGUMENT_BYTES:
            raise ValueError(f"launch command exceeds {MAX_ARGUMENT_BYTES} bytes")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in line):
            raise ValueError(f"launch command contains a control character: {line!r}")
        if os_ is TargetOs.WINDOWS and SAMPLE_TOKEN in line:
            path = paths.sep.join((drop_dir, *file))
            if bad := sorted(_CMD_UNSAFE & set(path)):
                raise ValueError(
                    f"{SAMPLE_TOKEN} cannot stand for {path!r} in a launch command: cmd.exe "
                    f"would read its {''.join(bad)!r}. Rename the file, or write its name in "
                    f"the command yourself")
            # As administrator the folder is in the line once more (`_windows_launch`, `cd`)
            if len(fill_sample(os_, line, path)) + (len(path) if run_as is RunAs.ADMIN else 0) > MAX_CMD_LINE:
                raise ValueError(f"launch command exceeds {MAX_CMD_LINE} characters with the path filled in")
    if paths.elevate and run_as is RunAs.ADMIN and file:
        # What cmd.exe is given to read: for a command the folder it starts in,
        # else all of it, unless the file can do without cmd.exe
        text = (paths.sep.join((drop_dir, *file[:-1])) if line
                else "" if file[-1].lower().endswith(_ELEVATES_ITSELF) else paths.sep.join((drop_dir, *file)) + raw)
        if bad := sorted(_CMD_UNSAFE & set(text)):
            raise ValueError(
                f"{file[-1]!r} cannot be started as administrator: its path or its command line has "
                f"{''.join(bad)!r}, which cmd.exe would read, and Windows elevates only a program "
                f"directly. Rename it, or change the command line")
    return Launch(drop_dir=drop_dir, subdir=parts, arguments=raw, command=line, file=file, run_as=run_as)


# **What makes a staged filename stop being one argument to `cmd.exe /c`.**
#
# The Linux launch hands the untrusted name to the guest as a separate `execve`
# element (`sh -c '<script>' sh "$1"`), which is what CLAUDE.md requires and
# what `sample_name_admissible()` leans on when it admits `"`, `$`, a backtick
# and `;`. **cmd.exe has no equivalent**: `/c` takes one string it re-parses,
# and `%1` in a batch file is substituted before parsing rather than after. So
# the Windows delay is the one place in this module where a sample-chosen name
# does reach a guest shell as text, and it is admitted only after this check.
#
# A name that fails it keeps the direct `ShellExecuteEx` the trace used before
# this change -- so it loses its launch delay, not its analysis, and never its
# byte-exact name (C5, DRAFT-030).
#
# Inside a double-quoted argument cmd stops processing `& < > | ^`, and `!`
# needs delayed expansion, which is off by default -- so `"` and `%` are the
# two that actually escape the quoting. The rest are rejected anyway: reviewing
# this should not require knowing that.
_CMD_UNSAFE = frozenset('"%&<>|^!')

# What `ShellExecuteEx` starts elevated by itself, for a launch that cannot go
# through cmd.exe: the types with a `runas` verb, and a script given to
# powershell.exe. A document or a .js has none, and the call fails
# (Dom0 2026-12-26).
_ELEVATES_ITSELF = (".exe", ".com", ".bat", ".cmd", ".ps1")

# Windows PowerShell 5.1, which every Windows 10 and 11 ships at this path.
# Absolute for the reason the `PATHS` rows give: the injected process inherits
# the ANCHOR's environment, and a bare `powershell.exe` resolved through PATH
# can be "not found" in a guest whose anchor has a thin one.
_POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"

# The shell itself, asked to open a file: `explorer.exe "<file>"` hands the
# path to the running shell and leaves, and the shell starts it as a double
# click would. Absolute for the reason above. What cmd.exe runs in itself,
# which the hand-off would give a second cmd.exe for no gain.
_EXPLORER = "C:\\Windows\\explorer.exe"
_CMD_SCRIPTS = (".bat", ".cmd")


# The symbol profiles DRAKVUF takes beside the kernel one (`-r`): option ->
# file in the directory `Job.profile` is in, so the paths are absolute like
# every other one in the argv and the checkout can live anywhere. Every name
# is in `long_opts` of both upstream main.cpp and the deployed fork
# (lfreijo/drakvuf@memdump), checked 2026-09-19; the files themselves are
# untracked, `windows_symbols.md` evidences two of them, and
# `scripts/windows-symbol-profiles.py` produces the set from the golden image.
#
# Passed unconditionally: DRAKVUF stores a path and the plugin that wants it
# opens it, so an unselected plugin's profile costs nothing. `--json-wow` is
# the exception -- it is the core's, loaded in drakvuf_init, and a file that
# fails to load there is a NULL and a debug line, not an error.
#
# `--json-ole32` and `--json-ndis` are absent on purpose: neither DLL's
# symbols could be produced (2026-09-19).
#
# Linux plugins take only the kernel profile.
SYMBOL_PROFILES: dict[TargetOs, tuple[tuple[str, str], ...]] = {
    TargetOs.UBUNTU: (),
    TargetOs.ANDROID: (),
    TargetOs.WINDOWS: (
        ("--json-wow", "wow.json"),
        ("--json-tcpip", "tcpip.json"),
        ("--json-win32k", "win32k.json"),
        ("--json-sspicli", "sspicli.json"),
        ("--json-kernel32", "kernel32.json"),
        ("--json-kernelbase", "kernelbase.json"),
        ("--json-wow-kernel32", "kernel32wow.json"),
        ("--json-ntdll", "ntdll.json"),
        ("--json-iphlpapi", "iphlpapi.json"),
        ("--json-ole32", "ole32.json"),
        # memdump's one .NET hook, AssemblyNative::LoadImage (an assembly
        # loaded from memory is dumped). The 32-bit runtimes' profiles and
        # the 64-bit one's, each under the option DRAKVUF reads it from:
        # scripts/windows-symbol-profiles.py has what was wrong before.
        ("--json-clr", "clr32.json"),
        ("--json-clr-64", "clr.json"),
        ("--json-mscorwks", "mscorwks32.json"),
        ("--json-hal", "hal.json"),
        ("--json-fwpkclnt", "fwpkclnt.json"),
        ("--json-fltmgr", "fltmgr.json"),
        ("--json-ci", "ci.json"),
        ("--json-netio", "netio.json"),
        ("--json-ndis", "ndis.json"),
        ("--json-services", "services.json"),
    ),
}


# --- what a sample is, from its bytes ---------------------------------------

#: Members a ZIP may list before nobody looks further. An APK has 65,535 at
#: most: its end record counts them in 16 bits.
MAX_ZIP_MEMBERS = 1_000_000


def zip_directory(fh) -> tuple[int, int]:
    """(offset, bytes) of the central directory of an open ZIP, where zipfile
    finds it: right before its end record, or before the ZIP64 one. Not asked
    of zipfile, whose private answer for a ZIP64 changed within Python 3.12.
    BadZipFile for a file with none."""
    length = fh.seek(0, 2)
    start = max(0, length - 22 - 0xFFFF)        # the record, and the longest comment
    fh.seek(start)
    tail = fh.read()
    at = len(tail) - 22
    if at < 0 or tail[at:at + 4] != b"PK\5\6" or tail[-2:] != b"\0\0":
        at = tail.rfind(b"PK\5\6")
    if at < 0 or at + 22 > len(tail):
        raise zipfile.BadZipFile("no end of central directory record")
    size, = struct.unpack_from("<L", tail, at + 12)
    stop = start + at
    if stop >= 76:
        fh.seek(stop - 76)                      # the ZIP64 record and its locator
        records = fh.read(76)
        if records[:4] == b"PK\6\6" and records[56:60] == b"PK\6\7":
            size, = struct.unpack_from("<Q", records, 40)
            stop -= 76
    if size > stop:
        raise zipfile.BadZipFile("the central directory starts before the file")
    return stop - size, size


def zip_names(path: Path) -> Iterator[bytes]:
    """The names a ZIP's central directory lists, one held at a time.

    `ZipFile` reads the directory whole and keeps an object per member: 8.7
    bytes of memory for each byte of it (measured 2026-12-24), and a sample of
    a gigabyte can be nothing but directory. BadZipFile as zipfile raises it;
    ValueError past MAX_ZIP_MEMBERS, because what such a file is was then not
    found out."""
    with open(path, "rb") as fh:
        at, left = zip_directory(fh)
        fh.seek(at)
        for _ in range(MAX_ZIP_MEMBERS):
            if left <= 0:
                return
            entry = fh.read(46)
            if len(entry) < 46 or entry[:4] != b"PK\1\2":
                raise zipfile.BadZipFile("a central directory entry is not one")
            name, extra, comment = struct.unpack_from("<3H", entry, 28)
            yield fh.read(name)
            fh.seek(extra + comment, 1)
            left -= len(entry) + name + extra + comment
        if left > 0:
            raise ValueError(f"the ZIP lists more than {MAX_ZIP_MEMBERS} members: "
                             f"whether it is an APK was not determined")


def classify(path: Path) -> SampleKind:
    """A structural test on the file itself.

    Deliberately not `detected_type`, which is advisory and derived from a
    submitter-supplied name at admission. This decides whether a file is
    installed or executed, and that decision should rest on the bytes.
    """
    with open(path, "rb") as fh:
        magic = fh.read(4)

    if magic[:4] == b"\x7fELF":
        return SampleKind.ELF
    if magic[:2] == b"MZ":
        return SampleKind.PE
    if magic[:2] == b"PK":
        # A ZIP containing AndroidManifest.xml is an APK. Reading the central
        # directory is not decompressing, and this runs in the daemon, so it
        # is read a member at a time.
        try:
            if any(name == b"AndroidManifest.xml" for name in zip_names(path)):
                return SampleKind.APK
        except (zipfile.BadZipFile, OSError):
            return SampleKind.UNSUPPORTED
    return SampleKind.UNSUPPORTED


@dataclass(frozen=True)
class Job:
    """Everything the stage machine needs about one analysis.

    The first six come from the lease and are all the platform sends today
    (`LeaseResponse` in routers/worker.py). `options` is filled from
    `default_trace_options` until DRAFT-052 records a real selection on the
    job row.
    """

    job_id: str
    target_os: TargetOs
    submitted_filename: str
    attempt: int
    domid: int
    vlan: int
    clone_domain: str
    sample_path: Path          # on Dom0, for `injector -B`
    profile: Path              # -r, the LibVMI kernel profile
    injection_pid: int
    result_dir: Path
    options: TraceOptions
    kind: SampleKind
    # The job's drop location, subfolder and command line (2026-11-01). None
    # is the guest's `staging_dir` and no arguments -- a job that chose
    # nothing runs exactly as every job did before.
    launch: Launch | None = None
    # The anchor of the network step when it is not `injection_pid`: Windows'
    # `services.exe`, because `netsh` needs an administrator token and
    # explorer.exe does not have one (stages.Config.netcfg_pids). None for the
    # guests that configure their network from `injection_pid`.
    netcfg_pid: int | None = None
    # This job's hook list: the static one with the sample's own functions
    # after it (sandboxd/samplehooks.py). None is the static list, which is
    # every job before 2026-11-14 and any whose sample could not be read.
    hooks_list: Path | None = None
    # On Dom0: the tar of a submitted ZIP's files, the sample among them
    # (sandboxd/unpack.py). None for a job whose upload is the sample itself.
    archive: Path | None = None
    # What the preconfig's own files in the guest are called (`_scratch`), new
    # for every run and in no answer of the platform: a submitter knows the job
    # id before the archive is made, and `<job id>.log` among its files took
    # the place of the file that says how the unpacking went (2026-12-29).
    scratch: str = field(default_factory=lambda: secrets.token_hex(8))

    @property
    def drop_dir(self) -> str:
        if self.launch is None:
            return PATHS[self.target_os].staging_dir
        return self.launch.drop_dir

    @property
    def arguments(self) -> str:
        return self.launch.arguments if self.launch else ""

    @property
    def guest_sample(self) -> str:
        """`<drop dir><sep><submitted filename>`, built by ONE rule.

        Both the stage that delivers and the stage that executes derive it the
        same way, from the same two values. That drift is not hypothetical: it
        is exactly what issue #2 found, where the trace held a literal
        `/home/<USER>/Desktop/test` while preconfig staged to
        `/home/carlos/Desktop/test`.
        """
        file = self.launch.file if self.launch else ()
        return PATHS[self.target_os].sep.join((self.drop_dir, *(file or (self.submitted_filename,))))

    @property
    def command(self) -> str:
        return self.launch.command if self.launch else ""

    @property
    def run_as(self) -> RunAs:
        return (self.launch and self.launch.run_as) or PATHS[self.target_os].run_as[0]

    @property
    def switches(self) -> bool:
        """Whether the sample's rights are not those of the injection anchor."""
        return self.run_as is not PATHS[self.target_os].run_as[0]

    @property
    def become_user(self) -> tuple[str, ...]:
        return PATHS[self.target_os].become_user if self.switches else ()

    @property
    def elevate(self) -> str | None:
        return PATHS[self.target_os].elevate if self.switches else None

    @property
    def prepare(self) -> str:
        return PATHS[self.target_os].prepare.get(self.run_as, "")

    @property
    def session(self) -> str:
        return PATHS[self.target_os].session.get(self.run_as, "")

    @property
    def starts_in(self) -> str | None:
        """The working directory of the launch, or None for the anchor's own,
        which is what every plain job has: `C:\\Windows\\System32` or `/`.

        A ZIP's program and a launch command start in the sample's folder, as a
        double click there would: a shortcut or script in a ZIP names the
        payload beside it by its bare name, and finds nothing from anywhere
        else (Dom0 2026-12-26). So does what runs as the user under a root
        anchor, whose `/` that user cannot write to."""
        if self.archive is None and not self.command and not self.become_user:
            return None
        return self.guest_sample.rpartition(PATHS[self.target_os].sep)[0]


# --- staging -----------------------------------------------------------------

def argv_deliver(job: Job) -> list[str]:
    """Push the sample into the guest. One injection, no guest shell (C6).

    Deliberately first, and before any network exists: delivery does not depend
    on guest networking, which is what keeps an offline analysis mode reachable.
    `-B` is the Dom0 source, `-e` the guest destination -- confirmed from the
    installed build's own help on Dom0 2026-08-08.
    """
    return [
        "injector", "-r", str(job.profile), "-d", str(job.domid),
        "-i", str(job.injection_pid), "-m", "writefile",
        "-B", str(job.sample_path),
        "-e", job.guest_sample,
    ]


def _execproc(*argv: str) -> list[str]:
    """`argv` as a Linux injection starts it."""
    return ["-m", "execproc", "-e", argv[0], *(x for word in argv[1:] for x in ("-f", word))]


def argv_make_drop_dir(job: Job) -> list[str]:
    """Make the job's subfolder, before the sample is written into it.

    `writefile` opens with `O_CREAT` and no more (`linux_write_file.c`), so it
    cannot write beneath a folder that does not exist. Only a job that chose a
    subfolder gets this injection; every other job's preconfig is unchanged.

    **Asynchronous, like every `execproc`:** the injection returns when the
    process starts, not when the folder exists. `stages._deliver` therefore
    retries the `writefile` until it lands rather than trusting the order.

    On Linux the path is its own argv element after `--`, so nothing parses
    it. **Windows has no `mkdir` program**, only cmd's builtin, so there the
    path is text in a `cmd.exe /c` string. That is safe only because
    `split_subdir` admits nothing cmd treats specially inside double quotes,
    and the location half is this module's own literal.
    """
    paths = PATHS[job.target_os]
    head = ["injector", "-r", str(job.profile), "-d", str(job.domid),
            "-i", str(job.injection_pid)]
    if paths.mkdir is not None:
        return head + _execproc(*job.become_user, paths.mkdir, "-p", "--", job.drop_dir)
    return head + ["-m", "shellexec", "-e", paths.shell,
                   "-f", f'/c mkdir "{job.drop_dir}"']


def _scratch(job: Job, suffix: str) -> str:
    """A work file of the preconfig, in a directory a submitted archive may
    unpack into: named by nothing its files could be called, nor a sample look
    for."""
    paths = PATHS[job.target_os]
    return f"{paths.scratch_dir}{paths.sep}{job.scratch}{suffix}"


def apk_handoff(job: Job) -> str:
    """Where the install leaves the launcher component (`argv_install_apk`)."""
    return _scratch(job, ".pm")


def argv_deliver_archive(job: Job) -> list[str]:
    """Push a ZIP job's files into the guest, as the one tar they are in."""
    return [
        "injector", "-r", str(job.profile), "-d", str(job.domid),
        "-i", str(job.injection_pid), "-m", "writefile",
        "-B", str(job.archive), "-e", _scratch(job, ".tmp"),
    ]


#: The last line of the guest's unpacking, by how it went
UNPACKED, NOT_UNPACKED = "OK", "FAILED"


def argv_unpack(job: Job) -> list[str]:
    """Make the drop folder, unpack the tar into it, remove the tar, and say how
    it went in a file that `argv_read_unpacked` brings back: the injection
    returns when the shell starts, like every `execproc`.

    No name out of the ZIP is in the command. They are in the tar, which only
    the guest's `tar` reads. On Windows the drop folder is cmd.exe text, for
    the reason and with the limits `argv_make_drop_dir` gives.

    For a job that runs as the user, the user unpacks: `tar` gives the files
    to whoever runs it. The tar is root's, in a sticky directory, so that
    one is left for `argv_remove_unpacked`.
    """
    paths = PATHS[job.target_os]
    tar, log = _scratch(job, ".tmp"), _scratch(job, ".log")
    head = ["injector", "-r", str(job.profile), "-d", str(job.domid),
            "-i", str(job.injection_pid)]
    if job.target_os is TargetOs.WINDOWS:
        done = " || ".join(f'(del "{tar}" & echo {word}>>"{log}")' for word in (UNPACKED, NOT_UNPACKED))
        return head + ["-m", "shellexec", "-e", paths.shell, "-f",
                       f'/c (if not exist "{job.drop_dir}" mkdir "{job.drop_dir}") & '
                       f'{paths.tar} -xf "{tar}" -C "{job.drop_dir}" >"{log}" 2>&1 && {done}']
    script = (f'if {paths.mkdir} -p "$2" && {paths.tar} -xf "$1" -C "$2"; '
              f'then s={UNPACKED}; else s={NOT_UNPACKED}; fi >"$3" 2>&1; '
              f'{paths.rm} -f "$1"; echo "$s" >>"$3"')
    return head + _execproc(*job.become_user, paths.shell, "-c", script, "sh", tar, job.drop_dir, log)


def argv_read_unpacked(job: Job, dest: Path) -> list[str]:
    return argv_read_component(job, _scratch(job, ".log"), dest)


def argv_remove_unpacked(job: Job) -> list[str]:
    """Delete the file `argv_unpack` left, before the sample runs and could
    find it (`argv_remove_handoff` has the reasoning)."""
    paths, log = PATHS[job.target_os], _scratch(job, ".log")
    head = ["injector", "-r", str(job.profile), "-d", str(job.domid),
            "-i", str(job.injection_pid)]
    if paths.rm is None:
        return head + ["-m", "shellexec", "-e", paths.shell, "-f", f'/c del "{log}"']
    left = (_scratch(job, ".tmp"),) if job.become_user else ()
    return head + _execproc(paths.rm, "-f", log, *left)


def _ubuntu_netcfg(job: Job, subnet: str) -> str:
    paths = PATHS[TargetOs.UBUNTU]
    # `link set up` FIRST. Since the 2026-11-12 image nothing in the guest
    # manages eth0 (no netplan file, so no networkd DHCP undoing this step),
    # and the template can be saved with the link down. `ip addr add` succeeds
    # on a down link; `ip route replace default via` then fails because the
    # gateway is not on any connected route, the chain stops, and the clone has
    # its address, no route and the stub resolver -- nothing leaves, in any
    # egress mode (TROUBLESHOOTING, "An Ubuntu clone has its address but
    # nothing leaves"). A no-op on a template whose link is already up.
    #
    # `rm` before the write, so /etc/resolv.conf becomes a FILE. On Ubuntu it
    # is a symlink to systemd-resolved's /run/systemd/resolve/stub-resolv.conf,
    # and resolved rewrites that file whenever a link changes state -- traced
    # 2026-11-12 (job df81d898), three rewrites within 2 s of eth0 coming up.
    # Written through the symlink, the nameserver lasted until the link-up
    # above settled, then read 127.0.0.53 again: a resolver with no upstream,
    # so every name failed inside the guest with no DNS packet on the wire,
    # while connections by address worked (TROUBLESHOOTING, "An Ubuntu clone
    # reaches addresses but resolves no names"). resolved never touches a
    # plain /etc/resolv.conf.
    return (
        f"sudo ip link set eth0 up && "
        f"sudo ip addr flush dev eth0 && "
        f"sudo ip addr add {subnet}.{job.vlan}.2/24 dev eth0 && "
        f"sudo ip route replace default via {subnet}.{job.vlan}.1 dev eth0 && "
        f"sudo rm -f /etc/resolv.conf && "
        f"echo 'nameserver {paths.nameserver}' | sudo tee /etc/resolv.conf"
    )


def _android_netcfg(job: Job, subnet: str) -> str:
    """Bliss-Bass `EthernetConfigurator`, measured by DRAFT-013 -- not Ubuntu's
    `ip` chain, which BlissOS does not honour.

    `private_dns_mode off` is REQUIRED, not tuning: left at its default the
    clone resolved over DoT to 1.1.1.1:853 and the pcap recorded an encrypted
    stream instead of the domains the sample looked up. Silently, with nothing
    failing. Pcap-evidenced both ways in 06-verify-android-isolation.md.

    **The ANDROID_* exports build `app_process64` a runtime environment rather
    than assuming it inherits one. KEEP THEM.**

    Without them `app_process64` cannot locate its dalvik-cache or its APEX
    roots, so it **exits 0 having printed nothing and done nothing** -- and
    since `execproc` returns at process start, Dom0 sees a successful
    injection either way. Every clone ran with no address while reporting
    success. Measured 2026-08-29 on a live clone: with the exports the same
    command prints `SUCCESS` and `ip addr show eth0` reports 172.16.1.2/24;
    without them, silence and no address. The `classpath` import above does not
    substitute: it adds BOOTCLASSPATH and its three siblings, and was written
    to top up a SHELL's environment rather than to build one from nothing.

    **The reason they were added no longer holds, and whether they are still
    REQUIRED is unverified (2026-09-04).** They were added on 2026-08-29 because
    the anchor was then PID 1, and a child of `init` inherits init's
    environment -- four variables on this build: `PATH`, `_`, and init's own
    `SELINUX_STARTED_AT` and `FIRST_STAGE_STARTED_AT`. On 2026-08-31 the anchor
    reverted to a backgrounded `ping` started from a booted session, whose
    environment is not that sparse, so they may now be redundant.

    That question needs a clone, not an argument, and the measurement above was
    taken under the other anchor. **Do not delete them on the reasoning alone:**
    the failure they prevent is silent and reports success, so a regression here
    is invisible until someone reads a pcap. See `sandboxd/stages.py`
    `injection_pids` for the anchor history.

    `pm` is unaffected and that is why the install path kept working -- it is a
    two-line wrapper around `cmd`, which is native. Only the runtime needs this.
    """
    ns = PATHS[TargetOs.ANDROID].nameserver
    return (
        'while IFS=" " read -r a n v; do [ "$a" = export ] && export "$n=$v"; '
        'done < /data/system/environ/classpath; '
        'export ANDROID_DATA=/data ANDROID_ROOT=/system '
        'ANDROID_ART_ROOT=/apex/com.android.art '
        'ANDROID_I18N_ROOT=/apex/com.android.i18n '
        'ANDROID_TZDATA_ROOT=/apex/com.android.tzdata; '
        'APK="$(pm path com.example.ethernetconfig | sed "s/^package://")"; '
        'CLASSPATH="$APK" /system/bin/app_process64 / '
        'com.example.ethernetconfig.network.EthernetConfigurator STATIC eth0 '
        f'{subnet}.{job.vlan}.2 24 {subnet}.{job.vlan}.1 {ns} none && '
        'settings put global private_dns_mode off'
    )

def _windows_netcfg(job: Job, subnet: str) -> str:
    paths = PATHS[TargetOs.WINDOWS]
    return (
        f"{job.prepare}netsh interface ip set address name=Ethernet static {subnet}.{job.vlan}.2 255.255.255.0 {subnet}.{job.vlan}.1 && netsh interface ip set dns name=Ethernet static {paths.nameserver} validate=no"
        )


def argv_configure_network(job: Job, subnet: str = "172.16") -> list[str]:
    """Give the clone its address. A separate injection from delivery.

    The guest-side text is ONE argument to `sh -c`. It reaches the guest as a
    single `execve` element and no Dom0 shell ever sees it, which is what makes
    the mixed-expansion Android form safe -- Dom0 interpolates only the vlan
    and the nameserver; everything else expands in the guest. On Windows it is
    `cmd.exe`'s command line, from a different anchor (see that branch).

    **Success here means the process started, not that the address took.**
    Every method this uses returns at process start, so a guest-side failure is
    invisible to Dom0; it shows in the pcap as DHCP requests and nothing else.
    """
    # Each branch names its own `PATHS` key. A single `PATHS[job.target_os]`
    # above the chain read fine, but it ran BEFORE any branch was chosen, so an
    # unhandled `TargetOs` died on a `KeyError` here instead of reaching the
    # refusal at the bottom -- which is the one that can name the guest and say
    # what it is missing.
    if job.target_os == TargetOs.ANDROID:
        script = (_android_netcfg(job, subnet))
        return [
            "injector", "-r", str(job.profile), "-d", str(job.domid),
            "-i", str(job.injection_pid), "-m", "execproc",
            "-e", PATHS[TargetOs.ANDROID].shell, "-f", "-c", "-f", script,
        ]
    elif job.target_os == TargetOs.UBUNTU:
        script = job.prepare + _ubuntu_netcfg(job, subnet)
        return [
            "injector", "-r", str(job.profile), "-d", str(job.domid),
            "-i", str(job.injection_pid), "-m", "execproc",
            "-e", PATHS[TargetOs.UBUNTU].shell, "-f", "-c", "-f", script,
            # A name is never shell text, so the sample is `$1`
            *(("-f", "sh", "-f", job.guest_sample) if job.prepare else ()),
        ]
    elif job.target_os == TargetOs.WINDOWS:
        # From services.exe, with `createproc`: SYSTEM, so `netsh` gets the
        # administrator token explorer.exe does not have. Never falls back to
        # `injection_pid` -- from explorer.exe this step reports success and
        # leaves the clone on DHCP (stages.Config.netcfg_pids).
        #
        # `createproc` takes the whole command line in `-e` (libinjector
        # `win_functions.c`: `CreateProcess(NULL, TARGETPROC, ...)`) and has
        # no `-f`. Safe as one string for the same reason the Linux scripts
        # are: Dom0 interpolates only the vlan, the subnet and the nameserver,
        # never anything derived from the sample.
        if job.netcfg_pid is None:
            raise ValueError(
                "no network-step anchor for windows: set "
                "SANDBOXD_INJECTION_PID_WINDOWS_NETCFG to services.exe's PID in "
                "the saved state (`make setup_hooks_windows` records it). From "
                "explorer.exe `netsh` needs elevation, fails, and the clone "
                "reaches nothing.")
        return [
            "injector", "-r", str(job.profile), "-d", str(job.domid),
            "-i", str(job.netcfg_pid), "-m", "createproc",
            "-e", f"{PATHS[TargetOs.WINDOWS].shell} /c {_windows_netcfg(job, subnet)}",
        ]

    # Not dead code, and the same guard `default_trace_options` ends with: it
    # is what a fourth `TargetOs` member gets on the day one is added.
    #
    # Falling off the chain used to return `None`, which `proc._validate`
    # rejected as "argv is empty" -- a complaint about the runner, several
    # steps from the cause, on a path whose visible symptom is a clone with no
    # address. Refusing here names the guest and the two things a new one needs
    # before its clone can be addressed at all.
    raise NotImplementedError(
        f"no network configuration for {job.target_os}: it needs a netcfg "
        f"builder here and a `PATHS` entry giving its staging directory and "
        f"shell. Guessing either produces a clone that boots, takes an address "
        f"nothing routes, and reads as a sample that chose not to talk."
    )


def argv_install_apk(job: Job, handoff: str) -> list[str]:
    """Install, and resolve the launcher component, untraced.

    **The untrusted filename never becomes shell text.** `sh -c '<script>' sh
    "$GUEST_SAMPLE"` puts the path in `$1`, which nothing re-parses --
    `sample_name_admissible()` admits `"`, `$`, a backtick and `;`, and all
    four are live inside a double-quoted guest shell word. Sample-derived text
    may be held in guest shell VARIABLES and used quoted; what it may not do is
    arrive as text Dom0 pasted into a command.
    """
    # **`pm install`'s output goes to the handoff, not to /dev/null.**
    #
    # The handoff is written FIRST with pm's own diagnostic and only overwritten
    # by the component on success, so a failed install explains itself instead
    # of vanishing. It used to be `>/dev/null 2>&1`, which made every install
    # failure indistinguishable from an APK with no launcher activity: `PKG`
    # came back empty, the `[ -n "$PKG" ]` guard exited 0 before the redirect
    # ran, the handoff never existed, and the readfile failed with ENOENT.
    #
    # Observed 2026-08-29 against F-Droid.apk, which installs and resolves to
    # org.fdroid.fdroid/.views.main.MainActivity in one second when injected by
    # hand. Whatever differs in the pipeline, the guest was the only thing that
    # knew and it had been told to say nothing.
    #
    # This adds no artifact a sample could find: same single file, same `rm` in
    # stages.py, and it is gone before the sample runs.
    script = (
        'B=$(pm list packages 2>/dev/null); '
        f'pm install -r -t -g "$1" > {handoff} 2>&1; '
        'PKG=$(pm list packages 2>/dev/null | while read -r p; do '
        'case "$B" in *"$p"*) ;; *) echo "$p";; esac; done | head -1 '
        '| sed "s/^package://"); '
        '[ -n "$PKG" ] || exit 0; '
        'cmd package resolve-activity --brief '
        f'-c android.intent.category.LAUNCHER "$PKG" 2>/dev/null | tail -1 > {handoff}'
    )
    return [
        "injector", "-r", str(job.profile), "-d", str(job.domid),
        "-i", str(job.injection_pid), "-m", "execproc",
        "-e", PATHS[TargetOs.ANDROID].shell,
        "-f", "-c", "-f", script, "-f", "sh", "-f", job.guest_sample,
    ]


def argv_read_component(job: Job, handoff: str, dest: Path) -> list[str]:
    """Bring the resolved component to Dom0 so the trace needs no guest shell."""
    return [
        "injector", "-r", str(job.profile), "-d", str(job.domid),
        "-i", str(job.injection_pid), "-m", "readfile",
        "-B", str(dest), "-e", handoff,
    ]


def argv_remove_handoff(job: Job, handoff: str) -> list[str]:
    """Delete the component file before the sample runs.

    Not tidiness: from the launch onward the sample is running, and a file in
    its own staging directory naming its own component is exactly what an
    evasive application looks for. Nothing of the sample's has run yet -- an
    Android application cannot execute during installation -- so removing it
    here closes the window rather than narrowing it.
    """
    return [
        "injector", "-r", str(job.profile), "-d", str(job.domid),
        "-i", str(job.injection_pid), "-m", "execproc",
        "-e", "/system/bin/rm", "-f", "-f", "-f", handoff,
    ]


# --- tracing -----------------------------------------------------------------

def sample_start_marker(job) -> tuple[bytes, ...] | None:
    """What a line of the trace holds when it is the sample starting, or
    None where the clock is DRAKVUF's own (`launch_slack` 0, or an OS
    without a `_SAMPLE_START` row).

    The procmon record of a creation; which of them is the sample's,
    `starts_sample` says. A creation that fails (elevation required, then UAC)
    starts the clock too: the sample was run. A name JSON would escape is not
    looked for -- the trace then runs to `-t`."""
    record = _start_of(job)
    if not job.options.launch_slack or record is None:
        return None
    if job.command:
        # Whatever the launch's shell starts first: the command need not name
        # the sample. `NOT_THE_START` leaves the wait out.
        return (f'"Plugin":"{record.plugin}"'.encode(), f'\\\\cmd.exe","Method":"{record.method}"'.encode())
    return _start_marker(job, record)


def _start_of(job) -> _StartRecord | None:
    if job.target_os is TargetOs.WINDOWS and not job.command and job.guest_sample.lower().endswith(_CMD_SCRIPTS):
        return _CMD_SCRIPT_START
    return _SAMPLE_START.get(job.target_os)


def _start_marker(job, record: _StartRecord) -> tuple[bytes, ...] | None:
    name = PurePosixPath(job.guest_sample.replace("\\", "/")).name
    if not name or json.dumps(name) != f'"{name}"':
        return None
    # Others open a script too, to look at it
    reader = r'\\cmd.exe",' if record is _CMD_SCRIPT_START else ""
    return f'"Plugin":"{record.plugin}"'.encode(), f'{reader}"Method":"{record.method}"'.encode()


def sample_start_record(job) -> tuple[bytes, ...] | None:
    """What a record of the sample's start holds, for a job whose trace must
    have one (`starts_sample` says which it is). None for one whose may not: the
    plugin that writes it not chosen, an APK, which no exec starts, a launch
    command, which need not name the sample, or a name that JSON would escape."""
    record = _start_of(job)
    if (record is None or record.plugin not in job.options.plugins or job.command
            or job.kind is SampleKind.APK):
        return None
    return _start_marker(job, record)


def starts_sample(job, line: bytes) -> bool:
    """Whether a record of a program's start is that of the sample's: its file
    is the image, or an argument on the command line (a script's host, the
    explorer.exe a launch hands it to), or what cmd.exe opened (_CMD_SCRIPT_START).

    The whole path, not the name. Whoever made the sample chose its name, and
    `d.exe` is in the `cmd.exe` of the record of the launch's own wait: the
    analysis clock then ran out before the sample had begun."""
    try:
        record = json.loads(line.decode(errors="replace"))
    except (ValueError, RecursionError):
        return False
    if not isinstance(record, dict):
        return False

    start = _start_of(job)
    image, command = (start.spelled(text) if isinstance(text := record.get(key), str) else ""
                      for key in (start.image, "CommandLine"))
    path = re.compile(re.escape(start.spelled(job.guest_sample)) + r"""(?![^\s"'\\])""")
    return start.wait not in command and any(path.search(text) for text in (image, command))


#: In the records of what the launch's shell starts for itself: its wait, and
#: its console host where that is not up before the trace
NOT_THE_START = (_WINDOWS_WAIT.encode(), b"\\conhost.exe")


#: The hook list every job of a guest gets: apimon's (and memdump's, rpcmon's)
#: on Windows, libmon's on Linux. A job's own list is this one with lines
#: after it (`Job.hooks_list`).
STATIC_HOOKS: dict[TargetOs, Path] = {
    TargetOs.WINDOWS: Path(__file__).parent.absolute() / "data" / "hooks.txt",
    TargetOs.UBUNTU: Path(__file__).parent.absolute() / "data" / "so-hooks-linux.txt",
    TargetOs.ANDROID: Path(__file__).parent.absolute() / "data" / "so-hooks-linux.txt",
}
#: The plugin that reads it, per guest: no list is made for a job without it.
HOOK_PLUGIN: dict[TargetOs, str] = {
    TargetOs.WINDOWS: APIMON_PLUGIN, TargetOs.UBUNTU: LIBMON_PLUGIN, TargetOs.ANDROID: LIBMON_PLUGIN,
}

#: Hook lists made for one deployment's guest image, beside its profiles, and
#: added to a job's list when they exist. Windows: the .NET framework methods
#: capa's rules name, by offset in that image's precompiled assemblies
#: (scripts/dotnet-index.py). Untracked, like the profiles.
DEPLOYMENT_HOOKS: dict[TargetOs, tuple[str, ...]] = {
    TargetOs.WINDOWS: ("hooks-dotnet.txt",),
    TargetOs.UBUNTU: (),
    TargetOs.ANDROID: (),
}

#: How fileextractor says a file is finished and what it was called in the
#: guest, which sandboxd/stagehooks.py follows during the trace: a record in
#: the log (linux.cpp writes no sidecar), or the `.metadata` file beside it
#: gaining its hash (win.cpp).
EXTRACTED_ANNOUNCED: dict[TargetOs, str] = {
    TargetOs.UBUNTU: "log",
    TargetOs.ANDROID: "log",
    TargetOs.WINDOWS: "sidecar",
}

#: What procdump2 writes of a process for this guest, which
#: sandboxd/stagehints.py reads between the two runs of a job that asked for
#: a second pass: an ELF core (linux.cpp), a minidump (win.cpp). A guest with
#: no row has no second pass. Android: its programs are an app's, in a
#: runtime's memory, which a hook-list line by offset does not name.
PROCESS_DUMPS: dict[TargetOs, str] = {
    TargetOs.UBUNTU: "core",
    TargetOs.WINDOWS: "minidump",
}

def _linux_launch(paths: GuestPaths, target: str,
                  words: list[str] | tuple[str, ...] = (), *,
                  command: str = "", starts_in: str | None = None,
                  session: str = "", become_user: tuple[str, ...] = ()) -> list[str]:
    """Wait `LAUNCH_DELAY`, then become the sample.

    **The untrusted filename never becomes shell text.** `sh -c '<script>' sh
    "$GUEST_SAMPLE"` puts the path in `$1`, which nothing re-parses --
    `sample_name_admissible()` admits `"`, `$`, a backtick and `;`, and all four
    are live inside a double-quoted guest shell word. Same idiom and same
    reason as `argv_install_apk`.

    **`exec`, never `<delay>; <sample>`.** The shell replaces itself, so the
    sample keeps the pid the injection reported, its `argv[0]` is the staged
    path byte for byte (C5, DRAFT-030), and its parent is the anchor -- exactly
    what a direct `-e <sample>` produced. A child process instead would make
    `inject.log`'s `InjectedPid`, and therefore `report.json`'s
    `startup.process`, describe the shell rather than the sample, and would
    point `--procdump-on-finish` at it if `procdump` is ever selected
    (`main.cpp` sets `options.procdump_on_finish = injected_pid`).

    The shell's own startup is NOT in the traced window -- it is what the
    injection returns from, so it runs while the plugins are still going in,
    which is the whole point. What lands inside the window is one `execve`.

    **A job's command line arrives as more positional parameters**, one `-f`
    per word, and `exec "$@"` hands them on as the sample's own argv. So a
    submitter's `$`, quote or `;` is never parsed by the guest shell either.
    A job with no command line keeps `exec "$1"`.

    **`command` is the submitter's own shell line** (2026-12-26), run by this
    shell after the wait, in `starts_in`. The path is still `$1`, wherever the
    line has `{sample}` (`fill_sample`). There is no `exec`, because a line may
    be more than one program: the injected process stays the shell where it is,
    and it and all it starts are the sample's.

    **`session` goes before the wait** (2026-12-26), in the shell itself: it
    starts no process, so nothing of it is in the report.

    **`become_user` goes before all that** (2026-12-26): the injected process
    is root for one exec, and its shell, the wait and the sample are the
    user's, in the same PID.
    """
    if become_user:
        plain = _linux_launch(paths, target, words, command=command, starts_in=starts_in, session=session)
        return _execproc(*become_user, *plain[1::2])[2:]
    tail = [x for word in words for x in ("-f", word)]
    wait = f"{session}{paths.delay}; " if paths.delay else ""
    if command:
        line = fill_sample(TargetOs.UBUNTU, command, target)
        return ["-e", paths.shell, "-f", "-c", "-f", f'{wait}cd -- "$2"; {line}',
                "-f", "sh", "-f", target, "-f", starts_in]
    if starts_in:
        return ["-e", paths.shell, "-f", "-c", "-f", f'{wait}cd -- "$1"; shift; exec "$@"',
                "-f", "sh", "-f", starts_in, "-f", target] + tail
    if not paths.delay:
        return ["-e", target] + tail
    return ["-e", paths.shell, "-f", "-c",
            "-f", f'{wait}exec "{"$@" if words else "$1"}"',
            "-f", "sh", "-f", target] + tail


def _windows_launch(paths: GuestPaths, target: str, arguments: str = "", *,
                    command: str = "", hand_off: bool = True, cd: str | None = None) -> list[str]:
    """The same wait, through the one shell that cannot take it as an argument.

    `shellexec` reaches `ShellExecuteEx` with `-e` as `lpFile` and **only the
    first `-f` as `lpParameters`** (`win_injector.c` uses `args[0]` and ignores
    the rest), so the whole command is one string cmd.exe re-parses. `_CMD_UNSAFE`
    is what keeps the staged name out of that string when the name would not
    survive it; a rejected name is launched directly, as before this change.

    **`&`, not `&&`.** `ping` to loopback should always succeed, but a guest
    whose loopback is broken would skip the sample entirely under `&&` -- a
    trace that completes, uploads, and analysed nothing. `&` runs the sample
    whatever the wait did.

    Two consequences worth knowing, both from Windows having no `exec`:
    cmd.exe is the injected process, so `inject.log` reports its pid and name
    and `report.json`'s `startup.process` resolves to it, with the sample as
    its child -- a child the plugins now SEE being created, which they could
    not before. And the sample runs with a console attached. Normal for
    Windows, and a closer parent than the anchor process was.

    **A sample with no command line is handed to the shell** (2026-11-14,
    CANDIDATE: not yet seen on the guest): `cmd /c <delay> & explorer.exe
    "<sample>"`. "Is my parent explorer.exe" is among the first things a
    sample asks (al-khaser's check, detected in job aa879b03), and a cmd.exe
    parent with a five-ping sibling is what no user's double click leaves.
    The sample is then no descendant of the injected process: `inject.log`
    still names cmd.exe, and post-processing finds the sample by the path the
    hand-off named (cape_plugin/trace_split.py, `started_for`; launch.py).
    Not for a command line, which explorer.exe does not pass on, nor for a
    `.bat`/`.cmd`, which cmd.exe runs in itself, nor for a `.ps1`: those keep
    cmd.exe as their parent.

    **A job's command line follows the sample as typed**, which is what
    Windows itself does: `ShellExecuteEx` builds `"<file>" <parameters>` and
    the program splits that string however it chooses. It is held to the same
    `_CMD_UNSAFE` test as the name, because in the delayed form it is cmd.exe
    text too. One that fails it is passed as `lpParameters` to a direct launch,
    which no shell parses -- byte-exact, but without the delay, and
    `launch_caveat` says so on the job.

    **`command` is the submitter's own cmd.exe line** (2026-12-26): it follows
    the wait as typed, so `&&`, a pipe and `%TEMP%` do what they do at a prompt.

    **Without `hand_off`, cmd.exe starts the sample itself.** explorer.exe
    starts what it is handed in `C:\\Windows\\system32`, wherever the hand-off
    was made (Dom0 2026-12-26), so a shortcut or a script out of a ZIP would
    not find the file beside it. What that costs is the parent. The same for
    a job that runs as administrator: the running shell is not elevated, and
    what it is handed is not either.

    **`cd` is the folder cmd.exe goes to first**, for that same job: with the
    verb `runas` Windows ignores `lpDirectory` and starts everything in
    `System32` (Dom0 2026-12-26). `resolve_launch` has checked it.
    """
    there = f'cd /d "{cd}" & ' if cd else ""
    if command:
        return ["-e", paths.shell, "-f",
                f"/c {paths.delay} & {there}{fill_sample(TargetOs.WINDOWS, command, target)}"]

    execute_string = target

    # **The test is on the text this module did not write** -- the staged path
    # and the job's command line -- never on the assembled command. It tested
    # `ps_args` until 2026-11-01, which holds the `"` this function puts round
    # the path itself, so every `.ps1` failed it and none ever got the delay.
    # The quotes are ours and are the quoting; only what goes between them,
    # and after them, can escape it.
    unsafe = bool(_CMD_UNSAFE & set(target + arguments))

    if target.lower().endswith(".ps1"):
        ps_args = (
            f'-NoProfile -ExecutionPolicy Bypass -File "{target}"'
        )
        if arguments:
            ps_args += f" {arguments}"

        if not paths.delay or unsafe:
            return ["-e", _POWERSHELL, "-f", ps_args]

        return [
            "-e",
            paths.shell,
            "-f",
            f"/c {paths.delay} & {there}{_POWERSHELL} {ps_args}",
        ]

    if not paths.delay or unsafe:
        return ["-e", execute_string] + (["-f", arguments] if arguments else [])

    if hand_off and not arguments and not target.lower().endswith(_CMD_SCRIPTS):
        return ["-e", paths.shell, "-f",
                f'/c {paths.delay} & {_EXPLORER} "{execute_string}"']

    return [
        "-e",
        paths.shell,
        "-f",
        f'/c {paths.delay} & {there}"{execute_string}"'
        + (f" {arguments}" if arguments else ""),
    ]


def launch_caveat(job: Job) -> str | None:
    """A sentence for the job when the launch is not what was asked.

    Said on the job rather than left to be noticed: both cases change what the
    trace contains, and neither fails anything. A lost launch delay is in the
    report's `incomplete` list as well (`stages._trace`).
    """
    if job.kind is SampleKind.APK:
        if job.arguments or job.command:
            return (f"{'launch command not used' if job.command else 'command line not passed'}: "
                    "an APK is started by its launcher activity, which takes none")
        return None
    # Read off the argv itself rather than re-deriving the rule, so this
    # cannot disagree with what `argv_trace` actually runs: a guest with a
    # delay runs it through its shell, and anything else skipped it. What
    # drops root goes before that shell, one word to an option.
    paths = PATHS[job.target_os]
    if paths.delay and _launch(job)[1 + 2 * len(job.become_user)] != paths.shell:
        return (f"started without the {LAUNCH_DELAY}s launch delay: the "
                f"command it would have run through {paths.shell} contains "
                f"one of {''.join(sorted(_CMD_UNSAFE))}, so the sample's "
                f"first seconds may precede the plugins"
                + (", and in System32 instead of its own folder" if job.elevate and job.starts_in else ""))
    return None


def _launch(job: Job) -> list[str]:
    """The `-e`/`-f` half of the trace argv for anything that is not an APK."""
    paths = PATHS[job.target_os]
    if job.target_os == TargetOs.WINDOWS:
        if job.elevate:
            return _windows_launch(paths, job.guest_sample, job.arguments, command=job.command,
                                   hand_off=False, cd=job.starts_in) + ["-V", job.elevate]
        argv = _windows_launch(paths, job.guest_sample, job.arguments,
                               command=job.command, hand_off=job.starts_in is None)
        # `ShellExecuteEx`'s lpDirectory, so the folder is no shell text.
        # `drakvuf` takes `-c`; the `injector` of the same tree documents it
        # and refuses it, with exit 0 (Dom0 2026-12-26).
        return argv + (["-c", job.starts_in] if job.starts_in else [])
    return _linux_launch(paths, job.guest_sample, shlex.split(job.arguments),
                         command=job.command, starts_in=job.starts_in, session=job.session, become_user=job.become_user)

# `--wait-stop-plugins`, in seconds: "Wait for plugins to stop before
# termination loop" (`drakvuf --help`). Without it DRAKVUF asks each plugin to
# stop ONCE at `-t` and exits even when one answers that it cannot yet, removing
# that plugin's traps with a call it injected still running in the guest.
# fileextractor extracts a Windows file through a chain of kernel calls injected
# into the writing thread; a call whose return trap is gone returns into a frame
# nothing restores, and the guest bugchecks 0x1e (execute at address 0) after
# the trace. Measured on Dom0 2026-10-21, 60s traces of the Windows default set
# plus a file-writing workload, drakvuf with that day's fileextractor fix:
# 16 of 16 crashed at the end without the wait, 0 of 16 with 30s.
#
# A ceiling, not a delay: DRAKVUF stops waiting as soon as every plugin has
# stopped, and does not wait at all when they all stop on the first request --
# the case for every plugin of the Ubuntu and Android defaults, so their traces
# end as before. Passed on every OS anyway: the option belongs to the engine,
# and whichever plugin has a call in flight, the guest is the one that pays.
# `timing.budgets` adds it to the trace phase guard, which would otherwise kill
# DRAKVUF mid-wait.
#
# **The trace goes on during the wait.** syscalls' stop() leaves the hooks of its
# per-OS plugin in place until DRAKVUF exits (upstream too), so a Windows job can
# carry up to this many seconds of records past `-t` -- of the sample still
# running, which is real behaviour rather than noise.
PLUGIN_STOP_WAIT = 30

# The same wait when `procdump2` is selected, and procdump2's own deadline
# inside it (`--procdump-timeout`: seconds after it began stopping, at which
# it gives up what it has not started and cuts short what it is copying, then
# resumes what it suspended). At the end procdump2 dumps every process
# started during the analysis that is still running, one after another: a
# dump took 6 to 35 s on the Windows guest (job 295f5786, 2026-11-15), and in
# 30 s it finished none of them -- the sample, still running, was never
# dumped, so a report had no memory of it and a second run nothing to read.
# It takes the oldest first since drakvuf 2026-11-15 (the sample is), and
# this is time for the sample's and a few more. A ceiling again: a job whose
# dumps finish sooner ends sooner, and Linux's procdump2 copies without
# injecting and is done in seconds. The trace goes on during it (above).
PROCDUMP_STOP_WAIT = 120
PROCDUMP_STOP_TIMEOUT = 100


#: hidsim's own clicks, per guest, on top of the buttons it reads off the
#: screen. Windows: `--hid-random-clicks`, a click (one in two a double)
#: every few movements, at the top edge of the screen where on a desktop it
#: presses nothing (the fork's `hid_injection.cpp`). Samples check that a
#: hand is on the mouse: pafish waits three seconds each for a click and for
#: two within the double-click time, and without clicks of its own hidsim
#: gave neither (job 831d5f4c, 2026-11-15). Linux guests unchanged: GNOME's
#: top bar is where such a click would land.
HIDSIM_CLICKS: dict[TargetOs, list[str]] = {
    TargetOs.WINDOWS: ["--hid-random-clicks"],
    TargetOs.UBUNTU: [],
    TargetOs.ANDROID: [],
}


def plugin_stop_wait(plugins) -> int:
    """`--wait-stop-plugins` for a job with these plugins."""
    return PROCDUMP_STOP_WAIT if PROCDUMP2_PLUGIN in plugins else PLUGIN_STOP_WAIT

# `--fileextractor-timeout`: "Timeout (in seconds) to finish file extractions".
# Once fileextractor has been stopping this long it ends a Windows extraction at
# the return of its current injected call instead of injecting the next one, so
# it must run out before `PLUGIN_STOP_WAIT` does. Without it a large file still
# being copied outlasts any wait: Edge's msedge.dll did in 5 of 6 traces with
# every plugin, and DRAKVUF exited with the call in the guest (Dom0 2026-10-21).
# The file is then reported as a `Timeout` failure. Linux fileextractor injects
# nothing and does not read the option.
FILEEXTRACTOR_STOP_TIMEOUT = 20


def argv_trace(job: Job, component: str | None = None) -> list[str]:
    """The DRAKVUF invocation.

    Two execution paths, selected from the sample's bytes: an APK is LAUNCHED,
    already installed, via `am start -n`; anything else is executed through a
    guest shell that waits first.

    **The sample does not begin when the injection returns. It begins
    `LAUNCH_DELAY` seconds later**, because DRAKVUF arms its plugins after
    injecting and nothing records what the sample did in between -- see that
    constant, and the two `_*_launch` helpers for how each guest spends the
    wait. The APK path is the exception and says why inline.
    """
    mode = "shellexec" if job.target_os == TargetOs.WINDOWS else "execproc"

    # The cheapest evasion a sample tries is a CPUID for the hypervisor-present
    # bit; `cpuidmon` records the check. The answer is the one bare metal gives
    # on every guest: from its config where that clears the bit, from `-s`
    # (`TraceOptions.cpuid_stealth`) where it does not.
    stealth = ["-s"] if job.options.cpuid_stealth else []
    argv = [
        "drakvuf", "-r", str(job.profile), *stealth, "-d", str(job.domid),
        "-i", str(job.injection_pid), "-m", mode, "--parallel-events",
        "--sysret-mode", "kernel", 
    ]

    if job.kind is SampleKind.APK:
        if not component:
            raise ValueError(
                "an APK trace needs a launcher component; preconfig resolves "
                "it and a missing one means resolve-activity returned a "
                "diagnostic -- nothing should be executed"
            )
        # **No launch delay here, and that is a decision rather than an
        # omission.** The sample is not this process: `am` asks the activity
        # manager to start the activity and the app is forked from zygote
        # afterwards, so the sample's first instruction is already an `am`
        # startup plus an ART startup past the injection -- past arming without
        # help. Adding the shell would also undo a measured finding: a shell in
        # this window cost 1434 + 1546 + 1542 traced syscall events (2026-08-17)
        # out of a budget the launch was already failing to fit into, which is
        # what `test_the_traced_window_is_one_execve` pins.
        argv += ["-e", "/system/bin/am", "-f", "start", "-f", "-n",
                 "-f", component]
    else:
        argv += _launch(job)

    argv += job.options.drakvuf_flags()
    # With a launch slack, `-t` is the ceiling: sandboxd ends the trace
    # `timeout` seconds after the sample started (stages._await_trace).
    argv += ["-o", "json", "-t", str(job.options.timeout + job.options.launch_slack)]
    argv += ["--wait-stop-plugins", str(plugin_stop_wait(job.options.plugins))]
    for plugin in job.options.plugins:
        argv += ["-a", plugin]
    # The names are the postprocessing package's, not literals: its plugins
    # read DUMPS_DIR, and when these were spelled here by hand (2026-09-18)
    # `--memdump-dir` said `memdumps/` while the plugin read `dumps/`.
    argv += ["-D", str(job.result_dir / EXTRACTED_DIR),
             "--memdump-dir", str(job.result_dir / DUMPS_DIR)]
    if IPT_PLUGIN in job.options.plugins:
        # From `drakvuf --help` (operator-confirmed 2026-09-19):
        #   --ipt-dir <directory>   Where to store data recorded with Intel
        #                           Processor Trace
        #   --ipt-trace-os          Enable IPT tracing in ring 0
        #   --ipt-trace-user        Enable IPT tracing in ring > 0
        # Ring > 0 only: the sample's own code is what the trace is for, and
        # ring 0 would record the whole kernel under it. Only when the plugin
        # was selected -- an `--ipt-dir` with no `-a ipt` is a directory
        # nothing writes and compress_ipt would pack empty.
        argv += ["--ipt-dir", str(job.result_dir / IPT_DIR), "--ipt-trace-user"]
    # How many bytes of each message's payload unixsocketmon prints ("Max
    # message size (in bytes) to print", `drakvuf --help`). It does not limit
    # what the guest sends: `Size` is still the whole request, every buffer of
    # it, and only the printed `Value` is cut. DRAKVUF's default is 0, which
    # prints no payload at all. 2048 holds a request line and its headers, and
    # on the Ubuntu desktop's 2,300-4,900 messages a minute keeps the log
    # under ~20 MB a minute even if every one were full. Before drakvuf
    # bfab6ba the plugin hooked nothing on Ubuntu 22.04's kernel, and Size
    # was only the first buffer's length.
    if UNIXSOCKETMON_PLUGIN in job.options.plugins:
        argv += ["--unixsocketmon-max-size-print", "2048"]
    if FILEEXTRACTOR_PLUGIN in job.options.plugins:
        argv += ["--fileextractor-timeout", str(FILEEXTRACTOR_STOP_TIMEOUT), "--fileextractor-exclude-list",  (Path(__file__).parent.absolute() / "data" / "fileextractor-exclusions.txt").as_posix()]
    if MEMDUMP_PLUGIN in job.options.plugins or APIMON_PLUGIN in job.options.plugins or RPCMON_PLUGIN in job.options.plugins:
        argv += ["--dll-hooks-list", (job.hooks_list or STATIC_HOOKS[TargetOs.WINDOWS]).as_posix()]
    # libmon's own option and its own file. **Not `--dll-hooks-list`**: the
    # grammar is the same but the first field is a shared object rather than
    # a DLL, and pointing libmon at `hooks.txt` would match nothing on a
    # Linux guest while looking like it was configured. Without the list the
    # plugin loads and does nothing at all (its README says so), so the two
    # always travel together.
    if LIBMON_PLUGIN in job.options.plugins:
        argv += ["--so-hooks-list", (job.hooks_list or STATIC_HOOKS[job.target_os]).as_posix()]
    # The environment variables procmon prints at each exec. Without a list
    # it prints LD_PRELOAD, PWD and OLDPWD only (`configure_filter` in
    # procmon/linux.cpp), and a list REPLACES those, so the file names them
    # too. The rest are what Falco's rules test (`proc.env icontains
    # GLIBC_TUNABLES`, `... HTTP_PROXY`): a variable outside the list is
    # unknown to those rules, not unset. One name per line and nothing
    # else -- DRAKVUF reads every line, a comment included, as a name. Only
    # Linux procmon reads it; Windows procmon ignores the option.
    if PROCMON_PLUGIN in job.options.plugins:
        argv += ["--procmon-envs-list", PROCMON_ENVS_LIST.as_posix()]
    # procdump2 dumps the injected process's whole memory when the trace ends
    # (`main.cpp`: procdump_on_finish = injected_pid), and needs somewhere to
    # put it: without --procdump-dir it has no output at all. Compressed,
    # because a GUI process's memory runs to hundreds of MB against the job's
    # 4 GiB result budget. `stages._trace` creates the directory.
    #
    if PROCDUMP2_PLUGIN in job.options.plugins:
        argv += ["--procdump-dir", str(job.result_dir / PROCDUMPS_DIR), "--compress-procdumps",
                 "--procdump-timeout", str(PROCDUMP_STOP_TIMEOUT)]
        # Also what started during the trace and is still running when it
        # ends ("Dump new processes on finish", `drakvuf --help`): the sample
        # is the injected shell's CHILD on Windows, and a bot's workers
        # outlive the process that was injected, so without this the one
        # process worth a dump was the one never dumped (a RAT and a bot,
        # 2026-11-12). Every new process of the guest is dumped; only the
        # sample's are uploaded (`postprocessing/procdumps`).
        argv += ["--procdump-new-processes-on-finish"]
    # hidsim alone moves the mouse. With this it also reads the screen (the
    # frame QEMU dumps, not the guest's memory, so the same on every guest)
    # and presses a button whose text is one it knows -- OK, Next, Install,
    # Run -- which is where a sample waiting on a dialog spent its whole
    # trace. Upstream's monitor ran on Windows 7 only and turned itself off
    # elsewhere without a word; ours is `gui/screen_buttons.cpp` in the fork.
    # A DRAKVUF built without the OCR library says so and moves the mouse.
    # Run on Dom0 2026-11-15 (job 831d5f4c, pafish): the pointer moved, but
    # bold button text was unreadable to the OCR mask and a console's "OK"
    # lines were pressed instead -- fixed in the fork the same day, not yet
    # re-run on a guest.
    if HIDSIM_PLUGIN in job.options.plugins:
        argv += ["--hid-monitor-gui"] + HIDSIM_CLICKS[job.target_os]
    for option, name in SYMBOL_PROFILES[job.target_os]:
        argv += [option, str(job.profile.parent / name)]
    return argv


def argv_tcpdump(job: Job, bridge: str, dest: Path) -> list[str]:
    """Capture on the clone's own VLAN sub-interface.

    `-U` so packets are written as they arrive: without it a trace that ends
    abruptly loses whatever is still in the buffer, which is the traffic
    closest to whatever ended it.
    """
    return ["tcpdump", "-i", f"{bridge}.{job.vlan}", "-n", "-U",
            "-w", str(dest)]


# --- component validation ----------------------------------------------------

def component_is_launchable(component: str) -> bool:
    """`<package>/<activity>`, and nothing else.

    Guest-derived and therefore untrusted -- an APK chooses its own package and
    activity names. It reaches `execve` as a single argv element so nothing
    re-parses it, but a value that is not a component means `resolve-activity`
    returned a diagnostic and there is nothing to launch.

    `$` is admitted because an inner class is a legitimate launcher activity.
    """
    # The empty string is rejected by the slash count -- it has none -- so
    # there is no separate `if not component` test. There was one, after this
    # line and therefore unreachable; a reader who adds one back should put it
    # first or not at all.
    if component.count("/") != 1:
        return False
    allowed = set("abcdefghijklmnopqrstuvwxyz"
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "0123456789._/$-")
    return all(c in allowed for c in component)
