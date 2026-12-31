"""**The source of truth for this Dom0. Edit this file to tune the host.**

Everything below is a value an operator may reasonably need to change for their
own environment. It is plain Python with no framework: read it top to bottom,
change a value, restart `sandboxd`.

## What lives here, and what does not

**Here:** facts about the machine and the lab — the volume group, the bridges,
the CPU partition, filesystem paths, sizing constants. These are committed,
reviewed, and identical for every process on the host.

**Not here: secrets and endpoints.** `WORKER_TOKEN`, `SANDBOXD_API`,
`SANDBOXD_TOTAL_MIB` and the TLS paths come from the process environment, via
`/etc/sandboxd/sandboxd.env`. A token in a git-tracked file is a token in every
clone of the repository, and the memory budget deliberately has **no default**
at all — there is no safe guess for how much memory a Dom0 may hand to malware.
`Settings.from_env` in `daemon.py` reads those and refuses to start without
them.

**Not here either, since 2026-11-03: the values that belong to ONE
Dom0** — where the checkout is, which user the analysis guests run as, the
PID each guest's injection anchors on, and how long the injections may take.
Those come from the same environment file (`SANDBOXD_REPO_ROOT`,
`SANDBOXD_ANALYSIS_USERNAME`, `SANDBOXD_INJECTION_PID_*`,
`SANDBOXD_INJECTION_HEADROOM`); the assignments below are the defaults a fresh
checkout has. Until then `make sandboxd` and `make setup_hooks_*` wrote them
into this tracked file with `sed -i`, which dirtied Dom0's checkout on every
deploy and could leave `INJECTION_PID_WINDOWS = ` with nothing after it.

## This file feeds two things that are not Python

`automation/platform.env` is sourced by `network-setup.sh`, and `misc/*.cfg`
are Xen configs. Neither can import Python, so both are **generated from the
values below**:

    scripts/gen-xen-configs.py            # rewrite them
    scripts/gen-xen-configs.py --check    # exit 1 if either has drifted

`sandboxd/tests/test_xen_configs.py` fails until they agree, so editing a
generated file by hand is reverted on the next run. **Change it here.**

The reason for that direction, rather than reading the env file: one source has
to win, and disagreement between the shell pipeline and `sandboxd` about
`ANALYSIS_BRIDGE` is not a loud misconfiguration. It is a clone attached to a
bridge carrying no isolation rules, which looks exactly like a working analysis.
"""

from __future__ import annotations

import os
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    """An integer host value from the environment, or the default.

    Empty counts as unset, so a rendered `NAME=` line is the default rather
    than a crash; anything else that is not an integer stops the daemon at
    import with the variable named, which is where a typo in
    /etc/sandboxd/sandboxd.env should surface -- not in the first job.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        raise SystemExit(
            f"sandboxd: {name}={raw!r} is not an integer "
            f"(/etc/sandboxd/sandboxd.env)") from None

REPO_ROOT = Path(__file__).resolve().parents[1]


# ===========================================================================
# Storage
# ===========================================================================

#: LVM volume group holding the golden images, the sandbox templates and every
#: per-clone copy-on-write snapshot. One VG per host.
#:
#: A dash in the name is escaped by device-mapper as a double dash, so
#: `vg-root` appears as `vg--root-*` under `/dev/mapper` and in `grub.cfg`.
#: That has already produced a false-negative grep during the migration; see
#: docs/TROUBLESHOOTING.md. A name with no dash would have avoided it.
VG_NAME = "vg-root"


# ===========================================================================
# Networking
# ===========================================================================

#: The analysis bridge. VLAN sub-interfaces `<bridge>.<vlan>` are created on it,
#: one per clone slot, and every isolation rule matches the `<bridge>.+`
#: wildcard rather than anything guest-specific.
#:
#: Nothing creates the bridge itself -- `ovs-vsctl add-br xenbr1` is a one-time
#: install step, and `network-setup.sh` fails with a message naming that step if
#: it is absent.
ANALYSIS_BRIDGE = "xenbr1"

#: The uplink to the Internet. Clone egress is narrowed to this interface:
#: traffic out of a VLAN sub-interface to anywhere else is dropped, which is
#: what stops clone-to-clone and clone-to-LAN traffic.
UPLINK_BRIDGE = "xenbr0"

#: First two octets of the per-VLAN gateway scheme, `<prefix>.<vlan>.1/24`. The
#: third octet IS the VLAN id, which is why a clone count above 255 is rejected.
#:
#: This is NOT the RFC1918 range used in the isolation drop list. That list
#: covers 172.16.0.0/12 among others and is about what a clone may *reach*, not
#: where its own gateway lives. The two are independent.
SUBNET_PREFIX = "172.16"


# ===========================================================================
# CPU partition
# ===========================================================================
#
# **Xen sees 24 online pCPUs, not 32.** `smt=0` parks all eight P-core
# siblings, leaving 8 P-cores as the EVENS 0,2,4,6,8,10,12,14 and 16 E-cores
# as 16-31.
#
# **That is the trap.** A range resolves against ONLINE pCPUs, so the
# nested-era `cpus="6-11"` silently meant {6,8,10} -- three cores, all three
# of them Dom0's, with clones sharing every core with the DRAKVUF event loop.
# Enumerate P-cores explicitly. Ranges are safe only across 16-31, where no
# sibling is parked. Confirm the online set with `xl cpupool-list -c`.
#
# The split is the hardware boundary, adopted 2026-08-31: Dom0 and DRAKVUF on
# the fast cores, guests on the slow ones. Defensible because
# docs/runbooks/12-baremetal-trial.md F7 measured clone vCPUs paused ~93% of
# wall time, and H2 measured clones on E-cores at -0.5% against the P-core
# baseline -- inside the 0.6% run-to-run spread, so no measurable cost. C3a's
# 1.7x E-core figure is a busy loop and does not transfer to a mostly-paused
# guest.

#: Dom0's own pCPUs. **Recorded, not applied.** Dom0's affinity comes from
#: `dom0_max_vcpus` and `dom0_vcpus_pin` on the Xen boot line, which lives in
#: `/etc/default/grub.d/` on the host and is not in this repository. This value
#: exists so the whole partition is readable in one place and a reviewer can
#: check the boot line against it.
#:
#: `dom0_vcpus_pin` hands Dom0 the first N ONLINE pCPUs, so `dom0_max_vcpus=8`
#: yields exactly the eight evens below. **Verify with `xl vcpu-list 0` after
#: any change**: FINDING C-1 records the sixth pin silently not taking on a
#: sparse online set, leaving one vCPU floating onto another's core.
DOM0_PCPUS = "0,2,4,6,8,10,12,14"

#: Analysis clones, written into `misc/*_sandbox.cfg`. All clones share this
#: set; it is not divided per slot and does not need to be, because memory
#: binds concurrency long before cores do.
#:
#: **Not in force** (2026-12-28): clones are restored with the configs that the
#: Makefile writes (`resources.template_config`), without a `cpus` line, so they
#: run on any pCPU.
CLONE_PCPUS = "16-27"

#: The platform DomU, written into `misc/xen-vms/platform.cfg`. Disjoint from
#: `CLONE_PCPUS` on purpose: it is a long-running service and clones are
#: transient, so overlapping would put analysis load on the domain that records
#: the analysis.
PLATFORM_PCPUS = "28-31"


# ===========================================================================
# Filesystem paths on Dom0
# ===========================================================================

#: Where the repository is checked out on Dom0. Scripts resolve their own
#: location at runtime, so this only matters to paths built from it: the
#: LibVMI profiles, the guest configs and the saved states. From
#: `SANDBOXD_REPO_ROOT` when set (see the module docstring).
DOM0_REPO_ROOT = Path(os.environ.get("SANDBOXD_REPO_ROOT") or "/root/drakvuf-multios-sandbox")

#: Samples are staged here before injection, and results collected here after.
#: Both are Dom0-side; nothing under them is ever visible to a guest.
STAGING_DIR = Path("/var/lib/sandboxd/staging")
RESULTS_DIR = Path("/var/lib/sandboxd/results")

#: Per-clone Xen configs are written here. `/tmp` is deliberate -- they are
#: regenerated per run and must not survive a reboot.
CONFIG_DIR = Path("/tmp")


# ===========================================================================
# Sizing and timing
# ===========================================================================

#: Added to a domain's `memory =` to get what it actually costs the host.
#:
#: **The overhead is unresolved and this is a guard, not a measurement.** Two
#: observations from the same lab disagree: 112 MiB measured directly, against
#: ~2063 MiB consumed for a 2048 MiB clone. Neither is wrong on its face -- the
#: methods differ and nobody has reconciled them. Both numbers are recorded
#: here, rather than in a runbook, because the next person to tune this down
#: needs to know the figure is contested.
#:
#: **Set above the measurement, not to it.** The failure modes are asymmetric:
#: over-reserving costs a little idle RAM, under-reserving overcommits the host
#: and the symptom is a clone failing to restore under memory pressure, not a
#: number anyone reads. One measurement of one clone is not a distribution.
#:
#: A second Dom0 needs its own pass -- capacity is a property of the machine
#: even when the overhead is a property of Xen. A Windows clone's overhead has
#: never been observed at all.
DOMAIN_OVERHEAD_MIB = 150

#: How often the daemon renews a job lease. Well inside the platform's
#: `LEASE_SECONDS=120`, so two consecutive failures still leave margin.
HEARTBEAT_INTERVAL = 20.0

#: Live console relay, off unless explicitly enabled. This is a **Dom0-side
#: kill switch** independent of the platform's own `CONSOLE_ENABLED`: an
#: operator can refuse sessions on this host without touching the platform.
#:
#: Off by default, and it really is off -- it read `True` with no override at
#: all until 2026-08-27, so a host opened a relay socket per analysis with no
#: way to stop it short of editing this file. Overridable at runtime with
#: `SANDBOXD_CONSOLE_ENABLED`, because turning it off is an emergency action.
CONSOLE_ENABLED = False

#: Screenshots of every clone's console (DRAFT-054), ON by default -- the
#: operator's decision, 2026-10-30. Read from Dom0's loopback with nothing in
#: the guest and nothing listening anywhere, so unlike the console it widens no
#: surface; what it costs is Dom0 CPU per frame and up to SCREENSHOT_MAX_BYTES
#: of each job's result budget. `SANDBOXD_SCREENSHOTS_ENABLED=0` turns it off.
SCREENSHOTS_ENABLED = True

#: Keep each job's results directory after its upload succeeded. OFF: once the
#: platform has accepted `/complete`, every file the run produced is in the
#: object store and the Dom0 copy is deleted (operator, 2026-11-01).
#: `SANDBOXD_KEEP_RESULTS=1` keeps them -- for a verification runbook that
#: reads them on Dom0, or for debugging. A run that did NOT upload everything
#: is kept regardless; see `stages.Analysis._remove_results`.
KEEP_RESULTS = False

#: MiB one run may write before it is ended with what it has, and said so on
#: the job (sandboxd/disk.py). Each has a `SANDBOXD_` variable of its name; 0
#: removes it.
#:
#: The trace: the largest one so far, 20 minutes of Windows on 2026-11-02, left
#: 6.8 GB of plugin logs. A sample that only makes calls writes 29 MiB/s
#: (2026-12-24), 34 GiB in those 20 minutes. The capture: half a gigabyte under
#: the 4 GiB the platform takes as one artifact, past which it refuses the
#: upload and the job fails. The run's whole directory: the two, the 4 GiB
#: DRAKVUF extracts at most, and as much again of process dumps, which nothing
#: else bounds.
TRACE_MAX_MIB = 12 * 1024
CAPTURE_MAX_MIB = 3584
JOB_MAX_MIB = 24 * 1024

#: MiB free under RESULTS_DIR without which no job is claimed: a run at its
#: limit. A run in progress is ended when a third of it is left beside the room
#: postprocessing needs, for this run and for those beside it. Dom0 had 81 to
#: 87 GB free of 246 on 2026-12-03.
MIN_FREE_MIB = 24 * 1024

#: MiB free in the thin pool of VG_NAME without which no job is claimed; a run is
#: ended at half of it, and at a quarter no longer waited for. A clone is a
#: snapshot of a 1 TiB volume and nothing else bounds what its sample writes:
#: 2 GiB in 25 s (2026-12-24). The platform's volumes are in the same pool, and
#: a full pool gives them I/O errors that stay after there is room again. The
#: pool had 1,240 GiB free of 1,417 that day.
MIN_FREE_POOL_MIB = 100 * 1024

#: What stays on Dom0 of runs that were not uploaded whole, and of every run
#: with KEEP_RESULTS: MiB in all and days, the oldest going first. 30 days is
#: how long the platform keeps a job. `SANDBOXD_KEPT_MAX_MIB`, `_DAYS`. Without
#: KEEP_RESULTS they also go, the oldest first, when MIN_FREE_MIB is not free
#: for the next job and no job runs.
KEPT_RESULTS_MAX_MIB = 40 * 1024
KEPT_RESULTS_MAX_DAYS = 30

#: Seconds between frames. Fixed rather than adaptive: every frame is kept and
#: named by its tick, so elapsed time is `tick * interval` and playback at this
#: interval is real time (sandboxd/screenshots.py).
SCREENSHOT_INTERVAL = 2.0

#: Seconds a lease may ask the trace to run, inclusive: the platform's
#: `catalogue.MAX_TRACE_TIMEOUT`, which it enforces on submission, enforced
#: again on this side because the lease is only the platform's word. A
#: platform bug or compromise that said 10000000 would hold a VLAN and the
#: clone's memory until the reaper noticed (review L-3, 2026-11-04). 0 means
#: the measured default (`stages._trace_options`).
TRACE_TIMEOUT_MAX = 1200

#: Ticks before capture stops: 25 minutes at 2 s. The trace timeout is at most
#: 1200 s (the platform's `catalogue.MAX_TRACE_TIMEOUT`, 600 until 2026-11-02,
#: when this was 450) and preconfig adds minutes at most, so a run reaching this
#: is pathological -- and the frames are still inside the platform's 1024
#: artifact cap, behind every other artifact (stages._collect).
SCREENSHOT_MAX_FRAMES = 750

#: Bytes of PNG per job before capture stops: every tick of the longest run at
#: 1920x1080, where a desktop with a wallpaper is 1.6 to 1.8 MB a frame. It was
#: 256 MiB until 2026-12-23, when a 22-minute job's strip ended after five and a
#: half. It bounds a guest drawing noise, so that frames are not what pushes a
#: job over its 8 GiB result budget, where a 413 would fail it: the largest job
#: so far had 5.2 GiB with its frames.
SCREENSHOT_MAX_BYTES = 1536 * 2**20

#: MiB a submitted ZIP or 7z may unpack to (sandboxd/unpack.py): the platform's limit
#: for a sample, `MAX_SAMPLE_BYTES`. Dom0 holds it twice for the job, packed
#: and as the tar the guest gets, and the guest once.
ARCHIVE_MAX_MIB = 1024

#: MiB the postprocessing child may allocate -- `RLIMIT_DATA`, set by
#: `sandboxd/postprocessing/__main__.py` before it imports a plugin. 0 removes
#: the limit. Overridable with `SANDBOXD_POSTPROCESS_MAX_MIB`.
#:
#: **Why there is a limit at all** (Dom0, 2026-11-02 19:55). After a
#: 20-minute trace the daemon itself reached 6.7 GiB of anonymous memory on a
#: Dom0 with 7.9 GiB and was killed by the kernel's OOM killer, with every
#: clone's bookkeeping: capa and falco each build the whole in-scope log in
#: memory, and until 2026-11-03 they did so inside the daemon's own process.
#: The job's lease had lapsed half an hour earlier -- the process spent that
#: time swapping, and a thread that is faulting pages does not get to send a
#: heartbeat -- so the platform reaped the job at 19:26 and the kill came at
#: 19:55. TROUBLESHOOTING, "`sandboxd` disappears after a long trace".
#:
#: So the heavy passes run in a child with a hard allocation limit, and an
#: overrun becomes a `MemoryError` inside ONE plugin -- caught, logged, the
#: next plugin runs -- instead of a dead daemon. The number: Dom0 has 8192 M
#: (`dom0_mem`), two jobs at a time means two children can run at once, and
#: DRAKVUF, tcpdump, the page cache and the daemon need the rest, so 2 x 3072
#: leaves about 2 GiB. Two is what memory admits on this host, whatever
#: SANDBOXD_MAX_CLONES says: guests have 8192 MiB, and a job holds its memory
#: until its postprocessing is over. A host that admits more, with smaller
#: guests or more memory, lowers it. The
#: cost of a limit that is too low is a job without `cape_results.json`,
#: with the error in its manifest notes -- never a lost trace.
POSTPROCESS_MAX_MIB = 3072

#: MiB one `drakvuf` or `injector` may allocate -- `RLIMIT_DATA`, set on each by
#: sandboxd/runner.py. 0 removes the limit. Overridable with
#: `SANDBOXD_ENGINE_MAX_MIB`.
#:
#: What these two hold in memory follows what the guest does, and audit run 3
#: found five ways for a sample to have it grow without an end. Those are the
#: engine's to close; this is for the next one: a trace that ends early and says
#: so (`stages._ran_out_of_memory`) in place of a Dom0 whose kernel chooses what
#: to kill. A job is traced or postprocessed and never both, so under
#: POSTPROCESS_MAX_MIB this takes nothing from the arithmetic above.
#:
#: The guest's pages do not count: they are shared mappings of foreign memory,
#: which RLIMIT_DATA leaves out and RLIMIT_AS would not. Thread stacks do, 8 MiB
#: each. Measured on 2026-12-29 (`VmData`): drakvuf 290 MiB on Windows with
#: every plugin of the default set and 670 on Ubuntu with a sample that forks
#: 300 times, injector 600 on Ubuntu. 2048 is three times the highest.
ENGINE_MAX_MIB = 2048


# ===========================================================================
# Egress -- where a clone's traffic goes (DRAFT-057)
# ===========================================================================
#
# **This host declares what it can offer; the platform offers only that.** A
# mode the host does not declare cannot be selected in the UI, cannot be
# submitted through the API, and would be refused here if it somehow arrived.
# That chain is what keeps `direct` off the web entirely.
#
# `offline` is not listed and never needs to be. It is the absence of a rule,
# so every host can always provide it and nothing can fail to install it -- see
# sandboxd/egress.py.

#: How long an `iptables` call waits for the xtables lock before giving up.
#:
#: **Every egress rule carries this, and the teardown path is why.** Several
#: worker threads apply and revoke rules at once, and `network-setup.sh` fires
#: dozens more when it is re-run; without a wait, the loser of a collision
#: exits 4 ("Another app is currently holding the xtables lock"). On the APPLY
#: path that is survivable -- `check=True`, so the job fails and no clone runs
#: with a half-built mode. On the REVOKE path it was not: those calls are
#: unchecked by necessity, because most of them fail legitimately when there
#: was nothing to remove, so a lock collision was indistinguishable from the
#: normal case and left a live permit behind.
#:
#: Bounded rather than a bare `-w`, which waits forever: teardown would then
#: stall until `timing.CLEANUP_BUDGET` killed it, twelve times over. Five
#: seconds is far longer than any rule edit here takes and still an order of
#: magnitude inside that budget.
#:
#: `-w <seconds>` needs iptables >= 1.6.0 (2016). Dom0 is Ubuntu 24.04
#: (kernel 6.8.0-138, CURRENT-STATE.md §1, confirmed 2026-08-28), which ships
#: 1.8.10.
IPTABLES_WAIT_SECONDS = 5

#: Whether this host will NAT clones out its OWN uplink.
#:
#: **On this deployment the uplink is a residential line**, which is the whole
#: reason DRAFT-057 exists: the binding constraint on detonating real malware
#: is the ISP's acceptable-use terms, enforced with no prosecutor by a party
#: that already knows the subscriber. Roadmap risk #13.
#:
#: So this is off, and turning it on is a deliberate act by someone at the
#: host with `SANDBOXD_ALLOW_DIRECT=1`. It exists for one purpose: reproducing
#: the pre-2026-08-31 behaviour that the evidenced Ubuntu pipeline was measured
#: on, so that a regression run compares like with like. It is not a
#: convenience for getting a sample online.
ALLOW_DIRECT = False

#: Tor's transparent-proxy ports. Every analysis VLAN has a tor of its own
#: (sandboxd/tor.py), which listens on these numbers plus the VLAN:
#: 19001..19254 for TCP and 19501..19754 for DNS (`egress.tor_ports`).
#:
#: **They appear in three places and all three must agree**: here, in
#: `automation/drakvuf-tor@.service`, and in `network-setup.sh`'s DROP rules
#: (which are literals, because that script cannot import Python). Changing one
#: alone gives a clone whose TCP is redirected to a port nothing listens on --
#: every connection is refused, and the report reads as a sample that tried to
#: talk and got nowhere. `sandboxd/tests/test_tor_per_vlan.py` runs the unit's
#: command, so the divergence fails a test instead of an analysis.
#:
#: Not 9040/9053, which one tor for all clones had until 2026-12-25: such a
#: tor left running on a Dom0 cannot be mistaken for a VLAN's own. Below 32768
#: for the reason at FAKENET_DNS_PORT.
TOR_TRANS_BASE = 19000
TOR_DNS_BASE = 19500

#: FakeNet-NG's proxy listeners, as `automation/fakenet.ini` configures them.
#: Both TCP and UDP use 38926, which is FakeNet's own default.
#:
#: This is the CATCH-ALL, and pointing everything at it is what stops our rules
#: carrying a copy of FakeNet's port table. The proxy identifies the protocol
#: from the content and hands off to the right listener, so one redirect rule
#: covers every port a sample might pick -- including the unusual ones malware
#: actually uses. Enumerating 80, 443, 25, 21, 110, 6667 in our chains instead
#: would be a second copy of a list that lives in FakeNet's config, free to
#: drift, with "the sample's traffic was silently unanswered" as the symptom.
#:
#: The mechanism is OUR redirect rule and nothing else. `RedirectAllTraffic`
#: and `DefaultTCPListener` in fakenet.ini describe the same intent, but they
#: are read only by FakeNet's diverter, which `DivertTraffic: No` means we
#: never start. Treating them as the cause would be a trap: they can be right
#: while the behaviour is absent, and they were, before this rule existed.
#: 38926 is FakeNet's own default, kept so its documentation still reads true.
#: Note it sits INSIDE `ip_local_port_range` (32768-60999) and its listener
#: sets no SO_REUSEADDR, so one of Dom0's own outbound connections holding it
#: at startup would fail the bind and exit FakeNet. Not observed, low
#: probability, and the symptom is the same `[Errno 98]` documented for the DNS
#: port -- so look here before assuming a config error.
FAKENET_PROXY_PORT = 38926

#: DNS is redirected to FakeNet's DNS listener DIRECTLY rather than through the
#: proxy above. One extra rule, and it buys certainty about the single most
#: load-bearing protocol in a sandbox: a sample that cannot resolve its C2
#: domain does nothing at all, and the report looks like a dud sample rather
#: than a broken responder.
#:
#: NOT 53, and that is settled rather than provisional. FakeNet's DNS listener
#: binds 0.0.0.0 and its UDP server sets no SO_REUSEADDR, so systemd-resolved's
#: stub on 127.0.0.53 wins the port -- confirmed on Dom0 2026-09-01,
#: `[Errno 98] Address already in use`, and a listener that cannot bind exits
#: the whole of FakeNet.
#:
#: **Only the redirect TARGET moves.** The rule still matches the guest's
#: `--dport 53`; nothing in the guest sees this number, and no preconfig script
#: changes. `egress._argv_apply_simulated` is the only reader.
#:
#: 5300 rather than something near 38926 because `ip_local_port_range` starts
#: at 32768: a port inside it can be held by one of Dom0's own outbound
#: connections at the moment FakeNet starts, which would be the same fatal bind
#: failure arriving intermittently. Anything chosen here should stay below
#: 32768 for that reason.
FAKENET_DNS_PORT = 5300

#: Exits this host can route through, as `name -> {mode, interface, country,
#: caveats}`. `egress.available_exits` reads this and nothing else; what it
#: returns is what the platform offers a submitter, so an exit absent here is
#: unselectable with no second switch to disagree.
#:
#: **There used to be two of these**: an empty one, declared earlier in the
#: file under a comment saying "empty until an exit exists", and this one,
#: which actually binds. The first was dead from the moment the second was
#: written and it was the one a reader met first, so the file documented the
#: opposite of its own state. One assignment, carrying all of the guidance,
#: is what stops that recurring.
#:
#: **A `routed` entry must not be added before its kill-switch has been proven
#: by packet capture.** DRAFT-057 makes that a precondition of the mode being
#: usable, and declaring it here is what makes it selectable -- so adding the
#: entry IS the claim that the capture was taken. The check is the operator's;
#: no code here can verify a capture.
#:
#: Peers are configuration, NEVER a submitter-supplied endpoint. A submitter
#: naming a tunnel endpoint would be choosing where Dom0 sends traffic, which
#: is a different feature with a different threat model.
#:
#: **The caveats are not decoration.** They are what makes the report say "SMTP
#: was blocked upstream" instead of showing nothing and letting a reader
#: conclude the sample was quiet. Tor's default exit policy rejects 25 and 445
#: among others, and it carries TCP only -- so a run that observed no UDP
#: observed nothing about whether the sample uses UDP.
#:
#: A declaration here is a statement of intent rather than a promise the daemon
#: takes on trust: `tor` is withheld automatically when no VLAN has a tor of its
#: own running, `simulated` when nothing answers on FAKENET_PROXY_PORT, and
#: `routed` when its interface has no tunnel. Offering a mode whose responder
#: is down would produce an analysis that reports a sample which could not
#: connect, which is the false negative this whole file exists to avoid.
#:
#: `tor-default` below needs `automation/drakvuf-tor@.service` and
#: `automation/torrc` installed (`make sandboxd`); sandboxd starts one tor per
#: VLAN from them. Until then the entry stays and the exit is simply not offered.
EXITS: dict[str, dict] = {
    "tor-default": {
        "mode": "tor",
        "caveats": ["tcp-only", "smtp-blocked-upstream",
                    "smb-blocked-upstream"],
    },
    # `tls-untrusted-cert` is not optional on a `simulated` exit. The responder
    # mints its certificate from an ephemeral CA the guest has never trusted,
    # so a sample that validates refuses the handshake and its HTTPS never
    # reaches a listener -- observed on Dom0 2026-09-01. Without the string the
    # report shows a sample that did nothing rather than one whose encryption
    # was refused. `sandboxd/tests/test_egress.py` fails if it is omitted.
    "sim-local": {
        "mode": "simulated",
        "caveats": ["no-real-internet", "tls-untrusted-cert"],
    },
}


# Routed and direct maximum values

#: Per-clone egress throttles of `direct` and `routed`. DRAFT-057 Phase 5. `tor`
#: and `simulated` have the RESPONDER_* ones below, of which the byte rate is this one.
#:
#: **UNMEASURED.** These four numbers are guesses; no benign baseline has been
#: taken. Runbook 15 step 4 is what replaces them with measured values, and the
#: measured figure belongs in this comment beside the chosen one.
MAX_NEW_CONNS_PER_SEC = "20/sec"

#: Packet-mode burst. The module default is 5, which is far below any real
#: traffic pattern -- a page load opens more than five connections at once --
#: so this must stay explicit.
MAX_NEW_CONNS_BURST = "40"

#: Byte mode: `mb/s` is MEGABYTES, so this is ~50 Mbit/s, not 6.
MAX_EGRESS_RATE = "6mb/s"

#: The floor for the rate above, roughly one second at the cap. **These two
#: move together**: raise the rate without raising this and iptables refuses
#: the rule at install time ("burst cannot be smaller than 12583664b" for
#: 12mb/s). That failure lands on Dom0, not in the test suite.
MAX_EGRESS_RATE_BURST = "6291824b"

#: Parallel connections, not new ones -- `connlimit` counts open conntrack
#: entries per source. This is the cap that bounds horizontal scanning, which
#: shows up as hundreds of simultaneous half-open SYNs.
MAX_PARALLEL_CONNS = "50"

#: The bounds for `tor` and `simulated`, which end in a process on Dom0: one
#: FakeNet for all clones, one tor for each VLAN (2026-12-24). They keep one
#: clone from using up what the others need, and are not meant to shape a
#: sample's traffic: what they drop is still in the capture. FakeNet stops at
#: 1,021 connections (its limit of 1,024 open files); a clone that held them
#: left another waiting 8 s for a page, and with a parallel limit there was no
#: wait. tor keeps 2.4 KB for every name it is asked for until it restarts, and
#: one clone asked for 489,000 in a minute. That one is not held by the rate,
#: which counts new flows: its queries came from one UDP port. What holds it is
#: that its tor is its own, with a memory limit (automation/drakvuf-tor@.service).
#:
#: The bytes are those a clone SENDS, all its connections together, and are the
#: limit of the forwarding modes (MAX_EGRESS_RATE). Only a large upload meets it:
#: FakeNet's proxy takes about 5 MB/s from one connection (2026-12-29, 1 MB/s before
#: change 9 of automation/fakenet-divert-no.patch), and tor is slower. Whatever is
#: dropped is sent again by TCP, so such an upload takes longer and is complete.
RESPONDER_RATE = MAX_EGRESS_RATE
RESPONDER_RATE_BURST = MAX_EGRESS_RATE_BURST
RESPONDER_NEW_CONNS_PER_SEC = "50/sec"
RESPONDER_NEW_CONNS_BURST = "200"
RESPONDER_PARALLEL_CONNS = "128"

#: The PID each guest's injection anchors on -- valid only for the saved state
#: it was read from, and a stale one fails SILENTLY (`injector` attaches to
#: whatever it is handed; stages.Config has the full case). Ubuntu anchors on
#: PID 1 by design. `make setup_hooks_windows` reads the Windows one from the
#: running template and writes it to /etc/sandboxd/sandboxd.env as
#: `SANDBOXD_INJECTION_PID_WINDOWS`; Android's is re-derived after every
#: re-save of its state. The 1s here are the defaults of a checkout that has
#: not been set up, which `daemon._pipelines` treats as "offered".
INJECTION_PID_UBUNTU = _env_int("SANDBOXD_INJECTION_PID_UBUNTU", 1)
INJECTION_PID_WINDOWS = _env_int("SANDBOXD_INJECTION_PID_WINDOWS", 1)
INJECTION_PID_ANDROID = _env_int("SANDBOXD_INJECTION_PID_ANDROID", 1)

#: The PID Windows' NETWORK step anchors on -- `services.exe`, not the
#: `explorer.exe` above. `netsh` needs an administrator token and explorer runs
#: as the analysis user at Medium integrity, so from it `netsh` printed "The
#: requested operation requires elevation" and every clone kept DHCP and a
#: 169.254 address (2026-11-11; stages.Config.netcfg_pids has the measurement).
#: Same lifetime as the others: valid for the saved state it was read from,
#: written by `make setup_hooks_windows`. Its name keeps the
#: `SANDBOXD_INJECTION_PID_` prefix so `make sandboxd` carries it over with them.
INJECTION_PID_WINDOWS_NETCFG = _env_int("SANDBOXD_INJECTION_PID_WINDOWS_NETCFG", 1)

#: The display card a Windows analysis can ask for (`Lease.use_gpu`), as
#: `<bus>:<device>.<function>@<guest slot>` per function, comma-separated:
#: `01:00.0@4,01:00.1@5` is the GTX 970 and its HDMI audio where the golden image
#: installed them. Empty: this host offers none. Parsed by
#: `passthrough.configured`; docs/architecture/gpu-passthrough.md.
PASSTHROUGH_WINDOWS = os.environ.get("SANDBOXD_PASSTHROUGH_WINDOWS") or ""

#: explorer.exe and services.exe in the state those analyses are restored from,
#: `state/windows_gpu_sandbox.bak`, as the two above are in windows_sandbox.bak.
#: `make setup_hooks_windows_gpu` writes all three. 0: there is no such state.
INJECTION_PID_WINDOWS_GPU = _env_int("SANDBOXD_INJECTION_PID_WINDOWS_GPU", 0)
INJECTION_PID_WINDOWS_GPU_NETCFG = _env_int("SANDBOXD_INJECTION_PID_WINDOWS_GPU_NETCFG", 0)

#: Seconds that all injections of a job have together before its sample starts,
#: beside the waits that are deliberate (`timing.budgets`). 60 is what the lab's
#: host works with, and the least: Windows' network step took 19 s of it there,
#: and Ubuntu's PID 1 up to 26 s to be scheduled for one injection. A host with
#: fewer or slower CPUs may need more: INJECTION_HEADROOM in `Makefile.local`,
#: which `make sandboxd` renders.
INJECTION_HEADROOM = _env_int("SANDBOXD_INJECTION_HEADROOM", 60)
if INJECTION_HEADROOM < 60:
    raise SystemExit(
        f"sandboxd: SANDBOXD_INJECTION_HEADROOM={INJECTION_HEADROOM} is too "
        f"short, 60 is the least (/etc/sandboxd/sandboxd.env)")

#: The user the analysis guests run as; the staging path is its Desktop
#: (guests.PATHS). `SANDBOXD_ANALYSIS_USERNAME` when set, rendered by
#: `make sandboxd` from the Makefile's ANALYSIS_VM_USER.
ANALYSIS_USERNAME = os.environ.get("SANDBOXD_ANALYSIS_USERNAME") or "user"