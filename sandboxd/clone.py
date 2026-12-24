"""Building one disposable clone. The port of the Perl clone builder.

Issue #41 (DRAFT-060). The original was `automation/clone.pl`, deleted
2026-09-15 along with the rest of the shell/C launcher pipeline; this module has
been its only implementation since the port landed.

#41 originally scoped the Perl OUT -- "it is on a fixed 3-argument contract,
holds no OS-specific value, and works. Leave it." That was reversed on
2026-08-26, and the argument for reversing it is the issue's own thesis. Its
`run()` helper was:

    sub run {
        my ($what, @argv) = @_;
        my $cmd = join(' ', @argv);      # <- argv joined into a string
        my $out = `$cmd 2>&1`;           # <- executed by a shell
    }

That made it the last shell-string builder in the pipeline, as were its
`which lvcreate`, `xl domid $clone` and `cat $config` backticks. Leaving it in
place while #41 removed every other shell from Dom0 would have left the one
component that runs `lvremove -f` on a device path built by interpolation.

Three things came free with the port, all of them defects in how the C watcher
USED the script rather than in the script itself:

  * **The exit status is read.** The watcher passed NULL for `exit_rc`, so the
    script's carefully separated codes -- EXIT_PRECHECK, EXIT_LOCKED,
    EXIT_LVM=5, EXIT_RESTORE=6 -- were computed and thrown away, and every
    failure looked identical: no domain id on stdout. Here they become distinct
    reasons on the job row.
  * **stdout stops being a protocol.** The script had to print the domain id and
    nothing else, ever, because the watcher parsed whatever it printed as a
    domain id -- which is why every diagnostic in it was routed to stderr.
  * **The lock stops being advisory-by-accident.** The script proceeded without
    the cross-process lock if `/run/lock` was unwritable, because refusing to
    work would be worse. One daemon owning every clone makes the in-process
    case structural, and the file lock stays only as the guard against a
    concurrently-running `dirwatch` binary left on a Dom0 from before migration.

Everything the script LEARNED is carried across with its reason. In particular
the wait after `xl destroy`, which is not defensive coding: it was measured, and
the measurement is recorded at `DESTROY_SETTLE_SECONDS` below.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import struct
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .naming import clone_name
from .passthrough import Passthrough, PassthroughError
from .proc import CommandError

log = logging.getLogger("sandboxd.clone")

# **MEASURED, not chosen.** `xl destroy` returns before the block device is
# released -- Dom0 2026-08-14, where `lvremove` immediately after it reported
# "Logical volume in use" and succeeded on a retry
# (docs/runbooks/06-verify-android-isolation.md:965, annotated :996). Waiting is
# what makes the lvremove that follows reliable; the number came from the Perl
# builder this module replaced and the runbook is now the primary record of it.
DESTROY_SETTLE_SECONDS = 10

# The Perl builder retried the flock 30 times at 1s, and the shape is kept:
# non-blocking with a bounded retry, never a blocking LOCK_EX: nothing upstream
# imposes a timeout on the clone step, so a blocking acquire would hang a worker
# with no way out.
LOCK_RETRY_SECONDS = 30

# Individual Dom0 commands. Generous, because the failure mode of a short
# timeout here is a torn-down clone that would have worked; lvcreate on a busy
# VG and xl restore of a 2 GiB memory image are both legitimately slow.
CMD_TIMEOUT = 120.0

REQUIRED_TOOLS = ("lvcreate", "lvremove", "lvdisplay", "xl")


class CloneError(RuntimeError):
    """Carries the stage that failed, so the job row can say which.

    `stage` replaces the Perl builder's exit codes, which the C watcher
    discarded.
    """

    def __init__(self, stage: str, message: str, *hints: str):
        self.stage = stage
        super().__init__("\n".join([message, *(f"  {h}" for h in hints)]))


@dataclass(frozen=True)
class CloneSpec:
    origin: str          # the sandbox TEMPLATE domain, e.g. ubuntu_sandbox
    vlan: int
    config: Path         # misc/<origin>.cfg
    saved_state: Path    # state/<origin>.bak
    vg: str = "vg-root"
    bridge: str = "xenbr1"
    vif_script: str = "script=vif-openvswitch"
    # A PCI device the clone gets before it runs (sandboxd/passthrough.py)
    passthrough: Passthrough | None = None
    # `lv_size` was dropped 2026-08-29. Clones are thin snapshots now and
    # inherit the origin's size -- see argv_lvcreate.

    @property
    def name(self) -> str:
        return clone_name(self.origin, self.vlan)


# --- the config rewrite, as a pure function --------------------------------
#
# Separated from everything that touches Dom0 so it can be tested against the
# real misc/*.cfg files here. misc/android_sandbox.cfg records that this
# rewrite "reproduces byte-for-byte what 06-verify-android-isolation.md step 2
# wrote out by hand", verified 2026-08-15 -- so it has a known-correct output
# and the port is checkable against it rather than merely plausible.

_NAME = re.compile(r"^\s*name\s*=")
_VIF = re.compile(r"^\s*vif\s*=")
_DISK = re.compile(r"^\s*disk\s*=")
_VIF_INNER = re.compile(r"\[\s*['\"](.+?)['\"]\s*\]")
_DROP_VIF_OPTS = re.compile(r"^(?:bridge|script|backend)\s*=")
# An IOMMU for the guest: any value but "disabled", which is also the default
# of a config that names no device.
_IOMMU = re.compile(r"""^\s*passthrough\s*=\s*['"]?(?!disabled)\w""", re.M)


def rewrite_config(text: str, spec: CloneSpec) -> str:
    """Turn the template's Xen config into the clone's.

    Three lines change and everything else passes through untouched, comments
    included -- which is deliberate: the templates carry load-bearing comments
    about `altp2m`, `hap` and `viridian`, and a rewrite that dropped them would
    hand the next reader a config with no explanation of why introspection
    settings must not be changed.
    """
    out = []
    for line in text.splitlines():
        if _NAME.match(line):
            out.append(f'name = "{spec.name}"')
            continue

        if _VIF.match(line):
            inner = _VIF_INNER.search(line)
            if not inner:
                raise CloneError("config", f"unable to parse VIF configuration: {line}")
            values = []
            for value in inner.group(1).split(","):
                value = value.strip()
                if not value:
                    continue
                # Whatever the template said about the bridge is discarded, not
                # merged: a clone must land on its OWN vlan sub-interface
                # regardless, and inheriting `bridge=xenbr1` would put it on
                # the trunk with no isolation rules.
                if _DROP_VIF_OPTS.match(value):
                    continue
                values.append(value)
            for option in spec.vif_script.split(","):
                option = option.strip()
                if option:
                    values.append(option)
            values.append(f"bridge={spec.bridge}.{spec.vlan}")
            out.append("vif = [ '" + ",".join(values) + "' ]")
            continue

        if _DISK.match(line):
            out.append(f"disk = [ 'phy:/dev/{spec.vg}/{spec.name},hda,w' ]")
            continue

        out.append(line)

    return "\n".join(out) + "\n"


# --- the template against its saved state -----------------------------------
#
# `xl restore` builds QEMU from the clone's config and then loads the saved
# devices into it. The two have to describe the same machine, and nothing in
# `xl` or QEMU says when they do not: on 2026-12-23 a `git checkout .` on Dom0
# put git's plain configs back over the ones `make` had written for that host,
# and every Ubuntu and ordinary Windows job after it restored, ran with no
# display and an empty network capture, and reported `completed`. The saved
# state carries the config it was made from, so the comparison needs nothing
# else. `xen_platform_pci` is the one that did it, measured one at a time; the
# others are compared because any of them means this is not the file.

_SAVE_MAGIC = b"Xen saved domain, xl format\n \0 \r"
_SAVE_HEADER = struct.Struct("<32sIIII")  # magic, byte order, mandatory, optional, length
_SAVE_BYTE_ORDER = 0x01020304
_SAVE_JSON = 1 << 0
_SAVE_CONFIG_MAX = 1 << 20
_XEN_OUI = "00:16:3e"
_VGA = {"stdvga": "std"}


def saved_config(path: Path) -> dict | None:
    """The config in an `xl save` file's header, or None if it has none that
    can be read. None is not an error here: `xl restore` judges the file."""
    try:
        with path.open("rb") as state:
            head = state.read(_SAVE_HEADER.size + 4)
            if len(head) < _SAVE_HEADER.size + 4:
                return None
            magic, order, mandatory, _, _ = _SAVE_HEADER.unpack_from(head)
            length = int.from_bytes(head[-4:], "little")
            if (magic != _SAVE_MAGIC or order != _SAVE_BYTE_ORDER
                    or not mandatory & _SAVE_JSON or length > _SAVE_CONFIG_MAX):
                return None
            config = json.loads(state.read(length).rstrip(b"\0"))
    except (OSError, ValueError):
        return None
    return config if isinstance(config, dict) else None


def _setting(text: str, key: str) -> str | None:
    """The last `key = value` of an xl config, unquoted. Scalars only."""
    found = re.findall(rf"""^\s*{key}\s*=\s*['"]?([^'"#\[\n]*?)['"]?\s*(?:#.*)?$""",
                       text, re.M)
    return found[-1] if found and found[-1] else None


def template_differences(text: str, saved: dict) -> list[str]:
    """What the template says about the virtual hardware that the saved state
    does not, one phrase each. Only settings that change the machine: the name,
    the bridge and the disk are the clone's own, and `vnc` may differ."""
    build = saved.get("b_info") or {}
    hvm = build.get("type.hvm") or {}

    def number(key: str, unit: int = 1) -> int | None:
        value = _setting(text, key)
        return int(value, 0) * unit if value and value.isdigit() else None

    vif = re.search(r"^\s*vif\s*=.*?\bmac=([0-9A-Fa-f:]{17})", text, re.M)
    arguments = re.search(r"^\s*device_model_args_hvm\s*=\s*\[(.*?)\]", text, re.M | re.S)
    vga = _setting(text, "vga")
    passthrough = _setting(text, "passthrough")
    pairs = [
        ("maxmem", number("maxmem", 1024) or number("memory", 1024), build.get("max_memkb")),
        ("maxvcpus", number("maxvcpus") or number("vcpus"), build.get("max_vcpus")),
        ("videoram", number("videoram", 1024), build.get("video_memkb")),
        ("mmio_hole", number("mmio_hole", 1024), hvm.get("mmio_hole_memkb")),
        ("vga", _VGA.get(vga, vga), (hvm.get("vga") or {}).get("kind")),
        ("viridian", number("viridian") or 0, int(hvm.get("viridian") == "True")),
        ("xen_platform_pci", 1 if number("xen_platform_pci") is None else number("xen_platform_pci"),
         int(hvm.get("xen_platform_pci") != "False")),
        ("passthrough", None if passthrough == "disabled" else passthrough,
         (saved.get("c_info") or {}).get("passthrough")),
        ("device_model_args_hvm",
         re.findall(r"""'([^']*)'|"([^"]*)\"""", arguments.group(1)) if arguments else [],
         build.get("extra_hvm") or []),
    ]
    # A template with no `mac=` has always been restored with a new one, so a
    # generated address in the state is no difference.
    macs = [str(nic.get("mac", "")).lower() for nic in saved.get("nics") or []]
    if macs and not macs[0].startswith(_XEN_OUI):
        pairs.append(("mac", vif.group(1).lower() if vif else None, macs[0]))

    out = []
    for key, template, state in pairs:
        if key == "device_model_args_hvm":
            template = [single or double for single, double in template]
            if template != state:
                out.append(f"{key} has {len(template)} arguments that are not the saved {len(state)}")
        elif template != state:
            out.append(f"{key} is {template}, saved with {state}")
    return out


# --- argv builders, also pure ----------------------------------------------
#
# Every Dom0 command in one place, as lists. Tested against the literal
# commands the Perl builder ran, which is #41's parity criterion proved at the
# desk rather than on the machine.

def argv_lvdisplay(spec: CloneSpec, target: str) -> list[str]:
    return ["lvdisplay", f"/dev/{spec.vg}/{target}"]


def argv_lvremove(spec: CloneSpec, target: str) -> list[str]:
    return ["lvremove", "-f", f"/dev/{spec.vg}/{target}"]


def argv_lvcreate(spec: CloneSpec) -> list[str]:
    # A THIN snapshot: no -L, and -kn. Exactly as the Perl builder emitted it, and the
    # full rationale lives beside that call -- in short, -L would build a
    # thick copy-on-write snapshot even of a thin origin, reserving real VG
    # space per clone and capping concurrency, while -kn is required because
    # `lvcreate -s` on a thin origin sets the activation-skip flag and the
    # device node never appears.
    return ["lvcreate", "-s", "-kn", "-n", spec.name,
            f"/dev/{spec.vg}/{spec.origin}"]


def argv_xl_domid(name: str) -> list[str]:
    return ["xl", "domid", name]


def argv_xl_destroy(name: str) -> list[str]:
    return ["xl", "destroy", name]


def argv_xl_restore(clone_config: Path, saved_state: Path) -> list[str]:
    # -p leaves the domain PAUSED: injector and drakvuf attach to a stopped
    # domain and unpause it themselves. -e detaches so xl does not stay in the
    # foreground for the life of the domain.
    return ["xl", "restore", "-p", "-e", str(clone_config), str(saved_state)]


MEMORY_TYPES = Path(__file__).resolve().parents[1] / "scripts" / "xen-memory-types.py"


def argv_memory_types(domid: int) -> list[str]:
    # A guest restored with an IOMMU has its memory uncached until this runs;
    # the script says why.
    return [sys.executable, str(MEMORY_TYPES), str(domid)]


# --- the build -------------------------------------------------------------

@contextmanager
def _as_clone_error(stage: str):
    """Give a failed command the stage it failed at.

    Every failure leaving this module is a `CloneError` carrying a stage, so a
    caller can put a real reason on the job row. `CommandError` alone would be
    a regression dressed as a port: the C watcher passed NULL for `exit_rc`,
    which is exactly why every clone failure under the old launcher was
    indistinguishable from every other one.
    """
    try:
        yield
    except CommandError as exc:
        raise CloneError(stage, str(exc)) from exc


@dataclass
class Clone:
    name: str
    domid: int
    vlan: int
    config_path: Path


class CloneBuilder:
    def __init__(self, runner, *, lock_dir: Path = Path("/run/lock"),
                 config_dir: Path = Path("/tmp"),
                 budget: float | None = None,
                 settle: float = DESTROY_SETTLE_SECONDS):
        self._run = runner
        self._lock_dir = lock_dir
        self._config_dir = config_dir
        # A guard over the WHOLE build, distinct from CMD_TIMEOUT per command.
        # Without it the worst case is the sum of every command's timeout plus
        # the lock retry and the destroy settle -- around eight minutes for a
        # clone that was never going to come up.
        self._budget = budget
        # The post-`xl destroy` poll, configurable for the same reason every
        # other wait is: it is a measured value that a different host may
        # legitimately need more or less of.
        self._settle = settle

    def build(self, spec: CloneSpec) -> Clone:
        """Precheck, snapshot, restore. Raises CloneError naming the stage.

        Order is the Perl builder's and is not arbitrary: everything that can be
        checked without creating state is checked first, so a wrong origin or
        an unreadable saved image costs nothing and names itself instead of
        surfacing three steps later as an opaque lvcreate error about a device
        nobody meant.
        """
        name = spec.name  # validates origin charset and vlan range
        self._check_tools()
        deadline = (time.monotonic() + self._budget) if self._budget else None
        with self._clone_lock(name):
            self._destroy_stale(name)
            self._precheck(spec)
            config_path = self._write_config(spec)
            created_lv = False
            try:
                self._remove_stale_lv(spec)
                with _as_clone_error("lvm"):
                    self._run.run(argv_lvcreate(spec), timeout=CMD_TIMEOUT,
                                  what="lvcreate of the clone snapshot",
                                  check=True)
                created_lv = True
                with _as_clone_error("restore"):
                    self._run.run(argv_xl_restore(config_path, spec.saved_state),
                                  timeout=CMD_TIMEOUT, what="xl restore",
                                  check=True)
                if deadline and time.monotonic() > deadline:
                    raise CloneError(
                        "budget",
                        f"clone of {name!r} exceeded its {self._budget:.0f}s "
                        f"budget; the partial clone is being removed")
                domid = self._domid(name)
                if domid is None:
                    raise CloneError(
                        "restore",
                        f"xl restore reported success but no domain id came "
                        f"back for {name!r}",
                    )
                if _IOMMU.search(config_path.read_text()):
                    with _as_clone_error("memory-types"):
                        self._run.run(argv_memory_types(domid), timeout=CMD_TIMEOUT,
                                      what="memory types of the restored clone",
                                      check=True)
                if spec.passthrough is not None:
                    try:
                        spec.passthrough.attach(self._run, domid)
                    except PassthroughError as exc:
                        raise CloneError("passthrough", str(exc)) from exc
            except Exception:
                # A half-built clone must not survive to block the next run for
                # this vlan: the Perl builder's END block, made explicit.
                #
                # **The DOMAIN is destroyed first, and that ordering is the
                # whole point.** Both failures reachable below this line -- the
                # budget check and a restore that reports success with no domid
                # -- happen AFTER `xl restore` has brought a domain up, and a
                # running domain holds its LV open. Removing the LV first
                # therefore failed with "Logical volume in use", and the result
                # was not checked, so a paused domain and its snapshot survived
                # under this clone's name. `stages.run` sees `clone = None` on
                # this path and has nothing to tear down either, and the sweep
                # only runs at startup, so nothing reported it until the next
                # job on this vlan restored onto a live predecessor.
                #
                # `_destroy_stale` is the same destroy-and-settle sequence used
                # on entry, and is a no-op when no domain came up.
                try:
                    self._destroy_stale(name)
                except Exception as exc:  # noqa: BLE001
                    # Logged, never raised: this runs inside `except`, and a
                    # cleanup failure must not replace the CloneError that
                    # names why the clone failed in the first place.
                    log.warning("could not destroy the half-built clone %r "
                                "before removing its volume: %s", name, exc)
                if created_lv:
                    removed = self._run.run(argv_lvremove(spec, name),
                                            timeout=CMD_TIMEOUT,
                                            what="cleanup lvremove")
                    if not removed.ok:
                        # Loud, because the next job on this vlan would restore
                        # onto whatever this left behind.
                        log.error("the snapshot volume for %r survived cleanup "
                                  "(lvremove exited %s); vlan %d needs a manual "
                                  "sweep before it is reused",
                                  name, removed.returncode, spec.vlan)
                config_path.unlink(missing_ok=True)
                raise
        return Clone(name=name, domid=domid, vlan=spec.vlan,
                     config_path=config_path)

    # -- steps --------------------------------------------------------------

    def _check_tools(self) -> None:
        """Name the missing binary, rather than failing three steps later.

        Resolved through the runner, not `shutil` directly: looking a tool up
        on the real PATH is as much a Dom0 dependency as running it, and doing
        it outside the seam made this whole class untestable in a container
        that correctly has no `xl`.

        No subshell either. The Perl builder needed `2>/dev/null` on its
        `which` to suppress two kinds of noise -- the shell's own "no lvcreate
        in ..." and a "Can't exec which" warning when `which` itself is absent
        -- neither of which can arise without a shell.
        """
        missing = [t for t in REQUIRED_TOOLS if self._run.which(t) is None]
        if missing:
            raise CloneError(
                "precheck",
                f"required command(s) not found in PATH: {', '.join(missing)}",
                "This runs on Xen Dom0 and needs LVM and the Xen CLI.",
                f"PATH={os.environ.get('PATH', '(unset)')}",
            )

    def _clone_lock(self, name: str):
        """Per CLONE NAME, never per origin.

        Per-origin would be worse than no lock: every worker clones the same
        origin concurrently, so it would serialise the whole pipeline to one
        analysis at a time -- a throughput bug dressed as a safety fix.

        The in-process case is now structural -- one daemon allocates every
        vlan from one table, so two clones cannot share a name. This file lock
        remains for the case that survives migration: a `dirwatch` started
        against the same origin while sandboxd is running. The launcher guard
        is supposed to prevent that; this is the layer that does not depend on
        a pgrep being right.
        """
        from contextlib import contextmanager

        @contextmanager
        def _lock():
            path = self._lock_dir / f"drakvuf-clone-{name}.lock"
            try:
                fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
            except OSError as exc:
                # The Perl builder's judgement, kept: a read-only or absent /run/lock
                # must not stop a clone. The lock guards a rare cross-process
                # case and refusing to work without it is the worse failure.
                print(f"sandboxd: cannot open {path} ({exc}); "
                      f"proceeding without the cross-process lock")
                yield None
                return
            try:
                deadline = time.monotonic() + LOCK_RETRY_SECONDS
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise CloneError(
                                "locked",
                                f"another process is already cloning {name!r} "
                                f"(held {path} for >{LOCK_RETRY_SECONDS}s)",
                                "Two orchestrators against the same origin "
                                "collide on clone names. Run one.",
                            )
                        time.sleep(1)
                yield fd
            finally:
                os.close(fd)

        return _lock()

    def _domid(self, name: str) -> int | None:
        """The domain id, or None. Never a diagnostic mistaken for one.

        The Perl builder had to be careful here because the watcher parsed its
        stdout; the check survives for a different reason. `xl restore` can exit 0 and
        still leave no usable domain, so a successful exit is not evidence that
        there is something to trace.
        """
        result = self._run.run(argv_xl_domid(name), timeout=CMD_TIMEOUT,
                               what="xl domid")
        text = result.stdout.strip()
        return int(text) if re.fullmatch(r"[0-9]+", text) else None

    def _destroy_stale(self, name: str) -> None:
        """A clone from a previous run under this name.

        Exit status checked, unlike before DRAFT-033: a destroy that fails
        leaves the LV open, which makes the lvremove fail too -- and both used
        to pass silently, after which `xl restore` landed on the PREVIOUS
        sample's snapshot. That is cross-sample contamination, not a crash, so
        nothing reported it.
        """
        if self._domid(name) is None:
            return

        self._run.run(argv_xl_destroy(name), timeout=CMD_TIMEOUT,
                      what=f"xl destroy of the stale clone {name!r}", check=True)

        deadline = time.monotonic() + self._settle
        while time.monotonic() < deadline:
            if self._domid(name) is None:
                return
            time.sleep(1)

    def _precheck(self, spec: CloneSpec) -> None:
        if not spec.config.is_file():
            raise CloneError("precheck", f"domain config not found: {spec.config}")
        if not os.access(spec.config, os.R_OK):
            raise CloneError("precheck", f"domain config not readable: {spec.config}")
        if not os.access(spec.saved_state, os.R_OK):
            raise CloneError(
                "precheck",
                f"saved memory image not found or unreadable: {spec.saved_state}",
                "Expected <repo root>/state/<origin domain>.bak",
            )
        if spec.passthrough is not None and not _IOMMU.search(spec.config.read_text()):
            raise CloneError(
                "precheck",
                f"{spec.config} has no `passthrough = \"enabled\"`: Xen gives "
                f"the guest no IOMMU and refuses {spec.passthrough}",
                "Build the template with GPU_PCI set: docs/runbooks/19-gpu-passthrough.md",
            )
        saved = saved_config(spec.saved_state)
        differences = template_differences(spec.config.read_text(), saved) if saved else []
        if differences:
            raise CloneError(
                "precheck",
                f"{spec.config} is not the config {spec.saved_state.name} was "
                f"saved with: {'; '.join(differences)}",
                "The clone would run with no display and no network. `git checkout` puts git's "
                "version of this file back; the one `make` wrote belongs in "
                f"{spec.saved_state.with_suffix('.cfg')}. docs/TROUBLESHOOTING.md, "
                "\"Guest has not initialized the display\"",
            )
        origin = self._run.run(argv_lvdisplay(spec, spec.origin),
                               timeout=CMD_TIMEOUT, what="lvdisplay of the origin LV")
        if not origin.ok:
            raise CloneError(
                "precheck",
                f"origin logical volume not found: /dev/{spec.vg}/{spec.origin}",
                f"VG_NAME={spec.vg}. Check `lvs` and the origin domain argument.",
            )

    def _remove_stale_lv(self, spec: CloneSpec) -> None:
        """Normal, not exceptional: nothing else deletes clone LVs, so one
        survives every analysis -- cleanup destroys the domain only."""
        present = self._run.run(argv_lvdisplay(spec, spec.name),
                                timeout=CMD_TIMEOUT, what="lvdisplay")
        if not present.ok:
            return
        removed = self._run.run(argv_lvremove(spec, spec.name), timeout=CMD_TIMEOUT,
                                what="lvremove of the stale clone LV")
        if not removed.ok:
            raise CloneError(
                "lvm",
                removed.stderr.strip() or "lvremove of the stale clone LV failed",
                "A clone LV still open means a domain has not finished dying. "
                "Check `xl list` and `lvs`.",
                "Proceeding would have restored onto the PREVIOUS sample's "
                "snapshot.",
            )

    def _write_config(self, spec: CloneSpec) -> Path:
        text = spec.config.read_text()
        path = self._config_dir / f"{spec.name}.config"
        path.write_text(rewrite_config(text, spec))
        return path
