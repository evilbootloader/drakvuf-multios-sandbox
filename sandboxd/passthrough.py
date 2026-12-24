"""A real PCI device for the clones of one guest: attached after the restore,
waited for, and taken back.

docs/architecture/gpu-passthrough.md has the design and the measurements.

**Attached after `xl restore`, never named in the guest's config.** A domain
that holds a passed-through device cannot be saved, so no saved state can have
one, and every clone starts from a saved state. The template is saved without
the device and each clone gets it while it is still paused, before its first
instruction.

**One device, one clone.** The lock is what makes a second job of that guest
wait: `xl pci-attach` of a device another domain holds fails, and a job that
went on without it would look like one that had it.

**Reset through the PCI port above it.** libxl resets one function at a time
and the GTX 970 has no per-function reset (`Inappropriate ioctl for device`,
Dom0 2026-12-23), so without this the next sample gets the card as the last one
left it, and a card still doing DMA after its domain is gone floods Xen's log
with IOMMU faults.
"""

from __future__ import annotations

import logging
import re
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("sandboxd.passthrough")

SYSFS = Path("/sys/bus/pci/devices")
CMD_TIMEOUT = 60.0

# `xl destroy` returns before libxl has handed the device back.
RETURN_BUDGET = 30.0

_FUNCTION = re.compile(
    r"(?:(?P<domain>[0-9a-fA-F]{4}):)?"
    r"(?P<bus>[0-9a-fA-F]{2}):(?P<dev>[0-9a-fA-F]{2})\.(?P<fn>[0-7])"
    r"@(?P<slot>[0-9]{1,2})")

_STATUS, _CAPABILITIES = 0x06, 0x34
_CAP_MSI, _CAP_MSIX = 0x05, 0x11


class PassthroughError(RuntimeError):
    """The device cannot be given to a clone, or did not come back from one."""


@dataclass(frozen=True)
class Function:
    bdf: str    # 0000:01:00.0, as sysfs and `xl pci-assignable-list` write it
    slot: int   # the slot of the GUEST's PCI bus it appears in


def parse(text: str) -> tuple[Function, ...]:
    """`01:00.0@4,01:00.1@5`, the first one being the function whose driver is
    waited for.

    The guest slot is required. Windows knows a device by where it is: in the
    slot the golden image installed the card in, the driver starts 2 s after
    the clone resumes, and in any other slot Windows installs it again, 47 s
    (Dom0 2026-12-23).
    """
    out = []
    for item in filter(None, (part.strip() for part in text.split(","))):
        m = _FUNCTION.fullmatch(item)
        if not m or not 1 <= int(m["slot"]) <= 31:
            raise ValueError(
                f"{item!r} is not <bus>:<device>.<function>@<guest slot>, "
                f"e.g. 01:00.0@4")
        bdf = f"{m['domain'] or '0000'}:{m['bus']}:{m['dev']}.{m['fn']}".lower()
        out.append(Function(bdf, int(m["slot"])))
    for what, seen in (("device", [f.bdf for f in out]),
                       ("guest slot", [f.slot for f in out])):
        if len(set(seen)) != len(seen):
            raise ValueError(f"the same {what} twice in {text!r}")
    return tuple(out)


def configured(variable: str, text: str) -> tuple[Function, ...]:
    """`parse`, for a setting: a typo stops the daemon with the variable named,
    as the other host values do (`config._env_int`)."""
    try:
        return parse(text)
    except ValueError as exc:
        raise SystemExit(f"sandboxd: {variable}: {exc} (/etc/sandboxd/sandboxd.env)") from None


def argv_assignable() -> list[str]:
    return ["xl", "pci-assignable-list"]


def argv_attach(domid: int, function: Function) -> list[str]:
    return ["xl", "pci-attach", str(domid), f"{function.bdf}@{function.slot}"]


class Passthrough:
    """The device, and whose turn it is. One per daemon: jobs share the lock."""

    def __init__(self, functions: tuple[Function, ...], *, sysfs: Path = SYSFS):
        if not functions:
            raise ValueError("a passed-through device needs at least one function")
        self.functions = functions
        self.lock = threading.Lock()
        self._sysfs = sysfs

    def __str__(self) -> str:
        return ", ".join(f"{f.bdf} in slot {f.slot}" for f in self.functions)

    def problem(self, runner) -> str | None:
        """Why this device cannot be passed through now, or None."""
        assignable = self._assignable(runner)
        missing = [f.bdf for f in self.functions if f.bdf not in assignable]
        if missing:
            return (f"{', '.join(missing)} not in `xl pci-assignable-list`: Dom0 "
                    f"or a domain holds it. `xen-pciback.hide=` on Dom0's kernel "
                    f"line keeps a device from Dom0's drivers (GPU_PCI, Makefile)")
        # The reset takes everything behind the port with it.
        others = [bdf for bdf in self._behind_the_port() if bdf not in assignable]
        if others:
            return (f"{', '.join(others)} shares the PCI port and is not "
                    f"assignable; resetting the port would reset it under its owner")
        if not self._reset_file().exists():
            return f"{self._port().name} above {self.functions[0].bdf} cannot be reset"
        return None

    def attach(self, runner, domid: int) -> None:
        """Reset the device and give it to a paused domain."""
        if problem := self.problem(runner):
            raise PassthroughError(problem)
        self._reset()
        for function in self.functions:
            result = runner.run(argv_attach(domid, function), timeout=CMD_TIMEOUT,
                                what="xl pci-attach")
            # libxl also says the per-function reset failed, on success too.
            if not result.ok:
                raise PassthroughError(
                    f"xl pci-attach of {function.bdf} exited "
                    f"{result.returncode}: {result.stderr.strip()[-400:]}")

    def started(self) -> bool:
        """Whether the guest's driver runs the device: it has turned on its
        message interrupts. Read from the device's own config space, so
        nothing is asked of the guest."""
        try:
            raw = (self._sysfs / self.functions[0].bdf / "config").read_bytes()
        except OSError:
            return False
        return _interrupts_on(raw)

    def give_back(self, runner) -> None:
        """After the domain is destroyed: wait for the device, and reset it."""
        deadline = time.monotonic() + RETURN_BUDGET
        while problem := self.problem(runner):
            if time.monotonic() >= deadline:
                raise PassthroughError(problem)
            time.sleep(0.5)
        self._reset()

    # -- sysfs ---------------------------------------------------------------

    def _assignable(self, runner) -> set[str]:
        result = runner.run(argv_assignable(), timeout=CMD_TIMEOUT,
                            what="xl pci-assignable-list")
        return set(result.stdout.split()) if result.complete else set()

    def _port(self) -> Path:
        return (self._sysfs / self.functions[0].bdf).resolve().parent

    def _reset_file(self) -> Path:
        return self._port() / "reset_subordinate"

    def _behind_the_port(self) -> list[str]:
        return sorted(p.name for p in self._port().glob("*:*:*.*")
                      if (p / "config").exists())

    def _reset(self) -> None:
        try:
            self._reset_file().write_text("1")
        except OSError as exc:
            raise PassthroughError(f"reset of {self._port().name}: {exc}") from exc


def _interrupts_on(config: bytes) -> bool:
    """MSI or MSI-X enabled, from a function's config space."""
    if len(config) < 0x40 or not config[_STATUS] & 0x10:
        return False
    at, seen = config[_CAPABILITIES] & 0xFC, set()
    while at and at not in seen and at + 4 <= len(config):
        seen.add(at)
        kind, following, control = struct.unpack_from("<BBH", config, at)
        if (kind == _CAP_MSI and control & 0x0001) or (kind == _CAP_MSIX and control & 0x8000):
            return True
        at = following & 0xFC
    return False
