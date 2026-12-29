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
with IOMMU faults. KNOWN GAP: nothing clears the card's memory, and whether the
reset does is not known (gpu-passthrough.md §6).

**The firmware is compared after every reset**, so before a clone gets the
device and after it is gone. A guest that has the card can rewrite its flash,
the reset does not undo that, and the host's firmware runs part of it at the
next boot. It is noticed, not prevented. After the reset, because a guest can
also make the card show something else than its flash (`_check_firmware`).
"""

from __future__ import annotations

import array
import hashlib
import logging
import mmap
import re
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

log = logging.getLogger("sandboxd.passthrough")

SYSFS = Path("/sys/bus/pci/devices")
CMD_TIMEOUT = 60.0

# `xl destroy` returns before libxl has handed the device back.
RETURN_BUDGET = 30.0

_FUNCTION = re.compile(
    r"(?:(?P<domain>[0-9a-fA-F]{4}):)?"
    r"(?P<bus>[0-9a-fA-F]{2}):(?P<dev>[0-9a-fA-F]{2})\.(?P<fn>[0-7])"
    r"@(?P<slot>[0-9]{1,2})")

_COMMAND, _STATUS, _CAPABILITIES = 0x04, 0x06, 0x34
_MEMORY_ON = 0x2
_CAP_MSI, _CAP_MSIX = 0x05, 0x11

# The ROM's line in sysfs' `resource`, and the flag of it (linux/ioport.h,
# IORESOURCE_ROM_SHADOW) that says `rom` reads a copy in Dom0's memory.
_ROM_LINE, _ROM_SHADOW = 6, 0x2

# NVIDIA's cards show their whole flash in their first memory region (nouveau,
# nvkm/subdev/bios/shadowrom.c), and video memory there instead while bit 0 of
# this config register is set.
NVIDIA = "0x10de"
_FLASH_AT, FLASH_WINDOW = 0x300000, 0x100000
_FLASH_REDIRECT = 0x50


class PassthroughError(RuntimeError):
    """The device cannot be given to a clone, or did not come back from one."""


class WithdrawnError(PassthroughError):
    """No clone gets the device again until the daemon is restarted and finds
    it in order: it is assignable, as it was before, and cannot be used."""


class FirmwareError(WithdrawnError):
    """The device's firmware is not the copy kept of it, or cannot be compared."""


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

    def __init__(self, functions: tuple[Function, ...], *, firmware: Path,
                 sysfs: Path = SYSFS):
        """`firmware`: the directory with the copy of each function's firmware."""
        if not functions:
            raise ValueError("a passed-through device needs at least one function")
        self.functions = functions
        self.lock = threading.Lock()
        # Why no clone may have the device any more (`WithdrawnError`)
        self.withdrawn: str | None = None
        self._firmware = firmware
        self._sysfs = sysfs

    def __str__(self) -> str:
        return ", ".join(f"{f.bdf} in slot {f.slot}" for f in self.functions)

    def problem(self, runner) -> str | None:
        """Why this device cannot be passed through now, or None."""
        if self.withdrawn:
            return self.withdrawn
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
        self.reset()
        self._check_firmware()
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
        """After the domain is destroyed: wait for the device, reset it, and
        compare its firmware."""
        if self.withdrawn:
            return      # `attach` refused it to this clone, which changed nothing
        deadline = time.monotonic() + RETURN_BUDGET
        while problem := self.problem(runner):
            if time.monotonic() >= deadline:
                raise PassthroughError(problem)
            time.sleep(0.5)
        self.reset()
        self._check_firmware()

    # -- the firmware --------------------------------------------------------

    def _check_firmware(self) -> None:
        """Compare each function's firmware with the copies kept of it.

        **Only right after a reset.** NVIDIA's cards can show video memory in
        place of the flash (`_FLASH_REDIRECT`), where a guest can put the
        original. The reset turns that off (Dom0 2026-12-28).

        The option ROM is what the host's firmware would run. The rest of the
        flash is the card's own, and only NVIDIA's cards are known here to show
        it."""
        for function in self.functions:
            device = self._sysfs / function.bdf
            rom, flash = copies(self._firmware, function.bdf)
            if not (device / "rom").exists() and not rom.exists():
                continue        # the card's HDMI audio has none
            self._compare(f"option ROM of {function.bdf}", rom, lambda size: read_rom(device))
            if (device / "vendor").read_text().strip() == NVIDIA:
                self._compare(f"flash of {function.bdf}", flash,
                              lambda size: read_flash(device, size))

    def _compare(self, what: str, kept: Path, read: Callable[[int], bytes]) -> None:
        """A copy that is missing or a firmware that cannot be read is refused
        like a changed one: a guest can bring about the second, and neither
        says that nothing changed."""
        try:
            known = kept.read_bytes()
        except OSError as exc:
            self._withdraw(f"no copy of the {what} to compare it with: {exc} "
                           f"(docs/runbooks/19-gpu-passthrough.md §2)")
        try:
            found = read(len(known))
        except OSError as exc:
            self._withdraw(f"the {what} cannot be read: {exc}")
        if found != known:
            digest = hashlib.sha256(found).hexdigest()
            changed = kept.with_suffix(f".changed-{digest[:12]}{kept.suffix}")
            try:
                changed.write_bytes(found)
            except OSError as exc:
                log.warning("the changed firmware is not kept: %s", exc)
            self._withdraw(f"the {what} CHANGED: sha256 {digest}, not that of {kept}. "
                           f"Do not reboot Dom0 with the card in it "
                           f"(docs/TROUBLESHOOTING.md, \"The display card's firmware changed\")")

    def _withdraw(self, reason: str, error: type[WithdrawnError] = FirmwareError) -> NoReturn:
        self.withdrawn = reason
        raise error(reason)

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

    def reset(self) -> None:
        """One that fails withdraws the device. `problem` finds nothing wrong
        with it, so every later job would be given it and fail here."""
        try:
            self._reset_file().write_text("1")
        except OSError as exc:
            self._withdraw(f"the reset of {self._port().name} above the card failed: {exc}",
                           WithdrawnError)


def copies(directory: Path, bdf: str) -> tuple[Path, Path]:
    """Where the copies of a function's option ROM and flash are kept."""
    name = bdf.replace(":", "-")
    return directory / f"{name}.rom", directory / f"{name}.flash"


def read_rom(device: Path) -> bytes:
    """A function's option ROM, which sysfs shows between writing 1 and 0."""
    flags = (device / "resource").read_text().splitlines()[_ROM_LINE].split()[2]
    if int(flags, 16) & _ROM_SHADOW:
        raise OSError("Dom0's kernel shows the copy the host's firmware left in memory, "
                      "not the card's own (turn CSM off in the firmware setup)")
    rom = device / "rom"
    rom.write_text("1")
    try:
        return rom.read_bytes()
    finally:
        rom.write_text("0")


def read_flash(device: Path, size: int) -> bytes:
    """The first `size` bytes an NVIDIA card shows of its flash. Reads only,
    of 32 bits each, as its registers want."""
    if size % 4096 or not 0 < size <= FLASH_WINDOW:
        raise OSError(f"{size} bytes is not the size of a flash")   # past it are other registers
    config = (device / "config").read_bytes()
    if not config[_COMMAND] & _MEMORY_ON:
        raise OSError("the card's memory is turned off")
    if config[_FLASH_REDIRECT] & 1:
        raise OSError("the card shows video memory in place of it")
    with (open(device / "resource0", "rb", buffering=0) as registers,
          mmap.mmap(registers.fileno(), size, access=mmap.ACCESS_READ, offset=_FLASH_AT) as window,
          memoryview(window) as raw, raw.cast("I") as words):
        return array.array("I", words).tobytes()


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
