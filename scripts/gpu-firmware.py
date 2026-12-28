#!/usr/bin/env python3
"""The copies of the display card's firmware that sandboxd compares it with.

    scripts/gpu-firmware.py save 01:00.0
    scripts/gpu-firmware.py check 01:00.0
    scripts/gpu-firmware.py chip-order state/0000-01-00.0.flash OUT.bin

`save` resets the card, reads its option ROM and, of an NVIDIA card, its whole
flash, does both again, and writes them to state/ when both readings agree
(docs/runbooks/19-gpu-passthrough.md §2). What it saves is what sandboxd takes
for right from then on, so it replaces nothing: move an old copy away first.

`check` does what sandboxd does around every analysis with the card: before a
reboot of Dom0, or after a VM started by hand had it. Exit status 1: do not
reboot (docs/TROUBLESHOOTING.md, "The display card's firmware changed").

Both on Dom0, as root, with sandboxd stopped and no VM holding the card. Neither
writes anything to the card.

`chip-order` turns a copy of the flash into the order of the chip itself, which
is what an external programmer reads and writes (restore-gpu-firmware.md). The
card shows its flash from the option ROM on, and what the chip has in front of
that at the end.

Standard library only.
"""

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sandboxd import passthrough  # noqa: E402
from sandboxd.runner import Runner  # noqa: E402

BLOCK = 4096
# What the card answers for an address past its flash
NOTHING = struct.pack("<I", 0xBADF1100) * (BLOCK // 4)


def one_chip(window: bytes) -> bytes:
    """The flash, out of a window that is larger: a smaller chip repeats in it,
    and past the repeats the card answers with an error value."""
    size = len(window)
    while size and window[size - BLOCK:size] == NOTHING:
        size -= BLOCK
    while size > BLOCK and window[:size // 2] == window[size // 2:size]:
        size //= 2
    return window[:size]


def chip_order(flash: bytes) -> bytes:
    """`flash` from the chip's first byte on. The chip starts with a header,
    `NVGI`, that says where the option ROM is (nouveau, shadowrom.c); that has
    to be where the card began to show it, or this is not understood."""
    at = flash.find(b"NVGI")
    if at < 0:
        raise ValueError("no NVGI header in it")
    fields, = struct.unpack_from("<I", flash, at + 4)
    version, length = fields >> 8 & 0xFF, fields >> 16 & 0x7FFF
    if version not in (1, 2) or at + length + 8 > len(flash):
        raise ValueError(f"an NVGI header of version {version}, which is not known here")
    rom, = struct.unpack_from("<I", flash, at + length + 4)
    if (at + rom) % len(flash):
        raise ValueError(f"the header at {at:#x} puts the option ROM at {rom:#x}: not this order")
    return flash[at:] + flash[:at]


def the_card(bdf: str, directory: Path) -> passthrough.Passthrough:
    return passthrough.Passthrough(passthrough.parse(f"{bdf}@1"), firmware=directory,
                                   sysfs=passthrough.SYSFS)


def check(bdf: str, directory: Path) -> None:
    card = the_card(bdf, directory)
    rom_copy, _ = passthrough.copies(directory, card.functions[0].bdf)
    if not rom_copy.exists():       # a function without a ROM would pass
        raise ValueError(f"there is no {rom_copy} to compare with")
    card.give_back(Runner())
    print(f"{card.functions[0].bdf}: the firmware is the one kept in {directory}")


def save(bdf: str, directory: Path) -> None:
    card = the_card(bdf, directory)
    rom_copy, flash_copy = passthrough.copies(directory, card.functions[0].bdf)
    device = passthrough.SYSFS / card.functions[0].bdf
    if problem := card.problem(Runner()):
        raise ValueError(problem)
    nvidia = (device / "vendor").read_text().strip() == passthrough.NVIDIA

    def read() -> dict[Path, bytes]:
        card.reset()
        found = {rom_copy: passthrough.read_rom(device)}
        if nvidia:
            found[flash_copy] = one_chip(passthrough.read_flash(device, passthrough.FLASH_WINDOW))
        return found

    found = read()
    if read() != found:
        raise ValueError("two readings differ, nothing is saved")
    if nvidia and not found[flash_copy].startswith(found[rom_copy]):
        raise ValueError("the flash does not begin with the option ROM, nothing is saved")
    if there := [str(path) for path in found if path.exists()]:
        raise ValueError(f"already there: {', '.join(there)}. Nothing is replaced")
    for path, content in found.items():
        path.write_bytes(content)
        print(f"{hashlib.sha256(content).hexdigest()}  {path}  {len(content)} bytes")


def main(argv: list[str]) -> int:
    try:
        match argv[1:]:
            case ["save", bdf]:
                save(bdf, ROOT / "state")
            case ["check", bdf]:
                check(bdf, ROOT / "state")
            case ["chip-order", copy, out]:
                turned = chip_order(Path(copy).read_bytes())
                with open(out, "xb") as f:
                    f.write(turned)
                print(f"{hashlib.sha256(turned).hexdigest()}  {out}  {len(turned)} bytes")
            case _:
                print(__doc__, file=sys.stderr)
                return 2
    except (OSError, ValueError, passthrough.PassthroughError) as exc:
        print(f"gpu-firmware: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
