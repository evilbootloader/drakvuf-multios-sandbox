# The display card in an analysis

> **Status (2026-12-23): EVIDENCED on Dom0, NOT DEPLOYED on the platform.** The
> template, the clone, the queueing on Dom0 and the teardown ran on the lab's
> Xen 4.22 with a GeForce GTX 970 (`docs/runbooks/19-gpu-passthrough.md`). The
> platform's half, migration 0017 and the submit form, passes its tests and has
> not been deployed: until it is, no job can ask for the card.

A Windows analysis can have the host's real display card instead of an emulated
one. It is a choice per job, because there is one card and a clone has it to
itself.

## 1. Why

A guest's display adapter is called `Microsoft Basic Display Adapter` whatever
`vga =` says: the name is the driver's, and Windows 11 has no driver for any
card QEMU emulates. The goyim DLL (December 2026) reads that name with
`EnumDisplayDevicesW`, shows a message box and stops. A name can be faked;
Direct3D, OpenCL and NVIDIA's own libraries cannot, and they are what the next
sample asks.

## 2. From the form to the clone

| Step | What happens |
|---|---|
| Submit | "Use the real graphics card", for Windows, when a host has one. The form says whether it is free. API: `use_gpu`, refused for another guest |
| Admission | no host with a card: rejected, `no_gpu`. A card in use is not a reason to refuse |
| Card withdrawn | the jobs still queued for it are refused with `no_gpu` at the next claim (`queries.REFUSE_STALE`, 2026-12-29); until then they waited for good |
| Queue | Dom0 says `gpu_free` with every claim. While it is not, the job is passed over and the ones behind it run (`queries.CLAIM` has why that starves nobody). When it is, the job is the head again |
| Clone | from `windows_gpu_sandbox`, restored paused; memory types recomputed; the card reset, its firmware compared (§6) and attached; then the first instruction |
| Before the sample | sandboxd waits until the guest's driver runs the card. 120 s without that fails the job: a report made without the card looks the same as one made with it |
| Teardown | the domain is destroyed, the card waited for and reset, its firmware compared |

**Whether a VM has it is asked of Xen**, not remembered: `xl pci-assignable-list`
has a function only while no domain holds it. So the golden VM being tuned, or
one started by hand, counts. Jobs already leased are counted beside it, because
one has not attached the card while it fetches its sample. A lock in the daemon
is the last line, for two jobs that both got past that.

A job that does not ask is as it was: the ordinary template, several at once.

## 3. The template

A domain that holds a passed-through device cannot be saved, so the state is
saved without it and every clone gets it after the restore.
`make setup_hooks_windows_gpu` (`scripts/windows-gpu-template.sh`) builds
`windows_gpu_sandbox` from the golden image and does five things to it.

**An IOMMU without a device, and the memory types.** `passthrough = "enabled"`
has to be in the config from the start. Since Xen 4.21 such a guest runs with
its memory **uncached** until something makes Xen recompute the types:
`memory_type_changed()` does nothing for a domain that owns no device, while
`epte_get_entry_emt()` still follows the guest's MTRRs. A cold boot took 259 s
instead of 32, and a restored clone answered nothing for minutes.
`scripts/xen-memory-types.py` makes the one call that recomputes them. sandboxd
runs it on every clone whose config has an IOMMU.

**Slots.** Windows knows a device by where it is. In the slots the golden image
installed the card in (4, and 5 for its HDMI audio) the driver runs 2 s after
the clone does. In another, Windows installs it again: 47 s, in every clone.
That is why `GPU_PCI` names a slot for each function.

**The desktop on both displays.** §4.

**The name of Windows' own display.** Beside the card there is always one more:
the emulated display, or without one the root device `ROOT\BasicDisplay`.
`EnumDisplayDevicesW` lists it **first**, so a program that reads one name reads
Microsoft's with the real card in the machine. It cannot be disabled (`Cannot
disable critical system device`), and with its driver disabled Windows does not
reach the desktop. `misc/xen-vms/windows-display-name.ps1` gives it the card's
name; Windows reads that when the display starts, hence a second boot.

**No display or sleep timer, no maintenance.** Windows turns the display off after 5 minutes and
the template waits 20 to be saved, so every clone started with a black screen
until something moved the mouse. The emulated display of this template has a
monitor Windows can turn off; the ordinary template's has none, which is why it
never showed. Automatic maintenance starts in the same 20 minutes, and went on in
every clone and its trace. `misc/xen-vms/windows-no-idle.ps1` turns all three off.

## 4. Seeing the screen

Screenshots and the live console both read QEMU's VNC, which shows the emulated
display. With the card in the guest the desktop is on the card, and VNC showed a
wallpaper or nothing.

**Windows mirrors it.** `misc/xen-vms/windows-display-mirror.ps1` does what
Win+P, Duplicate does, at 1920x1080, once, while the template has the card.
Windows keeps that for this pair of monitors, so a clone comes up mirrored as
soon as it gets the card. Nothing runs in the clone for it and the platform
needed no change: the console's mouse and keyboard work as before.

It depends on **a monitor connected to the card**, and on the same one the
template was built with. With another, or none, build the template again.

`GPU_VIDEO=0` leaves the emulated display out. No screenshots or console, a note
on the report, and one thing fewer to find (§5).

Considered and not done: a capture program in the guest is the first thing a
sample would look for; HDMI capture works with nothing in the guest at all, and
needs a capture device and a splitter.

## 5. What a sample can still see

- **The emulated display's IDs**, with `GPU_VIDEO=1`: PCI `1234:1111`, and its
  monitor `RHT1234`. The name is the card's, the hardware ID is QEMU's.
  `automation/qemu-xen-vga-ids.patch` could change them; its NVIDIA IDs must not
  be used here, because this image has NVIDIA's driver and it would take the
  emulated card for a real one.
- **Two adapters of one name.** A PC with two equal cards exists and is rare.
- **The real hardware's identity**: the card's UUID and the connected monitor's
  serial number. The same ones in every analysis, and yours.

**KNOWN GAP: a job in twenty is lost.** Clones of this template sometimes end in
a blue screen before the sample runs, with the card and without it. The job is
`completed`, with `drakvuf exited 3` in its notes, and has to be run again.
`docs/TROUBLESHOOTING.md`, "`CRITICAL_PROCESS_DIED`", has the counts and what
was ruled out.

## 6. What the card adds to the risk

The guest programs a device that does DMA. The IOMMU confines it to the guest's
own memory; the lab's has interrupt remapping too. After a teardown Xen may log
a few `DMAR:[DMA Write] ... Present bit in context entry is clear`: the card's
last writes, refused, until the reset.

**The card's firmware.** The reset clears the card's state and not its flash. A
sample with a driver of its own could rewrite it. That outlives the clone, and
the host's firmware runs a part of it, the video BIOS, at the next boot, before
Xen. So `sandboxd` compares it with copies kept in `state/` (runbook 19 §2) after
every reset: when it starts, before a clone gets the card, and after that clone
is gone (`passthrough._check_firmware`). Two readings: the option ROM as the
host's firmware gets it, of any card, and of an NVIDIA card the whole flash
through its registers. When one differs, cannot be read, or has no copy:

- no clone gets the card again, and the platform stops offering it, until
  `sandboxd` is restarted and finds it right. Other analyses go on;
- the job that had the card says so in its notes, and what was read is kept
  beside the copy, as `….changed-<sha256>.rom` or `.flash`.

**A card that cannot be reset** is withdrawn in the same way (2026-12-29): it is
still assignable, so every later job would get it and fail. Neither that nor a
card that does not come back takes the VLAN with it (`stages._return_device`):
the job's notes say what is wrong with the card, and jobs without it go on.

After the reset and not before, because a guest can make the card show something
else: with bit 0 of NVIDIA's config register 0x50 set, the ROM window shows video
memory. Dom0, 2026-12-28: set, the ROM could not be read; after the reset it was
off and the ROM was the original. And never the copy the kernel shows for a boot
display whose ROM the host's firmware left in memory, which is that of the last
boot. That needs CSM, so CSM stays off.

**KNOWN GAP: it is noticed, not prevented.** A flash chip whose write-protect leg
is soldered to ground would prevent it: `restore-gpu-firmware.md`, first option,
not done yet.

- A Dom0 that crashes or loses power during such a job boots with whatever is in
  the flash. Secure Boot is off, so nothing else looks at it.
- A card that does not come back from a clone (`did not come back` in the log)
  was not compared. Do not reboot to get it back: shut down and take it out, or
  restart `sandboxd`, which tries the reset again and compares.
- It is the card that is asked what it contains. Firmware made to show the
  original at the comparison and something else at a boot would pass. Only a
  programmer on the chip does not ask the card (`restore-gpu-firmware.md`).
- Of a card that is not NVIDIA's, only the option ROM is compared.
- Of a card with two BIOS chips, only the one in use is read. Not known yet
  whether this card has a second (`restore-gpu-firmware.md` §3).

**KNOWN GAP: the card's memory is not cleared between two clones.** The reset
goes through the port and nothing overwrites the video memory, so a program in
the next clone that has the card may be able to read what the last one left
there: pictures of its desktop, buffers of its programs. Not measured, neither
that the contents outlive the reset and the driver's start nor that they do not.
Nothing on Dom0 can clear it: after a reset the memory answers only to a driver
that has set the card up. It would take a small trusted domain that gets the card
between two jobs and writes all of it.

**The whole flash can be compared because nothing writes it in ordinary use.**
Measured on Dom0 on 2026-12-28: its 262144 bytes were read after each of nine
analyses that listed the adapters, queried the driver (`nvidia-smi -q`), ran
`dxdiag`, changed the display mode and drew an animation with the card's clock at
1341 MHz instead of the 135 of an idle one. Not one byte changed. A driver that
updates the card's firmware would be reported as a change, which it is.

## 7. Measured, Dom0, 2026-12-23

| | |
|---|---|
| Cold boot to the desktop with an IOMMU and no device | 259 s; 32 s with the types recomputed |
| Clone's first instruction to the driver running the card | 2 s in the known slot, 47 s in another |
| Reset | through the port above the card (`reset_subordinate`). It has no reset of its own: libxl's attempt fails with `Inappropriate ioctl for device`, which it prints on a successful attach too |
| DRAKVUF with the card in the guest | traces as without it |
| Reset and comparison of the firmware, 2026-12-28 | 0.3 s: the option ROM's read 0.07 s, the flash's 0.11 s |
