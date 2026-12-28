# A real display card for Windows analyses

> **Status: §0 to §5 EXECUTED on Dom0, 2026-12-23**, Xen 4.22.0, a GeForce GTX
> 970 with an LG monitor on it. **§6 is a Candidate**: the platform half is
> migration 0017, the submit form and the queue, it passes the platform suite,
> and it has not run on the platform DomU. Until it does no job can ask for the
> card, and the jobs of §5 were handed to `sandboxd`'s own code by a script.
>
> **What this proves.** That a clone gets the host's card with NVIDIA's driver
> running it, that its desktop is in the screenshots, that a second job that
> wants the card waits for it while an ordinary one runs, and that the card
> comes back.
>
> **What it does not prove.** Anything on another card, or with another monitor.
> And not every job: about one in twenty is lost to a blue screen before the
> sample runs (`docs/TROUBLESHOOTING.md`, "`CRITICAL_PROCESS_DIED`").

The design, and the measurements behind each step:
`docs/architecture/gpu-passthrough.md`.

---

## 0. What it needs

- A CPU and a board with an IOMMU, on in the firmware. `xl info` says
  `hvm_directio` in `virt_caps`.
- A card Dom0 does not use. Dom0's own screen has to be on another one.
- **A monitor connected to the card, and left there.** The guest's screen is
  mirrored for that monitor; with another one, or none, do §3 again.
- The golden Windows image with the card's driver installed, by giving it the
  card once: note the slots it had there (Device Manager, the device's Location,
  or `xl pci-list windows_analysis` in Dom0).

In `Makefile.local`, each function with its slot in the guest:

```make
GPU_PCI := 01:00.0@4 01:00.1@5
```

Every command below is on **DOM0, as root**, in `/root/drakvuf-multios-sandbox`.

---

## 1. Dom0 leaves the card alone

```bash
make gpu_host
tr ' ' '\n' < /proc/cmdline | grep pciback     # nothing: reboot now
xl pci-assignable-list
```

It sets `xen-pciback.hide=` in `/etc/default/grub.d/xen.cfg`, has `xen-pciback`
load before the card's drivers, and rebuilds the initramfs and `grub.cfg`. On a
host already set by hand it changes nothing. `make xen` sets the same.

```
EVIDENCE 1                                                        2026-12-23
Reboot if /proc/cmdline has no xen-pciback.hide=(01:00.0)(01:00.1). Then xl pci-assignable-list prints: 0000:01:00.0 0000:01:00.1
xen-pciback.hide=(01:00.0)(01:00.1)
0000:01:00.0
0000:01:00.1
```

---

## 2. Keep a copy of the card's firmware

A guest that has the card could rewrite its flash, the video BIOS included.
`sandboxd` compares it with these copies around every analysis that has the card,
and **does not offer the card without them** (`gpu-passthrough.md` §6). Make them
before the first analysis: what is copied here is what counts as right. No VM
may have the card, and `sandboxd` is stopped.

```bash
python3 scripts/gpu-firmware.py save 01:00.0
python3 scripts/gpu-firmware.py chip-order state/0000-01-00.0.flash /root/gpu-flash-chip-order.bin
```

**Put the second file somewhere that is not Dom0.** It is the image for an
external programmer, the way back when the card has been rewritten
(`restore-gpu-firmware.md`). **Candidate** in this checkout; EVIDENCE 7 has the
first line in a scratch tree. A host with a `vbios-<date>.rom` from before the
script existed can tell whether the card still is what it was then:
`cmp /root/vbios-2026-12-23.rom state/0000-01-00.0.rom`.

**Before a reboot of Dom0**, and after a VM started by hand had the card:

```bash
python3 scripts/gpu-firmware.py check 01:00.0     # exit status 1: do not reboot
```

The evidence is of the first copy, made by hand of the option ROM alone:

```
EVIDENCE 2                                                        2026-12-23
-rw-r--r-- 1 root root 138240 Dec 23 16:16 /root/vbios-2026-12-23.rom
af497848da5996000ec5c9a52521b3317761d76809708a376713da32422f81d2  /root/vbios-2026-12-23.rom
```

Read before the first guest had the card and again after some fifty had: the
same file both times.

---

## 3. The template

`windows_gpu_sandbox`, beside `windows_sandbox` and from the same golden image.
The ordinary template, its saved state and its two PIDs are not touched.

The golden VM must be **down**, and `make setup_hooks_windows` must have run: the
new config starts from that one's. To build it again: `xl destroy
windows_analysis_gpu_sandbox` if it runs, `lvremove
/dev/vg-root/windows_gpu_sandbox`, and move `state/windows_gpu_sandbox.bak` away.

```bash
make setup_hooks_windows_gpu
```

Four minutes. It boots twice, with the card in the machine the first time only.

```
EVIDENCE 3                                                        2026-12-23
  Logical volume "windows_gpu_sandbox" created.
Desktop reached. Giving the template the card, to mirror it.
  mirrored at 1920x1080
  OK
Naming Windows' own display after the card.
  ROOT\BasicDisplay\0000: @basicdisplay.inf,%msbddfallbackname%;Microsoft Basic Display Driver -> NVIDIA GeForce GTX 970
  PCI\VEN_1013&DEV_00B8&SUBSYS_11001AF4&REV_00\3&267a616a&0&10: @display.inf,%msbdaname%;Microsoft Basic Display Adapter -> NVIDIA GeForce GTX 970
  PCI\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02\3&267a616a&0&10: @display.inf,%msbdaname%;Microsoft Basic Display Adapter -> NVIDIA GeForce GTX 970
  OK
  monitor-timeout-ac: never
  monitor-timeout-dc: never
  standby-timeout-ac: never
  standby-timeout-dc: never
  automatic maintenance: off
  OK
windows_analysis_gpu_sandbox is at its desktop, explorer.exe 4948 and services.exe 796 recorded in /etc/sandboxd/sandboxd.env.
```

---

## 4. Wait, look, save

**At least 20 minutes**, like the other templates, and do not restart it. Then
look at it, because every clone starts from exactly this:

- over VNC, the desktop and not a black screen;
- in `xl list`, not `r-----` every time you look: that is a guest still working,
  and every clone would go on with it.

```bash
xl uptime windows_analysis_gpu_sandbox; xl list windows_analysis_gpu_sandbox
xl save windows_analysis_gpu_sandbox state/windows_gpu_sandbox.bak misc/xen-vms/windows_gpu_sandbox.cfg
```

```
EVIDENCE 4                                                        2026-12-23
windows_analysis_gpu_sandbox       178  0:21:16
windows_analysis_gpu_sandbox               178  8192     4     ------     282.1
-rw-r--r-- 1 root root 8611492314 Dec 23 15:29 /root/drakvuf-multios-sandbox/state/windows_gpu_sandbox.bak
```

---

## 5. sandboxd

Restart it, so that it reads the three settings §3 wrote to
`/etc/sandboxd/sandboxd.env`. Its log says
`analyses can ask for the display card, 0000:01:00.0 in slot 4, …`; or
`not offering the display card`, with the reason.

Three jobs through `sandboxd.stages.Analysis`, offline, with a script in the
platform's place: 1 and 3 ask for the card, 2 does not. The sample lists the
display adapters.

```
EVIDENCE 5                                                        2026-12-23
16:01:50 analyses can ask for the display card, 0000:01:00.0 in slot 4, 0000:01:00.1 in slot 5
16:01:58 job3: waiting for 0000:01:00.0 in slot 4, 0000:01:00.1 in slot 5: another analysis has it
16:01:58 job1: the guest's driver has 0000:01:00.0 in slot 4, 0000:01:00.1 in slot 5 after 2 s
16:03:39 job3: the guest's driver has 0000:01:00.0 in slot 4, 0000:01:00.1 in slot 5 after 2 s
while job 1 has it, free: False
afterwards, free: True
job 1 (card: True): completed / cleanup clean / notes: null
job 2 (card: False): completed / cleanup clean / notes: null
job 3 (card: True): completed / cleanup clean / notes: null
```

What the sample was told, from the first build of the template the same day,
with the card and without:

```
ENUM \\.\DISPLAY1 | NVIDIA GeForce GTX 970 | flags 0x0 | PCI\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02
ENUM \\.\DISPLAY2 | NVIDIA GeForce GTX 970 | flags 0x5 | PCI\VEN_10DE&DEV_13C2&SUBSYS_13C210DE&REV_A1

ENUM \\.\DISPLAY1 | Microsoft Basic Display Adapter | flags 0x5 | PCI\VEN_1013&DEV_00B8&SUBSYS_11001AF4&REV_00
```

The screenshots of job 1 are the desktop at 1920x1080 with the sample's window
on it.

---

## 6. The platform — Candidate

`docs/DEVELOPING.md` §5, with nothing special to this change: stop
`sandbox-api`, apply migration 0017, start it. **The platform goes first**: an
API from before this ignores what `sandboxd` says about the card, and
`sandboxd` from before this never says it, so either order is safe and only
after both does the form show it.

Then, as the acceptance test:

1. Submit for Windows: "Use the real graphics card" is there and says `free`.
2. Submit two with it and one without. The second with it says `Waiting for the
   graphics card`; the one without runs meanwhile.
3. Open the console of the first: the desktop, at 1920x1080, and the mouse works.
4. After them, `xl pci-assignable-list` has both functions.

---

## 7. The firmware check

On Dom0, 2026-12-28, after the board's firmware went to F18b, through `sandboxd`'s
own code in a scratch tree, with a script in the platform's place. **Not
installed yet**: that comes with the next pull, the copies of §2 and a restart of
`sandboxd`.

**The card's flash was not written.** A rewrite was simulated by changing the
copy while a clone had the card, so this shows that a difference is noticed and
what follows, not that a sample can make one.

First with the option ROM alone. Its first three lines are the ROM window with NVIDIA's register 0x50 set as a
guest could set it, and after the reset (`gpu-passthrough.md` §6).

```
EVIDENCE 7                                                        2026-12-28
clean      NV50 = 00000000 | 138240 bytes af497848da59 same=True
redirected NV50 = 00000001 | OSError(5, 'Input/output error')
after reset NV50 = 00000000 | 138240 bytes af497848da59 same=True
STARTUP right: offered=True free=True in 0.20s
STARTUP missing: offered=False free=False in 0.14s
STARTUP other: offered=False free=False in 0.21s
JOB card, firmware unchanged: completed / None / cleanup clean / 58s / 25 artifacts
AFTER withdrawn: None free: True
JOB card, firmware different afterwards: completed / None / cleanup clean / 59s / 25 artifacts
    notes: display card: the firmware of 0000:01:00.0 CHANGED: sha256 af497848da5996000ec5c9a52521b3317761d76809708a376713da32422f81d2, not that of /root/gpu-fw/tree/state/0000-01-00.0.rom. Do not reboot Dom0 with the card in it (docs/TROUBLESHOOTING.md, "The display card's firmware changed")
AFTER free: False registered: [{'total_slots': 2, 'gpu': False}] saved: [('0000-01-00.0.changed-af497848da59.rom', True)]
JOB the next one that asks: failed / passthrough / cleanup clean / 9s / 0 artifacts
FLASH still the original: True
```

Then with the whole flash, the difference put outside the option ROM:

```
EVIDENCE 7b                                                       2026-12-28
STARTUP right: offered=True free=True in 0.32s
STARTUP missing: offered=False free=False in 0.20s
STARTUP other: offered=False free=False in 0.32s
JOB card, firmware unchanged: completed / None / cleanup clean / 59s / 26 artifacts
AFTER withdrawn: None free: True
JOB card, firmware different afterwards: completed / None / cleanup clean / 60s / 26 artifacts
    notes: display card: the flash of 0000:01:00.0 CHANGED: sha256 cf52247b92b2e1c5393e536208b1e3add661bcdf78ec0429c4d6471d94d8285b, not that of /root/gpu-fw/tree/state/0000-01-00.0.flash. Do not reboot Dom0 with the card in it (docs/TROUBLESHOOTING.md, "The display card's firmware changed")
AFTER free: False registered: [{'total_slots': 2, 'gpu': False}] saved: [('0000-01-00.0.changed-cf52247b92b2.flash', True)]
JOB the next one that asks: failed / passthrough / cleanup clean / 8s / 0 artifacts
FLASH still the original: True
```

The copies, and `check` with the right copy and with one byte of it changed:

```
EVIDENCE 7c                                                       2026-12-28
$ python3 scripts/gpu-firmware.py save 01:00.0
af497848da5996000ec5c9a52521b3317761d76809708a376713da32422f81d2  /root/gpu-fw/tree/state/0000-01-00.0.rom  138240 bytes
cf52247b92b2e1c5393e536208b1e3add661bcdf78ec0429c4d6471d94d8285b  /root/gpu-fw/tree/state/0000-01-00.0.flash  262144 bytes
exit 0
$ python3 scripts/gpu-firmware.py check 01:00.0
0000:01:00.0: the firmware is the one kept in /root/gpu-fw/tree/state
exit 0
$ python3 scripts/gpu-firmware.py chip-order state/0000-01-00.0.flash /root/gpu-fw/chip.bin
87f49c38285732540c91382c894e95ab41a26b73a88e6e9df137067c464f63a8  /root/gpu-fw/chip.bin  262144 bytes
exit 0
same as the image of 10:56
(one byte of the copy changed, the last)
$ python3 scripts/gpu-firmware.py check 01:00.0
gpu-firmware: the flash of 0000:01:00.0 CHANGED: sha256 cf52247b92b2e1c5393e536208b1e3add661bcdf78ec0429c4d6471d94d8285b, not that of /root/gpu-fw/tree/state/0000-01-00.0.flash. Do not reboot Dom0 with the card in it (docs/TROUBLESHOOTING.md, "The display card's firmware changed")
exit 1
0000-01-00.0.changed-cf52247b92b2.flash
0000-01-00.0.flash
0000-01-00.0.rom
```

The whole flash after each of nine analyses that used the card. In the `render`
ones Windows drew an animation: the driver gave P0 and 1278 to 1341 MHz, and P8
and 135 MHz in the `idle` one.

```
EVIDENCE 7d                                                       2026-12-28
BEFORE same=True cf52247b92b2 memory on True, redirect 0, 0.11s
AFTER adapters: job completed/None/clean 84s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER nvidia-smi: job completed/None/clean 81s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER dxdiag: job completed/None/clean 84s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER render: job completed/None/clean 81s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER displays: job completed/None/clean 79s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER idle: job completed/None/clean 81s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER render-1: job completed/None/clean 81s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER render-2: job completed/None/clean 81s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
AFTER render-3: job completed/None/clean 83s | flash same=True differ=0 [] memory on True, redirect 0, 0.11s
```

---

## 8. Taking it out again

```bash
# No analysis may be running
sed -i '/^SANDBOXD_PASSTHROUGH_WINDOWS=/d; /^SANDBOXD_INJECTION_PID_WINDOWS_GPU/d' /etc/sandboxd/sandboxd.env
lvremove /dev/vg-root/windows_gpu_sandbox
rm state/windows_gpu_sandbox.bak misc/xen-vms/windows_gpu_sandbox.cfg state/0000-01-00.0.*
```

and restart `sandboxd`. The form stops offering the card at its next
registration. For Dom0 to have the card back, take `xen-pciback.hide=` out of
`/etc/default/grub.d/xen.cfg`, `GPU_PCI` out of `Makefile.local`, then
`update-grub2` and a reboot.
