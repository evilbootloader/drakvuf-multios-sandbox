# RDTSC compensation — the guest's TSC without DRAKVUF's time in it

> **Status: on Dom0, installed by `make xen` since 2026-11-04**
> (`docs/runbooks/18-deploy-with-makefile.md` §2). The measurements below are of
> 2026-11-01, on Xen 4.20.1 builds of the search tooling; Dom0 has run 4.22.0
> since 2026-11-22 and 4.22.1 since 2027-01-01, and they have not been repeated
> on either. The Xen code is
> `automation/xen-rdtsc-poc.patch`, a squash of the operator's `drakvuf-dev/xen`
> branch `rdtsc-poc` (5fa34725a4, dc30449605, 18aaea8adf). `make xen` applies it
> and puts `rdtsc-poc=1` on the boot line; `automation/xen-rdtsc-poc.service`
> presses the `d` key once per boot. The search scripts are in
> [`evasion-tests/`](../../evasion-tests/README.md) (2026-11-02), with how to run
> them and how to adapt the limits below to another CPU's TSC rate.

DRAKVUF stops a guest vCPU for every trap: a vm_event round trip, an altp2m
switch, a single step. A program that reads the TSC twice around a trapping
instruction sees all of that time, millions of cycles where bare metal shows a
few dozen. That is the oldest red pill there is, and it found every trace.

---

## 1. What it does

With `rdtsc-poc=1`, every RDTSC and RDTSCP of a guest **created with altp2m**
exits to Xen, whatever its `tsc_mode`. Only those guests: they are the ones
DRAKVUF analyses, and the PVH platform DomU would pay an exit per RDTSC for
nothing. The `d` debug key turns the compensation on; until it is pressed the
exits are answered with the plain guest TSC.

Xen then answers each RDTSC by where it comes from:

| Read | Answer |
|---|---|
| **User mode, in a program's own code**: below `0x7f0000000000` (Linux programs, Windows images without ASLR) or `0x7ff600000000`–`0x7ff800000000` (64-bit Windows executables) | On a timeline of its own per vCPU. A read that comes at most `RDTSC_USER_CLOSE` (1M) cycles of **guest run time** after the previous one, with no sleep in between, returns that one plus 10–25 cycles, hiding up to `RDTSC_USER_LAG_MAX` (30M cycles, 10 ms). Any other read returns the guest TSC and catches the timeline up |
| Kernel mode, shared libraries, the vDSO, Windows DLLs (`QueryPerformanceCounter`) | The guest TSC, as is |

**Guest run time** is measured from each VM entry to its VM exit, so Xen's
handling of every exit DRAKVUF causes, the vm_event pauses and the waits for a
pCPU are out of it. Sleep (HLT) is not compressed: the first read after the
vCPU slept returns the guest TSC.

A compressed value is never below the guest's pvclock `tsc_timestamp`; below it
a clock read would wrap decades forward.

**RDTSCP keeps its third register.** Xen's own `EXIT_REASON_RDTSCP` case
stores the vCPU's `IA32_TSC_AUX` in `RCX` and falls through into the
`EXIT_REASON_RDTSC` case the patch changes, so a compensated read lands in
`RAX:RDX` with `RCX` already set, exactly as an uncompensated intercept does.
The 2026-11-02 review (M-15) read the patch's hunk on its own and reported
`RCX` stale; the hunk's first context line is that fall-through
(`xen/arch/x86/hvm/vmx/vmx.c`, 4.20.1). Its candidate check C-15, an `rdtscp`
in a disposable clone printing `RCX`, is still a cheap confirmation on Dom0
and has not been run.

### 1.1 Why the kernel keeps the real TSC

The Linux guests run the `xen` clocksource and clockevent: the kernel turns the
TSC into its clock (pvclock) and its timer deadlines into absolute Xen system
time. A kernel TSC behind the real one sets every timer early; the timer fires,
the kernel reads its clock, finds it early, sets it again, and the guest
freezes in timer interrupts. That was measured (2026-11-01): compressing kernel
reads, both guests froze or crawled in every test; compressing program reads
only, they ran at normal speed in every test. `TROUBLESHOOTING.md`, "The guest freezes or
crawls with RDTSC compensation on", has the symptom.

The test samples run do not need the kernel's reads compressed: a red pill
compares its own two reads, both in its own code. Kernel reads between them
(Linux reads the TSC on every return to user mode for its stack offset, and
after emulating a user-mode SIDT for UMIP) do not touch the program timeline.

---

## 2. Evidence

Measured by the operator's search tooling on Dom0, 2026-11-01, Ubuntu guest
under DRAKVUF, with a red pill detector (`rdtsc; sidt; rdtsc`, detected above
100 cycles) run every 5 s for 55 s, in both `dev-syscalls` (syscalls, cpuidmon,
hidsim) and `dev-all` (every plugin) configurations:

| Xen | Detector runs returning "detected" | Guest speed |
|---|---|---|
| Unmodified | every one | normal |
| Kernel reads compressed too | dev-syscalls none, dev-all every one | froze or crawled in every test: one detector run in 55 s |
| **This design, `RDTSC_USER_CLOSE` 1M, `RDTSC_USER_LAG_MAX` 30M** | **0 of 200, twice (10 tests each)** | normal in every test |

What lies between the detector's two reads under `dev-all`: about 1M host
cycles, of which ~700k with the vCPU paused, ~290k in Xen for 24 other exits
and ~60k of guest run time, plus one kernel RDTSC. The tighter limits failed
on that: 200k cycles of run time missed the first run after a restore (the
kernel logs UMIP's warning between the reads), 3M of hidden time missed pauses
of up to 4.7M.

Windows 11, al-khaser under DRAKVUF (`alkhaser_search.sh`, then outside this
repository, now in `evasion-tests/`): with the Windows executable range, its RDTSC around CPUID check
(14011) passes; without it, nothing on Windows is compressed and that check
detects. **The Locky check (14010) is the other way round**: in the seven runs of
2026-11-01 without that range which got as far as the timing checks, 14011
detected in all and 14010 in none.

---

## 3. Known gaps

- **al-khaser's Locky check (14010) detects on Windows.** It wants
  `CloseHandle(0)` to take 10 times `GetProcessHeap()`, and a compressed pair
  returns 10–25 cycles either way. `RDTSC_USER_PURE` (in the patch, **off**)
  returns the guest's own work for a pair with no exit between; measured
  2026-11-02, Locky was still detected in 1 run of 4.
  **`CloseHandle(0)` is a system call on Windows 11** (corrected 2026-11-14:
  this said neither call made one). The trace of job `aa879b03` has ten
  `NtClose(Handle=0)` from al-khaser at the check, 0.15 ms apart. So on
  hardware the second interval is a system call against a read of the PEB,
  and the check passes there; under DRAKVUF the system call is trapped, the
  pair has exits in it, and neither the fixed step nor `RDTSC_USER_PURE`
  gives it its length. `RDTSC_USER_WORK` (in the patch, **on since
  2026-11-15**) returns a close pair's run time less the cost of each exit, at most
  2000 cycles, in Windows executables only: the red pill's SIDT on Linux has
  the kernel's UMIP emulation and its exits between the reads, and must stay
  under 100.
- **A thread the guest moves to another vCPU between two reads gets the real
  TSC** (found 2026-11-14). Timelines are per vCPU. In job `aa879b03`
  cpuidmon has the first CPUID of al-khaser's ten RDTSC, CPUID, RDTSC pairs
  (14011) on vCPU 1 and the other nine on vCPU 3, 0.15 ms later where the
  rest are 0.03 ms apart: one pair of real length, and the check's mean went
  over its 1000 cycles. The same check passed in the searches of
  2026-11-02; under the platform's full plugin set the guest moves threads
  more. `RDTSC_USER_XVCPU` (in the patch, **on since 2026-11-15**) lets a
  program read that is not close on its own vCPU continue the timeline of
  the domain's last program read, when another vCPU made it for the same CR3
  within 6M host cycles. Two threads of one process timing themselves on two
  vCPUs can then share a timeline for as long as `RDTSC_USER_LAG_MAX` allows.
  **Measured 2026-11-15** (al-khaser search, timing checks only, 6 tests of
  `dev-syscalls` and `dev-all` each, `alkhaser-search/20261115-175722`): with
  both, clean in 12 runs of 12; with both off, Locky detected in 11 of 12;
  with `RDTSC_USER_XVCPU` alone, in 12 of 12. 14011 passed in all three, so
  this run shows `RDTSC_USER_WORK` fixing Locky, not `RDTSC_USER_XVCPU`
  fixing the move job `aa879b03` caught. Both made the default then
  (operator). **Not yet measured: the Linux red pill with
  `RDTSC_USER_XVCPU` on** (`variants/rdtsc.txt`, `xvcpu_off`).
- **A program timing up to ~0.33 ms of its own work with RDTSC sees almost no
  time pass**, and a busy wait on RDTSC runs up to 10 ms late. Compression
  cannot tell a red pill from a short benchmark.
- **The address ranges are a heuristic.** A Linux library mapped below
  `0x7f0000000000` or in the Windows band is treated as program code; an
  executable elsewhere is not. A sample loaded as a DLL is not covered.
- **The red pill's threshold is lower than bare metal with UMIP**, where the
  kernel's emulation of SIDT alone costs thousands of cycles. Passing it means
  hiding real guest work too, which is why the limits are in run time rather
  than in exits.

---

## 4. Operating it

| | |
|---|---|
| Boot option | `rdtsc-poc=1` (`XEN_CMDLINE`), unless `Makefile.local` has `RDTSC_POC := 0`. Then no guest is compensated, although `xl dmesg` says `compensation enabled` once the key is pressed; the README's "Before the first start" has what detects the sandbox then |
| Turn on | `xl debug-keys d`, once per boot; `xen-rdtsc-poc.service` does it — and since 2026-11-03 **fails unless `xl dmesg` then shows `RDTSC_POC: compensation enabled`**, the line the searches check too. `xl debug-keys` exits 0 whatever Xen did, so before that the unit read "active (exited)" on a boot where the compensation never came on. `sandboxd` logs a warning at startup when the boot line carries `rdtsc-poc=1` and the line is missing |
| Inspect | `xl debug-keys t; xl dmesg \| grep RDTSC_POC`: per vCPU the program timeline (`prog_reads`, `prog_compressed`, `prog_far`, `prog_slept`, `prog_lag`, `prog_pvclock`, `prog_max_hidden`, `prog_pure`) and the last red pill like pairs, each with host time, stolen time, guest run time, exits and the delta returned |
| Tune | the `#define`s in `xen/arch/x86/hvm/vmx/vmx.c`: `RDTSC_USER_CLOSE`, `RDTSC_USER_LAG_MAX`, `RDTSC_USER_RIP_MAX`, `RDTSC_USER_EXE_LO`/`_HI`, `RDTSC_USER_PURE`, `RDTSC_KERNEL_ADJUST` (1 compresses kernel reads too, which freezes Linux guests) |