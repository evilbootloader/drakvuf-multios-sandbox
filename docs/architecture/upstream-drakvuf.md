# Upstream DRAKVUF — comparison, provenance, and repository strategy

> Research conducted 2026-08-07 via WebSearch/WebFetch against
> `github.com/tklengyel/drakvuf`, `github.com/lfreijo/drakvuf`, and
> `github.com/CERT-Polska/drakvuf-sandbox`. Source URLs are preserved in the
> git history of this research (see the session that produced
> `docs/roadmap/project-roadmap.md`); ask if you need the full citation
> list re-derived.

## Upstream `dirwatch.c` — direct comparison

Confirmed to live at `tklengyel/drakvuf:src/dirwatch/` (`dirwatch.c`,
`distributor.c`, `Makefile.am`) — **not** under `tools/` (that directory
holds `cleanup.sh`, `clone.pl`, `preconfig.sh`, `drakvuf.sh`,
`network-setup.sh`, `tcpdump.sh`, and others, which are the clear ancestors
of this project's own `automation/*.sh`/`*.pl` naming). Upstream `dirwatch`
has the same watch → clone → configure → run → capture → cleanup shape and
essentially the same ~15-argument CLI contract this project's modified copy
uses (see `analysis-pipeline.md`).

**Known upstream bug, unverified against this project's copy:** issue #140
(opened 2016, since closed upstream) describes a timeout-triggered clone
retry failing to find its sample, because the sample was already moved out
of the incoming folder on the first attempt. This project's `dirwatch.c`
had the same retry-on-timeout structure (60s preconfig / 180s drakvuf
timeouts), so it was plausible the same bug class applied — never checked
(DRAFT-010), and now unreachable: this project's copy was deleted
2026-09-15 and `sandboxd` fetches each sample from the object store per
attempt rather than moving a file out of a watch folder, so a retry cannot
lose its sample this way.

**Plugins confirmed present in `src/plugins/`:** `filetracer`,
`fileextractor`, `memdump`, `syscalls` (all four used by this project),
plus `tlsmon` and ~30 others (`apimon`, `procdump`, `regmon`, `socketmon`,
`rootkitmon`, `ipt`, `ebpfmon`, etc.). `filetracer` gained Linux support in
upstream DRAKVUF 0.8 (2021-12-21). `injector` is a separate tool, not a
`src/plugins` entry — it injects a short-lived shellcode agent
("drakshell") during setup only, which self-terminates before the sample
runs, preserving the agentless design.

> **2026-08-24 — the inventory above has no OS split, and that turned out to
> matter.** `src/plugins/plugins.h` carries the authoritative matrix,
> `drakvuf_plugin_os_support[plugin][os]`, read directly on this date from
> both `tklengyel/main` and `lfreijo/memdump`:
>
> **45 plugins — 16 Linux-capable, 26 Windows-only, 3 Linux-only.**
>
> | | Plugins |
> |---|---|
> | **Both** | `syscalls`, `filetracer`, `fileextractor`\*, `memdump`\*, `procmon`, `procdump2`, `cpuidmon`, `debugmon`, `ipt`, `hidsim`, `libhooktest` |
> | **Linux only** | `ptracemon`, `ebpfmon`, `unixsocketmon`, `rebootmon` |
> | **Windows only** | `apimon`, `procdump`, `regmon`, `socketmon`, `rootkitmon`, `tlsmon`, `codemon`, `exploitmon`, `wmimon`, `rpcmon`, `etwmon`, `clipboardmon`, `windowmon`, `librarymon`, `objmon`, `exmon`, `ssdtmon`, `poolmon`, `bsodmon`, `envmon`, `crashmon`, `delaymon`, `dkommon`, `spraymon`, `callbackmon`, `hidevm`, `memaccessmon`, `filedelete`, `linkmon` |
>
> \* **These two are what the fork actually adds.** Upstream has
> `[VMI_OS_LINUX] = 0` for `fileextractor` and `memdump`; `lfreijo/memdump`
> sets both to 1. Everything else Linux-capable is **already upstream**, so
> the bus-factor exposure is two plugins rather than "Linux/Android plugin
> support" as a whole — see the correction in
> `docs/roadmap/project-roadmap.md` risk #8.

> **2026-09-26 — the matrix above gains a plugin that is ours: `libmon`.**
> Linux-only, in `evilbootloader/drakvuf` (`drakvuf/src/plugins/libmon`, now a
> submodule of this repository), and not in either tree the 2026-08-24
> inventory was read from. It is the Linux counterpart of `apimon`: calls to
> chosen exported functions in shared objects, with arguments and return
> values, emitting the same `api_called` record shape — which is what lets
> `get_http_info` and `capa_analysis` read apimon and libmon through one code
> path.
>
> Where apimon walks PE export tables and `NtMapViewOfSection`, libmon follows
> glibc's dynamic-linker rendezvous: `AT_BASE` out of `mm_struct.saved_auxv`,
> then `r_debug.r_brk` for a breakpoint on every later `dlopen`/`dlclose`, and
> `link_map` for what is already loaded.
>
> **Ubuntu-only, and as of 2026-09-26 that is measured rather than assumed.**
> The `r_debug` and `link_map` *layouts* are the SVR4 protocol gdb uses and
> bionic implements them too, so BlissOS is not excluded by the struct
> offsets. What v1 depends on is resolving `r_debug` through ld.so's exported
> `_r_debug` (`dl_rendezvous.cpp:268`, justified in-source with a **glibc**
> version tag).
>
> `readelf --dyn-syms` on BlissOS's bootstrap linker — `system/bin/bootstrap/
> linker64`, reached by loop-mounting `system_a.img`, since `system/bin/
> linker64` is a symlink into an APEX that is only populated at runtime —
> returns 27 symbols, and **`_r_debug` is not among them**. libmon v1
> therefore cannot arm on Android: `try_arm` fails, the retry budget runs out
> and every process is reported `not_tracked`.
>
> **The same 27 symbols contain the fix.** `rtld_db_dlactivity` is exported —
> bionic's equivalent of `_dl_debug_state`, which glibc marks `rtld_hidden`
> and which libmon's own README lists as unresolvable *there*. The two libcs
> export precisely opposite halves of the protocol:
>
> | | `_r_debug` | rendezvous function |
> |---|---|---|
> | glibc | exported — what v1 uses | `_dl_debug_state` hidden |
> | bionic | **absent** | **`rtld_db_dlactivity` exported** |
>
> So a bionic port breakpoints `rtld_db_dlactivity` directly instead of
> reading `r_brk`, and gets `link_map` from the `DT_DEBUG` route
> `dl_rendezvous_abi.hpp` already names as v2. Until one of those lands,
> `sandboxd/guests.py` gives libmon to Ubuntu and holds Android back.
>
> **This is structural, so no newer ROM fixes it.** bionic's
> `linker/linker.generic.map` is an explicit allowlist — 25 `global:` names,
> all `__loader_*` plus `rtld_db_dlactivity`, then `local: *;` — and
> `_r_debug` is absent from it on AOSP `main` as well as on this Android 14
> build. BlissOS 18 (Android 15/16) would behave identically, and there is no
> glibc Android to move to: bionic is Android's libc in every version. The
> same map is why `rtld_db_dlactivity` is worth building on — it is canonical
> upstream, not a BlissOS artifact.
>
> **2026-11-14 — both hooking libraries take entries for the program itself.
> Candidate: compiled against Dom0's flags, not yet run on a guest.**
> A hook-list line whose module is an executable and which gives an offset
> (`<path>,<name>,<hex offset>,log,…`) is placed in that program's own image.
> `sandboxd/samplehooks.py` writes such lines per job, for the functions it
> located in the sample *and* the static list already hooks by name.
>
> - **libmon.** `dl_rendezvous` reports every executable at `finalize_exec`
>   (and at adoption), interpreter or none, so a statically linked process is
>   no longer dropped at "no AT_BASE". Offsets count from the page of
>   `AT_PHDR`: the one address of the program known before it has run, for a
>   fixed and a randomised load alike. Nothing is resident at exec, and no
>   other process maps a sample's file, so these hooks wait on
>   `handle_mm_fault` returning for a fault near them, not on the CR3 tick,
>   and are never given up on.
> - **Forks are followed** (`wake_up_new_task`, in `dl_rendezvous`). The child
>   gets its parent's tracking and every hook the parent had, in libraries
>   and in the executable: until now a child that never exec'd produced no
>   libmon record at all. Operator's decision, 2026-11-14 — an Ubuntu trace
>   of a forking sample holds more `api_called` records than before.
> - **libusermode.** After ntdll, the process's own image VAD is looked up (by
>   the address in `_EPROCESS.SectionBaseAddress` since 2026-12-29, by the
>   process's path before) and offered to the hook lists like a mapped DLL. The
>   module is spelled as the VAD names it, no drive and the whole path from
>   its first `\` on (`\Users\u\Desktop\s.exe`). Both tracers take a line's
>   module for the end of a path from a separator on, so without that `\`
>   (until 2026-12-29) a dropped `C:\System32\kernel32.dll` was hooked in the
>   guest's own kernel32.dll too. A path the extractor could not read whole
>   gets no lines.
> - **Go's calling conventions** (same date, same standing). A hook line may
>   carry `goabi` (arguments in RAX, RBX, RCX, RDI, RSI, R8–R11: amd64 from
>   Go 1.17) or `goabi0` (every argument on the stack: Go before 1.17, 32-bit
>   Go, assembly functions). Both report at entry — a goroutine's stack moves,
>   so a return cannot be matched to its call. `read_hook_argument()` in
>   `libusermode/utils.cpp` serves apimon and libmon. The lines come from
>   `sandboxd/data/go-hooks.txt` (hand-written), placed where the sample's own
>   function table (`gopclntab`, read by `sandboxd/samplehooks.py` for the
>   Go 1.2, 1.16, 1.18 and 1.20 layouts) says each function is.
> - **A hook list may grow while the trace runs** (same date, same standing).
>   `sandboxd/stagehooks.py` follows `extracted/` during the trace, runs the
>   locator on each program the sample drops and adds its lines to the end of
>   the job's list. `hook_list_tail` (`libusermode/utils.cpp`) reads what a
>   list gained; libmon looks at every exec, fork and exit and also places
>   the new lines in a program already running, apimon looks when an image is
>   discovered and has every process's EXE offered again. Each set of added
>   entries is immutable once published: hooks point into it from callbacks
>   that run on several vCPU threads. Not reached: payloads that never touch
>   the disk, and the calls a stage makes before its lines are read.
> - **What the search does not find or hook is in the report** (2026-12-29,
>   tests only). `located.cut`, the same field of each of `located.stages` and
>   of `located.second_pass`, holds the reasons, and `incomplete` a line for
>   each: a limit reached, a function recognised at several places, a path no
>   line can hold (a comma, a control character), a program that could not be
>   read, dumps past the sixteenth. What a sample says of itself takes nothing
>   away: C's signatures are tried on what calls itself Go or Rust, a symbol
>   table's name does not replace what the code was recognised as nor what
>   Go's own table says, and an ELF is read as Linux loads it, whatever class
>   and byte order it claims. Not covered: a whole forged Go function table,
>   whose addresses C's signatures are not tried at, and code made to look like
>   no library's.
> - **.NET** (same date, same standing). No new plugin: managed methods are
>   hook lines like any other, made per deployment by
>   `scripts/dotnet-index.py` into `profiles/hooks-dotnet.txt`, which
>   `guests.DEPLOYMENT_HOOKS` adds to every Windows job's list.
>   - Framework methods: the ReadyToRun table of each .NET (Core) assembly
>     gives method -> entry RVA; the methods capa's rules name get a line by
>     offset. `clrcall` reads arguments the CLR's way (x86: ECX, EDX, then
>     the stack left to right), `clrstring` and `clrbytes` print a String
>     and a byte[] object. **.NET Framework 4.x**: the 64-bit ngen images
>     are indexed too, from a layout worked out on this guest's image and
>     checked per method against the owning type's row; 32-bit ones are not.
>   - The sample's own methods: a line on `CILJit::compileMethod` (address
>     from the `clrjit*.json` profiles, new rows in
>     `windows-symbol-profiles.py`) with the `pcorinfo_method_info` printer,
>     which prints each compiled method's IL size and first bytes.
>     `sandboxd/postprocessing/clrjit.py` names the method by finding that
>     body in the sample's metadata; the report has it as `dotnet_jit`.
> - **Hooks before the first instruction** (same date, same standing).
>   `drakvuf_linux_file_page_frame()` finds the frame the page cache holds
>   for a file-backed address nobody has faulted in (VMA -> file -> i_pages
>   xarray -> struct page -> frame, believed only when the page names the
>   same mapping and index, up to date and unlocked). libmon uses it for the
>   executable's hooks at exec, so the page-fault hook is only held for pages
>   that are not cached, and for library pages no other process has. Kernels
>   with a VMA list only (before 6.1). `ideas.md` has what it does not
>   re-check, and the notes on inlining and .NET recompilation.
> - **Hooks that wait for their code: `when:<hex>`** (same date, same
>   standing). A line by offset may carry `when:4883ec28??8b05`: the bytes
>   the function starts with, `??` for one that may be anything, 32 at most.
>   The hook is placed once those bytes are at the address and not before.
>   For code that is in no file -- what a packer unpacks over its own image
>   -- which a job's second run gets lines for from its first run's process
>   dumps (`sandboxd/stagehints.py`: "Run again with unpacked
>   code hooked" in a finished report's Memory and Dropped tabs, which
>   makes a second job from the first one's `hints.txt` artifact; or
>   `second_pass` through the API, both runs in one job). Until
>   the code is there the address holds the packer's data or the packer's
>   running code, and a breakpoint inside another instruction corrupts it,
>   so the bytes are the condition and not a courtesy. Each such hook that
>   apimon places has a record, `hook_placed` (`DllName`, `Function`, `Rva`;
>   2026-12-30, tests only), as every hook of libmon's has: a packed
>   program's come after its `dll_loaded`.
>   - libmon: such an entry skips the "is it in the file's mapping" check
>     (unpacked code is in none), is compared in `place_cold()` -- through
>     the process's page tables, or on the page-cache frame of a program run
>     from a memfd -- and is looked at again on *every* page fault of its
>     process, since the code arrives by a write and becomes executable by
>     an `mprotect`, neither of which faults there. **Cost:** while one such
>     hook of any process is unplaced, `handle_mm_fault` keeps its
>     breakpoint, as it does for a cold page on a kernel from 6.1 on.
>   - libusermode: a new target state, `HOOK_WAITING`. No page is asked for;
>     the target is compared when its image is hooked and again whenever its
>     process enters `NtMapViewOfSection` or `NtProtectVirtualMemory` and
>     when the latter returns, which a packer's stub does between unpacking
>     and jumping (UPX: `VirtualProtect` on the header, last thing). A page
>     that is not executable yet is left for the next look. A process that
>     joins a shared image waits for its own copy: unpacked pages are private.
>   - libmon prints `Event: executable` (`PID`, `Path`, `Base`, and `Parent`
>     for a fork) for every program: the base a hook's offset counts from,
>     which is how the first run's addresses become offsets. **An Ubuntu
>     trace has these records more than before**; nothing reads them but
>     `stagehints`.
>   - procdump2 (2026-11-15, later): **the end-of-run dumps never ran.**
>     DRAKVUF stops the wrapper class `procdump2`, which holds the OS part
>     (`wp`, `lp`) and did not pass the stop on (upstream #1769, 2024-02), so
>     `win_procdump2::stop_impl` -- the injected process's dump and
>     `--procdump-new-processes-on-finish` -- never ran: in jobs 295f5786 and
>     831d5f4c every dump is a `TerminateProcess` one and a sample still
>     running at the end has none. The wrapper now passes the stop to both
>     parts. **An Ubuntu trace now has end-of-run dumps too** (operator,
>     2026-11-15): of the injected process and of every process started
>     since the plug-in, uploaded for the sample's only.
>   - hidsim (2026-11-15): `--hid-monitor-gui` read bold button text as
>     blocks (the OCR mask took any pixel 40 off its neighbourhood's mean, and
>     a bold letter's hole is) and pressed a console's "... OK" lines instead,
>     which puts the console in selection mode and stops its program's output.
>     The mask now takes ink on the side away from the background only; a
>     label read three or more times on a screen is text; frames come every
>     second, a wander gives way to a found button, the way there is capped
>     at 0.6 s. `--hid-random-clicks` clicks at the top edge of the screen,
>     about once a second, one in two double, held ~80 ms. Measured on job
>     831d5f4c's frames: the one press is pafish's OK, at its centre.
>   - procdump2 (2026-11-15): the processes still running when the trace
>     stops are dumped oldest first, not lowest PID first. Every process the
>     analysis started is queued then and DRAKVUF waits a bounded time; the
>     sample is among the oldest, and in job 295f5786 it was never reached.
>     sandboxd waits up to 120 s for a job with procdump2
>     (`guests.PROCDUMP_STOP_WAIT`) and passes `--procdump-timeout 100`.
>   - procdump2: a Windows minidump describes 2048 memory ranges, not 256.
>     One range is one VAD and a 64-bit process's own image comes after its
>     heaps and stacks, so at 256 the list could end before the program.
>   - **Not done:** code in memory the program allocates elsewhere (a
>     reflectively loaded DLL, shellcode). No line can name such a region;
>     `ideas.md` has the design. A hook placed and then lost because the
>     packer remapped the page is not placed again.
> - `dl_rendezvous` now tells its consumer of every exec and exit, not only
>   those of processes it tracked: a dynamic program that exec'd a static one
>   used to keep its breakpoints.
>
> The immediately useful consequence: **`procmon`, `procdump2`, `cpuidmon`,
> **`-a` is restrictive, verified 2026-08-26.** `src/main.cpp:438` enables
> every plugin by default, but the first `-a` calls `disable_all_plugins()`
> (`:167`) and then enables only what is named — so listing four plugins runs
> exactly those four. `-x` (`disable_plugin`, `:143`) excludes one without
> re-listing the rest.
>
> This matters beyond configuration: it means `hidsim` has **never run** in
> this project, so no existing trace contains the synthetic mouse input it
> injects. Had `-a` been additive, every Ubuntu and Android trace would have
> carried randomly-moving-mouse activity that no report attributes to
> anything.
>
> `ipt`, `hidsim`, `ptracemon`, `ebpfmon` and `unixsocketmon` are available to
> Ubuntu and Android today, upstream, and none is enabled.** `procmon` is the
> process tree; `cpuidmon` records the sample's own hypervisor-detection
> attempts; `hidsim` injects synthetic mouse and keyboard input.
>
> Two caveats. This was read from the **branch tip**, not the pinned
> `52df0bc8044d3033af3259312787560dbb8caa12` — the matrix may differ there.
> And the matrix says DRAKVUF **permits** the plugin, not that it produces
> useful output against our guests; that needs the per-guest validation
> matrix pattern from `docs/checklists/android.md` §0.4. DRAFT-050 owns both.

> **2026-12-25 — an argument can decide whether a call is reported.
> Run in a Windows clone the same day.** `ArgumentPrinter::selects`/`select`, asked by apimon before it
> does anything else for a call: for a function every program calls all the
> time. The one user is the hook-list type `bits_rpc_message` on rpcrt4's
> `I_RpcSend` and `I_RpcSendReceive`
> (`docs/architecture/sample-scope.md` §4.1). A DRAKVUF without the type prints
> such an argument as a number and reports every call. `rpcmon` hooks the same
> two and prints the interface and method of each call, not its strings.

## `lfreijo/drakvuf`, `memdump` branch — provenance

This is an **in-house/personal fork**, not a branch staged for upstream
merge — a GitHub search for issues/PRs referencing "memdump lfreijo"
against `tklengyel/drakvuf` returned zero results. Treat it as internal
work with no upstream safety net, not a tracked open-source contribution.

The pinned commit recorded in `docs/checklists/android.md` §0.1,
`52df0bc8044d3033af3259312787560dbb8caa12`, is the branch tip as of the
last push (2026-05-11) — it is actually a `filetracer` bugfix (an
integer-overflow/UB fix in an ACE-size bounds check), **not** the commit
that adds Linux plugin support. The commit that actually matches this
project's description of the branch ("custom memdump plugin support") is
an earlier one, dated 2026-03-13:
`8dc77880c405914348539fc6e0952c772f8749dc`, titled "Add Linux support for
memdump, filetracer, fileextractor, and syscalls plugins."

**Bus-factor risk:** multi-OS plugin support (the Linux/Android plugin
extensions specifically) depends on this single-maintainer, unmerged
branch. Recommend mirroring/backing it up and documenting exact pinned
commits rather than relying on the fork remaining available (DRAFT-024).

## Repository strategy recommendation

**Recommend a separate, independently-versioned checkout of DRAKVUF with
pinned-revision documentation — not a git submodule, and not vendoring.**
This matches the explicit instruction to not blindly vendor hundreds of
megabytes of upstream history into the automation repository, while still
giving reproducibility (exact commit pinned and recorded, as already
practiced in the checklists' "Record platform versions" sections).
Confirm this via an actual build-from-pinned-revision test before treating
it as settled (see roadmap "Architecture decisions needing experiments").

**Corrected 2026-08-11 (CONF-11).** This section previously read "Do not
begin modifying DRAKVUF engine code itself until a stable per-OS pipeline
exists (Milestone M9, deliberately last)." That is no longer the project's
direction: **modifying the engine — adding functionality to DRAKVUF, not
just orchestrating it — is near-term intended work.**

This correction is unlike the others in the same pass, and the difference
is worth stating: nothing in the repository contradicted the old sentence.
Ordinary drift leaves a seam — one document disagreeing with another, or
with the code — and here all four locations that stated the M9 constraint
agreed with each other. Only the project's actual direction disagreed with
all of them, so a reader had no signal the constraint was stale and would
have deferred engine work, citing M9 correctly.

Two consequences that change technical statements rather than sequencing:

- **DRAFT-024's purpose changes.** Pinning both upstreams is currently
  justified as bus-factor insurance (roadmap risk #8) at P2. If engine code
  is about to be modified, a pinned revision becomes the baseline those
  changes are diffed from — a prerequisite, not a precaution.
- **DRAFT-010 is moot.** It wanted this project's `dirwatch.c` interface
  documented, and its unresolved `dirwatch.c` / `dirwatch_old.c` authority
  question settled. Both files were deleted 2026-09-15; the authority
  question is answered by neither being authoritative. What survives of the
  interface is recorded in `docs/architecture/automation-files.md`.

Milestones are deliberately **not** renumbered here; the affected drafts
propose their own resequencing.

## DRAKVUF Sandbox (CERT-Polska) — what's reusable

See `docs/roadmap/project-roadmap.md`'s reuse-vs-build table for the
condensed verdicts (Flask+RQ+Redis queue: reuse/adapt; TLS visibility via
tlsmon: Windows-only, therefore **applicable to the Windows track and to
nothing else** — not the blanket "not applicable" this line used to read,
now that Windows is current; VM lifecycle via snapshot-restore:
not applicable to this project's clone-per-run model, and additionally
confirmed non-viable in the nested Xen-inside-Proxmox setup this project used
until 2026-08-28 — not re-tested on bare metal — per
`docs/checklists/windows.md`; capa integration: reuse/adapt, capa v7.2.0
added a native DRAKVUF-log feature extractor).