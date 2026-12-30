# Sample scope — what is the sample's, and what is not

> **Status: committed 2026-11-13 (`3cbb3f2`) and on Dom0 since that day. Jobs
> have run on it, and what they show has not been checked against this
> document.** When it was written, on 2026-11-12, the post-processing half had
> been **replayed** over the recorded traces of five jobs, and the DRAKVUF half
> and the analysis clock had been exercised by no trace at all. Every sentence
> below about what a guest, DRAKVUF or Dom0
> *does* is read from code, and is unverified until the boxes in
> `docs/checklists/windows.md`, "To confirm on Dom0: the sample-scope work",
> and `docs/checklists/ubuntu.md`, "To confirm on Dom0: the sample-scope
> work", are ticked by a transcript.
>
> **Which commit has what.** `3857c8b` (2026-11-12) carries the first batch of
> hook removals and pins the drakvuf submodule at `9722578`. `3cbb3f2` carries
> everything else here: `sandboxd/` (clock, launcher, network scope, followed
> processes, the second batch of `hooks.txt`), the `drakvuf` submodule at
> `c660962`, and the `sandboxd/data/cape-community` submodule at `5ca7d20`. What
> Dom0 runs is `docs/CURRENT-STATE.md` §1.2's to say.

A job's page answers "what did this sample do". Until 2026-11-12 it answered
"what happened in the guest between the injection and `-t`, in the processes
under the injected one, plus everything on the wire". Those are different
questions, and the difference was measured on a benign installer scoring
**Malicious 8.0**.

This document records where the line is drawn, who drew it, and on what
evidence: the launcher, the wire, the processes the sample takes over, the
clock, and what a hook is allowed to cost.

---

## 1. The evidence, and what it does not cover

**Five jobs the operator ran on 2026-11-12**, their recorded traces analysed
in the development container:

| Guest | Sample | What it showed |
|---|---|---|
| Windows | `SteamSetup.exe`, a benign installer | scored Malicious 8.0 with 24 signatures; needs elevation |
| Windows | a malicious `.js` under WScript | `TlsGetValue` alone made `api_spamming` fire — 1.38 M events |
| Windows | a Quasar RAT client | spent its whole window in key derivation, nine hooked calls per round |
| Ubuntu | a shell dropper | — |
| Ubuntu | a static i386 Mirai-family bot | 0 filetracer records against 245k opens; capa did not finish |

Measured on those traces, with the hook list as it was:

- **apimon produced 0.66–2.0 M events per Windows job, and six trivial hooks
  were 61–81 % of them.**
- **The samples started 37, 45 and 63 s into 120–180 s traces.**
- The benign installer scored 8.0 with 24 signatures.

**A replay is the post-processing re-run over the recorded trace.** It
exercises `cape_plugin` and the signatures against records an older DRAKVUF
and an older hook list wrote. It says **nothing** about the DRAKVUF-side
changes (§7.1), the analysis clock (§5), the finish-time dump (§6) or the
hook list's effect on a live guest (§2) — no trace has exercised any of them.

Replay of the same five traces with every post-processing change:

| Job | Before | After |
|---|---|---|
| `SteamSetup.exe` | 8.0, 24 signatures | **2.8**, 8 behavioural signatures |
| the `.js` | 9.0 | 7.0 |
| Quasar | 8.0 | 4.7 |
| the shell dropper | 6.0, 16 signatures | 6.0, 20 signatures |
| the i386 bot | 6.0, 10 signatures | 6.0, 12 signatures — and **8.0** once its process dump is YARA-scanned |

These figures are the operator's analysis of 2026-11-12, recorded here as
given; the traces are not in the repository and this document reproduces no
output from them.

---

## 2. The hook-list policy

**DECISION (operator, 2026-11-12).** An apimon or libmon hook is removed
**only when no capa rule, CAPE signature or `cape_plugin` processing uses
it**. One that something uses is the operator's call, case by case.
**`no-retval` is the accepted middle option**: the hook reports at entry, one
trap instead of two, and keeps its arguments.

**Why a policy at all.** One Dom0 core saturates per trace
(`docs/CURRENT-STATE.md` §1.2, "Capacity"), and the only lever is fewer
events. But the 2026-11-11 decision was "hot functions no longer excluded",
and a hook list trimmed by frequency alone removes exactly the calls a packer
or a loader is recognised by. So frequency nominates a hook; only "nothing
reads it" removes one.

### 2.1 Windows — `sandboxd/data/hooks.txt`

Removed with the operator's approval. **Committed in `3857c8b`:**

| Hook | Why nothing loses it |
|---|---|
| ntdll `RtlAllocateHeap`, `RtlCopyMemory`, `RtlMoveMemory` | only `optional` terms in two capa rules; 70 % of apimon's events on the `SteamSetup.exe` job (the commit's own figure) |
| the 42 ntdll `Zw*` lines that share an address with an `Nt*` line | DRAKVUF printed one record for the pair, the `Nt` one — the `Zw` line never produced a record of its own |

**In `3cbb3f2`:**

| Hook | Why |
|---|---|
| kernel32 `TlsGetValue`, kernelbase `TlsSetValue` | **the capa rules "get thread local storage value" and "set thread local storage value" no longer match dynamically** — the cost, stated. `TlsGetValue` made `api_spamming` fire on WScript: 1.38 M events in one job |
| ntdll `RtlImageNtHeader`, `RtlImageNtHeaderEx` | capa "access PE header", which the loader made true of every process |
| kernelbase `GetProcessHeap` | its capa rule is `dynamic: unsupported` |
| `memcmp` in msvcrt and ucrtbase | nothing reads it |

`no-retval` added, same commit: advapi32 and cryptsp
`CryptCreateHash`/`CryptHashData`, advapi32 `CryptGetHashParam`/
`CryptDestroyHash`, bcrypt `BCryptCreateHash`/`BCryptHashData`/
`BCryptFinishHash`/`BCryptDestroyHash`. A RAT spent its whole window in key
derivation, nine hooked calls per round; these are the hooks of that loop.
Something reads them — `encrypted_ioc` filters on `CryptHashData` — so they
stay, at one trap each instead of two.

Three more edits are in the same commit, none of them a removal:

- `LdrGetProcedureAddress`, `…Ex` and `…ForCaller` type `ProcedureName` as
  **`pansi_string`**, a new apimon argument type (§7.1). **On a DRAKVUF that
  does not know the type the name is printed as the raw value**, as any
  unknown type is (`so-hooks-linux.txt`'s header states the rule) — so this
  line and the binary deploy together or the argument stays a pointer.
- `BCryptCreateHash`'s `pbSecret` and `BCryptHashData`'s `pbInput` go from
  `lpcstr` to `buffer[cbSecret]` / `buffer[cbInput]`: the bytes, by their own
  length.
- A `kernelbase.dll,CreateProcessInternalW` line is added, beside the
  `kernel32.dll` ones that were already there.

**2026-12-29: a call whose return is not seen is in the trace.** apimon and
libmon report a call at its return. One that never got there (left by an
exception or for another stack, a return address that is not mapped, still
waiting when its process or the trace ended, an `execve` that succeeded) had no
record at all; it has one now, with the time of the call, `ReturnValue` `null`
and without the arguments the call was to fill in (`return_tracker.h`).
`CallerKnown` `no` in an apimon record: `Caller` is the return address, as the
stack above a system DLL could not be followed to the code that made the call,
or the return address follows no call instruction (`apimon::find_caller`).

**2026-12-28: `_wcsicmp` in msvcrt and ucrtbase is `no-retval` too.** It was
195,932 of the 614,327 API calls in one kept 150 s Windows trace (32 %), and
its return trap about 10 % of that trace's breakpoint hits. No CAPE signature,
capa rule or `cape_plugin` code names it beyond its category, so nothing reads
its result; both strings are still recorded. **The effect on a job's speed is
UNMEASURED**: these are shares of one recorded trace.

**2026-12-30: two lines added for scripts**, `amsi.dll` `AmsiInitialize` and
`AmsiScanBuffer` (`script[length]`, an argument type of its own: text as text,
64 KiB of one call and 32 MiB of a run at most). Windows' script engines, Office's
VBA and the CLR hand AMSI what they are about to run, and `AmsiScanString` ends
in `AmsiScanBuffer`. No program without a script calls it; in twelve everyday
recordings `amsi.dll` was in one to six processes and no script engine in any.
JScript and VBScript give it what the script *calls*, not its source. The hook
does not depend on AMSI being left alone: a page that is written is copied again
and its breakpoint put back, so a patched `AmsiScanBuffer` still shows its text,
and the return it was patched to give is what `amsi_scan_refused` reads. Kept out
of it is what is never scanned: `amsi.dll` not loaded, or the engine told not to
ask. **In today's Windows image it is never started** (2026-12-30, on a guest):
`AmsiInitialize` returns `0x80070103`, because Defender is off and no other
provider is registered, so PowerShell, JScript and VBScript ran and no text of
theirs was scanned. A program that called AMSI itself was read, also after it had
patched `AmsiScanBuffer`. The two lines give script text once the image has a
provider; until then `incomplete` says so for each engine that was loaded.

**2026-12-29: 29 lines added** for calls that CAPE's signatures filter on and
capa's rules do not name (`DebugActiveProcess`, `EnumDisplayDevicesW`,
`NtSetInformationProcess`, `RtlAddVectoredExceptionHandler`...): seven enabled
signatures had no call they could match on, and the report does not name such
a signature. They stand above the generated block. Not added, for how often
every program calls them: `NtClose`, `NtCreateEvent`, `NtDuplicateObject`,
`NtQueryInformationToken`, `NtQuerySystemTime`, `NtWaitForSingleObject`;
`test_cape_argument_names.py` holds the list of what cannot be hooked. **The
events they add to a job are UNMEASURED.**

**The file's size, for anyone meeting an older figure:** 1,403 hook lines
before `3857c8b`, 1,358 at it, **1,352** at `3cbb3f2` (lines that are
neither blank nor a comment). `CURRENT-STATE.md` §2b has the superseded
counts.

### 2.2 Linux — `sandboxd/data/so-hooks-linux.txt`

**Committed in `3857c8b`:** libc `read`, `write`, `poll`, `ppoll` removed.
Each is a thin wrapper over the syscall of the same name, which the syscalls
plugin — and filetracer, for the first two — already records; the lines
printed pointers only; no signature, Falco rule or Behaviour bucket reads
the libmon record.

**This reverses part of the 2026-11-11 decision** ("hot functions no longer
excluded") **for these four**, and the file's own header says so, with the
figure: 57 % of libmon's calls on an idle desktop, two traps each. The rest
of that decision stands.

### 2.3 What has not been measured

**Event volume before and after, on the same sample, on a live guest.** The
percentages above are shares of recorded traces. What removing a hook does to
a guest's speed — and therefore to how late the sample starts (§5) — is the
point of the exercise and is unmeasured.

---

## 3. The launch is sandboxd's, not the sample's

**DECISION (operator, 2026-11-12).** On Windows the injected

```
cmd.exe /c PING.EXE -n 5 127.0.0.1 >nul & "<sample>"
```

its `conhost.exe` and the `PING` are **`launcher`** processes. They feed no
signature, no summary, no enhanced event and no capa. They **stay in the
process tree and in the call log**.

**Why.** The shell exists because DRAKVUF arms after it injects
(`analysis-pipeline.md`, "Sample execution: the launch delay"). A shell that
creates a suspended process, writes its parameters and resumes it is every
Windows job: **9 of the benign installer's 24 signatures** were the launch's.
Scoring them scores sandboxd.

The rules, in `cape_plugin/launch.py` (one definition, read by
`trace_split.follow_transfers` and `behaviour.mark_launcher`):

1. **A process is a launcher only when DRAKVUF was told to start the launch's
   shell in it (the `inject` record's file, by its whole path) *and* it started
   the wait.** A job launched directly (until 2026-12-30, a name `cmd.exe` would
   read) marks nothing, whatever the file is called: until 2026-12-24 the rule
   compared names, and a sample submitted as `cmd.exe` could be the launch.
2. **Then so are the wait and the shell's `conhost.exe`, and the
   `explorer.exe` of the hand-off** — each by its whole path (`System32`, or
   `C:\Windows\explorer.exe`) *and* by its place: the console host is there
   before the wait, the wait is the shell's first, the hand-off is the one
   process started right after it, and never by a `.bat` or `.cmd`. By name
   alone a sample submitted as `conhost.exe` with a command line, or a payload
   a script dropped under that name, was the launch and was not scored (until
   2026-12-24).
3. **The root `cmd.exe` stays the sample for a `.bat` or `.cmd`** — the shell
   runs those in itself, so that process *is* the sample. Its wait and its
   console host are still marked. The submitted file is told by its name; a
   script that a launch command names, out of an archive, by the shell opening
   it to read it (filetracer's `NtCreateFile` with `GENERIC_READ`, 2026-12-29).
4. **A launcher process a sample process injects into stops being one.** It
   runs the sample's code from then on and is scored whole — the split is by
   process, not by time. `trace_split.launcher_followed` lists them.
5. **A launcher is no source of a control transfer** (§4): what the shell does
   to its child is process creation, sandboxd's doing.

**With a launch command** (2026-12-26) the rules are the same: the shell and its
wait are `launcher`, and what the command starts is the sample. Seen on Dom0
that day for `rundll32.exe`, `regsvr32.exe` and a ZIP's `WScript.exe`.

The switch is `skip_launcher` in `CapeConfigSection`
(`sandboxd/postprocessing/plugins/plugin_base.py`), default on. Off scores
them as the sample, as before 2026-11-12.

**As administrator** (2026-12-26) they are the same too. The consent prompt is
turned off by the network step, before the trace.

**Which process DRAKVUF was given** (2026-12-30). The PID in the `inject` record
comes from a handle in explorer.exe's memory (`win_shellexec.c`), which a sample
that is started directly, without the wait, can write to while `ShellExecuteEx`
returns. So the program that PID runs is compared with the file DRAKVUF was told
to start (`_WindowsEvidence._other_than_named`). Where they differ, every process
that runs the file is the sample's as well, the named one stays, and the report's
`incomplete` list says what DRAKVUF was given and where the file runs
(`trace_split.misnamed`). **It is no verdict**: a program that has the file on its
command line or opened it (Word and a document, `cmd.exe` and a `.bat`) is not
remarked upon, and one that did neither is described, because a shortcut's program
looks the same.

**Linux has no launcher.** The shell `exec`s the sample, so the injected pid
*is* the sample: `GuestPaths.shell_stays` is false for Ubuntu and Android and no
process of theirs is ever looked at. It used to rest on "no wait child", which
the sample can supply. It did not even have to: the launch's own `sleep 5` is
forked by the process that becomes the sample, so any sample whose last exec was
a `sh` was left out of its own report (the trace of 2026-12-04, `sleep` PID 3998
under the sample's 3993). A job that runs as the user puts `setpriv` before that
shell, in the same pid: its `setresuid` and `capset` are in the trace as the
sample's first calls.

**Unverified:** that every live trace's `conhost.exe` is the shell's child and
is there before the wait, and that its `PING` command line reads as `guests.py`
wrote it — all were true of the recorded Windows traces (in those of 2026-12-04
the console host is already in procmon's list of running processes). Where one
is not, that process is scored as the sample's; nothing of the sample is lost.

---

## 4. The wire, and the processes the sample takes over

### 4.1 `network` is the sample's

**DECISION (operator, 2026-11-12).** `capture.pcap` is the clone's whole
interface; `cape_results.json`'s `network` is the sample's share of it.

`cape_plugin/modules.py`, `Network._drop_background`: a pcap-derived entry —
`hosts`, `tcp`, `udp`, `http`, `tls`, `dns`, `domains` — is dropped when
socketmon or unixsocketmon attribute its peer, or its name, **only to
processes outside the sample**. How many went, per kind, is
**`network.background`**. A name goes by who was seen to ask for it: the
resolver's callers (Windows), a question sent to port 53 over a process's own
socket (Linux, but for `systemd-resolved` and its like, which ask for others),
a service's request to it. It does not go by the addresses it leads to
(2026-12-29): whoever owns the name chooses them, so one that led to an address
Windows' own processes talk to was taken out, and under FakeNet every name does.

**What no plugin attributed to anyone stays.** A flow the instrumentation
missed is still on the wire, and dropping it would turn a hooking gap into a
clean report. The report page follows the same rule and marks it
*unattributed* (`unattributed` in `dns` and `domains`; `Report._cut_network`, `Report.unattributed` in
`platform/sandbox_platform/cape.py`); until 2026-12-24 it listed only far ends
the sample was seen to use.

**What a Windows service fetched is not dropped but told apart**
(`service_transfers.py`). BITS, WebClient and the SMB redirector connect for
the program that asked. Where a sample process named the host — in a UNC path
it opened, on a `bitsadmin` or `Start-BitsTransfer` command line, by asking
the resolver for the name BITS or WebClient then used, or in its own call to
BITS — the connection is the sample's, with `service` naming who made it.
Every other connection a service host or the kernel made from the sample's
start on is in **`network.services`**, with the program that gave BITS the job
where its call was seen (`requested_by`), or with a note where the sample used
BITS and nothing says whose job it was.

**The call to BITS** (`bits_jobs.py`, 2026-12-25). A job made through COM
(`IBackgroundCopyJob::AddFile`) names its URL in the RPC message between the
two processes alone. apimon reads it there: `hooks.txt` has rpcrt4's
`I_RpcSend` and `I_RpcSendReceive`, which every COM call to another process
goes through, with the argument type `bits_rpc_message`. DRAKVUF's
`RpcMessagePrinter` reports only the calls on a BITS interface that carry a
string; every other call costs a breakpoint and two small reads. A method that
has strings (`AddFile`, `SetNotifyCmdLine`...) with another number of them in
its message is reported with `Unread`, the message's length: one could not be
read, or one is there that is no parameter, and the parameters' names may be
shifted (2026-12-29). Which job a
request of the service belongs to is decided by its URL, then by host and
port, then by host, among the calls made before it. An encrypted connection
has no URL: it goes by the name the service asked the resolver for in the ten
seconds before, and where two programs are possible it is not the sample's
and says so.

What that leaves:

- **a redirect** to a host nobody named is in `network.services`, with a note;
- a job is the sample's **after its processes are gone**, for as long as the
  trace runs; one that BITS had not come to by then has the call alone;
- a call that failed (a URL BITS refuses) looks like one that worked: it is
  reported when it is made;
- a program that talks to the service **without these two functions** (an ALPC
  client of its own), or through another program (WMI, a scheduled task),
  leaves no such record. Where the BITS class was opened, the hooks were in
  place and no call gave the service a file or a command, `incomplete` says so
  (2026-12-29; until then any call was enough, `CreateJob` alone too), and since
  2026-12-30 how many jobs were made and given neither, beside others that were.
  One that makes some jobs through COM and others wholly another way is not told
  by its calls: what those transfer is in `network.services` with a note, the
  command one of them runs is nowhere;
- **through a proxy** (`SetProxySettings`) the service looks up the proxy and
  connects to it: both are the sample's, as is every name it gave BITS;
- the process of a record is DRAKVUF's word, everything else the caller's
  memory: a program can claim a transfer for itself, not for another.

**Seen in a guest** (2026-12-25, a Windows clone with FakeNet, one run on each
engine): a program that gives BITS two jobs through COM, one with `AddFile` and
one with `AddFileSet`. Before, both hosts were in `network.services` with "no
record says whose job this was". After, all four requests have the program's PID
and `BITS (PID …)` as their service, and the two files are among its written
files. The four records were the only ones of these two functions in the trace.

**Why.** The three Windows jobs listed 18 hosts and 11 HTTP requests each,
none a sample process's (the method's own docstring) — a browser's, an
updater's and the resolver's traffic, scored as the sample's.

Two details that decide attribution:

- **The owner is socketmon's `OwnerPID` where it has one** (`Network._owner`):
  a kernel-side send runs in whatever process was current, and NetBIOS from
  System was printed with a console host's PID.
- **Only in `scope: sample`.** With `scope: all` nothing is background.

`tlskeys` is **not** cut: tlsmon hooks lsass, whose records name no client,
so the key file is the whole guest's — as the capture it decrypts is.

### 4.2 Injection into an excluded process is followed

**DECISION (operator, 2026-11-12: "If a sample injects to one of the
excluded processes we should follow that").** A process outside the tree
becomes the sample's from the moment a sample process makes it run code
(`cape_plugin/trace_split.py`, `_WindowsEvidence` and `follow_transfers`).

| Counts as a transfer | The record it rests on |
|---|---|
| remote thread | `NtCreateThreadEx` / `NtCreateThread` whose `ProcessHandle` is not the caller's own |
| queued APC | `NtQueueApcThread`, `…Ex`, `…Ex2` on another process's thread |
| thread context set | `NtSetContextThread`, or `NtSetInformationThread(ThreadWow64Context)` for a 32-bit thread |
| code put into it, with no thread seen made to run (2026-12-27; `how` ends in `no trigger seen`) | `NtWriteVirtualMemory` into another process where the memory may run: a page the bytes landed in was executable (`TargetExecutable`), or the same process allocated or protected memory there as executable (`NtAllocateVirtualMemory[Ex]`, `NtProtectVirtualMemory`). Or an executable section mapped into it (`NtMapViewOfSection[Ex]`): asked for with an execute bit, or (2026-12-29) an image, whose view has the image's own rights whatever the call asks for. An image is told by the section the thread made last (`NtCreateSection` with `SEC_IMAGE`, of a file that is not Windows' own), for no record says what a section handle is. Any other view is data, as a write is, until that memory is made executable |

**Whose a handle is, the engine says** (since 2026-12-27, `syscalls/win.cpp`):
each of those records, and the writes and mappings before them, carries
`TargetPID` and for a thread's handle `TargetTID`, read from the caller's
handle table as the call is made. A handle that was duplicated, inherited or
taken with `NtGetNextProcess` / `NtGetNextThread` names its process as any
other. **`null` is an answer too**: at the call the caller's table had no
process, or thread, under that handle — one closed, of another kind, past the
table's end, or with bit 31 set, which the kernel keeps for its own callers —
and the kernel refuses the call. It is listed in `transfers_unresolved` and
follows nobody. So is a call whose handle another thread closes while the call
is in progress (2026-12-29): something else can have been opened under the
number by the time the kernel looks it up. It is printed a second time, with
`null` and the closing thread in `HandleClosedBy`. Neither procmon's record of an older open under that number
nor memdump's or apimon's lookup of the handle, which do not ask what it is
open on, stand against it, memdump's "CreateRemoteThread heuristic" for the
same call included: until the second review of 2026-12-27 a handle that
`NtDuplicateObject` had closed with its source had `explorer.exe` followed for
a thread the kernel refused (refused on a clone, runbook 21 §10). A record
with **no** `TargetPID` — an older engine's, or a guest whose structures the
engine does not know — is resolved as before, from the handles procmon saw
opened (`NtOpenProcess`, `NtOpenThread`, `NtCreateUserProcess`, until
`NtClose`), from memdump's reading of a write's handle and from apimon's of a
thread handle. A call whose target nothing
names is listed in **`trace_split.transfers_unresolved`**, once for each call,
rather than guessed. Until 2026-12-27 that held for process handles only: a
thread handle nothing resolved was left out without a word, so an APC queued
through `NtGetNextThread`'s handles was in no part of the report (seen on a
clone, runbook 21).

**Why a write can be a transfer with nothing started.** What makes a process
run bytes put into it need be no call into that process: an entry of its
thread pool's queues (PoolParty), a pointer its own threads call through, a
window message. So the write counts where the memory may run, and only from a
sample process into a process outside its tree. That keeps out what made
"a write alone" unusable before: `NtWriteVirtualMemory` and `NtResumeThread`
on another process are every process creation (the creator writes its child's
parameters), and an executable section mapped into another process is csrss's
and svchost's daily work (32–47 and 6 a job in the recorded traces) — none of
those is the sample writing into a process that is not its own. **Bytes that
nothing made executable are data and are not followed**: they are listed in
**`trace_split.remote_writes`**, and `incomplete` says that what those
processes did afterwards is not in the report. Where a write came before a
thread made to run in the same target, the thread is the transfer and `how`
names both. The process is the sample's from the moment the bytes could run, not from
that thread on (2026-12-29): a queue of the target's own can run them long
before, and an APC a minute later, for nothing, had what it did in between
left out as done before the sample was in it. **Of each pair of processes the
first and the last time are kept**, and each counts only where the source was
the sample's by then: a service host writes into a service it hosts and starts
a thread there in its own right, and that must not stand for what it writes
there once the sample is in it. **Bytes written where they could run already**
(`TargetExecutable` 1) are kept whatever thread came later, and are the moment
the process is the sample's: a function of the shell's written over runs when
the shell next calls it, and an APC queued twenty seconds later for nothing
must not move that moment. A write of no bytes is none. One whose every page
was there and could not run (`TargetExecutable` 0) counts only with memory
made executable **after** it: with the last times of both taken together,
memory a service host had made executable in its own right made code of the
plain data the sample wrote there.

**What the process did before that moment is its own and left out**
(`Process.sample_since`): of explorer.exe's 22,161 calls in a job of
2026-12-24, 21,517 were made before the sample was in it. How many records
that was is in `incomplete`. Until then a followed process was reported
whole. The price: where the sample was in the process earlier, by a way that
is no transfer here (a window hook, a callback table), that stretch is not
shown.

**A child is its creator's, whatever parent it was given.** A Windows creator
names its child's parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, or
`NtCreateProcessEx`'s `ParentProcess`), and every record of the child carries
that name as its PPID. procmon's record of the creation is the creator's own, so
`process_tree.py` keeps both (`Process.creator` beside `parent`) and a process is
the sample's by either: the PPID can add one — AppInfo's `svchost.exe` starts an
elevated program and names the one that asked — and never take one out. Until
2026-12-24 it did: a payload started with `explorer.exe` for its parent was in no
part of the report. `parent_id` is still the PID Windows shows; `parent_seqid`,
which the process tree links by, is the creator where that one is the sample's.
What the creator does in the new address space before the kernel gives the
process a PID is recorded with PID 0, the creator's thread and the child's name
and parent; it is the process that thread creates next, where parent and image
agree (`ProcessTree.not_yet_numbered`, 2026-12-29: 45 of 45 such records of two
runs). Where none follows, a node with PID 0 keeps them and is never the
sample's. A creation whose returned handles were overwritten names its process by the
thread it started; with both handles gone and another parent named, nothing does,
and the report's `incomplete` says how many. Since the engine of 2026-12-25 the
record has the process from the kernel (`ChildPid`), whatever the handles say.

**Broker-started children are followed on an exact command-line match** —
an equality, never a guess:

| The sample… | …then this broker creates a process from exactly that command |
|---|---|
| registered a service (`CreateService*` / `ChangeServiceConfig*`, `lpBinaryPathName`) | `services.exe` |
| ran `schtasks /Create … /TR <command>` | the Schedule service's hosts (`svchost.exe`, `taskeng.exe`, `taskhostw.exe`) |
| ran `wmic process call create <command>` | `WmiPrvSE.exe` |
| gave WMI a command (`Win32_Process.Create` through `IWbemServices::ExecMethod`: PowerShell, a script's `GetObject`, its own call; 2026-12-30) | `WmiPrvSE.exe` |
| gave a BITS job a command (`SetNotifyCmdLine`, by COM or `bitsadmin`; 2026-12-29) | the BITS service's `svchost.exe` |

What a program asks WMI for is in the same two calls as what it gives BITS
(§4.1), I_RpcSend and I_RpcSendReceive: every client of WMI ends there, a
script, PowerShell and wmic.exe too. The engine prints the namespace, the query,
the class or the method of an `IWbemServices` call, and the bytes of the object
that goes with it, which `wmi_calls.py` decodes (MS-WMIO). The report has them as
`IWbemServices_ExecQuery`, `IWbemServices_ExecMethod` and so on. The order of an
object's parts is from Microsoft's specification and was tried on made-up ones
only; where one cannot be read `incomplete` says so, and so it does where a
process made WMI's locator and no request of it was seen. DRAKVUF's own `wmimon`
is not used: it takes its breakpoint out when the first program of the guest has
made a locator, so it follows that one and no other, and it has nothing for a
32-bit program on 64-bit Windows.

**…and by the file run, where no record names a command** (Windows since
2026-12-27; Linux has always worked this way, below). A service set up in the
registry, a task registered from XML, a COM server, a WMI consumer are asked
for in ways the trace has no text of; a hook's DLL, a provider's, or one found
before the real one is loaded by a program of the guest's with no call from
the sample into it. The link is the file. A process outside the sample is the
sample's from the moment it

- is created with a file a sample process wrote for its program, or as a word
  of its command line (`rundll32 x.dll,Entry` names `x.dll`);
- maps such a file as an image to run (`NtCreateSection` with `SEC_IMAGE` and
  a file, which is how the loader loads a DLL; `SEC_IMAGE_NO_EXECUTE` is a
  file looked at for an icon and does not count);
- is created with the sample's own file: the one the launch handed to the
  shell or DRAKVUF was told to start. A service or a task that runs the sample
  again needs no write to be the sample's.

Who wrote a file is filetracer's: a file created, or opened for writing, by a
call that returned success (`NtCreateFile` and `NtOpenFile` carry their
status), and the new name of a rename or a link. **Not `NtWriteFile`**: its
record is printed as the call comes in and has no status, so a write is known
by the open that allowed it. Until the review of 2026-12-27 a `WriteFile` on a
handle of `svchost.exe` open for reading, which the kernel refuses, made the
sample that file's writer and every `svchost.exe` started afterwards the
sample's. A rename has no status either, and Windows jobs are traced without
`sysret`: a new name counts outside Windows' own directories (`\Windows\`,
`\Program Files\`, `\ProgramData\Microsoft\`), where a refusal is not what to
expect. A file created under those directories counts as named on the volume
Windows runs from: `X:\Windows\System32\version.dll` on another volume, or
under a letter the sample gave a directory of its own, is not the system's
`version.dll`. The sample's own file never counts under those directories: a
sample that is `cmd.exe /c …` does not make every shell its own.

**On Linux the link is the file run** (`_LinuxEvidence`). systemd-run,
systemctl, a unit, a crontab and an at job have PID 1 or a daemon fork the
program, and the request is not in the trace: over D-Bus it is a message, and
procmon printed the command line of `systemd-run` as `(null)`. A process
outside the sample is the sample's from the exec of

- (Android) the application an APK job asked for: zygote forks it, not the
  injected `am start`. It is zygote's child, under an application's uid, that
  opens the package's data directory or whose main thread has the package's
  name; zygote's other children under that uid are its `:remote` processes.
  Where none is recognised, `incomplete` says so. Not run on a guest;
- the sample's own file (never one under `/usr`, `/bin`, `/lib`…);
- a file a sample process wrote, or gave its name, before — by a call that
  did not return an error, where the trace has its return — by a name through
  a link of its own too, or mounted another one over (2026-12-29). `sendfile` and
  `copy_file_range` write nothing to the file their record names: it is the
  one the bytes come from;
- the exact command of a sample process's `systemd-run`, by PID 1, where the
  trace has it.

A script handed to an interpreter counts as the file run. Since 2026-12-27 a
process that **maps** a file the sample wrote with `PROT_EXEC` is the sample's
too, from that mapping on, and since 2026-12-29 one that maps it with
`MAP_DENYWRITE`, as glibc's loader does every library: its code can be written
into other memory by its relocations. That is how the dynamic linker and `dlopen` load a
library, and a library named in `/etc/ld.so.preload`, a PAM or NSS module or a
shared object replaced on disk runs in processes that never exec anything of
the sample's. The record is filetracer's `mmap`, which an older engine does
not print. Both guests' followed entry for a library has the file and the
program that loaded it as fields of their own (`library`, `loaded_by`,
`result-schema.md` §4.1a).

**A running Linux process the sample writes into is the sample's**
(2026-12-27). Until then only ptrace setting the registers counted
(`PTRACE_SETREGS`, `SETREGSET`, `POKEUSER`). A write needs nothing to hand
control over on Linux — the target is stopped, or its code is replaced where
it stands — so each of these is a transfer by itself:

| Way | The record it rests on |
|---|---|
| ptrace writes memory | ptracemon's `PTRACE_POKETEXT` / `PTRACE_POKEDATA`; also through the 32-bit entry (`int 0x80`), which ptracemon did not hook before |
| `process_vm_writev` | the syscall's record, once it returned having written something; memdump's "Remote process memory write" where the trace has no syscall record |
| `/proc/<pid>/mem` | filetracer's record of it written through a descriptor, or opened for writing: the bytes can go through io_uring, of which filetracer sees only that it was set up. Each open counts by its own return, the first and the last that were let; one with `O_PATH` allows no write and is none. A record that only names the file (`stat`, `truncate`) is no descriptor used; one of `read`, `write`, `pwrite64`, `lseek` and their like is, with or without `FileHandle` — the engine prints none for descriptor 0 (a memory file opened by another name as descriptor 0 and written was nowhere; followed on a clone, runbook 21 §10). It says that the open for writing was let only where the process opened that file in no other way: beside an open for reading, or with `O_PATH`, which anyone is let, the open for writing is judged by its own return |

- **A call the kernel refused takes nobody over.** ptracemon's and
  filetracer's records are of the call being made. Each waits for the call's
  return in the syscalls plugin's records: `ESRCH` without an attach, `EIO`
  for an address the target has nothing at, `EACCES` on the memory file for a
  process that may not trace the target. Until 2026-12-27 a refused
  `PTRACE_SETREGS` made the target the sample's (seen on a clone: a program
  running as `nobody` "took over" a root daemon in the report). An open of the
  memory file whose return the trace does not have, and whose descriptor is
  never seen used, is in `transfers_unresolved`; so is one whose flags the
  engine could not read (`openat2`'s are in a struct of the caller's), and so
  is a `process_vm_writev` or ptrace call whose return should be there and is
  not (2026-12-29): a thread killed inside it, or stopped at a page that never
  comes, has written what was before that. The
  same holds for the file rule above: an open of `libc.so.6` for writing that
  the kernel refused does not make every process that maps libc the sample's
  (it did until the review of 2026-12-27).
- **The memory file has other names** (2026-12-29): `/proc/self/root/proc/60/mem`,
  and what is under a second procfs, a bind mount of `/proc` or of a part of
  it, or a link; the kernel names the descriptor by the mount too. The mounts
  and links of the trace are read for it (`linux_paths.Paths`). The file itself
  mounted under another name is in `transfers_unresolved`: its writes go by
  that name.
- **The number names a thread.** ptrace and `/proc/<pid>/task/<tid>/mem` take
  a thread's number; for one that is not its process's first, ptracemon prints
  `TargetTID` alone and the owner is looked up among the trace's own records.
  A number no record has is in `transfers_unresolved`.
- **An exec by a thread that is not the first is the same process going on.**
  Shell code run in a hijacked thread usually execs. The kernel then ends the
  other threads, the first among them, and the caller goes on under the
  process's number. procmon had no record of such an exec at all; it has one
  now, with `CallerTID`, and `process_tree.py` takes the first thread's
  `do_exit` just before it as what it is — and one long before it, where
  `main` left by `pthread_exit` and the exec still names the same program and
  parent. Without that the process ended in
  the tree with its old name, and the shell and its command were in no part of
  the report (seen on a clone).

What was followed, and how, is **`trace_split.followed`**. Of several sample
processes that wrote the file, or gave the command, it names the first.

**Run on Dom0 with real injectors, 2026-12-27**
(`docs/runbooks/21-verify-injection-following.md`: akamai's
Linux-Process-Injection examples, al-khaser's `CODE_INJECTIONS`, and one
program per Windows technique, each with a payload that only leaves a marker
file). In clones, with a private build of the engine and a private copy of
`sandboxd`; nothing is deployed. Each way in the tables above was followed
there but two: an executable section mapped into another process, and the
brokers of the command-line table, which have synthetic tests only
(`test_follow_injection.py`, `test_cape_noise.py`); a task registered from XML
ran through the file rule. On Windows the marker was left by the target
itself in every job whose technique runs something. Three controls: a benign
program per guest (nothing followed, no injection signature), a program that
is refused every call (nothing followed), and each trace through the deployed
post-processing as well, which is what was followed before.

**Not followed, and why** — §8.

---

## 5. The analysis clock

**DECISION (the operator asked for it, 2026-11-12).** On Windows, `timeout`
counts **from the sample's start**, not from DRAKVUF's.

**Why.** Arming ~1,350 usermode hooks slows the guest so much that the launch
is not the five seconds its name says: the samples started 37, 45 and 63 s
into their windows, and the installer — past a UAC prompt — was left 8.5 s
(`sandboxd/tests/test_analysis_clock.py`'s opening). `LAUNCH_DELAY` was built
to trade "a few seconds at the end of the window for the whole beginning of
it"; on Windows the trade had become most of the window.

**How** — `sandboxd/guests.py` and `sandboxd/stages.py`:

1. **`-t` is the ceiling**: the job's `timeout` plus `guests.LAUNCH_SLACK`
   (**90 s**, `TraceOptions.launch_slack`). `timing.budgets` raises the trace
   phase guard by the same amount.
2. **sandboxd reads `trace.log` as it is written** (`Analysis._await_trace`,
   every 0.5 s) for the record that says the sample started
   (`guests.sample_start_marker`, `guests.starts_sample`): **procmon's
   `NtCreateUserProcess` line with the sample's whole path**. An executable is
   the image; a script is an argument of its host's command line, and so is the
   file `explorer.exe` is handed. Not the file *name*, which was looked for
   anywhere in the line until 2026-12-29: whoever made the sample chose it, and
   `d.exe` is in the `cmd.exe` that starts the launch's own wait. **A `.bat`
   or `.cmd` is never created**: the launch's `cmd.exe` runs it in itself. Its
   record is filetracer's `NtCreateFile` of the file by a `cmd.exe`
   (2026-12-29; until then those jobs always ran to the ceiling).
3. **`timeout` seconds after that record is read, sandboxd sends DRAKVUF
   SIGINT** (`proc.Child.interrupt`). **SIGINT and not SIGTERM**: on SIGINT
   DRAKVUF leaves its loop and stops its plugins as it does when `-t` runs
   out; on SIGTERM `main.cpp` returns before `stop_plugins`, so whatever a
   plugin does when it is stopped — §6's dumps among it — never happens.
4. **A sample never seen runs to the ceiling**, and the job's notes say
   `the sample was not seen to start: traced for <timeout+90>s from DRAKVUF's
   start`. The report's `incomplete` list has `the sample's start` for it.

Properties worth knowing before reading a trace's length:

- **The start is when the record was *read***, at most a poll and DRAKVUF's
  output buffer after it was written. That only lengthens the window.
- **A creation that fails starts the clock too** — elevation required, then
  UAC. The sample was run; the retry is inside the window.
- **A name JSON would escape is not looked for**, and a job without `procmon`
  (for a `.bat` or `.cmd`, without `filetracer`) writes no such record: both
  run to the ceiling with the note.
- **The trace still runs up to `PLUGIN_STOP_WAIT` (30 s) past the interrupt**,
  as it always has past `-t`.
- **Ubuntu and Android keep DRAKVUF's own clock** (`launch_slack` 0, no row in
  `guests._SAMPLE_START`). Their launch `exec`s after a `sleep`, their runs
  are the evidenced ones, and nothing measured a late start there.

**This supersedes the fourth property of the launch delay** as it stood from
2026-10-02 — "`drakvuf -t` is not raised to compensate" — for Windows only.
`analysis-pipeline.md` is corrected in place; `CURRENT-STATE.md` §2b carries
the row. The comment above `LAUNCH_DELAY` in `sandboxd/guests.py` still
argues the old position and is stale for Windows.

**Unverified, all of it.** `_await_trace` has run against a fake child in
`test_analysis_clock.py` and against no DRAKVUF. In particular: that a line of
a real `trace.log` has `"Plugin":"procmon"`, `"Method":"NtCreateUserProcess"`
and the path as the launch wrote it; that
DRAKVUF flushes that line within seconds rather than a buffer later; and that
a SIGINT'd DRAKVUF exits 0 with its plugins stopped.

---

## 6. What is still running at the end is dumped

**DECISION (operator, 2026-11-12).** `--procdump-new-processes-on-finish` is
passed with `procdump2` on **every guest** (`guests.argv_trace`).

**Why.** Without it only the *injected* process is dumped at the end
(`main.cpp` sets `procdump_on_finish` to the injected pid). On
Windows that is the launch's `cmd.exe` and the sample is its child; on Linux
a bot's workers outlive the process that was injected. So the one process
worth a dump was the one never dumped — a RAT and a bot, 2026-11-12. Every new
process of the guest is dumped; only the sample's are uploaded
(`sandboxd/postprocessing/procdumps`).

> **The caveat, and the first thing to check on Dom0.** In the three Windows
> jobs of 2026-11-12 **not even the injected process was dumped at the end**:
> no finish-time procdump record and no finish-time file exists in any of
> them, only `TerminateProcess` dumps. So whether finish-time dumps complete
> inside `--wait-stop-plugins` (`PLUGIN_STOP_WAIT`, 30 s) at all is
> **unknown**, and this flag asks for more of them. If they do not, the flag
> changes nothing and the fix is elsewhere.

On Linux the fork's procdump2 did not dump at finish at all; §7.1 adds it.

---

## 7. Defects fixed without a specific confirmation

The operator asked for the defects the five traces showed to be fixed. These
are **implemented, unit-tested where the list says so, and unverified on a
guest** — the same status as everything above, without a decision behind each.

### 7.1 The DRAKVUF fork

Uncommitted in the `drakvuf` submodule on top of **`9722578`**, which is
pushed and is what `3857c8b` pins. `9722578` itself has: ebpfmon falls back
to `__sys_bpf`; libmon and procdump2 treat a Linux process as ended at its
last thread.

**syscalls plugin**

| Defect | Fix |
|---|---|
| Linux x64: the 4th syscall argument was read from `rcx` — `renameat2`'s `newpath` printed `H=`, `mmap`'s flags and `openat`'s mode were garbage | read from `r10`; `syscall` puts its return address in `rcx` |
| Windows: `StubSyscall` was compared with `KTHREAD.SystemCallNumber`, which is stale on a thread's first win32k syscall — **`indirect_syscall` fired on every job with a GUI thread** | compared with the service the kernel dispatched, every entry of a folded routine |
| a module no file backs printed `"(null)"` | prints `""`; "could not be looked up" and "unbacked" are now different |
| 27 Linux syscalls printed no arguments (`execve`'s filename, `clone`, `pipe2`, `splice`, `prlimit64`, …) | arguments from the kernel's prototypes. **A failed exec leaves no other trace of what was tried** — procmon's hook is past the binary format's check |
| `prctl(PR_SET_NAME)` printed a pointer | prints the name |

**libdrakvuf, LibVMI, injector (2026-12-29)**

| Defect | Fix |
|---|---|
| a process could map another page at an address and the old one was printed, for up to 100 events | addresses of the user half are looked up in the page tables for every read; only the kernel's are remembered |
| one frame without memory failed the mapping of a whole range, and with it a dump | that page alone is missing |
| a string that went on in a page that is not there was printed as if whole | ends with ` [rest unreadable by DRAKVUF]` |
| a registry name with a NUL in it was printed up to the NUL | `␀` in its place, and what follows |
| a Linux path of more than 256 names lost its beginning and read as another file's | starts with `[cut by DRAKVUF]` and not with `/` |
| a program run from a memfd had the name `""` | `/memfd:NAME (deleted)`, as the kernel says; `unbacked` (`syscall_origin.py`) knows it |
| a handle the Windows kernel refuses named a file, a key, a process or a thread | nothing: one of the kernel's own from user mode, one past the end of the table, one of another kind. fileextractor and filedelete still take the first of these |
| a process a driver took out of the process list was read as 64-bit, and not found by its handle | its page tables and itself are taken from the object |
| a Linux process with more than 65536 mappings had libraries and code in no mapping | the kernel's tree of them is asked (before 6.1; there is none after) |
| the `inject` record cut a path at its first space | whole for everything but a command line |

**filetracer, fileextractor, memdump**

| Defect | Fix |
|---|---|
| 32-bit processes were invisible: **0 filetracer records against 245k opens** of the i386 bot | all three also hook the compat dispatcher (`plugins/helpers/linux_compat_syscall.h`, new) |
| fd paths lacked their mount: `/null` for `/dev/null` | mount-aware paths, as the kernel resolves them |
| a relative path said nothing of what it was relative to | a `Cwd` field on relative paths; for one relative to a descriptor, since 2026-12-24, the descriptor's path: `dirfd_path`, `olddirfd_path`, `newdirfd_path`. procmon prints `Cwd` of an exec |
| `openat2`'s `flags` was the address of its `struct open_how` (2026-12-24) | `how`, the address, and from the struct `how_flags`, `how_mode`, `how_resolve`; a record without them is one whose struct could not be read |
| procmon joined an exec's variables with commas and escaped nothing (2026-12-24) | `Environment` is a JSON list, each variable as it was given |
| Windows: the command line of a new process was read from its creator's memory after the call, where the creator can have another by then, or none (2026-12-25) | procmon reads the new process's own, at `PspInsertThread` as the kernel made it (`ChildPid`, `ChildImagePathName`, `ChildCommandLine` of `NtCreateUserProcess`) and at `DbgkCreateThread` as a thread of it is let run: the record `ProcessStart`, which is no call. Until the main thread runs, the one `PspInsertThread` was given first, each thread that finds another command line there makes another record, and the last counts: a creator can let a second thread run while the main one is suspended, and put the real command line there after. `null` is "could not be read"; it is tried again at the process's own `NtProtectVirtualMemory` and `NtTerminateProcess`, and a later `ProcessStart` then has it. A 32-bit process has its 32-bit copy read. **Not run against a guest yet: here the plugin ran over a made-up one** |
| fileextractor "extracted" sockets, pipes and character devices as `unknown_fd_N` | skipped by inode type |
| `--fileextractor-exclude-list` was ignored on Linux | honoured |
| Linux: fileextractor left out what was written through descriptors 0 to 2 (`cmd > file`), and knew a descriptor by its number alone, so after a `dup2` its next file was joined to the last one or skipped (2026-12-29) | any descriptor, by the struct file, the inode and its generation |
| Linux: fileextractor took a write at the call for what it did: a refused one wrote over the copy, one from memory not in RAM yet was dropped without a word, and what was written after an `lseek` was put at the end (2026-12-29) | taken at the return, as many bytes as the kernel's own count for the thread says (`task_struct.ioac.wchar`: a signal's handler or a tracer changes the call's result, not that), at the file's position. With `--disable-sysret`, as Android has it, still at the call |
| Linux: fileextractor knew `write` and `pwrite64` only: what `writev`, `pwritev` or `pwritev2` wrote, and a write of more than 16 MiB, was not extracted (2026-12-29) | extracted. A file written by `sendfile`, `splice` or `copy_file_range` (what `cp` uses since coreutils 9), or mapped shared and writable, is said in a `fileextractor_fail` record and in `incomplete` |
| Windows: a hard link, and a rename through `FileRenameInformationEx`, printed nothing: a file put into the Startup folder that way was in no list (2026-12-24) | filetracer's `NtSetInformationFile` prints both names for classes 11, 65 and 72 as it does for 10; the report files a link as a write of the new name |
| Windows: a registry key renamed, restored or replaced was a handle number, so a value written under `…\Tmp` and renamed to `…\Run` was in the report as `…\Tmp` (2026-12-24) | regmon names the key of `NtRenameKey`, `NtRestoreKey` and `NtReplaceKey`. The report files a renamed key, with the values it saw written, under the new name; a key filled from a hive file (also by the `NtLoadKey` services) is written, and `incomplete` says that its values are not known |

**Elsewhere**

- apimon: a new argument type **`pansi_string`** (§2.1).
- Windows: a file name resolved from a handle carries its device —
  `\Device\HarddiskVolume2\…`, the name the kernel keeps for an image.
- Linux procdump2 dumps at finish, as Windows does (§6).

**For §4.2, 2026-12-27** (committed on the fork's `develop` and not pushed;
built privately on Dom0 and run in clones, not installed — runbook 21)

| Defect | Fix |
|---|---|
| Windows: a system service's record had the handle and nothing of whose it is, so a duplicated or inherited handle, or one from `NtGetNextThread`, named nobody | the syscalls plugin reads the caller's handle table for 19 services: `TargetPID`, and `TargetTID` for a thread's handle; `null` where the caller's table has no process or thread under it: a handle of another kind, one with bit 31 set, which only the kernel's own callers have (libdrakvuf reads such a one from the System process's table), or one past the table's end (`_HANDLE_TABLE.NextHandleNeedingPool`; libdrakvuf reads what lies after the table). No field for the caller's own pseudo-handles, a call made in kernel mode, or a guest whose profile lacks the structures |
| Windows: nothing said whether bytes written into another process can run | `TargetExecutable` on `NtWriteVirtualMemory` into another process, from the page-table entries of the pages the bytes land in (the first fifteen and the last): 1 where one may run, 0 where all are there and none may or the write is of no bytes, `null` where one is not present yet, they are more than sixteen and none looked at may run, or they run past the end of the address space |
| Windows: filetracer printed an open that asked for `MAXIMUM_ALLOWED` as one that asked for nothing | the flag is in its table (2026-12-27). The file rule takes it for a write outside Windows' own directories (§4.2) |
| Windows: `NtQueueApcThreadEx2` was printed without arguments | in the table, with its seven arguments |
| Windows: memdump's two control-transfer heuristics named the target by a handle | `TargetPID` on the record and in the dump's metadata |
| Linux: ptracemon printed the number ptrace was given as `TargetPID`, a thread's too, and did not see a call through the 32-bit entry | `TargetTID` always, `TargetPID` and `TargetProcessName` only where the number is a process's first thread; the compat entry is hooked. The number is the low 32 bits of the register, as the kernel takes it |
| Linux: filetracer printed no `readv`, `writev`, `preadv`, `pwritev`, their second versions, `fallocate`, `splice` or `copy_file_range`, and of `sendfile` only the file read, so a file overwritten in place that way was in no list (2026-12-29) | printed, with the file by its descriptor; `in_path` is the other end of a `splice` or `copy_file_range`, `out_path` of a `sendfile` |
| Linux: a file name in memory that was not in RAM at the entry of its call (a page never touched, or dropped with `madvise`) was missing from filetracer's record without a word, and one across the end of what was there was cut to another name (2026-12-29) | the record has `name_unread`, and the call another record at its return, when the kernel has read the name. `io_uring_setup` is printed, and that what goes through the ring is not traced |
| Linux: the name in filetracer's record is read when the call comes in, and the kernel copies it a moment later: a second thread that wrote another name there in between, and put the first one back, had the report say that a harmless file was opened, renamed or deleted (2026-12-30) | the kernel's own copy (`struct filename`) is read where the kernel is about to use it, and a call whose name is another by then is printed once more with that and with what was read first (`name_at_call`, `newpath_at_call`). Left: `memfd_create`, whose name is no file's |
| Linux: the copy of a written file had the bytes that were in the program's memory when the write came in. A second thread that put a payload there for the kernel to take, and the first bytes back afterwards, had a harmless file copied (2026-12-30) | at the return of the write the file's page cache is read where the bytes went, and the copy gets what the file has; both are said when they differ |
| Linux: filetracer and fileextractor took a 64-bit call as it comes in, before the kernel stops the thread for who traces it, so a program that traced its own child had it rename or write any file under the name of a harmless call (2026-12-29) | the registers are read again when the tracer lets the thread go on (`ptrace_notify`, which the kernel calls for traced threads alone), and a call that is another by then is printed, and its file copied, as what it is. Left: a tracer that has the kernel make no call (`PTRACE_SYSEMU`), and a 32-bit call on a kernel without `ia32_sys_call` |
| Linux: nothing recorded a library being loaded | filetracer prints `mmap` (and i386 `mmap2`, and since 2026-12-29 the old `mmap`, call 90) of a file with `PROT_EXEC`, and since then the first one glibc's loader makes of a library |
| Linux: an exec by a thread that is not its process's first left no procmon record: the return was matched by the number the thread came in with, and it returns under the process's | matched by the process's number; the record carries `CallerTID` |

**What a call's record says, 2026-12-29** (from an audit of our own code;
driven over a made-up guest in the container, run on no clone yet)

| Defect | Fix |
|---|---|
| Linux: a 64-bit system call numbered past `statx` (332) — io_uring, pidfd, `clone3`, the mount API — or in no table at all, or made through the x32 ABI (bit 30 of the number), had no record | every number has one. The names go on to the end of the i386 table; a number in no table is `syscall_<number>` with `arg0` to `arg5`, the six registers as they are; an x32 call has its x86-64 name and `"ABI":"x32"`, `Type` staying `x64` (`x32` there is a 32-bit call). filetracer, fileextractor and memdump look for the x86-64 numbers alone and see no x32 call yet (`plugins/helpers/linux_x32_syscall.h` has the numbers) |
| Linux: ptracemon did not see a `ptrace` made through the x32 ABI, with which any 64-bit program can write into another | its entry is hooked too (`__x64_compat_sys_ptrace`), on a kernel that has one |
| Linux: `prctl` and `arch_prctl` options were named by all 64 bits of the register, of which the kernel takes 32: `prctl(0x100000004)` turned dumps off and was printed as `4294967300`, which no signature reads | named by the 32 bits |
| Linux: a 64-bit call is printed as it comes in, before the kernel stops the thread for who traces it: a program that traced another had it make any call under the name of a harmless one | the tracer's own call, the one that writes the registers (`PTRACE_SETREGS`, `SETREGSET`, `POKEUSER`), is followed to its return, and a call that is another by then is printed once more as what it is, with its thread, its own return and `Replaces`, the name it had. A number taken away (-1, the kernel makes no call) is `syscall_4294967295`. Not on Android, whose traces have no returns |
| `FromModule` of a call said the file that had been mapped there before: what a frame's address was found in was remembered until the process ended (Windows) or for good (Linux), so code put where a DLL or a file had been unmapped was that file's | what a call unmaps is looked up again (Windows: `NtUnmapViewOfSection[Ex]`, by its handle's process; Linux: `munmap`, `mmap` with `MAP_FIXED`, `mremap`, `brk`, an exec, System V shared memory, for every process with that memory), and nothing found there is remembered until the thread that unmaps it makes its next call |
| Windows: `TargetPID` was read once, as the call came in: with a second thread that closed the handle and opened another process under its number, a write into that process was one into the sample itself | such a call is printed a second time with `TargetPID` `null` and `HandleClosedBy`, and is in `transfers_unresolved`: the number is free only after an `NtClose`, or an `NtDuplicateObject` that closes its source, which the engine sees |
| debugmon: every record was no JSON, its `DebugType` the raw byte instead of the number, so no debug exception was in the report; for a type the hardware has no name for the name was read from behind the table | an integer of 8 bits is printed as a number, in every format and for every plugin; a type without a name has `(null)` |
| A byte that is no UTF-8 — in a file's or a thread's name on Linux, in a string argument that points at a key — made the record one that a strict reader skips: a program dropped under such a name got no hooks of its own | it is printed as `\xNN`, as a control character in an argument is, and `unescape_drakvuf` gives an argument's back as the byte. A sidecar of a Linux process dump has the byte itself still |
| Windows: a system call through the `int 2Eh` of an ntdll stub, to which any code can jump, had no `StubSyscall` and no `ParentCallTarget`: an indirect syscall made that way looked like ntdll's own call | the stub is found from either of its two ways into the kernel |
| Windows: a name with a NUL in it — a registry value called `Updater\0x`, which no tool that reads C strings shows — was cut there, and one that began with it was a pointer | a counted string of a system call is printed whole, a NUL as `\x00`, which is what `creates_nullvalue` looks for. `ObjectAttributes` names and regmon's are cut there still |
| Windows: the word a stub returns to was read by the process's number, which is looked up in the guest's own list: a process that a driver had taken off it had no `ParentCaller`, and no indirect or WoW64 origin | read in the address space the thread runs in |

### 7.2 `cape_plugin`

All under `sandboxd/postprocessing/plugins/cape_plugin/` unless named.

- **Syscall origin** (`syscall_origin.py`): a guard that reads `StubSyscall`
  against `Syscall`/`Module`, knows the 32-bit kernel32/KernelBase WoW64
  thunks, and reads `"(null)"` as older DRAKVUF's empty string — so traces
  from before §7.1 stop firing `indirect_syscall` too.
- **An API call is never folded into the kernel record before it**
  (`compare_calls`).
- **`status` is real** for `Nt*`/`Zw*`/`Ldr*` API calls, nt syscalls and
  libc's `-1`.
- **Linux summary and enhanced events**: rename's shape; failed calls; deleted
  logs under `/var/log`. A file is written that was opened for writing, for
  what changes it through a shared mapping is in no record. What is changed is
  listed wherever it is, `/dev/shm`, `/run`, `/var/cache`, `/proc/sys` and
  `/dev/sda` included. Left out: what is read, opened or looked for under
  `/proc`, `/sys`, `/dev` (not `/dev/shm`), `/run`, `/var/cache` and `/var/log`, as
  every process does; what is written to the terminal or `/dev/null`; a
  device opened for writing and not written, as for its ioctls; and the files
  written under `/var/log`, as by every service, which the "not complete" box
  counts. A relative name is made absolute by one rule,
  `sandboxd/postprocessing/linux_paths.py`, for the Summary, the signatures and
  the Falco rules: the directory the kernel had at that call (filetracer's
  `Cwd`), else the one followed through `chdir`, `fchdir`, the descriptors and
  the clones. Never the `PWD` of an exec, which the sample chooses. From there
  the name is looked up as the kernel does it (2026-12-29): through the links
  the trace shows being made, `/proc/<pid>/root`, `cwd` and `fd/N`, a chroot, a
  bind mount and a second procfs, so `/proc/self/root/etc/shadow` is
  `/etc/shadow` in the lists, the signatures and the Falco rules; the arguments
  keep what was passed. Only `/proc/1/root/…` stays in what is no read, for
  `linux_container_escape` knows it by that. Where the
  trace does not say the directory, the name stays relative, no rule takes it
  for a full path, and the report counts it (`trace_split.names_unresolved`
  and its "not complete" box).
- **Fork children inherit the parent's name** (`sandboxd/postprocessing/process_tree.py`).
- **Exit codes only for processes that exited.**
- **PE entry point as an RVA** (`static.py`), as the sections' addresses
  beside it are.
- **Network**: socket records use `OwnerPID`; behaviour and wire connections
  are listed once; DNS names asked over a raw socket are recorded
  (`network_map.py`); ICMPv6 housekeeping is not listed (`pcap.py`).
- **capa is bounded**: at most `REPEAT_CAP` (64) identical calls per thread
  are fed, the rest counted. The largest `count()` any rule in
  `sandboxd/data/capa-rules` asks for is 48. `statistics.capa` says whether
  capa completed and over how many calls — an empty `capa_summary` alone
  reads as "no capabilities".
- **capa's rules that a trace could never match have ours in their place**
  (2026-12-29, `sandboxd/data/capa-rules-local`, whose `README.md` says what a
  trace has to compare with): two calls asked for inside one, all of several
  equivalent functions at once, the bytes of a program, a text or a number
  compared whole. The capability has the same name in `capa_summary`.
- **Compressed process dumps are YARA-scanned**, and CAPE's own YARA rules are
  loaded (`cape_yara`).
- **Target type and package from the file's own bytes** when libmagic is
  absent (`filetype.py`): until now an empty type fell back to the guest's,
  so a `.js`, a `.sh`, a 32-bit PE and an i386 ELF were all 64-bit
  executables.
- **Process-handle tracking adds `ProcessId`** to calls that carry only a
  handle.
- **Call marks capped at 100 per signature** (`call_marks` holds the total):
  `encrypted_ioc` wrote 56,534 marks into one report.
- **`run`/`on_complete` signature failures are recorded** in
  `statistics.signature_failures`, beside the `on_call` ones.
- **Each signature has a time limit** (2026-12-24, `cape_plugin/deadline.py`):
  30 s, by a timer signal that also ends a running `re.search`. One command
  line of 128 KB kept a pattern like `socat\s+.*exec:.*(?:sh|bash)` busy for
  hours, and the job had no report.
- **capa has one too** (2026-12-29, `capa_integration.py`): 400 s for the calls,
  with what it found by then as the result, and 5 s of processor time for one
  text pattern of its rules, by the same timer. The rules are third-party, and
  one text of 128 KiB keeps twelve of them busy for between 0.3 s and longer
  than a job has (`test_capa_time.py` has each); such a pattern goes over short texts only from
  then on. All of it is in `incomplete` and `statistics.capa`.
- **The command patterns of the Linux signatures take a time that grows with
  the command, not with its square or cube**: `drakvuf_utils.in_order` looks
  for the parts of `A.*B.*C` one after the other. For a new pattern: no
  repeated group (`(?:\S+\s+)*`) before the last `.*`, no `|` outside a
  group, and a line for it in `HOSTILE` of `test_command_patterns.py`.
- **Six Windows command and path patterns too**, among them the two Defender
  ones that began with `.*` under `re.search`: 2.5 s for each string of
  64 K characters. Other upstream patterns are still quadratic; the time
  limit is what holds those.
- **`similarity_match` disabled by default**: it needs a family database that
  is not here and raised on every job.
- **`write_keys` needs a write.**
- **Cut regmon records are rejoined** (`trace_split.joined`), whatever stands
  before the newline: a record ends where the next one begins (2026-12-25; it
  was at the first line ending in `}`, so a value `x }`, newline, was lost).
  Only traces from before DRAKVUF escaped control characters have any. A
  record that stays unreadable is counted in `incomplete`.
- **Falco coverage per rule.**
- **Device-named paths are normalised to the drive** (`cape_plugin/winpaths.py`),
  so the file §7.1 now names `\Device\HarddiskVolume2\x` is `C:\x` in the summary
  and the timeline, in the calls the signatures read, and in a process's
  `module_path` (2026-12-24). CAPE takes any other name under
  `\Device\Harddisk` for raw disk access: until then every program that wrote a
  file matched `direct_hdd_access` and `physical_drive_access`. A handle on a
  whole disk or volume (`\Device\Harddisk0\DR0`, `\Device\HarddiskVolume2`)
  keeps its device and still matches. C: is the volume the running programs
  under `\Windows` are on; another volume's letter is taken from a file the
  sample opened by it, and a volume without one keeps its device.
- **The other spellings of a Windows path are the same path** (2026-12-24):
  `\GLOBAL??\C:\x`, `\??\GLOBALROOT\…`, `\SystemRoot\x`, a volume's GUID, a
  trailing backslash, `x::$DATA`. Of 8.3 short names, those of Program Files,
  ProgramData, `AppData\…\Microsoft`, the Start Menu, and of a user a program
  ran from; a file under any other short name keeps it, and `incomplete` says so.

The result keys these add are in `result-schema.md` §4.1a.

### 7.3 Signatures

In `sandboxd/data/cape-community` (our fork `evilbootloader/community`,
branch `stable`), since `5ca7d20`. `falco-rules.md` covers the Falco rule set, not
these, so the Linux list lives here.

**New, Linux:**

| Signature | Note |
|---|---|
| `linux_download_execute_loop` | |
| `linux_exec_format_error_loop` | |
| `linux_masquerade_daemon_name` | |
| `linux_download_spoofed_user_agent` | |
| `linux_download_ip_literal_port` | |
| `linux_self_rename` | |
| `linux_alternative_dns_root` | |
| `linux_dns_resolver_rotation` | |
| `linux_proc_killer_scan` | |
| `linux_process_name_masquerade` | **cannot fire until a guest runs the new DRAKVUF**: it reads the name `prctl(PR_SET_NAME)` now prints |
| `linux_process_injection` (2026-12-27) | severity 3: memory of a running process the sample did not start written (`PTRACE_POKETEXT`/`POKEDATA`, `process_vm_writev`, `/proc/<pid>/mem`) or its registers set, once the call returned success. Whether a target is the caller's own — a process it started, one under those, a thread of theirs — is asked of the report's process tree, numbered once: a walk for each call, with a limit on its steps, was the sample's to use up, after which its own children were reported and filled the list before the daemon it then wrote into (second review of 2026-12-27). Of several processes that had the number, those that ran at the call are asked: a daemon that was given the number of the sample's dead child was "its own child" (third review). Fired on every injector of runbook 21 and on neither control |

**New, both guests:**

| Signature | Note |
|---|---|
| `injection_library_loaded_by_other_process` (2026-12-27) | severity 2: a process outside the sample loaded a library the sample wrote — a hook's DLL, a provider, `/etc/ld.so.preload`. It reads `trace_split.followed` — the fields `library` and `loaded_by`, not the words of `how`, which hold a file name the sample chose — so it names what §4.2 followed and finds nothing by itself. In clones it fired in the two jobs that rule followed (`SetWindowsHookEx`, `ld.so.preload`) and in none of the other four, two controls among them (runbook 21 §8); over the reports kept from that runbook's earlier runs it matches the eight jobs the rule followed and no other. A hook injection and nothing else still scores Clean, 3.8 where it was 3.2: severity 3 would make it 4.4, Suspicious (recomputed, not run), and with it every installer whose shell extension explorer loads |

**Fixed, Linux:** `linux_chmod_then_exec`,
`linux_execution_from_unusual_path`, `linux_daemonize`,
`linux_antidebug_procfs_checks`, `linux_argv0_spoofing`,
`linux_single_instance_lock` (and the shared `ip_kind` helper),
`linux_user_discovery`, `linux_rwx_memory`; `linux_process_memory_read`
(2026-12-27: a read the kernel refused is none, §4.2; a thread's memory file,
`/proc/<pid>/task/<tid>/mem`, is the process's; an open with `O_PATH` reads
nothing).

**Fixed, both:** `stealth_network`.

**Fixed, Windows:** `reads_memory_remote_process`, `encrypted_ioc`,
`amsi_enumeration`, `suspicious_ntdll_disk_load`, `dynamic_function_loading`.

---

## 8. Known, and not fixed

| Gap | What it would take |
|---|---|
| **The UAC prompt costs about a minute** on any sample needing elevation | a golden-image setting; the clock (§5) starts at the first, failed creation, so the minute comes out of the window |
| `mountpoint_manager_access` and `discover_registry_mount_points` fire on a real installer | nothing — it is true behaviour. A severity question, to settle against benign-run data |
| **Windows fileextractor names are not device-prefixed**, unlike handle-resolved names elsewhere (§7.1). The report gives a dropped file the volume that the sample's own calls name it on (`Dropped._volumes`, 2026-12-29); one no call names, or that was written on two volumes under one path, stays without | `sandboxd/data/fileextractor-exclusions.txt` is anchored on volume-relative names; prefix the names and the list stops matching. Change both together |
| **Children started through COM are followed only by the file** (§4.2, 2026-12-27; WMI's by the command since 2026-12-30): `ITaskService`, `ShellExecute` via explorer or DllHost starting **a program of Windows' own** for the sample (`powershell.exe -enc …` in a task's XML) are not | a record naming the command. None exists; the command-line rule is an equality and has nothing to compare, and the file rule leaves Windows' own files out on purpose |
| **Code run in another process with nothing written where it may run** is not followed: a pointer or a window message aimed at code the target already has (`SetWindowLongPtr`, `SetProp` and a message; a callback table), and anything a kernel driver of the sample's does | the write is in `trace_split.remote_writes` and `incomplete` says what those processes did afterwards is missing; nothing in a trace tells such a write from data. A driver's calls carry `PreviousMode: Kernel` and are left out |
| **A library loaded by another process is named and still scores Clean** by itself: `injection_library_loaded_by_other_process` is severity 2 (§7.3), and a `SetWindowsHookEx` injection with nothing else comes to 3.8 | benign-run data on how often an installer's own DLL is loaded by explorer, before raising it |
| **`transfers_unresolved` has one entry for each call**, on a trace of an engine from before 2026-12-27: fifty APCs through `NtGetNextThread` are fifty entries | operator, 2026-12-27: left as it is — each handle may be another process's |
| **An executable section mapped into another process** (`NtMapViewOfSection`, with no thread made to run) has synthetic tests only | a sample that does it, in a clone |
| **The Windows write rules look at one pair of processes at a time** (§4.2): one sample process allocating executable memory in a target and another writing into it, is a write and no transfer. So is an image mapped into it where another section was made in between, or by another thread | the write is in `trace_split.remote_writes`; following it needs the memory's state kept for each target, across the processes that changed it |
| **A refused Windows call counts as made**: Windows jobs are traced without `sysret`, so a remote write or thread the kernel refused is followed. Where apimon saw what a hooked write, mapping or change of protection returned to the program, a failure is in `how` ("which returned 0xc000004e to the program", since 2026-12-30); the process is followed all the same, because the program can put that value there itself. And a file renamed **into** one of Windows' own directories is not taken for written (the rule leans the other way there, §4.2) | `sysret` for the calls of §4.2 on Windows, and its cost measured |
| **memdump's own reading of a handle, where the lookup fails**: `TargetPID` on its `NtWriteVirtualMemory called` record is 0, which is also the PID of a process (before 2026-12-29 it was a number memdump never set). What libdrakvuf resolves for it and for apimon is right since 2026-12-29 (§7.1): before, it did not ask what the handle is open on, read one with bit 31 set from the System process's table and one past the caller's table from the memory after it. Post-processing takes the syscalls plugin's reading where the record has one, and the call is then in `transfers_unresolved` (seen on a clone, runbook 21 §9 and §10); on a trace of an older engine their word is all there is | `null` in memdump's record when `drakvuf_get_pid_from_handle` fails |
| **A guest kernel can show the engine an old page for ten seconds**: LibVMI keeps guest pages mapped, and Xen does not say when the guest puts another page behind a frame (ballooning, `XENMEM_exchange`). Until 2026-12-29 it was for the rest of the trace. Not seen | an event for it in our Xen, from `p2m_altp2m_propagate_change`; mapping every page for every event costs more than the events |
| **A guest kernel can take all breakpoints out** by giving one of DRAKVUF's shadow pages back to Xen, which then resets the view. It is seen within a second, and the trace ends with exit status 12 | Xen refusing the guest those frames |
| **A handle whose page of the caller's table is paged out at the call** reads as `null`, like one the kernel will refuse: the call is listed in `transfers_unresolved` and not followed, where before the second review of 2026-12-27 procmon's record of the open was asked. Not seen in the 56 Windows jobs of runbook 21 | the engine telling "not there" from "no such handle" (the entry's own bits), or the call's return (`sysret`) |
| **What a handle is open on is told by one byte**, the first of the object's body (3 for a process, 6 for a thread): a free entry inside the caller's table, or an object of another kind whose body begins with that byte (a symbolic link's begins with the time it was made), passes for one. The kernel refuses such a handle; the record could name a `TargetPID` all the same. Not seen | the type index in the object's header, which `drakvuf_obj_ref_by_handle` reads already, and the entry's own bits, in `syscalls/win.cpp`; or the call's return |
| **`TargetExecutable` `null` is "not known", and is read as not executable**: a write of more than sixteen pages whose executable pages are all in the middle, or into a page that is not present at the call, is a `remote_writes` entry and no transfer unless the same process made memory there executable or a thread run | the protection read at the call's return, when the pages just written are present |
| **A file opened with `MAXIMUM_ALLOWED` inside Windows' own directories and written** has no writer (an open of `kernel32.dll` that asks for it is let and allows no write, so there it cannot count), nor has one written through such a handle on a trace of an older engine, which prints no name for the flag | the access the handle was granted, read from the caller's table at the write |
| **Past 200,000 opens and writes of interest in one trace** (files other processes ran, other processes' memory) a call counts as made without its return being read, so a process can be followed for a write the kernel refused. Past as many opens of other processes' memory again, each of another process number, one that was let and used is neither followed nor listed. `incomplete` says how many calls there were | returns read in the same pass as the calls |
| **A call whose own return is not in the trace takes the next return of that system call on its thread** (Linux): a refused open whose return was lost, followed by one that was let, reads as let | the pairing by filetracer's and the syscall's shared `EventUID` instead of by order |
| **Linux: numbers are not read in the caller's PID namespace**: `ptrace`, `process_vm_writev` and `/proc/<n>/mem` name a process as the caller sees it, and the report takes the number for the guest's own. A tracer in such a namespace also changes its child's calls (`Replaces`, §7.1) without a word. A sample in a PID namespace of its own that writes into its child there has the process of that number outside it followed. The number a clone returns is the caller's too: since 2026-12-29 it takes no running process's place in the tree without a record of the child itself, and the child is known by its own records | the caller's namespace in ptracemon's lookup, and the numbers of the processes in it; for a clone the child's number from its `task_struct`, beside `NewPid`, in procmon |
| **ptracemon names the request by the low 32 bits of the register**, while the 64-bit entry takes all 64: `0x100000010` is printed as `PTRACE_ATTACH`. The kernel refuses such a request, and a refused call takes nobody over (§4.2), so only the printed name is wrong | the whole register compared in `ptracemon.cpp` |
| **Linux: a number given out again** to a process whose `exec` by a thread that is not its first is printed before its `clone` is taken for the process that ended, within a quarter of a second of that end, or later where both ran the same program under the same parent (`process_tree._ended_for_this_exec`; 1.8 to 4.3 ms lay between a first thread's exit and such an exec on clones). It takes a guest whose `pid_max` the sample lowered | the threads each process has, from `kernel_clone` with `CLONE_THREAD`: the thread that calls is one of them or is not |
| **A Windows file is known by its path without the volume** outside Windows' own directories: `D:\x\y.dll` written and `C:\x\y.dll` loaded are one file to the file rule, and so are a file and its alternate stream. A file reached by an 8.3 name of a folder outside those the report knows is not matched | the volume kept in the file's identity (`winpaths.FileNames` has it), and the short names of the image (the row below) |
| **Linux: a library without executable segments in its file, loaded by musl's or bionic's loader**, is not seen: neither sets `MAP_DENYWRITE` | the file mappings of a process that has the loader's code at the call (`FromModule`) |
| **More than 32 thread numbers to look up in one trace** (ptrace or a memory file aimed at threads that are not their process's first) resolve none; `incomplete` says so | a second pass over procmon's records keyed by number |
| **A record with a field of the wrong type still ends the report in two places this change did not touch**: a thread number that is no number on a `syscall` record (pass 2), and a creation whose `ImagePathName` is a number (`cape_analysis.py`). The engine prints neither; the readers of §4.2's evidence leave such a record out and `incomplete` counts it | the same guard in pass 2 and in `hosts_of` |
| **Linux: a name through a link or a mount that was there before the trace** (`/bin`, or one the sample's archive was unpacked with) stays as the sample gave it, and so does one through a mount made in another mount namespace, or in a tree that is open and mounted nowhere (`open_tree`, `fsmount`) (§7.2) | the kernel's own path of an opened file (`f_path`) in filetracer's record of the open, at its return |
| **A program of the guest's own that cron, at, a unit or a timer runs for the sample is not followed** (`* * * * * curl … \| sh`), nor one run by a relative name or a file descriptor (Linux) | the command: it is in the crontab, the unit or the D-Bus message, and no record has their content |
| **A Windows file used by an 8.3 short name of a folder outside Windows' own** (`C:\MYFOLD~1\x`) is listed by that name, and a signature that looks for the long one does not match it; `incomplete` counts them | the guest: a golden image without short names (`fsutil 8dot3name set 1`, then `fsutil 8dot3name strip /s` over the profile and Program Files), or the list of them (`dir /x /s`) recorded when the image is made |
| **Signatures that nothing here feeds** (2026-12-30; they stay as upstream has them, and match nothing): the source of a web page's script, `browser_scanbox`, `js_suspicious_redirect`, `cve_2014_6332`, `cve_2015_2419`, `cve_2016_0189`, `cve_2016_7200` (they ask for cuckoomon's `JsEval` and `COleScript_*`, functions no library exports; AMSI is given what a script calls, not its source); `captures_screenshot` (the module of a function looked up), `antisandbox_check_userdomain` (`msvbvm60`). | A web page's script: a hook in `jscript9`. The rest: the input named |
| **Memory that the sample makes in a process older than itself** (explorer.exe) is not known to the `unbacked_*` signatures when they read that process's calls: they get one process after another. The injection signatures and `trace_split.followed` have it | what the sample made, in each entry of `followed` |
| **A program that hooks in itself the functions `CreateProcess` calls** can write up to 16 KiB into its child between the creation and `CreateProcessInternalW`'s return, and that passes for the creation's own (`windows_memory.Creations`) | what Windows writes there, compared by content |
| `socketcall` is not decoded in the syscalls plugin | by design: network belongs to unixsocketmon. Recorded so an i386 sample's bare `socketcall` records are not read as a defect |
| **A system call from a file whose name the engine cannot convert** (`FromModule` null: a name with half a surrogate pair) is neither the sample's own nor Windows', so no signature for direct system calls reads it | `syscall_origin.undecided` tells such a call; the count belongs in `incomplete`. For the finding itself: the name's raw UTF-16 in the record (engine, `resolve_module`) |
| **python-magic is absent from Dom0's sandboxd environment** — it is in `platform/requirements.txt` only, not `sandboxd/requirements.txt` | `filetype.py` (§7.2) answers instead, knowing far less than libmagic. Adding the dependency also needs the system library (`docs/checklists/platform.md` records that trap for the platform) |
| **`clock_gettime` was 58 % of all syscalls** in the first Linux job: the vDSO fell back to a real syscall (records show `FromModule` `[vdso]`); no `clocksource=` on the Xen or guest command line | a guest setting to test. **Interaction with the RDTSC work is unknown** — the guests keep the `xen` clocksource on purpose (`rdtsc-poc.md` §1.1), so this is not a setting to change by reflex |
| **`-S` syscall filters do not avoid traps** in this fork's dispatcher / kernel-sysret mode: one breakpoint sees every syscall and the filter only decides what is printed | DRAFT-052, `ideas.md` and a comment in `sandboxd/guests.py` assume the filter removes entries, and runbooks 09 and 12 recommend it on that ground — written when each syscall had its own breakpoint. Under the dispatcher hook it removes *records*: the lookup that applies the filter runs inside the trap. Those three are not corrected by this change; `CURRENT-STATE.md` §2b carries the row |
| **Nothing was run under Python 3.12**, Dom0's version; the container has 3.14 | the suite under a 3.12 interpreter before deploying — 3.14's lazy annotations have already hidden one `NameError` from this container (`f373dc6`) |

---

## 9. Where this is checked

- Unit tests, in the development container: `sandboxd/tests/test_analysis_clock.py`,
  `test_cape_noise.py`, `test_cape_signatures_linux.py`,
  `test_cape_signatures_linux_rules.py`, `test_syscall_origin.py`, and for
  §4.2's rules of 2026-12-27 `test_follow_injection.py`.
- A replay over five recorded traces (§1) — post-processing only.
- **On Dom0: §4.2 only**, 2026-12-27, in clones, with a private build of the
  engine and a private copy of `sandboxd` — nothing deployed
  (`docs/runbooks/21-verify-injection-following.md`). For the rest
  `docs/checklists/windows.md` and `docs/checklists/ubuntu.md` list what to
  confirm, each with the observable that proves it.
- What went wrong on the way is in `docs/TROUBLESHOOTING.md`, symptom-first:
  "A benign program scores Malicious", "Every Windows job fires
  `indirect_syscall`", "The sample did almost nothing in the trace window",
  and the entries beside them.
