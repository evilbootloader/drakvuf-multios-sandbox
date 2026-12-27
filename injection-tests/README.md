# Injection tests — does the report follow code into another process?

Small programs that run code in a process they did not start, each by one
technique, and the scripts that run them in the analysis guests on Dom0 and
print what the report made of it. They are the evidence behind
[`sample-scope.md`](../docs/architecture/sample-scope.md) §4.2 and
[`docs/runbooks/21-verify-injection-following.md`](../docs/runbooks/21-verify-injection-following.md).

Use them after a change to what the report follows (`trace_split.py`,
`process_tree.py`), to the plugins that feed it (ptracemon, filetracer,
procmon, memdump, the syscalls plugin's handle resolution) or to an injection
signature: each technique has to stay followed, and each control has to stay
clean.

> **Status (2026-12-27).** The programs and the Dom0 scripts ran that day from a
> working directory outside this repository: 59 jobs, runbook 21 §1–§7. In the
> move here the scripts took their two Dom0 directories and the lab's
> addresses from `site.conf`, `eng_send.sh` and `push.sh` learned to send what
> differs from Dom0's commit (they sent the uncommitted files before),
> `d0_cleanup.sh` got its marker file, `gjob.py` lost an option that ran a
> command at a given second of the trace, and `winj.c` got the technique
> `none` and builds without al-khaser. **From this directory ran, the same
> day** (runbook 21 §8): both builds, a state capture, the private engine
> build, the private tree, one batch of six jobs (`preload`, `tid`,
> `benign.sh`, `hook`, `none`, `crt`), the table and the records scripts, the
> cleanup. Two reviews of the change followed, and after each the engine was
> built again and the set was run from here (§9, 24 jobs; §10, 21 jobs, the
> programs `fd0`, `opath`, `past`, `stale` and `zero` among them). **Not run
> on Dom0:** what a third review then changed in `push.sh`, `eng_send.sh`,
> `d0_setup.sh` and `eng_build.sh`, which ran in miniatures of both hosts
> only (`docs/TROUBLESHOOTING.md`, "The third review found four more").

The programs are harmless and are still injectors: every payload is a library
or a few instructions that leave an empty marker file, or start `/bin/sh` in
place of the process they took. Run them in a disposable clone and nowhere
else.

---

## 1. What runs where

| File | Runs on | Does |
|---|---|---|
| `site.conf.example` | — | the settings; copy to `site.conf` (not tracked) |
| `common.sh` | here | sourced by the scripts below: settings, ssh |
| `build_linux.sh` | here | `build/out/linj-<technique>`, static, from `samples/linj.c` and akamai's examples as they are; `benign.sh` |
| `build_windows.sh` | here | `build/out/winj-<technique>.exe` from `samples/winj.c` with `mark.dll` inside |
| `d0.sh` | here | `push`, `run`, `get`, `script`: files to, commands in and files from the tests' directory on Dom0 |
| `eng_send.sh` | here | starts a private build of this checkout's engine on Dom0 (`dom0/eng_build.sh`) |
| `push.sh` | here | sends this checkout's `sandboxd`, the runner and the samples, then makes the private tree (`dom0/d0_setup.sh`) |
| `dom0/state.sh` | Dom0 | a read-only look at Dom0, to compare before and after |
| `dom0/eng_build.sh` | Dom0 | Dom0's engine tree with the changed files over it, built against the installed libvmi into `eng/`. **Never installed** |
| `dom0/d0_setup.sh` | Dom0 | `repo/`: links into Dom0's checkout, and a copy of its `sandboxd/` with the changed files over it. **Dom0's checkout is not written** |
| `dom0/gjob.py` | Dom0 | one job through `sandboxd.stages.Analysis` with a stand-in for the platform: VLAN 3, offline, its own directories |
| `dom0/d0_batch.sh` | Dom0 | jobs one after the other through `gjob.py`, each with a summary |
| `dom0/d0_sum.py` | Dom0 | the summary: what the report followed, the markers by PID, the signatures, and the same trace through Dom0's own `trace_split.py` |
| `dom0/d0_follow.py` | Dom0 | called by the summary: what one tree's `trace_split` follows in one trace |
| `dom0/d0_table.py` | Dom0 | one markdown row a job, from the summaries |
| `dom0/d0_records.sh` | Dom0 | one record of each field the engine added on 2026-12-27, from a batch's traces |
| `dom0/victim.py` | Dom0 | what a process did from the first record that names it as a target on |
| `dom0/d0_cleanup.sh` | Dom0 | removes the tests' directory, and nothing else |

`build_linux.sh` fetches [akamai/Linux-Process-Injection](https://github.com/akamai/Linux-Process-Injection)
(Apache-2.0) at the commit the tests ran against into `build/akamai`, which is
not tracked. `linj.c` compiles four of its examples as they are, each with its
`main` renamed, and composes the other techniques from its primitives.

## 2. Settings

```bash
cp site.conf.example site.conf      # then fill it in
```

`DOM0` and `SSH_KEY` reach Dom0 as root. `REMOTE_REPO` is Dom0's checkout, with
`make sandboxd` run from it. `REMOTE_STATE` (`/root/injtest`) is the one
directory the tests write on Dom0. The scripts make it, with a file in it that
marks it as theirs: a directory that is there already without that file is
refused, because `d0_cleanup.sh` removes the directory whole, and it may not be
Dom0's checkout, a directory in it or one around it. A kept run is about half
a gigabyte, and the 59 jobs of 2026-12-27 were 30 GiB on Dom0's root. `MINGW_CC` is the Windows
compiler; with `MINGW_ROOT` naming an unpacked mingw-w64 nothing has to be
installed. `ALKHASER` is al-khaser's own `al-khaser_x64.exe` for the technique
`alk`; without it the other techniques are built.

## 3. A run

**With no `sandboxd` running on Dom0.** `gjob.py` refuses to start beside the
daemon, another clone or another `drakvuf`, and with less than 9000 MiB free
in Xen. While a job runs it holds the daemon's lock, so a daemon started then
says `another sandboxd holds /run/lock/sandboxd.lock` and ends. Between two
jobs of a batch one can start, and the rest of the batch is then not run.

```bash
# HERE (development container or workstation), in injection-tests/
./build_linux.sh && ./build_windows.sh
./d0.sh script dom0/state.sh > out/state-before.txt

./eng_send.sh                               # only when drakvuf/ differs from Dom0's; 0 only when the build started
./d0.sh run 'tail -n 3 eng/build.out'       # until ENG-BUILD-END

./push.sh                                   # ends in SETUP-END, and returns 0 only then
./d0.sh run 'setsid nohup bash d0_batch.sh l1-tid:ubuntu:linj-tid:45 w1-hook:windows:winj-hook.exe:60 > batch-1.out 2>&1 < /dev/null & sleep 2; echo started'
./d0.sh run 'cat batch-1.out'               # until BATCH-END
./d0.sh run 'python3 d0_table.py l1 w1'

./d0.sh script dom0/d0_cleanup.sh
./d0.sh script dom0/state.sh > out/state-after.txt
diff out/state-before.txt out/state-after.txt
```

A job is `NAME:OS:SAMPLE:TIMEOUT[:installed]`. `NAME` is the run's directory
and has to be new (letters, digits, `.`, `_`, `-`); `OS` is `ubuntu` or
`windows`; `SAMPLE` is a file of `samples/` on Dom0; `TIMEOUT` is the trace's
seconds. With `:installed` the job is traced by the installed engine, which is
the control for an engine change; any other fifth field is refused. Without it
the job needs `eng_send.sh`'s build, and is skipped with a line that says so
when that build is not there, did not end in `ENG-BUILD-END`, or is not the
build of the archive that is there now (`eng/built.sum`): it does not fall
back to the installed engine.

What each step leaves for the next, so that a step that failed is not built on:

| Step | Leaves | Refuses when |
|---|---|---|
| `eng_send.sh` | `eng/start.out` (what the build said before it had its locks), then `eng/build.out` and `eng/built.sum` | a build, a setup or a batch runs on Dom0: nothing is sent |
| `push.sh` | `setup.ok`, taken away before anything is copied and put back at `SETUP-END` | the same; the archive on Dom0 is another push's by then; the daemon runs; the archive has a member outside `sandboxd/`, or one that is a link; a file of Dom0's checkout is newer than the run |
| `d0_batch.sh` | `runs/NAME/`, `runs/NAME.out` | there is no `setup.ok`: the private tree is not the one last pushed |

A build, `push.sh` and a batch do not run beside each other (one lock), so
wait for each to end.

Timeouts that left the payload time to show: 45 for the Ubuntu techniques (50
for `preload`, 40 for `benign.sh`), 60 for the Windows ones (150 for `alk`, 45
for the controls). A Ubuntu job took about 90 seconds in all, a Windows job
170.

The state capture differs between two looks in its date and in the CPU time of
`Domain-0` and `platform`, and in nothing else when the tests left nothing.

## 4. The techniques

The technique is the part of the program's own name after `linj-` or `winj-`.
The Ubuntu target is a daemon of the desktop's (`gsd-printer`), the Windows
target is the shell (`explorer.exe`).

| Ubuntu | What it does | `trace_split.followed` says |
|---|---|---|
| `setregs` | payload written through `/proc/<pid>/mem`, registers set with ptrace (akamai's) | `/proc/<pid>/mem opened for writing`, `ptrace PTRACE_SETREGS` |
| `tid` | the same on a thread that is not the first | the same, with the thread's owner as the target |
| `procfs` | written at the instruction pointer through `/proc/<pid>/mem`, no ptrace call (akamai's) | `/proc/<pid>/mem opened for writing` |
| `stack` | code poked with ptrace, a return address overwritten with `process_vm_writev` (akamai's) | `ptrace PTRACE_POKETEXT`, `/proc/<pid>/mem opened for writing`, `process_vm_writev` |
| `got` | the same over an entry of the GOT (akamai's) | `ptrace PTRACE_POKETEXT`, `process_vm_writev` |
| `poke` | `PTRACE_POKETEXT` over the instruction the target goes on at, and nothing else | `ptrace PTRACE_POKETEXT` |
| `compat` | ptrace through `int 0x80`, the 32-bit entry: the target's flags read and put back | `ptrace PTRACE_POKEUSER` |
| `high` | ptrace by direct system call with the upper half of the register its `pid` is in set (the kernel takes the low 32 bits): the instruction the target goes on at is read and written back | `ptrace PTRACE_POKETEXT` |
| `fd0` | the target's memory opened by another name (`/proc/self/root/proc/<pid>/mem`) as descriptor 0, and the instruction it goes on at written back through it. The open's record has the other name, and the engine prints no descriptor in a record of descriptor 0 | `/proc/<pid>/mem written` |
| `opath` | the target's memory and libc opened with `O_PATH \| O_RDWR`: both opens are let, and nothing can be written through either | **nothing**: the control for a descriptor that allows no write |
| `preload` | a library named in `/etc/ld.so.preload`, a service restarted | `<daemon> loaded a library it wrote (…)` |
| `denied` | every call above as `nobody`: the kernel refuses each | **nothing**: the control for refused calls |
| `benign.sh` | lists, reads its own maps, packs a file, starts a few programs | **nothing**: the control |

| Windows | What it does | `trace_split.followed` says |
|---|---|---|
| `crt` | `WriteProcessMemory`, `CreateRemoteThread(LoadLibraryW)` | `remote thread (NtCreateThreadEx) after NtWriteVirtualMemory` |
| `apcnext` | thread handles from `NtGetNextThread`, `NtQueueApcThread`, by direct syscall | `APC queued to a thread (NtQueueApcThread) after NtWriteVirtualMemory` |
| `apc2` | the same with `NtQueueApcThreadEx2`, a special user APC | the same, naming `NtQueueApcThreadEx2` |
| `ctx` | `SetThreadContext` on the shell's window thread | `thread context set (NtSetContextThread) after NtWriteVirtualMemory` |
| `tpdirect` | PoolParty's variant 7: a `TP_DIRECT` posted to the target's own completion port | `memory of it written … and made executable …: no trigger seen` |
| `hook` | `SetWindowsHookEx(WH_GETMESSAGE)` with a library it wrote | `explorer.exe loaded as an image a file it wrote (…)` |
| `task` | a copy of itself started by the Task Scheduler from an XML task | `svchost.exe started a file it wrote (…)` |
| `wx` | memory written while it may not run, made executable, written again; nothing is run | `memory of it that may run written (NtWriteVirtualMemory): no trigger seen` |
| `straddle` | one write that begins in a page that may not run and ends in the next, which may; nothing is run. The engine's record of that write has `TargetExecutable` 1 | `memory of it that may run written (NtWriteVirtualMemory): no trigger seen` |
| `khandle` | `NtWriteVirtualMemory` by direct syscall through the shell's handle with bit 31 set, a handle only the kernel's own callers have: refused (`c0000008` in the marker), and the engine's record has `TargetPID` null | **nothing**; the call is in `transfers_unresolved` |
| `past` | the same call through a handle far past the end of this process's handle table (`0x7ffffff0`): refused, `TargetPID` null | **nothing**; the call is in `transfers_unresolved` |
| `stale` | the shell's handle closed by `DuplicateHandle` with no target, which closes its source and is no `NtClose`, and `NtCreateThreadEx` through the number it had: refused, `TargetPID` null | **nothing**; the call is in `transfers_unresolved` |
| `zero` | `NtWriteVirtualMemory` of no bytes at an address in code of the shell's: success, nothing written, `TargetExecutable` 0 | **nothing** |
| `alk` | al-khaser `--check CODE_INJECTIONS` against a Notepad | as `crt` |
| `none` | starts, waits as long and leaves | **nothing**: the control |

The payload says where it ran: `mark.dll` and `libnv.so` leave an empty file
`in-<pid>-<name>` (`C:\Users\Public\nv`, `/tmp/nv`), and filetracer puts the
name in the trace under the PID that wrote it. `d0_sum.py` prints them as
`MARK` lines, so "followed" can be read against "ran there".

## 5. Reading a result

`completed` is not success: read the notes (`drakvuf exited -N` is an engine
crash, `drakvuf exited 1` with `VMI_ERROR: Invalid id.` a clone that was gone
before the trace, `docs/TROUBLESHOOTING.md`) and then, in the summary, in this
order: `followed`, `unresolved`, `remote_write`, `incomplete`. `old report` is
Dom0's own `trace_split.py` over the same trace, which is what the deployed
code would have followed; `new report` is the private tree's.

Four controls belong to a run that claims a technique is followed: a control
program in each guest, `denied`, the old report, and the same technique with
`:installed`.
