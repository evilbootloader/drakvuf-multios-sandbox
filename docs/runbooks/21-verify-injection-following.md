# 21. Verify injection following in clones

> **Status: EXECUTED on Dom0 on 2026-12-27**, in clones only, by the agent
> over SSH as root. **Nothing was installed and nothing is deployed**: the
> engine was a private build under `/root/injtest`, `sandboxd` a private copy
> beside it, each job started by a harness with the daemon not running.
> Everything put on Dom0 was removed at the end (§7, and again in §8 and
> §10). §11, deploying the change, is **Candidate**: none of it has been run.

Evidence for `docs/architecture/sample-scope.md` §4.2: the rules of 2026-12-27
for following code a sample puts into processes outside its tree, on Windows
and on Ubuntu. A prompt below marks the host and the directory a command ran
in; the commands were sent over SSH and the output is what came back, cut
only where `[…]` says so.

The scripts and the test programs are in
[`injection-tests/`](../../injection-tests/README.md) since the commit that
carries this runbook. §1 to §7 ran from a working directory outside the
repository, before the move (`dom0/` for what ran on Dom0, `samples/` for the
programs; §2 and §3 say what each does); §8 to §10 ran from
`injection-tests/`. §9 and §10 are the runs after two reviews of the change:
what the reviews found that a guest can show, and what those runs found in
turn.

## 1. Dom0 before

```text
root@dom0:~# bash state.sh
== date
2026-12-27T06:39:05Z
[…]
== xl list
Name                                        ID   Mem VCPUs	State	Time(s)
Domain-0                                     0  8192     6     r-----  153534.6
platform                                    14  4096     4     -b----    6190.5
[…]
== sandboxd
== drakvuf procs
== repo
b725946 The platform is reached on its own port 443, and Cloudflare is optional
 m drakvuf
 M misc/xen-vms/ubuntu.cfg
 M misc/xen-vms/ubuntu_sandbox.cfg
 M misc/xen-vms/windows.cfg
 M misc/xen-vms/windows_sandbox.cfg
?? misc/xen-vms/windows_sandbox.cfg.orig
?? profiles/hooks-dotnet.txt
?? scripts/pci_attach.sh
?? scripts/reset_gpu.sh
[…]
== drakvuf tree
57cc743 NV46: a file the sample has BITS fetch through COM is the sample's
 M volatility3
[…]
== installed
[…]
b29da3ce9a496c378d500bfb306eb141ee2b8945147c75a3749223405a42a803  /usr/local/bin/drakvuf
8a69799318caddc75af2ad90f3e4bbcd18c54a8f0a411ff08ec42a0a05774003  /usr/local/bin/injector
[…]
```

No `sandboxd` process, two domains, and the installed engine's hashes, which
§3 and §7 compare with. The operator's checkout had changes of its own (the
guest configs under `misc/xen-vms/`, untracked files, `volatility3` in the
engine's tree); nothing below writes into it.

## 2. What ran

**The engine.** The tracked files of the checkout's `drakvuf` submodule
(`57cc7430`) copied to `/root/injtest/eng/src`, the eleven changed files
unpacked over them, built with the checkout's own `meson`/`ninja` settings
against the **installed** libvmi. Two wrappers named `drakvuf` and `injector`
in `/root/injtest/eng/run` go first on the harness's `PATH`, so a job's
`injector` is the private build too. Three builds that day: the first printed
`TargetExecutable` as text (TROUBLESHOOTING, "A new field of the engine…"),
the second fixed that, the third added procmon's `CallerTID`. **§4 is the
third build and the final tree throughout.**

**`sandboxd`.** `/root/injtest/repo`: links to everything in the checkout but
`sandboxd/`, a copy of that package and of `cape-community` with the changed
files over them, run with the checkout's virtualenv (Python 3.12.3).

**The jobs.** One at a time through `sandboxd.stages.Analysis` with a stand-in
for the platform (the harness of the 2026-12-24 review), the default plugins,
clones `ubuntu_sandbox-3-clone` and `windows_sandbox-3-clone`. Each trace was
then put through post-processing twice more, prelude only: by the checkout's
deployed code ("by the deployed code" below) and by the private tree's.

**The programs.** Every payload only leaves an empty file whose name holds the
PID it ran in, so the trace says which process ran it.

| Sample | What it does |
|---|---|
| `linj-setregs` | akamai Linux-Process-Injection, `procfs_write_ptrace_setregs`: shell code through `/proc/<pid>/mem`, `PTRACE_SETREGS` |
| `linj-tid` | the same aimed at a thread of the victim that is not its first |
| `linj-procfs` | akamai `procfs_write_procfs_overwrite_rip`: `/proc/<pid>/mem` alone |
| `linj-stack`, `linj-got` | akamai `ptrace_write_proc_writev_overwrite_stack` and `…_got`: `PTRACE_POKETEXT`, `process_vm_writev` |
| `linj-poke` | `PTRACE_POKETEXT` over the instruction the victim will go on at, and nothing else |
| `linj-compat` | ptrace through `int 0x80`: a `PTRACE_POKEDATA` that fails, then the victim's flags read and put back with `PTRACE_POKEUSER` |
| `linj-preload` | writes a library, names it in `/etc/ld.so.preload`, restarts a service |
| `linj-denied` | as uid 65534: opens `/proc/<pid>/mem`, `PTRACE_SETREGS`, `PTRACE_POKETEXT`, `process_vm_writev`; the kernel refuses each |
| `benign.sh` | lists `/etc`, runs python, `dd`, `gzip`, `ps`, `systemctl status` |
| `winj-crt.exe` | `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread(LoadLibraryW)` |
| `winj-apcnext.exe` | thread handles from `NtGetNextThread`, `NtQueueApcThread`, both by direct syscall |
| `winj-apc2.exe` | `NtQueueApcThreadEx2`, a special user APC |
| `winj-ctx.exe` | `SuspendThread`, `SetThreadContext`, `ResumeThread` |
| `winj-tpdirect.exe` | PoolParty variant 7: a `TP_DIRECT` posted to the target's I/O completion port; no thread, APC or context call |
| `winj-hook.exe` | `SetWindowsHookEx(WH_GETMESSAGE)` with a DLL it wrote |
| `winj-task.exe` | a copy of itself started by the Task Scheduler from a task's XML |
| `winj-wx.exe` | runs nothing: two writes into a read-write page, `VirtualProtectEx` to executable, a third write |
| `winj-alk.exe` | al-khaser's own binary, `--check CODE_INJECTIONS`, beside a Notepad |
| `benign-who.exe` | a small program of an earlier test that injects nothing |

The Linux victim is `/usr/libexec/gsd-printer` (PID 1358 in every clone), the
Windows one `explorer.exe` (PID 4816); al-khaser picks its own.

## 3. Build, private tree, batch

```text
root@dom0:/root/injtest# bash eng/eng_build.sh > eng/build.out 2>&1; tail -n 3 eng/build.out
-rwxr-xr-x 1 root root  581320 Dec 27 09:23 injector
installed engine unchanged
ENG-BUILD-END
root@dom0:/root/injtest# bash d0_setup.sh 2>&1 | tail -n 6
stages: /root/injtest/repo/sandboxd/stages.py
trace_split: /root/injtest/repo/sandboxd/postprocessing/plugins/cape_plugin/trace_split.py new
community: /root/injtest/repo/sandboxd/data/cape-community True
operator's tree unchanged
99M
SETUP-END
root@dom0:/root/injtest# bash d0_batch.sh l4-tid:ubuntu:linj-tid:45 l4-poke:ubuntu:linj-poke:45 […] w4-benign:windows:benign-who.exe:45 > batch-4.out 2>&1
root@dom0:/root/injtest# grep -c "^OUTCOME completed None clean" batch-4.out; tail -n 1 batch-4.out; xl list | awk 'NR>1{print $1}' | tr '\n' ' '
20
BATCH-END 10:13:34
Domain-0 platform
```

`d0_setup.sh` refuses to run while `sandboxd.daemon` does, and `d0_batch.sh`
takes a lock. A job is
`gjob.py RUN OS SAMPLE --timeout N --keep --repo /root/injtest/repo --drakvuf /root/injtest/eng/run/drakvuf`.

## 4. Results, final build and final tree

`python3 d0_table.py l4- w4-` prints one row a job from the job's own files:
the harness's outcome, the report's score, `trace_split.followed` without the
launch's own hand-over, the same trace through the deployed code, the followed
process as the report has it at the end with the payload's marker, and the
signatures that are about the injection.

**Ubuntu**

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `l4-tid` | completed, clean 94 s | 7.0 Malicious | 4047 → 1358: /proc/1379/mem opened for writing<br>4047 → 1358: ptrace PTRACE_SETREGS | nothing | PID 1358 is `sh` (`/bin/sh`) | linux_process_memory_read (3), linux_process_injection (3) |
| `l4-poke` | completed, clean 93 s | 3.9 Clean | 4049 → 1358: ptrace PTRACE_POKETEXT | nothing | PID 1358 is `sh` (`/bin/sh`) | linux_process_injection (3) |
| `l4-denied` | completed, clean 78 s | 2.3 Clean | nothing | 4055 → 1358: ptrace PTRACE_SETREGS | — | — |
| `l4-compat` | completed, clean 78 s | 3.9 Clean | 4050 → 1358: ptrace PTRACE_POKEUSER | 4050 → 1358: ptrace PTRACE_POKEUSER | — | compat_syscall_from_64bit (3), linux_process_injection (3) |
| `l4-setregs` | completed, clean 93 s | 7.0 Malicious | 4048 → 1358: /proc/1358/mem opened for writing<br>4048 → 1358: ptrace PTRACE_SETREGS | 4048 → 1358: ptrace PTRACE_SETREGS | PID 1358 is `sh` (`/bin/sh`) | linux_process_memory_read (3), linux_process_injection (3) |
| `l4-procfs` | completed, clean 93 s | 7.0 Malicious | 4056 → 1358: /proc/1358/mem opened for writing | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l4-stack` | completed, clean 93 s | 7.0 Malicious | 4047 → 1358: ptrace PTRACE_POKETEXT<br>4047 → 1358: /proc/1358/mem opened for writing<br>4047 → 1358: process_vm_writev | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l4-got` | completed, clean 78 s | 3.9 Clean | 4047 → 1358: ptrace PTRACE_POKETEXT<br>4047 → 1358: process_vm_writev | nothing | — | linux_process_injection (3) |
| `l4-preload` | completed, clean 86 s | 7.0 Malicious | 4049 → 4055: upowerd loaded a library it wrote (/usr/local/lib/libnv.so) | nothing | PID 4055 is `upowerd` (`/usr/libexec/upowerd`)<br>`in-4051-preload` by PID 4051<br>`in-4052-preload` by PID 4052<br>`in-4055-preload` by PID 4055 | — |
| `l4-benign` | completed, clean 90 s | 2.5 Clean | nothing | nothing | — | — |

**Windows**

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `w4-crt` | completed, clean 170 s | 4.2 Suspicious | 5676 → 4816: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>5676 → 4816: memdump CreateRemoteThread heuristic | 5676 → 4816: memdump CreateRemoteThread heuristic<br>1 unresolved | `in-4816-mark-crt.dll` by PID 4816 | injection_write_process (2), injection_createremotethread (3) |
| `w4-apcnext` | completed, clean 169 s | 4.0 Suspicious | 5856 → 4816: APC queued to a thread (NtQueueApcThread) after NtWriteVirtualMemory | nothing | `in-4816-mark-apcnext.dll` by PID 4816 | injection_write_process (2) |
| `w4-apc2` | completed, clean 167 s | 4.0 Suspicious | 3740 → 4816: APC queued to a thread (NtQueueApcThreadEx2) after NtWriteVirtualMemory | nothing | `in-4816-mark-apc2.dll` by PID 4816 | injection_write_process (2) |
| `w4-ctx` | completed, clean 163 s | 3.7 Clean | 6052 → 4816: thread context set (NtSetContextThread) after NtWriteVirtualMemory | 6052 → 4816: thread context set (NtSetContextThread) after NtWriteVirtualMemory | `in-4816-mark-ctx.dll` by PID 4816 | injection_write_process (2), injection_rwx (2) |
| `w4-tpdirect` | completed, clean 176 s | 2.7 Clean | 852 → 4816: memory of it written (NtWriteVirtualMemory) and made executable (NtAllocateVirtualMemory): no trigger seen | nothing | `in-4816-mark-tpdirect.dll` by PID 4816 | injection_write_process (2), injection_rwx (2) |
| `w4-hook` | completed, clean 168 s | 3.2 Clean | 3740 → 4816: explorer.exe loaded as an image a file it wrote (\users\carlos\appdata\local\nv\mark-hook.dll) | nothing | `in-4816-mark-hook.dll` by PID 4816 | — |
| `w4-task` | completed, clean 184 s | 6.0 Suspicious | 6828 → 6468: svchost.exe started a file it wrote (\users\carlos\appdata\local\nv\upd-task.exe) | nothing | — | injection_write_process (2) |
| `w4-wx` | completed, clean 173 s | 2.7 Clean | 1800 → 4816: memory of it that may run written (NtWriteVirtualMemory): no trigger seen | nothing | — | injection_write_process (2), injection_rwx (2) |
| `w4-alk` | completed, clean 307 s | 6.0 Suspicious | 1124 → 5460: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>1124 → 5460: memdump CreateRemoteThread heuristic | 1124 → 5460: memdump CreateRemoteThread heuristic<br>1124 → 5460: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>1 unresolved | PID 5460 is `Notepad.exe` (`C:\\Windows\\System32\\notepad.exe`)<br>`in-1124-InjectedDLL.dll` by PID 1124<br>`in-5460-InjectedDLL.dll` by PID 5460 | injection_write_process (2), injection_createremotethread (3) |
| `w4-benign` | completed, clean 171 s | 3.0 Clean | nothing | nothing | — | — |

Reading them:

- **`l4-denied` is the control for a refused call**: the deployed code follows
  the daemon on a `PTRACE_SETREGS` the kernel answered with `ESRCH`; the
  changed code follows nothing, and the job scores 2.3 where the run before
  the signature fix scored 7.0 on the refused open alone.
- **`l4-tid` and `l4-poke`**: the victim ends as `sh`, `/bin/sh`. The exec was
  by a thread that is not the first, which the installed engine has no record
  of (§5).
- `l4-procfs`, `l4-stack`, `l4-got`: followed from the write; the code was
  not seen to run inside the 45 s.
- `l4-compat`: the write that failed is not followed, the one that was made
  is. The deployed code follows it as well, because the trace is the private
  engine's and has the record; §5 has the installed engine.
- `w4-ctx` and `w4-alk` were followed before: the handle was one procmon saw
  opened.
- `w4-wx` is followed and ran nothing: the rule goes by where the bytes were
  put, not by what happened next.
- `w4-hook` scores Clean: the process is followed, and no signature names the
  technique (`sample-scope.md` §8).
- Every Windows report has the same 13 entries in
  `statistics.signature_failures` (`antianalysis_tls_section` and the packer
  ones). They are in every report kept from before this change too.

One record of each new field, from these traces (`bash d0_records.sh`):

```text
## ptracemon, a thread that is not the first (l4-tid)
{"Plugin":"ptracemon","TimeStamp":"1798363640.675231","PID":4047,"PPID":1,"TID":4047,"UserId":0,"ProcessName":"/home/carlos/Desktop/linj-tid","Method":"ptrace","EventUID":"0x2e25","Type":"PTRACE_SETREGS","TargetPID":null,"TargetTID":1379,"TargetProcessName":null,"Address":"0x0","Data":"0x7ffedf4d1620"}
## ptracemon through int 0x80 (l4-compat)
{"Plugin":"ptracemon","TimeStamp":"1798363894.099257","PID":4050,"PPID":1,"TID":4050,"UserId":0,"ProcessName":"/home/carlos/Desktop/linj-compat","Method":"ptrace","EventUID":"0x2f09","Type":"PTRACE_POKEUSER","TargetPID":1358,"TargetTID":1358,"TargetProcessName":"/usr/libexec/gsd-printer","Address":"0x38","Data":"0x293"}
## procmon, exec by a thread that is not the first (l4-tid)
{"Plugin":"procmon","TimeStamp":"1798363660.709115","PID":1358,"PPID":979,"TID":1358,"UserId":1000,"ProcessName":"/usr/libexec/gsd-printer","Method":"do_execveat_common","EventUID":"0x51c0","ThreadName":"gmain","CommandLine":"/bin/sh","ImagePathName":"/usr/bin/dash","ouid":1000,"osuid":1000,"oeuid":1000,"suid":1000,"euid":1000,"interp":"/bin/sh","FileName":"/bin/sh","Cwd":"/home/carlos","PGID":1288,"CallerTID":1379}
## filetracer mmap of the library (l4-preload)
{"Plugin":"filetracer","TimeStamp":"1798364335.725569","PID":4051,"PPID":4049,"TID":4051,"UserId":0,"ProcessName":"/usr/bin/dash","Method":"do_syscall_64","EventUID":"0x270f","Syscall":"mmap","ThreadName":"sh","FileName":"/usr/local/lib/libnv.so","FileHandle":3,"flags":"2066","prot":"5"}
## syscall with TargetPID and TargetTID (w4-apcnext): the sample's, on a handle from NtGetNextThread
{"Plugin":"syscall","TimeStamp":"1798364725.964783","PID":5856,"PPID":3660,"TID":5736,"UserId":1,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\carlos\\Desktop\\winj-apcnext.exe","Method":"NtQueueApcThread",… "TargetPID":4816,"TargetTID":4820,"ThreadHandle":"0xb4","ApcRoutine":"0x7ff813218be0","ApcArgument1":"0x6d0000","ApcArgument2":"0x0","ApcArgument3":"0x0"}
## how many of the sample's NtQueueApcThread records name explorer (4816)
56
## syscall with TargetExecutable (w4-wx): the sample's writes into explorer
{"Plugin":"syscall","TimeStamp":"1798365806.572170","PID":1800,"PPID":424,"TID":4932,"UserId":1,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\carlos\\Desktop\\winj-wx.exe","Method":"NtWriteVirtualMemory",… "TargetPID":4816,"TargetExecutable":null,"ProcessHandle":"0xec","BaseAddress":"0x6d0000","Buffer":"0x1c77dfee60","BufferSize":"0x40","NumberOfBytesWritten":"0x1c77dfe728"}
{"Plugin":"syscall","TimeStamp":"1798365806.572904","PID":1800,"PPID":424,"TID":4932,"UserId":1,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\carlos\\Desktop\\winj-wx.exe","Method":"NtWriteVirtualMemory",… "TargetPID":4816,"TargetExecutable":0,"ProcessHandle":"0xec","BaseAddress":"0x6d0000","Buffer":"0x1c77dfee60","BufferSize":"0x40","NumberOfBytesWritten":"0x1c77dfe728"}
{"Plugin":"syscall","TimeStamp":"1798365806.574298","PID":1800,"PPID":424,"TID":4932,"UserId":1,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\carlos\\Desktop\\winj-wx.exe","Method":"NtWriteVirtualMemory",… "TargetPID":4816,"TargetExecutable":1,"ProcessHandle":"0xec","BaseAddress":"0x6d0000","Buffer":"0x1c77dfee60","BufferSize":"0x40","NumberOfBytesWritten":"0x1c77dfe728"}
## memdump heuristic with TargetPID (w4-crt)
{"Plugin":"memdump","TimeStamp":"1798364546.348414","PID":5676,"PPID":5656,"TID":6140,"UserId":1,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\carlos\\Desktop\\winj-crt.exe","Method":"NtCreateThreadEx","EventUID":"0x2b62d4","DumpReason":"CreateRemoteThread heuristic","DumpPID":5676,"DumpAddr":"0x7ff813200000","DumpSize":"0xc4000","DumpFilename":"7ff813200000_4383f424fcdd7105","DumpsCount":175,"TargetPID":4816}
```

## 5. The installed engine with the changed post-processing

What a report looks like if `sandboxd` is deployed and the engine is not:

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `l5-tid-old` | completed, clean 77 s | 7.0 Malicious | 4046 → 1358: /proc/1379/mem opened for writing | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l5-compat-old` | completed, clean 78 s | 2.3 Clean | nothing | nothing | — | compat_syscall_from_64bit (3) |
| `w5-apcnext-old` | completed, clean 167 s | 4.0 Suspicious | 2344 → 4816: explorer.exe loaded as an image a file it wrote (\users\carlos\appdata\local\nv\mark-apcnext.dll)<br>51 calls in `transfers_unresolved`<br>1 in `remote_writes` | nothing | `in-4816-mark-apcnext.dll` by PID 4816 | injection_write_process (2) |
| `w5-tpdirect-old` | completed, clean 172 s | 2.7 Clean | 7020 → 4816: memory of it written (NtWriteVirtualMemory) and made executable (NtAllocateVirtualMemory): no trigger seen | nothing | `in-4816-mark-tpdirect.dll` by PID 4816 | injection_write_process (2), injection_rwx (2) |

- `l5-tid-old`: the installed ptracemon has no record of a ptrace call that
  names a thread which is not its process's first (the trace has no ptracemon
  record at all), so there is no `PTRACE_SETREGS` to follow. The daemon is
  followed through the memory file, whose thread number post-processing
  resolves by itself. The exec has no procmon record: the process keeps the
  name `gsd-printer`, ends at its first thread's exit, and the shell's command
  line is not in the report.
- `l5-compat-old`: nothing. The installed ptracemon does not see ptrace
  through `int 0x80`: no ptracemon record in the trace.
- `w5-apcnext-old`: none of the sample's 51 APC calls names its target; each
  is in `transfers_unresolved`, and the write before them in `remote_writes`.
  explorer is followed all the same, because this test's payload is a DLL the
  sample wrote and explorer loaded it. Shell code would have left the two
  lists and no follow.
- `w5-tpdirect-old`: followed as with the new engine. The rule rests on the
  allocation's protection, which the installed engine prints, and the handle
  was one procmon saw opened.

## 6. What the runs found, and what they did not show

Found, and fixed in the working tree before the batch of §4 (each is an entry
in `docs/TROUBLESHOOTING.md`):

- a ptrace call and an open of `/proc/<pid>/mem` that the kernel refused were
  followed; `linux_process_memory_read` fired on the refused open;
- the engine printed `TargetExecutable` as text;
- an exec by a thread that is not the first left no procmon record, and with
  one the process still ended in the tree at the first thread's exit.

Not shown:

- **One Ubuntu clone of 32 was lost** before its trace began
  (`l-got`, second batch; TROUBLESHOOTING, "`drakvuf exited 1` with
  `VMI_ERROR: Invalid id.`"). Cause not known when this was written; found
  the same day: a `sandboxd` started during the job, and its sweep removed
  the clone.
- An executable section mapped into another process, and the three
  command-line brokers (a registered service, `schtasks /TR`, `wmic`): no
  sample did either here.
- The rate. Each technique ran two or three times over the day, on different
  builds; nothing was repeated for a failure rate, and no job went through
  the daemon or the platform.
- Cost on the guest. DRAKVUF's peak memory was 630–631 MiB in each of the 31
  Ubuntu jobs that ran and 267–279 MiB in the 27 Windows jobs, the six on the
  installed engine among them; throughput was not measured.

## 7. After: cleaned up

```text
root@dom0:~# bash d0_cleanup_injtest.sh
before: 30G in /root/injtest
ls: cannot access '/root/injtest': No such file or directory
processes naming injtest: 0
clone volumes: 0
CLEANUP-END
root@dom0:~# bash state.sh
[… 84 lines, as in §1. Compared with §1's in the development container, where both outputs are kept: …]
$ diff out/state-0.txt out/state-2.txt
2c2
< 2026-12-27T06:39:05Z
---
> 2026-12-27T10:24:38Z
8,9c8,9
< Domain-0                                     0  8192     6     r-----  153534.6
< platform                                    14  4096     4     -b----    6190.5
---
> Domain-0                                     0  8192     6     r-----  168224.6
> platform                                    14  4096     4     -b----    6343.4
```

## 8. The same from `injection-tests/`, with the library signature

After §7 two things changed: the scripts and the programs moved into
`injection-tests/` (its README lists what the move changed in them), and
`injection_library_loaded_by_other_process` was added to the signatures
(`sample-scope.md` §7.3). One more batch, from that directory, with the daemon
not running. `$` is the development container, in `injection-tests/`.

```text
$ ./d0.sh script dom0/state.sh > out/state-3.txt
$ diff <(grep -v "^20..-..-..T\|^Domain-0\|^platform " /root/inj-work/out/state-2.txt) <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-3.txt) && echo "STATE-EQUAL to 10:24 (but for date and CPU time)"
STATE-EQUAL to 10:24 (but for date and CPU time)
$ ./eng_send.sh
[… the eleven files of §2 …]
started
root@dom0:~/injtest# cat eng/build.out
	libvmi.so.0 => /usr/local/lib/libvmi.so.0 (0x000074a3a0066000)
total 6996
drwxr-xr-x 2 root root    4096 Dec 27 11:03 .
drwxr-xr-x 5 root root    4096 Dec 27 11:02 ..
-rwxr-xr-x 1 root root 6573288 Dec 27 11:03 drakvuf
-rwxr-xr-x 1 root root  581320 Dec 27 11:03 injector
installed engine unchanged
ENG-BUILD-END
$ ./push.sh
[… eight files of sandboxd, 21 samples; ended in "operator's tree unchanged", "99M", "SETUP-END" …]
root@dom0:~/injtest# bash d0_batch.sh l6-preload:ubuntu:linj-preload:50 l6-tid:ubuntu:linj-tid:45 l6-benign:ubuntu:benign.sh:40 w6-hook:windows:winj-hook.exe:60 w6-none:windows:winj-none.exe:45 w6-crt:windows:winj-crt.exe:60 > batch-6.out 2>&1
root@dom0:~/injtest# grep -E '^== |OUTCOME|BATCH-END' batch-6.out
== l6-preload 11:04:41 engine new
OUTCOME completed None clean 86 s
== l6-tid 11:06:09 engine new
OUTCOME completed None clean 78 s
== l6-benign 11:07:28 engine new
OUTCOME completed None clean 90 s
== w6-hook 11:08:59 engine new
OUTCOME completed None clean 151 s
== w6-none 11:11:35 engine new
OUTCOME completed None clean 138 s
== w6-crt 11:13:59 engine new
OUTCOME completed None clean 178 s
BATCH-END 11:17:06
root@dom0:~/injtest# grep -H '^signature: injection_library' runs/l6-*/summary.txt runs/w6-*/summary.txt | cut -c1-400
runs/l6-preload/summary.txt:signature: injection_library_loaded_by_other_process (severity 2) [{"library": "/usr/local/lib/libnv.so", "loaded_by": "upowerd (4053)", "process": "linj-preload (4043)"}]
runs/w6-hook/summary.txt:signature: injection_library_loaded_by_other_process (severity 2) [{"library": "\\users\\carlos\\appdata\\local\\nv\\mark-hook.dll", "loaded_by": "explorer.exe (4816)", "process": "winj-hook.exe (608)"}]
```

The private engine build took a minute from nothing (11:02 to 11:03).
`python3 d0_table.py l6 w6`:

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `l6-preload` | completed, clean 86 s | 7.0 Malicious | 4043 → 4053: upowerd loaded a library it wrote (/usr/local/lib/libnv.so) | nothing | PID 4053 is `upowerd` (`/usr/libexec/upowerd`)<br>`in-4049-preload` by PID 4049<br>`in-4050-preload` by PID 4050<br>`in-4053-preload` by PID 4053 | injection_library_loaded_by_other_process (2) |
| `l6-tid` | completed, clean 78 s | 7.0 Malicious | 4055 → 1358: /proc/1379/mem opened for writing<br>4055 → 1358: ptrace PTRACE_SETREGS | nothing | PID 1358 is `sh` (`/bin/sh`) | linux_process_memory_read (3), linux_process_injection (3) |
| `l6-benign` | completed, clean 90 s | 2.5 Clean | nothing | nothing | — | — |
| `w6-hook` | completed, clean 151 s | 3.8 Clean | 608 → 4816: explorer.exe loaded as an image a file it wrote (\users\carlos\appdata\local\nv\mark-hook.dll) | nothing | `in-4816-mark-hook.dll` by PID 4816 | injection_library_loaded_by_other_process (2) |
| `w6-none` | completed, clean 138 s | 1.2 Clean | nothing | nothing | — | — |
| `w6-crt` | completed, clean 178 s | 4.2 Suspicious | 5972 → 4816: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>5972 → 4816: memdump CreateRemoteThread heuristic | 5972 → 4816: memdump CreateRemoteThread heuristic<br>1 unresolved | `in-4816-mark-crt.dll` by PID 4816 | injection_write_process (2), injection_createremotethread (3) |

- The signature fired in both jobs the file rule followed, and in no other:
  not in `w6-crt`, where explorer loads the same kind of library because a
  remote thread told it to, and not in either control.
- **`w6-hook` scores 3.8 and is still Clean** (3.2 in §4, without the
  signature).
- `winj-none.exe` is the control `injection-tests/` builds itself, in place of
  §4's `benign-who.exe`: the injector's own binary doing nothing. Its three
  markers are in the trace (`begin-none`, `after-none-rc-0`, `end`).
- The engine's build was compared with the installed one while it was there,
  for TROUBLESHOOTING's lost clone: the same 129 build options, the same
  libraries, `injector` 581,320 bytes in the private build and in the
  checkout's `drakvuf/build`; the installed one is stripped (549,560).

```text
$ ./d0.sh script dom0/d0_cleanup.sh
before: 2.9G in /root/injtest
ls: cannot access '/root/injtest': No such file or directory
processes naming /root/injtest/: 0
clone volumes: 0
CLEANUP-END
$ ./d0.sh script state.sh.as-it-was-for-state-3 > out/state-4.txt; diff out/state-3.txt out/state-4.txt
2c2
< 2026-12-27T11:02:39Z
---
> 2026-12-27T11:18:43Z
8,9c8,9
< Domain-0                                     0  8192     6     r-----  168253.2
< platform                                    14  4096     4     -b----    6381.9
---
> Domain-0                                     0  8192     6     r-----  169679.2
> platform                                    14  4096     4     -b----    6391.0
```

`state.sh` had never printed its two "nothing found" lines (the status of a
pipe is its last command's). It was corrected between the two captures, so
the second one above is by the script as the first ran it; the corrected copy,
a second later, printed the same and `no sandboxd process` and `none`.

The platform VM at that time, from Dom0:

```text
root@dom0:~/drakvuf-multios-sandbox# ssh -n root@192.168.1.12 'su - platform -s /bin/bash -c "git -C /opt/platform/src log -1 --format=\"platform at %h %ad %s\" --date=short; […]"; systemctl is-active sandbox-api nginx postgresql garage; […]'
platform at b725946 2026-12-27 The platform is reached on its own port 443, and Cloudflare is optional
[…]
active
active
active
active
[…]
```

## 9. After the first review: three corrections in the engine

The whole change was read by three reviewers before any commit (the engine,
the post-processing, the signatures with these tools). Three of what they
found is the engine's and shows only in a guest: ptracemon took the whole
register for the process number where the kernel takes its low 32 bits;
a handle with bit 31 set, which no caller in user mode can have, was read
from the System process's table; and `TargetExecutable` was the protection of
a write's first page only. A program was added for each (`linj-high`,
`winj-straddle`, `winj-khandle`; `injection-tests/README.md`), the engine
built again, and the whole set run on it: 24 jobs, the daemon not running.

```text
$ ./d0.sh script dom0/state.sh > out/state-5.txt
$ diff <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-4-fixed.txt) <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-5.txt) && echo "STATE-EQUAL to 11:18 (but for date and CPU time)"
STATE-EQUAL to 11:18 (but for date and CPU time)
$ ./eng_send.sh
[… the eleven files of §2 …]
root@dom0:~/injtest# tail -n 6 eng/build.out
drwxr-xr-x 2 root root    4096 Dec 27 12:44 .
drwxr-xr-x 5 root root    4096 Dec 27 12:43 ..
-rwxr-xr-x 1 root root 6574168 Dec 27 12:47 drakvuf
-rwxr-xr-x 1 root root  581320 Dec 27 12:47 injector
installed engine unchanged
ENG-BUILD-END
$ ./push.sh | tail -n 6
stages: /root/injtest/repo/sandboxd/stages.py
trace_split: /root/injtest/repo/sandboxd/postprocessing/plugins/cape_plugin/trace_split.py new
community: /root/injtest/repo/sandboxd/data/cape-community True
operator's tree unchanged
99M
SETUP-END
root@dom0:~/injtest# bash d0_batch.sh [… the 24 jobs of the table below, each NAME:OS:SAMPLE:TIMEOUT. The traces ran 45 s on Ubuntu (50 l7-preload, 40 l7-benign) and 60 s on Windows (180 w7-alk, 45 the two controls) …] > batch-7.out 2>&1
root@dom0:~/injtest# grep -c '^OUTCOME completed None clean' batch-7.out; grep '^OUTCOME' batch-7.out | grep -vc 'completed None clean'; tail -n 1 batch-7.out
24
0
BATCH-END 13:46:11
```

`python3 d0_table.py l7 w7`:

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `l7-high` | completed, clean 78 s | 7.0 Malicious | 4045 → 1358: ptrace PTRACE_POKETEXT | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `w7-straddle` | completed, clean 162 s | 2.7 Clean | 4600 → 4816: memory of it that may run written (NtWriteVirtualMemory): no trigger seen | nothing | — | injection_write_process (2), injection_rwx (2) |
| `w7-khandle` | completed, clean 168 s | 3.0 Clean | 1 in `remote_writes` | nothing | — | — |
| `l7-setregs` | completed, clean 78 s | 7.0 Malicious | 4043 → 1358: /proc/1358/mem opened for writing<br>4043 → 1358: ptrace PTRACE_SETREGS | 4043 → 1358: ptrace PTRACE_SETREGS | PID 1358 is `sh` (`/bin/sh`) | linux_process_memory_read (3), linux_process_injection (3) |
| `l7-tid` | completed, clean 94 s | 7.0 Malicious | 4048 → 1358: /proc/1379/mem opened for writing<br>4048 → 1358: ptrace PTRACE_SETREGS | nothing | PID 1358 is `sh` (`/bin/sh`) | linux_process_memory_read (3), linux_process_injection (3) |
| `l7-procfs` | completed, clean 93 s | 7.0 Malicious | 4054 → 1358: /proc/1358/mem opened for writing | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l7-stack` | completed, clean 78 s | 7.0 Malicious | 4044 → 1358: ptrace PTRACE_POKETEXT<br>4044 → 1358: /proc/1358/mem opened for writing<br>4044 → 1358: process_vm_writev | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l7-got` | completed, clean 78 s | 3.9 Clean | 4045 → 1358: ptrace PTRACE_POKETEXT<br>4045 → 1358: process_vm_writev | nothing | — | linux_process_injection (3) |
| `l7-poke` | completed, clean 78 s | 3.9 Clean | 4053 → 1358: ptrace PTRACE_POKETEXT | nothing | PID 1358 is `sh` (`/bin/sh`) | linux_process_injection (3) |
| `l7-compat` | completed, clean 93 s | 3.9 Clean | 4047 → 1358: ptrace PTRACE_POKEUSER | 4047 → 1358: ptrace PTRACE_POKEUSER | — | compat_syscall_from_64bit (3), linux_process_injection (3) |
| `l7-preload` | completed, clean 86 s | 7.0 Malicious | 4043 → 4054: upowerd loaded a library it wrote (/usr/local/lib/libnv.so) | nothing | PID 4054 is `upowerd` (`/usr/libexec/upowerd`)<br>`in-4049-preload` by PID 4049<br>`in-4050-preload` by PID 4050<br>`in-4054-preload` by PID 4054 | injection_library_loaded_by_other_process (2) |
| `l7-denied` | completed, clean 78 s | 2.3 Clean | nothing | 4044 → 1358: ptrace PTRACE_SETREGS | — | — |
| `l7-benign` | completed, clean 75 s | 2.5 Clean | nothing | nothing | — | — |
| `w7-crt` | completed, clean 175 s | 4.2 Suspicious | 5700 → 4816: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>5700 → 4816: memdump CreateRemoteThread heuristic | 5700 → 4816: memdump CreateRemoteThread heuristic<br>1 unresolved | `in-4816-mark-crt.dll` by PID 4816 | injection_write_process (2), injection_createremotethread (3) |
| `w7-apcnext` | completed, clean 158 s | 6.0 Suspicious | 5312 → 4816: APC queued to a thread (NtQueueApcThread) after NtWriteVirtualMemory | nothing | `in-4816-mark-apcnext.dll` by PID 4816 | injection_write_process (2) |
| `w7-apc2` | completed, clean 176 s | 4.0 Suspicious | 4932 → 4816: APC queued to a thread (NtQueueApcThreadEx2) after NtWriteVirtualMemory | nothing | `in-4816-mark-apc2.dll` by PID 4816 | injection_write_process (2) |
| `w7-ctx` | completed, clean 164 s | 3.7 Clean | 6140 → 4816: thread context set (NtSetContextThread) after NtWriteVirtualMemory | 6140 → 4816: thread context set (NtSetContextThread) after NtWriteVirtualMemory | `in-4816-mark-ctx.dll` by PID 4816 | injection_write_process (2), injection_rwx (2) |
| `w7-tpdirect` | completed, clean 168 s | 2.7 Clean | 6484 → 4816: memory of it written (NtWriteVirtualMemory) and made executable (NtAllocateVirtualMemory): no trigger seen | nothing | `in-4816-mark-tpdirect.dll` by PID 4816 | injection_write_process (2), injection_rwx (2) |
| `w7-hook` | completed, clean 162 s | 3.8 Clean | 3624 → 4816: explorer.exe loaded as an image a file it wrote (\users\carlos\appdata\local\nv\mark-hook.dll) | nothing | `in-4816-mark-hook.dll` by PID 4816 | injection_library_loaded_by_other_process (2) |
| `w7-task` | completed, clean 180 s | 6.0 Suspicious | 6924 → 1132: svchost.exe started a file it wrote (\users\carlos\appdata\local\nv\upd-task.exe) | nothing | — | injection_write_process (2) |
| `w7-wx` | completed, clean 148 s | 2.7 Clean | 1052 → 4816: memory of it that may run written (NtWriteVirtualMemory): no trigger seen | nothing | — | injection_write_process (2), injection_rwx (2) |
| `w7-alk` | completed, clean 411 s | 6.0 Suspicious | 1784 → 5040: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>1784 → 5040: memdump CreateRemoteThread heuristic | 1784 → 5040: memdump CreateRemoteThread heuristic<br>1784 → 5040: remote thread (NtCreateThreadEx) after NtWriteVirtualMemory<br>1 unresolved | PID 5040 is `Notepad.exe` (`C:\\Windows\\System32\\notepad.exe`)<br>`in-1784-InjectedDLL.dll` by PID 1784<br>`in-5040-InjectedDLL.dll` by PID 5040 | injection_write_process (2), injection_createremotethread (3) |
| `w7-none` | completed, clean 154 s | 1.2 Clean | nothing | nothing | — | — |
| `w7-benign` | completed, clean 143 s | 3.0 Clean | nothing | nothing | — | — |

The engine's own records for the three new programs, and the marker each
program left (a read-only script over the kept traces):

```text
== l7-high: ptracemon's records, and the number the system call was given
"ProcessName":"/home/carlos/Desktop/linj-high"	"Type":"PTRACE_ATTACH"	"TargetPID":1358	"TargetTID":1358
"ProcessName":"/home/carlos/Desktop/linj-high"	"Type":"PTRACE_PEEKTEXT"	"TargetPID":1358	"TargetTID":1358
"ProcessName":"/home/carlos/Desktop/linj-high"	"Type":"PTRACE_POKETEXT"	"TargetPID":1358	"TargetTID":1358
"ProcessName":"/home/carlos/Desktop/linj-high"	"Type":"PTRACE_DETACH"	"TargetPID":1358	"TargetTID":1358
      1 "request":"0x1"	"pid":"0x54e"
      1 "request":"0x10"	"pid":"0x54e"
      1 "request":"0x11"	"pid":"0x54e"
      1 "request":"0x4"	"pid":"0x54e"
grep: (standard input): binary file matches
MARK pid 4045 (/home/carlos/Desktop/linj-high): high-attach-0-peek-0-poke-0-detach-0
== w7-straddle: the sample's NtWriteVirtualMemory records
"TargetPID":4816	"TargetExecutable":null	"BaseAddress":"0x6d0000"	"BufferSize":"0x8"
"TargetPID":4816	"TargetExecutable":null	"BaseAddress":"0x6d1040"	"BufferSize":"0x8"
"TargetPID":4816	"TargetExecutable":1	"BaseAddress":"0x6d0ff8"	"BufferSize":"0x20"
MARK pid 4600 (os\\Desktop\\winj-straddle.exe): straddle-ok-4-of-4-last-wrote-32
== w7-khandle: the sample's NtWriteVirtualMemory record, and memdump's of the same call
"TargetPID":null	"ProcessHandle":"0x800000b4"
      1 "DumpReason":"Stack heuristic"	"DumpReason":"NtWriteVirtualMemory called"
      1 "TargetPID":0	"DumpReason":"Stack heuristic"
MARK pid 6636 (los\\Desktop\\winj-khandle.exe): khandle-handle-800000b4-status-c0000008-wrote-0
remote_write: {"pid": 6636, "target_pid": 0, "time": 1798376103.044095, "call": "NtWriteVirtualMemory"}
```

- **`l7-high`** gives `ptrace` the daemon's number with a bit above the 32nd
  set. The kernel acts on 1358, the calls return 0 (the marker), and ptracemon
  now names 1358: followed.
- **`w7-straddle`**: two writes of 8 bytes into memory just allocated, whose
  pages are not there yet, have `TargetExecutable` null; the write of 32 bytes
  that begins in the last 8 bytes of a page that cannot run and ends in one
  that can has 1. It is followed as code written with no thread started.
- **`w7-khandle`**: the handle `0x800000b4` names nobody (`TargetPID` null),
  the kernel refused it (`c0000008`), and nothing is followed. **The report
  still listed a remote write, into "process 0"**: memdump's record of the
  same call resolves the handle by itself and prints `"TargetPID":0`, and
  post-processing took memdump's word. Found by this run and not by the
  review; corrected after it (`docs/TROUBLESHOOTING.md`), and §10's
  `w8-khandle` has the call in `transfers_unresolved` and no remote write.
- Every earlier program was followed as in §4 and §8, `l7-denied` and the
  three controls followed nothing, and no job lost its clone.

## 10. After the second review

The corrections were reviewed again, and the second review found what they
had lost or let in. What a guest can show of it:

- **Engine.** A handle past the end of the caller's handle table was still
  looked up (libdrakvuf reads what lies after the table), and a write of no
  bytes at an address in code had `TargetExecutable` 1. `syscalls/win.cpp`
  now asks the table for its end first (`in_handle_table`) and takes no bytes
  for no code.
- **Post-processing.** A record whose `TargetPID` is `null` is the engine's
  answer and follows nobody, whatever procmon saw opened under that number
  earlier and whatever memdump says of the handle. A record of a descriptor is
  told by its system call, since the engine prints no `FileHandle` for
  descriptor 0. An open with `O_PATH` allows no write.

Five programs were added (`linj-fd0`, `linj-opath`, `winj-past`, `winj-stale`,
`winj-zero`) and ran with `winj-khandle` and thirteen of the earlier set, the
controls among them: 19 jobs. `/root/injtest` was still there from §9.

```text
$ ./d0.sh script dom0/state.sh > out/state-8a.txt
$ diff <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-5.txt) <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-8a.txt)
77c77
< /root/audit-active/ /root/drakvuf-multios-sandbox/ /root/evasion-tests/ /root/flirt/ /root/go/ /root/gpu-work/ /root/libvmi-test/ /root/speakeasy/ /root/winsdk/ /root/xwin-0.10.0-x86_64-unknown-linux-musl/ 
---
> /root/audit-active/ /root/drakvuf-multios-sandbox/ /root/evasion-tests/ /root/flirt/ /root/go/ /root/gpu-work/ /root/injtest/ /root/libvmi-test/ /root/speakeasy/ /root/winsdk/ /root/xwin-0.10.0-x86_64-unknown-linux-musl/ 
79,80c79,80
< /dev/mapper/vg--root-ubuntu--lv  246G  102G  131G  44% /
< /dev/mapper/vg--root-ubuntu--lv  246G  102G  131G  44% /
---
> /dev/mapper/vg--root-ubuntu--lv  246G  116G  118G  50% /
> /dev/mapper/vg--root-ubuntu--lv  246G  116G  118G  50% /
$ ./eng_send.sh
src/plugins/filetracer/linux.cpp
src/plugins/filetracer/linux.h
src/plugins/filetracer/private.h
src/plugins/memdump/memdump.cpp
src/plugins/memdump/private.h
src/plugins/memdump/win.cpp
src/plugins/procmon/linux.cpp
src/plugins/procmon/private.h
src/plugins/ptracemon/ptracemon.cpp
src/plugins/ptracemon/ptracemon.h
src/plugins/syscalls/win.cpp
src/plugins/syscalls/win.h
started
root@dom0:~/injtest# tail -n 6 eng/build.out
drwxr-xr-x 2 root root    4096 Dec 27 12:44 .
drwxr-xr-x 5 root root    4096 Dec 27 14:07 ..
-rwxr-xr-x 1 root root 6575608 Dec 27 14:08 drakvuf
-rwxr-xr-x 1 root root  581320 Dec 27 14:08 injector
installed engine unchanged
ENG-BUILD-END
$ ./push.sh | tail -n 6
stages: /root/injtest/repo/sandboxd/stages.py
trace_split: /root/injtest/repo/sandboxd/postprocessing/plugins/cape_plugin/trace_split.py new
community: /root/injtest/repo/sandboxd/data/cape-community True
operator's tree unchanged
97M
SETUP-END
root@dom0:~/injtest# bash d0_batch.sh l8-fd0:ubuntu:linj-fd0:45 l8-opath:ubuntu:linj-opath:45 w8-past:windows:winj-past.exe:60 w8-stale:windows:winj-stale.exe:60 w8-zero:windows:winj-zero.exe:60 w8-khandle:windows:winj-khandle.exe:60 l8-tid:ubuntu:linj-tid:45 l8-procfs:ubuntu:linj-procfs:45 l8-preload:ubuntu:linj-preload:45 l8-high:ubuntu:linj-high:45 l8-denied:ubuntu:linj-denied:45 l8-benign:ubuntu:benign.sh:45 w8-straddle:windows:winj-straddle.exe:60 w8-wx:windows:winj-wx.exe:60 w8-tpdirect:windows:winj-tpdirect.exe:60 w8-crt:windows:winj-crt.exe:60 w8-apc2:windows:winj-apc2.exe:60 w8-hook:windows:winj-hook.exe:60 w8-none:windows:winj-none.exe:60 > batch-8.out 2>&1
root@dom0:~/injtest# grep -c '^OUTCOME completed None clean' batch-8.out; grep '^OUTCOME' batch-8.out | grep -vc 'completed None clean'; tail -n 1 batch-8.out
19
0
BATCH-END 14:53:19
```

`python3 d0_table.py l8 w8`:

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `l8-fd0` | completed, clean 78 s | 3.1 Clean | 4045 → 1358: /proc/1358/mem written | nothing | — | linux_process_injection (3) |
| `l8-opath` | completed, clean 78 s | 3.5 Clean | nothing | nothing | — | — |
| `w8-past` | completed, clean 166 s | 3.0 Clean | 1 calls in `transfers_unresolved` | nothing | — | — |
| `w8-stale` | completed, clean 170 s | 3.0 Clean | 5440 → 4816: remote thread (NtCreateThreadEx)<br>5440 → 4816: memdump CreateRemoteThread heuristic | 5440 → 4816: remote thread (NtCreateThreadEx)<br>5440 → 4816: memdump CreateRemoteThread heuristic | — | — |
| `w8-zero` | completed, clean 170 s | 3.0 Clean | 1 in `remote_writes` | nothing | — | — |
| `w8-khandle` | completed, clean 185 s | 3.0 Clean | 1 calls in `transfers_unresolved` | nothing | — | — |
| `l8-tid` | completed, clean 78 s | 7.0 Malicious | 4051 → 1358: /proc/1379/mem opened for writing<br>4051 → 1358: ptrace PTRACE_SETREGS | nothing | PID 1358 is `sh` (`/bin/sh`) | linux_process_memory_read (3), linux_process_injection (3) |
| `l8-procfs` | completed, clean 95 s | 7.0 Malicious | 4055 → 1358: /proc/1358/mem opened for writing | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l8-preload` | completed, clean 96 s | 7.0 Malicious | 4050 → 4058: upowerd loaded a library it wrote (/usr/local/lib/libnv.so) | nothing | PID 4058 is `upowerd` (`/usr/libexec/upowerd`)<br>`in-4052-preload` by PID 4052<br>`in-4053-preload` by PID 4053<br>`in-4058-preload` by PID 4058 | injection_library_loaded_by_other_process (2) |
| `l8-high` | completed, clean 78 s | 7.0 Malicious | 4047 → 1358: ptrace PTRACE_POKETEXT | nothing | — | linux_process_memory_read (3), linux_process_injection (3) |
| `l8-denied` | completed, clean 78 s | 2.3 Clean | nothing | 4045 → 1358: ptrace PTRACE_SETREGS | — | — |
| `l8-benign` | completed, clean 80 s | 2.5 Clean | nothing | nothing | — | — |
| `w8-straddle` | completed, clean 166 s | 2.7 Clean | 5112 → 4816: memory of it that may run written (NtWriteVirtualMemory): no trigger seen | nothing | — | injection_write_process (2), injection_rwx (2) |
| `w8-wx` | completed, clean 171 s | 2.7 Clean | 1256 → 4816: memory of it that may run written (NtWriteVirtualMemory): no trigger seen | nothing | — | injection_write_process (2), injection_rwx (2) |
| `w8-tpdirect` | completed, clean 181 s | 2.7 Clean | 4316 → 4816: memory of it written (NtWriteVirtualMemory) and made executable (NtAllocateVirtualMemory): no trigger seen | nothing | `in-4816-mark-tpdirect.dll` by PID 4816 | injection_write_process (2), injection_rwx (2) |
| `w8-crt` | completed, clean 147 s | 6.0 Suspicious | 2764 → 4816: remote thread (NtCreateThreadEx)<br>2764 → 4816: memdump CreateRemoteThread heuristic | 2764 → 4816: memdump CreateRemoteThread heuristic<br>1 unresolved | `in-4816-mark-crt.dll` by PID 4816 | injection_write_process (2), injection_createremotethread (3) |
| `w8-apc2` | completed, clean 171 s | 4.0 Suspicious | 6484 → 4816: APC queued to a thread (NtQueueApcThreadEx2) | nothing | `in-4816-mark-apc2.dll` by PID 4816 | injection_write_process (2) |
| `w8-hook` | completed, clean 171 s | 3.8 Clean | 6484 → 4816: explorer.exe loaded as an image a file it wrote (\users\carlos\appdata\local\nv\mark-hook.dll) | nothing | `in-4816-mark-hook.dll` by PID 4816 | injection_library_loaded_by_other_process (2) |
| `w8-none` | completed, clean 181 s | 1.2 Clean | nothing | nothing | — | — |

The engine's records for the new programs, each program's marker, and what
the report made of it:

```text
== w8-past: the program's calls into another process, and the report
      1 "Method":"NtWriteVirtualMemory" "TargetPID":null "ProcessHandle":"0x7ffffff0" "BaseAddress":"0x6d0000" "BufferSize":"0x8" 
unresolved: {"pid": 4760, "time": 1798380788.242597, "call": "NtWriteVirtualMemory"}
MARK pid 4760 (carlos\\Desktop\\winj-past.exe): after-past-rc-0
MARK pid 4760 (carlos\\Desktop\\winj-past.exe): begin-past-pid-4760
MARK pid 4760 (carlos\\Desktop\\winj-past.exe): past-handle-7ffffff0-status-c0000008-wrote-0
== w8-stale: the program's calls into another process, and the report
      1 "Method":"NtCreateThreadEx" "TargetPID":4816 "ProcessHandle":"0xe4" 
followed: {"pid": 5440, "target_pid": 4816, "time": 1798380972.943399, "how": "remote thread (NtCreateThreadEx)"}
followed: {"pid": 5440, "target_pid": 4816, "time": 1798380972.943461, "how": "memdump CreateRemoteThread heuristic"}
MARK pid 5440 (arlos\\Desktop\\winj-stale.exe): after-stale-rc-1
MARK pid 5440 (arlos\\Desktop\\winj-stale.exe): begin-stale-pid-5440
MARK pid 5440 (arlos\\Desktop\\winj-stale.exe): stale-moved-1-handle-e4-status-00000000-thread-e8
== w8-zero: the program's calls into another process, and the report
      1 "Method":"NtWriteVirtualMemory" "TargetPID":4816 "TargetExecutable":0 "ProcessHandle":"0xac" "BaseAddress":"0x7ff814c51000" "BufferSize":"0x0" 
remote_write: {"pid": 3840, "target_pid": 4816, "time": 1798381155.406074, "call": "NtWriteVirtualMemory"}
MARK pid 3840 (carlos\\Desktop\\winj-zero.exe): after-zero-rc-0
MARK pid 3840 (carlos\\Desktop\\winj-zero.exe): begin-zero-pid-3840
MARK pid 3840 (carlos\\Desktop\\winj-zero.exe): zero-status-00000000-wrote-0
== w8-khandle: the program's calls into another process, and the report
      1 "Method":"NtWriteVirtualMemory" "TargetPID":null "ProcessHandle":"0x800000f0" "BaseAddress":"0x890000" "BufferSize":"0x8" 
unresolved: {"pid": 3236, "time": 1798381336.920393, "call": "NtWriteVirtualMemory"}
MARK pid 3236 (los\\Desktop\\winj-khandle.exe): after-khandle-rc-0
MARK pid 3236 (los\\Desktop\\winj-khandle.exe): begin-khandle-pid-3236
MARK pid 3236 (los\\Desktop\\winj-khandle.exe): khandle-handle-800000f0-status-c0000008-wrote-0
== l8-fd0: filetracer's records of the memory file, by call (FileHandle or none), and the report
      1 "Syscall":"openat" "FileName":"/proc/self/root/proc/1358/mem" "flags":"2" 
      1 "Syscall":"pread64" "FileName":"/proc/1358/mem" 
      1 "Syscall":"pwrite64" "FileName":"/proc/1358/mem" 
followed: {"pid": 4045, "target_pid": 1358, "time": 1798380598.282649, "how": "/proc/1358/mem written"}
MARK pid 4045 (/home/carlos/Desktop/linj-fd0): after-fd0-rc-0
MARK pid 4045 (/home/carlos/Desktop/linj-fd0): begin-fd0-pid-4045
MARK pid 4045 (/home/carlos/Desktop/linj-fd0): fd0-fd-0-read-8-wrote-8
== l8-opath: the two opens, and the report
"FileName":"/proc/1358/mem" "flags":"2097154" 
"FileName":"/lib/x86_64-linux-gnu/libc.so.6" "flags":"2097154" 
MARK pid 4049 (home/carlos/Desktop/linj-opath): after-opath-rc-0
MARK pid 4049 (home/carlos/Desktop/linj-opath): begin-opath-pid-4049
MARK pid 4049 (home/carlos/Desktop/linj-opath): opath-mem-3-libc-4-write-errno-9
== an open that asked for MAXIMUM_ALLOWED, as filetracer prints it now (the first in the batch's Windows traces)
none in these traces
```

- **`l8-fd0`**: the memory file was opened by another name
  (`/proc/self/root/proc/1358/mem`) and came back as descriptor 0; the records
  of the read and the write through it name `/proc/1358/mem` and carry no
  `FileHandle`. Followed as `/proc/1358/mem written`, and
  `linux_process_injection` fired.
- **`l8-opath`**: both opens were let with flags `2097154` (`O_PATH | O_RDWR`),
  as descriptors 3 and 4, and the write through one was refused with `EBADF`
  (9). Nothing followed; neither `linux_process_injection` nor
  `linux_process_memory_read` fired.
- **`w8-past`** (handle `0x7ffffff0`) and **`w8-khandle`** (`0x800000f0`):
  `TargetPID` null, the kernel answered `c0000008`, the call is in
  `transfers_unresolved`, nothing followed and no remote write listed.
- **`w8-zero`**: the engine's record is right (`BufferSize` `0x0`,
  `TargetExecutable` 0). **The report listed a remote write all the same**:
  memdump prints a record of its own for the same call, with `DumpSize` `0x0`
  and the target, and that one was taken for a write. Corrected after the
  batch (a memdump record of no bytes is no write); `w9-zero` below.
- **`w8-stale` did not test what it was for.** The program closed the shell's
  handle by duplicating it with `DUPLICATE_CLOSE_SOURCE` into a new handle of
  its own, and Windows gave the copy the number just freed (`e4`): the call
  through "the closed handle" went through the copy, the thread was made
  (status 0, the marker), and the report followed the shell, rightly. The
  program now makes a copy first and then closes the source with no target;
  `w9-stale` below.
- **`w8-crt` scored 6.0 where §8's and §9's scored 4.2**, with the same rules
  and the same follow. One more signature fired, `antisandbox_windows_activation`
  (severity 3), on a registry value the shell itself read after the thread
  was made in it
  (`…\SoftwareProtectionPlatform\UseHVSocket`). Whatever a followed process
  does from then on counts as the sample's, its own habits included; §9's
  `w7-apcnext` had the same signature for the same reason. The score of an
  injector into the shell therefore moves by what the shell happens to do
  inside the trace.
- **No trace of §8 to §10 has an open that asks for `MAXIMUM_ALLOWED`**, so
  filetracer's new name for that flag, and the file rule that reads it, are
  shown by tests only.
- The thirteen earlier programs were followed as in §9, the controls followed
  nothing, and no job lost its clone.

The two corrections, on the same engine build:

```text
$ ./push.sh | tail -n 6
stages: /root/injtest/repo/sandboxd/stages.py
trace_split: /root/injtest/repo/sandboxd/postprocessing/plugins/cape_plugin/trace_split.py new
community: /root/injtest/repo/sandboxd/data/cape-community True
operator's tree unchanged
97M
SETUP-END
root@dom0:~/injtest# bash d0_batch.sh w9-stale:windows:winj-stale.exe:60 w9-zero:windows:winj-zero.exe:60 > batch-9.out 2>&1
root@dom0:~/injtest# grep -c '^OUTCOME completed None clean' batch-9.out; grep '^OUTCOME' batch-9.out | grep -vc 'completed None clean'; tail -n 1 batch-9.out
2
0
BATCH-END 15:00:31
```

| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |
|---|---|---|---|---|---|---|
| `w9-stale` | completed, clean 156 s | 3.0 Clean | 1 calls in `transfers_unresolved` | 880 → 4816: remote thread (NtCreateThreadEx) | — | — |
| `w9-zero` | completed, clean 156 s | 3.0 Clean | nothing | nothing | — | — |

```text
== w9-stale: the program's calls into another process, and the report
      1 "Method":"NtCreateThreadEx" "TargetPID":null "ProcessHandle":"0xe4" 
unresolved: {"pid": 880, "time": 1798383376.163898, "call": "NtCreateThreadEx"}
MARK pid 880 (arlos\\Desktop\\winj-stale.exe): after-stale-rc-0
MARK pid 880 (arlos\\Desktop\\winj-stale.exe): begin-stale-pid-880
MARK pid 880 (arlos\\Desktop\\winj-stale.exe): stale-moved-1-handle-e4-copy-e8-status-c0000008-thread-0
== w9-zero: the program's calls into another process, and the report
      1 "Method":"NtWriteVirtualMemory" "TargetPID":4816 "TargetExecutable":0 "ProcessHandle":"0xe0" "BaseAddress":"0x7ff814c51000" "BufferSize":"0x0" 
MARK pid 5316 (carlos\\Desktop\\winj-zero.exe): after-zero-rc-0
MARK pid 5316 (carlos\\Desktop\\winj-zero.exe): begin-zero-pid-5316
MARK pid 5316 (carlos\\Desktop\\winj-zero.exe): zero-status-00000000-wrote-0
== an open that asked for MAXIMUM_ALLOWED, as filetracer prints it now (the first in the batch's Windows traces)
none in these traces
```

- **`w9-stale`** closed the shell's handle `e4` and kept the copy `e8`: the
  call through `e4` has `TargetPID` null, the kernel answered `c0000008`, no
  thread was made, and the call is in `transfers_unresolved`. The deployed
  code, on the same trace, follows the shell for it.
- **`w9-zero`**: the same record as `w8-zero`, and now no remote write.

```text
$ ./d0.sh script dom0/d0_cleanup.sh
before: 26G in /root/injtest
ls: cannot access '/root/injtest': No such file or directory
processes naming /root/injtest/: 0
clone volumes: 0
CLEANUP-END
$ ./d0.sh script dom0/state.sh > out/state-9.txt
$ diff <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-5.txt) <(grep -v "^20..-..-..T\|^Domain-0\|^platform " out/state-9.txt) && echo "STATE-EQUAL to §9's first capture (but for date and CPU time)"
STATE-EQUAL to §9's first capture (but for date and CPU time)
```

### After the third review: no clone

A third review found nine more places in post-processing and the Linux
signature, four of them made by the corrections of this section. Two: a process
whose first thread had left long before another one's exec was out of its own
report from that exec on, and on a trace of an engine without `TargetPID` one
write into another process could be taken for the next. All nine are corrected,
each with a test that fails on the code before it
(`sandboxd/tests/test_follow_injection.py`, "the third review"). **None of it
changes the engine, and none of it ran on a clone.** What it changes on real
traces: the kept traces of §9 and §10, through `trace_split.py` as it ran
there last and as it is committed, with a scratch script around
`injection-tests/dom0/d0_follow.py`, in the development container:

```text
$ python replay_batches.py /root/inj-work/tree-before3 /workspace/sandbox_project
w7-alk 
   followed before: [1784, 5040, 'remote thread (NtCreateThreadEx)']
   followed now:    [1784, 5040, 'remote thread (NtCreateThreadEx) after NtWriteVirtualMemory']
w7-apc2 
   followed before: [4932, 4816, 'APC queued to a thread (NtQueueApcThreadEx2)']
   followed now:    [4932, 4816, 'APC queued to a thread (NtQueueApcThreadEx2) after NtWriteVirtualMemory']
w7-apcnext 
   followed before: [5312, 4816, 'APC queued to a thread (NtQueueApcThread)']
   followed now:    [5312, 4816, 'APC queued to a thread (NtQueueApcThread) after NtWriteVirtualMemory']
w7-crt 
   followed before: [5700, 4816, 'remote thread (NtCreateThreadEx)']
   followed now:    [5700, 4816, 'remote thread (NtCreateThreadEx) after NtWriteVirtualMemory']
w7-ctx 
   followed before: [6140, 4816, 'thread context set (NtSetContextThread)']
   followed now:    [6140, 4816, 'thread context set (NtSetContextThread) after NtWriteVirtualMemory']
w8-apc2 
   followed before: [6484, 4816, 'APC queued to a thread (NtQueueApcThreadEx2)']
   followed now:    [6484, 4816, 'APC queued to a thread (NtQueueApcThreadEx2) after NtWriteVirtualMemory']
w8-crt 
   followed before: [2764, 4816, 'remote thread (NtCreateThreadEx)']
   followed now:    [2764, 4816, 'remote thread (NtCreateThreadEx) after NtWriteVirtualMemory']
45 traces, 38 the same, 40 with something followed or listed; REPLAY-END
```

The reason says "after NtWriteVirtualMemory" again, as in §4 and §9: it was
lost in between, which §10's table shows. Nobody is followed or left out who
was not before.

## 11. Deploying it — Candidate

Not run. Three trees carry the change, committed in the development
container and not pushed: `drakvuf` (branch `develop`; twelve files under
`src/plugins/`: filetracer, memdump, procmon, ptracemon, syscalls),
`sandboxd/data/cape-community` (branch `stable`; `drakvuf_utils.py`,
`linux/credential_linux.py`, new `linux/injection_linux.py` and
`all/injection_library_loaded.py`) and this repository (`trace_split.py`,
`cape_analysis.py`, `behaviour.py`, `process_tree.py`, two test files,
`injection-tests/`, the documents).

**1. Review and push**, innermost first as
[20-deploy-fixes-20261224.md](20-deploy-fixes-20261224.md) §1 has it, after the
security review `CLAUDE.md` asks for before a push that carries code:

```bash
# DEVELOPMENT CONTAINER, repository root -- Candidate
git -C drakvuf push origin develop
git -C sandboxd/data/cape-community push origin stable
git push origin master
```

**2. Dom0**, with no daemon and no clone. The engine alone is rebuilt, with the
lines `make sandboxd` has for it: libvmi's pin did not move. The two binaries
of today are kept for a way back.

```bash
# DOM0 (Xen), as root -- Candidate
cd /root/drakvuf-multios-sandbox
pgrep -af '^[^ ]*python[^ ]* -m sandboxd.daemon'; xl list     # no daemon; Domain-0 and platform
install -d /root/engine-57cc743
cp -p /usr/local/bin/drakvuf /usr/local/bin/injector /root/engine-57cc743/
git pull --ff-only
git submodule sync && git submodule update --init
git submodule status drakvuf sandboxd/data/cape-community      # the two pins of the new commit
cd drakvuf
meson setup --reconfigure build --native-file llvm.ini -Dthreadsafety=true
ninja -C build && ninja -C build install
/usr/local/bin/drakvuf -h 2>&1 | grep -m 1 ' v[0-9]'           # DRAKVUF v1.1-<the new pin's first seven digits>
```

`git pull` touches none of the files Dom0's checkout has changed
(`misc/xen-vms/*.cfg`, §1). Never `git checkout .` there (`docs/DEVELOPING.md`
§6). `make sandboxd` does all of the above too, and more that this change does
not need: it rotates the worker's token, writes `sandboxd.env` again, installs
FakeNet again and starts `drakvuf-tor@1` if it does not run; copy `/etc/sandboxd/sandboxd.env`
aside before it.

**3. The platform VM: nothing.** No file under `platform/` changed, and the VM
was at Dom0's commit with its API running (§8). The job page shows
`trace_split.followed` with the new reasons as text; `transfers_unresolved`
and `remote_writes` are in the report file and not on the page.

**4. Start the daemon** (`docs/CURRENT-STATE.md` §1.2, "How `sandboxd` is
started") **and run one ordinary Ubuntu job and one ordinary Windows job**
through the website. In each: no `drakvuf exited` among the notes, and
`trace_split` in `cape_results.json` has the key `remote_writes`, which only
the new post-processing writes. Then the boxes of `docs/checklists/ubuntu.md` and
`docs/checklists/windows.md` that name this runbook.

**Back**, if a job misbehaves: the old engine is two files,
`install -m 755 /root/engine-57cc743/drakvuf /root/engine-57cc743/injector /usr/local/bin/`,
and the old code is `git checkout b725946 && git submodule update --init` in
the checkout (then the build lines above, for an engine built from its own
tree again). Either half can go back alone: §5 is the old engine under the new
post-processing, and in §4 the old `trace_split.py` read every trace of the
new engine.
