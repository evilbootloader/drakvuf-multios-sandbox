# Artifact / result schema

> **Superseded in part, 2026-08-26 (DRAFT-018).** This document opened by
> saying "no formal schema is implemented anywhere in this repository yet".
> That was true when written and is no longer: `sandbox_platform/manifest.py`
> now specifies the manifest and the capability envelope, and Sections 3 and 4
> below are the specification rather than a list of open questions.
>
> **Section 1 is now history, and says so (2026-09-15).** It was
> source-verified behaviour of the Ubuntu shell scripts as they ran on Dom0;
> those scripts were deleted once `sandboxd` replaced them, and **the MD5
> keying gap below closed with them**. It is kept because runbooks written
> before that date show the `<md5>/` layout, and a reader meeting it needs to
> know what it was and why it changed.
>
> Read Sections 3–4 for what the platform specifies, which is what runs.

## 1. Superseded: the MD5-keyed output layout (Ubuntu, until 2026-09-15)

The per-OS `preconfig-` and `drakvuf-` scripts wrote each analysis into
`$OUTPUTFOLDER/$MD5/` (MD5 of the sample, not SHA-256):

- `$OUTPUTFOLDER/$MD5/preconfig.log` — `injector` output from network setup
  + sample staging.
- `$OUTPUTFOLDER/$MD5/drakvuf.log` — DRAKVUF's own stdout/stderr.
- DRAKVUF's `-D $OUTPUTFOLDER/$MD5` output directory and `-o json` flag
  imply structured DRAKVUF event output lands there too, in JSON.
- `tcpdump.sh` wrote `$OUTPUTFOLDER/$MD5/tcpdump.pcap` (per its own argument
  contract; the trace script killed tcpdump by `ps aux | grep` rather than by
  reading a PID file from this location — the reliability gap noted in
  `docs/checklists/android.md` §2.10, and the reason
  `sandboxd/proc.py::iter_processes` compares argv elements for equality).

> **CLOSED 2026-09-15 — MD5 keying collided, and the fix was deliberately
> declined on 2026-08-21 in favour of waiting for `sandboxd`.** The history
> is kept because the reasoning is the reason the current layout is shaped as
> it is; jump to the closing note below for the outcome.
>
> **KNOWN GAP (DRAFT-041), as it stood.** Because the directory is named
> after the sample's *content* digest, two submissions of identical bytes
> under different filenames write to the same place and overwrite each
> other, and a trace-timeout retry re-enters with the same key and truncates
> the previous attempt's logs. Evidenced on Dom0 2026-08-17 as **F8** in
> `docs/runbooks/07-verify-android-mvp.md`.
>
> A fix existed — `<sha256>/<utime>-<vlan>` per-run directories, on the
> `vlan-lease` branch — and was **not merged**. `<utime>-<vlan>` is a
> synthetic analysis id that exists only because `dirwatch` has no job
> identity; the jobs table in `docs/architecture/platform.md` supplies one,
> and results are keyed `results/<job_id>/`. Merging it would have built the
> filesystem-shaped scheme that design deletes. The gap therefore stays open
> until `sandboxd` lands, and is recorded here so it is not rediscovered as
> a surprise.
>
> **2026-08-24 (#37): the replacement now exists, and the gap is still
> open.** `results/<job_id>/` is implemented and tested in the object store —
> `sandbox_platform/objects.py:result_prefix`, with byte-exact round trips
> through hostile names in `platform/tests/test_objects.py`. So the keying is
> no longer a proposal.
>
> But **nothing analysing samples uses it yet.** `dirwatch` still writes
> `$OUTPUTFOLDER/$MD5/` on Dom0, so both collisions above are live in the
> running system exactly as before. Only `sandboxd` closes this.
>
> **CLOSED 2026-09-15.** `sandboxd` is the only thing that analyses samples on
> Dom0, and it writes per-job: `results/<job_id>/` in the object store, and
> `job.result_dir` on disk during the run (`sandboxd/stages.py`). The scripts
> that wrote `$OUTPUTFOLDER/$MD5/` were deleted the same day, so neither
> collision is reachable. Per-job rather than content-keyed is deliberate and
> not merely convenient: two submissions of identical bytes are two analyses
> with two sets of evidence.
>
> DRAFT-044 claims this issue "closes the MD5-collision gap ... as F8". It
> does not, and that sentence should be read as describing the object-store
> layout rather than the pipeline. Recorded here rather than corrected there,
> per the annotate-never-rewrite rule.

The Android checklist's own "Proposed result layout" (§4.1) uses SHA-256
instead of MD5 and a much richer structure — this is Candidate/proposed,
not yet implemented for either OS. Its keying question was settled on
2026-08-09 in favour of neither: result directories are named by
`analysis_id`, with SHA-256 as an indexed field (Section 3).

## 2. Reference point, not a contract: DRAKVUF Sandbox

CERT-Polska's `drakvuf-sandbox` produces JSON-structured, timestamped event
logs plus downloadable pcap/TLS-key/memdump artifacts, with a "JSON
inspector" UI. No formally published, versioned JSON Schema was found for
it during research (see `upstream-drakvuf.md`) — treat its shape as
inspiration only, not something to build against as a stable contract.

## 3. What was open, and where each question went

Everything this section used to carry as pending is now decided somewhere.
Recorded here with its destination so no two documents can answer the same
question differently.

- **Result keying — decided 2026-08-09 (issue #3), implemented 2026-08-24
  (#37).** SHA-256 is the sample key; MD5 survives only as an identifier for
  cross-referencing external corpora, alongside SHA-1. Result directories are
  named by job id — `objects.py:result_prefix` → `results/<job_id>/` — so
  re-submitting a sample cannot collide with its earlier run. See
  `analysis-pipeline.md`, "Sample identification". Migrating the existing
  MD5-keyed Ubuntu output is DRAFT-011's work, not a free rewrite.
- **`status.json` shape — decided.** Field list, state machine, status
  taxonomy and the UI projection live in `analysis-pipeline.md`; this
  document does not restate them. `docs/checklists/android.md` §4.1/§7.3
  carry annotations recording what the shared model took from their
  proposals and what it changed.
- **The atomic-publication boundary — closed by #36, not solved here.**
  `POST /api/v1/worker/jobs/<id>/complete` sets the state and the manifest in
  a single committed `UPDATE`, reachable only from `cleaning`. A reader sees
  nothing until that row lands, so there is no directory for anyone to catch
  mid-write and no temp-then-rename dance to get right. The `KNOWN GAP` this
  document used to carry for it is struck.
- **Which `type_identifiers` are computed — moved to DRAFT-048.** `imphash`
  and `telfhash` need a parsing library (`pefile`/LIEF, `telfhash`), and
  DRAFT-048 now owns PE/ELF/APK parsing end to end. It makes that dependency
  decision; this document defines the fields as nullable and does not
  duplicate the choice.
- **Folding in `capa` — moved to DRAFT-019**, which specifies the run, the
  `2>&1` fix that currently merges stderr into the JSONL stream, and the
  PID-0 exclusion. Its output is a capability document under Section 4.2.

## 4. The specification (DRAFT-018)

Implemented in `platform/sandbox_platform/manifest.py`; the models there are
the contract, and this section is its rationale. There is deliberately no
separate JSON Schema file — a second place to state the same rules is a second
place to be wrong.

### 4.1 Layout

Amended 2026-09-19, when the postprocessing phase (`sandboxd/postprocessing/`,
ported from drakvuf-sandbox) started running between the trace and the
upload. The names are defined once, in `sandboxd/postprocessing/paths.py`,
and `argv_trace`, `stages.py` and the plugins all import them.

Since 2026-11-03 the phase runs in a **child process with a memory limit**
(`sandboxd/postprocessing/child.py`, `RLIMIT_DATA` from
`SANDBOXD_POSTPROCESS_MAX_MIB`) and under its own wall-clock budget
(`timing.POSTPROCESS_BUDGET`), after a 20-minute trace had the daemon itself
OOM-killed (TROUBLESHOOTING, "`sandboxd` disappears after a long trace"). A
plugin that raises -- `MemoryError` included -- leaves its outputs absent;
the manifest's `notes` name it and what it raised. Every line of the trace is
still parsed -- the operator's decision, 2026-11-03. The passes keep less
instead: capa reads a thread's calls back from its process's log when it asks
for them (`cape_plugin/capa_integration.py`), and falco reads `trace.log` as a
stream (`falco/events.py`).

```text
results/<job_id>/
  <plugin>.log         DRAKVUF's JSONL event stream, one   reserved namespace
                       file per plugin (syscall.log,
                       procmon.log, inject.log, ...)
  parse_errors.log     lines of the stream that were not   reserved
                       JSON, verbatim
  syscall.log.gz       syscall.log, gzipped by             reserved
  sysret.log.gz        postprocessing (the .log is gone);
  apimon.log.gz        apimon.log too since 2026-11-03
  trace.stderr         DRAKVUF's stderr                    reserved
  preconfig.log        injector output                     reserved
  capture.pcap         tcpdump                             reserved, may be 0 bytes
  manifest.json        the document below                  reserved
  cape_results.json    CAPE's processing and signatures    reserved
                       over the trace: what the job page
                       renders (cape_analysis.py)
  calls.jsonl.gz       the sample's calls, parsed: one     reserved
                       gzip member per 200 calls of a
                       process (cape_analysis._CallsLog)
  calls_index.json     where each sample process's calls   reserved
                       are in calls.jsonl.gz, with counts
  trace.log.gz         the raw stream, gzipped once        reserved
                       CAPE has processed it
  report.json          the behavioural report the UI      reserved -- written
                       rendered                            until 2026-11-10
  process_tree.json    from procmon.log (Windows)          reserved -- written
                                                           until 2026-11-10
  ttps.json            capa, ATT&CK/MBC per process: now   reserved -- written
                       capa_summary in cape_results.json   until 2026-11-10
  dumps_ttp/…          capa, per memory dump               prefix -- written
                                                           until 2026-11-10
  wireshark_key_file.txt  from tlsmon.log                  reserved
  log_index            per-process offsets into the logs   reserved -- written
                                                           until 2026-11-10
  <capability>.json    one per capability                  reserved namespace
  dumps.zip            memdump's output, packed            reserved
  dumps/…              memdump's output, raw -- present    prefix
                       only when nothing packed it
  procdumps/…          procdump2's whole-process dumps,    prefix -- only for a
                       gzipped, with a .metadata sidecar   job that chose
                       each: the sample's processes only,  `procdump2`
                       by cape_results.json (the others
                       stay on Dom0; `notes` counts them)
  ipt.zip              the ipt plugin's output, packed     reserved
  ipt/…                (compress_ipt); the same pair as    prefix -- only for a
                       dumps.zip and dumps/                job that chose `ipt`
  extracted.zip        fileextractor's output, packed      reserved
  extracted/…          files the SAMPLE wrote (-D), raw    prefix, untrusted names
                       -- present only when nothing
                       packed it
  screenshots/NNN.png  the guest's screen, one PNG per 2 s   prefix -- frames
                       tick, named by tick (DRAFT-054)     only, and uploaded LAST
  screenshots.json     when each frame was taken, which    reserved; a capability
                       ticks have none and why             document (§4.3)
```

**`trace.log` is written and then replaced.** `stages._trace` writes
DRAKVUF's stdout to it; `cape_analysis` compresses it to `trace.log.gz` while
it reads it, and removes the raw file once the copy is whole. (Until
2026-11-10 it was split into one `<plugin>.log` per DRAKVUF plugin plus
`parse_errors.log`.) It is never in the manifest: `stages._collect` skips the
name, so an analysis that failed leaves the raw stream in the job directory on
Dom0, which is then kept (`_remove_results`). Until 2026-09-19 this
section reserved it as an uploaded artifact, and `test_stages.py` asserted so;
keeping both copies would double a trace that on its own exceeds the per-job
result budget (a Windows trace measured 1.2 GB, of which `syscall.log` was
1.22 GB before gzip and 50 MB after).

**`cape_results.json` is what the job page renders** since 2026-11-11
(`report.json` before, which the CAPE chain no longer writes; a job from
before it shows its screenshots and artifacts and says so).
`platform/sandbox_platform/cape.py` reads it back -- bounded, lenient about
unknown keys, one section at a time so a section it cannot read is named
rather than blanking the page -- and cuts every section to the sample's
processes (`trace_split.sample`: the injected ones, their descendants, the
ones they took over), the operator's rule for the page. Where the list of
processes was cut (`trace_split.processes` is more than it has), a PID or seqid
that is not in it stays on the page, as a PID alone, and the page says how many
are not listed: the sample chooses who is left out. Its writer is
`sandboxd/postprocessing/plugins/cape_analysis.py`, which adds to CAPE's
shape what the page needs: each process's `seqid` and `parent_seqid`, its
times and exit; `pid`/`seqid` on each enhanced event; `summary.by_process`,
each process's own summary lists, which the Summary tab shows one process at
a time (since 2026-11-12); `trace_split.sample` and `roots`;
`info.started_ts`. §4.1a lists the keys added on 2026-11-12.

**No list of it is drawn whole** (audit findings of 2026-12): the sample chooses
how long each is. A tab has the first page of every list, and
`/ui/jobs/{id}/list/{name}` the next ones, as they are scrolled to. A page is 20
entries, or fewer that come to 32 KiB of HTML; an entry longer than that is alone
on its page and whole (`_TABLES` in `platform/sandbox_platform/ui/__init__.py`).
A list within an entry shows its first 20 and says how many more there are. The
bytes of an encrypted buffer come with a click on its row (`/buffer/{n}`), and a
DLL's functions with one on the DLL's. Two are not paged: Behaviour draws at most
500 processes, 50 levels deep (`cape.MAX_DRAWN`), and says how many it does not;
IOCs has at most 500 of a kind and 200,000 characters of HTML
(`indicators.MAX_GROUP`), because its button copies what is on the tab. `platform/tests/test_report_size.py` holds
every answer made from a report under 1 MiB, and IOCs under 3, with every field of
the report filled. Until then 5,000 long symbols were 21 MB of a page, and 2,000
encrypted buffers 60.

**The calls are beside it, not in it.** `calls.jsonl.gz` holds the sample's
calls as CAPE parsed them, one gzip member per 200 calls of one process, and
`calls_index.json` names each member's offset, length, first call and
categories. The page reads one member per page of calls with a ranged GET
(`platform/sandbox_platform/calls.py`), so a process with a million calls
costs the bytes of the page shown. A member over 8 MiB, or over 32 MiB of text,
is not read whole, and long arguments can make one: in the place of its calls the
table says how many are not shown and not searched, and a mark of one of them
says that it is recorded. A member may hold fewer than 200 calls: the page finds
one by the members' first calls. A call's position is CAPE's `cid`, which
is what a signature's `mark_call` names, with the `seqid` of its process (since
2026-12-29; a PID can have been several processes). The guest's other processes'
calls are not written, whatever the postprocessing scope. A call's `status` is
`true`, `false`, or `null` where the trace does not have its outcome: a call
that never returned, or one hooked without its return. `last_error` is the
thread's last Win32 or Winsock error at the return of a call that failed (since
2026-12-30: apimon's `LastError`, read from the TEB where a call returned 0 or
-1). By it a `connect` that was refused is told from one still being made, and a
`DeviceIoControl` from one under way: without it both count as done, as in an
older trace. A socket that does not block learns of its refusal later, by a
call that is not hooked: such a connection stays done. `OutputDebugString` has
`last_error` always, `last_error_before`, and `last_error_by`, the failed call
that left the error before it. `caller_known` `false`
(only then is it there) says that `caller` is the return address inside a
system DLL and not the code that made the call, as in four of five calls of an
ordinary Windows program.

**A PID is not one process.** A guest gives it out again, and the sample decides
how soon. The page takes `seqid` from a signature's mark, from the `process` of a
signature's match, and `seqid` and `target_seqid` from an entry of
`trace_split.followed`, where they are there. Without it the row's time chooses
the process that had the PID then, and where a row has no time of the clock the
page names each process of the sample that had the PID, with "or" between them,
and marks those in the tree (`Report.who` in `cape.py`).

**`dumps/` and `dumps.zip` are the same evidence in two states.**
`compress_dumps` (`plugins/pack_dirs.py`, since 2026-11-13) packs the
directory into the zip and removes what it packed, on every guest, after
`cape_analysis` has read the dumps for `procmemory`. Between 2026-11-10, when
`process_dumps` left the chain, and that date nothing packed it and the raw
directory uploaded a file at a time. `stages._collect` excludes the directory
only when the zip is beside it, so a job whose postprocessing never ran still
uploads its dumps raw. An empty directory makes no zip.

**`ipt/` and `ipt.zip` follow the same rule, for a job that selected `ipt`.**
`argv_trace` passes `--ipt-dir <result_dir>/ipt --ipt-trace-user` beside
`-a ipt` (both from `drakvuf --help`, operator-confirmed 2026-09-19; ring > 0
only, since the sample's code is what the trace is for) and `stages._trace`
creates the directory on the same condition, so a job without the plugin has
no `ipt.zip` rather than an empty one. `compress_ipt` packs it. **Candidate**:
no job has run with `ipt` selected on this Dom0 yet, so the layout DRAKVUF
writes under `ipt/` is not recorded here.

**`extracted/` and `extracted.zip` are the third pair.** `compress_extracted`
packs it under the same rule and on the same date. Everything in the directory
is packed, Windows' `.metadata` sidecars included, under the name it had as a
separate artifact (`extracted/<file>`); which file is which process's is in
`cape_results.json`'s `dropped`, not in the archive. Both archives are bounded
at 3.5 GiB of members (`max_total_extracted_size`, `max_total_packed_size`)
because the platform's download path refuses an entry of 4 GiB. A file that
does not fit uploads on its own under the name it has in the archive, after
everything else, as far as the job has room (1024 artifacts, 8 GiB). One that
does not get there leaves the manifest `truncated`, and Dom0 then keeps the
job's directory. The report marks each (`unpacked`), so that the page does not
say it is in the archive.

**DRAKVUF bounds the copies in `extracted/` itself, by size and not by the
blocks they take** (`fileextractor/private.h`): 128 MiB for a file and 4 GiB
for a trace, and 1 GiB of what files span without holding it. A sample can set
a file's end to terabytes for nothing, and every reader after that, the
engine's own hash first, reads them. A Windows file over the first limit is cut
there and its sidecar says `Incomplete`; one over the others is left out or not
extended. Each is a `fileextractor_fail` record in the trace, and the report's
`incomplete` counts them (`engine_limits` below). On Linux a write past a limit
is left out and the next one inside it is not; the first two limits are said in
the `Reason` of a `fileextractor` record.

**On Windows a copy is made at the first `NtWriteFile` and gets each later one's
data** (`fileextractor/win.cpp`). A file that is written to in another way, through
a view of a section, `NtWriteFileGather` or `NtCopyFileChunk`, is copied when its
last handle is closed (`Reason` `CreateSection` for the first of these). One that
has a copy already gets a second one then, and so does a file whose end was set
before what the copy has, and one with a write whose buffer could not be read or
is not what the kernel took. That is compared with the guest's file cache when
the write returns, all of it, and with up to 8 pages of the buffer as it was at
the call. A file written past the cache (none or one in an ordinary trace) has
nothing to compare with, and is copied a second time as well. Where nothing that
is written is ever found in the cache, after 64 writes, only those 8 pages are
compared, and a `fileextractor` record with `Event` `not_tracked` says so.
Both copies are kept: the first can have what is gone from the file. What is
written through a view that outlives that handle is not in the copy: then its
sidecar says `Incomplete`. A program that ends without closing such a file leaves
no copy, or the earlier one with `Incomplete`, and a `fileextractor_fail` record
that says so.

**A file larger than one artifact may be is not read at all** (2026-12-29,
`stages.MAX_ARTIFACT_BYTES`, the platform's `max_artifact_bytes`: 4 GiB less 16
bytes). The sample sets a file's size with one call and pays nothing for it, so
hashing every file before looking at its size held an analysis slot for hours.
`notes` counts such files, names up to three with their sizes, and the manifest
is `truncated`. The rest are hashed one at a time, after their upload ticket and
inside the budget of the upload. A cancellation that comes during the upload ends
it there, with no manifest. The report leaves out a dropped file the same way
once the sizes of a job's dropped files pass 4 GiB together
(`Dropped.MAX_BYTES`), and `incomplete` says so.

**Reserved means a worker may not use the name for anything else**, so a
reader can trust that `procmon.log` is procmon's output.

**`extracted/` is the one prefix whose leaf names are chosen by the sample.**
Called out in the layout rather than left to be rediscovered in code: those
names are untrusted input on the same footing as a submitted filename, and
`manifest.reject_unsafe_name` is what stands behind them. The report carries
the guest's own path for each file (`guest_path`, `guest_basename`) as data
for display, never as a path to open.

**`screenshots/` holds frames and nothing else, named by TICK** (DRAFT-054,
`sandboxd/screenshots.py`, `docs/architecture/screenshots.md`). `NNN.png` is
the frame due at `NNN × interval` seconds after capture began, so a tick that
produced no frame is a missing number, never a renumbering, and elapsed time
is exact for every frame that exists. Readers sort by the number, not the
string. `screenshots.json` is the index: a capability envelope
(`sandbox.screenshots/1`) whose `status` says whether the strip is complete,
was cut short by a cap, or could not be taken at all, and whose `data` carries
the interval, each frame's real capture offset and duration, the missed ticks
with their reasons, and when the trace started and ended. It is the first
document `sandboxd` names in the manifest's `documents`.

**Frames upload after every other artifact.** Sorted by path alone,
`screenshots/` would come before `timeline.jsonl.gz`, `trace.log.gz` and
`trace.stderr`, so the artifact cap or an exhausted collection budget would have
kept frames and dropped the trace. `stages._collect` orders them last.

**`capture.pcap` may legitimately be zero bytes.** A sample that made no
network traffic is a real result, and #37's upload policy starts its
`content-length-range` at 0 rather than 1 for exactly this reason. Recorded so
that the next reader does not "fix" it back.

### 4.1a `cape_results.json`: keys added 2026-11-12

**Scope of this subsection: only what changed on 2026-11-12.** This document
does not specify `cape_results.json` — its shape is CAPE's, extended by
`sandboxd/postprocessing/plugins/cape_analysis.py`, and the platform's reader
is lenient about unknown keys on purpose. These are listed because each one
exists so that an absence is not read as a finding, and a reader who does not
know the key will read it that way.

**Status: in the code since `3cbb3f2` (2026-11-13), and on Dom0 since that
day**, the later keys since the change that added each. They were checked by
replaying the post-processing over five recorded traces; `sample-scope.md` §1
says what that does and does not show, and no report from the deployment has been
read against this table.

| Key | Meaning | Absent or empty means |
|---|---|---|
| `behavior.processes[].launcher` | `true` on sandboxd's own launch — on Windows the injected `cmd.exe`, its `conhost.exe` and the `PING`. Such a process is in the tree and the call log and feeds no signature, summary, enhanced event or capa | the process is the sample's; on Linux, always |
| `behavior.processes[].sample_since` | when the sample took this process over, which ran before: only what it did from then on is in the report, and `incomplete` has the number of records before | the process is the sample's from its start |
| `behavior.processes[].claimed_path` | what the process's creator called it, where the kernel runs another file: `process_name` and `module_path` are then the kernel's (the child's own records), and this only the creator's word, read from its memory after the call. So is the command line in a trace from before 2026-12-25. `""` when it left no name | the creator named the file that runs |
| `behavior.processes[].environ.CommandLine`, and `CommandLine` of a creation in the calls, `summary.executed_commands` and the timeline | Windows, since the engine of 2026-12-25: read from the new process itself as its first thread is let run, so a creator that changes its own copy, or replaces the one in a suspended child, changes nothing here. Two limits. A program can rewrite its own afterwards, which only fools itself; and its creator can still write into it in the moment between that thread's start and the program's first look at its command line, which is a write into a running process and not seen here. In a clone (2026-12-25, 25 children, each leaving the number it really ran with): 8 of 22 wrong with the engine of before, none of 22 after; the others hung or have no number. A console host keeps the text Windows made it with (`0xffffffff`), over which Windows itself writes the handle | `""`: started without one, or running before the trace; with `command_line_unread`, not known |
| `behavior.processes[].claimed_command_line` | what the creator's memory had for a command line when the call returned, where the kernel had copied another into the process; with `command_line_unread`, the only word there is. `ClaimedCommandLine` on the call | the creator's was the same, or could not be read |
| `behavior.processes[].created_command_line` | the one the kernel gave the process, where it was replaced before the process ran (a suspended child, written to and resumed); with `command_line_unread`, where the one it ran with could not be read. `CreatedCommandLine` on the call | it ran with the one it was created with |
| `behavior.processes[].command_line_unread` | `true`: the engine could not read the process's own command line, then or later. `CommandLine` is `""`, the commands and the signatures go by the creator's word, and `incomplete` has the number of such processes | it was read, or the trace is of an engine that reads the creator's alone |
| `network.tcp[].service`, `network.http[].service` | the Windows service that made the connection for the sample process in `process_id`, as `WebClient (PID 5036)`. `network.http[].service: "BITS"`, without a PID, is a URL the process gave BITS and no request for it was read: encrypted, or never made | the process connected itself |
| `network.services` | connections the guest's service hosts and its kernel made after the sample started, `[{service, process_id, protocol, dst, dport, host, requests, count, time, note}]`: **not** the sample's as far as the trace says. `service` is `""` where neither the command line nor a request names it; `note` says that the sample used BITS and why this is not known to be its job; `requested_by` (2026-12-25) is `{process_id, process_name, url}` of the process outside the sample that gave BITS the job | no service connected anywhere |
| calls named `IBackgroundCopyManager::CreateJob`, `IBackgroundCopyJob::AddFile`, … (2026-12-25) | what a process gave the BITS service through COM (`bits_jobs.py`), with the method's own parameters (`RemoteUrl`, `LocalName`). The URL is also in `network_map.http_requests`, the file in `summary.files` and, for a download, `write_files`; `SetNotifyCmdLine`'s command in `executed_commands`. `return` is 0 whatever the call returned | the process gave BITS nothing, or DRAKVUF is older; see `incomplete` |
| `behavior.network_map.remote_files` | machines the sample's processes opened a path on, whether that worked or not: `[{host, path, process_id, process_name, first_seen}]` | none |
| `behavior.network_map.filtered`, `.filtered_names`, `.filtered_unnamed` (names since 2026-12-24) | what `NetworkFilter` left out of the map as the guest libraries' own, by kind (`dns`, `hosts`, `requests`, `endpoints`): how many times, the first 200 names of each, and how many times one that is not among those. The defaults are whole names (`crl.microsoft.com`, not what is below it), and a request read from the bytes a process sent is not judged by its `Host` header unless the bytes went where that name leads | nothing was left out |
| `network.background` | `{kind: count}` of pcap-derived `hosts`/`tcp`/`udp`/`http`/`tls`/`dns`/`domains` entries dropped because a socket plugin attributed them only to processes outside the sample | nothing was dropped — **not** "the guest was quiet": with no socketmon/unixsocketmon record nothing can be attributed, so nothing is dropped |
| `target.file.pe.digital_signers`, `guest_signers` | always empty: Authenticode is not read | of a file that has a signature `incomplete` says so (2026-12-29); without that line the file has none |
| `network.dns[].unattributed`, `network.domains[].unattributed` (2026-12-29) | `true`: the name is in the capture, and no process of the guest was seen asking for it: Windows' own, or the sample's over a socket of its own. It is not credited to the sample. The signatures read these entries like the others, as they did | a process of the sample asked for it, or a service for the sample; in a report from before, not known (no `process_id`) |
| `trace_split.followed` | `[{pid, target_pid, time, how, library?, loaded_by?, started?, broker?}]`: a process made the sample's by a sample process making it run code or putting code into it, by a broker starting it from a command the sample named, or by its running or loading a file the sample wrote (`sample-scope.md` §4.2). One entry for each `(pid, target_pid, how)`. **`started`** (2026-12-30): the process was only started for the sample and runs its own program. **`broker`** (2026-12-30) is `wmi` where the sample asked WMI to start it. `how` ending in `no trigger seen` (2026-12-27) is code written where it may run with no thread seen made to run: the process is the sample's from the write on. It stands beside a thread's entry where the memory could run as it was written, and is then the earlier of the two. An entry for a library the target loaded has besides **`library`**, the file, and **`loaded_by`**, the program that loaded it: a reader goes by those and not by the words of `how`, which hold a file name the sample chose (`injection_library_loaded_by_other_process` does) | no transfer was seen |
| `trace_split.misnamed` (2026-12-30) | `[{file, pid, program, others, count}]`: DRAKVUF was told to start `file` and was given `pid`, which runs `program` and has the file neither on its command line nor open. `others` are the processes that do run the file, at most 20, `count` all of them: they are the sample's too. `incomplete` says the same. No verdict (`sample-scope.md` §3) | the injected process runs the file, or opened it, or the launch was through `cmd.exe` |
| `first_run` (2026-12-30) | only in the report of a job of two runs (`second_pass`), which is its second run's: `missing`, what only the first had, by kind (`signatures`, `processes`, `files`, `hosts`, `registry`), at most 200 of each; and by kind `more` (how many past those), `renamed` (names made anew at each run, taken for one of this run), `not_compared` (past the 5,000 kept of the first run) and `had` (`[first, second]`). **No signature and no score reads it**: two runs of a program are never the same. The job page has it above every tab | the job had one run, or `incomplete` says why there is no comparison |
| `trace_split.into_own` (2026-12-30) | `[{pid, target_pid, time, how, seqid, target_seqid}]`: code that a sample process put into another process that was the sample's already, its child for the most part, with no thread seen made to run, or a library that it wrote and the other loaded. A browser does the first to its sandboxed children | none was seen |
| `trace_split.launcher_followed` | seqids of launcher processes a sample process took over: the sample's after all, and scored | — |
| `trace_split.transfers_unresolved` | `[{pid, time, call}]`, one for each call: threads the sample made run, and memory it wrote, through a handle (Windows) or a thread's number or a memory file (Linux) that nothing in the trace says whose it is, and processes it created whose record names none (`call` is then the creation's; `incomplete` has their number). Thread handles are listed since 2026-12-27; with the engine of that day a Windows call is unresolved where the engine read no process or thread under its handle (`TargetPID` null: the kernel refuses such a call, and neither procmon's older record of that handle nor memdump's lookup is asked). **A target nobody could follow** | every transfer was resolved, or none was made |
| `trace_split.remote_writes` (2026-12-27) | `[{pid, target_pid, time, call}]`: memory of a process outside the sample that a sample process wrote and that nothing made executable — data as far as the trace says, so the process is **not** followed. The first and the last write of each pair, and of a pair that had a thread made to run only those after it. `incomplete` says what those processes did afterwards is not in the report | the sample wrote into no process but its own, or every such write was a transfer |
| `trace_split.joined` | regmon records a raw newline had cut over several lines, rejoined (traces from before 2026-12-24) | — |
| `statistics.capa` | `completed`, `error` when it did not, `repeat_cap`, `calls_seen`, `calls_fed`. Since 2026-12-29 also `calls_left`: its time was up (`capa_integration.CAPA_SECONDS`, 400 s) before it had looked at these, `capa_summary` has what it had found; and `patterns_given_up`: text patterns of the rules that a text of the sample kept busy for more than 5 s, which looked at texts up to 512 characters from then on. A failure and both of these are in `incomplete` | capa is off. **`capa_summary: {}` with `completed: false` is "capa failed", not "no capabilities"** |
| `statistics.signature_failures[]` | `{name, error, stage, …}`; `stage` is `run`, `on_complete` or `on_call`. **`error: TimeUp`** (2026-12-24): stopped after its 30 s, or because all of them together had none left (`cape_plugin/plugins.py`, `SIGNATURE_SECONDS`, `SIGNATURES_BY`); `where` is the line it was in, what it had found by then still counts, and `incomplete` names it. Since 2026-12-29 `incomplete` names those with any other error too: such a signature says nothing, not "no match". Always present, `[]` when every signature ran | — |
| `statistics.signatures_not_run[]` (2026-12-29) | signatures of the community checkout that define neither `run` nor themselves as `evented`: CAPE never runs them either (`RunSignatures._entry` says which and why). The ten that are `evented` with only an `on_complete` do run since then, seven of them for discovery commands (`system_info_discovery_cmd`, …) | there is none for this guest |
| `statistics.processing_failures[]` (2026-12-24) | `{key, error, message, where, calls}`: what makes `key` (`network`, `behavior.network_map`, …) raised, over all of it or, with `calls`, on that many calls. The key is then missing or short, **and a signature that reads it said "no match"**; also a line in `incomplete`. Always present, `[]` when every module ran | the report is from before |
| `behavior.summary.executed_commands[]` | an entry ends at 32,767 characters (2026-12-24, `behaviour.MAX_COMMAND_CHARS`), the most Windows runs; `incomplete` then has how many calls named a longer one. The Linux signatures read the exec record, which is not cut | none was longer |
| `behavior.summary.executed_scripts[]`, `.by_process[].executed_scripts[]` (2026-12-30) | what a script engine had AMSI scan before it ran it (`scripts.py`): PowerShell each block of script, with what hid it taken off; JScript and VBScript a line for each call the script made that they think worth it, with what it was given; the first 32,768 characters of each and 4 MiB of a run, `incomplete` says what is missing. The calls `AmsiScanBuffer` have every one, with `Engine`, `ContentName`, `Script` or `Buffer`, `Length`, `Result` | nothing was scanned; `incomplete` names a process that had a script engine loaded and no scan |
| `target.file.located.second_pass.placed` (2026-12-30) | of the functions a second run was given (`hooked`), how many were hooked in some process of it, from the engine's `hook_placed`; the rest are counted in `incomplete`: their code was not at its address in this run | not a second run (`applied` false), or a report from before |
| `behavior.encryptedbuffers[]` | at most 2,000 of a run and 4 MiB of text together (audit finding of 2026-12, `behaviour.EncryptedBuffers`), the first half of either and the last; `incomplete` has how many are missing. The calls have every one | none was left out |
| `signatures[].call_marks` | calls the signature marked in all; `data` holds the first 100 | — |
| `signatures[].left_out` | entries of `data` and `new_data` that are not written, only where there are some: of one signature no more than 256 KiB is, a text of it up to 4,096 characters, the same entry once | — |
| `procdump[].pid`, `.process_name`, `.process_path` | the process **dumped** (the sidecar's `TargetPID`, `TargetName`). `finished_by` is the process whose thread finished the dump (`PID`, `ProcessName` of the sidecar): on Windows any of the guest's, svchost's or csrss's for all five dumps at the end of a trace (2026-12-24). Until then `pid` was that one, and the dump was left out of the report and of the upload | — |
| `procdump[].yara`, `.cape_yara` | hits of the project's rules and of CAPE's family rules over the dump's **inflated** content | no hit. With `scan_error`, not scanned |
| `scan_error` of `target.file`, `dropped[]`, `procdump[]`, `procmemory[]` and its `address_space[]` (2026-12-24) | which rule set did not get through the content, and why: out of its time (60 s, or a quarter of what the job has left of 600 s for all its scans), an error, or the 600 s used up. **`yara: []` beside it is not "no match"**; the hits of the other rule set are there. A `procmemory` entry has its first region's | every scan got to its end |
| `dropped[].pids` (2026-12-24) | every process of the sample that wrote these bytes; `pid` is the first of them, always a number. Before, `pid` was the text `"100,101"`, as in CAPE; the platform reads that too | one process wrote them |
| `dropped[].unpacked`, `procmemory[].address_space[].unpacked` (2026-12-24) | `true`: `extracted.zip` or `dumps.zip` had no room for this file. It is an artifact of its own, or was not uploaded; `incomplete` has the number of them | the file is in its archive |
| `dropped[].guest_paths` on Windows (2026-12-29) | by drive (`C:\Users\u\a.exe`), as the file lists and the processes' `module_path` have the same file | without a drive (`\Users\u\a.exe`): no call of the sample's names it, or it is on two volumes; all of them in a report from before |
| `dropped[].reason` on Windows (2026-12-24) | set when the copy is **not the file's last content**: writes the sample made while it was taken are missing (the sidecar's `Incomplete`), or the file is larger than what is copied of one. On Linux since 2026-12-29 it says so too, where it is otherwise the call that wrote the file. `incomplete` has the number of such files | the copy is whole |
| `engine_limits[]` (2026-12-29) | `{plugin, says, records, of_sample}`: what DRAKVUF says it could not do or stopped doing, counted by its own words with the numbers left out (`cape_plugin/engine_limits.py`): `fileextractor_fail`, `fileextractor_skip`, `procdump_fail`, libmon's `not_tracked`, `calls_dropped`, a cap in fileextractor's `Reason`, memdump's `(not dumped: …)`. **`incomplete` has what of it is a loss of the sample's**, one line for each kind, with how many files, processes or regions. Not a loss, and only here: a process of the guest's libmon could not read at its start, a write to a pipe or a device, and a statically linked program, which has no library calls to watch | the trace has no such record, `[]` |
| `procdump[].scanned_size` | bytes scanned: the inflated dump without its zero pages (`zero_size`), which a process can map by the gigabyte for nothing. `scan_truncated` when more than 1 GiB was not zero (or 16 GiB in all); the dump is then in `incomplete` too | the dump was not compressed, or could not be inflated |
| `timeline_index.json`: `cut` (2026-12-29) | `{seqid: rows}`, `-1` for a row of no process: the timeline's rows whose text was longer than a row's (260 characters a value, 1,000 a row; before, 120 and 320). Such a row has `"cut": true` and `…[cut]` in its `text`. The platform's search reads the text, so "no row holds it" is true of the others only; the whole call is in the calls log | a run from before: cut without a word. `{}`: none was cut |
| any list or mapping of more than 20,000 entries | cut there (`cape_plugin/shorten.py`; the platform reads no more of one): the first 8,000, the last 8,000 and the 4,000 between them least like the others (by folder, parent key, far end). Each cut list has a line in `incomplete`, with how many are missing as `count`. The signatures ran over the whole lists, and `timeline.jsonl.gz` has every event | the list is shorter |
| the whole of `cape_results.json` (2026-12-29) | at most 60 MiB (`shorten.MAX_BYTES`): the platform refuses one over 64 MiB, all of it. Over that, texts end at 16,384 characters, what the page shows of one, and the largest lists are cut like the longest ones, by their bytes, until it fits; `signatures` and `behavior.processes` are not cut. `incomplete` names the lists and how many entries are missing | it was smaller |
| `target.file.elf` (2026-12) | the names in it (symbols, sections, libraries, notes) come to 4 Mi characters together at most (`static.MAX_ELF_NAME_CHARS`), each to 4,096; `symbol_tables` ends where they are used up, `symbols_total` counts on, and `incomplete` says so | they were shorter |
| `target.file.pe` (2026-12-29) | read under limits of its own (`static.MAX_PE_SECONDS`, `MAX_PE_TIMES`): a section has no `entropy` where those before it, over the same bytes, came to twice the file, and there is no `pe` for one that could not be read or took too long. `incomplete` says either, and the same of `target.file.static` | the file is no PE |
| `target.file.type`, `info.package` | **the sample's own type**, from libmagic where python-magic is installed and from `cape_plugin/filetype.py` where it is not (Dom0). Until 2026-11-12 an empty type fell back to the guest's, so a script was a 64-bit executable. An ELF of a library's type that has an interpreter or an entry point is a `pie executable` (2026-12-29): the score goes by rules for programs only where the type says `executable`, and such a program was a `shared object`. The package of an Office document or a mail is `doc`, `xls`, `ppt` or `eml`, by its suffix (2026-12-29; `generic` before): signatures ask for it. `info.guest_type` still carries the guest's, which is what capa reads | — |
| `network.tcp`, `.udp`, `.dns`, `.http`, `.hosts`, `.tls`, `.icmp` (2026-12-24) | the whole capture's, up to 50,000 of each (256 answers of one name). A full list keeps its first half, a quarter for the first entry of each far end not in it yet, and the latest. `icmp` has one entry per sender, receiver and type with its `count`, 1,000 of them and as many again of echo replies and unreachables, which `network_icmp` does not read; ICMPv6 has ICMPv4's numbers there (`type`) and its own in `icmpv6_type`. `http` has one entry for each request that differs in its server, its port or its bytes, with a `count` (until 2026-12-29 by host, path and method alone), `tls` one for each name an address was asked for by. `pcap_sha256` is the file's whatever was read of it | `incomplete` names the list that was cut (`cape_plugin/pcap.py`), datagrams whose fragments could not be put together, requests, TLS names and DNS questions over TCP that began and have no end (a connection is read by its bytes since 2026-12-29, not segment by segment), and packets of an IP protocol that is not read (2026-12-29) |
| `network.smtp`, `network.irc` (filled since 2026-12-29) | what the guest began a conversation with a mail server (`EHLO`, `HELO`) or an IRC server (`NICK`) with, on any port, unencrypted: `src`, `sport`, `dst`, `dport`, and `raw` or `command` and `params`. `network_smtp` and `network_irc` read them | none in the capture; in a report from before, not looked for |
| `incomplete[]` (2026-12-24) | `{what, why, limit, count}`: something a limit cut, stopped or left unscanned -- `what` is not whole, `why`, the `limit` reached and how many (`count`) are missing where that is known; `null` where not. Written by `cape_plugin/incomplete.py`; what the daemon cut during the run arrives through `incomplete.json` beside the staged sample and is in the manifest's `notes` too. What it knows to be missing of the recording is on the child's command line as well (`--recording-cuts`), so that no file that fails makes a run Clean. **`recording: true`** (2026-12-31) on those about the recording itself, and not about what was made of it: an exit of DRAKVUF's other than 0, a trace or a capture that ended early, the sample's start not seen, and no dump of a process of the sample that was still running at the end. A dump with nothing in it is none, whatever its `status`; and one that was finished before the process began is of another, which had its PID. **That is decided by the processes and the files of the dumps** (2027-01-01): a log of the engine's that Dom0 cannot read is a line here without `recording`, and hides no missing dump. Without the dumps' times, one of a PID that several processes had counts for none of them, and so does one whose `.metadata` cannot be read. A process that had ended has no such dump, and nor has one of the guest's that the sample took over: DRAKVUF dumps what began during the trace. Nor is it said of a process that procmon has no record of, because its end is not known | nothing was cut that the code knows of |
| `recording_incomplete` (2026-12-31) | `true` where an entry of `incomplete` has `recording`. `malstatus` is then `Incomplete`, which is no word of CAPE's, where it would be `Clean` or `Undetected`, or where there is none and `malscore` is under 4. `malscore` is what it was: the score of what was recorded | the recording is whole; in a report from before, not said |
| `dotnet_jit.methods[]` (2026-11-14) | the sample's .NET methods in the order the runtime compiled them; `method` is null where no assembly at hand has the body. The assemblies are the sample's own files: one whose tables cannot be read, or that there is no time for (120 s for all, `clrjit.MAX_SECONDS`), costs its names and has a line in `incomplete` (2026-12-29). Until then one such file cost the report | no method was compiled, or `statistics.processing_failures` has `dotnet_jit` |
| `behavior.processes[].environ.ComputerName`, and `.UserName` of the first (2026-12-30) | the guest's NetBIOS name, from the answers Windows gave to any process that asked (`GetComputerName*`, printed since the engine of that day; dozens in every run), and the account sandboxd starts samples under. `recon_beacon` looks for them in what is sent | nobody asked, or the engine is older and prints an address; `incomplete` says so where the sample sent requests |
| `behavior.processes[].environ.MainExeBase`, `.DllBase` | where the process's own image is mapped, from apimon's module discovery | apimon did not report the image |

Two procdump facts that belong beside these. `--procdump-new-processes-on-finish`
is passed with `procdump2` on every guest since 2026-11-12, so `procdumps/`
may hold dumps taken when the trace ended as well as at `TerminateProcess`;
`DumpReason` in the plugin's own record of each dump (`"Plugin":"procdump"`;
`FinishAnalysis` / `TerminateProcess`) tells them apart. **Whether a finish-time dump is ever written on this Dom0 is unknown**
— `sample-scope.md` §6.

### 4.2 The manifest

One committed row, `jobs.manifest`, written once at `/complete`. Bounded by
construction: at most 1024 artifacts (`manifest.MAX_ARTIFACTS`; `sandboxd`'s
`stages.MAX_ARTIFACTS` must not exceed it, and until 2026-10-30 was 2048),
`notes` at 4096 characters, unknown fields refused.

Each artifact is an **entry**, not a bare name — `name`, `size_bytes`,
`sha256`. The worker knows all three at the moment it declares them, having
just uploaded the file, so a bare name was the least it could say and was,
until DRAFT-018, the most it did.

> **`sha256` is not integrity against a compromised worker** and must not be
> described as if it were: the same host supplies both the file and the
> digest. It detects corruption in transit and loss in the store.
>
> **Every reader compares it since 2026-12-29** (`objects.recorded`): the report,
> the indexes of the calls, the timeline and the screenshots, a frame and a
> download. An upload ticket is good for `S3_ARTIFACT_UPLOAD_TTL` (30 min) and
> neither the job's end nor a new worker token takes it back, so whoever had one
> could write another report over a finished run's. The page says that the file
> is not the one the run uploaded, and a download breaks off before its last
> piece. Not compared: the pieces of `calls.jsonl.gz` and `timeline.jsonl.gz`
> that a page reads by their offsets, of which nothing has a digest.

`documents` names the capability documents the run produced, and every one
must also appear in `artifacts` — claiming a document that was never uploaded
lights a tab whose content 404s, which is worse than an empty tab.

`notes` is one line of the host's own words, at most 4,096 characters: how
DRAKVUF ended, whether the sample was seen to start, which postprocessing step
failed, how many files were not uploaded, what became of a second run. **The job
page says each in a plain sentence above every tab** since 2026-12-29
(`host_text.run_notes`, `run_notes` in the API), with the line itself for the
job's owner; until then it was only in the manifest's JSON on the Artifacts tab.
A note of a new kind needs its sentence there: until it has one, the page says
only that there is a note, and not even that where another note is before it in
the line.

`truncated` is what makes a bound safe. A run that hit the cap says so, and a
reader that knows the list is incomplete is in a different position from one
that believes it is looking at everything.

**Reading is tolerant, writing is strict.** `manifest.parse()` never raises: a
manifest is written once and read forever, so a row written under an older
contract still renders the job it describes. Degraded means *fewer*
capabilities, never looser ones — a manifest that fails to validate yields an
empty artifact list, so no presigned URL is ever minted from a name that was
not checked.

The pre-DRAFT-018 shape — `{"artifacts": ["trace.log"]}`, a list of bare
names — is read as legacy and reported as such, because every manifest written
before 2026-08-26 has it and rejecting them would have sent every completed
job on the deployment to the degraded path at the first restart.

### 4.3 The capability envelope

Every `<capability>.json` shares one wrapper:

```json
{
  "schema": "sandbox.capa/1",
  "job_id": "…",
  "produced_at": "…",
  "producer": {"name": "capa", "version": "7.2.0",
               "ruleset_version": "v7.2.0-rules"},
  "status": "complete | partial | failed",
  "status_reason": null,
  "data": { }
}
```

**`status` is the load-bearing field.** A capa run that hit its timeout 40%
through the log produces a short list of real findings that reads exactly like
a clean sample — and a partial result believed to be complete is worse than no
result. This is the same failure shape the queue already fixed once: `queued`
is not a failure, and a silent hold with correct-looking output is what this
architecture exists to remove. `status_reason` is required whenever the status
is not `complete`, and should be specific enough to act on.

**`ruleset_version` is why `producer` is a structure rather than a string.**
capa rules, YARA rules and Suricata rules all version independently of this
repository, so "capa found no capabilities" is not a finding until you know
which rules were asked.

**`data` is deliberately unmodelled.** What goes inside belongs to the issue
that produces it. This repository must be able to read a document from a
capability it knows nothing about, and specifying capa's payload here would be
deciding DRAFT-019's design in a document DRAFT-019 does not own.

### 4.4 What the engine says of its own limits

A guest decides how long its lists, names and buffers are, so DRAKVUF stops at a
limit of its own. Each says so in `trace.log`:

| Record | Said when |
|---|---|
| `libmon`, `Event` `code_writable` (Linux, 2026-12-30) | the process made code of a library writable that has breakpoints (`PID`, `Address`, `Length`, `Protection`), said once. Its hooks follow the pages it copies, so nothing is missing and it is not in `incomplete`; until 2026-12-29 this was a `not_tracked` |
| `libmon`, `Event` `code_written` (Linux, 2026-12-30) | `Writer` wrote to hooked library code of `PID` by `ptrace` or through `/proc/PID/mem`, which asks for no protection first (`Address`, `Length` of the first write), said once for each pair. A debugger's breakpoint is one, too. The hooks follow the page, nothing is missing |
| `libmon`, `apimon`, `syscall`, `Event` `not_tracked` or `calls_dropped` | `drakvuf/src/plugins/libmon/README.md`, "Limitations" |
| `unixsocketmon`, `procmon` (Linux), `Event` `calls_dropped` with `Calls` | more than 4096 receives, or clones, execs and signals, have not returned: only a kernel module leaves that many. The oldest 1024 are not reported |
| `socketmon`, `DnsName` null | the name given to `DnsQuery_*` was in a page that was not in the guest's memory yet. `incomplete` counts the sample's |
| `socketmon_fail`, `Message` | once: neither name of the device that a request with a code of AFD's was made on is in the guest's memory. It and the ones after it are recorded as AFD's |
| `filetracer`, `fileextractor`, `Event` `calls_dropped`, `Calls` (Windows) | more than 2048 file calls of the guest have not returned, or 64 of one thread, or they hold more than 64 MiB: the oldest are given up. filetracer has no record of them, fileextractor does not have what they wrote |
| `rootkitmon`, `Event` `not_tracked`, `Type` `DriverStack` or `VolumeFilterCallbacks`, `Action` `Endless` or `Unreadable` | a list of the guest's kernel has more entries than there can be, or leads out of memory: a driver that wrote it did that. What was read before is compared |
| `rootkitmon`, `Event` `not_tracked`, `Type` `DriverObject`, `Descriptors` or `g_CiEnabled`, `Action` `Unreadable` | at the end of the trace it could not be read, so it is not compared, or only what was read of it: `Reason` |
| `rootkitmon`, `Event` `not_tracked`, `Type` `DriverCRC`, `Action` `Unlisted` | a driver that was there at the start is in no list any more, and something else is in its place: it was unloaded, or it hides. `Reason` names it |
| `memdump`, `DumpFilename` in parentheses | the region has no file: larger than 64 MiB, of a process that had the beginning of four such regions dumped; `no page of it is in memory` (a call on memory that is not mapped, or not touched yet); its file could not be written; or the trace's dumps are at their ceiling: 16384 files, 2 GiB of memory, or 2 GiB of absent pages between it, after which a region is dumped up to its first absent page. The same memory dumped again has another record with the name of the file that is there, and no second sidecar |
| `memdump`, `RegionSize` more than `DumpSize` (both in the sidecar too; `region_size` in `procmemory[].address_space[]`) | a part of the region is dumped: of one over 64 MiB that much from the page the call was about on, without the pages at the end that are not in memory |
| `memdump`, `AbsentPages` (in the sidecar too; `absent_pages` in `procmemory[].address_space[]`) | so many pages of the dump are zeros because they were not in memory, or Xen could not map them. Most were never touched; on Windows one the program took all rights from (`PAGE_NOACCESS`) looks the same. Not in `incomplete`: nearly every region has some |
| `memdump`, `ProtectedPages` (Linux, 2026-12-30; in the sidecar too; `protected_pages` in `procmemory[].address_space[]`) | so many pages of the region were out of the program's own reach at the dump (`mprotect` to `PROT_NONE`) and in memory all the same. The dump has their content, read past the page tables. Only in records that have such pages |
| `memdump_fail`, `Message` | once, when that ceiling is reached |
| `filetracer_fail`, `Message` (Windows) | a file was opened whose name could not be read, or a rename, link, delete or new end of a file was done whose argument could not, at the call nor at its return. Since 2026-12-30 also of a read or write by a handle, of `NtQueryAttributesFile`, `NtQueryFullAttributesFile` and `NtOpenDirectoryObject`, and of an open that was refused: until then such a call had no record. And of `NtDeleteFile`, `NtCreateNamedPipeFile` and `NtCreateMailslotFile`, whose record is the `syscall` one: only where that has no name does filetracer print the name, read at the return. The call has its record, with `null` or without the value. A call that the kernel refused because it could not read the name either has none, nor has one on a handle that is no file's |
| `procdump`, `Status` `Truncated`, with `Reason` and `WrittenSize` (`DumpSize` stays the size that was to be dumped); `Truncated`, `Reason`, `WrittenSize` in the sidecar | the dump does not hold all of the process. It has more memory in use than one dump takes (2 GiB, code first; on Linux also 256 MiB for one mapping), on Linux more than 65277 mappings or 16 MiB of names of the files in them, on Linux memory in use that the process may not read itself (`PROT_NONE`), or the file could not be written. On Windows also: the time for the dumps was over, or the target was resumed meanwhile, or it has more than 2048 memory ranges, and the list in the dump is of the first ones only (all of them are in the file, `WrittenSize` is `DumpSize`); `Status` `Empty` with a `Reason` is a process the time did not reach, and `WrittenSize` is there. Until 2026-12-29 `Status` was `Success` for all of them, only Linux had `Truncated`, and Windows left a region over 1 GiB out without a word |
| `regmon`, `ValueAfterNul` (since 2026-12-29) | a string value has text behind its first NUL. `Value` is the string as most programs read it, this is what is stored behind it, and the registry editor does not show it. The call has it as an argument of that name, and the events put it behind the value, `(after a NUL: ...)`; `Buffer`, which signatures compare, stays `Value`. `Value` is what the call says is stored, no more: a string without a NUL ends there |
| `regmon`, `Unread` (since 2026-12-29) with `Key` (then empty), `ValueName`, `Value` or `NewName`, one or two of them | that field could not be read from the program's memory, at the entry of the call or at its return: a value's name is `(unread)` then, also one of several, data and a new name are null. "Not complete" counts them for the sample, and a key renamed to an unread name is among the deleted ones. Until 2026-12-29 an unread value name was `(Default)`, and a call whose key or data could not be read had no record |
| `regmon` `NtSetValueKey` and `NtDeleteValueKey`, `ValueNameAtEntry` or `ValueAtEntry` (since 2026-12-29) | a second record of the same call: the program's memory had another name or other data later in the call than at its entry. These fields are what the first record has. With `ReadFrom` `kernel` (since 2026-12-30) `ValueName` and `Value` are the kernel's own copy, read where it stores the value or takes it away (`CmSetValueKey`, `CmDeleteValueKey`): that is what is stored or deleted, also when the program put the first text back before the return. Without it they are what was there at the return, and either can be stored. The report lists both as written |
| `regmon`, `Event` `not_tracked` | at the end of the trace: calls that could not be read at their entry and never returned, or values written while more than 1024 such calls, or 64 MiB of their data, were waited for. Once, at the first value written or deleted, where the kernel's copy cannot be read: `CmSetValueKey` or `CmDeleteValueKey` is not in the profile, has other arguments, or gets the program's own memory. Then a value that is changed and changed back during the call is not seen |
| `regmon`, ` (cut: K of N bytes)` at the end of `Value`, ` (cut: K of N names)` at the end of `ValueName` | the data of a value is more than 1 MiB, or `NtQueryMultipleValueKey` names more than 65536 values or 1 MiB of names: K is what is printed, N what the call said |
| `procmon` `NtProtectVirtualMemory`, `MemType` and `MemUse` (since 2026-12-30) | only of a call that asks for a protection which lets memory run. `MemType` is `MEM_PRIVATE`, `MEM_IMAGE` or `MEM_MAPPED`, by the kernel's description of the region at the address. `MemUse` is `STACK` where the calling thread has its stack in that region or its stack pointer points there, `IMAGE_DATA` where a page of the call is in the header or in a section of an image that its file does not make executable, `IMAGE_CODE` where none is, else null. The sections are the kernel's list, not the header in the program's memory. Null both where no memory is there. `dep_bypass` reads it, and of `IMAGE_DATA` counts only what was writable and not executable before: that is `OldProtection`, which the report gives such a call from ntdll's own record. A call that went past ntdll has none, and counts. The stack of another thread is `MEM_PRIVATE` without a use |
| `socketmon` `TcpCreateAndConnectTcbRateLimitComplete`, `Owner`, `OwnerId`, `OwnerPID`, `OwnerPPID` null (since 2026-12-30) | whose the connection is could not be read. Of many connects at once Windows makes some later, in a thread of System's or of any process: until then that one was named. The owner is read from the connection, at a place that is found while the engine runs (`socketmon/tcp_owner.h`): it is known once it held the running process for two different ones. `PID` and `ProcessName` stay the process that ran. `incomplete` counts them, and `network` has the connection only where the program's own request is (`AfdConnect`) |
| `socketmon`, `Event` `not_tracked` | once, after 32 connects without an owner: this Windows has it somewhere else, and no record of a TCP connect names one |
| `procmon`, `Event` `not_tracked` (Windows) | once: the kernel's profile lacks what that list is read with, and an image has no `MemUse` |
| `procmon` `NtAdjustPrivilegesToken`, `PrivilegeCount` | the call named that many privileges, and the first 64 of them are in `NewState`. Windows has 35 |
| `procmon` `begin_new_exec`, `ArgumentsCut` 1 | the arguments or variables of an exec are longer than the kernel lets them be (6 MiB), so `CommandLine` and `Environment` end there |
| `fileextractor_fail` on Linux (2026-12-29), `Message` | what is not in the copy of `FileName`, each said once for a copy: memory that could not be read, a write that lies too far past the file's end, one that could not be stored, one that had not returned when the trace ended, or a position another thread moved during the write. Or the file was written in a way whose bytes are in no buffer of a call, `... which is not followed`: `sendfile`, `splice`, `copy_file_range` (`Source` is the file the kernel copied from, whose own copy can be among the dropped files), or a shared mapping of a descriptor that can write |
| `filetracer`, `name_unread` 1 (Linux, 2026-12-29) | a file name given to this call was not in memory at its entry and is not in the record. The call has a second record with the same `EventUID`, printed where the kernel was about to use the name or where the call returned, which has it; with `--disable-sysret`, or when it was gone again by then, a `filetracer_fail` instead, which `incomplete` counts |
| `filetracer`, `name_at_call`, `newpath_at_call` (Linux, 2026-12-30) | a second record of the same call (same `EventUID` and `TimeStamp`). `FileName` and `newpath` are the names the kernel took, these fields are what was in the program's memory when the call came in, which the first record, `syscall` and `libmon` have. Only where the two differ: another thread, or another process with the same memory, wrote to the name in between. That can be a mistake of the program as well as a decoy. The report's call, the file lists, who wrote a file, and the Falco rules go by the kernel's name. A name that was not in memory at the entry comes with such a second record too, without these fields. Which calls: the table in `filetracer/linux_names.h`; for the others, and with `--disable-sysret`, a changed name is not noticed |
| `filetracer_fail` with `The kernel's own copy of a file name is not looked at in...` (Linux, 2026-12-30) | once, at the start: the guest's kernel profile lacks the functions named, so a changed name is not noticed in their calls |
| `filetracer_fail` with `A tracer made another call of this one...` (Linux, 2026-12-29) | `Syscall` is the file call the thread came in with, which has a record and was not made: a ptrace or seccomp tracer wrote another one into the thread's registers. That one has a record of its own, if it is a file call, with an `EventUID` no `syscall` record shares |
| `filetracer_fail`, `Syscall` `io_uring_setup` (Linux, 2026-12-29) | the process made an io_uring: what it opens, writes, renames or deletes through it is no system call, so it is in no record, and its files are not copied |
| `fileextractor`, `Offset` (Linux, 2026-12-29) | the copy begins there in the file: what was before it was there before the program added to it. Not there: at the beginning, and what was never written is zeros |
| `fileextractor`, `Reason` `WriteFile over what was written before...` (Linux, 2026-12-29) | the program changed bytes it had written: the copy has the last ones. A file that is cut and written again has a copy for each content |
| `fileextractor`, `Reason` `WriteFile of bytes that changed during the call...` (Linux, 2026-12-30), with `ChangedAt`, `BytesAtCall`, `BytesInFile` | the file got other bytes than were in the program's memory when the write came in: another thread, or another process with the same memory or the same file, wrote there in between. Read from the file's page cache at the return of the write. The copy has the file's bytes, `ChangedAt` is where in the file the first difference is, the two others are up to 32 bytes from there on in hexadecimal. Said once for a copy, which has the file's bytes for each later write too; `dropped[].reason` says it. Not looked at: a file opened with `O_DIRECT` or on an overlay, and a write during which somebody else moved the file's position or added to the file |
| `fileextractor_fail` with an empty `FileName` (Windows), `fileextractor` with a `Reason` `Too many files are open for writing...` (Linux) | more than 16384 files, or 64 MiB of their names, are open for writing at once in the guest. Windows: the ones opened first are taken as they are then. Linux: what is written to those already open goes into new copies |
