# Analysis platform architecture — web tier, job store, and Dom0

**Status: the design record of 2026-08-21, of a platform that has been built and
runs.** It is the third architecture concern alongside `analysis-pipeline.md`
and `networking.md`, not a section of either, and it discharges DRAFT-040 PLAN
step 5.

Read it for why the platform has its shape. It was corrected in place where the
building changed something, each time with a date, and a section still marked
**Candidate** is the design's own sketch: the code in `platform/` is what the API
and the schema are, and `docs/CURRENT-STATE.md` §1.3 is what runs. The object
store was MinIO when this was written and has been **Garage** since 2026-10-02;
where the difference matters, the text says so.

**Decided by the maintainer on 2026-08-21**, in the session that produced
this document:

| Question | Decision | Was |
|---|---|---|
| Object storage | **MinIO on the platform server** (Garage since 2026-10-02) | DRAFT-040 D5, no recommendation |
| Job state and queue | **Postgres for both**, Redis deferred | DRAFT-040 D1, "move off the filesystem" |
| Transport | **Dom0 polls an HTTPS API** | DRAFT-040 D4, "Dom0 dials out" |
| Orchestrator language | **Python** | DRAFT-010, open |

The Redis decision is a *starting point*, not a permanent exclusion — see
"Why not Redis, and what would change the answer".

---

## Why this document exists

Three needs converged on one mechanism, which is the observation DRAFT-040
was written to record: anti-starvation needs a host-global order over jobs,
cancellation needs a queued job to have an id, and the web platform needs
both. DRAFT-040 stopped short of choosing the mechanism. This document
chooses it.

It also supersedes the framing of the process-model question that was being
drafted as DRAFT-041 earlier the same day. That draft assumed the queue would
be an in-process ordered list, and set out to design a config-file
replacement for `dirwatch`'s `argc != 15` contract. With the queue in
Postgres, **the process-model question answers itself**: there is one
orchestrator process on Dom0 because there is one host-global queue and it
does not live on Dom0 at all. The measurement that prompted the question is
still the reason this design has the shape it does — see "Admission".

---

## The two servers

```text
  Browser
     │  HTTPS (session auth)
     ▼
┌──────────────────────────────────┐          ┌───────────────────────────┐
│ Server A — platform (LXC on L0)  │          │ Server B — Xen Dom0 (L1)  │
│                                  │◄─────────│                           │
│   API      (Flask/FastAPI)       │  HTTPS   │   sandboxd  (Python)      │
│   Postgres (jobs, state, queue)  │ outbound │   DRAKVUF, xl, LVM, OVS   │
│   MinIO    (samples + results)   │   only   │                           │
└──────────────────────────────────┘          └─────────────┬─────────────┘
     ▲                                                      │
     └──────── presigned PUT / GET, object-scoped ──────────┘
                                                            ▼
                                        L2 analysis clones (Ubuntu/Android/Windows)
```

**Dom0 opens every connection.** It has no inbound listener, which preserves
DRAFT-040's D4 and the `DRAKVUF_INPUT` posture `networking.md` describes. The
platform server cannot reach Dom0 at all; it answers requests and does not
make them.

> ## SUPERSEDED 2026-08-28 — the platform is a Xen PVH DomU, not an LXC
>
> **The reasoning in this section survives; its conclusion and its cost model
> do not.** Proxmox was erased in the bare-metal migration
> (`docs/runbooks/12-baremetal-trial.md` §A1b), and with it went the L0 that
> could host a sibling container. The platform was rebuilt as a PVH domain,
> `misc/xen-vms/platform.cfg`, argued in full at `platform-domu.md` §A1.
>
> Three things change, and the third is the one that bites:
>
> - **"Their resources come out of L0's budget, not Dom0's" is now false.** A
>   DomU is carved out of the same memory the clone pool draws on. That is why
>   the platform was **halved from 4096 to 2048 MiB**: an LXC's `--memory` was
>   a cgroup *cap* that unused memory stayed available beneath, and a DomU
>   reservation is not. 4096 now costs a concurrent analysis outright.
> - **"Unprivileged, always" no longer applies** — there is no shared kernel to
>   escape into. It is replaced by the PVH choice itself: no QEMU device model,
>   so no `qemu-system-*` process in Dom0's 8192 MiB per guest, which is memory
>   adjacent to the constraint that caps concurrent analyses.
> - **The M8 re-examination below already argued for a VM** — an
>   internet-facing service parsing attacker-controlled bytes on a shared
>   kernel. That is now settled in the direction it predicted, though for
>   migration reasons rather than security ones. **Do not read it as still
>   open.**
>
> The storage bullet is *more* true, not less: see below.

Both were guests on the same host, siblings rather than nested — the platform
in its own domain, Dom0 in another.

### The platform is an unprivileged LXC container, not a VM

Decided 2026-08-21. **Superseded 2026-08-28, see the block above.** Kept
because the argument for putting the safe side somewhere cheap is the argument
that still governs what may run there.

It is proportionate because **the platform never
executes a sample**: that is the asymmetry the whole design rests on, and it
is why Dom0 dials out and never listens. Putting the safe side in a
container buys cheap provisioning, live resize, and snapshots cheap enough
to take before every upgrade.

Three things that follow, and must not be lost:

- **Unprivileged, always.** An LXC shares L0's kernel, so an escape is a
  Proxmox *host* compromise rather than a guest one. A privileged container
  makes that trivial.
- **MinIO needs its own mount point.** An LXC rootfs defaults to 8–16 GB and
  memdumps are large. Sizing the rootfs and hoping is how this fills up
  silently mid-analysis; give the bucket store a dedicated, deliberately
  sized volume.

  **And a dedicated volume is not sufficient — the storage *pool* is the real
  constraint.** Observed on L0 2026-08-22
  (`docs/runbooks/08-deploy-platform-lxc.md` F1): the LVM thin pool carries
  6.35 TiB of provisioned volumes against 1.82 TiB of real storage, with no
  `thin_pool_autoextend_threshold` set. A full pool affects **every** thin
  volume on it, including the Xen L1 VM's disks. So filling the artifact
  store with memdumps can stop the analysis lab — which means the platform
  and Dom0 share a storage failure domain that the trust boundaries below do
  not describe. Isolation of *access* was designed; isolation of *capacity*
  was not, and is unresolved.

  > **Still unresolved after the migration, and the blast radius grew
  > (2026-08-28).** `platform_data` is now a thin LV in **`vg-root/thinpool`**,
  > the same pool that holds the golden images *and every clone snapshot*.
  > Autoextend is configured now, which the Proxmox pool did not have, but the
  > pool still cannot grow past the VG. The shared failure domain did not go
  > away when the container did — it moved one level down and got one tenant
  > bigger.
- **Revisit at M8, when the web tier becomes internet-facing.** Two surfaces
  argue for a VM eventually and neither is urgent now: the API computes
  SHA-256 and runs `libmagic` over attacker-controlled bytes, and an
  internet-facing service on a shared kernel is a weaker posture than the
  same service behind a hypervisor. This is a scheduled re-examination, not
  a known defect — recorded so the choice does not calcify by default.

---

## Submission

Sample bytes never touch the platform server's filesystem.

1. **`POST /api/v1/jobs`** — `{target_os, filename, size}`. The API validates
   `target_os` against the closed enum (`ubuntu`, `android`, `windows`),
   inserts a row at state `received`, and returns `job_id` plus a short-lived
   presigned **PUT** URL for `samples/<job_id>/<filename>`.
2. **The browser uploads directly to MinIO.** The API never proxies sample
   bytes, so a large sample does not occupy an application worker and the web
   process never holds malware in memory or on disk.
3. **`POST /api/v1/jobs/<id>/uploaded`** — the API `HEAD`s the object,
   streams it to compute SHA-256, and runs the type detection. Then it
   applies the admission checks `analysis-pipeline.md` already specifies, all
   before any clone exists:
   - size cap, and the stored size is the declared one → `rejected` / `rejected_size`
   - nothing under the key, as a full store leaves it → `rejected` / `not_stored`
   - empty → `rejected` / `unreadable`
   - detected type contradicts `target_os` → `rejected` / `unsupported_type`

   Passing moves the job `admitted` → `queued`.

   Hashing takes as long as the sample is large, so **no database connection is
   held meanwhile** (audit finding of 2026-12, `routers/jobs.py::_admit`). It
   was, and ten calls of one account took all ten of the pool: the heartbeats of
   running jobs got none, and their leases ran out. What the job's row said
   before is checked again by the write after, which names the state it was
   decided on. And few run at a time (`loading.Gate`): one of a job, two of an
   account (`MAX_ADMISSIONS_PER_TENANT`), six in all (`MAX_ADMISSIONS`). Past
   that the answer is 429 or 503 with `Retry-After`, the job stays `received`,
   and the submit form, `submit.py` and `scripts/bazaar-submit.py` ask again
   without another upload. The limits count in one process, of which the unit
   runs one. A second run reads the same bytes and takes the same places, before
   its job is made, so a refused one leaves none behind.

### Issue #3 is preserved, not reversed

`target_os` still comes from the submitter and is validated against the enum
at the submission boundary. File magic still **reports and never routes** —
it can reject a mismatch, and that is its only authority. What changes is the
carrier: a form field instead of a choice of incoming directory. That
substitution is the one `analysis-pipeline.md` already anticipated:

> The submitting user chooses the OS by choosing where to submit. For the M7
> web platform that is a form field mapping to a directory, validated against
> the enum at the submission boundary, where it is the only untrusted routing
> input in the system.

There is still exactly one untrusted routing input, and it is still validated
against a closed enum at one place.

---

## Queue and admission

### The orchestrator polls with its capacity, not for "the next job"

```text
POST /api/v1/worker/claim
  { worker_id, free_mib, free_vlans, free_slots }
```

The API owns the host-global order and answers one of two ways:

- **A lease** — `job_id`, `target_os`, `sha256`, the submitted filename, a
  presigned **GET** for the sample, and the result upload prefix.
- **A reservation** — `{status: "reserved", blocking_job_id, need_mib}`.
  Nothing is handed out.

### Why that second branch is the whole point

Greedy admission starves the largest clone. When each decision-maker sees only
its own decision, a big job waits for a window that smaller jobs keep
consuming as it frees — and every individual decision is correct while the
aggregate is not.

This was measured on 2026-08-20 against a three-watcher arrangement: 170
consecutive one-per-second admission holds, zero clones, while seven
later-arriving smaller jobs ran to completion. The starved job needed
6294 MiB, which is not a synthetic number — it is `misc/windows.cfg`'s
`memory = 6144` plus a per-host domain overhead. A Windows watcher sharing
this Dom0 with Ubuntu would never analyse anything.

Here there is one place that sees every job, so head-of-line reservation is a
property of a single SQL query rather than a distributed protocol:

```sql
-- Sketch, not tested. The head job either fits or blocks; nothing behind it
-- is handed out while it waits. FOR UPDATE SKIP LOCKED makes the claim and
-- the state transition one transaction, so a job cannot be popped without
-- its state moving.
SELECT id, target_os, required_mib
  FROM jobs
 WHERE state = 'queued'
   AND NOT cancel_requested
 ORDER BY queue_seq
   FOR UPDATE SKIP LOCKED
 LIMIT 1;
```

**Policy: strict head-of-line blocking.** A job at the head that does not fit
blocks the queue until it does. The obvious objection is convoying — one
Windows job stalling a queue of Ubuntu jobs — and the answer is that the wait
is *bounded*: `sandboxd` keeps the 60 s preconfig and 180 s trace guards it
inherited from the C watcher — as configuration now, not compiled in
(`sandboxd/timing.py`) — so running clones release memory on a known ceiling
rather than
never. Backfill (letting a small job run when it provably cannot delay the
reserved job) needs per-OS runtime estimates the project does not have, and
is deliberately deferred rather than approximated.

### Where `required_mib` comes from

The API cannot read Dom0's `.cfg` files, and duplicating the number on the
platform server would recreate exactly the failure `platform.env` exists to
prevent — two files free to disagree, with no loud symptom.

So the orchestrator **registers** it:

```text
POST /api/v1/worker/register
  { worker_id, total_vlans, total_slots,
    pipelines: [ {os: "ubuntu",  required_mib: 4246},
                 {os: "android", required_mib: 4246},
                 {os: "windows", required_mib: 6294} ] }
```

Each number is derived on Dom0 as the `memory` of the template's config
(`state/xen-vms/<os>_sandbox.cfg`, `GUEST_MIB` in `Makefile.local`) plus a
per-host domain overhead — `4096 + 150` for Ubuntu and Android, `6144 + 150`
for Windows. Ubuntu and Android moved from `2048 + 150 = 2198` on 2026-08-29,
when both templates were rebuilt at 4096: Ubuntu because 22.04's desktop idles
near 2 GB and swapped continuously at the old figure, and Android to match.
Windows is still the outlier, which is the reason head-of-line reservation is
not optional — though at 4096 the ratio is now roughly 1.5× rather than 3×.

**The overhead figure is unresolved and must be measured on each host before
it is trusted.** Two observations from the same lab disagree: 112 MiB measured
directly, against ~2063 MiB consumed for a 2048 MiB clone. Neither is wrong on
its face — the measurement methods differ and nobody has reconciled them. Per
the project's standing preference, set the guard above the measured value and
keep both numbers in the comment. A second Dom0 needs its own pass; capacity
is a property of the machine even when the overhead is a property of Xen.

---

## Execution

`sandboxd` downloads the sample from its presigned GET and drives the same
phase sequence, now in-process:

```text
clone → preconfig → trace → collect → cleanup
        (tcpdump spawned for the trace's lifetime)
```

*Written when this was a chain of five shell callbacks that `sandboxd` would
invoke unchanged (`clone.pl` → `preconfig-<os>.sh` → `drakvuf-<os>.sh` →
`cleanup.sh`, with `tcpdump.sh` on a side thread), with C9's arity and order
preserved exactly so no worker script had to change. That compatibility
commitment was kept through the port and then retired: the scripts were
deleted 2026-09-15, and the sequence lives in `sandboxd/stages.py` with the
per-OS argv in `sandboxd/guests.py`. See
`docs/architecture/automation-files.md`.*

`automation/platform.env` stays as it is, still sourced on Dom0 by
`network-setup.sh` and still `${NAME:-default}` so the environment wins. The
per-OS `pipeline-<os>.env` files are gone; their values live in
`sandboxd/config.py` and `sandboxd/timing.py`.

This is the constraint that makes the change survivable. Replacing the
process model *and* the callback contract in one step leaves no working state
to fall back to.

State transitions post as they happen, reusing the machine already specified
in `analysis-pipeline.md`:

```text
received → admitted → queued → cloning → preparing → executing → collecting
                                                                      │
                                                 completed ← cleaning ┘
exits
  admitted           → rejected     admission failed; no clone made
  queued             → rejected     no time, card or capacity left for it; no clone made
  queued             → cancelled    cancelled before a clone existed
  cloning, preparing → cleaning → cancelled
  executing          → collecting → cleaning → cancelled   with what it recorded
  cloning…collecting → cleaning → failed        + failure_stage/failure_reason
  any non-terminal   → cleaning → interrupted   owning process died
```

**A job in `cleaning` ends as well when its last report is lost** (audit finding
of 2026-12). The host sends that one after its heartbeat has ended, so its lease
says nothing then: `TERMINAL_REPORT_SECONDS` (600; sandboxd's own five tries take
318 at most) after it the job is `interrupted`, as one whose host fell silent
earlier. Until then nothing ended it: it stayed in `cleaning` for
good, could not be cancelled, and its running time was counted against the
owner's balance until every submission was refused. A host that starts again
ends its own at once (`reconcile`).

---

## Artifacts and publication

Bucket layout:

```text
samples/<job_id>/<submitted filename>
results/<job_id>/trace.stderr
results/<job_id>/preconfig.log
results/<job_id>/capture.pcap
results/<job_id>/<capability>.json
results/<job_id>/cape_results.json     postprocessing (CAPE); what the job page renders
results/<job_id>/calls.jsonl.gz        the sample's calls, parsed, read a member at a time
results/<job_id>/calls_index.json      where each process's calls are in calls.jsonl.gz
results/<job_id>/trace.log.gz          the raw stream, once processed
results/<job_id>/dumps.zip             memdump output, packed -- or dumps/… raw
results/<job_id>/extracted/…
results/<job_id>/screenshots/NNN.png    the guest's screen, one per 2 s tick (DRAFT-054)
results/<job_id>/screenshots.json      when each frame was taken, and why any is missing
results/<job_id>/manifest.json
```

There is no `trace.log` in the bucket: it is uploaded compressed, as
`trace.log.gz`, once it has been processed (`result-schema.md` §4.1). Jobs from
before 2026-11-10 have the trace split into one log per plugin instead, and
`report.json`, `process_tree.json` and `ttps.json`, which nothing writes now:
the process tree and capa's findings are in `cape_results.json`.

The reserved names, which prefix holds sample-chosen leaf names, and the
envelope every `<capability>.json` shares are specified in
`result-schema.md` §4 (DRAFT-018) and implemented in
`sandbox_platform/manifest.py`.

**Keyed by `job_id`, not by SHA-256.** DRAFT-030 established that identical
bytes submitted under different names are separate runs with separate result
directories, because the submitted name is part of what is being analysed.
`sha256` is an indexed column for search and dedup reporting; it is not the
storage key.

> **Amended 2026-08-24 (#37): presigned POSTs, not PUTs.** DRAFT-044 kept
> artifacts on a presigned PUT because "the size is not knowable in advance".
> It is — `POST /worker/jobs/<id>/artifacts` runs *after* the trace, when the
> files are on Dom0's disk — so an unbounded write capability was being issued
> for no gain. The worker now declares each size and the API binds it into the
> policy, the same arrangement the browser upload has had since #36.
>
> **What bounds a job's total is `MAX_JOB_RESULT_BYTES`, not the bucket
> quota.** Measured 2026-08-24: MinIO accepted 3 MiB into a 1 MiB quota and
> refused only ~45s later, because quotas are enforced against usage
> statistics a background scanner refreshes rather than at write time. The
> quota is the store-wide backstop; the per-job budget in `jobs.results_bytes`
> is the prompt one, charged when a ticket is minted because the API is not in
> the upload path and that is the last moment refusing prevents anything.

Artifacts upload **directly to MinIO** via presigned POSTs requested from the
API — never through the API itself. Then one terminal call:

```text
POST /api/v1/worker/jobs/<id>/complete   { manifest, score?, recording_incomplete? }
```

`score` (2026-11-14) is CAPE's malscore and its word, `{malscore, malstatus}`
(and `incomplete`, below),
which sandboxd reads out of the run's `cape_results.json`
(`sandboxd/postprocessing/report_facts.py`) for the jobs row the history list
reads (0014). Optional: a run without a report sends none, and so does a
sandboxd from before the field. `platform/backfill_scores.py` fills the rows
of runs completed before it from their stored reports.

CAPE names a verdict for executables alone. A script, a document or an archive
arrives with a score and no word, and the row keeps it so; every reader (the
history, its verdict filter, the report and the API) gives it the word an
executable has in that range: Malicious from 7, Suspicious from 4, Clean under
that (`sandbox_platform/verdict.py`, 2026-12-28).

**A run of which only a part was recorded is never Clean** (2026-12-31).
`recording_incomplete` says that something is missing in the recording itself:
DRAKVUF or the packet capture ended badly or early, the run was ended on request
or at a limit, the sample was not seen to start, or a process of it that was still
running has no dump. `result-schema.md` has
the rule, at `incomplete[]`. Where such a run would be Clean or Undetected, its
word is **Incomplete**: in the row, the API, the history with its filter, and on
the page. Malicious and Suspicious stay, since they were found in what there is,
and `recording_incomplete` is beside them in all four. The number stays too.

| Host | Platform | What happens |
|---|---|---|
| before | from 0025 on | no field comes: `/complete` reads the manifest's notes (`drakvuf exited …`, `the sample was not seen to start`, `not complete: the trace …`; `host_text.recording_incomplete`). A missing dump is in no note, and stays unsaid |
| from 2026-12-31 on | before | the field is ignored. The host never sends the word Incomplete, which such a platform would refuse: it sends the number without a word, and the history shows that number's word. Beside it is `score.incomplete`, which such a platform ignores and one from 0025 on reads as that word. The number alone would not do: 3.96 is Clean where CAPE says so, and Suspicious without a word, because it is shown as 4.0 |

So update the platform first. `0025_recording_incomplete.sql` does once for the
jobs there are what `/complete` does for a host from before, and changes nothing
else of them.

The job is not `completed` until that row lands. A half-uploaded result set
is therefore never served as finished, which closed the atomic-publication
`KNOWN GAP` DRAFT-018 used to carry: publication becomes a single
committed row rather than a directory that readers might catch mid-write.

---

## Status, history and cancellation

The browser reads `GET /api/v1/jobs/<id>` for polling, or subscribes to
`GET /api/v1/jobs/<id>/events` for server-sent events backed by Postgres
`LISTEN`/`NOTIFY`. History and search are ordinary queries against the jobs
table — which is the property a queue-only store would not have given.

**What one caller can hold open is bounded**, because the same process takes
Dom0's heartbeats and a lease lasts 120 s. The streams have the two limits in
the route table; every connection has the listener's own
(`platform/sandbox_platform/server.py`, two flags in the `sandbox-api` unit):
1024 in all, 10 s for the TLS handshake, 30 s for a request to arrive, 120 s
for a client to read. At 1024 the connection that has kept the server waiting
longest is closed, so silent connections cannot keep a heartbeat out. The
numbers are in `config.py`.

**A request body has a limit** (`app.BodyLimit`, 2026-12-24): 64 KiB, answered
with 413 before any of it is kept. FastAPI reads the body before it runs the
credential check, so without the limit whoever reached the port chose how much
memory the service used. A worker may send 4 MiB (`/complete` names up to 1,024
artifacts), only with a declared length and only once its credential has been
looked up. A frame of the live console is at most 1 MiB (`--ws-max-size` in the
unit). Settings: `MAX_REQUEST_BODY_BYTES`, `MAX_WORKER_BODY_BYTES`.

**And so has what the bodies become.** FastAPI also decodes before it checks,
and 64 KiB of nested lists are 3 MiB of objects: 200 such requests without an
account took 600 MiB. So of the bodies over 4 KiB, 16 are worked on at a time
(`MAX_LARGE_BODIES`) and the rest wait as bytes; a login or a click is far
smaller and never waits. A place is given back when the answer begins, so an
event stream or a download that came with a body keeps none. A refusal does not
keep the body either
(`app._letting_go`), and a 422 names the field without repeating the input.
`logout` and `refresh` read no body: what a client sends them is thrown away as
it arrives, for `REQUEST_TIMEOUT` seconds at most.

Cancellation splits on whether a clone exists:

- **`received` / `admitted` / `queued`** — a single `UPDATE` to `cancelled`.
  No clone was ever made, so there is nothing to tear down.
- **`cloning` … `executing`** — set `cancel_requested`. The orchestrator sees
  it in its next heartbeat response and tears down through its own cleanup
  stage, passing through `cleaning`. A trace or a postprocessing pass that is
  under way is interrupted, and killed if it is still there one heartbeat
  later. The heartbeats go on until the clone is gone, so the job ends as
  `cancelled` and not, its lease run out, as `interrupted`.

**Asked for while the sample runs, it keeps the results** (2026-12-28): the
trace has 30 s to finish instead of one heartbeat, and what was recorded is
postprocessed, uploaded and reported through `/complete` with
`"state": "cancelled"`. This is what the job page's **Terminate** button does.
Both halves are needed. With a `sandboxd` from before it the button stops the
VM and the job has no results; with a platform from before it there is no
button, and a run cancelled through the API is recorded as `completed`, with a
note in its manifest.

The first case is the acceptance test DRAFT-040 named, and it is worth being
precise about why it was hard before: today a queued job is *a file in a watch
directory plus a worker spinning inside an admission loop*. It has no id and
no field to set, so cancelling it is unexpressible rather than merely
unimplemented. Here it is one row.

---

## Security posture

### What Dom0 holds

**One scoped API token**, valid only for `/api/v1/worker/*`.

**No credentials of the object store, ever.** Every object access is a presigned URL scoped
to a single key with a short TTL, issued by the API for a job Dom0 currently
holds a lease on. A sample that escapes into Dom0 therefore cannot enumerate
the bucket, read another job's artifacts, or reach the job history.

This is the concrete benefit of choosing the HTTPS API over letting Dom0
speak to Postgres directly. The database is reachable only by the API
process, so the blast radius of a compromised Dom0 is the set of jobs it is
currently leasing.

### What the API holds — and what it deliberately cannot do (#37)

**One key of the object store, and it can do more than the API needs.** Garage
has no policy language: a key that may read a bucket may list it, and one that
may write to it may delete and copy its objects. What keeps the API's key to
fetching and uploading is nginx in front of the store
(`platform/garage/objects.conf`), which refuses the other requests before any
signature is looked at.

| Request | Through the front, from the network | On the platform itself, at Garage's loopback port |
|---|---|---|
| List the bucket | refused | **allowed** |
| Delete an object | refused | **allowed** |
| Copy an object | refused | **allowed** |
| Change the bucket's CORS or lifecycle | refused | refused: the key is not the owner's |

**So whoever takes the platform has the bucket**: they can enumerate the live
malware in it and destroy every result. From the network, a leaked presigned URL
or the key itself does neither. The measurement, and what closing the gap would
take, is FINDING D-2 in `platform/garage/README.md`;
`platform/garage/conformance.py` asserts the front's half at the end of every
`make web_sandbox`, and `platform/tests/test_object_front.py` in CI.

**Nobody sends the store a form without a ticket** (2026-12-30). Garage reads a
form before it can check who signed it, and one of 1.7 MB with 30,000 tiny fields
ends the process, so anybody who reached the front could stop the store. Every
upload URL now carries a hash over its job and its end that nginx checks before
it passes anything on (`sandbox_platform/upload_ticket.py`, `objects.conf`), made
with a key both derive from `S3_SECRET_KEY`. It is not the authorisation: the
signed policy in the form still says which key and how many bytes. What is left:
an account gets tickets, and can send such a form with one. The store is back
after a few seconds, and nginx's log names the job. If it is memory such a form
takes, the store's unit ends at 1 GiB (`MemoryMax`), and the database and the API
beside it go on. The API and `objects.conf` have to be deployed together.

**What one client can hold open is limited in nginx** (2026-12-29), because the
pages, the store and Dom0's uploads share it, and the store reads an upload
before it can check a signature: eight uploads at a time for one client and 64
for everybody behind the front or the tunnel together (`objects.conf`), 256
requests of any kind for one address (`automation/web-front.conf`), 429 past
them; and no body larger than the largest thing that is stored. Dom0 comes to
the store's own port and has 64 uploads of its own, of which it uses one for
each job it is collecting. What is left: nginx has no limit for how long one
upload may take, so eight clients with a ticket that send slowly can keep others
from uploading, though not from the pages or Dom0 from its work. Raising
`MAX_SAMPLE_BYTES` or `MAX_ARTIFACT_BYTES` means raising `client_max_body_size`
in the two files.

Until 2026-10-02 the store was MinIO, whose policy for the service account
(`platform/minio/api-policy.json`) withheld `s3:ListBucket` and `s3:DeleteObject`
from the credential itself, and a platform compromise could do neither.

**Retention is decided, provisionally: 30 days, lifecycle expiry over the whole
bucket.** Not object-lock retention, which is the opposite — it *prevents*
deletion and would have made this decision unmakeable later. Not split by
prefix either: `results/<job_id>/extracted/` is malware too, and S3 lifecycle
prefixes are literal rather than globs, so `results/*/extracted/` cannot be
expressed and a longer results period would outlive the sample it came from.

This bounds DRAFT-022's exposure, which unbounded retention did not: pcaps
carry third-party traffic and memdumps carry whatever was in guest memory.

**A job row outlives its objects**, and the API knows it: past the window
`GET /jobs/{id}` returns `artifacts_expired` and mints no URLs, rather than
handing out download links for objects the store removed. The manifest still lists
what the run produced, so "collected a trace, and it is gone" stays
distinguishable from "collected nothing".

### Why there are no VLAN or memory lease files

DRAFT-040 recorded that VLAN leases and memory reservations should sit on
`flock`, because their requirement is **release on process death, and only on
death** — a TTL plus heartbeats would reassign a stalled-but-alive watcher's
VLAN while its clone was still running on that segment.

**That reasoning was about coordinating three watcher processes, and this
design has one.** With a single `sandboxd` owning every clone on the host,
VLAN and slot allocation is an in-process table behind a mutex. There is no
second process to coordinate with, so there is nothing for a lease file to
mediate. Building one anyway would be machinery with no contention to manage.

The underlying principle is kept, and is better served than `flock` served it:

- **A single-instance guard on the daemon**, not per-resource leases. Two
  `sandboxd` processes on one Dom0 is the only way the old collision returns,
  and one lock prevents it.
- **Startup reconciliation, not timeouts.** On start, `sandboxd` enumerates
  live domains and interfaces from `xl list` and `ip link`, rebuilds its
  allocation table from what actually exists, and declares the live job ids to
  the platform via `POST /api/v1/worker/reconcile` before accepting work.
  Reading the real state is strictly stronger than inferring it from whether a
  lock was released.

### The database lease is a different object

`lease_owner`/`lease_expires_at` in the jobs table govern **job record
ownership**, not a physical resource. A lapsed heartbeat marks a job
`interrupted` so it stops occupying the queue; it does not free a VLAN, and
nothing on the platform server can free one — the platform has no idea what a
VLAN is.

This distinction is worth stating plainly, because "the reservation must
survive a stall, so never use a TTL" and "the job lease expires on a TTL" look
contradictory and are not. The resource is reclaimed by reading Dom0's actual
state; only the *bookkeeping* expires.

### Untrusted input

The admission check rejects only `/` and control characters in a submitted
filename, so `"`, `$`, a backtick and `;` are all admissible — and
all are live inside a double-quoted guest shell word. Two consequences:

- **Everything `CLAUDE.md` says about never splicing an untrusted filename
  into a guest shell string still applies**, and applies *earlier* than
  before: the name now round-trips through a database and a JSON payload
  before reaching the guest, instead of living only in a worker struct. In
  Postgres it is data in a parameterised query. In the orchestrator it is a
  Python string passed as an `argv` element, never formatted into a command.
- **The name is also rendered in a browser.** That is new attack surface this
  design introduces and the current system does not have. Escape on output;
  do not sanitise on input, because the submitted name must reach the guest
  byte-exact — extension dispatch and `argv[0]` self-checks are real evasion
  surface, which is why DRAFT-030 stopped naming the guest file after its
  hash.

### Trust boundaries, stated

> ## REVISED 2026-08-28 — the migration inverted the Dom0/platform relationship
>
> **This is the most consequential thing the bare-metal migration changed, and
> it is not a tense correction.** The table below was written when Dom0 (a
> Proxmox VM) and the platform (a Proxmox LXC) were **siblings**: neither
> contained the other, and L0 mediated between them. That is no longer the
> shape.
>
> **Dom0 is now the physical host, and the platform is a DomU running on it.**
> The platform sits *below* Dom0 in the hierarchy rather than beside it, and
> the consequences follow from Xen's architecture rather than from any
> configuration choice:
>
> - **A compromised Dom0 owns the platform outright.** Dom0 is the privileged
>   domain: it can `xl save platform` and read Postgres straight out of the
>   memory image, or simply mount `/dev/vg-root/platform` and
>   `/dev/vg-root/platform_data`. Both are LVs in Dom0's own volume group.
> - **So the "Dom0 → platform" row below is no longer a containment
>   boundary.** The scoped token is still worth having — it is what
>   limits a compromise of the `sandboxd` *process* short of root — but it
>   does not survive Dom0 root, and it must not be cited as though it does.
> - **The "Dom0 → L0" row describes a boundary that no longer exists.** There
>   is nothing beneath Dom0 to escape into. A Dom0 compromise is a bare-metal
>   compromise of the whole lab, immediately.
> - **The one thing that still holds is the CA.** Its signing key is on neither
>   machine: `make web_sandbox` destroys it on the platform once the
>   certificates are issued, and the copy of this deployment's is on the
>   operator's workstation (`tls/README.md`, Custody). It is the only secret in
>   this system that a full host compromise does not reach.
>
> **What this does not mean.** The design is not broken — a sandbox host with
> hypervisor privileges over its own control plane is a normal shape, and the
> alternative (platform on separate hardware) is a real option with real cost.
> What is required is that the document stop claiming a boundary it no longer
> has. The revised table is below; the original is kept beneath it because the
> reasoning about *why* each boundary mattered is still the reasoning.

| Boundary | Holds | If it falls |
|---|---|---|
| L2 clone → Dom0 | Xen guest isolation, altp2m, per-VLAN network isolation | **Attacker gets the whole lab.** Dom0 is the metal, and the platform is its guest |
| Dom0 → platform | **Nothing, against Dom0 root.** Dom0 is the platform's hypervisor and owns its disks | Job history, artifacts, the object store's key, the API's TLS key |
| `sandboxd` → platform | The host's worker token, over TLS that authenticates the platform only (mutual TLS until 2026-09-15) — least privilege, **not containment**, and the one factor on the LAN | A compromise of the daemon short of root, or anyone on the LAN with the token, can update job state and upload artifacts; it cannot read the DB or enumerate the store |
| Platform → CA | **The signing key is not on this machine** | Nothing: a full host compromise cannot mint a certificate that Dom0 or a browser would believe |
| Browser → API | The platform's own sessions since 2026-09-15 (Cloudflare Access, JWT `iss` + `aud` verified, before), through nginx on 443 or the tunnel | Ordinary web auth surface |
| Visitor without an account → the analyses | The same predicate, which gives a visitor the published analyses younger than `RETENTION_DAYS`, and routers that are closed to one unless named otherwise (`auth.reader_identity`) — see below | Whoever reaches the site reads private analyses |
| Browser user → another browser user | **One SQL predicate**, `auth.visible_to`, in the WHERE clause of every browser read (#40) | One user reads, cancels and streams another's analyses, samples and extracted payloads included. Deployed 2026-09-10 — see below |
| Platform → internet | Outward only with the Cloudflare Tunnel; TCP 443 inward where the operator forwards it instead (`automation/web-front.conf`) | M8 |

**The browser-to-browser row has been on the deployment since 2026-09-10**
(runbook 16, migrations 0007 and 0008). EVIDENCE 12-13 there has the operator's
answers for two identities: the other's job is a 404, before publication and
after it is withdrawn. They are typed in, without a date or pasted output, and
they are about HTTP reads and publishing; the event stream and the console socket
rest on `platform/tests/test_tenancy.py`.

The three gaps listed here on 2026-09-05 have since closed,
and are recorded because the shape of each answer matters:

- **Browser routes bound loopback** — decision 3, deployed 2026-09-06
  (`platform-domu.md` §E4a) and **reversed 2026-09-10**, because the console dials
  the same listener from Dom0. The browser routes are on the LAN address, and
  the platform's own sessions are the gate. The mutual-TLS listener that also
  served them went on 2026-09-15.
- **Publishing exists** — 2026-09-06, migration 0007. Owner-only, after the
  fact, and gated on `owner = %s` rather than on `visible_to`, which is
  reflexive: once a job is public every caller is inside that predicate, so a
  write gated on it would pass control to everyone the last write admitted.
- **The quota exists** — 2026-09-07, migration 0008. A prepaid balance in
  `tenants`, drawn down when a job reaches a terminal state having had a
  clone. It bounds analysis time and not storage, which has limits of its own
  (`queries.STORED_BYTES`, `routers/jobs.py::_room_for_sample`): a tenant has at
  most `MAX_UNRUN_SAMPLE_BYTES` (20 GiB) of samples without a completed run, and
  `MAX_STORED_BYTES_PER_TENANT` (300 GiB of the bucket's 400) of samples and
  results in all, both inside the retention window and in declared sizes. Past
  either a submission is a 429, and past the second what is still queued is
  refused with `no_storage`. Until 2026-12-29 a sample stopped counting when a
  host claimed its job, so runs that failed in seconds filled the store for
  almost nothing, and results had a limit for a job and none for a tenant.
  Past `MAX_UNRUN_JOBS_PER_DAY` (1000) jobs that were cancelled or refused before
  a host had them, a tenant waits as well: they cost nothing and their rows stay.
  An upload that was never admitted is emptied after a day
  (`maintenance.expire_uploads`) and then counts no more. One that is not there
  yet goes on counting, and is looked for every day until the retention has
  passed: a slow enough body arrives after any sweep.
  A submission, and "Run again", is refused (402) when the balance does not
  cover more than the owner's unfinished jobs, each counted at the trace it
  asked for plus `RUN_OVERHEAD_SECONDS` (60), twice for a second pass
  (2026-12-24, `routers/jobs.py::_time_for_run`). Until then only finished jobs
  counted, and one second bought any number of 20-minute runs. An account may
  still overdraw by one job, and by what its jobs take beyond the estimate.
  **The balance is looked at again before every claim** (2026-12-29,
  `queries.REFUSE_STALE`): when what the owner's jobs have really used, those
  under way included, has reached it, the ones still queued end as `rejected`
  with `no_balance`, and the job page says so. Until then sixty one-second
  traces were admitted on one hour and all of them ran, however long the first
  ones took. The overdraft is now what the jobs already running take. The same
  statement refuses a queued job whose card (`no_gpu`) or whose host large enough
  (`no_capacity`) is gone; those waited for good, the second at the head of
  everybody's queue.

**A visitor without an account may look around** (2026-12-28, in the repository
and not deployed). `/` leads them to the history instead of the sign-in page;
they see published analyses, open the report and its screenshots, and can sign
in. Three limits:

- **Nothing older than `RETENTION_DAYS`**, the age at which the store deletes a
  run's files. With an account the old rows stay, as before.
- **No downloads, no submission, no account page, no JSON API.** Those ask to
  sign in. A download is live malware, and what was published before this was
  published to the accounts.
- **A job they may not see asks them to sign in**, whether it is private, too old
  or never existed. A session lasts an hour, so it may be their own.

**What the analysis host says in its own words is for the job's owner**
(2026-12-29, `sandbox_platform/host_text.py`). A failure of Dom0 is reported with
the command, its arguments and its output, which name paths, volumes and
interfaces. Any other reader of a published job, with an account or without, gets
a sentence for the kind of failure in `failure_reason`, no `queue_reason`, no
`interface` in `egress_applied`, no `notes` in the manifest, and of an exception
in the report's `incomplete` or `scan_error` its name. What is let through is
listed there; an unknown text is not. The codes the platform writes itself
(`no_gpu`, `lease_expired`) are for everybody. `second_run_of` is the owner's
too: only an owner makes a second run, so the id names another job of the same
one (`routers/jobs.py::_redact_foreign_owner`). **Not covered: the artifacts.**
`cape_results.json` and `trace.stderr` are downloaded as the run left them, by
every account.

Until then publishing meant "readable by every account", so whatever is public
when this is deployed becomes readable by everybody who reaches the site. All
visitors together count as one tenant for the event streams, and as one caller
where reports are read.

**A report or an index is read once and kept, two reads at a time over all
callers and one of a caller** (`loading.shelf`). Twelve more requests wait up to
10 s, six of one caller, and past that the page says that the server is busy.
Until 2026-12-29 the shelf did not know who asked: fourteen requests of one
visitor were both reads and every place to wait, and no account could open a
report that was not kept already.

**A page or a search of the calls and the timeline is not kept, so it has a
limit of its own** (audit finding of 2026-12, `loading.members`): four at a time,
two of one caller, a few more wait up to 10 s, and past that the answer is 503
with `Retry-After`. All visitors without an account are one caller here, so
together they leave two places for the accounts. A search goes through 256
members of the log a request at most, one at a time and none behind the match,
in either direction. Until then a search upwards parsed
everything it had read before it looked at the first row, and nothing limited
how many did.

One boundary the same migration moved: **`jobs.owner` is NOT NULL**, so there
is no longer an ownerless shared pool. The `owner IS NULL` arm of
`visible_to` survives as unreachable code, and that constraint is the only
thing holding it empty.

<details>
<summary>The pre-migration table, kept for its reasoning</summary>

| Boundary | Holds | If it falls |
|---|---|---|
| L2 clone → Dom0 | Xen guest isolation | Attacker gets Dom0: one scoped API token, current leases only |
| Dom0 → L0 | Proxmox VM isolation, plus firewall rules denying Dom0 the internal network | Attacker gets the Proxmox host and everything on it, platform container included |
| Dom0 → platform | Scoped API token over mTLS | Attacker can update job state and upload artifacts; cannot read the DB or enumerate MinIO |
| Platform container → L0 | Unprivileged LXC, **shared kernel** | Attacker gets the Proxmox host. Weaker than a VM boundary by construction — the reason M8 revisits it |
| Browser → API | Session auth | Ordinary web auth surface; M8 owns multi-tenancy |
| Platform → internet | Out of scope here | M8 |

The first two rows are why the items the maintainer parked on 2026-08-21 —
verifying a sample cannot escape the Xen L2 guest, and Proxmox firewall rules
blocking Dom0 from the internal network — are prerequisites for this design
being worth its security claims, not independent hardening. **Neither is
designed here.** They are named so the dependency is visible.

The firewall work matters more with the platform in a container than it
would with a VM: Dom0 and the platform are both guests of the same L0, so
"Dom0 reaches only the API" has to be *enforced* at L0 rather than inferred
from the fact that nothing routes between them today.

</details>

**What survives from that reasoning:** the first row is now the *only* row that
separates a sample from everything else, which makes "a sample must not escape
the Xen L2 guest" more load-bearing than it was, not less. It is still
untested.

---

### Accounts and sessions

The platform issues its own credentials since 2026-09-15 (DRAFT-061; the
deployment is runbook 17). The reasons for each piece are in the docstrings of
`platform/sandbox_platform/{credentials,sessions,throttle,telegram}.py` and
`routers/auth.py`; this is what holds between them.

**A sign-in is two cookies, and both end together.** The access token goes out
with every request and lives an hour, the refresh token goes to one route and
lives a day. The refresh token is a row. The access token is not stored: it
carries the generation its owner's sessions were in when it was issued
(`identities.session_generation`), and every request compares the two
(`auth.live_claims`), one lookup by primary key. Signing out, a new password
(from the reset route or from `create_user.py`) and turning the second factor on
begin the next generation in the transaction that revokes the refresh tokens, so
a copied cookie is refused by the next request. The browser that turned the
factor on gets new cookies in the answer. **Signing out therefore signs out every device of the
account, at once.** Until 2026-12-29 the others stayed for up to an hour. A
token issued before that date names no generation and counts as the first, so
the change signed nobody out.

**A stranger's wrong passwords do not keep the owner out of a browser they have
used.** Attempts are limited by source, and by the address they name, and five
wrong ones lock the account for five minutes, for every source: that is what
stops guessing from many machines, and by itself it let anybody who knew an
address keep its owner out for good. A complete sign-in therefore leaves a third
cookie, `sandbox_device` (180 days, sent to the login route only, ended by a new
password). It opens nothing: a sign-in that shows it is counted by that browser
and not held to the lockout. A browser the account has not used is still locked
with everybody else. Its way in is a reset, which has limits of its own that one
source cannot use up, and which makes the browser known (by API only so far:
no page offers one).

**Guesses at the second factor have a budget of their own.** The lockout forgets
after five minutes and at every sign-in of the owner, which suits typing errors
and let whoever knew the password try 860 codes a day. Wrong codes after the
right password are counted for 30 days, and after `MAX_WRONG_CODES` (50) only a
recovery code or a new password signs in. Each is a warning in the log with the
account's id: the owner mistyped, or somebody else has the password.

**What takes the second factor away asks for it.** Turning it off, and issuing
new recovery codes, take the password and a code: the authenticator's, or a
recovery code that was not used. Until 2026-12-29 the password was enough, which
is what somebody has whom the factor is there to stop. Both use the login's own
check, so a code is good once over all three and a wrong one counts in the same
30 days. A new password removes no factor, neither from the reset route nor from
`create_user.py`. For somebody who has lost the authenticator and the codes there
is the operator, and no page: `create_user.py --remove-second-factor` (since
2026-12-30), which also ends the account's sessions. `docs/TROUBLESHOOTING.md`,
"An account's authenticator and recovery codes are both gone", has what to make
sure of first.

**Turning it on takes the owner's word from Telegram, where that can be had**
(since 2026-12-29): when `TELEGRAM_BOT_TOKEN` is set and the account has a
Telegram account, starting an enrolment sends one message with a code, and
`POST /auth/totp/confirm`, the one place that turns the factor on, asks for it
beside the authenticator's. Whoever held a session and the password could
otherwise turn it on with an authenticator of their own, which no new password
removes. A message that Telegram does not take changes nothing, and five an hour
are sent. **Where nobody can be asked the password is enough**, by the owner's
decision: no bot, or an account made without `--telegram-id`. That is every
account of the deployment as of that date, so the gap is open there until it has
a bot. `REGISTRATION_OPEN` plays no part in it. `GET /auth/totp/status` says as
`needs_telegram_code` which of the two holds.

**A reset code is good for the Telegram account it was sent to and for the
password it was asked under.** It stops working when the link changes and when
the password does, so an older code cannot undo a reset, nor a stranger's the
operator's `--unlink-telegram`.

**A session can be renewed for 30 days** (`SESSION_MAX_DAYS`), counted from the
sign-in and not from the last renewal. No page renews one: a browser is asked to
sign in again after the hour of its access token.

One case leaves access tokens to their hour: a refresh token presented twice
ends its own chain and not the owner's other sessions, and which access tokens
belong to that chain is not recorded.

---

## API surface

Candidate. Names and shapes are the design's, not an implementation's.

**Browser, session auth:**

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/jobs` | Create; returns `job_id` + presigned PUT. Optional `drop_location` (a key), `drop_subdir` and `arguments` — `sandbox_platform/launch.py`, checked again by sandboxd before cloning. Optional `second_pass` (a strict boolean, migration 0015): the sample is traced again with hooks on what the first run's memory showed, `sandboxd/stagehints.py` |
| `POST /api/v1/jobs/{id}/second-run` | The owner only. A new job that runs a completed job's sample again, with hooks on what its memory showed: the sample is copied inside the store, the options are the first job's, `second_run_of` names it, and the host is leased `hints_url` (the first job's `hints.txt` artifact). 409 without that artifact, 410 once retention took the sample. The report's "Run again with unpacked code hooked", in the Memory and Dropped tabs; the submit form has no such option. Optional body `{"timeout": seconds}` (the submit form's bounds), the first job's otherwise. 429 and 503 as for `uploaded`, and then no job was made |
| `POST /api/v1/jobs/{id}/uploaded` | Admission checks; `queued` or `rejected`. 429 while this job or `MAX_ADMISSIONS_PER_TENANT` (2) others of its owner are being admitted, 503 past `MAX_ADMISSIONS` (6) over all tenants, both with `Retry-After`: the job is as it was, ask again |
| `GET /api/v1/jobs` | History, filter and search |
| `GET /api/v1/jobs/{id}` | Status, manifest, artifact download links |
| `GET /api/v1/jobs/{id}/artifacts.zip` | Every artifact, one encrypted archive. 429 past `MAX_DOWNLOADS_PER_TENANT` (8) of one caller under way at once, 503 past `MAX_DOWNLOADS` (24) over all, both with `Retry-After` |
| `GET /api/v1/jobs/{id}/artifact.zip?name=` | One artifact, encrypted. The same limits, counted together |
| `GET /api/v1/jobs/{id}/screenshot?name=` | One screenshot frame, as `image/png` — the one artifact served raw, see below. `MAX_FRAMES_PER_TENANT` (128) and `MAX_FRAMES` (384) |
| `GET /api/v1/jobs/{id}/events` | SSE, backed by `LISTEN`/`NOTIFY`. 429 past `MAX_EVENT_STREAMS_PER_TENANT` (32) open at once, 503 past `MAX_EVENT_STREAMS` (256) over all tenants; the job page then asks every 15 s instead |
| `POST /api/v1/jobs/{id}/cancel` | Cancel: at once while no VM exists, else a request the host takes with its next heartbeat. The job page's Terminate button |

Of these, `screenshot` and `events` also answer a visitor without an account, for
a published job within retention: the job page needs them.

> **Amended 2026-08-27 (code review): artifacts leave wrapped, not raw.**
> `GET /api/v1/jobs/{id}` used to mint a presigned GET per artifact, pointing
> the browser straight at MinIO. The artifacts tab told operators the download
> was a ZIP with the password `infected` — the convention that stops a browser,
> an OS or a scanner acting on the bytes — and nothing anywhere implemented it,
> so an analyst clicking a file recovered from `extracted/` received a live
> executable.
>
> The two routes above do the wrapping, so the API is deliberately in the data
> path here even though `objects.py` avoids that everywhere else: MinIO serves
> what it stores, so this is the only place the packaging can happen. Nothing
> is buffered or written to disk — `packaging.stream` and `objects.chunks` are
> both generators, which keeps the property `objects.inspect` states about
> samples. The password is packaging, not confidentiality; `packaging.py` says
> so at length.
>
> **Amended 2026-11-14: AES-256, written by stream-zip.** The hand-written
> ZipCrypto writer was replaced by the stream-zip library (operator): same
> streaming, every entry Zip64 (so no per-artifact size ceiling), AES in C.
> The cost is that Windows Explorer, macOS Archive Utility and `unzip` cannot
> open the archives; 7-Zip, WinRAR, The Unarchiver and `7z` can, and the
> Artifacts tab says so.
>
> **Amended 2026-10-30 (DRAFT-054): one narrow exception, for display.** The
> Screenshots tab is a strip of `<img>`, and an `<img>` cannot load a ZIP, so
> `/screenshot` serves frames raw. Only a manifest-declared
> `screenshots/<digits>.png` whose bytes begin with the PNG signature is
> served, with `nosniff`, a sandboxing CSP and a filename built from the tick.
> **Downloading a frame is still wrapped** (`artifact.zip`). The full argument
> is in `docs/architecture/screenshots.md` §2.2.

**Worker, scoped token, Dom0 only:**

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/worker/register` | Announce pipelines, `required_mib`, VLAN/slot totals |
| `POST /api/v1/worker/reconcile` | Startup sweep against `xl list` |
| `POST /api/v1/worker/claim` | Capacity in; lease or reservation out |
| `POST /api/v1/worker/jobs/{id}/state` | Transition, with `queue_reason`/`failure_*` |
| `POST /api/v1/worker/jobs/{id}/heartbeat` | Keepalive; response carries `cancel_requested` |
| `POST /api/v1/worker/jobs/{id}/artifacts` | Request presigned PUT URLs |
| `POST /api/v1/worker/jobs/{id}/complete` | Manifest and score; terminal state: `completed`, or `cancelled` when the host says so |

---

## Schema sketch

Candidate. One table carries the state model; the fields are the ones
`analysis-pipeline.md` already names.

```text
jobs
  id                 uuid primary key
  created_at         timestamptz
  updated_at         timestamptz
  owner              text        -- reserved, M8
  visibility         text        -- reserved, M8
  target_os          enum(ubuntu, android, windows)
  submitted_filename text        -- data only; never interpolated anywhere
  sha256             text  indexed
  size_bytes         bigint
  detected_type      text        -- advisory; reports, never routes
  type_identifiers   jsonb
  state              enum(...)   -- the state machine above
  queue_seq          bigserial indexed   -- host-global order
  required_mib       integer
  queue_reason       text
  failure_stage      text
  failure_reason     text
  cleanup_status     text
  attempt            integer
  cancel_requested   boolean
  lease_owner        text        -- worker_id
  lease_expires_at   timestamptz
  clone_domain       text        -- nullable; reconciliation key
  vlan               integer     -- nullable; recorded, not authoritative
  manifest           jsonb       -- nullable until complete
  malscore           real        -- nullable; 0 to 10, from /complete (0014)
  malstatus          text        -- nullable; enums.MalStatus (0014, 0025); read through verdict.py
  recording_incomplete boolean   -- a part of the run was not recorded (0025); never beside Clean or Undetected
```

`vlan` and `clone_domain` are **recorded for diagnostics and reconciliation,
not authoritative**. The authority is Dom0's live state — `xl list`,
`ip link` — and a row disagreeing with it is stale, not binding.

---

## Why not Redis, and what would change the answer

Redis was considered and deferred rather than rejected. The pros are real:
`rq-dashboard` for operational visibility, ready-made retry semantics, and a
natural home for sessions, rate limiting and caching. It is also what
`drakvuf-sandbox` uses — though *how* they use it has still not been read
from source, so that remains a weak signal (DRAFT-040 PLAN step 2 is owed).

It was deferred for one reason that outweighs those: with the queue in Redis
and the status in Postgres, **claiming a job and transitioning its state stop
being one transaction**. That is the classic double-run and lost-job bug, and
worse here, cancelling a queued job becomes two writes across two stores with
no transaction — the single operation this whole design is measured against.

One argument that is often made for Redis and does **not** apply: absorbing
high-frequency status writes. At one Dom0, at most eight concurrent clones,
and a state change every few seconds, Postgres will not notice.

**What would change the answer:** web-side background work that is not
analysis — report rendering, retention sweeps, enrichment lookups,
notifications. When that appears, Redis becomes additive rather than a
redesign, precisely because the HTTPS API already isolates Dom0 from the
store. Adding it then costs a new component; adding it now costs the
correctness property above.

---

## What this changes in `automation/`

Nothing yet — this document builds nothing. What it *implies*, for the
implementation issues that follow:

- **`dirwatch.c` is replaced by `sandboxd`, in Python.** This settles
  DRAFT-010's open C-vs-Python question. The work is now HTTP, database and
  S3 calls, retry and backoff, a state machine and cancellation — libraries in
  Python, hand-written in C. `dirwatch`'s thread pool and `inotify` watcher
  are most of what is lost, and `inotify` stops being how jobs arrive.
- **The five worker scripts are untouched.** C9 holds. *(Held through the
  port, then retired: all five were deleted 2026-09-15 and their behaviour
  lives in `sandboxd/guests.py` and `sandboxd/stages.py`.)*
- **`platform.env` and `pipeline-<os>.env` are untouched**, still sourced on
  Dom0. *(`platform.env` still is, by `network-setup.sh`. The per-OS files
  went with the scripts; their values are in `sandboxd/config.py` and
  `sandboxd/timing.py`.)*
- **`MAX_CLONES` and `WATCH_MODE`** need re-homing: under one orchestrator
  there is one pool and one loop, so a per-OS value for either has no
  referent. This is a C3→C4 migration and belongs to the implementation
  issue.
- **The `argc != 15` CLI contract dies**, and with it the three
  `run_analysis-<os>.sh` launchers collapse into one. *(Done. Both the
  contract and the launchers were deleted 2026-09-15.)* Note that
  `docs/drakvuf-on-xen-nested-within-proxmox.md:531` builds `dirwatch.c` by
  name; that file is an **imported source guide and is never edited in
  place** — the discrepancy is recorded here instead, and is now permanent:
  the file it names is no longer in this repository.
- **The `vlan-lease` prototype is not inherited.** That branch added C-side
  memory admission and `flock` VLAN leases to `dirwatch.c` to make three
  watcher processes safe to run concurrently. This design has one orchestrator
  and puts the ordering on the platform server, so both are replaced rather
  than ported. DRAFT-036's three items are superseded, not completed: memory
  admission becomes the queue's head-of-line reservation, the host-global VLAN
  allocator becomes an in-process table, and anti-starvation is the SQL query
  above. The branch's value was the measurement, which is kept.

---

## Open questions

Not blocking the design, but each has to be answered before the matching
implementation issue:

1. **Network path between the two, and API authentication.** ~~Assumed for
   now: Dom0 (a VM) and the platform (an LXC) are guests of the same L0, on
   a private bridge that is neither the analysis bridge nor the clone
   uplink, with **mTLS** between `sandboxd` and the API so both ends are
   pinned. Because they share a host, the Proxmox firewall is what makes
   "Dom0 reaches the API and nothing else" true; it is not true by topology.~~
   **Rewritten 2026-08-28, and again 2026-12-28.** The platform is a **DomU on
   Dom0**, reachable on the LAN over `xenbr0`. `sandboxd` verifies its
   certificate and presents its own token; the client certificate it presented
   too was dropped on 2026-09-15. The Proxmox firewall did not survive as the
   enforcement layer — see the trust-boundary revision above. If the platform
   ever moves to separate hardware this needs WireGuard rather than bare TLS, and
   that move is now the *remedy* for the inverted boundary rather than a
   hypothetical.
2. **Does `/malware_incoming/<os>` survive as an operator submission route?**
   Recommended: keep it, but as a thin local adapter that calls the same API
   over localhost, so there is exactly one queue and one order — not a second
   path into the orchestrator that bypasses admission.
3. **Artifact retention.** Memdumps are large and pcaps carry third-party
   traffic; DRAFT-022's GDPR position gets harder the longer both are kept.
   No policy is set here.
4. **Multi-tenancy.** `owner` and `visibility` are reserved columns and
   nothing populates them. M8 owns this; the design must not foreclose it.
5. **Backfill.** Deferred, and needs per-OS runtime estimates before it can be
   attempted.

---

## Prerequisites this design assumes but does not provide

Recorded on 2026-08-21 at the maintainer's direction, as work for the coming
days:

- **A sample must not escape the Xen guest.** Untested — and **more important
  after the migration, not less.** It is now the only boundary between a sample
  and the whole lab, since Dom0 is the metal and the platform is its guest.
- ~~**Dom0 must not reach the Proxmox internal network.** To be enforced with
  Proxmox firewall rules.~~ **Void 2026-08-28.** There is no Proxmox and no
  internal network to be kept off; Dom0 *is* the host. The concern this
  encoded — that a compromised Dom0 should reach only the API — cannot be
  enforced from below any more, because there is no longer a below. It has to
  be replaced, not merely re-hosted, and `ideas.md` already carries the
  successor question as *"DOM0 isolation if malware escapes"*.

Neither is designed here, and neither should be assumed discharged by the
existence of this document.