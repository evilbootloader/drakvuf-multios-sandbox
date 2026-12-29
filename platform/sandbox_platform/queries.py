"""The queue's SQL, as named constants.

Issue #35 (DRAFT-042). Design record: docs/architecture/platform.md.

Kept as SQL rather than expressed through an ORM because the claim query's
correctness lives in exactly where one condition sits, and that is not
something an ORM would let anyone read.

Every parameter is bound (%s), never formatted. Submitted filenames are
attacker-controlled -- admission rejects `/` and control characters and nothing
else, deliberately, so quotes, `$`, backticks and `;` all reach here.
"""

from __future__ import annotations

# --------------------------------------------------------------------------
# CLAIM -- the reason this issue exists.
#
# Read the two halves separately.
#
# The SUBQUERY picks the head of the queue and only the head: oldest
# queue_seq, not cancelled, one row.
#
# The FIT TEST -- `required_mib <= %(free_mib)s` -- sits on the OUTER UPDATE.
# So when the head does not fit, the statement matches zero rows and NO OTHER
# JOB IS CONSIDERED. That is head-of-line reservation, and it is the whole
# difference between this and the arrangement measured on 2026-08-20: 170
# consecutive admission holds, zero clones for a 6294 MiB Windows job, seven
# 2198 MiB jobs completing meanwhile.
#
# MOVING THE FIT TEST INTO THE SUBQUERY IS THE BUG. It would skip the head and
# hand out the next job that fits, which is greedy admission -- every
# individual decision correct, the aggregate starving the largest clone.
#
# FOR UPDATE SKIP LOCKED makes concurrent workers safe and does NOT undermine
# the above: a locked head is one another worker is claiming right now, so
# passing over it is correct rather than a starvation path. The lock is held
# for the transaction, which includes one HEAD of the sample: milliseconds, and
# 30 s when the store does not answer (`objects._prober`).
#
# The display card is the one fit test that DOES belong in the subquery. A job
# that needs it is passed over while a VM has it, and the jobs behind it run:
# they do not take what it is waiting for, so nothing starves it. Only a job
# that has the card can keep another from it, and those are taken in order.
# When it is free the job is the head again, and memory is reserved for it like
# for any other.
#
# attempt is incremented here rather than by the caller so that a retry is
# counted even if the worker dies before reporting anything.
# --------------------------------------------------------------------------
CLAIM = """
UPDATE jobs
   SET state            = 'cloning',
       lease_owner      = %(worker_id)s,
       lease_expires_at = now() + %(lease)s::interval,
       attempt          = attempt + 1,
       queue_reason     = NULL,
       -- The billing clock (DRAFT-047 decision 8), started HERE because this
       -- is the moment a host takes the job -- everything before it is queue
       -- time, which is the platform being busy rather than work the
       -- submitter asked for.
       --
       -- Not in report_state, where it was first written: this statement sets
       -- 'cloning' itself, so a worker never REPORTS that transition and the
       -- branch waiting for it never ran. started_at stayed NULL and both
       -- charge sites raised on `updated_at - None`.
       --
       -- Needs no `WHERE started_at IS NULL` guard: this matches only a
       -- 'queued' row, and nothing returns a job to 'queued' -- a retry is a
       -- new job with a new id.
       started_at       = now()
 WHERE id = (
         SELECT id
           FROM jobs
          WHERE state = 'queued'
            AND NOT cancel_requested
            AND (%(gpu_free)s OR NOT use_gpu)
          ORDER BY queue_seq
          FOR UPDATE SKIP LOCKED
          LIMIT 1
       )
   AND required_mib <= %(free_mib)s
-- `plugins::text[]` is NOT decoration. `plugins` is a custom enum array
-- (migration 0010) and psycopg has no adapter registered for it, so selecting
-- it bare hands back the raw Postgres literal as a STRING -- '{syscalls,
-- memdump}' -- which `LeaseResponse.plugins` then refuses as not-a-list. The
-- cast lands on text[], whose OID psycopg decodes natively into list[str].
-- Registering a type adapter would work too; a cast at the one site that reads
-- the column is less machinery. NULL survives the cast as None.
RETURNING id, target_os, sha256, submitted_filename, required_mib,
          lease_expires_at, attempt, egress_mode, egress_exit, key_prefix,
          plugins::text[], timeout, disable_sysret,
          drop_location, drop_subdir, arguments, second_pass, second_run_of, sample_key,
          use_gpu, launch_command, archive_member, archive_password, run_as
"""

# --------------------------------------------------------------------------
# RESERVATION REPORT -- why CLAIM returned nothing.
#
# Zero rows from CLAIM is ambiguous: the queue may be empty, or the head may
# not fit. This distinguishes them, and it is the difference between the API
# answering "idle" and answering "reserved", which the web UI renders as a
# job waiting rather than a job stuck.
#
# Read-only and deliberately NOT part of CLAIM's transaction: another worker
# may claim the head between the two statements. That race is harmless because
# nothing acts on this -- it is a diagnostic, not a decision.
# --------------------------------------------------------------------------
RESERVATION = """
SELECT id AS blocking_job_id, required_mib AS need_mib
  FROM jobs
 WHERE state = 'queued'
   AND NOT cancel_requested
   AND (%(gpu_free)s OR NOT use_gpu)
 ORDER BY queue_seq
 LIMIT 1
"""

# --------------------------------------------------------------------------
# CANCEL, before a clone exists.
#
# One statement, terminal, nothing to tear down. This is the operation
# DRAFT-040 recorded as UNEXPRESSIBLE rather than merely unimplemented: under
# the old watcher a queued job was a file in a watch directory plus a worker
# spinning inside an admission loop, with no id to name it by and no field to
# set.
# --------------------------------------------------------------------------
CANCEL_QUEUED = """
UPDATE jobs
   SET state = 'cancelled'
 WHERE id = %(job_id)s
   AND state IN ('received', 'admitted', 'queued')
RETURNING id
"""

# --------------------------------------------------------------------------
# CANCEL, while running.
#
# Request only. sandboxd sees cancel_requested in its next heartbeat RESPONSE
# and tears down through its own cleanup stage, passing through 'cleaning' -- and
# through 'collecting' first when the sample ran, for what it recorded. The heartbeat
# is the only channel because Dom0 has no inbound listener and never will --
# a push cancel would require one, which is the hardest constraint in
# platform.md.
#
# state is deliberately NOT changed here: the job is still running, and
# claiming otherwise would make the record disagree with the host.
# --------------------------------------------------------------------------
CANCEL_RUNNING = """
UPDATE jobs
   SET cancel_requested = true
 WHERE id = %(job_id)s
   AND state IN ('cloning', 'preparing', 'executing', 'collecting')
   AND NOT cancel_requested
RETURNING id
"""

# --------------------------------------------------------------------------
# REAP -- expire the BOOKKEEPING of jobs whose worker stopped reporting.
#
# This frees NOTHING on Dom0 and must not be made to. VLANs and memory are
# allocated in-process on the analysis host; the platform has no idea what a
# VLAN is. What lapses here is the record's claim to be in flight, so it stops
# occupying the queue.
#
# Marking 'interrupted' rather than requeueing is deliberate: the clone may
# still be running. sandboxd's startup reconciliation against `xl list` and
# `ip link` is what actually decides, and it is the authority.
#
# 'cleaning' too, since 2026-12-29. The host sends one last report from it, and
# when that is lost nothing else ends the job: it kept its owner's seconds
# reserved, more of them every hour, until no submission was taken any more.
# Its heartbeat has ended by then and says nothing: past its lease the host
# still has the time its own tries take (`terminal_report_seconds`).
# --------------------------------------------------------------------------
REAP = """
UPDATE jobs
   SET state          = 'interrupted',
       failure_stage  = state,
       failure_reason = 'lease_expired'
 WHERE (state IN ('cloning', 'preparing', 'executing', 'collecting') AND lease_expires_at < now())
    OR (state = 'cleaning' AND lease_expires_at < now() - %(last_report)s::interval)
RETURNING id, lease_owner, failure_stage
"""

# --------------------------------------------------------------------------
# ABANDON -- submissions whose upload never happened.
#
# A job enters 'received' when the row and its presigned policy are created,
# and leaves it when /uploaded is called. If the submitter never uploads --
# closes the tab, is refused by the policy, or never existed -- the row stays
# there forever. Nothing else in this schema expires it.
#
# The clock is the UPLOAD POLICY's lifetime, not an arbitrary age. Once the
# policy has expired the submitter *cannot* complete the upload even by
# returning, so the row is provably dead rather than merely old. The margin
# above it exists so a client uploading at the very edge of its window is
# never swept out from under itself mid-request.
#
# Terminal state is 'rejected' rather than a new 'abandoned': 'rejected' is
# already what a job that did not pass admission becomes, and an upload that
# never completed never reached admission. failure_reason carries the detail.
# A new state would mean amending the CHECK, the state machine in
# docs/architecture/analysis-pipeline.md, and test_schema.py's agreement
# between them -- for a distinction the reason string already makes.
# --------------------------------------------------------------------------
ABANDON = """
UPDATE jobs
   SET state          = 'rejected',
       failure_stage  = 'received',
       failure_reason = 'upload_not_completed'
 WHERE state = 'received'
   AND created_at < now() - %(grace)s::interval
RETURNING id
"""

# --------------------------------------------------------------------------
# STORED BYTES -- what one tenant has in the store, and how much of it is
# samples without a completed run.
#
# Only a completed run takes a sample out of the first number. Until
# 2026-12-29 the claim did, and a job that failed in its first seconds -- an
# archive without the named file -- left a gigabyte that nothing counted, for
# the price of those seconds.
#
# Inside the retention window, because the objects stay that long whatever
# became of the job; two days over it, the store's lifecycle scan is daily. A
# second run stores no sample of its own (sample_key, 0016). size_bytes is the
# declared size until admission and the stored one after, which admission
# requires to be equal, so neither a reservation nor an upload can be larger
# than what is counted; NULL once `expire_uploads` has emptied it.
# results_bytes is what the job had upload tickets for (0004).
#
# free_rows: jobs of the last day that ended before a host had them. They cost
# their owner nothing, and their rows stay for good.
# --------------------------------------------------------------------------
_KEPT = "(%(days)s = 0 OR created_at > now() - make_interval(days => %(days)s + 2))"
_SAMPLE_BYTES = "CASE WHEN sample_key IS NULL THEN coalesce(size_bytes, 0) ELSE 0 END"

STORED_BYTES = f"""
SELECT coalesce(sum({_SAMPLE_BYTES}) FILTER (WHERE state <> 'completed'), 0)::bigint AS unrun,
       coalesce(sum({_SAMPLE_BYTES} + results_bytes), 0)::bigint AS stored,
       count(*) FILTER (WHERE state IN ('rejected', 'cancelled', 'failed') AND started_at IS NULL
                          AND created_at > now() - interval '1 day') AS free_rows
  FROM jobs
 WHERE owner = %(owner)s
   AND {_KEPT}
"""

# --------------------------------------------------------------------------
# REFUSE STALE -- what admission found, asked again of the jobs that wait.
#
# Before every CLAIM above, and in the sweep for when no host asks. A job can wait
# for hours, and until 2026-12-29 what had changed since was not looked at:
# sixty one-second traces were admitted on one hour and all of them ran, up to
# half an hour each; and a job for a display card that was withdrawn waited for
# good, its time reserved. Each is refused with the reason admission gives.
#
# `no_balance`: what the owner has really used -- charged, and by the runs under
# way so far -- has reached the balance. Not what those runs MAY take, which is
# admission's question: time they do not use comes back.
# `no_gpu`: no host has a card for analyses. One in use is a reason to wait.
# `no_capacity`: hosts run this guest and none is large enough any more. Such a
# job is the head for good, and nobody's job behind it would run.
# `no_storage`: the results of the owner's earlier jobs have gone over what one
# tenant may keep in the store (`max_stored_bytes_per_tenant`); submission only
# saw the samples of those that waited.
#
# The condition stands in the locking SELECT, so only the refused rows are
# locked and CLAIM's own SKIP LOCKED passes over no other. A charge that lands
# between the two statements lets one job through.
# --------------------------------------------------------------------------
REFUSE_STALE = f"""
WITH stored AS (
    SELECT owner, sum({_SAMPLE_BYTES} + results_bytes) AS bytes
      FROM jobs
     WHERE %(max_stored)s > 0
       AND owner IN (SELECT owner FROM jobs WHERE state = 'queued')
       AND {_KEPT}
     GROUP BY owner
), used AS (
    SELECT owner, sum(extract(epoch FROM now() - started_at)) AS seconds
      FROM jobs
     WHERE lease_expires_at IS NOT NULL
       AND charged_seconds IS NULL
       AND state IN ('cloning', 'preparing', 'executing', 'collecting', 'cleaning')
     GROUP BY owner
), stale AS (
    SELECT j.id, why.reason
      FROM jobs j
      LEFT JOIN tenants t ON t.owner = j.owner
      LEFT JOIN used u ON u.owner = j.owner
      LEFT JOIN stored s ON s.owner = j.owner
     CROSS JOIN LATERAL (SELECT CASE
         WHEN t.balance_seconds - coalesce(u.seconds, 0) <= 0 THEN 'no_balance'
         WHEN j.use_gpu AND NOT EXISTS (SELECT 1 FROM workers WHERE gpu) THEN 'no_gpu'
         WHEN EXISTS (SELECT 1 FROM worker_pipelines WHERE os = j.target_os)
          AND NOT EXISTS (SELECT 1 FROM worker_pipelines JOIN workers w USING (worker_id)
                           WHERE os = j.target_os AND j.required_mib <= w.total_mib) THEN 'no_capacity'
         WHEN s.bytes > %(max_stored)s THEN 'no_storage'
         END AS reason) why
     WHERE j.state = 'queued'
       AND why.reason IS NOT NULL
       FOR UPDATE OF j SKIP LOCKED
)
UPDATE jobs
   SET state          = 'rejected',
       failure_stage  = 'queued',
       failure_reason = stale.reason
  FROM stale
 WHERE jobs.id = stale.id
RETURNING jobs.id, stale.reason
"""

# --------------------------------------------------------------------------
# UNFINISHED -- a tenant's jobs that will still be charged, and the seconds
# they may take: what each asked for, or what it has taken already if that is
# more. GREATEST passes over the NULL of a job that has not started.
#
# `cancelled`, `rejected` and `interrupted` are not in it, so that time comes
# back at once. A cancelled job that is still being torn down is.
# --------------------------------------------------------------------------
UNFINISHED = """
SELECT count(*),
       coalesce(sum(greatest(
           (timeout + %(overhead)s) * CASE WHEN second_pass THEN 2 ELSE 1 END,
           extract(epoch FROM now() - started_at))), 0)::bigint
  FROM jobs
 WHERE owner = %(owner)s
   AND charged_seconds IS NULL
   AND state <> ALL(%(ended)s)
"""

# --------------------------------------------------------------------------
# UNADMITTED -- ended jobs whose upload, if there was one, nobody ever read.
#
# No sha256 means admission never hashed it: abandoned, cancelled before
# /uploaded, or refused as absent. No job can run such an object. What WAS
# admitted is left to the store's retention, whatever became of the job.
#
# Again every `kept` until that retention has passed. The store looks at a
# ticket when an upload starts and nothing ends a slow one, so nothing being
# there after a day does not say that nothing will come. A store without
# retention is looked at for thirty days.
#
# In turn for each owner: whoever makes and cancels jobs by the thousand waits
# behind their own rows, and nobody else does.
# --------------------------------------------------------------------------
UNADMITTED = """
SELECT id, submitted_filename, key_prefix
  FROM (SELECT id, submitted_filename, key_prefix, created_at,
               row_number() OVER (PARTITION BY owner ORDER BY upload_checked_at NULLS FIRST, created_at) AS turn
          FROM jobs
         WHERE state IN ('rejected', 'cancelled')
           AND sha256 IS NULL
           AND sample_key IS NULL
           AND created_at < now() - %(kept)s::interval
           AND CASE WHEN upload_checked_at IS NULL THEN size_bytes IS NOT NULL
                    ELSE upload_checked_at < now() - %(kept)s::interval
                     AND created_at > now() - make_interval(days => coalesce(nullif(%(days)s, 0), 30) + 2) END
       ) due
 ORDER BY turn, created_at
 LIMIT %(limit)s
"""

UPLOAD_CHECKED = """
UPDATE jobs
   SET upload_checked_at = now(),
       size_bytes        = CASE WHEN %(empty)s THEN NULL ELSE size_bytes END
 WHERE id = %(job_id)s
"""

# --------------------------------------------------------------------------
# RECONCILE -- what sandboxd declares at startup.
#
# Any job this worker holds a lease on that is NOT in the list it sent is a
# job whose clone died with the previous process. Jobs in the list keep their
# lease and carry on.
#
# This is what makes the lease TTL safe. The TTL expires bookkeeping;
# reconciliation against the host's real state is what decides.
# --------------------------------------------------------------------------
RECONCILE = """
UPDATE jobs
   SET state          = 'interrupted',
       failure_stage  = state,
       failure_reason = 'worker_restarted'
 WHERE lease_owner = %(worker_id)s
   AND state IN ('cloning', 'preparing', 'executing', 'collecting', 'cleaning')
   AND NOT (id = ANY(%(live_job_ids)s::uuid[]))
RETURNING id, failure_stage
"""

# --------------------------------------------------------------------------
# CAPACITY -- could ANY registered host ever run a job of this size?
#
# total_mib, not free: the question is capability, not current availability.
# A job that only fails because a host is busy belongs in the queue. One that
# fails because every host is too small belongs in 'rejected', answered at
# SUBMISSION where the submitter can act on it.
#
# Without this guard such a job sits at the head forever and, because
# head-of-line blocking is working as designed, holds everything behind it --
# the silent hang this whole architecture exists to remove, reintroduced from
# the other end.
# --------------------------------------------------------------------------
CAPACITY = """
SELECT EXISTS (
    SELECT 1
      FROM worker_pipelines wp
      JOIN workers w USING (worker_id)
     WHERE wp.os = %(target_os)s
       AND wp.required_mib <= w.total_mib
) AS affordable,
(SELECT count(*) FROM workers) AS worker_count
"""

# Registration. Upsert, because a worker re-registers on every restart and its
# capacity may legitimately have changed -- a Dom0 given more RAM, or a
# misc/*.cfg retune. required_mib stays DERIVED ON DOM0 from
# misc/<os>_sandbox.cfg plus that host's own overhead; computing it here would
# recreate the two-files-free-to-disagree failure platform.env exists to
# prevent, with no loud symptom when they drift.
UPSERT_WORKER = """
INSERT INTO workers (worker_id, total_mib, total_vlans, total_slots, gpu)
VALUES (%(worker_id)s, %(total_mib)s, %(total_vlans)s, %(total_slots)s, %(gpu)s)
ON CONFLICT (worker_id) DO UPDATE
   SET total_mib    = EXCLUDED.total_mib,
       total_vlans  = EXCLUDED.total_vlans,
       total_slots  = EXCLUDED.total_slots,
       gpu          = EXCLUDED.gpu,
       gpu_free     = false,
       last_seen_at = now()
"""

# What the host said with this claim. Written when it changes and not at every
# poll, which is one every few seconds.
SET_GPU_FREE = """
UPDATE workers SET gpu_free = %(gpu_free)s
 WHERE worker_id = %(worker_id)s AND gpu_free <> %(gpu_free)s
"""

# Whether any host has a card for analyses, and whether one is free now. A job
# that has just been leased counts before its host has polled again.
GPU_STATUS = """
SELECT count(*) > 0 AS offered,
       coalesce(bool_or(w.gpu_free AND NOT EXISTS (
           SELECT 1 FROM jobs j
            WHERE j.lease_owner = w.worker_id AND j.use_gpu
              AND j.state IN ('cloning', 'preparing', 'executing', 'collecting', 'cleaning')
       )), false) AS free
  FROM workers w
 WHERE w.gpu
"""

UPSERT_PIPELINE = """
INSERT INTO worker_pipelines (worker_id, os, required_mib)
VALUES (%(worker_id)s, %(os)s, %(required_mib)s)
ON CONFLICT (worker_id, os) DO UPDATE
   SET required_mib = EXCLUDED.required_mib
"""

# --------------------------------------------------------------------------
# Egress exits (DRAFT-057)
# --------------------------------------------------------------------------

# DELETE-then-INSERT rather than upsert, and this is the one place in this file
# where that is the right shape.
#
# An exit that a host has STOPPED offering must disappear. Upserting would leave
# it behind, and a stale row here is not a cosmetic problem: it offers the
# submitter a way out the host can no longer provide, so the job is accepted,
# queued, claimed, and then refused on Dom0 after a clone has been built.
#
# The concrete case this prevents: an operator unsets SANDBOXD_ALLOW_DIRECT and
# restarts. `direct` must be gone from the UI on the next registration, not
# linger because nothing deleted it. Registration is the only writer, so the
# host's current view is authoritative by construction.
CLEAR_EGRESS = "DELETE FROM worker_egress WHERE worker_id = %(worker_id)s"

INSERT_EGRESS = """
INSERT INTO worker_egress (worker_id, name, mode, country, caveats)
VALUES (%(worker_id)s, %(name)s, %(mode)s, %(country)s, %(caveats)s)
ON CONFLICT (worker_id, name) DO UPDATE
   SET mode    = EXCLUDED.mode,
       country = EXCLUDED.country,
       caveats = EXCLUDED.caveats
"""

# What the submit form may offer: the UNION across hosts, not one host's set.
#
# Deduplicated by name because two analysis hosts configured alike both offer
# `es-vps-1`, and the submitter is choosing a destination rather than a machine.
# Which host runs the job is the queue's decision, made later.
#
# The caveats of the FIRST host to declare a name win. That is a real
# simplification and worth naming: two hosts declaring the same exit name with
# different upstream port blocks would be a misconfiguration -- the name is
# supposed to identify the way out -- and this makes the disagreement invisible
# rather than loud. Acceptable at one analysis host; revisit at two.
OFFERED_EXITS = """
SELECT DISTINCT ON (name) name, mode, country, caveats
  FROM worker_egress
 ORDER BY name, worker_id
"""

# Does ANY host offer this exit? Asked at submission, like CAPACITY, and for the
# same reason: a job nothing can run belongs in 'rejected' where the submitter
# can act on it, not at the head of a queue holding everything behind it.
EXIT_AVAILABLE = """
SELECT EXISTS (
    SELECT 1 FROM worker_egress WHERE name = %(name)s AND mode = %(mode)s
) AS available
"""