-- What one tenant keeps in the store (2026-12-29).
--
-- NO BEGIN/COMMIT -- run.py owns the transaction.
--
-- Every submission, and every claim while something is queued, sums what an
-- owner has stored inside the retention window (queries.STORED_BYTES,
-- queries.REFUSE_STALE). There was no index by owner; the history page asks
-- in this order too.
CREATE INDEX jobs_owner_created ON jobs (owner, created_at DESC);
