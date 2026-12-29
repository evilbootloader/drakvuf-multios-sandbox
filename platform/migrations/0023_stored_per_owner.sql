-- What one tenant keeps in the store, and the uploads nobody admitted (2026-12-29).
--
-- NO BEGIN/COMMIT -- run.py owns the transaction.
--
-- Every submission, and every claim while something is queued, sums what an
-- owner has stored inside the retention window (queries.STORED_BYTES,
-- queries.REFUSE_STALE). There was no index by owner; the history page asks
-- in this order too.
CREATE INDEX jobs_owner_created ON jobs (owner, created_at DESC);

-- When `maintenance.expire_uploads` last looked for the upload of a job that
-- ended before admission. NULL is "never", which is every row before this. An
-- upload can still be on its way then: its ticket is checked when it starts,
-- and nothing ends a slow one. So the row is looked at again every day until
-- the store's retention would have taken the object.
ALTER TABLE jobs
    ADD COLUMN upload_checked_at timestamptz;
