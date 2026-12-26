-- A launch command of the submitter's own, and a ZIP whose files all go to the
-- guest with one of them started (`sandbox_platform/launch.py`, 2026-12-26).
--
-- NULLABLE with no DEFAULT, for 0013's reason: NULL is "not asked for", which
-- is what every row before this ran with.
--
-- `launch_command` replaces the normal start of the sample, so a row has it or
-- `arguments` and never both. `archive_member` is the path in the ZIP of the
-- file to start; NULL is an upload that is itself the sample, a ZIP included.
--
-- `archive_password` is stored as given, because the analysis host needs it and
-- so does "Run again". It protects a sample in transit and no account, but it is
-- still the submitter's: no read route returns it, only the worker's lease.
ALTER TABLE jobs
    ADD COLUMN launch_command   text,
    ADD COLUMN archive_member   text,
    ADD COLUMN archive_password text,
    ADD CONSTRAINT jobs_one_command_line
        CHECK (launch_command IS NULL OR arguments IS NULL),
    ADD CONSTRAINT jobs_password_of_a_zip
        CHECK (archive_password IS NULL OR archive_member IS NOT NULL);
