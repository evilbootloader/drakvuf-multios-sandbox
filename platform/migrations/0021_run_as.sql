-- Whose rights the sample starts with: the desktop's user, or root on Ubuntu
-- and "Run as administrator" on Windows (`sandbox_platform/launch.py`, 2026-12-26).
--
-- NULLABLE with no DEFAULT, for 0013's reason: NULL is "not asked for", the
-- guest's own default, which is what every row before this ran with -- root on
-- Ubuntu and Android, the user on Windows. Which guest offers which is checked
-- by `CreateJobRequest` and again by sandboxd (`guests.resolve_launch`).
ALTER TABLE jobs
    ADD COLUMN run_as text CHECK (run_as IN ('user', 'admin'));
