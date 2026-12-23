-- The analysis host's display card, for the jobs that ask for it (2026-12-23).
-- docs/architecture/gpu-passthrough.md.
--
-- There is one card and a clone has it to itself, so this is a choice of the
-- submitter and not what every Windows job gets: the others run beside it.
-- NOT NULL DEFAULT false: every row before this ran without one.
ALTER TABLE jobs
    ADD COLUMN use_gpu boolean NOT NULL DEFAULT false;

-- `gpu`: the host has a card for analyses, declared when it registers.
-- `gpu_free`: no VM on that host has it now, as the host last said when it
-- asked for work. For the submit form and the job page; what decides is the
-- same answer in the claim itself (queries.CLAIM).
ALTER TABLE workers
    ADD COLUMN gpu      boolean NOT NULL DEFAULT false,
    ADD COLUMN gpu_free boolean NOT NULL DEFAULT false;
