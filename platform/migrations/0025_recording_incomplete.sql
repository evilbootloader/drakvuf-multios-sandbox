-- Whether what was recorded of a run is all of it (2026-12-31).
--
-- NO BEGIN/COMMIT -- run.py owns the transaction.
--
-- On 2026-12-30 DRAKVUF exited with 7 under a Windows job: its last files and
-- memory dumps could be missing, a note said so, and the verdict beside it
-- could be Clean. Clean and Undetected say that nothing was found, which a
-- part of a recording cannot. Such a run is `Incomplete`; one that is
-- Malicious or Suspicious on what there is stays so, with this beside it.
--
-- NOT NULL: a host from before this sends no such field, and `/complete` then
-- reads the notes (host_text.recording_incomplete), as is done here once for
-- the rows there are.
ALTER TABLE jobs
    ADD COLUMN recording_incomplete boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT jobs_malstatus_check,
    ADD CONSTRAINT jobs_malstatus_check CHECK (malstatus IN
        ('Malicious', 'Suspicious', 'Clean', 'Undetected', 'Failed', 'Incomplete'));

-- `updated_at` stays what it is: nothing happened to these jobs.
ALTER TABLE jobs DISABLE TRIGGER jobs_touch;

-- The pattern is host_text._PART_OF_A_RECORDING, and the number is
-- verdict.SUSPICIOUS_FROM: a score without a word below it reads Clean or
-- Undetected. A word or a number that says more stays as it was sent.
-- test_recording.py holds this to what `/complete` makes of the same notes.
UPDATE jobs
   SET recording_incomplete = true,
       malstatus = CASE WHEN malstatus IN ('Clean', 'Undetected')
                          OR (malstatus IS NULL AND round(malscore::numeric, 1) < 4)
                        THEN 'Incomplete' ELSE malstatus END
 WHERE jsonb_typeof(manifest -> 'notes') = 'string'
   AND manifest ->> 'notes' ~
       '(^|; )(drakvuf exited (-?[0-9]+|None)|the sample was not seen to start'
       '|not complete: (the trace|the sample''s start|the packet capture) \()';

ALTER TABLE jobs ENABLE TRIGGER jobs_touch;

ALTER TABLE jobs
    ADD CONSTRAINT jobs_recording_check CHECK (CASE WHEN recording_incomplete
        THEN malstatus IS NULL OR malstatus NOT IN ('Clean', 'Undetected')
        ELSE malstatus IS DISTINCT FROM 'Incomplete' END);
