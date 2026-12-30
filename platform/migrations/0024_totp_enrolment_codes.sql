-- A third kind of code: the one that turning the second factor on asks for,
-- where a message can be sent (`routers.auth.confirm_totp`, 2026-12-29).
--
-- NO BEGIN/COMMIT -- run.py owns the transaction.
--
-- A purpose of its own, for the reason 0009 gives: a code that was sent to set
-- a password must not turn the factor on, nor the other way round. The set only
-- grows, so every row there is passes, and the code of before this migration
-- runs on it.
ALTER TABLE verification_tokens
    DROP CONSTRAINT verification_tokens_purpose_known,
    ADD CONSTRAINT verification_tokens_purpose_known
        CHECK (purpose IN ('telegram_linking', 'password_reset', 'totp_enrolment'));
