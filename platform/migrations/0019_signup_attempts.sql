-- How many signups a Telegram account has tried with a good code (finding 08
-- of 2026-12-24).
--
-- A signup that works cannot look like one that is refused, so whoever holds a
-- good code learns whether an address is registered, and /start hands codes
-- out for nothing. What can be limited is how many such answers one Telegram
-- account gets: `MAX_SIGNUP_ATTEMPTS`, one unless the deployment says more.
--
-- To let somebody try again who mistyped or was already registered:
--   UPDATE identities SET signup_attempts = 0 WHERE telegram_user_id = <id>;
ALTER TABLE identities
    ADD COLUMN signup_attempts int NOT NULL DEFAULT 0;
