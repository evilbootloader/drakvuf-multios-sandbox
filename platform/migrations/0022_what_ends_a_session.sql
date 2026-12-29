-- What signing out, a password reset and a second factor end, and how the
-- service knows it on the next request (2026-12-29).
--
-- **Nobody is signed out by this.** An access token issued before it carries
-- no generation and counts as generation 0, which is what every identity
-- starts with.

-- Which access tokens still count. A token carries the generation it was
-- issued in and is good only while the identity is still in it. Signing out, a
-- new password and turning the second factor on begin the next one
-- (`sessions.revoke_all_for_owner`), in the transaction that revokes the
-- refresh tokens.
--
-- A number and not a time: a token says when it was issued in whole seconds,
-- so "issued before the sign-out" is wrong for the sign-in that follows it
-- within one.
ALTER TABLE identities
    ADD COLUMN session_generation int NOT NULL DEFAULT 0;

-- When the person signed in, copied from each refresh token to its successor.
-- `expires_at` moves with every rotation, so without this a stolen token could
-- be renewed for ever (`SESSION_MAX_DAYS`). For a chain already running, the
-- start of its last link is the earliest time known.
ALTER TABLE refresh_tokens
    ADD COLUMN signed_in_at timestamptz NOT NULL DEFAULT now();
UPDATE refresh_tokens SET signed_in_at = issued_at;

-- Which Telegram account a code was sent to, and when it was made. A code is
-- good only while that account is still the linked one, and one made before
-- the last change of the password no longer sets it (`telegram.redeem_code`).
-- Every code so far lived 15 minutes, and went to the account linked now
-- unless an operator changed that within them.
ALTER TABLE verification_tokens
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN telegram_user_id bigint;
UPDATE verification_tokens v
   SET created_at = v.expires_at - interval '15 minutes',
       telegram_user_id = i.telegram_user_id
  FROM identities i
 WHERE i.id = v.owner;

-- Wrong second-factor codes given with the RIGHT password, and since when they
-- are counted. `failed_attempts` forgets after five minutes and at every
-- sign-in of the owner, which is right for typing errors in a password and
-- let whoever knew it go on guessing the six digits for months
-- (`throttle.record_wrong_code`).
ALTER TABLE tenant_credentials
    ADD COLUMN totp_failures int NOT NULL DEFAULT 0,
    ADD COLUMN totp_failures_since timestamptz;
