-- A lockout for addresses that have no account (finding 10 of 2026-12-24).
--
-- `tenant_credentials` locks an account after five failed logins, for five
-- minutes from the last of them. An address without a row there had only
-- `rate_limit`, whose windows begin on the clock: after a boundary it was
-- answered 401 again while an account still answered 429, and that was the
-- answer to "is this address registered". So an address without credentials is
-- counted here, by the same rules (`throttle.record_failure`).
--
-- Rows go as soon as neither the count nor the lockout means anything
-- (`throttle.sweep_expired_windows`): minutes, like those of `rate_limit`,
-- and like them they hold what somebody typed into the login form.
CREATE TABLE address_lockout (
    address         text PRIMARY KEY,
    failed_attempts int NOT NULL DEFAULT 1,
    last_failed_at  timestamptz NOT NULL DEFAULT now(),
    locked_until    timestamptz
);
