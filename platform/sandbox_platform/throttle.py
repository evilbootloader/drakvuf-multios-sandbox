"""Counting failed attempts, in two scopes.

DRAFT-061 decision 3. Cloudflare Access used to bounce unauthenticated requests
at the edge; once the platform issues its own credentials, every
credential-stuffing attempt reaches FastAPI and argon2 runs on this DomU. These
are the two things standing in front of that.

**Two mechanisms, and neither substitutes for the other:**

`rate_limit`, per bucket per window
    The DoS guard. Runs BEFORE any hashing, counts attempts from a source
    regardless of which account they name, and is the only one of the two that
    can see an attack on addresses that do not exist.

`tenant_credentials.failed_attempts` / `locked_until`, per account
    The credential-stuffing guard. A distributed attack rotates addresses to
    stay under any per-source window, so the only thing that sees it is the
    account being attacked from everywhere at once.

`address_lockout`, the same for an address that has no account
    It guards nothing. A lockout runs from the failure that caused it and a
    window from the clock, so past the end of a window only an account went on
    refusing, and whoever watched that knew it was one (finding 10 of
    2026-12-24). Now every address is locked alike.

`tenant_credentials.totp_failures`, wrong codes after the RIGHT password
    None of the above stops whoever knows the password from trying the six
    digits a few at a time, for months: those counts forget within minutes and
    whenever the owner signs in. This one forgets after 30 days, or with the
    password. Only somebody who has the password can use it up, and a recovery
    code still passes, so it is no way for a stranger to lock the owner out.

**Bucket keys carry their kind**: `ip:203.0.113.5`, `email:alice@example.test`.
One table and one primary key for both, which is what lets an address that has
no account be counted exactly like one that does -- see `count_attempt`.

**What is counted by account or by address, anybody can use up**, and until
2026-12-29 five wrong passwords every five minutes kept a named customer out for
as long as somebody cared to send them. So a browser the account has signed in
from is counted by itself, and asking for a reset has limits of its own.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from psycopg.rows import dict_row

from .config import settings


#: How long wrong second-factor codes are counted together.
WRONG_CODE_PERIOD = timedelta(days=30)


class Throttled(Exception):
    """Base for both refusals, so the route layer can map them together.

    **They must be indistinguishable in the response.** A caller that can tell
    "you are rate limited" from "that account is locked" has learned the account
    exists, which hands back the enumeration signal `credentials.verify_password`
    pays a full argon2 hash to withhold.
    """

    #: Seconds after which the caller may reasonably retry. Both subclasses
    #: carry one so the handler can emit `Retry-After` without knowing which
    #: it caught.
    retry_after: int = 60


class RateLimited(Throttled):
    """Too many attempts from this bucket in the current window."""


class AccountLocked(Throttled):
    """This account is locked out after repeated failures."""


#: How many sources it takes to use up what one address may ask for in resets.
RESET_SOURCES = 4


def count_attempt(conn, src_ip: str | None, address: str, device: str | None = None) -> None:
    """Count one attempt to sign in or up, or refuse it.

    **The source first, and nothing else once that is over its limit.** The
    other way round one client went on filling the counts of any number of
    addresses with requests that were refused.

    **Then the address, and that is what closes an enumeration hole.** Counting
    only by source leaves this divergence: guesses at a real account eventually
    lock and return 429, while guesses at an address that does not exist have
    nothing to increment and return 401 forever. An attacker does not need to
    read the error text -- they watch which addresses eventually change
    behaviour.

    Counting the submitted address as well means a nonexistent account
    accumulates a counter exactly like a real one and hits the same limit at the
    same point, so the two paths stay identical over time as well as per
    request.

    **Or `device` in its place**: a browser this account has signed in from
    (`credentials.known_device`) gets as many attempts as everybody else
    together, so theirs do not use up its own. The caller does not ask it for
    the lockout either. What it gets wrong still counts towards that.

    `src_ip` may be None where no trusted header is configured and the socket
    peer is not meaningful; the second count still applies.
    """
    if src_ip:
        enforce_limit(conn, f"ip:{src_ip}")
    if device:
        enforce_limit(conn, f"device:{device}")
    else:
        enforce_limit(conn, "email:", address)


def count_reset_request(conn, src_ip: str | None, address: str) -> None:
    """Count one request for a reset code, or refuse it.

    Not in the counts of `count_attempt`: a reset is the way back in for
    somebody who is being kept out of the login. One source cannot use up what
    an address may ask for; the limit on that is for the owner's Telegram chat.
    """
    if src_ip:
        enforce_limit(conn, f"reset-request:{src_ip}")
    enforce_limit(conn, "reset-address:", address, times=RESET_SOURCES)


def enforce_limit(conn, bucket_key: str, address: str = "", times: int = 1) -> None:
    """Count one attempt against `bucket_key`, refusing past the limit, or past
    `times` as much.

    `address` completes the key, lowered by the DATABASE as the lookup of the
    account is: Python makes two characters of a capital dotted I and Postgres
    one, so each spelling was a count of its own for one account.

    **One UPSERT, not a SELECT then an INSERT.** Two requests arriving together
    would both miss the read, both insert, and one would hit the primary key --
    so the naive form turns a limiter into a 500 under exactly the load it
    exists for.

    Windows are fixed rather than sliding: `_current_window` puts every attempt
    in the same window into one row, which is what gives the upsert a stable
    conflict target. A sliding window would need a row per attempt and a count
    over a range -- more storage and more work for a bound that does not need to
    be that precise.
    """
    window = _current_window()
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            """
            INSERT INTO rate_limit (window_start, bucket_key)
            VALUES (%s, %s || lower(%s))
            ON CONFLICT (window_start, bucket_key)
            DO UPDATE SET count = rate_limit.count + 1
            RETURNING count
            """,
            (window, bucket_key, address),
        )
        count = cur.fetchone()["count"]

    if count > settings.attempts_per_window * times:
        raise RateLimited(f"too many attempts for {bucket_key}")


def _current_window() -> datetime:
    """The start of the window this moment falls in.

    Truncated to a multiple of the configured length from the epoch, so every
    caller agrees on where a window begins without coordinating.

    **From the epoch, and it used to be from the hour** -- `floored.minute %
    minutes`, which restarts the count at every `:00`. With a length that does
    not divide 60 that makes the last window of every hour short, and a short
    window is a free counter reset on a schedule an attacker can read off a
    clock. Measured at WINDOW_LENGTH_MINUTES=7: `:00 -> 10:00`, `:55 -> 10:49`,
    `:56 -> 10:56`, `:59 -> 10:56` -- so the 10:56 window is four minutes long
    and anyone who has spent their attempts by 10:58 gets a fresh allowance at
    11:00 rather than at 11:03.

    Harmless at the default of 5 ONLY because 5 divides 60, which is also why
    this survived: every value anyone had tried (1, 5, 10, 15, 30) divides an
    hour and agrees with epoch truncation exactly. 7, 8, 45 and 90 do not, and
    nothing in `config.py` refuses them.

    Seconds since the epoch rather than calendar arithmetic because that is the
    only clock with no boundaries in it for the truncation to restart against --
    no hour, no day, no DST. The result is still an aware UTC datetime, which is
    what `rate_limit.window_start` (timestamptz) and the upsert's conflict
    target want.
    """
    length = max(1, settings.window_length_minutes) * 60
    now = int(datetime.now(UTC).timestamp())
    return datetime.fromtimestamp(now - now % length, UTC)


def assert_not_locked(conn, owner: str | None, address: str | None = None) -> None:
    """Refuse if this account, or the address that was typed, is locked out.

    `address` is what the caller of the login route sent, whether or not it
    resolved to an `owner`. Both are looked at even if there is an account: it
    may be younger than the lockout, and one that ended with a signup would
    tell of the signup.

    `locked_until` is a timestamp rather than a flag precisely so that it
    clears itself and nothing has to run to unlock an account.
    """
    if conn.execute(
        "SELECT 1 FROM tenant_credentials WHERE owner = %s AND locked_until > now()"
        " UNION ALL"
        " SELECT 1 FROM address_lockout WHERE address = lower(%s) AND locked_until > now()",
        (owner, address)).fetchone():
        raise AccountLocked("account is locked")


def record_failure(conn, owner: str | None, address: str | None = None) -> None:
    """Count a failed attempt against an account, locking it past the threshold.

    Without an account to count against -- `owner` is None, or an identity
    that never set a password -- the `address` that was typed is counted, in
    `address_lockout` and by the same rules. The routes inside a session have
    an account and give none.

    **The counter decays**, which is the difference between a lockout and a
    slowly accumulating denial of service against a legitimate user. Without it
    five typos spread over a year lock the account on the fifth.
    """
    lockout = timedelta(minutes=settings.lockout_duration_minutes)
    decay = timedelta(minutes=settings.decay_window_minutes)
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE tenant_credentials
               SET failed_attempts =
                       CASE WHEN last_failed_at IS NULL
                             OR last_failed_at < now() - %s
                            THEN 1
                            ELSE failed_attempts + 1
                       END,
                   last_failed_at = now()
             WHERE owner = %s
            """,
            (decay, owner),
        )
        if cur.rowcount == 0:
            if address is not None:
                _record_for_address(cur, address, decay, lockout)
            return
        # Separate statement, and `>=` rather than `>`: the threshold is the
        # number of failures that locks the account, so at LOCKOUT_THRESHOLD=5
        # the fifth failure locks rather than the sixth.
        cur.execute(
            """
            UPDATE tenant_credentials
               SET locked_until = now() + %s
             WHERE owner = %s AND failed_attempts >= %s
            """,
            (lockout, owner, settings.lockout_threshold),
        )


def _record_for_address(cur, address: str, decay: timedelta, lockout: timedelta) -> None:
    """The two statements above, for an address without an account.

    Lowered by the database, as the login route's lookup is: a second spelling
    of one address must not be a second counter.
    """
    cur.execute(
        """
        INSERT INTO address_lockout AS a (address) VALUES (lower(%s))
        ON CONFLICT (address) DO UPDATE
           SET failed_attempts = CASE WHEN a.last_failed_at < now() - %s THEN 1
                                      ELSE a.failed_attempts + 1 END,
               last_failed_at = now()
        """,
        (address, decay),
    )
    cur.execute(
        "UPDATE address_lockout SET locked_until = now() + %s"
        " WHERE address = lower(%s) AND failed_attempts >= %s",
        (lockout, address, settings.lockout_threshold),
    )


def codes_used_up(row) -> bool:
    """Whether this account takes no more second-factor codes for now. `row` has
    `totp_failures` and `totp_failures_since`."""
    since = row["totp_failures_since"]
    return (since is not None and datetime.now(UTC) - since < WRONG_CODE_PERIOD
            and row["totp_failures"] >= settings.max_wrong_codes)


def record_wrong_code(conn, owner: str) -> int:
    """Count a wrong second-factor code that came with the right password.
    Returns how many there were in this period.

    `record_success` leaves the count alone: the owner signs in every day, and
    that says nothing about who made the guesses. A new password clears it, and
    so does a new factor.
    """
    return conn.execute(
        """
        UPDATE tenant_credentials
           SET totp_failures = CASE WHEN totp_failures_since > now() - %(period)s THEN totp_failures + 1 ELSE 1 END,
               totp_failures_since = CASE WHEN totp_failures_since > now() - %(period)s THEN totp_failures_since
                                          ELSE now() END
         WHERE owner = %(owner)s
        RETURNING totp_failures
        """,
        {"period": WRONG_CODE_PERIOD, "owner": owner}).fetchone()[0]


def record_success(conn, owner: str) -> None:
    """Clear the failure state after a successful login.

    `locked_until` is cleared too. Reaching here means the password was correct,
    so any lockout still on the row has been satisfied by the only thing that
    should lift it -- and leaving it set would lock out the person who just
    proved who they are.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE tenant_credentials
               SET failed_attempts = 0,
                   last_failed_at = NULL,
                   locked_until = NULL
             WHERE owner = %s
            """,
            (owner,),
        )


def sweep_expired_windows(conn) -> int:
    """Delete rate-limit windows that can no longer be reached, and lockouts
    of addresses without an account once they say nothing any more.

    Called from `maintenance._loop`, which already owns the periodic database
    work. Nothing reads a closed window, so these rows are pure growth -- one
    per bucket per window, and a credential-stuffing run mints one per address
    it tries.

    The horizon is one window back, which keeps the window immediately before
    this one: a request in flight when the clock crossed the boundary still has
    its row, and a limiter that forgets the window it just left is a limiter
    with a hole at every boundary. That arithmetic is only exact now that
    `_current_window` truncates from the epoch -- while it truncated within the
    hour, windows were not uniformly `window_length_minutes` apart and
    subtracting one length landed short of the previous window's start. It erred
    toward keeping rows, so the bug was invisible here.
    """
    with conn.cursor() as cur:
        cur.execute(
            "DELETE FROM address_lockout WHERE last_failed_at < now() - %s"
            " AND (locked_until IS NULL OR locked_until < now())",
            (timedelta(minutes=settings.decay_window_minutes),),
        )
        cur.execute(
            "DELETE FROM rate_limit WHERE window_start < %s",
            (_current_window() - timedelta(minutes=settings.window_length_minutes),),
        )
        return cur.rowcount