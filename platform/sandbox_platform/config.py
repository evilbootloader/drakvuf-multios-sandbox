"""Runtime configuration, from the environment.

Issue #36 (DRAFT-043).

Every value is read once at import. There is no config file: the service runs
from a systemd unit in the platform LXC, and an environment block is one
place to look rather than two.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
import argon2


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _bool(name: str, default: bool) -> bool:
    """Anything but a recognised true value is false.

    Fails closed on a typo, which matters for `console_enabled`: a feature flag
    that turns a capability ON because someone wrote `CONSOLE_ENABLED=ture` is
    worse than one that stays off.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # --- database ---------------------------------------------------------
    # Empty host selects the Unix socket. The API and Postgres share the
    # container, so there is no network hop and therefore no password to
    # store -- peer authentication as the `platform` OS user.
    database_url: str = os.environ.get(
        "DATABASE_URL", "postgresql:///sandbox_platform"
    )
    pool_min: int = _int("DB_POOL_MIN", 2)
    pool_max: int = _int("DB_POOL_MAX", 10)

    # --- object store -----------------------------------------------------
    #
    # TWO endpoints, and they are not interchangeable.
    #
    # SigV4 signs the Host header, so a presigned URL is valid only against
    # the host it was signed for -- there is no rewriting it afterwards. Dom0
    # reaches the store over the LAN; browsers reach it on the public name.
    # Each audience therefore needs a URL signed for its own hostname, which
    # means two clients over the same bucket.
    #
    # PUBLIC is the page's OWN origin, not a second one (issue #37). The store
    # uses path-style addressing, so every object URL begins `/analysis/`, and
    # what stands in front -- automation/web-front.conf on 443, or cloudflared
    # -- routes that path to the store and everything else to the API. One
    # origin, so the browser upload needs no CORS. A page opened on the API's
    # own port has no such front, and its uploads are blocked.
    #
    # The cost of sharing a namespace: no API or UI route may ever begin
    # `/analysis`, or the front sends it to the store and the route silently
    # disappears. Asserted in tests/test_objects.py.
    #
    # INTERNAL is also the only one that makes real network calls -- HEAD and
    # GET during admission. PUBLIC only ever signs, and signing is a local
    # computation, so the API never has to reach the public name.
    s3_internal_endpoint: str = os.environ.get(
        "S3_INTERNAL_ENDPOINT", "http://127.0.0.1:9000"
    )
    s3_public_endpoint: str = os.environ.get(
        "S3_PUBLIC_ENDPOINT",
        os.environ.get("S3_INTERNAL_ENDPOINT", "http://127.0.0.1:9000"),
    )
    s3_bucket: str = os.environ.get("S3_BUCKET", "analysis")
    s3_access_key: str = os.environ.get("S3_ACCESS_KEY", "")
    # Also what the ticket in every upload URL is made with (`upload_ticket`).
    # nginx has a copy of that key, so a new secret here means writing
    # /etc/nginx/upload-ticket.conf again: `make web_sandbox`, or
    # platform/garage/README.md. No setting turns the ticket off: to a store
    # with no front before it, it is a query that means nothing.
    s3_secret_key: str = os.environ.get("S3_SECRET_KEY", "")

    # MUST match the store's own configured region -- `MINIO_SITE_REGION` for
    # MinIO, `s3_region` in /etc/garage.toml for Garage. The region
    # is part of the SigV4 signing scope, so a mismatch fails every presigned
    # URL with a 403 that mentions the signature and never the region -- which
    # is a long afternoon if you do not know to look.
    #
    # For a self-hosted store this is a LABEL, not a routing directive: the
    # data lives wherever the container does. It says Europe because that is
    # where it is, which is what DRAFT-022's GDPR position should rest on
    # rather than on a default nobody chose.
    s3_region: str = os.environ.get("S3_REGION", "eu-central-1")

    # CA bundle for verifying the store's certificate on the internal link.
    # Garage serves plain HTTP and nginx terminates TLS in front of it, so this
    # verifies that certificate (platform/garage/README.md). Empty
    # means system trust, which is right in development and wrong in
    # deployment -- the LAN certificate is signed by the internal CA (#39).
    s3_ca_bundle: str = os.environ.get("S3_CA_BUNDLE", "")

    # Presigned URL lifetimes, seconds. Short by intent: a presigned URL is a
    # bearer capability, so its TTL is how long a leak stays useful.
    upload_ttl: int = _int("S3_UPLOAD_TTL", 900)        # 15 min
    artifact_get_ttl: int = _int("S3_ARTIFACT_GET_TTL", 300)   # 5 min

    # A worker's artifact tickets, separately from the browser's sample
    # upload above (2026-11-03). They shared `upload_ttl` until then, which
    # tied the push window of a finished analysis to the abandon sweep's
    # arithmetic (`abandon_margin`): raising one for Dom0's benefit would have
    # kept dead submissions a quarter of an hour longer. sandboxd mints a
    # ticket immediately before sending its batch (stages._collect), so what
    # this must cover is one batch of up to 64 artifacts, not the whole run;
    # its collect phase is bounded by `timing.COLLECT_BUDGET` (900 s), and
    # this exceeds it so a ticket never expires inside that window.
    artifact_upload_ttl: int = _int("S3_ARTIFACT_UPLOAD_TTL", 1800)   # 30 min

    # How long the store keeps an object before its lifecycle rule expires it
    # (issue #37). **This does not enforce anything** -- the store does the
    # deleting, from the rule its provisioning script installs. It exists so the
    # API knows the policy, and it MUST match RETENTION_DAYS there.
    #
    # Why the API needs to know: a job row is permanent and its objects are
    # not, so past this window `GET /jobs/{id}` would hand out presigned URLs
    # for objects the store has already removed -- a download link that 404s, with
    # nothing to tell a reader whether the artifact was lost or never existed.
    #
    # Age is an approximation of expiry, deliberately erring toward "gone":
    # lifecycle scans run on the store's own schedule -- daily at midnight on
    # Garage -- so an object may briefly
    # outlive the window. Withholding a link that would have worked is a much
    # smaller cost than offering one that will not.
    #
    # 0 disables it -- objects are kept indefinitely and nothing reclaims the
    # store but the quota refusing writes.
    retention_days: int = _int("RETENTION_DAYS", 30)

    # The analysis guests' user, for showing where a sample is dropped
    # (`launch.py`). DISPLAY ONLY: the host resolves the real path from its own
    # `sandboxd/config.py`. `make web_sandbox` renders it from the Makefile's
    # ANALYSIS_VM_USER, the same value `make sandboxd` writes there.
    analysis_username: str = os.environ.get("ANALYSIS_USERNAME", "user")

    # --- the listener (server.py; finding 24 of 2026-12-24) ----------------
    #
    # One process serves browsers and Dom0's heartbeats, so what one caller
    # can hold open is what every running job's lease depends on.
    #
    # Open connections, all callers together. A TLS connection costs 313 KiB
    # before it has said anything, so this is 320 MiB at worst on a 4 GiB
    # DomU. Ordinary use is a few dozen: cloudflared's, one per open job
    # page, and Dom0's. **Below the unit's LimitNOFILE by a wide margin on
    # purpose** (Makefile): accept() may take a whole backlog (2048) before
    # any of it is counted, and downloads and the database need descriptors.
    max_connections: int = _int("MAX_CONNECTIONS", 1024)
    # Seconds for a TLS handshake, for one whole request to arrive (every
    # body this API takes is JSON; samples and artifacts go to the store),
    # and for a client to read any of an answer that is waiting for it.
    tls_handshake_timeout: float = float(os.environ.get("TLS_HANDSHAKE_TIMEOUT", 10))
    request_timeout: float = float(os.environ.get("REQUEST_TIMEOUT", 30))
    write_timeout: float = float(os.environ.get("WRITE_TIMEOUT", 120))
    # Event streams: one per open page of a job that has not finished. Past
    # the first number the caller gets a 429, past the second anyone gets a
    # 503, and the page falls back to asking every 15 s (job.js). A quarter
    # of `max_connections`, so three quarters are left for everything else.
    max_event_streams_per_tenant: int = _int("MAX_EVENT_STREAMS_PER_TENANT", 32)
    max_event_streams: int = _int("MAX_EVENT_STREAMS", 256)
    # Downloads being packed: each reads the store, compresses and encrypts for
    # as long as its client takes to read it, with a few MiB in memory. 429 past
    # the first number, 503 past the second (`routers.jobs._FromStore`).
    max_downloads_per_tenant: int = _int("MAX_DOWNLOADS_PER_TENANT", 8)
    max_downloads: int = _int("MAX_DOWNLOADS", 24)
    # The same for the frames of the Screenshots tab, 64 KiB of each at a time.
    # A browser asks for the two dozen or so in sight at once, and all visitors
    # without an account are one caller.
    max_frames_per_tenant: int = _int("MAX_FRAMES_PER_TENANT", 128)
    max_frames: int = _int("MAX_FRAMES", 384)
    # Bytes of one request's body (app.BodyLimit). FastAPI reads it whole
    # before it runs a dependency, so before anybody has logged in; there was
    # no limit, and a few connections could fill the DomU's memory. The largest
    # a browser sends is a submission: under 8 KiB of names and arguments.
    # Every connection there may be, each with a full one, is 64 MiB.
    max_request_body: int = _int("MAX_REQUEST_BODY_BYTES", 64 * 1024)
    # How many bodies over 4 KiB are decoded at a time, for all callers that
    # are not a worker with a checked credential. Decoded, 64 KiB of nested
    # lists are 3 MiB, so this is 48 MiB at worst, where the 1,024 connections
    # had 3 GiB. The others wait: a login or a click is far under 4 KiB and
    # never does.
    max_large_bodies: int = _int("MAX_LARGE_BODIES", 16)
    # The same for a worker, whose credential is checked before the first
    # byte is read. /complete lists every artifact: 1,024 names of 718 bytes,
    # three times that if all of it is escaped, and their digests are 2.3 MiB.
    max_worker_body: int = _int("MAX_WORKER_BODY_BYTES", 4 * 1024 * 1024)

    # --- live console (DRAFT-056) -----------------------------------------
    #
    # OFF by default. This is the feature that lets a human drive a running
    # malware VM from a browser, and DRAFT-056 asks for it to be switchable
    # off without a redeploy while confidence is built.
    #
    # With the direction reversed -- Dom0 dials out, see
    # docs/architecture/live-console.md -- it is no longer an exception to
    # "Dom0 never listens", but it is still an interactive channel toward a
    # machine running malware and still the largest deliberate widening of
    # attack surface in the project.
    console_enabled: bool = _bool("CONSOLE_ENABLED", False)

    # A session nobody completes must not hold a slot forever. One heartbeat
    # interval plus margin: sandboxd cannot answer faster than its next beat,
    # which is the latency floor of dialling out rather than listening.
    console_pair_timeout: int = _int("CONSOLE_PAIR_TIMEOUT", 90)

    # **Which origins may open the operator's end of a console.** Empty means
    # same-origin: the handshake's `Origin` must match its own `Host`.
    #
    # The Same-Origin Policy does not apply to WebSockets, so a page on any
    # origin can open one to this endpoint and the browser will attach whatever
    # cookies its SameSite rules permit. `routers/auth.py` defends the JSON
    # routes with a required header, and records that this works because "a
    # cross-site HTML form cannot set a request header" -- a browser WebSocket
    # cannot set one either, so that defence does not reach here and `Origin`,
    # which the browser sets and script cannot forge, is what is left.
    #
    # **What this adds over SameSite, stated precisely rather than overclaimed.**
    # `sandbox_access` is SameSite=Lax, and a WebSocket handshake is not a
    # top-level navigation, so a cross-site dial carries no session cookie of
    # OURS. The exposure is the Access path: `Cf-Access-Jwt-Assertion` is
    # injected by Cloudflare from its own `CF_Authorization` cookie, whose
    # SameSite attribute is Cloudflare's to set and not ours to rely on. So this
    # is defence in depth for the credential we do not control, on the one
    # channel that streams a live malware VM's framebuffer and accepts input
    # back into it.
    #
    # Same-origin by default rather than an allowlist that must be filled in:
    # an unset value has to be SAFE here, because the alternative is a
    # deployment that silently has no check. Set this only where the browser's
    # origin legitimately differs from the Host this app sees.
    console_allowed_origins: tuple[str, ...] = tuple(
        o.strip().rstrip("/")
        for o in os.environ.get("CONSOLE_ALLOWED_ORIGINS", "").split(",")
        if o.strip()
    )

    # --- admission --------------------------------------------------------
    #
    # Refused before a URL is issued, then re-checked against the object's
    # real size -- a client's declared size is a claim, not a fact.
    #
    # At 1 GiB the binding constraint THROUGH THE TUNNEL is not this value:
    # Cloudflare caps request bodies (100 MB on current free plans). The web
    # front has no cap of its own. A sample between that cap and this one
    # fails at Cloudflare with their error page rather than here with
    # `rejected_size`, so the message the submitter sees will not mention this
    # setting. Dom0-side submission and LAN uploads are unaffected.
    #
    # Kept well above the tunnel deliberately: lowering it to match would also
    # reject samples the lab can already analyse -- CLAUDE.md records
    # `injector` round-tripping 12 MB byte-exact, and APKs go well beyond
    # that. 512 MiB until 2026-09-19, raised to 1 GiB by the operator; on
    # 2026-09-18 it briefly read 2 MiB, the three limits in this section
    # having been rotated by hand, which would have refused the 12 MB sample.
    max_sample_bytes: int = _int("MAX_SAMPLE_BYTES", 1024 * 1024 * 1024)

    # Admissions at a time, of all tenants and of one: `/uploaded` and
    # `/second-run`, which read a whole sample out of the store to hash it.
    # Past the second number the caller gets a 429, past the first anyone a
    # 503, both with Retry-After. Refused rather than made to wait: a waiting
    # one holds a thread of the pool of forty that also serves the heartbeats,
    # and what it waits for is up to 1 GiB. Ordinary samples take a fraction of
    # a second, so few ever meet this. Counted in this process, of which the
    # unit runs one; what holds across processes is the state in the UPDATE's
    # WHERE clause (`routers.jobs._moved_on`).
    max_admissions: int = _int("MAX_ADMISSIONS", 6)
    max_admissions_per_tenant: int = _int("MAX_ADMISSIONS_PER_TENANT", 2)

    # What one tenant may have reserved or stored in samples without a
    # completed run, together (finding 29 of 2026-12-24). A completed run is
    # paid for in analysis seconds; a sample that never runs, or whose run fails
    # at once, costs its owner next to nothing, and the store is one bucket for
    # everybody: one account could fill it, after which no sample and no result
    # of anybody's was accepted. Declared sizes, like `max_job_result_bytes`
    # below and for the same reason.
    #
    # 20 GiB is twenty samples of the largest size waiting at once, and 5 % of
    # the Makefile's 400 GiB quota. 0 disables it.
    max_unrun_sample_bytes: int = _int(
        "MAX_UNRUN_SAMPLE_BYTES", 20 * 1024 * 1024 * 1024
    )

    # Jobs of one tenant that ended before a host had them -- cancelled,
    # refused -- in the last 24 hours, past which no more are taken. Such a job
    # costs nothing and its row is never deleted, so making and cancelling them
    # filled the database for free. Jobs that run, wait or ran do not count: a
    # batch of any size is submitted as before. 0 disables it.
    max_unrun_jobs_per_day: int = _int("MAX_UNRUN_JOBS_PER_DAY", 1000)

    # What one tenant may have in the store in all, samples and results, inside
    # RETENTION_DAYS (`queries.STORED_BYTES`). Past it nothing new is taken and
    # what is still queued is refused; what runs is finished, so an account can
    # go over by MAX_JOB_RESULT_BYTES for each of its running jobs. 300 GiB is
    # three quarters of the Makefile's 400 GiB quota: chosen so that no account
    # can fill the store alone, not from what accounts use, which was not
    # measured. 0 disables it.
    max_stored_bytes_per_tenant: int = _int(
        "MAX_STORED_BYTES_PER_TENANT", 300 * 1024 * 1024 * 1024
    )

    # What a run is charged for beside its trace, in seconds, as an estimate:
    # the clock goes from the claim to the last report, so the clone, the
    # sample's start, the postprocessing and the upload are in it. Used only
    # to count jobs that have not been charged yet against the balance
    # (`routers.jobs._time_for_run`); what is charged is measured. An ordinary
    # short run comes to about this much. 0 would let a tenant queue thousands
    # of one-second traces that take a minute each.
    run_overhead_seconds: int = _int("RUN_OVERHEAD_SECONDS", 60)

    # Ceiling on a SINGLE uploaded artifact, bound into the presigned POST
    # policy the same way max_sample_bytes is (issue #37).
    #
    # **4 GiB minus 16 bytes, the ceiling the download path had** until
    # 2026-11-14: the hand-written ZIP writer put 32-bit sizes in each local
    # header, so a larger entry could not be served, and this cap was pinned
    # to it. packaging.py writes every entry as Zip64 since (stream-zip), so
    # the download no longer bounds one artifact; the value is kept as
    # deployed rather than raised in passing. Past 5 GB a presigned POST
    # cannot carry the object either -- S3's single-request limit, which only
    # multipart upload gets around, and neither form here provides that.
    #
    # 2 GiB until 2026-11-03, raised with the per-job budget below when runs
    # went to 20 minutes: the largest result set to that date was 1.74 GB
    # whole, so the old ceiling had never bound, but a 20-minute `dumps.zip`
    # or pcap can plausibly reach it.
    #
    # It caps ONE object and does not bound a job, which is a different
    # question: `memdump` dumps the memory regions a process writes, so a run
    # yields many small files rather than one large one, and `max_length` on
    # the request bounds names per call rather than per job -- a worker may
    # call the endpoint repeatedly. `max_job_result_bytes` below is the bound
    # that matters.
    max_artifact_bytes: int = _int("MAX_ARTIFACT_BYTES", 0xFFFFFFF0)

    # Total result bytes one attempt may be issued upload tickets for, summed
    # in DECLARED sizes and enforced when a ticket is minted -- before the
    # bytes land, not after.
    #
    # **This exists because the bucket quota is not a prompt guard.** Measured
    # 2026-08-24: 3 MiB was written into a 1 MiB quota with every write
    # accepted, because MinIO enforces quotas against usage statistics its
    # background scanner refreshes rather than at write time. The same bucket
    # refused ~45s later. So the quota stops accumulation over days and permits
    # an overshoot bounded by write rate times scanner interval -- which is not
    # a documented contract and should not be leaned on.
    #
    # Garage's quota is `garage bucket set-quotas --max-size` and its
    # promptness is UNMEASURED, so assume the same shape: a bound on days, not
    # on the next write.
    #
    # Declared sizes are sound accounting here: the presigned POST policy binds
    # each upload to the size it was declared with, so a worker cannot declare
    # one byte and upload a gigabyte.
    #
    # 8 GiB since 2026-11-03, for 20-minute traces (the submit ceiling went
    # from 600 s to 1200 s on 2026-11-02); 4 GiB before, unmeasured. Measured
    # at the change: the largest completed result set in the preceding 14
    # days was 1.74 GB, none truncated -- so the old value had not yet bound,
    # and this one is headroom for runs seven times longer than the 180 s
    # ones those sets came from. Set it from the arithmetic that actually
    # matters: (jobs expected inside the retention window) x (this value)
    # should stay under the bucket quota, or the store fills before retention
    # reclaims anything. At 8 GiB against the Makefile's 100 GiB quota that
    # is twelve full-size jobs in thirty days.
    max_job_result_bytes: int = _int(
        "MAX_JOB_RESULT_BYTES", 8 * 1024 * 1024 * 1024
    )

    # How much of a sample libmagic sees. It needs a header, not a file, and
    # this bounds what an attacker-controlled parse costs in the process that
    # holds every credential on the platform.
    magic_bytes: int = _int("MAGIC_BYTES", 8192)

    # **`WORKER_TOKEN` is gone from the platform** (DRAFT-061). The worker
    # channel used one shared string plus an `X-Worker-Id` header that nothing
    # bound to it, so any token holder could act as any worker -- KNOWN GAP
    # (DRAFT-043/046). Credentials are per worker now, live in
    # `workers.token_hash`, and are issued by `create_worker.py`; the id is
    # looked up FROM the token, so there is no setting for it to be.
    #
    # sandboxd still reads a `WORKER_TOKEN` from its own environment -- that is
    # now ITS credential rather than a secret both ends share.

    # A lease is bookkeeping, not a resource reservation. It expires so a
    # dead worker's jobs stop occupying the queue; it frees nothing on Dom0.
    lease_seconds: int = _int("LEASE_SECONDS", 120)

    # How long past its lease a job whose host has said `cleaning` is waited
    # for: the clone is gone, its heartbeat has ended, and one report is left,
    # which sandboxd tries five times with up to 60 s each (api.RETRY_BACKOFF,
    # 318 s in all). After this it was lost, and the job ends as `interrupted`.
    terminal_report_seconds: int = _int("TERMINAL_REPORT_SECONDS", 600)

    # Server-side long-poll budget for /worker/claim. Long-polling rather
    # than a tight loop, because the arrangement this replaces logged one
    # "Holding: need ..." line per second forever with no backoff.
    claim_poll_seconds: float = float(os.environ.get("CLAIM_POLL_SECONDS", 20))
    claim_poll_interval: float = float(os.environ.get("CLAIM_POLL_INTERVAL", 1.0))

    # --- maintenance ------------------------------------------------------
    # How often the sweep in maintenance.py runs. 0 disables it, which is
    # right for tests and wrong everywhere else: with it off, the lease TTL
    # does not expire and abandoned submissions accumulate.
    maintenance_interval: float = float(os.environ.get("MAINTENANCE_INTERVAL", 30))

    # Added to upload_ttl before a `received` job is abandoned. Margin over a
    # measured boundary rather than the boundary itself: a client that starts
    # its upload at second 899 is still mid-request when the policy expires.
    abandon_margin: int = _int("ABANDON_MARGIN_SECONDS", 300)

    # Seconds after which the sweep empties an upload that was never admitted
    # (`maintenance.expire_uploads`). A day, so that a question the next
    # morning still finds it. The upload of every such job is looked for again
    # after this long, until the store's retention has passed: one that is sent
    # slowly can still arrive.
    upload_kept: int = _int("UNADMITTED_UPLOAD_KEPT_SECONDS", 24 * 3600)

    # --- browser identity -------------------------------------------------
    #
    # Cloudflare Access authenticates the human and forwards a signed JWT in
    # `Cf-Access-Jwt-Assertion`. Verifying it here is what gives the browser
    # routes an identity at all -- see auth.access_identity.
    #
    # REQUIRE_ACCESS_JWT is set PER LISTENER, in the systemd unit rather than
    # in api.env, because the two listeners have different front doors: the
    # browser one sits behind Access, and the mTLS one is gated by a client
    # certificate at the TLS layer before any handler runs. Enforcing it on
    # both would lock out Dom0 and the command-line tools, which hold
    # certificates and not browser sessions.
    #
    # **`_bool`, not a hand-written `== "1"`.** This was the one boolean here
    # parsed by hand, and it accepted the single spelling `1` -- so
    # `REQUIRE_ACCESS_JWT=true`, which is exactly what works for
    # `CONSOLE_ENABLED` and `REGISTRATION_OPEN`, left this False and Access
    # verification off. That is the direction `_bool`'s docstring argues
    # against, and with a stronger claim on the argument than `console_enabled`
    # has: a false `console_enabled` keeps a capability shut, while a false
    # `require_access_jwt` fails OPEN -- `auth.access_identity` returns None
    # without ever reading the header, so the browser routes lose their
    # identity rather than gain a closed door.
    #
    # `_bool` accepts `"1"`, so a deployment whose unit already sets
    # `REQUIRE_ACCESS_JWT=1` parses identically before and after this change;
    # only the other spellings changed meaning. tests/test_config.py asserts
    # every bool field on this class goes through `_bool`, so the next one
    # cannot be written by hand.
    require_access_jwt: bool = _bool("REQUIRE_ACCESS_JWT", False)

    # e.g. https://yourteam.cloudflareaccess.com -- where the signing keys live.
    access_team_domain: str = os.environ.get("ACCESS_TEAM_DOMAIN", "").rstrip("/")

    # The Access application's AUD tag. Checked on every token: without it a
    # valid JWT for ANY application in the account would be accepted here.
    access_aud: str = os.environ.get("ACCESS_AUD", "")

    # --- credentials this platform issues itself (DRAFT-061) --------------
    #
    # Empty is NOT a usable key: `jwt.encode(payload, "")` succeeds and
    # `jwt.decode(token, "")` verifies it, so an unset value would mean tokens
    # signed with the empty string that verify perfectly against themselves --
    # anyone who guesses it is unset can mint any `sub` they like.
    #
    # Nothing here enforces that, deliberately. The refusal belongs at the use
    # site, the way `authenticated_worker` refuses a credential that names no
    # worker rather than waving it through: this module only reads the
    # environment, and raising at import would take down a process that may
    # never sign anything. It is `credentials._require_signing_key()`, called by
    # BOTH `mint_access_token` and `decode_access_token` -- guarding only the
    # minting side would leave a service that refuses to issue tokens and
    # cheerfully accepts forged ones.
    jwt_signing_key: str = os.environ.get("JWT_SIGNING_KEY", "")

    # **Units in the name, on both sides.** These are two different scales for
    # two different jobs, and the failure mode of getting them confused is
    # silent: an operator setting ACCESS_TOKEN_TTL=3600 meaning seconds would
    # have bought a 60-hour access token, and nothing would have said so.
    # Renamed while nothing consumed them yet, which is the only cheap moment.
    #
    # Short access, long refresh: the access token goes out with every request
    # and the refresh token to one route, so what is copied more easily lives
    # shorter. Both end when the owner signs out or changes the password: the
    # refresh token is a row, and the access token is compared with the
    # identity's `session_generation` (`auth.live_claims`).
    access_token_ttl_minutes: int = _int("ACCESS_TOKEN_TTL_MINUTES", 60)
    refresh_token_ttl_days: int = _int("REFRESH_TOKEN_TTL_DAYS", 1)

    # How long after signing in a session can be renewed at all. Each renewal
    # gives a refresh token its whole lifetime again, so without an end a copied
    # one was good for ever. No page renews (they ask for a sign-in after the
    # access token's hour); this is for clients of the API that do.
    session_max_days: int = _int("SESSION_MAX_DAYS", 30)

    # Telegram is the out-of-band channel for signup verification and password
    # reset (DRAFT-061 decisions 1 and 2), and for the code that turning the
    # second factor on asks a linked account for; chosen over SMS because it
    # needs no carrier, no per-message cost, and stores a numeric user id
    # instead of a phone number -- a much smaller thing to hold, though still
    # personal data and still in DRAFT-022 scope.
    #
    # **Outbound only, via getUpdates polling, never a webhook.** A webhook is
    # an inbound HTTP endpoint, and this platform has none by design -- no
    # public IP, no open ports, everything through the tunnel. Reaching
    # api.telegram.org from the DomU is unevidenced so far and worth confirming
    # before anything depends on it.
    #
    # Empty must be refused where the call is made, not here. See the note at
    # `jwt_signing_key` above.
    telegram_bot_token: str = os.environ.get("TELEGRAM_BOT_TOKEN", "")

    # **The bound a rate limiter cannot express.** Each argon2id hash holds its
    # full memory cost for as long as it runs, so N requests arriving together
    # allocate N x `argon_params.memory_cost` before any rate-limit window has
    # closed. Limiting attempts per minute does nothing about attempts in the
    # same millisecond; this is what does.
    #
    # 4 x 64 MiB = 256 MiB, against a 4096 MiB DomU (`CURRENT-STATE.md`, applied
    # 2026-09-12) also running Postgres, the object store, uvicorn and
    # cloudflared. Raise
    # it only alongside the host, and recompute the product -- the number that
    # matters is `memory_cost x this`, never either alone.
    max_concurrent_hashes: int = _int("MAX_CONCURRENT_HASHES", 4)

    # argon2id at RFC 9106's LOW_MEMORY profile: m=64 MiB, t=3, p=4. The HIGH
    # profile is m=2 GiB, which on this host is half the machine for one login.
    #
    # `p=4` matches the DomU's 4 vCPUs as of 2026-09-12; it was asking for four
    # lanes on a two-vCPU host before that reboot.
    #
    # **`default_factory`, because a dataclass refuses an unhashable default**
    # -- `Parameters.__hash__` is None, and assigning the profile directly
    # raised at import, which took the sandboxd suite down with it since its
    # tests import this module.
    #
    # The cost parameters are encoded into each hash string, so raising them
    # later is a rehash-on-next-login rather than a migration. What this shape
    # does NOT give is an environment override: changing m, t or p is a code
    # change and a deploy, which is the one thing this module's header argues
    # against. Worth revisiting the first time someone needs to raise the cost
    # on a running host.
    argon2_params: argon2.Parameters = field(
        default_factory=lambda: argon2.profiles.RFC_9106_LOW_MEMORY
    )

    jwt_issuer: str = os.environ.get("JWT_ISSUER", "")
    jwt_audience: str = os.environ.get("JWT_AUDIENCE", "")

    # **OFF by default**, like `console_enabled` and for the same reason: a
    # flag that opens a capability must not be opened by forgetting to set it.
    # `_bool` fails closed on a typo, which is what makes that true in practice.
    #
    # What it gates is not "an account" but the OPENING GRANT -- `tenants`
    # defaults to an hour of prepaid analysis seconds, so an open registration
    # route is free malware-analysis compute for anyone who can make an email
    # address and a Telegram account. Closed, the only way in is
    # `create_user.py`, run by an operator.
    #
    # Closing it also stops `/start` creating identities, so the row growth that
    # signup permits stops with it rather than continuing silently.
    registration_open: bool = _bool("REGISTRATION_OPEN", False)

    # Signups one Telegram account may try with a good code. Each tells whether
    # an address is registered -- it works, or it does not -- so this is how
    # many addresses an account can ask about (finding 08 of 2026-12-24). At
    # one, somebody whose address is taken asks the operator; the bot says so.
    max_signup_attempts: int = _int("MAX_SIGNUP_ATTEMPTS", 1)

    # **Does an unauthenticated caller on this listener mean infrastructure?**
    #
    # OFF by default, and that default is the security property. Until
    # DRAFT-061 this was INFERRED from `REQUIRE_ACCESS_JWT` being unset:
    # `visible_to(None)` returned `TRUE` and scoped nothing, on the reasoning
    # that no Access token could only mean "arrived over the mTLS listener,
    # already gated by a client certificate". That reasoning was sound and it
    # was invisible -- one deployment mistake away from handing every job to
    # anyone, with nothing in the schema or the code saying so.
    #
    # Naming it makes the dangerous state something an operator has to ASK for.
    # Set it on a listener reachable only over the LAN behind a client
    # certificate, and nowhere else. After the cut-over it should be set
    # nowhere at all: the browser listener never wants it, and the worker
    # channel authenticates per worker now rather than by being unauthenticated
    # in a trusted place.
    infrastructure_listener: bool = _bool("INFRASTRUCTURE_LISTENER", False)

    # --- login throttling (DRAFT-061) -------------------------------------
    #
    # Two mechanisms, deliberately. The per-bucket window below is the DoS
    # guard and runs before argon2; per-account lockout is the credential-
    # stuffing guard and runs after the account is identified. Neither
    # substitutes for the other: a window cannot stop a slow distributed
    # attack, and lockout cannot stop a flood against addresses that do not
    # exist.
    #
    # Both can be used up for an address by anybody who knows it. A browser its
    # owner has signed in from is counted by itself (`throttle.count_attempt`),
    # with the same number.
    attempts_per_window: int = _int("ATTEMPTS_PER_WINDOW", 5)
    window_length_minutes: int = _int("WINDOW_LENGTH_MINUTES", 5)

    lockout_threshold: int = _int("LOCKOUT_THRESHOLD", 5)
    lockout_duration_minutes: int = _int("LOCKOUT_DURATION_MINUTES", 5)

    # How long a failure counts against an account. Without decay a counter
    # only ever rises, and an account locks on its fifth lifetime typo.
    decay_window_minutes: int = _int("DECAY_WINDOW_MINUTES", 5)

    # Wrong second-factor codes with the RIGHT password that an account takes in
    # `throttle.WRONG_CODE_PERIOD` (30 days) before only a recovery code or a
    # new password signs in. Six digits, of which three are good at any moment:
    # 50 a month is one chance in 500 per year. The five-minute lockout alone
    # let 860 a day through. Somebody who mistypes once a day reaches 30.
    max_wrong_codes: int = _int("MAX_WRONG_CODES", 50)

    # **Which header carries the real client address, or empty for none.**
    #
    # Empty means use the socket peer, which is correct in development and for
    # any deployment where the app is reachable directly. Behind a proxy the
    # peer is always the proxy, so every user would share one bucket and the
    # limit would be global rather than per-client.
    #
    # `CF-Connecting-IP` is right for the tunnel and for the web front, which
    # sets it too (automation/web-front.conf). **It is a trust boundary
    # exactly like the verified-subject header**: whatever is named here must
    # be set by the proxy unconditionally on every request, because anything a
    # caller can set themselves turns the limiter into decoration -- rotate the
    # header, reset the bucket. The listener is on the LAN as well, so it is
    # believed only from the proxy: `trusted_proxy_addresses`.
    #
    # Defaulting to empty is the conservative direction: a misconfiguration
    # makes the limit too coarse, never absent.
    trusted_client_ip_header: str = os.environ.get("TRUSTED_CLIENT_IP_HEADER", "")

    # Where that header is believed from, beside this machine itself, on which
    # the front and cloudflared run (`routers.auth._from_proxy`): addresses, separated by
    # commas. Everybody else is counted by the address they connect from. Until
    # 2026-12-24 every host on the LAN could name a new client in each request
    # and was never limited (finding 07).
    trusted_proxy_addresses: frozenset[str] = frozenset(
        a.strip() for a in os.environ.get("TRUSTED_PROXY_ADDRESSES", "").split(",") if a.strip())



settings = Settings()
