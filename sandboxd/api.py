"""The worker channel: sandboxd's side of the platform API.

Issue #41 (DRAFT-060). `platform/fake_worker.py` walks this whole protocol and
is the reference; where this differs from it, the difference is deliberate and
says so.

**Dom0 never listens.** Every exchange here is outbound, which is the property
that lets the analysis host sit behind a firewall with no inbound rule at all.
Two consequences worth stating rather than rediscovering:

  * A cancellation cannot be pushed. The heartbeat RESPONSE is the only channel
    by which a running job learns it was cancelled.
  * A worker that stops heartbeating stops learning, which is correct -- its
    lease then lapses and the platform marks the record interrupted.

**Two clients, and the split is a credential boundary.** The worker channel
carries the bearer token and Dom0's client certificate. The object store gets a
separate client carrying NEITHER: a presigned URL is already authorised by the
signature in its query string, so sending the token spends a credential on a
request that does not need it, and the worker token has no business reaching
the object store. It still verifies the CA, because the internal store's
certificate is signed by ours.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from . import config, naming
from .tls import ssl_context

# The API long-polls /claim (20s in production) so an idle worker is not a
# busy-loop. The client timeout must exceed that or every idle claim looks
# like a network failure.
CLAIM_TIMEOUT = 90.0
DEFAULT_TIMEOUT = 60.0

# A transient network fault must not end the daemon: Dom0 and the platform VM
# are separate machines and one of them restarting is ordinary. A 4xx is NOT
# retried -- it means this client and that server disagree about the protocol,
# and repeating the request cannot fix a disagreement.
RETRY_BACKOFF = (1.0, 2.0, 5.0, 10.0)


class _WithoutQuery(logging.Filter):
    """httpx writes a line for every request at INFO, the daemon's level, with
    the whole address. In the store's, the query IS the capability: a
    download's signature, an upload's ticket. The line stays, without it."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(a.copy_with(query=None) if isinstance(a, httpx.URL) else a for a in record.args)
        return True


logging.getLogger("httpx").addFilter(_WithoutQuery())


def _taken(r: httpx.Response) -> None:
    """`raise_for_status` for the store. httpx's own text has the whole address
    in it, and what is raised here becomes the job's `failure_reason`."""
    try:
        r.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise httpx.HTTPStatusError(f"the store answered {r.status_code} to {r.request.method} {r.url.copy_with(query=None)}",
                                    request=exc.request, response=r) from None


class ProtocolError(RuntimeError):
    """The server refused the request itself: 4xx.

    Distinct from a transport failure because the responses differ. This is a
    bug in one side or the other and repeating it is pointless; a transport
    failure is worth waiting out.
    """


class TooLarge(ProtocolError):
    """413: what was asked for passes the job's result budget, or one file the
    ceiling of one. The next, smaller, request may be granted."""


class SampleMismatch(RuntimeError):
    """The downloaded bytes are not the ones the platform admitted.

    Its own class, not a `ProtocolError`, because it is not a disagreement
    about the protocol -- both sides spoke it correctly. It means the object
    in the store changed between admission and this download, and the only
    safe response is to refuse the job: the whole value of a report is that
    it describes the file its SHA-256 names.
    """


@dataclass(frozen=True)
class Lease:
    job_id: str
    target_os: str
    submitted_filename: str
    required_mib: int
    attempt: int
    sample_url: str
    sha256: str | None
    lease_expires_at: str
    plugins: list[str]
    timeout: int
    # None: the platform did not send it, and the guest's default applies
    # (`stages._trace_options` only overlays a bool).
    disable_sysret: bool | None
    # Where this job's traffic may go (DRAFT-057). The NAME of an exit this
    # host declared, never an endpoint the submitter supplied.
    #
    # `None` means the platform said nothing -- an older deployment, or a job
    # queued before egress existed -- and `stages._resolve_exit` reads that as
    # `offline`. The safe reading of "nobody said" is "no way out".
    egress_exit: str | None = None
    egress_mode: str | None = None
    # Where to drop the sample and what to pass it (2026-11-01). A location
    # KEY, a `/`-joined subfolder and the command line as typed; all three are
    # checked by `guests.resolve_launch` before a clone exists. None is the
    # guest's default directory and no arguments -- what an older platform,
    # or a job that chose nothing, gets.
    drop_location: str | None = None
    drop_subdir: str | None = None
    arguments: str | None = None
    # A shell line that starts the sample instead of the normal launch
    # (2026-12-26), as typed; checked with the three above.
    launch_command: str | None = None
    # Whose rights the sample starts with, a `guests.RunAs` value (2026-12-26);
    # checked with the four above. None is the guest's default.
    run_as: str | None = None
    # The upload is a ZIP or 7z to unpack: the path in it of the file to start,
    # as its checked parts, and its password (2026-12-26, sandboxd/unpack.py).
    # None: the upload is the sample. Not in the repr, which is what a log prints.
    archive_member: tuple[str, ...] | None = None
    archive_password: str | None = field(default=None, repr=False)
    # Run the sample again with hooks on what the first run's memory showed
    # (2026-11-14, sandboxd/stagehints.py). False from a platform that does
    # not send it: one run, as every job was.
    second_pass: bool = False
    # A job made from a finished one, to run its sample again ("Run again"
    # on the job page): that job's id, and where to read the lines its
    # memory gave -- its `hints.txt` artifact. None for every other job.
    second_run_of: str | None = None
    hints_url: str | None = None
    # Give the clone the host's display card (sandboxd/passthrough.py). Only
    # leased while the claim said `gpu_free`.
    use_gpu: bool = False


@dataclass(frozen=True)
class Unusable:
    """A lease for a job this host must fail, not run: the platform admitted a
    sample name that `naming.sample_name_admissible` refuses.

    Returned rather than raised (2026-11-03) because the job id is sound and
    the job is the thing that is wrong, so the daemon can report it failed and
    the queue moves on. Raised as a `ProtocolError`, it was treated as "the
    two sides disagree" and the same job was leased again on every claim --
    see `Daemon._claim_once`. A job id that is not a UUID is still a
    `ProtocolError`: there is nothing sound to report against.
    """

    job_id: str
    reason: str


@dataclass(frozen=True)
class Reserved:
    """**Not an error, and must never be logged as one.**

    A job too large for this worker's current free memory is holding its place
    at the head of the queue rather than being starved by smaller ones behind
    it. Logging it as a failure is how an operator comes to believe the queue
    is broken when it is working exactly as designed.
    """

    blocking_job_id: str
    need_mib: int


@dataclass(frozen=True)
class Idle:
    pass


@dataclass(frozen=True)
class Heartbeat:
    lease_expires_at: str
    cancel_requested: bool
    # Rides the same channel as cancellation, for the same reason: Dom0 has no
    # inbound listener, so a console session cannot be pushed either. The
    # operator sets it on the job row and the worker finds out on its next
    # beat, then dials OUT (DRAFT-056).
    console_requested: bool = False


@dataclass(frozen=True)
class Ticket:
    url: str
    fields: dict
    expires_in: int


class WorkerAPI:
    def __init__(
        self,
        base_url: str,
        token: str,
        worker_id: str,
        *,
        cacert: str | None = None,
        client_cert: tuple[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
        store_transport: httpx.BaseTransport | None = None,
    ):
        self.worker_id = worker_id
        self._base = base_url.rstrip("/")

        # `transport` is for tests only. It is a separate parameter rather than
        # a mode flag so that production code cannot select it by accident: a
        # daemon with no transport argument builds a real TLS client.
        common: dict[str, Any] = {"timeout": DEFAULT_TIMEOUT}
        if transport is None:
            common["verify"] = ssl_context(cacert, client_cert)

        self._http = httpx.Client(
            base_url=self._base,
            # **No `X-Worker-Id`.** The platform derives the worker id from
            # the credential itself (DRAFT-061), so sending one would be a
            # claim with nothing behind it -- and the whole point of the change
            # is that a claim and a token can no longer disagree.
            headers={"Authorization": f"Bearer {token}"},
            transport=transport,
            **common,
        )

        # Neither the token nor the certificate. See the module docstring.
        store_kw: dict[str, Any] = {"timeout": DEFAULT_TIMEOUT}
        if store_transport is None and transport is None:
            store_kw["verify"] = ssl_context(cacert)
        self._store = httpx.Client(
            transport=store_transport or transport, **store_kw
        )

    def close(self) -> None:
        self._http.close()
        self._store.close()

    def __enter__(self) -> WorkerAPI:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- request bodies, built as pure functions ---------------------------
    #
    # Separated so a test can check them against the SERVER's own pydantic
    # models without a running server. If RegisterRequest or ClaimRequest
    # changes shape, sandboxd's tests fail rather than the daemon failing at
    # 3am against a platform that was upgraded.
    #
    # **None of the three carries `worker_id`.** DRAFT-061 removed it from
    # `RegisterRequest`, `ClaimRequest` and `ReconcileRequest`; the platform
    # derives the worker from the credential's hash, so there is nothing for a
    # claim and a token to disagree about. Sending it anyway was harmless only
    # by accident -- those three models do not set `extra="forbid"`, unlike
    # `Manifest` and `ArtifactEntry` -- and it contradicted the header comment
    # in `__init__` saying such claims no longer exist. `self.worker_id` stays
    # on the object: `stages._start_console` passes it to the relay, and it is
    # what this host calls itself in its own logs.

    def register_body(self, *, total_mib: int, total_vlans: int,
                      total_slots: int, pipelines: dict[str, int],
                      exits: tuple = (), gpu: bool = False) -> dict:
        return {
            "total_mib": total_mib,
            "total_vlans": total_vlans,
            "total_slots": total_slots,
            # Derived on Dom0 from misc/<os>_sandbox.cfg plus this host's
            # overhead -- see resources.required_mib. Computing it on the
            # platform instead would recreate the two-files-free-to-disagree
            # failure platform.env exists to prevent.
            "pipelines": [{"os": os_, "required_mib": mib}
                          for os_, mib in sorted(pipelines.items())],
            # The ways out this host has (DRAFT-057), for exactly the same
            # reason `pipelines` is declared here rather than assumed there:
            # only Dom0 knows what its own interfaces are. The platform offers
            # the submitter this set and nothing else, which is the whole
            # mechanism keeping `direct` off the web UI -- a host that does not
            # declare it makes it unselectable, with no second switch to
            # disagree with the first.
            #
            # `interface` is deliberately NOT sent. The platform has no use for
            # a Dom0 device name, and a browser has less; it would be internal
            # topology published to every reader of the submit form.
            "exits": [{"name": e.name, "mode": e.mode.value,
                       "country": e.country, "caveats": list(e.caveats)}
                      for e in exits],
            # Whether an analysis here can ask for a display card. Whether it
            # is free is said at every claim.
            "gpu": gpu,
        }

    def claim_body(self, *, free_mib: int, free_vlans: int,
                   free_slots: int, gpu_free: bool = False) -> dict:
        return {"free_mib": free_mib, "free_vlans": free_vlans,
                "free_slots": free_slots, "gpu_free": gpu_free}

    def reconcile_body(self, live_job_ids: list[str]) -> dict:
        return {"live_job_ids": list(live_job_ids)}

    # -- calls --------------------------------------------------------------

    def register(self, *, total_mib: int, total_vlans: int, total_slots: int,
                 pipelines: dict[str, int], exits: tuple = (),
                 gpu: bool = False) -> None:
        """Announce what this host can afford. Upsert; safe on every restart."""
        self._post("/api/v1/worker/register", json=self.register_body(
            total_mib=total_mib, total_vlans=total_vlans,
            total_slots=total_slots, pipelines=pipelines, exits=exits, gpu=gpu))

    def reconcile(self, live_job_ids: list[str]) -> list[str]:
        """Tell the platform what is genuinely still running here.

        **Sent before the first claim, and after a sweep the list is empty.**
        That is what makes the lease TTL safe: the TTL expires bookkeeping,
        while reading Dom0's real state is what decides -- and sandboxd's real
        state after a sweep is that it holds nothing.

        Returns the ids the platform consequently marked interrupted, which is
        worth logging: it is the only record that work was lost.
        """
        r = self._post("/api/v1/worker/reconcile",
                       json=self.reconcile_body(live_job_ids))
        return [str(i) for i in r.json().get("interrupted", [])]

    def claim(self, *, free_mib: int, free_vlans: int,
              free_slots: int, gpu_free: bool = False) -> Lease | Reserved | Idle:
        r = self._post(
            "/api/v1/worker/claim",
            json=self.claim_body(free_mib=free_mib, free_vlans=free_vlans,
                                 free_slots=free_slots, gpu_free=gpu_free),
            timeout=CLAIM_TIMEOUT,
        )
        body = r.json()
        status = body.get("status")
        if status == "leased":
            # **Validated at the boundary, before anything joins them to a
            # path.** These two become directory and file names under root on
            # Dom0; `naming` says why that cannot be left to the sender.
            #
            # A job id that is not a UUID is a `ProtocolError`: the platform
            # mints them, so one that fails the grammar means the two sides
            # disagree about what a lease may say, and repeating the request
            # cannot fix that. A sample NAME this side refuses is different
            # (2026-11-03): the id is sound, the job is what is wrong, and
            # raising here leased the same job again on every claim. It is
            # returned as `Unusable` so the daemon fails that one job.
            try:
                job_id = naming.job_id_admissible(str(body["job_id"]))
            except ValueError as exc:
                raise ProtocolError(f"unusable lease: {exc}") from exc
            try:
                filename = naming.sample_name_admissible(
                    body["submitted_filename"])
                # Its last part becomes the sample's file name on Dom0
                member = body.get("archive_member")
                if member is not None:
                    member = naming.archive_path(member, windows=body["target_os"] == "windows")
                # Goes to the unpacking child in its environment
                password = body.get("archive_password")
                if password is not None:
                    if not isinstance(password, str) or "\0" in password:
                        raise ValueError("the archive password is not text")
                    password.encode()   # half a surrogate pair is no text either
            except ValueError as exc:
                return Unusable(job_id=job_id, reason=f"unusable lease: {exc}")

            # The trace timeout becomes drakvuf's `-t` as the lease says it.
            # The platform bounds it at submission; bounded again here, like
            # the name, because a platform bug or compromise that said
            # 10000000 would hold a VLAN and the clone's memory until the
            # reaper noticed (review L-3). `True` is an int to Python and is
            # not a timeout.
            timeout = body.get("timeout", 180)
            if (isinstance(timeout, bool) or not isinstance(timeout, int)
                    or not 0 <= timeout <= config.TRACE_TIMEOUT_MAX):
                return Unusable(job_id=job_id, reason=(
                    f"unusable lease: timeout {timeout!r} is not an integer "
                    f"from 0 to {config.TRACE_TIMEOUT_MAX}"))

            return Lease(
                job_id=job_id,
                target_os=body["target_os"],
                submitted_filename=filename,
                required_mib=body["required_mib"],
                attempt=body["attempt"],
                sample_url=body["sample_url"],
                sha256=body.get("sha256"),
                lease_expires_at=body["lease_expires_at"],
                # `.get`, like console_requested above: the worker channel has
                # to tolerate the two sides being deployed minutes apart, and
                # a missing egress field must mean `offline` rather than an
                # exception that strands the job.
                egress_exit=body.get("egress_exit"),
                egress_mode=body.get("egress_mode"),
                # Same `.get`, same reason, and `or []` on top because the
                # platform sends null for a job queued before migration 0010.
                # Empty means the measured defaults -- `stages._trace_options`
                # owns that reading.
                plugins=body.get("plugins") or [],
                # `.get(key, default)` and NOT `or`, because `0` and `False`
                # are both values a submitter can hold. `or` read an unticked
                # `disable_sysret` as "absent" and put the flag back on, so the
                # box could not be unticked from the form at all. Only a
                # platform too old to send the field takes the fallback, and
                # for `disable_sysret` that is None: the guest's own default,
                # not a flag this side would have to keep in step with it.
                #
                # `timeout=0` carries the same "empty means the measured
                # defaults" reading as `plugins` above -- it is what migration
                # 0011 backfills onto rows queued before the column existed --
                # so it has to reach `_trace_options` intact to mean that.
                timeout=timeout,
                disable_sysret=body.get("disable_sysret"),
                # `.get` for the same skew. Not checked here: none of the
                # three becomes a Dom0 path, so a bad one fails its own job
                # (`stages.run`) instead of the whole claim.
                drop_location=body.get("drop_location"),
                drop_subdir=body.get("drop_subdir"),
                arguments=body.get("arguments"),
                launch_command=body.get("launch_command"),
                run_as=body.get("run_as"),
                archive_member=member,
                archive_password=password,
                # `is True`: anything else a skewed platform sends is one run
                second_pass=body.get("second_pass") is True,
                second_run_of=body.get("second_run_of"),
                hints_url=body.get("hints_url"),
                use_gpu=body.get("use_gpu") is True,
            )
        if status == "reserved":
            return Reserved(blocking_job_id=str(body["blocking_job_id"]),
                            need_mib=body["need_mib"])
        if status == "idle":
            return Idle()
        raise ProtocolError(f"unknown claim status {status!r}")

    def report_state(self, job_id: str, state: str, **extra) -> None:
        """A worker sends what it LEARNED, not the whole row.

        Every field is optional server-side, so omitting one leaves the
        existing value alone -- which is why a later state report cannot erase
        an earlier diagnostic.
        """
        payload = {"state": state}
        payload.update({k: v for k, v in extra.items() if v is not None})
        self._post(f"/api/v1/worker/jobs/{job_id}/state", json=payload)

    def heartbeat(self, job_id: str) -> Heartbeat:
        """Extend the lease, and learn whether a cancellation is waiting.

        The response is the ONLY way a running job hears about cancellation.
        Dom0 has no inbound listener, so there is nowhere to push to.
        """
        body = self._post(f"/api/v1/worker/jobs/{job_id}/heartbeat").json()
        return Heartbeat(
            lease_expires_at=body["lease_expires_at"],
            cancel_requested=bool(body["cancel_requested"]),
            # Absent from an older platform, which must not be an error: the
            # worker channel has to tolerate the two sides being deployed
            # minutes apart.
            console_requested=bool(body.get("console_requested", False)),
        )

    def artifact_tickets(self, job_id: str,
                         sizes: dict[str, int]) -> dict[str, Ticket]:
        """Size-capped presigned POSTs, one per name.

        The size is declared because the API binds it into the upload policy
        (#37): the files exist on disk by now, so a ticket that could accept
        any number of bytes would be an unbounded write capability issued for
        no gain.
        """
        body = self._post(f"/api/v1/worker/jobs/{job_id}/artifacts",
                          json={"artifacts": sizes}).json()
        return {name: Ticket(url=t["url"], fields=t["fields"],
                             expires_in=t["expires_in"])
                for name, t in body.items()}

    def complete(self, job_id: str, manifest: dict, score: dict | None = None,
                 state: str = "completed", recording_incomplete: bool = False) -> None:
        """Terminal. **This one call is what makes publication atomic** -- the
        artifacts are already in the store, but nothing serves them as finished
        until this row commits. `score` rides along for the jobs row (0014):
        left out when there is none, which a platform from before the field
        would also accept. `state` is `cancelled` for a run that was ended on
        request and has results; a platform from before the field ignores it
        and records `completed`, with the manifest's notes saying what it was.
        `recording_incomplete` (0025) is beside the manifest and not in it:
        there a platform from before the field refuses one it does not know."""
        body = {"manifest": manifest, "recording_incomplete": recording_incomplete}
        if score is not None:
            body["score"] = score
        if state != "completed":
            body["state"] = state
        self._post(f"/api/v1/worker/jobs/{job_id}/complete", json=body)

    # -- the object store ---------------------------------------------------

    def fetch_sample(self, url: str, dest: Path, *, expected_sha256: str | None,
                     timeout: float | None = None) -> int:
        """Download the sample to a Dom0 path, streaming, and verify its digest.

        **It has to reach disk**, and that is worth saying plainly because
        `fake_worker` says the opposite: `injector -m writefile -B` takes a
        Dom0 *path* and there is no stdin form. So the honest arrangement is a
        known staging directory that the startup sweep empties, not a claim
        that malware never touches this host's filesystem.

        Streamed rather than held in memory: a sample is bounded by the API's
        upload cap, not by anything here, and this process also holds every
        clone's bookkeeping.

        **The digest is checked HERE, over the bytes that will actually be
        executed.** The platform records a SHA-256 at admission and sends it
        with the lease; until 2026-08-31 nothing ever looked at it, and the
        only guard was the platform comparing the store's ETag at claim time.
        That ETag is an MD5 for a single-part upload, so it establishes that
        two objects have the same MD5 -- constructible to order -- and it is
        read one round trip before Dom0's own GET, so bytes could change after
        it passed. Hashing the downloaded stream closes both: a collision does
        not survive SHA-256, and there is no window left because this is the
        copy that runs.

        What this does NOT defend against is a compromised platform, which
        chooses both the digest and the URL. It defends against the submitter,
        whose upload capability outlives admission -- which is the actual
        threat, because the presigned POST stays valid for its whole TTL and
        the store permits overwriting the key.

        Verified while streaming rather than by re-reading the file: one pass,
        and no window in which the verified copy and the executed copy could
        differ.

        **The bytes as they are stored** (`_stored`), which is what admission
        hashed. It is also what bounds them: the upload policy limits the size
        of the object, and nothing would limit what a compressed one becomes.
        """
        if not expected_sha256:
            # Fail closed. Admission writes `sha256` in the same UPDATE that
            # moves a job to `admitted`, so every claimable job has one and a
            # lease without it is an impossible state -- the same reading
            # `objects.sample_status` takes of a missing ETag. Running the
            # sample anyway would be detonating bytes nothing can identify.
            raise SampleMismatch(
                "the lease carries no sha256, so the downloaded sample cannot "
                "be identified. Refusing to run it: a report is only worth "
                "anything if it describes the file its digest names."
            )

        dest.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        written = 0
        with self._stored(url, timeout) as r, open(dest, "wb") as fh:
            for chunk in r.iter_raw():
                fh.write(chunk)
                digest.update(chunk)
                written += len(chunk)

        got = digest.hexdigest()
        if not hmac.compare_digest(got, expected_sha256.lower()):
            # Removed before raising. These are bytes an attacker chose and
            # the pipeline has just decided not to run; leaving them on Dom0's
            # filesystem serves nothing. The staging sweep would get them at
            # the next start, which is not soon enough to be the answer.
            dest.unlink(missing_ok=True)
            raise SampleMismatch(
                f"sample digest does not match the one admitted: expected "
                f"{expected_sha256}, got {got}. The object in the store "
                f"changed after admission, so the trace and the report would "
                f"describe a different file than the one that ran."
            )
        return written

    def fetch_hints(self, url: str, dest: Path, *, limit: int = 1 << 20,
                    timeout: float | None = None) -> int:
        """Download an earlier job's `hints.txt` (stages._given_hints), at
        most `limit` bytes of it: hook-list lines, a few hundred at most.
        Raises on a refusal and on anything longer."""
        dest.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with self._stored(url, timeout) as r, open(dest, "wb") as fh:
            for chunk in r.iter_raw():
                written += len(chunk)
                if written > limit:
                    raise ProtocolError(f"hints longer than {limit} bytes")
                fh.write(chunk)
        return written

    @contextmanager
    def _stored(self, url: str, timeout: float | None):
        """An object, to be read with `iter_raw`. Whoever uploaded it may have
        given it a `Content-Encoding`, which the store sends back and
        `iter_bytes` undoes: a megabyte of gzip is a gigabyte on this disk."""
        with self._store.stream("GET", url, headers={"Accept-Encoding": "identity"},
                                timeout=timeout or DEFAULT_TIMEOUT) as r:
            _taken(r)
            yield r

    def upload_artifact(self, ticket: Ticket, name: str, path: Path) -> None:
        """POST one artifact into the store with its signed policy.

        **Policy fields before the file part.** S3 stops reading at the file,
        so any field after it is not seen and the upload is rejected for a
        missing policy. httpx emits `data=` before `files=`, which is the
        ordering that matters -- the same constraint `submit.py` documents.

        **The file part's name is `${filename}`**, not the artifact's: the store puts
        it where the key has that text, and a sample can call a file so. Any other
        name would change the key, which the policy then refuses.
        """
        with open(path, "rb") as fh:
            r = self._store.post(ticket.url, data=ticket.fields,
                                 files={"file": ("${filename}", fh)})
        _taken(r)

    # -- transport ----------------------------------------------------------

    def _post(self, path: str, *, json: dict | None = None,
              timeout: float | None = None) -> httpx.Response:
        """POST with backoff on transport failures, none on 4xx.

        The distinction is the point. A connection error means the platform VM
        is restarting or the link flapped, and waiting is the right response. A
        4xx means this client and that server disagree about the protocol, and
        repeating the request cannot resolve a disagreement -- it just turns a
        loud bug into a quiet loop.
        """
        last: Exception | None = None
        for attempt, delay in enumerate((0.0, *RETRY_BACKOFF)):
            if delay:
                time.sleep(delay)
            try:
                r = self._http.post(path, json=json, timeout=timeout
                                    or DEFAULT_TIMEOUT)
            except httpx.TransportError as exc:
                last = exc
                continue
            if 400 <= r.status_code < 500:
                raise (TooLarge if r.status_code == 413 else ProtocolError)(
                    f"{path} refused with {r.status_code}: {r.text[:400]}"
                )
            if r.status_code >= 500:
                # The platform is up but unhappy -- a restarting worker pool, a
                # database that has not finished coming back. Worth waiting out.
                last = ProtocolError(f"{path} returned {r.status_code}")
                continue
            return r
        raise ProtocolError(
            f"{path} failed after {len(RETRY_BACKOFF) + 1} attempts: {last}"
        ) from last