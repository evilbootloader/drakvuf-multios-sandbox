"""The browser channel: submitting samples and reading results.

Issue #36 (DRAFT-043).

**Sample bytes never pass through this process.** The browser uploads
directly to the object store with a presigned POST, and admission reads the
object back as a stream to hash it. A sample written to this machine's
filesystem would be a sample on the one host whose entire security argument
is that it never handles one -- and this process holds the database and
object-store credentials.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from urllib.parse import quote
from uuid import UUID, uuid4

import magic
from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field, StrictBool, model_validator

from .. import auth
from ..auth import Caller
from .. import events
from .. import host_text
from .. import jobs as dal
from .. import launch
from .. import loading
from .. import manifest as manifest_schema
from .. import objects
from .. import packaging
from .. import queries
from .. import screenshots as screenshot_store
from ..config import settings
from ..csrf import require_csrf_header
from ..db import connection
from ..enums import (
    TERMINAL_STATES,
    EgressMode,
    JobState,
    MalStatus,
    RejectReason,
    TargetOs,
    Visibility,
)
from ..verdict import SQL as VERDICT_SQL

from ..catalogue import MAX_TRACE_TIMEOUT, PLUGINS, sysret_disabled_by_default

import logging
log = logging.getLogger(__name__)

# The identity dependency is attached to the ROUTER, not to routes, so a
# route added later cannot forget it.
#
# **`caller_identity`, and it is no longer a no-op.** It used to be
# `access_identity`, which returns None unless `REQUIRE_ACCESS_JWT` is set for
# this listener -- so the gate did nothing at all on the certificate-gated one,
# and on the browser one it refused anybody holding a session THIS platform
# issued, because it only knows how to read a Cloudflare header. Now either
# credential satisfies it and the refusal happens when neither does.
#
# **`require_csrf_header` sits beside the identity dependency, not instead of
# it** (review finding M-7). `caller_identity` answers "who is calling"; this
# answers "did our own page ask for it", and a cookie session satisfies the
# first while saying nothing about the second.
#
# It is method-aware, which is what makes attaching it HERE safe: the two
# `artifacts.zip` GET routes below are handed to the browser as ordinary links
# by `_detail`, and a person clicking one cannot set a header. See `csrf.py`.
#
# **CSRF first, identity second, and the order is load-bearing.** FastAPI runs
# router dependencies in sequence, so whichever is first decides what a refused
# request is TOLD. With identity first, a cross-site page learns whether the
# visitor is signed in -- 401 when they are not, 403 when they are -- which is
# exactly the question the attacking page wants answered before it bothers. It
# is also a wasted `resolve_tenant` round trip on a request already doomed.
router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"],
                   dependencies=[Depends(require_csrf_header),
                                 Depends(auth.caller_identity)])

# What the page of a published analysis fetches, open to a visitor without an
# account (`auth.reader_identity`): the state stream and the screenshots. A
# second router because a router's dependencies always run. GET only, so
# nothing here needs the CSRF header. The downloads are not on it: they hand
# out live malware, and stay with whoever has an account.
reading_router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"],
                           dependencies=[Depends(auth.reader_identity)])


# --- models ---------------------------------------------------------------

# An S3 key caps at 1024 BYTES. `samples/<uuid>/` spends 45 and the owner
# prefix `u/<owner>/<shard>/` up to 261 more (`objects.MAX_OWNER`), leaving
# 718. 512 is well inside that and far above any real sample name.
#
# The sample path is NOT the binding one -- `manifest.MAX_ARTIFACT_NAME` is
# 718 against this 512, so it is the constant that actually exhausts the
# budget and the one `test_the_longest_admissible_key_still_fits_s3` measures.
# An earlier version of that test checked only this path, which is how
# MAX_ARTIFACT_NAME came to be 900 while the prefix it budgeted for grew from
# 45 bytes to 306.
#
# Bytes, not characters: pydantic's max_length counts characters, so the
# previous `max_length=1024` admitted a multi-byte name that minted a key S3
# cannot store -- the submitter got a 201 and a URL that could only ever fail.
# The C watcher that preceded sandboxd capped names at 200 (MAX_SAMPLE_NAME);
# that was a fixed-buffer limit, not this constraint, so the numbers differ on
# purpose.
_MAX_SAMPLE_NAME = 512


# Characters NTFS refuses outright, and `:` is the dangerous one rather than
# the noisy one: `sample.exe:payload` is not a file called that, it is an
# ALTERNATE DATA STREAM on `sample.exe`. `injector -m writefile` would create
# the stream, and what `drakvuf-windows.sh` then executes is ambiguous -- a
# sample could be staged under one name and run from another. Extension
# dispatch and argv[0] self-checks are already live evasion surface (DRAFT-030);
# an ADS is a place to hide the payload entirely.
_WINDOWS_FORBIDDEN = set('<>:"/\\|?*')

# DOS device names, still special on every modern Windows. Writing to `CON`
# writes to the console rather than to a file, so the sample never lands and
# the failure looks like a broken injector. Reserved WITH an extension too:
# `CON.txt` is CON.
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{d}" for d in range(1, 10)}
    | {f"LPT{d}" for d in range(1, 10)}
)


def _reject_for_windows_guest(name: str) -> None:
    """NTFS rules, applied only when the sample is bound for a Windows guest.

    Per-target rather than a lowest common denominator, because `target_os`
    arrives in the same request and the submitted name is part of what is being
    analysed. `payload:1.bin` is a legal Linux filename; refusing it for an
    Ubuntu sample would discard evidence to satisfy a constraint that does not
    apply to it.
    """
    bad = sorted(_WINDOWS_FORBIDDEN & set(name))
    if bad:
        raise ValueError(
            f"filename contains {''.join(bad)!r}, which NTFS refuses: {name!r}"
        )
    if name.split(".")[0].upper() in _WINDOWS_RESERVED:
        raise ValueError(f"filename is a reserved Windows device name: {name!r}")
    if name[-1] in ". ":
        # Windows strips these silently, so the staged file would not have the
        # name that was submitted and the SHA-256 would describe a file at a
        # path nothing wrote.
        raise ValueError(f"filename ends with a dot or space: {name!r}")


def _reject_unsafe_filename(name: str, target: TargetOs | None = None) -> str:
    """Refuse a submitted filename that cannot be a safe path component.

    Two layers. The universal rules below hold for every target; the
    Windows-only rules are in `_reject_for_windows_guest`, because the guest's
    filesystem is what the name ultimately has to survive:

    | Guest | Staging path | Forbidden |
    |---|---|---|
    | Ubuntu | `/home/<user>/Desktop` (ext4) | `/`, `\\`, NUL |
    | Android | `/data/local/tmp` (ext4/f2fs) | `/`, `\\`, NUL |
    | Windows | NTFS | `<>:"/\\|?*`, device names, trailing dot/space |

    macOS is not a target of this project (CLAUDE.md names three), so no APFS
    branch exists. If one is ever added, `:` is the character to look at --
    legal in POSIX APIs but the historic HFS separator, which Finder still
    renders as `/`.

    **One rule, three live copies, deliberately**: this, `sample_name_admissible`
    in `sandboxd/naming.py`, and `reject_unsafe_name` in `manifest.py`. They must
    not disagree about what a sample may be called, because each guards a
    different consumer and only this one runs before the bytes are stored. The
    rule began as `sample_name_admissible()` in the C watcher's inotify
    admission check (DRAFT-030); this API is the submission boundary that watch
    directory used to be.

    Three distinct things depend on it, and only the first is about this
    process:

    - **The object key.** `samples/<job_id>/<name>` must stay inside its
      prefix. MinIO happened to refuse `..` components itself
      (`XMinioInvalidObjectName`, checked 2026-08-24) -- but that was MinIO's
      behaviour, not S3's, and **it is already gone**: Garage accepts `..` and
      stores the key literally (measured 2026-10-04), so
      `samples/<job>/../../x` is a legal, distinct key that lands outside the
      prefix the whole model assumes. DRAFT-044 called moving stores "a
      configuration change, not a redesign", which is exactly why this never
      rested on the store -- and why the escape it prevents is live now
      rather than hypothetical.
    - **The guest staging path.** `sandboxd` stages the sample at
      `<staging dir>/<submitted filename>` inside the guest and executes it
      there (`guests.GuestPaths`). A `/` in the name moves that path.
    - **Every log line and parser downstream.** A newline in a name forges log
      entries, which was the C watcher's stated reason for the same rule.

    Refused, never sanitised. The submitted name is part of what is being
    analysed -- DRAFT-030 -- so a rewritten name would analyse something the
    submitter did not send.
    """
    if len(name.encode()) > _MAX_SAMPLE_NAME:
        raise ValueError(f"filename exceeds {_MAX_SAMPLE_NAME} bytes")
    if "/" in name or "\\" in name:
        # The backslash is universal since 2026-11-03, not Windows-only. The
        # other two copies of this rule refuse it for every target --
        # `sample_name_admissible` because it is a separator on the Windows
        # reader of the same name, `reject_unsafe_name` because the key is
        # ambiguous evidence -- so a Linux job named with one was admitted
        # here, then refused by Dom0 on every claim, and cycled its lease at
        # the head of the queue until the reaper took it. Three copies that
        # disagree is exactly what CLAUDE.md says must not happen.
        raise ValueError(f"filename contains a path separator: {name!r}")
    if name in (".", ".."):
        raise ValueError(f"filename is a directory entry, not a sample: {name!r}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError(f"filename contains a control character: {name!r}")
    if "${filename}" in name:
        # S3's rule for form uploads: in the `key` this stands for the name of
        # the uploaded file part, which whoever holds the ticket chooses. The key
        # that was signed is then not the key that is written.
        raise ValueError("filename contains ${filename}, which the object store replaces")
    if target is TargetOs.WINDOWS:
        _reject_for_windows_guest(name)
    return name


class CreateJobRequest(BaseModel):
    # target_os is parsed into the enum HERE, and this is the only place it is
    # validated. Issue #3: the submitter chooses the OS, it is checked against
    # a closed set at exactly one boundary, and file magic never selects it.
    # An unknown value is a 422 before any handler code runs.
    target_os: TargetOs
    filename: str = Field(min_length=1, max_length=_MAX_SAMPLE_NAME)
    size_bytes: int = Field(gt=0)
    # No longer than the catalogue: names may repeat, and the row keeps them all
    plugins: list[str] = Field(max_length=len(PLUGINS))
    timeout: int = Field(gt=0, le=MAX_TRACE_TIMEOUT)
    # Absent means the guest's default (`catalogue.sysret_disabled_by_default`),
    # resolved in `create_job` -- what the submit form would have sent, not a
    # blanket True that switched return values off for every API client.
    disable_sysret: bool | None = None
    # Run the sample again with hooks on what the first run's memory showed:
    # what a packer unpacked (sandboxd/stagehints.py). Strict, because "0"
    # and "no" are true to a lax bool and this can double the job's time.
    second_pass: StrictBool = False
    # Give the clone the analysis host's display card: for a sample that looks
    # at the graphics adapter to tell a VM. The host has one, so the job waits
    # while another has it. Strict for the reason above.
    use_gpu: StrictBool = False

    # The second untrusted routing input (DRAFT-057), validated at this same
    # boundary and for the same reasons. Two fields rather than one because
    # they answer different questions: the mode is what KIND of way out, the
    # exit is WHICH one -- and one deployment will have several `routed` exits
    # in different countries.
    #
    # BOTH OPTIONAL, and the server resolves what is missing -- see
    # `_resolve_egress`. Requiring them would break every existing client, and
    # more importantly it would make the API unusable during the phases where a
    # mode exists in this enum but no host implements it yet: a hard default of
    # `simulated` refuses every submission on a deployment with no responder,
    # which is a fleet-wide outage caused by a default.
    #
    # `None` means "whatever is safest here", never "whatever is convenient".
    # The resolver only ever picks a mode that does not reach the Internet.
    egress_mode: EgressMode | None = None
    #: The NAME of an exit an analysis host declared. **Never an endpoint.**
    #: A submitter naming a tunnel endpoint would be choosing where Dom0 sends
    #: traffic, which is a different feature with a different threat model.
    #: Length-bounded to match `worker_egress.name`; content is checked against
    #: the declared set at admission, not here.
    egress_exit: str | None = Field(default=None, max_length=64)

    # Where the sample is dropped and what it is passed (`launch.py`). All
    # optional: absent is the guest's default folder and no arguments, which is
    # what every job ran with before these existed. A location is a KEY from a
    # closed set, parsed into the enum here; which keys a guest offers, and the
    # rules for the other two, are checked in `_launch_suits_the_target`.
    drop_location: launch.DropLocation | None = None
    drop_subdir: str | None = Field(default=None,
                                    max_length=launch.MAX_SUBDIR_BYTES)
    arguments: str | None = Field(default=None,
                                  max_length=launch.MAX_ARGUMENT_BYTES)
    # A shell line that starts the sample in place of the normal launch.
    launch_command: str | None = Field(default=None, max_length=launch.MAX_ARGUMENT_BYTES)
    # The upload is a ZIP or 7z to unpack: the path in it of the file to start.
    archive_member: str | None = Field(default=None, max_length=launch.MAX_ARCHIVE_PATH)
    # `repr=False`: a model that is logged must not carry it along.
    archive_password: str | None = Field(default=None, repr=False,
                                         max_length=launch.MAX_ARCHIVE_PASSWORD)
    # Whose rights the sample starts with. Absent is the guest's default.
    run_as: launch.RunAs | None = None

    @model_validator(mode="after")
    def _exit_suits_the_mode(self) -> CreateJobRequest:
        """Reject only what is incoherent no matter what any host offers.

        That is exactly one combination: `offline` with an exit named. There is
        nowhere for the traffic to go, so the name cannot mean anything, and
        accepting it would record a job whose row says two contradictory things.

        The opposite case -- a mode with no exit named -- is NOT an error. It
        means "any exit that does this", which `_resolve_egress` answers
        against what the hosts actually declare. Deciding it here would mean
        deciding it without that knowledge.
        """
        if self.egress_mode is EgressMode.OFFLINE and self.egress_exit:
            raise ValueError(
                "offline names no exit -- there is nowhere for the traffic to "
                f"go, so {self.egress_exit!r} cannot mean anything"
            )
        return self

    # A model validator rather than a field one, because the rules depend on
    # `target_os` and a field validator cannot see a sibling field.
    @model_validator(mode="after")
    def _filename_suits_the_target(self) -> CreateJobRequest:
        _reject_unsafe_filename(self.filename, self.target_os)
        return self

    @model_validator(mode="after")
    def _gpu_suits_the_target(self) -> CreateJobRequest:
        if self.use_gpu and self.target_os is not TargetOs.WINDOWS:
            raise ValueError("only a Windows guest has a driver for the display card")
        return self

    @model_validator(mode="after")
    def _launch_suits_the_target(self) -> CreateJobRequest:
        """Refused, never rewritten, like the filename -- except that the
        subfolder is stored `/`-joined and empty values are stored as NULL, so
        the row says "nothing chosen" in one way only."""
        launch.check_location(self.target_os, self.drop_location)
        parts = launch.split_subdir(self.target_os, self.drop_subdir)
        self.drop_subdir = "/".join(parts) or None
        self.arguments = launch.check_arguments(self.target_os,
                                                self.arguments) or None
        if self.archive_member:
            self.archive_member = "/".join(launch.split_member(self.target_os, self.archive_member))
        self.archive_member = self.archive_member or None
        self.archive_password = launch.check_archive_password(self.archive_password) or None
        if self.archive_password and not self.archive_member:
            raise ValueError("an archive password needs the file in the archive to start")
        self.launch_command = launch.check_command(
            self.target_os, self.launch_command, self.archive_member or self.filename) or None
        if self.launch_command and self.arguments:
            raise ValueError("a launch command replaces the command line: give one of the two")
        launch.check_run_as(self.target_os, self.run_as, self.archive_member or self.filename, self.launch_command)
        return self


class CreateJobResponse(BaseModel):
    job_id: UUID
    upload_url: str
    upload_fields: dict[str, str]
    expires_in: int


class JobSummary(BaseModel):
    id: UUID
    created_at: datetime
    target_os: TargetOs
    submitted_filename: str
    state: JobState
    sha256: str | None
    size_bytes: int | None

    # The authenticated submitter, from the Access JWT's email claim. NULL on
    # anything submitted over the mTLS listener: a client certificate
    # identifies a machine, and this column is for a person.
    #
    # Since #40 a reader only ever sees rows this value permits: their own,
    # the ownerless ones, and published ones. So `owner` on a returned row is
    # either the caller, NULL, or the publisher of something public -- never
    # an arbitrary third party's address harvested from a listing.
    owner: str | None = None
    owner_email: str | None = None

    # Decisions 5/6 of #40: private by default, published by the owner after the
    # fact. Read by `auth.visible_to`'s third arm; written only by the two
    # routes at the foot of this module.
    #
    # **No default, for the same reason `egress_mode` above has none.** This
    # model is built from an explicit key list in `_detail`, so a default would
    # answer for a column dropped from that list -- and `private` is exactly the
    # reassuring lie nobody would notice on a report.
    visibility: Visibility

    # CAPE's malscore and its word (0014), as the worker reported them at
    # `/complete`. NULL is "no score": not finished, failed, or finished
    # before the column and not yet backfilled. A score CAPE gave no word
    # has one here all the same (verdict.py). No defaults, for
    # `visibility`'s reason above.
    malscore: float | None
    malstatus: MalStatus | None
    # Something is missing of what was to be recorded (0025): the engine ended
    # badly or early, or did not dump the sample. With it `malstatus` is never
    # Clean or Undetected, and a Malicious one was found in a part of the run.
    recording_incomplete: bool


class JobDetail(JobSummary):
    updated_at: datetime

    # What was ASKED FOR, and what the host actually DID (DRAFT-057).
    #
    # Both, always, because they can differ and the difference is the point: a
    # run that requested `simulated` on a host whose responder was down ran
    # `offline`, and an empty network section means something completely
    # different in those two cases. DRAFT-057 calls recording the mode a
    # correctness requirement for exactly this reason -- "a report showing no
    # network activity means nothing without knowing whether egress existed".
    #
    # `egress_applied` is null until the worker reaches `preparing`. That is
    # not missing data: before then, nothing had been installed.
    #
    # **`egress_mode` has NO DEFAULT, deliberately.** It carried
    # `= EgressMode.OFFLINE` for about an hour, and in that hour every report
    # said `offline` regardless of what the job actually did -- because
    # `_detail` builds this model from an explicit key list and the column had
    # not been added to it, so the default answered instead. A required field
    # makes that a loud construction error rather than a plausible-looking lie
    # on a report, and "the sample had no network" is exactly the lie that
    # costs an analyst the most.
    egress_mode: EgressMode
    egress_exit: str | None = None
    egress_applied: dict | None = None
    detected_type: str | None
    queue_reason: str | None
    failure_stage: str | None
    failure_reason: str | None
    attempt: int
    cancel_requested: bool
    manifest: dict | None
    artifacts: dict[str, str] = {}
    plugins: list[str]
    # As submitted (`launch.py`): NULL is the guest's default folder and no
    # command line. No defaults, for `egress_mode`'s reason above -- `_detail`
    # builds this from a key list, and a default would answer for a column
    # dropped from it with "nothing was chosen".
    drop_location: str | None
    drop_subdir: str | None
    arguments: str | None
    # An archive's password is not here: `archive_password` is for the host alone.
    launch_command: str | None
    archive_member: str | None
    # None: the guest's default, which is what the job ran with
    run_as: str | None

    # The finished job this one runs again (`second_run`), or None; and
    # whether THIS job can be run again: it completed, and left the lines its
    # memory gave among artifacts the store still has.
    second_run_of: UUID | None = None
    second_run_available: bool = False
    # It asked for the display card; and it is waiting for it, because a VM has
    # it. No default on the first, for `egress_mode`'s reason.
    use_gpu: bool
    waiting_for_gpu: bool = False
    # Seconds the trace runs for, as asked (the second run's form starts there)
    timeout: int | None = None

    # Set when the manifest could not be read. The job still renders -- state,
    # timings and sample identity are all on the row and all still true -- and
    # `artifacts` is empty, because a list that could not be validated is not a
    # list to mint capabilities from. `manifest` itself is still returned raw,
    # which is what makes a malformed one diagnosable at all.
    manifest_error: str | None = None

    # What the manifest's `notes` say of the run, in plain sentences for every
    # reader (host_text.py). The notes themselves are the host's words and are
    # in `manifest`, for the owner.
    run_notes: list[str] = []

    # Set when a human drove this run through the live console (DRAFT-056).
    # Permanent, and rendered on the report: an interactive run is not
    # comparable to an automated one, so two reports that look alike must not
    # describe different experiments.
    interacted: bool = False

    # True for a manifest in the pre-DRAFT-018 shape: a list of bare names,
    # with no size or digest. Reported rather than hidden so "we do not know
    # this file's size" is distinguishable from "this file is 0 bytes".
    manifest_legacy: bool = False

    # True once the job is older than the store's retention window, at which
    # point `artifacts` is empty because the store has expired the objects behind
    # it (issue #37). The manifest still lists what the run produced, so a
    # reader can tell "this analysis collected a pcap, and it is gone" from
    # "this analysis collected nothing" -- which one empty dict alone cannot.
    artifacts_expired: bool = False

    # Deliberately absent: blocking_job_id and need_mib.
    #
    # A held job reports THAT something is reserved ahead of it, never which
    # job or how large. Those are another submitter's details -- literally so
    # since #40, because the job ahead is frequently one this caller may not
    # read -- and they live on the worker channel where Dom0 needs them for
    # capacity accounting. Do not add them here for symmetry with
    # /worker/claim.
    reserved_ahead: bool = False


class CancelResponse(BaseModel):
    outcome: Literal["cancelled", "cancel_requested", "not_cancellable"]


class VisibilityResponse(BaseModel):
    """The row's visibility after the write, so a caller re-renders from fact
    rather than from what it assumed the request would do."""

    visibility: Visibility

# --- submission -----------------------------------------------------------

#: Tried in order when a submitter expresses no preference. **Every entry must
#: be a mode that cannot reach the Internet.** Extending this list with a live
#: mode would make "I didn't say" mean "detonate it on the network", which is
#: the one thing DRAFT-057 exists to stop happening by accident.
#:
#: `simulated` first because it is the more faithful of the two -- a black-holed
#: network is itself a sandbox signal -- and `offline` behind it because it
#: needs no responder and therefore always works. On a deployment where Phase 3
#: has not shipped, no host offers `simulated` and this resolves to `offline`
#: silently and correctly, rather than refusing every submission.
_SAFE_DEFAULT_MODES = (EgressMode.SIMULATED, EgressMode.OFFLINE)


def _resolve_egress(conn, req: CreateJobRequest) -> tuple[str, str | None]:
    """Fill in whatever the submitter left unsaid, from what hosts declare.

    Three cases, and the middle one is the reason this exists:

    * **Nothing said** -- take the first mode in `_SAFE_DEFAULT_MODES` that
      some host offers. Never a live mode, whatever the hosts have.
    * **A mode, no exit** -- "any exit that does this". Resolved to the
      lowest-named one, deterministically, so two identical submissions get the
      same answer and a report can be compared with another report.
    * **Both said** -- taken as given. Whether it is actually available is
      admission's question, asked later against the same table, because a host
      can deregister between these two moments.

    Resolved at CREATE rather than at admission so the row records a concrete
    decision from the first instant it exists. A row that said "decide later"
    would leave a window where the job's own record could not answer what would
    happen to the sample -- and that record is the thing the report rests on.
    """
    offers = dal.offered_exits(conn)

    if req.egress_mode is None:
        for mode in _SAFE_DEFAULT_MODES:
            if mode is EgressMode.OFFLINE:
                # Always available: on Dom0 it is the absence of a rule, so it
                # needs no declaration and cannot be unavailable.
                return EgressMode.OFFLINE.value, None
            named = sorted(o["name"] for o in offers if o["mode"] == mode.value)
            if named:
                return mode.value, named[0]

    if req.egress_mode is EgressMode.OFFLINE:
        return EgressMode.OFFLINE.value, None

    if req.egress_exit:
        return req.egress_mode.value, req.egress_exit

    named = sorted(o["name"] for o in offers
                   if o["mode"] == req.egress_mode.value)
    # An empty list is left as-is rather than downgraded. The submitter asked
    # for a specific kind of way out; admission refuses with `no_egress`, which
    # tells them their request could not be met. Quietly running it offline
    # would produce a report whose empty network section they would read as a
    # finding about the sample.
    return req.egress_mode.value, (named[0] if named else None)


def _time_for_run(conn, owner: str) -> None:
    """402 unless this tenant's balance covers more than its unfinished jobs.

    A job is charged when it ends, so the balance alone says nothing about the
    ones on their way: with one second left, everything submitted before the
    first of them ended was admitted, up to 20 minutes each and ahead of every
    later tenant in the queue (finding 09 of 2026-12-24). A tenant may still
    overdraw, by one job, as 0008 says: something has to be left for it, not
    all it may take.

    Asked again of a job that waits, before every claim, by what has really been
    used by then (`queries.REFUSE_STALE`). Nothing stops a job already running
    from taking a balance negative, which is deliberate, because refusing
    mid-analysis would destroy host time already spent.

    Takes the tenant's row lock, held to the end of the caller's transaction,
    which must be the one that inserts the job: requests arriving together are
    counted one after the other.
    """
    row = conn.execute("SELECT balance_seconds FROM tenants WHERE owner = %s FOR UPDATE", (owner,)).fetchone()
    balance = row[0] if row else 0
    unfinished, seconds = conn.execute(queries.UNFINISHED, {
        "owner": owner, "overhead": settings.run_overhead_seconds,
        "ended": [s.value for s in TERMINAL_STATES]}).fetchone()
    # At or below zero, not below: a balance of exactly nothing buys nothing
    if balance - seconds > 0:
        return
    detail = f"account has {balance} analysis seconds remaining"
    if unfinished:
        detail += (f", and its {unfinished} unfinished job{'s' if unfinished > 1 else ''} may take {seconds};"
                   " submit again when one has ended, or cancel one")
    raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, detail)


def _room_for_sample(conn, owner: str, size: int) -> None:
    """Refuse a sample when this tenant already has too much stored: in
    samples without a completed run, or in all; or has made too many jobs that
    never ran. A second run has a `size` of 0.

    Takes the tenant's row lock, held to the end of the caller's transaction,
    so that requests arriving together are counted one after the other.
    """
    conn.execute("SELECT 1 FROM tenants WHERE owner = %s FOR UPDATE", (owner,))
    unrun, stored, free_rows = conn.execute(queries.STORED_BYTES,
                                            {"owner": owner, "days": settings.retention_days}).fetchone()
    limit = settings.max_unrun_jobs_per_day
    if limit and free_rows >= limit:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"{free_rows} jobs of this account were cancelled or refused before they ran in the last 24 hours;"
            " new ones are taken again as those get older than that",
        )
    limit = settings.max_unrun_sample_bytes
    if limit and unrun + size > limit:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"samples of this account that have not run to completion already take {unrun / 2**20:.0f} of"
            f" {limit / 2**20:.0f} MiB of storage; wait for queued jobs to run. Failed, cancelled and"
            " refused ones count until the store expires them",
        )
    limit = settings.max_stored_bytes_per_tenant
    if limit and stored + size > limit:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"samples and results of this account already take {stored / 2**30:.1f} of"
            f" {limit / 2**30:.0f} GiB of storage"
            + (f"; the store expires them after {settings.retention_days} days" if settings.retention_days else ""),
        )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_job(req: CreateJobRequest,
               owner: auth.RequiredIdentity) -> CreateJobResponse:
    """Create a job record and hand back an upload capability.

    `size_bytes` is checked before the URL is issued, so an oversized sample
    is refused without the transfer ever happening. It is a claim by the
    client, not a fact -- `mark_uploaded` re-checks it against the stored
    object. The early check saves bandwidth; the later one establishes truth.

    **RequiredIdentity, not Identity**: this writes `jobs.owner`, which is NOT
    NULL since migration 0008, so a caller without an identity is refused with
    a 403 rather than a constraint violation. See `auth.required_identity`.
    """
    # One statement, as in `routers.account.get_balance`: the UI asks for a
    # balance on page load while a headless client submits without ever
    # asking, so on a first visit these two race by construction.
    # Test-then-insert loses that race.
    #
    # **Its own transaction, separate from the job INSERT below, on purpose.**
    # A 402 raised there still leaves the tenant row committed, which is what
    # should happen: the row is a fact about who has reached the platform, not
    # part of the submission, and creating it again on the next attempt would
    # be the same INSERT with the same result. Rolling it back would mean a
    # refused submitter has no balance to be shown why they were refused.
    with connection() as conn:
        conn.execute("INSERT INTO tenants (owner) VALUES (%s) ON CONFLICT (owner) DO NOTHING", (owner,))

    if req.size_bytes > settings.max_sample_bytes:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"sample exceeds the {settings.max_sample_bytes} byte limit",
        )

    if req.target_os.value == TargetOs.WINDOWS:
        plugins_windows = [plugin.name for plugin in PLUGINS if plugin.windows]
        if not set(req.plugins).issubset(plugins_windows):
            raise HTTPException(
            status.HTTP_406_NOT_ACCEPTABLE,
            f"available plugins for Windows are {plugins_windows}",
        )

    elif req.target_os.value in (TargetOs.UBUNTU,TargetOs.ANDROID) :
        plugins_linux = [plugin.name for plugin in PLUGINS if plugin.linux]
        if not set(req.plugins).issubset(plugins_linux):
            raise HTTPException(
            status.HTTP_406_NOT_ACCEPTABLE,
            f"available plugins for Ubuntu and Android are {plugins_linux}",
        )

    if not isinstance(req.timeout, int) or int(req.timeout) > MAX_TRACE_TIMEOUT or int(req.timeout) < 0:
        raise HTTPException(
            status.HTTP_406_NOT_ACCEPTABLE,
            f"timeout goes from 0 to {MAX_TRACE_TIMEOUT}",
        )
    
    if req.disable_sysret is None:
        req.disable_sysret = sysret_disabled_by_default(req.target_os)
    if not isinstance(req.disable_sysret, bool):
        raise HTTPException(
            status.HTTP_406_NOT_ACCEPTABLE,
            f"disable_sysret should be true or false only",
        )

    # Generated here rather than by the column default, because `key_prefix`
    # contains a shard derived from the id and has to be a value in the same
    # INSERT -- see migration 0008.
    job_id = uuid4()
    try:
        key_prefix = objects.owner_prefix(job_id, owner)
    except ValueError as exc:
        # Nothing the submitter can fix -- the value is the Access token's
        # `email` claim -- so the operator is told at error level and the
        # caller gets the reason rather than a bare failure.
        #
        # 400 rather than 500: this is a deliberate refusal with a specific
        # cause, not the platform breaking, and it must not be retried.
        # Rather than 401 because the token verified fine; the identity in it
        # is simply not one this layout can hold.
        log.error("identity unusable as a key prefix: %s", exc)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    with connection() as conn, conn.cursor() as cur:
        _time_for_run(conn, owner)
        _room_for_sample(conn, owner, req.size_bytes)
        egress_mode, egress_exit = _resolve_egress(conn, req)
        cur.execute(
            """
            INSERT INTO jobs (id, target_os, submitted_filename, size_bytes,
                              state, owner, egress_mode, egress_exit, plugins, timeout, disable_sysret, key_prefix,
                              drop_location, drop_subdir, arguments, second_pass, use_gpu,
                              launch_command, archive_member, archive_password, run_as)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (job_id, req.target_os.value, req.filename, req.size_bytes,
             JobState.RECEIVED.value, owner, egress_mode, egress_exit, req.plugins,
             req.timeout, req.disable_sysret, key_prefix,
             req.drop_location.value if req.drop_location else None,
             req.drop_subdir, req.arguments, req.second_pass, req.use_gpu,
             req.launch_command, req.archive_member, req.archive_password,
             req.run_as.value if req.run_as else None),
        )
        job_id = cur.fetchone()[0]

    # min(declared, cap): the claim can only tighten the policy, never loosen
    # it -- a declaration above the cap was already refused above. Signing
    # with the cap alone would make `size_bytes` decorative, which it was
    # until 2026-08-23.
    ticket = objects.presigned_upload(
        job_id, req.filename, min(req.size_bytes, settings.max_sample_bytes), key_prefix
    )
    return CreateJobResponse(
        job_id=job_id,
        upload_url=ticket.url,
        upload_fields=ticket.fields,
        expires_in=ticket.expires_in,
    )


def _moved_on(cursor) -> None:
    """Refuse when the UPDATE matched nothing: the state it was decided on is gone.

    Hashing a sample takes seconds, and a second /uploaded, a cancel or the
    abandon sweep fits into them. Without the state in the WHERE clause the
    later write won: a job a host was already running went back to `queued`,
    and its next report bounced with the host's VLAN still held.
    """
    if cursor.rowcount == 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "the job changed while it was being admitted; admission runs once, from received",
        )


def _reject(conn, job_id: UUID, reason: RejectReason,
            expected: JobState = JobState.ADMITTED) -> None:
    _moved_on(conn.execute(
        "UPDATE jobs SET state = %s, failure_stage = %s, failure_reason = %s"
        " WHERE id = %s AND state = %s",
        (JobState.REJECTED.value, JobState.ADMITTED.value, reason.value, job_id, expected.value),
    ))


#: An admission reads a whole sample, so few run at a time: one of a job, whose
#: second could only read it again and lose at `_moved_on`, and so many of one
#: tenant's and of everybody's.
_one_per_job = loading.Gate(settings.max_admissions, each=1)
_admissions = loading.Gate(settings.max_admissions, settings.max_admissions_per_tenant)


@contextlib.contextmanager
def _admitting(job_id: UUID, identity: Caller) -> Iterator[None]:
    """A place to read this job's sample in, or a refusal that says when to
    ask again. Nothing has been decided about the job then, so a caller takes
    its place before it writes anything that asking again would write twice."""
    try:
        with _admissions.place(auth.counted_as(identity)), _one_per_job.place(job_id):
            yield
    except loading.Busy as exc:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS if exc.mine else status.HTTP_503_SERVICE_UNAVAILABLE,
            "this sample or others of this account are being admitted right now; ask again in a few seconds"
            if exc.mine else "too many samples are being admitted right now; ask again in a few seconds",
            headers={"Retry-After": "5"},
        ) from exc


def _to_admit(conn, job_id: UUID, identity: Caller) -> dict:
    """The row of a job this caller may have admitted, or 404; 409 once it has been."""
    scope, scope_params = auth.acts_on(identity)
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT id, state, target_os, submitted_filename, size_bytes,"
            "       egress_mode, egress_exit, key_prefix, sample_key, use_gpu FROM jobs"
            f" WHERE id = %s AND {scope}",
            (job_id, *scope_params),
        )
        job = cur.fetchone()

    if job is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such job")
    if job["state"] != JobState.RECEIVED.value:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"job is {job['state']}; admission runs once, from received",
        )
    return job


@router.post("/{job_id}/uploaded")
def mark_uploaded(job_id: Annotated[UUID, Path()],
                  identity: auth.Identity = None) -> JobDetail:
    """Run admission: received -> admitted -> queued, or rejected with a reason.

    Every check happens before a clone exists, so a rejection costs no VM.

    Scoped to the owner, although the caller here is by construction the job's
    own submitter -- it holds an id issued to it seconds earlier by
    `create_job`. The check buys nothing on the honest path and is here anyway,
    because a route that is scoped on some paths and not others is what gets
    copied into the next one.

    429 while this job is being admitted already or its owner has
    MAX_ADMISSIONS_PER_TENANT others that are, 503 past MAX_ADMISSIONS over all
    tenants, both with Retry-After: the job is as it was, and the same request
    a few seconds later admits it.
    """
    with connection() as conn:
        # Before the place is taken: a refusal below is about a job of the
        # caller's, and says nothing about anybody else's.
        _to_admit(conn, job_id, identity)
    with _admitting(job_id, identity):
        return _admit(job_id, identity)


def _admit(job_id: UUID, identity: Caller) -> JobDetail:
    """`mark_uploaded`, for a caller that is inside `_admitting`.

    **No database connection is held while the store is read.** That takes as
    long as the sample is large, and the pool has ten, for the heartbeats of
    running jobs too: ten admissions at a time left none for anybody else. So
    the row can change meanwhile, and every write below names the state it was
    decided on (`_moved_on`).
    """
    with connection() as conn:
        # Again, now that nobody else admits it: whoever did has finished
        job = _to_admit(conn, job_id, identity)

    key = objects.job_sample_key(job_id, job["submitted_filename"], job["key_prefix"],
                                 job["sample_key"])
    refused = facts = detected = None

    # Missing or empty. Checked first because everything below reads bytes.
    stored = objects.head(key)
    if stored is None:
        refused = RejectReason.NOT_STORED
    elif stored[0] == 0:
        refused = RejectReason.UNREADABLE
    # The REAL size, not the declared one. The signed policy bounds what
    # could be written; this establishes what actually was. Smaller is
    # refused too: the ticket stays good for the declared size after
    # admission, so a one-byte upload reserved a gigabyte nobody counted.
    elif stored[0] > settings.max_sample_bytes or stored[0] != (job["size_bytes"] or stored[0]):
        refused = RejectReason.REJECTED_SIZE
    else:
        # Streamed: hashed without being stored, header kept for libmagic.
        facts = objects.inspect(key)
        detected = magic.from_buffer(facts.head_bytes)

    with connection() as conn:
        if refused:
            _reject(conn, job_id, refused, JobState.RECEIVED)
            return _detail(conn, job_id, identity)

        # Of two calls that got here one matches; the row stays locked to the
        # end of this transaction, so what follows cannot be overtaken.
        _moved_on(conn.execute(
            "UPDATE jobs SET sha256 = %s, size_bytes = %s, detected_type = %s,"
            "       sample_etag = %s, state = %s WHERE id = %s AND state = %s",
            (facts.sha256, facts.size_bytes, detected, facts.etag,
             JobState.ADMITTED.value, job_id, JobState.RECEIVED.value),
        ))

        # Magic REPORTS; it never routes. It may reject a contradiction with
        # the OS the submitter chose, and that is the whole of its authority
        # (issue #3). It must never be used to pick a pipeline.
        if _contradicts(detected, TargetOs(job["target_os"])):
            _reject(conn, job_id, RejectReason.UNSUPPORTED_TYPE)
            return _detail(conn, job_id, identity)

        # Could any registered host ever run this? Asked against TOTAL
        # capacity, not free: a job that only fails because a host is busy
        # belongs in the queue, while one no host can afford would sit at the
        # head of it forever, holding everything behind it.
        capacity = dal.capacity_for(conn, job["target_os"])
        if reason := capacity.reject_reason:
            _reject(conn, job_id, RejectReason(reason))
            return _detail(conn, job_id, identity)

        # Can any host route this sample where the submitter asked?
        #
        # Asked here, with the capacity questions, because the answer is the
        # same KIND of answer: a job no host can serve belongs in 'rejected'
        # where the submitter can act on it, not at the head of a queue holding
        # everything behind it.
        #
        # `offline` is skipped rather than checked. It is the absence of a rule
        # on Dom0, so every host can always provide it and there is nothing to
        # look up -- checking would create a way for the safest mode to be
        # refused, which is the wrong direction to fail in.
        #
        # **This is the gate on `direct`.** A host that has not opted in never
        # declared it, so `worker_egress` has no row and the submission is
        # refused here -- with no separate rule about `direct` anywhere in this
        # file that could fall out of step with the host's actual posture.
        if job["egress_mode"] != EgressMode.OFFLINE.value:
            if not dal.exit_available(conn, name=job["egress_exit"],
                                      mode=job["egress_mode"]):
                _reject(conn, job_id, RejectReason.NO_EGRESS)
                return _detail(conn, job_id, identity)

        # A card in use is a reason to wait and no card is a reason to refuse:
        # without this the job would sit in the queue for good.
        if job["use_gpu"] and not dal.gpu_status(conn).offered:
            _reject(conn, job_id, RejectReason.NO_GPU)
            return _detail(conn, job_id, identity)

        _moved_on(conn.execute(
            "UPDATE jobs SET state = %s, required_mib = ("
            "    SELECT min(required_mib) FROM worker_pipelines WHERE os = %s"
            ") WHERE id = %s AND state = %s",
            (JobState.QUEUED.value, job["target_os"], job_id, JobState.ADMITTED.value),
        ))
        return _detail(conn, job_id, identity)


# Contradictions worth acting on, and no more. libmagic's output is a free
# text description, so this matches on substrings that are reliable rather
# than trying to classify exhaustively -- an over-eager rule here rejects
# valid work, which is worse than admitting a sample the guest then fails to
# run. Ambiguity is resolved in the SUBMITTER's favour, per issue #3: if
# detection cannot tell, the run proceeds on their choice.
_CONTRADICTS: dict[TargetOs, tuple[str, ...]] = {
    TargetOs.WINDOWS: ("ELF ", "Android package"),
    TargetOs.UBUNTU: ("PE32", "MS-DOS executable", "Android package"),
    TargetOs.ANDROID: (),   # APK is a ZIP and an Android ELF is an ELF
}

# "Android package" is admitted as a contradiction on the two non-Android
# guests because the mismatch is not merely unrunnable, it routes wrongly.
# `sandboxd/stages.py` enters the APK install path on `job.kind` ALONE, and
# `guests.argv_install_apk` hardcodes Android's shell -- so an APK submitted
# against Ubuntu on 2026-08-29 produced `injector -r .../linux.json -e
# /system/bin/sh` with an Ubuntu staging path, failing at execve with ENOENT
# several minutes and one clone later.
#
# It stays conservative in the way the note above asks for: it matches
# libmagic's confident "Android package (APK)" and NOT "Zip archive data",
# which an APK also is and which a legitimate Windows sample container could
# be. A submitter whose file libmagic cannot place still gets their choice.


def _contradicts(detected: str, target: TargetOs) -> bool:
    return any(marker in detected for marker in _CONTRADICTS[target])


# --- reading --------------------------------------------------------------
#
# **Every read below is scoped by `auth.visible_to`** (issue #40, DRAFT-047
# decision 4), and the scope goes into the WHERE clause rather than into an
# `if` after the fetch. That is deliberate: a post-fetch check leaves a window
# where another user's row exists as a Python object, and the next person to
# add a code path through here has to remember it. In the WHERE clause there is
# nothing to remember.
#
# **A job the caller may not see is 404, never 403**, and with the same detail
# string a genuinely missing id gets. A 403 confirms the id exists, which turns
# this API into an oracle for enumerating other people's job ids.
#
# `scope` is interpolated with an f-string, and that is not a SQL injection:
# it is a literal fragment this process wrote, and every VALUE it refers to is
# passed separately as a bound parameter. Same construction as `_filters`
# below, for the same reason.


def _no_such_job(identity: Caller) -> HTTPException:
    """The refusal for a job this caller may not see, whether or not it exists.

    A visitor is sent to sign in instead of told 404. A session lasts an hour,
    and an owner who follows a link to their own job after that is a visitor:
    "no such job" would be wrong, and signing in is what they have to do. The
    same for every id, so it says no more about which exist than the 404 does.
    """
    if identity is auth.ANONYMOUS:
        return auth.sign_in()
    return HTTPException(status.HTTP_404_NOT_FOUND, "no such job")


def _visible_or_404(conn, job_id: UUID, identity: Caller) -> None:
    """Refuse unless this caller may see this job.

    For the routes that act rather than read -- cancel, console request, event
    subscription -- where there is no row to return and only the permission
    question matters.
    """
    scope, params = auth.visible_to(identity)
    row = conn.execute(
        f"SELECT 1 FROM jobs WHERE id = %s AND {scope}", (job_id, *params)
    ).fetchone()
    if row is None:
        raise _no_such_job(identity)


def _redact_foreign_owner(job: JobSummary, identity: Caller) -> bool:
    """Blank both identifying fields on a published job, for a stranger; True
    when the caller is one.

    **Publishing the RESULT is not publishing the SUBMITTER** (#40, decision 6).
    An analysis is shared; who ran it is not part of what is shared.

    **Both fields, not just the address.** The comparison is on `owner` because
    that is the tenant id on both sides -- but leaving the id in the response
    would hand a reader a stable correlator: several public jobs carrying one id
    say "same submitter" just as plainly as an address would. Opacity is not
    anonymity, so the id is withheld from strangers too. Nor the job that a
    second run was made from: only its owner can make one, so the two ids
    together are the same statement, and the first job may not be published.

    **`EVERYTHING` is exempt**, which is what this function was extracted to fix.
    The sentinel is not a string and never compares equal to an owner, so the
    `!=` was unconditionally true for it: Dom0 and the command-line tools read
    `REDACTED` on exactly the PUBLIC jobs and the real owner on every other one,
    while `auth.visible_to` hands them every row unscoped by design. Redacting
    from a caller that is not a tenant protects nobody from anybody -- it hides
    the submitter from the infrastructure running their sample.

    `is`, not `==`: `auth._Everything` has `__slots__` and defines no `__eq__`,
    and identity comparison is how the rest of this module tests for it --
    `_publisher` below, `auth.required_identity` and `auth.visible_to`.

    **One function because it is one rule.** `_detail` and `query_jobs` both
    apply it, and a second copy is how the detail view and the listing come to
    disagree about who a job belongs to -- the failure `_filters` refuses to
    risk for the scope predicate, for the same reason.

    Mutates in place: `JobDetail` extends `JobSummary`, so one signature covers
    the detail view and every row of the listing.
    """
    if identity is auth.EVERYTHING or job.visibility != "public" or job.owner == identity:
        return False
    job.owner = "REDACTED"
    job.owner_email = "REDACTED"
    if isinstance(job, JobDetail):
        job.second_run_of = None
    return True


def _detail(conn, job_id: UUID, identity: Caller) -> JobDetail:
    scope, scope_params = auth.visible_to(identity)
    with conn.cursor(row_factory=dict_row) as cur:
        # Only the last fragment is a format string, and that is the point: the
        # block comment above explains that interpolating `scope` is safe
        # BECAUSE every other fragment is a literal this process wrote. Marking
        # the literals as format strings too costs a reader exactly the
        # distinction that argument rests on.
        cur.execute("SELECT jobs.id, jobs.created_at, jobs.updated_at, jobs.target_os, jobs.submitted_filename,"
            "      jobs.state, jobs.sha256, jobs.size_bytes, jobs.detected_type, jobs.queue_reason, "
            "      jobs.failure_stage, jobs.failure_reason, jobs.attempt, jobs.cancel_requested, "
            "      jobs.interacted, jobs.egress_mode, jobs.egress_exit, jobs.egress_applied, jobs.visibility, jobs.manifest, "
            "      jobs.plugins::text[], jobs.drop_location, jobs.drop_subdir, jobs.arguments, jobs.second_run_of, "
            "      jobs.timeout, jobs.use_gpu, jobs.launch_command, jobs.archive_member, jobs.run_as, "
            "      jobs.malscore, " + VERDICT_SQL + " AS malstatus, jobs.recording_incomplete, "
            # COALESCE, because since DRAFT-061 an identity provisioned by
            # `resolve_tenant` carries its address in `access_subject` and
            # leaves `email` NULL -- the two keyspaces are separate so that a
            # self-claimed address cannot be adopted by an Access assertion.
            # Reading `email` alone showed every such owner as an em dash.
            # Display only: nothing joins or scopes on this.
            "      COALESCE(identities.email, identities.access_subject)"
            "        AS owner_email, jobs.owner, jobs.queue_seq"
            "      FROM jobs"
            "      JOIN identities ON jobs.owner = identities.id"
            f"      WHERE jobs.id = %s AND {scope}",
                    (job_id, *scope_params))
        row = cur.fetchone()
    if row is None:
        raise _no_such_job(identity)

    # Past the retention window the store has expired the objects, so minting URLs
    # would produce download links that 404. Computed from age rather than a
    # HEAD per artifact: a detail view would otherwise cost one round trip per
    # file to learn something the policy already determines.
    expired = bool(
        settings.retention_days
        and row["created_at"] < datetime.now(UTC)
        - timedelta(days=settings.retention_days)
    )

    # Total by construction: parse() never raises, so a manifest written under
    # an older contract -- or by a broken writer -- renders the job rather than
    # 500ing the only view of it. See sandbox_platform/manifest.py.
    parsed = manifest_schema.parse(row["manifest"])

    artifacts: dict[str, str] = {}
    if not expired:
        # **Links to this API's wrapping routes, NOT presigned GETs to the store.**
        # A presigned GET hands over the stored object exactly as it is, so an
        # analyst clicking something recovered from `extracted/` received a
        # live executable while the tab told them it arrived as a
        # password-protected ZIP. The wrapping can only happen here -- the store
        # serves what it stores -- so the link has to come back through the
        # API. See the download routes below.
        #
        # `parsed.artifacts` is empty when `parsed.error` is set, so a name
        # this module could not validate never reaches here: degraded means
        # fewer capabilities, never looser ones.
        for artifact in parsed.artifacts:
            artifacts[artifact.name] = (
                f"/api/v1/jobs/{job_id}/artifact.zip"
                f"?name={quote(artifact.name, safe='')}"
            )

    reserved_ahead = False
    if row["state"] == JobState.QUEUED.value:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT EXISTS (SELECT 1 FROM jobs WHERE state = %s"
                "   AND NOT cancel_requested AND queue_seq < %s)",
                (JobState.QUEUED.value, row["queue_seq"]),
            )
            reserved_ahead = cur.fetchone()[0]
    waiting_for_gpu = (row["state"] == JobState.QUEUED.value and row["use_gpu"]
                       and not dal.gpu_status(conn).free)

    job_detail = JobDetail(
        **{k: row[k] for k in (
            "id", "created_at", "updated_at", "target_os", "submitted_filename",
            "state", "sha256", "size_bytes", "detected_type", "queue_reason",
            "failure_stage", "failure_reason", "attempt", "cancel_requested",
            "interacted",
            "egress_mode", "egress_exit", "egress_applied", "visibility",
            "drop_location", "drop_subdir", "arguments", "malscore", "malstatus", "recording_incomplete",
            "second_run_of", "timeout", "use_gpu", "launch_command", "archive_member", "run_as",
        )},
        waiting_for_gpu=waiting_for_gpu,
        second_run_available=(row["state"] == JobState.COMPLETED.value
                              and SECOND_RUN_HINTS in artifacts),
        # Not in the comprehension above, because this route reads `SELECT *`
        # and cannot cast one column in SQL the way `list_jobs` does. Same
        # reason as there: `jobs.owner` is `uuid` since 0009, and Pydantic
        # refuses a `uuid.UUID` for a `str | None` field.
        owner=str(row["owner"]) if row["owner"] is not None else None,
        owner_email=str(row["owner_email"]) if row["owner_email"] is not None else None,
        manifest=row["manifest"] if isinstance(row["manifest"], dict) else None,
        plugins=row["plugins"] or [],
        artifacts=artifacts,
        manifest_error=parsed.error,
        run_notes=host_text.run_notes(row["manifest"]),
        manifest_legacy=parsed.legacy,
        reserved_ahead=reserved_ahead,
        artifacts_expired=expired,
    )

    if _redact_foreign_owner(job_detail, identity):
        host_text.withhold(job_detail)
    return job_detail


@router.get("")
def list_jobs(
    state: JobState | None = None,
    target_os: TargetOs | None = None,
    sha256: str | None = None,
    before: datetime | None = Query(
        None, description="keyset cursor: return jobs created strictly before this"
    ),
    limit: int = Query(50, ge=1, le=200),
    identity: auth.Identity = None,
) -> list[JobSummary]:
    """Job history, scoped to what the caller may see.

    Keyset pagination on created_at rather than OFFSET: this table grows
    without bound, and OFFSET degrades quietly -- page 1 is fast and page 400
    scans everything before it.
    """
    return query_jobs(identity=identity, state=state, target_os=target_os,
                      sha256=sha256, before=before, limit=limit)


def _filters(state, target_os, sha256, sha256_prefix, before, identity, name=None, verdict=None):
    """WHERE fragments and their bound values.

    One builder, used by both the page query and the count. Two copies of this
    logic is the classic way a paginated list ends up claiming "412 results"
    while showing a different set -- the count and the page must be able to
    disagree only about LIMIT.

    **The tenancy scope is built in here rather than added by each caller**, so
    the count and the page cannot disagree about it either. A total that
    included other people's jobs while the page did not would leak how many
    they have, and page through to empty results.

    Every fragment is a literal; no caller-supplied text enters the statement.
    """
    scope, scope_params = auth.visible_to(identity)
    clauses, params = ["TRUE", scope], list(scope_params)

    if state:
        clauses.append("state = %s")
        params.append(state.value)
    if target_os:
        clauses.append("target_os = %s")
        params.append(target_os.value)
    if sha256:
        clauses.append("sha256 = %s")
        params.append(sha256)
    if sha256_prefix:
        # Anchored at the START, and both reasons matter.
        #
        # Nobody holds the middle of a digest. You have the whole thing,
        # because a tool emitted it, or its opening characters, because a UI
        # truncated it -- this history shows twelve. A substring search would
        # serve a way of working that does not exist.
        #
        # And it would be unindexable forever. `LIKE '%abc%'` cannot use a
        # btree at all; `LIKE 'abc%'` can, once this table is large enough to
        # warrant `CREATE INDEX ... (sha256 text_pattern_ops)` -- needed
        # because the database collates C.UTF-8 rather than C, so a plain
        # btree will not answer a pattern match. That index is NOT created
        # yet: the table holds thousands of kilobyte rows and a sequential
        # scan over it is free. Anchoring now keeps adding it later a pure
        # addition rather than a search that silently narrows.
        clauses.append("sha256 LIKE %s")
        params.append(f"{sha256_prefix}%")
    if name:
        # `position`, not LIKE: a submitted name may hold `%` and `_`, and
        # here they are only characters. Anywhere in the name, because what a
        # reader remembers of "INV_2026_scan.pdf.exe" is not how it starts.
        clauses.append("position(lower(%s::text) in lower(submitted_filename)) > 0")
        params.append(name)
    if verdict:
        clauses.append(VERDICT_SQL + " = %s")
        params.append(verdict.value)
    if before:
        clauses.append("created_at < %s")
        params.append(before)
    return clauses, params


def query_jobs(*, identity, state=None, target_os=None, sha256=None,
               sha256_prefix=None, before=None, offset=0, limit=50, name=None, verdict=None):
    """The route body as a plain function, so other callers can reuse it.

    **`identity` has no default, on purpose.** Every other argument here is a
    filter, where "not specified" sensibly means "no restriction"; tenancy is
    not, and a default would make forgetting it return every user's jobs
    silently. Required, so forgetting is a TypeError at import-time reach
    rather than a leak nobody sees. Pass None explicitly for the unscoped
    mTLS path -- see `auth.visible_to`.

    The UI (#38) renders the same history, and calling the route directly
    would pass FastAPI's `Query(...)` sentinels through as if they were
    values -- which psycopg then tries to bind, failing with "cannot adapt
    type 'Query'". One query, two callers, no second copy of this SQL.

    `sha256` is exact; `sha256_prefix` matches from the start. The JSON API
    exposes only the first, deliberately: it is a stable contract others may
    script against, and turning an equality filter into a fuzzy one later
    would break callers silently. The UI's search box uses the second.

    **Two pagination schemes, and they are not redundant.** `before` is a
    keyset cursor and stays the API's: it is O(1) at any depth and cannot skip
    or repeat a row when the table is written to mid-scan. `offset` exists for
    the UI's numbered pages, which keyset cannot express -- you cannot jump to
    page 7 without knowing where page 6 ended. OFFSET re-scans what it skips,
    which is free at this table's size and would stay so to roughly a million
    rows; past that the UI moves to next/previous links rather than this
    function changing.
    """
    clauses, params = _filters(state, target_os, sha256, sha256_prefix, before,
                               identity, name, verdict)
    params.extend([limit, offset])
    sql = (
        # `owner::text`, because the column is `uuid` since 0009 while the API
        # contract is a string -- Pydantic refuses a `uuid.UUID` for a
        # `str | None` field, so an uncast column fails the whole list route
        # with a ValidationError. It also has to stay a string for the
        # REDACTED sentinel below to be assignable.
        "SELECT jobs.id, jobs.created_at, jobs.target_os, jobs.submitted_filename, jobs.state, jobs.sha256,"
        "       jobs.malscore, " + VERDICT_SQL + " AS malstatus, jobs.recording_incomplete,"
        # COALESCE for the reason `_detail` gives: an Access-provisioned
        # identity holds its address in `access_subject` and leaves `email`
        # NULL. Display only; the scoping is on `jobs.owner`.
        "       jobs.size_bytes, jobs.owner::text AS owner, jobs.visibility,"
        "       COALESCE(identities.email, identities.access_subject)"
        "         AS owner_email FROM jobs"
        "       JOIN identities ON jobs.owner = identities.id"
        f" WHERE {' AND '.join(clauses)}"
        " ORDER BY created_at DESC LIMIT %s OFFSET %s"
    )
    with connection() as conn, conn.cursor(row_factory=dict_row) as cur:
        cur.execute(sql, params)
        job_summary_list = [ JobSummary(**row) for row in cur.fetchall() ]
        for job_summary in job_summary_list:
            # The same rule `_detail` applies, from the same function: both
            # fields go, because the id is a cross-job correlator even though it
            # discloses no address -- and infrastructure is exempt.
            _redact_foreign_owner(job_summary, identity)
        return job_summary_list


def count_jobs(*, identity, state=None, target_os=None, sha256=None,
               sha256_prefix=None, before=None, name=None, verdict=None) -> int:
    """How many rows the same filters match, for the page links.

    A second query rather than `count(*) OVER ()` alongside the page: that
    window returns no row at all on a page past the end, which is exactly when
    the UI most needs the total -- to send someone back to a page that exists.

    `identity` is required here for the same reason as in `query_jobs`, and
    must be the SAME value: the count and the page are one answer split across
    two statements.
    """
    clauses, params = _filters(state, target_os, sha256, sha256_prefix, before,
                               identity, name, verdict)
    sql = f"SELECT count(*) FROM jobs WHERE {' AND '.join(clauses)}"
    with connection() as conn:
        return conn.execute(sql, params).fetchone()[0]


@router.get("/{job_id}")
def get_job(job_id: Annotated[UUID, Path()],
            identity: auth.Identity = None) -> JobDetail:
    with connection() as conn:
        return _detail(conn, job_id, identity)


# --- downloading ----------------------------------------------------------
#
# **Artifacts leave this platform wrapped, never raw**, which is what the
# artifacts tab has claimed since #38 and what nothing implemented until
# 2026-08-27. See `packaging.py` for what the password does and does not buy;
# the short version is that it stops a browser, an OS or a scanner acting on
# the bytes in transit, and protects nothing from whoever holds the link.
#
# These two routes are the ONLY way artifacts are offered now. The presigned
# GET that `_detail` used to mint per artifact went straight to the store and
# handed over an unwrapped executable, so it is gone -- `JobDetail.artifacts`
# now carries these URLs instead.
#
# The API is in the data path here, which `objects.py` otherwise avoids on
# purpose. That is the trade: wrapping cannot happen anywhere else, because
# the store serves what it stores. Nothing is buffered -- `packaging.stream` and
# `objects.chunks` are both generators, so an abandoned download stops pulling
# from the store rather than running to completion.
#
# **And few at a time** (audit finding of 2026-12). A client that reads slowly
# keeps an answer open for as long as it likes, each with what was read of the
# store for it and a turn in the pool that also serves the heartbeats. One
# caller could have as many as there are connections.

#
# **Only what the run uploaded.** An object whose size or digest is not the
# manifest's ends the answer before its last piece (`objects.recorded`), so the
# archive does not open; the log names it.

#: Archives being packed, and frames being sent, of all callers and of one
_downloads = loading.Gate(settings.max_downloads, settings.max_downloads_per_tenant)
_frames = loading.Gate(settings.max_frames, settings.max_frames_per_tenant)

#: What is read of a frame at a time: a page shows dozens, and each has one
_FRAME_CHUNK = 64 * 1024


class _FromStore(StreamingResponse):
    """What is read out of the store as it is sent, in a place of `gate`.

    The place is taken here for `_EventStream`'s reason: a body nobody started
    never gives it back. `ready` runs once there is a place and before anything
    is sent, so it can still refuse."""

    def __init__(self, gate: loading.Gate, identity: Caller, content: Iterator[bytes],
                 ready: Callable[[], None] | None = None, **how):
        super().__init__(content, **how)
        self._gate, self._who, self._ready = gate, auth.counted_as(identity), ready

    async def __call__(self, scope, receive, send) -> None:
        try:
            with self._gate.place(self._who):       # never waits: neither gate lets anybody
                if self._ready:
                    await run_in_threadpool(self._ready)
                await super().__call__(scope, receive, send)
        except loading.Busy as exc:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS if exc.mine else status.HTTP_503_SERVICE_UNAVAILABLE,
                "this account has too many downloads under way; ask again when one has ended" if exc.mine
                else "too many downloads are under way; try again in a moment",
                headers={"Retry-After": "15"},
            ) from exc


def _for_download(job_id: UUID, identity: Caller):
    """The artifacts a download route may serve, or the reason it may not.

    410 rather than 404 for an expired job: the objects existed and the
    manifest still records what they were, which is a different thing to say
    than "no such job".

    **This is where the tenancy check has to happen for artifacts, and it has
    to happen here rather than at the point of streaming.** DRAFT-047 states
    the requirement as "the scope check goes before the presigned URL is
    minted", because a presigned URL is a bearer capability that has already
    left. These routes wrap rather than presign (see the block above), so the
    equivalent moment is before `objects.chunks` opens a read against the
    store -- which is what refusing here achieves.
    """
    scope, scope_params = auth.visible_to(identity)
    with connection() as conn, conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            f"SELECT created_at, manifest, key_prefix FROM jobs WHERE id = %s AND {scope}",
            (job_id, *scope_params))
        row = cur.fetchone()
    if row is None:
        raise _no_such_job(identity)

    if (settings.retention_days
            and row["created_at"] < datetime.now(UTC)
            - timedelta(days=settings.retention_days)):
        raise HTTPException(status.HTTP_410_GONE,
                            "artifacts have expired from the object store")

    # `parse` never raises and yields no artifacts when it could not validate
    # the manifest, so a name this platform could not check never reaches a
    # download: degraded means fewer capabilities, never looser ones.
    artifacts = manifest_schema.parse(row["manifest"]).artifacts
    key_prefix = row["key_prefix"]
    if not artifacts:
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            "this run has no artifacts to download")
    return artifacts, key_prefix


def _attachment(stem: str) -> dict[str, str]:
    """A Content-Disposition built from OUR text, never the artifact's name.

    `manifest.reject_unsafe_name` admits quotes, spaces and unicode on purpose
    -- a dropped file really can be called `50%off.exe` and byte-exactness of
    that name is the point of collecting it. None of that belongs unescaped in
    a response header, so the download name is derived here and the real names
    survive inside the archive, which is where they matter.
    """
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", stem).strip("._-")[:60]
    return {"Content-Disposition":
            f'attachment; filename="{safe or "artifacts"}.zip"'}


@router.get("/{job_id}/artifacts.zip")
def download_all_artifacts(job_id: Annotated[UUID, Path()],
                           identity: auth.Identity = None) -> StreamingResponse:
    """Every artifact of one run, in a single password-protected ZIP.

    429 past MAX_DOWNLOADS_PER_TENANT, 503 past MAX_DOWNLOADS, as for one."""
    artifacts, key_prefix = _for_download(job_id, identity)

    key = objects.result_prefix(job_id, key_prefix)

    return _FromStore(
        _downloads, identity,
        packaging.stream(
            (a.name, objects.recorded(f"{key}{a.name}", a.size_bytes, a.sha256)) for a in artifacts
        ),
        media_type="application/zip",
        headers=_attachment(f"job-{job_id}-artifacts"),
    )


@router.get("/{job_id}/artifact.zip")
def download_one_artifact(
    job_id: Annotated[UUID, Path()],
    name: Annotated[str, Query(description="artifact name from the manifest")],
    identity: auth.Identity = None,
) -> StreamingResponse:
    """One artifact, wrapped the same way.

    **The name is matched against the manifest rather than used to build a
    key.** It arrives from the query string, so treating it as a path fragment
    would make this an arbitrary-read primitive over a bucket holding live
    malware; resolving it to a manifest entry first means the only reachable
    objects are the ones this job actually declared.
    """
    artifacts, key_prefix = _for_download(job_id, identity)
    match = next((a for a in artifacts if a.name == name), None)
    if match is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            "no such artifact for this job")

    key = objects.result_prefix(job_id, key_prefix)
    return _FromStore(
        _downloads, identity,
        packaging.stream([(match.name, objects.recorded(f"{key}{match.name}", match.size_bytes, match.sha256))]),
        media_type="application/zip",
        headers=_attachment(match.name.rsplit("/", 1)[-1]),
    )


# --- screenshots: the one artifact served raw ------------------------------
#
# **A deliberate, narrow exception to "wrapped, never raw"** (DRAFT-054,
# operator 2026-10-30). The Screenshots tab is a strip of <img>, and an <img>
# cannot load a ZIP. The rule exists because an artifact may be a live
# executable; a frame is a PNG that sandboxd encoded itself from the guest's
# pixels, so what remains is to make sure that is all this route can ever
# hand over:
#
#   - only a name shaped `screenshots/<digits>.png`, AND declared in the
#     manifest -- never a key built from the query string;
#   - only bytes that begin with the PNG signature, checked before anything
#     is sent;
#   - `image/png` with `nosniff`, so no browser reinterprets it as anything
#     else, and a CSP of `default-src 'none'; sandbox` in case one is opened
#     on its own;
#   - a filename built from the tick, never from the artifact's name.
#
# **Downloading a frame is still wrapped**: the strip's per-frame link is
# `artifact.zip`, like every other artifact. Displaying is the exception, not
# handing over the file.

_FRAME_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    # Same-origin only: the page that shows it is this one, and nothing on
    # another origin has a reason to embed a malware run's screen.
    "Cross-Origin-Resource-Policy": "same-origin",
    # A frame never changes once uploaded -- a retried attempt writes a new
    # job's results -- and most are one tenant's, so private. And for the
    # session that loaded it: with other cookies, or none, the browser asks
    # again, where it showed the frame to whoever used it next for a day.
    "Cache-Control": "private, max-age=86400, immutable",
    "Vary": "Cookie",
}


@reading_router.get("/{job_id}/screenshot")
def screenshot_frame(
    job_id: Annotated[UUID, Path()],
    name: Annotated[str, Query(description="a screenshots/NNN.png artifact")],
    identity: auth.Reader = None,
) -> StreamingResponse:
    """One frame of the run's filmstrip, as an image."""
    # Tenancy, retention and the manifest first -- the same gate the download
    # routes use, before anything touches the store.
    artifacts, key_prefix = _for_download(job_id, identity)
    tick = screenshot_store.frame_tick(name)
    match = next((a for a in artifacts if a.name == name), None)
    if tick is None or match is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            "no such screenshot for this job")
    # Unknown on a pre-DRAFT-018 manifest; the stream is not buffered, so an
    # unknown size costs nothing here.
    if (match.size_bytes is not None
            and match.size_bytes > screenshot_store.MAX_FRAME_BYTES):
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            "frame too large to show inline; download it")

    chunks = objects.recorded(objects.result_prefix(job_id, key_prefix) + match.name,
                              match.size_bytes, match.sha256, _FRAME_CHUNK)
    head = b""

    def is_a_png():
        nonlocal head
        try:
            for chunk in chunks:
                head += chunk
                if len(head) >= len(screenshot_store.PNG_SIGNATURE):
                    break
        except objects.Altered as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        if not head.startswith(screenshot_store.PNG_SIGNATURE):
            chunks.close()
            # Not a frame sandboxd wrote. Worth a line in the log: either the
            # worker is broken or it is not ours.
            log.warning("job %s: %s is not a PNG; refused inline", job_id, name)
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                                "this artifact is not a PNG")

    def body():
        yield head
        yield from chunks

    return _FromStore(
        _frames, identity, body(), is_a_png, media_type="image/png",
        headers={**_FRAME_HEADERS,
                 "Content-Disposition": f'inline; filename="{tick:03d}.png"'},
    )


@router.post("/{job_id}/cancel")
def cancel_job(job_id: Annotated[UUID, Path()],
               identity: auth.Identity = None) -> CancelResponse:
    """Cancel, by whichever route the job's state allows.

    Before a clone exists this is one UPDATE and terminal -- the operation
    DRAFT-040 recorded as unexpressible under the old watcher, where a queued
    job was a file in a directory with no id to name it by. While running it is a
    request the worker collects on its next heartbeat. Asked for while the
    sample runs, it stops the VM and the job ends as `cancelled` with the
    results it had by then; before that there are none, and during collection
    it ends that with nothing uploaded.

    **The scope is checked here rather than pushed into `dal.cancel`.** That
    keeps the data-access layer free of any notion of `owner`, which is what
    stops a later change from owner-scoping the queries the worker channel also
    reaches. Both statements run on one connection, and `owner` never changes,
    so there is nothing for the gap between them to race with.
    """
    scope, params = auth.acts_on(identity)
    with connection() as conn:
        if conn.execute(f"SELECT 1 FROM jobs WHERE id = %s AND {scope}",
                        (job_id, *params)).fetchone() is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such job")
        return CancelResponse(outcome=dal.cancel(conn, job_id))

#: The artifact a run leaves when its memory showed code its file did not
#: have (`sandboxd.stages.HINTS`): what a second run is made from.
SECOND_RUN_HINTS = "hints.txt"


class SecondRunRequest(BaseModel):
    # How long to trace it, in seconds; the first job's when absent. The
    # submit form's bounds: a second run is a job like any other.
    timeout: int | None = Field(default=None, gt=0, le=MAX_TRACE_TIMEOUT)


class SecondRunResponse(BaseModel):
    job_id: UUID
    state: JobState


@router.post("/{job_id}/second-run", status_code=status.HTTP_201_CREATED)
def second_run(job_id: Annotated[UUID, Path()],
               owner: auth.RequiredIdentity,
               req: SecondRunRequest | None = None) -> SecondRunResponse:
    """Make a new job that runs a finished job's sample again, with hooks on
    what the first run's memory showed (`sandboxd/stagehints.py`).

    For after the report has been read: a packed sample's report shows system
    calls and little else, and its manifest lists `hints.txt` -- the library
    functions found in its unpacked memory. The new job has the same sample,
    the same guest and options -- but for how long it is traced, which the
    request may choose (`timeout`, seconds) -- and `second_run_of` naming
    this one; the host is leased a URL to the lines and runs once with them.
    Nothing of the first job changes.

    **The sample is the first job's object, not a copy** (`jobs.sample_key`,
    migration 0016): the store's front refuses CopyObject to every caller,
    this API included (garage/objects.conf), and downloading it here to
    upload it again would put live malware on this domain's disk.

    **The owner only**, 404 otherwise, as publishing is: it spends the
    owner's balance and copies their sample. A published job's readers
    submit the sample themselves if they want a run of their own.

    409 for a job that did not complete or left no lines (there is nothing a
    second run would add), 410 when retention has taken the sample or the
    lines, 402 with no balance left (`_time_for_run`), 429 with no storage left
    (`_room_for_sample`). Admission then runs as for an upload,
    so the new job may come back `rejected` (no capacity, no such exit any
    more) with the reason on it. It reads the sample as an upload's does, so it
    has the same limits (`mark_uploaded`): a 429 or 503 made no job, and the
    same request a few seconds later does.
    """
    with connection() as conn, conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT state, target_os, submitted_filename, size_bytes, sha256, key_prefix,"
            "       manifest, egress_mode, egress_exit, plugins::text[] AS plugins, timeout,"
            "       disable_sysret, drop_location, drop_subdir, arguments, sample_key, use_gpu,"
            "       launch_command, archive_member, archive_password, run_as"
            "  FROM jobs WHERE id = %s AND owner = %s", (job_id, owner))
        first = cur.fetchone()
        if first is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such job")

    names = {a.name for a in manifest_schema.parse(first["manifest"]).artifacts}
    if first["state"] != JobState.COMPLETED.value or SECOND_RUN_HINTS not in names:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "a second run is made from a completed job whose memory showed "
            f"functions its file did not have ({SECOND_RUN_HINTS} among its artifacts)",
        )

    # The place its admission needs, before the job is made: a refusal has to
    # leave nothing behind, or asking again makes another. One second run of a
    # job at a time, which is also what a double click gets.
    with _admitting(job_id, owner):
        return _run_again(job_id, first, owner, req)


def _run_again(job_id: UUID, first: dict, owner: str, req: SecondRunRequest | None) -> SecondRunResponse:
    """`second_run`, for a caller that is inside `_admitting`."""
    # A second run of a second run runs the same object again
    sample = objects.job_sample_key(job_id, first["submitted_filename"], first["key_prefix"],
                                    first["sample_key"])
    hints = f"{objects.result_prefix(job_id, first['key_prefix'])}{SECOND_RUN_HINTS}"
    if objects.head(sample) is None or objects.head(hints) is None:
        raise HTTPException(
            status.HTTP_410_GONE,
            "the sample or the first run's results are no longer stored; submit the sample again",
        )

    new_id = uuid4()
    try:
        key_prefix = objects.owner_prefix(new_id, owner)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    with connection() as conn:
        _time_for_run(conn, owner)
        _room_for_sample(conn, owner, 0)
        conn.execute(
            """
            INSERT INTO jobs (id, target_os, submitted_filename, size_bytes,
                              state, owner, egress_mode, egress_exit, plugins, timeout, disable_sysret, key_prefix,
                              drop_location, drop_subdir, arguments, second_run_of, sample_key, use_gpu,
                              launch_command, archive_member, archive_password, run_as)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::plugins[], %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s)
            """,
            (new_id, first["target_os"], first["submitted_filename"], first["size_bytes"],
             JobState.RECEIVED.value, owner, first["egress_mode"], first["egress_exit"],
             first["plugins"], (req.timeout if req and req.timeout else first["timeout"]),
             first["disable_sysret"], key_prefix,
             first["drop_location"], first["drop_subdir"], first["arguments"], job_id, sample,
             first["use_gpu"], first["launch_command"], first["archive_member"],
             first["archive_password"], first["run_as"]),
        )
    # The same admission an upload gets: the copy is hashed and typed again,
    # and capacity and the exit are checked as they are today, not as they
    # were when the first job was admitted.
    admitted = _admit(new_id, owner)
    return SecondRunResponse(job_id=new_id, state=admitted.state)


@router.post("/{job_id}/console/request",
             status_code=status.HTTP_204_NO_CONTENT)
def request_console(job_id: Annotated[UUID, Path()],
                    identity: auth.Identity = None) -> None:
    """Ask for a live console on this job (DRAFT-056).

    **`/console/request`, not `/console`** -- the WebSocket lives at
    `/console`, and both routers carry the `/api/v1/jobs` prefix. This router
    is included first, so a POST route at the same path SHADOWED the socket:
    the upgrade request matched here and got `405 Allow: POST`, and the
    WebSocket handler was never reached. Observed from the browser
    2026-08-26, F5.

    **Requested when the job page opens, not when execution starts**, and that
    is the point. Dom0 has no inbound listener, so `sandboxd` only learns of a
    request on its next heartbeat -- setting the flag early means it already
    knows by the time the job is executing, instead of the operator waiting a
    beat after the screen could first have been shown.

    Refused once the job is terminal: there is nothing left to watch, and a
    flag set on a finished job would have the next worker to touch that row
    dial out for a session nobody asked for.

    A no-op unless CONSOLE_ENABLED. The flag is what lets the capability be
    switched off without a redeploy while confidence is built.
    """
    if not settings.console_enabled:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "the live console is disabled"
        )

    scope, scope_params = auth.acts_on(identity)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT state FROM jobs WHERE id = %s AND {scope}",
                    (job_id, *scope_params))
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such job")
        if JobState(row[0]) in TERMINAL_STATES:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"job is {row[0]}; there is nothing left to watch",
            )
        conn.execute(
            "UPDATE jobs SET console_requested = true WHERE id = %s", (job_id,)
        )


class _EventStream(StreamingResponse):
    """A job's events, for as long as its caller may hold one more stream.

    The slot is taken here rather than in the route because this is the one
    place that is certain to give it back: a generator nobody started never
    reaches its `finally`. Nothing has been sent yet, so the refusal is still
    a status.
    """

    def __init__(self, job_id: UUID, identity: Caller):
        super().__init__(events.stream(job_id), media_type="text/event-stream",
                         headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
        self._who = None if identity is auth.EVERYTHING else identity

    async def __call__(self, scope, receive, send) -> None:
        try:
            with events.slot(self._who):
                await super().__call__(scope, receive, send)
        except events.TooManyStreams as exc:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS if exc.mine else status.HTTP_503_SERVICE_UNAVAILABLE,
                "too many open event streams for this account; close some job pages" if exc.mine
                else "too many open event streams; ask for the job itself instead",
                headers={"Retry-After": "15"},
            ) from exc


@reading_router.get("/{job_id}/events")
def job_events(job_id: Annotated[UUID, Path()],
               identity: auth.Reader = None) -> StreamingResponse:
    """Server-sent events for one job, backed by Postgres LISTEN/NOTIFY.

    No Redis, and no polling loop on the server: migration 0002's trigger
    emits on every state change and events.py fans it out from one connection
    shared by the whole process.

    **Checked before the stream is opened**, not inside it. Once
    `StreamingResponse` has the generator the status line is already 200, so a
    refusal from within would arrive as an empty or truncated event stream --
    indistinguishable to a client from the job simply not changing.

    `X-Accel-Buffering: no` because a buffering proxy turns a live stream into
    a stream that arrives all at once when the job finishes -- which looks
    exactly like the stream not working.

    429 past MAX_EVENT_STREAMS_PER_TENANT, 503 past MAX_EVENT_STREAMS: see
    `_EventStream`. All visitors without an account count as one tenant. A
    sync `def`, because the visibility check waits for a pooled connection, up
    to 10 s, and on the event loop that was everybody's wait.
    """
    with connection() as conn:
        _visible_or_404(conn, job_id, identity)

    return _EventStream(job_id, identity)

def _publisher(identity: Caller) -> str:
    """The person publishing, or a refusal. Publication needs a person.

    `access_identity` returns None only on the certificate-gated listener,
    where the caller is Dom0 or a command-line tool -- a machine. Publishing is
    a judgement about a result, `owner` is a column for a person, and nothing in
    `submit.py` publishes; refusing here also keeps Dom0's one credential from
    carrying an authority it has no use for.

    403 rather than the 404 the rest of this section returns, because it is a
    fact about the LISTENER and not about a job. Answered before any id is
    looked up, so it reveals nothing about which ids exist.
    """
    # `EVERYTHING` too, which is what the certificate-gated listener produces
    # since DRAFT-061 named it. Same argument as before, now with a value that
    # says what it is: publication is a judgement about a result, `owner` is a
    # column for a person, and infrastructure is neither.
    if identity is None or identity is auth.EVERYTHING:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "publication requires an authenticated browser session",
        )
    return identity

def _owned_or_404(conn, job_id: UUID, owner: str) -> str:
    """The state of a job this caller OWNS, or 404. Never a 403.

    The same refusal a missing id gets, with the same detail string, for the
    reason `_visible_or_404` gives: a 403 confirms the id exists, which turns
    this into an oracle for enumerating other people's jobs.
    """
    row = conn.execute(
        "SELECT state FROM jobs WHERE id = %s AND owner = %s", (job_id, owner)
    ).fetchone()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such job")
    return row[0]

@router.post("/{job_id}/publish")
def publish_analysis(job_id: Annotated[UUID, Path()],
                     identity: auth.Identity = None) -> VisibilityResponse:
    """Make a finished analysis readable by everybody who reaches the site.

    Without an account that is the report and its screenshots, for as long as
    the store keeps the files; the downloads, the sample among them, take an
    account (`reading_router`).

    **Terminal states, not `completed` alone.** A run that failed, was cancelled
    or was interrupted is frequently the thing worth sharing -- a sample that
    detected the sandbox and bailed is a finding. What is refused is publishing
    something still queued or running, which is exactly the "before anyone has
    seen what came out" case decision 5 exists to prevent.

    Idempotent: publishing an already-public job is not an error. There is no
    state to conflict over, and a 409 would turn the UI's retry into a failure.

    Two statements on one connection rather than one guarded UPDATE, matching
    `cancel_job` above and for the same reason: `owner` never changes, so there
    is nothing for the gap between them to race with.
    """
    owner = _publisher(identity)
    with connection() as conn:
        state = _owned_or_404(conn, job_id, owner)
        if JobState(state) not in TERMINAL_STATES:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"job is {state}; an analysis is published once it has finished",
            )
        conn.execute("UPDATE jobs SET visibility = %s WHERE id = %s",
                     (Visibility.PUBLIC.value, job_id))
    return VisibilityResponse(visibility=Visibility.PUBLIC)

@router.post("/{job_id}/unpublish")
def unpublish_analysis(job_id: Annotated[UUID, Path()],
                           identity: auth.Identity = None) -> VisibilityResponse:
    """Restore the access check on a published analysis.

    **No state check**, unlike publishing. Withdrawing access is the remedy, and
    a remedy refusable on account of the job's state is not one.

    **This restores the check, not the secret.** Anything downloadable while the
    job was public, somebody has -- so this closes the door and recovers
    nothing. Which is why the warning belongs at the moment of PUBLISHING: by
    the time anyone reaches for this route, the decision it would have informed
    was already taken.
    """
    owner = _publisher(identity)
    with connection() as conn:
        _owned_or_404(conn, job_id, owner)
        conn.execute("UPDATE jobs SET visibility = %s WHERE id = %s",
                     (Visibility.PRIVATE.value, job_id))
    return VisibilityResponse(visibility=Visibility.PRIVATE)

