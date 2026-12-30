"""What the analysis host says about a run, for a reader who does not own the job.

Dom0 reports a failure with the command, its arguments and its output, since whoever reads that has something to repair. The
text has the host's paths, volumes, interfaces and addresses in it, and once a presigned URL. The owner of a job gets it as
it is. Everybody else who may read the job -- it is published -- gets one of this module's sentences for the kind of failure
it was, and nothing that is made from the host's words. **This is the one place that decides it**: `routers.jobs._detail`
calls `withhold` for such a reader, and the page and the API both show what that returns.

An unknown text is withheld like a known one: what is let through is listed, not what is kept back.
"""

from __future__ import annotations

import re

from .enums import JobState, RejectReason
from .manifest import Manifest

#: Written as `failure_reason` by this platform (queries.py, routers/): codes that say what happened, nothing of a host
CODES = frozenset(r.value for r in RejectReason) | {
    "lease_expired", "worker_restarted", "upload_not_completed", "sample_expired_or_removed", "sample_changed_after_admission"}
_STATES = frozenset(s.value for s in JobState)

#: What failed, by the stage the host names (sandboxd: `CloneError.stage`, the `what` of a command) or, where it names none,
#: by the kind of exception; the first that fits. With the state the job was in.
_FAILURES = tuple((re.compile(pattern), stage, said) for pattern, stage, said in (
    (r"\Aunpack", "preparing", "The archive could not be unpacked."),
    (r"\A(egress|wireguard|tor |isolation|network-setup)|\Asandboxd: EgressUnavailable", "preparing",
     "The network it asked for could not be set up."),
    (r"\A(injector|pm install)", "preparing", "The sample could not be placed in the virtual machine."),
    (r"\Adrakvuf", "executing", "The sample could not be recorded."),
    (r"\A(claim|capacity)\b", "queued", "The analysis host could not take this job."),
    (r"\A(config|budget|restore|passthrough|precheck|locked|lvm|lvs|lvcreate|lvremove|lvdisplay|memory|xl |xenstore|pause)",
     "cloning", "The virtual machine for it could not be made."),
))
_ANY_FAILURE = "analysis host", "Something on the analysis host failed. That says nothing about the sample."

#: Of what the host says it applied for a network; `interface` is a device of Dom0
_NETWORK = ("mode", "exit", "country", "caveats")
_NO_NETWORK = "the analysis host could not give it the way out it asked for"

#: An exception as Python prints one: its name says enough
_RAISED = re.compile(r"\b([A-Z]\w{0,60}(?:Error|Exception|Exit|Expired|TimeUp))[:,] .*\Z", re.DOTALL)


def failure(stage: str | None, reason: str | None) -> tuple[str | None, str | None]:
    """`failure_stage` and `failure_reason` as such a reader has them."""
    if (reason is None or reason in CODES) and (stage is None or stage in _STATES):
        return stage, reason
    where = f"{stage}: {reason}" if stage == "sandboxd" else stage or ""
    kind = next(((at, said) for pattern, at, said in _FAILURES if pattern.search(where)), _ANY_FAILURE)
    return kind[0], reason if reason in CODES else kind[1]


def error(text: str) -> str:
    """A reason in the report that ends in an exception of the host's, up to its name."""
    return _RAISED.sub(r"\1", text)


def withhold(job) -> None:
    """Take the host's words out of a `JobDetail`, in place."""
    job.failure_stage, job.failure_reason = failure(job.failure_stage, job.failure_reason)
    job.queue_reason = None
    if job.egress_applied is not None:
        said = job.egress_applied
        job.egress_applied = {k: said[k] for k in _NETWORK if k in said} | ({"reason": _NO_NETWORK} if said.get("reason") else {})
    if job.manifest is not None:
        job.manifest = {k: v for k, v in job.manifest.items() if k in Manifest.model_fields and k != "notes"}
