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
from .manifest import Manifest, parse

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


#: The manifest's `notes` (sandboxd/stages.py `_collect` joins them with "; "), by how each begins, and what the page says of
#: it to every reader. "" for what is no limit of the run: a line that every run gets is not read. The first that fits.
_NOTES = tuple((re.compile(pattern, re.DOTALL), said) for pattern, said in (
    (r"the sample was not seen to start", "The sample was not seen to start. It may not have run, or have begun before the recording did: "
                                          "a report with little in it says nothing then."),
    (r"drakvuf exited None", "DRAKVUF, which records the sample, did not end as it should (it left no exit code). "
                             "The recording may have stopped early, or files may be missing."),
    (r"drakvuf exited (-?\d+)", "DRAKVUF, which records the sample, did not end as it should (exit code {0}). "
                                                       "The recording may have stopped early, or files may be missing."),
    (r"postprocessing stopped at its", "Making the report took too long and was stopped: parts of it may be missing."),
    (r"postprocessing(: | exited )", "A step of making the report failed: parts of it may be missing, or all of it."),
    (r"not complete: (\d+) of (\d+) files not uploaded", "{0} of the {1} files of this run were not uploaded and are not among its artifacts."),
    (r"not complete: ", ""),            # the report has a list of these: see `run_notes`
    (r"archive: (\d+) files? left out", "{0} of the files in the submitted archive did not reach the virtual machine."),
    (r"second pass: the second run ", "The second run failed or was not whole. This is the report of the first."),
    (r"second pass: not made, the first run's memory showed no", ""),
    (r"second pass: not made", "The second run that was asked for was not made. This is the report of the first."),
    (r"second run of \S+: its hints could not be read|second run: the functions .* were not hooked",
     "This was to be a second run, with functions hooked that the first one's memory showed. They were not hooked."),
    (r"the desktop was on the display card only", "The desktop was on the graphics card only: the screenshots do not show it."),
    (r"started without the \d+s launch delay", "The sample was started without the usual delay: what it did in its first seconds may be missing."),
    (r"command line not passed|launch command not used", "The app was started without the command line that was asked for."),
    (r"second pass: this is the second run|second run available: |second run of \S+, with |procdumps: |display card: ", ""),
))
_UNKNOWN_NOTE = "The analysis host left a note on this run that this page has no words for. The owner of the job sees it."
_CUT_NOTE = "Something of this run was cut or left out while the sample ran, and there is no report that says what."
_REPORT = "cape_results.json"


def run_notes(manifest: object) -> list[str]:
    """What limits a run, as its manifest has it, in sentences for every
    reader. Numbers are all that is taken from the host's text, in which names
    are that the sample chose."""
    if not isinstance(manifest, dict):
        return []
    notes, said = manifest.get("notes"), []
    notes = notes[:4096] if isinstance(notes, str) else ""
    # A note can have "; " in it: one begins where a known one does. So an
    # unknown one is seen at the start only, and else taken for the end of the
    # note before it.
    for at in (0, *(m.end() for m in re.finditer("; ", notes))) if notes.strip() else ():
        found = next(((m, text) for pattern, text in _NOTES if (m := pattern.match(notes, at))), None)
        if found:
            said.append(found[1].format(*found[0].groups()))
            if found[0][0] == "not complete: " and _REPORT not in _names(manifest):
                said.append(_CUT_NOTE)
        elif at == 0:
            said.append(_UNKNOWN_NOTE)
    if manifest.get("truncated") is True and "files not uploaded" not in notes:
        said.append("Not every file of this run was uploaded.")
    return [text for text in dict.fromkeys(said) if text]


#: How a note begins that says the recording is not whole. The same in 0025, for the rows from before it. From 2026-11-13
#: to 12-29 a start that was not seen had its own note alone
_PART_OF_A_RECORDING = re.compile(
    r"(\A|; )(drakvuf exited (-?[0-9]+|None)|the sample was not seen to start"
    r"|not complete: (the trace|the sample's start|the packet capture) \()")


def recording_incomplete(manifest: object) -> bool:
    """Whether a host that has no field for it says so in its notes (sandboxd
    from before 2026-12-31). A name that a sample chose can be in a note and
    read like one of these: at worst a run is Incomplete that was not."""
    notes = manifest.get("notes") if isinstance(manifest, dict) else None
    return isinstance(notes, str) and _PART_OF_A_RECORDING.search(notes) is not None


def _names(manifest: dict) -> set[str]:
    return {a.name for a in parse(manifest).artifacts}


def withhold(job) -> None:
    """Take the host's words out of a `JobDetail`, in place."""
    job.failure_stage, job.failure_reason = failure(job.failure_stage, job.failure_reason)
    job.queue_reason = None
    if job.egress_applied is not None:
        said = job.egress_applied
        job.egress_applied = {k: said[k] for k in _NETWORK if k in said} | ({"reason": _NO_NETWORK} if said.get("reason") else {})
    if job.manifest is not None:
        job.manifest = {k: v for k, v in job.manifest.items() if k in Manifest.model_fields and k != "notes"}
