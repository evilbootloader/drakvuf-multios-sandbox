"""What a report does not hold because a limit was reached.

`results["incomplete"]` is a list the platform shows on the report: a list
that was cut, a file that was not scanned, a trace that was stopped. Without
it a cut reads as "the sample did nothing more". Facts from outside
postprocessing arrive through `incomplete.json` in the job's staging directory
(sandboxd/stages.py writes it, cape_analysis reads it).

Most of it is about what was made of the recording. An entry with `recording`
is about the recording itself: the trace ended early, or the engine did not
finish what it writes at the end. What the sample did there nobody knows, so
"Clean" is not known either (`settle`).
"""
from __future__ import annotations

import os
import re


#: `malstatus` of a run whose recording is not whole and shows nothing bad. Not
#: one of CAPE's words: the platform's enums.MalStatus.INCOMPLETE
INCOMPLETE = "Incomplete"
#: From this score on, one without a word reads Suspicious (the platform's verdict.py)
SUSPICIOUS_FROM = 4


def note(results: dict, what: str, why: str, limit: int | None = None, count: int | None = None,
         recording: bool = False) -> None:
    """Say once that `what` is not whole and `why`: the `limit` that was
    reached, and how many (`count`) are missing where that is known.
    `recording`: it is the recording that is not whole."""
    entry = {"what": what, "why": why, "limit": limit, "count": count, **({"recording": True} if recording else {})}
    said = results.setdefault("incomplete", [])
    if entry not in said:
        said.append(entry)


def settle(results: dict) -> None:
    """Once every entry about the recording is there and the score is made:
    `recording_incomplete`, and the word that a run with one can have. Clean
    and Undetected say that nothing was found, which a part of a recording
    cannot; a Malicious or Suspicious one was found in what there is. The
    score stays: it is of what was recorded."""
    if not any(entry.get("recording") for entry in results.get("incomplete", ())):
        return
    results["recording_incomplete"] = True
    score, word = results.get("malscore"), results.get("malstatus")
    if score is not None and (word in ("Clean", "Undetected") or word is None and round(score, 1) < SUSPICIOUS_FROM):
        results["malstatus"] = INCOMPLETE


def raised(error: BaseException) -> dict:
    """What a failure's entry in `statistics` says of the exception, and where it was raised."""
    where, tb = "", error.__traceback__
    while tb is not None:
        path = tb.tb_frame.f_code.co_filename
        # Of a TimeUp, the line that began the search: not the timer's, nor `re`'s own
        if os.path.basename(path) != "deadline.py" and path != re.__file__:
            where = f"{os.path.basename(path)}:{tb.tb_lineno}"
        tb = tb.tb_next
    return {"error": type(error).__name__, "message": str(error)[:200], "where": where}


def module_failed(results: dict, key: str, error: BaseException, calls: int | None = None) -> None:
    """What makes `key` of the report raised: over the whole of it, or on
    `calls` calls. The key is then not there, and a signature that reads it
    says "no match", which look as if the sample had done nothing of it. Into
    `statistics.processing_failures`, and into `incomplete` where it is read."""
    entry = {"key": key, **raised(error)}
    if calls is not None:
        entry["calls"] = calls
    results.setdefault("statistics", {}).setdefault("processing_failures", []).append(entry)
    note(results, f"`{key}` of this report, and the signatures that read it",
         f"{'making it' if calls is None else 'reading calls for it'} failed: {entry['error']}, {entry['message']}", count=calls)
