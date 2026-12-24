"""What a report does not hold because a limit was reached.

`results["incomplete"]` is a list the platform shows on the report: a list
that was cut, a file that was not scanned, a trace that was stopped. Without
it a cut reads as "the sample did nothing more". Facts from outside
postprocessing arrive through `incomplete.json` beside the staged sample
(sandboxd/stages.py writes it, cape_analysis reads it).
"""
from __future__ import annotations

import os


def note(results: dict, what: str, why: str, limit: int | None = None, count: int | None = None) -> None:
    """Say once that `what` is not whole and `why`: the `limit` that was
    reached, and how many (`count`) are missing where that is known."""
    entry = {"what": what, "why": why, "limit": limit, "count": count}
    said = results.setdefault("incomplete", [])
    if entry not in said:
        said.append(entry)


def raised(error: BaseException) -> dict:
    """What a failure's entry in `statistics` says of the exception, and where it was raised."""
    tb = error.__traceback__
    while tb is not None and tb.tb_next:
        tb = tb.tb_next
    where = f"{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}" if tb is not None else ""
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
