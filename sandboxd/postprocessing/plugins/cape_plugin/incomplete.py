"""What a report does not hold because a limit was reached.

`results["incomplete"]` is a list the platform shows on the report: a list
that was cut, a file that was not scanned, a trace that was stopped. Without
it a cut reads as "the sample did nothing more". Facts from outside
postprocessing arrive through `incomplete.json` beside the staged sample
(sandboxd/stages.py writes it, cape_analysis reads it).
"""
from __future__ import annotations


def note(results: dict, what: str, why: str, limit: int | None = None, count: int | None = None) -> None:
    """Say once that `what` is not whole and `why`: the `limit` that was
    reached, and how many (`count`) are missing where that is known."""
    entry = {"what": what, "why": why, "limit": limit, "count": count}
    said = results.setdefault("incomplete", [])
    if entry not in said:
        said.append(entry)
