"""The word beside a run's malscore: CAPE's own, or one from the number where
CAPE gives none.

calc_scoring (sandboxd cape_plugin/scoring.py, vendored) names a verdict for
executables alone. A script, a document, an installer or an archive gets the
same kind of number and no word, so a 10.0 was drawn like a 0.0 and the
history's "Malicious" left it out. Here such a number gets the word an
executable has in that range (operator, 2026-12-28):

    7 to 10     Malicious
    4 to 7      Suspicious
    under 4     Clean
    0           Undetected: no signature matched

**The two numbers are not made alike.** An executable's follows the categories
of what matched. Any other file's is every match added up, by severity and
confidence, to at most 10: many minor ones can reach 7. Overview says so.

Read-side only: `jobs.malstatus` keeps what the worker sent, so a change here
reaches every run there is. Twice, because the history filters in SQL and the
report's own score never was a row; test_verdict.py holds the two to one
answer. Both round as the page does: a 7.0 that reads Suspicious is a riddle.
"""

from __future__ import annotations

from .enums import MalStatus

MALICIOUS_FROM = 7
SUSPICIOUS_FROM = 4

#: `word`, over a row of `jobs`. No parameter and nothing of a caller's in it.
SQL = (
    "COALESCE(jobs.malstatus, CASE"
    f" WHEN round(jobs.malscore::numeric, 1) >= {MALICIOUS_FROM} THEN '{MalStatus.MALICIOUS.value}'"
    f" WHEN round(jobs.malscore::numeric, 1) >= {SUSPICIOUS_FROM} THEN '{MalStatus.SUSPICIOUS.value}'"
    f" WHEN jobs.malscore > 0 THEN '{MalStatus.CLEAN.value}'"
    f" WHEN jobs.malscore = 0 THEN '{MalStatus.UNDETECTED.value}' END)"
)


def word(score: float | None, said: str | None) -> str | None:
    """`said` where CAPE said one; else the score's; None without either."""
    if said is not None or score is None:
        return said
    shown = float(f"{score:.1f}")
    if shown >= MALICIOUS_FROM:
        return MalStatus.MALICIOUS.value
    if shown >= SUSPICIOUS_FROM:
        return MalStatus.SUSPICIOUS.value
    return MalStatus.CLEAN.value if score > 0 else MalStatus.UNDETECTED.value
