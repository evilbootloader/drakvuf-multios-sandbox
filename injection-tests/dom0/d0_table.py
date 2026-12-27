#!/usr/bin/env python3
"""d0_table.py PREFIX... (Dom0, in the tests' directory): one markdown row a job, from what each job's own files say.

Reads runs/NAME.out (the harness's OUTCOME line) and runs/NAME/summary.txt (d0_sum.py). Nothing is computed here
that is not in those files; the launch's own hand-over (explorer.exe starting the sample) is left out of "followed"."""
import json
import re
import sys
from pathlib import Path

LAUNCH = "it ran"
runs = Path("runs")
names = sorted((p.name for p in runs.iterdir() if p.is_dir() and p.name.startswith(tuple(sys.argv[1:]))),
               key=lambda n: (runs / n).stat().st_mtime)
print("| Job | Outcome | Score | `trace_split.followed` of the job's report (changed code) | By the deployed code, same trace | The followed process at the end, and the payload's marker in it | Signatures on the injection |")
print("|---|---|---|---|---|---|---|")
for name in names:
    out = (runs / (name + ".out")).read_text(errors="replace") if (runs / (name + ".out")).exists() else ""
    outcome = re.search(r"OUTCOME (\S+) \S+ (.*)", out)
    summary = (runs / name / "summary.txt").read_text(errors="replace").splitlines() if (runs / name / "summary.txt").exists() else []
    notes = next((l for l in summary if l.startswith("manifest notes:")), "")
    crashed = re.search(r"drakvuf exited [^;'\"]*", notes)
    score = next((re.match(r"score (\S+ \S+);", l) for l in summary if l.startswith("score ")), None)
    reports = {}
    for label in ("old report", "new report"):
        line = next((l for l in summary if l.startswith(label + ": {")), None)
        reports[label] = json.loads(line.split(": ", 1)[1]) if line else None

    def hows(report, own=False):
        """`own`: the numbers are the job's own report's, which d0_sum.py printed whole; the prelude's are
        cut at six by d0_follow.py."""
        if report is None:
            return "not read"
        found = [f"{pid} → {target}: {how}" for pid, target, how in report["followed"] if not how.endswith(LAUNCH)]
        extra = []
        if own:
            # the job's own report, made by the private tree's whole post-processing
            found = [f"{f['pid']} → {f['target_pid']}: {f['how']}" for f in
                     (json.loads(l.split(": ", 1)[1]) for l in summary if l.startswith("followed: {"))
                     if not f["how"].endswith(LAUNCH)]
            more = next((int(m.group(1)) for l in summary for m in [re.match(r"unresolved: \.\.\. (\d+) more", l)] if m), 0)
            listed = sum(1 for l in summary if l.startswith("unresolved: {")) + more
            writes = sum(1 for l in summary if l.startswith("remote_write: {"))
            if listed:
                extra.append(f"{listed} calls in `transfers_unresolved`")
            if writes:
                extra.append(f"{writes}{' or more' if writes == 8 else ''} in `remote_writes`")
        else:
            for key, what in (("unresolved", "unresolved"), ("remote_writes", "remote writes")):
                if report.get(key):
                    extra.append(f"{len(report[key])}{' or more' if len(report[key]) == 6 else ''} {what}")
        return "<br>".join(found + extra) or "nothing"

    sample = {int(m.group(1)) for l in summary for m in [re.match(r"MARK pid (\d+) .*: begin-", l)] if m}
    seen = []
    for line in summary:
        m = re.match(r"MARK pid (\d+) \((.*)\): (in-\S+)", line)
        if m and int(m.group(1)) not in sample:
            seen.append(f"`{m.group(3)}` by PID {m.group(1)}")
        m = re.match(r"process (\d+) (\S+) .* SAMPLE SINCE \S+ command '([^']*)'", line)
        if m and m.group(3):
            seen.append(f"PID {m.group(1)} is `{m.group(2)}` (`{m.group(3)}`)")
    signatures = [m.group(1) + " (" + m.group(2) + ")" for l in summary
                  for m in [re.match(r"signature: (\S+) \(severity (\d+)\)", l)] if m
                  and re.search(r"inject|process_memory|createremotethread|apc|compat", m.group(1))]
    print(f"| `{name}` | {(outcome.group(1) + ', ' + outcome.group(2)) if outcome else 'no outcome'}"
          f"{'; **' + crashed.group(0) + '**' if crashed else ''} | {score.group(1) if score else '—'} | {hows(reports['new report'], own=True)} | "
          f"{hows(reports['old report'])} | {'<br>'.join(seen) or '—'} | {', '.join(signatures) or '—'} |")
