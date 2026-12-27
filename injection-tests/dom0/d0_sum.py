#!/usr/bin/env python3
"""d0_sum.py RUN OS (Dom0, from the private tree): what a finished job shows.

The report as the job made it (private sandboxd): followed, unresolved, remote writes, the processes with since when
they are the sample's, the signatures. The markers the test program and its payload left, by PID. How often the
engine's new fields are in the trace. And the same trace through the operator's deployed trace_split, which is what
the report would have followed before the change."""
import gzip
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

run, os_ = Path(sys.argv[1]), sys.argv[2]
kept = run / "kept"
trace = next((p for p in (kept / "trace.log.gz", *run.glob("results/trace.log"), *run.glob("results/*/trace.log")) if p.exists()), None)
manifest = json.loads((run / "manifest.json").read_text() or "null") if (run / "manifest.json").exists() else None
print("manifest notes:", (manifest or {}).get("notes"))
stderr = kept / "trace.stderr"
if stderr.exists():
    print("engine stderr:", " | ".join(stderr.read_text(errors="replace").splitlines()[-6:])[:600])

results = kept / "cape_results.json"
if results.exists():
    r = json.loads(results.read_text())
    t = r.get("trace_split", {})
    sigs = r.get("signatures", [])
    print(f"score {r.get('malscore')} {r.get('malstatus')}; {len(sigs)} signatures; {len(r['behavior']['processes'])} processes; "
          f"signature failures {r.get('statistics', {}).get('signature_failures')}")
    for f in t.get("followed", []):
        print("followed:", json.dumps(f))
    for u in t.get("transfers_unresolved", [])[:8]:
        print("unresolved:", json.dumps(u))
    if len(t.get("transfers_unresolved", [])) > 8:
        print("unresolved: ...", len(t["transfers_unresolved"]) - 8, "more")
    for w in t.get("remote_writes", [])[:8]:
        print("remote_write:", json.dumps(w))
    for e in r.get("incomplete", []):
        print("incomplete:", e.get("what"), "| count", e.get("count"))
    for p in r["behavior"]["processes"]:
        print(f"process {p['process_id']} {str(p['process_name'])[-40:]} parent {p.get('parent_id')} calls {p.get('call_count')}"
              + (f" SAMPLE SINCE {p['sample_since']} command {(p.get('environ') or {}).get('CommandLine')!r} exited {p.get('exited_ts')}"
                 if p.get("sample_since") else "") + (" launcher" if p.get("launcher") else ""))
    wanted = re.compile(r"inject|ptrace|process_memory|syscall|apc|thread|hollow|section|stomp|rwx|preload|remote|write_process|schtask|task", re.I)
    for s in sigs:
        if wanted.search(s["name"]):
            print(f"signature: {s['name']} (severity {s.get('severity')}) {json.dumps(s.get('data', [])[:3])[:260]}")
    print("signature names:", " ".join(sorted(s["name"] for s in sigs)))
else:
    print("NO cape_results.json")

if trace is None:
    print("NO trace")
    sys.exit(0)
opener = gzip.open if trace.suffix == ".gz" else open
markers, fields, total = {}, Counter(), 0
MARK = re.compile(rb'(?:Public\\\\nv\\\\|/tmp/nv/)([A-Za-z0-9_.\-]+)"')
PID = re.compile(rb'"PID":\s*(\d+)')
NAME = re.compile(rb'"ProcessName":\s*"([^"]*)"')
with opener(trace, "rb") as f:
    for line in f:
        total += 1
        if b'"syscall"' in line and b'"TargetPID"' in line:
            fields["syscall records with TargetPID"] += 1
            if b'"TargetPID":null' in line:
                fields["... of them null"] += 1
            if b'"TargetPID":"' in line:
                fields["... of them a string"] += 1
            m = re.search(rb'"TargetExecutable":("?\w+"?)', line)
            if m:
                fields["TargetExecutable " + m.group(1).decode()] += 1
        elif b'"ptracemon"' in line:
            fields["ptracemon records"] += 1
            if b'"TargetTID"' in line:
                fields["... with TargetTID"] += 1
            if b'"TargetPID":null' in line:
                fields["... naming no process"] += 1
        elif b'"filetracer"' in line and b'"Syscall":"mmap' in line:
            fields["filetracer mmap records"] += 1
        elif b'"procmon"' in line and b'"CallerTID"' in line:
            fields["procmon exec records with CallerTID"] += 1
        elif b'"memdump"' in line and b'heuristic' in line and b'"TargetPID"' in line:
            fields["memdump heuristic with TargetPID"] += 1
        if b"NtQueueApcThreadEx2" in line and b'"syscall"' in line:
            fields["NtQueueApcThreadEx2 syscall records"] += 1
        if b"nv" in line and b'"filetracer"' in line:
            m = MARK.search(line)
            if m:
                pid, name = PID.search(line), NAME.search(line)
                key = (int(pid.group(1)) if pid else 0, m.group(1).decode())
                markers.setdefault(key, (name.group(1).decode("utf-8", "replace")[-30:] if name else ""))
print(f"engine: {total} trace lines;", "; ".join(f"{k} {v}" for k, v in sorted(fields.items())) or "none of the new fields")
for (pid, name), proc in sorted(markers.items(), key=lambda kv: kv[0]):
    print(f"MARK pid {pid} ({proc}): {name}")

# The same trace through the operator's deployed code: what was followed before
plain = run / "trace.plain.log"
if trace.suffix == ".gz" and not plain.exists():
    with gzip.open(trace, "rb") as i, plain.open("wb") as o:
        for chunk in iter(lambda: i.read(1 << 20), b""):
            o.write(chunk)
path = plain if trace.suffix == ".gz" else trace
here = os.environ.get("INJTEST_DIR") or "/root/injtest"
for label, root in (("old report", os.environ.get("INJTEST_REPO") or "/root/drakvuf-multios-sandbox"),
                    ("new report", here + "/repo")):
    # -B: the first of the two reads the operator's checkout, and leaves no __pycache__ in it
    out = subprocess.run([sys.executable, "-B", here + "/d0_follow.py", root, os_, str(path)], capture_output=True, text=True, cwd=root, timeout=900)
    print(f"{label}: {(out.stdout.strip() or out.stderr.strip()[-300:])[:1500]}")
if plain.exists():
    plain.unlink()
