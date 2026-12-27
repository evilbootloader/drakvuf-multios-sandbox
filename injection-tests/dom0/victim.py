#!/usr/bin/env python3
"""victim.py RUN PID [N] (Dom0): what process PID did from the first record that names it as a target on:
the methods of its records in order, runs of one method counted, and its procmon records whole."""
import gzip
import json
import re
import sys
from pathlib import Path

run, pid = Path(sys.argv[1]), int(sys.argv[2])
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 60
start = None
target = re.compile(rb'"TargetPID":%d\b|/proc/%d/|"pid":"0x%x"' % (pid, pid, pid))
own = b'"PID":%d,' % pid
out, last, count = [], None, 0
with gzip.open(run / "kept" / "trace.log.gz", "rb") as f:
    for line in f:
        if start is None:
            if target.search(line) and own not in line:
                start = json.loads(line).get("TimeStamp")
                print("first touched at", start, line[:200].decode("utf-8", "replace"))
            continue
        if own not in line:
            continue
        rec = json.loads(line)
        if rec.get("Plugin") == "procmon":
            out.append("PROCMON " + json.dumps({k: rec[k] for k in ("TimeStamp", "TID", "Method", "CommandLine", "ImagePathName",
                                                                    "ExitStatusStr", "Signal", "NewPid", "ThreadName") if k in rec}))
            last = None
            continue
        key = f"{rec.get('Plugin')}:{rec.get('Method') if rec.get('Plugin') != 'filetracer' else rec.get('Syscall')}:tid{rec.get('TID')}"
        if rec.get("Plugin") == "sysret":
            key += f":{rec.get('Ret')}"
        if key == last:
            count += 1
            out[-1] = f"{key} x{count}"
        else:
            last, count = key, 1
            out.append(key)
print(len(out), "entries")
for entry in out[:limit]:
    print(" ", entry[:300])
