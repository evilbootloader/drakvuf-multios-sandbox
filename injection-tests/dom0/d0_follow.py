#!/usr/bin/env python3
"""d0_follow.py ROOT OS TRACE : what the trace_split of the tree ROOT follows in TRACE, as one line of JSON.
Everything under the injected process counts as the sample (no launcher is taken out), in both trees alike."""
import json
import sys
from pathlib import Path

root, os_name, trace = sys.argv[1], sys.argv[2], Path(sys.argv[3])
sys.path.insert(0, root)
from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import trace_split  # noqa: E402

assert root in trace_split.__file__, trace_split.__file__
os_ = {"windows": TargetOs.WINDOWS, "ubuntu": TargetOs.UBUNTU}[os_name]
prelude = trace_split.read_prelude(trace, os_)
found, pending = trace_split.sample_roots(prelude)
sample = trace_split.descendants(prelude.tree.processes[s] for s in found)
unresolved, remote = [], []
try:
    followed = trace_split.follow_transfers(prelude, sample, pending, None, unresolved, remote)
except TypeError:
    followed = trace_split.follow_transfers(prelude, sample, pending, None, unresolved)
print(json.dumps({"followed": [(f["pid"], f["target_pid"], f["how"]) for f in followed],
                  "unresolved": [(u[0], u[2]) for u in unresolved][:6], "remote_writes": [(w[0], w[2]) for w in remote][:6]}))
