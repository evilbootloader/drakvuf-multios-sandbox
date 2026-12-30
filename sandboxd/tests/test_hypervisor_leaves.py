"""Every CPUID leaf that Xen answers as a hypervisor is a question for one, in the list of anomalies."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import Trace


@pytest.mark.parametrize("leaf, asked", [(0x40000000, True), (0x400000FF, True), (0x40000100, True), (0x400001FF, True),
                                         (0x40000200, False), (0x1, False), (0x80000000, False)])
def test_a_leaf_of_the_hypervisors(tmp_path, leaf, asked):
    trace = Trace(direct=True)
    trace.records.append({**trace._record("cpuidmon", "cpuid"), "Leaf": hex(leaf), "Subleaf": "0x0", "RAX": "0x0", "RBX": "0x0",
                          "RCX": "0x0", "RDX": "0x0"})
    anomalies = trace.run(tmp_path, signatures=False)["behavior"]["anomaly"]
    assert [a["category"] for a in anomalies] == (["anti-vm"] if asked else [])
