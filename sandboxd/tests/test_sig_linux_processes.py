"""linux_process_injection asks who had a process's number when the call was made, however often it was given out again."""
from __future__ import annotations

import importlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sandboxd.tests.test_cape_signatures_linux import COMMUNITY, needs_tree

pytestmark = needs_tree
NOON = datetime(2026, 12, 27, 12, tzinfo=timezone.utc).timestamp()


def process(pid, parent, seqid, above, started, ended):
    return {"process_id": pid, "parent_id": parent, "seqid": seqid, "parent_seqid": above, "process_name": "x", "threads": [str(pid)],
            "started_ts": started if started is None else NOON + started, "exited_ts": ended if ended is None else NOON + ended}


SAMPLE = process(100, 50, 1, 0, 0, None)


def injected(others, at=2):
    """linux_process_injection's verdict on a write into process 812 `at` seconds after noon. (The records of a hundred processes of one
    number take the pipeline minutes to make; the entries are the report's.)"""
    from sandboxd.postprocessing.plugins.cape_plugin import signatures as cape_signatures

    cape_signatures._install_cape_names(Path(COMMUNITY).resolve())
    module = importlib.import_module("modules.signatures.linux.injection_linux")
    found = module.ProcessInjection({"behavior": {"processes": [SAMPLE, *others]}, "statistics": {}})
    found.pid = None
    found.on_call({"syscall": "process_vm_writev", "arguments": [{"name": "pid", "value": "812"}], "return": "0x40",
                   "timestamp": f"2026-12-27 12:{at // 60:02}:{at % 60:02},000"}, SAMPLE)
    return bool(found.on_complete())


@pytest.mark.parametrize("started", (-900, None), ids=("started-before", "start-not-known"))
@pytest.mark.parametrize("ended", (3, None), ids=("ended", "end-not-known"))
@pytest.mark.parametrize("after", (1, 63, 64, 200))
def test_a_daemon_whose_number_the_samples_children_had_later(started, ended, after):
    daemon = process(812, 1, 40, 7, started, ended)
    assert injected([daemon, *(process(812, 100, 100 + n, 1, 10 + n, 10.5 + n) for n in range(after))])


def test_a_daemon_after_the_samples_children(started=300):
    children = [process(812, 100, 100 + n, 1, 1 + n, 1.5 + n) for n in range(200)]
    assert injected([*children, process(812, 1, 40, 7, started, None)], at=400)


@pytest.mark.parametrize("after", (0, 200))
def test_control_the_samples_child_at_the_time(after):
    """Its own at the call, whoever had the number before and after."""
    others = [process(812, 1, 40, 7, -900, -5), process(812, 100, 2, 1, 1, 3)]
    assert not injected([*others, *(process(812, 1, 100 + n, 7, 10 + n, 10.5 + n) for n in range(after))])
    assert not injected([process(812, 100, 2, 1, 1, None)])
