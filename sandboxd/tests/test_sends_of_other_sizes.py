"""Sends that begin alike and are not equally long are different calls, and what a signature adds up is all of them."""
from __future__ import annotations

import gzip
import json

import pytest

from sandboxd.tests.test_cape_signatures_linux import Trace, cape_analysis
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig

BEGINNING = "A" * 2048      # as much as the engine prints of a message


def sent(tmp_path, sizes):
    """unixsocketmon.cpp: a record for each message of a sendmmsg, its size and the first 2048 bytes."""
    trace = Trace(image="/home/user/Desktop/s")
    for size in sizes:
        trace.socketmon("sock_sendmsg", Type="AF_INET", Protocol="UDP", LocalIp="172.16.1.2", LocalPort=40000, RemoteIp="203.0.113.7",
                        RemotePort=9999, Size=size, Value=BEGINNING)
    job = tmp_path / "job"
    job.mkdir()
    (job / "trace.log").write_text("".join(json.dumps(r) + "\n" for r in trace.records))
    results = cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.UBUNTU),
                                     CapeConfigSection(capa=False, compress_trace=False))
    with gzip.open(job / cape_analysis.CALLS_LOG, "rt") as f:
        return results, [r["repeated"] for r in map(json.loads, f) if r["api"] == "sock_sendmsg"]


def test_an_upload_behind_a_small_message_is_added_up(tmp_path, fresh_loader):  # noqa: F811
    results, repeated = sent(tmp_path, [2048] + [60_000 + i for i in range(20)])
    assert repeated == [0] * 21
    [found] = matched(results)["linux_large_upload"]["data"]
    assert found["bytes"] == 2048 + sum(60_000 + i for i in range(20))


@pytest.mark.parametrize("sizes, folded", [([2048] * 5, [4]), ([2048, 2048, 4096, 4096, 2048], [1, 1, 0])])
def test_control_the_same_send_again_is_one_call(tmp_path, fresh_loader, sizes, folded):  # noqa: F811
    results, repeated = sent(tmp_path, sizes)
    assert repeated == folded and "linux_large_upload" not in matched(results)
