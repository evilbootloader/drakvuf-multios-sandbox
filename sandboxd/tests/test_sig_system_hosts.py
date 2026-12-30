"""The hosts file, which the sample writes: its signature matches whatever is in it, and takes no more of it than a reader can use."""
from __future__ import annotations

import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_sig_system_registry import loader  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import VOLUME, Trace, cape_analysis, matched

HOSTS = "\\Windows\\System32\\drivers\\etc\\hosts"
LINE = b"203.0.113.7 update.example.com"


def hosts(tmp_path, content):
    """The report on a run that wrote the hosts file; `content` is what fileextractor kept of it."""
    trace = Trace(direct=True).create("\\??\\C:" + HOSTS).write(VOLUME + HOSTS)
    (tmp_path / "extracted").mkdir()
    (tmp_path / "trace.log").write_text(trace.text(), newline="")
    (tmp_path / "extracted" / "file.000001.mm").write_bytes(content)
    (tmp_path / "extracted" / "file.000001.metadata").write_text(json.dumps(
        {"FileName": HOSTS, "PID": 100, "ProcessName": VOLUME + trace.image, "SequenceNumber": 1}))
    results = cape_analysis.run_cape(PostprocessContext(tmp_path, PostprocessingConfig(), TargetOs.WINDOWS),
                                     CapeConfigSection(capa=False, signatures=True, compress_trace=False))
    assert not results["statistics"]["signature_failures"]
    return matched(results)["modify_hostfile"]


@pytest.mark.parametrize("end", [b"\r\n", b"\n"])
def test_a_byte_that_is_no_text_does_not_take_the_match_away(tmp_path, end):
    assert hosts(tmp_path, b"# \xff\xfe comment" + end + LINE + end)["data"] == [{"added": LINE.decode()}]


def test_a_large_hosts_file_is_not_copied_into_the_report(tmp_path):
    match = hosts(tmp_path, LINE + b"\r\n" + b"\x01" * (12 << 20))
    assert match["data"][0] == {"added": LINE.decode()}
    assert match["data"][-1] == {"not looked at": "what is behind the first 65536 bytes"}
    assert len(json.dumps(match)) < 1 << 20
