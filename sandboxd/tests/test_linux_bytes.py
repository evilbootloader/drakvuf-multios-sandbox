"""A byte that is no UTF-8 in a file's or a thread's name hides nothing (run-2 finding 02, the half that was open).

Linux allows any byte but NUL and `/` in a name, and prctl(PR_SET_NAME, "\\xff") puts one in every record of a thread.
DRAKVUF printed it as it is until 2026-12-29, and prints `\\xFF` since (output_format/jsonfmt.h). The report's own reader took
the byte for U+FFFD; Falco and the search for who wrote a daemon's file skipped the line. The other half, a control character
that cut the record in two, is DRAKVUF's (a6ab42de).
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import WRITE, Guest, alerts, fresh_loader, summary  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree

pytestmark = needs_tree
CRON = "Schedule Cron Jobs"


@pytest.mark.parametrize("tail", ("x", "\udcff", "\udcc3", r"\xFF"), ids=("plain", "xff", "half-a-character", "as-printed-now"))
def test_a_files_name(tmp_path, tail):
    g = Guest()
    g.openat("/etc/cron.d/" + tail, WRITE)
    results = g.report(tmp_path)
    assert summary(results, "write_files") == ["/etc/cron.d/" + ("\ufffd" if tail[0] in "\udcff\udcc3" else tail)]
    assert CRON in alerts(results)


@pytest.mark.parametrize("comm", ("x", "\udcff"), ids=("plain", "xff"))
def test_a_threads_name(tmp_path, comm):
    g = Guest()
    g.comm[g.pid] = comm
    g.openat("/etc/cron.d/x", WRITE)
    results = g.report(tmp_path)
    assert summary(results, "write_files") == ["/etc/cron.d/x"]
    assert CRON in alerts(results)


@pytest.mark.parametrize("comm, name", (("x", "x.elf"), ("\udcff", "x.elf"), ("x", "\udcff.elf"), (r"\xFF", r"\xFF.elf")),
                         ids=("plain", "threads-name", "files-name", "as-printed-now"))
def test_who_wrote_the_file_a_daemon_runs(tmp_path, comm, name):
    g = Guest()
    g.comm[g.pid] = comm
    g.openat("/opt/" + name, WRITE)
    g.image[50], g.parent[50] = "/usr/sbin/cron", 1
    g.fs[50], g.files[50], g.comm[50] = g.fs[g.pid], {}, "cron"
    g._raw({"Plugin": "procmon", "PID": 50, "PPID": 1, "RunningProcess": "/usr/sbin/cron"})
    g.clone(60, on=50)
    g.execve("/opt/" + name, ["/opt/" + name], [], on=60)
    assert 60 in {p["process_id"] for p in g.report(tmp_path)["behavior"]["processes"]}


def test_the_bytes_of_a_buffer_can_be_told():
    """A string argument that points at a key: the bytes, one character each, where it was U+FFFD for all of them."""
    from sandboxd.postprocessing.drakvuf_records import DRAKVUF_STRING_ARG, read_record, unescape_drakvuf
    rec, mended = read_record(rb'{"Arguments":["Buffer=0x10:\"\\xB5\\xEB\\x06\\\\x\""]}')
    text = DRAKVUF_STRING_ARG.match(rec["Arguments"][0].partition("=")[2]).group(1)
    assert mended == "" and unescape_drakvuf(text).encode("latin-1") == b"\xb5\xeb\x06\\x"


def test_a_line_that_is_no_record():
    from sandboxd.postprocessing.drakvuf_records import read_record
    assert read_record(b'{"a":"\xff"}\n') == ({"a": "\ufffd"}, "utf8")
    assert read_record(b'{"a":"\x01\xff"}\n') == ({"a": "\x01\ufffd"}, "control")
    assert read_record(b'{"a":1}\n') == ({"a": 1}, "")
    assert read_record(b'{"a":"b\n') == read_record(b"[1]\n") == read_record(b"") == (None, "")
