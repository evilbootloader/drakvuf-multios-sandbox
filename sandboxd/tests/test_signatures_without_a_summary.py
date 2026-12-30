"""A run in which the sample made no call has a summary without lists; no signature fails on that."""
from __future__ import annotations

from sandboxd.tests.apimon_records import called
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401 - a fixture
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.windows_records import Trace


def failed(results):
    return [f for f in (results.get("statistics") or {}).get("signature_failures") or []]


def test_no_signature_fails_where_nothing_was_called(tmp_path, fresh_loader):  # noqa: F811
    trace = Trace(direct=True)
    results = trace.run(tmp_path)
    assert failed(results) == []


def test_a_write_to_a_handle_nobody_could_name(tmp_path):
    write = called(0x20, 130, "NtWriteFile", FileHandle=0x90, Length=4)
    assert failed(signed(tmp_path, write)[1]) == []
