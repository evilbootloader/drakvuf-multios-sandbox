"""A device asked for by its DOS name is listed under one name, however the program wrote it."""
from __future__ import annotations

import time

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.behaviour import Summary
from sandboxd.tests.windows_records import Trace, fresh_loader, matched, summary  # noqa: F401 - a fixture

NOT_THERE = "0xc0000034"


def probe(name):
    return Trace(direct=True).create(name, ret=NOT_THERE)


@pytest.mark.parametrize("name", [
    "\\??\\vmci", "\\??\\Global\\vmci", "\\??\\GLOBAL\\Global\\vmci", "\\GLOBAL??\\vmci", "\\DosDevices\\vmci",
    "\\??\\GLOBALROOT\\??\\vmci", "\\??\\GLOBALROOT\\GLOBAL??\\Global\\vmci", "\\??\\vmci\\"])
def test_every_way_to_write_a_device(tmp_path, name):
    lists = summary(probe(name).run(tmp_path, signatures=False))
    assert (lists["files"], lists["write_files"], lists["read_files"]) == (["\\??\\vmci"], [], [])


@pytest.mark.parametrize("name", ["\\??\\pipe\\vmci", "\\??\\GLOBALROOT\\Device\\vmci", "\\Device\\Afd", "\\??\\Global\\pipe\\x"])
def test_control_what_is_no_such_name(tmp_path, name):
    assert summary(probe(name).run(tmp_path, signatures=False))["files"] == []


@pytest.mark.parametrize("name, signature", [("vmci", "antivm_vmware_devices"), ("VBoxGuest", "antivm_vbox_devices")])
def test_the_signatures_see_the_probe(tmp_path, fresh_loader, name, signature):  # noqa: F811
    assert signature in matched(probe("\\??\\Global\\" + name).run(tmp_path))
    assert signature not in matched(probe("\\??\\Global\\" + "nul").run(tmp_path))


@pytest.mark.parametrize("part", ["\\??\\", "\\??\\Global\\", "\\??\\GLOBALROOT", "Global\\", "x"])
def test_a_long_name_is_read_once(part):
    text = "\\??\\" + part * 200_000 + "\\:"
    began = time.process_time()
    assert not Summary._DOS_DEVICE.match(text)
    assert time.process_time() - began < 1
