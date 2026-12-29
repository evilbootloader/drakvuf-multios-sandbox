"""A registry key that is renamed, restored, loaded or replaced is written where it ends up.

The engine names the key: regmon prints NtRenameKey, NtRestoreKey and NtReplaceKey with the path behind the handle, and the syscall
plugin the TargetKeyName of the NtLoadKey services.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import sandboxd
from sandboxd.tests.windows_records import (  # noqa: F401  (fresh_loader is a fixture)
    HKCU, TEMP, VOLUME, Trace, argument, events, fresh_loader, matched, summary,
)

PLUGINS = (Path(sandboxd.__file__ or list(sandboxd.__path__)[0] + "/x").resolve().parents[1] / "drakvuf" / "src" / "plugins")
EXPLORER = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"
CLSID = "\\CLSID\\{11111111-2222-3333-4444-555555555555}"
SERVICES = "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services"
HIVE = VOLUME + TEMP + "\\r.hiv"


def renamed(trace, key, new_name):
    return trace.service("NtRenameKey", {"KeyHandle": "0x204", "NewName": new_name},
                         ("regmon", {"Key": key, "NewName": new_name, "FileName": None}))


# staging key, new name -> the value's path once renamed, and what sees it there
@pytest.mark.parametrize("staged, new_name, value, written, signature", [
    (HKCU + EXPLORER + "\\Tmp", "Run", "upd", "HKEY_CURRENT_USER" + EXPLORER + "\\Run\\upd", "persistence_autorun"),
    (HKCU + "_Classes" + CLSID + "\\Tmp", "LocalServer32", "",
     "HKEY_CURRENT_USER\\Software\\Classes" + CLSID + "\\LocalServer32\\(Default)", "persistence_autorun"),
])
def test_a_renamed_keys_values_are_written_under_the_new_name(tmp_path, fresh_loader, staged, new_name, value, written, signature):
    trace = Trace().value_set(staged, value, "C:\\Users\\u\\upd.exe").value_set(staged + "\\Sub", "deep", "1")
    before = matched(trace.run(tmp_path))
    results = renamed(trace, staged, new_name).run(tmp_path)
    keys = summary(results)["write_keys"]
    new_key = written.rsplit("\\", 1)[0]
    assert {new_key, written, new_key + "\\Sub\\deep"} <= set(keys)
    assert summary(results)["delete_keys"] == [new_key.rsplit("\\", 1)[0] + "\\Tmp"]
    assert signature in matched(results) and signature not in before
    assert not results.get("incomplete")
    assert [e for e in events(results, "write") if e[2].get("regkey") == new_key]


def test_a_service_made_by_a_rename_is_a_created_service(tmp_path):
    trace = Trace().value_set(SERVICES + "\\tmp1", "ImagePath", "C:\\x.exe")
    assert summary(renamed(trace, SERVICES + "\\tmp1", "evil").run(tmp_path, signatures=False))["created_services"] == ["tmp1", "evil"]


def test_a_rename_carries_nothing_of_another_key(tmp_path):
    trace = Trace().value_set(HKCU + "\\Software\\Tmp2", "a", "1").value_set(HKCU + "\\Software\\Tmp", "b", "1")
    keys = summary(renamed(trace, HKCU + "\\Software\\Tmp", "New").run(tmp_path, signatures=False))["write_keys"]
    assert keys == ["HKEY_CURRENT_USER\\Software\\" + k for k in ("Tmp2\\a", "Tmp\\b", "New", "New\\b")]


def test_a_key_renamed_twice_takes_its_values_along(tmp_path):
    trace = renamed(Trace().value_set(HKCU + "\\Software\\A", "v", "1"), HKCU + "\\Software\\A", "B")
    keys = summary(renamed(trace, HKCU + "\\Software\\B", "C").run(tmp_path, signatures=False))["write_keys"]
    assert keys[-1] == "HKEY_CURRENT_USER\\Software\\C\\v"


@pytest.mark.parametrize("service", ["NtRestoreKey", "NtReplaceKey", "NtLoadKey", "NtLoadKey2", "NtLoadKey3", "NtLoadKeyEx"])
def test_a_key_filled_from_a_file_is_written_and_the_report_says_its_values_are_unknown(tmp_path, service):
    key = HKCU + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    trace = Trace()
    if service == "NtRestoreKey":
        trace.service(service, {"KeyHandle": "0x204", "FileHandle": "0x208", "FileName": HIVE, "Flags": "0x8"},
                      ("regmon", {"Key": key, "NewName": None, "FileName": HIVE}))
    elif service == "NtReplaceKey":
        trace.service(service, {"NewFile": "0x5ffd20", "NewFileName": "\\??\\C:" + TEMP + "\\r.hiv", "TargetHandle": "0x20c",
                                "OldFile": "0x5ffd50", "OldFileName": "\\??\\C:" + TEMP + "\\o.hiv"},
                      ("regmon", {"Key": key, "NewName": None, "FileName": "\\??\\C:" + TEMP + "\\r.hiv"}))
    else:
        trace.service(service, {"TargetKey": "0x5ffd20", "TargetKeyName": key, "SourceFile": "0x5ffd50",
                                "SourceFileName": "\\??\\C:" + TEMP + "\\r.hiv"})
    results = trace.run(tmp_path, signatures=False)
    full = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert summary(results)["write_keys"] == [full]
    assert [e[2]["regkey"] for e in events(results, "write")] == [full]
    [note] = [e for e in results.get("incomplete", []) if full in e["what"]]
    assert "C:" + TEMP + "\\r.hiv" in note["what"] + note["why"]


def test_the_old_engines_rename_has_no_key_and_is_reported(tmp_path):
    """Before the engine names the key there is the handle alone: nothing can be filed, and the report must not look complete."""
    trace = Trace().value_set(HKCU + EXPLORER + "\\Tmp", "upd", "x")
    trace.service("NtRenameKey", {"KeyHandle": "0x204", "NewName": "Run"})
    results = trace.run(tmp_path, signatures=False)
    assert [e for e in results.get("incomplete", []) if "NtRenameKey" in e["what"] + e["why"]]


@pytest.mark.parametrize("ret, filed", [("0x0", True), ("0xc0000022", False)], ids=["worked", "denied"])
def test_where_returns_are_traced_a_rename_that_failed_changes_nothing(tmp_path, ret, filed):
    trace = Trace(sysret=True).value_set(HKCU + "\\Software\\Tmp", "v", "1")
    trace.service("NtRenameKey", {"KeyHandle": "0x204", "NewName": "New"},
                  ("regmon", {"Key": HKCU + "\\Software\\Tmp", "NewName": "New", "FileName": None}), ret)
    results = trace.run(tmp_path, signatures=False)
    assert ("HKEY_CURRENT_USER\\Software\\New\\v" in summary(results)["write_keys"]) is filed
    assert not results.get("incomplete")


def test_a_key_named_in_capitals_is_the_same_key(tmp_path):
    """A key's path comes from the kernel's own name of it, in capitals for some (w3-paths-control), or from the call."""
    trace = Trace().value_set(HKCU + "\\Software\\Tmp", "v", "1")
    keys = summary(renamed(trace, HKCU + "\\SOFTWARE\\TMP", "New").run(tmp_path, signatures=False))["write_keys"]
    assert keys[-1] == "HKEY_CURRENT_USER\\SOFTWARE\\New\\v"


def test_folders_renamed_from_the_innermost_outwards_leave_one_key_each(tmp_path):
    """The values under each old name were carried again with every folder around it: twice as many each time, 8,191 for
    these twelve, and at about twenty the child's memory was gone (2026-12-29)."""
    depth = 12
    trace = Trace().value_set(HKCU + "".join(f"\\a{i}" for i in range(depth)), "v", "1")
    for i in reversed(range(depth)):
        renamed(trace, HKCU + "".join(f"\\a{n}" for n in range(i + 1)), f"b{i}")
    results = trace.run(tmp_path, signatures=False)
    keys = summary(results)["write_keys"]
    assert "HKEY_CURRENT_USER" + "".join(f"\\b{i}" for i in range(depth)) + "\\v" in keys and not results.get("incomplete")
    # Each value once under each name it had, and each folder under each of its own
    assert len(keys) == 1 + sum(1 + depth - i for i in range(depth))


def test_a_key_written_again_under_its_old_name_is_carried_again(tmp_path):
    a, b = HKCU + "\\Software\\A", HKCU + "\\Software\\B"
    trace = renamed(Trace().value_set(a, "v", "1").value_set(a, "w", "1"), a, "B")
    keys = summary(renamed(trace.value_set(a, "v", "2"), a, "C").run(tmp_path, signatures=False))["write_keys"]
    assert "HKEY_CURRENT_USER\\Software\\C\\v" in keys and "HKEY_CURRENT_USER\\Software\\C\\w" not in keys
    # and back to where it was
    (tmp_path / "back").mkdir()
    trace = renamed(renamed(Trace().value_set(a, "v", "1"), a, "B"), b, "A")
    keys = summary(renamed(trace, a, "D").run(tmp_path / "back", signatures=False))["write_keys"]
    assert keys[-1] == "HKEY_CURRENT_USER\\Software\\D\\v"


def test_renames_without_end_stop_carrying_values_and_the_report_says_so(tmp_path, monkeypatch):
    from sandboxd.postprocessing.plugins.cape_plugin.behaviour import Summary
    monkeypatch.setattr(Summary, "MAX_RENAME_LOOKUPS", 3, raising=False)
    trace = Trace().value_set(HKCU + "\\Software\\k0", "v", "1")
    for i in range(6):
        renamed(trace, HKCU + f"\\Software\\k{i}", f"k{i + 1}")
    results = trace.run(tmp_path, signatures=False)
    assert "HKEY_CURRENT_USER\\Software\\k6" in summary(results)["write_keys"]
    [note] = results["incomplete"]
    assert note["limit"] == 3 and note["count"] == 4


def test_a_programs_private_hive_is_no_gap(tmp_path):
    """RegLoadAppKey, which ordinary programs call: nobody else reads the key."""
    trace = Trace().service("NtLoadKeyEx", {"TargetKey": "0x5ffd20", "TargetKeyName": "\\REGISTRY\\A\\{1c6a-22}",
                                            "SourceFile": "0x5ffd50", "SourceFileName": "\\??\\C:" + TEMP + "\\settings.dat"})
    results = trace.run(tmp_path, signatures=False)
    assert summary(results)["write_keys"] == ["\\REGISTRY\\A\\{1c6a-22}"] and not results.get("incomplete")


def test_an_ordinary_write_is_filed_as_before(tmp_path):
    results = Trace().value_set(HKCU + "\\Software\\x", "v", "1").run(tmp_path, signatures=False)
    assert summary(results)["write_keys"] == ["HKEY_CURRENT_USER\\Software\\x\\v"]
    assert summary(results)["delete_keys"] == [] and not results.get("incomplete")


@pytest.mark.skipif(not (PLUGINS / "regmon").is_dir(), reason="the drakvuf submodule is not checked out")
def test_the_engine_names_the_key_of_every_service_that_moves_one():
    regmon = (PLUGINS / "regmon" / "regmon.cpp").read_text()
    hooked = set(re.findall(r'createSyscallHook\("(\w+)"', regmon))
    assert {"NtRenameKey", "NtRestoreKey", "NtReplaceKey"} <= hooked
    services = (PLUGINS / "syscalls" / "win.h").read_text()
    for name in ("NtLoadKey", "NtLoadKey2", "NtLoadKey3", "NtLoadKeyEx"):
        assert re.search(r"SYSCALL\(%s, NTSTATUS,\s*\"TargetKey\"" % name, services), name
