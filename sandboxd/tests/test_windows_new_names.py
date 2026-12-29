"""A file given a new name by a hard link or by FileRenameInformationEx is in the report under that name.

Two halves. The engine prints the class (win_filetracer::set_information_file_cb); the report reads what it prints. The record of a
class is the one of class 10 with that class's own Operation: print_rename_file_info, given the class.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import sandboxd
from sandboxd.tests.windows_records import (  # noqa: F401  (fresh_loader is a fixture)
    STARTUP, TEMP, VOLUME, Trace, events, fresh_loader, matched, named, summary,
)

FILETRACER = (Path(sandboxd.__file__ or list(sandboxd.__path__)[0] + "/x").resolve().parents[1]
              / "drakvuf" / "src" / "plugins" / "filetracer" / "win.cpp")
RENAME, LINK, RENAME_EX, LINK_EX = 10, 11, 65, 72
OPERATION = {RENAME: "FileRenameInformation", LINK: "FileLinkInformation", RENAME_EX: "FileRenameInformationEx",
             LINK_EX: "FileLinkInformationEx"}
PLACES = {"persistence_autorun": STARTUP + "\\upd.exe", "persistence_autorun_tasks": "\\Windows\\Tasks\\upd.job",
          "modify_hostfile": "\\Windows\\System32\\drivers\\etc\\hosts"}


def dropped_then_named(info_class, to):
    """Temp\\upd.tmp written, then given the name `to` (a full \\??\\ path, as CreateHardLinkW and MoveFileExW pass it)."""
    source = VOLUME + TEMP + "\\upd.tmp"
    return Trace().create("\\??\\C:" + TEMP + "\\upd.tmp").write(source).set_information(
        info_class, {"Operation": OPERATION[info_class], "FileSrc": source, "FileDst": "\\??\\C:" + to}, source)


@pytest.mark.parametrize("info_class", [RENAME, LINK, RENAME_EX, LINK_EX], ids=OPERATION.get)
@pytest.mark.parametrize("signature", PLACES)
def test_the_new_name_is_a_written_file_and_the_signature_sees_it(tmp_path, fresh_loader, info_class, signature):
    to = PLACES[signature]
    results = dropped_then_named(info_class, to).run(tmp_path)
    assert "C:" + to in summary(results)["write_files"]
    assert signature in matched(results)


def test_without_the_new_name_none_of_the_signatures_matches(tmp_path, fresh_loader):
    trace = Trace().create("\\??\\C:" + TEMP + "\\upd.tmp").write(VOLUME + TEMP + "\\upd.tmp")
    assert not set(PLACES) & set(matched(trace.run(tmp_path)))


@pytest.mark.parametrize("info_class", [RENAME, RENAME_EX], ids=OPERATION.get)
def test_a_renames_old_name_is_deleted_and_the_timeline_has_a_move(tmp_path, info_class):
    results = dropped_then_named(info_class, STARTUP + "\\upd.exe").run(tmp_path, signatures=False)
    assert summary(results)["delete_files"] == ["C:" + TEMP + "\\upd.tmp"]
    assert events(results, "move") == [("move", "file", {"from": "C:" + TEMP + "\\upd.tmp", "to": "C:" + STARTUP + "\\upd.exe"})]


@pytest.mark.parametrize("info_class", [LINK, LINK_EX], ids=OPERATION.get)
def test_a_links_old_name_stays_and_the_timeline_names_the_new_one(tmp_path, info_class):
    results = dropped_then_named(info_class, STARTUP + "\\upd.exe").run(tmp_path, signatures=False)
    assert summary(results)["delete_files"] == []
    assert named(results, "C:" + STARTUP + "\\upd.exe")


def printed_classes():
    """{class number: the Operation of its record} of the classes that win_filetracer prints as a new name of a file."""
    source = FILETRACER.read_text()
    numbers = {name: int(value) for name, value in re.findall(r"^#define (FILE_\w+) (\d+)$", source, re.M)}

    def body(head):
        return source.split(head, 1)[1].split("\n}\n", 1)[0]

    operations = {numbers[name]: operation for name, operation in
                  re.findall(r"case (\w+):\s*return \"(\w+)\";", body("char const* operation_name("))}
    names = [numbers[name] for name in re.findall(r"== (FILE_\w+)", body("bool is_new_name("))]
    # What is none of the other classes is printed as a new name
    others, _, last = body("bool win_filetracer::print_set_information(").rpartition("\n")
    assert "return print_rename_file_info(" in last
    handled = {numbers[name] for name in re.findall(r"== (FILE_\w+)", others)}
    return {number: operations.get(number) for number in names if number not in handled}


@pytest.mark.skipif(not FILETRACER.is_file(), reason="the drakvuf submodule is not checked out")
@pytest.mark.parametrize("info_class", [RENAME, LINK, RENAME_EX, LINK_EX], ids=OPERATION.get)
def test_filetracer_prints_every_class_that_names_a_file(info_class):
    assert printed_classes().get(info_class) == OPERATION[info_class]
