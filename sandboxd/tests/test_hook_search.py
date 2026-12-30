"""What the search for hook places writes and what it leaves out: a line of the
hook list is one program's and no other file's, and what was not searched or
not hooked is said (`cut` in located.json, hints.json and StageWatcher.incomplete).

The sample chooses its path, its symbols, its strings and its headers. None of
them may name another file to the tracer, or end the search without a word.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import samplehooks as sh  # noqa: E402

CONNECT = {"connect": "log,Fd:int"}
AT = [sh.Located("connect", 0x401000, "symtab")]


def elf(**fields) -> sh.Image:
    return sh.Image("elf", 64, base=0x400000, code=[(0x401000, 0, b"\x90" * 0x1000)], **fields)


def pe() -> sh.Image:
    return sh.Image("pe", 64, base=0x400000, code=[(0x401000, 0, b"\x90" * 0x1000)])


# --- a line is one program's ----------------------------------------------------

@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    """DRAKVUF's own comparison of a module's path with a line's first field:
    (os, path of the module, field) -> whether the line is taken for it."""
    compiler = shutil.which("g++") or shutil.which("clang++")
    sources = [ROOT / "drakvuf/src/libusermode/utils.cpp", ROOT / "drakvuf/src/libusermode-linux/utils.cpp"]
    if not compiler or not all(s.is_file() for s in sources):
        pytest.skip("no C++ compiler, or the drakvuf submodule is not checked out")
    functions = [re.search(r"^bool is_\w+_name_matched\(.*?^}\n", s.read_text(), re.M | re.S).group(0) for s in sources]
    directory = tmp_path_factory.mktemp("engine")
    (directory / "m.cpp").write_text(
        "#include <algorithm>\n#include <cctype>\n#include <iterator>\n#include <string>\n" + "\n".join(functions)
        + "int main(int, char** v) { return (v[1][0] == 'w' ? is_dll_name_matched(v[2], v[3])"
          " : is_so_name_matched(v[2], v[3])) ? 0 : 1; }\n")
    built = directory / "m"
    subprocess.run([compiler, "-std=c++17", "-o", str(built), str(directory / "m.cpp")], check=True, capture_output=True)
    if not os.access(built, os.X_OK):
        pytest.skip("the temporary directory runs no programs")
    return lambda os_, path, field: subprocess.run([str(built), os_, path, field]).returncode == 0


@pytest.mark.parametrize("dropped,own,other", [
    ("\\Device\\HarddiskVolume2\\System32\\kernel32.dll", "\\System32\\kernel32.dll", "\\Windows\\System32\\kernel32.dll"),
    ("C:\\kernel32.dll", "\\kernel32.dll", "\\Windows\\System32\\kernel32.dll"),
    ("\\??\\C:\\Users\\u\\a.exe", "\\Users\\u\\a.exe", "\\old\\Users\\u\\a.exe")])
def test_a_dropped_programs_line_is_for_no_other_file(engine, dropped, own, other):
    line, = sh.lines_for(pe(), AT, CONNECT, dropped)
    field = line.split(",")[0]
    assert engine("windows", own, field) and engine("windows", own.upper(), field)
    assert not engine("windows", other, field)


def test_a_linux_programs_line_is_for_no_other_file(engine):
    line, = sh.lines_for(elf(), AT, CONNECT, "/lib/libc.so.6")
    assert engine("linux", "/lib/libc.so.6", line.split(",")[0])
    assert not engine("linux", "/usr/lib/libc.so.6", line.split(",")[0])


@pytest.mark.parametrize("image,path", [(pe(), "kernel32.dll"), (pe(), "System32\\kernel32.dll"), (elf(), "libc.so"),
                                        (elf(), "[cut by DRAKVUF]/usr/lib/libc.so.6"), (elf(), "unknown_fd_4")])
def test_a_part_of_a_path_names_no_program(image, path):
    """What the extractor could not read whole is the end of other files' paths too."""
    assert sh.lines_for(image, AT, CONNECT, path) == []


@pytest.mark.parametrize("between", ["\x0b", "\x0c", "\x1c", "\x1e", "\r", "\n"])
def test_a_control_character_in_a_path_begins_no_line(between):
    """Python ends a line at more characters than the engine does."""
    path = f"/tmp/x{between}libc.so.6"
    assert sh.lines_for(elf(), AT, CONNECT, path) == []
    if between != "\n":
        assert sh.hint_lines(f"{path},connect,1000,when:5548,log,Fd:int") == []


@pytest.mark.parametrize("between", ["\x85", "\u2028", "\u2029"])
def test_a_character_only_python_ends_a_line_at_is_part_of_the_path(between, tmp_path):
    line, = sh.lines_for(elf(), AT, CONNECT, f"/tmp/x{between}libc.so.6")
    hint = line.replace(",log,", ",when:5548,log,")
    assert sh.hint_lines(hint) == [hint]
    out = tmp_path / "hooks.txt"
    out.write_text("# list\n")
    assert sh.append_list([line], out, "one") == [line] and sh.append_list([line], out, "again") == []
