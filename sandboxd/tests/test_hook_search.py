"""What the search for hook places writes and what it leaves out: a line of the
hook list is one program's and no other file's, and what was not searched or
not hooked is said (`cut` in located.json, hints.json and StageWatcher.incomplete).

The sample chooses its path, its symbols, its strings and its headers. None of
them may name another file to the tracer, or end the search without a word.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import proc, samplehooks as sh, stagehints, stagehooks as st  # noqa: E402
from sandboxd.runner import Runner  # noqa: E402
from sandboxd.tests import test_elf_limits as E, test_samplehooks as S, test_stagehints as H  # noqa: E402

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


# --- a path is bytes ------------------------------------------------------------

#: No UTF-8, a surrogate encoded as if it were a character, and ordinary text
NAMES = [b"/tmp/a\xff", b"/tmp/a\xed\xa0\x80", "/tmp/\u00e4".encode()]
STATIC = "libc.so.6,connect,log,Fd:int\n"


def announced(path: bytes, dump: str) -> bytes:
    """fileextractor's record as json-c prints it: bytes from 0x80 on as they are."""
    return b'{"Plugin":"fileextractor","FileName":"%s","DumpFile":"/r/extracted/%s"}\n' % (path, dump.encode())


def connects(path: Path) -> Path:
    """An ELF whose symbol table has `connect`, one byte into its code."""
    table = E.symbols([0, E.CONNECT])
    return E.elf(path, [E.symtab(0, len(table))], tail=table)


def located(sample: Path, guest_path: str, tmp_path: Path, *more: str) -> tuple:
    """(the job's list, what the report gets) of the locator's child for one program."""
    (tmp_path / "static.txt").write_text(STATIC)
    assert sh.main([str(sample), "--guest-path", guest_path, "--static", str(tmp_path / "static.txt"), "--out", str(tmp_path / "out.txt"),
                    "--json", str(tmp_path / "located.json"), "--max-mib", "0", *more]) == 0
    return (tmp_path / "out.txt").read_bytes().decode(), json.loads((tmp_path / "located.json").read_text())


def job(tmp_path: Path, trace: bytes, run) -> st.StageWatcher:
    (tmp_path / "extracted").mkdir(exist_ok=True)
    (tmp_path / "trace.log").write_bytes(trace)
    for name in ("hooks.txt", "static.txt"):
        (tmp_path / name).write_text(STATIC)
    return st.StageWatcher(run, st.candidates("log", tmp_path / "trace.log", tmp_path / "extracted"),
                           tmp_path / "hooks.txt", tmp_path / "static.txt", tmp_path)


@pytest.mark.parametrize("path", NAMES)
def test_a_dropped_program_is_followed_whatever_bytes_its_path_has(tmp_path, path):
    w = job(tmp_path, announced(path, "00000001_a"), Runner().run)
    connects(tmp_path / "extracted" / "00000001_a")
    w.poll()
    assert w.stages == 1 and w.incomplete() == []
    assert path + b",connect,1,log,Fd:int\n" in (tmp_path / "hooks.txt").read_bytes()


def test_a_record_that_cannot_be_read_and_a_search_that_cannot_start_are_said(tmp_path):
    asked = []

    def run(argv, **kw):
        asked.append(argv[3])
        raise OSError("no child")
    w = job(tmp_path, b'{"Plugin":"fileextractor","FileName":\n' + announced(b"/tmp/a", "a") + announced(b"/tmp/b", "b"), run)
    for name in "ab":
        connects(tmp_path / "extracted" / name)
    w.poll()
    assert [Path(a).name for a in asked] == ["a", "b"]
    assert {e["why"]: e["count"] for e in w.incomplete()} == {
        "the search failed or ran out of time": 2, "their records were too long, too many or could not be read": 1}


@pytest.mark.parametrize("name", [b"/memfd:a\xff (deleted)", b"/memfd:a\xed\xa0\x80 (deleted)"])
def test_a_program_in_memory_is_searched_whatever_bytes_its_name_has(tmp_path, name):
    dumps, trace, sample = H.linux_job(tmp_path, 0x7F1200000000, kind=3)
    record = b'{"Plugin":"libmon","Event":"executable","PID":77,"Path":"%s","Base":"0x7f1200000000"}\n'
    trace.write_bytes(record % name + b'{"Plugin":"libmon","Event":"executable","PID":78,"Pa\n')
    (tmp_path / "list").write_text(H.LIST)
    assert stagehints.main(["--procdumps", str(dumps), "--trace-log", str(trace), "--sample", str(sample), "--guest-path", "/root/sample",
                            "--list", str(tmp_path / "list"), "--how", "core", "--out", str(tmp_path / "hints.txt"),
                            "--json", str(tmp_path / "hints.json"), "--flirt", str(H.signatures(tmp_path)),
                            "--flirt-sets", str(H.listed(tmp_path)), "--max-mib", "0"]) == 0
    line = (tmp_path / "hints.txt").read_bytes()
    assert line.startswith(name + b",connect,1040,when:")
    told = json.loads((tmp_path / "hints.json").read_text())
    assert told["cut"] == "1 records of the program a process runs could not be read"
    json.dumps(told, ensure_ascii=False).encode()       # the report is text

    # and the second run's list has it as it was
    assert sh.main([str(sample), "--guest-path", "/root/sample", "--static", str(tmp_path / "list"), "--out", str(tmp_path / "second"),
                    "--hints", str(tmp_path / "hints.txt"), "--max-mib", "0"]) == 0
    assert (tmp_path / "second").read_bytes().endswith(line)


# --- what gets no line is said ----------------------------------------------------

def test_a_program_whose_path_no_line_can_hold_is_said_and_a_hash_is_no_such(tmp_path):
    sample = connects(tmp_path / "s")
    for path, why in (("/tmp/a,b", "comma"), ("/tmp/a\x1bb", "control character"), ("unknown_fd_4", "whole path is not known")):
        text, told = located(sample, path, tmp_path)
        assert text == STATIC and why in told["cut"] and told["cut"].endswith(": 1") and told["hooked"] == 0
        assert path not in told["cut"]
    for path in ("/tmp/C#/a", "/tmp/a "):
        text, told = located(sample, path, tmp_path)
        assert f"\n{path},connect,1,log,Fd:int\n" in text and told["cut"] is None
    # a program with nothing to hook has lost nothing by its name
    text, told = located(E.elf(tmp_path / "none", []), "/tmp/a,b", tmp_path)
    assert text == STATIC and told["cut"] is None


def test_a_program_that_hides_where_it_is_loaded_is_said(tmp_path):
    """No segment has the program headers: the kernel says no address of them,
    and an offset counts from nothing."""
    sample = connects(tmp_path / "s")
    data = bytearray(sample.read_bytes())
    # p_offset and p_vaddr of the one segment, past the headers, and its size
    data[64 + 8:64 + 16] = data[64 + 40:64 + 48] = (0x80).to_bytes(8, "little")
    data[64 + 32:64 + 40] = (len(data) - 0x80).to_bytes(8, "little")
    sample.write_bytes(data)
    text, told = located(sample, "/tmp/a", tmp_path)
    assert text == STATIC and "do not say where it is loaded" in told["cut"]


# --- what the sample says of itself does not end the search --------------------------

def patterns(tmp_path: Path, **sets: str) -> list:
    """Options for a FLIRT directory with sets of the project's own list, each
    naming the function of H.CODE: ubuntu_libc6_dev_amd64="connect"."""
    directory = tmp_path / "sets"
    for name, function in sets.items():
        path = directory / "ida/flirt/linux/ubuntu" / (name.replace("_", "-") + ".pat")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{H.BODY.hex().upper()} 00 0000 {len(H.BODY):04X} :0000 {function}\n---\n")
    return ["--flirt", str(directory)]


@pytest.mark.parametrize("marker,library,function", [
    (b"", "ubuntu_libc6_dev_amd64", "connect"), (b"runtime.gopanic\0", "ubuntu_libc6_dev_amd64", "connect"),
    (b"runtime.gopanic\0", "ubuntu_libssl_dev_amd64", "SSL_write"), (b"rust_panic\0", "ubuntu_libssl_dev_amd64", "SSL_write"),
    (b"\0NimMain\0", "ubuntu_libc6_dev_amd64", "connect"), (b"zig_panic", "ubuntu_libcurl_bundle_amd64", "connect")])
def test_a_toolchains_string_in_a_c_program_takes_no_signatures_away(tmp_path, marker, library, function):
    static = tmp_path / "static.txt"
    sample = E.elf(tmp_path / "s", [], tail=H.CODE + marker)
    options = patterns(tmp_path, **{library: function})
    static.write_text(STATIC.replace("connect", function))
    assert sh.main([str(sample), "--guest-path", "/tmp/s", "--static", str(static), "--out", str(tmp_path / "out.txt"),
                    "--json", str(tmp_path / "located.json"), "--max-mib", "0", *options]) == 0
    assert f"\n/tmp/s,{function}," in (tmp_path / "out.txt").read_text()
    cut = json.loads((tmp_path / "located.json").read_text())["cut"]
    assert ("none of Go's functions was found" in cut) if b"gopanic" in marker else cut is None


def with_symbols(path: Path, tail: bytes, names: dict) -> Path:
    """An ELF of `tail`, its symbol table giving the function at each offset of
    `tail` a name; `tail` begins at the offset E.elf puts it at."""
    strings = b"\0" + b"\0".join(names.values()) + b"\0"
    empty = E.elf(path, [E.symtab(0, 0, link=3), lambda at: E.section(9, 3, 0, at, 0)])
    at, table = empty.stat().st_size, b""
    for offset, name in names.items():
        table += struct.pack("<IBBHQQ", strings.index(b"\0" + name + b"\0") + 1, 0x12, 0, 1, E.TEXT + at + offset, 0)
    return E.elf(path, [E.symtab(len(tail), len(table), link=3),
                        lambda at: E.section(9, 3, 0, at + len(tail) + len(table), len(strings))], tail=tail + table + strings)


@pytest.mark.parametrize("name,said", [(b"zzz", False), (b"connect", False), (b"__libc_connect", False), (b"memcpy", True)])
def test_a_name_in_the_symbol_table_does_not_hide_what_the_code_is(tmp_path, name, said):
    sample = with_symbols(tmp_path / "s", H.CODE, {0x40: name})
    (tmp_path / "static.txt").write_text(STATIC + "libc.so.6,memcpy,log,Dst:lpvoid\n")
    assert sh.main([str(sample), "--guest-path", "/tmp/s", "--static", str(tmp_path / "static.txt"), "--out", str(tmp_path / "out.txt"),
                    "--json", str(tmp_path / "located.json"), "--max-mib", "0", *patterns(tmp_path, ubuntu_libc6_dev_amd64="connect")]) == 0
    added = (tmp_path / "out.txt").read_text().splitlines()[-1]
    assert added.startswith("/tmp/s,connect,") and added.endswith(",log,Fd:int")
    cut = json.loads((tmp_path / "located.json").read_text())["cut"]
    assert ("another function of the hook list" in cut) if said else cut is None


def test_a_go_program_with_a_symbol_table_has_its_go_functions_hooked(tmp_path):
    """`go build` leaves the symbol table in unless told otherwise."""
    table = S.go_table("1.20", text=E.TEXT)
    path = tmp_path / "s"
    for names in ({}, {0x40: b"net.Dial"}, {0x40: b"zzz"}):
        # the table's functions are at TEXT + 0x40 ...: the file's own headers here
        tail = b"runtime.gopanic\0" + table
        E.elf(path, [], tail=tail)
        symbols = b"".join(struct.pack("<IBBHQQ", 1, 0x12, 0, 1, E.TEXT + at, 0) for at in names)
        strings = b"\0" + b"".join(names.values()) + b"\0"
        E.elf(path, [E.symtab(len(tail), len(symbols), link=3), lambda at: E.section(9, 3, 0, at + len(tail) + len(symbols), len(strings))],
              tail=(tail + symbols + strings).ljust(0x2000, b"\0"))
        image, found = sh.locate(path, tmp_path / "none", tmp_path / "none")
        lines = sh.lines_for(image, found, {}, "/tmp/s", {"net.Dial": "goabi,log,Network:lpvoid"})
        assert lines == ["/tmp/s,net.Dial,40,goabi,log,Network:lpvoid"], names


# --- limits are said, and shared --------------------------------------------------------

def test_a_thousand_symbols_of_one_name_leave_the_others_their_hooks(tmp_path):
    names = {8 * i: b"memcpy@%d" % i for i in range(sh.MAX_HOOKS + 100)}
    names.update({0x3000: b"connect", 0x3010: b"send"})
    sample = with_symbols(tmp_path / "s", b"\x90" * 0x4000, names)
    known = tmp_path / "static.txt"
    known.write_text("libc.so.6,connect,log,Fd:int\nlibc.so.6,send,log,Fd:int\nlibc.so.6,memcpy,log,Dst:lpvoid\n")
    image, found = sh.locate(sample, tmp_path / "none", tmp_path / "none")
    lines = sh.lines_for(image, found, sh.static_hooks(known.read_text()), "/tmp/s")
    hooked = [line.split(",")[1] for line in lines]
    assert len(lines) == sh.MAX_HOOKS and hooked.count("connect") == hooked.count("send") == 1
    assert "than are hooked (512): 102 more" in image.cut
    # an ordinary one is under the limit, and in the order of its addresses
    image, found = sh.locate(with_symbols(tmp_path / "s", b"\x90" * 64, {0: b"send", 8: b"connect"}), tmp_path / "none", tmp_path / "none")
    lines = sh.lines_for(image, found, sh.static_hooks(known.read_text()), "/tmp/s")
    assert [line.split(",")[1] for line in lines] == ["send", "connect"] and image.cut == ""


def test_a_symbol_outside_the_code_is_no_function_and_that_is_said(tmp_path):
    sample = with_symbols(tmp_path / "s", b"\x90" * 64, {0: b"connect", 0x100000: b"send"})
    image, found = sh.locate(sample, tmp_path / "none", tmp_path / "none")
    lines = sh.lines_for(image, found, {"connect": "log", "send": "log"}, "/tmp/s")
    assert [line.split(",")[1] for line in lines] == ["connect"] and image.cut.endswith("where it has no code: 1")
    # what a compiler leaves has functions and is no program
    data = bytearray(sample.read_bytes())
    data[16:18], data[0x38:0x3A] = b"\x01\0", b"\0\0"
    sample.write_bytes(data)
    image, found = sh.locate(sample, tmp_path / "none", tmp_path / "none")
    assert found and sh.lines_for(image, found, {"connect": "log", "send": "log"}, "/tmp/s") == [] and image.cut == ""


def test_more_places_than_are_tried_is_said(monkeypatch):
    monkeypatch.setattr(sh, "MAX_CANDIDATES", 8)
    calls = b"".join(b"\xe8" + (0x100 + i).to_bytes(4, "little") for i in range(9)).ljust(0x400, b"\x90")
    for wanted, count in ((True, 9), (False, 8)):
        image = sh.Image("elf", 64, code=[(0x1000, 0, calls[:5 * count].ljust(0x400, b"\x90"))])
        assert len(sh.call_targets(image)) == 8 and bool(image.cut) is wanted
        image = sh.Image("elf", 64, code=[(0x1000, 0, (b"\x90" * 31 + b"\xcc") * count + b"\x90")])
        assert len(sh.go_starts(image)) == 8 and bool(image.cut) is wanted


def test_a_function_no_hint_can_wait_for_is_said():
    image = sh.Image("pe", 64, base=0x1000, code=[(0x2000, 0, H.BODY)], relocated=set(range(0x1000, 0x1010)))
    assert sh.lines_for(image, [sh.Located("connect", 0x2000, "flirt:x")], CONNECT, "\\a.exe", when=stagehints.when(image, H.BODY)) == []
    assert image.cut.endswith("for a hook to wait for: 1")


# --- a function that is there twice -----------------------------------------------------

def test_a_second_copy_of_a_library_function_is_said(tmp_path):
    """Two places with connect's code, both called: which is connect is not
    known, and the reader is told that neither is hooked."""
    twice = bytearray(H.CODE)
    twice[0x100:0x105] = b"\xe8" + (0x200 - 0x105).to_bytes(4, "little")
    twice[0x200:0x200 + len(H.BODY)] = H.BODY
    for tail, hooks, said in ((H.CODE, 1, None), (bytes(twice), 0, "at several places and hooked at none: connect")):
        text, told = located(E.elf(tmp_path / "s", [], tail=tail), "/tmp/s", tmp_path, *patterns(tmp_path, ubuntu_libc6_dev_amd64="connect"))
        assert told["hooked"] == hooks and (told["cut"] is None if said is None else said in told["cut"])
    # a function no hook is for is nothing lost, and one its symbols name is hooked
    text, told = located(tmp_path / "s", "/tmp/s", tmp_path, *patterns(tmp_path, ubuntu_libc6_dev_amd64="qsort"))
    assert told["cut"] is None
    text, told = located(with_symbols(tmp_path / "s", bytes(twice), {0x200: b"connect"}), "/tmp/s", tmp_path,
                         *patterns(tmp_path, ubuntu_libc6_dev_amd64="connect"))
    assert told["hooked"] == 1 and told["cut"] is None


def test_a_second_symbol_of_a_name_is_hooked_too(tmp_path):
    """Local symbols come first in a symbol table: a local `connect` that is
    never called hid the library's."""
    sample = with_symbols(tmp_path / "s", b"\x90" * 64, {0: b"connect", 8: b"connect", 16: b"send"})
    text, told = located(sample, "/tmp/s", tmp_path)
    assert text.count("/tmp/s,connect,") == told["hooked"] == 2 and told["cut"] is None


# --- Rust -------------------------------------------------------------------------------

RUST = {"std::fs::read": "no-retval,log"}
#: `std::fs::read` as rustc writes it, both ways
MANGLED = ["_ZN3std2fs4read17h0123456789abcdefE", "_RNvNtCsgEmMMaR7Bfr_3std2fs4read"]


def rust_lines(names: list, image=None, path: str = "/tmp/s") -> tuple:
    image = image or elf(toolchain="rust")
    found = [sh.Located(name, 0x401000 + 16 * i, "symtab") for i, name in enumerate(names)]
    return sh.lines_for(image, found, {}, path, rust=RUST), image.cut


@pytest.mark.skipif(not shutil.which("c++filt"), reason="no c++filt")
@pytest.mark.parametrize("odd", ["_R\x0b", "_ZN\x0c", "_R\x1c", "_R\x85", "_R\u2028", "_R\udcff"])
def test_one_odd_symbol_does_not_take_the_rust_names_away(odd):
    lines, cut = rust_lines(MANGLED + [odd])
    assert [line.split(",")[1] for line in lines] == ["std::fs::read"] * 2 and cut == ""


def test_rust_names_that_cannot_be_read_are_said(monkeypatch, tmp_path):
    monkeypatch.setattr(sh.shutil, "which", lambda name: None)
    assert rust_lines(MANGLED) == ([], "its Rust names could not be read, and none of Rust's functions is hooked (c++filt is not installed)")
    assert rust_lines(["std::fs::read"])[1] == ""
    monkeypatch.setattr(sh.shutil, "which", lambda name: sys.executable)     # exits 2 on c++filt's option
    assert "(c++filt: CalledProcessError)" in rust_lines(MANGLED)[1]
    monkeypatch.setattr(sh.shutil, "which", lambda name: str(tmp_path / "gone"))
    assert "(c++filt: FileNotFoundError)" in rust_lines(MANGLED)[1]


@pytest.mark.skipif(not shutil.which("c++filt"), reason="no c++filt")
@pytest.mark.parametrize("image,path", [(elf, "/tmp/s"), (pe, "C:\\Users\\u\\s.exe")], ids=["ubuntu", "windows"])
def test_the_rust_names_of_a_large_program_are_all_read(image, path):
    """Together they are more than proc keeps of a command's output for the daemon."""
    names = MANGLED + [f"_ZN4core3ptr100{'f' * 90}{i:010d}17h{i:016x}E" for i in range(15_000)]
    assert sum(map(len, names)) > proc.KEEP_FIRST + proc.KEEP_LAST
    image = image()
    image.toolchain, image.code = "rust", [(0x401000, 0, b"\x90" * 16 * len(names))]
    lines, cut = rust_lines(names, image, path)
    assert [line.split(",")[1] for line in lines] == ["std::fs::read"] * 2 and cut == ""


def doubled(times: int) -> str:
    """A Rust name with a pair of a type and of a reference back to it, in such a pair, and so on."""
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    return "_RIC1a" + "T" * times + "h" + "".join(f"B{digits[3 + times - i]}_E" for i in range(times)) + "E"


@pytest.mark.skipif(not shutil.which("c++filt"), reason="no c++filt")
def test_a_rust_name_that_grows_without_end_is_not_all_kept(monkeypatch):
    monkeypatch.setattr(sh, "MAX_DEMANGLED", 1 << 20)
    assert len(rust_lines(MANGLED + [doubled(10)])[0]) == 2         # 6 KB
    name = doubled(20)                                              # 6 MB
    assert len(name) < 120
    assert rust_lines(MANGLED + [name]) == (
        [], "its Rust names could not be read, and none of Rust's functions is hooked (c++filt gave another number of names)")


@pytest.mark.parametrize("ends", ["at its time limit", "with this process"])
def test_a_demangler_that_does_not_end_is_ended(monkeypatch, tmp_path, ends):
    """`with this process`: the daemon ends the search at its budget, by a signal to the group that c++filt is not in."""
    filt = tmp_path / "c++filt"
    filt.write_text("#!/bin/sh\nexec sleep 60\n")
    filt.chmod(0o755)
    if not os.access(filt, os.X_OK):
        pytest.skip("the temporary directory runs no programs")
    monkeypatch.setattr(sh.shutil, "which", lambda name: str(filt))
    children, limits, wait = [], [], proc.Child.wait

    def first(self, *, timeout=None, **kw):
        if timeout is None:                 # from stop()
            return wait(self, **kw)
        children.append(self)
        limits.append(timeout)
        if ends == "with this process":
            raise KeyboardInterrupt
        return wait(self, timeout=0.2, grace=0.2)
    monkeypatch.setattr(proc.Child, "wait", first)
    if ends == "with this process":
        with pytest.raises(KeyboardInterrupt):
            rust_lines(MANGLED)
    else:
        assert "(c++filt: TimeoutExpired)" in rust_lines(MANGLED)[1]
    assert limits == [15] and not children[0].running()


# --- what the report holds of one program -------------------------------------------------

def shared_names(count: int, name: bytes) -> bytes:
    """Go's table of 1.20 with `count` functions, a byte apart, all of one name."""
    names_at, pair, record = 8 + 8 * 8, 8, 8
    table_at = names_at + 1 + len(name) + 1
    header = struct.pack("<IBBBB8Q", 0xFFFFFFF1, 0, 0, 1, 8, count, 0, E.TEXT, names_at, 0, 0, 0, table_at)
    records = pair * count + 8
    return (header + b"\0" + name + b"\0" + b"".join(struct.pack("<II", i, records + record * i) for i in range(count)) + bytes(8)
            + struct.pack("<Ii", 0, 1) * count)


def test_one_name_for_every_go_function_is_not_read_for_each(tmp_path):
    """511 characters that JSON writes as six each, for 16 bytes of the file."""
    data = b"runtime.gopanic\0" + shared_names(30_000, b"\x01" * 511)
    sample = E.elf(tmp_path / "s", [], tail=data)
    text, told = located(sample, "/tmp/s", tmp_path)
    assert (tmp_path / "located.json").stat().st_size < 8 * sample.stat().st_size
    assert "longer together than the file" in told["cut"] and told["go"]["table"] == "1.20" and told["functions"]


def test_the_report_lists_what_is_hooked_and_says_what_it_leaves_out(monkeypatch):
    monkeypatch.setattr(sh, "MAX_LISTED", 10)
    found = [sh.Located(f"f{i}", 0x401000 + i, "symtab") for i in range(30)] + [sh.Located("connect", 0x401100, "symtab")]
    image = elf()
    told = sh.report(image, found, sh.lines_for(image, found, CONNECT, "/tmp/s"))
    assert [f["name"] for f in told["functions"]] == [f"f{i}" for i in range(9)] + ["connect"]
    assert told["found"] == {"symtab": 31} and told["cut"] == "functions found in it that the report does not list: 21"
    monkeypatch.setattr(sh, "MAX_LISTED", 31)
    image = elf()
    assert len(sh.report(image, found, [])["functions"]) == 31 and image.cut == ""
    monkeypatch.setattr(sh, "MAX_LISTED_CHARS", 100)
    assert 10 < len(sh.report(image, found, [])["functions"]) < 31 and image.cut


# --- a program the parsers refuse ----------------------------------------------------------

@pytest.mark.parametrize("at,value", [(4, 0), (4, 1), (5, 0), (5, 2)])
def test_an_elf_is_read_as_linux_loads_it(tmp_path, at, value):
    """Linux looks at neither the class nor the byte order an ELF says of
    itself (each of these runs)."""
    sample = connects(tmp_path / "s")
    data = bytearray(sample.read_bytes())
    data[at] = value
    sample.write_bytes(data)
    text, told = located(sample, "/tmp/s", tmp_path)
    assert "\n/tmp/s,connect,1,log,Fd:int\n" in text and told["analysed"] and told["bits"] == 64 and told["cut"] is None


def test_a_32_bit_elf_is_one_by_its_machine(tmp_path):
    """EM_486 is EM_386 to Linux."""
    head = b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, 0x8048054, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    body = head + struct.pack("<8I", 1, 0, 0x8048000, 0x8048000, 0x100, 0x100, 5, 0x1000)
    for at, value in ((18, 3), (18, 6), (4, 2), (5, 2)):
        data = bytearray(body.ljust(0x100, b"\x90"))
        data[at] = value
        (tmp_path / "s").write_bytes(data)
        image = sh.read_image(tmp_path / "s")
        assert image is not None and image.bits == 32 and image.base == 0x8048000 and image.code, (at, value)


def test_a_program_that_could_not_be_read_or_searched_is_said(tmp_path, monkeypatch):
    sample = tmp_path / "s"
    sample.write_bytes(b"MZ" + bytes(100))
    text, told = located(sample, "C:\\s.exe", tmp_path)
    assert text == STATIC and told == {"analysed": False, "cut": "it begins as a program and could not be read as one (PEFormatError)"}
    # another processor's program does not run here, and nothing of it is missing
    data = bytearray(connects(sample).read_bytes())
    data[18] = 183
    sample.write_bytes(data)
    assert located(sample, "/tmp/s", tmp_path)[1] == {"analysed": False}

    def broken(*a, **kw):
        raise ValueError("x" * 5000)
    monkeypatch.setattr(sh, "locate_in", broken)
    assert located(connects(sample), "/tmp/s", tmp_path)[1]["cut"] == "the search failed (ValueError)"


def test_a_download_read_part_way_and_again_has_one_report(tmp_path):
    """What was said of the first half is not said of the program."""
    w = job(tmp_path, announced(b"/tmp/a", "a"), Runner().run)
    whole = connects(tmp_path / "whole").read_bytes()
    (tmp_path / "extracted" / "a").write_bytes(whole[:20])
    w.poll()
    assert "could not be read" in json.loads((tmp_path / "located.stage01.json").read_text())["cut"]
    (tmp_path / "extracted" / "a").write_bytes(whole)
    with (tmp_path / "trace.log").open("ab") as f:
        f.write(announced(b"/tmp/a", "a"))
    w.poll()
    assert w.stages == 2 and [p.name for p in tmp_path.glob("located.stage*")] == ["located.stage01.json"]
    told = json.loads((tmp_path / "located.stage01.json").read_text())
    assert told["hooked"] == 1 and told["cut"] is None


# --- the memory of a first run ----------------------------------------------------------------

def searched(tmp_path: Path, how: str, dumps: Path, trace: Path, sample: Path, guest_path: str) -> tuple:
    """(lines, what the report gets) of the hint search's child, None for a report it did not write."""
    (tmp_path / "list").write_text(H.LIST)
    for name in ("hints.txt", "hints.json"):
        (tmp_path / name).unlink(missing_ok=True)
    status = stagehints.main([
        "--procdumps", str(dumps), "--trace-log", str(trace), "--sample", str(sample), "--guest-path", guest_path, "--list", str(tmp_path / "list"),
        "--how", how, "--out", str(tmp_path / "hints.txt"), "--json", str(tmp_path / "hints.json"), "--flirt", str(H.signatures(tmp_path)),
        "--flirt-sets", str(H.listed(tmp_path)), "--max-mib", "0"])
    out, told = tmp_path / "hints.txt", tmp_path / "hints.json"
    assert (status == 0) is told.is_file()
    return out.read_text().splitlines() if out.is_file() else [], json.loads(told.read_text()) if told.is_file() else None


BASE = 0x7FF600000000
EXE = "C:\\Users\\u\\Desktop\\s.exe"


@pytest.mark.parametrize("size,sections", [(0, 1), (0xFFF, 1), (0x1000, 1), (0x3000, 0)])
def test_a_process_that_writes_over_its_header_is_searched_all_the_same(tmp_path, size, sections):
    """SizeOfImage and the number of sections, in the header the process has mapped."""
    dumps, sample = H.windows_job(tmp_path, BASE)
    trace = H.windows_trace(tmp_path, BASE)
    page = bytearray(H.pe_page(BASE))
    struct.pack_into("<I", page, 0x58 + 56, size)
    struct.pack_into("<H", page, 0x46, sections)
    H.sidecar(dumps, 4321, H.minidump([(BASE, bytes(page) + H.CODE + bytes(0x1000))]))
    lines, told = searched(tmp_path, "minidump", dumps, trace, sample, EXE)
    assert [line.split(",")[1:3] for line in lines] == [["connect", "1040"]] and told["cut"] is None


def test_a_dump_that_cannot_be_read_costs_the_others_nothing_and_is_said(tmp_path):
    dumps, trace, sample = H.linux_job(tmp_path, 0x400000)
    with trace.open("a") as f:
        f.write(json.dumps({"Plugin": "libmon", "Event": "executable", "PID": 78, "Path": "/root/sample", "Base": "0x400000"}) + "\n")
    H.sidecar(dumps, 78, b"", n=5)
    (dumps / "procdump.5").write_bytes((dumps / "procdump.0").read_bytes()[:-20])        # cut in the middle of its gzip
    lines, told = searched(tmp_path, "core", dumps, trace, sample, "/root/sample")
    assert [line.split(",")[1:3] for line in lines] == [["connect", "1040"]]
    assert told["cut"] == "memory dumps that could not be read: 1"
    assert {d["pid"]: d.get("skipped") for d in told["dumps"]} == {78: "reading it failed (EOFError)", 77: None}
    # and when it was the only one, the search failed: it did not find nothing
    (dumps / "procdump.0.metadata").unlink()
    assert searched(tmp_path, "core", dumps, trace, sample, "/root/sample") == ([], None)


def test_dumps_past_the_limit_are_said(tmp_path, monkeypatch):
    dumps, trace, sample = H.linux_job(tmp_path, 0x400000)
    monkeypatch.setattr(stagehints, "MAX_DUMPS", 2)
    for n, limit in ((1, None), (2, "memory dumps past the newest 2: 1")):
        with trace.open("a") as f:
            f.write(json.dumps({"Plugin": "libmon", "Event": "executable", "PID": 77 + n, "Path": "/root/sample", "Base": "0x400000"}) + "\n")
        H.sidecar(dumps, 77 + n, H.core([(0x400000, 4, H.elf_page())]), n=n)
        assert searched(tmp_path, "core", dumps, trace, sample, "/root/sample")[1]["cut"] == limit


@pytest.mark.parametrize("flags", [6, 7])
def test_memory_in_front_of_the_code_does_not_take_its_place(tmp_path, monkeypatch, flags):
    """A low range as large as what is read of a process, data or code itself."""
    monkeypatch.setattr(stagehints, "MAX_IMAGE", 0x8000)
    dumps, trace, sample = H.linux_job(tmp_path, 0x400000)
    parts = [(0x10000, flags, bytes(0x8000)), (0x400000, 4, H.elf_page()), (0x401000, 5, H.CODE)]
    H.sidecar(dumps, 77, H.core(parts))
    lines, told = searched(tmp_path, "core", dumps, trace, sample, "/root/sample")
    assert [line.split(",")[1:3] for line in lines] == [["connect", "1040"]] and told["cut"].startswith("memory of one process past ")
    H.sidecar(dumps, 77, H.core(parts[1:]))
    assert searched(tmp_path, "core", dumps, trace, sample, "/root/sample")[1]["cut"] is None


def test_a_core_that_ends_early_and_a_large_windows_image_are_said(tmp_path, monkeypatch):
    dumps, trace, sample = H.linux_job(tmp_path, 0x400000)
    whole = H.core([(0x400000, 4, H.elf_page()), (0x401000, 5, H.CODE), (0x402000, 4, bytes(0x1000))])
    H.sidecar(dumps, 77, whole[:-0x800])
    lines, told = searched(tmp_path, "core", dumps, trace, sample, "/root/sample")
    assert len(lines) == 1 and told["cut"] == "a memory dump that ends before the memory it lists"

    monkeypatch.setattr(stagehints, "MAX_IMAGE", 0x2000)
    (tmp_path / "w").mkdir()
    dumps, sample = H.windows_job(tmp_path / "w", BASE)
    lines, told = searched(tmp_path / "w", "minidump", dumps, H.windows_trace(tmp_path / "w", BASE), sample, EXE)
    assert len(lines) == 1 and told["cut"].startswith("memory of one process past ")


def test_c_signatures_are_tried_only_where_gos_table_has_no_function(tmp_path, monkeypatch):
    """A large Go program is not matched at its hundred thousand functions,
    and C code linked into it is."""
    tried = []
    real = sh.from_flirt
    monkeypatch.setattr(sh, "from_flirt", lambda image, sets, starts=None, calls=None: tried.extend(starts) or real(image, sets, starts, calls))
    calls = b"".join(b"\xe8" + struct.pack("<i", to - (at + 5)) for at, to in ((0, 0x40), (5, 0x3000)))
    data = (calls + b"runtime.gopanic\0").ljust(0x2000, b"\x90") + S.go_table("1.20", text=E.TEXT)
    (tmp_path / "s").write_bytes(data)
    image = sh.Image("elf", 64, base=0x400000, toolchain="go", code=[(E.TEXT, 0, data.ljust(0x3000, b"\x90") + H.BODY + bytes(64))])
    options = patterns(tmp_path, ubuntu_libc6_dev_amd64="connect")
    found = sh.locate_in(image, data, Path(options[1]), tmp_path / "none")
    assert tried == [E.TEXT + 0x3000] and image.go_table == "1.20"
    assert [(f.name, f.offset) for f in found if f.how.startswith("flirt")] == [("connect", E.TEXT + 0x3000)]
