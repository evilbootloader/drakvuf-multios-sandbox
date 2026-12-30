"""The sample's own functions, located before it runs (sandboxd/samplehooks.py)
and written as lines of the tracer's hook list; and the FLIRT patterns they
are located with (scripts/gen-flirt-pats.py).

The end-to-end test builds a statically linked program with the host's
compiler, strips it, makes patterns from the host's own libc.a and checks
every name the patterns give against the symbol table the stripped copy
lost. Skipped, loudly, where there is no compiler or no static libc.
"""
from __future__ import annotations

import gzip
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import guests as G  # noqa: E402
from sandboxd import samplehooks as sh  # noqa: E402
from sandboxd.guests import SampleKind, TargetOs, TraceOptions  # noqa: E402
from sandboxd.tests.test_guests import job  # noqa: E402

_spec = importlib.util.spec_from_file_location("gen_flirt_pats", ROOT / "scripts" / "gen-flirt-pats.py")
pats = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pats)

STATIC_LIST = """# a comment
libc.so.6,connect,log,Fd:int,SockAddr:lpsockaddr,AddrLen:int
libc.so.6,send,log,Fd:int,Buf:buffer[Len],Len:ulong,Flags:int
libc.so.6,exit,no-retval,log
taskschd.dll,ITaskFolder::RegisterTaskDefinition,clsid,0F87369F-A4E5-4CFC-BD3E-73E6154572DD,13cd3,log,lpvoid
libc.so.6,connect,log,Other:int
"""


def test_the_static_list_says_which_functions_are_worth_a_hook():
    known = sh.static_hooks(STATIC_LIST)
    # by name only, the first line of a name, with everything after the name
    assert known == {"connect": "log,Fd:int,SockAddr:lpsockaddr,AddrLen:int",
                     "send": "log,Fd:int,Buf:buffer[Len],Len:ulong,Flags:int",
                     "exit": "no-retval,log"}
    # and every line of the real lists is one this reads without tripping
    for path in set(G.STATIC_HOOKS.values()):
        assert len(sh.static_hooks(path.read_text())) > 100


def test_a_librarys_decorated_name_is_the_lists_plain_one():
    assert [sh.plain_name(n) for n in ("__libc_connect", "__GI_memcpy", "__send", "_start", "connect@@GLIBC_2.2.5")] \
        == ["connect", "memcpy", "send", "start", "connect"]


def test_lines_are_by_offset_one_an_address_and_only_for_known_functions():
    located = [sh.Located("__libc_connect", 0x401000, "flirt:glibc"), sh.Located("connect", 0x401000, "flirt:glibc"),
               sh.Located("send", 0x401040, "symtab"), sh.Located("helper", 0x401080, "symtab"),
               sh.Located("exit", 0x400f00, "symtab")]
    lines = sh.sample_lines(located, sh.static_hooks(STATIC_LIST), "/home/u/Desktop/s.elf")
    assert lines == ["/home/u/Desktop/s.elf,exit,400f00,no-retval,log",
                     "/home/u/Desktop/s.elf,connect,401000,log,Fd:int,SockAddr:lpsockaddr,AddrLen:int",
                     "/home/u/Desktop/s.elf,send,401040,log,Fd:int,Buf:buffer[Len],Len:ulong,Flags:int"]
    # a PE's are RVAs
    assert sh.sample_lines(located[2:3], sh.static_hooks(STATIC_LIST), "C:\\s.exe", base=0x400000)[0].split(",")[2] == "1040"


@pytest.mark.parametrize("module", ["/home/u/a,b.elf", "/home/u/a\nb", " /home/u/a", "#x", ""])
def test_a_name_the_list_cannot_spell_gets_no_lines(module):
    """Fields are cut at commas and a line is a line: a sample named to break
    one gets the static list, never a line DRAKVUF would refuse to start on."""
    located = [sh.Located("connect", 0x401000, "symtab")]
    assert sh.sample_lines(located, sh.static_hooks(STATIC_LIST), module) == []


def test_the_jobs_list_is_the_static_one_with_the_samples_lines_after(tmp_path):
    out = tmp_path / "hooks.txt"
    sh.write_list(STATIC_LIST, ["/s,connect,401000,log,Fd:int"], out)
    text = out.read_text()
    assert text.startswith(STATIC_LIST) and text.rstrip().endswith("/s,connect,401000,log,Fd:int")
    sh.write_list(STATIC_LIST, [], out)
    assert out.read_text() == STATIC_LIST and not list(tmp_path.glob("*.tmp"))


def test_call_targets_are_inside_the_code_and_include_the_entry():
    code = bytearray(b"\x90" * 64)
    code[0:5] = b"\xe8" + (0x20 - 5).to_bytes(4, "little", signed=True)        # call +0x20
    code[8:13] = b"\xe9" + (0x30 - 13).to_bytes(4, "little", signed=True)      # jmp  +0x30
    code[16:21] = b"\xe8" + (0x7000).to_bytes(4, "little")                     # outside the code
    image = sh.Image("elf", 64, entry=0x401004, code=[(0x401000, 0, bytes(code))])
    assert sh.call_targets(image) == [0x401004, 0x401020, 0x401030]


def test_two_signatures_for_one_address_name_nothing():
    """`sub rsp,8; lea rdi,[rip+..]; call ..` is half of glibc's error paths:
    bytes two functions share are no evidence for either."""
    import flirt
    body = bytes.fromhex("554889e54883ec10897dfc8b45fc89c7") * 2
    lead = "".join("%02X" % b for b in body)

    def matcher(*names):
        return flirt.compile(flirt.parse_pat("".join(
            "%s 00 0000 %04X :0000 %s\n" % (lead, len(body) + i, n) for i, n in enumerate(names)) + "---\n"))
    image = sh.Image("elf", 64, code=[(0x1000, 0, body + b"\x90" * 64)])
    assert [f.name for f in sh.from_flirt(image, [("one", matcher("connect"))], [0x1000])] == ["connect"]
    assert sh.from_flirt(image, [("two", matcher("connect", "bind"))], [0x1000]) == []


def _matcher(body: bytes, name: str):
    import flirt
    lead = "".join("%02X" % b for b in body[:32])
    return flirt.compile(flirt.parse_pat("%s 00 0000 %04X :0000 %s\n---\n" % (lead, len(body), name)))


def test_a_name_given_to_two_functions_is_neither_ones():
    """A library function is in a program once. Hex-Rays' sets carry every
    release's shapes and no record of whom a function calls: os.Getenv's
    bytes were os.Stat's and os.Lstat's too, and a glibc stub's were 55
    places of a Rust program with no glibc in it."""
    body = bytes.fromhex("554889e54883ec10897dfc8b45fc89c7") * 2
    image = sh.Image("elf", 64, code=[(0x1000, 0, body + b"\x90" * 32 + body + b"\x90" * 32)])
    one = sh.SignatureSet("one", _matcher(body, "os.Getenv"))
    assert sh.from_flirt(image, [one], [0x1000, 0x1040]) == []
    assert sh.from_flirt(image, [one], [0x1040]) == [sh.Located("os.Getenv", 0x1040, "flirt:one")]
    # spelled two ways, by two sets at two functions, it is still one name
    other = body[:-1] + b"\x00"
    image = sh.Image("elf", 64, code=[(0x1000, 0, body + b"\x90" * 32 + other + b"\x90" * 32)])
    a, b = sh.SignatureSet("a", _matcher(body, "__libc_send")), sh.SignatureSet("b", _matcher(other, "send"))
    assert [f.name for f in sh.from_flirt(image, [a, b], [0x1000])] == ["__libc_send"]
    assert [f.name for f in sh.from_flirt(image, [a, b], [0x1040])] == ["send"]
    assert sh.from_flirt(image, [a, b], [0x1000, 0x1040]) == []


def test_the_locator_prints_nothing_of_what_it_matched(capsys):
    """The daemon keeps what this child prints."""
    body = bytes.fromhex("554889e54883ec10897dfc8b45fc89c7") * 2
    image = sh.Image("elf", 64, code=[(0x1000, 0, body + b"\x90" * 32)])
    assert sh.from_flirt(image, [("one", _matcher(body, "connect"))], [0x1000])
    assert capsys.readouterr() == ("", "")


def test_a_functions_cold_part_is_not_named():
    """GCC's `f.cold` is jumped to from `f`, never called; in Hex-Rays' sets
    its bytes are a call to abort() and every library's are alike."""
    body = bytes.fromhex("e800000000") + bytes.fromhex("0fb6831802000003c5374164") * 3
    image = sh.Image("elf", 64, code=[(0x1000, 0, body + b"\x90" * 32)])
    for name in ("_IO_fflush.cold", "f.cold.3"):
        assert sh.from_flirt(image, [("glibc", _matcher(body, name))], [0x1000]) == []
    assert [f.name for f in sh.from_flirt(image, [("glibc", _matcher(body, "f.coldest"))], [0x1000])] == ["f.coldest"]


def test_flairs_checksum():
    # FLAIR's crc16 of "123456789" and of nothing, as its own tools print them
    assert pats.crc16(b"") == 0 and pats.crc16(b"123456789") == 0x6E90


#: The set list the tests' pattern directories carry: the one set built
#: from the host's libc.a, for a 64-bit Linux program of any toolchain
HOST_SETS = "linux 64 * libc-host\n"


def sets_list(flirt_dir: Path) -> Path:
    return flirt_dir / "flirt-sets.txt"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """(static program with symbols, the same stripped, a pattern directory
    with its set list in it, sets_list())."""
    libc = Path("/usr/lib/x86_64-linux-gnu/libc.a")
    if not (shutil.which("gcc") and shutil.which("strip") and libc.is_file()):
        pytest.skip("no gcc, strip or static libc: the end-to-end locator test was not run")
    tmp = tmp_path_factory.mktemp("static")
    (tmp / "t.c").write_text(
        "#include <sys/socket.h>\n#include <netinet/in.h>\n#include <string.h>\n#include <unistd.h>\n"
        "int main(void){struct sockaddr_in a;memset(&a,0,sizeof a);a.sin_family=AF_INET;\n"
        "int s=socket(AF_INET,SOCK_STREAM,0);connect(s,(struct sockaddr*)&a,sizeof a);send(s,\"hi\",2,0);"
        "close(s);return 0;}\n")
    subprocess.run(["gcc", "-static", "-O1", "-o", str(tmp / "with"), str(tmp / "t.c")], check=True, capture_output=True)
    shutil.copy(tmp / "with", tmp / "stripped")
    subprocess.run(["strip", str(tmp / "stripped")], check=True)
    assert pats.main(["--name", "libc-host", "--out", str(tmp / "flirt"), str(libc)]) == 0
    sets_list(tmp / "flirt").write_text(HOST_SETS)
    return tmp / "with", tmp / "stripped", tmp / "flirt"


def symbols_by_address(with_symbols: Path) -> dict:
    """address -> the plain names the symbol table has there."""
    image, truth = sh.locate(with_symbols, Path("/nonexistent"), Path("/nonexistent"))
    assert image.static and not image.stripped and {"symtab"} == {f.how for f in truth}
    by_address: dict = {}
    for f in truth:
        by_address.setdefault(f.offset, set()).add(sh.plain_name(f.name))
    return by_address


def test_a_stripped_static_program_gets_its_library_calls_back(built, tmp_path):
    with_symbols, stripped, flirt_dir = built
    nothing = tmp_path / "none"
    by_address = symbols_by_address(with_symbols)

    image, located = sh.locate(stripped, flirt_dir, nothing, sets_list(flirt_dir))
    assert image.static and image.stripped and len(located) > 100
    # every name the patterns gave is the function's own
    wrong = [(hex(f.offset), f.name) for f in located if sh.plain_name(f.name) not in by_address.get(f.offset, ())]
    assert wrong == []

    known = sh.static_hooks(G.STATIC_HOOKS[TargetOs.UBUNTU].read_text())
    hooked = {line.split(",")[1]: int(line.split(",")[2], 16)
              for line in sh.sample_lines(located, known, "/home/u/Desktop/s.elf")}
    assert {"connect", "send"} <= set(hooked)
    assert all(name in by_address[address] for name, address in hooked.items())
    # with no pattern set, a stripped program has nothing to offer; nor with
    # a set the list does not name
    assert sh.locate(stripped, nothing, nothing)[1] == []
    assert sh.locate(stripped, flirt_dir, nothing, nothing)[1] == []


def test_hex_rays_sets_name_a_stripped_static_program(built, tmp_path):
    """The sets the deployment has (make signature_sets), on a program the
    host's compiler linked: what they give a hook is the function's own,
    and hardly anything they name is not. Skipped where they are not
    installed, or where the host's glibc is no build of theirs."""
    with_symbols, stripped, _ = built
    if not any((sh.FLIRT_DIR / "ida" / "flirt").rglob("*.sig")):
        pytest.skip(f"no Hex-Rays set under {sh.FLIRT_DIR / 'ida' / 'flirt'}: make signature_sets")
    by_address = symbols_by_address(with_symbols)
    image, located = sh.locate(stripped, sh.FLIRT_DIR, tmp_path / "none")
    if len(located) < 100:
        pytest.skip(f"the Hex-Rays sets name {len(located)} functions of the host's glibc: not a build of theirs")
    assert any(name.startswith("ubuntu-") or name.startswith("debian-") for name in image.sets)
    wrong = [f for f in located if sh.plain_name(f.name) not in by_address.get(f.offset, ())]
    assert len(wrong) <= len(located) // 20, wrong[:20]
    known = sh.static_hooks(G.STATIC_HOOKS[TargetOs.UBUNTU].read_text())
    hooked = {line.split(",")[1]: int(line.split(",")[2], 16)
              for line in sh.sample_lines(located, known, "/home/u/Desktop/s.elf")}
    assert {"connect", "send"} <= set(hooked)
    assert all(name in by_address[address] for name, address in hooked.items())


def test_the_child_writes_the_list_and_the_report(built, tmp_path):
    _, stripped, flirt_dir = built
    out, found = tmp_path / "hooks.txt", tmp_path / "located.json"
    static = G.STATIC_HOOKS[TargetOs.UBUNTU]
    assert sh.main([str(stripped), "--guest-path", "/home/u/Desktop/s.elf", "--static", str(static),
                    "--out", str(out), "--json", str(found), "--flirt", str(flirt_dir),
                    "--flirt-sets", str(sets_list(flirt_dir)), "--max-mib", "0"]) == 0
    assert out.read_text().startswith(static.read_text())
    assert "/home/u/Desktop/s.elf,connect," in out.read_text()
    report = json.loads(found.read_text())
    assert report["analysed"] and report["static"] and report["stripped"] and report["hooked"] >= 2
    assert any(f["name"].endswith("connect") and f["hooked"] for f in report["functions"])


def test_offsets_count_from_where_the_tracer_finds_the_program(built, tmp_path):
    """libmon knows one address of an executable before it has run, the aux
    vector's AT_PHDR, and takes its page as the base; libusermode has the
    image's base. An offset counted from anything else lands a breakpoint in
    the middle of some other instruction."""
    from elftools.elf.elffile import ELFFile

    with_symbols, _, _ = built
    image = sh.read_image(with_symbols)
    with with_symbols.open("rb") as f:
        elf = ELFFile(f)
        load = next(s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD")
        # the kernel: AT_PHDR = where the segment holding the headers put them
        at_phdr = load["p_vaddr"] + elf["e_phoff"] - load["p_offset"]
    assert image.base == at_phdr & ~0xFFF
    line = next(l for l in sh.sample_lines(sh.from_symbols(image), {"connect": "log"}, "/s", image.base)
                if l.split(",")[1] == "connect")
    assert int(line.split(",")[2], 16) + image.base in {a for n, a in image.symbols.items()
                                                         if sh.plain_name(n) == "connect"}

    # headers no segment loads: no AT_PHDR, nothing to count from, no lines
    assert sh.sample_lines([sh.Located("connect", 0x401000, "symtab")], {"connect": "log"}, "/s", None) == []

    # Windows names a mapped file without its drive
    pe = sh.Image("pe", 64)
    assert sh.module_name(pe, r"C:\Users\u\Desktop\s.exe") == r"\Users\u\Desktop\s.exe"
    assert sh.module_name(image, "/home/u/Desktop/s.elf") == "/home/u/Desktop/s.elf"


def test_what_is_no_program_gets_the_static_list(tmp_path):
    sample = tmp_path / "s"
    out = tmp_path / "hooks.txt"
    static = G.STATIC_HOOKS[TargetOs.UBUNTU]
    for content in (b"#!/bin/sh\necho hi\n", b"\x7fELF" + b"\xff" * 40, b"MZ" + b"\x00" * 10):
        sample.write_bytes(content)
        assert sh.main([str(sample), "--guest-path", "/s", "--static", str(static), "--out", str(out),
                        "--json", str(tmp_path / "r.json"), "--max-mib", "0"]) == 0
        assert out.read_text() == static.read_text()
        told = json.loads((tmp_path / "r.json").read_text())
        assert told.pop("analysed") is False
        # what begins as a program and is not read as one may run all the same
        assert told == {} if content[:2] == b"#!" else "could not be read as one" in told["cut"]


@pytest.mark.parametrize("os_,kind,option", [
    (TargetOs.UBUNTU, SampleKind.ELF, "--so-hooks-list"), (TargetOs.WINDOWS, SampleKind.PE, "--dll-hooks-list")])
def test_the_tracer_gets_the_jobs_list_when_there_is_one(tmp_path, os_, kind, option):
    argv = G.argv_trace(job(tmp_path, os_, kind))
    assert argv[argv.index(option) + 1] == str(G.STATIC_HOOKS[os_])
    own = tmp_path / "hooks.txt"
    argv = G.argv_trace(job(tmp_path, os_, kind, hooks_list=own))
    assert argv[argv.index(option) + 1] == str(own) and argv.count(option) == 1


# --- many sets: a library, its versions, its compilers (scripts/fetch-flirt-sets.py) ----------

_fspec = importlib.util.spec_from_file_location("fetch_flirt_sets", ROOT / "scripts" / "fetch-flirt-sets.py")
fetch = importlib.util.module_from_spec(_fspec)
_fspec.loader.exec_module(fetch)


def test_a_set_is_named_by_library_compiler_and_architecture():
    summary = {"gcc-final": "12.3.0", "uclibc": "1.0.45", "linux-headers": "4.19.307"}
    assert fetch.set_name("uclibc", "x86-64", summary) == "uclibc-1.0.45-gcc-12.3.0-x86-64"
    # glibc's version is `git describe` of its branch, at times with its name in front
    for said in ("2.35-134-gb6aade18a7e5719c942aa2da6cf3157aca993fa4", "glibc-2.35-134-gb6aade18a7e5719c"):
        assert fetch.set_name("glibc", "x86-i686", {"gcc-final": "11.3.0", "glibc": said}) \
            == "glibc-2.35-134-gcc-11.3.0-x86-i686"
    assert fetch.set_name("musl", "x86-64", {"musl": "1.2.5"}) is None      # no compiler named


@pytest.mark.parametrize("member,wanted", [
    ("x86-64--uclibc--stable-2026.08-1/x86_64-buildroot-linux-uclibc/sysroot/usr/lib/libc.a", True),
    ("x86-64--musl--stable-2026.08-1/x86_64-buildroot-linux-musl/sysroot/lib/libc.a", True),      # musl: no usr/
    ("x86-64--glibc--stable-2026.08-1/x86_64-buildroot-linux-gnu/sysroot/usr/lib64/libpthread.a", True),
    ("x86-64--glibc--stable-2026.08-1/lib/gcc/x86_64-buildroot-linux-gnu/15.3.0/libgcc.a", True),
    ("x86-64--glibc--stable-2026.08-1/lib/gcc/x86_64-buildroot-linux-gnu/15.3.0/libgcc_eh.a", True),
    ("x86-64--glibc--stable-2026.08-1/x86_64-buildroot-linux-gnu/sysroot/usr/lib/libstdc++.a", False),
    ("x86-64--glibc--stable-2026.08-1/x86_64-buildroot-linux-gnu/sysroot/usr/lib/libc.so", False),
    ("x86-64--glibc--stable-2026.08-1/bin/x86_64-linux-gcc", False),
])
def test_only_the_static_libraries_are_taken_from_a_toolchain(member, wanted):
    assert bool(fetch.WANTED.search(member)) is wanted


def test_of_the_sets_the_list_names_those_with_a_rule_are_loaded_if_it_recognises_the_sample(built, tmp_path):
    """A hundred versions of a library are a hundred matchers to build for
    every sample. A set made with a YARA rule beside it is loaded only if
    the rule says the sample was linked against its library; one without a
    rule -- every one of Hex-Rays' -- whenever the list names it."""
    _, stripped, flirt_dir = built
    sets = tmp_path / "sets"
    sets.mkdir()
    for path in flirt_dir.iterdir():
        shutil.copy(path, sets / path.name)
    assert (sets / "libc-host.yar").is_file()        # written beside the patterns
    # a library this program was not linked against: its own functions, other bytes
    lead = "DEADBEEF" * 8
    other = "".join("%s%02X 00 0000 0040 :0000 %s\n" % (lead[:62], i, name)
                    for i, name in enumerate(pats.COMMON[:12]))
    (sets / "other-1.0.pat").write_text(other + "---\n")
    rule = pats.identity_rule("other-1.0", other.splitlines())
    assert 'flirt_set = "other-1.0"' in rule and "3 of them" in rule
    (sets / "other-1.0.yar").write_text(rule)
    listing = sets_list(sets)
    listing.write_text(HOST_SETS + "linux 64 * other-*\n")

    data = stripped.read_bytes()
    image = sh.read_image(stripped)
    rules = sorted(sets.glob("*.yar"))
    assert set(sh.recognised_sets(rules, data)) == {"libc-host"}
    assert [s.name for s in sh.load_signatures(sets, image, data, listing=listing)] == ["libc-host"]
    # without a rule a set is always tried, after the sets of the lines before it
    (sets / "other-1.0.yar").unlink()
    assert [s.name for s in sh.load_signatures(sets, image, data, listing=listing)] == ["libc-host", "other-1.0"]
    # and one the list does not name never is
    listing.write_text("linux 64 * other-*\n")
    assert [s.name for s in sh.load_signatures(sets, image, data, listing=listing)] == ["other-1.0"]
    # the report names the sets and what the compiler wrote of itself
    listing.write_text(HOST_SETS)
    image, located = sh.locate(stripped, sets, tmp_path / "none", listing)
    summary = sh.report(image, located, [])
    assert summary["signature_sets"] == ["libc-host"] and summary["compiler"].startswith("GCC: (")


# --- the set list (sandboxd/data/flirt-sets.txt) ---------------------------------------------

def test_the_set_list_says_for_which_programs_each_set_is():
    lines = sh.flirt_sets("# a comment\n\nlinux 64 c,rust ida/flirt/linux/*/*-libc6-dev-amd64   # glibc\n"
                          "* * go ida/flirt/golang/stdlibs/golang_std_pc_ABI0 goabi0\n"
                          "windows 32 rust ida/flirt/rust/i686-pc-windows-msvc/rust_{rust}_i686-pc-windows-msvc\n")
    assert [(l.number, l.systems, l.bits, l.toolchains, l.abi) for l in lines] == [
        (3, {"linux"}, {64}, {"c", "rust"}, ""),
        (4, {"linux", "windows"}, {32, 64}, {"go"}, "goabi0"),
        (5, {"windows"}, {32}, {"rust"}, "")]
    assert lines[0].pattern == "ida/flirt/linux/*/*-libc6-dev-amd64"


@pytest.mark.parametrize("line", [
    "linux 64 c",                                       # no set
    "linux 64 c a b c",                                 # a field too many
    "macos 64 c a",                                     # no such system
    "linux 16 c a",
    "linux 64 java a",
    "linux 64 c,,go a",
    "linux 64 c ../outside",                            # out of the FLIRT directory
    "linux 64 c /etc/a",
    "linux 64 c a//b",
    "linux 64 c rust_{rust}_x",                         # the release, on a line not Rust's alone
    "linux 64 c rust_{version}_x",
    "linux 64 go golang_std",                           # Go's standard library: no convention
    "linux 64 c libc goabi",                            # a convention on a line not Go's
    "linux 64 go golang_std registers",
])
def test_a_line_that_is_not_one_is_said_not_passed_over(line):
    with pytest.raises(ValueError, match="flirt-sets line 2"):
        sh.flirt_sets("# the list\n" + line + "\n")


def test_the_projects_set_list_is_one():
    """Every line reads, names Hex-Rays' sets, and the programs each is for
    are the programs its sets are of."""
    lines = sh.flirt_sets(sh.FLIRT_SETS.read_text())
    assert len(lines) > 20 and all(l.pattern.startswith("ida/flirt/") for l in lines)
    for l in lines:
        word = l.pattern.rsplit("/", 1)[1]
        if any(said in word for said in ("amd64", "x64", "x86_64", "ABI0Internal")):
            assert l.bits == {64}, l
        elif any(said in word for said in ("i386", "x86", "i686")):
            assert l.bits == {32}, l
        if l.pattern.startswith("ida/flirt/linux/") or "-linux-" in word:
            assert l.systems == {"linux"}, l
        elif l.pattern.startswith("ida/flirt/windows/") or "-windows-" in word:
            assert l.systems == {"windows"}, l
    # Go's standard library: one line per convention, registers tried first
    assert [l.abi for l in lines if l.abi] == ["goabi", "goabi0"]


def _set(directory: Path, path: str) -> Path:
    target = directory / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("%s 00 0000 0040 :0000 f\n---\n" % ("55" * 32))
    return target


def test_a_program_gets_the_sets_of_its_os_size_and_toolchain_in_the_lists_order(tmp_path):
    for path in ("ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64.sig", "ida/flirt/linux/debian/debian-libc6-dev-amd64.sig",
                 "ida/flirt/linux/ubuntu/ubuntu-libc6-dev-i386.sig", "ida/flirt/windows/CRT_x64.sig",
                 "ida/flirt/golang/std_ABI0.sig", "mine/uclibc-1.0.45-x86-64.pat.gz", "mine/uclibc-1.0.45-x86-64.pat",
                 # what macOS leaves in a zip is no set
                 "ida/flirt/linux/ubuntu/._ubuntu-libc6-dev-amd64.sig",
                 "__MACOSX/ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64.sig"):
        _set(tmp_path, path)
    lines = sh.flirt_sets("linux 64 c mine/uclibc-*\n"
                          "linux 64 c,rust ida/flirt/linux/*/*-libc6-dev-amd64\n"
                          "linux 32 c ida/flirt/linux/*/*-libc6-dev-i386\n"
                          "windows 64 * ida/flirt/windows/CRT_x64\n"
                          "* * go ida/flirt/golang/std_ABI0 goabi0\n"
                          "linux 64 c,rust ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64\n")

    def chosen(image, go=False):
        return [(line.number, [p.relative_to(tmp_path).as_posix() for p in files])
                for line, files in sh.selected_sets(tmp_path, image, lines, go)]

    # a set two lines name is the first's; of `.pat.gz` and `.pat`, one is read
    assert chosen(sh.Image("elf", 64)) == [
        (1, ["mine/uclibc-1.0.45-x86-64.pat.gz"]),
        (2, ["ida/flirt/linux/debian/debian-libc6-dev-amd64.sig", "ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64.sig"])]
    assert chosen(sh.Image("elf", 64, toolchain="rust")) == [
        (2, ["ida/flirt/linux/debian/debian-libc6-dev-amd64.sig", "ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64.sig"])]
    assert chosen(sh.Image("elf", 32)) == [(3, ["ida/flirt/linux/ubuntu/ubuntu-libc6-dev-i386.sig"])]
    assert chosen(sh.Image("pe", 64, toolchain="go")) == [(4, ["ida/flirt/windows/CRT_x64.sig"])]
    # Go's standard library apart from the rest
    assert chosen(sh.Image("pe", 64, toolchain="go"), go=True) == [(5, ["ida/flirt/golang/std_ABI0.sig"])]
    assert chosen(sh.Image("elf", 64), go=True) == []


def test_a_rust_programs_set_is_of_the_release_that_built_it(tmp_path):
    commit = "82e1608dfa6e0b5569232559e3d385fea5a93112"
    _set(tmp_path, "ida/flirt/rust/x86_64-unknown-linux-gnu/rust_1.75.0_x86_64-unknown-linux-gnu.sig")
    _set(tmp_path, "ida/flirt/rust/x86_64-unknown-linux-gnu/rust_1.76.0_x86_64-unknown-linux-gnu.sig")
    lines = sh.flirt_sets("linux 64 rust ida/flirt/rust/x86_64-unknown-linux-gnu/rust_{rust}_x86_64-unknown-linux-gnu\n")

    def chosen(rust):
        image = sh.Image("elf", 64, toolchain="rust", rust=dict(rust))
        names = [sh.name_of_set(p) for _, files in sh.selected_sets(tmp_path, image, lines) for p in files]
        return names, image.rust

    # what its .comment says
    assert chosen({"commit": None, "version": "1.76.0"})[0] == ["rust_1.76.0_x86_64-unknown-linux-gnu"]
    # its commit, unknown: no set rather than another release's
    assert chosen({"commit": commit, "version": None}) == ([], {"commit": commit, "version": None})
    # its commit, looked up in what install-ida-flirt.py wrote, said in the report too
    (tmp_path / sh.RUST_RELEASES).write_text(f"{'0' * 40} 1.76.0\n{commit} 1.75.0\n")
    assert chosen({"commit": commit, "version": None}) == (["rust_1.75.0_x86_64-unknown-linux-gnu"],
                                                           {"commit": commit, "version": "1.75.0"})
    # a release the bundle has no set of
    assert chosen({"commit": None, "version": "1.99.0"})[0] == []


# --- Go -----------------------------------------------------------------------

GO_FUNCTIONS = [("runtime.text", 0x401000), ("net.Dial", 0x401040), ("net/http.(*Client).Do", 0x4010c0),
                ("main.main", 0x401100), ("os.Getenv", 0x401180)] + [(f"main.f{i}", 0x401200 + 16 * i) for i in range(70)]


def go_table(layout: str, size: int = 8, text: int = 0x401000) -> bytes:
    """A function table as the Go linker of that layout's versions writes it,
    cut down to what names a function: header, name table, (pc, offset)
    pairs, and a _func record each."""
    word = "<Q" if size == 8 else "<I"
    names, name_at = b"\0", {}
    for name, _ in GO_FUNCTIONS:
        name_at[name] = len(names)
        names += name.encode() + b"\0"
    magic = {"1.2": 0xFFFFFFFB, "1.16": 0xFFFFFFFA, "1.18": 0xFFFFFFF0, "1.20": 0xFFFFFFF1}[layout]
    head = struct.pack("<IBBBB", magic, 0, 0, 1, size)
    count = len(GO_FUNCTIONS)
    new = layout in ("1.18", "1.20")
    pair = 8 if new else 2 * size
    record = 8 if new else size + 4

    def records(entry_of, table_size):
        out = b""
        for i, (name, address) in enumerate(GO_FUNCTIONS):
            out += (struct.pack("<I", address - text) if new else struct.pack(word, address))
            out += struct.pack("<i", entry_of(name))
        return out

    if layout == "1.2":
        # names live in the table itself, after the pairs and the records
        table_at = 8 + size
        records_at = table_at + pair * count + size
        names_at = records_at + record * count
        pairs = b"".join(struct.pack(word[0] + word[1] * 2, a, records_at + record * i)
                         for i, (_, a) in enumerate(GO_FUNCTIONS))
        body = struct.pack(word, count) + pairs + struct.pack(word, 0)
        body += records(lambda n: names_at + name_at[n], 0)
        return head + body + names

    fields = 7 if layout == "1.16" else 8
    names_at = 8 + fields * size
    table_at = names_at + len(names)
    records_rel = pair * count + size       # from the function table, where offsets count from
    if new:
        pairs = b"".join(struct.pack("<II", a - text, records_rel + record * i)
                         for i, (_, a) in enumerate(GO_FUNCTIONS))
    else:
        pairs = b"".join(struct.pack(word[0] + word[1] * 2, a, records_rel + record * i)
                         for i, (_, a) in enumerate(GO_FUNCTIONS))
    header = [count, 0] + ([text] if new else []) + [names_at, 0, 0, 0, table_at]
    return (head + b"".join(struct.pack(word, v) for v in header) + names + pairs + b"\0" * size
            + records(lambda n: name_at[n], 0))


def go_image(bits: int = 64) -> sh.Image:
    image = sh.Image("elf", bits, base=0x400000)
    image.code = [(0x401000, 0x1000, b"\x90" * 0x2000)]
    return image


@pytest.mark.parametrize("layout,size", [("1.2", 8), ("1.2", 4), ("1.16", 8), ("1.16", 4), ("1.18", 8), ("1.20", 8), ("1.20", 4)])
def test_gos_function_table_names_every_function_in_every_layout(layout, size):
    """The table changed in Go 1.2, 1.16, 1.18 and 1.20. A sample built with
    an old toolchain is no rarer than one built with last month's."""
    data = b"\x00" * 64 + b"\xfb\xff\xff\xff junk that only starts like a table" + go_table(layout, size) + b"\x00" * 64
    image = go_image(size * 8)
    located = sh.from_gopclntab(image, data)
    assert {(f.name, f.offset) for f in located} == set(GO_FUNCTIONS)
    assert image.go_table == layout and all(f.how == "gopclntab" for f in located)


def test_a_position_independent_go_program_counts_from_its_code():
    """runtime.text is left to a relocation there, and the file has 0."""
    image = go_image()
    located = sh.from_gopclntab(image, go_table("1.20", text=0x401000).replace(struct.pack("<Q", 0x401000), struct.pack("<Q", 0), 1))
    assert ("net.Dial", 0x401040) in {(f.name, f.offset) for f in located}


@pytest.mark.parametrize("bits,table,version,abi", [
    (64, "1.20", "go1.22.1", "goabi"), (64, "1.18", "", "goabi"),
    (64, "1.16", "go1.17.3", "goabi"), (64, "1.16", "go1.16.15", "goabi0"),
    (64, "1.16", "", ""),               # the one table two conventions share
    (64, "1.2", "go1.13.8", "goabi0"), (32, "1.20", "go1.22.1", "goabi0"),
])
def test_where_a_go_programs_arguments_are_goes_by_its_version(bits, table, version, abi):
    image = sh.Image("elf", bits)
    image.go_table, image.go_version = table, version
    assert sh.go_abi(image) == abi


def test_the_go_version_is_read_from_the_build_information_or_the_strings():
    assert sh.go_version(b"x" * 9 + b"\xff Go buildinf:\x08\x02" + b"\0" * 16 + b"\x08go1.21.3" + b"go1.4") == "go1.21.3"
    assert sh.go_version(b"..go1.13.8..go1.13.8..go1.2..") == "go1.13.8"
    assert sh.go_version(b"nothing of the kind") == ""


def test_go_lines_carry_the_convention_and_only_listed_functions_get_one():
    go = sh.go_hooks(sh.GO_HOOKS.read_text())
    located = [sh.Located(name, address, "gopclntab") for name, address in GO_FUNCTIONS]
    lines = sh.sample_lines(located, {}, "/home/u/s", 0x400000, go, "goabi")
    assert [line.split(",")[:4] for line in lines] == [
        ["/home/u/s", "net.Dial", "1040", "goabi"], ["/home/u/s", "net/http.(*Client).Do", "10c0", "goabi"],
        ["/home/u/s", "os.Getenv", "1180", "goabi"]]
    assert lines[0].endswith(",log,Network:buffer[NetworkLen],NetworkLen:ulong,Address:buffer[AddressLen],AddressLen:ulong")
    # an old toolchain: the same words, on the stack
    assert sh.sample_lines(located, {}, "/home/u/s", 0x400000, go, "goabi0")[0].split(",")[3] == "goabi0"
    # no saying which: the call by name, without arguments read from the wrong place
    assert sh.sample_lines(located, {}, "/home/u/s", 0x400000, go, "")[0] == "/home/u/s,net.Dial,1040,no-retval,log"
    # and a C list knows no Go function by a shortened name
    assert sh.sample_lines(located, {"main": "log", "Dial": "log"}, "/home/u/s", 0x400000) == []


def test_every_line_of_the_go_list_is_one_drakvuf_reads():
    names = set()
    for line in sh.GO_HOOKS.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(",")
        assert fields[0] == "go" and fields[2] in ("goabi", "goabi0") and fields[3] == "log", line
        assert fields[1] not in names, f"twice: {fields[1]}"
        names.add(fields[1])
        arguments = [f.split(":") for f in fields[4:]]
        assert all(len(a) == 2 and a[0].isidentifier() for a in arguments), line
        said = [a[0] for a in arguments]
        assert len(said) == len(set(said)), line
        # nine words fit the registers; past that the stack slot is a guess
        assert len(arguments) <= 9, line
        for name, kind in arguments:
            if kind.startswith("buffer["):
                assert kind[7:-1] in said and said.index(kind[7:-1]) == said.index(name) + 1, line
    assert names == set(sh.go_hooks(sh.GO_HOOKS.read_text())) and len(names) > 50


# --- what the sample drops ----------------------------------------------------

def test_a_finished_file_is_known_from_the_log_on_linux_and_the_sidecar_on_windows(tmp_path):
    from sandboxd import stagehooks as st

    extracted = tmp_path / "extracted"
    extracted.mkdir()
    trace = tmp_path / "trace.log"
    record = {"Plugin": "fileextractor", "FileName": "/tmp/.x/bot", "DumpFile": "/elsewhere/../00000003_tmp_.x_bot"}
    trace.write_text('{"Plugin":"syscall","DumpFile":"no"}\n' + json.dumps(record) + "\n" + '{"Plugin":"fileextr')
    source = st.candidates("log", trace, extracted)
    # the directory is ours whatever the record says of it; a line still being written waits
    assert list(source()) == [(extracted / "00000003_tmp_.x_bot", "/tmp/.x/bot")]
    assert list(source()) == []
    with trace.open("a") as fh:
        fh.write('actor","FileName":"/tmp/b","DumpFile":"x/00000004_b"}\n')
    assert list(source()) == [(extracted / "00000004_b", "/tmp/b")]

    (extracted / "file.000001.metadata").write_text(json.dumps({"FileName": "\\Device\\HarddiskVolume2\\a.exe"}) + "\n")
    source = st.candidates("sidecar", trace, extracted)
    assert list(source()) == []         # no hash yet: still being read out of the guest
    (extracted / "file.000001.metadata").write_text(
        json.dumps({"FileName": "\\Device\\HarddiskVolume2\\a.exe", "FileHash": "00"}) + "\n")
    assert list(source()) == [(extracted / "file.000001.mm", "\\Device\\HarddiskVolume2\\a.exe")]
    assert list(source()) == []
    assert set(G.EXTRACTED_ANNOUNCED) == set(TargetOs)


def test_a_dropped_programs_functions_are_added_to_the_running_jobs_list(built, tmp_path):
    """The list only grows, after what it held: DRAKVUF reads on from where
    it had read to."""
    from sandboxd import stagehooks as st
    from sandboxd.runner import Runner

    _, stripped, flirt_dir = built
    static = G.STATIC_HOOKS[TargetOs.UBUNTU]
    hooks = tmp_path / "hooks.txt"
    sh.write_list(static.read_text(), ["/home/u/s,connect,1000,log"], hooks)
    before = hooks.read_text()
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    shutil.copy(stripped, extracted / "00000001_tmp_stage2")
    (extracted / "00000002_notes").write_text("not a program")

    def run(argv, **kw):
        # the daemon's locator with the test's pattern set and no memory limit of its own
        return Runner().run(argv + ["--flirt", str(flirt_dir), "--flirt-sets", str(sets_list(flirt_dir)),
                                    "--max-mib", "0"], **kw)

    found = [(extracted / "00000001_tmp_stage2", "/tmp/stage2"), (extracted / "00000002_notes", "/tmp/notes"),
             (extracted / "00000009_gone", "/tmp/gone")]
    watcher = st.StageWatcher(run, lambda: iter(found), hooks, static, tmp_path)
    watcher.poll()
    after = hooks.read_text()
    assert after.startswith(before) and "/tmp/stage2,connect," in after[len(before):]
    assert watcher.stages == 1 and json.loads((tmp_path / "located.stage01.json").read_text())["hooked"] >= 2
    # seen again at the same size: nothing is run or added twice
    watcher.poll()
    assert hooks.read_text() == after and watcher.stages == 1


def test_windows_names_from_the_kernel_are_the_modules_too():
    pe = sh.Image("pe", 64)
    for path in (r"C:\Users\u\a.exe", r"\Device\HarddiskVolume2\Users\u\a.exe", r"\??\C:\Users\u\a.exe"):
        assert sh.module_name(pe, path) == r"\Users\u\a.exe"


# --- Rust ---------------------------------------------------------------------

def test_a_rust_program_says_which_compiler_built_it(tmp_path, built):
    """The commit is in every panic path and survives strip: it names the
    one signature set that can know the program's standard library."""
    with_symbols, _, _ = built
    commit = "82e1608dfa6e0b5569232559e3d385fea5a93112"
    sample = tmp_path / "rusty"
    sample.write_bytes(with_symbols.read_bytes() + f"/rustc/{commit}/library/core/src/fmt/mod.rs\0".encode()
                       + b"rustc version 1.75.0 (82e1608df 2023-12-21)\0rust_begin_unwind\0")
    image = sh.read_image(sample)
    assert image.toolchain == "rust" and image.rust == {"commit": commit, "version": "1.75.0"}
    assert sh.report(image, [], [])["rust"] == image.rust

    # a set fetch-flirt-sets.py built is recognised by that commit, and
    # ranked above any libc set's count
    spec = importlib.util.spec_from_file_location("fetch_flirt_sets", ROOT / "scripts" / "fetch-flirt-sets.py")
    fetch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch)
    sets = tmp_path / "flirt"
    sets.mkdir()
    (sets / "rust-1.75.0-x86_64-unknown-linux-musl.yar").write_text(
        fetch.rust_rule("rust-1.75.0-x86_64-unknown-linux-musl", commit))
    (sets / "rust-1.76.0-x86_64-unknown-linux-musl.yar").write_text(
        fetch.rust_rule("rust-1.76.0-x86_64-unknown-linux-musl", "0" * 40))
    found = sh.recognised_sets(sorted(sets.glob("*.yar")), sample.read_bytes())
    assert list(found) == ["rust-1.75.0-x86_64-unknown-linux-musl"] and found.popitem()[1] > 1000


# --- Hex-Rays' signature bundle (scripts/install-ida-flirt.py) -------------------------------

_ispec = importlib.util.spec_from_file_location("install_ida_flirt", ROOT / "scripts" / "install-ida-flirt.py")
install = importlib.util.module_from_spec(_ispec)
_ispec.loader.exec_module(install)


def test_only_what_the_list_names_is_unpacked_from_the_bundle(tmp_path, capsys):
    bundle = tmp_path / "signatures-bundles-9.5.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        for name in ("signatures-bundles-9.5/linux/ubuntu/ubuntu-libc6-dev-amd64.sig",
                     "signatures-bundles-9.5/linux/ubuntu/ubuntu-libc6-dev-amd64.metadata",
                     "signatures-bundles-9.5/linux/ubuntu/ubuntu-libc6-dev-arm64.sig",
                     "signatures-bundles-9.5/rust/x86_64-unknown-linux-gnu/rust_1.75.0_x86_64-unknown-linux-gnu.sig",
                     "signatures-bundles-9.5/rust/aarch64-unknown-linux-gnu/rust_1.75.0_aarch64-unknown-linux-gnu.sig",
                     "__MACOSX/signatures-bundles-9.5/linux/ubuntu/._ubuntu-libc6-dev-amd64.sig",
                     "signatures-bundles-9.5/linux/ubuntu/._ubuntu-libc6-dev-amd64.sig",
                     "signatures-bundles-9.5/linux/ubuntu/../../../../escape-libc6-dev-amd64.sig",
                     "signatures-bundles-9.5/.DS_Store"):
            archive.writestr(name, name)
    sets = tmp_path / "flirt-sets.txt"
    sets.write_text("linux 64 c ida/flirt/linux/*/*-libc6-dev-amd64\n"
                    "linux 64 rust ida/flirt/rust/x86_64-unknown-linux-gnu/rust_{rust}_x86_64-unknown-linux-gnu\n"
                    "windows 64 c ida/flirt/windows/CRT_x64\n"
                    "linux 64 c mine/uclibc-*\n")
    out = tmp_path / "flirt" / "ida" / "flirt"
    assert install.main([str(bundle), "--sets", str(sets), "--out", str(out), "--no-rust-releases"]) == 0
    installed = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert installed == [
        "flirt-sets.txt",
        "flirt/ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64.metadata",
        "flirt/ida/flirt/linux/ubuntu/ubuntu-libc6-dev-amd64.sig",
        "flirt/ida/flirt/rust/x86_64-unknown-linux-gnu/rust_1.75.0_x86_64-unknown-linux-gnu.sig",
        "signatures-bundles-9.5.zip"]
    said = capsys.readouterr()
    assert "2 sets written" in said.out and "flirt-sets.txt:3: ida/flirt/windows/CRT_x64: no set" in said.err
    # what samplehooks reads of them, through the same list
    image = sh.Image("elf", 64, toolchain="rust", rust={"commit": None, "version": "1.75.0"})
    chosen = sh.selected_sets(tmp_path / "flirt", image, sh.flirt_sets(sets.read_text()))
    assert [sh.name_of_set(p) for _, files in chosen for p in files] == ["rust_1.75.0_x86_64-unknown-linux-gnu"]

    # unpacked, the bundle is the same bundle, and what is there is not written again
    unpacked = tmp_path / "unpacked"
    with zipfile.ZipFile(bundle) as archive:
        for info in archive.infolist():
            if ".." not in info.filename:
                archive.extract(info, unpacked)
    assert install.main([str(unpacked), "--sets", str(sets), "--out", str(out), "--no-rust-releases"]) == 0
    assert "0 sets written to" in capsys.readouterr().out
    # and a bundle with none of the list's sets is a failure
    assert install.main([str(unpacked / "__MACOSX"), "--sets", str(sets), "--out", str(out), "--no-rust-releases"]) == 1


def test_each_rust_release_is_its_tags_commit(tmp_path):
    tags = ("d5678055c2bca22696e870f9103dc10aa6c35f41\trefs/tags/1.10.0\n"
            "cfcb716cf0961a7e3a4eceac828d94805cf8140b\trefs/tags/1.10.0^{}\n"
            # the commit an annotated tag points at, whichever line comes first
            "82e1608dfa6e0b5569232559e3d385fea5a93112\trefs/tags/1.75.0^{}\n"
            "2010168acb2062cf7705ccbf82e7fa84628a38f8\trefs/tags/1.75.0\n"
            # a tag that is no annotated one names the commit itself
            "1111111111111111111111111111111111111111\trefs/tags/1.2.0\n"
            "2222222222222222222222222222222222222222\trefs/tags/1.80.0-beta.1\n"
            "3333333333333333333333333333333333333333\trefs/tags/release-0.1\n")
    releases = install.rust_releases(tags)
    assert releases == {"1.10.0": "cfcb716cf0961a7e3a4eceac828d94805cf8140b",
                        "1.75.0": "82e1608dfa6e0b5569232559e3d385fea5a93112",
                        "1.2.0": "1" * 40}
    install.write_rust_releases(tmp_path / sh.RUST_RELEASES, releases)
    assert (tmp_path / sh.RUST_RELEASES).read_text().splitlines()[0] == "1111111111111111111111111111111111111111 1.2.0"
    image = sh.Image("elf", 64, toolchain="rust", rust={"commit": "82e1608dfa6e0b5569232559e3d385fea5a93112",
                                                         "version": None})
    assert sh.rust_release(image, tmp_path) == "1.75.0"


# --- Go's standard library by its bytes (fetch-flirt-sets.py --go) ----------------------
#
# Go's own object is stood in for by one gcc compiles: static functions in one
# section, whose calls to each other the assembler resolves and leaves no
# relocation for -- which is what Go's linker does in the `go.o` it hands the
# system linker.

GO_LIKE = r"""
#include <unistd.h>
__attribute__((noinline)) static long statnolog(long a) { return syscall(4, a, 1, 2) + 7; }
__attribute__((noinline)) static long getenvsys(long a) { return syscall(39, a, 3) * 5; }
__attribute__((noinline)) static long testlog(long a) { return a ^ 0x5a5a; }
/* the same bytes but for whom they call */
__attribute__((noinline)) static long os_stat(long a) { return statnolog(testlog(a)) + 1; }
__attribute__((noinline)) static long os_getenv(long a) { return getenvsys(testlog(a)) + 1; }
long (*keep[])(long) = { os_stat, os_getenv };
int main(int c, char **v) { return (int)(os_stat(c) + os_getenv(c)); }
"""


@pytest.fixture(scope="module")
def go_like(tmp_path_factory):
    """(object with resolved calls, the program it links into, stripped)."""
    if not shutil.which("gcc") or not shutil.which("strip"):
        pytest.skip("no gcc or strip: the Go set tests were not run")
    tmp = tmp_path_factory.mktemp("golike")
    (tmp / "g.c").write_text(GO_LIKE)
    subprocess.run(["gcc", "-O1", "-fno-pie", "-fcf-protection=none", "-c", "-o", str(tmp / "g.o"), str(tmp / "g.c")],
                   check=True, capture_output=True)
    subprocess.run(["gcc", "-static", "-no-pie", "-o", str(tmp / "g"), str(tmp / "g.o")], check=True, capture_output=True)
    subprocess.run(["strip", str(tmp / "g")], check=True)
    return tmp / "g.o", tmp / "g"


def test_calls_that_leave_a_function_are_wildcarded_by_their_shape():
    code = bytes.fromhex("55" "e8 10000000" "e8 fbffffff" "90" "e9 00010000" "c3")
    # the first call lands at 0x15, outside; the second on itself; the jump outside
    assert sorted(pats.outbound_branches(code, 0x100)) == [0x102, 0x103, 0x104, 0x105, 0x10d, 0x10e, 0x10f, 0x110]


def test_a_go_set_is_made_from_local_functions_with_their_callees(go_like, tmp_path):
    obj, _ = go_like
    assert pats.write_set("go-1.0.0-amd64", [obj], tmp_path / "flirt", local=True) >= 4
    lines = gzip.decompress((tmp_path / "flirt" / "go-1.0.0-amd64.pat.gz").read_bytes()).decode()
    assert ":0000 os_stat" in lines and ":0000 os_getenv" in lines
    calls = json.loads(gzip.decompress((tmp_path / "flirt" / "go-1.0.0-amd64.calls.json.gz").read_bytes()))
    assert {"statnolog", "testlog"} <= {c for _, callees in calls["os_stat"] for c in callees}
    # no rule: Go's sets are tried on Go programs, not recognised by libc's functions
    assert not (tmp_path / "flirt" / "go-1.0.0-amd64.yar").exists()
    # and without `local`, a C library's file-local functions are not taken
    assert pats.write_set("c", [obj], tmp_path / "c") == 1         # main


def test_a_go_programs_functions_are_named_by_the_set_that_names_most(go_like, tmp_path):
    """A line naming a set per release is one choice: the release that names
    most, alone."""
    obj, program = go_like
    directory = tmp_path / "flirt"
    pats.write_set("go-1.0.0-amd64", [obj], directory, local=True)
    # another release's set, which names nothing here
    (directory / "go-1.1.0-amd64.pat").write_text("%s 00 0000 0040 :0000 other\n---\n" % ("CC" * 32))
    sets_list(directory).write_text("* 64 go go-*-amd64 go\n")
    image = sh.read_image(program)
    image.toolchain = "go"
    sh.GO_MIN_NAMED, saved = 1, sh.GO_MIN_NAMED
    try:
        found = {f.name: f for f in sh.go_sets(image, directory, program.read_bytes(), sets_list(directory))}
    finally:
        sh.GO_MIN_NAMED = saved
    # no release said by the set: the program's strings say none
    assert image.go_set == "go-1.0.0-amd64" and image.go_version == ""
    assert image.sets == ["go-1.0.0-amd64", "go-1.1.0-amd64"]
    # told apart by whom they call
    assert {"os_stat", "os_getenv", "statnolog", "getenvsys"} <= set(found)
    assert found["os_stat"].offset != found["os_getenv"].offset
    assert found["os_stat"].how == "flirt:go-1.0.0-amd64" and found["os_stat"].abi == "go"


def test_each_line_of_go_sets_is_a_choice_of_its_own(go_like, tmp_path):
    """Hex-Rays' Go sets are one per convention, each with every release:
    each line's set is used, and one that names nothing is no choice."""
    obj, program = go_like
    directory = tmp_path / "flirt"
    pats.write_set("std_ABI0Internal", [obj], directory, local=True)
    (directory / "std_ABI0.pat").write_text("%s 00 0000 0040 :0000 other\n---\n" % ("CC" * 32))
    sets_list(directory).write_text("* 64 go std_ABI0Internal goabi\n* * go std_ABI0 goabi0\n")
    image = sh.read_image(program)
    image.toolchain = "go"
    found = sh.go_sets(image, directory, program.read_bytes(), sets_list(directory))
    assert image.go_set == "std_ABI0Internal" and image.sets == ["std_ABI0Internal", "std_ABI0"]
    assert found and {f.abi for f in found} == {"goabi"}


def test_without_its_callees_two_functions_alike_are_named_neither(go_like, tmp_path):
    obj, program = go_like
    directory = tmp_path / "flirt"
    pats.write_set("go-1.0.0-amd64", [obj], directory, local=True)
    (directory / "go-1.0.0-amd64.calls.json.gz").unlink()
    sets_list(directory).write_text("* 64 go go-*-amd64 go\n")
    image = sh.read_image(program)
    image.toolchain = "go"
    sh.GO_MIN_NAMED, saved = 1, sh.GO_MIN_NAMED
    try:
        names = {f.name for f in sh.go_sets(image, directory, listing=sets_list(directory))}
    finally:
        sh.GO_MIN_NAMED = saved
    assert "statnolog" in names and not {"os_stat", "os_getenv"} & names


def test_go_sets_are_kept_from_other_programs_and_go_lines_take_the_sets_convention(tmp_path):
    directory = tmp_path / "flirt"
    directory.mkdir()
    pattern = "%s 00 0000 0040 :0000 f\n---\n" % ("55" * 32)
    for name in ("go-1.22.2-amd64", "musl-1.2.5-gcc-13.3.0-x86-64"):
        (directory / f"{name}.pat").write_text(pattern)
    listing = sets_list(directory)
    listing.write_text("linux 64 c,go musl-*\n* 64 go go-* go\n")
    elf = sh.Image("elf", 64, toolchain="go")
    assert [s.name for s in sh.load_signatures(directory, elf, listing=listing)] == ["musl-1.2.5-gcc-13.3.0-x86-64"]
    assert [(s.name, s.abi) for s in sh.load_signatures(directory, elf, go=True, listing=listing)] == \
        [("go-1.22.2-amd64", "go")]

    image = sh.Image("elf", 64, base=0x400000, go_version="go1.22.2", go_set="go-1.22.2-amd64")
    go = {"net.Dial": "goabi,log,Network:buffer[NetworkLen],NetworkLen:ulong",
          "net/http.(*Client).Do": "goabi,log,Client:lpvoid,Request:lpvoid",
          "syscall.Syscall": "goabi0,log,Trap:ulong"}
    located = [sh.Located("net.Dial", 0x401000, "flirt:go-1.22.2-amd64", "go"),
               sh.Located("net.dial", 0x402000, "flirt:go-1.22.2-amd64", "go"),
               # Hex-Rays' spelling, and its set's convention
               sh.Located("net_http._ptr_Client.Do", 0x403000, "flirt:golang_std_pc_ABI0", "goabi0"),
               sh.Located("syscall.Syscall", 0x404000, "flirt:golang_std_pc_ABI0Internal", "goabi"),
               # a Go name some other set gave is no Go function's
               sh.Located("net.Dial", 0x405000, "flirt:musl-1.2.5-gcc-13.3.0-x86-64")]
    assert sh.sample_lines(located, {}, "/s", image.base, go, sh.go_abi(image)) == [
        "/s,net.Dial,1000,goabi,log,Network:buffer[NetworkLen],NetworkLen:ulong",
        "/s,net/http.(*Client).Do,3000,goabi0,log,Client:lpvoid,Request:lpvoid",
        # what is written in assembly is on the stack whatever a set says
        "/s,syscall.Syscall,4000,goabi0,log,Trap:ulong"]
    assert sh.report(image, located, [])["go"]["signature_set"] == "go-1.22.2-amd64"


def test_go_names_are_spelled_as_hex_rays_sets_spell_them():
    assert sh.ida_go_name("net/http.(*Client).Do") == "net_http._ptr_Client.Do"
    assert sh.ida_go_name("net.(*Dialer).DialContext") == "net._ptr_Dialer.DialContext"
    assert sh.ida_go_name("os.Getenv") == "os.Getenv"
    # every name of the Go list is one of theirs, and no two are the same one
    names = sh.go_hooks(sh.GO_HOOKS.read_text())
    spelled = {sh.ida_go_name(n) for n in names}
    assert len(spelled) == len(names) and not any(c in n for n in spelled for c in "/(*)")


def test_go_releases_are_chosen_from_the_index():
    index = [{"version": v, "stable": True} for v in
             ("go1.24", "go1.24.1", "go1.24.13", "go1.25.0", "go1.25.14", "go1.26.11", "go1.27.4")]
    index.append({"version": "go1.28rc1", "stable": False})
    assert fetch.go_releases(index, "newest:2") == ["go1.26.11", "go1.27.4"]
    assert fetch.go_releases(index, "1.24,1.25.0") == ["go1.24.13", "go1.25.0"]
    with pytest.raises(ValueError):
        fetch.go_releases(index, "1.28")
    # `newest:N` past the oldest release is every release there is
    assert fetch.go_releases(index, "newest:50")[0] == "go1.24.13"
    assert fetch.GO_OLDEST == (1, 11)


def test_the_probe_refers_to_each_exported_go_function_once():
    source = fetch.go_probe(["net.Dial", "net/http.(*Client).Do", "golang.org/x/sys/windows/registry.Key.GetStringValue",
                             "syscall.connect", "internal/poll.(*FD).Read", "net.Dial"])
    assert source.count("p0.Dial,") == 1 and "(*p1.Client).Do," in source
    # the standard library only: nothing is downloaded to build it, and an
    # unexported or internal function cannot be named from outside
    assert 'p1 "net/http"' in source and "registry" not in source
    assert "connect" not in source and "internal/poll" not in source
    assert "p0.Key.GetStringValue," in fetch.go_probe(["text/template.Key.GetStringValue"])
    # a function this release has not is trimmed by the compiler's own word
    line = next(n for n, text in enumerate(source.splitlines(), 1) if "p1.Client" in text)
    trimmed = fetch._trim(source, f"./main.go:{line}:2: undefined: p1.Client\n")
    assert "(*p1.Client)" not in trimmed and len(trimmed.splitlines()) == len(source.splitlines()) - 1
