"""Functions inside the sample's own image, located before it runs, as lines
of the tracer's hook list.

`python -m sandboxd.samplehooks SAMPLE --guest-path P --static LIST --out OUT`

**Why.** libmon and apimon hook what a process imports: an exported name of a
shared object or a DLL. A statically linked program imports nothing, so its
`connect` and `send` are code of its own at addresses nobody published, and a
trace of it is syscalls and no more (a Mirai build; libmon's README, "Statically
linked binaries are invisible"). The hook list's grammar already takes an
offset in place of an export --

    <module>,<label>,<hex offset>,log,<arguments>

-- so what is missing is the offsets. This finds them:

1. **the symbol table**, when the program still has one;
2. **FLIRT signatures** (python-flirt, the matcher capa ships): each function
   start the code itself points at (the target of a `call rel32`) is offered to
   the signature sets `sandboxd/data/flirt-sets.txt` names for a program of
   its OS, word size, toolchain and Rust release, and to no other
   (load_signatures). They are Hex-Rays' -- the signature bundle published
   beside IDA Free, unpacked under `sandboxd/data/flirt/ida/flirt/` by
   scripts/install-ida-flirt.py -- and name library functions by their first
   bytes whatever the program was stripped of;
3. **YARA code signatures** under `sandboxd/data/code-signatures/`: a rule
   with `meta: hook = "<name>"` names the function its match starts at.

A Go program is read through its own function table, and when that names
nothing -- garble hashes every name in it -- through the sets of Go's
standard library the list names, one per calling convention (go_sets).

Of what is found, a function the static hook list already has a line for is
hooked, with that line's arguments: the list is where argument types are
written down, and a breakpoint on every named function of a binary is a cost
nobody asked for. Everything found is reported (`--json`), hooked or not.

**What it does not find**, said in the report rather than left to be noticed:
a function no signature set knows (generic code a Rust or C++ compiler wrote
for this program alone; a C library no set was built from), and anything a
packer unpacks at run time -- which a job that asks for a second pass gets
from its first run's memory (sandboxd/stagehints.py, `--hints`).

**A child, as postprocessing is** (`postprocessing/child.py`): the sample is
hostile input to two parsers, and a memory limit here is a `MemoryError` in
this process and not the daemon's death. It never fails the job: no list, or
the static one alone, is every job before 2026-11-14.

The offset is the function's virtual address in the file's own terms: what
libmon adds a main executable's load bias to (0 for ET_EXEC), and for a PE
the RVA.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import resource
import shutil
import struct
import sys
import time
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, NamedTuple, Optional

from . import proc

DATA = Path(__file__).resolve().parent / "data"
FLIRT_DIR = DATA / "flirt"
#: Which of the sets under FLIRT_DIR a program is matched against
FLIRT_SETS = DATA / "flirt-sets.txt"
CODE_SIGNATURES_DIR = DATA / "code-signatures"
#: The Go functions worth a hook, and where their arguments are
GO_HOOKS = DATA / "go-hooks.txt"
#: Entry-only Rust-native hook templates (demangled function paths).
RUST_HOOKS = DATA / "rust_hooks.txt"

#: Candidate function starts offered to FLIRT, and bytes of each: a set's
#: longest pattern is its 32 leading bytes, a CRC over at most 255 more, and
#: tail bytes after that.
MAX_CANDIDATES = 400_000
_MANY_STARTS = f"more places where a function may start than are tried ({MAX_CANDIDATES})"
MATCH_BYTES = 0x8000
#: Symbols read, over all the symbol tables a file names: a program with more
#: is not helped by a list of them.
MAX_SYMBOLS = 200_000
#: What reading a file's section headers and symbols may cost, whatever they
#: claim: a step is a header, a symbol, or 64 bytes of a name. A 98 KB file
#: that named one table 400 times held this child to its budget (2026-12-24).
MAX_ELF_STEPS = MAX_SYMBOLS + 65_536
MAX_ELF_SECONDS = 30
#: Of c++filt's answer: several times what all the names that are read can
#: hold. One name of 140 characters can be written as 400 MB (2026-12-31).
MAX_DEMANGLED = 64 << 20
#: Executable ranges of a program: Linux loads none with more than 64 KiB of
#: program headers, 1,170 of them. (All of them hold the file twice at most.)
MAX_CODE_RANGES = 1200
#: Lines added to the hook list for one sample.
MAX_HOOKS = 512
#: Functions listed in one program's report, and characters of their names as
#: JSON: a page takes as many entries of a list (cape_plugin/shorten.py), and
#: a job can have seventeen of these reports.
MAX_LISTED = 20_000
MAX_LISTED_CHARS = 4 << 20


@dataclass(frozen=True)
class Located:
    name: str       # as the source spelled it
    offset: int     # virtual address (ELF) or RVA (PE)
    how: str        # "symtab", "flirt:<set>", "yara:<rule>"
    #: Named by a set of Go's standard library: where the function takes its
    #: arguments, as the set says ("goabi", "goabi0"), "go" when it does not
    abi: str = ""


@dataclass
class Image:
    """What of a program the locators read."""
    kind: str                                   # "elf" or "pe"
    bits: int
    #: What a hook's offset is counted from, in the file's own addresses: the
    #: PE ImageBase; for ELF the page of the program headers, which is the one
    #: address of a running executable the tracer has without reading it (the
    #: aux vector's AT_PHDR). None: the headers are in no loaded segment, the
    #: kernel passes no AT_PHDR and nothing can be placed.
    base: Optional[int] = 0
    entry: int = 0
    #: (virtual address, file offset, bytes) of each executable range
    code: list = field(default_factory=list)
    symbols: dict = field(default_factory=dict)  # name -> virtual address
    #: (name, virtual address) of a symbol whose name another one had before it
    symbols_again: list = field(default_factory=list)
    #: Plain names the signatures gave at several addresses, and so at none (_one_place)
    several: set = field(default_factory=set)
    stripped: bool = True
    static: bool = False
    toolchain: str = ""
    compiler: str = ""                          # what the compiler wrote of itself
    sets: list = field(default_factory=list)    # signature sets tried
    rust: dict = field(default_factory=dict)    # {"commit", "version"}, what a Rust program says
    go_version: str = ""                        # "go1.21.3", when the program says
    go_table: str = ""                          # its function table's layout: "1.2", "1.16", "1.18", "1.20"
    go_set: str = ""                            # the Go signature set that named its functions (go_sets)
    #: Of a running image (sandboxd/stagehints.py): how far it is from where
    #: it was linked, and the RVAs of the bytes its loader rewrote for that
    moved: int = 0
    relocated: set = field(default_factory=set)
    #: How far from `base` a running PE image reaches (its SizeOfImage)
    extent: int = 0
    #: What of the program was not read, and which of its functions were not
    #: looked for or not hooked (leave_out); "" for none
    cut: str = ""
    _held: int = field(default=0, repr=False)       # bytes of `code` from add_code

    def leave_out(self, why: str) -> None:
        """Say `why` the program has functions with no hook that the hook list
        knows, or may have. The one way it reaches the report (`cut`, which
        cape_analysis makes a line of `incomplete`). Written here, never the
        sample's words, and each reason once."""
        if why not in self.cut.split("; "):
            self.cut = f"{self.cut}; {why}" if self.cut else why

    def add_code(self, address: int, start: int, size: int, data: bytes) -> None:
        """An executable range of the file `data`. Headers that name the same
        bytes again and again are no program's, and each would be a copy."""
        size = max(0, min(size, len(data) - start))
        if len(self.code) >= MAX_CODE_RANGES or self._held + size > 2 * len(data):
            self.leave_out("more or larger executable ranges than a program has")
            return
        self._held += size
        self.code.append((address, start, data[start:start + size]))


# --- reading the program -----------------------------------------------------

#: What a toolchain leaves in its programs, stripped or not: which language
#: wrote the code decides what a signature set can be expected to know.
_TOOLCHAINS = (
    ("go", re.compile(rb"\xff Go build ID: |\x00go\.buildinfo\x00|runtime\.gopanic")),
    ("rust", re.compile(rb"/rustc/[0-9a-f]{40}/|rust_begin_unwind|rust_panic")),
    ("nim", re.compile(rb"\x00NimMain\x00|@[a-z]+\.nim\.c\x00|nimGC_")),
    ("zig", re.compile(rb"zig_panic|\x00std\.builtin\.|__zig_")),
)


def toolchain(data: bytes) -> str:
    for name, pattern in _TOOLCHAINS:
        if pattern.search(data):
            return name
    return ""


def _as_loaded(data: bytes) -> bytes:
    """An ELF with the three bytes that say its class, byte order and machine
    as Linux takes them on x86: the machine is read little-endian, and the
    first two are not looked at. A program with 0 or a lie there runs
    (2026-12-29, Linux 6.18), and pyelftools refuses it or finds no segment."""
    if len(data) < 64:
        return data
    machine, = struct.unpack_from("<H", data, 18)
    if machine == 62:       # EM_X86_64: 64 bits by the size of its program headers, else x32
        elf_class = 2 if struct.unpack_from("<H", data, 54)[0] == 56 else 1
    elif machine in (3, 6):         # EM_386, and EM_486, which is the same to Linux
        elf_class, machine = 1, 3
    else:
        return data
    head = data[:4] + bytes((elf_class, 1)) + data[6:18] + struct.pack("<H", machine)
    return data if data.startswith(head) else head + data[len(head):]


def read_elf(path: Path, data: bytes) -> Optional[Image]:
    from elftools.elf.elffile import ELFFile

    loaded = _as_loaded(data)
    with path.open("rb") if loaded is data else io.BytesIO(loaded) as f:
        elf = ELFFile(f)
        if elf["e_machine"] not in ("EM_X86_64", "EM_386"):
            return None     # FLIRT's call scan below is x86's
        image = Image("elf", 64 if elf.elfclass == 64 else 32, entry=elf["e_entry"])
        dynamic = False
        image.base = None
        phoff = elf["e_phoff"]
        for n, segment in enumerate(elf.iter_segments()):
            if n > 0xFFFF:
                image.leave_out("more program headers than are read")
                break
            kind = segment["p_type"]
            # As load_elf_binary() works AT_PHDR out
            if (kind == "PT_LOAD" and image.base is None
                    and segment["p_offset"] <= phoff < segment["p_offset"] + segment["p_filesz"]):
                image.base = (segment["p_vaddr"] + phoff - segment["p_offset"]) & ~0xFFF
            if kind in ("PT_INTERP", "PT_DYNAMIC"):
                dynamic = True
            if kind == "PT_LOAD" and segment["p_flags"] & 1 and segment["p_filesz"]:
                image.add_code(segment["p_vaddr"], segment["p_offset"], segment["p_filesz"], data)
        image.static = not dynamic
        try:
            _read_symbols(elf, image)
        except Exception as exc:  # noqa: BLE001 - the program runs without its section headers
            image.leave_out(f"its symbol table could not be read ({type(exc).__name__})")
    return image


def _read_symbols(elf, image: Image) -> None:
    from elftools.elf.sections import SymbolTableSection

    steps, until, tables = MAX_ELF_STEPS, time.process_time() + MAX_ELF_SECONDS, set()

    def spend(name: str) -> bool:
        nonlocal steps
        steps -= 1 + len(name) // 64
        if steps < 0 or time.process_time() > until:
            image.leave_out(f"more section headers and symbols than are read ({MAX_SYMBOLS} symbols)")
            return False
        return True

    left = MAX_SYMBOLS
    for section in elf.iter_sections():
        if not spend(section.name):
            return
        if not isinstance(section, SymbolTableSection) or section.name != ".symtab":
            continue
        image.stripped = False
        table = (section["sh_offset"], section["sh_size"])
        if table in tables:
            continue        # the same symbols under another header
        tables.add(table)
        for symbol in section.iter_symbols():
            left -= 1
            if left < 0:
                image.leave_out(f"more than {MAX_SYMBOLS} symbols")
                return
            if not spend(symbol.name):
                return
            if (symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"]
                    and symbol["st_shndx"] != "SHN_UNDEF" and symbol.name):
                if image.symbols.setdefault(symbol.name, symbol["st_value"]) != symbol["st_value"]:
                    image.symbols_again.append((symbol.name, symbol["st_value"]))


def read_pe(path: Path, data: bytes) -> Optional[Image]:
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        if pe.FILE_HEADER.Machine not in (0x14C, 0x8664):
            return None
        base = pe.OPTIONAL_HEADER.ImageBase
        # Addresses as the file has them in its own code and tables: from
        # ImageBase, which the hook lines take off again
        image = Image("pe", 64 if pe.FILE_HEADER.Machine == 0x8664 else 32, base=base,
                      entry=base + pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        for section in pe.sections:
            if section.Characteristics & 0x20000000 and section.SizeOfRawData:     # MEM_EXECUTE
                image.add_code(base + section.VirtualAddress, section.PointerToRawData, section.SizeOfRawData, data)
        # A PE's own symbols are its imports, which apimon hooks where they
        # live. What is linked into it has no name left.
        image.static = True
    finally:
        pe.close()
    return image


def read_image(path: Path) -> Optional[Image]:
    data = path.read_bytes()
    if data[:4] == b"\x7fELF":
        image = read_elf(path, data)
    elif data[:2] == b"MZ":
        image = read_pe(path, data)
    else:
        return None
    if image is not None:
        image.toolchain = toolchain(data)
        # `GCC: (Buildroot 2021.11) 10.3.0`, `clang version 15.0.7`: the
        # .comment section, which strip leaves in
        said = re.search(rb"(GCC: \([^)\x00]{0,80}\) [0-9][0-9.]{2,12}|clang version [0-9][0-9.]{2,12})", data)
        image.compiler = said.group(1).decode("ascii", "replace") if said else ""
        if image.toolchain == "rust":
            # The compiler's commit, in every panic path; its release, in
            # .comment when that was left in. Either names the signature set
            # (`{rust}` in flirt-sets.txt; the commit through rust_release).
            commit = re.search(rb"/rustc/([0-9a-f]{40})/", data)
            version = re.search(rb"rustc version (\d+\.\d+\.\d+)", data)
            image.rust = {"commit": commit.group(1).decode() if commit else None,
                          "version": version.group(1).decode() if version else None}
    return image


# --- the locators ------------------------------------------------------------

def from_symbols(image: Image) -> list:
    """Every function the symbol table names, and one name at each of its
    addresses: the first is not the function because it is the first."""
    return [Located(name, address, "symtab") for name, address in (*image.symbols.items(), *image.symbols_again)]


# Go keeps a table of every function for its own stack traces and garbage
# collector, and `strip` cannot take it: the runtime reads it. Name and
# address of everything in the program, its own code included.
#
#   magic        Go          functions are              names are at
#   0xFFFFFFFB   1.2-1.15    (pc, offset) words         table + nameoff
#   0xFFFFFFFA   1.16-1.17   (pc, offset) words         table + funcnametab + nameoff
#   0xFFFFFFF0   1.18-1.19   (pc - text, offset) u32    the same
#   0xFFFFFFF1   1.20-       the same                   the same
#
# Before Go 1.2 (2013) the table was another format; such a program is left
# to the signatures.
_GO_TABLES = {b"\xfb\xff\xff\xff": "1.2", b"\xfa\xff\xff\xff": "1.16",
              b"\xf0\xff\xff\xff": "1.18", b"\xf1\xff\xff\xff": "1.20"}
_GO_VERSION = re.compile(rb"go1\.\d{1,3}(?:\.\d{1,3}|rc\d{1,2}|beta\d{1,2})?")
MAX_GO_FUNCTIONS = 2_000_000
#: Tables that begin as one and are then not: each can be read to its end
MAX_GO_TABLES = 4


def go_version(data: bytes) -> str:
    """What the toolchain called itself. Go 1.18 on writes it in the build
    information; before that it is a string among the others, and the one
    said most often is taken."""
    at = data.find(b"\xff Go buildinf:")
    if at != -1 and len(data) > at + 34 and data[at + 15] & 2:
        size = data[at + 32]
        said = data[at + 33:at + 33 + size]
        if size < 0x80 and _GO_VERSION.fullmatch(said):
            return said.decode()
    count: dict = {}
    for said in _GO_VERSION.findall(data):
        count[said] = count.get(said, 0) + 1
    return max(count, key=count.get).decode() if count else ""


def _inside(spans: list) -> Callable[[int], bool]:
    """Whether an address is in one of `spans`, found without a look at each:
    how many there are is the sample's to say."""
    starts: list = []
    ends: list = []
    for a, b in sorted(spans):
        if ends and a <= ends[-1]:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)

    def inside(address: int) -> bool:
        i = bisect_right(starts, address)
        return i > 0 and address < ends[i - 1]
    return inside


def _go_functions(data: bytes, at: int, layout: str, spans: list,
                  said: Callable[[str], None] = lambda why: None) -> Optional[dict]:
    """address -> name from the table at `at`, None for bytes that only look
    like one. `said`: told when the names were not all read."""
    if data[at + 4:at + 6] != b"\0\0" or data[at + 6] not in (1, 2, 4) or data[at + 7] not in (4, 8):
        return None
    size = data[at + 7]
    word = "<Q" if size == 8 else "<I"

    def header(n: int) -> int:
        return struct.unpack_from(word, data, at + 8 + n * size)[0]

    def name_at(start: int) -> str:
        end = data.find(b"\0", start, start + 512)
        return data[start:end].decode("utf-8", "replace") if end > start else ""

    inside_code = _inside(spans)
    count = header(0)
    if not 0 < count <= MAX_GO_FUNCTIONS:
        return None
    text = 0
    if layout == "1.2":
        table, names = at + 8 + size, at
        records = at
    elif layout == "1.16":
        names, table = at + header(2), at + header(6)
        records = table
    else:
        # runtime.text, which a position-independent program may have left
        # to a relocation: the code's start then
        text, names, table = header(2), at + header(3), at + header(7)
        if not inside_code(text):
            text = min((a for a, _ in spans), default=0)
        records = table
    found: dict = {}
    inside = 0
    # Go's linker writes a name once. Names longer together than the file are
    # one place read again and again, 500 bytes for each entry of 8
    room = len(data)
    for i in range(count):
        if layout in ("1.2", "1.16"):
            entry, offset = struct.unpack_from(word[0] + word[1] * 2, data, table + 2 * size * i)
            name_offset = struct.unpack_from("<i", data, records + offset + size)[0]
        else:
            entry, offset = struct.unpack_from("<II", data, table + 8 * i)
            entry += text
            name_offset = struct.unpack_from("<i", data, records + offset + 4)[0]
        name = name_at(names + name_offset) if name_offset >= 0 else ""
        room -= len(name)
        if room < 0:
            said("the names in its Go function table are longer together than the file, and were not all read")
            break
        if name and inside_code(entry):
            inside += 1
            found.setdefault(entry, name)
        # a table is believed when its first functions are code with names
        if i == 63 and inside < 48:
            return None
    return found if inside >= min(count, 64) * 3 // 4 else None


def from_gopclntab(image: Image, data: bytes) -> list:
    spans = [(va, va + len(code)) for va, _, code in image.code]
    torn = 0
    for magic, layout in _GO_TABLES.items():
        at = data.find(magic)
        while at != -1:
            try:
                found = _go_functions(data, at, layout, spans, image.leave_out)
            except (struct.error, IndexError):
                found = None
                torn += 1
            if torn >= MAX_GO_TABLES:
                image.leave_out("more torn Go function tables than are read")
                return []
            if found:
                image.go_table = layout
                image.go_version = go_version(data)
                return [Located(name, address, "gopclntab") for address, name in sorted(found.items())]
            at = data.find(magic, at + 1)
    return []


def go_abi(image: Image) -> str:
    """The hook-list marker for where this program's Go functions take their
    arguments: "goabi" (registers), "goabi0" (the stack), "" when the program
    does not say which. Registers came with Go 1.17, on amd64 only."""
    if image.bits == 32 or image.go_table == "1.2":
        return "goabi0"
    if image.go_table in ("1.18", "1.20"):
        return "goabi"
    said = re.match(r"go1\.(\d+)", image.go_version)      # the 1.16 table: Go 1.16 or 1.17
    if not said:
        return ""
    return "goabi" if int(said.group(1)) >= 17 else "goabi0"


def call_targets(image: Image) -> list:
    """Addresses the code calls: where functions start, for a program with no
    table of them. Every `call rel32` and `jmp rel32` whose target lies in
    executable code, and the entry point. A byte E8 that is no call gives a
    target that is no function, which no signature then matches."""
    spans = [(va, va + len(code)) for va, _, code in image.code]
    inside = _inside(spans)
    found = set()
    if inside(image.entry):
        found.add(image.entry)
    mask = (1 << image.bits) - 1
    for va, _, code in image.code:
        # call rel32, and jmp rel32: a tail call is how a wrapper reaches the
        # function that does the work
        for opcode in (b"\xe8", b"\xe9"):
            at = code.find(opcode)
            while at != -1 and at + 5 <= len(code):
                target = (va + at + 5 + struct.unpack_from("<i", code, at + 1)[0]) & mask
                if inside(target) and target not in found:
                    if len(found) >= MAX_CANDIDATES:
                        image.leave_out(_MANY_STARTS)
                        return sorted(found)
                    found.add(target)
                at = code.find(opcode, at + 1)
    return sorted(found)


# --- which signature sets ----------------------------------------------------
#
# Hex-Rays' bundle is 4,500 sets, 1.8 GB, most of them for processors and
# systems no sample here is; and a set for another build of a library names
# nothing, or wrongly. So a program is matched against what flirt-sets.txt
# names for its kind and no more: each line says for which programs, and
# which sets (its header has the grammar).

#: The list's word for each kind of program
SYSTEMS = {"elf": "linux", "pe": "windows"}
#: image.toolchain's values, "" spelled "c": C, C++, anything not recognised
TOOLCHAINS = frozenset(("c", "go", "rust", "nim", "zig"))
#: A set of Go's standard library: where what it names takes its arguments
GO_ABIS = frozenset(("goabi", "goabi0", "go"))
#: What a set is read from, in the order one is taken
SET_FILES = (".sig", ".pat.gz", ".pat")
#: In a line's set: the Rust release that built the sample (rust_release)
RUST_RELEASE = "{rust}"
#: Commit and release of every Rust release, beside the sets
#: (scripts/install-ida-flirt.py)
RUST_RELEASES = "rust-releases.txt"
_RUST_VERSION = re.compile(r"^\d+\.\d+\.\d+$")


@dataclass(frozen=True)
class SetLine:
    """A line of flirt-sets.txt."""
    number: int
    systems: frozenset
    bits: frozenset
    toolchains: frozenset
    pattern: str            # a glob under the FLIRT directory, no extension
    abi: str = ""           # Go's standard library's sets only (GO_ABIS)


class SignatureSet(NamedTuple):
    name: str               # its file's name, without the extension
    matcher: object         # flirt.FlirtMatcher
    abi: str = ""           # its line's
    path: Optional[Path] = None
    line: int = 0           # the line that chose it


def _choice(field: str, allowed: frozenset, number: int) -> frozenset:
    chosen = frozenset(allowed if field == "*" else field.split(","))
    if not chosen or not chosen <= allowed:
        raise ValueError(f"flirt-sets line {number}: {field!r} is not one of {', '.join(sorted(map(str, allowed)))}")
    return chosen


def flirt_sets(text: str) -> list:
    """The lines of a set list. A line that is not one raises ValueError,
    naming it: the list is the project's, and a mistake in it is to be seen
    at the first sample rather than load nothing, silently, for ever."""
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        fields = raw.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) not in (4, 5):
            raise ValueError(f"flirt-sets line {number}: {raw.strip()!r} is not `os bits toolchains set [convention]`")
        systems = _choice(fields[0], frozenset(SYSTEMS.values()), number)
        bits = frozenset(int(b) for b in _choice(fields[1], frozenset(("32", "64")), number))
        toolchains = _choice(fields[2], TOOLCHAINS, number)
        pattern, abi = fields[3], fields[4] if len(fields) == 5 else ""
        parts = pattern.split("/")
        if (pattern.startswith("/") or ".." in parts or "" in parts
                or "{" in pattern.replace(RUST_RELEASE, "") or "}" in pattern.replace(RUST_RELEASE, "")):
            raise ValueError(f"flirt-sets line {number}: {pattern!r} is not a glob under the FLIRT directory")
        if RUST_RELEASE in pattern and toolchains != {"rust"}:
            raise ValueError(f"flirt-sets line {number}: {RUST_RELEASE} is for Rust's lines alone")
        # Go's sets are tried only where Go's table names nothing (go_sets):
        # a line for Go programs alone is one of them, and says where what it
        # names takes its arguments
        if (toolchains == {"go"}) != bool(abi) or (abi and abi not in GO_ABIS):
            raise ValueError(f"flirt-sets line {number}: a line for Go alone, and only one, ends in one of "
                             f"{', '.join(sorted(GO_ABIS))}")
        lines.append(SetLine(number, systems, bits, toolchains, pattern, abi))
    return lines


def name_of_set(path: Path) -> str:
    for suffix in SET_FILES:
        if path.name.endswith(suffix):
            return path.name[:-len(suffix)]
    return path.name


def rust_release(image: Image, directory: Path) -> Optional[str]:
    """The Rust release that built the program: what its .comment says, or
    its compiler's commit looked up in `rust-releases.txt`. A commit is one
    release's, so what is looked up is put beside it, for the report."""
    said = image.rust or {}
    if said.get("version"):
        return said["version"]
    table = directory / RUST_RELEASES
    if not said.get("commit") or not table.is_file():
        return None
    for line in table.read_text(errors="replace").splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == said["commit"] and _RUST_VERSION.match(fields[1]):
            image.rust["version"] = fields[1]
            return fields[1]
    return None


def selected_sets(directory: Path, image: Image, lines: list, go: bool = False) -> list:
    """[(line, [set files])] the list names for `image`, in its order; a set
    two lines name is the first one's, and of a set in two files the first
    of SET_FILES is read. `go`: the sets of Go's standard library instead of
    the others. A line with the Rust release in it is passed over when that
    is not known."""
    system, toolchain = SYSTEMS.get(image.kind), image.toolchain or "c"
    release: Optional[str] = None
    chosen, seen = [], set()        # (directory, set name)
    for line in lines:
        if (bool(line.abi) != go or system not in line.systems or image.bits not in line.bits
                or toolchain not in line.toolchains):
            continue
        pattern = line.pattern
        if RUST_RELEASE in pattern:
            release = release or rust_release(image, directory)
            if not release:
                continue
            pattern = pattern.replace(RUST_RELEASE, release)
        files = []
        for suffix in SET_FILES:
            for path in sorted(directory.glob(pattern + suffix)) if directory.is_dir() else ():
                # what macOS leaves in a zip beside each file is no set
                if ((path.parent, name_of_set(path)) in seen or not path.is_file() or path.name.startswith("._")
                        or "__MACOSX" in path.parts):
                    continue
                seen.add((path.parent, name_of_set(path)))
                files.append(path)
        if files:
            chosen.append((line, files))
    return chosen


#: Sets loaded for one sample at most, of those whose rule recognised it.
MAX_SETS = 10


def recognised_sets(rules: list, data: bytes) -> Optional[dict]:
    """set name -> how many of its rule's strings are in the sample, of the
    `rules` (`<set>.yar`, scripts/gen-flirt-pats.py) that match. None when
    there is no rule. Hex-Rays' sets have none."""
    if not rules:
        return None
    import yara_x

    compiler = yara_x.Compiler()
    for rule in rules:
        try:
            compiler.add_source(rule.read_text(), origin=str(rule))
        except Exception as exc:  # noqa: BLE001 - one bad rule is not the others'
            print(f"samplehooks: {rule}: {exc}", file=sys.stderr)
    found = {}
    for rule in yara_x.Scanner(compiler.build()).scan(data).matching_rules:
        name = dict(rule.metadata).get("flirt_set")
        if isinstance(name, str):
            found[name] = sum(1 for pattern in rule.patterns if pattern.matches)
            # A set recognised by something exact (a Rust set, by its
            # compiler's commit) is not ranked below libc's forty strings
            if dict(rule.metadata).get("flirt_exact") is True:
                found[name] += 1000
    return found


def load_signatures(directory: Path, image: Image, data: Optional[bytes] = None, go: bool = False,
                    listing: Path = FLIRT_SETS) -> list:
    """[SignatureSet] of what the list at `listing` names for `image` under
    `directory` (selected_sets), parsed, in the list's order. A set that has
    a YARA rule beside it -- one scripts/fetch-flirt-sets.py built -- is
    loaded only if the rule recognised `data`, as one of the MAX_SETS that
    matched most of their strings: a library's neighbouring versions share
    many. A set that does not parse is skipped and said.
    `go`: the sets of Go's standard library instead (go_sets)."""
    import flirt

    chosen = selected_sets(directory, image, flirt_sets(listing.read_text()) if listing.is_file() else [], go)
    rules = [r for _, files in chosen for p in files if (r := p.with_name(name_of_set(p) + ".yar")).is_file()]
    recognised = recognised_sets(rules, data) if data is not None else None
    best = set(sorted(recognised, key=lambda n: (-recognised[n], n))[:MAX_SETS]) if recognised else set()
    sets = []
    for line, files in chosen:
        for path in files:
            name = name_of_set(path)
            if recognised is not None and path.with_name(name + ".yar").is_file() and name not in best:
                continue
            try:
                raw = gzip.decompress(path.read_bytes()) if path.name.endswith(".gz") else path.read_bytes()
                parsed = (flirt.parse_sig(raw) if path.name.endswith(".sig")
                          else flirt.parse_pat(raw.decode("utf-8", "replace")))
                sets.append(SignatureSet(name, flirt.compile(parsed), line.abi, path, line.number))
            except Exception as exc:  # noqa: BLE001 - one bad set is not the others'
                print(f"samplehooks: {path}: not a signature set ({exc})", file=sys.stderr)
    return sets


def from_flirt(image: Image, sets: list, candidates: Optional[Iterable[int]] = None,
               calls: Optional[dict] = None) -> list:
    """Functions named by the signature sets (SignatureSet, or a bare
    (name, matcher)), at the candidate starts: by the first set, in their
    order, that names one.

    `calls` (a Go set's, name -> where it calls whom): two functions whose
    bytes are the same but for whom they call are told apart by whom the
    sample's function calls, once that callee is named itself -- a few
    rounds, as each settles others."""
    if not sets:
        return []
    found = []
    named: dict = {}            # address -> names, of what one signature named
    undecided = []              # (address, its bytes, set name, [names of each signature], abi)
    for target in call_targets(image) if candidates is None else candidates:
        for va, _, code in image.code:
            if va <= target < va + len(code):
                window = code[target - va:target - va + MATCH_BYTES]
                break
        else:
            continue
        for one in sets:
            set_name, matcher, abi = one[0], one[1], one[2] if len(one) > 2 else ""
            # One signature's names are aliases of one function. Two
            # signatures matching the same bytes are two functions nothing
            # here tells apart: naming it either way is a guess, so neither.
            matched = [sorted({name for name, kind, offset in signature.names
                               if offset == 0 and kind in ("public", "local") and not _COLD.search(name)})
                       for signature in matcher.match(window)]
            matched = [names for names in matched if names]
            if len({tuple(sorted({plain_name(n) for n in names})) for names in matched}) == 1:
                found += [Located(name, target, f"flirt:{set_name}", abi) for name in matched[0]]
                named[target] = set(matched[0])
                break
            if matched:
                if calls:
                    undecided.append((target, window, set_name, matched, abi))
                break       # ambiguous in this set: another set does not settle it

    def verdict(target: int, window: bytes, names) -> tuple:
        """(calls landing on the callee the set says, calls landing on
        another named function or not being calls at all, calls looked at)
        of the function at `target` under `names`. A callee nothing named
        yet says neither; nor does the stack-growth call every Go function
        makes, which is hand-written and seldom named."""
        said = next((calls[n] for n in names if n in calls), None)
        agreed = against = looked = 0
        for operand, callees in said or ():
            if any(c.startswith("runtime.morestack") for c in callees):
                continue
            looked += 1
            if operand < 1 or operand + 4 > len(window) or window[operand - 1] != 0xE8:
                against += 1
                continue
            callee = target + operand + 4 + int.from_bytes(window[operand:operand + 4], "little", signed=True)
            if callee in named:
                if named[callee] & set(callees):
                    agreed += 1
                else:
                    against += 1
        return agreed, against, looked

    def calls_check(target: int, window: bytes, names: list) -> bool:
        agreed, against, _ = verdict(target, window, names)
        return agreed > 0 and not against

    for _ in range(4):
        settled = []
        for item in undecided:
            target, window, set_name, matched, abi = item
            fits = [names for names in matched if calls_check(target, window, names)]
            if len(fits) == 1:
                found += [Located(name, target, f"flirt:{set_name}", abi) for name in fits[0]]
                named[target] = set(fits[0])
                settled.append(item)
        if not settled:
            break
        undecided = [item for item in undecided if item not in settled]
    found = _backed_by_calls(image, found, named, verdict) if calls else found
    kept = _one_place(found)
    image.several |= {plain_name(f.name) for f in found} - {plain_name(f.name) for f in kept}
    return kept


#: GCC's cold partition of a function (`fflush.cold`, `f.cold.3`): reached
#: by a jump from the function, never by a call, and in Hex-Rays' sets mostly
#: a call to abort() and a few moves, every library's alike
_COLD = re.compile(r"\.cold(?:\.\d+)?$")


def _one_place(found: list) -> list:
    """Of what the sets named, what has its name at one address only. A
    library function is in a program once: a name given to several
    functions is a shape they share, and which of them, if any, is the
    function nothing here says. Hex-Rays' sets have no record of whom a
    function calls to tell them apart (go_calls), and every release's
    shapes in one set: os.Getenv's was found at os.Stat, os.Lstat and
    os.openDir too, and a stub of glibc's set, _ZGVeN16vv___powf_finite, at
    55 places of a Rust program with no glibc in it (2026-11-23).

    A sample can have a function twice on purpose. Which of the two it calls
    is not known here either, so what the hook list loses by it is said
    (Image.several, lines_for)."""
    places: dict = {}
    for f in found:
        places.setdefault(plain_name(f.name), set()).add(f.offset)
    return [f for f in found if len(places[plain_name(f.name)]) == 1]


def _window(image: Image, target: int) -> bytes:
    for va, _, code in image.code:
        if va <= target < va + len(code):
            return code[target - va:target - va + MATCH_BYTES]
    return b""


def _backed_by_calls(image: Image, found: list, named: dict, verdict) -> list:
    """Of what a Go set named by bytes, what whom it calls bears out.

    A function that calls nothing keeps the name its bytes gave it. One
    that does keeps it only if at least one of its calls lands on the
    function the set says, named in the sample, and none on another: its
    own bytes are mostly a shape, and a wrapper's shape -- "pass the string
    to a method of a global" -- is other functions' too (job b2c2771a,
    2026-11-15: `net/http.Get` was named at a function called 300 times
    with method names, and `os.Rename` at one calling another than
    `os.rename`). A name the evidence does not reach is left off: a wrong
    one is a wrong record on every call, a missing one a call seen below."""
    verdicts = {target: verdict(target, _window(image, target), names) for target, names in named.items()}
    kept = []
    for f in found:
        agreed, against, looked = verdicts.get(f.offset, (0, 0, 0))
        if against or (looked and not agreed):
            continue
        kept.append(f)
    return kept


#: Function starts each Go set is tried on to choose between them, and the
#: names the best must give to be taken at all
GO_TRIAL = 20_000
GO_MIN_NAMED = 10


def go_starts(image: Image) -> list:
    """Where Go's functions start that nothing calls directly -- methods
    reached through an interface, functions passed as values: Go's linker
    starts every function on 32 bytes and fills the gap before it with
    INT3, so an aligned address after a 0xCC is one."""
    found = []
    for va, _, code in image.code:
        first = (-va) % 32
        for at in range(first or 32, len(code), 32):
            if code[at - 1] == 0xCC and code[at] != 0xCC:
                if len(found) >= MAX_CANDIDATES:
                    image.leave_out(_MANY_STARTS)
                    return found
                found.append(va + at)
    return found


def go_sets(image: Image, directory: Path, data: bytes = b"", listing: Path = FLIRT_SETS) -> list:
    """The functions of a Go program whose table names nothing it lists --
    garble's: its names are hashes and its table's magic random -- named by
    their bytes with the sets of Go's standard library the list names.

    Each line of the list is one choice, tried on a spread of the program's
    function starts; one that names too little is no choice, the program
    being built with none of what it names. Hex-Rays' sets are one per
    calling convention, every release in each, and a line names one. A line
    that names a set per release (scripts/fetch-flirt-sets.py --go) is the
    one of them that names most, alone: two releases' names mixed would be
    two guesses, and a function's bytes change from one release to the next."""
    sets = load_signatures(directory, image, go=True, listing=listing)
    image.sets = [one.name for one in sets]
    if not sets:
        return []
    candidates = sorted(set(call_targets(image)) | set(go_starts(image)))
    trial = candidates[::max(1, len(candidates) // GO_TRIAL)]
    used = []
    for line in dict.fromkeys(one.line for one in sets):
        scored = sorted(((len(from_flirt(image, [one], trial)), one.name, one) for one in sets if one.line == line),
                        key=lambda s: (-s[0], s[1]))
        named, _, best = scored[0]
        if named and named >= GO_MIN_NAMED * len(trial) // max(1, GO_TRIAL):
            used.append(best)
    image.several.clear()       # of the trial, on a part of the program
    if not used:
        return []
    image.go_set = ", ".join(one.name for one in used)
    # No table, so what the strings say (go_version): where Go's functions
    # take their arguments is the set's to say, and this the report's
    image.go_version = image.go_version or go_version(data)
    calls: dict = {}
    for one in used:
        calls.update(go_calls(one))
    return from_flirt(image, used, candidates, calls)


def go_calls(found: SignatureSet) -> dict:
    """A Go set's record of whom each of its functions calls, beside it
    (`<set>.calls.json.gz`, gen-flirt-pats.outbound_calls); {} without, as
    Hex-Rays' sets are."""
    path = found.path.with_name(found.name + ".calls.json.gz") if found.path else None
    if path is None or not path.is_file():
        return {}
    try:
        return json.loads(gzip.decompress(path.read_bytes()))
    except (OSError, ValueError, EOFError) as exc:
        print(f"samplehooks: {path}: {exc}", file=sys.stderr)
        return {}


def from_yara(image: Image, data: bytes, directory: Path) -> list:
    """Functions named by a code signature: a rule with `meta: hook = "name"`
    names the function at the address its first string matched. `data` is
    what `image.code`'s offsets count in."""
    rules = sorted(directory.rglob("*.yar")) + sorted(directory.rglob("*.yara")) if directory.is_dir() else []
    if not rules:
        return []
    import yara_x

    compiler = yara_x.Compiler()
    for rule in rules:
        try:
            compiler.add_source(rule.read_text(), origin=str(rule))
        except Exception as exc:  # noqa: BLE001 - one bad rule file is not the others'
            print(f"samplehooks: {rule}: {exc}", file=sys.stderr)
    found = []
    for rule in yara_x.Scanner(compiler.build()).scan(data).matching_rules:
        hook = dict(rule.metadata).get("hook")
        offsets = sorted(m.offset for pattern in rule.patterns for m in pattern.matches)
        if not isinstance(hook, str) or not offsets:
            continue
        for va, start, code in image.code:
            if start <= offsets[0] < start + len(code):
                found.append(Located(hook, va + offsets[0] - start, f"yara:{rule.identifier}"))
    return found


def begins_as_program(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(4).startswith((b"\x7fELF", b"MZ"))


def locate(path: Path, flirt_dir: Path = FLIRT_DIR,
           yara_dir: Path = CODE_SIGNATURES_DIR, listing: Path = FLIRT_SETS) -> tuple:
    """(image, located) of a program; (None, []) for what is not one."""
    image = read_image(path)
    if image is None:
        return None, []
    return image, locate_in(image, path.read_bytes(), flirt_dir, yara_dir, listing)


def locate_in(image: Image, data: bytes, flirt_dir: Path = FLIRT_DIR,
              yara_dir: Path = CODE_SIGNATURES_DIR, listing: Path = FLIRT_SETS) -> list:
    """What every locator finds in an image that is read already: a file's,
    or a running program's memory (sandboxd/stagehints.py). `data` is the
    bytes `image.code`'s offsets count in; `listing`, which signature sets
    under `flirt_dir` it is matched against."""
    go_tried: list = []
    go: list = []
    if image.toolchain == "go":
        go = from_gopclntab(image, data)
        if not image.go_table:
            # No table read: garble's, or one torn by a packer
            go = go_sets(image, flirt_dir, data, listing)
            go_tried = image.sets
    # The symbol table is the sample's to write, and its program runs without:
    # a name in it takes no other name from its address. Go's own table says
    # the same names, and what they are (sample_lines); of an address it has,
    # no C library's function starts there.
    located = _with(go, from_symbols(image))
    in_go = {found.offset for found in go}
    sets = load_signatures(flirt_dir, image, data, listing=listing)
    image.sets = [one.name for one in sets] + go_tried
    starts = [at for at in call_targets(image) if at not in in_go] if sets else []
    located = _with(located, from_flirt(image, sets, starts))
    located += from_yara(image, data, yara_dir)
    return located


def _with(located: list, more: list) -> list:
    """`located`, and those of `more` that say another name of their address."""
    have = {(found.offset, plain_name(found.name)) for found in located}
    return located + [found for found in more if (found.offset, plain_name(found.name)) not in have]


# --- the hook list -----------------------------------------------------------

#: How a hook list is read and written. The tracer compares bytes, and a path of
#: Linux is bytes: those that are no UTF-8 are kept as they are.
LIST_TEXT = {"encoding": "utf-8", "errors": "surrogateescape"}


def trace_record(line: bytes) -> Optional[dict]:
    """A line of the trace; None for what is no record. DRAKVUF prints a path
    with the bytes the guest gave it, which need not be UTF-8: kept as in
    LIST_TEXT, and as os.fsencode gives them to a child."""
    try:
        record = json.loads(line.decode(**LIST_TEXT))
    except (ValueError, RecursionError):
        return None
    return record if isinstance(record, dict) else None


#: A library's name for a function and the name the hook list has it under:
#: glibc's `__libc_connect`, `__GI_memcpy`, `__send`, a compiler's leading
#: underscore, a symbol version.
_DECORATION = re.compile(r"^(?:__GI_|__libc_|__|_)+")


def plain_name(name: str) -> str:
    return _DECORATION.sub("", name.split("@", 1)[0])


def static_hooks(text: str) -> dict:
    """function name -> the rest of its line from the action on
    (`log,Fd:int,...`), for every by-name line of a hook list. The first line
    of a name is the one kept, as the tracer's own loader keeps every one."""
    known: dict = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(",")
        i = 2
        while i < len(fields) and fields[i] not in ("log", "log+stack"):
            if fields[i] == "clsid":
                i += 2
            elif fields[i] == "no-retval":
                i += 1
            else:
                i = len(fields)     # an offset: a line by address names no function
        if i < len(fields):
            known.setdefault(fields[1], ",".join(fields[2:]))
    return known


#: A module pattern the grammar and both loaders can carry: fields are cut at
#: commas, a line is a line to whoever reads the list, and one that begins with
#: `#` is a comment.
_MODULE_OK = re.compile(r"[^,#\s\x00-\x1f\x7f][^,\x00-\x1f\x7f]*")


def go_hooks(text: str) -> dict:
    """Go function -> the rest of its line (`goabi,log,Network:...`) from the
    list of Go functions, whose lines are a hook list's with `go` for a module."""
    known: dict = {}
    for line in text.splitlines():
        fields = line.strip().split(",")
        if len(fields) >= 4 and fields[0] == "go" and fields[2] in ("goabi", "goabi0"):
            known.setdefault(fields[1], ",".join(fields[2:]))
    return known


def ida_go_name(name: str) -> str:
    """A Go function's name as Hex-Rays' sets spell it, an IDA name having
    no `/`, `(` or `*`: `net/http.(*Client).Do` is `net_http._ptr_Client.Do`."""
    return re.sub(r"\(\*([^)]*)\)", r"_ptr_\1", name).replace("/", "_")


def rust_hooks(text: str) -> dict:
    """Demangled Rust path -> safe hook action, never a Rust ABI guess.

    The `rust` pseudo-module in the template is replaced with the sample's
    actual module and the located function's address at emission time.
    """
    hooks = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(",")
        if (len(parts) != 4 or parts[0] != "rust"
                or parts[2:] != ["no-retval", "log"]
                or not parts[1].startswith("std::")
                or not _MODULE_OK.fullmatch(parts[1])):
            raise ValueError(f"invalid rust_hooks.txt entry: {line!r}")
        if parts[1] in hooks:
            raise ValueError(f"duplicate rust_hooks.txt entry: {parts[1]}")
        hooks[parts[1]] = "no-retval,log"
    return hooks


# Keep these reexport aliases explicit; a suffix-only lookup could confuse
# different Rust types or trait methods sharing a method name.
_RUST_PUBLIC_TYPES = {
    "std::net::tcp::TcpStream": "std::net::TcpStream",
    "std::net::tcp::TcpListener": "std::net::TcpListener",
    "std::net::udp::UdpSocket": "std::net::UdpSocket",
}


def _rust_hook_path(decoded: str) -> str:
    """Normalize Rust demangler output for allowlist comparison."""
    decoded = re.sub(r"\[[0-9a-fA-F]{8,}\]", "", decoded)
    decoded = re.sub(r"::h[0-9a-fA-F]{16,}$", "", decoded)

    # Rust v0 inherent methods are demangled as `<Type>::method`, not
    # `Type::method`. Trait impls (`<Type as Trait>::method`) must NOT be
    # treated as inherent methods.
    if decoded.startswith("<") and ">::" in decoded:
        ty, sep, method = decoded[1:].partition(">::")
        if (sep and ty.startswith("std::") and " as " not in ty
                and not any(c in ty for c in "<>") and method):
            decoded = ty + "::" + method

    for internal, public in _RUST_PUBLIC_TYPES.items():
        if decoded.startswith(internal + "::"):
            return public + decoded[len(internal):]
    return decoded


def _demangle(filt: str, names: str) -> proc.Completed:
    """c++filt's answer to `names`, a line each."""
    child = proc.spawn([filt, "--format=rust"], capture=True, stdin=names.encode("utf-8", "replace"),
                       keep_first=MAX_DEMANGLED)
    try:
        return child.wait(timeout=15)
    finally:
        # Interrupted, by whoever ends this process at its time limit: that
        # signal is for this process's group, and c++filt has its own
        if child.running():
            child.stop(grace=0)


def _rust_paths(located: list, hooks: dict, said: Callable[[str], None] = lambda why: None) -> dict:
    """Raw Rust symbol -> allowlisted demangled path (or none).

    Rust v0 mangling isn't equivalent to removing an `_ZN` prefix. Binutils'
    Rust demangler handles both v0 and legacy symbols. If it isn't installed,
    or fails, accept already-demangled paths only; never guess a mangled
    symbol's name. `said`: told of that.
    """
    raw = sorted({f.name for f in located
                  if f.name.startswith(("__R", "__ZN", "_R", "R", "_ZN", "ZN", "std::"))
                  # A line each to c++filt and back. No compiler writes these
                  and not re.search(r"[\x00-\x1f\x7f]", f.name)
                  and len(f.name) < 4096})
    if not raw:
        return {}
    demangled, why = raw, ""
    filt = shutil.which("c++filt")
    if filt is None:
        why = "c++filt is not installed"
    else:
        try:
            done = _demangle(filt, "\n".join(n[1:] if n.startswith(("__R", "__ZN"))
                                             else n for n in raw) + "\n")
            rows = done.stdout.removesuffix("\n").split("\n")
            if not done.ok:
                # subprocess's names for them, which reports have had since 2026-12-30
                why = "c++filt: " + ("TimeoutExpired" if done.timed_out else "CalledProcessError")
            elif done.complete and len(rows) == len(raw):
                demangled = rows
            else:
                why = "c++filt gave another number of names"
        except (OSError, ValueError) as exc:
            why = f"c++filt: {type(exc).__name__}"
    if why and not all(name.startswith("std::") for name in raw):
        said(f"its Rust names could not be read, and none of Rust's functions is hooked ({why})")
    result = {}
    for symbol, decoded in zip(raw, demangled):
        decoded = _rust_hook_path(decoded)
        # Generic monomorphizations may be `std::fs::read::<&str>`; do not
        # mistake `read_dir` for `read` or match a different method by prefix.
        if decoded in hooks:
            result[symbol] = decoded
        else:
            for path in hooks:
                if decoded.startswith(path + "::<") or decoded.startswith(path + "<"):
                    result[symbol] = path
                    break
    return result


def sample_lines(located: list, known: dict, module: str, base: Optional[int] = 0,
                 go: Optional[dict] = None, abi: str = "", when=None,
                 rust: Optional[dict] = None, said: Callable[[str], None] = lambda why: None) -> list:
    """The hook-list lines for what was located and the list knows, one per
    address. [] for a module name the list cannot spell, and for an image
    with no base to count from. A Go function's line says where its arguments
    are: as the set that named it says (Located.abi), else `abi` (go_abi());
    with no saying, the call is logged bare.

    `rust`: Rust hook templates, selected only when the caller established
    this is a Rust sample. Rust arguments and return values are not decoded.

    `when`: for code that is not in the file (stagehints). Called with a
    function's address, it gives the line's `when:<hex>` marker -- the bytes
    the tracer waits to see there before it places the hook -- or "" for a
    function that gets no line.

    `said`: told of what gets another line than it might, or none.

    Of two names of one address the one its code was recognised by is taken:
    the other is what the sample's symbol table says. Of the 6,300 functions
    the signatures named in three ordinary static programs with symbols, none
    had one name of the list by its code and another by its symbol (2026-12-29)."""
    if base is None or not _MODULE_OK.fullmatch(module):
        return []
    rows, places, seen, disputed, unlike = [], {}, {}, set(), 0
    rust_names = _rust_paths(located, rust, said) if rust else {}
    go = go or {}
    go_spelled = {ida_go_name(name): name for name in go}

    def first(found: Located) -> tuple:
        return found.offset, found.name not in rust_names, found.how == "symtab", found.name
    for found in sorted(located, key=first):
        offset = found.offset - base
        # Code a program unpacks may lie below where it was loaded (UPX puts
        # it at 0x400000, under the packed file): counted backwards, as the
        # tracer's 64-bit sum of base and offset wraps to it
        if when is not None and offset < 0:
            offset &= (1 << 64) - 1
        if offset <= 0:
            continue
        if offset in seen:
            if found.how == "symtab" != seen[offset] and (found.name in known or plain_name(found.name) in known):
                disputed.add(offset)
            continue
        if found.how == "gopclntab" or found.abi:
            name = found.name if found.name in go else ""
            if not name and found.abi:
                # Hex-Rays' spelling of it: the line has Go's own
                name = go_spelled.get(found.name, "")
            if not name:
                continue
            marker, rest = go[name].split(",", 1)
            # a function written in assembly is on the stack in every version
            if marker != "goabi0":
                marker = found.abi if found.abi in ("goabi", "goabi0") else abi
            rest = f"{marker},{rest}" if marker else "no-retval,log"
        elif found.name in rust_names:
            name = rust_names[found.name]
            rest = rust[name]
        else:
            name = found.name if found.name in known else plain_name(found.name)
            if name not in known:
                continue
            rest = known[name]
        if when is not None and places.get(name, 0) < MAX_HOOKS:
            waits = when(found.offset)
            if not waits:
                unlike += 1
                continue
            rest = f"{waits},{rest}"
        seen[offset] = found.how
        places[name] = places.get(name, 0) + 1
        rows.append((places[name], len(rows), name, offset, rest))
    if len(rows) > MAX_HOOKS:
        said(f"more functions the hook list knows than are hooked ({MAX_HOOKS}): {len(rows) - MAX_HOOKS} more")
        # One place of every name before a second of any: a thousand symbols
        # called memcpy do not take the hook from the one called connect
        rows = sorted(sorted(rows)[:MAX_HOOKS], key=lambda row: row[1])
    lines = [f"{module},{name},{offset:x},{rest}" for _, _, name, offset, rest in rows]
    if unlike:
        said(f"functions with too few bytes that are the same in every run for a hook to wait for: {unlike}")
    if disputed:
        said("functions that its symbol table calls another function of the hook list than their code is, "
             f"hooked as what their code is: {len(disputed)}")
    return lines


def module_name(image: Image, guest_path: str) -> str:
    """How the tracer knows the sample's image. Windows names a mapped file
    from the root of its volume, with no drive; Linux has the path as it is.

    Both tracers take a module for the end of a path, from a separator on: with
    the separator it begins with, it is the whole path and no other file's end.
    Without it, `C:\\System32\\kernel32.dll` was the guest's own kernel32.dll
    too, hooked at offsets of the sample's choice."""
    if image.kind == "pe":
        # `C:\\x`, and the kernel's names for the same file, as fileextractor
        # has them: `\\Device\\HarddiskVolume2\\x`, `\\??\\C:\\x`
        return re.sub(r"^(?:\\\?\?\\)?(?:[A-Za-z]:|\\Device\\HarddiskVolume\d+)?\\+", r"\\", guest_path)
    return guest_path


def lines_for(image: Image, located: list, known: dict, guest_path: str, go: Optional[dict] = None,
              rust: Optional[dict] = None, when=None) -> list:
    """sample_lines() for the program at `guest_path`. What it has none for is
    said (Image.leave_out)."""
    module, why = module_name(image, guest_path), ""
    if not module.startswith(("/", "\\")):
        # The extractor names a file by what it could read of its path, and a
        # part of a path is other files' as well
        why = "its whole path is not known"
    elif not _MODULE_OK.fullmatch(module):
        why = "its path has a comma or a control character, which no line of the hook list can hold"
    elif image.base is None:
        why = "its headers do not say where it is loaded"
    if image.toolchain == "go" and not (image.go_table or image.go_set):
        image.leave_out("it says that it is a Go program, and none of Go's functions was found in it")

    def lines(located: list, module: str, said: Callable[[str], None] = lambda _: None) -> list:
        return sample_lines(located, known, module, image.base or 0, go, go_abi(image), when, rust, said)
    # A symbol can have any address. What has no code at all, an object file
    # or a kernel's module, is no program and loses nothing
    inside = _inside([(va, va + len(code)) for va, _, code in image.code])
    away = [found for found in located if not inside(found.offset)] if image.code else []
    if lost := lines(away, "/"):
        image.leave_out(f"functions the hook list knows, not hooked because its symbol table has them where it has no code: {len(lost)}")
    located = [found for found in located if inside(found.offset)]
    if not why:
        hooked = lines(located, module, image.leave_out)
        listed = {plain_name(name) for name in (*known, *map(ida_go_name, go or {}))}
        if lost := sorted(image.several & listed - {plain_name(line.split(",")[1]) for line in hooked}):
            image.leave_out("functions the hook list knows, each recognised at several places and hooked at none: "
                            + ", ".join(lost[:5]) + (f" and {len(lost) - 5} more" if len(lost) > 5 else ""))
        return hooked
    if lost := lines(located, "/"):
        image.leave_out(f"functions the hook list knows, none of them hooked because {why}: {len(lost)}")
    return []


def append_list(lines: list, out: Path, what: str) -> list:
    """Add lines the list does not have to its end; the ones added. The list
    is replaced by rename and only ever grows after what it held: DRAKVUF
    reads what was added from where it had read to (hook_list_tail)."""
    text = out.read_text(**LIST_TEXT)
    have = set(text.split("\n"))
    new = [line for line in lines if line not in have]
    if new:
        text = text if text.endswith("\n") else text + "\n"
        text += f"\n# {what}\n" + "\n".join(new) + "\n"
        tmp = out.with_name(out.name + ".tmp")
        tmp.write_text(text, **LIST_TEXT)
        os.replace(tmp, out)
    return new


#: A line sandboxd/stagehints.py writes, and nothing else: by offset, waiting
#: for its code. What is read back may have been through the object store.
_HINT = re.compile(_MODULE_OK.pattern + r",[\x20-\x2b\x2d-\x7e]+,[0-9a-f]{1,16},when:(?:[0-9a-f]{2}|\?\?){1,32},[\x20-\x7e]+")


def hint_lines(text: str) -> list:
    """The lines of a hints file the tracer's list can take, MAX_HOOKS at
    most: one that is not a hint would stop DRAKVUF at its start."""
    return [line for line in text.split("\n") if _HINT.fullmatch(line)][:MAX_HOOKS]


def write_list(static_text: str, lines: list, out: Path, hints: str = "") -> None:
    """The static list with the sample's lines after it, written beside `out`
    and renamed over it: the tracer reads either the list before or this one.
    `hints`: the lines a first run's memory gave (sandboxd/stagehints.py)."""
    text = static_text if static_text.endswith("\n") else static_text + "\n"
    if lines:
        text += "\n# The sample's own functions, located before the run (sandboxd/samplehooks.py)\n"
        text += "\n".join(lines) + "\n"
    if hint_lines(hints):
        text += "\n# Located in the first run's memory (sandboxd/stagehints.py)\n"
        text += "\n".join(hint_lines(hints)) + "\n"
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(text, **LIST_TEXT)
    os.replace(tmp, out)


def _listed(located: list, hooked: set) -> list:
    """The functions a report lists, in the order of their addresses: all, or
    those that are hooked and then the first of the others."""
    kept, room = [], MAX_LISTED_CHARS
    for found in sorted(located, key=lambda f: (f.offset not in hooked, f.offset)):
        room -= len(json.dumps(found.name))
        if room < 0 or len(kept) == MAX_LISTED:
            break
        kept.append(found)
    return sorted(kept, key=lambda f: f.offset)


def report(image: Optional[Image], located: list, lines: list) -> dict:
    """What the job's report says of it (`static.located`)."""
    if image is None:
        return {"analysed": False}
    hooked = {int(line.split(",")[2], 16) + (image.base or 0) for line in lines}
    listed = _listed(located, hooked)
    if len(listed) < len(located):
        image.leave_out(f"functions found in it that the report does not list: {len(located) - len(listed)}")
    by_how: dict = {}
    for found in located:
        by_how[found.how.split(":", 1)[0]] = by_how.get(found.how.split(":", 1)[0], 0) + 1
    return {
        "analysed": True, "format": image.kind, "bits": image.bits, "static": image.static,
        "stripped": image.stripped, "toolchain": image.toolchain or None,
        "compiler": image.compiler or None, "signature_sets": image.sets,
        "rust": image.rust or None,
        "go": {"version": image.go_version or None, "table": image.go_table or None,
               "signature_set": image.go_set or None,
               "arguments": go_abi(image) or None} if image.go_table or image.go_set else None,
        "found": by_how, "hooked": len(lines), "cut": image.cut or None,
        "functions": [{"name": f.name, "address": f.offset, "how": f.how, "hooked": f.offset in hooked}
                      for f in listed],
    }


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(prog="python -m sandboxd.samplehooks")
    p.add_argument("sample", type=Path)
    p.add_argument("--guest-path", required=True, help="the sample's path in the guest: the list's module")
    p.add_argument("--static", type=Path, required=True, help="the hook list every job gets")
    p.add_argument("--out", type=Path, help="the list for this job")
    p.add_argument("--append-to", type=Path,
                   help="a job's list that is in use: add this program's lines to its end "
                        "(what the sample dropped, sandboxd/stagehooks.py)")
    p.add_argument("--json", type=Path, help="what was found, for the report")
    p.add_argument("--flirt", type=Path, default=FLIRT_DIR)
    p.add_argument("--flirt-sets", type=Path, default=FLIRT_SETS,
                   help="which sets under --flirt a program is matched against")
    p.add_argument("--code-signatures", type=Path, default=CODE_SIGNATURES_DIR)
    p.add_argument("--go-hooks", type=Path, default=GO_HOOKS)
    p.add_argument("--rust-hooks", type=Path, default=RUST_HOOKS)
    p.add_argument("--also", type=Path, action="append", default=[],
                   help="a list made for this deployment, added to the job's when it exists "
                        "(profiles/hooks-dotnet.txt, from scripts/dotnet-index.py)")
    p.add_argument("--hints", type=Path,
                   help="lines from a first run's memory, added to --out when the file exists "
                        "(sandboxd/stagehints.py)")
    p.add_argument("--max-mib", type=int, default=1024, help="RLIMIT_DATA in MiB; 0 sets no limit")
    args = p.parse_args(argv)
    if args.max_mib > 0:
        limit = args.max_mib << 20
        resource.setrlimit(resource.RLIMIT_DATA, (limit, limit))

    static_text = args.static.read_text(**LIST_TEXT)
    for also in args.also:
        if also.is_file():
            static_text = static_text.rstrip("\n") + f"\n\n# {also.name}\n" + also.read_text()
    image, located, lines, failed = None, [], [], ""
    try:
        image = read_image(args.sample)
        if image is not None:
            located = locate_in(image, args.sample.read_bytes(), args.flirt, args.code_signatures, args.flirt_sets)
            go = (go_hooks(args.go_hooks.read_text())
                  if (image.go_table or image.go_set) and args.go_hooks.is_file() else {})
            rust = (rust_hooks(args.rust_hooks.read_text())
                    if image.toolchain == "rust" and args.rust_hooks.is_file() else {})
            lines = lines_for(image, located, static_hooks(static_text), args.guest_path, go, rust)
    except Exception as exc:  # noqa: BLE001 - a program no parser reads gets the static list
        print(f"samplehooks: {args.sample.name}: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
        if isinstance(exc, MemoryError):
            failed = f"reading the program took more than {args.max_mib} MiB"
        elif image is not None:
            failed = f"the search failed ({type(exc).__name__})"
        elif begins_as_program(args.sample):
            # What a parser refuses may run all the same
            failed = f"it begins as a program and could not be read as one ({type(exc).__name__})"
        image, located, lines = None, [], []
    if args.append_to:
        # no line end reaches the comment: a name with one got no lines
        lines = append_list(lines, args.append_to, f"Dropped during the run: {args.guest_path}") if lines else []
    elif args.out:
        hints = args.hints.read_text(**LIST_TEXT) if args.hints and args.hints.is_file() else ""
        write_list(static_text, lines, args.out, hints)
    else:
        p.error("one of --out and --append-to")
    if args.json:
        found = report(image, located, lines)
        args.json.write_text(json.dumps({**found, "cut": failed} if failed else found))
    print(f"samplehooks: {len(located)} functions located, {len(lines)} hooked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
