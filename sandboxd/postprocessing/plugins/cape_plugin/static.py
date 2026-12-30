"""The sample itself: `results["target"]["file"]`, as CAPE's static pass
fills it -- hashes, type, YARA, and for a PE the header fields signatures
read.

The PE part follows CAPEv2 lib/cuckoo/common/integrations/parse_pe.py
(c7f57d04) in the names and formats of what it emits, with pefile alone:
`sections` (the most-read field: the packer signatures), `imports`,
`exports`, `versioninfo`, `overlay`, `imphash`, `timestamp`, `entrypoint`,
`imagebase`, `osversion`, `pdbpath`, `icon_fuzzy` (icon.py). Not ported: the Authenticode signers
(`digital_signers` is an empty list, which reads as "unsigned" -- KNOWN GAP,
which `incomplete` says of a file that has a signature),
PEiD signatures, resources, the other icon fields, the two checksums, and the data
directories (`dirents`): without them `pe_deep_entrypoint` cannot tell a .NET
program, whose entry point is always at the end of its code, and
`pe_tls_callbacks` never matches -- KNOWN GAP.

**An ELF** (`elf_info`, added 2026-11-14) follows CAPEv2's
lib/cuckoo/common/integrations/parse_elf.py in its names: `file_header`,
`section_headers`, `program_headers`, `dynamic_tags`, `symbol_tables`,
`notes`, stored as `target.file["elf"]` -- the key CAPE's own (commented-out)
call in file_extra_info.py would use. Upstream never calls it, so no
signature reads it and adding it moves no score. Not ported: `relocations`,
which upstream builds into a `set()` of dicts and would raise on any ELF that
has one. Added beside CAPE's fields, each a superset: offsets, flags and
entropy per section, the interpreter, the NEEDED libraries, the build-id, and
each symbol's section (`UND` is an import). Every list is bounded, since the
counts are the sample's to choose.

**Every file** (`file_static`) gets what does not depend on its format: the
entropy of its bytes, its printable strings and the indicators among them,
an archive's member list (APK, JAR, OOXML, ZIP -- the central directory only,
nothing is inflated), and a text file's first characters. Under
`target.file["static"]`, a key of ours that no CAPE signature reads: a URL in
a sample's strings must not become a verdict by the back door.
"""
from __future__ import annotations

import logging
import math
import mmap
import re
import time
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ....guests import zip_directory
from .deadline import TimeUp, Watch
from .icon import GROUP_ICON, icon_fuzzy
from .incomplete import note

log = logging.getLogger(__name__)

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

try:
    from elftools.elf import descriptions as elfdesc
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import NoteSection, SymbolTableSection
except ImportError:  # pragma: no cover
    ELFFile = None

# Bounds on what one sample can make this write: a header can claim 65,535
# sections, and a stripped-of-nothing binary has tens of thousands of symbols.
MAX_SECTIONS = 1000
MAX_SYMBOLS = 5000
# And bounds on what it can make this read, over all its headers together: a
# file of 1.7 MB, still a program that runs, named one symbol table 1600 times
# and took the child's whole half hour (2026-12-24). A step is a header, a
# symbol, a tag or a note, or 64 bytes of a name: about 20 us, so 20 s in
# all. The largest programs have a few hundred thousand symbols. The seconds of
# processor time are for the steps that cost more (an NT_FILE note is as long
# as its own count says).
MAX_ELF_STEPS = 1_000_000
MAX_ELF_SECONDS = 60
# Read, or inflated, for the sections' entropy
MAX_ELF_BYTES = 256 << 20
# And for a PE, of which pefile itself reads at most 2048 sections and 8192
# imports: seconds by the clock for its headers and tables. An ordinary one of
# 100 MB takes one or two.
MAX_PE_SECONDS = 120
# How many times the file may be read for its sections' entropy, at 7 MB/s:
# what a linker writes does not overlap, so that is once; 2,000 sections over
# the same 30 MB took longer than the job has.
MAX_PE_TIMES = 2
MAX_STRINGS = 2000
MAX_STRING_CHARS = 300
MAX_IOCS = 500
# Seconds of processor time to look for them: a gigabyte of prose takes about that (2026-12-24)
MAX_IOC_SECONDS = 120
MAX_ARCHIVE_ENTRIES = 1000
# zipfile takes 8.7 bytes of memory for each byte of a ZIP's directory: 560 MiB
# of the child's 3 GiB. 64 MiB of directory is half a million members.
MAX_ARCHIVE_DIRECTORY = 64 << 20
# Under the platform's per-string bound (cape.py MAX_STRING, 16 KiB), so the
# preview arrives whole rather than cut a second time.
MAX_TEXT_CHARS = 16000
# A name in a header: a mangled C++ symbol is hundreds, seldom thousands
MAX_NAME_CHARS = 4096
# And all of one ELF's together, the symbols' and the notes' above all. By the
# limits above alone they were 40 MB, and a report over 64 MiB is one the
# platform does not show at all. 5,000 symbols of C++ are half a megabyte.
MAX_ELF_NAME_CHARS = 4 << 20
_CHUNK = 1 << 20


def _text(raw) -> str:
    if isinstance(raw, bytes):
        return raw.rstrip(b"\x00").decode("latin-1", "replace")
    return str(raw)


def _says_pe(path: Path) -> bool:
    """Whether it has the two marks of a PE: a DOS program has the first only."""
    with path.open("rb") as f:
        head = f.read(64)
        if len(head) < 64 or head[:2] != b"MZ":
            return False
        f.seek(int.from_bytes(head[60:], "little"))
        return f.read(4) == b"PE\0\0"


def pe_info(path: Path, results: dict | None = None) -> dict:
    """{} for a file pefile will not parse. What is left out is noted on
    `results` (incomplete.py)."""
    results = {} if results is None else results
    if pefile is None:
        return {}
    why, pe = "they could not be read", None
    try:
        with Watch() as watch:
            watch.end = time.monotonic() + MAX_PE_SECONDS
            pe = watch.run(MAX_PE_SECONDS, lambda: pefile.PE(str(path), fast_load=False))
            info = watch.run(MAX_PE_SECONDS, _pe, pe)
        _section_entropy(pe, info["sections"], results)
        icon = watch.run(MAX_PE_SECONDS, icon_fuzzy, pe)
        if icon:
            info["icon_fuzzy"] = icon
        elif any(entry.id == GROUP_ICON for entry in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", ())):
            note(results, "what the icon of the sample's PE looks like, and the signature that asks for it",
                 "it has one that is not whole, or of a kind that is not read here")
        # The certificate table: `digital_signers` is empty for this file as
        # for one without a signature
        if any(d.Size for d in pe.OPTIONAL_HEADER.DATA_DIRECTORY[4:5]):
            note(results, "who signed the sample's PE, and the signatures of this report that ask for it",
                 "the file has a signature (Authenticode), and it is neither read nor checked here")
        return info
    except TimeUp:
        why = f"reading them was ended after {MAX_PE_SECONDS} s"
    except Exception as e:  # noqa: BLE001 - pefile.PEFormatError and whatever a hostile header finds
        why += f" ({type(e).__name__}: {str(e)[:100]})"
    finally:
        if pe is not None:
            pe.close()
    # A malformed directory must not cost the target entry
    if _says_pe(path):
        log.warning("PE fields of %s not read: %s", path.name, why)
        note(results, "headers, sections and imports of the sample's PE, and the signatures that read them", why)
    return {}


def _section_entropy(pe, sections: list, results: dict) -> None:
    """Each section's, as pefile has it; none for those past MAX_PE_TIMES."""
    size = len(pe.__data__)
    left, known, skipped = MAX_PE_TIMES * size, {}, 0
    for s, entry in zip(pe.sections, sections):
        region = s.PointerToRawData, s.SizeOfRawData
        if region not in known:
            left -= min(s.SizeOfRawData, size)
            if left < 0:
                skipped += 1
                continue
            known[region] = f"{s.get_entropy():.02f}"
        entry["entropy"] = known[region]
    if skipped:
        note(results, "entropy of the sections of the sample's PE, and the signature that reads it",
             "they are larger together than what is read (bytes): they overlap, as no linker's do", MAX_PE_TIMES * size, skipped)


def _pe(pe) -> dict:
    sections = [{
        "name": _text(s.Name),
        "raw_address": f"0x{s.PointerToRawData:08x}",
        "virtual_address": f"0x{s.VirtualAddress:08x}",
        "virtual_size": f"0x{s.Misc_VirtualSize:08x}",
        "size_of_data": f"0x{s.SizeOfRawData:08x}",
        "characteristics": "|".join(
            name for name, bit in (("IMAGE_SCN_CNT_CODE", 0x20), ("IMAGE_SCN_MEM_EXECUTE", 0x20000000),
                                   ("IMAGE_SCN_MEM_READ", 0x40000000), ("IMAGE_SCN_MEM_WRITE", 0x80000000))
            if s.Characteristics & bit),
        "characteristics_raw": f"0x{s.Characteristics:08x}",
    } for s in pe.sections]

    imports = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = _text(entry.dll)
        # A DLL can be named by several descriptors, and Windows takes all of
        # them; and two of them can have one name but for the ending
        key = dll.rsplit(".", 1)[0]
        if imports.get(key, {}).get("dll", dll) != dll:
            key = dll
        imports.setdefault(key, {"dll": dll, "imports": []})["imports"] += [
            {"address": f"0x{imp.address:x}", "name": _text(imp.name) if imp.name else str(imp.ordinal)}
            for imp in entry.imports]
    exports = [{"address": f"0x{pe.OPTIONAL_HEADER.ImageBase + sym.address:x}",
                "name": _text(sym.name) if sym.name else "", "ordinal": sym.ordinal}
               for sym in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])]

    # Each (name, value) once. pefile reads one StringTable per language
    # of the version resource, and an installer carrying 29 translations
    # of the same four strings listed them 29 times (SteamSetup.exe, job
    # bd31b474, 2026-11-14). A name whose value differs by language keeps
    # every distinct value.
    versioninfo, seen = [], set()
    for info in getattr(pe, "FileInfo", []) or []:
        for entry in info if isinstance(info, list) else [info]:
            for table in getattr(entry, "StringTable", []) or []:
                for key, value in table.entries.items():
                    pair = (_text(key), _text(value))
                    if pair not in seen:
                        seen.add(pair)
                        versioninfo.append({"name": pair[0], "value": pair[1]})

    overlay_offset = pe.get_overlay_data_start_offset()
    overlay = None
    if overlay_offset:
        overlay = {"offset": f"0x{overlay_offset:08x}",
                   "size": f"0x{len(pe.__data__) - overlay_offset:08x}"}

    pdbpath = None
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        name = getattr(getattr(dbg, "entry", None), "PdbFileName", None)
        if name:
            pdbpath = _text(name)
            break

    stamp = pe.FILE_HEADER.TimeDateStamp
    return {
        "imagebase": f"0x{pe.OPTIONAL_HEADER.ImageBase:08x}",
        # An RVA, as CAPE's and as the sections' addresses above: the
        # signatures compare the two (pe_entrypoint_outside_sections
        # fired on every PE while this held the VA)
        "entrypoint": f"0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08x}",
        # static_pe_anomaly indexes it without asking
        "osversion": f"{pe.OPTIONAL_HEADER.MajorOperatingSystemVersion}."
                     f"{pe.OPTIONAL_HEADER.MinorOperatingSystemVersion}",
        "machine_type": pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "timestamp": datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "imphash": pe.get_imphash(),
        "sections": sections,
        "imports": imports,
        "imported_dll_count": len(imports),
        "exports": exports,
        "versioninfo": versioninfo,
        "overlay": overlay,
        "pdbpath": pdbpath,
        "digital_signers": [],
        "guest_signers": {},
        "resources": [],
    }


# --- ELF ------------------------------------------------------------------------

def _entropy(counts: Counter, total: int) -> float:
    if not total:
        return 0.0
    return -sum(n / total * math.log2(n / total) for n in counts.values())


class _Budget:
    """What reading one ELF may still cost, whatever its headers claim."""

    def __init__(self) -> None:
        self.steps = MAX_ELF_STEPS
        self.until = time.process_time() + MAX_ELF_SECONDS
        self.bytes = MAX_ELF_BYTES
        self.names = MAX_ELF_NAME_CHARS
        self.tables: set = set()

    def step(self, *texts) -> bool:
        self.steps -= 1 + sum(len(t) // 64 for t in texts if t)
        if time.process_time() > self.until:
            self.steps = -1
        return self.steps >= 0

    def data(self, size: int) -> bool:
        if size > self.bytes:
            self.bytes = -1             # said once, and nothing smaller after it
            return False
        self.bytes -= size
        return True

    def once(self, section) -> bool:
        """Whether this table was not read already, under another header."""
        table = (section["sh_type"], section["sh_offset"], section["sh_size"])
        new = table not in self.tables
        self.tables.add(table)
        return new

    def name(self, text: str | None) -> str | None:
        """A name as the report has it: its first MAX_NAME_CHARS, and nothing
        of it once all of them have come to MAX_ELF_NAME_CHARS."""
        if text is None:
            return None
        if self.names >= 0:
            self.names -= min(len(text), MAX_NAME_CHARS)
        kept = text[:MAX_NAME_CHARS] if self.names >= 0 else ""
        return kept if kept == text else kept + "…[cut]"


def elf_info(path: Path, results: dict | None = None) -> dict:
    """{} for a file that is not an ELF pyelftools reads. What is left out is
    noted on `results` (incomplete.py)."""
    if ELFFile is None:
        return {}
    results = {} if results is None else results
    try:
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                return {}
            f.seek(0)
            return _elf(ELFFile(f), results)
    except Exception as e:  # noqa: BLE001 - ELFError and whatever a hostile header finds
        log.warning("ELF fields of %s not read: %s", path.name, e)
        note(results, "headers of the sample's ELF", f"they could not be read ({type(e).__name__})")
        return {}


def _elf(elf, results: dict) -> dict:
    width = 8 if elf.elfclass == 32 else 16

    def addr(value) -> str:
        return f"0x{value:0{width}x}"

    h = elf.header
    ident = h["e_ident"]
    machine = h["e_machine"]
    file_header = {
        "magic": "\\x7fELF",
        "class": elfdesc.describe_ei_class(ident["EI_CLASS"]),
        "data": elfdesc.describe_ei_data(ident["EI_DATA"]),
        "ei_version": elfdesc.describe_ei_version(ident["EI_VERSION"]),
        "os_abi": elfdesc.describe_ei_osabi(ident["EI_OSABI"]),
        "abi_version": ident["EI_ABIVERSION"],
        "type": elfdesc.describe_e_type(h["e_type"]),
        "machine": elfdesc.describe_e_machine(machine),
        "version": elfdesc.describe_e_version_numeric(h["e_version"]),
        "entry_point_address": addr(h["e_entry"]),
        "start_of_program_headers": h["e_phoff"],
        "start_of_section_headers": h["e_shoff"],
        "flags": addr(h["e_flags"]),
        "number_of_program_headers": h["e_phnum"],
        "number_of_section_headers": h["e_shnum"],
    }

    sections, symbols, notes, tags = [], [], [], []
    needed, symbols_total = [], 0
    soname = rpath = runpath = build_id = None
    has_symtab = has_dynamic = False
    budget = _Budget()
    hashed: dict = {}
    for i, s in enumerate(elf.iter_sections()):
        if not budget.step(s.name):
            break
        if i < MAX_SECTIONS:
            entry = {"name": budget.name(s.name), "type": elfdesc.describe_sh_type(s["sh_type"]),
                     "addr": addr(s["sh_addr"]), "size": s["sh_size"],
                     "offset": f"0x{s['sh_offset']:x}", "flags": elfdesc.describe_sh_flags(s["sh_flags"])}
            if s["sh_type"] != "SHT_NOBITS" and s["sh_size"]:
                region = (s["sh_offset"], s["sh_size"], s.compressed)
                # `data_size` is what a compressed section says it inflates to
                if region not in hashed and budget.data(max(s["sh_size"], s.data_size)):
                    data = s.data()
                    hashed[region] = f"{_entropy(Counter(data), len(data)):.02f}"
                if region in hashed:
                    entry["entropy"] = hashed[region]
            sections.append(entry)
        if isinstance(s, SymbolTableSection):
            has_symtab |= s.name == ".symtab"
            for sym in s.iter_symbols() if budget.once(s) else ():
                if not budget.step(sym.name):
                    break
                if not sym.name:
                    continue
                symbols_total += 1
                if len(symbols) < MAX_SYMBOLS and budget.names >= 0:
                    symbol = {"value": addr(sym["st_value"]),
                              "type": elfdesc.describe_symbol_type(sym["st_info"]["type"]),
                              "bind": elfdesc.describe_symbol_bind(sym["st_info"]["bind"]),
                              "ndx_name": budget.name(sym.name), "table": budget.name(s.name),
                              "section": elfdesc.describe_symbol_shndx(sym["st_shndx"]).strip()}
                    if budget.names >= 0:
                        symbols.append(symbol)
        elif isinstance(s, DynamicSection):
            has_dynamic = True
            for tag in s.iter_tags() if budget.once(s) else ():
                kind = str(tag.entry.d_tag)
                if kind == "DT_NULL":
                    break
                value = None
                if kind == "DT_NEEDED":
                    value = budget.name(tag.needed)
                    if len(needed) < MAX_SECTIONS:
                        needed.append(value)
                elif kind == "DT_SONAME":
                    value = soname = budget.name(tag.soname)
                elif kind == "DT_RPATH":
                    value = rpath = budget.name(tag.rpath)
                elif kind == "DT_RUNPATH":
                    value = runpath = budget.name(tag.runpath)
                if not budget.step(value):
                    break
                if len(tags) < MAX_SECTIONS:
                    tags.append({"tag": kind, "type": kind[3:],
                                 "value": value if value is not None else f"0x{tag.entry.d_val:x}"})
        elif isinstance(s, NoteSection):
            for one in s.iter_notes() if budget.once(s) else ():
                if len(notes) >= MAX_SECTIONS or not budget.step(one["n_name"], one["n_descdata"]):
                    break
                text = elfdesc.describe_note(one, machine)
                # Owner too: libc's stapsdt probe notes reuse type 3
                if (one["n_type"] == "NT_GNU_BUILD_ID" and one["n_name"] == "GNU"
                        and isinstance(one["n_desc"], str)):
                    build_id = budget.name(one["n_desc"])
                notes.append({"owner": budget.name(one["n_name"]), "name": budget.name(one["n_name"]),
                              "size": one["n_descsz"], "type": str(one["n_type"]),
                              "note": budget.name(text.strip())})

    segments, interpreter = [], None
    for i, seg in enumerate(elf.iter_segments()):
        # The kernel takes the first interpreter, too
        first = seg["p_type"] == "PT_INTERP" and interpreter is None
        if first:
            interpreter = budget.name(seg.get_interp_name())
        if not budget.step(interpreter if first else None):
            break
        if i < MAX_SECTIONS:
            segments.append({"type": elfdesc.describe_p_type(seg["p_type"]), "addr": addr(seg["p_vaddr"]),
                             "flags": elfdesc.describe_p_flags(seg["p_flags"]).strip(), "size": seg["p_memsz"],
                             "offset": f"0x{seg['p_offset']:x}", "filesz": seg["p_filesz"]})

    if budget.steps < 0:
        note(results, "headers, symbols and notes of the sample's ELF",
             f"there is more of them than is read in {MAX_ELF_STEPS} steps or {MAX_ELF_SECONDS} s", MAX_ELF_STEPS)
    if budget.names < 0:
        note(results, "names of symbols, sections and notes in the sample's ELF",
             "they are longer together than what is kept of them (characters)", MAX_ELF_NAME_CHARS)
    if budget.bytes < 0:
        note(results, "entropy of the sections of the sample's ELF",
             "they are larger together than what is read", MAX_ELF_BYTES)
    return {
        "file_header": file_header,
        "section_headers": sections,
        "program_headers": segments,
        "dynamic_tags": tags,
        "symbol_tables": symbols,
        "symbols_total": symbols_total,
        "notes": notes,
        "interpreter": interpreter,
        "needed": needed,
        "soname": soname,
        "rpath": rpath,
        "runpath": runpath,
        "build_id": build_id,
        "stripped": not has_symtab,
        "linking": "dynamic" if (interpreter or has_dynamic) else "static",
    }


# --- any file ---------------------------------------------------------------------

_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
# Possessive: without it `re` keeps 33 bytes for each byte of a run, to go back
# to, and 90 MB of such text (a log, a script) ran the child out of its memory
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}+")
# What a reader scans a sample's strings for. Hints, not detections: a URL in
# a binary may be a certificate's or a library's.
_IOCS = (
    ("url", re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>]{4,}", re.I)),
    ("ip", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b")),
    # Read from the start of its run only: with `\b` for a start, a megabyte of
    # `a.a.a.` in a sample was gone over again from every dot, for half an hour
    ("email", re.compile(r"(?<![\w.+-])[.+-]*+([\w.+-]{2,}+@[\w-]+(?:\.[\w-]+)+)\b")),
    ("registry", re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\s\"']+", re.I)),
    ("path", re.compile(r"(?:\b[A-Za-z]:\\|%[A-Za-z]+%\\)[^\s\"'<>|*?]{3,}")),
    ("path", re.compile(r"(?<![\w/])/(?:bin|sbin|etc|tmp|usr|var|dev|proc|home|root|opt|lib|data|system)/[^\s\"'<>]*")),
)


def _strings(view, results: dict) -> tuple[list[str], int, list[dict]]:
    """The printable runs of a file, ASCII and UTF-16LE, in file order: the
    first MAX_STRINGS, the total, and the indicators among all of them, as
    far as MAX_IOC_SECONDS go."""
    out, total, iocs, seen = [], 0, [], set()
    until = time.process_time() + MAX_IOC_SECONDS

    def take(text: str) -> None:
        nonlocal total
        total += 1
        if len(out) < MAX_STRINGS:
            out.append(text[:MAX_STRING_CHARS])
        if len(iocs) < MAX_IOCS:
            for kind, pattern in _IOCS:
                if time.process_time() > until:
                    note(results, "indicators (URLs, addresses, paths) in the sample's strings",
                         "looking for them was ended for its time (seconds)", MAX_IOC_SECONDS)
                    break
                for m in pattern.finditer(text):
                    # A closing bracket or quote is the text around it
                    key = (kind, m.group(m.lastindex or 0).rstrip(")]}>,;.'\"")[:MAX_STRING_CHARS])
                    if key not in seen and len(iocs) < MAX_IOCS:
                        seen.add(key)
                        iocs.append({"kind": kind, "value": key[1]})

    for m in _ASCII.finditer(view):
        take(m.group(0).decode("ascii"))
    for m in _UTF16.finditer(view):
        take(m.group(0).decode("utf-16-le"))
    return out, total, iocs


def _archive(path: Path, results: dict) -> dict | None:
    """A ZIP-family file's members, from its central directory: nothing in
    it is inflated or written anywhere."""
    try:
        if not zipfile.is_zipfile(path):
            return None
        with path.open("rb") as f:
            _, size = zip_directory(f)
        if size > MAX_ARCHIVE_DIRECTORY:
            note(results, "members of the sample's archive", "its directory is too large to list",
                 MAX_ARCHIVE_DIRECTORY)
            return None
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
    except Exception as e:  # noqa: BLE001 - a broken directory is no archive to list
        log.debug("%s: archive not listed: %s", path.name, e)
        return None
    names = {i.filename for i in infos}
    kind = ("APK" if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names)
            else "JAR" if "META-INF/MANIFEST.MF" in names
            else "OOXML" if "[Content_Types].xml" in names else "ZIP")
    return {
        "kind": kind,
        "count": len(infos),
        "encrypted": sum(1 for i in infos if i.flag_bits & 0x1),
        "entries": [{"name": i.filename[:MAX_STRING_CHARS], "size": i.file_size,
                     "compressed": i.compress_size, "encrypted": bool(i.flag_bits & 0x1),
                     "date": "%04d-%02d-%02d %02d:%02d:%02d" % i.date_time}
                    for i in infos[:MAX_ARCHIVE_ENTRIES]],
    }


def _preview(head: bytes) -> str | None:
    """The opening characters of a text file (a script, a config, a batch
    file); None for one with a NUL that is not UTF-16."""
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return head.decode("utf-16", "replace")[:MAX_TEXT_CHARS]
    if b"\x00" in head[:8192]:
        return None
    text = head.decode("utf-8", "replace")
    # Mostly printable, or it is a binary format without NULs up front
    printable = sum(1 for c in text[:4096] if c.isprintable() or c in "\r\n\t")
    if printable < 0.9 * min(len(text), 4096):
        return None
    return text[:MAX_TEXT_CHARS]


def file_static(path: Path, results: dict | None = None) -> dict:
    """What any file's bytes say whatever their format; {} for one that
    cannot be read. What is left out is noted on `results` (incomplete.py)."""
    try:
        size = path.stat().st_size
        counts: Counter = Counter()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(_CHUNK), b""):
                counts.update(chunk)
            if size:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as view:
                    strings, total, iocs = _strings(view, {} if results is None else results)
                    head = view[:MAX_TEXT_CHARS * 4]
            else:
                strings, total, iocs, head = [], 0, [], b""
    except Exception as e:  # noqa: BLE001 - the target entry must survive a read error
        log.warning("static facts of %s not read: %s", path.name, e)
        note({} if results is None else results, "entropy, strings, indicators, archive members and text of the sample",
             f"they could not be read ({type(e).__name__})")
        return {}
    out = {"entropy": f"{_entropy(counts, size):.03f}", "strings": strings,
           "strings_total": total, "iocs": iocs}
    archive = _archive(path, {} if results is None else results)
    if archive:
        out["archive"] = archive
    text = _preview(head) if size and not archive else None
    if text is not None:
        out["text"] = text
        out["text_truncated"] = size > len(text.encode("utf-8", "replace"))
    return out
