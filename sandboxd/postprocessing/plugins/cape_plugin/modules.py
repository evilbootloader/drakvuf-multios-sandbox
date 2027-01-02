"""The rest of what the old postprocessing chain produced, as CAPE processing
modules: each a `Processing` with a `key`, run by `RunProcessing` after
`BehaviorAnalysis` and before the signatures, so signatures and extractors
find `results["dropped"]`, `["procdump"]`, `["network"]`... where CAPE's
own keep them, in CAPE's shapes.

| module     | key        | was                                              |
|------------|------------|--------------------------------------------------|
| Dropped    | dropped    | process_extracted + yara_analysis (extracted/)   |
| ProcDump   | procdump   | (new: procdump2's dumps) + yara                  |
| MemDumps   | procmemory | process_dumps + yara_analysis (dumps/)           |
| Network    | network    | get_socket_info, get_http_info's URLs            |
| Falco      | falco      | falco_analysis + get_falco_info (Linux)          |
| TlsKeys    | tlskeys    | generate_wireshark_key_file                      |

What they read of the trace beyond the calls is `aux/<plugin>.log`, the
records `trace_split` sets aside in its one pass (fileextractor, memdump,
tlsmon, socketmon...). Nothing here reads a per-plugin log of the job
directory: there is no split any more.

**Whose files.** CAPE's monitor only sees the sample's processes, so its
`dropped` is the sample's by construction. DRAKVUF extracts every file any
process closes; with `scope == "sample"` an entry is kept only when a sample
process produced it.
"""
from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import logging
import posixpath
import re
import tempfile
import time
import zlib
from bisect import bisect_right
from collections import Counter, defaultdict
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path, PureWindowsPath
from typing import Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

from ....guests import TargetOs
from ...drakvuf_records import read_record
from ...procdumps import dumped
from ...process_tree import on_disk
from .abstracts import Processing
from .filetype import sniff
from .incomplete import note
from .network_map import dns_questions
from .pcap import MAX_ENTRIES, MORE, Bounded, read_pcap, zone
from . import bits_jobs, service_transfers

log = logging.getLogger(__name__)

# The `Reason` of fileextractor's record on Linux where it stopped copying: at
# the limit of one file, or of the trace (fileextractor/linux.cpp)
CAPPED = re.compile(r"per-file cap|per-trace extraction cap")

try:
    import magic
except ImportError:  # pragma: no cover
    magic = None
try:
    import yara_x
except ImportError:  # pragma: no cover
    yara_x = None


# -- shared -------------------------------------------------------------------

def aux_records(aux_path, plugin: str) -> Iterator[dict]:
    path = Path(aux_path) / f"{plugin}.log" if aux_path else None
    if path is None or not path.exists():
        return
    with path.open("rb") as f:
        for line in f:
            rec, _ = read_record(line)
            if rec is not None:
                yield rec


@lru_cache(maxsize=2)
def _yara_rules(rules_dir: str):
    """Every .yar/.yara under `rules_dir`, compiled once per process, sources
    added one by one so `origin` names the file in an error."""
    root = Path(rules_dir)
    compiler = yara_x.Compiler()
    compiler.add_include_dir(str(root))
    paths = [p for p in sorted(root.rglob("*")) if p.suffix.lower() in (".yar", ".yara") and p.is_file()]
    if not paths:
        raise ValueError("no rule files are there")
    for path in paths:
        compiler.add_source(path.read_text(encoding="utf-8"), origin=str(path))
    return compiler.build()


class Scans:
    """The YARA scans of one job: one per content, and a time for all of them.

    A file can be made to cost a rule set 12 s per MiB (2026-12-24), so 30
    files of 5 MiB were the postprocessing child's whole half hour, and a scan
    that ran out of its minute read as "no match". Each scan now gets a
    quarter of the time that is left at most: a sample that writes slow files
    slows those, and the ordinary ones after them, which take milliseconds,
    are still scanned."""

    MAX_SECONDS = 600
    MAX_ONE = 60

    def __init__(self) -> None:
        self.left = float(self.MAX_SECONDS)
        self.known: Dict[str, dict] = {}    # sha256 of the content -> what `FileInfo.scan` gave
        self.failed = self.late = 0
        self.no_rules: Dict[str, str] = {}

    @contextmanager
    def timed(self):
        began = time.monotonic()
        try:
            yield
        finally:
            self.left -= time.monotonic() - began

    def note_on(self, results: dict) -> None:
        """What was not scanned, for the report (incomplete.py)."""
        for what, why in self.no_rules.items():
            note(results, f"YARA scans with {what}", why)
        if self.failed:
            note(results, "YARA scans", "a scan timed out or failed: `scan_error` of the file's entry",
                 count=self.failed)
        if self.late:
            note(results, "YARA scans", "the job's time for them was used up (seconds)", self.MAX_SECONDS, self.late)


class FileInfo:
    """CAPE's `File.get_all()` (lib/cuckoo/common/objects.py) for one file:
    the hashes, the type, the YARA hits in CAPE's `{name, meta, strings,
    addresses}` form. No ssdeep/tlsh: neither library is in the venv.

    Two rule sets, as in CAPE: `yara` is the general one (sandboxd's
    `yara.rules_directory`), `cape_yara` CAPE's own family rules -- the
    community checkout's data/yara/CAPE, 487 files that all compile under
    yara-x (2026-11-12) -- which is what CAPE names a family from."""

    def __init__(self, yara_rules_dir: Optional[str], cape_rules_dir: Optional[str] = None,
                 scans: Optional[Scans] = None):
        self.scans = Scans() if scans is None else scans
        self.scanner = self._scanner(yara_rules_dir, "the general rules")
        self.cape_scanner = self._scanner(cape_rules_dir, "CAPE's rules")

    def _scanner(self, rules_dir: Optional[str], what: str):
        if not rules_dir:
            return None
        try:
            if yara_x is None:
                raise ValueError("yara-x is not installed")
            return yara_x.Scanner(_yara_rules(str(rules_dir)))
        except Exception as e:  # noqa: BLE001 - a bad rule must not cost the file list
            if what not in self.scans.no_rules:
                log.error("YARA rules at %s are not used: %s", rules_dir, e)
            self.scans.no_rules[what] = f"none was made: the rules could not be loaded ({str(e)[:200]})"
            return None

    def scan(self, path: Path, sha256: str) -> dict:
        """`yara` and `cape_yara` of the content with this hash, and
        `scan_error` when a scan did not get to its end: no hit then says
        nothing.

        Of CAPE's rules the hits that name a payload (`cape_type` in the
        rule's meta, which is how CAPE itself reads a family out of one).
        The checkout also holds indicator rules without it -- deprecated/'s
        embedded_pe, embedded_win_api and shellcode_get_eip matched the dump
        of PING.EXE (2026-11-12) -- and `procmem_yara` (severity 3) fires on
        any hit listed."""
        if self.scanner is None and self.cape_scanner is None:
            return {"yara": [], "cape_yara": []}
        known = self.scans.known.get(sha256)
        if known is None:
            errors: List[str] = []
            known = {"yara": self._hits(self.scanner, path, "the general rules", errors),
                     "cape_yara": [hit for hit in self._hits(self.cape_scanner, path, "CAPE's rules", errors)
                                   if hit["meta"].get("cape_type")]}
            if errors:
                known["scan_error"] = "; ".join(errors)
            self.scans.known[sha256] = known
        # Lists of the entry's own: other entries have the same content
        return {k: list(v) if isinstance(v, list) else v for k, v in known.items()}

    def _hits(self, scanner, path: Path, what: str, errors: List[str]) -> List[dict]:
        if scanner is None:
            return []
        scans = self.scans
        if scans.left <= 0:
            scans.late += 1
            errors.append(f"{what}: not scanned, the job's {scans.MAX_SECONDS} s for scans were used up")
            return []
        seconds = max(1, min(scans.MAX_ONE, int(scans.left / 4)))
        try:
            with scans.timed():
                scanner.set_timeout(seconds)
                scan = scanner.scan_file(str(path))
        except Exception as e:  # noqa: BLE001 - ScanError, TimeoutError, OSError
            log.warning("YARA scan of %s failed: %s", path.name, e)
            scans.failed += 1
            errors.append(f"{what}: " + (f"not finished in {seconds} s" if isinstance(e, yara_x.TimeoutError)
                                         else f"{type(e).__name__}: {e}"))
            return []
        hits = []
        for rule in scan.matching_rules:
            strings, addresses = [], {}
            for pattern in rule.patterns:
                for match in pattern.matches:
                    strings.append(pattern.identifier)
                    addresses.setdefault(pattern.identifier, match.offset)
            hits.append({"name": rule.identifier, "meta": dict(rule.metadata),
                         "strings": sorted(set(strings)), "addresses": addresses,
                         "namespace": rule.namespace})
        return hits

    def describe(self, path: Path) -> dict:
        digests = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256", "sha512", "sha3_384")}
        crc, size = 0, 0
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                size += len(chunk)
                crc = zlib.crc32(chunk, crc)
                for d in digests.values():
                    d.update(chunk)
        file_type = ""
        if magic is not None:
            try:
                file_type = magic.from_file(str(path))
            except Exception:  # noqa: BLE001
                file_type = ""
        # No libmagic (Dom0), or none that answered: the file's own bytes
        file_type = file_type or sniff(path)
        return {
            "name": path.name, "path": str(path), "guest_paths": "", "size": size,
            "crc32": f"{crc & 0xFFFFFFFF:08X}",
            **{n: d.hexdigest() for n, d in digests.items()},
            "type": file_type, **self.scan(path, digests["sha256"].hexdigest()),
        }


class _Module(Processing):
    """Base of the modules here: the options every one of them reads."""

    def _in_scope(self, pid, ts=None) -> bool:
        return getattr(self.options, "scope", "sample") == "all" or self._sample_only(pid, ts)

    def _sample_only(self, pid, ts=None, program=None) -> bool:
        """The sample's, whatever `scope` says: what the dumps and the
        dropped files list. Every process's are in the aux logs, the guest's
        services' included, and the report -- and the page that renders it
        -- is the malware's, not the guest's (operator, 2026-11-11). `ts`: when
        it happened, for a process the sample took over while it ran, and for
        a PID that was somebody else's before or after; `program` tells those
        apart where the record has no time (a dropped file's sidecar)."""
        pids = getattr(self.options, "sample_pids", None)
        if pids is not None and pid not in pids:
            return False
        shared = (getattr(self.options, "shared_pids", None) or {}).get(pid)
        if shared and ts is not None:
            at = float(ts or 0)
            _, since, _ = next((p for p in reversed(shared) if p[0] <= at), shared[0])
            return since is not None and at >= since
        if shared:
            # A program none of them ran says nothing: it stays
            by = [since for _, since, ran in shared if program and ran == on_disk(program)]
            return not by or any(since is not None for since in by)
        since = (getattr(self.options, "taken_over", None) or {}).get(pid)
        return since is None or ts is None or float(ts or 0) >= since

    def _files(self) -> FileInfo:
        return FileInfo(getattr(self.options, "yara_rules", None),
                        getattr(self.options, "cape_yara_rules", None), getattr(self.options, "scans", None))

    def _process_name(self, path: str) -> str:
        if self.platform == TargetOs.WINDOWS:
            return PureWindowsPath(path or "").name
        return posixpath.basename(path or "")


# -- dropped ------------------------------------------------------------------

class Dropped(_Module):
    """Files fileextractor wrote to `extracted/`, as CAPE's `dropped`.

    The directory is the ground truth: Windows
    files are `file.NNNNNN.mm` with a `.metadata` sidecar naming the guest
    path and the process; Linux files are named in the fileextractor record's
    `DumpFile`. One entry per content (sha256), its guest paths merged, as
    CAPE merges a file dropped twice. `pid` is the first writer's, a number
    always; `pids` has every writer where there were several. (CAPE joins
    them into one text, "100,101", and until 2026-12-24 so did this: the
    platform reads a number and left such files off the page.)"""

    key = "dropped"
    order = 2
    # The sidecar's `Incomplete`: what the sample wrote while the file was
    # copied out was more than DRAKVUF holds back, or the file is larger than
    # DRAKVUF copies of one (fileextractor/private.h). On Linux a later record
    # of the same copy says so (CAPPED). EngineLimits puts both in `incomplete`.
    INCOMPLETE = "incomplete copy: the file was larger than what is copied, or written to while it was copied"
    # Bytes read of all the files here, as large as they SAY they are. DRAKVUF
    # copies at most this much of a trace; a file whose end the sample set far
    # past what it wrote takes no room on the disk, and hashing one of terabytes
    # was the whole budget of the pass, with no report at the end of it.
    MAX_BYTES = 4 << 30

    # A name of the report's file lists: the volume, and the file on it
    ON_VOLUME = re.compile(r"([A-Za-z]:|\\Device\\HarddiskVolume\d+)(\\.*)\Z", re.IGNORECASE | re.DOTALL)

    def _volumes(self) -> Dict[str, str]:
        """The file on its volume, in lower case -> the volume, of the files
        the sample's calls name. fileextractor has the first alone, and the
        signatures look for a dropped file by the name of a process or of a
        written file. One that is on two volumes is in here only where it was
        written on one of them."""
        summary = (self.results.get("behavior") or {}).get("summary") or {}
        out: Dict[str, str] = {}
        for kind in ("files", "write_files"):
            found: Dict[str, set] = {}
            for path in summary.get(kind) or ():
                m = self.ON_VOLUME.match(path)
                if m:
                    found.setdefault(m[2].lower(), set()).add(m[1])
            out.update((path, volumes.pop()) for path, volumes in found.items() if len(volumes) == 1)
        return out

    def _guest_path(self, path: str, volumes: Dict[str, str]) -> str:
        names = self.options.file_names
        on_volume = (names.by_drive("C:" + path) or "")[2:] if path.startswith("\\") else ""
        volume = volumes.get(on_volume.lower())
        return volume + on_volume if volume else names.by_drive(path) or names.expand(path)

    def _sources(self, directory: Path) -> Iterator[dict]:
        if self.platform == TargetOs.WINDOWS:
            volumes = self._volumes()
            for sidecar in sorted(directory.glob("file.*.metadata")):
                try:
                    meta = json.loads(sidecar.read_text(errors="replace"))
                except ValueError:
                    continue
                data = sidecar.with_suffix(".mm")
                if data.exists():
                    yield {"file": data, "guest_path": self._guest_path(meta.get("FileName") or "", volumes),
                           "pid": meta.get("PID"), "process_path": meta.get("ProcessName") or "",
                           "reason": self.INCOMPLETE if meta.get("Incomplete") else ""}
            return
        seen = set()
        cut, changed = set(), {}
        for rec in aux_records(self.aux_path, "fileextractor"):
            if CAPPED.search(str(rec.get("Reason"))):
                cut.add(posixpath.basename(str(rec.get("DumpFile"))))
            elif "BytesInFile" in rec:      # not what was in the program's memory at the call
                changed[posixpath.basename(str(rec.get("DumpFile")))] = rec.get("Reason")
        for rec in aux_records(self.aux_path, "fileextractor"):
            dump = rec.get("DumpFile")
            if not isinstance(dump, str):
                continue
            data = directory / posixpath.basename(dump)
            if data in seen or not data.exists():
                continue
            seen.add(data)
            yield {"file": data, "guest_path": rec.get("FileName") or "", "pid": rec.get("PID"),
                   "process_path": rec.get("ProcessName") or "",
                   "reason": self.INCOMPLETE if data.name in cut else changed.get(data.name) or rec.get("Reason") or "",
                   "ts": rec.get("TimeStamp")}

    def run(self):
        directory = Path(self.dropped_path)
        if not directory.is_dir():
            return []
        info = self._files()
        by_hash: Dict[str, dict] = {}
        left, unread = self.MAX_BYTES, []
        for src in self._sources(directory):
            if not self._sample_only(src["pid"], src.get("ts"), src["process_path"]):
                continue
            size = src["file"].stat().st_size
            if size > left:
                unread.append(f"{src['guest_path'] or src['file'].name} ({size} bytes)")
                continue
            left -= size
            entry = info.describe(src["file"])
            known = by_hash.get(entry["sha256"])
            if known is None:
                guest = src["guest_path"]
                entry.update({
                    "name": [self._process_name(guest) or entry["name"]],
                    "guest_paths": [guest] if guest else [],
                    "pid": src["pid"],
                    "process_path": src["process_path"],
                    "process_name": self._process_name(src["process_path"]),
                    "reason": src["reason"],
                })
                by_hash[entry["sha256"]] = entry
                continue
            if src["guest_path"] and src["guest_path"] not in known["guest_paths"]:
                known["guest_paths"].append(src["guest_path"])
                name = self._process_name(src["guest_path"])
                if name and name not in known["name"]:
                    known["name"].append(name)
            if src["pid"] not in known.get("pids", [known["pid"]]):
                known.setdefault("pids", [known["pid"]]).append(src["pid"])
        if unread:
            note(self.results, f"the dropped files, among them {unread[0]}",
                 "not hashed, scanned or listed: with them the files are larger than what is read of a job's",
                 self.MAX_BYTES, len(unread))
        return list(by_hash.values())


# -- procdump -----------------------------------------------------------------

def dump_is_empty(entry: dict) -> bool:
    """Whether the file of this entry of `procdump` has none of the process's
    memory, whatever its sidecar says. gzip makes 20 bytes of nothing."""
    if not entry["size"]:
        return True
    if str(entry.get("compression") or "").lower() != "gzip":
        return False
    try:
        with gzip.open(entry["path"], "rb") as f:
            return not f.read(1)
    except (OSError, EOFError, zlib.error):
        return True


def dumps_on_disk(directory: Path) -> List[dict]:
    """What EngineLimits reads of an entry of `procdump`, from the files alone: for a report where making that key failed.
    A dump whose sidecar cannot be read is nobody's, because nothing says whose it is."""
    found = []
    for sidecar in sorted(directory.glob("*.metadata")):
        try:
            meta = json.loads(sidecar.read_text(errors="replace"))
            data = directory / posixpath.basename(str(meta.get("DataFileName") or sidecar.stem))
            found.append({"name": [data.name], "path": str(data), "size": data.stat().st_size, "pid": dumped(meta)[0],
                          "compression": meta.get("Compression"), "status": meta.get("Status")})
        except (OSError, ValueError, AttributeError) as e:
            log.warning("process dump of %s is not known: %s", sidecar.name, e)
    return found


class ProcDump(_Module):
    """procdump2's process dumps (`procdumps/`, one data file and a
    `.metadata` sidecar each), as CAPE's `procdump`. A compressed dump
    (`--compress-procdumps`, which sandboxd always passes: gzip, by the
    sidecar's `Compression` and the file's own 1f 8b) is hashed and listed
    as it is on disk, and scanned as what it holds: inflated in a stream
    into a temporary file that is removed again -- a 5 MB dump of a Windows
    process is 50 MB inflated, and the postprocessing child has a memory
    limit -- and YARA reads that file. Until 2026-11-12 it was not scanned
    at all, and the Mirai bot's own dump had no hit."""

    key = "procdump"
    order = 2
    # Bytes of one dump that are not zero pages, and so are scanned; what is
    # past it is not, and the entry (`scan_truncated`) and `incomplete` say
    # so. procdump2 writes a process's committed memory, tens of MB; this is
    # the bound on a process that filled a gigabyte.
    MAX_SCAN_BYTES = 1 << 30
    # Inflated bytes read of one dump, its zero pages among them: a mapping
    # nobody touched costs no memory to make and gigabytes to read.
    MAX_READ_BYTES = 16 << 30
    PAGE = 4096

    @staticmethod
    def _in_dump(offset: int, read: int, runs: List[Tuple[int, int]]) -> int:
        start, at = runs[bisect_right(runs, (offset, read)) - 1]
        return offset - start + at

    def _data_pages(self, packed, plain) -> Tuple[int, int, bool, List[Tuple[int, int]], str]:
        """Write to `plain` what `packed` holds, each run of zero pages as
        one: a page the process never touched is dumped as zeros, and a
        gigabyte of them mapped below the program's own image (it costs the
        program nothing) was all that was scanned of it. The one page keeps a
        string's closing zeros, and what was apart, apart. Returns (bytes
        written, bytes read, whether some were left, where each run of
        `plain` lies in the dump, as (offset in `plain`, offset in it), and
        the sha256 of `plain`)."""
        zeros = bytes(self.PAGE)
        digest = hashlib.sha256()
        size = read = written = 0       # not zero, read, in `plain`
        runs: List[Tuple[int, int]] = []
        in_gap = False
        while chunk := packed.read(1 << 20):
            if read >= self.MAX_READ_BYTES:
                return written, read, True, runs, digest.hexdigest()
            if in_gap and chunk.count(0) == len(chunk):
                read += len(chunk)
                continue
            for at in range(0, len(chunk), self.PAGE):
                page = chunk[at:at + self.PAGE]
                if page == zeros:
                    if in_gap:
                        continue
                    in_gap = True
                else:
                    if size >= self.MAX_SCAN_BYTES:
                        return written, read, True, runs, digest.hexdigest()
                    in_gap = False
                    size += len(page)
                if not runs or runs[-1][1] - runs[-1][0] != read + at - written:
                    runs.append((written, read + at))
                plain.write(page)
                digest.update(page)
                written += len(page)
            read += len(chunk)
        return written, read, False, runs, digest.hexdigest()

    def _scan_compressed(self, info: FileInfo, data: Path) -> dict:
        """`yara`, `cape_yara` and the size scanned of a gzip dump's content."""
        out = {"yara": [], "cape_yara": []}
        if info.scanner is None and info.cape_scanner is None:
            return out
        if info.scans.left <= 0:
            info.scans.late += 1
            return {**out, "scan_error": f"not scanned, the job's {info.scans.MAX_SECONDS} s for scans were used up"}
        try:
            with tempfile.NamedTemporaryFile(prefix="procdump-", suffix=".bin") as plain:
                # Inflating is part of the scan's price: a gigabyte of zeros is a megabyte here
                with info.scans.timed(), gzip.open(data, "rb") as packed:
                    size, read, cut, runs, digest = self._data_pages(packed, plain)
                plain.flush()
                out.update({**info.scan(Path(plain.name), digest), "scanned_size": size, "zero_size": read - size})
                if cut:
                    out["scan_truncated"] = True
                # Where a hit is in the dump, not in what was scanned of it.
                # New hits: another dump can have the same data elsewhere.
                for found in ("yara", "cape_yara"):
                    out[found] = [{**hit, "addresses": {name: self._in_dump(offset, read, runs)
                                                        for name, offset in hit["addresses"].items()}}
                                  for hit in out[found]]
        except (OSError, EOFError, zlib.error) as e:
            # Not gzip after all, or cut short: listed, not scanned
            log.warning("process dump %s could not be inflated for YARA: %s", data.name, e)
            out["scan_error"] = f"{type(e).__name__}: {e}"
            info.scans.failed += 1
        return out

    def run(self):
        directory = Path(self.procdump_path)
        if not directory.is_dir():
            return []
        info = self._files()
        out = []
        for sidecar in sorted(directory.glob("*.metadata")):
            try:
                meta = json.loads(sidecar.read_text(errors="replace"))
            except ValueError:
                continue
            # The name alone, as Dropped and MemDumps take theirs: procdump2
            # writes "procdump.N", and a sidecar saying anything else must
            # not name a file outside this directory.
            data = directory / posixpath.basename(str(meta.get("DataFileName") or sidecar.stem))
            # Filed under the process that was dumped, not the one whose
            # thread finished the dump (procdumps.dumped)
            pid, image = dumped(meta)
            if not data.exists() or not self._sample_only(pid, program=image):
                continue
            compressed = str(meta.get("Compression") or "none").lower() not in ("none", "")
            entry = info.describe(data) if not compressed else {
                **FileInfo(None).describe(data), **self._scan_compressed(info, data)}
            entry.update({
                "name": [data.name],
                "pid": pid,
                "process_path": image,
                "process_name": self._process_name(image),
                "module_path": image,
                "target_pid": meta.get("TargetPID"),
                "target_process": meta.get("TargetName") or "",
                "finished_by": {"pid": meta.get("PID"), "process_path": meta.get("ProcessName") or ""},
                "dump_size": meta.get("DumpSize"),
                "compression": meta.get("Compression"),
                "status": meta.get("Status"),
            })
            if meta.get("Truncated") or meta.get("Status") == "Truncated":
                note(self.results, f"process dump {data.name} of {entry['process_name']} (PID {pid})",
                     # procdump2 says which limit or failure it was; one older than 2026-12-29 only that there was one
                     str(meta.get("Reason") or "")[:300]
                     or "memory past the limit for one mapping (256 MiB) or one dump (2 GiB) is not in it")
            if entry.get("scan_truncated"):
                note(self.results, f"process dump {data.name} of {entry['process_name']} (PID {pid})",
                     "only its first part was scanned with YARA; zero pages are not counted",
                     limit=self.MAX_SCAN_BYTES)
            out.append(entry)
        return out


class MemDumps(_Module):
    """memdump's region dumps (`dumps/`), as CAPE's `procmemory`: one entry
    per process, its dumped regions as `address_space`, YARA hits collected
    over them. A dump is listed when its file exists and
    its process is not System; no size cap, because nothing is zipped here."""

    key = "procmemory"
    order = 2

    def run(self):
        directory = Path(self.pmemory_path)
        if not directory.is_dir():
            return []
        info = self._files()
        by_pid: Dict[int, dict] = {}
        seen = set()
        for rec in aux_records(self.aux_path, "memdump"):
            name, pid = rec.get("DumpFilename"), rec.get("DumpPID", rec.get("PID"))
            if not isinstance(name, str) or pid in (None, 4) or not self._sample_only(
                    rec.get("PID"), rec.get("TimeStamp")):
                continue
            data = directory / posixpath.basename(name)
            if data in seen or not data.exists():
                continue
            seen.add(data)
            described = info.describe(data)
            proc = by_pid.setdefault(pid, {
                "pid": pid, "name": self._process_name(rec.get("ProcessName") or ""),
                "proc_path": rec.get("ProcessName") or "", "yara": [], "cape_yara": [],
                "address_space": [],
            })
            for kind in ("yara", "cape_yara"):
                for hit in described[kind]:
                    if hit["name"] not in {h["name"] for h in proc[kind]}:
                        proc[kind].append(hit)
            failed = {"scan_error": described["scan_error"]} if "scan_error" in described else {}
            if failed:
                # The first one here; each region has its own below
                proc.setdefault("scan_error", f"{data.name}: {described['scan_error']}")
            start = int(str(rec.get("DumpAddr") or "0"), 16)
            size = int(str(rec.get("DumpSize") or "0"), 16)
            proc["address_space"].append({
                "start": hex(start), "end": hex(start + size), "size": hex(size),
                "path": str(data), "sha256": described["sha256"], "type": described["type"],
                "method": rec.get("Method"), "reason": rec.get("DumpReason"),
                "target_pid": rec.get("TargetPID"), **self._missing(rec, size), **failed,
            })
        return list(by_pid.values())

    @staticmethod
    def _missing(rec: dict, size: int) -> dict:
        """What of the region is not in its dump: `region_size` where only a part was dumped, `absent_pages` where
        pages were not in memory and are zeros in the file. Most were never touched; on Windows one the program took
        all rights from looks the same. On Linux it is in the dump, and `protected_pages` says how many are."""
        out = {}
        whole, absent = rec.get("RegionSize"), rec.get("AbsentPages")
        if isinstance(whole, str) and int(whole, 16) > size:
            out["region_size"] = whole
        if isinstance(absent, int) and absent > 0:
            out["absent_pages"] = absent
        if isinstance(rec.get("ProtectedPages"), int):
            out["protected_pages"] = rec["ProtectedPages"]
        return out


# -- network ------------------------------------------------------------------

def _path_and_port(url: str) -> Tuple[str, int]:
    """Of a URL as a process gave it, which may be none: urllib raises for a
    bracket without its other half (`http://[a/`) when it splits the URL, and
    for a port that is no number or over 65535 when it is asked for the port.
    Then the path is `/` and the port the scheme's."""
    path, port = "", None
    try:
        parsed = urlparse(url)
        path = parsed.path
        port = parsed.port
    except ValueError:
        pass
    return path or "/", port or (443 if url[:6].lower() == "https:" else 80)


def _dns_name(name) -> str:
    """A name as names are compared: without the root's dot, in lower case."""
    return str(name or "").lower().rstrip(".")


class Network(_Module):
    """What the guest's own instrumentation saw of the network, in the keys
    of CAPE's `network`: `tcp`/`udp` connections, `hosts`, `domains`, `dns`,
    `http`. CAPE fills these from the pcap (dpkt, not installed here); this
    fills them from socketmon / unixsocketmon and from the behaviour's
    `network_map`, and so also knows the process, which a pcap does not.
    Every entry carries `source: "behavior"`, CAPE's own mark for that."""

    key = "network"
    order = 3      # after BehaviorAnalysis: it reads results["behavior"]
    # Programs that ask for every other one: a name of theirs is nobody's
    RESOLVERS = ("systemd-resolved", "netd", "nscd", "dnsmasq")

    @staticmethod
    def _owner(rec) -> Optional[int]:
        """The process a socket record is of: socketmon's `OwnerPID` where it
        has one -- a kernel-side send runs in whatever process was current
        (NetBIOS from System, printed with a console host's PID) -- else the
        record's own."""
        owner = rec.get("OwnerPID")
        return owner if isinstance(owner, int) and not isinstance(owner, bool) else rec.get("PID")

    def run(self):
        seen = Bounded(MAX_ENTRIES)
        hosts: Dict[str, set] = defaultdict(set)
        # Addresses and names only the guest's other processes used: what
        # the wire has of them is not the sample's (_drop_background)
        others, other_names, own = set(), set(), set()
        nobodys = 0
        for plugin in ("socketmon", "unixsocketmon"):
            for rec in aux_records(self.aux_path, plugin):
                ip, proto = rec.get("RemoteIp"), str(rec.get("Protocol") or "")
                owner = self._owner(rec)
                # The guest's own addresses are every flow's other end
                own.add(rec.get("LocalIp"))
                # Null: the engine says that it does not know whose the
                # connection is (Windows makes some of many later, in another
                # process). The process that was current is no answer, and the
                # address is not one that only the guest's others used
                if rec.get("OwnerPID", 0) is None:
                    nobodys += 1
                    continue
                if rec.get("DnsName") and not self._in_scope(owner, rec.get("TimeStamp")):
                    other_names.add(_dns_name(rec["DnsName"]))
                # socketmon prints "(null)" where it resolved no peer
                if not ip or ip == "(null)":
                    continue
                if str(rec.get("Type") or "AF_INET").startswith("AF_LOCAL"):
                    continue
                if not self._in_scope(owner, rec.get("TimeStamp")):
                    others.add(ip)
                    # A question over a socket of the process's own, as
                    # systemd-timesyncd's; Windows' are socketmon's DnsName
                    if rec.get("RemotePort") == 53 and self._process_name(rec.get("ProcessName") or "") not in self.RESOLVERS:
                        other_names.update(_dns_name(n) for n in dns_questions(rec.get("Value"), rec.get("Protocol")))
                    continue
                entry = {
                    "src": rec.get("LocalIp") or "", "sport": rec.get("LocalPort") or 0,
                    "dst": ip, "dport": rec.get("RemotePort") or 0,
                    "time": float(rec.get("TimeStamp") or 0),
                    "process_id": owner,
                    "process_name": self._process_name(rec.get("ProcessName") or "") if owner == rec.get("PID") else "",
                    "source": "behavior",
                }
                key = (proto[:3].upper(), entry["src"], entry["sport"], ip, entry["dport"], entry["process_id"])
                seen.entry(key, lambda: entry, ip)
        if seen.dropped:
            note(self.results, "connections the guest's kernel reported", MORE, MAX_ENTRIES)
        if nobodys:
            note(self.results, "whose some TCP connections of the guest are",
                 "Windows made them later, in another process than the one that asked, and DRAKVUF could not read whose they are: "
                 "they are not in the list here unless the request of the program is", count=nobodys)
        tcp = [entry for key, entry in seen.items() if key[0] != "UDP"]
        udp = [entry for key, entry in seen.items() if key[0] == "UDP"]
        for entry in seen.values():
            hosts[entry["dst"]].add(entry["dport"])

        nmap = (self.results.get("behavior") or {}).get("network_map") or {}
        asked = Bounded(MAX_ENTRIES)        # a name -> its entry of `dns`
        # What the resolver answered, as the process saw it (getaddrinfo's
        # and DnsQuery's results, NetworkMap's dns_answers)
        answered = {item["domain"].lower(): item.get("answers") or [] for item in nmap.get("dns_answers", [])}

        def add_dns(name, ts, pid, process_name):
            # A name, not an address handed to a resolver API (`ping 127.0.0.1`).
            try:
                ipaddress.ip_address(name)
                return
            except ValueError:
                pass
            if not name:
                return
            asked.entry(_dns_name(name), lambda: {
                "request": name, "type": "A", "first_seen": ts, "process_id": pid, "process_name": process_name, "source": "behavior",
                "answers": [{"type": "AAAA" if ":" in a else "A", "data": a} for a in answered.get(_dns_name(name), [])]}, zone(name))

        # socketmon's DnsQuery_* records (Windows): the name asked of the
        # resolver, by the process that asked.
        unread = 0
        for rec in aux_records(self.aux_path, "socketmon"):
            if "DnsName" in rec and self._in_scope(self._owner(rec), rec.get("TimeStamp")):
                if rec["DnsName"] is None:
                    unread += 1
                    continue
                add_dns(str(rec["DnsName"]), float(rec.get("TimeStamp") or 0), rec.get("PID"),
                        self._process_name(rec.get("ProcessName") or ""))
        if unread:
            note(self.results, "names the processes asked for",
                 "the name was not in the guest's memory yet as the resolver was called: what the capture has of it "
                 "is there without the process", count=unread)
        # Resolver API calls (getaddrinfo, gethostbyname, DnsQuery_A...).
        for item in nmap.get("dns_intents", []):
            first = (item.get("intents") or [{}])[0]
            add_dns(item["domain"], first.get("ts_epoch"),
                    (first.get("process") or {}).get("process_id"),
                    (first.get("process") or {}).get("process_name"))
        if asked.dropped:
            note(self.results, "names the processes asked for", MORE, MAX_ENTRIES)
        dns = list(asked.values())
        domains = [{"domain": d["request"], "ip": d["answers"][0]["data"] if d["answers"] else ""} for d in dns]
        http = [{"uri": r.get("url"), "host": r.get("host") or "", "method": r.get("method") or "",
                 "port": 0, "path": "", "data": "", "body": "", "user-agent": r.get("user_agent") or "",
                 "version": "", "count": 1,
                 "process_id": r.get("process_id"), "process_name": r.get("process_name"),
                 **({"service": service_transfers.BITS} if str(r.get("api")).startswith(bits_jobs.PREFIX) else {}),
                 "source": "behavior"}
                for r in nmap.get("http_requests", [])]
        # Endpoints an API call named that the kernel's plugins did not
        # report -- a connect that failed or was blocked, a sendto:
        # NetworkMap has them from apimon, libmon and the syscall plugin
        for item in nmap.get("endpoint_map", []):
            if item.get("ip") and any(self._in_scope(p.get("process_id")) for p in item.get("pinfo", [])):
                hosts[item["ip"]].add(item.get("port") or 0)
        for request in http:
            request["path"], request["port"] = _path_and_port(request["uri"] or "")

        direct = set(hosts)
        names_of = {p.get("process_id"): p.get("process_name") for p in
                    (self.results.get("behavior") or {}).get("processes", [])}

        # The wire: every packet the clone's interface carried, whoever sent
        # it. Its entries come first; what the guest's instrumentation saw is
        # added where the wire does not already have it, and keeps its
        # process -- which a pcap cannot know.
        net = read_pcap(Path(self.pcap_path), self.results)
        if not net:
            net = {"hosts": [], "domains": [], "tcp": [], "udp": [], "icmp": [], "dns": [],
                   "http": [], "tls": [], "smtp": [], "irc": [], "dead_hosts": []}
        carried, given = self._service_transfers(net, nmap)
        for entry in carried:
            requester = entry["asked_by"]["process_id"]
            by = {"process_id": requester, "process_name": names_of.get(requester, ""),
                  "service": f"{entry['service']} (PID {entry['process_id']})", "source": "behavior"}
            (udp if entry["protocol"] == "udp" else tcp).append(
                {**{k: entry[k] for k in ("src", "sport", "dst", "dport", "time")}, **by})
            hosts[entry["dst"]].add(entry["dport"])
            http += [{"uri": q["uri"], "host": entry["host"], "method": q["method"], "port": entry["dport"],
                      "path": _path_and_port(q["uri"])[0], "data": "", "body": "",
                      "user-agent": entry["user_agent"], "version": "", "count": 1, **by} for q in entry["requests"]]
        # A URL given to BITS and the service's request for it are one; what
        # BITS never came to, or sent encrypted, has the call alone
        made = {r["uri"]: r for r in http if r.get("service") not in (None, service_transfers.BITS)}
        http = [r for r in http if r.get("service") != service_transfers.BITS or r["uri"] not in made]
        theirs = {q["uri"] for e in net.get("services", ()) if "requested_by" in e for q in e["requests"]}
        # A peer the sample reached through a service alone is on this list
        # by the service's own records: the wire's other entries of the
        # address may be anybody's
        # The names a service was asked by the sample to reach, BITS' proxy
        # among them, whose connection goes by the name in the request
        wanted = {_dns_name(e["host"]) for e in carried} | given
        other_names |= {_dns_name(e["host"]) for e in net.get("services", ())}
        self._drop_background(net, others - direct - own, other_names - asked.keys(), wanted, theirs - {r["uri"] for r in http})
        for request in net["http"]:
            if request["uri"] in made:
                for key in ("process_id", "process_name", "service"):
                    request.setdefault(key, made[request["uri"]][key])
        # One question for each type of a name: an A and an AAAA
        wire_dns = defaultdict(list)
        for entry in net["dns"]:
            wire_dns[_dns_name(entry["request"])].append(entry)
        for entry in dns:
            same = wire_dns.get(_dns_name(entry["request"]))
            if same is None:
                net["dns"].append(entry)
            for seen in same or ():
                seen.setdefault("process_id", entry["process_id"])
                seen.setdefault("process_name", entry["process_name"])
        known = {_dns_name(d["domain"]) for d in net["domains"]}
        net["domains"] += [d for d in domains if _dns_name(d["domain"]) not in known]
        # The rest of the wire's: nobody is credited with asking for it. It can
        # be the guest's own, and the report does not say that it is the sample's
        for kind, key in (("dns", "request"), ("domains", "domain")) if not asked.dropped else ():
            for entry in net[kind]:
                name = _dns_name(entry[key])
                if name not in asked and name not in wanted:
                    entry["unattributed"] = True
        wire_hosts = {h["ip"]: h for h in net["hosts"]}
        # A host's name: the one the guest's resolver gave for its address
        names = {a: domain for domain, addresses in answered.items() for a in addresses}
        for ip, ports in sorted(hosts.items()):
            if ip in wire_hosts:
                wire_hosts[ip]["ports"] = sorted(set(wire_hosts[ip]["ports"]) | {p for p in ports if p})
                if not wire_hosts[ip].get("hostname"):
                    wire_hosts[ip]["hostname"] = names.get(ip, "")
            else:
                net["hosts"].append({"ip": ip, "country_name": "", "hostname": names.get(ip, ""),
                                     "inaddrarpa": "", "ports": sorted(p for p in ports if p)})
        # A connection the wire has too is one connection: it gets the
        # process, which the pcap cannot know, and is not listed twice.
        for kind, mine in (("tcp", tcp), ("udp", udp)):
            wire = defaultdict(list)
            for flow in net[kind]:
                wire[(flow.get("dst"), flow.get("dport"))].append(flow)
            for entry in mine:
                same = wire.get((entry["dst"], entry["dport"]))
                if same is None:
                    net[kind].append(entry)
                    continue
                for flow in same:
                    if "service" in entry and "process_id" not in flow:
                        flow["service"] = entry["service"]
                    flow.setdefault("process_id", entry["process_id"])
                    flow.setdefault("process_name", entry["process_name"])
                # All of them have a process now: the next entry of this
                # peer has nothing to add, and there may be thousands of both
                same.clear()
        wire_uris = {r["uri"] for r in net["http"]}
        net["http"] += [r for r in http if r["uri"] not in wire_uris]
        return net

    def _service_transfers(self, net: dict, nmap: dict) -> tuple:
        """`services`: what the guest's service hosts sent while the sample
        ran; returned, and not among them, what a sample process asked for
        (service_transfers.py), and the hosts it gave BITS."""
        hosts = getattr(self.options, "service_hosts", None)
        if self.platform != TargetOs.WINDOWS or not hosts or getattr(self.options, "scope", "sample") != "sample":
            return [], set()
        jobs = bits_jobs.requests(aux_records(self.aux_path, bits_jobs.LOG), self._in_scope, self._process_name)
        self._bits_gaps(jobs)
        answers = defaultdict(list)
        for entry in net.get("dns", []):
            answers[str(entry.get("request") or "").lower().rstrip(".")] += [
                a.get("data") for a in entry.get("answers") or () if a.get("type") in ("A", "AAAA")]
        for item in nmap.get("dns_answers", []):
            answers[item["domain"].lower()] += item.get("answers") or []
        found = service_transfers.transfers(
            (r for r in aux_records(self.aux_path, "socketmon")
             if not self._in_scope(self._owner(r), r.get("TimeStamp"))),
            self._owner, hosts, self.results.get("behavior") or {}, answers,
            getattr(self.options, "sample_since", None) or 0.0, jobs.asked)
        others = [e for e in found if "asked_by" not in e]
        if others:
            net["services"] = others
        for entry in others:
            if "note" in entry:
                note(self.results, f"a transfer by the {entry['service']} service to {entry['dst']}:{entry['dport']}",
                     f"{entry['note']}; it is listed under the connections by Windows services (network.services), not as the sample's")
        return [e for e in found if "asked_by" in e], {a.host for a in jobs.asked if a.of_sample}

    def _bits_gaps(self, jobs: bits_jobs.Seen) -> None:
        """What is not known of the sample's own calls to BITS."""
        for (pid, name), missing in jobs.unread.items():
            note(self.results, f"what {name} (PID {pid}) gave the BITS service",
                 "a part of its messages could not be read, or was past the limit for one (64 KiB) or for all (16 MiB); the "
                 "number is of bytes", count=missing)
        keys = ((self.results.get("behavior") or {}).get("summary") or {}).get("keys", [])
        if jobs.placed and not jobs.called and service_transfers.opened_bits(keys):
            note(self.results, "what the sample gave the BITS service",
                 "it opened the BITS class, and none of its calls of " + " and ".join(bits_jobs.FUNCTIONS) + " gave the service "
                 "a file or a command: it only named a job or asked about some, it sent the message another way, or the hook "
                 "does not see it on this Windows")
        elif jobs.called and jobs.empty:
            note(self.results, "what is in some of the jobs the sample made with the BITS service",
                 "no call that was seen gave them a file or a command, as others got: it left them empty, or sent the message "
                 "another way", count=jobs.empty)

    def _drop_background(self, net: dict, addresses: set, names: set, wanted: set = frozenset(),
                         uris: set = frozenset()) -> None:
        """Take out of the wire's entries the ones the guest's other
        processes made: the pcap is the clone's whole interface, and a
        browser's, an updater's and the resolver's own traffic were listed
        as the sample's (three Windows jobs of 2026-11-12 had 18 hosts and
        11 HTTP requests each, none a sample process's). `addresses` are
        peers a socket plugin saw only processes outside the sample talk
        to, `names` ones only they were seen to ask for, but `wanted`,
        the names a service was asked by the sample to reach. `uris` are
        requests BITS made for another process. What no plugin
        attributed to anyone stays: a flow the instrumentation missed is
        still on the wire. A name does not go by the addresses it leads to:
        who owns the name chooses those, and could choose one that the
        guest's own processes talk to. How many went is `background`."""
        if getattr(self.options, "scope", "sample") != "sample" or not (addresses or names or uris):
            return
        dropped = Counter()

        def keep(kind, entries, background):
            kept = [e for e in entries if not background(e)]
            if len(kept) != len(entries):
                dropped[kind] = len(entries) - len(kept)
            net[kind] = kept

        keep("hosts", net.get("hosts", []), lambda e: e.get("ip") in addresses)
        for kind in ("tcp", "udp"):
            keep(kind, net.get(kind, []), lambda e: e.get("dst") in addresses or e.get("src") in addresses)
        keep("http", net.get("http", []), lambda e: e.get("dst") in addresses or e.get("uri") in uris)
        for kind in ("tls", "smtp", "irc"):
            keep(kind, net.get(kind, []), lambda e: e.get("dst") in addresses)
        theirs = names - wanted
        for kind, key in (("dns", "request"), ("domains", "domain")):
            keep(kind, net.get(kind, []), lambda e: _dns_name(e.get(key)) in theirs)
        if dropped:
            net["background"] = dict(dropped)


# -- tls keys -------------------------------------------------------------------

class TlsKeys(_Module):
    """tlsmon's session keys as `wireshark_key_file.txt`, beside the pcap.

    **The whole guest's**, where the rest of the report is the sample's:
    tlsmon hooks lsass.exe, which derives every process's Schannel keys, so
    a record's PID is lsass's (828 in three jobs of 2026-11-12) and it has
    no field naming the client -- `client_random` and `master_key` are all
    it carries. `keys` therefore counts every TLS session of the guest. The
    key file is for decrypting the capture, which is the whole guest's too."""

    key = "tlskeys"
    order = 2

    def run(self):
        lines = []
        for rec in aux_records(self.aux_path, "tlsmon"):
            if rec.get("client_random") and rec.get("master_key"):
                lines.append(f"CLIENT_RANDOM {rec['client_random']} {rec['master_key']}\n")
        if lines:
            Path(self.analysis_path, "wireshark_key_file.txt").write_text("".join(lines))
        return {"keys": len(lines)}


# -- falco ----------------------------------------------------------------------

class Falco(_Module):
    """Falco's rules over the Linux trace, the engine reading trace.log
    itself (`_TraceLog`). Returns `{alerts, coverage}`; the alerts are
    aggregated per (rule, process)."""

    key = "falco"
    order = 2

    def run(self):
        # Imported here: the falco package is Linux-only work and pulls in
        # the rule compiler; a Windows job should not pay for it.
        from .. import falco_analysis as fa
        from ...falco import events as falco_events
        from ...falco.engine import Engine
        from ...falco.fields import FieldTable
        from ...falco.rules import RuleSet

        config = getattr(self.options, "falco", None)
        profile = fa.FALCO_PROFILES.get(self.platform)
        if config is None or not config.enabled or profile is None:
            return {}
        started = time.monotonic()
        ruleset = RuleSet()
        for path in config.rules_files:
            ruleset.load_file(path)
        if config.local_rules_directory.is_dir():
            for path in sorted(config.local_rules_directory.glob("*.yaml")):
                ruleset.load_file(path)
        fa._lab_network_overrides(ruleset, getattr(self.options, "vlan", None))
        tables = {src: FieldTable(src, profile.users, config.procmon_env_filter)
                  for src in profile.sources}
        ruleset.compile(tables)
        engine = Engine(ruleset, tables, config.max_alerts)

        scope = None
        if getattr(self.options, "scope", "sample") == "sample":
            scope = set(getattr(self.options, "sample_pids", None) or ())

        class _TraceLog(falco_events.Trace):
            """falco's Trace over one trace.log: the same records in the same
            order as its merge of per-plugin logs -- each kept by that log's
            own filter, ordered by (EventUID, kind) through the same window."""

            def __init__(trace, analysis_dir, present, *args, **kwargs):
                super().__init__(analysis_dir, *args, **kwargs)
                trace.sysret = trace.stats.sysret = "sysret" in present
                trace.stats.procmon = "procmon" in present
                trace.stats.libmon = "libmon" in present
                trace.socket_endpoints = "unixsocketmon" in present

            def _records(trace):
                keep = {kind: (rank, fn, fixed) for rank, (kind, _, fn, fixed)
                        in enumerate(trace._sources())}

                def stream():
                    with (trace.dir / "trace.log").open("rb") as f:
                        for line in f:
                            rec, _ = read_record(line)
                            if rec is None:
                                continue
                            entry = keep.get(rec.get("Plugin"))
                            if entry is None or not entry[1](rec):
                                continue
                            rank, _, fixed = entry
                            uid = fixed if fixed is not None else falco_events._event_uid(rec)
                            yield (uid, rank, rec["Plugin"], rec)

                return falco_events._windowed(stream(), trace.config.reorder_window)

        present = set(getattr(self.options, "trace_plugins", None) or ())
        trace = _TraceLog(
            Path(self.analysis_path), present,
            falco_events.TraceConfig(env_filter=frozenset(config.procmon_env_filter),
                                     users=profile.users),
            syscall_types=engine.event_types("syscall"),
            libmon_types=engine.event_types("libmon") if "libmon" in tables else set(),
            scope=scope,
        )
        # Not what a process did before the sample took it over, nor what
        # another one with the same PID did
        result = engine.run(trace, keep=lambda ev: self._in_scope(ev.pid, ev.time))
        if result.dropped_alerts:
            note(self.results, "the Falco alerts",
                 "a rule is listed for each process it matched in, up to this many lines; every rule that matched is "
                 "there, and the matches in further processes are only counted",
                 limit=config.max_alerts, count=result.dropped_alerts)
        return {
            "alerts": [{**alert, "first_seen": alert["time"]} for alert in result.alerts],
            "coverage": {
                "scope_pids": sorted(scope) if scope is not None else None,
                "seconds": round(time.monotonic() - started, 3),
                "records": trace.stats.records, "events": trace.stats.events,
                "alerts_written": result.matched, "alerts_dropped": result.dropped_alerts,
                "rules_matched": {name: o.matched for name, o in result.outcomes.items() if o.matched},
                # What each rule came to:
                # a rule that could not be evaluated is not one that found
                # nothing. `ok` rules that neither matched nor were left
                # undetermined are only counted.
                "rules_by_status": dict(Counter(rule.status for rule in ruleset.rules.values())),
                "rules": [
                    {"rule": rule.name, "status": rule.status, "reason": rule.reason,
                     "matched": outcome.matched if outcome else 0,
                     "undetermined": outcome.undetermined if outcome else 0,
                     "missing": dict(outcome.missing.most_common(8)) if outcome else {}}
                    for rule, outcome in ((rule, result.outcomes.get(rule.name))
                                          for rule in ruleset.rules.values())
                    if rule.status != "ok" or (outcome and (outcome.matched or outcome.undetermined))],
                "warnings": ruleset.warnings,
            },
        }


MODULES = (Dropped, ProcDump, MemDumps, Network, TlsKeys, Falco)