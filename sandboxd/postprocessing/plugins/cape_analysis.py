"""CAPE's processing over the job's trace.log: `results`, as CAPE builds it.

`cape_plugin/trace_split.py` cuts trace.log into CAPE's `logs/` layout, one
file per process; `RunProcessing` then runs CAPE's processing modules over
it (BehaviorAnalysis, and the capa pass at its end) exactly as CAPE does.

The per-process logs live in a temporary directory inside the job, and **for
as long as anything reads `calls`**: each process's calls are a lazy iterator
that re-reads its file (CAPE's ParseProcessLog), so the signatures, when they
run, must run inside the same `with`. The directory's leading dot and its
deletion keep it out of the log index and the upload.
"""
from __future__ import annotations

import gzip
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
import logging
import tempfile
import threading
import time
from pathlib import Path, PureWindowsPath
from typing import Optional

import orjson

from ...config import ANALYSIS_USERNAME
from ...guests import PATHS, TargetOs, component_is_launchable
from ..drakvuf_records import DRAKVUF_ADDRESSED_STRING, unescape_drakvuf
from .. import clrjit, first_run
from ..paths import CAPE_RESULTS, DUMPS_DIR, EXTRACTED_DIR
from .cape_plugin import (
    CapeOptions, RunProcessing, RunSignatures, load_signatures, split_by_process,
)
from .cape_plugin import incomplete
from .cape_plugin.behaviour import OwnProcess
from .cape_plugin.filetype import package
from .cape_plugin.modules import FileInfo, Scans, aux_records
from .cape_plugin.service_transfers import hosts_of
from .cape_plugin import shorten
from .cape_plugin.static import elf_info, file_static, pe_info
from .cape_plugin.timeline import TIMELINE_INDEX, TIMELINE_LOG, write_timeline
from .cape_plugin.trace_split import CREATIONS, MAX_FILE_USES, MAX_RETURNS_KEPT, NAMES_LOG, PLACED_LOG
from .cape_plugin.winpaths import FileNames
from .pack_dirs import archive_limits, left_out
from .plugin_base import CapeConfigSection, PostprocessContext

log = logging.getLogger(__name__)


# The guest's type, in `file`'s words: what DRAKVUF traced is a 64-bit
# Windows or Linux userland, whatever the sample itself was. capa's CAPE
# extractor reads format, OS and arch out of it (`info.guest_type`,
# capa_integration.capa_inputs) -- so a 32-bit sample or a script gets its
# dynamic pass all the same. It is `target.file.type` only for a job whose
# sample file the daemon did not pass: the sample's own type otherwise
# (FileInfo.describe: libmagic's, else filetype.sniff's).
TARGET_FILE_TYPE = {
    TargetOs.WINDOWS: "PE32+ executable (GUI) x86-64, for MS Windows",
    TargetOs.UBUNTU: "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), for GNU/Linux",
    # BlissOS is Android-x86: an x86-64 Linux kernel, which is all capa asks.
    TargetOs.ANDROID: "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), for GNU/Linux",
}

# `info.package` of a job whose sample file is not at hand, as before
# 2026-11-12; with the file it is filetype.package's answer.
DEFAULT_PACKAGE = {TargetOs.WINDOWS: "exe", TargetOs.UBUNTU: "generic", TargetOs.ANDROID: "generic"}


_DOCUMENTS = (".doc", ".docx", ".docm", ".dot", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlam", ".ppt", ".pptx", ".pptm", ".pub", ".rtf")
# KNOWN GAP: what CAPE reads out of these files (`target.file.dotnet`, `office`,
# `pdf`, `java`) and nothing here does. The signatures that look at it say "no
# match", so a report of such a sample says that it was not read
_NOT_READ = (
    (("Mono/.Net assembly",), (), "the assembly attributes of the .NET sample, by which its packer is known"),
    (("Composite Document File", "Microsoft Word", "Microsoft Excel", "Microsoft PowerPoint", "Microsoft Office", "Microsoft OOXML",
      "Rich Text Format"), _DOCUMENTS, "the macros, links and embedded objects of the document that the sample is"),
    (("PDF document",), (".pdf",), "the scripts, links and embedded files of the PDF document that the sample is"),
    (("Java archive", "compiled Java class"), (".jar", ".class"), "the code of the Java program that the sample is"),
)


def _not_read(sample: Path, file_type: str, cut: dict) -> None:
    if "MSI Installer" in file_type or sample.suffix.lower() in (".msi", ".msp"):
        return          # a composite document file as well, and no document
    for types, suffixes, what in _NOT_READ:
        if any(t in file_type for t in types) or sample.suffix.lower() in suffixes:
            incomplete.note(cut, what, "nothing here reads them from the file, and the signatures that ask for them cannot match")
            return


def cape_yara_rules(cfg: CapeConfigSection) -> Path:
    """CAPE's family YARA rules, where the community checkout keeps them."""
    return Path(cfg.community) / "data" / "yara" / "CAPE"


def _target(os_: TargetOs, sample: Optional[Path], yara_rules, cape_rules=None,
            cut: Optional[dict] = None, scans: Optional[Scans] = None, work_dir: Optional[Path] = None) -> dict:
    """CAPE's `target`: the sample's own hashes, type, YARA hits, PE or
    ELF fields and format-free static facts when the daemon passed it; otherwise the guest's type and no
    hashes, which is all a trace alone can say. The guest's type is no
    stand-in for a sample whose type is unknown: that one is `data`.
    `cut`: takes what was left out of it (cape_plugin/incomplete.note).
    `work_dir`: where the daemon's own records of the sample are. Never the
    sample's directory: the sample could have the name of one of them."""
    cut = {} if cut is None else cut
    # `name` and `path` always: signatures index them without asking
    # (mimics_extension raised KeyError on every job without a sample file)
    file = {"name": "", "path": "", "type": TARGET_FILE_TYPE[os_], "md5": "", "sha1": "", "sha256": "",
            "yara": [], "cape_yara": []}
    if sample is not None and sample.is_file():
        file = FileInfo(yara_rules, cape_rules, scans).describe(sample)
        file["name"] = sample.name
        file["type"] = file["type"] or "data"
        _not_read(sample, file["type"], cut)
        pe = pe_info(sample, cut)
        if pe:
            file["pe"] = pe
        # An ELF's headers (CAPE's parse_elf names), and for any format its
        # entropy, strings, archive members and text: static.py has why
        # these are keys no signature reads.
        elf = elf_info(sample, cut)
        if elf:
            file["elf"] = elf
        facts = file_static(sample, cut)
        if facts:
            file["static"] = facts
        if work_dir is None:
            return {"category": "file", "file": file}
        # The sample's own functions as located before the run, and which
        # of them were hooked (sandboxd/samplehooks.py, through stages).
        located = work_dir / "located.json"
        if located.is_file():
            try:
                file["located"] = json.loads(located.read_text())
            except ValueError:
                pass
        # And of what it dropped during the run (sandboxd/stagehooks.py)
        stages = []
        for found in sorted(work_dir.glob("located.stage*.json")):
            try:
                stages.append(json.loads(found.read_text()))
            except ValueError:
                pass
        for one in (file.get("located") or {}, *stages):
            if one.get("cut"):
                incomplete.note(cut, "functions located in the sample's programs", one["cut"])
        if stages:
            file.setdefault("located", {})["stages"] = stages
        # And in a run's memory (sandboxd/stagehints.py): `applied` says
        # whether this trace is a second run's, with those `hooked`
        # functions hooked, or the run they were found in
        hints = work_dir / "hints.json"
        if hints.is_file():
            try:
                second = file.setdefault("located", {})["second_pass"] = json.loads(hints.read_text())
                if second.get("cut"):
                    incomplete.note(cut, "functions only in the sample's memory", second["cut"])
            except ValueError:
                pass
    return {"category": "file", "file": file}


def _cut_during_the_run(results: dict, work_dir: Optional[Path], recording_cuts: list = ()) -> None:
    """What the daemon cut or passed over while the sample ran, as it left it
    in the job's staging directory (stages.Analysis._write_incomplete).
    `recording_cuts`: those of the recording once more, from the command line,
    because a file that could not be written or read must not make a run Clean."""
    said = []
    if work_dir is not None:
        try:
            said = json.loads((work_dir / "incomplete.json").read_text())
        except (OSError, ValueError):
            pass
    for entry in (*said, *recording_cuts):
        incomplete.note(results, **entry)       # each of them once


def _hints_placed(results: dict, work_dir: Optional[Path], aux_dir: Optional[Path]) -> None:
    """How many of the functions a second run was given (`located.second_pass`,
    `hooked`) were hooked: `placed`. One is where the code it starts with is
    at its address, which a packer decides anew in each run."""
    second = ((results["target"].get("file") or {}).get("located") or {}).get("second_pass")
    if not isinstance(second, dict) or not second.get("applied") or work_dir is None:
        return
    try:
        # <module>,<label>,<hex offset>,when:<hex bytes>,...: how many have that name in that module
        lines = [line.split(",") for line in (work_dir / "hints.txt").read_text(errors="replace").splitlines() if ",when:" in line]
    except OSError:
        return
    wanted = Counter((_file_name(line[0]), line[1]) for line in lines)
    where = defaultdict(set)
    for rec in aux_records(aux_dir, PLACED_LOG):
        name = (_file_name(str(rec.get("DllName") or rec.get("Library") or "")), rec.get("Function"))
        if name in wanted:
            # apimon says the offset in the module, libmon the address in the process
            where[name].add(rec["Rva"] if "Rva" in rec else (rec.get("PID"), rec.get("Address")))
    placed = 0
    for name, places in where.items():
        by_process = Counter(place[0] for place in places if isinstance(place, tuple))
        placed += min(wanted[name], max(by_process.values()) if by_process else len(places))
    second["placed"] = placed
    if placed < len(lines):
        incomplete.note(results, f"the calls of {len(lines) - placed} of the {len(lines)} functions found in the first run's memory",
                        "they were not hooked in this run: the code they started with was not at its address, or no program with them ran",
                        count=len(lines) - placed)


def _guest_names(aux_dir: Optional[Path], sample_pids) -> dict:
    """`ComputerName`, from the answers to those who asked Windows for it, and
    the `UserName` of the account samples run under. Windows' own processes
    ask in every run, and are asked first: what is in a buffer of the sample's
    when the call returns is up to the sample."""
    answers = {True: Counter(), False: Counter()}
    for rec in aux_records(aux_dir, NAMES_LOG):
        given = dict(str(a).partition("=")[::2] for a in rec.get("Arguments") or ())
        text = DRAKVUF_ADDRESSED_STRING.match(given.get("lpBuffer") or "")
        # ComputerNameNetBIOS and ComputerNamePhysicalNetBIOS; the others are the DNS name's parts
        if text and rec.get("ReturnValue") not in (None, "0x0") and given.get("NameType", "0x0") in ("0x0", "0x4"):
            answers[rec.get("PID") in sample_pids][unescape_drakvuf(text.group(1))] += 1
    names = {"UserName": ANALYSIS_USERNAME}
    for name, _ in (answers[False] or answers[True]).most_common(1):
        if name:
            names["ComputerName"] = name
    return names


def _sent_requests(results: dict) -> bool:
    return bool(((results.get("behavior") or {}).get("network_map") or {}).get("http_requests"))


def _file_name(path: str) -> str:
    return path.replace("\\", "/").rpartition("/")[2].lower()


def _not_in_its_archive(results: dict, context: PostprocessContext) -> None:
    """Mark (`unpacked`) the files extracted.zip and dumps.zip will have no
    room for: they are uploaded on their own, or not at all where the job has
    no room for that either, and the page must not say they are in there."""
    entries = {EXTRACTED_DIR: results.get("dropped") or [],
               DUMPS_DIR: [region for proc in results.get("procmemory") or [] for region in proc["address_space"]]}
    for directory, files in left_out(context).items():
        if not files:
            continue
        names = {p.name for p in files}
        for entry in entries[directory]:
            if Path(entry["path"]).name in names:
                entry["unpacked"] = True
        incomplete.note(results, f"{directory}.zip, the archive of the " + (
            "files written in the guest" if directory == EXTRACTED_DIR else "memory regions"),
            "it is full (bytes): the files that did not fit are uploaded one by one, where the job has room for them",
            archive_limits(context)[directory][1], len(files))


def _package(analysis_dir: Path, os_: TargetOs) -> Optional[str]:
    """The package an APK job started: the component stages.py had the guest
    resolve, `com.example.app/.Main`."""
    try:
        # The guest wrote it, as long as it liked; a component is a line
        with open(analysis_dir / "launch-component", errors="replace") as f:
            component = f.read(1 << 16).strip()
    except OSError:
        return None
    return component.split("/")[0] if os_ == TargetOs.ANDROID and component_is_launchable(component) else None


def _trace_times(analysis_dir: Path) -> tuple:
    """(first, last) TimeStamp of trace.log, from its head and its tail."""
    stamp = re.compile(rb'"TimeStamp":\s*"?([0-9.]+)')
    first = last = 0.0
    with (analysis_dir / "trace.log").open("rb") as f:
        m = stamp.search(f.read(1 << 16))
        if m:
            first = float(m.group(1))
        f.seek(max(0, f.seek(0, 2) - (1 << 16)))
        found = stamp.findall(f.read())
        if found:
            last = float(found[-1])
    return first, last


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _json_default(obj):
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    return str(obj)


# The sample's calls, parsed, for the platform's call viewer: one gzip member
# per CALLS_PER_CHUNK calls of one process, laid end to end, and an index of
# where each member is. A page of the viewer is then one ranged read and one
# member to inflate, out of a file the platform never reads whole.
CALLS_LOG = "calls.jsonl.gz"
CALLS_INDEX = "calls_index.json"
CALLS_PER_CHUNK = 200
# Of JSON in one chunk: the page reads none of more than 8 MiB packed or 32 MiB of
# text, and long arguments fill that with far fewer calls
MAX_CHUNK_BYTES = 4 << 20
# A value past this is cut (and says so): a 4 KiB buffer DRAKVUF printed
# with \xHH escapes is about 16 K characters; nothing a reader pages through
# needs more.
MAX_ARGUMENT_CHARS = 8192
# The APIs a process's index lists by count, for the viewer's API filter
TOP_APIS = 300


def _call_row(call: dict) -> dict:
    """One parsed call as the viewer reads it: CAPE's call, its arguments'
    values bounded, `raw_value` dropped where it repeats `value`."""
    arguments = []
    for arg in call.get("arguments") or ():
        value = arg.get("value")
        if isinstance(value, str) and len(value) > MAX_ARGUMENT_CHARS:
            value = value[:MAX_ARGUMENT_CHARS] + "…[cut]"
        row = {"name": arg.get("name"), "value": value}
        if arg.get("pretty_value") not in (None, value):
            row["pretty"] = arg["pretty_value"]
        arguments.append(row)
    out = {
        "ts": call.get("timestamp"), "tid": call.get("thread_id"),
        "api": call.get("api") or call.get("syscall") or "",
        "kernel": "api" not in call, "category": call.get("category") or "",
        "status": call.get("status"), "return": call.get("return"),
        "caller": call.get("caller"), "repeated": call.get("repeated") or 0,
        "plugin": call.get("plugin"), "sources": call.get("sources"),
        "arguments": arguments,
    }
    if call.get("caller_known") is False:       # `caller` is not the code that made the call
        out["caller_known"] = False
    for name in ("last_error", "last_error_before", "last_error_by"):      # behaviour._keep_error
        if call.get(name) is not None:
            out[name] = call[name]
    return out


class _CallsLog:
    """CALLS_LOG and CALLS_INDEX, a process at a time."""

    def __init__(self, directory: Path):
        self.file = (directory / CALLS_LOG).open("wb")
        self.directory = directory
        self.offset = 0
        self.processes: dict = {}
        # clrjit.Timeline, when the caller wants the sample's compiled methods,
        # and what it raised: it reads files the sample made, and is no part
        # of the calls
        self.jit = None
        self.jit_error: Optional[Exception] = None

    def add(self, proc: dict, calls) -> int:
        """Write a process's calls; their count. A call's position is CAPE's
        `cid` (a signature's mark_call); the chunk that has it is found by the
        chunks' first calls, as one ends early at MAX_CHUNK_BYTES."""
        chunks, categories, apis, threads = [], Counter(), Counter(), set()
        count, batch, batch_categories, size = 0, [], Counter(), 0

        def flush():
            nonlocal batch, batch_categories, size
            if not batch:
                return
            member = gzip.compress(b"\n".join(batch) + b"\n", compresslevel=6)
            self.file.write(member)
            chunks.append([self.offset, len(member), count - len(batch), dict(batch_categories)])
            self.offset += len(member)
            batch, batch_categories, size = [], Counter(), 0

        for call in calls:
            row = _call_row(call)
            if self.jit is not None:
                try:
                    self.jit.add(proc.get("process_id"), row)
                except Exception as e:  # noqa: BLE001 - costs the JIT timeline, never the report
                    log.exception("the .NET methods could not be read")
                    self.jit, self.jit_error = None, e
            batch.append(orjson.dumps(row, default=_json_default))
            size += len(batch[-1])
            batch_categories[row["category"]] += 1
            categories[row["category"]] += 1
            apis[row["api"]] += 1
            if row["tid"] not in (None, ""):
                threads.add(str(row["tid"]))
            count += 1
            if len(batch) == CALLS_PER_CHUNK or size >= MAX_CHUNK_BYTES:
                flush()
        flush()
        self.processes[str(proc["seqid"])] = {
            "pid": proc.get("process_id"), "count": count,
            "threads": sorted(threads, key=lambda t: (len(t), t)),
            "categories": dict(categories.most_common()),
            "apis": dict(apis.most_common(TOP_APIS)),
            "chunks": chunks,
        }
        return count

    def close(self) -> None:
        self.file.close()
        (self.directory / CALLS_INDEX).write_bytes(orjson.dumps(
            {"version": 1, "chunk": CALLS_PER_CHUNK, "log": CALLS_LOG,
             "processes": self.processes}))


def write_results(path: Path, results: dict, sample: Optional[set] = None, jit=None) -> None:
    """`results` as JSON, each process's `calls` replaced by `call_count`;
    the calls of the processes in `sample` (seqids) beside it, in CALLS_LOG.
    Only the sample's: the guest's other processes are not the report's
    (operator, 2026-11-11), and with `scope="all"` they would be most of it."""
    behavior = results.get("behavior") or {}
    processes = []
    calls_log = _CallsLog(path.parent) if sample is not None else None
    if calls_log is not None:
        calls_log.jit = jit
    try:
        for proc in behavior.get("processes", []):
            calls = proc.get("calls")
            if calls is None:
                count = 0
            elif calls_log is not None and proc.get("seqid") in sample:
                count = calls_log.add(proc, calls)
            else:
                count = sum(1 for _ in calls)
            processes.append({**{k: v for k, v in proc.items() if k != "calls"}, "call_count": count})
    finally:
        if calls_log is not None:
            calls_log.close()
    # The sample's managed methods in the order the runtime compiled them
    compiled = None
    if calls_log is not None and calls_log.jit_error is not None:
        incomplete.module_failed(results, "dotnet_jit", calls_log.jit_error)
    elif jit is not None:
        compiled = jit.result()
        for gap in jit.gaps():
            incomplete.note(results, *gap)
    doc = {**results, "behavior": {**behavior, "processes": processes}}
    if compiled:
        doc["dotnet_jit"] = compiled
    path.write_bytes(_report_bytes(shorten.shortened(doc)))


def _report_bytes(doc: dict) -> bytes:
    """`doc` as JSON the platform reads: its largest lists cut where it is too
    large (shorten.fitted), and without the indentation where that is."""
    def dumps(value, option=0) -> bytes:
        return orjson.dumps(value, default=_json_default, option=orjson.OPT_NON_STR_KEYS | option)
    doc = shorten.fitted(doc, dumps)
    out = dumps(doc, orjson.OPT_INDENT_2)
    return out if len(out) <= shorten.MAX_BYTES else dumps(doc)


def _timeline(analysis_dir: Path, results: dict, split) -> None:
    """Every plugin's records of the sample, in time order, beside the calls
    log (cape_plugin/timeline.py): the platform's Timeline tab. A failure
    here costs the timeline, never the report it is built from, which is
    written before it and then says so; the partial files go, so the platform
    falls back rather than reading half of one."""
    try:
        rows = write_timeline(analysis_dir, results, split.sample, split.aux_dir, CALLS_LOG, CALLS_INDEX)
        log.info("timeline: %d rows", rows)
    except Exception as e:  # noqa: BLE001 - the report is already written and must ship
        log.exception("timeline not written")
        for name in (TIMELINE_LOG, TIMELINE_INDEX):
            (analysis_dir / name).unlink(missing_ok=True)
        said = ("the timeline of all the sample did", f"writing it failed ({type(e).__name__}): the page has the shorter list "
                "of events made for the signatures; the calls of each process are whole")
        incomplete.note(results, *said)
        try:
            path = analysis_dir / CAPE_RESULTS
            doc = orjson.loads(path.read_bytes())
            incomplete.note(doc, *said)
            again = path.with_name(CAPE_RESULTS + ".tmp")
            again.write_bytes(_report_bytes(doc))
            again.replace(path)
        except Exception:  # noqa: BLE001 - no room for a second copy: the first one stays
            log.exception("the report does not say that its timeline is missing")


def network_filter(cfg: CapeConfigSection) -> dict:
    """NetworkMap's NetworkFilter arguments from the config section: a list
    left unset keeps network_map.py's default."""
    out = {"include_domains": cfg.network_include_domains,
           "include_networks": cfg.network_include_networks}
    if cfg.network_exclude_domains is not None:
        out["exclude_domains"] = cfg.network_exclude_domains
    if cfg.network_exclude_networks is not None:
        out["exclude_networks"] = cfg.network_exclude_networks
    return out


def run_cape(context: PostprocessContext, cfg: CapeConfigSection,
             sample: Optional[Path] = None) -> dict:
    """Split, process, write `cape_results.json`; return `results`. The
    trace is compressed meanwhile (TraceCompression), and stays as it was if
    any of it raises."""
    compression: list = []

    def compress() -> None:
        if cfg.compress_trace:
            compression.append(TraceCompression(context.analysis_dir))

    try:
        results = _run_cape(context, cfg, sample, compress)
    except BaseException:
        for running in compression:
            running.cancel()
        raise
    for running in compression:
        running.finish()
    return results


def _run_cape(context: PostprocessContext, cfg: CapeConfigSection,
              sample: Optional[Path], compress) -> dict:
    """`compress` starts the trace's compression: called once the split's
    first pass, which forks, is over (trace_split.split_by_process)."""
    began = time.monotonic()
    analysis_dir = context.analysis_dir
    sample = sample or getattr(context, "sample", None)
    work_dir = getattr(context, "work_dir", None)
    started, ended = _trace_times(analysis_dir)
    windows = context.target_os == TargetOs.WINDOWS
    cut: dict = {}
    scans = Scans()
    target = _target(context.target_os, sample, str(context.config.yara.rules_directory),
                     str(cape_yara_rules(cfg)), cut, scans, work_dir)
    results = {
        # CAPE's analysisinfo, as far as a sandboxd job has the facts. Twenty
        # one signature files read `info.package` unconditionally.
        "info": {
            "id": analysis_dir.name, "version": "2.5-CAPE", "category": "file",
            # CAPE's package for the sample's type and name (filetype.package)
            "package": (package(target["file"]["type"], sample.name)
                        if sample is not None and sample.is_file() else DEFAULT_PACKAGE[context.target_os]),
            "machine": {"name": context.target_os.value, "platform": "windows" if windows else "linux"},
            "started": _iso(started), "ended": _iso(ended),
            "duration": int(max(0.0, ended - started)),
            # The trace's first TimeStamp as DRAKVUF wrote it: what the
            # platform shows every time relative to (t+seconds)
            "started_ts": started,
            # What capa reads format, OS and arch from: the guest's, not the
            # sample's own type (a script, a 32-bit PE), see TARGET_FILE_TYPE.
            # Unchanged by what `target.file.type` says of the sample.
            "guest_type": TARGET_FILE_TYPE[context.target_os],
        },
        "target": target,
        "statistics": {"processing": [], "signatures": [], "reporting": []},
        **cut,
    }
    _cut_during_the_run(results, work_dir, getattr(context, "recording_cuts", ()))
    with tempfile.TemporaryDirectory(dir=analysis_dir, prefix=".cape-") as tmp:
        logs = Path(tmp) / "logs"
        paths = PATHS[context.target_os]
        split = split_by_process(analysis_dir, logs, context.target_os,
                                 scope=cfg.scope, kernel_syscalls=cfg.kernel_syscalls,
                                 launch=(paths.shell, paths.delay, sample.name if sample is not None else None)
                                 if cfg.skip_launcher and paths.shell_stays else None,
                                 after_prelude=compress, package=_package(analysis_dir, context.target_os))
        s = split.stats
        log.info("trace split: %d processes (%d in the sample), %d lines, records %s, "
                 "%d syscalls paired / %d unpaired / %d kernel-mode dropped, "
                 "%d processes procmon never saw, %d lines not UTF-8, %d not JSON",
                 s.processes, len(split.sample), s.lines, dict(s.records), s.syscalls_paired,
                 s.syscalls_unpaired, s.kernel_syscalls_dropped, s.nodes_added, s.bad_utf8,
                 s.bad_json)
        results["trace_split"] = {
            "processes": s.processes, "sample_processes": len(split.sample),
            "records": dict(s.records), "merged": dict(s.merged),
            "syscalls_paired": s.syscalls_paired,
            "syscalls_unpaired": s.syscalls_unpaired,
            "kernel_syscalls_dropped": s.kernel_syscalls_dropped,
            "nodes_added": s.nodes_added, "bad_utf8": s.bad_utf8, "bad_json": s.bad_json,
            # Records a raw newline in a value had cut over several lines
            "joined": s.joined,
            "names_unresolved": s.names_unresolved,
            # Processes made the sample's by a sample process making them
            # run code (trace_split.follow_transfers), and how
            "followed": split.followed,
            "into_own": split.into_own,
            # Of sandboxd's launch (behaviour.mark_launcher), the processes
            # among those: the sample's since it took them over, by seqid
            "launcher_followed": sorted(split.launcher_followed),
            # Threads the sample made run, and memory it put somewhere, through
            # a handle nothing says whose it is, and creations that name no
            # process: targets nobody could follow
            "transfers_unresolved": [{"pid": pid, "time": ts, "call": call}
                                     for pid, ts, call in split.unresolved],
            # Bytes the sample wrote into a process outside it that nothing
            # made executable: data, not followed
            "remote_writes": [{"pid": pid, "target_pid": target, "time": ts, "call": call}
                              for pid, ts, target, call in split.remote_writes],
            # The sample, by seqid: the injected processes the tree knew, and
            # everything the report shows (theirs, their descendants', the
            # ones they took over). The platform renders nothing else.
            "roots": sorted(split.roots),
            "sample": sorted(split.sample),
        }
        for start in split.misnamed:
            # Both values, and no word of who is to blame: a shortcut's program differs from its file as well.
            # The names cut, because the page shows 300 characters of a reason (cape.MAX_REASON)
            file, program = (PureWindowsPath(name or "").name[:60] for name in (start["file"], start["program"]))
            given = f"DRAKVUF was given PID {start['pid']}, which runs {program or 'an unknown program'}" if start["pid"] else "DRAKVUF was given no process"
            others = ", ".join(map(str, start["others"][:5])) + (" and more" if start["count"] > 5 else "")
            incomplete.note(results, "which process is the sample", (
                f"{given}. The file that was started, {file}, runs in PID {others}. All of them are in this report" if others else
                f"{given}, and nothing in the trace shows it opening {file}. It did so before the recording began, or a "
                f"shortcut names it, or the sample is another process and not in this report"))
        results["trace_split"]["misnamed"] = split.misnamed
        if s.names_unresolved:
            incomplete.note(
                results, "the directory of some files the sample named",
                "named relative to a directory the trace does not show; they are listed as the sample gave them, "
                "without a leading /, and no signature or rule takes them for a full path",
                count=s.names_unresolved)
        if s.bad_json:
            incomplete.note(results, "records of the trace", "cut short or damaged, not JSON: what they told is missing",
                            count=s.bad_json)
        for seqid, count in s.before_takeover.items():
            p = split.tree.processes[seqid]
            if not p.started_for_sample:
                incomplete.note(
                    results, f"what {PureWindowsPath(p.procname).name} (PID {p.pid}) did before the sample was in it",
                    "taken for the guest's own and left out: trace_split.followed says when and how the sample took it over",
                    count=count)
        unnamed = sum(call in CREATIONS for _, _, call in split.unresolved)
        if unnamed:
            incomplete.note(results, "processes the sample created",
                            "the record of the creation names no process, for the handles it returned were changed "
                            "before they were read, and none was seen starting under the sample: what such a process "
                            "did is not here", count=unnamed)
        if len(split.unresolved) > unnamed:
            # How many processes is what nobody knows: fifty APCs are fifty threads, of one process or of fifty
            calls = len(split.unresolved) - unnamed
            incomplete.note(results, "processes the sample may have taken over",
                            f"{calls} time{'s' if calls > 1 else ''} it made a thread run, or wrote memory, through a "
                            "handle or a number that nothing in the trace says whose it is, or by a call the trace does "
                            "not have the end of: if that was another process, what it did from then on is not here. trace_split.transfers_unresolved has the calls")
        if split.remote_writes:
            incomplete.note(results, "what processes the sample wrote into did afterwards",
                            "it wrote into the memory of a process outside it, or mapped a section there, and nothing made those bytes executable: "
                            "taken for data, and the process was not followed. A return address or a pointer written "
                            "this way runs code that was there already. trace_split.remote_writes has the processes",
                            count=len({target for _, _, target, _ in split.remote_writes}))
        unread = sum(split.tree.processes[seqid].command_unread for seqid in split.sample - split.launcher)
        if unread:
            incomplete.note(results, "the command line of some processes",
                            "it could not be read from the process itself: `command_line_unread` marks them, and where "
                            "the commands, the timeline and the signatures have one, it is only their creator's word",
                            count=unread)
        if split.unread:
            incomplete.note(results, "what the sample did to other processes",
                            "records of one process writing into another, making it run code or loading a file could "
                            "not be read and were left out: a process the sample took over can be missing",
                            count=split.unread)
        if split.uses_past:
            incomplete.note(results, "the files the sample wrote that other processes ran",
                            "the trace has more processes started from a file, or loading one, than are kept: one "
                            "that ran a file the sample wrote can be missing", limit=MAX_FILE_USES,
                            count=split.uses_past)
        if split.calls_past:
            incomplete.note(results, "which of the sample's opens and writes the kernel refused",
                            "the trace has more opens and writes of files that other processes ran, or of other "
                            "processes' memory, than are kept until their returns are read: those past it count as "
                            "made, and a process can be followed for a write the kernel refused",
                            limit=MAX_RETURNS_KEPT, count=split.calls_past)
        if split.tree.unread:
            incomplete.note(results, "the process tree",
                            "procmon records that could not be read were left out: a process, its end or its "
                            "command line can be missing", count=split.tree.unread)
        app = _package(analysis_dir, context.target_os)
        if app and not any(f"the application {app} " in f["how"] for f in split.followed):
            incomplete.note(results, f"what the application {app} did",
                 "none of its processes was recognised in the trace: the report is of the `am start` that asked for it")

        options = CapeOptions(
            analysis_call_limit=cfg.call_limit,
            capa=cfg.capa,
            capa_rules=str(cfg.capa_rules),
            capa_seqids=set(split.sample),
            began=began,
            scope=cfg.scope,
            sample_pids=split.sample_pids,
            taken_over=split.taken_over,
            shared_pids=split.shared_pids,
            launcher=split.launcher,
            own_processes=[OwnProcess(p.pid, p.ts_from or 0.0, p.image or p.procname or "", p.ts_to is None,
                                      p.ts_to is None and p.by_procmon and bool(p.ts_from or p.seqid in split.roots))
                           for p in (split.tree.processes[s] for s in sorted(split.sample - split.launcher))],
            file_names=FileNames(split.volumes),
            yara_rules=str(context.config.yara.rules_directory),
            cape_yara_rules=str(cape_yara_rules(cfg)),
            scans=scans,
            falco=context.config.falco,
            vlan=context.vlan,
            trace_plugins=set(s.plugins),
            network_filter=network_filter(cfg),
            service_hosts=hosts_of(split.tree.processes) if windows else None,
            guest_names=_guest_names(split.aux_dir, set(split.sample_pids)) if windows else None,
            sample_since=min((split.tree.processes[s].ts_from or 0.0 for s in split.sample - split.launcher),
                             default=None),
        )
        RunProcessing(context=context, results=results, options=options, logs_path=logs,
                      aux_path=split.aux_dir).run()
        _hints_placed(results, work_dir, split.aux_dir)
        if windows and "ComputerName" not in options.guest_names and _sent_requests(results) and any(aux_records(split.aux_dir, NAMES_LOG)):
            incomplete.note(results, "whether the name of the guest's computer was in what the sample sent",
                            "the trace has who asked Windows for it (GetComputerName) and not what they were told, so it is not known here")
        scans.note_on(results)

        # Inside the `with`: evented signatures iterate the same lazy calls.
        if cfg.signatures:
            try:
                if load_signatures(cfg.community)["signatures"]:
                    RunSignatures(context=context, results=results, began=began).run()
                else:
                    incomplete.note(results, "the signatures, and the score", "there are none on this host to be run")
            except Exception as e:  # noqa: BLE001 - what the sample did is in the report without them
                log.exception("the signatures failed as a whole")
                incomplete.module_failed(results, "signatures", e)

        # After the signatures, which must not read it: a difference between two runs is no behaviour of this one
        try:
            first_run.add_to(results, work_dir)
        except Exception as e:  # noqa: BLE001 - the report of this run is whole without it
            log.exception("the first run was not compared with this one")
            incomplete.module_failed(results, "first_run", e)
        _not_in_its_archive(results, context)
        incomplete.settle(results)
        write_results(analysis_dir / CAPE_RESULTS, results, sample=split.sample,
                      jit=clrjit.Timeline(sample, (analysis_dir / EXTRACTED_DIR, analysis_dir / DUMPS_DIR)))
        # Inside the `with` too: the non-call plugins' records are read from
        # trace_split's aux logs, which go with the temporary directory.
        _timeline(analysis_dir, results, split)
    return results


class TraceCompression:
    """trace.log -> trace.log.gz beside the analysis, not after it.

    Compressing 3 GB took 40 s of a 246 s pass (a 20-minute Windows trace,
    2026-11-14) with the processor idle but for it. zlib works outside the
    interpreter's lock, so a thread does it while the trace is read for the
    analysis: no second process, and no memory but its megabyte of buffer.
    The raw file is removed by `finish`, once the analysis has read the last
    of it and the copy is complete (written under a temporary name).
    `cancel` leaves the trace as it was: an analysis that
    raised is uploaded with the raw trace, as before."""

    def __init__(self, analysis_dir: Path):
        self.src = analysis_dir / "trace.log"
        self.tmp = analysis_dir / "trace.log.gz.tmp"
        self.dst = analysis_dir / "trace.log.gz"
        self._stop = threading.Event()
        self._error: Optional[BaseException] = None
        self._thread = threading.Thread(target=self._run, name="compress-trace", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            with self.src.open("rb") as fin, gzip.open(self.tmp, "wb", compresslevel=6) as fout:
                while not self._stop.is_set():
                    block = fin.read(1 << 20)
                    if not block:
                        break
                    fout.write(block)
        except BaseException as exc:  # noqa: BLE001 - reported by finish, in the caller's thread
            self._error = exc

    def finish(self) -> None:
        self._thread.join()
        if self._error is not None:
            self.tmp.unlink(missing_ok=True)
            raise self._error
        self.tmp.replace(self.dst)
        self.src.unlink()

    def cancel(self) -> None:
        self._stop.set()
        self._thread.join()
        self.tmp.unlink(missing_ok=True)


def compress_trace(analysis_dir: Path) -> None:
    """trace.log -> trace.log.gz, the raw file removed only once the copy is
    complete."""
    TraceCompression(analysis_dir).finish()


def cape_analysis(context: PostprocessContext) -> None:
    cfg = context.config.cape
    if not cfg.enabled:
        log.info("cape_analysis is disabled (SANDBOXD_POSTPROCESS_CAPE)")
        return
    run_cape(context, cfg)