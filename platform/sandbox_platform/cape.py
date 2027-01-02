"""The CAPE report of one run: `cape_results.json`, read back for the job page.

`sandboxd/postprocessing/plugins/cape_analysis.py` writes it on Dom0: CAPE's
processing modules and signatures over the run's trace. This module is its
only reader. Everything in it is what the sample did -- process names,
command lines, paths, registry keys, URLs, buffers -- so it is untrusted
input, read with the discipline `report.py` had for its predecessor:

- **Bounded before it is parsed.** A read stops at MAX_RESULTS_BYTES; every
  string is cut at MAX_STRING and every list at MAX_ITEMS before pydantic sees
  them, so the cost of a page is a function of these constants.
- **Lenient about shape, strict about type -- per section.** A key this module
  does not know is ignored. A section whose types are wrong is dropped and
  named in `Report.section_errors`; the rest of the report still renders,
  because one signature's odd data must not blank a page of facts.
- **Never raises into a page.** `for_job` returns a `Loaded` whose `error`
  names what went wrong; the templates render that sentence.

**The sample's processes only.** The page is the malware's, not the guest's
(operator, 2026-11-11): every section is cut to the processes in
`trace_split.sample` -- the injected ones, their descendants, the ones they
took over -- right after loading. sandboxd already writes the sample's alone
under its default scope; this makes a `scope="all"` run read the same, and
keeps the browser's page the size of what the sample did.

Rendering is Jinja with autoescape on, and nothing under `templates/tabs/`
marks report text `| safe`; `tests/test_ui.py` counts the marks.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from bisect import bisect_right
from collections import deque
from collections.abc import Hashable
from dataclasses import dataclass, field
from functools import cached_property
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, field_validator, model_validator

from . import indicators as iocs
from . import loading
from . import manifest as manifest_schema
from . import verdict
from . import objects
from .enums import MalStatus

log = logging.getLogger("sandbox_platform.cape")

RESULTS_NAME = "cape_results.json"

# 78 KB for a one-process Windows run (samples/trace-windows.log through the
# CAPE pass, 2026-11-11); the calls are not in it (calls.py). 64 MiB leaves
# room for a sample that touches thousands of files and keys, and is still
# one read.
MAX_RESULTS_BYTES = 64 * 1024 * 1024

# Per string and per list, applied before validation. An encrypted buffer
# is the longest string the report carries: 4 KiB printed with \xHH escapes.
MAX_STRING = 16 * 1024
MAX_ITEMS = 20_000
MAX_DEPTH = 16
TRUNCATED = "…[truncated]"

# What the report says it leaves out (`Report.incomplete`): entries shown, and
# characters of each text. Both can come from the sample.
MAX_INCOMPLETE = 50
MAX_REASON = 300

#: Entries of one kind (TCP, UDP, DNS, HTTP) the Network tab has of what the
#: capture shows and no process is credited with. The sample chooses how many
#: there are and which come first, so they are the first half and the last.
MAX_UNATTRIBUTED = 100

#: Words the report's header has room for
MAX_TAGS = 12

#: Processes the Behaviour tab draws, twice each, and levels of them. A template
#: calls itself for a process's children, so a chain of a few hundred was a 500.
MAX_DRAWN = 500
MAX_DRAWN_DEPTH = 50

#: ATT&CK's enterprise tactics, in the matrix's order
TACTICS = ("Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
           "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
           "Collection", "Command and Control", "Exfiltration", "Impact")

#: Connections of Windows' services the Network tab lists, and requests of
#: one: through them a sample chooses how many there are.
MAX_SERVICES = 200
MAX_SERVICE_REQUESTS = 20


class _Lenient(BaseModel):
    model_config = ConfigDict(extra="ignore")


Number = int | float


def _line(value: object) -> str:
    """One short line of a text, or "" for anything that is not one."""
    if not isinstance(value, str):
        return ""
    text = " ".join(value[:4 * MAX_REASON].split())
    return text if len(text) <= MAX_REASON else text[:MAX_REASON - 1] + "…"


def _count(value: object) -> int | None:
    # Bounded, because a number of thousands of digits is a slow one to print
    return value if type(value) is int and 0 <= value < 1 << 63 else None


#: A text of the sample's shown in a line: cut there, "" for anything else.
Line = Annotated[str, BeforeValidator(_line)]

#: The same where "" says something and nothing (None) says something else.
MaybeLine = Annotated[str | None, BeforeValidator(lambda value: _line(value) if isinstance(value, str) else None)]
#: A text as long as it is (`_cut` has cut it), None for anything else
MaybeText = Annotated[str | None, BeforeValidator(lambda value: value if isinstance(value, str) else None)]
#: A number, None for anything else
MaybeCount = Annotated[int | None, BeforeValidator(_count)]

#: Why YARA did not look at an entry: sandboxd's `scan_error`. Never a reason
#: to drop the entry, whatever is in it.
ScanError = Annotated[str, BeforeValidator(
    lambda v: "" if v is None else _line(v) or "for a reason that could not be read")]


@dataclass(frozen=True)
class Incomplete:
    """One thing that was cut, skipped or not scanned, by the host (its
    `incomplete` list) or by this module."""
    what: str
    why: str = ""
    limit: int | None = None
    count: int | None = None
    recording: bool = False     # it is missing in what was recorded, and not in what was made of it


#: The entries about the recording in a report from before they were marked (2026-12-31), as "what: why". The capture's
#: name is on another one too: that it was not read to its end, and then it is there
_OF_THE_RECORDING = re.compile(r"(the trace|the sample's start): |the packet capture: it was ended at its size limit")


def _left_out(said: object, cuts: dict[str, int | None], errors: dict[str, str]) -> list[Incomplete]:
    out, bad = [], 0
    if said is not None and not isinstance(said, list):
        said, bad = [], 1
    for entry in said or []:
        what = _line(entry.get("what")) if isinstance(entry, dict) else ""
        if what:
            why = _line(entry.get("why"))
            out.append(Incomplete(what, why, _count(entry.get("limit")), _count(entry.get("count")),
                                  entry.get("recording") is True or _OF_THE_RECORDING.match(f"{what}: {why}") is not None))
        else:
            bad += 1
    if bad:
        out.append(Incomplete("further entries of this list", "they could not be read", count=bad))
    out += [Incomplete(_line(at) or "the report", "nested deeper than this page reads" if n is None
                       else "longer than this page reads; the whole list is in cape_results.json",
                       None if n is None else MAX_ITEMS, n) for at, n in cuts.items()]
    out += [Incomplete(_line(name), _line(why)) for name, why in errors.items()]
    return out


#: What the first of a job's two runs had and this one has not, by kind, as the host lists it (sandboxd's
#: postprocessing/first_run.py) and in the page's words
FIRST_RUN_KINDS = (("signatures", "Signatures"), ("processes", "Programs run"), ("files", "Files written or deleted"),
                   ("hosts", "Hosts reached"), ("registry", "Registry keys written or deleted"))
#: Entries of one kind shown; the host lists as many
MAX_FIRST_RUN = 200


@dataclass(frozen=True)
class OnlyInFirst:
    """The entries of one kind, and how many are not among them."""
    label: str
    entries: list[str]
    more: int = 0
    renamed: int = 0
    not_compared: int = 0


def _first_run(said: object) -> list[OnlyInFirst] | None:
    """None where the report compares nothing; [] where nothing is missing."""
    if not isinstance(said, dict) or not isinstance(said.get("missing"), dict):
        return None

    def number(name: str, kind: str) -> int:
        return _count(said[name].get(kind)) or 0 if isinstance(said.get(name), dict) else 0

    out = []
    for kind, label in FIRST_RUN_KINDS:
        entries = said["missing"].get(kind)
        entries = entries if isinstance(entries, list) else []
        lines = [_line(f"{e.get('name')}: {e.get('description')}" if isinstance(e, dict) else e) for e in entries[:MAX_FIRST_RUN]]
        found = OnlyInFirst(label, [x for x in lines if x], max(0, len(entries) - MAX_FIRST_RUN) + number("more", kind),
                            number("renamed", kind), number("not_compared", kind))
        if found.entries or found.more or found.not_compared:
            out.append(found)
    return out


# --- the sections ------------------------------------------------------------

class Process(_Lenient):
    """One process of `behavior.processes`, with trace_split's identity of it
    (`seqid`, `parent_seqid`, times and exit, added for this page)."""
    process_id: int
    process_name: str = ""
    parent_id: int | None = None
    module_path: str = ""
    threads: list[str | int] = Field(default_factory=list)
    environ: dict[str, Any] = Field(default_factory=dict)
    file_activities: dict[str, list[str]] = Field(default_factory=dict)
    seqid: int | None = None
    parent_seqid: int | None = None
    started_ts: Number | None = None
    exited_ts: Number | None = None
    exit_code: int | None = None
    exit_code_str: str | None = None
    killed_by: int | None = None
    call_count: int = 0
    #: The program its creator said it was, where Windows ran another file;
    #: "" when the creator gave no name or had wiped it. None: the same file.
    claimed_path: MaybeLine = None
    #: The command line its creator's memory had when the call returned, where
    #: Windows had given the process another, or nobody can tell
    claimed_command_line: MaybeText = None
    #: The one Windows gave it, where that was replaced before the program ran
    created_command_line: MaybeText = None
    #: Its own could not be read: `command_line` is then "", which says nothing
    command_line_unread: bool = False

    @field_validator("command_line_unread", mode="before")
    @classmethod
    def _only_true(cls, value):
        return value is True

    @property
    def command_line_doubt(self) -> str:
        """What the tree's line says where the command line is not simply the
        one the process was created with; "" for every ordinary process."""
        if self.command_line_unread:
            return "command line not known"
        if self.created_command_line is not None:
            return "command line replaced before it ran"
        return "another command line claimed" if self.claimed_command_line is not None else ""

    @property
    def basename(self) -> str:
        name = self.process_name or self.module_path
        return name.replace("\\", "/").rsplit("/", 1)[-1] or name

    @property
    def claimed_name(self) -> str:
        """`claimed_path`'s file name, short enough for the tree's line."""
        path = self.claimed_path or ""
        name = path.replace("\\", "/").rsplit("/", 1)[-1] or path
        return name if len(name) <= 60 else name[:59] + "…"

    @property
    def command_line(self) -> str:
        value = self.environ.get("CommandLine")
        return value if isinstance(value, str) else ""

    @property
    def exited_with_error(self) -> bool:
        # NTSTATUS severity bits, where procmon named the code (Windows)
        return bool(self.exit_code_str) and self.exit_code is not None \
            and bool(self.exit_code & 0xC0000000)

    @property
    def ended(self) -> bool:
        return self.exited_ts is not None or self.exit_code is not None


class Signature(_Lenient):
    name: str
    description: str = ""
    categories: list[str] = Field(default_factory=list)
    severity: int = 1
    confidence: Number = 0
    weight: Number = 0
    references: list[str] = Field(default_factory=list)
    families: list[str] = Field(default_factory=list)
    data: list[Any] = Field(default_factory=list)
    alert: bool = False
    # From results["ttps"], joined by signature name in Report.signatures
    ttps: list[str] = Field(default_factory=list)
    mbcs: list[str] = Field(default_factory=list)

    @property
    def level(self) -> str:
        """CAPE's severity as a word: 1 low, 2 medium, 3 and over high."""
        return "high" if self.severity >= 3 else "medium" if self.severity == 2 else "low"


class TtpGroup(_Lenient):
    signature: str = ""
    ttps: list[str] = Field(default_factory=list)
    mbcs: list[str] = Field(default_factory=list)


class Capa(_Lenient):
    """CAPE's `capa_summary`: `ATTCK` and `MBC` as {tactic: ["Name:: id"]},
    `CAPABILITY` as {namespace: ["rule (N matches)"]}."""
    ATTCK: dict[str, list[str]] = Field(default_factory=dict)
    MBC: dict[str, list[str]] = Field(default_factory=dict)
    CAPABILITY: dict[str, list[str]] = Field(default_factory=dict)


class Event(_Lenient):
    """One `behavior.enhanced` event, with the process that made it."""
    event: str
    object: str
    timestamp: str | Number | None = None
    eid: int = 0
    data: dict[str, Any] = Field(default_factory=dict)
    pid: int | None = None
    seqid: int | None = None

    @property
    def target(self) -> str:
        """What the event is about, in one line."""
        d = self.data
        if self.event in ("move", "copy"):
            return f"{d.get('from') or ''} → {d.get('to') or ''}"
        for key in ("file", "regkey", "service", "windowname", "classname"):
            if d.get(key):
                return str(d[key])
        return ""


class Anomaly(_Lenient):
    name: str = ""
    pid: int | None = None
    category: str | None = None
    funcname: str | None = None
    message: str | None = None


class EncryptedBuffer(_Lenient):
    process_name: str = ""
    pid: int | None = None
    api_call: str = ""
    direction: str = "encrypt"
    buffer: str = ""
    buffer_size: int | None = None
    crypt_key: str | int | None = None
    algorithm: str | None = None
    key: str | None = None


class PInfo(_Lenient):
    process_id: int | None = None
    process_name: str = ""
    events: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)


class Endpoint(_Lenient):
    ip_port: str = ""
    ip: str = ""
    port: int | None = None
    pinfo: list[PInfo] = Field(default_factory=list)


class UnixSocket(_Lenient):
    path: str = ""
    pinfo: list[PInfo] = Field(default_factory=list)


class HostProcesses(_Lenient):
    host: str = ""
    pinfo: list[PInfo] = Field(default_factory=list)


class AgentProcesses(_Lenient):
    user_agent: str = ""
    pinfo: list[PInfo] = Field(default_factory=list)


class DnsIntent(_Lenient):
    process: PInfo = Field(default_factory=PInfo)
    api: str = ""
    sources: list[str] = Field(default_factory=list)
    answers: list[str] = Field(default_factory=list)


class DnsIntents(_Lenient):
    domain: str
    intents: list[DnsIntent] = Field(default_factory=list)


class DnsAnswers(_Lenient):
    domain: str
    answers: list[str] = Field(default_factory=list)


class HttpRequest(_Lenient):
    url: str | None = None
    host: str | None = None
    method: str | None = None
    user_agent: str | None = None
    process_id: int | None = None
    process_name: str | None = None
    time: str | Number | None = None
    api: str = ""
    source: str = ""


class NetworkMap(_Lenient):
    endpoint_map: list[Endpoint] = Field(default_factory=list)
    listeners: list[Endpoint] = Field(default_factory=list)
    unix_sockets: list[UnixSocket] = Field(default_factory=list)
    http_host_map: list[HostProcesses] = Field(default_factory=list)
    dns_intents: list[DnsIntents] = Field(default_factory=list)
    dns_answers: list[DnsAnswers] = Field(default_factory=list)
    http_requests: list[HttpRequest] = Field(default_factory=list)
    user_agents: list[AgentProcesses] = Field(default_factory=list)
    filtered: dict[str, int] = Field(default_factory=dict)
    #: What that was, by kind (200 of each at most, a host's limit), and how
    #: often it was something not among them; {} in a report from before
    filtered_names: dict[str, list[Line]] = Field(default_factory=dict)
    filtered_unnamed: dict[str, int] = Field(default_factory=dict)


class Flow(_Lenient):
    src: str = ""
    sport: int | None = None
    dst: str = ""
    dport: int | None = None
    time: Number | None = None
    process_id: int | None = None
    process_name: str | None = None
    #: The Windows service that connected for the process, as `BITS (PID 730)`
    service: Line = ""
    source: str = ""


class Host(_Lenient):
    ip: str = ""
    hostname: str = ""
    ports: list[int] = Field(default_factory=list)


class DnsAnswer(_Lenient):
    type: str = ""
    data: str = ""


class DnsRecord(_Lenient):
    request: str = ""
    type: str = ""
    answers: list[DnsAnswer] = Field(default_factory=list)
    process_id: int | None = None
    process_name: str | None = None
    source: str = ""


class PcapHttp(_Lenient):
    uri: str | None = None
    host: str = ""
    dst: str = ""
    method: str = ""
    user_agent: str = Field("", alias="user-agent")
    process_id: int | None = None
    process_name: str | None = None
    source: str = ""
    model_config = ConfigDict(extra="ignore", populate_by_name=True)


class Network(_Lenient):
    """CAPE's `network`: what the behaviour attributed to a process
    (`source: behavior`) and what only the capture shows."""
    hosts: list[Host] = Field(default_factory=list)
    tcp: list[Flow] = Field(default_factory=list)
    udp: list[Flow] = Field(default_factory=list)
    dns: list[DnsRecord] = Field(default_factory=list)
    http: list[PcapHttp] = Field(default_factory=list)


class ServiceRequest(_Lenient):
    method: Line = ""
    uri: Line = ""


class Requester(_Lenient):
    process_id: MaybeCount = None
    process_name: Line = ""
    url: Line = ""


class ServiceTransfer(_Lenient):
    """One of `network.services`: a connection a Windows service made while
    the sample ran, which nothing in the trace says the sample asked for."""
    service: Line = ""
    process_id: MaybeCount = None
    protocol: Line = ""
    dst: Line = ""
    dport: MaybeCount = None
    time: Any = None
    host: Line = ""
    user_agent: Line = ""
    count: MaybeCount = None
    requests: list[ServiceRequest] = Field(default_factory=list)
    requests_more: int = 0
    #: The sample used the service, so this may be its transfer
    note: Line = ""
    #: The other process that gave BITS this job, where its call was seen
    requested_by: Requester | None = None

    @model_validator(mode="before")
    @classmethod
    def _few_requests(cls, data):
        if not isinstance(data, dict):
            return data
        asked = data.get("requests")
        asked = [r for r in asked if isinstance(r, dict)] if isinstance(asked, list) else []
        return {**data, "requests": asked[:MAX_SERVICE_REQUESTS], "requests_more": max(0, len(asked) - MAX_SERVICE_REQUESTS)}


class YaraHit(_Lenient):
    name: str = ""
    namespace: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)
    strings: list[str] = Field(default_factory=list)


class FileFacts(_Lenient):
    """A file CAPE described (FileInfo.describe): the target, a dropped file,
    a process dump. `path` is a Dom0 path and never shown."""
    name: str | list[str] = ""
    path: str = ""
    size: int | None = None
    type: str = ""
    crc32: str = ""
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    sha512: str = ""
    yara: list[YaraHit] = Field(default_factory=list)
    cape_yara: list[YaraHit] = Field(default_factory=list)
    scan_error: ScanError = ""

    @property
    def display_name(self) -> str:
        if isinstance(self.name, list):
            return self.name[0] if self.name else ""
        return self.name

    @property
    def stored_name(self) -> str:
        """The file's name in the job's artifacts (its Dom0 path's last part)."""
        return self.path.replace("\\", "/").rsplit("/", 1)[-1]

    @property
    def hits(self) -> list[YaraHit]:
        return [*self.yara, *self.cape_yara]


class Dropped(FileFacts):
    guest_paths: list[str] | str = Field(default_factory=list)
    pid: int | None = None
    #: Every process that wrote these bytes, where there were several
    pids: list[int] = Field(default_factory=list)
    process_name: str = ""
    process_path: str = ""
    reason: str = ""
    #: extracted.zip had no room for it: an artifact of its own, or nowhere
    unpacked: bool = False

    @model_validator(mode="before")
    @classmethod
    def _joined_pids(cls, data):
        """Reports from before 2026-12-24 have all writers in `pid`, as CAPE
        does: "4100,4188"."""
        if isinstance(data, dict) and isinstance(data.get("pid"), str) and "," in data["pid"]:
            pids = [int(p) for p in data["pid"].split(",") if p.isdecimal() and len(p) <= 10]
            data = {**data, "pid": pids[0] if pids else None, "pids": pids}
        return data

    def written_by(self, mine) -> Dropped | None:
        """This file as the page shows it: the writers that are the sample's,
        None when none is."""
        pids = [p for p in dict.fromkeys(self.pids or [self.pid]) if mine(p)]
        return self.model_copy(update={"pid": pids[0], "pids": pids}) if pids else None

    @property
    def guest_path(self) -> str:
        if isinstance(self.guest_paths, list):
            return self.guest_paths[0] if self.guest_paths else ""
        return self.guest_paths

    @property
    def all_guest_paths(self) -> list[str]:
        """Every path the sample wrote these bytes to: fileextractor keeps
        one copy of identical content written under several names."""
        if isinstance(self.guest_paths, list):
            return self.guest_paths
        return [self.guest_paths] if self.guest_paths else []

    @property
    def archive_name(self) -> str:
        """Its member name in `extracted.zip`, where sandboxd packs the
        `extracted/` directory (pack_dirs.compress_extracted)."""
        return f"extracted/{self.stored_name}" if self.stored_name else ""


class ProcDump(FileFacts):
    pid: int | None = None
    process_name: str = ""
    target_pid: int | None = None
    target_process: str = ""
    dump_size: str | int | None = None
    compression: str | None = None
    status: str | None = None


class Region(_Lenient):
    start: str = ""
    end: str = ""
    size: str = ""
    path: str = ""
    sha256: str = ""
    type: str = ""
    method: str | None = None
    reason: str | None = None
    target_pid: int | None = None
    scan_error: ScanError = ""
    #: As `Dropped.unpacked`, of dumps.zip
    unpacked: bool = False

    @property
    def stored_name(self) -> str:
        return self.path.replace("\\", "/").rsplit("/", 1)[-1]


class ProcMemory(_Lenient):
    pid: int | None = None
    name: str = ""
    proc_path: str = ""
    yara: list[YaraHit] = Field(default_factory=list)
    address_space: list[Region] = Field(default_factory=list)
    scan_error: ScanError = ""


class Section(_Lenient):
    name: str = ""
    virtual_address: str = ""
    virtual_size: str = ""
    size_of_data: str = ""
    characteristics: str = ""
    entropy: str = ""


class ImportedSymbol(_Lenient):
    address: str = ""
    name: str = ""


class ImportedDll(_Lenient):
    dll: str = ""
    imports: list[ImportedSymbol] = Field(default_factory=list)


class Export(_Lenient):
    address: str = ""
    name: str = ""
    ordinal: int | None = None


class NameValue(_Lenient):
    name: str = ""
    value: str = ""


class Pe(_Lenient):
    imagebase: str = ""
    entrypoint: str = ""
    machine_type: str = ""
    timestamp: str = ""
    imphash: str = ""
    sections: list[Section] = Field(default_factory=list)
    imports: dict[str, ImportedDll] = Field(default_factory=dict)
    exports: list[Export] = Field(default_factory=list)
    versioninfo: list[NameValue] = Field(default_factory=list)
    overlay: dict[str, Any] | None = None
    pdbpath: str | None = None

    @field_validator("versioninfo")
    @classmethod
    def _distinct(cls, value: list[NameValue]) -> list[NameValue]:
        """Each (name, value) once, in first-seen order. pefile reads one
        StringTable per language of the version resource, and an installer
        carrying 29 translations of the same four strings listed them 29
        times (SteamSetup.exe, job bd31b474, 2026-11-14). static.py dedupes
        since; this keeps the reports written before that readable."""
        seen: set[tuple[str, str]] = set()
        out = []
        for item in value:
            if (item.name, item.value) not in seen:
                seen.add((item.name, item.value))
                out.append(item)
        return out

    @property
    def dlls(self) -> list[tuple[str, ImportedDll]]:
        """What it imports, by DLL in name order: (name, DLL)."""
        return sorted(self.imports.items(), key=lambda item: item[0].lower())


class ElfSection(_Lenient):
    name: str = ""
    type: str = ""
    addr: str = ""
    size: int | None = None
    offset: str = ""
    flags: str = ""
    entropy: str = ""


class ElfSegment(_Lenient):
    type: str = ""
    addr: str = ""
    flags: str = ""
    size: int | None = None
    offset: str = ""
    filesz: int | None = None


class ElfSymbol(_Lenient):
    value: str = ""
    type: str = ""
    bind: str = ""
    ndx_name: str = ""
    table: str = ""
    section: str = ""


class ElfNote(_Lenient):
    owner: str = ""
    type: str = ""
    size: int | str | None = None
    note: str = ""


class Elf(_Lenient):
    """An ELF's headers (sandboxd cape_plugin/static.py::elf_info): CAPE's
    parse_elf names, and what static.py adds beside them."""
    file_header: dict[str, str | int | None] = Field(default_factory=dict)
    section_headers: list[ElfSection] = Field(default_factory=list)
    program_headers: list[ElfSegment] = Field(default_factory=list)
    symbol_tables: list[ElfSymbol] = Field(default_factory=list)
    symbols_total: int = 0
    notes: list[ElfNote] = Field(default_factory=list)
    interpreter: str | None = None
    needed: list[str] = Field(default_factory=list)
    soname: str | None = None
    rpath: str | None = None
    runpath: str | None = None
    build_id: str | None = None
    stripped: bool | None = None
    linking: str = ""

    @property
    def imports(self) -> list[ElfSymbol]:
        """Symbols it takes from a library: undefined here."""
        return [s for s in self.symbol_tables if s.section == "UND"]

    @property
    def exports(self) -> list[ElfSymbol]:
        """Functions and objects it defines for others to use."""
        return [s for s in self.symbol_tables if s.section != "UND" and s.bind in ("GLOBAL", "WEAK")
                and s.type in ("FUNC", "OBJECT")]


class Indicator(_Lenient):
    kind: str = ""
    value: str = ""


class ArchiveEntry(_Lenient):
    name: str = ""
    size: int | None = None
    compressed: int | None = None
    encrypted: bool = False
    date: str = ""


class Archive(_Lenient):
    kind: str = ""
    count: int = 0
    encrypted: int = 0
    entries: list[ArchiveEntry] = Field(default_factory=list)


class FileStatic(_Lenient):
    """What any file's bytes say whatever their format (static.py::
    file_static): entropy, strings and the indicators among them, an
    archive's members, a text file's opening."""
    entropy: str = ""
    strings: list[str] = Field(default_factory=list)
    strings_total: int = 0
    iocs: list[Indicator] = Field(default_factory=list)
    archive: Archive | None = None
    text: str | None = None
    text_truncated: bool = False


class TargetFile(FileFacts):
    pe: Pe | None = None
    elf: Elf | None = None
    static: FileStatic | None = None

    @field_validator("pe", "elf", "static", mode="wrap")
    @classmethod
    def _part_or_none(cls, value, handler):
        """A format's part that does not validate is left out, not the
        target with it: `target` is one section, and an odd symbol table must
        not cost the page the sample's hashes."""
        try:
            return handler(value)
        except ValidationError:
            return None


class Target(_Lenient):
    category: str = "file"
    file: TargetFile = Field(default_factory=TargetFile)


class Info(_Lenient):
    started: str = ""
    ended: str = ""
    duration: Number = 0
    started_ts: Number | None = None
    machine: dict[str, Any] = Field(default_factory=dict)


class Transfer(_Lenient):
    """A control transfer trace_split followed (follow_transfers)."""
    pid: int
    target_pid: int
    #: Which processes those were (from 2026-12-29 on); else the time says it
    seqid: MaybeCount = None
    target_seqid: MaybeCount = None
    time: Number | None = None
    how: str = ""


class TraceSplit(_Lenient):
    processes: int = 0
    sample_processes: int = 0
    records: dict[str, int] = Field(default_factory=dict)
    merged: dict[str, int] = Field(default_factory=dict)
    syscalls_paired: int = 0
    syscalls_unpaired: int = 0
    kernel_syscalls_dropped: int = 0
    nodes_added: int = 0
    bad_utf8: int = 0
    bad_json: int = 0
    followed: list[Transfer] = Field(default_factory=list)
    roots: list[int] | None = None
    sample: list[int] | None = None


class FalcoAlert(_Lenient):
    rule: str = ""
    priority: str = ""
    output: str = ""
    tags: list[str] = Field(default_factory=list)
    pid: int | None = None
    count: int = 1
    time: str | Number | None = None


class Falco(_Lenient):
    alerts: list[FalcoAlert] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)


SUMMARY_KEYS = ("files", "read_files", "write_files", "delete_files", "keys", "read_keys",
                "write_keys", "delete_keys", "executed_commands", "executed_scripts", "resolved_apis", "mutexes",
                "created_services", "started_services")

# What CAPE's calc_scoring can call a run: enums.MalStatus, one definition
# for the report, the request model and the column's CHECK (0025).
MALSTATUS = tuple(s.value for s in MalStatus)


def _score(document: dict) -> tuple[float | None, str | None]:
    """The report's malscore (0 to 10) and malstatus, or None for each that
    is absent or not one calc_scoring could have written. A score without a
    word gets the one its number has (verdict.py)."""
    score = document.get("malscore")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        score = None
    score = float(score) if score is not None else None
    status = document.get("malstatus")
    return score, verdict.word(score, status if status in MALSTATUS else None)


# --- derived shapes -------------------------------------------------------------

@dataclass
class Node:
    process: Process
    children: list[Node] = field(default_factory=list)

    def walk(self):
        """Pre-order, iteratively: a report is untrusted, and a chain
        thousands deep would exhaust Python's recursion limit."""
        stack = [self]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))

    @property
    def descendants(self) -> int:
        return sum(1 for _ in self.walk()) - 1


@dataclass(frozen=True)
class Mark:
    """One row of a signature's matched data, classified for display:
    `call` (a call by pid and cid, which opens in place), `process`, `ioc`
    (a typed value from add_match), `field` (anything else, as text)."""
    kind: str
    label: str = ""
    value: str = ""
    pid: int | None = None
    cid: int | None = None
    seqid: int | None = None


@dataclass(frozen=True)
class Technique:
    """One ATT&CK technique, from capa and/or signatures."""
    id: str
    name: str
    tactic: str
    capa: bool
    signatures: tuple[str, ...]


_TECHNIQUE_ID = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
_BEHAVIOR_ID = re.compile(r"\[?\b([BCEF]\d{4}(?:\.\d{3})?)\b\]?")


def _text(value: Any) -> str:
    """A signature datum as one line of text."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, ensure_ascii=False, separators=(", ", ": "))[:MAX_STRING]
    except (TypeError, ValueError):
        return str(value)[:MAX_STRING]


def _datum_pid(item: Any) -> int | None:
    """The process a signature datum names, if it names one."""
    if not isinstance(item, dict):
        return None
    pid = item.get("pid", item.get("process_id"))
    if isinstance(pid, int) and not isinstance(pid, bool):
        return pid
    proc = item.get("process")
    if isinstance(proc, dict):
        pid = proc.get("process_id", proc.get("pid"))
        if isinstance(pid, int) and not isinstance(pid, bool):
            return pid
    return None


def _datum_seqid(item: Any) -> int | None:
    """Which process of that PID it was, where the host wrote it."""
    if not isinstance(item, dict):
        return None
    proc = item.get("process")
    return _count(item.get("seqid", proc.get("seqid") if isinstance(proc, dict) else None))


def marks(signature: Signature) -> list[Mark]:
    out: list[Mark] = []
    for item in signature.data:
        if isinstance(item, dict) and item.get("type") == "call" \
                and isinstance(item.get("cid"), int) and isinstance(item.get("pid"), int):
            out.append(Mark("call", pid=item["pid"], cid=item["cid"], seqid=_datum_seqid(item)))
            continue
        if isinstance(item, dict) and isinstance(item.get("signs"), list):
            proc = item.get("process")
            if isinstance(proc, dict):
                out.append(Mark("process", "process", _text(proc.get("process_name")),
                                pid=_datum_pid(item), seqid=_datum_seqid(item)))
            for sign in item["signs"]:
                if isinstance(sign, dict):
                    out.append(Mark("ioc", _text(sign.get("type")), _text(sign.get("value"))))
            continue
        if isinstance(item, dict):
            for key, value in item.items():
                out.append(Mark("field", str(key), _text(value), pid=_datum_pid(item)))
            continue
        out.append(Mark("field", "", _text(item)))
    return out


# --- the report -------------------------------------------------------------------

@dataclass
class CaptureRow:
    """One far end of the capture no process is credited with."""
    proto: str
    to: str
    needle: str                 # what finds it in the timeline
    src: str = ""
    port: int | None = None
    count: int = 0


@dataclass
class Unattributed:
    total: int = 0
    rows: list[CaptureRow] = field(default_factory=list)
    # The guest's own telemetry asks for a dozen in every Windows job: a line
    # of names, not a row each
    names: list[str] = field(default_factory=list)
    more: dict[str, int] = field(default_factory=dict)      # protocol -> how many are not among them
    spread: list[CaptureRow] = field(default_factory=list)  # to everybody: discovery, DHCP


def _to_many(flow: Flow) -> bool:
    """Multicast and broadcast: a guest's own housekeeping (DHCP, mDNS,
    LLMNR, NetBIOS), and no address a conversation has."""
    try:
        address = ipaddress.ip_address(flow.dst)
    except ValueError:
        return False
    return address.is_multicast or flow.dst == "255.255.255.255" or flow.dport in (137, 138) and flow.dst.endswith(".255")


class Report:
    """The sections the page renders, each validated on its own and cut to
    the sample's processes."""

    def __init__(self, document: dict, cuts: dict[str, int | None] | None = None):
        self.section_errors: dict[str, str] = {}
        behavior = document.get("behavior") if isinstance(document.get("behavior"), dict) else {}

        self.info = self._one(Info, document.get("info"), "info")
        self.malscore, self.malstatus = _score(document)
        self.target = self._one(Target, document.get("target"), "target")
        self.trace_split = self._one(TraceSplit, document.get("trace_split"), "trace_split")
        processes = self._many(Process, behavior.get("processes"), "processes")
        split = self.trace_split
        #: Processes that are not in the list: the host cuts it at MAX_ITEMS
        #: (sandboxd's shorten.py). The sample chooses how many there are, and
        #: so which one is left out: of a PID that is not in a cut list nothing
        #: is known, least of all that it is not the sample's (`_mine`).
        self.unlisted = max(split.processes - len(processes), (cuts or {}).get("behavior.processes") or 0)
        # scope="all": the guest's other processes are in the report too
        everybody = split.sample is not None and split.processes > split.sample_processes

        # The sample, by seqid; all of them for a report from before
        # trace_split wrote it (sandboxd's own scope was the sample then).
        others: list[Process] = []
        if split.sample is not None and (everybody or not self.unlisted):
            sample = set(split.sample)
            if len(sample) >= split.sample_processes:       # else that list is cut as well
                others = [p for p in processes if p.seqid not in sample]
            processes = [p for p in processes if p.seqid in sample]
        self.processes = processes
        self.sample_seqids = {p.seqid for p in processes if p.seqid is not None}
        self.sample_pids = {p.process_id for p in processes}
        self._other_seqids = {p.seqid for p in others}
        self._other_pids = {p.process_id for p in others}
        self.roots = set(split.roots or ())

        mine = self._mine
        self._raw_signatures = self._many(Signature, document.get("signatures"), "signatures")
        ttp_groups = self._many(TtpGroup, document.get("ttps"), "ttps")
        self.capa = self._one(Capa, document.get("capa_summary") or {}, "capa_summary")
        self.falco = self._one(Falco, document.get("falco") or {}, "falco")
        self.falco.alerts = [a for a in self.falco.alerts if a.pid is None or mine(a.pid)]

        summary = dict(behavior.get("summary") or {}) if isinstance(behavior.get("summary"), dict) else {}
        by_process = summary.pop("by_process", None)
        self.summary = {k: list(v) for k, v in self._dict_of_lists(summary, "summary").items()
                        if k in SUMMARY_KEYS}
        # Each process's own lists (sandboxd's Summary.by_process), the
        # sample's only; None for a report from before they were written.
        self.summary_by_process: dict[int, dict[str, list[str]]] | None = None
        if isinstance(by_process, dict):
            self.summary_by_process = {}
            for key, lists in by_process.items():
                try:
                    seqid = int(key)
                except ValueError:
                    continue
                if self._mine_seqid(seqid):
                    self.summary_by_process[seqid] = _autostart_first({
                        k: v for k, v in self._dict_of_lists(lists, "summary.by_process").items()
                        if k in SUMMARY_KEYS and v})
        self.events = [e for e in self._many(Event, behavior.get("enhanced"), "enhanced")
                       if self._event_mine(e)]
        self.anomalies = [a for a in self._many(Anomaly, behavior.get("anomaly"), "anomaly")
                          if a.name == "kernel" or mine(a.pid)]
        self.encrypted = [b for b in self._many(EncryptedBuffer, behavior.get("encryptedbuffers"),
                                                "encryptedbuffers") if mine(b.pid)]
        everyones = self._one(NetworkMap, behavior.get("network_map") or {}, "network_map")
        self.network_map = self._cut_network_map(everyones)
        self.network = self._cut_network(
            self._one(Network, document.get("network") or {}, "network"), everyones)
        # The ones that may be the sample's first: others must not push them out
        services = document["network"].get("services") if isinstance(document.get("network"), dict) else None
        found = sorted(self._many(ServiceTransfer, services, "network.services"), key=lambda s: not s.note)
        self.services, self.services_total = found[:MAX_SERVICES], len(found)
        self.dropped = [d for d in (d.written_by(mine) for d in self._many(Dropped, document.get("dropped"), "dropped"))
                        if d is not None]
        self.procdump = [d for d in self._many(ProcDump, document.get("procdump"), "procdump")
                         if mine(d.pid)]
        self.procmemory = [m for m in self._many(ProcMemory, document.get("procmemory"), "procmemory")
                           if mine(m.pid)]

        # Signatures: TTPs joined by name; data rows naming another process
        # dropped, and a signature with nothing of the sample's left dropped too
        by_name: dict[str, TtpGroup] = {g.signature: g for g in ttp_groups}
        self.signatures: list[Signature] = []
        for sig in self._raw_signatures:
            data = [d for d in sig.data if _datum_pid(d) is None or mine(_datum_pid(d))]
            if sig.data and not data:
                continue
            group = by_name.get(sig.name)
            self.signatures.append(sig.model_copy(update={
                "data": data,
                "ttps": sig.ttps or (group.ttps if group else []),
                "mbcs": sig.mbcs or (group.mbcs if group else [])}))
        self.signatures.sort(key=lambda s: (-s.severity, s.name))

        # Under scope "all" the summary lists are every process's: rebuilt
        # from what the sample's own processes did.
        if everybody:
            self.summary = self._summary_from_sample()
        self.summary = _autostart_first(self.summary)

        left_out = _left_out(document.get("incomplete"), cuts or {}, self.section_errors)
        if self.unlisted:
            left_out.insert(0, Incomplete("processes that are not in the list of processes",
                                          "what the report credits to one of them is shown with its PID alone"
                                          + (", and may be the guest's own" if everybody else ""), count=self.unlisted))
        #: As `jobs.recording_incomplete`, from the report itself
        self.recording_incomplete = (document.get("recording_incomplete") is True or self.malstatus == MalStatus.INCOMPLETE.value
                                     or any(e.recording for e in left_out))
        self.malstatus = verdict.word(self.malscore, self.malstatus, self.recording_incomplete)
        # First what changes the verdict: the page shows five, and the others on a click
        left_out.sort(key=lambda e: not e.recording)
        self.incomplete, self.incomplete_more = left_out[:MAX_INCOMPLETE], len(left_out[MAX_INCOMPLETE:])
        self.first_run = _first_run(document.get("first_run"))

    # -- validation, a section at a time -----------------------------------------

    def _note(self, name: str, exc: ValidationError) -> None:
        problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                             for e in exc.errors()[:3])
        self.section_errors[name] = problems

    def _one(self, model, value, name):
        try:
            return model.model_validate(value if isinstance(value, dict) else {})
        except ValidationError as exc:
            self._note(name, exc)
            return model()

    def _many(self, model, value, name) -> list:
        """Each item on its own: a bad one is skipped and counted, the rest kept."""
        if not isinstance(value, list):
            return []
        out, bad, first = [], 0, None
        for item in value:
            try:
                out.append(model.model_validate(item))
            except ValidationError as exc:
                bad += 1
                first = first or exc
        if bad:
            self._note(name, first)
            self.section_errors[name] = f"{bad} entr{'y' if bad == 1 else 'ies'} unreadable ({self.section_errors[name]})"
        return out

    def _dict_of_lists(self, value, name) -> dict[str, list[str]]:
        if not isinstance(value, dict):
            return {}
        out = {}
        for key, items in value.items():
            if isinstance(items, list):
                out[str(key)] = [i for i in items if isinstance(i, str)]
            else:
                self.section_errors[name] = f"{key}: not a list"
        return out

    # -- the sample -----------------------------------------------------------------

    def _mine(self, pid: int | None) -> bool:
        return pid is not None and (pid in self.sample_pids or self.unlisted > 0 and pid not in self._other_pids)

    def _mine_seqid(self, seqid: int) -> bool:
        return seqid in self.sample_seqids or self.unlisted > 0 and seqid not in self._other_seqids

    def _event_mine(self, event: Event) -> bool:
        return self._mine_seqid(event.seqid) if event.seqid is not None else self._mine(event.pid)

    def _pinfo_cut(self, items: list) -> list:
        out = []
        for item in items:
            kept = [p for p in item.pinfo if self._mine(p.process_id)]
            if kept:
                out.append(item.model_copy(update={"pinfo": kept}))
        return out

    def _cut_network_map(self, nm: NetworkMap) -> NetworkMap:
        intents = []
        for d in nm.dns_intents:
            kept = [i for i in d.intents if self._mine(i.process.process_id)]
            if kept:
                intents.append(d.model_copy(update={"intents": kept}))
        domains = {d.domain for d in intents}
        return nm.model_copy(update={
            "endpoint_map": self._pinfo_cut(nm.endpoint_map),
            "listeners": self._pinfo_cut(nm.listeners),
            "unix_sockets": self._pinfo_cut(nm.unix_sockets),
            "http_host_map": self._pinfo_cut(nm.http_host_map),
            "user_agents": self._pinfo_cut(nm.user_agents),
            "dns_intents": intents,
            "dns_answers": [a for a in nm.dns_answers if a.domain in domains],
            "http_requests": [r for r in nm.http_requests if self._mine(r.process_id)],
        })

    def _cut_network(self, net: Network, everyones: NetworkMap) -> Network:
        """The capture's view, cut by the host's rule (sandboxd's
        `Network._drop_background`, docs/architecture/sample-scope.md 4.1):
        what a process is credited with when it is the sample's, and what
        nobody is credited with unless only the guest's other processes used
        its far end. Until 2026-12-24 the page kept only far ends the sample
        was seen to use, and what the instrumentation had missed -- a C2
        spoken to in raw frames -- was in the results and not on the page."""
        def used(nm: NetworkMap) -> set[str]:
            names = {d.domain.lower() for d in nm.dns_intents}
            answers = {ip for a in nm.dns_answers if a.domain.lower() in names for ip in a.answers}
            return names | answers | {e.ip for e in nm.endpoint_map}

        flows = [f for f in (*net.tcp, *net.udp) if f.process_id is not None]
        # The guest's own address is the near end of everybody's flows
        ours = used(self.network_map) | {f.dst for f in flows if self._mine(f.process_id)} | {f.src for f in flows}
        theirs = (used(everyones) | {f.dst for f in flows}) - ours - {""}

        def keep(pid, *ends) -> bool:
            return self._mine(pid) if pid is not None else theirs.isdisjoint(e.lower() for e in ends)

        return net.model_copy(update={
            "tcp": [f for f in net.tcp if keep(f.process_id, f.dst, f.src)],
            "udp": [f for f in net.udp if keep(f.process_id, f.dst, f.src)],
            "dns": [d for d in net.dns if keep(d.process_id, d.request)],
            "http": [h for h in net.http if keep(h.process_id, h.host, h.dst)],
            "hosts": [h for h in net.hosts if keep(None, h.ip, h.hostname)],
        })

    @cached_property
    def unattributed(self) -> Unattributed:
        """What of the capture no process is credited with, a row for each far
        end and port, or name, or request. An answer to a flow that is listed
        is no flow of its own, and a request the sample's calls have is in
        the HTTP table already."""
        net, rows, spread = self.network, {k: {} for k in ("TCP", "UDP", "HTTP", "DNS")}, {}
        seen = {(f.src, f.sport, f.dst, f.dport) for f in net.udp if f.process_id is not None}
        for proto, flows in (("TCP", net.tcp), ("UDP", net.udp)):
            for f in flows:
                if f.process_id is not None:
                    continue
                if proto == "UDP":
                    if (f.dst, f.dport, f.src, f.sport) in seen:
                        continue
                    seen.add((f.src, f.sport, f.dst, f.dport))
                table = spread if _to_many(f) else rows[proto]
                row = table.setdefault((f.src, f.dst, f.dport), CaptureRow(proto, f"{f.dst}:{f.dport}", f.dst, f.src, f.dport))
                row.count += 1
        for d in net.dns:
            if d.process_id is None and d.request:
                rows["DNS"].setdefault(d.request.lower(), CaptureRow("DNS", _line(d.request), _line(d.request))).count += 1
        listed = {r.url for r in self.network_map.http_requests}
        for h in net.http:
            if h.process_id is None and h.uri and h.uri not in listed:
                rows["HTTP"].setdefault((h.method, h.uri), CaptureRow(
                    "HTTP", _line(f"{h.method} {h.uri}"), _line(h.host))).count += 1
        out = Unattributed(total=sum(len(rows[k]) for k in ("TCP", "UDP", "HTTP")))
        half = MAX_UNATTRIBUTED // 2
        for proto, table in rows.items():
            found = list(table.values())
            if len(found) > MAX_UNATTRIBUTED:
                out.more[proto] = len(found) - MAX_UNATTRIBUTED
                found = found[:half] + found[-half:]
            if proto == "DNS":
                out.names = [r.to for r in found]
            else:
                out.rows += found
        out.spread = sorted(spread.values(), key=lambda r: -r.count)
        return out

    def _summary_from_sample(self) -> dict[str, list[str]]:
        # Dicts for their order and their lookup: the sample chooses how many
        # there are, over all of its processes, and this is one of few reads
        # at a time (loading.py)
        out: dict[str, dict[str, None]] = {k: {} for k in SUMMARY_KEYS}

        def add(key, value):
            if value:
                out[key][value] = None

        def lists():
            return {key: list(values) for key, values in out.items()}
        if self.summary_by_process is not None:
            # The sample's own lists, merged: exact
            for own in self.summary_by_process.values():
                for key, items in own.items():
                    for item in items:
                        add(key, item)
            return lists()
        # A report from before them: what the processes' file activities
        # and the timeline say
        for p in self.processes:
            for kind in ("read_files", "write_files", "delete_files"):
                for f in p.file_activities.get(kind, []):
                    add(kind, f)
                    add("files", f)
        for e in self.events:
            target = e.target
            if e.object == "registry":
                add("keys", target)
                add({"write": "write_keys", "read": "read_keys", "delete": "delete_keys"}
                    .get(e.event, "keys"), target)
            elif e.event == "execute":
                add("executed_commands", target)
            elif e.object == "service":
                add("started_services" if e.event == "start" else "created_services", target)
        return lists()

    # -- for the templates ----------------------------------------------------------

    @cached_property
    def _buffers(self) -> dict[int | None, list[tuple[int, EncryptedBuffer]]]:
        out: dict[int | None, list[tuple[int, EncryptedBuffer]]] = {}
        for i, b in enumerate(self.encrypted):
            out.setdefault(b.pid, []).append((i, b))
        return out

    # -- which process a row is about --------------------------------------------
    #
    # A guest gives the PID of an ended process out again, and how soon is up to
    # the sample. `seqid` is one process and no other; most rows have a PID.

    @cached_property
    def by_pid(self) -> dict[int, list[Process]]:
        """In the order they started; one that ran before the trace has 0."""
        out: dict[int, list[Process]] = {}
        for p in sorted(self.processes, key=lambda p: p.started_ts or 0):
            out.setdefault(p.process_id, []).append(p)
        return out

    def who(self, pid: int | None, seqid: int | None = None, ts: Any = None) -> list[Process]:
        """The sample's processes a row can be about: by the seqid, else the one
        that had the PID at `ts`, else each one that had it. More than one is
        "the report does not say", and the page has to say that."""
        if seqid is not None:
            return [self.by_seqid[seqid]] if seqid in self.by_seqid else []
        found = self.by_pid.get(pid, []) if pid is not None else []
        try:
            when = float(ts) if len(found) > 1 and ts is not None else None
        except (TypeError, ValueError):
            when = None
        # A time in seconds of the capture, not of the clock, chooses nothing
        if when is None or self.info.started_ts is None or not when >= self.info.started_ts:
            return found
        at = bisect_right(found, when, key=lambda p: p.started_ts or 0)
        last = found[at - 1] if at else None
        if last is None or last.exited_ts is not None and last.exited_ts < when \
                or at > 1 and (found[at - 2].started_ts or 0) == (last.started_ts or 0):
            return found
        return [last]

    def shares_pid(self, process: Process) -> int:
        """How many of the sample's processes had this one's PID; 0 for its own."""
        n = len(self.by_pid.get(process.process_id, ()))
        return n if n > 1 else 0

    def buffers(self, seqid: int | None = None) -> list[tuple[int, EncryptedBuffer]]:
        """A process's encrypted buffers, or everybody's, each with its place in
        `encrypted`, which is what /buffer/<index> takes."""
        if seqid is None:
            return list(enumerate(self.encrypted))
        return self._buffers.get(self.by_seqid[seqid].process_id, [])

    def summary_groups(self) -> list[tuple[Process, dict[str, list[str]], list[EncryptedBuffer]]] | None:
        """Summary, one group per process of the sample, in the tree's order:
        each process, its own lists and its encrypted buffers -- the ones with
        nothing too, which the tab names in one line. None for a report from
        before sandboxd kept the lists per process."""
        if self.summary_by_process is None:
            return None
        out = []
        for root in self.tree:
            for node in root.walk():
                p = node.process
                out.append((p, self.summary_by_process.get(p.seqid, {}),
                            [b for _, b in self._buffers.get(p.process_id, [])]))
        return out

    @cached_property
    def by_seqid(self) -> dict[int, Process]:
        return {p.seqid: p for p in self.processes if p.seqid is not None}

    def t(self, ts: Any) -> float | None:
        """A TimeStamp as seconds into the trace; None when unknown (apimon's
        DLL events carry none)."""
        try:
            value = float(ts)
        except (TypeError, ValueError):
            return None
        if value <= 0 or self.info.started_ts is None:
            return None
        return max(0.0, value - float(self.info.started_ts))

    @cached_property
    def tree(self) -> list[Node]:
        """The sample's processes as a forest, by trace_split's parent seqid.
        A parent outside the sample makes a root; a loop is cut at its
        lowest seqid (the process procmon saw first)."""
        seqids = set(self.by_seqid)
        parent_of = {s: p.parent_seqid if p.parent_seqid in seqids and p.parent_seqid != s else None
                     for s, p in self.by_seqid.items()}
        ON_PATH, DONE = 1, 2
        state: dict[int, int] = {}
        for start in parent_of:
            path: list[int] = []
            s = start
            while s is not None and s not in state:
                state[s] = ON_PATH
                path.append(s)
                s = parent_of[s]
            if s is not None and state[s] == ON_PATH:
                parent_of[min(path[path.index(s):])] = None
            for s in path:
                state[s] = DONE
        nodes = {s: Node(p) for s, p in sorted(self.by_seqid.items())}
        roots: list[Node] = []
        for s, node in nodes.items():
            parent = parent_of[s]
            (roots if parent is None else nodes[parent].children).append(node)
        # Processes without a seqid (a report from before it was written)
        roots.extend(Node(p) for p in self.processes if p.seqid is None)
        return roots

    @cached_property
    def drawn(self) -> list[Node]:
        """`tree` as far as the Behaviour tab draws it: a level at a time, so
        that the children of one process cannot push out its siblings."""
        out: list[Node] = []
        left, queue = MAX_DRAWN, deque((out, node, 1) for node in self.tree)
        while queue and left:
            siblings, node, depth = queue.popleft()
            siblings.append(Node(node.process))
            left -= 1
            if depth < MAX_DRAWN_DEPTH:
                queue.extend((siblings[-1].children, child, depth + 1) for child in node.children)
        return out

    @cached_property
    def followed_seqids(self) -> set[int]:
        """The processes the sample took over (control transfers) -- marked in
        the tree. Never one that had ended before."""
        out: set[int | None] = set()
        unsaid: dict[int, float] = {}       # by PID, the first time that does not say which
        for t in self.trace_split.followed:
            when = float("-inf") if t.time is None else t.time
            them = self.who(t.target_pid, t.target_seqid, t.time)
            if len(them) > 1:               # once for each PID below, not for each transfer
                unsaid[t.target_pid] = min(when, unsaid.get(t.target_pid, when))
            else:
                out |= {p.seqid for p in them if p.exited_ts is None or p.exited_ts >= when}
        for pid, when in unsaid.items():
            out |= {p.seqid for p in self.by_pid[pid] if p.exited_ts is None or p.exited_ts >= when}
        return out

    def diagram(self) -> Diagram:
        return layout(self.drawn, self.roots, len(self.processes))

    @cached_property
    def root_process(self) -> Process | None:
        for s in sorted(self.roots):
            if s in self.by_seqid:
                return self.by_seqid[s]
        return self.tree[0].process if self.tree else None

    @property
    def dump_count(self) -> int:
        return len(self.procdump) + sum(len(m.address_space) for m in self.procmemory)


    @property
    def autostart_writes(self) -> list[str]:
        return [k for k in self.summary.get("write_keys", []) if is_autostart(k)]

    @cached_property
    def indicators(self) -> list[iocs.Group]:
        return iocs.collect(self)

    @cached_property
    def tags(self) -> list[tuple[str, str]]:
        """What the run is called in a few words, as (kind, text): the
        families that were named, then what the signatures are about, the most
        severe first. The report's header shows them."""
        families = dict.fromkeys(f for s in self.signatures for f in s.families)
        families.update(dict.fromkeys(h.name for h in self.target.file.cape_yara))
        about = dict.fromkeys(c for s in sorted(self.signatures, key=lambda s: -s.severity) for c in s.categories)
        return ([("family", f) for f in families] + [("", c) for c in about])[:MAX_TAGS]

    @cached_property
    def _marks(self) -> dict[int | tuple[int], dict[str, int]]:
        """How much of the report each process is credited with, in one pass
        over it. By seqid, or by (PID,) what may be any of several's: not
        written out for each, as the sample chooses how many they are."""
        out: dict[int | tuple[int], dict[str, int]] = {}

        def key(pid: int | None, seqid: int | None = None, ts: Any = None):
            them = self.who(pid, seqid, ts)
            return them[0].seqid if len(them) == 1 and them[0].seqid is not None else (pid,)

        def add(who, kind: str, n: int = 1) -> None:
            if who != (None,):
                marks = out.setdefault(who, {})
                marks[kind] = marks.get(kind, 0) + n
        for s in self.signatures:
            for who in {key(_datum_pid(d), _datum_seqid(d)) for d in s.data}:
                add(who, s.level)
        for e in self.network_map.endpoint_map:
            for pid in {p.process_id for p in e.pinfo}:
                add(key(pid), "network")
        for d in self.network_map.dns_intents:
            for pid in {i.process.process_id for i in d.intents}:
                add(key(pid), "network")
        for f in self.dropped:
            for pid in f.pids or [f.pid]:
                add(key(pid), "dropped")
        for t in self.trace_split.followed:
            add(key(t.pid, t.seqid, t.time), "injects")
        for seqid, lists in (self.summary_by_process or {}).items():
            n = sum(is_autostart(k) for k in lists.get("write_keys", []))
            if n and seqid in self.by_seqid:
                add(seqid, "autostart", n)
        return out

    def process_marks(self, process: Process) -> dict[str, int]:
        """The badges on a process's line of the tree. `activity` is the same,
        read out of the whole report for one of them."""
        own, shared = self._marks.get(process.seqid, {}), self._marks.get((process.process_id,), {})
        return {kind: own.get(kind, 0) + shared.get(kind, 0) for kind in own | shared}

    def tab_counts(self) -> dict[str, int]:
        """The number beside a tab's label, where one number means something."""
        return {k: v for k, v in {
            "signatures": len(self.signatures),
            "behaviour": len(self.processes),
            "timeline": len(self.events),
            "network": len(self.network_map.endpoint_map) + len(self.network_map.dns_intents),
            "dropped": len(self.dropped),
            "memory": self.dump_count,
            "iocs": sum(len(g.items) + g.more for g in self.indicators if g.observed),
        }.items() if v}

    def filled_tabs(self) -> set[str]:
        filled = {"overview"}
        if self.signatures or self.capa.CAPABILITY or self.falco.alerts or self.yara_hits:
            filled.add("signatures")
        if self.processes:
            filled.add("behaviour")
        if self.events or self.anomalies:
            filled.add("timeline")
        if any(self.summary.values()) or self.encrypted:
            filled.add("summary")
        nm = self.network_map
        if (nm.endpoint_map or nm.listeners or nm.unix_sockets or nm.dns_intents
                or nm.http_requests or self.unattributed.rows or any(s.note for s in self.services)
                or any(f.process_id is not None for f in (*self.network.tcp, *self.network.udp))):
            filled.add("network")
        if self.dropped:
            filled.add("dropped")
        if self.dump_count:
            filled.add("memory")
        if self.indicators:
            filled.add("iocs")
        f = self.target.file
        if f.pe or f.elf or f.static or f.sha256:
            filled.add("static")
        return filled

    # -- per process ----------------------------------------------------------------

    def activity(self, process: Process) -> dict[str, list]:
        """One process's share of the report: the panel's "its own activity"."""
        pid = process.process_id

        def has(pinfo):
            return any(p.process_id == pid for p in pinfo)
        nm = self.network_map
        return {
            "events": [e for e in self.events if e.seqid == process.seqid
                       or (e.seqid is None and e.pid == pid)],
            "endpoints": [e for e in nm.endpoint_map if has(e.pinfo)],
            "listeners": [e for e in nm.listeners if has(e.pinfo)],
            "dns": [d.domain for d in nm.dns_intents
                    if any(i.process.process_id == pid for i in d.intents)],
            "http": [r for r in nm.http_requests if r.process_id == pid],
            "signatures": [s for s in self.signatures if any(
                _datum_pid(d) == pid and _datum_seqid(d) in (None, process.seqid) for d in s.data)],
            "encrypted": [b for b in self.encrypted if b.pid == pid],
        }

    # -- detections -----------------------------------------------------------------

    @cached_property
    def techniques(self) -> list[Technique]:
        """ATT&CK from capa (named, under a tactic) and from signatures (by
        id, naming the signatures), merged by technique id."""
        found: dict[str, dict] = {}
        for tactic, items in self.capa.ATTCK.items():
            for item in items:
                m = _TECHNIQUE_ID.search(item)
                if not m:
                    continue
                # "Parent::Child:: T1059.001": both, or the name is not the id's
                name = ": ".join(filter(None, (part.strip(" [") for part in item[:m.start()].split("::"))))
                entry = found.setdefault(m.group(1), {"name": name, "tactic": tactic.title(),
                                                       "capa": True, "sigs": []})
                entry["capa"] = True
        for sig in self.signatures:
            for ttp in sig.ttps:
                m = _TECHNIQUE_ID.search(ttp)
                if not m:
                    continue
                entry = found.setdefault(m.group(1), {"name": "", "tactic": "", "capa": False, "sigs": []})
                if sig.name not in entry["sigs"]:
                    entry["sigs"].append(sig.name)
        return sorted((Technique(tid, e["name"], e["tactic"], e["capa"], tuple(e["sigs"]))
                       for tid, e in found.items()),
                      key=lambda t: (t.tactic or "~", t.id))

    @cached_property
    def tactics(self) -> list[tuple[str, list[Technique]]]:
        """The techniques by tactic, in ATT&CK's own order from getting in to
        doing damage. One only a signature named has no tactic, and comes last."""
        out: dict[str, list[Technique]] = {}
        for t in self.techniques:
            out.setdefault(t.tactic, []).append(t)
        rank = {name.lower(): i for i, name in enumerate(TACTICS)}
        return sorted(out.items(), key=lambda kv: (rank.get(kv[0].lower(), len(rank) + (not kv[0])), kv[0]))

    @cached_property
    def behaviors(self) -> list[tuple[str, str, str]]:
        """MBC from capa: (objective, behaviour, id)."""
        out = []
        for objective, items in self.capa.MBC.items():
            for item in items:
                m = _BEHAVIOR_ID.search(item)
                out.append((objective.title(), item.split("::")[0].strip(), m.group(1) if m else ""))
        return out

    @cached_property
    def yara_hits(self) -> list[tuple[str, str, YaraHit]]:
        """Every YARA hit: (where, what file, hit)."""
        out = [("sample", self.target.file.display_name or "the sample", h)
               for h in self.target.file.hits]
        out += [("dropped", d.display_name, h) for d in self.dropped for h in d.hits]
        out += [("process dump", d.display_name, h) for d in self.procdump for h in d.hits]
        out += [("memory", f"{m.name} ({m.pid})", h) for m in self.procmemory for h in m.yara]
        return out

    def signature_marks(self, signature: Signature) -> list[Mark]:
        return marks(signature)


# Autostart locations, by the key path as CAPE names it (HKEY_...). A hint
# for the eye -- these are where a persistence write goes -- not a verdict.
_AUTOSTART = re.compile(
    r"\\(?:Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce|Winlogon|Shell Folders"
    r"|User Shell Folders|Image File Execution Options|AppInit_DLLs|Services\\[^\\]+\\ImagePath"
    r"|Explorer\\Run|Policies\\Explorer\\Run|Windows\\Load|Active Setup\\Installed Components)(?:\\|\Z)",
    re.I)


def is_autostart(key: str) -> bool:
    return bool(_AUTOSTART.search(key or ""))


def _autostart_first(lists: dict[str, list[str]]) -> dict[str, list[str]]:
    """The registry lists with their autostart keys first, in their own
    order otherwise: what a reader scans them for, and an order every page of
    a long list agrees on."""
    out = dict(lists)
    for kind in ("write_keys", "read_keys", "delete_keys"):
        if kind in out:
            out[kind] = sorted(out[kind], key=lambda k: not is_autostart(k))
    return out


# --- the diagram --------------------------------------------------------------------
#
# The sample's process forest as inline SVG, laid out here and drawn by the
# template: left to right, one row per leaf, a parent centred on its children.

NODE_W = 180
NODE_H = 22
COL_GAP = 40
ROW_GAP = 8
PAD = 8
LABEL_CHARS = 18


@dataclass(frozen=True)
class Box:
    process: Process
    x: int
    y: int
    depth: int
    root: bool

    @property
    def label(self) -> str:
        name = self.process.basename
        return name if len(name) <= LABEL_CHARS else name[:LABEL_CHARS - 1] + "…"

    @property
    def cy(self) -> int:
        return self.y + NODE_H // 2


@dataclass(frozen=True)
class Edge:
    x1: int
    y1: int
    x2: int
    y2: int

    @property
    def path(self) -> str:
        mid = (self.x1 + self.x2) // 2
        return f"M{self.x1} {self.y1} H{mid} V{self.y2} H{self.x2}"


@dataclass(frozen=True)
class Diagram:
    width: int
    height: int
    boxes: tuple[Box, ...]
    edges: tuple[Edge, ...]
    shown: int
    total: int
    node_w: int = NODE_W
    node_h: int = NODE_H


def layout(roots: list[Node], root_seqids: set[int], total: int) -> Diagram:
    """Iterative post-order placement: a deep chain cannot overflow the stack."""
    boxes: list[Box] = []
    edges: list[Edge] = []
    placed: dict[int, Box] = {}
    row = 0
    for root in roots:
        stack: list[tuple[Node, int, bool]] = [(root, 0, False)]
        while stack:
            node, depth, visited = stack.pop()
            if not visited:
                stack.append((node, depth, True))
                stack.extend((c, depth + 1, False) for c in reversed(node.children))
                continue
            x = PAD + depth * (NODE_W + COL_GAP)
            kids = [placed[id(c)] for c in node.children]
            if kids:
                y = (kids[0].y + kids[-1].y) // 2
            else:
                y = PAD + row * (NODE_H + ROW_GAP)
                row += 1
            box = Box(node.process, x, y, depth, node.process.seqid in root_seqids)
            placed[id(node)] = box
            boxes.append(box)
            edges.extend(Edge(x + NODE_W, box.cy, k.x, k.cy) for k in kids)
    depth = max((b.depth for b in boxes), default=0)
    width = PAD * 2 + (depth + 1) * NODE_W + depth * COL_GAP
    height = PAD * 2 + max(row, 1) * (NODE_H + ROW_GAP) - ROW_GAP
    return Diagram(width, height, tuple(boxes), tuple(edges), len(boxes), total)


# --- reading ----------------------------------------------------------------------

@dataclass(frozen=True)
class Loaded:
    """A report, or the sentence for its absence. `absent` is the ordinary
    case for a run from before the CAPE chain; `error` is set only when the
    run did produce a report this module could not use. `again` with it when
    that says nothing about the report: another try may well read it."""
    report: Report | None = None
    error: str | None = None
    again: bool = False

    @property
    def absent(self) -> bool:
        return self.report is None and self.error is None


def _bound(value: object, depth: int = 0, cuts: dict[str, int | None] | None = None, at: str = "") -> object:
    """Cut every string and list to the limits, recursively, before parsing.
    A cut string says so itself; of a list or map, `cuts` gets its place and
    how many entries went, None for what was nested too deep."""
    cuts = {} if cuts is None else cuts
    if depth > MAX_DEPTH:
        if isinstance(value, list | dict) and value and len(cuts) < MAX_INCOMPLETE:
            cuts.setdefault(at, None)
        return None
    if isinstance(value, str):
        return value if len(value) <= MAX_STRING else value[:MAX_STRING] + TRUNCATED
    if isinstance(value, list | dict) and len(value) > MAX_ITEMS and (at in cuts or len(cuts) < MAX_INCOMPLETE):
        cuts[at] = (cuts.get(at) or 0) + len(value) - MAX_ITEMS
    if isinstance(value, list):
        return [_bound(v, depth + 1, cuts, at) for v in value[:MAX_ITEMS]]
    if isinstance(value, dict):
        return {str(k)[:256]: _bound(v, depth + 1, cuts, f"{at}.{str(k)[:64]}" if at else str(k)[:64])
                for k, v in list(value.items())[:MAX_ITEMS]}
    return value


def parse(raw: bytes | bytearray) -> Loaded:
    """Bytes of cape_results.json to a Report, or the reason there is none.
    Pure: `tests/test_cape.py` drives it with real shapes and hostile ones."""
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        return Loaded(error=f"cape_results.json is not JSON: {exc}")
    if not isinstance(document, dict):
        return Loaded(error="cape_results.json is not a JSON object")
    cuts: dict[str, int | None] = {}
    document = _bound(document, cuts=cuts)
    try:
        return Loaded(report=Report(document, cuts))
    except Exception as exc:  # noqa: BLE001 - a page renders the sentence, never a 500
        log.warning("cape_results.json unusable: %s", exc)
        return Loaded(error=f"cape_results.json could not be read: {type(exc).__name__}")


def _read(key: str, sha256: str) -> bytearray | None:
    """At most MAX_RESULTS_BYTES of one object, or None past the cap."""
    out = bytearray()
    for chunk in objects.recorded(key, None, sha256):
        out += chunk
        if len(out) > MAX_RESULTS_BYTES:
            return None
    return out


def _too_large(size: int | None = None) -> Loaded:
    """Said as what it is: refused for its size, which is not an empty report."""
    much = f"{size / 2**20:.1f} MiB" if size else f"over {MAX_RESULTS_BYTES >> 20} MiB"
    return Loaded(error=f"cape_results.json is {much} and this page reads {MAX_RESULTS_BYTES >> 20} MiB at most,"
                        " so none of its findings are shown here")


#: Bytes a parsed report keeps per byte of its document (measured 2.0 to 3.0).
WEIGHT = 3


def _fetch(key: str, sha256: str) -> tuple[Loaded, int | None]:
    try:
        raw = _read(key, sha256)
    except objects.Altered as exc:
        return Loaded(error=f"{exc}, so none of it is shown"), 1024
    except Exception as exc:  # noqa: BLE001 - the page must render regardless
        log.warning("report %s could not be read: %s", key, exc)
        return Loaded(error="cape_results.json could not be read from the store", again=True), None
    if raw is None:
        return _too_large(), 1024
    loaded = parse(raw)
    return loaded, len(raw) * WEIGHT if loaded.report else 1024


def _load(key: str, sha256: str, who: Hashable | None) -> Loaded:
    """One parsed report per (object, digest): a retried run's new report at
    the same key is a new entry, and an entry never goes stale."""
    try:
        return loading.shelf.get((key, sha256), lambda: _fetch(key, sha256), who)
    except loading.Busy as exc:
        return Loaded(error=str(exc), again=True)


def for_job(job_id: UUID, manifest: object, key_prefix: str, expired: bool = False, *,
            who: Hashable | None) -> Loaded:
    """The report of one run, from what its manifest says it uploaded:
    absent without a `cape_results.json` with a digest, or past retention.
    `who` reads it, as `auth.counted_as` says it."""
    if expired:
        return Loaded()
    parsed = manifest_schema.parse(manifest)
    entry = next((a for a in parsed.artifacts if a.name == RESULTS_NAME), None)
    if entry is None or not entry.sha256:
        return Loaded()
    if entry.size_bytes is not None and entry.size_bytes > MAX_RESULTS_BYTES:
        return _too_large(entry.size_bytes)
    return _load(objects.result_prefix(job_id, key_prefix) + RESULTS_NAME, entry.sha256, who)

