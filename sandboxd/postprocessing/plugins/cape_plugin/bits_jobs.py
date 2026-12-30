"""What programs gave the BITS service to do, from their own calls.

A BITS job is made through COM: `IBackgroundCopyManager::CreateJob`,
`IBackgroundCopyJob::AddFile(url, file)`. The service makes the transfer, and
the URL reaches it in the RPC message of the call. DRAKVUF's
`RpcMessagePrinter` reads that message where every COM call to another
process passes, rpcrt4's I_RpcSend and I_RpcSendReceive, and reports the calls
that carry a string (hooks.txt):

    "Method": "I_RpcSendReceive", "Arguments": ["Message=0x24ef210",
      "Interface=IBackgroundCopyJob", "ProcNum=4",
      "String=0x2c0168953f0:\\"http://h/a\\"", "String=0x2c0168953f0:\\"C:\\\\a\\""]

`read` makes the method's call of it, with the method's parameters: what the
report shows, and what `Summary` and `NetworkMap` take the file and the URL
from. `requests` is the same of every process of the guest, for
`service_transfers`, which has to tell the sample's jobs from Windows Update's.

**Who can forge it.** The process, thread and time are DRAKVUF's own; the rest
is the caller's memory. A process can send a message BITS will refuse, and so
claim a transfer that never is, as its own only. It can call the service
without these two exports (its own ALPC client), and then there is no record:
`Network` says so where the class was opened and no call was seen.
"""
import re
import socket
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple
from urllib.parse import SplitResult, unquote, urlsplit

from ...drakvuf_records import DRAKVUF_ADDRESSED_STRING, unescape_drakvuf

#: The hooked functions, and trace_split's log of their records
FUNCTIONS = ("I_RpcSend", "I_RpcSendReceive")
LOG = "bits_jobs"
PREFIX = "IBackgroundCopy"

# Method number -> its name and its string parameters (bits.h to bits3_0.h).
# An interface has the methods of the ones before it, under the same numbers.
_JOB: Dict[int, Tuple[str, Tuple[str, ...]]] = {
    3: ("AddFileSet", ()),      # RemoteUrl and LocalName of each file
    4: ("AddFile", ("RemoteUrl", "LocalName")),
    17: ("SetDisplayName", ("DisplayName",)),
    19: ("SetDescription", ("Description",)),
    32: ("SetProxySettings", ("ProxyList", "ProxyBypassList")),
    35: ("SetNotifyCmdLine", ("Program", "Parameters")),
    39: ("SetReplyFileName", ("ReplyFileName",)),
    41: ("SetCredentials", ("UserName", "Password")),
    43: ("ReplaceRemotePrefix", ("OldPrefix", "NewPrefix")),
    44: ("AddFileWithRanges", ("RemoteUrl", "LocalName")),
}
_MANAGER = {3: ("CreateJob", ("DisplayName",))}
_DECLARED = ((35, "IBackgroundCopyJob"), (43, "IBackgroundCopyJob2"), (47, "IBackgroundCopyJob3"),
             (53, "IBackgroundCopyJob4"), (1 << 16, "IBackgroundCopyJob5"))
_TYPES = {"0": "BG_JOB_TYPE_DOWNLOAD", "1": "BG_JOB_TYPE_UPLOAD", "2": "BG_JOB_TYPE_UPLOAD_REPLY"}
_WEB = re.compile(r"\s*https?:[/\\]{2}", re.IGNORECASE)
_NUMBERS = re.compile(r"[0-9a-fx.]+", re.IGNORECASE)


def _number(text) -> int:
    return int(text) if isinstance(text, str) and text.isascii() and text.isdigit() else 0


def read(function: str, arguments: List[dict]) -> Optional[Tuple[str, List[dict]]]:
    """(name, arguments) of the BITS method a call of `function` made; None
    for any other call. `arguments` are `{name, value}`, unescaped."""
    if function not in FUNCTIONS:
        return None
    fields = {a["name"]: a["value"] for a in arguments if a["name"] != "String"}
    interface, method = str(fields.get("Interface") or ""), _number(fields.get("ProcNum"))
    if not interface.startswith(PREFIX):
        return None
    strings = [a["value"] for a in arguments if a["name"] == "String"]
    manager = interface == "IBackgroundCopyManager"
    name, parameters = (_MANAGER if manager else _JOB).get(method, (f"method {method}", ()))
    if not manager:
        interface = next(declared for end, declared in _DECLARED if method < end or end == 1 << 16)
    if name == "AddFileSet":
        parameters = ("RemoteUrl", "LocalName") * ((len(strings) + 1) // 2)
    parameters += ("String",) * (len(strings) - len(parameters))
    out = [{"name": n, "value": v} for n, v in zip(parameters, strings)]
    if "Type" in fields:
        out.append({"name": "Type", "value": _TYPES.get(fields["Type"], fields["Type"])})
    if "Unread" in fields:
        out.append({"name": "Unread", "value": fields["Unread"]})
    return f"{interface}::{name}", out


def files(arguments: Iterable[dict]) -> List[Tuple[str, str]]:
    """The (URL, local file) pairs of a method's arguments; ("", file) for the
    one that the server's reply to an upload is written to."""
    out: List[Tuple[str, str]] = []
    for a in arguments:
        if a.get("name") == "RemoteUrl":
            out.append((a["value"], ""))
        elif a.get("name") == "LocalName" and out:
            out[-1] = (out[-1][0], a["value"])
        elif a.get("name") == "ReplyFileName":
            out.append(("", a["value"]))
    return out


def is_web(url: str) -> bool:
    """Not a UNC path, which BITS transfers too."""
    return bool(_WEB.match(url or ""))


def _same_path(a: str, b: str) -> bool:
    return a.replace("/", "\\").lower() == b.replace("/", "\\").lower()


def command(arguments: Iterable[dict]) -> str:
    """SetNotifyCmdLine's: what BITS runs when the job is done, `Program`.
    `Parameters` is its command line, of which the first word is the program
    by convention: the caller can write another one of the same name there."""
    given = {a.get("name"): str(a.get("value") or "").strip() for a in arguments}
    program, line = given.get("Program", "").strip('"'), given.get("Parameters", "")
    if not line or not program:
        return line or program
    begun = line.lstrip('"')
    if _same_path(begun[:len(program)], program) and begun[len(program):][:1] in ("", '"', " ", "\t"):
        return line
    first, _, rest = line[1:].partition('"') if line.startswith('"') else line.partition(" ")
    base = re.split(r"[\\/]", program)[-1].lower()
    shown = f'"{program}"' if " " in program else program
    same = re.split(r"[\\/]", first)[-1].lower() in (base, base.rsplit(".", 1)[0])
    return f"{shown} {rest.strip() if same else line}".rstrip()


class Asked(NamedTuple):
    """One URL a process gave BITS, or `http://host:port/` of a proxy."""
    url: str
    host: str
    port: int
    process_id: int
    process_name: str
    time: float
    of_sample: bool


class Seen(NamedTuple):
    """What the log has: `asked`; the bytes of the sample's messages that are
    missing, by process; whether the hooks were placed in a process of the
    sample's, and whether one of them reported a call that gave the service a
    file or a command, or one that could not be read; and how many of its jobs,
    at the least, no call gave a file or a command."""
    asked: List[Asked]
    unread: Dict[Tuple[int, str], int]
    placed: bool
    called: bool
    empty: int


def same_host(host: str) -> str:
    """A host as it is on the wire, where the program can write it in other
    ways: in capitals, in Unicode, an address as one number or in hex."""
    host = host.lower().rstrip(".")
    try:
        if _NUMBERS.fullmatch(host):
            return socket.inet_ntoa(socket.inet_aton(host))
        return host if host.isascii() else host.encode("idna").decode("ascii")
    except (OSError, UnicodeError):
        return host


def _split(url: str) -> SplitResult:
    return urlsplit(url.strip().replace("\\", "/"))


def address(url: str) -> Tuple[str, int]:
    """(host, port) of a URL; ("", 0) for a UNC path, which is one of
    NetworkMap's `remote_files`, and for what is neither."""
    if not is_web(url):
        return "", 0
    try:
        parts = _split(url)
        return same_host(parts.hostname or ""), parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:      # a bracket without its other half, a port over 65535
        return "", 0


def same_url(url: str) -> Tuple:
    """Equal for two spellings of one URL: the program's, and the service's
    request for it (no fragment, no default port, its own escapes)."""
    try:
        parts = _split(url)
        return (*address(url), unquote(parts.path) or "/", unquote(parts.query))
    except ValueError:
        return (url,)


def _proxies(text: str) -> List[str]:
    """A URL for each server of a `ProxyList`: `host:port`, with `http=` or
    `http://` before it or not, and spaces or semicolons between."""
    return [f"http://{entry.rpartition('=')[2].rpartition('://')[2]}/" for entry in dict.fromkeys(re.split(r"[;\s]+", text)) if entry]


def requests(records: Iterable[dict], owned: Callable[[int, float], bool], name_of: Callable[[str], str]) -> Seen:
    """Of `records`, trace_split's log: every process's calls. `owned` says
    whether a process was the sample's at that time."""
    asked, unread, empty, placed, called = [], {}, 0, False, False
    for rec in records:
        pid, ts = rec.get("PID"), float(rec.get("TimeStamp") or 0)
        if rec.get("Event") in ("dll_loaded", "dll_discovered"):
            hooks = rec.get("Rva")
            placed = placed or isinstance(hooks, dict) and any(f in hooks for f in FUNCTIONS) and owned(pid, ts or None)
            continue
        if rec.get("Event") != "api_called" or rec.get("Method") not in FUNCTIONS:
            continue
        sample = owned(pid, ts)
        arguments = []
        for argument in rec.get("Arguments") or ():
            name, _, value = str(argument).partition("=")
            m = DRAKVUF_ADDRESSED_STRING.match(value)
            arguments.append({"name": name, "value": unescape_drakvuf(m.group(1)) if m else value})
        made = read(rec["Method"], arguments)
        if made is None:
            continue
        process = name_of(rec.get("ProcessName") or "")
        values = {a["name"]: a["value"] for a in made[1]}
        gave = bool(values.keys() & {"RemoteUrl", "NewPrefix", "Program", "Parameters", "Unread"})
        called = called or sample and gave
        # A call names no job, and gives what it has to one made before it: of the jobs since
        # the last time none was without anything, one less. Of all the sample's processes
        # together: `bitsadmin /create` makes a job and `bitsadmin /addfile` is another process
        if sample and (gave or made[0].endswith("::CreateJob")):
            empty = max(0, empty + (-1 if gave else 1))
        if sample and _number(values.get("Unread")):
            unread[pid, process] = unread.get((pid, process), 0) + _number(values["Unread"])
        # Through a proxy the service connects to it, whatever host the URL has
        for url in (*(u for u, _ in files(made[1])), values.get("NewPrefix"), *_proxies(values.get("ProxyList") or "")):
            host, port = address(url) if url else ("", 0)
            if host:
                asked.append(Asked(url, host, port, pid, process, ts, sample))
    return Seen(asked, unread, placed, called, empty)
