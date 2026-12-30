#!/usr/bin/env python3
"""Generate what CAPE knows about each Windows API DRAKVUF can record:
its category, and the names CAPE gives its arguments.

    scripts/gen-cape-api-tables.py --capemon <capemon> --cuckoo-monitor <monitor> \\
        --logtbl <CAPEv2>/lib/cuckoo/common/logtbl.py \\
        --win32json <win32json> --phnt <phnt>
    scripts/gen-cape-api-tables.py ... --check    # exit 1 if a table is stale
    scripts/gen-cape-api-tables.py ... --report   # coverage and unresolved names
    scripts/gen-cape-api-tables.py --capemon <capemon> --arguments-only [--check]
                                                  # what comes from capemon alone

Writes `cape_plugin/data/api_categories.json` and `api_arguments.json` (under
sandboxd/postprocessing/plugins/), read by `cape_plugin/api_tables.py`. **Not one of the suite-enforced
generators**, for gen-hook-lists.py's reason: none of its five inputs is in
the repository, so the output is committed and `sandboxd/tests` pins
invariants of it instead. Re-run it when hooks.txt changes.

Every name gets the category of the FIRST source that knows it:

1. **capemon** -- CAPE's own monitor. The category is the first argument of
   each `LOQ_*("category", ...)` in a `HOOKDEF` body (`hook_*.c`); this is
   literally what CAPE's reports carry, so its spellings are the vocabulary
   every other source is renamed into.
2. **Cuckoo monitor** `sigs/*.rst`, one `Category:` per file; it adds
   netapi, certificate, resource and ole.
3. **CAPEv2 `logtbl.py`**, CAPE's hand-kept fallback table.
4. **win32json**, the API's namespace (`Networking.WinSock` -> network),
   with name rules where a namespace mixes subjects (`System.Threading` holds
   CreateProcess, CreateThread and WaitForSingleObject).
5. **phnt**, the header that declares a native API (`ntregapi.h` -> registry).
6. **the DLL hooks.txt hooks it in**, for names nothing above knows.

The names are those hooks.txt hooks, every native API phnt declares (the
syscall plugin records any of them), and every name the three CAPE/Cuckoo
sources categorise. Names are keyed by `api_tables.canonical` (A/W dropped,
Zw read as Nt), loaded from the module by path so the two cannot drift.

**Argument names** come from capemon alone: in each `HOOKDEF`, every
`LOQ_*(..., "Name", expr, ...)` whose value is one of the hook's own
parameters, as it stands, maps that parameter to the name CAPE logs it under
(`lpSubKey` -> `SubKey`). The prototype names are Microsoft's on both sides
-- capemon's hook signatures and DRAKVUF's hook list (win32metadata, phnt)
-- which is what makes the match by name sound. A value capemon computes
(`FullName` from a handle and a subkey) has no parameter to map from and is
not here. The format string says how many values each name takes
(`_LOQ_ARITY`, from capemon's log.c `loq`); for a buffer, the parameter is
the last of them, after its length.

Where the two spell a parameter differently (`StartRoutine` in phnt,
`lpStartAddress` in capemon; `pszName` and `lpstrName`), the name does not
match and the argument would silently have no CAPE name: hooks.txt's
parameters are therefore also paired with capemon's BY POSITION, when both
prototypes have the same number of them (`_by_position`).

**Output types in hooks.txt.** The same reading says which arguments are
outputs, and `retyped` gives those the hook-list type that makes apimon read
them at return. So this runs after gen-hook-lists*.py, which types a
pointer `lpvoid`.
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAPE = ROOT / "sandboxd" / "postprocessing" / "plugins" / "cape_plugin"
OUT = CAPE / "data" / "api_categories.json"
OUT_ARGS = CAPE / "data" / "api_arguments.json"
OUT_OUTPUTS = CAPE / "data" / "api_outputs.json"
OUT_FORMATS = CAPE / "data" / "api_formats.json"
HOOKS = ROOT / "sandboxd" / "data" / "hooks.txt"
GENERATED = "scripts/gen-cape-api-tables.py -- do not edit by hand; re-run it"

_spec = importlib.util.spec_from_file_location("_api_tables", CAPE / "api_tables.py")
_api_tables = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_api_tables)
canonical = _api_tables.canonical
EXTRA_OUTPUTS = _api_tables.EXTRA_OUTPUTS

# capemon's spellings, plus what the other sources call the same thing.
RENAME = {
    "file": "filesystem", "synchronisation": "synchronization", "ui": "windows",
    "iexplore": "browser", "exception": "system", "office": "misc", "socket": "network",
    "go_crypto": "crypto", "go_tls": "network", "go_trace": "misc",
}


def rev(path: Path) -> str:
    out = subprocess.run(["git", "-C", str(path), "rev-parse", "--short", "HEAD"],
                         capture_output=True, text=True, check=False).stdout.strip()
    return out or "revision UNRECORDED"


# -- 1. capemon ---------------------------------------------------------------

_HOOKDEF = re.compile(r"^HOOKDEF(?:_ALT)?\(\s*[^,]+,\s*[^,]+,\s*(\w+)|^HOOKDEF_NOTAIL\(\s*[^,]+,\s*(\w+)")
_LOQ = re.compile(r'\bLOQ_\w+\(\s*"(\w+)"')


def from_capemon(capemon: Path) -> dict[str, str]:
    """Each HOOKDEF's first LOQ category. A body that logs under two
    categories (NtDeviceIoControlFile: device, and network for AFD) keeps
    the first."""
    out: dict[str, str] = {}
    for src in sorted(capemon.glob("hook_*.c")):
        api = None
        for line in src.read_text(errors="replace").splitlines():
            m = _HOOKDEF.match(line)
            if m:
                api = m.group(1) or m.group(2)
                continue
            if api:
                m = _LOQ.search(line)
                if m:
                    out.setdefault(canonical(api), RENAME.get(m.group(1), m.group(1)))
    return out


# Values each `loq` format character reads (capemon log.c, the second switch
# of `loq`): a length and a buffer, a registry handle and a subkey, or a
# type, size and data. Every other character reads one.
_LOQ_ARITY = {c: 2 for c in "SUbBcCeEkvVaA"} | {"r": 3, "R": 3}
# A registry handle and a subkey logged as ONE path capemon resolves
# (`FullName`): no parameter holds that value, so it is not an alias of
# the subkey.
_LOQ_COMPUTED = set("eEkvV")
# Read THROUGH the pointer, after the call: a pointer-sized value (P, L), a
# 32-bit one (I, H), a 64-bit one (X). What capemon logs under these is the
# call's output; what DRAKVUF's syscall plugin prints for the same argument,
# at entry, is the address of the caller's variable.
_LOQ_DEREF = {"P": "ptr", "L": "ptr", "I": "u32", "H": "u32", "X": "u64"}


def _split_top(text: str) -> list[str]:
    """`text` split on the commas outside parentheses and string literals."""
    out, cur, depth, quoted, i = [], [], 0, False, 0
    while i < len(text):
        ch = text[i]
        if quoted:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _balanced(text: str) -> str:
    """`text` up to the parenthesis closing the one just before it."""
    depth = 1
    for i, ch in enumerate(text):
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if depth == 0:
            return text[:i]
    return text


# What reading capemon does not give, by hand. APIs it does not hook but whose
# arguments signatures ask for (it hooks the Nt* service under them), values
# it copies into a local first, and hooks.txt's earlier spellings, which a
# stored trace still has.
_HAND_ARGUMENTS = {
    "LdrGetDllHandle": {"DllHandle": "ModuleHandle"},
    "LdrGetProcedureAddress": {"ProcedureName": "FunctionName"},
    # What GetProcAddress ends in; capemon logs both under the other's name
    "LdrGetProcedureAddressForCaller": {"ProcedureName": "FunctionName"},
    "LdrLoadDll": {"DllCharacteristics": "Flags", "DllHandle": "BaseAddress", "DllPath": "PathToFile"},
    "LoadLibrary": {"lpLibFileName": "FileName"},
    "LoadLibraryEx": {"dwFlags": "Flags", "lpLibFileName": "FileName"},
    "MoveFileWithProgress": {"lpExistingFileName": "ExistingFileName"},
    "MoveFileWithProgressTransacted": {"lpExistingFileName": "ExistingFileName",
                                       "lpProgressRoutine": "ProgressRoutine", "lpData": "Data"},
    "NtAllocateVirtualMemory": {"PageProtection": "Protection"},
    # The new protection is a local there; three spellings of the parameter
    "NtProtectVirtualMemory": {"NewProtectWin32": "NewAccessProtection", "NewProtection": "NewAccessProtection",
                               "NewProtect": "NewAccessProtection"},
    "OpenProcess": {"dwDesiredAccess": "DesiredAccess", "dwProcessId": "ProcessId"},
    "RegQueryValueEx": {"Key": "key"},
    "VirtualProtectEx": {"flNewProtect": "Protection"},
    **dict.fromkeys(("WSARecv", "WSARecvFrom", "WSASend", "WSASendTo"), {"lpBuffers": "Buffer"}),
    "WinHttpOpen": {"pszAgentW": "UserAgent", "pszProxyW": "ProxyName", "pszProxyBypassW": "ProxyBypass"},
    "WinHttpSendRequest": {"lpszHeaders": "Headers"},
}
# How capemon writes a number (log.c, `loq`): `h` goes out tagged as hex and is
# shown as eight digits, `i` and `l` go out bare and are shown in decimal, `l`
# as wide as a pointer. Pointers (`p`, `x`) are left as apimon prints them.
_LOQ_FORMATS = {"h": "hex", "H": "hex", "i": "int", "I": "int", "l": "long", "L": "long"}
# As capemon's NtOpenProcess has them; and a field of a structure, which
# apimon resolves under the same name.
_HAND_FORMATS = {"OpenProcess": {"DesiredAccess": "hex", "ProcessId": "int"},
                 "ShellExecuteEx": {"Show": "int"}}
# Paired by position and yet not the same thing: `nfds`, which Windows
# ignores, is what capemon's select logs as `socket`.
_NOT_THE_SAME = {("select", "nfds")}
# hooks.txt types whose value apimon prints as a bare number: where capemon
# logs a text under a name, an address must not get that name.
_PRINTED_AS_ADDRESS = {"lpvoid", "phkey", "lpdword", "pdword"}
_LOQ_NUMBERS = set("hHiIlLpPxX")

_HOOKDEF_START = re.compile(r"^HOOKDEF(?:_ALT)?\(\s*[^,]+,\s*[^,]+,\s*(\w+)|"
                            r"^HOOKDEF_NOTAIL\(\s*[^,]+,\s*(\w+)", re.M)


def _expanded(fmt: str) -> str:
    """A LOQ format with its repeat digits written out, as log.c's `loq`
    reads them: `pS6I` is a pointer, a string and six DWORDs."""
    return re.sub(r"([2-9])(.)", lambda m: m.group(2) * int(m.group(1)), fmt)


def hooked_parameters(hooks: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    """[(canonical api, [(name, type)])] for every hook line with arguments."""
    out = []
    for line in hooks.read_text().splitlines():
        fields = line.strip().split(",")
        if line.startswith("#") or len(fields) < 4:
            continue
        parameters = [(f.partition(":")[0], f.partition(":")[2]) for f in fields[3:] if ":" in f]
        if parameters:
            out.append((canonical(fields[1]), parameters))
    return out


def _by_position(hooked, prototypes, logged, names, outputs) -> None:
    """Give hooks.txt's own spelling of a parameter the name capemon logs
    the parameter in the same place under."""
    for api, parameters in hooked:
        theirs = next((p for p in prototypes.get(api, ()) if len(p) == len(parameters)), None)
        if theirs is None:
            continue
        for (mine, kind), other in zip(parameters, theirs):
            cape, letter = logged.get(api, {}).get(other, (None, ""))
            if cape is None or mine == other or (api, mine) in _NOT_THE_SAME:
                continue
            if letter not in _LOQ_NUMBERS and kind in _PRINTED_AS_ADDRESS:
                continue
            if mine != cape:
                names.setdefault(api, {}).setdefault(mine, cape)
            if letter in _LOQ_DEREF:
                outputs[api].setdefault(mine, _LOQ_DEREF[letter])


# An INPUT of capemon's that it reads through: the option's value, four bytes
# of it when it is that long. apimon's `lpvoid` prints where it is.
_NOT_AN_OUTPUT = {("InternetSetOption", "lpBuffer")}
# A DWORD capemon logs with its pointer format; eight bytes of it are not one
_DWORD_OUTPUTS = {"lpType", "Type"}
_THROUGH_POINTER = {"ptr": "lpvoid*", "u32": "pulong", "u64": "pulonglong"}


def retyped(hooks: Path, outputs) -> str:
    """hooks.txt with every output argument typed so that apimon reads it
    through its pointer when the call returns: the handle that was opened,
    not the address of the caller's variable. On every line that hooks the
    API: `api_tables._hook_types` knows a type by the API's name alone. A
    line printed at the hook (`no-retval`) has no output yet."""
    lines = []
    for line in hooks.read_text().splitlines():
        fields = line.split(",")
        if not line.startswith("#") and len(fields) > 3 and "no-retval" not in fields[2:4]:
            api = canonical(fields[1])
            for i, field in enumerate(fields[3:], 3):
                name, sep, kind = field.partition(":")
                width = outputs.get(api, {}).get(name)
                if width and kind in _PRINTED_AS_ADDRESS and (api, name) not in _NOT_AN_OUTPUT:
                    fields[i] = f"{name}:{_THROUGH_POINTER['u32' if name in _DWORD_OUTPUTS else width]}"
        lines.append(",".join(fields))
    return "\n".join(lines) + "\n"


def capemon_arguments(capemon: Path, hooks: Path) -> tuple[dict, dict, dict]:
    """`{canonical api: {parameter: CAPE's name}}`, where they differ;
    `{canonical api: {name: width}}` for the output arguments, under the
    parameter's name and under CAPE's; and `{canonical api: {CAPE's name:
    "hex" | "int" | "long"}}` for the numbers. Only where the number logged
    is the parameter's (or what it points to, or a local of its name): a
    number capemon computes is not the one apimon prints."""
    formats: dict[str, dict[str, str]] = {api: dict(names) for api, names in _HAND_FORMATS.items()}
    # A window class is a name or an atom: a text that looks like a number
    # must not be rewritten as one
    texts: set[tuple[str, str]] = set()
    out: dict[str, dict[str, str]] = {}
    prototypes: dict[str, list[list[str]]] = {}
    logged: dict[str, dict[str, tuple[str, str]]] = {}
    outputs: dict[str, dict[str, str]] = {}
    for src in sorted(capemon.glob("hook_*.c")):
        text = src.read_text(errors="replace")
        starts = list(_HOOKDEF_START.finditer(text))
        for k, m in enumerate(starts):
            api = m.group(1) or m.group(2)
            body = text[m.end():starts[k + 1].start() if k + 1 < len(starts) else len(text)]
            # HOOKDEF(ret, conv, name, params...) -- the rest of the macro's
            # arguments are the parameters, each `[annotations] type name`.
            sig = _balanced(body)
            params = [mm.group(1) for p in _split_top(sig)
                      if (mm := re.search(r"(\w+)\s*(?:\[\s*\])?\s*$", p))]
            names = out.setdefault(canonical(api), {})
            prototypes.setdefault(canonical(api), []).append(params)
            for loq in re.finditer(r"\bLOQ_\w+\(", body[len(sig):]):
                args = _split_top(_balanced(body[len(sig) + loq.end():]))
                if len(args) < 2 or not args[1].startswith('"'):
                    continue
                fmt, values = _expanded(args[1].strip('"')), args[2:]
                for ch in fmt:
                    n = _LOQ_ARITY.get(ch, 1)
                    if len(values) < 1 + n:
                        break
                    name, exprs, values = values[0].strip('"'), values[1:1 + n], values[1 + n:]
                    if ch in _LOQ_COMPUTED:
                        continue
                    expr = exprs[-1].strip().lstrip("&*(").rstrip(")").strip()
                    is_param = bool(re.fullmatch(r"\w+", expr)) and expr in params
                    if ch in _LOQ_DEREF:
                        outs = outputs.setdefault(canonical(api), {})
                        outs.setdefault(name, _LOQ_DEREF[ch])
                        if is_param:
                            outs.setdefault(expr, _LOQ_DEREF[ch])
                    if ch not in _LOQ_NUMBERS:
                        texts.add((canonical(api), name))
                    # `*pNumArgs` logged as `i` is what the pointer points to,
                    # and apimon prints the pointer
                    behind = ch not in _LOQ_DEREF and exprs[-1].strip().startswith("*")
                    if ch in _LOQ_FORMATS and not behind and (
                            is_param or (name in params and re.fullmatch(r"\w+", expr))):
                        formats.setdefault(canonical(api), {}).setdefault(name, _LOQ_FORMATS[ch])
                    if is_param:
                        logged.setdefault(canonical(api), {}).setdefault(expr, (name, ch))
                        if expr != name:
                            names.setdefault(expr, name)
    for api, more in _HAND_ARGUMENTS.items():
        out.setdefault(api, {}).update(more)
    _by_position(hooked_parameters(hooks), prototypes, logged, out, outputs)
    return ({api: names for api, names in sorted(out.items()) if names},
            {api: dict(sorted(o.items())) for api, o in sorted(outputs.items())},
            {api: numbers for api, f in sorted(formats.items())
             if (numbers := {name: kind for name, kind in sorted(f.items()) if (api, name) not in texts})})


# -- 2. Cuckoo monitor ---------------------------------------------------------

def from_cuckoo_monitor(monitor: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for rst in sorted((monitor / "sigs").glob("*.rst")):
        lines = rst.read_text(errors="replace").splitlines()
        cat = next((l.split(":", 1)[1].strip() for l in lines if "* Category:" in l), None)
        if not cat:
            continue
        cat = RENAME.get(cat, cat)
        for i in range(len(lines) - 1):
            # An API section: its name, underlined with `=` of the same length.
            if re.fullmatch(r"\w+", lines[i]) and re.fullmatch(r"=+", lines[i + 1]) \
                    and len(lines[i + 1]) == len(lines[i]):
                out.setdefault(canonical(lines[i]), cat)
    return out


# -- 3. CAPEv2 logtbl ------------------------------------------------------------

def from_logtbl(logtbl: Path) -> dict[str, str]:
    tree = ast.parse(logtbl.read_text())
    table = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                 and any(getattr(t, "id", None) == "table" for t in node.targets))
    out: dict[str, str] = {}
    for api, cat, *_ in ast.literal_eval(table):
        if not api.startswith("__"):
            out.setdefault(canonical(api), RENAME.get(cat, cat))
    return out


# -- 4. win32json --------------------------------------------------------------

def load_win32json(win32json: Path) -> dict[str, str]:
    """`{canonical name: namespace}`; the first namespace wins for a name
    declared in two."""
    api_dir = win32json / "api" if (win32json / "api").is_dir() else win32json
    out: dict[str, str] = {}
    for path in sorted(api_dir.glob("*.json")):
        for fn in json.loads(path.read_text()).get("Functions", []):
            if fn.get("Name"):
                out.setdefault(canonical(fn["Name"]), path.stem)
    return out


_SYNC = re.compile(r"Wait|Mutex|Event|Semaphore|Sleep|CriticalSection|SRWLock|"
                   r"ConditionVariable|Timer|InitOnce|Barrier|Interlocked")


def namespace_category(ns: str, name: str) -> str | None:
    """A namespace, and where it mixes subjects the name, to a category."""
    if ns.startswith(("Networking.WinSock", "Networking.WinHttp", "Networking.WinInet",
                      "Networking.HttpServer", "NetworkManagement.Dns",
                      "NetworkManagement.IpHelper", "NetworkManagement.WindowsFirewall",
                      "Networking.Ldap", "Networking.ActiveDirectory", "System.Com.Urlmon",
                      "NetworkManagement.Rras", "NetworkManagement.WiFi", "Networking.")):
        return "network"
    if ns.startswith(("NetworkManagement.WindowsFilteringPlatform", "System.RemoteManagement")):
        return "network"
    if ns.startswith(("NetworkManagement.NetManagement", "NetworkManagement.WNet",
                      "NetworkManagement.NetShell")):
        return "netapi"
    if ns.startswith("System.Registry"):
        return "registry"
    if ns.startswith(("Storage.", "System.IO", "System.Pipes", "System.Mailslots")):
        return "device" if "DeviceIoControl" in name else "filesystem"
    if ns.startswith(("Devices.", "Media.")):
        return "device"
    if ns.startswith("System.RestartManager"):
        return "process"
    if ns.startswith("System.Services"):
        return "services"
    if ns.startswith(("Security.Cryptography.Certificates", "Security.Cryptography.Catalog",
                      "Security.Cryptography.Sip", "Security.WinTrust")):
        return "certificate"
    if ns.startswith("Security.Cryptography"):
        return "certificate" if name.startswith(("Cert", "PFX")) else "crypto"
    if ns.startswith("System.Threading"):
        if "Process" in name:
            return "process"
        if _SYNC.search(name):
            return "synchronization"
        return "threading"
    if ns.startswith(("System.Memory", "System.ProcessStatus", "System.Diagnostics.ToolHelp",
                      "System.JobObjects")):
        return "process"
    if ns.startswith("System.LibraryLoader"):
        return "resource" if "Resource" in name else "system"
    if ns.startswith(("System.Com", "System.Wmi")):
        return "com"
    if ns.startswith("System.Ole"):
        return "ole"
    if ns.startswith(("UI.", "Graphics.")):
        return "hooking" if name.startswith(("SetWindowsHook", "UnhookWindowsHook")) else "windows"
    if ns.startswith(("System.SystemInformation", "System.Environment", "System.WindowsProgramming",
                      "System.Time", "System.Diagnostics", "Security", "System.Shutdown",
                      "System.Power", "System.Console", "System.ErrorReporting",
                      "System.SystemServices", "System.Kernel", "System.Rpc", "Foundation",
                      "Globalization", "System.EventLog", "System.Performance",
                      "System.RemoteDesktop", "System.ApplicationVerifier")):
        return "system"
    if ns.startswith(("UI.Shell", "System.DataExchange")):
        return "windows"
    return None


# -- 5. hooks.txt DLL ----------------------------------------------------------

DLL_CATEGORY = {
    "amsi": "amsi", "ws2_32": "network", "mswsock": "network", "wininet": "network", "winhttp": "network",
    "dnsapi": "network", "iphlpapi": "network", "urlmon": "network", "httpapi": "network",
    "netapi32": "netapi", "mpr": "netapi", "srvcli": "netapi",
    "bcrypt": "crypto", "ncrypt": "crypto", "cryptsp": "crypto", "rsaenh": "crypto",
    "crypt32": "certificate", "wintrust": "certificate",
    "user32": "windows", "gdi32": "windows", "win32u": "windows", "shell32": "windows",
    "ucrtbase": "misc", "msvcrt": "misc", "shlwapi": "misc",
    "ole32": "com", "oleaut32": "ole", "combase": "com",
    "sechost": "services", "wevtapi": "system", "psapi": "process", "mscoree": "dotnet",
    "msxfs": "device", "dinput": "device", "dinput8": "device", "wudfplatform": "system",
    # Last, and only after phnt: ntdll's syscall stubs have their own header,
    # so what reaches this is Rtl*/Dbg* helpers (RtlCopyMemory, DbgPrint).
    "ntdll": "misc",
}


def load_hooks(hooks: Path) -> dict[str, str]:
    """`{canonical name: dll stem}` for every hook line."""
    out: dict[str, str] = {}
    for line in hooks.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        dll, name = line.split(",")[:2]
        if not name.startswith("0x"):
            out.setdefault(canonical(name), dll.lower().removesuffix(".dll"))
    return out


# -- 6. phnt -------------------------------------------------------------------

_PHNT_DECL = re.compile(
    r"(?:NTSYSCALLAPI|NTSYSAPI)\s+[A-Za-z_][\w \t\*]*?\s*\n?\s*"
    r"(?:NTAPI|WINAPI)?\s*\n?\s*([A-Z][A-Za-z0-9_]{2,})\s*\(")


def load_phnt(phnt: Path) -> dict[str, str]:
    """`{canonical name: header stem}`; ntzwapi.h only repeats ntdll's
    exports under Zw, so it names no subject."""
    root = phnt / "phnt" / "include" if (phnt / "phnt" / "include").is_dir() else phnt
    out: dict[str, str] = {}
    for header in sorted(root.glob("*.h")):
        if header.stem in ("ntzwapi", "phnt", "phnt_ntdef", "phnt_windows"):
            continue
        for name in _PHNT_DECL.findall(header.read_text(errors="replace")):
            out.setdefault(canonical(name), header.stem)
    return out


_NT_SYNC = re.compile(r"Mutant|Event|Semaphore|Timer|KeyedEvent|WaitFor|Wait|Delay|Alert")


def header_category(header: str, name: str) -> str | None:
    if header == "ntioapi":
        return "device" if name in ("NtDeviceIoControlFile", "NtFsControlFile") else "filesystem"
    if header == "ntregapi":
        return "registry"
    if header in ("ntpsapi", "ntmmapi"):
        return "threading" if "Thread" in name else "process"
    if header == "ntobapi":
        return "synchronization" if _NT_SYNC.search(name) else "system"
    if header == "ntexapi":
        return "synchronization" if _NT_SYNC.search(name) else "system"
    if header in ("ntseapi", "ntldr", "ntkeapi", "ntxcapi", "ntwmi", "ntpoapi", "ntlpcapi",
                  "ntdbg", "ntmisc", "ntsmss", "ntpfapi", "ntbcd", "ntsxs", "ntnls", "ntsam",
                  "nttmapi", "ntpebteb", "nttp", "winsta"):
        return "system"
    if header in ("ntpnpapi", "ntafd"):
        return "network" if header == "ntafd" else "device"
    if header == "ntrtl":
        return "misc"
    if header in ("ntuser", "ntgdi", "ntd3dkmt"):
        return "windows"
    return None


# -----------------------------------------------------------------------------

def build(args) -> tuple[dict, dict[str, list[str]]]:
    capemon = from_capemon(args.capemon)
    cuckoo = from_cuckoo_monitor(args.cuckoo_monitor)
    logtbl = from_logtbl(args.logtbl)
    namespaces = load_win32json(args.win32json)
    hooks = load_hooks(args.hooks)
    phnt = load_phnt(args.phnt)

    names = set(hooks) | set(phnt) | set(capemon) | set(cuckoo) | set(logtbl)
    table: dict[str, str] = {}
    by_layer: dict[str, list[str]] = {}
    for name in sorted(names):
        for layer, cat in (
            ("capemon", capemon.get(name)),
            ("cuckoo-monitor", cuckoo.get(name)),
            ("logtbl", logtbl.get(name)),
            ("win32json", namespace_category(namespaces[name], name) if name in namespaces else None),
            ("phnt", header_category(phnt[name], name) if name in phnt else None),
            ("hooks.txt dll", DLL_CATEGORY.get(hooks.get(name, ""))),
        ):
            if cat:
                table[name] = cat
                by_layer.setdefault(layer, []).append(name)
                break
        else:
            by_layer.setdefault("unresolved", []).append(name)

    doc = {
        "_generated": GENERATED,
        "sources": {
            "capemon": rev(args.capemon),
            "cuckoo-monitor": rev(args.cuckoo_monitor),
            "logtbl": args.logtbl_rev,
            "win32json": rev(args.win32json),
            "phnt": rev(args.phnt),
            "hooks.txt": "sandboxd/data/hooks.txt",
        },
        "categories": dict(sorted(table.items())),
    }
    return doc, by_layer


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--capemon", type=Path, required=True, help="kevoreilly/capemon checkout")
    ap.add_argument("--cuckoo-monitor", type=Path, help="cuckoosandbox/monitor checkout")
    ap.add_argument("--logtbl", type=Path, help="CAPEv2 lib/cuckoo/common/logtbl.py")
    ap.add_argument("--logtbl-rev", default="CAPEv2 revision UNRECORDED",
                    help="the CAPEv2 revision logtbl.py was taken from")
    ap.add_argument("--win32json", type=Path, help="marlersoft/win32json checkout")
    ap.add_argument("--phnt", type=Path, help="winsiderss/phnt checkout")
    ap.add_argument("--arguments-only", action="store_true",
                    help="only what is read from capemon: argument names, number formats, outputs and hooks.txt's output types")
    ap.add_argument("--hooks", type=Path, default=HOOKS)
    ap.add_argument("--check", action="store_true", help="exit 1 if the table is stale")
    ap.add_argument("--report", action="store_true", help="print coverage per source")
    args = ap.parse_args()
    if not args.arguments_only:
        for name in ("cuckoo_monitor", "logtbl", "win32json", "phnt"):
            if getattr(args, name) is None:
                ap.error(f"--{name.replace('_', '-')} is required, except with --arguments-only")

    arguments, api_outputs, formats = capemon_arguments(args.capemon, args.hooks)
    head = {"_generated": GENERATED, "sources": {"capemon": rev(args.capemon)}}
    outputs = {
        OUT_ARGS: json.dumps({**head, "arguments": arguments}, indent=1, sort_keys=False) + "\n",
        OUT_OUTPUTS: json.dumps({**head, "outputs": api_outputs}, indent=1) + "\n",
        OUT_FORMATS: json.dumps({**head, "formats": formats}, indent=1) + "\n",
    }
    every_output = {api: dict(names) for api, names in api_outputs.items()}
    for api, names in EXTRA_OUTPUTS.items():
        for name in names:
            every_output.setdefault(api, {}).setdefault(name, "u32" if name.startswith("Old") else "ptr")
    outputs[args.hooks] = retyped(args.hooks, every_output)
    if not args.arguments_only:
        doc, by_layer = build(args)
        outputs[OUT] = json.dumps(doc, indent=1, sort_keys=False) + "\n"
    if args.report and not args.arguments_only:
        for layer, names in by_layer.items():
            print(f"{layer:16} {len(names)}")
        hooked = load_hooks(args.hooks)
        missing = sorted(n for n in hooked if n not in doc["categories"])
        print(f"hooks.txt names without a category: {len(missing)}")
        for n in missing:
            print("   ", n, hooked[n])
        print(f"argument names: {len(arguments)} APIs, "
              f"{sum(1 for n in hooked if n in arguments)} of them hooked")
    if args.check:
        stale = [p for p, text in outputs.items() if (p.read_text() if p.exists() else "") != text]
        for p in stale:
            print(f"{p.relative_to(ROOT)} is stale; re-run without --check", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    print("wrote " + ", ".join(str(p.relative_to(ROOT)) for p in outputs))
    return 0


if __name__ == "__main__":
    sys.exit(main())