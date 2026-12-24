"""apimon records as the engine prints them, from this tree's own hook list.

A fixture that writes `ProcessHandle=0x1a4` by hand asserts what the engine
SHOULD print. `called` looks the API up in `sandboxd/data/hooks.txt` and
prints each argument as DRAKVUF's printer for its type does
(`drakvuf/src/libusermode/utils.cpp::make_arg_printer`, `printers.cpp`), so
a hook-list type that does not read an output through its pointer shows up
as the address of the caller's variable -- as it does in a real trace
(`ThreadHandle=0x9592f0f208`, conhost.exe, 2026-12-24).
"""
from __future__ import annotations

from functools import lru_cache

from sandboxd.postprocessing.plugins.cape_plugin import api_tables
from sandboxd.tests.test_cape_split import rec

STRINGS = {"lpstr", "lpcstr", "lpctstr", "lpcwstr", "lpwstr", "bstr", "punicode_string"}
# Printers that read through the pointer when the call returns
THROUGH = {"lpvoid*", "pulong", "pulonglong"}
NARROW = {"dword", "int", "uint", "bool", "regsam", "access_mask", "alg_id", "lcid"}
# Where a caller keeps its variables: an output's address starts here
STACK = 0x5FFC00


@lru_cache(maxsize=None)
def hook_line(api: str) -> tuple:
    """((name, type), ...) of the first line that hooks `api`, and whether
    apimon prints it at the hook (`no-retval`), when no output is written."""
    for line in api_tables.HOOKS.read_text().splitlines():
        fields = line.split(",")
        if len(fields) > 2 and not line.startswith("#") and fields[1] == api:
            return (tuple(tuple(f.partition(":")[::2]) for f in fields[3:] if ":" in f),
                    "no-retval" in fields[2:4])
    raise AssertionError(f"hooks.txt does not hook {api}")


def escaped(text: str) -> str:
    """printers/utils.cpp::escape_str."""
    named = {"\\": "\\\\", "\t": "\\t", "\r": "\\r", "\n": "\\n", '"': '\\"'}
    return "".join(named.get(c) or (f"\\x{ord(c):02X}" if c < " " else c) for c in text)


def called(uid, pid, api, ret=0, outputs=None, resolved=None, kernel=None, caller=None, **given):
    """One `api_called` record. `given`: what the caller passed, a number or
    a text; `outputs`: what the call wrote through a pointer it was given;
    `resolved`: `{argument: [text apimon appends after it]}`; `kernel`: the
    kernel-side records of the same call (trace_split attaches them)."""
    outputs = outputs or {}
    printers, at_hook = hook_line(api)
    unknown = (set(given) | set(outputs)) - {name for name, _ in printers}
    assert not unknown, f"hooks.txt's {api} has no {unknown}"
    arguments = []
    for i, (name, kind) in enumerate(printers):
        address = STACK + 0x10 * i
        value = given.get(name, 0)
        if name in outputs:
            value = outputs[name] if kind in THROUGH and not at_hook else address
        if isinstance(value, str):
            printed = f'{name}={address:#x}:"{escaped(value)}"'
        else:
            printed = f"{name}={value & 0xFFFFFFFF if kind in NARROW else value:#x}"
        arguments.append(printed)
        arguments += (resolved or {}).get(name, [])
    record = rec("apimon", uid, pid, Event="api_called", Method=api, ReturnValue=f"{ret:#x}", Arguments=arguments)
    if caller is not None:
        record["Caller"] = f"{caller:#x}"
    if kernel:
        record["Kernel"] = kernel
    return record
