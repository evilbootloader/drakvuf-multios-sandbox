"""A hook-list argument reaches CAPE's signatures under capemon's name.

apimon prints the names of hooks.txt (phnt's and Microsoft's); a signature
asks for capemon's. Where the two spell one parameter differently, the name
was silently never added: a thread started with NtCreateThreadEx had no
StartAddress, a DnsQuery no Name.
"""
from __future__ import annotations

import ast
import sys
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.postprocessing.plugins.cape_plugin import api_tables  # noqa: E402
from sandboxd.tests.apimon_records import called  # noqa: E402
from sandboxd.tests.test_cape_noise import created, signed  # noqa: E402

SELF = 0xFFFFFFFFFFFFFFFF
SHELLCODE = 0x1F0000


def allocated(uid, protection=0x40):
    return called(uid, 130, "NtAllocateVirtualMemory", ProcessHandle=SELF, AllocationType=0x3000,
                  PageProtection=protection, outputs={"BaseAddress": SHELLCODE, "RegionSize": 0x1000})


def native_thread(uid, start):
    return called(uid, 130, "NtCreateThreadEx", DesiredAccess=0x1FFFFF, ProcessHandle=SELF, StartRoutine=start,
                  Argument=0x7, outputs={"ThreadHandle": 0x1C4})


def test_a_thread_in_allocated_memory_is_found_whichever_api_starts_it(tmp_path):
    # the control: CreateRemoteThread's own name is one the signature asks for
    win32, _ = signed(tmp_path, allocated(0x20),
                      called(0x21, 130, "CreateRemoteThread", ret=0x1C4, hProcess=SELF, lpStartAddress=SHELLCODE + 0x10))
    assert "thread_unbacked_memory" in win32
    native, _ = signed(tmp_path, allocated(0x20), native_thread(0x21, SHELLCODE + 0x10))
    assert "thread_unbacked_memory" in native


def test_a_thread_in_a_loaded_module_is_not_one(tmp_path):
    ordinary, _ = signed(tmp_path, allocated(0x20), native_thread(0x21, 0x7FF7815395C0))
    assert "thread_unbacked_memory" not in ordinary
    # nor one whose memory was never executable
    data, _ = signed(tmp_path, allocated(0x20, protection=0x4), native_thread(0x21, SHELLCODE + 0x10))
    assert "thread_unbacked_memory" not in data


def test_a_region_of_another_process_is_not_this_one_s(tmp_path):
    """Every thread of every process passes here: an address is only
    compared with what its own process allocated."""
    elsewhere = called(0x20, 130, "NtAllocateVirtualMemory", ProcessHandle=SELF, PageProtection=0x40,
                       outputs={"BaseAddress": 0x7FF781530000, "RegionSize": 0x100000})
    thread = called(0x31, 140, "NtCreateThreadEx", ProcessHandle=SELF, StartRoutine=0x7FF7815395C0, outputs={"ThreadHandle": 0x1C4})
    found, _ = signed(tmp_path, elsewhere,
                      created(0x30, 130, 140, "C:\\Windows\\notepad.exe", "notepad.exe"), thread)
    assert "thread_unbacked_memory" not in found


@pytest.mark.parametrize("api", ["DnsQuery_A", "DnsQuery_W"])
def test_names_asked_for_through_dnsapi_are_read(tmp_path, api):
    def asked(*names):
        return signed(tmp_path, *(called(0x20 + i, 130, api, wType=0x10, pszName=n) for i, n in enumerate(names)))[0]
    data = [f"{i:x}1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2.tunnel.example" for i in range(6)]
    assert "network_dns_tunneling_request" in asked(*data)
    # what a browser and an updater ask for: long names, each of another customer or service
    assert "network_dns_tunneling_request" not in asked(
        "www.example.com", "e212585.dscb.akamaiedge.net", "officecdn-microsoft-com.akamaized.net", "d1a2b3c4d5e6f7.cloudfront.net",
        "optimizationguide-pa.googleapis.com", "safebrowsinghttpgateway.googleapis.com", "firebaseinstallations.googleapis.com",
        "firebaseremoteconfig.googleapis.com", "passwordsleakcheck-pa.googleapis.com", "content-autofill.googleapis.com",
        *(f"{i}.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa" for i in range(8)))


@pytest.mark.parametrize("api, printed, cape, value", [
    ("NtCreateThreadEx", "Argument", "Parameter", "0x7"),
    ("InternetConnectW", "lpszUserName", "Username", "bob"),
    ("InternetOpenA", "lpszProxy", "ProxyName", "proxy:8080"),
    ("CryptAcquireContextW", "szContainer", "Container", "keys"),
    ("CryptEnumProvidersW", "szProvName", "ProviderName", "p"),
    ("WNetUseConnectionW", "lpUserId", "UserID", "bob"),
    ("system", "_Command", "Command", "whoami"),
    ("SetWindowsHookExW", "hmod", "ModuleAddress", "0x7ff700000000"),
    ("RasValidateEntryNameW", "param1", "Entry", "vpn"),
])
def test_the_other_apis_whose_spelling_differs(api, printed, cape, value):
    names = {a["name"]: a["value"] for a in api_tables.cape_aliases(api, [{"name": printed, "value": value}])}
    # both: capa and the first-party handlers read the prototype's name
    assert names == {printed: value, cape: value}


# Names capemon's table has that no argument of the hook list stands for, and why
NO_SUCH_ARGUMENT = {
    # nfds, which Windows ignores; capemon logs it as `socket`, which it is not
    ("select", "socket"),
    # capemon's own spelling of what apimon resolves as `Key`, by hand in the table
    ("RegQueryValueEx", "key"),
    # A text apimon prints the address of: an address must not get its name
    ("HttpQueryInfo", "Buffer"),
    ("CryptProtectMemory", "Buffer"), ("CryptUnprotectMemory", "Buffer"),
}


# Calls no line of the hook list can name: a browser's and a script engine's own
# functions, COM methods, a forwarder (its target is hooked), what capemon
# makes up; and what every program calls all the time
NOT_HOOKABLE = {
    "AddVectoredExceptionHandler", "CDocument_write", "COleScript_Compile", "COleScript_ParseScriptText", "DnsQueryA",
    "IWbemServices_ExecMethod", "IWbemServices_ExecMethodAsync", "IWbemServices_ExecQuery", "JsEval", "ThemeInitApiHook", "rtcEnvironBstr",
    "syscall", "sysenter", "NtQueryInformationToken",
    # apimon's module records are given to signatures under this name (behaviour.py)
    "DllLoadNotification",
}


def test_a_signature_s_calls_are_hooked_or_it_is_known_why_not():
    """A signature none of whose calls is in the hook list matches nothing, and
    nothing in the report says so."""
    hooked = {api_tables.canonical(line.split(",")[1]) for line in api_tables.HOOKS.read_text().splitlines()
              if line and not line.startswith("#")}
    deaf = {}
    for path in (api_tables.HOOKS.parent / "cape-community/modules/signatures/windows").glob("*.py"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign) or getattr(node.targets[0], "id", "") != "filter_apinames":
                continue
            names = {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant)}
            if names and not names & NOT_HOOKABLE and not {api_tables.canonical(n) for n in names} & hooked:
                deaf[path.name] = sorted(names)
    assert deaf == {}


def test_every_name_capemon_gives_an_argument_of_the_hook_list_is_produced():
    """The two data files against each other: a regenerated hook list whose
    names the table does not know fails here, not silently in a report."""
    missing = set()
    for line in api_tables.HOOKS.read_text().splitlines():
        fields = line.split(",")
        if line.startswith("#") or len(fields) < 4:
            continue
        api = api_tables.canonical(fields[1])
        row = api_tables._arguments().get(api, {})
        printed = [f.partition(":")[0] for f in fields[3:] if ":" in f]
        if not printed:
            continue
        got = {a["name"] for a in api_tables.cape_aliases(fields[1], [{"name": n, "value": "0x0"} for n in printed])}
        missing |= {(api, cape) for cape in row.values() if cape not in got}
    assert missing - NO_SUCH_ARGUMENT == set()
