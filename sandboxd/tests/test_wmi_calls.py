"""What a program asked WMI for, from the RPC message of its call, and the process that WMI starts for it.

The records are the engine's (libusermode/printers, RpcMessagePrinter::wmi). The objects are built here as MS-WMIO 2.2 lays
them out, but for the last one, which a guest sent.
"""
from __future__ import annotations

import base64
import gzip
import json
import struct
import zlib

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import wmi_calls
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.linux_guest import fresh_loader  # noqa: F401
from sandboxd.tests.test_bits_jobs import gave
from sandboxd.tests.test_cape_noise import by_broker, followed, key_set, launched, rec
from sandboxd.tests.test_cape_split import cape_analysis, running, write_trace
from sandboxd.tests.test_follow_injection import keys

LOGIN, GET_OBJECT, PUT_INSTANCE, ENUM, QUERY, QUERY_ASYNC, METHOD, METHOD_ASYNC = 6, 6, 14, 18, 20, 21, 24, 25
STRING, SINT32, UINT16, BOOLEAN, OBJECT = 8, 3, 18, 11, 13
LINE = "cmd.exe /c reg add HKLM\\Software\\x"
BROKER = running(740, 4, "WmiPrvSE.exe")
HOW = "wmiprvse.exe started the command it gave WMI (Win32_Process.Create)"
CREATE = (("CommandLine", STRING, LINE), ("CurrentDirectory", STRING, None), ("ProcessStartupInformation", OBJECT, None))


def encoded(text, wide=False):
    return b"\1" + text.encode("utf-16-le") + b"\0\0" if wide else b"\0" + text.encode("latin-1") + b"\0"


def instance(name, properties, decorated=False, wide=False, order=None):
    """An IWbemClassObject by value: the EncodingUnit of an instance of `name`. `order`: the lookup table's, which is by name."""
    heap, lookup = bytearray(encoded(name)), []
    states, values, value_heap = bytearray((len(properties) + 3) // 4), bytearray(), bytearray(encoded(name))
    for i, (prop, kind, value) in enumerate(properties):
        at = len(heap)
        heap += encoded(prop)
        lookup.append((at, len(heap)))
        # CIMTYPE's qualifier, by a number of the known names
        heap += struct.pack("<IHII", kind, i, len(values), 0) + struct.pack("<I", 4 + 13) + struct.pack("<IBII", 0x8000000A, 3, 8, 0)
        if value is None:
            states[i // 4] |= 1 << i % 4 * 2
            values += bytes(2 if kind in (UINT16, BOOLEAN) else 4)
        elif kind == STRING:
            values += struct.pack("<I", len(value_heap))
            value_heap += encoded(value, wide)
        else:
            values += struct.pack({SINT32: "<i", UINT16: "<H", BOOLEAN: "<H"}[kind], value)
    table = bytes(states) + bytes(values)
    lookup = [lookup[i] for i in order or range(len(lookup))]
    part = (struct.pack("<BII", 0, 0, len(table)) + struct.pack("<I", 4) + struct.pack("<I", 4) + struct.pack("<I", len(lookup))
            + b"".join(struct.pack("<II", *entry) for entry in lookup) + bytes([0xFF]) * len(table) + struct.pack("<I", len(heap) | 1 << 31) + heap)
    own = struct.pack("<BI", 0, 0) + table + struct.pack("<I", 4) + b"\1" + struct.pack("<I", len(value_heap) | 1 << 31) + value_heap
    block = bytes([2 | 4 * decorated]) + (encoded("HOST") + encoded("ROOT\\cimv2") if decorated else b"")
    block += struct.pack("<I", 4 + len(part)) + part + struct.pack("<I", 4 + len(own)) + own
    return struct.pack("<II", 0x12345678, len(block)) + block


def printed(data):
    """BufferPrinter::print_bytes: printable ASCII as it is, the rest by its number."""
    named = {0x5C: "\\\\", 9: "\\t", 10: "\\n", 13: "\\r", 0x22: '\\"'}
    return 'Object=0x2c016896000:"' + "".join(named.get(b) or (chr(b) if 32 <= b < 127 else f"\\x{b:02X}") for b in data) + '"'


def asked(uid, pid, method, *strings, value=None, interface="IWbemServices", **kw):
    return gave(uid, pid, method, *strings, interface=interface, more=() if value is None else (printed(value),), **kw)


def run(tmp_path, *records):
    job = tmp_path / "job"
    job.mkdir(parents=True)
    return cape_analysis.run_cape(PostprocessContext(write_trace(job, *records), PostprocessingConfig(), TargetOs.WINDOWS), CapeConfigSection(capa=False))


def matched(results):
    return {s["name"]: s for s in results.get("signatures", [])}


@pytest.mark.parametrize("decorated", (False, True))
@pytest.mark.parametrize("wide", (False, True))
def test_the_values_of_an_object(decorated, wide):
    data = instance("__PARAMETERS", (("CommandLine", STRING, "calc.exe"), ("CurrentDirectory", STRING, None), ("Priority", SINT32, -3),
                                     ("Flags", UINT16, 7), ("Shown", BOOLEAN, 0xFFFF), ("Title", STRING, "a b")), decorated, wide, order=(3, 0, 5, 1, 2, 4))
    assert wmi_calls.decode(data) == ("__PARAMETERS", [("CommandLine", "calc.exe"), ("Priority", "-3"), ("Flags", "7"), ("Shown", "True"), ("Title", "a b")])


def test_what_is_no_object_or_not_whole_is_none():
    """The bytes are the sample's: whatever is changed or left out of them, an answer or none, and no error."""
    data = instance("__PARAMETERS", CREATE)
    assert all(wmi_calls.decode(data[:size]) is None for size in range(len(data)))
    for at in range(len(data)):
        for value in (0, 0xFF, 0x80):
            wmi_calls.decode(data[:at] + bytes([value]) + data[at + 1:])


@pytest.mark.parametrize("path, name", (
    ("Win32_Process", "Win32_Process"), ("\\\\HOST\\ROOT\\cimv2:Win32_Process", "Win32_Process"), ('Win32_Process.Handle="4"', "Win32_Process"),
    ('\\\\.\\root\\cimv2:Win32_Service.Name="a:b.c"', "Win32_Service"), ("Win32_X=@", "Win32_X"), ("", "")))
def test_the_class_of_a_path(path, name):
    assert wmi_calls.class_of(path) == name


@pytest.mark.parametrize("method, path, name", (
    (METHOD, "Win32_Process", "Create"), (METHOD_ASYNC, "\\\\HOST\\ROOT\\CIMV2:win32_process", "create")))
@pytest.mark.parametrize("function", ("I_RpcSend", "I_RpcSendReceive"))
def test_a_process_started_through_wmi_is_the_samples_and_said(tmp_path, method, path, name, function):
    results = run(tmp_path, *launched(
        BROKER, asked(0x20, 130, method, path, name, value=instance("__PARAMETERS", CREATE), function=function), key_set(0x21, 740, "TheBrokersOwn"),
        by_broker(0x30, 740, "WmiPrvSE.exe", 300, LINE), key_set(0x32, 300, "ByWmisProcess")))
    assert followed(results) == [(130, 300, HOW)] and results["trace_split"]["followed"][0]["broker"] == "wmi"
    assert "ByWmisProcess" in keys(results) and "TheBrokersOwn" not in keys(results)
    assert LINE in results["behavior"]["summary"]["executed_commands"]
    found = matched(results)
    assert {"win32_process_create", "wmi_create_process", "wmi_script_process"} <= set(found)
    assert {"command": LINE} in found["wmi_create_process"]["data"] + found["wmi_create_process"]["new_data"]


def test_what_wmi_starts_otherwise_is_nobodys(tmp_path):
    """Another command, the same one asked for by another program, and one that was there before it was asked for."""
    results = run(tmp_path, *launched(
        BROKER, running(60, 4, "monitor.exe"), by_broker(0x18, 740, "WmiPrvSE.exe", 301, LINE), key_set(0x19, 301, "Before"),
        asked(0x20, 130, METHOD, "Win32_Process", "Create", value=instance("__PARAMETERS", CREATE)),
        asked(0x21, 60, METHOD, "Win32_Process", "Create", value=instance("__PARAMETERS", (("CommandLine", STRING, "monitor.exe /x"),))),
        by_broker(0x30, 740, "WmiPrvSE.exe", 302, "cmd.exe /c reg add HKLM\\Software\\y"), key_set(0x31, 302, "Another"),
        by_broker(0x32, 740, "WmiPrvSE.exe", 303, "monitor.exe /x"), key_set(0x33, 303, "TheMonitors")))
    assert followed(results) == [] and not {"wmi_create_process", "wmi_script_process"} & set(matched(results))
    assert not [name for name in ("Before", "Another", "TheMonitors") if name in keys(results)]


@pytest.mark.parametrize("method, strings, found", (
    (QUERY, ("WQL", "SELECT * FROM Win32_BIOS"), "antivm_wmi"), (QUERY_ASYNC, ("WQL", "select model from win32_computersystem"), "antivm_wmi"),
    (ENUM, ("Win32_VideoController",), "antivm_wmi"),
    (QUERY, ("WQL", "SELECT LicenseStatus FROM SoftwareLicensingProduct"), "antisandbox_windows_activation")))
def test_a_question_about_the_machine(tmp_path, method, strings, found):
    results = run(tmp_path, *launched(asked(0x20, 130, method, *strings)))
    assert found in matched(results)


@pytest.mark.parametrize("call", (
    asked(0x20, 130, QUERY, "WQL", "SELECT * FROM Win32_Service"), asked(0x20, 60, QUERY, "WQL", "SELECT * FROM Win32_BIOS"),
    asked(0x20, 130, METHOD, 'Win32_Service.Name="x"', "StopService"),
    asked(0x20, 130, METHOD, "Win32_Process", "SetPriority", value=instance("__PARAMETERS", (("Priority", SINT32, 3),)))))
def test_control_other_questions(tmp_path, call):
    results = run(tmp_path, *launched(running(60, 4, "monitor.exe"), call))
    assert not {"antivm_wmi", "win32_process_create", "wmi_create_process", "antisandbox_windows_activation"} & set(matched(results))


def test_the_calls_have_the_methods_names(tmp_path):
    run(tmp_path, *launched(
        asked(0x20, 130, LOGIN, "\\\\.\\root\\subscription", interface="IWbemLevel1Login"), asked(0x21, 130, GET_OBJECT, "Win32_Process"),
        asked(0x22, 130, PUT_INSTANCE, value=instance("CommandLineEventConsumer", (("Name", STRING, "u"), ("CommandLineTemplate", STRING, "evil.exe"))))))
    with gzip.open(tmp_path / "job" / cape_analysis.CALLS_LOG, "rt") as f:
        calls = [(c["api"], {a["name"]: a["value"] for a in c["arguments"]}, c["status"]) for c in map(json.loads, f) if c["api"].startswith("IWbem")]
    assert calls == [
        ("IWbemLevel1Login_NTLMLogin", {"NetworkResource": "\\\\.\\root\\subscription"}, None),
        ("IWbemServices_GetObject", {"ObjectPath": "Win32_Process"}, None),
        ("IWbemServices_PutInstance", {"class": "CommandLineEventConsumer", "Name": "u", "CommandLineTemplate": "evil.exe"}, None)]


def about_wmi(results):
    return [n["what"] for n in results.get("incomplete", []) if "WMI" in n["what"]]


def locator(uid, pid=130, clsid=wmi_calls.LOCATOR):
    return {**rec("apimon", uid, pid, method="CoCreateInstance", Event="api_called", CLSID=None, Caller="0x7ff700001234", ReturnValue="0x0",
                  FromModule="sample.exe", Arguments=[f'rclsid="{clsid}"', "pUnkOuter=0x0", "dwClsContext=0x1", 'riid="DC12A687-737F-11CF-884D-00AA004B2E24"',
                                                      "ppv=0x24ef1a0"])}


def test_a_program_that_makes_wmis_locator_and_is_not_seen_to_ask_is_said(tmp_path):
    assert about_wmi(run(tmp_path / "a", *launched(locator(0x20)))) != []
    assert about_wmi(run(tmp_path / "b", *launched(locator(0x20), asked(0x21, 130, QUERY, "WQL", "SELECT * FROM Win32_Service")))) == []
    assert about_wmi(run(tmp_path / "c", *launched(running(60, 4, "monitor.exe"), locator(0x20, pid=60)))) == []


def test_a_method_whose_values_could_not_be_read_is_said(tmp_path):
    broken = instance("__PARAMETERS", CREATE)[:-9]
    results = run(tmp_path, *launched(asked(0x20, 130, METHOD, "Win32_Process", "Create", value=broken)))
    assert "win32_process_create" in matched(results) and about_wmi(results) == ["what the sample gave to methods it called through WMI"]


# What Windows 11 23H2 sent for Win32_Process.Create of a program of our own (Dom0, 2026-12-30): the class has 500 bytes
# behind its heap that nothing in it names
SENT = (
    "c-rliK}#D!6vyA}iikxef}V1iYbv!+rGgY8Bnklo!PrV6G;B7b+2YQI*@;HT!Hc)v+K-`!Ui%Sx?y1LKdi3NueY3l|JL4MkY#+R3cjo=y{NHccWcXoy@$WQ%)x=8_bC^?@"
    "3z+k2;RWV+Y~%GM<`Mx2F;6UjUzp!<V`-d;#VI(4cDqsDE7!O8xA&R=PA8PYaV5+^Hq<Fl34Gt--Cd6}Y%GPxkBqVc<}ARut(G^`N{t&OMYH4+rWG4UukcM39e8~0O}SAU"
    "HALXDFr;`a-R}wJbm`83yV47II6CfU98rL})9<6FX5=h1&Mi$i_oup@!46*{%T+`AHY@!|VkzWE3%FOXZ)F)mBnEf~av%ibvg!%u%0QewP^;0rASunXq-d605{>2`@@SeB"
    "e3mRJQEUy9`G8X^r3qG6tc22Uk^)Yp8sHyREQK7YuoA!|16X|p*4-<MdL~mer6c5^U*m^?@EtWKK+yS&^B5wH^tBa})=P?J$+E4H-c_~^>a|fsyRAF8hfeQZn$Y{uPUf%L"
    "F*;qUp}VnTDdb46>;#>fE}^iQ@AZE?yZCy0^KRbw)h9b}?@z+@yQ^%-=xdiUw-->>dv)r2bc<FtTkk_A!d7F@IriKZ>$N&(YHw8z<r6La1A$=O0{"
)


def test_the_object_that_windows_sends_is_read_whole():
    name, values = wmi_calls.decode(zlib.decompress(base64.b85decode(SENT)))
    assert name == "__PARAMETERS"
    assert values == [("CommandLine", r"cmd.exe /c echo eh-wmi > C:\Users\Public\eh\by-wmi.txt")]
