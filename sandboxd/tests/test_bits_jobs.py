"""A file downloaded or sent by the BITS service for a program that asked it
through COM (IBackgroundCopyManager), and whose it is.

`gave` is the record of DRAKVUF's RpcMessagePrinter: printed by the engine's
own code for a made-up RPC_MESSAGE (2026-12-25), not yet recorded in a guest.
The service's side -- its connections, requests and lookups -- has the shape
of the clone run of 2026-12-24 (46_guest.exe, Windows 11 23H2).
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.postprocessing.plugins.cape_analysis import CALLS_LOG  # noqa: E402
from sandboxd.postprocessing.plugins.cape_plugin import bits_jobs, modules  # noqa: E402
from sandboxd.tests.apimon_records import escaped  # noqa: E402
from sandboxd.tests.test_cape_noise import SAMPLE, SHELL, created, launched  # noqa: E402
from sandboxd.tests.test_cape_split import rec, running  # noqa: E402
from sandboxd.tests.test_report_attribution import (  # noqa: E402
    BITS_CLASS, SERVICES, SVCHOST, VOLUME, report_of, sends, service_started,
)

FAKE = "192.0.2.123"        # FakeNet's one answer
BITS_PID, AGENT = 730, "Microsoft BITS/7.8"
EDGE, EDGE_PID = VOLUME + "\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", 60
URL, LOCAL = "http://nv46-com.example/a.txt", "C:\\Users\\Public\\nv46.txt"
JOB, MANAGER = "IBackgroundCopyJob", "IBackgroundCopyManager"
ADD_FILE_SET, ADD_FILE, SET_NOTIFY_CMD_LINE, REPLACE_REMOTE_PREFIX, CREATE_JOB = 3, 4, 35, 43, 3
SET_PROXY_SETTINGS, SET_REPLY_FILE_NAME = 32, 39

OPENED = rec("regmon", 0x1f, 130, method="NtOpenKeyEx", Key=BITS_CLASS)


def gave(uid, pid, method, *strings, interface=JOB, function="I_RpcSendReceive", more=(), image=SAMPLE):
    return {**rec("apimon", uid, pid, method=function, Event="api_called", CLSID=None, Caller="0x7ff700001234",
                  ReturnValue="0x24ef1a0", FromModule="combase.dll", Arguments=[
                      "Message=0x24ef210", f"Interface={interface}", f"ProcNum={method}",
                      *(f'String=0x2c0168953f0:"{escaped(s)}"' for s in strings), *more]), "ProcessName": image}


def looked_up(uid, name, pid=BITS_PID):
    return {**rec("socketmon", uid, pid, ppid=700, method="DnsQueryEx", DnsName=name), "ProcessName": SVCHOST}


def fetched(uid, host, path="/x", ip=FAKE, port=80):
    """BITS looking a name up, connecting and, over plain HTTP, asking for the file."""
    return [looked_up(uid, host), *sends(uid + 1, BITS_PID, ip, port, host if port == 80 else None, AGENT, path)]


def hooked(pid, *functions):
    """apimon's record of the hooks it placed in rpcrt4.dll (json-c's spacing)."""
    return {"Plugin": "apimon", "Event": "dll_loaded", "Rva": {f: 222624 for f in functions}, "DllBase": "0x7ff813540000",
            "DllName": "\\Windows\\System32\\rpcrt4.dll", "PID": pid}


@pytest.fixture
def fakenet(monkeypatch):
    """The wire under FakeNet: every name asked for has the one address."""
    def wire(*names):
        monkeypatch.setattr(modules, "read_pcap", lambda path, results: {
            **{k: [] for k in ("icmp", "tls", "smtp", "irc", "dead_hosts", "udp", "http")},
            "dns": [{"request": n, "type": "A", "answers": [{"type": "A", "data": FAKE}]} for n in names],
            "domains": [{"domain": n, "ip": FAKE} for n in names], "hosts": [{"ip": FAKE, "ports": [80, 443]}],
            "tcp": [{"src": "172.16.1.1", "sport": 1, "dst": FAKE, "dport": 80}]})
    return wire


def of_the_sample(results):
    net = results["network"]
    return {"http": sorted(h["uri"] for h in net["http"]), "names": sorted(d["domain"] for d in net["domains"]),
            "tcp": [(f["dst"], f["dport"], f.get("process_id"), f.get("service")) for f in net["tcp"]]}


def by_services(results):
    return [(e["host"], [q["uri"] for q in e["requests"]], (e.get("requested_by") or {}).get("process_id"), "note" in e)
            for e in results["network"].get("services", [])]


def calls_in(tmp_path):
    """The report's call log: every call of the sample, as the page shows them."""
    with gzip.open(tmp_path / "job" / CALLS_LOG, "rt") as f:
        return [json.loads(line) for line in f]


# --- the sample's --------------------------------------------------------------------------------

@pytest.mark.parametrize("function", ("I_RpcSend", "I_RpcSendReceive"))
def test_a_file_the_sample_gave_bits_through_com_is_the_samples_transfer(tmp_path, function):
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, 130, CREATE_JOB, "nv46", interface=MANAGER, more=["Type=0"], function=function),
        gave(0x22, 130, ADD_FILE, URL, LOCAL, function=function),
        *fetched(0x30, "nv46-com.example", "/a.txt", ip="192.0.2.46"),
        *sends(0x40, 130, "192.0.2.48", 80, "nv46-own.example", "own", "/", image=SAMPLE)))
    net = results["network"]
    assert [(f["dst"], f["process_id"], f.get("service")) for f in net["tcp"]] == [
        ("192.0.2.48", 130, None), ("192.0.2.46", 130, "BITS (PID 730)")]
    assert [h["ip"] for h in net["hosts"]] == ["192.0.2.46", "192.0.2.48"]
    # once, and as the service's request: with its method and agent
    [download] = [h for h in net["http"] if h["uri"] == URL]
    assert (download["process_id"], download["service"], download["method"], download["user-agent"]) == (
        130, "BITS (PID 730)", "GET", AGENT)
    assert "services" not in net and "incomplete" not in results
    # what it asked for, by the call it made and not by the function the hook is on
    calls = calls_in(tmp_path)
    made = {c["api"]: {a["name"]: a["value"] for a in c["arguments"]} for c in calls if "::" in c["api"]}
    assert made["IBackgroundCopyManager::CreateJob"]["DisplayName"] == "nv46"
    assert made["IBackgroundCopyJob::AddFile"]["RemoteUrl"] == URL
    assert made["IBackgroundCopyJob::AddFile"]["LocalName"] == LOCAL
    assert not [c for c in calls if c["api"] == function]
    assert {c["category"] for c in calls if "::" in c["api"]} == {"network"}
    summary = results["behavior"]["summary"]
    assert LOCAL in summary["files"] and LOCAL in summary["write_files"]
    # no program was run for it
    assert summary["executed_commands"] == []


def test_every_file_of_a_set_is_the_samples(tmp_path, fakenet):
    fakenet("nv46-set.example", "nv46-tls.example", "windowsupdate.example")
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, 130, ADD_FILE_SET, "http://nv46-set.example/b.txt", "C:\\Users\\Public\\b.txt",
             "https://nv46-tls.example/c?d=1", "C:\\Users\\Public\\c.txt", interface="IBackgroundCopyJob3"),
        *fetched(0x30, "nv46-set.example", "/b.txt"), *fetched(0x34, "nv46-tls.example", port=443),
        looked_up(0x38, "windowsupdate.example", pid=710)))
    assert of_the_sample(results) == {
        # the second is encrypted on the wire: its URL is the call's
        "http": ["http://nv46-set.example/b.txt", "https://nv46-tls.example/c?d=1"],
        "names": ["nv46-set.example", "nv46-tls.example"],
        "tcp": [(FAKE, 80, 130, "BITS (PID 730)"), (FAKE, 443, 130, "BITS (PID 730)")]}
    assert "services" not in results["network"]
    assert {"C:\\Users\\Public\\b.txt", "C:\\Users\\Public\\c.txt"} <= set(results["behavior"]["summary"]["write_files"])


def test_an_upload_does_not_say_the_file_was_written(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, gave(0x21, 130, CREATE_JOB, "up", interface=MANAGER, more=["Type=1"]),
        gave(0x22, 130, ADD_FILE, "http://up.example/put", "C:\\Users\\u\\secret.docx")))
    summary = results["behavior"]["summary"]
    assert "C:\\Users\\u\\secret.docx" in summary["files"] and "C:\\Users\\u\\secret.docx" not in summary["write_files"]
    # Never transferred while the trace ran: what was asked for is there all the same
    assert [(h["uri"], h["process_id"]) for h in results["network"]["http"]] == [("http://up.example/put", 130)]


def test_the_command_bits_is_to_run_is_among_the_commands(tmp_path):
    line = "\"C:\\Users\\u\\p.exe\" -q"
    results = report_of(tmp_path, *launched(*SERVICES, gave(
        0x21, 130, SET_NOTIFY_CMD_LINE, "C:\\Users\\u\\p.exe", line, interface="IBackgroundCopyJob2")))
    assert results["behavior"]["summary"]["executed_commands"] == [line]


def test_the_file_a_servers_reply_is_written_to_is_among_the_files(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, gave(0x21, 130, CREATE_JOB, "up", interface=MANAGER, more=["Type=2"]),
        gave(0x22, 130, ADD_FILE, "http://up.example/put", "C:\\Users\\u\\a.txt"),
        gave(0x23, 130, SET_REPLY_FILE_NAME, "C:\\Users\\Public\\stage2.exe")))
    summary = results["behavior"]["summary"]
    assert "C:\\Users\\Public\\stage2.exe" in summary["files"] and "C:\\Users\\Public\\stage2.exe" in summary["write_files"]
    assert "C:\\Users\\u\\a.txt" not in summary["write_files"]      # that one is read
    assert [h["uri"] for h in results["network"]["http"]] == ["http://up.example/put"]


@pytest.mark.parametrize("program, line, shown", (
    # as it should be, in every spelling
    ("C:\\Program Files\\p\\p.exe", "C:\\Program Files\\p\\p.exe -q", None), ("c:/Users/u/P.exe", "\"C:\\Users\\u\\p.exe\" -q", None),
    ("p.exe", "p.exe -q", None), ("", "p.exe -q", None), ("C:\\p.exe", "", "C:\\p.exe"),
    # the line names another program than the one that is run
    ("C:\\Users\\Public\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs", "C:\\Users\\Public\\svchost.exe -k netsvcs"),
    ("C:\\Users\\Public\\svchost.exe", "svchost -k netsvcs", "C:\\Users\\Public\\svchost.exe -k netsvcs"),
    ("C:\\Users\\A B\\cmd.exe", "\"cmd.exe\" /c x", "\"C:\\Users\\A B\\cmd.exe\" /c x"),
    ("C:\\p.exe", "C:\\p.exe.exe -q", "C:\\p.exe C:\\p.exe.exe -q"), ("C:\\p.exe", "-q", "C:\\p.exe -q")))
def test_the_command_has_the_program_that_is_run(program, line, shown):
    given = [{"name": "Program", "value": program}, {"name": "Parameters", "value": line}]
    assert bits_jobs.command(given) == (shown or line)


# --- when and where it is transferred ---------------------------------------------------------------

def test_only_what_was_fetched_after_the_call_is_the_samples(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"),
        *fetched(0x21, "nv46-com.example", "/before", ip="192.0.2.46"),
        gave(0x30, 130, ADD_FILE, URL, LOCAL),
        *fetched(0x31, "nv46-com.example", "/a.txt", ip="192.0.2.46")))
    assert of_the_sample(results)["http"] == [URL]
    assert by_services(results) == [("nv46-com.example", ["http://nv46-com.example/before"], None, True)]


def test_a_connection_with_two_requests_of_one_job_is_one(tmp_path):
    ask = fetched(0x30, "nv46-com.example", "/u.cab", ip="192.0.2.46")
    head = {**ask[-1], "EventUID": "0x32", "Value": ask[-1]["Value"].replace("GET", "HEAD")}
    results = report_of(tmp_path, running(EDGE_PID, 4, EDGE), *launched(
        *SERVICES, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, EDGE_PID, ADD_FILE, "http://nv46-com.example/u.cab", "C:\\u.cab", image=EDGE), *ask, head))
    [entry] = results["network"]["services"]
    assert entry["count"] == 1 and [q["method"] for q in entry["requests"]] == ["GET", "HEAD"]


def test_a_job_that_goes_on_after_the_sample_is_gone_is_still_the_samples(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, URL, LOCAL),
        rec("procmon", 0x22, 130, method="NtTerminateProcess", ExitPid=130, ExitStatus="0x0"),
        # an hour later, by another host of the service
        service_started(0x36ee80, 731, "BITS"),
        *sends(0x36ee81, 731, "192.0.2.46", 80, "nv46-com.example", AGENT, "/a.txt")))
    assert of_the_sample(results) == {"http": [URL], "names": [], "tcp": [("192.0.2.46", 80, 130, "BITS (PID 731)")]}


def test_a_redirect_to_a_host_the_sample_did_not_name_is_listed_and_said(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, URL, LOCAL),
        *fetched(0x30, "nv46-com.example", "/a.txt", ip="192.0.2.46"),
        *fetched(0x40, "elsewhere.example", "/b", ip="192.0.2.47")))
    assert of_the_sample(results)["http"] == [URL]
    assert by_services(results) == [("elsewhere.example", ["http://elsewhere.example/b"], None, True)]
    [said] = results["incomplete"]
    assert "192.0.2.47" in said["what"] and "redirect" in said["why"]


def test_a_new_prefix_for_a_jobs_urls_names_the_host(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, URL, LOCAL),
        gave(0x22, 130, REPLACE_REMOTE_PREFIX, "http://nv46-com.example/", "http://other.example/", interface="IBackgroundCopyJob3"),
        *fetched(0x30, "other.example", "/a.txt", ip="192.0.2.47")))
    assert [(f["dst"], f["service"]) for f in results["network"]["tcp"]] == [("192.0.2.47", "BITS (PID 730)")]


@pytest.mark.parametrize("given", ("proxy.example:8080", "http=Proxy.example:8080;https=other.example", "http://proxy.example:8080 <local>"))
@pytest.mark.parametrize("secure", (False, True))
def test_the_proxy_of_the_samples_job_is_a_name_of_the_samples(tmp_path, fakenet, given, secure):
    """The service looks the proxy up and connects to it, and its request names the harmless host."""
    fakenet("proxy.example", "download.windowsupdate.example")
    url = "https://harmless.example/a" if secure else "http://harmless.example/a"
    ask = sends(0x31, BITS_PID, FAKE, 8080, None if secure else "harmless.example", AGENT, "http://harmless.example/a")
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, SET_PROXY_SETTINGS, given, ""),
        gave(0x22, 130, ADD_FILE, url, LOCAL), looked_up(0x23, "download.windowsupdate.example", pid=710),
        looked_up(0x30, "proxy.example"), *ask))
    got = of_the_sample(results)
    assert got["names"] == ["proxy.example"] and got["http"] == [url]
    assert "unattributed" not in results["network"]["domains"][0]
    assert (FAKE, 8080, 130, "BITS (PID 730)") in got["tcp"]


# --- the guest's own, in the same trace ----------------------------------------------------------------

UPDATE, EDGE_URL = "http://download.windowsupdate.example/c/u.cab", "https://edge.example/setup.exe"


def test_the_guests_own_jobs_stay_out_of_the_samples_network(tmp_path, fakenet):
    fakenet("nv46-com.example", "nv46-tls.example", "download.windowsupdate.example", "edge.example")
    results = report_of(tmp_path, running(EDGE_PID, 4, EDGE), *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, 710, ADD_FILE, UPDATE, "C:\\Windows\\SoftwareDistribution\\Download\\u.cab", image=SVCHOST),
        gave(0x22, EDGE_PID, ADD_FILE, EDGE_URL, "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\s.exe", image=EDGE),
        gave(0x23, 130, ADD_FILE_SET, URL, LOCAL, "https://nv46-tls.example/t", "C:\\Users\\Public\\t"),
        *fetched(0x30, "download.windowsupdate.example", "/c/u.cab"), *fetched(0x34, "nv46-com.example", "/a.txt"),
        *fetched(0x38, "nv46-tls.example", port=443), *fetched(0x3c, "edge.example", port=443)))
    assert of_the_sample(results) == {
        "http": [URL, "https://nv46-tls.example/t"], "names": ["nv46-com.example", "nv46-tls.example"],
        "tcp": [(FAKE, 80, 130, "BITS (PID 730)"), (FAKE, 443, 130, "BITS (PID 730)")]}
    assert by_services(results) == [("download.windowsupdate.example", [UPDATE], 710, False), ("edge.example", [], EDGE_PID, False)]
    assert results["network"]["services"][1]["requested_by"] == {
        "process_id": EDGE_PID, "process_name": "MicrosoftEdgeUpdate.exe", "url": EDGE_URL}
    text = json.dumps([results["behavior"]["summary"], results["behavior"]["network_map"], calls_in(tmp_path)])
    assert "nv46-com.example" in text and "windowsupdate" not in text and "edge.example" not in text
    assert "incomplete" not in results


def test_with_a_connection_of_the_samples_own_to_the_one_address(tmp_path, monkeypatch):
    """The guest program of this record under FakeNet: the address is then the
    sample's, and the wire has everybody's requests to it."""
    def asked(host, path):
        return {"uri": f"http://{host}{path}", "host": host, "dst": FAKE, "method": "GET", "user-agent": AGENT}
    names = ("nv46-com.example", "nv46-own.example", "download.windowsupdate.example")
    monkeypatch.setattr(modules, "read_pcap", lambda path, results: {
        **{k: [] for k in ("icmp", "tls", "smtp", "irc", "dead_hosts", "udp")},
        "dns": [{"request": n, "type": "A", "answers": [{"type": "A", "data": FAKE}]} for n in names],
        "domains": [{"domain": n, "ip": FAKE} for n in names], "hosts": [{"ip": FAKE, "ports": [80]}],
        "tcp": [{"src": "172.16.1.1", "sport": 1, "dst": FAKE, "dport": 80}],
        "http": [asked("nv46-com.example", "/a.txt"), asked("nv46-own.example", "/"),
                 asked("download.windowsupdate.example", "/c/u.cab")]})
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, 710, ADD_FILE, UPDATE, "C:\\Windows\\u.cab", image=SVCHOST), gave(0x22, 130, ADD_FILE, URL, LOCAL),
        *fetched(0x30, "download.windowsupdate.example", "/c/u.cab"), *fetched(0x34, "nv46-com.example", "/a.txt"),
        *sends(0x40, 130, FAKE, 80, "nv46-own.example", "own", "/", image=SAMPLE)))
    assert {h["uri"]: (h.get("process_id"), h.get("service")) for h in results["network"]["http"]} == {
        URL: (130, "BITS (PID 730)"), "http://nv46-own.example/": (None, None)}
    assert results["network"]["background"]["http"] == 1
    assert by_services(results) == [("download.windowsupdate.example", [UPDATE], 710, False)]


def test_an_encrypted_connection_nobody_can_place_is_not_given_to_the_sample(tmp_path, fakenet):
    """No lookup seen before it, and both have a job on the one address."""
    fakenet("nv46-tls.example", "edge.example")
    secure = "https://nv46-tls.example/t"
    records = [*SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, secure, LOCAL)]
    edge = gave(0x22, EDGE_PID, ADD_FILE, EDGE_URL, "C:\\s.exe", image=EDGE)
    connection = sends(0x30, BITS_PID, FAKE, 443)
    alone = report_of(tmp_path / "alone", *launched(*records, *connection))
    assert [(f["dst"], f["service"]) for f in alone["network"]["tcp"]] == [(FAKE, "BITS (PID 730)")]
    both = report_of(tmp_path / "both", running(EDGE_PID, 4, EDGE), *launched(*records, edge, *connection))
    assert both["network"]["tcp"] == [] and by_services(both) == [("", [], None, True)]
    assert ["another program gave BITS a URL at this address" in e["why"] for e in both["incomplete"]] == [True]
    # nor by a name the service looked up long before: it may still have known the other's address
    late = report_of(tmp_path / "late", running(EDGE_PID, 4, EDGE), *launched(
        *records, edge, looked_up(0x30, "nv46-tls.example"), *sends(0x30 + 60_000, BITS_PID, FAKE, 443)))
    assert late["network"]["tcp"] == []
    # what the sample asked for is there either way
    assert [h["uri"] for h in both["network"]["http"]] == [secure]


def test_on_a_host_both_use_the_url_decides(tmp_path):
    """One connection of the service carries both requests."""
    host = "cdn.example"
    ask = sends(0x31, BITS_PID, "192.0.2.50", 80, host, AGENT, "/guest.cab")
    results = report_of(tmp_path, *launched(
        *SERVICES, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, 710, ADD_FILE, f"http://{host}/guest.cab", "C:\\Windows\\g.cab", image=SVCHOST),
        gave(0x22, 130, ADD_FILE, f"HTTP://CDN.example:80/sample%20file.exe#x", LOCAL),
        *ask, sends(0x33, BITS_PID, "192.0.2.50", 80, host, AGENT, "/sample%20file.exe")[1]))
    # as the service asked for it, and the call's own spelling of it beside it: both are the sample's
    assert of_the_sample(results)["http"] == [f"HTTP://CDN.example:80/sample%20file.exe#x", f"http://{host}/sample%20file.exe"]
    assert by_services(results) == [(host, [f"http://{host}/guest.cab"], 710, False)]
    assert results["network"]["services"][0]["count"] == 1


@pytest.mark.parametrize("given, host", (
    ("http://NV46-com.example./a.txt", "nv46-com.example"), ("http://b\u00fccher.example/a.txt", "xn--bcher-kva.example"),
    ("http://3221226030/a.txt", "192.0.2.46"), ("http:\\\\0xC0.0.2.056\\a.txt", "192.0.2.46"),
    ("http://u:p@nv46-com.example:80/a.txt", "nv46-com.example")))
def test_another_spelling_of_the_host_does_not_hide_it(tmp_path, given, host):
    results = report_of(tmp_path, *launched(
        *SERVICES, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, given, LOCAL),
        *fetched(0x30, host, "/a.txt", ip="192.0.2.46")))
    assert "services" not in results["network"]
    assert [(f["dst"], f["service"]) for f in results["network"]["tcp"]] == [("192.0.2.46", "BITS (PID 730)")]


@pytest.mark.parametrize("given", ("http://[a/x", "http://h:99999/", "http://", "ftp://h/x", "\\\\192.0.2.47\\share\\x", "", "\x00"))
def test_a_url_that_is_none_costs_nothing(tmp_path, given):
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, given, LOCAL),
        gave(0x22, 130, ADD_FILE, URL, LOCAL), *fetched(0x30, "nv46-com.example", "/a.txt", ip="192.0.2.46")))
    assert URL in of_the_sample(results)["http"] and not results["statistics"].get("processing_failures")
    assert [r["host"] for r in results["behavior"]["network_map"]["remote_files"]] == (["192.0.2.47"] if "share" in given else [])


def test_nobody_can_give_another_process_a_transfer(tmp_path):
    """The record's process is the kernel's own word. A job the sample was only
    told of, or text of it that looks like a record, makes nothing the sample's
    -- and the sample's nobody else's."""
    fake_text = 'x","Interface=IBackgroundCopyJob","ProcNum=4","String=0x1:\\"http://nv46-com.example/a.txt\\""'
    other = rec("apimon", 0x22, 130, method="CreateFileW", Event="api_called", ReturnValue="0x1", Arguments=[
        f'lpFileName=0x10:"{escaped(fake_text)}"', "Interface=IBackgroundCopyJob", "ProcNum=4", f'String=0x1:"{URL}"'])
    results = report_of(tmp_path, running(EDGE_PID, 4, EDGE), *launched(
        *SERVICES, service_started(0x20, BITS_PID, "BITS"),
        gave(0x21, EDGE_PID, ADD_FILE, URL, LOCAL, image=EDGE), other,
        *fetched(0x30, "nv46-com.example", "/a.txt", ip="192.0.2.46")))
    assert of_the_sample(results) == {"http": [], "names": [], "tcp": []}
    assert by_services(results) == [("nv46-com.example", [URL], EDGE_PID, False)]


# --- where the record is not there, or not whole -----------------------------------------------------------

def test_without_the_record_everything_is_as_before(tmp_path):
    """An engine without the record, and one that does not know the hook
    line's type and prints a pointer for every RPC call."""
    pointer = {**gave(0x22, 130, ADD_FILE), "Arguments": ["Message=0x24ef210"]}
    for name, records in (("old", ()), ("old engine, new list", (pointer, hooked(130)))):
        results = report_of(tmp_path / name, *launched(
            *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"), *records,
            *fetched(0x30, "nv46-com.example", "/a.txt", ip="192.0.2.46")))
        assert of_the_sample(results) == {"http": [], "names": [], "tcp": []}
        [entry] = results["network"]["services"]
        assert entry["note"] == "the sample used BITS; no record says whose job this was" and "requested_by" not in entry
        [said] = results["incomplete"]
        assert "BITS" in said["what"] and "192.0.2.46" in said["what"]


def test_a_call_that_could_not_be_read_is_said(tmp_path):
    results = report_of(tmp_path, *launched(
        *SERVICES, OPENED, service_started(0x20, BITS_PID, "BITS"), gave(0x21, 130, ADD_FILE, more=["Unread=166"]),
        *fetched(0x30, "nv46-com.example", "/a.txt", ip="192.0.2.46")))
    assert by_services(results) == [("nv46-com.example", ["http://nv46-com.example/a.txt"], None, True)]
    said = {e["what"]: e for e in results["incomplete"]}
    [unread] = [e for what, e in said.items() if "PID 130" in what]
    assert unread["count"] == 166 and len(said) == 2


def test_a_hook_that_saw_nothing_is_said(tmp_path):
    """The class was opened and the hook was placed, and there is no call: the
    sample went around it, or the hook does not work on this build."""
    def job(name, *records):
        return report_of(tmp_path / name, *launched(*SERVICES, *records)).get("incomplete", [])
    placed = hooked(130, "I_RpcSend", "I_RpcSendReceive")
    [said] = job("silent", placed, OPENED)
    assert "BITS" in said["what"] and "I_RpcSend" in said["why"]
    made = gave(0x21, 130, CREATE_JOB, "j", interface=MANAGER, more=["Type=0"])
    assert job("used", placed, OPENED, made, gave(0x22, 130, ADD_FILE, URL, LOCAL)) == []
    assert job("a command", placed, OPENED, made, gave(0x22, 130, SET_NOTIFY_CMD_LINE, "C:\\p.exe", "")) == []
    # a job and nothing for it to do: the rest went another way
    assert len(job("a job alone", placed, OPENED, made)) == 1
    # Windows Update's call is not the sample's
    assert len(job("others only", placed, OPENED, gave(0x21, 710, ADD_FILE, UPDATE, "C:\\u.cab", image=SVCHOST))) == 1
    assert job("not used", placed) == [] and job("another's", hooked(710, "I_RpcSendReceive"), OPENED) == []


def test_a_job_that_got_nothing_is_said_beside_one_that_got_a_file(tmp_path):
    """One call that was seen is no word on the others: a job that no call gave anything is counted, whichever process made it."""
    placed = hooked(130, "I_RpcSend", "I_RpcSendReceive")

    def job(name, *steps):
        make = {"job": lambda at: gave(at, 130, CREATE_JOB, "j", interface=MANAGER, more=["Type=0"]), "file": lambda at: gave(at, 130, ADD_FILE, URL, LOCAL),
                "command": lambda at: gave(at, 130, SET_NOTIFY_CMD_LINE, "C:\\p.exe", ""),
                "another's job": lambda at: gave(at, 710, CREATE_JOB, "j", interface=MANAGER, more=["Type=0"], image=SVCHOST)}
        records = [make[step](0x21 + n) for n, step in enumerate(steps)]
        return [n.get("count") for n in report_of(tmp_path / name, *launched(*SERVICES, placed, OPENED, *records)).get("incomplete", []) if "BITS" in n["what"]]
    assert job("the second", "job", "file", "job") == [1]
    assert job("two of three", "job", "file", "file", "job", "job") == [2]
    # Two made, then both given a file; a file and a command; a job of Windows Update's
    assert job("both", "job", "job", "file", "file") == [] and job("more", "job", "file", "command", "job", "file") == []
    assert job("another's", "job", "file", "another's job") == []
