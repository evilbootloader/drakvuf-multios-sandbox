"""A section of the report that could not be made says so, and a URL no parser takes does not cost one.

2026-12-24: `InternetCrackUrlA("http://a:b/")`, one harmless call, raised in the
Network module: no hosts, DNS or HTTP of the capture in the report, no network
signature, and no word of it but in sandboxd's log on Dom0.
"""
from __future__ import annotations

import socket
import struct
from pathlib import Path

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin import behaviour, modules
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.test_cape_noise import created, launched
from sandboxd.tests.test_cape_signatures_linux import Trace
from sandboxd.tests.test_cape_split import cape_analysis, rec, write_trace
from sandboxd.tests.test_pcap_limits import query, write
from sandboxd.tests.test_report_attribution import SERVICES, sends, service_started

NAME = "wire.example"


def run(job: Path, os_: TargetOs, *records) -> dict:
    write_trace(job, *records)
    write(job / "capture.pcap", query(NAME))
    return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), os_),
                                  CapeConfigSection(capa=False, signatures=False, compress_trace=False))


def windows(job: Path, *records) -> dict:
    return run(job, TargetOs.WINDOWS, *launched(*records))


def api(name: str, *arguments: str) -> dict:
    return rec("apimon", 0x20, 130, Event="api_called", Method=name, ReturnValue="0x1", Arguments=list(arguments))


def crack(url: str) -> dict:
    return api("InternetCrackUrlA", f'lpszUrl=0x7ffe0010:"{url}"', "dwUrlLength=0x0", "dwFlags=0x0", "lpUrlComponents=0x7ffe0100")


def download(url: str) -> dict:
    return api("URLDownloadToFileW", "pCaller=0x0", f'szURL=0x7ffe0010:"{url}"', 'szFileName=0x7ffe0200:"C:\\\\x"')


def sent(host: str) -> dict:
    # ws2_32!send, buf:buffer[len]: printers.cpp escape_bytes
    text = f"GET /gate HTTP/1.1\\x0d\\x0aHost: {host}\\x0d\\x0a\\x0d\\x0a"
    return api("send", "s=0x100", f'buf=0x7ffe0010:"{text}"', "len=0x30", "flags=0x0")


def check(results: dict, url: str | None = None, port: int | None = None, path: str | None = None) -> None:
    assert [d["request"] for d in results["network"]["dns"]] == [NAME]
    if url is not None:
        [entry] = [r for r in results["network"]["http"] if r["uri"] == url]
        assert (entry["port"], entry["path"]) == (port, path)
    assert not results["statistics"].get("processing_failures") and not results.get("incomplete")


@pytest.mark.parametrize("record,url,port,path", [
    (crack("http://c2.example:8443/x"), "http://c2.example:8443/x", 8443, "/x"),
    (crack("http://[2001:db8::1]:81/"), "http://[2001:db8::1]:81/", 81, "/"),
    (download("HTTPS://c2.example/x"), "HTTPS://c2.example/x", 443, "/x"),
    (crack("http://a:b/"), "http://a:b/", 80, "/"),
    (download("http://c2.example:99999/x"), "http://c2.example:99999/x", 80, "/x"),
    (download("https://c2.example:-1/x"), "https://c2.example:-1/x", 443, "/x"),
    (sent("c2.example:x"), "http://c2.example:x/gate", 80, "/gate"),
    (crack("http://[a/"), "http://[a/", 80, "/"),
    (sent("[a"), "http://[a/gate", 80, "/")])
def test_a_url_is_data_whatever_is_in_it(tmp_path, record, url, port, path):
    check(windows(tmp_path, record), url, port, path)


@pytest.mark.parametrize("url", ["http://a:b/", "http://[a/"])
def test_a_url_given_to_libcurl(tmp_path, url):
    t = Trace()
    t.clone(t.pid, 102)
    for method, arguments in (("curl_easy_setopt", ["Option=0x2712", f'Value=0x7ffe0010:"{url}"']), ("curl_easy_perform", [])):
        t._record("libmon", 100, method, Event="api_called", Library="/usr/lib/x86_64-linux-gnu/libcurl.so.4", ReturnValue="0x0",
                  Arguments=["Handle=0x5555", *arguments])
    check(run(tmp_path, TargetOs.UBUNTU, *t.records), url, 80, "/")


def test_a_url_on_the_command_line_of_a_transfer(tmp_path):
    """service_transfers._asked wants the host of every URL on it"""
    records = [*SERVICES, created(0x20, 130, 140, "C:\\Windows\\System32\\bitsadmin.exe",
                                  "bitsadmin /transfer j http://[a/p http://dl.example/p C:\\Users\\u\\p.exe"),
               service_started(0x31, 730, "BITS"), *sends(0x32, 730, "192.0.2.46", 80, "dl.example", "Microsoft BITS/7.8", "/p")]
    results = windows(tmp_path, *records)
    check(results)
    assert [r["service"] for r in results["network"]["http"]] == ["BITS (PID 730)"]


# --- what fails all the same -----------------------------------------------------

def test_the_list_of_failures_is_always_there(tmp_path):
    assert windows(tmp_path)["statistics"]["processing_failures"] == []


def broken(*_):
    raise RuntimeError("no such thing")


def said(results: dict, key: str, calls: int | None = None) -> None:
    [failure] = results["statistics"]["processing_failures"]
    assert failure["key"] == key and failure["error"] == "RuntimeError" and failure["message"] == "no such thing"
    assert failure["where"].startswith("test_failed_sections.py:") and failure.get("calls") == calls
    [entry] = results["incomplete"]
    assert f"`{key}`" in entry["what"] and "no such thing" in entry["why"] and entry["count"] == calls


def test_a_module_that_fails_is_in_the_report(tmp_path, monkeypatch):
    monkeypatch.setattr(modules.Network, "run", broken)
    results = windows(tmp_path)
    assert "behavior" in results and "network" not in results
    said(results, "network")


def test_a_module_that_cannot_be_made_is_in_the_report(tmp_path, monkeypatch):
    monkeypatch.setattr(modules.Network, "__init__", broken)
    said(windows(tmp_path), "network")


def test_a_part_of_the_behaviour_that_fails_is_in_the_report(tmp_path, monkeypatch):
    monkeypatch.setattr(behaviour.NetworkMap, "run", broken)
    results = windows(tmp_path)
    assert "network_map" not in results["behavior"] and "summary" in results["behavior"]
    said(results, "behavior.network_map")


def test_calls_a_part_of_the_behaviour_could_not_read_are_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(behaviour.NetworkMap, "event_apicall", broken)
    results = windows(tmp_path, crack("http://c2.example/"))
    said(results, "behavior.network_map", calls=results["statistics"]["processing_failures"][0]["calls"])
    assert results["statistics"]["processing_failures"][0]["calls"] >= 1
