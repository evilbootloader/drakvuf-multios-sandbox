"""recon_beacon: the computer's or the account's name in what the sample sends. The computer's is read from the answers Windows gave to any
process that asked for it (GetComputerName*, whose buffer the hook list prints: `olpwstr`), the account's is sandboxd's own setting."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import VOLUME, Trace, cape_analysis, fresh_loader, matched  # noqa: F401 - a fixture

HOST = "DESKTOP-WIN10"


def asks(trace, name=HOST, method="GetComputerNameW", ret="0x1", more=(), pid=None, image="\\Windows\\System32\\svchost.exe"):
    trace.api(method, [*more, f'lpBuffer=0x5ffd10:"{name}"' if name else "lpBuffer=0x0", "nSize=0xd"], ret=ret)
    if pid:
        trace.records[-1].update(PID=pid, ProcessName=VOLUME + image)


def sends(trace, path="/", body=None, headers=None, winhttp=False):
    if winhttp:
        trace.api("WinHttpOpenRequest", ["hConnect=0x1", 'pwszVerb=0x1:"POST"', f'pwszObjectName=0x1:"{path}"', "pwszVersion=0x0", "pwszReferrer=0x0",
                                         "ppwszAcceptTypes=0x0", "dwFlags=0x0"], ret="0x2", module="winhttp.dll")
        trace.api("WinHttpSendRequest", ["hRequest=0x2", f'lpszHeaders=0x1:"{headers or ""}"', "dwHeadersLength=0x0", f'lpOptional=0x1:"{body or ""}"',
                                         "dwOptionalLength=0x20", "dwTotalLength=0x20", "dwContext=0x0"], ret="0x1", module="winhttp.dll")
    else:
        trace.api("HttpOpenRequestW", ["hConnect=0x1", 'lpszVerb=0x1:"POST"', f'lpszObjectName=0x1:"{path}"', "lpszVersion=0x0", "lpszReferrer=0x0",
                                       "lplpszAcceptTypes=0x0", "dwFlags=0x0", "dwContext=0x0"], ret="0x2", module="wininet.dll")
        trace.api("HttpSendRequestA", ["hRequest=0x2", f'lpszHeaders=0x1:"{headers or ""}"', "dwHeadersLength=0x0", f'lpOptional=0x1:"{body or ""}"',
                                       "dwOptionalLength=0x20"], ret="0x1", module="wininet.dll")


def beacons(tmp_path, trace):
    results = trace.run(tmp_path)
    found = matched(results).get("recon_beacon")
    return results["behavior"]["processes"], [d["Beacon"] for d in (found["data"] + found["new_data"] if found else []) if "Beacon" in d]


@pytest.mark.parametrize("sent", [
    dict(path=f"/gate.php?h={HOST.lower()}&v=2"), dict(body=f"id={HOST}|user|10.0"), dict(headers=f"Cookie: {HOST}_x64"),
    dict(body="\\x00".join(HOST) + "\\x00"), dict(body=f"id={HOST}|user", winhttp=True), dict(path=f"/{HOST}/up", winhttp=True)])
@pytest.mark.parametrize("asked", [dict(), dict(pid=710), dict(method="GetComputerNameExA", more=("NameType=0x4",), pid=710)])
def test_the_computers_name_in_a_request(tmp_path, sent, asked):
    trace = Trace(direct=True)
    asks(trace, **asked)
    sends(trace, **sent)
    processes, found = beacons(tmp_path, trace)
    assert len(found) == 1 and processes[0]["environ"]["ComputerName"] == HOST


@pytest.mark.parametrize("sent", [dict(path="/user/login?user=1"), dict(body="user"), dict(path=f"/{HOST}0"), dict(path=f"/MY{HOST}")])
def test_control_a_word_and_another_name(tmp_path, sent):
    """The guests' account is called `user`, which is in any program's requests."""
    trace = Trace(direct=True)
    asks(trace)
    sends(trace, **sent)
    assert beacons(tmp_path, trace)[1] == []


@pytest.mark.parametrize("path, found", [("/gate.php?h=DESKTOP&v=1", 1), ("/DESKTOP/up", 1), ("/win32/m365-device-desktop-light-100.png", 0),
                                         ("/api?form=desktop", 0), ("/DESKTOP2", 0)])
def test_a_computer_named_by_a_word(tmp_path, path, found):
    """The Windows guest is called DESKTOP; Word fetched the picture (Dom0, 2026-12-30)."""
    trace = Trace(direct=True)
    asks(trace, name="DESKTOP")
    sends(trace, path=path)
    assert len(beacons(tmp_path, trace)[1]) == found


def test_an_account_with_a_name_of_its_own(tmp_path, monkeypatch):
    monkeypatch.setattr(cape_analysis, "ANALYSIS_USERNAME", "m.huber")
    for n, (path, found) in enumerate((("/g?u=M.Huber", 1), ("/g?u=mxhuber", 0))):
        trace = Trace(direct=True)
        sends(trace, path=path)
        (tmp_path / str(n)).mkdir()
        processes, said = beacons(tmp_path / str(n), trace)
        assert len(said) == found and processes[0]["environ"]["UserName"] == "m.huber" and "ComputerName" not in processes[0]["environ"]


def test_a_name_that_is_not_known_is_said_where_something_was_sent(tmp_path):
    for n, (known, sent, said) in enumerate(((False, True, 1), (True, True, 0), (False, False, 0))):
        trace = Trace(direct=True)
        asks(trace)
        if not known:       # an engine that does not know `olpwstr`
            trace.records[-1]["Arguments"] = ["lpBuffer=0x5ffd10", "nSize=0xd"]
        if sent:
            trace.api("InternetConnectW", ["hInternet=0x1", 'lpszServerName=0x1:"c2.example"', "nServerPort=0x50"], ret="0x1", module="wininet.dll")
            sends(trace)
        (tmp_path / str(n)).mkdir()
        assert len([i for i in trace.run(tmp_path / str(n)).get("incomplete", []) if "name of the guest's computer" in i["what"]]) == said


def test_what_counts_as_the_computers_name(tmp_path):
    """Windows' own processes are asked before the sample; a call that failed and a DNS name are no answer."""
    trace = Trace(direct=True)
    for _ in range(5):
        asks(trace, name="FORGED")
    asks(trace, name="garbage", ret="0x0", pid=710)
    asks(trace, name="desktop.example.org", method="GetComputerNameExW", more=("NameType=0x3",), pid=710)
    asks(trace, name="", pid=710)
    asks(trace, pid=710)
    sends(trace, path=f"/{HOST}")
    processes, found = beacons(tmp_path, trace)
    assert found and processes[0]["environ"]["ComputerName"] == HOST
