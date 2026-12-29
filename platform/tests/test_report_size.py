"""However large a report is, a page of it is not.

The sample chooses how many symbols its file has, how long their names are and how many buffers it enciphers. Static drew
every symbol of an ELF, 5,000 names of 4,096 characters, and Summary a hex dump of every buffer of every process, so one
published run made each visitor's click tens of megabytes of HTML, built in the process that takes the heartbeats (audit
of 2026-12, X-16271b9ca3 and F-7d0636b8c3).

`cape_results.json` may be 64 MiB. Three documents within that have every field `cape.py` reads filled from its models, so
a field added there is in here too: lists far longer than a page, lists within lists, and long texts. Every tab is drawn
from each of them, and every fragment a tab links to.
"""

from __future__ import annotations

import html
import json
import re
import types
import typing

import pytest
from pydantic import BaseModel
from test_ui_report import TABS, _job, _objects

from sandbox_platform import cape

#: What one answer may be. Only IOCs comes near it, with 500 of each kind for its button to copy; the rest is under 1 MiB.
MOST = 3 * 1024 * 1024
MOST_BUT_IOCS = 1024 * 1024
#: A character that is five in HTML and two in JSON
CHEAP = '"'

T0 = 1_789_639_200.0


class Filler:
    """Every field of a model filled: `top` entries in a section's lists, `nested` in the lists within those, texts of
    `chars` characters. No two texts are the same, since some lists have each once."""

    def __init__(self, top: int, nested: int, chars: int):
        self.top, self.nested, self.chars, self.n, self.symbols = top, nested, chars, 0, 0

    def text(self) -> str:
        self.n += 1
        return f"{self.n}{CHEAP * self.chars}"

    def of(self, kind, depth: int = 0):
        origin, args = typing.get_origin(kind), typing.get_args(kind)
        if origin is typing.Annotated:
            return self.of(args[0], depth)
        if origin in (typing.Union, types.UnionType):
            kinds = [a for a in args if a is not type(None)]
            return self.of(next((a for a in kinds if typing.get_origin(a) is list), kinds[0]), depth)
        many = self.top if depth == 0 else self.nested if depth == 1 else 3
        if origin is list:
            return [self.of(args[0], depth + 1) for _ in range(many)]
        if origin is dict:
            return {self.text()[:200]: self.of(args[1], depth + 1) for _ in range(many)}
        if isinstance(kind, type) and issubclass(kind, BaseModel):
            return self.model(kind, depth)
        return {str: self.text, typing.Any: self.text, bool: lambda: True}.get(kind, lambda: 1)()

    def model(self, kind, depth: int = 0) -> dict:
        out = {f.alias or name: self.of(f.annotation, depth) for name, f in kind.model_fields.items()}
        for name in ("pid", "process_id", "target_pid"):
            if name in out:
                out[name] = 4100
        if "pids" in out:
            out["pids"] = [4100] * len(out["pids"])
        if kind is cape.ElfSymbol:
            # Half of them imports, half of them defined: a table each
            self.symbols += 1
            out |= {"section": "UND" if self.symbols % 2 else "7", "bind": "GLOBAL", "type": "FUNC"}
        return out


def document(top: int, nested: int, chars: int) -> dict:
    fill = Filler(top, nested, chars)

    def many(model) -> list:
        return [fill.model(model, 1) for _ in range(top)]
    count = min(top, 200)
    processes = [{**fill.model(cape.Process, 1), "process_id": 4100 + 4 * i, "seqid": 10 + i, "started_ts": T0,
                  "parent_seqid": 10 if i else None, "claimed_path": None} for i in range(count)]
    for p in processes:
        p["environ"]["CommandLine"] = fill.text()
    lists = {k: [fill.text() for _ in range(top)] for k in cape.SUMMARY_KEYS}
    events = [{**e, "event": "write", "object": "file", "seqid": 10, "timestamp": T0 + i, "data": {"file": fill.text()}}
              for i, e in enumerate(many(cape.Event))]
    signatures = many(cape.Signature)
    # What one of them matched: calls, processes with what they did, and plain values
    signatures[0]["data"] = [{"type": "call", "pid": 4100, "cid": i} for i in range(top)] + [
        {"process": {"process_id": 4100, "process_name": fill.text()}, "signs": [{"type": "file", "value": fill.text()}]}
        for _ in range(top)] + [{"regkey": fill.text()} for _ in range(top)]
    target = fill.model(cape.TargetFile)
    return {
        "info": {**fill.model(cape.Info), "started_ts": T0}, "malscore": 10.0, "malstatus": "Malicious",
        "target": {"category": "file", "file": target},
        "trace_split": {**fill.model(cape.TraceSplit), "processes": count, "sample_processes": count,
                        "roots": [10], "sample": [p["seqid"] for p in processes]},
        "behavior": {"processes": processes, "enhanced": events, "anomaly": many(cape.Anomaly),
                     "encryptedbuffers": many(cape.EncryptedBuffer), "network_map": fill.model(cape.NetworkMap),
                     "summary": {**lists, "by_process": {"10": lists, "11": {"mutexes": [fill.text()]}}}},
        "network": {**fill.model(cape.Network), "services": many(cape.ServiceTransfer)},
        "dropped": many(cape.Dropped), "procdump": many(cape.ProcDump), "procmemory": many(cape.ProcMemory),
        "signatures": signatures, "ttps": many(cape.TtpGroup), "falco": fill.model(cape.Falco),
        "capa_summary": {"ATTCK": {fill.text()[:200]: [f"{fill.text()}:: T{1000 + i}" for i in range(top)]},
                         "MBC": {fill.text()[:200]: [f"{fill.text()}:: [C{1000 + i}]" for i in range(top)]},
                         "CAPABILITY": {fill.text()[:200]: [fill.text() for _ in range(top)] for _ in range(3)}},
        "incomplete": [{"what": fill.text(), "why": fill.text()} for _ in range(top)],
    }


_LINK = re.compile(r'(?:hx-get|data-x-src|href)="(/ui/jobs/[^"#]+)"')


def pages(client, job) -> dict[str, int]:
    """The size of every tab and of one of each kind of fragment they link to."""
    size, seen = {}, set()
    todo = [f"/ui/jobs/{job}?tab=overview", *(f"/ui/jobs/{job}/tabs?tab={tab}" for tab in (*TABS, "artifacts", "screenshots"))]
    while todo:
        path = todo.pop(0)
        answer = client.get(path)
        name = path.replace(str(job), "J")
        assert answer.status_code == 200 or "/call?" in path, (name, answer.text[:300])
        size[name[:120]] = len(answer.content)
        for link in _LINK.findall(answer.text):
            link = html.unescape(link)
            # One of a kind: the first row's panel, the second page of a list. The searches are the timeline's.
            kind = re.sub(r"\d+", "#", re.sub(r"([?&]q=)[^&]*", r"\1", link))
            if str(job) in link and kind not in seen and "?tab=" not in link and not link.endswith("/find"):
                seen.add(kind)
                todo.append(link)
    return size


SHAPES = {"many": (1200, 3, 6), "nested": (60, 60, 6), "long": (30, 3, 1800)}


@pytest.mark.parametrize("shape", SHAPES)
def test_no_page_of_the_largest_report_is_large(client, conn, put_object, shape):
    raw = json.dumps(document(*SHAPES[shape])).encode()
    assert 4 << 20 < len(raw) < cape.MAX_RESULTS_BYTES
    report = cape.parse(raw).report
    assert not report.section_errors, report.section_errors
    job = _job(conn, put_object, objects=_objects(**{"cape_results.json": raw}))
    sizes = pages(client, job)
    large = {name: n for name, n in sizes.items() if n > (MOST if "tab=iocs" in name else MOST_BUT_IOCS)}
    assert not large, "\n".join(f"{n:>12,} {name}" for name, n in sorted(large.items(), key=lambda kv: -kv[1]))
    assert len(sizes) > 60, "the fragments were not found"

def test_an_elf_of_5000_long_names_is_a_page_of_each_table(client, conn, put_object):
    """What sandboxd keeps of a file at most, and what one click on Static then was: 21 MB."""
    doc = _objects_document()
    names = [f"{i:04}" + "A" * 4092 for i in range(5000)]
    doc["target"]["file"]["elf"] |= {"symbols_total": 5000, "symbol_tables": [
        {"value": "0x0", "type": "FUNC", "bind": "GLOBAL", "ndx_name": name, "table": ".dynsym", "section": "UND" if i % 2 else "7"}
        for i, name in enumerate(names)]}
    job = _job(conn, put_object, objects=_objects(doc))
    page = client.get(f"/ui/jobs/{job}/tabs?tab=static").text
    assert len(page) < 200_000
    assert page.count('symbols <span class="count">2,500</span>') == 2      # how many there are is said, and where the rest is
    link = re.search(r'hx-get="([^"]+/list/elf_imports[^"]+)"', page)
    shown = re.findall(r"\d{4}A{4092}(?=</td>)", page)
    while link:
        page = client.get(html.unescape(link.group(1))).text
        assert len(page) < 100_000
        shown += re.findall(r"\d{4}A{4092}(?=</td>)", page)
        link = re.search(r'hx-get="([^"]+/list/elf_imports[^"]+)"', page) if len(shown) < 200 else None
    assert [n[:4] for n in shown if int(n[:4]) % 2][:90] == [n[:4] for n in names[1::2]][:90]


def _objects_document() -> dict:
    import cape_fixture
    return cape_fixture.document()


def test_the_pages_of_a_list_are_the_list():
    """For each of them, by its own pages: nothing twice, nothing left out, and an entry too long for a page is one."""
    from sandbox_platform import ui
    report = cape.parse(json.dumps(document(70, 3, 900)).encode()).report
    longest = 0
    for name, table in ui._TABLES.items():
        of = {"seqid": 10, "of": 0}.get(table.key)
        want, got, offset = table.entries(report, of), [], 0
        assert want, name
        while offset is not None:
            page = ui._page_of(report, name, of, offset)
            assert 1 <= len(page.rows) <= table.size and page.total == len(want), name
            longest = max(longest, len(page.rows))
            got += page.rows
            offset = page.next
        assert got == want, name
    assert longest == ui.LIST_PAGE


@pytest.mark.parametrize("path, code", [
    ("list/elf_imports", 200), ("list/dll?of=0", 200), ("list/marks?of=0", 200), ("list/strings", 200), ("list/yara", 200),
    ("list/dll", 404), ("list/dll?of=99", 404), ("list/marks?of=99", 404), ("list/marks", 404), ("list/not_a_list", 404)])
def test_a_list_is_for_who_may_read_the_job_and_only_one_there_is(client, conn, put_object, path, code):
    from conftest import owner_id
    from fastapi import Header
    from test_tenancy import A, B

    from sandbox_platform import auth
    from sandbox_platform.app import app

    def named(x_test_as: str | None = Header(None)) -> str | None:
        return x_test_as
    job = _job(conn, put_object, objects=_objects())
    conn.execute("UPDATE jobs SET owner = %s WHERE id = %s", (owner_id(conn, B), job))
    app.dependency_overrides[auth.access_identity] = named
    assert client.get(f"/ui/jobs/{job}/{path}", headers={"X-Test-As": B}).status_code == code
    other = client.get(f"/ui/jobs/{job}/{path}", headers={"X-Test-As": A})
    assert other.status_code == 404 and other.json()["detail"] == "no such job"


def test_a_long_chain_of_processes_is_drawn_as_far_as_it_says(client, conn, put_object):
    doc = _objects_document()
    first = doc["behavior"]["processes"][0]
    doc["trace_split"]["sample"] = [10, *range(1000, 4000)]
    doc["behavior"]["processes"] = [first] + [
        {**first, "process_id": 9000 + i, "seqid": 1000 + i, "parent_seqid": 999 + i if i else 10} for i in range(3000)]
    job = _job(conn, put_object, objects=_objects(doc))
    page = client.get(f"/ui/jobs/{job}/tabs?tab=behaviour")
    assert page.status_code == 200 and len(page.text) < 200_000
    assert page.text.count('<li id="proc-') == cape.MAX_DRAWN_DEPTH and "2,951 more processes are not drawn" in page.text
    # One that is not is still there to be opened
    assert client.get(f"/ui/jobs/{job}/process/3999").status_code == 200
