"""The indicators of one run, gathered for the IOCs tab: what an analyst copies
out of a report into a block list, a hunt or a ticket.

Everything here is already in the report, spread over Network, Dropped and
Summary. This module only collects it, so the tab cannot say something the
others do not.

**Observed and written are kept apart.** An address the sample connected to is
an observation; a URL among its strings may be a certificate's or a library's.
The second kind is its own group, and "copy all" leaves it out.

**The lab's own addresses are marked and never copied.** With a simulated
internet every name resolves to the responder on the clone's gateway, and a
block list with 10.x in it is worse than none.
"""

from __future__ import annotations

import html
import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .cape import Report

#: Entries of one group on the page, and what they may come to there as HTML:
#: each value is in its row four times, as text and for the buttons that copy.
#: The sample chooses how many there are and how long. Not a page at a time as
#: the other lists are, since "copy all" takes what is on the tab.
MAX_GROUP = 500
MAX_GROUP_CHARS = 200_000
MAX_NOTE = 300

_LAB = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10"))
_URL = re.compile(r"\A([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)\Z", re.I | re.S)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")       # `\x00` on the page
_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}


def _address(text: str):
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


def in_lab(text: str) -> bool:
    """An address of a private, loopback or link-local range."""
    ip = _address(text)
    return ip is not None and any(ip in net for net in _LAB if net.version == ip.version)


def defang(value: str) -> str:
    """The value so that nothing it is pasted into makes a link of it. Only
    the host part changes: a path with dots in it has to stay searchable."""
    m = _URL.match(value)
    if m:
        scheme, host, rest = m.groups()
        return f"{_SCHEMES.get(scheme.lower(), scheme)}://{host.replace('.', '[.]')}{rest}"
    ip = _address(value)
    return value.replace(":", "[:]") if ip is not None and ip.version == 6 else value.replace(".", "[.]")


@dataclass(frozen=True)
class Ioc:
    value: str
    note: str = ""
    pids: tuple[int, ...] = ()
    lab: bool = False
    #: Names, addresses and URLs only: a path or a key with `[.]` in it is wrong
    network: bool = False

    @property
    def defanged(self) -> str:
        return defang(self.value) if self.network else self.value


@dataclass(frozen=True)
class Group:
    slug: str
    title: str
    items: tuple[Ioc, ...]
    more: int = 0
    observed: bool = True


class _Found:
    """Values in the order they were first seen, each with every process and
    note it came with."""

    def __init__(self) -> None:
        self._by: dict[str, tuple[str, dict[str, None], dict[int, None]]] = {}

    def add(self, value: str | None, note: str = "", pids=()) -> None:
        value = (value or "").strip()
        if not value:
            return
        _, notes, who = self._by.setdefault(value.casefold(), (value, {}, {}))
        if note:
            notes[note] = None
        who.update(dict.fromkeys(p for p in pids if p is not None))

    def group(self, slug: str, title: str, *, network: bool = False, observed: bool = True) -> Group | None:
        found = list(self._by.values())
        if not found:
            return None
        items, room = [], MAX_GROUP_CHARS
        for value, notes, who in found[:MAX_GROUP]:
            room -= 4 * (len(html.escape(value)) + 3 * len(_CONTROL.findall(value)))
            if room < 0 and items:
                break
            note = " · ".join(list(notes)[:6])
            items.append(Ioc(value, note if len(note) <= MAX_NOTE else note[:MAX_NOTE - 1] + "…", tuple(who)[:6],
                             network and in_lab(value), network))
        return Group(slug, title, tuple(items), len(found) - len(items), observed)


def collect(report: Report) -> list[Group]:
    nm, summary = report.network_map, report.summary
    domains, addresses, urls, files, starts, mutexes, written = (_Found() for _ in range(7))

    answers = {a.domain: a.answers for a in nm.dns_answers}
    for d in nm.dns_intents:
        got = answers.get(d.domain) or []
        domains.add(d.domain, "→ " + ", ".join(got[:4]) if got else "", [i.process.process_id for i in d.intents])
    for h in nm.http_host_map:
        host = h.host.rsplit(":", 1)[0] if h.host.count(":") == 1 else h.host
        if _address(host) is None:
            domains.add(host, "HTTP host", [p.process_id for p in h.pinfo])
    for e in nm.endpoint_map:
        addresses.add(e.ip or e.ip_port, f"port {e.port}" if e.port is not None else "", [p.process_id for p in e.pinfo])
    for r in nm.http_requests:
        urls.add(r.url, r.method or "", [r.process_id])

    sample = report.target.file
    files.add(sample.sha256, "the sample")
    for f in report.dropped:
        files.add(f.sha256, f.guest_path or f.display_name, f.pids or [f.pid])

    for key in report.autostart_writes:
        starts.add(key, "autostart key")
    for name in summary.get("created_services", []):
        starts.add(name, "service created")
    for name in summary.get("mutexes", []):
        mutexes.add(name)
    for i in sample.static.iocs if sample.static else []:
        written.add(i.value, i.kind)

    groups = (
        domains.group("domains", "Domains", network=True),
        addresses.group("addresses", "IP addresses", network=True),
        urls.group("urls", "URLs", network=True),
        files.group("files", "File hashes (SHA-256)"),
        starts.group("persistence", "Persistence"),
        mutexes.group("mutexes", "Mutexes"),
        written.group("strings", "Written in the file", observed=False),
    )
    return [g for g in groups if g]
