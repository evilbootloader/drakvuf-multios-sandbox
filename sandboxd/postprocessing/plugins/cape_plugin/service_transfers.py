"""What the guest's services sent and fetched while the sample ran, and which
of it the sample asked for.

A program can have a Windows service do its networking: a BITS job
(`bitsadmin`, `Start-BitsTransfer`, IBackgroundCopyManager) is transferred by
the BITS service, `\\\\host@80\\DavWWWRoot\\x` by WebClient, `\\\\host\\share` by
the SMB redirector in the kernel. The connection is then the service's, and
`Network` took it out of the report with the guest's own traffic, a count in
`network.background` (2026-12-24: a BITS and a WebDAV transfer of the sample's,
neither listed).

* **Asked for by the sample**: the service sent to the host a sample process
  named, in the UNC path it opened, on a command line for the service, or in
  its own call to BITS (bits_jobs.py). It is the sample's network, with the
  service named.
* **Everything else a service host sent** goes to `network.services`, apart
  from the sample's: with the process that gave BITS the job where a call of
  it was seen (`requested_by`), and where the sample used BITS and nothing
  says whose job it was, with a note that says so.

Whose a BITS request is, is decided request by request, since one connection
carries those of several jobs: the process that gave BITS this URL before,
else one that gave it a URL on this host. A connection whose requests are
encrypted goes by the name the service asked the resolver for just before.
"""
import ipaddress
import re
from pathlib import PureWindowsPath
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ...process_tree import Process
from . import bits_jobs
from .network_map import _bare_host, parse_http_request, remote_hosts
from .network_utils import _host_from_url

BITS, WEBCLIENT, SMB = "BITS", "WebClient", "SMB redirector"
# How a service names itself in the requests it makes, for the ones whose
# command line the trace does not have: they ran before it started
_AGENTS = {"Microsoft BITS/": BITS, "Microsoft-WebDAV-MiniRedir/": WEBCLIENT, "DavClnt": WEBCLIENT,
           "Microsoft NCSI": "NCSI"}
# The BITS control classes (bits.h to bits3_0.h), in the registry paths a
# process reads on its way to CoCreateInstance
_BITS_CLASSES = re.compile(
    r"\{(?:4991d34b-80a1-4291-83b6-3328366b9097|f087771f-d74f-4c1a-bb8a-e16aca9124ea|"
    r"6d18ad12-bde3-4393-b311-099c346e6df9|03ca98d6-ff5d-49b8-abc6-03dd84127020|"
    r"659cdea7-489e-11d9-a9cd-000d56965251)\}", re.IGNORECASE)
_BITS_COMMAND = re.compile(r"\bbitsadmin\b|bitstransfer", re.IGNORECASE)
_SERVICE = re.compile(r"\A-s\Z", re.IGNORECASE)
# How long after a lookup a connection is taken to be for that name: later, it
# may be for one the service still knew the address of
_LOOKUP_SECONDS = 10
_URL = re.compile(r"\bhttps?://[^\s\"'|<>]+", re.IGNORECASE)


def opened_bits(keys: Iterable[str]) -> bool:
    return any(_BITS_CLASSES.search(k) for k in keys)


def hosts_of(processes: Iterable[Process]) -> List[Tuple[int, float, float, str]]:
    """(PID, from, to, service) of the kernel and of every svchost.exe; the
    service is "" where the command line does not name one."""
    out = []
    for p in processes:
        name = PureWindowsPath(p.procname or "").name.lower()
        if p.pid == 4:
            service = SMB
        elif name == "svchost.exe":
            args = p.args or []
            service = next((b for a, b in zip(args, args[1:]) if _SERVICE.match(a)), "")
        else:
            continue
        out.append((p.pid, p.ts_from or 0.0, p.ts_to if p.ts_to is not None else float("inf"), service))
    return out


def _asked(behavior: dict) -> Dict[str, List[Tuple[str, int, str]]]:
    """host -> (service or "" for either redirector, PID, what named it)."""
    out: Dict[str, List[Tuple[str, int, str]]] = {}
    for item in (behavior.get("network_map") or {}).get("remote_files", []):
        out.setdefault(item["host"], []).append(("", item["process_id"], item["path"]))
    # A name the sample asked the resolver for and one of the two then used
    for item in (behavior.get("network_map") or {}).get("dns_intents", []):
        pid = ((item.get("intents") or [{}])[0].get("process") or {}).get("process_id")
        out.setdefault(item["domain"].lower(), []).extend(
            (service, pid, f"asked the resolver for {item['domain']}") for service in (BITS, WEBCLIENT))
    pid_of = {str(p.get("seqid", p.get("process_id"))): p.get("process_id") for p in behavior.get("processes", [])}
    for key, lists in ((behavior.get("summary") or {}).get("by_process") or {}).items():
        for command in lists.get("executed_commands", []):
            for host in remote_hosts(command):
                out.setdefault(host, []).append(("", pid_of.get(str(key)), command))
            if _BITS_COMMAND.search(command):
                for url in _URL.findall(command):
                    host = (_host_from_url(url) or "").lower()
                    if host:
                        out.setdefault(host, []).append((BITS, pid_of.get(str(key)), command))
    return out


def _worth_listing(ip: str, port, udp: bool) -> bool:
    """Not the guest's own names, discovery and clock: DNS, NetBIOS, DHCP,
    NTP, multicast, loopback. DNS over TCP is `_resolves`'s."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local:
        return False
    return not (udp and port in (53, 67, 68, 123, 137, 138, 546, 547, 1900, 3702, 5353, 5355))


def _resolves(entry: dict) -> bool:
    """A connection to port 53 that is the resolver's: the DNS client's, or an
    unnamed host's with no request seen on it. BITS can be told to fetch from
    port 53, and that was neither listed nor counted (2026-12-24)."""
    return entry["dport"] == 53 and entry["service"].lower() in ("", "dnscache") and not entry["requests"]


class _Jobs:
    """Who gave BITS a URL, a host and port, a host: the first to do so, of the
    sample and of the guest's others. A URL both gave it is the sample's."""

    def __init__(self, asked: Iterable[bits_jobs.Asked]):
        self.first: Dict[tuple, bits_jobs.Asked] = {}
        for a in sorted(asked, key=lambda a: a.time):
            for what in (("url", *bits_jobs.same_url(a.url)), ("port", a.host, a.port), ("host", a.host)):
                self.first.setdefault((a.of_sample, what), a)

    def __bool__(self):
        return bool(self.first)

    def by(self, host: str, port: int, ts: float, uri: str = "") -> Tuple[Optional[bits_jobs.Asked], bool]:
        """The call before `ts` that a request for `uri`, or a connection to
        `host`, is for, and whether it named that very URL."""
        host = bits_jobs.same_host(host)
        for what in (("url", *bits_jobs.same_url(uri)), ("port", host, port), ("host", host)):
            for of_sample in (True, False):
                a = self.first.get((of_sample, what))
                if a is not None and a.time <= ts:
                    return a, what[0] == "url"
        return None, False


def transfers(records: Iterable[dict], owner, hosts: List[Tuple[int, float, float, str]], behavior: dict,
              answers: Dict[str, List[str]], since: float, given: Sequence[bits_jobs.Asked] = ()) -> List[dict]:
    """One entry per service process, peer, host and requester of `records`
    (socketmon's), from `since` on. `answers` is what the names on the wire
    resolved to, `given` every process's calls to BITS; an entry the sample
    asked for has `asked_by` {process_id, what}, one another process gave BITS
    `requested_by` {process_id, process_name, url}."""
    asked = _asked(behavior)
    jobs = _Jobs(given)
    # In order: [PID, service, connection, host of its requests, requests, user
    # agent, name looked up for it]
    made: List[list] = []
    looked_up: Dict[int, Tuple[str, float]] = {}    # PID -> the name it asked the resolver for last, and when
    latest: Dict[tuple, list] = {}      # (PID,) and (PID, peer) -> its latest one

    def service_of(pid, ts) -> Optional[str]:
        return next((s for p, start, end, s in hosts if p == pid and start <= ts <= end), None)

    for rec in records:
        pid, ts = owner(rec), float(rec.get("TimeStamp") or 0)
        service = service_of(pid, ts)
        if service is None or ts < since:
            continue
        if rec.get("DnsName"):
            looked_up[pid] = (str(rec["DnsName"]).lower().rstrip("."), ts)
        # A send's record names no peer: it is the service's latest connection
        # to the host its request names, else its latest
        request = parse_http_request(rec.get("Value"))
        if request and (pid,) in latest:
            host = _bare_host(request["host"].lower())
            to = next((latest[pid, peer] for peer in (host, *answers.get(host, ())) if (pid, peer) in latest),
                      latest[(pid,)])
            if to[3] not in ("", host):     # one connection, another host: FakeNet, a proxy
                to = latest[(pid,)] = latest[pid, to[2]["dst"]] = [*to[:3], "", [], "", to[6]]
                made.append(to)
            uri = request["target"] if "://" in request["target"] else f"http://{request['host']}{request['target']}"
            to[3], to[5] = host, request["user_agent"]
            to[4].append((request["method"], uri, ts))
        ip, port = rec.get("RemoteIp"), rec.get("RemotePort") or 0
        udp = str(rec.get("Protocol") or "").upper().startswith("UDP")
        if ip and _worth_listing(ip, port, udp):
            name, asked_at = looked_up.get(pid, ("", 0.0))
            made.append([pid, service, {
                "protocol": "udp" if udp else "tcp", "src": rec.get("LocalIp") or "", "sport": rec.get("LocalPort") or 0,
                "dst": ip, "dport": port, "time": ts}, "", [], "",
                name if ts - asked_at <= _LOOKUP_SECONDS and ip in answers.get(name, ()) else ""])
            latest[(pid,)] = latest[pid, ip] = made[-1]

    # -> [entry, who gave BITS the job, whether that was by its very URL; without
    # a who, whether there were several]
    flows: Dict[tuple, list] = {}
    for pid, service, connection, host, requests, agent, name in made:
        service = service or next((s for a, s in _AGENTS.items() if agent.startswith(a)), "")
        port, shares = connection["dport"], [(None, False, host, requests)]
        if jobs and service == BITS and requests:
            shares = [(*jobs.by(host, port, ts, uri), host, [(method, uri, ts)]) for method, uri, ts in requests]
        elif jobs and not requests and (service == BITS or not service and name):
            # Encrypted, or nothing sent: the name just looked up, else every
            # name of the address -- under FakeNet that is all there are, and
            # then only one process may have given BITS any of them
            names = [name] if name else [connection["dst"], *(n for n, a in answers.items() if connection["dst"] in a)]
            found = {n: by for n, by in ((n, jobs.by(n, port, connection["time"])[0]) for n in names) if by}
            if len({(by.of_sample, by.of_sample or by.process_id) for by in found.values()}) == 1:
                host, by = next(iter(found.items()))
                service, shares = BITS, [(by, False, host, [])]
            elif service:
                shares = [(None, bool(found), name, [])]
        counted = set()
        for by, exact, host, requests in shares:
            key = (pid, connection["protocol"], connection["dst"], port, host, by and (by.of_sample, by.process_id))
            entry = flows.setdefault(
                key,
                [{"service": service, "process_id": pid, **connection, "host": host, "user_agent": agent,
                  "count": 0, "requests": {}}, by, False])
            entry[2] = entry[2] or exact
            entry[0]["service"] = entry[0]["service"] or service
            entry[0]["count"] += key not in counted     # connections, not requests
            counted.add(key)
            entry[0]["requests"].update(dict.fromkeys((method, uri) for method, uri, _ in requests))

    used_bits = any(a.of_sample for a in given) or opened_bits((behavior.get("summary") or {}).get("keys", []))
    for entry, by, exact in flows.values():
        entry["requests"] = [{"method": m, "uri": u} for m, u in entry["requests"]]
        if by is not None and by.of_sample:
            entry["asked_by"] = {"process_id": by.process_id, "what": by.url}
            continue
        names = [entry["host"]] if entry["host"] else sorted(n for n, a in answers.items() if entry["dst"] in a)
        unclear = by is None and exact
        for host in (*names, entry["dst"]) if by is None or not exact else ():
            named = next((a for a in asked.get(host, ())
                          if a[0] == entry["service"] or not a[0] and entry["service"] in (WEBCLIENT, SMB)), None)
            if named is not None:
                entry.update(host=host, asked_by={"process_id": named[1], "what": named[2]})
                break
        else:
            if by is not None:
                entry["requested_by"] = {"process_id": by.process_id, "process_name": by.process_name, "url": by.url}
            elif entry["service"] == BITS and used_bits:
                entry["note"] = (
                    "the sample used BITS; no record says whose job this was" if not jobs else
                    "the sample and another program gave BITS a URL at this address, and the connection is encrypted" if unclear
                    else "the sample used BITS, and no program was seen to give BITS this host: a redirect, or a job from "
                         "before the trace")
    return sorted((e for e, _, _ in flows.values() if not _resolves(e)), key=lambda e: e["time"])
