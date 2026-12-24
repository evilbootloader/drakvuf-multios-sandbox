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
  named, in the UNC path it opened or on a command line for the service. It is
  the sample's network, with the service named.
* **Everything else a service host sent** goes to `network.services`, apart
  from the sample's: a BITS job made through COM names its URL in a message
  between the two processes, which no record has. Where the sample used BITS
  that is said with the entry.
"""
import ipaddress
import re
from pathlib import PureWindowsPath
from typing import Dict, Iterable, List, Optional, Tuple

from ...process_tree import Process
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
_URL = re.compile(r"\bhttps?://[^\s\"'|<>]+", re.IGNORECASE)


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


def transfers(records: Iterable[dict], owner, hosts: List[Tuple[int, float, float, str]], behavior: dict,
              answers: Dict[str, List[str]], since: float) -> List[dict]:
    """One entry per service process, peer and URL of `records` (socketmon's),
    from `since` on. `answers` is what the names on the wire resolved to; an
    entry the sample asked for has `asked_by` {process_id, what}."""
    asked = _asked(behavior)
    # In order: [PID, service, connection, host of its requests, requests, user agent]
    made: List[list] = []
    latest: Dict[tuple, list] = {}      # (PID,) and (PID, peer) -> its latest one

    def service_of(pid, ts) -> Optional[str]:
        return next((s for p, start, end, s in hosts if p == pid and start <= ts <= end), None)

    for rec in records:
        pid, ts = owner(rec), float(rec.get("TimeStamp") or 0)
        service = service_of(pid, ts)
        if service is None or ts < since:
            continue
        # A send's record names no peer: it is the service's latest connection
        # to the host its request names, else its latest
        request = parse_http_request(rec.get("Value"))
        if request and (pid,) in latest:
            host = _bare_host(request["host"].lower())
            to = next((latest[pid, peer] for peer in (host, *answers.get(host, ())) if (pid, peer) in latest),
                      latest[(pid,)])
            if to[3] not in ("", host):     # one connection, another host: FakeNet, a proxy
                to = latest[(pid,)] = latest[pid, to[2]["dst"]] = [*to[:3], "", [], ""]
                made.append(to)
            uri = request["target"] if "://" in request["target"] else f"http://{request['host']}{request['target']}"
            to[3], to[5] = host, request["user_agent"]
            to[4].append((request["method"], uri))
        ip, port = rec.get("RemoteIp"), rec.get("RemotePort") or 0
        udp = str(rec.get("Protocol") or "").upper().startswith("UDP")
        if ip and _worth_listing(ip, port, udp):
            made.append([pid, service, {
                "protocol": "udp" if udp else "tcp", "src": rec.get("LocalIp") or "", "sport": rec.get("LocalPort") or 0,
                "dst": ip, "dport": port, "time": ts}, "", [], ""])
            latest[(pid,)] = latest[pid, ip] = made[-1]

    flows: Dict[tuple, dict] = {}
    for pid, service, connection, host, requests, agent in made:
        service = service or next((s for a, s in _AGENTS.items() if agent.startswith(a)), "")
        entry = flows.setdefault(
            (pid, connection["protocol"], connection["dst"], connection["dport"], host),
            {"service": service, "process_id": pid, **connection, "host": host, "user_agent": agent,
             "count": 0, "requests": {}})
        entry["service"] = entry["service"] or service
        entry["count"] += 1
        entry["requests"].update(dict.fromkeys(requests))

    used_bits = any(_BITS_CLASSES.search(k) for k in (behavior.get("summary") or {}).get("keys", []))
    for entry in flows.values():
        entry["requests"] = [{"method": m, "uri": u} for m, u in entry["requests"]]
        names = [entry["host"]] if entry["host"] else sorted(n for n, a in answers.items() if entry["dst"] in a)
        for host in (*names, entry["dst"]):
            by = next((a for a in asked.get(host, ())
                       if a[0] == entry["service"] or not a[0] and entry["service"] in (WEBCLIENT, SMB)), None)
            if by is not None:
                entry.update(host=host, asked_by={"process_id": by[1], "what": by[2]})
                break
        else:
            if entry["service"] == BITS and used_bits:
                entry["note"] = "the sample used BITS; no record says whose job this was"
    return sorted((e for e in flows.values() if not _resolves(e)), key=lambda e: e["time"])
