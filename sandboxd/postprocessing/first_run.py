"""What the first of a job's two runs had and the second has not.

A job that asks for a second pass is reported by its second run (stages.Analysis.run), and the first one's files go with the
staging directory. A sample that left itself a mark in the first run -- a file on the simulated FTP server, a record at its
own server -- can do nothing in the second, and what was recorded of it was gone without a word. So the first run is analysed
too, in a child of its own before the second (`python -m sandboxd.postprocessing.first_run`), and what it leaves is the lists
this compares: `results["first_run"]` of the second run's report.

**It makes no score.** It is added after the signatures have run, and nothing that scores reads it. A run is never the same
twice, so a difference is said as one, and not what it means.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional

log = logging.getLogger("sandboxd.postprocessing")

#: What the child leaves among the job's work files
FIRST_RUN_SEEN = "first-run.json"

#: Entries of one kind kept of the first run, and listed in the report: the sample chooses how many there are. Those past
#: the first number are not compared, and the report says how many. The recorded programs had up to 100 of a kind.
MAX_KEPT = 5_000
MAX_LISTED = 200
#: Characters of one entry. A longer one keeps its start, its length and a digest of the whole, so two are still told apart
MAX_TEXT = 500

KINDS = ("signatures", "processes", "files", "hosts", "registry")

# A name a program makes anew at each run: `nsk3F2A.tmp`, a GUID, a process number
_MADE = re.compile(r"[0-9a-z]*\d[0-9a-z]*")
_LOOPBACK = re.compile(r"\A(?:127\.|\[?::1\]?(?::|\Z)|localhost(?::|\Z))", re.IGNORECASE)


def _texts(values: Iterable) -> List[str]:
    """Each text once, in the order they came."""
    out: Dict[str, None] = {}
    for text in values:
        if isinstance(text, str) and text:
            if len(text) > MAX_TEXT:
                digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
                text = f"{text[:MAX_TEXT - 60]}… ({len(text)} characters, sha256 {digest}…)"
            out[text] = None
    return list(out)


def seen(results: dict) -> Dict[str, list]:
    """What a run's `results` have of each kind: the sample's own, never the guest's."""
    behavior, network = results.get("behavior") or {}, results.get("network") or {}
    summary, reached = behavior.get("summary") or {}, behavior.get("network_map") or {}
    sample = set((results.get("trace_split") or {}).get("sample") or ())
    signatures = {s["name"]: {"name": s["name"], "description": str(s.get("description") or "")[:MAX_TEXT], "severity": s.get("severity")}
                  for s in results.get("signatures") or []}
    hosts = [*(e.get("ip_port") for e in reached.get("endpoint_map") or []), *(e.get("domain") for e in reached.get("dns_intents") or []),
             *(e.get("host") for e in reached.get("http_host_map") or []),
             *(d.get("domain") for d in network.get("domains") or [] if not d.get("unattributed"))]
    return {
        "signatures": sorted(signatures.values(), key=lambda s: (-(s["severity"] or 0), s["name"])),
        "processes": _texts((p.get("environ") or {}).get("CommandLine") or p.get("module_path") for p in behavior.get("processes") or []
                            if p.get("seqid") in sample and not p.get("launcher")),
        "files": _texts([*(summary.get("write_files") or ()), *(summary.get("delete_files") or ())]),
        "hosts": _texts(h for h in hosts if isinstance(h, str) and not _LOOPBACK.match(h)),
        "registry": _texts([*(summary.get("write_keys") or ()), *(summary.get("delete_keys") or ())])}


def _key(entry) -> str:
    return (entry["name"] if isinstance(entry, dict) else entry).lower()


def _shapes(text: str) -> tuple:
    """Two ways in which a name made anew resembles the last run's: all of it but its numbers, and its words with a digit
    but for how long they are; and its folder, its length and both its ends (`__PSScriptPolicyTest_errrp3pn.jby.ps1`)."""
    text = text.lower()
    folder, _, name = text.replace("\\", "/").rpartition("/")
    return _MADE.sub(lambda m: "#" if m[0].isdigit() else f"#{len(m[0])}", text), (folder, len(name), name[:4], name[-4:])


def _under_other_names(gone: List[str], new: List[str]) -> List[str]:
    """`gone` without those that have a like among `new`, one for one: a sample that wrote stage1.exe and stage2.exe and
    now writes the first alone has not written the second under another name."""
    for way in (0, 1):
        like: Counter = Counter(_shapes(text)[way] for text in new)
        left, taken = [], Counter()
        for text in gone:
            shape = _shapes(text)[way]
            if like[shape] > taken[shape]:
                taken[shape] += 1
            else:
                left.append(text)
        kept = []
        for text in new:                # each is the like of one only
            shape = _shapes(text)[way]
            if taken[shape]:
                taken[shape] -= 1
            else:
                kept.append(text)
        gone, new = left, kept
    return gone


def compare(first: dict, second: Dict[str, list]) -> dict:
    """`first` is what the child kept of the first run, `second` is `seen` of this one. For each kind: `missing`, what only
    the first had; how many of those are not listed (`more`), were taken for something of this run under another name
    (`renamed`), and were too many to be compared (`not_compared`); and how many each run `had`."""
    out: dict = {"missing": {}, "more": {}, "renamed": {}, "not_compared": {}, "had": {}}
    for kind in KINDS:
        before, now = first["seen"][kind], second[kind]
        was, has = {_key(e) for e in before}, {_key(e) for e in now}
        gone = [e for e in before if _key(e) not in has]
        if kind in ("processes", "files", "registry"):      # an address is another one if a number in it is
            left = _under_other_names(gone, [e for e in now if _key(e) not in was])
            if len(left) < len(gone):
                out["renamed"][kind] = len(gone) - len(left)
            gone = left
        past = first.get("past", {}).get(kind, 0)
        out["had"][kind] = [len(before) + past, len(now)]
        out["missing"][kind] = gone[:MAX_LISTED]
        if len(gone) > MAX_LISTED:
            out["more"][kind] = len(gone) - MAX_LISTED
        if past:
            out["not_compared"][kind] = past
    return out


def add_to(results: dict, work_dir: Optional[Path]) -> None:
    """`results["first_run"]`, for a report that is a second run's."""
    path = work_dir / FIRST_RUN_SEEN if work_dir is not None else None
    if path is not None and path.is_file():
        results["first_run"] = compare(json.loads(path.read_text()), seen(results))


def main(argv: Optional[List[str]] = None) -> int:
    """Analyse the first run and write what `compare` reads. Without capa: no list here is made from its answer, and it
    takes most of an analysis. A signature that needs it is then not among the first run's, and never `missing`."""
    p = argparse.ArgumentParser(prog="python -m sandboxd.postprocessing.first_run")
    p.add_argument("analysis_dir", type=Path)
    p.add_argument("--os", required=True, dest="os_name")
    p.add_argument("--vlan", type=int, default=None)
    p.add_argument("--sample", type=Path, default=None)
    p.add_argument("--max-mib", type=int, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args(argv)
    from .__main__ import apply_memory_limit
    if args.max_mib > 0:
        apply_memory_limit(args.max_mib)
    logging.basicConfig(level="WARNING", stream=sys.stderr)
    # Only now, as in __main__: under the limit
    from ..guests import TargetOs
    from .plugins.cape_analysis import run_cape
    from .plugins.plugin_base import PostprocessContext, load_postprocessing_config

    config = load_postprocessing_config()
    results = run_cape(PostprocessContext(args.analysis_dir, config, TargetOs(args.os_name), args.vlan),
                       config.cape.model_copy(update={"capa": False, "compress_trace": False}), args.sample)
    had = seen(results)
    args.out.write_text(json.dumps({
        "seen": {kind: entries[:MAX_KEPT] for kind, entries in had.items()},
        "past": {kind: len(entries) - MAX_KEPT for kind, entries in had.items() if len(entries) > MAX_KEPT}}))
    print("the first run had", {kind: len(entries) for kind, entries in had.items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
