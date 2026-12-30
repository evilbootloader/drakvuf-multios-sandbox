# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
"""capa over the CAPE behaviour, as CAPE runs it at the end of BehaviorAnalysis.

Ported from CAPEv2 lib/cuckoo/common/integrations/capa.py at c7f57d04
(2026-11-09). The render helpers are upstream's, unchanged. What differs:

* no CAPE `Config`: the rules directory is an argument, and there is no
  malcat or vivisect backend -- there is no sample file here, only the trace;
* `capa_report` builds the report capa's CAPE extractor validates
  (capa/features/extractors/cape/models.py, flare-capa 9.4.0) from
  `results["behavior"]`, which on this side carries DRAKVUF's syscalls next
  to apimon/libmon's calls -- capa matches `api: NtCreateFile` against them.

What capa's model insists on, and `capa_report` therefore guarantees: a
numeric `return` (an unpaired syscall has none -- 0 stands in; capa makes no
feature of it), every call's thread listed in `threads` (capa never visits a
call on a thread it was not told about), `process_id > 0` and
`parent_id >= 0` (address assertions), and a `static.pe` stub (without one
the extractor refuses the report as an unsupported format).
"""
import collections
import logging
import re
import time
from contextlib import suppress
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .deadline import TimeUp, Watch

log = logging.getLogger(__name__)

# sandboxd/data/capa-rules, the tree the old capa plugin reads too
# (PostprocessingConfig.capa.rules_directory).
DEFAULT_RULES = Path(__file__).resolve().parents[3] / "data" / "capa-rules"
# This project's own, loaded with them. One with the name of a rule there is
# loaded instead of it: capa refuses two rules of one name (README.md there).
LOCAL_RULES = DEFAULT_RULES.with_name("capa-rules-local")
_RULE_NAME = re.compile(r"^ +name: *(.+?) *$", re.M)

# The CAPE versions capa 9.4.0 says it was tested against
# (capa/features/extractors/cape/extractor.py, TESTED_VERSIONS).
CAPE_REPORT_VERSION = "2.5-CAPE"

# How many calls of one thread with the same API and the same argument
# values capa is fed; the rest are counted and skipped. A bot's scan loop is
# the same few calls a million times -- the ELF job of 2026-11-12 had 1.43 M
# calls in the sample's processes, 300 189 of them `stat` and 150 792
# `getpgid`, and capa reached 3.66 GiB after nine CPU-minutes over them
# without finishing. capa matches a rule on what is present in a call or a
# span of calls, and on `count(...)` of a feature there: the largest count
# any rule of sandboxd/data/capa-rules asks for is 48, so 64 identical calls
# say everything 300 000 do (89 786 of the 1.43 M are fed).
# Consecutive repeats are NOT folded into one: `count(api(GetTickCount)): 2
# or more` is two identical calls side by side.
REPEAT_CAP = 64

# Seconds by the clock. The calls of the sample are read for CAPA_SECONDS, at
# 1,500 a second (2026-12-29): the bot above takes one minute of them, the
# whole of a 20-minute Windows trace's postprocessing took four. What was
# found by then is the result, and the pass has ENDS_IN to put it together.
# Less where the analysis was late before it (CAPA_BY, counted from its start):
# the child has 1800 (timing.POSTPROCESS_BUDGET), and the scans, the
# signatures and the report come after this.
CAPA_SECONDS = 400
ENDS_IN = 60
CAPA_BY = 900
AT_LEAST = 60
# And of processor time for one text pattern, counted where it takes longer
# than a tick of the timer over the texts of 20 calls: 20 us, ordinarily. The
# rules are not ours, and many have a `.*` that a text of 128 KiB (what DRAKVUF
# prints of one) keeps busy for seconds, or past the end of the job. It goes over the
# texts up to SHORT_TEXT characters from then on, and the others over all.
PATTERN_SECONDS = 5
SHORT_TEXT = 512

HAVE_FLARE_CAPA = False
try:
    import capa.capabilities.common
    import capa.features.common
    import capa.features.extractors.cape.extractor
    import capa.features.freeze.features as frzf
    import capa.loader
    import capa.render.result_document as rd
    import capa.render.utils as rutils
    import capa.rules
    import capa.rules.cache
    from capa.exceptions import EmptyReportError, UnsupportedFormatError
    from capa.features.address import DynamicCallAddress
    from capa.features.extractors.base_extractor import CallHandle
    from capa.features.extractors.cape.models import Call as CapeCall
    from capa.features.extractors.cape.models import CapeReport
    from capa.features.extractors.helpers import generate_symbols
    from pydantic import ValidationError

    HAVE_FLARE_CAPA = True
except ImportError as e:  # pragma: no cover - flare-capa is pinned in requirements.txt
    log.warning("FLARE-CAPA unavailable: %s", e)


def rule_files(rules_path) -> List[Path]:
    """The files of the rules at `rules_path`, less those LOCAL_RULES has a rule of the same name for, and LOCAL_RULES'."""
    def name(path: Path) -> str:
        found = _RULE_NAME.search(path.read_text(encoding="utf-8", errors="replace"))
        return found.group(1) if found else ""
    own = {name(path): path for path in sorted(LOCAL_RULES.rglob("*.yml"))}
    pinned = capa.rules.collect_rule_file_paths([Path(rules_path)])
    return [path for path in pinned if name(path) not in own] + list(own.values())


@lru_cache(maxsize=2)
def _rules(rules_path: str):
    return capa.rules.get_rules(rule_files(rules_path))


# == Render ddictionary helpers
def render_meta(doc, result):
    result["md5"] = doc.meta.sample.md5
    result["sha1"] = doc.meta.sample.sha1
    result["sha256"] = doc.meta.sample.sha256
    result["path"] = doc.meta.sample.path


def find_subrule_matches(doc) -> Set[str]:
    """
    collect the rule names that have been matched as a subrule match.
    this way we can avoid displaying entries for things that are too specific.
    """
    matches = set([])

    def rec(node):
        if not node.success:
            # there's probably a bug here for rules that do `not: match: ...`
            # but we don't have any examples of this yet
            return

        # capa's own Result tree (_SummaryDoc): a statement has children, a
        # `match:` feature names the rule it matched.
        if isinstance(node, capa.features.common.Result):
            if isinstance(node.statement, capa.features.common.MatchedRule):
                matches.add(node.statement.value)
            for child in node.children:
                rec(child)

        elif isinstance(node.node, rd.StatementNode):
            for child in node.children:
                rec(child)

        elif isinstance(node.node, rd.FeatureNode):
            if isinstance(node.node.feature, frzf.MatchFeature):
                matches.add(node.node.feature.match)

    for rule in rutils.capability_rules(doc):
        for _, node in rule.matches:
            rec(node)

    return matches


def render_capabilities(doc, result):
    """
    example::
        {'CAPABILITY': {'accept command line arguments': 'host-interaction/cli',
                'allocate thread local storage (2 matches)': 'host-interaction/process',
                'check for time delay via GetTickCount': 'anti-analysis/anti-debugging/debugger-detection',
                'check if process is running under wine': 'anti-analysis/anti-emulation/wine',
                'contain a resource (.rsrc) section': 'executable/pe/section/rsrc',
                'write file (3 matches)': 'host-interaction/file-system/write'}
        }
    """
    subrule_matches = find_subrule_matches(doc)

    result["CAPABILITY"] = {}
    for rule in rutils.capability_rules(doc):
        if rule.meta.name in subrule_matches:
            # rules that are also matched by other rules should not get rendered by default.
            # this cuts down on the amount of output while giving approx the same detail.
            # see #224
            continue

        count = len(rule.matches)
        if count == 1:
            capability = rule.meta.name
        else:
            capability = "%s (%d matches)" % (rule.meta.name, count)

        result["CAPABILITY"].setdefault(rule.meta.namespace, [])
        result["CAPABILITY"][rule.meta.namespace].append(capability)


def render_attack(doc, result):
    """
    example::
        {'ATT&CK': {'COLLECTION': ['Input Capture::Keylogging [T1056.001]'],
            'DEFENSE EVASION': ['Obfuscated Files or Information [T1027]',
                                'Virtualization/Sandbox Evasion::System Checks '
                                '[T1497.001]'],
            'DISCOVERY': ['File and Directory Discovery [T1083]',
                            'Query Registry [T1012]',
                            'System Information Discovery [T1082]'],
            'EXECUTION': ['Shared Modules [T1129]']}
        }
    """
    result["ATTCK"] = {}
    tactics = collections.defaultdict(set)
    for rule in rutils.capability_rules(doc):
        if not rule.meta.attack:
            continue
        for attack in rule.meta.attack:
            tactics[attack.tactic].add((attack.technique, attack.subtechnique, attack.id))

    for tactic, techniques in sorted(tactics.items()):
        inner_rows = []
        for technique, subtechnique, id in sorted(techniques):
            if subtechnique is None:
                inner_rows.append("%s %s" % (technique, id))
            else:
                inner_rows.append("%s::%s %s" % (technique, subtechnique, id))
        result["ATTCK"].setdefault(tactic.upper(), inner_rows)


def render_mbc(doc, result):
    """
    example::
        {'MBC': {'ANTI-BEHAVIORAL ANALYSIS': [
            'Debugger Detection::Timing/Delay Check '
            'GetTickCount [B0001.032]',
            'Emulator Detection [B0004]',
            'Virtual Machine Detection::Instruction '
            'Testing [B0009.029]',
            'Virtual Machine Detection [B0009]'],
        'COLLECTION': ['Keylogging::Polling [F0002.002]'],
        'CRYPTOGRAPHY': [
            'Encrypt Data::RC4 [C0027.009]',
            'Generate Pseudo-random Sequence::RC4 PRGA [C0021.004]']}
        }
    """
    result["MBC"] = {}
    objectives = collections.defaultdict(set)
    for rule in rutils.capability_rules(doc):
        if not rule.meta.mbc:
            continue

        for mbc in rule.meta.mbc:
            objectives[mbc.objective].add((mbc.behavior, mbc.method, mbc.id))

    for objective, behaviors in sorted(objectives.items()):
        inner_rows = []
        for behavior, method, id in sorted(behaviors):
            if method is None:
                inner_rows.append("%s [%s]" % (behavior, id))
            else:
                inner_rows.append("%s::%s [%s]" % (behavior, method, id))
        result["MBC"].setdefault(objective.upper(), inner_rows)


def render_dictionary(doc) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    render_meta(doc, result)
    render_attack(doc, result)
    render_mbc(doc, result)
    render_capabilities(doc, result)
    return result

# ===== CAPA END


def _int(value) -> Optional[int]:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value, 0)
    return None


def _arg_value(value):
    """What capa's `Argument.value` (HexInt | int | str) accepts: numbers and
    strings as they are -- a `0x...` string becomes a Number feature, anything
    else a String -- and everything else (None, a nested record) as text."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, str)):
        return value
    return "" if value is None else str(value)


def _capa_call(call: dict, tid: int) -> dict:
    ret = _int(call.get("return"))
    return {
        "thread_id": tid,
        # A `syscall` call (the syscall plugin, regmon, filetracer, procmon)
        # under its service's name: capa matches `api: NtCreateFile` either way.
        "api": call.get("api") or call.get("syscall") or "",
        "arguments": [{"name": str(a.get("name", "")), "value": _arg_value(a.get("value"))}
                      for a in call.get("arguments", ()) if isinstance(a, dict)],
        "return": ret if ret is not None else 0,
    }


# The TID key of a trace_split line, as orjson writes it: an argument value
# that contains the same text has its quotes escaped, so it cannot match.
_TID = re.compile(rb'"TID":(-?\d+)')


class _ThreadIndex:
    """Where each thread's lines are in one per-process log (behaviour's
    ParseProcessLog), so capa can read one thread's calls at a time -- and
    hold one call at a time -- rather than the report's every call at once.
    capa's own CapeExtractor validates the whole report into pydantic models
    up front: 2.3 GiB for the 8 processes of samples/job-windows (2026-11-09),
    the shape of the problem streaming.py solved for the old capa plugin."""

    def __init__(self, log):
        self.log = log
        self.offsets: Dict[int, list] = collections.defaultdict(list)
        with open(log._log_path, "rb") as f:
            offset = 0
            for n, line in enumerate(f):
                m = _TID.search(line)
                if m:
                    tid = int(m.group(1))
                    if tid >= 0:
                        self.offsets[tid].append((n, offset))
                offset += len(line)

    def calls(self, tid: int):
        """(line number, behaviour call) for each call of thread `tid`."""
        with open(self.log._log_path, "rb") as f:
            for n, offset in self.offsets.get(tid, ()):
                f.seek(offset)
                call = self.log.call_from_line(f.readline())
                if call is not None:
                    yield n, call


def capa_inputs(results: dict, seqids: Optional[Iterable[int]] = None) -> Tuple[dict, list]:
    """The report capa's CAPE extractor validates, limited to `seqids` (None:
    every process), and for each process of it, in order, the _ThreadIndex of
    the log its calls stay in. Its report entry then lists threads and no
    calls; a process whose `calls` is a plain list (a test) is copied in whole
    and has None.

    By process, never by PID: the guest gives a PID out again, and a child of
    the sample's with the PID the launch's PING had was not looked at, nor were
    the calls of the first of two children with one PID (until 2026-12-24)."""
    wanted = set(seqids) if seqids is not None else None
    processes, sources = [], []
    for proc in results["behavior"]["processes"]:
        pid = _int(proc.get("process_id"))
        if pid is None or pid <= 0 or (wanted is not None and proc.get("seqid") not in wanted):
            continue
        ppid = max(_int(proc.get("parent_id")) or 0, 0)
        entry = {
            "process_id": pid,
            "process_name": str(proc.get("process_name") or ""),
            "parent_id": ppid,
            "threads": [],
            "environ": {str(k): str(v) for k, v in (proc.get("environ") or {}).items()},
            "calls": [],
        }
        calls = proc["calls"]
        index = None
        if hasattr(calls, "call_from_line") and getattr(calls, "_log_path", None):
            index = _ThreadIndex(calls)
            entry["threads"] = sorted(index.offsets)
        else:
            threads = set()
            for call in calls:
                tid = _int(call.get("thread_id"))
                if tid is None or tid < 0:
                    continue
                threads.add(tid)
                entry["calls"].append(_capa_call(call, tid))
            with suppress(AttributeError):
                calls.reset()
            entry["threads"] = sorted(threads)
        processes.append(entry)
        sources.append(index)

    target = dict(results.get("target", {}).get("file", {}))
    # The guest's type string, not the sample's: see cape_analysis._target.
    target["type"] = (results.get("info") or {}).get("guest_type") or target.get("type", "")
    report = {
        "info": {"version": CAPE_REPORT_VERSION},
        "target": {"file": {
            "type": target.get("type", ""),
            "md5": target.get("md5", ""),
            "sha1": target.get("sha1", ""),
            "sha256": target.get("sha256", ""),
        }},
        "static": {"pe": {"imagebase": 0}},
        "behavior": {"processes": processes},
    }
    return report, sources


def capa_report(results: dict, seqids: Optional[Iterable[int]] = None) -> dict:
    """capa_inputs' report with every process's calls in it: what capa's
    stock `CapeExtractor.from_report` takes. Tests and one-off use only."""
    report, sources = capa_inputs(results, seqids)
    for proc, index in zip(report["behavior"]["processes"], sources):
        if index is not None:
            proc["calls"] = [_capa_call(call, tid) for tid in proc["threads"]
                             for _, call in index.calls(tid)]
    return report


if HAVE_FLARE_CAPA:
    class StreamingCapeExtractor(capa.features.extractors.cape.extractor.CapeExtractor):
        """capa's CapeExtractor, with each thread's calls read from its
        per-process log when capa asks for them (`_ThreadIndex`)."""

        def __init__(self, report, sources):
            """`sources`: _ThreadIndex by the id() of the report's Process,
            which is what capa's handle of it holds. The report keeps them."""
            super().__init__(report)
            self._sources = sources
            # Calls read from the logs, and those of them handed to capa (REPEAT_CAP)
            self.calls_seen = 0
            self.calls_fed = 0
            # time.monotonic() after which no call is read any more, and
            # whether there were some
            self.until = float("inf")
            self.stopped = False

        def _over(self) -> bool:
            if time.monotonic() > self.until:
                self.stopped = True
            return self.stopped

        def calls_left(self) -> int:
            """The calls the time did not come to."""
            if not self.stopped:
                return 0
            return sum(len(at) for s in self._sources.values() for at in s.offsets.values()) - self.calls_seen

        def get_threads(self, ph):
            for th in super().get_threads(ph):
                if self._over():
                    return
                yield th

        def get_calls(self, ph, th):
            source = self._sources.get(id(ph.inner))
            if source is None:
                yield from super().get_calls(ph, th)
                return
            tid = th.address.tid
            repeats = collections.Counter()
            for index, raw in source.calls(tid):
                if self._over():
                    return
                shaped = _capa_call(raw, tid)
                self.calls_seen += 1
                same = hash((shaped["api"], tuple(str(a["value"]) for a in shaped["arguments"])))
                repeats[same] += 1
                if repeats[same] > REPEAT_CAP:
                    continue
                self.calls_fed += 1
                call = CapeCall.model_validate(shaped)
                # As capa's cape/thread.py: one handle per symbol variant
                # (CreateFileW, CreateFile), the call renamed for each.
                for symbol in generate_symbols("", call.api):
                    call.api = symbol
                    yield CallHandle(address=DynamicCallAddress(thread=th.address, id=index), inner=call)

        @classmethod
        def from_inputs(cls, report: dict, sources: list) -> "StreamingCapeExtractor":
            cr = CapeReport.model_validate(report)
            if not cr.behavior.processes:
                raise EmptyReportError("no processes to analyse")
            return cls(cr, {id(p): s for p, s in zip(cr.behavior.processes, sources) if s is not None})

    class _PatternUp(BaseException):
        """The time of one pattern is up, not the pass's. No Exception, as TimeUp."""

    class _CapaWatch(Watch):
        """The time of the pass, and in it that of each text pattern of the
        rules. Which one is running is looked up when the timer ticks: the
        others, a million evaluations of 20 us, pay for one function call."""

        def __init__(self) -> None:
            super().__init__()
            #: The patterns that look at short texts only for the rest of the pass
            self.given_up: Set[str] = set()
            # The long texts each pattern matched last. capa evaluates a rule
            # that matched a second time, for its tree, and asserts that it
            # matches again: a pattern given up between the two has to
            self._matched: Dict[str, list] = {}
            self._spent = collections.Counter()
            self._evaluate = capa.features.common.Regex.evaluate
            self._running = None        # the evaluation the last tick came in, and when
            self._seen = 0.0

        def __enter__(self) -> "_CapaWatch":
            real, given_up, matched = self._evaluate, self.given_up, self._matched

            def evaluate(pattern, features, short_circuit=True):
                name = pattern.value
                if name not in given_up:
                    try:
                        result = real(pattern, features, short_circuit)
                        if result.success:
                            long = [text for text in result.statement.matches if len(text) > SHORT_TEXT]
                            if long:
                                matched[name] = long
                        return result
                    except _PatternUp:
                        given_up.add(name)
                known = matched.get(name, ())
                return real(pattern, {f: at for f, at in features.items() if isinstance(f, capa.features.common.String)
                                      and (len(f.value) <= SHORT_TEXT or f.value in known)}, short_circuit)
            capa.features.common.Regex.evaluate = evaluate
            return super().__enter__()

        def __exit__(self, *exc) -> None:
            super().__exit__(*exc)
            capa.features.common.Regex.evaluate = self._evaluate
            self._running = None

        def _tick(self, signum, frame) -> None:
            super()._tick(signum, frame)
            while frame is not None and frame.f_code is not self._evaluate.__code__:
                frame = frame.f_back
            before, now = self._seen, time.thread_time()
            again = frame is not None and frame is self._running
            self._running, self._seen = frame, now
            if again:
                pattern = frame.f_locals["self"].value
                if pattern in self.given_up:
                    return
                self._spent[pattern] += now - before
                if self._spent[pattern] > PATTERN_SECONDS:
                    raise _PatternUp(pattern)


class _SummaryDoc:
    """What the render helpers read of a capa ResultDocument -- each matched
    rule's metadata and its matches, and the sample's hashes -- over capa's
    own match results. `ResultDocument.from_capa` copies every match's whole
    evaluation tree into pydantic models: 112 251 matches on
    samples/job-windows took the pass from 610 MiB to 2.3 GiB (2026-11-10)
    to print a count per rule."""

    def __init__(self, rules, matches, extractor, results):
        hashes = extractor.get_sample_hashes()
        path = results.get("target", {}).get("file", {}).get("path") or "trace.log"
        self.meta = SimpleNamespace(sample=SimpleNamespace(
            md5=hashes.md5, sha1=hashes.sha1, sha256=hashes.sha256, path=path))
        self.rules = {
            name: SimpleNamespace(meta=self._meta(rules[name]), matches=found)
            for name, found in matches.items()
        }


    @staticmethod
    def _meta(rule):
        """The fields of rd.RuleMetadata the helpers and
        rutils.capability_rules read. Not RuleMetadata.from_capa: a subscope
        rule capa generates has no authors and fails its validation."""
        meta = rule.meta
        return SimpleNamespace(
            name=meta.get("name"),
            namespace=meta.get("namespace"),
            lib=meta.get("lib", False),
            is_subscope_rule=meta.get("capa/subscope", False),
            attack=tuple(map(rd.AttackSpec.from_str, meta.get("att&ck", []))),
            mbc=tuple(map(rd.MBCSpec.from_str, meta.get("mbc", []))),
            maec=SimpleNamespace(
                analysis_conclusion=meta.get("maec/analysis-conclusion"),
                analysis_conclusion_ov=meta.get("maec/analysis-conclusion-ov"),
                malware_family=meta.get("maec/malware-family"),
                malware_category=meta.get("maec/malware-category"),
                malware_category_ov=meta.get("maec/malware-category-ov"),
            ),
        )


def gaps(status: dict) -> list:
    """[(what, why, limit, count)] for `incomplete`, from flare_capa_details'
    `status`. A job in which no process of the sample ran has none: there was
    nothing to look at."""
    what = "what the sample can do, by capa, and the ATT&CK and MBC entries from it"
    out = []
    error = status.get("error") or ""
    if status.get("calls_left"):
        out.append((what, "looking at the calls was ended for its time (seconds): what was found by then is listed, the "
                    "count is of the calls that were not looked at", status["seconds"], status["calls_left"]))
    elif error and not error.startswith("EmptyReportError"):
        out.append((what, f"none is listed, for capa did not get to its end: {error[:200]}", None, None))
    slow = status.get("patterns_given_up")
    if slow:
        out.append((what, "a text of the sample took some of its patterns longer than this (seconds): from then on they were "
                    "looked for in short texts only. They are " + ", ".join(slow)[:150], PATTERN_SECONDS, len(slow)))
    return out


def flare_capa_details(results: dict, rules_path=None, seqids: Optional[Iterable[int]] = None,
                       disable_progress: bool = True, status: Optional[dict] = None,
                       began: Optional[float] = None) -> Dict[str, Any]:
    """capa's capabilities over `results["behavior"]`, rendered as CAPE's
    `capa_summary`. {} when capa is missing, the report is empty, or capa
    refuses it -- and `status` (the report's `statistics.capa`) then says
    which, so that no capability listed is not read as none found:
    `completed`, `error` where it did not, and how many calls were read and
    how many fed (REPEAT_CAP). Where its time was up (CAPA_SECONDS, less when
    the analysis, which `began` then, is late) what it had found is returned,
    `completed` is False and `calls_left` how many calls it did not come to."""
    status = status if status is not None else {}
    status.update({"completed": False, "repeat_cap": REPEAT_CAP})

    def failed(error: str) -> Dict[str, Any]:
        status["error"] = error
        return {}

    if not HAVE_FLARE_CAPA:
        return failed("flare-capa is not installed")
    rules_path = Path(rules_path or DEFAULT_RULES)
    if not rules_path.exists():
        log.error("FLARE CAPA rules missing at %s", rules_path)
        return failed(f"no rules at {rules_path}")
    capa_output: Dict[str, Any] = {}
    extractor = None
    now = time.monotonic()
    seconds = CAPA_SECONDS if began is None else min(CAPA_SECONDS, max(AT_LEAST, int(began + CAPA_BY - now)))
    watch = _CapaWatch()

    def look() -> Dict[str, Any]:
        nonlocal extractor
        rules = _rules(str(rules_path))
        extractor = StreamingCapeExtractor.from_inputs(*capa_inputs(results, seqids))
        extractor.until = now + seconds
        capabilities = capa.capabilities.common.find_capabilities(rules, extractor, disable_progress=disable_progress)
        left = extractor.calls_left()
        doc = _SummaryDoc(rules, capabilities.matches, extractor, results)
        found = render_dictionary(doc)
        if left > 0:
            status.update({"error": f"stopped after {seconds} s", "seconds": seconds, "calls_left": left})
        else:
            status["completed"] = True
        return found

    try:
        with watch:
            capa_output = watch.run(seconds + ENDS_IN, look)
    except TimeUp:
        log.warning("FLARE CAPA stopped after %d s, before it had a result", seconds + ENDS_IN)
        failed(f"stopped after {seconds + ENDS_IN} s")
    except ValidationError as e:
        log.warning("CAPA ValidationError %s", e)
        failed(f"ValidationError: {e}")
    except MemoryError:
        # RLIMIT_DATA of the postprocessing child (config.POSTPROCESS_MAX_MIB)
        log.warning("FLARE CAPA -> MemoryError")
        failed("MemoryError: over the postprocessing memory limit")
    except UnsupportedFormatError as e:
        log.error("FLARE CAPA -> UnsupportedFormatError")
        failed(f"UnsupportedFormatError: {e}")
    except EmptyReportError as e:
        log.info("FLARE CAPA -> No process data available")
        failed(f"EmptyReportError: {e}")
    except Exception as e:
        log.exception(e)
        failed(f"{type(e).__name__}: {e}")
    if watch.given_up:
        status["patterns_given_up"] = sorted(watch.given_up)
        log.warning("capa: given up for their time: %s", ", ".join(status["patterns_given_up"]))
    if extractor is not None:
        status.update({"calls_seen": extractor.calls_seen, "calls_fed": extractor.calls_fed})
        log.info("capa: %d of %d calls fed (at most %d of one call per thread), %s",
                 extractor.calls_fed, extractor.calls_seen, REPEAT_CAP,
                 "completed" if status["completed"] else status.get("error"))

    return capa_output