"""The operator-facing UI. Issue #38 (DRAFT-045, rescoped 2026-08-24).

**This is the shell, not the product.** Layout, theme, submission, history,
live status and a tab framework. Each tab's *content* is a separate issue with
its own evidence, so no tab renders data before the pipeline that produces it
exists -- which matters, because per `catalogue.py` several tabs have no
possible data source on Ubuntu or Android at all.

**Server-rendered, and that is a security decision rather than a taste one.**
Jinja autoescapes by default, so the escaping rule this UI has to satisfy
becomes structural: the dangerous thing is an explicit `| safe` that a
reviewer can grep for, not an absent escape call nobody notices.

The rule, which runs opposite to the instinct:

    Escape on output. Never sanitise on input.

The submitted filename must reach the guest byte-exact -- extension dispatch
and argv[0] self-checks are real evasion surface, which is why DRAFT-030
stopped naming the staged guest file after its hash. `test_jobs_api.py`
already pins `<script>alert(1)`, `"><script>alert(1)` and `<!--` as *admitted*
at submission. Those names are this UI's contract.

**These routes read. They never mutate.** Submission goes through the JSON API
from the browser, so there is one admission path rather than two, and this
router holds no logic that could disagree with it.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, NamedTuple

from fastapi import APIRouter, Depends, HTTPException, Path as PathParam, Query
from pydantic import AfterValidator, BeforeValidator
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import escape
from starlette.requests import Request

from .. import auth, catalogue, egress, launch
from .. import jobs as dal
from .. import calls as calls_store
from .. import cape
from .. import host_text
from .. import loading
from .. import screenshots as screenshot_store
from .. import timeline as timeline_store
from ..config import settings
from ..db import connection
from ..enums import CONSOLE_STATES, TERMINAL_STATES, EgressMode, JobState, MalStatus, TargetOs
from ..routers.jobs import _detail, count_jobs, query_jobs
from ..verdict import word as verdict_word

_HERE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(_HERE / "templates"))
static = StaticFiles(directory=str(_HERE / "static"))


def _by_directory(artifacts: dict[str, str]) -> list[tuple[str, list[tuple[str, str]]]]:
    """Artifact names and links grouped by their first path segment, the
    top level ("") first and then each directory in name order -- the
    Artifacts tab's groups. Order within a group is the manifest's."""
    groups: dict[str, list[tuple[str, str]]] = {}
    for name, url in artifacts.items():
        head, sep, _ = name.partition("/")
        groups.setdefault(head if sep else "", []).append((name, url))
    return sorted(groups.items(), key=lambda kv: (kv[0] != "", kv[0]))


templates.env.filters["by_directory"] = _by_directory


def _asset_version() -> str:
    """A cache key that changes when the assets do, and not otherwise.

    Without one, a browser keeps serving the stylesheet it already has. That
    cost a live-console debugging session on 2026-08-26: the console connected
    and received a full 1024x768 framebuffer, and noVNC scaled its canvas to
    0x0 because `.console-screen` -- which sets the container's height -- was
    in a stylesheet the browser had cached from before the rule existed. The
    symptom was a working relay that displayed nothing.

    Newest mtime rather than a per-process value: a restart that changed
    nothing should not invalidate a cache, and an edit that changed something
    must. `novnc/` is skipped -- it is pinned and 57 files is a lot of stat
    calls for something that only changes on a deliberate upgrade.
    """
    newest = 0.0
    for path in (_HERE / "static").iterdir():
        if path.is_file():
            newest = max(newest, path.stat().st_mtime)
    return str(int(newest))


ASSET_VERSION = _asset_version()

# Same dependency as the JSON routes, attached to the ROUTER rather than to
# individual routes so a view added later cannot be public by omission.
#
# **`caller_identity`, not `access_identity`, since the cut-over.** The old gate
# was the Cloudflare verifier, which refuses outright when `REQUIRE_ACCESS_JWT`
# is set and no Access header is present -- so a caller holding a session this
# platform issued was turned away here, before `caller_identity` could look at
# their cookie. The session plumbing was real and unreachable. This gate accepts
# either credential and refuses only when NEITHER produces an identity.
router = APIRouter(prefix="/ui", tags=["ui"],
                   dependencies=[Depends(auth.caller_identity)])

# The history and the job pages, which a visitor without an account may open
# too. Everything on it reads through `auth.visible_to`, which gives a visitor
# (`auth.ANONYMOUS`) the published analyses still within retention. Submit and
# Account are on `router` above, and so is a view added without a thought.
reading_router = APIRouter(prefix="/ui", tags=["ui"],
                           dependencies=[Depends(auth.reader_identity)])

# **A second router, because `dependencies=[]` on a route does not remove the
# router's.** That was the first attempt and it is simply not how FastAPI
# composes them: router-level dependencies always run, so `/ui/login` sat behind
# the very gate it exists to get someone through -- unreachable, with a comment
# above it claiming the opposite. Measured, not assumed.
#
# Nothing here may read a job or name a tenant. Rendering the sign-in page is
# not privileged: the form posts to `/api/v1/auth/login`, which is where
# credentials are actually checked.
public_router = APIRouter(prefix="/ui", tags=["ui"])


def _render(request: Request, template: str, **ctx) -> HTMLResponse:
    ctx.setdefault("asset_version", ASSET_VERSION)
    # "Explain" is offered where sections have something to say about themselves
    ctx.setdefault("explains", template in ("job.html", "submit.html"))
    # **Whether the session is ours decides whether Sign out is offered.**
    # Read from the cookie here rather than taken as a dependency because
    # `/ui/login` is on the public router and must render for a caller with no
    # identity at all -- a dependency that refused would make the sign-in page
    # unreachable, which is the bug the public router exists to avoid.
    ctx.setdefault("own_session", auth.session_is_ours(request))
    return templates.TemplateResponse(request, template, ctx)


@public_router.get("/login", response_class=HTMLResponse)
def login_view(request: Request) -> HTMLResponse:
    signed_in = auth.session_is_ours(request)
    return _render(request, "login.html", view="login", anonymous=not signed_in)


@reading_router.get("", response_model=None)
def home(request: Request, identity: auth.Reader = None) -> HTMLResponse | RedirectResponse:
    """Where the bare hostname leads: the submit form, or for a visitor
    without an account the published analyses."""
    if identity is auth.ANONYMOUS:
        return RedirectResponse("/ui/jobs", status_code=302)
    return submit_view(request)


@router.get("/account", response_class=HTMLResponse)
def account_view(request: Request) -> HTMLResponse:
    """Manage the second factor. What it shows is decided by `account.js`,
    which asks the API rather than being told by this template -- so the page
    cannot disagree with the database about whether MFA is on."""
    return _render(request, "account.html", view="account")


@router.get("/submit", response_class=HTMLResponse)
def submit_view(request: Request) -> HTMLResponse:
    first = next(iter(TargetOs))
    return _render(
        request, "submit.html",
        view="submit",
        target_oses=[o.value for o in TargetOs],
        os=first.value,
        plugins=catalogue.for_os(first),
        defaults=catalogue.defaults_for(first),
        budget=_budget(first),
        egress_offers=_egress_offers(),
        launch=_launch(first), gpu=_gpu(),
    )


def _launch(os_: TargetOs) -> dict:
    """The Execution fieldset's options for this guest (`_launch.html`).

    Paths are built with `settings.analysis_username` for display; the value
    the form sends is the location's key.
    """
    user = settings.analysis_username
    sep = launch.SEP[os_]
    return {
        "locations": [{"key": loc.key.value, "label": loc.label,
                       "path": loc.path(user)}
                      for loc in launch.locations_for(os_)],
        "run_as": [{"key": key.value, "label": launch.run_as_label(os_, key, user)}
                   for key in launch.RUN_AS[os_]],
        "sep": sep,
        "splits_arguments": launch.SPLITS_ARGUMENTS[os_],
        "max_subdir": launch.MAX_SUBDIR_BYTES,
        "max_arguments": launch.MAX_ARGUMENT_BYTES,
        "subdir_example": sep.join(("tools", "x64")),
        "arguments_example": ("/S --config C:\\setup.ini"
                              if not launch.SPLITS_ARGUMENTS[os_]
                              else "--verbose -o 'out file.txt'"),
        "shell": "cmd.exe" if os_ is TargetOs.WINDOWS else "sh",
        "command_example": (f"rundll32.exe {launch.SAMPLE_TOKEN},EntryPoint"
                            if os_ is TargetOs.WINDOWS
                            else f"KEY=1 {launch.SAMPLE_TOKEN} --run"),
    }


def _gpu() -> dal.Gpu:
    """Whether a submitter can ask for a display card, and whether it is free.
    Read live, like the exits: a host that stops offering it is off the form
    at the next page load."""
    with connection() as conn:
        return dal.gpu_status(conn)


def _egress_offers() -> list[egress.Offer]:
    """The ways out a submitter may actually choose, from `worker_egress`.

    Read live rather than cached: an operator who unsets SANDBOXD_ALLOW_DIRECT
    and restarts sandboxd expects `direct` to be gone from the form on the next
    page load, not on the next deploy. The query is one small indexed table.

    `offline` is prepended and never comes from the database. On Dom0 it is the
    absence of a rule, so every host can always provide it -- and a form with no
    options at all, on a deployment with no analysis host registered, would
    leave a submitter unable even to ask for the safest thing.
    """
    offers = []
    
    with connection() as conn:
        for row in dal.offered_exits(conn):
            offers.append(egress.Offer(
                name=row["name"],
                mode=EgressMode(row["mode"]),
                country=row["country"],
                caveats=tuple(row["caveats"] or ()),
            ))
    return egress.sort_offers(offers)


def _budget(os_: TargetOs) -> dict:
    """Trace-budget defaults for this guest.

    `disable_sysret` defaults ON for Android only, for the reasons
    `catalogue.sysret_disabled_by_default` gives. Ubuntu had it on from
    2026-08-29 to 2026-10-23, until the Falco rules became a consumer of the
    return values it threw away.

    **No longer decorative.** `disable_sysret` and `timeout` are columns on
    the jobs table since migration 0011, ride `Lease`, and are overlaid onto
    the guest defaults by `stages._trace_options`. So these are the values a
    submitter who never opens the advanced disclosure actually sends, not a
    cosmetic echo of `guests.default_trace_options`.

    That makes any disagreement with `guests.default_trace_options`
    load-bearing rather than untidy. Two remain:

      `timeout`         120 is the measured default for Ubuntu, Windows and an
                        Android ELF, but NOT for an Android APK, which gets
                        150s there. The kind is read from the sample's bytes on
                        the worker and cannot be known while this form renders,
                        so Android gets the APK's 150, and an Android ELF
                        traces 30 seconds longer than its default. (Until
                        2026-11-02 every guest got 150: the condition tested
                        `TargetOs.ANDROID`, always true, instead of `os_`.)
      `disable_sysret`  unticked for Windows against True there, so a Windows
                        submitter who leaves the form alone turns the flag off
                        rather than inheriting the Candidate default.
    """
    return {
        "timeout": 150 if os_ is TargetOs.ANDROID else 120,
        "max_timeout": catalogue.MAX_TRACE_TIMEOUT,
        "linux": os_ is not TargetOs.WINDOWS,
        "disable_sysret": catalogue.sysret_disabled_by_default(os_),
    }


@router.get("/plugins/{target_os}", response_class=HTMLResponse)
def plugin_picker(request: Request,
                  target_os: TargetOs) -> HTMLResponse:
    """The advanced disclosure's body, swapped by htmx when the OS changes.

    `target_os` is parsed into the enum by FastAPI, so an unknown value is a
    422 before any handler code runs -- the same closed-set boundary issue #3
    established, not a second, weaker one.
    """
    return _render(request, "_plugins.html",
                   os=target_os.value,
                   plugins=catalogue.for_os(target_os),
                   defaults=catalogue.defaults_for(target_os),
                   budget=_budget(target_os),
                   # The Execution fieldset is per guest too; see _launch.html.
                   launch=_launch(target_os), gpu=_gpu(), oob=True)


_HEX = re.compile(r"\A[0-9a-f]{1,64}\Z")


def _blank_is_absent(v: object) -> object:
    """Treat an empty query value as an absent one.

    An HTML `<select>` whose "any" option has `value=""` submits `state=` --
    the parameter is PRESENT and empty, not omitted. FastAPI then tried to
    parse `""` into the enum, so the *unfiltered* search was the one case that
    returned 422. Reported from the deployment 2026-08-25.

    The closed-set check is untouched for every non-empty value: `state=linux`
    is still a 422, which is issue #3's rule and the reason these are enums at
    all.
    """
    return None if v == "" else v


# Query-only, and deliberately not applied to the JSON API. A client sending
# `state=` there has made a mistake worth being told about; a browser sending
# it is just how forms work.
BlankableState = Annotated[JobState | None, BeforeValidator(_blank_is_absent)]
BlankableOs = Annotated[TargetOs | None, BeforeValidator(_blank_is_absent)]
BlankableVerdict = Annotated[MalStatus | None, BeforeValidator(_blank_is_absent)]
# Part of a submitted name, any character of it. As long as a name may be.
NameQuery = Annotated[str, Query(max_length=255), AfterValidator(lambda v: v.replace("\0", "").strip())]
# The timeline's process select sends `seqid=` for "all", and its row box an
# empty `at=` before anything is typed: absent, not a 422.
def _within(low: int, high: int) -> AfterValidator:
    """A range for a value that may be absent: `Field(ge=...)` applies to
    None too, and refused the timeline's "all processes"."""
    def check(v: int | None) -> int | None:
        if v is not None and not low <= v <= high:
            raise ValueError(f"must be from {low} to {high}")
        return v
    return AfterValidator(check)


BlankableSeqid = Annotated[int | None, BeforeValidator(_blank_is_absent), _within(0, 10_000_000)]
BlankableRow = Annotated[int | None, BeforeValidator(_blank_is_absent), _within(0, 1 << 40)]


# 30 a page. Small enough that a page is scannable without scrolling, and it
# is the number the operator asked for.
PAGE = 30


def _jobs_context(q: str, state, target_os, page: int, identity, name: str = "", verdict=None) -> dict:
    """Everything the history view and its table fragment both need.

    One builder so the polled fragment cannot drift from the full page -- a
    filter honoured on first load and dropped on refresh would quietly show a
    different result set every five seconds. The tenancy scope rides along for
    the same reason: the poll must not be able to show a different set from the
    page it is refreshing.
    """
    term = q.strip().lower()
    bad = bool(term) and not _HEX.match(term)

    filters = {"state": state, "target_os": target_os,
               "sha256_prefix": term or None, "identity": identity,
               "name": name or None, "verdict": verdict}
    total = 0 if bad else count_jobs(**filters)
    pages = max(1, -(-total // PAGE))
    page = min(page, pages)
    rows = [] if bad else query_jobs(**filters, limit=PAGE,
                                     offset=(page - 1) * PAGE)

    digests = {j.sha256 for j in rows if j.sha256}
    one_sample = digests.pop() if len(digests) == 1 else None

    # The filters, once: the page links, the poll and the verdict switch each
    # carry them, and one written out by hand is one that drops a filter.
    chosen = {"q": q.strip(), "name": name, "verdict": verdict.value if verdict else "",
              "state": state.value if state else "", "target_os": target_os.value if target_os else ""}

    def query(**more: str) -> str:
        return urlencode({k: v for k, v in (chosen | more).items() if v})

    return {
        "q": q.strip(), "bad_query": bad, "one_sample": one_sample,
        "state": state, "target_os": target_os,
        "states": [s.value for s in JobState],
        "target_oses": [o.value for o in TargetOs],
        "jobs": rows, "page": page, "pages": pages, "total": total,
        "anonymous": identity is auth.ANONYMOUS,
        "first": 0 if not total else (page - 1) * PAGE + 1,
        "last": min(page * PAGE, total),
        # A window rather than every page number: 400 pages of links is not
        # navigation.
        "window": [n for n in range(page - 2, page + 3) if 1 <= n <= pages],
        # Whether anything on THIS page can still change. The poll stops when
        # nothing can, so a page of finished jobs makes no requests at all.
        "live": any(j.state not in TERMINAL_STATES for j in rows),
        # TWO query strings, and they differ by one field on purpose.
        #
        # `querystring` carries the filters only: the pagination links append
        # their own `page=`, so including one here would put two in the URL.
        #
        # `query` carries the filters AND the page, because the poll has to
        # come back to the page being looked at. Refreshing page 3 into page 1
        # would move the table under the reader every five seconds.
        "querystring": query(),
        "query": query(page=str(page)),
        "name": name, "verdict": verdict,
        # One click each: the first thing a full history is cut by. A verdict
        # no run gets on purpose (Undetected, Failed) stays reachable by URL.
        "verdicts": [(label, value, query(verdict=value)) for label, value in
                     (("All", ""), *((v.value, v.value) for v in (MalStatus.MALICIOUS, MalStatus.SUSPICIOUS,
                                                                  MalStatus.CLEAN, MalStatus.INCOMPLETE)))],
        "filtered": bool(query()),
    }


@reading_router.get("/jobs/table", response_class=HTMLResponse)
def jobs_table(request: Request,
               q: str = Query("", max_length=64),
               state: BlankableState = None,
               target_os: BlankableOs = None,
               name: NameQuery = "",
               verdict: BlankableVerdict = None,
               page: int = Query(1, ge=1),
               identity: auth.Reader = None) -> HTMLResponse:
    """Just the table, for the poll on the history page (F9).

    Takes the same query parameters as the full view and builds its context
    with the same function, so a refresh cannot show a different filter than
    the page was rendered with.
    """
    return _render(request, "_jobs_table.html",
                   **_jobs_context(q, state, target_os, page, identity, name, verdict))


@reading_router.get("/jobs", response_class=HTMLResponse)
def jobs_view(request: Request,
              q: str = Query("", max_length=64),
              state: BlankableState = None,
              target_os: BlankableOs = None,
              name: NameQuery = "",
              verdict: BlankableVerdict = None,
              page: int = Query(1, ge=1),
              identity: auth.Reader = None) -> HTMLResponse:
    """History, with a search over the sample digest, the submitted name and
    the verdict.

    Matches from the START of the digest, which is the only partial form
    anyone actually has -- a tool gives you all 64 characters, this table
    gives you the first twelve. See query_jobs for why anchoring also keeps
    the search indexable.

    The term is validated as hex rather than passed through. Two reasons, and
    only the second is about safety: a digest that is not hex cannot match
    anything, so saying so beats returning an empty list; and restricting the
    alphabet means `%` and `_` can never reach the LIKE pattern as wildcards.
    The value is bound as a parameter regardless, so this is belt over braces.
    """
    return _render(request, "jobs.html", view="jobs",
                   **_jobs_context(q, state, target_os, page, identity, name, verdict))


# --- the job page ----------------------------------------------------------------
#
# Every tab is one column of sections, top to bottom, and everything that
# opens does so in place: directly below the row that opened it, with its own
# close button, moving nothing else and hiding nothing (operator, 2026-11-11).
# The fragments below are what those rows fetch; each is also a plain page
# without htmx, as a link's fallback.

_TAB_BODIES = {
    "overview": "tabs/_overview.html",
    "iocs": "tabs/_iocs.html",
    "signatures": "tabs/_signatures.html",
    "behaviour": "tabs/_behaviour.html",
    "timeline": "tabs/_timeline.html",
    "summary": "tabs/_summary.html",
    "network": "tabs/_network.html",
    "dropped": "tabs/_dropped.html",
    "memory": "tabs/_memory.html",
    "static": "tabs/_static.html",
    "screenshots": "tabs/_screenshots.html",
    "artifacts": "tabs/_artifacts.html",
}

# Rows of a long list per fetch: every list of the report tabs is a window
# 20 rows tall that loads the next 20 as it is scrolled (operator,
# 2026-11-14), so a sample touching ten thousand files sends twenty at a time.
LIST_PAGE = 20


def _tab_body(slug: str) -> str:
    return _TAB_BODIES.get(slug, "tabs/_pending.html")


def _job_context(job_id: UUID, tab: str, identity, timeline_at: tuple = (None, None, "")) -> dict:
    """`timeline_at` is where the Timeline tab opens: (seqid, row, search
    text), from the page's URL -- a process panel links to its rows, a
    Network row to the row naming its address."""
    with connection() as conn:
        job = _detail(conn, job_id, identity)
        key_prefix = _key_prefix(conn, job_id)

    # The CAPE report, when the run uploaded one: read once per request for
    # whichever tab is drawing, and for the tab bar's counts. With it the
    # timeline file: its row count is on the tab bar (its index is one small
    # read, cached), and its first window is drawn when it is the tab.
    who = auth.counted_as(identity)
    loaded, timeline_file = cape.for_job(job.id, job.manifest, key_prefix, expired=job.artifacts_expired, who=who), None
    timeline_error = None
    if loaded.report is not None:
        try:
            timeline_file = timeline_store.for_job(job.id, job.manifest, key_prefix, expired=job.artifacts_expired,
                                                   who=who)
            if isinstance(timeline_file, str):
                timeline_file, timeline_error = None, timeline_file
        except loading.Busy as exc:
            # The page says so in place of the report. Drawn without the file
            # it would say that this run has no timeline.
            loaded = cape.Loaded(error=str(exc), again=True)

    tabs = catalogue.tabs_for(job.target_os)
    slugs = {t.slug for t in tabs}
    # An unknown or OS-inapplicable tab falls back rather than 404s: a
    # bookmarked tab from the old layout is a stale link, not an error.
    active = tab if tab in slugs else "overview"

    # The filmstrip only when it is the tab being drawn: it reads the index
    # from the store, and every other tab would pay for a strip nobody sees.
    strip = None
    if active == "screenshots":
        strip = screenshot_store.for_job(job.id, job.manifest, key_prefix,
                                         job.artifacts,
                                         expired=job.artifacts_expired, who=who)

    timeline = {}
    if active == "timeline" and loaded.report is not None:
        seqid, at, q = timeline_at
        source = timeline_file or timeline_store.from_events(loaded.report.events)
        try:
            timeline = _timeline_ctx(source, loaded.report, seqid, at or 0, q, target=at)
        except loading.Busy as exc:
            loaded = cape.Loaded(error=str(exc), again=True)

    return {
        **timeline,
        "job": job,
        # No account: base.html offers signing in, the Artifacts tab says that
        # downloads need it
        "anonymous": identity is auth.ANONYMOUS,
        # Where the sample was dropped, for Overview. Display only, from this
        # platform's username -- see `launch.drop_dir`.
        "drop_dir": launch.drop_dir(job.target_os, job.drop_location,
                                    job.drop_subdir,
                                    settings.analysis_username),
        "run_as": launch.run_as_label(job.target_os, job.run_as, settings.analysis_username),
        "tabs": tabs,
        # The longest trace a job may ask for, for the second run's control
        "max_timeout": catalogue.MAX_TRACE_TIMEOUT,
        "active": active,
        "tab": next(t for t in tabs if t.slug == active),
        "body_template": _tab_body(active),
        "filled": _filled(job, loaded) | ({"timeline"} if timeline_file and timeline_file.count else set()),
        # Rows of the timeline file; None for a run without one, whose tab
        # counts CAPE's events (Report.tab_counts)
        "timeline_count": timeline_file.count if timeline_file else None,
        # The report itself, or the sentence for why there is none. Both are
        # read by every tab template; `report` is None for a run from before
        # the CAPE chain, which shows Screenshots and Artifacts only.
        "report": loaded.report,
        "report_error": loaded.error,
        "timeline_error": timeline_error,
        "strip": strip,
        # A look at the screen from Overview: links to frames, nothing read
        "glimpse": screenshot_store.glimpse(job.id, job.artifacts, 6) if active == "overview" else [],
        "internet": _internet(job),
        "frame_count": screenshot_store.count(job.artifacts),
        # Rendered into data-terminal for job.js, which must know when to stop
        # listening. Passed from here rather than written as a literal in the
        # JS: two definitions of "terminal" would be free to drift, and the
        # symptom is a finished job whose EventSource reconnects forever.
        "terminal_states": sorted(s.value for s in TERMINAL_STATES),
        # DRAFT-056, off by default. Passed to the template so the console
        # panel is absent rather than rendered-and-broken when the capability
        # is switched off.
        "console_enabled": settings.console_enabled,
        # The states in which a clone exists, and therefore the states in which
        # a console can exist; see `terminal_states` for why it is passed.
        "console_states": sorted(s.value for s in CONSOLE_STATES),
    }


def _internet(job) -> dict:
    """What the sample had for a network, for the report's header: the mode
    the host applied, or the one asked for until it has said. `asked` where
    the two differ, which decides how an empty Network tab reads."""
    applied = (job.egress_applied or {}).get("mode")
    mode = applied or job.egress_mode
    return {"label": _INTERNET.get(mode, mode), "asked": _INTERNET.get(job.egress_mode, job.egress_mode)
            if applied and applied != job.egress_mode else None}


_INTERNET = {EgressMode.OFFLINE: "none", EgressMode.SIMULATED: "simulated", EgressMode.TOR: "real, through Tor",
             EgressMode.ROUTED: "real, through an exit", EgressMode.DIRECT: "real, host uplink"}


def _key_prefix(conn, job_id: UUID) -> str:
    """Where this job's objects live. Read AFTER `_detail`, which has just
    enforced the tenancy scope and 404'd otherwise, so this needs no scope of
    its own. Not on JobDetail: that is the API's response model, and the
    prefix is a storage detail nothing outside this process should learn."""
    return conn.execute(
        "SELECT key_prefix FROM jobs WHERE id = %s", (job_id,)
    ).fetchone()[0]


def _filled(job, loaded: cape.Loaded) -> set[str]:
    """Tabs with something to show."""
    filled = {"overview"}
    if job.artifacts or job.manifest:
        filled.add("artifacts")
    if loaded.report is not None:
        filled |= loaded.report.filled_tabs()
    # The capture is network data whether or not the guest attributed any:
    # tcpdump runs on every trace, outside DRAKVUF, and the tab links to it.
    if "capture.pcap" in job.artifacts or "wireshark_key_file.txt" in job.artifacts:
        filled.add("network")
    # Frames, not the index: an index alone is a capture that took nothing.
    if screenshot_store.count(job.artifacts):
        filled.add("screenshots")
    return filled


@reading_router.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_view(request: Request,
             job_id: UUID = PathParam(),
             tab: str = Query("overview"),
             seqid: BlankableSeqid = None,
             at: BlankableRow = None,
             q: str = Query("", max_length=timeline_store.MAX_QUERY),
             identity: auth.Reader = None) -> HTMLResponse:
    """`seqid`, `at` and `q` place the Timeline tab: one process's rows, a
    row by its number, a search text marked."""
    return _render(request, "job.html", view="jobs",
                   **_job_context(job_id, tab, identity, (seqid, at, q)))


@reading_router.get("/jobs/{job_id}/live", response_class=HTMLResponse)
def job_live(request: Request,
             job_id: UUID = PathParam(),
             tab: str = Query("overview"),
             identity: auth.Reader = None) -> HTMLResponse:
    """The job's live region, for job.js's SSE refresh. The same partial the
    full page includes, so there is one definition of what a job page shows."""
    ctx = _job_context(job_id, tab, identity)
    return _render(request, "_job_live.html", **ctx)


@reading_router.get("/jobs/{job_id}/tabs", response_class=HTMLResponse)
def job_tabs(request: Request,
             job_id: UUID = PathParam(),
             tab: str = Query("overview"),
             seqid: BlankableSeqid = None,
             at: BlankableRow = None,
             q: str = Query("", max_length=timeline_store.MAX_QUERY),
             identity: auth.Reader = None) -> HTMLResponse:
    """Just the tab bar and its body, for a tab click. Narrower than `/live`
    deliberately: that also carries the live console (DRAFT-056), and swapping
    it on a tab click would kill an open session. The nav is inside this
    fragment, which is what lets `aria-selected` move."""
    ctx = _job_context(job_id, tab, identity, (seqid, at, q))
    return _render(request, "_job_tabs.html", **ctx)


def _report_for(job_id: UUID, identity):
    """The job, its key prefix and its report, or a 404. Tenancy first:
    `_detail` refuses a job the caller may not read before anything here
    touches the store."""
    with connection() as conn:
        job = _detail(conn, job_id, identity)
        key_prefix = _key_prefix(conn, job_id)
    loaded = cape.for_job(job.id, job.manifest, key_prefix, expired=job.artifacts_expired,
                          who=auth.counted_as(identity))
    if loaded.again:
        raise HTTPException(503, loaded.error, headers={"Retry-After": "5"})
    if loaded.report is None:
        raise HTTPException(404, loaded.error or "this run has no CAPE report")
    return job, key_prefix, loaded.report


def _calls_for(job, key_prefix: str, identity) -> calls_store.Available:
    return calls_store.for_job(job.id, job.manifest, key_prefix, expired=job.artifacts_expired,
                               who=auth.counted_as(identity))


@reading_router.get("/jobs/{job_id}/process/{seqid}", response_class=HTMLResponse)
def process_view(request: Request,
                 job_id: UUID = PathParam(),
                 seqid: int = PathParam(ge=0, le=10_000_000),
                 identity: auth.Reader = None) -> HTMLResponse:
    """One of the sample's processes: the panel a tree node opens in place.
    Its facts, its calls per category, its own share of the report, and the
    first page of its calls, parsed. `seqid`, not PID: the report's own
    process identity, which a reused PID cannot confuse."""
    job, key_prefix, report = _report_for(job_id, identity)
    process = report.by_seqid.get(seqid)
    if process is None:
        raise HTTPException(404, "no such process among the sample's")
    available = _calls_for(job, key_prefix, identity)
    summary = available.process(seqid)
    page = calls_store.page(available, seqid) if summary else None
    return _render(request, "tabs/_process.html", job=job, report=report, process=process,
                   seqid=seqid, activity=report.activity(process), calls=summary, page=page,
                   calls_error=available.error,
                   filters={})


@reading_router.get("/jobs/{job_id}/process/{seqid}/calls", response_class=HTMLResponse)
def calls_view(request: Request,
               job_id: UUID = PathParam(),
               seqid: int = PathParam(ge=0, le=10_000_000),
               cursor: str = Query("", max_length=32, pattern=r"^(\d+\.\d+)?$"),
               category: str = Query("", max_length=64),
               api: str = Query("", max_length=256),
               tid: str = Query("", max_length=32),
               failed: bool = Query(False),
               part: str = Query("block", pattern=r"^(block|rows)$"),
               identity: auth.Reader = None) -> HTMLResponse:
    """A process's calls, filtered: the whole block (filter change) or the
    next rows (`part=rows`, which "more" appends in place of itself)."""
    job, key_prefix, report = _report_for(job_id, identity)
    if seqid not in report.by_seqid:
        raise HTTPException(404, "no such process among the sample's")
    available = _calls_for(job, key_prefix, identity)
    summary = available.process(seqid)
    if summary is None:
        raise HTTPException(404, available.error or "no calls recorded for this process")
    filters = {k: v for k, v in (("category", category), ("api", api), ("tid", tid)) if v}
    if failed:
        filters["failed"] = "1"
    page = calls_store.page(available, seqid, cursor, category, api, tid, failed)
    template = "tabs/_calls_rows.html" if part == "rows" else "tabs/_calls.html"
    return _render(request, template, job=job, report=report, seqid=seqid, calls=summary,
                   page=page, filters=filters)


#: Processes of one PID whose call is shown for a mark that has the PID only:
#: each is a read of the store
SAME_PID = 3


@reading_router.get("/jobs/{job_id}/call", response_class=HTMLResponse)
def call_view(request: Request,
              job_id: UUID = PathParam(),
              cid: int = Query(ge=0, le=1 << 40),
              seqid: int | None = Query(None, ge=0, le=10_000_000),
              pid: int | None = Query(None, ge=0, le=1 << 31),
              identity: auth.Reader = None) -> HTMLResponse:
    """One call, whole, opened in place: under its row in a process's calls, or
    under a signature's mark. By seqid; a mark from before the host wrote it
    has the PID, and is that call of each process that had the PID."""
    job, key_prefix, report = _report_for(job_id, identity)
    them = [p for p in report.who(pid, seqid) if p.seqid is not None]
    if not them:
        raise HTTPException(404, "no such process among the sample's")
    available = _calls_for(job, key_prefix, identity)
    if len(them) > 1:       # one that made fewer calls is not meant
        them = [p for p in them if (made := available.process(p.seqid)) and made.count > cid]
    read = [(p, calls_store.call(available, p.seqid, cid)) for p in them[:SAME_PID]]
    found = [(p, c) for p, c in read if isinstance(c, calls_store.Call)]
    if not found:
        lost = next((c for _, c in read if c is not None), None)
        if lost is None:
            raise HTTPException(404, available.error or "no such call")
        raise HTTPException(404, f"call #{cid} is recorded, but {lost.why}"
                                 + (f"; {calls_store.LOG_NAME} has it" if lost.in_log else ""))
    return _render(request, "tabs/_call.html", job=job, report=report, found=found, more=len(them) - len(found))


@reading_router.get("/jobs/{job_id}/signature/{index}", response_class=HTMLResponse)
def signature_view(request: Request,
                   job_id: UUID = PathParam(),
                   index: int = PathParam(ge=0, le=100_000),
                   identity: auth.Reader = None) -> HTMLResponse:
    """What a signature matched, classified: opened in place under its row."""
    job, _, report = _report_for(job_id, identity)
    if index >= len(report.signatures):
        raise HTTPException(404, "no such signature")
    return _render(request, "tabs/_signature_data.html", job=job, report=report,
                   signature=report.signatures[index], index=index)


# --- the timeline ---------------------------------------------------------------------
#
# Every plugin's records of the sample, in time order (timeline.py), shown 20
# rows at a time in a window that loads more as it scrolls either way. A
# search moves through the list and marks the match rather than filtering
# (operator, 2026-11-14); a row number goes straight to that row.

def _timeline_source(job, key_prefix: str, report: cape.Report, identity):
    """The run's timeline file, or for a run from before it, its CAPE
    events -- the same operations over either."""
    store = timeline_store.for_job(job.id, job.manifest, key_prefix, expired=job.artifacts_expired,
                                   who=auth.counted_as(identity))
    return store if isinstance(store, timeline_store.Store) else timeline_store.from_events(report.events)


def _hits(rows, q: str) -> set[int]:
    needle = q.lower()
    return {r.index for r in rows if needle and r.matches(needle)} if needle else set()


def _timeline_ctx(source, report: cape.Report, seqid: int | None, at: int, q: str,
                  target: int | None = None) -> dict:
    q = q.strip()[:timeline_store.MAX_QUERY]
    if seqid is not None and seqid not in report.by_seqid:
        seqid = None
    at = min(max(0, at), max(0, source.count - 1))
    window = source.window(at, seqid)
    return {"tl": source, "tl_file": isinstance(source, timeline_store.Store),
            "tl_seqid": seqid, "tl_q": q, "tl_target": target,
            "tl_window": window, "tl_hits": _hits(window.rows, q)}


def _timeline_for(job_id: UUID, identity):
    job, key_prefix, report = _report_for(job_id, identity)
    return job, report, _timeline_source(job, key_prefix, report, identity)


@reading_router.get("/jobs/{job_id}/timeline", response_class=HTMLResponse)
def timeline_view(request: Request,
                  job_id: UUID = PathParam(),
                  seqid: BlankableSeqid = None,
                  at: BlankableRow = None,
                  q: str = Query("", max_length=timeline_store.MAX_QUERY),
                  start: int = Query(0, ge=0, le=1 << 40),
                  end: int = Query(0, ge=0, le=1 << 40),
                  part: str = Query("block", pattern=r"^(block|rows|before)$"),
                  identity: auth.Reader = None) -> HTMLResponse:
    """The timeline block at a row (`at`, filter or row-number change), or
    the 20 rows after `start` (`rows`, scrolling down) or before `end`
    (`before`, scrolling up)."""
    job, report, source = _timeline_for(job_id, identity)
    if part == "block":
        return _render(request, "tabs/_timeline_block.html", job=job, report=report,
                       **_timeline_ctx(source, report, seqid, at or 0, q, target=at))
    if seqid is not None and seqid not in report.by_seqid:
        seqid = None
    window = source.window(start, seqid) if part == "rows" else source.before(end, seqid)
    return _render(request, "tabs/_timeline_rows.html", job=job, report=report, tl=source,
                   tl_seqid=seqid, tl_q=q.strip(), tl_target=None, tl_hits=_hits(window.rows, q.strip()),
                   rows=window.rows, mode="timeline",
                   earlier=(window.start or None) if part == "before" else None,
                   later=window.next if part == "rows" else None)


@reading_router.get("/jobs/{job_id}/timeline/find", response_class=HTMLResponse)
def timeline_find(request: Request,
                  job_id: UUID = PathParam(),
                  q: str = Query(min_length=1, max_length=timeline_store.MAX_QUERY),
                  start: int = Query(0, ge=0, le=1 << 40),
                  dir: str = Query("next", pattern=r"^(next|prev)$"),
                  seqid: BlankableSeqid = None,
                  identity: auth.Reader = None) -> HTMLResponse:
    """The next (or previous) row from `start` holding `q`. Found: the whole
    block, at that row and marking it, swapped over the old one
    (HX-Retarget). Not found in this request's share of the file: the status
    line, which asks again from where this one stopped as soon as it is
    drawn -- the page keeps searching, and says how far it has got, until a
    match, the end, or the reader's "stop"."""
    job, report, source = _timeline_for(job_id, identity)
    if seqid is not None and seqid not in report.by_seqid:
        seqid = None
    found = source.find(q, start, seqid, backwards=dir == "prev")
    if found.index is not None:
        response = _render(request, "tabs/_timeline_block.html", job=job, report=report,
                           **_timeline_ctx(source, report, seqid, found.index, q, target=found.index))
        response.headers["HX-Retarget"] = "#timeline"
        response.headers["HX-Reswap"] = "outerHTML"
        return response
    return _render(request, "tabs/_timeline_status.html", job=job, tl=source, tl_q=q.strip(),
                   tl_seqid=seqid, found=found, dir=dir)


@reading_router.get("/jobs/{job_id}/timeline/matches", response_class=HTMLResponse)
def timeline_matches(request: Request,
                     job_id: UUID = PathParam(),
                     q: str = Query(min_length=1, max_length=timeline_store.MAX_QUERY),
                     start: int = Query(0, ge=0, le=1 << 40),
                     part: str = Query("block", pattern=r"^(block|rows)$"),
                     identity: auth.Reader = None) -> HTMLResponse:
    """One Network row's own timeline: only the rows naming its address or
    name, 20 at a time, opened in place under the row. Each links to its
    place in the whole timeline."""
    job, report, source = _timeline_for(job_id, identity)
    window = source.matches(q, start)
    ctx = dict(job=job, report=report, tl=source, tl_seqid=None, tl_q=q.strip(), tl_target=None,
               tl_hits=_hits(window.rows, q.strip()), rows=window.rows, mode="matches",
               earlier=None, later=window.next)
    template = "tabs/_timeline_matches.html" if part == "block" else "tabs/_timeline_rows.html"
    return _render(request, template, **ctx)


# --- the lists of a report, a page at a time -----------------------------------------
#
# The sample chooses how many entries each has and how long they are, so no tab
# draws one whole: it has the first page, and a page's last row fetches the next
# in its own place. tabs/_rows.html draws both; here is what is in them.

#: What the entries of one page may come to as HTML. Whichever is reached first
#: ends it, this or the number of rows: twenty paths are 2 KiB, twenty names out
#: of a hostile file's header 80. An entry longer than this is alone on its
#: page, whole: nothing of it is cut.
PAGE_CHARS = 32 * 1024
#: Of a list within an entry or a line, as an entry's processes or its tags
FEW = 20


def _drawn(value) -> int:
    """How long the texts of an entry are on the page, escapes counted. Not
    counted further than any page has room for."""
    if isinstance(value, str):
        return len(escape(_printable(value)))
    if isinstance(value, dict):
        value = value.values()
    elif not isinstance(value, list | tuple):
        value = vars(value).values() if hasattr(value, "__dict__") else ()
    total = 0
    for part in value:
        total += _drawn(part)
        if total > 4 * PAGE_CHARS:
            break
    return total


@dataclass(frozen=True)
class _Table:
    """`entries(report, of)`: all of them, of the process, DLL or signature that
    the URL names as `key`; a LookupError where the report has no such one."""
    entries: Callable[[cape.Report, int | None], list]
    columns: int = 1
    key: str | None = None
    size: int = LIST_PAGE
    chars: int = PAGE_CHARS
    drawn: Callable = _drawn
    #: The element "Show more" is in, and what it replaces
    tag: str = "tr"


class _Page(NamedTuple):
    table: _Table
    rows: list
    offset: int
    next: int | None
    total: int


def _page_of(report: cape.Report, name: str, of: int | None = None, offset: int = 0) -> _Page:
    table = _TABLES[name]
    entries = table.entries(report, of)
    end, room = offset, table.chars
    for entry in entries[offset:offset + table.size]:
        room -= table.drawn(entry)
        if room < 0 and end > offset:
            break
        end += 1
    return _Page(table, entries[offset:end], offset, end if end < len(entries) else None, len(entries))


#: The summary's lists as the page has them, in its order
SUMMARY_KINDS = (
    ("write_files", "Files written"), ("delete_files", "Files deleted"), ("read_files", "Files read"),
    ("write_keys", "Registry written"), ("delete_keys", "Registry deleted"), ("read_keys", "Registry read"),
    ("executed_commands", "Commands executed"), ("executed_scripts", "Scripts run"), ("created_services", "Services created"),
    ("started_services", "Services started"), ("mutexes", "Mutexes"), ("resolved_apis", "Resolved APIs"))


def _touched(report: cape.Report, _=None) -> list:
    """The processes that have something in the summary, each with it."""
    kinds = {name for name, _ in SUMMARY_KINDS}
    return [g for g in report.summary_groups() or [] if g[2] or kinds & g[1].keys()]


def _summary_list(name: str) -> Callable:
    def entries(report: cape.Report, seqid: int | None) -> list:
        # Without a process: the whole sample's, of a report from before the per-process lists
        lists = report.summary if seqid is None else (report.summary_by_process or {})[seqid]
        return lists.get(name, [])
    return entries


def _of_file(part: str, name: str) -> Callable:
    """A list of the sample's own file: out of its PE or ELF headers, or of
    what any file has (`static`)."""
    return lambda report, _=None: getattr(getattr(report.target.file, part), name, None) or []


def _answers(report: cape.Report, _=None) -> list:
    answers = {a.domain: a.answers for a in report.network_map.dns_answers}
    return [(d, answers.get(d.domain, [])) for d in report.network_map.dns_intents]


def _flows(report: cape.Report, _=None) -> list:
    """The sample's in the capture, then what no process is credited with."""
    net = report.network
    mine = [(proto, f) for proto, flows in (("TCP", net.tcp), ("UDP", net.udp)) for f in flows if f.process_id is not None]
    return mine + [(None, row) for row in report.unattributed.rows]


def _signature_marks(report: cape.Report, of: int) -> list:
    return report.signature_marks(report.signatures[of])


_TABLES: dict[str, _Table] = {
    **{name: _Table(_summary_list(name), key="seqid") for name in cape.SUMMARY_KEYS},
    # Static
    "pe_sections": _Table(_of_file("pe", "sections"), 6),
    "dlls": _Table(_of_file("pe", "dlls"), 3, drawn=lambda entry: _drawn(entry[0])),
    "dll": _Table(lambda report, of: _of_file("pe", "dlls")(report)[of][1].imports, key="of", size=200, tag="li"),
    "pe_exports": _Table(_of_file("pe", "exports"), 3),
    "versioninfo": _Table(_of_file("pe", "versioninfo"), tag="dd"),
    "elf_sections": _Table(_of_file("elf", "section_headers"), 7),
    "elf_segments": _Table(_of_file("elf", "program_headers"), 6),
    "elf_imports": _Table(_of_file("elf", "imports"), 4),
    "elf_exports": _Table(_of_file("elf", "exports"), 5),
    "elf_notes": _Table(_of_file("elf", "notes"), 3),
    "written": _Table(_of_file("static", "iocs"), 2),
    "members": _Table(lambda report, _: report.target.file.static.archive.entries
                      if report.target.file.static and report.target.file.static.archive else [], 5),
    "strings": _Table(_of_file("static", "strings")),
    # Dropped, Memory
    "dropped": _Table(lambda report, _: report.dropped, 6),
    "procdump": _Table(lambda report, _: report.procdump, 6),
    # A process's regions, then a row for what YARA found in all of them
    "regions": _Table(lambda report, _: [(m, r) for m in report.procmemory for r in (
        *m.address_space, *([None] if m.yara or m.scan_error else []))], 6,
        drawn=lambda entry: _drawn(entry[1] or entry[0].yara)),
    # Network
    "endpoints": _Table(lambda report, _: report.network_map.endpoint_map, 5),
    "listeners": _Table(lambda report, _: report.network_map.listeners, 3),
    "names": _Table(_answers, 5),
    "requests": _Table(lambda report, _: report.network_map.http_requests, 6),
    "unix_sockets": _Table(lambda report, _: report.network_map.unix_sockets, 3),
    "flows": _Table(_flows, 6),
    "services": _Table(lambda report, _: report.services, 5),
    # Behaviour, Timeline
    "followed": _Table(lambda report, _: report.trace_split.followed, 4),
    "anomalies": _Table(lambda report, _: report.anomalies, 4),
    # Signatures
    "signatures": _Table(lambda report, _: report.signatures, 5, drawn=lambda s: _drawn(
        [s.name, s.description, s.families[:FEW], s.categories[:FEW], s.ttps[:FEW]])),
    "marks": _Table(_signature_marks, 3, key="of"),
    "techniques": _Table(lambda report, _: [t for _, found in report.tactics for t in found], 4),
    "behaviors": _Table(lambda report, _: report.behaviors, 3),
    "capabilities": _Table(lambda report, _: sorted(report.capa.CAPABILITY.items(), key=lambda kv: kv[0].lower()), 2),
    "falco": _Table(lambda report, _: report.falco.alerts, 5),
    "yara": _Table(lambda report, _: report.yara_hits, 5),
    # Summary
    "buffers": _Table(cape.Report.buffers, 6, key="seqid",
                      drawn=lambda entry: _drawn([entry[1].api_call, entry[1].algorithm, entry[1].buffer[:80]])),
    # Each with the first page of every list it has
    "touched": _Table(_touched, size=25, chars=4 * PAGE_CHARS, tag="div",
                      drawn=lambda group: sum(min(PAGE_CHARS, _drawn(items[:LIST_PAGE])) for items in group[1].values())),
}


@reading_router.get("/jobs/{job_id}/list/{name}", response_class=HTMLResponse)
def list_view(request: Request,
              job_id: UUID = PathParam(),
              name: str = PathParam(max_length=32),
              offset: int = Query(0, ge=0, le=1 << 30),
              seqid: int | None = Query(None, ge=0, le=10_000_000),
              of: int | None = Query(None, ge=0, le=10_000_000),
              identity: auth.Reader = None) -> HTMLResponse:
    """The next page of one of a report's lists: a process's (`seqid`), or one
    within another entry (`of`, that entry's number)."""
    job, _, report = _report_for(job_id, identity)
    table = _TABLES.get(name)
    if table is None or table.key == "of" and of is None:
        raise HTTPException(404, "no such list")
    of = {"seqid": seqid, "of": of}.get(table.key)
    try:
        page = _page_of(report, name, of, offset)
    except LookupError:
        raise HTTPException(404, "no such list among the sample's") from None
    return _render(request, "tabs/_rows.html", job=job, report=report, name=name, of=of, page=page)


@reading_router.get("/jobs/{job_id}/buffer/{index}", response_class=HTMLResponse)
def buffer_view(request: Request,
                job_id: UUID = PathParam(),
                index: int = PathParam(ge=0, le=1 << 30),
                identity: auth.Reader = None) -> HTMLResponse:
    """An encrypted buffer as hex and text, opened in place under its row."""
    job, _, report = _report_for(job_id, identity)
    if index >= len(report.encrypted):
        raise HTTPException(404, "no such buffer among the sample's")
    return _render(request, "tabs/_buffer.html", job=job, report=report, buffer=report.encrypted[index])


# --- template helpers -------------------------------------------------------------

def _hexdump(text: str, width: int = 16, limit: int = 4096) -> list[tuple[str, str, str]]:
    """A buffer as (offset, hex, text) lines. The parser decoded DRAKVUF's
    \\xHH escapes to one character per byte; a character past 0xFF (a value
    that was never bytes) shows as `?`."""
    data = bytes(ord(c) if ord(c) < 256 else 0x3F for c in (text or "")[:limit])
    out = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        out.append((f"{i:04x}", " ".join(f"{b:02x}" for b in chunk),
                    "".join(chr(b) if 0x20 <= b < 0x7F else "·" for b in chunk)))
    return out


def _short(text, limit: int = 300) -> str:
    """A text in a line that says whose something is, or points to it. The
    process's panel, the tab it leads to or cape_results.json has all of it."""
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _size(n) -> str:
    try:
        n = int(n, 0) if isinstance(n, str) else int(n)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _secs(value) -> str:
    """Seconds into the trace as `12.345 s`, or an en dash when unknown."""
    if value is None:
        return "–"
    return f"{value:,.3f} s"


_TECHNIQUE = re.compile(r"\AT(\d{4})(?:\.(\d{3}))?\Z")


def _attack_url(technique: str) -> str | None:
    """MITRE's page of a technique. Built from the digits alone, so nothing
    else in a report can choose where the link goes."""
    m = _TECHNIQUE.match(technique or "")
    return f"https://attack.mitre.org/techniques/T{m[1]}/{m[2] + '/' if m[2] else ''}" if m else None


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _printable(text, oneline: bool = True) -> str:
    """A value with its control characters as `\\xHH`, as DRAKVUF printed
    them before the parser decoded them: a NUL or an escape sequence in a
    buffer must reach the page as something a reader can see, not as a
    character the browser drops or a terminal interprets. One line: newlines
    and tabs too."""
    text = "" if text is None else str(text)
    if oneline:
        text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)


#: `reason | host_error(job)`: whole for the job's owner
templates.env.filters["host_error"] = lambda text, job: host_text.error(text) if job.owner == "REDACTED" else text
templates.env.filters["printable"] = _printable
templates.env.filters["hexdump"] = _hexdump
templates.env.filters["short"] = _short
templates.env.filters["size"] = _size
templates.env.filters["secs"] = _secs
templates.env.filters["attack_url"] = _attack_url
templates.env.globals["verdict_word"] = verdict_word
templates.env.globals["is_autostart"] = cape.is_autostart
templates.env.tests["is_autostart"] = cape.is_autostart
templates.env.globals["page_of"] = _page_of
templates.env.globals["few"] = FEW
templates.env.globals["summary_kinds"] = SUMMARY_KINDS
templates.env.globals["port_name"] = lambda port: PORT_NAMES.get(port, "")

# A label beside a remote port, as CAPE's UI shows one. A hint for the eye,
# not a classification: 443 says nothing about what went over it.
PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 123: "ntp", 135: "rpc", 137: "netbios", 139: "smb",
    143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 993: "imaps", 995: "pop3s", 1433: "mssql",
    3306: "mysql", 3389: "rdp", 5900: "vnc", 8080: "http-alt", 8443: "https-alt",
}
