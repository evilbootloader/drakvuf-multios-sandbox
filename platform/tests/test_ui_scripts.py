"""What the page scripts do, run by node against a stand-in for the few browser objects they touch.

`test_ui_browser.py` needs Chromium and answers more; this needs only `node`, so the two scripts whose failure would lock
someone out or leave a page stale are exercised where there is no browser too. Skipped loudly without node.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "sandbox_platform" / "ui" / "static"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed; the page scripts are UNTESTED")

# An element is an object with the members the scripts use; `$(id)` makes it on first mention. fetch answers from
# `answers` ("METHOD path": [status, body, headers], or a list of those, one a call and the last for good) and records
# every call.
STUB = """
const elements = {}, calls = [], events = {}, timers = [];
let answers = {};
function element(id) {
  const e = { id, hidden: false, disabled: false, value: "", textContent: "", dataset: {}, listeners: {}, children: [],
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
    querySelector() { return null; }, setAttribute() {}, removeAttribute() {}, remove() {}, appendChild(c) { this.children.push(c); }, focus() {}, reset() {},
    fire(type, event) { for (const fn of this.listeners[type] || []) fn(event || { preventDefault() {}, target: this }); } };
  return e;
}
const $ = (id) => (elements[id] ||= element(id));
const document = { ...element("document"), getElementById: $, createElement: element, querySelectorAll: () => [], dispatchEvent(e) { calls.push(["event", e.type]); },
                   querySelector: () => null };
const window = { document, setInterval(fn, ms) { timers.push({ fn, ms, on: true }); return timers.length - 1; },
                 clearInterval(i) { timers[i].on = false; }, location: { reload() {}, assign() {} } };
class CustomEvent { constructor(type) { this.type = type; } }
async function fetch(path, options) {
  const o = options || {}, method = o.method || "GET", body = typeof o.body === "string" ? JSON.parse(o.body) : null;
  calls.push([method, path, body, (o.headers || {})["X-Sandbox-Request"] || null]);
  const listed = answers[method + " " + path] || [404, {}];
  const [status, answer, headers] = Array.isArray(listed[0]) ? (listed.length > 1 ? listed.shift() : listed[0]) : listed;
  return { ok: status < 400, status, json: async () => answer, headers: { get: (name) => (headers || {})[name] ?? null },
           text: async () => (typeof answer === "string" ? answer : JSON.stringify(answer)) };
}
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
"""


def run(script: str, before: str, after: str) -> dict:
    """The script between `before` and `after`; `after` ends with `print({...})`."""
    program = (f"{STUB}\nfunction print(x) {{ console.log(JSON.stringify(x)); }}\n(async () => {{\n{before}\n"
               f"{(STATIC / script).read_text()}\nawait settle();\n{after}\n}})();")
    r = subprocess.run(["node", "-"], input=program, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout, r.stderr
    return json.loads(r.stdout.splitlines()[-1])


def test_a_job_page_whose_stream_is_refused_asks_for_the_job_instead():
    out = run("job.js", """
        Object.assign($("job-live").dataset, { jobId: "J", terminal: "completed failed", state: "queued" });
        let source;
        class EventSource { constructor() { source = this; this.readyState = 0; this.on = {}; }
          addEventListener(t, fn) { this.on[t] = fn; } close() { this.readyState = 2; } }
        EventSource.CLOSED = 2;
        window.htmx = { ajax(method, url) { calls.push(["swap", url]); return Promise.resolve(); } };
        """, """
        source.on.error();                      // connecting again by itself: nothing to do
        const retrying = timers.length;
        source.readyState = 2;                  // refused with a 429: it will not
        source.on.error();
        const tick = async (state) => { answers = { "GET /api/v1/jobs/J": [200, { state }] }; await timers[0].fn(); await settle(); };
        await tick("queued");
        const unchanged = calls.filter((c) => c[0] === "swap").length;
        await tick("completed");
        print({ retrying, every: timers[0].ms, unchanged, swaps: calls.filter((c) => c[0] === "swap").length,
                balance: calls.filter((c) => c[0] === "event").length, still: timers[0].on });
        """)
    assert out == {"retrying": 0, "every": 15000, "unchanged": 0, "swaps": 1, "balance": 1, "still": False}


GARAGE_FULL = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>AccessDenied</Code><Message>Forbidden: Bucket size quota is"
               " reached, maximum total size of objects for this bucket: 4194304.</Message></Error>")


@pytest.mark.parametrize("closed_with, status, outcome, after", [
    # asked, and the page waits for the state to change: no swap, which would take the live console down early
    ("terminate", 200, "cancel_requested", {"posts": 1, "button": True, "waiting": False, "said": "", "swaps": 0}),
    # behind the job: draw it as it is
    ("terminate", 200, "not_cancellable", {"posts": 1, "button": True, "waiting": False, "said": "", "swaps": 1}),
    ("terminate", 404, None, {"posts": 1, "button": False, "waiting": True, "said": "not terminated (404)", "swaps": 0}),
    # "Keep running", and Escape
    ("cancel", 200, "cancel_requested", {"posts": 0, "button": False, "waiting": True, "said": "", "swaps": 0}),
    ("", 200, "cancel_requested", {"posts": 0, "button": False, "waiting": True, "said": "", "swaps": 0}),
])
def test_terminate_asks_first_and_then_says_that_it_is_under_way(closed_with, status, outcome, after):
    out = run("job.js", f"""
        Object.assign($("job-live").dataset, {{ jobId: "J", terminal: "completed cancelled", state: "executing" }});
        class EventSource {{ addEventListener() {{}} close() {{}} }}
        window.htmx = {{ ajax(method, url) {{ calls.push(["swap", url]); return Promise.resolve(); }} }};
        const parts = {{ "[data-terminate]": $("button"), "[data-terminating]": $("waiting"), "[data-terminate-error]": $("said") }};
        $("waiting").hidden = true;
        $("job-live").querySelector = (s) => parts[s] || null;
        const dialog = $("terminate-warning");
        dialog.removeEventListener = (t, fn) => {{ dialog.listeners[t] = dialog.listeners[t].filter((f) => f !== fn); }};
        dialog.showModal = () => {{ calls.push(["asked"]); }};
        answers = {{ "POST /api/v1/jobs/J/cancel": [{status}, {{ outcome: {json.dumps(outcome)} }}] }};
        """, f"""
        const target = {{ closest: (s) => (s === "[data-terminate]" ? $("button") : null) }};
        $("job-live").fire("click", {{ target }});
        const before = calls.length;
        dialog.returnValue = {json.dumps(closed_with)};
        dialog.fire("close");
        await settle();
        const posts = calls.filter((c) => c[0] === "POST");
        print({{ asked: calls[0][0], before, header: posts.every((c) => c[3] === "1"), left: dialog.listeners.close.length,
                state: {{ posts: posts.length, button: $("button").hidden, waiting: $("waiting").hidden, said: $("said").textContent,
                         swaps: calls.filter((c) => c[0] === "swap").length }} }});
        """)
    assert out == {"asked": "asked", "before": 1, "header": True, "left": 0, "state": after}


@pytest.mark.parametrize("status, answer, job, said", [
    (403, GARAGE_FULL, None, "The object store is full"),
    (400, "<Error><Message>Policy: size</Message></Error>", None, "refused the upload (400): Policy: size"),
    (502, "bad gateway", None, "refused the upload (502)."),
    (204, "", {"state": "rejected", "failure_reason": "not_stored"}, "Nothing was stored for this job"),
], ids=["full", "policy", "no xml", "missing at admission"])
def test_the_submit_form_says_why_nothing_was_stored(status, answer, job, said):
    out = run("submit.js", f"""
        const chosen = {{ 'input[type="file"]': {{ files: [new File(["x"], "a.bin")] }}, 'input[name="target_os"]:checked': {{ value: "ubuntu" }},
          'input[name="timeout"]': {{ value: "180" }}, 'button[type="submit"]': {{ disabled: false }} }};
        $("submit-form").querySelector = (s) => chosen[s] || null;
        $("submit-form").querySelectorAll = () => [];
        document.body = element("body");
        answers = {{ "POST /api/v1/jobs": [201, {{ job_id: "J", upload_url: "/analysis", upload_fields: {{}} }}],
          "POST /analysis": [{status}, {json.dumps(answer)}], "POST /api/v1/jobs/J/uploaded": [200, {json.dumps(job)}] }};
        """, """
        $("submit-form").fire("submit");
        await new Promise((r) => setTimeout(r, 50));
        print({ said: $("result").children.at(-1).textContent, again: !chosen['button[type="submit"]'].disabled });
        """)
    assert said in out["said"] and out["again"]


@pytest.mark.parametrize("refusals, said, posts", [
    # No place for it yet: asked again, without another upload or another job
    ([[429, {"detail": "being admitted"}, {"Retry-After": "0.01"}], [503, {"detail": "too many"}, {"Retry-After": "0.01"}]],
     "/ui/jobs/J", 3),
    # Refused for good
    ([[503, {"detail": "broken"}, {}]], "broken", 1), ([[409, {"detail": "job is cancelled"}, {"Retry-After": "1"}]], "job is cancelled", 1),
], ids=["busy", "no retry-after", "conflict"])
def test_the_submit_form_waits_to_be_admitted_and_uploads_once(refusals, said, posts):
    answers = refusals + ([[200, {"state": "queued"}]] if posts > 1 else [])
    out = run("submit.js", f"""
        const chosen = {{ 'input[type="file"]': {{ files: [new File(["x"], "a.bin")] }}, 'input[name="target_os"]:checked': {{ value: "ubuntu" }},
          'input[name="timeout"]': {{ value: "180" }}, 'button[type="submit"]': {{ disabled: false }} }};
        $("submit-form").querySelector = (s) => chosen[s] || null;
        $("submit-form").querySelectorAll = () => [];
        document.body = element("body");
        answers = {{ "POST /api/v1/jobs": [201, {{ job_id: "J", upload_url: "/analysis", upload_fields: {{}} }}],
          "POST /analysis": [204, ""], "POST /api/v1/jobs/J/uploaded": {json.dumps(answers)} }};
        """, """
        $("submit-form").fire("submit");
        await new Promise((r) => setTimeout(r, 200));
        const n = (path) => calls.filter((c) => c[1] === path).length;
        print({ said: $("result").children.map((c) => c.textContent), went: window.location,
                posts: [n("/api/v1/jobs"), n("/analysis"), n("/api/v1/jobs/J/uploaded")] });
        """)
    assert out["posts"] == [1, 1, posts]
    if posts > 1:
        assert out["went"] == said and "Uploaded. Waiting to be admitted: being admitted" in out["said"]
    else:
        assert out["said"][-1] == said and out["went"] != "/ui/jobs/J"


def test_a_refused_fragment_says_so_where_it_was_to_go():
    out = run("expand.js", "", """
        const xhr = { status: 503, responseText: '{"detail": "the server is busy"}' };
        const refuse = (target) => { document.fire("htmx:responseError", { detail: { target, xhr } }); };
        const said = [], panel = element("x-1");
        panel.dataset.loaded = "1";
        refuse({ closest: (s) => (s === ".xrow" ? panel : null), classList: { contains: (c) => c === "xbody" },
                 set textContent(t) { said.push(t); } });
        refuse({ closest: () => null, classList: { contains: () => false },
                 before(note) { said.push(note.className + ": " + note.textContent); } });
        print({ said, again: !("loaded" in panel.dataset) });
        """)
    assert out == {"said": ["Could not load this: the server is busy. Close and open it again.",
                            "note danger: Could not load this: the server is busy."], "again": True}


LOGOUT = "POST /api/v1/auth/refresh/logout"


@pytest.mark.parametrize("answers, went", [
    ({LOGOUT: [204, ""]}, True),
    ({LOGOUT: [500, {}]}, False),
    ({LOGOUT: [403, {}]}, False),
    ({LOGOUT: [200, "<html>the proxy's own page</html>"]}, False),
    (None, False),              # no answer at all
])
def test_signing_out_leaves_the_page_only_when_the_session_is_gone(answers, went):
    out = run("signout.js", f"""
        const localStorage = {{ removeItem() {{}} }}, to = [];
        window.location.assign = (url) => to.push(url);
        answers = {json.dumps(answers)};        // null: fetch throws
        $("sign-out-failed").hidden = true;
        """, f"""
        $("sign-out").fire("click");
        await settle();
        const first = [to.length, $("sign-out-failed").hidden, $("sign-out").disabled];
        answers = {{ "{LOGOUT}": [204, ""] }};
        $("sign-out").fire("click");
        await settle();
        print({{ first, to, hidden: $("sign-out-failed").hidden }});
        """)
    assert out["first"] == [int(went), went, went]
    assert out["to"] == ["/ui/login"] * (1 + went) and out["hidden"] is True, "a second try that works is a sign-out"


ACCOUNT = "/api/v1/auth/totp/"


def test_setting_up_the_second_factor_asks_for_the_password_and_sends_it():
    out = run("account.js", f"""
        for (const id of ["totp-start-form", "totp-enrol", "totp-secret-row", "totp-disable-form"]) $(id).hidden = true;
        answers = {{ "GET {ACCOUNT}status": [200, {{ credentialed: true, enabled: false, enrolling: false }}],
          "POST {ACCOUNT}enrol": [401, {{ detail: "incorrect password" }}],
          "POST {ACCOUNT}confirm": [200, {{ recovery_codes: ["a-b-c"] }}] }};
        """, f"""
        const offered = !$("totp-start-form").hidden, said = () => $("result").children.at(-1).textContent;
        const go = async (form) => {{ $(form).fire("submit"); await settle(); }};
        $("enrol-password").value = "wrong";
        await go("totp-start-form");
        const refused = [said(), $("totp-enrol").hidden, $("enrol-password").value];
        answers["POST {ACCOUNT}enrol"] = [200, {{ secret: "KEY", uri: "otpauth://totp/x" }}];
        $("enrol-password").value = "right";
        await go("totp-start-form");
        const shown = [$("totp-secret").textContent, $("totp-enrol").hidden, $("enrol-password").value];
        $("confirm-code").value = " 123456 ";
        await go("totp-confirm-form");
        print({{ offered, refused, shown, after: [$("totp-start-form").hidden, $("totp-disable-form").hidden, $("totp-state").textContent],
                sent: calls.filter((c) => c[0] === "POST").map((c) => [c[1], c[2], c[3]]) }});
        """)
    assert out["offered"] and out["refused"] == ["incorrect password", True, "wrong"]
    assert out["shown"] == ["KEY", False, ""]
    assert out["after"] == [True, False, "Two-factor authentication is ON."]
    assert out["sent"] == [[f"{ACCOUNT}enrol", {"password": "wrong"}, "1"], [f"{ACCOUNT}enrol", {"password": "right"}, "1"],
                           [f"{ACCOUNT}confirm", {"code": "123456"}, "1"]]


def test_the_account_page_has_every_element_its_script_asks_for():
    """A missing one is a script that stops at its first line, and the page offers nothing."""
    import re
    page = (STATIC.parent / "templates" / "account.html").read_text()
    wanted = set(re.findall(r'getElementById\("([^"]+)"\)', (STATIC / "account.js").read_text()))
    assert wanted and not {i for i in wanted if f'id="{i}"' not in page}
    assert re.search(r'<form id="totp-start-form" hidden>.*?type="password" id="enrol-password".*?type="submit" id="totp-start"', page, re.S)
